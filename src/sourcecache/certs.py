"""The private certificate authority that lets sourcecache read the tools' HTTPS
requests to the cached hosts, and only those.

The CA's key stays on the sourcecache host (mode 0600). Per-host certificates
are issued in memory, valid for 7 days, and renewed a day before they expire.
Tools trust the CA through SSL_CERT_FILE / REQUESTS_CA_BUNDLE (see
``sourcecache trust-bundle``). Hosts that no source covers are refused, so
no certificate is ever issued for them.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import os
import ssl
import tempfile
import threading
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

CA_DAYS = 3650
LEAF_DAYS = 7
RENEW_BEFORE = dt.timedelta(days=1)
LEAF_CACHE = 1024  # TLS contexts kept (about 35 KB each), least recently used dropped first


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def create_ca(cert_path: Path, key_path: Path, common_name: str = "sourcecache private CA") -> None:
    """Create a CA certificate and key. Refuses to overwrite either file."""
    if cert_path.exists() or key_path.exists():
        raise FileExistsError(f"{cert_path if cert_path.exists() else key_path} already exists")
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "sourcecache")])
    now = _now()
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + dt.timedelta(days=CA_DAYS))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                     crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(ski, critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    cert_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


class Authority:
    def __init__(self, cert_path: Path, key_path: Path):
        self.cert_path = cert_path
        self.cert_pem = cert_path.read_bytes()
        self.cert = x509.load_pem_x509_certificate(self.cert_pem)
        self.key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        self._leaf_key = ec.generate_private_key(ec.SECP256R1())
        self._leaf_key_pem = self._leaf_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        self._contexts: dict[str, tuple[ssl.SSLContext, dt.datetime]] = {}
        self._lock = threading.Lock()
        self._tmp = tempfile.mkdtemp(prefix="sourcecache-")  # mode 0700

    def _issue(self, host: str) -> tuple[bytes, dt.datetime]:
        now = _now()
        expires = now + dt.timedelta(days=LEAF_DAYS)
        try:
            san: x509.GeneralName = x509.IPAddress(ipaddress.ip_address(host))
        except ValueError:
            san = x509.DNSName(host)
        ca_ski = self.cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host[:64])]))
            .issuer_name(self.cert.subject)
            .public_key(self._leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(hours=1))
            .not_valid_after(expires)
            .add_extension(x509.SubjectAlternativeName([san]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                         crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(self._leaf_key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski), critical=False)
            .sign(self.key, hashes.SHA256())
        )
        return cert.public_bytes(serialization.Encoding.PEM), expires

    def context_for(self, host: str) -> ssl.SSLContext:
        """A server-side TLS context presenting a certificate for ``host``."""
        host = host.lower().rstrip(".")
        with self._lock:
            hit = self._contexts.get(host)
            if hit and hit[1] - _now() > RENEW_BEFORE:
                self._contexts[host] = self._contexts.pop(host)  # most recently used last
                return hit[0]
            pem, expires = self._issue(host)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.set_alpn_protocols(["http/1.1"])
            fd, path = tempfile.mkstemp(dir=self._tmp, suffix=".pem")
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(pem + self.cert_pem + self._leaf_key_pem)
                ctx.load_cert_chain(path)
            finally:
                os.unlink(path)
            if len(self._contexts) >= LEAF_CACHE:
                self._contexts.pop(next(iter(self._contexts)))
            self._contexts[host] = (ctx, expires)
            return ctx

    def sni_context(self, default_host: str = "localhost") -> ssl.SSLContext:
        """A context for a direct TLS listener: picks the certificate from the client's SNI."""
        base = self.context_for(default_host)

        def pick(sslobj, server_name, _ctx):
            if server_name:
                sslobj.context = self.context_for(server_name)

        base.sni_callback = pick
        return base

    def close(self) -> None:
        try:
            os.rmdir(self._tmp)
        except OSError:
            pass


def system_ca_file() -> str | None:
    paths = ssl.get_default_verify_paths()
    for p in (paths.cafile, paths.openssl_cafile, "/etc/ssl/certs/ca-certificates.crt",
              "/etc/pki/tls/certs/ca-bundle.crt"):
        if p and os.path.isfile(p):
            return p
    return None


def trust_bundle(ca_pem: bytes) -> bytes:
    """The system's trusted CAs plus sourcecache's CA, for SSL_CERT_FILE / REQUESTS_CA_BUNDLE."""
    sys_file = system_ca_file()
    base = Path(sys_file).read_bytes() if sys_file else b""
    if base and not base.endswith(b"\n"):
        base += b"\n"
    return base + b"# sourcecache private CA\n" + ca_pem
