"""The real command line: init-ca, trust-bundle, env, check-interfaces, serve, stats.

Starts ``sourcecache serve`` as its own process with a configuration file, sends
traffic through it the way a tool would (with the variables ``sourcecache env``
prints), stops it with SIGTERM and checks what was kept in the database.
"""

import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
import yaml

from ..conftest import free_port
from .conftest import configured_interfaces, configured_user_agent

pytestmark = pytest.mark.live

EXE = Path(sys.executable).with_name("sourcecache")


def cli(cfg, *args, timeout=120):
    p = subprocess.run([str(EXE), "-c", str(cfg), *args], capture_output=True, text=True, timeout=timeout,
                       cwd=cfg.parent)
    assert p.returncode == 0, (args, p.stdout[-1000:], p.stderr[-2000:])
    return p.stdout


@pytest.fixture
def cfg(tmp_path):
    proxy, admin = free_port(), free_port()
    raw = {"listen": {"proxy": f"127.0.0.1:{proxy}", "admin": f"127.0.0.1:{admin}"},
           "database": {"path": "cache.sqlite"}}
    if configured_interfaces():
        raw["outbound"] = {"interfaces": configured_interfaces()}
    ua = configured_user_agent()
    if ua:
        raw["sources"] = [{"name": "sec", "user_agent": ua}]
    path = tmp_path / "sourcecache.yaml"
    path.write_text(yaml.safe_dump(raw))
    return path


def wait_healthy(admin, proc, log_path, timeout=60):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        assert proc.poll() is None, f"serve exited ({proc.returncode}):\n" + log_path.read_text()[-3000:]
        try:
            if httpx.get(f"http://{admin}/healthz", timeout=2).text.strip() == "ok":
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.3)
    raise AssertionError("serve did not become healthy")


@pytest.mark.skipif(not EXE.exists(), reason="sourcecache command not installed in this venv")
def test_cli_end_to_end(cfg, tmp_path):
    out = cli(cfg, "init-ca")
    assert "created CA certificate" in out
    bundle = tmp_path / "bundle.pem"
    cli(cfg, "trust-bundle", "-o", str(bundle))
    assert bundle.read_bytes().count(b"BEGIN CERTIFICATE") > 50  # system CAs plus ours

    if configured_interfaces():
        names = {i["name"] if isinstance(i, dict) else i for i in configured_interfaces()}
        lines = [ln for ln in cli(cfg, "check-interfaces").splitlines() if "->" in ln]
        assert {ln.split()[0] for ln in lines} == names, lines
        publics = [ln.split("->")[1].strip() for ln in lines]
        assert len(set(publics)) == len(publics), lines

    env = dict(line.split(None, 1)[1].split("=", 1) for line in cli(cfg, "env", "--bundle", str(bundle)).splitlines()
               if line.startswith("export "))
    env = {k: v.split("#")[0].strip() for k, v in env.items()}
    assert set(env) == {"HTTPS_PROXY", "HTTP_PROXY", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"}

    raw = yaml.safe_load(cfg.read_text())
    admin = raw["listen"]["admin"]
    log = open(tmp_path / "serve.log", "w")
    proc = subprocess.Popen([str(EXE), "-c", str(cfg), "serve"], cwd=tmp_path, stdout=log,
                            stderr=subprocess.STDOUT, text=True)
    try:
        wait_healthy(admin, proc, tmp_path / "serve.log")
        # a tool's view: curl with only the printed variables
        url = "https://dns.google/resolve?name=example.com&type=MX"
        states = []
        for _ in range(3):
            r = subprocess.run(["curl", "-s", "-o", "/dev/null", "-D", "-", url], capture_output=True, text=True,
                               timeout=60, env={"PATH": os.environ["PATH"], **env})
            states.append(next((ln.split(":", 1)[1].split(";")[0].strip() for ln in r.stdout.splitlines()
                                if ln.lower().startswith("x-source-cache:")), r.stdout[:200]))
        assert states == ["MISS", "HIT", "HIT"], states
        stats = httpx.get(f"http://{admin}/stats", timeout=5).json()
        assert stats["sources"]["doh"]["hits"] == 2
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            code = proc.wait(timeout=30)
        finally:
            log.close()
    serve_log = (tmp_path / "serve.log").read_text()
    assert code == 0, serve_log[-3000:]
    assert "Traceback" not in serve_log, serve_log[-3000:]
    assert "stopping" in serve_log

    # after a clean stop the hit counts are in the database
    data = json.loads(cli(cfg, "stats", "--json"))
    assert data["doh"]["entries"] == 1 and data["doh"]["hits"] == 2, data
