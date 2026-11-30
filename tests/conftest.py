"""Shared fixtures: a throw-away engagement and the deliberately vulnerable lab API."""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from m0nster import cli, config, scope, vault  # noqa: E402
from m0nster.paths import Eng  # noqa: E402

POS, PROT = "m0nPOSITIVE01", "m0nPROTECTED1"
PROXY_ENV = ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy")


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_port(port: int, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.3).close()
            return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"port {port} never opened")


@pytest.fixture(scope="session")
def lab():
    port = free_port()
    proc = subprocess.Popen([sys.executable, str(ROOT / "tests" / "lab_app.py"), "--port", str(port),
                             "--pos", POS, "--prot", PROT])
    try:
        wait_port(port)
        yield f"http://127.0.0.1:{port}"
    finally:
        proc.terminate()
        proc.wait(5)


@pytest.fixture
def eng(tmp_path, monkeypatch) -> Eng:
    """A fresh engagement: scope lock 127.0.0.1 in, 127.0.0.2 out; sessions alice / bob."""
    for k in PROXY_ENV:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.delenv("M0NSTER_ENGAGEMENT", raising=False)
    monkeypatch.setenv("M0NSTER_HOME", str(tmp_path / "home"))
    root = tmp_path / "eng"
    assert cli.main(["init", str(root), "--name", "pytest", "--program", "Lab", "--platform", "hackerone",
                     "--handle", "tester"]) == 0
    e = Eng(root)
    scope.confirm(e, config.load(e), ["127.0.0.1"], ["127.0.0.2"], "pytest", allow_private=True)
    vault.save(e, "alice", bearer="tA", role="user", tenant="A")
    vault.save(e, "bob", bearer="tB", role="user", tenant="B")
    return e


@pytest.fixture
def cfg(eng):
    return config.load(eng)


def run_env(eng: Eng) -> dict:
    env = {k: v for k, v in os.environ.items() if k not in PROXY_ENV}
    env["PYTHONPATH"] = str(ROOT)
    env["M0NSTER_ENGAGEMENT"] = str(eng.root)
    return env
