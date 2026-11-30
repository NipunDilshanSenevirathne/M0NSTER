"""The running daemon: the gate proxy (HTTP + SOCKS5), the agent API and the dashboard's front door."""
from __future__ import annotations

import http.client
import json
import socket
import struct
import subprocess
import sys
import time

import pytest
from conftest import ROOT, run_env

from m0nster import config, db
from m0nster.web import dashboard_token


@pytest.fixture
def daemon(eng):
    env = run_env(eng)
    subprocess.run([sys.executable, "-m", "m0nster", "--dir", str(eng.root), "up"], env=env, cwd=str(ROOT),
                   check=True, capture_output=True, timeout=60)
    cfg = config.load(eng)
    deadline = time.time() + 20
    while time.time() < deadline:
        try:
            socket.create_connection(("127.0.0.1", cfg["dashboard"]["port"]), timeout=0.3).close()
            break
        except OSError:
            time.sleep(0.2)
    yield cfg
    subprocess.run([sys.executable, "-m", "m0nster", "--dir", str(eng.root), "down"], env=env, cwd=str(ROOT),
                   capture_output=True, timeout=60)


def proxy_get(cfg, url):
    c = http.client.HTTPConnection("127.0.0.1", cfg["gate"]["http_port"], timeout=20)
    c.request("GET", url)
    r = c.getresponse()
    return r.status, dict(r.getheaders()), r.read()


def test_proxy_forwards_in_scope_and_records(eng, lab, daemon):
    before = db.scalar(eng, "SELECT COUNT(*) FROM ops")
    status, _, body = proxy_get(daemon, f"{lab}/search?q=hello")
    assert status == 200 and b"hello" in body
    assert db.scalar(eng, "SELECT COUNT(*) FROM ops") == before + 1


def test_proxy_refuses_out_of_scope(daemon):
    status, headers, body = proxy_get(daemon, "http://127.0.0.2:9/")
    assert status == 403 and "X-M0NSTER-Blocked" in headers
    assert "OUT OF SCOPE" in json.loads(body)["reason"]


def test_proxy_refuses_its_own_control_plane(daemon):
    status, _, _ = proxy_get(daemon, f"http://127.0.0.1:{daemon['dashboard']['port']}/api/overview")
    assert status == 403


def test_socks5_refuses_out_of_scope(daemon):
    s = socket.create_connection(("127.0.0.1", daemon["gate"]["socks_port"]), timeout=10)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.2") + struct.pack("!H", 80))
    reply = s.recv(10)
    s.close()
    assert reply[1] == 0x02, "connection not allowed by ruleset"


def dash(cfg, path, method="GET", headers=None, body=None):
    c = http.client.HTTPConnection("127.0.0.1", cfg["dashboard"]["port"], timeout=20)
    h = {"Host": f"127.0.0.1:{cfg['dashboard']['port']}"}
    h.update(headers or {})
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    return r.status, dict(r.getheaders()), r.read()


def test_dashboard_requires_the_token(eng, daemon):
    assert dash(daemon, "/api/overview")[0] == 401
    tok = dashboard_token(eng)
    status, _, body = dash(daemon, "/api/overview", headers={"Authorization": f"Bearer {tok}"})
    assert status == 200 and json.loads(body)["lock"]


def test_dashboard_rejects_foreign_hosts_and_cross_origin_writes(eng, daemon):
    tok = dashboard_token(eng)
    assert dash(daemon, "/api/overview", headers={"Host": "evil.test", "Authorization": f"Bearer {tok}"})[0] == 421
    status, _, _ = dash(daemon, "/api/kill", "POST", {"Authorization": f"Bearer {tok}", "Content-Type": "application/json"}, "{}")
    assert status == 403                                       # no X-M0N header
    status, _, _ = dash(daemon, "/api/kill", "POST", {"Authorization": f"Bearer {tok}", "X-M0N": "1",
                                                      "Origin": "http://evil.test"}, "{}")
    assert status == 403


def test_dashboard_static_assets_and_headers(daemon):
    status, headers, _ = dash(daemon, "/static/app.js")
    assert status == 200 and headers["Content-Type"].startswith("application/javascript")
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    status, headers, _ = dash(daemon, "/static/fonts/inter-latin.woff2")
    assert status == 200 and headers["Content-Type"] == "font/woff2"
    status, headers, body = dash(daemon, "/static/brand/emblem-256.webp")
    assert status == 200 and headers["Content-Type"] == "image/webp" and body[:4] == b"RIFF"
    status, headers, _ = dash(daemon, "/static/icons.js")
    assert status == 200 and headers["Content-Type"].startswith("application/javascript")
    assert dash(daemon, "/static/../web.py")[0] == 404


def test_login_page_and_reports_render(daemon):
    status, headers, body = dash(daemon, "/")
    assert status == 200 and b"Dashboard token" in body and b"authorised" in body
    assert headers["Content-Type"].startswith("text/html")


def test_markdown_tables_render_in_html_reports():
    from m0nster import report
    out = report.md_to_html("# T\n| a | b |\n|---|---|\n| 1 | <x> |\n- one\n- two")
    assert "<th>a</th>" in out and "<td>&lt;x&gt;</td>" in out and out.count("<ul>") == 1


def test_browser_cannot_loosen_dangerous_rules(eng, daemon):
    tok = dashboard_token(eng)
    hdr = {"Authorization": f"Bearer {tok}", "X-M0N": "1", "Content-Type": "application/json"}
    for path, value in (("rules.allow_dos", True), ("rules.allow_brute_force", True), ("claude.binary", "/bin/sh"),
                        ("osint_allow", ["*"]), ("dashboard.allowed_hosts", ["evil.test"])):
        status, _, _ = dash(daemon, "/api/config", "POST", hdr, json.dumps({"path": path, "value": value}))
        assert status == 403, path
    status, _, _ = dash(daemon, "/api/config", "POST", hdr, json.dumps({"path": "noise_profile", "value": "quiet"}))
    assert status == 200 and config.load(eng)["noise_profile"] == "quiet"
