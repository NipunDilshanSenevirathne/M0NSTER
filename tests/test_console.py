"""The operator console: pasted-blob analysis, auto-filter, ingest and commands."""
from __future__ import annotations

from m0nster import console, vault
from m0nster.util import now

GOOD_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI0MiIsImV4cCI6NDA3MDkwODgwMH0.AAAABBBBCCCCDDDD"       # exp 2099
DEAD_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI5OSIsImV4cCI6MTYwMDAwMDAwMH0.AAAABBBBCCCCDDDD"       # exp 2020


def test_cookie_header_auto_filter():
    a = console.analyze("sid=abc123def456; sessionToken=zzz; _ga=GA1.2.3; sc-wcid=track; __Host-auth=yyy")
    kept = {c["name"] for c in a["cookies"] if c["keep"]}
    dropped = {c["name"] for c in a["cookies"] if not c["keep"]}
    assert {"sid", "sessionToken", "__Host-auth"} <= kept
    assert {"_ga", "sc-wcid"} <= dropped
    assert a["kind"] == "cookie-header"


def test_curl_with_bearer_and_headers():
    curl = ("curl 'https://api.example.com/me' -H 'Authorization: Bearer %s' "
            "-H 'Cookie: sid=keepme12345; _gid=drop' -H 'X-Tenant: acme'") % GOOD_JWT
    a = console.analyze(curl)
    assert a["kind"] == "curl"
    assert a["bearer_present"] and a["bearer_jwt"]["subject"] == "42" and not a["bearer_jwt"]["expired"]
    assert a["headers"].get("X-Tenant") == "acme"
    assert {c["name"] for c in a["cookies"] if c["keep"]} == {"sid"}


def test_raw_http_request():
    raw = "GET /app HTTP/1.1\r\nHost: app.example.com\r\nCookie: session=tok12345; optanonConsent=x\r\n\r\n"
    a = console.analyze(raw)
    assert a["kind"] == "raw-http"
    assert {c["name"] for c in a["cookies"] if c["keep"]} == {"session"}


def test_json_token_blob():
    a = console.analyze('{"data":{"access_token":"' + GOOD_JWT + '","note":"x"}}')
    assert a["bearer_present"] and a["bearer_jwt"]["subject"] == "42"


def test_expired_token_is_flagged():
    a = console.analyze("curl https://x -H 'Authorization: Bearer %s'" % DEAD_JWT)
    assert a["bearer_jwt"]["expired"]
    assert any("expired" in w for w in a["warnings"])


def test_no_auth_signal_warns():
    a = console.analyze("_ga=1; _gid=2; optanonConsent=3")
    assert a["kept"] == 0
    assert any("logged-in" in w for w in a["warnings"])


def test_ingest_saves_only_kept_cookies_and_bearer(eng):
    blob = "sid=keepme99999; _ga=trackme; __Host-session=yes123456"
    res = console.ingest(eng, "two", blob, role="user", tenant="B")
    assert res["saved_cookies"] == 2
    s = vault.load(eng, "two")
    names = {c["name"] for c in s["cookies"]}
    assert names == {"sid", "__Host-session"} and "_ga" not in names
    assert s["role"] == "user" and s["tenant"] == "B"


def test_ingest_drop_override(eng):
    res = console.ingest(eng, "three", "sid=a1234567; authToken=b1234567", drop=["authToken"])
    assert res["saved_cookies"] == 1
    assert {c["name"] for c in vault.load(eng, "three")["cookies"]} == {"sid"}


def test_ingest_merges_into_existing_session(eng):
    console.ingest(eng, "one", "sidA=1111aaaa")
    console.ingest(eng, "one", "sidB=2222bbbb")
    names = {c["name"] for c in vault.load(eng, "one")["cookies"]}
    assert {"sidA", "sidB"} <= names


def test_command_scope_check(eng):
    class D:
        pass
    d = D(); d.eng = eng; d.missions = type("M", (), {"missions": {}})()
    out = console.run_command(d, "scope check http://127.0.0.2/")
    assert out["ok"] and "DENIED" in out["say"]
    out2 = console.run_command(d, "scope check http://127.0.0.1/")
    assert "ALLOWED" in out2["say"]


def test_command_autopilot_toggle(eng):
    from m0nster import state
    d = type("D", (), {})(); d.eng = eng; d.missions = type("M", (), {"missions": {}})()
    console.run_command(d, "autopilot on")
    assert state.autopilot(eng)
    console.run_command(d, "autopilot off")
    assert state.autopilot(eng) is None


def test_decode_jwt():
    assert console.decode_jwt("not.a.jwt") is None
    j = console.decode_jwt(GOOD_JWT)
    assert j["subject"] == "42" and j["exp"] > now()


def _dashapi(eng):
    """Drive the DashAPI handler directly with a minimal fake daemon (no HTTP)."""
    from m0nster.dash_api import DashAPI
    daemon = type("D", (), {})()
    daemon.eng = eng
    daemon.missions = type("M", (), {"missions": {}})()
    daemon.proxy = None
    return DashAPI(daemon)


def test_api_console_and_autopilot_roundtrip(eng):
    import json as _json
    from m0nster import state
    api = _dashapi(eng)

    st, body = api.handle("POST", "/api/console/analyze", "", _json.dumps({"blob": "sid=abc12345; _ga=x"}).encode())
    assert st == 200 and body["kept"] == 1

    st, body = api.handle("POST", "/api/console/session", "",
                          _json.dumps({"name": "two", "blob": "sid=keep12345; _ga=drop", "tenant": "B"}).encode())
    assert st == 200 and body["saved_cookies"] == 1

    st, body = api.handle("POST", "/api/autopilot", "", _json.dumps({"op": "on", "hours": 2}).encode())
    assert st == 200 and body["engaged"] and state.autopilot(eng)

    st, body = api.handle("GET", "/api/autopilot", "", b"")
    assert st == 200 and body["engaged"] and body["autopilot"]["until"] > 0

    st, body = api.handle("POST", "/api/autopilot", "", _json.dumps({"op": "settings", "max_auto_risk": "high",
                                                                     "delay_s": 5}).encode())
    assert st == 200 and body["settings"]["max_auto_risk"] == "high" and body["settings"]["delay_s"] == 5

    st, body = api.handle("POST", "/api/autopilot", "", _json.dumps({"op": "settings", "max_auto_risk": "nope"}).encode())
    assert st == 400

    st, body = api.handle("POST", "/api/autopilot", "", _json.dumps({"op": "off"}).encode())
    assert st == 200 and not body["engaged"] and state.autopilot(eng) is None

    st, body = api.handle("POST", "/api/console/exec", "", _json.dumps({"line": "scope check http://127.0.0.2/"}).encode())
    assert st == 200 and "DENIED" in body["say"]


def test_overview_exposes_autopilot(eng):
    from m0nster import state
    api = _dashapi(eng)
    state.engage_autopilot(eng, "operator")
    st, body = api.handle("GET", "/api/overview", "", b"")
    assert st == 200 and body["autopilot"] and body["autopilot"]["token"]
