"""The scope lock is the first wall of the cage: every rule here is enforced before a socket opens."""
from __future__ import annotations

import json

from m0nster import config, scope


def decide(eng, target, **kw):
    return scope.decide(eng, config.load(eng), target, **kw)


def test_in_scope_ip_is_allowed(eng):
    d = decide(eng, "http://127.0.0.1:8999/api/notes/1")
    assert d.allowed and d.layer == "scope"


def test_out_of_scope_beats_everything(eng):
    d = decide(eng, "http://127.0.0.2:8999/")
    assert not d.allowed and "OUT OF SCOPE" in d.reason


def test_unlisted_host_is_refused(eng):
    d = decide(eng, "https://example.com/")
    assert not d.allowed and d.reason == "not in the confirmed scope lock"


def test_cloud_metadata_is_never_a_target(eng):
    for t in ("http://169.254.169.254/latest/meta-data/", "http://100.100.100.200/"):
        d = decide(eng, t)
        assert not d.allowed and "metadata" in d.reason


def test_control_plane_is_never_a_target(eng):
    cfg = config.load(eng)
    for port in (cfg["gate"]["http_port"], cfg["gate"]["socks_port"], cfg["dashboard"]["port"]):
        d = decide(eng, f"http://127.0.0.1:{port}/")
        assert not d.allowed and "control plane" in d.reason
    assert not decide(eng, f"http://localhost:{cfg['dashboard']['port']}/").allowed


def test_no_lock_means_nothing_is_allowed(eng):
    eng.lock.unlink()
    assert not decide(eng, "http://127.0.0.1:8999/").allowed


def test_tampered_lock_is_rejected(eng):
    body = json.loads(eng.lock.read_text())
    body["in_scope"].append({"type": "domain", "value": "evil.example"})
    eng.lock.write_text(json.dumps(body))
    assert scope.load_lock(eng, config.load(eng)) is None
    assert not decide(eng, "http://evil.example/").allowed


def test_wildcards_and_deny_precedence(eng):
    scope.confirm(eng, config.load(eng), ["*.acme.test", "api.partner.test"], ["admin.acme.test"], "pytest")
    assert decide(eng, "https://app.acme.test/", resolve=False).allowed
    assert not decide(eng, "https://acme.test/", resolve=False).allowed            # apex is not covered by *.
    assert not decide(eng, "https://admin.acme.test/x", resolve=False).allowed     # deny wins
    assert decide(eng, "https://api.partner.test/v1", resolve=False).allowed


def test_private_address_needs_explicit_listing(eng):
    scope.confirm(eng, config.load(eng), ["*.corp.test"], [], "pytest")
    d = decide(eng, "http://10.0.0.5/")
    assert not d.allowed


def test_brief_parser_marks_sections_and_flags():
    brief = """In scope
    *.example.com
    https://api.example.com/v2
    Out of scope
    blog.example.com
    """
    draft = scope.parse_brief(brief)
    by = {c["value"]: c for c in draft["candidates"]}
    assert by["*.example.com"]["guess"] == "in"
    assert by["blog.example.com"]["guess"] == "out"
    assert draft["parser_reliable"] is False


def test_hackerone_csv_import():
    csv_text = ("identifier,asset_type,eligible_for_submission,instruction\n"
                "*.shop.test,WILDCARD,true,main\nstatus.shop.test,URL,false,third party\ncom.shop.app,GOOGLE_PLAY_APP_ID,true,\n")
    draft = scope.import_h1_csv(csv_text)
    by = {c["value"]: c for c in draft["candidates"]}
    assert by["*.shop.test"]["guess"] == "in"
    assert by["status.shop.test"]["guess"] == "out"
    assert by["com.shop.app"]["guess"] == "exclude"


def test_wildcard_inside_a_name_is_enforced():
    # Coinbase lists status.*.coinbase.com out of scope while *.coinbase.com is in scope
    from m0nster.scope import infer_rule, split_target
    out = infer_rule("status.*.coinbase.com")
    inn = infer_rule("*.coinbase.com")

    def hit(rule, url):
        sc, host, port, path = split_target(url)
        return rule.matches(sc, host, port, path, tunnel=False)

    assert hit(out, "https://status.eu.coinbase.com/") and hit(out, "https://status.a.b.coinbase.com/x")
    assert not hit(out, "https://status.coinbase.com/") and not hit(out, "https://www.coinbase.com/")
    assert not hit(out, "https://evilstatus.eu.coinbase.com/") and not hit(out, "https://status.eu.coinbase.com.evil.com/")
    assert hit(inn, "https://api.coinbase.com/") and not hit(inn, "https://coinbase.com.evil.com/")
