"""End to end against the lab API: verdicts are decided by code from recorded responses."""
from __future__ import annotations

from conftest import POS, PROT

from m0nster import evidence, experiments, findings, gate, ledger


def triad(eng, lab, kind):
    return experiments.run(eng, "triad", {
        "thesis": f"{kind} endpoint leaks other tenants' notes", "pos_marker": POS, "prot_marker": PROT,
        "positive": {"url": f"{lab}/api/{kind}/1", "session": "alice"},
        "negative": {"url": f"{lab}/api/{kind}/999", "session": "alice"},
        "test": {"url": f"{lab}/api/{kind}/2", "session": "alice"}})


def test_idor_triad_confirms_and_is_sealed(eng, lab):
    v = triad(eng, lab, "notes")
    assert v["verdict"] == "CONFIRMED" and v["reason_code"] == "protected-marker-returned"
    assert v["sealed"] == 1
    assert [leg["name"] for leg in v["legs"]] == ["positive", "negative", "test"]


def test_correct_authz_is_disproven_and_closed(eng, lab):
    v = triad(eng, lab, "secure")
    assert v["verdict"] == "DISPROVEN"
    assert any(e["verdict"] == "DISPROVEN" for e in ledger.list_(eng))


def test_broken_positive_control_is_unresolved(eng, lab):
    v = experiments.run(eng, "triad", {
        "thesis": "positive control without a session", "pos_marker": POS, "prot_marker": PROT,
        "positive": {"url": f"{lab}/api/notes/1"},           # no session: 401, the control cannot work
        "negative": {"url": f"{lab}/api/notes/999", "session": "alice"},
        "test": {"url": f"{lab}/api/notes/2", "session": "alice"}})
    assert v["verdict"] == "UNRESOLVED" and v["reason_code"] == "positive-control-failed"


def test_ssti_needs_two_independent_evaluations(eng, lab):
    v = experiments.run(eng, "ssti", {"url": f"{lab}/calc?expr=x", "param": "expr"})
    assert v["verdict"] == "CONFIRMED"


def test_reflection_is_mapped_never_confirmed(eng, lab):
    v = experiments.run(eng, "xss-reflect", {"url": f"{lab}/search?q=x", "param": "q"})
    assert v["verdict"] == "MAPPED"


def test_out_of_scope_leg_is_blocked_and_recorded(eng, lab):
    g = gate.get_gate(eng)
    res = g.probe("GET", "http://127.0.0.2:9/", actor="pytest")
    assert res["op"]["status"] is None and "OUT OF SCOPE" in (res["op"]["error"] or "")


def test_session_secrets_never_reach_the_evidence(eng, lab):
    g = gate.get_gate(eng)
    res = g.probe("GET", f"{lab}/api/notes/1", session="alice", actor="pytest")
    op = evidence.get(eng, res["op"]["id"], with_bodies=True)
    sent = dict((k.lower(), v) for k, v in op["req_headers"])
    assert "tA" not in sent.get("authorization", "") and "{{session:alice}}" in sent.get("authorization", "")


def test_evidence_store_verifies(eng, lab):
    triad(eng, lab, "notes")
    v = evidence.verify(eng)
    assert v["ok"] and v["unsealed_count"] == 0 and not v["tampered"]


def test_finding_needs_a_sealed_confirmed_verdict(eng, lab):
    weak = findings.create(eng, title="maybe IDOR", bug_class="authz-idor", target="127.0.0.1",
                           endpoint=f"{lab}/api/secure/2")
    assert weak["status"] == "candidate"
    v = triad(eng, lab, "notes")
    strong = findings.create(eng, title="IDOR on notes", bug_class="authz-idor", target="127.0.0.1",
                             endpoint=f"{lab}/api/notes/2", verdict_ids=[v["id"]])
    assert strong["status"] == "confirmed"
    try:
        findings.set_status(eng, strong["id"], "ready", "agent")
        moved = True
    except PermissionError:
        moved = False
    assert not moved, "ready needs a human sign-off sealed in the audit chain"


def test_duplicates_are_caught_by_root_cause(eng, lab):
    a = findings.create(eng, title="IDOR one", bug_class="authz-idor", target="127.0.0.1", endpoint=f"{lab}/api/notes/2")
    b = findings.create(eng, title="IDOR two", bug_class="authz-idor", target="127.0.0.1", endpoint=f"{lab}/api/notes/7")
    assert "id" in a and b.get("duplicate_of") == a["id"]
