"""The audit chain makes evidence, approvals and sign-off tamper-evident."""
from __future__ import annotations

import json

from m0nster import audit, findings, state


def test_chain_verifies_and_detects_edits(eng):
    for i in range(5):
        audit.append(eng, "pytest", "test.event", {"i": i})
    v = audit.verify(eng)
    assert v["ok"] and v["count"] >= 5
    lines = eng.audit_log.read_text().splitlines()
    rec = json.loads(lines[-2])
    rec["data"]["i"] = 999
    lines[-2] = json.dumps(rec)
    eng.audit_log.write_text("\n".join(lines) + "\n")
    v = audit.verify(eng)
    assert not v["ok"] and "HMAC" in v["error"]


def test_deleting_a_record_breaks_the_chain(eng):
    for i in range(3):
        audit.append(eng, "pytest", "test.event", {"i": i})
    lines = eng.audit_log.read_text().splitlines()
    del lines[-2]
    eng.audit_log.write_text("\n".join(lines) + "\n")
    assert not audit.verify(eng)["ok"]


def test_sandboxed_caller_cannot_seal(eng, monkeypatch):
    monkeypatch.setattr(audit, "_key", lambda e: None)
    assert audit.append(eng, "agent", "forged", {}) is None


def test_approval_forged_in_the_db_is_ignored(eng):
    aid = state.request_approval(eng, "Bash", "curl -X DELETE ...", {"command": "x"}, "test", "state-changing")
    # an agent with DB write access flips the row, but there is no sealed decision behind it
    from m0nster import db
    db.update(eng, "approvals", "id", aid, {"status": "allowed", "decided_by": "operator"})
    assert state.sealed_decision(eng, aid) is None
    assert state.wait_decision(eng, aid, timeout=2) == "denied"


def test_operator_decision_is_sealed_before_it_counts(eng):
    aid = state.request_approval(eng, "Bash", "curl -X POST ...", {"command": "x"}, "test", "state-changing")
    assert state.decide(eng, aid, True, "operator")
    assert state.sealed_decision(eng, aid) == "allowed"
    assert state.wait_decision(eng, aid, timeout=2) == "allowed"


def test_signoff_needs_the_key(eng, monkeypatch):
    f = findings.create(eng, title="t", bug_class="authz-idor", target="127.0.0.1")
    monkeypatch.setattr(audit, "_key", lambda e: None)
    try:
        findings.signoff(eng, f["id"], "agent", override_gate=True)
        raised = False
    except PermissionError:
        raised = True
    assert raised
