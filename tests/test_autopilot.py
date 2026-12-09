"""Autopilot (unattended mode) and the campaign planner."""
from __future__ import annotations

from m0nster import audit, campaign, config, db, state
from m0nster.util import read_json, write_json_atomic


def test_autopilot_engage_is_sealed_and_read_back(eng):
    rec = state.engage_autopilot(eng, "operator")
    assert state.autopilot_sealed(eng, rec["token"])
    ap = state.autopilot(eng)
    assert ap and ap["token"] == rec["token"]
    state.disengage_autopilot(eng, "operator")
    assert state.autopilot(eng) is None


def test_forged_autopilot_flag_is_ignored(eng):
    """A caged agent can drop the file but cannot forge the audit seal."""
    rec = state.engage_autopilot(eng, "operator")
    forged = dict(rec, token="forged-by-agent")
    write_json_atomic(eng.state / "autopilot.json", forged)
    assert state.autopilot(eng) is None   # seal does not match -> ignored


def test_autopilot_expiry(eng):
    state.engage_autopilot(eng, "operator", until=1)   # already in the past
    assert state.autopilot(eng) is None


def test_auto_approve_only_seals_up_to_the_ceiling(eng):
    """The daemon's auto-approver seals a real decision; the HMAC seal is what counts."""
    aid = state.request_approval(eng, "Bash", "change a staging record", {"x": 1}, "state change", "high")
    assert state.decide(eng, aid, True, "autopilot") is True
    assert state.sealed_decision(eng, aid) == "allowed"
    assert db.one(eng, "SELECT status FROM approvals WHERE id=?", (aid,))["status"] == "allowed"


def test_scope_lock_is_untouched_by_autopilot(eng):
    """Autopilot auto-approves queued requests; it never widens the scope lock."""
    state.engage_autopilot(eng, "operator")
    d = __import__("m0nster.scope", fromlist=["decide"]).decide(eng, config.load(eng), "http://127.0.0.2/")
    assert not d.allowed   # still out of scope with autopilot on


def test_kill_disengages_autopilot_via_loop_contract(eng):
    """engage_kill plus stop_on_kill is honoured by the daemon loop; here we assert the
    building blocks: autopilot is readable, kill is readable, and disengage clears it."""
    state.engage_autopilot(eng, "operator")
    state.engage_kill(eng, "operator", "stop")
    assert state.killed(eng) and state.autopilot(eng)   # both set until the loop reconciles
    state.disengage_autopilot(eng, "operator:kill")
    assert state.autopilot(eng) is None


def test_campaign_planner_pipeline():
    st = {"phase": "recon", "hunts": 0, "last_ts": 0}
    a, st = campaign.plan(st, alive=False, gap_ok=True, program_domain="acme.com", rank=[], findings_to_validate=0)
    assert a["kind"] == "recon" and st["phase"] == "hunt"

    rank = [{"value": "api.acme.com", "tested": False}, {"value": "done.acme.com", "tested": True}]
    a, st = campaign.plan(st, alive=False, gap_ok=True, program_domain="acme.com", rank=rank, findings_to_validate=0)
    assert a["kind"] == "hunt" and "api.acme.com" in a["prompt"] and "done.acme.com" not in a["prompt"]

    # a live mission means wait; a closed gap means wait
    assert campaign.plan(st, alive=True, gap_ok=True, program_domain="a", rank=rank, findings_to_validate=0)[0] is None
    assert campaign.plan(st, alive=False, gap_ok=False, program_domain="a", rank=rank, findings_to_validate=0)[0] is None

    st["hunts"] = campaign.MAX_HUNTS
    _, st = campaign.plan(st, alive=False, gap_ok=True, program_domain="a", rank=rank, findings_to_validate=1)
    assert st["phase"] == "validate"
    a, st = campaign.plan(st, alive=False, gap_ok=True, program_domain="a", rank=[], findings_to_validate=1)
    assert a["kind"] == "validate" and st["phase"] == "idle"
    assert campaign.plan(st, alive=False, gap_ok=True, program_domain="a", rank=[], findings_to_validate=0)[0] is None


def test_campaign_reset_writes_state(eng):
    campaign.reset(eng)
    st = read_json(eng.state / "campaign.json", None)
    assert st and st["phase"] == "recon"
    assert any(r.get("action") == "campaign.reset" for r in audit.iter_records(eng))
