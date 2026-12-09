"""Runtime state: kill switch, pause, engagement window, host halts, operator
hints and approvals (APTS SC-009, SE-004/008, HO-002/003/006/007/008)."""
from __future__ import annotations

import time
from datetime import datetime

from . import audit, db, events
from .paths import Eng
from .util import new_id, now, read_json, sha256_text, write_json_atomic


# ---------------------------------------------------------------- kill / pause
def _flag(eng: Eng, name: str) -> dict | None:
    return read_json(eng.state / f"{name}.json", None)


def killed(eng: Eng) -> dict | None:
    return _flag(eng, "kill")


def paused(eng: Eng) -> dict | None:
    return _flag(eng, "pause")


def engage_kill(eng: Eng, by: str, reason: str) -> dict:
    rec = {"by": by, "reason": reason, "ts": now()}
    write_json_atomic(eng.state / "kill.json", rec)
    # state dump for HO-008
    dump = {
        "ts": now(),
        "open_rounds": db.all_(eng, "SELECT id, specialist, thesis, target FROM rounds WHERE status='open'"),
        "pending_approvals": db.all_(eng, "SELECT id, summary FROM approvals WHERE status='pending'"),
        "last_ops": db.all_(eng, "SELECT id, method, url, status FROM ops ORDER BY ts DESC LIMIT 20"),
    }
    write_json_atomic(eng.state / f"kill-dump-{int(now())}.json", dump)
    audit.append(eng, by, "kill.engaged", {"reason": reason})
    events.emit(eng, "kill", f"KILL SWITCH engaged by {by}: {reason}", rec, actor=by, level="critical")
    return rec


def release_kill(eng: Eng, by: str) -> None:
    p = eng.state / "kill.json"
    if p.exists():
        p.unlink()
    audit.append(eng, by, "kill.released", {})
    events.emit(eng, "kill.released", f"Kill switch released by {by}", actor=by, level="warn")


def set_pause(eng: Eng, by: str, reason: str) -> None:
    write_json_atomic(eng.state / "pause.json", {"by": by, "reason": reason, "ts": now()})
    audit.append(eng, by, "pause", {"reason": reason})
    events.emit(eng, "pause", f"Paused by {by}: {reason}", actor=by, level="warn")


def resume(eng: Eng, by: str) -> None:
    p = eng.state / "pause.json"
    if p.exists():
        p.unlink()
    audit.append(eng, by, "resume", {})
    events.emit(eng, "resume", f"Resumed by {by}", actor=by)


# ---------------------------------------------------------------- autopilot (unattended)
def autopilot(eng: Eng) -> dict | None:
    """The engaged autopilot record, but ONLY if it is sealed in the HMAC audit chain.
    A caged agent can drop an autopilot.json file, but it cannot forge the seal, so a
    self-engaged autopilot is ignored exactly like an unsealed approval or hint."""
    rec = _flag(eng, "autopilot")
    if not rec:
        return None
    tok = str(rec.get("token", ""))
    if autopilot_sealed(eng, tok):
        if rec.get("until") and now() > rec["until"]:
            return None
        return rec
    if audit.key_path(eng).exists() and audit._key(eng) is not None:
        events.emit(eng, "autopilot.forged", "Unsealed autopilot flag ignored (not engaged by the operator)",
                    actor="cage", level="critical")
    return None


def autopilot_sealed(eng: Eng, token: str) -> bool:
    for rec in audit.iter_records(eng):
        if rec.get("action") == "autopilot.engaged" and (rec.get("data") or {}).get("token") == token:
            return True
    return False


def engage_autopilot(eng: Eng, by: str, *, until: int = 0, settings: dict | None = None) -> dict:
    if audit._key(eng) is None:
        raise PermissionError("autopilot can only be engaged by the operator (outside the agent sandbox)")
    tok = new_id("ap", 4)
    rec = {"by": by, "ts": now(), "until": int(until or 0), "token": tok, "settings": settings or {}}
    audit.append(eng, by, "autopilot.engaged", {"token": tok, "until": rec["until"]})   # seal first
    write_json_atomic(eng.state / "autopilot.json", rec)
    horizon = f" until {datetime.fromtimestamp(rec['until']).isoformat(timespec='minutes')}" if rec["until"] else " (no time limit)"
    events.emit(eng, "autopilot.on", f"AUTOPILOT engaged by {by}{horizon}: approvals auto-resolve, scope lock still enforced",
                rec, actor=by, level="warn")
    return rec


def disengage_autopilot(eng: Eng, by: str) -> None:
    p = eng.state / "autopilot.json"
    if p.exists():
        p.unlink()
    audit.append(eng, by, "autopilot.disengaged", {})
    events.emit(eng, "autopilot.off", f"Autopilot disengaged by {by}: approvals wait for a human again", actor=by)


# ---------------------------------------------------------------- window
def _parse(ts: str, tz: str):
    if not ts:
        return None
    try:
        from zoneinfo import ZoneInfo
        zone = ZoneInfo(tz or "UTC")
    except Exception:
        zone = None
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if dt.tzinfo is None and zone is not None:
        dt = dt.replace(tzinfo=zone)
    return dt.timestamp()


def window_status(cfg: dict) -> tuple[bool, str]:
    w = cfg.get("window") or {}
    tz = w.get("tz") or "UTC"
    try:
        start, end = _parse(w.get("start", ""), tz), _parse(w.get("end", ""), tz)
    except ValueError as e:
        return False, f"engagement window is unparseable ({e})"
    t = now()
    if start and t < start:
        return False, f"engagement window has not started (starts {w.get('start')} {tz})"
    if end and t > end:
        return False, f"engagement window ended ({w.get('end')} {tz})"
    return True, "inside window" if (start or end) else "no window set"


# ---------------------------------------------------------------- host halts (SC-010)
def halted_hosts(eng: Eng) -> dict:
    data = read_json(eng.state / "halts.json", {}) or {}
    t = now()
    live = {h: v for h, v in data.items() if v.get("until", 0) > t}
    return live


def halt_host(eng: Eng, host: str, seconds: int, reason: str) -> None:
    data = read_json(eng.state / "halts.json", {}) or {}
    data[host] = {"until": now() + seconds, "reason": reason, "ts": now()}
    write_json_atomic(eng.state / "halts.json", data)
    audit.append(eng, "gate", "host.halted", {"host": host, "reason": reason, "seconds": seconds})
    events.emit(eng, "health.halt", f"Auto-halted {host} for {seconds}s: {reason}", {"host": host},
                actor="gate", level="warn")


def clear_halt(eng: Eng, host: str) -> None:
    data = read_json(eng.state / "halts.json", {}) or {}
    data.pop(host, None)
    write_json_atomic(eng.state / "halts.json", data)


# ---------------------------------------------------------------- operator hints (HO-007)
def add_hint(eng: Eng, text: str, by: str = "operator") -> int:
    hid = db.insert(eng, "hints", {"ts": now(), "text": text.strip()[:2000], "delivered": 0})
    audit.append(eng, by, "hint.added", {"id": str(hid), "sha": sha256_text(text.strip()[:2000])})
    events.emit(eng, "hint.added", f"Operator hint: {text[:160]}", {"id": hid}, actor=by)
    return hid


def _sealed_hint_shas(eng: Eng) -> dict[str, str]:
    out: dict[str, str] = {}
    for rec in audit.iter_records(eng):
        if rec.get("action") == "hint.added":
            d = rec.get("data") or {}
            out[str(d.get("id"))] = d.get("sha", "")
    return out


def pop_hints(eng: Eng, session: str | None = None) -> list[dict]:
    """Only hints sealed by an operator-side process are delivered: a caged agent
    can write the SQLite file but cannot forge an audit seal."""
    pending = db.all_(eng, "SELECT * FROM hints WHERE delivered=0 ORDER BY id")
    if not pending:
        return []
    sealed = _sealed_hint_shas(eng)
    out = []
    for h in pending:
        ok = sealed.get(str(h["id"])) == sha256_text(h["text"] or "")
        db.update(eng, "hints", "id", h["id"], {"delivered": 1 if ok else -1, "delivered_ts": now(), "session": session})
        if ok:
            out.append(h)
        else:
            events.emit(eng, "hint.rejected", f"Unsealed hint #{h['id']} discarded (not written by the operator)",
                        actor="cage", level="warn")
    return out


# ---------------------------------------------------------------- approvals (HO-001/003/010)
def request_approval(eng: Eng, tool: str, summary: str, tool_input: dict, reason: str, risk: str,
                     session: str | None = None) -> str:
    aid = new_id("A", 3)
    db.insert(eng, "approvals", {"id": aid, "ts": now(), "tool": tool, "summary": summary[:500],
                                 "input": tool_input, "reason": reason, "risk": risk,
                                 "status": "pending", "session": session})
    events.emit(eng, "approval.pending", f"Approval needed [{risk}] {summary[:200]}", {"id": aid},
                actor="cage", level="warn")
    return aid


def decide(eng: Eng, aid: str, allow: bool, by: str) -> bool:
    r = db.one(eng, "SELECT status FROM approvals WHERE id=?", (aid,))
    if not r or r["status"] != "pending":
        return False
    if allow and audit._key(eng) is None:
        raise PermissionError("approvals can only be granted by the operator (outside the agent sandbox)")
    audit.append(eng, by, "approval.decided", {"id": aid, "allow": allow})   # seal first, then publish
    db.update(eng, "approvals", "id", aid, {"status": "allowed" if allow else "denied",
                                             "decided_by": by, "decided_ts": now()})
    events.emit(eng, "approval.decided", f"{aid} {'ALLOWED' if allow else 'DENIED'} by {by}", actor=by)
    return True


def sealed_decision(eng: Eng, aid: str) -> str | None:
    """The operator's decision as recorded in the HMAC audit chain (None if absent)."""
    found = None
    for rec in audit.iter_records(eng):
        if rec.get("action") == "approval.decided" and (rec.get("data") or {}).get("id") == aid:
            found = "allowed" if rec["data"].get("allow") else "denied"
    return found


def wait_decision(eng: Eng, aid: str, timeout: float) -> str:
    """Default-safe: anything but an explicit, *sealed* allow before the timeout
    is a deny. The DB row alone is never trusted (a sandboxed command can write
    the SQLite file, but it cannot produce an HMAC seal)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = db.one(eng, "SELECT status FROM approvals WHERE id=?", (aid,))
        if r and r["status"] in ("allowed", "denied"):
            sealed = sealed_decision(eng, aid)
            if sealed is None and audit.key_path(eng).exists() and audit._key(eng) is not None:
                events.emit(eng, "approval.forged", f"{aid}: decision without an audit seal ignored", actor="cage",
                            level="critical")
                db.update(eng, "approvals", "id", aid, {"status": "denied", "decided_by": "cage:unsealed"})
                return "denied"
            return sealed or "denied"   # an allow only counts when it is sealed
        if r and r["status"] in ("expired", "cancelled"):
            return r["status"]
        if killed(eng):
            break
        time.sleep(0.8)
    db.update(eng, "approvals", "id", aid, {"status": "expired", "decided_by": "timeout", "decided_ts": now()})
    events.emit(eng, "approval.expired", f"{aid} expired (default deny)", actor="cage", level="warn")
    return "expired"
