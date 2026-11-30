"""Closed ground. Everything the system rules out is written down WITH the
conditions it was ruled out under, so it is safe to skip - and so you know
exactly when it is worth reopening. "Closed ground is the asset."""
from __future__ import annotations

import time

from . import db, events
from .scope import split_target
from .paths import Eng
from .util import new_id, now


def add(eng: Eng, *, bug_class: str, target: str, thesis: str, verdict: str, conditions: dict,
        method: str = "", op_ids: list | None = None, verdict_ids: list | None = None,
        reopen_if: str = "", agent: str = "") -> str:
    lid = new_id("L", 3)
    db.insert(eng, "ledger", {"id": lid, "ts": now(), "bug_class": bug_class or "", "target": target or "",
                              "thesis": thesis or "", "verdict": verdict, "conditions": conditions or {},
                              "method": method, "op_ids": op_ids or [], "verdict_ids": verdict_ids or [],
                              "reopen_if": reopen_if, "agent": agent})
    events.emit(eng, "ledger.closed", f"[{verdict}] {bug_class} @ {target}: {thesis[:140]}", {"id": lid},
                actor=agent or "cage")
    return lid


def list_(eng: Eng, bug_class: str = "", target: str = "", verdict: str = "", limit: int = 200,
          include_reopened: bool = True) -> list[dict]:
    sql, args = ["SELECT * FROM ledger WHERE 1=1"], []
    if bug_class:
        sql.append("AND bug_class LIKE ?")
        args.append(f"%{bug_class}%")
    if target:
        sql.append("AND target LIKE ?")
        args.append(f"%{target}%")
    if verdict:
        sql.append("AND verdict=?")
        args.append(verdict.upper())
    if not include_reopened:
        sql.append("AND reopened=0")
    sql.append("ORDER BY ts DESC LIMIT ?")
    args.append(limit)
    return db.all_(eng, " ".join(sql), args)


def check(eng: Eng, bug_class: str, target: str) -> list[dict]:
    """Was this ground already covered? Call before starting a round."""
    return db.all_(eng, "SELECT id, ts, verdict, thesis, conditions, reopen_if FROM ledger "
                        "WHERE reopened=0 AND bug_class LIKE ? AND target LIKE ? ORDER BY ts DESC LIMIT 20",
                   (f"%{bug_class}%", f"%{target}%"))


def reopen(eng: Eng, lid: str, because: str, by: str) -> bool:
    if not db.one(eng, "SELECT id FROM ledger WHERE id=?", (lid,)):
        return False
    db.update(eng, "ledger", "id", lid, {"reopened": 1, "reopen_reason": because[:500]})
    events.emit(eng, "ledger.reopened", f"{lid} reopened by {by}: {because[:160]}", actor=by)
    return True


def reopen_candidates(eng: Eng, stale_days: int = 21) -> list[dict]:
    out = []
    cutoff = time.time() - stale_days * 86400
    for r in db.all_(eng, "SELECT * FROM ledger WHERE reopened=0 ORDER BY ts DESC LIMIT 500"):
        why = []
        if r["verdict"] == "UNRESOLVED":
            why.append("experiment could not answer the question - fix the controls and rerun")
        if r["ts"] < cutoff:
            why.append(f"closed more than {stale_days} days ago - targets change")
        host = split_target(r.get("target") or "")[1]
        if host:
            # new apps / hosts under the same name hint at a deploy; new endpoints alone do not
            newer = db.scalar(eng, "SELECT COUNT(*) FROM assets WHERE kind IN ('subdomain', 'app') AND value LIKE ? "
                                   "AND first_seen > ?", (f"%{host}%", r["ts"]))
            if newer:
                why.append(f"{newer} new {'app or host' if newer == 1 else 'apps or hosts'} under {host} since it was closed")
        if why and r.get("reopen_if"):   # the trigger is context, not a reason on its own
            why.append(f"reopen trigger: {r['reopen_if']}")
        if why:
            out.append({"id": r["id"], "bug_class": r["bug_class"], "target": r["target"],
                        "verdict": r["verdict"], "thesis": r["thesis"], "why": why})
    return out[:100]


def stats(eng: Eng) -> dict:
    rows = db.all_(eng, "SELECT verdict, COUNT(*) c FROM ledger WHERE reopened=0 GROUP BY verdict")
    return {r["verdict"]: r["c"] for r in rows}
