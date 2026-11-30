"""Structured event stream (APTS AR-001) consumed by the dashboard (SSE)."""
from __future__ import annotations

from typing import Any

from . import db
from .paths import Eng
from .util import now

NOTIFY_KINDS_DEFAULT = {"finding.confirmed", "kill", "health.halt", "approval.pending", "mission.done"}


def emit(eng: Eng, kind: str, summary: str, data: Any = None, actor: str = "system",
         level: str = "info", session: str | None = None, agent: str | None = None) -> int:
    try:
        rid = db.insert(eng, "events", {
            "ts": now(), "kind": kind, "level": level, "actor": actor, "session": session,
            "agent": agent, "summary": summary[:2000], "data": data if data is not None else {},
        })
    except Exception:  # never let telemetry break the cage
        return 0
    try:
        from . import config
        kinds = set(config.load(eng).get("notify", {}).get("events") or NOTIFY_KINDS_DEFAULT)
        if kind in kinds:
            db.insert(eng, "notifications", {"ts": now(), "kind": kind, "title": kind,
                                             "body": summary[:3500], "status": "pending"})
    except Exception:
        pass
    return rid


def since(eng: Eng, after_id: int = 0, limit: int = 200) -> list[dict]:
    return db.all_(eng, "SELECT * FROM events WHERE id>? ORDER BY id ASC LIMIT ?", (after_id, limit))


def recent(eng: Eng, limit: int = 100, kind_prefix: str | None = None) -> list[dict]:
    if kind_prefix:
        return db.all_(eng, "SELECT * FROM events WHERE kind LIKE ? ORDER BY id DESC LIMIT ?",
                       (kind_prefix + "%", limit))
    return db.all_(eng, "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))
