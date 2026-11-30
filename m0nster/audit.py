"""Tamper-evident audit trail (OWASP APTS AR-010 / AR-012).

Each record carries the HMAC of the previous record, keyed by
.m0nster/secrets/audit.key. The key and the audit directory are outside what a
sandboxed agent can read or write, so the agent can neither append nor rewrite
history; only the gate daemon, the MCP server and the hooks (all of which run
outside Claude Code's Bash sandbox) seal records.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from contextlib import contextmanager
from pathlib import Path

from .paths import Eng
from .util import cjson, ensure_dir, write_bytes_private

GENESIS = "0" * 64


def key_path(eng: Eng) -> Path:
    return eng.secrets / "audit.key"


def ensure_key(eng: Eng) -> bytes:
    p = key_path(eng)
    if not p.exists():
        ensure_dir(eng.secrets)
        write_bytes_private(p, secrets.token_bytes(32))
    return p.read_bytes()


def _key(eng: Eng) -> bytes | None:
    try:
        return key_path(eng).read_bytes()
    except OSError:
        return None


@contextmanager
def _locked(path: Path):
    ensure_dir(path.parent)
    lock_path = path.with_suffix(".lock")
    fh = open(lock_path, "a+")
    try:
        try:
            import fcntl  # POSIX
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        except ImportError:  # Windows
            import msvcrt
            fh.seek(0)
            for _ in range(200):
                try:
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    time.sleep(0.02)
        yield
    finally:
        try:
            try:
                import fcntl
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except ImportError:
                import msvcrt
                fh.seek(0)
                try:
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
        finally:
            fh.close()


def _tail(path: Path) -> tuple[int, str]:
    if not path.exists() or path.stat().st_size == 0:
        return 0, GENESIS
    with open(path, "rb") as fh:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        back = min(size, 65536)
        fh.seek(size - back)
        lines = fh.read().splitlines()
    for line in reversed(lines):
        try:
            rec = json.loads(line)
            return int(rec["seq"]), rec["mac"]
        except (ValueError, KeyError):
            continue
    return 0, GENESIS


def append(eng: Eng, actor: str, action: str, data: dict | None = None) -> dict | None:
    """Seal one record. Returns None when the key is unreadable (sandboxed caller)."""
    key = _key(eng)
    if key is None:
        return None
    path = eng.audit_log
    with _locked(path):
        seq, prev = _tail(path)
        rec = {"seq": seq + 1, "ts": round(time.time(), 3), "actor": actor, "action": action,
               "data": data or {}, "prev": prev}
        rec["mac"] = hmac.new(key, cjson(rec).encode(), hashlib.sha256).hexdigest()
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False, default=str) + "\n")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return rec


def iter_records(eng: Eng):
    if not eng.audit_log.exists():
        return
    with open(eng.audit_log, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                try:
                    yield json.loads(line)
                except ValueError:
                    yield {"_corrupt": line}


def verify(eng: Eng) -> dict:
    key = _key(eng)
    if key is None:
        return {"ok": False, "error": "audit key unreadable (run outside the agent sandbox)", "count": 0}
    prev, count = GENESIS, 0
    for rec in iter_records(eng):
        count += 1
        if "_corrupt" in rec:
            return {"ok": False, "count": count, "bad_seq": count, "error": "unparseable record"}
        mac = rec.pop("mac", "")
        if rec.get("prev") != prev:
            return {"ok": False, "count": count, "bad_seq": rec.get("seq"), "error": "chain broken (prev mismatch)"}
        want = hmac.new(key, cjson(rec).encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(want, mac):
            return {"ok": False, "count": count, "bad_seq": rec.get("seq"), "error": "HMAC mismatch (record altered)"}
        prev = mac
    return {"ok": True, "count": count, "head": prev}


def sealed_ids(eng: Eng, action: str, field: str) -> set[str]:
    out: set[str] = set()
    for rec in iter_records(eng):
        if rec.get("action") == action:
            v = (rec.get("data") or {}).get(field)
            if v:
                out.add(v)
    return out


def tail(eng: Eng, n: int = 100) -> list[dict]:
    recs = list(iter_records(eng))
    return recs[-n:]
