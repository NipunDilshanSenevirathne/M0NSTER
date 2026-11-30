"""SQLite store (WAL) shared by the daemon, hooks, CLI, MCP server and UI."""
from __future__ import annotations

import json
import sqlite3
import threading
from typing import Any, Iterable

from .paths import Eng

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, kind TEXT, level TEXT, actor TEXT,
  session TEXT, agent TEXT, summary TEXT, data TEXT);
CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts);
CREATE TABLE IF NOT EXISTS ops(
  id TEXT PRIMARY KEY, ts REAL, source TEXT, actor TEXT, method TEXT, url TEXT, scheme TEXT,
  host TEXT, port INTEGER, path TEXT, req_headers TEXT, req_body_sha TEXT, req_len INTEGER,
  status INTEGER, resp_headers TEXT, resp_body_sha TEXT, resp_len INTEGER, body_md5 TEXT,
  body_fp TEXT, origin TEXT, origin_reasons TEXT, telltale TEXT, elapsed_ms INTEGER,
  session_name TEXT, label TEXT, round_id TEXT, redirect_of TEXT, error TEXT, sealed INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_ops_host ON ops(host);
CREATE INDEX IF NOT EXISTS ix_ops_ts ON ops(ts);
CREATE TABLE IF NOT EXISTS decisions(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, layer TEXT, actor TEXT, target TEXT,
  allowed INTEGER, reason TEXT, rule TEXT, detail TEXT);
CREATE INDEX IF NOT EXISTS ix_dec_ts ON decisions(ts);
CREATE TABLE IF NOT EXISTS verdicts(
  id TEXT PRIMARY KEY, ts REAL, kind TEXT, bug_class TEXT, thesis TEXT, target TEXT,
  verdict TEXT, reason TEXT, reason_code TEXT, legs TEXT, markers TEXT, params TEXT,
  measurements TEXT, round_id TEXT, agent TEXT, model TEXT, finding_id TEXT, sealed INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS findings(
  id TEXT PRIMARY KEY, seq INTEGER, ts REAL, updated REAL, title TEXT, bug_class TEXT, cwe TEXT,
  severity TEXT, cvss_vector TEXT, cvss_score REAL, cvss4_vector TEXT, vrt TEXT, status TEXT,
  target TEXT, endpoint TEXT, parameter TEXT, fingerprint TEXT, summary TEXT, impact TEXT,
  measured_impact TEXT, proof_basis TEXT, verdict_ids TEXT, op_ids TEXT, counterevidence TEXT,
  not_proven TEXT, rival_explanations TEXT, gate TEXT, noise TEXT, report_md TEXT, signoff TEXT,
  agent TEXT, model TEXT, duplicate_of TEXT, chain TEXT, platform TEXT, retests TEXT);
CREATE TABLE IF NOT EXISTS ledger(
  id TEXT PRIMARY KEY, ts REAL, bug_class TEXT, target TEXT, thesis TEXT, verdict TEXT,
  conditions TEXT, method TEXT, op_ids TEXT, verdict_ids TEXT, reopen_if TEXT,
  reopened INTEGER DEFAULT 0, reopen_reason TEXT, agent TEXT);
CREATE TABLE IF NOT EXISTS assets(
  id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, value TEXT, parent_id INTEGER, props TEXT,
  first_seen REAL, last_seen REAL, source TEXT, in_scope INTEGER, tested INTEGER DEFAULT 0,
  score REAL DEFAULT 0, UNIQUE(kind, value));
CREATE TABLE IF NOT EXISTS nodes(
  id TEXT PRIMARY KEY, ts REAL, kind TEXT, title TEXT, detail TEXT, status TEXT, parent TEXT,
  rel TEXT, agent TEXT, source TEXT, confidence TEXT, round_id TEXT);
CREATE TABLE IF NOT EXISTS anchors(node_id TEXT, asset_id INTEGER, PRIMARY KEY(node_id, asset_id));
CREATE TABLE IF NOT EXISTS rounds(
  id TEXT PRIMARY KEY, ts REAL, ended REAL, specialist TEXT, thesis TEXT, target TEXT,
  status TEXT, outcome TEXT, verdict_ids TEXT, agent TEXT, model TEXT, notes TEXT);
CREATE TABLE IF NOT EXISTS approvals(
  id TEXT PRIMARY KEY, ts REAL, tool TEXT, summary TEXT, input TEXT, reason TEXT, risk TEXT,
  status TEXT, decided_by TEXT, decided_ts REAL, session TEXT);
CREATE TABLE IF NOT EXISTS hints(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, text TEXT, delivered INTEGER DEFAULT 0,
  delivered_ts REAL, session TEXT);
CREATE TABLE IF NOT EXISTS markers(
  id TEXT PRIMARY KEY, ts REAL, value TEXT, kind TEXT, owner TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS vault(
  name TEXT PRIMARY KEY, ts REAL, kind TEXT, role TEXT, tenant TEXT, note TEXT, origin TEXT);
CREATE TABLE IF NOT EXISTS missions(
  id TEXT PRIMARY KEY, ts REAL, ended REAL, kind TEXT, prompt TEXT, model TEXT, effort TEXT,
  status TEXT, claude_session TEXT, cost_usd REAL, turns INTEGER, pid INTEGER, log_path TEXT,
  summary TEXT, agent TEXT);
CREATE TABLE IF NOT EXISTS sessions(
  id TEXT PRIMARY KEY, ts REAL, last REAL, model TEXT, source TEXT, title TEXT, ended REAL, reason TEXT);
CREATE TABLE IF NOT EXISTS model_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, session TEXT, scope TEXT, from_model TEXT,
  to_model TEXT, reason TEXT);
CREATE TABLE IF NOT EXISTS oob(
  token TEXT PRIMARY KEY, ts REAL, domain TEXT, purpose TEXT, op_id TEXT, interactions TEXT);
CREATE TABLE IF NOT EXISTS notifications(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, kind TEXT, title TEXT, body TEXT,
  status TEXT, tries INTEGER DEFAULT 0, error TEXT);
CREATE TABLE IF NOT EXISTS tool_runs(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, tool TEXT, command TEXT, exit INTEGER,
  duration_ms INTEGER, output_sha TEXT, output_head TEXT, agent TEXT, session TEXT);
"""

_local = threading.local()

JSON_COLS = {
    "data", "req_headers", "resp_headers", "origin_reasons", "telltale", "legs", "markers", "params",
    "measurements", "verdict_ids", "op_ids", "gate", "noise", "signoff", "props", "interactions",
    "rival_explanations", "chain", "retests", "conditions", "detail",
}


def connect(eng: Eng) -> sqlite3.Connection:
    key = str(eng.db)
    cache = getattr(_local, "conns", None)
    if cache is None:
        cache = _local.conns = {}
    conn = cache.get(key)
    if conn is not None:
        return conn
    eng.m.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(key, timeout=30, isolation_level=None, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=30000")
    conn.executescript(SCHEMA)
    cache[key] = conn
    return conn


def _enc(v: Any) -> Any:
    if isinstance(v, (dict, list, tuple)):
        return json.dumps(v, ensure_ascii=False, default=str)
    if isinstance(v, bool):
        return int(v)
    return v


def row(r: sqlite3.Row | None) -> dict | None:
    if r is None:
        return None
    d = dict(r)
    for k, v in d.items():
        if k in JSON_COLS and isinstance(v, str) and v[:1] in "[{":
            try:
                d[k] = json.loads(v)
            except ValueError:
                pass
    return d


def rows(rs: Iterable[sqlite3.Row]) -> list[dict]:
    return [row(r) for r in rs]  # type: ignore[misc]


def insert(eng: Eng, table: str, data: dict, replace: bool = False) -> int:
    conn = connect(eng)
    cols = list(data)
    sql = f"INSERT {'OR REPLACE ' if replace else ''}INTO {table}({','.join(cols)}) VALUES({','.join('?' * len(cols))})"
    cur = conn.execute(sql, [_enc(data[c]) for c in cols])
    return cur.lastrowid


def update(eng: Eng, table: str, key: str, key_val: Any, data: dict) -> None:
    if not data:
        return
    conn = connect(eng)
    sets = ",".join(f"{c}=?" for c in data)
    conn.execute(f"UPDATE {table} SET {sets} WHERE {key}=?", [_enc(v) for v in data.values()] + [key_val])


def one(eng: Eng, sql: str, args: Iterable[Any] = ()) -> dict | None:
    return row(connect(eng).execute(sql, list(args)).fetchone())


def all_(eng: Eng, sql: str, args: Iterable[Any] = ()) -> list[dict]:
    return rows(connect(eng).execute(sql, list(args)).fetchall())


def scalar(eng: Eng, sql: str, args: Iterable[Any] = (), default: Any = 0) -> Any:
    r = connect(eng).execute(sql, list(args)).fetchone()
    return r[0] if r and r[0] is not None else default


def meta_get(eng: Eng, k: str, default: str | None = None) -> str | None:
    r = one(eng, "SELECT v FROM meta WHERE k=?", (k,))
    return r["v"] if r else default


def meta_set(eng: Eng, k: str, v: str) -> None:
    connect(eng).execute("INSERT OR REPLACE INTO meta(k,v) VALUES(?,?)", (k, v))
