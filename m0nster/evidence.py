"""Evidence store queries: show, search, diff, replay, HAR import/export and
integrity verification against the sealed audit chain."""
from __future__ import annotations

import difflib
import json
from urllib.parse import urlsplit

from . import audit, db, fingerprint
from .gate import get_gate, load_blob
from .paths import Eng
from .util import b64e, iso, sha256_bytes, truncate


def get(eng: Eng, op_id: str, with_bodies: bool = False, max_chars: int = 60000) -> dict | None:
    op = db.one(eng, "SELECT * FROM ops WHERE id=?", (op_id,))
    if not op:
        return None
    if with_bodies:
        raw = load_blob(eng, op.get("resp_body_sha"))
        text = fingerprint.body_text(op.get("resp_headers"), raw)
        op["resp_text"] = text[:max_chars]
        op["resp_text_truncated"] = len(text) > max_chars
        req = load_blob(eng, op.get("req_body_sha"))
        # never hand back raw request bytes (they hold injected session secrets)
        head, _, rbody = req.partition(b"\r\n\r\n")
        op["req_body_text"] = rbody.decode("utf-8", "replace")[:max_chars]
        # a server can echo a session token back: never let vault secrets reach the model
        from . import vault
        for sv in vault.secret_values(eng):
            for k in ("resp_text", "req_body_text"):
                if sv in op[k]:
                    op[k] = op[k].replace(sv, "{{session-secret}}")
    return op


def search(eng: Eng, q: str = "", host: str = "", status: int | None = None, method: str = "",
           session: str = "", limit: int = 100, offset: int = 0) -> list[dict]:
    sql, args = ["SELECT id, ts, source, method, url, host, status, resp_len, elapsed_ms, origin, body_fp, "
                 "session_name, label, error, sealed, round_id FROM ops WHERE 1=1"], []
    if q:
        sql.append("AND (url LIKE ? OR label LIKE ? OR id LIKE ?)")
        args += [f"%{q}%"] * 3
    if host:
        sql.append("AND host=?")
        args.append(host)
    if status is not None:
        sql.append("AND status=?")
        args.append(status)
    if method:
        sql.append("AND method=?")
        args.append(method.upper())
    if session:
        sql.append("AND session_name=?")
        args.append(session)
    sql.append("ORDER BY ts DESC LIMIT ? OFFSET ?")
    args += [limit, offset]
    return db.all_(eng, " ".join(sql), args)


def grep_bodies(eng: Eng, needle: str, limit: int = 50) -> list[dict]:
    """Find which recorded responses contain a string (marker hunting)."""
    hits = []
    for op in db.all_(eng, "SELECT id, url, status, resp_headers, resp_body_sha FROM ops "
                           "WHERE resp_body_sha IS NOT NULL ORDER BY ts DESC LIMIT 5000"):
        text = fingerprint.body_text(op.get("resp_headers"), load_blob(eng, op["resp_body_sha"]))
        i = text.find(needle)
        if i >= 0:
            hits.append({"id": op["id"], "url": op["url"], "status": op["status"],
                         "context": text[max(0, i - 80): i + len(needle) + 80]})
            if len(hits) >= limit:
                break
    return hits


def diff(eng: Eng, a: str, b: str) -> dict:
    A, B = get(eng, a, True), get(eng, b, True)
    if not A or not B:
        return {"error": "unknown op id"}
    ta, tb = fingerprint.normalize(A["resp_text"]), fingerprint.normalize(B["resp_text"])
    ha = {k.lower(): v for k, v in (A.get("resp_headers") or [])}
    hb = {k.lower(): v for k, v in (B.get("resp_headers") or [])}
    hdiff = {k: [ha.get(k), hb.get(k)] for k in sorted(set(ha) | set(hb))
             if ha.get(k) != hb.get(k) and k not in ("date", "expires", "age", "x-request-id", "cf-ray")}
    udiff = list(difflib.unified_diff(A["resp_text"].splitlines()[:400], B["resp_text"].splitlines()[:400],
                                      fromfile=a, tofile=b, lineterm="", n=1))
    return {"a": a, "b": b, "status": [A["status"], B["status"]], "len": [A["resp_len"], B["resp_len"]],
            "fp": [A["body_fp"], B["body_fp"]], "same_fp": A["body_fp"] == B["body_fp"],
            "similarity": round(fingerprint.similarity(ta, tb), 4),
            "origin": [A["origin"], B["origin"]], "header_diff": hdiff, "body_diff": udiff[:200]}


def replay(eng: Eng, op_id: str, *, session: str | None = "__same__", strip_session: bool = False,
           set_headers: list | None = None, drop_headers: list | None = None, url: str | None = None,
           method: str | None = None, body: bytes | None = None, actor: str = "agent", label: str = "") -> dict:
    op = get(eng, op_id)
    if not op:
        raise KeyError(op_id)
    raw = load_blob(eng, op.get("req_body_sha"))
    _, _, orig_body = raw.partition(b"\r\n\r\n")
    sess = op.get("session_name") if session == "__same__" else session
    if strip_session:
        sess = None
    skip = {"host", "content-length", "user-agent"} | {h.lower() for h in (drop_headers or [])}
    hdrs = []
    for k, v in op.get("req_headers") or []:
        if k.lower() in skip or "{{session:" in v:
            continue
        if strip_session and k.lower() in ("cookie", "authorization"):
            continue
        hdrs.append((k, v))
    for k, v in set_headers or []:
        hdrs = [(a, b) for a, b in hdrs if a.lower() != k.lower()] + [(k, v)]
    g = get_gate(eng)
    return g.probe(method or op["method"], url or op["url"], hdrs,
                   body if body is not None else (orig_body or None), session=sess,
                   label=label or f"replay of {op_id}", actor=actor)


def verify(eng: Eng, limit: int = 100000) -> dict:
    """Re-hash stored bodies and check every op is sealed in the audit chain."""
    sealed = {}
    for rec in audit.iter_records(eng):
        if rec.get("action") == "op.recorded":
            d = rec.get("data") or {}
            sealed[d.get("op")] = d
    bad, unsealed, checked = [], [], 0
    for op in db.all_(eng, "SELECT id, req_body_sha, resp_body_sha, status FROM ops LIMIT ?", (limit,)):
        checked += 1
        s = sealed.get(op["id"])
        if not s:
            unsealed.append(op["id"])
            continue
        if s.get("resp_sha") != op["resp_body_sha"] or s.get("req_sha") != op["req_body_sha"]:
            bad.append({"op": op["id"], "why": "DB row differs from sealed record"})
            continue
        for key in ("req_body_sha", "resp_body_sha"):
            sha = op.get(key)
            if sha and sha256_bytes(load_blob(eng, sha)) != sha:
                bad.append({"op": op["id"], "why": f"{key} blob altered"})
    chain = audit.verify(eng)
    return {"ok": chain.get("ok") and not bad, "checked": checked, "tampered": bad,
            "unsealed": unsealed[:200], "unsealed_count": len(unsealed), "chain": chain}


def to_har(eng: Eng, op_ids: list[str] | None = None, limit: int = 2000) -> dict:
    if op_ids:
        ops = [get(eng, i) for i in op_ids]
    else:
        ops = db.all_(eng, "SELECT * FROM ops WHERE status IS NOT NULL ORDER BY ts LIMIT ?", (limit,))
    entries = []
    for op in ops:
        if not op:
            continue
        body = load_blob(eng, op.get("resp_body_sha"))
        u = urlsplit(op["url"])
        entries.append({
            "startedDateTime": iso(op["ts"]), "time": op.get("elapsed_ms") or 0,
            "request": {"method": op["method"], "url": op["url"], "httpVersion": "HTTP/1.1",
                        "headers": [{"name": k, "value": v} for k, v in op.get("req_headers") or []],
                        "queryString": [], "cookies": [], "headersSize": -1, "bodySize": op.get("req_len") or 0},
            "response": {"status": op.get("status") or 0, "statusText": "", "httpVersion": "HTTP/1.1",
                         "headers": [{"name": k, "value": v} for k, v in op.get("resp_headers") or []],
                         "cookies": [], "content": {"size": len(body), "mimeType": fingerprint.hdr(op.get("resp_headers"), "content-type") or "",
                                                    "text": b64e(body), "encoding": "base64"},
                         "redirectURL": fingerprint.hdr(op.get("resp_headers"), "location") or "",
                         "headersSize": -1, "bodySize": len(body)},
            "cache": {}, "timings": {"send": 0, "wait": op.get("elapsed_ms") or 0, "receive": 0},
            "comment": f"m0nster {op['id']} origin={op.get('origin')} sealed={op.get('sealed')} host={u.hostname}",
        })
    return {"log": {"version": "1.2", "creator": {"name": "M0NSTER", "version": "1.0.0"}, "entries": entries}}


def import_har(eng: Eng, har: dict, label: str = "har-import") -> int:
    """HAR imports are reference material only (source=har); they never count as proof."""
    n = 0
    g = get_gate(eng)
    for e in (har.get("log") or {}).get("entries", []):
        req, res = e.get("request", {}), e.get("response", {})
        content = res.get("content", {}) or {}
        text = content.get("text") or ""
        try:
            body = __import__("base64").b64decode(text) if content.get("encoding") == "base64" else text.encode()
        except Exception:
            body = text.encode("utf-8", "replace")
        from . import netio
        r = netio.Resp(status=res.get("status"), headers=[[h["name"], h["value"]] for h in res.get("headers", [])],
                       body=body)
        g.record(req.get("method", "GET"), req.get("url", ""), [(h["name"], h["value"]) for h in req.get("headers", [])
                 if h.get("name", "").lower() not in ("cookie", "authorization")], None, r, session=None,
                 label=label, actor="operator", source="har")
        n += 1
    return n


def op_brief(op: dict) -> str:
    return (f"{op.get('id')} {op.get('method')} {truncate(op.get('url'), 90)} -> {op.get('status')} "
            f"{op.get('resp_len')}B fp={op.get('body_fp')} origin={op.get('origin')}"
            + (f" ERROR={op.get('error')}" if op.get("error") else ""))


def as_json(obj) -> str:
    return json.dumps(obj, ensure_ascii=False, default=str, indent=2)
