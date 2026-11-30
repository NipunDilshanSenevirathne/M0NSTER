"""Two linked graphs (kept from ARTEX/God-Of-Pentest, rebuilt here):
  * asset graph  - root_domain > subdomain > service > app(url) > endpoint ... (shared truth)
  * exploration graph - goal / round / fact / finding / hint nodes with lineage
Anchors tie exploration nodes to assets, which powers coverage and ranking."""
from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from . import config, db, events, scope
from .paths import Eng
from .util import new_id, now

KINDS = ["root_domain", "subdomain", "ip", "service", "app", "endpoint", "param", "js", "tech", "secret-hint"]
INTERESTING = {
    10: r"admin|internal|intranet|staff|backoffice|back-office|console|manage|superuser|root",
    9: r"billing|payment|invoice|checkout|wallet|refund|payout|transfer|payroll|tax|subscription|coupon|credit",
    8: r"graphql|api|v\d+|rest|rpc|grpc|ws|socket|webhook|callback|oauth|sso|saml|auth|login|token|session|jwt",
    7: r"export|import|upload|download|file|attachment|pdf|render|preview|report|share|invite|team|tenant|org",
    7.5: r"ai|chat|assistant|copilot|llm|mcp|agent|prompt|bot|gpt|model",
    6: r"dev|staging|stage|test|qa|uat|beta|preview|sandbox|demo|old|legacy|backup|tmp",
    5: r"account|user|profile|settings|password|reset|verify|mfa|2fa|otp|email",
}
STATIC_RE = re.compile(r"\.(?:png|jpe?g|gif|svg|ico|woff2?|ttf|eot|css|map|mp4|webm|mp3)(?:\?|$)", re.I)


def _in_scope(eng: Eng, cfg: dict, value: str) -> int:
    try:
        d = scope.decide(eng, cfg, value if "://" in value or "/" not in value else value, resolve=False)
        return 1 if d.allowed and d.layer == "scope" else 0
    except Exception:
        return 0


def upsert_asset(eng: Eng, kind: str, value: str, parent: int | None = None, props: dict | None = None,
                 source: str = "", cfg: dict | None = None) -> int:
    value = value.strip()[:1000]
    if not value:
        return 0
    cfg = cfg or config.load(eng)
    row = db.one(eng, "SELECT id, props FROM assets WHERE kind=? AND value=?", (kind, value))
    if row:
        merged = dict(row.get("props") or {})
        merged.update(props or {})
        db.update(eng, "assets", "id", row["id"], {"last_seen": now(), "props": merged})
        return row["id"]
    insc = _in_scope(eng, cfg, value) if kind in ("subdomain", "root_domain", "ip", "service", "app", "endpoint", "js") else None
    rid = db.insert(eng, "assets", {"kind": kind, "value": value, "parent_id": parent, "props": props or {},
                                    "first_seen": now(), "last_seen": now(), "source": source,
                                    "in_scope": insc if insc is not None else 1, "score": score_asset(value, props)})
    return rid


def score_asset(value: str, props: dict | None = None) -> float:
    if STATIC_RE.search(value):
        return 0.5
    s = 1.0
    low = value.lower()
    for w, rx in INTERESTING.items():
        if re.search(rf"(?<![a-z]){rx}(?![a-z])", low):
            s = max(s, float(w))
    p = props or {}
    st = p.get("status")
    if st in (401, 403):
        s += 1.5
    if st and 500 <= int(st) < 600:
        s += 0.5
    if p.get("port") and int(p["port"]) not in (80, 443):
        s += 1
    if p.get("cdn") is False:
        s += 0.5
    if p.get("params"):
        s += min(2, len(p["params"]) * 0.3)
    return round(s, 2)


def add_url(eng: Eng, url: str, source: str = "", props: dict | None = None, cfg: dict | None = None) -> int:
    cfg = cfg or config.load(eng)
    u = urlsplit(url if "://" in url else "https://" + url)
    host = (u.hostname or "").lower()
    if not host:
        return 0
    if scope.parse_ip(host.strip("[]")) is not None:      # an address has no registrable root
        sid = upsert_asset(eng, "ip", host, None, {}, source, cfg)
    else:
        root = scope.registrable(host)
        rid = upsert_asset(eng, "root_domain", root, None, {}, source, cfg)
        sid = upsert_asset(eng, "subdomain", host, rid, {}, source, cfg) if host != root else rid
    origin = f"{u.scheme}://{u.netloc}"
    aid = upsert_asset(eng, "app", origin, sid, {"scheme": u.scheme}, source, cfg)
    if u.path and u.path != "/":
        params = sorted({k for k in re.findall(r"([^&=?]+)=", u.query or "")})
        return upsert_asset(eng, "endpoint", f"{origin}{u.path}", aid, {**(props or {}), "params": params}, source, cfg)
    if props:
        upsert_asset(eng, "app", origin, sid, props, source, cfg)
    return aid


def add_node(eng: Eng, kind: str, title: str, detail: str = "", parent: str | None = None, rel: str = "",
             agent: str = "", source: str = "inference", confidence: str = "observed",
             round_id: str | None = None, anchors: list[int] | None = None) -> str:
    nid = new_id(kind[:1].upper() + "N", 3)
    db.insert(eng, "nodes", {"id": nid, "ts": now(), "kind": kind, "title": title[:300], "detail": detail[:8000],
                             "status": "open", "parent": parent, "rel": rel, "agent": agent, "source": source,
                             "confidence": confidence, "round_id": round_id})
    for a in anchors or []:
        db.insert(eng, "anchors", {"node_id": nid, "asset_id": a}, replace=True)
    return nid


def assets(eng: Eng, kind: str = "", q: str = "", in_scope: int | None = None, limit: int = 500) -> list[dict]:
    sql, args = ["SELECT * FROM assets WHERE 1=1"], []
    if kind:
        sql.append("AND kind=?")
        args.append(kind)
    if q:
        sql.append("AND value LIKE ?")
        args.append(f"%{q}%")
    if in_scope is not None:
        sql.append("AND in_scope=?")
        args.append(in_scope)
    sql.append("ORDER BY score DESC, id DESC LIMIT ?")
    args.append(limit)
    return db.all_(eng, " ".join(sql), args)


def mark_tested(eng: Eng) -> None:
    hosts = {r["host"] for r in db.all_(eng, "SELECT DISTINCT host FROM ops WHERE status IS NOT NULL")}
    for a in db.all_(eng, "SELECT id, kind, value FROM assets WHERE tested=0"):
        h = urlsplit(a["value"] if "://" in a["value"] else "https://" + a["value"]).hostname
        if h in hosts:
            db.update(eng, "assets", "id", a["id"], {"tested": 1})


def coverage(eng: Eng) -> dict:
    mark_tested(eng)
    tot = db.scalar(eng, "SELECT COUNT(*) FROM assets WHERE in_scope=1 AND kind IN ('subdomain','app','endpoint')")
    tested = db.scalar(eng, "SELECT COUNT(*) FROM assets WHERE in_scope=1 AND tested=1 AND kind IN ('subdomain','app','endpoint')")
    classes = db.all_(eng, "SELECT bug_class, COUNT(*) c, SUM(verdict='CONFIRMED') confirmed, SUM(verdict='DISPROVEN') "
                           "disproven, SUM(verdict='UNRESOLVED') unresolved FROM verdicts GROUP BY bug_class")
    return {"in_scope_assets": tot, "tested": tested, "pct": round(100 * tested / tot, 1) if tot else 0.0,
            "classes": classes}


def rank(eng: Eng, limit: int = 30) -> list[dict]:
    mark_tested(eng)
    out = []
    for a in db.all_(eng, "SELECT * FROM assets WHERE in_scope=1 AND kind IN ('subdomain','app','endpoint') "
                          "ORDER BY score DESC LIMIT 400"):
        closed = db.scalar(eng, "SELECT COUNT(*) FROM ledger WHERE target LIKE ? AND reopened=0", (f"%{a['value'][:80]}%",))
        s = a["score"] - (2 if a["tested"] else 0) - min(3, closed * 0.5)
        out.append({"id": a["id"], "kind": a["kind"], "value": a["value"], "score": round(s, 2),
                    "tested": bool(a["tested"]), "closed_ground": closed, "props": a.get("props")})
    out.sort(key=lambda x: -x["score"])
    return out[:limit]


def graph_data(eng: Eng, limit: int = 700) -> dict:
    nodes, edges = [], []
    for a in db.all_(eng, "SELECT id, kind, value, parent_id, in_scope, tested, score FROM assets ORDER BY score DESC LIMIT ?", (limit,)):
        nodes.append({"id": f"a{a['id']}", "kind": a["kind"], "label": a["value"], "in_scope": a["in_scope"],
                      "tested": a["tested"], "score": a["score"]})
        if a["parent_id"]:
            edges.append({"from": f"a{a['parent_id']}", "to": f"a{a['id']}", "rel": "contains"})
    ids = {n["id"] for n in nodes}
    edges = [e for e in edges if e["from"] in ids and e["to"] in ids]
    for f in db.all_(eng, "SELECT id, title, status, target, endpoint, severity FROM findings LIMIT 200"):
        nodes.append({"id": f"f{f['id']}", "kind": "finding", "label": f"{f['id']} {f['title'][:40]}",
                      "status": f["status"], "severity": f["severity"]})
        host = urlsplit(f.get("endpoint") or f.get("target") or "").hostname
        for n in nodes:
            if n["id"].startswith("a") and host and host in n["label"] and n["kind"] in ("subdomain", "app"):
                edges.append({"from": n["id"], "to": f"f{f['id']}", "rel": "proves"})
                break
    return {"nodes": nodes, "edges": edges}


# ------------------------------------------------------------------ tool output import
def import_output(eng: Eng, tool: str, text: str) -> dict:
    cfg = config.load(eng)
    n, cand = 0, 0
    tool = tool.lower()
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        obj = None
        if line.startswith("{"):
            try:
                obj = json.loads(line)
            except ValueError:
                obj = None
        if tool in ("subfinder", "amass", "assetfinder", "chaos", "dnsx", "puredns", "shuffledns", "crtsh"):
            host = (obj or {}).get("host") or (obj or {}).get("name") or line.split()[0]
            if scope.looks_host(host):
                add_url(eng, "https://" + host.lower(), tool, cfg=cfg)
                n += 1
        elif tool in ("httpx",):
            o = obj or {"url": line.split()[0]}
            url = o.get("url") or o.get("input")
            if url:
                add_url(eng, url, tool, {"status": o.get("status_code") or o.get("status-code"),
                                         "title": o.get("title"), "tech": o.get("tech"), "server": o.get("webserver"),
                                         "cdn": o.get("cdn"), "port": o.get("port")}, cfg)
                n += 1
        elif tool in ("katana", "gau", "waybackurls", "waymore", "hakrawler", "gospider", "urls", "xnlinkfinder"):
            url = ((obj or {}).get("request") or {}).get("endpoint") if obj else line.split()[0]
            if url and url.startswith("http") and not STATIC_RE.search(url):
                add_url(eng, url, tool, cfg=cfg)
                n += 1
        elif tool in ("naabu",):
            host = (obj or {}).get("host") or (obj or {}).get("ip") or line.split(":")[0]
            port = (obj or {}).get("port") or (line.split(":")[1] if ":" in line else "")
            if host and port:
                upsert_asset(eng, "service", f"{host}:{port}", None, {"port": int(port)}, tool, cfg)
                n += 1
        elif tool in ("nuclei",):
            if not obj:
                continue
            title = f"nuclei {obj.get('template-id')} ({(obj.get('info') or {}).get('severity')}) at {obj.get('matched-at')}"
            add_node(eng, "fact", title, json.dumps({k: obj.get(k) for k in ("template-id", "matched-at", "extracted-results",
                                                                              "matcher-name", "type")})[:4000],
                     agent="import", source="tool_output", confidence="inferred")
            cand += 1
        elif tool in ("ffuf",):
            data = json.loads(text) if text.strip().startswith("{") else {}
            for r in data.get("results", []):
                add_url(eng, r.get("url", ""), tool, {"status": r.get("status"), "length": r.get("length")}, cfg)
                n += 1
            break
        else:
            for t in scope.extract_targets(line):
                if t.startswith("http"):
                    add_url(eng, t, tool, cfg=cfg)
                    n += 1
    events.emit(eng, "assets.imported", f"Imported {n} assets / {cand} scanner candidates from {tool}", actor="import")
    return {"assets": n, "scanner_candidates": cand,
            "note": "scanner output is a CANDIDATE source only; nothing is a finding until an experiment confirms it"}

