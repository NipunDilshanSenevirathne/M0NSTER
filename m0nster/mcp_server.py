"""M0NSTER MCP server (stdio, JSON-RPC 2.0, dependency-free).

Claude Code starts it from the plugin's .mcp.json. It runs outside the Bash
sandbox; network operations are forwarded to the engagement daemon (one gate,
one governor, one evidence store) and fall back to in-process execution only
when the daemon is down. Tools never change scope, approvals or sign-off."""
from __future__ import annotations

import json
import os
import sys
import traceback

from . import __version__, config, db, experiments, findings, ledger, models, noise, scope
from .paths import find_root

SUPPORTED = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]
INSTRUCTIONS = ("M0NSTER cage tools. Every target request goes through the gate (scope lock, rate governor, evidence "
                "recording, HMAC seal). Verdicts come only from m0n_exp / m0n_triad (CONFIRMED / DISPROVEN / "
                "UNRESOLVED). Cite verdict ids (V-xxxxxx) for every claim; check m0n_ledger_check before re-testing.")


def _s(props: dict, required: list[str] | None = None) -> dict:
    return {"type": "object", "properties": props, "required": required or [], "additionalProperties": False}


STR, INT, BOOL, OBJ = {"type": "string"}, {"type": "integer"}, {"type": "boolean"}, {"type": "object"}
HDRS = {"type": "array", "items": {"type": "array", "items": {"type": "string"}, "minItems": 2, "maxItems": 2},
        "description": "[[name, value], ...]"}
LEG = {"type": "object", "properties": {"method": STR, "url": STR, "headers": HDRS, "body": STR, "session": STR},
       "required": ["url"]}

TOOLS = [
    ("m0n_status", "Engagement status: kill/pause/window, scope lock, governor, sessions (names only).", _s({}), True),
    ("m0n_brief", "The operating brief for this engagement (scope summary, rules, routing, open rounds).", _s({}), True),
    ("m0n_check", "Scope decision for a URL/host without sending anything.", _s({"target": STR}, ["target"]), True),
    ("m0n_probe", "Send ONE HTTP request through the gate. Returns the sealed op id, status, origin assessment and a "
                  "preview. Use `session` (a vault name) for authenticated requests.",
     _s({"method": STR, "url": STR, "headers": HDRS, "body": STR, "session": STR, "follow": BOOL, "label": STR,
         "round": STR, "preview": INT}, ["url"]), False),
    ("m0n_replay", "Replay a recorded op with changes (swap/strip session, set/drop headers, new url/method/body).",
     _s({"op": STR, "session": STR, "strip_session": BOOL, "set_headers": HDRS, "drop_headers": {"type": "array", "items": STR},
         "url": STR, "method": STR, "body": STR}, ["op"]), False),
    ("m0n_exp", "Run a deterministic experiment; the verdict is computed by code. kinds: " + ", ".join(experiments.KINDS),
     _s({"kind": {"type": "string", "enum": list(experiments.KINDS)}, "params": OBJ}, ["kind", "params"]), False),
    ("m0n_triad", "Authorisation triad. positive = YOUR object (must return pos_marker), negative = missing object, "
                  "test = the OTHER tenant's object (CONFIRMED only if prot_marker comes back, or `verify` read-back shows "
                  "`expect`).",
     _s({"thesis": STR, "pos_marker": STR, "prot_marker": STR, "positive": LEG, "negative": LEG, "test": LEG,
         "verify": {"type": "object", "properties": {"url": STR, "session": STR, "method": STR, "expect": STR}},
         "bug_class": STR, "round_id": STR}, ["thesis", "pos_marker", "prot_marker", "positive", "negative", "test"]), False),
    ("m0n_verdict", "Get a verdict by id (V-xxxxxx).", _s({"id": STR}, ["id"]), True),
    ("m0n_ops", "Search recorded evidence.", _s({"q": STR, "host": STR, "status": INT, "method": STR, "limit": INT}), True),
    ("m0n_op", "One recorded op (headers + bodies, session secrets masked).", _s({"id": STR, "max_chars": INT}, ["id"]), True),
    ("m0n_diff", "Normalised diff of two ops (echoes, CSRF tokens, timestamps stripped).", _s({"a": STR, "b": STR}, ["a", "b"]), True),
    ("m0n_marker_new", "Create a unique marker to plant in an object you own (or ask the operator to plant in tenant B).",
     _s({"kind": STR, "owner": STR, "note": STR}), False),
    ("m0n_ledger_check", "Closed ground for a bug class + target (do not re-tread without a reopen reason).",
     _s({"bug_class": STR, "target": STR}, ["bug_class", "target"]), True),
    ("m0n_ledger_reopen", "Reopen a closed-ground entry because its conditions changed.",
     _s({"id": STR, "because": STR}, ["id", "because"]), False),
    ("m0n_noise_check", "Check a draft finding against 119 triage closure classes before writing it.",
     _s({"title": STR, "description": STR}, ["title"]), True),
    ("m0n_finding_new", "Record a candidate finding (auto-confirmed only by a sealed CONFIRMED verdict).",
     _s({"title": STR, "bug_class": STR, "target": STR, "endpoint": STR, "parameter": STR, "summary": STR,
         "verdict_ids": {"type": "array", "items": STR}, "op_ids": {"type": "array", "items": STR}, "severity": STR},
        ["title", "bug_class", "target"]), False),
    ("m0n_finding_update", "Update finding fields (impact, measured_impact, cvss_vector, not_proven, rival_explanations, "
                           "counterevidence, verdict_ids, ...).", _s({"id": STR, "fields": OBJ}, ["id", "fields"]), False),
    ("m0n_finding_gate", "Quality gate for a finding (reachability, preconditions, downstream controls, scope, simpler "
                         "explanation).", _s({"id": STR}, ["id"]), True),
    ("m0n_findings", "List findings.", _s({"status": STR}), True),
    ("m0n_oob_new", "New out-of-band callback domain (interactsh) for blind SSRF/XXE/RCE-precondition tests.",
     _s({"purpose": STR}), False),
    ("m0n_oob_poll", "Interactions seen for an OOB token (optionally wait N seconds).", _s({"token": STR, "wait": INT}, ["token"]), True),
    ("m0n_recon", "Start a recon job in the daemon (through the gate): subdomains|resolve|probe|crawl|urls|js|params|ports|nuclei|full.",
     _s({"step": STR, "params": OBJ}, ["step"]), False),
    ("m0n_job", "Status/result of a daemon job.", _s({"id": STR}, ["id"]), True),
    ("m0n_rank", "Ranked untested attack surface from the asset graph.", _s({"limit": INT}), True),
    ("m0n_models_route", "Model routing table: which subagent name to invoke and with which model/effort.", _s({}), True),
]


def _eng():
    eng = find_root(os.environ.get("M0NSTER_ENGAGEMENT") or os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd())
    if eng is None or not eng.exists():
        raise RuntimeError("no M0NSTER engagement here (run `m0n init` in the project folder)")
    return eng


def _daemon(eng, method: str, path: str, payload=None, local=None):
    from .cli import DaemonDown, agent_call
    cfg = config.load(eng)
    try:
        code, res = agent_call(eng, cfg, method, path, payload)
        if code >= 400:
            raise RuntimeError(res.get("error") or json.dumps(res)[:400])
        return res
    except DaemonDown:
        if local is None:
            raise RuntimeError("the M0NSTER daemon is not running (operator: `m0n up`)")
        return local()


def call(name: str, a: dict):
    eng = _eng()
    if name == "m0n_status":
        return _daemon(eng, "GET", "/api/status", None, lambda: {"daemon": "down", "engagement": config.load(eng).get("name")})
    if name == "m0n_brief":
        from .hooks import brief
        return brief(eng, config.load(eng))
    if name == "m0n_check":
        return scope.decide(eng, config.load(eng), a["target"]).as_dict()
    if name == "m0n_probe":
        def local():
            from . import gate
            r = gate.get_gate(eng, actor="agent").probe(a.get("method", "GET"), a["url"], [tuple(h) for h in a.get("headers") or []],
                                                        (a.get("body") or "").encode() or None, session=a.get("session"),
                                                        follow=bool(a.get("follow")), label=a.get("label", ""), round_id=a.get("round"))
            return {"op": gate.summarize(r["op"], int(a.get("preview", 1500))), "hops": r["hops"]}
        return _daemon(eng, "POST", "/api/probe", a, local)
    if name == "m0n_replay":
        return _daemon(eng, "POST", "/api/replay", a)
    if name == "m0n_exp":
        p = dict(a.get("params") or {})
        p.setdefault("agent", "mcp")
        return _daemon(eng, "POST", "/api/exp", {"kind": a["kind"], "params": p}, lambda: experiments.run(eng, a["kind"], p))
    if name == "m0n_triad":
        p = dict(a)
        p.setdefault("agent", "mcp")
        return _daemon(eng, "POST", "/api/exp", {"kind": "triad", "params": p}, lambda: experiments.run(eng, "triad", p))
    if name == "m0n_verdict":
        v = experiments.get_verdict(eng, a["id"])
        if not v:
            raise KeyError(a["id"])
        for leg in v.get("legs") or []:
            leg.pop("headers", None)
        return v
    if name == "m0n_ops":
        from . import evidence
        return evidence.search(eng, a.get("q", ""), a.get("host", ""), a.get("status"), a.get("method", ""), "",
                               int(a.get("limit", 50)))
    if name == "m0n_op":
        from . import evidence
        return evidence.get(eng, a["id"], with_bodies=True, max_chars=int(a.get("max_chars", 20000)))
    if name == "m0n_diff":
        from . import evidence
        return evidence.diff(eng, a["a"], a["b"])
    if name == "m0n_marker_new":
        import secrets
        from .util import now
        val, mid = f"m0n{secrets.token_hex(6)}", f"MK-{secrets.token_hex(3)}"
        db.insert(eng, "markers", {"id": mid, "ts": now(), "value": val, "kind": a.get("kind") or "canary",
                                   "owner": a.get("owner", ""), "note": a.get("note", "")})
        return {"id": mid, "value": val}
    if name == "m0n_ledger_check":
        return ledger.check(eng, a["bug_class"], a["target"])
    if name == "m0n_ledger_reopen":
        return {"reopened": ledger.reopen(eng, a["id"], a["because"], "agent")}
    if name == "m0n_noise_check":
        return noise.check(a["title"], a.get("description", ""))
    if name == "m0n_finding_new":
        return findings.create(eng, title=a["title"], bug_class=a["bug_class"], target=a["target"],
                               endpoint=a.get("endpoint", ""), parameter=a.get("parameter", ""), summary=a.get("summary", ""),
                               verdict_ids=a.get("verdict_ids") or [], op_ids=a.get("op_ids") or [],
                               severity=a.get("severity", ""), agent="mcp")
    if name == "m0n_finding_update":
        return findings.update(eng, a["id"], by="agent", **{k: v for k, v in (a.get("fields") or {}).items()
                                                           if k in findings.EDITABLE})
    if name == "m0n_finding_gate":
        return findings.gate_check(eng, a["id"])
    if name == "m0n_findings":
        return findings.list_(eng, a.get("status", ""))
    if name == "m0n_oob_new":
        return _daemon(eng, "POST", "/api/oob/new", {"purpose": a.get("purpose", "")})
    if name == "m0n_oob_poll":
        return _daemon(eng, "GET", f"/api/oob/{a['token']}?wait={int(a.get('wait', 0))}")
    if name == "m0n_recon":
        return _daemon(eng, "POST", "/api/recon", {"step": a["step"], "params": a.get("params") or {}})
    if name == "m0n_job":
        return _daemon(eng, "GET", f"/api/jobs/{a['id']}")
    if name == "m0n_rank":
        from . import graph
        return graph.rank(eng, int(a.get("limit", 25)))
    if name == "m0n_models_route":
        return models.route_table(config.load(eng).get("models", {}))
    raise KeyError(f"unknown tool {name}")


def _tool_list() -> list[dict]:
    out = []
    for name, desc, schema, ro in TOOLS:
        out.append({"name": name, "description": desc, "inputSchema": schema,
                    "annotations": {"readOnlyHint": ro, "destructiveHint": False, "openWorldHint": not ro,
                                    "idempotentHint": ro}})
    return out


def _reply(mid, result=None, error=None) -> None:
    msg = {"jsonrpc": "2.0", "id": mid}
    if error is not None:
        msg["error"] = error
    else:
        msg["result"] = result
    sys.stdout.write(json.dumps(msg, default=str) + "\n")
    sys.stdout.flush()


def handle(msg: dict) -> None:
    method, mid, params = msg.get("method"), msg.get("id"), msg.get("params") or {}
    if mid is None:
        return  # notification (initialized, cancelled, ...)
    if method == "initialize":
        want = params.get("protocolVersion")
        _reply(mid, {"protocolVersion": want if want in SUPPORTED else SUPPORTED[1],
                     "capabilities": {"tools": {"listChanged": False}},
                     "serverInfo": {"name": "m0nster", "title": "M0NSTER cage", "version": __version__},
                     "instructions": INSTRUCTIONS})
    elif method == "ping":
        _reply(mid, {})
    elif method == "tools/list":
        _reply(mid, {"tools": _tool_list()})
    elif method == "tools/call":
        name, args = params.get("name"), params.get("arguments") or {}
        try:
            res = call(name, args)
            text = res if isinstance(res, str) else json.dumps(res, default=str, ensure_ascii=False, indent=1)
            if len(text) > 60000:
                text = text[:60000] + "\n... [truncated by M0NSTER; use narrower queries]"
            _reply(mid, {"content": [{"type": "text", "text": text}], "isError": False})
        except Exception as e:  # noqa: BLE001
            _reply(mid, {"content": [{"type": "text", "text": f"{type(e).__name__}: {e}"}], "isError": True})
    elif method in ("resources/list", "prompts/list"):
        _reply(mid, {"resources": []} if method.startswith("resources") else {"prompts": []})
    else:
        _reply(mid, error={"code": -32601, "message": f"method not found: {method}"})


def main() -> int:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            _reply(None, error={"code": -32700, "message": "parse error"})
            continue
        try:
            if isinstance(msg, list):
                for m in msg:
                    handle(m)
            else:
                handle(msg)
        except Exception as e:  # noqa: BLE001
            sys.stderr.write(traceback.format_exc())
            if isinstance(msg, dict) and msg.get("id") is not None:
                _reply(msg["id"], error={"code": -32603, "message": str(e)})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
