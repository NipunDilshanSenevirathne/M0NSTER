"""Operator API behind the dashboard (token-protected, localhost-only).

Everything a human decides lives here: scope confirmation, approvals, sign-off,
kill/pause, Rules of Engagement, notification channels, the session vault and
Model Studio (manual + live model switching)."""
from __future__ import annotations

import base64
import json
import re
import time
from urllib.parse import parse_qs

from . import (__version__, apts, audit, claude_bridge, config, cvss, db, doctor, events, evidence, experiments,
               findings, gate, graph, ledger, models, noise, notify, oob, report, scope, settings_gen, state, vault)
from .paths import KNOWLEDGE_DIR, PLUGIN_ROOT, Eng
from .util import now, truncate

ROUTES: list[tuple[str, re.Pattern, str]] = []


def route(method: str, pattern: str):
    def deco(fn):
        ROUTES.append((method, re.compile("^" + pattern + "$"), fn.__name__))
        return fn
    return deco


class Ctx:
    def __init__(self, daemon, method: str, path: str, q: dict, body: dict, raw: bytes):
        self.d, self.eng, self.method, self.path, self.q, self.body, self.raw = daemon, daemon.eng, method, path, q, body, raw

    @property
    def cfg(self) -> dict:
        return config.load(self.eng)

    def arg(self, k: str, default=None):
        return self.body.get(k, self.q.get(k, default))


class Raw:
    def __init__(self, body: bytes | str, ctype: str, filename: str | None = None):
        self.body = body.encode() if isinstance(body, str) else body
        self.ctype, self.filename = ctype, filename


def _int(v, d=None):
    try:
        return int(v)
    except (TypeError, ValueError):
        return d


class DashAPI:
    def __init__(self, daemon):
        self.d = daemon
        self._claude_cache: tuple[float, dict] = (0.0, {})

    def handle(self, method: str, path: str, query: str, raw: bytes):
        q = {k: v[-1] for k, v in parse_qs(query or "").items()}
        try:
            body = json.loads(raw.decode() or "{}") if raw else {}
        except ValueError:
            return 400, {"error": "JSON body expected"}
        for m, rx, name in ROUTES:
            if m != method:
                continue
            mt = rx.match(path)
            if mt:
                ctx = Ctx(self.d, method, path, q, body if isinstance(body, dict) else {"_": body}, raw)
                try:
                    return getattr(self, name)(ctx, *mt.groups())
                except PermissionError as e:
                    return 403, {"error": str(e)}
                except KeyError as e:
                    return 404, {"error": f"not found: {str(e).strip(chr(39))}"}
                except (ValueError, TypeError) as e:
                    return 400, {"error": str(e)}
                except TimeoutError as e:
                    return 504, {"error": f"timed out: {e}"}
                except RuntimeError as e:
                    return 409, {"error": str(e)}
                except Exception as e:  # noqa: BLE001 - the UI shows the message instead of a dropped socket
                    return 500, {"error": f"{type(e).__name__}: {e}"}
        return 404, {"error": f"no route {method} {path}"}

    # ================================================================ overview
    @route("GET", "/api/overview")
    def overview(self, c: Ctx):
        eng, cfg = c.eng, c.cfg
        lock = scope.load_lock(eng, cfg)
        ok, why = state.window_status(cfg)
        series = db.all_(eng, "SELECT CAST((ts - ?)/60 AS INTEGER) AS m, COUNT(*) AS n FROM ops WHERE ts > ? GROUP BY m",
                         (now() - 3600, now() - 3600))
        per_min = [0] * 60
        for r in series:
            if 0 <= (r["m"] or 0) < 60:
                per_min[r["m"]] = r["n"]
        rl = db.meta_get(eng, "plan_rate_limits")
        layers = {f"{r['layer']}:{r['allowed']}": r["n"] for r in
                  db.all_(eng, "SELECT layer, allowed, COUNT(*) AS n FROM decisions GROUP BY layer, allowed")}
        return 200, {
            "version": __version__, "name": cfg.get("name"), "program": cfg.get("program"),
            "autonomy": cfg.get("autonomy"), "noise_profile": cfg.get("noise_profile"),
            "killed": state.killed(eng), "paused": state.paused(eng), "autopilot": state.autopilot(eng),
            "window": {"ok": ok, "text": why, **cfg.get("window", {})},
            "lock": {"sha": lock.sha256, "in": [r.describe() for r in lock.in_scope], "out": [r.describe() for r in lock.out_scope],
                     "by": lock.confirmed_by, "at": lock.confirmed_at} if lock else None,
            "counts": {"ops": db.scalar(eng, "SELECT COUNT(*) FROM ops"),
                       "denied": db.scalar(eng, "SELECT COUNT(*) FROM decisions WHERE allowed=0"),
                       "allowed": db.scalar(eng, "SELECT COUNT(*) FROM decisions WHERE allowed=1"),
                       "approvals": db.scalar(eng, "SELECT COUNT(*) FROM approvals WHERE status='pending'"),
                       "assets": db.scalar(eng, "SELECT COUNT(*) FROM assets"),
                       "sessions": db.scalar(eng, "SELECT COUNT(*) FROM sessions WHERE ended IS NULL"),
                       "into_scope": layers.get("scope:1", 0),
                       "research": layers.get("osint:1", 0) + layers.get("install:1", 0)},
            "verdicts": experiments.verdict_stats(eng), "findings": findings.stats(eng), "ledger": ledger.stats(eng),
            "coverage": graph.coverage(eng), "ops_per_min": per_min,
            "missions": [{"id": m.id, "model": m.model, "alive": m.alive(), "busy": m.busy} for m in self.d.missions.missions.values()],
            "proxy": self.d.proxy.stats if self.d.proxy else {}, "governor": gate.get_gate(eng).gov.stats(),
            "halts": state.halted_hosts(eng), "oob": oob.status(eng), "cage": settings_gen.cage_mode(cfg),
            "plan_limits": json.loads(rl) if rl else {}, "plan": _plan_meter(eng), "events": events.recent(eng, 40),
        }

    @route("GET", "/api/events")
    def events_(self, c: Ctx):
        after = _int(c.q.get("after"), 0)
        rows = events.since(c.eng, after, _int(c.q.get("limit"), 300)) if after else events.recent(c.eng, _int(c.q.get("limit"), 200),
                                                                                                   c.q.get("kind") or None)
        return 200, {"events": rows}

    @route("GET", "/api/pulse")
    def pulse(self, c: Ctx):
        """Gate decisions since a cursor - feeds the live Tank on the Command Center."""
        after = _int(c.q.get("after"), 0)
        if after <= 0:   # first call: replay the last 40 decisions so the tank is never empty on load
            last = db.scalar(c.eng, "SELECT COALESCE(MAX(id), 0) FROM decisions") or 0
            after = max(0, last - 40)
        rows = db.all_(c.eng, "SELECT id, ts, layer, actor, target, allowed, reason FROM decisions WHERE id > ? "
                              "ORDER BY id LIMIT 250", (after,))
        from urllib.parse import urlsplit as _us
        items = []
        for r in rows:
            t = r.get("target") or ""
            host = (_us(t).hostname if "://" in t else t.split("/")[0].split(":")[0]) or t[:60]
            items.append({"id": r["id"], "ts": r["ts"], "layer": r["layer"], "actor": r["actor"], "host": host,
                          "allowed": bool(r["allowed"]), "reason": (r.get("reason") or "")[:140]})
        return 200, {"cursor": rows[-1]["id"] if rows else after, "items": items}

    @route("GET", "/api/decisions")
    def decisions(self, c: Ctx):
        allowed = c.q.get("allowed")
        sql, args = "SELECT * FROM decisions", []
        if allowed in ("0", "1"):
            sql += " WHERE allowed=?"
            args.append(int(allowed))
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(_int(c.q.get("limit"), 300))
        return 200, {"decisions": db.all_(c.eng, sql, args)}

    @route("GET", "/api/tool-runs")
    def tool_runs(self, c: Ctx):
        return 200, {"runs": db.all_(c.eng, "SELECT * FROM tool_runs ORDER BY id DESC LIMIT ?", (_int(c.q.get("limit"), 200),))}

    # ================================================================ controls
    @route("POST", "/api/kill")
    def kill(self, c: Ctx):
        rec = state.engage_kill(c.eng, "operator", c.arg("reason") or "dashboard kill switch")
        if c.cfg.get("autopilot", {}).get("stop_on_kill", True) and state.autopilot(c.eng):
            state.disengage_autopilot(c.eng, "operator:kill")
        for m in self.d.missions.missions.values():
            try:
                m.interrupt()
            except Exception:  # noqa: BLE001
                pass
        return 200, {"killed": rec}

    @route("POST", "/api/release")
    def release(self, c: Ctx):
        state.release_kill(c.eng, "operator")
        return 200, {"killed": None}

    @route("POST", "/api/pause")
    def pause(self, c: Ctx):
        state.set_pause(c.eng, "operator", c.arg("reason") or "paused from dashboard")
        return 200, {"paused": state.paused(c.eng)}

    @route("POST", "/api/resume")
    def resume(self, c: Ctx):
        state.resume(c.eng, "operator")
        return 200, {"paused": None}

    @route("POST", "/api/hint")
    def hint(self, c: Ctx):
        text = (c.arg("text") or "").strip()
        if not text:
            raise ValueError("text required")
        hid = state.add_hint(c.eng, text, "operator")
        delivered = []
        for m in self.d.missions.missions.values():
            if m.alive() and c.arg("to_missions", True):
                try:
                    m.say(f"[Operator note from the M0NSTER dashboard] {text}")
                    delivered.append(m.id)
                except Exception:  # noqa: BLE001
                    pass
        return 200, {"id": hid, "missions": delivered}

    @route("POST", "/api/halts/clear")
    def halts_clear(self, c: Ctx):
        state.clear_halt(c.eng, c.arg("host") or "")
        return 200, {"halts": state.halted_hosts(c.eng)}

    # ================================================================ approvals
    @route("GET", "/api/approvals")
    def approvals(self, c: Ctx):
        st = c.q.get("status", "pending")
        rows = db.all_(c.eng, "SELECT * FROM approvals " + ("WHERE status=? " if st != "all" else "") +
                       "ORDER BY ts DESC LIMIT 200", (st,) if st != "all" else ())
        for r in rows:
            if isinstance(r.get("input"), str):
                try:
                    r["input"] = json.loads(r["input"])
                except ValueError:
                    pass
        return 200, {"approvals": rows, "timeout": c.cfg.get("approvals", {}).get("timeout", 300)}

    @route("POST", r"/api/approvals/([\w-]+)")
    def approve(self, c: Ctx, aid: str):
        ok = state.decide(c.eng, aid, bool(c.arg("allow")), "operator")
        if not ok:
            raise ValueError(f"{aid} is not pending")
        return 200, {"id": aid, "allow": bool(c.arg("allow"))}

    # ================================================================ autopilot (unattended)
    @route("GET", "/api/autopilot")
    def autopilot_get(self, c: Ctx):
        ap = state.autopilot(c.eng)
        return 200, {"engaged": bool(ap), "autopilot": ap, "settings": c.cfg.get("autopilot", {}),
                     "campaign": _read_campaign(c.eng)}

    @route("POST", "/api/autopilot")
    def autopilot_set(self, c: Ctx):
        op = c.arg("op") or ("on" if c.arg("engage") else "off")
        if op == "settings":
            cfg = c.cfg
            apc = cfg.setdefault("autopilot", config.DEFAULTS["autopilot"].copy())
            for k in ("auto_approve", "max_auto_risk", "delay_s", "stop_on_kill", "notify", "campaign", "campaign_gap_s"):
                if c.arg(k) is not None:
                    apc[k] = c.arg(k)
            if apc.get("max_auto_risk") not in ("low", "medium", "high", "critical"):
                raise ValueError("max_auto_risk must be low, medium, high or critical")
            apc["delay_s"] = max(0, min(600, _int(apc.get("delay_s"), 3)))
            apc["campaign_gap_s"] = max(10, min(3600, _int(apc.get("campaign_gap_s"), 45)))
            config.save(c.eng, cfg)
            if apc.get("campaign"):
                from . import campaign
                campaign.reset(c.eng)
            return 200, {"settings": apc}
        if op == "on":
            hours = float(c.arg("hours") or 0)
            until = int(now() + hours * 3600) if hours else 0
            rec = state.engage_autopilot(c.eng, "operator", until=until,
                                         settings={"campaign": bool(c.arg("campaign"))})
            if c.arg("campaign") is not None:
                cfg = c.cfg
                cfg.setdefault("autopilot", {})["campaign"] = bool(c.arg("campaign"))
                config.save(c.eng, cfg)
                if c.arg("campaign"):
                    from . import campaign
                    campaign.reset(c.eng)
            return 200, {"engaged": True, "autopilot": rec}
        state.disengage_autopilot(c.eng, "operator")
        return 200, {"engaged": False}

    # ================================================================ operator console
    @route("POST", "/api/console/analyze")
    def console_analyze(self, c: Ctx):
        from . import console
        return 200, console.analyze(c.arg("blob") or "")

    @route("POST", "/api/console/session")
    def console_session(self, c: Ctx):
        from . import console
        return 200, console.ingest(c.eng, c.arg("name") or "", c.arg("blob") or "",
                                   drop=c.arg("drop") or [], role=c.arg("role") or "",
                                   tenant=c.arg("tenant") or "", bearer=c.arg("bearer", True))

    @route("POST", "/api/console/exec")
    def console_exec(self, c: Ctx):
        from . import console
        return 200, console.run_command(self.d, c.arg("line") or "")

    # ================================================================ scope
    @route("GET", "/api/scope")
    def scope_get(self, c: Ctx):
        eng, cfg = c.eng, c.cfg
        from .util import read_json
        lock_raw = read_json(eng.lock, None)
        lock = scope.load_lock(eng, cfg)
        return 200, {"draft": read_json(eng.draft, None), "lock": lock_raw, "valid": bool(lock),
                     "summary": scope.summary(lock), "osint_allow": cfg.get("osint_allow"),
                     "install_allow": cfg.get("install_allow"), "critical_assets": cfg.get("critical_assets")}

    @route("POST", "/api/scope/parse")
    def scope_parse(self, c: Ctx):
        text = c.arg("text") or ""
        if c.arg("format") == "h1csv":
            draft = scope.import_h1_csv(text)
        else:
            draft = scope.parse_brief(text, c.arg("source") or "dashboard")
        scope.save_draft(c.eng, draft, c.cfg.get("program", {}).get("name", ""))
        return 200, {"draft": draft}

    @route("POST", "/api/scope/confirm")
    def scope_confirm(self, c: Ctx):
        if not c.arg("ack"):
            raise ValueError("tick the confirmation: you checked every row against the live program page")
        cfg = c.cfg
        body = scope.confirm(c.eng, cfg, c.arg("in_scope") or [], c.arg("out_of_scope") or [],
                             (c.arg("by") or "operator")[:80], bool(c.arg("allow_private")), c.arg("source") or "dashboard")
        settings_gen.write(c.eng, config.load(c.eng))
        return 200, {"lock": body}

    @route("POST", "/api/scope/check")
    def scope_check(self, c: Ctx):
        d = scope.decide(c.eng, c.cfg, c.arg("target") or "", tunnel=bool(c.arg("tunnel")))
        return 200, d.as_dict()

    # ================================================================ assets / recon
    @route("GET", "/api/assets")
    def assets(self, c: Ctx):
        ins = c.q.get("in_scope")
        return 200, {"assets": graph.assets(c.eng, c.q.get("kind", ""), c.q.get("q", ""),
                                            int(ins) if ins in ("0", "1") else None, _int(c.q.get("limit"), 500))}

    @route("GET", "/api/graph")
    def graph_(self, c: Ctx):
        return 200, graph.graph_data(c.eng, _int(c.q.get("limit"), 600))

    @route("GET", "/api/coverage")
    def coverage(self, c: Ctx):
        return 200, {"coverage": graph.coverage(c.eng), "rank": graph.rank(c.eng, _int(c.q.get("limit"), 30))}

    @route("POST", "/api/recon")
    def recon_(self, c: Ctx):
        from . import recon
        step = c.arg("step") or "full"
        return 202, self.d.jobs.submit(f"recon:{step}", recon.run_step, c.eng, step, c.arg("params") or {})

    @route("GET", "/api/jobs")
    def jobs(self, c: Ctx):
        return 200, {"jobs": self.d.jobs.list()}

    @route("GET", r"/api/jobs/([\w-]+)")
    def job(self, c: Ctx, jid: str):
        j = self.d.jobs.get(jid)
        if not j:
            raise KeyError(jid)
        return 200, j

    @route("POST", "/api/import")
    def import_(self, c: Ctx):
        return 200, graph.import_output(c.eng, c.arg("tool") or "generic", c.arg("text") or "")

    # ================================================================ evidence
    @route("GET", "/api/ops")
    def ops(self, c: Ctx):
        st = _int(c.q.get("status"))
        rows = evidence.search(c.eng, c.q.get("q", ""), c.q.get("host", ""), st, c.q.get("method", ""),
                               c.q.get("session", ""), _int(c.q.get("limit"), 150), _int(c.q.get("offset"), 0))
        return 200, {"ops": rows}

    @route("GET", r"/api/ops/([\w]+)")
    def op(self, c: Ctx, oid: str):
        o = evidence.get(c.eng, oid, with_bodies=True, max_chars=_int(c.q.get("max"), 120000))
        if not o:
            raise KeyError(oid)
        o["curl"] = report.curl_for(c.eng, o)
        return 200, o

    @route("GET", r"/api/ops/([\w]+)/diff/([\w]+)")
    def op_diff(self, c: Ctx, a: str, b: str):
        return 200, evidence.diff(c.eng, a, b)

    @route("POST", r"/api/ops/([\w]+)/replay")
    def op_replay(self, c: Ctx, oid: str):
        res = evidence.replay(c.eng, oid, session=c.arg("session", "__same__"), strip_session=bool(c.arg("strip_session")),
                              set_headers=[tuple(x) for x in (c.arg("set_headers") or [])],
                              drop_headers=c.arg("drop_headers") or [], url=c.arg("url"), method=c.arg("method"),
                              body=(c.arg("body").encode() if isinstance(c.arg("body"), str) else None),
                              actor="operator", label=c.arg("label") or "operator replay")
        return 200, {"op": gate.summarize(res["op"], 4000), "hops": res["hops"]}

    @route("POST", "/api/probe")
    def probe(self, c: Ctx):
        g = gate.get_gate(c.eng, actor="operator", source="gate")
        hdrs = [tuple(x) for x in (c.arg("headers") or []) if isinstance(x, (list, tuple)) and len(x) == 2]
        body = c.arg("body")
        res = g.probe(c.arg("method") or "GET", c.arg("url") or "", hdrs,
                      body.encode() if isinstance(body, str) and body else None, session=c.arg("session") or None,
                      follow=bool(c.arg("follow")), label=c.arg("label") or "operator repeater", actor="operator")
        return 200, {"op": gate.summarize(res["op"], 8000), "hops": res["hops"]}

    @route("GET", "/api/evidence/verify")
    def ev_verify(self, c: Ctx):
        return 200, evidence.verify(c.eng)

    @route("GET", "/api/har")
    def har(self, c: Ctx):
        ids = [x for x in (c.q.get("ids") or "").split(",") if x] or None
        return 200, Raw(json.dumps(evidence.to_har(c.eng, ids), indent=1), "application/json", "m0nster-evidence.har")

    @route("POST", "/api/har/import")
    def har_import(self, c: Ctx):
        n = evidence.import_har(c.eng, c.arg("har") or {}, c.arg("label") or "har-import")
        return 200, {"imported": n, "note": "HAR imports are context only and can never prove a finding"}

    # ================================================================ verdicts / experiments
    @route("GET", "/api/verdicts")
    def verdicts(self, c: Ctx):
        return 200, {"verdicts": experiments.list_verdicts(c.eng, c.q.get("kind", ""), c.q.get("verdict", ""),
                                                           _int(c.q.get("limit"), 300)),
                     "stats": experiments.verdict_stats(c.eng)}

    @route("GET", r"/api/verdicts/([\w-]+)")
    def verdict(self, c: Ctx, vid: str):
        v = experiments.get_verdict(c.eng, vid)
        if not v:
            raise KeyError(vid)
        v["sealed_in_chain"] = vid in audit.sealed_ids(c.eng, "verdict.sealed", "verdict_id")
        return 200, v

    @route("GET", "/api/exp/kinds")
    def exp_kinds(self, c: Ctx):
        return 200, {"kinds": experiments.KINDS}

    @route("POST", "/api/exp")
    def exp(self, c: Ctx):
        kind = c.arg("kind")
        params = dict(c.arg("params") or {})
        params.setdefault("agent", "operator")
        return 202, self.d.jobs.submit(f"exp:{kind}", experiments.run, c.eng, kind, params)

    # ================================================================ findings
    @route("GET", "/api/findings")
    def findings_list(self, c: Ctx):
        return 200, {"findings": findings.list_(c.eng, c.q.get("status", "")), "stats": findings.stats(c.eng),
                     "statuses": findings.STATUSES}

    @route("POST", "/api/findings")
    def finding_new(self, c: Ctx):
        f = findings.create(c.eng, title=c.arg("title") or "", bug_class=c.arg("bug_class") or "",
                            target=c.arg("target") or "", endpoint=c.arg("endpoint") or "",
                            parameter=c.arg("parameter") or "", summary=c.arg("summary") or "",
                            verdict_ids=c.arg("verdict_ids") or [], op_ids=c.arg("op_ids") or [],
                            severity=c.arg("severity") or "", agent="operator", force=bool(c.arg("force")))
        return 200, f

    @route("GET", r"/api/findings/([\w-]+)")
    def finding(self, c: Ctx, fid: str):
        f = findings.get(c.eng, fid)
        if not f:
            raise KeyError(fid)
        f["gate_check"] = findings.gate_check(c.eng, fid)
        f["sealed_signoff"] = fid in audit.sealed_ids(c.eng, "finding.signoff", "id")
        f["gate_axes"], f["proof_bases"], f["severities"] = findings.GATE_AXES, findings.PROOF_BASIS, findings.SEVERITIES
        return 200, f

    @route("PATCH", r"/api/findings/([\w-]+)")
    def finding_patch(self, c: Ctx, fid: str):
        fields = {k: v for k, v in c.body.items() if k in findings.EDITABLE or k == "verdict_ids"}
        if "rival_explanations" in fields and isinstance(fields["rival_explanations"], str):
            fields["rival_explanations"] = [x.strip() for x in fields["rival_explanations"].splitlines() if x.strip()]
        return 200, findings.update(c.eng, fid, by="operator", **fields)

    @route("POST", r"/api/findings/([\w-]+)/status")
    def finding_status(self, c: Ctx, fid: str):
        return 200, findings.set_status(c.eng, fid, c.arg("status") or "", "operator", c.arg("note") or "")

    @route("POST", r"/api/findings/([\w-]+)/signoff")
    def finding_signoff(self, c: Ctx, fid: str):
        f = findings.signoff(c.eng, fid, (c.arg("by") or "operator")[:80], c.arg("note") or "", bool(c.arg("override")))
        return 200, f

    @route("POST", r"/api/findings/([\w-]+)/retest")
    def finding_retest(self, c: Ctx, fid: str):
        return 200, findings.add_retest(c.eng, fid, c.arg("result") or "", c.arg("verdict_id") or "", c.arg("note") or "",
                                        by="operator")

    @route("GET", r"/api/findings/([\w-]+)/report")
    def finding_report(self, c: Ctx, fid: str):
        plat = c.q.get("platform", c.cfg.get("program", {}).get("platform", "hackerone"))
        fmt = c.q.get("format", "md")
        if fmt == "html":
            return 200, Raw(report.finding_html(c.eng, fid, plat), "text/html; charset=utf-8")
        if fmt == "json":
            return 200, report.finding_json(c.eng, fid)
        md = report.finding_md(c.eng, fid, plat)
        if c.q.get("download"):
            return 200, Raw(md, "text/markdown; charset=utf-8", f"{fid}-{plat}.md")
        return 200, {"markdown": md, "platform": plat}

    @route("POST", "/api/cvss")
    def cvss_(self, c: Ctx):
        v = (c.arg("vector") or "").strip()
        if v.startswith("CVSS:4"):
            score, sev = cvss.score4(v)
            ok, why = cvss.validate4(v)
            return 200, {"version": "4.0", "score": score, "severity": sev, "valid": ok, "note": why}
        score, sev = cvss.score31(v)
        return 200, {"version": "3.1", "score": score, "severity": sev}

    # ================================================================ ledger / noise
    @route("GET", "/api/ledger")
    def ledger_(self, c: Ctx):
        return 200, {"ledger": ledger.list_(c.eng, c.q.get("bug_class", ""), c.q.get("target", ""), c.q.get("verdict", "")),
                     "stats": ledger.stats(c.eng), "reopen": ledger.reopen_candidates(c.eng)}

    @route("POST", r"/api/ledger/([\w-]+)/reopen")
    def ledger_reopen(self, c: Ctx, lid: str):
        return 200, {"reopened": ledger.reopen(c.eng, lid, c.arg("because") or "operator", "operator")}

    @route("GET", "/api/noise/catalog")
    def noise_catalog(self, c: Ctx):
        return 200, {"catalog": noise.CATALOG, "groups": noise.groups()}

    @route("POST", "/api/noise/check")
    def noise_check(self, c: Ctx):
        return 200, {"matches": noise.check(c.arg("title") or "", c.arg("description") or "")}

    # ================================================================ missions / terminals
    @route("GET", "/api/missions")
    def missions(self, c: Ctx):
        rows = db.all_(c.eng, "SELECT * FROM missions ORDER BY ts DESC LIMIT 100")
        live = self.d.missions.missions
        for r in rows:
            m = live.get(r["id"])
            r["alive"] = bool(m and m.alive())
            r["busy"] = bool(m and m.busy)
            if m:
                r["model"] = m.model
        return 200, {"missions": rows, "presets": claude_bridge.MISSION_PROMPTS}

    @route("POST", "/api/missions")
    def mission_start(self, c: Ctx):
        settings_gen.write(c.eng, c.cfg)
        kind = c.arg("kind") or "custom"
        prompt = c.arg("prompt") or claude_bridge.MISSION_PROMPTS.get(kind, "")
        if not prompt:
            raise ValueError("prompt required")
        return 200, self.d.missions.start(prompt, model=c.arg("model") or None, effort=c.arg("effort") or None,
                                          agent=c.arg("agent") or None, max_turns=_int(c.arg("max_turns")),
                                          budget=float(c.arg("budget")) if c.arg("budget") else None, kind=kind,
                                          permission_mode=c.arg("permission_mode") or "default")

    @route("GET", r"/api/missions/([\w-]+)/log")
    def mission_log(self, c: Ctx, mid: str):
        r = db.one(c.eng, "SELECT log_path FROM missions WHERE id=?", (mid,))
        if not r:
            raise KeyError(mid)
        after = _int(c.q.get("after"), 0)
        lines = []
        try:
            with open(r["log_path"], encoding="utf-8") as fh:
                for i, line in enumerate(fh):
                    if i >= after:
                        try:
                            lines.append(json.loads(line))
                        except ValueError:
                            pass
                    if len(lines) >= 500:
                        break
        except OSError:
            pass
        return 200, {"lines": lines, "next": after + len(lines)}

    @route("POST", r"/api/missions/([\w-]+)/(say|model|interrupt|stop|context|usage|mode)")
    def mission_act(self, c: Ctx, mid: str, act: str):
        m = self.d.missions.get(mid)
        if act == "say":
            m.say(c.arg("text") or "")
            return 200, {"ok": True}
        if act == "model":
            res = m.switch_model(c.arg("model") or "", by="operator")
            return 200, res
        if act == "interrupt":
            m.interrupt()
            return 200, {"ok": True}
        if act == "stop":
            m.stop()
            return 200, {"ok": True}
        if act == "context":
            return 200, m.context_usage()
        if act == "usage":
            return 200, m.plan_usage()
        m.set_permission_mode(c.arg("mode") or "default")
        return 200, {"ok": True}

    @route("GET", "/api/terminals")
    def terms(self, c: Ctx):
        return 200, {"terminals": [{"id": k, "alive": t.alive(), "model": getattr(t, "model", ""), "created": t.created}
                                   for k, t in self.d.terminals.items()], "supported": self.d.pty_supported}

    @route("POST", "/api/terminals")
    def term_new(self, c: Ctx):
        return 200, self.d.new_terminal(c.arg("model") or None, c.arg("effort") or None, c.arg("prompt") or None)

    @route("POST", r"/api/terminals/([\w-]+)/(model|close)")
    def term_act(self, c: Ctx, tid: str, act: str):
        t = self.d.terminals.get(tid)
        if not t:
            raise KeyError(tid)
        if act == "close":
            t.close()
            self.d.terminals.pop(tid, None)
            return 200, {"ok": True}
        model = c.arg("model") or ""
        if not models.valid_model(model):
            raise ValueError("invalid model")
        old = getattr(t, "model", "")
        t.switch_model(model)
        t.model = model
        db.insert(c.eng, "model_events", {"ts": now(), "session": f"terminal {tid}", "scope": "terminal",
                                          "from_model": old, "to_model": model, "reason": "live switch from dashboard"})
        return 200, {"ok": True, "from": old, "to": model}

    @route("GET", "/api/claude")
    def claude_(self, c: Ctx):
        t, data = self._claude_cache
        if time.time() - t > 30 or c.q.get("refresh"):
            data = claude_bridge.status(c.cfg)
            self._claude_cache = (time.time(), data)
        return 200, data

    # ================================================================ Model Studio
    def _model_state(self, eng: Eng) -> dict:
        cfg = config.load(eng)
        mc = cfg.get("models", {})
        latest = db.all_(eng, "SELECT session, to_model, MAX(ts) AS ts, scope FROM model_events GROUP BY session "
                              "ORDER BY ts DESC LIMIT 30")
        usage = {}
        for r in db.all_(eng, "SELECT k, v FROM meta WHERE k LIKE 'model_usage:%'"):
            try:
                usage[r["k"].split(":", 1)[1]] = json.loads(r["v"])
            except ValueError:
                pass
        rl = db.meta_get(eng, "plan_rate_limits")
        return {"registry": models.registry(), "config": mc, "routes": models.route_table(mc),
                "settings_patch": {k: v for k, v in models.settings_patch(mc).items()},
                "history": list(reversed(mc.get("history", [])))[:50],
                "timeline": db.all_(eng, "SELECT * FROM model_events ORDER BY ts DESC LIMIT 80"),
                "active": latest,
                "missions": [{"id": m.id, "model": m.model, "alive": m.alive(), "busy": m.busy}
                             for m in self.d.missions.missions.values()],
                "terminals": [{"id": k, "model": getattr(t, "model", ""), "alive": t.alive()} for k, t in self.d.terminals.items()],
                "usage": usage, "plan_limits": json.loads(rl) if rl else {}}

    @route("GET", "/api/models")
    def models_get(self, c: Ctx):
        st = self._model_state(c.eng)
        raw = db.meta_get(c.eng, "cli_probe")
        st["cli"] = json.loads(raw) if raw else None
        return 200, st

    @route("POST", "/api/models/refresh")
    def models_refresh(self, c: Ctx):
        """Live model list + plan usage straight from the installed Claude Code CLI."""
        res = claude_bridge.cli_probe(c.cfg)
        if res.get("ok"):
            db.meta_set(c.eng, "cli_probe", json.dumps(res))
        return 200, res

    @route("POST", "/api/models")
    def models_set(self, c: Ctx):
        eng = c.eng
        cfg = config.load(eng)
        mc = cfg.setdefault("models", models.default_models())
        op = c.arg("op")
        val = c.arg("model")
        if val not in (None, "") and not models.valid_model(str(val)):
            raise ValueError(f"invalid model id {val!r}")
        if op == "preset":
            mc = cfg["models"] = models.apply_preset(mc, c.arg("plan") or "max5")
            models.record_switch(mc, "preset", c.arg("plan"), "", c.arg("plan"))
        elif op == "role":
            role = c.arg("role")
            if role not in models.ROLES:
                raise ValueError(f"role must be one of {models.ROLES}")
            old = mc.setdefault("roles", {}).get(role, "")
            mc["roles"][role] = val or "inherit"
            models.record_switch(mc, "role", role, old, mc["roles"][role])
        elif op == "agent":
            agent = c.arg("agent")
            if agent not in models.AGENT_ROLES:
                raise ValueError("unknown agent")
            old = mc.setdefault("agents", {}).get(agent, "")
            if val:
                mc["agents"][agent] = val
            else:
                mc["agents"].pop(agent, None)
            models.record_switch(mc, "agent", agent, old, val or "(role default)")
        elif op == "pin":
            alias = c.arg("alias")
            if alias not in models.PIN_ENV:
                raise ValueError(f"alias must be one of {list(models.PIN_ENV)}")
            old = mc.setdefault("pins", {}).get(alias, "")
            mc["pins"][alias] = val or ""
            models.record_switch(mc, "pin", alias, old, val or "(latest)")
        elif op == "effort":
            role, lvl = c.arg("role"), c.arg("level")
            if lvl not in models.EFFORTS:
                raise ValueError(f"effort must be one of {models.EFFORTS}")
            mc.setdefault("effort", {})[role] = lvl
        elif op == "fallback":
            fb = [m for m in (c.arg("models") or []) if m][:3]
            for m in fb:
                if not models.valid_model(m):
                    raise ValueError(f"invalid fallback {m}")
            mc["fallback"] = fb
        elif op == "parallel":
            mc["parallel"] = max(1, min(8, _int(c.arg("n"), 1)))
        elif op == "max_missions":
            mc["max_missions"] = max(1, min(6, _int(c.arg("n"), 2)))
        elif op == "flag":
            mc["switch_on_flag"] = bool(c.arg("value"))
        elif op == "limit_guard":
            lg = mc.setdefault("limit_guard", {})
            for k in ("enabled", "warn_at", "downshift_to"):
                if c.arg(k) is not None:
                    lg[k] = c.arg(k)
        else:
            raise ValueError("op must be preset|role|agent|pin|effort|fallback|parallel|max_missions|flag|limit_guard")
        config.save(eng, cfg)
        written = settings_gen.write(eng, cfg)
        audit.append(eng, "operator", "models.changed", {"op": op, "detail": {k: v for k, v in c.body.items() if k != "op"}})
        events.emit(eng, "models.changed", f"Model Studio: {op} " + json.dumps({k: v for k, v in c.body.items() if k != 'op'})[:160],
                    actor="operator")
        live = []
        if c.arg("live") and op == "role" and c.arg("role") == "main" and val:
            live = self._live(val, "all")
        st = self._model_state(eng)
        st["written"], st["live"] = written, live
        return 200, st

    def _live(self, model: str, target: str) -> list[dict]:
        out = []
        if target in ("all", "missions"):
            out += self.d.missions.switch_all(model)
        if target.startswith("mission:"):
            out.append({"id": target[8:], **self.d.missions.get(target[8:]).switch_model(model)})
        if target in ("all", "terminals") or target.startswith("terminal:"):
            for k, t in list(self.d.terminals.items()):
                if target.startswith("terminal:") and k != target[9:]:
                    continue
                if t.alive():
                    old = getattr(t, "model", "")
                    t.switch_model(model)
                    t.model = model
                    db.insert(self.d.eng, "model_events", {"ts": now(), "session": f"terminal {k}", "scope": "terminal",
                                                          "from_model": old, "to_model": model, "reason": "live switch"})
                    out.append({"id": k, "ok": True, "from": old, "to": model})
        return out

    @route("POST", "/api/models/live")
    def models_live(self, c: Ctx):
        model = c.arg("model") or ""
        if not models.valid_model(model):
            raise ValueError("invalid model id")
        res = self._live(model, c.arg("target") or "all")
        audit.append(c.eng, "operator", "models.live", {"model": model, "target": c.arg("target") or "all"})
        return 200, {"results": res}

    # ================================================================ agents / skills / knowledge
    @route("GET", "/api/agents")
    def agents(self, c: Ctx):
        mc = c.cfg.get("models", {})
        routes_ = models.route_table(mc)["agents"]
        agents_, skills_ = [], []
        for f in sorted((PLUGIN_ROOT / "agents").glob("*.md")):
            fm = _frontmatter(f.read_text(encoding="utf-8"))
            name = fm.get("name", f.stem)
            agents_.append({"name": name, "description": fm.get("description", ""), "color": fm.get("color", ""),
                            "frontmatter_model": fm.get("model", "inherit"), "role": models.role_of(name),
                            "route": routes_.get(name), "effective_model": models.model_for(mc, agent=name)})
        for f in sorted((PLUGIN_ROOT / "skills").glob("*/SKILL.md")):
            fm = _frontmatter(f.read_text(encoding="utf-8"))
            skills_.append({"name": fm.get("name", f.parent.name), "description": fm.get("description", ""),
                            "slash": f"/m0nster:{fm.get('name', f.parent.name)}"})
        return 200, {"agents": agents_, "skills": skills_}

    @route("GET", "/api/knowledge")
    def knowledge(self, c: Ctx):
        items = []
        for f in sorted(KNOWLEDGE_DIR.glob("*")):
            if f.suffix in (".json", ".md"):
                meta = {}
                if f.suffix == ".json":
                    try:
                        d = json.loads(f.read_text(encoding="utf-8"))
                        meta = {"title": d.get("title", f.stem), "source": d.get("source", ""),
                                "items": len(d.get("items", []))}
                    except ValueError:
                        pass
                items.append({"name": f.name, **meta})
        return 200, {"knowledge": items}

    @route("GET", r"/api/knowledge/([\w.\-]+)")
    def knowledge_item(self, c: Ctx, name: str):
        p = (KNOWLEDGE_DIR / name).resolve()
        if p.parent != KNOWLEDGE_DIR.resolve() or not p.exists():
            raise KeyError(name)
        txt = p.read_text(encoding="utf-8")
        return 200, json.loads(txt) if p.suffix == ".json" else {"markdown": txt}

    # ================================================================ settings / RoE / vault / notify
    @route("GET", "/api/config")
    def config_get(self, c: Ctx):
        cfg = c.cfg
        sec = config.load_secret(c.eng, "notify")
        return 200, {"config": cfg, "autonomy_levels": config.AUTONOMY, "noise_profiles": config.NOISE_PROFILES,
                     "notify_channels": {k: bool(v) for k, v in sec.items() if k != "email"} |
                                        {"email": bool((sec.get("email") or {}).get("host"))},
                     "cage": settings_gen.cage_mode(cfg)}

    @route("POST", "/api/config")
    def config_set(self, c: Ctx):
        path, value = c.arg("path") or "", c.arg("value")
        if path.split(".")[0] in ("scope_lock_sha256", "version", "created") or path.startswith("models"):
            raise PermissionError(f"{path} is managed elsewhere (scope confirm / Model Studio)")
        value = _ui_config_value(path, value)
        cfg = c.cfg
        config.set_path(cfg, path, value)
        config.save(c.eng, cfg)
        written = settings_gen.write(c.eng, cfg)
        audit.append(c.eng, "operator", "config.set", {"path": path, "value": truncate(json.dumps(value), 300)})
        events.emit(c.eng, "config.set", f"RoE {path} = {truncate(json.dumps(value), 120)}", actor="operator")
        return 200, {"config": config.load(c.eng), "written": written}

    @route("GET", "/api/sessions")
    def sessions_(self, c: Ctx):
        return 200, {"sessions": [{**s, **vault.describe(c.eng, s["name"])} for s in vault.names(c.eng)]}

    @route("POST", "/api/sessions")
    def session_add(self, c: Ctx):
        name = re.sub(r"[^\w.-]", "_", c.arg("name") or "")[:40]
        if not name:
            raise ValueError("name required")
        hdrs = {}
        for line in (c.arg("headers") or "").splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                hdrs[k.strip()] = v.strip()
        vault.save(c.eng, name, headers=hdrs or None, cookie_header=c.arg("cookie") or None,
                   bearer=c.arg("bearer") or None, role=c.arg("role") or "", tenant=c.arg("tenant") or "",
                   note=c.arg("note") or "", origin="dashboard")
        audit.append(c.eng, "operator", "session.saved", {"name": name})
        return 200, vault.describe(c.eng, name)

    @route("POST", "/api/sessions/capture")
    def session_capture(self, c: Ctx):
        from . import browser
        name = re.sub(r"[^\w.-]", "_", c.arg("name") or "")[:40]
        return 202, self.d.jobs.submit("session-capture", browser.capture_session, c.eng, name, c.arg("login_url") or "",
                                       c.arg("role") or "", c.arg("tenant") or "")

    @route("DELETE", r"/api/sessions/([\w.\-]+)")
    def session_del(self, c: Ctx, name: str):
        p = vault.path(c.eng, name)
        if p.exists():
            p.unlink()
        db.connect(c.eng).execute("DELETE FROM vault WHERE name=?", (name,))
        audit.append(c.eng, "operator", "session.deleted", {"name": name})
        return 200, {"deleted": name}

    @route("POST", "/api/notify")
    def notify_set(self, c: Ctx):
        sec = config.load_secret(c.eng, "notify")
        for k in ("discord_webhook", "slack_webhook", "telegram_bot_token", "telegram_chat_id", "webhook_url"):
            if c.arg(k) is not None:
                sec[k] = c.arg(k)
        if c.arg("email") is not None:
            sec["email"] = c.arg("email")
        config.save_secret(c.eng, "notify", sec)
        if c.arg("events") is not None:
            cfg = c.cfg
            cfg.setdefault("notify", {})["events"] = c.arg("events")
            config.save(c.eng, cfg)
        return 200, {"channels": {k: bool(v) for k, v in sec.items()}}

    @route("POST", "/api/notify/test")
    def notify_test(self, c: Ctx):
        return 200, {"sent": notify.send(c.eng, "test", "Test notification", "M0NSTER can reach you here.")}

    # ================================================================ audit / compliance / reports
    @route("GET", "/api/audit")
    def audit_(self, c: Ctx):
        return 200, {"records": list(reversed(audit.tail(c.eng, _int(c.q.get("n"), 200)))), "verify": audit.verify(c.eng)}

    @route("GET", "/api/apts")
    def apts_(self, c: Ctx):
        return 200, apts.assess(c.eng)

    @route("GET", "/api/doctor")
    def doctor_(self, c: Ctx):
        return 200, {"checks": doctor.run()}

    @route("GET", "/api/report/engagement")
    def report_eng(self, c: Ctx):
        md = report.engagement_md(c.eng)
        if c.q.get("format") == "html":
            return 200, Raw(report._html_page("M0NSTER engagement report", report.md_to_html(md)), "text/html; charset=utf-8")
        if c.q.get("download"):
            return 200, Raw(md, "text/markdown; charset=utf-8", "engagement-report.md")
        return 200, {"markdown": md}

    @route("GET", "/api/report/sarif")
    def report_sarif(self, c: Ctx):
        return 200, Raw(json.dumps(report.sarif(c.eng), indent=1), "application/json", "m0nster.sarif")


# Rules of Engagement the browser may change. Everything else (DoS / brute-force
# switches, OSINT and install allowlists, the claude binary and its arguments,
# dashboard hosts) stays a deliberate terminal action: `m0n config set`.
_UI_ENUMS = {
    "autonomy": tuple(config.AUTONOMY), "noise_profile": tuple(config.NOISE_PROFILES),
    "rules.state_changing": ("approve", "allow", "deny"), "approvals.channel": ("terminal", "dashboard", "auto"),
    "cage.mode": ("auto", "sandbox", "hook"), "program.platform": ("hackerone", "bugcrowd", "intigriti", "yeswehack", "generic"),
    "identification.user_agent": ("browser", "custom", "default"),
}
_UI_BOOLS = {"cage.mitm", "cage.strict_evidence", "oob.enabled", "rules.stop_at_precondition", "rules.redact_pii",
             "rules.web_research", "rules.allow_installs"}
_UI_NUMS = {"approvals.timeout": (30, 3600), "health.error_ratio": (0.05, 1.0), "health.min_samples": (5, 10000),
            "health.window_s": (10, 3600), "health.halt_s": (30, 86400), "rules.max_requests_per_round": (10, 20000)}
_UI_TEXT = {"gate.upstream_proxy", "oob.server", "identification.custom_ua", "identification.ua_suffix", "program.name",
            "program.url", "program.handle", "program.policy_url", "program.notes"}


def _ui_config_value(path: str, value):
    if path in _UI_ENUMS:
        if value not in _UI_ENUMS[path]:
            raise ValueError(f"{path} must be one of {', '.join(_UI_ENUMS[path])}")
        return value
    if path in _UI_BOOLS:
        return bool(value)
    if path in _UI_NUMS:
        lo, hi = _UI_NUMS[path]
        v = float(value)
        if not lo <= v <= hi:
            raise ValueError(f"{path} must be between {lo} and {hi}")
        return int(v) if float(lo).is_integer() and float(hi).is_integer() and v.is_integer() else v
    if path in _UI_TEXT:
        v = str(value or "").strip()
        if path == "gate.upstream_proxy" and v and not re.match(r"^(https?|socks5h?)://[\w.\-\[\]:]+/?$", v):
            raise ValueError("upstream proxy must look like http://127.0.0.1:8080")
        return v[:2000]
    if path == "window":
        if not isinstance(value, dict):
            raise ValueError("window must be {start, end, tz}")
        w = {k: str(value.get(k) or "").strip()[:40] for k in ("start", "end", "tz")}
        w["tz"] = w["tz"] or "UTC"
        test = {"window": w}
        ok, why = state.window_status(test)
        if "unparseable" in why:
            raise ValueError(why)
        return w
    if path == "identification.headers":
        if not isinstance(value, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in value.items()):
            raise ValueError("identification headers must be a {name: value} object")
        for k in value:
            if not re.match(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,80}$", k):
                raise ValueError(f"invalid header name {k!r}")
        return {k: v.replace("\r", "").replace("\n", "")[:400] for k, v in value.items()}
    if path == "notify.events":
        if not isinstance(value, list):
            raise ValueError("notify.events must be a list")
        return [str(x)[:60] for x in value][:40]
    raise PermissionError(f"{path} can only be changed from your terminal: m0n config set {path} <value>")


def _read_campaign(eng: Eng) -> dict | None:
    from .util import read_json
    return read_json(eng.state / "campaign.json", None)


def _plan_meter(eng: Eng) -> dict | None:
    """The fullest subscription window we know about, as a 0..1 fraction.
    Live rate_limit_event data (fractions) wins over the last `m0n models refresh`
    probe (get_usage reports percentages 0..100)."""
    best = None
    try:
        live = json.loads(db.meta_get(eng, "plan_rate_limits") or "{}") or {}
    except ValueError:
        live = {}
    for k, i in live.items():
        if isinstance(i, dict) and isinstance(i.get("utilization"), (int, float)):
            cand = {"window": k, "used": float(i["utilization"]), "status": i.get("status"),
                    "resets": i.get("resetsAt"), "source": "live"}
            if best is None or cand["used"] > best["used"]:
                best = cand
    if best:
        return best
    try:
        probe = json.loads(db.meta_get(eng, "cli_probe") or "null") or {}
    except ValueError:
        probe = {}
    for k, i in (((probe.get("usage") or {}).get("rate_limits")) or {}).items():
        if isinstance(i, dict) and isinstance(i.get("utilization"), (int, float)):
            cand = {"window": k, "used": float(i["utilization"]) / 100.0, "status": None,
                    "resets": i.get("resets_at"), "source": "probe", "ts": probe.get("ts")}
            if best is None or cand["used"] > best["used"]:
                best = cand
    return best


def _frontmatter(text: str) -> dict:
    if not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    out = {}
    for line in text[3:end].splitlines():
        if ":" in line and not line.startswith(" "):
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip().strip('"')
    return out


def notify_now(eng: Eng, kind: str, title: str, body: str) -> None:
    db.insert(eng, "notifications", {"ts": now(), "kind": kind, "title": title, "body": body, "status": "pending"})


_ = base64  # reserved for binary bodies
