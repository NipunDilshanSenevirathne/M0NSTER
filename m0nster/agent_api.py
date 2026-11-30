"""The agent-facing API, served by the daemon at http://m0nster.gate/ through
the gate proxy port (that is the only address a sandboxed command can reach).

Every operation here runs in the daemon - outside the agent's sandbox - so the
gate can record evidence and seal it with the HMAC audit key. Nothing in this
API changes scope, approvals, sign-off or the kill switch: those are operator
endpoints on the token-protected dashboard."""
from __future__ import annotations

import base64
import json
import threading
import traceback
from urllib.parse import parse_qs

from . import __version__, config, events, evidence, experiments, gate, oob, recon, scope, state, vault
from .paths import Eng
from .util import new_id, now, truncate


class Jobs:
    def __init__(self, eng: Eng):
        self.eng = eng
        self.jobs: dict[str, dict] = {}
        self.lock = threading.Lock()

    def submit(self, kind: str, fn, *args) -> dict:
        jid = new_id("J", 3)
        job = {"id": jid, "kind": kind, "status": "running", "ts": now(), "result": None, "error": None}
        with self.lock:
            self.jobs[jid] = job
            for old in sorted(self.jobs.values(), key=lambda j: j["ts"])[:-200]:
                self.jobs.pop(old["id"], None)

        def work():
            try:
                job["result"] = fn(*args)
                job["status"] = "done"
                events.emit(self.eng, "job.done", f"{kind} job {jid} finished", {"id": jid}, actor="daemon",
                            level="success")
            except Exception as e:  # noqa: BLE001
                job["status"], job["error"] = "error", f"{e}"
                job["trace"] = traceback.format_exc()[-2000:]
                events.emit(self.eng, "job.error", f"{kind} job {jid} failed: {e}", actor="daemon", level="error")
            job["ended"] = now()

        threading.Thread(target=work, daemon=True, name=f"job-{jid}").start()
        return {"id": jid, "kind": kind, "status": "running"}

    def get(self, jid: str) -> dict | None:
        return self.jobs.get(jid)

    def list(self) -> list[dict]:
        return [{k: v for k, v in j.items() if k not in ("result", "trace")} for j in
                sorted(self.jobs.values(), key=lambda j: -j["ts"])]


def _headers(h) -> list[tuple[str, str]]:
    if not h:
        return []
    if isinstance(h, dict):
        return [(str(k), str(v)) for k, v in h.items()]
    out = []
    for item in h:
        if isinstance(item, (list, tuple)) and len(item) == 2:
            out.append((str(item[0]), str(item[1])))
        elif isinstance(item, str) and ":" in item:
            k, v = item.split(":", 1)
            out.append((k.strip(), v.strip()))
    return out


def _body(p: dict) -> bytes | None:
    if p.get("body_b64"):
        return base64.b64decode(p["body_b64"])
    b = p.get("body")
    if b is None:
        return None
    if isinstance(b, (dict, list)):
        return json.dumps(b).encode()
    return str(b).encode()


class AgentAPI:
    def __init__(self, eng: Eng, jobs: Jobs | None = None):
        self.eng = eng
        self.jobs = jobs or Jobs(eng)

    def handle(self, method: str, path: str, query: str, body: bytes) -> tuple[int, dict]:
        try:
            p = json.loads(body.decode() or "{}") if body else {}
        except ValueError:
            return 400, {"error": "body must be JSON"}
        q = {k: v[-1] for k, v in parse_qs(query or "").items()}
        try:
            return self._route(method.upper(), path.rstrip("/") or "/", p, q)
        except PermissionError as e:
            return 403, {"error": str(e)}
        except (KeyError, ValueError) as e:
            return 400, {"error": f"{type(e).__name__}: {e}"}
        except Exception as e:  # noqa: BLE001
            return 500, {"error": f"{type(e).__name__}: {e}", "trace": traceback.format_exc()[-1500:]}

    def _route(self, m: str, path: str, p: dict, q: dict) -> tuple[int, dict]:
        eng = self.eng
        if path in ("/", "/api", "/api/status"):
            cfg = config.load(eng)
            lock = scope.load_lock(eng, cfg)
            ok, why = state.window_status(cfg)
            g = gate.get_gate(eng, actor="agent", source="gate")
            return 200, {"m0nster": __version__, "engagement": cfg.get("name"), "killed": state.killed(eng),
                         "paused": state.paused(eng), "window": why, "in_window": ok,
                         "scope_lock": lock.sha256[:16] if lock else None, "autonomy": cfg.get("autonomy"),
                         "noise_profile": cfg.get("noise_profile"), "governor": g.gov.stats(),
                         "halted_hosts": state.halted_hosts(eng), "oob": oob.status(eng),
                         "sessions": [s["name"] for s in vault.names(eng)]}
        if path == "/api/check" and m in ("GET", "POST"):
            cfg = config.load(eng)
            target = p.get("target") or q.get("target") or ""
            d = scope.decide(eng, cfg, target, tunnel=bool(p.get("tunnel")))
            return 200, d.as_dict()
        if path == "/api/probe" and m == "POST":
            g = gate.get_gate(eng, actor="agent", source="gate")
            res = g.probe(p.get("method", "GET"), p["url"], _headers(p.get("headers")), _body(p),
                          session=p.get("session") or None, follow=bool(p.get("follow")),
                          max_hops=p.get("max_hops"), label=truncate(p.get("label", ""), 200),
                          round_id=p.get("round") or None, actor=p.get("actor") or "agent")
            n = int(p.get("preview", 1500))
            return 200, {"op": gate.summarize(res["op"], n), "hops": res["hops"],
                         "chain": [gate.summarize(h, 300) for h in res["chain"][:-1]]}
        if path == "/api/exp" and m == "POST":
            kind = p.get("kind") or q.get("kind")
            return 200, experiments.run(eng, kind, p.get("params") or {})
        if path == "/api/replay" and m == "POST":
            res = evidence.replay(eng, p["op"], session=p.get("session", "__same__"),
                                  strip_session=bool(p.get("strip_session")),
                                  set_headers=_headers(p.get("set_headers")), drop_headers=p.get("drop_headers"),
                                  url=p.get("url"), method=p.get("method"), body=_body(p),
                                  label=p.get("label", ""))
            return 200, {"op": gate.summarize(res["op"], int(p.get("preview", 1500))), "hops": res["hops"]}
        if path == "/api/recon" and m == "POST":
            step = p.get("step", "full")
            if p.get("wait"):
                return 200, recon.run_step(eng, step, p.get("params") or {})
            return 202, self.jobs.submit(f"recon:{step}", recon.run_step, eng, step, p.get("params") or {})
        if path == "/api/jobs" and m == "GET":
            return 200, {"jobs": self.jobs.list()}
        if path.startswith("/api/jobs/") and m == "GET":
            j = self.jobs.get(path.rsplit("/", 1)[-1])
            return (200, j) if j else (404, {"error": "no such job"})
        if path == "/api/oob/new" and m == "POST":
            t = oob.new_token(eng, p.get("purpose", ""), p.get("op"))
            if not t:
                return 503, {"error": "OOB listener not running (install interactsh-client; the daemon starts it)",
                             "status": oob.status(eng)}
            return 200, t
        if path.startswith("/api/oob/") and m == "GET":
            tok = path.rsplit("/", 1)[-1]
            wait_s = int(q.get("wait", 0) or 0)
            hits = oob.wait(eng, tok, wait_s) if wait_s else oob.interactions(eng, tok)
            return 200, {"token": tok, "interactions": hits}
        return 404, {"error": f"no agent endpoint {m} {path}"}
