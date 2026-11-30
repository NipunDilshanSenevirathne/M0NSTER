"""The gate: every request M0NSTER itself sends passes through here.

Order of checks (any failure = no socket is ever opened):
  kill switch -> pause -> engagement window -> scope lock (deny beats allow,
  DNS-rebinding guard) -> auto-halted host -> critical-asset policy ->
  state-changing policy -> per-round request budget -> noise governor.
Then the exchange is written byte-for-byte to the evidence store and sealed
into the HMAC audit chain. A claim can only ever cite a sealed operation id.
"""
from __future__ import annotations

import fnmatch
import os
import re
import threading
from urllib.parse import urljoin

from . import audit, config, db, events, fingerprint, netio, scope, state, vault
from .governor import Governor
from .paths import Eng
from .redact import mask_value
from .util import new_id, now, sha256_bytes, truncate, write_bytes_private

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/142.0.0.0 Safari/537.36")
REDIRECTS = {301, 302, 303, 307, 308}


def blob_path(eng: Eng, sha: str):
    return eng.evidence / "bodies" / sha[:2] / f"{sha}.bin"


def store_blob(eng: Eng, data: bytes) -> str:
    sha = sha256_bytes(data or b"")
    p = blob_path(eng, sha)
    if not p.exists():
        write_bytes_private(p, data or b"")
    return sha


def load_blob(eng: Eng, sha: str | None) -> bytes:
    if not sha:
        return b""
    try:
        return blob_path(eng, sha).read_bytes()
    except OSError:
        return b""


class Gate:
    def __init__(self, eng: Eng, actor: str = "gate", source: str = "gate"):
        self.eng, self.actor, self.source = eng, actor, source
        self._cfg: dict | None = None
        self._mtime = 0.0
        self._lock = threading.Lock()
        cfg = self.cfg
        self.gov = Governor(cfg.get("noise_profile", "balanced"), cfg.get("health"))

    # -------------------------------------------------------------- config
    @property
    def cfg(self) -> dict:
        try:
            mt = os.path.getmtime(self.eng.config)
        except OSError:
            mt = 0
        if self._cfg is None or mt != self._mtime:
            with self._lock:
                self._cfg = config.load(self.eng)
                self._mtime = mt
                if hasattr(self, "gov"):
                    self.gov.set_profile(self._cfg.get("noise_profile", "balanced"))
        return self._cfg  # type: ignore[return-value]

    # -------------------------------------------------------------- policy
    def preflight(self, method: str, url: str, *, tunnel: bool = False, round_id: str | None = None,
                  layer_hint: str = "") -> scope.Decision:
        eng, cfg = self.eng, self.cfg
        k = state.killed(eng)
        if k:
            return scope.Decision(False, f"KILL SWITCH engaged ({k.get('reason', '')})", "deny")
        p = state.paused(eng)
        if p:
            return scope.Decision(False, f"engagement paused by operator ({p.get('reason', '')})", "deny")
        ok, why = state.window_status(cfg)
        if not ok:
            return scope.Decision(False, why, "deny")
        d = scope.decide(eng, cfg, url, tunnel=tunnel)
        if not d.allowed:
            return d
        halts = state.halted_hosts(eng)
        if d.host in halts:
            return scope.Decision(False, f"host auto-halted for health: {halts[d.host]['reason']}", "deny", host=d.host)
        if d.layer == "scope":
            m = (method or "GET").upper()
            for ca in cfg.get("critical_assets", []):
                if fnmatch.fnmatch(d.host, (ca.get("pattern") or "").lower()):
                    pol = ca.get("policy", "read-only")
                    if pol == "no-test":
                        return scope.Decision(False, f"critical asset {ca['pattern']} is marked no-test", "deny", host=d.host)
                    if pol == "read-only" and m not in SAFE_METHODS and not tunnel:
                        return scope.Decision(False, f"critical asset {ca['pattern']} is read-only; {m} refused", "deny", host=d.host)
            if m not in SAFE_METHODS and not tunnel and cfg.get("rules", {}).get("state_changing") == "deny":
                return scope.Decision(False, "state-changing requests are disabled by the Rules of Engagement", "deny", host=d.host)
            if round_id:
                cap = int(cfg.get("rules", {}).get("max_requests_per_round") or 0)
                if cap and db.scalar(eng, "SELECT COUNT(*) FROM ops WHERE round_id=?", (round_id,)) >= cap:
                    return scope.Decision(False, f"round {round_id} exhausted its request budget ({cap})", "deny", host=d.host)
        return d

    def log_decision(self, d: scope.Decision, target: str, actor: str, detail: dict | None = None) -> None:
        try:
            db.insert(self.eng, "decisions", {"ts": now(), "layer": d.layer, "actor": actor, "target": target[:500],
                                              "allowed": int(d.allowed), "reason": d.reason[:500],
                                              "rule": d.rule, "detail": detail or {}})
            if not d.allowed:
                audit.append(self.eng, actor, "scope.denied", {"target": target[:300], "reason": d.reason[:300]})
        except Exception:
            pass

    def identify(self, headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
        idc = self.cfg.get("identification", {})
        have = {k.lower() for k, _ in headers}
        out = list(headers)
        if "user-agent" not in have:
            mode = idc.get("user_agent", "browser")
            ua = BROWSER_UA if mode == "browser" else (idc.get("custom_ua") or "M0NSTER/1.0")
            if idc.get("ua_suffix"):
                ua += " " + idc["ua_suffix"]
            out.append(("User-Agent", ua))
        if "accept" not in have:
            out.append(("Accept", "*/*"))
        for k, v in (idc.get("headers") or {}).items():
            if k.lower() not in have:
                out.append((k, v))
        return out

    # -------------------------------------------------------------- recording
    def record(self, method: str, url: str, sent_headers: list, body: bytes | None, resp: netio.Resp, *,
               session: str | None, label: str = "", round_id: str | None = None,
               redirect_of: str | None = None, actor: str | None = None, echo_extra: list | None = None,
               blocked: str | None = None, source: str | None = None) -> dict:
        eng = self.eng
        op_id = new_id("op", 4, "_")
        sch, host, port, path = scope.split_target(url)
        secrets_ = vault.secret_values(eng)   # always: tokens can arrive outside a named session (e.g. jwt legs)
        shown_headers = []
        for k, v in sent_headers:
            vv = v
            for s in secrets_:
                if s and s in vv:
                    vv = vv.replace(s, "{{session:" + (session or "?") + "}}")
            shown_headers.append([k, vv])
        raw_req = netio.raw_request_bytes(method, url, sent_headers, body)
        req_sha = store_blob(eng, raw_req)
        resp_sha = store_blob(eng, resp.body) if resp.status is not None else None
        text = fingerprint.body_text(resp.headers, resp.body) if resp.status is not None else ""
        echoes = fingerprint.echo_values(url, body, echo_extra)
        origin, reasons = (fingerprint.origin_assessment(resp.status, resp.headers, text)
                           if resp.status is not None else ("none", [blocked or resp.error or "no response"]))
        row = {
            "id": op_id, "ts": now(), "source": source or self.source, "actor": actor or self.actor,
            "method": method, "url": url, "scheme": sch, "host": host, "port": port, "path": path,
            "req_headers": shown_headers, "req_body_sha": req_sha, "req_len": len(body or b""),
            "status": resp.status, "resp_headers": resp.headers, "resp_body_sha": resp_sha,
            "resp_len": len(resp.body or b""), "body_md5": __import__("hashlib").md5(resp.body or b"").hexdigest(),
            "body_fp": fingerprint.fp(text, echoes) if resp.status is not None else None,
            "origin": origin, "origin_reasons": reasons, "telltale": fingerprint.telltale(resp.headers),
            "elapsed_ms": resp.elapsed_ms, "session_name": session, "label": label[:200],
            "round_id": round_id, "redirect_of": redirect_of,
            "error": blocked or resp.error,
        }
        db.insert(eng, "ops", row)
        sealed = audit.append(eng, actor or self.actor, "op.recorded",
                              {"op": op_id, "method": method, "url": url[:500], "status": resp.status,
                               "req_sha": req_sha, "resp_sha": resp_sha, "source": row["source"],
                               "blocked": bool(blocked)})
        if sealed:
            db.update(eng, "ops", "id", op_id, {"sealed": 1})
        row["sealed"] = 1 if sealed else 0
        if resp.status is not None and not blocked:
            _feed_graph(eng, self.cfg, url, resp.status, row["source"])
        preview = text
        for s in secrets_:
            if s and s in preview:
                preview = preview.replace(s, "{{session-secret}}")
        row["preview"] = truncate(preview, 6000)
        row["truncated"] = resp.truncated
        return row

    # -------------------------------------------------------------- probe
    def probe(self, method: str, url: str, headers: list[tuple[str, str]] | None = None,
              body: bytes | None = None, *, session: str | None = None, follow: bool = False,
              max_hops: int | None = None, label: str = "", round_id: str | None = None,
              actor: str = "agent", echo_extra: list | None = None) -> dict:
        cfg = self.cfg
        gcfg = cfg.get("gate", {})
        max_hops = int(max_hops if max_hops is not None else gcfg.get("max_hops", 5))
        method = (method or "GET").upper()
        hops: list[dict] = []
        cur_url, cur_method, cur_body, prev = url, method, body, None
        for _ in range(max_hops + 1):
            d = self.preflight(cur_method, cur_url, round_id=round_id)
            self.log_decision(d, cur_url, actor, {"method": cur_method, "hop": len(hops)})
            if not d.allowed:
                rec = self.record(cur_method, cur_url, [], cur_body, netio.Resp(error="BLOCKED"),
                                  session=session, label=label, round_id=round_id, redirect_of=prev,
                                  actor=actor, blocked=f"BLOCKED by cage: {d.reason}")
                rec["blocked"] = True
                rec["decision"] = d.as_dict()
                hops.append(rec)
                break
            hdrs = self.identify(list(headers or []))
            if session:
                hdrs = vault.apply(self.eng, session, cur_url, hdrs)
            pin = d.resolved[0] if d.resolved else None
            self.gov.acquire(d.host)
            resp = netio.send(cur_method, cur_url, hdrs, cur_body, timeout=float(gcfg.get("timeout", 25)),
                              verify_tls=bool(gcfg.get("verify_tls", False)), pin_ip=pin,
                              upstream_proxy=gcfg.get("upstream_proxy") or None,
                              max_body=int(gcfg.get("max_body", 8_000_000)))
            halt = self.gov.release(d.host, resp.status, resp.error, fingerprint.hdr(resp.headers, "retry-after"))
            if halt:
                state.halt_host(self.eng, d.host, int(cfg.get("health", {}).get("halt_s", 300)), halt)
            rec = self.record(cur_method, cur_url, hdrs, cur_body, resp, session=session, label=label,
                              round_id=round_id, redirect_of=prev, actor=actor, echo_extra=echo_extra)
            rec["decision"] = {"allowed": True, "layer": d.layer, "rule": d.rule}
            hops.append(rec)
            loc = fingerprint.hdr(resp.headers, "location")
            if not follow or resp.status not in REDIRECTS or not loc:
                break
            nxt = urljoin(cur_url, loc)
            if resp.status == 303 or (resp.status in (301, 302) and cur_method == "POST"):
                cur_method, cur_body = "GET", None
            prev, cur_url = rec["id"], nxt
        events.emit(self.eng, "op", f"{method} {truncate(url, 140)} -> "
                    f"{hops[-1].get('status') or hops[-1].get('error')}", {"op": hops[-1]["id"]},
                    actor=actor, level="warn" if hops[-1].get("blocked") else "info")
        return {"op": hops[-1], "hops": [h["id"] for h in hops], "chain": hops}

    def client_record(self, method: str, url: str, headers: list, body: bytes | None, status: int,
                      resp_headers: list, resp_body: bytes, *, actor: str = "client", label: str = "") -> dict:
        if self.cfg.get("cage", {}).get("strict_evidence", True):
            raise PermissionError("strict evidence mode: client-recorded evidence is refused")
        r = netio.Resp(status=status, headers=resp_headers, body=resp_body)
        return self.record(method, url, headers, body, r, session=None, label=label, actor=actor, source="client")


_GATES: dict[str, Gate] = {}
_GOVS: dict[str, Governor] = {}


def get_gate(eng: Eng, actor: str = "gate", source: str = "gate") -> Gate:
    """One Gate per (engagement, source); all of them share ONE noise governor so
    proxy traffic, probes and experiments draw from the same per-host budget."""
    key = f"{eng.root}|{source}"
    g = _GATES.get(key)
    if g is None:
        g = _GATES[key] = Gate(eng, actor=actor, source=source)
        shared = _GOVS.setdefault(str(eng.root), g.gov)
        g.gov = shared
    return g


_ID_SEG = re.compile(r"/(?:\d+|[0-9a-f]{8,}|[0-9a-f-]{36})(?=/|$)", re.I)


def _feed_graph(eng: Eng, cfg: dict, url: str, status: int, source: str) -> None:
    """Every answered request maps the surface: ids collapse to {id} so /notes/1..9999 is one endpoint."""
    try:
        from urllib.parse import urlsplit, urlunsplit
        from . import graph
        u = urlsplit(url)
        netloc = u.netloc.rsplit("@", 1)[-1]
        norm = urlunsplit((u.scheme, netloc, _ID_SEG.sub("/{id}", u.path or "/"), u.query, ""))
        graph.add_url(eng, norm, source or "gate", {"status": status}, cfg)
    except Exception:  # noqa: BLE001 - mapping must never break the cage
        pass


def summarize(op: dict, body_chars: int = 1200) -> dict:
    keys = ("id", "method", "url", "status", "resp_len", "elapsed_ms", "origin", "body_fp", "session_name",
            "label", "error", "sealed", "source", "blocked")
    out = {k: op.get(k) for k in keys if op.get(k) is not None}
    out["origin_reasons"] = op.get("origin_reasons")
    out["telltale"] = op.get("telltale")
    if op.get("preview"):
        out["preview"] = op["preview"][:body_chars]
    return out


def masked_session_headers(eng: Eng, name: str) -> dict:
    s = vault.load(eng, name) or {}
    return {k: mask_value(v, 6) for k, v in s.get("headers", {}).items()}
