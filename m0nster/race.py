"""Last-byte synchronisation burst for race-condition experiments.

All but the final byte of N requests are sent on N warm connections, then the
final bytes are released together so the server processes them in the same
window. Capped at 30 requests; every response is recorded as evidence."""
from __future__ import annotations

import http.client
import socket
import ssl
import threading
import time
from urllib.parse import urlsplit

from . import fingerprint, netio, vault
from .gate import get_gate


def _conn(host: str, port: int, secure: bool, pin: str | None, timeout: float):
    raw = socket.create_connection((pin or host, port), timeout)
    raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    if secure:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.set_alpn_protocols(["http/1.1"])
        return ctx.wrap_socket(raw, server_hostname=host)
    return raw


def burst(eng, p: dict, n: int, ctx: dict) -> dict:
    g = get_gate(eng)
    method = (p.get("method") or "POST").upper()
    url = p["url"]
    d = g.preflight(method, url, round_id=ctx.get("round_id"))
    g.log_decision(d, url, ctx.get("agent") or "agent", {"race": n})
    if not d.allowed:
        raise PermissionError(f"BLOCKED by cage: {d.reason}")
    u = urlsplit(url)
    secure = u.scheme == "https"
    port = u.port or (443 if secure else 80)
    from .experiments import _body, _hdrs
    body = _body(p.get("body"))
    hdrs = g.identify(_hdrs(p.get("headers")))
    if p.get("session"):
        hdrs = vault.apply(eng, p["session"], url, hdrs)
    hdrs = [(k, v) for k, v in hdrs if k.lower() not in ("connection",)] + [("Connection", "close")]
    raw = netio.raw_request_bytes(method, url, hdrs + ([("Content-Length", str(len(body)))] if body else []), body)
    g.gov.acquire(d.host)
    pin = d.resolved[0] if d.resolved else None
    socks, errors = [], []
    for _ in range(n):
        try:
            s = _conn(u.hostname, port, secure, pin, 20.0)
            s.sendall(raw[:-1])
            socks.append(s)
        except OSError as e:
            errors.append(str(e))
    barrier = threading.Barrier(len(socks) or 1)
    results: list = [None] * len(socks)
    sent_at: list = [0.0] * len(socks)

    def fire(i, s):
        try:
            barrier.wait(5)
            sent_at[i] = time.monotonic()
            s.sendall(raw[-1:])
            resp = http.client.HTTPResponse(s, method=method)
            resp.begin()
            data = resp.read(2_000_000)
            results[i] = netio.Resp(status=resp.status, reason=resp.reason,
                                    headers=[[k, v] for k, v in resp.getheaders()], body=data,
                                    elapsed_ms=int((time.monotonic() - sent_at[i]) * 1000))
        except Exception as e:  # noqa: BLE001
            results[i] = netio.Resp(error=f"{type(e).__name__}: {e}")
        finally:
            try:
                s.close()
            except OSError:
                pass

    threads = [threading.Thread(target=fire, args=(i, s)) for i, s in enumerate(socks)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(40)
    g.gov.release(d.host, 200, None)
    legs = []
    for i, r in enumerate(results):
        r = r or netio.Resp(error="no result")
        rec = g.record(method, url, hdrs, body, r, session=p.get("session"), label=f"race:{i + 1}/{n}",
                       round_id=ctx.get("round_id"), actor=ctx.get("agent") or "agent")
        legs.append({"name": f"burst-{i + 1}", "op": rec["id"], "status": r.status, "len": len(r.body or b""),
                     "fp": rec.get("body_fp"), "origin": rec.get("origin"), "error": r.error,
                     "elapsed_ms": r.elapsed_ms, "headers": r.headers,
                     "_text": fingerprint.body_text(r.headers, r.body or b"")})
    spread = (max(sent_at) - min(sent_at)) * 1000 if any(sent_at) else None
    return {"legs": legs, "statuses": [l["status"] for l in legs], "spread_ms": round(spread or 0, 2),
            "connect_errors": errors}
