"""Dashboard HTTP server (stdlib asyncio): static SPA, token auth, JSON API,
Server-Sent Events and a WebSocket bridge to PTY terminals running `claude`.

Security model: binds to 127.0.0.1 by default; a random token (kept in
.m0nster/secrets/, unreadable from the agent sandbox) is exchanged for an
HttpOnly SameSite=Strict cookie; Host is checked (DNS-rebinding defence);
state-changing requests need a same-origin Origin and the X-M0N header."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import mimetypes
import secrets
import struct
import time
from urllib.parse import parse_qs, unquote

from . import config, events
from .dash_api import DashAPI, Raw
from .paths import STATIC_DIR, Eng
from .proxy import read_request, response_bytes

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
SEC_HEADERS = [("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"), ("Referrer-Policy", "no-referrer"),
               ("Cache-Control", "no-store"),
               ("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                                           "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")]

LOGIN = """<!doctype html><html lang="en" data-theme="light"><head><meta charset="utf-8"><title>Sign in | M0NSTER</title>
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark">
<link rel="icon" href="/static/brand/favicon-32.png" sizes="32x32" type="image/png">
<link rel="apple-touch-icon" href="/static/brand/apple-touch-icon.png">
<script src="/static/theme.js"></script><link rel="stylesheet" href="/static/app.css"></head>
<body class="login"><main class="login-wrap">
<div class="login-brand">
<div class="emblem"><img src="/static/brand/emblem-256.webp" width="100" height="100" alt="M0NSTER logo"></div>
<h1 aria-label="M0NSTER"><span class="wordmark" aria-hidden="true">M<span class="z">0</span>NSTER</span></h1>
<p>Hunt with Claude Code on your own plan. Every request the agents send goes through the cage.</p>
</div>
<form class="login-card" method="post" action="/auth">
<p>This dashboard controls a live engagement. Open the link that <code>m0n ui</code> printed, or paste the dashboard token from it.</p>
{error}
<label class="f">Dashboard token<input name="token" type="password" autofocus autocomplete="current-password" spellcheck="false"></label>
<button class="btn primary" type="submit">Open the dashboard</button>
<p class="xs">Only this machine can reach the dashboard. The token stays out of the agent sandbox.</p>
</form>
<p class="login-foot">Test only what you are authorised to test.</p>
</main></body></html>"""
LOGIN_BAD = ('<div class="callout bad" role="alert"><div>That token does not match this engagement. '
             'Run <code>m0n ui</code> to print the link again.</div></div>')
MIME = {".js": "application/javascript", ".css": "text/css", ".html": "text/html", ".svg": "image/svg+xml",
        ".woff2": "font/woff2", ".png": "image/png", ".webp": "image/webp", ".ico": "image/x-icon",
        ".json": "application/json", ".txt": "text/plain"}


def dashboard_token(eng: Eng) -> str:
    sec = config.load_secret(eng, "dashboard")
    if not sec.get("token"):
        sec["token"] = secrets.token_urlsafe(24)
        config.save_secret(eng, "dashboard", sec)
    return sec["token"]


def _cookie(headers: list, name: str) -> str | None:
    for k, v in headers:
        if k.lower() == "cookie":
            for part in v.split(";"):
                if "=" in part:
                    a, b = part.strip().split("=", 1)
                    if a == name:
                        return b
    return None


def _hdr(headers: list, name: str) -> str | None:
    for k, v in headers:
        if k.lower() == name:
            return v
    return None


def ws_frame(data: bytes, opcode: int = 0x1) -> bytes:
    n = len(data)
    head = bytes([0x80 | opcode])
    if n < 126:
        head += bytes([n])
    elif n < 65536:
        head += bytes([126]) + struct.pack("!H", n)
    else:
        head += bytes([127]) + struct.pack("!Q", n)
    return head + data


async def ws_read(reader: asyncio.StreamReader) -> tuple[int, bytes]:
    b1, b2 = await reader.readexactly(2)
    opcode, masked, ln = b1 & 0x0F, b2 & 0x80, b2 & 0x7F
    if ln == 126:
        ln = struct.unpack("!H", await reader.readexactly(2))[0]
    elif ln == 127:
        ln = struct.unpack("!Q", await reader.readexactly(8))[0]
    if ln > 4 * 1024 * 1024:
        raise ValueError("frame too large")
    mask = await reader.readexactly(4) if masked else b""
    data = await reader.readexactly(ln)
    if masked:
        data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
    return opcode, data


class Dashboard:
    def __init__(self, daemon):
        self.d = daemon
        self.eng: Eng = daemon.eng
        self.api = DashAPI(daemon)
        self.token = dashboard_token(self.eng)
        self.server = None

    @property
    def cfg(self) -> dict:
        return config.load(self.eng)

    async def start(self) -> None:
        dc = self.cfg.get("dashboard", {})
        self.host, self.port = dc.get("host", "127.0.0.1"), int(dc.get("port", 8777))
        self.server = await asyncio.start_server(self.handle, self.host, self.port, limit=8 * 1024 * 1024)

    async def stop(self) -> None:
        if self.server:
            self.server.close()

    # ------------------------------------------------------------ helpers
    def _host_ok(self, headers: list) -> bool:
        h = (_hdr(headers, "host") or "").lower()
        allowed = {f"127.0.0.1:{self.port}", f"localhost:{self.port}", f"[::1]:{self.port}"}
        extra = self.cfg.get("dashboard", {}).get("allowed_hosts") or []
        return h in allowed or h in {x.lower() for x in extra}

    def _authed(self, headers: list) -> bool:
        tok = _cookie(headers, "m0n_t")
        if not tok:
            auth = _hdr(headers, "authorization") or ""
            tok = auth[7:] if auth.lower().startswith("bearer ") else None
        return bool(tok) and hmac.compare_digest(tok, self.token)

    def _origin_ok(self, headers: list) -> bool:
        if (_hdr(headers, "x-m0n") or "") != "1":
            return False
        o = _hdr(headers, "origin")
        if not o:
            return True
        host = _hdr(headers, "host") or ""
        return o.lower() in (f"http://{host}".lower(),)

    async def _send(self, w: asyncio.StreamWriter, status: int, body: bytes, ctype: str, extra: list | None = None,
                    keep: bool = True) -> None:
        hdrs = [("Content-Type", ctype)] + SEC_HEADERS + (extra or [])
        w.write(response_bytes(status, "", hdrs, body, keep))
        await w.drain()

    async def _json(self, w, status: int, obj, keep: bool = True) -> None:
        await self._send(w, status, json.dumps(obj, default=str).encode(), "application/json", keep=keep)

    # ------------------------------------------------------------ main loop
    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                try:
                    req = await read_request(reader)
                except (OverflowError, ValueError):
                    await self._send(writer, 400, b"bad request", "text/plain", keep=False)
                    break
                if req is None:
                    break
                keep = req.keep_alive()
                path, _, query = req.target.partition("?")
                path = unquote(path)
                if not self._host_ok(req.headers):
                    await self._send(writer, 421, b"M0NSTER dashboard: unexpected Host header", "text/plain", keep=False)
                    break
                if path == "/" and "t=" in query:
                    tok = (parse_qs(query).get("t") or [""])[0]
                    if hmac.compare_digest(tok, self.token):
                        writer.write(response_bytes(302, "Found", [
                            ("Location", "/"), ("Set-Cookie", f"m0n_t={self.token}; HttpOnly; SameSite=Strict; Path=/")]
                            + SEC_HEADERS, b"", keep))
                        await writer.drain()
                        continue
                if path == "/auth" and req.method == "POST":
                    tok = (parse_qs(req.body.decode(errors="replace")).get("token") or [""])[0].strip()
                    if hmac.compare_digest(tok, self.token):
                        writer.write(response_bytes(302, "Found", [
                            ("Location", "/"), ("Set-Cookie", f"m0n_t={self.token}; HttpOnly; SameSite=Strict; Path=/")]
                            + SEC_HEADERS, b"", keep))
                    else:
                        await asyncio.sleep(0.6)
                        writer.write(response_bytes(302, "Found", [("Location", "/?bad=1")] + SEC_HEADERS, b"", keep))
                    await writer.drain()
                    continue
                if path.startswith("/static/"):
                    await self._static(writer, path[8:], keep)
                    continue
                if not self._authed(req.headers):
                    if path.startswith("/api/") or path.startswith("/ws/"):
                        await self._json(writer, 401, {"error": "unauthorised - open the link printed by `m0n ui`"}, keep)
                    else:
                        page = LOGIN.replace("{error}", LOGIN_BAD if "bad=1" in query else "")
                        await self._send(writer, 200, page.encode(), "text/html; charset=utf-8", keep=keep)
                    continue
                if path in ("/", "/index.html") or (not path.startswith(("/api/", "/ws/")) and "." not in path):
                    await self._static(writer, "index.html", keep)
                    continue
                last_id = (_hdr(req.headers, "last-event-id") or "").strip()
                if last_id.isdigit():   # EventSource reconnect: resume after the last event it saw
                    query = f"after={int(last_id) + (0 if path == '/api/stream' else 1)}"
                if path == "/api/stream":
                    await self._sse_events(writer, query)
                    return
                m = path.startswith("/api/missions/") and path.endswith("/stream")
                if m:
                    await self._sse_mission(writer, path.split("/")[3], query)
                    return
                if path == "/ws/term":
                    await self._ws_terminal(req, reader, writer, query)
                    return
                if path.startswith("/api/"):
                    if req.method not in ("GET", "HEAD") and not self._origin_ok(req.headers):
                        await self._json(writer, 403, {"error": "cross-origin or missing X-M0N header"}, keep)
                        continue
                    loop = asyncio.get_running_loop()
                    status, payload = await loop.run_in_executor(None, self.api.handle, req.method, path, query, req.body)
                    if isinstance(payload, Raw):
                        extra = [("Content-Disposition", f'attachment; filename="{payload.filename}"')] if payload.filename else []
                        await self._send(writer, status, payload.body, payload.ctype, extra, keep)
                    else:
                        await self._json(writer, status, payload, keep)
                    continue
                await self._send(writer, 404, b"not found", "text/plain", keep=keep)
                if not keep:
                    break
        except (ConnectionError, OSError, asyncio.IncompleteReadError):
            pass
        finally:
            try:
                writer.close()
            except Exception:  # noqa: BLE001
                pass

    async def _static(self, writer, rel: str, keep: bool) -> None:
        p = (STATIC_DIR / rel).resolve()
        root = STATIC_DIR.resolve()
        if root not in p.parents and p != root / "index.html" or not p.is_file():
            await self._send(writer, 404, b"not found", "text/plain", keep=keep)
            return
        # explicit table first: Windows registries often map .js to text/plain, which nosniff then blocks
        ctype = MIME.get(p.suffix.lower()) or mimetypes.guess_type(str(p))[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript",):
            ctype += "; charset=utf-8"
        await self._send(writer, 200, p.read_bytes(), ctype, keep=keep)

    # ------------------------------------------------------------ SSE
    async def _sse_head(self, writer) -> None:
        writer.write(("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\n"
                      "Connection: keep-alive\r\nX-Accel-Buffering: no\r\n\r\n").encode())
        await writer.drain()

    async def _sse_events(self, writer, query: str) -> None:
        await self._sse_head(writer)
        loop = asyncio.get_running_loop()
        q = parse_qs(query)
        last = int((q.get("after") or ["0"])[0] or 0)
        if not last:
            recent = await loop.run_in_executor(None, events.recent, self.eng, 1)
            last = recent[0]["id"] if recent else 0
        beat = time.time()
        try:
            while True:
                rows = await loop.run_in_executor(None, events.since, self.eng, last, 200)
                for r in rows:
                    last = r["id"]
                    writer.write(f"id: {r['id']}\nevent: ev\ndata: {json.dumps(r, default=str)}\n\n".encode())
                if time.time() - beat > 12:
                    writer.write(b": ping\n\n")
                    beat = time.time()
                await writer.drain()
                await asyncio.sleep(0.6)
        except (ConnectionError, OSError):
            pass

    async def _sse_mission(self, writer, mid: str, query: str) -> None:
        from . import db
        await self._sse_head(writer)
        loop = asyncio.get_running_loop()
        row = await loop.run_in_executor(None, db.one, self.eng, "SELECT log_path FROM missions WHERE id=?", (mid,))
        if not row:
            writer.write(b"event: error\ndata: {\"error\": \"no such mission\"}\n\n")
            await writer.drain()
            return
        path = row["log_path"]
        start = int((parse_qs(query).get("after") or ["0"])[0] or 0)
        idx, pos, beat = 0, 0, time.time()
        try:
            while True:
                try:
                    with open(path, encoding="utf-8") as fh:
                        fh.seek(pos)
                        for line in fh:
                            if not line.endswith("\n"):
                                break
                            pos += len(line.encode("utf-8"))
                            if idx >= start:
                                writer.write(f"id: {idx}\nevent: line\ndata: {line.strip()}\n\n".encode())
                            idx += 1
                except OSError:
                    pass
                if time.time() - beat > 12:
                    writer.write(b": ping\n\n")
                    beat = time.time()
                await writer.drain()
                await asyncio.sleep(0.4)
        except (ConnectionError, OSError):
            pass

    # ------------------------------------------------------------ WebSocket terminal
    async def _ws_terminal(self, req, reader, writer, query: str) -> None:
        key = _hdr(req.headers, "sec-websocket-key")
        origin = _hdr(req.headers, "origin") or ""
        host = _hdr(req.headers, "host") or ""
        if not key or (origin and origin.lower() != f"http://{host}".lower()):
            await self._send(writer, 403, b"websocket refused", "text/plain", keep=False)
            return
        tid = (parse_qs(query).get("id") or [""])[0]
        term = self.d.terminals.get(tid)
        if term is None:
            await self._send(writer, 404, b"no such terminal", "text/plain", keep=False)
            return
        accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
        writer.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                      f"Sec-WebSocket-Accept: {accept}\r\n\r\n").encode())
        await writer.drain()
        outq: asyncio.Queue = asyncio.Queue()
        term.subs.add(outq)

        async def pump_out():
            while True:
                data = await outq.get()
                if data is None:
                    writer.write(ws_frame(b"\r\n\x1b[2m[claude exited]\x1b[0m\r\n", 0x2))
                    await writer.drain()
                    break
                writer.write(ws_frame(data, 0x2))
                await writer.drain()

        out_task = asyncio.create_task(pump_out())
        try:
            for chunk in list(term.scrollback):
                writer.write(ws_frame(chunk, 0x2))
            await writer.drain()
            while True:
                op, data = await ws_read(reader)
                if op == 0x8:
                    break
                if op == 0x9:
                    writer.write(ws_frame(data, 0xA))
                    await writer.drain()
                    continue
                if op in (0x1, 0x2):
                    try:
                        msg = json.loads(data.decode("utf-8", "replace"))
                    except ValueError:
                        msg = {"type": "input", "data": data.decode("utf-8", "replace")}
                    if msg.get("type") == "input":
                        term.write(str(msg.get("data", "")).encode("utf-8"))
                    elif msg.get("type") == "resize":
                        term.resize(int(msg.get("cols", 120)), int(msg.get("rows", 34)))
        except (asyncio.IncompleteReadError, ConnectionError, OSError, ValueError):
            pass
        finally:
            term.subs.discard(outq)
            out_task.cancel()
            try:
                writer.close()
            except Exception:  # noqa: BLE001
                pass
