"""The gate proxy: the only door out of the agent's OS sandbox.

Claude Code's sandbox (`sandbox.network.httpProxyPort` / `socksProxyPort`)
routes every sandboxed Bash command's network traffic to these two ports, so
this process - not the model - decides what leaves the machine:

* HTTP forward proxy (absolute-form requests): scope-checked, rate-governed,
  sent with DNS pinning and recorded byte-for-byte as evidence (source=proxy).
* CONNECT tunnels: scope-checked per host:port; spliced opaquely, or - with
  cage.mitm and the `cryptography` extra - TLS-intercepted so each inner
  request is path-checked and recorded too.
* SOCKS5 (CONNECT, domain names preferred: socks5h): same policy.
* http://m0nster.gate/... : the daemon's agent API (probe, experiments,
  replay, recon jobs, OOB) - the sandboxed `m0n` CLI talks to the daemon here.
Denied traffic never opens a socket: the client gets a 403 / SOCKS 0x02 that
names the reason."""
from __future__ import annotations

import asyncio
import ipaddress
import json
import socket
import ssl
import struct
import time

from . import ca, events, fingerprint, gate as gatemod, netio, scope, state
from .paths import Eng
from .util import now, truncate

INTERNAL = {"m0nster.gate"}
HOP = {"connection", "proxy-connection", "keep-alive", "proxy-authorization", "proxy-authenticate", "te",
       "trailer", "transfer-encoding", "upgrade"}
MAX_BODY = 64 * 1024 * 1024
REASONS = {200: "OK", 400: "Bad Request", 403: "Forbidden", 404: "Not Found", 413: "Payload Too Large",
           431: "Request Header Fields Too Large", 501: "Not Implemented", 502: "Bad Gateway",
           503: "Service Unavailable", 504: "Gateway Timeout"}


class Req:
    __slots__ = ("method", "target", "version", "headers", "body")

    def __init__(self, method: str, target: str, version: str, headers: list, body: bytes):
        self.method, self.target, self.version, self.headers, self.body = method, target, version, headers, body

    def header(self, name: str) -> str | None:
        return fingerprint.hdr(self.headers, name)

    def keep_alive(self) -> bool:
        c = (self.header("proxy-connection") or self.header("connection") or "").lower()
        if self.version == "HTTP/1.0":
            return "keep-alive" in c
        return "close" not in c


async def _read_chunked(reader: asyncio.StreamReader) -> bytes:
    out = bytearray()
    while True:
        line = await reader.readline()
        if not line:
            raise ValueError("truncated chunked body")
        size = int(line.split(b";", 1)[0].strip() or b"0", 16)
        if size == 0:
            while True:
                t = await reader.readline()
                if t in (b"\r\n", b"\n", b""):
                    break
            return bytes(out)
        out += await reader.readexactly(size)
        await reader.readline()
        if len(out) > MAX_BODY:
            raise OverflowError("request body too large")


async def read_request(reader: asyncio.StreamReader) -> Req | None:
    try:
        head = await reader.readuntil(b"\r\n\r\n")
    except asyncio.IncompleteReadError:
        return None
    except asyncio.LimitOverrunError as e:
        raise OverflowError("request head too large") from e
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) < 3:
        raise ValueError("bad request line")
    method, target, version = parts[0].upper(), parts[1], parts[2].upper()
    headers = []
    for ln in lines[1:]:
        if ln and ":" in ln:
            k, v = ln.split(":", 1)
            headers.append((k.strip(), v.strip()))
    body = b""
    te = fingerprint.hdr(headers, "transfer-encoding")
    if te and "chunked" in te.lower():
        body = await _read_chunked(reader)
    else:
        cl = fingerprint.hdr(headers, "content-length")
        if cl:
            n = int(cl)
            if n > MAX_BODY:
                raise OverflowError("request body too large")
            body = await reader.readexactly(n)
    return Req(method, target, version, headers, body)


def response_bytes(status: int, reason: str, headers: list, body: bytes, keep: bool, head_only: bool = False) -> bytes:
    lines = [f"HTTP/1.1 {status} {reason or REASONS.get(status, '')}"]
    cl_orig = None
    for k, v in headers:
        lk = k.lower()
        if lk == "content-length":
            cl_orig = v
            continue
        if lk in HOP:
            continue
        lines.append(f"{k}: {v}")
    if head_only or status in (204, 304) or 100 <= status < 200:
        if head_only and cl_orig is not None:
            lines.append(f"Content-Length: {cl_orig}")
        body = b""
    else:
        lines.append(f"Content-Length: {len(body)}")
    lines.append("Connection: keep-alive" if keep else "Connection: close")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace") + body


def deny_bytes(reason: str, keep: bool = False) -> bytes:
    body = json.dumps({"m0nster": "blocked by the cage", "reason": reason,
                       "hint": "only the confirmed scope lock, the OSINT/install allowlists and http://m0nster.gate "
                               "are reachable; use `m0n check <url>` to see why"}).encode()
    return response_bytes(403, "Forbidden", [("Content-Type", "application/json"),
                                             ("X-M0NSTER-Blocked", reason[:180])], body, keep)


async def _splice(r1: asyncio.StreamReader, w1: asyncio.StreamWriter, r2: asyncio.StreamReader,
                  w2: asyncio.StreamWriter) -> tuple[int, int]:
    counts = [0, 0]

    async def pump(src, dst, idx):
        try:
            while True:
                data = await src.read(65536)
                if not data:
                    break
                counts[idx] += len(data)
                dst.write(data)
                await dst.drain()
        except (ConnectionError, OSError, asyncio.CancelledError):
            pass
        finally:
            try:
                dst.close()
            except Exception:  # noqa: BLE001
                pass

    await asyncio.gather(pump(r1, w2, 0), pump(r2, w1, 1))
    return counts[0], counts[1]


class GateProxy:
    def __init__(self, eng: Eng, agent_api=None):
        self.eng = eng
        self.gate = gatemod.get_gate(eng, actor="sandbox", source="proxy")
        self.api = agent_api
        self._deny_seen: dict[str, float] = {}
        self.stats = {"requests": 0, "tunnels": 0, "denied": 0, "api": 0, "socks": 0, "mitm": 0,
                      "bytes_up": 0, "bytes_down": 0, "since": now()}
        self.servers: list = []

    @property
    def cfg(self) -> dict:
        return self.gate.cfg

    async def start(self) -> None:
        g = self.cfg.get("gate", {})
        host = g.get("host", "127.0.0.1")
        self.servers.append(await asyncio.start_server(self.handle_http, host, int(g.get("http_port", 8788)),
                                                       limit=256 * 1024))
        self.servers.append(await asyncio.start_server(self.handle_socks, host, int(g.get("socks_port", 8789))))

    async def stop(self) -> None:
        for s in self.servers:
            s.close()
            try:
                await s.wait_closed()
            except Exception:  # noqa: BLE001
                pass

    # ---------------------------------------------------------- policy helpers
    def _note_deny(self, target: str, d: scope.Decision, kind: str) -> None:
        self.stats["denied"] += 1
        self.gate.log_decision(d, target, "sandbox", {"via": kind})
        key = f"{kind}:{d.host}"
        t = time.time()
        if t - self._deny_seen.get(key, 0) > 20:
            self._deny_seen[key] = t
            events.emit(self.eng, "cage.deny", f"Sandbox {kind} to {truncate(target, 120)} blocked: {d.reason[:160]}",
                        {"target": target[:300], "layer": d.layer}, actor="cage", level="warn")

    def _identify(self, headers: list) -> list:
        idc = self.cfg.get("identification", {})
        have = {k.lower() for k, _ in headers}
        out = list(headers)
        for k, v in (idc.get("headers") or {}).items():
            if k.lower() not in have:
                out.append((k, v))
        return out

    def _forward(self, method: str, url: str, headers: list, body: bytes | None, d: scope.Decision) -> netio.Resp:
        cfg = self.cfg
        g = cfg.get("gate", {})
        pin = d.resolved[0] if d.resolved else None
        governed = d.layer == "scope"
        if governed:
            self.gate.gov.acquire(d.host)
        resp = netio.send(method, url, headers, body if body else None, timeout=float(g.get("timeout", 25)) + 35,
                          verify_tls=bool(g.get("verify_tls", False)), pin_ip=pin,
                          upstream_proxy=(g.get("upstream_proxy") or None) if governed else None, max_body=MAX_BODY)
        if governed:
            halt = self.gate.gov.release(d.host, resp.status, resp.error, fingerprint.hdr(resp.headers, "retry-after"))
            if halt:
                state.halt_host(self.eng, d.host, int(cfg.get("health", {}).get("halt_s", 300)), halt)
            try:
                self.gate.record(method, url, headers, body, resp, session=None, label="sandbox via proxy",
                                 actor="sandbox", source="proxy")
            except Exception:  # noqa: BLE001
                pass
        return resp

    async def _exchange(self, req: Req, url: str, writer: asyncio.StreamWriter, keep: bool) -> bool:
        """Policy-check and forward one request. Returns keep-alive."""
        loop = asyncio.get_running_loop()
        d = await loop.run_in_executor(None, self.gate.preflight, req.method, url)
        if not d.allowed:
            self._note_deny(url, d, "http")
            writer.write(deny_bytes(d.reason, keep))
            await writer.drain()
            return keep
        if req.header("upgrade"):
            writer.write(response_bytes(501, "", [("Content-Type", "text/plain")],
                                        b"M0NSTER gate: protocol upgrades are not proxied; use wss:// via CONNECT", False))
            await writer.drain()
            return False
        hdrs = [(k, v) for k, v in req.headers if k.lower() not in HOP and not k.lower().startswith("proxy-")]
        hdrs = self._identify(hdrs)
        self.stats["requests"] += 1
        self.stats["bytes_up"] += len(req.body or b"")
        resp = await loop.run_in_executor(None, self._forward, req.method, url, hdrs, req.body, d)
        if resp.status is None:
            body = json.dumps({"m0nster": "upstream error", "error": resp.error}).encode()
            writer.write(response_bytes(502, "Bad Gateway", [("Content-Type", "application/json")], body, False))
            await writer.drain()
            return False
        self.stats["bytes_down"] += len(resp.body or b"")
        writer.write(response_bytes(resp.status, resp.reason, resp.headers, resp.body, keep,
                                    head_only=req.method == "HEAD"))
        await writer.drain()
        return keep and not resp.truncated

    async def _api(self, req: Req, path: str, writer: asyncio.StreamWriter, keep: bool) -> None:
        self.stats["api"] += 1
        p, _, q = path.partition("?")
        loop = asyncio.get_running_loop()
        if self.api is None:
            code, payload = 503, {"error": "agent API not mounted"}
        else:
            code, payload = await loop.run_in_executor(None, self.api.handle, req.method, p, q, req.body)
        body = json.dumps(payload, default=str).encode()
        writer.write(response_bytes(code, REASONS.get(code, ""), [("Content-Type", "application/json")], body, keep))
        await writer.drain()

    # ---------------------------------------------------------- HTTP / CONNECT
    async def handle_http(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                try:
                    req = await read_request(reader)
                except OverflowError as e:
                    writer.write(response_bytes(413, "", [], str(e).encode(), False))
                    break
                except ValueError as e:
                    writer.write(response_bytes(400, "", [], str(e).encode(), False))
                    break
                if req is None:
                    break
                keep = req.keep_alive()
                if req.method == "CONNECT":
                    await self._connect(req, reader, writer)
                    return
                if req.target.startswith(("http://", "https://")):
                    sch, host, port, _ = scope.split_target(req.target)
                    if host in INTERNAL:
                        rest = req.target.split(host, 1)[1]
                        rest = rest[rest.find("/"):] if "/" in rest else "/"
                        await self._api(req, rest, writer, keep)
                    else:
                        keep = await self._exchange(req, req.target, writer, keep)
                else:
                    host = (req.header("host") or "").split(":")[0].lower()
                    if host in INTERNAL or host in ("127.0.0.1", "localhost", ""):
                        await self._api(req, req.target, writer, keep)
                    else:
                        writer.write(response_bytes(400, "", [], b"M0NSTER gate: send absolute-form proxy requests",
                                                    False))
                        break
                if not keep:
                    break
        except (ConnectionError, OSError, asyncio.IncompleteReadError):
            pass
        finally:
            try:
                await writer.drain()
                writer.close()
            except Exception:  # noqa: BLE001
                pass

    async def _connect(self, req: Req, reader, writer) -> None:
        hostport = req.target
        host, _, port_s = hostport.rpartition(":")
        host = host.strip("[]")
        try:
            port = int(port_s)
        except ValueError:
            writer.write(response_bytes(400, "", [], b"bad CONNECT target", False))
            return
        if host.lower() in INTERNAL:
            writer.write(response_bytes(400, "", [], b"m0nster.gate is plain http://", False))
            return
        await self._tunnel(host, port, reader, writer, http_reply=True)

    async def _tunnel(self, host: str, port: int, reader, writer, http_reply: bool, socks_reply=None) -> None:
        loop = asyncio.get_running_loop()
        scheme = "https" if port in (443, 8443) else ("http" if port in (80, 8080) else "tcp")
        target = f"{scheme}://{host}:{port}/"
        mitm = bool(self.cfg.get("cage", {}).get("mitm")) and ca.available() and scheme in ("https",)
        d = await loop.run_in_executor(None, lambda: self.gate.preflight("CONNECT", target, tunnel=True))
        path_scoped = (not d.allowed) and "specific paths" in d.reason
        if not d.allowed and not (mitm and path_scoped):
            self._note_deny(f"{host}:{port}", d, "tunnel")
            if http_reply:
                writer.write(deny_bytes(d.reason))
                await writer.drain()
            elif socks_reply:
                await socks_reply(0x02)
            return
        if mitm and d.layer in ("scope", "deny"):
            await self._mitm(host, port, reader, writer, http_reply, socks_reply)
            return
        pin = d.resolved[0] if d.resolved else host
        try:
            if d.layer == "scope":
                await loop.run_in_executor(None, self.gate.gov.acquire, d.host)
            ur, uw = await asyncio.wait_for(asyncio.open_connection(pin, port), timeout=20)
        except (OSError, asyncio.TimeoutError) as e:
            if d.layer == "scope":
                self.gate.gov.release(d.host, None, str(e))
            if http_reply:
                writer.write(response_bytes(502, "", [], f"upstream connect failed: {e}".encode(), False))
                await writer.drain()
            elif socks_reply:
                await socks_reply(0x05)
            return
        if d.layer == "scope":
            self.gate.gov.release(d.host, 200, None)
        if http_reply:
            writer.write(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: M0NSTER-gate\r\n\r\n")
            await writer.drain()
        elif socks_reply:
            await socks_reply(0x00)
        self.stats["tunnels"] += 1
        t0 = time.monotonic()
        up, down = await _splice(reader, writer, ur, uw)
        self.stats["bytes_up"] += up
        self.stats["bytes_down"] += down
        if d.layer == "scope":
            r = netio.Resp(status=200, reason="tunnel", headers=[["X-M0NSTER-Tunnel", f"up={up} down={down}"]],
                           body=b"", elapsed_ms=int((time.monotonic() - t0) * 1000))
            try:
                self.gate.record("CONNECT", target, [], None, r, session=None,
                                 label=f"opaque tunnel ({up}B up / {down}B down)", actor="sandbox", source="tunnel")
            except Exception:  # noqa: BLE001
                pass

    async def _mitm(self, host: str, port: int, reader, writer, http_reply: bool, socks_reply) -> None:
        loop = asyncio.get_running_loop()
        try:
            ctx = await loop.run_in_executor(None, ca.server_context, self.eng, host)
        except Exception as e:  # noqa: BLE001
            if http_reply:
                writer.write(response_bytes(502, "", [], f"MITM unavailable: {e}".encode(), False))
                await writer.drain()
            return
        if http_reply:
            writer.write(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: M0NSTER-gate\r\n\r\n")
            await writer.drain()
        elif socks_reply:
            await socks_reply(0x00)
        try:
            await writer.start_tls(ctx)
        except (ssl.SSLError, OSError, ConnectionError, AttributeError) as e:
            events.emit(self.eng, "cage.mitm", f"TLS interception failed for {host}: {e} (does the tool trust the "
                        "engagement CA?)", actor="cage", level="warn")
            return
        self.stats["mitm"] += 1
        default = port == 443
        try:
            while True:
                try:
                    req = await read_request(reader)
                except (OverflowError, ValueError):
                    break
                if req is None:
                    break
                url = f"https://{host}{'' if default else ':' + str(port)}{req.target if req.target.startswith('/') else '/'}"
                if not await self._exchange(req, url, writer, req.keep_alive()):
                    break
        except (ConnectionError, OSError, asyncio.IncompleteReadError, ssl.SSLError):
            pass
        finally:
            try:
                writer.close()
            except Exception:  # noqa: BLE001
                pass

    # ---------------------------------------------------------- SOCKS5
    async def handle_socks(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.stats["socks"] += 1
        try:
            ver, nmeth = await reader.readexactly(2)
            if ver != 5:
                writer.close()
                return
            await reader.readexactly(nmeth)
            writer.write(b"\x05\x00")
            await writer.drain()
            ver, cmd, _rsv, atyp = await reader.readexactly(4)
            if atyp == 1:
                host = socket.inet_ntoa(await reader.readexactly(4))
            elif atyp == 3:
                ln = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(ln)).decode("idna", "replace")
            elif atyp == 4:
                host = str(ipaddress.IPv6Address(await reader.readexactly(16)))
            else:
                writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                writer.close()
                return
            port = struct.unpack("!H", await reader.readexactly(2))[0]

            async def reply(code: int) -> None:
                writer.write(bytes([5, code, 0, 1, 0, 0, 0, 0, 0, 0]))
                await writer.drain()

            if cmd != 1:
                await reply(0x07)
                writer.close()
                return
            if host.lower() in INTERNAL:
                await reply(0x02)
                writer.close()
                return
            await self._tunnel(host, port, reader, writer, http_reply=False, socks_reply=reply)
        except (asyncio.IncompleteReadError, ConnectionError, OSError):
            pass
        finally:
            try:
                writer.close()
            except Exception:  # noqa: BLE001
                pass
