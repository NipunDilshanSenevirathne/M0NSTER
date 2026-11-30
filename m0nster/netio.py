"""Raw HTTP/1.1 client used by the gate. Standard library only.

* connects to a PINNED ip (resolved and checked by the scope lock) while
  keeping the real Host header and TLS SNI - closes the DNS-rebinding gap;
* never follows redirects itself (the gate re-checks every hop);
* can chain through an upstream proxy such as Burp or Caido so the human sees
  every request the agent made (Thacker: route agent activity through a proxy).
"""
from __future__ import annotations

import http.client
import socket
import ssl
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit


@dataclass
class Resp:
    status: int | None = None
    reason: str = ""
    headers: list = field(default_factory=list)
    body: bytes = b""
    elapsed_ms: int = 0
    version: str = ""
    error: str | None = None
    truncated: bool = False


def _ctx(verify: bool) -> ssl.SSLContext:
    if verify:
        ctx = ssl.create_default_context()
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_alpn_protocols(["http/1.1"])
    except NotImplementedError:
        pass
    return ctx


class _PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host, port, pin_ip=None, **kw):
        super().__init__(host, port, **kw)
        self._pin = pin_ip

    def connect(self):
        if self._pin and not self._tunnel_host:
            self.sock = socket.create_connection((self._pin, self.port), self.timeout)
            self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        else:
            super().connect()


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, host, port, pin_ip=None, context=None, **kw):
        super().__init__(host, port, context=context, **kw)
        self._pin = pin_ip
        self._ctx = context

    def connect(self):
        if self._pin and not self._tunnel_host:
            sock = socket.create_connection((self._pin, self.port), self.timeout)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.sock = self._ctx.wrap_socket(sock, server_hostname=self.host)
        else:
            super().connect()


def send(method: str, url: str, headers: list[tuple[str, str]], body: bytes | None = None, *,
         timeout: float = 25.0, verify_tls: bool = False, pin_ip: str | None = None,
         upstream_proxy: str | None = None, max_body: int = 8_000_000) -> Resp:
    u = urlsplit(url)
    scheme = (u.scheme or "http").lower()
    host = u.hostname or ""
    port = u.port or (443 if scheme in ("https", "wss") else 80)
    path = u.path or "/"
    if u.query:
        path += "?" + u.query
    t0 = time.monotonic()
    r = Resp()
    conn = None
    try:
        secure = scheme in ("https", "wss")
        if upstream_proxy:
            pu = urlsplit(upstream_proxy if "://" in upstream_proxy else "http://" + upstream_proxy)
            phost, pport = pu.hostname, pu.port or 8080
            if secure:
                conn = http.client.HTTPSConnection(phost, pport, timeout=timeout, context=_ctx(False))
                conn.set_tunnel(host, port)
            else:
                conn = http.client.HTTPConnection(phost, pport, timeout=timeout)
                path = url  # absolute-form through a forward proxy
        elif secure:
            conn = _PinnedHTTPS(host, port, pin_ip=pin_ip, timeout=timeout, context=_ctx(verify_tls))
        else:
            conn = _PinnedHTTP(host, port, pin_ip=pin_ip, timeout=timeout)
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        has_host = False
        for k, v in headers:
            if k.lower() == "host":
                has_host = True
            conn.putheader(k, v)
        if not has_host:
            default = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
            conn.putheader("Host", host if default else f"{host}:{port}")
        if body is not None and not any(k.lower() == "content-length" for k, _ in headers):
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body if body else None)
        resp = conn.getresponse()
        r.status, r.reason = resp.status, resp.reason
        r.version = {10: "HTTP/1.0", 11: "HTTP/1.1"}.get(resp.version, str(resp.version))
        r.headers = [[k, v] for k, v in resp.getheaders()]
        if method.upper() == "HEAD" or resp.status in (204, 304) or 100 <= resp.status < 200:
            r.body = b""
        else:
            chunks, total = [], 0
            while True:
                try:
                    chunk = resp.read(65536)
                except http.client.IncompleteRead as e:
                    chunk = e.partial
                    chunks.append(chunk)
                    break
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total >= max_body:
                    r.truncated = True
                    break
            r.body = b"".join(chunks)[:max_body]
    except (OSError, http.client.HTTPException, ssl.SSLError, ValueError) as e:
        r.error = f"{type(e).__name__}: {e}"
    finally:
        r.elapsed_ms = int((time.monotonic() - t0) * 1000)
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    return r


def raw_request_bytes(method: str, url: str, headers: list, body: bytes | None) -> bytes:
    u = urlsplit(url)
    target = (u.path or "/") + (("?" + u.query) if u.query else "")
    lines = [f"{method} {target} HTTP/1.1"]
    if not any(str(k).lower() == "host" for k, _ in headers):
        lines.append(f"Host: {u.netloc}")
    lines += [f"{k}: {v}" for k, v in headers]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8", "replace") + (body or b"")
