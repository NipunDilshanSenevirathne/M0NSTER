"""A tiny deliberately-vulnerable lab API for testing M0NSTER end to end.

    python tests/lab_app.py --port 8999 --pos m0nAAAA --prot m0nBBBB

Users: alice (token tA), bob (token tB).
  GET /api/notes/<id>   IDOR: any logged-in user can read any note
  GET /api/secure/<id>  correct: only the owner can read (others get 404)
  GET /search?q=        reflects q without encoding (XSS reflection)
  GET /calc?expr=       evaluates {{a*b}} templates (SSTI-shaped)
Never expose this outside localhost."""
from __future__ import annotations

import argparse
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

TOKENS = {"tA": "alice", "tB": "bob"}
NOTES: dict[int, dict] = {}


class H(BaseHTTPRequestHandler):
    server_version = "LabExpress/4.19"

    def log_message(self, *a):  # quiet
        pass

    def _send(self, code: int, obj, ctype="application/json"):
        body = (json.dumps(obj) if ctype == "application/json" else obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("X-Powered-By", "Express")
        self.send_header("X-Request-Id", "lab-" + str(id(self))[-6:])
        self.send_header("Set-Cookie", "connect.sid=s%3Alab; Path=/; HttpOnly")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _user(self):
        auth = self.headers.get("Authorization", "")
        return TOKENS.get(auth[7:]) if auth.startswith("Bearer ") else None

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        m = re.match(r"^/api/(notes|secure)/(\d+)$", u.path)
        if m:
            user = self._user()
            if not user:
                return self._send(401, {"error": "login required"})
            note = NOTES.get(int(m.group(2)))
            if not note:
                return self._send(404, {"error": "not found"})
            if m.group(1) == "secure" and note["owner"] != user:
                return self._send(404, {"error": "not found"})
            return self._send(200, note)
        if u.path == "/search":
            term = (q.get("q") or [""])[0]
            return self._send(200, f"<html><body><h1>Results for {term}</h1></body></html>", "text/html")
        if u.path == "/calc":
            expr = (q.get("expr") or [""])[0]
            out = re.sub(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}", lambda mm: str(int(mm.group(1)) * int(mm.group(2))), expr)
            return self._send(200, f"<p>{out}</p>", "text/html")
        if u.path == "/":
            return self._send(200, "<html><a href='/search?q=x'>search</a><script src='/app.js'></script></html>", "text/html")
        if u.path == "/app.js":
            return self._send(200, "fetch('/api/notes/1');fetch('/api/secure/1')", "application/javascript")
        return self._send(404, {"error": "not found"})


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8999)
    ap.add_argument("--pos", default="m0nPOSITIVE01")
    ap.add_argument("--prot", default="m0nPROTECTED1")
    a = ap.parse_args()
    NOTES[1] = {"id": 1, "owner": "alice", "title": "alice private", "body": f"alice secret {a.pos}"}
    NOTES[2] = {"id": 2, "owner": "bob", "title": "bob private", "body": f"bob secret {a.prot}"}
    ThreadingHTTPServer(("127.0.0.1", a.port), H).serve_forever()


if __name__ == "__main__":
    main()
