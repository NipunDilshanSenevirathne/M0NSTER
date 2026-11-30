"""Out-of-band interaction tracking via ProjectDiscovery interactsh-client.

The daemon runs `interactsh-client -json` (outside the agent sandbox), learns
its base domain, and files every interaction under the unique token embedded
in the subdomain, so a blind SSRF / XXE / command-injection probe can be judged
by code: the callback either arrived for THIS token or it did not."""
from __future__ import annotations

import json
import re
import secrets
import shutil
import subprocess
import threading
import time

from . import config, db, events
from .paths import Eng
from .util import now, read_json, write_json_atomic

DOMAIN_RE = re.compile(r"\b([a-z0-9]{20,}\.(?:oast\.(?:pro|live|site|online|fun|me)|interact\.sh|[a-z0-9.-]+\.[a-z]{2,}))\b", re.I)


def status(eng: Eng) -> dict:
    st = read_json(eng.state / "oob.json", {}) or {}
    cfg = config.load(eng)
    binary = cfg.get("oob", {}).get("client", "interactsh-client")
    return {"enabled": bool(cfg.get("oob", {}).get("enabled", True)), "client": binary,
            "installed": bool(shutil.which(binary)), "domain": st.get("domain"), "pid": st.get("pid"),
            "since": st.get("ts")}


def new_token(eng: Eng, purpose: str = "", op_id: str | None = None) -> dict | None:
    st = read_json(eng.state / "oob.json", {}) or {}
    base = st.get("domain")
    if not base:
        return None
    tok = "m0n" + secrets.token_hex(5)
    rec = {"token": tok, "ts": now(), "domain": f"{tok}.{base}", "purpose": purpose[:200], "op_id": op_id,
           "interactions": []}
    db.insert(eng, "oob", rec)
    return {"token": tok, "domain": rec["domain"]}


def interactions(eng: Eng, token: str) -> list:
    r = db.one(eng, "SELECT interactions FROM oob WHERE token=?", (token,))
    return (r or {}).get("interactions") or []


def wait(eng: Eng, token: str, seconds: int = 20) -> list:
    end = time.time() + max(1, min(seconds, 120))
    while time.time() < end:
        hits = interactions(eng, token)
        if hits:
            time.sleep(1.5)  # let the burst finish (dns + http)
            return interactions(eng, token)
        time.sleep(1.0)
    return []


def _file(eng: Eng, item: dict) -> None:
    full = (item.get("full-id") or item.get("unique-id") or "").lower()
    for row in db.all_(eng, "SELECT token, interactions FROM oob WHERE ts > ?", (now() - 86400 * 7,)):
        if row["token"] in full:
            lst = row.get("interactions") or []
            lst.append({"protocol": item.get("protocol"), "remote": item.get("remote-address"),
                        "ts": item.get("timestamp"), "qtype": item.get("q-type"),
                        "raw": (item.get("raw-request") or "")[:2000]})
            db.update(eng, "oob", "token", row["token"], {"interactions": lst[-50:]})
            events.emit(eng, "oob.hit", f"OOB {item.get('protocol')} callback for {row['token']} from "
                                        f"{item.get('remote-address')}", {"token": row["token"]}, actor="oob",
                        level="success")


def run_client(eng: Eng, stop: threading.Event) -> None:
    """Blocking loop used by the daemon thread."""
    cfg = config.load(eng)
    o = cfg.get("oob", {})
    binary = o.get("client", "interactsh-client")
    if not o.get("enabled", True) or not shutil.which(binary):
        return
    args = [binary, "-json", "-v"]
    if o.get("server"):
        args += ["-server", o["server"]]
    while not stop.is_set():
        try:
            proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        except OSError:
            return
        write_json_atomic(eng.state / "oob.json", {"domain": None, "pid": proc.pid, "ts": now()})
        assert proc.stdout is not None
        for line in proc.stdout:
            if stop.is_set():
                break
            line = line.strip()
            if not line:
                continue
            if line.startswith("{"):
                try:
                    _file(eng, json.loads(line))
                except ValueError:
                    pass
                continue
            m = DOMAIN_RE.search(line)
            if m and "[INF]" in line or (m and not read_json(eng.state / "oob.json", {}).get("domain")):
                write_json_atomic(eng.state / "oob.json", {"domain": m.group(1).lower(), "pid": proc.pid, "ts": now()})
                events.emit(eng, "oob.ready", f"OOB base domain ready: {m.group(1)}", actor="oob")
        try:
            proc.terminate()
        except OSError:
            pass
        if not stop.is_set():
            time.sleep(10)
