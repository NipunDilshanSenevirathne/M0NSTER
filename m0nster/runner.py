"""`m0n run -- <tool ...>`: run any third-party tool inside the cage.

* every target in argv (and in -l/-list files) is checked against the lock;
* HTTP(S)/SOCKS traffic is forced through the gate proxy (scope + governor);
* the engagement's noise profile is translated into the tool's own rate flags;
* the program's identification header is added where the tool supports -H;
* output is hashed and recorded as tool evidence (tier: tool-output)."""
from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import time

from . import config, db, events, guard, scope, state
from .config import NOISE_PROFILES
from .paths import Eng
from .redact import redact_text
from .util import now

RATE_FLAGS = {
    "nuclei": lambda p: ["-rl", str(int(p["rps"])), "-c", str(max(1, p["inflight"]))],
    "httpx": lambda p: ["-rl", str(int(p["rps"])), "-t", str(max(1, p["inflight"]))],
    "katana": lambda p: ["-rl", str(int(p["rps"])), "-c", str(max(1, p["inflight"]))],
    "ffuf": lambda p: ["-rate", str(int(p["rps"])), "-t", str(max(1, p["inflight"]))],
    "naabu": lambda p: ["-rate", str(int(p["rps"] * 20))],
    "dalfox": lambda p: ["--delay", str(int(1000 / max(p["rps"], 0.1)))],
    "sqlmap": lambda p: ["--delay", f"{1 / max(p['rps'], 0.1):.2f}", "--threads", "1"],
    "feroxbuster": lambda p: ["--rate-limit", str(int(p["rps"])), "--threads", str(max(1, p["inflight"]))],
    "gobuster": lambda p: ["--delay", f"{int(1000 / max(p['rps'], 0.1))}ms", "-t", "1"],
}
RATE_PRESENT = {"nuclei": ("-rl", "-rate-limit"), "httpx": ("-rl", "-rate-limit"), "katana": ("-rl", "-rate-limit"),
                "ffuf": ("-rate",), "naabu": ("-rate",), "dalfox": ("--delay",), "sqlmap": ("--delay",),
                "feroxbuster": ("--rate-limit",), "gobuster": ("--delay",)}
HEADER_FLAG = {"curl": "-H", "nuclei": "-H", "httpx": "-H", "ffuf": "-H", "katana": "-H", "dalfox": "-H",
               "feroxbuster": "-H", "gobuster": "-H", "sqlmap": "--headers"}


def gate_env(cfg: dict, env: dict | None = None) -> dict:
    env = dict(env or os.environ)
    g = cfg.get("gate", {})
    http_proxy = f"http://{g.get('host', '127.0.0.1')}:{g.get('http_port', 8788)}"
    if not env.get("HTTPS_PROXY") and not env.get("https_proxy"):
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            env[k] = http_proxy
        env["ALL_PROXY"] = env["all_proxy"] = f"socks5h://{g.get('host', '127.0.0.1')}:{g.get('socks_port', 8789)}"
    env.pop("NO_PROXY", None)
    env.pop("no_proxy", None)
    env["M0NSTER_CAGED"] = "1"
    return env


def augment(argv: list[str], cfg: dict) -> list[str]:
    if not argv:
        return argv
    prog = os.path.basename(argv[0]).lower().removesuffix(".exe")
    out = list(argv)
    prof = NOISE_PROFILES.get(cfg.get("noise_profile", "balanced"), NOISE_PROFILES["balanced"])
    if prog in RATE_FLAGS and not any(f in out for f in RATE_PRESENT.get(prog, ())):
        out += RATE_FLAGS[prog](prof)
    hdrs = (cfg.get("identification") or {}).get("headers") or {}
    flag = HEADER_FLAG.get(prog)
    if flag and hdrs:
        for k, v in hdrs.items():
            if not any(k.lower() in a.lower() for a in out):
                out += [flag, f"{k}: {v}"]
    if prog == "nuclei" and not any(a in out for a in ("-etags", "-exclude-tags")):
        out += ["-etags", "dos,fuzz,intrusive,bruteforce"]
    return out


def run(eng: Eng, argv: list[str], timeout: int = 1800, quiet: bool = False) -> int:
    cfg = config.load(eng)
    if not argv:
        print("usage: m0n run -- <command ...>", file=sys.stderr)
        return 2
    k, p = state.killed(eng), state.paused(eng)
    if k or p:
        print(f"m0n run: BLOCKED - {'kill switch' if k else 'paused'}: {(k or p).get('reason')}", file=sys.stderr)
        return 3
    ok, why = state.window_status(cfg)
    if not ok:
        print(f"m0n run: BLOCKED - {why}", file=sys.stderr)
        return 3
    targets = guard._targets_from(argv[1:], os.getcwd())
    bad = []
    for t in targets:
        d = scope.decide(eng, cfg, t, resolve=False)
        if not d.allowed:
            bad.append(f"{t}: {d.reason}")
    if bad:
        print("m0n run: BLOCKED by the scope lock (no process started):\n  " + "\n  ".join(bad[:20]), file=sys.stderr)
        db.insert(eng, "decisions", {"ts": now(), "layer": "runner", "actor": "agent", "target": " ".join(argv)[:500],
                                     "allowed": 0, "reason": "; ".join(bad)[:500], "rule": "", "detail": {}})
        return 3
    final = augment(argv, cfg)
    env = gate_env(cfg)
    t0 = time.monotonic()
    tail: list[bytes] = []
    size = 0
    try:
        proc = subprocess.Popen(final, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
    except OSError as e:
        print(f"m0n run: cannot start {final[0]}: {e}", file=sys.stderr)
        return 127
    assert proc.stdout is not None
    h = hashlib.sha256()
    try:
        deadline = time.monotonic() + timeout
        for line in iter(proc.stdout.readline, b""):
            h.update(line)
            if not quiet:
                sys.stdout.buffer.write(line)
                sys.stdout.flush()
            tail.append(line)
            size += len(line)
            while size > 200_000 and tail:
                size -= len(tail.pop(0))
            if time.monotonic() > deadline:
                proc.kill()
                print(f"\nm0n run: timeout after {timeout}s", file=sys.stderr)
                break
        rc = proc.wait(timeout=10)
    except KeyboardInterrupt:
        proc.kill()
        rc = 130
    out = b"".join(tail).decode("utf-8", "replace")
    db.insert(eng, "tool_runs", {"ts": now(), "tool": os.path.basename(final[0]), "command": " ".join(final)[:2000],
                                 "exit": rc, "duration_ms": int((time.monotonic() - t0) * 1000),
                                 "output_sha": h.hexdigest(), "output_head": redact_text(out[-3000:], pii=False),
                                 "agent": "agent", "session": os.environ.get("CLAUDE_SESSION_ID")})
    events.emit(eng, "tool.run", f"{os.path.basename(final[0])} exited {rc} ({len(out)} bytes captured)",
                {"cmd": " ".join(final)[:300]}, actor="runner")
    return rc
