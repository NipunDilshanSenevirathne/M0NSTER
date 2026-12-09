"""`m0n doctor`: what works on this machine, what is missing, and how to fix it."""
from __future__ import annotations

import importlib.util
import os
import platform
import shutil
import socket
import sys

from . import claude_bridge, config, scope
from .paths import PLUGIN_ROOT, find_root

TOOLS = {
    "recon": ["subfinder", "dnsx", "httpx", "katana", "gau", "waymore", "naabu", "amass", "assetfinder", "chaos"],
    "fuzz": ["ffuf", "feroxbuster", "arjun", "x8", "kiterunner"],
    "vuln": ["nuclei", "dalfox", "sqlmap", "ghauri", "interactsh-client", "trufflehog", "gitleaks", "semgrep"],
    "mobile": ["apktool", "jadx", "frida", "objection"],
    "misc": ["jq", "git", "curl", "node", "go", "rg"],
}
PY_EXTRAS = {"cryptography": "TLS interception (cage.mitm)", "playwright": "browser XSS validator + session capture",
             "cvss": "CVSS 4.0 scoring", "brotli": "br response decoding"}


def _port_free(host: str, port: int) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((host, port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def _wsl() -> bool:
    try:
        with open("/proc/version", encoding="utf-8") as fh:
            return "microsoft" in fh.read().lower()
    except OSError:
        return False


def sandbox_support() -> dict:
    sysname = platform.system()
    if sysname == "Linux":
        missing = [t for t in ("bwrap", "socat") if not shutil.which(t)]
        return {"platform": "WSL2" if _wsl() else "Linux", "supported": not missing, "missing": missing,
                "fix": "sudo apt-get install bubblewrap socat   # (dnf/pacman equivalents)" if missing else ""}
    if sysname == "Darwin":
        return {"platform": "macOS", "supported": bool(shutil.which("sandbox-exec")), "missing": [], "fix": ""}
    return {"platform": sysname, "supported": False, "missing": [],
            "fix": "Native Windows has no Claude Code sandbox: run inside WSL2 for the OS-level cage, or accept "
                   "hook mode (network tools must go through `m0n run`)."}


def run() -> list[dict]:
    out: list[dict] = []

    def add(name: str, ok: bool | None, detail: str, fix: str = "", group: str = "core"):
        out.append({"group": group, "name": name, "status": "ok" if ok else ("warn" if ok is None else "fail"),
                    "detail": detail, "fix": fix})

    add("python", sys.version_info >= (3, 10), platform.python_version(), "Python 3.10+ required")
    st = claude_bridge.status()
    if not st.get("installed"):
        add("claude-code", False, "not found on PATH", st.get("hint", ""), "claude")
    else:
        add("claude-code", True, f"{st['version']} at {st['path']}", group="claude")
        add("login", st.get("logged_in"), f"auth={st.get('auth', {}).get('authMethod')} billing={st.get('billing')}",
            "run `claude` then /login with your Pro/Max account", "claude")
        add("billing", st.get("billing", "").startswith("subscription") or None, st.get("billing", ""),
            " ".join(st.get("warnings") or []), "claude")
        add("plugin", st.get("plugin_installed") or None,
            "installed" if st.get("plugin_installed") else "not installed (M0NSTER will load it with --plugin-dir)",
            f"claude plugin marketplace add {PLUGIN_ROOT} && claude plugin install m0nster@m0nster", "claude")
    sb = sandbox_support()
    add("os-cage", sb["supported"], f"{sb['platform']} sandbox " + ("available" if sb["supported"] else "unavailable"),
        sb["fix"], "cage")
    for mod, why in PY_EXTRAS.items():
        have = importlib.util.find_spec(mod) is not None
        add(f"py:{mod}", have or None, why if have else f"optional - {why}",
            f"pip install {'playwright && python -m playwright install chromium' if mod == 'playwright' else mod}",
            "extras")
    for grp, tools in TOOLS.items():
        for t in tools:
            p = shutil.which(t)
            add(t, True if p else None, p or "not installed (optional)", _install_hint(t), f"tools:{grp}")
    eng = find_root()
    if eng and eng.exists():
        cfg = config.load(eng)
        lock = scope.load_lock(eng, cfg)
        add("scope-lock", bool(lock), f"confirmed {lock.sha256[:12]}" if lock else "not confirmed",
            "m0n scope parse <brief> && m0n scope confirm", "engagement")
        g = cfg.get("gate", {})
        from .hooks import daemon_alive
        alive = daemon_alive(cfg)
        add("daemon", alive or None, "running" if alive else "stopped", "m0n up", "engagement")
        if not alive:
            for k in ("http_port", "socks_port"):
                add(f"port:{g.get(k)}", _port_free(g.get("host", "127.0.0.1"), int(g.get(k))),
                    "free" if _port_free(g.get("host", "127.0.0.1"), int(g.get(k))) else "in use",
                    "change gate ports with m0n config set gate.http_port <n>", "engagement")
    return out


def _install_hint(t: str) -> str:
    pd = {"subfinder": "subfinder/v2/cmd/subfinder", "dnsx": "dnsx/cmd/dnsx", "httpx": "httpx/cmd/httpx",
          "katana": "katana/cmd/katana", "naabu": "naabu/v2/cmd/naabu", "nuclei": "nuclei/v3/cmd/nuclei",
          "interactsh-client": "interactsh/cmd/interactsh-client", "chaos": "chaos-client/cmd/chaos"}
    if t in pd:
        return f"go install -v github.com/projectdiscovery/{pd[t]}@latest"
    return {"gau": "go install github.com/lc/gau/v2/cmd/gau@latest", "ffuf": "go install github.com/ffuf/ffuf/v2@latest",
            "dalfox": "go install github.com/hahwul/dalfox/v2@latest", "arjun": "pipx install arjun",
            "waymore": "pipx install waymore", "sqlmap": "pipx install sqlmap", "semgrep": "pipx install semgrep",
            "trufflehog": "see github.com/trufflesecurity/trufflehog", "gitleaks": "go install github.com/zricethezav/gitleaks/v8@latest",
            "jq": "apt install jq / brew install jq", "rg": "apt install ripgrep / brew install ripgrep"}.get(t, "")


def render(rows: list[dict]) -> str:
    from .util import C
    sym = {"ok": f"{C.G}✔{C.X}", "warn": f"{C.Y}•{C.X}", "fail": f"{C.R}✘{C.X}"}
    lines, last = [], None
    for r in rows:
        if r["group"] != last:
            lines.append(f"\n{C.BOLD}{C.M}{r['group']}{C.X}")
            last = r["group"]
        lines.append(f"  {sym[r['status']]} {r['name']:<20} {r['detail']}" + (f"\n      {C.DIM}fix: {r['fix']}{C.X}"
                                                                               if r["status"] != "ok" and r["fix"] else ""))
    return "\n".join(lines)


if __name__ == "__main__":
    print(render(run()))
    os._exit(0)
