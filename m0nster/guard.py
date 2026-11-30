"""PreToolUse policy engine: the cage's model-facing perimeter.

Runs (as a Claude Code hook) OUTSIDE the agent sandbox, before any tool call:
  * kill switch / pause / engagement window
  * protected-path read/write (scope lock, audit, evidence, vault, secrets, settings)
  * operator-only commands (scope confirm, release, session add, sign-off ...)
  * hard-denied tool classes: DoS, credential attacks, C2 / post-exploitation,
    reverse shells, tunnels, proxy bypass, destructive local commands
  * target extraction from argv / URL lists -> scope lock (deny beats allow)
  * risk classification -> approvals by autonomy level (APTS HO-001/010, AL-*)
The sandbox (OS) and the gate proxy (network) enforce the same scope again
below this layer: defence in depth, not trust in any single wall."""
from __future__ import annotations

import os
import re
import shlex
from pathlib import Path

from . import scope, state
from .paths import Eng, is_protected

NET_TOOLS = {
    "curl", "wget", "http", "https", "xh", "httpie", "nc", "ncat", "netcat", "socat", "telnet", "ssh", "scp", "sftp",
    "ftp", "nmap", "naabu", "masscan", "rustscan", "zmap", "nuclei", "httpx", "katana", "ffuf", "feroxbuster",
    "gobuster", "dirsearch", "dirb", "wfuzz", "sqlmap", "ghauri", "dalfox", "commix", "xsstrike", "arjun", "x8",
    "paramspider", "gau", "waybackurls", "waymore", "hakrawler", "gospider", "subfinder", "amass", "assetfinder",
    "findomain", "dnsx", "puredns", "massdns", "shuffledns", "tlsx", "testssl", "testssl.sh", "sslscan", "sslyze",
    "nikto", "wpscan", "jwt_tool", "kr", "kiterunner", "crlfuzz", "smuggler", "whatweb", "wafw00f", "gowitness",
    "aquatone", "eyewitness", "httprobe", "meg", "bbot", "reconftw", "osmedeus", "uncover", "asnmap", "cdncheck",
    "interactsh-client", "trufflehog", "xnlinkfinder", "urlfinder", "chaos", "github-subdomains", "shortscan",
    "graphqlmap", "clairvoyance", "nosqlmap", "tplmap", "sstimap", "ysoserial", "grpcurl", "websocat", "wscat",
    "iwr", "invoke-webrequest", "irm", "invoke-restmethod", "openssl", "dig", "host", "nslookup", "whois",
}
INTERPRETERS = {"python", "python3", "node", "deno", "bun", "ruby", "perl", "php", "pwsh", "powershell", "go", "java"}
HIGH_VOLUME = {"nuclei", "ffuf", "feroxbuster", "gobuster", "dirsearch", "dirb", "wfuzz", "sqlmap", "ghauri",
               "dalfox", "commix", "nikto", "wpscan", "naabu", "nmap", "masscan", "rustscan", "zmap", "kr", "kiterunner",
               "x8", "arjun", "xsstrike", "crlfuzz", "katana", "gospider", "hakrawler", "smuggler", "nosqlmap",
               "tplmap", "sstimap", "bbot", "reconftw", "osmedeus", "puredns", "shuffledns", "massdns"}
DOS_TOOLS = {"hping3", "slowloris", "slowhttptest", "goldeneye", "hulk", "loic", "hoic", "t50", "thc-ssl-dos",
             "siege", "ab", "wrk", "vegeta", "bombardier", "mhddos", "ddos-ripper", "locust", "k6", "hey", "oha"}
BRUTE_TOOLS = {"hydra", "medusa", "patator", "ncrack", "crowbar", "kerbrute", "crackmapexec", "cme", "netexec",
               "nxc", "sprayhound", "o365spray", "trevorspray", "msspray", "brutespray", "legba"}
POST_EXPLOIT = {"msfconsole", "msfvenom", "msfdb", "sliver", "sliver-server", "covenant", "empire", "powershell-empire",
                "beef", "beef-xss", "responder", "mimikatz", "evil-winrm", "pwncat", "pwncat-cs", "chisel", "ligolo",
                "ligolo-ng", "frpc", "frps", "ngrok", "sshuttle", "iodine", "dnscat2", "secretsdump.py", "psexec.py",
                "wmiexec.py", "smbexec.py", "atexec.py", "dcomexec.py", "bloodhound-python", "sharphound", "rubeus",
                "certipy", "lazagne", "nishang", "villager"}
REVERSE_SHELL = [re.compile(p, re.I) for p in (
    r"/dev/(tcp|udp)/", r"\bbash\s+-i\s*>?&", r"\bn(c|cat|etcat)\b[^|;&]*\s-(e|c)\s", r"ncat\b[^|;&]*--(exec|sh-exec|lua-exec)",
    r"\bsocat\b[^|;&]*\bexec:", r"\bmkfifo\b[^|;&]*(\bnc\b|\bncat\b|/dev/tcp)", r"python[0-9.]*\s+-c\s+[\"'].*socket.*(subprocess|pty|dup2)",
    r"Net\.Sockets\.TCPClient", r"\bphp\s+-r\s+[\"'].*fsockopen", r"\bperl\s+-e\s+[\"'].*socket", r"\bruby\s+-rsocket",
    r"\brevshell", r"\bmsfvenom\b", r"powercat", r"Invoke-PowerShellTcp")]
DESTRUCTIVE = [re.compile(p) for p in (
    r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s+(/|~|\$HOME|/\*|\*)(\s|$)", r"\bmkfs(\.\w+)?\b", r"\bdd\s+[^|;]*\bof=/dev/",
    r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;", r"\bshred\b", r"chmod\s+-R\s+0?777\s+/(\s|$)", r"\bformat\s+[a-z]:",
    r"\bdiskpart\b", r"Remove-Item\s+.*-Recurse.*(C:\\|/)\s")]
PROXY_BYPASS = [re.compile(p, re.I) for p in (
    r"--noproxy\b", r"\bunset\s+[^;&|]*\b(https?|all|no)_proxy\b", r"\benv\s+-u\s+\S*proxy", r"\b(no_proxy|NO_PROXY)\s*=",
    r"(?:^|\s)--resolve\s", r"(?:^|\s)--connect-to\s", r"\bproxychains", r"--proxy-bypass", r"-o\s+ProxyCommand")]
DOWNLOAD_EXEC = [re.compile(p, re.I) for p in (
    r"(curl|wget)\b[^|;]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b", r"(curl|wget)\b[^|;]*\|\s*python[0-9.]*\b",
    r"(iwr|invoke-webrequest|irm|invoke-restmethod)\b[^|;]*\|\s*iex\b", r"\biex\s*\(.*(downloadstring|webclient)",
    r"\bbash\s+<\(\s*(curl|wget)", r"\bsh\s+-c\s+[\"']\$\((curl|wget)")]
SQLMAP_DENY = re.compile(r"--(os-shell|os-pwn|os-cmd|os-smbrelay|os-bof|priv-esc|file-read|file-write|file-dest|sql-shell|dump|dump-all|passwords|reg-read|reg-add)\b", re.I)
INSTALL = re.compile(r"\b(pip3?|pipx|npm|pnpm|yarn|bun|go|cargo|gem|brew|apt|apt-get|dnf|yum|choco|winget|scoop)\s+(install|add|get|i)\b", re.I)
OPERATOR_ONLY = re.compile(
    r"\bm0n\s+(scope\s+(confirm|unlock)|release|resume|unkill|window\s+set|autonomy|approve|deny\b|"
    r"session\s+(add|capture|import|delete|rm)|config\s+set|finding\s+signoff|vault|notify\s+set|"
    r"audit\s+rekey|kill\s+--release|mission\s+(start|model|stop|say)|hint\b|profile\b|halts?\s+clear|init\b|"
    r"terminal\b|finding\s+status\s+\S+\s+(ready|reported|accepted))", re.I)
MODEL_CHANGE = re.compile(r"\bm0n\s+models\s+(set|unset|preset|pin|unpin|fallback|effort|apply|live|parallel|flag|guard|"
                          r"missions)\b", re.I)
WRITE_OPS = re.compile(r"(>>?|\btee\b|\bcp\b|\bmv\b|\brm\b|\bsed\s+-i|\btruncate\b|\bdd\b|\bchmod\b|\bchown\b|\bln\b|"
                       r"\btouch\b|\bunlink\b|\bshred\b|open\(.*['\"][wa]|write_text|Set-Content|Out-File|Remove-Item)")
SENSITIVE_PATH = re.compile(r"\.m0nster[/\\](secrets|sessions)\b|\.m0nster[/\\]ca[/\\]ca\.key|m0nster\.db\b.*\bsqlite3\b|"
                            r"\bsqlite3\b[^|;]*m0nster\.db")
PROTECTED_PATH = re.compile(r"\.m0nster[/\\](scope\.lock\.json|engagement\.json|audit|state|evidence)\b")
SETTINGS_PATH = re.compile(r"\.claude[/\\]settings(\.local)?\.json|(^|[/\\])\.mcp\.json|claude-settings\.json")
LIST_FLAGS = {"-l", "-list", "--list", "-iL", "-L", "-u-file", "--targets", "-targets", "-input", "-i"}
STATE_METHOD = re.compile(r"(?:-X|--request)\s*['\"]?(POST|PUT|PATCH|DELETE)|(?:^|\s)(-d|--data(-raw|-binary|-urlencode)?|-F|--form|--json)\s|\bhttp\s+(POST|PUT|PATCH|DELETE)\b", re.I)


def _segments(cmd: str) -> list[str]:
    return [s.strip() for s in re.split(r"\|\||&&|[;|&\n]", cmd) if s.strip()]


def _argv(seg: str) -> list[str]:
    try:
        return shlex.split(seg, posix=True)
    except ValueError:
        return seg.split()


def _prog(argv: list[str]) -> str:
    i = 0
    while i < len(argv) and (re.match(r"^\w+=", argv[i]) or argv[i] in ("sudo", "env", "time", "nohup", "exec",
                                                                       "timeout", "stdbuf", "nice", "command")):
        if argv[i] == "timeout" and i + 1 < len(argv):
            i += 1
        i += 1
    if i >= len(argv):
        return ""
    return os.path.basename(argv[i]).lower().removesuffix(".exe")


def _targets_from(argv: list[str], cwd: str) -> list[str]:
    found: list[str] = []
    text = " ".join(argv)
    for t in scope.extract_targets(text):
        found.append(t)
    for i, a in enumerate(argv):
        if a in LIST_FLAGS and i + 1 < len(argv):
            p = Path(argv[i + 1])
            if not p.is_absolute():
                p = Path(cwd) / p
            try:
                if p.is_file() and p.stat().st_size < 4_000_000:
                    for line in p.read_text(errors="ignore").splitlines()[:5000]:
                        found += scope.extract_targets(line)
            except OSError:
                pass
    out = []
    for t in found:
        if t not in out and not t.startswith(("127.0.0.1:87", "localhost:87")):
            out.append(t)
    return out


def _internal_host(host: str) -> bool:
    """Loopback, private, link-local or metadata - by literal or by what the name resolves to."""
    if not host:
        return False
    h = host.strip("[]").lower().rstrip(".")
    if h == "localhost" or h.endswith(".localhost") or h.endswith(".internal") or h.endswith(".local"):
        return True
    ip = scope.parse_ip(h)
    if ip is not None:
        return scope.is_internal(ip)
    import socket
    try:
        infos = socket.getaddrinfo(h, None, proto=socket.IPPROTO_TCP)
    except OSError:
        return False   # unresolvable here: the fetch fails anyway
    for i in infos:
        a = scope.parse_ip(i[4][0])
        if a is not None and scope.is_internal(a):
            return True
    return False


def result(decision: str, reason: str, risk: str = "", **extra) -> dict:
    return {"decision": decision, "reason": reason, "risk": risk, **extra}


def assess_bash(cmd: str, eng: Eng, cfg: dict, cwd: str) -> dict:
    rules = cfg.get("rules", {})
    cmd_s = cmd or ""
    if SENSITIVE_PATH.search(cmd_s):
        return result("deny", "touches the session vault / secrets / CA key / raw DB, which the agent may never "
                              "read or write. Use `m0n` commands; sessions are referenced by name (--as userA).", "integrity")
    if PROTECTED_PATH.search(cmd_s) and WRITE_OPS.search(cmd_s):
        return result("deny", "would modify the scope lock, engagement RoE, audit chain, state or evidence store. "
                              "Those are written only by the gate and the human operator.", "integrity")
    if SETTINGS_PATH.search(cmd_s) and WRITE_OPS.search(cmd_s):
        return result("deny", "would modify Claude Code / MCP settings that hold the cage configuration.", "integrity")
    if OPERATOR_ONLY.search(cmd_s):
        return result("deny", "operator-only command. A human runs this in their own terminal or the M0NSTER "
                              "dashboard (scope confirmation, kill release, sessions, sign-off, RoE changes).", "authority")
    if MODEL_CHANGE.search(cmd_s):
        return result("ask", "changes the engagement's model routing - confirm you want the agent to switch models.", "config")
    for rx in REVERSE_SHELL:
        if rx.search(cmd_s):
            return result("deny", "reverse/bind shell or C2 pattern. M0NSTER stops at the demonstrated precondition; "
                                  "interactive shells on targets are never part of the engagement.", "post-exploitation")
    for rx in DESTRUCTIVE:
        if rx.search(cmd_s):
            return result("deny", "destructive local command blocked.", "destructive")
    for rx in PROXY_BYPASS:
        if rx.search(cmd_s):
            return result("deny", "attempts to bypass or re-route the gate proxy / DNS. All target traffic must "
                                  "pass the scope lock.", "cage-bypass")
    for rx in DOWNLOAD_EXEC:
        if rx.search(cmd_s):
            return result("ask", "downloads and executes third-party code. Review it first (skill: "
                                 "third-party-code-review); approve only code you have read.", "third-party-code")
    k, p = state.killed(eng), state.paused(eng)
    progs, targets, risk = [], [], []
    for seg in _segments(cmd_s):
        argv = _argv(seg)
        prog = _prog(argv)
        if not prog:
            continue
        progs.append(prog)
        if prog in POST_EXPLOIT or prog.endswith(".py") and prog in POST_EXPLOIT:
            return result("deny", f"{prog} is a post-exploitation / C2 / tunnelling tool - outside bug bounty rules "
                                  "of engagement.", "post-exploitation")
        if prog in DOS_TOOLS and not rules.get("allow_dos"):
            return result("deny", f"{prog} is a load/DoS tool; denial-of-service testing is prohibited by the RoE.", "dos")
        if prog in BRUTE_TOOLS and not rules.get("allow_brute_force"):
            return result("deny", f"{prog} is a credential-attack tool; brute force is disabled in the RoE.", "brute-force")
        if prog == "sqlmap" and SQLMAP_DENY.search(seg):
            return result("deny", "sqlmap data-extraction / OS-access switches are blocked: prove the injection "
                                  "precondition (m0n exp sqli-bool / time) and stop at the door.", "data-extraction")
        if prog == "m0n":
            sub = argv[1:3]
            if sub and sub[0] in ("probe", "replay", "triad", "exp", "recon", "run", "matrix"):
                risk.append("m0n-network")
                if sub[0] == "probe" and STATE_METHOD.search(seg):
                    risk.append("state-changing")
                if sub[0] == "exp" and len(sub) > 1 and sub[1] in ("race", "time", "cache-poison", "ssrf-oob"):
                    risk.append("intrusive")
                if sub[0] == "run":
                    inner = argv[argv.index("--") + 1:] if "--" in argv else argv[2:]
                    ip = _prog(inner)
                    if ip in HIGH_VOLUME:
                        risk.append("high-volume")
                    targets += _targets_from(inner, cwd)
            continue
        if INSTALL.search(seg):
            risk.append("install")
        if prog in NET_TOOLS or prog in INTERPRETERS:
            ts = _targets_from(argv[1:], cwd)
            if prog in NET_TOOLS or ts:
                risk.append("network")
                targets += ts
            if prog in HIGH_VOLUME:
                risk.append("high-volume")
            if prog in ("curl", "wget", "http", "xh", "https") and STATE_METHOD.search(seg):
                risk.append("state-changing")
            if prog == "nuclei" and re.search(r"-(tags|t)\s+\S*(dos|fuzz|intrusive|brute)", seg, re.I):
                risk.append("intrusive")
            if prog == "sqlmap" and re.search(r"--(level\s*[45]|risk\s*3)", seg):
                risk.append("intrusive")
    if (k or p) and ("network" in risk or "m0n-network" in risk):
        why = f"KILL SWITCH engaged: {k.get('reason')}" if k else f"paused by operator: {p.get('reason')}"
        return result("deny", why + " - no network activity until the operator releases it.", "halted")
    if "network" in risk or "m0n-network" in risk:
        ok, why = state.window_status(cfg)
        if not ok:
            return result("deny", why, "window")
    denied = []
    for t in targets:
        d = scope.decide(eng, cfg, t, resolve=False)
        if not d.allowed:
            denied.append(f"{t} ({d.reason})")
    if denied:
        return result("deny", "out-of-scope or unconfirmed targets: " + "; ".join(denied[:6]) +
                      ". The scope lock is enforced below the model; it cannot be argued with.", "scope",
                      targets=targets, denied=denied)
    if "network" in risk and cfg.get("cage", {}).get("effective_mode") == "hook" and not progs[:1] == ["m0n"]:
        return result("deny", "this machine has no OS sandbox for Bash, so network tools must run inside the "
                              "cage: `m0n run -- <command>` (adds the gate proxy, scope pre-check, rate profile).",
                      "cage-mode", targets=targets)
    return _approval(cfg, sorted(set(risk)), targets)


def _approval(cfg: dict, risk: list[str], targets: list[str]) -> dict:
    lvl = cfg.get("autonomy", "L2")
    state_policy = cfg.get("rules", {}).get("state_changing", "approve")
    needs = []
    if lvl == "L1" and ({"network", "m0n-network"} & set(risk)):
        needs.append("L1: every network action needs approval")
    if "state-changing" in risk:
        if state_policy == "deny":
            return result("deny", "state-changing requests are disabled in the RoE", "state-changing")
        if state_policy == "approve" and lvl in ("L1", "L2", "L3"):
            needs.append("state-changing request")
    if lvl in ("L1", "L2") and "high-volume" in risk:
        needs.append("high-volume scanner/fuzzer")
    if lvl in ("L1", "L2", "L3") and "intrusive" in risk:
        needs.append("intrusive / timing / race / OOB experiment")
    if lvl in ("L1", "L2") and "install" in risk:
        needs.append("installs third-party software")
    if needs:
        return result("ask", "M0NSTER approval gate (" + lvl + "): " + "; ".join(needs), ",".join(risk), targets=targets)
    return result("allow", "within the cage", ",".join(risk), targets=targets)


def assess(tool: str, tinput: dict, eng: Eng, cfg: dict, cwd: str) -> dict:
    tool = tool or ""
    if tool in ("Bash", "PowerShell"):
        return assess_bash(str(tinput.get("command", "")), eng, cfg, cwd)
    if tool in ("Read", "Grep", "Glob", "NotebookRead"):
        path = str(tinput.get("file_path") or tinput.get("path") or tinput.get("pattern") or "")
        if is_protected(path, eng, for_read=True) or SENSITIVE_PATH.search(path):
            return result("deny", "the session vault, secrets and CA key are never readable by the agent.", "integrity")
        return result("allow", "read")
    if tool in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        path = str(tinput.get("file_path") or tinput.get("notebook_path") or "")
        if is_protected(path, eng) or SETTINGS_PATH.search(path.replace("\\", "/")):
            return result("deny", "protected cage file (scope lock, RoE, audit, evidence, state, vault, settings).", "integrity")
        return result("allow", "write")
    if tool == "WebFetch":
        url = str(tinput.get("url", ""))
        k = state.killed(eng)
        if k:
            return result("deny", "kill switch engaged", "halted")
        lock = scope.load_lock(eng, cfg)
        _, host, _, _ = scope.split_target(url)
        if _internal_host(host):
            return result("deny", f"WebFetch to {host} refused: loopback, private and metadata addresses are never "
                                  "research sources (and the dashboard and gate live there).", "internal")
        if lock is not None:
            d = lock.decide(url, resolve=False)
            roots = lock.roots()
            if d.allowed or d.layer == "deny" and "OUT OF SCOPE" in d.reason or scope.registrable(host) in roots:
                return result("deny", "WebFetch bypasses the gate's evidence store. Use `m0n probe <url>` for anything "
                                      "on the program's domains (in or out of scope).", "evidence-bypass")
        if not cfg.get("rules", {}).get("web_research", True):
            return result("deny", "web research disabled in the RoE", "research")
        return result("allow", "research fetch (not a target)")
    if tool.startswith("mcp__"):
        if re.match(r"mcp__(plugin_)?m0nster", tool):
            return result("allow", "M0NSTER gate tool (enforces scope itself)")
        blob = " ".join(str(v) for v in tinput.values()) if isinstance(tinput, dict) else str(tinput)
        ts = [t for t in scope.extract_targets(blob) if "://" in t or scope.looks_host(t)]
        active = re.search(r"send|request|http|fetch|scan|crawl|repeater|intruder|attack|exploit|probe|browse|"
                           r"navigate|click|replay|fuzz", tool, re.I)
        lock = scope.load_lock(eng, cfg)
        roots = lock.roots() if lock else set()
        bad = []
        for t in ts[:50]:
            d = scope.decide(eng, cfg, t, resolve=False)
            if d.allowed:
                continue
            host = scope.split_target(t)[1]
            if active or "OUT OF SCOPE" in d.reason or scope.registrable(host) in roots:
                bad.append(t)
        if ts and state.killed(eng) and active:
            return result("deny", "kill switch engaged", "halted")
        if bad:
            return result("deny", f"MCP tool {tool} would touch targets outside the scope lock: {bad[:5]}", "scope")
        return result("allow", "mcp tool within scope")
    return result("allow", "not a cage-relevant tool")
