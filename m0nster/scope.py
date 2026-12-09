"""The scope lock.

* A brief is parsed into a DRAFT plus a human review sheet. The parser does not
  trust itself: document order in exported briefs is unreliable, so nothing is
  enforced until a human confirms (APTS SE-001/003, MR-010).
* The confirmed lock is frozen with a SHA-256 that is pinned in the engagement
  config; a lock that no longer matches its pin enforces nothing (MR-004/012).
* Deny beats allow. Rules cover scheme, host, port and path prefix and are
  re-applied to every redirect hop by the gate (MR-007).
* Hostnames that resolve to internal / metadata addresses are refused unless
  that address is itself explicitly in scope (SE-002, MR-008, MR-009).
"""
from __future__ import annotations

import csv
import io
import ipaddress
import re
import socket
from dataclasses import asdict, dataclass, field
from typing import Iterable
from urllib.parse import urlsplit

from . import audit, events
from .paths import Eng
from .util import cjson, now, read_json, sha256_text, write_json_atomic

METADATA_IPS = {"169.254.169.254", "169.254.170.2", "100.100.100.200", "fd00:ec2::254", "192.0.0.192"}
MULTI_SUFFIX = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp",
                "co.in", "com.br", "com.cn", "com.mx", "co.za", "com.sg", "com.tr", "co.kr", "com.hk",
                "com.tw", "co.id", "com.ar", "com.my", "com.pk", "com.ng", "com.sa", "com.vn", "lk", "com.lk"}

_URL_RE = re.compile(r"\b(?:https?|wss?)://[^\s'\"<>`|,;)\]}]+", re.I)
_WILD_RE = re.compile(r"(?<![\w*.-])\*\.(?:[a-z0-9-]+\.)+[a-z]{2,63}\b", re.I)
_DOMAIN_RE = re.compile(r"(?<![\w@*/.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\b(?![\w-])", re.I)
_CIDR_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_OUT_HEAD = re.compile(r"out[\s_-]*of[\s_-]*scope|not\s+in\s+scope|excluded|exclusions?|ineligible|non[\s-]*qualifying|not\s+eligible|do\s+not\s+test|off[\s-]*limits", re.I)
_IN_HEAD = re.compile(r"\bin[\s_-]*scope\b|\btargets?\b|\beligible\b|\bassets?\b|\bscope\b", re.I)
# file-ish / code-ish suffixes that look like domains but are not hosts
_NOT_TLDS = {"js", "json", "php", "html", "htm", "css", "png", "jpg", "jpeg", "gif", "svg", "txt", "md",
             "pdf", "py", "go", "rb", "java", "xml", "yml", "yaml", "zip", "gz", "exe", "dll", "jsp",
             "asp", "aspx", "map", "ts", "tsx", "jsx", "lock", "toml", "cfg", "ini", "log", "csv", "sh"}


# ------------------------------------------------------------------ host utils
def norm_host(host: str) -> str:
    h = (host or "").strip().lower().rstrip(".")
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if "@" in h:  # userinfo smuggling: http://in-scope.com@evil.com
        h = h.rsplit("@", 1)[1]
    try:
        if any(ord(c) > 127 for c in h):
            h = h.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    ip = parse_ip(h)
    return str(ip) if ip is not None else h


def parse_ip(h: str):
    """Recognise IP literals including legacy decimal / octal / hex encodings."""
    h = (h or "").strip("[]")
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        pass
    if re.fullmatch(r"[0-9a-fA-FxX.]+", h or "") and not re.fullmatch(r"[a-fA-F.]+", h):
        try:
            return ipaddress.ip_address(socket.inet_aton(h))
        except (OSError, ValueError):
            return None
    return None


def is_internal(ip) -> bool:
    return bool(ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast
                or ip.is_reserved or ip.is_unspecified or str(ip) in METADATA_IPS
                or (getattr(ip, "ipv4_mapped", None) and is_internal(ip.ipv4_mapped)))


def looks_host(h: str) -> bool:
    return bool(re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", (h or "").lower().strip(".")))


def registrable(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_SUFFIX:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def split_target(target: str) -> tuple[str, str, int | None, str]:
    """-> (scheme, host, port, path)."""
    t = target.strip()
    if "://" not in t:
        t = "http://" + t if not t.startswith("//") else "http:" + t
    try:
        u = urlsplit(t)
        host = norm_host(u.hostname or "")
        try:
            port = u.port
        except ValueError:
            port = None
    except ValueError:
        return "", "", None, "/"
    scheme = (u.scheme or "http").lower()
    if port is None and "://" in target:
        port = {"http": 80, "https": 443, "ws": 80, "wss": 443}.get(scheme)
    return scheme, host, port, (u.path or "/")


_LABELS = r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*"


def _glob_host(pattern: str, host: str) -> bool:
    """Match a host against a pattern whose * stands for one or more DNS labels."""
    rx = _LABELS.join(re.escape(part) for part in pattern.lower().rstrip(".").split("*"))
    return re.fullmatch(rx, host.lower().rstrip(".")) is not None


# ------------------------------------------------------------------ rules
@dataclass
class Rule:
    type: str                      # domain | wildcard | url | ip | cidr
    value: str
    schemes: list[str] | None = None
    ports: list[int] | None = None
    paths: list[str] | None = None
    include_apex: bool = False
    note: str = ""

    def describe(self) -> str:
        extra = []
        if self.schemes:
            extra.append("schemes=" + ",".join(self.schemes))
        if self.ports:
            extra.append("ports=" + ",".join(map(str, self.ports)))
        if self.paths:
            extra.append("paths=" + ",".join(self.paths))
        if self.include_apex:
            extra.append("+apex")
        return f"{self.type}:{self.value}" + (f" ({'; '.join(extra)})" if extra else "")

    def _host_match(self, host: str) -> bool:
        v = self.value.lower().rstrip(".")
        if self.type in ("domain", "wildcard") and "*" in (v[2:] if v.startswith("*.") else v):
            # a wildcard inside the name, as in status.*.coinbase.com: each * stands for one or more labels
            return _glob_host(v, host) or (self.include_apex and self.type == "wildcard" and _glob_host(v[2:], host))
        if self.type == "domain":
            return host == norm_host(v)
        if self.type == "wildcard":
            base = v[2:] if v.startswith("*.") else v
            return host.endswith("." + base) or (self.include_apex and host == base)
        if self.type == "url":
            _, uh, _, _ = split_target(v.replace("*.", "wildcard-label."))
            if "*." in v:
                base = uh.replace("wildcard-label.", "", 1)
                return host.endswith("." + base)
            return host == uh
        if self.type in ("ip", "cidr"):
            ip = parse_ip(host)
            if ip is None:
                return False
            try:
                net = ipaddress.ip_network(v, strict=False)
            except ValueError:
                return False
            return ip in net
        return False

    def matches(self, scheme: str, host: str, port: int | None, path: str | None,
                tunnel: bool = False) -> bool:
        if not self._host_match(host):
            return False
        schemes, ports, paths = self.schemes, self.ports, self.paths
        if self.type == "url":
            us, _, up, upath = split_target(self.value.replace("*.", "x."))
            schemes = schemes or ([us] if us else None)
            if up and not ports and "://" in self.value:
                ports = [up]
            if upath and upath != "/":
                paths = paths or [upath]
        if schemes and scheme and scheme not in schemes and not tunnel:
            # https rule also covers the TLS tunnel the client opens for it
            return False
        if ports and port and port not in ports:
            return False
        if paths:
            if tunnel:
                return False  # path-scoped rule cannot be enforced on an opaque tunnel
            p = path or "/"
            ok = False
            for pref in paths:
                if pref in ("", "/"):
                    ok = True
                    break
                base = pref.rstrip("/")
                if p == base or p.startswith(base + "/") or p.startswith(base + "?"):
                    ok = True
                    break
            if not ok:
                return False
        return True


def rule_from(obj: dict | str) -> Rule:
    if isinstance(obj, str):
        return infer_rule(obj)
    return Rule(type=obj.get("type") or infer_rule(obj["value"]).type, value=obj["value"].strip(),
                schemes=obj.get("schemes") or None, ports=obj.get("ports") or None,
                paths=obj.get("paths") or None, include_apex=bool(obj.get("include_apex")),
                note=obj.get("note", ""))


def infer_rule(value: str) -> Rule:
    v = value.strip()
    if "://" in v:
        return Rule("url", v)
    if v.startswith("*."):
        return Rule("wildcard", v.lower())
    if "/" in v and _CIDR_RE.fullmatch(v):
        return Rule("cidr", v)
    if parse_ip(v) is not None:
        return Rule("ip", str(parse_ip(v)))
    return Rule("domain", v.lower().rstrip("."))


# ------------------------------------------------------------------ decisions
@dataclass
class Decision:
    allowed: bool
    reason: str
    layer: str = "scope"           # scope | osint | install | deny
    rule: str = ""
    host: str = ""
    resolved: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass
class Lock:
    in_scope: list[Rule]
    out_scope: list[Rule]
    allow_private: bool = False
    program: str = ""
    confirmed_by: str = ""
    confirmed_at: float = 0
    sha256: str = ""
    raw: dict = field(default_factory=dict)

    @staticmethod
    def body_hash(body: dict) -> str:
        b = {k: v for k, v in body.items() if k not in ("sha256",)}
        return sha256_text(cjson(b))

    @classmethod
    def from_dict(cls, d: dict) -> "Lock":
        return cls(in_scope=[rule_from(r) for r in d.get("in_scope", [])],
                   out_scope=[rule_from(r) for r in d.get("out_of_scope", [])],
                   allow_private=bool(d.get("allow_private")), program=d.get("program", ""),
                   confirmed_by=d.get("confirmed_by", ""), confirmed_at=d.get("confirmed_at", 0),
                   sha256=d.get("sha256", ""), raw=d)

    def roots(self) -> set[str]:
        out = set()
        for r in self.in_scope + self.out_scope:
            if r.type in ("domain", "wildcard", "url"):
                h = split_target(r.value.replace("*.", "x."))[1] if r.type == "url" else r.value.lstrip("*.")
                if h and not parse_ip(h):
                    out.add(registrable(h.replace("x.", "", 1) if r.type == "url" and "*." in r.value else h))
        return out

    def decide(self, target: str, *, tunnel: bool = False, resolve: bool = True,
               osint: Iterable[str] = (), install: Iterable[str] = ()) -> Decision:
        scheme, host, port, path = split_target(target)
        if not host:
            return Decision(False, "unparseable target", "deny", host=host)
        ip = parse_ip(host)
        if ip is not None and str(ip) in METADATA_IPS:
            return Decision(False, "cloud metadata address is never a target", "deny", host=host)
        for r in self.out_scope:
            if r.matches(scheme, host, port, path, tunnel=False) or (r.type in ("domain", "wildcard") and r._host_match(host)):
                return Decision(False, f"OUT OF SCOPE (deny beats allow): {r.describe()}", "deny", r.describe(), host)
        hit = None
        for r in self.in_scope:
            if r.matches(scheme, host, port, path, tunnel=tunnel):
                hit = r
                break
        if hit is None:
            for pat in osint:
                if _pattern_match(pat, host, path, tunnel):
                    return Decision(True, f"passive-recon egress allowlist: {pat}", "osint", pat, host)
            for pat in install:
                if _pattern_match(pat, host, path, tunnel):
                    return Decision(True, f"package/tool install allowlist: {pat}", "install", pat, host)
            if tunnel and any(r._host_match(host) and r.paths for r in self.in_scope):
                return Decision(False, "host is only in scope for specific paths; an opaque TLS tunnel cannot be "
                                       "path-checked (enable MITM mode or use `m0n probe`)", "deny", host=host)
            return Decision(False, "not in the confirmed scope lock", "deny", host=host)
        resolved: list[str] = []
        if ip is not None:
            if is_internal(ip) and not (hit.type in ("ip", "cidr") and self.allow_private):
                if hit.type not in ("ip", "cidr"):
                    return Decision(False, f"internal address {ip} is not explicitly in scope", "deny", host=host)
            return Decision(True, f"in scope: {hit.describe()}", "scope", hit.describe(), host, [str(ip)])
        if resolve:
            try:
                infos = socket.getaddrinfo(host, port or 443, proto=socket.IPPROTO_TCP)
                resolved = sorted({i[4][0] for i in infos})
            except OSError:
                resolved = []
            for a in resolved:
                aip = parse_ip(a)
                if aip is None:
                    continue
                if str(aip) in METADATA_IPS:
                    return Decision(False, f"{host} resolves to a metadata address ({a})", "deny", host=host)
                if is_internal(aip) and not self.allow_private:
                    explicit = any(r.type in ("ip", "cidr") and r._host_match(str(aip)) for r in self.in_scope)
                    if not explicit:
                        return Decision(False, f"{host} resolves to internal address {a} (DNS rebinding / "
                                               "internal pivot protection)", "deny", host=host, resolved=resolved)
        return Decision(True, f"in scope: {hit.describe()}", "scope", hit.describe(), host, resolved)


def _pattern_match(pat: str, host: str, path: str | None, tunnel: bool) -> bool:
    pat = pat.strip().lower()
    if not pat:
        return False
    if "/" in pat:
        ph, pp = pat.split("/", 1)
        pp = "/" + pp
    else:
        ph, pp = pat, ""
    if ph.startswith("*."):
        hok = host.endswith(ph[1:])
    else:
        hok = host == ph
    if not hok:
        return False
    if pp:
        if tunnel:
            return True  # tunnel to an allowlisted research API; path unknown, host-level egress only
        return (path or "/").startswith(pp)
    return True


# ------------------------------------------------------------------ load / save
def load_lock(eng: Eng, cfg: dict | None = None) -> Lock | None:
    d = read_json(eng.lock, None)
    if not d:
        return None
    lock = Lock.from_dict(d)
    want = (cfg or {}).get("scope_lock_sha256") if cfg is not None else None
    if lock.sha256 != Lock.body_hash(d):
        return None  # the file no longer matches its own seal: enforce nothing
    if want is not None and want and want != lock.sha256:
        return None  # the file was swapped for another self-consistent one
    return lock


def control_plane_ports(cfg: dict) -> set[int]:
    g, d = cfg.get("gate", {}) or {}, cfg.get("dashboard", {}) or {}
    out = set()
    for v in (g.get("http_port"), g.get("socks_port"), d.get("port")):
        try:
            out.add(int(v))
        except (TypeError, ValueError):
            pass
    return out


def _is_control_plane(cfg: dict, target: str) -> bool:
    """The gate, its SOCKS port and the dashboard on this machine are never targets,
    even when a lab scope lists 127.0.0.1: reaching them through the gate would let
    an agent loop the gate into itself or knock on the operator's control panel."""
    _, host, port, _ = split_target(target)
    if not host or port is None or port not in control_plane_ports(cfg):
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return True
    ip = parse_ip(host)
    return ip is not None and (ip.is_loopback or ip.is_unspecified)


def decide(eng: Eng, cfg: dict, target: str, tunnel: bool = False, resolve: bool = True) -> Decision:
    lock = load_lock(eng, cfg)
    if lock is None:
        return Decision(False, "no confirmed scope lock (human must run `m0n scope confirm`)", "deny")
    if _is_control_plane(cfg, target):
        return Decision(False, "M0NSTER's own control plane (gate or dashboard) is never a target", "deny",
                        host=split_target(target)[1])
    osint = cfg.get("osint_allow", []) if cfg.get("rules", {}).get("web_research", True) else []
    install = cfg.get("install_allow", []) if cfg.get("rules", {}).get("allow_installs", True) else []
    d = lock.decide(target, tunnel=tunnel, resolve=resolve, osint=osint, install=install)
    if d.allowed and d.resolved:   # a name that resolves onto the control plane is refused too
        port = split_target(target)[2]
        for a in d.resolved:
            ip = parse_ip(a)
            if ip is not None and (ip.is_loopback or ip.is_unspecified) and port in control_plane_ports(cfg):
                return Decision(False, f"{d.host} resolves onto M0NSTER's own control plane ({a}:{port})", "deny",
                                host=d.host, resolved=d.resolved)
    return d


# ------------------------------------------------------------------ brief parsing
def _kind_of(value: str) -> str:
    if value.startswith(("http://", "https://", "ws://", "wss://")):
        if "github.com/" in value.lower() and value.lower().count("/") >= 4:
            return "repo"
        return "url"
    if value.startswith("*."):
        return "wildcard"
    if "/" in value:
        return "cidr"
    if parse_ip(value):
        return "ip"
    first = value.split(".")[0].lower()
    if first in ("com", "org", "net", "io", "app", "co") and value.count(".") >= 2:
        return "app-id"
    return "domain"


def extract_targets(text: str) -> list[str]:
    seen: list[str] = []

    def add(x: str) -> None:
        x = x.strip().rstrip(".,;:)")
        if x and x not in seen:
            seen.append(x)

    for m in _URL_RE.finditer(text):
        add(m.group(0))
    stripped = _URL_RE.sub(" ", text)
    for m in _WILD_RE.finditer(stripped):
        add(m.group(0).lower())
    stripped = _WILD_RE.sub(" ", stripped)
    for m in _CIDR_RE.finditer(stripped):
        add(m.group(0))
    stripped = _CIDR_RE.sub(" ", stripped)
    for m in _IP_RE.finditer(stripped):
        if parse_ip(m.group(0)):
            add(m.group(0))
    stripped = _IP_RE.sub(" ", stripped)
    for m in _DOMAIN_RE.finditer(stripped):
        d = m.group(0).lower()
        if d.rsplit(".", 1)[-1] in _NOT_TLDS:
            continue
        add(d)
    return seen


def parse_brief(text: str, source: str = "brief") -> dict:
    lines = text.splitlines()
    section, heading, saw_heading = "unknown", "", False
    cands: dict[str, dict] = {}
    for no, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line:
            continue
        short = len(line) < 90 and not _URL_RE.search(line)
        is_head = short and (line.startswith("#") or line.endswith(":") or line.isupper() or
                             bool(re.match(r"^(\d+[.)]\s*)?[A-Z][\w\s/&-]{2,60}$", line)))
        if is_head and (_OUT_HEAD.search(line) or _IN_HEAD.search(line)):
            section = "out" if _OUT_HEAD.search(line) else "in"
            heading, saw_heading = line.strip("#: ").strip(), True
            continue
        inline_out = bool(_OUT_HEAD.search(line))
        inline_in = bool(re.search(r"\bin[\s_-]*scope\b|eligible\s*:\s*(yes|true)", line, re.I)) and not inline_out
        for t in extract_targets(line):
            kind = _kind_of(t)
            guess = "out" if inline_out else ("in" if inline_in else section)
            c = cands.setdefault(t, {"value": t, "type": kind, "lines": [], "sections": set(),
                                     "evidence": line[:300], "heading": heading})
            c["lines"].append(no)
            c["sections"].add(guess)
            if inline_out or inline_in:
                c["inline"] = True
    out = []
    for c in cands.values():
        secs = c.pop("sections")
        flags = []
        if len(secs) > 1:
            flags.append("listed under more than one section")
        if "unknown" in secs:
            flags.append("appears outside any recognised scope heading")
        if c["type"] in ("repo", "app-id"):
            flags.append(f"{c['type']} is source/app scope, not a network host")
        guess = "out" if "out" in secs else ("in" if "in" in secs else "unknown")
        if c["type"] in ("repo", "app-id"):
            guess = "exclude"
        conf = "medium" if c.get("inline") else ("low" if flags or not saw_heading else "medium")
        c.update({"guess": guess, "confidence": conf, "flags": flags})
        out.append(c)
    out.sort(key=lambda x: ({"in": 0, "unknown": 1, "out": 2, "exclude": 3}[x["guess"]], x["value"]))
    return {"source": source, "parsed_at": now(), "parser_reliable": False,
            "warning": "Exported briefs do not preserve which rows sit under which heading. Every row below "
                       "is a guess until a human checks it against the live program page.",
            "candidates": out}


def import_h1_csv(text: str) -> dict:
    rows = list(csv.DictReader(io.StringIO(text)))
    out = []
    for r in rows:
        ident = (r.get("identifier") or r.get("asset_identifier") or "").strip()
        if not ident:
            continue
        atype = (r.get("asset_type") or "").upper()
        elig = str(r.get("eligible_for_submission", r.get("eligible_for_bounty", "true"))).lower() in ("true", "1", "yes")
        kind = _kind_of(ident) if atype in ("URL", "WILDCARD", "CIDR", "IP_ADDRESS", "DOMAIN", "") else atype.lower()
        if atype == "WILDCARD" and not ident.startswith("*."):
            ident = "*." + ident.lstrip("*.")
            kind = "wildcard"
        netkind = kind in ("url", "wildcard", "domain", "ip", "cidr")
        out.append({"value": ident, "type": kind, "guess": ("in" if elig else "out") if netkind else "exclude",
                    "confidence": "high" if netkind else "medium", "flags": [] if netkind else [f"{atype} asset"],
                    "evidence": (r.get("instruction") or "")[:300], "lines": [], "heading": "HackerOne CSV"})
    return {"source": "hackerone-csv", "parsed_at": now(), "parser_reliable": True,
            "warning": "Structured export; still confirm against the live program page.", "candidates": out}


def review_sheet(draft: dict, program: str = "") -> str:
    lines = [f"# Scope review sheet - {program or 'engagement'}", "",
             f"> {draft.get('warning')}", "",
             "Mark each row, then run `m0n scope confirm` yourself (the agent is not allowed to).", "",
             "| # | target | type | parser guess | confidence | flags | evidence |",
             "|---|---|---|---|---|---|---|"]
    for i, c in enumerate(draft.get("candidates", []), 1):
        ev = (c.get("evidence") or "").replace("|", "\\|")[:90]
        lines.append(f"| {i} | `{c['value']}` | {c['type']} | **{c['guess']}** | {c['confidence']} | "
                     f"{'; '.join(c.get('flags', [])) or '-'} | {ev} |")
    lines += ["", "Wildcards (`*.example.com`) match subdomains only. Add the apex separately if the program "
                  "lists it. Path-scoped URLs only pass through MITM mode or `m0n probe`."]
    return "\n".join(lines) + "\n"


def save_draft(eng: Eng, draft: dict, program: str = "") -> None:
    d = dict(draft)
    write_json_atomic(eng.draft, d, mode=0o644)
    eng.review.write_text(review_sheet(d, program), encoding="utf-8")
    events.emit(eng, "scope.draft", f"Scope draft parsed: {len(d.get('candidates', []))} candidates "
                                    "(awaiting human review)", actor="scope-parser")


def build_lock(in_rules: list[dict | str], out_rules: list[dict | str], program: str, by: str,
               allow_private: bool = False, source: str = "") -> dict:
    body = {
        "version": 1, "program": program, "source": source, "confirmed_by": by, "confirmed_at": now(),
        "allow_private": allow_private,
        "in_scope": [asdict(rule_from(r)) for r in in_rules],
        "out_of_scope": [asdict(rule_from(r)) for r in out_rules],
    }
    body["sha256"] = Lock.body_hash(body)
    return body


def confirm(eng: Eng, cfg: dict, in_rules: list, out_rules: list, by: str, allow_private: bool = False,
            source: str = "") -> dict:
    if not in_rules:
        raise ValueError("refusing to lock an empty in-scope list")
    body = build_lock(in_rules, out_rules, cfg.get("program", {}).get("name", ""), by, allow_private, source)
    write_json_atomic(eng.lock, body, mode=0o644)
    cfg["scope_lock_sha256"] = body["sha256"]
    from . import config as _config
    _config.save(eng, cfg)
    audit.append(eng, by, "scope.locked", {"sha256": body["sha256"], "in": len(body["in_scope"]),
                                           "out": len(body["out_of_scope"])})
    events.emit(eng, "scope.locked", f"Scope lock confirmed by {by}: {len(body['in_scope'])} in / "
                                     f"{len(body['out_of_scope'])} out  sha256={body['sha256'][:12]}", actor=by)
    return body


def summary(lock: Lock | None, limit: int = 25) -> str:
    if lock is None:
        return "NO CONFIRMED SCOPE LOCK - every network action is refused."
    ins = ", ".join(r.describe() for r in lock.in_scope[:limit])
    outs = ", ".join(r.describe() for r in lock.out_scope[:limit]) or "none"
    more = "" if len(lock.in_scope) <= limit else f" (+{len(lock.in_scope) - limit} more)"
    return f"IN: {ins}{more} | OUT (deny wins): {outs} | lock sha256 {lock.sha256[:12]}"
