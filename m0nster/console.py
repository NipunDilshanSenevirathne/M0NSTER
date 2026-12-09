"""The operator console ("master chat") back end.

Paste anything a test login produces - a Cookie header, a Set-Cookie dump, a full curl command,
a raw HTTP request, a JSON blob with tokens, or several of these at once - and this turns it into
one or more ready-to-save sessions: cookies and bearer split out, JWTs decoded, auth cookies kept
and tracking cookies dropped, expiry flagged. It also runs a small set of operator commands.

Everything here is OPERATOR authority (the dashboard is outside the agent sandbox). The analysis
functions are pure so they can be unit-tested; ingest and commands touch the engagement."""
from __future__ import annotations

import base64
import json
import re
import shlex
from http.cookies import SimpleCookie

from . import audit, config, events, scope, state, vault
from .paths import Eng
from .util import now

# cookies that carry a login, by name (substring or prefix match, case-insensitive)
AUTH_HINTS = ("session", "sess", "auth", "token", "jwt", "sid", "csrf", "xsrf", "login", "account", "identity", "logged",
              "sc-a-", "__host-", "__secure-", "access", "refresh", "bearer", "remember", "connect.sid", "_session")
# cookies that are analytics/ads/consent noise and should be dropped by default
TRACK_HINTS = ("_ga", "_gid", "_gcl", "__utm", "_fbp", "_fbc", "amplitude", "mixpanel", "mp_", "optimizely", "hjsession",
               "_hj", "intercom", "ajs_", "segment", "optanon", "cookieconsent", "__cf_bm", "cf_clearance", "_pk_",
               "yandex", "nr_", "datadog", "_dd", "ld_", "_scid", "sc-wcid", "sc-config", "doubleclick", "_uetsid", "_uetvid")

JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}")
BEARER_KEY_RE = re.compile(r"(^|[_.-])(access[_-]?token|id[_-]?token|auth[_-]?token|bearer|jwt|token)$", re.I)


def _classify(name: str) -> tuple[bool, str]:
    low = name.lower()
    for t in TRACK_HINTS:
        if low.startswith(t) or t in low:
            return False, "analytics/consent cookie"
    for a in AUTH_HINTS:
        if low.startswith(a) or a in low:
            return True, "looks like an auth cookie"
    return False, "no auth signal in the name"


def decode_jwt(tok: str) -> dict | None:
    parts = tok.split(".")
    if len(parts) != 3:
        return None
    try:
        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload))
    except Exception:  # noqa: BLE001
        return None
    out = {"claims": {k: claims[k] for k in list(claims)[:20]}}
    if isinstance(claims.get("exp"), (int, float)):
        out["exp"] = int(claims["exp"])
        out["expired"] = claims["exp"] < now()
        out["expires_in_s"] = int(claims["exp"] - now())
    for k in ("sub", "user_id", "uid", "email", "preferred_username", "name", "tenant", "org", "tid"):
        if k in claims:
            out.setdefault("subject", str(claims[k]))
            break
    return out


def _cookies_from_header(blob: str) -> list[tuple[str, str]]:
    # tolerate both "Cookie: a=1; b=2" and "Set-Cookie: a=1; Path=/" lines
    out: list[tuple[str, str]] = []
    for chunk in re.split(r"[\r\n]+", blob):
        chunk = chunk.strip()
        if not chunk:
            continue
        low = chunk.lower()
        if low.startswith("set-cookie:"):
            chunk = chunk.split(":", 1)[1].strip()
            first = chunk.split(";", 1)[0]
            if "=" in first:
                k, v = first.split("=", 1)
                out.append((k.strip(), v.strip()))
            continue
        if low.startswith("cookie:"):
            chunk = chunk.split(":", 1)[1].strip()
        jar = SimpleCookie()
        try:
            jar.load(chunk)
            for k, m in jar.items():
                out.append((k, m.value))
        except Exception:  # noqa: BLE001
            for pair in chunk.split(";"):
                if "=" in pair:
                    k, v = pair.split("=", 1)
                    out.append((k.strip(), v.strip()))
    # de-dupe keeping the last value for a name
    seen: dict[str, str] = {}
    for k, v in out:
        seen[k] = v
    return list(seen.items())


def _from_curl(blob: str) -> dict:
    """Pull cookies, bearer and extra headers out of a copied `curl` command."""
    cookies: list[tuple[str, str]] = []
    headers: dict[str, str] = {}
    bearer = ""
    try:
        toks = shlex.split(blob.replace("\\\n", " "))
    except ValueError:
        toks = blob.split()
    i = 0
    while i < len(toks):
        t = toks[i]
        if t in ("-H", "--header") and i + 1 < len(toks):
            hv = toks[i + 1]
            i += 2
            if ":" in hv:
                k, v = hv.split(":", 1)
                k, v = k.strip(), v.strip()
                if k.lower() == "cookie":
                    cookies += _cookies_from_header(v)
                elif k.lower() == "authorization":
                    bearer = v
                else:
                    headers[k] = v
            continue
        if t in ("-b", "--cookie") and i + 1 < len(toks):
            cookies += _cookies_from_header(toks[i + 1])
            i += 2
            continue
        i += 1
    return {"cookies": cookies, "headers": headers, "bearer": bearer}


def _tokens_in(blob: str) -> list[str]:
    out, seen = [], set()
    # JSON keys that name a token
    try:
        data = json.loads(blob)
        stack = [data]
        while stack:
            cur = stack.pop()
            if isinstance(cur, dict):
                for k, v in cur.items():
                    if isinstance(v, str) and BEARER_KEY_RE.search(k) and len(v) > 20:
                        if v not in seen:
                            seen.add(v)
                            out.append(v)
                    elif isinstance(v, (dict, list)):
                        stack.append(v)
            elif isinstance(cur, list):
                stack.extend(cur)
    except ValueError:
        pass
    for m in JWT_RE.findall(blob):
        if m not in seen:
            seen.add(m)
            out.append(m)
    return out


def analyze(blob: str) -> dict:
    """Turn a pasted blob into a single session candidate with cookies, bearer and analysis.
    Never saves anything. `keep` on each cookie is the auto-filter the operator can override."""
    blob = (blob or "").strip()
    cookies: list[tuple[str, str]] = []
    headers: dict[str, str] = {}
    bearer = ""
    kind = "cookie-header"
    if re.match(r"\s*curl\b", blob):
        kind = "curl"
        parsed = _from_curl(blob)
        cookies, headers, bearer = parsed["cookies"], parsed["headers"], parsed["bearer"]
    elif re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+\s+HTTP/", blob):
        kind = "raw-http"
        for line in blob.splitlines():
            if ":" in line and not line.startswith(("GET ", "POST ", "PUT ", "PATCH ", "DELETE ")):
                k, v = line.split(":", 1)
                k, v = k.strip(), v.strip()
                if k.lower() == "cookie":
                    cookies += _cookies_from_header(v)
                elif k.lower() == "authorization":
                    bearer = v
                elif k.lower() not in ("host", "content-length", "connection", "accept-encoding"):
                    headers[k] = v
    else:
        cookies = _cookies_from_header(blob)

    if not bearer:
        toks = _tokens_in(blob)
        if toks:
            bearer = toks[0] if toks[0].lower().startswith(("bearer ", "basic ")) else f"Bearer {toks[0]}"

    cookie_rows = []
    for name, value in cookies:
        keep, why = _classify(name)
        row = {"name": name, "value_len": len(value), "preview": _mask(value), "keep": keep, "why": why}
        if JWT_RE.fullmatch(value):
            row["jwt"] = decode_jwt(value)
            row["keep"] = True
            row["why"] = "JWT session cookie"
        cookie_rows.append(row)

    jwt = None
    btok = bearer.split(" ", 1)[1] if " " in bearer else bearer
    if btok:
        jwt = decode_jwt(btok)

    kept = [c for c in cookie_rows if c["keep"]]
    warnings = []
    if jwt and jwt.get("expired"):
        warnings.append("the bearer token is expired")
    for c in cookie_rows:
        if c.get("jwt") and c["jwt"].get("expired"):
            warnings.append(f"cookie {c['name']} is an expired JWT")
    if not kept and not bearer:
        warnings.append("no auth cookie or bearer token detected - is this a logged-in session?")
    subject = (jwt or {}).get("subject") or next((c["jwt"]["subject"] for c in cookie_rows
                                                  if c.get("jwt") and c["jwt"].get("subject")), "")
    return {
        "kind": kind, "cookies": cookie_rows, "headers": headers, "bearer_present": bool(bearer),
        "bearer_preview": _mask(btok) if btok else "", "bearer_jwt": jwt, "subject": subject,
        "kept": len(kept), "dropped": len(cookie_rows) - len(kept), "warnings": warnings,
    }


def _mask(v: str, head: int = 6, tail: int = 4) -> str:
    v = v or ""
    return v if len(v) <= head + tail + 1 else f"{v[:head]}…{v[-tail:]}"


# ---------------------------------------------------------------- ingest (writes the vault)
def ingest(eng: Eng, name: str, blob: str, *, drop: list[str] | None = None, role: str = "", tenant: str = "",
           bearer: bool = True) -> dict:
    """Analyze a blob and save the kept cookies (and bearer) to the vault under `name`.
    `drop` names cookies the operator unticked in the UI."""
    name = re.sub(r"[^\w.-]", "_", name or "")[:40]
    if not name:
        raise ValueError("a session name is required")
    a = analyze(blob)
    drop = set(drop or [])
    cookies = [{"name": c["name"], "value": _value_of(blob, c["name"]), "domain": "", "path": "/"}
               for c in a["cookies"] if c["keep"] and c["name"] not in drop]
    # re-extract raw values (analyze only returns previews, never raw secrets)
    bearer_val = _bearer_raw(blob) if (bearer and a["bearer_present"]) else None
    existing = vault.load(eng, name) or {}
    merged = existing.get("cookies", [])
    by_name = {c["name"]: c for c in merged}
    for c in cookies:
        by_name[c["name"]] = c
    vault.save(eng, name, cookies=list(by_name.values()), bearer=bearer_val,
               headers=a["headers"] or None, role=role, tenant=tenant, origin="console")
    audit.append(eng, "operator", "console.session", {"name": name, "cookies": len(cookies), "bearer": bool(bearer_val)})
    events.emit(eng, "console.session", f"Console added session '{name}': {len(cookies)} cookies"
                f"{', bearer' if bearer_val else ''}", actor="operator")
    return {"name": name, "saved_cookies": len(cookies), "bearer": bool(bearer_val), "analysis": a}


def _value_of(blob: str, cookie_name: str) -> str:
    for n, v in _all_pairs(blob):
        if n == cookie_name:
            return v
    return ""


def _all_pairs(blob: str) -> list[tuple[str, str]]:
    if re.match(r"\s*curl\b", blob):
        return _from_curl(blob)["cookies"]
    if re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+\s+HTTP/", blob):
        for line in blob.splitlines():
            if line.lower().startswith("cookie:"):
                return _cookies_from_header(line.split(":", 1)[1])
        return []
    return _cookies_from_header(blob)


def _bearer_raw(blob: str) -> str | None:
    if re.match(r"\s*curl\b", blob):
        b = _from_curl(blob)["bearer"]
        if b:
            return b
    for line in blob.splitlines():
        if line.lower().startswith("authorization:"):
            return line.split(":", 1)[1].strip()
    toks = _tokens_in(blob)
    return toks[0] if toks else None


# ---------------------------------------------------------------- operator commands
HELP = [
    ("session <name> <paste…>", "analyze a blob and save it as a session"),
    ("sessions", "list saved sessions"),
    ("scope check <url>", "ask the gate if a target is in scope"),
    ("autopilot on|off [hours]", "engage or release unattended mode"),
    ("campaign on|off", "toggle the auto-hunt loop (needs autopilot)"),
    ("kill <reason> / release", "engage or release the kill switch"),
    ("hint <text>", "send a sealed note to every running mission"),
    ("status", "one-line engagement status"),
]


def run_command(daemon, line: str) -> dict:
    """A small operator verb set. Not a shell: it maps to the same operator actions the
    dashboard buttons use, so the console has full operator power without being an RCE box."""
    eng = daemon.eng
    line = (line or "").strip()
    if not line:
        return {"ok": False, "say": "type a command, or paste a session blob above"}
    try:
        parts = shlex.split(line)
    except ValueError:
        parts = line.split()
    cmd, rest = parts[0].lower(), parts[1:]
    if cmd in ("help", "?"):
        return {"ok": True, "help": HELP}
    if cmd == "status":
        from . import db
        k = state.killed(eng)
        ap = state.autopilot(eng)
        return {"ok": True, "say": f"{'KILLED' if k else 'live'}; autopilot {'ON' if ap else 'off'}; "
                f"{db.scalar(eng, 'SELECT COUNT(*) FROM approvals WHERE status=' + chr(39) + 'pending' + chr(39))} approvals waiting; "
                f"{db.scalar(eng, 'SELECT COUNT(*) FROM findings')} findings"}
    if cmd == "sessions":
        return {"ok": True, "sessions": [v["name"] for v in vault.names(eng)]}
    if cmd == "session" and rest:
        name = rest[0]
        blob = line.split(name, 1)[1].strip() if name in line else ""
        if not blob:
            raise ValueError("paste the session after the name, or use the paste box")
        return {"ok": True, **ingest(eng, name, blob)}
    if cmd == "scope" and rest[:1] == ["check"] and rest[1:]:
        d = scope.decide(eng, config.load(eng), rest[1])
        return {"ok": True, "say": f"{'ALLOWED' if d.allowed else 'DENIED'} by {d.layer}: {d.reason}"}
    if cmd == "autopilot":
        if rest[:1] == ["on"]:
            hrs = float(rest[1]) if len(rest) > 1 else 0
            until = int(now() + hrs * 3600) if hrs else 0
            state.engage_autopilot(eng, "operator:console", until=until)
            return {"ok": True, "say": f"autopilot engaged{f' for {hrs}h' if hrs else ' (no time limit)'}"}
        state.disengage_autopilot(eng, "operator:console")
        return {"ok": True, "say": "autopilot disengaged"}
    if cmd == "campaign":
        cfg = config.load(eng)
        cfg.setdefault("autopilot", {})["campaign"] = rest[:1] == ["on"]
        config.save(eng, cfg)
        if rest[:1] == ["on"]:
            from . import campaign
            campaign.reset(eng)
        return {"ok": True, "say": f"campaign {'on' if rest[:1] == ['on'] else 'off'}"}
    if cmd == "kill":
        state.engage_kill(eng, "operator:console", " ".join(rest) or "console kill")
        return {"ok": True, "say": "kill switch engaged"}
    if cmd == "release":
        state.release_kill(eng, "operator:console")
        return {"ok": True, "say": "kill switch released"}
    if cmd == "hint" and rest:
        state.add_hint(eng, " ".join(rest), "operator:console")
        for m in daemon.missions.missions.values():
            if m.alive():
                try:
                    m.say(f"[Operator note] {' '.join(rest)}")
                except Exception:  # noqa: BLE001
                    pass
        return {"ok": True, "say": "note sent to running missions"}
    raise ValueError(f"unknown command {cmd!r}; type 'help'")
