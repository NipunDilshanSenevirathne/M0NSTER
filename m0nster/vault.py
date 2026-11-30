"""Named auth sessions. The model refers to `--as userA`; it never sees the
cookie or token. Session files live in .m0nster/sessions/ which the Bash
sandbox can neither read nor write (APTS MR-019)."""
from __future__ import annotations

import time
from http.cookies import SimpleCookie
from pathlib import Path

from . import db, events
from .paths import Eng
from .redact import mask_value
from .scope import split_target
from .util import now, read_json, write_json_atomic


def path(eng: Eng, name: str) -> Path:
    safe = "".join(c for c in name if c.isalnum() or c in "-_.")[:64]
    if not safe:
        raise ValueError("invalid session name")
    return eng.sessions / f"{safe}.json"


def save(eng: Eng, name: str, *, headers: dict | None = None, cookies: list | None = None,
         cookie_header: str | None = None, bearer: str | None = None, role: str = "", tenant: str = "",
         note: str = "", origin: str = "manual") -> dict:
    data = read_json(path(eng, name), {}) or {}
    data.setdefault("headers", {})
    data.setdefault("cookies", [])
    if headers:
        data["headers"].update(headers)
    if bearer:
        data["headers"]["Authorization"] = bearer if bearer.lower().startswith(("bearer ", "basic ")) else f"Bearer {bearer}"
    if cookie_header:
        jar = SimpleCookie()
        jar.load(cookie_header)
        for k, m in jar.items():
            data["cookies"] = [c for c in data["cookies"] if c.get("name") != k]
            data["cookies"].append({"name": k, "value": m.value, "domain": "", "path": "/"})
    if cookies:
        data["cookies"] = cookies
    data.update({"name": name, "role": role or data.get("role", ""), "tenant": tenant or data.get("tenant", ""),
                 "note": note or data.get("note", ""), "origin": origin, "updated": now()})
    write_json_atomic(path(eng, name), data, mode=0o600)
    db.insert(eng, "vault", {"name": name, "ts": now(), "kind": "cookie+header", "role": data["role"],
                             "tenant": data["tenant"], "note": data["note"], "origin": origin}, replace=True)
    events.emit(eng, "vault.saved", f"Session '{name}' stored ({origin}); values are hidden from the agent", actor="operator")
    return data


def import_storage_state(eng: Eng, name: str, state_file: str, role: str = "", tenant: str = "") -> dict:
    st = read_json(state_file, {}) or {}
    cookies = [{"name": c["name"], "value": c["value"], "domain": c.get("domain", ""),
                "path": c.get("path", "/"), "expires": c.get("expires", -1)} for c in st.get("cookies", [])]
    return save(eng, name, cookies=cookies, role=role, tenant=tenant, origin="browser-capture")


def load(eng: Eng, name: str) -> dict | None:
    return read_json(path(eng, name), None)


def names(eng: Eng) -> list[dict]:
    return db.all_(eng, "SELECT name, role, tenant, note, origin, ts FROM vault ORDER BY name")


def _domain_ok(cdomain: str, host: str) -> bool:
    if not cdomain:
        return True
    d = cdomain.lstrip(".").lower()
    return host == d or host.endswith("." + d)


def apply(eng: Eng, name: str, url: str, headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
    sess = load(eng, name)
    if sess is None:
        raise KeyError(f"no session named {name!r} (operator: `m0n session add {name} ...`)")
    _, host, _, p = split_target(url)
    tnow = time.time()
    jar = [c for c in sess.get("cookies", [])
           if _domain_ok(c.get("domain", ""), host) and (p or "/").startswith(c.get("path", "/") or "/")
           and (c.get("expires", -1) in (-1, None) or c.get("expires", -1) > tnow)]
    out = [(k, v) for k, v in headers if k.lower() not in {h.lower() for h in sess.get("headers", {})}
           and not (jar and k.lower() == "cookie")]
    for k, v in sess.get("headers", {}).items():
        out.append((k, v))
    if jar:
        existing = [v for k, v in headers if k.lower() == "cookie"]
        cookie = "; ".join(f"{c['name']}={c['value']}" for c in jar)
        if existing:
            cookie = existing[0] + "; " + cookie
        out.append(("Cookie", cookie))
    return out


def describe(eng: Eng, name: str) -> dict:
    s = load(eng, name) or {}
    return {"name": name, "role": s.get("role"), "tenant": s.get("tenant"), "origin": s.get("origin"),
            "headers": {k: mask_value(v, 6) for k, v in s.get("headers", {}).items()},
            "cookies": [c.get("name") for c in s.get("cookies", [])]}


def secret_values(eng: Eng) -> list[str]:
    """All raw secret values (used to scrub them from anything the agent sees).
    For JWT-shaped values the signature segment is added too, so a tampered token
    that keeps the original signature is still masked."""
    import re as _re
    vals: list[str] = []
    for f in eng.sessions.glob("*.json") if eng.sessions.exists() else []:
        s = read_json(f, {}) or {}
        vals += [v for v in s.get("headers", {}).values() if len(v) >= 8]
        vals += [c.get("value", "") for c in s.get("cookies", []) if len(c.get("value", "")) >= 8]
        if s.get("bearer") and len(s["bearer"]) >= 8:
            vals.append(s["bearer"])
    extra = []
    for v in vals:
        for tok in _re.findall(r"eyJ[\w-]{4,}\.[\w-]{4,}\.[\w-]{8,}", v):
            extra += [tok, tok.rsplit(".", 1)[1]]
        if v.lower().startswith("bearer "):
            extra.append(v[7:])
    out = sorted({x for x in vals + extra if x and len(x) >= 8}, key=len, reverse=True)
    return out


def jwt_of(eng: Eng, name: str) -> str | None:
    """The JWT a vault session carries (used server-side by the jwt experiment;
    never returned to the agent)."""
    import re as _re
    s = load(eng, name) or {}
    cands = [s.get("bearer") or ""] + list((s.get("headers") or {}).values()) + [c.get("value", "") for c in s.get("cookies", [])]
    for v in cands:
        m = _re.search(r"eyJ[\w-]{4,}\.[\w-]{4,}\.[\w-]*", v or "")
        if m:
            return m.group(0)
    return None