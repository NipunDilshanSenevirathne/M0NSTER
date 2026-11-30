"""Writes the Claude Code settings that build the cage around an engagement.

Two files carry the same M0NSTER-owned keys:

* `.m0nster/claude-settings.json` is passed with `--settings` by `m0n claude`
  and by missions. `--settings` is a trusted source: it can set the sandbox
  proxy ports even when the sandbox is admin-required (allowUnsandboxedCommands
  = false), and its denyRead entries lock repository settings out of widening
  access (Claude Code v2.1.285+ rules). Paths here are absolute.
* `<engagement>/.claude/settings.json` (project settings, `./` paths) covers a
  plain `claude` started in the engagement folder. Keys M0NSTER does not own
  are preserved.
"""
from __future__ import annotations

import os

from . import ca, models
from .paths import PROTECTED_READ, PROTECTED_WRITE, Eng
from .util import read_json, write_json_atomic

OWNED_TOP = ("model", "fallbackModel", "effortLevel", "switchModelsOnFlag", "sandbox")


def cage_mode(cfg: dict) -> str:
    """'sandbox' when the OS cage can be used, else 'hook'."""
    mode = cfg.get("cage", {}).get("mode", "auto")
    if mode in ("sandbox", "hook"):
        return mode
    if os.name == "nt":
        return "hook"
    from .doctor import sandbox_support
    return "sandbox" if sandbox_support().get("supported") else "hook"


def _paths(eng: Eng, absolute: bool) -> tuple[list[str], list[str]]:
    def p(rel: str) -> str:
        return str(eng.m / rel) if absolute else f"./.m0nster/{rel}"
    deny_w = [p(x) for x in PROTECTED_WRITE] + [p("claude-settings.json")]
    deny_r = [p(x) for x in PROTECTED_READ] + [p("ca/leaf")]
    return deny_w, deny_r


def build(eng: Eng, cfg: dict, absolute: bool) -> dict:
    g = cfg.get("gate", {})
    mode = cage_mode(cfg)
    deny_w, deny_r = _paths(eng, absolute)
    rule = (lambda rel: f"//{(eng.m / rel).as_posix().lstrip('/')}") if absolute else (lambda rel: f"./.m0nster/{rel}")
    env = {"M0NSTER_CAGE": mode, "M0NSTER_ENGAGEMENT": str(eng.root)}
    patch = models.settings_patch(cfg.get("models", {}))
    env.update(patch.pop("_env", {}))
    if cfg.get("cage", {}).get("mitm") and ca.available():
        try:
            ca.ensure_ca(eng)
            env.update(ca.trust_env(eng))
        except Exception:  # noqa: BLE001
            pass
    s: dict = dict(patch)
    s["env"] = env
    s["permissions"] = {
        "allow": ["Bash(m0n *)", "mcp__plugin_m0nster_m0nster"],
        "deny": [f"Read({rule('secrets')}/**)", f"Read({rule('sessions')}/**)", f"Read({rule('ca/ca.key')})",
                 f"Read({rule('ca/leaf')}/**)",
                 f"Edit({rule('scope.lock.json')})", f"Edit({rule('engagement.json')})", f"Edit({rule('audit')}/**)",
                 f"Edit({rule('state')}/**)", f"Edit({rule('evidence')}/**)", f"Edit({rule('secrets')}/**)",
                 f"Edit({rule('sessions')}/**)", f"Edit({rule('ca')}/**)"],
    }
    if mode == "sandbox":
        s["sandbox"] = {
            "enabled": True,
            "failIfUnavailable": True,
            "allowUnsandboxedCommands": False,
            "autoAllowBashIfSandboxed": True,
            "network": {"httpProxyPort": int(g.get("http_port", 8788)), "socksProxyPort": int(g.get("socks_port", 8789))},
            "filesystem": {"denyWrite": deny_w, "denyRead": deny_r},
        }
    return s


def write(eng: Eng, cfg: dict) -> dict:
    """(Re)generate both settings files and the exact-model agent overrides."""
    strict = build(eng, cfg, absolute=True)
    write_json_atomic(eng.claude_settings, strict, mode=0o644)
    proj_path = eng.root / ".claude" / "settings.json"
    existing = read_json(proj_path, {}) or {}
    proj = build(eng, cfg, absolute=False)
    merged = {k: v for k, v in existing.items() if k not in OWNED_TOP + ("env", "permissions")}
    env = dict(existing.get("env") or {})
    for k in list(env):
        if k.startswith("M0NSTER_") or k in models.PIN_ENV.values() or k in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE",
                                                                              "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
                                                                              "GIT_SSL_CAINFO"):
            env.pop(k)
    env.update(proj["env"])
    perms = dict(existing.get("permissions") or {})
    for key in ("allow", "deny"):
        keep = [r for r in perms.get(key, []) if r not in proj["permissions"][key] and ".m0nster" not in r
                and "m0n *" not in r and "m0nster" not in r]
        perms[key] = proj["permissions"][key] + keep
    merged.update({k: v for k, v in proj.items() if k not in ("env", "permissions")})
    merged["env"] = env
    merged["permissions"] = perms
    if "sandbox" not in proj:
        merged.pop("sandbox", None)
    write_json_atomic(proj_path, merged, mode=0o644)
    written = models.write_agent_overrides(eng, cfg.get("models", {}))
    return {"strict": str(eng.claude_settings), "project": str(proj_path), "cage": cage_mode(cfg),
            "agent_overrides": written}
