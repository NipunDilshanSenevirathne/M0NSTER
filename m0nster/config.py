"""Engagement configuration (Rules of Engagement live here)."""
from __future__ import annotations

from copy import deepcopy
from typing import Any

from . import models
from .paths import Eng
from .util import now, read_json, write_json_atomic

OSINT_DEFAULT = [
    # passive recon data sources (research egress, never treated as targets)
    "crt.sh", "web.archive.org", "archive.org", "index.commoncrawl.org", "otx.alienvault.com",
    "urlscan.io/api/v1/search", "api.hackertarget.com/hostsearch", "rapiddns.io", "jldc.me/anubis",
    "api.certspotter.com", "chaos.projectdiscovery.io", "api.securitytrails.com", "api.shodan.io",
    "search.censys.io", "api.github.com", "leakix.net", "api.threatminer.org", "dns.bufferover.run",
    "api.osv.dev", "services.nvd.nist.gov", "cve.org", "www.cve.org",
    # out-of-band interaction servers (interactsh)
    "*.oast.pro", "*.oast.live", "*.oast.site", "*.oast.online", "*.oast.fun", "*.oast.me", "*.interact.sh",
    "oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun", "oast.me", "interact.sh",
]
INSTALL_DEFAULT = [
    "pypi.org", "files.pythonhosted.org", "registry.npmjs.org", "proxy.golang.org", "sum.golang.org",
    "github.com", "objects.githubusercontent.com", "codeload.github.com", "release-assets.githubusercontent.com",
]

DEFAULTS: dict[str, Any] = {
    "version": 1,
    "name": "",
    "created": 0,
    "program": {"name": "", "platform": "hackerone", "url": "", "handle": "", "policy_url": "", "notes": ""},
    "identification": {"headers": {}, "user_agent": "browser", "custom_ua": "", "ua_suffix": ""},
    "window": {"start": "", "end": "", "tz": "UTC"},
    "autonomy": "L2",
    "noise_profile": "balanced",
    "cage": {"mode": "auto", "strict_evidence": True, "mitm": False, "require_scope_lock": True},
    "rules": {
        "state_changing": "approve",   # approve | allow | deny
        "allow_brute_force": False,
        "allow_dos": False,
        "allow_port_scan": True,
        "stop_at_precondition": True,
        "max_requests_per_round": 400,
        "redact_pii": True,
        "retention_days": 90,
        "allow_private_targets": False,
        "allow_installs": True,
        "web_research": True,
    },
    "critical_assets": [],             # [{"pattern": "pay.acme.com", "policy": "read-only"}]
    "osint_allow": list(OSINT_DEFAULT),
    "install_allow": list(INSTALL_DEFAULT),
    "gate": {"host": "127.0.0.1", "http_port": 8788, "socks_port": 8789, "upstream_proxy": "",
             "timeout": 25, "max_body": 8_000_000, "max_hops": 5},
    "dashboard": {"host": "127.0.0.1", "port": 8777},
    "oob": {"server": "", "client": "interactsh-client", "enabled": True},
    "approvals": {"channel": "terminal", "timeout": 300},
    # Autopilot = unattended testing. The daemon (operator-side, holds the audit key) auto-seals
    # approvals so long runs never stall on them. The scope lock and the guard's hard denials are
    # NOT touched: out-of-scope, metadata, reverse shells and cage tampering are still refused.
    "autopilot": {
        "auto_approve": True,          # auto-resolve agent approval requests
        "max_auto_risk": "critical",   # auto-approve up to this risk (low|medium|high|critical)
        "delay_s": 3,                  # grace period so a watching operator can still veto
        "stop_on_kill": True,          # engaging the kill switch also disengages autopilot
        "notify": True,                # send a notification each time it auto-approves
        "campaign": False,             # also run the unattended recon->hunt->validate loop
        "campaign_gap_s": 45,          # pause between campaign missions
    },
    "health": {"error_ratio": 0.6, "min_samples": 25, "window_s": 60, "halt_s": 300},
    "models": models.default_models("max5"),
    "notify": {"events": ["finding.confirmed", "kill", "health.halt", "approval.pending", "mission.done",
                          "mission.blocked", "approval.forged", "autopilot.on", "autopilot.off", "autopilot.forged",
                          "campaign.mission"]},
    "claude": {"binary": "claude", "plugin_mode": "auto", "extra_args": [], "subscription_only": True},
    "scope_lock_sha256": "",
}

AUTONOMY = {
    "L1": "Assisted - every network action needs operator approval",
    "L2": "Supervised - state-changing actions, scanners and new hosts need approval",
    "L3": "Semi-autonomous - only high-risk actions need approval",
    "L4": "Autonomous within RoE - only irreversible / unexpected escalations stop",
    "L5": "Unattended - with Autopilot on, nothing stops for approval (scope lock still enforced)",
}
NOISE_PROFILES = {
    "quiet": {"rps": 2.0, "burst": 4, "inflight": 1, "jitter_ms": 400},
    "balanced": {"rps": 5.0, "burst": 10, "inflight": 2, "jitter_ms": 150},
    "aggressive": {"rps": 20.0, "burst": 40, "inflight": 4, "jitter_ms": 30},
}


def deep_merge(base: dict, over: dict) -> dict:
    out = deepcopy(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = deepcopy(v)
    return out


def load(eng: Eng) -> dict:
    raw = read_json(eng.config, {}) or {}
    return deep_merge(DEFAULTS, raw)


def save(eng: Eng, cfg: dict) -> None:
    cfg = dict(cfg)
    cfg["updated"] = now()
    write_json_atomic(eng.config, cfg, mode=0o644)


def get(cfg: dict, dotted: str, default: Any = None) -> Any:
    cur: Any = cfg
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return cur


def set_path(cfg: dict, dotted: str, value: Any) -> dict:
    parts = dotted.split(".")
    cur = cfg
    for p in parts[:-1]:
        cur = cur.setdefault(p, {})
    cur[parts[-1]] = value
    return cfg


def coerce(value: str) -> Any:
    low = value.strip().lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    try:
        if "." in value:
            return float(value)
        return int(value)
    except ValueError:
        return value


def secret_path(eng: Eng, name: str):
    return eng.secrets / f"{name}.json"


def load_secret(eng: Eng, name: str) -> dict:
    return read_json(secret_path(eng, name), {}) or {}


def save_secret(eng: Eng, name: str, data: dict) -> None:
    write_json_atomic(secret_path(eng, name), data, mode=0o600)
