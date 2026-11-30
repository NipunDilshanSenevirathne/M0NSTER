"""Model Studio: Claude model registry, plan presets, per-role routing and
manual / live model switching.

Everything here drives the official Claude Code CLI you are logged into with
your own Pro / Max plan. M0NSTER never touches your credentials.

How switching works (all of these are official Claude Code mechanisms):
  * main session model      -> `model` setting / `--model` / `/model <x>`
  * pin an alias to a build -> ANTHROPIC_DEFAULT_{OPUS,SONNET,HAIKU,FABLE}_MODEL
                               e.g. pin `opus` to claude-opus-5 instead of 5.5
  * per-subagent model      -> the Agent tool `model` parameter (aliases), or
                               an engagement-local agent override whose
                               frontmatter carries an exact model id
  * live switch             -> `/model <x>` typed into a running session
                               (headless missions via stream-json input,
                               the dashboard terminal via its PTY)
  * fallback chain          -> `fallbackModel` setting / `--fallback-model`
"""
from __future__ import annotations

import re
from copy import deepcopy

from .paths import PLUGIN_ROOT, Eng

ALIASES = [
    {"id": "default", "label": "Account default", "family": "alias", "notes": "Clears overrides; Claude Code picks your plan's default (Opus 5.5 on Pro/Max today)."},
    {"id": "best", "label": "Best available", "family": "alias", "notes": "Fable where your plan has it, otherwise Opus."},
    {"id": "fable", "label": "Fable (alias)", "family": "fable", "notes": "Mythos-class tier with extra cyber safeguards. May require usage credits; check the /model picker."},
    {"id": "opus", "label": "Opus (latest)", "family": "opus", "notes": "Deep reasoning: commander, validator, hard hunts."},
    {"id": "sonnet", "label": "Sonnet (latest)", "family": "sonnet", "notes": "Fast, strong all-rounder: specialists, scribing."},
    {"id": "haiku", "label": "Haiku (latest)", "family": "haiku", "notes": "Cheap and quick: recon parsing, retests, summaries."},
    {"id": "opusplan", "label": "Opus plan / Sonnet execute", "family": "alias", "notes": "Opus in plan mode, Sonnet for execution."},
    {"id": "opus[1m]", "label": "Opus 1M context", "family": "opus", "notes": "1M-token window variant."},
    {"id": "sonnet[1m]", "label": "Sonnet 1M context", "family": "sonnet", "notes": "1M-token window variant; may need usage credits."},
]

MODELS = [
    {"id": "claude-fable-5-2", "label": "Fable 5.2", "family": "fable", "gen": 5.2},
    {"id": "claude-fable-5-1", "label": "Fable 5.1", "family": "fable", "gen": 5.1},
    {"id": "claude-fable-5", "label": "Fable 5", "family": "fable", "gen": 5.0},
    {"id": "claude-opus-5-5", "label": "Opus 5.5", "family": "opus", "gen": 5.5},
    {"id": "claude-opus-5", "label": "Opus 5", "family": "opus", "gen": 5.0},
    {"id": "claude-opus-4-8", "label": "Opus 4.8", "family": "opus", "gen": 4.8},
    {"id": "claude-opus-4-7", "label": "Opus 4.7", "family": "opus", "gen": 4.7},
    {"id": "claude-opus-4-6", "label": "Opus 4.6", "family": "opus", "gen": 4.6},
    {"id": "claude-sonnet-5-5", "label": "Sonnet 5.5", "family": "sonnet", "gen": 5.5},
    {"id": "claude-sonnet-5", "label": "Sonnet 5", "family": "sonnet", "gen": 5.0},
    {"id": "claude-sonnet-4-6", "label": "Sonnet 4.6", "family": "sonnet", "gen": 4.6},
    {"id": "claude-sonnet-4-5", "label": "Sonnet 4.5", "family": "sonnet", "gen": 4.5},
    {"id": "claude-haiku-5-5", "label": "Haiku 5.5", "family": "haiku", "gen": 5.5},
    {"id": "claude-haiku-4-5", "label": "Haiku 4.5", "family": "haiku", "gen": 4.5},
]

EFFORTS = ["low", "medium", "high", "xhigh", "max"]
ALIAS_IDS = {a["id"] for a in ALIASES}
PIN_ENV = {
    "opus": "ANTHROPIC_DEFAULT_OPUS_MODEL",
    "sonnet": "ANTHROPIC_DEFAULT_SONNET_MODEL",
    "haiku": "ANTHROPIC_DEFAULT_HAIKU_MODEL",
    "fable": "ANTHROPIC_DEFAULT_FABLE_MODEL",
}
ROLES = ["main", "commander", "recon", "hunter", "validator", "triage", "scribe", "retester"]

# plugin agent name -> routing role
AGENT_ROLES = {
    "commander": "commander",
    "scope-warden": "recon",
    "recon-cartographer": "recon",
    "api-mapper": "recon",
    "mobile-recon": "recon",
    "js-intel": "hunter",
    "unauth-hunter": "hunter",
    "authn-breaker": "hunter",
    "authz-breaker": "hunter",
    "injection-specialist": "hunter",
    "logic-money": "hunter",
    "edge-cache": "hunter",
    "client-side": "hunter",
    "ssrf-oob": "hunter",
    "descriptor-cryptanalyst": "hunter",
    "ai-surface": "hunter",
    "cloud-takeover": "hunter",
    "code-auditor": "hunter",
    "validator": "validator",
    "triage-oracle": "triage",
    "chain-architect": "triage",
    "report-scribe": "scribe",
    "retester": "retester",
}

PRESETS = {
    "pro": {
        "label": "Claude Pro", "price": "$20 a month",
        "blurb": "Sonnet-first. One specialist at a time keeps you inside Pro limits.",
        "roles": {"main": "sonnet", "commander": "sonnet", "recon": "haiku", "hunter": "sonnet",
                  "validator": "sonnet", "triage": "sonnet", "scribe": "haiku", "retester": "haiku"},
        "effort": {"main": "medium", "commander": "medium", "recon": "low", "hunter": "medium",
                   "validator": "high", "triage": "medium", "scribe": "low", "retester": "low"},
        "parallel": 1, "fallback": ["haiku"],
    },
    "max5": {
        "label": "Claude Max 5x", "price": "$100 a month",
        "blurb": "Opus commands and validates, Sonnet hunts. Two parallel specialists.",
        "roles": {"main": "opus", "commander": "opus", "recon": "haiku", "hunter": "sonnet",
                  "validator": "opus", "triage": "sonnet", "scribe": "sonnet", "retester": "sonnet"},
        "effort": {"main": "medium", "commander": "high", "recon": "low", "hunter": "medium",
                   "validator": "high", "triage": "medium", "scribe": "medium", "retester": "low"},
        "parallel": 2, "fallback": ["sonnet", "haiku"],
    },
    "max20": {
        "label": "Claude Max 20x", "price": "$200 a month",
        "blurb": "Opus everywhere that thinks. Four parallel specialists, xhigh validation.",
        "roles": {"main": "opus", "commander": "opus", "recon": "sonnet", "hunter": "opus",
                  "validator": "opus", "triage": "opus", "scribe": "sonnet", "retester": "sonnet"},
        "effort": {"main": "high", "commander": "high", "recon": "medium", "hunter": "high",
                   "validator": "xhigh", "triage": "high", "scribe": "medium", "retester": "medium"},
        "parallel": 4, "fallback": ["sonnet", "haiku"],
    },
    "economy": {
        "label": "Economy", "price": "Any plan",
        "blurb": "Haiku sweeps, Sonnet only where judgement matters.",
        "roles": {"main": "sonnet", "commander": "sonnet", "recon": "haiku", "hunter": "haiku",
                  "validator": "sonnet", "triage": "haiku", "scribe": "haiku", "retester": "haiku"},
        "effort": {r: "low" for r in ROLES} | {"validator": "medium"},
        "parallel": 1, "fallback": ["haiku"],
    },
}


def default_models(plan: str = "max5") -> dict:
    p = PRESETS.get(plan, PRESETS["max5"])
    return {
        "plan": plan,
        "roles": deepcopy(p["roles"]),
        "effort": deepcopy(p["effort"]),
        "agents": {},            # per-agent override: {"validator": "claude-opus-5"}
        "pins": {"opus": "", "sonnet": "", "haiku": "", "fable": ""},
        "fallback": list(p["fallback"]),
        "parallel": p["parallel"],
        "switch_on_flag": True,  # Claude Code automatic model fallback on safety flags
        "history": [],           # manual switches, newest last
        "max_missions": max(1, p["parallel"] // 2 + 1),
        # Plan-limit guard: when a subscription window (5-hour / weekly / weekly-Opus)
        # crosses `warn_at`, running missions on Opus/Fable downshift live.
        "limit_guard": {"enabled": True, "warn_at": 0.85, "downshift_to": "sonnet"},
    }


def registry() -> dict:
    return {"aliases": ALIASES, "models": MODELS, "efforts": EFFORTS, "roles": ROLES,
            "presets": {k: {"label": v["label"], "price": v.get("price", ""), "blurb": v["blurb"], "roles": v["roles"],
                            "effort": v["effort"], "parallel": v["parallel"], "fallback": v["fallback"]}
                        for k, v in PRESETS.items()},
            "agent_roles": AGENT_ROLES, "pin_env": PIN_ENV}


_MODEL_RE = re.compile(r"^[a-z0-9][a-z0-9.\-\[\]:/@_]{1,80}$", re.I)


def valid_model(m: str) -> bool:
    return bool(m) and bool(_MODEL_RE.match(m))


def is_alias(m: str) -> bool:
    return m in ALIAS_IDS


def label(m: str) -> str:
    for x in ALIASES + MODELS:
        if x["id"] == m:
            return x["label"]
    return m


def family(m: str) -> str:
    for x in ALIASES + MODELS:
        if x["id"] == m:
            return x["family"]
    for f in ("fable", "opus", "sonnet", "haiku"):
        if f in m:
            return f
    return "custom"


def apply_preset(cfg_models: dict, plan: str) -> dict:
    if plan not in PRESETS:
        raise ValueError(f"unknown preset {plan!r}; choose from {', '.join(PRESETS)}")
    keep = {k: cfg_models.get(k) for k in ("pins", "agents", "history", "switch_on_flag", "limit_guard")}
    fresh = default_models(plan)
    for k, v in keep.items():
        if v is not None:
            fresh[k] = v
    return fresh


def role_of(agent: str) -> str:
    return AGENT_ROLES.get(agent.split(":")[-1], "hunter")


def model_for(cfg_models: dict, agent: str | None = None, role: str | None = None) -> str:
    if agent:
        short = agent.split(":")[-1]
        if cfg_models.get("agents", {}).get(short):
            return cfg_models["agents"][short]
        role = role or role_of(short)
    return cfg_models.get("roles", {}).get(role or "hunter", "inherit")


def effort_for(cfg_models: dict, agent: str | None = None, role: str | None = None) -> str:
    if agent:
        role = role or role_of(agent)
    return cfg_models.get("effort", {}).get(role or "hunter", "medium")


def _agent_tool_alias(m: str) -> str | None:
    """The Agent tool's per-invocation `model` takes aliases only."""
    return m if m in ("opus", "sonnet", "haiku", "fable") else None


def route_table(cfg_models: dict) -> dict:
    """What the commander should invoke for each specialist."""
    out = {}
    for agent in AGENT_ROLES:
        m = model_for(cfg_models, agent=agent)
        alias = _agent_tool_alias(m)
        if alias or m in ("inherit", "default", ""):
            out[agent] = {"invoke": f"m0nster:{agent}", "model": alias, "exact": None,
                          "effort": effort_for(cfg_models, agent=agent)}
        else:
            out[agent] = {"invoke": f"m0n-{agent}", "model": None, "exact": m,
                          "effort": effort_for(cfg_models, agent=agent)}
    return {"parallel": cfg_models.get("parallel", 1), "main": cfg_models.get("roles", {}).get("main"),
            "pins": {k: v for k, v in cfg_models.get("pins", {}).items() if v}, "agents": out}


def settings_patch(cfg_models: dict) -> dict:
    """Keys M0NSTER owns inside the engagement's .claude/settings.json."""
    patch: dict = {}
    main = cfg_models.get("roles", {}).get("main")
    if main and main != "default":
        patch["model"] = main
    fb = [m for m in cfg_models.get("fallback", []) if m][:3]
    if fb:
        patch["fallbackModel"] = fb
    eff = cfg_models.get("effort", {}).get("main")
    if eff in ("low", "medium", "high", "xhigh"):
        patch["effortLevel"] = eff
    patch["switchModelsOnFlag"] = bool(cfg_models.get("switch_on_flag", True))
    env = {}
    for alias, envname in PIN_ENV.items():
        v = cfg_models.get("pins", {}).get(alias)
        if v:
            env[envname] = v
    patch["_env"] = env
    return patch


def launch_args(cfg_models: dict, override: str | None = None, effort: str | None = None) -> list[str]:
    args: list[str] = []
    main = override or cfg_models.get("roles", {}).get("main")
    if main and main != "default":
        args += ["--model", main]
    fb = [m for m in cfg_models.get("fallback", []) if m][:3]
    if fb:
        args += ["--fallback-model", ",".join(fb)]
    eff = effort or cfg_models.get("effort", {}).get("main")
    if eff in EFFORTS:
        args += ["--effort", eff]
    return args


def write_agent_overrides(eng: Eng, cfg_models: dict) -> list[str]:
    """Exact-version pins per agent need a project-level agent file, because
    the Agent tool's per-call `model` parameter only accepts aliases."""
    out_dir = eng.root / ".claude" / "agents"
    written: list[str] = []
    table = route_table(cfg_models)["agents"]
    wanted = {a for a, r in table.items() if r["exact"]}
    if out_dir.exists():
        for f in out_dir.glob("m0n-*.md"):
            if f.stem[4:] not in wanted:
                f.unlink()
    for agent in sorted(wanted):
        src = PLUGIN_ROOT / "agents" / f"{agent}.md"
        if not src.exists():
            continue
        text = src.read_text(encoding="utf-8")
        text = re.sub(r"(?m)^name:\s*.*$", f"name: m0n-{agent}", text, count=1)
        if re.search(r"(?m)^model:\s*.*$", text):
            text = re.sub(r"(?m)^model:\s*.*$", f"model: {table[agent]['exact']}", text, count=1)
        else:
            text = text.replace("\n---", f"\nmodel: {table[agent]['exact']}\n---", 1)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"m0n-{agent}.md").write_text(
            text + f"\n\n<!-- generated by M0NSTER Model Studio: exact model pin {table[agent]['exact']} -->\n",
            encoding="utf-8")
        written.append(f"m0n-{agent}")
    return written


def live_switch_line(model: str) -> str:
    return f"/model {model}"


def record_switch(cfg_models: dict, scope: str, target: str, old: str, new: str, by: str = "operator") -> None:
    import time
    hist = cfg_models.setdefault("history", [])
    hist.append({"ts": time.time(), "scope": scope, "target": target, "from": old, "to": new, "by": by})
    del hist[:-50]
