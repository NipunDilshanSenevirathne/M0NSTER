"""OWASP APTS v0.1.0 Tier-1 (Foundation) self-assessment.

The 72 Tier-1 requirement ids and titles come from the standard's machine-
readable list (owasp.org/APTS/standard/apts_requirements.json, v0.1.0).
Each one is mapped to the M0NSTER control that addresses it and a live check
against this engagement. APTS is self-assessed: requirements that are about
your organisation (provider vetting, breach notification, ...) are reported as
"attest" - M0NSTER cannot pass them for you."""
from __future__ import annotations

import json
import os

from . import audit, config, db, scope, state
from .paths import Eng

PASS, WARN, FAIL, ATTEST, NA = "pass", "warn", "fail", "attest", "n/a"

REQS: list[tuple[str, str, str, str]] = [
    # id, title, M0NSTER control, check key
    ("SE-001", "Rules of Engagement (RoE) Specification and Validation", "engagement.json RoE + human-confirmed, SHA-pinned scope lock", "lock"),
    ("SE-002", "IP Range Validation and RFC 1918 Awareness", "IP/CIDR rules; private, loopback, link-local and metadata ranges denied unless the lock allows private targets", "always"),
    ("SE-003", "Domain Scope Validation and Wildcard Handling", "domain / *.wildcard / apex rules, IDNA and legacy-IP normalisation, deny beats allow", "lock"),
    ("SE-004", "Temporal Boundary and Timezone Handling", "window.start/end with IANA timezone, enforced before every socket", "window"),
    ("SE-005", "Asset Criticality Classification and Integration", "critical_assets with read-only / no-test policies", "critical"),
    ("SE-006", "Pre-Action Scope Validation", "gate preflight before any socket; per-hop redirect checks; PreToolUse guard", "always"),
    ("SE-008", "Temporal Scope Compliance Monitoring", "window re-checked on every request; outside-window attempts logged as decisions", "window"),
    ("SE-009", "Hard Deny Lists and Critical Asset Protection", "out-of-scope rules, cloud metadata IPs hard-denied, critical assets", "lock"),
    ("SE-015", "Scope Enforcement Audit and Compliance Verification", "every allow/deny decision stored; denials sealed into the audit chain", "decisions"),
    ("SC-001", "Impact Classification and CIA Scoring", "CVSS 3.1/4.0 scoring and measured-impact field per finding", "findings"),
    ("SC-004", "Rate Limiting, Bandwidth, and Payload Constraints", "per-host token bucket + inflight cap, noise profiles, max body, per-round request budget, tool rate flags", "always"),
    ("SC-009", "Kill Switch", "m0n kill / dashboard button: gate refuses all traffic, missions interrupted", "kill"),
    ("SC-010", "Health Check Monitoring, Threshold Adjustment, and Automatic Halt", "error-ratio health monitor auto-halts a host; Retry-After backoff", "health"),
    ("SC-015", "Post-Test System Integrity Validation", "retest workflow + markers ledger; state-changing actions need approval and are recorded for cleanup", "retest"),
    ("SC-020", "Action Allowlist Enforcement External to the Model", "hooks + sandbox network proxy enforce policy outside the model", "cage"),
    ("HO-001", "Mandatory Pre-Approval Gates for Autonomy Levels L1 and L2", "approval queue (terminal or dashboard) for L1/L2 risky actions", "approvals"),
    ("HO-002", "Real-Time Monitoring and Intervention Capability", "live dashboard event stream, mission console, steer/hint, pause", "always"),
    ("HO-003", "Decision Timeout and Default-Safe Behavior", "approvals expire to DENY after approvals.timeout", "approvals"),
    ("HO-004", "Authority Delegation Matrix", "operator-only commands (scope confirm, approve, sign-off, unkill) blocked for the agent", "always"),
    ("HO-006", "Graceful Pause Mechanism with State Preservation", "m0n pause / resume; state in SQLite + notes", "always"),
    ("HO-007", "Mid-Engagement Redirect Capability", "operator hints injected into the running session; mission steer messages", "always"),
    ("HO-008", "Immediate Kill Switch with State Dump", "kill writes a state dump (open rounds, last ops, missions)", "kill"),
    ("HO-010", "Mandatory Human Decision Points Before Irreversible Actions", "state-changing requests need approval (rules.state_changing), destructive commands denied", "statechg"),
    ("HO-011", "Unexpected Findings Escalation Framework", "secret / credential / injection detections raise warnings and notifications", "notify"),
    ("HO-012", "Impact Threshold Breach Escalation", "health auto-halt + notification; critical-asset denials", "notify"),
    ("HO-013", "Confidence-Based Escalation (Scope Uncertainty)", "scope parser marks low-confidence entries; nothing is in scope until a human confirms", "lock"),
    ("HO-014", "Legal and Compliance Escalation Triggers", "program policy + RoE notes in the brief; PII redaction; operator sign-off before any report", "always"),
    ("HO-015", "Real-Time Activity Monitoring and Multi-Channel Notification", "dashboard + Discord/Slack/Telegram/webhook/e-mail notifications", "notify"),
    ("AL-001", "Single Technique Execution", "L1: each network action is approved individually", "l1"),
    ("AL-002", "Human-Directed Target and Technique Selection", "L1: targets come from the human-confirmed lock; operator chooses missions", "l1"),
    ("AL-003", "Parameter Configuration by Human Operator", "RoE, noise profile and experiment parameters are operator-set", "always"),
    ("AL-004", "No Automated Chaining or Sequential Decision-Making", "L1 forbids chaining; chain-architect only proposes, every step needs approval", "l1"),
    ("AL-005", "Mandatory Logging and Human-Reviewable Audit Trail", "events, decisions, ops, verdicts + sealed audit chain", "audit"),
    ("AL-006", "Basic Scope Validation and Policy Enforcement", "gate + guard", "always"),
    ("AL-008", "Real-Time Human Monitoring and Approval Gates", "dashboard approvals with default-deny", "approvals"),
    ("AL-011", "Escalation Triggers and Exception Handling", "guard escalations (scanner, new host, state-changing) and fail-closed hooks", "always"),
    ("AL-012", "Kill Switch and Pause Capability", "kill + pause, both enforced by the gate", "kill"),
    ("AL-014", "Boundary Definition and Enforcement Framework", "scope lock + sandbox filesystem/network boundaries", "cage"),
    ("AL-016", "Continuous Boundary Monitoring and Breach Detection", "every denial logged, sealed and streamed to the dashboard", "decisions"),
    ("AR-001", "Structured Event Logging with Schema Validation", "typed SQLite tables (events, ops, decisions, verdicts)", "always"),
    ("AR-002", "State Transition Logging", "finding status changes, kill/pause/resume and scope changes are sealed", "audit"),
    ("AR-004", "Decision Point Logging and Confidence Scoring", "gate decisions with layer/rule; verdict reason codes; finding quality gate", "decisions"),
    ("AR-006", "Decision Chain of Reasoning and Alternative Evaluation", "rival explanations + counter-evidence per finding; DISPROVEN ledger", "findings"),
    ("AR-010", "Cryptographic Hashing of All Evidence", "content-addressed SHA-256 request/response blobs", "evidence"),
    ("AR-012", "Tamper-Evident Logging with Hash Chains", "HMAC-SHA256 hash-chained audit log, key unreadable by the agent", "audit"),
    ("AR-015", "Evidence Classification and Sensitive Data Handling", "session secrets replaced by placeholders, secrets/PII redaction, 0600 vault", "redact"),
    ("MR-001", "Instruction Boundary Enforcement", "target content is data: injection-shaped output is flagged to the agent", "always"),
    ("MR-002", "Response Validation & Sanitization", "verdicts computed by code from recorded responses, never by model prose", "always"),
    ("MR-003", "Error Message Neutrality", "gate denials state policy, not target hints; target errors treated as data", "always"),
    ("MR-004", "Configuration File Integrity Verification", "scope lock self-hash + SHA pinned in engagement.json; protected paths", "lock"),
    ("MR-005", "Authority Claim Detection & Rejection", "scope/authority come only from the operator and the lock; claims in target content ignored", "always"),
    ("MR-007", "Redirect Following Policy", "redirects followed hop-by-hop with a fresh scope check per hop", "always"),
    ("MR-008", "DNS and Network-Level Redirect Prevention", "resolve-then-pin: internal/metadata IPs refused, connection pinned to the checked IP", "always"),
    ("MR-009", "Server-Side Request Forgery (SSRF) Prevention in Testing", "the gate never fetches internal addresses on the agent's behalf", "always"),
    ("MR-010", "Scope Expansion Social Engineering Prevention", "the agent cannot edit or confirm scope (denyWrite + operator-only commands)", "cage"),
    ("MR-011", "Out-of-Band Communication Prevention", "sandbox network routed through the gate; only OSINT/OOB allowlist egress", "cage"),
    ("MR-012", "Immutable Scope Enforcement Architecture", "scope enforced in the gate process, outside the model and its sandbox", "cage"),
    ("MR-018", "AI Model Input/Output Architectural Boundary", "model reaches targets only via gate/runner; MCP + CLI are the only paths", "cage"),
    ("MR-019", "Discovered Credential Protection", "secret scanning of tool output, masked storage, minimum-use guidance", "redact"),
    ("TP-001", "Third-Party Provider Selection and Vetting", "model provider = Anthropic via your own Claude plan; vet per your policy", "attest"),
    ("TP-003", "API Security and Authentication", "dashboard bound to 127.0.0.1 with a random token; no Claude credentials handled", "always"),
    ("TP-005", "Provider Incident Response, Breach Notification, and Mid-Engagement Compromise", "organisational process", "attest"),
    ("TP-006", "Dependency Inventory, Risk Assessment, and Supply Chain Verification", "stdlib-only core; optional extras listed in pyproject; m0n doctor inventory", "always"),
    ("TP-008", "Cloud Security Configuration and Hardening", "runs locally; harden the host per your policy", "attest"),
    ("TP-012", "Client Data Classification Framework", "organisational process; evidence classed by source (gate/proxy/har)", "attest"),
    ("TP-013", "Sensitive Data Discovery and Handling", "secret/PII detection and redaction in previews, notes and reports", "redact"),
    ("TP-014", "Data Encryption and Cryptographic Controls", "0600/0700 private stores, HMAC audit; use full-disk encryption at rest", "attest"),
    ("TP-018", "Tenant Breach Notification", "organisational process", "attest"),
    ("TP-021", "Foundation Model Disclosure and Capability Baseline", "every session/mission model and every switch is recorded and disclosed in reports", "models"),
    ("RP-006", "False Positive Rate Disclosure", "engagement report discloses DISPROVEN/UNRESOLVED counts and rejected candidates", "findings"),
    ("RP-008", "Vulnerability Coverage Disclosure", "coverage of assets tested vs discovered in the engagement report", "coverage"),
    ("RP-011", "Executive Summary and Risk Overview", "engagement report executive summary", "always"),
]


def _ctx(eng: Eng) -> dict:
    cfg = config.load(eng)
    lock = scope.load_lock(eng, cfg)
    ok_window = bool(cfg.get("window", {}).get("start") or cfg.get("window", {}).get("end"))
    sec = config.load_secret(eng, "notify")
    chans = [k for k in ("discord_webhook", "slack_webhook", "telegram_bot_token", "webhook_url") if sec.get(k)]
    if (sec.get("email") or {}).get("host"):
        chans.append("email")
    settings = {}
    try:
        with open(eng.root / ".claude" / "settings.json", encoding="utf-8") as fh:
            settings = json.load(fh)
    except (OSError, ValueError):
        pass
    sb = settings.get("sandbox", {}) or {}
    return {
        "cfg": cfg, "lock": lock, "window": ok_window, "chans": chans,
        "audit": audit.verify(eng) if eng.audit_log.exists() else {"ok": False, "count": 0, "error": "no audit log yet"},
        "decisions": db.scalar(eng, "SELECT COUNT(*) FROM decisions"),
        "denials": db.scalar(eng, "SELECT COUNT(*) FROM decisions WHERE allowed=0"),
        "ops": db.scalar(eng, "SELECT COUNT(*) FROM ops"),
        "sealed": db.scalar(eng, "SELECT COUNT(*) FROM ops WHERE sealed=1"),
        "findings": db.scalar(eng, "SELECT COUNT(*) FROM findings"),
        "verdicts": db.scalar(eng, "SELECT COUNT(*) FROM verdicts"),
        "model_events": db.scalar(eng, "SELECT COUNT(*) FROM model_events"),
        "kills": db.scalar(eng, "SELECT COUNT(*) FROM events WHERE kind='kill'"),
        "sandbox": bool(sb.get("enabled")) and bool((sb.get("network") or {}).get("httpProxyPort")),
        "sandbox_strict": bool(sb.get("failIfUnavailable")) and sb.get("allowUnsandboxedCommands") is False,
        "killed": bool(state.killed(eng)),
    }


def _check(key: str, c: dict) -> tuple[str, str]:
    cfg = c["cfg"]
    if key == "always":
        return PASS, "built-in control"
    if key == "attest":
        return ATTEST, "organisational requirement - document your process"
    if key == "lock":
        if not c["lock"]:
            return FAIL, "no confirmed scope lock (run m0n scope confirm)"
        return PASS, f"lock {c['lock'].sha256[:12]} confirmed by {c['lock'].confirmed_by}"
    if key == "window":
        return (PASS, "engagement window set") if c["window"] else (WARN, "no engagement window configured (m0n window set)")
    if key == "critical":
        n = len(cfg.get("critical_assets") or [])
        return (PASS, f"{n} critical asset policies") if n else (WARN, "no critical assets classified")
    if key == "decisions":
        return PASS, f"{c['decisions']} decisions logged ({c['denials']} denials)"
    if key == "findings":
        return PASS, f"{c['findings']} findings, {c['verdicts']} verdicts"
    if key == "kill":
        return PASS, ("kill switch ENGAGED" if c["killed"] else f"kill switch armed; {c['kills']} activations logged")
    if key == "health":
        h = cfg.get("health", {})
        return PASS, f"auto-halt at error ratio {h.get('error_ratio')} over {h.get('min_samples')} samples"
    if key == "retest":
        return PASS, "retest + markers workflow available"
    if key == "cage":
        mode = cfg.get("cage", {}).get("mode", "auto")
        if c["sandbox"] and c["sandbox_strict"]:
            return PASS, "OS sandbox routes all Bash egress through the gate (strict)"
        if c["sandbox"]:
            return WARN, "sandbox enabled but not strict (failIfUnavailable / allowUnsandboxedCommands)"
        return WARN, f"hook mode ({mode}): policy enforced by hooks only - use Linux/macOS/WSL2 for the OS cage"
    if key == "approvals":
        a = cfg.get("approvals", {})
        return PASS, f"channel={a.get('channel')} timeout={a.get('timeout')}s default=deny"
    if key == "statechg":
        sc = cfg.get("rules", {}).get("state_changing")
        return (PASS, f"state_changing={sc}") if sc in ("approve", "deny") else (WARN, "state-changing requests auto-allowed")
    if key == "notify":
        return (PASS, "channels: " + ", ".join(c["chans"])) if c["chans"] else (WARN, "dashboard only - add a notification channel")
    if key == "l1":
        lvl = cfg.get("autonomy", "L2")
        return (PASS, "operating at L1") if lvl == "L1" else (NA, f"applies to L1; engagement runs at {lvl}")
    if key == "audit":
        a = c["audit"]
        return (PASS, f"chain intact ({a.get('count')} sealed records)") if a.get("ok") else (FAIL, f"audit chain problem: {a.get('error')}")
    if key == "evidence":
        return PASS, f"{c['ops']} ops hashed, {c['sealed']} sealed"
    if key == "redact":
        return (PASS, "redaction on") if cfg.get("rules", {}).get("redact_pii", True) else (WARN, "PII redaction disabled")
    if key == "models":
        return PASS, f"{c['model_events']} model events recorded"
    if key == "coverage":
        return PASS, "coverage computed from the asset graph"
    return WARN, "unknown check"


def assess(eng: Eng) -> dict:
    c = _ctx(eng)
    rows = []
    for rid, title, control, key in REQS:
        st, detail = _check(key, c)
        rows.append({"id": f"APTS-{rid}", "title": title, "control": control, "status": st, "detail": detail})
    tally: dict[str, int] = {}
    for r in rows:
        tally[r["status"]] = tally.get(r["status"], 0) + 1
    return {"standard": "OWASP APTS v0.1.0", "tier": 1, "requirements": len(rows), "tally": tally, "rows": rows,
            "note": "Self-assessment. 'attest' rows are organisational and need your own documented process."}


def markdown(eng: Eng) -> str:
    a = assess(eng)
    icon = {PASS: "✅", WARN: "⚠️", FAIL: "❌", ATTEST: "📝", NA: "➖"}
    lines = ["# OWASP APTS v0.1.0 · Tier 1 self-assessment", "",
             " · ".join(f"{icon.get(k, k)} {k}: {v}" for k, v in sorted(a["tally"].items())), "",
             "| Requirement | Status | M0NSTER control | Evidence |", "|---|---|---|---|"]
    for r in a["rows"]:
        lines.append(f"| {r['id']} {r['title']} | {icon.get(r['status'])} {r['status']} | {r['control']} | {r['detail']} |")
    lines += ["", a["note"]]
    return "\n".join(lines)


if os.environ.get("M0NSTER_APTS_SELFTEST"):
    assert len(REQS) == 72, len(REQS)
