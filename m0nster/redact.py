"""Secret / PII masking for anything that leaves the engagement machine
(reports, notifications, exports) - APTS AR-015, MR-019, TP-013."""
from __future__ import annotations

import re

PATTERNS = [
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("github-token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("slack-token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
    ("stripe-key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("openai-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{32,}\b")),
    ("bearer", re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{12,}")),
    ("basic-auth", re.compile(r"(?i)\b(basic)\s+[A-Za-z0-9+/=]{12,}")),
    ("json-secret", re.compile(r'(?i)("(?:password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|'
                               r'client[_-]?secret|private[_-]?key|session[_-]?id)"\s*:\s*")([^"]{3,})(")')),
    ("form-secret", re.compile(r"(?i)\b((?:password|passwd|secret|token|api_key)=)([^&\s]{3,})")),
]
PII = [
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("card", re.compile(r"\b(?:\d[ -]?){13,19}\b")),
]
SENSITIVE_HEADERS = {"cookie", "set-cookie", "authorization", "proxy-authorization", "x-api-key",
                     "x-auth-token", "x-csrf-token", "x-xsrf-token", "x-amz-security-token"}


def _luhn(num: str) -> bool:
    digits = [int(c) for c in num if c.isdigit()]
    if len(digits) < 13:
        return False
    s, alt = 0, False
    for d in reversed(digits):
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        s += d
        alt = not alt
    return s % 10 == 0


def mask_value(v: str, keep: int = 4) -> str:
    if len(v) <= keep * 2:
        return "*" * len(v)
    return v[:keep] + "…[masked " + str(len(v)) + "]…" + v[-2:]


def redact_text(text: str, pii: bool = True) -> str:
    if not text:
        return text
    out = text
    for name, rx in PATTERNS:
        if name in ("json-secret", "form-secret"):
            out = rx.sub(lambda m: m.group(1) + mask_value(m.group(2)) + (m.group(3) if m.lastindex and m.lastindex >= 3 else ""), out)
        elif name in ("bearer", "basic-auth"):
            out = rx.sub(lambda m: m.group(1) + " [masked]", out)
        else:
            out = rx.sub(lambda m: f"[{name} masked]", out)
    if pii:
        out = PII[0][1].sub(lambda m: m.group(0)[0] + "***@" + m.group(0).split("@", 1)[1], out)
        out = PII[1][1].sub(lambda m: "[card masked]" if _luhn(m.group(0)) else m.group(0), out)
    return out


def redact_headers(headers: list, pii: bool = False) -> list:
    out = []
    for k, v in headers or []:
        if k.lower() in SENSITIVE_HEADERS:
            if k.lower() in ("cookie", "set-cookie"):
                parts = []
                for c in str(v).split(";"):
                    if "=" in c:
                        n, val = c.split("=", 1)
                        parts.append(f"{n.strip()}={mask_value(val.strip(), 3)}")
                    else:
                        parts.append(c.strip())
                out.append([k, "; ".join(parts)])
            else:
                out.append([k, mask_value(str(v), 6)])
        else:
            out.append([k, redact_text(str(v), pii)])
    return out


def scan_secrets(text: str) -> list[dict]:
    """Find secret-shaped strings (used to flag, never to exploit, discovered creds)."""
    hits = []
    for name, rx in PATTERNS:
        if name in ("json-secret", "form-secret", "bearer", "basic-auth"):
            continue
        for m in rx.finditer(text or ""):
            hits.append({"type": name, "preview": mask_value(m.group(0)), "offset": m.start()})
    return hits[:50]
