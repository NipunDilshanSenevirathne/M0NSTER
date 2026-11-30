"""CVSS 3.1 calculator (exact spec formula) + CVSS 4.0 vector handling.
CVSS 4.0 scores need the official MacroVector table: `pip install cvss`."""
from __future__ import annotations

import math

W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
REQUIRED31 = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]
V4_METRICS = ["AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"]
V4_VALUES = {"AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA", "VC": "HLN", "VI": "HLN",
             "VA": "HLN", "SC": "HLN", "SI": "HLN", "SA": "HLN"}


def roundup(x: float) -> float:
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def severity(score: float) -> str:
    if score == 0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def parse31(vector: str) -> dict:
    v = vector.strip()
    if v.startswith("CVSS:3.1/") or v.startswith("CVSS:3.0/"):
        v = v.split("/", 1)[1]
    parts = dict(p.split(":", 1) for p in v.split("/") if ":" in p)
    missing = [m for m in REQUIRED31 if m not in parts]
    if missing:
        raise ValueError(f"missing metrics {missing}")
    return parts


def score31(vector: str) -> tuple[float, str]:
    m = parse31(vector)
    try:
        scope_changed = m["S"] == "C"
        iss = 1 - (1 - W["C"][m["C"]]) * (1 - W["I"][m["I"]]) * (1 - W["A"][m["A"]])
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss
        pr = (PR_C if scope_changed else PR_U)[m["PR"]]
        expl = 8.22 * W["AV"][m["AV"]] * W["AC"][m["AC"]] * pr * W["UI"][m["UI"]]
    except KeyError as e:
        raise ValueError(f"invalid metric value {e}")
    if impact <= 0:
        base = 0.0
    elif scope_changed:
        base = roundup(min(1.08 * (impact + expl), 10))
    else:
        base = roundup(min(impact + expl, 10))
    return base, severity(base)


def build31(**kw) -> str:
    return "CVSS:3.1/" + "/".join(f"{k}:{kw[k]}" for k in REQUIRED31)


def validate4(vector: str) -> tuple[bool, str]:
    v = vector.strip()
    if not v.startswith("CVSS:4.0/"):
        return False, "must start with CVSS:4.0/"
    parts = dict(p.split(":", 1) for p in v.split("/")[1:] if ":" in p)
    for mtr in V4_METRICS:
        if mtr not in parts:
            return False, f"missing {mtr}"
        if parts[mtr] not in V4_VALUES[mtr]:
            return False, f"bad value {mtr}:{parts[mtr]}"
    return True, "ok"


def score4(vector: str) -> tuple[float | None, str]:
    ok, why = validate4(vector)
    if not ok:
        raise ValueError(why)
    try:
        from cvss import CVSS4  # type: ignore
        c = CVSS4(vector)
        s = float(c.base_score)
        return s, severity(s)
    except Exception:
        return None, "install `cvss` (pip install cvss) for CVSS 4.0 scoring"


PRESETS31 = {
    "unauth-read-pii": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "idor-read-cross-tenant": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    "idor-write-cross-tenant": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
    "ato-no-interaction": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "stored-xss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N",
    "reflected-xss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "ssrf-internal-read": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
    "sqli-unauth": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "open-redirect": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
    "csrf-account-change": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
}
