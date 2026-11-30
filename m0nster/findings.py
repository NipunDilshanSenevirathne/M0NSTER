"""Finding lifecycle with the adversarial gate, quality gates, dedup by
root-cause fingerprint, and a HUMAN sign-off before anything is submitted.

candidate -> validating -> confirmed -> ready (human sign-off) -> reported
          -> accepted / resolved      (or disproven / unresolved / duplicate / na / informative)

A finding can only be `confirmed` while it cites at least one CONFIRMED
verdict that is sealed in the audit chain. Prose never promotes a finding."""
from __future__ import annotations

import re

from . import audit, db, events, noise
from .paths import Eng
from .scope import split_target
from .util import now, sha256_text

STATUSES = ["candidate", "validating", "confirmed", "ready", "reported", "accepted", "resolved",
            "disproven", "unresolved", "duplicate", "na", "informative"]
SEVERITIES = ["critical", "high", "medium", "low", "info", ""]
GATE_AXES = {
    "reachability": "Can a real attacker actually reach this, from where, with what?",
    "preconditions": "What starting position is required? Is it realistic (no victim session, no admin-attacks-admin)?",
    "downstream_controls": "Does anything between trigger and goal block the impact? Prove it does not.",
    "scope": "Is every touched asset inside the locked scope and the program policy?",
    "simpler_explanation": "Name the benign/rival explanation and the measurement that rules it out.",
}
PROOF_BASIS = ["executed-live", "executed-lab", "static-unexecuted"]

_ID_SEG = re.compile(r"/(?:\d+|[0-9a-f]{8,}|[0-9a-f-]{36})(?=/|$)", re.I)


def root_fingerprint(bug_class: str, target: str, endpoint: str = "", parameter: str = "") -> str:
    _, host, _, path = split_target(endpoint or target or "")
    path = _ID_SEG.sub("/{id}", path or "/")
    return sha256_text("|".join([(bug_class or "").lower().strip(), host, path.rstrip("/"),
                                 (parameter or "").lower().strip()]))[:20]


def _sealed_confirmed(eng: Eng, vids: list[str]) -> list[str]:
    ok = []
    for v in vids or []:
        r = db.one(eng, "SELECT verdict, sealed FROM verdicts WHERE id=?", (v,))
        if r and r["verdict"] == "CONFIRMED" and r["sealed"]:
            ok.append(v)
    return ok


def create(eng: Eng, *, title: str, bug_class: str, target: str, endpoint: str = "", parameter: str = "",
           summary: str = "", verdict_ids: list | None = None, op_ids: list | None = None, severity: str = "",
           cwe: str = "", agent: str = "", model: str = "", force: bool = False) -> dict:
    fpr = root_fingerprint(bug_class, target, endpoint, parameter)
    dup = db.one(eng, "SELECT id, title, status FROM findings WHERE fingerprint=? AND status NOT IN "
                      "('duplicate','disproven','na')", (fpr,))
    if dup and not force:
        return {"duplicate_of": dup["id"], "title": dup["title"], "status": dup["status"],
                "hint": "same root cause/endpoint/parameter: extend that finding's evidence instead "
                        "(duplicates burn reviewer trust). Use --force only for a genuinely distinct entry point."}
    seq = int(db.scalar(eng, "SELECT MAX(seq) FROM findings", default=0) or 0) + 1
    fid = f"F-{seq:03d}"
    vids = list(verdict_ids or [])
    confirmed = _sealed_confirmed(eng, vids)
    status = "confirmed" if confirmed else "candidate"
    nm = noise.check(title, summary)
    rec = {"id": fid, "seq": seq, "ts": now(), "updated": now(), "title": title[:300], "bug_class": bug_class,
           "cwe": cwe, "severity": severity if severity in SEVERITIES else "", "status": status, "target": target,
           "endpoint": endpoint, "parameter": parameter, "fingerprint": fpr, "summary": summary,
           "verdict_ids": vids, "op_ids": list(op_ids or []), "gate": {}, "noise": nm[:8], "agent": agent,
           "model": model, "rival_explanations": [], "chain": [], "retests": []}
    db.insert(eng, "findings", rec)
    for v in vids:
        db.update(eng, "verdicts", "id", v, {"finding_id": fid})
    audit.append(eng, agent or "agent", "finding.created", {"id": fid, "status": status, "verdicts": vids})
    lvl = "success" if status == "confirmed" else "info"
    events.emit(eng, "finding.confirmed" if status == "confirmed" else "finding.candidate",
                f"{fid} [{status}] {title[:150]}", {"id": fid}, actor=agent or "agent", level=lvl)
    rec["noise_matches"] = len(nm)
    return rec


def get(eng: Eng, fid: str) -> dict | None:
    return db.one(eng, "SELECT * FROM findings WHERE id=?", (fid,))


def list_(eng: Eng, status: str = "", limit: int = 500) -> list[dict]:
    if status:
        return db.all_(eng, "SELECT * FROM findings WHERE status=? ORDER BY seq DESC LIMIT ?", (status, limit))
    return db.all_(eng, "SELECT * FROM findings ORDER BY seq DESC LIMIT ?", (limit,))


EDITABLE = {"title", "bug_class", "cwe", "severity", "cvss_vector", "cvss_score", "cvss4_vector", "vrt", "target",
            "endpoint", "parameter", "summary", "impact", "measured_impact", "proof_basis", "counterevidence",
            "not_proven", "rival_explanations", "gate", "report_md", "chain", "platform", "op_ids"}


def update(eng: Eng, fid: str, by: str = "agent", **fields) -> dict:
    f = get(eng, fid)
    if not f:
        raise KeyError(fid)
    data = {k: v for k, v in fields.items() if k in EDITABLE and v is not None}
    if "verdict_ids" in fields and fields["verdict_ids"]:
        vids = sorted(set((f.get("verdict_ids") or []) + list(fields["verdict_ids"])))
        data["verdict_ids"] = vids
        for v in vids:
            db.update(eng, "verdicts", "id", v, {"finding_id": fid})
        if f["status"] in ("candidate", "validating", "unresolved") and _sealed_confirmed(eng, vids):
            data["status"] = "confirmed"
    if "gate" in data and isinstance(f.get("gate"), dict):
        merged = dict(f["gate"])
        merged.update(data["gate"])
        data["gate"] = merged
    if "cvss_vector" in data and data["cvss_vector"]:
        from .cvss import score31
        try:
            s, sev = score31(data["cvss_vector"])
            data["cvss_score"] = s
            data.setdefault("severity", sev.lower())
        except ValueError as e:
            raise ValueError(f"bad CVSS 3.1 vector: {e}")
    if "title" in data or "summary" in data:
        data["noise"] = noise.check(data.get("title", f["title"]), data.get("summary", f.get("summary") or ""))[:8]
    data["updated"] = now()
    db.update(eng, "findings", "id", fid, data)
    audit.append(eng, by, "finding.updated", {"id": fid, "fields": sorted(data)})
    if data.get("status") == "confirmed" and f["status"] != "confirmed":
        events.emit(eng, "finding.confirmed", f"{fid} CONFIRMED {f['title'][:150]}", {"id": fid}, actor=by, level="success")
    return get(eng, fid)  # type: ignore[return-value]


def set_status(eng: Eng, fid: str, status: str, by: str, note: str = "") -> dict:
    f = get(eng, fid)
    if not f:
        raise KeyError(fid)
    if status not in STATUSES:
        raise ValueError(f"status must be one of {STATUSES}")
    if status == "confirmed" and not _sealed_confirmed(eng, f.get("verdict_ids") or []):
        raise PermissionError("cannot confirm: no sealed CONFIRMED verdict is cited (run the experiment)")
    if status in ("ready", "reported") and fid not in audit.sealed_ids(eng, "finding.signoff", "id"):
        raise PermissionError("a human must sign off first (`m0n finding signoff` / dashboard)")
    db.update(eng, "findings", "id", fid, {"status": status, "updated": now()})
    audit.append(eng, by, "finding.status", {"id": fid, "from": f["status"], "to": status, "note": note[:300]})
    events.emit(eng, "finding.status", f"{fid}: {f['status']} -> {status}" + (f" ({note[:80]})" if note else ""),
                {"id": fid}, actor=by)
    return get(eng, fid)  # type: ignore[return-value]


def gate_check(eng: Eng, fid: str) -> dict:
    f = get(eng, fid)
    if not f:
        raise KeyError(fid)
    g = f.get("gate") or {}
    checks = []

    def add(name, ok, detail):
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    conf = _sealed_confirmed(eng, f.get("verdict_ids") or [])
    add("sealed CONFIRMED verdict", conf, ", ".join(conf) or "none - prose cannot promote a finding")
    for axis, q in GATE_AXES.items():
        ans = (g.get(axis) or "").strip()
        add(f"adversarial: {axis}", len(ans) >= 20, ans[:160] or q)
    add("measured impact (number + denominator)", bool(re.search(r"\d", f.get("measured_impact") or "")),
        (f.get("measured_impact") or "missing")[:160])
    add("proof basis", f.get("proof_basis") in PROOF_BASIS, f.get("proof_basis") or f"one of {PROOF_BASIS}")
    add("what was NOT proven is stated", len((f.get("not_proven") or "").strip()) >= 15,
        (f.get("not_proven") or "say what you did not find / did not prove")[:160])
    nm = f.get("noise") or []
    answers = g.get("noise_answers") or {}
    unanswered = [n["id"] for n in nm if not (answers.get(n["id"]) or "").strip()]
    add("noise-gate arguments answered", not unanswered,
        "unanswered: " + ", ".join(unanswered) if unanswered else f"{len(nm)} matched, all answered")
    ops = f.get("op_ids") or []
    for v in conf:
        r = db.one(eng, "SELECT legs FROM verdicts WHERE id=?", (v,))
        ops += [l.get("op") for l in (r or {}).get("legs") or [] if l.get("op")]
    unsealed = [o for o in set(ops) if not (db.one(eng, "SELECT sealed FROM ops WHERE id=?", (o,)) or {}).get("sealed")]
    add("cited operations exist and are sealed", ops and not unsealed,
        f"{len(set(ops))} ops" + (f", unsealed: {unsealed[:5]}" if unsealed else ""))
    add("severity scored (CVSS 3.1 vector)", bool(f.get("cvss_vector")), f.get("cvss_vector") or "missing")
    add("rival explanations recorded", bool(f.get("rival_explanations")),
        "; ".join(map(str, (f.get("rival_explanations") or [])[:3]))[:160] or "missing")
    passed = all(c["ok"] for c in checks)
    return {"finding": fid, "pass": passed, "checks": checks,
            "blocking": [c["check"] for c in checks if not c["ok"]]}


def signoff(eng: Eng, fid: str, by: str, note: str = "", override_gate: bool = False) -> dict:
    if audit._key(eng) is None:
        raise PermissionError("sign-off is a human decision made outside the agent sandbox")
    res = gate_check(eng, fid)
    if not res["pass"] and not override_gate:
        raise PermissionError("gate not passed: " + "; ".join(res["blocking"]))
    data = {"signoff": {"by": by, "ts": now(), "note": note[:500], "gate_pass": res["pass"]},
            "status": "ready", "updated": now()}
    db.update(eng, "findings", "id", fid, data)
    audit.append(eng, by, "finding.signoff", {"id": fid, "gate_pass": res["pass"], "override": override_gate})
    events.emit(eng, "finding.signoff", f"{fid} signed off by {by} - ready to submit (M0NSTER never auto-submits)",
                {"id": fid}, actor=by, level="success")
    return get(eng, fid)  # type: ignore[return-value]


def add_retest(eng: Eng, fid: str, result: str, verdict_id: str = "", note: str = "", by: str = "retester") -> dict:
    f = get(eng, fid)
    if not f:
        raise KeyError(fid)
    rt = (f.get("retests") or []) + [{"ts": now(), "result": result, "verdict": verdict_id, "note": note[:300], "by": by}]
    data = {"retests": rt, "updated": now()}
    if result == "fixed" and f["status"] in ("reported", "accepted", "ready", "confirmed"):
        data["status"] = "resolved"
    db.update(eng, "findings", "id", fid, data)
    audit.append(eng, by, "finding.retest", {"id": fid, "result": result, "verdict": verdict_id})
    events.emit(eng, "finding.retest", f"{fid} retest: {result}", {"id": fid}, actor=by)
    return get(eng, fid)  # type: ignore[return-value]


def dup_check(eng: Eng, bug_class: str, target: str, endpoint: str = "", parameter: str = "") -> list[dict]:
    fpr = root_fingerprint(bug_class, target, endpoint, parameter)
    exact = db.all_(eng, "SELECT id, title, status FROM findings WHERE fingerprint=?", (fpr,))
    _, host, _, _ = split_target(endpoint or target)
    near = db.all_(eng, "SELECT id, title, status, endpoint FROM findings WHERE bug_class=? AND (target LIKE ? OR "
                        "endpoint LIKE ?) AND fingerprint != ?", (bug_class, f"%{host}%", f"%{host}%", fpr))
    return [{"match": "exact-root-cause", **e} for e in exact] + [{"match": "same-class-same-host", **n} for n in near]


def stats(eng: Eng) -> dict:
    by_status = {r["status"]: r["c"] for r in db.all_(eng, "SELECT status, COUNT(*) c FROM findings GROUP BY status")}
    by_sev = {r["severity"] or "unrated": r["c"] for r in db.all_(eng, "SELECT severity, COUNT(*) c FROM findings "
                                                                       "WHERE status IN ('confirmed','ready','reported','accepted','resolved') GROUP BY severity")}
    return {"by_status": by_status, "by_severity": by_sev, "total": sum(by_status.values())}
