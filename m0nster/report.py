"""Reports that carry their own evidence.

Every claim in a report traces to a sealed verdict and sealed operation ids;
reports state what was NOT proven, answer each matched noise-gate argument,
disclose false-positive rate / coverage (APTS RP-006/RP-008/RP-011) and the
models that drove the work (TP-021). M0NSTER drafts; a human submits."""
from __future__ import annotations

import html
import re
import shlex

from . import __version__, audit, config, db, experiments, findings, graph, ledger, redact, scope
from .cvss import score4
from .gate import load_blob
from .paths import Eng
from .util import iso

PLATFORM_SECTIONS = {
    "hackerone": ["Summary", "Steps To Reproduce", "Supporting Material/References", "Impact"],
    "bugcrowd": ["Description", "Proof of Concept", "Impact", "Vulnerability Rating Taxonomy"],
    "intigriti": ["Description", "Steps to reproduce", "Impact", "Proof"],
    "yeswehack": ["Description", "Exploitation", "Proof of concept", "Risk"],
    "generic": ["Summary", "Reproduction", "Evidence", "Impact"],
}
VRT_MAP = {
    "authz-idor": "Broken Access Control (BAC) > Insecure Direct Object References (IDOR)",
    "unauth-access": "Broken Authentication and Session Management > Authentication Bypass",
    "sqli": "Server-Side Injection > SQL Injection",
    "ssti": "Server-Side Injection > Server-Side Template Injection (SSTI)",
    "cmdi": "Server-Side Injection > Remote Code Execution (RCE)",
    "xss": "Cross-Site Scripting (XSS)",
    "ssrf": "Server-Side Request Forgery (SSRF)",
    "open-redirect": "Unvalidated Redirects and Forwards > Open Redirect",
    "path-traversal": "Server-Side Injection > File Inclusion / Path Traversal",
    "cors": "Server Security Misconfiguration > Unsafe Cross-Origin Resource Sharing",
    "cache-poisoning": "Server Security Misconfiguration > Web Cache Poisoning",
    "cache-deception": "Server Security Misconfiguration > Web Cache Deception",
    "jwt": "Broken Authentication and Session Management",
    "unsigned-descriptor": "Broken Access Control (BAC)",
    "race-condition": "Server Security Misconfiguration > Race Condition",
    "business-logic": "Broken Access Control (BAC) / Application-Level Logic",
    "llm": "AI Application Security",
}
CWE = {"authz-idor": "CWE-639", "unauth-access": "CWE-306", "sqli": "CWE-89", "ssti": "CWE-1336", "cmdi": "CWE-78",
       "xss": "CWE-79", "ssrf": "CWE-918", "open-redirect": "CWE-601", "path-traversal": "CWE-22", "cors": "CWE-942",
       "cache-poisoning": "CWE-444", "cache-deception": "CWE-525", "jwt": "CWE-347", "unsigned-descriptor": "CWE-345",
       "race-condition": "CWE-362", "business-logic": "CWE-840"}


def curl_for(eng: Eng, op: dict) -> str:
    raw = load_blob(eng, op.get("req_body_sha"))
    _, _, body = raw.partition(b"\r\n\r\n")
    parts = ["curl", "-sk", "-X", op["method"], shlex.quote(op["url"])]
    for k, v in op.get("req_headers") or []:
        if k.lower() in ("host", "content-length"):
            continue
        if "{{session:" in v:
            v = v.split("{{session:")[0] + f"<{k.upper()} OF SESSION '{op.get('session_name')}'>"
        parts += ["-H", shlex.quote(f"{k}: {v}")]
    if body:
        parts += ["--data-binary", shlex.quote(body.decode("utf-8", "replace")[:4000])]
    return " ".join(parts)


def _excerpt(eng: Eng, op: dict, marker: str | None, pii: bool, n: int = 700) -> str:
    from .fingerprint import body_text
    text = body_text(op.get("resp_headers"), load_blob(eng, op.get("resp_body_sha")))
    if marker and marker in text:
        i = text.find(marker)
        text = ("…" if i > 200 else "") + text[max(0, i - 200): i + len(marker) + 300] + "…"
    else:
        text = text[:n]
    return redact.redact_text(text, pii=pii)


def finding_md(eng: Eng, fid: str, platform: str = "hackerone") -> str:
    f = findings.get(eng, fid)
    if not f:
        raise KeyError(fid)
    cfg = config.load(eng)
    pii = bool(cfg.get("rules", {}).get("redact_pii", True))
    sec = PLATFORM_SECTIONS.get(platform, PLATFORM_SECTIONS["generic"])
    verdicts = [experiments.get_verdict(eng, v) for v in f.get("verdict_ids") or []]
    verdicts = [v for v in verdicts if v]
    lock = scope.load_lock(eng, cfg)
    head = audit.verify(eng).get("head", "")
    sev = (f.get("severity") or "").capitalize() or "Unrated"
    cvss_line = f"{f.get('cvss_score')} ({f.get('cvss_vector')})" if f.get("cvss_vector") else "not scored"
    if f.get("cvss4_vector"):
        s4, _ = score4(f["cvss4_vector"]) if f.get("cvss4_vector") else (None, "")
        cvss_line += f"  ·  CVSS 4.0: {s4 if s4 is not None else 'n/a'} ({f['cvss4_vector']})"
    L = [f"# {f['title']}", "",
         f"**Severity:** {sev} · **CVSS 3.1:** {cvss_line}  ",
         f"**Weakness:** {f.get('cwe') or CWE.get(f['bug_class'], '-')} · **VRT:** {f.get('vrt') or VRT_MAP.get(f['bug_class'], '-')}  ",
         f"**Asset:** `{f.get('endpoint') or f.get('target')}`" + (f" · **Parameter:** `{f['parameter']}`" if f.get("parameter") else ""),
         "", f"## {sec[0]}", "", f.get("summary") or "_(summary)_", ""]
    L += [f"## {sec[1]}", ""]
    step = 1
    for v in verdicts:
        L.append(f"**Experiment {v['id']} ({v['kind']}) - verdict: {v['verdict']}**  ")
        L.append(f"Thesis: {v['thesis']}  ")
        L.append(f"Decided by code: {v['reason']}")
        L.append("")
        for leg in v.get("legs") or []:
            op = db.one(eng, "SELECT * FROM ops WHERE id=?", (leg.get("op"),))
            if not op:
                continue
            L.append(f"{step}. **{leg['name']}** - `{op['method']} {op['url']}` -> **{op['status']}**, "
                     f"{op['resp_len']} bytes, body fp `{op['body_fp']}`, origin `{op['origin']}` "
                     f"(evidence `{op['id']}`{', sealed' if op.get('sealed') else ''})")
            L.append("")
            L.append("```bash")
            L.append(curl_for(eng, op))
            L.append("```")
            step += 1
        mk = (v.get("markers") or {})
        if mk:
            L.append("Markers planted before the test (they exist only where stated): " +
                     ", ".join(f"`{k}`=`{val}`" for k, val in mk.items()))
            L.append("")
    if not verdicts:
        L += ["_No sealed experiment is attached - this draft must not be submitted._", ""]
    L += [f"## {sec[2]}", ""]
    for v in verdicts[:3]:
        prot = (v.get("markers") or {}).get("prot_marker") or (v.get("markers") or {}).get("marker")
        for leg in (v.get("legs") or [])[-2:]:
            op = db.one(eng, "SELECT * FROM ops WHERE id=?", (leg.get("op"),))
            if op:
                L += [f"Response excerpt for `{op['id']}` ({leg['name']}):", "", "```http",
                      f"HTTP/1.1 {op['status']}",
                      *[f"{k}: {val}" for k, val in redact.redact_headers(op.get('resp_headers') or [])[:12]],
                      "", _excerpt(eng, op, prot, pii), "```", ""]
    L += [f"## {sec[3]}", "", f.get("impact") or "_(business impact)_", "",
          "**Measured impact:** " + (f.get("measured_impact") or "_(number with denominator)_"),
          f"**Proof basis:** {f.get('proof_basis') or '-'}", ""]
    if platform == "bugcrowd":
        L += [f"VRT: {f.get('vrt') or VRT_MAP.get(f['bug_class'], 'Other')}", ""]
    L += ["## What was not proven", "", f.get("not_proven") or "_(state the limits honestly)_", ""]
    g = f.get("gate") or {}
    rivals = f.get("rival_explanations") or []
    if rivals or any(g.get(a) for a in findings.GATE_AXES):
        L += ["## Alternative explanations considered", ""]
        for r in rivals:
            L.append(f"- {r}")
        for a in findings.GATE_AXES:
            if g.get(a):
                L.append(f"- **{a.replace('_', ' ')}:** {g[a]}")
        L.append("")
    nm = f.get("noise") or []
    if nm:
        L += ["## Why this is not a known non-qualifying class", ""]
        for n in nm:
            ans = (g.get("noise_answers") or {}).get(n["id"]) or "_(answer required before submission)_"
            L.append(f"- *{n['title']}* - typical triage argument: \"{n['argument']}\" **Answer:** {ans}")
        L.append("")
    L += ["## Remediation", "", g.get("remediation") or REMEDIATION.get(f["bug_class"], "_(specific fix)_"), "",
          "## Testing conduct", "",
          f"- Scope lock `{(lock.sha256[:16] if lock else 'n/a')}` confirmed by a human; deny-wins scope enforced "
          f"below the model; every request scope-checked including redirect hops.",
          f"- Rate-governed ({cfg.get('noise_profile')}), identification headers: "
          f"{', '.join(cfg.get('identification', {}).get('headers', {}).keys()) or 'none'}.",
          "- Only researcher-owned accounts were used; only planted markers were read across the boundary; "
          "code-execution paths stop at the demonstrated precondition.",
          f"- Evidence integrity: HMAC audit chain head `{head[:16]}`; operation ids above are sealed records.",
          f"- AI disclosure: drafted with M0NSTER on Claude ({f.get('model') or 'model recorded per verdict'}); "
          "verdicts decided by deterministic code, reviewed and submitted by a human.", ""]
    return "\n".join(L)


REMEDIATION = {
    "authz-idor": "Derive the tenant/owner from the authenticated session server-side and enforce an object-level "
                  "authorization check on every read AND write path (including bulk/export endpoints).",
    "unauth-access": "Require authentication at the handler (not the network edge); deny by default when the session "
                     "or guarding header/field is absent.",
    "sqli": "Use parameterised queries / bound ORM parameters; never concatenate input into SQL.",
    "ssti": "Never render user input as a template; use a sandboxed engine and pass data as context only.",
    "xss": "Context-aware output encoding, a strict nonce-based CSP, and avoiding dangerous sinks.",
    "ssrf": "Allowlist destinations, resolve and pin DNS, block internal/metadata ranges, disable redirects.",
    "open-redirect": "Allowlist redirect targets or use indirect ids; reject scheme-relative and backslash forms.",
    "cors": "Allowlist exact trusted origins; never reflect Origin with credentials.",
    "cache-poisoning": "Key the cache on every input that changes the response, or strip unkeyed headers at the edge.",
    "cache-deception": "Cache only by explicit content-type rules; never cache authenticated responses.",
    "jwt": "Pin the expected algorithm, reject alg:none, verify signatures and claims on every request.",
    "unsigned-descriptor": "Sign client-carried descriptors (HMAC) and VERIFY the signature server-side before use.",
    "race-condition": "Enforce the invariant atomically (transactions/row locks/idempotency keys).",
}


def finding_html(eng: Eng, fid: str, platform: str = "hackerone") -> str:
    md = finding_md(eng, fid, platform)
    return _html_page(f"{fid} report", md_to_html(md))


def _md_inline(text: str) -> str:
    esc = html.escape(text)
    esc = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", esc)
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", esc)


def _md_cells(line: str) -> list[str]:
    return [c.strip() for c in line.strip().strip("|").split("|")]


def md_to_html(md: str) -> str:
    """The small markdown subset the reports use: headings, lists, numbered steps, tables and code."""
    out: list[str] = []
    in_code = False
    in_list = False
    table: list[str] = []

    def end_list() -> None:
        nonlocal in_list
        if in_list:
            out.append("</ul>")
            in_list = False

    def end_table() -> None:
        if not table:
            return
        rows = [_md_cells(r) for r in table]
        sep = len(rows) > 1 and all(re.fullmatch(r":?-{3,}:?", c) for c in rows[1])
        head, body = (rows[0], rows[2:]) if sep else ([], rows)
        out.append("<div class='tw'><table>")
        if head:
            out.append("<thead><tr>" + "".join(f"<th>{_md_inline(c)}</th>" for c in head) + "</tr></thead>")
        out.append("<tbody>" + "".join("<tr>" + "".join(f"<td>{_md_inline(c)}</td>" for c in r) + "</tr>" for r in body)
                   + "</tbody></table></div>")
        table.clear()

    for line in md.splitlines():
        if line.startswith("```"):
            end_list()
            end_table()
            out.append("</pre>" if in_code else "<pre>")
            in_code = not in_code
            continue
        if in_code:
            out.append(html.escape(line))
            continue
        if line.lstrip().startswith("|"):
            end_list()
            table.append(line)
            continue
        end_table()
        if line.startswith("- "):
            if not in_list:
                out.append("<ul>")
                in_list = True
            out.append(f"<li>{_md_inline(line[2:])}</li>")
            continue
        end_list()
        if line.startswith("### "):
            out.append(f"<h3>{_md_inline(line[4:])}</h3>")
        elif line.startswith("## "):
            out.append(f"<h2>{_md_inline(line[3:])}</h2>")
        elif line.startswith("# "):
            out.append(f"<h1>{_md_inline(line[2:])}</h1>")
        elif re.match(r"^\d+\. ", line):
            out.append(f"<p class='step'>{_md_inline(line)}</p>")
        elif line.strip():
            out.append(f"<p>{_md_inline(line)}</p>")
    end_list()
    end_table()
    if in_code:
        out.append("</pre>")
    return "\n".join(out)


def _html_page(title: str, body: str) -> str:
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{html.escape(title)}</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{{color-scheme:light}}
body{{margin:0;background:#f0f2f5;color:#1c1e21;font:15px/1.6 Inter,"Segoe UI",system-ui,-apple-system,"Helvetica Neue",Arial,sans-serif;-webkit-font-smoothing:antialiased}}
main{{max-width:940px;margin:32px auto;padding:40px 48px 32px;background:#fff;border-radius:12px;box-shadow:0 1px 2px rgba(0,0,0,.1),0 6px 18px rgba(16,24,40,.07)}}
.brand{{display:flex;align-items:center;gap:10px;margin-bottom:22px;color:#606770;font-size:13px;font-weight:600}}
.brand b{{color:#1c1e21;letter-spacing:.04em;font-weight:800}}
.brand i{{width:10px;height:10px;border-radius:3px;background:#0866ff;display:inline-block}}
h1{{font-size:28px;line-height:1.2;margin:0 0 10px;letter-spacing:-.015em}}
h2{{font-size:19px;margin:34px 0 12px;padding-bottom:8px;border-bottom:1px solid #e4e6eb}}
h3{{font-size:16px;margin:22px 0 8px}}
p{{margin:8px 0}} ul{{margin:8px 0;padding-left:22px}} li{{margin:4px 0}} .step{{margin:14px 0 6px;font-weight:600}}
pre{{background:#f7f8fa;border:1px solid #e4e6eb;padding:14px 16px;border-radius:10px;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere;font:12.5px/1.55 ui-monospace,"SF Mono","Cascadia Mono",Menlo,Consolas,monospace}}
code{{background:#f0f2f5;padding:1px 6px;border-radius:5px;font:12.5px ui-monospace,"SF Mono","Cascadia Mono",Menlo,Consolas,monospace}}
.tw{{overflow-x:auto;border:1px solid #e4e6eb;border-radius:10px;margin:10px 0}}
table{{width:100%;border-collapse:collapse;font-size:14px;font-variant-numeric:tabular-nums}}
th{{text-align:left;background:#f7f8fa;color:#606770;font-weight:650;font-size:13px;padding:9px 12px;border-bottom:1px solid #e4e6eb;white-space:nowrap}}
td{{padding:9px 12px;border-bottom:1px solid #e4e6eb;vertical-align:top;overflow-wrap:anywhere}}
tr:last-child td{{border-bottom:0}}
footer{{margin-top:34px;padding-top:14px;border-top:1px solid #e4e6eb;color:#606770;font-size:12px}}
@media print{{body{{background:#fff}} main{{box-shadow:none;margin:0;padding:0;max-width:none}} pre{{white-space:pre-wrap}}}}
</style></head><body><main><div class="brand"><i></i><b>M0NSTER</b><span>Evidence-backed report</span></div>
{body}<footer>Generated by M0NSTER, the AI bug hunting toolkit by Nipun Dilshan Senevirathne, on {iso()}.</footer></main></body></html>"""


def finding_json(eng: Eng, fid: str) -> dict:
    f = findings.get(eng, fid)
    vs = [experiments.get_verdict(eng, v) for v in (f or {}).get("verdict_ids") or []]
    return {"finding": f, "verdicts": vs, "generated": iso()}


def sarif(eng: Eng) -> dict:
    results, rules = [], {}
    for f in findings.list_(eng):
        if f["status"] not in ("confirmed", "ready", "reported", "accepted"):
            continue
        rid = f["bug_class"] or "finding"
        rules[rid] = {"id": rid, "name": rid, "shortDescription": {"text": VRT_MAP.get(rid, rid)},
                      "helpUri": f"https://cwe.mitre.org/data/definitions/{(f.get('cwe') or CWE.get(rid, 'CWE-0')).split('-')[-1]}.html"}
        lvl = {"critical": "error", "high": "error", "medium": "warning"}.get(f.get("severity") or "", "note")
        results.append({"ruleId": rid, "level": lvl, "message": {"text": f"{f['id']}: {f['title']}"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.get("endpoint") or f.get("target")}}}],
                        "properties": {"verdicts": f.get("verdict_ids"), "cvss": f.get("cvss_vector"), "status": f["status"]}})
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "M0NSTER", "version": __version__,
                                          "rules": list(rules.values())}}, "results": results}]}


def _counts(d: dict) -> str:
    """{"high": 1, "unrated": 2} -> "1 high, 2 unrated"; an empty dict -> "none"."""
    parts = [f"{n} {k}" for k, n in (d or {}).items() if isinstance(n, (int, float)) and n]
    return ", ".join(parts) or "none"


def engagement_md(eng: Eng) -> str:
    cfg = config.load(eng)
    vs = experiments.verdict_stats(eng)
    fs = findings.stats(eng)
    cov = graph.coverage(eng)
    led = ledger.stats(eng)
    lock = scope.load_lock(eng, cfg)
    models = db.all_(eng, "SELECT model, COUNT(*) c FROM verdicts WHERE model != '' GROUP BY model")
    L = [f"# Engagement report - {cfg.get('program', {}).get('name') or cfg.get('name')}", "",
         f"Generated {iso()} by M0NSTER. Platform: {cfg.get('program', {}).get('platform')}. "
         f"Researcher: {cfg.get('program', {}).get('handle') or '-'}.", "",
         "## Executive summary", "",
         f"- Findings: {fs['total']} total. Confirmed or reported, by severity: {_counts(fs['by_severity'])}.",
         f"- Experiments judged by code: {vs.get('total_judged', 0)} "
         f"(CONFIRMED {vs.get('CONFIRMED', 0)}, DISPROVEN {vs.get('DISPROVEN', 0)}, UNRESOLVED {vs.get('UNRESOLVED', 0)}).",
         f"- Coverage: {cov['tested']} / {cov['in_scope_assets']} in-scope assets touched ({cov['pct']}%)", "",
         "## False-positive disclosure (APTS RP-006)", "",
         f"Of {vs.get('total_judged', 0)} hypotheses tested, {vs.get('CONFIRMED', 0)} were confirmed by deterministic "
         f"validators. {vs.get('DISPROVEN', 0) + vs.get('UNRESOLVED', 0)} were ruled out or could not be answered and "
         "were NOT reported. Findings without a sealed CONFIRMED verdict cannot reach 'ready'.", "",
         "## Coverage disclosure (APTS RP-008)", "",
         "| bug class | experiments | confirmed | disproven | unresolved |", "|---|---|---|---|---|"]
    for c in cov["classes"]:
        L.append(f"| {c['bug_class']} | {c['c']} | {c['confirmed'] or 0} | {c['disproven'] or 0} | {c['unresolved'] or 0} |")
    L += ["", f"Closed ground on record: {_counts(led)}.", "", "## Findings", "",
          "| id | title | severity | status | verdicts |", "|---|---|---|---|---|"]
    for f in findings.list_(eng):
        L.append(f"| {f['id']} | {f['title']} | {f.get('severity') or '-'} | {f['status']} | "
                 f"{', '.join(f.get('verdict_ids') or []) or '-'} |")
    L += ["", "## Scope and conduct", "", scope.summary(lock), "",
          f"Autonomy level {cfg.get('autonomy')} · noise profile {cfg.get('noise_profile')} · window "
          f"{cfg.get('window', {}).get('start') or 'unset'} -> {cfg.get('window', {}).get('end') or 'unset'} "
          f"({cfg.get('window', {}).get('tz')})", "",
          "## Model disclosure (APTS TP-021)", "",
          "Verdicts by model: " + (", ".join(f"{m['model']}: {m['c']}" for m in models) or "not recorded"), ""]
    sess = db.all_(eng, "SELECT ts, session, scope, from_model, to_model, reason FROM model_events ORDER BY ts LIMIT 400")
    if sess:
        L += ["Claude Code sessions and model switches (including automatic fallbacks):", "",
              "| when | session | where | from | to | why |", "|---|---|---|---|---|---|"]
        L += [f"| {iso(e['ts'])} | {str(e['session'] or '-')[:12]} | {e['scope'] or '-'} | {e['from_model'] or '-'} | "
              f"{e['to_model'] or '-'} | {(e['reason'] or '-')[:60]} |" for e in sess]
        L.append("")
    hist = (cfg.get("models") or {}).get("history") or []
    if hist:
        L += ["Model Studio changes made by the operator:", "",
              "| when | change | target | from | to | by |", "|---|---|---|---|---|---|"]
        L += [f"| {iso(h.get('ts', 0))} | {h.get('scope')} | {h.get('target')} | {h.get('from') or '-'} | {h.get('to') or '-'} | "
              f"{h.get('by') or '-'} |" for h in hist]
        L.append("")
    return "\n".join(L)


def write(eng: Eng, name: str, content: str) -> str:
    eng.reports.mkdir(parents=True, exist_ok=True)
    p = eng.reports / name
    p.write_text(content, encoding="utf-8")
    return str(p)
