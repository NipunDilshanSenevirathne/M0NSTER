---
name: report
description: Draft platform-ready reports (HackerOne, Bugcrowd, Intigriti, YesWeHack, generic) from sealed evidence for validated findings, plus the engagement report and SARIF. Use when the user asks to write up a finding or produce the final report. Never submits.
argument-hint: <finding-id|engagement|sarif>
---
# /m0nster:report

- One finding: `m0n report <F> --platform hackerone --format md` writes it under `.m0nster/reports/`, then `m0nster:report-scribe` edits it for humans.
- HTML preview: `--format html`. Machine-readable: `--format json`.
- Engagement report: `m0n report engagement` covers the executive summary, coverage, false-positive disclosure (DISPROVEN/UNRESOLVED counts) and model disclosure.
- SARIF for pipelines: `m0n report sarif`.

The report includes steps from the verdict legs (curl with `{{session:NAME}}` placeholders), redacted evidence, CVSS and VRT, what was not proven, remediation, testing conduct and the audit chain head. The human signs it off (`m0n finding signoff <F>`, dashboard) and submits it manually. M0NSTER never submits.
