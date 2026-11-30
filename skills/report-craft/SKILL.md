---
name: report-craft
description: How to write vulnerability reports triagers accept and pay quickly - structure per platform, titles, reproducible minimal steps, measured impact, honest limitations, CVSS/VRT mapping, remediation, and the AI-slop patterns that get reports closed. Load when drafting, editing or reviewing any report.
---
# Report craft

## Structure (works on every platform)
1. **Title:** `<class> in <feature/endpoint> lets <attacker type> <impact>`. Example: "IDOR in invoice export lets any org member download other orgs' invoices".
2. **Summary (3 sentences):** what, where, and what the attacker gains, measured.
3. **Steps to reproduce:** numbered and minimal, using your two test accounts, with exact requests (curl with `{{session:NAME}}` placeholders), expected vs observed results, and marker values.
4. **Impact:** whose data, which actions, how many accounts are affected, what preconditions. No generic CIA text.
5. **What was not proven:** an honest list. It builds trust and prevents severity fights.
6. **Remediation:** the root cause and the specific fix.
7. **Supporting evidence:** verdict ids, the audit chain head, redacted excerpts.

## Platform notes
- **HackerOne:** pick the weakness (CWE) and the asset, write a CVSS 3.1 vector justified in the impact section.
- **Bugcrowd:** map to the VRT category. Its policy requires human-validated findings and rejects low-quality AI-generated reports.
- **Intigriti / YesWeHack:** CVSS-based severity. Proof of concept expected, with a clear scope asset reference.

## AI-slop patterns triagers close
Hedging ("may potentially"), generic impact paragraphs, no reproduction or theoretical steps, scanner output, severity inflation, no measured impact, walls of payloads, a "vulnerability" deduced from a version banner, emoji and marketing tone, and the same report sent to many programs. M0NSTER's noise gate and evidence citation exist to prevent each of these.

## Severity honesty
Score what you proved. If account takeover needs a victim click on an attacker link, say so (UI:R). If the data is readable but not writable, the integrity impact is None. Triagers reward honesty with faster payouts.
