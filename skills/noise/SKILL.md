---
name: noise
description: Check a draft finding against M0NSTER's 119 triage closure classes (informative/N-A patterns, policy exclusions, missing impact) and get the specific answer each closure requires. Use before writing or submitting any finding.
---
# /m0nster:noise

`m0n noise check "<title>" "<description>"` lists the matched closure classes, each with the triager's argument and **the answer the report must contain to survive it**. Exit code 1 means there were matches. `m0n noise list` shows the catalogue groups.

Typical survivors: missing headers *with* a demonstrated exploit, rate limiting *with* measured business impact (OTP brute-force feasibility, not "no limit"), self-XSS *chained* via CSRF or login CSRF, CORS *with credentials and data*, open redirect *as a chain link*, version disclosure *with a reachable, proven CVE path*.
