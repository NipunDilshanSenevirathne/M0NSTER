---
name: apts
description: Run and explain the OWASP Autonomous Penetration Testing Standard (APTS v0.1.0) Tier-1 self-assessment for this engagement: 72 requirements mapped to M0NSTER controls with live checks. Use when the user asks about governance, compliance or safety controls of the autonomous testing.
---
# /m0nster:apts

`m0n apts` (or `m0n apts --md` for a table to attach to the engagement report). Each requirement shows pass / warn / fail / attest / n/a with live evidence: the scope lock SHA, the window, critical assets, approval timeouts, audit chain integrity, notification channels and the cage mode. "attest" rows are organisational (provider vetting, breach notification, data classification): the operator documents their own process. Fix warn/fail rows before an autonomous (L3/L4) run.
