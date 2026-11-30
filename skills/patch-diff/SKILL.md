---
name: patch-diff
description: N-day and variant analysis - diffing fixed vs vulnerable versions of components the target runs, extracting the root cause, hunting the same pattern elsewhere (variants), and fingerprinting live versions safely. Load when a recent CVE affects in-scope software or a vendor shipped a security fix.
---
# Patch diffing and variant analysis

1. **Identify the component and version** from the live target, read-only (headers, asset paths, JS banners, `/package.json` exposures). Confirm with two signals.
2. **Get the fix:** the vendor advisory (`api.osv.dev`, NVD and GitHub advisories are in the OSINT allowlist) and the fixing commit or release diff (`git diff vX.Y.Z..vX.Y.Z+1`).
3. **Root cause in one sentence:** "the X check runs before Y normalisation", or "Z parameter reaches `exec` without escaping".
4. **Variants:** grep the codebase for the same pattern in sibling features, the same anti-pattern in other parameters, and fixes that cover one entry point but not another.
5. **Live proof:** only the precondition (OOB, arithmetic, a marker), through M0NSTER experiments. Public exploit scripts are never fired at targets. Their payloads are rewritten into M0NSTER experiments with controls.
6. **Report:** the version evidence, the precondition verdict, and why the target is affected (no backport, the feature enabled). "Version X is vulnerable" without a verdict is noise.
