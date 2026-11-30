---
name: retest
description: Retest a reported finding after a fix - re-run the original sealed experiment with working controls, attack the patch with variants, and record fixed / not-fixed / inconclusive. Use when the user says a report was resolved or a retest was requested.
argument-hint: <finding-id>
---
# /m0nster:retest

Delegate to `m0nster:retester` with the finding id:
1. Check that the original sessions and markers still work. The positive control must pass, or the result is *inconclusive*.
2. Re-run the identical experiment. "Fixed" needs DISPROVEN with a passing positive control.
3. Try patch variants: other verbs, API versions, encodings, sibling endpoints, body ids instead of path ids.
4. `m0n finding retest <F> --result fixed|not-fixed|inconclusive --verdict-id <V>`.
