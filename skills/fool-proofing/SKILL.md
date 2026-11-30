---
name: fool-proofing
description: How AI and human hunters fool themselves and how to design experiments that cannot - controls, single-variable tests, markers, read-backs, origin vs edge, soft-404s, caches, own-object echoes, narrow negatives. Load when designing or judging any experiment.
---
# Fool-proofing: experiments that cannot lie

## The ten classic self-deceptions
| Self-deception | Why it fools you | The control that kills it |
|---|---|---|
| "200 OK = access" | Your own object, an empty template, a cached page, a login page with 200 | A planted **protected marker** in the victim's object |
| "Payload reflected = XSS" | Encoded, inert context, CSP, never parsed as HTML | Real browser execution (`xss-browser`) |
| "PUT returned 200 = write" | Ignored fields, a no-op, an async job that fails | An authorised **read-back** of the victim's object |
| "Slow response = time-based SQLi" | Network jitter, a cold cache, load | Alternating controls, the delay scaling 2×, two delay sizes |
| "Different response = injection" | Dynamic content: CSRF tokens, timestamps, ads | Two independent payload pairs plus a stability check on normalised bodies |
| "WAF blocked it = filtered" / "WAF passed it = app accepted" | The edge answered, not the app | `origin=reached` vs `edge` in every op |
| "Error page = vulnerable" | Generic 500 handler | The same error for a random input is the baseline |
| "Found a key = critical" | Publishable or public client keys | Classify capability. Never use the key |
| "Version X = CVE-Y" | Backported fixes, a feature not enabled | A reachable, proven precondition |
| "It worked once" | Races, caches, load balancers | Re-run from a clean context (the validator) |

## Design rule: one variable
The test request equals the positive control **except for exactly one thing** (the object id, the session, the header, the field). If two things change, you have proven nothing.

## The control set
- **Positive control:** proves the request works when it should (the owner gets the marker). If it fails, the experiment is UNRESOLVED.
- **Negative control:** shows what absent or denied looks like *in this app*: a 404 body, a 403 template, a 200 with an empty list.
- **Test:** must look like the positive (marker present) and unlike the negative.
- **Read-back:** for writes, races and money, the truth lives in the state, not in the response.

## Narrow negatives
"DISPROVEN" means *not under these conditions*: this verb, this path, this role, this content type, this API version. Record the conditions so the ledger can reopen when one changes.

## Normalisation
Compare bodies after removing echoes of your own input, CSRF and nonce tokens, UUIDs, timestamps and epoch numbers. M0NSTER fingerprints normalised bodies (`fp`) so that two "different" pages that differ only in a timestamp compare as equal.

## Ask the boring question
Before you claim anything, write the simplest explanation that fits all the evidence. If it fits, it wins.
