---
name: validate
description: Adversarially re-validate candidate findings - re-run each CONFIRMED verdict's experiment from a clean context, attack rival explanations, run the quality gate. Use before any finding is reported or when the user asks 'is this real?'.
---
# /m0nster:validate

For each finding (`m0n finding list candidate`, `m0n finding list confirmed`):
1. Delegate to `m0nster:validator` with the finding id. It re-runs the experiment, checks the own-object echo, cache, soft-404, the edge-only origin, shared data, downstream controls, scope and the simpler explanation.
2. `m0n finding gate <F>`: every axis must pass.
3. `m0nster:triage-oracle`: noise closures, policy exclusions, duplicates, the severity reality check.
4. Update the finding fields with what was learned (`not_proven`, `rival_explanations`, `counterevidence`, `measured_impact`).

Outcome per finding: SURVIVES / WEAKENED / KILLED. Statuses only move forward with sealed evidence, and **ready/reported need a human sign-off**.
