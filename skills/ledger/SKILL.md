---
name: ledger
description: Work with closed ground - list, check before testing, add conditions, review reopen candidates (new assets, roles, deploys, techniques) and reopen with a reason. Use before re-testing anything or when the user asks what has already been ruled out.
---
# /m0nster:ledger

- `m0n ledger` lists closed ground. `m0n ledger check --class <c> --target <t>` before any test.
- `m0n ledger candidates` lists entries whose reopen triggers fired (a new asset, a new session role, an UNRESOLVED entry that is now resolvable, age).
- `m0n ledger reopen <L> --because "<specific changed condition>"` is logged and visible to the operator.
- `m0n ledger add --class ... --target ... --thesis ... --verdict DISPROVEN --cond role=user --cond verb=GET --reopen-if "new API version"` covers manual closures (verdict-backed closures are automatic).

An entry that was disproven only for GET is not closed for PUT. Write the conditions narrowly.
