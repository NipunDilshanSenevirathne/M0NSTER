---
name: hunt
description: Run the full M0NSTER hunt loop on the current engagement - orient, rank, pick one-thesis rounds, delegate to specialist agents per Model Studio routing, judge by sealed verdicts, ledger closed ground. Use when the user asks to start hunting, continue the hunt, or 'find bugs' in a M0NSTER engagement.
argument-hint: [focus]
---
# /m0nster:hunt

1. **Preflight:** `m0n status`. Stop and tell the user if there is no scope lock, the daemon is down, the kill switch is engaged or the window is closed.
2. **Orient:** `m0n brief`, `m0n rank`, `m0n ledger`, `m0n verdicts --limit 20`, `m0n finding list`.
3. **Routing:** `m0n models route --json`. Delegate to `m0nster:<agent>` with the listed `model` (or invoke `m0n-<agent>` when an exact version is pinned). Respect `parallel`.
4. **If the asset graph is thin:** run `m0nster:recon-cartographer` first (and `api-mapper` / `js-intel` for rich apps).
5. **Rounds:** pick the top theses by expected value: authorisation and business logic on authenticated multi-tenant surfaces first, then auth flows, then injection and SSRF where the signals exist. For each: `m0n ledger check`, then `m0n round start`, then delegate with one thesis, one asset, the session names, the round id and a turn budget.
6. **Judge each return** by reading the verdict ids. CONFIRMED goes to `validator`, then `triage-oracle`, then `report-scribe` draft. DISPROVEN is ledgered. UNRESOLVED means you ask the human for the missing piece. MAPPED escalates.
7. **Close rounds** with `m0n round end`. Repeat until the user's budget or turn limit is reached, or the ranked list runs dry.
8. **Finish** with a one-screen summary: verdict tally, findings and their status, top next theses, and the human actions needed (sign-off, second account, approvals).

Argument (optional): a focus such as "authz on api.example.com" or "only money flows".
