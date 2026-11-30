---
name: init
description: Set up a new M0NSTER engagement folder (workspace, cage settings, audit key, dashboard token, CLAUDE.md) and walk the operator through scope confirmation, sessions and Model Studio. Use when the user wants to start a new bug-bounty program or pentest engagement with M0NSTER.
---
# /m0nster:init

These steps are run by the **operator in their own terminal** (some are operator-only by design). Guide them, and don't try to run the operator-only ones yourself.

1. `m0n init <folder> --program "<name>" --platform hackerone|bugcrowd|intigriti|yeswehack --handle <username> --plan pro|max5|max20|economy`
2. `cd <folder>` and `m0n doctor`. Fix anything red. The OS sandbox on Linux/WSL2 needs `bubblewrap` and `socat`.
3. Save the program brief to `brief.md` (or export the scope CSV), then `m0n scope parse brief.md`. This produces a draft only.
4. The operator reviews `.m0nster/scope.review.md` against the live program page, then runs `m0n scope confirm`.
5. Sessions for two test accounts the operator owns: `m0n session capture alice --login https://app/login` (headed browser, the human logs in), or `m0n session add alice --bearer <token>`.
6. Optional: `m0n window set --start ... --end ... --tz ...`, `m0n autonomy L2`, `m0n profile balanced`, `m0n notify set --discord <webhook>`.
7. `m0n up && m0n ui` starts the daemon and dashboard. `m0n claude` launches Claude Code inside the cage on the user's own Claude plan. Accept the workspace-trust prompt once.
8. Then `/m0nster:hunt`.
