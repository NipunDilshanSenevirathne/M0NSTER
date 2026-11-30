---
name: browser-auth
description: Operating real-browser authentication for testing - capturing your own test accounts' sessions with a headed Playwright browser into the M0NSTER vault, storage-state import, session health checks, re-login. Load when sessions are missing or expired.
---
# Browser-based session capture (operator)

- `m0n session capture alice --login https://app/login --role user --tenant A` opens a **headed** Chromium. The human logs in (MFA included), the storage state is saved into the vault (0600), and the agent only ever sees the name.
- Import existing state: `m0n session import alice storage_state.json`.
- Header or bearer sessions: `m0n session add alice --bearer <token>` or `-H 'Cookie: ...'`.
- **Health check before every round:** run the positive control. If alice's own object no longer returns her marker, the session expired and the experiment is UNRESOLVED. Ask the operator to re-capture.
- Never ask for passwords in chat. Never script logins with real credentials. M0NSTER never stores the user's Claude credentials either.
