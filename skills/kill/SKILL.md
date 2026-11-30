---
name: kill
description: Emergency stop for the engagement - engage the kill switch (gate refuses all traffic, missions interrupted, state dump written) or pause/resume. Use when the user says stop, kill, halt or pause testing.
---
# /m0nster:kill

- Stop everything now: `m0n kill <reason>`. The gate refuses every request, running missions are interrupted and a state dump is written (`.m0nster/state/`). Anyone may *engage* the kill switch, including you, at any sign of harm: errors spiking, unexpected writes, scope doubt.
- Lift it: `m0n release`. Operator only.
- Pause and resume: `m0n pause <reason>` / `m0n resume` (resume is operator only).
- Per-host automatic halts (the health monitor): `m0n status` shows them. The operator clears them from the dashboard.
