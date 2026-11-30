---
name: ui
description: Open the M0NSTER dashboard (glass command center: live events, missions with live model switching, scope review, evidence, verdicts, findings kanban, approvals, Model Studio, audit). Use when the user asks for the dashboard or UI.
disable-model-invocation: true
---
# /m0nster:ui

The operator runs `m0n ui` (it starts the daemon if needed and opens `http://127.0.0.1:<port>/?t=<token>`). The token lives in `.m0nster/secrets/`, which you cannot read, so the operator opens it. For remote machines use an SSH tunnel: `ssh -L 8777:127.0.0.1:8777 host`. Do not bind the dashboard to 0.0.0.0.
