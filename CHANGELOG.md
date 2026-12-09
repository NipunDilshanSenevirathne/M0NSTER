# Changelog

All notable changes to M0NSTER are recorded here. Versions follow semantic versioning.

## 2.0.0 (2026-12-10) — "Autopilot"

Unattended operation and a master operator console, for long multi-day test runs on systems you own.

### Autopilot (unattended mode)
- A top-bar Autopilot switch and an engaged banner. While on, the daemon auto-resolves the agents' approval requests so a long run never stalls waiting for a human.
- The security model is unchanged: the daemon (operator-side, holder of the audit key) is what seals each auto-approval, so a caged agent still cannot forge one. A self-engaged autopilot flag without a matching audit seal is ignored, exactly like an unsealed approval.
- **The scope lock, the guard's hard denials and the kill switch are never bypassed.** Out-of-scope hosts, cloud metadata, reverse shells and cage tampering are still refused, with autopilot on or off.
- Policy knobs: auto-approve up to a chosen risk ceiling, a grace period so a watching operator can still veto, optional notification on every auto-approval, an optional auto-disengage timer, and "kill switch also turns Autopilot off" (on by default).
- New autonomy level L5 (unattended) alongside L1–L4.

### Unattended campaign runner
- With autopilot + campaign on, the daemon drives a recon → hunt (ranked surface) → validate pipeline on its own, one mission at a time with a gap between them, and streams confirmed findings to the Console. The planner is a pure, unit-tested function; it only ever starts missions the operator could start by hand, and every mission is still gated by the cage.

### Operator console ("master chat")
- A new Console page. Paste anything a logged-in test account produces — a Cookie header, a copied `curl` command, a raw HTTP request, or JSON with a token — and it splits out the auth cookies and bearer, decodes JWTs (subject and expiry), keeps the auth cookies and drops tracking/consent cookies, then saves the session to the vault with one click. Cookies merge into an existing session of the same name.
- A live confirmed-findings strip and a direct operator command line (`autopilot on|off [hours]`, `campaign on|off`, `scope check`, `kill`/`release`, `hint`, `sessions`, `status`). It is operator authority, not a shell: it maps to the same actions the dashboard buttons use.
- A Chrome "Session Copier" companion extension ships alongside, for grabbing a session straight from the browser.

### Other
- Removed the `SubagentStart` hook registration (not a recognised Claude Code hook event on current CLIs).
- 79 tests (up from 57), including the autopilot seal/forgery model, the campaign planner, and the console analyzer and ingest, on Python 3.10–3.13.

## 1.0.0 (2026-11-30)

First release.

### The cage
- SHA-256 pinned scope lock with domain, wildcard, URL, path, port, IP and CIDR rules; deny always wins; human-only confirmation from a brief or a HackerOne scope CSV.
- Engagement daemon with a gate proxy (HTTP, CONNECT, SOCKS5) and agent API: per-hop redirect checks, DNS pinning, refusal of cloud metadata, unlisted private addresses and M0NSTER's own control plane, identification headers, a per-host rate governor with noise profiles and health halts, testing windows, kill switch and pause.
- OS sandbox integration through Claude Code (bubblewrap on Linux and WSL2, Seatbelt on macOS) with the gate as the sandbox proxy, or hook mode where no sandbox exists.
- PreToolUse guard for operator-only commands, cage files, secrets, reverse shells, destructive commands, proxy bypasses, out-of-scope targets and WebFetch to internal addresses or program domains.
- Optional TLS interception with a per-engagement CA.
- HMAC-chained audit log; approvals, operator notes and sign-offs only count when sealed.

### Proof
- 20 deterministic experiments with verdicts decided by code (CONFIRMED, DISPROVEN, UNRESOLVED, MAPPED), including the authorisation triad, browser-executed XSS, out-of-band SSRF, cache poisoning and deception, JWT and signed-descriptor tampering and races with read-back invariants.
- Byte-exact evidence store with hashed blobs, session-secret masking, replay, normalised diff, HAR export and import, and an evidence verifier.
- Closed-ground ledger with reopen candidates; 119-class noise gate; root-cause duplicate detection; a 13-check quality gate and sealed human sign-off.
- Reports for HackerOne, Bugcrowd, Intigriti, YesWeHack and a generic format; CVSS 3.1 and 4.0; SARIF; an engagement report with false-positive, coverage and model disclosure; OWASP APTS v0.1.0 Tier-1 self-assessment.

### Claude Code
- Plugin with 23 specialist agents, 36 skills, 11 hooks and an MCP server with 25 tools.
- Runs on the user's Claude Pro or Max login through the official CLI, with a subscription guard that strips API keys and provider switches from every session it starts.
- Headless missions over the stream-json control protocol, with live steering, interrupt, context and plan usage, approvals and live model switching; an embedded interactive Claude terminal.
- Model Studio: plan presets (Pro, Max 5x, Max 20x, Economy), per-role, per-agent and alias pins, exact versions, effort, fallbacks, parallelism, mission cap, live switching of running sessions, account model list and plan windows read from the CLI, and a plan-limit guard.

### Dashboard
- Local, token-protected dashboard in a Facebook-style professional layout: a white top bar with search, notifications, the kill switch and an operator menu, a left column of sections, a cage status strip, white cards on a soft grey page, the M0NSTER logo throughout, Inter type and Lucide icons. Light, dark and system displays; works on phones.
- Command center with the live tank drawn in the logo's colours (blue crosses into scope, red bounces off the lock), headline numbers, a mission composer, what is waiting for you, verdicts, the findings pipeline, running missions and the live log.
- Hunt and missions, approvals, evidence and repeater, verdicts, a findings board with quality gate and sign-off, closed ground, noise gate, scope lock, recon and the asset graph, Model Studio, agents and skills, knowledge, rules of engagement, audit and compliance, and an About page with the creator's links and the authorised-targets rule.
- Ctrl K search across pages, actions, findings, verdicts and recorded requests; in-app dialogs instead of browser prompts; keyboard reachable with visible focus; WCAG AA text contrast in both displays; no axe-core violations on any page.
- Printable HTML reports with real tables.

### Tooling
- `install.sh`, `m0n doctor`, recon through the gate with ProjectDiscovery tools or pure-Python fallbacks, `m0n run` for any tool inside the cage, notifications to Discord, Slack, Telegram, webhooks and email.
- 56 tests covering the scope lock, guard, audit chain, experiments, the daemon, the dashboard's front door and assets, report rendering and the MCP server, on Python 3.10 to 3.13.
