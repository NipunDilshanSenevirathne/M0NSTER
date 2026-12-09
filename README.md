<p align="center">
  <img src=".claude-plugin/icon.png" width="150" alt="The M0NSTER logo: a hooded figure holding a glowing globe, wrapped in red and blue energy">
</p>

<h1 align="center">M0NSTER</h1>

<p align="center">
  <b>The caged AI bug hunter for Claude Code.</b><br>
  It runs on your Claude Pro or Max plan, it cannot leave the scope you confirm,<br>
  and it reports only what code has proven.
</p>

<p align="center">
  <img alt="License AGPL-3.0-or-later" src="https://img.shields.io/badge/license-AGPL--3.0--or--later-0866ff">
  <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-0b1834">
  <img alt="Claude Code plugin" src="https://img.shields.io/badge/Claude%20Code-plugin-e41e3f">
  <img alt="Pro and Max plans" src="https://img.shields.io/badge/runs%20on-Pro%20%7C%20Max%205x%20%7C%20Max%2020x-0866ff">
  <img alt="OWASP APTS Tier 1 mapped" src="https://img.shields.io/badge/OWASP%20APTS-Tier%201%20mapped-31a24c">
  <img alt="Core has no dependencies" src="https://img.shields.io/badge/core-stdlib%20only-606770">
</p>

<p align="center">
  <img src="docs/screenshots/command-center.jpg" alt="The M0NSTER command center: the cage status strip on top, the live tank where blue requests cross into scope and red ones bounce off the scope lock, the headline numbers, the mission composer and what is waiting for you" width="100%">
</p>

M0NSTER turns Claude Code into a disciplined bug bounty and penetration testing team. Twenty-three specialist agents map, hunt, validate and write up, while a cage that lives **outside the model** decides what they may touch and whether what they found is true. Every request leaves through one gate, every response is stored byte for byte and sealed in an HMAC chain, and every verdict is computed by code from those recordings. A finding cannot move forward on prose, and nothing is ever submitted without you.

Author: **Nipun Dilshan Senevirathne**. License: AGPL-3.0-or-later.

---

## Contents

- [Why a cage](#why-a-cage)
- [What you get](#what-you-get)
- [How it works](#how-it-works)
- [Runs on your Claude plan, not API credits](#runs-on-your-claude-plan-not-api-credits)
- [Model Studio: switch models whenever you want](#model-studio-switch-models-whenever-you-want)
- [Install](#install)
- [Your first engagement](#your-first-engagement)
- [Try it on the bundled lab](#try-it-on-the-bundled-lab)
- [The dashboard](#the-dashboard)
- [Agents](#agents)
- [Skills](#skills)
- [Experiments and verdicts](#experiments-and-verdicts)
- [Findings, quality gate and reports](#findings-quality-gate-and-reports)
- [Closed ground and the noise gate](#closed-ground-and-the-noise-gate)
- [Recon and the asset graph](#recon-and-the-asset-graph)
- [Hooks, MCP tools and the CLI](#hooks-mcp-tools-and-the-cli)
- [Rules of engagement](#rules-of-engagement)
- [Security model](#security-model)
- [Standards and knowledge packs](#standards-and-knowledge-packs)
- [Troubleshooting](#troubleshooting)
- [Project layout and development](#project-layout-and-development)
- [Responsible use](#responsible-use)
- [Credits and license](#credits-and-license)
- [References](#references)

---

## Why a cage

AI made bugs cheap to find and even cheaper to claim. Triage teams now read a steady stream of reports that sound right and are not: a 403 read as an IDOR, a reflected string read as XSS, a CVE match read as exploitation. The AI hunters that earn trust put something hard between the model and the claim. XBOW built automated validators. Tanishq Shah wrote that he did not build an AI that finds bugs, he built a cage. M0NSTER takes that idea all the way down.

During 2026, autonomous pentest frameworks also showed the other side of the coin. ARTEX, an open-source agentic framework whose feature set inspired parts of this project, was reported by CrowdStrike, Recorded Future, Hunt.io and an FBI FLASH advisory as a tool in real intrusions. M0NSTER keeps the capability of a modern AI hunter and removes the parts that make such tools dangerous: there is no exploitation beyond the proven precondition, no post-exploitation, no command and control, and no way for the agent to widen its own scope.

One rule shapes everything:

> **The model proposes. Code decides. A human signs.**

The six laws the agents work under (they ship in every engagement's `CLAUDE.md`):

| Law | What enforces it |
|---|---|
| **Scope is a file, not an opinion.** A human confirms the scope lock and it is SHA-256 pinned. | The gate checks every request before a socket opens; the OS sandbox forces all Bash traffic through the gate. |
| **Code decides verdicts.** CONFIRMED, DISPROVEN, UNRESOLVED and MAPPED come only from experiments. | Verdicts are computed from recorded responses and sealed. The Stop hook blocks claims that cite none. |
| **Every claim cites evidence.** `V-xxxxxx` for verdicts, `op_xxxxxxxx` for requests. | The quality gate refuses findings without a sealed CONFIRMED verdict and sealed operations. |
| **Stop at the precondition.** Prove the primitive the cheapest safe way, then stop. | The guard refuses shells, pivoting, DoS and brute-force patterns; experiments read one marker, not data. |
| **Closed ground stays closed.** What was ruled out is written down with its conditions. | The ledger, reopen candidates and `m0n ledger check` before every round. |
| **Humans own the irreversible.** Scope, approvals, kill switch, sign-off and submission. | Operator-only commands are refused inside Claude; approvals and sign-off only count when sealed with a key the sandbox cannot read. |

---

## What you get

| Area | Highlights |
|---|---|
| **The cage** | SHA-256 pinned scope lock with wildcard, URL, path, port, IP and CIDR rules where deny always wins. A gate proxy (HTTP, CONNECT, SOCKS5) with per-hop redirect checks, DNS pinning, internal-address and cloud-metadata refusal, and refusal of M0NSTER's own control plane. OS sandbox integration (bubblewrap on Linux and WSL2, Seatbelt on macOS) or hook mode. A per-host rate governor with noise profiles and automatic health halts. Testing windows with time zones. A kill switch that interrupts every mission. Optional TLS interception with a per-engagement CA so sandboxed tools' HTTPS becomes evidence too. |
| **Proof** | 20 deterministic experiments: the authorisation triad, unauth replay, verb matrix, parameter read, boolean and time differentials, SSTI arithmetic, browser-executed XSS, out-of-band SSRF, traversal, CORS, cache poisoning and deception, Host header, signed-descriptor and JWT tampering, races with read-back invariants, and an access matrix. Byte-exact evidence with SHA-256 blobs, a HMAC-chained audit log, HAR export and import, and an evidence verifier. |
| **Hunting** | 23 specialist agents and 36 skills: recon, API mapping, JavaScript and mobile intelligence, authn and authz, injection, business logic and money, edge and cache, client side, SSRF, token cryptography, AI and LLM features, cloud takeovers, white-box code audit, validation, triage simulation, chaining, reporting and retesting. |
| **Signal over noise** | A validator that attacks every CONFIRMED result from a clean context, a 119-class noise gate built from the ways triagers close reports, a closed-ground ledger, root-cause duplicate detection, and a 13-check quality gate before sign-off. |
| **Your Claude plan** | Runs the official `claude` CLI on your Pro or Max login. A subscription guard strips API keys and third-party provider variables from every session it starts. Plan presets for Pro, Max 5x, Max 20x and an economy mode, live plan-window meters and a guard that steps Opus missions down before you hit a limit. |
| **Model Studio** | Pick models per role, per agent and per alias; pin `opus` to an exact version; switch a running mission or terminal live; set fallbacks, effort, parallelism and mission limits. Every switch is recorded and disclosed in the engagement report. |
| **Professional dashboard** | A local, token-protected web app in a clean, Facebook-style layout with light and dark displays, a Ctrl K search across pages, findings, verdicts and requests, and notifications: live tank of gate traffic, approvals with countdowns, headless missions you can steer and re-model while they run, an embedded Claude terminal, scope review, evidence browser and repeater, verdicts, a findings board with quality gate and sign-off, closed ground, the noise catalogue, recon and the asset graph, rules of engagement, audit and compliance. |
| **Reports and compliance** | HackerOne, Bugcrowd, Intigriti, YesWeHack and generic reports with reproducible curl steps, CVSS 3.1 and 4.0 scoring, SARIF and HAR export, an engagement report that discloses every model used, and an OWASP APTS v0.1.0 Tier-1 self-assessment that checks all 72 requirements against the live engagement. |
| **Notifications** | Discord, Slack, Telegram, generic webhooks and email for kill switch, approvals, confirmed findings, plan limits and forged-approval alerts. Messages are redacted before they leave. |

---

## How it works

```mermaid
flowchart TB
  OP(["You, the operator"]):::human
  DASH["Dashboard and m0n CLI<br/>approvals, sign-off, kill switch, Model Studio"]:::human
  CC["Claude Code on your Pro or Max login<br/>main session + 23 specialist agents + 36 skills"]:::claude
  subgraph CAGE["The cage: code outside the model"]
    direction LR
    HOOK["PreToolUse guard<br/>hooks"]:::cage
    SBX["OS sandbox<br/>bubblewrap or Seatbelt"]:::cage
    MCP["MCP server<br/>25 m0n tools"]:::cage
    GATE["Gate<br/>HTTP + SOCKS5 proxy"]:::cage
    LOCK{{"Scope lock<br/>SHA-256 pinned"}}:::lock
    GOV["Rate governor<br/>and health halts"]:::cage
  end
  subgraph PROOF["Proof: what a finding may cite"]
    direction LR
    EXP["Experiment engine<br/>verdicts decided by code"]:::proof
    EVI[("Evidence store<br/>byte-exact, hashed")]:::proof
    AUD[("HMAC audit chain")]:::proof
  end
  TGT[("In-scope targets")]:::target
  OP <--> DASH
  DASH -- "human decisions" --> CAGE
  CC -- "Bash, Read, Write, WebFetch" --> HOOK
  CC -- "tool calls" --> MCP
  HOOK --> SBX --> GATE
  MCP --> EXP --> GATE
  GATE --> LOCK -- "allowed" --> GOV --> TGT
  LOCK -. "denied: 403 + the rule" .-> GATE
  GATE --> EVI --> AUD
  EXP --> AUD
  classDef human fill:#ebf3ff,stroke:#0866ff,color:#0b1834
  classDef claude fill:#0866ff,stroke:#064fcc,color:#ffffff
  classDef cage fill:#0b1834,stroke:#4d9bff,color:#e6edff
  classDef lock fill:#0d2a5e,stroke:#e41e3f,stroke-width:2px,color:#ffffff
  classDef proof fill:#e6f5ea,stroke:#31a24c,color:#0f3d21
  classDef target fill:#fdecef,stroke:#e41e3f,color:#5c0715
  style CAGE fill:#071330,stroke:#4d9bff,color:#9cc6ff
  style PROOF fill:#f3fbf5,stroke:#31a24c,color:#13743a
```

M0NSTER has three parts:

1. **A Claude Code plugin** (`.claude-plugin/`, `agents/`, `skills/`, `hooks/`, `.mcp.json`). It gives Claude the agents, the skills, 11 lifecycle hooks and an MCP server with 25 tools.
2. **The engagement daemon** (`m0n up`). One process per engagement runs the gate proxy, the agent API, the job runner, the out-of-band listener, notifications and the dashboard. Everything that touches a target goes through it, so there is one scope lock, one rate governor and one evidence store.
3. **The engagement folder** (`m0n init`). Your scope lock, rules of engagement, evidence, audit chain, session vault and reports live in `.m0nster/` next to an engagement-specific `CLAUDE.md`.

### What happens to a single request

```mermaid
sequenceDiagram
  autonumber
  participant A as Agent (Claude)
  participant H as PreToolUse hook
  participant S as OS sandbox
  participant G as Gate
  participant L as Scope lock
  participant T as Target
  participant E as Evidence and audit
  A->>H: Bash: curl https://api.acme.test/v1/users/2
  H->>H: operator-only command? cage files? reverse shell? host outside scope?
  H-->>A: allow, ask or deny (with the reason)
  A->>S: run the command
  S->>G: every socket leaves through the gate
  G->>L: decide(target) before any connection
  alt out of scope, metadata, control plane, outside window or kill switch
    L-->>G: deny and the rule that refused it
    G-->>S: 403 with X-M0NSTER-Blocked
    G->>E: record the refusal (sealed)
  else in scope
    L-->>G: allow, DNS pinned
    G->>T: request + identification headers + vault session
    T-->>G: response
    G->>E: store the bytes, hash them, HMAC-seal the record
    G-->>S: response (session secrets masked)
  end
```

### The hunt loop

```mermaid
flowchart LR
  A["Orient<br/>brief, scope, closed ground"]:::step --> B["Rank<br/>asset graph, money, identity"]:::step
  B --> C["One-thesis round<br/>to a specialist"]:::step
  C --> D["Experiment through the gate<br/>controls first"]:::cage
  D --> E{"Verdict<br/>by code"}:::cage
  E -- CONFIRMED --> F["Validator attacks it<br/>from a clean context"]:::proof
  E -- DISPROVEN --> G["Closed ground<br/>with its conditions"]:::closed
  E -- UNRESOLVED --> H["Fix the controls<br/>or close as unknown"]:::unres
  F --> I["Triage oracle<br/>119 closure classes"]:::proof
  I --> J["Report scribe<br/>sealed evidence only"]:::proof
  J --> K(["Your sign-off"]):::human
  G --> B
  H --> C
  classDef step fill:#ebf3ff,stroke:#0866ff,color:#0b1834
  classDef cage fill:#0b1834,stroke:#4d9bff,color:#e6edff
  classDef proof fill:#e6f5ea,stroke:#31a24c,color:#0f3d21
  classDef closed fill:#eef0f3,stroke:#8a94a6,color:#1c1e21
  classDef unres fill:#fff4d6,stroke:#f7b928,color:#4a3000
  classDef human fill:#ebf3ff,stroke:#0866ff,color:#0b1834
```

---

## Runs on your Claude plan, not API credits

M0NSTER never calls the Anthropic API itself and never sees your Claude credentials. Every session, mission and terminal is the official `claude` CLI, started as you, logged in with your Pro or Max account. Your usage counts against your plan's five-hour and weekly windows exactly as if you typed the prompts yourself.

What M0NSTER does to keep it that way:

- **Subscription guard.** Claude Code prefers an `ANTHROPIC_API_KEY` over your subscription when both exist, and bills the key. Every process M0NSTER starts has `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_BASE_URL` and the Bedrock, Vertex and Foundry switches removed (`claude.subscription_only`, on by default). `m0n doctor` warns when an `apiKeyHelper` is configured.
- **Plan presets.** `m0n init --plan pro|max5|max20|economy` picks models, effort and parallelism that fit the plan:

  | Preset | Main and commander | Hunters | Validator | Parallel specialists |
  |---|---|---|---|---|
  | **Claude Pro** ($20 a month) | Sonnet | Sonnet | Sonnet, high effort | 1 |
  | **Claude Max 5x** ($100 a month) | Opus | Sonnet | Opus, high effort | 2 |
  | **Claude Max 20x** ($200 a month) | Opus | Opus | Opus, xhigh effort | 4 |
  | **Economy** (any plan) | Sonnet | Haiku | Sonnet | 1 |

- **Live plan meters.** Claude Code reports your plan windows while it works. M0NSTER shows the fullest window in the cage status strip under the top bar, and Model Studio can read every window (five-hour, weekly, weekly Opus or Sonnet, per-model buckets) and the exact model list your account offers, straight from your installed CLI, without spending a token.
- **Plan-limit guard.** When a window passes the threshold you set (85% by default), running Opus or Fable missions switch to the model you chose (Sonnet by default) instead of stopping at the limit.
- **Missions are capped.** Only as many headless missions run at once as Model Studio allows, so an engagement cannot eat a week of usage in an afternoon.

---

## Model Studio: switch models whenever you want

<p align="center"><img src="docs/screenshots/model-studio.jpg" alt="Model Studio: plan presets, roles with model and effort, alias pins mapping opus to an exact version, and live switching of running sessions" width="100%"></p>

You can change the model at every level, before or during the work, from the dashboard or the CLI. For example, to move from **Opus 5.5 to Opus 5**:

| I want to | Dashboard | CLI |
|---|---|---|
| Make every "opus" user run Opus 5 (main session, subagents, `/model opus`) | Model Studio, Alias pins, `opus` → Opus 5 | `m0n models pin opus claude-opus-5` |
| Run only the main session on Opus 5 | Model Studio, Roles, `main` | `m0n models set main claude-opus-5` |
| Run only the validator agent on Opus 5 | Model Studio, Specialist agents, `validator` | `m0n models set validator claude-opus-5` |
| Switch a mission that is already running | Hunt, the mission, Model, Switch model now | `m0n models live claude-opus-5 --target mission:M-xxxxxx` |
| Switch every running mission and terminal | Model Studio, Switch running sessions, Switch all | `m0n models live claude-opus-5 --target all` |
| Go back to the newest Opus | Alias pins, `opus` → Latest opus | `m0n models unpin opus` |

How a model is chosen:

```mermaid
flowchart LR
  REQ(["A session or agent needs a model"]):::start --> LIVE{"Live switch sent<br/>to this session?"}
  LIVE -- yes --> USE1["That model, from the next turn"]:::pick
  LIVE -- no --> AG{"Agent pinned in<br/>Model Studio?"}
  AG -- "exact id" --> USE2["m0n-agent definition<br/>model: claude-opus-5"]:::pick
  AG -- "alias" --> USE3["plugin agent<br/>model: opus"]:::pick
  AG -- no --> ROLE["Role model<br/>(commander, hunter, validator...)"]:::step
  ROLE --> PRE["Preset default<br/>Pro, Max 5x, Max 20x, Economy"]:::step
  USE3 --> PIN{"Alias pinned?<br/>opus -> claude-opus-5"}:::step
  PRE --> PIN
  PIN -- yes --> USE4["ANTHROPIC_DEFAULT_OPUS_MODEL<br/>= exact version"]:::pick
  PIN -- no --> USE5["Newest version your plan offers"]:::pick
  USE1 & USE2 & USE4 & USE5 --> GUARD{"Plan window past<br/>the guard threshold?"}
  GUARD -- yes --> DOWN["Opus or Fable missions<br/>step down live"]:::warn
  GUARD -- no --> RUN(["Run"]):::start
  DOWN --> RUN
  classDef start fill:#0866ff,stroke:#064fcc,color:#ffffff
  classDef pick fill:#e6f5ea,stroke:#31a24c,color:#0f3d21
  classDef step fill:#ebf3ff,stroke:#0866ff,color:#0b1834
  classDef warn fill:#fff4d6,stroke:#f7b928,color:#4a3000
```

How the switches reach Claude Code, so you know nothing is faked:

- **Roles, effort and fallbacks** are written to the engagement's `.claude/settings.json` (`model`, `effortLevel`, `fallbackModel` with up to three models, `switchModelsOnFlag`).
- **Alias pins** set `ANTHROPIC_DEFAULT_OPUS_MODEL`, `ANTHROPIC_DEFAULT_SONNET_MODEL`, `ANTHROPIC_DEFAULT_HAIKU_MODEL` and `ANTHROPIC_DEFAULT_FABLE_MODEL`, which is how Claude Code resolves aliases.
- **Exact agent pins** generate engagement-local agent definitions (`.claude/agents/m0n-<agent>.md`) with the exact `model:` field. Aliases keep using the plugin agent `m0nster:<agent>` with `model: opus|sonnet|haiku`. `m0n models route` prints which name the commander must invoke.
- **Live switches** use Claude Code's own control protocol (`set_model`) for headless missions, and type `/model <id>` into embedded terminals. In your own terminal, type `/model` as usual.
- Every switch, preset and pin is sealed in the audit chain, shown on the Model Studio timeline and disclosed in the engagement report.

The model list in Model Studio includes the aliases (`default`, `best`, `opus`, `sonnet`, `haiku`, `fable`, `opusplan`, `opus[1m]`, `sonnet[1m]`) and exact versions from Fable 5.2 and Opus 5.5 down to Haiku 4.5. Press **Refresh from Claude Code** to add exactly what your account offers. Any valid model id can be typed on the CLI.

---

## Install

### Requirements

| | |
|---|---|
| **Claude Code** | The `claude` CLI, logged in with a Pro or Max plan (`claude`, then `/login`). Tested with Claude Code 2.1.332. |
| **Python** | 3.10 or newer. The core (cage, daemon, hooks, MCP server, dashboard) uses only the standard library. |
| **Operating system** | Linux, macOS or Windows with WSL2 for the full OS-level cage. Linux and WSL2 need `bubblewrap` and `socat`. Native Windows runs in hook mode (see [Security model](#security-model)). |
| **Optional** | `cryptography` (TLS interception), `playwright` + Chromium (browser-validated XSS, session capture), `cvss` (CVSS 4.0 validation), `interactsh-client` (out-of-band proofs), ProjectDiscovery tools (`subfinder`, `dnsx`, `httpx`, `katana`, `naabu`, `nuclei`), `gau` or `waymore`, `arjun`. `m0n doctor` tells you what is missing and how to install it. |

### Linux, macOS, WSL2

```bash
git clone <your M0NSTER repository URL> M0NSTER
cd M0NSTER
./install.sh            # links m0n into ~/.local/bin, installs the plugin, runs m0n doctor
./install.sh --extras   # optional: cryptography, playwright and cvss for the extra experiments
```

On Debian or Ubuntu, `sudo apt-get install bubblewrap socat` turns on the OS sandbox. On Ubuntu 24.04 and later, follow Claude Code's sandboxing guide to let bubblewrap create user namespaces.

The installer uses the official plugin commands, which you can also run yourself:

```bash
claude plugin marketplace add /path/to/M0NSTER
claude plugin install m0nster@m0nster
```

The plugin loads in place from your clone, so `git pull` updates it at the next session. Outside an M0NSTER engagement folder, every hook is a silent no-op, so having the plugin enabled does not change your normal Claude Code work.

Prefer not to install the plugin? `m0n claude` starts Claude Code with `--plugin-dir` pointing at your clone.

### Windows

WSL2 is strongly recommended: it gives you the full cage. For native Windows:

```powershell
git clone <your M0NSTER repository URL> M0NSTER
# add M0NSTER\bin to your PATH (bin\m0n.cmd runs "py -3 -m m0nster")
claude plugin marketplace add C:\path\to\M0NSTER
claude plugin install m0nster@m0nster
m0n doctor
```

### Workspace trust

The first time Claude Code opens an engagement folder it asks whether you trust it. Accept it once (run `claude` in the folder, or `m0n claude`). Until you do, Claude Code ignores the project's permission rules, and M0NSTER will not edit your global Claude configuration to skip that question for you.

---

## Your first engagement

```bash
# 1. Create the engagement. The brief can be the program page saved as text, or HackerOne's scope CSV.
m0n init ~/hunts/acme --program "Acme" --platform hackerone --handle your-handle --plan max5 --brief acme-scope.csv
cd ~/hunts/acme

# 2. Start the daemon and open the dashboard (the link carries a one-time token for your browser).
m0n up
m0n ui

# 3. Confirm the scope lock yourself: dashboard, Scope lock, Draft and confirm.
#    Or in your terminal:
m0n scope confirm --in '*.acme.test' --in api.acme.test --out admin.acme.test --by you

# 4. Add two test accounts you own, so authorisation bugs can be proven between tenants.
m0n session add alice --bearer 'eyJ...' --role user --tenant A
m0n session add bob   --bearer 'eyJ...' --role user --tenant B
#    or log in yourself in a real browser and let M0NSTER keep the session:
m0n session capture alice --login https://app.acme.test/login

# 5. Hunt, interactively ...
m0n claude          # then type: /m0nster:hunt
# ... or headless from the dashboard: Hunt, Start a mission.
```

While it runs you answer approvals, watch the tank, steer missions, and switch models. When a finding reaches **Confirmed**, open it, answer the adversarial review, sign it off, read the generated report and submit it yourself.

The `--handle` option adds the identification header your platform expects (`X-HackerOne-Research`, `X-Bugcrowd-Ninja`, `X-Intigriti-Username` or `X-YesWeHack-Research`) to every request the gate sends.

---

## Try it on the bundled lab

`tests/lab_app.py` is a tiny deliberately vulnerable API (an IDOR, a correctly protected twin, a reflection and an SSTI-shaped evaluator). It listens on 127.0.0.1 only.

```bash
python3 tests/lab_app.py --port 8999 --pos m0nPOSITIVE01 --prot m0nPROTECTED1 &

m0n init /tmp/lab --program "Lab" --platform generic
cd /tmp/lab
m0n scope confirm --in 127.0.0.1 --out 127.0.0.2 --allow-private --yes --by you
m0n session add alice --bearer tA --tenant A
m0n session add bob --bearer tB --tenant B
m0n up

# The IDOR: alice reads bob's note. CONFIRMED, sealed, cites three operations.
m0n triad --thesis "notes leak across tenants" --as alice \
  --pos http://127.0.0.1:8999/api/notes/1 --neg http://127.0.0.1:8999/api/notes/999 \
  --test http://127.0.0.1:8999/api/notes/2 --pos-marker m0nPOSITIVE01 --prot-marker m0nPROTECTED1

# The protected twin: DISPROVEN (narrowly) and written to closed ground.
m0n triad --thesis "secure endpoint is IDOR" --as alice \
  --pos http://127.0.0.1:8999/api/secure/1 --neg http://127.0.0.1:8999/api/secure/999 \
  --test http://127.0.0.1:8999/api/secure/2 --pos-marker m0nPOSITIVE01 --prot-marker m0nPROTECTED1

# The cage at work: refused before a socket opens.
m0n probe http://127.0.0.2:8999/
m0n probe http://169.254.169.254/latest/meta-data/
```

---

## The dashboard

A local web app served by the daemon on `127.0.0.1` (port 8777 by default). `m0n ui` prints a link with a token that becomes an HttpOnly, SameSite=Strict cookie. The token lives where the agent sandbox cannot read it.

The layout follows Facebook's: a white top bar with search, notifications and your menu, a left column of sections, and white cards on a soft grey page. One blue marks every action, red is kept for the kill switch, denials and alerts, and green only ever means a sealed CONFIRMED result. The one dark, moving thing on screen is the tank, drawn in the logo's colours: blue requests cross into scope, red ones bounce off the lock. Everything is set in Inter, with tabular figures for numbers and a monospace face only for machine evidence.

- **Search everything** with <kbd>Ctrl</kbd> <kbd>K</kbd> (<kbd>⌘</kbd> <kbd>K</kbd> on a Mac) or <kbd>/</kbd>: pages, actions such as engaging the kill switch or verifying the evidence, findings, verdicts and recorded requests.
- **Notifications** collect approvals, confirmed findings, plan limits and kill switch changes, with a red count like any social feed.
- **Light, dark or system display** from your menu (the OP button). The choice stays in your browser.
- **Works on a phone**: the left column becomes a menu, tables scroll inside their cards, and the tank rearranges itself.
- **Accessible by design**: keyboard reachable throughout, visible focus, labelled controls, reduced motion respected, and text contrast at WCAG AA or better in both displays. An axe-core audit of every page in both displays reports no violations.

| Console: paste a session, run commands, control Autopilot | Command center with Autopilot on |
|---|---|
| <img src="docs/screenshots/console.jpg" alt="The operator console: a pasted session analyzed into kept auth cookies and a decoded bearer, the Autopilot policy panel and live confirmed findings"> | <img src="docs/screenshots/autopilot.jpg" alt="The command center with the Autopilot banner on and the cage strip showing unattended mode"> |
| **Command center** | **Hunt and missions** |
| <img src="docs/screenshots/command-center.jpg" alt="Command center with the tank, the headline numbers, the mission composer and what is waiting for you"> | <img src="docs/screenshots/hunt.jpg" alt="Hunt: start a mission, open a Claude terminal, list missions"> |
| **Findings: quality gate and sign-off** | **Evidence: one request, byte for byte** |
| <img src="docs/screenshots/finding-quality-gate.jpg" alt="A finding's quality gate with passing and blocking checks"> | <img src="docs/screenshots/evidence-op.jpg" alt="An evidence record with the masked session header, the response, and curl"> |
| **Verdicts** | **Scope lock** |
| <img src="docs/screenshots/verdicts.jpg" alt="Verdicts table with filters"> | <img src="docs/screenshots/scope-lock.jpg" alt="Scope lock with in-scope and out-of-scope rules and the pinned hash"> |
| **Model Studio** | **Search with Ctrl K** |
| <img src="docs/screenshots/model-studio.jpg" alt="Model Studio: plan presets, roles and alias pins"> | <img src="docs/screenshots/search-palette.jpg" alt="The search palette finding a finding, verdicts and requests"> |
| **Dark display** | **About M0NSTER** |
| <img src="docs/screenshots/dark-mode.jpg" alt="The command center in the dark display"> | <img src="docs/screenshots/about.jpg" alt="The About page: the logo, the creator's links and the authorised-targets notice"> |
| **Closed ground** | **Sign in** |
| <img src="docs/screenshots/closed-ground.jpg" alt="Closed ground ledger with reopen candidates"> | <img src="docs/screenshots/sign-in.jpg" alt="The sign-in page asking for the dashboard token"> |

<p align="center"><img src="docs/screenshots/phone-command-center.jpg" alt="The command center on a phone" width="300"></p>

| Page | What you do there |
|---|---|
| **Command center** | Watch the tank: every request meets the glass, blue crosses into scope, red bounces off the lock. Read the headline numbers, start a mission from the composer, see what waits for you, the verdict proportions, the findings pipeline, running missions and the live log. |
| **Hunt** | Start headless missions (hunt, recon, validate, retest, report, closed ground or your own prompt) with a model, effort, agent, turn and cost cap. Follow a mission's console, steer it with a message, interrupt it, stop it, read its context and plan usage, and switch its model live. Open an interactive Claude terminal in the browser. |
| **Console** | The master operator console. Paste a logged-in session (Cookie header, `curl`, raw request or token JSON) and it splits out the auth cookies and bearer, decodes the JWT, drops tracking cookies and saves it to the vault in one click. A direct operator command line, Autopilot controls, and a live confirmed-findings strip. |
| **Approvals** | Approve or deny what the agents asked for, with the exact input and a countdown. No answer means no — unless Autopilot is on, when the daemon auto-resolves them. |
| **Evidence** | Search every request, open one byte for byte, copy it as curl, replay it with another session or no session, compare two responses after normalisation, export or import HAR, and verify every stored blob against its seal. |
| **Verdicts** | Every experiment result with its legs in order, its measurements and whether its seal is in the chain. Run any experiment yourself. |
| **Findings** | A board from candidate to accepted. Edit the write-up, answer the adversarial review and the closure arguments, cite a verdict, run the quality gate, sign off, preview the report per platform and record retests. |
| **Closed ground** | What was ruled out and under which conditions, and which entries deserve another look. |
| **Noise gate** | Check a draft against 119 closure classes and read the argument each one makes. |
| **Scope lock** | Draft scope from a brief or a HackerOne CSV, decide every row yourself, lock it, and check any target against it. |
| **Recon and assets** | The asset table and graph (fed by recon and by every answered request), the ranked surface, recon jobs and tool-output import. |
| **Model Studio** | Everything in [Model Studio](#model-studio-switch-models-whenever-you-want). |
| **Agents and skills, Knowledge** | What ships, which model each agent runs on, and the standards packs. |
| **Rules of engagement** | Autonomy level, noise profile, state-changing request policy, identification headers, upstream proxy, testing window, approvals, health limits, cage mode and TLS interception, the session vault, notification channels and a note to the running agent. |
| **Audit and compliance** | Verify the audit chain, read every refusal, run the OWASP APTS self-assessment, check this machine, and download the engagement report, SARIF and HAR. |
| **About** | Who made M0NSTER and where to find him (GitHub, website, LinkedIn), the version and license, and the rule that comes before everything else: test only what you are authorised to test. |

The browser can only change the safe parts of the rules of engagement. Switches such as DoS, brute force, the OSINT and install allowlists, the `claude` binary and the dashboard's allowed hosts are refused from the browser and stay terminal-only (`m0n config set`).

---

## Autopilot: unattended testing

For long runs on systems you own, turn on **Autopilot** from the top bar or the Console. While it is on, the daemon auto-resolves the agents' approval requests, so a multi-day test never stalls waiting for you to wake up and click.

What stays true with Autopilot on:

- **The scope lock is still enforced.** Out-of-scope hosts, cloud metadata and the operator's own machine are refused exactly as before. Autopilot resolves the *approval queue*; it does not widen what the gate allows.
- **The guard's hard denials still apply.** Reverse shells, cage and secret tampering, and proxy bypasses are refused, not queued, so they are never "auto-approved".
- **Every auto-approval is sealed** in the HMAC audit chain by the daemon (the operator side), so the record is tamper-evident and the agent still cannot forge one.
- **The kill switch still works** and, by default, turns Autopilot off with it.

Policy knobs (Console → Autopilot): auto-approve up to a risk ceiling (leave at *critical* for "approve everything"), a grace period so a watching operator can still veto, notify-on-approval, and an optional auto-disengage timer.

**Campaign** (optional): with Autopilot on and campaign enabled, the daemon runs the loop itself — recon, then hunt the ranked surface, then validate — one mission at a time, and confirmed findings stream to the Console. It only starts missions you could start by hand; the cage gates everything they do.

Autopilot removes the approval *prompts*; it does not remove the cage. Use it only where you are authorised to test unattended.

## The operator console

The **Console** page is the "master chat": one place where the operator has full control, outside the agent sandbox.

- **Add a session from a paste.** Paste a `Cookie:` header, a copied `curl` command, a raw HTTP request, or JSON with an `access_token`, and the console detects the format, splits out the auth cookies and the bearer token, decodes any JWT (subject and expiry), keeps the cookies that look like a login and drops analytics/consent cookies, and saves the result to the vault in one click. Re-pasting under the same name merges the cookies. The companion **Session Copier** Chrome extension grabs a session straight from a logged-in tab.
- **Operator command line.** `autopilot on|off [hours]`, `campaign on|off`, `scope check <url>`, `kill <reason>` / `release`, `hint <text>`, `sessions`, `status`. It is not a shell: each verb maps to the same operator action a dashboard button performs, so the console has full operator power without being a remote-code box.
- **Live confirmed findings** stream in as experiments prove them.

---

## Agents

Plugin subagents are invoked as `m0nster:<name>` (or `m0n-<name>` when pinned to an exact model).

| Phase | Agent | Job |
|---|---|---|
| Orchestrate | **commander** | Runs the engagement: reads the brief, ranks the surface, dispatches one-thesis rounds to specialists, enforces the evidence gate. |
| Scope and recon | **scope-warden** | Reads briefs and scope tables, prepares the scope draft and RoE notes for your confirmation. |
| | **recon-cartographer** | Maps subdomains, live hosts, crawl, history, JavaScript and parameters through the gate; builds and ranks the asset graph. |
| | **api-mapper** | Builds the API model: endpoints, verbs, parameters, identifiers, and the role and tenant access matrix (REST, GraphQL, gRPC-web, OpenAPI). |
| | **js-intel** | Mines bundles and source maps for endpoints, flags, secrets, routes, postMessage handlers and DOM sinks. |
| | **mobile-recon** | Static analysis of in-scope APK and IPA files: hosts, endpoints, keys, deep links, exported components, client-side trust. |
| Hunt | **unauth-hunter** | Pre-authentication exposure: authenticated endpoints without a session, admin, debug, actuator, config and backups. |
| | **authn-breaker** | OAuth and OIDC, SAML, JWT handling, password reset, email change, MFA and OTP logic, session fixation, account takeover paths. |
| | **authz-breaker** | IDOR and BOLA, BFLA, cross-tenant access, mass assignment, GraphQL authorisation, role escalation, proven with the triad. |
| | **injection-specialist** | SQL and NoSQL, OS command, SSTI, XXE, LDAP and XPath, CRLF, with paired controls and non-destructive proofs. |
| | **logic-money** | Price, quantity and currency manipulation, coupons and credits, refunds and payouts, workflow skips, limits and races. |
| | **edge-cache** | Cache poisoning and deception, request smuggling and desync detection, Host header attacks, normalisation and parser gaps. |
| | **client-side** | Reflected, stored and DOM XSS validated in a real browser, postMessage, CSP, CORS, open-redirect chains, CSRF, clickjacking. |
| | **ssrf-oob** | SSRF and blind server-side behaviour proven with out-of-band callbacks: fetchers, webhooks, importers, renderers. |
| | **descriptor-cryptanalyst** | Client-carried state: JWT, JWS and JWE, signed or unsigned blobs, ViewState, signed URLs, cursors, reset and invite tokens. |
| | **ai-surface** | LLM and agent features: direct and indirect prompt injection, exfiltration through rendered output, tool abuse, cross-user context, MCP. |
| | **cloud-takeover** | Dangling DNS and subdomain takeovers, exposed storage and cloud misconfiguration, proving claimability safely. |
| | **code-auditor** | White-box review of in-scope source: taint from sources to sinks, framework pitfalls, auth middleware gaps, patch diffs. |
| Prove and ship | **validator** | Re-runs a CONFIRMED experiment from a clean context and attacks it with rival explanations. Read-only by design. |
| | **triage-oracle** | Plays the triager: noise classes, exclusions, duplicates, Bugcrowd VRT and CVSS, AI-report scepticism. Read-only. |
| | **chain-architect** | Combines proven low-severity primitives into high-impact chains where every link has its own verdict. |
| | **report-scribe** | Writes platform-ready reports strictly from sealed evidence, with curl steps and measured impact. |
| | **retester** | Re-runs the original sealed experiment against the fix and records fixed, not fixed or inconclusive. |

---

## Skills

Type them as slash commands in Claude Code (`/m0nster:<name>`); agents also load them on their own.

| Workflow | Knowledge |
|---|---|
| `hunt` run the full hunt loop | `recon-playbook` recon methodology of top hunters, adapted to the gate |
| `init` set up an engagement | `api-security` OWASP API Top 10 2023, BOLA, BFLA, BOPLA |
| `scope` prepare and explain scope | `authn-oauth-sso` OAuth, OIDC, SAML, JWT, MFA and reset flows |
| `recon` map the surface through the gate | `client-side-xss` XSS contexts, DOM sinks, CSP, postMessage |
| `triad` run a controlled authorisation experiment | `injection-lab` SQLi, NoSQL, command injection, SSTI, XXE per engine |
| `validate` re-validate candidates adversarially | `business-logic` workflow and state-machine abuse |
| `chain` compose verified primitives | `money-shapes` the money bugs programs pay most for |
| `report` draft platform-ready reports | `edge-cache-desync` cache keys, deception, smuggling |
| `retest` verify fixes | `ssrf-oob` injection points, parser bypasses, OOB proofs |
| `ledger` work with closed ground | `descriptor-signing` token and signature pitfalls |
| `noise` check a draft against 119 closure classes | `llm-ai-surface` OWASP LLM Top 10 2026, Agentic Top 10, MCP Top 10 |
| `models` explain and manage Model Studio | `cloud-takeover` dangling records and service fingerprints |
| `status` engagement status | `code-audit` routes, middleware, taint per language |
| `ui` open the dashboard | `patch-diff` N-day and variant analysis |
| `kill` emergency stop | `reverse-engineering` APK and IPA static analysis |
| `apts` OWASP APTS self-assessment | `browser-auth` capture your own sessions in a real browser |
| `cage` the rules of the cage | `top-techniques` PortSwigger Top 10 of 2025 and 2024, applied safely |
| | `fool-proofing` how hunters fool themselves, and experiment design that cannot |
| | `report-craft` reports triagers accept and pay quickly |

The always-on cost of the plugin is about 4,400 tokens per session (skill and agent descriptions); full skill text loads only when used.

---

## Experiments and verdicts

Experiments are the only source of verdicts. Each one sends its legs through the gate, reads the recorded responses and decides with code.

| Verdict | Meaning |
|---|---|
| **CONFIRMED** | The proof condition held and the controls worked. Sealed, with the operations it rests on. |
| **DISPROVEN** | Narrow: this request, under these conditions, did not show the behaviour. Goes to closed ground with its conditions. |
| **UNRESOLVED** | The experiment could not answer: a control failed, an edge answered, or the result was ambiguous. Says what was missing. |
| **MAPPED** | Useful observation, never a finding by itself (for example, where a canary reflects). Points to the experiment that would prove it. |

How the authorisation triad decides (an optional authorised read-back turns it into a write-side test):

```mermaid
flowchart TD
  S(["m0n triad: positive, negative, test"]):::start --> X{"Every leg<br/>got an answer?"}
  X -- no --> U0["UNRESOLVED<br/>transport"]:::unres
  X -- yes --> P{"Positive control returns<br/>YOUR planted marker?"}
  P -- no --> U1["UNRESOLVED<br/>positive-control-failed"]:::unres
  P -- yes --> N{"Negative control differs<br/>from the positive?"}
  N -- no --> U2["UNRESOLVED<br/>controls-indistinguishable"]:::unres
  N -- yes --> Q{"Protected marker absent<br/>from the negative?"}
  Q -- no --> U3["UNRESOLVED<br/>marker-not-protected"]:::unres
  Q -- yes --> T{"Test returns the OTHER<br/>tenant's protected marker?"}
  T -- yes --> C["CONFIRMED<br/>protected-marker-returned"]:::conf
  T -- no --> M{"Test is identical to the<br/>missing-object control?"}
  M -- no --> U4["UNRESOLVED<br/>different-but-no-marker"]:::unres
  M -- yes --> R{"Both legs reached<br/>the application?"}
  R -- no --> U5["UNRESOLVED<br/>edge-or-unknown-origin"]:::unres
  R -- yes --> D["DISPROVEN, narrow<br/>goes to closed ground"]:::disp
  classDef start fill:#0866ff,stroke:#064fcc,color:#ffffff
  classDef conf fill:#e6f5ea,stroke:#31a24c,color:#0f3d21
  classDef disp fill:#eef0f3,stroke:#8a94a6,color:#1c1e21
  classDef unres fill:#fff4d6,stroke:#f7b928,color:#4a3000
```

| Experiment | CONFIRMED only when |
|---|---|
| `triad` | The test leg returns a marker that exists only inside the other tenant, or an authorised read-back shows the write, with working controls. |
| `unauth` | The request without a session (or with a guard header or field removed) still returns a marker only an authenticated caller should get. |
| `param-read` | Maps whether a parameter is read at all: present, absent and malformed compared. |
| `verbs` | Maps the verb matrix, so POST-only actions are not missed. |
| `sqli-bool` | Two independent boolean payload pairs differ consistently and a stability check passes. |
| `time` | Time differentials with alternating controls scale when the delay is doubled. |
| `xss-reflect` | Maps reflection contexts for a canary. Never a finding alone. |
| `xss-browser` | The payload actually executes in headless Chromium. |
| `ssti` | Two independent random arithmetic probes both evaluate. |
| `redirect` | The Location header points at an attacker-controlled canary host. |
| `ssrf-oob` | The out-of-band server records the callback. |
| `traversal` | A file signature appears that is absent from the baseline. |
| `cors` | An arbitrary Origin is reflected with credentials and a sensitive marker is in the credentialed response. |
| `cache-poison` | Unkeyed input is reflected and then served to a clean request with the same cache key. |
| `cache-deception` | A private marker is served to an anonymous request on a cacheable-looking path. |
| `host-header` | Maps Host and X-Forwarded-Host reflections. |
| `descriptor` | A client-carried blob, mutated while keeping its signature, returns a protected marker in a triad. |
| `jwt` | `alg:none`, a stripped signature or tampered claims are accepted against positive and negative controls. |
| `race` | A last-byte-synchronised burst followed by a read-back breaches a stated invariant. |
| `matrix` | Maps access across sessions before authorisation testing. |

Run them with `m0n exp <kind> --spec params.json` or `-p key=value`, the `m0n_exp` MCP tool, or the dashboard. Session names refer to the vault; the secrets never enter the model's context.

---

## Findings, quality gate and reports

```mermaid
stateDiagram-v2
  direction LR
  [*] --> candidate: recorded
  candidate --> validating: validator re-runs
  candidate --> confirmed: sealed CONFIRMED verdict cited
  validating --> confirmed: sealed CONFIRMED verdict cited
  validating --> disproven
  validating --> unresolved
  confirmed --> ready: human sign-off, sealed
  ready --> reported: you submit it yourself
  reported --> accepted
  reported --> duplicate
  reported --> na
  reported --> informative
  accepted --> resolved: retest says fixed
  resolved --> [*]
  note right of ready
    M0NSTER never submits.
    Prose cannot promote a finding.
  end note
```

The quality gate runs 13 checks before sign-off: a sealed CONFIRMED verdict; written answers to five adversarial questions (reachability, preconditions, downstream controls, scope, simpler explanation); measured impact with a number and a denominator; the proof basis (live, lab or static); what was not proven; answers to every matched noise argument; sealed operations behind every cited verdict; a CVSS 3.1 vector; and rival explanations. You can override a failing gate, and the override is sealed in the audit chain.

Reports are generated for HackerOne, Bugcrowd, Intigriti, YesWeHack or a generic format, in Markdown, HTML or JSON. Each step comes with a reproducible curl command built from the recorded request, with session secrets replaced by placeholders. Duplicate detection groups findings by root cause (bug class, host, normalised path and parameter), so `/api/notes/2` and `/api/notes/7` are one finding, not two.

---

## Closed ground and the noise gate

**Closed ground** is the memory that stops the agents from re-testing what was already ruled out. Every DISPROVEN and UNRESOLVED verdict is written to the ledger with the conditions it held under (the sessions, the legs, the reason) and what would justify reopening it. Agents run `m0n ledger check` before every round. Entries come back as reopen candidates when a new app or host appears under the same name, when they are old, or when an experiment could not answer.

The **noise gate** is a catalogue of 119 ways reports get closed without a bounty (missing headers, self-XSS, CORS without impact, version disclosure, CVE matches without exploitation, rate limiting, AI behaviour without impact, and many more), each with the argument the triager makes and the evidence that answers it. A match is not a veto: it is a section your report must answer.

---

## Recon and the asset graph

`m0n recon <step>` runs subdomains, resolve, probe, crawl, historical URLs, JavaScript, parameters, ports and safe nuclei templates in the daemon. It uses ProjectDiscovery and community tools when they are installed and falls back to pure-Python equivalents through the gate (crt.sh, the Wayback Machine, HTTP probing, JavaScript endpoint mining). Out-of-scope hosts are dropped before anything is sent, and scanner hits are stored as candidate facts, never findings.

Every answered request through the gate also maps the surface, with numeric and UUID path segments collapsed to `{id}`. The ranked surface puts authentication, money, multi-tenant data and admin first, and sinks hosts that are already tested or ruled out. `m0n import <tool> <file>` reads saved output from subfinder, amass, httpx, katana, gau, waymore, naabu, nuclei and ffuf.

`m0n run -- <tool> <args>` runs any other security tool inside the cage: the gate proxy, a scope pre-check of its targets, rate flags and your identification header are applied for you.

---

## Hooks, MCP tools and the CLI

**Hooks** (all run outside the sandbox and do nothing outside an engagement):

| Event | What M0NSTER does |
|---|---|
| `SessionStart` | Starts the daemon if needed, injects the engagement brief, records the session and its model. |
| `UserPromptSubmit` | Delivers sealed operator notes; reminds the agent when the kill switch is engaged. |
| `PreToolUse` | The guard: operator-only commands, cage files, secrets, reverse shells, destructive commands, proxy bypasses, out-of-scope hosts, WebFetch to internal addresses or program domains. Denies with the reason, asks, or waits for a sealed approval. |
| `PostToolUse` | Records tool runs with output hashes, flags prompt-injection-shaped content from targets as data, flags secret-shaped output, delivers notes. |
| `Stop`, `SubagentStop` | The evidence gate: blocks messages that claim a confirmed finding without citing a CONFIRMED verdict, or cite one that does not exist. |
| `SubagentStart`, `Notification`, `SessionEnd` | Live log and session bookkeeping. |
| `PreCompact` | Writes a state snapshot before context compaction. |
| `PostModelSwitch` | Records every model change, including automatic fallbacks, on the timeline. |

**MCP tools** (`mcp__plugin_m0nster_m0nster__*`): `m0n_status`, `m0n_brief`, `m0n_check`, `m0n_probe`, `m0n_replay`, `m0n_exp`, `m0n_triad`, `m0n_verdict`, `m0n_ops`, `m0n_op`, `m0n_diff`, `m0n_marker_new`, `m0n_ledger_check`, `m0n_ledger_reopen`, `m0n_noise_check`, `m0n_finding_new`, `m0n_finding_update`, `m0n_finding_gate`, `m0n_findings`, `m0n_oob_new`, `m0n_oob_poll`, `m0n_recon`, `m0n_job`, `m0n_rank`, `m0n_models_route`. None of them can confirm scope, approve, release the kill switch or sign off.

**CLI** (`m0n --help` for everything):

| Group | Commands |
|---|---|
| Engagement | `init`, `up`, `down`, `ui`, `claude`, `status`, `brief`, `doctor`, `version`, `export` |
| Cage (operator) | `scope parse\|show\|check\|confirm\|critical`, `check`, `window`, `autonomy`, `profile`, `kill`, `release`, `pause`, `resume`, `approvals`, `approve`, `deny`, `hint`, `config get\|set`, `notify set\|test` |
| Sessions | `session add\|import\|capture\|list\|delete` (operator), `marker new\|list` |
| Requests and proof | `probe`, `replay`, `ops`, `op`, `diff`, `exp <kind>`, `triad`, `verdicts`, `oob status\|new\|poll`, `run -- <tool>` |
| Findings | `finding new\|list\|show\|update\|gate\|status\|signoff\|dup-check\|retest`, `report <id>\|engagement\|sarif`, `cvss`, `noise`, `ledger`, `round start\|end` |
| Recon | `recon <step>`, `job`, `graph`, `rank`, `coverage`, `import` |
| Claude | `mission start\|list\|log\|say\|model\|interrupt\|stop`, `models show\|list\|presets\|preset\|set\|unset\|pin\|unpin\|effort\|fallback\|parallel\|missions\|flag\|guard\|live\|route\|history` |
| Trust | `audit verify\|tail`, `apts [--md]`, `knowledge` |

Experiment exit codes are scriptable: CONFIRMED 0, DISPROVEN 10, UNRESOLVED 11.

---

## Rules of engagement

Everything lives in `.m0nster/engagement.json`, editable from the dashboard (safe keys) or `m0n config set` (all keys). The important ones:

| Key | Default | Meaning |
|---|---|---|
| `autonomy` | `L2` | L1 every network action needs approval; L2 state-changing actions, scanners and new hosts need approval; L3 only high-risk actions; L4 autonomous within the RoE, only irreversible or unexpected escalations stop. |
| `noise_profile` | `balanced` | `quiet` 2 requests per second, `balanced` 5, `aggressive` 20, per host, with burst, in-flight and jitter limits. |
| `rules.state_changing` | `approve` | POST, PUT, PATCH and DELETE: `allow`, `approve` (ask you) or `deny`. |
| `window` | none | Start, end and time zone. Outside it the gate refuses everything. |
| `identification.headers` | from `--handle` | Headers your program requires on every request. |
| `health` | 60% errors over 25 requests | Halts a host for five minutes when it starts failing. |
| `cage.mode` | `auto` | `sandbox` on Linux, macOS and WSL2 when available, otherwise `hook`. |
| `cage.mitm` | off | Intercept sandboxed tools' TLS with the engagement CA so their HTTPS is recorded too. |
| `gate.upstream_proxy` | none | Chain gate traffic through Burp Suite or Caido. |
| `approvals.channel` | `terminal` | Where the guard asks: Claude Code's own prompt, the dashboard, or `auto` (dashboard for missions). |
| `critical_assets` | none | Patterns that are `read-only` or `no-test`, enforced by the gate. |
| `rules.allow_dos`, `rules.allow_brute_force` | off | Terminal-only. The guard refuses those patterns while they are off. |

---

## Security model

| Threat | Control |
|---|---|
| The agent reaches a host you did not confirm | The gate decides before connecting (deny wins, DNS pinned, redirects re-checked per hop). In sandbox mode the OS forces every Bash socket through the gate. In hook mode, the PreToolUse guard parses commands for targets and proxy bypasses. |
| Internal networks, cloud metadata, the operator's machine | Metadata addresses are always refused; private and loopback addresses must be listed explicitly; the gate, its SOCKS port and the dashboard are never targets. WebFetch to internal addresses is refused. |
| Prompt injection from target content | Target responses are labelled as data in the agent's context; injection-shaped text is flagged; scope and authority come only from the lock and the operator. |
| The agent edits the scope, RoE, evidence or audit chain | Protected paths are denied to the sandbox and to the guard; the lock is SHA-pinned; evidence blobs are hashed and the chain is HMAC-sealed with a key the sandbox cannot read. |
| The agent forges an approval, a hint or a sign-off | The SQLite database is writable from the sandbox, but approvals, hints and sign-offs only count when a matching record is sealed in the audit chain. An unsealed "allow" is treated as a forgery, denied and reported. |
| The agent turns on Autopilot to free itself | Autopilot auto-approves only when the engaged flag is itself sealed in the audit chain; the daemon (not the agent) seals each auto-approval. A self-engaged autopilot flag with no matching seal is ignored. Autopilot never widens the scope lock or lifts a guard denial, and the kill switch disengages it. |
| Session secrets leaking into the model or reports | Sessions are referenced by name; secrets are injected by the gate and masked in recorded headers, bodies, previews and reports, including JWT signature segments. |
| Overspending your plan | Subscription guard, mission cap, plan meters and the plan-limit guard. |
| Unsafe actions | No shells, pivoting, data dumps, DoS or brute force; state-changing requests need approval at L2; the kill switch interrupts every mission. |
| The dashboard | Binds to 127.0.0.1, checks the Host header (DNS rebinding), requires the token cookie, requires a custom header and same Origin for every write, and sends a strict Content-Security-Policy. All API data is rendered as text. |

**Hook mode is weaker than sandbox mode.** Without the OS sandbox, a determined agent could reach the network with a tool the guard does not recognise. Use Linux, macOS or WSL2 with the sandbox for real engagements; `m0n doctor` shows which mode you are in, and the cage status strip and the sidebar show it at all times.

Report security issues in M0NSTER itself as described in [SECURITY.md](SECURITY.md).

---

## Standards and knowledge packs

M0NSTER ships its knowledge as data the agents and the dashboard read:

| Pack | Use |
|---|---|
| OWASP APTS v0.1.0, Tier 1 (72 requirements) | Mapped to M0NSTER controls with live checks: `m0n apts`, dashboard Audit. Organisational requirements are marked "attest". |
| OWASP Top 10:2025 | Web risk categories mapped to agents and experiments. |
| OWASP API Security Top 10 2023 | API authorisation and design risks. |
| OWASP Top 10 for LLM Applications 2026 | AI feature testing by `ai-surface`. |
| OWASP Top 10 for Agentic Applications 2026 | Agent and tool-use risks. |
| OWASP MCP Top 10 (beta) | MCP server and client risks. |
| PortSwigger Top 10 web hacking techniques of 2025 (selected) | Modern techniques, applied inside the cage. |
| M0NSTER experiments | Which experiment proves which risk. |

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Ignoring permissions.allow entries ... workspace has not been trusted` | Run `claude` once in the engagement folder and accept the trust dialog. |
| The cage status strip says **Hook mode** on Linux | Install `bubblewrap` and `socat`, restart Claude Code, run `m0n doctor`. On Ubuntu 24.04+, allow bubblewrap user namespaces as described in Claude Code's sandboxing guide. |
| Every request is refused | Is the scope lock confirmed (`m0n scope show`)? Inside the window (`m0n status`)? Kill switch or pause engaged? `m0n check <url>` shows the exact rule. |
| A mission says "Authentication error" | Claude Code is not logged in. Run `claude`, then `/login` with your Pro or Max account. |
| Plan usage says "not reported yet" | Press Refresh from Claude Code in Model Studio, or start a mission; Claude Code reports windows as it works. |
| `claude` bills an API key | Unset `ANTHROPIC_API_KEY` in your shell. Sessions started by M0NSTER already strip it. |
| Blind SSRF or XXE stays UNRESOLVED | Install `interactsh-client` (or set `oob.server` to your own server). |
| `xss-browser` or session capture is unavailable | `pip install playwright && python -m playwright install chromium`. |
| The dashboard says the token does not match | Run `m0n ui` again for a fresh link. |

---

## Project layout and development

```
M0NSTER/
├── .claude-plugin/      plugin.json, marketplace.json, icon.png
├── agents/              23 specialist agents (generated by tools/gen_agents_*.py)
├── skills/              36 skills (generated by tools/gen_skills_*.py)
├── hooks/               hooks.json and the m0n-hook launcher
├── .mcp.json            the MCP server definition
├── bin/                 m0n (bash) and m0n.cmd (Windows)
├── m0nster/             the Python package
│   ├── scope.py gate.py proxy.py netio.py governor.py guard.py hooks.py    the cage
│   ├── experiments.py fingerprint.py evidence.py audit.py race.py           proof
│   ├── findings.py ledger.py noise.py report.py cvss.py graph.py recon.py   hunting
│   ├── claude_bridge.py models.py settings_gen.py mcp_server.py            Claude Code integration
│   ├── daemon.py web.py dash_api.py agent_api.py notify.py                 daemon and dashboard
│   ├── state.py console.py campaign.py                                     controls, console, Autopilot campaign
│   ├── knowledge/       standards packs (JSON)
│   └── web/static/      the dashboard (vanilla JS, no build step; xterm.js, Inter and Lucide icons bundled)
├── extensions/          the Session Copier Chrome extension
├── templates/           the engagement CLAUDE.md
├── tests/               pytest suite and the vulnerable lab API
└── tools/               generators for agents and skills
```

```bash
python3 -m pytest -q                  # 79 tests: scope, guard, audit chain, experiments, daemon, dashboard, autopilot, console, reports, MCP
claude plugin validate --strict .     # validate the plugin manifest
python3 tools/gen_agents_1.py         # regenerate agents after editing their source
```

The tests start the lab API and a real daemon on free ports and run on Python 3.10 through 3.13.

---

## Responsible use

Test only what you are authorised to test, within the program's scope and rules, with accounts you own. M0NSTER is built for bug bounty programs, contracted penetration tests and your own systems. It stops at the demonstrated precondition by design, and it keeps a sealed record of what it did, which is also a record of what you did. You submit every report yourself, and you answer for it.

---

## Credits and license

Created by **Nipun Dilshan Senevirathne**.

M0NSTER is a new implementation. Its feature set draws on the author's earlier God-Of-Pentest toolkit and on ARTEX (AGPL-3.0); its central idea, the cage, comes from Tanishq Shah's article. It bundles xterm.js (MIT), the Inter typeface (SIL Open Font License) and Lucide icons (ISC); see [NOTICE](NOTICE). The logo is the project's mark, provided by the author.

Licensed under the GNU Affero General Public License v3.0 or later. See [LICENSE](LICENSE).

---

## References

**Claude Code and Claude plans**

- Claude Code plugins reference: https://code.claude.com/docs/en/plugins-reference
- Claude Code hooks reference: https://code.claude.com/docs/en/hooks
- Claude Code subagents: https://code.claude.com/docs/en/sub-agents
- Claude Code model configuration: https://code.claude.com/docs/en/model-config
- Claude Code sandboxing: https://code.claude.com/docs/en/sandboxing
- Claude Code headless mode: https://code.claude.com/docs/en/headless
- Anthropic, Making Claude Code more secure and autonomous with sandboxing: https://www.anthropic.com/engineering/claude-code-sandboxing
- Use Claude Code with your Pro or Max plan: https://support.claude.com/en/articles/11145838-use-claude-code-with-your-pro-or-max-plan
- Managing API key environment variables in Claude Code: https://support.claude.com/en/articles/12304248-managing-api-key-environment-variables-in-claude-code
- Model Context Protocol specification 2025-11-25: https://modelcontextprotocol.io/specification/2025-11-25

**The cage idea and AI hunting**

- Tanishq Shah, I Didn't Build an AI That Finds Bugs. I Built a Cage: https://tanishqshah.medium.com/i-didnt-build-an-ai-that-finds-bugs-i-built-a-cage-93d6fbfd752d
- XBOW, The Road to Top 1: How XBOW Did It: https://xbow.com/blog/top-1-how-xbow-did-it/
- HackerOne, What we've learned from 5 months of hackbot activity: https://www.hackerone.com/blog/ai-hackbots-security-testing-update
- Cloudflare, Build your own vulnerability harness: https://blog.cloudflare.com/build-your-own-vulnerability-harness
- Mayoral-Vilches et al., CAI: An Open, Bug Bounty-Ready Cybersecurity AI: https://arxiv.org/abs/2504.06017
- Strix: https://github.com/usestrix/strix
- Shannon by Keygraph: https://github.com/KeygraphHQ/shannon
- Anthropic, Claude Code security review action: https://github.com/anthropics/claude-code-security-review
- ARTEX (English translation of Autumn-27/ARTEX): https://github.com/BaaRai/ARTEX

**ARTEX misuse reporting (2026)**

- BleepingComputer, Hacker used ARTEX AI and Claude agents to target South Korean banks: https://www.bleepingcomputer.com/news/security/hacker-used-artex-ai-and-claude-agents-to-target-south-korean-banks/
- Cloud Security Alliance research note, ARTEX: https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/10/CSA_research_note_artex_agentic_pentest_bank_breaches_20261009-csa-styled.pdf
- Security Affairs, Inside ARTEX: https://securityaffairs.com/202607/ai
- Beinsure, FBI warns AI-powered ARTEX is accelerating cyberattacks worldwide: https://beinsure.com/news/fbi-warns-ai-powered-artex-is-accelerating-cyberattacks-worldwide/

**Standards**

- OWASP Autonomous Penetration Testing Standard (APTS): https://owasp.org/APTS/ and https://github.com/OWASP/APTS
- OWASP Top 10:2025: https://owasp.org/Top10/2025/
- OWASP API Security Top 10 2023: https://owasp.org/API-Security/editions/2023/en/0x11-t10/
- OWASP Top 10 for LLM Applications 2026: https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/
- OWASP Top 10 for Agentic Applications 2026: https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/
- OWASP MCP Top 10: https://owasp.org/www-project-mcp-top-10/
- OWASP Web Security Testing Guide: https://owasp.org/www-project-web-security-testing-guide/
- FIRST CVSS v3.1 specification: https://www.first.org/cvss/v3.1/specification-document
- FIRST CVSS v4.0: https://www.first.org/cvss/v4-0/
- OASIS SARIF 2.1.0: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
- Bugcrowd Vulnerability Rating Taxonomy: https://bugcrowd.com/vulnerability-rating-taxonomy

**Research and hunter resources**

- PortSwigger, Top 10 web hacking techniques of 2025: https://portswigger.net/research/top-10-web-hacking-techniques-of-2025
- PortSwigger, Top 10 web hacking techniques of 2024: https://portswigger.net/research/top-10-web-hacking-techniques-of-2024
- PortSwigger Web Security Academy: https://portswigger.net/web-security
- Jason Haddix, The Bug Hunter's Methodology: https://github.com/jhaddix/tbhm
- ProjectDiscovery open-source tools (subfinder, dnsx, httpx, katana, naabu, nuclei, interactsh): https://github.com/projectdiscovery
- interactsh: https://github.com/projectdiscovery/interactsh
- bubblewrap: https://github.com/containers/bubblewrap
- xterm.js: https://github.com/xtermjs/xterm.js
- Inter typeface: https://github.com/rsms/inter
- Lucide icons: https://lucide.dev
