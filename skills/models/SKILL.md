---
name: models
description: Explain and manage M0NSTER Model Studio - plan presets (Pro/Max5/Max20/economy), per-role and per-agent models (aliases or exact versions like claude-opus-5), alias pins (e.g. make 'opus' mean Opus 5 instead of Opus 5.5), effort, fallback, parallelism, the plan-limit guard and live switching of running sessions. Use when the user asks which model is used, wants to switch models, or hits plan limits.
---
# /m0nster:models

Read-only (you may run these): `m0n models`, `m0n models list`, `m0n models route --json`, `m0n models history`.

Changes are made by the **operator**, either on the dashboard (Model Studio) or in their own terminal. If you run them, the guard asks the operator for confirmation:

| Goal | Command |
|---|---|
| Fit my plan | `m0n models preset pro|max5|max20|economy` |
| Main session on an exact version | `m0n models set main claude-opus-5 [--live]` |
| One agent on a specific model | `m0n models set validator claude-opus-4-8` (an exact pin makes M0NSTER generate `.claude/agents/m0n-validator.md`) |
| Make an alias mean an older version everywhere | `m0n models pin opus claude-opus-5` (sets `ANTHROPIC_DEFAULT_OPUS_MODEL`) |
| Effort per role | `m0n models effort hunter medium` |
| Fallbacks when a model is overloaded | `m0n models fallback sonnet,haiku` |
| Parallel specialists / missions | `m0n models parallel 3`, `m0n models missions 2` |
| Plan-limit guard | `m0n models guard on --at 0.85 --to sonnet` |
| Switch running sessions now | `m0n models live claude-opus-5 --target all` |

New sessions and subagents pick changes up immediately: the settings files are regenerated. A running *interactive* session switches when you type `/model <id>` in it. Missions and dashboard terminals are switched live by M0NSTER (`set_model` control request / typed `/model`). The dashboard's "Refresh from Claude Code" lists exactly the models your account offers.
