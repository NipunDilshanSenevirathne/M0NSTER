---
name: scope
description: Prepare or explain the engagement scope - parse a program brief or HackerOne CSV into a draft, review flags, explain decisions (m0n check), list critical assets. Scope confirmation itself is human-only. Use when the user shares a program brief/scope or asks whether something is in scope.
---
# /m0nster:scope

- **Draft:** `m0n scope parse <file>` (add `--h1csv` for a HackerOne export). The parser is unreliable by design assumption: every row has a guess, a confidence and flags.
- **Review sheet:** `.m0nster/scope.review.md`. Go through every flag with the user: wildcard apex, third-party hosts, prose exclusions, asset types the parser cannot express (mobile bundle ids, repos), required identification headers, rate limits, windows.
- **Explain a decision:** `m0n check <url>`. The answer gives the layer (scope / deny / osint / install) and the rule that decided.
- **Critical assets:** propose `m0n scope critical --pattern <glob> --policy read-only|no-test`. The operator runs it.
- **Confirmation:** only the operator, in their own terminal: `m0n scope confirm` (interactive) or the dashboard's Scope page. The lock's SHA is pinned in the RoE file, and any edit invalidates it.

Never argue scope, never probe hosts to "check" scope, and never treat a resolving hostname as in scope.
