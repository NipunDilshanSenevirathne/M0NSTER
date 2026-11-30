import sys, os
sys.path.insert(0, os.path.dirname(__file__))
from skilllib import skill

skill("injection-lab", "Server-side injection knowledge - SQLi (boolean/time/error/OOB per DBMS), NoSQL operator injection, OS command injection, SSTI engine fingerprints and error-based detection, XXE via OOB, CRLF, ORM leaks - with non-destructive proofs. Load for any injection testing.", r"""
# Injection lab (proof without damage)

## SQL injection
- **Boolean** (`m0n exp sqli-bool -p param=p -p type=string|numeric`): pairs such as `' AND '1'='1` / `' AND '1'='2`, and `1 AND 1=1` / `1 AND 1=2`. Two independent pairs must agree, and the baseline must be stable.
- **Time** (`m0n exp time -p flavor=...`): MySQL `SLEEP(n)`, PostgreSQL `pg_sleep(n)`, MSSQL `WAITFOR DELAY '0:0:n'`, Oracle `dbms_pipe.receive_message('a',n)`, SQLite heavy `randomblob`. The delay must scale (4s → 8s) and alternate with controls.
- **Error:** the DBMS error that appears only with a quote and disappears with a balanced quote is a *lead*. Confirm with boolean or time.
- **OOB:** MSSQL `xp_dirtree`/`master..xp_fileexist` to `\\\\<oob>\\a`, Oracle `UTL_HTTP`/`UTL_INADDR`, PostgreSQL `COPY ... PROGRAM` (no, that executes commands: never). DNS OOB via `LOAD_FILE` on Windows MySQL only. Prefer boolean or time.
- Stop at the proven primitive. Report the DBMS and the injection point. Do not extract data. If impact must be shown, `SELECT @@version`-class metadata is the ceiling, and only with operator approval.

## NoSQL (MongoDB-style)
`{"username":{"$ne":null},"password":{"$ne":null}}`, query-string forms `user[$ne]=x`, and `$regex` boolean differentials. Prove it with markers on your own records.

## OS command injection
Separators: `;`, `|`, `||`, `&&`, `` `...` ``, `$(...)`, newline `%0a`. Proof is time (`sleep 4` with the delay scaling) or OOB (`nslookup <token>.<oob>`). Never `cat /etc/passwd` or `id` on production. The precondition is the finding.

## SSTI
Fingerprints: `{{7*7}}`→49 (Jinja2/Twig), `{{7*'7'}}`→`7777777` (Jinja2) vs `49` (Twig), `${7*7}` (FreeMarker/EL), `<%= 7*7 %>` (ERB), `#{7*7}` (Ruby/Thymeleaf), `{{=7*7}}`, `@(7*7)` (Razor). `m0n exp ssti` uses two random products so a coincidence can't fool you. **Blind SSTI:** the 2025 error-based techniques (Korchagin, "Successful Errors", PortSwigger #1 of 2025) force the engine's error message to contain your computed value. Detection only.

## XXE
An external entity or parameter entity pointing to an OOB URL. SVG, DOCX and XLSX uploads, SOAP and SAML are common carriers. CONFIRMED by the callback. No `file://` reads of sensitive files.

## CRLF / header injection
`%0d%0aSet-Cookie:%20m0n=<canary>` must appear as a real header in the raw response. Impact comes via cache poisoning, session fixation or XSS (`%0d%0a%0d%0a<html>`).

## ORM leaks (2025 trend)
ORMs exposing filter operators to user input (`?filter[password][startsWith]=a`, Django `__startswith`, Prisma relation filters, Beego ORM expression parsing) let an attacker test fields character by character. Prove it on **your own** account's secret-like field with a boolean pair. Never on someone else's.
""")

skill("business-logic", "Business-logic vulnerability patterns - workflow bypass, state machine abuse, parameter tampering on price/quantity/role, limit and quota bypass, referral/reward abuse, race conditions with single-packet sync, idempotency failures - and invariant-based proof. Load for checkout, wallet, subscription, quota, invite and approval flows.", r"""
# Business logic

## Start from invariants
List what must always be true, then try to make it false: totals, balances, one-per-user rules, ownership, approval before action, plan limits, uniqueness.

## Pattern catalogue
- **Workflow / state machine:** skip, repeat or reorder steps. Call `confirm` before `pay`. Reuse a completed transaction id. Change state from `cancelled` back to `active`.
- **Parameter tampering:** price, quantity (negative, zero, fractional, huge), currency, discount percent, shipping cost, `plan_id`, `trial_days`, `seats`, `role`.
- **Rounding and units:** cents vs units, floating-point rounding on repeated small transfers, currency conversion round-trips.
- **Limits:** per-request vs per-account checks, UI-only limits, batch or alias multiplication, async jobs that check after acting.
- **Idempotency:** retries that double-apply (no idempotency key), webhooks replayable, refunds not tied to captures.
- **Races (single-packet attack):** redeem, transfer, vote, invite and limit checks done as "read then write" without a lock. Use `m0n exp race` with a read-back invariant.
- **Trust in the client:** `isPremium` in local state, prices computed client-side, signed-looking but unsigned descriptors.
- **Rewards and referrals:** self-referral (email `+alias`), rewards before verification, rewards kept after a cancel or refund.
- **Invites and memberships:** accepting an invite meant for another email, an invite token reused across orgs, role chosen by the invitee.

## Proof
A read-back from an authorised view that shows the broken invariant, on your own accounts, with the smallest values. No real money unless the program provides test instruments and the operator approves.
""")

skill("money-shapes", "The shapes of money bugs that programs pay the most for and how to measure their impact credibly - free value, double spend, negative balance, price override, refund over-capture, quota theft - with the evidence each needs. Load when assessing severity or impact of business-logic findings.", r"""
# Money shapes

| Shape | Invariant broken | Evidence that makes it real |
|---|---|---|
| Free value | Paid feature/item obtained without payment | Read-back of the entitlement + invoice showing 0 |
| Double spend | One balance or coupon used twice | Race read-back: count of applications > 1 |
| Negative balance | Balance ≥ 0 | Balance screenshot/API read-back < 0 on own wallet |
| Price override | Charged = server price | Order record with the tampered price |
| Refund over-capture | Refund ≤ capture | Refund record > captured amount (sandbox) |
| Quota theft | Usage ≤ plan limit | Count of resources > limit on a free plan |
| Cross-account credit | Credits stay with owner | Transfer to own second account without authorisation |

**Measured impact** is the amount gained per attempt times the attempts possible (rate, automation feasibility), given the preconditions. State it in the currency the program uses. Do not extrapolate to "infinite money". State the ceiling you actually observed and what limits it.
""")

skill("edge-cache-desync", "Edge and parsing-layer knowledge - cache keys and poisoning, cache deception delimiters and normalization, request smuggling/desync detection (CL.TE, TE.CL, TE.0, H2), Host header routing, path normalization ACL bypass, parser differentials, Unicode normalization. Load when CDNs, proxies or caches front the target.", r"""
# Edge, cache and desync

## Cache poisoning
1. Find the cache: `Age`, `X-Cache`, `CF-Cache-Status`, `Via`, `X-Served-By`, `Vary`.
2. Always add a cache-buster (`?cb=<random>`). M0NSTER's experiment does this automatically.
3. Look for unkeyed inputs: `X-Forwarded-Host`, `X-Forwarded-Scheme`/`Proto`, `X-Original-URL`, `X-Rewrite-URL`, unkeyed query params (`utm_*`, fat GET bodies), cookies reflected into the page.
4. CONFIRMED only when a **clean** request with the same key gets your poisoned response (`m0n exp cache-poison`).

## Cache deception (2024–2025 frontier)
Make a cacheable-looking URL serve private content: path suffixes (`/account/x.css`), delimiter discrepancies (`;`, `%3b`, `%23`, `%3f`, `%00`), normalisation gaps (`/static/..%2faccount`), and origin vs CDN disagreement on encoded slashes or dot segments. `m0n exp cache-deception --as alice --marker <alice-marker>` passes only when an **anonymous** request gets alice's marker.

## Host header
Routing to other vhosts, absolute URLs built from Host (reset links, redirects, script src), and connection-state attacks (the first request validated, later ones not). `m0n exp host-header` maps reflections, and the impact comes from chaining.

## Request smuggling / desync (detection only)
Variants: CL.TE, TE.CL, TE.TE obfuscation, CL.0, TE.0 (PortSwigger 2024), H2.CL/H2.TE downgrades, and client-side desync. Detect with timing differentials (a request that hangs when the front end and the back end disagree on the length). **Never** send attack prefixes on shared production connections without explicit approval, because they hit other users. Hand detections to the operator, who can use Burp's HTTP Request Smuggler with care.

## Path normalisation and ACL bypass
`/admin` vs `/admin/`, `/Admin`, `/admin;x`, `/admin%2f`, `/%2e/admin`, `//admin`, `/admin..;/` (Tomcat/Spring), `/admin%20`, trailing `.`, double URL-encoding, overlong UTF-8. Prove it with a triad: admin positive, user negative on the canonical path, user test on the variant.

## Parser differentials (PortSwigger 2025 #10)
Two components parse the same input differently (JSON duplicate keys, case, comments, Unicode escapes; URL parsers on `\`, `@`, `#`; multipart boundaries; XML namespaces). The bug is the gap: a security check on one parse, an action on the other.

## Unicode normalisation (PortSwigger 2025 #4)
The check runs before NFC/NFKC normalisation: fullwidth `＜script＞`, best-fit mappings (Windows "WorstFit"), case folding (`ß`→`ss`, `ı`), truncation and overflow of multi-byte characters. Test it where validation and use happen in different layers.
""")

skill("top-techniques", "Recent top web hacking techniques (PortSwigger Top 10 of 2025 and 2024 highlights) and how to apply them safely inside the cage - error-based SSTI, ORM leaks, redirect-loop SSRF visibility, Unicode normalization, ETag length XS-Leaks, parser differentials, cache deception, TE.0 desync, cookie tossing, DoubleClickjacking. Load when looking for novel angles on a hardened target.", r"""
# Top techniques (2024–2025) → cage-safe application

From PortSwigger's *Top 10 web hacking techniques of 2025* (published February 2026):
- **#1 Successful Errors: new code injection and SSTI techniques** (V. Korchagin). Error-based detection for blind template and code injection: make the engine's error carry your computed value. Use it for detection, inside `m0n exp ssti`-style arithmetic proofs, and stop there.
- **ORM leaks.** Filter-operator injection that leaks fields such as reset tokens character by character. Prove it on your own account's field with boolean pairs.
- **#3 Novel SSRF technique involving HTTP redirect loops** (S. Shah). Makes blind SSRF responses visible through redirect chains you control. Point it only at your OOB or canary infrastructure, never at internal addresses.
- **#4 Lost in Translation: exploiting Unicode normalisation.** The check runs before normalisation. Fullwidth, best-fit and truncation forms.
- **#6 Cross-Site ETag Length Leak.** An XS-Leak built from response-length changes crossing a hex boundary in the ETag. Report it only with a concrete secret.
- **#10 Parser differentials.** Interpretation gaps between components.

Themes across the 2025 list: side channels (XS-Leaks, ORM leaks), parsing ambiguity, cache tricks and chained exploitation.

From the 2024 list: Confusion Attacks on Apache (Orange Tsai), DoubleClickjacking, wildcard **web cache deception** (the ChatGPT ATO writeup), **TE.0 request smuggling**, **hijacking OAuth flows via cookie tossing**, SQL injection smuggled at the protocol level, and "Gotta cache 'em all" URL-parsing discrepancies for cache poisoning and deception.

## How to use this list
Pick the technique that matches the target's stack and layers (the CDN, the framework, the template engine, the ORM). Write the thesis as an invariant the technique breaks. Then use the M0NSTER experiment that proves the *precondition*: OOB, arithmetic, a marker or a read-back. A novel technique still needs a boring, sealed proof.
""")

skill("ssrf-oob", "SSRF and out-of-band testing knowledge - injection points, URL parser and filter bypass ideas against your own canaries, interactsh usage, blind-to-visible techniques, fetcher fingerprinting, impact framing without pivoting. Load for any server-side fetch, webhook, importer or renderer.", r"""
# SSRF and out-of-band proofs

## Injection points
URL params, webhooks, import/fetch-from-URL, avatars, link previews and unfurlers, PDF/HTML renderers (HTML injection → `<img>`/`<iframe>`/CSS `url()`), SVG/XML, OAuth/OIDC (`jwks_uri`, `request_uri`, `logo_uri`, `sector_identifier_uri`), SSO metadata URLs, Git and package mirrors, and email or calendar fetchers.

## The proof
`m0n exp ssrf-oob --url <u> -p param=<p>` mints a token, injects `https://<token>.<oob-domain>/` and waits. DNS-only interactions prove resolution: weaker, but often enough to show the fetch path. An HTTP interaction with your token is strong. Always keep the negative control (no injection, no callback).

## Making blind SSRF matter, safely
- Read the callback: user agent (a headless browser vs a library), source IP (a cloud provider range), headers (internal service names, auth headers sent along). That is your impact evidence.
- **Redirect loops / chains** (PortSwigger 2025 #3): serve redirects from *your* canary to *your* canary to learn which status codes and headers the fetcher follows and reveals.
- **Parser bypass ideas** (against your canary only): `http://canary@allowed.com`, `http://allowed.com.canary`, `http://allowed.com#@canary`, mixed case, trailing dots, IPv6 forms, and decimal or octal IPs *for your own canary IP*.

## Never
Never request internal ranges, `localhost`, link-local or cloud metadata (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`). The gate refuses them and so does the RoE. Impact is argued from the fetcher's capability, not demonstrated by pivoting.
""")
print("knowledge 2 ok")
