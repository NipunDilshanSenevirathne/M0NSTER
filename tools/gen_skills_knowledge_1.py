import sys, os
sys.path.insert(0, os.path.dirname(__file__))
from skilllib import skill

skill("fool-proofing", "How AI and human hunters fool themselves and how to design experiments that cannot - controls, single-variable tests, markers, read-backs, origin vs edge, soft-404s, caches, own-object echoes, narrow negatives. Load when designing or judging any experiment.", r"""
# Fool-proofing: experiments that cannot lie

## The ten classic self-deceptions
| Self-deception | Why it fools you | The control that kills it |
|---|---|---|
| "200 OK = access" | Your own object, an empty template, a cached page, a login page with 200 | A planted **protected marker** in the victim's object |
| "Payload reflected = XSS" | Encoded, inert context, CSP, never parsed as HTML | Real browser execution (`xss-browser`) |
| "PUT returned 200 = write" | Ignored fields, a no-op, an async job that fails | An authorised **read-back** of the victim's object |
| "Slow response = time-based SQLi" | Network jitter, a cold cache, load | Alternating controls, the delay scaling 2×, two delay sizes |
| "Different response = injection" | Dynamic content: CSRF tokens, timestamps, ads | Two independent payload pairs plus a stability check on normalised bodies |
| "WAF blocked it = filtered" / "WAF passed it = app accepted" | The edge answered, not the app | `origin=reached` vs `edge` in every op |
| "Error page = vulnerable" | Generic 500 handler | The same error for a random input is the baseline |
| "Found a key = critical" | Publishable or public client keys | Classify capability. Never use the key |
| "Version X = CVE-Y" | Backported fixes, a feature not enabled | A reachable, proven precondition |
| "It worked once" | Races, caches, load balancers | Re-run from a clean context (the validator) |

## Design rule: one variable
The test request equals the positive control **except for exactly one thing** (the object id, the session, the header, the field). If two things change, you have proven nothing.

## The control set
- **Positive control:** proves the request works when it should (the owner gets the marker). If it fails, the experiment is UNRESOLVED.
- **Negative control:** shows what absent or denied looks like *in this app*: a 404 body, a 403 template, a 200 with an empty list.
- **Test:** must look like the positive (marker present) and unlike the negative.
- **Read-back:** for writes, races and money, the truth lives in the state, not in the response.

## Narrow negatives
"DISPROVEN" means *not under these conditions*: this verb, this path, this role, this content type, this API version. Record the conditions so the ledger can reopen when one changes.

## Normalisation
Compare bodies after removing echoes of your own input, CSRF and nonce tokens, UUIDs, timestamps and epoch numbers. M0NSTER fingerprints normalised bodies (`fp`) so that two "different" pages that differ only in a timestamp compare as equal.

## Ask the boring question
Before you claim anything, write the simplest explanation that fits all the evidence. If it fits, it wins.
""")

skill("recon-playbook", "Recon methodology used by top bug bounty hunters, adapted to the M0NSTER gate: passive-first enumeration, liveness and tech fingerprinting, content discovery, historical URLs, JS mining, parameter discovery, change monitoring and ranking by business value. Load for any recon or asset-discovery work.", r"""
# Recon playbook

## Principles (from the best recon-heavy hunters)
- **Breadth then depth.** Wide recon finds the forgotten asset, deep recon on one app finds the logic bug. Do both, deliberately.
- **Passive first:** certificate transparency (crt.sh), passive DNS sources, archives. It is quiet and it is already in the OSINT allowlist.
- **Rank by value, not novelty:** auth, money, multi-tenant data and admin functions beat a fancy 404 page.
- **Watch for change:** new subdomains, new JS bundles and new API versions are where fresh bugs live. Re-run recon steps and diff them (the ledger's reopen triggers include new assets).

## Steps → M0NSTER commands
| Step | Command | Notes |
|---|---|---|
| Subdomains | `m0n recon subdomains --domain d` | subfinder + crt.sh through the gate, scope-filtered |
| Resolve | `m0n recon resolve` | Dangling CNAMEs go to cloud-takeover |
| Liveness/tech | `m0n recon probe` | Title, tech and CDN. Note `origin` |
| Crawl | `m0n recon crawl --url u` | katana, or the built-in href miner |
| History | `m0n recon urls --domain d` | gau / waymore / Wayback CDX: old endpoints and params |
| JS | `m0n recon js --url u` | Endpoints, source maps, keys, flags |
| Params | `m0n recon params --urls ...` | Only on high-value endpoints |
| Ports | `m0n recon ports --hosts h` | Only when the RoE allows it |
| Templates | `m0n recon nuclei --tags exposure,misconfig,takeover,tech` | Candidate facts only |
| Rank | `m0n rank` | Keyword-weighted plus untested |

## High-value signals
`admin`, `internal`, `staff`, `api`, `v1`/`v2`, `graphql`, `auth`, `sso`, `oauth`, `saml`, `reset`, `invite`, `billing`, `pay`, `wallet`, `checkout`, `export`, `report`, `upload`, `import`, `webhook`, `callback`, `debug`, `test`/`staging` (only if in scope), and multi-tenant identifiers (org, team, workspace, tenant, account).

## Tool hygiene inside the cage
- Run tools with `m0n run -- <tool ...>`. It adds the gate proxy, the identification header and rate flags, removes `NO_PROXY`, and pre-checks targets.
- Never pass huge wordlists at production: the noise profile caps rates, and so should you.
- Scanner output is a candidate fact. Probe it by hand before you believe it.
""")

skill("api-security", "Authorization and API security testing knowledge - OWASP API Security Top 10 (2023), BOLA/BFLA/BOPLA patterns, id types, version drift, GraphQL authorization, mass assignment, access matrices and how to prove each with M0NSTER experiments. Load for API and authorization work.", r"""
# API security for hunters

## OWASP API Security Top 10 (2023) → how M0NSTER proves it
| Risk | Typical bug | Proof |
|---|---|---|
| API1 Broken Object Level Authorization | `/api/invoices/{id}` returns others' invoices | `m0n triad` with markers |
| API2 Broken Authentication | Weak tokens, reset flaws, JWT handling | `jwt`, `descriptor`, authn flows |
| API3 Broken Object Property Level Authorization | Excessive data exposure, mass assignment | Marker in a hidden field, `param-read` plus read-back |
| API4 Unrestricted Resource Consumption | No limits on expensive ops | Measured cost, with program interest only. No load tests |
| API5 Broken Function Level Authorization | User calls admin endpoints | Triad over functions (admin positive / user negative / user test) |
| API6 Unrestricted Access to Sensitive Business Flows | Bot-able purchase/signup flows | Business-impact proof with read-backs |
| API7 Server Side Request Forgery | URL params fetched server-side | `ssrf-oob` |
| API8 Security Misconfiguration | CORS, verbose errors, debug | `cors`, `unauth`, signatures |
| API9 Improper Inventory Management | Old versions and hosts without new checks | Version-drift triads (`/v1` vs `/v2`) |
| API10 Unsafe Consumption of APIs | Trusting third-party data | Injection via upstream data you control |

## Where BOLA hides
- Ids in the **body** that the path check ignores, nested ids (`{"project":{"id":X}}`), arrays (`ids=[1,2]`), headers (`X-Org-Id`), GraphQL variables and `node(id:)`.
- Export, print, share, download, attachment, thumbnail and audit-log endpoints.
- Write endpoints, which are checked less often than reads: PUT/PATCH/DELETE, "duplicate", "move", "transfer ownership".
- Indirect references: invite codes, share links, signed URLs with guessable parts.

## Id types
Sequential ints (enumerable, but prove with markers, never mass-read), UUIDv1 (time-based and partly predictable), UUIDv4 (needs a leak: other endpoints, emails, logs, exports), slugs/emails (often guessable), composite ids (`org:obj`).

## GraphQL
Introspection may be disabled, and field suggestions ("Did you mean") still leak names. Mutations often skip the object checks the queries have. Aliases and batching multiply one allowed action. Nested resolvers fetch children without re-checking the parent tenant.

## Mass assignment checklist
Fields in GET responses but not in forms: `role`, `roles[]`, `isAdmin`, `permissions`, `orgId`, `tenantId`, `ownerId`, `plan`, `credits`, `emailVerified`, `status`. Send one at a time, then read back with an authorised session.

## Learn the matrix first
`m0n exp matrix` across your sessions and an anonymous one tells you the *intended* access model. A bypass is a deviation from it, and it is proven by a triad.
""")

skill("reverse-engineering", "Static mobile app analysis for bug hunting - APK/IPA decompilation, manifest and plist review, endpoint and key extraction, deep links, WebView configuration, pinning notes - feeding server-side theses. Load when a program lists Android or iOS apps.", r"""
# Mobile static analysis (for server-side bugs)

## Android
- `jadx -d out app.apk` (Java/Kotlin source), `apktool d app.apk` (resources and manifest).
- **Manifest:** exported activities, services, receivers and providers (`android:exported="true"`), intent filters and deep links (`<data android:scheme=...>`), `android:debuggable`, `allowBackup`, `networkSecurityConfig` (cleartext, user CAs).
- **Code:** `grep -R "https\?://" out/` for API hosts and paths; Retrofit interfaces (`@GET("...")`), GraphQL documents, `BuildConfig` flags, `SharedPreferences` keys.
- **WebViews:** `setJavaScriptEnabled(true)` + `addJavascriptInterface` + loading attacker-influenced URLs means a bridge to native. `setAllowFileAccess`.
- **Keys:** Firebase config (check if the DB rules are open, using your own reads only), Maps/analytics keys (usually publishable), cloud credentials (report, never use).

## iOS
- Unzip the IPA. `Info.plist` for URL schemes, ATS exceptions and associated domains. `strings`/`otool` on the binary for hosts, paths and keys.

## Turning it into bugs
Mobile APIs are often older or less protected: missing ownership checks, deprecated endpoints still live, client-side-only premium checks. Every server-side thesis goes to the web hunters and is tested through the gate with your own accounts. Deep link handlers that open WebViews with tokens can be account-takeover preconditions: prove them only on your own device and account.
""")

skill("client-side-xss", "Client-side vulnerability knowledge - XSS contexts and payload construction, DOM sources/sinks, CSP analysis, postMessage, CORS, open redirect, CSRF, clickjacking/DoubleClickjacking, XS-Leaks - with browser-validated proof via M0NSTER. Load for any browser-side testing.", r"""
# Client-side

## XSS context → breakout (validate every one with `m0n exp xss-browser`)
| Context (from `xss-reflect`) | Breakout idea |
|---|---|
| HTML body | `<img src=x onerror=print()>`, `<svg onload=...>` |
| Attribute (quoted) | Close the quote: `" autofocus onfocus=print() x="` |
| Attribute (unquoted) | Space-separated new attribute |
| JS string | `'-print()-'`, or `</script><svg onload=print()>` if `<` is allowed |
| JS template literal | `${print()}` |
| URL / href | `javascript:print()` (only when the scheme is not filtered) |
| HTML comment / textarea / title | Close the element first |

Respect the CSP. `script-src 'self'` plus JSONP or upload endpoints on self, `unsafe-inline`, nonce reuse, `base-uri` missing (`<base href>`), and allowlisted CDNs hosting script gadgets are the known bypass families. Use the benign `print()`/`alert(document.domain)` and prove execution, not exfiltration.

## DOM XSS
Sources: `location.hash`/`search`/`pathname`, `document.referrer`, `window.name`, `postMessage` data, storage. Sinks: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `Function`, `setTimeout(str)`, `location=`, `src`/`href` assignment, jQuery `html()`/`$()`. Trace source → sink in the bundle (js-intel), then validate in the browser.

## postMessage
A listener missing `event.origin` checks, or using `indexOf`/regex mistakes, that feeds a sink or performs actions (token relays in OAuth popups). Prove it with an operator-hosted test page only.

## CORS (credentialed)
Vulnerable means `Access-Control-Allow-Origin` reflects an attacker origin (or `null`) **and** `Access-Control-Allow-Credentials: true` **and** the response holds private data. `m0n exp cors --as alice --marker <alice-marker>` proves all three.

## CSRF
State changes with cookies, no token, `SameSite=None` or legacy behaviour, and content types that don't trigger a preflight (form-encoded, `text/plain`). The proof is a read-back on your own second account. Login CSRF and OAuth session swaps are chain enablers.

## Clickjacking and DoubleClickjacking
Only on one-click sensitive actions. DoubleClickjacking (2024–2025) abuses the gap between mousedown and click on a swapped window to bypass frame protections. Show it on OAuth consent or account actions.

## XS-Leaks
Cross-site side channels (frame counts, timing, error events, cache probing, ETag length via 431 errors — PortSwigger 2025 #6). Report them only with a concrete secret inferred cross-site.
""")

skill("authn-oauth-sso", "Authentication, OAuth 2.0/OIDC, SAML/SSO, JWT, password reset, MFA/OTP and session management attack knowledge with safe proofs on the operator's own accounts. Load for any login, SSO, token or account-recovery testing.", r"""
# Authentication and SSO

## OAuth 2.0 / OIDC checklist
- **redirect_uri:** exact match vs prefix/regex. Tricks: `https://good.com.evil.com`, `https://good.com@evil.com`, `https://good.com/callback/../../evil`, `%2f`/`%5c`, parameter pollution (two `redirect_uri`), path-appending (`/callback/x`) plus an open redirect on the client domain. Prove the code or token **arrives at your canary** (the OOB domain) for your own second account.
- **state:** missing or not bound to the session (CSRF login / account linking).
- **PKCE:** required for public clients? Is `code_verifier` checked? Does the `plain` method downgrade?
- **response_type / response_mode:** token in the fragment leaking via `Referer` or `postMessage`. `form_post` vs `query`. Mixing flows (implicit enabled when it shouldn't be).
- **Scopes:** silent consent for elevated scopes, and an unvalidated `scope` param.
- **Cookie tossing:** a subdomain sets cookies for the parent domain that hijack the OAuth flow state (PortSwigger 2024 top 10).
- **Pre-account takeover:** sign up with the victim email, unverified, then the victim's social login links to the attacker-created account.

## SAML
Signature wrapping (XSW), assertions accepted unsigned or with a signature only on the Response vs the Assertion, comment injection in NameID (`user@victim.com<!---->.evil.com`), and replay without `InResponseTo`/`NotOnOrAfter` checks. Test with your own IdP or your own accounts only.

## JWT
`m0n exp jwt -p token_session=<name>` covers alg:none/None, a stripped signature and kept-signature claim changes. Also: `kid` injection (path traversal or SQL into the key lookup), `jku`/`x5u` pointing at an attacker JWKS (OOB only, approval needed), HS256/RS256 confusion using the public key, missing `exp`/`aud`/`iss` validation, and tokens still valid after logout or password change.

## Password reset
Host or `X-Forwarded-Host` poisoning of the link, the token in the `Referer` to third parties, tokens not expiring or not single-use, tokens not bound to the user (swap the email parameter), user enumeration (usually low), and response manipulation (the client trusts `{"success":true}`).

## MFA / OTP
Step skipping (hit post-MFA endpoints with a pre-MFA session), OTP not bound to the user or session, OTP reuse, the backup-code flow weaker than the primary, and "remember device" tokens that can be forged. Brute force is out of bounds. Show only that no limit exists, with a handful of attempts.

## Sessions
Fixation (the same id before and after login), no rotation on privilege change, logout not server-side, and concurrent sessions not revoked on password change.
""")
print("knowledge 1 ok")
