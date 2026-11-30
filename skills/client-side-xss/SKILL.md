---
name: client-side-xss
description: Client-side vulnerability knowledge - XSS contexts and payload construction, DOM sources/sinks, CSP analysis, postMessage, CORS, open redirect, CSRF, clickjacking/DoubleClickjacking, XS-Leaks - with browser-validated proof via M0NSTER. Load for any browser-side testing.
---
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
