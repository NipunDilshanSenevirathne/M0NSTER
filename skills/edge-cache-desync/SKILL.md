---
name: edge-cache-desync
description: Edge and parsing-layer knowledge - cache keys and poisoning, cache deception delimiters and normalization, request smuggling/desync detection (CL.TE, TE.CL, TE.0, H2), Host header routing, path normalization ACL bypass, parser differentials, Unicode normalization. Load when CDNs, proxies or caches front the target.
---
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
