---
name: ssrf-oob
description: SSRF and out-of-band testing knowledge - injection points, URL parser and filter bypass ideas against your own canaries, interactsh usage, blind-to-visible techniques, fetcher fingerprinting, impact framing without pivoting. Load for any server-side fetch, webhook, importer or renderer.
---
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
