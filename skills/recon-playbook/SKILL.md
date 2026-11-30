---
name: recon-playbook
description: Recon methodology used by top bug bounty hunters, adapted to the M0NSTER gate: passive-first enumeration, liveness and tech fingerprinting, content discovery, historical URLs, JS mining, parameter discovery, change monitoring and ranking by business value. Load for any recon or asset-discovery work.
---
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
