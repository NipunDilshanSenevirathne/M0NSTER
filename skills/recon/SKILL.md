---
name: recon
description: Map the in-scope attack surface through the M0NSTER gate (subdomains, resolve, probe, crawl, historical URLs, JS, params, ports, safe nuclei) and rank it. Use when the user asks for recon, asset discovery, or when the asset graph is empty.
argument-hint: [root-domain]
---
# /m0nster:recon

Delegate to `m0nster:recon-cartographer`, or run it directly:

```
m0n recon subdomains --domain <root> --wait      # subfinder + crt.sh, scope-filtered
m0n recon resolve --wait
m0n recon probe --wait                           # httpx (or gate fallback)
m0n recon crawl --url https://<app> --wait       # katana (or href mining)
m0n recon urls --domain <root> --wait            # gau / waymore / Wayback CDX
m0n recon js --url https://<app> --wait          # bundles, source maps, endpoint mining
m0n recon params --urls <u1> <u2> --wait         # arjun on chosen endpoints only
m0n recon ports --hosts <h> --wait               # only if the RoE allows it
m0n recon nuclei --tags exposure,misconfig,takeover,tech --wait
m0n rank
```

Everything runs inside the daemon and through the gate. Out-of-scope results are dropped, rate limits apply and every request is recorded. Nuclei results are *candidate facts*: verify each one with `m0n probe` before you believe it. Finish with the ranked top 15 and suggested theses per specialist.
