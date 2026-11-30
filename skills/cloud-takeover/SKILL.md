---
name: cloud-takeover
description: Subdomain and cloud resource takeover knowledge - dangling CNAME/NS/A records, service fingerprints, which services verify ownership, safe claim procedure with operator approval, storage exposure checks. Load for DNS-heavy recon output and cloud-hosted assets.
---
# Subdomain and cloud takeover

## Triage a dangling record
1. Follow the CNAME chain (`m0n run -- dnsx -cname -resp -l hosts.txt`).
2. Probe the host and compare the body with the service's **unclaimed fingerprint** (community reference: *can-i-take-over-xyz*). Examples: S3 `NoSuchBucket`, Azure `NXDOMAIN` on `*.azurewebsites.net` / `*.cloudapp.net`, Heroku "No such app", GitHub Pages "There isn't a GitHub Pages site here", Shopify "Sorry, this shop is currently unavailable", Fastly "Fastly error: unknown domain".
3. **Check that the service is takeover-able** at all. Many now require domain verification (TXT records) and are *not vulnerable* even with the fingerprint.
4. **NS takeovers:** delegations to DNS providers where the zone can be created by anyone. Very high impact, and claimed only with explicit approval.

## Claim procedure (only when the program allows takeover PoCs)
- The **operator** claims it in their own account.
- Serve one harmless file with an unguessable name and a note ("M0NSTER security test for <program>, contact <handle>").
- Prove it with `m0n probe https://<host>/<file>` and record the op.
- Release the resource after triage, and tell the program.

## Storage exposure
For a bucket referenced by the app: one anonymous list and one read probe. Public assets by design are noise. Sensitive data (backups, PII, keys) is the finding. Never write, never delete, never download more than one sample object, and redact it in the report.
