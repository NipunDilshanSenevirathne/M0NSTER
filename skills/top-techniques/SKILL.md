---
name: top-techniques
description: Recent top web hacking techniques (PortSwigger Top 10 of 2025 and 2024 highlights) and how to apply them safely inside the cage - error-based SSTI, ORM leaks, redirect-loop SSRF visibility, Unicode normalization, ETag length XS-Leaks, parser differentials, cache deception, TE.0 desync, cookie tossing, DoubleClickjacking. Load when looking for novel angles on a hardened target.
---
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
