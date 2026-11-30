---
name: triad
description: Run a controlled authorization experiment (positive control / negative control / test with planted markers) to prove or disprove an IDOR/BOLA/BFLA/cross-tenant thesis. Use whenever a claim is 'user A can access or modify B's object or function'.
---
# /m0nster:triad

1. **Markers:** `m0n marker new --owner alice` and `m0n marker new --owner bob`. Plant each in an object its owner controls (a note title, a profile field).
2. **Pick the URLs:** POS is alice's own object, NEG is a non-existent id of the same shape, TEST is bob's object.
3. **Run:**
```
m0n triad --thesis "<one line>" --pos <POS> --neg <NEG> --test <TEST> \
  --pos-marker <alice-marker> --prot-marker <bob-marker> --as alice [-X PUT -d '{...}']
```
4. **Writes:** add `--verify <bob-object-url> --verify-session bob --expect <value-alice-wrote>`.
5. **Reading the verdict:**
   - The positive leg failed: UNRESOLVED. Fix the session or request; this says nothing about security.
   - CONFIRMED only when bob's marker reaches alice (or the read-back shows the write).
   - DISPROVEN is narrow and gets ledgered.
6. **On CONFIRMED:** `m0n finding new --title ... --class authz-idor --target <host> --endpoint <path> --verdict <V>`.
