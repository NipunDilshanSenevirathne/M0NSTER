---
name: descriptor-signing
description: Client-carried state and token cryptography knowledge - JWT/JWS/JWE pitfalls, unsigned or unverified base64/JSON blobs, MAC'd blobs like ViewState, signed URLs, cursors, invite/reset tokens, predictability, padding-oracle and ECB detection. Load whenever an opaque value round-trips through the client.
---
# Descriptors and signing

## The One Question
For every opaque value: **decode → is it signed → is the signature checked → does the server trust a field I can change?** `m0n exp descriptor` asks exactly that, with an original / corrupted / tampered control set. Markers (`pos_marker`/`prot_marker`) turn acceptance into proof.

## Formats
- **JWT/JWS** (`eyJ...`): header `alg`, `kid`, `jku`, `x5u`. Payload claims (`sub`, `org`, `role`, `exp`, `aud`). Use `m0n exp jwt -p token_session=<name>`.
- **JWE** (5 segments): encrypted. Check `alg: dir`/`A128KW` misuse and the server accepting JWS where it expects JWE.
- **base64(JSON)**: frequently *unsigned* state (`{"userId":12,"plan":"free"}`). Tamper one key with `-p 'set=["userId=13"]'`.
- **MAC'd blobs** (ASP.NET ViewState, Rails/Django signed cookies, Laravel). Signatures are usually checked. Look for disabled MACs, leaked machine keys or `SECRET_KEY` (report the key exposure, never forge with leaked keys without approval).
- **Signed URLs** (S3/GCS presigned, CDN tokens): expiry enforced? Which parts are covered by the signature (the path but not the query)?
- **Cursors / pagination tokens**: base64 offsets or ids that are often unsigned, so they can be used to enumerate past authorisation filters.
- **Reset / invite / magic-link tokens**: length, alphabet, time-based (UUIDv1, timestamps), reuse and expiry. Collect several of *your own* to assess predictability.

## Crypto smells (detect, then hand to the operator)
- **ECB:** identical 16-byte blocks for identical plaintext prefixes.
- **Padding oracle:** a distinct error or timing for bad padding vs a bad MAC or content.
- **Bit-flipping (CBC without a MAC):** a predictable change in a decrypted field when you flip ciphertext bits. Prove it with a harmless field only.

A full decryption or forgery against production needs explicit approval. The proof of the primitive (oracle exists, flip changes field X) comes first.
