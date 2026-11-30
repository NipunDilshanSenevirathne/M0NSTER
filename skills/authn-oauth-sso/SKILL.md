---
name: authn-oauth-sso
description: Authentication, OAuth 2.0/OIDC, SAML/SSO, JWT, password reset, MFA/OTP and session management attack knowledge with safe proofs on the operator's own accounts. Load for any login, SSO, token or account-recovery testing.
---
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
