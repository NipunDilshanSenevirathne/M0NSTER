---
name: api-security
description: Authorization and API security testing knowledge - OWASP API Security Top 10 (2023), BOLA/BFLA/BOPLA patterns, id types, version drift, GraphQL authorization, mass assignment, access matrices and how to prove each with M0NSTER experiments. Load for API and authorization work.
---
# API security for hunters

## OWASP API Security Top 10 (2023) → how M0NSTER proves it
| Risk | Typical bug | Proof |
|---|---|---|
| API1 Broken Object Level Authorization | `/api/invoices/{id}` returns others' invoices | `m0n triad` with markers |
| API2 Broken Authentication | Weak tokens, reset flaws, JWT handling | `jwt`, `descriptor`, authn flows |
| API3 Broken Object Property Level Authorization | Excessive data exposure, mass assignment | Marker in a hidden field, `param-read` plus read-back |
| API4 Unrestricted Resource Consumption | No limits on expensive ops | Measured cost, with program interest only. No load tests |
| API5 Broken Function Level Authorization | User calls admin endpoints | Triad over functions (admin positive / user negative / user test) |
| API6 Unrestricted Access to Sensitive Business Flows | Bot-able purchase/signup flows | Business-impact proof with read-backs |
| API7 Server Side Request Forgery | URL params fetched server-side | `ssrf-oob` |
| API8 Security Misconfiguration | CORS, verbose errors, debug | `cors`, `unauth`, signatures |
| API9 Improper Inventory Management | Old versions and hosts without new checks | Version-drift triads (`/v1` vs `/v2`) |
| API10 Unsafe Consumption of APIs | Trusting third-party data | Injection via upstream data you control |

## Where BOLA hides
- Ids in the **body** that the path check ignores, nested ids (`{"project":{"id":X}}`), arrays (`ids=[1,2]`), headers (`X-Org-Id`), GraphQL variables and `node(id:)`.
- Export, print, share, download, attachment, thumbnail and audit-log endpoints.
- Write endpoints, which are checked less often than reads: PUT/PATCH/DELETE, "duplicate", "move", "transfer ownership".
- Indirect references: invite codes, share links, signed URLs with guessable parts.

## Id types
Sequential ints (enumerable, but prove with markers, never mass-read), UUIDv1 (time-based and partly predictable), UUIDv4 (needs a leak: other endpoints, emails, logs, exports), slugs/emails (often guessable), composite ids (`org:obj`).

## GraphQL
Introspection may be disabled, and field suggestions ("Did you mean") still leak names. Mutations often skip the object checks the queries have. Aliases and batching multiply one allowed action. Nested resolvers fetch children without re-checking the parent tenant.

## Mass assignment checklist
Fields in GET responses but not in forms: `role`, `roles[]`, `isAdmin`, `permissions`, `orgId`, `tenantId`, `ownerId`, `plan`, `credits`, `emailVerified`, `status`. Send one at a time, then read back with an authorised session.

## Learn the matrix first
`m0n exp matrix` across your sessions and an anonymous one tells you the *intended* access model. A bypass is a deviation from it, and it is proven by a triad.
