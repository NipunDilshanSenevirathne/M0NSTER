---
name: injection-lab
description: Server-side injection knowledge - SQLi (boolean/time/error/OOB per DBMS), NoSQL operator injection, OS command injection, SSTI engine fingerprints and error-based detection, XXE via OOB, CRLF, ORM leaks - with non-destructive proofs. Load for any injection testing.
---
# Injection lab (proof without damage)

## SQL injection
- **Boolean** (`m0n exp sqli-bool -p param=p -p type=string|numeric`): pairs such as `' AND '1'='1` / `' AND '1'='2`, and `1 AND 1=1` / `1 AND 1=2`. Two independent pairs must agree, and the baseline must be stable.
- **Time** (`m0n exp time -p flavor=...`): MySQL `SLEEP(n)`, PostgreSQL `pg_sleep(n)`, MSSQL `WAITFOR DELAY '0:0:n'`, Oracle `dbms_pipe.receive_message('a',n)`, SQLite heavy `randomblob`. The delay must scale (4s → 8s) and alternate with controls.
- **Error:** the DBMS error that appears only with a quote and disappears with a balanced quote is a *lead*. Confirm with boolean or time.
- **OOB:** MSSQL `xp_dirtree`/`master..xp_fileexist` to `\\\\<oob>\\a`, Oracle `UTL_HTTP`/`UTL_INADDR`, PostgreSQL `COPY ... PROGRAM` (no, that executes commands: never). DNS OOB via `LOAD_FILE` on Windows MySQL only. Prefer boolean or time.
- Stop at the proven primitive. Report the DBMS and the injection point. Do not extract data. If impact must be shown, `SELECT @@version`-class metadata is the ceiling, and only with operator approval.

## NoSQL (MongoDB-style)
`{"username":{"$ne":null},"password":{"$ne":null}}`, query-string forms `user[$ne]=x`, and `$regex` boolean differentials. Prove it with markers on your own records.

## OS command injection
Separators: `;`, `|`, `||`, `&&`, `` `...` ``, `$(...)`, newline `%0a`. Proof is time (`sleep 4` with the delay scaling) or OOB (`nslookup <token>.<oob>`). Never `cat /etc/passwd` or `id` on production. The precondition is the finding.

## SSTI
Fingerprints: `{{7*7}}`→49 (Jinja2/Twig), `{{7*'7'}}`→`7777777` (Jinja2) vs `49` (Twig), `${7*7}` (FreeMarker/EL), `<%= 7*7 %>` (ERB), `#{7*7}` (Ruby/Thymeleaf), `{{=7*7}}`, `@(7*7)` (Razor). `m0n exp ssti` uses two random products so a coincidence can't fool you. **Blind SSTI:** the 2025 error-based techniques (Korchagin, "Successful Errors", PortSwigger #1 of 2025) force the engine's error message to contain your computed value. Detection only.

## XXE
An external entity or parameter entity pointing to an OOB URL. SVG, DOCX and XLSX uploads, SOAP and SAML are common carriers. CONFIRMED by the callback. No `file://` reads of sensitive files.

## CRLF / header injection
`%0d%0aSet-Cookie:%20m0n=<canary>` must appear as a real header in the raw response. Impact comes via cache poisoning, session fixation or XSS (`%0d%0a%0d%0a<html>`).

## ORM leaks (2025 trend)
ORMs exposing filter operators to user input (`?filter[password][startsWith]=a`, Django `__startswith`, Prisma relation filters, Beego ORM expression parsing) let an attacker test fields character by character. Prove it on **your own** account's secret-like field with a boolean pair. Never on someone else's.
