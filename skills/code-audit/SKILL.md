---
name: code-audit
description: White-box source review for bug hunters - mapping routes and auth middleware, taint tracing sources to sinks per language/framework, semgrep usage as lead generation, tenant scoping checks, secrets in history - producing live-proof theses. Load when source code of an in-scope component is available.
---
# Code audit for live proof

## Map first
Routes and controllers → middleware and decorators (auth, tenant, CSRF) → services → data access. List the endpoints *missing* a guard their siblings have.

## Sources → sinks by stack
| Stack | Sinks to grep |
|---|---|
| Node/Express/Next | `res.redirect(req.`, `child_process`, `eval`, `new Function`, `vm.run*`, template `render(` with user data, raw SQL via `query(` string concat, `axios/fetch(` with user URLs, `fs.*(` with user paths, `dangerouslySetInnerHTML` |
| Python/Django/Flask | `render_template_string`, `subprocess(shell=True)`, `os.system`, `pickle.loads`, `yaml.load` (unsafe loader), `.raw(`/`extra(`, `requests.get(user_url)`, `send_file(user_path)` |
| Java/Spring | `Runtime.exec`, SpEL `parseExpression`, `ObjectInputStream`, JNDI lookups, `@RequestBody` binding to entities (mass assignment), `restTemplate` with user URLs |
| PHP/Laravel | `eval`, `unserialize`, `include($user)`, `system`/`exec`, `DB::raw`, `$request->all()` into `create()` |
| Ruby/Rails | `send(params[...])`, `constantize`, `render inline:`, `find_by_sql`, `permit!` |
| Go | `exec.Command` with a shell, `text/template` for HTML, `http.Get(userURL)`, `filepath.Join` with user paths |

## Multi-tenant scoping
Queries that filter by an id from the request instead of the session's org. ORM scopes forgotten on joins or `include`. Authorisation checked on the parent and missing on child resources.

## Tools as lead generators
`semgrep --config p/owasp-top-ten --config p/secrets <repo>` and `m0n run -- trufflehog git file://<repo>`. Read every hit. The live verdict, not the code, decides.

## Output per candidate
File and line, the source→sink path, the precondition, and the exact M0NSTER experiment that proves it on the live target.
