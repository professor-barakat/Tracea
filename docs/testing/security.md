# Security tests (BE-37)

Tests: `apps/api/test/security.test.ts` (14 tests, run in CI against Postgres). Tenant isolation and the role
rules of the incident workflow are also covered by `apps/api/test/api.test.ts`.

## What is tested

| Area | Checks | Result |
|---|---|---|
| Authentication | Every protected route refuses: no token, a random string, a token signed with another key, an unsigned (`alg: none`) token claiming admin, an expired token | All 401 |
| Credentials kept apart | An ingestion API key cannot call user routes; a user token cannot ingest; a key with a wrong secret part is refused | All 401 |
| Login answers | Wrong password, unknown user and unknown tenant get the same status and message | Same 401 |
| Role matrix | 16 write and admin routes, each called by every role below the one it needs (viewer, analyst, SOC manager) | Never allowed (403, or 400 when the body is checked first) |
| Tenant isolation (API) | An admin of tenant B asks for tenant A's incident, timeline, graph, replay, prediction, reports and AI output, edits it and adds a note | 404 every time; B's lists never name A's tenant, incident or id |
| Tenant isolation (database) | Queries inside tenant B's row-level security context with no tenant filter | 0 incidents, events, raw events or users of A |
| Injection | SQL and NoSQL strings, path traversal, a null byte and a script tag in search, status and severity filters; a hostile id; an oversized limit | No error and no extra rows; bad id and limit get 400 |
| Stored text | A note with HTML and SQL in it | Stored as text, served as JSON with `nosniff` |
| Schema checks | Login with an object instead of a tenant name; ingestion with the wrong shape | 400 |
| Secret redaction | A PsExec command line with a password goes through the whole pipeline | Stored events show `[REDACTED]`; incident, timeline, graph, replay and audit responses never contain the password |
| Stored secrets | User list and source list | No password hashes; API keys are never shown again after creation |
| Error answers | An internal error | No stack trace, file path or database client name |
| Rate limits | Login: 10 a minute per client; everything else: 300 a minute per client (configurable) | The 11th login and the 301st request get 429 |
| Account lock | 5 wrong passwords for one account | The account is locked for 15 minutes (423), even for the right password |

## Findings

Fixed:

1. **Reports list for another tenant's incident** answered 200 with an empty list. No data leaked (row-level
   security hid it), but the answer was not the same "not found" the other routes give. It now answers 404.

Open, low risk, documented:

1. **`/metrics` needs no sign-in.** It shows only platform-wide queue counts, no tenant data. In a deployment it
   should be reachable only from the monitoring network (reverse proxy rule).
2. **The account lock tells a real account from a made-up one** after 5 wrong tries (423 instead of 401). Login is
   limited to 10 tries a minute, so guessing accounts this way is slow.
3. **A role change takes effect when the access token runs out** (15 minutes by default,
   `ACCESS_TOKEN_TTL_SEC`). Signing the user out revokes the refresh token at once.
4. **Development secret.** Without `JWT_SECRET` the API uses a fixed development key. It refuses to start that way
   when `NODE_ENV=production`.

Not covered by automated tests: network-level attacks, the web front end (XSS in the browser, CSP) and
dependency scanning (`pnpm audit` can be run by hand; it is not in CI yet).
