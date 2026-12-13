# TRACEA operations runbook

Everything here works the same on a laptop (`pnpm`) and with Docker (`docker compose`). Commands assume the repo root
and a filled-in `.env` (copy `.env.example`).

## 1. Start the stack
| Step | Local (no Docker) | Docker |
|---|---|---|
| Database | `sudo service postgresql start` and run `scripts/db/init-roles.sh` once | `docker compose up -d` |
| Migrations | `pnpm db:migrate` | runs automatically (`migrate` service) |
| Build shared packages | `pnpm -r build` | done in the image |
| API | `pnpm --filter @tracea/api dev` (port 3000) | `docker compose --profile app up -d` |
| Worker | `pnpm --filter @tracea/worker dev` | same as above |
| Demo data | `pnpm demo` (users and the APT29 day 1 attack, once) | automatic on first start (`demo` service); `DEMO_DATA=off` skips it |
| Users only | `pnpm db:seed` | `docker compose run --rm seed` |

Every tool reads `.env` itself, so these commands are the same in bash, PowerShell and cmd. The user password is
`SEED_PASSWORD`, or a generated one printed once (`docker compose logs demo`). `pnpm db:seed` prints one ingestion
API key per tenant **once**; keep it somewhere safe, only its hash is stored. `pnpm demo` uses its own short-lived key
and revokes it, and does nothing for a tenant that already has events.

Check: `curl localhost:3000/ready` returns `{"status":"ready"}`; the API docs are at `http://localhost:3000/docs`.

## 2. Run the APT29 demo
```bash
pnpm demo     # host logs of day 1, done automatically by Docker on first start
# more data, with a key from `pnpm db:seed` or Settings > New key (PowerShell: $env:TRACEA_API_KEY="...")
TRACEA_API_KEY=<dmevals key> pnpm replay --file datasets/curated/apt29-day1/zeek.jsonl.gz --rebase-to now
```
`--rebase-to now` moves the first event to the current time so incidents look live. `--speed 20` replays at 20× real
time instead of all at once (good for a live demo). A second replay of the same file adds nothing: every record keeps
a stable id. Paths are relative to the folder you run the command in. Expect one critical incident on SCRANTON within a minute, with automatic containment actions.

## 3. Health and metrics
- `GET /health` (process up), `GET /ready` (database reachable), `GET /metrics` (Prometheus text).
- Watch `tracea_outbox_rows{status="pending"}`, `tracea_outbox_oldest_pending_seconds` and `tracea_dead_letters`. A growing oldest
  pending age means the worker is stopped or stuck; check its logs (JSON lines, one per batch).
- The Docker worker touches `/tmp/tracea-worker.alive` every loop; its healthcheck fails if the file is older than 60 s.

## 4. Dead letters
A pipeline row that fails 5 times (with exponential backoff) is marked `failed` and copied to `dead_letters` with the
error. Nothing is lost.
1. Find the cause: `SELECT queue, error, count(*) FROM dead_letters WHERE replayed_at IS NULL GROUP BY 1,2;`
2. Fix it (bad normalizer, missing reference data, database outage…).
3. Requeue: `pnpm --filter @tracea/worker exec tsx src/main.ts --replay-dead-letters [normalize|correlate|graph|risk|response|ai|report] [--tenant <id>]`
   (Docker: `docker compose run --rm worker node apps/worker/dist/main.js --replay-dead-letters`).
Every stage is idempotent, so requeueing a row that partly succeeded is safe.

## 5. Rotate an ingestion API key
1. Admin: `POST /v1/sources/{source_id}/keys` → new key (shown once).
2. Put the new key in the collector or replay command and check events still arrive (`last_used_at` on
   `GET /v1/sources`).
3. `DELETE /v1/keys/{old_key_id}`. The old key is refused at once. Both actions are in the audit log.
If a key leaked, skip step 2 and revoke first.

## 6. Stop automatic response (kill switch)
- Whole deployment: set `RESPONSE_KILL_SWITCH=true` and restart the worker and API. Every new action becomes manual;
  actions already awaiting approval stay as they are.
- One tenant: admin `PUT /v1/settings/response` with `{"killSwitch": true}` (no restart needed).
- Undo a contained action: `POST /v1/actions/{id}/rollback` (analyst or above). Simulated actions all have a rollback.

## 7. Audit log
`GET /v1/audit/verify` recomputes the hash chain. `intact: false` with a `first_broken_id` means a row was changed or
removed outside the API: stop, keep a database dump, and compare the row with the previous backup.

## 8. Backups
`pg_dump -Fc "$DATABASE_URL_WITHOUT_QUERY" > tracea-$(date +%F).dump` daily. The graph needs no backup: it is rebuilt from
the outbox log (in memory), and Neo4j can be rebuilt by requeueing graph rows.

## 9. Reset a demo
`pnpm prisma migrate reset --force` (drops everything), then migrate and seed again. Never on a real deployment.

## 10. Web console
- Dev: `pnpm --filter @tracea/web dev` → http://localhost:5173 (proxies `/v1` to the API on :3000).
- Docker: part of `--profile app`, served by nginx on http://localhost:8080 with `/v1` proxied to the API.
- Sign in with a seeded user (`admin|soc.manager|analyst|viewer@<tenant>.local`, password from `SEED_PASSWORD`).
- The browser keeps the access token in memory and the refresh token in the tab's session storage: closing the tab
  signs out.
- Live UI check against real data: `TRACEA_UI_E2E_URL=http://localhost:3000 TRACEA_UI_E2E_PASSWORD=… pnpm --filter @tracea/web test`.

## 11. AI analysis

The AI service runs with the `app` (or `ai-service`) profile and uses the rule-based provider unless told otherwise.

```bash
# Local model (no GPU needed for a 3B model, but expect tens of seconds per incident)
docker compose --profile app --profile ai up -d
docker compose exec ollama ollama pull qwen2.5:3b-instruct
AI_PROVIDER=ollama docker compose --profile app up -d ai-service

# What the worker does with AI recommendations
AI_ACTIONS=auto     # same approval policy as playbooks (default)
AI_ACTIONS=propose  # every AI action waits for an analyst
AI_ACTIONS=off      # analysis only
```

- The incident page has an **AI analysis** tab: summary, cited steps, recommendations with the status of the action
  each one became, and anything the grounding check removed. Analysts can press **Run again**.
- Audit entries: `ai.analysis`, `ai.analysis.requested`, and `response.action.*` with actor type `ai`.
- If the service is down, AI rows fail and retry like any outbox row, then go to dead letters (§4); the rest of the
  pipeline is not affected.

## 12. Attack time machine

The incident page has a **Time machine** tab that replays the attack graph moment by moment, from the first event
to the last. Grey parts existed before the incident, green ones are new at the current moment, and the events of
that moment show on the right. Play, pause, step, or drag the slider; the speed select changes the pace.

- API: `GET /v1/incidents/:id/replay?potential=false` (viewer). Long incidents are grouped into at most 150 moments.

## 13. Attacker next step

The **Next step** tab shows where the attacker can go from what they already hold (with a likelihood), the
techniques that usually follow what was seen, and the actions taken ahead of the attacker.

```bash
PREDICT_ACTIONS=auto     # pre-emptive actions follow the normal approval policy (default)
PREDICT_ACTIONS=propose  # every pre-emptive action waits for an analyst
PREDICT_ACTIONS=off      # prediction only, no actions
```

- API: `GET /v1/incidents/:id/prediction` (viewer). Pre-emptive actions use the playbook id `PB_PREEMPT_NEXT_STEP@1`.
- If the attacker already reaches the crown jewel, there is nothing further to predict; the tab says to contain it.

## 14. PDF incident report

A PDF report is written automatically when an incident moves to **resolved**, **closed** or **false positive**, and
on request with **Write report now** on the incident overview (analyst and up). It holds the summary, risk factors,
the AI narrative, the attack graph, the likely next step, the timeline, the response actions, notes and the audit
trail with the result of the chain check.

- API: `GET /v1/incidents/:id/reports`, `GET /v1/incidents/:id/reports/:reportId/pdf` (viewer),
  `POST /v1/incidents/:id/reports` (analyst). The download carries the file's SHA-256 in `x-content-sha256`.
- Reports are stored in `incident_reports` (tenant-isolated) and are never changed after they are written.
- Audit entries: `incident.report.requested` and `incident.report.created`.
- The worker writes reports from the `report` outbox; failures retry and then go to dead letters (§4).

## 15. Directory and vulnerability import

The resolver and the attack graph know accounts, hosts, groups and vulnerabilities from the tenant's reference data.
An admin keeps it current by sending an export in the same JSON shape as `datasets/reference/<tenant>.json`. Every
row is an upsert on a stable id, so sending the same export again changes nothing.

- `POST /v1/directory/import` (admin): `identities`, `assets`, `ip_assignments`, `groups` (members are
  `DOMAIN\name` for an account or a group name for a nested group), `local_admins`, `network_reachability`, and
  optionally `vulnerabilities`. A host is named by its `asset_key` or its hostname.
- `POST /v1/vulnerabilities/import` (admin): `{"vulnerabilities": [{asset, cve, title, cvss, remote, observed_at,
  remediated_at}]}` from a scanner. A finding with `remediated_at` is kept in the history but leaves the graph.
- `GET /v1/assets/:id/vulnerabilities` (viewer): one host's findings, newest first.
- The answer counts what was written and lists what was skipped (an unknown host or member is never guessed).
- Members of a privileged group, directly or through nested groups, are marked privileged in the database and the
  graph, which raises risk scores and puts their accounts under the crown-jewel approval rule.
- The CVE catalog is shared by all tenants: an import may add a new CVE but never changes an existing one.
- Audit entries: `directory.import` and `vulnerabilities.import`, with the counts.
- The graph changes arrive through the outbox like any other graph update (§4 for failures).

## 16. Merging and splitting incidents by hand

When the grouper joined two attacks, or kept one attack in two incidents, an analyst fixes it on the incident. Both
need a reason, which is written on the incidents' evidence, their history and the audit log.

- Merge: `POST /v1/incidents/:id/merge` (analyst) with `{"incident_ids": [...], "reason": "..."}`. The named
  incidents are closed with a pointer to `:id`, and their events, entities and rule matches are added to it. An
  incident that was already merged, or a closed or false-positive target, is refused (409).
- Split: `POST /v1/incidents/:id/split` (analyst) with `{"event_ids": [...], "reason": "...", "title": "..."}`. The
  events move to a new incident with status **new**; rule matches whose events all move go with them. At least one
  event has to stay.
- Both wait for the tenant's correlation lock, so the worker never groups into a half-edited incident, and both
  send the incidents to the graph again and recompute risk, which refreshes the response plan and the AI analysis.
- Later evidence follows the grouping rules: it can still join the incidents on either side of a split if it links
  them, since the grouper does not remember the split.
- Audit entries: `incident.merge` and `incident.split`.
