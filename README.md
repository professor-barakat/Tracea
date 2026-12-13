# TRACEA

TRACEA is a SOC platform that takes security events from many sources, links them into incidents, draws the
attacker's path on a graph, scores the risk, and responds: playbooks and an AI analyst propose actions, low-risk ones
run on their own, and risky ones wait for an analyst's approval.

## What is in the repo

| Folder | What it holds |
|---|---|
| `apps/api` | Fastify REST API: auth, ingestion, incidents, graph, response, audit. API docs at `/docs` |
| `apps/worker` | Pipeline worker: normalize, correlate, graph, risk, response, AI and PDF report stages |
| `apps/web` | Analyst console (React, Cytoscape): incidents, timeline, graph, time machine, next step, response, AI |
| `apps/ai-service` | FastAPI AI service: rules provider by default, Ollama or a hosted model by setting |
| `packages/contracts` | JSON Schemas and fixtures shared by every team (TypeScript and Python) |
| `packages/domain` | Normalizers, ATT&CK mapping, correlation rules, incidents, graph, risk, response, prediction |
| `packages/db` | Prisma client and tenant-scoped data access (row-level security) |
| `packages/scripts` | Seed and dataset replay tools |
| `prisma/` | Database schema and migrations |
| `datasets/` | Curated OTRF Security-Datasets (APT29 evaluation and Atomic tests), labels, splits, reference data |
| `docs/` | Decisions (ADRs), contracts, architecture, SOC rules, testing and the operations runbook |

## Run locally

Requirements: Node 22, pnpm 10, PostgreSQL 16 (or Docker), Python 3.11 for the AI service.

### Quickest: everything in Docker

```bash
cp .env.example .env            # Windows: copy .env.example .env   then set the CHANGE_ME values
docker compose --profile app up -d
```

Open http://localhost:8080 and sign in to organisation `dmevals` as `admin@dmevals.local`. The first start creates
the demo users and loads the APT29 day 1 attack by itself; the incident appears within a minute or two. The password
is `SEED_PASSWORD` from `.env`, or, if you left it empty, the one printed by `docker compose logs demo`. Set
`DEMO_DATA=off` in `.env` for an empty system.

### Without Docker for the apps

The same commands work in bash, PowerShell and cmd; every tool reads `.env` itself.

```bash
cp .env.example .env            # Windows: copy .env.example .env   then set the values
pnpm install
docker compose up -d            # or start a local PostgreSQL and run scripts/db/init-roles.sh once
pnpm db:migrate
pnpm -r build
pnpm --filter @tracea/api dev   # API on port 3000
pnpm --filter @tracea/worker dev
pnpm --filter @tracea/web dev   # console on port 5173
pnpm demo                       # once, in another terminal: demo users and the APT29 day 1 attack
```

`pnpm db:seed` creates the users only and prints one ingestion key per tenant. To replay another file with such a key,
use `pnpm replay --file datasets/curated/apt29-day2/windows.jsonl.gz --rebase-to now` with `TRACEA_API_KEY` set.

To try the console with no server at all, see mock mode in the [user guide](docs/ui/user-guide.md#trying-it-without-a-server).

## Checks

```bash
pnpm lint && pnpm typecheck && pnpm test   # unit tests
pnpm test:integration                      # needs the database
python -m pytest -q apps/ai-service/tests
```

## More

- [Operations runbook](docs/runbooks/operations.md)
- [Decisions register](docs/decisions/README.md)
- [Graph model](docs/architecture/graph-model.md) and [ERD](docs/architecture/erd.md)
- [Datasets](datasets/README.md)
