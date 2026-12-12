# ADR-0010: Backend implementation stack

- Status: Proposed
- Owner: Backend

## Decision
| Concern | Choice | Why |
|---|---|---|
| Language | TypeScript (Node 22) for api, worker, web; Python 3.12 for ai-service | Plan §21 |
| HTTP framework | Fastify 5 with JSON Schema validation and @fastify/swagger | Validates requests with the same JSON Schemas as `packages/contracts`, fast, little boilerplate |
| ORM / migrations | Prisma 6 | Plan BE-02/BE-06 |
| Queue | BullMQ on Redis 7 (AOF on, `noeviction`) | Plan §7.4 |
| Graph | Neo4j 5 Community with the official `neo4j-driver` | Plan §10 |
| Auth | Argon2id (`argon2`), JWT via `jose`, rotating refresh tokens stored hashed | BE-07 |
| Tests | Vitest (TS), pytest (AI) | One runner per language |
| Shared logic | `packages/domain`: pure functions (normalizers, rules, risk, state machine, path logic) with no I/O | Unit-testable without databases |

## Consequences
Domain logic is tested without Postgres, Redis or Neo4j. Integration tests run against real Postgres and Redis in CI service containers; Neo4j integration tests run in docker compose.
