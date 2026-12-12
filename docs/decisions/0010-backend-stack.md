# ADR-0010: Backend implementation stack

- Status: Accepted (amended)
- Owner: Backend

## Decision
| Concern | Choice | Why |
|---|---|---|
| Language | TypeScript (Node 22) for api, worker, web; Python 3.12 for ai-service | Plan §21 |
| HTTP framework | Fastify 5 with JSON Schema validation and @fastify/swagger | Validates requests with the same JSON Schemas as `packages/contracts`, fast, little boilerplate |
| ORM / migrations | Prisma 6 | Plan BE-02/BE-06 |
| Queue | Postgres transactional outbox (`outbox_events`), polled by `apps/worker` with `FOR UPDATE SKIP LOCKED` leases (amended, see below) | Plan §7.4 |
| Graph | In-memory projection rebuilt from the graph outbox log by default; Neo4j 5 Community via `neo4j-driver` when `GRAPH_BACKEND=neo4j` (amended, see below) | Plan §10 |
| Auth | Argon2id (`argon2`), JWT via `jose`, rotating refresh tokens stored hashed | BE-07 |
| Tests | Vitest (TS), pytest (AI) | One runner per language |
| Shared logic | `packages/domain`: pure functions (normalizers, rules, risk, state machine, path logic) with no I/O | Unit-testable without databases |

## Consequences
Domain logic is tested without Postgres, Redis or Neo4j. Integration tests run against real Postgres and Redis in CI service containers; Neo4j integration tests run in docker compose.

## Amendment (implementation, Dec 2026)
1. **Outbox instead of BullMQ.** Every stage already writes its next step to `outbox_events` in the same transaction as its
   data, so the outbox *is* the queue: a worker claims rows with `UPDATE … WHERE id IN (SELECT … FOR UPDATE SKIP LOCKED)`
   and a 120 s lease, retries with exponential backoff, and after 5 attempts moves the row to `dead_letters`. This removes
   the dual-write between Postgres and Redis (an event can't be committed without its job, or the other way round) and one
   moving part from the demo. Redis is no longer required; BullMQ can be put back behind the same `claim/complete/fail`
   interface if throughput ever needs it.
2. **Graph in memory by default.** Graph commands are kept in the outbox as an append-only projection log. The API and the
   risk stage rebuild each tenant's graph from that log incrementally (`GraphCache`), which is fast for lab-sized tenants
   (a few thousand nodes) and needs no extra service. Setting `GRAPH_BACKEND=neo4j` and `NEO4J_URI` makes the worker also
   project every command into Neo4j with whitelisted `MERGE` Cypher (`neo4j/queries`), for Neo4j Browser and larger data.
