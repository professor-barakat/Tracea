# Performance (BE-38)

Script: `apps/api/scripts/perf.ts`. It seeds a fresh tenant, ingests APT29 day 1 through the API, lets one worker
drain the backlog, times graph traversal, then sends 200 requests to each main read endpoint.

```
pnpm --filter @tracea/api perf --out docs/testing/performance-results.json
```

Raw numbers of the last run: [performance-results.json](performance-results.json).

**Setup of the run:** one machine with 4 vCPU (Xeon 2.3 GHz) and 16 GB, running Postgres 16, the API and one
worker. Requests use Fastify's in-process `inject`, so the times are the server's own work with no network.
`PERF_REQUESTS` changes the request count. The general rate limit is lifted for the run with
`RATE_LIMIT_PER_MIN`.

## Results

| Measure | Result |
|---|---|
| Batch ingestion | 18,749 events in 19 batches of 1,000 in 5.9 s: **about 3,170 events/s**. One batch takes 305 ms (p50), 431 ms (p95). |
| Queue backlog | 18,817 outbox rows waiting, drained by one worker in 19.3 s: **about 970 events/s** end to end. Normalize 11.5 s, correlate 6.2 s, graph projection 0.3 s, risk, response and the rest under 1 s each. |
| Graph build (APT29 tenant) | 133 nodes, 172 edges, built from Postgres in 61 ms (cached afterwards). |
| Attack paths (APT29) | 11 paths from 7 assets in under 0.2 ms. |
| Attack paths (synthetic, 3,040 nodes, 5,567 edges) | 50 paths (the cap) from 10 sources: 4.1 ms p50, 14.3 ms p95. Blast radius reaches 789 nodes in 1.5 ms p50, 3.4 ms p95. |
| API, all 1,600 requests | **p50 17.9 ms, p95 52.7 ms, p99 57.4 ms**, max 71 ms. |

### API latency by endpoint (ms, 200 requests each)

| Endpoint | p50 | p95 | p99 |
|---|---|---|---|
| `GET /v1/incidents` | 3.5 | 6.5 | 10.5 |
| `GET /v1/incidents/:id` | 8.5 | 11.5 | 13 |
| `GET /v1/incidents/:id/timeline` | 31.4 | 35.8 | 37.4 |
| `GET /v1/incidents/:id/graph` | 18.9 | 22.3 | 24.5 |
| `GET /v1/incidents/:id/analysis` | 20.9 | 26.6 | 28 |
| `GET /v1/incidents/:id/replay` | 51.9 | 58.3 | 65.3 |
| `GET /v1/incidents/:id/prediction` | 18.1 | 23.3 | 26 |
| `GET /v1/actions` | 3.8 | 4.9 | 7.2 |

## Reading the numbers

- Every endpoint answers in well under a tenth of a second at p95. The slowest is the time machine
  (`/replay`), which rebuilds the graph state at each step of the incident.
- The timeline reads all of the incident's events, so its time grows with the incident's size. A far larger
  incident would need the timeline endpoint to page.
- Normalization is the slowest stage. One worker keeps up with about 970 events/s. Several workers can share the
  queue (rows are claimed with `FOR UPDATE SKIP LOCKED`), so throughput grows with workers until Postgres is the
  limit.
- The synthetic graph is about 20 times the lab graph. Traversal stays in milliseconds because paths are capped
  (50 paths, depth 6, 5 s timeout) and the cap is reported as `truncated`.
- These are single-machine numbers for a graduation project setup, not a load test of a production cluster.
