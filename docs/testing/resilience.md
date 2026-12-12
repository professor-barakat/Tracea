# Resilience (BE-36)

Tests: `apps/worker/test/resilience.test.ts` (runs in CI with the other integration tests against Postgres).
They use one Mimikatz recording (1,520 events) in a fresh tenant.

| Failure | What the test does | Result |
|---|---|---|
| Worker dies mid-batch | Claims a batch, writes 200 events, never marks the rows done; a second worker tries the same rows, then the lease runs out | The second worker cannot take the rows while the lease holds. After it runs out every event is normalized exactly once (no duplicates, nothing left behind). |
| Bad input | A record no normalizer understands sits in the middle of the batch | That record is marked `failed` with its error and kept; the other 1,520 go through. |
| Poison job | A job that throws every time sits in the same batch as a good job | The good job completes. The poison job alone counts attempts and, after 5, goes to the dead-letter table. |
| AI switched off | The pipeline runs with no AI service configured | Incident, risk score and response plan are all produced; AI jobs complete as "nothing to do". |
| AI service down | The AI call fails with connection refused | The job backs off (it is not due again straight away), fails 5 times, goes to dead letters. The incident, its status and its risk are untouched. A replay finishes the job once the service is back. |
| Neo4j down | The graph projector throws | Graph commands stay queued with the error and retry. Incidents and the graph the API serves (built from Postgres) are unaffected. When Neo4j is back the same commands go through. |
| Database down | The worker's database is unreachable | The worker logs the failure and keeps running (it backs off up to 30 s between tries) instead of crashing. Nothing is claimed, so nothing is stuck. |

The original plan also listed a Redis outage. TRACEA has no Redis: the work queue is a Postgres outbox
(ADR-0003), so a database outage covers it.

## Fixed while writing these tests

- **One bad job took its batch-mates down.** A batch failed as a whole, so a good job next to a poison job also
  counted an attempt and could end up in dead letters. A failed batch is now retried row by row.
- **The worker crashed when the database went away.** A connection error in the main loop ended the process.
  The loop now catches it, logs it, backs off and carries on.
- **Dead-letter replay could only be done per queue.** `--replay-dead-letters <queue> --tenant <id>` now replays
  one tenant's rows only.
- **The API listed reports for an incident of another tenant** as an empty list instead of "not found". It now
  answers 404, like the other incident routes (found by the security tests).

Runbook for dead letters and outages: [operations.md](../runbooks/operations.md).
