# ADR-0003: Push API and dataset import first (OPEN-01)

- Status: Proposed
- Owner: Backend

## Decision
Sources push events to `POST /api/v1/ingestion/events` and `/batches` with a per-source API key. Datasets are loaded through the same API by `scripts/replay` (no back door into the database), so the demo exercises the real path. Pull connectors (SIEM APIs, EDR APIs) are out of MVP scope.

## Consequences
One code path for live and replayed data. The replay tool can rebase timestamps to "now" for demos while keeping the original time in `provenance`.
