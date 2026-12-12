# ADR-0004: TRACEA canonical schema with OCSF mapping noted (OPEN-02)

- Status: Proposed
- Owner: Backend with SOC

## Decision
Use a TRACEA-owned `NormalizedEvent` v1.0 (packages/contracts/schemas/normalized-event.v1.json). Each field names its closest OCSF 1.x attribute in `docs/contracts/ocsf-mapping.md` so a later OCSF export is a mapping exercise, not a redesign. We do not adopt OCSF directly because the graph needs identity and asset resolution fields (resolution status, SID+domain keys, validity windows) that OCSF leaves to vendors.

## Consequences
Contract changes need a version bump and notice to all teams (PM-04 freeze rule).
