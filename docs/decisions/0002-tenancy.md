# ADR-0002: Demo tenancy model (OPEN-07)

- Status: Proposed
- Owner: Backend

## Decision
Build multi-tenant from day one: every tenant-owned table has `tenant_id`, every Neo4j node has `tenantId`, every query filters by tenant, and PostgreSQL row-level security backs the application filter (BE-32). The demo runs **two tenants**: `dmevals` (APT29 dataset) and `theshire` (atomic datasets). Two tenants make tenant isolation visible in the demo and in BE-37 tests.

## Consequences
Unique keys are always `(tenant_id, …)`. Graph uniqueness constraints include `tenantId`. Cross-tenant joins are forbidden and covered by tests.
