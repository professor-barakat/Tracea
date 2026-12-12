# Relational model (BE-02)

Source: `prisma/schema.prisma`. Migrations: `prisma/migrations/` (`init`, then `rls`).

```mermaid
erDiagram
  tenants ||--o{ users : has
  tenants ||--o{ data_sources : has
  data_sources ||--o{ api_keys : "authenticates with"
  data_sources ||--o{ raw_events : sends
  raw_events ||--|| normalized_events : "normalized into"
  raw_events ||--o| idempotency_records : "deduplicated by"
  normalized_events }o--o| identities : "actor / target"
  normalized_events }o--o| assets : "host"
  identities ||--o{ identity_aliases : "known as"
  groups ||--o{ group_memberships : contains
  identities ||--o{ group_memberships : "member of"
  assets ||--o{ ip_assignments : "had IP (time-bounded)"
  assets ||--o{ asset_vulnerabilities : has
  vulnerabilities ||--o{ asset_vulnerabilities : "found on"
  correlation_rules ||--o{ correlation_matches : produces
  correlation_matches }o--|| incidents : "creates / extends"
  incidents ||--o{ incident_events : contains
  incidents ||--o{ incident_evidence : "backed by"
  incidents ||--o{ incident_entities : involves
  incidents ||--o{ incident_transitions : "state history"
  incidents ||--o{ risk_scores : scored
  incidents ||--o{ attack_path_results : analysed
  incidents ||--o{ ai_outputs : explained
  incidents ||--o{ response_actions : "responded to"
  response_actions ||--o{ approvals : "approved by"
  playbooks ||--o{ response_actions : proposes
```

## Rules the model enforces

- **Tenant isolation**: every tenant-owned table has `tenant_id` and an RLS policy
  `tenant_id = app_current_tenant()`. The API sets `app.tenant_id` with `set_config(..., true)` at the start of each
  request transaction; `tracea_app` has `NOBYPASSRLS`. Tested in `test/integration/rls.test.ts`.
- **No natural keys**: assets are not unique by hostname (two tenants, re-imaged hosts); identities are unique by
  `(tenant_id, sid)` only; IP → asset is time-bounded in `ip_assignments`.
- **Idempotent ingestion**: `idempotency_records (tenant_id, source_id, key)` unique; `normalized_events
  (tenant_id, raw_event_id)` unique; correlation `match_key` unique; response `idempotency_key` unique.
- **Outbox**: every state change that another component must react to writes an `outbox_events` row in the same
  transaction. The dispatcher (owner role) moves rows to BullMQ queues; at-least-once, consumers idempotent.
- **Immutability**: `raw_events.payload` and `audit_log` rows cannot be changed (triggers). The audit log is
  hash-chained (`prev_hash` → `hash`).
- **Explainability**: risk scores, AI outputs and attack-path results store their inputs hash and version, so the
  same inputs give the same stored result and a changed result can be traced to changed inputs.
