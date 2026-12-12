## What changes

Before:

After:

## Plan task

<!-- e.g. BE-12, SOC-09 -->

## How it was tested

- [ ] `pnpm lint` and `pnpm typecheck`
- [ ] `pnpm test` (unit) and, if the change touches the database, `pnpm test:integration`
- [ ] Contract fixtures updated if a schema changed
- [ ] No secrets, passwords or tokens in code, fixtures or logs

## Definition of done

- [ ] Tenant isolation kept (tenant_id on new rows, RLS policy on new tables)
- [ ] Idempotent under retry (queue consumers, API writes)
- [ ] Docs / ADR updated when a decision changed
