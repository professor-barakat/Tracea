# Contract versioning

- Schemas live in `packages/contracts/schemas/<name>.v<major>.json`. A file is never edited in a breaking way once
  M1 (17 Dec) is tagged; breaking changes get a new major file and both are accepted during migration.
- Additive optional fields are a minor change: bump `schema_version` const only if a consumer must branch on it.
- Every schema has `fixtures/<name>/valid` and `invalid`. CI validates them from TypeScript (Ajv 2020-12) and Python
  (jsonschema Draft 2020-12), so the API, worker and AI service cannot drift apart.
- `normalized_events.schema_version` and `provenance.mapping_version` are stored on every row so a replay can tell
  which mapping produced an event.
- The AI contract (`ai-analyze-request.v1`, `ai-analyze-response.v1`) is generated from the AI service's pydantic
  models with `python -m tracea_ai.schemas --write packages/contracts/schemas`. `apps/ai-service/tests/test_contract.py`
  fails when the committed files differ from the models, and the worker's pipeline test validates the request it
  really builds against `ai-analyze-request.v1` (AI-09).
