# TRACEA plan status

Each task of the 11-week ClickUp plan compared with this repository on 12 Dec 2026.

Done means the deliverable is in the repo and tested. Team means the task is a meeting, review, sign-off or pilot that people have to do.

| Task | Week | Status | Note |
|---|---|---|---|
| PM-01 Kickoff: roles, ClickUp workflow, working agreements & Definition of Done | 1 | Team | Meeting, milestone or sign-off |
| PM-02 Confirm team size, weekly capacity and demo tenancy model (OPEN-13, OPEN-07) | 1 | Team | Meeting, milestone or sign-off |
| PM-03 Set up ADR register and assign owners for OPEN-01..OPEN-13 | 1 | Partly | Register and ADRs 0001-0010 exist; stubs 0011-0014 (OPEN-03/04/06/09) still need titles from the architecture document |
| SOC-01 Select primary dataset, version and labels; confirm identity/asset fields exist (OPEN-11) | 1 | Done |  |
| SOC-02 Define incident-level train/validation/test split and freeze the test set | 1 | Done |  |
| SOC-03 Define canonical event field requirements, severity semantics and entity identifiers | 1 | Done |  |
| BE-01 Draft canonical event schema v1.0 and ingestion envelope (JSON Schema) (OPEN-01, OPEN-02) | 1 | Done |  |
| BE-02 Design PostgreSQL ERD and Prisma models for the first vertical slice | 1 | Done |  |
| BE-03 Design Neo4j node/relationship schema, stable keys and tenant constraints | 1 | Done |  |
| BE-04 Create monorepo workspace (pnpm, apps/, packages/, prisma/, neo4j/, docs/) with CI lint + test | 1 | Done |  |
| BE-05 Docker Compose foundation: postgres, neo4j, redis (AOF, noeviction), api, worker, ai-service, frontend | 1 | Done |  |
| AI-01 AI provider and deployment decision: privacy, cost, latency, local option (OPEN-08) | 1 | Done |  |
| AI-02 Draft AIAnalysisRequest / AIAnalysisResult JSON schemas v1.0 | 1 | Partly | Pydantic models exist; JSON Schemas not added to packages/contracts |
| AI-03 FastAPI service skeleton (api, services, workflows, schemas, evaluation) with health endpoint and Dockerfile | 1 | Done |  |
| FE-01 UI sketches: incident list and incident detail (timeline, entities, graph, risk, AI, actions) | 1 | Not done | Wireframes (the console was built directly) |
| PM-04 MILESTONE M1: Contract review and approval v1.0 (canonical event, ERD, graph model, AI schemas) | 1 | Team | Meeting, milestone or sign-off |
| BE-06 Prisma migrations: access, sources, ingestion and outbox tables | 2 | Done |  |
| BE-07 Auth: login / refresh / logout, JWT with refresh-token rotation, Argon2id hashing | 2 | Done |  |
| BE-08 Source registration and per-source hashed, revocable API keys | 2 | Done |  |
| BE-09 Ingestion API: POST events/batches, envelope validation, idempotency, raw_event + outbox in one transaction, 202 | 2 | Done |  |
| BE-10 Contract fixtures and contract-test package (packages/contracts) | 2 | Done |  |
| SOC-04 Field mapping from each dataset source type to the canonical schema | 2 | Partly | Mapping is in the normalizers; docs/contracts/field-mapping.md not written |
| SOC-05 Build labeled scenario fixtures (5+) with expected incidents | 2 | Partly | APT29 day 1 and 2 scenarios are tested; no set of 5+ fixtures with a benign look-alike |
| SOC-06 Formal spec of correlation rule #1 (Office -> PowerShell -> remote logon within 30 min) | 2 | Done | docs/soc/correlation-rules.md covers R1-R8 |
| SOC-07 Approve incident state machine, role permissions and reopen / merge policy (OPEN-12) | 2 | Done | ADR written and implemented; the team still has to approve it |
| SOC-08 Prepare identity/asset reference data from dataset (AD users, groups, hosts, criticality) | 2 | Done |  |
| AI-04 Build AI evaluation set from validation incidents (expected key facts per incident) | 2 | Not done | AI evaluation set with expected key facts |
| AI-05 Prompt-injection guardrails design and system prompt v0 | 2 | Partly | Guardrails in code; docs/ai/guardrails.md not written |
| AI-06 Pydantic models and strict output validation for AIAnalysisResult | 2 | Done |  |
| FE-02 React + TypeScript app scaffold, routing, API client and mock data | 2 | Partly | Scaffold, routing and API client done; no mock mode |
| BE-11 Outbox dispatcher -> BullMQ with stable job IDs and delivered marking | 3 | Done another way | PostgreSQL outbox with SKIP LOCKED instead of BullMQ/Redis (ADR-0010) |
| BE-12 Normalization worker per source type (preserve unmapped data, normalizer version) | 3 | Done |  |
| BE-13 Deduplication: delivery dedup (tenant/source/vendor ID or payload hash) + semantic duplicate marking | 3 | Done |  |
| BE-14 Processing status, sweeper re-queue and failed-job / dead-letter workflow | 3 | Done |  |
| BE-15 Minimal enrichment: identity (SID+domain, aliases) and asset lookup with unresolved markers | 3 | Done |  |
| BE-16 Tests: 202 after persistence, duplicate delivery, traceability | 3 | Done |  |
| SOC-09 Validate normalization output on 20+ sample events per source; log mapping defects | 3 | Team | Analyst review, UAT, evaluation or pilot |
| SOC-10 MITRE ATT&CK mapping table for dataset event types (technique, tactic, confidence) | 3 | Partly | Mapping table is in code with measured accuracy; no versioned CSV |
| AI-07 Implement /analyze endpoint: summary task, schema validation, timeouts, token budget | 3 | Done |  |
| AI-08 Evidence grounding check: cited evidence IDs must exist in the supplied context | 3 | Done |  |
| FE-03 Login page and auth flow (token refresh) | 3 | Done |  |
| BE-17 Correlation engine framework: versioned rules, signals, persisted results, concurrency 1 | 4 | Done |  |
| BE-18 Implement correlation rule #1 | 4 | Done |  |
| BE-19 Incident service: create / update, evidence links, status history | 4 | Done |  |
| BE-20 Neo4j constraints and idempotent graph projector (versioned commands, incident-linked events only) | 4 | Done |  |
| BE-21 Incident and graph REST APIs (list, detail, timeline, evidence, graph) + OpenAPI | 4 | Done |  |
| FE-04 Incident list and basic incident detail wired to the real API | 4 | Done |  |
| SOC-11 Run scenario #1 end-to-end and sign off the expected incident | 4 | Team | Analyst review, UAT, evaluation or pilot |
| AI-09 Backend -> AI contract tests using backend fixture payloads | 4 | Partly | Service tests use a request fixture; no contract test from backend payloads |
| AI-10 Prompt v1 for summary and narrative (observed vs inferred) evaluated on validation set | 4 | Partly | Summary and narrative done; not evaluated on the validation set |
| PM-05 MILESTONE M2: First end-to-end vertical slice demo | 4 | Team | Meeting, milestone or sign-off |
| BE-22 AD import: identities, groups, nested membership, privileges with validity intervals | 5 | Partly | Users, groups and nesting load from reference data at seed time; no import API |
| BE-23 Time-aware IP assignment history and asset criticality history | 5 | Done |  |
| BE-24 Vulnerability context import (CVE observations per asset) | 5 | Partly | Vulnerabilities load at seed time; no import API |
| BE-25 Implement correlation rules #2 to #5 | 5 | Done |  |
| BE-26 Incident lifecycle: transitions, assignment, notes, merge candidates and split | 5 | Partly | Transitions, assignment and notes done; automatic merge done; no manual merge or split |
| BE-27 Backend AI orchestration: request builder (curated context), async AI job, persist results | 5 | Done |  |
| SOC-12 Specify correlation rules #2 to #5 with exclusions and expected outputs | 5 | Done | docs/soc/correlation-rules.md covers R1-R8 |
| SOC-13 Test scenarios: username collision, IP reassignment, multi-session, missing AD context | 5 | Not done | Username collision, IP reassignment, multi-session and missing AD scenarios |
| SOC-14 Define risk factor semantics, ranges and missing-factor behavior (OPEN-05) | 5 | Done |  |
| AI-11 Narrative steps with evidence classification and limitations | 5 | Done |  |
| AI-12 Recommendations task with rationale and evidence | 5 | Done |  |
| FE-05 Timeline view and entities panel | 5 | Done |  |
| BE-28 Access-edge derivation rules (ADMIN_TO, CAN_ACCESS via groups, CAN_ACCESS via reachability + vuln) | 6 | Done |  |
| BE-29 Bounded attack-path API (shortest, weighted, enumeration) with depth, count and time limits | 6 | Done |  |
| BE-30 Blast radius API (observed vs potential impact sets) | 6 | Done |  |
| BE-31 Risk engine v0: likelihood/impact, coverage, versioned snapshots and explanation | 6 | Done |  |
| BE-32 RBAC roles and guards, tenant row-level security, audit logs | 6 | Done |  |
| SOC-15 Grouping baseline: measure precision / recall on validation split | 6 | Not done | Precision/recall baseline and false-positive tuning not measured |
| SOC-16 Review access-edge semantics and path classification (observed / inferred / potential) | 6 | Team | Analyst review, UAT, evaluation or pilot |
| SOC-17 False-positive review of rules; tune thresholds and exception list | 6 | Not done | Precision/recall baseline and false-positive tuning not measured |
| SOC-18 Response playbooks (simulated) and approval policy per role (OPEN-10) | 6 | Done | ADR written and implemented; the team still has to approve it |
| AI-13 Attack-path explanation and next-step hypotheses (clearly labeled) | 6 | Done |  |
| AI-14 End-to-end AI integration in the integration environment on scenario #1 | 6 | Done |  |
| FE-06 Attack graph visualization (Cytoscape) with distinct edge styles per evidence class | 6 | Done |  |
| BE-33 Response actions: proposals, approvals with expiry, simulated execution, audit | 7 | Done |  |
| BE-34 Graph rebuild job and authorized replay tooling | 7 | Done |  |
| BE-35 Observability: structured logs, correlation IDs, metrics (queue depth, graph lag, AI errors), readiness | 7 | Done |  |
| BE-36 Resilience tests: Redis outage, Neo4j outage, worker crash, poison job, AI off | 7 | Not done | Resilience tests (database down, worker crash, poison job, AI off) |
| SOC-19 Validate risk ranking on labeled incidents; propose weights v1 | 7 | Team | Analyst review, UAT, evaluation or pilot |
| SOC-20 Analyst UAT round 1 on incident detail workflow | 7 | Team | Analyst review, UAT, evaluation or pilot |
| AI-15 Guardrail hardening: rate limits, per-tenant usage, redaction, injection test suite | 7 | Partly | Redaction and grounding done; no per-tenant usage limits or injection test suite |
| AI-16 AI evaluation on validation set: evidence validity and hallucination checks | 7 | Not done | AI evaluation reports and model card |
| FE-07 Risk panel, AI panel, attack paths, blast radius and analyst actions | 7 | Done |  |
| FE-08 Audit view and response approval UI | 7 | Done |  |
| SOC-21 Held-out test-set evaluation: grouping P/R, FP/FN, path validity, risk usefulness | 8 | Team | Analyst review, UAT, evaluation or pilot |
| SOC-22 Analyst UAT round 2 and sign-off of the 12 required test scenarios | 8 | Team | Analyst review, UAT, evaluation or pilot |
| AI-17 Held-out AI evaluation, evaluation report and model card | 8 | Not done | AI evaluation reports and model card |
| BE-37 Security tests: RBAC, tenant isolation, injection, rate limits, secret redaction | 8 | Partly | RBAC and tenant isolation are tested; no security test report |
| BE-38 Performance tests: batch ingestion, queue backlog, graph traversal, API p95 | 8 | Not done | Performance tests and p95 numbers |
| BE-39 Fix blocking defects from UAT and evaluation | 8 | Team | Fixes after UAT and the pilot |
| BE-40 Documentation: README setup, final OpenAPI, ADRs, runbooks | 8 | Done |  |
| FE-09 UI polish: empty, error and loading states | 8 | Done |  |
| PM-06 MILESTONE M3: Feature freeze and Release Candidate v1.0 (system acceptance checklist) | 8 | Team | Meeting, milestone or sign-off |
| BE-41 Provision demo/staging environment with hardened compose and pinned images | 9 | Not done | Staging server, TLS, backup restore test, alerts, drills, v1.0.0 tag |
| BE-42 Secrets management, TLS and network isolation (databases not public) | 9 | Not done | Staging server, TLS, backup restore test, alerts, drills, v1.0.0 tag |
| BE-43 PostgreSQL (and Neo4j) backups, restore test, RPO/RTO documented | 9 | Not done | Staging server, TLS, backup restore test, alerts, drills, v1.0.0 tag |
| BE-44 Monitoring and alerting: queue backlog, repeated failures, graph projection lag | 9 | Not done | Staging server, TLS, backup restore test, alerts, drills, v1.0.0 tag |
| AI-18 Deploy AI service: provider keys, usage limits, verified AI kill-switch | 9 | Not done | Deploy to staging |
| FE-10 Frontend production build, runtime config and deployment to staging | 9 | Not done | Deploy to staging (production build and Dockerfile are ready) |
| FE-11 Maintenance: UI fixes and usability improvements from the SOC pilot | 10 | Team | Fixes after the pilot |
| FE-12 Demo UI walkthrough, screenshots and user guide for the final package | 11 | Not done | Screenshots and user guide |
| SOC-23 Load sanitized demo dataset to staging and smoke-test all scenarios | 9 | Team | Analyst review, UAT, evaluation or pilot |
| PM-07 MILESTONE M4: Staging go-live | 9 | Team | Meeting, milestone or sign-off |
| BE-45 Maintenance: daily triage and bug fixes from staging | 10 | Team | Fixes after UAT and the pilot |
| BE-46 Runbook drills: replay failed jobs, graph rebuild, credential rotation, disable connector / AI | 10 | Not done | Staging server, TLS, backup restore test, alerts, drills, v1.0.0 tag |
| SOC-24 Pilot SOC operation on staging: investigate scenarios, log defects and false positives | 10 | Team | Analyst review, UAT, evaluation or pilot |
| SOC-25 Rule tuning v1.1 and exception list update | 10 | Team | Analyst review, UAT, evaluation or pilot |
| AI-19 Prompt / model tuning from pilot feedback (versioned) | 10 | Team | Tuning after the pilot |
| AI-20 AI monitoring: latency, error rate, cost per incident | 10 | Not done | AI latency, error and cost monitoring |
| BE-47 Final regression, restore test and v1.0.0 release tag | 11 | Not done | Staging server, TLS, backup restore test, alerts, drills, v1.0.0 tag |
| SOC-26 SOC section of the final evaluation report | 11 | Team | Analyst review, UAT, evaluation or pilot |
| AI-21 Final AI evaluation report and limitations | 11 | Not done | AI evaluation reports and model card |
| PM-08 Final documentation package, demo script and rehearsal | 11 | Team | Meeting, milestone or sign-off |
| PM-09 MILESTONE M5: Final demo, handover and retrospective | 11 | Team | Meeting, milestone or sign-off |

Totals: Done 57, Team 23, Not done 20, Partly 14, Done another way 1
