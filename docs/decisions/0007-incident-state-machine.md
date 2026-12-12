# ADR-0007: Incident state machine, reopen and merge (OPEN-12)

- Status: Proposed
- Owner: SOC
- Target: W2
- Code: `packages/domain/src/incident/state-machine.ts`, `packages/domain/src/incident/grouping.ts`

## Context

Correlation emits rule matches. Analysts work incidents. We need one rule for how matches become incidents,
when two incidents are really one, and how an incident moves through its life without losing history.

## Decision

**States:** `new → triaged → investigating → contained → resolved → closed`, plus `false_positive` from any
open state. `contained → investigating` and `resolved → investigating` are allowed (reopen).
`closed` and `false_positive` are terminal for automation; only an `admin` can reopen a closed incident.

**Who can move it:** viewers cannot change incidents. Resolving, closing and marking false positive need a
written reason (the system role is exempt for automatic closes, which carry a reason code).

**Concurrency:** every write checks `incidents.version` (optimistic lock). Every transition writes an
`incident_transitions` row and an audit log entry.

**Grouping:** a match joins an open incident when they share a *linkable* entity and their activity is within
4 hours. Linkable entities are assets and named identities (resolved or not) and **resolved** IPs only —
an unresolved IP never links, because DHCP and NAT make IP-only links wrong too often. Builtin accounts
(SYSTEM, LOCAL SERVICE…) and computer accounts are never entities, so they cannot glue unrelated activity.

**Merge:** when one match links two or more open incidents, they merge into the oldest (by first seen, then
id). The others are kept, marked `merged_into`, and closed with reason `merged`; their evidence, entities and
history move over. A merge never happens silently — it writes a transition on both incidents.

**New evidence on a non-open incident:** a `resolved` incident within 24 h of resolution is reopened to
`investigating` and the evidence attaches. After that, or on `closed`/`false_positive`, the evidence starts a
new incident that links to the old one.

**Severity:** max of the matches, raised one step when the incident holds three or more distinct high-value
rules, or both credential access and lateral movement (high → critical); two rules lift medium → high.
The risk score (ADR-0008) is separate from severity and is what the queue sorts by.

**Idempotency:** a rule match has a deterministic `match_key`; adding the same match twice is a no-op, and the
correlation engine ignores redelivered events by event id.

## Consequences

- Validation on APT29 day 1 gives one critical incident (pbeesly on SCRANTON → NASHUA, 5 rules, 42 events);
  day 2 gives two (UTICA/mscott escalation and the `toby` account manipulation). See `test/correlation.test.ts`.
- A 4-hour gap is a guess; tune it on the training split only (SOC-12).
