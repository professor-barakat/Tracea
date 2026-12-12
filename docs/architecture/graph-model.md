# Graph model (BE-03)

Neo4j 5 holds a **projection** of Postgres. It can be dropped and rebuilt from `outbox_events` /
`scripts/rebuild-graph` at any time. Every node and edge carries `tenant_id`; every query filters on it.

## Nodes

| Label | Key | Main properties |
|---|---|---|
| `Identity` | `id` (uuid from `identities`) | tenant_id, name, domain, sid, kind, privileged |
| `Asset` | `id` | tenant_id, hostname, fqdn, role, criticality, zone |
| `Group` | `id` | tenant_id, name, domain, privileged |
| `Process` | `id` (uuid v5 of tenant + process guid) | tenant_id, image, command_line_hash, started_at |
| `Incident` | `id` | tenant_id, number, severity, status |
| `Technique` | `id` (uuid v5 of technique id) | technique_id, name, tactics |
| `Vulnerability` | `id` | cve, cvss, exploited |
| `IpAddress` | `id` (uuid v5 of tenant + ip) | ip |
| `NetworkZone` | `id` | name |

Hostnames, IP strings and usernames are **properties**, never keys. Constraints: `neo4j/constraints/001_constraints.cypher`.

## Relationships and evidence classes

Every relationship has `evidence_class`, `confidence`, `first_seen`, `last_seen`, `valid_until`, `evidence_refs[]`.

| Class | Meaning | Example |
|---|---|---|
| `OBSERVED` | Seen directly in a normalized event | 4624 type 3 pbeesly → NASHUA gives `AUTHENTICATED_TO` |
| `INFERRED` | Derived by a documented rule from observed facts | ADMIN$ write + service install by pbeesly on NASHUA gives `ADMIN_TO` |
| `POTENTIAL` | Possible but not seen; from reference data | Domain Admins member gives `ADMIN_TO` every domain asset; zone reachability gives `CAN_REACH` |
| `UNKNOWN` | A link exists but its nature could not be determined | Connection to an IP with no asset at that time |

| Type | From → To | Typical class |
|---|---|---|
| `LOGGED_ON_TO` | Identity → Asset | OBSERVED (4624 interactive/RDP) |
| `AUTHENTICATED_TO` | Identity → Asset | OBSERVED (4624 network, 4648, 4769) |
| `HAS_SESSION` | Asset → Identity | OBSERVED (logon session open) |
| `ADMIN_TO` | Identity/Group → Asset | INFERRED or POTENTIAL |
| `MEMBER_OF` | Identity/Group → Group | OBSERVED (AD import) / INFERRED (4728/4732) |
| `CONNECTED_TO` | Asset → Asset / IpAddress | OBSERVED (Sysmon 3, Zeek conn) |
| `EXECUTED_ON` | Process → Asset | OBSERVED |
| `SPAWNED` | Process → Process | OBSERVED |
| `CAN_REACH` | Asset/NetworkZone → Asset/NetworkZone | POTENTIAL |
| `HAS_VULNERABILITY` | Asset → Vulnerability | OBSERVED (scanner) |
| `ASSIGNED_IP` | Asset → IpAddress | OBSERVED, time-bounded |
| `IN_ZONE` | Asset → NetworkZone | reference |
| `INVOLVES` | Incident → Identity/Asset/Process | OBSERVED |
| `USES_TECHNIQUE` | Incident → Technique | OBSERVED / INFERRED |
| `CREATED_ACCOUNT` | Identity → Identity | OBSERVED (4720) |

## Projection contract

Postgres writes `GraphProjectionCommand` (`packages/contracts/schemas/graph-projection-command.v1.json`) rows to
the outbox with `destination = graph`. The projector:

1. Validates the command.
2. `MERGE`s on `(label, id)`; edges `MERGE` on `(from.id, type, to.id, evidence_class)`.
3. Applies only if `projection_version` is newer than the stored one (out-of-order safe).
4. Widens `first_seen`/`last_seen`, unions `evidence_refs`.
5. `retire_edge` sets `valid_until`; queries ignore edges whose `valid_until` is past the analysis time.

## Path queries

Attack paths and blast radius only traverse edges whose class is in the requested set (default
`OBSERVED, INFERRED`; "what-if" adds `POTENTIAL`). Each returned path lists its weakest evidence class, so the UI and
AI can say "this hop is potential, not observed". Max depth 6, max 50 paths, per-tenant query timeout 5 s.

## Derivation (BE-25, BE-26)

`packages/domain/src/graph/derive.ts` turns three inputs into projection commands:

- **Reference data:** identities, assets, zones (`IN_ZONE`), IP assignments, group membership, group and local
  admin rights (`ADMIN_TO`, POTENTIAL or INFERRED by provenance), zone reachability (`CAN_REACH`, POTENTIAL),
  vulnerabilities.
- **Events (OBSERVED):** interactive/RDP logon → `LOGGED_ON_TO` + `HAS_SESSION`; network logon and Kerberos/NTLM →
  `AUTHENTICATED_TO`; 4648 → `AUTHENTICATED_TO` toward the target plus `HAS_SESSION` on the source; Sysmon 3 →
  `CONNECTED_TO` (asset, or IpAddress as UNKNOWN when no asset holds the IP at that time); process create →
  `EXECUTED_ON`, `SPAWNED`; 4720 → `CREATED_ACCOUNT`; 4728/4732/4756 → `MEMBER_OF`.
- **Correlation (INFERRED):** R3 lateral movement → `ADMIN_TO` from the account to the target host.

When the same edge (from, type, to, class) arrives from two derivations, their `derivation` strings are joined, so
the UI can show both reasons. Cypher equivalents of the path queries are in `neo4j/queries/`.
