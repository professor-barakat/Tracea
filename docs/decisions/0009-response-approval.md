# ADR-0009: Response playbooks and approval policy (OPEN-10)

- Status: Proposed (implemented; the default policy needs the team's sign-off)
- Owner: SOC
- Target: W6
- Code: `packages/domain/src/response/`

## Context

The team asked for response that runs fully and automatically. Some actions break a business if they are wrong:
isolating the domain controller locks everyone out; disabling an admin account can stop the people fixing the
incident. The demo runs against a simulated environment, but the policy must be one we would defend for real.

## Decision

**Plan.** Playbooks (`PLAYBOOKS_V1`) turn an incident into actions: triage collection always; kill process,
quarantine lure, isolate host for execution (R1/R2/R7); isolate both ends, revoke sessions and reset the password
for lateral movement (R3); rotate accounts for credential access; disable created accounts and remove added group
memberships (R5); block external IPs for C2 and spraying. One action per (type, target) per incident, with a
deterministic idempotency key; evidence first, isolation last.

**Action risk** is what breaks if the action is wrong, not the incident risk: isolating a critical asset or a
domain controller is critical; disabling a privileged account is critical; a service account high; a normal
user medium; triage, killing a non-system process, quarantine, and blocking an external IP are low.

**Mode per risk level (configurable, env `RESPONSE_MODE_<LEVEL>`):**

| Action risk | Default mode |
|---|---|
| low, medium | auto |
| high, critical | approval required |

Guard rails that hold whatever the per-level modes say:

1. **Crown jewels** (domain controllers, critical assets, privileged accounts): any action that changes them waits
   for approval. Turning this off needs `RESPONSE_CROWN_JEWELS_NEED_APPROVAL=false` explicitly.
2. **Threshold**: nothing that changes state runs automatically unless the incident risk is ≥ 60
   (`RESPONSE_AUTO_MIN_RISK`). Read-only triage always runs.
3. **Kill switch**: `RESPONSE_KILL_SWITCH=true` makes every action manual.

**Approval.** High-risk: analyst, SOC manager or admin. Critical: SOC manager or admin. One approval by default
(configurable). Nobody approves an action they proposed. Rejecting needs a reason. Requests expire after 60 min.
A failed action goes back to approved only when a permitted person asks for a retry.

**Execution.** Through a `ResponseExecutor` interface. The demo uses `SimulatedExecutor` (keeps containment state
in memory, idempotent, supports rollback of isolation, disable, block, quarantine and membership removal). Real
EDR/AD/firewall connectors implement the same interface later. Every state change is recorded on the action and
in the audit log.

**AI.** The AI phase proposes actions through exactly this path with `proposed_by = ai`; it gets no other way to
act, so the policy above applies to it unchanged.

## Consequences

- APT29 day 1: triage, process kill and isolation of SCRANTON and NASHUA and pbeesly's password reset run
  automatically; anything touching NEWYORK (the DC) waits for a person.
- Fully automatic response including crown jewels is one documented config change away, by the team's choice.
