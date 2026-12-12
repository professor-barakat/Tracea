# ADR-0008: Risk factor semantics (OPEN-05)

- Status: Proposed (implemented as `risk-v1`)
- Owner: SOC
- Target: W5
- Code: `packages/domain/src/risk/score.ts`, `packages/domain/src/risk/analyze.ts`

## Decision

The incident risk score (0–100) is a **weighted sum of named factors**, so every score can be explained line by
line. There is no learned model in v1; an XGBoost ranker from the September notes is an optional later add-on
and must keep this factor list as its explanation.

| Factor | Weight | Input |
|---|---|---|
| severity | 20 | incident severity (info 0 … critical 1) |
| stage | 20 | furthest ATT&CK tactic reached (execution 0.35 … lateral movement 0.85, exfiltration/impact 1) |
| asset_criticality | 15 | most critical involved asset |
| privileged_identity | 10 | any involved account in a privileged group |
| blast_radius | 15 | crown jewels reachable (0.6 + 0.2 each), else 0.1 per reachable asset up to 0.5 |
| path_to_crown_jewel | 10 | 1 if a crown jewel is already involved; else 1.5 / hops × class factor of the weakest hop |
| exploitable_vulnerability | 5 | remote vulnerability with CVSS ≥ 9 on an involved asset |
| spread | 5 | (hosts − 1) / 3 |

The sum is multiplied by `0.5 + 0.5 × confidence` (low confidence can halve a score, never raise it) and by a
recency factor (1 within 24 h of last activity, 0.9 within 72 h, then 0.75).
Bands: ≥ 80 critical, ≥ 60 high, ≥ 35 medium, ≥ 15 low.

Crown jewels: assets with criticality `critical` or role `domain_controller`, and identities in a privileged group.

Paths and blast radius use OBSERVED + INFERRED edges by default. The "what-if" view adds POTENTIAL edges (group
admin rights from reference data, zone reachability to an asset with a remote vulnerability) and is shown separately;
it never changes the stored score.

Every stored score keeps `model_version`, the factor list and an `inputs_hash` (`risk_scores` table), so a score can
be reproduced and two versions compared.

## Consequences

- On APT29 every incident lands in the high band (60–72). Day 2's account-manipulation incident has an observed
  one-hop path to the domain controller.
- Weights are a starting point for SOC-11 tuning on the training split; changing them bumps `risk-v2`.
