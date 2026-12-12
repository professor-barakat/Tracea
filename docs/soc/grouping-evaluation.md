# Incident grouping evaluation (SOC-15, SOC-17)

How well the pipeline turns labeled attack recordings into incidents, measured before and after one round of
tuning. Script: `packages/domain/scripts/eval-grouping.ts`, run with

```
pnpm --filter @tracea/domain eval:grouping            # train + validation
pnpm --filter @tracea/domain eval:grouping --json out.json
pnpm --filter @tracea/domain eval:grouping --test     # adds the frozen test split, report only
```

Each recording in `datasets/splits/manifest.json` runs alone through the same in-memory stages as the worker
(normalize, resolve, ATT&CK map, de-duplicate, correlate, group), with its tenant's reference file. Zeek captures
are left out because they are a different recording from the host logs.

## Measures

- **Recall**: labeled attacks that produced at least one incident about the label.
- **Precision**: produced incidents that are about the label. An incident is about the label when it shares a
  technique (or its parent technique) with the label, or reaches the labeled tactic. The APT29 day is labeled
  `multi_stage`, so only the technique overlap counts there.
- **Fragmentation**: incidents per detected attack. 1.0 means one attack became exactly one incident.

Tuning used train and validation only. The test split was not run while tuning.

## Results

| Split | Version | Attacks | Detected | Recall | Incidents | About the label | Precision | Fragmentation |
|---|---|---|---|---|---|---|---|---|
| train | baseline | 64 | 26 | 40.6% | 43 | 29 | 67.4% | 1.12 |
| train | tuned | 64 | 32 | **50.0%** | 49 | 35 | **71.4%** | 1.09 |
| validation | baseline | 18 | 6 | 33.3% | 12 | 7 | 58.3% | 1.17 |
| validation | tuned | 18 | 10 | **55.6%** | 16 | 11 | **68.8%** | 1.10 |

Baseline: rules v1 (R1–R8) and mapping 2026.12.1. Tuned: R9 added and mapping 2026.12.2.

### By category (detected / labeled)

| Category | Train baseline | Train tuned | Validation baseline | Validation tuned |
|---|---|---|---|---|
| credential access | 5 / 13 | 8 / 13 | 2 / 4 | 3 / 4 |
| defense evasion | 10 / 16 | 10 / 16 | 4 / 5 | 4 / 5 |
| lateral movement | 7 / 16 | 10 / 16 | 0 / 5 | 3 / 5 |
| persistence | 2 / 5 | 2 / 5 | 0 / 1 | 0 / 1 |
| privilege escalation | 1 / 2 | 1 / 2 | — | — |
| multi-stage (APT29 day 1) | 1 / 1 | 1 / 1 | — | — |
| discovery | 0 / 6 | 0 / 6 | 0 / 2 | 0 / 2 |
| execution | 0 / 3 | 0 / 3 | 0 / 1 | 0 / 1 |
| collection, other | 0 / 2 | 0 / 2 | — | — |

## What changed in tuning (SOC-17)

Two misses explained most of the gap in the baseline:

1. **LSASS read by PowerShell was not raised alone.** Mimikatz-style recordings read LSASS from PowerShell or
   from a binary in a user folder. The old mapping gave every LSASS read the same lower confidence, because
   Task Manager and antivirus also read it. The new mapping `cred.lsass_access_script` gives confidence 0.9 only
   when the reader is a script host or runs from a user, ProgramData or Temp folder, so R7 raises it.
2. **Remote execution after a network logon had no rule.** R3 needs PsExec or explicit credentials on the
   source host, which many recordings don't have (only the target was logged). R9 links a user network logon
   from another machine to WMI, a remote service, a scheduled task, DCOM or PsExec on the same host within
   5 minutes.

Every recording that changed became a correct detection:

- credential access: SDWIN-190518202151 (validation), SDWIN-190625103712, SDWIN-200807103913, SDWIN-200922042230
- lateral movement: SDWIN-200724174200, SDWIN-200806022635, SDWIN-200806035621 (validation),
  SDWIN-200917174542, SDWIN-200918145959 (validation), SDWIN-201219070027 (validation)

No new incident off the label appeared. One persistence recording (SDWIN-210314014019) that already had an
off-label R6 incident now also has R7 inside that same incident, because the recording reads LSASS from
PowerShell.

## False-positive review (SOC-17)

Incidents off the label, tuned version: 14 on train, 5 on validation.

- **R7 on event log clearing (T1070.001)** is most of them. The OTRF lab clears the Security log at the start of
  many recordings. That is a real signal in production, so the rule is not suppressed. In the lab data it is a
  known artifact, and analysts should read it as such.
- **R6 multi-tactic host** fires when an attack recording also contains its setup (discovery, tool download).
  The incident is correct about the host; its tactics are wider than the label.
- **R1** twice on recordings whose lure is part of the setup, not the labeled technique.

Benign look-alikes that must never raise an incident are tested in `packages/domain/test/scenarios.test.ts`:
an admin opening PowerShell from the desktop, Word with no child process, an installer from Downloads running
msiexec, Task Manager reading LSASS, a computer account logon followed by a SYSTEM task, and a loopback logon.
All raise nothing.

## Known limits

- **Discovery** recordings (net, whoami, nltest…) are single low-severity events. Raising them alone would flood
  analysts, so they only count inside a wider incident (R6). This is by design.
- **DCOM and WMI without a user network logon** on the target (the logon is by the computer account or missing)
  are not linked by R9.
- **Persistence** through registry run keys or services by an admin, with nothing else around it, stays below
  the single-event threshold.
- Recall is measured per recording. A recording with one detection counts as detected even when only part of
  the chain is in the incident.

## Scenario fixtures (SOC-05)

`packages/domain/test/fixtures/scenarios/expected.json` holds the expected incidents for five labeled train
recordings (APT29 day 1, DCSync, Mimikatz LSASS, SharpSC remote service, DCOM Excel4). The test fails when a
rule or mapping change alters them. After an intended change, run
`pnpm --filter @tracea/domain scenarios:update`, review the diff and commit it with the change.
Identity and asset edge cases (SOC-13: same username in two domains, an IP reused by another machine, one user on
two machines, no directory data) are in `scenarios.test.ts`.
