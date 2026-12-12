# Correlation rules v1 (SOC-05, SOC-06)

Code: `packages/domain/src/correlation/rules.ts`. Engine: `engine.ts`. Rules run on enriched, ATT&CK-mapped,
de-duplicated events in event-time order. Every match carries its evidence events in order and one explanation
line per step, so an analyst (and later the AI) can cite exactly why it fired.

| Rule | What it looks for | Key | Window | Severity |
|---|---|---|---|---|
| R1 lure to interpreter | A user opens a file that runs code (RTLO name, Office or explorer spawning an interpreter), then a descendant process runs a script host or LOLBin | host + user, process lineage | 30 min | high |
| R2 execution then evasion | Execution (T1059/T1204/T1218/T1047) followed by UAC bypass, defense evasion or privilege escalation on the same host | host | 60 min | high |
| R3 lateral movement | Explicit credentials or PsExec client toward host B, then a service install, admin share or remote service shell on B | target host | 10 min | high |
| R4 credentials then collection | Credential access by an account followed by archive/staging by the same account | user | 2 h | critical |
| R5 account manipulation | Account created, password reset or added to a privileged group | target account | single event | critical |
| R6 multi-tactic host | 3+ distinct ATT&CK tactics with confidence ≥ 0.6 on one host | host | 60 min | medium |
| R7 high-severity single | One detection with severity ≥ 85 and confidence ≥ 0.85 (NTDS dump, DCSync, log clearing…) | host | — | high |
| R8 password spray | Failed logons for 5+ accounts from one source | source | 10 min | medium |
| R9 remote execution | A named user logs on over the network from another machine (type 3, not loopback, not a computer or builtin account), then WMI, a remote service, a scheduled task, DCOM or PsExec runs on that host for the same user | host + user | 5 min | high |

Rules are versioned (`ruleVersion`); a change to a rule's logic bumps its version and is listed in the
changelog below. Tuning uses the training and validation splits only; the test split is reported, never tuned on.

## Results on APT29 (`dmevals`)

Day 1 is in the train split, day 2 in the frozen test split (reported only).

- Day 1: R1 ×2, R2 ×23, R3 ×4, R6 ×3, R7 ×3, R9 ×8 → one critical incident.
- Day 2: R2 ×33, R3 ×3, R5 ×1, R6 ×3, R7 ×8 → two critical incidents.

Recall, precision and fragmentation over all labeled recordings are in
[grouping-evaluation.md](grouping-evaluation.md).

## De-duplication

Events with the same semantic key (host, actor, process, command line, endpoints incl. source port, object path,
logon id, script block id and text hash) within 2 s are marked `duplicate_of` the first one. They are stored but
do not feed correlation. On APT29 day 1 most of these are Sysmon 12 registry key events repeated in bursts by
the same process.

## Changelog

- v1 (12 Dec 2026): first eight rules.
- R9 v1 (12 Dec 2026): new rule for remote execution after a network logon (SOC-17 tuning). On train and
  validation it adds 6 correctly detected lateral movement recordings and no incident off the label.
- Mapping 2026.12.2 (12 Dec 2026): `cred.lsass_access_script` maps LSASS reads by a script host (PowerShell,
  WSH, mshta…) or by a binary under a user, ProgramData or Temp folder to T1003.001 with confidence 0.9, so R7
  raises it alone. Task Manager, antivirus and other system binaries keep the old, lower-confidence mapping.
