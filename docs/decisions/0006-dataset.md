# ADR-0006: Primary datasets (OPEN-11, SOC-01)

- Status: Proposed, awaiting SOC lead approval
- Owner: SOC
- Date: 2026-12-12

## Context
TRACEA needs host, identity, network and alert data with real attack sequences, labels for evaluation, and the identity and asset fields the graph needs (SID, user, host, IP, groups, process, logons).

## Options considered
| Dataset | Has identity/AD fields | Host | Network | Labels | Size | Licence | Verdict |
|---|---|---|---|---|---|---|---|
| **OTRF Security-Datasets: APT29 Evals day 1 + 2** | Yes (SIDs, 4624/4648/4672/4720/4769, domain dmevals.local) | Sysmon, Security, PowerShell | Zeek (conn, dns, http, kerberos, smb, dce_rpc) | Public emulation plan steps | 0.4 GB + 1.7 GB raw | MIT | **Primary** |
| **OTRF Security-Datasets: atomic Windows** | Yes (two lab domains) | Sysmon, Security | some | ATT&CK technique per dataset (metadata YAML) | ~1.5 GB raw, 97 datasets | MIT | **Primary for evaluation** |
| CIC-IDS2017 / UNSW-NB15 | No | No | Flows only | Flow labels | Large | Research | Rejected: no identities, no hosts, so no graph |
| Splunk BOTS v3 | Yes | Yes | Yes | Q&A, not labels | Very large, Splunk-only | CC0 | Rejected: needs Splunk to use |
| EVTX-ATTACK-SAMPLES | Partial | EVTX | No | Technique folders | Small | GPL-3.0 | Kept as optional extra |

## Decision
Use **two OTRF Security-Datasets collections (MIT)**:
1. **APT29 Evals day 1 and day 2** (compound, multi-host, Zeek network logs) as the realistic end-to-end scenarios, tenant `dmevals`.
2. **97 atomic Windows datasets** as labeled incidents (one dataset = one incident, techniques from OTRF metadata), tenant `theshire`.

Versions: OTRF Security-Datasets `master` at commit `d9d40ef123d2c87d5d3df28c96bcab4f0faccc87` (fetched 2026-12-12).

The repo keeps a curated slice (about 5 MB gzip) built by `datasets/scripts/curate_otrf.py`. Raw files are fetched by `datasets/scripts/fetch_otrf.sh`.

## Field inventory (confirmed in the curated slice)
| Need | Field(s) | Present |
|---|---|---|
| Identity | TargetUserSid/SubjectUserSid, TargetUserName, TargetDomainName, Sysmon `User` | Yes |
| Host | Hostname (FQDN), Computer | Yes |
| IP | IpAddress (4624), SourceIp/DestinationIp (Sysmon 3), Zeek id_orig_h/id_resp_h | Yes |
| Group membership | 4728/4732/4756 (changes only) | Partial: baseline membership is in `datasets/reference/*.json` |
| Process | Image, ParentImage, CommandLine, ProcessGuid | Yes |
| Logons | 4624 (type 2/3/10), 4648, 4672, 4769 | Yes |
| Labels | APT29 steps (datasets/labels/apt29.json), atomic ATT&CK mappings | Yes |
| Asset criticality | none | **Gap: synthetic** in reference data, marked `synthetic` |
| Vulnerabilities | none | **Gap: synthetic** CVE observations, marked `synthetic` |

## Consequences
- Office -> PowerShell (correlation rule #1) does not appear literally in APT29 day 1, which starts with an RTLO `.scr` lure. Rule #1 is specified to cover Office apps and user-executed lures; a synthetic Office variant fixture tests the literal Office path (SOC-05).
- The datasets contain cleartext lab passwords in command lines (PsExec `-p`). This is useful: it tests secret redaction (BE-37, AI-15).
- Name and IP collisions across OTRF labs are kept to test identity resolution (SOC-13).
