# TRACEA datasets

Decision record: [ADR-0006](../docs/decisions/0006-dataset.md).

| Path | What | Task |
|---|---|---|
| `curated/apt29-day1/`, `curated/apt29-day2/` | APT29 Evals host logs (Sysmon, Security, PowerShell, System) and Zeek network logs, filtered to the event types TRACEA uses | SOC-01 |
| `curated/atomic/SDWIN-*.jsonl.gz` | 97 OTRF atomic Windows datasets, one labeled incident each | SOC-01 |
| `labels/apt29.json` | APT29 ground truth: entities, key events, techniques, expected incident | SOC-01, SOC-05 |
| `labels/atomic-metadata.json` | ATT&CK technique and tactic labels for each atomic dataset (from OTRF metadata) | SOC-01 |
| `splits/manifest.json` | Incident-level train/validation/test split with SHA-256 checksums | SOC-02 |
| `reference/dmevals.json`, `reference/theshire.json` | Identities, groups, local admins, assets, criticality, IP history, reachability, vulnerabilities | SOC-08 |
| `scripts/` | fetch raw files, rebuild the slice, rebuild the manifest, check the test freeze | all |

## Tenants
- `dmevals`: APT29 lab (domain `dmevals.local`, hosts SCRANTON, NASHUA, UTICA, NEWYORK (DC), WEC).
- `theshire`: OTRF "Mordor shire" lab used by the atomic datasets (domain `theshire.local`, WORKSTATION5/6/7, MORDORDC).

## What was filtered and why
`scripts/curate_otrf.py` keeps process, network, remote-thread, LSASS-access, suspicious file and registry, DNS, pipe, WMI, logon, privilege, account and group change, Kerberos, share-access, service-install and PowerShell script-block events. It drops image loads, handle operations and other high-volume noise, and drops the pre-rendered `Message` field. APT29 day 1 goes from 196,081 to 18,749 events, day 2 from 587,286 to 22,746. The script is deterministic.

## Replaying into TRACEA
```bash
TRACEA_API_KEY=<key printed by the seed> pnpm replay \
  --file ../../datasets/curated/apt29-day1/windows.jsonl.gz --rebase-to now [--speed 10] [--url http://localhost:3000]
```
The replay tool sends events through the public ingestion API, exactly like a real source.

## Licence
OTRF Security-Datasets is MIT licensed (Copyright (c) 2021 Open Threat Research Forge). Synthetic reference values are marked `"provenance": "synthetic"` and are never used as ground truth.

## Warning
The raw data contains lab credentials typed on command lines (for example PsExec `-p`). They are from a public lab, but TRACEA treats them as secrets and redacts them during normalization.

## Known quirk: Zeek clock
The APT29 Zeek sensor's clock was about two days behind the Windows hosts (Zeek `ts` starts on 2020-04-30, Sysmon
`UtcTime` on 2020-05-02). Replay each file with `--rebase-to now`, which aligns each file's first record to the same
moment; network-to-host joins in TRACEA use time windows and the IP assignment history, not exact timestamps.
