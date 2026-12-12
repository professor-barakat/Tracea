# Field requirements (SOC-03)

What each correlation rule, the graph, the risk engine and the AI layer need from a normalized event.
"Required" means the consumer cannot work without it; a missing value must still be present as `null` with a
`resolution` of `unresolved` or `unknown` (Architecture §8.2: unknown is explicit, never guessed).

| Field | Required by | Source fields (OTRF) | Notes |
|---|---|---|---|
| `event_time` | all rules, timeline, replay | Sysmon `UtcTime`; Security/System `EventTime` (local, converted with host offset) else `@timestamp`; Zeek `ts` | Always UTC `Z`. `provenance.time_field` says which one was used. |
| `host.hostname` / `host.fqdn` | rules 1–5, graph `EXECUTED_ON`, blast radius | `Hostname` (FQDN), `Computer` | Short name = first label, upper-cased. Never a key: resolved to `asset_id` via assets + IP history. |
| `host.ip` / `src.ip` / `dst.ip` | rule 3 (lateral movement), IP→asset at time T | Security `IpAddress`, Sysmon 3 `SourceIp`/`DestinationIp`, Zeek `id.orig_h`/`id.resp_h` | `-`, `::1`, `127.0.0.1` → `null`. |
| `actor.identity` (name, domain, sid) | rules 2–5, `LOGGED_ON_TO`, `AUTHENTICATED_TO` | Sysmon `User` (`DOMAIN\\name`); Security `SubjectUserName/Domain/Sid`; 4624 uses `TargetUser*` as actor | SID wins over name when both exist. Machine accounts (`NAME$`) kind=`computer`. |
| `target_identity` | rule 5 (account creation), 4648, 4720/4728/4732 | `TargetUserName/Domain/Sid`, `MemberName/MemberSid` | |
| `process.guid/pid/image/command_line` | rule 1 (lure→script), rule 4 (credential access), `SPAWNED` | Sysmon 1/10, Security 4688 `NewProcessName/CommandLine` | Command lines pass through secret redaction before storage. |
| `process.parent.*` | rule 1, process tree | Sysmon 1 `Parent*`, 4688 `ParentProcessName` | |
| `auth.logon_type`, `auth.logon_id` | rule 3, session linking | 4624/4625 `LogonType`, `TargetLogonId` | Logon type 3 + 10 matter for lateral movement and RDP. |
| `auth.privileges` / `elevated` | rule 3/5 risk, `ADMIN_TO` inference | 4672 `PrivilegeList` | |
| `auth.service_name`, `ticket_encryption` | Kerberoasting check | 4769 `ServiceName`, `TicketEncryptionType` | `0x17` (RC4) is suspicious. |
| `group.*` | rule 5, `MEMBER_OF` | 4728/4732/4756 `TargetUserName` (= group) | |
| `service.*` | rule 3 (PsExec), persistence | System 7045 `ServiceName/ImagePath/AccountName` | |
| `file.path` | rules 1, 4 (archive), persistence | Sysmon 11/23/26 `TargetFilename`, 5145 `RelativeTargetName` | |
| `registry.*` | persistence, UAC bypass | Sysmon 12/13/14 | |
| `network.*`, `dns.*` | rule 3, C2 context | Sysmon 3/22, Zeek conn/dns/smb/kerberos | |
| `script.text` | rule 1, AI evidence | PowerShell 4104 `ScriptBlockText` | Truncated at 4000 chars with `truncated=true`. |
| `technique_refs` | incident tactics, risk, AI | mapping table `packages/domain/src/attack/mappings.ts` | Each ref carries its own confidence and `mapping_id`. |
| `severity`, `confidence` | risk engine | vendor severity + mapping | `score` 0–100. |
| `provenance.raw_event_id` | evidence chains, AI grounding | ingestion | Every claim the AI makes must cite event ids that resolve to raw events. |

## Rule-by-rule minimum

1. **User lure → script interpreter** (T1204 → T1059): `process.parent.image`, `process.image`, `process.command_line`, `host`, `actor`, `event_time`.
2. **Suspicious authentication burst / explicit credentials** (T1078): `category=authentication`, `outcome`, `actor`, `target_identity`, `dst`, `auth.logon_type`.
3. **Lateral movement via admin share + service** (T1021.002, T1569.002): 5140/5145 share name, 7045 service, 4624 type 3, `src.ip`→asset at time T.
4. **Credential access then collection/exfil staging** (T1003, T1560): Sysmon 10 to `lsass.exe`, archive tool execution, `file.path`.
5. **Account / group manipulation** (T1136, T1098): 4720, 4728/4732, `target_identity`, `group`, privileged actor.

## Fields that must never be stored in clear

Passwords or secrets on command lines (`-p`, `/password:`, `-Password`, `ConvertTo-SecureString ... -AsPlainText`),
bearer tokens, API keys, NTLM hashes. The normalizer replaces the value with `[REDACTED]` and records
`redactions[{field, reason}]`. The APT29 day-1 PsExec command line contains a lab password and is used as the
regression test for this.
