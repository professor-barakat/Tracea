# Field mapping: dataset sources → canonical schema (SOC-04)

How each source type in the datasets becomes a `normalized-event.v1` document. The code is the source of truth:
`packages/domain/src/normalize/` (one file per source family). What each consumer needs from these fields is in
[field-requirements.md](field-requirements.md); the OCSF names are in [ocsf-mapping.md](ocsf-mapping.md).

Rules that hold for every source:

- **Time:** always UTC with `Z`. `provenance.time_field` names the field used (`UtcTime`, `EventTime` converted with
  the source's time zone, `@timestamp`, or Zeek `ts`).
- **Unknown is explicit:** a missing value is `null`, and entity references carry `resolution`
  (`resolved`, `unresolved` until the resolver links them to an asset or identity, or `unknown`).
- **Nothing is dropped silently:** every payload field the normalizer did not use goes to `unmapped`, minus a short
  list of transport noise (`@version`, `host`, `port`, `tags`, ...).
- **Secrets:** command lines, script text and `unmapped` values pass through redaction before storage; the event
  records what was redacted and why in `provenance.redactions`.
- **Identities:** `DOMAIN\name`, `name@domain` and SIDs are parsed by `parseIdentity`; the SID wins when both exist,
  names ending in `$` are `computer`, well-known SIDs are `builtin`.
- **Hosts:** `Hostname`/`Computer` is the FQDN; the short name is its first label, upper-cased. The resolver maps it,
  or an IP at that time, to `asset_id`.
- **Techniques:** added after normalization by the mapping table, [mitre-mapping.csv](../soc/mitre-mapping.csv).

## Sysmon (`Microsoft-Windows-Sysmon/Operational`) — `normalize/sysmon.ts`

Common to every Sysmon event: `vendor.event_code` = `EventID`; `host` ← `Hostname`; `actor.identity` ← `User`;
`actor.logon_id` ← `LogonId`; `process.guid/pid/image/command_line/integrity_level/hashes` ←
`ProcessGuid`/`ProcessId`/`Image`/`CommandLine`/`IntegrityLevel`/`Hashes` (or the `Source*` fields for 8 and 10);
`process.parent.*` ← `ParentProcessGuid`/`ParentProcessId`/`ParentImage`/`ParentCommandLine`.

| EventID | category / action | Extra fields |
|---|---|---|
| 1 | process / process_start | parent process as above |
| 2, 9, 11, 15, 23, 26 | file / file_time_changed, raw_access_read, file_create, file_stream_create, file_delete, file_delete_detected | `file.path/name` ← `TargetFilename` (or `Device`), `file.operation` = action |
| 3 | network / connection | `src.*` ← `SourceIp/SourcePort/SourceHostname`; `dst.*` ← `DestinationIp/DestinationPort/DestinationHostname`; `network.protocol` ← `Protocol`, `network.service` ← `DestinationPortName`, `network.direction` from `Initiated` |
| 5 | process / process_terminate | |
| 6, 7 | other / driver_load, image_load | |
| 8 | remote_thread / create_remote_thread | `file.path` ← `TargetImage` (operation `remote_thread_target`) |
| 10 | process / process_access, or **credential_access / lsass_access** when `TargetImage` is `lsass.exe` | `file.path` ← `TargetImage` (operation `process_access_target`); `GrantedAccess` stays in `unmapped` for the mapping table |
| 12, 13, 14 | registry / registry_key_event, registry_value_set, registry_rename | `registry.key` ← `TargetObject`, `registry.value` = last path part, `registry.data` ← `Details` or `NewName`, `registry.operation` ← `EventType` |
| 17, 18 | other / pipe_created, pipe_connected | `file.path/name` ← `PipeName` |
| 19, 20, 21 | wmi / wmi_filter, wmi_consumer, wmi_binding | `process` is null; WMI fields (`Operation`, `Consumer`, `Filter`, `Destination`, `Query`, `Name`, `EventNamespace`) are kept |
| 22 | dns / dns_query | `dns.query` ← `QueryName`; `dns.answers` ← `QueryResults` split on `;` (IPv4-mapped prefixes removed); `dns.rcode` ← `QueryStatus` |
| 25 | process / process_tampering | |

## Windows Security (`Security`) — `normalize/security.ts`

Common: `actor.identity` ← `SubjectUserName/SubjectDomainName/SubjectUserSid`, `actor.logon_id` ←
`SubjectLogonId`; `src.ip` ← `IpAddress` (`-`, `::1`, `127.0.0.1` become null).

| EventID | category / action | Extra fields |
|---|---|---|
| 4624, 4625, 4634, 4647 | authentication / logon_success, logon_failure, logoff | **actor is the target account** (`TargetUserName/Domain/Sid`, `TargetLogonId`); `src` ← `IpAddress/IpPort/WorkstationName`; `dst.hostname` = this host; `auth.logon_type` ← `LogonType`, `auth.auth_package` ← `AuthenticationPackageName`, `auth.elevated` ← `ElevatedToken`; a failure's reason ← `SubStatus` or `Status` |
| 4648 | authentication / explicit_credential_logon | `target_identity` ← `Target*`; `dst.hostname` ← `TargetServerName` (short name), `dst.ip/port` ← `IpAddress/IpPort`; `process` ← `ProcessName/ProcessId` |
| 4672 | authentication / special_privileges_assigned | `auth.privileges` ← `PrivilegeList`, `auth.elevated` = true |
| 4688 | process / process_start | `process.pid/image/command_line/integrity_level` ← `NewProcessId/NewProcessName/CommandLine/MandatoryLabel`; parent ← `ProcessId/ParentProcessName`; `target_identity` when a real `TargetUser*` is present |
| 4697 | service / service_installed | `service.name/image/start_type/account` ← `ServiceName/ServiceFileName/ServiceStartType/ServiceAccount` |
| 4698–4702 | scheduled_task / created, deleted, enabled, disabled, updated | `service.name` ← `TaskName` |
| 4720, 4722–4726, 4738 | account_change / account_created, enabled, password_change_attempt, password_reset, disabled, deleted, changed | `target_identity` ← `Target*` |
| 4728, 4732, 4756 / 4729, 4733 | group_change / member_added / member_removed | `group.name/sid/domain` ← `TargetUserName/TargetSid/TargetDomainName`; `target_identity` ← `MemberName` (its CN) and `MemberSid` |
| 4768, 4769, 4771, 4776 | kerberos / tgt_request, tgs_request, preauth_failed; authentication / ntlm_validation | `auth.service_name` ← `ServiceName`, `auth.ticket_encryption` ← `TicketEncryptionType`, failure ← `Status` |
| 4661, 4662, 5136 | other / directory_object_handle, directory_object_access, directory_object_modified | object fields stay in `unmapped` |
| 5140, 5145 | share_access / share_access, share_object_access | `file.path` ← `ShareName` + `RelativeTargetName`; `src.ip` ← `IpAddress` |
| 1102, 4719 | audit_policy / audit_log_cleared, audit_policy_changed | |

## Other Windows channels — `normalize/winother.ts`

Common: `actor.identity` ← `AccountName` or `UserID` with `Domain`.

| Channel | EventID | category / action | Extra fields |
|---|---|---|---|
| PowerShell (Operational) | 4104 | script / script_block | `script.text` ← `ScriptBlockText` (at most 4000 characters, `truncated` set), `script.script_block_id`; `file.path` ← `Path` |
| PowerShell | 4103 and others | other / `powershell_<id>` | |
| System | 7045 | service / service_installed | `service.name/image/start_type/account` ← `ServiceName/ImagePath/StartType/AccountName` |
| System | 7036 | service / service_state_changed | `service.name` ← `param1` |
| System | 104 | audit_policy / event_log_cleared | |
| TerminalServices (RemoteConnectionManager, LocalSessionManager, RdpCoreTS) | 1149, 261, 21–25 | authentication / rdp_auth_success, rdp_session_logon, rdp_shell_start, rdp_session_logoff, rdp_session_disconnect, rdp_session_reconnect; network / rdp_listener_connection | `src.ip` ← `Param3` or `Address`; actor ← `Param1`/`Param2` or `User` |

## Zeek (`conn`, `dns`, `kerberos`, `ntlm`, `smb_*`, `rdp`, `notice`) — `normalize/zeek.ts`

Common: the stream comes from `@stream` or `_path`; `vendor.product` = `zeek:<stream>`;
`vendor.vendor_event_id` = `uid:stream`; `event_time` ← `ts`; `src.ip/port` ← `id.orig_h/id.orig_p` and
`dst.ip/port` ← `id.resp_h/id.resp_p` (also the flattened `id_orig_h` forms); `host` is the originator IP until the
resolver links it; `network.protocol/service/bytes_out/bytes_in/duration_ms/conn_state` ←
`proto/service/orig_bytes/resp_bytes/duration/conn_state`.

| Stream | category / action | Extra fields |
|---|---|---|
| conn | network / connection | outcome success for `SF`, `S1`–`S3`, `RSTO`, `RSTR` |
| dns | dns / dns_query | `dns.query/answers/rcode` ← `query/answers/rcode_name`; `NXDOMAIN` is a failure |
| kerberos | kerberos / tgt_request, tgs_request (from `request_type`), else kerberos_request | actor ← `client`; `auth.service_name/ticket_encryption/failure_reason` ← `service/cipher/error_msg` |
| ntlm | authentication / ntlm_auth | actor ← `username/domainname`; `src.hostname` ← `hostname` |
| smb_mapping, smb_files | share_access / share_access, share_object_access | `file.path/name/operation` ← `path`+`name`, `action` |
| rdp | network / rdp_connection | actor ← `cookie`; outcome from `result` |
| notice | detection / alert | severity medium, `vendor_value` ← `note` |
| http, dce_rpc, files, pe, ssl, x509 | network / http_request, rpc_call, tls_handshake; file / file_transfer, pe_transfer; other / certificate | the common fields only; the rest stays in `unmapped` |
| any other | network / `zeek_<stream>` | |

## Changing a mapping

1. Change the normalizer and its tests in `packages/domain/test/normalize.test.ts`.
2. If a field moves, bump the schema per [versioning.md](versioning.md) and update this page.
3. Run the mapping evaluation (`pnpm --filter @tracea/domain eval:mapping`) to check coverage did not drop.
