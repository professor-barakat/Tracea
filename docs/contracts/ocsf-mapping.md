# TRACEA schema ↔ OCSF 1.x mapping (ADR-0004)

TRACEA keeps its own compact schema (`normalized-event.v1`) and documents how each field maps to OCSF so an
export or a future OCSF-native source is a mapping job, not a redesign.

| TRACEA `category` / `action` | OCSF class (uid) | Activity |
|---|---|---|
| `process` / `process_start` | Process Activity (1007) | Launch (1) |
| `process` / `process_terminate` | Process Activity (1007) | Terminate (2) |
| `remote_thread`, `credential_access` / `lsass_access` | Process Activity (1007) | Open (3) / Inject (4) |
| `file` / `file_create`, `file_delete` | File System Activity (1001) | Create (1) / Delete (4) |
| `registry` / `registry_set` | Registry Value Activity (201004, Windows ext.) | Set (2) |
| `network` / `connection` | Network Activity (4001) | Open (1) / Traffic (6) |
| `dns` / `dns_query` | DNS Activity (4003) | Query (1) |
| `authentication` / `logon_success`, `logon_failure`, `explicit_credential_logon` | Authentication (3002) | Logon (1) |
| `kerberos` / `tgt_request`, `tgs_request` | Authentication (3002) | Authentication Ticket (3) / Service Ticket Request (4) |
| `account_change` / `account_created` | Account Change (3001) | Create (1) |
| `group_change` / `member_added` | Group Management (3006) | Add User (3) |
| `service` / `service_installed` | Windows Service Activity (201003, Windows ext.) | Create (1) |
| `share_access` / `share_object_access` | SMB Activity (4006) | File Open (6) |
| `script` / `script_block` | Script Activity (1009, OCSF 1.3) | Execute (1) |
| `detection` / `alert` | Detection Finding (2004) | Create (1) |

| TRACEA field | OCSF attribute |
|---|---|
| `event_time` | `time` (epoch ms) |
| `severity.score/label` | `severity_id` (1 info … 5 critical), `severity` |
| `actor.identity` | `actor.user` (`name`, `domain`, `uid` = SID) |
| `target_identity` | `user` (Account/Group classes) |
| `host` | `device` (`hostname`, `ip`, `uid` = asset_id) |
| `src` / `dst` | `src_endpoint` / `dst_endpoint` |
| `process` / `process.parent` | `process` / `process.parent_process` (`uid` = guid, `pid`, `file.path`, `cmd_line`) |
| `file` | `file` |
| `auth.logon_type` | `logon_type_id` |
| `technique_refs[]` | `attacks[]` (`technique.uid`, `tactic`) |
| `vendor` | `metadata.product` |
| `provenance.raw_event_id` | `metadata.original_uid` |
| `unmapped` | `unmapped` |
