import type { EventCategory, NormalizedEvent } from '@tracea/contracts';
import { basenameWin, clean, toInt } from '../util/text.js';
import { type Draft, type NormalizeInput, cleanIp, finalize, parseHost, parseIdentity } from './common.js';
import { windowsEventTime } from './wintime.js';

const ACTIONS: Record<number, [EventCategory, string]> = {
  1102: ['audit_policy', 'audit_log_cleared'],
  4624: ['authentication', 'logon_success'],
  4625: ['authentication', 'logon_failure'],
  4634: ['authentication', 'logoff'],
  4647: ['authentication', 'logoff'],
  4648: ['authentication', 'explicit_credential_logon'],
  4661: ['other', 'directory_object_handle'],
  4662: ['other', 'directory_object_access'],
  4672: ['authentication', 'special_privileges_assigned'],
  4688: ['process', 'process_start'],
  4697: ['service', 'service_installed'],
  4698: ['scheduled_task', 'scheduled_task_created'],
  4699: ['scheduled_task', 'scheduled_task_deleted'],
  4700: ['scheduled_task', 'scheduled_task_enabled'],
  4701: ['scheduled_task', 'scheduled_task_disabled'],
  4702: ['scheduled_task', 'scheduled_task_updated'],
  4719: ['audit_policy', 'audit_policy_changed'],
  4720: ['account_change', 'account_created'],
  4722: ['account_change', 'account_enabled'],
  4723: ['account_change', 'password_change_attempt'],
  4724: ['account_change', 'password_reset'],
  4725: ['account_change', 'account_disabled'],
  4726: ['account_change', 'account_deleted'],
  4738: ['account_change', 'account_changed'],
  4728: ['group_change', 'member_added'],
  4732: ['group_change', 'member_added'],
  4756: ['group_change', 'member_added'],
  4729: ['group_change', 'member_removed'],
  4733: ['group_change', 'member_removed'],
  4768: ['kerberos', 'tgt_request'],
  4769: ['kerberos', 'tgs_request'],
  4771: ['kerberos', 'preauth_failed'],
  4776: ['authentication', 'ntlm_validation'],
  5136: ['other', 'directory_object_modified'],
  5140: ['share_access', 'share_access'],
  5145: ['share_access', 'share_object_access'],
};

const LOGON_FAILURE: Record<string, string> = {
  '0xc000006a': 'bad_password',
  '0xc0000064': 'unknown_user',
  '0xc0000234': 'account_locked',
  '0xc0000072': 'account_disabled',
  '0xc000006f': 'outside_hours',
  '0xc0000193': 'account_expired',
  '0xc0000071': 'password_expired',
};

const ENC: Record<string, string> = {
  '0x17': 'RC4-HMAC',
  '0x12': 'AES256',
  '0x11': 'AES128',
  '0x1': 'DES-CBC-CRC',
  '0x3': 'DES-CBC-MD5',
};

export function normalizeSecurity(input: NormalizeInput): NormalizedEvent {
  const p = input.payload;
  const eid = toInt(p.EventID) ?? -1;
  const [category, action] = ACTIONS[eid] ?? ['other', `security_${eid}`];
  const t = windowsEventTime(p, input.sourceTimezone);
  const used = new Set<string>([
    'SubjectUserName',
    'SubjectDomainName',
    'SubjectUserSid',
    'SubjectLogonId',
    'TargetUserName',
    'TargetDomainName',
    'TargetUserSid',
    'TargetSid',
    'TargetLogonId',
    'IpAddress',
    'IpPort',
    'LogonType',
    'AuthenticationPackageName',
    'ElevatedToken',
    'PrivilegeList',
    'ServiceName',
    'TicketEncryptionType',
    'Status',
    'SubStatus',
    'FailureReason',
    'NewProcessName',
    'NewProcessId',
    'CommandLine',
    'ParentProcessName',
    'ProcessId',
    'ProcessName',
    'MemberName',
    'MemberSid',
    'ShareName',
    'RelativeTargetName',
    'ServiceFileName',
    'ServiceStartType',
    'ServiceAccount',
    'TaskName',
    'TaskContent',
    'WorkstationName',
    'TargetServerName',
    'TargetInfo',
    'MandatoryLabel',
  ]);
  const subject = parseIdentity(p.SubjectUserName, p.SubjectDomainName, p.SubjectUserSid);
  const target = parseIdentity(p.TargetUserName, p.TargetDomainName, p.TargetUserSid ?? p.TargetSid);
  const host = parseHost(p.Hostname);
  const outcome: NormalizedEvent['outcome'] =
    p.EventType === 'AUDIT_FAILURE' || eid === 4625 || eid === 4771
      ? 'failure'
      : p.EventType === 'AUDIT_SUCCESS'
        ? 'success'
        : 'unknown';
  const d: Draft = {
    vendor: { name: 'Microsoft', product: 'Windows Security', event_code: String(eid) },
    event_time: t.iso,
    time_field: t.field,
    category,
    action,
    outcome,
    host,
    actor: { identity: subject, logon_id: clean(p.SubjectLogonId) },
    severity: { score: 0, label: 'info', vendor_value: clean(p.Severity) },
  };
  const srcIp = cleanIp(p.IpAddress);
  switch (eid) {
    case 4624:
    case 4625:
    case 4634:
    case 4647: {
      // The account that logged on is the actor; the subject is the service that processed the logon.
      d.actor = { identity: target, logon_id: clean(p.TargetLogonId) };
      d.target_identity = null;
      d.src =
        srcIp || clean(p.WorkstationName)
          ? {
              ip: srcIp,
              port: toInt(p.IpPort),
              hostname: clean(p.WorkstationName)?.toUpperCase() ?? null,
              asset_id: null,
              resolution: 'unresolved',
            }
          : null;
      d.dst = { ip: null, port: null, hostname: host.hostname, asset_id: null, resolution: 'unresolved' };
      const status = (clean(p.SubStatus) ?? clean(p.Status) ?? '').toLowerCase();
      d.auth = {
        logon_type: toInt(p.LogonType),
        logon_id: clean(p.TargetLogonId),
        auth_package: clean(p.AuthenticationPackageName),
        elevated: p.ElevatedToken === '%%1842' ? true : p.ElevatedToken === '%%1843' ? false : null,
        privileges: [],
        service_name: null,
        ticket_encryption: null,
        failure_reason: eid === 4625 ? (LOGON_FAILURE[status] ?? (status || 'unknown')) : null,
      };
      break;
    }
    case 4648:
      d.target_identity = target;
      d.dst = {
        ip: cleanIp(p.IpAddress),
        port: toInt(p.IpPort),
        hostname: (clean(p.TargetServerName) ?? '').split('.')[0]!.toUpperCase() || null,
        asset_id: null,
        resolution: 'unresolved',
      };
      d.process = {
        image: clean(p.ProcessName),
        name: basenameWin(clean(p.ProcessName)),
        pid: toInt(p.ProcessId),
        parent: null,
        hashes: {},
      };
      break;
    case 4672:
      d.auth = {
        logon_id: clean(p.SubjectLogonId),
        privileges: (clean(p.PrivilegeList) ?? '').split(/\s+/).filter(Boolean),
        elevated: true,
      };
      break;
    case 4688:
      d.actor = { identity: subject, logon_id: clean(p.SubjectLogonId) };
      d.process = {
        pid: toInt(p.NewProcessId),
        image: clean(p.NewProcessName),
        name: basenameWin(clean(p.NewProcessName)),
        command_line: clean(p.CommandLine),
        integrity_level: clean(p.MandatoryLabel),
        hashes: {},
        user: subject ? `${subject.domain ?? ''}\\${subject.name ?? ''}` : null,
        parent: {
          pid: toInt(p.ProcessId),
          image: clean(p.ParentProcessName),
          name: basenameWin(clean(p.ParentProcessName)),
        },
      };
      if (target && target.kind !== 'builtin' && target.sid !== 'S-1-0-0') d.target_identity = target;
      break;
    case 4697:
      d.service = {
        name: clean(p.ServiceName),
        image: clean(p.ServiceFileName),
        start_type: clean(p.ServiceStartType),
        account: clean(p.ServiceAccount),
      };
      break;
    case 4698:
    case 4699:
    case 4700:
    case 4701:
    case 4702:
      d.service = { name: clean(p.TaskName), image: null, start_type: null, account: null };
      break;
    case 4720:
    case 4722:
    case 4723:
    case 4724:
    case 4725:
    case 4726:
    case 4738:
      d.target_identity = target;
      break;
    case 4728:
    case 4729:
    case 4732:
    case 4733:
    case 4756: {
      // For group events Target* is the group; the member is MemberName/MemberSid.
      d.group = {
        name: clean(p.TargetUserName),
        sid: clean(p.TargetSid ?? p.TargetUserSid),
        domain: clean(p.TargetDomainName)?.toUpperCase() ?? null,
      };
      const memberDn = clean(p.MemberName);
      const cn = memberDn && /^CN=([^,]+)/i.exec(memberDn)?.[1];
      d.target_identity = parseIdentity(cn ?? null, null, p.MemberSid) ?? null;
      break;
    }
    case 4768:
    case 4769:
    case 4771:
    case 4776: {
      d.actor = { identity: target ?? parseIdentity(p.TargetUserName), logon_id: null };
      if (eid === 4776) d.actor = { identity: parseIdentity(p.TargetUserName, null, null), logon_id: null };
      d.src =
        srcIp || clean(p.Workstation)
          ? {
              ip: srcIp,
              port: toInt(p.IpPort),
              hostname: clean(p.Workstation)?.toUpperCase() ?? null,
              asset_id: null,
              resolution: 'unresolved',
            }
          : null;
      const enc = (clean(p.TicketEncryptionType) ?? '').toLowerCase();
      d.auth = {
        service_name: clean(p.ServiceName),
        ticket_encryption: ENC[enc] ?? (enc || null),
        failure_reason: outcome === 'failure' ? clean(p.Status) : null,
        privileges: [],
      };
      d.outcome = (clean(p.Status) ?? '0x0').toLowerCase() === '0x0' ? 'success' : 'failure';
      break;
    }
    case 5140:
    case 5145:
      d.src = srcIp
        ? { ip: srcIp, port: toInt(p.IpPort), hostname: null, asset_id: null, resolution: 'unresolved' }
        : null;
      d.file = {
        path: [clean(p.ShareName), clean(p.RelativeTargetName)].filter(Boolean).join('\\') || null,
        name: clean(p.ShareName),
        operation: action,
      };
      break;
  }
  return finalize(input, d, 'windows_security', used);
}
