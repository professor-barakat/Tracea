import type { EventCategory, NormalizedEvent } from '@tracea/contracts';
import { basenameWin, clean, toInt } from '../util/text.js';
import { type Draft, type NormalizeInput, cleanIp, finalize, parseHost, parseIdentity } from './common.js';
import { windowsEventTime } from './wintime.js';

function base(input: NormalizeInput, product: string, category: EventCategory, action: string): Draft {
  const p = input.payload;
  const t = windowsEventTime(p, input.sourceTimezone);
  return {
    vendor: { name: 'Microsoft', product, event_code: String(toInt(p.EventID)) },
    event_time: t.iso,
    time_field: t.field,
    category,
    action,
    outcome: 'success',
    host: parseHost(p.Hostname),
    actor: { identity: parseIdentity(p.AccountName ?? p.UserID, p.Domain, p.UserID), logon_id: null },
    severity: { score: 0, label: 'info', vendor_value: clean(p.Severity) },
  };
}

export function normalizePowerShell(input: NormalizeInput): NormalizedEvent {
  const p = input.payload;
  const eid = toInt(p.EventID);
  const d = base(
    input,
    'PowerShell',
    eid === 4104 ? 'script' : 'other',
    eid === 4104 ? 'script_block' : `powershell_${eid}`,
  );
  const text = clean(p.ScriptBlockText);
  d.script = {
    text,
    length: text?.length ?? null,
    truncated: p._tracea_truncated === true,
    script_block_id: clean(p.ScriptBlockId),
  };
  const path = clean(p.Path);
  if (path) d.file = { path, name: basenameWin(path), operation: 'script_source' };
  return finalize(
    input,
    d,
    'powershell',
    new Set(['ScriptBlockText', 'ScriptBlockId', 'Path', 'MessageNumber', 'MessageTotal']),
  );
}

export function normalizeSystem(input: NormalizeInput): NormalizedEvent {
  const p = input.payload;
  const eid = toInt(p.EventID);
  let d: Draft;
  const used = new Set<string>();
  if (eid === 7045) {
    d = base(input, 'Windows System', 'service', 'service_installed');
    d.service = {
      name: clean(p.ServiceName),
      image: clean(p.ImagePath),
      start_type: clean(p.StartType),
      account: clean(p.AccountName),
    };
    d.actor = { identity: parseIdentity(null, null, p.UserID), logon_id: null };
    ['ServiceName', 'ImagePath', 'StartType', 'AccountName', 'ServiceType'].forEach((k) => used.add(k));
  } else if (eid === 7036) {
    d = base(input, 'Windows System', 'service', 'service_state_changed');
    d.service = { name: clean(p.param1), image: null, start_type: null, account: null };
    d.outcome = 'success';
    used.add('param1');
  } else if (eid === 104) {
    d = base(input, 'Windows System', 'audit_policy', 'event_log_cleared');
  } else {
    d = base(input, 'Windows System', 'other', `system_${eid}`);
  }
  return finalize(input, d, 'windows_system', used);
}

export function normalizeWmi(input: NormalizeInput): NormalizedEvent {
  const p = input.payload;
  const eid = toInt(p.EventID);
  const action =
    eid === 5861
      ? 'wmi_permanent_subscription'
      : eid === 5860
        ? 'wmi_temporary_subscription'
        : eid === 5857
          ? 'wmi_provider_loaded'
          : 'wmi_activity';
  const d = base(input, 'WMI-Activity', 'wmi', action);
  const op = clean(p.Operation);
  if (op) d.script = { text: op, length: op.length, truncated: false, script_block_id: null };
  d.actor = { identity: parseIdentity(p.User, null, null), logon_id: null };
  return finalize(input, d, 'wmi', new Set(['Operation', 'User']));
}

const TS_ACTIONS: Record<number, [EventCategory, string]> = {
  1149: ['authentication', 'rdp_auth_success'],
  261: ['network', 'rdp_listener_connection'],
  21: ['authentication', 'rdp_session_logon'],
  22: ['authentication', 'rdp_shell_start'],
  23: ['authentication', 'rdp_session_logoff'],
  24: ['authentication', 'rdp_session_disconnect'],
  25: ['authentication', 'rdp_session_reconnect'],
};

export function normalizeTerminalServices(input: NormalizeInput): NormalizedEvent {
  const p = input.payload;
  const eid = toInt(p.EventID) ?? -1;
  const [category, action] = TS_ACTIONS[eid] ?? ['other', `terminal_services_${eid}`];
  const d = base(input, 'TerminalServices', category, action);
  const user = clean(p.Param1 ?? p.User);
  const dom = clean(p.Param2);
  const ip = cleanIp(p.Param3 ?? p.Address);
  d.actor = { identity: parseIdentity(user, dom, null), logon_id: clean(p.SessionID) };
  if (ip) d.src = { ip, port: null, hostname: null, asset_id: null, resolution: 'unresolved' };
  d.dst = { ip: null, port: 3389, hostname: d.host.hostname, asset_id: null, resolution: 'unresolved' };
  d.auth = { logon_type: 10, privileges: [] };
  return finalize(
    input,
    d,
    'terminal_services',
    new Set(['Param1', 'Param2', 'Param3', 'User', 'Address', 'SessionID']),
  );
}
