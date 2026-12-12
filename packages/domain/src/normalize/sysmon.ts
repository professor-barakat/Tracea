import type { EventCategory, NormalizedEvent } from '@tracea/contracts';
import { basenameWin, clean, toInt } from '../util/text.js';
import { type Draft, type NormalizeInput, cleanIp, finalize, parseHost, parseIdentity } from './common.js';
import { windowsEventTime } from './wintime.js';

const ACTIONS: Record<number, [EventCategory, string]> = {
  1: ['process', 'process_start'],
  2: ['file', 'file_time_changed'],
  3: ['network', 'connection'],
  5: ['process', 'process_terminate'],
  6: ['other', 'driver_load'],
  7: ['other', 'image_load'],
  8: ['remote_thread', 'create_remote_thread'],
  9: ['file', 'raw_access_read'],
  10: ['process', 'process_access'],
  11: ['file', 'file_create'],
  12: ['registry', 'registry_key_event'],
  13: ['registry', 'registry_value_set'],
  14: ['registry', 'registry_rename'],
  15: ['file', 'file_stream_create'],
  17: ['other', 'pipe_created'],
  18: ['other', 'pipe_connected'],
  19: ['wmi', 'wmi_filter'],
  20: ['wmi', 'wmi_consumer'],
  21: ['wmi', 'wmi_binding'],
  22: ['dns', 'dns_query'],
  23: ['file', 'file_delete'],
  25: ['process', 'process_tampering'],
  26: ['file', 'file_delete_detected'],
};

function hashes(v: unknown): Record<string, string> {
  const s = clean(v);
  if (!s) return {};
  return Object.fromEntries(
    s
      .split(',')
      .map((kv) => {
        const [k, val] = kv.split('=', 2);
        return [String(k).trim().toLowerCase(), String(val ?? '').trim()];
      })
      .filter(([k, v]) => k && v),
  );
}

export function normalizeSysmon(input: NormalizeInput): NormalizedEvent {
  const p = input.payload;
  const eid = toInt(p.EventID) ?? -1;
  const [category, action] = ACTIONS[eid] ?? ['other', `sysmon_${eid}`];
  const t = windowsEventTime(p, input.sourceTimezone);
  const used = new Set<string>([
    'UtcTime',
    'User',
    'ProcessGuid',
    'ProcessId',
    'Image',
    'CommandLine',
    'IntegrityLevel',
    'Hashes',
    'ParentProcessGuid',
    'ParentProcessId',
    'ParentImage',
    'ParentCommandLine',
    'LogonId',
    'RuleName',
  ]);
  const actor = parseIdentity(p.User);
  const d: Draft = {
    vendor: { name: 'Microsoft', product: 'Sysmon', event_code: String(eid) },
    event_time: t.iso,
    time_field: t.field,
    category,
    action,
    outcome: 'success',
    host: parseHost(p.Hostname),
    actor: { identity: actor, logon_id: clean(p.LogonId) },
    process: {
      guid: clean(p.ProcessGuid ?? p.SourceProcessGUID ?? p.SourceProcessGuid),
      pid: toInt(p.ProcessId ?? p.SourceProcessId),
      image: clean(p.Image ?? p.SourceImage),
      name: basenameWin(clean(p.Image ?? p.SourceImage)),
      command_line: clean(p.CommandLine),
      integrity_level: clean(p.IntegrityLevel),
      hashes: hashes(p.Hashes),
      user: clean(p.User),
      parent:
        p.ParentImage || p.ParentProcessGuid
          ? {
              guid: clean(p.ParentProcessGuid),
              pid: toInt(p.ParentProcessId),
              image: clean(p.ParentImage),
              name: basenameWin(clean(p.ParentImage)),
              command_line: clean(p.ParentCommandLine),
            }
          : null,
    },
    severity: { score: 0, label: 'info', vendor_value: clean(p.Severity) },
  };
  switch (eid) {
    case 3: {
      used
        .add('SourceIp')
        .add('SourcePort')
        .add('DestinationIp')
        .add('DestinationPort')
        .add('Protocol')
        .add('Initiated')
        .add('SourceHostname')
        .add('DestinationHostname')
        .add('DestinationPortName');
      d.src = {
        ip: cleanIp(p.SourceIp),
        port: toInt(p.SourcePort),
        hostname: clean(p.SourceHostname),
        asset_id: null,
        resolution: 'unresolved',
      };
      d.dst = {
        ip: cleanIp(p.DestinationIp),
        port: toInt(p.DestinationPort),
        hostname: clean(p.DestinationHostname),
        asset_id: null,
        resolution: 'unresolved',
      };
      d.network = {
        protocol: clean(p.Protocol),
        service: clean(p.DestinationPortName),
        direction: String(p.Initiated).toLowerCase() === 'true' ? 'outbound' : 'inbound',
        bytes_in: null,
        bytes_out: null,
        duration_ms: null,
        conn_state: null,
      };
      break;
    }
    case 8:
    case 10: {
      used
        .add('SourceImage')
        .add('SourceProcessGUID')
        .add('SourceProcessGuid')
        .add('TargetProcessGUID')
        .add('TargetProcessGuid')
        .add('SourceProcessId')
        .add('TargetProcessId')
        .add('CallTrace')
        .add('SourceThreadId')
        .add('StartAddress')
        .add('StartModule')
        .add('StartFunction')
        .add('NewThreadId');
      const target = clean(p.TargetImage);
      if (eid === 10 && target && /\\lsass\.exe$/i.test(target)) {
        d.category = 'credential_access';
        d.action = 'lsass_access';
      }
      d.file = {
        path: target,
        name: basenameWin(target),
        operation: eid === 8 ? 'remote_thread_target' : 'process_access_target',
      };
      break;
    }
    case 2:
    case 9:
    case 11:
    case 15:
    case 23:
    case 26:
      used.add('TargetFilename').add('Device').add('CreationUtcTime').add('PreviousCreationUtcTime');
      d.file = {
        path: clean(p.TargetFilename ?? p.Device),
        name: basenameWin(clean(p.TargetFilename)),
        operation: action,
      };
      break;
    case 12:
    case 13:
    case 14:
      used.add('TargetObject').add('Details').add('EventType').add('NewName');
      d.registry = {
        key: clean(p.TargetObject),
        value: basenameWin(clean(p.TargetObject)),
        data: clean(p.Details ?? p.NewName),
        operation: clean(p.EventType),
      };
      break;
    case 22:
      used.add('QueryName').add('QueryResults').add('QueryStatus');
      d.dns = {
        query: clean(p.QueryName),
        answers: (clean(p.QueryResults) ?? '')
          .split(';')
          .map((s) => s.replace(/^::ffff:/, '').trim())
          .filter((s) => s && !s.startsWith('type:')),
        rcode: clean(p.QueryStatus),
      };
      break;
    case 17:
    case 18:
      used.add('PipeName');
      d.file = { path: clean(p.PipeName), name: clean(p.PipeName), operation: action };
      break;
    case 19:
    case 20:
    case 21:
      used
        .add('Operation')
        .add('Consumer')
        .add('Filter')
        .add('Destination')
        .add('Query')
        .add('Name')
        .add('EventNamespace');
      d.process = null;
      break;
  }
  if (eid !== 1 && eid !== 5 && d.process) {
    // Non-creation events describe the acting process; parent fields are absent.
    d.process.parent = null;
  }
  return finalize(input, d, 'sysmon', used);
}
