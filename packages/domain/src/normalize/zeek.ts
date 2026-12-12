import type { EventCategory, NormalizedEvent } from '@tracea/contracts';
import { clean, toInt } from '../util/text.js';
import { epochSecondsToDate } from '../util/time.js';
import {
  type Draft,
  type NormalizeInput,
  NormalizationError,
  cleanIp,
  finalize,
  parseHost,
  parseIdentity,
} from './common.js';

const get = (p: Record<string, unknown>, k: string) => p[k] ?? p[k.replace(/_/g, '.')] ?? p[k.replace('id_', 'id.')];

const STREAM: Record<string, [EventCategory, string]> = {
  conn: ['network', 'connection'],
  dns: ['dns', 'dns_query'],
  http: ['network', 'http_request'],
  kerberos: ['kerberos', 'kerberos_request'],
  smb_mapping: ['share_access', 'share_access'],
  smb_files: ['share_access', 'share_object_access'],
  dce_rpc: ['network', 'rpc_call'],
  notice: ['detection', 'alert'],
  files: ['file', 'file_transfer'],
  pe: ['file', 'pe_transfer'],
  ssl: ['network', 'tls_handshake'],
  x509: ['other', 'certificate'],
  ntlm: ['authentication', 'ntlm_auth'],
  rdp: ['network', 'rdp_connection'],
};

export function normalizeZeek(input: NormalizeInput): NormalizedEvent {
  const p = input.payload;
  const stream = String(p['@stream'] ?? p._path ?? '').toLowerCase();
  const [category, action] = STREAM[stream] ?? ['network', `zeek_${stream || 'unknown'}`];
  const t = epochSecondsToDate(p.ts);
  if (!t) throw new NormalizationError('zeek record without ts');
  const used = new Set<string>([
    'ts',
    'uid',
    'id_orig_h',
    'id_orig_p',
    'id_resp_h',
    'id_resp_p',
    'id.orig_h',
    'id.orig_p',
    'id.resp_h',
    'id.resp_p',
    'proto',
    'service',
    'duration',
    'orig_bytes',
    'resp_bytes',
    'conn_state',
    'query',
    'answers',
    'rcode_name',
    '_path',
    '_sensor',
  ]);
  const origIp = cleanIp(get(p, 'id_orig_h'));
  const respIp = cleanIp(get(p, 'id_resp_h'));
  const sensor = clean(p._sensor);
  const d: Draft = {
    vendor: {
      name: 'Zeek',
      product: `zeek:${stream}`,
      event_code: stream || null,
      vendor_event_id: clean(p.uid) ? `${clean(p.uid)}:${stream}` : null,
    },
    event_time: t.toISOString(),
    time_field: 'ts',
    category,
    action,
    outcome: 'unknown',
    host: { ...parseHost(null, origIp), resolution: origIp ? 'unresolved' : 'unknown' },
    actor: { identity: null, logon_id: null },
    src: {
      ip: origIp,
      port: toInt(get(p, 'id_orig_p')),
      hostname: null,
      asset_id: null,
      resolution: origIp ? 'unresolved' : 'unknown',
    },
    dst: {
      ip: respIp,
      port: toInt(get(p, 'id_resp_p')),
      hostname: null,
      asset_id: null,
      resolution: respIp ? 'unresolved' : 'unknown',
    },
    network: {
      protocol: clean(p.proto),
      service: clean(p.service),
      direction: 'unknown',
      bytes_out: toInt(p.orig_bytes),
      bytes_in: toInt(p.resp_bytes),
      duration_ms: typeof p.duration === 'number' ? Math.round(p.duration * 1000) : null,
      conn_state: clean(p.conn_state),
    },
    severity: { score: 0, label: 'info', vendor_value: null },
    confidence: 1,
  };
  if (sensor) d.vendor.product = `zeek:${stream}`;
  switch (stream) {
    case 'conn':
      d.outcome = ['SF', 'S1', 'S2', 'S3', 'RSTO', 'RSTR'].includes(String(p.conn_state)) ? 'success' : 'unknown';
      break;
    case 'dns':
      d.dns = {
        query: clean(p.query),
        answers: Array.isArray(p.answers) ? p.answers.map(String) : [],
        rcode: clean(p.rcode_name),
      };
      d.outcome = clean(p.rcode_name) === 'NXDOMAIN' ? 'failure' : 'success';
      break;
    case 'kerberos': {
      used.add('client').add('request_type').add('success').add('cipher').add('error_msg');
      const client = clean(p.client);
      d.actor = { identity: client ? parseIdentity(client.split('/')[0]) : null, logon_id: null };
      d.action =
        p.request_type === 'TGS' ? 'tgs_request' : p.request_type === 'AS' ? 'tgt_request' : 'kerberos_request';
      d.outcome = p.success === true ? 'success' : p.success === false ? 'failure' : 'unknown';
      d.auth = {
        service_name: clean(p.service),
        ticket_encryption: clean(p.cipher),
        failure_reason: clean(p.error_msg),
        privileges: [],
      };
      break;
    }
    case 'ntlm':
      used.add('username').add('domainname').add('hostname').add('success');
      d.actor = { identity: parseIdentity(p.username, p.domainname, null), logon_id: null };
      d.src = { ...d.src!, hostname: clean(p.hostname)?.toUpperCase() ?? null };
      d.outcome = p.success === true ? 'success' : p.success === false ? 'failure' : 'unknown';
      break;
    case 'smb_mapping':
    case 'smb_files':
      used.add('path').add('share_type').add('name').add('action');
      d.file = {
        path: [clean(p.path), clean(p.name)].filter(Boolean).join('\\') || null,
        name: clean(p.name) ?? clean(p.path),
        operation: clean(p.action) ?? 'map',
      };
      d.outcome = 'success';
      break;
    case 'rdp':
      used.add('cookie').add('result').add('security_protocol');
      d.actor = { identity: clean(p.cookie) ? parseIdentity(p.cookie) : null, logon_id: null };
      d.outcome = clean(p.result) === 'Success' ? 'success' : 'unknown';
      break;
    case 'notice':
      used.add('note').add('msg');
      d.severity = { score: 50, label: 'medium', vendor_value: clean(p.note) };
      break;
  }
  return finalize(input, d, 'zeek', used);
}
