import type {
  EventCategory,
  HostRef,
  IdentityRef,
  NormalizedEvent,
  SeverityLabel,
  SourceType,
} from '@tracea/contracts';
import { idFor } from '../util/ids.js';
import { clean, fixMojibake } from '../util/text.js';
import { redactText } from './redact.js';

export const NORMALIZER_VERSION = '1.0.0';

export interface NormalizeInput {
  tenantId: string;
  sourceId: string;
  sourceType: SourceType;
  rawEventId: string;
  receivedAt: Date;
  normalizedAt: Date;
  payload: Record<string, unknown>;
  vendorEventId?: string | null;
  sourceTimezone?: string;
  batchId?: string | null;
  mappingVersion: string;
}

export class NormalizationError extends Error {
  constructor(
    message: string,
    public readonly retriable = false,
  ) {
    super(message);
    this.name = 'NormalizationError';
  }
}

const WELL_KNOWN: Record<string, { name: string; kind: IdentityRef['kind'] }> = {
  'S-1-5-18': { name: 'SYSTEM', kind: 'builtin' },
  'S-1-5-19': { name: 'LOCAL SERVICE', kind: 'builtin' },
  'S-1-5-20': { name: 'NETWORK SERVICE', kind: 'builtin' },
  'S-1-0-0': { name: 'NULL SID', kind: 'builtin' },
  'S-1-5-7': { name: 'ANONYMOUS LOGON', kind: 'builtin' },
};
const BUILTIN_DOMAINS = new Set(['NT AUTHORITY', 'NT SERVICE', 'WINDOW MANAGER', 'FONT DRIVER HOST', 'BUILTIN']);

/** Accepts "DOMAIN\\name", "name@domain", or separate parts. Returns null for empty / NULL SID. */
export function parseIdentity(nameOrQualified: unknown, domainIn?: unknown, sidIn?: unknown): IdentityRef | null {
  let name = clean(nameOrQualified);
  let domain = clean(domainIn);
  let sid = clean(sidIn);
  if (sid === 'S-1-0-0') sid = null;
  if (name && name.includes('\\')) {
    const [d, n] = name.split('\\', 2) as [string, string];
    domain = domain ?? clean(d);
    name = clean(n);
  } else if (name && name.includes('@') && !domain) {
    const [n, d] = name.split('@', 2) as [string, string];
    name = clean(n);
    domain = clean(d);
  }
  if (!name && !sid) return null;
  const wk = sid ? WELL_KNOWN[sid] : undefined;
  let kind: IdentityRef['kind'] = 'user';
  if (wk) kind = wk.kind;
  else if (name?.endsWith('$')) kind = 'computer';
  else if (domain && BUILTIN_DOMAINS.has(domain.toUpperCase())) kind = 'builtin';
  else if (name && /^(DWM-|UMFD-)\d+$/i.test(name)) kind = 'builtin';
  if (domain) {
    // "DMEVALS.LOCAL" and "dmevals" are the same NetBIOS domain for matching purposes.
    domain = domain.toUpperCase();
    if (domain.includes('.') && !BUILTIN_DOMAINS.has(domain)) domain = domain.split('.')[0]!;
  }
  return {
    name: name ?? wk?.name ?? null,
    domain,
    sid,
    kind,
    identity_id: null,
    resolution: 'unresolved',
  };
}

export function isNoiseIdentity(id: IdentityRef | null): boolean {
  return !id || id.kind === 'builtin';
}

export function parseHost(hostname: unknown, ip?: unknown): HostRef {
  const raw = clean(hostname);
  const ipClean = cleanIp(ip);
  if (!raw)
    return {
      hostname: null,
      fqdn: null,
      ip: ipClean,
      agent_id: null,
      asset_id: null,
      resolution: raw || ipClean ? 'unresolved' : 'unknown',
    };
  const short = raw.split('.')[0]!.toUpperCase();
  return {
    hostname: short,
    fqdn: raw.includes('.') ? raw.toLowerCase() : null,
    ip: ipClean,
    agent_id: null,
    asset_id: null,
    resolution: 'unresolved',
  };
}

export function cleanIp(v: unknown): string | null {
  let s = clean(v);
  if (!s) return null;
  s = s.replace(/^::ffff:/i, '');
  if (s === '::1' || s === '127.0.0.1' || s === '0.0.0.0' || s === '::') return null;
  if (!/^[0-9a-f:.]+$/i.test(s)) return null;
  return s.toLowerCase();
}

export function severityFromScore(score: number): SeverityLabel {
  if (score >= 90) return 'critical';
  if (score >= 70) return 'high';
  if (score >= 40) return 'medium';
  if (score >= 15) return 'low';
  return 'info';
}

/** Copies payload fields not consumed by the normalizer, minus collector noise. */
const NOISE = new Set([
  'Keywords',
  'OpcodeValue',
  'Opcode',
  'ProviderGuid',
  'ThreadID',
  'ExecutionProcessID',
  'Version',
  'Task',
  'Severity',
  'SeverityValue',
  'EventType',
  'EventReceivedTime',
  'RecordNumber',
  'SourceName',
  'Channel',
  'Category',
  'ERROR_EVT_UNRESOLVED',
  '@timestamp',
  'EventTime',
  'Hostname',
  'EventID',
  'AccountName',
  'AccountType',
  'Domain',
  'UserID',
  '@proc',
  '@system',
  '@stream',
  '_tracea_truncated',
]);
export function unmappedFrom(payload: Record<string, unknown>, used: Set<string>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(payload)) {
    if (used.has(k) || NOISE.has(k)) continue;
    const c = typeof v === 'string' ? clean(v) : v;
    if (c === null || c === undefined) continue;
    out[k] = typeof c === 'string' ? fixMojibake(c) : c;
  }
  return out;
}

export interface Draft extends Partial<
  Omit<
    NormalizedEvent,
    'schema_version' | 'event_id' | 'tenant_id' | 'source_id' | 'provenance' | 'received_at' | 'normalized_at'
  >
> {
  event_time: string;
  category: EventCategory;
  action: string;
  host: HostRef;
  vendor: NormalizedEvent['vendor'];
  time_field: string | null;
}

const REDACT_FIELDS: [keyof NormalizedEvent, string][] = [
  ['process', 'command_line'],
  ['script', 'text'],
  ['service', 'image'],
];

/** Finalize: fill defaults, redact secrets everywhere they can appear, compute deterministic event id. */
export function finalize(input: NormalizeInput, d: Draft, normalizer: string, used: Set<string>): NormalizedEvent {
  const redactions: NormalizedEvent['redactions'] = [];
  const ev: NormalizedEvent = {
    schema_version: '1.0',
    event_id: idFor('event', input.tenantId, input.rawEventId),
    tenant_id: input.tenantId,
    source_id: input.sourceId,
    source_type: input.sourceType,
    vendor: { ...d.vendor, vendor_event_id: input.vendorEventId ?? d.vendor.vendor_event_id ?? null },
    event_time: d.event_time,
    received_at: input.receivedAt.toISOString(),
    normalized_at: input.normalizedAt.toISOString(),
    category: d.category,
    action: d.action,
    outcome: d.outcome ?? 'unknown',
    severity: d.severity ?? { score: 0, label: 'info', vendor_value: null },
    confidence: d.confidence ?? 1,
    actor: d.actor ?? { identity: null, logon_id: null },
    target_identity: d.target_identity ?? null,
    host: d.host,
    src: d.src ?? null,
    dst: d.dst ?? null,
    process: d.process ?? null,
    file: d.file ?? null,
    registry: d.registry ?? null,
    network: d.network ?? null,
    dns: d.dns ?? null,
    auth: d.auth ?? null,
    group: d.group ?? null,
    service: d.service ?? null,
    script: d.script ?? null,
    technique_refs: d.technique_refs ?? [],
    duplicate_of: null,
    provenance: {
      raw_event_id: input.rawEventId,
      normalizer,
      normalizer_version: NORMALIZER_VERSION,
      mapping_version: input.mappingVersion,
      time_field: d.time_field,
      original_event_time: null,
      ingestion_batch_id: input.batchId ?? null,
    },
    unmapped: unmappedFrom(input.payload, used),
    redactions,
  };
  for (const [obj, field] of REDACT_FIELDS) {
    const holder = ev[obj] as Record<string, unknown> | null | undefined;
    const v = holder?.[field];
    if (holder && typeof v === 'string') {
      const r = redactText(v);
      if (r.hits.length) {
        holder[field] = r.text;
        redactions.push({ field: `${String(obj)}.${field}`, reason: r.hits[0]!.reason });
      }
    }
  }
  if (ev.process?.parent?.command_line) {
    const r = redactText(ev.process.parent.command_line);
    if (r.hits.length) {
      ev.process.parent.command_line = r.text;
      redactions.push({ field: 'process.parent.command_line', reason: r.hits[0]!.reason });
    }
  }
  for (const [k, v] of Object.entries(ev.unmapped)) {
    if (typeof v === 'string') {
      const r = redactText(v);
      if (r.hits.length) {
        ev.unmapped[k] = r.text;
        redactions.push({ field: `unmapped.${k}`, reason: r.hits[0]!.reason });
      }
    }
  }
  return ev;
}
