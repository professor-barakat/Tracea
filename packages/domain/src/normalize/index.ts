import type { NormalizedEvent } from '@tracea/contracts';
import { toInt } from '../util/text.js';
import { type NormalizeInput, NormalizationError } from './common.js';
import { normalizeSecurity } from './security.js';
import { normalizeSysmon } from './sysmon.js';
import { normalizePowerShell, normalizeSystem, normalizeTerminalServices, normalizeWmi } from './winother.js';
import { normalizeZeek } from './zeek.js';

export * from './common.js';
export * from './redact.js';
export {
  normalizeSecurity,
  normalizeSysmon,
  normalizePowerShell,
  normalizeSystem,
  normalizeTerminalServices,
  normalizeWmi,
  normalizeZeek,
};

export type NormalizerName =
  'sysmon' | 'windows_security' | 'powershell' | 'windows_system' | 'wmi' | 'terminal_services' | 'zeek' | 'auto';

const BY_NAME: Record<Exclude<NormalizerName, 'auto'>, (i: NormalizeInput) => NormalizedEvent> = {
  sysmon: normalizeSysmon,
  windows_security: normalizeSecurity,
  powershell: normalizePowerShell,
  windows_system: normalizeSystem,
  wmi: normalizeWmi,
  terminal_services: normalizeTerminalServices,
  zeek: normalizeZeek,
};

/** Pick a normalizer from the record itself (Channel / @proc). A data source may carry several channels. */
export function detectNormalizer(payload: Record<string, unknown>): Exclude<NormalizerName, 'auto'> | null {
  if (payload['@proc'] === 'zeek' || payload._path || (payload['@stream'] && payload.uid)) return 'zeek';
  const ch = String(payload.Channel ?? payload.SourceName ?? '').toLowerCase();
  if (ch.includes('sysmon')) return 'sysmon';
  if (ch === 'security' || ch.includes('security-auditing')) return 'windows_security';
  if (ch.includes('powershell')) return 'powershell';
  if (ch === 'system' || ch.includes('service control manager') || ch.includes('eventlog')) return 'windows_system';
  if (ch.includes('wmi-activity')) return 'wmi';
  if (ch.includes('terminalservices')) return 'terminal_services';
  const eid = toInt(payload.EventID);
  if (eid !== null && eid >= 4600 && eid < 5200) return 'windows_security';
  return null;
}

export function normalize(input: NormalizeInput, normalizer: NormalizerName = 'auto'): NormalizedEvent {
  const name = normalizer === 'auto' ? detectNormalizer(input.payload) : normalizer;
  if (!name) throw new NormalizationError('no normalizer matches this record');
  return BY_NAME[name](input);
}
