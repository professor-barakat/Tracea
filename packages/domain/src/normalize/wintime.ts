import { localToUtc, offsetFromReceivePair, parseUtcSpace, zoneOffsetMinutes } from '../util/time.js';
import { NormalizationError } from './common.js';

/** Resolve the UTC event time of an NXLog Windows record. Returns ISO string and which field it came from. */
export function windowsEventTime(p: Record<string, unknown>, sourceTimezone = 'UTC'): { iso: string; field: string } {
  if (typeof p.UtcTime === 'string') {
    const d = parseUtcSpace(p.UtcTime);
    if (d) return { iso: d.toISOString(), field: 'UtcTime' };
  }
  if (typeof p.EventTime === 'string') {
    const local = parseUtcSpace(p.EventTime);
    if (local) {
      const off = offsetFromReceivePair(p['@timestamp'], p.EventReceivedTime);
      if (off !== null) return { iso: localToUtc(local, off).toISOString(), field: 'EventTime+receive_offset' };
      const tzOff = zoneOffsetMinutes(sourceTimezone, local);
      return { iso: localToUtc(local, tzOff).toISOString(), field: `EventTime+${sourceTimezone}` };
    }
  }
  if (typeof p.TimeCreated === 'string' && !Number.isNaN(Date.parse(p.TimeCreated))) {
    return { iso: new Date(p.TimeCreated).toISOString(), field: 'TimeCreated' };
  }
  if (typeof p['@timestamp'] === 'string' && !Number.isNaN(Date.parse(p['@timestamp']))) {
    return { iso: new Date(p['@timestamp']).toISOString(), field: '@timestamp' };
  }
  throw new NormalizationError('no usable time field');
}
