/** Time helpers. Every stored time is UTC ISO 8601 with millisecond precision and a trailing Z. */

export function toIso(d: Date): string {
  return d.toISOString();
}

/** "2020-05-02 02:55:56.157" (already UTC) → Date */
export function parseUtcSpace(s: string): Date | null {
  const m = /^(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?)Z?$/.exec(s.trim());
  if (!m) return null;
  const frac = m[2]!.includes('.') ? m[2]!.replace(/(\.\d{3})\d*$/, '$1') : m[2]!;
  const d = new Date(`${m[1]}T${frac}Z`);
  return Number.isNaN(d.getTime()) ? null : d;
}

/**
 * NXLog-style Windows records carry a local wall-clock time (EventTime, EventReceivedTime) and the collector's
 * UTC instant for the same receive moment (@timestamp). The difference between @timestamp and EventReceivedTime
 * is the host's UTC offset, rounded to 15 minutes. Returns minutes to add to local time to get UTC, or null.
 */
export function offsetFromReceivePair(atTimestamp: unknown, eventReceivedTime: unknown): number | null {
  if (typeof atTimestamp !== 'string' || typeof eventReceivedTime !== 'string') return null;
  const utc = Date.parse(atTimestamp);
  const local = parseUtcSpace(eventReceivedTime);
  if (Number.isNaN(utc) || !local) return null;
  const diffMin = (utc - local.getTime()) / 60000;
  const rounded = Math.round(diffMin / 15) * 15;
  return Math.abs(diffMin - rounded) <= 2 && Math.abs(rounded) <= 14 * 60 ? rounded : null;
}

/** Offset (minutes to add to local to get UTC) of an IANA zone at a given instant. */
export function zoneOffsetMinutes(timeZone: string, at: Date): number {
  if (timeZone === 'UTC') return 0;
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone,
    hourCycle: 'h23',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  }).formatToParts(at);
  const get = (t: string) => Number(parts.find((p) => p.type === t)?.value);
  const asUtc = Date.UTC(get('year'), get('month') - 1, get('day'), get('hour'), get('minute'), get('second'));
  return Math.round((at.getTime() - asUtc) / 60000);
}

export function localToUtc(local: Date, offsetMinutes: number): Date {
  return new Date(local.getTime() + offsetMinutes * 60000);
}

export function epochSecondsToDate(ts: unknown): Date | null {
  const n = typeof ts === 'string' ? Number(ts) : ts;
  if (typeof n !== 'number' || !Number.isFinite(n)) return null;
  return new Date(Math.round(n * 1000));
}
