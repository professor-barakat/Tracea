/**
 * Replay (SOC-07): send a curated dataset to TRACEA through the public ingestion API, exactly like a collector.
 *
 *   TRACEA_API_KEY=trk_... pnpm replay --file datasets/curated/apt29-day1/windows.jsonl.gz \
 *     [--url http://localhost:3000] [--rebase-to now|2026-12-12T09:00:00Z] [--speed 0] [--batch 500]
 *
 * --rebase-to shifts every time field so the first event lands at the given time (handy for a live demo).
 * --speed N replays at N× real time (0 = as fast as possible). Batches carry stable vendor ids, so running the
 * same replay twice adds nothing.
 */
import { readFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { createHash } from 'node:crypto';
import { resolve } from 'node:path';

const SPACE_TIME = /^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})(\.\d+)?$/;

function parseSpace(s: string): number | null {
  const m = SPACE_TIME.exec(s);
  return m ? Date.parse(`${m[1]}T${m[2]}${m[3] ?? ''}Z`) : null;
}
const fmtSpace = (ms: number, frac: boolean) => {
  const iso = new Date(ms).toISOString();
  return `${iso.slice(0, 10)} ${iso.slice(11, frac ? 23 : 19)}`;
};

/** Earliest UTC time in a record (ms), used to compute the shift. */
export function recordTime(p: Record<string, unknown>): number | null {
  if (typeof p.UtcTime === 'string') return parseSpace(p.UtcTime);
  if (typeof p['@timestamp'] === 'string') return Date.parse(p['@timestamp']);
  if (typeof p.ts === 'number') return p.ts * 1000;
  return null;
}

/** Shift every known time field of an NXLog/Sysmon or Zeek record by `delta` ms. */
export function shiftRecord(p: Record<string, unknown>, delta: number): Record<string, unknown> {
  const o = { ...p };
  for (const k of ['UtcTime', 'EventTime', 'EventReceivedTime', 'CreationUtcTime', 'PreviousCreationUtcTime']) {
    const v = o[k];
    if (typeof v === 'string') {
      const t = parseSpace(v);
      if (t !== null) o[k] = fmtSpace(t + delta, v.includes('.'));
    }
  }
  for (const k of ['@timestamp', 'TimeCreated']) {
    const v = o[k];
    if (typeof v === 'string' && !Number.isNaN(Date.parse(v))) o[k] = new Date(Date.parse(v) + delta).toISOString();
  }
  if (typeof o.ts === 'number') o.ts = o.ts + delta / 1000;
  return o;
}

/**
 * Stable id of the ORIGINAL record (taken before any time shift, so a re-run adds nothing).
 * Windows records have a per-channel record number; Zeek has none (several log lines share one uid), so a
 * Zeek record is keyed by its stream, uid and a hash of its content.
 */
export function vendorId(p: Record<string, unknown>): string {
  if (p.RecordNumber !== undefined) return `${String(p.Hostname)}:${String(p.Channel)}:${String(p.RecordNumber)}`;
  const h = createHash('sha256').update(JSON.stringify(p)).digest('hex').slice(0, 16);
  return `${String(p['@stream'] ?? p._path ?? 'zeek')}:${String(p.uid ?? '-')}:${h}`;
}

function arg(name: string, def?: string): string | undefined {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? process.argv[i + 1] : def;
}

export interface ReplayOptions {
  file: string;
  key: string;
  url: string;
  rebaseTo?: string;
  speed?: number;
  batch?: number;
  /** Progress line, written over itself; defaults to stdout. */
  progress?: (line: string) => void;
}

/** Send one curated file through POST /v1/ingest. Returns the counts the API reported. */
export async function replay(o: ReplayOptions): Promise<{ sent: number; accepted: number; duplicates: number }> {
  const { file, key } = o;
  const url = o.url.replace(/\/$/, '');
  const batchSize = Math.min(1000, o.batch ?? 500);
  const speed = o.speed ?? 0;
  const progress = o.progress ?? ((l: string) => process.stdout.write(`\r${l}`));
  const text = file.endsWith('.gz') ? gunzipSync(readFileSync(file)).toString('utf8') : readFileSync(file, 'utf8');
  let records = text
    .split('\n')
    .filter(Boolean)
    .map((l) => {
      const p = JSON.parse(l) as Record<string, unknown>;
      return { id: vendorId(p), p };
    });
  records.sort((a, b) => (recordTime(a.p) ?? 0) - (recordTime(b.p) ?? 0));
  if (o.rebaseTo) {
    const first = records.map((r) => recordTime(r.p)).find((t) => t !== null) ?? Date.now();
    const target = o.rebaseTo === 'now' ? Date.now() : Date.parse(o.rebaseTo);
    if (Number.isNaN(target)) throw new Error(`--rebase-to: not a time: ${o.rebaseTo}`);
    records = records.map((r) => ({ id: r.id, p: shiftRecord(r.p, target - first) }));
  }
  const started = Date.now();
  const t0 = (records[0] && recordTime(records[0].p)) ?? started;
  let accepted = 0;
  let dups = 0;
  for (let i = 0; i < records.length; i += batchSize) {
    const batch = records.slice(i, i + batchSize);
    if (speed > 0) {
      const due = started + ((recordTime(batch[0]!.p) ?? t0) - t0) / speed;
      if (due > Date.now()) await new Promise((r) => setTimeout(r, due - Date.now()));
    }
    const res = await fetch(`${url}/v1/ingest`, {
      method: 'POST',
      headers: { authorization: `ApiKey ${key}`, 'content-type': 'application/json' },
      body: JSON.stringify({
        schema_version: '1.0',
        batch_id: `${file.split('/').pop()}:${i}`,
        events: batch.map((r) => ({ vendor_event_id: r.id, payload: r.p })),
      }),
    });
    if (res.status !== 202) throw new Error(`batch ${i}: HTTP ${res.status} ${await res.text()}`);
    const body = (await res.json()) as { accepted: number; duplicates: number };
    accepted += body.accepted;
    dups += body.duplicates;
    progress(
      `${Math.min(i + batchSize, records.length)}/${records.length} sent, ${accepted} accepted, ${dups} duplicates`,
    );
  }
  return { sent: records.length, accepted, duplicates: dups };
}

async function main() {
  const file = arg('file');
  const key = process.env.TRACEA_API_KEY;
  if (!file || !key) {
    process.stderr.write(
      'usage: TRACEA_API_KEY=... replay --file <jsonl.gz> [--url] [--rebase-to now|ISO] [--speed N] [--batch N]\n',
    );
    process.exit(2);
  }
  try {
    await replay({
      // pnpm runs this from packages/scripts; a relative path means the folder the command was typed in.
      file: resolve(process.env.INIT_CWD ?? process.cwd(), file),
      key,
      url: arg('url', process.env.TRACEA_API_URL ?? 'http://localhost:3000') ?? '',
      rebaseTo: arg('rebase-to'),
      speed: Number(arg('speed', '0')),
      batch: Number(arg('batch', '500')),
    });
  } catch (e) {
    process.stderr.write(`\n${(e as Error).message}\n`);
    process.exit(1);
  }
  process.stdout.write('\n');
}

if (process.argv[1]?.endsWith('replay.ts') || process.argv[1]?.endsWith('replay.js')) await main();
