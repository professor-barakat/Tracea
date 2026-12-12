import { readFileSync, readdirSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { join } from 'node:path';

export const repoRoot = join(__dirname, '..', '..', '..', '..');
export const curated = join(repoRoot, 'datasets', 'curated');

export function readJsonlGz(path: string): Record<string, unknown>[] {
  return gunzipSync(readFileSync(path))
    .toString('utf8')
    .split('\n')
    .filter(Boolean)
    .map((l) => JSON.parse(l) as Record<string, unknown>);
}

export const apt29 = (day: 1 | 2, kind: 'windows' | 'zeek') =>
  readJsonlGz(join(curated, `apt29-day${day}`, `${kind}.jsonl.gz`));
export const atomicFiles = () =>
  readdirSync(join(curated, 'atomic'))
    .filter((f) => f.endsWith('.jsonl.gz'))
    .sort();
export const atomic = (file: string) => readJsonlGz(join(curated, 'atomic', file));

export const TENANT = '11111111-1111-4111-8111-111111111111';
export const SOURCE = '22222222-2222-4222-8222-222222222222';
