import { createHash } from 'node:crypto';

/** RFC 4122 name-based UUID v5 (SHA-1). Deterministic ids keep replays and projections idempotent. */
export function uuidv5(name: string, namespace: string): string {
  const ns = Buffer.from(namespace.replace(/-/g, ''), 'hex');
  const hash = createHash('sha1').update(ns).update(name, 'utf8').digest();
  hash[6] = (hash[6]! & 0x0f) | 0x50;
  hash[8] = (hash[8]! & 0x3f) | 0x80;
  const h = hash.subarray(0, 16).toString('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`;
}

/** Fixed TRACEA namespace. */
export const TRACEA_NS = '6c1e3f0a-7d4b-5e2a-9b1c-2f8d4a6e0c11';

export const idFor = (...parts: (string | number | null | undefined)[]) =>
  uuidv5(parts.map((p) => (p === null || p === undefined ? '' : String(p))).join('\u001f'), TRACEA_NS);

export function sha256(value: string | Buffer): string {
  return createHash('sha256').update(value).digest('hex');
}

/** Stable JSON: keys sorted at every level. Used for payload hashes and inputs hashes. */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(sortDeep(value));
}
function sortDeep(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(sortDeep);
  if (v && typeof v === 'object') {
    return Object.fromEntries(
      Object.keys(v as object)
        .sort()
        .map((k) => [k, sortDeep((v as Record<string, unknown>)[k])]),
    );
  }
  return v;
}
