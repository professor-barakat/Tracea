import { readdirSync, readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { SCHEMA_NAMES, validate, assertValid, ContractError, isBatch, type IngestionEnvelope } from '../src/index.js';

const root = join(__dirname, '..', 'fixtures');
const read = (p: string) => JSON.parse(readFileSync(p, 'utf8')) as unknown;

for (const name of SCHEMA_NAMES) {
  const dir = join(root, name.replace(/\.v\d+$/, ''));
  describe(name, () => {
    it('has fixtures', () => expect(existsSync(dir)).toBe(true));
    for (const kind of ['valid', 'invalid'] as const) {
      const d = join(dir, kind);
      for (const f of readdirSync(d)) {
        it(`${kind}: ${f}`, () => {
          const r = validate(name, read(join(d, f)));
          expect(r.ok, JSON.stringify(r)).toBe(kind === 'valid');
        });
      }
    }
  });
}

describe('helpers', () => {
  it('assertValid throws ContractError with paths', () => {
    expect(() => assertValid('ingestion-envelope.v1', { schema_version: '1.0' })).toThrow(ContractError);
  });
  it('isBatch narrows', () => {
    const b = read(join(root, 'ingestion-envelope/valid/batch-zeek-conn.json')) as IngestionEnvelope;
    expect(isBatch(b)).toBe(true);
  });
});
