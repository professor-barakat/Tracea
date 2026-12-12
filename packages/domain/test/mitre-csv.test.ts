import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { MAPPINGS } from '../src/attack/mappings.js';
import { mappingCsv } from '../src/index.js';
import { repoRoot } from './helpers/data.js';

describe('ATT&CK mapping CSV (SOC-10)', () => {
  it('matches the mapping table; regenerate with pnpm --filter @tracea/domain mitre:csv and bump MAPPING_VERSION', () => {
    expect(readFileSync(join(repoRoot, 'docs', 'soc', 'mitre-mapping.csv'), 'utf8')).toBe(mappingCsv());
  });
  it('has one row per mapping with unique ids and valid technique ids', () => {
    const rows = mappingCsv().trim().split('\n').slice(1);
    expect(rows).toHaveLength(MAPPINGS.length);
    expect(new Set(MAPPINGS.map((m) => m.id)).size).toBe(MAPPINGS.length);
    for (const m of MAPPINGS) expect(m.technique).toMatch(/^T\d{4}(\.\d{3})?$/);
  });
});
