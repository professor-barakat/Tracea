import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { matchesLabel } from '../src/eval/scenario.js';
import type { ScenarioFixture } from '../src/eval/fixtures.js';
import { loadScenarioFixtures, runFixture } from './helpers/fixtures.js';

/**
 * Labeled scenario fixtures (SOC-05): each recording must still produce exactly the incidents in expected.json,
 * and at least one of them must be about the labeled attack. Update with `pnpm --filter @tracea/domain scenarios:update`.
 */
const expected = JSON.parse(
  readFileSync(join(import.meta.dirname, 'fixtures', 'scenarios', 'expected.json'), 'utf8'),
) as ScenarioFixture[];

describe('labeled scenario fixtures', () => {
  for (const s of loadScenarioFixtures())
    it(`${s.key}: ${s.description}`, { timeout: 60_000 }, () => {
      const got = runFixture(s);
      expect(got).toEqual(expected.find((e) => e.key === s.key));
      const cat = s.inc.category === 'multi_stage' ? undefined : s.inc.category;
      expect(got.incidents.some((i) => matchesLabel(i, s.inc.techniques, cat))).toBe(true);
    });
});
