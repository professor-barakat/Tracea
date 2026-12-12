/**
 * Writes the expected outputs of the labeled scenario fixtures (SOC-05) to test/fixtures/scenarios/expected.json.
 * Run after an intended rule or mapping change, review the diff, and commit it with the change:
 *   pnpm --filter @tracea/domain scenarios:update
 */
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { loadScenarioFixtures, runFixture } from '../test/helpers/fixtures.js';

const out = loadScenarioFixtures().map((s) => runFixture(s));
const path = join(import.meta.dirname, '..', 'test', 'fixtures', 'scenarios', 'expected.json');
writeFileSync(path, JSON.stringify(out, null, 2) + '\n');
for (const s of out) console.log(`${s.key}: ${s.events} events, ${s.incidents.length} incident(s)`);
