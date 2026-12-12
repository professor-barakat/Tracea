/**
 * Technique-mapping coverage per dataset split (SOC-05 evaluation). A labeled atomic dataset counts as covered when
 * at least one of its events maps to the labeled technique or to its parent technique.
 * Tune only against train/validation; the test split is reported, never used to change mappings.
 *   pnpm --filter @tracea/domain eval:mapping
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { mapTechniques } from '../src/attack/map.js';
import { detectNormalizer, normalize } from '../src/normalize/index.js';
import { idFor } from '../src/util/ids.js';
import { readJsonlGz, repoRoot } from '../test/helpers/data.js';

interface Inc {
  incident_key: string;
  kind: string;
  split: string;
  techniques: string[];
  files: { path: string }[];
}
const manifest = JSON.parse(readFileSync(join(repoRoot, 'datasets/splits/manifest.json'), 'utf8')) as {
  incidents: Inc[];
};

const res: Record<string, { hit: number; total: number; misses: string[] }> = {};
for (const inc of manifest.incidents.filter((i) => i.kind === 'atomic')) {
  const evs = inc.files
    .flatMap((f) => readJsonlGz(join(repoRoot, 'datasets', f.path)))
    .filter((p) => detectNormalizer(p))
    .map((p, i) =>
      mapTechniques(
        normalize({
          tenantId: 't',
          sourceId: 's',
          sourceType: 'edr',
          rawEventId: idFor(inc.incident_key, i),
          receivedAt: new Date(0),
          normalizedAt: new Date(0),
          payload: p,
          mappingVersion: 'eval',
        }),
      ),
    );
  const got = new Set(evs.flatMap((e) => e.technique_refs.map((r) => r.technique_id)));
  const ok = inc.techniques.some((w) => got.has(w) || [...got].some((g) => g.split('.')[0] === w.split('.')[0]));
  const r = (res[inc.split] ??= { hit: 0, total: 0, misses: [] });
  r.total++;
  if (ok) r.hit++;
  else r.misses.push(`${inc.incident_key} ${inc.techniques.join(',')}`);
}
for (const [split, r] of Object.entries(res)) {
  console.log(`${split.padEnd(10)} ${r.hit}/${r.total} (${((100 * r.hit) / r.total).toFixed(1)}%)`);
  if (split !== 'test') r.misses.forEach((m) => console.log(`   miss ${m}`));
}
