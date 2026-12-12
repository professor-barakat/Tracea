/**
 * Incident grouping baseline (SOC-15) and false-positive review input (SOC-17).
 * Every labeled incident in the split manifest runs through the worker's stages in memory, one recording at a time.
 *   recall:        labeled attacks that produced at least one incident about them
 *   precision:     produced incidents that are about the labeled attack (technique or tactic overlap)
 *   fragmentation: incidents per detected attack (1.0 means one attack became exactly one incident)
 * Tune only against train and validation. The test split is reported with --test and never used to change rules.
 *   pnpm --filter @tracea/domain eval:grouping [--test] [--json out.json]
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { ReferenceFile } from '../src/enrich/reference.js';
import { matchesLabel, runScenario } from '../src/eval/scenario.js';
import { idFor } from '../src/util/ids.js';
import { readJsonlGz, repoRoot } from '../test/helpers/data.js';

interface Inc {
  incident_key: string;
  tenant: string;
  kind: string;
  category: string;
  split: string;
  techniques: string[];
  files: { path: string }[];
}
const args = process.argv.slice(2);
const withTest = args.includes('--test');
const jsonOut = args.includes('--json') ? args[args.indexOf('--json') + 1] : null;

const manifest = JSON.parse(readFileSync(join(repoRoot, 'datasets/splits/manifest.json'), 'utf8')) as {
  incidents: Inc[];
};
const refs = new Map<string, ReferenceFile>();
const ref = (t: string) => {
  if (!refs.has(t)) refs.set(t, JSON.parse(readFileSync(join(repoRoot, 'datasets/reference', `${t}.json`), 'utf8')));
  return refs.get(t)!;
};

interface Row {
  key: string;
  split: string;
  category: string;
  incidents: number;
  aboutLabel: number;
  offLabelRules: string[];
}
const rows: Row[] = [];
for (const inc of manifest.incidents) {
  if (inc.split === 'test' && !withTest) continue;
  // Zeek captures are a different recording than the host logs, so they are left out (datasets/README.md).
  const payloads = inc.files
    .filter((f) => !f.path.includes('zeek'))
    .flatMap((f) => readJsonlGz(join(repoRoot, 'datasets', f.path)));
  const r = runScenario(idFor('tenant', inc.tenant), ref(inc.tenant), payloads, { key: inc.incident_key });
  const about = r.incidents.filter((i) =>
    matchesLabel(i, inc.techniques, inc.category === 'multi_stage' ? undefined : inc.category),
  );
  rows.push({
    key: inc.incident_key,
    split: inc.split,
    category: inc.category,
    incidents: r.incidents.length,
    aboutLabel: about.length,
    offLabelRules: r.incidents.filter((i) => !about.includes(i)).flatMap((i) => i.ruleIds),
  });
}

export interface SplitMetrics {
  attacks: number;
  detected: number;
  recall: number;
  incidents: number;
  aboutLabel: number;
  precision: number;
  fragmentation: number;
  offLabelByRule: Record<string, number>;
  missed: string[];
}
const metrics: Record<string, SplitMetrics> = {};
for (const split of [...new Set(rows.map((r) => r.split))].sort()) {
  const rs = rows.filter((r) => r.split === split);
  const det = rs.filter((r) => r.aboutLabel > 0);
  const incidents = rs.reduce((a, r) => a + r.incidents, 0);
  const about = rs.reduce((a, r) => a + r.aboutLabel, 0);
  const off: Record<string, number> = {};
  for (const r of rs) for (const id of r.offLabelRules) off[id] = (off[id] ?? 0) + 1;
  metrics[split] = {
    attacks: rs.length,
    detected: det.length,
    recall: det.length / rs.length,
    incidents,
    aboutLabel: about,
    precision: incidents ? about / incidents : 0,
    fragmentation: det.length ? det.reduce((a, r) => a + r.aboutLabel, 0) / det.length : 0,
    offLabelByRule: off,
    missed: split === 'test' ? [] : rs.filter((r) => r.aboutLabel === 0).map((r) => `${r.key} (${r.category})`),
  };
}

const pct = (x: number) => `${(100 * x).toFixed(1)}%`;
for (const [split, m] of Object.entries(metrics)) {
  console.log(
    `${split.padEnd(10)} recall ${m.detected}/${m.attacks} ${pct(m.recall)}  precision ${m.aboutLabel}/${m.incidents} ${pct(m.precision)}  fragmentation ${m.fragmentation.toFixed(2)}`,
  );
  if (Object.keys(m.offLabelByRule).length)
    console.log(`   off-label incidents by rule: ${JSON.stringify(m.offLabelByRule)}`);
  m.missed.forEach((x) => console.log(`   missed ${x}`));
}
if (jsonOut)
  writeFileSync(
    jsonOut,
    JSON.stringify({ metrics, rows: rows.filter((r) => r.split !== 'test' || withTest) }, null, 2),
  );
