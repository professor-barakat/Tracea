import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { ReferenceFile } from '../../src/enrich/reference.js';
import { expectedOf, type ScenarioFixture } from '../../src/eval/fixtures.js';
import { runScenario } from '../../src/eval/scenario.js';
import { idFor } from '../../src/util/ids.js';
import { readJsonlGz, repoRoot } from './data.js';

/** The labeled recordings used as scenario fixtures (SOC-05). Train split only: test stays untouched. */
export const SCENARIOS: { key: string; description: string }[] = [
  {
    key: 'APT29-DAY1',
    description: 'APT29 emulation day 1: lure, PowerShell, UAC bypass, collection, lateral movement',
  },
  { key: 'SDWIN-190301174830', description: 'Empire DCSync from a workstation (credential access)' },
  { key: 'SDWIN-190625103712', description: 'Empire Mimikatz reading LSASS from PowerShell (credential access)' },
  { key: 'SDWIN-200806022635', description: 'Covenant SharpSC creates a remote service (lateral movement)' },
  { key: 'SDWIN-200917174542', description: 'DCOM Excel4 macro execution on a remote host (lateral movement)' },
];

interface ManifestIncident {
  incident_key: string;
  tenant: string;
  category: string;
  split: string;
  techniques: string[];
  files: { path: string }[];
}

export function loadScenarioFixtures() {
  const manifest = JSON.parse(readFileSync(join(repoRoot, 'datasets/splits/manifest.json'), 'utf8')) as {
    incidents: ManifestIncident[];
  };
  return SCENARIOS.map((s) => {
    const inc = manifest.incidents.find((i) => i.incident_key === s.key);
    if (!inc) throw new Error(`${s.key} is not in the manifest`);
    if (inc.split === 'test') throw new Error(`${s.key} is in the frozen test split`);
    return { ...s, inc };
  });
}

export function runFixture(s: ReturnType<typeof loadScenarioFixtures>[number]): ScenarioFixture {
  const ref = JSON.parse(
    readFileSync(join(repoRoot, 'datasets/reference', `${s.inc.tenant}.json`), 'utf8'),
  ) as ReferenceFile;
  const payloads = s.inc.files
    .filter((f) => !f.path.includes('zeek'))
    .flatMap((f) => readJsonlGz(join(repoRoot, 'datasets', f.path)));
  const r = runScenario(idFor('tenant', s.inc.tenant), ref, payloads, { key: s.key });
  return {
    key: s.key,
    description: s.description,
    label: { category: s.inc.category, techniques: s.inc.techniques },
    events: r.events.length,
    incidents: expectedOf(r.incidents),
  };
}
