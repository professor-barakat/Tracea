/**
 * AI evaluation set (AI-04). Every labeled attack of one split goes through the real worker stages against the
 * database in DATABASE_URL, in a fresh tenant, and the analysis request the AI stage sends for each incident is
 * captured. The answer key next to each request comes from the dataset label, never from TRACEA's output:
 *   techniques  the labeled ATT&CK techniques
 *   tactic      the labeled category, as a tactic
 *   actions     the response actions an analyst expects for that category
 * apps/ai-service/scripts/evaluate.py scores any provider against this set.
 *   pnpm --filter @tracea/worker ai:eval-set [--split validation] [--out datasets/ai-eval]
 * The test split is held out: it is built and scored once, with --split test --final, after tuning (AI-17).
 */
import { randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';
import { createClients, GraphCache, sha256, withTenant } from '@tracea/db';
import { idFor } from '@tracea/domain';
import { seedTenant } from '@tracea/scripts/seed';
import { silentLogger, type WorkerDeps } from '../src/deps.js';
import { drain } from '../src/runner.js';
import type { AiClient, AnalyzeRequest, AnalyzeResponse } from '../src/stages/ai.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const args = process.argv.slice(2);
const opt = (k: string, d: string) => (args.includes(k) ? args[args.indexOf(k) + 1]! : d);
const split = opt('--split', 'validation');
const out = join(root, opt('--out', 'datasets/ai-eval'), split);
// The test split stays frozen while anything is tuned; --final scores it once, after tuning is over (AI-17).
if (split === 'test' && !args.includes('--final'))
  throw new Error('the test split is frozen; pass --final only for the one held-out run after tuning');

/** What an analyst expects to be offered for each labeled category (any one of them counts). */
export const EXPECTED_ACTIONS: Record<string, string[]> = {
  credential_access: ['reset_password', 'revoke_sessions', 'disable_account'],
  lateral_movement: ['isolate_host', 'disable_account', 'revoke_sessions'],
  execution: ['kill_process', 'quarantine_file', 'isolate_host'],
  defense_evasion: ['kill_process', 'quarantine_file', 'collect_triage'],
  persistence: ['quarantine_file', 'kill_process', 'collect_triage'],
  discovery: ['collect_triage', 'revoke_sessions'],
  privilege_escalation: ['kill_process', 'reset_password', 'collect_triage'],
  multi_stage: ['isolate_host', 'reset_password'],
};

interface Inc {
  incident_key: string;
  tenant: string;
  category: string;
  split: string;
  techniques: string[];
  files: { path: string }[];
}
const manifest = JSON.parse(readFileSync(join(root, 'datasets/splits/manifest.json'), 'utf8')) as { incidents: Inc[] };
const parent = (t: string) => t.split('.')[0];

const { app, system } = createClients();
const now = new Date('2026-01-01T00:00:00Z');
const d: WorkerDeps = {
  app,
  system,
  graph: new GraphCache(),
  env: { AI_ACTIONS: 'off', AI_SERVICE_URL: 'http://capture.invalid' },
  log: silentLogger,
  now: () => now,
};
mkdirSync(out, { recursive: true });

let written = 0;
for (const inc of manifest.incidents.filter((i) => i.split === split)) {
  const tenantId = randomUUID();
  await seedTenant(
    system,
    {
      id: tenantId,
      slug: `aieval-${tenantId.slice(0, 8)}`,
      name: 'ai eval',
      timezone: 'UTC',
      source: 'windows-aieval',
      reference: inc.tenant,
    },
    randomUUID(),
  );
  const sourceId = idFor('source', tenantId, 'windows-aieval');
  // Zeek captures are a different recording than the host logs (datasets/README.md).
  const payloads = inc.files
    .filter((f) => !f.path.includes('zeek'))
    .flatMap((f) =>
      gunzipSync(readFileSync(join(root, 'datasets', f.path)))
        .toString('utf8')
        .split('\n')
        .filter(Boolean)
        .map((l) => JSON.parse(l) as object),
    );
  for (let i = 0; i < payloads.length; i += 1000) {
    await withTenant(app, tenantId, async (tx) => {
      const rows = payloads.slice(i, i + 1000).map((p) => ({
        id: randomUUID(),
        tenantId,
        sourceId,
        payload: p,
        payloadHash: sha256(JSON.stringify(p)),
        batchId: 'aieval',
        vendorEventId: null,
      }));
      await tx.rawEvent.createMany({ data: rows });
      await tx.outboxEvent.createMany({
        data: rows.map((r) => ({
          tenantId,
          destination: 'normalize' as const,
          aggregateType: 'raw_event',
          aggregateId: r.id,
          payload: { raw_event_id: r.id },
        })),
      });
    });
  }
  // The AI stage runs as it does in production; this client only keeps the last request per incident.
  const seen = new Map<string, AnalyzeRequest>();
  const capture: AiClient = {
    async analyze(req: AnalyzeRequest): Promise<AnalyzeResponse> {
      seen.set(req.incident.id, req);
      return {
        provider: 'capture',
        model: 'none',
        prompt_version: 'none',
        latency_ms: 0,
        inputs_hash: 'none',
        summary: { text: '', citations: [] },
        narrative: [],
        recommendations: [],
        grounding: { grounded: false, checked: 0, dropped: [], notes: ['captured for the evaluation set'] },
      };
    },
  };
  await drain(d, { ai: capture });
  const requests = [...seen.values()]
    .sort((a, b) => a.incident.number - b.incident.number)
    .map((req) => ({
      about_label:
        req.incident.techniques.some((t) => inc.techniques.some((w) => parent(w) === parent(t))) ||
        req.incident.tactics.includes(inc.category.replace(/_/g, '-')),
      request: req,
    }));
  writeFileSync(
    join(out, `${inc.incident_key}.json`),
    JSON.stringify(
      {
        incident_key: inc.incident_key,
        split: inc.split,
        category: inc.category,
        expected: {
          techniques: inc.techniques,
          tactic: inc.category.replace(/_/g, '-'),
          actions: EXPECTED_ACTIONS[inc.category] ?? [],
        },
        requests,
      },
      null,
      2,
    ) + '\n',
    'utf8',
  );
  written++;
  console.log(
    `${inc.incident_key}: ${requests.length} incident(s), ${requests.filter((r) => r.about_label).length} about the label`,
  );
}
console.log(`wrote ${written} file(s) to ${out}`);
await app.$disconnect();
await system.$disconnect();
