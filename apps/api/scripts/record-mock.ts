/**
 * Records the web console's mock data (FE-02) from a real run: a fresh tenant is seeded, APT29 day 1 goes through
 * the API and the worker, and every GET the console makes for the incident list and the top incidents is saved to
 * apps/web/src/mock/recorded.json. The console then runs with no API at all (VITE_MOCK=1), for UI work and demos.
 *
 *   AI_SERVICE_URL=http://127.0.0.1:8000 pnpm --filter @tracea/api record:mock   # ai-service running with rules
 *
 * Needs DATABASE_URL and APP_DATABASE_URL like the integration tests. Leaves one extra tenant in that database.
 */
import { randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';
import { createClients, GraphCache } from '@tracea/db';
import { seedTenant } from '@tracea/scripts/seed';
import { silentLogger } from '@tracea/worker/deps';
import { drain } from '@tracea/worker/runner';
import { buildApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { GraphService } from '../src/services/graph.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const TOP = Number(process.env.MOCK_INCIDENTS ?? 3);
const EVENTS = 40;
const ALL_ACTIONS = 'proposed,awaiting_approval,approved,executing,succeeded,failed,rejected,cancelled,rolled_back';

const { app, system } = createClients();
const config = loadConfig({ ...process.env, JWT_SECRET: randomUUID() + randomUUID() });
const f = await buildApp({ config, app, system, graph: new GraphService(app) }, { logger: false });
const tenant = { id: randomUUID(), slug: `mock-${Date.now()}` };
const password = randomUUID();
await seedTenant(
  system,
  { ...tenant, name: 'DMEVALS demo', timezone: 'America/New_York', source: 'windows', reference: 'dmevals' },
  password,
);

const tokens: Record<string, string> = {};
for (const who of ['admin', 'analyst']) {
  const r = await f.inject({
    method: 'POST',
    url: '/v1/auth/login',
    payload: { tenant: tenant.slug, email: `${who}@${tenant.slug}.local`, password },
  });
  tokens[who] = String((JSON.parse(r.body) as { access_token: string }).access_token);
}
const get = async (url: string, who = 'analyst') => {
  const r = await f.inject({ method: 'GET', url, headers: { authorization: `Bearer ${tokens[who]}` } });
  if (r.statusCode !== 200) throw new Error(`GET ${url}: ${r.statusCode} ${r.body.slice(0, 200)}`);
  return JSON.parse(r.body) as unknown;
};

// Ingest APT29 day 1 the way a collector would, then let the worker do everything.
const src = (await get('/v1/sources', 'admin')) as { items: { id: string }[] };
const k = await f.inject({
  method: 'POST',
  url: `/v1/sources/${src.items[0]!.id}/keys`,
  headers: { authorization: `Bearer ${tokens.admin}` },
});
const key = String((JSON.parse(k.body) as { key: string }).key);
const events = gunzipSync(readFileSync(join(root, 'datasets/curated/apt29-day1/windows.jsonl.gz')))
  .toString('utf8')
  .split('\n')
  .filter(Boolean)
  .map((l) => JSON.parse(l) as Record<string, unknown>);
for (let i = 0; i < events.length; i += 1000)
  await f.inject({
    method: 'POST',
    url: '/v1/ingest',
    headers: { authorization: `ApiKey ${key}` },
    payload: {
      schema_version: '1.0',
      batch_id: `mock-${i}`,
      events: events.slice(i, i + 1000).map((p) => ({
        vendor_event_id: `${String(p.Hostname)}:${String(p.Channel)}:${String(p.RecordNumber)}`,
        payload: p,
      })),
    },
  });
const env = { AI_SERVICE_URL: process.env.AI_SERVICE_URL ?? '' };
await drain({
  app,
  system,
  graph: new GraphCache(),
  env,
  log: silentLogger,
  now: () => new Date('2020-05-02T12:00:00Z'),
});

const out: Record<string, unknown> = {};
const rec = async (url: string, who = 'analyst') => {
  out[url] = await get(url, who);
  return out[url];
};
await rec('/v1/auth/me');
const list = (await rec('/v1/incidents?limit=100')) as { items: { id: string; risk_score?: number | null }[] };
await rec('/v1/incidents?limit=100&open=true');
await rec(`/v1/actions?status=${ALL_ACTIONS}&limit=500`);
await rec('/v1/actions?status=awaiting_approval&limit=500');
await rec('/v1/settings/response', 'admin');
await rec('/v1/sources', 'admin');
await rec('/v1/users', 'admin');
await rec('/v1/audit?limit=100', 'admin');
await rec('/v1/audit/verify', 'admin');

const top = [...list.items].sort((a, b) => (b.risk_score ?? 0) - (a.risk_score ?? 0)).slice(0, TOP);
for (const { id } of top) {
  await rec(`/v1/incidents/${id}`);
  await rec(`/v1/actions?incident_id=${id}`);
  await rec(`/v1/incidents/${id}/ai`);
  await rec(`/v1/incidents/${id}/reports`);
  for (const b of [false, true]) {
    await rec(`/v1/incidents/${id}/analysis?what_if=${b}`);
    await rec(`/v1/incidents/${id}/prediction?potential=${b}`);
    await rec(`/v1/incidents/${id}/replay?potential=${b}`);
    for (const depth of [1, 2, 3]) await rec(`/v1/incidents/${id}/graph?depth=${depth}&potential=${b}`);
  }
  const tl = (await rec(`/v1/incidents/${id}/timeline?limit=2000`)) as { items: { event_id?: string; id?: string }[] };
  for (const it of tl.items.slice(0, EVENTS)) {
    const eid = it.event_id ?? it.id;
    if (eid) await rec(`/v1/incidents/${id}/events/${eid}`);
  }
}

// The recording names the tenant "demo" so nothing in it points at the database it came from.
const json = JSON.stringify({ recorded_at: new Date().toISOString(), tenant: 'demo', responses: out }).replaceAll(
  tenant.slug,
  'demo',
);
const dest = join(root, 'apps/web/src/mock/recorded.json');
mkdirSync(dirname(dest), { recursive: true });
writeFileSync(dest, json);
console.log(`recorded ${Object.keys(out).length} responses (${(json.length / 1e6).toFixed(1)} MB) to ${dest}`);
await f.close();
await app.$disconnect();
await system.$disconnect();
