/**
 * Performance run (BE-38): batch ingestion, queue backlog drain, graph traversal and API latency (p50/p95/p99).
 * Uses a fresh tenant with APT29 day 1 (dmevals reference) against the database in DATABASE_URL.
 *   pnpm --filter @tracea/api perf [--out docs/testing/performance-results.json]
 * Requests go through Fastify's inject (in process, no network), so the numbers are the server's own time.
 */
import { randomUUID } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { cpus, totalmem } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';
import { createClients, GraphCache } from '@tracea/db';
import { attackPaths, blastRadius, Graph } from '@tracea/domain';
import { seedTenant } from '@tracea/scripts/seed';
import { silentLogger, type WorkerDeps } from '@tracea/worker/deps';
import { tick } from '@tracea/worker/runner';
import { buildApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { GraphService } from '../src/services/graph.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const args = process.argv.slice(2);
const out = args.includes('--out') ? args[args.indexOf('--out') + 1]! : null;
const REQUESTS = Number(process.env.PERF_REQUESTS ?? 200);

const pct = (xs: number[], p: number) => {
  const s = [...xs].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.ceil((p / 100) * s.length) - 1)]!;
};
const r1 = (n: number) => Math.round(n * 10) / 10;
const summary = (xs: number[]) => ({
  n: xs.length,
  p50_ms: r1(pct(xs, 50)),
  p95_ms: r1(pct(xs, 95)),
  p99_ms: r1(pct(xs, 99)),
  max_ms: r1(Math.max(...xs)),
});
const ms = (t0: bigint) => Number(process.hrtime.bigint() - t0) / 1e6;

const { app, system } = createClients();
const config = loadConfig({ ...process.env, JWT_SECRET: randomUUID() + randomUUID(), RATE_LIMIT_PER_MIN: '1000000' });
const f = await buildApp({ config, app, system, graph: new GraphService(app) }, { logger: false });
const tenant = { id: randomUUID(), slug: `perf-${Date.now()}` };
const password = randomUUID();
await seedTenant(
  system,
  { ...tenant, name: tenant.slug, timezone: 'America/New_York', source: 'windows', reference: 'dmevals' },
  password,
);
const call = async (method: string, url: string, auth: string, body?: unknown) => {
  const t0 = process.hrtime.bigint();
  const r = await f.inject({
    method: method as 'GET',
    url,
    headers: { authorization: auth },
    ...(body !== undefined ? { payload: body as object } : {}),
  });
  return { status: r.statusCode, body: r.body, ms: ms(t0) };
};
const login = await f.inject({
  method: 'POST',
  url: '/v1/auth/login',
  payload: { tenant: tenant.slug, email: `admin@${tenant.slug}.local`, password },
});
const bearer = `Bearer ${JSON.parse(login.body).access_token as string}`;
const src = JSON.parse((await call('GET', '/v1/sources', bearer)).body) as { items: { id: string }[] };
const apiKey = `ApiKey ${JSON.parse((await call('POST', `/v1/sources/${src.items[0]!.id}/keys`, bearer)).body).key as string}`;

// 1. Batch ingestion
const events = gunzipSync(readFileSync(join(root, 'datasets/curated/apt29-day1/windows.jsonl.gz')))
  .toString('utf8')
  .split('\n')
  .filter(Boolean)
  .map((l) => JSON.parse(l) as Record<string, unknown>);
const BATCH = 1000;
const batchMs: number[] = [];
const tIngest = process.hrtime.bigint();
for (let i = 0; i < events.length; i += BATCH) {
  const r = await call('POST', '/v1/ingest', apiKey, {
    schema_version: '1.0',
    batch_id: `perf-${i}`,
    events: events.slice(i, i + BATCH).map((p) => ({ payload: p })),
  });
  if (r.status !== 202) throw new Error(`ingest ${r.status} ${r.body.slice(0, 200)}`);
  batchMs.push(r.ms);
}
const ingestSec = ms(tIngest) / 1000;

// 2. Queue backlog: everything waits in the outbox, then one worker drains it stage by stage.
const backlog = await system.outboxEvent.count({ where: { tenantId: tenant.id, status: 'pending' } });
const d: WorkerDeps = {
  app,
  system,
  graph: new GraphCache(),
  env: {},
  log: silentLogger,
  now: () => new Date('2020-05-02T12:00:00Z'),
};
const stageMs: Record<string, number> = {};
const stageRows: Record<string, number> = {};
const tDrain = process.hrtime.bigint();
for (let round = 0; round < 10_000; round++) {
  let any = 0;
  for (const dest of ['normalize', 'correlate', 'graph', 'risk', 'response', 'ai', 'report'] as const) {
    const t0 = process.hrtime.bigint();
    const n = await tick(d, dest, { ai: null });
    stageMs[dest] = (stageMs[dest] ?? 0) + ms(t0);
    stageRows[dest] = (stageRows[dest] ?? 0) + n;
    any += n;
  }
  if (!any) break;
}
const drainSec = ms(tDrain) / 1000;
const normalized = await system.normalizedEvent.count({ where: { tenantId: tenant.id } });

// 3. Graph traversal
const list = JSON.parse((await call('GET', '/v1/incidents', bearer)).body) as { items: { id: string }[] };
const incidentId = list.items[0]!.id;
const tBuild = process.hrtime.bigint();
const g = await new GraphCache().get(app, tenant.id);
const buildMs = ms(tBuild);
const hosts = [...g.nodes.values()].filter((n) => n.label === 'Asset').map((n) => n.id);
const pathMs: number[] = [];
const blastMs: number[] = [];
let pathsFound = 0;
for (let i = 0; i < 20; i++) {
  let t0 = process.hrtime.bigint();
  pathsFound = attackPaths(g, hosts).paths.length;
  pathMs.push(ms(t0));
  t0 = process.hrtime.bigint();
  blastRadius(g, hosts);
  blastMs.push(ms(t0));
}

// 3b. The APT29 lab graph is small. A synthetic enterprise-size graph shows how traversal scales:
// 2,000 workstations and servers (20 domain controllers), 1,000 users (50 privileged), 40 groups, sessions,
// logons and admin rights drawn with a fixed seed.
let seed = 42;
const rnd = (n: number) => ((seed = (seed * 1103515245 + 12345) % 2 ** 31), seed % n);
const big = new Graph();
const ASSETS = 2000;
const USERS = 1000;
const GROUPS = 40;
const t = '2020-05-02T00:00:00Z';
const edge = (type: string, from: [string, string], to: [string, string], cls = 'OBSERVED') =>
  big.upsertEdge({
    type: type as never,
    from: { label: from[0] as never, id: from[1] },
    to: { label: to[0] as never, id: to[1] },
    evidence_class: cls as never,
    confidence: 0.9,
    first_seen: t,
    last_seen: t,
    evidence_refs: ['perf'],
  } as never);
for (let i = 0; i < ASSETS; i++)
  big.upsertNode({
    label: 'Asset',
    id: `a${i}`,
    properties: i < 20 ? { role: 'domain_controller', criticality: 'critical' } : { role: 'workstation' },
  } as never);
for (let i = 0; i < USERS; i++)
  big.upsertNode({ label: 'Identity', id: `u${i}`, properties: { privileged: i < 50 } } as never);
for (let i = 0; i < USERS; i++) {
  edge('LOGGED_ON_TO', ['Identity', `u${i}`], ['Asset', `a${20 + rnd(ASSETS - 20)}`]);
  edge('HAS_SESSION', ['Asset', `a${20 + rnd(ASSETS - 20)}`], ['Identity', `u${i}`]);
  edge('MEMBER_OF', ['Identity', `u${i}`], ['Group', `g${rnd(GROUPS)}`], 'INFERRED');
}
for (let gi = 0; gi < GROUPS; gi++)
  for (let k = 0; k < 15; k++) edge('ADMIN_TO', ['Group', `g${gi}`], ['Asset', `a${rnd(ASSETS)}`], 'INFERRED');
for (let i = 0; i < ASSETS; i++) edge('CONNECTED_TO', ['Asset', `a${i}`], ['Asset', `a${rnd(ASSETS)}`]);
const sources = Array.from({ length: 10 }, (_, i) => `a${100 + i * 37}`);
const bigPathMs: number[] = [];
const bigBlastMs: number[] = [];
let bigPaths = 0;
let bigTruncated = false;
let bigReached = 0;
for (let i = 0; i < 10; i++) {
  let t0 = process.hrtime.bigint();
  const r = attackPaths(big, sources);
  bigPathMs.push(ms(t0));
  bigPaths = r.paths.length;
  bigTruncated = r.truncated;
  t0 = process.hrtime.bigint();
  const b = blastRadius(big, sources);
  bigBlastMs.push(ms(t0));
  bigReached = b.reached.length;
}

// 4. API latency
const endpoints = [
  '/v1/incidents',
  `/v1/incidents/${incidentId}`,
  `/v1/incidents/${incidentId}/timeline`,
  `/v1/incidents/${incidentId}/graph`,
  `/v1/incidents/${incidentId}/analysis`,
  `/v1/incidents/${incidentId}/replay`,
  `/v1/incidents/${incidentId}/prediction`,
  '/v1/actions',
];
const api: Record<string, ReturnType<typeof summary>> = {};
const all: number[] = [];
for (const e of endpoints) {
  const xs: number[] = [];
  await call('GET', e, bearer); // warm up
  for (let i = 0; i < REQUESTS; i++) {
    const r = await call('GET', e, bearer);
    if (r.status !== 200) throw new Error(`${e} -> ${r.status}`);
    xs.push(r.ms);
  }
  api[e.replace(incidentId, ':id')] = summary(xs);
  all.push(...xs);
}

const result = {
  run_at: new Date().toISOString(),
  machine: { cpus: cpus().length, cpu: cpus()[0]?.model, memory_gb: Math.round(totalmem() / 2 ** 30) },
  ingestion: {
    events: events.length,
    batch_size: BATCH,
    batches: batchMs.length,
    seconds: r1(ingestSec),
    events_per_sec: Math.round(events.length / ingestSec),
    batch_latency: summary(batchMs),
  },
  backlog: {
    outbox_rows_waiting: backlog,
    normalized_events: normalized,
    drain_seconds: r1(drainSec),
    events_per_sec: Math.round(normalized / drainSec),
    by_stage: Object.fromEntries(
      Object.keys(stageMs).map((k) => [k, { rows: stageRows[k], seconds: r1(stageMs[k]! / 1000) }]),
    ),
  },
  graph: {
    nodes: g.nodes.size,
    edges: g.edges.size,
    build_ms: r1(buildMs),
    attack_paths: { from_assets: hosts.length, paths: pathsFound, ...summary(pathMs) },
    blast_radius: summary(blastMs),
    synthetic: {
      nodes: big.nodes.size,
      edges: big.edges.size,
      sources: sources.length,
      attack_paths: { paths: bigPaths, truncated: bigTruncated, ...summary(bigPathMs) },
      blast_radius: { reached: bigReached, ...summary(bigBlastMs) },
    },
  },
  api: { requests_per_endpoint: REQUESTS, endpoints: api, overall: summary(all) },
};
console.log(JSON.stringify(result, null, 2));
if (out) writeFileSync(out, JSON.stringify(result, null, 2) + '\n');
await f.close();
await app.$disconnect();
await system.$disconnect();
