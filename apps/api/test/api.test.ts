import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';
import { createClients, GraphCache } from '@tracea/db';
import { seedTenant } from '@tracea/scripts/seed';
import { silentLogger } from '@tracea/worker/deps';
import { drain } from '@tracea/worker/runner';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { GraphService } from '../src/services/graph.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const run = process.env.DATABASE_URL && process.env.APP_DATABASE_URL ? describe : describe.skip;

/**
 * API against a real database (BE-41): sign-in, ingestion idempotency, the incident workflow, approvals with
 * role rules, rollback, the audit chain, and tenant isolation. The worker runs in-process between steps.
 */
run('TRACEA API', () => {
  const { app, system } = createClients();
  const config = loadConfig({
    ...process.env,
    JWT_SECRET: randomUUID() + randomUUID(),
    CORS_ORIGINS: 'http://localhost:5173',
  });
  let f: FastifyInstance;
  const A = { id: randomUUID(), slug: `api-a-${Date.now()}` };
  const B = { id: randomUUID(), slug: `api-b-${Date.now()}` };
  const password = randomUUID();
  const tokens: Record<string, string> = {};
  let apiKey = '';
  let incidentId = '';

  const call = async (
    method: string,
    url: string,
    who?: string,
    body?: unknown,
    headers: Record<string, string> = {},
  ) => {
    const r = await f.inject({
      method: method as 'GET',
      url,
      headers: {
        ...(who ? { authorization: who.startsWith('trk_') ? `ApiKey ${who}` : `Bearer ${tokens[who]}` } : {}),
        ...headers,
      },
      ...(body !== undefined ? { payload: body as object } : {}),
    });
    return {
      status: r.statusCode,
      body: r.body ? (JSON.parse(r.body) as Record<string, unknown> & { items?: Record<string, unknown>[] }) : {},
    };
  };
  const work = () =>
    drain({
      app,
      system,
      graph: new GraphCache(),
      env: {},
      log: silentLogger,
      now: () => new Date('2020-05-02T12:00:00Z'),
    });

  beforeAll(async () => {
    for (const t of [A, B])
      await seedTenant(
        system,
        { ...t, name: t.slug, timezone: 'America/New_York', source: 'windows', reference: 'dmevals' },
        password,
      );
    f = await buildApp({ config, app, system, graph: new GraphService(app) }, { logger: false });
    for (const r of ['admin', 'soc.manager', 'analyst', 'viewer']) {
      const res = await call('POST', '/v1/auth/login', undefined, {
        tenant: A.slug,
        email: `${r}@${A.slug}.local`,
        password,
      });
      expect(res.status).toBe(200);
      tokens[r] = String(res.body.access_token);
    }
    const b = await call('POST', '/v1/auth/login', undefined, {
      tenant: B.slug,
      email: `analyst@${B.slug}.local`,
      password,
    });
    tokens.otherTenant = String(b.body.access_token);
  }, 120_000);
  afterAll(async () => {
    await f?.close();
    await app.$disconnect();
    await system.$disconnect();
  });

  it('rejects a wrong password and unauthenticated calls', async () => {
    expect(
      (
        await call('POST', '/v1/auth/login', undefined, {
          tenant: A.slug,
          email: `analyst@${A.slug}.local`,
          password: 'nope-nope',
        })
      ).status,
    ).toBe(401);
    expect((await call('GET', '/v1/incidents')).status).toBe(401);
    expect((await call('GET', '/health')).status).toBe(200);
  });

  it('lets an admin create an API key and ingests APT29 day 1 idempotently', async () => {
    expect((await call('GET', '/v1/sources', 'analyst')).status).toBe(403);
    const src = await call('GET', '/v1/sources', 'admin');
    const sourceId = String(src.body.items![0]!.id);
    const k = await call('POST', `/v1/sources/${sourceId}/keys`, 'admin');
    expect(k.status).toBe(201);
    apiKey = String(k.body.key);
    const events = gunzipSync(readFileSync(join(root, 'datasets/curated/apt29-day1/windows.jsonl.gz')))
      .toString('utf8')
      .split('\n')
      .filter(Boolean)
      .map((l) => JSON.parse(l) as Record<string, unknown>);
    let accepted = 0;
    for (let i = 0; i < events.length; i += 1000) {
      const batch = events.slice(i, i + 1000).map((p) => ({
        vendor_event_id: `${String(p.Hostname)}:${String(p.Channel)}:${String(p.RecordNumber)}`,
        payload: p,
      }));
      const r = await call('POST', '/v1/ingest', apiKey, {
        schema_version: '1.0',
        batch_id: `day1-${i}`,
        events: batch,
      });
      expect(r.status).toBe(202);
      accepted += Number(r.body.accepted);
    }
    expect(accepted).toBeGreaterThan(events.length * 0.99);
    // the same batch again is a no-op
    const again = await call('POST', '/v1/ingest', apiKey, {
      schema_version: '1.0',
      batch_id: 'day1-0',
      events: events.slice(0, 100).map((p) => ({
        vendor_event_id: `${String(p.Hostname)}:${String(p.Channel)}:${String(p.RecordNumber)}`,
        payload: p,
      })),
    });
    expect(again.body).toMatchObject({ accepted: 0, duplicates: 100 });
    // an Idempotency-Key reused with another body is refused
    const one = { schema_version: '1.0', event: { payload: { Channel: 'Security', EventID: 4624 } } };
    expect((await call('POST', '/v1/ingest', apiKey, one, { 'idempotency-key': 'k1' })).status).toBe(202);
    expect(
      (
        await call(
          'POST',
          '/v1/ingest',
          apiKey,
          { ...one, event: { payload: { Channel: 'Security', EventID: 4625 } } },
          { 'idempotency-key': 'k1' },
        )
      ).status,
    ).toBe(409);
    expect((await call('POST', '/v1/ingest', apiKey, { schema_version: '1.0' })).status).toBe(400);
    await work();
  }, 600_000);

  it('lists the incident with its risk, timeline, graph and paths', async () => {
    const list = await call('GET', '/v1/incidents?open=true', 'viewer');
    expect(list.status).toBe(200);
    expect(list.body.items!.length).toBeGreaterThanOrEqual(1);
    // Several incidents can open, in an order that depends on what else ran; the one under test is the pbeesly
    // intrusion, found by its entities rather than by its title or its place in the list.
    const hasPbeesly = (d: Record<string, unknown>) =>
      (d.entities as { name: string }[]).some((e) => e.name.toLowerCase().includes('pbeesly'));
    let det: Awaited<ReturnType<typeof call>> | undefined;
    for (const i of list.body.items!) {
      const d = await call('GET', `/v1/incidents/${String(i.id)}`, 'viewer');
      if (hasPbeesly(d.body) && (!det || i.severity === 'critical')) det = d;
    }
    expect(det, 'no open incident involves pbeesly').toBeDefined();
    incidentId = String(det!.body.id);
    expect(det!.body.severity).toBe('critical');
    expect((det!.body.risk as { factors: unknown[] }).factors.length).toBeGreaterThan(3);
    const tl = await call('GET', `/v1/incidents/${incidentId}/timeline`, 'viewer');
    expect(tl.body.items!.length).toBeGreaterThan(10);
    const g = await call('GET', `/v1/incidents/${incidentId}/graph?depth=2`, 'viewer');
    expect((g.body.nodes as unknown[]).length).toBeGreaterThan(2);
    // Attack time machine: moments in time order, the last one has counted every event.
    const rp = await call('GET', `/v1/incidents/${incidentId}/replay`, 'viewer');
    const moments = rp.body.moments as { at: string; totals: { events: number } }[];
    expect(moments.length).toBeGreaterThan(1);
    expect(moments.map((m) => m.at)).toEqual([...moments.map((m) => m.at)].sort());
    expect(moments.at(-1)!.totals.events).toBe(tl.body.total);
    const pr = await call('GET', `/v1/incidents/${incidentId}/prediction`, 'viewer');
    expect(pr.status).toBe(200);
    expect((pr.body.foothold as unknown[]).length).toBeGreaterThan(0);
    expect((pr.body.techniques as unknown[]).length).toBeGreaterThan(0);
    const plain = await call('GET', `/v1/incidents/${incidentId}/analysis`, 'viewer');
    const whatIf = await call('GET', `/v1/incidents/${incidentId}/analysis?what_if=true`, 'viewer');
    expect((whatIf.body.paths as unknown[]).length).toBeGreaterThanOrEqual((plain.body.paths as unknown[]).length);
    // AI: nothing stored yet, and asking for an analysis without an AI service says so.
    const ai = await call('GET', `/v1/incidents/${incidentId}/ai`, 'viewer');
    expect(ai.status).toBe(200);
    expect(ai.body.analysis).toBeNull();
    expect((await call('POST', `/v1/incidents/${incidentId}/ai/analyze`, 'viewer')).status).toBe(403);
    expect((await call('POST', `/v1/incidents/${incidentId}/ai/analyze`, 'analyst')).status).toBe(409);
  });

  it('enforces the incident workflow, roles and optimistic locking', async () => {
    const det = await call('GET', `/v1/incidents/${incidentId}`, 'analyst');
    const v = Number(det.body.version);
    expect(
      (await call('POST', `/v1/incidents/${incidentId}/transitions`, 'viewer', { to: 'triaged', version: v })).status,
    ).toBe(403);
    expect(
      (await call('POST', `/v1/incidents/${incidentId}/transitions`, 'analyst', { to: 'closed', version: v })).status,
    ).toBe(422);
    const ok = await call('POST', `/v1/incidents/${incidentId}/transitions`, 'analyst', {
      to: 'investigating',
      version: v,
    });
    expect(ok.status).toBe(200);
    expect(
      (await call('POST', `/v1/incidents/${incidentId}/transitions`, 'analyst', { to: 'contained', version: v }))
        .status,
    ).toBe(409);
    expect(
      (await call('POST', `/v1/incidents/${incidentId}/notes`, 'analyst', { body: 'Scoped to SCRANTON and NASHUA.' }))
        .status,
    ).toBe(201);
  });

  it('routes approvals by risk: only a SOC manager approves domain-controller actions', async () => {
    const acts = await call('GET', `/v1/actions?incident_id=${incidentId}`, 'viewer');
    expect(acts.body.items!.some((a) => a.status === 'succeeded')).toBe(true);
    // Propose isolating the DC by hand: policy holds it for approval.
    const det = await call('GET', `/v1/incidents/${incidentId}`, 'viewer');
    const dcAsset = await app.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT set_config('app.tenant_id', ${A.id}, true)`;
      return tx.asset.findFirst({ where: { tenantId: A.id, hostname: 'NEWYORK' } });
    });
    expect(det.status).toBe(200);
    const p = await call('POST', `/v1/incidents/${incidentId}/actions`, 'analyst', {
      action_type: 'isolate_host',
      reason: 'credential use against the DC',
      target: { type: 'asset', id: dcAsset!.id, label: 'NEWYORK' },
    });
    expect(p.status).toBe(201);
    expect(p.body).toMatchObject({ status: 'awaiting_approval', risk_level: 'critical' });
    const id = String(p.body.id);
    expect((await call('POST', `/v1/actions/${id}/decision`, 'analyst', { decision: 'approve' })).status).toBe(422);
    expect((await call('POST', `/v1/actions/${id}/decision`, 'soc.manager', { decision: 'reject' })).status).toBe(422); // reason needed
    const ap = await call('POST', `/v1/actions/${id}/decision`, 'soc.manager', {
      decision: 'approve',
      comment: 'confirmed with IT',
    });
    expect(ap.body).toMatchObject({ status: 'succeeded', can_roll_back: true });
    const rb = await call('POST', `/v1/actions/${id}/rollback`, 'analyst', { reason: 'DC cleaned, back in service' });
    expect(rb.body).toMatchObject({ status: 'rolled_back' });
  });

  it('keeps tenants apart and the audit chain intact', async () => {
    expect((await call('GET', `/v1/incidents/${incidentId}`, 'otherTenant')).status).toBe(404);
    expect((await call('GET', '/v1/incidents', 'otherTenant')).body.items).toEqual([]);
    const v = await call('GET', '/v1/audit/verify', 'soc.manager');
    expect(v.body).toMatchObject({ intact: true });
    expect(Number(v.body.entries)).toBeGreaterThan(10);
  });

  it('rotates refresh tokens and detects reuse', async () => {
    const login = await call('POST', '/v1/auth/login', undefined, {
      tenant: A.slug,
      email: `viewer@${A.slug}.local`,
      password,
    });
    const r1 = String(login.body.refresh_token);
    const r2 = await call('POST', '/v1/auth/refresh', undefined, { refresh_token: r1 });
    expect(r2.status).toBe(200);
    expect((await call('POST', '/v1/auth/refresh', undefined, { refresh_token: r1 })).status).toBe(401);
    // the family is revoked after reuse, so the newer token stops working too
    expect(
      (await call('POST', '/v1/auth/refresh', undefined, { refresh_token: String(r2.body.refresh_token) })).status,
    ).toBe(401);
  });

  it('queues the PDF report when the incident is resolved, and on request', async () => {
    const before = await call('GET', `/v1/incidents/${incidentId}/reports`, 'viewer');
    expect(before.status).toBe(200);
    expect(before.body.items).toEqual([]);
    const v = Number((await call('GET', `/v1/incidents/${incidentId}`, 'analyst')).body.version);
    const res = await call('POST', `/v1/incidents/${incidentId}/transitions`, 'analyst', {
      to: 'resolved',
      version: v,
      reason: 'contained and rotated',
    });
    expect(res.status).toBe(200);
    expect((await call('GET', `/v1/incidents/${incidentId}/reports`, 'viewer')).body.pending).toBe(true);
    expect((await call('POST', `/v1/incidents/${incidentId}/reports`, 'viewer')).status).toBe(403);
    expect((await call('POST', `/v1/incidents/${incidentId}/reports`, 'analyst')).status).toBe(202);
    const missing = await call(
      'GET',
      `/v1/incidents/${incidentId}/reports/00000000-0000-4000-8000-000000000000/pdf`,
      'viewer',
    );
    expect(missing.status).toBe(404);
  });
});
