import { randomUUID } from 'node:crypto';
import { createClients, GraphCache, loadDrafts, withTenant } from '@tracea/db';
import { seedTenant } from '@tracea/scripts/seed';
import { silentLogger } from '@tracea/worker/deps';
import { drain } from '@tracea/worker/runner';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { buildApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { GraphService } from '../src/services/graph.js';

const run = process.env.DATABASE_URL && process.env.APP_DATABASE_URL ? describe : describe.skip;

/** Manual merge and split of incidents (BE-26). */
run('TRACEA incident merge and split', () => {
  const { app, system } = createClients();
  const config = loadConfig({ ...process.env, JWT_SECRET: randomUUID() + randomUUID() });
  const deps = { config, app, system, graph: new GraphService(app) };
  let f: FastifyInstance;
  const T = { id: randomUUID(), slug: `edit-${Date.now()}` };
  const password = randomUUID();
  const tokens: Record<string, string> = {};
  const now = new Date('2020-09-22T09:00:00Z');
  const work = () => drain({ app, system, graph: new GraphCache(), env: {}, log: silentLogger, now: () => now });

  const call = async (method: string, url: string, who: string, body?: unknown) => {
    const r = await f.inject({
      method: method as 'GET',
      url,
      headers: { authorization: `Bearer ${tokens[who]}` },
      ...(body !== undefined ? { payload: body as object } : {}),
    });
    return { status: r.statusCode, json: JSON.parse(r.body || 'null') as Record<string, unknown> };
  };

  const at = (min: number) => new Date(Date.parse('2020-09-22T08:00:00Z') + min * 60_000).toISOString();
  const sysmon = { Channel: 'Microsoft-Windows-Sysmon/Operational', SourceName: 'Microsoft-Windows-Sysmon' };
  const lsass = (n: number, host: string) => ({
    ...sysmon,
    '@timestamp': at(n),
    Hostname: `${host}.theshire.local`,
    RecordNumber: n + 1,
    EventID: 10,
    UtcTime: at(n).replace('T', ' ').replace('Z', ''),
    SourceImage: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe',
    SourceProcessGUID: `{297bc33e-0000-0000-0000-00000000010${n}}`,
    SourceProcessId: String(2000 + n),
    TargetImage: 'C:\\windows\\system32\\lsass.exe',
    TargetProcessGUID: '{297bc33e-0000-0000-0001-000000000001}',
    GrantedAccess: '0x1010',
  });
  const events = [lsass(0, 'WORKSTATION5'), lsass(1, 'WORKSTATION5'), lsass(5, 'WORKSTATION6')];

  let incidents: { id: string; number: number }[] = [];
  const eventsOf = (id: string) =>
    withTenant(app, T.id, async (tx) =>
      (await tx.incidentEvent.findMany({ where: { incidentId: id } })).map((e) => e.eventId),
    );

  beforeAll(async () => {
    await seedTenant(
      system,
      { ...T, name: T.slug, timezone: 'UTC', source: 'windows', reference: 'theshire' },
      password,
    );
    f = await buildApp(deps, { logger: false });
    for (const [key, email] of [
      ['analyst', 'analyst'],
      ['viewer', 'viewer'],
      ['admin', 'admin'],
    ] as const) {
      const r = await f.inject({
        method: 'POST',
        url: '/v1/auth/login',
        payload: { tenant: T.slug, email: `${email}@${T.slug}.local`, password },
      });
      tokens[key] = String((JSON.parse(r.body) as { access_token: string }).access_token);
    }
    const src = (await call('GET', '/v1/sources', 'admin')).json as { items: { id: string }[] };
    const key = String((await call('POST', `/v1/sources/${src.items[0]!.id}/keys`, 'admin')).json.key);
    const ing = await f.inject({
      method: 'POST',
      url: '/v1/ingest',
      headers: { authorization: `ApiKey ${key}` },
      payload: { schema_version: '1.0', batch_id: 'edit-1', events: events.map((p) => ({ payload: p })) },
    });
    expect(ing.statusCode, ing.body).toBe(202);
    await work();
    incidents = ((await call('GET', '/v1/incidents', 'viewer')).json.items as { id: string; number: number }[]).map(
      (i) => ({ id: i.id, number: i.number }),
    );
  }, 180_000);

  afterAll(async () => {
    await f?.close();
    await app.$disconnect();
    await system.$disconnect();
  });

  const byEvents = async () => {
    const withCounts = await Promise.all(incidents.map(async (i) => ({ ...i, events: await eventsOf(i.id) })));
    return withCounts.sort((a, b) => b.events.length - a.events.length);
  };
  let big: { id: string; number: number; events: string[] };
  let small: { id: string; number: number; events: string[] };
  let created: { id: string; number: number };

  it('splits events out of an incident into a new one', async () => {
    [big, small] = (await byEvents()) as [typeof big, typeof small];
    expect(big.events.length).toBe(2);
    const moving = [big.events[1]!];
    expect(
      (await call('POST', `/v1/incidents/${big.id}/split`, 'viewer', { event_ids: moving, reason: 'two attacks' }))
        .status,
    ).toBe(403);
    expect(
      (await call('POST', `/v1/incidents/${big.id}/split`, 'analyst', { event_ids: big.events, reason: 'all of it' }))
        .status,
    ).toBe(400);
    expect(
      (await call('POST', `/v1/incidents/${big.id}/split`, 'analyst', { event_ids: small.events, reason: 'not mine' }))
        .status,
    ).toBe(400);

    const r = await call('POST', `/v1/incidents/${big.id}/split`, 'analyst', {
      event_ids: moving,
      reason: 'the second lsass access is a different operator',
    });
    expect(r.status).toBe(201);
    created = (r.json as { created: { id: string; number: number } }).created;
    expect(await eventsOf(big.id)).toEqual([big.events[0]]);
    expect(await eventsOf(created.id)).toEqual(moving);

    const detail = (await call('GET', `/v1/incidents/${created.id}`, 'viewer')).json;
    expect(detail).toMatchObject({ number: created.number, status: 'new' });
    await withTenant(app, T.id, async (tx) => {
      const drafts = await loadDrafts(tx, T.id);
      expect(drafts.find((dr) => dr.id === big.id)?.eventIds).toEqual([big.events[0]]);
      expect(drafts.find((dr) => dr.id === created.id)).toMatchObject({ eventIds: moving, open: true });
      const ents = await tx.incidentEntity.findMany({ where: { incidentId: created.id } });
      expect(ents.map((e) => e.entityType)).toContain('asset');
      const notes = await tx.incidentEvidence.findMany({ where: { incidentId: created.id, kind: 'analyst_note' } });
      expect(notes[0]?.summary).toContain(`split this incident from #${big.number}`);
      const audit = await tx.auditLog.findFirst({ where: { action: 'incident.split', targetId: big.id } });
      expect(audit).not.toBeNull();
    });
  });

  it('merges incidents and closes the ones merged away', async () => {
    expect(
      (await call('POST', `/v1/incidents/${big.id}/merge`, 'analyst', { incident_ids: [big.id], reason: 'self' }))
        .status,
    ).toBe(400);
    const r = await call('POST', `/v1/incidents/${big.id}/merge`, 'analyst', {
      incident_ids: [created.id, small.id],
      reason: 'same operator on both workstations',
    });
    expect(r.status).toBe(200);
    expect((await eventsOf(big.id)).sort()).toEqual([...big.events, ...small.events].sort());
    for (const id of [created.id, small.id]) {
      const inc = (await call('GET', `/v1/incidents/${id}`, 'viewer')).json;
      expect(inc).toMatchObject({ status: 'closed' });
    }
    // Merging one of them again is refused.
    expect(
      (await call('POST', `/v1/incidents/${big.id}/merge`, 'analyst', { incident_ids: [small.id], reason: 'again' }))
        .status,
    ).toBe(409);

    await withTenant(app, T.id, async (tx) => {
      const rows = await tx.incident.findMany({ where: { id: { in: [created.id, small.id] } } });
      expect(rows.every((x) => x.mergedInto === big.id)).toBe(true);
      const drafts = await loadDrafts(tx, T.id);
      expect(drafts.find((dr) => dr.id === big.id)?.eventIds.length).toBe(3);
      expect(drafts.filter((dr) => [created.id, small.id].includes(dr.id)).every((dr) => !dr.open)).toBe(true);
      const hist = await tx.incidentTransition.findFirst({ where: { incidentId: small.id, toStatus: 'closed' } });
      expect(hist?.reason).toContain(`merged into #${big.number}`);
      // The graph drops the merged incidents' nodes before it writes the target again.
      const graph = await tx.outboxEvent.findMany({
        where: { tenantId: T.id, destination: 'graph', aggregateType: 'incident' },
        orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
      });
      const kinds = graph.map((g) => g.payload as { kind: string; node?: { id: string; label: string } });
      const lastDelete = kinds.findLastIndex((k) => k.kind === 'delete_node' && k.node?.id === big.id);
      const lastWrite = kinds.findLastIndex((k) => k.kind === 'upsert_node' && k.node?.id === big.id);
      expect(lastDelete).toBeGreaterThanOrEqual(0);
      expect(lastWrite).toBeGreaterThan(lastDelete);
      expect(kinds.some((k) => k.kind === 'delete_node' && k.node?.id === small.id)).toBe(true);
    });
  });

  it('lets the worker carry on: risk is recomputed and new evidence joins the merged incident', async () => {
    await work();
    await withTenant(app, T.id, async (tx) => {
      expect((await tx.incident.findUnique({ where: { id: big.id } }))?.riskScore).not.toBeNull();
      expect(await tx.deadLetter.count({ where: { tenantId: T.id } })).toBe(0);
    });
    const key = await (async () => {
      const src = (await call('GET', '/v1/sources', 'admin')).json as { items: { id: string }[] };
      return String((await call('POST', `/v1/sources/${src.items[0]!.id}/keys`, 'admin')).json.key);
    })();
    const ing = await f.inject({
      method: 'POST',
      url: '/v1/ingest',
      headers: { authorization: `ApiKey ${key}` },
      payload: { schema_version: '1.0', batch_id: 'edit-2', events: [{ payload: lsass(7, 'WORKSTATION6') }] },
    });
    expect(ing.statusCode).toBe(202);
    await work();
    const open = ((await call('GET', '/v1/incidents', 'viewer')).json.items as { id: string; status: string }[]).filter(
      (i) => !['closed', 'false_positive'].includes(i.status),
    );
    expect(open.map((i) => i.id)).toEqual([big.id]);
    expect((await eventsOf(big.id)).length).toBe(4);
  });
});
