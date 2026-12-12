import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';
import { createClients, GraphCache, sha256, withTenant } from '@tracea/db';
import { idFor } from '@tracea/domain';
import { seedTenant } from '@tracea/scripts/seed';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { silentLogger, type Logger, type WorkerDeps } from '../src/deps.js';
import { claim, MAX_ATTEMPTS, replayDeadLetters } from '../src/outbox.js';
import { drain, safeTick, tick } from '../src/runner.js';
import type { AiClient } from '../src/stages/ai.js';
import type { Projector } from '../src/stages/graph.js';
import { normalizeBatch } from '../src/stages/normalize.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const run = process.env.DATABASE_URL && process.env.APP_DATABASE_URL ? describe : describe.skip;

/**
 * Resilience (BE-36): a worker that dies mid-batch, a poison job, bad input, the AI service down or switched off,
 * and the database going away. Uses one credential-theft recording (Mimikatz reading LSASS, 1,520 events) and a
 * fresh tenant, so it can run against a dev database.
 */
run('worker resilience', () => {
  const { app, system } = createClients();
  const tenantId = randomUUID();
  const sourceId = idFor('source', tenantId, 'windows-res');
  const now = new Date('2020-09-01T12:00:00Z');
  const d: WorkerDeps = { app, system, graph: new GraphCache(), env: {}, log: silentLogger, now: () => now };
  const payloads = gunzipSync(readFileSync(join(root, 'datasets/curated/atomic/SDWIN-190625103712.jsonl.gz')))
    .toString('utf8')
    .split('\n')
    .filter(Boolean)
    .map((l) => JSON.parse(l) as Record<string, unknown>);
  // A record no normalizer understands, in the middle of good ones.
  const garbage = { hello: 'world', '@timestamp': 'not a date' };

  async function ingest(list: Record<string, unknown>[], batch: string) {
    await withTenant(app, tenantId, async (tx) => {
      const rows = list.map((p) => ({
        id: randomUUID(),
        tenantId,
        sourceId,
        payload: p as object,
        payloadHash: sha256(JSON.stringify(p)),
        batchId: batch,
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
  /** Make this tenant's waiting rows due now, as if their lease or backoff had run out. */
  const expire = () =>
    system.$executeRaw`UPDATE outbox_events SET available_at = now() WHERE tenant_id = ${tenantId}::uuid AND status = 'pending'`;
  const outbox = (dest: string) =>
    system.outboxEvent.findMany({ where: { tenantId, destination: dest as 'ai' }, orderBy: { createdAt: 'asc' } });
  let incidentId = '';

  beforeAll(async () => {
    await seedTenant(
      system,
      {
        id: tenantId,
        slug: `res-${tenantId.slice(0, 8)}`,
        name: 'resilience',
        timezone: 'UTC',
        source: 'windows-res',
        reference: 'theshire',
      },
      randomUUID(),
    );
    const half = Math.floor(payloads.length / 2);
    await ingest([...payloads.slice(0, half), garbage, ...payloads.slice(half)], 'res');
  }, 120_000);
  afterAll(async () => {
    await app.$disconnect();
    await system.$disconnect();
  });

  it('a worker that dies mid-batch loses nothing and processes nothing twice', async () => {
    // Worker A claims a batch, writes part of it, then dies before marking the rows done.
    const rows = await claim(system, 'normalize', 600, 120);
    const mine = rows.filter((r) => r.tenant_id === tenantId);
    expect(mine.length).toBeGreaterThan(0);
    await normalizeBatch(d, tenantId, mine.slice(0, 200));
    // While A's lease runs, worker B cannot take the same rows.
    const again = await claim(system, 'normalize', 600, 120);
    expect(again.filter((r) => mine.some((m) => m.id === r.id))).toEqual([]);
    // The lease runs out; B finishes everything, including the 200 rows A already wrote.
    await expire();
    await drain(d, { ai: null });

    const [normalized, distinctRaw, failed, received] = await withTenant(app, tenantId, async (tx) => [
      await tx.normalizedEvent.count({ where: { tenantId } }),
      (await tx.normalizedEvent.groupBy({ by: ['rawEventId'], where: { tenantId } })).length,
      await tx.rawEvent.count({ where: { tenantId, status: 'failed' } }),
      await tx.rawEvent.count({ where: { tenantId, status: 'received' } }),
    ]);
    expect(normalized).toBe(distinctRaw); // no event normalized twice
    expect(received).toBe(0); // nothing left behind
    expect(normalized + failed).toBe(payloads.length + 1);
  }, 300_000);

  it('bad input fails alone and is kept with its error, the rest of the batch goes through', async () => {
    const bad = await withTenant(app, tenantId, (tx) =>
      tx.rawEvent.findMany({ where: { tenantId, status: 'failed' }, select: { payload: true, lastError: true } }),
    );
    expect(bad.some((b) => JSON.stringify(b.payload).includes('"hello":"world"'))).toBe(true);
    expect(bad.every((b) => (b.lastError ?? '').length > 0)).toBe(true);
  });

  it('with the AI switched off the pipeline still produces a scored incident and its response plan', async () => {
    const incidents = await withTenant(app, tenantId, (tx) =>
      tx.incident.findMany({ where: { tenantId, mergedInto: null } }),
    );
    expect(incidents).toHaveLength(1);
    incidentId = incidents[0]!.id;
    expect(incidents[0]!.riskScore).toBeGreaterThan(0);
    const [actions, ai] = await withTenant(app, tenantId, async (tx) => [
      await tx.responseAction.count({ where: { tenantId, incidentId } }),
      await tx.aiOutput.count({ where: { tenantId } }),
    ]);
    expect(actions).toBeGreaterThan(0);
    expect(ai).toBe(0);
    expect((await outbox('ai')).every((r) => r.status === 'dispatched')).toBe(true);
    expect(await system.outboxEvent.count({ where: { tenantId, status: 'failed' } })).toBe(0);
  });

  it('with the AI service down, AI jobs back off, then go to dead letters; the incident is untouched', async () => {
    const before = await withTenant(app, tenantId, (tx) =>
      tx.incident.findUniqueOrThrow({ where: { id: incidentId } }),
    );
    const job = await system.outboxEvent.create({
      data: {
        tenantId,
        destination: 'ai',
        aggregateType: 'incident',
        aggregateId: incidentId,
        payload: { force: true },
      },
    });
    const down: AiClient = {
      analyze: async () => {
        throw new Error('fetch failed: connect ECONNREFUSED 127.0.0.1:8000');
      },
    };
    for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
      await tick(d, 'ai', { ai: down });
      const row = await system.outboxEvent.findUniqueOrThrow({ where: { id: job.id } });
      expect(row.attempts).toBe(attempt);
      expect(row.lastError).toContain('ECONNREFUSED');
      if (attempt < MAX_ATTEMPTS) {
        // Backoff: the row is not due again straight away.
        expect(row.status).toBe('pending');
        expect(row.availableAt.getTime()).toBeGreaterThan(Date.now());
        expect(await tick(d, 'ai', { ai: down })).toBe(0);
        await expire();
      } else expect(row.status).toBe('failed');
    }
    const dl = await system.deadLetter.findMany({ where: { tenantId, queue: 'ai' } });
    expect(dl).toHaveLength(1);
    expect(dl[0]).toMatchObject({ jobId: job.id, attempts: MAX_ATTEMPTS });
    const after = await withTenant(app, tenantId, (tx) => tx.incident.findUniqueOrThrow({ where: { id: incidentId } }));
    expect(after.status).toBe(before.status);
    expect(after.riskScore).toBe(before.riskScore);

    // Once the service is back (or switched off on purpose), a replay finishes the job.
    expect(await replayDeadLetters(system, 'ai', tenantId)).toBe(1);
    await tick(d, 'ai', { ai: null });
    expect((await system.outboxEvent.findUniqueOrThrow({ where: { id: job.id } })).status).toBe('dispatched');
  }, 60_000);

  it('a poison job goes to dead letters alone and does not take its batch-mates with it', async () => {
    const good = await system.outboxEvent.create({
      data: { tenantId, destination: 'risk', aggregateType: 'incident', aggregateId: incidentId, payload: {} },
    });
    const poison = await system.outboxEvent.create({
      data: { tenantId, destination: 'risk', aggregateType: 'incident', aggregateId: 'not-a-uuid', payload: {} },
    });
    for (let i = 0; i < MAX_ATTEMPTS; i++) {
      await tick(d, 'risk');
      await expire();
    }
    expect((await system.outboxEvent.findUniqueOrThrow({ where: { id: good.id } })).status).toBe('dispatched');
    const p = await system.outboxEvent.findUniqueOrThrow({ where: { id: poison.id } });
    expect(p.status).toBe('failed');
    expect(p.attempts).toBe(MAX_ATTEMPTS);
    expect(await system.deadLetter.count({ where: { tenantId, queue: 'risk', jobId: poison.id } })).toBe(1);
  }, 60_000);

  it('with the Neo4j projection down, graph commands wait and retry; incidents and the API graph are unaffected', async () => {
    const sample = await system.outboxEvent.findFirstOrThrow({ where: { tenantId, destination: 'graph' } });
    const rows = await Promise.all(
      [0, 1, 2].map(() =>
        system.outboxEvent.create({
          data: {
            tenantId,
            destination: 'graph',
            aggregateType: sample.aggregateType,
            aggregateId: sample.aggregateId,
            payload: sample.payload as object,
          },
        }),
      ),
    );
    const neo4jDown: Projector = {
      apply: async () => {
        throw new Error('Neo4jError: Could not perform discovery. No routing servers available.');
      },
      close: async () => {},
    };
    await tick(d, 'graph', { projector: neo4jDown });
    for (const r of rows) {
      const row = await system.outboxEvent.findUniqueOrThrow({ where: { id: r.id } });
      expect(row).toMatchObject({ status: 'pending', attempts: 1 });
      expect(row.lastError).toContain('No routing servers');
    }
    // The incident is still there and the graph the API serves (built from Postgres) does not depend on Neo4j.
    expect(await withTenant(app, tenantId, (tx) => tx.incident.count({ where: { tenantId } }))).toBe(1);
    expect((await d.graph.get(app, tenantId)).nodes.size).toBeGreaterThan(0);
    // Neo4j back: the same commands go through on the next try.
    const applied: number[] = [];
    await expire();
    await tick(d, 'graph', {
      projector: { apply: async (_t, c) => void applied.push(c.length), close: async () => {} },
    });
    expect(applied.reduce((a, b) => a + b, 0)).toBe(3);
    for (const r of rows)
      expect((await system.outboxEvent.findUniqueOrThrow({ where: { id: r.id } })).status).toBe('dispatched');
  }, 60_000);

  it('a database outage is logged and survived, not a crash', async () => {
    const dead = createClients({
      DATABASE_URL: 'postgresql://tracea:x@127.0.0.1:1/tracea?connect_timeout=2',
      APP_DATABASE_URL: 'postgresql://tracea:x@127.0.0.1:1/tracea?connect_timeout=2',
    });
    const errors: string[] = [];
    const log: Logger = { ...silentLogger, error: (o, msg) => errors.push(`${msg}: ${String(o.err)}`) };
    const r = await safeTick({ ...d, app: dead.app, system: dead.system, log }, 'normalize');
    expect(r).toBeNull();
    expect(errors[0]).toMatch(/worker tick failed/);
    // Nothing was claimed, so nothing is stuck: the real database still has no pending rows for the tenant.
    expect(await system.outboxEvent.count({ where: { tenantId, status: 'pending', destination: 'normalize' } })).toBe(
      0,
    );
    await dead.app.$disconnect();
    await dead.system.$disconnect();
  }, 60_000);
});
