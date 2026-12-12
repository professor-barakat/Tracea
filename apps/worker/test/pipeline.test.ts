import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';
import { createClients, sha256, verifyAuditChain, withTenant } from '@tracea/db';
import { idFor } from '@tracea/domain';
import { seedTenant } from '@tracea/scripts/seed';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { silentLogger, type WorkerDeps } from '../src/deps.js';
import { GraphCache } from '@tracea/db';
import { drain } from '../src/runner.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const run = process.env.DATABASE_URL && process.env.APP_DATABASE_URL ? describe : describe.skip;

/**
 * End to end through the database: raw APT29 day-1 events (as the ingest API stores them) → worker stages →
 * incidents, risk, response actions and audit. Uses a fresh tenant so it can run against a dev database.
 */
run('worker pipeline on APT29 day 1', () => {
  const { app, system } = createClients();
  const tenantId = randomUUID();
  const sourceId = idFor('source', tenantId, 'windows-e2e');
  const now = new Date('2020-05-02T12:00:00Z');
  const d: WorkerDeps = { app, system, graph: new GraphCache(), env: {}, log: silentLogger, now: () => now };
  const payloads = gunzipSync(readFileSync(join(root, 'datasets/curated/apt29-day1/windows.jsonl.gz')))
    .toString('utf8')
    .split('\n')
    .filter(Boolean)
    .map((l) => JSON.parse(l) as Record<string, unknown>);

  async function ingest(list: Record<string, unknown>[], batch: string) {
    for (let i = 0; i < list.length; i += 1000) {
      await withTenant(app, tenantId, async (tx) => {
        const rows = list.slice(i, i + 1000).map((p) => ({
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
  }

  beforeAll(async () => {
    await seedTenant(
      system,
      {
        id: tenantId,
        slug: `e2e-${tenantId.slice(0, 8)}`,
        name: 'e2e',
        timezone: 'America/New_York',
        source: 'windows-e2e',
        reference: 'dmevals',
      },
      randomUUID(),
    );
    await ingest(payloads, 'day1');
    await drain(d);
  }, 600_000);
  afterAll(async () => {
    await app.$disconnect();
    await system.$disconnect();
  });

  it('normalizes every event and marks semantic duplicates', async () => {
    const [n, dups, failed] = await withTenant(app, tenantId, (tx) =>
      Promise.all([
        tx.normalizedEvent.count({ where: { tenantId } }),
        tx.normalizedEvent.count({ where: { tenantId, duplicateOf: { not: null } } }),
        tx.rawEvent.count({ where: { tenantId, status: 'failed' } }),
      ]),
    );
    expect(n + failed).toBe(payloads.length);
    expect(failed).toBeLessThan(payloads.length * 0.01);
    expect(dups).toBeGreaterThan(0);
  });

  it('opens the pbeesly incident with risk and a response plan', async () => {
    const incs = await withTenant(app, tenantId, (tx) =>
      tx.incident.findMany({ where: { tenantId, mergedInto: null }, include: { entities: true } }),
    );
    expect(incs.length).toBeGreaterThanOrEqual(1);
    const main = incs.find((i) =>
      i.entities.some(
        (e) =>
          e.entityType === 'identity' &&
          e.entityId === idFor('identity', tenantId, 'S-1-5-21-1830255721-3727074217-2423397540-1107'.toUpperCase()),
      ),
    );
    expect(main).toBeDefined();
    expect(main!.severity).toBe('critical');
    expect(main!.riskScore).toBeGreaterThanOrEqual(50);
    const actions = await withTenant(app, tenantId, (tx) =>
      tx.responseAction.findMany({ where: { tenantId, incidentId: main!.id } }),
    );
    expect(actions.length).toBeGreaterThan(0);
    // Host isolation of the victim workstations runs under the default policy; the DC waits for a person.
    expect(actions.some((a) => a.actionType === 'isolate_host' && a.status === 'succeeded')).toBe(true);
    expect(
      actions
        .filter((a) => a.targetLabel.toUpperCase().includes('NEWYORK'))
        .every((a) => a.status === 'awaiting_approval'),
    ).toBe(true);
  });

  it('keeps a valid audit chain', async () => {
    const broken = await withTenant(app, tenantId, (tx) => verifyAuditChain(tx, tenantId));
    expect(broken).toBeNull();
  });

  it('is idempotent when the same events arrive again', async () => {
    const count = () =>
      withTenant(app, tenantId, (tx) =>
        Promise.all([
          tx.incident.count({ where: { tenantId } }),
          tx.responseAction.count({ where: { tenantId } }),
          tx.correlationMatch.count({ where: { tenantId } }),
        ]),
      );
    const before = await count();
    await ingest(payloads.slice(0, 3000), 'resend');
    await drain(d);
    expect(await count()).toEqual(before);
  }, 300_000);
});
