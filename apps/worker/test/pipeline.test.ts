import { randomUUID } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync } from 'node:zlib';
import { createClients, sha256, verifyAuditChain, withTenant } from '@tracea/db';
import { validate } from '@tracea/contracts';
import { idFor } from '@tracea/domain';
import { seedTenant } from '@tracea/scripts/seed';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { silentLogger, type WorkerDeps } from '../src/deps.js';
import { GraphCache } from '@tracea/db';
import { drain } from '../src/runner.js';
import { analyzeIncident, type AiClient, type AnalyzeRequest } from '../src/stages/ai.js';
import { writeIncidentReport } from '../src/stages/report.js';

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
    // Next-step prediction adds pre-emptive actions through the same policy, never twice for the same target.
    const all = await withTenant(app, tenantId, (tx) => tx.responseAction.findMany({ where: { tenantId } }));
    const pre = all.filter((a) => a.playbookId === 'PB_PREEMPT_NEXT_STEP@1');
    expect(pre.length).toBeGreaterThan(0);
    expect(pre.every((a) => a.reason.startsWith('Pre-empt the next step'))).toBe(true);
    expect(new Set(all.map((a) => a.idempotencyKey)).size).toBe(all.length);
  });

  it('turns grounded AI recommendations into actions through the same policy', async () => {
    const main = await withTenant(app, tenantId, (tx) =>
      tx.incident.findFirstOrThrow({
        where: { tenantId, mergedInto: null, severity: 'critical' },
        orderBy: { number: 'asc' },
      }),
    );
    let seen: AnalyzeRequest | null = null;
    // A stand-in for the AI service that answers like a model would, including one recommendation it made up.
    const fake: AiClient = {
      async analyze(req) {
        seen = req;
        const proc = req.catalog.find((c) => c.action_type === 'kill_process')!.candidates[0]!;
        const acct = req.catalog.find((c) => c.action_type === 'revoke_sessions')!.candidates[0]!;
        const host = req.catalog.find((c) => c.action_type === 'isolate_host')!.candidates[0]!;
        const ev = req.events[0]!.ref;
        return {
          provider: 'test',
          model: 'fake',
          prompt_version: 'analyze-v1',
          latency_ms: 1,
          inputs_hash: 'x',
          summary: { text: 'summary', citations: [ev] },
          narrative: [{ text: 'step', citations: [ev] }],
          recommendations: [
            {
              action_type: 'kill_process',
              target_id: proc.id,
              target_label: proc.label,
              reason: 'stop it',
              citations: proc.evidence,
              urgency: 'now',
            },
            {
              action_type: 'revoke_sessions',
              target_id: acct.id,
              target_label: acct.label,
              reason: 'tokens',
              citations: acct.evidence,
              urgency: 'now',
            },
            {
              action_type: 'isolate_host',
              target_id: host.id,
              target_label: host.label,
              reason: 'again',
              citations: [ev],
              urgency: 'now',
            },
            {
              action_type: 'isolate_host',
              target_id: 'asset:made-up',
              target_label: 'X',
              reason: 'made up',
              citations: [ev],
              urgency: 'now',
            },
          ],
          grounding: { grounded: true, checked: 6, dropped: [], notes: [] },
        };
      },
    };
    const before = await withTenant(app, tenantId, (tx) => tx.responseAction.count({ where: { incidentId: main.id } }));
    const r = await analyzeIncident({ ...d, env: { AI_ACTIONS: 'auto' } }, tenantId, main.id, fake);
    expect(seen!.events.length).toBeGreaterThan(0);
    // AI-09: the request the worker really builds must match the contract the AI service publishes.
    const contract = validate('ai-analyze-request.v1', seen);
    expect(contract.ok, JSON.stringify(contract)).toBe(true);
    if (process.env.UPDATE_AI_FIXTURE)
      writeFileSync(process.env.UPDATE_AI_FIXTURE, JSON.stringify(seen, null, 2) + '\n', 'utf8');
    expect(seen!.events.length).toBeLessThanOrEqual(150);
    // The incident's own playbook already covers host isolation, so only the new ones are created; the made-up
    // target is ignored.
    const ai = await withTenant(app, tenantId, (tx) =>
      tx.responseAction.findMany({ where: { incidentId: main.id, proposedBy: 'ai' } }),
    );
    const after = await withTenant(app, tenantId, (tx) => tx.responseAction.count({ where: { incidentId: main.id } }));
    expect(after - before).toBe(r.created);
    expect(ai.every((a) => a.targetId !== 'asset:made-up')).toBe(true);
    expect(ai.length).toBe(r.created);
    const outputs = await withTenant(app, tenantId, (tx) => tx.aiOutput.findMany({ where: { incidentId: main.id } }));
    expect(outputs.map((o) => o.kind).sort()).toEqual(['narrative', 'recommendations', 'summary']);
    // Same inputs → no second call.
    const again = await analyzeIncident({ ...d, env: {} }, tenantId, main.id, fake);
    expect(again.skipped).toMatch(/unchanged/);
    const broken = await withTenant(app, tenantId, (tx) => verifyAuditChain(tx, tenantId));
    expect(broken).toBeNull();
  });

  it('writes the incident report as a PDF through the report stage', async () => {
    const incs = await withTenant(app, tenantId, (tx) =>
      tx.incident.findMany({ where: { tenantId, mergedInto: null } }),
    );
    const main = incs.sort((a, b) => (b.riskScore ?? 0) - (a.riskScore ?? 0))[0]!;
    await withTenant(app, tenantId, (tx) =>
      tx.outboxEvent.create({
        data: {
          tenantId,
          destination: 'report',
          aggregateType: 'incident',
          aggregateId: main.id,
          payload: { trigger: 'resolved' },
        },
      }),
    );
    const done = await drain(d, { ai: null });
    expect(done.report).toBe(1);
    const r = await withTenant(app, tenantId, (tx) =>
      tx.incidentReport.findFirstOrThrow({ where: { tenantId, incidentId: main.id } }),
    );
    expect(Buffer.from(r.content).subarray(0, 5).toString()).toBe('%PDF-');
    expect(r.pages).toBeGreaterThan(1);
    expect(r.trigger).toBe('resolved');
    // A report written by hand is a second row, never an overwrite.
    await writeIncidentReport(d, tenantId, main.id, 'manual');
    const n = await withTenant(app, tenantId, (tx) => tx.incidentReport.count({ where: { incidentId: main.id } }));
    expect(n).toBe(2);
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
