import type { NormalizedEvent } from '@tracea/contracts';
import {
  loadDrafts,
  loadEngineState,
  persistGroupResult,
  saveDrafts,
  saveEngineState,
  syncDraftStatus,
  withTenant,
  type Prisma,
} from '@tracea/db';
import {
  CorrelationEngine,
  deriveFromMatch,
  deriveIncident,
  deserializeState,
  IncidentGrouper,
  RULES_V1,
  serializeState,
} from '@tracea/domain';
import type { WorkerDeps } from '../deps.js';

const PAGE = 1000;

/**
 * Correlate stage (BE-15..BE-22). One consumer per tenant at a time: a transaction-scoped advisory lock guards
 * the engine and grouper state, which are loaded at the start of each page and saved at its end, in the same
 * transaction as the incidents they produced. Events are taken in event-time order.
 */
export async function correlateTenant(
  d: WorkerDeps,
  tenantId: string,
): Promise<{ events: number; matches: number; incidents: string[]; busy: boolean }> {
  const touched = new Set<string>();
  let total = 0;
  let matches = 0;
  for (;;) {
    const r = await withTenant(
      d.app,
      tenantId,
      async (tx) => {
        const [lk] = await tx.$queryRaw<
          { locked: boolean }[]
        >`SELECT pg_try_advisory_xact_lock(hashtext(${'correlate:' + tenantId})) AS locked`;
        if (!lk?.locked) return { n: 0, busy: true };
        const rows = await tx.normalizedEvent.findMany({
          where: { tenantId, correlatedAt: null },
          orderBy: [{ eventTime: 'asc' }, { id: 'asc' }],
          take: PAGE,
          select: { id: true, document: true },
        });
        if (!rows.length) return { n: 0, busy: false };
        const now = d.now().toISOString();
        const stateJson = await loadEngineState(tx, tenantId);
        const engine = new CorrelationEngine(RULES_V1, stateJson ? deserializeState(stateJson) : undefined);
        const grouper = new IncidentGrouper(await loadDrafts(tx, tenantId));
        await syncDraftStatus(tx, tenantId, grouper.incidents, now);

        const docs = new Map(rows.map((r) => [r.id, r.document as unknown as NormalizedEvent]));
        const graph: { id: string; c: unknown }[] = [];
        const pageTouched = new Set<string>();
        for (const row of rows) {
          for (const m of engine.process(docs.get(row.id)!)) {
            matches++;
            const missing = m.eventIds.filter((id) => !docs.has(id));
            if (missing.length)
              for (const x of await tx.normalizedEvent.findMany({
                where: { id: { in: missing } },
                select: { id: true, document: true },
              }))
                docs.set(x.id, x.document as unknown as NormalizedEvent);
            const res = grouper.add(tenantId, m);
            const p = await persistGroupResult(tx, tenantId, m, res, now);
            pageTouched.add(p.incidentId);
            for (const c of deriveFromMatch(tenantId, m, docs, now)) graph.push({ id: m.matchKey, c });
          }
        }
        for (const id of pageTouched) {
          const inc = await tx.incident.findUnique({ where: { id }, select: { number: true, status: true } });
          const dr = grouper.incidents.find((i) => i.id === id);
          if (!inc || !dr) continue;
          for (const c of deriveIncident(tenantId, { ...dr, number: inc.number, status: inc.status }, now))
            graph.push({ id, c });
          await tx.outboxEvent.create({
            data: {
              tenantId,
              destination: 'risk',
              aggregateType: 'incident',
              aggregateId: id,
              payload: { incident_id: id },
            },
          });
        }
        if (graph.length)
          await tx.outboxEvent.createMany({
            data: graph.map((g) => ({
              tenantId,
              destination: 'graph' as const,
              aggregateType: 'correlation',
              aggregateId: g.id,
              payload: g.c as Prisma.InputJsonValue,
            })),
          });
        await tx.normalizedEvent.updateMany({
          where: { id: { in: rows.map((r) => r.id) } },
          data: { correlatedAt: new Date(now) },
        });
        await saveEngineState(tx, tenantId, serializeState(engine.state));
        await saveDrafts(tx, tenantId, grouper.incidents, Date.parse(now));
        for (const id of pageTouched) touched.add(id);
        return { n: rows.length, busy: false };
      },
      { timeout: 180_000 },
    );
    total += r.n;
    if (r.busy) return { events: total, matches, incidents: [...touched], busy: true };
    if (r.n < PAGE) break;
  }
  return { events: total, matches, incidents: [...touched], busy: false };
}
