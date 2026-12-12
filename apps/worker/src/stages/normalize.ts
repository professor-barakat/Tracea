import type { NormalizedEvent, SourceType } from '@tracea/contracts';
import { enqueueOutbox, loadReferenceData, withTenant, type Prisma, type Tx } from '@tracea/db';
import {
  dedupBucket,
  deriveFromEvent,
  findDuplicate,
  mapTechniques,
  MAPPING_VERSION,
  normalize,
  NormalizationError,
  Resolver,
  semanticKey,
  type DedupCandidate,
  type NormalizerName,
} from '@tracea/domain';
import type { WorkerDeps } from '../deps.js';
import type { OutboxRow } from '../outbox.js';

const RESOLVER_TTL_MS = 60_000;
const resolvers = new Map<string, { r: Resolver; at: number }>();

async function resolverFor(tx: Tx, tenantId: string, now: number): Promise<Resolver> {
  const c = resolvers.get(tenantId);
  if (c && now - c.at < RESOLVER_TTL_MS) return c.r;
  const r = new Resolver(await loadReferenceData(tx, tenantId));
  resolvers.set(tenantId, { r, at: now });
  return r;
}
export const clearResolverCache = () => resolvers.clear();

const SOURCE_TYPES = new Set(['edr', 'siem', 'firewall', 'ids', 'cloud', 'identity', 'other']);

/**
 * Normalize stage (BE-09..BE-13): raw event → normalized-event.v1, entity resolution, ATT&CK mapping and
 * semantic dedup against recent events of the tenant. Writes the normalized row, graph projection commands
 * (one outbox row each) and one correlate trigger per batch.
 */
export async function normalizeBatch(
  d: WorkerDeps,
  tenantId: string,
  rows: OutboxRow[],
): Promise<{ normalized: number; failed: number; duplicates: number }> {
  const now = d.now();
  return withTenant(
    d.app,
    tenantId,
    async (tx) => {
      const rawIds = rows.map((r) => String(r.payload.raw_event_id ?? r.aggregate_id));
      const raws = await tx.rawEvent.findMany({ where: { id: { in: rawIds }, status: 'received' } });
      const sources = new Map(
        (await tx.dataSource.findMany({ where: { id: { in: [...new Set(raws.map((r) => r.sourceId))] } } })).map(
          (s) => [s.id, s],
        ),
      );
      const resolver = await resolverFor(tx, tenantId, now.getTime());
      const events: NormalizedEvent[] = [];
      const rawOf = new Map<string, string>();
      let failed = 0;
      for (const raw of raws.sort(
        (a, b) => a.receivedAt.getTime() - b.receivedAt.getTime() || a.id.localeCompare(b.id),
      )) {
        const src = sources.get(raw.sourceId);
        try {
          if (!src || !src.enabled) throw new NormalizationError('data source missing or disabled');
          const st = (SOURCE_TYPES.has(src.sourceType) ? src.sourceType : 'other') as SourceType;
          let e = normalize(
            {
              tenantId,
              sourceId: raw.sourceId,
              sourceType: st,
              rawEventId: raw.id,
              receivedAt: raw.receivedAt,
              normalizedAt: now,
              payload: raw.payload as Record<string, unknown>,
              vendorEventId: raw.vendorEventId,
              sourceTimezone: src.timezone,
              batchId: raw.batchId,
              mappingVersion: MAPPING_VERSION,
            },
            src.normalizer as NormalizerName,
          );
          e = mapTechniques(resolver.event(e));
          events.push(e);
          rawOf.set(e.event_id, raw.id);
        } catch (err) {
          failed++;
          await tx.rawEvent.update({
            where: { id: raw.id },
            data: { status: 'failed', attempts: { increment: 1 }, lastError: (err as Error).message.slice(0, 500) },
          });
        }
      }
      if (!events.length) return { normalized: 0, failed, duplicates: 0 };

      // Semantic dedup: candidates are recent stored events with the same key, plus earlier events of this batch.
      const keys = new Map(events.map((e) => [e.event_id, semanticKey(e)]));
      const times = events.map((e) => Date.parse(e.event_time));
      const lo = new Date(Math.min(...times) - 4000);
      const hi = new Date(Math.max(...times) + 4000);
      const stored = await tx.normalizedEvent.findMany({
        where: {
          tenantId,
          semanticKey: { in: [...new Set(keys.values())] },
          eventTime: { gte: lo, lte: hi },
          duplicateOf: null,
        },
        select: { id: true, eventTime: true, semanticKey: true },
      });
      const index = new Map<string, DedupCandidate[]>();
      const put = (key: string, id: string, t: string) => {
        const slot = `${key}|${dedupBucket(t)}`;
        index.set(slot, [...(index.get(slot) ?? []), { id, eventTime: t }]);
      };
      for (const s of stored) put(s.semanticKey, s.id, s.eventTime.toISOString());
      let duplicates = 0;
      const out = events.map((e) => {
        const key = keys.get(e.event_id)!;
        const b = dedupBucket(e.event_time);
        const cands = [-1, 0, 1].flatMap((k) => index.get(`${key}|${b + k}`) ?? []).filter((c) => c.id !== e.event_id);
        const dup = findDuplicate(e, cands);
        if (dup) {
          duplicates++;
          return { ...e, duplicate_of: dup };
        }
        put(key, e.event_id, e.event_time);
        return e;
      });

      await tx.normalizedEvent.createMany({
        skipDuplicates: true,
        data: out.map((e) => ({
          id: e.event_id,
          tenantId,
          sourceId: e.source_id,
          rawEventId: rawOf.get(e.event_id)!,
          schemaVersion: e.schema_version,
          mappingVersion: MAPPING_VERSION,
          eventTime: new Date(e.event_time),
          normalizedAt: now,
          category: e.category,
          action: e.action,
          outcome: e.outcome,
          severityScore: e.severity.score,
          hostname: e.host.hostname ?? null,
          assetId: e.host.asset_id ?? null,
          actorIdentityId: e.actor.identity?.identity_id ?? null,
          targetIdentityId: e.target_identity?.identity_id ?? null,
          srcIp: e.src?.ip ?? null,
          dstIp: e.dst?.ip ?? null,
          processGuid: e.process?.guid ?? null,
          techniqueIds: e.technique_refs.map((t) => t.technique_id),
          semanticKey: keys.get(e.event_id)!,
          duplicateOf: e.duplicate_of ?? null,
          enrichedAt: now,
          document: e as unknown as Prisma.InputJsonValue,
        })),
      });
      await tx.rawEvent.updateMany({ where: { id: { in: [...rawOf.values()] } }, data: { status: 'normalized' } });
      const issued = now.toISOString();
      const graph = out
        .filter((e) => !e.duplicate_of)
        .flatMap((e) => deriveFromEvent(e, issued).map((c) => ({ e: e.event_id, c })));
      if (graph.length)
        await tx.outboxEvent.createMany({
          data: graph.map(({ e, c }) => ({
            tenantId,
            destination: 'graph' as const,
            aggregateType: 'event',
            aggregateId: e,
            payload: c as unknown as Prisma.InputJsonValue,
          })),
        });
      await enqueueOutbox(tx, tenantId, 'correlate', 'tenant', tenantId, { tenant_id: tenantId, events: out.length });
      return { normalized: out.length, failed, duplicates };
    },
    { timeout: 120_000 },
  );
}
