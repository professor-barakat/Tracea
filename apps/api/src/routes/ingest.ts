import { randomUUID } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { isBatch, validate, type IngestionEnvelope } from '@tracea/contracts';
import { audit, Prisma, sha256, withTenant } from '@tracea/db';
import { canonicalJson } from '@tracea/domain';
import type { Deps } from '../context.js';
import { badRequest, conflict } from '../errors.js';
import { requireApiKey } from '../plugins.js';

const MAX_EVENT_BYTES = 256 * 1024;
const IDEMPOTENCY_TTL_DAYS = 7;

/**
 * BE-08/BE-09: push ingestion. The response is 202 only after raw events, their idempotency records and the
 * outbox rows that start the pipeline are committed in one transaction, so an accepted event can't be lost.
 * Re-sending the same event (same vendor_event_id, or same payload when there is none) is a no-op that returns
 * the original raw event id.
 */
export function ingestRoutes(f: FastifyInstance, d: Deps) {
  f.post(
    '/v1/ingest',
    {
      preHandler: requireApiKey(),
      bodyLimit: d.config.maxBodyBytes,
      config: { rateLimit: { max: 600, timeWindow: '1 minute' } },
    },
    async (req, reply) => {
      const p = req.principal!;
      const v = validate<IngestionEnvelope>('ingestion-envelope.v1', req.body);
      if (!v.ok) throw badRequest('envelope does not match ingestion-envelope.v1', v.issues.slice(0, 20));
      const env = v.value;
      const items = isBatch(env) ? env.events : [env.event];
      const batchId = isBatch(env) ? env.batch_id : randomUUID();
      const reqKey =
        typeof req.headers['idempotency-key'] === 'string' ? req.headers['idempotency-key'].slice(0, 200) : null;
      const reqHash = sha256(canonicalJson(req.body));
      const prepared = items.map((it, i) => {
        const payloadText = JSON.stringify(it.payload);
        if (Buffer.byteLength(payloadText) > MAX_EVENT_BYTES)
          throw badRequest(`event ${i} is larger than ${MAX_EVENT_BYTES} bytes`);
        const payloadHash = sha256(canonicalJson(it.payload));
        return { item: it, payloadHash, key: it.vendor_event_id ? `v:${it.vendor_event_id}` : `h:${payloadHash}` };
      });

      const run = () =>
        withTenant(d.app, p.tenantId, async (tx) => {
          const expiresAt = new Date(Date.now() + IDEMPOTENCY_TTL_DAYS * 86_400_000);
          if (reqKey) {
            const prev = await tx.idempotencyRecord.findUnique({
              where: { tenantId_sourceId_key: { tenantId: p.tenantId, sourceId: p.sourceId!, key: `req:${reqKey}` } },
            });
            if (prev && prev.requestHash !== reqHash)
              throw conflict('this Idempotency-Key was used with a different request body');
          }
          const existing = await tx.idempotencyRecord.findMany({
            where: { tenantId: p.tenantId, sourceId: p.sourceId!, key: { in: prepared.map((x) => x.key) } },
          });
          const known = new Map(existing.map((r) => [r.key, r.rawEventId]));
          const ids: string[] = [];
          let accepted = 0;
          const seenInBatch = new Map<string, string>();
          const raws: (Prisma.RawEventCreateManyInput & { id: string })[] = [];
          const keys: string[] = [];
          for (const x of prepared) {
            const prior = known.get(x.key) ?? seenInBatch.get(x.key);
            if (prior) {
              ids.push(prior);
              continue;
            }
            const id = randomUUID();
            seenInBatch.set(x.key, id);
            keys.push(x.key);
            raws.push({
              id,
              tenantId: p.tenantId,
              sourceId: p.sourceId!,
              vendorEventId: x.item.vendor_event_id ?? null,
              payloadHash: x.payloadHash,
              payload: x.item.payload as Prisma.InputJsonValue,
              batchId,
            });
            ids.push(id);
            accepted++;
          }
          if (raws.length) {
            await tx.rawEvent.createMany({ data: raws });
            await tx.idempotencyRecord.createMany({
              data: raws.map((r, i) => ({
                tenantId: p.tenantId,
                sourceId: p.sourceId!,
                key: keys[i]!,
                rawEventId: r.id,
                requestHash: r.payloadHash,
                responseCode: 202,
                expiresAt,
              })),
            });
            await tx.outboxEvent.createMany({
              data: raws.map((r) => ({
                tenantId: p.tenantId,
                destination: 'normalize' as const,
                aggregateType: 'raw_event',
                aggregateId: r.id,
                payload: { raw_event_id: r.id, source_id: p.sourceId },
              })),
            });
          }
          if (reqKey) {
            await tx.idempotencyRecord.upsert({
              where: { tenantId_sourceId_key: { tenantId: p.tenantId, sourceId: p.sourceId!, key: `req:${reqKey}` } },
              create: {
                tenantId: p.tenantId,
                sourceId: p.sourceId!,
                key: `req:${reqKey}`,
                requestHash: reqHash,
                responseCode: 202,
                expiresAt,
              },
              update: {},
            });
          }
          await tx.dataSource.update({ where: { id: p.sourceId! }, data: { lastReceivedAt: new Date() } });
          if (accepted > 0)
            await audit(tx, p.tenantId, {
              actorType: 'api_key',
              actorId: p.keyPrefix,
              action: 'ingest.accepted',
              targetType: 'data_source',
              targetId: p.sourceId!,
              details: { batch_id: batchId, accepted, duplicates: items.length - accepted },
              ip: req.ip,
              requestId: req.id,
            });
          return { batch_id: batchId, accepted, duplicates: items.length - accepted, raw_event_ids: ids };
        });

      let out;
      try {
        out = await run();
      } catch (err) {
        // A concurrent request inserted the same idempotency key first: the retry sees it and reports duplicates.
        if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === 'P2002') out = await run();
        else throw err;
      }
      return reply.status(202).send(out);
    },
  );
}
