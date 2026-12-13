import type { FastifyInstance } from 'fastify';
import { withTenant } from '@tracea/db';
import type { Deps } from '../context.js';
import { requireUser, user } from '../plugins.js';

const OPEN = ['new', 'triaged', 'investigating', 'contained'] as const;

/**
 * Where the tenant's data stands, for the console's empty states: has anything arrived, is the worker still on it,
 * and are there incidents the current filter hides. Counts only, so every role may read it.
 */
export function overviewRoutes(f: FastifyInstance, d: Deps) {
  f.get('/v1/overview', { preHandler: requireUser('viewer') }, async (req) => {
    const p = user(req);
    return withTenant(d.app, p.tenantId, async (tx) => {
      const [events, pending, total, open, lastEvent] = await Promise.all([
        tx.rawEvent.groupBy({ by: ['status'], where: { tenantId: p.tenantId }, _count: true }),
        tx.outboxEvent.count({
          where: { tenantId: p.tenantId, status: 'pending', aggregateType: { not: 'reference' } },
        }),
        tx.incident.count({ where: { tenantId: p.tenantId } }),
        tx.incident.count({ where: { tenantId: p.tenantId, status: { in: [...OPEN] } } }),
        tx.rawEvent.findFirst({
          where: { tenantId: p.tenantId },
          orderBy: { receivedAt: 'desc' },
          select: { receivedAt: true },
        }),
      ]);
      const by = Object.fromEntries(events.map((e) => [e.status, e._count])) as Record<string, number>;
      return {
        events: {
          total: Object.values(by).reduce((a, b) => a + b, 0),
          waiting: by.received ?? 0,
          normalized: by.normalized ?? 0,
          failed: (by.failed ?? 0) + (by.dead_lettered ?? 0),
          last_received_at: lastEvent?.receivedAt ?? null,
        },
        pipeline_pending: pending,
        incidents: { total, open },
      };
    });
  });
}
