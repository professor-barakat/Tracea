import type { FastifyInstance } from 'fastify';
import type { Deps } from '../context.js';

/** Liveness, readiness and Prometheus metrics (OPS-03). Metrics are platform-level counts, no tenant data. */
export function healthRoutes(f: FastifyInstance, d: Deps) {
  f.get('/health', async () => ({ status: 'ok' }));
  f.get('/ready', async (_req, reply) => {
    try {
      await d.system.$queryRaw`SELECT 1`;
      return { status: 'ready' };
    } catch {
      return reply.status(503).send({ status: 'database unavailable' });
    }
  });
  f.get('/metrics', async (_req, reply) => {
    const outbox = await d.system.$queryRaw<{ destination: string; status: string; n: bigint }[]>`
      SELECT destination::text, status::text, count(*) AS n FROM outbox_events GROUP BY 1, 2`;
    const lag = await d.system.$queryRaw<{ destination: string; s: number | null }[]>`
      SELECT destination::text, EXTRACT(EPOCH FROM now() - min(created_at))::float AS s
      FROM outbox_events WHERE status = 'pending' GROUP BY 1`;
    const dead = await d.system.deadLetter.count({ where: { replayedAt: null } });
    const lines = [
      '# HELP tracea_outbox_rows Outbox rows by destination and status',
      '# TYPE tracea_outbox_rows gauge',
      ...outbox.map((r) => `tracea_outbox_rows{destination="${r.destination}",status="${r.status}"} ${r.n}`),
      '# HELP tracea_outbox_oldest_pending_seconds Age of the oldest pending row per destination',
      '# TYPE tracea_outbox_oldest_pending_seconds gauge',
      ...lag.map((r) => `tracea_outbox_oldest_pending_seconds{destination="${r.destination}"} ${r.s ?? 0}`),
      '# HELP tracea_dead_letters Dead-lettered jobs not yet replayed',
      '# TYPE tracea_dead_letters gauge',
      `tracea_dead_letters ${dead}`,
    ];
    return reply.type('text/plain; version=0.0.4').send(lines.join('\n') + '\n');
  });
}
