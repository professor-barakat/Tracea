import type { PrismaClient } from '@tracea/db';

export type Destination = 'normalize' | 'correlate' | 'graph' | 'risk' | 'response' | 'ai' | 'report';

export interface OutboxRow {
  id: string;
  tenant_id: string;
  aggregate_type: string;
  aggregate_id: string;
  payload: Record<string, unknown>;
  attempts: number;
}

export const MAX_ATTEMPTS = 5;

/**
 * The outbox is the work queue (ADR-0003). Rows are claimed with a lease: `available_at` moves forward, so a
 * worker that dies mid-batch leaves its rows to be picked up again when the lease runs out. Claiming uses
 * FOR UPDATE SKIP LOCKED, so several workers can poll the same destination without taking the same row.
 * The owner role is used here (it is not subject to RLS); stage code reads tenant data through `withTenant`.
 */
export async function claim(
  system: PrismaClient,
  dest: Destination,
  limit: number,
  leaseSec = 120,
): Promise<OutboxRow[]> {
  return system.$queryRaw<OutboxRow[]>`
    UPDATE outbox_events SET available_at = now() + make_interval(secs => ${leaseSec}), attempts = attempts + 1
    WHERE id IN (
      SELECT id FROM outbox_events
      WHERE destination = ${dest}::"OutboxDestination" AND status = 'pending' AND available_at <= now()
      ORDER BY created_at, id
      LIMIT ${limit}
      FOR UPDATE SKIP LOCKED)
    RETURNING id::text, tenant_id::text, aggregate_type, aggregate_id, payload, attempts`;
}

export async function complete(system: PrismaClient, ids: string[]): Promise<void> {
  if (!ids.length) return;
  await system.$executeRaw`UPDATE outbox_events SET status = 'dispatched', dispatched_at = now(), last_error = NULL
    WHERE id = ANY(${ids}::uuid[])`;
}

/** Retry with exponential backoff; after MAX_ATTEMPTS the row fails and a copy goes to the dead-letter table. */
export async function fail(system: PrismaClient, dest: Destination, rows: OutboxRow[], err: unknown): Promise<void> {
  const msg = (err instanceof Error ? `${err.name}: ${err.message}` : String(err)).slice(0, 2000);
  for (const r of rows) {
    if (r.attempts >= MAX_ATTEMPTS) {
      await system.$transaction([
        system.$executeRaw`UPDATE outbox_events SET status = 'failed', last_error = ${msg} WHERE id = ${r.id}::uuid`,
        system.deadLetter.create({
          data: {
            tenantId: r.tenant_id,
            queue: dest,
            jobId: r.id,
            payload: r.payload as object,
            error: msg,
            attempts: r.attempts,
          },
        }),
      ]);
    } else {
      const delay = Math.min(300, 2 ** r.attempts);
      await system.$executeRaw`UPDATE outbox_events SET last_error = ${msg},
        available_at = now() + make_interval(secs => ${delay}) WHERE id = ${r.id}::uuid`;
    }
  }
}

/** Put dead-lettered rows back in the queue (runbook: docs/runbooks/dead-letters.md). */
export async function replayDeadLetters(system: PrismaClient, queue?: string, tenantId?: string): Promise<number> {
  const dl = await system.deadLetter.findMany({
    where: { replayedAt: null, ...(queue ? { queue } : {}), ...(tenantId ? { tenantId } : {}) },
  });
  for (const d of dl) {
    await system.$transaction([
      system.$executeRaw`UPDATE outbox_events SET status = 'pending', attempts = 0, available_at = now() WHERE id = ${d.jobId}::uuid`,
      system.deadLetter.update({ where: { id: d.id }, data: { replayedAt: new Date() } }),
    ]);
  }
  return dl.length;
}

export const byTenant = <T extends { tenant_id: string }>(rows: T[]) => {
  const m = new Map<string, T[]>();
  for (const r of rows) m.set(r.tenant_id, [...(m.get(r.tenant_id) ?? []), r]);
  return m;
};
