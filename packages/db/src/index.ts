import { createHash } from 'node:crypto';
import { Prisma, PrismaClient } from '@prisma/client';

export { Prisma, PrismaClient };
export type Tx = Prisma.TransactionClient;

/**
 * Two connections, on purpose (ADR-0002):
 * - `app` uses the `tracea_app` role, which has NO BYPASSRLS: every query runs inside `withTenant`, which sets
 *   `app.tenant_id` for the transaction, and Postgres row-level security hides other tenants' rows.
 * - `system` uses the owner role and is only for the few lookups that happen before a tenant is known
 *   (tenant by slug at login, API key by prefix, refresh token by hash), for migrations/seed, and to add a new CVE
 *   to the shared vulnerability catalog, which belongs to no tenant. Code review rule:
 *   no tenant data is read through `system` after the tenant is known.
 */
export function createClients(env: Record<string, string | undefined> = process.env) {
  const appUrl = env.APP_DATABASE_URL ?? env.DATABASE_URL;
  const app = new PrismaClient({ datasources: { db: { url: appUrl } } });
  const system = new PrismaClient({ datasources: { db: { url: env.DATABASE_URL } } });
  return { app, system };
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Run `fn` in one transaction scoped to a tenant. RLS sees only that tenant's rows. */
export async function withTenant<T>(
  db: PrismaClient,
  tenantId: string,
  fn: (tx: Tx) => Promise<T>,
  opts: { timeout?: number } = {},
): Promise<T> {
  if (!UUID.test(tenantId)) throw new Error('invalid tenant id');
  return db.$transaction(
    async (tx) => {
      await tx.$executeRaw`SELECT set_config('app.tenant_id', ${tenantId}, true)`;
      return fn(tx);
    },
    { timeout: opts.timeout ?? 15_000, maxWait: 10_000 },
  );
}

export const sha256 = (s: string) => createHash('sha256').update(s).digest('hex');

export interface AuditEntry {
  actorType: 'user' | 'api_key' | 'system' | 'ai';
  actorId?: string | null;
  action: string; // e.g. incident.transition
  targetType: string;
  targetId: string;
  details?: Record<string, unknown>;
  ip?: string | null;
  requestId?: string | null;
}

/**
 * Append to the tenant's tamper-evident audit chain: hash = sha256(prev_hash + canonical entry). A per-tenant
 * advisory lock keeps the chain linear under concurrency. The table itself is append-only (trigger).
 */
export async function audit(tx: Tx, tenantId: string, e: AuditEntry): Promise<void> {
  await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${'audit:' + tenantId}))`;
  const last = await tx.auditLog.findFirst({ where: { tenantId }, orderBy: { id: 'desc' }, select: { hash: true } });
  const prevHash = last?.hash ?? 'genesis';
  const at = new Date();
  const details = JSON.parse(JSON.stringify(e.details ?? {})) as Record<string, unknown>;
  const body = auditBody(tenantId, e.actorType, e.actorId ?? null, e.action, e.targetType, e.targetId, details, at);
  await tx.auditLog.create({
    data: {
      tenantId,
      actorType: e.actorType,
      actorId: e.actorId ?? null,
      action: e.action,
      targetType: e.targetType,
      targetId: e.targetId,
      details: details as Prisma.InputJsonValue,
      ip: e.ip ?? null,
      requestId: e.requestId ?? null,
      prevHash,
      hash: sha256(prevHash + body),
      at,
    },
  });
}

function canonical(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(canonical);
  if (v && typeof v === 'object')
    return Object.fromEntries(
      Object.keys(v)
        .sort()
        .map((k) => [k, canonical((v as Record<string, unknown>)[k])]),
    );
  return v;
}
const auditBody = (
  t: string,
  at_: string,
  ai: string | null,
  x: string,
  tt: string,
  ti: string,
  d: Record<string, unknown>,
  at: Date,
) => JSON.stringify(canonical({ t, at_, ai, x, tt, ti, d, at: at.toISOString() }));

/** Verify a tenant's chain; returns the id of the first broken row, or null. */
export async function verifyAuditChain(tx: Tx, tenantId: string): Promise<string | null> {
  const rows = await tx.auditLog.findMany({ where: { tenantId }, orderBy: { id: 'asc' } });
  let prev = 'genesis';
  for (const r of rows) {
    const body = auditBody(
      tenantId,
      r.actorType,
      r.actorId,
      r.action,
      r.targetType ?? '',
      r.targetId ?? '',
      (r.details ?? {}) as Record<string, unknown>,
      r.at,
    );
    if (r.prevHash !== prev || r.hash !== sha256(prev + body)) return String(r.id);
    prev = r.hash;
  }
  return null;
}

export async function enqueueOutbox(
  tx: Tx,
  tenantId: string,
  destination: 'normalize' | 'enrich' | 'correlate' | 'graph' | 'risk' | 'ai' | 'response' | 'report',
  aggregateType: string,
  aggregateId: string,
  payload: unknown,
): Promise<void> {
  await tx.outboxEvent.create({
    data: { tenantId, destination, aggregateType, aggregateId, payload: payload as Prisma.InputJsonValue },
  });
}
export * from './repo/actions.js';
export * from './repo/reference.js';
export * from './repo/graph.js';
export * from './repo/incidents.js';
export * from './repo/directory.js';
export * from './repo/incident-edit.js';
