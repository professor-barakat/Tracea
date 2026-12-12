import type { FastifyInstance } from 'fastify';
import argon2 from 'argon2';
import { audit, verifyAuditChain, withTenant } from '@tracea/db';
import { newApiKey } from '../auth/crypto.js';
import type { Deps } from '../context.js';
import { notFound } from '../errors.js';
import { requireUser, user } from '../plugins.js';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const idParam = {
  type: 'object',
  required: ['id'],
  properties: { id: { type: 'string', pattern: UUID.source } },
} as const;

/** Data sources, API keys (BE-07), users list, the audit log and its chain check (BE-40). */
export function adminRoutes(f: FastifyInstance, d: Deps) {
  f.get('/v1/sources', { preHandler: requireUser('soc_manager') }, async (req) => {
    const p = user(req);
    return withTenant(d.app, p.tenantId, async (tx) => {
      const rows = await tx.dataSource.findMany({
        where: { tenantId: p.tenantId },
        include: {
          apiKeys: {
            select: { id: true, prefix: true, createdAt: true, lastUsedAt: true, revokedAt: true, expiresAt: true },
          },
        },
        orderBy: { name: 'asc' },
      });
      const counts = await tx.rawEvent.groupBy({
        by: ['sourceId', 'status'],
        where: { tenantId: p.tenantId },
        _count: true,
      });
      return {
        items: rows.map((s) => ({
          id: s.id,
          name: s.name,
          type: s.sourceType,
          vendor: s.vendor,
          product: s.product,
          normalizer: s.normalizer,
          timezone: s.timezone,
          enabled: s.enabled,
          last_received_at: s.lastReceivedAt,
          events: Object.fromEntries(counts.filter((c) => c.sourceId === s.id).map((c) => [c.status, c._count])),
          api_keys: s.apiKeys.map((k) => ({
            id: k.id,
            prefix: k.prefix,
            created_at: k.createdAt,
            last_used_at: k.lastUsedAt,
            revoked: !!k.revokedAt,
            expires_at: k.expiresAt,
          })),
        })),
      };
    });
  });

  f.post(
    '/v1/sources',
    {
      preHandler: requireUser('admin'),
      schema: {
        body: {
          type: 'object',
          required: ['name', 'type'],
          additionalProperties: false,
          properties: {
            name: { type: 'string', pattern: '^[a-z0-9][a-z0-9-]{1,62}$' },
            type: { type: 'string', enum: ['edr', 'siem', 'firewall', 'ids', 'cloud', 'identity', 'other'] },
            vendor: { type: 'string', maxLength: 100 },
            product: { type: 'string', maxLength: 100 },
            normalizer: {
              type: 'string',
              enum: [
                'auto',
                'sysmon',
                'windows_security',
                'powershell',
                'windows_system',
                'wmi',
                'terminal_services',
                'zeek',
              ],
            },
            timezone: { type: 'string', maxLength: 64 },
          },
        },
      },
    },
    async (req, reply) => {
      const p = user(req);
      const b = req.body as {
        name: string;
        type: 'edr';
        vendor?: string;
        product?: string;
        normalizer?: string;
        timezone?: string;
      };
      return withTenant(d.app, p.tenantId, async (tx) => {
        const s = await tx.dataSource.create({
          data: {
            tenantId: p.tenantId,
            name: b.name,
            sourceType: b.type,
            vendor: b.vendor ?? 'unknown',
            product: b.product ?? 'unknown',
            normalizer: b.normalizer ?? 'auto',
            timezone: b.timezone ?? 'UTC',
          },
        });
        await audit(tx, p.tenantId, {
          actorType: 'user',
          actorId: p.userId,
          action: 'source.create',
          targetType: 'data_source',
          targetId: s.id,
          details: { name: b.name },
          ip: req.ip,
          requestId: req.id,
        });
        return reply.status(201).send({ id: s.id, name: s.name });
      });
    },
  );

  f.post(
    '/v1/sources/:id/keys',
    { preHandler: requireUser('admin'), schema: { params: idParam } },
    async (req, reply) => {
      const p = user(req);
      const { id } = req.params as { id: string };
      const k = newApiKey();
      const hash = await argon2.hash(k.key, { type: argon2.argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 });
      return withTenant(d.app, p.tenantId, async (tx) => {
        if (!(await tx.dataSource.findUnique({ where: { id }, select: { id: true } }))) throw notFound('data source');
        const row = await tx.apiKey.create({
          data: { tenantId: p.tenantId, sourceId: id, prefix: k.prefix, keyHash: hash, createdBy: p.userId },
        });
        await audit(tx, p.tenantId, {
          actorType: 'user',
          actorId: p.userId,
          action: 'api_key.create',
          targetType: 'api_key',
          targetId: row.id,
          details: { prefix: k.prefix, source_id: id },
          ip: req.ip,
          requestId: req.id,
        });
        return reply
          .status(201)
          .send({ id: row.id, prefix: k.prefix, key: k.key, note: 'shown once; store it in the collector config' });
      });
    },
  );

  f.delete('/v1/keys/:id', { preHandler: requireUser('admin'), schema: { params: idParam } }, async (req, reply) => {
    const p = user(req);
    const { id } = req.params as { id: string };
    return withTenant(d.app, p.tenantId, async (tx) => {
      const r = await tx.apiKey.updateMany({
        where: { id, tenantId: p.tenantId, revokedAt: null },
        data: { revokedAt: new Date() },
      });
      if (!r.count) throw notFound('active API key');
      await audit(tx, p.tenantId, {
        actorType: 'user',
        actorId: p.userId,
        action: 'api_key.revoke',
        targetType: 'api_key',
        targetId: id,
        ip: req.ip,
        requestId: req.id,
      });
      return reply.status(204).send();
    });
  });

  f.get('/v1/users', { preHandler: requireUser('viewer') }, async (req) => {
    const p = user(req);
    return withTenant(d.app, p.tenantId, async (tx) => ({
      items: (
        await tx.user.findMany({
          where: { tenantId: p.tenantId, disabled: false },
          select: { id: true, displayName: true, email: true, role: true },
          orderBy: { displayName: 'asc' },
        })
      ).map((u) => ({ id: u.id, name: u.displayName, email: u.email, role: u.role })),
    }));
  });

  f.get(
    '/v1/audit',
    {
      preHandler: requireUser('soc_manager'),
      schema: {
        querystring: {
          type: 'object',
          properties: {
            limit: { type: 'integer', minimum: 1, maximum: 500, default: 100 },
            before: { type: 'string', pattern: '^[0-9]+$' },
            target_id: { type: 'string', maxLength: 100 },
          },
        },
      },
    },
    async (req) => {
      const p = user(req);
      const q = req.query as { limit: number; before?: string; target_id?: string };
      return withTenant(d.app, p.tenantId, async (tx) => {
        const rows = await tx.auditLog.findMany({
          where: {
            tenantId: p.tenantId,
            ...(q.before ? { id: { lt: BigInt(q.before) } } : {}),
            ...(q.target_id ? { targetId: q.target_id } : {}),
          },
          orderBy: { id: 'desc' },
          take: q.limit,
        });
        return {
          items: rows.map((r) => ({
            id: String(r.id),
            at: r.at,
            actor_type: r.actorType,
            actor_id: r.actorId,
            action: r.action,
            target_type: r.targetType,
            target_id: r.targetId,
            details: r.details,
            hash: r.hash,
          })),
          next_before: rows.length === q.limit ? String(rows[rows.length - 1]!.id) : null,
        };
      });
    },
  );

  f.get('/v1/audit/verify', { preHandler: requireUser('soc_manager') }, async (req) => {
    const p = user(req);
    return withTenant(
      d.app,
      p.tenantId,
      async (tx) => {
        const broken = await verifyAuditChain(tx, p.tenantId);
        const n = await tx.auditLog.count({ where: { tenantId: p.tenantId } });
        return { entries: n, intact: broken === null, first_broken_id: broken };
      },
      { timeout: 60_000 },
    );
  });
}
