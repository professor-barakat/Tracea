import { randomUUID } from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { audit, withTenant } from '@tracea/db';
import { burnPasswordCheck, randomToken, signAccess, tokenHash, verifyPassword } from '../auth/crypto.js';
import type { Deps } from '../context.js';
import { HttpError } from '../errors.js';
import { requireUser, user } from '../plugins.js';

const invalid = () => new HttpError(401, 'invalid_credentials', 'wrong workspace, email or password');

export function authRoutes(f: FastifyInstance, d: Deps) {
  const issue = async (
    tenantId: string,
    u: { id: string; role: string; displayName: string },
    familyId: string,
    ua: string | undefined,
  ) => {
    const refresh = randomToken(32);
    const row = await d.system.refreshToken.create({
      data: {
        tenantId,
        userId: u.id,
        familyId,
        tokenHash: tokenHash(refresh),
        expiresAt: new Date(Date.now() + d.config.refreshTtlSec * 1000),
        userAgent: ua?.slice(0, 200) ?? null,
      },
    });
    const access = await signAccess(
      { sub: u.id, tid: tenantId, role: u.role as never, name: u.displayName },
      d.config.jwtSecret,
      d.config.jwtIssuer,
      d.config.accessTtlSec,
    );
    return {
      access_token: access,
      refresh_token: refresh,
      token_type: 'Bearer',
      expires_in: d.config.accessTtlSec,
      refreshId: row.id,
    };
  };

  f.post(
    '/v1/auth/login',
    {
      config: { rateLimit: { max: 10, timeWindow: '1 minute' } },
      schema: {
        body: {
          type: 'object',
          additionalProperties: false,
          required: ['tenant', 'email', 'password'],
          properties: {
            tenant: { type: 'string', maxLength: 64 },
            email: { type: 'string', maxLength: 254 },
            password: { type: 'string', minLength: 1, maxLength: 256 },
          },
        },
      },
    },
    async (req) => {
      const b = req.body as { tenant: string; email: string; password: string };
      const tenant = await d.system.tenant.findUnique({ where: { slug: b.tenant.toLowerCase() } });
      if (!tenant) {
        await burnPasswordCheck(b.password);
        throw invalid();
      }
      const result = await withTenant(d.app, tenant.id, async (tx) => {
        const u = await tx.user.findUnique({
          where: { tenantId_email: { tenantId: tenant.id, email: b.email.toLowerCase() } },
        });
        if (!u || u.disabled) {
          await burnPasswordCheck(b.password);
          return { ok: false as const, locked: false };
        }
        if (u.lockedUntil && u.lockedUntil > new Date()) return { ok: false as const, locked: true };
        if (!(await verifyPassword(u.passwordHash, b.password))) {
          const failed = u.failedLogins + 1;
          const lock = failed >= d.config.loginMaxFailures;
          await tx.user.update({
            where: { id: u.id },
            data: {
              failedLogins: lock ? 0 : failed,
              lockedUntil: lock ? new Date(Date.now() + d.config.loginLockMinutes * 60_000) : null,
            },
          });
          await audit(tx, tenant.id, {
            actorType: 'user',
            actorId: u.id,
            action: lock ? 'auth.locked' : 'auth.login_failed',
            targetType: 'user',
            targetId: u.id,
            ip: req.ip,
            requestId: req.id,
          });
          return { ok: false as const, locked: lock };
        }
        await tx.user.update({
          where: { id: u.id },
          data: { failedLogins: 0, lockedUntil: null, lastLoginAt: new Date() },
        });
        await audit(tx, tenant.id, {
          actorType: 'user',
          actorId: u.id,
          action: 'auth.login',
          targetType: 'user',
          targetId: u.id,
          ip: req.ip,
          requestId: req.id,
        });
        return { ok: true as const, u };
      });
      if (!result.ok) {
        if (result.locked)
          throw new HttpError(
            423,
            'locked',
            `too many failed attempts; try again in ${d.config.loginLockMinutes} minutes`,
          );
        throw invalid();
      }
      const t = await issue(tenant.id, result.u, randomUUID(), req.headers['user-agent']);
      return {
        access_token: t.access_token,
        refresh_token: t.refresh_token,
        token_type: t.token_type,
        expires_in: t.expires_in,
        user: { id: result.u.id, name: result.u.displayName, role: result.u.role, tenant: tenant.slug },
      };
    },
  );

  f.post(
    '/v1/auth/refresh',
    {
      config: { rateLimit: { max: 30, timeWindow: '1 minute' } },
      schema: {
        body: {
          type: 'object',
          required: ['refresh_token'],
          additionalProperties: false,
          properties: { refresh_token: { type: 'string', maxLength: 200 } },
        },
      },
    },
    async (req) => {
      const { refresh_token } = req.body as { refresh_token: string };
      const row = await d.system.refreshToken.findUnique({
        where: { tokenHash: tokenHash(refresh_token) },
        include: { user: true },
      });
      if (!row) throw new HttpError(401, 'invalid_token', 'sign in again');
      if (row.usedAt || row.revokedAt) {
        // Reuse of a rotated token means it was stolen: kill the whole family.
        await d.system.refreshToken.updateMany({
          where: { familyId: row.familyId, revokedAt: null },
          data: { revokedAt: new Date() },
        });
        await withTenant(d.app, row.tenantId, (tx) =>
          audit(tx, row.tenantId, {
            actorType: 'user',
            actorId: row.userId,
            action: 'auth.refresh_reuse_detected',
            targetType: 'user',
            targetId: row.userId,
            ip: req.ip,
            requestId: req.id,
          }),
        );
        throw new HttpError(401, 'invalid_token', 'sign in again');
      }
      if (row.expiresAt < new Date() || row.user.disabled) throw new HttpError(401, 'invalid_token', 'sign in again');
      const claimed = await d.system.refreshToken.updateMany({
        where: { id: row.id, usedAt: null },
        data: { usedAt: new Date() },
      });
      if (claimed.count !== 1) throw new HttpError(401, 'invalid_token', 'sign in again');
      const t = await issue(row.tenantId, row.user, row.familyId, req.headers['user-agent']);
      await d.system.refreshToken.update({ where: { id: row.id }, data: { replacedBy: t.refreshId } });
      return {
        access_token: t.access_token,
        refresh_token: t.refresh_token,
        token_type: t.token_type,
        expires_in: t.expires_in,
      };
    },
  );

  f.post(
    '/v1/auth/logout',
    {
      schema: {
        body: {
          type: 'object',
          required: ['refresh_token'],
          properties: { refresh_token: { type: 'string', maxLength: 200 } },
        },
      },
    },
    async (req, reply) => {
      const { refresh_token } = req.body as { refresh_token: string };
      const row = await d.system.refreshToken.findUnique({ where: { tokenHash: tokenHash(refresh_token) } });
      if (row)
        await d.system.refreshToken.updateMany({
          where: { familyId: row.familyId, revokedAt: null },
          data: { revokedAt: new Date() },
        });
      return reply.status(204).send();
    },
  );

  f.get('/v1/auth/me', { preHandler: requireUser() }, async (req) => {
    const p = user(req);
    return withTenant(d.app, p.tenantId, async (tx) => {
      const u = await tx.user.findUnique({
        where: { id: p.userId },
        select: { id: true, email: true, displayName: true, role: true, tenantId: true },
      });
      const t = await tx.tenant.findUnique({ where: { id: p.tenantId }, select: { slug: true, name: true } });
      return { ...u, tenant: t };
    });
  });
}
