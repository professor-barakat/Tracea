import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { parseApiKey, verifyAccess, verifyPassword } from './auth/crypto.js';
import type { Deps, Principal, Role } from './context.js';
import { forbidden, HttpError } from './errors.js';

const RANK: Record<Role, number> = { viewer: 0, analyst: 1, soc_manager: 2, admin: 3 };

export function registerAuth(f: FastifyInstance, d: Deps) {
  f.decorateRequest('principal', null);
  f.addHook('onRequest', async (req) => {
    const h = req.headers.authorization ?? '';
    if (h.startsWith('Bearer ')) {
      try {
        const c = await verifyAccess(h.slice(7), d.config.jwtSecret, d.config.jwtIssuer);
        req.principal = {
          kind: 'user',
          tenantId: c.tid,
          userId: c.sub,
          role: c.role,
          name: c.name,
          sourceId: null,
          keyPrefix: null,
        };
      } catch {
        req.principal = null; // routes decide; protected ones answer 401
      }
    } else if (h.startsWith('ApiKey ')) {
      const key = h.slice(7).trim();
      const parsed = parseApiKey(key);
      if (!parsed) return;
      const row = await d.system.apiKey.findUnique({ where: { prefix: parsed.prefix }, include: { source: true } });
      const now = new Date();
      if (!row || row.revokedAt || (row.expiresAt && row.expiresAt < now) || !row.source.enabled) return;
      if (!(await verifyPassword(row.keyHash, key))) return;
      req.principal = {
        kind: 'api_key',
        tenantId: row.tenantId,
        userId: null,
        role: null,
        name: row.source.name,
        sourceId: row.sourceId,
        keyPrefix: row.prefix,
      };
      void d.system.apiKey.update({ where: { id: row.id }, data: { lastUsedAt: now } }).catch(() => undefined);
    }
  });
}

export function requireUser(min: Role = 'viewer') {
  return async (req: FastifyRequest) => {
    const p = req.principal;
    if (!p || p.kind !== 'user') throw new HttpError(401, 'unauthorized', 'sign in first');
    if (RANK[p.role!] < RANK[min]) throw forbidden(`needs role ${min} or higher`);
  };
}
export function requireApiKey(scope = 'ingest') {
  return async (req: FastifyRequest) => {
    const p = req.principal;
    if (!p || p.kind !== 'api_key')
      throw new HttpError(401, 'unauthorized', `an API key with scope ${scope} is required`);
  };
}
export const user = (req: FastifyRequest): Principal & { userId: string; role: Role } =>
  req.principal as Principal & { userId: string; role: Role };

export function registerErrors(f: FastifyInstance) {
  f.setErrorHandler(
    (err: Error & { statusCode?: number; validation?: unknown; code?: string }, req, reply: FastifyReply) => {
      if (err instanceof HttpError)
        return reply
          .status(err.statusCode)
          .send({ error: err.code, message: err.message, details: err.details, request_id: req.id });
      if (err.validation)
        return reply.status(400).send({ error: 'bad_request', message: err.message, request_id: req.id });
      if (err.statusCode && err.statusCode < 500)
        return reply
          .status(err.statusCode)
          .send({ error: err.code ?? 'error', message: err.message, request_id: req.id });
      req.log.error({ err }, 'unhandled error');
      return reply.status(500).send({ error: 'internal', message: 'something went wrong', request_id: req.id });
    },
  );
}
