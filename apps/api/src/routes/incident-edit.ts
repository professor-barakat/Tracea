import type { FastifyInstance } from 'fastify';
import { audit, IncidentEditError, mergeIncidents, splitIncident, withTenant } from '@tracea/db';
import type { Deps } from '../context.js';
import { badRequest, conflict, notFound } from '../errors.js';
import { requireUser, user } from '../plugins.js';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const uuid = { type: 'string', pattern: UUID.source } as const;
const idParam = { type: 'object', required: ['id'], properties: { id: uuid } } as const;
const reason = { type: 'string', minLength: 3, maxLength: 2000 } as const;

const asHttp = (e: unknown) => {
  if (!(e instanceof IncidentEditError)) return e;
  if (e.code === 'not_found') return notFound('incident');
  return e.code === 'conflict' ? conflict(e.message) : badRequest(e.message);
};

/**
 * Manual merge and split of incidents (BE-26), for when the grouper joined two attacks or kept one attack apart. Both
 * need a reason, which goes on the incidents' evidence, their history and the audit log.
 */
export function incidentEditRoutes(f: FastifyInstance, d: Deps) {
  f.post(
    '/v1/incidents/:id/merge',
    {
      preHandler: requireUser('analyst'),
      schema: {
        params: idParam,
        body: {
          type: 'object',
          required: ['incident_ids', 'reason'],
          additionalProperties: false,
          properties: { incident_ids: { type: 'array', minItems: 1, maxItems: 20, items: uuid }, reason },
        },
      },
    },
    async (req) => {
      const p = user(req);
      const { id } = req.params as { id: string };
      const body = req.body as { incident_ids: string[]; reason: string };
      try {
        return await withTenant(
          d.app,
          p.tenantId,
          async (tx) => {
            const r = await mergeIncidents(
              tx,
              p.tenantId,
              id,
              body.incident_ids,
              { userId: p.userId, reason: body.reason },
              new Date().toISOString(),
            );
            await audit(tx, p.tenantId, {
              actorType: 'user',
              actorId: p.userId,
              action: 'incident.merge',
              targetType: 'incident',
              targetId: id,
              details: { merged: r.merged.map((m) => m.id), reason: body.reason },
              ip: req.ip,
              requestId: req.id,
            });
            return r;
          },
          { timeout: 60_000 },
        );
      } catch (e) {
        throw asHttp(e);
      }
    },
  );

  f.post(
    '/v1/incidents/:id/split',
    {
      preHandler: requireUser('analyst'),
      schema: {
        params: idParam,
        body: {
          type: 'object',
          required: ['event_ids', 'reason'],
          additionalProperties: false,
          properties: {
            event_ids: { type: 'array', minItems: 1, maxItems: 5000, items: uuid },
            title: { type: 'string', minLength: 3, maxLength: 300 },
            reason,
          },
        },
      },
    },
    async (req, reply) => {
      const p = user(req);
      const { id } = req.params as { id: string };
      const body = req.body as { event_ids: string[]; title?: string; reason: string };
      try {
        const r = await withTenant(
          d.app,
          p.tenantId,
          async (tx) => {
            const out = await splitIncident(
              tx,
              p.tenantId,
              id,
              body.event_ids,
              { userId: p.userId, reason: body.reason },
              new Date().toISOString(),
              body.title,
            );
            await audit(tx, p.tenantId, {
              actorType: 'user',
              actorId: p.userId,
              action: 'incident.split',
              targetType: 'incident',
              targetId: id,
              details: { created: out.created.id, events: body.event_ids.length, reason: body.reason },
              ip: req.ip,
              requestId: req.id,
            });
            return out;
          },
          { timeout: 60_000 },
        );
        return reply.status(201).send(r);
      } catch (e) {
        throw asHttp(e);
      }
    },
  );
}
