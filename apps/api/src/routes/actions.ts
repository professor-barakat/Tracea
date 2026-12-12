import type { FastifyInstance } from 'fastify';
import { audit, incidentDraft, insertAction, loadAction, saveAction, toRecord, withTenant, type Tx } from '@tracea/db';
import {
  ACTIONS,
  ActionError,
  decide,
  decideMode,
  openAction,
  policyFor,
  retry,
  rollBack,
  run,
  sha256 as dsha,
  SimulatedExecutor,
  type ActionRecord,
  type ActionType,
  type ResponsePolicy,
} from '@tracea/domain';
import type { Deps } from '../context.js';
import { badRequest, conflict, HttpError, notFound } from '../errors.js';
import { requireUser, user } from '../plugins.js';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const idParam = {
  type: 'object',
  required: ['id'],
  properties: { id: { type: 'string', pattern: UUID.source } },
} as const;

/** The executor is simulated in this build (ADR-0009); a real EDR/AD connector implements the same interface. */
const executor = new SimulatedExecutor();

const view = (a: ActionRecord) => ({
  id: a.id,
  incident_id: a.incidentId,
  playbook_id: a.playbookId,
  action_type: a.actionType,
  target: a.target,
  risk_level: a.riskLevel,
  mode: a.mode,
  mode_reason: a.modeReason,
  status: a.status,
  reason: a.reason,
  proposed_by: a.proposedBy,
  created_at: a.createdAt,
  expires_at: a.expiresAt,
  approvals: a.approvals,
  result: a.result,
  can_roll_back: ACTIONS[a.actionType].reversible && !!a.rollback && a.status === 'succeeded',
  history: a.history,
});

async function policyOf(tx: Tx, tenantId: string, env: Record<string, string | undefined>): Promise<ResponsePolicy> {
  const t = await tx.tenant.findUnique({ where: { id: tenantId }, select: { settings: true } });
  return policyFor(t?.settings ?? {}, env);
}

const domainError = (e: unknown) => {
  if (e instanceof ActionError) return new HttpError(422, 'action_rejected', e.message);
  return e;
};

export function actionRoutes(f: FastifyInstance, d: Deps) {
  f.get(
    '/v1/actions',
    {
      preHandler: requireUser('viewer'),
      schema: {
        querystring: {
          type: 'object',
          properties: {
            status: { type: 'string' },
            incident_id: { type: 'string', pattern: UUID.source },
            limit: { type: 'integer', minimum: 1, maximum: 500, default: 100 },
          },
        },
      },
    },
    async (req) => {
      const p = user(req);
      const q = req.query as { status?: string; incident_id?: string; limit: number };
      return withTenant(d.app, p.tenantId, async (tx) => {
        const rows = await tx.responseAction.findMany({
          where: {
            tenantId: p.tenantId,
            ...(q.status ? { status: { in: q.status.split(',') as 'approved'[] } } : {}),
            ...(q.incident_id ? { incidentId: q.incident_id } : {}),
          },
          include: { approvals: true },
          orderBy: { createdAt: 'asc' },
          take: q.limit,
        });
        return { items: rows.map((r) => view(toRecord(r))) };
      });
    },
  );

  /** An analyst proposes an action by hand; the same policy decides whether it runs or waits. */
  f.post(
    '/v1/incidents/:id/actions',
    {
      preHandler: requireUser('analyst'),
      schema: {
        params: idParam,
        body: {
          type: 'object',
          required: ['action_type', 'target', 'reason'],
          additionalProperties: false,
          properties: {
            action_type: { type: 'string', enum: Object.keys(ACTIONS) },
            reason: { type: 'string', minLength: 3, maxLength: 1000 },
            target: {
              type: 'object',
              required: ['type', 'id', 'label'],
              additionalProperties: false,
              properties: {
                type: { type: 'string', enum: ['asset', 'identity', 'process', 'file', 'ip', 'membership'] },
                id: { type: 'string', maxLength: 200 },
                label: { type: 'string', maxLength: 300 },
              },
            },
          },
        },
      },
    },
    async (req, reply) => {
      const p = user(req);
      const { id } = req.params as { id: string };
      const b = req.body as {
        action_type: ActionType;
        reason: string;
        target: { type: 'asset' | 'identity' | 'process' | 'file' | 'ip' | 'membership'; id: string; label: string };
      };
      return withTenant(d.app, p.tenantId, async (tx) => {
        const inc = await tx.incident.findUnique({ where: { id }, select: { riskScore: true } });
        if (!inc || !(await incidentDraft(tx, p.tenantId, id))) throw notFound('incident');
        const policy = await policyOf(tx, p.tenantId, d.config.env);
        // Facts come from our own records, never from the request, so a caller can't lower an action's risk.
        const facts: Record<string, string | number | boolean | null> = {};
        if (b.target.type === 'asset' && UUID.test(b.target.id)) {
          const a = await tx.asset.findUnique({ where: { id: b.target.id } });
          if (a) Object.assign(facts, { role: a.role, criticality: a.criticality, hostname: a.hostname });
        }
        if (b.target.type === 'identity' && UUID.test(b.target.id)) {
          const i = await tx.identity.findUnique({ where: { id: b.target.id } });
          if (i) Object.assign(facts, { privileged: i.privileged, kind: i.kind });
        }
        const target = { ...b.target, facts };
        const m = decideMode(policy, b.action_type, target, inc.riskScore ?? 0);
        const key = dsha(`${id}|${b.action_type}|${b.target.type}|${b.target.id}|user`);
        if (
          await tx.responseAction.findUnique({
            where: { tenantId_idempotencyKey: { tenantId: p.tenantId, idempotencyKey: key } },
          })
        )
          throw conflict('this action was already proposed for this incident');
        const now = new Date().toISOString();
        const a = openAction(
          p.tenantId,
          {
            incidentId: id,
            playbookId: null,
            actionType: b.action_type,
            target,
            params: {},
            riskLevel: m.risk,
            mode: m.mode,
            reason: b.reason,
            modeReason: m.why,
            proposedBy: `user:${p.userId}`,
            idempotencyKey: key,
            evidenceEventIds: [],
          },
          policy,
          now,
        );
        if (a.status === 'approved') await run(a, executor, now, `user:${p.userId}`);
        await insertAction(tx, p.tenantId, a);
        await audit(tx, p.tenantId, {
          actorType: 'user',
          actorId: p.userId,
          action: 'response.action.proposed',
          targetType: 'response_action',
          targetId: a.id,
          details: { incident_id: id, action: a.actionType, target: a.target.label, mode: a.mode, status: a.status },
          ip: req.ip,
          requestId: req.id,
        });
        return reply.status(201).send(view(a));
      });
    },
  );

  f.post(
    '/v1/actions/:id/decision',
    {
      preHandler: requireUser('analyst'),
      schema: {
        params: idParam,
        body: {
          type: 'object',
          required: ['decision'],
          additionalProperties: false,
          properties: {
            decision: { type: 'string', enum: ['approve', 'reject'] },
            comment: { type: 'string', maxLength: 2000 },
          },
        },
      },
    },
    async (req) => {
      const p = user(req);
      const { id } = req.params as { id: string };
      const b = req.body as { decision: 'approve' | 'reject'; comment?: string };
      return withTenant(d.app, p.tenantId, async (tx) => {
        const a = await loadAction(tx, id);
        if (!a) throw notFound('action');
        const before = a.status;
        const now = new Date().toISOString();
        const policy = await policyOf(tx, p.tenantId, d.config.env);
        try {
          decide(a, policy, { id: p.userId, role: p.role }, b.decision, b.comment ?? null, now);
        } catch (e) {
          if (a.status === 'cancelled' && before !== 'cancelled') await saveAction(tx, p.tenantId, a, before);
          throw domainError(e);
        }
        if (a.status === 'approved') await run(a, executor, now, `user:${p.userId}`);
        if (!(await saveAction(tx, p.tenantId, a, before)))
          throw conflict('the action changed since you loaded it; reload and try again');
        await audit(tx, p.tenantId, {
          actorType: 'user',
          actorId: p.userId,
          action: `response.action.${b.decision === 'approve' ? 'approved' : 'rejected'}`,
          targetType: 'response_action',
          targetId: a.id,
          details: {
            incident_id: a.incidentId,
            action: a.actionType,
            target: a.target.label,
            comment: b.comment ?? null,
            status: a.status,
          },
          ip: req.ip,
          requestId: req.id,
        });
        return view(a);
      });
    },
  );

  f.post(
    '/v1/actions/:id/rollback',
    {
      preHandler: requireUser('analyst'),
      schema: {
        params: idParam,
        body: {
          type: 'object',
          required: ['reason'],
          additionalProperties: false,
          properties: { reason: { type: 'string', minLength: 3, maxLength: 2000 } },
        },
      },
    },
    async (req) => {
      const p = user(req);
      const { id } = req.params as { id: string };
      const { reason } = req.body as { reason: string };
      return withTenant(d.app, p.tenantId, async (tx) => {
        const a = await loadAction(tx, id);
        if (!a) throw notFound('action');
        const before = a.status;
        if (before !== 'succeeded')
          throw new HttpError(422, 'action_rejected', `action is ${before}; only succeeded actions roll back`);
        try {
          await rollBack(a, executor, { id: p.userId, role: p.role }, reason, new Date().toISOString());
        } catch (e) {
          throw domainError(e);
        }
        if (!(await saveAction(tx, p.tenantId, a, before))) throw conflict('the action changed; reload');
        await audit(tx, p.tenantId, {
          actorType: 'user',
          actorId: p.userId,
          action: 'response.action.rolled_back',
          targetType: 'response_action',
          targetId: a.id,
          details: { reason },
          ip: req.ip,
          requestId: req.id,
        });
        return view(a);
      });
    },
  );

  f.post('/v1/actions/:id/retry', { preHandler: requireUser('analyst'), schema: { params: idParam } }, async (req) => {
    const p = user(req);
    const { id } = req.params as { id: string };
    return withTenant(d.app, p.tenantId, async (tx) => {
      const a = await loadAction(tx, id);
      if (!a) throw notFound('action');
      const before = a.status;
      const now = new Date().toISOString();
      try {
        retry(a, await policyOf(tx, p.tenantId, d.config.env), { id: p.userId, role: p.role }, now);
      } catch (e) {
        throw domainError(e);
      }
      await run(a, executor, now, `user:${p.userId}`);
      if (!(await saveAction(tx, p.tenantId, a, before))) throw conflict('the action changed; reload');
      await audit(tx, p.tenantId, {
        actorType: 'user',
        actorId: p.userId,
        action: 'response.action.retried',
        targetType: 'response_action',
        targetId: a.id,
        details: { status: a.status },
        ip: req.ip,
        requestId: req.id,
      });
      return view(a);
    });
  });

  /** Effective response policy, and (admin) the tenant override. */
  f.get('/v1/settings/response', { preHandler: requireUser('viewer') }, async (req) => {
    const p = user(req);
    return withTenant(d.app, p.tenantId, (tx) => policyOf(tx, p.tenantId, d.config.env));
  });

  f.put(
    '/v1/settings/response',
    {
      preHandler: requireUser('admin'),
      schema: {
        body: {
          type: 'object',
          additionalProperties: false,
          properties: {
            modeByRisk: {
              type: 'object',
              additionalProperties: false,
              properties: Object.fromEntries(
                ['info', 'low', 'medium', 'high', 'critical'].map((k) => [
                  k,
                  { type: 'string', enum: ['auto', 'approval_required', 'manual'] },
                ]),
              ),
            },
            crownJewelsNeedApproval: { type: 'boolean' },
            autoMinIncidentRisk: { type: 'number', minimum: 0, maximum: 100 },
            killSwitch: { type: 'boolean' },
            approvalExpiryMinutes: { type: 'integer', minimum: 5, maximum: 1440 },
          },
        },
      },
    },
    async (req) => {
      const p = user(req);
      const body = req.body as Record<string, unknown>;
      if (!Object.keys(body).length) throw badRequest('nothing to change');
      // tenants is a platform table (no RLS); only the admin's own tenant row is touched.
      const t = await d.system.tenant.findUnique({ where: { id: p.tenantId }, select: { settings: true } });
      const settings = { ...((t?.settings ?? {}) as Record<string, unknown>) };
      settings.response = { ...((settings.response ?? {}) as Record<string, unknown>), ...body };
      await d.system.tenant.update({ where: { id: p.tenantId }, data: { settings: settings as object } });
      return withTenant(d.app, p.tenantId, async (tx) => {
        await audit(tx, p.tenantId, {
          actorType: 'user',
          actorId: p.userId,
          action: 'settings.response.update',
          targetType: 'tenant',
          targetId: p.tenantId,
          details: body,
          ip: req.ip,
          requestId: req.id,
        });
        return policyOf(tx, p.tenantId, d.config.env);
      });
    },
  );
}
