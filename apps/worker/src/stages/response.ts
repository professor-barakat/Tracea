import type { NormalizedEvent } from '@tracea/contracts';
import { audit, incidentDraft, insertAction, saveAction, toRecord, withTenant } from '@tracea/db';
import {
  buildResponseContext,
  planResponse,
  policyFor,
  predictNextSteps,
  preemptiveProposals,
  respond,
  SimulatedExecutor,
  type ActionRecord,
  type ResponseExecutor,
} from '@tracea/domain';
import type { WorkerDeps } from '../deps.js';

/**
 * Response stage (BE-33..BE-37): plan playbook actions for the incident and hand them to the approval policy.
 * Actions the policy allows run at once on the executor; the rest wait for an analyst. Re-planning is
 * idempotent: an action with the same idempotency key is never created twice.
 */
export async function respondToIncident(
  d: WorkerDeps,
  tenantId: string,
  incidentId: string,
  executor: ResponseExecutor = new SimulatedExecutor(),
): Promise<{ created: number; executed: number; awaiting: number }> {
  const g = await d.graph.get(d.app, tenantId);
  const now = d.now().toISOString();
  return withTenant(
    d.app,
    tenantId,
    async (tx) => {
      const draft = await incidentDraft(tx, tenantId, incidentId);
      const inc = await tx.incident.findUnique({
        where: { id: incidentId },
        select: { riskScore: true, status: true, mergedInto: true },
      });
      if (!draft || !inc || inc.mergedInto || ['resolved', 'closed', 'false_positive'].includes(inc.status))
        return { created: 0, executed: 0, awaiting: 0 };
      const tenant = await tx.tenant.findUnique({ where: { id: tenantId }, select: { settings: true } });
      const policy = policyFor((tenant?.settings ?? {}) as Record<string, unknown>, d.env);
      const evRows = await tx.normalizedEvent.findMany({
        where: { id: { in: draft.eventIds } },
        select: { id: true, document: true },
      });
      const events = new Map(evRows.map((r) => [r.id, r.document as unknown as NormalizedEvent]));
      const ctx = buildResponseContext(g, draft, events, inc.riskScore ?? 0);
      const proposals = planResponse(ctx, policy, 'system');
      // Next-step prediction: cut the move the attacker is most likely to make next (PREDICT_ACTIONS=auto|propose|off).
      const predictMode = (d.env.PREDICT_ACTIONS ?? 'auto').toLowerCase();
      if (predictMode !== 'off') {
        const planned = new Set(proposals.map((p) => p.idempotencyKey));
        const prediction = predictNextSteps(g, draft);
        for (const p of preemptiveProposals(incidentId, prediction, policy, inc.riskScore ?? 0, ctx.evidence)) {
          if (planned.has(p.idempotencyKey)) continue;
          if (predictMode === 'propose' && p.mode === 'auto') {
            p.mode = 'approval_required';
            p.modeReason = 'PREDICT_ACTIONS=propose: a person approves pre-emptive actions';
          }
          proposals.push(p);
        }
      }
      const prior = await tx.responseAction.findMany({ where: { tenantId, incidentId }, include: { approvals: true } });
      const existing = new Map<string, ActionRecord>(prior.map((r) => [r.idempotencyKey, toRecord(r)]));
      const before = new Map([...existing].map(([k, a]) => [k, a.status]));
      const out = await respond(tenantId, proposals, policy, executor, now, existing);
      let created = 0;
      let executed = 0;
      let awaiting = 0;
      for (const a of out) {
        const was = before.get(a.idempotencyKey);
        if (was && was !== a.status) {
          await saveAction(tx, tenantId, a, was);
          if (a.status === 'succeeded') executed++;
          await audit(tx, tenantId, {
            actorType: 'system',
            action: `response.action.${a.status}`,
            targetType: 'response_action',
            targetId: a.id,
            details: { incident_id: incidentId, action: a.actionType, target: a.target.label, why: a.modeReason },
          });
          continue;
        }
        if (was) continue;
        created++;
        await insertAction(tx, tenantId, a);
        if (a.status === 'succeeded') executed++;
        if (a.status === 'awaiting_approval') awaiting++;
        await audit(tx, tenantId, {
          actorType: 'system',
          action:
            a.status === 'awaiting_approval' ? 'response.action.awaiting_approval' : `response.action.${a.status}`,
          targetType: 'response_action',
          targetId: a.id,
          details: {
            incident_id: incidentId,
            action: a.actionType,
            target: a.target.label,
            risk: a.riskLevel,
            mode: a.mode,
            why: a.modeReason,
          },
        });
      }
      // Hand the incident to the AI stage after the playbooks have run, so the AI sees what is already done.
      if (d.env.AI_SERVICE_URL)
        await tx.outboxEvent.create({
          data: { tenantId, destination: 'ai', aggregateType: 'incident', aggregateId: incidentId, payload: {} },
        });
      return { created, executed, awaiting };
    },
    { timeout: 60_000 },
  );
}
