import { ACTIONS } from './catalog.js';
import type { ResponseExecutor } from './executor.js';
import { tierOf, type ResponsePolicy } from './policy.js';
import type { ActionRecord, ActionStatus, ProposedAction, Role } from './types.js';
import { idFor } from '../util/ids.js';

export class ActionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ActionError';
  }
}

const NEXT: Record<ActionStatus, ActionStatus[]> = {
  proposed: ['awaiting_approval', 'approved', 'cancelled'],
  awaiting_approval: ['approved', 'rejected', 'cancelled'],
  approved: ['executing', 'cancelled'],
  executing: ['succeeded', 'failed'],
  succeeded: ['rolled_back'],
  failed: ['approved', 'cancelled'],
  rejected: [],
  rolled_back: [],
  cancelled: [],
};

function move(a: ActionRecord, to: ActionStatus, by: string, note: string | null, at: string) {
  if (!NEXT[a.status].includes(to)) throw new ActionError(`action ${a.actionType} cannot go from ${a.status} to ${to}`);
  a.history.push({ at, from: a.status, to, by, note });
  a.status = to;
}

/** Create the record for a proposal. Auto actions are approved by the policy itself; others wait. */
export function openAction(tenantId: string, p: ProposedAction, policy: ResponsePolicy, now: string): ActionRecord {
  const a: ActionRecord = {
    ...p,
    id: idFor('action', tenantId, p.idempotencyKey),
    status: 'proposed',
    createdAt: now,
    expiresAt: null,
    approvals: [],
    result: null,
    rollback: null,
    history: [{ at: now, from: null, to: 'proposed', by: p.proposedBy, note: p.reason }],
  };
  if (p.mode === 'auto') move(a, 'approved', 'policy', p.modeReason, now);
  else if (p.mode === 'approval_required') {
    a.expiresAt = new Date(Date.parse(now) + policy.approvalExpiryMinutes * 60_000).toISOString();
    move(a, 'awaiting_approval', 'policy', p.modeReason, now);
  }
  // manual: stays proposed; a person runs it outside TRACEA and records the outcome
  return a;
}

export function decide(
  a: ActionRecord,
  policy: ResponsePolicy,
  approver: { id: string; role: Role },
  decision: 'approve' | 'reject',
  comment: string | null,
  now: string,
): ActionRecord {
  if (a.status !== 'awaiting_approval') throw new ActionError(`action is ${a.status}, not awaiting approval`);
  if (a.expiresAt && now > a.expiresAt) {
    move(a, 'cancelled', 'policy', 'approval window expired', now);
    throw new ActionError('approval window expired; propose the action again');
  }
  if (a.proposedBy === `user:${approver.id}`) throw new ActionError('you cannot approve an action you proposed');
  const tier = tierOf(a.riskLevel);
  if (!policy.approverRoles[tier].includes(approver.role))
    throw new ActionError(`${approver.role} cannot approve ${a.riskLevel}-risk actions`);
  if (a.approvals.some((x) => x.by === approver.id)) throw new ActionError('you already decided on this action');
  if (decision === 'reject' && !comment?.trim()) throw new ActionError('a reason is required to reject');
  a.approvals.push({ by: approver.id, role: approver.role, decision, comment, at: now });
  if (decision === 'reject') move(a, 'rejected', `user:${approver.id}`, comment, now);
  else if (a.approvals.filter((x) => x.decision === 'approve').length >= policy.approvalsRequired[tier])
    move(a, 'approved', `user:${approver.id}`, comment, now);
  return a;
}

export async function run(a: ActionRecord, ex: ResponseExecutor, now: string, by = 'system'): Promise<ActionRecord> {
  if (a.status !== 'approved') throw new ActionError(`action is ${a.status}; only approved actions run`);
  move(a, 'executing', by, `executor ${ex.name}`, now);
  try {
    const r = await ex.execute(a);
    a.result = r.result;
    a.rollback = r.rollback;
    move(a, r.ok ? 'succeeded' : 'failed', ex.name, r.ok ? null : String(r.result.error ?? 'failed'), now);
  } catch (err) {
    a.result = { error: err instanceof Error ? err.message : String(err) };
    move(a, 'failed', ex.name, String(a.result.error), now);
  }
  return a;
}

export async function rollBack(
  a: ActionRecord,
  ex: ResponseExecutor,
  actor: { id: string; role: Role },
  reason: string,
  now: string,
): Promise<ActionRecord> {
  if (!ACTIONS[a.actionType].reversible || !a.rollback) throw new ActionError(`${a.actionType} cannot be rolled back`);
  if (actor.role === 'viewer') throw new ActionError('viewers cannot roll back actions');
  if (!reason.trim()) throw new ActionError('a reason is required to roll back');
  const r = await ex.rollback(a);
  if (!r.ok) throw new ActionError(String(r.result.error ?? 'rollback failed'));
  move(a, 'rolled_back', `user:${actor.id}`, reason, now);
  a.result = { ...(a.result ?? {}), rollback_result: r.result };
  return a;
}

/** Plan → open → run what is approved. Returns all records; awaiting ones are left for people. */
export async function respond(
  tenantId: string,
  proposals: ProposedAction[],
  policy: ResponsePolicy,
  ex: ResponseExecutor,
  now: string,
  existing: Map<string, ActionRecord> = new Map(),
): Promise<ActionRecord[]> {
  const out: ActionRecord[] = [];
  for (const p of proposals) {
    const prior = existing.get(p.idempotencyKey);
    if (prior) {
      // Re-planning after the incident risk rose: an action that waited only because the incident was below the
      // auto threshold is now allowed by policy, so the policy approves and runs it (recorded in its history).
      if (prior.status === 'awaiting_approval' && prior.approvals.length === 0 && p.mode === 'auto') {
        prior.mode = 'auto';
        prior.modeReason = p.modeReason;
        move(prior, 'approved', 'policy', `policy now allows it: ${p.modeReason}`, now);
        await run(prior, ex, now, 'policy');
      }
      out.push(prior);
      continue;
    }
    const a = openAction(tenantId, p, policy, now);
    existing.set(p.idempotencyKey, a);
    if (a.status === 'approved') await run(a, ex, now, 'policy');
    out.push(a);
  }
  return out;
}

/** A failed action goes back to approved only when a person who could approve it asks for a retry. */
export function retry(
  a: ActionRecord,
  policy: ResponsePolicy,
  actor: { id: string; role: Role },
  now: string,
): ActionRecord {
  if (a.status !== 'failed') throw new ActionError(`action is ${a.status}, not failed`);
  if (!policy.approverRoles[tierOf(a.riskLevel)].includes(actor.role))
    throw new ActionError(`${actor.role} cannot retry ${a.riskLevel}-risk actions`);
  move(a, 'approved', `user:${actor.id}`, 'retry', now);
  return a;
}
