import type { ActionRecord, ActionStatus, ProposedAction } from '@tracea/domain';
import type { Prisma } from '@prisma/client';
import type { Tx } from '../index.js';

type Row = Prisma.ResponseActionGetPayload<{ include: { approvals: true } }>;

interface StoredParams {
  facts?: Record<string, string | number | boolean | null>;
  evidence_event_ids?: string[];
  mode_reason?: string;
  expires_at?: string | null;
  history?: ActionRecord['history'];
  params?: Record<string, unknown>;
}

/** Database row ⇄ domain record. Fields the table has no column for live in `params`. */
export function toRecord(r: Row): ActionRecord {
  const p = (r.params ?? {}) as StoredParams;
  return {
    id: r.id,
    incidentId: r.incidentId,
    playbookId: r.playbookId,
    actionType: r.actionType as ActionRecord['actionType'],
    target: {
      type: r.targetType as ActionRecord['target']['type'],
      id: r.targetId,
      label: r.targetLabel,
      facts: p.facts ?? {},
    },
    params: p.params ?? {},
    riskLevel: r.riskLevel,
    mode: r.mode,
    reason: r.reason,
    modeReason: p.mode_reason ?? '',
    proposedBy: r.proposedBy as ActionRecord['proposedBy'],
    idempotencyKey: r.idempotencyKey,
    evidenceEventIds: p.evidence_event_ids ?? [],
    status: r.status as ActionStatus,
    createdAt: r.createdAt.toISOString(),
    expiresAt: p.expires_at ?? null,
    approvals: r.approvals.map((a) => ({
      by: a.decidedBy,
      role: ((a.comment ?? '').match(/^\[role:(\w+)\]/)?.[1] ?? 'analyst') as never,
      decision: a.decision as 'approve' | 'reject',
      comment: (a.comment ?? '').replace(/^\[role:\w+\]\s?/, '') || null,
      at: a.decidedAt.toISOString(),
    })),
    result: (r.result ?? null) as Record<string, unknown> | null,
    rollback: (r.rollback ?? null) as Record<string, unknown> | null,
    history: p.history ?? [],
  };
}

const storedParams = (
  a: ActionRecord | (ProposedAction & { expiresAt?: string | null; history?: ActionRecord['history'] }),
): Prisma.InputJsonValue =>
  JSON.parse(
    JSON.stringify({
      facts: a.target.facts,
      evidence_event_ids: a.evidenceEventIds,
      mode_reason: a.modeReason,
      expires_at: a.expiresAt ?? null,
      history: a.history ?? [],
      params: a.params,
    }),
  ) as Prisma.InputJsonValue;

export async function insertAction(tx: Tx, tenantId: string, a: ActionRecord): Promise<void> {
  await tx.responseAction.create({
    data: {
      id: a.id,
      tenantId,
      incidentId: a.incidentId,
      playbookId: a.playbookId,
      actionType: a.actionType,
      targetType: a.target.type,
      targetId: a.target.id,
      targetLabel: a.target.label,
      params: storedParams(a),
      mode: a.mode,
      status: a.status,
      riskLevel: a.riskLevel,
      reason: a.reason,
      proposedBy: a.proposedBy,
      idempotencyKey: a.idempotencyKey,
      executor: 'simulated',
      result: (a.result ?? undefined) as Prisma.InputJsonValue | undefined,
      rollback: (a.rollback ?? undefined) as Prisma.InputJsonValue | undefined,
    },
  });
}

/** Save status, result and history; add approvals that are not stored yet. Optimistic on the previous status. */
export async function saveAction(
  tx: Tx,
  tenantId: string,
  a: ActionRecord,
  previousStatus: ActionStatus,
): Promise<boolean> {
  const res = await tx.responseAction.updateMany({
    where: { id: a.id, tenantId, status: previousStatus },
    data: {
      status: a.status,
      mode: a.mode,
      params: storedParams(a),
      result: (a.result ?? undefined) as Prisma.InputJsonValue | undefined,
      rollback: (a.rollback ?? undefined) as Prisma.InputJsonValue | undefined,
    },
  });
  if (res.count !== 1) return false;
  const have = new Set(
    (await tx.approval.findMany({ where: { actionId: a.id }, select: { decidedBy: true } })).map((x) => x.decidedBy),
  );
  for (const ap of a.approvals)
    if (!have.has(ap.by))
      await tx.approval.create({
        data: {
          tenantId,
          actionId: a.id,
          decidedBy: ap.by,
          decision: ap.decision,
          comment: `[role:${ap.role}] ${ap.comment ?? ''}`.trim(),
          decidedAt: new Date(ap.at),
        },
      });
  return true;
}

export async function loadAction(tx: Tx, id: string): Promise<ActionRecord | null> {
  const r = await tx.responseAction.findUnique({ where: { id }, include: { approvals: true } });
  return r ? toRecord(r) : null;
}
