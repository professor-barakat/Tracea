import { audit, loadEngineState, saveEngineState, saveAction, toRecord, withTenant } from '@tracea/db';
import { CorrelationEngine, deserializeState, RULES_V1, serializeState } from '@tracea/domain';
import type { WorkerDeps } from '../deps.js';

/**
 * Housekeeping (BE-38): expire approvals that waited too long, drop correlation partial state outside the rule
 * windows, and delete idempotency records past their expiry.
 */
export async function sweep(d: WorkerDeps): Promise<{ expired: number; idempotency: number }> {
  const now = d.now();
  const tenants = await d.system.tenant.findMany({ select: { id: true } });
  let expired = 0;
  for (const t of tenants) {
    expired += await withTenant(d.app, t.id, async (tx) => {
      const waiting = await tx.responseAction.findMany({
        where: { tenantId: t.id, status: 'awaiting_approval' },
        include: { approvals: true },
      });
      let n = 0;
      for (const row of waiting) {
        const a = toRecord(row);
        if (!a.expiresAt || Date.parse(a.expiresAt) > now.getTime()) continue;
        a.status = 'cancelled';
        a.history.push({
          at: now.toISOString(),
          from: 'awaiting_approval',
          to: 'cancelled',
          by: 'system',
          note: 'approval window expired',
        });
        if (await saveAction(tx, t.id, a, 'awaiting_approval')) {
          n++;
          await audit(tx, t.id, {
            actorType: 'system',
            action: 'response.action.expired',
            targetType: 'response_action',
            targetId: a.id,
          });
        }
      }
      const s = await loadEngineState(tx, t.id);
      if (s) {
        const e = new CorrelationEngine(RULES_V1, deserializeState(s));
        e.sweep(now.getTime());
        await saveEngineState(tx, t.id, serializeState(e.state));
      }
      return n;
    });
  }
  const idem = await d.system.idempotencyRecord.deleteMany({ where: { expiresAt: { lt: now } } });
  return { expired, idempotency: idem.count };
}
