import { describe, expect, it } from 'vitest';
import { analyzeIncident } from '../src/risk/analyze.js';
import { buildResponseContext } from '../src/response/context.js';
import { SimulatedExecutor } from '../src/response/executor.js';
import { decide, openAction, respond, retry, rollBack, ActionError, run } from '../src/response/lifecycle.js';
import { planResponse } from '../src/response/playbooks.js';
import { DEFAULT_POLICY, decideMode, policyFromEnv } from '../src/response/policy.js';
import type { ActionTarget, ProposedAction } from '../src/response/types.js';
import { runApt29 } from './helpers/scenario.js';

const T = '11111111-1111-4111-8111-111111111111';
const NOW = '2020-05-02T04:00:00Z';
const dc: ActionTarget = {
  type: 'asset',
  id: 'dc',
  label: 'NEWYORK',
  facts: { role: 'domain_controller', criticality: 'critical' },
};
const ws: ActionTarget = {
  type: 'asset',
  id: 'ws',
  label: 'SCRANTON',
  facts: { criticality: 'medium', role: 'workstation' },
};
const admin: ActionTarget = {
  type: 'identity',
  id: 'adm',
  label: 'DMEVALS\\mscott',
  facts: { privileged: true, kind: 'user' },
};
const user: ActionTarget = {
  type: 'identity',
  id: 'usr',
  label: 'DMEVALS\\pbeesly',
  facts: { privileged: false, kind: 'user' },
};

describe('response policy', () => {
  it('runs workstation isolation automatically but holds the domain controller and admin accounts for approval', () => {
    expect(decideMode(DEFAULT_POLICY, 'isolate_host', ws, 70).mode).toBe('auto');
    expect(decideMode(DEFAULT_POLICY, 'isolate_host', dc, 70)).toMatchObject({
      mode: 'approval_required',
      risk: 'critical',
    });
    expect(decideMode(DEFAULT_POLICY, 'disable_account', admin, 70)).toMatchObject({
      mode: 'approval_required',
      risk: 'critical',
    });
    expect(decideMode(DEFAULT_POLICY, 'disable_account', user, 70).mode).toBe('auto');
  });
  it('holds even safe actions when the incident risk is below the threshold, but never evidence collection', () => {
    expect(decideMode(DEFAULT_POLICY, 'isolate_host', ws, 40).mode).toBe('approval_required');
    expect(decideMode(DEFAULT_POLICY, 'collect_triage', dc, 10).mode).toBe('auto');
  });
  it('reads modes and the kill switch from the environment', () => {
    const p = policyFromEnv({ RESPONSE_MODE_MEDIUM: 'approval_required', RESPONSE_MODE_CRITICAL: 'manual' });
    expect(decideMode(p, 'isolate_host', ws, 90).mode).toBe('approval_required');
    expect(decideMode(p, 'isolate_host', dc, 90).mode).toBe('manual');
    expect(decideMode(policyFromEnv({ RESPONSE_KILL_SWITCH: 'true' }), 'collect_triage', ws, 90).mode).toBe('manual');
    // fully automatic, including crown jewels, only if both are switched explicitly
    const full = policyFromEnv({
      RESPONSE_MODE_HIGH: 'auto',
      RESPONSE_MODE_CRITICAL: 'auto',
      RESPONSE_CROWN_JEWELS_NEED_APPROVAL: 'false',
    });
    expect(decideMode(full, 'isolate_host', dc, 90).mode).toBe('auto');
  });
});

const proposal = (t: ActionTarget, over: Partial<ProposedAction> = {}): ProposedAction => {
  const d = decideMode(DEFAULT_POLICY, 'isolate_host', t, 80);
  return {
    incidentId: 'inc',
    playbookId: 'PB',
    actionType: 'isolate_host',
    target: t,
    params: {},
    riskLevel: d.risk,
    mode: d.mode,
    reason: 'r',
    modeReason: d.why,
    proposedBy: 'system',
    idempotencyKey: `k-${t.id}`,
    evidenceEventIds: [],
    ...over,
  };
};

describe('action lifecycle', () => {
  it('approval rules: role, no self-approval, reason to reject, expiry', () => {
    const a = openAction(T, proposal(dc, { proposedBy: 'user:u1' }), DEFAULT_POLICY, NOW);
    expect(a.status).toBe('awaiting_approval');
    expect(() => decide(a, DEFAULT_POLICY, { id: 'u2', role: 'analyst' }, 'approve', null, NOW)).toThrow(ActionError);
    expect(() => decide(a, DEFAULT_POLICY, { id: 'u1', role: 'soc_manager' }, 'approve', null, NOW)).toThrow(
      /proposed/,
    );
    expect(() => decide(a, DEFAULT_POLICY, { id: 'u3', role: 'soc_manager' }, 'reject', '', NOW)).toThrow(/reason/);
    decide(a, DEFAULT_POLICY, { id: 'u3', role: 'soc_manager' }, 'approve', 'ok', NOW);
    expect(a.status).toBe('approved');
    const b = openAction(T, proposal(dc, { idempotencyKey: 'k2' }), DEFAULT_POLICY, NOW);
    expect(() =>
      decide(b, DEFAULT_POLICY, { id: 'u3', role: 'admin' }, 'approve', null, '2020-05-02T06:00:00Z'),
    ).toThrow(/expired/);
    expect(b.status).toBe('cancelled');
  });
  it('runs, is idempotent, rolls back, and records every step', async () => {
    const ex = new SimulatedExecutor();
    const a = openAction(T, proposal(ws), DEFAULT_POLICY, NOW);
    await run(a, ex, NOW);
    expect(a.status).toBe('succeeded');
    expect(ex.state.isolated.has('ws')).toBe(true);
    await rollBack(a, ex, { id: 'u1', role: 'analyst' }, 'false positive', NOW);
    expect(a.status).toBe('rolled_back');
    expect(ex.state.isolated.has('ws')).toBe(false);
    expect(a.history.map((h) => h.to)).toEqual(['proposed', 'approved', 'executing', 'succeeded', 'rolled_back']);
    await expect(run(a, ex, NOW)).rejects.toThrow(ActionError);
  });
  it('a failed action can be retried after a person re-approves it', async () => {
    const ex = new SimulatedExecutor();
    ex.failNext = 'isolate_host';
    const a = openAction(T, proposal(ws), DEFAULT_POLICY, NOW);
    await run(a, ex, NOW);
    expect(a.status).toBe('failed');
    expect(() => retry(a, DEFAULT_POLICY, { id: 'v', role: 'viewer' }, NOW)).toThrow(ActionError);
    retry(a, DEFAULT_POLICY, { id: 'u1', role: 'analyst' }, NOW);
    await run(a, ex, NOW);
    expect(a.status).toBe('succeeded');
  });
});

describe('APT29 automatic response (demo policy, simulated)', () => {
  it('day 1: contains the workstations automatically and holds anything on the domain controller', async () => {
    const r = runApt29(1);
    const events = new Map(r.events.map((e) => [e.event_id, e]));
    const inc = r.incidents[0]!;
    const risk = analyzeIncident(r.graph, inc, inc.lastSeen).risk.score;
    const plan = planResponse(buildResponseContext(r.graph, inc, events, risk), DEFAULT_POLICY);
    const ex = new SimulatedExecutor();
    const recs = await respond(T, plan, DEFAULT_POLICY, ex, NOW);
    const isolated = [...ex.state.isolated].map((id) => r.graph.nodes.get(id)?.props.hostname);
    expect(isolated).toEqual(expect.arrayContaining(['SCRANTON', 'NASHUA']));
    expect(isolated).not.toContain('NEWYORK');
    expect(recs.some((a) => a.actionType === 'reset_password' && a.target.label.endsWith('pbeesly'))).toBe(true);
    expect(
      recs
        .filter((a) => a.target.facts.role === 'domain_controller' && a.actionType !== 'collect_triage')
        .every((a) => a.status === 'awaiting_approval'),
    ).toBe(true);
    // replaying the same plan changes nothing
    const again = await respond(T, plan, DEFAULT_POLICY, ex, NOW, new Map(recs.map((a) => [a.idempotencyKey, a])));
    expect(again.map((a) => a.status)).toEqual(recs.map((a) => a.status));
  });
  it('day 2: the account added during the attack is removed from its group or disabled', async () => {
    const r = runApt29(2);
    const events = new Map(r.events.map((e) => [e.event_id, e]));
    const inc = r.incidents.find((i) => i.ruleIds.includes('R5_ACCOUNT_MANIPULATION'))!;
    const risk = analyzeIncident(r.graph, inc, inc.lastSeen).risk.score;
    const plan = planResponse(buildResponseContext(r.graph, inc, events, risk), DEFAULT_POLICY);
    expect(
      plan.some(
        (p) =>
          (p.actionType === 'disable_account' || p.actionType === 'remove_group_member') &&
          /toby/i.test(p.target.label),
      ),
    ).toBe(true);
  });
});

describe('re-planning when the incident risk rises', () => {
  it('lets the policy approve and run an action that waited only for the risk threshold', async () => {
    const proposal = (risk: number): ProposedAction => {
      const d = decideMode(DEFAULT_POLICY, 'isolate_host', ws, risk);
      return {
        incidentId: 'inc',
        playbookId: 'PB_TEST',
        actionType: 'isolate_host',
        target: ws,
        params: {},
        riskLevel: d.risk,
        mode: d.mode,
        reason: 'test',
        modeReason: d.why,
        proposedBy: 'system',
        idempotencyKey: 'k1',
        evidenceEventIds: [],
      };
    };
    const ex = new SimulatedExecutor();
    const existing = new Map();
    const [first] = await respond(T, [proposal(40)], DEFAULT_POLICY, ex, NOW, existing);
    expect(first!.status).toBe('awaiting_approval');
    const [again] = await respond(T, [proposal(70)], DEFAULT_POLICY, ex, NOW, existing);
    expect(again!.id).toBe(first!.id);
    expect(again!.status).toBe('succeeded');
    expect(again!.history.map((h) => h.to)).toEqual([
      'proposed',
      'awaiting_approval',
      'approved',
      'executing',
      'succeeded',
    ]);
  });
});
