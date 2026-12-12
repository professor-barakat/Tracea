import { describe, expect, it } from 'vitest';
import { DEFAULT_POLICY } from '../src/response/policy.js';
import { predictNextSteps, preemptiveProposals } from '../src/predict/next-step.js';
import { runApt29 } from './helpers/scenario.js';

describe('attacker next-step prediction', () => {
  const d2 = runApt29(2);
  const inc = d2.incidents.find((i) => i.title.includes('Account manipulation'))!;
  const p = predictNextSteps(d2.graph, inc);

  it('ranks the domain controller first when an observed connection leads there', () => {
    expect(p.targets[0]!.name).toBe('NEWYORK');
    expect(p.targets[0]!.crown_jewel).toBe(true);
    expect(p.targets[0]!.hops[0]!.evidence_class).toBe('OBSERVED');
    // Nothing the attacker already holds is predicted as a next step.
    const held = new Set(p.foothold.map((f) => f.id));
    expect(p.targets.every((t) => !held.has(t.id))).toBe(true);
    expect(p.targets.every((t, i) => i === 0 || t.likelihood <= p.targets[i - 1]!.likelihood)).toBe(true);
  });

  it('predicts techniques that follow the ones seen and never repeats one already seen', () => {
    expect(p.techniques.length).toBeGreaterThan(2);
    const seenParents = new Set(inc.techniques.map((t) => t.split('.')[0]));
    expect(p.techniques.every((t) => !seenParents.has(t.technique_id.split('.')[0]))).toBe(true);
    expect(p.techniques.some((t) => t.because.length > 0)).toBe(true);
  });

  it('turns the best target into a pre-emptive action that goes through the approval policy', () => {
    expect(p.preemptive[0]).toMatchObject({ action: 'isolate_host', target: { label: 'SCRANTON' } });
    const props = preemptiveProposals(inc.id, p, DEFAULT_POLICY, 90);
    expect(props[0]!.playbookId).toBe('PB_PREEMPT_NEXT_STEP@1');
    expect(props[0]!.reason).toContain('NEWYORK');
    // Same idempotency key as a playbook action on the same target, so it is never created twice.
    expect(props[0]!.idempotencyKey).toMatch(/^[0-9a-f]{64}$/);
    expect(new Set(props.map((x) => x.idempotencyKey)).size).toBe(props.length);
  });

  it('can leave out possible-but-unseen moves', () => {
    const strict = predictNextSteps(d2.graph, inc, { potential: false });
    expect(strict.targets.every((t) => t.hops.every((h) => h.evidence_class !== 'POTENTIAL'))).toBe(true);
  });
});
