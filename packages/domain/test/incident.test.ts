import { describe, expect, it } from 'vitest';
import type { RuleMatch } from '../src/correlation/types.js';
import { IncidentGrouper } from '../src/incident/grouping.js';
import { assertTransition, canTransition, onNewEvidence, TransitionError } from '../src/incident/state-machine.js';

const T = '11111111-1111-4111-8111-111111111111';
const match = (
  key: string,
  at: string,
  ents: { type: 'asset' | 'identity' | 'ip'; id: string }[],
  sev: RuleMatch['severity'] = 'high',
): RuleMatch => ({
  ruleId: `R_${key}`,
  ruleVersion: 1,
  matchKey: key,
  eventIds: [`e-${key}`],
  triggerEventId: `e-${key}`,
  firstSeen: at,
  lastSeen: at,
  severity: sev,
  confidence: 0.8,
  techniques: ['T1059.001'],
  tactics: ['execution'],
  entities: ents.map((e) => ({ ...e, label: e.id, role: 'host' as const, resolved: true })),
  title: key,
  explanation: [{ step: 'x', eventId: `e-${key}`, at, summary: 'x' }],
});

describe('incident state machine', () => {
  it('allows the normal path and blocks skips', () => {
    expect(canTransition('new', 'investigating', 'analyst').ok).toBe(true);
    expect(canTransition('new', 'closed', 'analyst').ok).toBe(false);
    expect(canTransition('investigating', 'resolved', 'viewer').ok).toBe(false);
  });
  it('requires a reason to resolve or mark false positive, and an admin to reopen closed', () => {
    expect(() => assertTransition('investigating', 'resolved', 'analyst')).toThrow(TransitionError);
    expect(() => assertTransition('investigating', 'resolved', 'analyst', 'host reimaged')).not.toThrow();
    expect(canTransition('closed', 'investigating', 'analyst').ok).toBe(false);
    expect(canTransition('closed', 'investigating', 'admin').ok).toBe(true);
  });
  it('reopens a recently resolved incident on new evidence, not a closed one', () => {
    expect(onNewEvidence('resolved', '2020-05-02T00:00:00Z', '2020-05-02T05:00:00Z')).toEqual({
      status: 'investigating',
      reopened: true,
      attach: true,
    });
    expect(onNewEvidence('closed', '2020-05-02T00:00:00Z', '2020-05-02T05:00:00Z').attach).toBe(false);
    expect(onNewEvidence('triaged', '2020-05-02T00:00:00Z', '2020-05-02T05:00:00Z').attach).toBe(true);
  });
});

describe('incident grouping', () => {
  it('joins matches that share an entity within the gap and keeps unrelated ones apart', () => {
    const g = new IncidentGrouper();
    const a = g.add(T, match('a', '2020-05-02T03:00:00Z', [{ type: 'asset', id: 'h1' }]));
    const b = g.add(
      T,
      match('b', '2020-05-02T03:10:00Z', [
        { type: 'asset', id: 'h1' },
        { type: 'identity', id: 'u1' },
      ]),
    );
    const c = g.add(T, match('c', '2020-05-02T03:20:00Z', [{ type: 'asset', id: 'h9' }]));
    expect(a.created).toBe(true);
    expect(b.incident.id).toBe(a.incident.id);
    expect(c.created).toBe(true);
    expect(g.incidents.filter((i) => i.open)).toHaveLength(2);
  });
  it('merges two incidents when a match bridges them, into the older one', () => {
    const g = new IncidentGrouper();
    const a = g.add(T, match('a', '2020-05-02T03:00:00Z', [{ type: 'asset', id: 'h1' }]));
    g.add(T, match('b', '2020-05-02T03:05:00Z', [{ type: 'asset', id: 'h2' }]));
    const bridge = g.add(
      T,
      match('c', '2020-05-02T03:10:00Z', [
        { type: 'asset', id: 'h1' },
        { type: 'asset', id: 'h2' },
      ]),
    );
    expect(bridge.incident.id).toBe(a.incident.id);
    expect(bridge.merged).toHaveLength(1);
    expect(g.incidents).toHaveLength(1);
  });
  it('does not link on unresolved IPs, and is idempotent per match key', () => {
    const g = new IncidentGrouper();
    const m = match('a', '2020-05-02T03:00:00Z', [{ type: 'ip', id: '10.0.0.9' }]);
    m.entities[0]!.resolved = false;
    g.add(T, m);
    const m2 = match('b', '2020-05-02T03:01:00Z', [{ type: 'ip', id: '10.0.0.9' }]);
    m2.entities[0]!.resolved = false;
    expect(g.add(T, m2).created).toBe(true);
    expect(g.add(T, m).created).toBe(false);
    expect(g.incidents).toHaveLength(2);
  });
  it('does not link across a long gap', () => {
    const g = new IncidentGrouper();
    g.add(T, match('a', '2020-05-02T03:00:00Z', [{ type: 'asset', id: 'h1' }]));
    expect(g.add(T, match('b', '2020-05-03T03:00:00Z', [{ type: 'asset', id: 'h1' }])).created).toBe(true);
  });
});
