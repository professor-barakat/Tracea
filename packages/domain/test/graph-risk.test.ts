import { describe, expect, it } from 'vitest';
import { Graph } from '../src/graph/graph.js';
import { attackPaths, blastRadius } from '../src/graph/paths.js';
import { analyzeIncident } from '../src/risk/analyze.js';
import { scoreIncident } from '../src/risk/score.js';
import { runApt29 } from './helpers/scenario.js';

const T = '11111111-1111-4111-8111-111111111111';
const u = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const edge = (type: string, from: [string, number], to: [string, number], cls = 'OBSERVED', conf = 1) => ({
  schema_version: '1.0' as const,
  command_id: u(9000 + Math.floor(Math.random() * 999)),
  tenant_id: T,
  projection_version: 1,
  issued_at: '2020-05-02T00:00:00Z',
  kind: 'upsert_edge' as const,
  edge: {
    type,
    from: { label: from[0], id: u(from[1]) },
    to: { label: to[0], id: u(to[1]) },
    evidence_class: cls,
    confidence: conf,
    first_seen: '2020-05-01T00:00:00Z',
    last_seen: '2020-05-01T00:00:00Z',
    evidence_refs: ['x'],
  },
});

function toyGraph() {
  const g = new Graph();
  g.upsertNode({ label: 'Asset', id: u(1), properties: { hostname: 'WS1', criticality: 'medium' } });
  g.upsertNode({ label: 'Asset', id: u(2), properties: { hostname: 'WS2', criticality: 'medium' } });
  g.upsertNode({
    label: 'Asset',
    id: u(3),
    properties: { hostname: 'DC', role: 'domain_controller', criticality: 'critical' },
  });
  g.upsertNode({ label: 'Identity', id: u(10), properties: { name: 'alice' } });
  g.upsertNode({ label: 'Identity', id: u(11), properties: { name: 'admin', privileged: true } });
  for (const c of [
    edge('HAS_SESSION', ['Asset', 1], ['Identity', 10]),
    edge('AUTHENTICATED_TO', ['Identity', 10], ['Asset', 2]),
    edge('HAS_SESSION', ['Asset', 2], ['Identity', 11], 'INFERRED', 0.8),
    edge('ADMIN_TO', ['Identity', 11], ['Asset', 3], 'POTENTIAL', 0.9),
  ] as never[])
    g.apply(c);
  return g;
}

describe('attack paths and blast radius', () => {
  it('stops at observed+inferred by default and reaches the DC only in what-if mode', () => {
    const g = toyGraph();
    expect(attackPaths(g, [u(1)]).paths.map((p) => p.nodes.at(-1))).toEqual([u(11)]); // privileged identity is a crown jewel
    const wi = attackPaths(g, [u(1)], (n) => n.id === u(3), { classes: ['OBSERVED', 'INFERRED', 'POTENTIAL'] });
    expect(wi.paths).toHaveLength(1);
    expect(wi.paths[0]!.hops.map((h) => h.via)).toEqual(['HAS_SESSION', 'AUTHENTICATED_TO', 'HAS_SESSION', 'ADMIN_TO']);
    expect(wi.paths[0]!.weakestClass).toBe('POTENTIAL');
  });
  it('respects max depth and retired edges', () => {
    const g = toyGraph();
    expect(
      attackPaths(g, [u(1)], (n) => n.id === u(3), { classes: ['OBSERVED', 'INFERRED', 'POTENTIAL'], maxDepth: 3 })
        .paths,
    ).toHaveLength(0);
    g.apply({
      ...edge('AUTHENTICATED_TO', ['Identity', 10], ['Asset', 2]),
      kind: 'retire_edge',
      edge: { ...edge('AUTHENTICATED_TO', ['Identity', 10], ['Asset', 2]).edge, valid_until: '2020-05-01T12:00:00Z' },
    } as never);
    expect(blastRadius(g, [u(1)], { at: '2020-05-02T00:00:00Z' }).summary.assets).toBe(0);
    expect(blastRadius(g, [u(1)], { at: '2020-05-01T06:00:00Z' }).summary.assets).toBe(1);
  });
});

describe('risk score', () => {
  const base = {
    severity: 'high' as const,
    confidence: 0.9,
    tactics: ['execution'],
    assetCriticalities: ['medium'],
    privilegedIdentities: 0,
    hostsInvolved: 1,
    blast: { crownJewels: 0, criticalAssets: 0, assets: 0 },
    bestPathToCrownJewel: null,
    crownJewelInvolved: false,
    exploitableVulns: 0,
    lastSeen: '2020-05-02T00:00:00Z',
    now: '2020-05-02T01:00:00Z',
  };
  it('is the sum of its listed factors, scaled by confidence, and deterministic', () => {
    const r = scoreIncident(base);
    const sum = r.factors.reduce((s, f) => s + f.contribution, 0);
    expect(r.score).toBe(Math.round(sum * (0.5 + 0.5 * 0.9)));
    expect(scoreIncident(base).inputsHash).toBe(r.inputsHash);
  });
  it('goes up with stage, privilege and a path to a crown jewel, and down with age and low confidence', () => {
    const r0 = scoreIncident(base).score;
    expect(scoreIncident({ ...base, tactics: ['lateral-movement'] }).score).toBeGreaterThan(r0);
    expect(scoreIncident({ ...base, privilegedIdentities: 1 }).score).toBeGreaterThan(r0);
    expect(
      scoreIncident({ ...base, bestPathToCrownJewel: { hops: 2, weakestClass: 'OBSERVED' } }).score,
    ).toBeGreaterThan(r0);
    expect(scoreIncident({ ...base, now: '2020-05-06T00:00:00Z' }).score).toBeLessThan(r0);
    expect(scoreIncident({ ...base, confidence: 0.3 }).score).toBeLessThan(r0);
  });
});

describe('APT29 end to end through the graph', () => {
  const d1 = runApt29(1, { validateGraph: true });
  const d2 = runApt29(2, { validateGraph: true });
  it('every graph command matches the contract', () => {
    expect(d1.invalid).toBe(0);
    expect(d2.invalid).toBe(0);
  });
  it('day 1: lateral movement is in the graph as an inferred admin right of pbeesly to NASHUA', () => {
    const name = (id: string) => d1.graph.nodes.get(id)?.props;
    const admin = [...d1.graph.edges.values()].filter(
      (e) => e.type === 'ADMIN_TO' && e.evidenceClass === 'INFERRED' && e.derivation?.includes('R3:'),
    );
    expect(admin.some((e) => name(e.from)?.name === 'pbeesly' && name(e.to)?.hostname === 'NASHUA')).toBe(true);
  });
  it('day 2: the account manipulation incident has an observed path to the domain controller', () => {
    const inc = d2.incidents.find((i) => i.ruleIds.includes('R5_ACCOUNT_MANIPULATION'))!;
    const a = analyzeIncident(d2.graph, inc, inc.lastSeen);
    expect(a.paths[0]!.weakestClass).toBe('OBSERVED');
    expect(d2.graph.nodes.get(a.paths[0]!.nodes.at(-1)!)?.props.hostname).toBe('NEWYORK');
    expect(a.risk.score).toBeGreaterThanOrEqual(60);
    expect(analyzeIncident(d2.graph, inc, inc.lastSeen, true).blast.summary.crownJewels).toBeGreaterThanOrEqual(
      a.blast.summary.crownJewels,
    );
  });
  it('every incident gets a high risk score with a reason per factor', () => {
    for (const r of [d1, d2])
      for (const inc of r.incidents) {
        const a = analyzeIncident(r.graph, inc, inc.lastSeen);
        expect(a.risk.score).toBeGreaterThanOrEqual(60);
        expect(a.risk.factors.every((f) => f.reason.length > 0)).toBe(true);
      }
  });
});
