import type { EvidenceClass } from '@tracea/contracts';
import { MAPPINGS } from '../attack/mappings.js';
import type { Graph, Node } from '../graph/graph.js';
import { isCrownJewel, moves, type Hop } from '../graph/paths.js';
import type { IncidentDraft } from '../incident/grouping.js';
import { incidentNodeIds } from '../risk/analyze.js';
import { ACTIONS } from '../response/catalog.js';
import { decideMode, type ResponsePolicy } from '../response/policy.js';
import type { ActionTarget, ActionType, ProposedAction } from '../response/types.js';
import { sha256 } from '../util/ids.js';

/**
 * Attacker next-step prediction. Two independent guesses, both explainable:
 *  - where: the hosts and accounts one or two attacker moves away from what the incident already holds,
 *    ranked by the strength of the path (evidence class × confidence) with a boost for crown jewels;
 *  - how: the ATT&CK techniques that usually follow the ones already seen, from a small hand-written
 *    transition table, then the next kill-chain tactic not seen yet.
 * The best "where" turns into one pre-emptive action that cuts the move the attacker would use.
 */

export const PREDICTION_VERSION = 'next-step-v1';

export interface PredictedTarget {
  id: string;
  label: 'Asset' | 'Identity';
  name: string;
  likelihood: number; // 0..1
  crown_jewel: boolean;
  /** Node ids from the attacker's foothold to the target. */
  path: string[];
  names: string[];
  hops: { via: string; evidence_class: EvidenceClass; confidence: number; derivation: string | null }[];
  why: string;
}

export interface PredictedTechnique {
  technique_id: string;
  name: string;
  tactic: string;
  likelihood: number;
  because: string[]; // observed techniques that lead here
}

export interface PreemptiveStep {
  action: ActionType;
  target: ActionTarget;
  reason: string;
  for_target: string; // id of the predicted target this step protects
}

export interface NextStepPrediction {
  version: string;
  foothold: { id: string; name: string; label: string; crown_jewel: boolean }[];
  targets: PredictedTarget[];
  techniques: PredictedTechnique[];
  next_tactics: string[];
  preemptive: PreemptiveStep[];
}

const KILL_CHAIN = [
  'initial-access',
  'execution',
  'persistence',
  'privilege-escalation',
  'defense-evasion',
  'credential-access',
  'discovery',
  'lateral-movement',
  'collection',
  'command-and-control',
  'exfiltration',
  'impact',
];

/** Techniques that commonly follow each one (by parent id), from public intrusion reports and ATT&CK groups. */
const FOLLOWS: Record<string, string[]> = {
  T1566: ['T1204.002', 'T1059.001'],
  'T1036.002': ['T1204.002', 'T1059.001'],
  T1204: ['T1059.001', 'T1059.003', 'T1105'],
  T1059: ['T1105', 'T1547.001', 'T1082', 'T1003.001', 'T1071.001'],
  T1105: ['T1059.001', 'T1547.001', 'T1055'],
  T1071: ['T1105', 'T1041'],
  T1547: ['T1003.001', 'T1082', 'T1087.002'],
  T1546: ['T1003.001', 'T1021.006'],
  T1548: ['T1003.001', 'T1134.001'],
  T1134: ['T1003.001', 'T1021.002'],
  T1055: ['T1003.001', 'T1056.002'],
  T1003: ['T1550.002', 'T1021.002', 'T1078', 'T1021.006'],
  T1558: ['T1550.003', 'T1021.002'],
  T1110: ['T1078', 'T1021.001'],
  T1082: ['T1087.002', 'T1069.002', 'T1003.001'],
  T1083: ['T1005', 'T1560.001'],
  T1087: ['T1069.002', 'T1003.001', 'T1021.002'],
  T1069: ['T1003.001', 'T1021.002'],
  T1033: ['T1087.002', 'T1003.001'],
  T1135: ['T1021.002', 'T1005'],
  T1078: ['T1021.002', 'T1021.006', 'T1136.002'],
  T1550: ['T1021.002', 'T1569.002', 'T1047'],
  T1021: ['T1569.002', 'T1047', 'T1003.001', 'T1053.005'],
  T1047: ['T1003.001', 'T1560.001'],
  T1569: ['T1003.001', 'T1560.001', 'T1136.002'],
  T1053: ['T1003.001', 'T1021.002'],
  T1136: ['T1098', 'T1021.001'],
  T1098: ['T1021.001', 'T1078'],
  T1005: ['T1560.001', 'T1041'],
  T1056: ['T1078', 'T1041'],
  T1123: ['T1560.001', 'T1041'],
  T1560: ['T1041', 'T1048'],
  T1070: ['T1021.002', 'T1560.001'],
};

/** Names for techniques that the mapping table does not detect itself. */
const EXTRA: Record<string, { name: string; tactic: string }> = {
  T1566: { name: 'Phishing', tactic: 'initial-access' },
  T1041: { name: 'Exfiltration Over C2 Channel', tactic: 'exfiltration' },
  T1048: { name: 'Exfiltration Over Alternative Protocol', tactic: 'exfiltration' },
  T1082: { name: 'System Information Discovery', tactic: 'discovery' },
  T1083: { name: 'File and Directory Discovery', tactic: 'discovery' },
  T1005: { name: 'Data from Local System', tactic: 'collection' },
  T1486: { name: 'Data Encrypted for Impact', tactic: 'impact' },
};

/** Typical first technique of a tactic, used when nothing in the table points further. */
const TACTIC_DEFAULT: Record<string, string> = {
  execution: 'T1059.001',
  persistence: 'T1547.001',
  'privilege-escalation': 'T1548.002',
  'defense-evasion': 'T1070.001',
  'credential-access': 'T1003.001',
  discovery: 'T1087.002',
  'lateral-movement': 'T1021.002',
  collection: 'T1560.001',
  'command-and-control': 'T1071.001',
  exfiltration: 'T1041',
  impact: 'T1486',
};

const CLASS_FACTOR: Record<EvidenceClass, number> = { OBSERVED: 1, INFERRED: 0.85, POTENTIAL: 0.6, UNKNOWN: 0.3 };
const parent = (t: string) => t.split('.')[0]!;

function techniqueInfo(id: string): { name: string; tactic: string } {
  const m = MAPPINGS.find((x) => x.technique === id) ?? MAPPINGS.find((x) => parent(x.technique) === parent(id));
  if (m) return { name: m.technique === id ? m.name : id, tactic: m.tactics[0] ?? 'unknown' };
  return EXTRA[id] ?? EXTRA[parent(id)] ?? { name: id, tactic: 'unknown' };
}

const nameOf = (n: Node | undefined, id: string) =>
  String(n?.props.hostname ?? n?.props.name ?? n?.props.sam ?? n?.props.ip ?? id.slice(0, 8));

const pathScore = (hops: Hop[]) => hops.reduce((s, h) => s * h.confidence * CLASS_FACTOR[h.evidenceClass], 1);

export interface PredictOptions {
  /** Include POTENTIAL edges (reference admin rights, reachable vulnerable hosts). Default true. */
  potential?: boolean;
  maxDepth?: number;
  maxTargets?: number;
  maxTechniques?: number;
}

export function predictNextSteps(g: Graph, inc: IncidentDraft, opts: PredictOptions = {}): NextStepPrediction {
  const maxDepth = opts.maxDepth ?? 2;
  const classes = new Set<EvidenceClass>(
    opts.potential === false ? ['OBSERVED', 'INFERRED'] : ['OBSERVED', 'INFERRED', 'POTENTIAL'],
  );
  const sources = incidentNodeIds(inc.tenantId, inc.entities).filter((id) => g.nodes.has(id));
  const held = new Set(sources);

  // Best path to every node within maxDepth moves of the foothold.
  const best = new Map<string, { hops: Hop[]; score: number }>();
  const walk = (at: string, hops: Hop[], seen: Set<string>) => {
    if (hops.length >= maxDepth) return;
    for (const h of moves(g, at, classes)) {
      if (seen.has(h.to)) continue;
      // Machine accounts and placeholder nodes (a target known only by an id) make poor predictions.
      const to = g.nodes.get(h.to);
      if (!to || (to.label === 'Identity' && to.props.kind === 'computer') || !Object.keys(to.props).length) continue;
      const next = [...hops, h];
      const score = pathScore(next);
      const cur = best.get(h.to);
      if (!cur || score > cur.score) best.set(h.to, { hops: next, score });
      seen.add(h.to);
      walk(h.to, next, seen);
      seen.delete(h.to);
    }
  };
  for (const s of sources) walk(s, [], new Set([s]));

  const targets: PredictedTarget[] = [];
  for (const [id, b] of best) {
    if (held.has(id)) continue;
    const n = g.nodes.get(id);
    if (!n || (n.label !== 'Asset' && n.label !== 'Identity')) continue;
    if (n.label === 'Identity' && n.props.kind === 'computer') continue;
    const cj = isCrownJewel(n);
    const likelihood = Math.min(0.95, Math.round(b.score * (cj ? 1.2 : 1) * 100) / 100);
    const pathIds = [b.hops[0]!.from, ...b.hops.map((h) => h.to)];
    const names = pathIds.map((p) => nameOf(g.nodes.get(p), p));
    const weakest = b.hops.some((h) => h.evidenceClass === 'POTENTIAL')
      ? 'a possible (not yet observed) move'
      : 'moves already seen in the logs';
    targets.push({
      id,
      label: n.label as 'Asset' | 'Identity',
      name: nameOf(n, id),
      likelihood,
      crown_jewel: cj,
      path: pathIds,
      names,
      hops: b.hops.map((h) => ({
        via: h.via,
        evidence_class: h.evidenceClass,
        confidence: h.confidence,
        derivation: h.derivation,
      })),
      why: `${names.join(' → ')} through ${b.hops.map((h) => h.via).join(', ')}, ${weakest}${cj ? '; crown jewel' : ''}`,
    });
  }
  targets.sort(
    (a, b) =>
      b.likelihood - a.likelihood || Number(b.crown_jewel) - Number(a.crown_jewel) || (a.name < b.name ? -1 : 1),
  );
  const topTargets = targets.slice(0, opts.maxTargets ?? 5);

  // Techniques that usually come next.
  const seen = new Set(inc.techniques);
  const seenParents = new Set(inc.techniques.map(parent));
  const votes = new Map<string, Set<string>>();
  for (const t of inc.techniques)
    for (const nxt of FOLLOWS[parent(t)] ?? []) {
      if (seen.has(nxt) || seenParents.has(parent(nxt))) continue;
      if (!votes.has(nxt)) votes.set(nxt, new Set());
      votes.get(nxt)!.add(parent(t));
    }
  const reached = KILL_CHAIN.reduce((m, t, i) => (inc.tactics.includes(t) ? i : m), -1);
  const nextTactics = KILL_CHAIN.slice(reached + 1)
    .filter((t) => !inc.tactics.includes(t))
    .slice(0, 3);
  for (const t of nextTactics) {
    const def = TACTIC_DEFAULT[t];
    if (def && !seen.has(def) && !seenParents.has(parent(def)) && !votes.has(def)) votes.set(def, new Set());
  }
  const total = Math.max(1, inc.techniques.length);
  const techniques: PredictedTechnique[] = [...votes.entries()]
    .map(([id, by]) => {
      const info = techniqueInfo(id);
      const fromTable = by.size / total;
      const tacticBoost = nextTactics.includes(info.tactic) ? 0.15 : 0;
      return {
        technique_id: id,
        name: info.name,
        tactic: info.tactic,
        likelihood: Math.min(0.9, Math.round((0.2 + 0.6 * fromTable + tacticBoost) * 100) / 100),
        because: [...by].sort(),
      };
    })
    .sort((a, b) => b.likelihood - a.likelihood || (a.technique_id < b.technique_id ? -1 : 1))
    .slice(0, opts.maxTechniques ?? 6);

  // One pre-emptive step per top target: cut the first move out of the foothold.
  const preemptive: PreemptiveStep[] = [];
  const done = new Set<string>();
  for (const t of topTargets.slice(0, 3)) {
    if (t.likelihood < 0.3) continue;
    const step = cutFirstMove(g, t);
    if (!step) continue;
    const k = `${step.action}|${step.target.id}`;
    if (done.has(k)) continue;
    done.add(k);
    preemptive.push(step);
  }

  return {
    version: PREDICTION_VERSION,
    foothold: sources.map((id) => {
      const n = g.nodes.get(id)!;
      return { id, name: nameOf(n, id), label: n.label, crown_jewel: isCrownJewel(n) };
    }),
    targets: topTargets,
    techniques,
    next_tactics: nextTactics,
    preemptive,
  };
}

function assetTarget(g: Graph, id: string): ActionTarget {
  const n = g.nodes.get(id);
  return {
    type: 'asset',
    id,
    label: nameOf(n, id),
    facts: {
      criticality: (n?.props.criticality as string) ?? 'medium',
      role: (n?.props.role as string) ?? null,
      resolved: n?.props.resolution === undefined,
    },
  };
}

function identityTarget(g: Graph, id: string): ActionTarget {
  const n = g.nodes.get(id);
  return {
    type: 'identity',
    id,
    label: `${n?.props.domain ? `${String(n.props.domain)}\\` : ''}${String(n?.props.name ?? id)}`,
    facts: { privileged: n?.props.privileged === true, kind: (n?.props.kind as string) ?? 'user' },
  };
}

function cutFirstMove(g: Graph, t: PredictedTarget): PreemptiveStep | null {
  const from = t.path[0]!;
  const via = t.hops[0]!.via;
  const src = g.nodes.get(from);
  const pct = `${Math.round(t.likelihood * 100)}%`;
  if (src?.label === 'Identity' && src.props.kind !== 'computer')
    return {
      action: 'revoke_sessions',
      target: identityTarget(g, from),
      reason: `the attacker could use this account to reach ${t.name} next (${pct})`,
      for_target: t.id,
    };
  if (src?.label === 'Asset' && via === 'HAS_SESSION') {
    const who = t.path[1]!;
    const n = g.nodes.get(who);
    if (n?.label === 'Identity' && n.props.kind !== 'computer')
      return {
        action: 'revoke_sessions',
        target: identityTarget(g, who),
        reason: `credentials of this account sit on compromised ${nameOf(src, from)} and lead to ${t.name} (${pct})`,
        for_target: t.id,
      };
  }
  if (src?.label === 'Asset' && (via === 'CONNECTED_TO' || via === 'EXPLOIT'))
    return {
      action: 'isolate_host',
      target: assetTarget(g, from),
      reason: `the attacker could move from this host to ${t.name} next (${pct})`,
      for_target: t.id,
    };
  return null;
}

/** Turn the pre-emptive steps into proposals that go through the same approval policy as the playbooks. */
export function preemptiveProposals(
  incidentId: string,
  p: NextStepPrediction,
  policy: ResponsePolicy,
  incidentRisk: number,
  evidence: Map<string, string[]> = new Map(),
): ProposedAction[] {
  return p.preemptive
    .filter((s) => ACTIONS[s.action].target === s.target.type)
    .map((s) => {
      const key = sha256(`${incidentId}|${s.action}|${s.target.type}|${s.target.id}`);
      const d = decideMode(policy, s.action, s.target, incidentRisk);
      return {
        incidentId,
        playbookId: 'PB_PREEMPT_NEXT_STEP@1',
        actionType: s.action,
        target: s.target,
        params: { predicted_target: s.for_target, prediction: PREDICTION_VERSION },
        riskLevel: d.risk,
        mode: d.mode,
        reason: `Pre-empt the next step: ${s.reason}`,
        modeReason: d.why,
        proposedBy: 'system' as const,
        idempotencyKey: key,
        evidenceEventIds: evidence.get(s.target.id) ?? [],
      };
    });
}
