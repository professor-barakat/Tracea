import type { EvidenceClass } from '@tracea/contracts';
import { CLASS_RANK, type Edge, type Graph, type Node } from './graph.js';

/**
 * Attack paths and blast radius over the graph (BE-27, BE-28, SOC-10). An attacker "move" is:
 *   Identity ─ADMIN_TO/AUTHENTICATED_TO/LOGGED_ON_TO→ Asset   (holding the account gets you onto the host)
 *   Identity ─MEMBER_OF→ Group ─ADMIN_TO→ Asset              (rights through a group)
 *   Asset ─HAS_SESSION→ Identity                              (credentials left on a host can be taken)
 *   Asset ─CONNECTED_TO→ Asset                                (observed network path)
 *   Asset ⇢ Asset when their zones CAN_REACH and the target has a remote vulnerability (POTENTIAL "exploit")
 * Each hop keeps its evidence class; a path is as strong as its weakest hop and the UI says so.
 */
export interface Hop {
  from: string;
  to: string;
  via: string; // edge type, or EXPLOIT for the synthesized zone+vulnerability hop
  evidenceClass: EvidenceClass;
  confidence: number;
  derivation: string | null;
  evidenceRefs: string[];
}
export interface AttackPath {
  nodes: string[];
  hops: Hop[];
  weakestClass: EvidenceClass;
  score: number; // product of hop confidences × class factor, 0..1
}
export interface PathOptions {
  classes?: EvidenceClass[];
  maxDepth?: number;
  maxPaths?: number;
  timeoutMs?: number;
  at?: string;
}
const DEFAULTS = { classes: ['OBSERVED', 'INFERRED'] as EvidenceClass[], maxDepth: 6, maxPaths: 50, timeoutMs: 5000 };
const CLASS_FACTOR: Record<EvidenceClass, number> = { OBSERVED: 1, INFERRED: 0.85, POTENTIAL: 0.6, UNKNOWN: 0.3 };

const IDENTITY_TO_ASSET = new Set(['ADMIN_TO', 'AUTHENTICATED_TO', 'LOGGED_ON_TO']);

const hopOf = (e: Edge, via = e.type): Hop => ({
  from: e.from,
  to: e.to,
  via,
  evidenceClass: e.evidenceClass,
  confidence: e.confidence,
  derivation: e.derivation,
  evidenceRefs: e.evidenceRefs.slice(0, 20),
});

export function moves(g: Graph, id: string, classes: Set<EvidenceClass>, at?: string): Hop[] {
  const n = g.nodes.get(id);
  if (!n) return [];
  const out = g.out(id, classes, at);
  if (n.label === 'Identity')
    return out.filter((e) => IDENTITY_TO_ASSET.has(e.type) || e.type === 'MEMBER_OF').map((e) => hopOf(e));
  if (n.label === 'Group')
    return out.filter((e) => e.type === 'ADMIN_TO' || e.type === 'MEMBER_OF').map((e) => hopOf(e));
  if (n.label !== 'Asset') return [];
  const hops = out
    .filter((e) => e.type === 'HAS_SESSION' || (e.type === 'CONNECTED_TO' && g.nodes.get(e.to)?.label === 'Asset'))
    .map((e) => hopOf(e));
  if (classes.has('POTENTIAL')) {
    const all = new Set<EvidenceClass>(['OBSERVED', 'INFERRED', 'POTENTIAL']);
    for (const z of g.out(id, all, at).filter((e) => e.type === 'IN_ZONE')) {
      for (const reach of g.out(z.to, all, at).filter((e) => e.type === 'CAN_REACH')) {
        for (const member of g.in(reach.to, all, at).filter((e) => e.type === 'IN_ZONE' && e.from !== id)) {
          const vulns = g
            .out(member.from, all, at)
            .filter((e) => e.type === 'HAS_VULNERABILITY' && g.nodes.get(e.to)?.props.remote === true);
          if (!vulns.length) continue;
          const v = g.nodes.get(vulns[0]!.to)!;
          hops.push({
            from: id,
            to: member.from,
            via: 'EXPLOIT',
            evidenceClass: 'POTENTIAL',
            confidence: Math.min(reach.confidence, vulns[0]!.confidence) * 0.8,
            derivation: `zone ${String(g.nodes.get(z.to)?.props.name)} can reach ${String(g.nodes.get(reach.to)?.props.name)} (${reach.derivation}); target has ${String(v.props.cve)}`,
            evidenceRefs: ['reference'],
          });
        }
      }
    }
  }
  return hops;
}

export function isCrownJewel(n: Node | undefined): boolean {
  if (!n) return false;
  if (n.label === 'Asset') return n.props.criticality === 'critical' || n.props.role === 'domain_controller';
  if (n.label === 'Identity') return n.props.privileged === true;
  return false;
}

const weakest = (hops: Hop[]): EvidenceClass =>
  hops.reduce<EvidenceClass>((w, h) => (CLASS_RANK[h.evidenceClass] < CLASS_RANK[w] ? h.evidenceClass : w), 'OBSERVED');
const scoreOf = (hops: Hop[]) => hops.reduce((s, h) => s * h.confidence * CLASS_FACTOR[h.evidenceClass], 1);

/** All simple paths from any source to any target (default: crown jewels), best first. */
export function attackPaths(
  g: Graph,
  sources: string[],
  isTarget: (n: Node) => boolean = isCrownJewel,
  opts: PathOptions = {},
): { paths: AttackPath[]; truncated: boolean } {
  const o = { ...DEFAULTS, ...opts };
  const classes = new Set(o.classes);
  const deadline = Date.now() + o.timeoutMs;
  const found: AttackPath[] = [];
  let truncated = false;
  const dfs = (path: string[], hops: Hop[]) => {
    if (Date.now() > deadline || found.length >= o.maxPaths * 4) {
      truncated = true;
      return;
    }
    const here = path[path.length - 1]!;
    if (hops.length > 0 && isTarget(g.nodes.get(here)!)) {
      found.push({ nodes: [...path], hops: [...hops], weakestClass: weakest(hops), score: scoreOf(hops) });
      return; // a path ends at the first crown jewel it reaches
    }
    if (hops.length >= o.maxDepth) return;
    // collapse parallel edges to the same next node: keep the strongest
    const best = new Map<string, Hop>();
    for (const h of moves(g, here, classes, o.at)) {
      const p = best.get(h.to);
      if (
        !p ||
        CLASS_RANK[h.evidenceClass] > CLASS_RANK[p.evidenceClass] ||
        (h.evidenceClass === p.evidenceClass && h.confidence > p.confidence)
      )
        best.set(h.to, h);
    }
    for (const h of best.values()) {
      if (path.includes(h.to)) continue;
      path.push(h.to);
      hops.push(h);
      dfs(path, hops);
      path.pop();
      hops.pop();
    }
  };
  for (const s of sources) if (g.nodes.has(s)) dfs([s], []);
  found.sort(
    (a, b) => b.score - a.score || a.hops.length - b.hops.length || a.nodes.join().localeCompare(b.nodes.join()),
  );
  if (found.length > o.maxPaths) truncated = true;
  return { paths: found.slice(0, o.maxPaths), truncated };
}

export interface Reached {
  id: string;
  label: string;
  hops: number;
  weakestClass: EvidenceClass;
  path: Hop[];
  crownJewel: boolean;
}
export interface BlastRadius {
  sources: string[];
  reached: Reached[];
  summary: {
    assets: number;
    identities: number;
    crownJewels: number;
    criticalAssets: number;
    privilegedIdentities: number;
  };
}

/** Everything an attacker holding the sources could reach, with the shortest strongest path to each. */
export function blastRadius(g: Graph, sources: string[], opts: PathOptions = {}): BlastRadius {
  const o = { ...DEFAULTS, ...opts };
  const classes = new Set(o.classes);
  const best = new Map<string, { hops: Hop[]; cls: EvidenceClass }>();
  const queue: string[] = [];
  for (const s of sources)
    if (g.nodes.has(s)) {
      best.set(s, { hops: [], cls: 'OBSERVED' });
      queue.push(s);
    }
  while (queue.length) {
    const cur = queue.shift()!;
    const curBest = best.get(cur)!;
    if (curBest.hops.length >= o.maxDepth) continue;
    for (const h of moves(g, cur, classes, o.at)) {
      const cls = CLASS_RANK[h.evidenceClass] < CLASS_RANK[curBest.cls] ? h.evidenceClass : curBest.cls;
      const prev = best.get(h.to);
      const better =
        !prev ||
        CLASS_RANK[cls] > CLASS_RANK[prev.cls] ||
        (cls === prev.cls && curBest.hops.length + 1 < prev.hops.length);
      if (!better) continue;
      best.set(h.to, { hops: [...curBest.hops, h], cls });
      queue.push(h.to);
    }
  }
  const reached: Reached[] = [];
  for (const [id, b] of best) {
    if (sources.includes(id)) continue;
    const n = g.nodes.get(id)!;
    if (n.label !== 'Asset' && n.label !== 'Identity') continue;
    reached.push({
      id,
      label: n.label,
      hops: b.hops.length,
      weakestClass: b.cls,
      path: b.hops,
      crownJewel: isCrownJewel(n),
    });
  }
  reached.sort((a, b) => Number(b.crownJewel) - Number(a.crownJewel) || a.hops - b.hops || a.id.localeCompare(b.id));
  const nodesOf = (l: string) => reached.filter((r) => r.label === l);
  return {
    sources,
    reached,
    summary: {
      assets: nodesOf('Asset').length,
      identities: nodesOf('Identity').length,
      crownJewels: reached.filter((r) => r.crownJewel).length,
      criticalAssets: nodesOf('Asset').filter((r) => g.nodes.get(r.id)?.props.criticality === 'critical').length,
      privilegedIdentities: nodesOf('Identity').filter((r) => g.nodes.get(r.id)?.props.privileged === true).length,
    },
  };
}
