import { GraphCache, type PrismaClient } from '@tracea/db';
import {
  analyzeIncident,
  CLASS_RANK,
  incidentNodeIds,
  isCrownJewel,
  predictNextSteps,
  type Graph,
  type IncidentDraft,
} from '@tracea/domain';
import type { EvidenceClass } from '@tracea/contracts';

export interface SubgraphNode {
  id: string;
  label: string;
  name: string;
  props: Record<string, unknown>;
  crown_jewel: boolean;
  in_incident: boolean;
}
export interface SubgraphEdge {
  id: string;
  type: string;
  source: string;
  target: string;
  evidence_class: EvidenceClass;
  confidence: number;
  first_seen: string;
  last_seen: string;
  derivation: string | null;
  evidence_refs: string[];
}

const nameOf = (label: string, p: Record<string, unknown>, id: string) =>
  String(p.hostname ?? p.name ?? p.sam ?? p.image ?? p.cve ?? p.technique_id ?? p.ip ?? p.number ?? id.slice(0, 8));

/**
 * Read side of the tenant graph for the API (BE-25/BE-27). Backed by the projection log in Postgres through
 * GraphCache, so it works without Neo4j; with Neo4j deployed the same answers come from the Cypher in
 * neo4j/queries.
 */
export class GraphService {
  private cache = new GraphCache();
  constructor(private db: PrismaClient) {}

  get(tenantId: string): Promise<Graph> {
    return this.cache.get(this.db, tenantId);
  }

  /** Nodes within `depth` hops of the incident's entities, filtered to the given evidence classes. */
  async subgraph(
    tenantId: string,
    draft: IncidentDraft,
    depth = 1,
    classes: EvidenceClass[] = ['OBSERVED', 'INFERRED'],
    maxNodes = 300,
  ) {
    const g = await this.get(tenantId);
    const allowed = new Set(classes);
    const seeds = incidentNodeIds(tenantId, draft.entities).filter((id) => g.nodes.has(id));
    const seen = new Set(seeds);
    let frontier = seeds;
    const edges = new Map<string, SubgraphEdge>();
    for (let d = 0; d < depth && frontier.length && seen.size < maxNodes; d++) {
      const next: string[] = [];
      for (const id of frontier)
        for (const e of [...g.out(id, allowed), ...g.in(id, allowed)]) {
          if (e.type === 'SPAWNED' || e.type === 'EXECUTED_ON') continue; // process trees go in the timeline
          const key = `${e.from}|${e.type}|${e.to}|${e.evidenceClass}`;
          edges.set(key, {
            id: key,
            type: e.type,
            source: e.from,
            target: e.to,
            evidence_class: e.evidenceClass,
            confidence: e.confidence,
            first_seen: e.firstSeen,
            last_seen: e.lastSeen,
            derivation: e.derivation,
            evidence_refs: e.evidenceRefs.slice(0, 20),
          });
          for (const o of [e.from, e.to])
            if (!seen.has(o) && seen.size < maxNodes) {
              seen.add(o);
              next.push(o);
            }
        }
      frontier = next;
    }
    const nodes: SubgraphNode[] = [...seen]
      .map((id) => g.nodes.get(id))
      .filter((n): n is NonNullable<typeof n> => !!n)
      .map((n) => ({
        id: n.id,
        label: n.label,
        name: nameOf(n.label, n.props, n.id),
        props: n.props,
        crown_jewel: isCrownJewel(n),
        in_incident: seeds.includes(n.id),
      }));
    const ids = new Set(nodes.map((n) => n.id));
    return {
      nodes,
      edges: [...edges.values()]
        .filter((e) => ids.has(e.source) && ids.has(e.target))
        .sort((a, b) => CLASS_RANK[b.evidence_class] - CLASS_RANK[a.evidence_class]),
      truncated: seen.size >= maxNodes,
    };
  }

  async analysis(tenantId: string, draft: IncidentDraft, whatIf: boolean) {
    const g = await this.get(tenantId);
    const a = analyzeIncident(g, draft, new Date().toISOString(), whatIf);
    const name = (id: string) => {
      const n = g.nodes.get(id);
      return n ? nameOf(n.label, n.props, id) : id;
    };
    return {
      what_if: whatIf,
      risk: a.risk,
      paths: a.paths.map((p) => ({ ...p, names: p.nodes.map(name) })),
      paths_truncated: a.pathsTruncated,
      blast: { ...a.blast, names: Object.fromEntries((a.blast.reached ?? []).map((r) => [r.id, name(r.id)])) },
    };
  }

  async predict(tenantId: string, draft: IncidentDraft, potential: boolean) {
    const g = await this.get(tenantId);
    return predictNextSteps(g, draft, { potential });
  }
}
