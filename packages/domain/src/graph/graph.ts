import type {
  EdgeType,
  EvidenceClass,
  GraphEdge,
  GraphNode,
  GraphProjectionCommand,
  NodeLabel,
} from '@tracea/contracts';

export const CLASS_RANK: Record<EvidenceClass, number> = { OBSERVED: 3, INFERRED: 2, POTENTIAL: 1, UNKNOWN: 0 };

export interface Node {
  label: NodeLabel;
  id: string;
  props: Record<string, unknown>;
}
export interface Edge {
  type: EdgeType;
  from: string;
  to: string;
  evidenceClass: EvidenceClass;
  confidence: number;
  firstSeen: string;
  lastSeen: string;
  validUntil: string | null;
  evidenceRefs: string[];
  derivation: string | null;
}

const edgeKey = (e: Pick<Edge, 'from' | 'type' | 'to' | 'evidenceClass'>) =>
  `${e.from}|${e.type}|${e.to}|${e.evidenceClass}`;

/**
 * In-memory property graph with the same merge semantics as the Neo4j projector (graph-model.md): nodes MERGE on
 * id, edges on (from, type, to, class); first/last seen widen and evidence refs union. Used for tests, for the
 * API when Neo4j is not running, and as the reference implementation the Cypher queries are checked against.
 */
export class Graph {
  nodes = new Map<string, Node>();
  edges = new Map<string, Edge>();
  private outIdx = new Map<string, Set<string>>();
  private inIdx = new Map<string, Set<string>>();

  upsertNode(n: GraphNode) {
    const prev = this.nodes.get(n.id);
    this.nodes.set(n.id, { label: n.label, id: n.id, props: { ...(prev?.props ?? {}), ...(n.properties ?? {}) } });
  }

  upsertEdge(g: GraphEdge) {
    for (const end of [g.from, g.to]) if (!this.nodes.has(end.id)) this.upsertNode({ label: end.label, id: end.id });
    const e: Edge = {
      type: g.type,
      from: g.from.id,
      to: g.to.id,
      evidenceClass: g.evidence_class,
      confidence: g.confidence ?? 1,
      firstSeen: g.first_seen,
      lastSeen: g.last_seen,
      validUntil: g.valid_until ?? null,
      evidenceRefs: [...g.evidence_refs],
      derivation: g.derivation ?? null,
    };
    const k = edgeKey(e);
    const prev = this.edges.get(k);
    if (prev) {
      prev.firstSeen = e.firstSeen < prev.firstSeen ? e.firstSeen : prev.firstSeen;
      prev.lastSeen = e.lastSeen > prev.lastSeen ? e.lastSeen : prev.lastSeen;
      prev.confidence = Math.max(prev.confidence, e.confidence);
      prev.evidenceRefs = [...new Set([...prev.evidenceRefs, ...e.evidenceRefs])].slice(0, 200);
      if (e.derivation && !(prev.derivation ?? '').split('; ').includes(e.derivation))
        prev.derivation = prev.derivation ? `${prev.derivation}; ${e.derivation}` : e.derivation;
      if (e.validUntil !== undefined && g.valid_until !== undefined) prev.validUntil = e.validUntil;
      return;
    }
    this.edges.set(k, e);
    (this.outIdx.get(e.from) ?? this.outIdx.set(e.from, new Set()).get(e.from)!).add(k);
    (this.inIdx.get(e.to) ?? this.inIdx.set(e.to, new Set()).get(e.to)!).add(k);
  }

  retireEdge(g: GraphEdge, at: string) {
    const k = edgeKey({ from: g.from.id, type: g.type, to: g.to.id, evidenceClass: g.evidence_class });
    const prev = this.edges.get(k);
    if (prev) prev.validUntil = g.valid_until ?? at;
  }

  apply(c: GraphProjectionCommand) {
    if (c.kind === 'upsert_node' && c.node) this.upsertNode(c.node);
    else if (c.kind === 'upsert_edge' && c.edge) this.upsertEdge(c.edge);
    else if (c.kind === 'retire_edge' && c.edge) this.retireEdge(c.edge, c.issued_at);
    else if (c.kind === 'delete_node' && c.node) {
      for (const k of [...(this.outIdx.get(c.node.id) ?? []), ...(this.inIdx.get(c.node.id) ?? [])])
        this.edges.delete(k);
      this.nodes.delete(c.node.id);
    }
  }

  private live(e: Edge | undefined, classes: Set<EvidenceClass>, at?: string): e is Edge {
    return (
      !!e &&
      classes.has(e.evidenceClass) &&
      (!at || !e.validUntil || e.validUntil > at) &&
      (!at || e.firstSeen <= at || e.evidenceClass === 'POTENTIAL')
    );
  }
  out(id: string, classes: Set<EvidenceClass>, at?: string): Edge[] {
    return [...(this.outIdx.get(id) ?? [])]
      .map((k) => this.edges.get(k))
      .filter((e): e is Edge => this.live(e, classes, at));
  }
  in(id: string, classes: Set<EvidenceClass>, at?: string): Edge[] {
    return [...(this.inIdx.get(id) ?? [])]
      .map((k) => this.edges.get(k))
      .filter((e): e is Edge => this.live(e, classes, at));
  }
}
