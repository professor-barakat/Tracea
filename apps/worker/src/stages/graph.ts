import type { GraphProjectionCommand } from '@tracea/contracts';
import type { WorkerDeps } from '../deps.js';
import type { OutboxRow } from '../outbox.js';

/**
 * Graph stage (BE-23..BE-25). The graph outbox rows are the projection log; the in-memory GraphCache replays
 * them directly, so with GRAPH_BACKEND=memory (the default) there is nothing to push. With GRAPH_BACKEND=neo4j
 * each command is applied to Neo4j with idempotent MERGE statements, in issue order.
 */
export interface Projector {
  apply(tenantId: string, cmds: GraphProjectionCommand[]): Promise<void>;
  close(): Promise<void>;
}

const LABELS = new Set([
  'Identity',
  'Asset',
  'Group',
  'Process',
  'Incident',
  'Technique',
  'Vulnerability',
  'IpAddress',
  'NetworkZone',
]);
const TYPE = /^[A-Z_]+$/;

/** Cypher for one command. Labels and relationship types come from closed enums and are checked before use. */
export function cypherFor(c: GraphProjectionCommand): { q: string; p: Record<string, unknown> } | null {
  const t = c.tenant_id;
  if (c.kind === 'upsert_node' && c.node && LABELS.has(c.node.label)) {
    return {
      q: `MERGE (n:${c.node.label} {tenant_id: $t, id: $id}) SET n += $props`,
      p: { t, id: c.node.id, props: flat(c.node.properties ?? {}) },
    };
  }
  if ((c.kind === 'upsert_edge' || c.kind === 'retire_edge') && c.edge) {
    const e = c.edge;
    if (!LABELS.has(e.from.label) || !LABELS.has(e.to.label) || !TYPE.test(e.type)) return null;
    if (c.kind === 'retire_edge')
      return {
        q: `MATCH (a:${e.from.label} {tenant_id: $t, id: $from})-[r:${e.type} {evidence_class: $cls}]->(b:${e.to.label} {tenant_id: $t, id: $to}) SET r.valid_until = $until`,
        p: { t, from: e.from.id, to: e.to.id, cls: e.evidence_class, until: e.valid_until ?? c.issued_at },
      };
    return {
      q: `MERGE (a:${e.from.label} {tenant_id: $t, id: $from})
          MERGE (b:${e.to.label} {tenant_id: $t, id: $to})
          MERGE (a)-[r:${e.type} {evidence_class: $cls}]->(b)
          ON CREATE SET r.first_seen = datetime($first), r.last_seen = datetime($last), r.confidence = $conf, r.evidence_refs = $refs, r.derivation = $der
          ON MATCH SET r.first_seen = CASE WHEN datetime($first) < r.first_seen THEN datetime($first) ELSE r.first_seen END,
                       r.last_seen = CASE WHEN datetime($last) > r.last_seen THEN datetime($last) ELSE r.last_seen END,
                       r.confidence = CASE WHEN $conf > coalesce(r.confidence, 0) THEN $conf ELSE r.confidence END,
                       r.evidence_refs = [x IN coalesce(r.evidence_refs, []) WHERE NOT x IN $refs] + $refs
          SET r.valid_until = $until`,
      p: {
        t,
        from: e.from.id,
        to: e.to.id,
        cls: e.evidence_class,
        first: e.first_seen,
        last: e.last_seen,
        conf: e.confidence ?? 1,
        refs: e.evidence_refs.slice(0, 50),
        der: e.derivation ?? null,
        until: e.valid_until ?? null,
      },
    };
  }
  if (c.kind === 'delete_node' && c.node && LABELS.has(c.node.label))
    return { q: `MATCH (n:${c.node.label} {tenant_id: $t, id: $id}) DETACH DELETE n`, p: { t, id: c.node.id } };
  if (c.kind === 'rebuild_tenant') return { q: 'MATCH (n {tenant_id: $t}) DETACH DELETE n', p: { t } };
  return null;
}

const flat = (o: Record<string, unknown>) =>
  Object.fromEntries(
    Object.entries(o).map(([k, v]) => [
      k,
      v !== null && typeof v === 'object' && !Array.isArray(v) ? JSON.stringify(v) : v,
    ]),
  );

export async function neo4jProjector(uri: string, user: string, password: string): Promise<Projector> {
  const neo4j = (await import('neo4j-driver')).default;
  const driver = neo4j.driver(uri, neo4j.auth.basic(user, password));
  return {
    async apply(_tenant, cmds) {
      const s = driver.session();
      try {
        await s.executeWrite(async (tx) => {
          for (const c of cmds) {
            const x = cypherFor(c);
            if (x) await tx.run(x.q, x.p);
          }
        });
      } finally {
        await s.close();
      }
    },
    close: () => driver.close(),
  };
}

export async function projectBatch(
  d: WorkerDeps,
  projector: Projector | null,
  tenantId: string,
  rows: OutboxRow[],
): Promise<number> {
  if (!projector) return 0;
  const cmds = rows
    .map((r) => r.payload as unknown as GraphProjectionCommand)
    .sort((a, b) => a.issued_at.localeCompare(b.issued_at));
  await projector.apply(tenantId, cmds);
  d.log.info({ tenant: tenantId, commands: cmds.length }, 'graph projected');
  return cmds.length;
}
