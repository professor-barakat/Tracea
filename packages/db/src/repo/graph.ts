import type { GraphProjectionCommand } from '@tracea/contracts';
import { Graph } from '@tracea/domain';
import type { PrismaClient } from '@prisma/client';
import { withTenant } from '../index.js';

/**
 * Tenant graph rebuilt from the graph outbox (the projection log). Neo4j is the production store; this cache is
 * the fallback used when GRAPH_BACKEND=memory and by the risk stage. Incremental: only rows newer than the
 * watermark are applied on refresh.
 */
export class GraphCache {
  private graphs = new Map<string, { g: Graph; after: Date; ids: Set<string> }>();

  async get(db: PrismaClient, tenantId: string): Promise<Graph> {
    let c = this.graphs.get(tenantId);
    if (!c) {
      c = { g: new Graph(), after: new Date(0), ids: new Set() };
      this.graphs.set(tenantId, c);
    }
    const entry = c;
    // Re-read a short window before the watermark: rows committed late with an earlier timestamp are caught,
    // and already-applied ids are skipped.
    const since = new Date(entry.after.getTime() - 5000);
    let cursor: string | null = null;
    for (;;) {
      const page: { id: string; payload: unknown; createdAt: Date }[] = await withTenant(db, tenantId, (tx) =>
        tx.outboxEvent.findMany({
          where: { tenantId, destination: 'graph', createdAt: { gte: since } },
          orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
          select: { id: true, payload: true, createdAt: true },
          take: 5000,
          ...(cursor ? { cursor: { id: cursor }, skip: 1 } : {}),
        }),
      );
      for (const r of page) {
        if (entry.ids.has(r.id)) continue;
        entry.ids.add(r.id);
        entry.g.apply(r.payload as GraphProjectionCommand);
        if (r.createdAt > entry.after) entry.after = r.createdAt;
      }
      if (page.length < 5000) break;
      cursor = page[page.length - 1]!.id;
    }
    return entry.g;
  }

  invalidate(tenantId: string) {
    this.graphs.delete(tenantId);
  }
}
