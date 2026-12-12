import { incidentDraft, withTenant, type Prisma } from '@tracea/db';
import { analyzeIncident } from '@tracea/domain';
import type { WorkerDeps } from '../deps.js';

/**
 * Risk stage (BE-26..BE-30): attack paths, blast radius and the explainable score for one incident, computed
 * on the tenant graph. A new row is written only when the inputs changed (inputs hash). When the score moves,
 * the response stage is asked to plan again.
 */
export async function scoreIncident(
  d: WorkerDeps,
  tenantId: string,
  incidentId: string,
): Promise<{ score: number; changed: boolean } | null> {
  const g = await d.graph.get(d.app, tenantId);
  const now = d.now().toISOString();
  return withTenant(
    d.app,
    tenantId,
    async (tx) => {
      const draft = await incidentDraft(tx, tenantId, incidentId);
      const inc = await tx.incident.findUnique({
        where: { id: incidentId },
        select: { riskScore: true, mergedInto: true },
      });
      if (!draft || !inc || inc.mergedInto) return null;
      const a = analyzeIncident(g, draft, now);
      const created = await tx.riskScore.createMany({
        skipDuplicates: true,
        data: [
          {
            tenantId,
            incidentId,
            modelVersion: a.risk.modelVersion,
            score: a.risk.score,
            severity: a.risk.label,
            factors: JSON.parse(JSON.stringify(a.risk.factors)) as Prisma.InputJsonValue,
            inputsHash: a.risk.inputsHash,
          },
        ],
      });
      const changed = created.count === 1;
      if (changed) {
        const graphVersion = `${g.nodes.size}n/${g.edges.size}e`;
        await tx.attackPathResult.createMany({
          data: [
            {
              tenantId,
              incidentId,
              kind: 'attack_path',
              graphVersion,
              params: { classes: ['OBSERVED', 'INFERRED'] },
              result: JSON.parse(
                JSON.stringify({ paths: a.paths, truncated: a.pathsTruncated }),
              ) as Prisma.InputJsonValue,
            },
            {
              tenantId,
              incidentId,
              kind: 'blast_radius',
              graphVersion,
              params: { classes: ['OBSERVED', 'INFERRED'] },
              result: JSON.parse(JSON.stringify(a.blast)) as Prisma.InputJsonValue,
            },
          ],
        });
        await tx.incident.update({ where: { id: incidentId }, data: { riskScore: a.risk.score } });
        await tx.outboxEvent.create({
          data: {
            tenantId,
            destination: 'response',
            aggregateType: 'incident',
            aggregateId: incidentId,
            payload: { incident_id: incidentId, risk: a.risk.score },
          },
        });
      }
      return { score: a.risk.score, changed };
    },
    { timeout: 60_000 },
  );
}
