import type { EvidenceClass, NormalizedEvent } from '@tracea/contracts';
import { audit, incidentDraft, verifyAuditChain, withTenant } from '@tracea/db';
import { createHash } from 'node:crypto';
import { incidentNodeIds, isCrownJewel, predictNextSteps, summarizeEvent } from '@tracea/domain';
import type { WorkerDeps } from '../deps.js';
import { renderIncidentReport, type ReportData } from '../report/pdf.js';

export const REPORT_TRIGGERS = ['resolved', 'closed', 'false_positive'] as const;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const nameOf = (p: Record<string, unknown>, id: string) =>
  String(p.hostname ?? p.name ?? p.sam ?? p.image ?? p.cve ?? p.technique_id ?? p.ip ?? p.number ?? id.slice(0, 8));

/**
 * Report stage: writes the incident report as a PDF (summary, narrative, graph, prediction, timeline, actions,
 * workflow and audit trail) and stores it with its hash. Queued when an incident is resolved, closed or marked
 * a false positive, and on request.
 */
export async function writeIncidentReport(
  d: WorkerDeps,
  tenantId: string,
  incidentId: string,
  trigger: string,
  requestedBy: string | null = null,
): Promise<{ id: string; pages: number; bytes: number } | null> {
  const g = await d.graph.get(d.app, tenantId);
  const data = await withTenant(
    d.app,
    tenantId,
    async (tx): Promise<ReportData | null> => {
      const inc = await tx.incident.findUnique({
        where: { id: incidentId },
        include: {
          entities: true,
          transitions: { orderBy: { at: 'asc' } },
          notes: { orderBy: { createdAt: 'asc' } },
        },
      });
      if (!inc) return null;
      const draft = await incidentDraft(tx, tenantId, incidentId);
      const [tenant, users, risk, aiRows, links, actions, assets, identities] = await Promise.all([
        tx.tenant.findUnique({ where: { id: tenantId }, select: { name: true, slug: true } }),
        tx.user.findMany({ where: { tenantId }, select: { id: true, displayName: true } }),
        tx.riskScore.findFirst({ where: { tenantId, incidentId }, orderBy: { computedAt: 'desc' } }),
        tx.aiOutput.findMany({ where: { tenantId, incidentId }, orderBy: { createdAt: 'desc' }, take: 6 }),
        tx.incidentEvent.findMany({ where: { tenantId, incidentId } }),
        tx.responseAction.findMany({
          where: { tenantId, incidentId },
          include: { approvals: true },
          orderBy: { createdAt: 'asc' },
        }),
        tx.asset.findMany({
          where: {
            id: {
              in: inc.entities.filter((e) => e.entityType === 'asset' && UUID.test(e.entityId)).map((e) => e.entityId),
            },
          },
          select: { id: true, hostname: true },
        }),
        tx.identity.findMany({
          where: {
            id: {
              in: inc.entities
                .filter((e) => e.entityType === 'identity' && UUID.test(e.entityId))
                .map((e) => e.entityId),
            },
          },
          select: { id: true, domain: true, name: true },
        }),
      ]);
      const names = new Map(users.map((u) => [u.id, u.displayName]));
      const who = (id: string | null) => (id ? (names.get(id) ?? id.slice(0, 8)) : 'system');

      // Timeline: detections first, then the rest, at most 60 events in time order.
      const triggers = links.filter((l) => l.role === 'trigger').map((l) => l.eventId);
      const others = links.filter((l) => l.role !== 'trigger').map((l) => l.eventId);
      const pick = [...triggers, ...others].slice(0, 60);
      const evRows = await tx.normalizedEvent.findMany({
        where: { id: { in: pick } },
        orderBy: [{ eventTime: 'asc' }, { id: 'asc' }],
        select: { id: true, eventTime: true, document: true },
      });
      const trig = new Set(triggers);

      const aiOf = (kind: string) => aiRows.find((r) => r.kind === kind);
      const sum = aiOf('summary');
      const nar = aiOf('narrative');

      const auditRows = await tx.auditLog.findMany({
        where: {
          tenantId,
          OR: [{ targetId: incidentId }, { details: { path: ['incident_id'], equals: incidentId } }],
        },
        orderBy: { id: 'asc' },
        take: 200,
      });
      const broken = await verifyAuditChain(tx, tenantId);

      // Graph: one hop around the incident's entities, observed and inferred, process trees left out.
      const seeds = draft ? incidentNodeIds(tenantId, draft.entities).filter((id) => g.nodes.has(id)) : [];
      const allowed = new Set<EvidenceClass>(['OBSERVED', 'INFERRED']);
      const nodeIds = new Set(seeds);
      const edges = new Map<string, ReportData['graph']['edges'][number]>();
      for (const id of seeds)
        for (const e of [...g.out(id, allowed), ...g.in(id, allowed)]) {
          if (e.type === 'SPAWNED' || e.type === 'EXECUTED_ON') continue;
          // Placeholder nodes (an id seen in a reference, with nothing known about it) say nothing to a reader.
          const other = g.nodes.get(e.from === id ? e.to : e.from);
          if (!other || Object.keys(other.props ?? {}).length === 0) continue;
          if (nodeIds.size >= 40 && !(nodeIds.has(e.from) && nodeIds.has(e.to))) continue;
          nodeIds.add(e.from);
          nodeIds.add(e.to);
          edges.set(`${e.from}|${e.type}|${e.to}`, {
            source: e.from,
            target: e.to,
            type: e.type,
            evidenceClass: e.evidenceClass,
          });
        }
      const prediction = draft ? predictNextSteps(g, draft) : null;

      const a = new Map(assets.map((x) => [x.id, x.hostname]));
      const i = new Map(identities.map((x) => [x.id, `${x.domain ? `${x.domain}\\` : ''}${x.name}`]));
      return {
        tenant: tenant?.name ?? tenant?.slug ?? tenantId,
        generatedAt: d.now().toISOString(),
        trigger,
        incident: {
          id: inc.id,
          number: inc.number,
          title: inc.title,
          status: inc.status,
          severity: inc.severity,
          riskScore: inc.riskScore,
          confidence: inc.confidence,
          firstSeen: inc.firstSeen.toISOString(),
          lastSeen: inc.lastSeen.toISOString(),
          tactics: inc.tactics,
          techniques: inc.techniques,
        },
        entities: inc.entities.map((e) => ({
          type: e.entityType,
          role: e.role,
          name: a.get(e.entityId) ?? i.get(e.entityId) ?? e.entityId.replace(/^[a-z]+:/, ''),
        })),
        risk: risk
          ? {
              score: risk.score,
              model: risk.modelVersion,
              factors: (risk.factors as { name: string; contribution: number; reason: string }[]) ?? [],
            }
          : null,
        ai:
          sum || nar
            ? {
                provider: (sum ?? nar)!.provider,
                model: (sum ?? nar)!.model,
                summary: (sum?.output as { text?: string } | undefined)?.text ?? null,
                narrative: ((nar?.output as { text: string }[] | undefined) ?? []).map((s) => s.text),
              }
            : null,
        timeline: evRows.map((r) => {
          const e = r.document as unknown as NormalizedEvent;
          return {
            time: r.eventTime.toISOString(),
            host: e.host.hostname ?? e.host.ip ?? null,
            summary: summarizeEvent(e),
            techniques: e.technique_refs.map((t) => t.technique_id),
            trigger: trig.has(r.id),
          };
        }),
        timelineTotal: links.length,
        graph: {
          nodes: [...nodeIds]
            .map((id) => g.nodes.get(id))
            .filter((n): n is NonNullable<typeof n> => !!n)
            .map((n) => ({
              id: n.id,
              label: n.label,
              name: nameOf(n.props, n.id),
              inIncident: seeds.includes(n.id),
              crownJewel: isCrownJewel(n),
            })),
          edges: [...edges.values()],
        },
        prediction: prediction
          ? {
              targets: prediction.targets.map((t) => ({ name: t.name, likelihood: t.likelihood, why: t.why })),
              techniques: prediction.techniques.map((t) => `${t.technique_id} ${t.name}`),
            }
          : null,
        actions: actions.map((x) => ({
          type: x.actionType,
          target: x.targetLabel,
          status: x.status,
          mode: x.mode,
          risk: x.riskLevel,
          proposedBy: x.proposedBy,
          reason: x.reason,
          approvals: x.approvals.map(
            (ap) => `${ap.decision} by ${who(ap.decidedBy)}${ap.comment ? ` (${ap.comment})` : ''}`,
          ),
          at: x.createdAt.toISOString(),
        })),
        transitions: inc.transitions.map((t) => ({
          from: t.fromStatus,
          to: t.toStatus,
          by: who(t.actorId),
          reason: t.reason,
          at: t.at.toISOString(),
        })),
        notes: inc.notes.map((n) => ({ author: who(n.authorId), body: n.body, at: n.createdAt.toISOString() })),
        audit: auditRows.map((r) => {
          const det = (r.details ?? {}) as Record<string, unknown>;
          const detail = [det.action, det.target, det.to, det.why].filter((x) => typeof x === 'string').join(' | ');
          return {
            at: r.at.toISOString(),
            actor: r.actorType === 'user' ? who(r.actorId) : r.actorType,
            action: r.action,
            detail,
          };
        }),
        auditChainValid: broken === null,
      };
    },
    { timeout: 60_000 },
  );
  if (!data) return null;
  const { pdf, pages } = await renderIncidentReport(data);
  return withTenant(d.app, tenantId, async (tx) => {
    const row = await tx.incidentReport.create({
      data: {
        tenantId,
        incidentId,
        trigger,
        status: data.incident.status,
        sha256: createHash('sha256').update(pdf).digest('hex'),
        sizeBytes: pdf.length,
        pages,
        content: new Uint8Array(pdf),
        createdBy: requestedBy,
      },
      select: { id: true },
    });
    await audit(tx, tenantId, {
      actorType: 'system',
      action: 'incident.report.created',
      targetType: 'incident',
      targetId: incidentId,
      details: { incident_id: incidentId, report_id: row.id, trigger, pages, bytes: pdf.length },
    });
    return { id: row.id, pages, bytes: pdf.length };
  });
}
