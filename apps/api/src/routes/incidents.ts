import type { FastifyInstance } from 'fastify';
import type { NormalizedEvent } from '@tracea/contracts';
import { audit, enqueueOutbox, incidentDraft, withTenant, type Prisma } from '@tracea/db';
import { assertTransition, buildReplay, summarizeEvent, TransitionError, type IncidentStatus } from '@tracea/domain';
import type { Deps } from '../context.js';
import { badRequest, conflict, HttpError, notFound } from '../errors.js';
import { requireUser, user } from '../plugins.js';

const STATUSES = ['new', 'triaged', 'investigating', 'contained', 'resolved', 'false_positive', 'closed'];
const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const idParam = {
  type: 'object',
  required: ['id'],
  properties: { id: { type: 'string', pattern: UUID.source } },
} as const;

const summarize = summarizeEvent;
const REPORT_ON = ['resolved', 'closed', 'false_positive'];

export function incidentRoutes(f: FastifyInstance, d: Deps) {
  f.get(
    '/v1/incidents',
    {
      preHandler: requireUser('viewer'),
      schema: {
        querystring: {
          type: 'object',
          properties: {
            status: { type: 'string' },
            severity: { type: 'string' },
            q: { type: 'string', maxLength: 200 },
            open: { type: 'boolean' },
            limit: { type: 'integer', minimum: 1, maximum: 200, default: 50 },
            cursor: { type: 'integer', minimum: 1 },
          },
        },
      },
    },
    async (req) => {
      const p = user(req);
      const qs = req.query as {
        status?: string;
        severity?: string;
        q?: string;
        open?: boolean;
        limit: number;
        cursor?: number;
      };
      const status = qs.status?.split(',').filter((s) => STATUSES.includes(s));
      const severity = qs.severity?.split(',').filter((s) => SEVERITIES.includes(s));
      const where: Prisma.IncidentWhereInput = {
        tenantId: p.tenantId,
        mergedInto: null,
        ...(status?.length ? { status: { in: status as IncidentStatus[] } } : {}),
        ...(qs.open ? { status: { in: ['new', 'triaged', 'investigating', 'contained'] } } : {}),
        ...(severity?.length ? { severity: { in: severity as 'high'[] } } : {}),
        ...(qs.q
          ? { OR: [{ title: { contains: qs.q, mode: 'insensitive' } }, { techniques: { has: qs.q.toUpperCase() } }] }
          : {}),
        ...(qs.cursor ? { number: { lt: qs.cursor } } : {}),
      };
      return withTenant(d.app, p.tenantId, async (tx) => {
        const rows = await tx.incident.findMany({
          where,
          orderBy: { number: 'desc' },
          take: qs.limit,
          include: { _count: { select: { events: true, entities: true } } },
        });
        const pending = await tx.responseAction.groupBy({
          by: ['incidentId'],
          where: { tenantId: p.tenantId, status: 'awaiting_approval', incidentId: { in: rows.map((r) => r.id) } },
          _count: true,
        });
        const pend = new Map(pending.map((x) => [x.incidentId, x._count]));
        return {
          items: rows.map((r) => ({
            id: r.id,
            number: r.number,
            title: r.title,
            status: r.status,
            severity: r.severity,
            risk_score: r.riskScore,
            confidence: r.confidence,
            first_seen: r.firstSeen,
            last_seen: r.lastSeen,
            tactics: r.tactics,
            techniques: r.techniques,
            assignee: r.assignee,
            events: r._count.events,
            entities: r._count.entities,
            awaiting_approval: pend.get(r.id) ?? 0,
            version: r.version,
          })),
          next_cursor: rows.length === qs.limit ? rows[rows.length - 1]!.number : null,
        };
      });
    },
  );

  f.get('/v1/incidents/:id', { preHandler: requireUser('viewer'), schema: { params: idParam } }, async (req) => {
    const p = user(req);
    const { id } = req.params as { id: string };
    return withTenant(d.app, p.tenantId, async (tx) => {
      const inc = await tx.incident.findUnique({
        where: { id },
        include: {
          entities: true,
          evidence: { orderBy: { createdAt: 'asc' } },
          transitions: { orderBy: { at: 'asc' } },
          notes: { orderBy: { createdAt: 'asc' } },
        },
      });
      if (!inc) throw notFound('incident');
      const [risk, matches, assets, identities, users] = await Promise.all([
        tx.riskScore.findFirst({ where: { tenantId: p.tenantId, incidentId: id }, orderBy: { computedAt: 'desc' } }),
        tx.correlationMatch.findMany({
          where: { tenantId: p.tenantId, incidentId: id },
          orderBy: { createdAt: 'asc' },
        }),
        tx.asset.findMany({
          where: {
            id: {
              in: inc.entities.filter((e) => e.entityType === 'asset' && UUID.test(e.entityId)).map((e) => e.entityId),
            },
          },
          select: { id: true, hostname: true, role: true, criticality: true, zone: true },
        }),
        tx.identity.findMany({
          where: {
            id: {
              in: inc.entities
                .filter((e) => e.entityType === 'identity' && UUID.test(e.entityId))
                .map((e) => e.entityId),
            },
          },
          select: { id: true, domain: true, name: true, kind: true, privileged: true },
        }),
        tx.user.findMany({ where: { tenantId: p.tenantId }, select: { id: true, displayName: true } }),
      ]);
      const names = new Map(users.map((u) => [u.id, u.displayName]));
      const a = new Map(assets.map((x) => [x.id, x]));
      const i = new Map(identities.map((x) => [x.id, x]));
      return {
        id: inc.id,
        number: inc.number,
        title: inc.title,
        status: inc.status,
        severity: inc.severity,
        risk_score: inc.riskScore,
        confidence: inc.confidence,
        first_seen: inc.firstSeen,
        last_seen: inc.lastSeen,
        tactics: inc.tactics,
        techniques: inc.techniques,
        assignee: inc.assignee ? { id: inc.assignee, name: names.get(inc.assignee) ?? null } : null,
        version: inc.version,
        entities: inc.entities.map((e) => ({
          type: e.entityType,
          id: e.entityId,
          role: e.role,
          resolved: UUID.test(e.entityId),
          name:
            e.entityType === 'asset'
              ? (a.get(e.entityId)?.hostname ?? e.entityId.replace(/^[a-z]+:/, ''))
              : e.entityType === 'identity'
                ? ((x) => (x ? `${x.domain ? x.domain + '\\' : ''}${x.name}` : e.entityId.replace(/^[a-z]+:/, '')))(
                    i.get(e.entityId),
                  )
                : e.entityId.replace(/^[a-z]+:/, ''),
          facts: a.get(e.entityId) ?? i.get(e.entityId) ?? null,
        })),
        risk: risk
          ? {
              score: risk.score,
              severity: risk.severity,
              model: risk.modelVersion,
              factors: risk.factors,
              computed_at: risk.computedAt,
            }
          : null,
        matches: matches.map((m) => ({
          id: m.id,
          rule_id: m.ruleId,
          rule_version: m.ruleVersion,
          confidence: m.confidence,
          events: m.eventIds.length,
          explanation: m.explanation,
          at: m.createdAt,
        })),
        evidence: inc.evidence.map((e) => ({
          kind: e.kind,
          ref: e.ref,
          evidence_class: e.evidence,
          summary: e.summary,
          at: e.createdAt,
        })),
        transitions: inc.transitions.map((t) => ({
          from: t.fromStatus,
          to: t.toStatus,
          by: t.actorId ? (names.get(t.actorId) ?? t.actorId) : 'system',
          reason: t.reason,
          at: t.at,
        })),
        notes: inc.notes.map((n) => ({
          id: n.id,
          author: names.get(n.authorId) ?? n.authorId,
          body: n.body,
          at: n.createdAt,
        })),
      };
    });
  });

  f.get(
    '/v1/incidents/:id/timeline',
    {
      preHandler: requireUser('viewer'),
      schema: {
        params: idParam,
        querystring: {
          type: 'object',
          properties: { limit: { type: 'integer', minimum: 1, maximum: 2000, default: 500 } },
        },
      },
    },
    async (req) => {
      const p = user(req);
      const { id } = req.params as { id: string };
      const { limit } = req.query as { limit: number };
      return withTenant(d.app, p.tenantId, async (tx) => {
        const links = await tx.incidentEvent.findMany({ where: { incidentId: id, tenantId: p.tenantId } });
        if (!links.length && !(await tx.incident.findUnique({ where: { id }, select: { id: true } })))
          throw notFound('incident');
        const role = new Map(links.map((l) => [l.eventId, l]));
        const rows = await tx.normalizedEvent.findMany({
          where: { id: { in: [...role.keys()] } },
          orderBy: [{ eventTime: 'asc' }, { id: 'asc' }],
          take: limit,
          select: { id: true, eventTime: true, document: true },
        });
        return {
          total: links.length,
          items: rows.map((r) => {
            const e = r.document as unknown as NormalizedEvent;
            return {
              event_id: r.id,
              time: r.eventTime,
              role: role.get(r.id)?.role ?? 'member',
              rule_id: role.get(r.id)?.ruleId ?? null,
              category: e.category,
              action: e.action,
              outcome: e.outcome,
              severity: e.severity,
              host: e.host.hostname ?? e.host.ip ?? null,
              summary: summarize(e),
              techniques: e.technique_refs.map((t) => ({
                id: t.technique_id,
                name: t.name ?? null,
                confidence: t.confidence,
              })),
              process: e.process
                ? {
                    image: e.process.image ?? null,
                    pid: e.process.pid ?? null,
                    guid: e.process.guid ?? null,
                    parent_guid: e.process.parent?.guid ?? null,
                  }
                : null,
            };
          }),
        };
      });
    },
  );

  f.get('/v1/incidents/:id/events/:eventId', { preHandler: requireUser('viewer') }, async (req) => {
    const p = user(req);
    const { id, eventId } = req.params as { id: string; eventId: string };
    if (!UUID.test(id) || !UUID.test(eventId)) throw badRequest('bad id');
    return withTenant(d.app, p.tenantId, async (tx) => {
      const link = await tx.incidentEvent.findUnique({ where: { incidentId_eventId: { incidentId: id, eventId } } });
      if (!link) throw notFound('event in this incident');
      const e = await tx.normalizedEvent.findUnique({ where: { id: eventId }, select: { document: true } });
      return e?.document ?? null;
    });
  });

  f.post(
    '/v1/incidents/:id/transitions',
    {
      preHandler: requireUser('analyst'),
      schema: {
        params: idParam,
        body: {
          type: 'object',
          required: ['to', 'version'],
          additionalProperties: false,
          properties: {
            to: { type: 'string', enum: STATUSES },
            reason: { type: 'string', maxLength: 2000 },
            version: { type: 'integer' },
          },
        },
      },
    },
    async (req) => {
      const p = user(req);
      const { id } = req.params as { id: string };
      const b = req.body as { to: IncidentStatus; reason?: string; version: number };
      return withTenant(d.app, p.tenantId, async (tx) => {
        const inc = await tx.incident.findUnique({
          where: { id },
          select: { status: true, version: true, mergedInto: true },
        });
        if (!inc) throw notFound('incident');
        if (inc.mergedInto) throw conflict('this incident was merged into another one');
        try {
          assertTransition(inc.status as IncidentStatus, b.to, p.role, b.reason);
        } catch (e) {
          if (e instanceof TransitionError) throw new HttpError(422, 'invalid_transition', e.message);
          throw e;
        }
        const res = await tx.incident.updateMany({
          where: { id, version: b.version },
          data: { status: b.to, version: { increment: 1 } },
        });
        if (res.count !== 1) throw conflict('the incident changed since you loaded it; reload and try again');
        await tx.incidentTransition.create({
          data: {
            tenantId: p.tenantId,
            incidentId: id,
            fromStatus: inc.status,
            toStatus: b.to,
            actorId: p.userId,
            reason: b.reason ?? null,
          },
        });
        await audit(tx, p.tenantId, {
          actorType: 'user',
          actorId: p.userId,
          action: 'incident.transition',
          targetType: 'incident',
          targetId: id,
          details: { from: inc.status, to: b.to, reason: b.reason ?? null },
          ip: req.ip,
          requestId: req.id,
        });
        await enqueueOutbox(tx, p.tenantId, 'graph', 'incident', id, {
          schema_version: '1.0',
          command_id: crypto.randomUUID(),
          tenant_id: p.tenantId,
          projection_version: 1,
          issued_at: new Date().toISOString(),
          kind: 'upsert_node',
          node: { label: 'Incident', id, properties: { tenant_id: p.tenantId, status: b.to } },
        });
        // Closing an incident writes its PDF report (worker, report stage).
        if (REPORT_ON.includes(b.to))
          await enqueueOutbox(tx, p.tenantId, 'report', 'incident', id, { trigger: b.to, requested_by: p.userId });
        return { id, status: b.to, version: b.version + 1 };
      });
    },
  );

  f.patch(
    '/v1/incidents/:id',
    {
      preHandler: requireUser('analyst'),
      schema: {
        params: idParam,
        body: {
          type: 'object',
          required: ['version'],
          additionalProperties: false,
          properties: { assignee: { type: ['string', 'null'], pattern: UUID.source }, version: { type: 'integer' } },
        },
      },
    },
    async (req) => {
      const p = user(req);
      const { id } = req.params as { id: string };
      const b = req.body as { assignee?: string | null; version: number };
      return withTenant(d.app, p.tenantId, async (tx) => {
        if (b.assignee && !(await tx.user.findUnique({ where: { id: b.assignee }, select: { id: true } })))
          throw badRequest('no such user');
        const res = await tx.incident.updateMany({
          where: { id, version: b.version },
          data: { ...(b.assignee !== undefined ? { assignee: b.assignee } : {}), version: { increment: 1 } },
        });
        if (res.count !== 1) {
          if (!(await tx.incident.findUnique({ where: { id }, select: { id: true } }))) throw notFound('incident');
          throw conflict('the incident changed since you loaded it; reload and try again');
        }
        await audit(tx, p.tenantId, {
          actorType: 'user',
          actorId: p.userId,
          action: 'incident.assign',
          targetType: 'incident',
          targetId: id,
          details: { assignee: b.assignee ?? null },
          ip: req.ip,
          requestId: req.id,
        });
        return { id, assignee: b.assignee ?? null, version: b.version + 1 };
      });
    },
  );

  f.post(
    '/v1/incidents/:id/notes',
    {
      preHandler: requireUser('analyst'),
      schema: {
        params: idParam,
        body: {
          type: 'object',
          required: ['body'],
          additionalProperties: false,
          properties: { body: { type: 'string', minLength: 1, maxLength: 10000 } },
        },
      },
    },
    async (req, reply) => {
      const p = user(req);
      const { id } = req.params as { id: string };
      const { body } = req.body as { body: string };
      return withTenant(d.app, p.tenantId, async (tx) => {
        if (!(await tx.incident.findUnique({ where: { id }, select: { id: true } }))) throw notFound('incident');
        const n = await tx.incidentNote.create({
          data: { tenantId: p.tenantId, incidentId: id, authorId: p.userId, body },
        });
        await audit(tx, p.tenantId, {
          actorType: 'user',
          actorId: p.userId,
          action: 'incident.note',
          targetType: 'incident',
          targetId: id,
          details: { note_id: n.id },
          ip: req.ip,
          requestId: req.id,
        });
        return reply.status(201).send({ id: n.id, author: p.name, body: n.body, at: n.createdAt });
      });
    },
  );

  f.get(
    '/v1/incidents/:id/graph',
    {
      preHandler: requireUser('viewer'),
      schema: {
        params: idParam,
        querystring: {
          type: 'object',
          properties: {
            depth: { type: 'integer', minimum: 1, maximum: 3, default: 1 },
            potential: { type: 'boolean', default: false },
          },
        },
      },
    },
    async (req) => {
      const p = user(req);
      const { id } = req.params as { id: string };
      const q = req.query as { depth: number; potential: boolean };
      const draft = await withTenant(d.app, p.tenantId, (tx) => incidentDraft(tx, p.tenantId, id));
      if (!draft) throw notFound('incident');
      return d.graph.subgraph(
        p.tenantId,
        draft,
        q.depth,
        q.potential ? ['OBSERVED', 'INFERRED', 'POTENTIAL'] : ['OBSERVED', 'INFERRED'],
      );
    },
  );

  f.get(
    '/v1/incidents/:id/replay',
    {
      preHandler: requireUser('viewer'),
      schema: {
        params: idParam,
        querystring: {
          type: 'object',
          properties: { potential: { type: 'boolean', default: false } },
        },
      },
    },
    async (req) => {
      const p = user(req);
      const { id } = req.params as { id: string };
      const q = req.query as { potential: boolean };
      const { draft, events } = await withTenant(d.app, p.tenantId, async (tx) => {
        const draft = await incidentDraft(tx, p.tenantId, id);
        if (!draft) return { draft: null, events: [] };
        const links = await tx.incidentEvent.findMany({ where: { incidentId: id, tenantId: p.tenantId } });
        const role = new Map(links.map((l) => [l.eventId, l.role]));
        const rows = await tx.normalizedEvent.findMany({
          where: { id: { in: [...role.keys()] } },
          orderBy: [{ eventTime: 'asc' }, { id: 'asc' }],
          take: 5000,
          select: { id: true, eventTime: true, document: true },
        });
        return {
          draft,
          events: rows.map((r) => {
            const e = r.document as unknown as NormalizedEvent;
            return {
              id: r.id,
              time: r.eventTime.toISOString(),
              summary: summarize(e),
              host: e.host.hostname ?? e.host.ip ?? null,
              techniques: e.technique_refs.map((t) => t.technique_id),
              role: role.get(r.id) ?? 'member',
            };
          }),
        };
      });
      if (!draft) throw notFound('incident');
      const g = await d.graph.subgraph(
        p.tenantId,
        draft,
        1,
        q.potential ? ['OBSERVED', 'INFERRED', 'POTENTIAL'] : ['OBSERVED', 'INFERRED'],
      );
      return {
        nodes: g.nodes,
        edges: g.edges,
        ...buildReplay(g.edges, events, { start: draft.firstSeen, end: draft.lastSeen }),
      };
    },
  );

  f.get(
    '/v1/incidents/:id/prediction',
    {
      preHandler: requireUser('viewer'),
      schema: {
        params: idParam,
        querystring: {
          type: 'object',
          properties: { potential: { type: 'boolean', default: true } },
        },
      },
    },
    async (req) => {
      const p = user(req);
      const { id } = req.params as { id: string };
      const q = req.query as { potential: boolean };
      const { draft, actions } = await withTenant(d.app, p.tenantId, async (tx) => ({
        draft: await incidentDraft(tx, p.tenantId, id),
        actions: await tx.responseAction.findMany({
          where: { tenantId: p.tenantId, incidentId: id, playbookId: { startsWith: 'PB_PREEMPT_NEXT_STEP' } },
          orderBy: { createdAt: 'asc' },
          select: {
            id: true,
            actionType: true,
            targetLabel: true,
            status: true,
            mode: true,
            riskLevel: true,
            reason: true,
            createdAt: true,
          },
        }),
      }));
      if (!draft) throw notFound('incident');
      const prediction = await d.graph.predict(p.tenantId, draft, q.potential);
      return {
        ...prediction,
        actions: actions.map((a) => ({
          id: a.id,
          action_type: a.actionType,
          target: a.targetLabel,
          status: a.status,
          mode: a.mode,
          risk_level: a.riskLevel,
          reason: a.reason,
          created_at: a.createdAt,
        })),
      };
    },
  );

  f.get(
    '/v1/incidents/:id/reports',
    { preHandler: requireUser('viewer'), schema: { params: idParam } },
    async (req) => {
      const p = user(req);
      const { id } = req.params as { id: string };
      return withTenant(d.app, p.tenantId, async (tx) => {
        if (!(await tx.incident.findUnique({ where: { id }, select: { id: true } }))) throw notFound('incident');
        const rows = await tx.incidentReport.findMany({
          where: { tenantId: p.tenantId, incidentId: id },
          orderBy: { createdAt: 'desc' },
          select: {
            id: true,
            trigger: true,
            status: true,
            sha256: true,
            sizeBytes: true,
            pages: true,
            createdAt: true,
          },
        });
        const pending = await tx.outboxEvent.count({
          where: { tenantId: p.tenantId, destination: 'report', aggregateId: id, status: 'pending' },
        });
        return {
          pending: pending > 0,
          items: rows.map((r) => ({
            id: r.id,
            trigger: r.trigger,
            status: r.status,
            sha256: r.sha256,
            size_bytes: r.sizeBytes,
            pages: r.pages,
            created_at: r.createdAt,
          })),
        };
      });
    },
  );

  f.get(
    '/v1/incidents/:id/reports/:reportId/pdf',
    {
      preHandler: requireUser('viewer'),
      schema: {
        params: {
          type: 'object',
          required: ['id', 'reportId'],
          properties: {
            id: { type: 'string', pattern: UUID.source },
            reportId: { type: 'string', pattern: UUID.source },
          },
        },
      },
    },
    async (req, reply) => {
      const p = user(req);
      const { id, reportId } = req.params as { id: string; reportId: string };
      const r = await withTenant(d.app, p.tenantId, (tx) =>
        tx.incidentReport.findFirst({
          where: { id: reportId, incidentId: id, tenantId: p.tenantId },
          select: { content: true, sha256: true, createdAt: true },
        }),
      );
      if (!r) throw notFound('report');
      const inc = await withTenant(d.app, p.tenantId, (tx) =>
        tx.incident.findUnique({ where: { id }, select: { number: true } }),
      );
      return reply
        .header('content-type', 'application/pdf')
        .header(
          'content-disposition',
          `attachment; filename="tracea-incident-${inc?.number ?? 'x'}-${r.createdAt.toISOString().slice(0, 10)}.pdf"`,
        )
        .header('x-content-sha256', r.sha256)
        .header('cache-control', 'private, no-store')
        .send(Buffer.from(r.content));
    },
  );

  f.post(
    '/v1/incidents/:id/reports',
    { preHandler: requireUser('analyst'), schema: { params: idParam } },
    async (req, reply) => {
      const p = user(req);
      const { id } = req.params as { id: string };
      await withTenant(d.app, p.tenantId, async (tx) => {
        if (!(await tx.incident.findUnique({ where: { id }, select: { id: true } }))) throw notFound('incident');
        await enqueueOutbox(tx, p.tenantId, 'report', 'incident', id, { trigger: 'manual', requested_by: p.userId });
        await audit(tx, p.tenantId, {
          actorType: 'user',
          actorId: p.userId,
          action: 'incident.report.requested',
          targetType: 'incident',
          targetId: id,
          details: { incident_id: id },
          ip: req.ip,
          requestId: req.id,
        });
      });
      return reply.status(202).send({ queued: true });
    },
  );

  f.get(
    '/v1/incidents/:id/analysis',
    {
      preHandler: requireUser('viewer'),
      schema: {
        params: idParam,
        querystring: { type: 'object', properties: { what_if: { type: 'boolean', default: false } } },
      },
    },
    async (req) => {
      const p = user(req);
      const { id } = req.params as { id: string };
      const { what_if } = req.query as { what_if: boolean };
      const draft = await withTenant(d.app, p.tenantId, (tx) => incidentDraft(tx, p.tenantId, id));
      if (!draft) throw notFound('incident');
      return d.graph.analysis(p.tenantId, draft, what_if);
    },
  );

  // ---------- AI analysis (AI-05) ----------
  f.get('/v1/incidents/:id/ai', { preHandler: requireUser('viewer'), schema: { params: idParam } }, async (req) => {
    const p = user(req);
    const { id } = req.params as { id: string };
    return withTenant(d.app, p.tenantId, async (tx) => {
      if (!(await tx.incident.findUnique({ where: { id }, select: { id: true } }))) throw notFound('incident');
      const rows = await tx.aiOutput.findMany({ where: { incidentId: id }, orderBy: { createdAt: 'desc' }, take: 30 });
      const latest = rows.find((r) => r.kind === 'recommendations');
      const configured = Boolean(d.config.env.AI_SERVICE_URL);
      if (!latest) return { configured, analysis: null };
      // All three kinds are written in one transaction, so the newest of each belongs to the same run.
      const pick = (k: string) => rows.find((r) => r.kind === k)?.output ?? null;
      const actions = await tx.responseAction.findMany({
        where: { incidentId: id, proposedBy: 'ai' },
        select: { id: true, actionType: true, targetId: true, status: true },
      });
      return {
        configured,
        analysis: {
          provider: latest.provider,
          model: latest.model,
          prompt_version: latest.promptVersion,
          created_at: latest.createdAt,
          latency_ms: latest.latencyMs,
          grounded: latest.grounded,
          grounding: latest.groundingReport,
          summary: pick('summary'),
          narrative: pick('narrative') ?? [],
          recommendations: latest.output,
        },
        actions: actions.map((a) => ({ id: a.id, action_type: a.actionType, target_id: a.targetId, status: a.status })),
      };
    });
  });

  f.post(
    '/v1/incidents/:id/ai/analyze',
    { preHandler: requireUser('analyst'), schema: { params: idParam } },
    async (req, reply) => {
      const p = user(req);
      const { id } = req.params as { id: string };
      if (!d.config.env.AI_SERVICE_URL) throw conflict('the AI service is not configured (AI_SERVICE_URL)');
      return withTenant(d.app, p.tenantId, async (tx) => {
        if (!(await tx.incident.findUnique({ where: { id }, select: { id: true } }))) throw notFound('incident');
        await enqueueOutbox(tx, p.tenantId, 'ai', 'incident', id, {
          incident_id: id,
          force: true,
          requested_by: p.userId,
        });
        await audit(tx, p.tenantId, {
          actorType: 'user',
          actorId: p.userId,
          action: 'ai.analysis.requested',
          targetType: 'incident',
          targetId: id,
          ip: req.ip,
          requestId: req.id,
        });
        return reply.status(202).send({ queued: true });
      });
    },
  );
}
