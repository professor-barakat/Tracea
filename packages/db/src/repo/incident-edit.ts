import { randomUUID } from 'node:crypto';
import { deriveIncident, idFor, tacticsOf, type EntityKey, type IncidentDraft } from '@tracea/domain';
import type { GraphProjectionCommand, NormalizedEvent } from '@tracea/contracts';
import type { Prisma } from '@prisma/client';
import type { Tx } from '../index.js';
import { incidentDraft, loadDrafts, nextIncidentNumber, saveDrafts } from './incidents.js';

/**
 * Manual merge and split of incidents (BE-26). Both run under the same per-tenant lock as the correlate stage, so the
 * grouper never works on a half-edited incident, and both keep the grouper's drafts, the incident tables, the attack
 * graph and the risk score in step: the graph gets the incidents' nodes again and risk is recomputed through the
 * outbox, which also refreshes the response plan and the AI analysis.
 */
export class IncidentEditError extends Error {
  constructor(
    readonly code: 'not_found' | 'conflict' | 'invalid',
    message: string,
  ) {
    super(message);
  }
}

const SEV = ['info', 'low', 'medium', 'high', 'critical'] as const;
type Sev = (typeof SEV)[number];
const maxSev = (a: string, b: string): Sev => (SEV.indexOf(a as Sev) >= SEV.indexOf(b as Sev) ? a : b) as Sev;
const uniq = <T>(xs: T[]) => [...new Set(xs)];
const entityKey = (e: { type: string; id: string; role: string }) => `${e.type}|${e.id}|${e.role}`;
const CLOSED = ['closed', 'false_positive'];

async function lock(tx: Tx, tenantId: string) {
  // The correlate stage only tries this lock and comes back later, so an edit never waits long.
  await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${'correlate:' + tenantId}))`;
}

async function draftOf(tx: Tx, tenantId: string, id: string): Promise<IncidentDraft> {
  const d = await incidentDraft(tx, tenantId, id);
  if (!d) throw new IncidentEditError('not_found', `incident ${id} not found`);
  return d;
}

/** Replace the incident's node in the graph: drop the old one with its edges, then write it as it is now. */
function graphCommands(
  tenantId: string,
  drafts: { draft: IncidentDraft; number: number; status: string }[],
  removed: string[],
  now: string,
): GraphProjectionCommand[] {
  const del = (id: string): GraphProjectionCommand => ({
    schema_version: '1.0',
    command_id: idFor('graph-cmd', tenantId, 'delete_node', `Incident|${id}|${now}`),
    tenant_id: tenantId,
    projection_version: 1,
    issued_at: now,
    kind: 'delete_node',
    node: { label: 'Incident', id, properties: {} },
  });
  return [
    ...removed.map(del),
    ...drafts.flatMap(({ draft, number, status }) => [
      del(draft.id),
      ...deriveIncident(tenantId, { ...draft, number, status }, now),
    ]),
  ];
}

async function enqueue(tx: Tx, tenantId: string, cmds: GraphProjectionCommand[], recompute: string[]) {
  // Rows written in one transaction share created_at, and the worker reads them by created_at then id; a node must be
  // dropped before it is written again, so each command gets its own millisecond.
  const base = Date.now();
  if (cmds.length)
    await tx.outboxEvent.createMany({
      data: cmds.map((c, i) => ({
        createdAt: new Date(base + i),
        tenantId,
        destination: 'graph' as const,
        aggregateType: 'incident',
        aggregateId: c.node?.id ?? c.edge?.from.id ?? tenantId,
        payload: c as unknown as Prisma.InputJsonValue,
      })),
    });
  for (const id of recompute)
    await tx.outboxEvent.create({
      data: { tenantId, destination: 'risk', aggregateType: 'incident', aggregateId: id, payload: { incident_id: id } },
    });
}

async function saveDraftChanges(tx: Tx, tenantId: string, changed: IncidentDraft[], closed: string[], now: string) {
  const drafts = await loadDrafts(tx, tenantId);
  const byId = new Map(drafts.map((d) => [d.id, d]));
  for (const id of closed) {
    const d = byId.get(id);
    if (d) d.open = false;
  }
  for (const d of changed) byId.set(d.id, d);
  await saveDrafts(tx, tenantId, [...byId.values()], Date.parse(now));
}

export interface EditActor {
  userId: string;
  reason: string;
}

/**
 * Merge `sourceIds` into `targetId`. The sources are closed with a pointer to the target and keep their own rows as
 * history; their events, entities and rule matches are added to the target.
 */
export async function mergeIncidents(
  tx: Tx,
  tenantId: string,
  targetId: string,
  sourceIds: string[],
  actor: EditActor,
  now: string,
): Promise<{ target: { id: string; number: number }; merged: { id: string; number: number }[] }> {
  await lock(tx, tenantId);
  const ids = uniq(sourceIds);
  if (!ids.length) throw new IncidentEditError('invalid', 'name at least one incident to merge');
  if (ids.includes(targetId)) throw new IncidentEditError('invalid', 'an incident cannot be merged into itself');
  const rows = await tx.incident.findMany({ where: { tenantId, id: { in: [targetId, ...ids] } } });
  const target = rows.find((r) => r.id === targetId);
  if (!target) throw new IncidentEditError('not_found', 'incident not found');
  if (target.mergedInto)
    throw new IncidentEditError('conflict', `incident #${target.number} was merged into another one`);
  if (CLOSED.includes(target.status))
    throw new IncidentEditError('conflict', `incident #${target.number} is ${target.status}; reopen it first`);
  const sources = ids.map((id) => {
    const r = rows.find((x) => x.id === id);
    if (!r) throw new IncidentEditError('not_found', `incident ${id} not found`);
    if (r.mergedInto) throw new IncidentEditError('conflict', `incident #${r.number} was already merged`);
    return r;
  });

  // The target's draft takes in everything the sources had.
  const t = await draftOf(tx, tenantId, targetId);
  const srcDrafts = await Promise.all(ids.map((id) => draftOf(tx, tenantId, id)));
  const entities = new Map(t.entities.map((e) => [entityKey(e), e]));
  for (const s of srcDrafts) for (const e of s.entities) if (!entities.has(entityKey(e))) entities.set(entityKey(e), e);
  const all = [target, ...sources];
  const merged: IncidentDraft = {
    ...t,
    severity: all.reduce<Sev>((a, r) => maxSev(a, r.severity), target.severity as Sev),
    confidence: Math.max(...all.map((r) => r.confidence)),
    firstSeen: new Date(Math.min(...all.map((r) => r.firstSeen.getTime()))).toISOString(),
    lastSeen: new Date(Math.max(...all.map((r) => r.lastSeen.getTime()))).toISOString(),
    techniques: uniq(all.flatMap((r) => r.techniques)),
    tactics: uniq(all.flatMap((r) => r.tactics)),
    ruleIds: uniq([t, ...srcDrafts].flatMap((d) => d.ruleIds)),
    matchKeys: uniq([t, ...srcDrafts].flatMap((d) => d.matchKeys)),
    eventIds: uniq([t, ...srcDrafts].flatMap((d) => d.eventIds)),
    triggerEventIds: uniq([t, ...srcDrafts].flatMap((d) => d.triggerEventIds)),
    entities: [...entities.values()],
    mergedFrom: uniq([...t.mergedFrom, ...srcDrafts.flatMap((d) => [d.id, ...d.mergedFrom])]),
  };

  await tx.incident.update({
    where: { id: targetId },
    data: {
      severity: merged.severity,
      confidence: merged.confidence,
      firstSeen: new Date(merged.firstSeen),
      lastSeen: new Date(merged.lastSeen),
      techniques: merged.techniques,
      tactics: merged.tactics,
      version: { increment: 1 },
    },
  });
  const events = await tx.incidentEvent.findMany({ where: { tenantId, incidentId: { in: ids } } });
  await tx.incidentEvent.createMany({
    data: events.map((e) => ({ incidentId: targetId, eventId: e.eventId, tenantId, role: e.role, ruleId: e.ruleId })),
    skipDuplicates: true,
  });
  const ents = await tx.incidentEntity.findMany({ where: { tenantId, incidentId: { in: ids } } });
  await tx.incidentEntity.createMany({
    data: ents.map((e) => ({
      incidentId: targetId,
      tenantId,
      entityType: e.entityType,
      entityId: e.entityId,
      role: e.role,
    })),
    skipDuplicates: true,
  });
  await tx.correlationMatch.updateMany({
    where: { tenantId, incidentId: { in: ids } },
    data: { incidentId: targetId },
  });
  for (const s of sources) {
    await tx.incident.update({
      where: { id: s.id },
      data: { mergedInto: targetId, status: 'closed', version: { increment: 1 } },
    });
    await tx.incidentTransition.create({
      data: {
        tenantId,
        incidentId: s.id,
        fromStatus: s.status,
        toStatus: 'closed',
        actorId: actor.userId,
        reason: `merged into #${target.number} by an analyst: ${actor.reason}`,
      },
    });
  }
  await tx.incidentEvidence.create({
    data: {
      tenantId,
      incidentId: targetId,
      kind: 'analyst_note',
      ref: actor.userId,
      evidence: 'OBSERVED',
      summary: `An analyst merged ${sources.map((s) => `#${s.number}`).join(', ')} into this incident: ${actor.reason}`,
    },
  });

  await saveDraftChanges(tx, tenantId, [merged], ids, now);
  await enqueue(
    tx,
    tenantId,
    graphCommands(tenantId, [{ draft: merged, number: target.number, status: target.status }], ids, now),
    [targetId],
  );
  return {
    target: { id: targetId, number: target.number },
    merged: sources.map((s) => ({ id: s.id, number: s.number })),
  };
}

/** Lower-cased names an event touches, to tell which of an incident's entities it involves. */
function touched(e: {
  assetId: string | null;
  actorIdentityId: string | null;
  targetIdentityId: string | null;
  hostname: string | null;
  srcIp: string | null;
  dstIp: string | null;
  processGuid: string | null;
}) {
  const s = new Set<string>();
  for (const v of [e.assetId, e.actorIdentityId, e.targetIdentityId, e.srcIp, e.dstIp, e.processGuid])
    if (v) s.add(v.toLowerCase());
  if (e.hostname) {
    s.add(e.hostname.toLowerCase());
    s.add(e.hostname.split('.')[0]!.toLowerCase());
  }
  return s;
}
const involves = (names: Set<string>, en: EntityKey) => {
  const id = en.id.toLowerCase();
  return names.has(id) || names.has(id.replace(/^[a-z]+:/, '')) || names.has(en.label.toLowerCase());
};

/**
 * Move `eventIds` out of `sourceId` into a new incident. Rule matches whose events all move go with them; the rest
 * stay. Each incident keeps the entities, techniques and tactics its own events show.
 */
export async function splitIncident(
  tx: Tx,
  tenantId: string,
  sourceId: string,
  eventIds: string[],
  actor: EditActor,
  now: string,
  title?: string,
): Promise<{ source: { id: string; number: number }; created: { id: string; number: number } }> {
  await lock(tx, tenantId);
  const src = await tx.incident.findUnique({ where: { id: sourceId }, include: { events: true } });
  if (!src || src.tenantId !== tenantId) throw new IncidentEditError('not_found', 'incident not found');
  if (src.mergedInto) throw new IncidentEditError('conflict', `incident #${src.number} was merged into another one`);
  if (CLOSED.includes(src.status))
    throw new IncidentEditError('conflict', `incident #${src.number} is ${src.status}; reopen it first`);
  const moving = new Set(eventIds);
  const own = new Set(src.events.map((e) => e.eventId));
  const foreign = [...moving].filter((id) => !own.has(id));
  if (!moving.size) throw new IncidentEditError('invalid', 'name at least one event to move');
  if (foreign.length) throw new IncidentEditError('invalid', `${foreign.length} event(s) are not in this incident`);
  if (moving.size === own.size)
    throw new IncidentEditError('invalid', 'at least one event has to stay in the incident');

  const evs = await tx.normalizedEvent.findMany({
    where: { tenantId, id: { in: [...own] } },
    select: {
      id: true,
      eventTime: true,
      techniqueIds: true,
      assetId: true,
      actorIdentityId: true,
      targetIdentityId: true,
      hostname: true,
      srcIp: true,
      dstIp: true,
      processGuid: true,
      document: true,
    },
  });
  const part = (inMoved: boolean) => evs.filter((e) => moving.has(e.id) === inMoved);
  const describe = (list: typeof evs) => {
    const names = new Set<string>();
    for (const e of list) for (const n of touched(e)) names.add(n);
    const times = list.map((e) => e.eventTime.getTime());
    return {
      names,
      techniques: uniq(list.flatMap((e) => e.techniqueIds)),
      tactics: uniq(list.flatMap((e) => tacticsOf(e.document as unknown as NormalizedEvent))),
      firstSeen: new Date(times.length ? Math.min(...times) : src.firstSeen.getTime()).toISOString(),
      lastSeen: new Date(times.length ? Math.max(...times) : src.lastSeen.getTime()).toISOString(),
    };
  };
  const moved = describe(part(true));
  const kept = describe(part(false));

  const d = await draftOf(tx, tenantId, sourceId);
  const matches = await tx.correlationMatch.findMany({
    where: { tenantId, incidentId: sourceId },
    select: { id: true, matchKey: true, ruleId: true, eventIds: true },
  });
  const goes = matches.filter((m) => m.eventIds.length > 0 && m.eventIds.every((id) => moving.has(id)));
  const stays = matches.filter((m) => !goes.includes(m));
  // An entity no event shows (for example one a rule added) stays with the original incident.
  const newEntities = d.entities.filter((e) => involves(moved.names, e));
  const keptEntities = d.entities.filter((e) => involves(kept.names, e) || !involves(moved.names, e));
  // Techniques a rule added without an event that shows them also stay.
  const fromEvents = new Set([...moved.techniques, ...kept.techniques]);
  const keptTechniques = uniq([...kept.techniques, ...src.techniques.filter((t) => !fromEvents.has(t))]);

  const id = randomUUID();
  const number = await nextIncidentNumber(tx, tenantId);
  const newDraft: IncidentDraft = {
    id,
    tenantId,
    title: title ?? `${src.title} (split from #${src.number})`,
    severity: src.severity,
    confidence: src.confidence,
    firstSeen: moved.firstSeen,
    lastSeen: moved.lastSeen,
    techniques: moved.techniques,
    tactics: moved.tactics,
    ruleIds: uniq(goes.map((m) => m.ruleId)),
    matchKeys: goes.map((m) => m.matchKey),
    eventIds: [...moving],
    triggerEventIds: d.triggerEventIds.filter((x) => moving.has(x)),
    entities: newEntities,
    mergedFrom: [],
    open: true,
  };
  const keptDraft: IncidentDraft = {
    ...d,
    firstSeen: kept.firstSeen,
    lastSeen: kept.lastSeen,
    techniques: keptTechniques,
    tactics: uniq([
      ...kept.tactics,
      ...src.tactics.filter((t) => !moved.tactics.includes(t) || kept.tactics.includes(t)),
    ]),
    ruleIds: uniq(stays.map((m) => m.ruleId)),
    matchKeys: stays.map((m) => m.matchKey),
    eventIds: d.eventIds.filter((x) => !moving.has(x)),
    triggerEventIds: d.triggerEventIds.filter((x) => !moving.has(x)),
    entities: keptEntities,
  };

  await tx.incident.create({
    data: {
      id,
      tenantId,
      number,
      title: newDraft.title,
      severity: src.severity,
      confidence: src.confidence,
      firstSeen: new Date(newDraft.firstSeen),
      lastSeen: new Date(newDraft.lastSeen),
      tactics: newDraft.tactics,
      techniques: newDraft.techniques,
      assignee: src.assignee,
    },
  });
  await tx.incidentEvent.createMany({
    data: src.events
      .filter((e) => moving.has(e.eventId))
      .map((e) => ({ incidentId: id, eventId: e.eventId, tenantId, role: e.role, ruleId: e.ruleId })),
  });
  await tx.incidentEvent.deleteMany({ where: { incidentId: sourceId, eventId: { in: [...moving] } } });
  await tx.incidentEntity.createMany({
    data: newEntities.map((e) => ({ incidentId: id, tenantId, entityType: e.type, entityId: e.id, role: e.role })),
    skipDuplicates: true,
  });
  const keep = new Set(keptEntities.map(entityKey));
  for (const e of d.entities.filter((x) => !keep.has(entityKey(x))))
    await tx.incidentEntity.deleteMany({
      where: { incidentId: sourceId, entityType: e.type, entityId: e.id, role: e.role },
    });
  if (goes.length)
    await tx.correlationMatch.updateMany({ where: { id: { in: goes.map((m) => m.id) } }, data: { incidentId: id } });
  await tx.incident.update({
    where: { id: sourceId },
    data: {
      firstSeen: new Date(keptDraft.firstSeen),
      lastSeen: new Date(keptDraft.lastSeen),
      techniques: keptDraft.techniques,
      tactics: keptDraft.tactics,
      version: { increment: 1 },
    },
  });
  const note = (incidentId: string, summary: string) =>
    tx.incidentEvidence.create({
      data: { tenantId, incidentId, kind: 'analyst_note', ref: actor.userId, evidence: 'OBSERVED', summary },
    });
  await note(sourceId, `An analyst moved ${moving.size} event(s) to #${number}: ${actor.reason}`);
  await note(id, `An analyst split this incident from #${src.number}: ${actor.reason}`);

  await saveDraftChanges(tx, tenantId, [keptDraft, newDraft], [], now);
  await enqueue(
    tx,
    tenantId,
    graphCommands(
      tenantId,
      [
        { draft: keptDraft, number: src.number, status: src.status },
        { draft: newDraft, number, status: 'new' },
      ],
      [],
      now,
    ),
    [sourceId, id],
  );
  return { source: { id: sourceId, number: src.number }, created: { id, number } };
}
