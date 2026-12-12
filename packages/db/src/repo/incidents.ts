import type { GroupResult, IncidentDraft, IncidentStatus, RuleMatch } from '@tracea/domain';
import { onNewEvidence, OPEN_STATUSES } from '@tracea/domain';
import type { Prisma } from '@prisma/client';
import type { Tx } from '../index.js';

/**
 * Correlation and grouping state is per tenant and processed by one consumer at a time (the worker holds a
 * per-tenant advisory lock). It is stored as JSON blobs in correlation_states under reserved rule ids.
 */
const ENGINE = '__engine__';
const GROUPER = '__grouper__';
const FAR = new Date('9999-12-31T00:00:00Z');

async function loadBlob(tx: Tx, tenantId: string, ruleId: string): Promise<string | null> {
  const r = await tx.correlationState.findUnique({
    where: { tenantId_ruleId_groupKey: { tenantId, ruleId, groupKey: 'tenant' } },
    select: { data: true },
  });
  const d = r?.data as { json?: string } | undefined;
  return d?.json ?? null;
}

async function saveBlob(tx: Tx, tenantId: string, ruleId: string, json: string): Promise<void> {
  const data = { json } as Prisma.InputJsonValue;
  await tx.correlationState.upsert({
    where: { tenantId_ruleId_groupKey: { tenantId, ruleId, groupKey: 'tenant' } },
    create: { tenantId, ruleId, groupKey: 'tenant', data, startedAt: new Date(), expiresAt: FAR },
    update: { data, version: { increment: 1 } },
  });
}

export const loadEngineState = (tx: Tx, tenantId: string) => loadBlob(tx, tenantId, ENGINE);
export const saveEngineState = (tx: Tx, tenantId: string, json: string) => saveBlob(tx, tenantId, ENGINE, json);

export async function loadDrafts(tx: Tx, tenantId: string): Promise<IncidentDraft[]> {
  const j = await loadBlob(tx, tenantId, GROUPER);
  return j ? (JSON.parse(j) as IncidentDraft[]) : [];
}

/** Keep open drafts and anything touched in the last 7 days; older closed drafts are only in the tables. */
export async function saveDrafts(tx: Tx, tenantId: string, drafts: IncidentDraft[], now = Date.now()): Promise<void> {
  const keep = drafts.filter((d) => d.open || now - Date.parse(d.lastSeen) < 7 * 86400_000);
  await saveBlob(tx, tenantId, GROUPER, JSON.stringify(keep));
}

/**
 * Bring the grouper's `open` flags in line with what analysts did in the database: an incident that was
 * closed, marked false positive or resolved long ago no longer attracts new evidence (it starts a new incident).
 * A recently resolved incident stays joinable; `persistGroupResult` reopens it.
 */
export async function syncDraftStatus(tx: Tx, tenantId: string, drafts: IncidentDraft[], now: string): Promise<void> {
  if (!drafts.length) return;
  const rows = await tx.incident.findMany({
    where: { tenantId, id: { in: drafts.map((d) => d.id) } },
    select: { id: true, status: true, updatedAt: true, mergedInto: true },
  });
  const by = new Map(rows.map((r) => [r.id, r]));
  for (const d of drafts) {
    const r = by.get(d.id);
    if (!r) continue;
    d.open = !r.mergedInto && onNewEvidence(r.status as IncidentStatus, r.updatedAt.toISOString(), now).attach;
  }
}

export async function nextIncidentNumber(tx: Tx, tenantId: string): Promise<number> {
  await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${'incident-number:' + tenantId}))`;
  const max = await tx.incident.aggregate({ where: { tenantId }, _max: { number: true } });
  return (max._max.number ?? 0) + 1;
}

const sev = (s: string) => s as 'info' | 'low' | 'medium' | 'high' | 'critical';

/**
 * Write one grouping result: the match, the incident (created or updated), its events, entities and evidence,
 * merges, and a reopen when new evidence lands on a recently resolved incident. Returns the incident id.
 */
export async function persistGroupResult(
  tx: Tx,
  tenantId: string,
  m: RuleMatch,
  r: GroupResult,
  now: string,
): Promise<{ incidentId: string; created: boolean; reopened: boolean }> {
  const d = r.incident;
  const fields = {
    title: d.title,
    severity: sev(d.severity),
    confidence: d.confidence,
    firstSeen: new Date(d.firstSeen),
    lastSeen: new Date(d.lastSeen),
    tactics: d.tactics,
    techniques: d.techniques,
  };
  let reopened = false;
  const existing = await tx.incident.findUnique({ where: { id: d.id }, select: { status: true, updatedAt: true } });
  if (!existing) {
    await tx.incident.create({
      data: { id: d.id, tenantId, number: await nextIncidentNumber(tx, tenantId), ...fields },
    });
  } else {
    const ev = onNewEvidence(existing.status as IncidentStatus, existing.updatedAt.toISOString(), now);
    await tx.incident.update({
      where: { id: d.id },
      data: { ...fields, status: ev.status, version: { increment: 1 } },
    });
    if (ev.reopened) {
      reopened = true;
      await tx.incidentTransition.create({
        data: {
          tenantId,
          incidentId: d.id,
          fromStatus: existing.status,
          toStatus: ev.status,
          reason: `reopened: new evidence from ${m.ruleId}`,
        },
      });
    }
  }

  const match = await tx.correlationMatch.upsert({
    where: { tenantId_matchKey: { tenantId, matchKey: m.matchKey } },
    create: {
      tenantId,
      ruleId: m.ruleId,
      ruleVersion: m.ruleVersion,
      matchKey: m.matchKey,
      incidentId: d.id,
      eventIds: m.eventIds,
      confidence: m.confidence,
      explanation: JSON.parse(JSON.stringify(m.explanation)) as Prisma.InputJsonValue,
    },
    update: { incidentId: d.id },
  });

  const trig = new Set(d.triggerEventIds);
  await tx.incidentEvent.createMany({
    data: d.eventIds.map((eventId) => ({
      incidentId: d.id,
      eventId,
      tenantId,
      role: trig.has(eventId) ? 'trigger' : 'member',
      ruleId: m.eventIds.includes(eventId) ? m.ruleId : null,
    })),
    skipDuplicates: true,
  });
  await tx.incidentEntity.createMany({
    data: d.entities.map((e) => ({ incidentId: d.id, tenantId, entityType: e.type, entityId: e.id, role: e.role })),
    skipDuplicates: true,
  });
  await tx.incidentEvidence.create({
    data: {
      tenantId,
      incidentId: d.id,
      kind: 'rule_match',
      ref: match.id,
      evidence: 'OBSERVED',
      summary: `${m.ruleId}: ${m.title} (${m.eventIds.length} events, confidence ${m.confidence.toFixed(2)})`,
    },
  });

  for (const from of r.merged) {
    const old = await tx.incident.findUnique({ where: { id: from }, select: { status: true } });
    if (!old) continue;
    await tx.incident.update({
      where: { id: from },
      data: { mergedInto: d.id, status: 'closed', version: { increment: 1 } },
    });
    await tx.incidentTransition.create({
      data: { tenantId, incidentId: from, fromStatus: old.status, toStatus: 'closed', reason: `merged into ${d.id}` },
    });
    await tx.correlationMatch.updateMany({ where: { tenantId, incidentId: from }, data: { incidentId: d.id } });
  }
  return { incidentId: d.id, created: r.created, reopened };
}

export const openStatuses = OPEN_STATUSES;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * The grouper's draft for an incident, or (for incidents no longer kept in grouper state) one rebuilt from the
 * incident tables, so analysis and response work on any incident.
 */
export async function incidentDraft(tx: Tx, tenantId: string, id: string): Promise<IncidentDraft | null> {
  const kept = (await loadDrafts(tx, tenantId)).find((d) => d.id === id);
  if (kept) return kept;
  const inc = await tx.incident.findUnique({ where: { id }, include: { events: true, entities: true } });
  if (!inc) return null;
  const matches = await tx.correlationMatch.findMany({
    where: { tenantId, incidentId: id },
    select: { ruleId: true, matchKey: true },
  });
  const assetIds = inc.entities.filter((e) => e.entityType === 'asset' && UUID.test(e.entityId)).map((e) => e.entityId);
  const identIds = inc.entities
    .filter((e) => e.entityType === 'identity' && UUID.test(e.entityId))
    .map((e) => e.entityId);
  const [assets, idents] = await Promise.all([
    tx.asset.findMany({ where: { id: { in: assetIds } }, select: { id: true, hostname: true } }),
    tx.identity.findMany({ where: { id: { in: identIds } }, select: { id: true, domain: true, name: true } }),
  ]);
  const names = new Map<string, string>([
    ...assets.map((a) => [a.id, a.hostname] as [string, string]),
    ...idents.map((i) => [i.id, i.domain ? `${i.domain}\\${i.name}` : i.name] as [string, string]),
  ]);
  return {
    id: inc.id,
    tenantId,
    title: inc.title,
    severity: inc.severity,
    confidence: inc.confidence,
    firstSeen: inc.firstSeen.toISOString(),
    lastSeen: inc.lastSeen.toISOString(),
    techniques: inc.techniques,
    tactics: inc.tactics,
    ruleIds: [...new Set(matches.map((m) => m.ruleId))],
    matchKeys: matches.map((m) => m.matchKey),
    eventIds: inc.events.map((e) => e.eventId),
    triggerEventIds: inc.events.filter((e) => e.role === 'trigger').map((e) => e.eventId),
    entities: inc.entities.map((e) => ({
      type: e.entityType as 'asset' | 'identity' | 'ip' | 'process',
      id: e.entityId,
      label: names.get(e.entityId) ?? e.entityId.replace(/^[a-z]+:/, ''),
      role: e.role as 'host',
      resolved: UUID.test(e.entityId),
    })),
    mergedFrom: [],
    open: !inc.mergedInto && OPEN_STATUSES.includes(inc.status as IncidentStatus),
  };
}
