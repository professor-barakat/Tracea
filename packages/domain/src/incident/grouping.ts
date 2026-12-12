import type { SeverityLabel } from '@tracea/contracts';
import type { EntityKey, RuleMatch } from '../correlation/types.js';
import { idFor } from '../util/ids.js';

/**
 * Incident grouping (BE-19/BE-22). A rule match joins an open incident that shares at least one resolved-or-named
 * entity with it and whose activity is within GROUP_GAP of the match; a match that bridges two incidents merges
 * them into the older one. Pure function over in-memory incidents; the worker persists the result.
 */
export const GROUP_GAP_MS = 4 * 3600 * 1000;
const SEV = ['info', 'low', 'medium', 'high', 'critical'] as const;

export interface IncidentDraft {
  id: string;
  tenantId: string;
  title: string;
  severity: SeverityLabel;
  confidence: number;
  firstSeen: string;
  lastSeen: string;
  techniques: string[];
  tactics: string[];
  ruleIds: string[];
  matchKeys: string[];
  eventIds: string[];
  triggerEventIds: string[];
  entities: EntityKey[];
  mergedFrom: string[];
  open: boolean;
}

/** Entities that are allowed to link incidents: hosts and named identities. Bare IPs link only when resolved. */
const linkKeys = (ents: EntityKey[]) =>
  new Set(
    ents
      .filter((k) => k.type === 'asset' || k.type === 'identity' || (k.type === 'ip' && k.resolved))
      .map((k) => `${k.type}|${k.id}`),
  );

const maxSev = (a: SeverityLabel, b: SeverityLabel) => (SEV.indexOf(a) >= SEV.indexOf(b) ? a : b);
const uniq = <T>(xs: T[]) => [...new Set(xs)];

function mergeInto(
  target: IncidentDraft,
  m: Pick<
    IncidentDraft,
    | 'severity'
    | 'confidence'
    | 'firstSeen'
    | 'lastSeen'
    | 'techniques'
    | 'tactics'
    | 'ruleIds'
    | 'matchKeys'
    | 'eventIds'
    | 'triggerEventIds'
    | 'entities'
  >,
) {
  target.severity = maxSev(target.severity, m.severity);
  target.confidence = Math.max(target.confidence, m.confidence);
  target.firstSeen = m.firstSeen < target.firstSeen ? m.firstSeen : target.firstSeen;
  target.lastSeen = m.lastSeen > target.lastSeen ? m.lastSeen : target.lastSeen;
  target.techniques = uniq([...target.techniques, ...m.techniques]).sort();
  target.tactics = uniq([...target.tactics, ...m.tactics]).sort();
  target.ruleIds = uniq([...target.ruleIds, ...m.ruleIds]);
  target.matchKeys = uniq([...target.matchKeys, ...m.matchKeys]);
  target.eventIds = uniq([...target.eventIds, ...m.eventIds]);
  target.triggerEventIds = uniq([...target.triggerEventIds, ...m.triggerEventIds]);
  const ents = new Map(target.entities.map((e) => [`${e.type}|${e.id}|${e.role}`, e]));
  for (const e of m.entities) ents.set(`${e.type}|${e.id}|${e.role}`, e);
  target.entities = [...ents.values()];
}

/** Escalation: several distinct high-value rules on one incident raise its severity one step. */
function escalate(inc: IncidentDraft) {
  const strong = inc.ruleIds.filter((r) => !r.startsWith('R6_')).length;
  const touchesCritical = inc.tactics.includes('credential-access') && inc.tactics.includes('lateral-movement');
  if ((strong >= 3 || touchesCritical) && inc.severity === 'high') inc.severity = 'critical';
  if (strong >= 2 && inc.severity === 'medium') inc.severity = 'high';
}

export interface GroupResult {
  incident: IncidentDraft;
  created: boolean;
  merged: string[];
}

export class IncidentGrouper {
  constructor(public incidents: IncidentDraft[] = []) {}

  add(tenantId: string, m: RuleMatch): GroupResult {
    const keys = linkKeys(m.entities);
    const t = Date.parse(m.firstSeen);
    const candidates = this.incidents.filter(
      (i) =>
        i.tenantId === tenantId &&
        i.open &&
        !i.matchKeys.includes(m.matchKey) &&
        t - Date.parse(i.lastSeen) <= GROUP_GAP_MS &&
        Date.parse(i.firstSeen) - Date.parse(m.lastSeen) <= GROUP_GAP_MS &&
        [...linkKeys(i.entities)].some((k) => keys.has(k)),
    );
    const already = this.incidents.find((i) => i.matchKeys.includes(m.matchKey));
    if (already) return { incident: already, created: false, merged: [] };
    const asDraft = {
      severity: m.severity,
      confidence: m.confidence,
      firstSeen: m.firstSeen,
      lastSeen: m.lastSeen,
      techniques: m.techniques,
      tactics: m.tactics,
      ruleIds: [m.ruleId],
      matchKeys: [m.matchKey],
      eventIds: m.eventIds,
      triggerEventIds: [m.triggerEventId],
      entities: m.entities,
    };
    if (candidates.length === 0) {
      const inc: IncidentDraft = {
        id: idFor('incident', tenantId, m.matchKey),
        tenantId,
        title: m.title,
        ...asDraft,
        mergedFrom: [],
        open: true,
      };
      escalate(inc);
      this.incidents.push(inc);
      return { incident: inc, created: true, merged: [] };
    }
    candidates.sort((a, b) => a.firstSeen.localeCompare(b.firstSeen) || a.id.localeCompare(b.id));
    const [target, ...rest] = candidates as [IncidentDraft, ...IncidentDraft[]];
    mergeInto(target, asDraft);
    for (const r of rest) {
      mergeInto(target, r);
      target.mergedFrom.push(r.id, ...r.mergedFrom);
      r.open = false;
    }
    if (
      SEV.indexOf(m.severity) > SEV.indexOf('medium') &&
      target.ruleIds.length > 1 &&
      target.title.startsWith('Multi-stage')
    )
      target.title = m.title;
    escalate(target);
    this.incidents = this.incidents.filter((i) => !rest.includes(i));
    return { incident: target, created: false, merged: rest.map((r) => r.id) };
  }
}
