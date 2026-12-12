import type { NormalizedEvent } from '@tracea/contracts';
import { severityFromScore } from '../normalize/common.js';
import { sha256 } from '../util/ids.js';
import { entitiesOf } from './entities.js';
import type { CorrelationRule, EntityKey, RuleMatch, SequenceRule, ThresholdRule } from './types.js';

/**
 * Stateful correlation over a time-ordered event stream (BE-17). The state is plain data so the worker can
 * persist it per (tenant, rule, key) in correlation_states and resume after a restart.
 * Late events: an event older than the watermark minus the allowed lateness is still evaluated, but only against
 * open state; it cannot create matches that the sweeper already expired (documented trade-off, ADR-0007).
 */
export interface PartialState {
  ruleId: string;
  key: string;
  stage: number;
  events: NormalizedEvent[];
  startedAt: number;
}

export interface EngineState {
  partials: Map<string, PartialState[]>;
  thresholds: Map<string, NormalizedEvent[]>;
  /** process guid → parent guid, per host; bounded LRU-ish by insertion order. */
  lineage: Map<string, string>;
  emitted: Set<string>;
  /** event ids already processed (bounded by the worker: it keeps the last N per tenant; the DB is the source of truth). */
  processed: Set<string>;
}

export const newState = (): EngineState => ({
  partials: new Map(),
  thresholds: new Map(),
  lineage: new Map(),
  emitted: new Set(),
  processed: new Set(),
});

const LINEAGE_MAX = 200_000;
const MAX_PARTIALS_PER_KEY = 20;

function recordLineage(state: EngineState, e: NormalizedEvent) {
  const child = e.process?.guid;
  const parent = e.process?.parent?.guid;
  if (e.action === 'process_start' && child && parent) {
    state.lineage.set(`${e.tenant_id}|${child}`, `${e.tenant_id}|${parent}`);
    if (state.lineage.size > LINEAGE_MAX) state.lineage.delete(state.lineage.keys().next().value!);
  }
}

function isDescendant(state: EngineState, tenant: string, child?: string | null, ancestor?: string | null): boolean {
  if (!child || !ancestor) return false;
  let cur: string | undefined = `${tenant}|${child}`;
  const target = `${tenant}|${ancestor}`;
  for (let i = 0; i < 12 && cur; i++) {
    if (cur === target) return true;
    cur = state.lineage.get(cur);
  }
  return false;
}

function buildMatch(rule: CorrelationRule, events: NormalizedEvent[], steps: string[]): RuleMatch {
  const ids = events.map((e) => e.event_id);
  const ents = new Map<string, EntityKey>();
  for (const e of events) for (const k of entitiesOf(e)) ents.set(`${k.type}|${k.id}|${k.role}`, k);
  const techniques = [
    ...new Set([...rule.techniques, ...events.flatMap((e) => e.technique_refs.map((r) => r.technique_id))]),
  ].sort();
  const tactics = [...new Set(events.flatMap((e) => e.technique_refs.flatMap((r) => r.tactics)))].sort();
  const sorted = [...events].sort((a, b) => a.event_time.localeCompare(b.event_time));
  const maxScore = Math.max(...events.map((e) => e.severity.score));
  const ruleSev = rule.severity;
  const order = ['info', 'low', 'medium', 'high', 'critical'];
  const evSev = severityFromScore(maxScore);
  const severity = (order.indexOf(evSev) > order.indexOf(ruleSev) ? evSev : ruleSev) as RuleMatch['severity'];
  return {
    ruleId: rule.id,
    ruleVersion: rule.version,
    matchKey: sha256(`${rule.id}:${rule.version}:${[...ids].sort().join(',')}`),
    eventIds: ids,
    triggerEventId: ids[ids.length - 1]!,
    firstSeen: sorted[0]!.event_time,
    lastSeen: sorted[sorted.length - 1]!.event_time,
    severity,
    confidence: Math.round(rule.confidence(events) * 100) / 100,
    techniques,
    tactics,
    entities: [...ents.values()],
    title: rule.title(events),
    explanation: events.map((e, i) => ({
      step: steps[i] ?? `event ${i + 1}`,
      eventId: e.event_id,
      at: e.event_time,
      summary: '',
    })),
  };
}

function runSequence(rule: SequenceRule, state: EngineState, e: NormalizedEvent): RuleMatch[] {
  const t = Date.parse(e.event_time);
  const out: RuleMatch[] = [];
  const ctxBase = { isDescendant: (c?: string | null, a?: string | null) => isDescendant(state, e.tenant_id, c, a) };
  // 1) advance existing partials whose next step accepts this event
  for (let s = 1; s < rule.steps.length; s++) {
    const step = rule.steps[s]!;
    const key = step.key(e);
    if (!key) continue;
    const bucketKey = `${e.tenant_id}|${rule.id}|${key}`;
    const list = state.partials.get(bucketKey) ?? [];
    const keep: PartialState[] = [];
    for (const p of list) {
      if (t - p.startedAt > rule.windowSec * 1000) continue; // expired
      if (
        p.stage === s &&
        step.when(e, { prior: p.events, ...ctxBase }) &&
        !p.events.some((x) => x.event_id === e.event_id)
      ) {
        const events = [...p.events, e];
        if (s === rule.steps.length - 1) {
          const m = buildMatch(
            rule,
            events,
            rule.steps.map((x) => x.name),
          );
          m.explanation = events.map((ev, i) => ({
            step: rule.steps[i]!.name,
            eventId: ev.event_id,
            at: ev.event_time,
            summary: rule.steps[i]!.describe(ev),
          }));
          if (!state.emitted.has(m.matchKey)) {
            state.emitted.add(m.matchKey);
            out.push(m);
          }
          // Completed: drop the partial. A new first step starts a new sequence.
        } else {
          keep.push({ ...p, stage: s + 1, events });
        }
      } else {
        keep.push(p);
      }
    }
    state.partials.set(bucketKey, keep.slice(-MAX_PARTIALS_PER_KEY));
  }
  // 2) start a new partial
  const first = rule.steps[0]!;
  const key0 = first.key(e);
  if (key0 && first.when(e, { prior: [], ...ctxBase })) {
    // A one-step rule matches immediately.
    if (rule.steps.length === 1) {
      const m = buildMatch(rule, [e], [first.name]);
      m.explanation = [{ step: first.name, eventId: e.event_id, at: e.event_time, summary: first.describe(e) }];
      if (!state.emitted.has(m.matchKey)) {
        state.emitted.add(m.matchKey);
        out.push(m);
      }
    } else {
      const bucketKey = `${e.tenant_id}|${rule.id}|${key0}`;
      const list = state.partials.get(bucketKey) ?? [];
      list.push({ ruleId: rule.id, key: key0, stage: 1, events: [e], startedAt: t });
      state.partials.set(bucketKey, list.slice(-MAX_PARTIALS_PER_KEY));
    }
  }
  return out;
}

function runThreshold(rule: ThresholdRule, state: EngineState, e: NormalizedEvent): RuleMatch[] {
  if (!rule.when(e)) return [];
  const key = rule.key(e);
  const d = rule.distinct(e);
  if (!key || !d) return [];
  const bucketKey = `${e.tenant_id}|${rule.id}|${key}`;
  const t = Date.parse(e.event_time);
  const list = (state.thresholds.get(bucketKey) ?? []).filter(
    (x) => t - Date.parse(x.event_time) <= rule.windowSec * 1000,
  );
  list.push(e);
  state.thresholds.set(bucketKey, list.slice(-500));
  const distinct = new Map<string, NormalizedEvent>();
  for (const x of list) {
    const v = rule.distinct(x);
    if (v && !distinct.has(v)) distinct.set(v, x);
  }
  if (distinct.size < rule.threshold) return [];
  const events = [...distinct.values()];
  // Emit once per window-start so a long burst yields one match, extended later by incident grouping.
  const m = buildMatch(
    rule,
    events,
    events.map((_, i) => `occurrence ${i + 1}`),
  );
  m.matchKey = sha256(`${rule.id}:${rule.version}:${bucketKey}:${events[0]!.event_id}`);
  m.explanation = events.map((ev) => ({
    step: rule.name,
    eventId: ev.event_id,
    at: ev.event_time,
    summary: rule.distinct(ev) ?? '',
  }));
  if (state.emitted.has(m.matchKey)) return [];
  state.emitted.add(m.matchKey);
  return [m];
}

export class CorrelationEngine {
  constructor(
    public readonly rules: CorrelationRule[],
    public state: EngineState = newState(),
  ) {}

  /** Feed one event (already normalized, enriched and technique-mapped). Events should arrive in event-time order. */
  process(e: NormalizedEvent): RuleMatch[] {
    // At-least-once delivery: an event seen before is a redelivery and must not advance rules again.
    if (e.duplicate_of || this.state.processed.has(e.event_id)) return [];
    this.state.processed.add(e.event_id);
    recordLineage(this.state, e);
    const out: RuleMatch[] = [];
    for (const r of this.rules)
      out.push(...(r.kind === 'sequence' ? runSequence(r, this.state, e) : runThreshold(r, this.state, e)));
    return out;
  }

  processAll(events: NormalizedEvent[]): RuleMatch[] {
    const sorted = [...events].sort(
      (a, b) => a.event_time.localeCompare(b.event_time) || a.event_id.localeCompare(b.event_id),
    );
    return sorted.flatMap((e) => this.process(e));
  }

  /** Drop partial state older than the rule windows (the sweeper calls this). */
  sweep(now: number) {
    for (const [k, list] of this.state.partials) {
      const rule = this.rules.find((r) => r.id === list[0]?.ruleId);
      const keep = list.filter((p) => !rule || now - p.startedAt <= rule.windowSec * 1000);
      if (keep.length) this.state.partials.set(k, keep);
      else this.state.partials.delete(k);
    }
  }
}

const PROCESSED_MAX = 100_000;

/** Plain JSON snapshot of the engine state (worker persists it; see apps/worker). */
export function serializeState(s: EngineState): string {
  const processed = [...s.processed];
  return JSON.stringify({
    v: 1,
    partials: [...s.partials.entries()],
    thresholds: [...s.thresholds.entries()],
    lineage: [...s.lineage.entries()],
    emitted: [...s.emitted],
    processed: processed.slice(Math.max(0, processed.length - PROCESSED_MAX)),
  });
}

export function deserializeState(json: string): EngineState {
  const o = JSON.parse(json) as {
    v: number;
    partials: [string, PartialState[]][];
    thresholds: [string, NormalizedEvent[]][];
    lineage: [string, string][];
    emitted: string[];
    processed: string[];
  };
  if (o.v !== 1) return newState();
  return {
    partials: new Map(o.partials),
    thresholds: new Map(o.thresholds),
    lineage: new Map(o.lineage),
    emitted: new Set(o.emitted),
    processed: new Set(o.processed),
  };
}
