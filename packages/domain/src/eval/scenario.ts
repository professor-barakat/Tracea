import type { NormalizedEvent } from '@tracea/contracts';
import { CorrelationEngine } from '../correlation/engine.js';
import { RULES_V1 } from '../correlation/rules.js';
import type { CorrelationRule, RuleMatch } from '../correlation/types.js';
import { referenceData, type ReferenceFile } from '../enrich/reference.js';
import { Resolver } from '../enrich/resolve.js';
import { IncidentGrouper, type IncidentDraft } from '../incident/grouping.js';
import { EventPipeline } from '../pipeline.js';
import { idFor } from '../util/ids.js';

/**
 * Runs raw vendor records through the same stages the worker runs (normalize, enrich, map, dedup, correlate,
 * group) in memory. Used by the evaluation scripts (SOC-15, SOC-17, SOC-21) and the scenario tests (SOC-05, SOC-13).
 */
export interface ScenarioResult {
  events: NormalizedEvent[];
  matches: RuleMatch[];
  incidents: IncidentDraft[];
}

export function runScenario(
  tenantId: string,
  ref: ReferenceFile,
  payloads: Record<string, unknown>[],
  opts: { key?: string; rules?: CorrelationRule[] } = {},
): ScenarioResult {
  const pipe = new EventPipeline(new Resolver(referenceData(tenantId, ref)));
  const events = payloads
    .map((payload, i) =>
      pipe.run({
        tenantId,
        sourceId: idFor('eval-source', tenantId),
        sourceType: 'edr',
        rawEventId: idFor('raw', opts.key ?? 'scenario', i),
        receivedAt: new Date('2020-01-01T00:00:00Z'),
        normalizedAt: new Date('2020-01-01T00:00:01Z'),
        payload,
        mappingVersion: 'eval',
      }),
    )
    .filter((e): e is NormalizedEvent => e !== null)
    .sort((a, b) => a.event_time.localeCompare(b.event_time));
  const matches = new CorrelationEngine(opts.rules ?? RULES_V1).processAll(events);
  const grouper = new IncidentGrouper();
  for (const m of matches) grouper.add(tenantId, m);
  return { events, matches, incidents: grouper.incidents.filter((i) => i.open) };
}

/** ATT&CK tactic names as TRACEA writes them, from the dataset category labels ("credential_access"). */
export const tacticOf = (category: string) => category.replace(/_/g, '-');

/**
 * An incident is about a labeled attack when it shares a technique (or its parent) with the label, or reaches the
 * labeled tactic. Used to score precision; a stricter check is the technique overlap alone.
 */
export function matchesLabel(
  inc: Pick<IncidentDraft, 'techniques' | 'tactics'>,
  techniques: string[],
  category?: string,
) {
  const parent = (t: string) => t.split('.')[0];
  const tech = inc.techniques.some((t) => techniques.some((w) => parent(w) === parent(t)));
  return tech || (category ? inc.tactics.includes(tacticOf(category)) : false);
}
