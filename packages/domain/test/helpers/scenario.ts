import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { NormalizedEvent } from '@tracea/contracts';
import { validate } from '@tracea/contracts';
import { CorrelationEngine } from '../../src/correlation/engine.js';
import { RULES_V1 } from '../../src/correlation/rules.js';
import type { RuleMatch } from '../../src/correlation/types.js';
import { referenceData } from '../../src/enrich/reference.js';
import { Resolver } from '../../src/enrich/resolve.js';
import {
  deriveFromEvent,
  deriveFromMatch,
  deriveFromReference,
  type GraphReferenceFile,
} from '../../src/graph/derive.js';
import { Graph } from '../../src/graph/graph.js';
import { IncidentGrouper } from '../../src/incident/grouping.js';
import { EventPipeline } from '../../src/pipeline.js';
import { idFor } from '../../src/util/ids.js';
import { apt29, repoRoot, SOURCE, TENANT } from './data.js';

export const dmevals = () =>
  JSON.parse(readFileSync(join(repoRoot, 'datasets', 'reference', 'dmevals.json'), 'utf8')) as GraphReferenceFile;

/** Full in-process pipeline over one APT29 day: events, matches, incidents and the graph. */
export function runApt29(day: 1 | 2, opts: { validateGraph?: boolean } = {}) {
  const ref = dmevals();
  const pipe = new EventPipeline(new Resolver(referenceData(TENANT, ref)));
  const events = apt29(day, 'windows')
    .map((payload, i) =>
      pipe.run({
        tenantId: TENANT,
        sourceId: SOURCE,
        sourceType: 'edr',
        rawEventId: idFor('raw', day, i),
        receivedAt: new Date('2020-05-03T00:00:00Z'),
        normalizedAt: new Date('2020-05-03T00:00:01Z'),
        payload,
        mappingVersion: 'test',
      }),
    )
    .filter((e): e is NormalizedEvent => e !== null);
  const matches: RuleMatch[] = new CorrelationEngine(RULES_V1).processAll(events);
  const grouper = new IncidentGrouper();
  for (const m of matches) grouper.add(TENANT, m);
  const g = new Graph();
  const at = '2020-05-03T00:00:00Z';
  const cmds = [...deriveFromReference(TENANT, ref, at), ...events.flatMap((e) => deriveFromEvent(e, at))];
  const byId = new Map(events.map((e) => [e.event_id, e]));
  cmds.push(...matches.flatMap((m) => deriveFromMatch(TENANT, m, byId, at)));
  let invalid = 0;
  for (const c of cmds) {
    if (opts.validateGraph && !validate('graph-projection-command.v1', c).ok) invalid++;
    g.apply(c);
  }
  return { events, matches, incidents: grouper.incidents.filter((i) => i.open), graph: g, commands: cmds, invalid };
}
