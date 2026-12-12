import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { NormalizedEvent } from '@tracea/contracts';
import { CorrelationEngine } from '../src/correlation/engine.js';
import { RULES_V1 } from '../src/correlation/rules.js';
import { referenceData, type ReferenceFile } from '../src/enrich/reference.js';
import { Resolver } from '../src/enrich/resolve.js';
import { IncidentGrouper } from '../src/incident/grouping.js';
import { EventPipeline } from '../src/pipeline.js';
import { idFor } from '../src/util/ids.js';
import { apt29, repoRoot, SOURCE, TENANT } from './helpers/data.js';

const ref = JSON.parse(readFileSync(join(repoRoot, 'datasets', 'reference', 'dmevals.json'), 'utf8')) as ReferenceFile;

function events(day: 1 | 2): NormalizedEvent[] {
  const pipe = new EventPipeline(new Resolver(referenceData(TENANT, ref)));
  return apt29(day, 'windows')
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
}

describe('correlation on APT29 (validation scenario, dmevals)', () => {
  const d1 = events(1);
  const m1 = new CorrelationEngine(RULES_V1).processAll(d1);
  const ids1 = new Set(m1.map((m) => m.ruleId));

  it('day 1: lure-to-interpreter and lateral movement fire', () => {
    expect(ids1.has('R1_LURE_TO_INTERPRETER')).toBe(true);
    expect(ids1.has('R3_LATERAL_ADMIN_SHARE_SERVICE')).toBe(true);
  });

  it('day 1: every match cites events that exist, in time order, with an explanation per step', () => {
    const byId = new Map(d1.map((e) => [e.event_id, e]));
    for (const m of m1) {
      expect(m.eventIds.every((id) => byId.has(id))).toBe(true);
      expect(m.firstSeen <= m.lastSeen).toBe(true);
      expect(m.explanation.length).toBeGreaterThan(0);
    }
  });

  it('day 1: matches group into a small number of incidents, the main one high or critical', () => {
    const g = new IncidentGrouper();
    for (const m of m1) g.add(TENANT, m);
    const open = g.incidents.filter((i) => i.open);
    expect(open.length).toBeGreaterThan(0);
    expect(open.length).toBeLessThanOrEqual(4);
    const main = [...open].sort((a, b) => b.eventIds.length - a.eventIds.length)[0]!;
    expect(['high', 'critical']).toContain(main.severity);
    expect(main.ruleIds).toContain('R1_LURE_TO_INTERPRETER');
  });

  it('re-processing the same events emits nothing new (idempotent)', () => {
    const eng = new CorrelationEngine(RULES_V1);
    const first = eng.processAll(d1).length;
    expect(eng.processAll(d1)).toHaveLength(0);
    expect(first).toBe(m1.length);
  });

  it('day 2: account manipulation fires', () => {
    const m2 = new CorrelationEngine(RULES_V1).processAll(events(2));
    expect(m2.map((m) => m.ruleId)).toContain('R5_ACCOUNT_MANIPULATION');
  });
});
