import type { NormalizedEvent } from '@tracea/contracts';
import { mapTechniques } from './attack/map.js';
import { dedupBucket, findDuplicate, semanticKey, type DedupCandidate } from './dedup.js';
import type { Resolver } from './enrich/resolve.js';
import { normalize, type NormalizeInput } from './normalize/index.js';

/**
 * In-process version of the worker's per-event stages (normalize → enrich → map → dedup). The worker runs the
 * same functions one stage per queue; this exists for tests, replay dry-runs and the evaluation scripts.
 */
export class EventPipeline {
  private recent = new Map<string, DedupCandidate[]>();
  constructor(private readonly resolver: Resolver) {}

  run(input: NormalizeInput): NormalizedEvent | null {
    let e: NormalizedEvent;
    try {
      e = normalize(input);
    } catch {
      return null;
    }
    e = mapTechniques(this.resolver.event(e));
    const key = semanticKey(e);
    const b = dedupBucket(e.event_time);
    const cands = [...(this.recent.get(`${key}|${b - 1}`) ?? []), ...(this.recent.get(`${key}|${b}`) ?? [])];
    const dup = findDuplicate(e, cands);
    if (dup) e = { ...e, duplicate_of: dup };
    const slot = `${key}|${b}`;
    this.recent.set(slot, [...(this.recent.get(slot) ?? []), { id: e.event_id, eventTime: e.event_time }]);
    return e;
  }
}
