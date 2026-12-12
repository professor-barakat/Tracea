import type { NormalizedEvent, TechniqueRef } from '@tracea/contracts';
import { severityFromScore } from '../normalize/common.js';
import { MAPPINGS, MAPPING_VERSION, type TechniqueMapping } from './mappings.js';

export { MAPPINGS, MAPPING_VERSION };

/** Apply the mapping table. Keeps vendor / analyst refs, replaces earlier mapping_table refs (re-mapping is idempotent). */
export function mapTechniques(e: NormalizedEvent, table: TechniqueMapping[] = MAPPINGS): NormalizedEvent {
  const kept = e.technique_refs.filter((r) => r.source !== 'mapping_table');
  const byTech = new Map<string, TechniqueRef>();
  let maxSeverity = e.severity.score;
  for (const m of table) {
    let hit: boolean;
    try {
      hit = m.match(e);
    } catch {
      hit = false;
    }
    if (!hit) continue;
    maxSeverity = Math.max(maxSeverity, m.severity);
    const prev = byTech.get(m.technique);
    if (!prev || prev.confidence < m.confidence) {
      byTech.set(m.technique, {
        technique_id: m.technique,
        name: m.name,
        tactics: m.tactics,
        confidence: m.confidence,
        source: 'mapping_table',
        mapping_id: m.id,
      });
    }
  }
  const refs = [
    ...kept,
    ...[...byTech.values()].sort((a, b) => b.confidence - a.confidence || a.technique_id.localeCompare(b.technique_id)),
  ];
  return {
    ...e,
    technique_refs: refs,
    severity: { ...e.severity, score: maxSeverity, label: severityFromScore(maxSeverity) },
    provenance: { ...e.provenance, mapping_version: MAPPING_VERSION },
  };
}

export const tacticsOf = (e: NormalizedEvent) => [...new Set(e.technique_refs.flatMap((r) => r.tactics))];
