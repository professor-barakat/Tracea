import type { EvidenceClass } from '@tracea/contracts';
import type { EntityKey } from '../correlation/types.js';
import { assetId, identityId } from '../enrich/reference.js';
import type { Graph } from '../graph/graph.js';
import { attackPaths, blastRadius, isCrownJewel, type AttackPath, type BlastRadius } from '../graph/paths.js';
import type { IncidentDraft } from '../incident/grouping.js';
import { scoreIncident, type RiskResult } from './score.js';

/** Graph node ids for an incident's entities (resolved ids as-is, unresolved mapped to their name-derived ids). */
export function incidentNodeIds(tenant: string, entities: EntityKey[]): string[] {
  const ids = new Set<string>();
  for (const e of entities) {
    if (e.type === 'asset')
      ids.add(e.resolved ? e.id : assetId(tenant, `unresolved:${e.id.replace(/^host:/, '').toUpperCase()}`));
    if (e.type === 'identity') ids.add(e.resolved ? e.id : identityId(tenant, e.id.replace(/^user:/, '')));
  }
  return [...ids];
}

export interface IncidentAnalysis {
  paths: AttackPath[];
  pathsTruncated: boolean;
  blast: BlastRadius;
  risk: RiskResult;
}

/**
 * Paths and blast radius use observed + inferred evidence by default. `whatIf` adds potential edges
 * (reference admin rights, zone reachability with exploitable vulnerabilities).
 */
export function analyzeIncident(g: Graph, inc: IncidentDraft, now: string, whatIf = false): IncidentAnalysis {
  const classes: EvidenceClass[] = whatIf ? ['OBSERVED', 'INFERRED', 'POTENTIAL'] : ['OBSERVED', 'INFERRED'];
  const sources = incidentNodeIds(inc.tenantId, inc.entities).filter((id) => g.nodes.has(id));
  // A source that already is a crown jewel is reported by asset criticality, not as a path.
  const { paths, truncated } = attackPaths(g, sources, (n) => isCrownJewel(n) && !sources.includes(n.id), { classes });
  const blast = blastRadius(g, sources, { classes });
  const assets = sources.map((id) => g.nodes.get(id)!).filter((n) => n.label === 'Asset');
  const idents = sources.map((id) => g.nodes.get(id)!).filter((n) => n.label === 'Identity');
  const vulnCount = assets.reduce(
    (s, a) =>
      s +
      g.out(a.id, new Set(['OBSERVED', 'POTENTIAL'])).filter((e) => {
        const v = g.nodes.get(e.to);
        return e.type === 'HAS_VULNERABILITY' && v?.props.remote === true && Number(v.props.cvss ?? 0) >= 9;
      }).length,
    0,
  );
  const best = paths[0];
  const risk = scoreIncident({
    severity: inc.severity,
    confidence: inc.confidence,
    tactics: inc.tactics,
    assetCriticalities: assets.map((a) => String(a.props.criticality ?? 'medium')),
    privilegedIdentities: idents.filter((i) => i.props.privileged === true).length,
    hostsInvolved: assets.length,
    blast: {
      crownJewels: blast.summary.crownJewels,
      criticalAssets: blast.summary.criticalAssets,
      assets: blast.summary.assets,
    },
    bestPathToCrownJewel: best ? { hops: best.hops.length, weakestClass: best.weakestClass } : null,
    crownJewelInvolved: sources.some((id) => isCrownJewel(g.nodes.get(id))),
    exploitableVulns: vulnCount,
    lastSeen: inc.lastSeen,
    now,
  });
  return { paths, pathsTruncated: truncated, blast, risk };
}
