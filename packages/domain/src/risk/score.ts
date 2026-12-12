import type { SeverityLabel } from '@tracea/contracts';
import { canonicalJson, sha256 } from '../util/ids.js';

/**
 * Incident risk score v1 (BE-29, SOC-11, ADR-0008). Explainable by construction: the score is the sum of named
 * factor contributions, each with its raw input and a one-line reason, capped at 100. No hidden model.
 */
export const RISK_MODEL_VERSION = 'risk-v1';

export interface RiskInputs {
  severity: SeverityLabel;
  confidence: number; // 0..1, incident confidence
  tactics: string[];
  assetCriticalities: string[]; // criticality of each involved asset
  privilegedIdentities: number; // involved identities that are privileged
  hostsInvolved: number;
  blast: { crownJewels: number; criticalAssets: number; assets: number };
  bestPathToCrownJewel: { hops: number; weakestClass: string } | null;
  crownJewelInvolved: boolean; // a crown jewel is itself an entity of the incident
  exploitableVulns: number; // remote vulns with cvss ≥ 9 on involved assets
  lastSeen: string;
  now: string;
}
export interface RiskFactor {
  name: string;
  weight: number;
  value: number; // 0..1 normalized input
  contribution: number; // weight × value, rounded
  reason: string;
}
export interface RiskResult {
  modelVersion: string;
  score: number;
  label: SeverityLabel;
  factors: RiskFactor[];
  inputsHash: string;
}

const SEV: Record<SeverityLabel, number> = { info: 0, low: 0.25, medium: 0.5, high: 0.75, critical: 1 };
const CRIT: Record<string, number> = { low: 0.2, medium: 0.4, high: 0.7, critical: 1 };
/** Furthest stage reached on a simplified kill chain; later stages weigh more. */
const STAGE: Record<string, number> = {
  reconnaissance: 0.1,
  'resource-development': 0.1,
  'initial-access': 0.3,
  execution: 0.35,
  persistence: 0.5,
  'privilege-escalation': 0.6,
  'defense-evasion': 0.5,
  'credential-access': 0.75,
  discovery: 0.4,
  'lateral-movement': 0.85,
  collection: 0.8,
  'command-and-control': 0.7,
  exfiltration: 1,
  impact: 1,
};

export const RISK_WEIGHTS = {
  severity: 20,
  stage: 20,
  asset_criticality: 15,
  privileged_identity: 10,
  blast_radius: 15,
  path_to_crown_jewel: 10,
  exploitable_vulnerability: 5,
  spread: 5,
} as const;

export function scoreIncident(i: RiskInputs): RiskResult {
  const f: RiskFactor[] = [];
  const add = (name: keyof typeof RISK_WEIGHTS, value: number, reason: string) =>
    f.push({
      name,
      weight: RISK_WEIGHTS[name],
      value: Math.max(0, Math.min(1, value)),
      contribution: Math.round(RISK_WEIGHTS[name] * Math.max(0, Math.min(1, value)) * 10) / 10,
      reason,
    });

  add('severity', SEV[i.severity], `incident severity is ${i.severity}`);
  const stage = i.tactics.reduce((m, t) => Math.max(m, STAGE[t] ?? 0), 0);
  const furthest = i.tactics.filter((t) => (STAGE[t] ?? 0) === stage)[0];
  add('stage', stage, furthest ? `furthest attack stage reached: ${furthest}` : 'no ATT&CK tactic mapped');
  const crit = i.assetCriticalities.reduce((m, c) => Math.max(m, CRIT[c] ?? 0.4), 0);
  add(
    'asset_criticality',
    crit,
    i.assetCriticalities.length
      ? `most critical asset involved is ${i.assetCriticalities.sort((a, b) => (CRIT[b] ?? 0) - (CRIT[a] ?? 0))[0]}`
      : 'no known asset involved',
  );
  add(
    'privileged_identity',
    i.privilegedIdentities > 0 ? 1 : 0,
    i.privilegedIdentities > 0
      ? `${i.privilegedIdentities} privileged account(s) involved`
      : 'no privileged account involved',
  );
  const blast =
    i.blast.crownJewels > 0 ? Math.min(1, 0.6 + 0.2 * i.blast.crownJewels) : Math.min(0.5, i.blast.assets * 0.1);
  add(
    'blast_radius',
    blast,
    `from what the attacker holds, ${i.blast.assets} more asset(s) and ${i.blast.crownJewels} crown jewel(s) are reachable`,
  );
  const p = i.bestPathToCrownJewel;
  const pathV = p ? (1 / p.hops) * (p.weakestClass === 'OBSERVED' ? 1 : p.weakestClass === 'INFERRED' ? 0.85 : 0.5) : 0;
  if (i.crownJewelInvolved) add('path_to_crown_jewel', 1, 'a crown jewel is already involved in the incident');
  else
    add(
      'path_to_crown_jewel',
      Math.min(1, pathV * 1.5),
      p
        ? `a crown jewel is ${p.hops} hop(s) away; weakest link is ${p.weakestClass.toLowerCase()}`
        : 'no path to a crown jewel found',
    );
  add(
    'exploitable_vulnerability',
    i.exploitableVulns > 0 ? 1 : 0,
    i.exploitableVulns > 0
      ? `${i.exploitableVulns} remotely exploitable critical vulnerability(ies) on involved assets`
      : 'no exploitable vulnerability on involved assets',
  );
  add('spread', Math.min(1, (i.hostsInvolved - 1) / 3), `${i.hostsInvolved} host(s) involved`);

  const raw = f.reduce((s, x) => s + x.contribution, 0);
  // Confidence scales the score down (never up): a weak incident cannot reach the top band.
  const hoursIdle = (Date.parse(i.now) - Date.parse(i.lastSeen)) / 3.6e6;
  const recency = hoursIdle <= 24 ? 1 : hoursIdle <= 72 ? 0.9 : 0.75;
  const score = Math.round(Math.min(100, raw * (0.5 + 0.5 * i.confidence) * recency));
  f.push({
    name: 'confidence',
    weight: 0,
    value: i.confidence,
    contribution: 0,
    reason: `score scaled by confidence ${i.confidence.toFixed(2)}`,
  });
  if (recency < 1)
    f.push({
      name: 'recency',
      weight: 0,
      value: recency,
      contribution: 0,
      reason: `no new activity for ${Math.round(hoursIdle)} h`,
    });
  const label: SeverityLabel =
    score >= 80 ? 'critical' : score >= 60 ? 'high' : score >= 35 ? 'medium' : score >= 15 ? 'low' : 'info';
  return {
    modelVersion: RISK_MODEL_VERSION,
    score,
    label,
    factors: f,
    inputsHash: sha256(canonicalJson({ v: RISK_MODEL_VERSION, ...i })),
  };
}
