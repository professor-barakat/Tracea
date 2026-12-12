import type { NormalizedEvent, SeverityLabel } from '@tracea/contracts';

export interface EntityKey {
  type: 'asset' | 'identity' | 'ip' | 'process';
  /** Resolved id when known, otherwise a namespaced attribute like "host:NASHUA" (flagged unresolved). */
  id: string;
  label: string;
  role: 'host' | 'actor' | 'target' | 'source' | 'destination' | 'process';
  resolved: boolean;
}

export interface RuleMatch {
  ruleId: string;
  ruleVersion: number;
  matchKey: string;
  eventIds: string[];
  triggerEventId: string;
  firstSeen: string;
  lastSeen: string;
  severity: SeverityLabel;
  confidence: number;
  techniques: string[];
  tactics: string[];
  entities: EntityKey[];
  title: string;
  explanation: { step: string; eventId: string; at: string; summary: string }[];
}

export interface StepContext {
  /** Previous steps' events, in order. */
  prior: NormalizedEvent[];
  isDescendant: (childGuid: string | null | undefined, ancestorGuid: string | null | undefined) => boolean;
}

export interface Step {
  name: string;
  when: (e: NormalizedEvent, ctx: StepContext) => boolean;
  /** Group key for this event; the same key must hold across steps. Null → event irrelevant for the rule. */
  key: (e: NormalizedEvent) => string | null;
  /** Short human summary for the explanation. */
  describe: (e: NormalizedEvent) => string;
}

export interface SequenceRule {
  kind: 'sequence';
  id: string;
  version: number;
  name: string;
  description: string;
  severity: SeverityLabel;
  windowSec: number;
  techniques: string[];
  steps: Step[];
  title: (events: NormalizedEvent[]) => string;
  confidence: (events: NormalizedEvent[]) => number;
}

export interface ThresholdRule {
  kind: 'threshold';
  id: string;
  version: number;
  name: string;
  description: string;
  severity: SeverityLabel;
  windowSec: number;
  techniques: string[];
  when: (e: NormalizedEvent) => boolean;
  key: (e: NormalizedEvent) => string | null;
  /** Value counted distinctly (e.g. target account, tactic). */
  distinct: (e: NormalizedEvent) => string | null;
  threshold: number;
  title: (events: NormalizedEvent[]) => string;
  confidence: (events: NormalizedEvent[]) => number;
}

export type CorrelationRule = SequenceRule | ThresholdRule;
