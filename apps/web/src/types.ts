export type Role = 'admin' | 'soc_manager' | 'analyst' | 'viewer';
export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type IncidentStatus =
  'new' | 'triaged' | 'investigating' | 'contained' | 'resolved' | 'false_positive' | 'closed';
export type EvidenceClass = 'OBSERVED' | 'INFERRED' | 'POTENTIAL' | 'UNKNOWN';

export interface SessionUser {
  id: string;
  name: string;
  role: Role;
  tenant: string;
}

export interface IncidentSummary {
  id: string;
  number: number;
  title: string;
  status: IncidentStatus;
  severity: Severity;
  risk_score: number | null;
  confidence: number;
  first_seen: string;
  last_seen: string;
  tactics: string[];
  techniques: string[];
  assignee: string | null;
  events: number;
  entities: number;
  awaiting_approval: number;
  version: number;
}

export interface RiskFactor {
  name: string;
  value: number;
  weight: number;
  contribution: number;
  reason: string;
}

export interface IncidentEntity {
  type: string;
  id: string;
  role: string;
  resolved: boolean;
  name: string;
  facts: Record<string, unknown> | null;
}

export interface ExplanationStep {
  at: string;
  step: string;
  eventId?: string;
  summary: string;
}

export interface IncidentDetail extends Omit<
  IncidentSummary,
  'assignee' | 'events' | 'entities' | 'awaiting_approval'
> {
  assignee: { id: string; name: string | null } | null;
  entities: IncidentEntity[];
  risk: { score: number; severity: Severity; model: string; factors: RiskFactor[]; computed_at: string } | null;
  matches: {
    id: string;
    rule_id: string;
    rule_version: number;
    confidence: number;
    events: number;
    explanation: ExplanationStep[];
    at: string;
  }[];
  evidence: { kind: string; ref: string; evidence_class: EvidenceClass; summary: string; at: string }[];
  transitions: { from: IncidentStatus; to: IncidentStatus; by: string; reason: string | null; at: string }[];
  notes: { id: string; author: string; body: string; at: string }[];
}

export interface TimelineItem {
  event_id: string;
  time: string;
  role: string;
  rule_id: string | null;
  category: string;
  action: string;
  outcome: string;
  severity: { label: Severity; score: number };
  host: string | null;
  summary: string;
  techniques: { id: string; name: string | null; confidence: number }[];
  process: { image: string | null; pid: number | null; guid: string | null; parent_guid: string | null } | null;
}

export interface GraphNode {
  id: string;
  label: string;
  name: string;
  props: Record<string, unknown>;
  crown_jewel: boolean;
  in_incident: boolean;
}
export interface GraphEdge {
  id: string;
  type: string;
  source: string;
  target: string;
  evidence_class: EvidenceClass;
  confidence: number;
  derivation?: string;
  first_seen?: string;
  last_seen?: string;
}
export interface Subgraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
  truncated: boolean;
}

export interface PathStep {
  from: string;
  to: string;
  via: string;
  evidenceClass: EvidenceClass;
  confidence: number;
  derivation?: string;
}
export interface Analysis {
  what_if: boolean;
  risk: { modelVersion: string; score: number; label: Severity; factors: RiskFactor[] };
  paths: { nodes: string[]; names: string[]; hops: PathStep[]; weakestClass: EvidenceClass; score: number }[];
  paths_truncated: boolean;
  blast: {
    sources: string[];
    reached: {
      id: string;
      label: string;
      hops: number;
      weakestClass: EvidenceClass;
      crownJewel: boolean;
      path: PathStep[];
    }[];
    summary: {
      assets: number;
      identities: number;
      crownJewels: number;
      criticalAssets: number;
      privilegedIdentities: number;
    };
    names: Record<string, string>;
  };
}

export type ActionStatus =
  | 'proposed'
  | 'awaiting_approval'
  | 'approved'
  | 'rejected'
  | 'executing'
  | 'succeeded'
  | 'failed'
  | 'cancelled'
  | 'rolled_back';

export interface ResponseAction {
  id: string;
  incident_id: string;
  playbook_id: string | null;
  action_type: string;
  target: { type: string; id: string; label: string; facts?: Record<string, unknown> };
  risk_level: Severity;
  mode: 'auto' | 'approval_required' | 'manual';
  mode_reason: string;
  status: ActionStatus;
  reason: string;
  proposed_by: string;
  created_at: string;
  expires_at: string | null;
  approvals: { by: string; decision: 'approve' | 'reject'; comment?: string | null; at: string; role?: string }[];
  result: Record<string, unknown> | null;
  can_roll_back: boolean;
  history: { at: string; by: string; from: string | null; to: string; note?: string }[];
}

export interface ResponsePolicy {
  modeByRisk: Record<Severity, 'auto' | 'approval_required' | 'manual'>;
  crownJewelsNeedApproval: boolean;
  approvalExpiryMinutes: number;
  killSwitch: boolean;
  autoMinIncidentRisk: number;
  [k: string]: unknown;
}

export interface AuditEntry {
  id: string;
  at: string;
  actor_type: string;
  actor_id: string | null;
  action: string;
  target_type: string | null;
  target_id: string | null;
  details: Record<string, unknown>;
  hash: string;
}

export interface AiCited {
  text: string;
  citations: string[];
}
export interface AiRecommendation {
  action_type: string;
  target_id: string;
  target_label: string;
  reason: string;
  citations: string[];
  urgency: 'now' | 'soon' | 'consider';
}
export interface AiView {
  configured: boolean;
  analysis: null | {
    provider: string;
    model: string;
    prompt_version: string;
    created_at: string;
    latency_ms: number;
    grounded: boolean;
    grounding: { grounded: boolean; checked: number; dropped: { item: string; why: string }[]; notes: string[] };
    summary: AiCited | null;
    narrative: AiCited[];
    recommendations: AiRecommendation[];
  };
  actions?: { id: string; action_type: string; target_id: string; status: string }[];
}

export interface ReplayMoment {
  index: number;
  at: string;
  new_edges: string[];
  new_nodes: string[];
  events: { id: string; time: string; summary: string; host: string | null; techniques: string[]; role?: string }[];
  totals: { nodes: number; edges: number; events: number; hosts: number; techniques: number };
}

export interface ReplayView extends Omit<Subgraph, 'truncated'> {
  truncated: boolean;
  start: string | null;
  end: string | null;
  bucket_ms: number;
  background_edges: string[];
  background_nodes: string[];
  moments: ReplayMoment[];
}

export interface PredictionView {
  version: string;
  foothold: { id: string; name: string; label: string; crown_jewel: boolean }[];
  targets: {
    id: string;
    label: 'Asset' | 'Identity';
    name: string;
    likelihood: number;
    crown_jewel: boolean;
    names: string[];
    hops: { via: string; evidence_class: EvidenceClass; confidence: number; derivation: string | null }[];
    why: string;
  }[];
  techniques: { technique_id: string; name: string; tactic: string; likelihood: number; because: string[] }[];
  next_tactics: string[];
  preemptive: { action: string; target: { label: string }; reason: string; for_target: string }[];
  actions: {
    id: string;
    action_type: string;
    target: string;
    status: string;
    mode: string;
    risk_level: string;
    reason: string;
    created_at: string;
  }[];
}

export interface ReportsView {
  pending: boolean;
  items: {
    id: string;
    trigger: string;
    status: string;
    sha256: string;
    size_bytes: number;
    pages: number;
    created_at: string;
  }[];
}
