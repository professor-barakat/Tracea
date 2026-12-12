import type { SeverityLabel } from '@tracea/contracts';

export type ActionType =
  | 'collect_triage'
  | 'kill_process'
  | 'quarantine_file'
  | 'isolate_host'
  | 'disable_account'
  | 'reset_password'
  | 'revoke_sessions'
  | 'remove_group_member'
  | 'block_ip';
export type ActionMode = 'auto' | 'approval_required' | 'manual';
export type ActionStatus =
  | 'proposed'
  | 'awaiting_approval'
  | 'approved'
  | 'rejected'
  | 'executing'
  | 'succeeded'
  | 'failed'
  | 'rolled_back'
  | 'cancelled';
export type TargetType = 'asset' | 'identity' | 'process' | 'file' | 'ip' | 'membership';
export type Role = 'admin' | 'soc_manager' | 'analyst' | 'viewer';
export type ApproverRole = Role;

export interface ActionTarget {
  type: TargetType;
  id: string;
  label: string;
  /** facts the policy needs: criticality, role, privileged, external… */
  facts: Record<string, string | number | boolean | null>;
}

export interface ProposedAction {
  incidentId: string;
  playbookId: string | null;
  actionType: ActionType;
  target: ActionTarget;
  params: Record<string, unknown>;
  riskLevel: SeverityLabel;
  mode: ActionMode;
  reason: string;
  /** Why this mode: the policy line that decided it. */
  modeReason: string;
  proposedBy: 'system' | 'ai' | `user:${string}`;
  idempotencyKey: string;
  evidenceEventIds: string[];
}

export interface ActionRecord extends ProposedAction {
  id: string;
  status: ActionStatus;
  createdAt: string;
  expiresAt: string | null;
  approvals: { by: string; role: Role; decision: 'approve' | 'reject'; comment: string | null; at: string }[];
  result: Record<string, unknown> | null;
  rollback: Record<string, unknown> | null;
  history: { at: string; from: ActionStatus | null; to: ActionStatus; by: string; note: string | null }[];
}
