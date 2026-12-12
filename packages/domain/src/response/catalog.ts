import type { SeverityLabel } from '@tracea/contracts';
import type { ActionTarget, ActionType } from './types.js';

export interface ActionSpec {
  type: ActionType;
  target: ActionTarget['type'];
  description: string;
  reversible: boolean;
  rollback: ActionType | 'restore' | null;
  /** Changes nothing on the target (evidence collection only). */
  readOnly: boolean;
  risk: (t: ActionTarget) => SeverityLabel;
}

const critOf = (t: ActionTarget): SeverityLabel => {
  if (t.facts.role === 'domain_controller' || t.facts.criticality === 'critical') return 'critical';
  if (t.facts.criticality === 'high') return 'high';
  return 'medium';
};

/**
 * Response action catalog. Risk is the *business* risk of taking the action (what breaks if it is wrong), not the
 * incident risk: isolating a domain controller is critical even when the incident is medium.
 */
export const ACTIONS: Record<ActionType, ActionSpec> = {
  collect_triage: {
    type: 'collect_triage',
    target: 'asset',
    description: 'Collect a triage package (process list, autoruns, recent logs) from the host',
    reversible: true,
    rollback: null,
    readOnly: true,
    risk: () => 'low',
  },
  kill_process: {
    type: 'kill_process',
    target: 'process',
    description: 'Terminate the process and its children',
    reversible: false,
    rollback: null,
    readOnly: false,
    risk: (t) => (t.facts.system_process ? 'critical' : 'low'),
  },
  quarantine_file: {
    type: 'quarantine_file',
    target: 'file',
    description: 'Move the file to quarantine',
    reversible: true,
    rollback: 'restore',
    readOnly: false,
    risk: () => 'low',
  },
  isolate_host: {
    type: 'isolate_host',
    target: 'asset',
    description: 'Network-isolate the host (EDR containment)',
    reversible: true,
    rollback: 'restore',
    readOnly: false,
    risk: critOf,
  },
  disable_account: {
    type: 'disable_account',
    target: 'identity',
    description: 'Disable the account in the directory',
    reversible: true,
    rollback: 'restore',
    readOnly: false,
    risk: (t) => (t.facts.privileged ? 'critical' : t.facts.kind === 'service' ? 'high' : 'medium'),
  },
  reset_password: {
    type: 'reset_password',
    target: 'identity',
    description: 'Force a password reset at next logon and invalidate the current one',
    reversible: false,
    rollback: null,
    readOnly: false,
    risk: (t) => (t.facts.privileged ? 'high' : t.facts.kind === 'service' ? 'high' : 'medium'),
  },
  revoke_sessions: {
    type: 'revoke_sessions',
    target: 'identity',
    description: 'Revoke the account’s sessions and Kerberos tickets',
    reversible: false,
    rollback: null,
    readOnly: false,
    risk: (t) => (t.facts.privileged ? 'high' : 'low'),
  },
  remove_group_member: {
    type: 'remove_group_member',
    target: 'membership',
    description: 'Remove the account from the group it was added to',
    reversible: true,
    rollback: 'restore',
    readOnly: false,
    risk: () => 'medium',
  },
  block_ip: {
    type: 'block_ip',
    target: 'ip',
    description: 'Block the IP at the firewall',
    reversible: true,
    rollback: 'restore',
    readOnly: false,
    risk: (t) => (t.facts.internal ? 'high' : 'low'),
  },
};
