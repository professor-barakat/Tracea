import { sha256 } from '../util/ids.js';
import { ACTIONS } from './catalog.js';
import type { ResponseContext } from './context.js';
import { decideMode, type ResponsePolicy } from './policy.js';
import type { ActionTarget, ActionType, ProposedAction } from './types.js';

export interface PlaybookStep {
  action: ActionType;
  targets: (c: ResponseContext) => ActionTarget[];
  why: string;
}
export interface PlaybookDef {
  id: string;
  version: number;
  name: string;
  description: string;
  applies: (c: ResponseContext) => boolean;
  steps: PlaybookStep[];
}

const has = (c: ResponseContext, ...rules: string[]) =>
  c.incident.ruleIds.some((r) => rules.some((x) => r.startsWith(x)));
const tactic = (c: ResponseContext, t: string) => c.incident.tactics.includes(t);
/** Hosts where the attack ran (not the crown jewels merely touched as a destination). */
const victimHosts = (c: ResponseContext) => c.hosts.filter((h) => c.processes.some((p) => p.facts.host === h.label));
const maliciousProcesses = (c: ResponseContext) => c.processes.filter((p) => !p.facts.system_process).slice(0, 5);
const users = (c: ResponseContext) => c.accounts.filter((a) => a.facts.kind !== 'computer');

export const PLAYBOOKS_V1: PlaybookDef[] = [
  {
    id: 'PB_TRIAGE',
    version: 1,
    name: 'Collect triage',
    description: 'Always: collect a triage package from every host where the attack ran.',
    applies: () => true,
    steps: [{ action: 'collect_triage', targets: victimHosts, why: 'preserve evidence before containment' }],
  },
  {
    id: 'PB_INITIAL_EXECUTION',
    version: 1,
    name: 'Malicious execution',
    description: 'A lure or interpreter ran: stop it, quarantine the file, contain the host.',
    applies: (c) => has(c, 'R1_', 'R2_', 'R7_'),
    steps: [
      { action: 'kill_process', targets: maliciousProcesses, why: 'stop the running attack processes' },
      { action: 'quarantine_file', targets: (c) => c.files, why: 'remove the lure file' },
      { action: 'isolate_host', targets: victimHosts, why: 'stop the attacker using the host to move on' },
    ],
  },
  {
    id: 'PB_LATERAL_MOVEMENT',
    version: 1,
    name: 'Lateral movement',
    description: 'Credentials were used to move between hosts: contain both ends and rotate the account.',
    applies: (c) => has(c, 'R3_') || tactic(c, 'lateral-movement'),
    steps: [
      { action: 'isolate_host', targets: victimHosts, why: 'contain source and destination' },
      { action: 'revoke_sessions', targets: users, why: 'kill tickets the attacker may hold' },
      { action: 'reset_password', targets: users, why: 'the password was used remotely by the attacker' },
    ],
  },
  {
    id: 'PB_CREDENTIAL_THEFT',
    version: 1,
    name: 'Credential theft',
    description: 'Credential access was seen: rotate every account that had a session on the host.',
    applies: (c) => tactic(c, 'credential-access'),
    steps: [
      { action: 'revoke_sessions', targets: users, why: 'credentials on the host must be treated as stolen' },
      { action: 'reset_password', targets: users, why: 'credentials on the host must be treated as stolen' },
    ],
  },
  {
    id: 'PB_ACCOUNT_MANIPULATION',
    version: 1,
    name: 'Account manipulation',
    description: 'An account was created or added to a privileged group: undo it.',
    applies: (c) => has(c, 'R5_'),
    steps: [
      {
        action: 'disable_account',
        targets: (c) => c.createdAccounts,
        why: 'the account was created during the attack',
      },
      {
        action: 'remove_group_member',
        targets: (c) => c.memberships,
        why: 'the membership was added during the attack',
      },
    ],
  },
  {
    id: 'PB_EXTERNAL_C2',
    version: 1,
    name: 'External command and control',
    description: 'Block external addresses the attack talked to.',
    applies: (c) =>
      c.ips.length > 0 && (tactic(c, 'command-and-control') || tactic(c, 'exfiltration') || has(c, 'R1_', 'R2_')),
    steps: [{ action: 'block_ip', targets: (c) => c.ips.slice(0, 10), why: 'cut the attacker’s channel' }],
  },
  {
    id: 'PB_PASSWORD_SPRAY',
    version: 1,
    name: 'Password spraying',
    description: 'Block the source of the spray.',
    applies: (c) => has(c, 'R8_'),
    steps: [{ action: 'block_ip', targets: (c) => c.ips, why: 'source of failed logons' }],
  },
];

/** Plan the response for one incident: every applicable playbook step, one action per (type, target), with mode. */
export function planResponse(
  c: ResponseContext,
  policy: ResponsePolicy,
  proposedBy: ProposedAction['proposedBy'] = 'system',
  playbooks = PLAYBOOKS_V1,
): ProposedAction[] {
  const out = new Map<string, ProposedAction>();
  for (const pb of playbooks) {
    if (!pb.applies(c)) continue;
    for (const step of pb.steps) {
      for (const t of step.targets(c)) {
        if (ACTIONS[step.action].target !== t.type && !(step.action === 'disable_account' && t.type === 'identity'))
          continue;
        const key = sha256(`${c.incident.id}|${step.action}|${t.type}|${t.id}`);
        if (out.has(key)) continue;
        const d = decideMode(policy, step.action, t, c.incidentRisk);
        out.set(key, {
          incidentId: c.incident.id,
          playbookId: `${pb.id}@${pb.version}`,
          actionType: step.action,
          target: t,
          params: {},
          riskLevel: d.risk,
          mode: d.mode,
          reason: `${pb.name}: ${step.why}`,
          modeReason: d.why,
          proposedBy,
          idempotencyKey: key,
          evidenceEventIds: c.evidence.get(t.id) ?? [],
        });
      }
    }
  }
  // Order: evidence first, then the least disruptive, so a later failure leaves the most useful state.
  const order: ActionType[] = [
    'collect_triage',
    'kill_process',
    'quarantine_file',
    'block_ip',
    'revoke_sessions',
    'remove_group_member',
    'disable_account',
    'reset_password',
    'isolate_host',
  ];
  return [...out.values()].sort(
    (a, b) => order.indexOf(a.actionType) - order.indexOf(b.actionType) || a.target.label.localeCompare(b.target.label),
  );
}
