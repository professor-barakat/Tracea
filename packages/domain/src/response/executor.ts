import type { ActionRecord } from './types.js';

/** What a connector to a real EDR / directory / firewall must implement. */
export interface ResponseExecutor {
  readonly name: string;
  execute(
    a: ActionRecord,
  ): Promise<{ ok: boolean; result: Record<string, unknown>; rollback: Record<string, unknown> | null }>;
  rollback(a: ActionRecord): Promise<{ ok: boolean; result: Record<string, unknown> }>;
}

/**
 * Demo executor: keeps the state an EDR/AD/firewall would (isolated hosts, disabled accounts, blocked IPs…) in
 * memory, so the UI can show containment and rollback without touching a real network. Idempotent per action.
 */
export class SimulatedExecutor implements ResponseExecutor {
  readonly name = 'simulated';
  state = {
    isolated: new Set<string>(),
    disabled: new Set<string>(),
    blocked: new Set<string>(),
    quarantined: new Set<string>(),
    killed: new Set<string>(),
    passwordResets: new Set<string>(),
    revoked: new Set<string>(),
    removedMemberships: new Set<string>(),
    triage: new Set<string>(),
  };
  private done = new Map<
    string,
    { ok: boolean; result: Record<string, unknown>; rollback: Record<string, unknown> | null }
  >();
  failNext: string | null = null; // test hook: action type to fail once

  async execute(a: ActionRecord) {
    const prev = this.done.get(a.idempotencyKey);
    if (prev) return prev;
    if (this.failNext === a.actionType) {
      this.failNext = null;
      return { ok: false, result: { error: 'simulated failure' }, rollback: null };
    }
    const t = a.target.id;
    const s = this.state;
    const set: Record<string, Set<string>> = {
      isolate_host: s.isolated,
      disable_account: s.disabled,
      block_ip: s.blocked,
      quarantine_file: s.quarantined,
      kill_process: s.killed,
      reset_password: s.passwordResets,
      revoke_sessions: s.revoked,
      remove_group_member: s.removedMemberships,
      collect_triage: s.triage,
    };
    set[a.actionType]!.add(t);
    const r = {
      ok: true,
      result: {
        executor: this.name,
        simulated: true,
        action: a.actionType,
        target: a.target.label,
        at: new Date().toISOString(),
      },
      rollback: ['isolate_host', 'disable_account', 'block_ip', 'quarantine_file', 'remove_group_member'].includes(
        a.actionType,
      )
        ? { undo: a.actionType, target: t }
        : null,
    };
    this.done.set(a.idempotencyKey, r);
    return r;
  }

  async rollback(a: ActionRecord) {
    const s = this.state;
    const map: Record<string, Set<string>> = {
      isolate_host: s.isolated,
      disable_account: s.disabled,
      block_ip: s.blocked,
      quarantine_file: s.quarantined,
      remove_group_member: s.removedMemberships,
    };
    const set = map[a.actionType];
    if (!set) return { ok: false, result: { error: `${a.actionType} cannot be rolled back` } };
    set.delete(a.target.id);
    this.done.delete(a.idempotencyKey);
    return {
      ok: true,
      result: { executor: this.name, simulated: true, rolled_back: a.actionType, target: a.target.label },
    };
  }
}
