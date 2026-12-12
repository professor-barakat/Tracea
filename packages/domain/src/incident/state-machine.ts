/**
 * Incident lifecycle (SOC-07, ADR-0007).
 *
 *   new ──► triaged ──► investigating ──► contained ──► resolved ──► closed
 *    │         │              │               │            │
 *    └─────────┴──────────────┴───────────────┴────────────┴──► false_positive ──► closed
 *
 * - resolved → investigating is allowed (reopen) and also happens automatically when new correlated evidence
 *   arrives within REOPEN_WINDOW of resolution.
 * - closed and false_positive are terminal for automation; only an admin may reopen a closed incident.
 * - Every transition is recorded with actor, reason and time; optimistic concurrency uses incidents.version.
 */
export type IncidentStatus =
  'new' | 'triaged' | 'investigating' | 'contained' | 'resolved' | 'closed' | 'false_positive';
export type Role = 'admin' | 'soc_manager' | 'analyst' | 'viewer' | 'system';

export const OPEN_STATUSES: IncidentStatus[] = ['new', 'triaged', 'investigating', 'contained'];
export const REOPEN_WINDOW_MS = 24 * 3600 * 1000;

const TRANSITIONS: Record<IncidentStatus, IncidentStatus[]> = {
  new: ['triaged', 'investigating', 'false_positive'],
  triaged: ['investigating', 'false_positive'],
  investigating: ['contained', 'resolved', 'false_positive'],
  contained: ['investigating', 'resolved'],
  resolved: ['closed', 'investigating'],
  false_positive: ['closed', 'investigating'],
  closed: ['investigating'],
};

export class TransitionError extends Error {
  constructor(
    public readonly from: IncidentStatus,
    public readonly to: IncidentStatus,
    reason: string,
  ) {
    super(`cannot move incident from ${from} to ${to}: ${reason}`);
    this.name = 'TransitionError';
  }
}

export function canTransition(
  from: IncidentStatus,
  to: IncidentStatus,
  role: Role,
): { ok: true } | { ok: false; reason: string } {
  if (role === 'viewer') return { ok: false, reason: 'viewers cannot change incidents' };
  if (!TRANSITIONS[from].includes(to)) return { ok: false, reason: 'transition not allowed' };
  if (from === 'closed' && role !== 'admin') return { ok: false, reason: 'only an admin can reopen a closed incident' };
  if (to === 'closed' && !['admin', 'soc_manager', 'analyst'].includes(role))
    return { ok: false, reason: 'role cannot close' };
  return { ok: true };
}

export function assertTransition(from: IncidentStatus, to: IncidentStatus, role: Role, reason?: string): void {
  const r = canTransition(from, to, role);
  if (!r.ok) throw new TransitionError(from, to, r.reason);
  if ((to === 'false_positive' || to === 'resolved' || to === 'closed') && role !== 'system' && !reason?.trim()) {
    throw new TransitionError(from, to, 'a reason is required');
  }
}

/** What happens when new correlated evidence lands on an existing incident. */
export function onNewEvidence(
  status: IncidentStatus,
  statusChangedAt: string,
  now: string,
): { status: IncidentStatus; reopened: boolean; attach: boolean } {
  if (OPEN_STATUSES.includes(status)) return { status, reopened: false, attach: true };
  if (status === 'resolved' && Date.parse(now) - Date.parse(statusChangedAt) <= REOPEN_WINDOW_MS) {
    return { status: 'investigating', reopened: true, attach: true };
  }
  // closed / false_positive / old resolved: evidence starts a new incident linked to this one.
  return { status, reopened: false, attach: false };
}

export const isOpen = (s: IncidentStatus) => OPEN_STATUSES.includes(s);
