import type { SeverityLabel } from '@tracea/contracts';
import { ACTIONS } from './catalog.js';
import type { ActionMode, ActionTarget, ActionType, Role } from './types.js';

/**
 * Response policy (ADR-0009). Configurable per tenant; the defaults below are the demo defaults:
 * low and medium risk actions run automatically, high and critical wait for a person, and two guard rails hold
 * whatever the per-level modes say: actions on crown jewels (domain controllers, critical assets, privileged
 * accounts) need approval, and the kill switch turns everything into manual.
 */
export interface ResponsePolicy {
  modeByRisk: Record<SeverityLabel, ActionMode>;
  /** Crown-jewel guard: approval for any non-read-only action on a crown jewel, even if modeByRisk says auto. */
  crownJewelsNeedApproval: boolean;
  /** Per action type override, e.g. { block_ip: 'manual' } when no firewall integration exists. */
  overrides: Partial<Record<ActionType, ActionMode>>;
  /** Roles that may approve, by action risk. The proposer can never approve their own action. */
  approverRoles: Record<'high' | 'critical' | 'other', Role[]>;
  approvalsRequired: Record<'high' | 'critical' | 'other', number>;
  approvalExpiryMinutes: number;
  /** Global stop: nothing runs automatically. */
  killSwitch: boolean;
  /** Minimum incident risk score before anything runs automatically. */
  autoMinIncidentRisk: number;
}

export const DEFAULT_POLICY: ResponsePolicy = {
  modeByRisk: { info: 'auto', low: 'auto', medium: 'auto', high: 'approval_required', critical: 'approval_required' },
  crownJewelsNeedApproval: true,
  overrides: {},
  approverRoles: {
    other: ['analyst', 'soc_manager', 'admin'],
    high: ['analyst', 'soc_manager', 'admin'],
    critical: ['soc_manager', 'admin'],
  },
  approvalsRequired: { other: 1, high: 1, critical: 1 },
  approvalExpiryMinutes: 60,
  killSwitch: false,
  autoMinIncidentRisk: 60,
};

const MODES: ActionMode[] = ['auto', 'approval_required', 'manual'];

/** Read RESPONSE_MODE_<LEVEL>, RESPONSE_KILL_SWITCH, RESPONSE_AUTO_MIN_RISK from an env-like object. */
export function policyFromEnv(
  env: Record<string, string | undefined>,
  base: ResponsePolicy = DEFAULT_POLICY,
): ResponsePolicy {
  const p: ResponsePolicy = { ...base, modeByRisk: { ...base.modeByRisk }, overrides: { ...base.overrides } };
  for (const lvl of ['low', 'medium', 'high', 'critical'] as const) {
    const v = env[`RESPONSE_MODE_${lvl.toUpperCase()}`];
    if (v && (MODES as string[]).includes(v)) p.modeByRisk[lvl] = v as ActionMode;
  }
  if (env.RESPONSE_KILL_SWITCH) p.killSwitch = ['1', 'true', 'yes'].includes(env.RESPONSE_KILL_SWITCH.toLowerCase());
  if (env.RESPONSE_AUTO_MIN_RISK && !Number.isNaN(Number(env.RESPONSE_AUTO_MIN_RISK)))
    p.autoMinIncidentRisk = Number(env.RESPONSE_AUTO_MIN_RISK);
  if (env.RESPONSE_CROWN_JEWELS_NEED_APPROVAL)
    p.crownJewelsNeedApproval = !['0', 'false', 'no'].includes(env.RESPONSE_CROWN_JEWELS_NEED_APPROVAL.toLowerCase());
  return p;
}

export const isCrownJewelTarget = (t: ActionTarget) =>
  t.facts.role === 'domain_controller' || t.facts.criticality === 'critical' || t.facts.privileged === true;

export function decideMode(
  p: ResponsePolicy,
  type: ActionType,
  target: ActionTarget,
  incidentRisk: number,
): { risk: SeverityLabel; mode: ActionMode; why: string } {
  const spec = ACTIONS[type];
  const risk = spec.risk(target);
  if (p.killSwitch) return { risk, mode: 'manual', why: 'kill switch is on: nothing runs automatically' };
  const ov = p.overrides[type];
  if (ov) return { risk, mode: ov, why: `policy override for ${type}` };
  let mode = p.modeByRisk[risk];
  let why = `${risk}-risk actions are ${mode.replace('_', ' ')}`;
  if (mode === 'auto' && !spec.readOnly && p.crownJewelsNeedApproval && isCrownJewelTarget(target)) {
    mode = 'approval_required';
    why = `${target.label} is a crown jewel, so a person approves first`;
  }
  if (mode === 'auto' && !spec.readOnly && incidentRisk < p.autoMinIncidentRisk) {
    mode = 'approval_required';
    why = `incident risk ${incidentRisk} is below the auto-response threshold ${p.autoMinIncidentRisk}`;
  }
  return { risk, mode, why };
}

export const tierOf = (risk: SeverityLabel): 'high' | 'critical' | 'other' =>
  risk === 'critical' ? 'critical' : risk === 'high' ? 'high' : 'other';

/** Tenant settings (`tenants.settings.response`) override the environment, which overrides the defaults. */
export function policyFor(tenantSettings: unknown, env: Record<string, string | undefined>): ResponsePolicy {
  const p = policyFromEnv(env);
  const s = (
    tenantSettings && typeof tenantSettings === 'object' ? (tenantSettings as Record<string, unknown>).response : null
  ) as Partial<ResponsePolicy> | null;
  if (!s) return p;
  return {
    ...p,
    ...s,
    modeByRisk: { ...p.modeByRisk, ...(s.modeByRisk ?? {}) },
    overrides: { ...p.overrides, ...(s.overrides ?? {}) },
    approverRoles: { ...p.approverRoles, ...(s.approverRoles ?? {}) },
    approvalsRequired: { ...p.approvalsRequired, ...(s.approvalsRequired ?? {}) },
  };
}
