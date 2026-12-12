import type { NormalizedEvent } from '@tracea/contracts';
import { OFFICE, SCRIPT_HOSTS } from '../attack/mappings.js';
import { actorKey, hostKey } from './entities.js';
import type { CorrelationRule } from './types.js';

/**
 * TRACEA correlation rules v1 (SOC-09 specs, BE-18..21). Each rule is written against normalized, enriched and
 * technique-mapped events only, never vendor fields. docs/soc/correlation-rules.md explains each one.
 */
const has = (e: NormalizedEvent, ...techs: string[]) =>
  e.technique_refs.some((r) => techs.some((t) => r.technique_id === t || r.technique_id.startsWith(`${t}.`)));
const hasMapping = (e: NormalizedEvent, ...ids: string[]) =>
  e.technique_refs.some((r) => r.mapping_id && ids.includes(r.mapping_id));
const procName = (e: NormalizedEvent) => (e.process?.name ?? '').toLowerCase();
const who = (e: NormalizedEvent) =>
  e.actor.identity?.name ? `${e.actor.identity.domain ?? ''}\\${e.actor.identity.name}` : 'unknown user';
const where = (e: NormalizedEvent) => e.host.hostname ?? e.host.ip ?? 'unknown host';
const hostActorKey = (e: NormalizedEvent) => {
  const h = hostKey(e);
  const a = actorKey(e);
  return h && a ? `${h}|${a}` : null;
};
const remoteTarget = (e: NormalizedEvent) =>
  e.dst?.asset_id ?? (e.dst?.hostname ? `host:${e.dst.hostname.toUpperCase()}` : null);

/** R1 — user opens a lure, which leads to a script interpreter (T1204 → T1059). */
const R1: CorrelationRule = {
  kind: 'sequence',
  id: 'R1_LURE_TO_INTERPRETER',
  version: 1,
  name: 'User-executed lure leads to a script interpreter',
  description:
    'A file the user opened (Office document spawning a shell, a disguised executable, a script file) starts cmd/PowerShell/WSH on the same host within 30 minutes, as a descendant process or under the same user.',
  severity: 'high',
  windowSec: 1800,
  techniques: ['T1204.002', 'T1059'],
  steps: [
    {
      name: 'lure executed',
      key: hostActorKey,
      when: (e) =>
        hasMapping(e, 'proc.user_exec_lure', 'proc.rtlo_in_name', 'proc.office_spawns_shell') ||
        (e.action === 'process_start' &&
          OFFICE.includes((e.process?.parent?.name ?? '').toLowerCase()) &&
          SCRIPT_HOSTS.includes(procName(e))),
      describe: (e) => `${who(e)} ran ${e.process?.name ?? 'a file'} on ${where(e)}`,
    },
    {
      name: 'interpreter started',
      key: hostActorKey,
      when: (e, ctx) => {
        if (
          e.action !== 'process_start' ||
          !['powershell.exe', 'pwsh.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe'].includes(procName(e))
        )
          return false;
        const lure = ctx.prior[0]!;
        // Office → shell is itself the lure event; a second interpreter must be a descendant.
        return ctx.isDescendant(e.process?.guid, lure.process?.guid) || e.process?.parent?.guid === lure.process?.guid;
      },
      describe: (e) => `${e.process?.name} started (${(e.process?.command_line ?? '').slice(0, 120)})`,
    },
  ],
  title: (ev) => `Malicious file opened by ${who(ev[0]!)} on ${where(ev[0]!)}`,
  confidence: (ev) => (ev.some((e) => hasMapping(e, 'proc.rtlo_in_name', 'proc.office_spawns_shell')) ? 0.9 : 0.75),
};

/** R2 — privilege escalation or defense evasion follows execution on the same host (T1548 / T1070 / T1562). */
const R2: CorrelationRule = {
  kind: 'sequence',
  id: 'R2_EXEC_THEN_EVASION',
  version: 1,
  name: 'Execution followed by privilege escalation or defense evasion',
  description:
    'After a suspicious interpreter on a host, the same host shows a UAC bypass, log clearing, audit tampering or secure deletion within 60 minutes.',
  severity: 'high',
  windowSec: 3600,
  techniques: ['T1059', 'T1548.002'],
  steps: [
    {
      name: 'suspicious execution',
      key: hostKey,
      when: (e) => has(e, 'T1059', 'T1204', 'T1218', 'T1047') && e.severity.score >= 30,
      describe: (e) => `${e.process?.name ?? e.action} by ${who(e)} on ${where(e)}`,
    },
    {
      name: 'escalation or evasion',
      key: hostKey,
      when: (e) => has(e, 'T1548', 'T1070', 'T1562', 'T1055.001'),
      describe: (e) => `${e.technique_refs[0]?.name ?? e.action} on ${where(e)}`,
    },
  ],
  title: (ev) => `Privilege escalation or evasion on ${where(ev[0]!)}`,
  confidence: () => 0.8,
};

/** R3 — lateral movement: explicit credentials / admin share from host A, then service execution on host B. */
const R3: CorrelationRule = {
  kind: 'sequence',
  id: 'R3_LATERAL_ADMIN_SHARE_SERVICE',
  version: 1,
  name: 'Lateral movement via admin share and remote service',
  description:
    'An identity uses explicit credentials or a remote-execution tool against host B, and within 10 minutes host B shows admin-share access, a new service or a process started by a remote-execution service.',
  severity: 'high',
  windowSec: 600,
  techniques: ['T1021.002', 'T1569.002'],
  steps: [
    {
      name: 'remote execution attempted',
      key: (e) => remoteTarget(e),
      when: (e) =>
        (e.action === 'explicit_credential_logon' && has(e, 'T1078')) ||
        (hasMapping(e, 'lat.psexec_client') && !!remoteTarget(e)),
      describe: (e) =>
        `${who(e)} on ${where(e)} used credentials of ${e.target_identity?.name ?? 'an account'} for ${e.dst?.hostname ?? 'a remote host'}`,
    },
    {
      name: 'remote service or share on target',
      key: (e) => hostKey(e),
      when: (e) => has(e, 'T1569.002') || hasMapping(e, 'lat.admin_share', 'lat.remote_service_shell'),
      describe: (e) => `${e.technique_refs[0]?.name ?? e.action} on ${where(e)}${e.src?.ip ? ` from ${e.src.ip}` : ''}`,
    },
  ],
  title: (ev) => `Lateral movement from ${where(ev[0]!)} to ${where(ev[ev.length - 1]!)}`,
  confidence: (ev) => (ev.some((e) => hasMapping(e, 'lat.psexec_service')) ? 0.9 : 0.75),
};

/** R4 — credential access then collection/staging by the same identity (T1003 → T1560). */
const R4: CorrelationRule = {
  kind: 'sequence',
  id: 'R4_CREDS_THEN_COLLECTION',
  version: 1,
  name: 'Credential access followed by data staging',
  description:
    'An identity dumps or reads credentials (LSASS, SAM, NTDS, LSA secrets, DCSync) and within 2 hours archives data or captures input.',
  severity: 'critical',
  windowSec: 7200,
  techniques: ['T1003', 'T1560.001'],
  steps: [
    {
      name: 'credential access',
      key: actorKey,
      when: (e) => has(e, 'T1003', 'T1558') && e.technique_refs.some((r) => r.confidence >= 0.7),
      describe: (e) => `${e.technique_refs[0]?.name} by ${who(e)} on ${where(e)}`,
    },
    {
      name: 'collection',
      key: actorKey,
      when: (e) => has(e, 'T1560', 'T1123', 'T1056'),
      describe: (e) => `${e.process?.name ?? e.action} on ${where(e)}`,
    },
  ],
  title: (ev) => `Credentials taken and data staged by ${who(ev[0]!)}`,
  confidence: () => 0.85,
};

/** R5 — account or group manipulation by a privileged session (T1136 / T1098). */
const R5: CorrelationRule = {
  kind: 'sequence',
  id: 'R5_ACCOUNT_MANIPULATION',
  version: 1,
  name: 'New account or privileged group change',
  description:
    'An account is created and then added to a group, or a member is added to a privileged group. One-step match for privileged groups; two steps within 1 hour otherwise.',
  severity: 'critical',
  windowSec: 3600,
  techniques: ['T1136', 'T1098'],
  steps: [
    {
      name: 'account created or privileged group changed',
      key: (e) =>
        e.target_identity?.identity_id ??
        (e.target_identity?.sid
          ? `sid:${e.target_identity.sid}`
          : e.target_identity?.name
            ? `user:${e.target_identity.name.toLowerCase()}`
            : null),
      when: (e) => e.action === 'account_created' || hasMapping(e, 'acct.priv_group_add', 'acct.net_user_add'),
      describe: (e) =>
        `${who(e)} ${e.action.replace(/_/g, ' ')} ${e.target_identity?.name ?? ''}${e.group?.name ? ` in ${e.group.name}` : ''} on ${where(e)}`,
    },
  ],
  title: (ev) =>
    `Account manipulation: ${ev.map((e) => e.target_identity?.name).filter(Boolean)[0] ?? 'unknown account'}`,
  confidence: (ev) => (ev.some((e) => hasMapping(e, 'acct.priv_group_add')) ? 0.9 : 0.7),
};

/** R6 — multi-tactic activity on one host (generic chain, catches what R1–R5 do not name). */
const R6: CorrelationRule = {
  kind: 'threshold',
  id: 'R6_MULTI_TACTIC_HOST',
  version: 1,
  name: 'Several attack tactics on one host',
  description:
    'At least three different ATT&CK tactics with medium-or-higher confidence on the same host within 60 minutes.',
  severity: 'medium',
  windowSec: 3600,
  techniques: [],
  when: (e) => e.technique_refs.some((r) => r.confidence >= 0.6) && e.severity.score >= 40,
  key: hostKey,
  distinct: (e) =>
    e.technique_refs
      .filter((r) => r.confidence >= 0.6)
      .flatMap((r) => r.tactics)
      .sort()[0] ?? null,
  threshold: 3,
  title: (ev) => `Multi-stage activity on ${where(ev[0]!)}`,
  confidence: (ev) => Math.min(0.9, 0.5 + 0.1 * ev.length),
};

/** R7 — high-confidence single detections that deserve an incident on their own. */
const R7: CorrelationRule = {
  kind: 'sequence',
  id: 'R7_HIGH_SEVERITY_SINGLE',
  version: 1,
  name: 'High-severity single detection',
  description:
    'One event mapped with confidence ≥ 0.85 and severity ≥ 85 (e.g. NTDS dump, DCSync, log clearing, LSASS dump file).',
  severity: 'high',
  windowSec: 1,
  techniques: [],
  steps: [
    {
      name: 'detection',
      key: (e) => hostKey(e),
      when: (e) => e.severity.score >= 85 && e.technique_refs.some((r) => r.confidence >= 0.85),
      describe: (e) => `${e.technique_refs[0]?.name} on ${where(e)} by ${who(e)}`,
    },
  ],
  title: (ev) => `${ev[0]!.technique_refs[0]?.name ?? 'Detection'} on ${where(ev[0]!)}`,
  confidence: (ev) => ev[0]!.technique_refs[0]?.confidence ?? 0.85,
};

/** R8 — password spraying: one source fails against many accounts. */
const R8: CorrelationRule = {
  kind: 'threshold',
  id: 'R8_PASSWORD_SPRAY',
  version: 1,
  name: 'Password spraying',
  description: 'Bad-password failures for at least 5 different accounts from the same source within 10 minutes.',
  severity: 'medium',
  windowSec: 600,
  techniques: ['T1110.003'],
  when: (e) => e.action === 'logon_failure' && e.auth?.failure_reason === 'bad_password',
  key: (e) => e.src?.ip ?? e.src?.hostname ?? null,
  distinct: (e) => (e.actor.identity?.name ?? '').toLowerCase() || null,
  threshold: 5,
  title: (ev) => `Password spraying from ${ev[0]!.src?.ip ?? ev[0]!.src?.hostname}`,
  confidence: (ev) => Math.min(0.95, 0.5 + 0.05 * ev.length),
};

/** Remote execution techniques that run a command on this host on behalf of someone elsewhere. */
const REMOTE_EXEC = ['T1047', 'T1021.003', 'T1053.005', 'T1543.003', 'T1569.002', 'T1546.003'];
const LOCAL_IPS = /^(127\.|::1$|fe80:|0\.0\.0\.0$|-$)/i;

/**
 * R9 — a user logs on over the network from another machine, and within 5 minutes WMI, DCOM, a scheduled task or
 * a service runs something on this host under the same user (SOC-17 tuning, v1). Machine accounts are left out,
 * because computers log on to each other all the time.
 */
const R9: CorrelationRule = {
  kind: 'sequence',
  id: 'R9_REMOTE_EXECUTION',
  version: 1,
  name: 'Remote execution after a network logon',
  description:
    'A user account logs on over the network (logon type 3) from another IP, and within 5 minutes WMI, DCOM, a scheduled task, a new service or a WMI subscription starts something on the same host under that user.',
  severity: 'high',
  windowSec: 300,
  techniques: ['T1021', 'T1047'],
  steps: [
    {
      name: 'network logon from another machine',
      key: hostActorKey,
      when: (e) =>
        e.action === 'logon_success' &&
        e.auth?.logon_type === 3 &&
        !!e.src?.ip &&
        !LOCAL_IPS.test(e.src.ip) &&
        e.src.ip !== e.host.ip &&
        !!e.actor.identity?.name &&
        !e.actor.identity.name.endsWith('$') &&
        e.actor.identity.kind !== 'builtin',
      describe: (e) => `${who(e)} logged on to ${where(e)} over the network from ${e.src?.ip}`,
    },
    {
      name: 'remote execution on the host',
      key: hostActorKey,
      when: (e) => has(e, ...REMOTE_EXEC) && e.technique_refs.some((r) => r.confidence >= 0.6),
      describe: (e) => `${e.technique_refs[0]?.name ?? e.action}: ${e.process?.name ?? e.action} on ${where(e)}`,
    },
  ],
  title: (ev) => `Remote execution on ${where(ev[0]!)} by ${who(ev[0]!)} from ${ev[0]!.src?.ip ?? 'another host'}`,
  confidence: (ev) => (ev.some((e) => has(e, 'T1546.003', 'T1569.002')) ? 0.85 : 0.75),
};

export const RULES_V1: CorrelationRule[] = [R1, R2, R3, R4, R5, R6, R7, R8, R9];
