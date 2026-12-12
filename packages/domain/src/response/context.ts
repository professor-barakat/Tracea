import type { NormalizedEvent } from '@tracea/contracts';
import type { Graph } from '../graph/graph.js';
import type { IncidentDraft } from '../incident/grouping.js';
import { incidentNodeIds } from '../risk/analyze.js';
import type { ActionTarget } from './types.js';

/** Everything a playbook can act on for one incident, with the facts the policy needs. */
export interface ResponseContext {
  incident: IncidentDraft;
  incidentRisk: number;
  hosts: ActionTarget[];
  accounts: ActionTarget[];
  processes: ActionTarget[];
  files: ActionTarget[];
  ips: ActionTarget[];
  memberships: ActionTarget[];
  createdAccounts: ActionTarget[];
  evidence: Map<string, string[]>; // target id → event ids
}

const SYSTEM = new Set([
  'lsass.exe',
  'csrss.exe',
  'wininit.exe',
  'services.exe',
  'smss.exe',
  'winlogon.exe',
  'system',
  'svchost.exe',
  'explorer.exe',
]);
const PRIVATE = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|fe80:|::1|fc|fd)/i;

export function buildResponseContext(
  g: Graph,
  inc: IncidentDraft,
  events: Map<string, NormalizedEvent>,
  incidentRisk: number,
): ResponseContext {
  const ctx: ResponseContext = {
    incident: inc,
    incidentRisk,
    hosts: [],
    accounts: [],
    processes: [],
    files: [],
    ips: [],
    memberships: [],
    createdAccounts: [],
    evidence: new Map(),
  };
  const seen = new Set<string>();
  const push = (list: ActionTarget[], t: ActionTarget, ev: string[]) => {
    const k = `${ctx.hosts === list ? 'h' : ctx.accounts === list ? 'a' : ctx.createdAccounts === list ? 'c' : t.type}|${t.id}`;
    ctx.evidence.set(t.id, [...new Set([...(ctx.evidence.get(t.id) ?? []), ...ev])].slice(0, 20));
    if (seen.has(k)) return;
    seen.add(k);
    list.push(t);
  };
  const ids = incidentNodeIds(inc.tenantId, inc.entities);
  for (const id of ids) {
    const n = g.nodes.get(id);
    if (!n) continue;
    if (n.label === 'Asset')
      push(
        ctx.hosts,
        {
          type: 'asset',
          id,
          // A host seen only as the far end of a logon has no name yet; say so instead of showing an id.
          label: String(n.props.hostname ?? n.props.fqdn ?? n.props.ip ?? `unnamed host ${id.slice(0, 8)}`),
          facts: {
            criticality: (n.props.criticality as string) ?? 'medium',
            role: (n.props.role as string) ?? null,
            resolved: n.props.resolution === undefined,
          },
        },
        [],
      );
    if (n.label === 'Identity')
      push(
        ctx.accounts,
        {
          type: 'identity',
          id,
          label: `${n.props.domain ? `${String(n.props.domain)}\\` : ''}${String(n.props.name ?? id)}`,
          facts: { privileged: n.props.privileged === true, kind: (n.props.kind as string) ?? 'user' },
        },
        [],
      );
  }
  for (const eid of inc.eventIds) {
    const e = events.get(eid);
    if (!e) continue;
    const hostName = e.host.hostname ?? 'unknown';
    const techs = e.technique_refs.map((r) => r.technique_id);
    if (e.process?.pid != null && e.process.image && techs.length) {
      const name = (e.process.name ?? e.process.image.split('\\').pop() ?? '').toLowerCase();
      push(
        ctx.processes,
        {
          type: 'process',
          id: `${hostName}:${e.process.guid ?? e.process.pid}`,
          label: `${name} (pid ${e.process.pid}) on ${hostName}`,
          facts: { host: hostName, pid: e.process.pid, image: e.process.image, system_process: SYSTEM.has(name) },
        },
        [eid],
      );
      if (techs.some((t) => t === 'T1036.002' || t === 'T1204.002'))
        push(
          ctx.files,
          {
            type: 'file',
            id: `${hostName}:${e.process.image.toLowerCase()}`,
            label: `${e.process.image} on ${hostName}`,
            facts: { host: hostName, path: e.process.image },
          },
          [eid],
        );
    }
    if (e.category === 'network' && e.dst?.ip && !e.dst.asset_id && !PRIVATE.test(e.dst.ip))
      push(ctx.ips, { type: 'ip', id: e.dst.ip, label: e.dst.ip, facts: { internal: false } }, [eid]);
    if (e.category === 'group_change' && e.action === 'member_added' && e.target_identity?.name && e.group?.name)
      push(
        ctx.memberships,
        {
          type: 'membership',
          id: `${e.group.name}|${e.target_identity.sid ?? e.target_identity.name}`,
          label: `${e.target_identity.name} in ${e.group.name}`,
          facts: { group: e.group.name, member: e.target_identity.name, privileged: /admin/i.test(e.group.name) },
        },
        [eid],
      );
    if (e.category === 'account_change' && e.action === 'account_created' && e.target_identity?.name)
      push(
        ctx.createdAccounts,
        {
          type: 'identity',
          id: e.target_identity.identity_id ?? `new:${e.target_identity.domain ?? ''}\\${e.target_identity.name}`,
          label: `${e.target_identity.domain ? `${e.target_identity.domain}\\` : ''}${e.target_identity.name}`,
          facts: { privileged: false, kind: 'user', created_in_incident: true },
        },
        [eid],
      );
  }
  return ctx;
}
