import type {
  EdgeType,
  EvidenceClass,
  GraphEdge,
  GraphNode,
  GraphProjectionCommand,
  NodeLabel,
  NormalizedEvent,
} from '@tracea/contracts';
import type { RuleMatch } from '../correlation/types.js';
import type { ReferenceFile } from '../enrich/reference.js';
import { assetId, identityId } from '../enrich/reference.js';
import { idFor } from '../util/ids.js';
import { nodeIds } from './ids.js';

export const PROJECTION_DERIVATION_VERSION = 'graph-derive-v1';

/** Reference file extended with the optional sections the graph uses. */
export interface GraphReferenceFile extends ReferenceFile {
  groups?: {
    name: string;
    sid: string | null;
    privileged?: boolean;
    admin_to?: 'all_domain_assets' | string[];
    members: { member: string; valid_from: string; valid_to: string | null; provenance: string }[];
  }[];
  local_admins?: { principal: string; asset: string; provenance: string }[];
  network_reachability?: { from_zone: string; to_zone: string; ports: number[] | 'any'; provenance: string }[];
  vulnerabilities?: {
    asset: string;
    cve: string;
    title: string;
    cvss: number;
    remote: boolean;
    observed_at: string;
    provenance: string;
  }[];
}

class Out {
  cmds: GraphProjectionCommand[] = [];
  constructor(
    private tenant: string,
    private issuedAt: string,
    private version: number,
  ) {}
  node(label: NodeLabel, id: string, properties: GraphNode['properties'] = {}) {
    this.cmds.push(
      this.wrap(
        'upsert_node',
        { node: { label, id, properties: { tenant_id: this.tenant, ...properties } } },
        `${label}|${id}|${JSON.stringify(properties)}`,
      ),
    );
  }
  edge(
    type: EdgeType,
    from: [NodeLabel, string],
    to: [NodeLabel, string],
    cls: EvidenceClass,
    at: string,
    refs: string[],
    confidence: number,
    derivation: string,
  ) {
    const edge: GraphEdge = {
      type,
      from: { label: from[0], id: from[1] },
      to: { label: to[0], id: to[1] },
      evidence_class: cls,
      confidence,
      first_seen: at,
      last_seen: at,
      evidence_refs: refs,
      derivation,
    };
    this.cmds.push(this.wrap('upsert_edge', { edge }, `${type}|${from[1]}|${to[1]}|${cls}|${refs.join(',')}`));
  }
  private wrap(
    kind: GraphProjectionCommand['kind'],
    body: Partial<GraphProjectionCommand>,
    key: string,
  ): GraphProjectionCommand {
    return {
      schema_version: '1.0',
      command_id: idFor('graph-cmd', this.tenant, kind, key),
      tenant_id: this.tenant,
      projection_version: this.version,
      issued_at: this.issuedAt,
      kind,
      ...body,
    };
  }
}

const provClass = (p: string): EvidenceClass =>
  p === 'observed' ? 'OBSERVED' : p === 'inferred' ? 'INFERRED' : 'POTENTIAL';

/** Reference data → nodes and baseline edges (membership, admin rights, zones, reachability, vulnerabilities). */
export function deriveFromReference(
  tenant: string,
  f: GraphReferenceFile,
  issuedAt: string,
  version = 1,
): GraphProjectionCommand[] {
  const o = new Out(tenant, issuedAt, version);
  const since = '2020-01-01T00:00:00Z';
  const idByName = new Map<string, string>();
  for (const i of f.identities) {
    const id = identityId(tenant, i.sid ?? `${i.domain ?? ''}\\${i.sam}`);
    idByName.set(`${(i.domain ?? '').toUpperCase()}\\${i.sam.toLowerCase()}`, id);
    o.node('Identity', id, { name: i.sam, domain: i.domain, sid: i.sid, kind: i.kind, privileged: false });
  }
  const assetByHost = new Map<string, { id: string; zone?: string }>();
  for (const a of f.assets) {
    const id = assetId(tenant, a.asset_key);
    assetByHost.set(a.hostname.toUpperCase(), { id, zone: a.zone });
    o.node('Asset', id, {
      hostname: a.hostname,
      fqdn: a.fqdn,
      role: a.role ?? null,
      criticality: a.criticality ?? 'medium',
      zone: a.zone ?? null,
    });
    if (a.zone) {
      const z = nodeIds.zone(tenant, a.zone);
      o.node('NetworkZone', z, { name: a.zone });
      o.edge('IN_ZONE', ['Asset', id], ['NetworkZone', z], 'OBSERVED', since, ['reference'], 1, 'reference.assets');
    }
  }
  for (const r of f.ip_assignments) {
    const ip = nodeIds.ip(tenant, r.ip);
    o.node('IpAddress', ip, { ip: r.ip });
    const e: [NodeLabel, string] = ['Asset', assetId(tenant, r.asset)];
    o.edge('ASSIGNED_IP', e, ['IpAddress', ip], 'OBSERVED', r.valid_from, ['reference'], 1, 'reference.ip_assignments');
  }
  const principal = (p: string): [NodeLabel, string] | null => {
    const [dom, name] = p.includes('\\') ? (p.split('\\') as [string, string]) : ['', p];
    const id = idByName.get(`${dom.toUpperCase()}\\${name.toLowerCase()}`);
    if (id) return ['Identity', id];
    const g = f.groups?.find((x) => x.name.toLowerCase() === name.toLowerCase());
    return g ? ['Group', nodeIds.group(tenant, g.name)] : null;
  };
  for (const g of f.groups ?? []) {
    const gid = nodeIds.group(tenant, g.name);
    o.node('Group', gid, { name: g.name, sid: g.sid, privileged: !!g.privileged });
    for (const m of g.members) {
      const p = principal(m.member);
      if (!p) continue;
      o.edge(
        'MEMBER_OF',
        p,
        ['Group', gid],
        provClass(m.provenance),
        m.valid_from,
        ['reference'],
        m.provenance === 'observed' ? 1 : 0.8,
        'reference.groups',
      );
      if (g.privileged && p[0] === 'Identity') o.node('Identity', p[1], { privileged: true });
    }
    const targets =
      g.admin_to === 'all_domain_assets'
        ? [...assetByHost.values()].map((a) => a.id)
        : (g.admin_to ?? []).map((h) => assetByHost.get(h.toUpperCase())?.id).filter((x): x is string => !!x);
    for (const t of targets)
      o.edge(
        'ADMIN_TO',
        ['Group', gid],
        ['Asset', t],
        'POTENTIAL',
        since,
        ['reference'],
        0.9,
        'group grants local admin',
      );
  }
  for (const la of f.local_admins ?? []) {
    const p = principal(la.principal);
    const a = assetByHost.get(la.asset.toUpperCase());
    if (p && a)
      o.edge(
        'ADMIN_TO',
        p,
        ['Asset', a.id],
        la.provenance === 'inferred' ? 'INFERRED' : 'POTENTIAL',
        since,
        ['reference'],
        0.8,
        'reference.local_admins',
      );
  }
  for (const r of f.network_reachability ?? []) {
    o.edge(
      'CAN_REACH',
      ['NetworkZone', nodeIds.zone(tenant, r.from_zone)],
      ['NetworkZone', nodeIds.zone(tenant, r.to_zone)],
      'POTENTIAL',
      since,
      ['reference'],
      0.7,
      `ports ${Array.isArray(r.ports) ? r.ports.join(',') : r.ports}`,
    );
  }
  for (const v of f.vulnerabilities ?? []) {
    const vid = nodeIds.vuln(v.cve);
    o.node('Vulnerability', vid, { cve: v.cve, title: v.title, cvss: v.cvss, remote: v.remote });
    o.edge(
      'HAS_VULNERABILITY',
      ['Asset', assetId(tenant, v.asset)],
      ['Vulnerability', vid],
      provClass(v.provenance) === 'OBSERVED' ? 'OBSERVED' : 'POTENTIAL',
      v.observed_at,
      ['reference'],
      0.9,
      'reference.vulnerabilities',
    );
  }
  return o.cmds;
}

const LOGON_INTERACTIVE = new Set([2, 10, 11, 7]);

/** One enriched event → OBSERVED edges. Duplicates and events with no resolvable ends produce nothing. */
export function deriveFromEvent(e: NormalizedEvent, issuedAt: string, version = 1): GraphProjectionCommand[] {
  if (e.duplicate_of) return [];
  const t = e.tenant_id;
  const o = new Out(t, issuedAt, version);
  const at = e.event_time;
  const refs = [e.event_id];
  const host = nodeIds.asset(t, e.host);
  const actor = e.actor.identity ? nodeIds.identity(t, e.actor.identity) : null;
  const target = e.target_identity ? nodeIds.identity(t, e.target_identity) : null;
  const ensureIdentity = (id: string | null, r: NormalizedEvent['target_identity']) => {
    if (id && r) o.node('Identity', id, { name: r.name, domain: r.domain, sid: r.sid, resolution: r.resolution });
  };
  if (host && e.host.resolution !== 'resolved')
    o.node('Asset', host, { hostname: e.host.hostname, resolution: e.host.resolution });

  if (e.category === 'authentication' && e.outcome === 'success' && host) {
    const who = target ?? actor;
    const whoRef = e.target_identity ?? e.actor.identity;
    if (who && whoRef) {
      ensureIdentity(who, whoRef);
      const lt = e.auth?.logon_type ?? null;
      if (e.vendor.event_code === '4648') {
        // explicit credentials: the account is used *from* this host toward dst
        const dst = e.dst
          ? nodeIds.asset(t, { asset_id: e.dst.asset_id ?? null, hostname: e.dst.hostname ?? null })
          : null;
        if (dst)
          o.edge(
            'AUTHENTICATED_TO',
            ['Identity', who],
            ['Asset', dst],
            'OBSERVED',
            at,
            refs,
            0.9,
            '4648 explicit credentials',
          );
        o.edge(
          'HAS_SESSION',
          ['Asset', host],
          ['Identity', who],
          'OBSERVED',
          at,
          refs,
          0.9,
          '4648 credentials present on source',
        );
      } else if (lt !== null && LOGON_INTERACTIVE.has(lt)) {
        o.edge('LOGGED_ON_TO', ['Identity', who], ['Asset', host], 'OBSERVED', at, refs, 1, `logon type ${lt}`);
        o.edge(
          'HAS_SESSION',
          ['Asset', host],
          ['Identity', who],
          'OBSERVED',
          at,
          refs,
          1,
          `logon type ${lt} leaves credentials in memory`,
        );
      } else if (lt === 3 || ['4768', '4769', '4776'].includes(e.vendor.event_code ?? '')) {
        o.edge(
          'AUTHENTICATED_TO',
          ['Identity', who],
          ['Asset', host],
          'OBSERVED',
          at,
          refs,
          0.9,
          lt === 3 ? 'network logon' : 'kerberos/ntlm',
        );
      }
    }
  }
  if ((e.category === 'account_change' || e.category === 'group_change') && target) {
    ensureIdentity(target, e.target_identity);
    if (e.action === 'account_created' && actor)
      o.edge(
        'CREATED_ACCOUNT',
        ['Identity', actor],
        ['Identity', target],
        'OBSERVED',
        at,
        refs,
        1,
        e.vendor.event_code ?? 'account created',
      );
    if (e.group?.name && e.action === 'member_added') {
      const gid = nodeIds.group(t, e.group.name);
      o.node('Group', gid, { name: e.group.name, sid: e.group.sid ?? null });
      o.edge(
        'MEMBER_OF',
        ['Identity', target],
        ['Group', gid],
        'OBSERVED',
        at,
        refs,
        1,
        e.vendor.event_code ?? 'member added',
      );
    }
  }
  if (e.category === 'network' && host && e.dst?.ip && e.network?.direction !== 'inbound') {
    const dstAsset = e.dst.asset_id ? e.dst.asset_id : null;
    if (dstAsset && dstAsset !== host)
      o.edge(
        'CONNECTED_TO',
        ['Asset', host],
        ['Asset', dstAsset],
        'OBSERVED',
        at,
        refs,
        0.9,
        `port ${e.dst.port ?? '?'}`,
      );
    else if (!dstAsset && !/^(127\.|::1|fe80:|224\.|239\.|255\.)/.test(e.dst.ip)) {
      const ip = nodeIds.ip(t, e.dst.ip);
      o.node('IpAddress', ip, { ip: e.dst.ip });
      o.edge(
        'CONNECTED_TO',
        ['Asset', host],
        ['IpAddress', ip],
        'UNKNOWN',
        at,
        refs,
        0.5,
        `no asset holds ${e.dst.ip} at this time`,
      );
    }
  }
  if (e.category === 'process' && e.action === 'process_created' && host && e.process && e.host.hostname) {
    const key = e.process.guid ?? `${e.process.pid}@${at}`;
    const pid = nodeIds.process(t, e.host.hostname, key);
    o.node('Process', pid, {
      image: e.process.image ?? null,
      name: e.process.name ?? null,
      started_at: at,
      pid: e.process.pid ?? null,
    });
    o.edge('EXECUTED_ON', ['Process', pid], ['Asset', host], 'OBSERVED', at, refs, 1, 'process create');
    if (e.process.parent?.guid)
      o.edge(
        'SPAWNED',
        ['Process', nodeIds.process(t, e.host.hostname, e.process.parent.guid)],
        ['Process', pid],
        'OBSERVED',
        at,
        refs,
        1,
        'parent guid',
      );
  }
  return o.cmds;
}

/** Correlation matches → INFERRED edges, plus Incident nodes linked to the entities and techniques involved. */
export function deriveFromMatch(
  tenant: string,
  m: RuleMatch,
  events: Map<string, NormalizedEvent>,
  issuedAt: string,
  version = 1,
): GraphProjectionCommand[] {
  const o = new Out(tenant, issuedAt, version);
  if (m.ruleId === 'R3_LATERAL_ADMIN_SHARE_SERVICE') {
    const [first, ...rest] = m.eventIds.map((id) => events.get(id)).filter((x): x is NormalizedEvent => !!x);
    const last = rest[rest.length - 1];
    const who = first?.actor.identity ? nodeIds.identity(tenant, first.target_identity ?? first.actor.identity) : null;
    const to = last ? nodeIds.asset(tenant, last.host) : null;
    if (who && to)
      o.edge(
        'ADMIN_TO',
        ['Identity', who],
        ['Asset', to],
        'INFERRED',
        m.lastSeen,
        m.eventIds,
        0.85,
        'R3: remote service/admin share after explicit credentials',
      );
  }
  return o.cmds;
}

/** Incident node and its INVOLVES / USES_TECHNIQUE edges. */
export function deriveIncident(
  tenant: string,
  inc: {
    id: string;
    number?: number;
    severity: string;
    status: string;
    firstSeen: string;
    lastSeen: string;
    techniques: string[];
    entities: { type: string; id: string; resolved: boolean }[];
    eventIds: string[];
  },
  issuedAt: string,
  version = 1,
): GraphProjectionCommand[] {
  const o = new Out(tenant, issuedAt, version);
  o.node('Incident', inc.id, { number: inc.number ?? null, severity: inc.severity, status: inc.status });
  for (const en of inc.entities) {
    const label: NodeLabel | null = en.type === 'asset' ? 'Asset' : en.type === 'identity' ? 'Identity' : null;
    if (!label) continue;
    const id = en.resolved
      ? en.id
      : label === 'Asset'
        ? assetId(tenant, `unresolved:${en.id.replace(/^host:/, '').toUpperCase()}`)
        : identityId(tenant, en.id.replace(/^user:/, ''));
    o.edge(
      'INVOLVES',
      ['Incident', inc.id],
      [label, id],
      'OBSERVED',
      inc.lastSeen,
      inc.eventIds.slice(0, 50),
      1,
      'incident entity',
    );
  }
  for (const tq of inc.techniques) {
    const tid = nodeIds.technique(tq);
    o.node('Technique', tid, { technique_id: tq });
    o.edge(
      'USES_TECHNIQUE',
      ['Incident', inc.id],
      ['Technique', tid],
      'OBSERVED',
      inc.lastSeen,
      inc.eventIds.slice(0, 50),
      1,
      'mapped technique',
    );
  }
  return o.cmds;
}
