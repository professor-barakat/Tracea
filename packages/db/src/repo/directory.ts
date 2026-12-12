import { assetId, deriveFromReference, identityId, idFor, nodeIds, type GraphReferenceFile } from '@tracea/domain';
import type { GraphProjectionCommand } from '@tracea/contracts';
import type { Prisma } from '@prisma/client';
import type { Tx } from '../index.js';

/**
 * Directory and vulnerability import (BE-22, BE-24). The body uses the same shape as datasets/reference/<tenant>.json,
 * so an AD or scanner export only has to be turned into that JSON. Everything is an upsert keyed by the same stable
 * ids the resolver and the graph use, so sending the same export twice changes nothing.
 *
 * An asset is named by its asset_key or its hostname. A group member is DOMAIN\name for an account, or a group name
 * for a nested group. Anything that cannot be resolved is skipped and listed in the result, never guessed.
 */
export interface DirectoryInput {
  identities?: {
    sid?: string | null;
    domain?: string | null;
    sam: string;
    kind?: string;
    display_name?: string | null;
    upn?: string | null;
    disabled?: boolean;
    aliases?: string[];
    /** 'synthetic' marks an account an analyst added by hand rather than one read from the directory. */
    provenance?: string;
  }[];
  assets?: {
    asset_key?: string;
    hostname: string;
    fqdn?: string | null;
    os?: string | null;
    role?: string | null;
    criticality?: string;
    zone?: string | null;
    owner?: string | null;
  }[];
  ip_assignments?: { ip: string; asset: string; valid_from: string; valid_to?: string | null }[];
  groups?: {
    name: string;
    sid?: string | null;
    domain?: string | null;
    privileged?: boolean;
    admin_to?: 'all_domain_assets' | string[];
    members: { member: string; valid_from: string; valid_to?: string | null; provenance?: string }[];
  }[];
  local_admins?: { principal: string; asset: string; provenance?: string }[];
  network_reachability?: { from_zone: string; to_zone: string; ports: number[] | 'any'; provenance?: string }[];
  vulnerabilities?: {
    asset: string;
    cve: string;
    title: string;
    cvss: number;
    remote?: boolean;
    exploited?: boolean;
    observed_at: string;
    remediated_at?: string | null;
    provenance?: string;
  }[];
}

export interface ImportResult {
  identities: number;
  assets: number;
  ip_assignments: number;
  groups: number;
  memberships: number;
  local_admins: number;
  network_reachability: number;
  vulnerabilities: number;
  privileged_identities: number;
  graph_commands: number;
  skipped: string[];
}

const CRIT = new Set(['info', 'low', 'medium', 'high', 'critical']);
const EVIDENCE = (p?: string) => (p === 'inferred' ? 'INFERRED' : p === 'potential' ? 'POTENTIAL' : 'OBSERVED');
const key = (domain: string | null | undefined, name: string) =>
  `${(domain ?? '').toUpperCase()}\\${name.toLowerCase()}`;

/**
 * @param tx       a transaction already scoped to the tenant (withTenant)
 * @param catalog  the owner-role client for the shared CVE catalog: a CVE is added once and never changed by a tenant
 */
export async function importDirectory(
  tx: Tx,
  catalog: Pick<Tx, 'vulnerability'>,
  tenantId: string,
  f: DirectoryInput,
  opts: { source: string; issuedAt: string; graph?: boolean },
): Promise<ImportResult> {
  const r: ImportResult = {
    identities: 0,
    assets: 0,
    ip_assignments: 0,
    groups: 0,
    memberships: 0,
    local_admins: 0,
    network_reachability: 0,
    vulnerabilities: 0,
    privileged_identities: 0,
    graph_commands: 0,
    skipped: [],
  };

  // 1. Accounts.
  for (const i of f.identities ?? []) {
    const id = identityId(tenantId, i.sid ?? `${i.domain ?? ''}\\${i.sam}`);
    const data = {
      tenantId,
      kind: i.kind ?? 'user',
      sid: i.sid ?? null,
      domain: i.domain ?? null,
      name: i.sam,
      displayName: i.display_name ?? null,
      upn: i.upn ?? null,
      disabled: i.disabled ?? false,
      source: i.provenance === 'synthetic' ? 'analyst' : 'ad_import',
    };
    await tx.identity.upsert({ where: { id }, create: { id, ...data }, update: data });
    const aliases = [...(i.aliases ?? []), i.domain ? `${i.domain}\\${i.sam}` : i.sam, i.sam, i.upn ?? ''];
    for (const alias of new Set(aliases.filter(Boolean).map((a) => a.toLowerCase())))
      await tx.identityAlias.upsert({
        where: { tenantId_alias_identityId: { tenantId, alias, identityId: id } },
        create: { tenantId, identityId: id, alias, source: opts.source },
        update: {},
      });
    r.identities++;
  }

  // 2. Hosts. The asset_key is kept so later imports can name the host by it.
  for (const a of f.assets ?? []) {
    const assetKey = a.asset_key ?? a.hostname.toLowerCase();
    const id = assetId(tenantId, assetKey);
    const data = {
      tenantId,
      hostname: a.hostname,
      fqdn: a.fqdn ?? null,
      os: a.os ?? null,
      role: a.role ?? null,
      criticality: (CRIT.has(a.criticality ?? '') ? a.criticality : 'medium') as 'medium',
      zone: a.zone ?? null,
      owner: a.owner ?? null,
      source: opts.source,
      attributes: { asset_key: assetKey },
    };
    await tx.asset.upsert({ where: { id }, create: { id, ...data }, update: data });
    r.assets++;
  }

  // What the rest of the import (and the graph) can refer to: everything already known to the tenant.
  const dbIdentities = await tx.identity.findMany({
    where: { tenantId },
    select: { id: true, sid: true, domain: true, name: true, kind: true },
  });
  const identityByName = new Map(dbIdentities.map((i) => [key(i.domain, i.name), i]));
  const dbAssets = await tx.asset.findMany({
    where: { tenantId },
    select: { id: true, hostname: true, fqdn: true, role: true, criticality: true, zone: true, attributes: true },
  });
  // Only hosts whose stored key reproduces their id can be named; others were created before keys were kept.
  const assets = dbAssets
    .map((a) => ({ ...a, assetKey: (a.attributes as { asset_key?: string } | null)?.asset_key ?? null }))
    .filter((a) => a.assetKey && assetId(tenantId, a.assetKey) === a.id);
  const findAsset = (ref: string) => {
    const k = ref.toLowerCase();
    return (
      assets.find((a) => a.assetKey!.toLowerCase() === k) ??
      assets.find((a) => a.hostname.toLowerCase() === k || a.fqdn?.toLowerCase() === k)
    );
  };

  // 3. IP assignments with their validity intervals.
  const ipRefs: GraphReferenceFile['ip_assignments'] = [];
  for (const ip of f.ip_assignments ?? []) {
    const a = findAsset(ip.asset);
    if (!a) {
      r.skipped.push(`ip ${ip.ip}: unknown asset ${ip.asset}`);
      continue;
    }
    const id = idFor('ip-assignment', tenantId, a.assetKey!, ip.ip, ip.valid_from);
    const data = {
      tenantId,
      assetId: a.id,
      ip: ip.ip,
      validFrom: new Date(ip.valid_from),
      validUntil: ip.valid_to ? new Date(ip.valid_to) : null,
      source: opts.source,
    };
    await tx.ipAssignment.upsert({ where: { id }, create: { id, ...data }, update: data });
    ipRefs.push({ ip: ip.ip, asset: a.assetKey!, valid_from: ip.valid_from, valid_to: ip.valid_to ?? null });
    r.ip_assignments++;
  }

  // 4. Network reachability between zones.
  for (const n of f.network_reachability ?? []) {
    const ports = n.ports === 'any' ? [] : n.ports;
    await tx.networkReachability.upsert({
      where: { tenantId_fromZone_toZone: { tenantId, fromZone: n.from_zone, toZone: n.to_zone } },
      create: { tenantId, fromZone: n.from_zone, toZone: n.to_zone, ports, source: n.provenance ?? opts.source },
      update: { ports },
    });
    r.network_reachability++;
  }

  // 5. Groups first, then members, so a member can be a group sent in the same import (nesting).
  for (const g of f.groups ?? []) {
    const gid = nodeIds.group(tenantId, g.name);
    const data = { tenantId, sid: g.sid ?? null, domain: g.domain ?? null, name: g.name, privileged: !!g.privileged };
    await tx.group.upsert({ where: { id: gid }, create: { id: gid, ...data, source: opts.source }, update: data });
    r.groups++;
  }
  const dbGroups = await tx.group.findMany({ where: { tenantId }, select: { id: true, name: true, sid: true } });
  const groupByName = new Map(dbGroups.map((g) => [g.name.toLowerCase(), g]));
  for (const g of f.groups ?? []) {
    const gid = nodeIds.group(tenantId, g.name);
    for (const m of g.members) {
      const [dom, name] = m.member.includes('\\') ? (m.member.split('\\') as [string, string]) : ['', m.member];
      const ident = identityByName.get(key(dom || null, name));
      const nested = ident ? undefined : groupByName.get(m.member.toLowerCase());
      if (!ident && !nested) {
        r.skipped.push(`group ${g.name}: unknown member ${m.member}`);
        continue;
      }
      if (nested?.id === gid) {
        r.skipped.push(`group ${g.name}: a group cannot be its own member`);
        continue;
      }
      const mid = idFor('membership', tenantId, g.name, m.member, m.valid_from);
      const data = {
        tenantId,
        groupId: gid,
        identityId: ident?.id ?? null,
        memberGroupId: nested?.id ?? null,
        evidence: EVIDENCE(m.provenance) as 'OBSERVED',
        source: opts.source,
        validFrom: new Date(m.valid_from),
        validUntil: m.valid_to ? new Date(m.valid_to) : null,
      };
      await tx.groupMembership.upsert({ where: { id: mid }, create: { id: mid, ...data }, update: data });
      r.memberships++;
    }
  }

  // 6. Privilege: every account in a privileged group, directly or through nested groups, with a current membership.
  const now = new Date(opts.issuedAt);
  const live = await tx.groupMembership.findMany({
    where: { tenantId, OR: [{ validUntil: null }, { validUntil: { gt: now } }] },
    select: { groupId: true, identityId: true, memberGroupId: true },
  });
  const privilegedGroups = await tx.group.findMany({ where: { tenantId, privileged: true }, select: { id: true } });
  const seenGroups = new Set<string>();
  const queue = privilegedGroups.map((g) => g.id);
  const privileged = new Set<string>();
  while (queue.length) {
    const g = queue.shift()!;
    if (seenGroups.has(g)) continue;
    seenGroups.add(g);
    for (const m of live.filter((x) => x.groupId === g)) {
      if (m.identityId) privileged.add(m.identityId);
      if (m.memberGroupId) queue.push(m.memberGroupId);
    }
  }
  if (privileged.size) {
    const u = await tx.identity.updateMany({
      where: { tenantId, id: { in: [...privileged] }, privileged: false },
      data: { privileged: true },
    });
    r.privileged_identities = u.count;
  }

  // 7. Local administrators.
  const adminRefs: NonNullable<GraphReferenceFile['local_admins']> = [];
  for (const la of f.local_admins ?? []) {
    const a = findAsset(la.asset);
    const [dom, name] = la.principal.includes('\\')
      ? (la.principal.split('\\') as [string, string])
      : ['', la.principal];
    const ident = identityByName.get(key(dom || null, name));
    const grp = ident ? undefined : groupByName.get(la.principal.toLowerCase());
    if (!a || (!ident && !grp)) {
      r.skipped.push(`local admin ${la.principal} on ${la.asset}: unknown ${a ? 'principal' : 'asset'}`);
      continue;
    }
    const id = idFor('local-admin', tenantId, la.principal.toLowerCase(), a.id);
    const data = {
      tenantId,
      assetId: a.id,
      identityId: ident?.id ?? null,
      groupId: grp?.id ?? null,
      evidence: EVIDENCE(la.provenance) as 'OBSERVED',
      source: opts.source,
      evidenceRefs: [],
    };
    await tx.localAdmin.upsert({ where: { id }, create: { id, ...data }, update: data });
    adminRefs.push({ principal: la.principal, asset: a.hostname, provenance: la.provenance ?? 'observed' });
    r.local_admins++;
  }

  // 8. Vulnerabilities seen on hosts. The CVE catalog is shared by every tenant: a new CVE is added, an existing one is
  // left as it is, so no tenant can change another tenant's view of a CVE.
  const vulnRefs: NonNullable<GraphReferenceFile['vulnerabilities']> = [];
  for (const v of f.vulnerabilities ?? []) {
    const a = findAsset(v.asset);
    if (!a) {
      r.skipped.push(`${v.cve}: unknown asset ${v.asset}`);
      continue;
    }
    const cve = v.cve.toUpperCase();
    const known = await catalog.vulnerability.upsert({
      where: { cve },
      create: { cve, title: v.title, cvss: v.cvss, remote: v.remote ?? false, exploited: v.exploited ?? false },
      update: {},
    });
    const data = {
      tenantId,
      assetId: a.id,
      vulnerabilityId: known.id,
      detectedAt: new Date(v.observed_at),
      remediatedAt: v.remediated_at ? new Date(v.remediated_at) : null,
      source: v.provenance ?? opts.source,
    };
    await tx.assetVulnerability.upsert({
      where: { tenantId_assetId_vulnerabilityId: { tenantId, assetId: a.id, vulnerabilityId: known.id } },
      create: data,
      update: { detectedAt: data.detectedAt, remediatedAt: data.remediatedAt, source: data.source },
    });
    // A fixed vulnerability no longer makes the host exploitable, so it does not go to the graph.
    if (!v.remediated_at)
      vulnRefs.push({
        asset: a.assetKey!,
        cve,
        title: known.title,
        cvss: known.cvss,
        // The tenant's own scanner may know a CVE is reachable over the network even if the shared entry does not.
        remote: v.remote ?? known.remote,
        observed_at: v.observed_at,
        provenance: v.provenance ?? 'observed',
      });
    r.vulnerabilities++;
  }

  // 9. The graph: derive from what was imported, resolving names against everything the tenant already has, and send
  // through the same outbox the worker reads. Nodes that were only there for name resolution are not re-sent, so an
  // import never resets properties the worker learned from events.
  const imported = {
    identities: new Set((f.identities ?? []).map((i) => identityId(tenantId, i.sid ?? `${i.domain ?? ''}\\${i.sam}`))),
    assets: new Set((f.assets ?? []).map((a) => assetId(tenantId, a.asset_key ?? a.hostname.toLowerCase()))),
    groups: new Set((f.groups ?? []).map((g) => nodeIds.group(tenantId, g.name))),
  };
  const file: GraphReferenceFile = {
    tenant: tenantId,
    identities: dbIdentities.map((i) => ({ sid: i.sid, domain: i.domain, sam: i.name, kind: i.kind })),
    assets: assets.map((a) => ({
      asset_key: a.assetKey!,
      hostname: a.hostname,
      fqdn: a.fqdn,
      role: a.role ?? undefined,
      criticality: a.criticality,
      zone: a.zone ?? undefined,
    })),
    ip_assignments: ipRefs,
    groups: [
      ...(f.groups ?? []).map((g) => ({
        name: g.name,
        sid: g.sid ?? null,
        privileged: g.privileged,
        admin_to: g.admin_to,
        members: g.members.map((m) => ({ ...m, valid_to: m.valid_to ?? null, provenance: m.provenance ?? 'observed' })),
      })),
      ...dbGroups.filter((g) => !imported.groups.has(g.id)).map((g) => ({ name: g.name, sid: g.sid, members: [] })),
    ],
    local_admins: adminRefs,
    network_reachability: (f.network_reachability ?? []).map((n) => ({
      ...n,
      provenance: n.provenance ?? opts.source,
    })),
    vulnerabilities: vulnRefs,
  };
  // An account that is privileged through a group sent earlier keeps that mark in the graph.
  const nowPrivileged = new Set(
    (await tx.identity.findMany({ where: { tenantId, privileged: true }, select: { id: true } })).map((i) => i.id),
  );
  const cmds: GraphProjectionCommand[] = deriveFromReference(tenantId, file, opts.issuedAt)
    .filter((c) => {
      if (c.kind !== 'upsert_node' || !c.node) return true;
      const { label, id, properties } = c.node;
      if (label === 'Identity') return imported.identities.has(id) || properties?.privileged === true;
      if (label === 'Asset') return imported.assets.has(id);
      if (label === 'Group') return imported.groups.has(id);
      return true;
    })
    .map((c) => {
      const n = c.node;
      if (c.kind !== 'upsert_node' || n?.label !== 'Identity' || n.properties?.privileged !== false) return c;
      if (!nowPrivileged.has(n.id)) return c;
      const properties = { ...n.properties, privileged: true };
      return {
        ...c,
        command_id: idFor('graph-cmd', tenantId, 'upsert_node', `Identity|${n.id}|${JSON.stringify(properties)}`),
        node: { ...n, properties },
      };
    });
  if (opts.graph !== false && cmds.length)
    await tx.outboxEvent.createMany({
      data: cmds.map((c) => ({
        tenantId,
        destination: 'graph' as const,
        aggregateType: 'reference',
        aggregateId: `import:${opts.source}`,
        payload: c as unknown as Prisma.InputJsonValue,
      })),
    });
  r.graph_commands = opts.graph === false ? 0 : cmds.length;
  return r;
}
