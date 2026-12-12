import type { ReferenceData } from '@tracea/domain';
import type { Tx } from '../index.js';

/** Load the tenant's reference data for the resolver (identities, assets, time-bounded IP assignments). */
export async function loadReferenceData(tx: Tx, tenantId: string): Promise<ReferenceData> {
  const [ids, aliases, assets, ips] = await Promise.all([
    tx.identity.findMany({
      where: { tenantId },
      select: { id: true, sid: true, domain: true, name: true, kind: true },
    }),
    tx.identityAlias.findMany({ where: { tenantId }, select: { identityId: true, alias: true } }),
    tx.asset.findMany({ where: { tenantId }, select: { id: true, hostname: true, fqdn: true } }),
    tx.ipAssignment.findMany({
      where: { tenantId },
      select: { assetId: true, ip: true, validFrom: true, validUntil: true },
    }),
  ]);
  const al = new Map<string, string[]>();
  for (const a of aliases) al.set(a.identityId, [...(al.get(a.identityId) ?? []), a.alias]);
  return {
    identities: ids.map((i) => ({
      id: i.id,
      sid: i.sid,
      domain: i.domain,
      name: i.name,
      kind: i.kind,
      aliases: al.get(i.id) ?? [],
    })),
    assets: assets.map((a) => ({ id: a.id, hostname: a.hostname, fqdn: a.fqdn })),
    ipAssignments: ips.map((r) => ({
      assetId: r.assetId,
      ip: r.ip,
      validFrom: r.validFrom.toISOString(),
      validUntil: r.validUntil?.toISOString() ?? null,
    })),
  };
}
