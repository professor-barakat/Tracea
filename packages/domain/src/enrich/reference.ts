import { idFor } from '../util/ids.js';
import type { ReferenceData } from './resolve.js';

/** Shape of datasets/reference/<tenant>.json (SOC-08). */
export interface ReferenceFile {
  tenant: string;
  identities: { sid: string | null; domain: string | null; sam: string; kind: string; aliases?: string[] }[];
  assets: {
    asset_key: string;
    hostname: string;
    fqdn: string | null;
    role?: string;
    criticality?: string;
    zone?: string;
  }[];
  ip_assignments: { ip: string; asset: string; valid_from: string; valid_to: string | null }[];
}

/** Stable ids so the seed, the worker and tests agree on identity/asset ids for one tenant. */
export const identityId = (tenantId: string, sidOrName: string) => idFor('identity', tenantId, sidOrName.toUpperCase());
export const assetId = (tenantId: string, assetKey: string) => idFor('asset', tenantId, assetKey.toLowerCase());

export function referenceData(tenantId: string, f: ReferenceFile): ReferenceData {
  return {
    identities: f.identities.map((i) => ({
      id: identityId(tenantId, i.sid ?? `${i.domain ?? ''}\\${i.sam}`),
      sid: i.sid,
      domain: i.domain,
      name: i.sam,
      kind: i.kind,
      aliases: i.aliases ?? [],
    })),
    assets: f.assets.map((a) => ({ id: assetId(tenantId, a.asset_key), hostname: a.hostname, fqdn: a.fqdn })),
    ipAssignments: f.ip_assignments.map((r) => ({
      assetId: assetId(tenantId, r.asset),
      ip: r.ip,
      validFrom: r.valid_from,
      validUntil: r.valid_to,
    })),
  };
}
