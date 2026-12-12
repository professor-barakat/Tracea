import type { IdentityRef, HostRef } from '@tracea/contracts';
import { assetId, identityId } from '../enrich/reference.js';
import { idFor } from '../util/ids.js';

/** Node ids for the graph. Resolved entities use their table id; unresolved ones a stable name-derived id. */
export const nodeIds = {
  identity: (tenant: string, r: IdentityRef): string | null => {
    if (r.identity_id) return r.identity_id;
    if (r.kind === 'builtin' || r.kind === 'computer' || !r.name) return null;
    return identityId(tenant, r.sid ?? `${r.domain ?? ''}\\${r.name}`);
  },
  asset: (tenant: string, h: Pick<HostRef, 'asset_id' | 'hostname'>): string | null =>
    h.asset_id ?? (h.hostname ? assetId(tenant, `unresolved:${h.hostname.toUpperCase()}`) : null),
  group: (tenant: string, name: string) => idFor('group', tenant, name.toUpperCase()),
  zone: (tenant: string, name: string) => idFor('zone', tenant, name.toLowerCase()),
  vuln: (cve: string) => idFor('vulnerability', cve.toUpperCase()),
  ip: (tenant: string, ip: string) => idFor('ip', tenant, ip),
  process: (tenant: string, host: string, guidOrPid: string) =>
    idFor('process', tenant, host.toUpperCase(), guidOrPid.toLowerCase()),
  technique: (t: string) => idFor('technique', t.toUpperCase()),
};
