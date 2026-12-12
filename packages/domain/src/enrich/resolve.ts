import type { EndpointRef, HostRef, IdentityRef, NormalizedEvent, Resolution } from '@tracea/contracts';

/**
 * Entity resolution (BE-14, BE-23, BE-24). Pure: the caller passes the tenant's reference data.
 * Rules: SID beats name; name matches must be unique within the domain or the result is `ambiguous`;
 * IP → asset uses the assignment valid at the event time, never the latest one.
 */
export interface RefIdentity {
  id: string;
  sid: string | null;
  domain: string | null;
  name: string;
  kind: string;
  aliases?: string[];
}
export interface RefAsset {
  id: string;
  hostname: string;
  fqdn: string | null;
}
export interface RefIpAssignment {
  assetId: string;
  ip: string;
  validFrom: string;
  validUntil: string | null;
}
export interface ReferenceData {
  identities: RefIdentity[];
  assets: RefAsset[];
  ipAssignments: RefIpAssignment[];
}

export class Resolver {
  private bySid = new Map<string, RefIdentity>();
  private byAlias = new Map<string, RefIdentity[]>();
  private byHost = new Map<string, RefAsset[]>();
  private byFqdn = new Map<string, RefAsset>();
  private byIp = new Map<string, RefIpAssignment[]>();

  constructor(ref: ReferenceData) {
    for (const i of ref.identities) {
      if (i.sid) this.bySid.set(i.sid.toUpperCase(), i);
      const keys = new Set([
        `${(i.domain ?? '').toUpperCase()}\\${i.name.toLowerCase()}`,
        `*\\${i.name.toLowerCase()}`,
        ...(i.aliases ?? []).map((a) => a.toLowerCase()),
      ]);
      for (const k of keys) this.byAlias.set(k, [...(this.byAlias.get(k) ?? []), i]);
    }
    for (const a of ref.assets) {
      const h = a.hostname.toUpperCase();
      this.byHost.set(h, [...(this.byHost.get(h) ?? []), a]);
      if (a.fqdn) this.byFqdn.set(a.fqdn.toLowerCase(), a);
    }
    for (const r of ref.ipAssignments) this.byIp.set(r.ip, [...(this.byIp.get(r.ip) ?? []), r]);
  }

  identity(ref: IdentityRef | null | undefined): IdentityRef | null {
    if (!ref) return null;
    if (ref.kind === 'builtin') return { ...ref, resolution: 'resolved', identity_id: null };
    if (ref.sid) {
      const hit = this.bySid.get(ref.sid.toUpperCase());
      if (hit) return { ...ref, identity_id: hit.id, resolution: 'resolved' };
    }
    const name = (ref.name ?? '').toLowerCase();
    if (!name) return { ...ref, resolution: 'unknown' };
    const exact = ref.domain ? this.byAlias.get(`${ref.domain.toUpperCase()}\\${name}`) : undefined;
    const cands = exact?.length ? exact : (this.byAlias.get(`*\\${name}`) ?? []);
    const uniq = [...new Map(cands.map((c) => [c.id, c])).values()];
    if (uniq.length === 1) return { ...ref, identity_id: uniq[0]!.id, resolution: 'resolved' };
    if (uniq.length > 1) return { ...ref, identity_id: null, resolution: 'ambiguous' };
    return { ...ref, identity_id: null, resolution: 'unresolved' };
  }

  assetAtIp(ip: string | null | undefined, at: string): { assetId: string | null; resolution: Resolution } {
    if (!ip) return { assetId: null, resolution: 'unknown' };
    const t = Date.parse(at);
    const hits = (this.byIp.get(ip) ?? []).filter(
      (r) => Date.parse(r.validFrom) <= t && (r.validUntil === null || t < Date.parse(r.validUntil)),
    );
    const ids = [...new Set(hits.map((h) => h.assetId))];
    if (ids.length === 1) return { assetId: ids[0]!, resolution: 'resolved' };
    if (ids.length > 1) return { assetId: null, resolution: 'ambiguous' };
    return { assetId: null, resolution: 'unresolved' };
  }

  host(h: HostRef, at: string): HostRef {
    if (h.fqdn) {
      const hit = this.byFqdn.get(h.fqdn.toLowerCase());
      if (hit) return { ...h, asset_id: hit.id, resolution: 'resolved' };
    }
    if (h.hostname) {
      const c = this.byHost.get(h.hostname.toUpperCase()) ?? [];
      if (c.length === 1) return { ...h, asset_id: c[0]!.id, resolution: 'resolved' };
      if (c.length > 1) {
        // Same short name in two places: let the IP at that time decide.
        const byIp = this.assetAtIp(h.ip, at);
        if (byIp.assetId && c.some((a) => a.id === byIp.assetId))
          return { ...h, asset_id: byIp.assetId, resolution: 'resolved' };
        return { ...h, asset_id: null, resolution: 'ambiguous' };
      }
    }
    if (h.ip) {
      const r = this.assetAtIp(h.ip, at);
      return { ...h, asset_id: r.assetId, resolution: r.resolution };
    }
    return { ...h, resolution: h.hostname ? 'unresolved' : 'unknown' };
  }

  endpoint(ep: EndpointRef | null | undefined, at: string): EndpointRef | null {
    if (!ep) return null;
    if (ep.hostname) {
      const hr = this.host({ hostname: ep.hostname, fqdn: null, ip: ep.ip ?? null, resolution: 'unresolved' }, at);
      if (hr.asset_id) return { ...ep, asset_id: hr.asset_id, resolution: 'resolved' };
    }
    const r = this.assetAtIp(ep.ip, at);
    return { ...ep, asset_id: r.assetId, resolution: ep.ip ? r.resolution : ep.hostname ? 'unresolved' : 'unknown' };
  }

  event(e: NormalizedEvent): NormalizedEvent {
    return {
      ...e,
      actor: { ...e.actor, identity: this.identity(e.actor.identity) },
      target_identity: this.identity(e.target_identity),
      host: this.host(e.host, e.event_time),
      src: this.endpoint(e.src, e.event_time),
      dst: this.endpoint(e.dst, e.event_time),
    };
  }
}
