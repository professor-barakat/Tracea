import type { NormalizedEvent } from '@tracea/contracts';
import type { EntityKey } from './types.js';

/** Entities an event involves. Builtin identities (SYSTEM, NETWORK SERVICE…) never link incidents. */
export function entitiesOf(e: NormalizedEvent): EntityKey[] {
  const out: EntityKey[] = [];
  if (e.host.asset_id)
    out.push({
      type: 'asset',
      id: e.host.asset_id,
      label: e.host.hostname ?? e.host.asset_id,
      role: 'host',
      resolved: true,
    });
  else if (e.host.hostname)
    out.push({ type: 'asset', id: `host:${e.host.hostname}`, label: e.host.hostname, role: 'host', resolved: false });
  for (const [ref, role] of [
    [e.actor.identity, 'actor'],
    [e.target_identity, 'target'],
  ] as const) {
    if (!ref || ref.kind === 'builtin' || ref.kind === 'computer') continue;
    if (ref.identity_id)
      out.push({
        type: 'identity',
        id: ref.identity_id,
        label: `${ref.domain ?? ''}\\${ref.name ?? ''}`,
        role,
        resolved: true,
      });
    else if (ref.name && ref.resolution !== 'ambiguous')
      out.push({
        type: 'identity',
        id: `user:${(ref.domain ?? '*').toUpperCase()}\\${ref.name.toLowerCase()}`,
        label: `${ref.domain ?? ''}\\${ref.name}`,
        role,
        resolved: false,
      });
  }
  for (const [ep, role] of [
    [e.src, 'source'],
    [e.dst, 'destination'],
  ] as const) {
    if (!ep) continue;
    if (ep.asset_id)
      out.push({ type: 'asset', id: ep.asset_id, label: ep.hostname ?? ep.ip ?? ep.asset_id, role, resolved: true });
    else if (ep.hostname)
      out.push({ type: 'asset', id: `host:${ep.hostname.toUpperCase()}`, label: ep.hostname, role, resolved: false });
    else if (ep.ip) out.push({ type: 'ip', id: `ip:${ep.ip}`, label: ep.ip, role, resolved: false });
  }
  const seen = new Set<string>();
  return out.filter((k) => {
    const s = `${k.type}|${k.id}|${k.role}`;
    if (seen.has(s)) return false;
    seen.add(s);
    return true;
  });
}

export const hostKey = (e: NormalizedEvent) => e.host.asset_id ?? (e.host.hostname ? `host:${e.host.hostname}` : null);
export const actorKey = (e: NormalizedEvent) => {
  const a = e.actor.identity;
  if (!a || a.kind === 'builtin' || a.kind === 'computer') return null;
  return a.identity_id ?? (a.name ? `user:${(a.domain ?? '*').toUpperCase()}\\${a.name.toLowerCase()}` : null);
};
