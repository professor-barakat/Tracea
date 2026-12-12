import type { NormalizedEvent } from '@tracea/contracts';
import { sha256 } from './util/ids.js';

/**
 * Semantic duplicate detection (BE-13). Two events are the same observation when they describe the same act on
 * the same host by the same actor within a small window, even if they arrived from different collectors
 * (e.g. Sysmon 1 and Security 4688 for one process start, or a resent batch with new vendor ids).
 */
export const DEDUP_WINDOW_MS = 2000;

export function semanticKey(e: NormalizedEvent): string {
  const proc = e.process;
  const parts = [
    e.tenant_id,
    e.category,
    e.action,
    e.host.hostname ?? e.host.ip ?? '',
    (e.actor.identity?.sid ?? `${e.actor.identity?.domain ?? ''}\\${e.actor.identity?.name ?? ''}`).toLowerCase(),
    (e.target_identity?.sid ?? e.target_identity?.name ?? '').toLowerCase(),
    proc?.pid ?? '',
    (proc?.image ?? '').toLowerCase(),
    (proc?.command_line ?? '').toLowerCase(),
    e.src?.ip ?? '',
    e.src?.port ?? '',
    e.dst?.ip ?? '',
    e.dst?.port ?? '',
    (e.file?.path ?? e.registry?.key ?? e.dns?.query ?? e.service?.name ?? '').toLowerCase(),
    e.auth?.logon_id ?? e.actor.logon_id ?? '',
    e.script?.script_block_id ?? '',
    // different parts or different text of a script block are different evidence
    e.script?.text ? sha256(e.script.text) : '',
  ];
  return sha256(parts.join('|'));
}

/** Time bucket used with the key in the lookup index; the caller also checks |Δt| ≤ window. */
export const dedupBucket = (eventTime: string) => Math.floor(Date.parse(eventTime) / DEDUP_WINDOW_MS);

export interface DedupCandidate {
  id: string;
  eventTime: string;
}

/** Returns the id of the earliest earlier event within the window, if any. */
export function findDuplicate(e: NormalizedEvent, candidates: DedupCandidate[]): string | null {
  const t = Date.parse(e.event_time);
  const hit = candidates
    .filter((c) => c.id !== e.event_id && Math.abs(Date.parse(c.eventTime) - t) <= DEDUP_WINDOW_MS)
    .sort((a, b) => a.eventTime.localeCompare(b.eventTime) || a.id.localeCompare(b.id))[0];
  return hit ? hit.id : null;
}
