import type { NormalizedEvent } from '@tracea/contracts';

/** One-line summary of a normalized event, used by the timeline and the AI request. Raw text, not escaped. */
export function summarizeEvent(e: NormalizedEvent): string {
  const who = e.actor.identity
    ? `${e.actor.identity.domain ? e.actor.identity.domain + '\\' : ''}${e.actor.identity.name ?? ''}`
    : '';
  const proc = e.process?.command_line ?? e.process?.image ?? '';
  const net = e.dst?.ip ? `${e.src?.ip ?? '?'} → ${e.dst.ip}${e.dst.port ? ':' + e.dst.port : ''}` : '';
  const target = e.target_identity?.name ? ` target ${e.target_identity.name}` : '';
  const file = e.file?.path ?? e.registry?.key ?? e.dns?.query ?? e.service?.name ?? '';
  return [e.action, who && `by ${who}`, proc, net, file, target].filter(Boolean).join(' · ').slice(0, 400);
}
