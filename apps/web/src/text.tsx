import { Fragment } from 'react';

/**
 * Attackers name files with bidirectional control characters (APT29's "‮cod.3aka3.scr" is really "rcs.3aka3.doc").
 * Rendered as-is, the browser reorders the text and the analyst sees a harmless name. Every string that came from
 * event data goes through these helpers: controls are shown as visible tags instead of being obeyed.
 */
const BIDI = /[‎‏‪-‮⁦-⁩؜]/g;
const NAMES: Record<string, string> = {
  '‎': 'LRM',
  '‏': 'RLM',
  '‪': 'LRE',
  '‫': 'RLE',
  '‬': 'PDF',
  '‭': 'LRO',
  '‮': 'RLO',
  '⁦': 'LRI',
  '⁧': 'RLI',
  '⁨': 'FSI',
  '⁩': 'PDI',
  '؜': 'ALM',
};

export const hasBidi = (s: string | null | undefined) => !!s && new RegExp(BIDI.source).test(s);

/** Plain-string version for places that can't hold markup (graph labels, titles, CSV). */
export function plain(s: string | null | undefined): string {
  return (s ?? '').replace(BIDI, (c) => `[${NAMES[c] ?? 'U+' + c.charCodeAt(0).toString(16).toUpperCase()}]`);
}

/** Render untrusted text with bidi controls made visible and flagged. */
export function Safe({ text, className }: { text: string | null | undefined; className?: string }) {
  const s = text ?? '';
  if (!hasBidi(s))
    return (
      <bdi className={className} dir="ltr">
        {s}
      </bdi>
    );
  const parts = s.split(new RegExp(`(${BIDI.source})`));
  return (
    <bdi className={className} dir="ltr" title="Contains hidden text-direction characters">
      {parts.map((p, i) =>
        new RegExp(`^${BIDI.source}$`).test(p) ? (
          <span key={i} className="bidi-tag">
            {NAMES[p] ?? 'U+' + p.charCodeAt(0).toString(16)}
          </span>
        ) : (
          <Fragment key={i}>{p}</Fragment>
        ),
      )}
    </bdi>
  );
}

export const fmtTime = (s: string | null | undefined) =>
  s ? new Date(s).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' }) : '—';

export const ago = (s: string) => {
  const d = (Date.now() - new Date(s).getTime()) / 1000;
  if (d < 60) return `${Math.max(0, Math.round(d))}s ago`;
  if (d < 3600) return `${Math.round(d / 60)}m ago`;
  if (d < 86400) return `${Math.round(d / 3600)}h ago`;
  return `${Math.round(d / 86400)}d ago`;
};

export const label = (s: string) => s.replace(/_/g, ' ');
