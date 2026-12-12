/**
 * NXLog exports in the OTRF datasets double-encode UTF-8 (UTF-8 bytes read as Windows-1252/Latin-1).
 * "â€®" is U+202E (right-to-left override) mangled this way; fixing it is what lets the RTLO rule fire.
 */
const CP1252: Record<string, number> = {
  '€': 0x80,
  '‚': 0x82,
  ƒ: 0x83,
  '„': 0x84,
  '…': 0x85,
  '†': 0x86,
  '‡': 0x87,
  ˆ: 0x88,
  '‰': 0x89,
  Š: 0x8a,
  '‹': 0x8b,
  Œ: 0x8c,
  Ž: 0x8e,
  '‘': 0x91,
  '’': 0x92,
  '“': 0x93,
  '”': 0x94,
  '•': 0x95,
  '–': 0x96,
  '—': 0x97,
  '˜': 0x98,
  '™': 0x99,
  š: 0x9a,
  '›': 0x9b,
  œ: 0x9c,
  ž: 0x9e,
  Ÿ: 0x9f,
};

export function fixMojibake(s: string): string {
  if (!/[ÂÃâ][\u0080-ÿ€‚ƒ„…†‡ˆ‰Š‹ŒŽ‘’“”•–—˜™š›œžŸ]/.test(s)) return s;
  const bytes: number[] = [];
  for (const ch of s) {
    const cp = ch.codePointAt(0)!;
    if (cp < 0x100) bytes.push(cp);
    else if (CP1252[ch] !== undefined) bytes.push(CP1252[ch]!);
    else return s; // not a clean double-encoding; leave it alone
  }
  const decoded = Buffer.from(bytes).toString('utf8');
  return decoded.includes('�') ? s : decoded;
}

/** "-", "", "%%..." placeholders and null-ish values become null. */
export function clean(v: unknown): string | null {
  if (v === null || v === undefined) return null;
  const s = String(v).trim();
  if (s === '' || s === '-' || s === 'N/A' || s === '(null)') return null;
  return fixMojibake(s);
}

export function basenameWin(path: string | null): string | null {
  if (!path) return null;
  const parts = path.split(/[\\/]/);
  return parts[parts.length - 1] || null;
}

export function toInt(v: unknown): number | null {
  if (v === null || v === undefined || v === '' || v === '-') return null;
  const s = String(v).trim();
  const n = s.startsWith('0x') || s.startsWith('0X') ? parseInt(s, 16) : Number(s);
  return Number.isFinite(n) ? n : null;
}
