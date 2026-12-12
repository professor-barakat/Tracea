/**
 * Secret redaction applied to every free-text field before it is stored or sent to an AI provider.
 * Covers the patterns seen in the datasets (PsExec -p, net use /user ... password, runas /savecred not secret)
 * plus common token formats.
 */
export const REDACTED = '[REDACTED]';

interface Pattern {
  re: RegExp;
  reason: 'credential' | 'secret' | 'token';
}

const PATTERNS: Pattern[] = [
  // psexec \\host -u user -p Password1 ; also -password
  { re: /(\s-p(?:assword)?\s+)("[^"]*"|'[^']*'|\S+)/gi, reason: 'credential' },
  // net use \\host\share Password /user:x   → the word right before /user:
  { re: /(\bnet(?:\.exe)?\s+use\s+\\\\\S+\s+)(?!\/)("[^"]*"|\S+)(?=\s+\/user:)/gi, reason: 'credential' },
  // net user name Password /add
  { re: /(\bnet1?(?:\.exe)?\s+user\s+\S+\s+)(?!\/)("[^"]*"|\S+)(?=\s+\/(?:add|domain))/gi, reason: 'credential' },
  // /password:xxx /pass:xxx /pwd:xxx
  { re: /(\/(?:password|pass|pwd|p):)("[^"]*"|\S+)/gi, reason: 'credential' },
  // -Password 'x' (PowerShell), ConvertTo-SecureString 'x' -AsPlainText
  { re: /(-Password\s+)("[^"]*"|'[^']*'|\S+)/gi, reason: 'credential' },
  { re: /(ConvertTo-SecureString\s+(?:-String\s+)?)("[^"]*"|'[^']*')(?=[^\n]*-AsPlainText)/gi, reason: 'credential' },
  // password=xxx in connection strings / urls
  {
    re: /((?:password|passwd|pwd|secret|api[_-]?key|token)\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s;&"']+)/gi,
    reason: 'secret',
  },
  // user:pass@host in URLs
  { re: /(\b[a-z][a-z0-9+.-]*:\/\/[^\s:/@]+:)([^\s@/]+)(?=@)/gi, reason: 'credential' },
  // bearer tokens, JWTs, AWS keys
  { re: /(\bBearer\s+)([A-Za-z0-9\-._~+/]{16,}=*)/g, reason: 'token' },
  { re: /()(\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})/g, reason: 'token' },
  { re: /()(\bAKIA[0-9A-Z]{16}\b)/g, reason: 'token' },
];

export interface RedactionHit {
  reason: 'credential' | 'secret' | 'token';
}

export function redactText(input: string): { text: string; hits: RedactionHit[] } {
  let text = input;
  const hits: RedactionHit[] = [];
  for (const { re, reason } of PATTERNS) {
    text = text.replace(re, (_m, pre: string, val: string) => {
      if (val === REDACTED || val === `"${REDACTED}"`) return `${pre}${val}`;
      hits.push({ reason });
      return `${pre}${REDACTED}`;
    });
  }
  return { text, hits };
}
