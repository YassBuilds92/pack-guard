import { createHash } from 'node:crypto';

export const KiB = 1024;
export const MiB = 1024 * KiB;

// Everything that is not a plain visible character: controls, format characters (bidi, zero width),
// surrogates, private use, unassigned, line/paragraph separators and every space except U+0020.
const HIDDEN = /[\p{Cc}\p{Cf}\p{Cs}\p{Co}\p{Cn}\p{Zl}\p{Zp}\p{Zs}\p{Mn}]/u;
const FILLERS = new Set([0x115f, 0x1160, 0x17b4, 0x17b5, 0x2800, 0x3164, 0xffa0, 0x034f, 0x180e]);

/**
 * Make an untrusted string safe to print: control characters, invisible characters, look-alike
 * spaces, bidi controls and backslashes become visible escapes. Output longer than max is cut
 * and says how much was cut.
 */
export function sanitize(value, max = 160) {
  const chars = Array.from(String(value));
  let out = '';
  for (let i = 0; i < chars.length; i++) {
    if (out.length >= max) return `${out}...[truncated, ${chars.length - i} more characters]`;
    const ch = chars[i];
    const cp = ch.codePointAt(0);
    if (ch === '\\') out += '\\\\';
    else if (ch !== ' ' && (HIDDEN.test(ch) || FILLERS.has(cp))) out += `\\u{${cp.toString(16)}}`;
    else out += ch;
  }
  return out;
}

export function sha(data) {
  return createHash('sha256').update(data).digest('hex').slice(0, 16);
}

export function formatBytes(n) {
  if (n < KiB) return `${n} B`;
  if (n < MiB) return `${(n / KiB).toFixed(1)} KiB`;
  return `${(n / MiB).toFixed(1)} MiB`;
}
