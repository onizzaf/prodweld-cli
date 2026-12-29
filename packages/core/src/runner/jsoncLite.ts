/**
 * Pure, zero-Node-dependency JSONC parser (comments + trailing commas).
 * Reuses `stripJsCommentsPreserveLines` from `lexingHelpers.ts` (zero duplicate JS lexer).
 * Safe for Node CLI, browser bundles, and Cloudflare Workers (P7 allowlist).
 */
import { stripJsCommentsPreserveLines } from '../auditors/repo/lexingHelpers.js';

export function stripJsoncCommentsAndTrailingCommas(raw: string): string {
  const noBom = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
  const withoutComments = stripJsCommentsPreserveLines(noBom);
  const out: string[] = [];
  let inString = false;

  for (let i = 0; i < withoutComments.length; i++) {
    const ch = withoutComments[i]!;
    if (inString) {
      out.push(ch);
      if (ch === '\\' && i + 1 < withoutComments.length) {
        out.push(withoutComments[i + 1]!);
        i++;
        continue;
      }
      if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      out.push(ch);
      continue;
    }

    if (ch === ',') {
      let j = i + 1;
      while (j < withoutComments.length && /\s/.test(withoutComments[j]!)) {
        j++;
      }
      const next = withoutComments[j];
      if (next === '}' || next === ']') {
        continue;
      }
    }

    out.push(ch);
  }

  return out.join('');
}

export function parseJsonc<T = unknown>(raw: string): T {
  const clean = stripJsoncCommentsAndTrailingCommas(raw);
  return JSON.parse(clean) as T;
}

export function parseJsoncSafe<T = unknown>(raw: string): T | null {
  try {
    if (!raw || !raw.trim()) return null;
    return parseJsonc<T>(raw);
  } catch {
    return null;
  }
}
