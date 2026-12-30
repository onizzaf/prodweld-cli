import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import { getStrippedCode } from './lexingHelpers.js';
import { CURATED_SECRET_PATTERNS, type SecretPattern } from './secretPatterns.js';
import { getProductionFiles } from '../../runner/posixPathUtils.js';

const GIT_LOG_TIMEOUT_MS = 10_000;
const GIT_LOG_MAX_BUFFER = 20 * 1024 * 1024;
export const DEFAULT_GIT_LOG_MAX_COMMITS = 250;

function buildGitLogArgs(maxCommits: number): string[] {
  const boundedCommits =
    Number.isFinite(maxCommits) && maxCommits > 0
      ? Math.floor(maxCommits)
      : DEFAULT_GIT_LOG_MAX_COMMITS;
  const args = ['log', '-n', String(boundedCommits)];
  args.push(
    '--no-merges',
    '--diff-filter=AM',
    '-p',
    '--',
    '.',
    ':!*.lock',
    ':!package-lock.json',
    ':!npm-shrinkwrap.json',
    ':!yarn.lock',
    ':!pnpm-lock.yaml',
    ':!fixtures/**',
    ':!*.test.*',
    ':!*.spec.*'
  );
  return args;
}

export interface GitHistoryExecResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
  error?: {
    message: string;
    code?: string | number;
    killed?: boolean;
  };
}

export type GitHistoryRunner = (repoRoot: string, maxCommits?: number) => Promise<GitHistoryExecResult>;

export const SECRET_PATTERNS: readonly SecretPattern[] = CURATED_SECRET_PATTERNS;

const REGEX_NON_LITERAL_ESCAPES = new Set([
  'd', 'D', 'w', 'W', 's', 'S', 'b', 'B', 'p', 'P', 'k',
  'x', 'u', 'c', 'n', 'r', 't', 'f', 'v',
  '0', '1', '2', '3', '4', '5', '6', '7', '8', '9'
]);

const COMMON_SHORT_PREFILTER_TOKENS = new Set([
  'pat', 're_', 'st.', 'pa-', 'cio', 'SK', 'oy2', 'sk_', 'key-', '-us', 'SG.', 'hf_', 'r8_', 'fw_'
]);

function findMatchingParen(src: string, openIdx: number): number {
  let depth = 0;
  let inClass = false;
  for (let i = openIdx; i < src.length; i++) {
    const ch = src[i]!;
    if (ch === '\\') {
      i++;
      continue;
    }
    if (inClass) {
      if (ch === ']') inClass = false;
      continue;
    }
    if (ch === '[') {
      inClass = true;
      continue;
    }
    if (ch === '(') {
      depth++;
    } else if (ch === ')') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function skipQuantifier(src: string, idx: number): { endIdx: number; canBeZero: boolean } | null {
  if (idx >= src.length) return null;
  const ch = src[idx]!;
  if (ch === '?' || ch === '*') {
    const lazy = src[idx + 1] === '?' ? 1 : 0;
    return { endIdx: idx + 1 + lazy, canBeZero: true };
  }
  if (ch === '+') {
    const lazy = src[idx + 1] === '?' ? 1 : 0;
    return { endIdx: idx + 1 + lazy, canBeZero: false };
  }
  if (ch === '{') {
    const m = /^\{(\d+)(?:,(\d*))?\}\??/.exec(src.slice(idx));
    if (m) {
      return { endIdx: idx + m[0].length, canBeZero: Number(m[1]) === 0 };
    }
  }
  return null;
}

function splitTopLevelAlternation(src: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let inClass = false;
  let start = 0;
  for (let i = 0; i < src.length; i++) {
    const ch = src[i]!;
    if (ch === '\\') {
      i++;
      continue;
    }
    if (inClass) {
      if (ch === ']') inClass = false;
      continue;
    }
    if (ch === '[') {
      inClass = true;
      continue;
    }
    if (ch === '(') {
      depth++;
    } else if (ch === ')') {
      depth = Math.max(0, depth - 1);
    } else if (ch === '|' && depth === 0) {
      parts.push(src.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(src.slice(start));
  return parts;
}

export function extractRequiredLiteralsFromSource(src: string, depth = 0): string[] | null {
  if (depth > 3) return null;
  const alts = splitTopLevelAlternation(src);
  if (alts.length > 1) {
    const collected: string[] = [];
    for (const alt of alts) {
      const sub = extractRequiredLiteralsFromSource(alt, depth + 1);
      if (!sub || sub.length === 0) return null;
      collected.push(...sub);
    }
    return [...new Set(collected)];
  }

  const runs: string[] = [];
  const altSets: string[][] = [];
  let cur = '';
  const flushRun = (): void => {
    if (cur.length >= 2) runs.push(cur);
    cur = '';
  };

  let i = 0;
  while (i < src.length) {
    const ch = src[i]!;

    if (ch === '\\') {
      if (i + 1 >= src.length) {
        flushRun();
        break;
      }
      const esc = src[i + 1]!;
      if (REGEX_NON_LITERAL_ESCAPES.has(esc)) {
        flushRun();
        let nextIdx = i + 2;
        if (esc === 'x' && /^[0-9a-fA-F]{2}/.test(src.slice(nextIdx, nextIdx + 2))) {
          nextIdx += 2;
        } else if (esc === 'u') {
          if (src[nextIdx] === '{') {
            const closeBrace = src.indexOf('}', nextIdx + 1);
            if (closeBrace !== -1) nextIdx = closeBrace + 1;
          } else if (/^[0-9a-fA-F]{4}/.test(src.slice(nextIdx, nextIdx + 4))) {
            nextIdx += 4;
          }
        } else if ((esc === 'p' || esc === 'P') && src[nextIdx] === '{') {
          const closeBrace = src.indexOf('}', nextIdx + 1);
          if (closeBrace !== -1) nextIdx = closeBrace + 1;
        } else if (esc === 'k' && src[nextIdx] === '<') {
          const closeAngle = src.indexOf('>', nextIdx + 1);
          if (closeAngle !== -1) nextIdx = closeAngle + 1;
        } else if (esc === 'c' && nextIdx < src.length && /[A-Za-z]/.test(src[nextIdx]!)) {
          nextIdx += 1;
        } else if (esc >= '0' && esc <= '9') {
          while (nextIdx < src.length && src[nextIdx]! >= '0' && src[nextIdx]! <= '9') {
            nextIdx++;
          }
        }
        const q = skipQuantifier(src, nextIdx);
        i = q ? q.endIdx : nextIdx;
        continue;
      }
      const q = skipQuantifier(src, i + 2);
      if (q) {
        if (!q.canBeZero) {
          cur += esc;
        }
        flushRun();
        i = q.endIdx;
        continue;
      }
      cur += esc;
      i += 2;
      continue;
    }

    if (ch === '[') {
      flushRun();
      i++;
      while (i < src.length) {
        if (src[i] === '\\') {
          i += 2;
          continue;
        }
        if (src[i] === ']') {
          i++;
          break;
        }
        i++;
      }
      const q = skipQuantifier(src, i);
      if (q) i = q.endIdx;
      continue;
    }

    if (ch === '(') {
      flushRun();
      const closeIdx = findMatchingParen(src, i);
      if (closeIdx === -1) break;
      const q = skipQuantifier(src, closeIdx + 1);
      const isLookaround =
        src.startsWith('(?=', i) ||
        src.startsWith('(?!', i) ||
        src.startsWith('(?<=', i) ||
        src.startsWith('(?<!', i);
      let bodyStart = -1;
      if (!isLookaround && (!q || !q.canBeZero)) {
        if (src[i + 1] !== '?') {
          bodyStart = i + 1;
        } else if (src.startsWith('(?:', i)) {
          bodyStart = i + 3;
        } else if (src.startsWith('(?<', i)) {
          const gt = src.indexOf('>', i + 3);
          if (gt !== -1 && gt < closeIdx) bodyStart = gt + 1;
        }
        // Any other `(?...)` construct (e.g. ES2025 modifier groups `(?i:...)`) is skipped conservatively.
        if (bodyStart !== -1) {
          const sub = extractRequiredLiteralsFromSource(src.slice(bodyStart, closeIdx), depth + 1);
          if (sub && sub.length === 1) {
            runs.push(sub[0]!);
          } else if (sub && sub.length > 1) {
            altSets.push(sub);
          }
        }
      }
      i = q ? q.endIdx : closeIdx + 1;
      continue;
    }

    if (ch === '^' || ch === '$') {
      flushRun();
      i++;
      continue;
    }

    if (ch === '.' || ch === '?' || ch === '*' || ch === '+' || ch === '{') {
      flushRun();
      const q = ch === '.' ? skipQuantifier(src, i + 1) : skipQuantifier(src, i);
      i = q ? q.endIdx : i + 1;
      continue;
    }

    const q = skipQuantifier(src, i + 1);
    if (q) {
      if (!q.canBeZero) {
        cur += ch;
      }
      flushRun();
      i = q.endIdx;
      continue;
    }

    cur += ch;
    i++;
  }
  flushRun();

  if (runs.length > 0) {
    // Prefer longest required literal (and prefer literals containing punctuation/uppercase discriminators)
    runs.sort((a, b) => {
      const aCommon = COMMON_SHORT_PREFILTER_TOKENS.has(a) ? 1 : 0;
      const bCommon = COMMON_SHORT_PREFILTER_TOKENS.has(b) ? 1 : 0;
      if (aCommon !== bCommon) return aCommon - bCommon;
      return b.length - a.length;
    });
    return [runs[0]!];
  }

  if (altSets.length > 0) {
    altSets.sort((a, b) => a.length - b.length);
    return altSets[0]!;
  }

  return null;
}

export interface CompiledSecretPatternEntry {
  pattern: SecretPattern;
  requiredAnyOf: readonly string[] | null;
  inMasterPrefilter: boolean;
}

function escapeLiteralForRegex(lit: string): string {
  return lit.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function isHighSelectivityLiteral(lit: string): boolean {
  if (COMMON_SHORT_PREFILTER_TOKENS.has(lit)) return false;
  return lit.length >= 4 || (lit.length >= 3 && /[_.:=/-]/.test(lit));
}

export const COMPILED_SECRET_PATTERNS: readonly CompiledSecretPatternEntry[] = SECRET_PATTERNS.map(
  (pattern) => {
    const requiredAnyOf = pattern.regex.ignoreCase
      ? null
      : extractRequiredLiteralsFromSource(pattern.regex.source);
    const inMasterPrefilter =
      requiredAnyOf !== null &&
      requiredAnyOf.length > 0 &&
      requiredAnyOf.every((lit) => isHighSelectivityLiteral(lit));
    return {
      pattern,
      requiredAnyOf,
      inMasterPrefilter
    };
  }
);

const NON_MASTER_SECRET_PATTERNS: readonly CompiledSecretPatternEntry[] =
  COMPILED_SECRET_PATTERNS.filter((entry) => !entry.inMasterPrefilter);

const MASTER_SECRET_PREFIX_RE: RegExp | null = (() => {
  const literals = new Set<string>();
  for (const entry of COMPILED_SECRET_PATTERNS) {
    if (entry.inMasterPrefilter && entry.requiredAnyOf) {
      for (const lit of entry.requiredAnyOf) {
        literals.add(lit);
      }
    }
  }
  if (literals.size === 0) return null;
  const sorted = [...literals].sort((a, b) => b.length - a.length);
  return new RegExp(sorted.map(escapeLiteralForRegex).join('|'));
})();

export function findMatchingSecretPatterns(
  text: string
): Array<{ pattern: SecretPattern; match: RegExpExecArray }> {
  const hits: Array<{ pattern: SecretPattern; match: RegExpExecArray }> = [];
  const candidates =
    MASTER_SECRET_PREFIX_RE === null || MASTER_SECRET_PREFIX_RE.test(text)
      ? COMPILED_SECRET_PATTERNS
      : NON_MASTER_SECRET_PATTERNS;

  for (const entry of candidates) {
    if (
      entry.requiredAnyOf !== null &&
      !entry.requiredAnyOf.some((lit) => text.includes(lit))
    ) {
      continue;
    }
    if (entry.pattern.regex.global || entry.pattern.regex.sticky) {
      entry.pattern.regex.lastIndex = 0;
    }
    const match = entry.pattern.regex.exec(text);
    if (match) {
      hits.push({ pattern: entry.pattern, match });
    }
  }
  return hits;
}

/**
 * Computes Shannon entropy in bits per character for a candidate secret literal.
 */
export function computeShannonEntropy(value: string): number {
  if (!value || value.length === 0) return 0;
  const counts = new Map<string, number>();
  for (let i = 0; i < value.length; i++) {
    const ch = value[i]!;
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = value.length;
  for (const c of counts.values()) {
    const p = c / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const SECRET_KEY_SUFFIX_PATTERN =
  '(?:API[-_]?KEY|API[-_]?SECRET|SECRET[-_]?KEY|CLIENT[-_]?SECRET|WEBHOOK[-_]?(?:(?:SIGNING|SIGNATURE)[-_]?)?(?:SECRET|KEY|TOKEN)|SIGNING[-_]?(?:SECRET|KEY|TOKEN)|SIGNATURE[-_]?(?:SECRET|KEY|TOKEN)|HMAC[-_]?(?:SHA(?:1|256|384|512)[-_]?)?(?:SECRET|KEY|TOKEN)|HASH[-_]?(?:SECRET|KEY)|PRIVATE[-_]?KEY|AUTH[-_]?TOKEN|ACCESS[-_]?TOKEN|REFRESH[-_]?TOKEN|ENCRYPTION[-_]?KEY|BEARER[-_]?TOKEN|MASTER[-_]?KEY|JWT[-_]?SECRET|SESSION[-_]?(?:SECRET|TOKEN)|SECRET[-_]?TOKEN|API[-_]?TOKEN|COOKIE[-_]?SECRET|DB[-_]?PASSWORD|DATABASE[-_]?PASSWORD)';

const SECRET_KEY_TRAILING_QUALIFIER = '(?:[-_](?:v\\d+|b64|base64|hex|prod|live|primary|secondary|raw|\\d+))?';

const HIGH_ENTROPY_ASSIGNMENT_RE = new RegExp(
  `(?:\\b|['"])((?:[A-Za-z0-9_][A-Za-z0-9_-]*)?${SECRET_KEY_SUFFIX_PATTERN}${SECRET_KEY_TRAILING_QUALIFIER})['"]?(?:\\s*:\\s*string)?\\s*[:=]\\s*(['"\`])([A-Za-z0-9+/=_-]{20,128})\\2`,
  'gi'
);

const UNQUOTED_CONFIG_ASSIGNMENT_RE = new RegExp(
  `^[ \\t]*(?:export[ \\t]+)?(['"]?)((?:[A-Za-z0-9_][A-Za-z0-9_-]*)?${SECRET_KEY_SUFFIX_PATTERN}${SECRET_KEY_TRAILING_QUALIFIER})\\1[ \\t]*[:=][ \\t]*([A-Za-z0-9+/=_-]{20,128})[ \\t]*(?:#.*)?$`,
  'gim'
);

const HEX_64_RE = /^[0-9a-fA-F]{64}$/;
const HEX_64_SECRET_KEY_RE =
  /(?:secret|hmac|signing|webhook|api[-_]?key|apikey|private[-_]?key|encryption[-_]?key|master[-_]?key|auth[-_]?token|access[-_]?token|refresh[-_]?token|bearer[-_]?token|api[-_]?token|session[-_]?token|password)/i;
const DUMMY_HEX_SUBSTR_RE =
  /(?:01234567|12345678|23456789|89abcdef|fedcba98|deadbeef|cafebabe|baadf00d|abcdef01)/i;
const KNOWN_COMMON_SHA256 = new Set([
  'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
  '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
  '2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824',
  '5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8'
]);
const NON_SECRET_MODIFIER_TOKENS = new Set([
  'hashed',
  'digest',
  'digests',
  'checksum',
  'checksums',
  'commit',
  'gitrev',
  'integrity',
  'fingerprint',
  'etag',
  'merkle',
  'expected',
  'computed',
  'fixture',
  'fixtures',
  'mock',
  'dummy',
  'sample',
  'placeholder',
  'example',
  'test',
  'tests',
  'fake'
]);
const DIGEST_OR_HASH_NOUN_TOKENS = new Set([
  'hash',
  'hashes',
  'sha',
  'sha1',
  'sha256',
  'sha384',
  'sha512',
  'md5',
  'revision',
  'rev',
  'signature',
  'sig'
]);
const SECRET_HEAD_NOUN_TOKENS = new Set([
  'secret',
  'secrets',
  'key',
  'keys',
  'token',
  'tokens',
  'password',
  'passwd',
  'passphrase',
  'pepper'
]);

function isNonSecretKeyContext(keyName: string): boolean {
  const tokens = keyName
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  if (tokens.some((tok) => NON_SECRET_MODIFIER_TOKENS.has(tok))) {
    return true;
  }
  let lastRole: 'digest' | 'secret' | null = null;
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i]!;
    if (DIGEST_OR_HASH_NOUN_TOKENS.has(tok)) {
      if (tokens[i + 1] === 'of') return true;
      lastRole = 'digest';
    } else if (SECRET_HEAD_NOUN_TOKENS.has(tok)) {
      lastRole = 'secret';
    }
  }
  return lastRole === 'digest';
}

export function isHighEntropyHex64Secret(value: string, keyContext?: string): boolean {
  if (!HEX_64_RE.test(value)) return false;
  if (!/[0-9]/.test(value) || !/[a-fA-F]/.test(value)) return false;
  if (!keyContext || !HEX_64_SECRET_KEY_RE.test(keyContext) || isNonSecretKeyContext(keyContext)) {
    return false;
  }
  const lower = value.toLowerCase();
  if (KNOWN_COMMON_SHA256.has(lower)) return false;
  if (REPEATED_CHAR_RUN_RE.test(lower) || DUMMY_HEX_SUBSTR_RE.test(lower)) return false;
  if (
    lower.slice(0, 32) === lower.slice(32) ||
    lower.slice(0, 16) === lower.slice(16, 32) ||
    lower.slice(0, 8) === lower.slice(8, 16)
  ) {
    return false;
  }
  return computeShannonEntropy(lower) >= 3.4;
}

const LOCKFILE_BASENAMES = new Set([
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'bun.lock',
  'cargo.lock',
  'poetry.lock',
  'uv.lock',
  'gemfile.lock',
  'composer.lock'
]);
const SRI_INTEGRITY_LINE_RE = /(?:"integrity"\s*:\s*"|integrity\s*=\s*['"])sha(?:256|384|512)-/i;

const UUID_LIKE_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const SRI_OR_DATA_RE = /^(?:sha(?:256|384|512)-|data:|https?:\/\/|\/)/i;
const CAMEL_OR_KEBAB_WORDS_RE = /^[a-z]+(?:[-_][a-z]+){2,}$/;

function countCharClasses(val: string): number {
  let classes = 0;
  if (/[a-z]/.test(val)) classes++;
  if (/[A-Z]/.test(val)) classes++;
  if (/[0-9]/.test(val)) classes++;
  if (/[+/=_-]/.test(val)) classes++;
  return classes;
}

export function isHighEntropySecretCandidate(value: string, opts?: { keyContext?: string }): boolean {
  if (value.length < 20 || value.length > 128) return false;
  if (/\s/.test(value)) return false;
  if (UUID_LIKE_RE.test(value) || SRI_OR_DATA_RE.test(value) || CAMEL_OR_KEBAB_WORDS_RE.test(value)) {
    return false;
  }
  if (PLACEHOLDER_PAYLOAD_RE.test(value) || REPEATED_CHAR_RUN_RE.test(value) || TEMPLATE_SYNTAX_RE.test(value)) {
    return false;
  }
  if (/^(?:test|fake|mock|dummy|sample|demo|dev|local|fixture)/i.test(value)) {
    return false;
  }
  if (isHighEntropyHex64Secret(value, opts?.keyContext)) {
    return true;
  }
  if (countCharClasses(value) < 3) return false;
  return computeShannonEntropy(value) >= 4.2;
}

export type SecretLivenessStatus = 'ACTIVE' | 'REVOKED' | 'UNKNOWN';

export async function verifySecretLiveness(
  endpoint: NonNullable<SecretPattern['verifyEndpoint']>,
  secretValue: string,
  fetchFn: typeof fetch = fetch
): Promise<SecretLivenessStatus> {
  try {
    const signal = AbortSignal.timeout(4_000);
    let res: Response;
    if (endpoint === 'github') {
      res = await fetchFn('https://api.github.com/user', {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${secretValue}`,
          'User-Agent': 'ProdWeld-ArcVault-Verifier'
        },
        signal
      });
      if (res.status === 200) return 'ACTIVE';
      if (res.status === 401 || res.status === 403) return 'REVOKED';
      return 'UNKNOWN';
    }
    if (endpoint === 'stripe') {
      const basic = Buffer.from(`${secretValue}:`).toString('base64');
      res = await fetchFn('https://api.stripe.com/v1/balance', {
        method: 'GET',
        headers: { Authorization: `Basic ${basic}` },
        signal
      });
      if (res.status === 200) return 'ACTIVE';
      if (res.status === 401) return 'REVOKED';
      return 'UNKNOWN';
    }
    if (endpoint === 'slack') {
      res = await fetchFn('https://slack.com/api/auth.test', {
        method: 'POST',
        headers: { Authorization: `Bearer ${secretValue}` },
        signal
      });
      if (res.status === 200) {
        const body = (await res.json().catch(() => ({}))) as { ok?: boolean };
        return body.ok === true ? 'ACTIVE' : 'REVOKED';
      }
      return 'UNKNOWN';
    }
    if (endpoint === 'openai') {
      res = await fetchFn('https://api.openai.com/v1/models', {
        method: 'GET',
        headers: { Authorization: `Bearer ${secretValue}` },
        signal
      });
      if (res.status === 200) return 'ACTIVE';
      if (res.status === 401) return 'REVOKED';
      return 'UNKNOWN';
    }
    if (endpoint === 'anthropic') {
      res = await fetchFn('https://api.anthropic.com/v1/models', {
        method: 'GET',
        headers: { 'x-api-key': secretValue, 'anthropic-version': '2023-06-01' },
        signal
      });
      if (res.status === 200) return 'ACTIVE';
      if (res.status === 401) return 'REVOKED';
      return 'UNKNOWN';
    }
    if (endpoint === 'cloudflare') {
      res = await fetchFn('https://api.cloudflare.com/client/v4/user/tokens/verify', {
        method: 'GET',
        headers: { Authorization: `Bearer ${secretValue}` },
        signal
      });
      if (res.status === 200) {
        const body = (await res.json().catch(() => ({}))) as { success?: boolean };
        return body.success === true ? 'ACTIVE' : 'REVOKED';
      }
      if (res.status === 401 || res.status === 403) return 'REVOKED';
      return 'UNKNOWN';
    }
    return 'UNKNOWN';
  } catch {
    return 'UNKNOWN';
  }
}

const CLIENT_LEAK_REGEX =
  /\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC)_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|WEBHOOK_SECRET)[A-Z0-9_]*\b/;

const LOG_CALL_RE = /\b(?:console\.(?:log|info|debug|warn|error)|logger\.(?:log|info|debug|warn|error|trace))\s*\(/g;
const RAW_LOG_SECRET_RE =
  /\breq\.headers(?:\.authorization|\.cookie|\[['"](?:authorization|cookie)['"]\])|\bheaders\.get\s*\(\s*['"](?:authorization|cookie)['"]\s*\)|\bprocess\.env(?:\s*[,)}\];]|\.(?:[A-Z0-9_]*(?:SECRET|TOKEN|KEY|PASSWORD|PRIVATE)|DATABASE_URL)\b)|\b(?:accessToken|refreshToken|apiKey|clientSecret|privateKey|bearerToken|webhookSecret|password)\b/;
const LOG_SAFE_REDACT_RE =
  /\b(?:redact|mask|sanitize|Boolean\s*\(|typeof\s+)|\b(?:has|is)[A-Z]\w*|!!|\.length\b|\.slice\s*\(\s*0\s*,\s*[0-6]\b/;
const LOG_SAFE_TERNARY_PRESENCE_RE =
  /\?\s*(?:""|true|false|\d+)\s*:\s*(?:""|true|false|\d+)\s*$/;

function stripNonExpressionStrings(argsBody: string): string {
  // Replace single/double-quoted string literals and static template text while preserving ${...} expressions.
  let out = '';
  let i = 0;
  while (i < argsBody.length) {
    const ch = argsBody[i]!;
    if (ch === "'" || ch === '"') {
      const q = ch;
      out += '""';
      i++;
      while (i < argsBody.length) {
        if (argsBody[i] === '\\') {
          i += 2;
          continue;
        }
        if (argsBody[i] === q) {
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    if (ch === '`') {
      i++;
      while (i < argsBody.length) {
        if (argsBody[i] === '\\') {
          i += 2;
          continue;
        }
        if (argsBody[i] === '`') {
          i++;
          break;
        }
        if (argsBody[i] === '$' && argsBody[i + 1] === '{') {
          i += 2;
          out += ' (';
          let depth = 1;
          while (i < argsBody.length && depth > 0) {
            const c = argsBody[i]!;
            if (c === '{') depth++;
            else if (c === '}') {
              depth--;
              if (depth === 0) {
                i++;
                break;
              }
            }
            out += c;
            i++;
          }
          out += ') ';
          continue;
        }
        i++;
      }
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

function extractLogArgs(source: string, openParenIdx: number): string {
  const limit = Math.min(source.length, openParenIdx + 360);
  let depth = 0;
  let quote: string | null = null;
  for (let i = openParenIdx; i < limit; i++) {
    const ch = source[i]!;
    if (quote) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) return source.slice(openParenIdx, i + 1);
    }
  }
  return source.slice(openParenIdx, limit);
}

function isScriptOrDocHelper(relPath: string): boolean {
  const norm = relPath.replace(/\\/g, '/');
  return /(?:^|\/)(?:docs|launch-kit|__tests__|fixtures)\//.test(norm);
}

const DB_URI_REGEX =
  /\b(postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis):\/\/([^:\s'"`/]*):([^\s'"`@/]+)@([^\s'"`/?#]+)/gi;

const LOCALHOST_PLACEHOLDER_PASSWORDS = new Set([
  'password',
  'pass',
  'pwd',
  'postgres',
  'mysql',
  'redis',
  'mongo',
  'admin',
  'root',
  'test',
  'dev',
  'local',
  'changeme',
  'replace_me',
  'example',
  '1234',
  '123456',
  'xxx'
]);

const TEMPLATE_SYNTAX_RE = /\$\{|\{\{|<[^>]+>|\[[^\]]+\]|process\.env/i;
const GLOBAL_PLACEHOLDER_PASS_RE =
  /^(?:<[^>]+>|\[[^\]]+\]|your[-_]?(?:db[-_]?)?password(?:[-_]?here)?|replace[-_]?me(?:[-_]?now)?|changeme|change[-_]?me|placeholder|example(?:[-_]?password)?)$/i;

const TEXT_SCAN_EXTS = new Set([
  '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.json', '.env', '.yaml', '.yml', '.toml', '.sql', '.html', '.txt'
]);

function isLockfilePath(relPath: string): boolean {
  const base = path.posix.basename(relPath.replace(/\\/g, '/')).toLowerCase();
  return (
    LOCKFILE_BASENAMES.has(base) ||
    base === 'npm-shrinkwrap.json' ||
    base === 'pnpm-lock.yml' ||
    base.endsWith('.lock')
  );
}

function isExampleOrTemplateFile(relPath: string): boolean {
  const base = path.posix.basename(relPath).toLowerCase();
  return (
    base === '.env.example' ||
    base === '.env.sample' ||
    base === '.env.template' ||
    /\.(?:example|sample|template)(?:\.[^.]+)?$/i.test(base) ||
    /\.(?:example|sample|template)\./i.test(base)
  );
}

function isTestOrAuditorFile(relPath: string): boolean {
  const lower = relPath.toLowerCase();
  return /\.(?:test|spec)\.(?:ts|tsx|js|jsx|mjs|cjs)$/i.test(lower) || lower.endsWith('.auditor.ts');
}

function isCommittedEnvFile(relPath: string): boolean {
  if (isExampleOrTemplateFile(relPath)) return false;
  const base = path.posix.basename(relPath);
  return base === '.env' || base.startsWith('.env.');
}

const TEST_ENV_FILENAME_RE = /^\.env\.test$/i;
const SAFE_TEST_ENV_LOCAL_URL_RE = /^https?:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?::\d+)?(?:\/.*)?$/i;
const SAFE_TEST_ENV_PLACEHOLDER_RE =
  /^(?:|test|mock|dummy|fake|local|dev|development|example|placeholder|changeme|replace[_-]?me|true|false|\d+|your[_-]?[a-z0-9_-]+)$/i;

function isSafePlaceholderTestEnv(relPath: string, text: string): boolean {
  const base = path.posix.basename(relPath);
  if (!TEST_ENV_FILENAME_RE.test(base)) return false;
  const lines = text.split(/\r?\n/);
  let entryCount = 0;
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eqIdx = line.indexOf('=');
    if (eqIdx <= 0) return false;
    entryCount++;
    const key = line.slice(0, eqIdx).trim().replace(/^export\s+/, '');
    const val = line.slice(eqIdx + 1).trim().replace(/^(['"])(.*)\1$/, '$2').trim();
    if (!key) return false;
    // Reject any embedded secret pattern, DB URI with non-placeholder creds, or high-entropy literal
    if (SECRET_PATTERNS.some((pat) => pat.regex.test(val))) return false;
    if (isHighEntropySecretCandidate(val, { keyContext: key })) return false;
    const dbMatch = new RegExp(DB_URI_REGEX.source, 'i').exec(val);
    if (dbMatch && !isPlaceholderDbCredential(dbMatch[2] ?? '', dbMatch[3] ?? '', dbMatch[4] ?? '')) {
      return false;
    }
    const isSelfRefPlaceholder = val.toUpperCase() === key.toUpperCase();
    const isLocalUrl = SAFE_TEST_ENV_LOCAL_URL_RE.test(val);
    const isPlaceholder = SAFE_TEST_ENV_PLACEHOLDER_RE.test(val);
    const isLocalDbPlaceholder = Boolean(dbMatch);
    if (!isSelfRefPlaceholder && !isLocalUrl && !isPlaceholder && !isLocalDbPlaceholder) {
      return false;
    }
  }
  return entryCount > 0;
}

function isPlaceholderDbCredential(user: string, pass: string, host: string): boolean {
  if (!pass || pass.trim() === '') return true;
  if (TEMPLATE_SYNTAX_RE.test(user) || TEMPLATE_SYNTAX_RE.test(pass) || TEMPLATE_SYNTAX_RE.test(host)) {
    return true;
  }
  if (GLOBAL_PLACEHOLDER_PASS_RE.test(pass)) {
    return true;
  }
  const hostname = host.replace(/:\d+$/, '').replace(/^\[|\]$/g, '').toLowerCase();
  if (hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '0.0.0.0' || hostname === '::1') {
    if (LOCALHOST_PLACEHOLDER_PASSWORDS.has(pass.toLowerCase())) {
      return true;
    }
  }
  return false;
}

const PLACEHOLDER_PAYLOAD_RE =
  /example|placeholder|replace[_-]?me|changeme|your[_-]?api[_-]?key|your[_-]?secret/i;
const REPEATED_CHAR_RUN_RE = /([A-Za-z0-9])\1{9,}/;

function toPosix(p: string): string {
  return p.replaceAll('\\', '/');
}

function defaultRunGitLog(repoRoot: string, maxCommits = DEFAULT_GIT_LOG_MAX_COMMITS): Promise<GitHistoryExecResult> {
  if (Number.isFinite(maxCommits) && maxCommits <= 0) {
    return Promise.resolve({ exitCode: 0, stdout: '', stderr: '' });
  }
  return new Promise((resolve) => {
    execFile(
      'git',
      buildGitLogArgs(maxCommits),
      {
        cwd: repoRoot,
        timeout: GIT_LOG_TIMEOUT_MS,
        maxBuffer: GIT_LOG_MAX_BUFFER,
        windowsHide: true
      },
      (err, stdout, stderr) => {
        const execErr = err as (NodeJS.ErrnoException & { killed?: boolean; code?: string | number }) | null;
        const exitCode = execErr
          ? typeof execErr.code === 'number'
            ? execErr.code
            : null
          : 0;
        resolve({
          exitCode,
          stdout: typeof stdout === 'string' ? stdout : String(stdout ?? ''),
          stderr: typeof stderr === 'string' ? stderr : String(stderr ?? ''),
          ...(execErr
            ? {
                error: {
                  message: execErr.message,
                  ...(execErr.code !== undefined ? { code: execErr.code } : {}),
                  ...(execErr.killed !== undefined ? { killed: execErr.killed } : {})
                }
              }
            : {})
        });
      }
    );
  });
}

function findLineNumber(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

function redactSecretSnippet(secret: string): string {
  return secret.slice(0, 12) + '...[REDACTED]';
}

function redactDbUri(scheme: string, user: string, host: string): string {
  return `${scheme}://${user ? `${user}:` : ':'}***@${host}...[REDACTED]`;
}

const VENDORED_PKG_MANAGER_RE = /(?:^|\/)\.yarn\/(?:releases|plugins|cache)\/|(?:^|\/)\.pnp\.(?:[cm]?js|data\.json)$/i;
const DOC_MD_PATH_RE = /\.mdx?$/i;
const LOCALHOST_DB_HOST_RE = /^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?::\d+)?$/i;
const SEQUENTIAL_TEST_DUMMY_RE = /(?:1234567890|0123456789|abcdef0123|1234567890abcdef)/i;

function shouldIgnoreHistoryPath(
  relPath: string,
  ignoreDirs: readonly string[],
  ignoreFiles: readonly string[]
): boolean {
  if (!relPath || relPath === '..' || relPath.startsWith('../') || path.posix.isAbsolute(relPath)) {
    return true;
  }
  if (
    isExampleOrTemplateFile(relPath) ||
    isTestOrAuditorFile(relPath) ||
    isLockfilePath(relPath) ||
    VENDORED_PKG_MANAGER_RE.test(relPath)
  ) {
    return true;
  }

  const normalizedIgnoreFiles = new Set(
    ignoreFiles.map((f) => toPosix(f).replace(/^(?:\.\/)+/, '').replace(/^\/+/, ''))
  );
  if (normalizedIgnoreFiles.has(relPath)) {
    return true;
  }

  const relDir = path.posix.dirname(relPath);
  if (relDir === '.' || relDir === '') {
    return false;
  }

  const segments = relDir.split('/');
  for (const ig of ignoreDirs) {
    const cleanIg = toPosix(ig).replace(/^\/+|\/+$/g, '');
    if (!cleanIg) continue;
    if (cleanIg.includes('/')) {
      if (relDir === cleanIg || relDir.startsWith(`${cleanIg}/`)) {
        return true;
      }
    } else if (segments.includes(cleanIg)) {
      return true;
    }
  }

  return false;
}

function unquoteGitPath(quoted: string): string {
  const inner = quoted.slice(1, -1);
  const bytes: number[] = [];

  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i]!;
    if (ch !== '\\') {
      const encoded = Buffer.from(ch, 'utf8');
      for (const b of encoded) bytes.push(b);
      continue;
    }
    const next = inner[i + 1];
    if (next === undefined) break;
    i++;
    if (next >= '0' && next <= '7' && /^[0-7]{3}/.test(inner.slice(i, i + 3))) {
      bytes.push(parseInt(inner.slice(i, i + 3), 8));
      i += 2;
      continue;
    }
    switch (next) {
      case 'a':
        bytes.push(7);
        break;
      case 'b':
        bytes.push(8);
        break;
      case 'f':
        bytes.push(12);
        break;
      case 'n':
        bytes.push(10);
        break;
      case 'r':
        bytes.push(13);
        break;
      case 't':
        bytes.push(9);
        break;
      case 'v':
        bytes.push(11);
        break;
      case '\\':
        bytes.push(92);
        break;
      case '"':
        bytes.push(34);
        break;
      default: {
        const encoded = Buffer.from(next, 'utf8');
        for (const b of encoded) bytes.push(b);
        break;
      }
    }
  }

  return Buffer.from(bytes).toString('utf8');
}

function parseDiffTargetPath(line: string): string {
  const clean = line.replace(/\r$/, '');
  if (!clean.startsWith('+++ ')) return '';
  let raw = clean.slice(4).replace(/\t.*$/, '');
  if (raw === '/dev/null') return '';

  if (raw.startsWith('"') && raw.endsWith('"') && raw.length >= 2) {
    raw = unquoteGitPath(raw);
    if (raw === '/dev/null') return '';
  }

  if (raw.startsWith('b/')) {
    raw = raw.slice(2);
  }

  return toPosix(raw).replace(/^(?:\.\/)+/, '').replace(/^\/+/, '');
}

const AWS_EXAMPLE_ACCESS_KEY = `${'AKIA'}IOSFODNN7EXAMPLE`;

function isPlaceholderSecretMatch(matched: string, addedLine: string, matchIndex: number, isPrivateKeyBlock: boolean): boolean {
  if (matched === AWS_EXAMPLE_ACCESS_KEY) return true;
  if (TEMPLATE_SYNTAX_RE.test(matched)) return true;

  const before = addedLine.slice(0, matchIndex);
  const after = addedLine.slice(matchIndex + matched.length);
  if (
    (before.endsWith('<') && after.startsWith('>')) ||
    (before.endsWith('${') && after.startsWith('}')) ||
    (before.endsWith('{{') && after.startsWith('}}'))
  ) {
    return true;
  }

  if (PLACEHOLDER_PAYLOAD_RE.test(matched) || REPEATED_CHAR_RUN_RE.test(matched)) {
    return true;
  }

  if (isPrivateKeyBlock && PLACEHOLDER_PAYLOAD_RE.test(addedLine)) {
    return true;
  }

  return false;
}

function scanGitHistoryDiff(
  stdout: string,
  ignoreDirs: readonly string[],
  ignoreFiles: readonly string[],
  onSecret?: (findingId: string, rawSecret: string) => void
): AuditFinding[] {
  const findings: AuditFinding[] = [];
  const seenKeys = new Set<string>();

  let currentCommit = 'unknown';
  let currentFile = '';
  let skipCurrentFile = true;
  let inHunk = false;

  const lines = stdout.split('\n');
  for (const rawLine of lines) {
    const line = rawLine.replace(/\r$/, '');

    const commitMatch = /^commit ([0-9a-f]{7,40})\b/i.exec(line);
    if (commitMatch) {
      currentCommit = commitMatch[1]!.slice(0, 8);
      currentFile = '';
      skipCurrentFile = true;
      inHunk = false;
      continue;
    }

    if (line.startsWith('diff --git ')) {
      currentFile = '';
      skipCurrentFile = true;
      inHunk = false;
      continue;
    }

    if (line.startsWith('@@ ')) {
      inHunk = true;
      continue;
    }

    if (!inHunk && line.startsWith('+++ ')) {
      currentFile = parseDiffTargetPath(line);
      skipCurrentFile = !currentFile || shouldIgnoreHistoryPath(currentFile, ignoreDirs, ignoreFiles);
      continue;
    }

    if (skipCurrentFile || !currentFile) continue;
    if (!line.startsWith('+') || line.startsWith('+++')) continue;

    const addedLine = line.slice(1);
    if (!addedLine.trim()) continue;

    const historyCandidates =
      MASTER_SECRET_PREFIX_RE === null || MASTER_SECRET_PREFIX_RE.test(addedLine)
        ? COMPILED_SECRET_PATTERNS
        : NON_MASTER_SECRET_PATTERNS;

    for (const entry of historyCandidates) {
      if (
        entry.requiredAnyOf !== null &&
        !entry.requiredAnyOf.some((lit) => addedLine.includes(lit))
      ) {
        continue;
      }
      const pat = entry.pattern;
      const globalRegex = new RegExp(
        pat.regex.source,
        pat.regex.flags.includes('g') ? pat.regex.flags : `${pat.regex.flags}g`
      );
      const isPrivateKey = pat.name === 'Private Key Block';
      for (const match of addedLine.matchAll(globalRegex)) {
        const matched = match[0];
        const matchIndex = match.index ?? 0;
        if (isPlaceholderSecretMatch(matched, addedLine, matchIndex, isPrivateKey)) {
          continue;
        }
        const redactedSnippet = redactSecretSnippet(matched);
        const dedupKey = `${currentCommit}::${currentFile}::${pat.name}::${redactedSnippet}`;
        if (seenKeys.has(dedupKey)) continue;
        seenKeys.add(dedupKey);

        const patSlug = pat.name.toLowerCase().replace(/[^a-z0-9]+/g, '-');
        const historyFindingId = `secrets-history-${currentCommit}-${patSlug}-${currentFile}-${seenKeys.size}`;
        onSecret?.(historyFindingId, matched);
        findings.push({
          id: historyFindingId,
          auditorId: 'secrets',
          bugClass: 'git-history-secret',
          severity: 'P0',
          title: `Historical ${pat.name} found in git commit ${currentCommit}`,
          detail: `A high-confidence "${pat.name}" pattern was committed in git history for "${currentFile}" (commit ${currentCommit}). Even if deleted in a later commit, secrets in git history remain exposed to anyone with repository access.`,
          evidence: `commit ${currentCommit} | ${redactedSnippet}`,
          filePath: currentFile,
          line: 1,
          recommendation: `${pat.recommendation} Also purge the secret from git history (e.g. git filter-repo) if the repository has been pushed or shared.`
        });
      }
    }

    for (const match of addedLine.matchAll(DB_URI_REGEX)) {
      const [, scheme, user, pass, host] = match;
      if (!scheme || pass === undefined || !host) continue;
      if (
        isPlaceholderDbCredential(user ?? '', pass, host) ||
        (DOC_MD_PATH_RE.test(currentFile) && LOCALHOST_DB_HOST_RE.test(host)) ||
        PLACEHOLDER_PAYLOAD_RE.test(pass) ||
        REPEATED_CHAR_RUN_RE.test(pass)
      ) {
        continue;
      }
      const redactedUri = redactDbUri(scheme, user ?? '', host);
      const dedupKey = `${currentCommit}::${currentFile}::db-uri::${redactedUri}`;
      if (seenKeys.has(dedupKey)) continue;
      seenKeys.add(dedupKey);

      const historyDbFindingId = `secrets-history-${currentCommit}-db-uri-${currentFile}-${seenKeys.size}`;
      onSecret?.(historyDbFindingId, pass);
      onSecret?.(historyDbFindingId, match[0]);
      findings.push({
        id: historyDbFindingId,
        auditorId: 'secrets',
        bugClass: 'git-history-secret',
        severity: 'P0',
        title: `Historical embedded ${scheme.toUpperCase()} credentials found in git commit ${currentCommit}`,
        detail: `A ${scheme} connection string with embedded credentials was committed in git history for "${currentFile}" (commit ${currentCommit}).`,
        evidence: `commit ${currentCommit} | ${redactedUri}`,
        filePath: currentFile,
        line: 1,
        recommendation: 'Rotate the database password immediately, move credentials to server environment variables, and rewrite git history if the repo was shared.'
      });
    }
  }

  return findings;
}

const ENV_GITIGNORE_TIMEOUT_MS = 3_000;

function matchGitignorePattern(relPath: string, pattern: string): boolean {
  const normPath = toPosix(relPath).replace(/^\.\//, '');
  const baseName = path.posix.basename(normPath);
  let p = pattern.trim();
  if (!p || p.startsWith('#')) return false;
  p = p.replace(/\\/g, '/').replace(/\/+$/, '');
  const anchored = p.startsWith('/');
  if (anchored) p = p.slice(1);
  if (p.includes('/')) {
    const escaped = p
      .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
      .replace(/\*/g, '[^/]*');
    const re = new RegExp(`^${anchored ? '' : '(?:.*/)?'}${escaped}$`, 'i');
    return re.test(normPath);
  }
  const escaped = p
    .replace(/[.+?^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '[^/]*');
  const re = new RegExp(`^${escaped}$`, 'i');
  return re.test(baseName) || (anchored && re.test(normPath));
}

function isIgnoredByRootGitignore(repoRoot: string, relPath: string): { hasGitignore: boolean; ignored: boolean } {
  const giPath = path.join(repoRoot, '.gitignore');
  if (!fs.existsSync(giPath)) {
    return { hasGitignore: false, ignored: false };
  }
  try {
    const raw = fs.readFileSync(giPath, 'utf8');
    let ignored = false;
    for (const rawLine of raw.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      if (line.startsWith('!')) {
        if (matchGitignorePattern(relPath, line.slice(1))) {
          ignored = false;
        }
      } else if (matchGitignorePattern(relPath, line)) {
        ignored = true;
      }
    }
    return { hasGitignore: true, ignored };
  } catch {
    return { hasGitignore: false, ignored: false };
  }
}

function getTrackedEnvFilesAsync(repoRoot: string): Promise<Set<string> | null> {
  if (!fs.existsSync(path.join(repoRoot, '.git'))) {
    return Promise.resolve(null);
  }
  return new Promise<Set<string> | null>((resolve) => {
    try {
      execFile(
        'git',
        ['ls-files', '-z', '--', '*.env*', '.env*'],
        {
          cwd: repoRoot,
          encoding: 'utf8',
          timeout: ENV_GITIGNORE_TIMEOUT_MS,
          windowsHide: true
        },
        (err, stdout) => {
          if (err) {
            resolve(null);
            return;
          }
          const tracked = new Set<string>();
          for (const entry of (stdout ?? '').split('\0')) {
            const clean = toPosix(entry).replace(/^\.\//, '').trim();
            if (clean) tracked.add(clean);
          }
          resolve(tracked);
        }
      );
    } catch {
      resolve(null);
    }
  });
}

function recordEnvLineSecrets(
  findingId: string,
  envText: string,
  recordRawSecret: (findingId: string, rawSecret: string | undefined) => void
): void {
  for (const rawLine of envText.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eqIdx = line.indexOf('=');
    if (eqIdx <= 0) continue;
    let val = line.slice(eqIdx + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1).trim();
    }
    if (val.length <= 12) continue;
    if (PLACEHOLDER_PAYLOAD_RE.test(val) || TEMPLATE_SYNTAX_RE.test(val) || REPEATED_CHAR_RUN_RE.test(val)) {
      continue;
    }
    recordRawSecret(findingId, val);
  }
}

export function createSecretsAuditor(deps?: {
  runGitLog?: GitHistoryRunner;
  fetchFn?: typeof fetch;
}): ProdWeldRepoAuditor {
  const runGitLog = deps?.runGitLog ?? defaultRunGitLog;
  const fetchFn = deps?.fetchFn ?? fetch;

  return {
    id: 'secrets',
    scope: 'repo',
    tier: 'fast',
    displayName: 'ArcVault — Secrets & Env Leak Scanner',
    description:
      'Detects committed .env files, 100+ provider API/cloud/private keys, high-entropy secret assignments, client-exposed server secrets, and live secrets lingering in git history.',
    bugClasses: ['secret-exposure', 'committed-env', 'client-bundle-secret-leak', 'git-history-secret', 'log-secret-leakage'],
    async run(ctx) {
      const findings: AuditFinding[] = [];
      let checksEvaluated = 0;
      const shouldVerifyLive = Boolean(ctx.verifySecrets);
      const pendingVerifications: Array<{
        finding: AuditFinding;
        endpoint: NonNullable<SecretPattern['verifyEndpoint']>;
        rawSecret: string;
      }> = [];

      const recordRawSecret = (findingId: string, rawSecret: string | undefined): void => {
        if (!ctx.recordEphemeralSecret || !rawSecret) return;
        const trimmed = rawSecret.trim();
        if (trimmed.length > 12) {
          ctx.recordEphemeralSecret(findingId, trimmed);
        }
      };

      const maxCommits =
        ctx.gitHistoryLimit !== undefined && Number.isFinite(ctx.gitHistoryLimit) && ctx.gitHistoryLimit >= 0
          ? Math.floor(ctx.gitHistoryLimit)
          : DEFAULT_GIT_LOG_MAX_COMMITS;
      const hasGitDir = Boolean(ctx.repoRoot && fs.existsSync(path.join(ctx.repoRoot, '.git')));
      const shouldScanGitHistory =
        !ctx.skipGitHistory && maxCommits > 0 && hasGitDir;

      // Overlap async git ls-files + git log I/O with production file scanning (results appended deterministically)
      const gitLogPromise: Promise<GitHistoryExecResult | null> = shouldScanGitHistory
        ? runGitLog(ctx.repoRoot, maxCommits).catch(() => null)
        : Promise.resolve(null);
      const trackedEnvFiles = hasGitDir ? await getTrackedEnvFilesAsync(ctx.repoRoot) : null;
      const rootGitignoreCheckCache = new Map<string, { hasGitignore: boolean; ignored: boolean }>();
      const checkGitignore = (relPath: string) => {
        const cached = rootGitignoreCheckCache.get(relPath);
        if (cached) return cached;
        const res = ctx.repoRoot
          ? isIgnoredByRootGitignore(ctx.repoRoot, relPath)
          : { hasGitignore: false, ignored: false };
        rootGitignoreCheckCache.set(relPath, res);
        return res;
      };

      for (const file of getProductionFiles(ctx)) {
        checksEvaluated++;
        const base = path.posix.basename(file.relPath);
        const ext = path.posix.extname(file.relPath).toLowerCase();

        if (isCommittedEnvFile(file.relPath)) {
          const envText = file.readText();
          if (!isSafePlaceholderTestEnv(file.relPath, envText)) {
            const normEnvPath = toPosix(file.relPath).replace(/^\.\//, '');
            const gi = checkGitignore(normEnvPath);
            const fileExistsOnDisk =
              Boolean(ctx.repoRoot) && fs.existsSync(path.join(ctx.repoRoot, normEnvPath));
            if (trackedEnvFiles !== null && fileExistsOnDisk) {
              // Inside a Git repo: only flag .env files actually tracked by Git.
              if (!trackedEnvFiles.has(normEnvPath)) {
                continue;
              }
            } else if (gi.ignored && fileExistsOnDisk) {
              // Non-Git directory (or unreadable Git index) whose .gitignore already excludes this file.
              continue;
            }
            const isNonGitWithGitignore = !hasGitDir && gi.hasGitignore && fileExistsOnDisk;
            const envFindingId = `secrets-env-${file.relPath}`;
            recordEnvLineSecrets(envFindingId, envText, recordRawSecret);
            findings.push({
              id: envFindingId,
              auditorId: 'secrets',
              bugClass: 'committed-env',
              severity: isNonGitWithGitignore ? 'P1' : 'P0',
              title: isNonGitWithGitignore
                ? `Local environment file not excluded by .gitignore: ${file.relPath}`
                : `Committed environment file: ${file.relPath}`,
              detail: isNonGitWithGitignore
                ? 'This folder is not a Git repository, but this environment file is not excluded by .gitignore and could be committed if initialized.'
                : 'Environment files often contain live database passwords, payment secrets, and third-party API keys.',
              evidence: isNonGitWithGitignore
                ? `File "${file.relPath}" exists in non-Git directory and is not ignored by .gitignore`
                : `File "${file.relPath}" exists in repository`,
              filePath: file.relPath,
              recommendation: isNonGitWithGitignore
                ? 'Add ".env*" (except .env.example) to .gitignore before initializing Git or sharing this directory.'
                : 'Delete the file from git history, rotate contained secrets, add ".env*" (except .env.example) to .gitignore.'
            });
          }
        }

        if (isLockfilePath(file.relPath)) continue;

        const shouldScanContent = TEXT_SCAN_EXTS.has(ext) || isCommittedEnvFile(file.relPath) || base === '.env';
        if (!shouldScanContent) continue;

        const text = file.readText();
        if (!text) continue;

        const matchedLines = new Set<number>();
        if (!file.relPath.endsWith('secretPatterns.ts')) {
          let textLines: string[] | null = null;
          const patternHits = findMatchingSecretPatterns(text);
          for (const { pattern: pat, match } of patternHits) {
            if (!textLines) textLines = text.split(/\r?\n/);
            const line = findLineNumber(text, match.index);
            const matchedLineText = textLines[line - 1] ?? '';
            if (SRI_INTEGRITY_LINE_RE.test(matchedLineText)) continue;
            matchedLines.add(line);
            const snippet = redactSecretSnippet(match[0]);
            const finding: AuditFinding = {
              id: `secrets-${pat.id}-${file.relPath}-${line}`,
              auditorId: 'secrets',
              bugClass: 'secret-exposure',
              severity: pat.severity,
              title: `${pat.name} detected`,
              detail: `A pattern matching "${pat.name}" (${pat.provider}) was found in "${file.relPath}".`,
              evidence: `${snippet} (line ${line})`,
              filePath: file.relPath,
              line,
              recommendation: pat.recommendation
            };
            recordRawSecret(finding.id, match[0]);
            findings.push(finding);
            if (shouldVerifyLive && pat.verifyEndpoint && pendingVerifications.length < 10) {
              pendingVerifications.push({
                finding,
                endpoint: pat.verifyEndpoint,
                rawSecret: match[0]
              });
            }
          }
        }

        // High-entropy secret assignment detector (with strict placeholder/test/FP guards)
        if (
          !isExampleOrTemplateFile(file.relPath) &&
          !isTestOrAuditorFile(file.relPath) &&
          !isScriptOrDocHelper(file.relPath) &&
          !file.relPath.endsWith('secretPatterns.ts')
        ) {
          const scanText = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i.test(ext)
            ? getStrippedCode(file)
            : text;
          const recordHighEntropyMatch = (keyName: string, val: string, matchIndex: number): void => {
            if (isNonSecretKeyContext(keyName)) return;
            if (!isHighEntropySecretCandidate(val, { keyContext: keyName })) return;
            if (/^sk_test_/i.test(val) && SEQUENTIAL_TEST_DUMMY_RE.test(val)) return;
            const line = findLineNumber(text, matchIndex);
            if (matchedLines.has(line)) return;
            matchedLines.add(line);
            const entropy = computeShannonEntropy(val).toFixed(2);
            const highEntropyFindingId = `secrets-high-entropy-${file.relPath}-${line}`;
            recordRawSecret(highEntropyFindingId, val);
            findings.push({
              id: highEntropyFindingId,
              auditorId: 'secrets',
              bugClass: 'secret-exposure',
              severity: 'P1',
              title: `High-entropy secret literal assigned to ${keyName}`,
              detail: `A high-entropy string (${entropy} bits/char, ${val.length} chars) is hardcoded in "${keyName}" inside "${file.relPath}".`,
              evidence: `${keyName}=${redactSecretSnippet(val)} (entropy ${entropy}, line ${line})`,
              filePath: file.relPath,
              line,
              recommendation:
                'Move this credential out of source code into server runtime environment variables and rotate it if it was ever committed.'
            });
          };

          HIGH_ENTROPY_ASSIGNMENT_RE.lastIndex = 0;
          let hm: RegExpExecArray | null;
          while ((hm = HIGH_ENTROPY_ASSIGNMENT_RE.exec(scanText)) !== null) {
            recordHighEntropyMatch(hm[1] ?? 'SECRET', hm[3] ?? '', hm.index);
          }

          if (ext === '.yaml' || ext === '.yml' || ext === '.env' || isCommittedEnvFile(file.relPath) || base === '.env') {
            UNQUOTED_CONFIG_ASSIGNMENT_RE.lastIndex = 0;
            let um: RegExpExecArray | null;
            while ((um = UNQUOTED_CONFIG_ASSIGNMENT_RE.exec(scanText)) !== null) {
              recordHighEntropyMatch(um[2] ?? 'SECRET', um[3] ?? '', um.index);
            }
          }
        }

        if (
          text.includes('://') &&
          !isExampleOrTemplateFile(file.relPath) &&
          !isTestOrAuditorFile(file.relPath)
        ) {
          for (const match of text.matchAll(DB_URI_REGEX)) {
            const [, scheme, user, pass, host] = match;
            if (!scheme || pass === undefined || !host) continue;
            if (isPlaceholderDbCredential(user ?? '', pass, host)) continue;
            const index = match.index ?? 0;
            const line = findLineNumber(text, index);
            const redactedUri = redactDbUri(scheme, user ?? '', host);
            const dbUriFindingId = `secrets-db-uri-${file.relPath}-${line}-${index}`;
            recordRawSecret(dbUriFindingId, pass);
            recordRawSecret(dbUriFindingId, match[0]);
            findings.push({
              id: dbUriFindingId,
              auditorId: 'secrets',
              bugClass: 'secret-exposure',
              severity: 'P0',
              title: `Embedded database credentials in ${scheme.toUpperCase()} connection string`,
              detail: `A ${scheme} connection string with embedded credentials was found in "${file.relPath}".`,
              evidence: `${redactedUri} (line ${line})`,
              filePath: file.relPath,
              line,
              recommendation: 'Move database credentials into server-side environment variables and keep only sanitized placeholders in repository files.'
            });
          }
        }

        const clientLeak =
          text.includes('_PUBLIC_') || text.includes('VITE_') || text.includes('REACT_APP_')
            ? CLIENT_LEAK_REGEX.exec(text)
            : null;
        if (clientLeak && !isTestOrAuditorFile(file.relPath) && !isExampleOrTemplateFile(file.relPath)) {
          const line = findLineNumber(text, clientLeak.index);
          const clientLeakFindingId = `secrets-client-env-${file.relPath}-${line}`;
          const lineStart = text.lastIndexOf('\n', clientLeak.index) + 1;
          const lineEndIdx = text.indexOf('\n', clientLeak.index);
          const matchedLine = text.slice(lineStart, lineEndIdx === -1 ? text.length : lineEndIdx);
          const literalAssign = /[:=]\s*(['"`])([^'"`]{13,128})\1|[:=]\s*([A-Za-z0-9._+/=-]{13,128})(?:\s|$|#)/.exec(
            matchedLine.slice(Math.max(0, clientLeak.index - lineStart + clientLeak[0].length))
          );
          const rawClientVal = literalAssign?.[2] ?? literalAssign?.[3];
          if (rawClientVal && !PLACEHOLDER_PAYLOAD_RE.test(rawClientVal)) {
            recordRawSecret(clientLeakFindingId, rawClientVal);
          }
          findings.push({
            id: clientLeakFindingId,
            auditorId: 'secrets',
            bugClass: 'client-bundle-secret-leak',
            severity: 'P0',
            title: `Client-exposed secret env variable: ${clientLeak[0]}`,
            detail: 'NEXT_PUBLIC_, VITE_, REACT_APP_, and EXPO_PUBLIC_ variables are embedded directly into public browser JavaScript bundles.',
            evidence: `${clientLeak[0]} (line ${line})`,
            filePath: file.relPath,
            line,
            recommendation: 'Rename the variable without a client prefix and access it strictly inside server-side API routes.'
          });
        }

        // Log secret leakage check (CWE-532): raw auth headers, process.env secrets, or secret variables in logger calls
        if (
          /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i.test(ext) &&
          !isTestOrAuditorFile(file.relPath) &&
          !isExampleOrTemplateFile(file.relPath) &&
          !isScriptOrDocHelper(file.relPath)
        ) {
          const stripped = getStrippedCode(file);
          LOG_CALL_RE.lastIndex = 0;
          let lm: RegExpExecArray | null;
          while ((lm = LOG_CALL_RE.exec(stripped)) !== null) {
            const parenIdx = lm.index + lm[0].length - 1;
            const argsText = extractLogArgs(stripped, parenIdx);
            const secretArg = RAW_LOG_SECRET_RE.exec(argsText);
            if (!secretArg) continue;
            const trimmedArgs = stripNonExpressionStrings(argsText.slice(1, -1));
            const rawLogRe = new RegExp(RAW_LOG_SECRET_RE.source, 'g');
            let trimmedSecretMatch: RegExpExecArray | null;
            let foundUnsafe = false;
            while ((trimmedSecretMatch = rawLogRe.exec(trimmedArgs)) !== null) {
              // Check safe redaction strictly within the matched secret argument segment (bounded by commas/semicolons).
              const mStart = trimmedSecretMatch.index;
              const mEnd = mStart + trimmedSecretMatch[0].length;
              const segStart = Math.max(0, trimmedArgs.lastIndexOf(',', mStart - 1) + 1);
              const nextComma = trimmedArgs.indexOf(',', mEnd);
              const segEnd = nextComma === -1 ? trimmedArgs.length : nextComma;
              const localExpr = trimmedArgs.slice(segStart, segEnd);
              if (LOG_SAFE_REDACT_RE.test(localExpr) || LOG_SAFE_TERNARY_PRESENCE_RE.test(localExpr.trim())) continue;
              foundUnsafe = true;
              break;
            }
            if (!foundUnsafe) continue;
            const line = findLineNumber(text, lm.index);
            const logFindingId = `secrets-log-leak-${file.relPath}-${line}`;
            const rawLogArgs = extractLogArgs(text, parenIdx);
            for (const litMatch of rawLogArgs.matchAll(/(['"`])([^'"`\r\n]{13,128})\1/g)) {
              const rawLit = litMatch[2]?.trim();
              if (
                rawLit &&
                !/\s/.test(rawLit) &&
                !PLACEHOLDER_PAYLOAD_RE.test(rawLit) &&
                !TEMPLATE_SYNTAX_RE.test(rawLit)
              ) {
                recordRawSecret(logFindingId, rawLit);
              }
            }
            findings.push({
              id: logFindingId,
              auditorId: 'secrets',
              bugClass: 'log-secret-leakage',
              severity: 'P1',
              title: `Raw secret or auth header logged in ${file.relPath}`,
              detail:
                'Logging raw authorization headers, cookies, process.env secrets, or token variables leaks sensitive credentials into centralized logs and CI output.',
              evidence: `${lm[0]}${secretArg[0]}...) (line ${line})`,
              filePath: file.relPath,
              line,
              recommendation:
                'Redact or omit credentials before logging (e.g., log only Boolean(token) or a safe prefix/hash via a redaction helper).'
            });
            break;
          }
        }
      }

      if (pendingVerifications.length > 0) {
        await Promise.all(
          pendingVerifications.map(async ({ finding, endpoint, rawSecret }) => {
            const status = await verifySecretLiveness(endpoint, rawSecret, fetchFn);
            if (status === 'ACTIVE') {
              finding.severity = 'P0';
              finding.title = `[LIVE-VERIFIED] ${finding.title}`;
              finding.evidence = `${finding.evidence} | liveness=ACTIVE`;
            } else if (status === 'REVOKED') {
              finding.evidence = `${finding.evidence} | liveness=REVOKED`;
            }
          })
        );
      }

      if (shouldScanGitHistory) {
        checksEvaluated++;
        try {
          const gitRes = await gitLogPromise;
          if (gitRes) {
            const timedOutOrTruncated = Boolean(
              gitRes.error?.killed ||
                gitRes.error?.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER'
            );
            const hasUsableDiff =
              !gitRes.error?.killed &&
              gitRes.error?.code !== 'ENOENT' &&
              gitRes.stdout.trim().length > 0 &&
              (gitRes.exitCode === 0 || /(?:^|\n)\+\+\+ /m.test(gitRes.stdout));

            if (hasUsableDiff) {
              findings.push(
                ...scanGitHistoryDiff(gitRes.stdout, ctx.ignoreDirs, ctx.ignoreFiles, (fid, raw) =>
                  recordRawSecret(fid, raw)
                )
              );
            } else if (timedOutOrTruncated) {
              const limitLabel = `${maxCommits} commits`;
              findings.push({
                id: 'secrets-history-scan-truncated',
                auditorId: 'secrets',
                bugClass: 'git-history-secret',
                severity: 'P2',
                title: `Git history secret scan (${limitLabel}) timed out or truncated`,
                detail:
                  'Bounded git commit history scanning did not finish within the safety timeout or buffer limit, so older commits may remain unverified.',
                evidence: gitRes.error?.message ?? 'git log exceeded timeout or buffer limit',
                recommendation:
                  'Review full repository git history with a dedicated secret scanner or tune --git-history-limit before shipping.'
              });
            }
          }
        } catch {
          // Fail-safe cleanly if git runner rejects unexpectedly
        }
      }

      const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
      return {
        status: hasFail ? 'FAIL' : 'PASS',
        checksEvaluated: Math.max(checksEvaluated, 1),
        findings
      };
    }
  };
}

export const auditor: ProdWeldRepoAuditor = createSecretsAuditor();
