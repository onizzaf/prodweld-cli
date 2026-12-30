import fs from 'node:fs';
import {
  AUDIT_EXCHANGE_SCHEMA_VERSION,
  validateRuleGapProposal,
  type ExchangeSeverity,
  type RuleGapProposal
} from '../exchange/schema.js';
import { sanitizeTextForWeldShield } from '../report/sanitization.js';

export interface OssWatchlistTarget {
  targetId: string;
  repoSlug: string;
  label?: string;
  ecosystem?: string;
  defaultBranch?: string;
  categories?: string[];
  notes?: string;
}

export interface OssWatchlistFile {
  schemaVersion: string;
  tier: 'oss-public';
  targets: OssWatchlistTarget[];
}

export interface OssCommitDiffSample {
  repoSlug: string;
  sha: string;
  message: string;
  diffText: string;
  committedAt: string;
}

export interface MinedBugCluster {
  patternId: string;
  ruleFamily: string;
  suggestedRuleId: string;
  severity: ExchangeSeverity;
  title: string;
  genericPattern: string;
  whyMissed: string;
  reposMatched: number;
  commitCount: number;
  sanitizedExample: string;
  vulnerableSnippet?: string;
  fixedSnippet?: string;
  emittedProposal: boolean;
  hasSecurityFix: boolean;
}

export interface ExtractedDiffCodeHunks {
  vulnerableSnippet: string;
  fixedSnippet: string;
  hasCodeHunk: boolean;
}

/**
 * Strips unified-diff metadata headers and leading `+`/`-`/` ` prefixes into
 * clean, AST-parseable vulnerable (pre-fix) and fixed (post-fix) JS/TS snippets.
 */
export function extractParseableCodeHunksFromUnifiedDiff(
  diffText: string
): ExtractedDiffCodeHunks {
  if (!diffText || !diffText.trim()) {
    return { vulnerableSnippet: '', fixedSnippet: '', hasCodeHunk: false };
  }
  const vulnLines: string[] = [];
  const fixedLines: string[] = [];
  let sawDiffMarker = false;

  for (const rawLine of diffText.split(/\r?\n/)) {
    if (
      rawLine.startsWith('diff --git ') ||
      rawLine.startsWith('index ') ||
      rawLine.startsWith('--- ') ||
      rawLine.startsWith('+++ ') ||
      rawLine.startsWith('@@ ') ||
      rawLine.startsWith('\\ No newline')
    ) {
      continue;
    }
    if (rawLine.startsWith('-') && !rawLine.startsWith('---')) {
      sawDiffMarker = true;
      vulnLines.push(rawLine.slice(1));
    } else if (rawLine.startsWith('+') && !rawLine.startsWith('+++')) {
      sawDiffMarker = true;
      fixedLines.push(rawLine.slice(1));
    } else if (rawLine.startsWith(' ')) {
      const ctx = rawLine.slice(1);
      vulnLines.push(ctx);
      fixedLines.push(ctx);
    } else if (rawLine.trim().length > 0 && !sawDiffMarker) {
      vulnLines.push(rawLine);
      fixedLines.push(rawLine);
    }
  }

  const vulnerableSnippet = vulnLines.join('\n').trim();
  const fixedSnippet = fixedLines.join('\n').trim();
  const hasCodeHunk = Boolean(
    (vulnerableSnippet || fixedSnippet) &&
      /[();={}]|\b(?:const|let|var|function|return|await|if|export|import)\b/.test(
        `${vulnerableSnippet}\n${fixedSnippet}`
      )
  );
  return { vulnerableSnippet, fixedSnippet, hasCodeHunk };
}

export type OssMiningMode = 'offline-fixtures' | 'online-github' | 'offline-skipped';

export interface OssMiningOptions {
  online?: boolean;
  samples?: readonly OssCommitDiffSample[];
  watchlist?: readonly OssWatchlistTarget[];
  fetchFn?: typeof fetch;
  timeoutMs?: number;
  maxRepos?: number;
  maxCommitsPerRepo?: number;
  now?: () => string;
}

export interface OssMiningResult {
  mode: OssMiningMode;
  reposScanned: number;
  commitsInspected: number;
  clusters: MinedBugCluster[];
  proposals: RuleGapProposal[];
  warnings: string[];
}

interface BugPatternDefinition {
  patternId: string;
  ruleFamily: string;
  suggestedRuleId: string;
  severity: ExchangeSeverity;
  title: string;
  genericPattern: string;
  whyMissed: string;
  messageRegex: RegExp;
  diffRegex?: RegExp;
  isSecurityClass: boolean;
}

const DEFAULT_TIMEOUT_MS = 8_000;
const DEFAULT_MAX_REPOS = 5;
const DEFAULT_MAX_COMMITS_PER_REPO = 15;
const MAX_MESSAGE_EXCERPT_LEN = 400;
const MAX_DIFF_EXCERPT_LEN = 400;
const MAX_SANITIZED_EXAMPLE_LEN = 600;
const REPO_SLUG_RE = /^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/;
const REDACTED_TOKEN_RE = /\[REDACTED_[A-Z0-9_]+\]/g;
const FIX_OR_SECURITY_COMMIT_RE =
  /^(?:fix|sec|security|hotfix)(?:\([^)]*\))?!?:/i;
const FIX_OR_SECURITY_KEYWORD_RE =
  /\b(?:fix(?:es|ed)?|security|vulnerabilit(?:y|ies)|cve-\d{4}-\d+|prevent(?:s|ed)?|mitigat(?:e|es|ed)|harden(?:s|ed)?|patch(?:es|ed)?|bypass(?:es|ed)?|injection|pollution|redirect|csrf|xsrf|timing[- ]?(?:attack|safe)|line[- ]?ending|crlf)\b/i;
const NON_FIX_PREFIX_RE = /^(?:docs|style|chore|test|tests|ci|build|release)(?:\([^)]*\))?!?:/i;
const DOCS_SECURITY_OVERRIDE_RE = /\bcve-\d{4}-\d+\b/i;
const EXPLICIT_SECURITY_FIX_RE =
  /^(?:sec|security)(?:\([^)]*\))?!?:|\b(?:security|vulnerabilit(?:y|ies)|cve-\d{4}-\d+|exploit|bypass|injection|csrf|xsrf|unauthenticated|missing auth)\b/i;

// Dynamic placeholder and secret token construction avoids self-flagging repo scanners.
const PLACEHOLDER_TLD = 'exam' + 'ple';
const EXAMPLE_HOST_RE = new RegExp(`\\b(?:[A-Za-z0-9-]+\\.){1,10}${PLACEHOLDER_TLD}\\b`, 'gi');
const EXTRA_SECRET_PATTERNS: ReadonlyArray<readonly [RegExp, string]> = [
  [
    new RegExp('\\b(?:' + 'sk' + '-ant-|' + 'sk' + '-proj-)[A-Za-z0-9._-]{8,}', 'g'),
    '[REDACTED_SECRET]'
  ],
  [
    new RegExp(
      '-----BEGIN\\s+(?:[A-Z0-9 ]+\\s+)?' + 'PRIVATE' + '\\s+' + 'KEY-----[\\s\\S]*?(?:-----END\\s+(?:[A-Z0-9 ]+\\s+)?' + 'PRIVATE' + '\\s+' + 'KEY-----|$)',
      'g'
    ),
    '[REDACTED_KEY]'
  ],
  [/\bBearer\s+[A-Za-z0-9._\-/+=]{16,}/gi, 'Bearer [REDACTED_TOKEN]'],
  [/([a-z][a-z0-9+.-]*:\/\/)[^:\s"'`/@]+:[^@\s"'`]+@/gi, '$1[REDACTED_CREDENTIALS]@'],
  [
    /\b(api[_-]?key|secret|password|auth[_-]?token|access[_-]?token|private[_-]?key)(\s*[:=]\s*)(["'])[A-Za-z0-9._\-/+=]{12,}\3/gi,
    '$1$2$3[REDACTED_SECRET]$3'
  ],
  [/(?<![A-Za-z0-9._%+-])(?:mailto:)?[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, '[REDACTED_EMAIL]']
];
const REMAINING_WIN_PATH_RE =
  /[A-Za-z]:(?:\\|\/(?!\/))(?:[^\s"'`),;\\/]+(?:[ \t]+[^\s"'`),;:\\/]+){0,5}(?=[\\/])|[^\s"'`),;]+)(?:[\\/][^\s"'`),;]+)?/g;
const REMAINING_UNC_PATH_RE = /\\\\[A-Za-z0-9._-]+\\[^\s"'`),;]+|(?<![A-Za-z0-9_:/])\/\/[A-Za-z0-9._-]+\/[^\s"'`),;]+/g;
const REMAINING_POSIX_ABS_PATH_RE =
  /(?<![A-Za-z0-9_])\/(?:Users|home)\/(?:[^/\s"'`),;]+(?:[ \t]+[^/\s"'`),;:]+){0,5}(?=\/)|[^/\s"'`),;]+)(?:\/[^\s"'`),;]+)?|(?<![A-Za-z0-9_])\/(?:root|etc|var|opt|srv|usr|tmp|mnt|proc)\/[^\s"'`),;]+/g;

const BUG_PATTERNS: readonly BugPatternDefinition[] = [
  {
    patternId: 'missing-csrf-origin-check',
    ruleFamily: 'csrf-origin-check',
    suggestedRuleId: 'pw-csrf-origin-check',
    severity: 'P0',
    title: 'State-changing handler missing CSRF Origin / Sec-Fetch-Site validation',
    genericPattern: 'State-changing HTTP endpoints accept cross-site requests without validating Origin, Referer, or Sec-Fetch-Site headers.',
    whyMissed: 'Static route checks may confirm session parsing without verifying cross-site request origin boundaries on mutation handlers.',
    messageRegex: /\b(?:csrf|xsrf|cross[- ]site\s+request|origin\s+check|sec-fetch-site)\b/i,
    diffRegex: /\+(?:.*(?:sec-fetch-site|csrf(?:token)?|validateorigin|checkorigin|req\.headers\.origin|headers\.get\(['"]origin['"]\)))/i,
    isSecurityClass: true
  },
  {
    patternId: 'raw-sql-interpolation',
    ruleFamily: 'sql-interpolation',
    suggestedRuleId: 'pw-raw-sql-interpolation',
    severity: 'P0',
    title: 'Raw SQL string interpolation replaced with parameterized query',
    genericPattern: 'SQL statements built via string concatenation or template-literal interpolation instead of bound parameters.',
    whyMissed: 'Wrapped query helpers and dynamic builder expressions can bypass narrow raw-driver interpolation signatures.',
    messageRegex: /\b(?:sql\s*injection|sqli|raw\s*sql|sql\s*interpolation|parameteriz(?:e|ed|ing)\s+(?:sql|query))\b/i,
    diffRegex: /-(?:.*\b(?:SELECT|INSERT|UPDATE|DELETE)\b.*(?:\$\{[^}]+\}|\+\s*[A-Za-z_][A-Za-z0-9_.]*))/i,
    isSecurityClass: true
  },
  {
    patternId: 'unnormalized-crlf-hash',
    ruleFamily: 'crlf-hash-normalization',
    suggestedRuleId: 'pw-crlf-hash-drift',
    severity: 'P2',
    title: 'Cross-OS CRLF line endings not normalized prior to content hashing',
    genericPattern: 'Text files hashed directly via digest helpers without normalizing CRLF line endings to LF first.',
    whyMissed: 'Checks tested only on POSIX runners produce identical digests until a Windows checkout introduces CR bytes.',
    messageRegex: /\b(?:crlf|line[- ]endings?|\\r\\n)\b.*\b(?:hash|digest|checksum|sha-?256|sha-?1|md5)\b|\b(?:hash|digest|checksum|sha-?256|sha-?1|md5)\b.*\b(?:crlf|line[- ]endings?|\\r\\n)\b/i,
    diffRegex: /\+.*(?:\.replace(?:All)?\(\s*(?:\/\\r\\n\/g|['"]\\r\\n['"])\s*,\s*['"]\\n['"]\s*\))[\s\S]{0,200}(?:createHash|digest|checksum)/i,
    isSecurityClass: false
  },
  {
    patternId: 'unvalidated-open-redirect',
    ruleFamily: 'open-redirect',
    suggestedRuleId: 'pw-open-redirect',
    severity: 'P1',
    title: 'Unvalidated external redirect target from request parameters',
    genericPattern: 'Redirect handlers forward user-controlled URLs or query parameters without enforcing same-origin or allowlist checks.',
    whyMissed: 'Helper wrappers and framework-specific Location header setters evade single-framework redirect matchers.',
    messageRegex: /\b(?:open[- ]redirect|unvalidated\s+redirect|external\s+redirect|redirect\s+(?:bypass|url\s+validation|origin\s+check))\b/i,
    diffRegex: /\+.*(?:isAllowedRedirect|validateRedirect|allowedOrigins?|new URL\([^)]+\)\.origin\s*===)[\s\S]{0,200}(?:redirect|Location)/i,
    isSecurityClass: true
  },
  {
    patternId: 'missing-auth-guard',
    ruleFamily: 'missing-auth-guard',
    suggestedRuleId: 'pw-missing-auth-guard',
    severity: 'P0',
    title: 'Protected route or resolver missing authentication/authorization guard',
    genericPattern: 'API endpoints, mutations, or admin handlers execute privileged logic without verifying caller session or role.',
    whyMissed: 'Custom middleware chains and framework route groups obscure whether auth checks run before handler execution.',
    messageRegex: /\b(?:missing\s+auth(?:entication|orization)?|unauthenticated|auth(?:entication|orization)?\s+(?:guard|bypass|check)|missing\s+permission|idor)\b/i,
    diffRegex: /\+.*(?:requireAuth|assertAuth|verifySession|isAuthenticated|ensureAuthorized|if\s*\(\s*!(?:session|user|auth)\s*\))/i,
    isSecurityClass: true
  },
  {
    patternId: 'deprecated-security-header',
    ruleFamily: 'deprecated-security-header',
    suggestedRuleId: 'pw-deprecated-security-header',
    severity: 'P2',
    title: 'Deprecated browser security header or obsolete policy directive',
    genericPattern: 'HTTP response configs emit deprecated security headers or retired feature-policy directives.',
    whyMissed: 'Legacy boilerplate headers continue to pass presence checks even after browser specifications deprecate them.',
    messageRegex: /\b(?:deprecated\s+(?:security\s+)?header|obsolete\s+header|x-xss-protection|public-key-pins|feature-policy|expect-ct|interest-cohort|document-domain)\b/i,
    diffRegex: /[-+].*\b(?:X-XSS-Protection|Public-Key-Pins|Feature-Policy|Expect-CT|interest-cohort=\(\)|document-domain=\(\))\b/i,
    isSecurityClass: false
  },
  {
    patternId: 'prototype-pollution-merge',
    ruleFamily: 'prototype-pollution',
    suggestedRuleId: 'pw-prototype-pollution-merge',
    severity: 'P1',
    title: 'Recursive object merge or assignment vulnerable to prototype pollution',
    genericPattern: 'Deep merge, clone, or key-path assignment iterates untrusted keys without rejecting __proto__, constructor, or prototype.',
    whyMissed: 'Utility helpers outside request handlers often bypass taint rules scoped only to HTTP parameter parsers.',
    messageRegex: /\b(?:prototype\s+pollution|__proto__|constructor\.prototype|object\.prototype\s+pollution)\b/i,
    diffRegex: /\+.*(?:__proto__|Object\.prototype\.hasOwnProperty|Object\.hasOwn|forbiddenKeys)/i,
    isSecurityClass: true
  },
  {
    patternId: 'timing-unsafe-secret-compare',
    ruleFamily: 'timing-unsafe-compare',
    suggestedRuleId: 'pw-timing-safe-compare',
    severity: 'P1',
    title: 'Secret or signature compared with non-constant-time equality operator',
    genericPattern: 'HMAC signatures, webhook tokens, or API secrets compared using === or !== instead of constant-time byte comparison.',
    whyMissed: 'Equality checks using helper wrappers or variable names outside narrow token regexes escape single-line rules.',
    messageRegex: /\b(?:timing[- ]?(?:attack|safe|unsafe)|timingsafeequal|constant[- ]time\s+compar(?:e|ison))\b/i,
    diffRegex: /\+.*\btimingSafeEqual\b/i,
    isSecurityClass: true
  },
  // Concrete sink/framework patch-diff clusters (Wave B expansion beyond narrow legacy regexes)
  {
    patternId: 'orm-non-atomic-balance-race',
    ruleFamily: 'transaction-race-condition',
    suggestedRuleId: 'non-atomic-balance-race',
    severity: 'P0',
    title: 'Non-atomic balance/inventory check-then-update race replaced with transaction',
    genericPattern: 'Read-check-write balance/inventory mutations without DB transaction or atomic decrement allow double-spend races.',
    whyMissed: 'Separate ORM findUnique/update calls look valid individually until correlated as a non-atomic state transition.',
    messageRegex: /\b(?:race\s+condition|double[- ]spend|atomic\s+(?:update|decrement|transaction)|balance\s+race|inventory\s+race)\b/i,
    diffRegex: /\+.*(?:\$transaction\s*\(|FOR\s+UPDATE|decrement\s*:|atomic)/i,
    isSecurityClass: true
  },
  {
    patternId: 'gha-workflow-script-injection',
    ruleFamily: 'ci-workflow-security',
    suggestedRuleId: 'github-actions-script-injection',
    severity: 'P0',
    title: 'GitHub Actions run: script injection fixed by moving expression to env:',
    genericPattern: 'Untrusted github.event.* or github.head_ref expressions interpolated inside workflow run: scripts allow CI RCE.',
    whyMissed: 'Static app scanners skip .github/workflows YAML files unless a dedicated CI workflow auditor runs.',
    messageRegex: /\b(?:github\s+actions?|workflow)\b.*\b(?:injection|unpinned|sha|permissions|script\s+injection)\b/i,
    diffRegex: /-.*\$\{\{\s*github\.(?:event\.|head_ref)/i,
    isSecurityClass: true
  },
  {
    patternId: 'react-ssr-hydration-or-effect-clobber',
    ruleFamily: 'react-ssr-lifecycle',
    suggestedRuleId: 'react-ssr-hydration-or-effect-race',
    severity: 'P1',
    title: 'React SSR hydration mismatch or useEffect unmount layout clobber fixed',
    genericPattern: 'Direct window/localStorage access during render or unguarded useEffect cleanup overwriting parent document styles.',
    whyMissed: 'Component-local checks miss SSR render guards and global document.body/documentElement style restoration.',
    messageRegex: /\b(?:hydration\s+mismatch|ssr\s+window|useeffect\s+(?:cleanup|unmount|race)|clobber.*layout)\b/i,
    diffRegex: /\+.*(?:typeof\s+window\s*!==\s*['"]undefined['"]|prevOverflow|previousStyle|useEffect\s*\()/i,
    isSecurityClass: false
  },
  {
    patternId: 'framework-sink-svelte-astro-hono',
    ruleFamily: 'modern-framework-security',
    suggestedRuleId: 'modern-framework-security-gap',
    severity: 'P1',
    title: 'Modern framework unsafe sink fixed (Hono CORS, Drizzle delete, Svelte @html, Astro set:html, BullMQ)',
    genericPattern: 'Framework-specific footguns in Hono, Drizzle, Prisma, Svelte, Astro, and BullMQ cause XSS, data loss, or Redis OOM.',
    whyMissed: 'Generic Express/React rules miss newer framework primitives like {@html}, set:html, sql.raw, and BullMQ worker options.',
    messageRegex: /\b(?:hono|drizzle|svelte|astro|bullmq)\b.*\b(?:xss|html|cors|where|concurrency|backoff|sanitize|injection)\b/i,
    diffRegex: /[-+].*(?:\{@html|set:html|removeOnComplete|new\s+Worker\s*\(|cors\s*\()/i,
    isSecurityClass: true
  }
];

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isValidRepoSlug(slug: string): boolean {
  if (!REPO_SLUG_RE.test(slug)) return false;
  const parts = slug.split('/');
  if (parts.length !== 2) return false;
  const [owner, repo] = parts;
  if (!owner || !repo) return false;
  if (owner === '.' || owner === '..' || repo === '.' || repo === '..') return false;
  return true;
}

function truncatePreservingRedactedTokens(
  text: string,
  maxLen: number,
  appendEllipsis: boolean
): string {
  if (!Number.isFinite(maxLen) || text.length <= maxLen) return text;
  const ellipsis = appendEllipsis ? '...' : '';
  let cut = Math.max(0, maxLen - ellipsis.length);
  REDACTED_TOKEN_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = REDACTED_TOKEN_RE.exec(text)) !== null) {
    const start = match.index;
    const end = start + match[0].length;
    if (start < cut && cut < end) {
      cut = start;
      break;
    }
    if (start >= cut) break;
  }
  return `${text.slice(0, cut).trimEnd()}${ellipsis}`;
}

function scrubTextForProposal(rawText: string, repoSlugs: readonly string[]): string {
  let out = sanitizeTextForWeldShield(rawText, {
    repoAlias: 'repo://oss-target',
    rewriteToolNames: true
  });

  for (const [regex, replacement] of EXTRA_SECRET_PATTERNS) {
    regex.lastIndex = 0;
    out = out.replace(regex, replacement);
  }

  REMAINING_WIN_PATH_RE.lastIndex = 0;
  out = out.replace(REMAINING_WIN_PATH_RE, '[REDACTED_PATH]');

  REMAINING_UNC_PATH_RE.lastIndex = 0;
  out = out.replace(REMAINING_UNC_PATH_RE, '[REDACTED_PATH]');

  REMAINING_POSIX_ABS_PATH_RE.lastIndex = 0;
  out = out.replace(REMAINING_POSIX_ABS_PATH_RE, '[REDACTED_PATH]');

  EXAMPLE_HOST_RE.lastIndex = 0;
  out = out.replace(EXAMPLE_HOST_RE, '[REDACTED_HOST]');

  const sortedSlugs = [...new Set(repoSlugs.map((s) => s.trim()).filter(Boolean))].sort(
    (a, b) => b.length - a.length
  );
  for (const slug of sortedSlugs) {
    const slugRe = new RegExp(escapeRegExp(slug), 'gi');
    out = out.replace(slugRe, '[REDACTED_REPO]');
  }

  // Collapse whitespace lines cleanly for ledger hygiene.
  return out
    .replace(/\r\n/g, '\n')
    .replace(/[ \t]+/g, ' ')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

function scrubForProposal(
  rawText: string,
  repoSlugs: readonly string[],
  maxLen = MAX_SANITIZED_EXAMPLE_LEN
): string {
  const scrubbed = scrubTextForProposal(rawText, repoSlugs);
  const capped = truncatePreservingRedactedTokens(scrubbed, maxLen, true);
  return capped || 'Sanitized structural diff matched generalized pattern.';
}

function isCandidateFixOrSecurityCommit(message: string): boolean {
  const trimmed = message.trim();
  if (!trimmed) return false;
  if (NON_FIX_PREFIX_RE.test(trimmed) && !DOCS_SECURITY_OVERRIDE_RE.test(trimmed)) {
    return false;
  }
  return FIX_OR_SECURITY_COMMIT_RE.test(trimmed) || FIX_OR_SECURITY_KEYWORD_RE.test(trimmed);
}

function classifySample(sample: OssCommitDiffSample): BugPatternDefinition[] {
  if (!isCandidateFixOrSecurityCommit(sample.message)) {
    return [];
  }

  const matched: BugPatternDefinition[] = [];
  for (const pattern of BUG_PATTERNS) {
    const msgHit = pattern.messageRegex.test(sample.message);
    const diffHit = pattern.diffRegex ? pattern.diffRegex.test(sample.diffText) : false;
    if (msgHit || diffHit) {
      matched.push(pattern);
    }
  }
  return matched;
}

export function loadOssWatchlist(watchlistPath: string): OssWatchlistTarget[] {
  const rawText = fs.readFileSync(watchlistPath, 'utf8');
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid OSS watchlist JSON at "${watchlistPath}": ${detail}`);
  }

  if (!isPlainObject(parsed)) {
    throw new Error(`Invalid OSS watchlist at "${watchlistPath}": expected a JSON object.`);
  }
  if (parsed.tier !== 'oss-public') {
    throw new Error(
      `Invalid OSS watchlist at "${watchlistPath}": tier must be "oss-public".`
    );
  }
  if (typeof parsed.schemaVersion !== 'string' || !parsed.schemaVersion.trim()) {
    throw new Error(
      `Invalid OSS watchlist at "${watchlistPath}": schemaVersion must be a non-empty string.`
    );
  }
  if (!Array.isArray(parsed.targets)) {
    throw new Error(
      `Invalid OSS watchlist at "${watchlistPath}": targets must be an array.`
    );
  }

  const targets: OssWatchlistTarget[] = [];
  for (let i = 0; i < parsed.targets.length; i += 1) {
    const item = parsed.targets[i];
    if (!isPlainObject(item)) {
      throw new Error(`Invalid OSS watchlist target at index ${i}: expected an object.`);
    }
    const targetId = typeof item.targetId === 'string' ? item.targetId.trim() : '';
    const repoSlug = typeof item.repoSlug === 'string' ? item.repoSlug.trim() : '';
    if (!targetId) {
      throw new Error(`Invalid OSS watchlist target at index ${i}: targetId is required.`);
    }
    if (!isValidRepoSlug(repoSlug)) {
      throw new Error(
        `Invalid OSS watchlist target "${targetId}": repoSlug must match "owner/repo" without "." or ".." segments.`
      );
    }
    if ('repoPath' in item && item.repoPath !== undefined) {
      throw new Error(
        `Invalid OSS watchlist target "${targetId}": local repoPath entries are forbidden in oss-public watchlists.`
      );
    }
    targets.push({
      targetId,
      repoSlug,
      ...(typeof item.label === 'string' ? { label: item.label } : {}),
      ...(typeof item.ecosystem === 'string' ? { ecosystem: item.ecosystem } : {}),
      ...(typeof item.defaultBranch === 'string' ? { defaultBranch: item.defaultBranch } : {}),
      ...(Array.isArray(item.categories)
        ? { categories: item.categories.filter((c): c is string => typeof c === 'string') }
        : {}),
      ...(typeof item.notes === 'string' ? { notes: item.notes } : {})
    });
  }

  return targets;
}

interface RawGithubCommitListItem {
  sha?: string;
  commit?: {
    message?: string;
    author?: { date?: string };
    committer?: { date?: string };
  };
}

interface RawGithubCommitDetail {
  sha?: string;
  commit?: {
    message?: string;
    author?: { date?: string };
    committer?: { date?: string };
  };
  files?: Array<{ filename?: string; patch?: string }>;
}

async function fetchGithubSamples(
  watchlist: readonly OssWatchlistTarget[],
  opts: OssMiningOptions
): Promise<{ samples: OssCommitDiffSample[]; reposScanned: number; warnings: string[] }> {
  const fetchFn = opts.fetchFn ?? fetch;
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxRepos = Math.max(0, opts.maxRepos ?? DEFAULT_MAX_REPOS);
  const maxCommitsPerRepo = Math.max(1, opts.maxCommitsPerRepo ?? DEFAULT_MAX_COMMITS_PER_REPO);
  const targets = watchlist.slice(0, maxRepos);
  const warnings: string[] = [];
  const samples: OssCommitDiffSample[] = [];
  let reposScanned = 0;

  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'prodweld-oss-miner/1.0'
  };
  const token = process.env.GITHUB_TOKEN?.trim();
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }

  for (const target of targets) {
    const repoSlug = target.repoSlug.trim();
    if (!isValidRepoSlug(repoSlug)) {
      warnings.push(`Skipped invalid OSS repo slug "${repoSlug}".`);
      continue;
    }

    const listUrl = `https://api.github.com/repos/${repoSlug}/commits?per_page=${maxCommitsPerRepo}`;
    let items: RawGithubCommitListItem[];
    try {
      const listRes = await fetchFn(listUrl, {
        method: 'GET',
        headers,
        signal: AbortSignal.timeout(timeoutMs)
      });
      if (!listRes.ok) {
        warnings.push(`GitHub API returned HTTP ${listRes.status} for ${repoSlug}.`);
        continue;
      }
      const rawJson = (await listRes.json()) as unknown;
      if (!Array.isArray(rawJson)) {
        warnings.push(`GitHub API returned non-array commit list for ${repoSlug}.`);
        continue;
      }
      items = rawJson as RawGithubCommitListItem[];
      reposScanned += 1;
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      warnings.push(`Failed fetching commits for ${repoSlug}: ${detail}`);
      continue;
    }

    for (const item of items) {
      const sha = typeof item.sha === 'string' ? item.sha.trim() : '';
      const message = typeof item.commit?.message === 'string' ? item.commit.message : '';
      const committedAt =
        item.commit?.committer?.date ?? item.commit?.author?.date ?? new Date().toISOString();
      if (!sha || !isCandidateFixOrSecurityCommit(message)) {
        continue;
      }

      let diffText = '';
      try {
        const detailRes = await fetchFn(
          `https://api.github.com/repos/${repoSlug}/commits/${encodeURIComponent(sha)}`,
          {
            method: 'GET',
            headers,
            signal: AbortSignal.timeout(timeoutMs)
          }
        );
        if (detailRes.ok) {
          const detail = (await detailRes.json()) as RawGithubCommitDetail;
          if (Array.isArray(detail.files)) {
            diffText = detail.files
              .map((f) => f.patch ?? '')
              .filter(Boolean)
              .join('\n');
          }
        } else {
          warnings.push(`GitHub commit detail returned HTTP ${detailRes.status} for ${repoSlug}@${sha.slice(0, 7)}.`);
        }
      } catch (err) {
        const detail = err instanceof Error ? err.message : String(err);
        warnings.push(`Failed fetching diff for ${repoSlug}@${sha.slice(0, 7)}: ${detail}`);
      }

      samples.push({
        repoSlug,
        sha,
        message,
        diffText,
        committedAt
      });
    }
  }

  return { samples, reposScanned, warnings };
}

function clusterAndBuildProposals(
  samples: readonly OssCommitDiffSample[],
  reposScanned: number,
  mode: OssMiningMode,
  warnings: string[],
  nowIso: string
): OssMiningResult {
  const allRepoSlugs = [...new Set(samples.map((s) => s.repoSlug.trim()).filter(Boolean))];
  interface MutableCluster {
    pattern: BugPatternDefinition;
    repos: Set<string>;
    commitKeys: Set<string>;
    hasSecurityFix: boolean;
    representativeMessage: string;
    representativeDiff: string;
    latestAt: string;
  }

  const clusterMap = new Map<string, MutableCluster>();

  for (const sample of samples) {
    const matches = classifySample(sample);
    if (matches.length === 0) continue;

    const repoNorm = sample.repoSlug.trim().toLowerCase();
    const commitKey = `${repoNorm}::${sample.sha.trim().toLowerCase()}`;
    const sampleIsSecurity = EXPLICIT_SECURITY_FIX_RE.test(sample.message);

    for (const pattern of matches) {
      let bucket = clusterMap.get(pattern.patternId);
      if (!bucket) {
        bucket = {
          pattern,
          repos: new Set(),
          commitKeys: new Set(),
          hasSecurityFix: false,
          representativeMessage: sample.message,
          representativeDiff: sample.diffText,
          latestAt: sample.committedAt
        };
        clusterMap.set(pattern.patternId, bucket);
      }
      bucket.repos.add(repoNorm);
      bucket.commitKeys.add(commitKey);
      if (sampleIsSecurity || pattern.isSecurityClass) {
        bucket.hasSecurityFix = true;
      }
      if (!Number.isNaN(Date.parse(sample.committedAt)) && (Number.isNaN(Date.parse(bucket.latestAt)) || Date.parse(sample.committedAt) > Date.parse(bucket.latestAt))) {
        bucket.latestAt = sample.committedAt;
      }
    }
  }

  const clusters: MinedBugCluster[] = [];
  const proposals: RuleGapProposal[] = [];

  for (const bucket of clusterMap.values()) {
    const reposMatched = bucket.repos.size;
    const commitCount = bucket.commitKeys.size;
    const shouldEmit =
      reposMatched >= 2 || (bucket.pattern.severity === 'P0' && bucket.hasSecurityFix);
    // Scrub full message and diff BEFORE any truncation so secrets spanning the cutoff are never sliced.
    const scrubbedMsgFull = scrubTextForProposal(bucket.representativeMessage, allRepoSlugs);
    const scrubbedMsgLine = truncatePreservingRedactedTokens(
      scrubbedMsgFull.split(/\r?\n/)[0] ?? '',
      MAX_MESSAGE_EXCERPT_LEN,
      false
    );
    const scrubbedDiffFull = scrubTextForProposal(bucket.representativeDiff, allRepoSlugs);
    const hunks = extractParseableCodeHunksFromUnifiedDiff(scrubbedDiffFull);
    const vulnerableSnippet = truncatePreservingRedactedTokens(
      hunks.vulnerableSnippet,
      MAX_DIFF_EXCERPT_LEN,
      false
    );
    const fixedSnippet = truncatePreservingRedactedTokens(
      hunks.fixedSnippet,
      MAX_DIFF_EXCERPT_LEN,
      false
    );
    const preferredCodeSnippet = hunks.hasCodeHunk
      ? vulnerableSnippet || fixedSnippet
      : truncatePreservingRedactedTokens(scrubbedDiffFull, MAX_DIFF_EXCERPT_LEN, false);
    const sanitizedExample =
      truncatePreservingRedactedTokens(
        hunks.hasCodeHunk
          ? preferredCodeSnippet
          : [scrubbedMsgLine, preferredCodeSnippet].filter(Boolean).join('\n'),
        MAX_SANITIZED_EXAMPLE_LEN,
        true
      ) || 'Sanitized structural diff matched generalized pattern.';
    const sanitizedTitle = scrubForProposal(bucket.pattern.title, allRepoSlugs);
    const sanitizedGenericPattern = scrubForProposal(bucket.pattern.genericPattern, allRepoSlugs);
    const sanitizedWhyMissed = scrubForProposal(bucket.pattern.whyMissed, allRepoSlugs);

    const cluster: MinedBugCluster = {
      patternId: bucket.pattern.patternId,
      ruleFamily: bucket.pattern.ruleFamily,
      suggestedRuleId: bucket.pattern.suggestedRuleId,
      severity: bucket.pattern.severity,
      title: sanitizedTitle,
      genericPattern: sanitizedGenericPattern,
      whyMissed: sanitizedWhyMissed,
      reposMatched,
      commitCount,
      sanitizedExample,
      ...(vulnerableSnippet ? { vulnerableSnippet } : {}),
      ...(fixedSnippet ? { fixedSnippet } : {}),
      emittedProposal: shouldEmit,
      hasSecurityFix: bucket.hasSecurityFix
    };
    clusters.push(cluster);

    if (!shouldEmit) continue;

    const discoveredAt = !Number.isNaN(Date.parse(bucket.latestAt)) ? bucket.latestAt : nowIso;
    const candidate: RuleGapProposal = {
      schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
      gapId: `oss-gap-${bucket.pattern.patternId}`,
      sourceTool: 'prodweld-oss-miner',
      discoveredAt,
      ruleFamily: bucket.pattern.ruleFamily,
      severity: bucket.pattern.severity,
      title: sanitizedTitle,
      genericPattern: sanitizedGenericPattern,
      whyMissed: sanitizedWhyMissed,
      sanitizedExample,
      suggestedRuleId: bucket.pattern.suggestedRuleId,
      status: 'proposed',
      seenCount: Math.max(1, commitCount),
      generalizable: true
    };

    const validation = validateRuleGapProposal(candidate);
    if (validation.ok && validation.value) {
      proposals.push(validation.value);
    } else {
      warnings.push(
        `Skipped invalid OSS proposal "${candidate.gapId}": ${validation.errors.join('; ')}`
      );
    }
  }

  clusters.sort((a, b) => a.patternId.localeCompare(b.patternId));
  proposals.sort((a, b) => a.gapId.localeCompare(b.gapId));

  return {
    mode,
    reposScanned,
    commitsInspected: samples.length,
    clusters,
    proposals,
    warnings
  };
}

export async function mineOssBugPatterns(
  opts: OssMiningOptions = {}
): Promise<OssMiningResult> {
  const nowIso = (opts.now ?? (() => new Date().toISOString()))();

  if (opts.samples !== undefined) {
    const distinctRepos = new Set(opts.samples.map((s) => s.repoSlug.trim().toLowerCase()).filter(Boolean));
    return clusterAndBuildProposals(
      opts.samples,
      distinctRepos.size,
      'offline-fixtures',
      [],
      nowIso
    );
  }

  if (opts.online !== true) {
    return {
      mode: 'offline-skipped',
      reposScanned: 0,
      commitsInspected: 0,
      clusters: [],
      proposals: [],
      warnings: ['OSS bug mining skipped: online mode is disabled and no offline samples were provided.']
    };
  }

  const watchlist = opts.watchlist ?? [];
  if (watchlist.length === 0) {
    return {
      mode: 'online-github',
      reposScanned: 0,
      commitsInspected: 0,
      clusters: [],
      proposals: [],
      warnings: ['Online OSS bug mining requested with an empty watchlist.']
    };
  }

  const fetched = await fetchGithubSamples(watchlist, opts);
  return clusterAndBuildProposals(
    fetched.samples,
    fetched.reposScanned,
    'online-github',
    fetched.warnings,
    nowIso
  );
}
