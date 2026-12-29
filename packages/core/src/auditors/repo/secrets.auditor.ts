import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import { stripJsCommentsPreserveLines } from './lexingHelpers.js';
import { CURATED_SECRET_PATTERNS, type SecretPattern } from './secretPatterns.js';

const GIT_LOG_TIMEOUT_MS = 10_000;
const GIT_LOG_MAX_BUFFER = 20 * 1024 * 1024;
export const DEFAULT_GIT_LOG_MAX_COMMITS = 250;

function buildGitLogArgs(maxCommits: number): string[] {
  const args = ['log'];
  if (maxCommits > 0) {
    args.push('-n', String(maxCommits));
  }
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

const HIGH_ENTROPY_ASSIGNMENT_RE =
  /\b([A-Za-z0-9_]*(?:API_KEY|APIKEY|SECRET_KEY|CLIENT_SECRET|WEBHOOK_SECRET|SIGNING_SECRET|PRIVATE_KEY|AUTH_TOKEN|ACCESS_TOKEN|REFRESH_TOKEN|ENCRYPTION_KEY|BEARER_TOKEN|MASTER_KEY|JWT_SECRET|SESSION_SECRET|DB_PASSWORD|DATABASE_PASSWORD))\b\s*[:=]\s*['"]([A-Za-z0-9+/=_-]{20,128})['"]/gi;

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

export function isHighEntropySecretCandidate(value: string): boolean {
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

function shouldIgnoreHistoryPath(
  relPath: string,
  ignoreDirs: readonly string[],
  ignoreFiles: readonly string[]
): boolean {
  if (!relPath || relPath === '..' || relPath.startsWith('../') || path.posix.isAbsolute(relPath)) {
    return true;
  }
  if (isExampleOrTemplateFile(relPath) || isTestOrAuditorFile(relPath) || isLockfilePath(relPath)) {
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
  ignoreFiles: readonly string[]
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

    for (const pat of SECRET_PATTERNS) {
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
        findings.push({
          id: `secrets-history-${currentCommit}-${patSlug}-${currentFile}-${seenKeys.size}`,
          auditorId: 'secrets',
          bugClass: 'git-history-secret',
          severity: 'P0',
          title: `Historical ${pat.name} found in git commit ${currentCommit}`,
          detail: `A high-confidence "${pat.name}" pattern was committed in git history for "${currentFile}" (commit ${currentCommit}). Even if deleted in a later commit, secrets in git history remain exposed to anyone with repository access.`,
          evidence: `commit ${currentCommit} | ${redactedSnippet}`,
          filePath: currentFile,
          recommendation: `${pat.recommendation} Also purge the secret from git history (e.g. git filter-repo) if the repository has been pushed or shared.`
        });
      }
    }

    for (const match of addedLine.matchAll(DB_URI_REGEX)) {
      const [, scheme, user, pass, host] = match;
      if (!scheme || pass === undefined || !host) continue;
      if (
        isPlaceholderDbCredential(user ?? '', pass, host) ||
        PLACEHOLDER_PAYLOAD_RE.test(pass) ||
        REPEATED_CHAR_RUN_RE.test(pass)
      ) {
        continue;
      }
      const redactedUri = redactDbUri(scheme, user ?? '', host);
      const dedupKey = `${currentCommit}::${currentFile}::db-uri::${redactedUri}`;
      if (seenKeys.has(dedupKey)) continue;
      seenKeys.add(dedupKey);

      findings.push({
        id: `secrets-history-${currentCommit}-db-uri-${currentFile}-${seenKeys.size}`,
        auditorId: 'secrets',
        bugClass: 'git-history-secret',
        severity: 'P0',
        title: `Historical embedded ${scheme.toUpperCase()} credentials found in git commit ${currentCommit}`,
        detail: `A ${scheme} connection string with embedded credentials was committed in git history for "${currentFile}" (commit ${currentCommit}).`,
        evidence: `commit ${currentCommit} | ${redactedUri}`,
        filePath: currentFile,
        recommendation: 'Rotate the database password immediately, move credentials to server environment variables, and rewrite git history if the repo was shared.'
      });
    }
  }

  return findings;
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

      for (const file of ctx.files) {
        checksEvaluated++;
        const base = path.posix.basename(file.relPath);
        const ext = path.posix.extname(file.relPath).toLowerCase();

        if (isCommittedEnvFile(file.relPath)) {
          findings.push({
            id: `secrets-env-${file.relPath}`,
            auditorId: 'secrets',
            bugClass: 'committed-env',
            severity: 'P0',
            title: `Committed environment file: ${file.relPath}`,
            detail: 'Environment files often contain live database passwords, payment secrets, and third-party API keys.',
            evidence: `File "${file.relPath}" exists in repository`,
            filePath: file.relPath,
            recommendation: 'Delete the file from git history, rotate contained secrets, add ".env*" (except .env.example) to .gitignore.'
          });
        }

        if (isLockfilePath(file.relPath)) continue;

        const shouldScanContent = TEXT_SCAN_EXTS.has(ext) || isCommittedEnvFile(file.relPath) || base === '.env';
        if (!shouldScanContent) continue;

        const text = file.readText();
        if (!text) continue;

        const matchedLines = new Set<number>();
        if (!file.relPath.endsWith('secretPatterns.ts')) {
          const textLines = text.split(/\r?\n/);
          for (const pat of SECRET_PATTERNS) {
            const match = pat.regex.exec(text);
            if (match) {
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
        }

        // High-entropy secret assignment detector (with strict placeholder/test/FP guards)
        if (
          !isExampleOrTemplateFile(file.relPath) &&
          !isTestOrAuditorFile(file.relPath) &&
          !isScriptOrDocHelper(file.relPath) &&
          !file.relPath.endsWith('secretPatterns.ts')
        ) {
          const scanText = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i.test(ext)
            ? stripJsCommentsPreserveLines(text)
            : text;
          HIGH_ENTROPY_ASSIGNMENT_RE.lastIndex = 0;
          let hm: RegExpExecArray | null;
          while ((hm = HIGH_ENTROPY_ASSIGNMENT_RE.exec(scanText)) !== null) {
            const keyName = hm[1] ?? 'SECRET';
            const val = hm[2] ?? '';
            if (!isHighEntropySecretCandidate(val)) continue;
            const line = findLineNumber(text, hm.index);
            if (matchedLines.has(line)) continue;
            matchedLines.add(line);
            const entropy = computeShannonEntropy(val).toFixed(2);
            findings.push({
              id: `secrets-high-entropy-${file.relPath}-${line}`,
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
          }
        }

        if (!isExampleOrTemplateFile(file.relPath) && !isTestOrAuditorFile(file.relPath)) {
          for (const match of text.matchAll(DB_URI_REGEX)) {
            const [, scheme, user, pass, host] = match;
            if (!scheme || pass === undefined || !host) continue;
            if (isPlaceholderDbCredential(user ?? '', pass, host)) continue;
            const index = match.index ?? 0;
            const line = findLineNumber(text, index);
            const redactedUri = redactDbUri(scheme, user ?? '', host);
            findings.push({
              id: `secrets-db-uri-${file.relPath}-${line}-${index}`,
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

        const clientLeak = CLIENT_LEAK_REGEX.exec(text);
        if (clientLeak && !isTestOrAuditorFile(file.relPath) && !isExampleOrTemplateFile(file.relPath)) {
          const line = findLineNumber(text, clientLeak.index);
          findings.push({
            id: `secrets-client-env-${file.relPath}-${line}`,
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
          const stripped = stripJsCommentsPreserveLines(text);
          LOG_CALL_RE.lastIndex = 0;
          let lm: RegExpExecArray | null;
          while ((lm = LOG_CALL_RE.exec(stripped)) !== null) {
            const parenIdx = lm.index + lm[0].length - 1;
            const argsText = extractLogArgs(stripped, parenIdx);
            const secretArg = RAW_LOG_SECRET_RE.exec(argsText);
            if (!secretArg) continue;
            const trimmedArgs = stripNonExpressionStrings(argsText.slice(1, -1));
            const trimmedSecretMatch = RAW_LOG_SECRET_RE.exec(trimmedArgs);
            if (!trimmedSecretMatch) continue;
            // Check safe redaction strictly within the matched secret argument segment (bounded by commas/semicolons).
            const mStart = trimmedSecretMatch.index;
            const mEnd = mStart + trimmedSecretMatch[0].length;
            const segStart = Math.max(0, trimmedArgs.lastIndexOf(',', mStart - 1) + 1);
            const nextComma = trimmedArgs.indexOf(',', mEnd);
            const segEnd = nextComma === -1 ? trimmedArgs.length : nextComma;
            const localExpr = trimmedArgs.slice(segStart, segEnd);
            if (LOG_SAFE_REDACT_RE.test(localExpr)) continue;
            const line = findLineNumber(text, lm.index);
            findings.push({
              id: `secrets-log-leak-${file.relPath}-${line}`,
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

      if (fs.existsSync(path.join(ctx.repoRoot, '.git'))) {
        checksEvaluated++;
        const maxCommits =
          ctx.gitHistoryLimit !== undefined && Number.isFinite(ctx.gitHistoryLimit) && ctx.gitHistoryLimit >= 0
            ? Math.floor(ctx.gitHistoryLimit)
            : DEFAULT_GIT_LOG_MAX_COMMITS;
        try {
          const gitRes = await runGitLog(ctx.repoRoot, maxCommits);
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
            findings.push(...scanGitHistoryDiff(gitRes.stdout, ctx.ignoreDirs, ctx.ignoreFiles));
          } else if (timedOutOrTruncated) {
            const limitLabel = maxCommits === 0 ? 'full history' : `${maxCommits} commits`;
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
