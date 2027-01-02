import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runAudit } from '../runner/runAudit.js';
import type { AuditFinding, AuditReport } from '../types.js';
import {
  DashboardHttpError,
  type EvoLabEngineReadiness,
  type EvoLabHistoryEntry,
  type EvoLabRosterTarget,
  type EvoLabRunJobState,
  type EvoLabRunnerEngine,
  type EvoLabStartBatchRequest,
  type EvoLabStartRunRequest,
  type EvoLabStartRunResponse
} from './contract.js';
import {
  assertExistingHubWithGenealogy,
  getEvoLabRunnerConfig,
  ingestEvoLabStagingToBridge,
  resolveContainedPath,
  resolveEvoLabBaseDir,
  resolveHubDir,
  sanitizeExecErrorMessage,
  syncEvoLabFeedsLocal,
  validateEvoLabHubSlug,
  validateLocalEndpointUrl
} from './evoLabService.js';

export const EVO_LAB_HISTORY_FILE = 'EVO_LAB_HISTORY.jsonl';
export const EVO_LAB_HISTORY_SCHEMA_VERSION = 'prodweld-evo-history/v1' as const;
export const PRODWELD_BASELINE_SCHEMA_VERSION = 'prodweld-baseline-snapshot/v1' as const;
export const EVO_LAB_BASELINES_REL_DIR = 'baselines';
export const EVO_LAB_ROSTER_REL_PATH = 'dna/WILD_TARGET_ROSTER.json';

const MAX_LOG_LINES = 200;
const MAX_BATCH_COUNT = 5;
const MAX_HOT_FILES = 3;
const MAX_FILE_EXCERPT_BYTES = 12_000;
const MAX_UNIFIED_DIFF_BYTES = 65_536;
const DEFAULT_GIT_TIMEOUT_MS = 120_000;
const DEFAULT_TEST_TIMEOUT_MS = 60_000;
const DEFAULT_LLM_TIMEOUT_MS = 45_000;
const DEFAULT_LOCAL_LLM_TIMEOUT_MS = 120_000;
const DEFAULT_GEMINI_MODEL = 'gemini-2.5-flash';

const SAFE_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const SAFE_SHA_RE = /^[0-9a-f]{7,40}$/i;
const SAFE_REPO_URL_RE = /^https:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\.git)?$/;
const SAFE_CMD_TOKEN_RE = /^[A-Za-z0-9._:@/-]+$/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const ALLOWED_ENGINES = new Set<EvoLabRunnerEngine>([
  'local-zero-quota',
  'gemini-flash-api',
  'local-llm-openai-compat'
]);
const ALLOWED_TEST_BINARIES = new Set(['npm', 'npm.cmd', 'npx', 'npx.cmd', 'pnpm', 'pnpm.cmd', 'node']);
const FORBIDDEN_TEST_ARGS = new Set([
  '-e',
  '--eval',
  '-p',
  '--print',
  'eval',
  'exec',
  'install',
  'ci',
  'publish',
  'dlx',
  'add',
  'remove',
  'update'
]);
const OPSEC_PLATFORM_RE = new RegExp(
  '\\b(?:' + ['anti' + 'gravity', 'claude', 'chatgpt', 'copilot', 'cursor', 'windsurf'].join('|') + ')\\b',
  'gi'
);

export type ExecArgsFn = (
  cmd: string,
  args: string[],
  opts: { cwd: string; timeoutMs: number; signal?: AbortSignal }
) => Promise<{ stdout: string; stderr: string }>;

export type EvoLabAuditRunnerFn = (
  targetDir: string,
  repoSlug: string,
  signal: AbortSignal
) => Promise<AuditReport>;

export interface EvoLabZeroQuotaRunnerOptions {
  baseDir?: string;
  scratchRoot?: string;
  stateDir: string;
  workspaceRoot?: string;
  exchangeDir?: string;
  auditRunner?: EvoLabAuditRunnerFn;
  execFn?: ExecArgsFn;
  fetchFn?: typeof fetch;
  now?: () => Date;
  feedSyncFn?: (hubSlug: string) => void;
}

interface ParsedRosterEntry {
  repoSlug: string;
  slug: string;
  pinnedSha: string | null;
  repoUrl: string;
  installCmd: string | null;
  buildCmd: string | null;
  testCmd: string | null;
  category: string;
  notes: string | null;
}

export interface ProdWeldBaselineSnapshot {
  schemaVersion: typeof PRODWELD_BASELINE_SCHEMA_VERSION;
  recordedAtUtc: string;
  hubSlug: string;
  repoSlug: string;
  commitSha: string;
  shortCommitSha: string;
  engine: EvoLabRunnerEngine;
  summary: {
    score: number;
    grade: string;
    p0Count: number;
    p1Count: number;
    p2Count: number;
    totalFindings: number;
  };
  caughtBugClasses: string[];
  caughtFiles: string[];
  findings: Array<{
    id: string;
    auditorId: string;
    severity: AuditFinding['severity'];
    bugClass: string;
    title: string;
    filePath: string | null;
    line: number | null;
  }>;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function toSafeSlugSegment(value: string): string {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64) || 'target';
}

function formatCompactUtcStamp(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getUTCFullYear()}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}-${pad(
    date.getUTCHours()
  )}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}`;
}

function scrubOpSecText(input: string): string {
  let out = input
    .replace(/[A-Za-z]:\\[^\s"'`<>|]+/g, '<local-path>')
    .replace(/\/(?:Users|home)\/[^\s"'`<>|]+/g, '<local-path>')
    .replace(OPSEC_PLATFORM_RE, 'assistant');
  const envKey = process.env.GEMINI_API_KEY;
  if (typeof envKey === 'string' && envKey.trim().length >= 8) {
    out = out.split(envKey.trim()).join('[REDACTED]');
  }
  return out;
}

function sanitizeNetworkOrSubprocessError(err: unknown, fallback: string): string {
  return scrubOpSecText(sanitizeExecErrorMessage(err, fallback)).slice(0, 260);
}

function isAbortError(err: unknown, signal?: AbortSignal): boolean {
  if (signal?.aborted) return true;
  if (!err || typeof err !== 'object') return false;
  const name = 'name' in err ? String(err.name) : '';
  const code = 'code' in err ? String(err.code) : '';
  return name === 'AbortError' || code === 'ABORT_ERR';
}

function createAbortError(): Error {
  const err = new Error('Operation aborted.');
  err.name = 'AbortError';
  return err;
}

function throwIfAborted(signal: AbortSignal): void {
  if (signal.aborted) {
    throw createAbortError();
  }
}

function hasGeminiApiKeyEnv(): boolean {
  const value = process.env.GEMINI_API_KEY;
  return typeof value === 'string' && value.trim().length > 0;
}

/**
 * Resolves the clone scratch directory from explicit option,
 * `PRODWELD_EVO_LAB_SCRATCH_DIR`, or user home default (never hardcoded username).
 */
export function resolveEvoLabScratchRoot(explicitScratchRoot?: string): string {
  if (explicitScratchRoot && explicitScratchRoot.trim()) {
    return path.resolve(explicitScratchRoot.trim());
  }
  const envRoot = process.env.PRODWELD_EVO_LAB_SCRATCH_DIR;
  if (envRoot && envRoot.trim()) {
    return path.resolve(envRoot.trim());
  }
  return path.join(os.homedir(), '.prodweld', 'evo-lab', 'scratch');
}

function assertScopedWildHub(baseDir: string, rawHubSlug: string): { hubSlug: string; hubDir: string } {
  const hubSlug = validateEvoLabHubSlug(rawHubSlug);
  if (hubSlug === 'global') {
    throw new DashboardHttpError(
      400,
      'Wild target runs cannot target the global root hub. Select a scoped hub.'
    );
  }
  if (!fs.existsSync(baseDir)) {
    throw new DashboardHttpError(404, 'Evolution Lab directory is unavailable.');
  }
  assertExistingHubWithGenealogy(baseDir, hubSlug);
  const hubDir = resolveHubDir(baseDir, hubSlug);
  return { hubSlug, hubDir };
}

function resolveNodeCliBin(kind: 'npm' | 'npx'): string | null {
  const fileName = kind === 'npm' ? 'npm-cli.js' : 'npx-cli.js';
  const candidate = path.join(path.dirname(process.execPath), 'node_modules', 'npm', 'bin', fileName);
  if (fs.existsSync(candidate)) {
    return candidate;
  }
  const npmExecPath = process.env.npm_execpath;
  if (npmExecPath && path.basename(npmExecPath).toLowerCase() === fileName && fs.existsSync(npmExecPath)) {
    return npmExecPath;
  }
  return null;
}

function isRealPathInside(targetPath: string, rootPath: string): boolean {
  try {
    const realRoot = fs.realpathSync(path.resolve(rootPath));
    const realTarget = fs.realpathSync(path.resolve(targetPath));
    const rel = path.relative(realRoot, realTarget);
    return rel.length > 0 && !rel.startsWith('..') && !path.isAbsolute(rel);
  } catch {
    return false;
  }
}

function ensureSafeSubdir(hubDir: string, relSubdir: string): string {
  const realHubDir = fs.realpathSync(path.resolve(hubDir));
  const segments = relSubdir.split('/').filter(Boolean);
  let cursor = realHubDir;
  for (const seg of segments) {
    if (seg === '.' || seg === '..') {
      throw new DashboardHttpError(400, 'Invalid hub subdirectory path.');
    }
    const next = path.join(cursor, seg);
    if (!fs.existsSync(next)) {
      fs.mkdirSync(next);
    }
    const rel = path.relative(realHubDir, fs.realpathSync(next));
    if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
      throw new DashboardHttpError(403, 'Hub subdirectory escapes containment.');
    }
    cursor = fs.realpathSync(next);
  }
  return resolveContainedPath(realHubDir, relSubdir);
}

function validateDiffRelativePath(rawPath: string): string | null {
  const trimmed = rawPath.trim();
  if (!trimmed) return 'Empty patch path.';
  if (trimmed.startsWith('"') || trimmed.endsWith('"')) {
    return 'Quoted patch paths are not permitted.';
  }
  if (CONTROL_CHAR_RE.test(trimmed) || trimmed.includes('\\')) {
    return 'Patch path contains invalid characters or backslashes.';
  }
  if (trimmed.startsWith('/') || /^[A-Za-z]:/.test(trimmed)) {
    return 'Absolute patch paths are not permitted.';
  }
  const segments = trimmed.split('/');
  if (segments.some((seg) => seg === '' || seg === '.' || seg === '..')) {
    return 'Patch path traversal segments are not permitted.';
  }
  if (segments.some((seg) => seg.toLowerCase() === '.git')) {
    return 'Patches modifying .git internals are not permitted.';
  }
  return null;
}

/**
 * Validates that an LLM-supplied unified diff is bounded and cannot escape the
 * repository root, touch `.git/`, create symlinks/gitlinks, or inject binary blobs.
 */
export function validateSafeUnifiedDiff(
  diff: string
): { ok: true } | { ok: false; reason: string } {
  if (!diff || Buffer.byteLength(diff, 'utf8') > MAX_UNIFIED_DIFF_BYTES) {
    return { ok: false, reason: 'Unified diff is empty or exceeds size limit (64 KB).' };
  }
  if (/^\s*(?:GIT binary patch|Binary files\s+)/m.test(diff)) {
    return { ok: false, reason: 'Binary patches are not permitted.' };
  }
  if (/^(?:new file mode|old mode|new mode|deleted file mode)\s+(?:120000|160000)\b/m.test(diff)) {
    return { ok: false, reason: 'Symlink or gitlink mode changes are not permitted.' };
  }

  const lines = diff.split(/\r?\n/);
  let hasMinusHeader = false;
  let hasPlusHeader = false;
  let hasHunk = false;
  let remainingOld = 0;
  let remainingNew = 0;

  for (const line of lines) {
    const inHunk = remainingOld > 0 || remainingNew > 0;
    if (inHunk) {
      if (line.startsWith('\\')) continue;
      if (line.startsWith('-')) {
        remainingOld = Math.max(0, remainingOld - 1);
        continue;
      }
      if (line.startsWith('+')) {
        remainingNew = Math.max(0, remainingNew - 1);
        continue;
      }
      if (line.startsWith(' ')) {
        remainingOld = Math.max(0, remainingOld - 1);
        remainingNew = Math.max(0, remainingNew - 1);
        continue;
      }
      remainingOld = 0;
      remainingNew = 0;
    }
    if (line.startsWith('@@ ')) {
      const hunkMatch = line.match(/^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@/);
      if (!hunkMatch) {
        return { ok: false, reason: 'Malformed unified diff hunk header.' };
      }
      remainingOld = hunkMatch[1] !== undefined ? Number(hunkMatch[1]) : 1;
      remainingNew = hunkMatch[2] !== undefined ? Number(hunkMatch[2]) : 1;
      hasHunk = true;
      continue;
    }
    if (line.startsWith('diff --git ')) {
      const match = line.match(/^diff --git\s+(\S+)\s+(\S+)$/);
      if (!match) {
        return { ok: false, reason: 'Malformed diff --git header.' };
      }
      const left = match[1]!.startsWith('a/') ? match[1]!.slice(2) : match[1]!;
      const right = match[2]!.startsWith('b/') ? match[2]!.slice(2) : match[2]!;
      const errLeft = validateDiffRelativePath(left);
      if (errLeft) return { ok: false, reason: errLeft };
      const errRight = validateDiffRelativePath(right);
      if (errRight) return { ok: false, reason: errRight };
      continue;
    }
    if (line.startsWith('--- ') || line.startsWith('+++ ')) {
      const isMinus = line.startsWith('--- ');
      const rawField = line.slice(4).split('\t')[0]!.trim();
      if (rawField === '/dev/null') {
        if (isMinus) hasMinusHeader = true;
        else hasPlusHeader = true;
        continue;
      }
      const prefix = isMinus ? 'a/' : 'b/';
      const normalized = rawField.startsWith(prefix) ? rawField.slice(2) : rawField;
      const err = validateDiffRelativePath(normalized);
      if (err) return { ok: false, reason: err };
      if (isMinus) hasMinusHeader = true;
      else hasPlusHeader = true;
      continue;
    }
    if (
      line.startsWith('rename from ') ||
      line.startsWith('rename to ') ||
      line.startsWith('copy from ') ||
      line.startsWith('copy to ')
    ) {
      const rawPath = line.replace(/^(?:rename|copy) (?:from|to)\s+/, '');
      const err = validateDiffRelativePath(rawPath);
      if (err) return { ok: false, reason: err };
      continue;
    }
  }

  if (!hasMinusHeader || !hasPlusHeader || !hasHunk) {
    return { ok: false, reason: 'Patch is missing valid unified diff headers or hunks.' };
  }
  return { ok: true };
}

/**
 * Safe arg-array subprocess runner. Never sets `shell: true`.
 */
function defaultExecArgs(
  cmd: string,
  args: string[],
  opts: { cwd: string; timeoutMs: number; signal?: AbortSignal }
): Promise<{ stdout: string; stderr: string }> {
  let executable = cmd;
  let finalArgs = args;

  const lower = cmd.toLowerCase();
  if (lower === 'node') {
    executable = process.execPath;
  } else if (lower === 'npm' || lower === 'npm.cmd') {
    const npmCli = resolveNodeCliBin('npm');
    if (npmCli) {
      executable = process.execPath;
      finalArgs = [npmCli, ...args];
    } else if (process.platform === 'win32') {
      return Promise.reject(new Error('npm CLI script could not be resolved safely without a shell.'));
    }
  } else if (lower === 'npx' || lower === 'npx.cmd') {
    const npxCli = resolveNodeCliBin('npx');
    if (npxCli) {
      executable = process.execPath;
      finalArgs = [npxCli, ...args];
    } else if (process.platform === 'win32') {
      return Promise.reject(new Error('npx CLI script could not be resolved safely without a shell.'));
    }
  } else if (lower === 'pnpm' || lower === 'pnpm.cmd') {
    const npxCli = resolveNodeCliBin('npx');
    if (npxCli) {
      executable = process.execPath;
      finalArgs = [npxCli, '--yes', 'pnpm', ...args];
    } else if (process.platform === 'win32') {
      return Promise.reject(new Error('pnpm CLI could not be resolved safely without a shell.'));
    }
  }

  return new Promise((resolve, reject) => {
    execFile(
      executable,
      finalArgs,
      {
        cwd: opts.cwd,
        timeout: opts.timeoutMs,
        signal: opts.signal,
        maxBuffer: 4 * 1024 * 1024,
        windowsHide: true,
        shell: false
      },
      (err, stdout, stderr) => {
        if (err) {
          const enriched = Object.assign(err, { stdout: String(stdout ?? ''), stderr: String(stderr ?? '') });
          reject(enriched);
          return;
        }
        resolve({ stdout: String(stdout ?? ''), stderr: String(stderr ?? '') });
      }
    );
  });
}

/**
 * Parses a roster test command strictly into an allowlisted arg array (no shell execution).
 */
export function parseSafeTestCommand(
  rawCmd: string | null
): { cmd: string; args: string[] } | null {
  if (!rawCmd || typeof rawCmd !== 'string') return null;
  const trimmed = rawCmd.trim();
  if (!trimmed || CONTROL_CHAR_RE.test(trimmed)) return null;
  const tokens = trimmed.split(/\s+/).filter(Boolean);
  if (tokens.length === 0 || tokens.length > 10) return null;
  const binary = tokens[0]!;
  if (!ALLOWED_TEST_BINARIES.has(binary.toLowerCase())) return null;
  const args = tokens.slice(1);
  for (const arg of args) {
    if (!SAFE_CMD_TOKEN_RE.test(arg)) return null;
    if (FORBIDDEN_TEST_ARGS.has(arg.toLowerCase())) return null;
    if (arg.includes('..')) return null;
  }
  return { cmd: binary, args };
}

function readRawRoster(baseDir: string, hubDir?: string): ParsedRosterEntry[] {
  let rootForRoster: string | null = null;
  if (hubDir && fs.existsSync(hubDir) && fs.existsSync(path.join(hubDir, EVO_LAB_ROSTER_REL_PATH))) {
    rootForRoster = hubDir;
  } else if (fs.existsSync(baseDir) && fs.existsSync(path.join(baseDir, EVO_LAB_ROSTER_REL_PATH))) {
    rootForRoster = baseDir;
  }
  if (!rootForRoster) return [];

  const safePath = resolveContainedPath(rootForRoster, EVO_LAB_ROSTER_REL_PATH);
  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(safePath, 'utf8'));
  } catch {
    throw new DashboardHttpError(500, 'Evolution Lab target roster could not be parsed.');
  }
  if (!isPlainObject(parsed) || !Array.isArray(parsed.targets)) {
    throw new DashboardHttpError(500, 'Evolution Lab target roster format is invalid.');
  }

  const results: ParsedRosterEntry[] = [];
  for (const item of parsed.targets) {
    if (!isPlainObject(item)) continue;
    const repoSlug = typeof item.repoSlug === 'string' ? item.repoSlug.trim() : '';
    const slug = typeof item.slug === 'string' ? item.slug.trim() : '';
    const repoUrl = typeof item.repoUrl === 'string' ? item.repoUrl.trim() : '';
    if (!repoSlug || !SAFE_SLUG_RE.test(slug) || !SAFE_REPO_URL_RE.test(repoUrl)) {
      continue;
    }
    const rawPinnedSha = typeof item.pinnedSha === 'string' ? item.pinnedSha.trim() : '';
    results.push({
      repoSlug,
      slug,
      pinnedSha: SAFE_SHA_RE.test(rawPinnedSha) ? rawPinnedSha.toLowerCase() : null,
      repoUrl,
      installCmd: typeof item.installCmd === 'string' ? item.installCmd.trim() : null,
      buildCmd: typeof item.buildCmd === 'string' ? item.buildCmd.trim() : null,
      testCmd: typeof item.testCmd === 'string' ? item.testCmd.trim() : null,
      category: typeof item.category === 'string' && item.category.trim() ? item.category.trim() : 'general',
      notes: typeof item.notes === 'string' && item.notes.trim() ? item.notes.trim() : null
    });
  }
  return results;
}

function normalizeContainedRelDeliverable(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const normalized = raw.trim().replace(/\\/g, '/');
  if (!normalized || CONTROL_CHAR_RE.test(normalized)) return null;
  if (normalized.includes('..') || path.isAbsolute(normalized) || /^[A-Za-z]:/.test(normalized)) {
    return null;
  }
  const inner = normalized.startsWith('deliverables/')
    ? normalized.slice('deliverables/'.length)
    : normalized;
  if (!inner || inner.includes('/')) return null;
  return `deliverables/${inner}`;
}

function normalizeContainedRelBaseline(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const normalized = raw.trim().replace(/\\/g, '/');
  if (!normalized || CONTROL_CHAR_RE.test(normalized)) return null;
  if (normalized.includes('..') || path.isAbsolute(normalized) || /^[A-Za-z]:/.test(normalized)) {
    return null;
  }
  const inner = normalized.startsWith('baselines/')
    ? normalized.slice('baselines/'.length)
    : normalized;
  if (!inner || inner.includes('/')) return null;
  return `baselines/${inner}`;
}

function parseHistoryLine(raw: unknown): EvoLabHistoryEntry | null {
  if (!isPlainObject(raw)) return null;
  if (
    raw.schemaVersion !== EVO_LAB_HISTORY_SCHEMA_VERSION &&
    !(typeof raw.schemaVersion === 'string' && raw.schemaVersion.endsWith('-evo-history/v1'))
  ) {
    return null;
  }
  const runId = typeof raw.runId === 'string' && raw.runId.trim() ? raw.runId.trim() : null;
  const completedAtUtc =
    typeof raw.completedAtUtc === 'string' && raw.completedAtUtc.trim() ? raw.completedAtUtc.trim() : null;
  const hubSlug = typeof raw.hubSlug === 'string' && raw.hubSlug.trim() ? raw.hubSlug.trim() : null;
  const repoSlug = typeof raw.repoSlug === 'string' && raw.repoSlug.trim() ? raw.repoSlug.trim() : null;
  if (!runId || !completedAtUtc || !hubSlug || !repoSlug) return null;
  const nonNegInt = (v: unknown) =>
    typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.floor(v) : 0;
  return {
    schemaVersion: EVO_LAB_HISTORY_SCHEMA_VERSION,
    runId,
    completedAtUtc,
    hubSlug,
    repoSlug,
    commitSha: typeof raw.commitSha === 'string' && raw.commitSha.trim() ? raw.commitSha.trim() : 'unknown',
    engine: typeof raw.engine === 'string' && raw.engine.trim() ? raw.engine.trim() : 'local-zero-quota',
    score: typeof raw.score === 'number' && Number.isFinite(raw.score) ? raw.score : null,
    grade: typeof raw.grade === 'string' && raw.grade.trim() ? raw.grade.trim() : null,
    p0Count: nonNegInt(raw.p0Count),
    p1Count: nonNegInt(raw.p1Count),
    p2Count: nonNegInt(raw.p2Count),
    stagedGapCount: nonNegInt(raw.stagedGapCount),
    stagedFpCount: nonNegInt(raw.stagedFpCount),
    weldbenchCount: nonNegInt(raw.weldbenchCount),
    ...(normalizeContainedRelBaseline(raw.baselineRelPath)
      ? { baselineRelPath: normalizeContainedRelBaseline(raw.baselineRelPath) }
      : {}),
    bundleRelPath: normalizeContainedRelDeliverable(raw.bundleRelPath),
    winnerPatchRelPath: normalizeContainedRelDeliverable(raw.winnerPatchRelPath),
    autoIngested: Boolean(raw.autoIngested),
    verifiedPatch: Boolean(raw.verifiedPatch)
  };
}

/**
 * Loads permanent append-only history from `EVO_LAB_HISTORY.jsonl` merged cleanly
 * with completed runs in `BREEDING_STATE.json` (deduping duplicate bundle references
 * from legacy breeding runs while preserving every unique archived runId).
 */
export function loadEvoLabHistory(hubDir: string): EvoLabHistoryEntry[] {
  const byRunId = new Map<string, EvoLabHistoryEntry>();
  const resolvedHubDir = path.resolve(hubDir);
  const hubSlug = path.basename(resolvedHubDir);

  const historyPath = path.join(resolvedHubDir, EVO_LAB_HISTORY_FILE);
  if (fs.existsSync(historyPath)) {
    const safeHistoryPath = resolveContainedPath(resolvedHubDir, EVO_LAB_HISTORY_FILE);
    const content = fs.readFileSync(safeHistoryPath, 'utf8');
    for (const line of content.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      try {
        const entry = parseHistoryLine(JSON.parse(trimmed));
        if (entry) {
          byRunId.set(entry.runId, entry);
        }
      } catch {
        // Ignore malformed NDJSON lines safely without breaking history view.
      }
    }
  }

  // Merge legacy completed runs from BREEDING_STATE.json, deduping by (repoSlug, bundleRelPath)
  // so existing harvested wild bundles appear once each without duplicate bundle clutter.
  const breedingStatePath = path.join(resolvedHubDir, 'BREEDING_STATE.json');
  if (fs.existsSync(breedingStatePath)) {
    try {
      const safeStatePath = resolveContainedPath(resolvedHubDir, 'BREEDING_STATE.json');
      const parsed = JSON.parse(fs.readFileSync(safeStatePath, 'utf8'));
      if (isPlainObject(parsed) && Array.isArray(parsed.trackedRuns)) {
        const stateHubSlug =
          typeof parsed.hubSlug === 'string' && parsed.hubSlug.trim() ? parsed.hubSlug.trim() : hubSlug;
        const archiveByBundleKey = new Map<string, EvoLabHistoryEntry>();

        for (const run of parsed.trackedRuns) {
          if (!isPlainObject(run)) continue;
          if (String(run.status ?? '').toUpperCase() !== 'COMPLETED') continue;
          const repoSlug = typeof run.repoSlug === 'string' ? run.repoSlug.trim() : '';
          if (!repoSlug) continue;
          const completedAtUtc =
            typeof run.completedAtUtc === 'string' && run.completedAtUtc.trim()
              ? run.completedAtUtc.trim()
              : typeof run.startedAtUtc === 'string' && run.startedAtUtc.trim()
                ? run.startedAtUtc.trim()
                : '';
          if (!completedAtUtc) continue;

          const deliv = isPlainObject(run.deliverables) ? run.deliverables : {};
          const bundleRelPath = normalizeContainedRelDeliverable(deliv.bundlePath);
          const winnerPatchRelPath = normalizeContainedRelDeliverable(deliv.winnerCopyPath);
          const score =
            typeof run.fitness === 'number' && Number.isFinite(run.fitness) ? run.fitness : null;
          const childTag =
            typeof run.resultChildId === 'string' && run.resultChildId.trim()
              ? run.resultChildId.trim()
              : typeof run.lineageId === 'string' && run.lineageId.trim()
                ? run.lineageId.trim()
                : 'archive';
          const nonNegInt = (v: unknown) =>
            typeof v === 'number' && Number.isFinite(v) && v >= 0 ? Math.floor(v) : 0;

          const entry: EvoLabHistoryEntry = {
            schemaVersion: EVO_LAB_HISTORY_SCHEMA_VERSION,
            runId: `archive-${toSafeSlugSegment(repoSlug)}-${toSafeSlugSegment(childTag)}`,
            completedAtUtc,
            hubSlug: stateHubSlug,
            repoSlug,
            commitSha: childTag,
            engine: 'competition-archive',
            score,
            grade: null,
            p0Count: nonNegInt(deliv.p0Count),
            p1Count: nonNegInt(deliv.p1Count),
            p2Count: nonNegInt(deliv.p2Count),
            stagedGapCount:
              nonNegInt(deliv.gapCount) || (deliv.gapPacketPath || deliv.gapOutPath ? 1 : 0),
            stagedFpCount:
              nonNegInt(deliv.fpCount) || (deliv.fpPacketPath || deliv.fpOutPath ? 1 : 0),
            weldbenchCount:
              nonNegInt(deliv.weldbenchCount) || (deliv.weldbenchOutPath ? 1 : 0),
            bundleRelPath,
            winnerPatchRelPath,
            autoIngested: false,
            verifiedPatch: Boolean(winnerPatchRelPath)
          };

          const dedupKey = `${repoSlug.toLowerCase()}::${(bundleRelPath ?? entry.runId).toLowerCase()}`;
          const prev = archiveByBundleKey.get(dedupKey);
          if (!prev) {
            archiveByBundleKey.set(dedupKey, entry);
          } else {
            const prevTime = Date.parse(prev.completedAtUtc) || 0;
            const nextTime = Date.parse(entry.completedAtUtc) || 0;
            if (nextTime > prevTime || (nextTime === prevTime && (entry.score ?? -1) > (prev.score ?? -1))) {
              archiveByBundleKey.set(dedupKey, entry);
            }
          }
        }

        for (const entry of archiveByBundleKey.values()) {
          if (!byRunId.has(entry.runId)) {
            byRunId.set(entry.runId, entry);
          }
        }
      }
    } catch {
      // Malformed optional BREEDING_STATE.json fails soft.
    }
  }

  return [...byRunId.values()].sort((a, b) => {
    const tA = Date.parse(a.completedAtUtc) || 0;
    const tB = Date.parse(b.completedAtUtc) || 0;
    if (tB !== tA) return tB - tA;
    return b.runId.localeCompare(a.runId);
  });
}

function appendHistoryEntry(hubDir: string, entry: EvoLabHistoryEntry): void {
  const realHubDir = fs.realpathSync(path.resolve(hubDir));
  const historyPath = path.join(realHubDir, EVO_LAB_HISTORY_FILE);
  try {
    const lst = fs.lstatSync(historyPath);
    if (lst.isSymbolicLink() || !lst.isFile()) {
      throw new DashboardHttpError(403, 'History archive path must be a regular file inside the hub.');
    }
    resolveContainedPath(realHubDir, EVO_LAB_HISTORY_FILE);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    if (code !== 'ENOENT') throw err;
  }
  const serialized = `${JSON.stringify(entry)}\n`;
  fs.appendFileSync(historyPath, serialized, 'utf8');
}

export function getEvoLabEngineReadiness(stateDir: string): EvoLabEngineReadiness {
  const cfg = getEvoLabRunnerConfig(stateDir);
  let validLoopback = '';
  try {
    validLoopback = validateLocalEndpointUrl(cfg.localEndpointUrl);
  } catch {
    validLoopback = '';
  }

  return {
    defaultEngine: cfg.engine,
    hasGeminiApiKeyEnv: cfg.hasGeminiApiKeyEnv,
    localEndpointUrl: validLoopback,
    engines: [
      {
        engine: 'local-zero-quota',
        label: '$0 Baseline Recorder',
        ready: true,
        statusLabel: 'Ready',
        detail:
          'Records per-repo/per-commit ProdWeld baseline snapshots (0 AI tokens, zero circular gap injection).'
      },
      {
        engine: 'local-llm-openai-compat',
        label: 'Local LLM (Loopback)',
        ready: validLoopback.length > 0,
        statusLabel: validLoopback.length > 0 ? 'Loopback ready' : 'Needs loopback URL',
        detail:
          validLoopback.length > 0
            ? `Configured for ${validLoopback} ($0 local inference).`
            : 'Set a http://127.0.0.1 or http://localhost endpoint in Runner Preferences.'
      },
      {
        engine: 'gemini-flash-api',
        label: 'Gemini Flash API',
        ready: cfg.hasGeminiApiKeyEnv,
        statusLabel: cfg.hasGeminiApiKeyEnv ? 'Env key detected' : 'Not set',
        detail: cfg.hasGeminiApiKeyEnv
          ? 'Reads GEMINI_API_KEY from runtime env (0 subscription quota).'
          : 'Set GEMINI_API_KEY in your shell environment to enable.'
      }
    ]
  };
}

export function getEvoLabRoster(opts: {
  baseDir?: string;
  scratchRoot?: string;
  hubDir?: string;
} = {}): EvoLabRosterTarget[] {
  const { baseDir } = resolveEvoLabBaseDir(opts.baseDir);
  const scratchRoot = resolveEvoLabScratchRoot(opts.scratchRoot);
  const rawEntries = readRawRoster(baseDir, opts.hubDir);

  const lastRunByRepo = new Map<string, string>();
  if (opts.hubDir && fs.existsSync(opts.hubDir)) {
    const history = loadEvoLabHistory(opts.hubDir);
    for (const row of history) {
      const key = row.repoSlug.toLowerCase();
      if (!lastRunByRepo.has(key)) {
        lastRunByRepo.set(key, row.completedAtUtc);
      }
    }
  }

  return rawEntries.map((entry) => {
    const candidate = path.resolve(scratchRoot, entry.slug);
    let alreadyCloned = false;
    try {
      const rel = path.relative(path.resolve(scratchRoot), candidate);
      if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
        alreadyCloned =
          fs.existsSync(candidate) &&
          isRealPathInside(candidate, scratchRoot) &&
          fs.statSync(candidate).isDirectory();
      }
    } catch {
      alreadyCloned = false;
    }
    return {
      ...entry,
      alreadyCloned,
      lastRunAtUtc: lastRunByRepo.get(entry.repoSlug.toLowerCase()) ?? null
    };
  });
}

/**
 * Builds an OpSec-scrubbed per-repo / per-commit ProdWeld baseline snapshot.
 * Downstream competition harvesters subtract these already-caught findings so only
 * genuine ProdWeld blind spots become new gap proposals.
 */
export function buildProdWeldBaselineSnapshot(params: {
  recordedAtUtc: string;
  hubSlug: string;
  repoSlug: string;
  commitSha: string;
  engine: EvoLabRunnerEngine;
  report: AuditReport;
}): ProdWeldBaselineSnapshot {
  const { report } = params;
  const caughtBugClasses = new Set<string>();
  const caughtFiles = new Set<string>();

  const findings = report.findings.map((f) => {
    const cleanBugClass = scrubOpSecText(f.bugClass || 'general').trim() || 'general';
    caughtBugClasses.add(cleanBugClass);
    const rawRel = f.filePath ? scrubOpSecText(f.filePath).replace(/\\/g, '/').replace(/^\.\//, '').trim() : '';
    const safeFile =
      rawRel && !rawRel.includes('<local-path>') && !path.isAbsolute(rawRel) ? rawRel : null;
    if (safeFile) caughtFiles.add(safeFile);
    return {
      id: scrubOpSecText(f.id || cleanBugClass).slice(0, 120),
      auditorId: scrubOpSecText(f.auditorId || 'general').slice(0, 80),
      severity: f.severity,
      bugClass: cleanBugClass.slice(0, 100),
      title: scrubOpSecText(f.title || cleanBugClass).slice(0, 200),
      filePath: safeFile,
      line: typeof f.line === 'number' && Number.isInteger(f.line) && f.line > 0 ? f.line : null
    };
  });

  const cleanCommitSha = params.commitSha.trim() || 'unknown';
  return {
    schemaVersion: PRODWELD_BASELINE_SCHEMA_VERSION,
    recordedAtUtc: params.recordedAtUtc,
    hubSlug: params.hubSlug,
    repoSlug: params.repoSlug,
    commitSha: cleanCommitSha,
    shortCommitSha: cleanCommitSha.slice(0, 12),
    engine: params.engine,
    summary: {
      score: report.summary.score,
      grade: report.summary.grade,
      p0Count: report.summary.p0Count,
      p1Count: report.summary.p1Count,
      p2Count: report.summary.p2Count,
      totalFindings: findings.length
    },
    caughtBugClasses: [...caughtBugClasses].sort((a, b) => a.localeCompare(b)),
    caughtFiles: [...caughtFiles].sort((a, b) => a.localeCompare(b)),
    findings
  };
}

function buildSweepBundleMarkdown(params: {
  runId: string;
  completedAtUtc: string;
  hubSlug: string;
  repoSlug: string;
  commitSha: string;
  engine: EvoLabRunnerEngine;
  report: AuditReport;
  baselineRelPath: string;
  verifiedPatch: boolean;
  patchRelPath: string | null;
  llmNote: string | null;
}): string {
  const { report } = params;
  const topFindings = [...report.findings]
    .sort((a, b) => {
      const w = (s: AuditFinding['severity']) => (s === 'P0' ? 0 : s === 'P1' ? 1 : 2);
      return w(a.severity) - w(b.severity);
    })
    .slice(0, 15);

  const heading =
    params.engine === 'local-zero-quota'
      ? `# ProdWeld Baseline Snapshot — ${params.repoSlug}`
      : `# Evolution Lab Run & Baseline Snapshot — ${params.repoSlug}`;

  const lines: string[] = [
    heading,
    '',
    `- **Run ID:** \`${params.runId}\``,
    `- **Recorded (UTC):** ${params.completedAtUtc}`,
    `- **Hub:** \`${params.hubSlug}\``,
    `- **Commit:** \`${params.commitSha}\``,
    `- **Engine:** \`${params.engine}\``,
    `- **ProdWeld Score / Grade:** ${report.summary.score} / ${report.summary.grade}`,
    `- **Already Caught by ProdWeld:** P0=${report.summary.p0Count} · P1=${report.summary.p1Count} · P2=${report.summary.p2Count} (${report.findings.length} total)`,
    `- **Baseline Snapshot:** \`${params.baselineRelPath}\` (used to subtract already-caught bugs from competition blind spots)`,
    `- **Circular Gap Proposals Emitted:** 0 (ProdWeld's own detections are never re-queued as missing rules)`,
    `- **Verified Patch:** ${params.verifiedPatch && params.patchRelPath ? `Yes (\`${params.patchRelPath}\`)` : 'No'}`,
    ''
  ];

  if (params.llmNote) {
    lines.push('## Patch Synthesis Note', '', scrubOpSecText(params.llmNote), '');
  }

  lines.push('## Findings Already Caught by ProdWeld (Baseline)', '');
  if (topFindings.length === 0) {
    lines.push('No findings reported by ProdWeld on this commit.');
  } else {
    lines.push('| Severity | Rule Family | Location | Summary |');
    lines.push('| --- | --- | --- | --- |');
    for (const f of topFindings) {
      const loc = scrubOpSecText(
        `${(f.filePath ?? 'repo').replace(/\\/g, '/')}${typeof f.line === 'number' && f.line > 0 ? `:${f.line}` : ''}`
      ).replace(/[\r\n]+/g, ' ').replace(/\|/g, '\\|');
      const summary = scrubOpSecText(f.title).replace(/[\r\n]+/g, ' ').replace(/\|/g, '\\|');
      lines.push(`| ${f.severity} | \`${f.bugClass}\` | \`${loc}\` | ${summary} |`);
    }
  }
  lines.push('');
  return lines.join('\n');
}

function extractUnifiedDiff(text: string): string | null {
  const fenced = text.match(/```(?:diff|patch)\s*\r?\n([\s\S]*?)```/i);
  const candidate = fenced ? fenced[1]!.trim() : text.trim();
  if (candidate.includes('--- ') && candidate.includes('+++ ') && candidate.includes('@@')) {
    return `${candidate}\n`;
  }
  return null;
}

function pickHotFileExcerpts(targetDir: string, findings: readonly AuditFinding[]): string {
  const ranked = [...findings].sort((a, b) => {
    const w = (s: AuditFinding['severity']) => (s === 'P0' ? 0 : s === 'P1' ? 1 : 2);
    return w(a.severity) - w(b.severity);
  });
  const picked: string[] = [];
  const seenFiles = new Set<string>();
  for (const f of ranked) {
    if (!f.filePath) continue;
    const rel = f.filePath.replace(/\\/g, '/');
    if (seenFiles.has(rel)) continue;
    try {
      const abs = resolveContainedPath(targetDir, rel);
      const stat = fs.statSync(abs);
      if (!stat.isFile() || stat.size > 200_000) continue;
      const content = fs.readFileSync(abs, 'utf8').slice(0, MAX_FILE_EXCERPT_BYTES);
      seenFiles.add(rel);
      picked.push(
        `### File: ${rel}\nFinding (${f.severity}, ${f.bugClass}): ${scrubOpSecText(f.title)}\n\`\`\`\n${content}\n\`\`\``
      );
      if (picked.length >= MAX_HOT_FILES) break;
    } catch {
      continue;
    }
  }
  return picked.join('\n\n');
}

function idleJobState(): EvoLabRunJobState {
  return {
    jobId: null,
    mode: null,
    status: 'IDLE',
    hubSlug: null,
    engine: null,
    autoIngest: false,
    currentTargetSlug: null,
    currentTargetRepoSlug: null,
    completedCount: 0,
    totalCount: 0,
    startedAtUtc: null,
    completedAtUtc: null,
    error: null,
    lastCompletedRunIds: [],
    logs: []
  };
}

export class EvoLabZeroQuotaRunner {
  private readonly options: EvoLabZeroQuotaRunnerOptions;
  private job: EvoLabRunJobState = idleJobState();
  private abortController: AbortController | null = null;
  private activePromise: Promise<void> | null = null;

  constructor(options: EvoLabZeroQuotaRunnerOptions) {
    this.options = options;
  }

  private now(): Date {
    return (this.options.now ?? (() => new Date()))();
  }

  private pushLog(line: string, targetJob: EvoLabRunJobState = this.job): void {
    const clean = scrubOpSecText(line).slice(0, 260);
    const stamped = `[${this.now().toISOString().slice(11, 19)}] ${clean}`;
    targetJob.logs.push(stamped);
    if (targetJob.logs.length > MAX_LOG_LINES) {
      targetJob.logs.splice(0, targetJob.logs.length - MAX_LOG_LINES);
    }
  }

  getStatus(): EvoLabRunJobState {
    return {
      ...this.job,
      lastCompletedRunIds: [...this.job.lastCompletedRunIds],
      logs: [...this.job.logs]
    };
  }

  getRoster(hubSlug?: string): EvoLabRosterTarget[] {
    const { baseDir } = resolveEvoLabBaseDir(this.options.baseDir);
    let hubDir: string | undefined;
    if (hubSlug && hubSlug.trim()) {
      try {
        hubDir = resolveHubDir(baseDir, hubSlug.trim());
      } catch {
        hubDir = undefined;
      }
    }
    return getEvoLabRoster({
      baseDir,
      scratchRoot: this.options.scratchRoot,
      hubDir
    });
  }

  getEngineReadiness(): EvoLabEngineReadiness {
    return getEvoLabEngineReadiness(this.options.stateDir);
  }

  getHistory(hubSlug: string): EvoLabHistoryEntry[] {
    const { baseDir } = resolveEvoLabBaseDir(this.options.baseDir);
    if (!fs.existsSync(baseDir)) return [];
    const hubDir = resolveHubDir(baseDir, hubSlug);
    return loadEvoLabHistory(hubDir);
  }

  cancel(): EvoLabRunJobState {
    if (this.job.status === 'RUNNING' && this.abortController) {
      this.pushLog('Cancellation requested by operator.');
      this.abortController.abort();
      this.job.status = 'CANCELLED';
      this.job.completedAtUtc = this.now().toISOString();
    }
    return this.getStatus();
  }

  private validateEnginePreconditions(engine: EvoLabRunnerEngine): {
    localEndpointUrl: string;
    modelName: string;
  } {
    if (!ALLOWED_ENGINES.has(engine)) {
      throw new DashboardHttpError(
        400,
        'Invalid runner engine. Expected local-zero-quota, gemini-flash-api, or local-llm-openai-compat.'
      );
    }
    const cfg = getEvoLabRunnerConfig(this.options.stateDir);
    if (engine === 'gemini-flash-api') {
      if (!hasGeminiApiKeyEnv()) {
        throw new DashboardHttpError(
          400,
          'GEMINI_API_KEY is not set in the runtime environment. Set it before running Gemini Flash API, or switch to $0 Baseline Recorder.'
        );
      }
      return {
        localEndpointUrl: '',
        modelName: cfg.modelName || DEFAULT_GEMINI_MODEL
      };
    }
    if (engine === 'local-llm-openai-compat') {
      const validated = validateLocalEndpointUrl(cfg.localEndpointUrl);
      if (!validated) {
        throw new DashboardHttpError(
          400,
          'Local LLM loopback endpoint URL is not configured. Save http://127.0.0.1:11434/v1 or http://localhost:1234/v1 in Runner Preferences.'
        );
      }
      return {
        localEndpointUrl: validated,
        modelName: cfg.modelName || 'llama3.1'
      };
    }
    return {
      localEndpointUrl: '',
      modelName: ''
    };
  }

  startSingle(request: EvoLabStartRunRequest): EvoLabStartRunResponse {
    if (this.job.status === 'RUNNING' || this.activePromise !== null) {
      throw new DashboardHttpError(
        409,
        'An Evolution Lab wild run is already in progress. Cancel it or wait for completion.'
      );
    }
    const { baseDir } = resolveEvoLabBaseDir(this.options.baseDir);
    const { hubSlug, hubDir } = assertScopedWildHub(baseDir, request.hubSlug);

    const rawTargetSlug = typeof request.targetSlug === 'string' ? request.targetSlug.trim() : '';
    if (!rawTargetSlug || !SAFE_SLUG_RE.test(rawTargetSlug)) {
      throw new DashboardHttpError(400, 'Invalid wild target slug.');
    }

    const roster = readRawRoster(baseDir, hubDir);
    const target = roster.find((t) => t.slug === rawTargetSlug);
    if (!target) {
      throw new DashboardHttpError(400, `Target "${rawTargetSlug}" is not in the Evolution Lab roster allowlist.`);
    }

    const cfg = getEvoLabRunnerConfig(this.options.stateDir);
    const engine: EvoLabRunnerEngine = request.engine ?? cfg.engine ?? 'local-zero-quota';
    const engineCfg = this.validateEnginePreconditions(engine);
    const autoIngest = Boolean(request.autoIngest);

    this.launchJob({
      mode: 'single',
      hubSlug,
      hubDir,
      baseDir,
      targets: [target],
      engine,
      engineCfg,
      autoIngest
    });

    return { ok: true, job: this.getStatus() };
  }

  startBatch(request: EvoLabStartBatchRequest): EvoLabStartRunResponse {
    if (this.job.status === 'RUNNING' || this.activePromise !== null) {
      throw new DashboardHttpError(
        409,
        'An Evolution Lab wild run is already in progress. Cancel it or wait for completion.'
      );
    }
    if (
      typeof request.count !== 'number' ||
      !Number.isInteger(request.count) ||
      request.count < 1 ||
      request.count > MAX_BATCH_COUNT
    ) {
      throw new DashboardHttpError(400, `Batch count must be an integer between 1 and ${MAX_BATCH_COUNT}.`);
    }

    const { baseDir } = resolveEvoLabBaseDir(this.options.baseDir);
    const { hubSlug, hubDir } = assertScopedWildHub(baseDir, request.hubSlug);

    const roster = readRawRoster(baseDir, hubDir);
    if (roster.length === 0) {
      throw new DashboardHttpError(400, 'Evolution Lab target roster is empty.');
    }

    const cfg = getEvoLabRunnerConfig(this.options.stateDir);
    const engine: EvoLabRunnerEngine = request.engine ?? cfg.engine ?? 'local-zero-quota';
    const engineCfg = this.validateEnginePreconditions(engine);
    const autoIngest = Boolean(request.autoIngest);

    // Prioritize never-run targets first, then least-recently-run targets.
    const history = loadEvoLabHistory(hubDir);
    const lastRunTsByRepo = new Map<string, number>();
    for (const row of history) {
      const key = row.repoSlug.toLowerCase();
      const ts = Date.parse(row.completedAtUtc) || 0;
      const existing = lastRunTsByRepo.get(key);
      if (existing === undefined || ts > existing) {
        lastRunTsByRepo.set(key, ts);
      }
    }

    const ordered = [...roster].sort((a, b) => {
      const tA = lastRunTsByRepo.get(a.repoSlug.toLowerCase()) ?? -1;
      const tB = lastRunTsByRepo.get(b.repoSlug.toLowerCase()) ?? -1;
      if (tA !== tB) return tA - tB;
      return a.slug.localeCompare(b.slug);
    });
    const targets = ordered.slice(0, request.count);

    this.launchJob({
      mode: 'batch',
      hubSlug,
      hubDir,
      baseDir,
      targets,
      engine,
      engineCfg,
      autoIngest
    });

    return { ok: true, job: this.getStatus() };
  }

  /** Test helper to await the active background run cleanly. */
  async waitForIdle(): Promise<EvoLabRunJobState> {
    if (this.activePromise) {
      await this.activePromise;
    }
    return this.getStatus();
  }

  private launchJob(params: {
    mode: 'single' | 'batch';
    hubSlug: string;
    hubDir: string;
    baseDir: string;
    targets: ParsedRosterEntry[];
    engine: EvoLabRunnerEngine;
    engineCfg: { localEndpointUrl: string; modelName: string };
    autoIngest: boolean;
  }): void {
    const ac = new AbortController();
    this.abortController = ac;
    this.job = {
      jobId: `evolab-job-${crypto.randomBytes(4).toString('hex')}`,
      mode: params.mode,
      status: 'RUNNING',
      hubSlug: params.hubSlug,
      engine: params.engine,
      autoIngest: params.autoIngest,
      currentTargetSlug: params.targets[0]?.slug ?? null,
      currentTargetRepoSlug: params.targets[0]?.repoSlug ?? null,
      completedCount: 0,
      totalCount: params.targets.length,
      startedAtUtc: this.now().toISOString(),
      completedAtUtc: null,
      error: null,
      lastCompletedRunIds: [],
      logs: []
    };
    const jobRef = this.job;
    this.pushLog(
      `Started ${params.mode} baseline run (${params.targets.length} target(s)) using ${params.engine}.`,
      jobRef
    );

    this.activePromise = this.executeJob(params, ac.signal, jobRef).finally(() => {
      if (this.abortController === ac) {
        this.abortController = null;
      }
      if (this.job === jobRef) {
        this.activePromise = null;
      }
    });
  }

  private async executeJob(
    params: {
      mode: 'single' | 'batch';
      hubSlug: string;
      hubDir: string;
      baseDir: string;
      targets: ParsedRosterEntry[];
      engine: EvoLabRunnerEngine;
      engineCfg: { localEndpointUrl: string; modelName: string };
      autoIngest: boolean;
    },
    signal: AbortSignal,
    jobRef: EvoLabRunJobState
  ): Promise<void> {
    try {
      for (const target of params.targets) {
        if (signal.aborted) {
          jobRef.status = 'CANCELLED';
          jobRef.completedAtUtc = this.now().toISOString();
          this.pushLog('Run cancelled before starting next target.', jobRef);
          return;
        }
        jobRef.currentTargetSlug = target.slug;
        jobRef.currentTargetRepoSlug = target.repoSlug;
        this.pushLog(`Preparing target ${target.repoSlug}...`, jobRef);

        const entry = await this.executeSingleTarget(
          target,
          params.hubSlug,
          params.hubDir,
          params.baseDir,
          params.engine,
          params.engineCfg,
          params.autoIngest,
          signal,
          jobRef
        );

        jobRef.lastCompletedRunIds.push(entry.runId);
        jobRef.completedCount += 1;
        this.pushLog(
          `Archived ${target.repoSlug} @ ${entry.commitSha} (score ${entry.score ?? '—'}, P0=${entry.p0Count} P1=${entry.p1Count} P2=${entry.p2Count}).`,
          jobRef
        );
      }

      if (signal.aborted) {
        jobRef.status = 'CANCELLED';
        jobRef.completedAtUtc = this.now().toISOString();
        this.pushLog('Baseline run cancelled.', jobRef);
        return;
      }

      jobRef.status = 'COMPLETED';
      jobRef.completedAtUtc = this.now().toISOString();
      jobRef.currentTargetSlug = null;
      jobRef.currentTargetRepoSlug = null;
      this.pushLog(`Baseline run finished (${jobRef.completedCount}/${jobRef.totalCount}).`, jobRef);
    } catch (err) {
      if (isAbortError(err, signal)) {
        jobRef.status = 'CANCELLED';
        jobRef.completedAtUtc = this.now().toISOString();
        this.pushLog('Baseline run cancelled.', jobRef);
      } else {
        const message = sanitizeNetworkOrSubprocessError(err, 'Automated baseline run failed.');
        jobRef.status = 'FAILED';
        jobRef.error = message;
        jobRef.completedAtUtc = this.now().toISOString();
        this.pushLog(`Baseline run failed: ${message}`, jobRef);
      }
    }
  }

  private async ensureTargetClone(
    target: ParsedRosterEntry,
    signal: AbortSignal,
    jobRef: EvoLabRunJobState
  ): Promise<{ targetDir: string; commitSha: string }> {
    const execFn = this.options.execFn ?? defaultExecArgs;
    const scratchRoot = resolveEvoLabScratchRoot(this.options.scratchRoot);
    fs.mkdirSync(scratchRoot, { recursive: true });
    const realScratchRoot = fs.realpathSync(scratchRoot);
    const targetDir = path.resolve(realScratchRoot, target.slug);

    const rel = path.relative(realScratchRoot, targetDir);
    if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
      throw new DashboardHttpError(400, 'Target clone path escaped scratch root.');
    }

    if (!fs.existsSync(targetDir)) {
      this.pushLog(`Cloning shallow snapshot of ${target.repoSlug}...`, jobRef);
      await execFn('git', ['clone', '--depth', '1', target.repoUrl, targetDir], {
        cwd: realScratchRoot,
        timeoutMs: DEFAULT_GIT_TIMEOUT_MS,
        signal
      });
    } else {
      if (!isRealPathInside(targetDir, realScratchRoot)) {
        throw new DashboardHttpError(403, 'Existing target clone escapes scratch root via symlink or junction.');
      }
      this.pushLog(`Reusing existing local clone for ${target.repoSlug}.`, jobRef);
    }

    let safeTargetDir = targetDir;
    if (fs.existsSync(targetDir)) {
      safeTargetDir = fs.realpathSync(targetDir);
      if (!isRealPathInside(safeTargetDir, realScratchRoot)) {
        throw new DashboardHttpError(403, 'Target clone escapes scratch root.');
      }
    } else if (!this.options.execFn) {
      throw new DashboardHttpError(500, 'Target clone directory was not created.');
    }

    let commitSha = 'unknown';
    try {
      const rev = await execFn('git', ['-C', safeTargetDir, 'rev-parse', 'HEAD'], {
        cwd: safeTargetDir,
        timeoutMs: 15_000,
        signal
      });
      const parsed = rev.stdout.trim();
      if (parsed) commitSha = parsed.slice(0, 40);
    } catch (err) {
      if (isAbortError(err, signal)) throw err;
      commitSha = 'local';
    }

    if (
      target.pinnedSha &&
      commitSha !== 'unknown' &&
      commitSha !== 'local' &&
      !commitSha.toLowerCase().startsWith(target.pinnedSha.toLowerCase())
    ) {
      try {
        this.pushLog(`Checking out pinned commit ${target.pinnedSha.slice(0, 12)} for ${target.repoSlug}...`, jobRef);
        try {
          await execFn('git', ['-C', safeTargetDir, 'checkout', '--detach', target.pinnedSha], {
            cwd: safeTargetDir,
            timeoutMs: 30_000,
            signal
          });
        } catch (localCheckoutErr) {
          if (isAbortError(localCheckoutErr, signal)) throw localCheckoutErr;
          await execFn('git', ['-C', safeTargetDir, 'fetch', '--depth', '1', 'origin', target.pinnedSha], {
            cwd: safeTargetDir,
            timeoutMs: DEFAULT_GIT_TIMEOUT_MS,
            signal
          });
          await execFn('git', ['-C', safeTargetDir, 'checkout', '--detach', target.pinnedSha], {
            cwd: safeTargetDir,
            timeoutMs: 30_000,
            signal
          });
        }
        try {
          const verified = await execFn('git', ['-C', safeTargetDir, 'rev-parse', 'HEAD'], {
            cwd: safeTargetDir,
            timeoutMs: 15_000,
            signal
          });
          const verifiedSha = verified.stdout.trim();
          commitSha = verifiedSha ? verifiedSha.slice(0, 40) : target.pinnedSha;
        } catch (revErr) {
          if (isAbortError(revErr, signal)) throw revErr;
          commitSha = target.pinnedSha;
        }
      } catch (err) {
        if (isAbortError(err, signal)) throw err;
        this.pushLog(`Pinned checkout skipped; recording baseline at ${commitSha.slice(0, 12)}.`, jobRef);
      }
    }

    return { targetDir: safeTargetDir, commitSha };
  }

  private async synthesizeAndVerifyPatch(params: {
    target: ParsedRosterEntry;
    targetDir: string;
    report: AuditReport;
    engine: EvoLabRunnerEngine;
    engineCfg: { localEndpointUrl: string; modelName: string };
    signal: AbortSignal;
    jobRef: EvoLabRunJobState;
  }): Promise<{ patchText: string | null; verified: boolean; note: string }> {
    const excerpts = pickHotFileExcerpts(params.targetDir, params.report.findings);
    if (!excerpts) {
      return { patchText: null, verified: false, note: 'No readable hotspot source files found for patch synthesis.' };
    }

    const fetchFn = this.options.fetchFn ?? fetch;
    const prompt = [
      `You are proposing a minimal, safe unified diff patch to fix the highest-severity issue in ${params.target.repoSlug}.`,
      'Output ONLY a single ```diff fenced unified diff (relative paths from repo root) or "NO_PATCH".',
      '',
      excerpts
    ].join('\n');

    let responseText = '';
    const timeoutSignal = AbortSignal.timeout(
      params.engine === 'local-llm-openai-compat'
        ? DEFAULT_LOCAL_LLM_TIMEOUT_MS
        : DEFAULT_LLM_TIMEOUT_MS
    );
    const combinedSignal = AbortSignal.any([params.signal, timeoutSignal]);

    if (params.engine === 'local-llm-openai-compat') {
      const endpoint = params.engineCfg.localEndpointUrl;
      this.pushLog(`Requesting patch draft from loopback LLM at ${endpoint}...`, params.jobRef);
      let resp: Response;
      try {
        resp = await fetchFn(`${endpoint}/chat/completions`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            model: params.engineCfg.modelName,
            temperature: 0.1,
            messages: [
              { role: 'system', content: 'Return a minimal unified diff patch fixing the reported bug.' },
              { role: 'user', content: prompt }
            ]
          }),
          signal: combinedSignal
        });
      } catch (err) {
        if (isAbortError(err, params.signal)) throw err;
        throw new DashboardHttpError(
          502,
          `Local LLM server unreachable at ${endpoint}. Start Ollama or LM Studio, or switch to $0 Baseline Recorder.`
        );
      }
      if (!resp.ok) {
        throw new DashboardHttpError(
          502,
          `Local LLM server returned HTTP ${resp.status} at ${endpoint}. Check model "${params.engineCfg.modelName}" or switch to $0 Baseline Recorder.`
        );
      }
      const data = (await resp.json()) as { choices?: Array<{ message?: { content?: string } }> };
      responseText = data.choices?.[0]?.message?.content ?? '';
    } else if (params.engine === 'gemini-flash-api') {
      const apiKey = process.env.GEMINI_API_KEY?.trim() ?? '';
      if (!apiKey) {
        throw new DashboardHttpError(400, 'GEMINI_API_KEY is not set in the runtime environment.');
      }
      const modelId = /^[a-z0-9][a-z0-9.-]{0,63}$/i.test(params.engineCfg.modelName)
        ? params.engineCfg.modelName
        : DEFAULT_GEMINI_MODEL;
      const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(modelId)}:generateContent`;
      this.pushLog(`Requesting patch draft from Gemini Flash API (${modelId})...`, params.jobRef);
      const resp = await fetchFn(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-goog-api-key': apiKey
        },
        body: JSON.stringify({
          contents: [{ parts: [{ text: prompt }] }],
          generationConfig: { temperature: 0.1 }
        }),
        signal: combinedSignal
      });
      if (!resp.ok) {
        throw new DashboardHttpError(502, `Gemini Flash API returned HTTP ${resp.status}.`);
      }
      const data = (await resp.json()) as {
        candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
      };
      responseText = data.candidates?.[0]?.content?.parts?.[0]?.text ?? '';
    }

    const diff = extractUnifiedDiff(responseText);
    if (!diff) {
      return { patchText: null, verified: false, note: 'LLM did not return a unified diff patch.' };
    }

    const diffSafety = validateSafeUnifiedDiff(diff);
    if (!diffSafety.ok) {
      return { patchText: null, verified: false, note: `Rejected unsafe patch draft: ${diffSafety.reason}` };
    }

    const safeTest = parseSafeTestCommand(params.target.testCmd);
    if (!safeTest) {
      return { patchText: null, verified: false, note: 'Patch draft returned, but target test command is not in the safe non-shell allowlist.' };
    }

    // Verify patch strictly in an isolated temp copy so target clone stays untouched.
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pw-evolab-verify-'));
    const execFn = this.options.execFn ?? defaultExecArgs;
    const verifyRepoDir = path.join(tempDir, 'repo');
    const sourceNodeModules = path.join(params.targetDir, 'node_modules');
    const targetNodeModules = path.join(verifyRepoDir, 'node_modules');
    let linkedNodeModules = false;
    try {
      const patchFile = path.join(tempDir, 'candidate.patch');
      fs.writeFileSync(patchFile, diff, 'utf8');
      await execFn('git', ['-C', params.targetDir, 'apply', '--check', patchFile], {
        cwd: params.targetDir,
        timeoutMs: 15_000,
        signal: params.signal
      });
      await execFn('git', ['clone', '--local', '--no-hardlinks', params.targetDir, verifyRepoDir], {
        cwd: tempDir,
        timeoutMs: 60_000,
        signal: params.signal
      });
      await execFn('git', ['-C', verifyRepoDir, 'apply', patchFile], {
        cwd: verifyRepoDir,
        timeoutMs: 15_000,
        signal: params.signal
      });
      if (fs.existsSync(sourceNodeModules) && !fs.existsSync(targetNodeModules)) {
        try {
          fs.symlinkSync(
            sourceNodeModules,
            targetNodeModules,
            process.platform === 'win32' ? 'junction' : 'dir'
          );
          linkedNodeModules = true;
        } catch {
          // Non-fatal: target test suite may not require linked node_modules
        }
      }
      this.pushLog(`Verifying candidate patch with "${safeTest.cmd} ${safeTest.args.join(' ')}"...`, params.jobRef);
      await execFn(safeTest.cmd, safeTest.args, {
        cwd: verifyRepoDir,
        timeoutMs: DEFAULT_TEST_TIMEOUT_MS,
        signal: params.signal
      });
      return {
        patchText: scrubOpSecText(diff),
        verified: true,
        note: 'Candidate unified diff applied cleanly and passed target test suite.'
      };
    } catch (err) {
      if (isAbortError(err, params.signal)) throw err;
      return {
        patchText: null,
        verified: false,
        note: `Candidate patch failed verification: ${sanitizeNetworkOrSubprocessError(err, 'patch check or tests failed')}.`
      };
    } finally {
      try {
        if (linkedNodeModules || fs.lstatSync(targetNodeModules).isSymbolicLink()) {
          fs.unlinkSync(targetNodeModules);
        }
      } catch {
        // Best-effort unlink before removing tempDir
      }
      try {
        fs.rmSync(tempDir, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 });
      } catch {
        // Best-effort cleanup
      }
    }
  }

  private async executeSingleTarget(
    target: ParsedRosterEntry,
    hubSlug: string,
    hubDir: string,
    baseDir: string,
    engine: EvoLabRunnerEngine,
    engineCfg: { localEndpointUrl: string; modelName: string },
    autoIngest: boolean,
    signal: AbortSignal,
    jobRef: EvoLabRunJobState
  ): Promise<EvoLabHistoryEntry> {
    const { targetDir, commitSha } = await this.ensureTargetClone(target, signal, jobRef);
    throwIfAborted(signal);

    this.pushLog(`Running baseline static audit on ${target.repoSlug}...`, jobRef);
    const report = this.options.auditRunner
      ? await this.options.auditRunner(targetDir, target.repoSlug, signal)
      : await runAudit({
          tier: 'push',
          repoPath: targetDir,
          label: target.repoSlug,
          signal,
          skipGitHistory: true
        });
    throwIfAborted(signal);

    let patchText: string | null = null;
    let verifiedPatch = false;
    let llmNote: string | null = null;
    if (engine === 'local-llm-openai-compat' || engine === 'gemini-flash-api') {
      const synthesized = await this.synthesizeAndVerifyPatch({
        target,
        targetDir,
        report,
        engine,
        engineCfg,
        signal,
        jobRef
      });
      throwIfAborted(signal);
      patchText = synthesized.patchText;
      verifiedPatch = synthesized.verified;
      llmNote = synthesized.note;
    }

    const completedDate = this.now();
    const completedAtUtc = completedDate.toISOString();
    const stamp = formatCompactUtcStamp(completedDate);
    const shortRunId = crypto.randomBytes(4).toString('hex');
    const safeRepo = toSafeSlugSegment(target.repoSlug);
    const safeSha = toSafeSlugSegment(commitSha.slice(0, 12) || 'unknown');
    const runId = `baseline-${safeRepo}-${stamp}-${shortRunId}`;

    const deliverablesDir = ensureSafeSubdir(hubDir, 'deliverables');
    const baselinesDir = ensureSafeSubdir(hubDir, EVO_LAB_BASELINES_REL_DIR);
    const stagingDir = ensureSafeSubdir(hubDir, 'staging/audit-bridge');

    const bundleFileName = `${safeRepo}-baseline-${stamp}-${shortRunId}-BUNDLE.md`;
    const bundleRelPath = `deliverables/${bundleFileName}`;
    let winnerPatchRelPath: string | null = null;

    if (verifiedPatch && patchText) {
      const patchFileName = `${safeRepo}-baseline-${stamp}-${shortRunId}-WINNER.patch`;
      winnerPatchRelPath = `deliverables/${patchFileName}`;
      fs.writeFileSync(path.join(deliverablesDir, patchFileName), patchText, {
        encoding: 'utf8',
        flag: 'wx'
      });
    }

    // Record clean per-repo/per-commit ProdWeld baseline snapshot (NEVER emit ProdWeld's own findings as missing-rule gaps).
    const baselineSnapshot = buildProdWeldBaselineSnapshot({
      recordedAtUtc: completedAtUtc,
      hubSlug,
      repoSlug: target.repoSlug,
      commitSha,
      engine,
      report
    });
    const baselineFileName = `prodweld-baseline-${safeRepo}-${safeSha}.json`;
    const baselineRelPath = `${EVO_LAB_BASELINES_REL_DIR}/${baselineFileName}`;
    const baselineTargetPath = path.join(baselinesDir, baselineFileName);
    const baselineTmpPath = `${baselineTargetPath}.${process.pid}.${shortRunId}.tmp`;
    fs.writeFileSync(baselineTmpPath, `${JSON.stringify(baselineSnapshot, null, 2)}\n`, 'utf8');
    fs.renameSync(baselineTmpPath, baselineTargetPath);
    this.pushLog(
      `Recorded ProdWeld baseline ${baselineFileName} (${baselineSnapshot.summary.totalFindings} already-caught finding(s); 0 circular gaps emitted).`,
      jobRef
    );

    const bundleMd = buildSweepBundleMarkdown({
      runId,
      completedAtUtc,
      hubSlug,
      repoSlug: target.repoSlug,
      commitSha,
      engine,
      report,
      baselineRelPath,
      verifiedPatch,
      patchRelPath: winnerPatchRelPath,
      llmNote
    });
    fs.writeFileSync(path.join(deliverablesDir, bundleFileName), bundleMd, {
      encoding: 'utf8',
      flag: 'wx'
    });

    // Optional auto-ingest only processes genuine pre-existing external staged packets (never circular baseline findings).
    let autoIngested = false;
    const existingExternalPackets = fs
      .readdirSync(stagingDir, { withFileTypes: true })
      .filter((e) => e.isFile() && /^(?:outgoing-|weldbench-candidates-).*\.json$/i.test(e.name));
    if (autoIngest && existingExternalPackets.length > 0) {
      this.pushLog(
        `Auto-ingesting ${existingExternalPackets.length} existing staged blind-spot/WeldBench packet(s)...`,
        jobRef
      );
      try {
        const ingestResult = await ingestEvoLabStagingToBridge(
          hubSlug,
          this.options.workspaceRoot ?? process.cwd(),
          {
            baseDir,
            exchangeDir: this.options.exchangeDir,
            now: () => this.now().toISOString()
          }
        );
        autoIngested = true;
        const wbNew = ingestResult.weldbench?.ingestedNew ?? 0;
        const wbLog = wbNew > 0 ? `, +${wbNew} new WeldBench candidate(s)` : '';
        this.pushLog(
          `Bridge ingest done (+${ingestResult.gaps.ingestedNew} new gap(s), +${ingestResult.gaps.mergedExisting} merged${wbLog}).`,
          jobRef
        );
      } catch (err) {
        const msg = sanitizeNetworkOrSubprocessError(err, 'bridge ingest failed');
        this.pushLog(`Auto-ingest skipped after archive (${msg}).`, jobRef);
      }
    } else if (autoIngest) {
      this.pushLog('Baseline recorded cleanly; 0 external blind-spot packets staged to ingest.', jobRef);
    }

    const entry: EvoLabHistoryEntry = {
      schemaVersion: EVO_LAB_HISTORY_SCHEMA_VERSION,
      runId,
      completedAtUtc,
      hubSlug,
      repoSlug: target.repoSlug,
      commitSha: commitSha.slice(0, 12),
      engine,
      score: report.summary.score,
      grade: report.summary.grade,
      p0Count: report.summary.p0Count,
      p1Count: report.summary.p1Count,
      p2Count: report.summary.p2Count,
      stagedGapCount: 0,
      stagedFpCount: 0,
      weldbenchCount: 0,
      baselineRelPath,
      bundleRelPath,
      winnerPatchRelPath,
      autoIngested,
      verifiedPatch
    };

    appendHistoryEntry(hubDir, entry);

    // Fail-soft live feed sync if breed-lab.mjs exists in this hub root.
    try {
      if (this.options.feedSyncFn) {
        this.options.feedSyncFn(hubSlug);
      } else if (fs.existsSync(path.join(baseDir, 'scripts', 'breed-lab.mjs'))) {
        syncEvoLabFeedsLocal(hubSlug, { baseDir, stateDir: this.options.stateDir });
      }
    } catch {
      this.pushLog('Feed sync skipped (archive and history saved cleanly).', jobRef);
    }

    return entry;
  }
}

let defaultRunnerInstance: EvoLabZeroQuotaRunner | null = null;
let defaultRunnerKey = '';

function getDefaultRunner(opts?: Partial<EvoLabZeroQuotaRunnerOptions>): EvoLabZeroQuotaRunner {
  const nextKey = `${opts?.stateDir ?? ''}|${opts?.baseDir ?? ''}|${opts?.scratchRoot ?? ''}`;
  if (
    !defaultRunnerInstance ||
    (opts?.stateDir && nextKey !== defaultRunnerKey && defaultRunnerInstance.getStatus().status !== 'RUNNING')
  ) {
    defaultRunnerInstance = new EvoLabZeroQuotaRunner({
      stateDir: opts?.stateDir ?? path.join(os.tmpdir(), 'prodweld-evolab-state'),
      baseDir: opts?.baseDir,
      scratchRoot: opts?.scratchRoot,
      workspaceRoot: opts?.workspaceRoot,
      exchangeDir: opts?.exchangeDir,
      auditRunner: opts?.auditRunner,
      execFn: opts?.execFn,
      fetchFn: opts?.fetchFn,
      now: opts?.now
    });
    defaultRunnerKey = nextKey;
  }
  return defaultRunnerInstance;
}

export function getEvoLabRunStatus(): EvoLabRunJobState {
  return defaultRunnerInstance ? defaultRunnerInstance.getStatus() : idleJobState();
}

export function startWildTargetRun(
  request: EvoLabStartRunRequest,
  opts: EvoLabZeroQuotaRunnerOptions
): EvoLabStartRunResponse {
  return getDefaultRunner(opts).startSingle(request);
}

export function startWildBatchRun(
  request: EvoLabStartBatchRequest,
  opts: EvoLabZeroQuotaRunnerOptions
): EvoLabStartRunResponse {
  return getDefaultRunner(opts).startBatch(request);
}

export function cancelActiveWildRun(): EvoLabRunJobState {
  return defaultRunnerInstance ? defaultRunnerInstance.cancel() : idleJobState();
}
