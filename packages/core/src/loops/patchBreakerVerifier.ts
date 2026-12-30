import { exec, execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { sha256Buffer } from '../autofix/rollbackJournal.js';
import { BUG_CLASS_FAMILY_MAP } from '../exchange/bugClassFamilyMap.js';
import { ingestFalsePositives } from '../exchange/fpQueue.js';
import { ingestGapProposals, resolveExchangeDir } from '../exchange/gapQueue.js';
import {
  AUDIT_EXCHANGE_SCHEMA_VERSION,
  normalizeExchangeTarget,
  type FalsePositiveProposal,
  type RuleGapProposal
} from '../exchange/schema.js';
import { diffReports } from '../report/diff.js';
import { sanitizeTextForWeldShield } from '../report/sanitization.js';
import { DEFAULT_IGNORE_DIRS, loadProdWeldConfig, runAudit } from '../runner/runAudit.js';
import type { AuditFinding, AuditReport, FindingSeverity } from '../types.js';
import { inspectDiffPolicyForFile } from './reproPatchLoop.js';

export interface PatchBreakerCommandResult {
  exitCode: number;
  output: string;
}

export interface PatchBreakerConfirmedFpInput {
  auditorId: string;
  ruleId: string;
  ruleFamily?: string;
  severity?: FindingSeverity;
  reason: string;
  snippet?: string;
  target?: string;
}

export interface PatchBreakerOptions {
  repoPath: string;
  /** Path to unified .patch file (mutually exclusive with prRange / patchContent). */
  patchFile?: string;
  /** Inline unified diff text (alternative to patchFile / prRange). */
  patchContent?: string;
  /** Git ref range (e.g. "main..HEAD" or "HEAD~1..HEAD"). */
  prRange?: string;
  /** Optional repro command (strictly gated behind trustTargetScripts === true). */
  reproCmd?: string;
  /** Allow executing reproCmd inside isolated snapshot. Default false (untrusted-repo-script-guard). */
  trustTargetScripts?: boolean;
  /** Optional explicit bugClass IDs targeted by this patch (merged with auto-resolved bugClasses). */
  bugClasses?: readonly string[];
  /** Audit tier for baseline and patched snapshots (default 'fast'). */
  tier?: 'fast' | 'push';
  /** Write privacy-scrubbed audit-exchange/v1 entries on surviving sibling patterns or confirmed FPs. Default false. */
  recordExchange?: boolean;
  /** Optional audit-exchange directory (default <repoPath>/audit-exchange). */
  exchangeDir?: string;
  /** Optional confirmed false-positive metadata to record into fp-inbox.json when recordExchange is true. */
  confirmedFalsePositive?: PatchBreakerConfirmedFpInput;
  /** Optional max changed files budget. */
  maxChangedFiles?: number;
  /** Optional max changed lines budget. */
  maxChangedLines?: number;
  /** Optional custom command executor for unit tests. */
  runCommand?: (cmd: string, cwd: string) => Promise<PatchBreakerCommandResult>;
  now?: () => string;
}

export interface SurvivingSiblingEntry {
  bugClass: string;
  auditorId: string;
  severity: FindingSeverity;
  filePath: string;
  line?: number;
  title: string;
}

export interface PatchBreakerGateResult {
  name: 'diff-policy' | 'break-it-proof' | 'sibling-sweep' | 'zero-regression';
  status: 'PASSED' | 'FAILED' | 'SKIPPED';
  detail: string;
  violations?: string[];
}

export interface PatchBreakerResult {
  ok: boolean;
  verdict: 'VERIFIED_PASS' | 'BREAKER_REJECTED';
  reason: string;
  patchSource: 'patch-file' | 'patch-content' | 'pr-range';
  baseRef: string;
  touchedFiles: string[];
  changedLines: number;
  targetedBugClasses: string[];
  gates: {
    diffPolicy: PatchBreakerGateResult;
    breakItProof: PatchBreakerGateResult;
    siblingSweep: PatchBreakerGateResult;
    zeroRegression: PatchBreakerGateResult;
  };
  survivingSiblings: SurvivingSiblingEntry[];
  newBlockingRegressions: Array<{
    bugClass: string;
    auditorId: string;
    severity: FindingSeverity;
    filePath?: string;
    line?: number;
    title: string;
  }>;
  resolvedFindingsCount: number;
  scoreBefore: number;
  scoreAfter: number;
  breakItSha256?: {
    revertedFiles: string[];
    patchedHash: string;
    revertedHash: string;
    restoredHash: string;
  };
  exchangeRecorded?: {
    gapsIngested: number;
    fpsIngested: number;
    exchangeDir: string;
  };
}

const SAFE_GIT_REF_RANGE_RE =
  /^[A-Za-z0-9][A-Za-z0-9._/@^~-]*\.\.\.?[A-Za-z0-9][A-Za-z0-9._/@^~-]*$/;
const TEST_FILE_RE = /\.(?:test|spec)\.[cm]?[jt]sx?$/i;

function normalizePosix(relPath: string): string {
  return relPath.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '');
}

function unquoteGitDiffPath(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length >= 2 && trimmed.startsWith('"') && trimmed.endsWith('"')) {
    return trimmed
      .slice(1, -1)
      .replace(/\\"/g, '"')
      .replace(/\\\\/g, '\\');
  }
  return trimmed;
}

function validatePatchRelPath(raw: string): string {
  const cleaned = unquoteGitDiffPath(raw).replace(/^[ab]\//, '');
  if (!cleaned || cleaned === '/dev/null') return '';
  if (cleaned.includes('\0')) {
    throw new Error(`Unsafe patch path containing null byte: "${cleaned}"`);
  }
  if (path.isAbsolute(cleaned) || /^[A-Za-z]:/.test(cleaned) || cleaned.startsWith('/') || cleaned.startsWith('\\')) {
    throw new Error(`Unsafe absolute/drive path in patch: "${cleaned}"`);
  }
  const segs = cleaned.split(/[\\/]+/);
  if (segs.some((s) => s === '..')) {
    throw new Error(`Path traversal rejected in patch: "${cleaned}"`);
  }
  return normalizePosix(cleaned);
}

function parseDiffGitFallbackPaths(rawLine: string): string[] {
  const rest = rawLine.slice('diff --git '.length).trim();
  // Quoted pair: "a/..." "b/..."
  const quoted = /^"((?:[^"\\]|\\.)+)"\s+"((?:[^"\\]|\\.)+)"$/.exec(rest);
  if (quoted) {
    return [validatePatchRelPath(`"${quoted[1]!}"`), validatePatchRelPath(`"${quoted[2]!}"`)].filter(Boolean);
  }
  // Common unquoted same-path case: a/<p> b/<p> (handles spaces and even ` b/` inside <p>!)
  if (rest.startsWith('a/')) {
    const half = Math.floor((rest.length - 1) / 2);
    if (rest.length % 2 === 1 && rest[half] === ' ') {
      const left = rest.slice(0, half);
      const right = rest.slice(half + 1);
      if (left.startsWith('a/') && right.startsWith('b/') && left.slice(2) === right.slice(2)) {
        const p = validatePatchRelPath(left);
        return p ? [p] : [];
      }
    }
    // Fallback for unquoted rename without `rename from`/`rename to`: split on last ` b/`
    const splitIdx = rest.lastIndexOf(' b/');
    if (splitIdx > 2) {
      return [
        validatePatchRelPath(rest.slice(0, splitIdx)),
        validatePatchRelPath(rest.slice(splitIdx + 1))
      ].filter(Boolean);
    }
  }
  return [];
}

/**
 * Extracts normalized POSIX relative file paths touched by a unified git diff.
 * Prefers unambiguous `---`/`+++` and `rename`/`copy` headers, falling back to `diff --git`
 * only for sections without those headers (e.g. pure binary or mode-only diffs).
 */
export function extractTouchedFilesFromUnifiedDiff(diffText: string): string[] {
  const files = new Set<string>();
  let pendingGitHeader: string | null = null;
  let sectionRecordedExplicit = false;

  const flushPendingGitHeader = (): void => {
    if (pendingGitHeader && !sectionRecordedExplicit) {
      for (const p of parseDiffGitFallbackPaths(pendingGitHeader)) {
        files.add(p);
      }
    }
    pendingGitHeader = null;
    sectionRecordedExplicit = false;
  };

  for (const rawLine of diffText.split(/\r?\n/)) {
    if (rawLine.startsWith('diff --git ')) {
      flushPendingGitHeader();
      pendingGitHeader = rawLine;
      continue;
    }
    const renameOrCopy = /^(?:rename|copy) (?:from|to) (.+)$/.exec(rawLine);
    if (renameOrCopy) {
      const p = validatePatchRelPath(renameOrCopy[1]!);
      if (p) {
        files.add(p);
        sectionRecordedExplicit = true;
      }
      continue;
    }
    const plusHeader = /^\+\+\+ ([^\t\r\n]+)/.exec(rawLine);
    if (plusHeader && plusHeader[1]!.trim() !== '/dev/null') {
      const p = validatePatchRelPath(plusHeader[1]!);
      if (p) {
        files.add(p);
        sectionRecordedExplicit = true;
      }
      continue;
    }
    const minusHeader = /^--- ([^\t\r\n]+)/.exec(rawLine);
    if (minusHeader && minusHeader[1]!.trim() !== '/dev/null') {
      const p = validatePatchRelPath(minusHeader[1]!);
      if (p) {
        files.add(p);
        sectionRecordedExplicit = true;
      }
    }
  }
  flushPendingGitHeader();
  return [...files].sort();
}

function linkNodeModulesJunctionSafe(srcRepo: string, snapshotDir: string): string | undefined {
  const srcNm = path.join(srcRepo, 'node_modules');
  const dstNm = path.join(snapshotDir, 'node_modules');
  if (!fs.existsSync(srcNm) || fs.existsSync(dstNm)) return undefined;

  if (process.platform === 'win32') {
    const safeForCmd = !/["\r\n]/.test(dstNm) && !/["\r\n]/.test(srcNm);
    if (safeForCmd) {
      try {
        const res = spawnSync(
          process.env.ComSpec || 'cmd.exe',
          ['/d', '/s', '/c', `"mklink /J "${dstNm}" "${srcNm}""`],
          { stdio: 'ignore', windowsHide: true, windowsVerbatimArguments: true, timeout: 10_000 }
        );
        if (res.status === 0 && fs.existsSync(dstNm)) return dstNm;
      } catch {
        // Fall through to Node symlinkSync('junction')
      }
    }
    try {
      fs.symlinkSync(srcNm, dstNm, 'junction');
      if (fs.existsSync(dstNm)) return dstNm;
    } catch {
      return undefined;
    }
    return undefined;
  }

  try {
    fs.symlinkSync(srcNm, dstNm, 'dir');
    return dstNm;
  } catch {
    return undefined;
  }
}

/**
 * Tears down a Windows NTFS junction safely via `cmd /c rmdir` (or symlink unlink on POSIX)
 * BEFORE recursive temp-dir deletion so the caller's `node_modules` is never touched.
 */
export function removeJunctionSafe(junctionPath: string | undefined): void {
  if (!junctionPath) return;
  let exists = false;
  try {
    fs.lstatSync(junctionPath);
    exists = true;
  } catch {
    exists = false;
  }
  if (!exists) return;

  if (process.platform === 'win32' && !/["\r\n]/.test(junctionPath)) {
    try {
      const res = spawnSync(
        process.env.ComSpec || 'cmd.exe',
        ['/d', '/s', '/c', `"rmdir "${junctionPath}""`],
        { stdio: 'ignore', windowsHide: true, windowsVerbatimArguments: true, timeout: 10_000 }
      );
      if (res.status === 0) return;
    } catch {
      // Fallback to unlink/rmdir if cmd /c rmdir was unavailable
    }
  }
  try {
    fs.unlinkSync(junctionPath);
  } catch {
    try {
      fs.rmdirSync(junctionPath);
    } catch {
      // ignore
    }
  }
}

function defaultRunSnapshotCommand(
  cmd: string,
  cwd: string
): Promise<PatchBreakerCommandResult> {
  return new Promise((resolve) => {
    const localNm = path.join(cwd, 'node_modules');
    const binDir = path.join(localNm, '.bin');
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      ...(fs.existsSync(binDir)
        ? { PATH: `${binDir}${path.delimiter}${process.env.PATH ?? ''}` }
        : {})
    };

    try {
      exec(
        cmd,
        { cwd, env, timeout: 90_000, maxBuffer: 10 * 1024 * 1024, windowsHide: true },
        (err, stdout, stderr) => {
          const exitCode =
            !err
              ? 0
              : typeof (err as NodeJS.ErrnoException & { code?: number | string }).code === 'number'
                ? ((err as NodeJS.ErrnoException & { code: number }).code)
                : 1;
          resolve({
            exitCode,
            output: `${stdout ?? ''}\n${stderr ?? ''}`.trim().slice(0, 1500)
          });
        }
      );
    } catch (err) {
      resolve({
        exitCode: 1,
        output: err instanceof Error ? err.message : String(err)
      });
    }
  });
}

function computeCombinedFilesSha256(
  rootDir: string,
  relFiles: readonly string[]
): string {
  const parts: string[] = [];
  for (const rel of [...relFiles].sort()) {
    const abs = path.join(rootDir, ...rel.split('/'));
    if (fs.existsSync(abs) && fs.statSync(abs).isFile()) {
      parts.push(`${rel}:${sha256Buffer(fs.readFileSync(abs))}`);
    } else {
      parts.push(`${rel}:MISSING`);
    }
  }
  return sha256Buffer(Buffer.from(parts.join('\n'), 'utf8'));
}

function writeSnapshotFileState(
  rootDir: string,
  relPath: string,
  bytes: Buffer | null
): void {
  const abs = path.join(rootDir, ...relPath.split('/'));
  if (bytes === null) {
    if (fs.existsSync(abs)) {
      fs.unlinkSync(abs);
    }
  } else {
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, bytes);
  }
}

function extractGitArchiveSnapshot(
  repoRoot: string,
  baseRef: string,
  tarPath: string,
  snapshotDir: string
): void {
  fs.mkdirSync(snapshotDir, { recursive: true });
  execFileSync(
    'git',
    ['-C', repoRoot, 'archive', '--format=tar', `--output=${tarPath}`, baseRef],
    { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true, timeout: 30_000 }
  );
  execFileSync('tar', ['-xf', tarPath, '-C', snapshotDir], {
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
    timeout: 30_000
  });
}

function makeRejectedResult(
  patchSource: PatchBreakerResult['patchSource'],
  baseRef: string,
  reason: string,
  partial?: Partial<PatchBreakerResult>
): PatchBreakerResult {
  const defaultSkip = (name: PatchBreakerGateResult['name']): PatchBreakerGateResult => ({
    name,
    status: 'SKIPPED',
    detail: 'Skipped due to earlier failure.'
  });
  return {
    ok: false,
    verdict: 'BREAKER_REJECTED',
    reason,
    patchSource,
    baseRef,
    touchedFiles: [],
    changedLines: 0,
    targetedBugClasses: [],
    gates: {
      diffPolicy: defaultSkip('diff-policy'),
      breakItProof: defaultSkip('break-it-proof'),
      siblingSweep: defaultSkip('sibling-sweep'),
      zeroRegression: defaultSkip('zero-regression')
    },
    survivingSiblings: [],
    newBlockingRegressions: [],
    resolvedFindingsCount: 0,
    scoreBefore: 0,
    scoreAfter: 0,
    ...partial
  };
}

/**
 * Track 2C — "1 Fixer + 1 Ruthless Breaker" Patch Verifier (`verify:patch` / `prodweld_verify_patch`):
 * Runs a candidate patch or PR diff inside an isolated `git archive` snapshot (never mutating the caller's repo)
 * through 4 Ruthless Breaker Gates:
 *   Gate 1 — Diff & Test-Weakening Policy (forbidden markers, deleted assertions, assertion-count drop)
 *   Gate 2 — Optional Break-It-On-Purpose Proof (--repro gated behind --trust-target-scripts + SHA-256 revert/restore)
 *   Gate 3 — Automatic Sibling-File Sweep (flags untouched sibling files retaining targeted bugClass)
 *   Gate 4 — Zero-Regression Audit Diff (fails on any newly introduced P0/P1 finding)
 */
export async function verifyPatchWithBreaker(
  opts: PatchBreakerOptions
): Promise<PatchBreakerResult> {
  const repoRoot = path.resolve(opts.repoPath);
  const now = opts.now ?? (() => new Date().toISOString());
  const tier = opts.tier ?? 'fast';
  const trustTargetScripts = opts.trustTargetScripts ?? false;

  const sourceCount =
    (opts.patchFile ? 1 : 0) + (opts.patchContent !== undefined ? 1 : 0) + (opts.prRange ? 1 : 0);
  if (sourceCount !== 1) {
    return makeRejectedResult(
      opts.prRange ? 'pr-range' : opts.patchFile ? 'patch-file' : 'patch-content',
      'HEAD',
      'Specify exactly one patch input: patchFile (--patch), patchContent, or prRange (--pr <base>..<head>).'
    );
  }

  let patchSource: PatchBreakerResult['patchSource'];
  let baseRef = 'HEAD';
  let patchText = '';

  try {
    if (opts.prRange) {
      patchSource = 'pr-range';
      const trimmedRange = opts.prRange.trim();
      if (!SAFE_GIT_REF_RANGE_RE.test(trimmedRange) || trimmedRange.startsWith('-')) {
        return makeRejectedResult(
          patchSource,
          'HEAD',
          `Invalid or unsafe git ref range "${opts.prRange}". Expected "<base>..<head>".`
        );
      }
      const isThreeDot = trimmedRange.includes('...');
      const rangeParts = trimmedRange.split(isThreeDot ? '...' : '..');
      const leftRef = rangeParts[0]!;
      const rightRef = rangeParts[1]!;
      baseRef = isThreeDot
        ? execFileSync(
            'git',
            ['-C', repoRoot, 'merge-base', leftRef, rightRef],
            { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true, timeout: 15_000 }
          ).trim()
        : leftRef;
      patchText = execFileSync(
        'git',
        ['-C', repoRoot, 'diff', '--no-ext-diff', trimmedRange],
        { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true, timeout: 30_000 }
      );
    } else if (opts.patchFile) {
      patchSource = 'patch-file';
      const absPatch = path.resolve(opts.patchFile);
      if (!fs.existsSync(absPatch) || !fs.statSync(absPatch).isFile()) {
        return makeRejectedResult(
          patchSource,
          baseRef,
          `Patch file not found: "${opts.patchFile}".`
        );
      }
      patchText = fs.readFileSync(absPatch, 'utf8');
    } else {
      patchSource = 'patch-content';
      patchText = opts.patchContent ?? '';
    }
  } catch (err) {
    return makeRejectedResult(
      opts.prRange ? 'pr-range' : opts.patchFile ? 'patch-file' : 'patch-content',
      baseRef,
      `Failed to read patch input: ${err instanceof Error ? err.message : String(err)}`
    );
  }

  if (!patchText.trim()) {
    return makeRejectedResult(patchSource, baseRef, 'Patch is empty (0 diff hunks).');
  }

  let touchedFiles: string[];
  try {
    touchedFiles = extractTouchedFilesFromUnifiedDiff(patchText);
  } catch (err) {
    return makeRejectedResult(
      patchSource,
      baseRef,
      err instanceof Error ? err.message : String(err)
    );
  }

  if (touchedFiles.length === 0) {
    return makeRejectedResult(patchSource, baseRef, 'Unified diff contains no recognizable file headers.');
  }

  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'prodweld-verify-patch-'));
  const tarPath = path.join(tmpBase, 'snapshot.tar');
  const snapshotDir = path.join(tmpBase, 'snapshot');
  const patchTempPath = path.join(tmpBase, 'candidate.patch');
  const outBefore = path.join(tmpBase, 'out-before');
  const outAfter = path.join(tmpBase, 'out-after');
  let linkedNodeModulesPath: string | undefined;

  try {
    try {
      extractGitArchiveSnapshot(repoRoot, baseRef, tarPath, snapshotDir);
    } catch (err) {
      return makeRejectedResult(
        patchSource,
        baseRef,
        `Failed to extract isolated git archive for "${baseRef}": ${err instanceof Error ? err.message : String(err)}`,
        { touchedFiles }
      );
    }

    fs.writeFileSync(patchTempPath, patchText, 'utf8');

    // Snapshot original file bytes BEFORE git apply
    const originalBytesByFile = new Map<string, Buffer | null>();
    const originalTextByFile = new Map<string, string | null>();
    for (const rel of touchedFiles) {
      const abs = path.join(snapshotDir, ...rel.split('/'));
      if (fs.existsSync(abs) && fs.statSync(abs).isFile()) {
        const buf = fs.readFileSync(abs);
        originalBytesByFile.set(rel, buf);
        originalTextByFile.set(rel, buf.toString('utf8'));
      } else {
        originalBytesByFile.set(rel, null);
        originalTextByFile.set(rel, null);
      }
    }

    const cfg = await loadProdWeldConfig(snapshotDir, { trustDeclarativeJson: true, tier });
    const ignoreDirs = [...new Set([...(cfg.ignoreDirs ?? DEFAULT_IGNORE_DIRS), 'node_modules'])];

    // Baseline scan BEFORE patch
    const beforeReport: AuditReport = await runAudit({
      tier,
      repoPath: snapshotDir,
      brand: cfg.brand ?? 'ProdWeld',
      ignoreDirs,
      ignoreFiles: cfg.ignoreFiles,
      outDir: outBefore
    });

    // Verify clean apply with git apply --check, then git apply
    try {
      execFileSync('git', ['apply', '--check', patchTempPath], {
        cwd: snapshotDir,
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
        timeout: 15_000
      });
      execFileSync('git', ['apply', patchTempPath], {
        cwd: snapshotDir,
        stdio: ['ignore', 'pipe', 'pipe'],
        windowsHide: true,
        timeout: 15_000
      });
    } catch (err) {
      const stderr =
        err && typeof err === 'object' && 'stderr' in err && err.stderr
          ? String(err.stderr).trim()
          : err instanceof Error
            ? err.message
            : String(err);
      return makeRejectedResult(
        patchSource,
        baseRef,
        `git apply failed against isolated "${baseRef}" snapshot: ${stderr}`,
        { touchedFiles, scoreBefore: beforeReport.summary.score, scoreAfter: beforeReport.summary.score }
      );
    }

    // Snapshot patched bytes AFTER git apply
    const patchedBytesByFile = new Map<string, Buffer | null>();
    const patchedTextByFile = new Map<string, string>();
    for (const rel of touchedFiles) {
      const abs = path.join(snapshotDir, ...rel.split('/'));
      if (fs.existsSync(abs) && fs.statSync(abs).isFile()) {
        const buf = fs.readFileSync(abs);
        patchedBytesByFile.set(rel, buf);
        patchedTextByFile.set(rel, buf.toString('utf8'));
      } else {
        patchedBytesByFile.set(rel, null);
        patchedTextByFile.set(rel, '');
      }
    }

    // =========================================================================
    // GATE 1 — Diff & Test-Weakening Policy (reusing reproPatchLoop policy)
    // =========================================================================
    const diffViolations: string[] = [];
    let totalChangedLines = 0;

    if (opts.maxChangedFiles !== undefined && touchedFiles.length > opts.maxChangedFiles) {
      diffViolations.push(
        `Changed file count ${touchedFiles.length} exceeds maxChangedFiles (${opts.maxChangedFiles}).`
      );
    }

    for (const rel of touchedFiles) {
      const report = inspectDiffPolicyForFile(
        rel,
        originalTextByFile.get(rel) ?? null,
        patchedTextByFile.get(rel) ?? '',
        { allowJustifiedProdweldIgnore: true }
      );
      totalChangedLines += report.changedLines;
      diffViolations.push(...report.violations);
    }

    if (opts.maxChangedLines !== undefined && totalChangedLines > opts.maxChangedLines) {
      diffViolations.push(
        `Changed line count ${totalChangedLines} exceeds maxChangedLines (${opts.maxChangedLines}).`
      );
    }

    const diffPolicyGate: PatchBreakerGateResult =
      diffViolations.length === 0
        ? {
            name: 'diff-policy',
            status: 'PASSED',
            detail: `Clean diff policy across ${touchedFiles.length} file(s) (${totalChangedLines} changed lines, 0 forbidden markers or test weakenings).`
          }
        : {
            name: 'diff-policy',
            status: 'FAILED',
            detail: `Rejected ${diffViolations.length} diff/test-weakening violation(s).`,
            violations: diffViolations
          };

    // Scan patched snapshot BEFORE linking node_modules or running Gate 2 reproCmd
    // so build/test artifacts generated by reproCmd can never pollute Gate 3 or Gate 4.
    const afterReport: AuditReport = await runAudit({
      tier,
      repoPath: snapshotDir,
      brand: cfg.brand ?? 'ProdWeld',
      ignoreDirs,
      ignoreFiles: cfg.ignoreFiles,
      outDir: outAfter
    });

    // =========================================================================
    // GATE 2 — Optional Break-It-On-Purpose Proof (--repro + --trust-target-scripts)
    // =========================================================================
    let breakItGate: PatchBreakerGateResult;
    let breakItSha256: PatchBreakerResult['breakItSha256'];

    if (!opts.reproCmd || !opts.reproCmd.trim()) {
      breakItGate = {
        name: 'break-it-proof',
        status: 'SKIPPED',
        detail: 'No --repro command supplied.'
      };
    } else if (!trustTargetScripts) {
      breakItGate = {
        name: 'break-it-proof',
        status: 'FAILED',
        detail:
          'Refused to execute --repro without --trust-target-scripts (untrusted-repo-script-guard).',
        violations: ['untrusted-repo-script-guard: pass trustTargetScripts=true to run --repro.']
      };
    } else {
      linkedNodeModulesPath = linkNodeModulesJunctionSafe(repoRoot, snapshotDir);
      const runCmd = opts.runCommand ?? defaultRunSnapshotCommand;
      const prodTouched = touchedFiles.filter((f) => !TEST_FILE_RE.test(f));
      const revertTargets = prodTouched.length > 0 ? prodTouched : touchedFiles;

      const patchedRun = await runCmd(opts.reproCmd, snapshotDir);
      if (patchedRun.exitCode !== 0) {
        breakItGate = {
          name: 'break-it-proof',
          status: 'FAILED',
          detail: `Repro command failed on patched snapshot (exit ${patchedRun.exitCode}).`,
          violations: [`Patched repro failed (exit ${patchedRun.exitCode}): ${patchedRun.output.slice(0, 240)}`]
        };
      } else {
        const patchedHash = computeCombinedFilesSha256(snapshotDir, revertTargets);
        // Revert target hunk(s) to pre-patch bytes
        for (const rel of revertTargets) {
          writeSnapshotFileState(snapshotDir, rel, originalBytesByFile.get(rel) ?? null);
        }
        const revertedHash = computeCombinedFilesSha256(snapshotDir, revertTargets);

        if (revertedHash === patchedHash) {
          breakItGate = {
            name: 'break-it-proof',
            status: 'FAILED',
            detail: 'Break-It-On-Purpose check aborted: reverting target hunk produced identical SHA-256.',
            violations: ['Target hunk revert did not alter file SHA-256.']
          };
        } else {
          const revertedRun = await runCmd(opts.reproCmd, snapshotDir);
          // Always restore patched bytes byte-for-byte
          for (const rel of revertTargets) {
            writeSnapshotFileState(snapshotDir, rel, patchedBytesByFile.get(rel) ?? null);
          }
          const restoredHash = computeCombinedFilesSha256(snapshotDir, revertTargets);
          breakItSha256 = {
            revertedFiles: revertTargets,
            patchedHash,
            revertedHash,
            restoredHash
          };

          if (revertedRun.exitCode === 0) {
            breakItGate = {
              name: 'break-it-proof',
              status: 'FAILED',
              detail:
                'Break-It-On-Purpose FAILED: --repro still exited 0 after reverting the fix (vacuous/unproven repro).',
              violations: [
                `Repro exited 0 on reverted target hunk(s) [${revertTargets.join(', ')}] (sha256 ${patchedHash.slice(0, 10)} -> ${revertedHash.slice(0, 10)}).`
              ]
            };
          } else if (restoredHash !== patchedHash) {
            breakItGate = {
              name: 'break-it-proof',
              status: 'FAILED',
              detail: 'Byte-for-byte restore SHA-256 mismatch after Break-It-On-Purpose revert.',
              violations: [`Restored SHA-256 ${restoredHash} !== patched SHA-256 ${patchedHash}.`]
            };
          } else {
            const restoredRun = await runCmd(opts.reproCmd, snapshotDir);
            if (restoredRun.exitCode !== 0) {
              breakItGate = {
                name: 'break-it-proof',
                status: 'FAILED',
                detail: `Repro command failed after byte-for-byte restore (exit ${restoredRun.exitCode}).`,
                violations: [`Post-restore repro failed (exit ${restoredRun.exitCode}).`]
              };
            } else {
              breakItGate = {
                name: 'break-it-proof',
                status: 'PASSED',
                detail: `Break-It-On-Purpose proven: patched PASS (0) -> reverted FAIL (${revertedRun.exitCode}, sha256 ${revertedHash.slice(0, 10)}) -> restored PASS (0, sha256 ${restoredHash.slice(0, 10)}).`
              };
            }
          }
        }
      }
    }

    // =========================================================================
    // GATE 3 & GATE 4 — Patched Audit, Sibling-File Sweep & Zero-Regression Diff
    // =========================================================================
    const reportDiff = diffReports(beforeReport, afterReport);
    const touchedSet = new Set(touchedFiles.map(normalizePosix));

    const targetedBugClassSet = new Set<string>();
    for (const bc of opts.bugClasses ?? []) {
      const trimmed = bc.trim();
      if (trimmed) targetedBugClassSet.add(trimmed);
    }
    for (const resolved of reportDiff.resolvedFindings) {
      if (resolved.bugClass) targetedBugClassSet.add(resolved.bugClass);
    }
    const targetedBugClasses = [...targetedBugClassSet].sort();

    // Gate 3: Automatic Sibling-File Sweep
    const survivingSiblings: SurvivingSiblingEntry[] = [];
    if (targetedBugClasses.length > 0) {
      const seenSiblingKeys = new Set<string>();
      for (const finding of afterReport.findings) {
        if (!targetedBugClassSet.has(finding.bugClass)) continue;
        if (!finding.filePath) continue;
        const normFile = normalizePosix(finding.filePath);
        if (touchedSet.has(normFile)) continue;
        const dedupKey = `${finding.bugClass}::${normFile}::${finding.line ?? 0}`;
        if (seenSiblingKeys.has(dedupKey)) continue;
        seenSiblingKeys.add(dedupKey);
        survivingSiblings.push({
          bugClass: finding.bugClass,
          auditorId: finding.auditorId,
          severity: finding.severity,
          filePath: normFile,
          ...(finding.line !== undefined ? { line: finding.line } : {}),
          title: finding.title
        });
      }
    }

    const siblingSweepGate: PatchBreakerGateResult =
      survivingSiblings.length === 0
        ? {
            name: 'sibling-sweep',
            status: 'PASSED',
            detail:
              targetedBugClasses.length > 0
                ? `0 surviving untouched sibling files across ${targetedBugClasses.length} targeted bugClass(es) (${targetedBugClasses.join(', ')}).`
                : '0 targeted bugClasses inferred or specified; sibling sweep clean.'
          }
        : {
            name: 'sibling-sweep',
            status: 'FAILED',
            detail: `${survivingSiblings.length} untouched sibling file(s) still exhibit targeted bugClass(es).`,
            violations: survivingSiblings.map(
              (s) =>
                `[${s.severity}] ${s.bugClass} survives in untouched sibling ${s.filePath}${s.line !== undefined ? `:${s.line}` : ''}`
            )
          };

    // Gate 4: Zero-Regression Audit Diff (any new P0/P1 finding fails)
    const newBlockingRegressions = reportDiff.newRegressions
      .filter((f: AuditFinding) => f.severity === 'P0' || f.severity === 'P1')
      .map((f: AuditFinding) => ({
        bugClass: f.bugClass,
        auditorId: f.auditorId,
        severity: f.severity,
        ...(f.filePath !== undefined ? { filePath: normalizePosix(f.filePath) } : {}),
        ...(f.line !== undefined ? { line: f.line } : {}),
        title: f.title
      }));

    const zeroRegressionGate: PatchBreakerGateResult =
      newBlockingRegressions.length === 0
        ? {
            name: 'zero-regression',
            status: 'PASSED',
            detail: `0 new P0/P1 regressions (score ${beforeReport.summary.score} -> ${afterReport.summary.score}, ${reportDiff.resolvedFindings.length} finding(s) resolved).`
          }
        : {
            name: 'zero-regression',
            status: 'FAILED',
            detail: `Patch introduced ${newBlockingRegressions.length} new blocking P0/P1 regression(s).`,
            violations: newBlockingRegressions.map(
              (r) =>
                `[${r.severity}] ${r.bugClass} introduced in ${r.filePath ?? 'repo'}${r.line !== undefined ? `:${r.line}` : ''}: ${r.title}`
            )
          };

    // =========================================================================
    // Reverse Auto-Growth Feedback (--record-exchange)
    // =========================================================================
    let exchangeRecorded: PatchBreakerResult['exchangeRecorded'];
    if (opts.recordExchange) {
      const targetExchangeDir = resolveExchangeDir(
        opts.exchangeDir ?? path.join(repoRoot, 'audit-exchange')
      );
      const redactPaths = [repoRoot, snapshotDir, tmpBase];
      const scrub = (text: string): string =>
        sanitizeTextForWeldShield(text, {
          repoAlias: 'repo://pw-target',
          redactPaths,
          rewriteToolNames: true
        });
      const nowIso = now();
      let gapsIngested = 0;
      let fpsIngested = 0;

      if (survivingSiblings.length > 0) {
        const byBugClass = new Map<string, SurvivingSiblingEntry[]>();
        for (const sib of survivingSiblings) {
          const list = byBugClass.get(sib.bugClass) ?? [];
          list.push(sib);
          byBugClass.set(sib.bugClass, list);
        }

        const gapProposals: RuleGapProposal[] = [];
        for (const [bugClass, sibs] of byBugClass.entries()) {
          const ruleFamily = BUG_CLASS_FAMILY_MAP[bugClass] ?? bugClass;
          const rep = sibs[0]!;
          const relTargets = sibs.map((s) => normalizeExchangeTarget(scrub(s.filePath))).slice(0, 5);
          gapProposals.push({
            schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
            gapId: `gap-breaker-sibling-${bugClass.replace(/[^a-z0-9-]+/gi, '-').toLowerCase()}`,
            sourceTool: 'prodweld-patch-breaker',
            discoveredAt: nowIso,
            ruleFamily: scrub(`sibling-sweep-${ruleFamily}`),
            severity: rep.severity,
            title: scrub(`Sibling-file recurrence for ${bugClass} across ${sibs.length} untouched file(s)`),
            genericPattern: scrub(
              `Fix patched ${touchedFiles.length} file(s) for ${bugClass} while ${sibs.length} sibling file(s) retained the same defect pattern.`
            ),
            whyMissed: scrub(
              `Single-file patch lacked repo-wide sibling sweep for ${bugClass}; caught by Patch Breaker Verifier.`
            ),
            sanitizedExample: scrub(
              `Untouched sibling target(s): ${relTargets.join(', ')}`
            ),
            suggestedRuleId: `sibling-sweep-${bugClass}`,
            status: 'proposed',
            seenCount: sibs.length,
            generalizable: true
          });
        }

        if (gapProposals.length > 0) {
          const gapRes = await ingestGapProposals({
            proposals: gapProposals,
            exchangeDir: targetExchangeDir,
            now
          });
          gapsIngested = gapRes.ingestedNew + gapRes.mergedExisting;
        }
      }

      if (opts.confirmedFalsePositive) {
        const cfp = opts.confirmedFalsePositive;
        const fpProposal: FalsePositiveProposal = {
          schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
          fpId: scrub(
            `fp-breaker-${cfp.auditorId}-${cfp.ruleId}-${sha256Buffer(Buffer.from(cfp.reason, 'utf8')).slice(0, 8)}`
          ),
          sourceTool: 'prodweld-patch-breaker',
          reportedAt: nowIso,
          auditorId: scrub(cfp.auditorId),
          ruleId: scrub(cfp.ruleId),
          ruleFamily: scrub(cfp.ruleFamily ?? BUG_CLASS_FAMILY_MAP[cfp.ruleId] ?? cfp.ruleId),
          severity: cfp.severity ?? 'P1',
          ...(cfp.target ? { target: normalizeExchangeTarget(scrub(cfp.target)) } : {}),
          reason: scrub(cfp.reason),
          sanitizedSnippet: scrub(cfp.snippet ?? cfp.reason),
          status: 'open',
          seenCount: 1
        };
        const fpRes = ingestFalsePositives({
          proposals: [fpProposal],
          exchangeDir: targetExchangeDir,
          redactPaths,
          now
        });
        fpsIngested = fpRes.ingestedNew + fpRes.mergedExisting;
      }

      exchangeRecorded = {
        gapsIngested,
        fpsIngested,
        exchangeDir: targetExchangeDir
      };
    }

    const failedGates = [
      diffPolicyGate,
      breakItGate,
      siblingSweepGate,
      zeroRegressionGate
    ].filter((g) => g.status === 'FAILED');

    const ok = failedGates.length === 0;
    const reason = ok
      ? `Patch verified by all Breaker gates (${touchedFiles.length} file(s), ${totalChangedLines} changed line(s), score ${beforeReport.summary.score} -> ${afterReport.summary.score}, 0 surviving siblings, 0 P0/P1 regressions).`
      : `Breaker rejected patch on ${failedGates.length} gate(s): ${failedGates.map((g) => `${g.name} (${g.detail})`).join('; ')}`;

    return {
      ok,
      verdict: ok ? 'VERIFIED_PASS' : 'BREAKER_REJECTED',
      reason,
      patchSource,
      baseRef,
      touchedFiles,
      changedLines: totalChangedLines,
      targetedBugClasses,
      gates: {
        diffPolicy: diffPolicyGate,
        breakItProof: breakItGate,
        siblingSweep: siblingSweepGate,
        zeroRegression: zeroRegressionGate
      },
      survivingSiblings,
      newBlockingRegressions,
      resolvedFindingsCount: reportDiff.resolvedFindings.length,
      scoreBefore: beforeReport.summary.score,
      scoreAfter: afterReport.summary.score,
      ...(breakItSha256 ? { breakItSha256 } : {}),
      ...(exchangeRecorded ? { exchangeRecorded } : {})
    };
  } finally {
    // CRITICAL on Windows: remove junction via `cmd /c rmdir` BEFORE recursive temp cleanup
    removeJunctionSafe(linkedNodeModulesPath);
    fs.rmSync(tmpBase, { recursive: true, force: true });
  }
}
