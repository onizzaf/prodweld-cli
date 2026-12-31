import { execFile, execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runReproPatchLoop, type CandidateFileEdit } from '../loops/reproPatchLoop.js';
import { loadOrRefreshWarmContext } from '../mcp/warmContextCache.js';
import { diffReports } from '../report/diff.js';
import { DEFAULT_IGNORE_DIRS, runAudit } from '../runner/runAudit.js';
import type {
  ArcContextGraphV2,
  AuditDiffReport,
  AuditFinding,
  AuditReport,
  RepoFileEntry,
  VerificationGateStatus,
  WarmContextHandle
} from '../types.js';
import {
  planDeterministicCodemods,
  type CodemodProposal,
  type DeterministicCodemodId
} from './codemodRegistry.js';
import {
  planMultiFileRecipes,
  resolveMultiFileRecipeIdsForBugClass,
  selectApplicableMultiFileRecipeIds,
  type MultiFileRecipeId,
  type RecipeFileEdit,
  type RecipePlanResult
} from './recipes/index.js';
import { commitWithRollbackJournal, sha256Buffer } from './rollbackJournal.js';

export interface CommandCheckResult {
  passed: boolean;
  status?: VerificationGateStatus;
  output: string;
}

export interface VerifiedAutoFixOptions {
  repoPath: string;
  staticDir?: string;
  /** Default false (dry-run verified in isolated sandbox). Set true to apply verified patch to repoPath ONLY after all gates pass. */
  apply?: boolean;
  /** Optional subset of codemod IDs to run independently (filtered before chaining edits). */
  codemodIds?: readonly DeterministicCodemodId[];
  /** Optional subset of Wave H multi-file chain-breaker recipe IDs to execute. When omitted (and codemodIds is omitted), applicable MULTI_FILE_RECIPE_IDS are auto-selected. */
  recipeIds?: readonly MultiFileRecipeId[];
  /** Optional bugClass filter shared identically across preview and apply planning to guarantee planDigest parity. */
  bugClass?: string;
  /** Disable automatic multi-file recipe selection when recipeIds is omitted. Default true. */
  autoSelectRecipes?: boolean;
  /** Optional pre-warmed repository context handle to avoid redundant repo walks before applying edits. */
  warmContext?: WarmContextHandle;
  /** Optional TOCTOU file content SHA-256 locks keyed by relative POSIX path (`null` = expect non-existent). */
  expectedBeforeSha256?: Readonly<Record<string, string | null>>;
  /** Optional planDigest from a dry-run preview; when provided, rejects if the planned codemod diff drifted. */
  planDigest?: string;
  /** Optional expected git HEAD SHA; rejects if HEAD moved before execution. */
  expectedHeadSha?: string;
  /** Audit verification tier (`fast` default, or `push` for CVE reachability re-scan). */
  tier?: 'fast' | 'push' | 'release';
  /** Online flag for workspace lockfile sync (default false: offline, zero network). */
  online?: boolean;
  /** Allow `--ignore-scripts` lockfile sync when `online: true` (default false). */
  syncLockfile?: boolean;
  /** Optional maxChangedFiles budget override (recipes default to 5, RLS <= 3). */
  maxChangedFiles?: number;
  /** Optional maxChangedLines budget override (recipes default to 120). */
  maxChangedLines?: number;
  /** Require Chain-Zero (`chainsAfter === 0`) to accept/apply. */
  requireChainZero?: boolean;
  /** Optional live URL to verify after patch. */
  verifyLiveUrl?: string;
  /** Optional WeldInteract live runtime verification gate hook. */
  verifyInteractGate?: (opts: { repoPath: string; url?: string }) => Promise<CommandCheckResult>;
  /** Allow executing target repo npm scripts (`typecheck`/`test`). Default false (`untrusted-repo-script-guard`). */
  trustTargetScripts?: boolean;
  /** Require typecheck/test gates to actually pass (never allow SKIPPED or NOT_CONFIGURED). */
  requireVerification?: boolean;
  /** Explicit bypass allowing SKIPPED verification gates when apply/requireVerification is true. */
  allowSkippedVerification?: boolean;
  ignoreDirs?: readonly string[];
  ignoreFiles?: readonly string[];
  /** Optional target typecheck/test verification runners (defaults to auto-detected npm scripts or SKIPPED/NOT_CONFIGURED). */
  runTargetTypecheck?: (workspaceDir: string) => Promise<CommandCheckResult>;
  runTargetTests?: (workspaceDir: string) => Promise<CommandCheckResult>;
}

export type VerifiedAutoFixOutcome =
  | 'CHAIN_ZERO_PROVEN'
  | 'CHAIN_REDUCED_ACCEPTED'
  | 'FIX_VERIFIED_NO_CHAINS'
  | 'REJECTED_REPRO_NOT_RED'
  | 'REJECTED_DIFF_POLICY'
  | 'REJECTED_FORBIDDEN_MARKER'
  | 'REJECTED_TOCTOU_HASH_DRIFT'
  | 'REJECTED_VERIFICATION_FAILED'
  | 'REJECTED_REQUIRED_GATE_SKIPPED'
  | 'REJECTED_CHAIN_NOT_ZERO'
  | 'REJECTED_LIVE_REGRESSION'
  | 'REJECTED_INVARIANT_VIOLATION'
  | 'REJECTED_ROLLBACK_DIRTY_CONFLICT'
  | 'ROLLED_BACK_ATOMIC_ERROR';

export interface VerifiedAutoFixResult {
  outcome: VerifiedAutoFixOutcome;
  accepted: boolean;
  appliedToTarget: boolean;
  rolledBack: boolean;
  journalId?: string;
  reason: string;
  planDigest: string;
  headSha?: string;
  proposalsPlanned: CodemodProposal[];
  proposalsApplied: CodemodProposal[];
  recipeResults?: RecipePlanResult[];
  appliedRecipeIds?: MultiFileRecipeId[];
  typecheckPassed: boolean;
  testsPassed: boolean;
  typecheckStatus: VerificationGateStatus;
  testsStatus: VerificationGateStatus;
  scoreBefore: number;
  scoreAfter: number;
  chainsBefore: number;
  chainsAfter: number;
  chainZeroProven: boolean;
  resolvedFindingsCount: number;
  newRegressionsCount: number;
  diff: AuditDiffReport;
}

export interface PlanAutoFixBundleOptions {
  repoRoot: string;
  files: readonly RepoFileEntry[];
  findings: readonly AuditFinding[];
  appContext: ArcContextGraphV2;
  staticDir?: string;
  bugClass?: string;
  codemodIds?: readonly DeterministicCodemodId[];
  recipeIds?: readonly MultiFileRecipeId[];
  autoSelectRecipes?: boolean;
  online?: boolean;
  syncLockfile?: boolean;
  maxChangedFiles?: number;
}

export interface MergedBundleFileEdit {
  filePath: string;
  bugClass?: string;
  description: string;
  beforeContent: string | null;
  afterContent: string;
  sourceId: string;
}

export interface PlannedAutoFixBundle {
  proposals: CodemodProposal[];
  effectiveRecipeIds: readonly MultiFileRecipeId[];
  recipeResults: RecipePlanResult[];
  recipeEdits: RecipeFileEdit[];
  planDigest: string;
  mergedFileEdits: MergedBundleFileEdit[];
}

function normalizeRelPosix(raw: string): string {
  return raw.replace(/\\/g, '/').replace(/^\.\//, '');
}

/**
 * Canonical single-source-of-truth planner shared by `/api/autofix/preview`, `/api/autofix/apply`,
 * `runVerifiedAutoFixWithChainZeroGate`, `runAutoFixLoop`, and `--pr-comment` so every caller
 * produces 100% identical virtual-overlay edits and `planDigest` across any combination of
 * `bugClass`, `codemodIds`, and `recipeIds`.
 */
export async function planAutoFixBundle(
  opts: PlanAutoFixBundleOptions
): Promise<PlannedAutoFixBundle> {
  const requestedBugClass = opts.bugClass?.trim() || undefined;
  const shouldPlanCodemods = opts.codemodIds !== undefined || opts.recipeIds === undefined;

  let proposals: CodemodProposal[] = shouldPlanCodemods
    ? planDeterministicCodemods({
        repoRoot: opts.repoRoot,
        files: opts.files,
        findings: opts.findings,
        staticDir: opts.staticDir,
        codemodIds: opts.codemodIds
      })
    : [];
  if (requestedBugClass) {
    proposals = proposals.filter((p) => p.bugClass === requestedBugClass);
  }

  const effectiveRecipeIds: readonly MultiFileRecipeId[] =
    opts.recipeIds !== undefined
      ? opts.recipeIds
      : opts.codemodIds !== undefined
        ? []
        : opts.autoSelectRecipes === false
          ? []
          : requestedBugClass
            ? resolveMultiFileRecipeIdsForBugClass(requestedBugClass)
            : selectApplicableMultiFileRecipeIds(opts.findings, opts.appContext);

  let recipeResults: RecipePlanResult[] = [];
  const recipeEdits: RecipeFileEdit[] = [];
  if (effectiveRecipeIds.length > 0) {
    // Overlay already-planned single-file codemod edits onto virtual files so multi-file
    // recipes compose cleanly without clobbering codemod edits, and exclude (file, bugClass)
    // pairs already handled by a codemod.
    const codemodAfterByFile = new Map<string, string>();
    const codemodHandledFileBugClass = new Set<string>();
    for (const p of proposals) {
      const norm = normalizeRelPosix(p.filePath);
      codemodAfterByFile.set(norm, p.afterContent);
      codemodHandledFileBugClass.add(`${norm}::${p.bugClass}`);
    }
    const recipeInputFiles: readonly RepoFileEntry[] =
      codemodAfterByFile.size > 0
        ? opts.files.map((f) => {
            const norm = normalizeRelPosix(f.relPath);
            const patched = codemodAfterByFile.get(norm);
            if (patched === undefined) return f;
            return {
              ...f,
              sizeBytes: Buffer.byteLength(patched, 'utf8'),
              readText: () => patched
            };
          })
        : opts.files;

    const recipeInputFindings = opts.findings.filter((f) => {
      if (requestedBugClass && f.bugClass !== requestedBugClass) return false;
      if (
        proposals.length > 0 &&
        f.filePath &&
        codemodHandledFileBugClass.has(`${normalizeRelPosix(f.filePath)}::${f.bugClass}`)
      ) {
        return false;
      }
      return true;
    });

    recipeResults = await planMultiFileRecipes({
      repoRoot: opts.repoRoot,
      files: recipeInputFiles,
      findings: recipeInputFindings,
      appContext: opts.appContext,
      recipeIds: effectiveRecipeIds,
      online: opts.online ?? false,
      syncLockfile: opts.syncLockfile ?? false,
      maxChangedFiles: opts.maxChangedFiles
    });
    for (const rr of recipeResults) {
      recipeEdits.push(...rr.edits);
    }
  }

  const planDigest = computePlanDigest(proposals, recipeEdits);

  // Merge codemod + recipe edits per normalized file while preserving the original pre-patch
  // beforeContent (critical when both a codemod and a recipe modify the same file).
  const mergedByFile = new Map<string, MergedBundleFileEdit>();
  for (const p of proposals) {
    const norm = normalizeRelPosix(p.filePath);
    const existing = mergedByFile.get(norm);
    if (existing) {
      existing.afterContent = p.afterContent;
      existing.description = `${existing.description}; ${p.description}`;
      existing.sourceId = `${existing.sourceId}+${p.codemodId}`;
    } else {
      mergedByFile.set(norm, {
        filePath: norm,
        bugClass: p.bugClass,
        description: p.description,
        beforeContent: p.beforeContent,
        afterContent: p.afterContent,
        sourceId: p.codemodId
      });
    }
  }
  for (const rr of recipeResults) {
    for (const e of rr.edits) {
      const norm = normalizeRelPosix(e.relPath);
      const existing = mergedByFile.get(norm);
      if (existing) {
        existing.afterContent = e.afterContent;
        existing.description = `${existing.description}; ${e.description}`;
        existing.sourceId = `${existing.sourceId}+${rr.recipeId}`;
      } else {
        mergedByFile.set(norm, {
          filePath: norm,
          ...(requestedBugClass ? { bugClass: requestedBugClass } : {}),
          description: e.description,
          beforeContent: e.beforeContent,
          afterContent: e.afterContent,
          sourceId: rr.recipeId
        });
      }
    }
  }

  return {
    proposals,
    effectiveRecipeIds,
    recipeResults,
    recipeEdits,
    planDigest,
    mergedFileEdits: [...mergedByFile.values()]
  };
}

export function computePlanDigest(
  proposals: readonly CodemodProposal[],
  recipeEdits: readonly RecipeFileEdit[] = []
): string {
  const canonical = [
    ...proposals.map((p) => ({
      kind: 'codemod',
      codemodId: p.codemodId,
      bugClass: p.bugClass,
      filePath: normalizeRelPosix(p.filePath),
      beforeSha: crypto.createHash('sha256').update(p.beforeContent, 'utf8').digest('hex'),
      afterSha: crypto.createHash('sha256').update(p.afterContent, 'utf8').digest('hex')
    })),
    ...recipeEdits.map((e) => ({
      kind: 'recipe',
      filePath: normalizeRelPosix(e.relPath),
      beforeSha:
        e.beforeContent !== null
          ? crypto.createHash('sha256').update(e.beforeContent, 'utf8').digest('hex')
          : null,
      afterSha: crypto.createHash('sha256').update(e.afterContent, 'utf8').digest('hex')
    }))
  ];
  return crypto.createHash('sha256').update(JSON.stringify(canonical), 'utf8').digest('hex');
}

function readGitHeadSha(repoRoot: string): string | undefined {
  try {
    const out = execFileSync('git', ['-C', repoRoot, 'rev-parse', 'HEAD'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 5_000
    });
    const sha = out.trim();
    return /^[0-9a-f]{7,64}$/i.test(sha) ? sha : undefined;
  } catch {
    return undefined;
  }
}

export function runNpmScriptSafe(
  workspaceDir: string,
  scriptName: string,
  sourceNodeModulesDir?: string,
  trustTargetScripts = false
): Promise<CommandCheckResult & { status: VerificationGateStatus }> {
  return new Promise((resolve) => {
    const pkgPath = path.join(workspaceDir, 'package.json');
    if (!fs.existsSync(pkgPath)) {
      resolve({
        passed: false,
        status: 'NOT_CONFIGURED',
        output: `No package.json; ${scriptName} not configured.`
      });
      return;
    }
    let hasScript = false;
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { scripts?: Record<string, string> };
      hasScript = Boolean(pkg.scripts && typeof pkg.scripts[scriptName] === 'string');
    } catch {
      hasScript = false;
    }
    if (!hasScript) {
      resolve({
        passed: false,
        status: 'NOT_CONFIGURED',
        output: `Script "${scriptName}" is not configured in package.json.`
      });
      return;
    }
    if (!trustTargetScripts) {
      resolve({
        passed: false,
        status: 'SKIPPED',
        output: `Skipped "${scriptName}" (untrusted-repo-script-guard); pass trustTargetScripts: true to execute.`
      });
      return;
    }
    const localNm = path.join(workspaceDir, 'node_modules');
    const resolvedNm = fs.existsSync(localNm)
      ? localNm
      : sourceNodeModulesDir && fs.existsSync(sourceNodeModulesDir)
        ? sourceNodeModulesDir
        : undefined;
    if (!resolvedNm) {
      resolve({
        passed: false,
        status: 'SKIPPED',
        output: `Script "${scriptName}" skipped: node_modules not present.`
      });
      return;
    }

    const binDir = path.join(resolvedNm, '.bin');
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      NODE_PATH: process.env.NODE_PATH ? `${resolvedNm}${path.delimiter}${process.env.NODE_PATH}` : resolvedNm,
      PATH: fs.existsSync(binDir)
        ? `${binDir}${path.delimiter}${process.env.PATH ?? ''}`
        : process.env.PATH
    };

    const isWin = process.platform === 'win32';
    const cmd = isWin ? (process.env.ComSpec || 'cmd.exe') : 'npm';
    const args = isWin ? ['/d', '/s', '/c', 'npm.cmd', 'run', scriptName] : ['run', scriptName];

    try {
      execFile(
        cmd,
        args,
        { cwd: workspaceDir, env, timeout: 60_000, maxBuffer: 10 * 1024 * 1024, windowsHide: true },
        (err, stdout, stderr) => {
          resolve({
            passed: !err,
            status: err ? 'FAILED' : 'PASSED',
            output: `${stdout ?? ''}\n${stderr ?? ''}`.trim().slice(0, 1000)
          });
        }
      );
    } catch (err) {
      resolve({
        passed: false,
        status: 'FAILED',
        output: err instanceof Error ? err.message : String(err)
      });
    }
  });
}

function copyWorkspaceForSandbox(
  srcRoot: string,
  dstRoot: string,
  ignoreDirs: readonly string[]
): { linkedNodeModulesPath?: string } {
  const ignoreSet = new Set([...ignoreDirs, '.git', 'node_modules', 'dist', 'out']);
  const walk = (srcDir: string, dstDir: string): void => {
    fs.mkdirSync(dstDir, { recursive: true });
    for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        if (ignoreSet.has(entry.name)) continue;
        walk(path.join(srcDir, entry.name), path.join(dstDir, entry.name));
      } else if (entry.isFile()) {
        fs.copyFileSync(path.join(srcDir, entry.name), path.join(dstDir, entry.name));
      }
    }
  };
  walk(srcRoot, dstRoot);

  // Link source node_modules (junction on Windows, dir symlink on POSIX) so target npm typecheck/test scripts actually execute inside the isolated sandbox!
  const srcNodeModules = path.join(srcRoot, 'node_modules');
  const dstNodeModules = path.join(dstRoot, 'node_modules');
  let linkedNodeModulesPath: string | undefined;
  if (fs.existsSync(srcNodeModules) && !fs.existsSync(dstNodeModules)) {
    try {
      fs.symlinkSync(srcNodeModules, dstNodeModules, process.platform === 'win32' ? 'junction' : 'dir');
      linkedNodeModulesPath = dstNodeModules;
    } catch {
      // If symlink creation is blocked by OS policy, leave unlinked gracefully
    }
  }
  return { linkedNodeModulesPath };
}

function resolveGateStatus(res: CommandCheckResult): VerificationGateStatus {
  if (res.status) return res.status;
  return res.passed ? 'PASSED' : 'FAILED';
}

/**
 * Target-Verified Auto-Fix & Chain-Zero Proof Gate:
 * 1. Scans target repository (before)
 * 2. Plans deterministic codemods (filtering `codemodIds` BEFORE chaining cumulative edits)
 * 3. Verifies optional `expectedHeadSha` & `planDigest` preconditions
 * 4. Copies target into an isolated temp workspace
 * 5. Applies deterministic codemods inside the isolated workspace
 * 6. Runs target repo's `typecheck` + `test` suite ONLY when `trustTargetScripts: true` (otherwise returns explicit `SKIPPED`)
 * 7. Runs WeldDiff before -> after re-scan proving 0 new regressions & Chain-Zero
 * 8. Commits edits back to target workspace ONLY if `apply === true` AND every required gate passes.
 */
export async function runVerifiedAutoFixWithChainZeroGate(
  opts: VerifiedAutoFixOptions
): Promise<VerifiedAutoFixResult> {
  const repoRoot = path.resolve(opts.repoPath);
  const ignoreDirs = opts.ignoreDirs ?? DEFAULT_IGNORE_DIRS;
  const ignoreFiles = opts.ignoreFiles ?? [];
  const trustTargetScripts = opts.trustTargetScripts ?? false;

  const sandboxBase = fs.mkdtempSync(path.join(os.tmpdir(), 'prodweld-verified-fix-'));
  const sandboxRepo = path.join(sandboxBase, 'workspace');
  const outBefore = path.join(sandboxBase, 'out-before');
  const outAfter = path.join(sandboxBase, 'out-after');
  let linkedNodeModulesPath: string | undefined;

  try {
    const headSha = readGitHeadSha(repoRoot);
    const warm =
      opts.warmContext ?? loadOrRefreshWarmContext(repoRoot, { ignoreDirs, ignoreFiles });
    const files = warm.files;
    const before: AuditReport = await runAudit({
      tier: opts.tier ?? 'fast',
      repoPath: repoRoot,
      ignoreDirs,
      ignoreFiles,
      outDir: outBefore,
      warmContext: warm
    });

    const bundle = await planAutoFixBundle({
      repoRoot,
      files,
      findings: before.findings,
      appContext: warm.appContext,
      staticDir: opts.staticDir,
      bugClass: opts.bugClass,
      codemodIds: opts.codemodIds,
      recipeIds: opts.recipeIds,
      autoSelectRecipes: opts.autoSelectRecipes,
      online: opts.online,
      syncLockfile: opts.syncLockfile,
      maxChangedFiles: opts.maxChangedFiles
    });
    const { proposals, effectiveRecipeIds, recipeResults, recipeEdits, planDigest } = bundle;
    const chainsBefore = before.summary.compoundChainCount ?? 0;

    if (opts.expectedHeadSha && headSha !== opts.expectedHeadSha) {
      const emptyDiff = diffReports(before, before);
      return {
        outcome: 'REJECTED_TOCTOU_HASH_DRIFT',
        accepted: false,
        appliedToTarget: false,
        rolledBack: false,
        reason: `HEAD SHA mismatch: expected ${opts.expectedHeadSha}, found ${headSha ?? 'none'}.`,
        planDigest,
        ...(headSha ? { headSha } : {}),
        proposalsPlanned: proposals,
        proposalsApplied: [],
        ...(recipeResults.length > 0 ? { recipeResults } : {}),
        typecheckPassed: false,
        testsPassed: false,
        typecheckStatus: 'SKIPPED',
        testsStatus: 'SKIPPED',
        scoreBefore: before.summary.score,
        scoreAfter: before.summary.score,
        chainsBefore,
        chainsAfter: chainsBefore,
        chainZeroProven: false,
        resolvedFindingsCount: 0,
        newRegressionsCount: 0,
        diff: emptyDiff
      };
    }

    if (opts.apply && opts.planDigest && opts.planDigest !== planDigest) {
      const emptyDiff = diffReports(before, before);
      return {
        outcome: 'REJECTED_TOCTOU_HASH_DRIFT',
        accepted: false,
        appliedToTarget: false,
        rolledBack: false,
        reason: `Plan digest mismatch: expected ${opts.planDigest}, computed ${planDigest}. Re-run dry-run preview first.`,
        planDigest,
        ...(headSha ? { headSha } : {}),
        proposalsPlanned: proposals,
        proposalsApplied: [],
        ...(recipeResults.length > 0 ? { recipeResults } : {}),
        typecheckPassed: false,
        testsPassed: false,
        typecheckStatus: 'SKIPPED',
        testsStatus: 'SKIPPED',
        scoreBefore: before.summary.score,
        scoreAfter: before.summary.score,
        chainsBefore,
        chainsAfter: chainsBefore,
        chainZeroProven: false,
        resolvedFindingsCount: 0,
        newRegressionsCount: 0,
        diff: emptyDiff
      };
    }

    if (proposals.length === 0 && recipeEdits.length === 0) {
      const emptyDiff = diffReports(before, before);
      const chainZeroOk = !opts.requireChainZero || chainsBefore === 0;
      return {
        outcome: chainZeroOk ? 'FIX_VERIFIED_NO_CHAINS' : 'REJECTED_CHAIN_NOT_ZERO',
        accepted: chainZeroOk,
        appliedToTarget: false,
        rolledBack: false,
        reason: chainZeroOk
          ? 'No deterministic codemods or recipes applicable to current repository findings.'
          : `No codemods/recipes applicable and requireChainZero=true while ${chainsBefore} blocking chain(s) remain.`,
        planDigest,
        ...(headSha ? { headSha } : {}),
        proposalsPlanned: [],
        proposalsApplied: [],
        ...(recipeResults.length > 0 ? { recipeResults, appliedRecipeIds: [] } : {}),
        typecheckPassed: false,
        testsPassed: false,
        typecheckStatus: 'NOT_CONFIGURED',
        testsStatus: 'NOT_CONFIGURED',
        scoreBefore: before.summary.score,
        scoreAfter: before.summary.score,
        chainsBefore,
        chainsAfter: chainsBefore,
        chainZeroProven: chainsBefore === 0,
        resolvedFindingsCount: 0,
        newRegressionsCount: 0,
        diff: emptyDiff
      };
    }

    // Snapshot observed file SHA-256 hashes & enforce caller-supplied TOCTOU expectedBeforeSha256 lock
    const observedBeforeShaByFile = new Map<string, string | null>();
    const allRelPaths = new Set<string>([
      ...proposals.map((p) => normalizeRelPosix(p.filePath)),
      ...recipeEdits.map((e) => normalizeRelPosix(e.relPath)),
      ...Object.keys(opts.expectedBeforeSha256 ?? {}).map((k) => normalizeRelPosix(k))
    ]);
    for (const relPath of allRelPaths) {
      const absTarget = path.join(repoRoot, relPath);
      const currentSha = fs.existsSync(absTarget) ? sha256Buffer(fs.readFileSync(absTarget)) : null;
      observedBeforeShaByFile.set(relPath, currentSha);
      const expectedEntry =
        opts.expectedBeforeSha256 && relPath in opts.expectedBeforeSha256
          ? opts.expectedBeforeSha256[relPath]
          : undefined;
      if (opts.expectedBeforeSha256 && relPath in opts.expectedBeforeSha256) {
        if (currentSha !== expectedEntry) {
          const emptyDiff = diffReports(before, before);
          return {
            outcome: 'REJECTED_TOCTOU_HASH_DRIFT',
            accepted: false,
            appliedToTarget: false,
            rolledBack: false,
            reason: `TOCTOU hash drift on ${relPath}: expected ${String(expectedEntry)}, found ${String(currentSha)}.`,
            planDigest,
            ...(headSha ? { headSha } : {}),
            proposalsPlanned: proposals,
            proposalsApplied: [],
            ...(recipeResults.length > 0 ? { recipeResults, appliedRecipeIds: [] } : {}),
            typecheckPassed: false,
            testsPassed: false,
            typecheckStatus: 'SKIPPED',
            testsStatus: 'SKIPPED',
            scoreBefore: before.summary.score,
            scoreAfter: before.summary.score,
            chainsBefore,
            chainsAfter: chainsBefore,
            chainZeroProven: false,
            resolvedFindingsCount: 0,
            newRegressionsCount: 0,
            diff: emptyDiff
          };
        }
      }
    }

    // Execute inside isolated temp workspace (with linked node_modules so real typecheck/test can execute if trusted)
    const sandboxInfo = copyWorkspaceForSandbox(repoRoot, sandboxRepo, ignoreDirs);
    linkedNodeModulesPath = sandboxInfo.linkedNodeModulesPath;

    // Proposals are already scoped independently to opts.codemodIds before chaining
    const finalContentByFile = new Map<string, string>();
    const appliedProposals: CodemodProposal[] = [];
    for (const prop of proposals) {
      finalContentByFile.set(normalizeRelPosix(prop.filePath), prop.afterContent);
      appliedProposals.push(prop);
    }
    for (const edit of recipeEdits) {
      finalContentByFile.set(normalizeRelPosix(edit.relPath), edit.afterContent);
    }
    const candidateEdits: CandidateFileEdit[] = [...finalContentByFile.entries()].map(
      ([relPath, content]) => ({ relPath, content })
    );

    const hasRecipes = recipeEdits.length > 0;
    const isRlsOnly =
      hasRecipes &&
      recipeResults.every(
        (r) => r.appliedEditCount === 0 || r.recipeId === 'supabase-column-matched-rls-migration'
      ) &&
      proposals.length === 0;
    const effectiveMaxChangedFiles =
      opts.maxChangedFiles ?? (hasRecipes && proposals.length === 0 ? (isRlsOnly ? 3 : 5) : Math.max(25, candidateEdits.length + 5));
    const effectiveMaxChangedLines =
      opts.maxChangedLines ?? (hasRecipes && proposals.length === 0 ? 120 : Math.max(500, candidateEdits.length * 80));

    const rescanTier: 'fast' | 'push' | 'release' =
      opts.tier ??
      (effectiveRecipeIds.includes('workspace-synced-reachable-cve-bump') ? 'push' : 'fast');

    let after: AuditReport = before;
    let diff: AuditDiffReport = diffReports(before, before);
    let typecheckRes: CommandCheckResult = { passed: false, status: 'SKIPPED', output: 'Not executed' };
    let testsRes: CommandCheckResult = { passed: false, status: 'SKIPPED', output: 'Not executed' };
    let typecheckStatus = 'SKIPPED' as VerificationGateStatus;
    let testsStatus = 'SKIPPED' as VerificationGateStatus;
    let reproPhaseCalls = 0;

    const patchLoopRes = await runReproPatchLoop({
      workspaceDir: sandboxRepo,
      edits: candidateEdits,
      maxChangedFiles: effectiveMaxChangedFiles,
      maxChangedLines: effectiveMaxChangedLines,
      runRepro: async () => {
        reproPhaseCalls += 1;
        if (reproPhaseCalls === 1) {
          return {
            passed: false,
            output: `${proposals.length + recipeEdits.length} deterministic codemod/recipe target(s) open prior to patch.`
          };
        }
        after = await runAudit({
          tier: rescanTier,
          repoPath: sandboxRepo,
          ignoreDirs,
          ignoreFiles,
          outDir: outAfter
        });
        diff = diffReports(before, after);
        const chainsNow = after.summary.compoundChainCount ?? 0;
        const newChainsNow = diff.newCompoundChains?.length ?? 0;
        const beforeInvIds = new Set(
          before.findings.filter((f) => f.auditorId === 'invariants-v1').map((f) => f.id)
        );
        const newInvariantViolations = after.findings.filter(
          (f) => f.auditorId === 'invariants-v1' && !beforeInvIds.has(f.id)
        );
        const ok =
          diff.newRegressions.length === 0 &&
          newChainsNow === 0 &&
          chainsNow <= chainsBefore &&
          newInvariantViolations.length === 0;
        return {
          passed: ok,
          output: ok
            ? `WeldDiff clean: score ${before.summary.score} -> ${after.summary.score}, chains ${chainsBefore} -> ${chainsNow}, 0 regressions`
            : `WeldDiff regression: newRegressions=${diff.newRegressions.length}, chains ${chainsBefore} -> ${chainsNow}, newInvariants=${newInvariantViolations.length}`
        };
      },
      runRegressionSuite: async () => {
        const srcNodeModules = path.join(repoRoot, 'node_modules');
        typecheckRes = opts.runTargetTypecheck
          ? await opts.runTargetTypecheck(sandboxRepo)
          : await runNpmScriptSafe(sandboxRepo, 'typecheck', srcNodeModules, trustTargetScripts);
        typecheckStatus = resolveGateStatus(typecheckRes);

        const typecheckBlocks =
          typecheckStatus === 'FAILED' ||
          (typecheckStatus === 'SKIPPED' &&
            (Boolean(opts.apply) || Boolean(opts.requireVerification)) &&
            !opts.allowSkippedVerification) ||
          (typecheckStatus === 'NOT_CONFIGURED' &&
            Boolean(opts.requireVerification) &&
            !opts.allowSkippedVerification);

        if (typecheckBlocks) {
          testsRes = {
            passed: false,
            status: 'SKIPPED',
            output: `Skipped because typecheck status was ${typecheckStatus}.`
          };
          testsStatus = 'SKIPPED';
          return {
            passed: false,
            output: `target typecheck ${typecheckStatus} (${typecheckRes.output.slice(0, 120)})`
          };
        }

        testsRes = opts.runTargetTests
          ? await opts.runTargetTests(sandboxRepo)
          : await runNpmScriptSafe(sandboxRepo, 'test', srcNodeModules, trustTargetScripts);
        testsStatus = resolveGateStatus(testsRes);

        const testsBlock =
          testsStatus === 'FAILED' ||
          (testsStatus === 'SKIPPED' &&
            (Boolean(opts.apply) || Boolean(opts.requireVerification)) &&
            !opts.allowSkippedVerification) ||
          (testsStatus === 'NOT_CONFIGURED' &&
            Boolean(opts.requireVerification) &&
            !opts.allowSkippedVerification);

        return {
          passed: !testsBlock,
          output: testsBlock
            ? `target tests ${testsStatus} (${testsRes.output.slice(0, 120)})`
            : `target verification ok (typecheck=${typecheckStatus}, tests=${testsStatus})`
        };
      }
    });

    const chainsAfter = after.summary.compoundChainCount ?? 0;
    const newChainsCount = diff.newCompoundChains?.length ?? 0;
    const chainZeroProven = chainsAfter === 0;
    const gateSkippedRejection =
      (typecheckStatus === 'SKIPPED' ||
        testsStatus === 'SKIPPED' ||
        (Boolean(opts.requireVerification) &&
          (typecheckStatus === 'NOT_CONFIGURED' || testsStatus === 'NOT_CONFIGURED'))) &&
      (Boolean(opts.apply) || Boolean(opts.requireVerification)) &&
      !opts.allowSkippedVerification;

    let liveRegression = false;
    if (patchLoopRes.accepted && opts.verifyLiveUrl) {
      try {
        const liveReport = await runAudit({
          tier: 'release',
          url: opts.verifyLiveUrl,
          outDir: path.join(sandboxBase, 'out-live'),
          online: false
        });
        if (liveReport.summary.p0Count > 0 || (liveReport.summary.compoundChainCount ?? 0) > 0) {
          liveRegression = true;
        }
      } catch {
        liveRegression = true;
      }
    }

    if (patchLoopRes.accepted && !liveRegression && opts.verifyInteractGate) {
      try {
        const interactRes = await opts.verifyInteractGate({
          repoPath: sandboxRepo,
          url: opts.verifyLiveUrl
        });
        if (!interactRes.passed) {
          liveRegression = true;
        }
      } catch {
        liveRegression = true;
      }
    }

    const beforeInvariantIds = new Set(
      before.findings.filter((f) => f.auditorId === 'invariants-v1').map((f) => f.id)
    );
    const introducedInvariantViolation = after.findings.some(
      (f) => f.auditorId === 'invariants-v1' && !beforeInvariantIds.has(f.id)
    );
    const forbiddenMarkerViolations = patchLoopRes.policyViolations.filter((v) =>
      v.includes('Forbidden weakening marker')
    );
    const chainZeroFailure = Boolean(opts.requireChainZero) && !chainZeroProven;
    const accepted =
      patchLoopRes.accepted && !chainZeroFailure && !liveRegression && !introducedInvariantViolation;

    let appliedToTarget = false;
    let rolledBack = false;
    let journalId: string | undefined;
    let reason = '';
    const appliedRecipeIds = recipeResults
      .filter((r) => r.status === 'APPLICABLE' && r.appliedEditCount > 0)
      .map((r) => r.recipeId);

    let outcome: VerifiedAutoFixOutcome = chainZeroProven
      ? chainsBefore > 0
        ? 'CHAIN_ZERO_PROVEN'
        : 'FIX_VERIFIED_NO_CHAINS'
      : 'CHAIN_REDUCED_ACCEPTED';

    if (!accepted) {
      rolledBack = true;
      const fails: string[] = [];
      if (gateSkippedRejection) {
        outcome = 'REJECTED_REQUIRED_GATE_SKIPPED';
        fails.push(
          `required verification gate skipped (typecheck=${typecheckStatus}: ${typecheckRes.output}, tests=${testsStatus}: ${testsRes.output})`
        );
      } else if (introducedInvariantViolation) {
        outcome = 'REJECTED_INVARIANT_VIOLATION';
        fails.push('introduced blocking architecture invariant violation');
      } else if (forbiddenMarkerViolations.length > 0) {
        outcome = 'REJECTED_FORBIDDEN_MARKER';
        fails.push(`forbidden weakening marker rejected (${forbiddenMarkerViolations.join(', ')})`);
      } else if (chainZeroFailure) {
        outcome = 'REJECTED_CHAIN_NOT_ZERO';
        fails.push(`Chain-Zero required but ${chainsAfter} chain(s) remain`);
      } else if (liveRegression) {
        outcome = 'REJECTED_LIVE_REGRESSION';
        fails.push(`live URL/interaction verification failed`);
      } else if (patchLoopRes.policyViolations.length > 0) {
        outcome = 'REJECTED_DIFF_POLICY';
        fails.push(`diff policy rejected (${patchLoopRes.policyViolations.join(', ')})`);
      } else {
        outcome = 'REJECTED_VERIFICATION_FAILED';
      }

      if (typecheckStatus === 'FAILED') fails.push(`target typecheck failed (${typecheckRes.output.slice(0, 120)})`);
      if (testsStatus === 'FAILED') fails.push(`target tests failed (${testsRes.output.slice(0, 120)})`);
      if (diff.newRegressions.length > 0) fails.push(`${diff.newRegressions.length} new audit regression(s)`);
      if (newChainsCount > 0 || chainsAfter > chainsBefore) {
        fails.push(`compound exploit chains increased (${chainsBefore} -> ${chainsAfter})`);
      }
      reason = `Rejected & rolled back isolated patch: ${fails.length > 0 ? fails.join('; ') : patchLoopRes.reason}`;
    } else if (opts.apply) {
      const commitRes = commitWithRollbackJournal({
        repoRoot,
        recipeOrCodemodIds: [
          ...appliedProposals.map((p) => p.codemodId),
          ...appliedRecipeIds
        ],
        items: [...finalContentByFile.entries()].map(([relPath, nextContent]) => ({
          relPath,
          contentBytes: Buffer.from(nextContent, 'utf8'),
          expectedBeforeSha256: observedBeforeShaByFile.get(relPath)
        }))
      });
      journalId = commitRes.journalId;

      if (commitRes.ok) {
        appliedToTarget = true;
        reason = `Verified & applied ${appliedProposals.length} codemod(s) + ${appliedRecipeIds.length} recipe(s) [journal=${journalId}]: score ${before.summary.score} -> ${after.summary.score}, chains ${chainsBefore} -> ${chainsAfter} (Chain-Zero=${chainZeroProven}), 0 regressions.`;
      } else if (commitRes.outcome === 'REJECTED_TOCTOU_HASH_DRIFT') {
        rolledBack = false;
        outcome = 'REJECTED_TOCTOU_HASH_DRIFT';
        reason = commitRes.error ?? 'TOCTOU hash mismatch during journal commit.';
      } else {
        rolledBack = true;
        outcome = 'ROLLED_BACK_ATOMIC_ERROR';
        reason = `Atomic rollback triggered during journal commit: ${commitRes.error ?? commitRes.outcome}`;
      }
    } else {
      reason = `Dry-run verified in isolated sandbox (${appliedProposals.length} codemod(s), ${appliedRecipeIds.length} recipe(s)): score ${before.summary.score} -> ${after.summary.score}, chains ${chainsBefore} -> ${chainsAfter} (Chain-Zero=${chainZeroProven}), 0 regressions.`;
    }

    return {
      outcome,
      accepted,
      appliedToTarget,
      rolledBack,
      ...(journalId ? { journalId } : {}),
      reason,
      planDigest,
      ...(headSha ? { headSha } : {}),
      proposalsPlanned: proposals,
      proposalsApplied: accepted ? appliedProposals : [],
      ...(recipeResults.length > 0
        ? { recipeResults, appliedRecipeIds: accepted ? appliedRecipeIds : [] }
        : {}),
      typecheckPassed: typecheckStatus === 'PASSED',
      testsPassed: testsStatus === 'PASSED',
      typecheckStatus,
      testsStatus,
      scoreBefore: before.summary.score,
      scoreAfter: after.summary.score,
      chainsBefore,
      chainsAfter,
      chainZeroProven,
      resolvedFindingsCount: diff.resolvedFindings.length,
      newRegressionsCount: diff.newRegressions.length,
      diff
    };
  } finally {
    // Always unlink node_modules junction/symlink BEFORE recursive removal so source node_modules is never touched!
    if (linkedNodeModulesPath && fs.existsSync(linkedNodeModulesPath)) {
      try {
        fs.unlinkSync(linkedNodeModulesPath);
      } catch {
        try {
          fs.rmdirSync(linkedNodeModulesPath);
        } catch {
          // ignore
        }
      }
    }
    fs.rmSync(sandboxBase, { recursive: true, force: true });
  }
}
