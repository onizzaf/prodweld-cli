import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  AUTOFIXABLE_BUG_CLASSES,
  DETERMINISTIC_CODEMOD_CATALOG,
  type DeterministicCodemodId
} from '../autofix/codemodRegistry.js';
import {
  MULTI_FILE_RECIPE_CATALOG,
  type MultiFileRecipeId
} from '../autofix/recipes/index.js';
import {
  planAutoFixBundle,
  runVerifiedAutoFixWithChainZeroGate
} from '../autofix/verifiedFixRunner.js';
import { loadOrRefreshWarmContext } from '../mcp/warmContextCache.js';
import { DEFAULT_IGNORE_DIRS, runAudit } from '../runner/runAudit.js';
import type { AuditFinding } from '../types.js';

export const DEFAULT_HEADERS_CONTENT = `/*
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=()
  Strict-Transport-Security: max-age=31536000; includeSubDomains
`;

export interface MechanicalFixItem {
  kind:
    | 'gitignore'
    | 'noopener-link'
    | 'security-headers'
    | 'html-baseline-meta'
    | DeterministicCodemodId
    | MultiFileRecipeId;
  filePath: string;
  description: string;
}

export interface AutoFixResult {
  mode: 'DRY_RUN' | 'APPLIED';
  plannedFixes: MechanicalFixItem[];
  appliedFixes: MechanicalFixItem[];
  appliedRecipeIds?: MultiFileRecipeId[];
  planDigest?: string;
  journalId?: string;
  manualRequired: AuditFinding[];
  findingsBefore: number;
  findingsAfter?: number;
  resolvedByAutoFix?: number;
  codemodsCatalogSize: number;
  chainsBefore?: number;
  chainsAfter?: number;
  chainZeroProven?: boolean;
  verifiedByDiff?: boolean;
}

const ALL_AUTOFIXABLE_BUG_CLASSES = new Set<string>([
  ...AUTOFIXABLE_BUG_CLASSES,
  ...MULTI_FILE_RECIPE_CATALOG.flatMap((entry) => entry.bugClasses)
]);

function mapCodemodKind(id: DeterministicCodemodId): MechanicalFixItem['kind'] {
  if (id === 'gitignore-hardening') return 'gitignore';
  if (id === 'noopener-noreferrer-links') return 'noopener-link';
  if (id === 'edge-security-headers') return 'security-headers';
  if (id === 'html-baseline-meta') return 'html-baseline-meta';
  return id;
}

/**
 * Loop 3: Deterministic Codemod, Multi-File Recipe & Target-Verified Chain-Zero Auto-Fix Loop.
 * Plans zero-hallucination deterministic AST/config codemods + applicable Wave H multi-file recipes;
 * when `--apply` is passed, verifies inside an isolated sandbox with target typecheck/tests + WeldDiff
 * Chain-Zero proof before committing atomically to the target workspace.
 */
export async function runAutoFixLoop(opts: {
  repoPath: string;
  staticDir?: string;
  apply: boolean;
  verifyTarget?: boolean;
  ignoreDirs?: readonly string[];
  ignoreFiles?: readonly string[];
}): Promise<AutoFixResult> {
  const repoRoot = path.resolve(opts.repoPath);
  const ignoreDirs = opts.ignoreDirs ?? DEFAULT_IGNORE_DIRS;
  const ignoreFiles = opts.ignoreFiles ?? [];

  if (opts.apply) {
    const skipTargetScripts = opts.verifyTarget === false;
    const verified = await runVerifiedAutoFixWithChainZeroGate({
      repoPath: repoRoot,
      staticDir: opts.staticDir,
      apply: true,
      ignoreDirs,
      ignoreFiles,
      ...(skipTargetScripts
        ? {
            runTargetTypecheck: async () => ({ passed: true, output: 'Target typecheck skipped (verifyTarget=false)' }),
            runTargetTests: async () => ({ passed: true, output: 'Target tests skipped (verifyTarget=false)' })
          }
        : {})
    });
    const recipePlannedFixes: MechanicalFixItem[] = (verified.recipeResults ?? []).flatMap((rr) =>
      rr.edits.map((e) => ({
        kind: rr.recipeId,
        filePath: e.relPath,
        description: e.description
      }))
    );
    const plannedFixes: MechanicalFixItem[] = [
      ...verified.proposalsPlanned.map((p) => ({
        kind: mapCodemodKind(p.codemodId),
        filePath: p.filePath,
        description: p.description
      })),
      ...recipePlannedFixes
    ];
    const appliedFixes: MechanicalFixItem[] = [
      ...verified.proposalsApplied.map((p) => ({
        kind: mapCodemodKind(p.codemodId),
        filePath: p.filePath,
        description: p.description
      })),
      ...(verified.accepted ? recipePlannedFixes : [])
    ];
    return {
      mode: 'APPLIED',
      plannedFixes,
      appliedFixes: verified.appliedToTarget ? appliedFixes : [],
      ...(verified.appliedRecipeIds && verified.appliedRecipeIds.length > 0
        ? { appliedRecipeIds: verified.appliedRecipeIds }
        : {}),
      planDigest: verified.planDigest,
      ...(verified.journalId ? { journalId: verified.journalId } : {}),
      manualRequired: verified.diff.remainingFindings,
      findingsBefore: verified.diff.resolvedFindings.length + verified.diff.remainingFindings.length,
      findingsAfter: verified.diff.remainingFindings.length + verified.diff.newRegressions.length,
      resolvedByAutoFix: verified.resolvedFindingsCount,
      codemodsCatalogSize: DETERMINISTIC_CODEMOD_CATALOG.length,
      chainsBefore: verified.chainsBefore,
      chainsAfter: verified.chainsAfter,
      chainZeroProven: verified.chainZeroProven,
      verifiedByDiff: verified.accepted
    };
  }

  const tmpScanRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'prodweld-autofix-'));
  try {
    const warm = loadOrRefreshWarmContext(repoRoot, { ignoreDirs, ignoreFiles });
    const before = await runAudit({
      tier: 'fast',
      repoPath: repoRoot,
      ignoreDirs,
      ignoreFiles,
      outDir: path.join(tmpScanRoot, 'before'),
      warmContext: warm
    });

    const bundle = await planAutoFixBundle({
      repoRoot,
      files: warm.files,
      findings: before.findings,
      appContext: warm.appContext,
      staticDir: opts.staticDir
    });
    const { proposals, recipeResults, planDigest } = bundle;

    const plannedFixes: MechanicalFixItem[] = [
      ...proposals.map((p) => ({
        kind: mapCodemodKind(p.codemodId),
        filePath: p.filePath,
        description: p.description
      })),
      ...recipeResults.flatMap((rr) =>
        rr.edits.map((e) => ({
          kind: rr.recipeId,
          filePath: e.relPath,
          description: e.description
        }))
      )
    ];

    const manualRequired = before.findings.filter((f) => !ALL_AUTOFIXABLE_BUG_CLASSES.has(f.bugClass));
    return {
      mode: 'DRY_RUN',
      plannedFixes,
      appliedFixes: [],
      planDigest,
      manualRequired,
      findingsBefore: before.findings.length,
      codemodsCatalogSize: DETERMINISTIC_CODEMOD_CATALOG.length,
      chainsBefore: before.summary.compoundChainCount ?? 0,
      chainZeroProven: (before.summary.compoundChainCount ?? 0) === 0
    };
  } finally {
    fs.rmSync(tmpScanRoot, { recursive: true, force: true });
  }
}
