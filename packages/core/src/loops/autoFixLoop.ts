import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  AUTOFIXABLE_BUG_CLASSES,
  DETERMINISTIC_CODEMOD_CATALOG,
  planDeterministicCodemods,
  type DeterministicCodemodId
} from '../autofix/codemodRegistry.js';
import { runVerifiedAutoFixWithChainZeroGate } from '../autofix/verifiedFixRunner.js';
import { collectRepoFiles, DEFAULT_IGNORE_DIRS, runAudit } from '../runner/runAudit.js';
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
    | DeterministicCodemodId;
  filePath: string;
  description: string;
}

export interface AutoFixResult {
  mode: 'DRY_RUN' | 'APPLIED';
  plannedFixes: MechanicalFixItem[];
  appliedFixes: MechanicalFixItem[];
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

function mapCodemodKind(id: DeterministicCodemodId): MechanicalFixItem['kind'] {
  if (id === 'gitignore-hardening') return 'gitignore';
  if (id === 'noopener-noreferrer-links') return 'noopener-link';
  if (id === 'edge-security-headers') return 'security-headers';
  if (id === 'html-baseline-meta') return 'html-baseline-meta';
  return id;
}

/**
 * Loop 3: Deterministic Codemod & Target-Verified Chain-Zero Auto-Fix Loop.
 * Plans up to 18 zero-hallucination deterministic AST/config codemods; when `--apply`
 * is passed, verifies inside an isolated sandbox with target typecheck/tests + WeldDiff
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
    const plannedFixes: MechanicalFixItem[] = verified.proposalsPlanned.map((p) => ({
      kind: mapCodemodKind(p.codemodId),
      filePath: p.filePath,
      description: p.description
    }));
    const appliedFixes: MechanicalFixItem[] = verified.proposalsApplied.map((p) => ({
      kind: mapCodemodKind(p.codemodId),
      filePath: p.filePath,
      description: p.description
    }));
    return {
      mode: 'APPLIED',
      plannedFixes,
      appliedFixes: verified.appliedToTarget ? appliedFixes : [],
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
    const before = await runAudit({
      tier: 'fast',
      repoPath: repoRoot,
      ignoreDirs,
      ignoreFiles,
      outDir: path.join(tmpScanRoot, 'before')
    });

    const files = collectRepoFiles(repoRoot, ignoreDirs, ignoreFiles);
    const proposals = planDeterministicCodemods({
      repoRoot,
      files,
      findings: before.findings,
      staticDir: opts.staticDir
    });

    const plannedFixes: MechanicalFixItem[] = proposals.map((p) => ({
      kind: mapCodemodKind(p.codemodId),
      filePath: p.filePath,
      description: p.description
    }));

    const manualRequired = before.findings.filter((f) => !AUTOFIXABLE_BUG_CLASSES.has(f.bugClass));
    return {
      mode: 'DRY_RUN',
      plannedFixes,
      appliedFixes: [],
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
