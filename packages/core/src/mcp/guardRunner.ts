import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import {
  runVerifiedAutoFixWithChainZeroGate,
  type VerifiedAutoFixResult
} from '../autofix/verifiedFixRunner.js';
import {
  evaluateInvariants,
  type InvariantViolation
} from '../invariants/invariantsEvaluator.js';
import { validateInvariantsFile } from '../invariants/invariantsSchema.js';
import { discoverAuditors } from '../registry/auditorLoader.js';
import { correlateAgenticFlowChains } from '../runner/agenticFlowCorrelator.js';
import { correlateCompoundChains } from '../runner/compoundChainCorrelator.js';
import { correlateContractDriftChains } from '../runner/contractDriftCorrelator.js';
import { isNonProductionPath } from '../runner/posixPathUtils.js';
import { DEFAULT_IGNORE_DIRS } from '../runner/runAudit.js';
import {
  applyGovernedSuppressions,
  extractInlineSuppressions,
  loadSuppressionsFile
} from '../runner/suppressions.js';
import { correlateTaintLiteChains } from '../runner/taintLiteCorrelator.js';
import type {
  AuditFinding,
  CompoundExploitChainV4,
  RepoAuditContext,
  RepoFileEntry,
  SuppressedFindingRecord
} from '../types.js';
import {
  expandFilesWithOneHopImporters,
  loadOrRefreshWarmContext
} from './warmContextCache.js';

export type GuardPhase = 'pre-tool' | 'post-edit' | 'pre-commit';
export type GuardMode = 'block' | 'suggest' | 'auto-heal';
export type GuardDecision = 'ALLOW' | 'WARN' | 'BLOCK';

export interface PreShipGuardOptions {
  repoPath: string;
  filePaths?: readonly string[];
  staged?: boolean;
  phase?: GuardPhase;
  mode?: GuardMode;
  maxLatencyMs?: number;
  commandText?: string;
  ignoreDirs?: readonly string[];
  ignoreFiles?: readonly string[];
  cacheDir?: string;
}

export interface PreShipGuardResult {
  decision: GuardDecision;
  blocked?: boolean;
  exitCode: 0 | 2;
  phase: GuardPhase;
  mode: GuardMode;
  cacheHit: 'memory' | 'disk' | 'cold' | 'fast-path';
  durationMs: number;
  budgetMs: number;
  budgetExceeded: boolean;
  targetFiles: string[];
  oneHopImporters: string[];
  auditorsRun: number;
  findings: AuditFinding[];
  p0Count: number;
  p1Count: number;
  p2Count: number;
  blockedReasons: string[];
  invariantViolations?: InvariantViolation[];
  diagnosticFeedback: string;
  autoHeal?: {
    attempted: boolean;
    accepted: boolean;
    appliedToTarget: boolean;
    rolledBack: boolean;
    resolvedFindingsCount: number;
    appliedRecipeIds?: string[];
    journalId?: string;
    reason: string;
  };
}

// Sensitive files that AI coding tools should not read/write/commit directly without explicit human approval
const SENSITIVE_FILE_RE =
  /(?:^|\/)(?:\.env(?:\.[A-Za-z0-9._-]+)?|\.npmrc|\.pypirc|\.netrc|id_rsa|id_ed25519|id_ecdsa|credentials\.json|service[-_]?account[^/]*\.json|[^/]*\.pem|[^/]*\.p12|[^/]*\.pfx|[^/]*\.key)$/i;

const SAFE_ENV_EXAMPLE_RE =
  /(?:^|\/)\.env\.(?:example|sample|template|defaults|schema|test)$/i;

const SENSITIVE_SHELL_COMMAND_RE =
  /(?:\b(?:cat|type|head|tail|less|more|sed|awk|grep|printenv|env|get-content|gc|select-string|sls)\b[^\n]*(?:(?:^|[\s"'/\\=])\.env(?!(?:\.(?:example|sample|template|defaults|schema|test))(?=$|[\s"'`;&|]))(?:\.[A-Za-z0-9._-]+)?(?=$|[\s"'`;&|])|id_rsa|id_ed25519|id_ecdsa|\.pem\b|credentials\.json|service[-_]?account[^\s"']*\.json|\.npmrc\b|\.pypirc\b|\.netrc\b)|\b(?:echo|write-output|write-host|printf)\s+["']?\$(?:env:)?[A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD))/i;

// Repo auditors that require whole-repo test/lockfile scans or heavy mutation checks and are skipped in <2s edit guard
export const SLOW_OR_WHOLE_REPO_ONLY_AUDITORS = new Set<string>([
  'false-green',
  'dependencies',
  'semgrep'
]);

function toPosix(p: string): string {
  return p.replace(/\\/g, '/');
}

export function isSensitiveSecretFile(filePath: string): boolean {
  const norm = toPosix(filePath).replace(/^\.\//, '');
  if (SAFE_ENV_EXAMPLE_RE.test(norm)) return false;
  return SENSITIVE_FILE_RE.test(norm);
}

export function getStagedGitFiles(repoRoot: string): string[] {
  try {
    const out = execFileSync(
      'git',
      ['-c', 'core.quotepath=false', 'diff', '--cached', '--name-only', '--diff-filter=ACMR'],
      {
        cwd: repoRoot,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: 5_000
      }
    );
    return out
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
  } catch {
    return [];
  }
}

function normalizeForMatch(repoRoot: string, rawPath: string): string {
  const abs = path.isAbsolute(rawPath) ? rawPath : path.resolve(repoRoot, rawPath);
  const rel = path.relative(repoRoot, abs);
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
    return toPosix(rel).replace(/^\.\//, '');
  }
  return toPosix(rawPath).replace(/^\.\//, '').replace(/^\/+/, '');
}

function matchesScopedFiles(
  finding: AuditFinding,
  scopedSet: ReadonlySet<string>,
  repoRoot: string
): boolean {
  if (!finding.filePath) return false;
  const norm = normalizeForMatch(repoRoot, finding.filePath);
  if (scopedSet.has(norm)) return true;
  if (process.platform === 'win32') {
    const lower = norm.toLowerCase();
    for (const s of scopedSet) {
      if (s.toLowerCase() === lower) return true;
    }
  }
  return false;
}

/**
 * WeldMCP Zero-Touch AI-Agent Pre-Ship Firewall (<2s Sidecar Guard).
 * - `pre-tool` defaults to `mode: 'block'` (fast-path exitCode 2 on sensitive files / secret-dump commands;
 *   fast-path ALLOW on non-sensitive files so coding agents are never locked out of reading/editing broken files).
 * - `post-edit` defaults to `mode: 'suggest'` (exitCode 0 with structured diagnostic feedback).
 * - `pre-commit` defaults to `mode: 'block'` (exitCode 2 on sensitive files, P0 defects, or enforced invariants).
 * - `mode: 'auto-heal'` is strictly opt-in and gated by isolated `verifiedFixRunner`.
 */
export async function runPreShipGuard(
  options: PreShipGuardOptions
): Promise<PreShipGuardResult> {
  const start = Date.now();
  const repoRoot = path.resolve(options.repoPath);
  const phase: GuardPhase = options.phase ?? 'post-edit';
  const mode: GuardMode =
    options.mode ?? (phase === 'post-edit' ? 'suggest' : 'block');
  const budgetMs =
    typeof options.maxLatencyMs === 'number' && options.maxLatencyMs > 0
      ? options.maxLatencyMs
      : 2000;

  const rawPaths: string[] = [...(options.filePaths ?? [])];
  if (options.staged) {
    for (const stagedPath of getStagedGitFiles(repoRoot)) {
      if (!rawPaths.includes(stagedPath)) rawPaths.push(stagedPath);
    }
  }

  // Fast <5ms sensitive file / shell secret-dump guard for pre-tool & pre-commit
  const blockedReasons: string[] = [];
  const sensitiveHits: AuditFinding[] = [];
  for (const fp of rawPaths) {
    const norm = normalizeForMatch(repoRoot, fp);
    if (isSensitiveSecretFile(norm)) {
      const reason = `Blocked sensitive secret/credential file access: "${norm}". Use .env.example or explicit human review instead.`;
      blockedReasons.push(reason);
      sensitiveHits.push({
        id: `guard-sensitive-file:${norm}`,
        auditorId: 'secrets',
        bugClass: 'committed-env-file',
        severity: 'P0',
        title: `Sensitive credential file targeted (${norm})`,
        detail: reason,
        evidence: norm,
        filePath: norm,
        recommendation:
          'Keep secrets out of AI agent edits and commits; store secrets in environment vaults and reference .env.example.'
      });
    }
  }

  if (options.commandText && SENSITIVE_SHELL_COMMAND_RE.test(options.commandText)) {
    const reason =
      'Blocked shell command attempting to print or read secret files (.env / private keys / credentials).';
    blockedReasons.push(reason);
    sensitiveHits.push({
      id: 'guard-sensitive-shell-command',
      auditorId: 'secrets',
      bugClass: 'hardcoded-secret',
      severity: 'P0',
      title: 'Sensitive secret-dump command blocked by WeldMCP Pre-Ship Guard',
      detail: reason,
      evidence: options.commandText.slice(0, 120),
      recommendation: 'Inspect non-secret configuration templates instead of dumping .env or private keys.'
    });
  }

  if (phase === 'pre-tool') {
    const durationMs = Date.now() - start;
    const normalizedTargets = rawPaths.map((p) => normalizeForMatch(repoRoot, p));
    if (sensitiveHits.length > 0) {
      const shouldBlock = mode === 'block';
      return {
        decision: shouldBlock ? 'BLOCK' : 'WARN',
        blocked: shouldBlock,
        exitCode: shouldBlock ? 2 : 0,
        phase,
        mode,
        cacheHit: 'fast-path',
        durationMs,
        budgetMs,
        budgetExceeded: false,
        targetFiles: normalizedTargets,
        oneHopImporters: [],
        auditorsRun: 0,
        findings: sensitiveHits,
        p0Count: sensitiveHits.length,
        p1Count: 0,
        p2Count: 0,
        blockedReasons,
        diagnosticFeedback: blockedReasons.join(' ')
      };
    }

    return {
      decision: 'ALLOW',
      blocked: false,
      exitCode: 0,
      phase,
      mode,
      cacheHit: 'fast-path',
      durationMs,
      budgetMs,
      budgetExceeded: false,
      targetFiles: normalizedTargets,
      oneHopImporters: [],
      auditorsRun: 0,
      findings: [],
      p0Count: 0,
      p1Count: 0,
      p2Count: 0,
      blockedReasons: [],
      diagnosticFeedback:
        normalizedTargets.length === 0
          ? 'WeldMCP Guard (pre-tool): no sensitive files or secret-dump commands detected — ALLOW.'
          : `WeldMCP Guard (pre-tool): no sensitive files or secret-dump commands in ${normalizedTargets.length} target(s) (${durationMs}ms, fast-path) — ALLOW.`
    };
  }

  if (rawPaths.length === 0) {
    const durationMs = Date.now() - start;
    return {
      decision: 'ALLOW',
      exitCode: 0,
      phase,
      mode,
      cacheHit: 'fast-path',
      durationMs,
      budgetMs,
      budgetExceeded: false,
      targetFiles: [],
      oneHopImporters: [],
      auditorsRun: 0,
      findings: [],
      p0Count: 0,
      p1Count: 0,
      p2Count: 0,
      blockedReasons: [],
      diagnosticFeedback: 'WeldMCP Guard: no changed files in scope — ALLOW.'
    };
  }

  // Dual-layer warm context load (in-memory Map for MCP, os.tmpdir() disk cache for CLI)
  const ignoreDirs = options.ignoreDirs ?? DEFAULT_IGNORE_DIRS;
  const ignoreFiles = options.ignoreFiles ?? [];
  let warm = loadOrRefreshWarmContext(repoRoot, {
    ignoreDirs,
    ignoreFiles,
    hintFiles: rawPaths,
    cacheDir: options.cacheDir
  });

  const expanded = expandFilesWithOneHopImporters(repoRoot, rawPaths, warm.reverseImports);
  const scopedSet = new Set<string>(expanded.scopedFiles);
  const filesByRel = new Map<string, RepoFileEntry>(warm.files.map((f) => [f.relPath, f]));

  // Include scoped files + root package.json (for framework/dependency awareness)
  const auditorFiles: RepoFileEntry[] = [];
  const addedRel = new Set<string>();
  for (const rel of expanded.scopedFiles) {
    const entry = filesByRel.get(rel);
    if (entry && !addedRel.has(entry.relPath)) {
      auditorFiles.push(entry);
      addedRel.add(entry.relPath);
    }
  }
  const rootPkg = filesByRel.get('package.json');
  if (rootPkg && !addedRel.has('package.json')) {
    auditorFiles.push(rootPkg);
    addedRel.add('package.json');
  }

  const allAuditors = await discoverAuditors();
  const guardAuditors = allAuditors.filter(
    (a) =>
      a.scope === 'repo' &&
      a.tier === 'fast' &&
      !SLOW_OR_WHOLE_REPO_ONLY_AUDITORS.has(a.id)
  );

  const repoCtx: RepoAuditContext = {
    scope: 'repo',
    repoRoot,
    files: auditorFiles,
    productionFiles: auditorFiles.filter((f) => !isNonProductionPath(f.relPath, repoRoot)),
    ignoreDirs,
    ignoreFiles,
    online: false,
    semgrep: false,
    gitHistoryLimit: 0,
    skipGitHistory: true,
    appContext: warm.appContext
  };

  const findings: AuditFinding[] = [...sensitiveHits];
  const seenFindingKey = new Set<string>(findings.map((f) => `${f.bugClass}::${f.filePath ?? ''}::${f.line ?? 0}`));
  let auditorsRun = 0;
  let budgetExceeded = false;

  for (const auditor of guardAuditors) {
    if (Date.now() - start >= budgetMs) {
      budgetExceeded = true;
      break;
    }
    try {
      const res = await auditor.run(repoCtx as never);
      auditorsRun += 1;
      for (const f of res.findings) {
        if (!matchesScopedFiles(f, scopedSet, repoRoot)) continue;
        const key = `${f.bugClass}::${f.filePath ?? ''}::${f.line ?? 0}`;
        if (!seenFindingKey.has(key)) {
          seenFindingKey.add(key);
          findings.push(f);
        }
      }
    } catch {
      // Individual auditor errors must not crash a fast edit guard
    }
  }

  let autoHealSummary: PreShipGuardResult['autoHeal'] | undefined;
  let effectiveFindings = findings;

  // Apply governed suppressions (file + inline) BEFORE auto-heal so guard mode mirrors runAudit,
  // never attempts to auto-heal already-governed suppressed findings, and feeds no-new-suppression invariants.
  let suppressedFindings: SuppressedFindingRecord[] | undefined;
  const suppressedSeverities: Record<string, 'P0' | 'P1' | 'P2'> = {};
  {
    const loadedSup = loadSuppressionsFile(repoRoot);
    const inlineSups = extractInlineSuppressions(auditorFiles);
    const combinedSups = [...loadedSup.entries, ...inlineSups];
    if (combinedSups.length > 0 || loadedSup.loadError) {
      const sevById = new Map(effectiveFindings.map((f) => [f.id, f.severity] as const));
      const supRes = applyGovernedSuppressions(effectiveFindings, combinedSups, {
        loadError: loadedSup.loadError
      });
      effectiveFindings = supRes.activeFindings;
      if (supRes.suppressedFindings.length > 0) {
        suppressedFindings = supRes.suppressedFindings;
        for (const s of supRes.suppressedFindings) {
          const sev = sevById.get(s.findingId);
          if (sev) suppressedSeverities[s.findingId] = sev;
        }
      }
    }
  }

  // Strictly opt-in auto-heal gated by verifiedFixRunner (isolated sandbox + rollback + auto-selected multi-file recipes)
  if (mode === 'auto-heal' && effectiveFindings.length > 0) {
    let healRes: VerifiedAutoFixResult;
    try {
      healRes = await runVerifiedAutoFixWithChainZeroGate({
        repoPath: repoRoot,
        apply: true,
        ignoreDirs,
        ignoreFiles,
        warmContext: warm
      });
      autoHealSummary = {
        attempted: true,
        accepted: healRes.accepted,
        appliedToTarget: healRes.appliedToTarget,
        rolledBack: healRes.rolledBack,
        resolvedFindingsCount: healRes.resolvedFindingsCount,
        ...(healRes.appliedRecipeIds && healRes.appliedRecipeIds.length > 0
          ? { appliedRecipeIds: healRes.appliedRecipeIds }
          : {}),
        ...(healRes.journalId ? { journalId: healRes.journalId } : {}),
        reason: healRes.reason
      };
      if (healRes.accepted && healRes.appliedToTarget) {
        // Refresh warm context after auto-heal mutates files so invariants evaluation sees post-heal state
        warm = loadOrRefreshWarmContext(repoRoot, {
          ignoreDirs,
          ignoreFiles,
          hintFiles: rawPaths,
          cacheDir: options.cacheDir
        });
        if (healRes.resolvedFindingsCount > 0) {
          const remainingIds = new Set(
            healRes.diff.remainingFindings.map((f) => `${f.bugClass}::${f.filePath ?? ''}`)
          );
          effectiveFindings = effectiveFindings.filter(
            (f) => remainingIds.has(`${f.bugClass}::${f.filePath ?? ''}`)
          );
        }
      }
    } catch (err) {
      autoHealSummary = {
        attempted: true,
        accepted: false,
        appliedToTarget: false,
        rolledBack: true,
        resolvedFindingsCount: 0,
        reason: err instanceof Error ? err.message : String(err)
      };
    }
  }

  // Evaluate `prodweld.invariants.json` (invariants/v1) over warmContextCache v2 `ArcContextGraphV2`
  let invariantViolations: InvariantViolation[] | undefined;
  const invariantsPath = path.join(repoRoot, 'prodweld.invariants.json');
  if (fs.existsSync(invariantsPath)) {
    try {
      const parsedRaw = JSON.parse(fs.readFileSync(invariantsPath, 'utf8')) as unknown;
      const validated = validateInvariantsFile(parsedRaw);
      if (!validated.ok) {
        const errMsg = `Invalid prodweld.invariants.json: ${validated.errors.join('; ')}`;
        blockedReasons.push(errMsg);
        effectiveFindings = [
          ...effectiveFindings,
          {
            id: 'guard-invalid-invariants-file',
            auditorId: 'invariants',
            bugClass: 'invariant-contract-invalid',
            severity: 'P0',
            title: 'Invalid prodweld.invariants.json contract',
            detail: errMsg,
            evidence: 'prodweld.invariants.json',
            filePath: 'prodweld.invariants.json',
            recommendation: 'Fix schema errors in prodweld.invariants.json or re-infer with prodweld_invariants_infer.'
          }
        ];
      } else {
        const needsChainEval = validated.value.invariants.some(
          (inv) => inv.rule.kind === 'max-compound-chains'
        );
        let guardCompoundChains: CompoundExploitChainV4[] | undefined;
        if (needsChainEval) {
          const taintChains = correlateTaintLiteChains(warm.appContext, effectiveFindings);
          const contractDriftChains = correlateContractDriftChains(warm.appContext, effectiveFindings);
          const agenticChains = correlateAgenticFlowChains(warm.appContext, effectiveFindings);
          guardCompoundChains = correlateCompoundChains(effectiveFindings, {
            appContext: warm.appContext,
            taintChains,
            contractDriftChains,
            agenticChains
          }).compoundChains as CompoundExploitChainV4[];
        }
        const invEval = evaluateInvariants({
          invariantsFile: validated.value,
          appContext: warm.appContext,
          ...(guardCompoundChains ? { compoundChains: guardCompoundChains } : {}),
          findings: effectiveFindings,
          options: {
            ...(suppressedFindings ? { suppressedFindings } : {}),
            ...(Object.keys(suppressedSeverities).length > 0 ? { suppressedSeverities } : {})
          }
        });
        if (invEval.violations.length > 0) {
          invariantViolations = invEval.violations;
          const nextFindings = [...effectiveFindings];
          for (const v of invEval.violations) {
            if (v.enforcement === 'enforce') {
              const reason = `[ENFORCE INVARIANT ${v.invariantId}] ${v.message}`;
              if (!blockedReasons.includes(reason)) blockedReasons.push(reason);
            }
            if (v.enforcement === 'enforce' || v.enforcement === 'warn') {
              nextFindings.push({
                id: `invariant-${v.invariantId}-${v.target}`,
                auditorId: 'invariants',
                bugClass: v.ruleKind,
                severity: v.severity,
                title: `[Invariant ${v.invariantId}] ${v.message}`,
                detail: v.message,
                evidence: v.target,
                ...(v.filePath ? { filePath: v.filePath } : {}),
                ...(v.line ? { line: v.line } : {}),
                recommendation: `Satisfy invariant "${v.invariantId}" (${v.ruleKind}) or add a governed non-wildcard exception.`
              });
            }
          }
          effectiveFindings = nextFindings;
        }
      }
    } catch (err) {
      const errMsg = `Failed to parse prodweld.invariants.json: ${err instanceof Error ? err.message : String(err)}`;
      blockedReasons.push(errMsg);
      effectiveFindings = [
        ...effectiveFindings,
        {
          id: 'guard-invalid-invariants-parse-error',
          auditorId: 'invariants',
          bugClass: 'invariant-contract-invalid',
          severity: 'P0',
          title: 'Invalid prodweld.invariants.json contract',
          detail: errMsg,
          evidence: 'prodweld.invariants.json',
          filePath: 'prodweld.invariants.json',
          recommendation: 'Fix JSON syntax errors in prodweld.invariants.json or re-infer with prodweld_invariants_infer.'
        }
      ];
    }
  }

  const p0Count = effectiveFindings.filter((f) => f.severity === 'P0').length;
  const p1Count = effectiveFindings.filter((f) => f.severity === 'P1').length;
  const p2Count = effectiveFindings.filter((f) => f.severity === 'P2').length;

  for (const f of effectiveFindings) {
    if (f.severity === 'P0') {
      const msg = `[P0 ${f.bugClass}] ${f.title}${f.filePath ? ` (${f.filePath}${f.line ? `:${f.line}` : ''})` : ''}`;
      if (!blockedReasons.includes(msg)) blockedReasons.push(msg);
    }
  }

  const canBlock = mode === 'block';
  const hasEnforcedInvariantViolation = Boolean(
    invariantViolations?.some((v) => v.enforcement === 'enforce')
  );
  const hasWarnInvariantViolation = Boolean(
    invariantViolations?.some((v) => v.enforcement === 'warn')
  );
  let decision: GuardDecision = 'ALLOW';
  let exitCode: 0 | 2 = 0;

  if (p0Count > 0 || hasEnforcedInvariantViolation) {
    if (canBlock) {
      decision = 'BLOCK';
      exitCode = 2;
    } else {
      decision = 'WARN';
      exitCode = 0;
    }
  } else if (p1Count > 0 || hasWarnInvariantViolation) {
    decision = 'WARN';
    exitCode = 0;
  }
  const blocked = decision === 'BLOCK';

  const durationMs = Date.now() - start;
  const diagnosticFeedback =
    effectiveFindings.length === 0
      ? `WeldMCP Pre-Ship Guard: ALLOW (${expanded.targetFiles.length} file(s), ${durationMs}ms, cache=${warm.cacheHit}).`
      : `WeldMCP Pre-Ship Guard: ${decision} — ${p0Count} P0, ${p1Count} P1, ${p2Count} P2 in ${expanded.scopedFiles.length} scoped file(s) (${durationMs}ms). Top issue: ${effectiveFindings[0]!.title}${effectiveFindings[0]!.recommendation ? ` — Fix: ${effectiveFindings[0]!.recommendation}` : ''}`;

  return {
    decision,
    blocked,
    exitCode,
    phase,
    mode,
    cacheHit: warm.cacheHit,
    durationMs,
    budgetMs,
    budgetExceeded,
    targetFiles: expanded.targetFiles,
    oneHopImporters: expanded.oneHopImporters,
    auditorsRun,
    findings: effectiveFindings,
    p0Count,
    p1Count,
    p2Count,
    blockedReasons,
    ...(invariantViolations ? { invariantViolations } : {}),
    diagnosticFeedback,
    ...(autoHealSummary ? { autoHeal: autoHealSummary } : {})
  };
}

/**
 * Formats structured non-blocking diagnostic JSON or blocking stderr guidance for Claude Code / Cursor hooks.
 */
export function formatHookOutputPayload(
  result: PreShipGuardResult,
  ide?: 'claude' | 'cursor'
): Record<string, unknown> {
  if (ide === 'claude') {
    return {
      decision: result.decision === 'BLOCK' ? 'block' : undefined,
      blocked: result.decision === 'BLOCK',
      reason: result.decision === 'BLOCK' ? result.diagnosticFeedback : undefined,
      ...(result.invariantViolations?.length
        ? { invariantViolations: result.invariantViolations }
        : {}),
      hookSpecificOutput: {
        hookEventName: result.phase === 'pre-tool' ? 'PreToolUse' : 'PostToolUse',
        additionalContext: result.diagnosticFeedback,
        prodweldDecision: result.decision,
        blocked: result.decision === 'BLOCK',
        p0Count: result.p0Count,
        p1Count: result.p1Count,
        durationMs: result.durationMs,
        cacheHit: result.cacheHit,
        ...(result.invariantViolations?.length
          ? { invariantViolations: result.invariantViolations }
          : {}),
        findings: result.findings.slice(0, 10).map((f) => ({
          severity: f.severity,
          bugClass: f.bugClass,
          title: f.title,
          filePath: f.filePath,
          line: f.line,
          recommendation: f.recommendation
        }))
      }
    };
  }
  return {
    continue: result.decision !== 'BLOCK',
    blocked: result.decision === 'BLOCK',
    userMessage: result.diagnosticFeedback,
    prodweldDecision: result.decision,
    exitCode: result.exitCode,
    durationMs: result.durationMs,
    cacheHit: result.cacheHit,
    p0Count: result.p0Count,
    p1Count: result.p1Count,
    ...(result.invariantViolations?.length
      ? { invariantViolations: result.invariantViolations }
      : {}),
    findings: result.findings.slice(0, 10).map((f) => ({
      severity: f.severity,
      bugClass: f.bugClass,
      title: f.title,
      filePath: f.filePath,
      line: f.line,
      recommendation: f.recommendation
    }))
  };
}
