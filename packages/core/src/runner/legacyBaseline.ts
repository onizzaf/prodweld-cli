import fs from 'node:fs';
import path from 'node:path';
import { isBlockingChain, resolveEffectiveFindingSeverity } from '../report/scoring.js';
import {
  findingStableKey,
  type AuditFinding,
  type AuditReport,
  type BaselineEvaluationSummary,
  type CompoundExploitChainV4
} from '../types.js';

export const DEFAULT_BASELINE_REL_PATH = path.join('.prodweld', 'baseline.json');

export interface LegacyBaselineFile {
  schemaVersion: '1.0.0';
  generatedAt: string;
  updatedAt: string;
  note: string;
  /** Sorted unique findingStableKey values for legacy P1/P2 findings only. P0 findings are never stored. */
  entries: string[];
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

export function resolveDefaultBaselinePath(repoPath?: string): string {
  const baseDir = repoPath ? path.resolve(repoPath) : process.cwd();
  return path.join(baseDir, DEFAULT_BASELINE_REL_PATH);
}

function formatDisplayBaselinePath(filePath: string, repoRoot?: string): string {
  const absFile = path.resolve(filePath);
  if (repoRoot) {
    const absRepo = path.resolve(repoRoot);
    const rel = path.relative(absRepo, absFile);
    if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
      return rel.replace(/\\/g, '/');
    }
  }
  return absFile;
}

export function loadLegacyBaseline(filePath: string): LegacyBaselineFile {
  const absPath = path.resolve(filePath);
  if (!fs.existsSync(absPath)) {
    throw new Error(`Baseline file not found: ${absPath}. Run with --update-baseline to create it.`);
  }
  let stat: fs.Stats;
  try {
    stat = fs.statSync(absPath);
  } catch (err) {
    throw new Error(
      `Unable to access baseline file "${absPath}": ${err instanceof Error ? err.message : String(err)}`
    );
  }
  if (!stat.isFile()) {
    throw new Error(`Baseline path is not a regular file: ${absPath}`);
  }

  let parsed: unknown;
  try {
    const raw = fs.readFileSync(absPath, 'utf8').replace(/^\uFEFF/, '');
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(
      `Invalid baseline JSON at "${absPath}": ${err instanceof Error ? err.message : String(err)}`
    );
  }

  if (!isPlainObject(parsed)) {
    throw new Error(`Invalid baseline schema at "${absPath}": root must be a JSON object.`);
  }
  if (parsed.schemaVersion !== '1.0.0') {
    throw new Error(
      `Unsupported baseline schemaVersion at "${absPath}": expected "1.0.0", got ${JSON.stringify(parsed.schemaVersion)}.`
    );
  }
  if (!Array.isArray(parsed.entries) || !parsed.entries.every((e) => typeof e === 'string' && e.length > 0)) {
    throw new Error(`Invalid baseline schema at "${absPath}": "entries" must be an array of non-empty strings.`);
  }

  return {
    schemaVersion: '1.0.0',
    generatedAt: typeof parsed.generatedAt === 'string' ? parsed.generatedAt : new Date().toISOString(),
    updatedAt: typeof parsed.updatedAt === 'string' ? parsed.updatedAt : new Date().toISOString(),
    note: typeof parsed.note === 'string' ? parsed.note : 'Legacy P1/P2 findings only (Hard P0 Rail active).',
    entries: [...new Set(parsed.entries)].sort()
  };
}

export function saveLegacyBaseline(filePath: string, data: LegacyBaselineFile): string {
  const absPath = path.resolve(filePath);
  fs.mkdirSync(path.dirname(absPath), { recursive: true });
  const normalized: LegacyBaselineFile = {
    schemaVersion: '1.0.0',
    generatedAt: data.generatedAt,
    updatedAt: data.updatedAt,
    note: data.note,
    entries: [...new Set(data.entries)].sort()
  };
  fs.writeFileSync(absPath, `${JSON.stringify(normalized, null, 2)}\n`, 'utf8');
  return absPath;
}

function isP0Finding(finding: AuditFinding, strictCve?: boolean): boolean {
  if (String(finding.severity ?? '').trim().toUpperCase() === 'P0') return true;
  return resolveEffectiveFindingSeverity(finding, { strictCve }) === 'P0';
}

function isAntiFalseGreenFail(report: AuditReport): boolean {
  const { summary } = report;
  if (report.wafBlocked?.blocked) return true;
  if (summary.unverifiedSurface) return true;
  if (
    summary.score === 0 &&
    summary.p0Count === 0 &&
    summary.p1Count === 0 &&
    summary.p2Count === 0 &&
    summary.status === 'FAIL'
  ) {
    return true;
  }
  return false;
}

export function isIncompleteOrUnverifiedReport(report: AuditReport): boolean {
  return report.summary.auditorsErrored > 0 || isAntiFalseGreenFail(report);
}

function countBlockingNewOrP0Chains(
  report: AuditReport,
  baselinedFindingIds: ReadonlySet<string>,
  strictCve?: boolean
): number {
  const findingById = new Map<string, AuditFinding>();
  for (const f of report.findings) {
    findingById.set(f.id, f);
  }
  const exploitChains = (report.compoundChains ?? []).filter(
    (c) => c.fusionKind !== 'corroborated-root-cause'
  );
  let count = 0;
  for (const chain of exploitChains) {
    const v4 = chain as CompoundExploitChainV4;
    const hasMaliciousPackage = Boolean(
      v4.hasMaliciousPackage || chain.findingIds.some((id) => findingById.get(id)?.isMaliciousPackage)
    );
    const hasCisaKev = Boolean(
      v4.hasCisaKev || chain.findingIds.some((id) => findingById.get(id)?.activelyExploited)
    );
    if (!isBlockingChain(chain, { strictCve, hasMaliciousPackage, hasCisaKev })) {
      continue;
    }
    if (chain.severity === 'P0' || chain.findingIds.length === 0) {
      count += 1;
      continue;
    }
    const touchesNewOrP0 = chain.findingIds.some((id) => {
      const f = findingById.get(id);
      return !f || !baselinedFindingIds.has(id);
    });
    if (touchesNewOrP0) {
      count += 1;
    }
  }
  return count;
}

export function evaluateReportAgainstBaseline(
  report: AuditReport,
  opts: {
    baseline: LegacyBaselineFile;
    filePath: string;
    repoRoot?: string;
    strictCve?: boolean;
  }
): BaselineEvaluationSummary {
  const baselineKeys = new Set(opts.baseline.entries);
  const baselinedFindingIds = new Set<string>();
  let baselinedP1Count = 0;
  let baselinedP2Count = 0;
  let newP0Count = 0;
  let newP1Count = 0;
  let newP2Count = 0;
  let p0RailProtectedCount = 0;

  for (const finding of report.findings) {
    const key = findingStableKey(finding);
    const inBaseline = baselineKeys.has(key);
    if (isP0Finding(finding, opts.strictCve)) {
      if (inBaseline) {
        p0RailProtectedCount += 1;
      } else {
        newP0Count += 1;
      }
      continue;
    }

    const eff = resolveEffectiveFindingSeverity(finding, { strictCve: opts.strictCve });
    if (inBaseline) {
      baselinedFindingIds.add(finding.id);
      if (eff === 'P1') baselinedP1Count += 1;
      else baselinedP2Count += 1;
    } else if (eff === 'P1') {
      newP1Count += 1;
    } else {
      newP2Count += 1;
    }
  }

  const blockingNewOrP0ChainCount = countBlockingNewOrP0Chains(
    report,
    baselinedFindingIds,
    opts.strictCve
  );
  const incompleteOrUnverified = isIncompleteOrUnverifiedReport(report);
  const passed =
    !incompleteOrUnverified &&
    newP0Count === 0 &&
    p0RailProtectedCount === 0 &&
    newP1Count === 0 &&
    blockingNewOrP0ChainCount === 0;

  const baselinedCount = baselinedP1Count + baselinedP2Count;
  const newFindingsCount = newP0Count + newP1Count + newP2Count;

  return {
    mode: 'check',
    filePath: formatDisplayBaselinePath(opts.filePath, opts.repoRoot),
    passed,
    verdict: passed ? 'PASS' : 'FAIL',
    totalFindings: report.findings.length,
    baselinedCount,
    baselinedP1Count,
    baselinedP2Count,
    newFindingsCount,
    newP0Count,
    newP1Count,
    newP2Count,
    p0RailProtectedCount,
    blockingNewOrP0ChainCount
  };
}

export function updateBaselineFromReport(
  report: AuditReport,
  opts: {
    filePath: string;
    existing?: LegacyBaselineFile;
    repoRoot?: string;
    strictCve?: boolean;
  }
): { baseline: LegacyBaselineFile; summary: BaselineEvaluationSummary } {
  const nowIso = new Date().toISOString();
  const nextKeys = new Set<string>();
  const p0Keys = new Set<string>();
  const baselinedFindingIds = new Set<string>();
  let baselinedP1Count = 0;
  let baselinedP2Count = 0;
  let p0RailProtectedCount = 0;

  for (const finding of report.findings) {
    const key = findingStableKey(finding);
    if (isP0Finding(finding, opts.strictCve)) {
      p0Keys.add(key);
      p0RailProtectedCount += 1;
      continue;
    }
    nextKeys.add(key);
    baselinedFindingIds.add(finding.id);
    const eff = resolveEffectiveFindingSeverity(finding, { strictCve: opts.strictCve });
    if (eff === 'P1') baselinedP1Count += 1;
    else baselinedP2Count += 1;
  }

  // Never allow a P0 key to be persisted even if a same-key P1/P2 twin exists in the same report.
  for (const key of p0Keys) {
    nextKeys.delete(key);
  }
  if (p0Keys.size > 0) {
    for (const finding of report.findings) {
      if (!isP0Finding(finding, opts.strictCve) && p0Keys.has(findingStableKey(finding))) {
        baselinedFindingIds.delete(finding.id);
        const eff = resolveEffectiveFindingSeverity(finding, { strictCve: opts.strictCve });
        if (eff === 'P1') baselinedP1Count -= 1;
        else baselinedP2Count -= 1;
      }
    }
  }

  let prunedCount = 0;
  if (opts.existing) {
    for (const oldKey of opts.existing.entries) {
      if (!nextKeys.has(oldKey)) {
        prunedCount += 1;
      }
    }
  }

  const blockingNewOrP0ChainCount = countBlockingNewOrP0Chains(
    report,
    baselinedFindingIds,
    opts.strictCve
  );
  const incompleteOrUnverified = isIncompleteOrUnverifiedReport(report);
  const passed =
    !incompleteOrUnverified &&
    p0RailProtectedCount === 0 &&
    blockingNewOrP0ChainCount === 0;

  const sortedEntries = [...nextKeys].sort();
  const baseline: LegacyBaselineFile = {
    schemaVersion: '1.0.0',
    generatedAt: opts.existing?.generatedAt ?? nowIso,
    updatedAt: nowIso,
    note: 'Legacy P1/P2 findings only. Hard P0 Rail prevents storing or silencing P0 findings.',
    entries: sortedEntries
  };

  const summary: BaselineEvaluationSummary = {
    mode: 'update',
    filePath: formatDisplayBaselinePath(opts.filePath, opts.repoRoot),
    passed,
    verdict: passed ? 'PASS' : 'FAIL',
    totalFindings: report.findings.length,
    baselinedCount: baselinedP1Count + baselinedP2Count,
    baselinedP1Count,
    baselinedP2Count,
    newFindingsCount: p0RailProtectedCount,
    newP0Count: 0,
    newP1Count: 0,
    newP2Count: 0,
    p0RailProtectedCount,
    blockingNewOrP0ChainCount,
    storedCount: sortedEntries.length,
    prunedCount
  };

  return { baseline, summary };
}

export function formatBaselineSummaryLine(baseline: BaselineEvaluationSummary): string {
  if (baseline.mode === 'update') {
    const prunedNote =
      (baseline.prunedCount ?? 0) > 0 ? ` · ${baseline.prunedCount} pruned` : '';
    const p0Note =
      baseline.p0RailProtectedCount > 0
        ? ` (P0 rail protected — not stored: ${baseline.p0RailProtectedCount})`
        : '';
    return `Baseline updated: ${baseline.storedCount ?? 0} legacy P1/P2 stored${prunedNote}${p0Note} -> ${baseline.filePath} · Gate: ${baseline.verdict}`;
  }
  const newBlocking = baseline.newP0Count + baseline.newP1Count;
  const chainNote =
    baseline.blockingNewOrP0ChainCount > 0
      ? ` · ${baseline.blockingNewOrP0ChainCount} blocking chain${baseline.blockingNewOrP0ChainCount === 1 ? '' : 's'}`
      : '';
  return `Baseline: ${newBlocking} new blocking · ${baseline.baselinedCount} baselined legacy (P0 rail protected: ${baseline.p0RailProtectedCount})${chainNote} · Gate: ${baseline.verdict}`;
}
