import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { diffReports } from '../report/diff.js';
import { computeScoreSummary } from '../report/scoring.js';
import { runAudit } from '../runner/runAudit.js';
import type { AuditReport } from '../types.js';
import {
  computeEngineFingerprint,
  readCachedAudit,
  writeCachedAudit
} from './calibrationCache.js';
import { extractCommitToTempDir, getCommitDiffSummary } from './gitHistoryIndexer.js';
import {
  allowedScopesForMode,
  intersectSnapshotModes,
  type CalibrationPair,
  type PairDiffSummary,
  type SnapshotMode,
  type TimelineManifest,
  type TimelineSnapshot
} from './types.js';

export interface ReplayExecutionOptions {
  manifest: TimelineManifest;
  anchors: readonly TimelineSnapshot[];
  pairs: readonly CalibrationPair[];
  repoPath?: string;
  cacheDir: string;
  prodweldRoot?: string;
  concurrency?: number;
  onProgress?: (msg: string) => void;
}

export interface ReplayExecutionResult {
  engineFingerprint: string;
  cacheHits: number;
  cacheMisses: number;
  urlFallbackToRepoOnlyCount: number;
  uniqueSnapshotsReplayed: number;
  reportsBySnapshotMode: Map<string, AuditReport>;
  pairResults: PairDiffSummary[];
  diffExcerptsByPairId: Map<string, string>;
}

function makeKey(snapshotId: string, mode: SnapshotMode): string {
  return `${snapshotId}::${mode}`;
}

export function normalizeFindingUrlForCrossDeploy(rawUrl: string | undefined): string | undefined {
  if (!rawUrl || !rawUrl.trim()) return rawUrl;
  const trimmed = rawUrl.trim();
  if (!/^https?:\/\//i.test(trimmed)) return trimmed;
  try {
    const parsed = new URL(trimmed);
    return `${parsed.pathname || '/'}${parsed.search}`;
  } catch {
    return trimmed;
  }
}

/**
 * Strips ephemeral preview deployment origins from finding URLs so `diffReports()`
 * matches identical defects across distinct preview subdomains (e.g. Cloudflare Pages deploys).
 */
export function normalizeReportForCrossDeployDiff(report: AuditReport): AuditReport {
  return {
    ...report,
    findings: report.findings.map((f) => ({
      ...f,
      ...(f.url !== undefined ? { url: normalizeFindingUrlForCrossDeploy(f.url) } : {})
    }))
  };
}

export function buildPairDiffSummary(
  pair: CalibrationPair,
  rawBefore: AuditReport,
  rawAfter: AuditReport,
  effectiveMode: SnapshotMode = pair.comparableMode
): PairDiffSummary {
  const scopedBefore = normalizeReportForCrossDeployDiff(
    filterReportToMode(rawBefore, effectiveMode)
  );
  const scopedAfter = normalizeReportForCrossDeployDiff(
    filterReportToMode(rawAfter, effectiveMode)
  );
  const diff = diffReports(scopedBefore, scopedAfter);
  const changedFiles = pair.after.changedFiles ?? [];
  const findingsAtBeforeOnChangedFiles = countFindingsOnChangedFiles(
    scopedBefore.findings,
    changedFiles
  );
  const caughtAtBefore =
    findingsAtBeforeOnChangedFiles > 0 || diff.resolvedFindings.length > 0;

  return {
    pairId: pair.pairId,
    beforeSnapshotId: pair.before.snapshotId,
    afterSnapshotId: pair.after.snapshotId,
    beforeTimestamp: pair.before.timestamp,
    afterTimestamp: pair.after.timestamp,
    ...(pair.after.commitSubject ? { afterCommitSubject: pair.after.commitSubject } : {}),
    comparableMode: effectiveMode,
    selectionReasons: pair.selectionReasons,
    isFixIntent: pair.isFixIntent,
    isAnchorTransition: pair.isAnchorTransition,
    scoreBefore: diff.scoreBefore,
    scoreAfter: diff.scoreAfter,
    scoreDelta: diff.scoreDelta,
    gradeBefore: diff.gradeBefore,
    gradeAfter: diff.gradeAfter,
    p0Before: diff.p0Before,
    p0After: diff.p0After,
    p1Before: diff.p1Before,
    p1After: diff.p1After,
    p2Before: diff.p2Before,
    p2After: diff.p2After,
    resolvedCount: diff.resolvedFindings.length,
    remainingCount: diff.remainingFindings.length,
    regressionCount: diff.newRegressions.length,
    verdict: diff.verdict,
    resolvedBugClasses: [...new Set(diff.resolvedFindings.map((f) => f.bugClass))].sort(),
    regressionBugClasses: [...new Set(diff.newRegressions.map((f) => f.bugClass))].sort(),
    changedFiles,
    findingsAtBeforeOnChangedFiles,
    findingsAtBeforeTotal: scopedBefore.findings.length,
    caughtAtBefore,
    diff
  };
}

export function filterReportToMode(report: AuditReport, mode: SnapshotMode): AuditReport {
  const allowed = new Set(allowedScopesForMode(mode));
  const filteredResults = report.results.filter((r) => allowed.has(r.scope));
  const filteredFindings = report.findings.filter((f) => {
    const res = report.results.find((r) => r.auditorId === f.auditorId);
    return res ? allowed.has(res.scope) : mode === 'repo+url';
  });
  const filteredCoverage = report.bugClassCoverage.filter((c) => allowed.has(c.scope));
  const summary = computeScoreSummary(filteredResults, filteredFindings);

  return {
    ...report,
    results: filteredResults,
    findings: filteredFindings,
    bugClassCoverage: filteredCoverage,
    summary
  };
}

function normalizePosixPath(raw: string): string {
  return raw.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '');
}

function countFindingsOnChangedFiles(
  findings: AuditReport['findings'],
  changedFiles: readonly string[]
): number {
  if (changedFiles.length === 0) return 0;
  const normalizedChanged = new Set(changedFiles.map(normalizePosixPath));
  let hits = 0;
  for (const f of findings) {
    if (!f.filePath) continue;
    const fp = normalizePosixPath(f.filePath);
    if (normalizedChanged.has(fp)) {
      hits++;
      continue;
    }
    for (const cf of normalizedChanged) {
      if (fp.endsWith(`/${cf}`) || cf.endsWith(`/${fp}`)) {
        hits++;
        break;
      }
    }
  }
  return hits;
}

async function runSingleSnapshot(
  snap: TimelineSnapshot,
  mode: SnapshotMode,
  opts: {
    repoPath?: string;
    cacheDir: string;
    engineFingerprint: string;
    onProgress?: (msg: string) => void;
  }
): Promise<{ report: AuditReport; cached: boolean; fellBackToRepoOnly: boolean }> {
  const cached = readCachedAudit(
    opts.cacheDir,
    snap.targetId,
    snap.snapshotId,
    mode,
    opts.engineFingerprint
  );
  if (cached) {
    return { report: cached.report, cached: true, fellBackToRepoOnly: false };
  }

  let extracted: { dir: string; cleanup: () => void } | undefined;
  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), 'prodweld-lab-out-'));
  let fellBackToRepoOnly = false;

  try {
    const wantsRepo = mode === 'repo+url' || mode === 'repo-only';
    const wantsUrl = mode === 'repo+url' || mode === 'url-only';

    if (wantsRepo) {
      if (!opts.repoPath || !snap.commitSha) {
        throw new Error(`Snapshot ${snap.snapshotId} requires repoPath and commitSha for mode ${mode}.`);
      }
      extracted = extractCommitToTempDir(opts.repoPath, snap.commitSha);
    }

    let report: AuditReport;
    if (wantsUrl && snap.deployUrl) {
      try {
        report = await runAudit({
          label: `${snap.targetId}@${snap.snapshotId.slice(0, 8)}`,
          tier: 'release',
          ...(extracted ? { repoPath: extracted.dir } : {}),
          url: snap.deployUrl,
          online: false,
          outDir: tmpOut
        });
      } catch (err) {
        if (!extracted) throw err;
        fellBackToRepoOnly = true;
        opts.onProgress?.(
          `[WeldLab WARN] Preview URL unreachable for ${snap.snapshotId.slice(0, 8)} (${snap.deployUrl}); falling back to repo-only.`
        );
        report = await runAudit({
          label: `${snap.targetId}@${snap.snapshotId.slice(0, 8)}`,
          tier: 'release',
          repoPath: extracted.dir,
          online: false,
          outDir: tmpOut
        });
      }
    } else {
      report = await runAudit({
        label: `${snap.targetId}@${snap.snapshotId.slice(0, 8)}`,
        tier: 'release',
        ...(extracted ? { repoPath: extracted.dir } : {}),
        online: false,
        outDir: tmpOut
      });
    }

    const effectiveMode: SnapshotMode = fellBackToRepoOnly ? 'repo-only' : mode;
    writeCachedAudit(
      opts.cacheDir,
      snap.targetId,
      snap.snapshotId,
      effectiveMode,
      opts.engineFingerprint,
      report
    );
    return { report, cached: false, fellBackToRepoOnly };
  } finally {
    extracted?.cleanup();
    try {
      fs.rmSync(tmpOut, { recursive: true, force: true });
    } catch {
      // Best-effort cleanup
    }
  }
}

/**
 * Executes historical replay across deduplicated `(snapshot, mode)` pairs with engine-versioned caching.
 * Calls existing `runAudit({ online: false })` and `diffReports()`.
 */
export async function executeCalibrationReplay(
  opts: ReplayExecutionOptions
): Promise<ReplayExecutionResult> {
  const prodweldRoot = opts.prodweldRoot ?? process.cwd();
  const engineFingerprint = computeEngineFingerprint(prodweldRoot);
  const concurrency = Math.max(1, Math.min(opts.concurrency ?? 2, 4));
  const repoPath = opts.repoPath ?? opts.manifest.repoPath;

  // Deduplicate every (snapshotId, mode) we need to evaluate
  const workMap = new Map<string, { snap: TimelineSnapshot; mode: SnapshotMode }>();
  for (const anchor of opts.anchors) {
    const mode: SnapshotMode = anchor.mode === 'repo+url' && anchor.deployUrl ? 'repo+url' : 'repo-only';
    workMap.set(makeKey(anchor.snapshotId, mode), { snap: anchor, mode });
  }
  for (const pair of opts.pairs) {
    const mode = pair.comparableMode;
    workMap.set(makeKey(pair.before.snapshotId, mode), { snap: pair.before, mode });
    workMap.set(makeKey(pair.after.snapshotId, mode), { snap: pair.after, mode });
  }

  const workItems = [...workMap.entries()];
  const reportsBySnapshotMode = new Map<string, AuditReport>();
  const actualModeByKey = new Map<string, SnapshotMode>();
  let cacheHits = 0;
  let cacheMisses = 0;
  let urlFallbackToRepoOnlyCount = 0;
  let nextIdx = 0;
  let completed = 0;

  opts.onProgress?.(
    `[WeldLab] Evaluating ${workItems.length} unique snapshot(s) for ${opts.pairs.length} pair(s) + ${opts.anchors.length} anchor(s) (engine=${engineFingerprint.slice(0, 12)}, concurrency=${concurrency})...`
  );

  const workers = Array.from({ length: Math.min(concurrency, Math.max(workItems.length, 1)) }, async () => {
    while (true) {
      const i = nextIdx++;
      if (i >= workItems.length) break;
      const [key, item] = workItems[i]!;
      const res = await runSingleSnapshot(item.snap, item.mode, {
        ...(repoPath ? { repoPath } : {}),
        cacheDir: opts.cacheDir,
        engineFingerprint,
        onProgress: opts.onProgress
      });
      completed++;
      if (res.cached) cacheHits++;
      else cacheMisses++;
      if (res.fellBackToRepoOnly) urlFallbackToRepoOnlyCount++;

      reportsBySnapshotMode.set(key, res.report);
      actualModeByKey.set(key, res.fellBackToRepoOnly ? 'repo-only' : item.mode);

      opts.onProgress?.(
        `[WeldLab] (${completed}/${workItems.length}) ${item.snap.snapshotId.slice(0, 8)} [${res.fellBackToRepoOnly ? 'repo-only(fallback)' : item.mode}] ${res.cached ? 'CACHE' : 'LIVE'} -> ${res.report.summary.score}/100 (${res.report.summary.grade})`
      );
    }
  });

  await Promise.all(workers);

  // Build scope-safe PairDiffSummary records
  const pairResults: PairDiffSummary[] = [];
  const diffExcerptsByPairId = new Map<string, string>();

  for (const pair of opts.pairs) {
    const beforeKey = makeKey(pair.before.snapshotId, pair.comparableMode);
    const afterKey = makeKey(pair.after.snapshotId, pair.comparableMode);
    const rawBefore = reportsBySnapshotMode.get(beforeKey);
    const rawAfter = reportsBySnapshotMode.get(afterKey);
    if (!rawBefore || !rawAfter) continue;

    const effectiveMode = intersectSnapshotModes(
      actualModeByKey.get(beforeKey) ?? pair.comparableMode,
      actualModeByKey.get(afterKey) ?? pair.comparableMode
    );
    const summary = buildPairDiffSummary(pair, rawBefore, rawAfter, effectiveMode);

    if (
      repoPath &&
      pair.before.commitSha &&
      pair.after.commitSha &&
      summary.diff.resolvedFindings.length > 0
    ) {
      const targetFiles = [
        ...new Set(
          summary.diff.resolvedFindings
            .map((f) => f.filePath)
            .filter((p): p is string => Boolean(p))
        )
      ];
      const excerpt = getCommitDiffSummary(
        repoPath,
        pair.before.commitSha,
        pair.after.commitSha,
        targetFiles.length > 0 ? targetFiles : summary.changedFiles
      );
      if (excerpt) diffExcerptsByPairId.set(pair.pairId, excerpt);
    }

    pairResults.push(summary);
  }

  return {
    engineFingerprint,
    cacheHits,
    cacheMisses,
    urlFallbackToRepoOnlyCount,
    uniqueSnapshotsReplayed: workItems.length,
    reportsBySnapshotMode,
    pairResults,
    diffExcerptsByPairId
  };
}
