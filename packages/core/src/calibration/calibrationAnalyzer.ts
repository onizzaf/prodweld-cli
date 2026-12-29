import { findingStableKey, type AuditFinding, type AuditReport, type FindingSeverity } from '../types.js';
import { normalizeFindingUrlForCrossDeploy } from './replayRunner.js';
import type {
  AnchorTrajectoryPoint,
  BlindSpotCandidate,
  BlindSpotCategory,
  CalibrationReport,
  FixPatternRecord,
  PairDiffSummary,
  RulePrecisionMetric,
  SnapshotMode,
  TimelineManifest,
  TimelineSnapshot
} from './types.js';

export interface CalibrationAnalyzeInput {
  manifest: TimelineManifest;
  engineFingerprint: string;
  anchors: readonly TimelineSnapshot[];
  reportsBySnapshotMode: ReadonlyMap<string, AuditReport>;
  pairResults: readonly PairDiffSummary[];
  diffExcerptsByPairId: ReadonlyMap<string, string>;
  cacheHits: number;
  cacheMisses: number;
  urlFallbackToRepoOnlyCount: number;
  uniqueSnapshotsReplayed: number;
  targetCount?: number;
  /** WeldLab v2 split isolation: strictly dev-tune only; held-out-blind is forbidden. */
  split?: 'dev-tune' | 'held-out-blind';
  /** Optional repeat AuditReports keyed by `${snapshotId}::${mode}` to detect flaky finding flips. */
  repeatReportsBySnapshotMode?: ReadonlyMap<string, readonly AuditReport[]>;
}

function inferCategory(subject: string, files: readonly string[]): BlindSpotCategory {
  const hay = `${subject} ${files.join(' ')}`.toLowerCase();
  if (/\b(?:csp|sri|hsts|cors|xss|csrf|ssrf|idor|auth|token|secret|security|headers?|rate-?limit|oauth|jwt)\b|_headers|security\.txt|firestore\.rules|storage\.rules/.test(hay)) {
    return 'security';
  }
  if (/\b(?:a11y|accessibility|contrast|aria|skip-to-content|focus|keyboard|alt\b|label|wcag|tabindex)\b/.test(hay)) {
    return 'a11y';
  }
  if (/\b(?:seo|meta|sitemap|robots|llms|canonical|json-ld|og:|redirect|faq|comparison)\b/.test(hay)) {
    return 'seo';
  }
  if (/\b(?:print|pdf|page-break|worksheet|font-size|handout|overflow|margin)\b/.test(hay)) {
    return 'print-pdf';
  }
  if (/\b(?:perf|performance|cwv|lcp|cls|bundle|chunk|lazy|preload|memory|heap|cache|size)\b/.test(hay)) {
    return 'perf';
  }
  if (/\b(?:crash|exception|error|404|500|timeout|race|hydration|null|undefined|broken|link)\b/.test(hay)) {
    return 'runtime';
  }
  return 'other';
}

function toKebabSlug(raw: string, fallback: string): string {
  const clean = raw
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32)
    .replace(/-+$/g, '');
  return clean && /^[a-z0-9]/.test(clean) ? clean : fallback;
}

function inferFilePattern(filePath: string | undefined): string {
  if (!filePath) return '(url/global)';
  const norm = filePath.replace(/\\/g, '/');
  if (norm.endsWith('_headers') || norm.endsWith('index.html') || norm.endsWith('404.html')) {
    return norm;
  }
  const parts = norm.split('/');
  if (parts.length <= 2) return norm;
  return `${parts.slice(0, -1).join('/')}/*.${norm.split('.').pop() ?? '*'}`;
}

function findAnchorReport(
  snap: TimelineSnapshot,
  reports: ReadonlyMap<string, AuditReport>
): { report: AuditReport; mode: SnapshotMode } | undefined {
  const repoUrlKey = `${snap.snapshotId}::repo+url`;
  if (reports.has(repoUrlKey)) {
    return { report: reports.get(repoUrlKey)!, mode: 'repo+url' };
  }
  const repoKey = `${snap.snapshotId}::repo-only`;
  if (reports.has(repoKey)) {
    return { report: reports.get(repoKey)!, mode: 'repo-only' };
  }
  const urlKey = `${snap.snapshotId}::url-only`;
  if (reports.has(urlKey)) {
    return { report: reports.get(urlKey)!, mode: 'url-only' };
  }
  return undefined;
}

function crossDeployFindingKey(f: AuditFinding): string {
  return findingStableKey({
    ...f,
    ...(f.url !== undefined ? { url: normalizeFindingUrlForCrossDeploy(f.url) } : {})
  });
}

function isReportOnlyDiff(diffText: string): boolean {
  const fileHeaders = [...diffText.matchAll(/^diff --git a\/(\S+) b\/(\S+)$/gm)];
  if (fileHeaders.length === 0) return false;
  return fileHeaders.every((m) => (m[2] ?? '').startsWith('reports/'));
}

function severityRank(s: FindingSeverity): number {
  return s === 'P0' ? 0 : s === 'P1' ? 1 : 2;
}

/**
 * Computes all 4 WeldLab calibration loops deterministically from replayed snapshots & diffs:
 * 1) Blind-Spot Discovery (Recall)
 * 2) Persistence / Noise Leaderboard (Precision)
 * 3) Real-World Fix-Pattern Mining
 * 4) Longitudinal Score Trajectory & Catch Rate
 */
export function analyzeCalibrationRun(input: CalibrationAnalyzeInput): CalibrationReport {
  if (input.split === 'held-out-blind') {
    throw new Error(
      'WELDLAB_SPLIT_ISOLATION_VIOLATION: calibrationAnalyzer must run strictly on dev-tune data, never held-out-blind.'
    );
  }
  const targetCount = Math.max(1, input.targetCount ?? 1);

  // 1. Anchor longitudinal trajectory
  const anchorPoints: AnchorTrajectoryPoint[] = [];
  for (const snap of input.anchors) {
    const hit = findAnchorReport(snap, input.reportsBySnapshotMode);
    if (!hit) continue;
    anchorPoints.push({
      snapshotId: snap.snapshotId,
      ...(snap.commitSha ? { commitSha: snap.commitSha } : {}),
      timestamp: snap.timestamp,
      mode: hit.mode,
      ...(snap.commitSubject ? { commitSubject: snap.commitSubject } : {}),
      ...(snap.deployUrl ? { deployUrl: snap.deployUrl } : {}),
      score: hit.report.summary.score,
      grade: hit.report.summary.grade,
      p0Count: hit.report.summary.p0Count,
      p1Count: hit.report.summary.p1Count,
      p2Count: hit.report.summary.p2Count,
      findingKeys: [...new Set(hit.report.findings.map((f) => crossDeployFindingKey(f)))]
    });
  }

  // 2. Blind-Spot Candidates (Recall) — fix-intent pairs where T1 reported 0 findings on changed files / resolved 0
  const blindSpotCandidates: BlindSpotCandidate[] = [];
  let candidateIdx = 1;
  const fixIntentPairs = input.pairResults.filter((p) => p.isFixIntent);
  const caughtFixPairs = fixIntentPairs.filter((p) => p.caughtAtBefore).length;

  for (const pair of fixIntentPairs) {
    if (pair.caughtAtBefore) continue;
    const category = inferCategory(pair.afterCommitSubject ?? '', pair.changedFiles);
    const highSignal =
      category !== 'other' &&
      (pair.comparableMode === 'repo+url' || category === 'security' || category === 'print-pdf');
    const confidence: BlindSpotCandidate['confidence'] = highSignal
      ? 'high'
      : category !== 'other'
        ? 'medium'
        : 'low';

    const scope: 'repo' | 'url' =
      category === 'a11y' || category === 'seo' || category === 'perf' ? 'url' : 'repo';
    const tier: 'fast' | 'push' | 'release' = scope === 'url' ? 'release' : 'fast';
    const bugSlug = toKebabSlug(
      `${category}-${(pair.afterCommitSubject ?? '').replace(/^[a-z]+(\([^)]*\))?:\s*/i, '')}`,
      `blindspot-${candidateIdx}`
    );
    const idSlug = toKebabSlug(`${category}-${pair.afterSnapshotId.slice(0, 6)}`, `lab-${candidateIdx}`);
    const safeTitle = (pair.afterCommitSubject ?? `Regression guard from ${pair.afterSnapshotId.slice(0, 8)}`)
      .replace(/"/g, "'")
      .slice(0, 90);

    blindSpotCandidates.push({
      candidateId: `BS-CAND-${String(candidateIdx).padStart(2, '0')}`,
      pairId: pair.pairId,
      commitSha: pair.afterSnapshotId,
      commitSubject: pair.afterCommitSubject ?? '(no commit subject)',
      changedFiles: pair.changedFiles.slice(0, 12),
      inferredCategory: category,
      reasonMissed:
        pair.findingsAtBeforeTotal === 0
          ? `0 total findings at T1 (${pair.comparableMode}) before fix commit`
          : `0 findings at T1 on ${pair.changedFiles.length} modified file(s) and 0 resolved findings (${pair.comparableMode})`,
      confidence,
      suggestedScaffoldCmd: `prodweld blindspot:add --id ${idSlug} --scope ${scope} --tier ${tier} --bug-class ${bugSlug} --title "${safeTitle}"`
    });
    candidateIdx++;
  }

  const confRank: Record<BlindSpotCandidate['confidence'], number> = {
    high: 0,
    medium: 1,
    low: 2
  };
  blindSpotCandidates.sort((a, b) => {
    const cDiff = confRank[a.confidence] - confRank[b.confidence];
    if (cDiff !== 0) return cDiff;
    return a.candidateId.localeCompare(b.candidateId);
  });

  // 3. Persistence / Noise Leaderboard (Precision)
  interface RuleAccumulator {
    auditorId: string;
    bugClass: string;
    severity: FindingSeverity;
    totalSightings: number;
    resolvedCount: number;
    flakyFlips: number;
    anchorPresenceCounts: Map<string, number>; // findingKey -> consecutive anchor count
  }

  const ruleMap = new Map<string, RuleAccumulator>();
  const ensureRule = (auditorId: string, bugClass: string, severity: FindingSeverity): RuleAccumulator => {
    const key = `${auditorId}::${bugClass}`;
    let acc = ruleMap.get(key);
    if (!acc) {
      acc = {
        auditorId,
        bugClass,
        severity,
        totalSightings: 0,
        resolvedCount: 0,
        flakyFlips: 0,
        anchorPresenceCounts: new Map()
      };
      ruleMap.set(key, acc);
    } else if (severityRank(severity) < severityRank(acc.severity)) {
      acc.severity = severity;
    }
    return acc;
  };

  // Track sightings & resolutions across replayed pairs
  for (const pair of input.pairResults) {
    for (const f of [...pair.diff.remainingFindings, ...pair.diff.resolvedFindings]) {
      const acc = ensureRule(f.auditorId, f.bugClass, f.severity);
      acc.totalSightings++;
    }
    for (const f of pair.diff.resolvedFindings) {
      const acc = ensureRule(f.auditorId, f.bugClass, f.severity);
      acc.resolvedCount++;
    }
  }

  // Track consecutive anchor persistence
  for (const snap of input.anchors) {
    const hit = findAnchorReport(snap, input.reportsBySnapshotMode);
    if (!hit) continue;
    const seenKeysThisAnchor = new Set<string>();
    for (const f of hit.report.findings) {
      const acc = ensureRule(f.auditorId, f.bugClass, f.severity);
      const fk = crossDeployFindingKey(f);
      if (seenKeysThisAnchor.has(fk)) continue;
      seenKeysThisAnchor.add(fk);
      acc.anchorPresenceCounts.set(fk, (acc.anchorPresenceCounts.get(fk) ?? 0) + 1);
    }
  }

  // Track flaky finding flips across identical snapshots / same commitSha::mode runs
  const compareIdenticalRunReports = (runs: readonly AuditReport[]): void => {
    if (runs.length < 2) return;
    const runSets: Array<Map<string, { auditorId: string; bugClass: string; severity: FindingSeverity }>> = runs.map(
      (rep) => {
        const m = new Map<string, { auditorId: string; bugClass: string; severity: FindingSeverity }>();
        for (const f of rep.findings) {
          const fk = `${f.auditorId}::${f.bugClass}::${crossDeployFindingKey(f)}`;
          m.set(fk, { auditorId: f.auditorId, bugClass: f.bugClass, severity: f.severity });
        }
        return m;
      }
    );
    const allFindingKeys = new Map<string, { auditorId: string; bugClass: string; severity: FindingSeverity }>();
    for (const m of runSets) {
      for (const [k, meta] of m.entries()) {
        allFindingKeys.set(k, meta);
      }
    }
    for (const [k, meta] of allFindingKeys.entries()) {
      let presentIn = 0;
      for (const m of runSets) {
        if (m.has(k)) presentIn++;
      }
      if (presentIn > 0 && presentIn < runSets.length) {
        const acc = ensureRule(meta.auditorId, meta.bugClass, meta.severity);
        acc.flakyFlips += 1;
      }
    }
  };

  if (input.repeatReportsBySnapshotMode) {
    for (const runs of input.repeatReportsBySnapshotMode.values()) {
      compareIdenticalRunReports(runs);
    }
  }

  const byCommitMode = new Map<string, AuditReport[]>();
  for (const snap of input.anchors) {
    if (!snap.commitSha) continue;
    const hit = findAnchorReport(snap, input.reportsBySnapshotMode);
    if (!hit) continue;
    const k = `${snap.commitSha}::${hit.mode}`;
    const list = byCommitMode.get(k) ?? [];
    list.push(hit.report);
    byCommitMode.set(k, list);
  }
  for (const list of byCommitMode.values()) {
    compareIdenticalRunReports(list);
  }

  const rulePrecision: RulePrecisionMetric[] = [];
  for (const acc of ruleMap.values()) {
    let maxPersisted = 0;
    for (const count of acc.anchorPresenceCounts.values()) {
      if (count > maxPersisted) maxPersisted = count;
    }

    let noiseRisk: RulePrecisionMetric['noiseRisk'] = 'low';
    let note: string | undefined;
    if (acc.flakyFlips > 0) {
      noiseRisk = acc.flakyFlips >= 2 ? 'high-noise' : 'review-severity';
      note = `Flaky across identical snapshots (${acc.flakyFlips} flip(s))`;
    } else if (maxPersisted >= 3 && acc.resolvedCount === 0 && acc.severity === 'P2') {
      noiseRisk = 'high-noise';
      note =
        targetCount === 1
          ? `Persisted across ${maxPersisted} anchors without resolution (single-site sample — confirm on >=2 repos before changing globally)`
          : `Persisted across ${maxPersisted} anchors with 0 resolutions`;
    } else if (maxPersisted >= 3 && acc.resolvedCount === 0) {
      noiseRisk = 'review-severity';
      note =
        targetCount === 1
          ? `Unfixed across ${maxPersisted} anchors (single-site sample — review severity or add docs)`
          : `Unfixed across ${maxPersisted} anchors — review severity`;
    } else if (maxPersisted >= 3 && acc.resolvedCount === 0) {
      noiseRisk = 'review-severity';
      note =
        targetCount === 1
          ? `Unfixed across ${maxPersisted} anchors (single-site sample — review severity or add docs)`
          : `Unfixed across ${maxPersisted} anchors — review severity`;
    }

    rulePrecision.push({
      auditorId: acc.auditorId,
      bugClass: acc.bugClass,
      severity: acc.severity,
      totalSightings: acc.totalSightings,
      resolvedCount: acc.resolvedCount,
      persistedAcrossAnchors: maxPersisted,
      flakyFlips: acc.flakyFlips,
      noiseRisk,
      ...(note ? { note } : {})
    });
  }

  const riskRank: Record<RulePrecisionMetric['noiseRisk'], number> = {
    'high-noise': 0,
    'review-severity': 1,
    low: 2
  };
  rulePrecision.sort((a, b) => {
    const rDiff = riskRank[a.noiseRisk] - riskRank[b.noiseRisk];
    if (rDiff !== 0) return rDiff;
    if (b.persistedAcrossAnchors !== a.persistedAcrossAnchors) {
      return b.persistedAcrossAnchors - a.persistedAcrossAnchors;
    }
    return b.totalSightings - a.totalSightings;
  });

  // 4. Real-World Fix-Pattern Mining (deduplicated per auditorId + bugClass + pairId)
  const fixPatterns: FixPatternRecord[] = [];
  const seenPatterns = new Set<string>();
  for (const pair of input.pairResults) {
    if (pair.diff.resolvedFindings.length === 0) continue;
    const rawExcerpt = input.diffExcerptsByPairId.get(pair.pairId) ?? '';
    for (const f of pair.diff.resolvedFindings) {
      const patternKey = `${f.auditorId}::${f.bugClass}::${pair.pairId}`;
      if (seenPatterns.has(patternKey)) continue;
      seenPatterns.add(patternKey);

      const useExcerpt =
        rawExcerpt && (Boolean(f.filePath) || !isReportOnlyDiff(rawExcerpt));
      fixPatterns.push({
        bugClass: f.bugClass,
        auditorId: f.auditorId,
        pairId: pair.pairId,
        filePattern: inferFilePattern(f.filePath),
        diffSummary: useExcerpt
          ? rawExcerpt
          : `${f.title} resolved between ${pair.beforeSnapshotId.slice(0, 8)} and ${pair.afterSnapshotId.slice(0, 8)}`,
        scoreDelta: pair.scoreDelta
      });
    }
  }

  const totalResolvedFindings = input.pairResults.reduce((sum, p) => sum + p.resolvedCount, 0);
  const totalRegressions = input.pairResults.reduce((sum, p) => sum + p.regressionCount, 0);
  const catchRatePct =
    fixIntentPairs.length > 0 ? Math.round((caughtFixPairs / fixIntentPairs.length) * 100) : 0;

  return {
    schemaVersion: '1.0.0',
    targetId: input.manifest.targetId,
    generatedAt: new Date().toISOString(),
    engineFingerprint: input.engineFingerprint,
    summary: {
      totalCommitsIndexed: input.manifest.totalCommits,
      totalDeploysAligned: input.manifest.alignedRepoUrlCount,
      failedDeploysSkipped: input.manifest.failedDeployCount,
      pairsSelected: input.pairResults.length,
      pairsReplayed: input.pairResults.length,
      uniqueSnapshotsReplayed: input.uniqueSnapshotsReplayed,
      cacheHits: input.cacheHits,
      cacheMisses: input.cacheMisses,
      urlFallbackToRepoOnlyCount: input.urlFallbackToRepoOnlyCount,
      fixIntentPairs: fixIntentPairs.length,
      caughtFixPairs,
      catchRatePct,
      totalResolvedFindings,
      totalRegressions,
      blindSpotCandidateCount: blindSpotCandidates.length,
      highNoiseRuleCount: rulePrecision.filter((r) => r.noiseRisk === 'high-noise').length,
      reviewSeverityRuleCount: rulePrecision.filter((r) => r.noiseRisk === 'review-severity').length,
      fixPatternCount: fixPatterns.length,
      targetCount
    },
    anchors: anchorPoints,
    pairResults: [...input.pairResults],
    blindSpotCandidates,
    rulePrecision,
    fixPatterns
  };
}
