import { intersectSnapshotModes, type CalibrationPair, type TimelineSnapshot } from './types.js';

const FIX_INTENT_RE =
  /\b(?:fix|bugfix|hotfix|harden|hardening|patch|security|vuln|cve|xss|csrf|ssrf|idor|csp|sri|hsts|cors|headers?|a11y|accessibility|contrast|aria|seo|meta|sitemap|robots|llms|perf|performance|cwv|lcp|cls|print|pdf|audit|404|redirect|leak|secret|sanitize|redact|timeout|rate-?limit|auth)\b/i;

const HIGH_RISK_SURFACE_RE =
  /(?:^|\/)(?:_headers|index\.html|404\.html|robots\.txt|sitemap\.xml|llms\.txt|security\.txt|vite\.config\.[^/]+|next\.config\.[^/]+|wrangler\.[^/]+|package\.json|firestore\.rules|storage\.rules|\.github\/workflows\/[^/]+|functions\/|server\/|api\/|auth|login|oauth|session|stripe|billing|webhook|checkout|payment|intake)/i;

const NOISE_ONLY_FILE_RE =
  /(?:\.md$|\.png$|\.jpg$|\.jpeg$|\.webp$|\.gif$|\.ico$|\.pdf$|\.woff2?$|^reports\/|^docs\/|lock\.json$|\.lock$)/i;

const TWO_HOURS_MS = 2 * 60 * 60 * 1000;

export interface PairSelectionOptions {
  maxPairs?: number;
  anchors?: number;
  coalesceWindowMs?: number;
}

export interface PairSelectionResult {
  anchors: TimelineSnapshot[];
  pairs: CalibrationPair[];
}

function isNoiseCommit(snap: TimelineSnapshot): boolean {
  if (snap.isMerge) return true;
  const files = snap.changedFiles ?? [];
  const touchesHighRisk = files.some((f) => HIGH_RISK_SURFACE_RE.test(f));
  if (touchesHighRisk) return false;
  const t = (snap.conventionalType ?? '').toLowerCase();
  if (t === 'docs' || t === 'style' || t === 'chore' || t === 'test') {
    if (!FIX_INTENT_RE.test(snap.commitSubject ?? '')) return true;
  }
  if (files.length > 0 && files.every((f) => NOISE_ONLY_FILE_RE.test(f))) {
    return !FIX_INTENT_RE.test(snap.commitSubject ?? '');
  }
  return false;
}

function scoreSnapshot(snap: TimelineSnapshot): {
  score: number;
  reasons: string[];
  isFixIntent: boolean;
} {
  let score = 0;
  const reasons: string[] = [];
  let isFixIntent = false;

  const subject = snap.commitSubject ?? '';
  const type = (snap.conventionalType ?? '').toLowerCase();
  const scopes = snap.conventionalScopes ?? [];
  const files = snap.changedFiles ?? [];

  if (type === 'fix' || type === 'perf' || type === 'security') {
    score += 40;
    isFixIntent = true;
    reasons.push(`intent:${type}${scopes.length > 0 ? `(${scopes.join(',')})` : ''}`);
  } else if (FIX_INTENT_RE.test(subject)) {
    score += 28;
    isFixIntent = true;
    reasons.push('intent:fix-keyword');
  }

  const highRiskFiles = files.filter((f) => HIGH_RISK_SURFACE_RE.test(f));
  if (highRiskFiles.length > 0) {
    score += 30;
    reasons.push(`surface:${highRiskFiles.slice(0, 2).join(',')}`);
  }

  if (snap.mode === 'repo+url') {
    score += 15;
    reasons.push('mode:repo+url');
  }

  const churn = (snap.insertions ?? 0) + (snap.deletions ?? 0);
  if (churn >= 10 && churn <= 600) {
    score += 8;
  }

  return { score, reasons, isFixIntent };
}

function sharesFiles(a: readonly string[] | undefined, b: readonly string[] | undefined): boolean {
  if (!a || !b || a.length === 0 || b.length === 0) return false;
  const setA = new Set(a);
  return b.some((f) => setA.has(f));
}

function selectStrideAnchors(
  snapshots: readonly TimelineSnapshot[],
  requestedAnchors: number
): TimelineSnapshot[] {
  if (requestedAnchors <= 0 || snapshots.length === 0) return [];
  const greenSnapshots = snapshots.filter((s) => s.mode === 'repo+url');
  const pool = greenSnapshots.length >= Math.min(2, requestedAnchors) ? greenSnapshots : snapshots;

  if (pool.length <= requestedAnchors) {
    return [...pool];
  }

  const chosen: TimelineSnapshot[] = [];
  const seen = new Set<string>();
  const lastIdx = pool.length - 1;
  for (let i = 0; i < requestedAnchors; i++) {
    const idx = Math.round((i * lastIdx) / (requestedAnchors - 1));
    const snap = pool[idx];
    if (snap && !seen.has(snap.snapshotId)) {
      seen.add(snap.snapshotId);
      chosen.push(snap);
    }
  }
  return chosen;
}

function findNearestPrecedingIndex(
  snapshots: readonly TimelineSnapshot[],
  idx: number,
  preferGreen: boolean
): number {
  if (idx <= 0) return 0;
  if (preferGreen) {
    for (let i = idx - 1; i >= 0; i--) {
      if (snapshots[i]!.mode === 'repo+url') return i;
    }
  }
  return idx - 1;
}

/**
 * Selects high-signal `(before, after)` calibration pairs + longitudinal stride anchors
 * without brute-force scanning every commit in history.
 */
export function selectCalibrationPairs(
  snapshots: readonly TimelineSnapshot[],
  opts: PairSelectionOptions = {}
): PairSelectionResult {
  const maxPairs = Math.max(1, opts.maxPairs ?? 25);
  const requestedAnchors = Math.max(0, opts.anchors ?? 8);
  const coalesceWindowMs = opts.coalesceWindowMs ?? TWO_HOURS_MS;

  if (snapshots.length < 2) {
    return {
      anchors: selectStrideAnchors(snapshots, requestedAnchors),
      pairs: []
    };
  }

  const anchors = selectStrideAnchors(snapshots, requestedAnchors);

  // Coalesce adjacent high-signal WIP/fixup commits touching overlapping files within coalesceWindowMs
  interface CandidateCluster {
    startIdx: number;
    endIdx: number;
    commits: TimelineSnapshot[];
    score: number;
    reasons: string[];
    isFixIntent: boolean;
  }

  const clusters: CandidateCluster[] = [];
  for (let i = 1; i < snapshots.length; i++) {
    const snap = snapshots[i]!;
    if (isNoiseCommit(snap)) continue;
    const scored = scoreSnapshot(snap);
    if (scored.score < 28) continue;

    const prevCluster = clusters[clusters.length - 1];
    const prevCommit = prevCluster ? prevCluster.commits[prevCluster.commits.length - 1] : undefined;
    const tsCurr = Date.parse(snap.timestamp);
    const tsPrev = prevCommit ? Date.parse(prevCommit.timestamp) : NaN;
    const withinWindow =
      Number.isFinite(tsCurr) &&
      Number.isFinite(tsPrev) &&
      Math.abs(tsCurr - tsPrev) <= coalesceWindowMs;

    const shouldCoalesce =
      prevCluster !== undefined &&
      prevCluster.endIdx === i - 1 &&
      withinWindow &&
      prevCluster.commits.length < 4 &&
      sharesFiles(prevCommit?.changedFiles, snap.changedFiles) &&
      prevCommit?.conventionalType === snap.conventionalType;

    if (shouldCoalesce && prevCluster) {
      prevCluster.endIdx = i;
      prevCluster.commits.push(snap);
      prevCluster.score = Math.max(prevCluster.score, scored.score) + 4;
      for (const r of scored.reasons) {
        if (!prevCluster.reasons.includes(r)) prevCluster.reasons.push(r);
      }
      prevCluster.isFixIntent = prevCluster.isFixIntent || scored.isFixIntent;
    } else {
      clusters.push({
        startIdx: i,
        endIdx: i,
        commits: [snap],
        score: scored.score,
        reasons: scored.reasons,
        isFixIntent: scored.isFixIntent
      });
    }
  }

  // Convert clusters to CalibrationPairs, preferring green preceding deploys when `after` is green
  const candidates: CalibrationPair[] = clusters.map((cluster) => {
    const after = snapshots[cluster.endIdx]!;
    const beforeIdx = findNearestPrecedingIndex(
      snapshots,
      cluster.startIdx,
      after.mode === 'repo+url'
    );
    const before = snapshots[beforeIdx]!;
    const comparableMode = intersectSnapshotModes(before.mode, after.mode);

    const mergedFiles: string[] = [];
    const seenFiles = new Set<string>();
    for (const c of cluster.commits) {
      for (const f of c.changedFiles ?? []) {
        if (!seenFiles.has(f)) {
          seenFiles.add(f);
          mergedFiles.push(f);
        }
      }
    }

    const enrichedAfter: TimelineSnapshot = {
      ...after,
      changedFiles: mergedFiles
    };

    const reasons = [...cluster.reasons];
    if (cluster.commits.length > 1) {
      reasons.push(`coalesced:${cluster.commits.length}`);
    }
    if (before.mode !== after.mode) {
      reasons.push(`scope-matched:${comparableMode}`);
    }

    return {
      pairId: `${before.snapshotId.slice(0, 8)}..${after.snapshotId.slice(0, 8)}`,
      targetId: after.targetId,
      before,
      after: enrichedAfter,
      comparableMode,
      selectionReasons: reasons,
      priorityScore: cluster.score,
      coalescedCommits: cluster.commits.map((c) => c.snapshotId),
      isFixIntent: cluster.isFixIntent,
      isAnchorTransition: false
    };
  });

  // Deduplicate by pairId and take highest-scoring pairs up to maxPairs
  const seenPairs = new Set<string>();
  const deduped: CalibrationPair[] = [];
  for (const pair of candidates.sort((a, b) => b.priorityScore - a.priorityScore || b.after.timestamp.localeCompare(a.after.timestamp))) {
    if (pair.before.snapshotId === pair.after.snapshotId) continue;
    if (seenPairs.has(pair.pairId)) continue;
    seenPairs.add(pair.pairId);
    deduped.push(pair);
    if (deduped.length >= maxPairs) break;
  }

  return {
    anchors,
    pairs: deduped
  };
}
