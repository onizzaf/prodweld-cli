import type { AuditDiffReport, AuditReport, AuditScope, FindingSeverity } from '../types.js';

export type SnapshotMode = 'repo+url' | 'repo-only' | 'url-only';

export type DeployStatus = 'success' | 'failed' | 'missing' | 'external';

export interface GitCommitRecord {
  commitSha: string;
  parentSha?: string;
  timestamp: string;
  commitSubject: string;
  conventionalType?: string;
  conventionalScopes: string[];
  changedFiles: string[];
  insertions: number;
  deletions: number;
  isMerge: boolean;
}

export interface DeployRecord {
  deployId: string;
  deployUrl: string;
  commitSha: string;
  status: DeployStatus;
  createdAt?: string;
  environment?: string;
  branch?: string;
  commitMessage?: string;
}

export interface TimelineSnapshot {
  snapshotId: string;
  targetId: string;
  timestamp: string;
  mode: SnapshotMode;
  commitSha?: string;
  parentSha?: string;
  commitSubject?: string;
  conventionalType?: string;
  conventionalScopes?: string[];
  changedFiles?: string[];
  insertions?: number;
  deletions?: number;
  isMerge?: boolean;
  deployId?: string;
  deployUrl?: string;
  deployStatus?: DeployStatus;
}

export interface TimelineManifest {
  schemaVersion: '1.0.0';
  targetId: string;
  generatedAt: string;
  repoPath?: string;
  totalCommits: number;
  totalDeploys: number;
  alignedRepoUrlCount: number;
  repoOnlyCount: number;
  failedDeployCount: number;
  snapshots: TimelineSnapshot[];
}

export interface CalibrationPair {
  pairId: string;
  targetId: string;
  before: TimelineSnapshot;
  after: TimelineSnapshot;
  comparableMode: SnapshotMode;
  selectionReasons: string[];
  priorityScore: number;
  coalescedCommits: string[];
  isFixIntent: boolean;
  isAnchorTransition: boolean;
}

export interface CachedAuditRecord {
  schemaVersion: '1.0.0';
  targetId: string;
  snapshotId: string;
  mode: SnapshotMode;
  engineFingerprint: string;
  cachedAt: string;
  report: AuditReport;
}

export interface PairDiffSummary {
  pairId: string;
  beforeSnapshotId: string;
  afterSnapshotId: string;
  beforeTimestamp: string;
  afterTimestamp: string;
  afterCommitSubject?: string;
  comparableMode: SnapshotMode;
  selectionReasons: string[];
  isFixIntent: boolean;
  isAnchorTransition: boolean;
  scoreBefore: number;
  scoreAfter: number;
  scoreDelta: number;
  gradeBefore: AuditReport['summary']['grade'];
  gradeAfter: AuditReport['summary']['grade'];
  p0Before: number;
  p0After: number;
  p1Before: number;
  p1After: number;
  p2Before: number;
  p2After: number;
  resolvedCount: number;
  remainingCount: number;
  regressionCount: number;
  verdict: AuditDiffReport['verdict'];
  resolvedBugClasses: string[];
  regressionBugClasses: string[];
  changedFiles: string[];
  findingsAtBeforeOnChangedFiles: number;
  findingsAtBeforeTotal: number;
  caughtAtBefore: boolean;
  diff: AuditDiffReport;
}

export type BlindSpotCategory =
  | 'security'
  | 'a11y'
  | 'seo'
  | 'perf'
  | 'print-pdf'
  | 'runtime'
  | 'other';

export interface BlindSpotCandidate {
  candidateId: string;
  pairId: string;
  commitSha: string;
  commitSubject: string;
  changedFiles: string[];
  inferredCategory: BlindSpotCategory;
  reasonMissed: string;
  confidence: 'high' | 'medium' | 'low';
  suggestedScaffoldCmd: string;
}

export interface RulePrecisionMetric {
  auditorId: string;
  bugClass: string;
  severity: FindingSeverity;
  totalSightings: number;
  resolvedCount: number;
  persistedAcrossAnchors: number;
  flakyFlips: number;
  noiseRisk: 'low' | 'review-severity' | 'high-noise';
  note?: string;
}

export interface FixPatternRecord {
  bugClass: string;
  auditorId: string;
  pairId: string;
  filePattern: string;
  diffSummary: string;
  scoreDelta: number;
}

export interface AnchorTrajectoryPoint {
  snapshotId: string;
  commitSha?: string;
  timestamp: string;
  mode: SnapshotMode;
  commitSubject?: string;
  deployUrl?: string;
  score: number;
  grade: AuditReport['summary']['grade'];
  p0Count: number;
  p1Count: number;
  p2Count: number;
  findingKeys: string[];
}

export interface CalibrationSummary {
  totalCommitsIndexed: number;
  totalDeploysAligned: number;
  failedDeploysSkipped: number;
  pairsSelected: number;
  pairsReplayed: number;
  uniqueSnapshotsReplayed: number;
  cacheHits: number;
  cacheMisses: number;
  urlFallbackToRepoOnlyCount: number;
  fixIntentPairs: number;
  caughtFixPairs: number;
  catchRatePct: number;
  totalResolvedFindings: number;
  totalRegressions: number;
  blindSpotCandidateCount: number;
  highNoiseRuleCount: number;
  reviewSeverityRuleCount: number;
  fixPatternCount: number;
  targetCount: number;
}

export interface CalibrationReport {
  schemaVersion: '1.0.0';
  targetId: string;
  generatedAt: string;
  engineFingerprint: string;
  summary: CalibrationSummary;
  anchors: AnchorTrajectoryPoint[];
  pairResults: PairDiffSummary[];
  blindSpotCandidates: BlindSpotCandidate[];
  rulePrecision: RulePrecisionMetric[];
  fixPatterns: FixPatternRecord[];
}

export function intersectSnapshotModes(a: SnapshotMode, b: SnapshotMode): SnapshotMode {
  if (a === 'repo+url' && b === 'repo+url') return 'repo+url';
  if (a === 'url-only' || b === 'url-only') return 'url-only';
  return 'repo-only';
}

export function allowedScopesForMode(mode: SnapshotMode): readonly AuditScope[] {
  if (mode === 'repo+url') return ['repo', 'url'];
  if (mode === 'url-only') return ['url'];
  return ['repo'];
}
