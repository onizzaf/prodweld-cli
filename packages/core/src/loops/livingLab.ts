import fs from 'node:fs';
import path from 'node:path';
import { analyzeCalibrationRun } from '../calibration/calibrationAnalyzer.js';
import { writeCalibrationArtifacts } from '../calibration/calibrationReportRenderer.js';
import { alignTimeline, loadDeployManifestFile } from '../calibration/deployManifestLoader.js';
import { indexGitHistory } from '../calibration/gitHistoryIndexer.js';
import { selectCalibrationPairs } from '../calibration/pairSelector.js';
import { buildPairDiffSummary, executeCalibrationReplay } from '../calibration/replayRunner.js';
import {
  intersectSnapshotModes,
  type CalibrationPair,
  type CalibrationReport,
  type SnapshotMode,
  type TimelineManifest,
  type TimelineSnapshot
} from '../calibration/types.js';
import type { AuditReport } from '../types.js';

export interface IndexTimelineOptions {
  repoPath: string;
  deploysPath?: string;
  targetId: string;
  outPath: string;
  maxCommits?: number;
}

export function indexCalibrationTimeline(opts: IndexTimelineOptions): TimelineManifest {
  const absRepo = path.resolve(opts.repoPath);
  const commits = indexGitHistory(absRepo, { maxCommits: opts.maxCommits });
  const deploys = opts.deploysPath ? loadDeployManifestFile(path.resolve(opts.deploysPath)) : [];
  const manifest = alignTimeline(commits, deploys, opts.targetId, absRepo);

  const absOut = path.resolve(opts.outPath);
  fs.mkdirSync(path.dirname(absOut), { recursive: true });
  fs.writeFileSync(absOut, JSON.stringify(manifest, null, 2), 'utf8');
  return manifest;
}

export interface RunLivingLabReplayOptions {
  timelinePath: string;
  repoPath?: string;
  cacheDir: string;
  outDir: string;
  maxPairs?: number;
  anchors?: number;
  concurrency?: number;
  prodweldRoot?: string;
  onProgress?: (msg: string) => void;
}

interface PersistedReplayState {
  schemaVersion: '1.0.0';
  manifest: TimelineManifest;
  engineFingerprint: string;
  anchors: TimelineSnapshot[];
  pairs: CalibrationPair[];
  reportsBySnapshotMode: Record<string, AuditReport>;
  pairResults: CalibrationReport['pairResults'];
  diffExcerptsByPairId: Record<string, string>;
  cacheHits: number;
  cacheMisses: number;
  urlFallbackToRepoOnlyCount: number;
  uniqueSnapshotsReplayed: number;
}

export async function runCalibrationReplay(
  opts: RunLivingLabReplayOptions
): Promise<{ report: CalibrationReport; paths: { reportJsonPath: string; reportMdPath: string; fixPatternsPath: string; statePath: string } }> {
  const manifest = JSON.parse(
    fs.readFileSync(path.resolve(opts.timelinePath), 'utf8')
  ) as TimelineManifest;

  const selection = selectCalibrationPairs(manifest.snapshots, {
    maxPairs: opts.maxPairs ?? 25,
    anchors: opts.anchors ?? 8
  });

  const replay = await executeCalibrationReplay({
    manifest,
    anchors: selection.anchors,
    pairs: selection.pairs,
    ...(opts.repoPath ? { repoPath: path.resolve(opts.repoPath) } : {}),
    cacheDir: path.resolve(opts.cacheDir),
    prodweldRoot: opts.prodweldRoot ?? process.cwd(),
    concurrency: opts.concurrency ?? 2,
    onProgress: opts.onProgress
  });

  const report = analyzeCalibrationRun({
    manifest,
    engineFingerprint: replay.engineFingerprint,
    anchors: selection.anchors,
    reportsBySnapshotMode: replay.reportsBySnapshotMode,
    pairResults: replay.pairResults,
    diffExcerptsByPairId: replay.diffExcerptsByPairId,
    cacheHits: replay.cacheHits,
    cacheMisses: replay.cacheMisses,
    urlFallbackToRepoOnlyCount: replay.urlFallbackToRepoOnlyCount,
    uniqueSnapshotsReplayed: replay.uniqueSnapshotsReplayed,
    targetCount: 1
  });

  const absOut = path.resolve(opts.outDir);
  const paths = writeCalibrationArtifacts(report, absOut);

  const statePath = path.join(absOut, 'replay-state.json');
  const persistedState: PersistedReplayState = {
    schemaVersion: '1.0.0',
    manifest,
    engineFingerprint: replay.engineFingerprint,
    anchors: selection.anchors,
    pairs: selection.pairs,
    reportsBySnapshotMode: Object.fromEntries(replay.reportsBySnapshotMode.entries()),
    pairResults: replay.pairResults,
    diffExcerptsByPairId: Object.fromEntries(replay.diffExcerptsByPairId.entries()),
    cacheHits: replay.cacheHits,
    cacheMisses: replay.cacheMisses,
    urlFallbackToRepoOnlyCount: replay.urlFallbackToRepoOnlyCount,
    uniqueSnapshotsReplayed: replay.uniqueSnapshotsReplayed
  };
  fs.writeFileSync(statePath, JSON.stringify(persistedState, null, 2), 'utf8');

  return { report, paths: { ...paths, statePath } };
}

export function regenerateCalibrationReport(
  inDir: string,
  outDir: string = inDir
): { report: CalibrationReport; paths: { reportJsonPath: string; reportMdPath: string; fixPatternsPath: string } } {
  const statePath = path.join(path.resolve(inDir), 'replay-state.json');
  if (!fs.existsSync(statePath)) {
    throw new Error(`Missing replay-state.json in "${inDir}". Run "prodweld lab:replay" first.`);
  }
  const state = JSON.parse(fs.readFileSync(statePath, 'utf8')) as PersistedReplayState;
  const reportsMap = new Map(Object.entries(state.reportsBySnapshotMode));

  // Recompute cross-deploy pair diffs cleanly from cached snapshot reports so origin normalization
  // and analyzer improvements apply immediately without re-scanning live deployments.
  const recomputedPairResults: CalibrationReport['pairResults'] = [];
  for (const pair of state.pairs) {
    const beforeKey = `${pair.before.snapshotId}::${pair.comparableMode}`;
    const afterKey = `${pair.after.snapshotId}::${pair.comparableMode}`;
    const rawBefore = reportsMap.get(beforeKey);
    const rawAfter = reportsMap.get(afterKey);
    if (!rawBefore || !rawAfter) {
      const prior = state.pairResults.find((p) => p.pairId === pair.pairId);
      if (prior) recomputedPairResults.push(prior);
      continue;
    }
    const prevSummary = state.pairResults.find((p) => p.pairId === pair.pairId);
    const effectiveMode: SnapshotMode = prevSummary
      ? intersectSnapshotModes(prevSummary.comparableMode, pair.comparableMode)
      : pair.comparableMode;
    recomputedPairResults.push(buildPairDiffSummary(pair, rawBefore, rawAfter, effectiveMode));
  }

  const report = analyzeCalibrationRun({
    manifest: state.manifest,
    engineFingerprint: state.engineFingerprint,
    anchors: state.anchors,
    reportsBySnapshotMode: reportsMap,
    pairResults: recomputedPairResults.length > 0 ? recomputedPairResults : state.pairResults,
    diffExcerptsByPairId: new Map(Object.entries(state.diffExcerptsByPairId)),
    cacheHits: state.cacheHits,
    cacheMisses: state.cacheMisses,
    urlFallbackToRepoOnlyCount: state.urlFallbackToRepoOnlyCount,
    uniqueSnapshotsReplayed: state.uniqueSnapshotsReplayed,
    targetCount: 1
  });
  const paths = writeCalibrationArtifacts(report, path.resolve(outDir));
  return { report, paths };
}
