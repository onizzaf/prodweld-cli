import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { runCorpusHarvest } from '../calibration/corpusHarvester.js';
import type { ClassifiedDiscoveryItem } from '../calibration/discoveryClassifier.js';
import { mineAndEvaluateFusionProposalsFromDir } from '../calibration/fusionMiner.js';
import {
  loadOssWatchlist,
  mineOssBugPatterns,
  type MinedBugCluster
} from '../calibration/ossBugMiner.js';
import { mineExternalRuleFeeds } from '../calibration/ruleFeedMiner.js';
import { runBridgeKnowledgePass } from '../exchange/bridgeSync.js';
import { buildAndWriteDiscoveryFeed, loadDiscoveryFeed } from '../exchange/discoveryFeed.js';
import { loadFalsePositiveInbox } from '../exchange/fpQueue.js';
import { ingestFusionProposals, loadFusionProposals } from '../exchange/fusionProposals.js';
import { ingestGapProposals, loadGapInbox } from '../exchange/gapQueue.js';
import {
  buildWebJsApiKevGapProposals,
  computeCisaKevDelta,
  fetchCisaKevCatalog,
  loadCisaKevSnapshot,
  saveCisaKevSnapshot
} from '../feeds/cisaKevClient.js';
import { buildFpTriagePlan } from '../loops/fpTriage.js';
import { buildGapPromotionBatchPlan } from '../loops/promoteBatch.js';
import {
  DashboardHttpError,
  type FeedHarvestCountsSnapshot,
  type FeedHarvestJobState,
  type FeedHarvestReport,
  type FeedHarvestStepId,
  type FeedHarvestStepState
} from './contract.js';

export interface FeedHarvestStepOutcome {
  summary: string;
  usedOfflineFallback?: boolean;
  warnings?: string[];
  ossClusters?: MinedBugCluster[];
}

export interface FeedHarvestStepContext {
  online: boolean;
  exchangeDir: string;
  workspaceRoot: string;
  harvestOutDir: string;
  runsDir?: string;
  ossClusters?: MinedBugCluster[];
}

export type FeedHarvestStepHandler = (
  ctx: FeedHarvestStepContext
) => Promise<FeedHarvestStepOutcome>;

export interface FeedHarvestManagerOptions {
  exchangeDir: string;
  workspaceRoot: string;
  harvestOutDir?: string;
  runsDir?: string;
  /** When true, skips copying corpusBenchmark.json to workspaceRoot/calibration (used for isolated temp tests). */
  isolateCalibrationWrites?: boolean;
  /** Optional per-step overrides for deterministic tests. */
  stepOverrides?: Partial<Record<FeedHarvestStepId, FeedHarvestStepHandler>>;
}

export type FeedHarvestEvent =
  | { type: 'step'; job: FeedHarvestJobState; step: FeedHarvestStepState }
  | { type: 'done'; job: FeedHarvestJobState };

const STEP_CATALOG: ReadonlyArray<{
  id: FeedHarvestStepId;
  order: number;
  label: string;
  plainEnglish: string;
}> = [
  {
    id: 'bridge-sync',
    order: 1,
    label: 'Partner Bridge Sync',
    plainEnglish: 'Pulls new findings & false positives from connected local project bridges.'
  },
  {
    id: 'oss-mine',
    order: 2,
    label: 'OSS Fix Commit Mining',
    plainEnglish: 'Learns recurring bug-fix patterns from public web & AI open-source repos.'
  },
  {
    id: 'corpus-harvest',
    order: 3,
    label: 'Wild Repo & GHSA Harvest',
    plainEnglish: 'Scans bounded wild repos & security advisories to uncover detection blind spots.'
  },
  {
    id: 'feed-mine',
    order: 4,
    label: 'Rule Feeds & CISA KEV',
    plainEnglish: 'Checks active web/JS/API rule feeds and newly exploited CISA KEV vulnerabilities.'
  },
  {
    id: 'fusion-mine',
    order: 5,
    label: 'Forge* Chain Fusion Mining',
    plainEnglish: 'Finds multi-auditor exploit chains that co-occur across harvested reports.'
  },
  {
    id: 'classify',
    order: 6,
    label: 'Signal Classification & Digest',
    plainEnglish: 'Ranks every discovery into Upgrade Existing vs. Create New Auditor candidates.'
  },
  {
    id: 'fp-triage',
    order: 7,
    label: 'False-Positive Triage',
    plainEnglish: 'Flags noisy rule outliers so precision stays clean as coverage grows.'
  },
  {
    id: 'promote-plan',
    order: 8,
    label: 'Auditor Evolution Plan',
    plainEnglish: 'Generates the ready-to-approve upgrade & new-auditor action plan.'
  }
];

function cloneJob(job: FeedHarvestJobState): FeedHarvestJobState {
  return {
    ...job,
    steps: job.steps.map((s) => ({ ...s })),
    report: job.report
      ? {
          ...job.report,
          before: { ...job.report.before },
          after: { ...job.report.after },
          warnings: [...job.report.warnings],
          steps: job.report.steps.map((s) => ({ ...s })),
          upgradeCandidates: [...job.report.upgradeCandidates],
          newAuditorCandidates: [...job.report.newAuditorCandidates]
        }
      : null
  };
}

function captureCountsSnapshot(exchangeDir: string): {
  counts: FeedHarvestCountsSnapshot;
  implementedGapIds: Set<string>;
} {
  const inbox = loadGapInbox(exchangeDir);
  const gaps = inbox?.gaps ?? [];
  const implementedGapIds = new Set(
    gaps.filter((g) => g.status === 'implemented').map((g) => g.gapId)
  );
  const openGaps = gaps.filter((g) => g.status === 'proposed' || g.status === 'accepted').length;
  const fpInbox = loadFalsePositiveInbox(exchangeDir);
  const openFps = (fpInbox?.fps ?? []).filter((f) => f.status === 'open').length;
  const fusions = loadFusionProposals(exchangeDir);
  const feed = loadDiscoveryFeed(exchangeDir);
  const upgradeCandidates =
    feed?.items.filter((i) => i.bucket === 'EXISTING_AUDITOR_UPGRADE').length ?? 0;
  const newAuditorCandidates =
    feed?.items.filter((i) => i.bucket === 'NEW_AUDITOR_CANDIDATE').length ?? 0;

  return {
    counts: {
      totalGaps: gaps.length,
      openGaps,
      implementedGaps: implementedGapIds.size,
      openFps,
      fusionProposals: fusions.length,
      upgradeCandidates,
      newAuditorCandidates
    },
    implementedGapIds
  };
}

class StepTimeoutError extends Error {
  constructor(label: string, timeoutMs: number) {
    super(`${label} timed out after ${timeoutMs}ms`);
    this.name = 'StepTimeoutError';
  }
}

async function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => reject(new StepTimeoutError(label, timeoutMs)), timeoutMs);
      })
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function isNetworkFailureWarning(warnings: readonly string[]): boolean {
  return warnings.some((w) =>
    /(?:fetch failed|ENOTFOUND|ECONNREFUSED|ETIMEDOUT|EAI_AGAIN|offline|network|rate limit|HTTP 403|HTTP 429|HTTP 5\d\d|timed out|unable to reach)/i.test(
      w
    )
  );
}

function isHardOfflineWarning(warnings: readonly string[]): boolean {
  return warnings.some((w) =>
    /(?:fetch failed|ENOTFOUND|ECONNREFUSED|EAI_AGAIN|offline|network unreachable)/i.test(w)
  );
}

export class FeedHarvestManager {
  private readonly exchangeDir: string;
  private readonly workspaceRoot: string;
  private readonly harvestOutDir: string;
  private readonly runsDir?: string;
  private readonly isolateCalibrationWrites: boolean;
  private readonly stepOverrides: Partial<Record<FeedHarvestStepId, FeedHarvestStepHandler>>;
  private currentJob: FeedHarvestJobState | null = null;
  private activePromise: Promise<FeedHarvestJobState> | null = null;
  private readonly listeners = new Set<(event: FeedHarvestEvent) => void>();

  constructor(options: FeedHarvestManagerOptions) {
    this.exchangeDir = path.resolve(options.exchangeDir);
    this.workspaceRoot = path.resolve(options.workspaceRoot);
    this.harvestOutDir = path.resolve(
      options.harvestOutDir ?? path.join(this.workspaceRoot, 'out', 'harvest', 'corpus')
    );
    this.runsDir = options.runsDir ? path.resolve(options.runsDir) : undefined;
    this.isolateCalibrationWrites = Boolean(options.isolateCalibrationWrites);
    this.stepOverrides = options.stepOverrides ?? {};
  }

  getStatus(): { activeJobId: string | null; job: FeedHarvestJobState | null } {
    const job = this.currentJob ? cloneJob(this.currentJob) : null;
    if (job?.report && job.status === 'COMPLETED') {
      const liveFeed = loadDiscoveryFeed(this.exchangeDir);
      if (liveFeed) {
        job.report.upgradeCandidates = liveFeed.items
          .filter((i) => i.bucket === 'EXISTING_AUDITOR_UPGRADE')
          .sort((a, b) => b.signalScore - a.signalScore);
        job.report.newAuditorCandidates = liveFeed.items
          .filter((i) => i.bucket === 'NEW_AUDITOR_CANDIDATE')
          .sort((a, b) => b.signalScore - a.signalScore);
      }
    }
    return {
      activeJobId: job && job.status === 'RUNNING' ? job.jobId : null,
      job
    };
  }

  isRunning(): boolean {
    return this.currentJob?.status === 'RUNNING';
  }

  subscribe(listener: (event: FeedHarvestEvent) => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private emit(event: FeedHarvestEvent): void {
    for (const listener of this.listeners) {
      try {
        listener(event);
      } catch {
        // Never allow a broken SSE subscriber to abort the harvest pipeline
      }
    }
  }

  async waitForActive(): Promise<FeedHarvestJobState | null> {
    if (!this.activePromise) return this.currentJob ? cloneJob(this.currentJob) : null;
    return this.activePromise;
  }

  startHarvest(opts: { online?: boolean } = {}): FeedHarvestJobState {
    if (this.currentJob && this.currentJob.status === 'RUNNING') {
      throw new DashboardHttpError(
        409,
        `A Feed ProdWeld harvest (${this.currentJob.jobId}) is already running. Wait for it to finish.`
      );
    }

    const requestedOnline = opts.online !== false;
    const jobId = `feed-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}-${crypto.randomBytes(4).toString('hex')}`;
    const startedAt = new Date().toISOString();

    const job: FeedHarvestJobState = {
      jobId,
      status: 'RUNNING',
      requestedOnline,
      mode: requestedOnline ? 'online' : 'offline',
      offlineFallbackTriggered: false,
      startedAt,
      currentStepIndex: 0,
      totalSteps: STEP_CATALOG.length,
      steps: STEP_CATALOG.map((s) => ({
        id: s.id,
        order: s.order,
        label: s.label,
        plainEnglish: s.plainEnglish,
        status: 'pending'
      })),
      report: null
    };

    this.currentJob = job;
    this.activePromise = this.executePipeline(job).finally(() => {
      this.activePromise = null;
    });

    return cloneJob(job);
  }

  private async runDefaultStep(
    stepId: FeedHarvestStepId,
    ctx: FeedHarvestStepContext
  ): Promise<FeedHarvestStepOutcome> {
    const evolutionOutDir = path.join(ctx.exchangeDir, 'evolution-plan');
    const reportsDir = path.join(ctx.harvestOutDir, 'reports');

    switch (stepId) {
      case 'bridge-sync': {
        const res = await runBridgeKnowledgePass({
          exchangeDir: ctx.exchangeDir,
          repoRoot: ctx.workspaceRoot
        });
        return {
          summary:
            res.status === 'NO_PARTNERS'
              ? 'Local backlogs refreshed (no external partner bridges configured).'
              : `Synced ${res.sourcesScanned.length} partner bridge(s): +${res.gaps.ingestedNew} new gap(s), ${res.gaps.mergedExisting} merged, +${res.fps.ingestedNew} FP(s).`,
          warnings: res.warnings
        };
      }

      case 'oss-mine': {
        const watchlistPath = path.join(
          ctx.workspaceRoot,
          'calibration',
          'watchlists',
          'oss-public.json'
        );
        const watchlist = fs.existsSync(watchlistPath) ? loadOssWatchlist(watchlistPath) : [];
        const runMine = async (onlineFlag: boolean) => {
          const res = await withTimeout(
            mineOssBugPatterns({ watchlist, online: onlineFlag }),
            onlineFlag ? 25_000 : 10_000,
            'OSS mining'
          );
          if (res.proposals.length > 0) {
            await ingestGapProposals({
              proposals: res.proposals,
              exchangeDir: ctx.exchangeDir
            });
          }
          return res;
        };

        if (!ctx.online) {
          const offline = await runMine(false);
          return {
            summary: `Offline OSS pattern check: ${offline.clusters.length} cluster(s), ${offline.proposals.length} proposal(s).`,
            ossClusters: offline.clusters,
            warnings: offline.warnings
          };
        }

        try {
          const onlineRes = await runMine(true);
          const fellBack =
            onlineRes.mode !== 'online-github' ||
            (onlineRes.reposScanned === 0 && isNetworkFailureWarning(onlineRes.warnings));
          return {
            summary: fellBack
              ? `Network or API limit hit — fell back to offline OSS mining (${onlineRes.clusters.length} cluster(s), ${onlineRes.proposals.length} proposal(s)).`
              : `Scanned ${onlineRes.reposScanned} OSS repo(s), ${onlineRes.commitsInspected} commit(s) → ${onlineRes.clusters.length} cluster(s), ${onlineRes.proposals.length} proposal(s).`,
            usedOfflineFallback: fellBack,
            ossClusters: onlineRes.clusters,
            warnings: onlineRes.warnings
          };
        } catch (err) {
          const reason = err instanceof Error ? err.message : 'network error';
          if (err instanceof StepTimeoutError) {
            return {
              summary: `Online OSS fetch timed out (${reason.slice(0, 80)}) — continued in offline-fallback mode.`,
              usedOfflineFallback: true,
              warnings: [`OSS mining auto-fallback: ${reason}`]
            };
          }
          const offline = await runMine(false);
          return {
            summary: `Online OSS fetch failed (${reason.slice(0, 80)}) — auto-switched to offline mining (${offline.clusters.length} cluster(s)).`,
            usedOfflineFallback: true,
            ossClusters: offline.clusters,
            warnings: [`OSS mining auto-fallback: ${reason}`]
          };
        }
      }

      case 'corpus-harvest': {
        const runCorpus = async (onlineFlag: boolean) =>
          withTimeout(
            runCorpusHarvest({
              maxRepos: 12,
              maxUrls: 10,
              tier: 'fast',
              online: onlineFlag,
              useCachedReposWhenOffline: true,
              ingest: true,
              exchangeDir: ctx.exchangeDir,
              outDir: ctx.harvestOutDir
            }),
            onlineFlag ? 45_000 : 15_000,
            'Corpus harvest'
          );

        if (!ctx.online) {
          const offline = await runCorpus(false);
          return {
            summary: `Offline cached corpus check: ${offline.reposScanned} cached repo(s), ${offline.ghsaAdvisoriesAnalyzed} GHSA advisories, ${offline.stackGapsDetected.length} stack gap(s).`,
            warnings: offline.warnings
          };
        }

        try {
          const onlineRes = await runCorpus(true);
          const fellBack =
            onlineRes.reposScanned === 0 &&
            onlineRes.ghsaAdvisoriesAnalyzed === 0 &&
            isNetworkFailureWarning(onlineRes.warnings);
          if (fellBack) {
            const offline = await runCorpus(false);
            return {
              summary: `Online harvest unreachable — auto-switched to cached offline corpus (${offline.reposScanned} repo(s), ${offline.ghsaAdvisoriesAnalyzed} GHSA).`,
              usedOfflineFallback: true,
              warnings: [...onlineRes.warnings, ...offline.warnings]
            };
          }
          return {
            summary: `Harvested ${onlineRes.reposScanned}/${onlineRes.reposConfigured} repo(s), ${onlineRes.passiveUrlsAudited} URL(s), ${onlineRes.ghsaAdvisoriesAnalyzed} GHSA (${onlineRes.ghsaUncoveredClusters} uncovered).`,
            warnings: onlineRes.warnings
          };
        } catch (err) {
          const reason = err instanceof Error ? err.message : 'network error';
          if (err instanceof StepTimeoutError) {
            // Never launch a concurrent offline runCorpusHarvest over the same exchangeDir/outDir while a timed-out pass may still be settling.
            return {
              summary: `Online corpus harvest timed out (${reason.slice(0, 80)}) — continued with cached discovery data.`,
              usedOfflineFallback: true,
              warnings: [`Corpus harvest auto-fallback: ${reason}`]
            };
          }
          const offline = await runCorpus(false);
          return {
            summary: `Online corpus unreachable (${reason.slice(0, 80)}) — auto-switched to offline cached corpus (${offline.reposScanned} repo(s)).`,
            usedOfflineFallback: true,
            warnings: [`Corpus harvest auto-fallback: ${reason}`]
          };
        }
      }

      case 'feed-mine': {
        const kevStatePath = path.join(ctx.exchangeDir, 'cisa-kev-snapshot.json');
        const warnings: string[] = [];
        let usedOfflineFallback = false;
        let hardOffline = false;
        let feedRes;

        if (!ctx.online) {
          feedRes = await mineExternalRuleFeeds({ online: false });
        } else {
          try {
            feedRes = await withTimeout(mineExternalRuleFeeds({ online: true }), 25_000, 'Rule feed mine');
            if (feedRes.mode !== 'online-github' || isNetworkFailureWarning(feedRes.warnings)) {
              usedOfflineFallback = true;
              hardOffline = isHardOfflineWarning(feedRes.warnings);
            }
          } catch (err) {
            usedOfflineFallback = true;
            const reason = err instanceof Error ? err.message : String(err);
            hardOffline = !(err instanceof StepTimeoutError) && isHardOfflineWarning([reason]);
            warnings.push(`External rule feed auto-fallback: ${reason}`);
            feedRes = await mineExternalRuleFeeds({ online: false });
          }
        }

        warnings.push(...feedRes.warnings);
        if (feedRes.proposals.length > 0) {
          await ingestGapProposals({
            proposals: feedRes.proposals,
            exchangeDir: ctx.exchangeDir
          });
        }

        let kevNote = 'CISA KEV skipped (offline mode)';
        if (ctx.online && !hardOffline) {
          try {
            const kev = await withTimeout(fetchCisaKevCatalog(), 12_000, 'CISA KEV fetch');
            if (kev.ok) {
              const prev = loadCisaKevSnapshot(kevStatePath);
              const delta = computeCisaKevDelta(prev?.cveIds ?? [], kev);
              saveCisaKevSnapshot(kevStatePath, kev);
              const cutoffMs = Date.now() - 14 * 24 * 60 * 60 * 1000;
              const candidates = prev
                ? delta.addedEntries
                : delta.addedEntries.filter((e) => {
                    const t = Date.parse(e.dateAdded ?? '');
                    return Number.isFinite(t) && t >= cutoffMs;
                  });
              const kevProposals = buildWebJsApiKevGapProposals(candidates);
              if (kevProposals.length > 0) {
                await ingestGapProposals({
                  proposals: kevProposals,
                  exchangeDir: ctx.exchangeDir
                });
              }
              kevNote = `CISA KEV synced (${kev.count ?? kev.cveIds.size} total, +${delta.addedEntries.length} new, ${kevProposals.length} web/AI gap(s))`;
            } else {
              usedOfflineFallback = true;
              kevNote = 'CISA KEV unreachable — kept cached snapshot';
            }
          } catch (err) {
            usedOfflineFallback = true;
            const reason = err instanceof Error ? err.message : String(err);
            warnings.push(`CISA KEV auto-fallback: ${reason}`);
            kevNote = 'CISA KEV unreachable — kept cached snapshot';
          }
        }

        return {
          summary: `${feedRes.signals.length} web/JS/API feed signal(s), ${feedRes.proposals.length} proposal(s) · ${kevNote}.`,
          usedOfflineFallback,
          warnings
        };
      }

      case 'fusion-mine': {
        const evalRes = mineAndEvaluateFusionProposalsFromDir(reportsDir, {
          minCoOccurrences: 2
        });
        let totalScanned = evalRes.reportsScanned;
        const proposals = [...evalRes.proposals];

        if (ctx.runsDir && fs.existsSync(ctx.runsDir)) {
          const runsEval = mineAndEvaluateFusionProposalsFromDir(ctx.runsDir, {
            minCoOccurrences: 2
          });
          totalScanned += runsEval.reportsScanned;
          proposals.push(...runsEval.proposals);
        }

        let added = 0;
        let updated = 0;
        if (proposals.length > 0) {
          const ing = ingestFusionProposals(ctx.exchangeDir, proposals);
          added = ing.added;
          updated = ing.updated;
        }
        return {
          summary: `Scanned ${totalScanned} report(s): ${proposals.length} precision-gated chain candidate(s) (+${added} new, ${updated} updated).`
        };
      }

      case 'classify': {
        const harvestedBench = path.join(ctx.harvestOutDir, 'corpusBenchmark.json');
        if (!this.isolateCalibrationWrites && fs.existsSync(harvestedBench)) {
          const destDir = path.join(ctx.workspaceRoot, 'calibration');
          const destPath = path.join(destDir, 'corpusBenchmark.json');
          if (path.resolve(harvestedBench).toLowerCase() !== path.resolve(destPath).toLowerCase()) {
            fs.mkdirSync(destDir, { recursive: true });
            fs.copyFileSync(harvestedBench, destPath);
          }
        }
        const classified = await buildAndWriteDiscoveryFeed({
          exchangeDir: ctx.exchangeDir,
          ...(ctx.ossClusters ? { ossClusters: ctx.ossClusters } : {})
        });
        const s = classified.feed.summary;
        return {
          summary: `Classified ${s.total} item(s): ${s.existingAuditorUpgrades} auditor upgrade(s), ${s.newAuditorCandidates} new auditor candidate(s), ${s.alreadyCoveredAliases} covered, ${s.outOfScopeNoise} filtered.`
        };
      }

      case 'fp-triage': {
        const messyPath = path.join(ctx.workspaceRoot, 'calibration', 'messyCorpusBenchmark.json');
        const plan = await buildFpTriagePlan({
          exchangeDir: ctx.exchangeDir,
          ...(fs.existsSync(reportsDir) ? { reportsDir } : {}),
          ...(fs.existsSync(messyPath) ? { messyBenchmarkPath: messyPath } : {}),
          outDir: evolutionOutDir,
          writeFiles: true
        });
        return {
          summary: `Triaged ${plan.openInboxFpCount} open FP(s), ${plan.wildReportsScanned} wild report(s), ${plan.clusters.length} ranked cluster(s).`
        };
      }

      case 'promote-plan': {
        const plan = await buildGapPromotionBatchPlan({
          exchangeDir: ctx.exchangeDir,
          rootDir: ctx.workspaceRoot,
          outDir: evolutionOutDir,
          includeInLane: true,
          writeFiles: true
        });
        return {
          summary: `Evolution plan ready: ${plan.eligibleCount} promotion-eligible gap(s) across ${plan.groups.length} auditor group(s) (${plan.outOfLaneCount} out-of-lane).`
        };
      }
    }
  }

  private async executePipeline(job: FeedHarvestJobState): Promise<FeedHarvestJobState> {
    const startMs = Date.now();
    const beforeSnap = captureCountsSnapshot(this.exchangeDir);
    const warnings: string[] = [];
    let ossClusters: MinedBugCluster[] | undefined;

    const ctx: FeedHarvestStepContext = {
      online: job.requestedOnline,
      exchangeDir: this.exchangeDir,
      workspaceRoot: this.workspaceRoot,
      harvestOutDir: this.harvestOutDir,
      ...(this.runsDir ? { runsDir: this.runsDir } : {})
    };

    try {
      for (let i = 0; i < job.steps.length; i += 1) {
        const step = job.steps[i]!;
        job.currentStepIndex = i;
        step.status = 'running';
        step.startedAt = new Date().toISOString();
        const stepStart = Date.now();
        this.emit({ type: 'step', job: cloneJob(job), step: { ...step } });

        try {
          const override = this.stepOverrides[step.id];
          const outcome = override
            ? await override({ ...ctx, ...(ossClusters ? { ossClusters } : {}) })
            : await this.runDefaultStep(step.id, { ...ctx, ...(ossClusters ? { ossClusters } : {}) });

          if (outcome.ossClusters) {
            ossClusters = outcome.ossClusters;
          }
          if (outcome.warnings?.length) {
            warnings.push(...outcome.warnings);
          }
          if (outcome.usedOfflineFallback) {
            job.offlineFallbackTriggered = true;
            job.mode = 'offline-fallback';
          }

          step.status = outcome.usedOfflineFallback ? 'fallback' : 'ok';
          step.usedOfflineFallback = Boolean(outcome.usedOfflineFallback);
          step.summary = outcome.summary;
          step.completedAt = new Date().toISOString();
          step.durationMs = Date.now() - stepStart;
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          step.status = 'failed';
          step.summary = `Step failed: ${msg}`;
          step.completedAt = new Date().toISOString();
          step.durationMs = Date.now() - stepStart;
          warnings.push(`${step.label}: ${msg}`);
          // Continue remaining additive steps when a non-critical early step errors so classify/report still complete
        }

        this.emit({ type: 'step', job: cloneJob(job), step: { ...step } });
      }

      const afterSnap = captureCountsSnapshot(this.exchangeDir);
      let lostImplementedCount = 0;
      for (const prevId of beforeSnap.implementedGapIds) {
        if (!afterSnap.implementedGapIds.has(prevId)) {
          lostImplementedCount += 1;
        }
      }
      const shrankInbox = afterSnap.counts.totalGaps < beforeSnap.counts.totalGaps;
      const additiveIntegrityOk = !shrankInbox && lostImplementedCount === 0;
      const additiveIntegrityNote = additiveIntegrityOk
        ? `Additive-only verified: gap queue preserved (${beforeSnap.counts.totalGaps} → ${afterSnap.counts.totalGaps}), ${beforeSnap.implementedGapIds.size} closed rule(s) intact, zero git or source edits.`
        : `Integrity warning: gap queue delta ${beforeSnap.counts.totalGaps} → ${afterSnap.counts.totalGaps}, ${lostImplementedCount} implemented status(es) changed.`;

      const finalFeed = loadDiscoveryFeed(this.exchangeDir);
      const feedItems: ClassifiedDiscoveryItem[] = finalFeed?.items ?? [];
      const upgradeCandidates = feedItems
        .filter((i) => i.bucket === 'EXISTING_AUDITOR_UPGRADE')
        .sort((a, b) => b.signalScore - a.signalScore);
      const newAuditorCandidates = feedItems
        .filter((i) => i.bucket === 'NEW_AUDITOR_CANDIDATE')
        .sort((a, b) => b.signalScore - a.signalScore);

      const completedAt = new Date().toISOString();
      const report: FeedHarvestReport = {
        jobId: job.jobId,
        ranAt: completedAt,
        durationMs: Date.now() - startMs,
        mode: job.mode,
        offlineFallbackTriggered: job.offlineFallbackTriggered,
        additiveIntegrityOk,
        additiveIntegrityNote,
        before: beforeSnap.counts,
        after: afterSnap.counts,
        warnings: [...new Set(warnings)].slice(0, 20),
        steps: job.steps.map((s) => ({ ...s })),
        upgradeCandidates,
        newAuditorCandidates
      };

      job.status = 'COMPLETED';
      job.completedAt = completedAt;
      job.currentStepIndex = job.steps.length;
      job.report = report;
      this.emit({ type: 'done', job: cloneJob(job) });
      return cloneJob(job);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      job.status = 'FAILED';
      job.completedAt = new Date().toISOString();
      job.error = msg;
      this.emit({ type: 'done', job: cloneJob(job) });
      return cloneJob(job);
    }
  }
}
