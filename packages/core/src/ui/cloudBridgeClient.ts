import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { ApprovalActionKind } from './approvalsActions.js';
import { ApprovalsService } from './approvalsService.js';
import type { EvoLabLiveSnapshot } from './contract.js';
import {
  describeSitePolishCommandPlan,
  isSitePolishActionKind,
  type SitePolishBridgeCommand,
  type SitePolishCloudSnapshot
} from './sitePolishCloudBridge.js';
import { SitePolishManager } from './sitePolishService.js';
import {
  describeEvoLabCommandPlan,
  isEvoLabBridgeActionKind,
  scrubEvoLabOverviewForCloud,
  scrubEvoLabText,
  type EvoLabBridgeCommand,
  type EvoLabCloudSnapshot
} from './evoLabCloudBridge.js';
import {
  EvoLabTournamentWatchManager,
  getEvoLabArenaLauncherReadiness,
  getEvoLabOverview,
  getEvoLabRosterPool,
  getMineFreshWildJobStatusLocal,
  ingestEvoLabStagingToBridge,
  mineFreshWildReposLocal,
  readCompanionEvoLabDefaults,
  resolveEvoLabProdWeldDir,
  rotateEvoLabSeasonLocal,
  tickEvoLabTournamentLocal,
  toggleEvoLabPauseLocal,
  unlockEvoLabNewCycleLocal,
  type EvoLabServiceOptions
} from './evoLabService.js';

export interface BridgeCommand {
  commandId: string;
  itemId: string;
  actionKind: ApprovalActionKind;
  expectedHeadSha: string;
  planDigest: string;
  commitMessage?: string;
}

export interface ApprovalsBatchBridgeCommand {
  commandId: string;
  commandDomain: 'approvals_batch';
  decisions: Array<{ gapId: string; decision: 'approve' | 'dismiss' }>;
  batchDigest?: string;
}

export type IncomingBridgeCommand =
  | BridgeCommand
  | EvoLabBridgeCommand
  | ApprovalsBatchBridgeCommand
  | SitePolishBridgeCommand;

export interface BridgeClientOptions {
  cloudUrl: string;
  token: string;
  service?: ApprovalsService;
  evoLab?: EvoLabServiceOptions;
  evoLabWatchManager?: EvoLabTournamentWatchManager;
  /** Set false to disable Evo Lab heartbeat sync (defaults to true). */
  syncEvoLab?: boolean;
  /** Dedicated isolated Site Polish manager (never shares state with Evo Lab or audit-exchange/). */
  sitePolishManager?: SitePolishManager;
  /** Set false to disable Site Polish heartbeat sync (defaults to true). */
  syncSitePolish?: boolean;
  /** Wait for async Site Polish scans to finish before returning from runBridgeTick (useful for tests/--once). */
  awaitSitePolishCompletion?: boolean;
  fetcher?: typeof fetch;
  onLog?: (msg: string) => void;
}

export function signBridgePayload(token: string, timestampSec: string, rawBody: string): string {
  return crypto
    .createHmac('sha256', token)
    .update(`${timestampSec}.${rawBody}`, 'utf8')
    .digest('hex');
}

function normalizeCloudOrigin(raw: string): string {
  const parsed = new URL(raw.trim());
  const isLocalHttp =
    parsed.protocol === 'http:' && (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost');
  if (parsed.protocol !== 'https:' && !isLocalHttp) {
    throw new Error('PC Bridge URL must use https:// (or loopback http://127.0.0.1 for tests).');
  }
  return parsed.origin;
}

function defaultEvoLabServiceOptions(): EvoLabServiceOptions {
  const companion = readCompanionEvoLabDefaults();
  const envBaseDir = process.env.PRODWELD_EVO_LAB_DIR?.trim();
  const envScratchDir = process.env.PRODWELD_EVO_LAB_SCRATCH_DIR?.trim();
  const effectiveScratch = envScratchDir || companion.evoLabScratchDir;
  const resolvedPw = resolveEvoLabProdWeldDir({
    workspaceRoot: process.cwd(),
    ...(companion.exchangeDir ? { exchangeDir: companion.exchangeDir } : {}),
    ...(effectiveScratch ? { scratchRoot: effectiveScratch } : {})
  });
  const workspaceRoot =
    resolvedPw &&
    fs.existsSync(path.join(resolvedPw, 'calibration', 'manifests', 'weldbench-v2-manifest.json'))
      ? resolvedPw
      : undefined;
  return {
    stateDir: path.join(os.homedir(), '.prodweld', 'ui-data'),
    ...(!envBaseDir && companion.evoLabDir ? { baseDir: companion.evoLabDir } : {}),
    ...(!envScratchDir && companion.evoLabScratchDir ? { scratchRoot: companion.evoLabScratchDir } : {}),
    ...(workspaceRoot ? { workspaceRoot } : {}),
    ...(companion.exchangeDir ? { exchangeDir: companion.exchangeDir } : {})
  };
}

function isApprovalsBatchCommand(cmd: unknown): cmd is ApprovalsBatchBridgeCommand {
  if (!cmd || typeof cmd !== 'object') return false;
  const obj = cmd as Record<string, unknown>;
  return obj.commandDomain === 'approvals_batch' && Array.isArray(obj.decisions);
}

function isEvoLabCommand(cmd: unknown): cmd is EvoLabBridgeCommand {
  if (!cmd || typeof cmd !== 'object') return false;
  const obj = cmd as Record<string, unknown>;
  return (
    obj.commandDomain === 'evo_lab' ||
    isEvoLabBridgeActionKind(obj.actionKind)
  );
}

function isSitePolishCommand(cmd: unknown): cmd is SitePolishBridgeCommand {
  if (!cmd || typeof cmd !== 'object') return false;
  const obj = cmd as Record<string, unknown>;
  return (
    obj.commandDomain === 'site_polish' ||
    isSitePolishActionKind(obj.actionKind)
  );
}

function collectScrubbedSitePolishSnapshot(
  manager: SitePolishManager
): SitePolishCloudSnapshot | null {
  try {
    const snap = manager.getBridgeSnapshot();
    if (!snap.repoAvailable && !snap.report && !snap.activeJob) {
      return null;
    }
    return snap;
  } catch {
    return null;
  }
}

function collectScrubbedEvoLabSnapshot(
  evoLabOpts: EvoLabServiceOptions,
  watchManager?: EvoLabTournamentWatchManager
): EvoLabCloudSnapshot | null {
  try {
    const overview = getEvoLabOverview(evoLabOpts);
    if (!overview.available) return null;

    try {
      overview.arenaLauncher = getEvoLabArenaLauncherReadiness({
        baseDir: evoLabOpts.baseDir,
        execNodeFn: evoLabOpts.execNodeFn
      });
    } catch {
      // Non-fatal: keep overview without live readiness probe
    }

    try {
      const pool = getEvoLabRosterPool(overview.activeHubSlug ?? undefined, {
        baseDir: evoLabOpts.baseDir,
        workspaceRoot: evoLabOpts.workspaceRoot,
        exchangeDir: evoLabOpts.exchangeDir,
        scratchRoot: evoLabOpts.scratchRoot,
        execNodeFn: evoLabOpts.execNodeFn
      });
      if (pool) {
        overview.rosterPool = pool;
      }
    } catch {
      // Non-fatal: keep overview without pool summary
    }

    if (watchManager) {
      const watchState = watchManager.getState();
      if (watchState.status !== 'IDLE') {
        overview.watchState = watchState;
      }
    }

    try {
      overview.goldMineJob = getMineFreshWildJobStatusLocal(evoLabOpts).job;
    } catch {
      // Non-fatal: keep overview without gold-mine job status
    }

    const extraHubSnapshots: Record<string, EvoLabLiveSnapshot> = {};
    for (const hub of overview.hubs.slice(0, 8)) {
      if (hub.hubSlug === overview.activeHubSlug) continue;
      try {
        const sub = getEvoLabOverview({ ...evoLabOpts, hubSlug: hub.hubSlug });
        if (sub.activeHub) {
          extraHubSnapshots[hub.hubSlug] = sub.activeHub;
        }
      } catch {
        // Skip unreadable sibling hub gracefully
      }
    }

    return scrubEvoLabOverviewForCloud(overview, extraHubSnapshots);
  } catch {
    return null;
  }
}

export async function runBridgeTick(opts: BridgeClientOptions): Promise<{
  ok: boolean;
  commandsReceived: number;
  commandsExecuted: number;
  evoLabSynced: boolean;
  sitePolishSynced: boolean;
  results: Array<{ commandId: string; status: 'SUCCESS' | 'FAILED'; error?: string }>;
}> {
  const origin = normalizeCloudOrigin(opts.cloudUrl);
  const fetcher = opts.fetcher ?? fetch;
  const service = opts.service ?? new ApprovalsService();
  const log = opts.onLog ?? (() => {});
  const evoLabOpts = opts.evoLab ?? defaultEvoLabServiceOptions();
  const shouldSyncEvoLab = opts.syncEvoLab !== false;
  const evoLabWatchManager = opts.evoLabWatchManager;
  const shouldSyncSitePolish = opts.syncSitePolish !== false;
  const sitePolishManager = opts.sitePolishManager ?? new SitePolishManager();

  const queue = await service.getQueue();
  const localRepos = queue.items.filter((i) => i.itemKind === 'repo');
  const evoLabSnapshot = shouldSyncEvoLab
    ? collectScrubbedEvoLabSnapshot(evoLabOpts, evoLabWatchManager)
    : null;
  const sitePolishSnapshot = shouldSyncSitePolish
    ? collectScrubbedSitePolishSnapshot(sitePolishManager)
    : null;

  const hbBody = JSON.stringify({
    repos: localRepos,
    repoSnapshots: queue.repoSnapshots,
    ...(queue.readyBatch ? { readyBatch: queue.readyBatch } : {}),
    ...(evoLabSnapshot ? { evoLab: evoLabSnapshot } : {}),
    ...(sitePolishSnapshot ? { sitePolish: sitePolishSnapshot } : {})
  });
  const hbTs = String(Math.floor(Date.now() / 1000));
  const hbSig = signBridgePayload(opts.token, hbTs, hbBody);

  const hbRes = await fetcher(`${origin}/api/cloud/bridge/heartbeat`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${opts.token}`,
      'Content-Type': 'application/json',
      'X-ProdWeld-Timestamp': hbTs,
      'X-ProdWeld-Bridge-Signature': hbSig
    },
    body: hbBody
  });

  if (!hbRes.ok) {
    const errText = await hbRes.text().catch(() => '');
    throw new Error(`PC Bridge heartbeat failed (${hbRes.status}): ${errText}`);
  }

  const hbJson = (await hbRes.json()) as { commands?: IncomingBridgeCommand[] };
  const commands = Array.isArray(hbJson.commands) ? hbJson.commands : [];
  const results: Array<{ commandId: string; status: 'SUCCESS' | 'FAILED'; error?: string }> = [];

  for (const cmd of commands) {
    if (!cmd || !cmd.commandId) {
      continue;
    }

    if (isApprovalsBatchCommand(cmd)) {
      log(`[bridge] Executing operator-confirmed Ready-to-Approve batch (${cmd.decisions.length} decision(s))`);
      let reportPayload: Record<string, unknown>;
      try {
        const batchRes = await service.executeReadyBatch({
          decisions: cmd.decisions,
          ...(cmd.batchDigest ? { batchDigest: cmd.batchDigest } : {})
        });
        reportPayload = {
          commandId: cmd.commandId,
          itemId: 'approvals-ready-batch',
          itemKind: 'gap',
          actionKind: 'batch-approve-gaps',
          repoName: 'Discovery Queue',
          displayLabel: 'Final Approve Batch',
          riskTier: 'LOCAL ONLY',
          expectedHeadSha: 'batch',
          planDigest: cmd.batchDigest ?? 'batch',
          status: 'SUCCESS',
          steps: [{ step: batchRes.summary, status: 'ok' }]
        };
        results.push({ commandId: cmd.commandId, status: 'SUCCESS' });
      } catch (err) {
        const safeMessage = scrubEvoLabText(err instanceof Error ? err.message : String(err), 240) ?? 'Batch approval failed.';
        reportPayload = {
          commandId: cmd.commandId,
          itemId: 'approvals-ready-batch',
          itemKind: 'gap',
          actionKind: 'batch-approve-gaps',
          repoName: 'Discovery Queue',
          displayLabel: 'Final Approve Batch',
          riskTier: 'LOCAL ONLY',
          expectedHeadSha: 'batch',
          planDigest: cmd.batchDigest ?? 'batch',
          status: 'FAILED',
          steps: [],
          error: safeMessage
        };
        results.push({ commandId: cmd.commandId, status: 'FAILED', error: safeMessage });
      }

      const resBody = JSON.stringify(reportPayload);
      const resTs = String(Math.floor(Date.now() / 1000));
      const resSig = signBridgePayload(opts.token, resTs, resBody);
      const postRes = await fetcher(`${origin}/api/cloud/bridge/result`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${opts.token}`,
          'Content-Type': 'application/json',
          'X-ProdWeld-Timestamp': resTs,
          'X-ProdWeld-Bridge-Signature': resSig
        },
        body: resBody
      });
      if (!postRes.ok) {
        log(`[bridge] Warning: failed to post batch result for ${cmd.commandId} (HTTP ${postRes.status})`);
      }

      // Immediately refresh Cloud snapshot (readyBatch + repoSnapshots) without draining pending commands
      try {
        const refreshedQueue = await service.getQueue();
        const refreshedRepos = refreshedQueue.items.filter((i) => i.itemKind === 'repo');
        const refreshBody = JSON.stringify({
          snapshotOnly: true,
          repos: refreshedRepos,
          repoSnapshots: refreshedQueue.repoSnapshots,
          ...(refreshedQueue.readyBatch ? { readyBatch: refreshedQueue.readyBatch } : {}),
          ...(evoLabSnapshot ? { evoLab: evoLabSnapshot } : {})
        });
        const refreshTs = String(Math.floor(Date.now() / 1000));
        const refreshSig = signBridgePayload(opts.token, refreshTs, refreshBody);
        const refreshRes = await fetcher(`${origin}/api/cloud/bridge/heartbeat`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${opts.token}`,
            'Content-Type': 'application/json',
            'X-ProdWeld-Timestamp': refreshTs,
            'X-ProdWeld-Bridge-Signature': refreshSig
          },
          body: refreshBody
        });
        if (!refreshRes.ok) {
          log(`[bridge] Warning: post-batch heartbeat refresh failed (HTTP ${refreshRes.status})`);
        }
      } catch (refreshErr) {
        log(
          `[bridge] Warning: post-batch heartbeat refresh errored: ${
            refreshErr instanceof Error ? refreshErr.message : String(refreshErr)
          }`
        );
      }
      continue;
    }

    if (!cmd.actionKind || !cmd.planDigest) {
      continue;
    }

    if (isSitePolishCommand(cmd)) {
      log(`[bridge] Executing allowlisted Site Polish ${cmd.actionKind}`);
      const postSitePolishResult = async (payload: Record<string, unknown>) => {
        const resBody = JSON.stringify(payload);
        const resTs = String(Math.floor(Date.now() / 1000));
        const resSig = signBridgePayload(opts.token, resTs, resBody);
        const postRes = await fetcher(`${origin}/api/cloud/bridge/result`, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${opts.token}`,
            'Content-Type': 'application/json',
            'X-ProdWeld-Timestamp': resTs,
            'X-ProdWeld-Bridge-Signature': resSig
          },
          body: resBody
        });
        if (!postRes.ok) {
          log(`[bridge] Warning: failed to post Site Polish result for ${cmd.commandId} (HTTP ${postRes.status})`);
        }
      };

      try {
        const plan = describeSitePolishCommandPlan({
          actionKind: cmd.actionKind,
          ...(cmd.findingId ? { findingId: cmd.findingId } : {}),
          ...(cmd.days !== undefined ? { days: cmd.days } : {}),
          ...(cmd.reason ? { reason: cmd.reason } : {})
        });
        if (plan.planDigest !== cmd.planDigest) {
          throw new Error('Site Polish command planDigest mismatch — refused to execute.');
        }

        if (plan.actionKind === 'polish_quick' || plan.actionKind === 'polish_deep') {
          const scanMode = plan.actionKind === 'polish_deep' ? 'deep' : 'quick';
          sitePolishManager.startScan(scanMode, 'cloud-bridge', { commandId: cmd.commandId });

          // Immediately push RUNNING status via snapshotOnly heartbeat so Phone UI updates without waiting 2–10 min
          const runningSnap = collectScrubbedSitePolishSnapshot(sitePolishManager);
          if (runningSnap) {
            const snapBody = JSON.stringify({
              snapshotOnly: true,
              repos: localRepos,
              repoSnapshots: queue.repoSnapshots,
              sitePolish: runningSnap
            });
            const snapTs = String(Math.floor(Date.now() / 1000));
            const snapSig = signBridgePayload(opts.token, snapTs, snapBody);
            await fetcher(`${origin}/api/cloud/bridge/heartbeat`, {
              method: 'POST',
              headers: {
                Authorization: `Bearer ${opts.token}`,
                'Content-Type': 'application/json',
                'X-ProdWeld-Timestamp': snapTs,
                'X-ProdWeld-Bridge-Signature': snapSig
              },
              body: snapBody
            }).catch(() => {});
          }

          // Post final compact polish-inbox.json snapshot when the async scan finishes
          const finishPromise = sitePolishManager.waitForActiveJob().then(async (finalJob) => {
            const finalSnap = collectScrubbedSitePolishSnapshot(sitePolishManager);
            const ok = finalJob?.status === 'COMPLETED';
            await postSitePolishResult({
              commandId: cmd.commandId,
              itemId: 'site-polish:elementarymath',
              itemKind: 'site_polish',
              actionKind: plan.actionKind,
              repoName: 'elementarymath',
              displayLabel: plan.displayLabel,
              riskTier: 'LOCAL ONLY',
              expectedHeadSha: 'site-polish',
              planDigest: cmd.planDigest,
              status: ok ? 'SUCCESS' : 'FAILED',
              steps: [
                {
                  step: plan.displayLabel,
                  status: ok ? 'ok' : 'failed',
                  ...(finalJob?.currentStageLabel ? { output: finalJob.currentStageLabel } : {})
                }
              ],
              ...(!ok && finalJob?.error ? { error: finalJob.error } : {}),
              ...(finalSnap ? { sitePolish: finalSnap } : {})
            });
          });

          if (opts.awaitSitePolishCompletion) {
            await finishPromise;
          } else {
            void finishPromise.catch((err) => {
              log(
                `[bridge] Site Polish completion hook error: ${
                  err instanceof Error ? err.message : String(err)
                }`
              );
            });
          }

          results.push({ commandId: cmd.commandId, status: 'SUCCESS' });
          continue;
        }

        // Fast synchronous state sync: polish_dismiss / polish_snooze
        await sitePolishManager.applyFindingState({
          action: plan.actionKind === 'polish_dismiss' ? 'dismiss' : 'snooze',
          findingId: plan.findingId!,
          ...(plan.days !== undefined ? { days: plan.days } : {}),
          ...(plan.reason ? { reason: plan.reason } : {})
        });

        const refreshedSnap = collectScrubbedSitePolishSnapshot(sitePolishManager);
        await postSitePolishResult({
          commandId: cmd.commandId,
          itemId: `site-polish:${plan.findingId ?? 'elementarymath'}`,
          itemKind: 'site_polish',
          actionKind: plan.actionKind,
          repoName: 'elementarymath',
          displayLabel: plan.displayLabel,
          riskTier: 'LOCAL ONLY',
          expectedHeadSha: 'site-polish',
          planDigest: cmd.planDigest,
          status: 'SUCCESS',
          steps: [{ step: plan.displayLabel, status: 'ok' }],
          ...(refreshedSnap ? { sitePolish: refreshedSnap } : {})
        });
        results.push({ commandId: cmd.commandId, status: 'SUCCESS' });
      } catch (err) {
        const safeMessage =
          scrubEvoLabText(err instanceof Error ? err.message : String(err), 200) ??
          'Site Polish command failed on workstation.';
        await postSitePolishResult({
          commandId: cmd.commandId,
          itemId: 'site-polish:elementarymath',
          itemKind: 'site_polish',
          actionKind: cmd.actionKind,
          repoName: 'elementarymath',
          displayLabel: scrubEvoLabText(cmd.displayLabel || cmd.actionKind, 120) ?? cmd.actionKind,
          riskTier: 'LOCAL ONLY',
          expectedHeadSha: 'site-polish',
          planDigest: cmd.planDigest,
          status: 'FAILED',
          steps: [],
          error: safeMessage
        });
        results.push({ commandId: cmd.commandId, status: 'FAILED', error: safeMessage });
      }
      continue;
    }

    if (isEvoLabCommand(cmd)) {
      log(`[bridge] Executing operator-confirmed Evo Lab ${cmd.actionKind} on hub "${cmd.hubSlug}"`);
      let reportPayload: Record<string, unknown>;
      try {
        const plan = describeEvoLabCommandPlan({
          hubSlug: cmd.hubSlug,
          actionKind: cmd.actionKind,
          paused: cmd.paused,
          model: cmd.model,
          maxConcurrent: cmd.maxConcurrent,
          intervalSec: cmd.intervalSec,
          maxTicks: cmd.maxTicks,
          replaceCount: cmd.replaceCount
        });
        if (plan.planDigest !== cmd.planDigest) {
          throw new Error('Evo Lab command planDigest mismatch — refused to execute.');
        }

        const steps: Array<{ step: string; status: 'ok' | 'failed'; output?: string }> = [];
        if (plan.actionKind === 'evo_tick') {
          const canAutoIngestInProcess = Boolean(
            evoLabOpts.autoIngestStaging !== false &&
              (evoLabOpts.workspaceRoot || evoLabOpts.exchangeDir)
          );
          const tickRes = tickEvoLabTournamentLocal(
            {
              hubSlug: plan.hubSlug,
              ...(plan.model ? { model: plan.model } : {}),
              ...(plan.maxConcurrent !== undefined ? { maxConcurrent: plan.maxConcurrent } : {})
            },
            {
              ...evoLabOpts,
              ...(canAutoIngestInProcess ? { skipCliAutoIngest: true } : {})
            }
          );
          const safeOutput = scrubEvoLabText(tickRes.message, 180) ?? undefined;
          steps.push({ step: plan.displayLabel, status: 'ok', ...(safeOutput ? { output: safeOutput } : {}) });
          if (
            canAutoIngestInProcess &&
            !tickRes.dryRun &&
            (tickRes.reconciledCount > 0 || tickRes.planAction === 'COMPLETE_CYCLE')
          ) {
            const ingestRepoRoot =
              resolveEvoLabProdWeldDir(evoLabOpts) ??
              (evoLabOpts.workspaceRoot?.trim() ? path.resolve(evoLabOpts.workspaceRoot) : process.cwd());
            try {
              const ingestRes = await ingestEvoLabStagingToBridge(plan.hubSlug, ingestRepoRoot, {
                baseDir: evoLabOpts.baseDir,
                exchangeDir: evoLabOpts.exchangeDir
              });
              if (ingestRes.status === 'COMPLETED') {
                steps.push({
                  step: 'Auto-fed ProdWeld Discovery (additive)',
                  status: 'ok',
                  output: `+${ingestRes.gaps.ingestedNew} new gap(s), +${ingestRes.fps.ingestedNew} new FP(s)`
                });
              }
            } catch {
              // Best-effort additive ingest never fails the completed tick
            }
          }
        } else if (plan.actionKind === 'evo_pause_resume') {
          const targetPaused = Boolean(plan.paused);
          const pauseRes = toggleEvoLabPauseLocal(plan.hubSlug, targetPaused, evoLabOpts);
          const safeOutput = scrubEvoLabText(pauseRes.message, 180) ?? undefined;
          steps.push({ step: plan.displayLabel, status: 'ok', ...(safeOutput ? { output: safeOutput } : {}) });
          if (targetPaused && evoLabWatchManager) {
            const st = evoLabWatchManager.getState();
            if (st.status === 'RUNNING' && st.hubSlug === plan.hubSlug) {
              await evoLabWatchManager.stopAndWait(1500);
              steps.push({ step: 'Stopped active local autopilot loop', status: 'ok' });
            }
          }
        } else if (plan.actionKind === 'evo_new_cycle') {
          const cycleRes = unlockEvoLabNewCycleLocal(plan.hubSlug, evoLabOpts);
          const safeOutput = scrubEvoLabText(cycleRes.message, 180) ?? undefined;
          steps.push({ step: plan.displayLabel, status: 'ok', ...(safeOutput ? { output: safeOutput } : {}) });
        } else if (plan.actionKind === 'evo_rotate_season') {
          const rotRes = rotateEvoLabSeasonLocal(
            {
              hubSlug: plan.hubSlug,
              ...(plan.replaceCount !== undefined ? { replaceCount: plan.replaceCount } : {})
            },
            evoLabOpts
          );
          const safeOutput = scrubEvoLabText(rotRes.message, 180) ?? undefined;
          steps.push({ step: plan.displayLabel, status: 'ok', ...(safeOutput ? { output: safeOutput } : {}) });
        } else if (plan.actionKind === 'evo_mine_fresh_wild') {
          const mineRes = mineFreshWildReposLocal(plan.hubSlug, evoLabOpts);
          const safeOutput = scrubEvoLabText(mineRes.message, 180) ?? undefined;
          steps.push({ step: plan.displayLabel, status: 'ok', ...(safeOutput ? { output: safeOutput } : {}) });
        } else if (plan.actionKind === 'evo_watch_start') {
          if (!evoLabWatchManager) {
            throw new Error(
              'Autopilot watch loop requires a persistent PC Bridge session (run `prodweld connect` without `--once`).'
            );
          }
          const watchSt = evoLabWatchManager.start(
            {
              hubSlug: plan.hubSlug,
              ...(plan.model ? { model: plan.model } : {}),
              ...(plan.maxConcurrent !== undefined ? { maxConcurrent: plan.maxConcurrent } : {}),
              ...(plan.intervalSec !== undefined ? { intervalSec: plan.intervalSec } : {}),
              ...(plan.maxTicks !== undefined ? { maxTicks: plan.maxTicks } : {})
            },
            evoLabOpts
          );
          steps.push({
            step: plan.displayLabel,
            status: 'ok',
            output: `Autopilot ${watchSt.status} on ${plan.hubSlug}`
          });
        }

        const refreshedEvoLab = shouldSyncEvoLab
          ? collectScrubbedEvoLabSnapshot(evoLabOpts, evoLabWatchManager)
          : null;

        reportPayload = {
          commandId: cmd.commandId,
          itemId: `evolab:${plan.hubSlug}`,
          itemKind: 'evolab',
          actionKind: plan.actionKind,
          repoName: plan.hubSlug,
          displayLabel: plan.displayLabel,
          riskTier: plan.riskTier,
          expectedHeadSha: 'evolab',
          planDigest: cmd.planDigest,
          status: 'SUCCESS',
          steps,
          ...(refreshedEvoLab ? { evoLab: refreshedEvoLab } : {})
        };
        results.push({ commandId: cmd.commandId, status: 'SUCCESS' });
      } catch (err) {
        const rawMessage = err instanceof Error ? err.message : String(err);
        const safeMessage =
          scrubEvoLabText(rawMessage, 200) ?? 'Evo Lab bridge command failed on local workstation.';
        const safeHubSlug =
          typeof cmd.hubSlug === 'string'
            ? scrubEvoLabText(cmd.hubSlug, 64) ?? 'evo-lab'
            : 'evo-lab';
        const safeLabel = scrubEvoLabText(cmd.displayLabel || cmd.actionKind, 120) ?? cmd.actionKind;
        reportPayload = {
          commandId: cmd.commandId,
          itemId: `evolab:${safeHubSlug}`,
          itemKind: 'evolab',
          actionKind: cmd.actionKind,
          repoName: safeHubSlug,
          displayLabel: safeLabel,
          riskTier: 'LOCAL ONLY',
          expectedHeadSha: 'evolab',
          planDigest: cmd.planDigest,
          status: 'FAILED',
          steps: [],
          error: safeMessage
        };
        results.push({ commandId: cmd.commandId, status: 'FAILED', error: safeMessage });
      }

      const resBody = JSON.stringify(reportPayload);
      const resTs = String(Math.floor(Date.now() / 1000));
      const resSig = signBridgePayload(opts.token, resTs, resBody);
      const postRes = await fetcher(`${origin}/api/cloud/bridge/result`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${opts.token}`,
          'Content-Type': 'application/json',
          'X-ProdWeld-Timestamp': resTs,
          'X-ProdWeld-Bridge-Signature': resSig
        },
        body: resBody
      });
      if (!postRes.ok) {
        log(`[bridge] Warning: failed to post Evo Lab result for ${cmd.commandId} (HTTP ${postRes.status})`);
      }
      continue;
    }

    if (!cmd.itemId || !cmd.expectedHeadSha) {
      continue;
    }
    log(`[bridge] Executing user-confirmed ${cmd.actionKind} on ${cmd.itemId}`);

    let reportPayload: Record<string, unknown>;
    try {
      const execRes = await service.executeAction({
        itemId: cmd.itemId,
        actionKind: cmd.actionKind,
        expectedHeadSha: cmd.expectedHeadSha,
        planDigest: cmd.planDigest,
        ...(cmd.commitMessage ? { commitMessage: cmd.commitMessage } : {})
      });
      reportPayload = {
        commandId: cmd.commandId,
        itemId: cmd.itemId,
        actionKind: cmd.actionKind,
        repoName: execRes.plan.repoName,
        displayLabel: execRes.plan.displayLabel,
        riskTier: execRes.plan.riskTier,
        expectedHeadSha: cmd.expectedHeadSha,
        planDigest: cmd.planDigest,
        status: 'SUCCESS',
        steps: execRes.steps
      };
      results.push({ commandId: cmd.commandId, status: 'SUCCESS' });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      reportPayload = {
        commandId: cmd.commandId,
        itemId: cmd.itemId,
        actionKind: cmd.actionKind,
        repoName: cmd.itemId,
        displayLabel: cmd.actionKind,
        riskTier: 'LOCAL ONLY',
        expectedHeadSha: cmd.expectedHeadSha,
        planDigest: cmd.planDigest,
        status: 'FAILED',
        steps: [],
        error: message
      };
      results.push({ commandId: cmd.commandId, status: 'FAILED', error: message });
    }

    const resBody = JSON.stringify(reportPayload);
    const resTs = String(Math.floor(Date.now() / 1000));
    const resSig = signBridgePayload(opts.token, resTs, resBody);

    await fetcher(`${origin}/api/cloud/bridge/result`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${opts.token}`,
        'Content-Type': 'application/json',
        'X-ProdWeld-Timestamp': resTs,
        'X-ProdWeld-Bridge-Signature': resSig
      },
      body: resBody
    });
  }

  return {
    ok: true,
    commandsReceived: commands.length,
    commandsExecuted: results.length,
    evoLabSynced: evoLabSnapshot !== null,
    sitePolishSynced: sitePolishSnapshot !== null,
    results
  };
}

export async function runBridgeLoop(
  opts: BridgeClientOptions & { intervalMs?: number; once?: boolean; signal?: AbortSignal }
): Promise<void> {
  const intervalMs = Math.max(5_000, Math.min(300_000, opts.intervalMs ?? 15_000));
  const log = opts.onLog ?? ((m: string) => console.log(m));
  const ownedWatchManager =
    opts.evoLabWatchManager || opts.once ? null : new EvoLabTournamentWatchManager();
  const ownedSitePolishManager = opts.sitePolishManager ? null : new SitePolishManager();
  const effectiveOpts: BridgeClientOptions = {
    ...opts,
    ...(opts.evoLabWatchManager
      ? { evoLabWatchManager: opts.evoLabWatchManager }
      : ownedWatchManager
        ? { evoLabWatchManager: ownedWatchManager }
        : {}),
    ...(opts.sitePolishManager
      ? { sitePolishManager: opts.sitePolishManager }
      : ownedSitePolishManager
        ? { sitePolishManager: ownedSitePolishManager }
        : {}),
    awaitSitePolishCompletion: opts.awaitSitePolishCompletion ?? Boolean(opts.once)
  };

  log(`[prodweld connect] Outbound PC Bridge started -> ${normalizeCloudOrigin(opts.cloudUrl)}`);
  try {
    do {
      try {
        const res = await runBridgeTick(effectiveOpts);
        if (res.commandsReceived > 0) {
          log(`[prodweld connect] Processed ${res.commandsExecuted}/${res.commandsReceived} command(s).`);
        }
      } catch (err) {
        log(`[prodweld connect] Tick error: ${err instanceof Error ? err.message : String(err)}`);
      }
      if (opts.once || opts.signal?.aborted) break;
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, intervalMs);
        opts.signal?.addEventListener(
          'abort',
          () => {
            clearTimeout(timer);
            resolve();
          },
          { once: true }
        );
      });
    } while (!opts.signal?.aborted);
  } finally {
    ownedWatchManager?.dispose();
    ownedSitePolishManager?.dispose();
  }
}
