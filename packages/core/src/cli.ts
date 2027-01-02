import fs from 'node:fs';
import path from 'node:path';
import {
  BRIDGE_SYNC_REPORT_SCHEMA_VERSION,
  extractFalsePositivesFromPayload,
  extractProposalsFromPayload,
  runBridgeKnowledgePass
} from './exchange/bridgeSync.js';
import { scrubOpSecAndPrivacyText } from './exchange/ingestGuard.js';
import { buildAndWriteDiscoveryFeed } from './exchange/discoveryFeed.js';
import { ingestFusionProposals } from './exchange/fusionProposals.js';
import { ingestGapProposals, promoteGap } from './exchange/gapQueue.js';
import {
  buildAndWriteReadyApprovalBatch,
  type ReadyApprovalIngestSummary,
  type ReadyApprovalSource
} from './exchange/readyApprovalBatch.js';
import {
  buildFpTriagePlan,
  verifyAndCloseFalsePositives
} from './loops/fpTriage.js';
import {
  buildGapPromotionBatchPlan,
  verifyAndCloseImplementedGaps
} from './loops/promoteBatch.js';
import { runReproPatchLoop, type CandidateFileEdit } from './loops/reproPatchLoop.js';
import { ingestFalsePositives, resolveFalsePositive } from './exchange/fpQueue.js';
import type { ExchangeFpStatus } from './exchange/schema.js';
import { renderScorecardHtml } from './report/htmlRenderer.js';
import { renderOutreachBundle } from './report/outreachRenderer.js';
import { renderHtmlToPdf } from './report/pdfRenderer.js';
import { renderCursorClaudeFixPlan } from './report/fixPlanRenderer.js';
import { renderRedTeamHuntPrompt } from './report/redTeamPromptRenderer.js';
import { applyWeldShieldPublicTransform } from './report/sanitization.js';
import { sendWebhookAlert } from './report/webhookNotifier.js';
import { clampMaxPages } from './runner/routeCrawler.js';
import { runCorpusHarvest } from './calibration/corpusHarvester.js';
import { runAudit } from './runner/runAudit.js';
import { runResearchSynthesisPipeline, type ResearchDiffSignal } from './loops/researchSynthesizer.js';
import { mineExternalRuleFeeds } from './calibration/ruleFeedMiner.js';
import {
  buildWebJsApiKevGapProposals,
  computeCisaKevDelta,
  fetchCisaKevCatalog,
  loadCisaKevSnapshot,
  saveCisaKevSnapshot
} from './feeds/cisaKevClient.js';
import { fetchArcBeaconSummary } from './feeds/cweTrendFeed.js';
import { saveArcBeaconSnapshot } from './loops/autonomousLoopSummary.js';
import { finalizeFixLoop, startFixLoop, stepFixLoop } from './loops/fixLoop.js';
import { runClientPack } from './loops/clientPack.js';
import { parseProspectList, runProspectBatch } from './loops/prospectBatch.js';
import { runWebCorpus } from './loops/webCorpusRunner.js';
import { runDriftWatch } from './loops/driftWatch.js';
import { scaffoldBlindSpotAuditor } from './loops/blindSpotScaffold.js';
import {
  indexCalibrationTimeline,
  regenerateCalibrationReport,
  runCalibrationReplay
} from './loops/livingLab.js';
import {
  mineAndEvaluateFusionProposalsFromDir,
  mineFusionProposalsFromDir
} from './calibration/fusionMiner.js';
import { loadOssWatchlist, mineOssBugPatterns } from './calibration/ossBugMiner.js';
import {
  buildCanarySnapshotFromReportsDir,
  buildCanarySnapshotFromShelfDir,
  evaluateCanaryDiff,
  loadCanarySnapshot,
  renderCanaryDiffText,
  saveCanarySnapshot
} from './calibration/canaryDiffGate.js';
import {
  loadRuleTrustLedger,
  renderRuleTrustReportText,
  type RuleTrustTier
} from './calibration/ruleTrustTiers.js';
import { runBridgeLoop } from './ui/cloudBridgeClient.js';
import { startDashboardServer } from './ui/dashboardServer.js';
import type { AuditScope, AuditTier } from './types.js';
import {
  dispatchPublicCommand,
  expandEqualsFlags,
  formatManifestBytes,
  getFlag,
  getRequiredFlagValue,
  hasFlag,
  hasHelpFlag,
  hasPublicModeFlag,
  loadCliRepoConfig,
  maybeEmitVerifiedBadge,
  parseConcurrencyFlag,
  parseCsvFlag,
  parseExchangeDirFlag,
  parseMaxPagesFlag,
  parseRoutesFlag,
  parseStorageStateFlag,
  printSummary
} from './cliPublicCore.js';

function printFullOpsUsage(): void {
  console.log(`ProdWeld CLI — Full Operator, CI, Lab & Exchange Command Reference

Core Developer Commands:
  --version, -v
  check:fast [repoPath] [--baseline [path]] [--update-baseline [path]] [--changed-files a,b] [--base-ref ref] [--git-history-limit N] [--verify-secrets] [--export-graph] [--strict-cve] [--trust-target-scripts] [--untrusted] [--exclude dir] [--out dir] [--public | --weldshield] [--sarif] [--pr-comment] [--json] [--format audit-exchange-v1] [--exchange-dir dir]
  check:push [repoPath] [--baseline [path]] [--update-baseline [path]] [--changed-files a,b] [--base-ref ref] [--git-history-limit N] [--verify-secrets] [--export-graph] [--strict-cve] [--trust-target-scripts] [--untrusted] [--exclude dir] [--out dir] [--online] [--semgrep] [--public | --weldshield] [--sarif] [--pr-comment] [--json] [--format audit-exchange-v1] [--exchange-dir dir]
  check:release [--repo path] [--url url | --dir staticDir] [--baseline [path]] [--update-baseline [path]] [--routes /,/pricing] [--crawl] [--max-pages N] [--concurrency N] [--browsers chromium,firefox,webkit] [--perf-budget] [--check-print] [--changed-files a,b] [--base-ref ref] [--git-history-limit N] [--verify-secrets] [--export-graph] [--strict-cve] [--bola] [--passive-only] [--trust-target-scripts] [--untrusted] [--exclude dir] [--out dir] [--storage-state path] [--online] [--semgrep] [--public | --weldshield] [--pdf] [--sarif] [--pr-comment] [--fix-plan] [--red-team] [--badge] [--badge-url url] [--webhook url] [--json] [--format audit-exchange-v1] [--exchange-dir dir]
  autofix <repoPath> [--dir staticDir] [--apply]
  mcp [--profile full|agent] [--allowed-root <path>]
  bench:verify [--file <path>] [--json]

Advanced Audit, Guardrails & Verification:
  audit [--repo path] [--tier fast|push|release] [--url url | --dir staticDir] [--baseline [path]] [--update-baseline [path]] [--routes /,/pricing] [--crawl] [--max-pages N] [--concurrency N] [--browsers chromium,firefox,webkit] [--perf-budget] [--check-print] [--exclude dir] [--storage-state path] [--online] [--semgrep] [--export-graph] [--strict-cve] [--bola] [--passive-only] [--trust-target-scripts] [--untrusted] [--public | --weldshield] [--json] [--format audit-exchange-v1] [--exchange-dir dir] [--out path]
  guard [--file <path> | --staged | --stdin-hook <claude|cursor>] [--phase pre-tool|post-edit|pre-commit] [--auto-heal] [--json] [--repo <path>]
  init-hooks --ide <claude|cursor|windsurf|antigravity|git> [--mcp-tool] [--write] [--repo <path>]
  suppress --bug-class <id> --reason "<why>" --owner "<team>" --expires <YYYY-MM-DD> [--file <relPath>] [--repo <path>]
  invariants:infer [--repo <path>] [--out <file>] [--write] [--json]
  invariants:check [--repo <path>] [--invariants <file>] [--strict-cve] [--json]
  patch:rollback --journal <journalId> [--repo <path>] [--force] [--json]
  verify:patch (--patch <file> | --pr <base>..<head>) [--repo <path>] [--repro <cmd> --trust-target-scripts] [--bug-class <id[,id2]>] [--record-exchange] [--fp-bug-class <id>] [--fp-reason "<why>"] [--exchange-dir <path>] [--json]
  keystone:simulate --target <fileOrNodeId[,target2]> [--repo <path>] [--recipe <id[,id2]>] [--strict-cve] [--json]
  canary --url <url> [--www-redirect] [--expect-corp /og-image.png,/verified-badge.svg] [--allowed-origins https://a.com] [--json]
  diff <before.json> <after.json> [--out dir] [--pdf] [--proof-card] [--public]
  --list-rules [--format json] [--exchange-dir dir]
  taxonomy:report [--format json]
  init-client-kit <targetRepoPath>

Exchange, Feedback & Autonomous Evolution:
  ingest-gaps --from <path-to-gaps.json> [--exchange-dir dir]
  bridge:sync [--from <dir-or-file>]... [--exchange-dir dir] [--strict] [--json]
  approvals:prepare [--exchange-dir dir] [--hub slug] [--source evo-match|evo-batch|evo-night-shift|manual-refresh] [--runs N] [--json]
  promote-gap <gapId> [--exchange-dir dir] [--bug-class <id>] [--auditor-id <id>]
  promote:batch --plan [--include-in-lane] [--scaffold] [--exchange-dir dir] [--out dir]
  promote:batch --verify-close [--precision-gate] [--gap-ids id1,id2] [--exchange-dir dir]
  fp:record --auditor <id> --bug-class <id> --severity <P0|P1|P2> --reason "<why>" [--file <relPath>] [--snippet "<codeSnippet>"] [--exchange-dir dir]
  fp:ingest --from <path-to-fps.json> [--exchange-dir dir]
  report-fp --from <path-to-fps.json> [--exchange-dir dir]
  resolve-fp <fpId> [--status resolved|confirmed-fix|wont-fix] [--exchange-dir dir]
  fp:triage [--exchange-dir <dir>] [--reports-dir <dir>] [--messy-benchmark <file>] [--out <dir>]
  fp:plan [--exchange-dir <dir>] [--reports-dir <dir>] [--messy-benchmark <file>] [--out <dir>]
  fp:verify-close [--ids <id1,id2>] [--exchange-dir <dir>]
  fusion:mine --in <reportsDir> [--controls-dir <dir>] [--min-count N] [--evaluate] [--ingest] [--exchange-dir <dir>]
  discovery:classify [--exchange-dir <dir>] [--corpus-summary <path>] [--sync-calibration]
  research:synthesize --signals <signals.json> [--out <dir>] [--write]
  feed:mine [--online] [--kev-state <file>] [--ingest] [--exchange-dir <dir>]
  blindspot:add --id <kebab> --scope repo|url --tier fast|push|release --bug-class <kebab> --title "<title>" [--dry-run]

Operator Loops, Cloud Bridge & Local Console:
  connect --url <https://app.prodweld.com> [--interval <ms>] [--once]   (reads PRODWELD_BRIDGE_TOKEN env var)
  client:pack --client "<Name>" [--package "<Pkg>"] [--repo path] [--url url | --dir staticDir] [--routes /,/pricing] [--crawl] [--max-pages N] [--concurrency N] [--online] [--semgrep] [--storage-state path] [--badge-url url] [--no-pdf] [--out dir]
  loop:start [--repo path] [--url url | --dir staticDir] [--routes /,/pricing] [--concurrency N] [--out dir]
  loop:step [--out dir]
  loop:finalize [--out dir] [--no-pdf]
  loop:patch --workspace <dir> --edits <edits.json> [--bug-class <id>] [--max-lines N] [--max-files N]
  prospect <url> [--client Name] [--repo path] [--routes /,/pricing] [--crawl] [--max-pages N] [--concurrency N] [--out dir] [--storage-state path] [--online] [--public | --weldshield] [--fix-plan] [--red-team] [--badge] [--badge-url url]
  prospect:batch <listFile> [--out dir] [--crawl] [--max-pages N] [--concurrency N] [--passive-only] [--online] [--enforce-public-guard] [--public | --weldshield] [--no-pdf]
  web:corpus [--corpus core|pool|all|path] [--bucket name] [--lane all|passive-polite|active-authorized] [--include-local-docker] [--local-docker-ids id1,id2] [--rotate-slice N] [--offset N] [--max-sites N] [--concurrency N] [--host-delay-ms N] [--url-timeout-ms N] [--out dir] [--exchange-dir dir] [--fresh] [--no-triage] [--ingest] [--verify-urls] [--online]
  watch [--url url | --dir staticDir] [--routes /,/pricing] [--state file] [--out dir] [--webhook url]
  lab:index --repo <path> [--deploys <json>] [--target-id <id>] [--max-commits N] --out <timeline.json>
  lab:replay --timeline <timeline.json> [--repo <path>] [--max-pairs 25] [--anchors 8] [--concurrency 2] [--cache dir] [--out dir]
  lab:report --in <runDir> [--out dir]
  lab:mine [--watchlist <path>] [--online] [--ingest] [--exchange-dir <dir>] [--out <dir>]
  corpus-harvest [--max-repos N] [--max-urls N] [--tier fast|push|release] [--online] [--cached] [--ingest] [--exchange-dir <dir>] [--out <dir>]
  trust:report [--exchange-dir <dir>] [--reports-dir <dir>]... [--messy-benchmark <file>] [--external-benchmark <file>] [--tier proven|probation|watchlist] [--recent-fp-days N] [--recent-fp-min-seen N] [--json]
  canary:diff [--baseline <file>] [--current <file>] [--reports-dir <dir>] [--shelf-dir <dir>] [--snapshot-out <file>] [--max-spike-pct N] [--tier fast|push|release] [--json]
  ui [--port 4310 | --prefer-port 4310] [--companion-origin https://host] [--exchange-dir dir] [--data-dir path] [--workspace-root path] [--block-private-targets] [--ui-dir path]
`);
}

async function main(): Promise<void> {
  const rawArgs = process.argv.slice(2);
  const handledPublic = await dispatchPublicCommand(rawArgs, {
    onHelpAll: printFullOpsUsage
  });
  if (handledPublic) {
    return;
  }

  const [command, ...rest] = rawArgs;

  if (hasHelpFlag(rest) || command === 'help') {
    printFullOpsUsage();
    return;
  }

  if (command === 'ingest-gaps') {
    const ingestArgs = expandEqualsFlags(rest);
    if (!hasFlag(ingestArgs, '--from')) {
      throw new Error('Usage: prodweld ingest-gaps --from <path-to-gaps.json> [--exchange-dir <dir>]');
    }
    const fromPath = path.resolve(getRequiredFlagValue(ingestArgs, '--from'));
    const exchangeDir = parseExchangeDirFlag(ingestArgs);

    if (!fs.existsSync(fromPath) || !fs.statSync(fromPath).isFile()) {
      throw new Error(`Gap proposals file not found: ${fromPath}`);
    }
    let parsed: unknown;
    try {
      const raw = fs.readFileSync(fromPath, 'utf8');
      parsed = JSON.parse(raw);
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new Error(`Failed to parse gap proposals JSON at "${fromPath}": ${detail}`);
    }

    const proposals = extractProposalsFromPayload(parsed, fromPath);

    const res = await ingestGapProposals({
      proposals,
      ...(exchangeDir ? { exchangeDir } : {})
    });

    for (const warning of res.warnings) {
      console.warn(warning);
    }
    console.log(`Ingested ${res.totalReceived} gap proposal(s) into ${res.exchangeDir}:`);
    console.log(
      `  New: ${res.ingestedNew} | Merged: ${res.mergedExisting} | Aliased to catalog: ${res.aliasedToCatalog} | Closed (unchanged): ${res.ignoredAlreadyClosed} | Skipped: ${res.skippedCount}`
    );
    console.log(`  Inbox: ${res.inboxPath}`);
    console.log(`  Backlog: ${res.backlogPath}`);
    return;
  }

  if (command === 'promote:batch') {
    const batchArgs = expandEqualsFlags(rest);
    const exchangeDir = parseExchangeDirFlag(batchArgs);
    const wantScaffold = hasFlag(batchArgs, '--scaffold');
    const wantPlan = hasFlag(batchArgs, '--plan') || wantScaffold;
    const wantVerifyClose = hasFlag(batchArgs, '--verify-close');
    if (wantPlan === wantVerifyClose) {
      throw new Error(
        'Usage: prodweld promote:batch --plan [--include-in-lane] [--scaffold] [--exchange-dir <dir>] [--out <dir>] | prodweld promote:batch --verify-close [--precision-gate] [--gap-ids id1,id2] [--exchange-dir <dir>]'
      );
    }

    if (wantPlan) {
      const includeInLane = hasFlag(batchArgs, '--include-in-lane');
      const outDir = getFlag(batchArgs, '--out');
      const plan = await buildGapPromotionBatchPlan({
        ...(exchangeDir ? { exchangeDir } : {}),
        ...(outDir ? { outDir: path.resolve(outDir) } : {}),
        includeInLane,
        scaffold: wantScaffold,
        writeFiles: true
      });
      if (plan.eligibleCount === 0) {
        console.log(
          `WeldRatchet Batch Promotion Plan: 0 eligible gaps (${plan.totalOpenGaps} open, ${plan.outOfLaneCount} out-of-lane).`
        );
      } else {
        console.log(
          `\n=== WeldRatchet Batch Promotion Plan (${plan.eligibleCount} eligible / ${plan.totalOpenGaps} open) ===`
        );
        console.log(`Branch: ${plan.recommendedBranch}`);
        console.log(`Next Ledger IDs: ${plan.nextAutoId} | ${plan.nextBlindSpotId}`);
        for (const group of plan.groups) {
          const label =
            group.mode === 'upgrade'
              ? `${group.targetProprietaryName ?? 'Existing Auditor'} (${group.targetAuditorId ?? 'catalog'})`
              : 'New Auditor Candidate';
          console.log(`  - ${label}: ${group.gaps.length} gap(s)`);
        }
        if (plan.scaffolds && plan.scaffolds.length > 0) {
          console.log(`Scaffolds generated: ${plan.scaffolds.length}`);
          for (const sc of plan.scaffolds) {
            console.log(`  * [${sc.targetAuditorId}] ${sc.bugClass}${sc.ruleSnippetPath ? ` -> ${sc.ruleSnippetPath}` : ''}`);
          }
        }
        if (plan.planJsonPath) console.log(`JSON: ${plan.planJsonPath}`);
        if (plan.planMarkdownPath) console.log(`Plan: ${plan.planMarkdownPath}`);
        console.log('');
      }
      return;
    }

    const gapIds = parseCsvFlag(getFlag(batchArgs, '--gap-ids'));
    const precisionGate = hasFlag(batchArgs, '--precision-gate');
    const verifyRes = await verifyAndCloseImplementedGaps({
      ...(exchangeDir ? { exchangeDir } : {}),
      ...(gapIds ? { gapIds } : {}),
      precisionGate
    });
    console.log(`\n=== WeldRatchet Verified Closure ===`);
    console.log(verifyRes.summary);
    for (const item of verifyRes.closed) {
      console.log(
        `  [VERIFIED] ${item.gapId} -> ${item.implementedBugClass}${item.implementedByAuditorId ? ` (${item.implementedByAuditorId})` : ''}${item.alreadyImplemented ? ' [already implemented]' : ''}`
      );
    }
    for (const missing of verifyRes.unverified) {
      console.error(`  [MISSING] ${missing.gapId}: ${missing.reason}`);
    }
    console.log('');
    if (!verifyRes.ok) {
      process.exitCode = 1;
    }
    return;
  }

  if (command === 'promote-gap') {
    const promoteArgs = expandEqualsFlags(rest);
    const exchangeDir = parseExchangeDirFlag(promoteArgs);
    const implementedBugClass = hasFlag(promoteArgs, '--bug-class')
      ? getRequiredFlagValue(promoteArgs, '--bug-class')
      : undefined;
    const implementedByAuditorId = hasFlag(promoteArgs, '--auditor-id')
      ? getRequiredFlagValue(promoteArgs, '--auditor-id')
      : undefined;
    let gapId: string | undefined;
    for (let i = 0; i < promoteArgs.length; i += 1) {
      const arg = promoteArgs[i]!;
      if (arg === '--exchange-dir' || arg === '--bug-class' || arg === '--auditor-id') {
        i += 1;
        continue;
      }
      if (arg.startsWith('--')) {
        throw new Error(
          `Unsupported flag "${arg}" for promote-gap. Usage: prodweld promote-gap <gapId> [--exchange-dir <dir>] [--bug-class <id>] [--auditor-id <id>]`
        );
      }
      if (gapId !== undefined) {
        throw new Error(
          `Unexpected extra positional argument "${arg}" for promote-gap. Usage: prodweld promote-gap <gapId> [--exchange-dir <dir>] [--bug-class <id>] [--auditor-id <id>]`
        );
      }
      gapId = arg.trim();
    }
    if (!gapId) {
      throw new Error('Usage: prodweld promote-gap <gapId> [--exchange-dir <dir>] [--bug-class <id>] [--auditor-id <id>]');
    }
    const res = await promoteGap({
      gapId,
      ...(exchangeDir ? { exchangeDir } : {}),
      ...(implementedBugClass ? { implementedBugClass } : {}),
      ...(implementedByAuditorId ? { implementedByAuditorId } : {})
    });
    console.log(
      res.alreadyImplemented
        ? `Gap "${res.gap.gapId}" is already marked as implemented in ${res.inboxPath}.`
        : `Promoted gap "${res.gap.gapId}" to status="implemented" (${res.gap.implementedBugClass ?? res.gap.suggestedRuleId}${res.gap.implementedByAuditorId ? ` via ${res.gap.implementedByAuditorId}` : ''}) in ${res.inboxPath} (synced ${res.backlogPath}).`
    );
    return;
  }

  if (command === 'bridge:sync') {
    const syncArgs = expandEqualsFlags(rest);
    const wantJson = hasFlag(syncArgs, '--json');
    const strict = hasFlag(syncArgs, '--strict');
    let exchangeDir: string | undefined;
    try {
      exchangeDir = parseExchangeDirFlag(syncArgs);
      const sources: string[] = [];
      for (let i = 0; i < syncArgs.length; i += 1) {
        if (syncArgs[i] === '--from') {
          const next = syncArgs[i + 1];
          if (!next || next.startsWith('--')) {
            throw new Error(
              'Usage: prodweld bridge:sync [--from <dir-or-file>]... [--exchange-dir <dir>] [--strict] [--json]'
            );
          }
          sources.push(path.resolve(next));
          i += 1;
        }
      }
      const res = await runBridgeKnowledgePass({
        ...(exchangeDir ? { exchangeDir } : {}),
        ...(sources.length > 0 ? { sources } : {}),
        ...(strict ? { strict: true } : {}),
        repoRoot: process.cwd()
      });
      if (wantJson) {
        console.log(JSON.stringify(res, null, 2));
      } else {
        for (const warning of res.warnings) {
          console.warn(warning);
        }
        console.log(`Bridge Knowledge Pass (${res.status}) in ${res.durationMs}ms:`);
        for (const line of res.outputLines) {
          console.log(`  ${line}`);
        }
      }
      if (!res.ok || res.exitCode !== 0) {
        process.exitCode = res.exitCode || 1;
      }
      return;
    } catch (err) {
      const message = scrubOpSecAndPrivacyText(err instanceof Error ? err.message : String(err));
      if (wantJson) {
        console.log(
          JSON.stringify(
            {
              schemaVersion: BRIDGE_SYNC_REPORT_SCHEMA_VERSION,
              ok: false,
              exitCode: 1,
              status: 'FAILED',
              ranAt: new Date().toISOString(),
              durationMs: 1,
              exchangeDir: exchangeDir ? path.resolve(exchangeDir) : path.resolve(process.cwd(), 'audit-exchange'),
              sourcesScanned: [],
              ingestedNew: 0,
              duplicatesSkipped: 0,
              unchangedFilesSkipped: 0,
              rejectedInvalid: 0,
              quarantined: 0,
              fileErrors: [
                {
                  file: 'bridge-sync',
                  kind: 'ledger',
                  code: /Corrupted .* ledger/i.test(message) ? 'CORRUPT_LEDGER' : 'INTEGRITY_ERROR',
                  message
                }
              ],
              warnings: [`[BridgeSync ERROR] ${message}`],
              outputLines: [`Bridge Knowledge Pass failed: ${message}`]
            },
            null,
            2
          )
        );
        process.exitCode = 1;
        return;
      }
      throw err;
    }
  }

  if (command === 'approvals:prepare') {
    const prepArgs = expandEqualsFlags(rest);
    const exchangeDir = parseExchangeDirFlag(prepArgs);
    const wantJson = hasFlag(prepArgs, '--json');
    const hubSlug = getFlag(prepArgs, '--hub')?.trim() || undefined;
    const rawSource = getFlag(prepArgs, '--source')?.trim();
    const allowedSources: readonly ReadyApprovalSource[] = [
      'evo-match',
      'evo-batch',
      'evo-night-shift',
      'manual-refresh'
    ];
    const source: ReadyApprovalSource =
      rawSource && (allowedSources as readonly string[]).includes(rawSource)
        ? (rawSource as ReadyApprovalSource)
        : 'manual-refresh';
    const parseNonNeg = (flag: string): number | undefined => {
      const raw = getFlag(prepArgs, flag)?.trim();
      if (raw === undefined || !/^\d+$/.test(raw)) return undefined;
      const n = Number(raw);
      return Number.isSafeInteger(n) && n >= 0 ? n : undefined;
    };
    const runsCompleted = Math.max(1, parseNonNeg('--runs') ?? 1);
    const gapsNew = parseNonNeg('--gaps-new');
    const gapsMerged = parseNonNeg('--gaps-merged');
    const fpsNew = parseNonNeg('--fps-new');
    const weldbenchNew = parseNonNeg('--weldbench-new');
    const hasIngestSummary =
      gapsNew !== undefined ||
      gapsMerged !== undefined ||
      fpsNew !== undefined ||
      weldbenchNew !== undefined;
    const ingestSummary: ReadyApprovalIngestSummary | undefined = hasIngestSummary
      ? {
          gapsNew: gapsNew ?? 0,
          gapsMerged: gapsMerged ?? 0,
          fpsNew: fpsNew ?? 0,
          weldbenchNew: weldbenchNew ?? 0
        }
      : undefined;

    const { batch, batchPath } = await buildAndWriteReadyApprovalBatch({
      ...(exchangeDir ? { exchangeDir } : {}),
      ...(hubSlug ? { hubSlug } : {}),
      source,
      runsCompleted,
      ...(ingestSummary ? { ingestSummary } : {})
    });

    if (wantJson) {
      console.log(JSON.stringify({ ok: true, batchPath, batch }, null, 2));
      return;
    }
    for (const line of batch.summaryLines) {
      console.log(line);
    }
    console.log(`Saved: ${batchPath}`);
    return;
  }

  if (command === 'report-fp' || command === 'fp:ingest') {
    const fpArgs = expandEqualsFlags(rest);
    if (!hasFlag(fpArgs, '--from')) {
      throw new Error('Usage: prodweld report-fp --from <path-to-fps.json> [--exchange-dir <dir>]');
    }
    const fromPath = path.resolve(getRequiredFlagValue(fpArgs, '--from'));
    const exchangeDir = parseExchangeDirFlag(fpArgs);

    if (!fs.existsSync(fromPath) || !fs.statSync(fromPath).isFile()) {
      throw new Error(`False-positive proposals file not found: ${fromPath}`);
    }
    let parsed: unknown;
    try {
      const raw = fs.readFileSync(fromPath, 'utf8');
      parsed = JSON.parse(raw);
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new Error(`Failed to parse false-positive proposals JSON at "${fromPath}": ${detail}`);
    }

    const proposals = extractFalsePositivesFromPayload(parsed, fromPath);

    const res = ingestFalsePositives({
      proposals,
      ...(exchangeDir ? { exchangeDir } : {})
    });

    for (const warning of res.warnings) {
      console.warn(warning);
    }
    console.log(`Reported ${res.totalReceived} false-positive proposal(s) into ${res.exchangeDir}:`);
    console.log(
      `  New: ${res.ingestedNew} | Merged: ${res.mergedExisting} | Closed (unchanged): ${res.ignoredAlreadyClosed} | Skipped: ${res.skippedCount}`
    );
    console.log(`  Inbox: ${res.inboxPath}`);
    console.log(`  Backlog: ${res.backlogPath}`);
    return;
  }

  if (command === 'resolve-fp') {
    const resolveArgs = expandEqualsFlags(rest);
    const exchangeDir = parseExchangeDirFlag(resolveArgs);
    const statusRaw = hasFlag(resolveArgs, '--status')
      ? getRequiredFlagValue(resolveArgs, '--status')
      : 'resolved';
    if (
      statusRaw !== 'resolved' &&
      statusRaw !== 'confirmed-fix' &&
      statusRaw !== 'wont-fix'
    ) {
      throw new Error(
        `Invalid --status "${statusRaw}" for resolve-fp. Allowed: resolved, confirmed-fix, wont-fix.`
      );
    }
    let fpId: string | undefined;
    for (let i = 0; i < resolveArgs.length; i += 1) {
      const arg = resolveArgs[i]!;
      if (arg === '--exchange-dir' || arg === '--status') {
        i += 1;
        continue;
      }
      if (arg.startsWith('--')) {
        throw new Error(
          `Unsupported flag "${arg}" for resolve-fp. Usage: prodweld resolve-fp <fpId> [--status resolved|confirmed-fix|wont-fix] [--exchange-dir <dir>]`
        );
      }
      if (fpId !== undefined) {
        throw new Error(
          `Unexpected extra positional argument "${arg}" for resolve-fp. Usage: prodweld resolve-fp <fpId> [--status resolved|confirmed-fix|wont-fix] [--exchange-dir <dir>]`
        );
      }
      fpId = arg.trim();
    }
    if (!fpId) {
      throw new Error(
        'Usage: prodweld resolve-fp <fpId> [--status resolved|confirmed-fix|wont-fix] [--exchange-dir <dir>]'
      );
    }
    const res = resolveFalsePositive({
      fpId,
      status: statusRaw as ExchangeFpStatus,
      ...(exchangeDir ? { exchangeDir } : {})
    });
    console.log(
      `Updated false-positive "${res.fp.fpId}" to status="${res.fp.status}" in ${res.inboxPath} (synced ${res.backlogPath}).`
    );
    return;
  }

  if (command === 'loop:start') {
    const repoPath = getFlag(rest, '--repo') ?? '.';
    const cfg = await loadCliRepoConfig(repoPath, rest, 'release');
    const outDir = path.resolve(getFlag(rest, '--out') ?? path.join('out', 'fix-loop'));
    const res = await startFixLoop({
      repoPath,
      staticDir: getFlag(rest, '--dir'),
      url: getFlag(rest, '--url'),
      routes: parseRoutesFlag(getFlag(rest, '--routes')),
      concurrency: parseConcurrencyFlag(getFlag(rest, '--concurrency')),
      outDir,
      ignoreDirs: cfg.ignoreDirs,
      ignoreFiles: cfg.ignoreFiles
    });
    console.log(`\n=== ProdWeld Loop: ${res.status} ===`);
    console.log(`Baseline Score: ${res.baseline.summary.score}/100 (${res.baseline.summary.grade}) | P0: ${res.baseline.summary.p0Count} | P1: ${res.baseline.summary.p1Count}`);
    console.log(`Failing Auditors Tracked: ${res.state.failingAuditorIds.join(', ') || 'none'}`);
    console.log(`State: ${path.join(res.outDir, 'loop-state.json')}\n`);
    return;
  }

  if (command === 'loop:step') {
    const outDir = path.resolve(getFlag(rest, '--out') ?? path.join('out', 'fix-loop'));
    const res = await stepFixLoop(outDir);
    console.log(`\n=== ProdWeld Loop Step: ${res.status} (releaseSigned=${String(res.releaseSigned)}) ===`);
    if (res.staleWarning) console.log(`WARNING: ${res.staleWarning}`);
    console.log(`Changed Files: ${res.changedFiles.length} | Global Blast: ${res.globalBlastTriggered ? `YES (${res.blastReason ?? ''})` : 'no'}`);
    console.log(`Replayed Auditors: ${res.auditorsReplayed.join(', ')}`);
    console.log(`Resolved: ${res.resolvedCount} | Remaining: ${res.remainingCount} | New Regressions: ${res.newRegressions.length}`);
    if (res.status === 'LOOP_CONVERGED_PENDING_FULL_GATE') {
      console.log('Next step: run "prodweld loop:finalize" for the mandatory un-skipped RELEASE_VERIFIED gate!\n');
    } else {
      console.log('');
      process.exitCode = 1;
    }
    return;
  }

  if (command === 'loop:finalize') {
    const outDir = path.resolve(getFlag(rest, '--out') ?? path.join('out', 'fix-loop'));
    const res = await finalizeFixLoop(outDir, { renderPdf: !rest.includes('--no-pdf') });
    console.log(`\n=== ProdWeld Final Gate: ${res.status} (releaseSigned=${String(res.releaseSigned)}) ===`);
    console.log(`Score: ${res.scoreBefore} -> ${res.scoreAfter} | Verdict: ${res.diffVerdict} | Resolved: ${res.resolvedCount} | Regressions: ${res.newRegressionsCount}`);
    console.log(`Artifacts: ${res.outDir}\n`);
    if (!res.releaseSigned) process.exitCode = 1;
    return;
  }

  if (command === 'prospect') {
    const targetUrl = rest[0];
    if (!targetUrl || targetUrl.startsWith('--')) {
      throw new Error('Usage: prodweld prospect <url> [--client Name] [--repo path] [--routes /,/pricing] [--crawl] [--max-pages N] [--concurrency N] [--out dir] [--storage-state path] [--online] [--public | --weldshield] [--fix-plan] [--red-team]');
    }
    const clientName = getFlag(rest, '--client') ?? 'there';
    const hostSlug = new URL(targetUrl).hostname.replace(/[^a-z0-9-]+/gi, '-').toLowerCase();
    const outDir = path.resolve(getFlag(rest, '--out') ?? path.join('out', `prospect-${hostSlug}`));
    const repoPath = getFlag(rest, '--repo');
    const online = hasFlag(rest, '--online');
    const crawl = hasFlag(rest, '--crawl');
    const cliMaxPages = parseMaxPagesFlag(rest);
    const publicMode = hasPublicModeFlag(rest);
    const wantRedTeam = hasFlag(rest, '--red-team');
    const cliStorageStatePath = parseStorageStateFlag(rest);
    const cfg = repoPath ? await loadCliRepoConfig(repoPath, rest, 'release') : undefined;
    const effectiveCrawl = crawl || Boolean(cfg?.crawl);
    const cfgMaxPages = cfg?.maxPages !== undefined ? clampMaxPages(cfg.maxPages) : undefined;
    const maxPages = cliMaxPages ?? cfgMaxPages;
    const cfgStorageStatePath =
      repoPath && cfg?.storageStatePath !== undefined
        ? cfg.storageStatePath.trim().length > 0
          ? path.resolve(path.resolve(repoPath), cfg.storageStatePath)
          : cfg.storageStatePath
        : undefined;
    const storageStatePath = cliStorageStatePath ?? cfgStorageStatePath;

    const report = await runAudit({
      label: new URL(targetUrl).hostname,
      brand: getFlag(rest, '--brand') ?? cfg?.brand ?? 'ProdWeld',
      tier: 'release',
      url: targetUrl,
      routes: parseRoutesFlag(getFlag(rest, '--routes')),
      ...(effectiveCrawl ? { crawl: true } : {}),
      ...(maxPages !== undefined ? { maxPages } : {}),
      concurrency: parseConcurrencyFlag(getFlag(rest, '--concurrency')),
      ...(online ? { online: true } : {}),
      ...(storageStatePath !== undefined ? { storageStatePath } : {}),
      ...(repoPath && cfg?.smokeFlows !== undefined ? { smokeFlows: cfg.smokeFlows } : {}),
      ...(repoPath ? { repoPath } : {}),
      outDir
    });

    const outputReport = publicMode ? applyWeldShieldPublicTransform(report) : report;

    fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(path.join(outDir, 'scorecard.json'), JSON.stringify(outputReport, null, 2), 'utf8');
    const html = renderScorecardHtml(outputReport, publicMode ? { publicMode: true } : undefined);
    fs.writeFileSync(path.join(outDir, 'scorecard.html'), html, 'utf8');
    await renderHtmlToPdf(html, path.join(outDir, 'scorecard.pdf'));
    const outreach = renderOutreachBundle(outputReport, clientName);
    fs.writeFileSync(path.join(outDir, 'outreach-bundle.md'), outreach, 'utf8');
    if (rest.includes('--fix-plan')) {
      fs.writeFileSync(path.join(outDir, 'CURSOR_CLAUDE_FIX_PLAN.md'), renderCursorClaudeFixPlan(outputReport), 'utf8');
    }
    if (wantRedTeam) {
      fs.writeFileSync(path.join(outDir, 'RED_TEAM_HUNT.md'), renderRedTeamHuntPrompt(outputReport), 'utf8');
    }
    if (hasFlag(rest, '--badge')) {
      maybeEmitVerifiedBadge(outputReport, outDir, getFlag(rest, '--badge-url'), clientName !== 'there' ? clientName : outputReport.target.label);
    }

    printSummary(outputReport, outDir);
    console.log(`Generated PDF: ${path.join(outDir, 'scorecard.pdf')}`);
    console.log(`Generated Outreach Bundle: ${path.join(outDir, 'outreach-bundle.md')}`);
    return;
  }

  if (command === 'client:pack') {
    const clientName = getFlag(rest, '--client');
    if (!clientName || !clientName.trim() || clientName.trim().startsWith('--')) {
      throw new Error('Usage: prodweld client:pack --client "<Name>" [--package "<Pkg>"] [--repo path] [--url url | --dir staticDir] [--routes /,/pricing] [--crawl] [--max-pages N] [--concurrency N] [--online] [--semgrep] [--storage-state path] [--badge-url url] [--no-pdf] [--out dir]');
    }
    const repoPath = getFlag(rest, '--repo');
    const url = getFlag(rest, '--url');
    const staticDir = getFlag(rest, '--dir');
    const cfg = repoPath ? await loadCliRepoConfig(repoPath, rest, 'release') : undefined;
    const cliMaxPages = parseMaxPagesFlag(rest);
    const cfgMaxPages = cfg?.maxPages !== undefined ? clampMaxPages(cfg.maxPages) : undefined;
    const maxPages = cliMaxPages ?? cfgMaxPages;
    const cliStorageStatePath = parseStorageStateFlag(rest);
    const cfgStorageStatePath =
      repoPath && cfg?.storageStatePath !== undefined
        ? cfg.storageStatePath.trim().length > 0
          ? path.resolve(path.resolve(repoPath), cfg.storageStatePath)
          : cfg.storageStatePath
        : undefined;

    const res = await runClientPack({
      clientName,
      packageName: getFlag(rest, '--package'),
      repoPath,
      url,
      staticDir,
      routes: parseRoutesFlag(getFlag(rest, '--routes')),
      ...(hasFlag(rest, '--crawl') || Boolean(cfg?.crawl) ? { crawl: true } : {}),
      ...(maxPages !== undefined ? { maxPages } : {}),
      concurrency: parseConcurrencyFlag(getFlag(rest, '--concurrency')),
      online: hasFlag(rest, '--online') || Boolean(cfg?.online),
      semgrep: hasFlag(rest, '--semgrep') || Boolean(cfg?.semgrep),
      ...((cliStorageStatePath ?? cfgStorageStatePath) !== undefined
        ? { storageStatePath: cliStorageStatePath ?? cfgStorageStatePath }
        : {}),
      ...(cfg?.smokeFlows !== undefined ? { smokeFlows: cfg.smokeFlows } : {}),
      ...(cfg?.ignoreDirs ? { ignoreDirs: cfg.ignoreDirs } : {}),
      ...(cfg?.ignoreFiles ? { ignoreFiles: cfg.ignoreFiles } : {}),
      badgeUrl: getFlag(rest, '--badge-url'),
      brand: getFlag(rest, '--brand') ?? cfg?.brand ?? 'ProdWeld',
      outDir: getFlag(rest, '--out'),
      renderPdf: !hasFlag(rest, '--no-pdf')
    });

    console.log(`\n=== ProdWeld Client Pack: ${res.clientName} ===`);
    console.log(`Score: ${res.score}/100 (Grade ${res.grade})  Status: ${res.status}  P0: ${res.p0Count} | P1: ${res.p1Count} | P2: ${res.p2Count}`);
    console.log(`Badge: ${res.badgeIncluded ? 'INCLUDED (verified-badge.svg, badge-embed.md)' : `OMITTED — ${res.badgeReason ?? 'Below 95-100/100 PASS threshold'}`}`);
    console.log(`WeldShield: ${res.weldShieldVerified ? 'PASS (0 leaks)' : 'FAILED'}`);
    console.log(`Output: ${res.outDir}`);
    for (const file of res.files) {
      console.log(`  - ${file.fileName} (${formatManifestBytes(file.bytes)})`);
    }
    console.log('');
    return;
  }

  if (command === 'prospect:batch') {
    const batchArgs = expandEqualsFlags(rest);
    const listFile = batchArgs[0];
    if (!listFile || listFile.startsWith('--')) {
      throw new Error('Usage: prodweld prospect:batch <listFile> [--out dir] [--crawl] [--max-pages N] [--concurrency N] [--passive-only] [--online] [--enforce-public-guard] [--public | --weldshield] [--no-pdf]');
    }
    const content = fs.readFileSync(path.resolve(listFile), 'utf8');
    const entries = parseProspectList(content);
    if (entries.length === 0) {
      throw new Error(`No prospect URLs found in "${listFile}".`);
    }
    const crawl = hasFlag(batchArgs, '--crawl');
    const maxPages = parseMaxPagesFlag(batchArgs);
    const publicMode = hasPublicModeFlag(batchArgs);
    const passiveOnly = hasFlag(batchArgs, '--passive-only');
    const online = hasFlag(batchArgs, '--online');
    const enforcePublicGuard = hasFlag(batchArgs, '--enforce-public-guard');
    const outDir = path.resolve(getFlag(batchArgs, '--out') ?? path.join('out', 'prospect-batch'));
    const res = await runProspectBatch({
      entries,
      outDir,
      concurrency: parseConcurrencyFlag(getFlag(batchArgs, '--concurrency')),
      renderPdf: !batchArgs.includes('--no-pdf'),
      ...(crawl ? { crawl: true } : {}),
      ...(maxPages !== undefined ? { maxPages } : {}),
      ...(publicMode ? { publicMode: true } : {}),
      ...(passiveOnly ? { passiveOnly: true } : {}),
      ...(online ? { online: true } : {}),
      ...(enforcePublicGuard ? { enforcePublicGuard: true } : {})
    });
    console.log(`\n=== ProdWeld Prospect Triage Board (${res.total} audited) ===`);
    for (const r of res.rows) {
      console.log(`  #${r.rank} [Urgency ${r.urgencyScore}] ${r.clientName} (${r.url}) -> ${r.score}/100 (${r.grade}) | ${r.p0Count} P0 / ${r.p1Count} P1 | ${r.topFinding}`);
    }
    console.log(`Board: ${res.boardMarkdownPath}\n`);
    return;
  }

  if (command === 'watch') {
    const url = getFlag(rest, '--url');
    const staticDir = getFlag(rest, '--dir');
    if (!url && !staticDir) {
      throw new Error('Usage: prodweld watch [--url url | --dir staticDir] [--routes /,/pricing] [--state file] [--out dir]');
    }
    const outDir = path.resolve(getFlag(rest, '--out') ?? path.join('out', 'watch'));
    const statePath = path.resolve(getFlag(rest, '--state') ?? path.join(outDir, 'watch-state.json'));
    const res = await runDriftWatch({
      url,
      staticDir,
      routes: parseRoutesFlag(getFlag(rest, '--routes')),
      concurrency: parseConcurrencyFlag(getFlag(rest, '--concurrency')),
      statePath,
      outDir
    });
    console.log(`\n=== ProdWeld Watch: ${res.status} (Checks in history: ${res.historyCount}) ===`);
    console.log(`Score: ${res.currentReport.summary.score}/100 (${res.currentReport.summary.grade}) | P0: ${res.currentReport.summary.p0Count} | P1: ${res.currentReport.summary.p1Count}`);
    const watchWebhook = getFlag(rest, '--webhook');
    if (watchWebhook && res.status === 'DRIFT_DETECTED') {
      const hookRes = await sendWebhookAlert(watchWebhook, res.currentReport, res.diff);
      console.log(`Webhook alert (${hookRes.kind}): HTTP ${hookRes.status}`);
    }
    if (res.alertPath) {
      console.log(`DRIFT ALERT written: ${res.alertPath}\n`);
      process.exitCode = 2;
    } else {
      console.log(`State updated: ${res.statePath}\n`);
    }
    return;
  }

  if (command === 'blindspot:add') {
    const id = getFlag(rest, '--id');
    const scope = getFlag(rest, '--scope') as AuditScope | undefined;
    const tier = getFlag(rest, '--tier') as AuditTier | undefined;
    const bugClass = getFlag(rest, '--bug-class');
    const title = getFlag(rest, '--title');
    if (!id || !scope || !tier || !bugClass || !title) {
      throw new Error('Usage: prodweld blindspot:add --id <kebab> --scope repo|url --tier fast|push|release --bug-class <kebab> --title "<title>" [--dry-run]');
    }
    const res = scaffoldBlindSpotAuditor({
      rootDir: getFlag(rest, '--root') ?? process.cwd(),
      id,
      scope,
      tier,
      bugClass,
      title,
      description: getFlag(rest, '--description'),
      dryRun: rest.includes('--dry-run')
    });
    console.log(`\n=== ProdWeld Blind-Spot Scaffolder (${res.dryRun ? 'DRY_RUN' : 'CREATED'}) ===`);
    console.log(`  Auditor: ${res.auditorPath}`);
    console.log(`  Test:    ${res.testPath}`);
    console.log(`  Ledger:  ${res.ledgerPath}\n`);
    return;
  }

  if (command === 'lab:index') {
    const repoPath = getFlag(rest, '--repo');
    const outPath = getFlag(rest, '--out');
    if (!repoPath || !outPath) {
      throw new Error('Usage: prodweld lab:index --repo <path> [--deploys <json>] [--target-id <id>] [--max-commits N] --out <timeline.json>');
    }
    const deploysPath = getFlag(rest, '--deploys');
    const targetId = getFlag(rest, '--target-id') ?? path.basename(path.resolve(repoPath));
    const rawMaxCommits = getFlag(rest, '--max-commits');
    const maxCommits = rawMaxCommits ? Number.parseInt(rawMaxCommits, 10) : undefined;
    const manifest = indexCalibrationTimeline({
      repoPath,
      ...(deploysPath ? { deploysPath } : {}),
      targetId,
      outPath,
      ...(maxCommits && Number.isFinite(maxCommits) && maxCommits > 0 ? { maxCommits } : {})
    });
    console.log(`\n=== WeldLab Timeline Indexed: ${manifest.targetId} ===`);
    console.log(`Commits: ${manifest.totalCommits} | Deploys: ${manifest.totalDeploys}`);
    console.log(`Aligned (repo+url): ${manifest.alignedRepoUrlCount} | Repo-only: ${manifest.repoOnlyCount} | Failed deploys: ${manifest.failedDeployCount}`);
    console.log(`Manifest: ${path.resolve(outPath)}\n`);
    return;
  }

  if (command === 'lab:replay') {
    const timelinePath = getFlag(rest, '--timeline');
    if (!timelinePath) {
      throw new Error('Usage: prodweld lab:replay --timeline <timeline.json> [--repo <path>] [--max-pairs 25] [--anchors 8] [--concurrency 2] [--cache dir] [--out dir]');
    }
    const repoPath = getFlag(rest, '--repo');
    const cacheDir = getFlag(rest, '--cache') ?? path.join('calibration', 'cache');
    const outDir = getFlag(rest, '--out') ?? path.join('calibration', 'reports', 'lab-run');
    const rawMaxPairs = getFlag(rest, '--max-pairs');
    const rawAnchors = getFlag(rest, '--anchors');
    const concurrency = parseConcurrencyFlag(getFlag(rest, '--concurrency')) ?? 2;
    const maxPairs = rawMaxPairs ? Number.parseInt(rawMaxPairs, 10) : 25;
    const anchors = rawAnchors ? Number.parseInt(rawAnchors, 10) : 8;

    const { report, paths } = await runCalibrationReplay({
      timelinePath,
      ...(repoPath ? { repoPath } : {}),
      cacheDir,
      outDir,
      maxPairs: Number.isFinite(maxPairs) && maxPairs > 0 ? maxPairs : 25,
      anchors: Number.isFinite(anchors) && anchors >= 0 ? anchors : 8,
      concurrency,
      onProgress: (msg) => console.log(msg)
    });

    console.log(`\n=== WeldLab Calibration Complete: ${report.targetId} ===`);
    console.log(`Pairs: ${report.summary.pairsReplayed} | Unique Snapshots: ${report.summary.uniqueSnapshotsReplayed} (${report.summary.cacheHits} cache, ${report.summary.cacheMisses} live)`);
    console.log(`Fix-Intent Catch Rate: ${report.summary.caughtFixPairs}/${report.summary.fixIntentPairs} (${report.summary.catchRatePct}%)`);
    console.log(`Blind-Spot Candidates: ${report.summary.blindSpotCandidateCount} | Fix Patterns: ${report.summary.fixPatternCount}`);
    console.log(`Report: ${paths.reportMdPath}\n`);
    return;
  }

  if (command === 'lab:report') {
    const inDir = getFlag(rest, '--in');
    if (!inDir) {
      throw new Error('Usage: prodweld lab:report --in <runDir> [--out dir]');
    }
    const outDir = getFlag(rest, '--out') ?? inDir;
    const { report, paths } = regenerateCalibrationReport(inDir, outDir);
    console.log(`\n=== WeldLab Report Regenerated: ${report.targetId} ===`);
    console.log(`Fix-Intent Catch Rate: ${report.summary.caughtFixPairs}/${report.summary.fixIntentPairs} (${report.summary.catchRatePct}%)`);
    console.log(`Report: ${paths.reportMdPath}\n`);
    return;
  }

  if (command === 'lab:mine') {
    const mineArgs = expandEqualsFlags(rest);
    const watchlistFlag = getFlag(mineArgs, '--watchlist');
    const online = hasFlag(mineArgs, '--online');
    const shouldIngest = hasFlag(mineArgs, '--ingest');
    const exchangeDir = parseExchangeDirFlag(mineArgs) ?? (shouldIngest ? path.resolve('audit-exchange') : undefined);
    const outDir = path.resolve(getFlag(mineArgs, '--out') ?? path.join('out', 'oss-mining'));
    const watchlistPath = path.resolve(
      watchlistFlag ?? path.join('calibration', 'watchlists', 'oss-public.json')
    );
    if (watchlistFlag && !fs.existsSync(watchlistPath)) {
      throw new Error(`Watchlist file not found: ${watchlistPath}`);
    }
    const watchlist = fs.existsSync(watchlistPath) ? loadOssWatchlist(watchlistPath) : [];
    const result = await mineOssBugPatterns({
      watchlist,
      online
    });

    fs.mkdirSync(outDir, { recursive: true });
    const summaryPath = path.join(outDir, 'summary.json');
    fs.writeFileSync(
      summaryPath,
      JSON.stringify(
        {
          mode: result.mode,
          reposScanned: result.reposScanned,
          commitsInspected: result.commitsInspected,
          minedClusters: result.clusters.length,
          minedProposals: result.proposals.length,
          lastRunAt: new Date().toISOString(),
          warnings: result.warnings,
          clusters: result.clusters,
          proposals: result.proposals
        },
        null,
        2
      ),
      'utf8'
    );

    if (shouldIngest && result.proposals.length > 0) {
      const ingested = await ingestGapProposals({
        proposals: result.proposals,
        ...(exchangeDir ? { exchangeDir } : {})
      });
      console.log(
        `Ingested OSS-mined proposals: new=${ingested.ingestedNew}, merged=${ingested.mergedExisting}, aliased=${ingested.aliasedToCatalog}, skipped=${ingested.skippedCount}`
      );
    }
    if (shouldIngest && exchangeDir) {
      const classified = await buildAndWriteDiscoveryFeed({
        exchangeDir,
        ossClusters: result.clusters
      });
      console.log(
        `Discovery digest updated: new=${classified.feed.summary.newAuditorCandidates}, upgrade=${classified.feed.summary.existingAuditorUpgrades}, covered=${classified.feed.summary.alreadyCoveredAliases}, noise=${classified.feed.summary.outOfScopeNoise}`
      );
    }

    console.log(
      `WeldLab OSS Miner (${result.mode}): repos=${result.reposScanned}, commits=${result.commitsInspected}, clusters=${result.clusters.length}, proposals=${result.proposals.length}`
    );
    for (const w of result.warnings) {
      console.warn(`  [WARN] ${w}`);
    }
    return;
  }

  if (command === 'web:corpus' || command === 'web:grow') {
    const wcArgs = expandEqualsFlags(rest);
    const corpus = getFlag(wcArgs, '--corpus') ?? 'core';
    const bucket = getFlag(wcArgs, '--bucket');
    const rawLane = (getFlag(wcArgs, '--lane') ?? 'all').trim();
    const lane =
      rawLane === 'active-authorized' || rawLane === 'passive-polite' || rawLane === 'all'
        ? rawLane
        : 'all';
    const includeLocalDocker = hasFlag(wcArgs, '--include-local-docker');
    const localDockerIds = parseCsvFlag(getFlag(wcArgs, '--local-docker-ids'));
    const rotateSliceRaw = getFlag(wcArgs, '--rotate-slice');
    const offsetRaw = getFlag(wcArgs, '--offset');
    const maxSitesRaw = getFlag(wcArgs, '--max-sites');
    const hostDelayRaw = getFlag(wcArgs, '--host-delay-ms');
    const urlTimeoutRaw = getFlag(wcArgs, '--url-timeout-ms');
    const outDir = path.resolve(getFlag(wcArgs, '--out') ?? path.join('out', 'web-corpus'));
    const exchangeDir = parseExchangeDirFlag(wcArgs);

    const summary = await runWebCorpus({
      corpus,
      ...(bucket ? { bucket } : {}),
      lane,
      includeLocalDocker,
      ...(localDockerIds ? { localDockerIds } : {}),
      ...(rotateSliceRaw ? { rotateSlice: Number.parseInt(rotateSliceRaw, 10) } : {}),
      ...(offsetRaw ? { offset: Number.parseInt(offsetRaw, 10) } : {}),
      ...(maxSitesRaw ? { maxSites: Number.parseInt(maxSitesRaw, 10) } : {}),
      concurrency: parseConcurrencyFlag(getFlag(wcArgs, '--concurrency')),
      ...(hostDelayRaw ? { hostDelayMs: Number.parseInt(hostDelayRaw, 10) } : {}),
      ...(urlTimeoutRaw ? { urlTimeoutMs: Number.parseInt(urlTimeoutRaw, 10) } : {}),
      outDir,
      ...(exchangeDir ? { exchangeDir } : {}),
      fresh: hasFlag(wcArgs, '--fresh'),
      triage: !hasFlag(wcArgs, '--no-triage'),
      ingest: hasFlag(wcArgs, '--ingest'),
      verifyUrls: hasFlag(wcArgs, '--verify-urls'),
      online: hasFlag(wcArgs, '--online')
    });

    console.log(
      `\n=== ProdWeld Web Corpus (${summary.corpusLabel}) ===\n` +
        `  Selected: ${summary.totalSelected} | Attempted: ${summary.totalAttempted}\n` +
        `  DONE: ${summary.counts.done} | WAF_BLOCKED: ${summary.counts.wafBlocked} | ROBOTS_DISALLOWED: ${summary.counts.robotsDisallowed} | SSRF_BLOCKED: ${summary.counts.ssrfBlocked} | TIMEOUT: ${summary.counts.timeout} | ERROR: ${summary.counts.error}\n` +
        `  Clean-Control Drift: ${summary.cleanControlSummary.driftFindings.length} finding(s) across ${summary.cleanControlSummary.sitesWithP0OrP1}/${summary.cleanControlSummary.sitesScanned} site(s)\n` +
        `  Health: ${summary.healthMarkdownPath}` +
        (summary.triageMarkdownPath ? `\n  Triage: ${summary.triageMarkdownPath}` : '') +
        '\n'
    );
    if (summary.totalAttempted > 0 && summary.counts.done === 0) {
      console.error(
        `[ProdWeld ERROR] web:corpus failed closed: 0/${summary.totalAttempted} site(s) completed (DONE=0). Rotating pool cursor and audit-exchange history were preserved.`
      );
      process.exitCode = 1;
    }
    return;
  }

  if (command === 'corpus-harvest') {
    const harvestArgs = expandEqualsFlags(rest);
    const maxRepos = Number.parseInt(getFlag(harvestArgs, '--max-repos') ?? '6', 10);
    const maxUrls = Number.parseInt(getFlag(harvestArgs, '--max-urls') ?? '10', 10);
    const rawOffset = Number.parseInt(getFlag(harvestArgs, '--offset') ?? '0', 10);
    const offset = Number.isFinite(rawOffset) && rawOffset >= 0 ? rawOffset : 0;
    const ossWatchlistFlag = getFlag(harvestArgs, '--oss-watchlist');
    const ossWatchlistPath = ossWatchlistFlag ? path.resolve(ossWatchlistFlag) : undefined;
    const rawTier = (getFlag(harvestArgs, '--tier') ?? 'fast').trim().toLowerCase();
    const tier: AuditTier =
      rawTier === 'push' || rawTier === 'release' || rawTier === 'fast' ? rawTier : 'fast';
    const online = hasFlag(harvestArgs, '--online');
    const useCachedReposWhenOffline = hasFlag(harvestArgs, '--cached');
    const shouldIngest = hasFlag(harvestArgs, '--ingest');
    const exchangeDir =
      parseExchangeDirFlag(harvestArgs) ?? (shouldIngest ? path.resolve('audit-exchange') : undefined);
    const outFlagValue = hasFlag(harvestArgs, '--out')
      ? getRequiredFlagValue(harvestArgs, '--out')
      : hasFlag(harvestArgs, '--out-dir')
        ? getRequiredFlagValue(harvestArgs, '--out-dir')
        : 'calibration';
    const outDir = path.resolve(outFlagValue);

    const summary = await runCorpusHarvest({
      maxRepos: Number.isFinite(maxRepos) ? maxRepos : 6,
      maxUrls: Number.isFinite(maxUrls) ? maxUrls : 10,
      offset,
      ...(ossWatchlistPath ? { ossWatchlistPath } : {}),
      tier,
      online,
      useCachedReposWhenOffline,
      ingest: shouldIngest,
      outDir,
      ...(exchangeDir ? { exchangeDir } : {})
    });

    console.log(
      `WeldCorpus Harvest (tier=${tier}): repos=${summary.reposScanned}/${summary.reposConfigured}, reports=${summary.persistedReportsCount ?? 0}, urls=${summary.passiveUrlsAudited}, ghsa=${summary.ghsaAdvisoriesAnalyzed} (${summary.ghsaUncoveredClusters} uncovered), arbiter=${summary.findingsConfirmed} confirmed / ${summary.findingsOverturnedByArbiter} overturned`
    );
    for (const w of summary.warnings) {
      console.warn(`  [WARN] ${w}`);
    }
    if (online && maxRepos > 0 && summary.reposConfigured > 0 && summary.reposScanned === 0) {
      console.error(
        `[corpus-harvest ERROR] Online harvest scanned 0/${summary.reposConfigured} repos (check network/git access).`
      );
      process.exitCode = 1;
    }
    return;
  }

  if (command === 'loop:patch') {
    const patchArgs = expandEqualsFlags(rest);
    const workspaceDir = path.resolve(getRequiredFlagValue(patchArgs, '--workspace'));
    const editsFile = path.resolve(getRequiredFlagValue(patchArgs, '--edits'));
    const bugClass = getFlag(patchArgs, '--bug-class')?.trim();
    const maxLinesRaw = getFlag(patchArgs, '--max-lines');
    const maxFilesRaw = getFlag(patchArgs, '--max-files');
    const maxChangedLines = maxLinesRaw ? Number.parseInt(maxLinesRaw, 10) : undefined;
    const maxChangedFiles = maxFilesRaw ? Number.parseInt(maxFilesRaw, 10) : undefined;

    const parsed = JSON.parse(fs.readFileSync(editsFile, 'utf8')) as unknown;
    if (!Array.isArray(parsed)) {
      throw new Error('Edits JSON file must contain an array of { relPath, content } objects.');
    }
    const edits: CandidateFileEdit[] = parsed.map((entry, idx) => {
      if (!entry || typeof entry !== 'object') {
        throw new Error(`edits[${idx}] must be an object with relPath and content strings.`);
      }
      const obj = entry as Record<string, unknown>;
      if (typeof obj.relPath !== 'string' || typeof obj.content !== 'string') {
        throw new Error(`edits[${idx}] must contain string fields "relPath" and "content".`);
      }
      return { relPath: obj.relPath, content: obj.content };
    });

    const countTargetFindings = (findings: readonly { bugClass: string; severity: string }[]): number =>
      bugClass
        ? findings.filter((f) => f.bugClass === bugClass).length
        : findings.filter((f) => f.severity === 'P0' || f.severity === 'P1').length;

    const runReproCheck = async (): Promise<{ passed: boolean; output: string }> => {
      const rep = await runAudit({ tier: 'fast', repoPath: workspaceDir });
      const hits = countTargetFindings(rep.findings);
      return {
        passed: hits === 0,
        output: bugClass
          ? `${hits} finding(s) matching "${bugClass}" (score ${rep.summary.score}/100).`
          : `${hits} P0/P1 finding(s) (score ${rep.summary.score}/100).`
      };
    };

    const runRegressionCheck = async (): Promise<{ passed: boolean; output: string }> => {
      const rep = await runAudit({ tier: 'fast', repoPath: workspaceDir });
      const hasError = rep.results.some((r) => r.status === 'ERROR');
      return {
        passed: !hasError && rep.summary.p0Count === 0,
        output: `score=${rep.summary.score}/100 P0=${rep.summary.p0Count} P1=${rep.summary.p1Count} errors=${hasError ? 'yes' : 'no'}`
      };
    };

    const result = await runReproPatchLoop({
      workspaceDir,
      edits,
      runRepro: runReproCheck,
      runRegressionSuite: runRegressionCheck,
      ...(maxChangedLines !== undefined && Number.isFinite(maxChangedLines) ? { maxChangedLines } : {}),
      ...(maxChangedFiles !== undefined && Number.isFinite(maxChangedFiles) ? { maxChangedFiles } : {})
    });

    console.log(
      `WeldPatch Loop: outcome=${result.outcome} accepted=${result.accepted} rolledBack=${result.rolledBack} files=${result.changedFiles.length} lines=${result.changedLines}`
    );
    console.log(`Reason: ${result.reason}`);
    if (!result.accepted) {
      process.exitCode = 1;
    }
    return;
  }

  if (command === 'fusion:mine') {
    const mineArgs = expandEqualsFlags(rest);
    const inDir = path.resolve(getFlag(mineArgs, '--in') ?? 'out');
    const controlsDirFlag = getFlag(mineArgs, '--controls-dir');
    const minCount = Number.parseInt(getFlag(mineArgs, '--min-count') ?? '2', 10);
    const shouldIngest = hasFlag(mineArgs, '--ingest');
    const shouldEvaluate = hasFlag(mineArgs, '--evaluate');
    const exchangeDir = parseExchangeDirFlag(mineArgs) ?? path.resolve('audit-exchange');
    const parsedMin = Number.isFinite(minCount) && minCount >= 1 ? minCount : 2;

    if (shouldEvaluate) {
      const cleanControlReports: Awaited<ReturnType<typeof runAudit>>[] = [];
      if (!controlsDirFlag) {
        const defaultCleanControlDirs = [
          path.resolve('fixtures', 'clean-app'),
          path.resolve('fixtures', 'clean-nextjs-fastapi-app')
        ];
        const messyFixturesRoot = path.resolve('fixtures', 'bench-messy');
        if (fs.existsSync(messyFixturesRoot)) {
          for (const entry of fs.readdirSync(messyFixturesRoot, { withFileTypes: true })) {
            if (entry.isDirectory()) {
              defaultCleanControlDirs.push(path.join(messyFixturesRoot, entry.name));
            }
          }
        }
        for (const ctrlDir of defaultCleanControlDirs) {
          if (!fs.existsSync(ctrlDir)) continue;
          try {
            const ctrlReport = await runAudit({
              tier: 'push',
              repoPath: ctrlDir,
              label: path.basename(ctrlDir),
              online: false,
              adjudicate: true,
              skipGitHistory: true
            });
            cleanControlReports.push(ctrlReport);
          } catch {
            // Skip unavailable clean control directory cleanly
          }
        }
      }
      const evalRes = mineAndEvaluateFusionProposalsFromDir(inDir, {
        minCoOccurrences: parsedMin,
        ...(controlsDirFlag ? { cleanControlsDir: path.resolve(controlsDirFlag) } : {}),
        ...(cleanControlReports.length > 0 ? { cleanControlReports } : {})
      });
      console.log(
        `WeldChain Fusion Miner (Precision-Gated): scanned ${evalRes.reportsScanned} report(s) + ${evalRes.cleanControlsEvaluated} real clean control(s), evaluated ${evalRes.evaluated.length} candidate(s) (promoted=${evalRes.promotedProposals.length}, rejected=${evalRes.rejectedProposals.length}).`
      );
      if (shouldIngest && evalRes.proposals.length > 0) {
        const res = ingestFusionProposals(exchangeDir, evalRes.proposals);
        console.log(
          `Ingested evaluated fusion proposals into ${exchangeDir} (added=${res.added}, updated=${res.updated}, total=${res.total}).`
        );
      }
      return;
    }

    const { reportsScanned, proposals } = mineFusionProposalsFromDir(inDir, {
      minCoOccurrences: parsedMin
    });
    console.log(
      `WeldChain Fusion Miner: scanned ${reportsScanned} report(s), mined ${proposals.length} candidate Forge* fusion proposal(s).`
    );
    if (shouldIngest && proposals.length > 0) {
      const res = ingestFusionProposals(exchangeDir, proposals);
      console.log(
        `Ingested fusion proposals into ${exchangeDir} (added=${res.added}, updated=${res.updated}, total=${res.total}).`
      );
    }
    return;
  }

  if (command === 'fp:triage' || command === 'fp:plan') {
    const triageArgs = expandEqualsFlags(rest);
    const exchangeDir = parseExchangeDirFlag(triageArgs) ?? path.resolve('audit-exchange');
    const reportsDirFlag = getFlag(triageArgs, '--reports-dir');
    const messyFlag = getFlag(triageArgs, '--messy-benchmark');
    const outDir = path.resolve(
      getFlag(triageArgs, '--out') ?? path.join(exchangeDir, 'evolution-plan')
    );
    const thresholdRaw = Number.parseFloat(getFlag(triageArgs, '--threshold') ?? '0.4');
    const plan = await buildFpTriagePlan({
      exchangeDir,
      ...(reportsDirFlag ? { reportsDir: path.resolve(reportsDirFlag) } : {}),
      ...(messyFlag ? { messyBenchmarkPath: path.resolve(messyFlag) } : {}),
      outDir,
      wildOutlierThreshold: Number.isFinite(thresholdRaw) ? thresholdRaw : 0.4,
      writeFiles: true
    });
    console.log(
      `WeldPrecision FP Triage: openInboxFps=${plan.openInboxFpCount}, wildReports=${plan.wildReportsScanned}, outliers=${plan.wildOutlierClusterCount}, rankedClusters=${plan.clusters.length} -> ${plan.planMarkdownPath}`
    );
    return;
  }

  if (command === 'fp:verify-close') {
    const closeArgs = expandEqualsFlags(rest);
    const exchangeDir = parseExchangeDirFlag(closeArgs) ?? path.resolve('audit-exchange');
    const idsRaw = getFlag(closeArgs, '--ids');
    const fpIds = idsRaw
      ? idsRaw
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean)
      : undefined;
    const res = await verifyAndCloseFalsePositives({
      exchangeDir,
      ...(fpIds && fpIds.length > 0 ? { fpIds } : {})
    });
    console.log(res.summary);
    if (!res.ok) {
      for (const r of res.refused) {
        console.error(`  [REFUSED] ${r.fpId} (${r.auditorId}/${r.ruleId}): ${r.reasons.join(' | ')}`);
      }
      process.exitCode = 1;
    }
    return;
  }

  if (command === 'fp:record') {
    const fpArgs = expandEqualsFlags(rest);
    const auditorId = getFlag(fpArgs, '--auditor') ?? 'vibe-code-structural';
    const bugClass = getFlag(fpArgs, '--bug-class') ?? getFlag(fpArgs, '--rule');
    const sevRaw = (getFlag(fpArgs, '--severity') ?? 'P2').toUpperCase();
    const severity: 'P0' | 'P1' | 'P2' = sevRaw === 'P0' || sevRaw === 'P1' ? sevRaw : 'P2';
    const reason = getFlag(fpArgs, '--reason');
    const targetFile = getFlag(fpArgs, '--file');
    const snippet = getFlag(fpArgs, '--snippet') ?? `// confirmed false positive for ${bugClass ?? 'rule'}`;
    const exchangeDir = parseExchangeDirFlag(fpArgs) ?? path.resolve('.prodweld');

    if (!bugClass || !reason) {
      throw new Error(
        'Usage: prodweld fp:record --auditor <id> --bug-class <id> --severity <P0|P1|P2> --reason "<why>" [--file <relPath>] [--snippet "<text>"] [--exchange-dir <dir>]'
      );
    }

    const fpId = `fp-cli-${bugClass.toLowerCase().replace(/[^a-z0-9-]+/g, '-')}-${Date.now().toString(36)}`;
    const res = ingestFalsePositives({
      exchangeDir,
      proposals: [
        {
          schemaVersion: 'audit-exchange/v1',
          fpId,
          sourceTool: 'prodweld-cli',
          reportedAt: new Date().toISOString(),
          auditorId,
          ruleId: bugClass,
          ruleFamily: bugClass,
          severity,
          reason,
          sanitizedSnippet: snippet,
          ...(targetFile ? { target: targetFile } : {}),
          status: 'open',
          seenCount: 1
        }
      ]
    });
    console.log(
      `Recorded false-positive feedback "${fpId}" in ${res.inboxPath} (new=${res.ingestedNew}, merged=${res.mergedExisting}).`
    );
    if (severity === 'P0') {
      console.log(
        'Notice: Hard P0 safety rail active — P0 findings are logged for engineering review only and are NEVER auto-suppressed by repo-local adaptive calibration.'
      );
    }
    return;
  }

  if (command === 'discovery:classify') {
    const classArgs = expandEqualsFlags(rest);
    const defaultExchangeDir = path.resolve('audit-exchange');
    const exchangeDir = parseExchangeDirFlag(classArgs) ?? defaultExchangeDir;
    const normPath = (p: string): string => {
      const resolved = path.resolve(p);
      return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
    };
    const isIsolatedExchangeDir = normPath(exchangeDir) !== normPath(defaultExchangeDir);
    const syncCalibration = hasFlag(classArgs, '--sync-calibration');
    const corpusSummaryFlag = hasFlag(classArgs, '--corpus-summary')
      ? getRequiredFlagValue(classArgs, '--corpus-summary')
      : undefined;
    if (corpusSummaryFlag) {
      const srcPath = path.resolve(corpusSummaryFlag);
      if (fs.existsSync(srcPath)) {
        const destDir =
          !isIsolatedExchangeDir || syncCalibration ? path.resolve('calibration') : exchangeDir;
        fs.mkdirSync(destDir, { recursive: true });
        const destPath = path.join(destDir, 'corpusBenchmark.json');
        if (normPath(srcPath) !== normPath(destPath)) {
          fs.copyFileSync(srcPath, destPath);
        }
      } else {
        console.warn(`[discovery:classify WARN] --corpus-summary file not found: ${srcPath}`);
      }
    }
    const { feed, jsonPath, digestPath } = await buildAndWriteDiscoveryFeed({ exchangeDir });
    console.log(
      `Discovery Classifier: total=${feed.summary.total}, new=${feed.summary.newAuditorCandidates}, upgrade=${feed.summary.existingAuditorUpgrades}, covered=${feed.summary.alreadyCoveredAliases}, noise=${feed.summary.outOfScopeNoise}`
    );
    console.log(`Artifacts: ${jsonPath} | ${digestPath}`);
    return;
  }

  if (command === 'research:synthesize') {
    const synArgs = expandEqualsFlags(rest);
    const signalsFile = getRequiredFlagValue(synArgs, '--signals');
    const outDir = path.resolve(getFlag(synArgs, '--out') ?? path.join('out', 'synthesized-auditors'));
    const writeFiles = hasFlag(synArgs, '--write');
    const rawSignals = JSON.parse(fs.readFileSync(path.resolve(signalsFile), 'utf8')) as ResearchDiffSignal[];
    const bundles = await runResearchSynthesisPipeline({
      signals: Array.isArray(rawSignals) ? rawSignals : [],
      outDir,
      writeFiles
    });
    const readyCount = bundles.filter((b) => b.gateResult.promotionReady).length;
    console.log(
      `Research Synthesizer: processed ${bundles.length} cluster(s), ${readyCount} promotion-ready (WeldBench + WeldArbiter gated).`
    );
    for (const b of bundles) {
      console.log(
        `  - ${b.auditorId} (${b.bugClass}): ready=${b.gateResult.promotionReady} trapCaught=${b.gateResult.trapCaught} zeroFp=${b.gateResult.cleanControlZeroFp} arbiter=${b.gateResult.arbiterConfirmed}`
      );
    }
    return;
  }

  if (command === 'feed:mine') {
    const feedArgs = expandEqualsFlags(rest);
    const online = hasFlag(feedArgs, '--online');
    const shouldIngest = hasFlag(feedArgs, '--ingest');
    const exchangeDir = parseExchangeDirFlag(feedArgs) ?? path.resolve('audit-exchange');
    const kevStatePath = path.resolve(
      hasFlag(feedArgs, '--kev-state')
        ? getRequiredFlagValue(feedArgs, '--kev-state')
        : path.join(exchangeDir, 'cisa-kev-snapshot.json')
    );

    const ruleRes = await mineExternalRuleFeeds({ online });
    for (const warning of ruleRes.warnings) {
      console.warn(`[feed:mine WARN] ${warning}`);
    }
    console.log(
      `Rule Feed Miner (${ruleRes.mode}): ${ruleRes.signals.length} in-scope web/JS/API signal(s), ${ruleRes.proposals.length} proposal(s), ${ruleRes.skippedOutOfScopeCount} out-of-scope skipped.`
    );
    if (shouldIngest && ruleRes.proposals.length > 0) {
      const ing = await ingestGapProposals({
        proposals: ruleRes.proposals,
        exchangeDir
      });
      console.log(
        `Ingested feed proposals into ${exchangeDir} (new=${ing.ingestedNew}, merged=${ing.mergedExisting}, aliased=${ing.aliasedToCatalog}).`
      );
    }
    let kevOk = false;
    let beaconOk = false;
    if (online) {
      const kev = await fetchCisaKevCatalog();
      kevOk = kev.ok;
      if (kev.ok) {
        const prev = loadCisaKevSnapshot(kevStatePath);
        const delta = computeCisaKevDelta(prev?.cveIds ?? [], kev);
        saveCisaKevSnapshot(kevStatePath, kev);

        // Route newly added web/JS/API KEV entries into gap-inbox.json & evolution-history.json
        // (On cold bootstrap with no prior snapshot, inspect only recent 14-day additions so history is not flooded.)
        const cutoffMs = Date.now() - 14 * 24 * 60 * 60 * 1000;
        const candidateEntries = prev
          ? delta.addedEntries
          : delta.addedEntries.filter((e) => {
              const t = e.dateAdded ? Date.parse(e.dateAdded) : Number.NaN;
              return Number.isFinite(t) && t >= cutoffMs;
            });
        const kevProposals = buildWebJsApiKevGapProposals(candidateEntries);
        if (shouldIngest && kevProposals.length > 0) {
          const kevIng = await ingestGapProposals({
            proposals: kevProposals,
            exchangeDir
          });
          console.log(
            `Ingested ${kevProposals.length} web/JS/API CISA KEV proposal(s) into ${exchangeDir} (new=${kevIng.ingestedNew}, merged=${kevIng.mergedExisting}, aliased=${kevIng.aliasedToCatalog}).`
          );
        }

        const historyPath = path.join(exchangeDir, 'evolution-history.json');
        let history: { schemaVersion: string; updatedAt?: string; runs: Array<Record<string, unknown>> } = {
          schemaVersion: 'audit-exchange/v1',
          runs: []
        };
        if (fs.existsSync(historyPath)) {
          try {
            const parsed = JSON.parse(fs.readFileSync(historyPath, 'utf8')) as typeof history;
            if (parsed && Array.isArray(parsed.runs)) history = parsed;
          } catch {
            // ignore corrupted history file
          }
        }
        const nowIso = new Date().toISOString();
        history.updatedAt = nowIso;
        history.runs = [
          ...history.runs.slice(-49),
          {
            kind: 'cisa-kev-delta',
            recordedAt: nowIso,
            catalogVersion: delta.catalogVersion ?? 'unknown',
            totalCurrent: delta.totalCurrent,
            addedCount: delta.addedCveIds.length,
            removedCount: delta.removedCveIds.length,
            webJsApiGapProposals: kevProposals.length,
            bootstrapped: prev === null
          }
        ];
        fs.mkdirSync(exchangeDir, { recursive: true });
        fs.writeFileSync(historyPath, `${JSON.stringify(history, null, 2)}\n`, 'utf8');

        console.log(
          `CISA KEV Delta Watcher: total=${delta.totalCurrent}, added=${delta.addedCveIds.length}, webJsApiProposals=${kevProposals.length}, removed=${delta.removedCveIds.length}`
        );
      } else {
        console.warn(
          `[feed:mine WARN] CISA KEV skipped/unavailable: ${kev.unavailableReason ?? 'fetch failed'}`
        );
      }

      // Refresh live ArcBeacon v2 CWE trends & framework security releases when online
      const beacon = await fetchArcBeaconSummary({ online: true });
      beaconOk = beacon.available;
      if (beacon.available) {
        const snapshotPath = saveArcBeaconSnapshot(exchangeDir, beacon);
        console.log(
          `ArcBeacon v2 refreshed (${beacon.topCwes.length} CWE clusters, ${beacon.recentReleases.length} framework releases) -> ${snapshotPath}`
        );
      } else {
        console.log(
          `ArcBeacon v2 skipped/unavailable: ${beacon.unavailableReason ?? 'offline'}`
        );
      }

      if (!kevOk && !beaconOk && ruleRes.signals.length === 0) {
        console.error(
          '[feed:mine ERROR] All online feeds failed (rule feeds, CISA KEV, ArcBeacon).'
        );
        process.exitCode = 1;
      }
    }
    return;
  }

  if (command === 'beacon:refresh') {
    const bArgs = expandEqualsFlags(rest);
    const online = hasFlag(bArgs, '--online');
    const jsonMode = hasFlag(bArgs, '--json');
    const exchangeDir = parseExchangeDirFlag(bArgs) ?? path.resolve('audit-exchange');
    const beacon = await fetchArcBeaconSummary({ online });
    let snapshotPath: string | undefined;
    if (beacon.available) {
      snapshotPath = saveArcBeaconSnapshot(exchangeDir, beacon);
    }
    if (jsonMode) {
      console.log(JSON.stringify({ beacon, ...(snapshotPath ? { snapshotPath } : {}) }, null, 2));
    } else if (beacon.available) {
      console.log(
        `ArcBeacon v2 refreshed (${beacon.topCwes.length} CWE clusters, ${beacon.recentReleases.length} framework releases) -> ${snapshotPath}`
      );
    } else {
      console.log(
        `ArcBeacon v2 offline/unavailable (${beacon.unavailableReason ?? 'pass --online to fetch live CWE trends & framework releases'}).`
      );
    }
    return;
  }

  if (command === 'trust:report') {
    const trustArgs = expandEqualsFlags(rest);
    const allowedValueFlags = new Set([
      '--exchange-dir',
      '--reports-dir',
      '--messy-benchmark',
      '--external-benchmark',
      '--tier',
      '--recent-fp-days',
      '--recent-fp-min-seen'
    ]);
    const allowedBoolFlags = new Set(['--json']);
    const reportsDirs: string[] = [];
    const seenSingleValueFlags = new Set<string>();
    for (let i = 0; i < trustArgs.length; i += 1) {
      const arg = trustArgs[i]!;
      if (allowedValueFlags.has(arg)) {
        const next = trustArgs[i + 1];
        if (
          next === undefined ||
          !next.trim() ||
          next.trim().startsWith('--') ||
          /^-[a-zA-Z]/.test(next.trim())
        ) {
          throw new Error(`${arg} requires a non-empty value.`);
        }
        if (arg === '--reports-dir') {
          reportsDirs.push(next.trim());
        } else {
          if (seenSingleValueFlags.has(arg)) {
            throw new Error(`${arg} may only be specified once.`);
          }
          seenSingleValueFlags.add(arg);
        }
        i += 1;
        continue;
      }
      if (allowedBoolFlags.has(arg)) continue;
      throw new Error(
        `Unknown option "${arg}" for trust:report. Run "prodweld trust:report --help" for supported flags.`
      );
    }
    const exchangeDir = parseExchangeDirFlag(trustArgs);
    const messyBenchmarkPath = hasFlag(trustArgs, '--messy-benchmark')
      ? getRequiredFlagValue(trustArgs, '--messy-benchmark')
      : undefined;
    const externalBenchmarkPath = hasFlag(trustArgs, '--external-benchmark')
      ? getRequiredFlagValue(trustArgs, '--external-benchmark')
      : undefined;
    const jsonMode = hasFlag(trustArgs, '--json');
    const rawTier = hasFlag(trustArgs, '--tier')
      ? getRequiredFlagValue(trustArgs, '--tier').toLowerCase()
      : undefined;
    let tierFilter: RuleTrustTier | undefined;
    if (rawTier !== undefined) {
      if (rawTier !== 'proven' && rawTier !== 'probation' && rawTier !== 'watchlist') {
        throw new Error(`--tier must be one of: proven, probation, watchlist (received "${rawTier}").`);
      }
      tierFilter = rawTier;
    }
    const rawDays = hasFlag(trustArgs, '--recent-fp-days')
      ? getRequiredFlagValue(trustArgs, '--recent-fp-days')
      : undefined;
    let recentFpWindowDays: number | undefined;
    if (rawDays !== undefined) {
      const parsed = Number(rawDays);
      if (!Number.isFinite(parsed) || parsed < 0) {
        throw new Error(`--recent-fp-days must be a non-negative finite number (received "${rawDays}").`);
      }
      recentFpWindowDays = parsed;
    }
    const rawMinSeen = hasFlag(trustArgs, '--recent-fp-min-seen')
      ? getRequiredFlagValue(trustArgs, '--recent-fp-min-seen')
      : undefined;
    let recentResolvedWatchlistMinSeen: number | undefined;
    if (rawMinSeen !== undefined) {
      const parsed = Number(rawMinSeen);
      if (!Number.isInteger(parsed) || parsed < 1) {
        throw new Error(`--recent-fp-min-seen must be a positive integer (received "${rawMinSeen}").`);
      }
      recentResolvedWatchlistMinSeen = parsed;
    }

    const ledger = await loadRuleTrustLedger({
      ...(exchangeDir ? { exchangeDir } : {}),
      ...(reportsDirs.length === 1
        ? { reportsDir: reportsDirs[0] }
        : reportsDirs.length > 1
          ? { reportsDirs }
          : {}),
      ...(messyBenchmarkPath ? { messyBenchmarkPath } : {}),
      ...(externalBenchmarkPath ? { externalBenchmarkPath } : {}),
      ...(recentFpWindowDays !== undefined ? { recentFpWindowDays } : {}),
      ...(recentResolvedWatchlistMinSeen !== undefined ? { recentResolvedWatchlistMinSeen } : {})
    });

    if (jsonMode) {
      const payload = tierFilter
        ? { ...ledger, filteredTier: tierFilter, rules: ledger.rules.filter((r) => r.tier === tierFilter) }
        : ledger;
      console.log(JSON.stringify(payload, null, 2));
    } else {
      console.log(renderRuleTrustReportText(ledger, tierFilter));
    }
    return;
  }

  if (command === 'canary:diff') {
    const canaryArgs = expandEqualsFlags(rest);
    const allowedValueFlags = new Set([
      '--baseline',
      '--current',
      '--reports-dir',
      '--shelf-dir',
      '--snapshot-out',
      '--max-spike-pct',
      '--tier'
    ]);
    const allowedBoolFlags = new Set(['--json']);
    for (let i = 0; i < canaryArgs.length; i += 1) {
      const arg = canaryArgs[i]!;
      if (allowedValueFlags.has(arg)) {
        const next = canaryArgs[i + 1];
        if (
          next === undefined ||
          !next.trim() ||
          next.trim().startsWith('--') ||
          /^-[a-zA-Z]/.test(next.trim())
        ) {
          throw new Error(`${arg} requires a non-empty value.`);
        }
        i += 1;
        continue;
      }
      if (allowedBoolFlags.has(arg)) continue;
      throw new Error(
        `Unknown option "${arg}" for canary:diff. Run "prodweld canary:diff --help" for supported flags.`
      );
    }
    const baselinePath = hasFlag(canaryArgs, '--baseline')
      ? getRequiredFlagValue(canaryArgs, '--baseline')
      : undefined;
    const currentPath = hasFlag(canaryArgs, '--current')
      ? getRequiredFlagValue(canaryArgs, '--current')
      : undefined;
    const reportsDir = hasFlag(canaryArgs, '--reports-dir')
      ? getRequiredFlagValue(canaryArgs, '--reports-dir')
      : undefined;
    const shelfDir = hasFlag(canaryArgs, '--shelf-dir')
      ? getRequiredFlagValue(canaryArgs, '--shelf-dir')
      : undefined;
    const sourceFlags = [
      currentPath !== undefined ? '--current' : null,
      reportsDir !== undefined ? '--reports-dir' : null,
      shelfDir !== undefined ? '--shelf-dir' : null
    ].filter((v): v is string => v !== null);
    if (sourceFlags.length > 1) {
      throw new Error(
        `Conflicting input source flags (${sourceFlags.join(', ')}); pass only one of --current, --reports-dir, or --shelf-dir.`
      );
    }
    const snapshotOut = hasFlag(canaryArgs, '--snapshot-out')
      ? getRequiredFlagValue(canaryArgs, '--snapshot-out')
      : undefined;
    const jsonMode = hasFlag(canaryArgs, '--json');
    const rawTier = hasFlag(canaryArgs, '--tier')
      ? getRequiredFlagValue(canaryArgs, '--tier').toLowerCase()
      : undefined;
    let scanTier: AuditTier = 'fast';
    if (rawTier !== undefined) {
      if (rawTier !== 'fast' && rawTier !== 'push' && rawTier !== 'release') {
        throw new Error(`--tier must be one of: fast, push, release (received "${rawTier}").`);
      }
      scanTier = rawTier;
    }
    const rawMaxSpike = hasFlag(canaryArgs, '--max-spike-pct')
      ? getRequiredFlagValue(canaryArgs, '--max-spike-pct')
      : undefined;
    let maxNoiseSpikePct = 20;
    if (rawMaxSpike !== undefined) {
      const parsed = Number(rawMaxSpike);
      if (!Number.isFinite(parsed) || parsed < 0) {
        throw new Error(`--max-spike-pct must be a non-negative finite number (received "${rawMaxSpike}").`);
      }
      maxNoiseSpikePct = parsed;
    }

    const resolveCurrentSnapshot = async () => {
      if (currentPath) return loadCanarySnapshot(currentPath);
      if (shelfDir) return buildCanarySnapshotFromShelfDir(shelfDir, { tier: scanTier });
      if (reportsDir) return buildCanarySnapshotFromReportsDir(reportsDir);
      return buildCanarySnapshotFromReportsDir(path.join('out', 'harvest', 'corpus', 'reports'));
    };

    if (baselinePath) {
      if (!currentPath && !reportsDir && !shelfDir) {
        throw new Error(
          'Usage: prodweld canary:diff --baseline <file> (--current <file> | --reports-dir <dir> | --shelf-dir <dir>) [--max-spike-pct N] [--snapshot-out <file>] [--json]'
        );
      }
      const baseline = loadCanarySnapshot(baselinePath);
      const current = await resolveCurrentSnapshot();
      const savedPath = snapshotOut ? saveCanarySnapshot(snapshotOut, current) : undefined;
      const diff = evaluateCanaryDiff(baseline, current, { maxNoiseSpikePct });
      if (jsonMode) {
        console.log(JSON.stringify({ ...diff, ...(savedPath ? { snapshotPath: savedPath } : {}) }, null, 2));
      } else {
        console.log(renderCanaryDiffText(diff));
        if (savedPath) console.log(`Saved current snapshot -> ${savedPath}`);
      }
      if (!diff.passed) {
        process.exitCode = 1;
      }
      return;
    }

    const snapshot = await resolveCurrentSnapshot();
    const savedPath = snapshotOut ? saveCanarySnapshot(snapshotOut, snapshot) : undefined;
    if (jsonMode) {
      console.log(JSON.stringify({ ...snapshot, ...(savedPath ? { snapshotPath: savedPath } : {}) }, null, 2));
    } else {
      console.log(
        `=== ProdWeld Local Canary Snapshot ===\nRepos captured: ${snapshot.repoCount} (${snapshot.sourceKind})`
      );
      if (savedPath) console.log(`Saved snapshot -> ${savedPath}`);
      if (snapshot.warnings.length > 0) {
        console.log(`Warnings (${snapshot.warnings.length}): ${snapshot.warnings.join('; ')}`);
      }
    }
    return;
  }

  if (command === 'ui') {
    const uiArgs = expandEqualsFlags(rest);
    const rawPort = getFlag(uiArgs, '--port');
    let port: number | undefined;
    if (rawPort !== undefined) {
      const parsed = Number(rawPort);
      if (!Number.isInteger(parsed) || parsed < 0 || parsed > 65535) {
        throw new Error(`--port must be an integer between 0 and 65535 (received "${rawPort}").`);
      }
      port = parsed;
    }
    const rawPreferPort = getFlag(uiArgs, '--prefer-port');
    let preferPort: number | undefined;
    if (rawPreferPort !== undefined) {
      const parsed = Number(rawPreferPort);
      if (!Number.isInteger(parsed) || parsed < 0 || parsed > 65535) {
        throw new Error(
          `--prefer-port must be an integer between 0 and 65535 (received "${rawPreferPort}").`
        );
      }
      preferPort = parsed;
    }
    const dataDir = getFlag(uiArgs, '--data-dir');
    const workspaceRoot = getFlag(uiArgs, '--workspace-root');
    const uiDir = getFlag(uiArgs, '--ui-dir');
    const companionOrigin = hasFlag(uiArgs, '--companion-origin')
      ? getRequiredFlagValue(uiArgs, '--companion-origin')
      : undefined;
    const exchangeDir = parseExchangeDirFlag(uiArgs);
    const blockPrivateTargets = hasFlag(uiArgs, '--block-private-targets');

    const started = await startDashboardServer({
      ...(port !== undefined ? { port } : {}),
      ...(preferPort !== undefined ? { preferPort } : {}),
      ...(dataDir ? { dataDir: path.resolve(dataDir) } : {}),
      ...(workspaceRoot ? { workspaceRoot: path.resolve(workspaceRoot) } : {}),
      ...(uiDir ? { uiDir: path.resolve(uiDir) } : {}),
      ...(companionOrigin ? { companionOrigin } : {}),
      ...(exchangeDir ? { exchangeDir } : {}),
      blockPrivateTargets
    });

    console.log(`\n=== ProdWeld Local Dashboard ===`);
    console.log(`Listening: ${started.origin}`);
    console.log(`Open this URL to unlock your session:`);
    console.log(`  ${started.launchUrl}`);
    if (companionOrigin) {
      console.log(`Companion: ${companionOrigin}`);
    }
    if (exchangeDir) {
      console.log(`Exchange:  ${exchangeDir}`);
    }
    console.log(`Data Dir:  ${started.dataDir}`);
    console.log(`Press Ctrl+C to stop.\n`);

    await new Promise<void>((resolve) => {
      let closing = false;
      const shutdown = (): void => {
        if (closing) return;
        closing = true;
        process.off('SIGINT', shutdown);
        process.off('SIGTERM', shutdown);
        void started.close().finally(() => resolve());
      };
      process.on('SIGINT', shutdown);
      process.on('SIGTERM', shutdown);
    });
    return;
  }

  if (command === 'connect') {
    const connectArgs = expandEqualsFlags(rest);
    const cloudUrl = getFlag(connectArgs, '--url') ?? process.env.PRODWELD_CLOUD_URL;
    const flagToken = getFlag(connectArgs, '--token');
    const token = process.env.PRODWELD_BRIDGE_TOKEN ?? flagToken;
    const rawInterval = getFlag(connectArgs, '--interval');
    const once = hasFlag(connectArgs, '--once');

    if (!cloudUrl || !token) {
      throw new Error(
        'Usage: set PRODWELD_BRIDGE_TOKEN in your environment and run `prodweld connect --url https://app.prodweld.com [--interval <ms>] [--once]`'
      );
    }
    if (flagToken && !process.env.PRODWELD_BRIDGE_TOKEN) {
      console.warn(
        '[prodweld connect] Warning: passing --token on the command line exposes secrets in shell history. Prefer setting PRODWELD_BRIDGE_TOKEN in your environment.'
      );
    }

    const parsedInterval = rawInterval ? Number.parseInt(rawInterval, 10) : 15_000;
    const controller = new AbortController();
    const shutdown = (): void => {
      controller.abort();
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
    try {
      await runBridgeLoop({
        cloudUrl,
        token,
        intervalMs: Number.isFinite(parsedInterval) ? parsedInterval : 15_000,
        once,
        signal: controller.signal
      });
    } finally {
      process.off('SIGINT', shutdown);
      process.off('SIGTERM', shutdown);
    }
    return;
  }

  throw new Error(`Unknown command "${command}". Run with --help for usage.`);
}

main().catch((err) => {
  console.error('[ProdWeld ERROR]', err instanceof Error ? err.message : err);
  process.exitCode = 1;
});
