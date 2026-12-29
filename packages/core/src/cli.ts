import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { buildRuleCatalog } from './exchange/catalog.js';
import { buildAndWriteDiscoveryFeed } from './exchange/discoveryFeed.js';
import { ingestFusionProposals } from './exchange/fusionProposals.js';
import { ingestGapProposals, promoteGap } from './exchange/gapQueue.js';
import {
  buildGapPromotionBatchPlan,
  verifyAndCloseImplementedGaps
} from './loops/promoteBatch.js';
import { runReproPatchLoop, type CandidateFileEdit } from './loops/reproPatchLoop.js';
import { ingestFalsePositives, resolveFalsePositive } from './exchange/fpQueue.js';
import {
  evaluateTaxonomyCoverage,
  renderTaxonomyMarkdown
} from './exchange/taxonomyCoverage.js';
import { mapAuditReportToExchangeReport } from './exchange/mapper.js';
import { discoverAuditors } from './registry/auditorLoader.js';
import {
  assertValidExchangeReport,
  AUDIT_EXCHANGE_SCHEMA_VERSION,
  type ExchangeFpStatus
} from './exchange/schema.js';
import { diffReports } from './report/diff.js';
import { renderDiffHtml, renderScorecardHtml } from './report/htmlRenderer.js';
import { renderOutreachBundle } from './report/outreachRenderer.js';
import { renderHtmlToPdf } from './report/pdfRenderer.js';
import { verifyPdfFile } from './report/pdfQualityVerifier.js';
import { renderSarif } from './report/sarifRenderer.js';
import {
  buildWeldedShutProofModel,
  writeWeldedShutProofArtifacts
} from './report/weldedShutProofRenderer.js';
import { renderCycloneDxSbom } from './report/sbomRenderer.js';
import {
  buildPrReviewSuggestionsPayload,
  renderPrCommentMarkdown
} from './report/prCommentRenderer.js';
import { renderCursorClaudeFixPlan } from './report/fixPlanRenderer.js';
import { renderRedTeamHuntPrompt } from './report/redTeamPromptRenderer.js';
import { checkBadgeEligibility, renderVerifiedBadge } from './report/badgeRenderer.js';
import { applyWeldShieldPublicTransform } from './report/sanitization.js';
import { sendWebhookAlert } from './report/webhookNotifier.js';
import { clampMaxPages } from './runner/routeCrawler.js';
import { extractDbSchemaGraph } from './analysis/schemaExtractor.js';
import { rollbackJournalById } from './autofix/rollbackJournal.js';
import { evaluateInvariants } from './invariants/invariantsEvaluator.js';
import { inferInvariantsFromArcContext, writeInvariantsFile } from './invariants/invariantsInfer.js';
import { validateInvariantsFile } from './invariants/invariantsSchema.js';
import { buildAppContextGraphV2 } from './runner/appContextGraph.js';
import { simulateKeystoneFix } from './runner/counterfactualSimulator.js';
import { runCorpusHarvest } from './calibration/corpusHarvester.js';
import { DEFAULT_IGNORE_DIRS, collectRepoFiles, loadProdWeldConfig, runAudit } from './runner/runAudit.js';
import { addSuppressionToFile } from './runner/suppressions.js';
import { runResearchSynthesisPipeline, type ResearchDiffSignal } from './loops/researchSynthesizer.js';
import { mineExternalRuleFeeds } from './calibration/ruleFeedMiner.js';
import { computeCisaKevDelta, fetchCisaKevCatalog, loadCisaKevSnapshot, saveCisaKevSnapshot } from './feeds/cisaKevClient.js';
import { finalizeFixLoop, startFixLoop, stepFixLoop } from './loops/fixLoop.js';
import { runAutoFixLoop } from './loops/autoFixLoop.js';
import { runClientPack } from './loops/clientPack.js';
import { runCanaryCheck } from './loops/canaryCheck.js';
import { parseProspectList, runProspectBatch } from './loops/prospectBatch.js';
import { runDriftWatch } from './loops/driftWatch.js';
import { scaffoldBlindSpotAuditor } from './loops/blindSpotScaffold.js';
import {
  indexCalibrationTimeline,
  regenerateCalibrationReport,
  runCalibrationReplay
} from './loops/livingLab.js';
import { mineFusionProposalsFromDir } from './calibration/fusionMiner.js';
import { loadOssWatchlist, mineOssBugPatterns } from './calibration/ossBugMiner.js';
import { runBridgeLoop } from './ui/cloudBridgeClient.js';
import { startDashboardServer } from './ui/dashboardServer.js';
import {
  formatHookOutputPayload,
  runPreShipGuard,
  type GuardMode,
  type GuardPhase
} from './mcp/guardRunner.js';
import {
  getHookTemplate,
  parseStdinHookPayload,
  type IdeHookTarget
} from './mcp/hookTemplates.js';
import { startStdioMcpServer } from './mcp/stdioServer.js';
import {
  PUBLIC_BENCHMARK_FORBIDDEN_PATTERNS,
  PUBLIC_BENCHMARK_MAX_GZIP_BYTES,
  PUBLIC_BENCHMARK_MAX_RAW_BYTES,
  validateWeldBenchPublicScorecard,
  type WeldBenchPublicScorecard
} from './calibration/publicBenchmarkSchema.js';
import { assertNoPrivateTerms } from './report/sanitization.js';
import type { AuditReport, AuditScope, AuditTier, BrowserEngineName } from './types.js';
import { installClientKit } from '../../client-kit/installClientKit.js';

function hasFlag(args: string[], flag: string): boolean {
  return args.includes(flag);
}

function getFlag(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1) return undefined;
  return args[idx + 1];
}

function getAllFlags(args: string[], flag: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === flag && args[i + 1]) {
      out.push(args[i + 1]!);
    }
  }
  return out;
}

function parseCsvFlag(raw: string | undefined): string[] | undefined {
  if (!raw) return undefined;
  const list = raw.split(',').map((s) => s.trim()).filter(Boolean);
  return list.length > 0 ? list : undefined;
}

function parseBrowsersFlag(args: string[]): BrowserEngineName[] | undefined {
  if (!hasFlag(args, '--browsers')) return undefined;
  const raw = getFlag(args, '--browsers');
  if (!raw || !raw.trim() || raw.trim().startsWith('--')) {
    throw new Error('--browsers requires a comma-separated list of engines: chromium, firefox, webkit.');
  }
  const valid = new Set<BrowserEngineName>(['chromium', 'firefox', 'webkit']);
  const out: BrowserEngineName[] = [];
  for (const part of raw.split(',')) {
    const clean = part.trim().toLowerCase() as BrowserEngineName;
    if (!clean) continue;
    if (!valid.has(clean)) {
      throw new Error(`Unsupported browser "${part}" in --browsers. Allowed: chromium, firefox, webkit.`);
    }
    if (!out.includes(clean)) out.push(clean);
  }
  if (out.length === 0) {
    throw new Error('--browsers requires at least one engine (chromium, firefox, or webkit).');
  }
  return out;
}

function parseRoutesFlag(raw: string | undefined): string[] | undefined {
  return parseCsvFlag(raw);
}

function parseConcurrencyFlag(raw: string | undefined): number | undefined {
  if (!raw) return undefined;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 1 ? Math.floor(n) : undefined;
}

function parseMaxPagesFlag(args: string[]): number | undefined {
  if (!hasFlag(args, '--max-pages')) return undefined;
  const raw = getFlag(args, '--max-pages');
  if (!raw || !raw.trim() || raw.trim().startsWith('--')) {
    throw new Error('--max-pages requires a numeric value between 1 and 15 (e.g. --max-pages 5).');
  }
  const n = Number(raw);
  if (!Number.isFinite(n)) {
    throw new Error(`--max-pages must be a valid finite number (received "${raw}").`);
  }
  return clampMaxPages(n);
}

function hasPublicModeFlag(args: string[]): boolean {
  return hasFlag(args, '--public') || hasFlag(args, '--weldshield');
}

function getRequiredFlagValue(args: string[], flag: string): string {
  const idx = args.indexOf(flag);
  const raw = idx === -1 ? undefined : args[idx + 1];
  if (!raw || !raw.trim() || raw.trim().startsWith('--')) {
    throw new Error(`${flag} requires a non-empty value.`);
  }
  return raw.trim();
}

function parseExchangeDirFlag(args: string[]): string | undefined {
  if (!hasFlag(args, '--exchange-dir')) return undefined;
  return path.resolve(getRequiredFlagValue(args, '--exchange-dir'));
}

function parseAuditFormatFlag(args: string[]): 'audit-exchange-v1' | undefined {
  if (!hasFlag(args, '--format')) return undefined;
  const raw = getRequiredFlagValue(args, '--format');
  if (raw !== 'audit-exchange-v1') {
    throw new Error(`Unsupported --format "${raw}". Allowed: audit-exchange-v1.`);
  }
  return raw;
}

function parseAuditTierFlag(args: string[]): AuditTier | undefined {
  if (!hasFlag(args, '--tier')) return undefined;
  const raw = getRequiredFlagValue(args, '--tier');
  if (raw !== 'fast' && raw !== 'push' && raw !== 'release') {
    throw new Error(`Invalid --tier "${raw}". Allowed: fast, push, release.`);
  }
  return raw;
}

const AUDIT_VALUE_FLAGS = new Set([
  '--repo',
  '--tier',
  '--url',
  '--dir',
  '--label',
  '--brand',
  '--routes',
  '--max-pages',
  '--concurrency',
  '--browsers',
  '--exclude',
  '--storage-state',
  '--fuzz-seed',
  '--changed-files',
  '--base-ref',
  '--git-history-limit',
  '--tenant-a-token',
  '--tenant-b-token',
  '--preview-url',
  '--preview-bypass-header-name',
  '--preview-bypass-header-value',
  '--format',
  '--out',
  '--exchange-dir',
  '--badge-url',
  '--webhook'
]);

function expandEqualsFlags(args: readonly string[]): string[] {
  const expanded: string[] = [];
  for (const arg of args) {
    if (arg === '--') {
      expanded.push(arg);
      continue;
    }
    if (arg.startsWith('--') && arg.includes('=')) {
      const eqIdx = arg.indexOf('=');
      expanded.push(arg.slice(0, eqIdx), arg.slice(eqIdx + 1));
      continue;
    }
    expanded.push(arg);
  }
  return expanded;
}

function extractAuditPositionalRepo(args: readonly string[]): string | undefined {
  const positionals: string[] = [];
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === '--') {
      for (let j = i + 1; j < args.length; j += 1) {
        positionals.push(args[j]!);
      }
      break;
    }
    if (arg.startsWith('--')) {
      if (arg === '--sbom') {
        const next = args[i + 1];
        if (next && !next.startsWith('--') && /\.(?:json|cdx|xml)$/i.test(next)) {
          i += 1;
        }
        continue;
      }
      if (AUDIT_VALUE_FLAGS.has(arg)) {
        i += 1;
      }
      continue;
    }
    positionals.push(arg);
  }
  if (positionals.length > 1) {
    throw new Error(
      `Unexpected extra positional argument "${positionals[1]}" for audit command.`
    );
  }
  return positionals[0];
}

function parseOutPathFlag(args: string[]): string | undefined {
  if (!hasFlag(args, '--out')) return undefined;
  return getRequiredFlagValue(args, '--out');
}

function parseStorageStateFlag(args: string[]): string | undefined {
  if (!hasFlag(args, '--storage-state')) return undefined;
  const raw = getFlag(args, '--storage-state');
  if (!raw || !raw.trim() || raw.trim().startsWith('--')) {
    throw new Error('--storage-state requires a valid file path argument (e.g. --storage-state ./auth-state.json).');
  }
  return path.resolve(raw);
}

function formatManifestBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function maybeEmitVerifiedBadge(
  report: AuditReport,
  outDir: string,
  scorecardUrl: string | undefined,
  label: string | undefined
): void {
  const eligibility = checkBadgeEligibility(report);
  if (!eligibility.eligible) {
    console.log(`[ProdWeld Badge] Omitted — ${eligibility.reason ?? 'Ineligible for Verified Clean badge.'}`);
    return;
  }
  const bundle = renderVerifiedBadge(report, {
    scorecardUrl,
    label: label ?? report.target.label
  });
  fs.mkdirSync(outDir, { recursive: true });
  const svgPath = path.join(outDir, 'verified-badge.svg');
  const mdPath = path.join(outDir, 'badge-embed.md');
  fs.writeFileSync(svgPath, bundle.svg, 'utf8');
  fs.writeFileSync(mdPath, bundle.embedMarkdown, 'utf8');
  console.log(`Generated Verified Badge: ${svgPath}`);
  console.log(`Generated Badge Embed Guide: ${mdPath}`);
}

function printSummary(report: AuditReport, outDir: string): void {
  const { summary } = report;
  console.log(`\n=== ProdWeld Scorecard: ${report.target.label} ===`);
  console.log(`Score: ${summary.score}/100  Grade: ${summary.grade}  Status: ${summary.status}`);
  console.log(`P0: ${summary.p0Count} | P1: ${summary.p1Count} | P2: ${summary.p2Count} | Checks: ${summary.totalChecksEvaluated}`);
  console.log(`Auditors: ${summary.auditorsRun} run (${summary.auditorsPassed} pass, ${summary.auditorsFailed} fail, ${summary.auditorsSkipped} skip, ${summary.auditorsErrored} error)`);
  console.log(`Artifacts: ${outDir}\n`);
}

function printUsage(): void {
  console.log(`ProdWeld CLI — Self-Expanding, Anti-False-Green Audit Engine & 6 Software Loops

Core Audits:
  audit [--repo path] [--tier fast|push|release] [--url url | --dir staticDir] [--routes /,/pricing] [--crawl] [--max-pages N] [--concurrency N] [--browsers chromium,firefox,webkit] [--perf-budget] [--check-print] [--exclude dir] [--storage-state path] [--online] [--semgrep] [--export-graph] [--strict-cve] [--bola] [--trust-target-scripts] [--public | --weldshield] [--format audit-exchange-v1] [--exchange-dir dir] [--out path]
  check:fast [repoPath] [--changed-files a,b] [--base-ref ref] [--git-history-limit N] [--verify-secrets] [--export-graph] [--strict-cve] [--trust-target-scripts] [--exclude dir] [--out dir] [--public | --weldshield] [--sarif] [--pr-comment] [--format audit-exchange-v1] [--exchange-dir dir]
  check:push [repoPath] [--changed-files a,b] [--base-ref ref] [--git-history-limit N] [--verify-secrets] [--export-graph] [--strict-cve] [--trust-target-scripts] [--exclude dir] [--out dir] [--online] [--semgrep] [--public | --weldshield] [--sarif] [--pr-comment] [--format audit-exchange-v1] [--exchange-dir dir]
  check:release [--repo path] [--url url | --dir staticDir] [--routes /,/pricing] [--crawl] [--max-pages N] [--concurrency N] [--browsers chromium,firefox,webkit] [--perf-budget] [--check-print] [--changed-files a,b] [--base-ref ref] [--git-history-limit N] [--verify-secrets] [--export-graph] [--strict-cve] [--bola] [--trust-target-scripts] [--exclude dir] [--out dir] [--storage-state path] [--online] [--semgrep] [--public | --weldshield] [--pdf] [--sarif] [--pr-comment] [--fix-plan] [--red-team] [--badge] [--badge-url url] [--webhook url] [--format audit-exchange-v1] [--exchange-dir dir]
  suppress --bug-class <id> --reason "<why>" --owner "<team>" --expires <YYYY-MM-DD> [--file <relPath>] [--repo <path>]
  invariants:infer [--repo <path>] [--out <file>] [--write] [--json]
  invariants:check [--repo <path>] [--invariants <file>] [--strict-cve] [--json]
  patch:rollback --journal <journalId> [--repo <path>] [--force] [--json]
  keystone:simulate --target <fileOrNodeId[,target2]> [--repo <path>] [--recipe <id[,id2]>] [--strict-cve] [--json]
  --list-rules [--format json] [--exchange-dir dir]
  taxonomy:report [--format json]
  ingest-gaps --from <path-to-gaps.json> [--exchange-dir dir]
  promote-gap <gapId> [--exchange-dir dir] [--bug-class <id>] [--auditor-id <id>]
  promote:batch --plan [--include-in-lane] [--exchange-dir dir] [--out dir]
  promote:batch --verify-close [--gap-ids id1,id2] [--exchange-dir dir]
  report-fp --from <path-to-fps.json> [--exchange-dir dir]
  resolve-fp <fpId> [--status resolved|confirmed-fix|wont-fix] [--exchange-dir dir]
  canary --url <url> [--www-redirect] [--expect-corp /og-image.png,/verified-badge.svg] [--allowed-origins https://a.com] [--json]
  client:pack --client "<Name>" [--package "<Pkg>"] [--repo path] [--url url | --dir staticDir] [--routes /,/pricing] [--crawl] [--max-pages N] [--concurrency N] [--online] [--semgrep] [--storage-state path] [--badge-url url] [--no-pdf] [--out dir]
  diff <before.json> <after.json> [--out dir] [--pdf]
  guard [--file <path> | --staged | --stdin-hook <claude|cursor>] [--phase pre-tool|post-edit|pre-commit] [--auto-heal] [--json] [--repo <path>]
  init-hooks --ide <claude|cursor|windsurf|antigravity|git> [--write] [--repo <path>]
  mcp [--allowed-root <path>]
  bench:verify [--file <path>] [--json]
  init-client-kit <targetRepoPath>

Software Loops:
  loop:start [--repo path] [--url url | --dir staticDir] [--routes /,/pricing] [--concurrency N] [--out dir]
  loop:step [--out dir]
  loop:finalize [--out dir] [--no-pdf]
  autofix <repoPath> [--dir staticDir] [--apply]
  prospect <url> [--client Name] [--repo path] [--routes /,/pricing] [--crawl] [--max-pages N] [--concurrency N] [--out dir] [--storage-state path] [--online] [--public | --weldshield] [--fix-plan] [--red-team] [--badge] [--badge-url url]
  prospect:batch <listFile> [--out dir] [--crawl] [--max-pages N] [--concurrency N] [--public | --weldshield] [--no-pdf]
  watch [--url url | --dir staticDir] [--routes /,/pricing] [--state file] [--out dir] [--webhook url]
  blindspot:add --id <kebab> --scope repo|url --tier fast|push|release --bug-class <kebab> --title "<title>" [--dry-run]
  lab:index --repo <path> [--deploys <json>] [--target-id <id>] [--max-commits N] --out <timeline.json>
  lab:replay --timeline <timeline.json> [--repo <path>] [--max-pairs 25] [--anchors 8] [--concurrency 2] [--cache dir] [--out dir]
  lab:report --in <runDir> [--out dir]
  lab:mine [--watchlist <path>] [--online] [--ingest] [--exchange-dir <dir>] [--out <dir>]
  corpus-harvest [--max-repos N] [--max-urls N] [--online] [--ingest] [--exchange-dir <dir>] [--out <dir>]
  fusion:mine --in <reportsDir> [--min-count N] [--ingest] [--exchange-dir <dir>]
  discovery:classify [--exchange-dir <dir>] [--corpus-summary <path>]
  research:synthesize --signals <signals.json> [--out <dir>] [--write]
  feed:mine [--online] [--kev-state <file>] [--ingest] [--exchange-dir <dir>]
  loop:patch --workspace <dir> --edits <edits.json> [--bug-class <id>] [--max-lines N] [--max-files N]
  ui [--port 4310 | --prefer-port 4310] [--companion-origin https://host] [--exchange-dir dir] [--data-dir path] [--workspace-root path] [--block-private-targets] [--ui-dir path]
`);
}

async function runAuditCliCommand(params: {
  mode: 'audit' | 'check:fast' | 'check:push' | 'check:release';
  rest: string[];
}): Promise<void> {
  const { mode } = params;
  const rest = expandEqualsFlags(params.rest);
  const format = parseAuditFormatFlag(rest);
  const rawOut = parseOutPathFlag(rest);
  const exchangeDir = parseExchangeDirFlag(rest);
  const explicitTier = mode === 'audit' ? parseAuditTierFlag(rest) : undefined;

  const firstPositional = extractAuditPositionalRepo(rest);
  const url = mode === 'audit' && hasFlag(rest, '--url') ? getRequiredFlagValue(rest, '--url') : getFlag(rest, '--url');
  const staticDir = mode === 'audit' && hasFlag(rest, '--dir') ? getRequiredFlagValue(rest, '--dir') : getFlag(rest, '--dir');
  const hasUrlOrDir = Boolean(url || staticDir);

  const explicitRepo =
    mode === 'audit' && hasFlag(rest, '--repo')
      ? getRequiredFlagValue(rest, '--repo')
      : getFlag(rest, '--repo');

  const repoPath =
    mode === 'audit'
      ? (explicitRepo ?? firstPositional ?? (hasUrlOrDir ? undefined : '.'))
      : (explicitRepo ?? firstPositional ?? '.');

  const tier: AuditTier =
    mode === 'check:fast'
      ? 'fast'
      : mode === 'check:push'
        ? 'push'
        : mode === 'check:release'
          ? 'release'
          : (explicitTier ?? (hasUrlOrDir ? 'release' : 'push'));

  const label = getFlag(rest, '--label');
  const routes = parseRoutesFlag(getFlag(rest, '--routes'));
  const crawl = hasFlag(rest, '--crawl');
  const cliMaxPages = parseMaxPagesFlag(rest);
  const concurrency = parseConcurrencyFlag(getFlag(rest, '--concurrency'));
  const wantPdf = hasFlag(rest, '--pdf');
  const online = hasFlag(rest, '--online');
  const semgrep = hasFlag(rest, '--semgrep');
  const publicMode = hasPublicModeFlag(rest);
  const wantRedTeam = hasFlag(rest, '--red-team');
  const cliStorageStatePath = parseStorageStateFlag(rest);
  const cliBrowsers = parseBrowsersFlag(rest);
  const cliPerfBudget = hasFlag(rest, '--perf-budget');
  const cliCheckPrint = hasFlag(rest, '--check-print');
  const cliFuzz = hasFlag(rest, '--fuzz');
  const cliFuzzSeed = hasFlag(rest, '--fuzz-seed') ? getRequiredFlagValue(rest, '--fuzz-seed') : undefined;
  const changedFiles = parseCsvFlag(getFlag(rest, '--changed-files'));
  const baseRef = hasFlag(rest, '--base-ref') ? getRequiredFlagValue(rest, '--base-ref') : undefined;
  const rawGitLimit = getFlag(rest, '--git-history-limit');
  const gitHistoryLimit =
    rawGitLimit !== undefined && Number.isFinite(Number(rawGitLimit)) && Number(rawGitLimit) >= 0
      ? Math.floor(Number(rawGitLimit))
      : undefined;
  const verifySecrets = hasFlag(rest, '--verify-secrets');
  const exportGraph = hasFlag(rest, '--export-graph');
  const strictCve = hasFlag(rest, '--strict-cve');
  const bola = hasFlag(rest, '--bola');
  const trustTargetScripts = hasFlag(rest, '--trust-target-scripts');
  const tenantAToken = getFlag(rest, '--tenant-a-token');
  const tenantBToken = getFlag(rest, '--tenant-b-token');
  const previewUrl = getFlag(rest, '--preview-url');
  const previewBypassHeaderName = getFlag(rest, '--preview-bypass-header-name');
  const previewBypassHeaderValue =
    getFlag(rest, '--preview-bypass-header-value') ??
    process.env.PRODWELD_PREVIEW_BYPASS_HEADER_VALUE;

  const cfg = repoPath ? await loadProdWeldConfig(repoPath) : {};
  const effectiveCrawl = tier === 'release' && (crawl || Boolean(cfg.crawl));
  const cfgMaxPages = cfg.maxPages !== undefined ? clampMaxPages(cfg.maxPages) : undefined;
  const maxPages = cliMaxPages ?? cfgMaxPages;
  const effectiveBrowsers = cliBrowsers ?? cfg.browsers;
  const effectivePerfBudget =
    tier === 'release' &&
    (cliPerfBudget || Boolean(cfg.perfBudget) || Boolean(cfg.capabilities?.perfBudget));
  const effectiveCheckPrint =
    tier === 'release' &&
    (cliCheckPrint || Boolean(cfg.checkPrint) || Boolean(cfg.capabilities?.hasPrint));
  const extraExcludes = getAllFlags(rest, '--exclude');
  const ignoreDirs = cfg.ignoreDirs
    ? [...cfg.ignoreDirs, ...extraExcludes]
    : extraExcludes.length > 0
      ? [...DEFAULT_IGNORE_DIRS, ...extraExcludes]
      : undefined;

  const cfgStorageStatePath =
    repoPath && cfg.storageStatePath !== undefined
      ? cfg.storageStatePath.trim().length > 0
        ? path.resolve(path.resolve(repoPath), cfg.storageStatePath)
        : cfg.storageStatePath
      : undefined;
  const storageStatePath = tier === 'release' ? (cliStorageStatePath ?? cfgStorageStatePath) : undefined;

  if (format === 'audit-exchange-v1') {
    const scratchOutDir = fs.mkdtempSync(path.join(os.tmpdir(), 'prodweld-exchange-audit-'));
    let report: AuditReport;
    try {
      report = await runAudit({
        label,
        brand: getFlag(rest, '--brand') ?? cfg.brand ?? 'ProdWeld',
        tier,
        ...(repoPath ? { repoPath } : {}),
        url,
        staticDir,
        routes,
        ...(effectiveCrawl ? { crawl: true } : {}),
        ...(maxPages !== undefined ? { maxPages } : {}),
        concurrency,
        ...(effectiveBrowsers ? { browsers: effectiveBrowsers } : {}),
        ...(effectivePerfBudget ? { perfBudget: true } : {}),
        ...(effectiveCheckPrint ? { checkPrint: true } : {}),
        ...(cliFuzz && tier === 'release' ? { fuzz: true } : {}),
        ...(cliFuzzSeed ? { fuzzSeed: cliFuzzSeed } : {}),
        ...(changedFiles ? { changedFiles } : {}),
        ...(baseRef ? { baseRef } : {}),
        ...(gitHistoryLimit !== undefined ? { gitHistoryLimit } : {}),
        ...(verifySecrets ? { verifySecrets: true } : {}),
        ...(exportGraph ? { exportGraph: true } : {}),
        ...(strictCve ? { strictCve: true } : {}),
        ...(bola ? { bola: true } : {}),
        trustTargetScripts,
        ...(tenantAToken ? { tenantAToken } : {}),
        ...(tenantBToken ? { tenantBToken } : {}),
        ...(previewUrl ? { previewUrl } : {}),
        ...(previewBypassHeaderName ? { previewBypassHeaderName } : {}),
        ...(previewBypassHeaderValue ? { previewBypassHeaderValue } : {}),
        ...(cfg.capabilities ? { capabilities: cfg.capabilities } : {}),
        online: tier === 'fast' ? false : (online || Boolean(cfg.online)),
        semgrep: tier === 'fast' ? false : (semgrep || Boolean(cfg.semgrep)),
        ...(storageStatePath !== undefined ? { storageStatePath } : {}),
        ...(tier === 'release' && cfg.smokeFlows !== undefined ? { smokeFlows: cfg.smokeFlows } : {}),
        outDir: scratchOutDir,
        ...(ignoreDirs ? { ignoreDirs } : {}),
        ...(cfg.ignoreFiles ? { ignoreFiles: cfg.ignoreFiles } : {})
      });
    } finally {
      fs.rmSync(scratchOutDir, { recursive: true, force: true });
    }

    const outputReport = publicMode ? applyWeldShieldPublicTransform(report) : report;
    const ruleCatalog = await buildRuleCatalog({ ...(exchangeDir ? { exchangeDir } : {}) });
    const exchangeReport = assertValidExchangeReport(
      mapAuditReportToExchangeReport(outputReport, { ruleCatalog })
    );

    if (!rawOut) {
      console.log(JSON.stringify(exchangeReport, null, 2));
    } else {
      const hasTrailingSep = rawOut.endsWith('/') || rawOut.endsWith('\\');
      const resolvedOut = path.resolve(rawOut);
      const isExistingDir = fs.existsSync(resolvedOut) && fs.statSync(resolvedOut).isDirectory();
      const targetFile =
        hasTrailingSep || isExistingDir
          ? path.join(resolvedOut, 'audit-exchange.json')
          : resolvedOut;
      fs.mkdirSync(path.dirname(targetFile), { recursive: true });
      fs.writeFileSync(targetFile, `${JSON.stringify(exchangeReport, null, 2)}\n`, 'utf8');
      console.log(`Wrote audit-exchange/v1 report: ${targetFile}`);
    }

    const minScore = cfg.thresholds?.minScore ?? 0;
    const maxP0 = cfg.thresholds?.maxP0 ?? 0;
    const maxP1 = cfg.thresholds?.maxP1 ?? 0;
    if (
      report.summary.status === 'FAIL' ||
      report.summary.score < minScore ||
      report.summary.p0Count > maxP0 ||
      report.summary.p1Count > maxP1
    ) {
      process.exitCode = 1;
    }
    return;
  }

  const outDir = path.resolve(rawOut ?? path.join('out', `audit-${tier}`));
  const report = await runAudit({
    label,
    brand: getFlag(rest, '--brand') ?? cfg.brand ?? 'ProdWeld',
    tier,
    ...(repoPath ? { repoPath } : {}),
    url,
    staticDir,
    routes,
    ...(effectiveCrawl ? { crawl: true } : {}),
    ...(maxPages !== undefined ? { maxPages } : {}),
    concurrency,
    ...(effectiveBrowsers ? { browsers: effectiveBrowsers } : {}),
    ...(effectivePerfBudget ? { perfBudget: true } : {}),
    ...(effectiveCheckPrint ? { checkPrint: true } : {}),
    ...(cliFuzz && tier === 'release' ? { fuzz: true } : {}),
    ...(cliFuzzSeed ? { fuzzSeed: cliFuzzSeed } : {}),
    ...(changedFiles ? { changedFiles } : {}),
    ...(baseRef ? { baseRef } : {}),
    ...(gitHistoryLimit !== undefined ? { gitHistoryLimit } : {}),
    ...(verifySecrets ? { verifySecrets: true } : {}),
    ...(exportGraph ? { exportGraph: true } : {}),
    ...(strictCve ? { strictCve: true } : {}),
    ...(bola ? { bola: true } : {}),
    trustTargetScripts,
    ...(tenantAToken ? { tenantAToken } : {}),
    ...(tenantBToken ? { tenantBToken } : {}),
    ...(previewUrl ? { previewUrl } : {}),
    ...(previewBypassHeaderName ? { previewBypassHeaderName } : {}),
    ...(previewBypassHeaderValue ? { previewBypassHeaderValue } : {}),
    ...(cfg.capabilities ? { capabilities: cfg.capabilities } : {}),
    online: tier === 'fast' ? false : (online || Boolean(cfg.online)),
    semgrep: tier === 'fast' ? false : (semgrep || Boolean(cfg.semgrep)),
    ...(storageStatePath !== undefined ? { storageStatePath } : {}),
    ...(tier === 'release' && cfg.smokeFlows !== undefined ? { smokeFlows: cfg.smokeFlows } : {}),
    outDir,
    ...(ignoreDirs ? { ignoreDirs } : {}),
    ...(cfg.ignoreFiles ? { ignoreFiles: cfg.ignoreFiles } : {})
  });

  const outputReport = publicMode ? applyWeldShieldPublicTransform(report) : report;

  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, 'scorecard.json'), JSON.stringify(outputReport, null, 2), 'utf8');
  const html = renderScorecardHtml(outputReport, publicMode ? { publicMode: true } : undefined);
  fs.writeFileSync(path.join(outDir, 'scorecard.html'), html, 'utf8');
  if (wantPdf) {
    const pdfPath = path.join(outDir, 'scorecard.pdf');
    await renderHtmlToPdf(html, pdfPath);
    if (effectiveCheckPrint) {
      const pdfCheck = verifyPdfFile(pdfPath);
      if (!pdfCheck.ok) {
        throw new Error(`PDF quality check failed for ${pdfPath}: ${pdfCheck.issues.join('; ')}`);
      }
    }
  }
  if (rest.includes('--sarif')) {
    fs.writeFileSync(path.join(outDir, 'scorecard.sarif'), renderSarif(outputReport), 'utf8');
  }
  if (hasFlag(rest, '--sbom') && repoPath) {
    const sbomFlagVal = getFlag(rest, '--sbom');
    const sbomPath =
      sbomFlagVal && !sbomFlagVal.startsWith('--') && /\.(?:json|cdx|xml)$/i.test(sbomFlagVal)
        ? path.resolve(sbomFlagVal)
        : path.join(outDir, 'sbom.cdx.json');
    const repoFiles = collectRepoFiles(path.resolve(repoPath), ignoreDirs ?? DEFAULT_IGNORE_DIRS, cfg.ignoreFiles ?? []);
    const bom = renderCycloneDxSbom(repoFiles, { appName: label ?? report.target.label });
    fs.mkdirSync(path.dirname(sbomPath), { recursive: true });
    fs.writeFileSync(sbomPath, `${JSON.stringify(bom, null, 2)}\n`, 'utf8');
    console.log(`Generated CycloneDX 1.5 SBOM (${bom.components.length} components): ${sbomPath}`);
  }
  if (rest.includes('--pr-comment')) {
    fs.writeFileSync(path.join(outDir, 'pr-comment.md'), renderPrCommentMarkdown(outputReport), 'utf8');
    fs.writeFileSync(
      path.join(outDir, 'pr-review-suggestions.json'),
      `${JSON.stringify(buildPrReviewSuggestionsPayload(outputReport), null, 2)}\n`,
      'utf8'
    );
  }
  if (rest.includes('--fix-plan')) {
    fs.writeFileSync(path.join(outDir, 'CURSOR_CLAUDE_FIX_PLAN.md'), renderCursorClaudeFixPlan(outputReport), 'utf8');
  }
  if (wantRedTeam) {
    fs.writeFileSync(path.join(outDir, 'RED_TEAM_HUNT.md'), renderRedTeamHuntPrompt(outputReport), 'utf8');
  }
  if (tier === 'release' && hasFlag(rest, '--badge')) {
    maybeEmitVerifiedBadge(outputReport, outDir, getFlag(rest, '--badge-url'), label);
  }
  const webhookUrl = getFlag(rest, '--webhook');
  if (webhookUrl) {
    const hookRes = await sendWebhookAlert(webhookUrl, outputReport);
    console.log(`Webhook alert (${hookRes.kind}): HTTP ${hookRes.status}`);
  }

  printSummary(outputReport, outDir);

  const minScore = cfg.thresholds?.minScore ?? 0;
  const maxP0 = cfg.thresholds?.maxP0 ?? 0;
  const maxP1 = cfg.thresholds?.maxP1 ?? 0;
  if (
    report.summary.status === 'FAIL' ||
    report.summary.score < minScore ||
    report.summary.p0Count > maxP0 ||
    report.summary.p1Count > maxP1
  ) {
    process.exitCode = 1;
  }
}

async function main(): Promise<void> {
  const rawArgs = process.argv.slice(2);
  const [command, ...rest] = rawArgs;
  if (!command || command === '--help' || command === '-h') {
    printUsage();
    return;
  }

  if (rawArgs.includes('--list-rules') || command === 'list-rules' || rawArgs.some((a) => a.startsWith('--list-rules='))) {
    const expandedListArgs = expandEqualsFlags(rawArgs);
    let listFormat = 'json';
    let exchangeDir: string | undefined;

    for (let i = 0; i < expandedListArgs.length; i += 1) {
      const arg = expandedListArgs[i]!;
      if (i === 0 && arg === 'list-rules') {
        continue;
      }
      if (arg === '--list-rules') {
        continue;
      }
      if (arg === '--format') {
        const next = expandedListArgs[i + 1];
        if (!next || !next.trim() || next.trim().startsWith('--')) {
          throw new Error('--format requires a non-empty value (allowed: json).');
        }
        if (next.trim() !== 'json') {
          throw new Error(`Unsupported --format "${next.trim()}" for --list-rules. Allowed: json.`);
        }
        listFormat = next.trim();
        i += 1;
        continue;
      }
      if (arg === '--exchange-dir') {
        const next = expandedListArgs[i + 1];
        if (!next || !next.trim() || next.trim().startsWith('--')) {
          throw new Error('--exchange-dir requires a non-empty directory path.');
        }
        exchangeDir = path.resolve(next.trim());
        i += 1;
        continue;
      }
      throw new Error(
        `Conflicting or unsupported argument "${arg}" with --list-rules. Usage: prodweld --list-rules [--format json] [--exchange-dir <dir>]`
      );
    }

    if (listFormat !== 'json') {
      throw new Error(`Unsupported --format "${listFormat}" for --list-rules. Allowed: json.`);
    }
    const ruleCatalog = await buildRuleCatalog({ ...(exchangeDir ? { exchangeDir } : {}) });
    console.log(
      JSON.stringify(
        {
          schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
          ruleCatalog
        },
        null,
        2
      )
    );
    return;
  }

  if (command === 'audit' || command === 'check:fast' || command === 'check:push' || command === 'check:release') {
    await runAuditCliCommand({ mode: command, rest });
    return;
  }

  if (command === 'taxonomy:report') {
    const taxArgs = expandEqualsFlags(rest);
    let outputFormat: 'markdown' | 'json' = 'markdown';
    for (let i = 0; i < taxArgs.length; i += 1) {
      const arg = taxArgs[i]!;
      if (arg === '--format') {
        const next = taxArgs[i + 1];
        if (!next || !next.trim() || next.trim().startsWith('--')) {
          throw new Error('--format requires a non-empty value (allowed: json, markdown).');
        }
        const normalized = next.trim().toLowerCase();
        if (normalized === 'json') {
          outputFormat = 'json';
        } else if (normalized === 'markdown' || normalized === 'md') {
          outputFormat = 'markdown';
        } else {
          throw new Error(`Unsupported --format "${next.trim()}" for taxonomy:report. Allowed: json, markdown.`);
        }
        i += 1;
        continue;
      }
      throw new Error(
        `Unsupported argument "${arg}" for taxonomy:report. Usage: prodweld taxonomy:report [--format json]`
      );
    }

    const discovered = await discoverAuditors();
    const auditorIds = discovered.map((a) => a.id);
    const bugClasses = [...new Set(discovered.flatMap((a) => a.bugClasses))];
    const report = evaluateTaxonomyCoverage({ auditorIds, bugClasses });
    if (outputFormat === 'json') {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(renderTaxonomyMarkdown(report));
    }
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

    let proposals: unknown[];
    if (Array.isArray(parsed)) {
      proposals = parsed;
    } else if (
      parsed !== null &&
      typeof parsed === 'object' &&
      Array.isArray((parsed as Record<string, unknown>).proposals)
    ) {
      proposals = (parsed as { proposals: unknown[] }).proposals;
    } else {
      throw new Error(
        `Invalid gap proposals payload in "${fromPath}": expected a JSON array or an object with a "proposals" array.`
      );
    }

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
    const wantPlan = hasFlag(batchArgs, '--plan');
    const wantVerifyClose = hasFlag(batchArgs, '--verify-close');
    if (wantPlan === wantVerifyClose) {
      throw new Error(
        'Usage: prodweld promote:batch --plan [--include-in-lane] [--exchange-dir <dir>] [--out <dir>] | prodweld promote:batch --verify-close [--gap-ids id1,id2] [--exchange-dir <dir>]'
      );
    }

    if (wantPlan) {
      const includeInLane = hasFlag(batchArgs, '--include-in-lane');
      const outDir = getFlag(batchArgs, '--out');
      const plan = await buildGapPromotionBatchPlan({
        ...(exchangeDir ? { exchangeDir } : {}),
        ...(outDir ? { outDir: path.resolve(outDir) } : {}),
        includeInLane,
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
        if (plan.planJsonPath) console.log(`JSON: ${plan.planJsonPath}`);
        if (plan.planMarkdownPath) console.log(`Plan: ${plan.planMarkdownPath}`);
        console.log('');
      }
      return;
    }

    const gapIds = parseCsvFlag(getFlag(batchArgs, '--gap-ids'));
    const verifyRes = await verifyAndCloseImplementedGaps({
      ...(exchangeDir ? { exchangeDir } : {}),
      ...(gapIds ? { gapIds } : {})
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

  if (command === 'report-fp') {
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

    let proposals: unknown[];
    if (Array.isArray(parsed)) {
      proposals = parsed;
    } else if (
      parsed !== null &&
      typeof parsed === 'object' &&
      Array.isArray((parsed as Record<string, unknown>).proposals)
    ) {
      proposals = (parsed as { proposals: unknown[] }).proposals;
    } else if (
      parsed !== null &&
      typeof parsed === 'object' &&
      Array.isArray((parsed as Record<string, unknown>).fps)
    ) {
      proposals = (parsed as { fps: unknown[] }).fps;
    } else {
      throw new Error(
        `Invalid false-positive proposals payload in "${fromPath}": expected a JSON array or an object with a "proposals" array.`
      );
    }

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

  if (command === 'canary') {
    const targetUrl = getFlag(rest, '--url') ?? (rest[0] && !rest[0].startsWith('--') ? rest[0] : undefined);
    if (!targetUrl) {
      throw new Error('Usage: prodweld canary --url <url> [--www-redirect] [--expect-corp /og-image.png,/verified-badge.svg] [--allowed-origins https://a.com] [--json]');
    }
    const wwwRedirect = hasFlag(rest, '--www-redirect');
    const expectCorp = parseCsvFlag(getFlag(rest, '--expect-corp'));
    const allowedOrigins = parseCsvFlag(getFlag(rest, '--allowed-origins'));
    const jsonMode = hasFlag(rest, '--json');

    const result = await runCanaryCheck({
      url: targetUrl,
      wwwRedirect,
      ...(expectCorp ? { expectCorp } : {}),
      ...(allowedOrigins ? { allowedOrigins } : {})
    });

    if (jsonMode) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(`\n=== ProdWeld Live Canary: ${result.baseUrl} ===`);
      for (const check of result.checks) {
        console.log(`  [${check.ok ? 'PASS' : 'FAIL'}] ${check.name} — ${check.detail}`);
      }
      console.log(result.ok ? '\nALL CANARY CHECKS PASSED.\n' : '\nCANARY CHECK FAILED.\n');
    }
    if (!result.ok) process.exitCode = 1;
    return;
  }

  if (command === 'loop:start') {
    const repoPath = getFlag(rest, '--repo') ?? '.';
    const cfg = await loadProdWeldConfig(repoPath);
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

  if (command === 'autofix') {
    const repoPath = rest[0] && !rest[0].startsWith('--') ? rest[0] : (getFlag(rest, '--repo') ?? '.');
    const cfg = await loadProdWeldConfig(repoPath);
    const apply = rest.includes('--apply');
    const res = await runAutoFixLoop({
      repoPath,
      staticDir: getFlag(rest, '--dir'),
      apply,
      ignoreDirs: cfg.ignoreDirs,
      ignoreFiles: cfg.ignoreFiles
    });
    console.log(`\n=== ProdWeld Auto-Fix (${res.mode}) ===`);
    console.log(`Planned: ${res.plannedFixes.length} | Applied: ${res.appliedFixes.length} | Manual Required: ${res.manualRequired.length}`);
    for (const f of apply ? res.appliedFixes : res.plannedFixes) {
      console.log(`  [${f.kind}] ${f.filePath}: ${f.description}`);
    }
    if (res.resolvedByAutoFix !== undefined) {
      console.log(`Re-verify: ${res.findingsBefore} -> ${res.findingsAfter} findings (${res.resolvedByAutoFix} resolved automatically)\n`);
    } else {
      console.log('Dry-run only. Re-run with --apply to write safe mechanical fixes.\n');
    }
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
    const cfg = repoPath ? await loadProdWeldConfig(repoPath) : undefined;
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
    const cfg = repoPath ? await loadProdWeldConfig(repoPath) : undefined;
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
    const listFile = rest[0];
    if (!listFile || listFile.startsWith('--')) {
      throw new Error('Usage: prodweld prospect:batch <listFile> [--out dir] [--crawl] [--max-pages N] [--concurrency N] [--public | --weldshield] [--no-pdf]');
    }
    const content = fs.readFileSync(path.resolve(listFile), 'utf8');
    const entries = parseProspectList(content);
    if (entries.length === 0) {
      throw new Error(`No prospect URLs found in "${listFile}".`);
    }
    const crawl = hasFlag(rest, '--crawl');
    const maxPages = parseMaxPagesFlag(rest);
    const publicMode = hasPublicModeFlag(rest);
    const outDir = path.resolve(getFlag(rest, '--out') ?? path.join('out', 'prospect-batch'));
    const res = await runProspectBatch({
      entries,
      outDir,
      concurrency: parseConcurrencyFlag(getFlag(rest, '--concurrency')),
      renderPdf: !rest.includes('--no-pdf'),
      ...(crawl ? { crawl: true } : {}),
      ...(maxPages !== undefined ? { maxPages } : {}),
      ...(publicMode ? { publicMode: true } : {})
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
    const exchangeDir = parseExchangeDirFlag(mineArgs);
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

  if (command === 'corpus-harvest') {
    const harvestArgs = expandEqualsFlags(rest);
    const maxRepos = Number.parseInt(getFlag(harvestArgs, '--max-repos') ?? '6', 10);
    const maxUrls = Number.parseInt(getFlag(harvestArgs, '--max-urls') ?? '10', 10);
    const online = hasFlag(harvestArgs, '--online');
    const shouldIngest = hasFlag(harvestArgs, '--ingest');
    const exchangeDir = parseExchangeDirFlag(harvestArgs);
    const outDir = path.resolve(getFlag(harvestArgs, '--out') ?? 'calibration');

    const summary = await runCorpusHarvest({
      maxRepos: Number.isFinite(maxRepos) ? maxRepos : 6,
      maxUrls: Number.isFinite(maxUrls) ? maxUrls : 10,
      online,
      ingest: shouldIngest,
      outDir,
      ...(exchangeDir ? { exchangeDir } : {})
    });

    console.log(
      `WeldCorpus Harvest: repos=${summary.reposScanned}/${summary.reposConfigured}, urls=${summary.passiveUrlsAudited}, ghsa=${summary.ghsaAdvisoriesAnalyzed} (${summary.ghsaUncoveredClusters} uncovered), arbiter=${summary.findingsConfirmed} confirmed / ${summary.findingsOverturnedByArbiter} overturned`
    );
    for (const w of summary.warnings) {
      console.warn(`  [WARN] ${w}`);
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
    const minCount = Number.parseInt(getFlag(mineArgs, '--min-count') ?? '2', 10);
    const shouldIngest = hasFlag(mineArgs, '--ingest');
    const exchangeDir = parseExchangeDirFlag(mineArgs) ?? path.resolve('audit-exchange');

    const { reportsScanned, proposals } = mineFusionProposalsFromDir(inDir, {
      minCoOccurrences: Number.isFinite(minCount) && minCount >= 1 ? minCount : 2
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

  if (command === 'discovery:classify') {
    const classArgs = expandEqualsFlags(rest);
    const exchangeDir = parseExchangeDirFlag(classArgs) ?? path.resolve('audit-exchange');
    const corpusSummaryFlag = getFlag(classArgs, '--corpus-summary');
    if (corpusSummaryFlag) {
      const srcPath = path.resolve(corpusSummaryFlag);
      if (fs.existsSync(srcPath)) {
        const destDir = path.resolve('calibration');
        fs.mkdirSync(destDir, { recursive: true });
        const destPath = path.join(destDir, 'corpusBenchmark.json');
        if (srcPath !== destPath) {
          fs.copyFileSync(srcPath, destPath);
        }
      }
    }
    const { feed, jsonPath, digestPath } = await buildAndWriteDiscoveryFeed({ exchangeDir });
    console.log(
      `Discovery Classifier: total=${feed.summary.total}, new=${feed.summary.newAuditorCandidates}, upgrade=${feed.summary.existingAuditorUpgrades}, covered=${feed.summary.alreadyCoveredAliases}, noise=${feed.summary.outOfScopeNoise}`
    );
    console.log(`Artifacts: ${jsonPath} | ${digestPath}`);
    return;
  }

  if (command === 'diff') {
    const [beforePath, afterPath] = rest;
    if (!beforePath || !afterPath) {
      throw new Error('Usage: prodweld diff <before.json> <after.json> [--out dir] [--pdf] [--proof-card] [--public]');
    }
    const outDir = path.resolve(getFlag(rest, '--out') ?? path.join('out', 'diff'));
    const before = JSON.parse(fs.readFileSync(path.resolve(beforePath), 'utf8')) as AuditReport;
    const after = JSON.parse(fs.readFileSync(path.resolve(afterPath), 'utf8')) as AuditReport;
    const isPublic = rest.includes('--public');
    const diff = diffReports(
      isPublic ? applyWeldShieldPublicTransform(before) : before,
      isPublic ? applyWeldShieldPublicTransform(after) : after
    );

    fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(path.join(outDir, 'diff-report.json'), JSON.stringify(diff, null, 2), 'utf8');
    const html = renderDiffHtml(diff);
    fs.writeFileSync(path.join(outDir, 'diff-report.html'), html, 'utf8');
    if (rest.includes('--pdf')) {
      await renderHtmlToPdf(html, path.join(outDir, 'diff-report.pdf'));
    }
    if (rest.includes('--proof-card')) {
      const proofModel = buildWeldedShutProofModel({
        mode: 'before-after',
        diff
      });
      const proofOut = await writeWeldedShutProofArtifacts(proofModel, outDir);
      console.log(`Proof Card HTML: ${proofOut.htmlPath}`);
      console.log(`Proof Card Markdown: ${proofOut.markdownPath}`);
      if (proofOut.pngWritten && proofOut.pngPath) {
        console.log(`Proof Card PNG (1200x630): ${proofOut.pngPath}`);
      } else if (proofOut.warning) {
        console.log(`Proof Card Note: ${proofOut.warning}`);
      }
    }

    console.log(`\n=== ProdWeld Diff: ${diff.beforeLabel} -> ${diff.afterLabel} ===`);
    console.log(`Score: ${diff.scoreBefore} -> ${diff.scoreAfter} (${diff.scoreDelta >= 0 ? '+' : ''}${diff.scoreDelta})  Verdict: ${diff.verdict}`);
    console.log(`Resolved: ${diff.resolvedFindings.length} | Remaining: ${diff.remainingFindings.length} | Regressions: ${diff.newRegressions.length}`);
    console.log(`Artifacts: ${outDir}\n`);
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
    const kevStatePath = path.resolve(getFlag(feedArgs, '--kev-state') ?? path.join('calibration', 'cisa-kev-snapshot.json'));

    const ruleRes = await mineExternalRuleFeeds({ online });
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
    if (online) {
      const kev = await fetchCisaKevCatalog();
      if (kev.ok) {
        const prev = loadCisaKevSnapshot(kevStatePath);
        const delta = computeCisaKevDelta(prev?.cveIds ?? [], kev);
        saveCisaKevSnapshot(kevStatePath, kev);
        console.log(
          `CISA KEV Delta Watcher: total=${delta.totalCurrent}, added=${delta.addedCveIds.length}, removed=${delta.removedCveIds.length}`
        );
      }
    }
    return;
  }

  if (command === 'suppress') {
    const supArgs = expandEqualsFlags(rest);
    const repoDir = path.resolve(getFlag(supArgs, '--repo') ?? '.');
    const bugClass = getRequiredFlagValue(supArgs, '--bug-class');
    const reason = getRequiredFlagValue(supArgs, '--reason');
    const owner = getFlag(supArgs, '--owner') ?? 'engineering';
    const expiresAt = getRequiredFlagValue(supArgs, '--expires');
    const filePath = getFlag(supArgs, '--file');
    const res = addSuppressionToFile(repoDir, {
      bugClass,
      ...(filePath ? { filePath } : {}),
      reason,
      owner,
      expiresAt
    });
    console.log(
      `Added governed suppression for "${bugClass}" (expires ${expiresAt}) to ${res.filePath} (total: ${res.totalEntries}).`
    );
    return;
  }

  if (command === 'invariants:infer') {
    const invArgs = expandEqualsFlags(rest);
    const repoPath = path.resolve(getFlag(invArgs, '--repo') ?? '.');
    const outArg = getFlag(invArgs, '--out');
    const write = hasFlag(invArgs, '--write') || Boolean(outArg);
    const jsonMode = hasFlag(invArgs, '--json');
    const cfg = await loadProdWeldConfig(repoPath);
    const files = collectRepoFiles(repoPath, cfg.ignoreDirs, cfg.ignoreFiles);
    const dbSchema = extractDbSchemaGraph(files);
    const appContext = buildAppContextGraphV2(files, { dbSchema });
    const report = await runAudit({
      tier: 'fast',
      repoPath,
      brand: cfg.brand ?? 'ProdWeld',
      ignoreDirs: cfg.ignoreDirs,
      ignoreFiles: cfg.ignoreFiles
    });
    const inferred = inferInvariantsFromArcContext({
      appContext,
      compoundChains: report.compoundChains
    });
    let writtenTo: string | undefined;
    if (write) {
      const targetOut = outArg
        ? path.resolve(outArg)
        : path.join(repoPath, 'prodweld.invariants.json');
      writtenTo = writeInvariantsFile(targetOut, inferred).filePath;
    }
    if (jsonMode) {
      console.log(
        JSON.stringify(
          {
            schemaVersion: inferred.schemaVersion,
            contractDigest: inferred.contractDigest,
            invariantsCount: inferred.invariants.length,
            invariantsFile: inferred,
            ...(writtenTo ? { writtenTo } : {})
          },
          null,
          2
        )
      );
    } else {
      console.log(`\n=== ProdWeld Invariants Infer (${inferred.schemaVersion}) ===`);
      console.log(`Inferred: ${inferred.invariants.length} invariant(s) | Digest: ${inferred.contractDigest}`);
      for (const item of inferred.invariants) {
        console.log(`  - [${item.enforcement}] ${item.rule.id} (${item.rule.kind}): ${item.rule.description}`);
      }
      console.log(
        writtenTo
          ? `Written: ${writtenTo}\n`
          : 'Dry-run preview. Re-run with --write to persist prodweld.invariants.json.\n'
      );
    }
    return;
  }

  if (command === 'invariants:check') {
    const invArgs = expandEqualsFlags(rest);
    const repoPath = path.resolve(getFlag(invArgs, '--repo') ?? '.');
    const invariantsPath = path.resolve(
      getFlag(invArgs, '--invariants') ?? path.join(repoPath, 'prodweld.invariants.json')
    );
    const strictCve = hasFlag(invArgs, '--strict-cve');
    const jsonMode = hasFlag(invArgs, '--json');

    if (!fs.existsSync(invariantsPath) || !fs.statSync(invariantsPath).isFile()) {
      throw new Error(`Invariants file not found: ${invariantsPath}`);
    }
    let parsedRaw: unknown;
    try {
      parsedRaw = JSON.parse(fs.readFileSync(invariantsPath, 'utf8'));
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new Error(`Invalid invariants JSON at "${invariantsPath}": ${detail}`);
    }
    const validated = validateInvariantsFile(parsedRaw);
    if (!validated.ok) {
      throw new Error(`Invalid invariants schema (${invariantsPath}): ${validated.errors.join('; ')}`);
    }

    const cfg = await loadProdWeldConfig(repoPath);
    const files = collectRepoFiles(repoPath, cfg.ignoreDirs, cfg.ignoreFiles);
    const dbSchema = extractDbSchemaGraph(files);
    const appContext = buildAppContextGraphV2(files, { dbSchema });
    const report = await runAudit({
      tier: 'fast',
      repoPath,
      brand: cfg.brand ?? 'ProdWeld',
      ignoreDirs: cfg.ignoreDirs,
      ignoreFiles: cfg.ignoreFiles,
      strictCve
    });
    const evaluation = evaluateInvariants({
      invariantsFile: validated.value,
      appContext,
      compoundChains: report.compoundChains,
      findings: report.findings,
      options: { strictCve }
    });

    if (jsonMode) {
      console.log(
        JSON.stringify(
          {
            contractDigest: validated.value.contractDigest,
            invariantsPath,
            ...evaluation
          },
          null,
          2
        )
      );
    } else {
      console.log(`\n=== ProdWeld Invariants Check: ${evaluation.passed ? 'PASS' : 'FAIL'} ===`);
      console.log(
        `Rules: ${evaluation.rulesEvaluated} | Blocking: ${evaluation.blockingViolations.length} | Warnings: ${evaluation.warningViolations.length} | Proposed: ${evaluation.proposedViolations.length}`
      );
      for (const v of evaluation.violations) {
        console.log(`  [${v.enforcement.toUpperCase()}][${v.severity}] ${v.invariantId} (${v.target}): ${v.message}`);
      }
      console.log('');
    }
    if (!evaluation.passed) {
      process.exitCode = 1;
    }
    return;
  }

  if (command === 'patch:rollback') {
    const rbArgs = expandEqualsFlags(rest);
    const repoPath = path.resolve(getFlag(rbArgs, '--repo') ?? '.');
    const jsonMode = hasFlag(rbArgs, '--json');
    const force = hasFlag(rbArgs, '--force');
    const journalArg = getFlag(rbArgs, '--journal') ?? (rbArgs[0] && !rbArgs[0].startsWith('--') ? rbArgs[0] : undefined);
    const journalId = journalArg?.trim();
    if (!journalId) {
      throw new Error('Usage: prodweld patch:rollback --journal <journalId> [--repo <path>] [--force] [--json]');
    }
    if (!/^[A-Za-z0-9._-]+$/.test(journalId) || journalId === '.' || journalId === '..') {
      throw new Error(`Invalid rollback journalId "${journalId}".`);
    }

    const res = rollbackJournalById({
      repoRoot: repoPath,
      journalId,
      force
    });

    if (jsonMode) {
      console.log(JSON.stringify(res, null, 2));
    } else if (res.ok) {
      console.log(`\n=== ProdWeld Patch Rollback: ${res.outcome} ===`);
      console.log(res.reason);
      if (res.restoredFiles.length > 0) {
        console.log(`Restored: ${res.restoredFiles.join(', ')}`);
      }
      if (res.removedFiles.length > 0) {
        console.log(`Removed: ${res.removedFiles.join(', ')}`);
      }
      console.log('');
    } else {
      console.error(`[ProdWeld Rollback ${res.outcome}] ${res.reason}`);
      for (const c of res.conflictedFiles) {
        console.error(`  - ${c.relPath}: ${c.hint}`);
      }
    }

    if (!res.ok) {
      process.exitCode = 1;
    }
    return;
  }

  if (command === 'keystone:simulate') {
    const simArgs = expandEqualsFlags(rest);
    const repoPath = path.resolve(getFlag(simArgs, '--repo') ?? '.');
    const jsonMode = hasFlag(simArgs, '--json');
    const strictCve = hasFlag(simArgs, '--strict-cve');
    const rawTargets = parseCsvFlag(
      getFlag(simArgs, '--target') ??
        getFlag(simArgs, '--targets') ??
        (simArgs[0] && !simArgs[0].startsWith('--') ? simArgs[0] : undefined)
    );
    if (!rawTargets || rawTargets.length === 0) {
      throw new Error(
        'Usage: prodweld keystone:simulate --target <fileOrNodeId[,target2]> [--repo <path>] [--recipe <id[,id2]>] [--strict-cve] [--json]'
      );
    }
    const recipeIds = parseCsvFlag(getFlag(simArgs, '--recipe') ?? getFlag(simArgs, '--recipes'));

    const cfg = await loadProdWeldConfig(repoPath);
    const files = collectRepoFiles(repoPath, cfg.ignoreDirs, cfg.ignoreFiles);
    const dbSchema = extractDbSchemaGraph(files);
    const appContext = buildAppContextGraphV2(files, { dbSchema });
    const report = await runAudit({
      tier: 'fast',
      repoPath,
      brand: cfg.brand ?? 'ProdWeld',
      ignoreDirs: cfg.ignoreDirs,
      ignoreFiles: cfg.ignoreFiles,
      strictCve
    });

    const simDiff = simulateKeystoneFix({
      findings: report.findings,
      chains: report.compoundChains ?? [],
      targetNodeIds: rawTargets,
      ...(recipeIds ? { recipeIds } : {}),
      appContext,
      results: report.results,
      scoreBefore: report.summary.score,
      strictCve
    });

    if (jsonMode) {
      console.log(
        JSON.stringify(
          {
            ...simDiff,
            availableKeystones: (report.keystoneFixes ?? []).slice(0, 5)
          },
          null,
          2
        )
      );
    } else {
      console.log(`\n=== ProdWeld Keystone Counterfactual (${simDiff.simulationKind}) ===`);
      console.log(`Targets: ${simDiff.appliedTargets.join(', ')}`);
      console.log(
        `Chains: ${simDiff.chainsBefore} -> ${simDiff.chainsAfter} | Score: ${simDiff.scoreBefore} -> ${simDiff.scoreAfter} | Chain-Zero: ${simDiff.projectedChainZeroStatus}`
      );
      console.log(`Note: ${simDiff.confidenceNote}\n`);
    }
    return;
  }

  if (command === 'guard') {
    const guardArgs = expandEqualsFlags(rest);
    const repoPath = path.resolve(getFlag(guardArgs, '--repo') ?? '.');
    const fileFlags = getAllFlags(guardArgs, '--file');
    const staged = hasFlag(guardArgs, '--staged');
    const rawStdinHook = getFlag(guardArgs, '--stdin-hook');
    const stdinHook: 'claude' | 'cursor' | undefined =
      rawStdinHook === 'claude' || rawStdinHook === 'cursor'
        ? rawStdinHook
        : rawStdinHook
          ? (() => {
              throw new Error(`Invalid --stdin-hook "${rawStdinHook}". Allowed: claude, cursor.`);
            })()
          : undefined;
    const rawPhase = getFlag(guardArgs, '--phase');
    if (
      rawPhase !== undefined &&
      rawPhase !== 'pre-tool' &&
      rawPhase !== 'post-edit' &&
      rawPhase !== 'pre-commit'
    ) {
      throw new Error(
        `Invalid --phase "${rawPhase}". Allowed: pre-tool, post-edit, pre-commit.`
      );
    }
    const autoHeal = hasFlag(guardArgs, '--auto-heal');
    const jsonOutput = hasFlag(guardArgs, '--json');
    const rawBudget = getFlag(guardArgs, '--budget-ms');
    const maxLatencyMs =
      rawBudget !== undefined && Number.isFinite(Number(rawBudget)) && Number(rawBudget) > 0
        ? Math.floor(Number(rawBudget))
        : 2000;

    let stdinPaths: string[] = [];
    let stdinPhaseHint: 'pre-tool' | 'post-edit' | undefined;
    let stdinCommandText: string | undefined;
    if (stdinHook) {
      let rawInput = '';
      if (!process.stdin.isTTY) {
        const chunks: Buffer[] = [];
        for await (const chunk of process.stdin) {
          chunks.push(typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk);
        }
        rawInput = Buffer.concat(chunks).toString('utf8');
      }
      const parsed = parseStdinHookPayload(stdinHook, rawInput);
      stdinPaths = parsed.filePaths;
      stdinPhaseHint = parsed.phaseHint;
      stdinCommandText = parsed.commandText;
    }

    const phase: GuardPhase =
      rawPhase === 'pre-tool' || rawPhase === 'post-edit' || rawPhase === 'pre-commit'
        ? rawPhase
        : staged
          ? 'pre-commit'
          : (stdinPhaseHint ?? 'post-edit');
    const mode: GuardMode = autoHeal
      ? 'auto-heal'
      : phase === 'post-edit'
        ? 'suggest'
        : 'block';

    const cfg = await loadProdWeldConfig(repoPath);
    const result = await runPreShipGuard({
      repoPath,
      filePaths: [...fileFlags, ...stdinPaths],
      staged,
      phase,
      mode,
      maxLatencyMs,
      commandText: stdinCommandText,
      ignoreDirs: cfg.ignoreDirs,
      ignoreFiles: cfg.ignoreFiles
    });

    if (stdinHook) {
      const hookPayload = formatHookOutputPayload(result, stdinHook);
      if (result.exitCode === 2) {
        console.error(result.diagnosticFeedback);
      }
      console.log(JSON.stringify(hookPayload, null, 2));
    } else if (jsonOutput) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(result.diagnosticFeedback);
      for (const f of result.findings.slice(0, 10)) {
        console.log(
          `  - [${f.severity}] ${f.bugClass}: ${f.title}${f.filePath ? ` (${f.filePath}${f.line ? `:${f.line}` : ''})` : ''}`
        );
      }
    }

    if (result.exitCode !== 0) {
      process.exitCode = result.exitCode;
    }
    return;
  }

  if (command === 'mcp') {
    startStdioMcpServer();
    return;
  }

  if (command === 'bench:verify') {
    const verifyArgs = expandEqualsFlags(rest);
    const asJson = hasFlag(verifyArgs, '--json');
    const explicitFile = getFlag(verifyArgs, '--file');
    const defaultCandidates = [
      path.join(process.cwd(), 'apps', 'web', 'src', 'data', 'weldBenchPublic.json'),
      path.join(process.cwd(), 'calibration', 'weldBenchPublic.json')
    ];
    const resolvedDefault =
      defaultCandidates.find((candidate) => fs.existsSync(candidate)) ?? defaultCandidates[0]!;
    const targetFile = path.resolve(explicitFile ?? resolvedDefault);
    const errors: string[] = [];

    if (!fs.existsSync(targetFile)) {
      errors.push(`Public WeldBench file not found: ${targetFile}`);
    } else {
      const rawText = fs.readFileSync(targetFile, 'utf8');
      const rawBytes = Buffer.byteLength(rawText, 'utf8');
      const gzipBytes = zlib.gzipSync(Buffer.from(rawText, 'utf8')).byteLength;
      if (rawBytes > PUBLIC_BENCHMARK_MAX_RAW_BYTES) {
        errors.push(`Raw size ${rawBytes} B exceeds ${PUBLIC_BENCHMARK_MAX_RAW_BYTES} B limit.`);
      }
      if (gzipBytes > PUBLIC_BENCHMARK_MAX_GZIP_BYTES) {
        errors.push(`Gzip size ${gzipBytes} B exceeds ${PUBLIC_BENCHMARK_MAX_GZIP_BYTES} B limit.`);
      }

      let parsed: unknown;
      try {
        parsed = JSON.parse(rawText);
      } catch (err) {
        errors.push(`Invalid JSON: ${err instanceof Error ? err.message : String(err)}`);
      }

      if (parsed !== undefined) {
        const schemaCheck = validateWeldBenchPublicScorecard(parsed);
        errors.push(...schemaCheck.errors);

        try {
          assertNoPrivateTerms(rawText, PUBLIC_BENCHMARK_FORBIDDEN_PATTERNS, path.basename(targetFile));
        } catch (err) {
          errors.push(err instanceof Error ? err.message : String(err));
        }

        if (schemaCheck.ok) {
          const card = parsed as WeldBenchPublicScorecard;
          const manifestCandidate = path.join(
            process.cwd(),
            'calibration',
            'manifests',
            'weldbench-v2-manifest.json'
          );
          if (fs.existsSync(manifestCandidate)) {
            const manifestLf = fs.readFileSync(manifestCandidate, 'utf8').replace(/\r\n/g, '\n');
            const actualSha = crypto.createHash('sha256').update(manifestLf, 'utf8').digest('hex');
            if (actualSha !== card.manifestSha256) {
              errors.push(
                `manifestSha256 mismatch: file has ${card.manifestSha256}, local manifest is ${actualSha}.`
              );
            }
          }
          const summary = {
            ok: errors.length === 0,
            file: targetFile,
            schemaVersion: card.schemaVersion,
            rawBytes,
            gzipBytes,
            skippedRepos: card.skippedRepos,
            manifestSha256: card.manifestSha256,
            auditorClasses: card.perAuditor.length,
            errors
          };
          if (asJson) {
            console.log(JSON.stringify(summary, null, 2));
          } else if (summary.ok) {
            console.log(
              `WeldBench verification PASS: ${card.schemaVersion} (${rawBytes} B raw / ${gzipBytes} B gzip, ${card.perAuditor.length} auditor classes, manifest ${card.manifestSha256.slice(0, 12)}…)`
            );
          } else {
            console.error(`WeldBench verification FAIL (${errors.length} issue(s)):`);
            for (const e of errors) console.error(`  - ${e}`);
          }
          if (!summary.ok) process.exitCode = 1;
          return;
        }
      }
    }

    if (asJson) {
      console.log(JSON.stringify({ ok: false, file: targetFile, errors }, null, 2));
    } else {
      console.error(`WeldBench verification FAIL (${errors.length} issue(s)):`);
      for (const e of errors) console.error(`  - ${e}`);
    }
    process.exitCode = 1;
    return;
  }

  if (command === 'init-hooks') {
    const hookArgs = expandEqualsFlags(rest);
    const ideRaw = getRequiredFlagValue(hookArgs, '--ide').toLowerCase();
    const validIdes = new Set<IdeHookTarget>(['claude', 'cursor', 'windsurf', 'antigravity', 'git']);
    if (!validIdes.has(ideRaw as IdeHookTarget)) {
      throw new Error(
        `Invalid --ide "${ideRaw}". Allowed: claude, cursor, windsurf, antigravity, git.`
      );
    }
    const ide = ideRaw as IdeHookTarget;
    const write = hasFlag(hookArgs, '--write');
    const repoPath = path.resolve(getFlag(hookArgs, '--repo') ?? '.');
    const bundle = getHookTemplate(ide);

    if (!write) {
      console.log(`# ${bundle.title} -> ${bundle.targetPath}`);
      console.log(`# ${bundle.description}`);
      if (bundle.fallbackNote) {
        console.log(`# Note: ${bundle.fallbackNote}`);
      }
      console.log(bundle.content);
      return;
    }

    const outFile = path.join(repoPath, bundle.targetPath);
    fs.mkdirSync(path.dirname(outFile), { recursive: true });
    let finalContent = bundle.content;

    if (bundle.format === 'json' && fs.existsSync(outFile)) {
      try {
        const existing = JSON.parse(fs.readFileSync(outFile, 'utf8')) as Record<string, unknown>;
        const incoming = JSON.parse(bundle.content) as Record<string, unknown>;
        const merged: Record<string, unknown> = { ...existing, ...incoming };
        if (
          existing.hooks &&
          typeof existing.hooks === 'object' &&
          incoming.hooks &&
          typeof incoming.hooks === 'object'
        ) {
          const existingHooks = existing.hooks as Record<string, unknown>;
          const incomingHooks = incoming.hooks as Record<string, unknown>;
          const mergedHooks: Record<string, unknown> = { ...existingHooks };
          for (const [eventKey, incomingVal] of Object.entries(incomingHooks)) {
            const existingVal = existingHooks[eventKey];
            if (Array.isArray(existingVal) && Array.isArray(incomingVal)) {
              const serializedExisting = new Set(existingVal.map((item) => JSON.stringify(item)));
              const combined = [...existingVal];
              for (const item of incomingVal) {
                const key = JSON.stringify(item);
                if (!serializedExisting.has(key)) {
                  combined.push(item);
                  serializedExisting.add(key);
                }
              }
              mergedHooks[eventKey] = combined;
            } else {
              mergedHooks[eventKey] = incomingVal;
            }
          }
          merged.hooks = mergedHooks;
        }
        if (
          existing.mcpServers &&
          typeof existing.mcpServers === 'object' &&
          incoming.mcpServers &&
          typeof incoming.mcpServers === 'object'
        ) {
          merged.mcpServers = {
            ...(existing.mcpServers as Record<string, unknown>),
            ...(incoming.mcpServers as Record<string, unknown>)
          };
        }
        finalContent = `${JSON.stringify(merged, null, 2)}\n`;
      } catch {
        // Fallback to clean template write if existing file is unparseable
      }
    }

    fs.writeFileSync(outFile, finalContent, 'utf8');
    if (bundle.format === 'shell') {
      try {
        fs.chmodSync(outFile, 0o755);
      } catch {
        // Windows chmod is a no-op
      }
    }
    console.log(`Wrote ${bundle.title} to ${outFile}`);
    return;
  }

  if (command === 'init-client-kit') {
    const targetDir = rest[0];
    if (!targetDir) {
      throw new Error('Usage: prodweld init-client-kit <targetRepoPath>');
    }
    const written = installClientKit(path.resolve(targetDir));
    console.log(`Installed ProdWeld client kit (${written.length} files):`);
    for (const f of written) {
      console.log(`  - ${f}`);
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
    const token = getFlag(connectArgs, '--token') ?? process.env.PRODWELD_BRIDGE_TOKEN;
    const rawInterval = getFlag(connectArgs, '--interval');
    const once = hasFlag(connectArgs, '--once');

    if (!cloudUrl || !token) {
      throw new Error('Usage: prodweld connect --url https://app.prodweld.com --token <bridge-token> [--interval <ms>] [--once]');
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
