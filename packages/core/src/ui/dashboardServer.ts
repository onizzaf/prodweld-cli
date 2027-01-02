import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  DETERMINISTIC_CODEMOD_CATALOG,
  type DeterministicCodemodId
} from '../autofix/codemodRegistry.js';
import {
  MULTI_FILE_RECIPE_CATALOG,
  MULTI_FILE_RECIPE_IDS,
  resolveMultiFileRecipeIdsForBugClass,
  type MultiFileRecipeId
} from '../autofix/recipes/index.js';
import { rollbackJournalById } from '../autofix/rollbackJournal.js';
import {
  planAutoFixBundle,
  runVerifiedAutoFixWithChainZeroGate
} from '../autofix/verifiedFixRunner.js';
import { fetchArcBeaconSummary } from '../feeds/cweTrendFeed.js';
import { loadOrRefreshWarmContext } from '../mcp/warmContextCache.js';
import { runBridgeKnowledgePass } from '../exchange/bridgeSync.js';
import {
  loadWeldBenchCandidatesInbox,
  sortWeldBenchCandidates
} from '../exchange/weldBenchCandidatesQueue.js';
import { buildRuleCatalog, resolveRuleFamily } from '../exchange/catalog.js';
import {
  buildAndWriteDiscoveryFeed,
  loadDiscoveryFeed
} from '../exchange/discoveryFeed.js';
import {
  ingestFusionProposals,
  loadFusionProposals,
  renderFusionBacklogMarkdown,
  updateFusionProposalStatus,
  type FusionProposalStatus
} from '../exchange/fusionProposals.js';
import {
  buildDeterministicFpId,
  ingestFalsePositives,
  loadFalsePositiveInbox,
  renderFpBacklogMarkdown,
  sortFpsForQueue,
  updateFalsePositiveStatus
} from '../exchange/fpQueue.js';
import {
  ingestGapProposals,
  loadGapInbox,
  loadRuleAliases,
  promoteGap,
  sortGapsForQueue,
  updateGapStatus
} from '../exchange/gapQueue.js';
import { mapAuditReportToExchangeReport } from '../exchange/mapper.js';
import {
  AUDIT_EXCHANGE_SCHEMA_VERSION,
  assertValidExchangeReport,
  type FalsePositiveProposal
} from '../exchange/schema.js';
import { runStackRadar } from '../exchange/stackRadar.js';
import { evaluateTaxonomyCoverage } from '../exchange/taxonomyCoverage.js';
import { runCorpusHarvest } from '../calibration/corpusHarvester.js';
import { mineFusionProposalsFromDir } from '../calibration/fusionMiner.js';
import { mineOssBugPatterns } from '../calibration/ossBugMiner.js';
import {
  buildAutonomousLoopSummary,
  saveArcBeaconSnapshot
} from '../loops/autonomousLoopSummary.js';
import {
  buildGapPromotionBatchPlan,
  verifyAndCloseImplementedGaps
} from '../loops/promoteBatch.js';
import {
  createUpgradeStarterScaffold,
  previewBlindSpotScaffold,
  previewUpgradeStarterScaffold,
  scaffoldBlindSpotAuditor
} from '../loops/blindSpotScaffold.js';
import { FeedHarvestManager } from './feedHarvestManager.js';
import {
  addEvoLabRosterTargetLocal,
  clearEvoLabFailedRunsLocal,
  EvoLabTournamentWatchManager,
  getEvoLabArenaLauncherReadiness,
  getEvoLabOverview,
  getEvoLabRosterPool,
  ingestEvoLabStagingToBridge,
  initEvoLabHubLocal,
  launchEvoLabArenaHunt,
  promoteEvoLabChampionLocal,
  readEvoLabDeliverable,
  reconcileEvoLabHuntsLocal,
  retryEvoLabFailedRunsLocal,
  getMineFreshWildJobStatusLocal,
  mineFreshWildReposLocal,
  rotateEvoLabSeasonLocal,
  saveEvoLabRunnerConfig,
  setEvoLabAutoRotateSeasonLocal,
  syncEvoLabFeedsLocal,
  tickEvoLabTournamentLocal,
  toggleEvoLabPauseLocal,
  unlockEvoLabNewCycleLocal
} from './evoLabService.js';
import { EvoLabZeroQuotaRunner } from './evoLabZeroQuotaRunner.js';
import { SitePolishManager } from './sitePolishService.js';
import type {
  EvoLabArenaModelTier,
  EvoLabArenaTargetMode,
  EvoLabOverviewResponse,
  EvoLabRunnerEngine
} from './contract.js';
import {
  FORGE_MEGA_AUDITOR_DESCRIPTIONS,
  FORGE_MEGA_AUDITOR_MAP
} from '../runner/compoundChainCorrelator.js';
import { runClientPack, slugifyClientName, verifyPackWeldShield } from '../loops/clientPack.js';
import { discoverAuditors } from '../registry/auditorLoader.js';
import { checkBadgeEligibility, renderVerifiedBadge, type BadgeEligibilityResult, type VerifiedBadgeBundle } from '../report/badgeRenderer.js';
import { summarizeCompliance } from '../report/complianceMap.js';
import { diffReports } from '../report/diff.js';
import { renderCursorClaudeFixPlan } from '../report/fixPlanRenderer.js';
import { renderDiffHtml, renderScorecardHtml } from '../report/htmlRenderer.js';
import { renderHtmlToPdf } from '../report/pdfRenderer.js';
import { renderRedTeamHuntPrompt } from '../report/redTeamPromptRenderer.js';
import {
  applyWeldShieldPublicTransform,
  getAuditorProprietaryMeta,
  mapAuditorIdToProprietaryName,
  sanitizeTextForWeldShield,
  toWeldShieldPublicJsonReport
} from '../report/sanitization.js';
import { renderSarif } from '../report/sarifRenderer.js';
import {
  buildWeldedShutProofModel,
  renderWeldedShutMarkdown,
  renderWeldedShutProofHtml
} from '../report/weldedShutProof.js';
import { collectRepoFiles, DEFAULT_IGNORE_DIRS, loadProdWeldConfig, runAudit } from '../runner/runAudit.js';
import type { AuditReport, AuditTier } from '../types.js';
import {
  ALLOWED_ARTIFACT_FILES,
  DashboardHttpError,
  PACK_ID_RE,
  RUN_ID_RE,
  type ArtifactPreviewResponse,
  type AuditorCatalogEntry,
  type AuditorsResponse,
  type AutofixApplyRequest,
  type AutofixApplyResponse,
  type AutofixPreviewRequest,
  type AutofixPreviewResponse,
  type AutofixRollbackRequest,
  type AutofixRollbackResponse,
  type AutonomousLoopsResponse,
  type IntelRefreshResponse,
  type CompanionSessionsResponse,
  type CreatePackRequest,
  type CreatePackResponse,
  type CreatePairingRequest,
  type CreatePairingResponse,
  type DashboardServerOptions,
  type DiffRequest,
  type DiffResponse,
  type CandidateActionResponse,
  type FeedHarvestStartResponse,
  type FeedHarvestStatusResponse,
  type ScaffoldCreateResponse,
  type DiscoveryFeedResponse,
  type DiscoveryRunnerMode,
  type DiscoveryRunResponse,
  type ForgeCatalogEntry,
  type FusionProposalsResponse,
  type ExchangeFpStatus,
  type ExchangeGapStatus,
  type ExchangeOverviewResponse,
  type ExchangeSummaryResponse,
  type FalsePositivesListResponse,
  type IngestFpResult,
  type IngestGapsApiRequest,
  type IngestGapsApiResponse,
  type PackIndexEntry,
  type PacksListResponse,
  type BuildGapBatchPlanApiRequest,
  type PromoteGapApiRequest,
  type PromoteGapApiResponse,
  type VerifyCloseGapsApiRequest,
  type ReportFalsePositiveRequest,
  type RunDetailResponse,
  type RunsListResponse,
  type SessionResponse,
  type SessionScope,
  type StartedDashboardServer,
  type StartRunRequest,
  type TaxonomyCoverageResponse,
  type UpdateFalsePositiveStatusRequest,
  type UpdateFpStatusResult,
  type UpdateGapStatusApiRequest,
  type UpdateGapStatusApiResponse,
  type UserGuideResponse
} from './contract.js';
import {
  ApprovalsService,
  type MonitoredRepoConfig
} from './approvalsService.js';
import type { ApprovalActionKind } from './approvalsActions.js';
import { CompanionPairingStore, validateCompanionOrigin } from './companionPairing.js';
import { HistoryStore } from './historyStore.js';
import { encodeQrMatrix } from './qrMatrix.js';
import { ScanManager } from './scanManager.js';
import {
  assertLocalHostHeader,
  assertOperatorScope,
  assertOriginAndFetchMetadata,
  buildSecurityHeaders,
  constantTimeTokenMatch,
  formatClearSessionCookie,
  formatHttpOnlySessionCookie,
  generateLaunchToken,
  isForwardedHttpsFromLoopback,
  rateLimit,
  readJsonBodyWithinLimit,
  SessionStore,
  SlidingWindowRateLimiter,
  type DashboardSession
} from './security.js';
import { validateContainedArtifactPath, validateOperatorPath, validateTargetUrl } from './validation.js';
import { buildZipBuffer } from './zipBuilder.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const VALID_TIERS = new Set<AuditTier>(['fast', 'push', 'release']);
const VALID_GAP_STATUSES = new Set<ExchangeGapStatus>([
  'proposed',
  'accepted',
  'implemented',
  'wont-fix'
]);
const VALID_FP_STATUSES = new Set<ExchangeFpStatus>([
  'open',
  'confirmed-fix',
  'wont-fix',
  'resolved'
]);
const VALID_FP_SEVERITIES = new Set<'P0' | 'P1' | 'P2'>(['P0', 'P1', 'P2']);
const PREVIEWABLE_EXTENSIONS = new Set(['.json', '.sarif', '.md', '.svg', '.html', '.txt']);
const SSE_HEARTBEAT_MS = 15_000;
const MAX_INGEST_JSON_BYTES = 512_000;
const MAX_INGEST_PROPOSALS = 200;

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml; charset=utf-8',
  '.png': 'image/png',
  '.woff2': 'font/woff2',
  '.woff': 'font/woff',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.sarif': 'application/sarif+json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8',
  '.pdf': 'application/pdf'
};

function resolveDashboardExchangeDir(opts: {
  exchangeDir?: string;
  workspaceRoot?: string;
  dataDir: string;
}): string {
  if (opts.exchangeDir && opts.exchangeDir.trim()) {
    return path.resolve(opts.exchangeDir.trim());
  }
  if (opts.workspaceRoot) {
    return path.join(opts.workspaceRoot, 'audit-exchange');
  }
  const cwdCandidate = path.join(process.cwd(), 'audit-exchange');
  if (
    fs.existsSync(path.join(cwdCandidate, 'gap-inbox.json')) ||
    fs.existsSync(path.join(cwdCandidate, 'GAP_BACKLOG.md'))
  ) {
    return cwdCandidate;
  }
  return path.join(opts.dataDir, 'audit-exchange');
}

function validateSafeGapId(rawGapId: string): string {
  const gapId = rawGapId.trim();
  if (!gapId || gapId.length > 160 || /[\\/\u0000-\u001f\u007f]/.test(gapId)) {
    throw new DashboardHttpError(400, 'Invalid gapId.');
  }
  return gapId;
}

function validateSafeFpId(rawFpId: string): string {
  const fpId = rawFpId.trim();
  if (!fpId || fpId.length > 160 || /[\\/\u0000-\u001f\u007f]/.test(fpId)) {
    throw new DashboardHttpError(400, 'Invalid fpId.');
  }
  return fpId;
}

function readRequiredString(value: unknown, fieldName: string): string {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new DashboardHttpError(400, `${fieldName} must be a non-empty string.`);
  }
  return value.trim();
}

function sanitizeScaffoldCommandArg(raw: string): string {
  return raw.replace(/[\u0000-\u001f\u007f"`$;&|<>]/g, '').trim();
}

function formatOsvKevStatus(loops: AutonomousLoopsResponse): string {
  if (!loops.osvAndKev.available) {
    return 'Offline / N/A';
  }
  if (loops.osvAndKev.activelyExploitedCount > 0) {
    return `${loops.osvAndKev.activelyExploitedCount} KEV Active`;
  }
  const total = loops.osvAndKev.patchedCount + loops.osvAndKev.unpatchedCount;
  if (total === 0) {
    return 'Clean';
  }
  return `${total} Advisor${total === 1 ? 'y' : 'ies'}`;
}

function resolveUiDir(explicitUiDir?: string): string {
  if (explicitUiDir && explicitUiDir.trim()) {
    return path.resolve(explicitUiDir);
  }
  const candidates = [
    path.resolve(__dirname, 'ui'),
    path.resolve(__dirname, '../../../../dist/ui'),
    path.resolve(process.cwd(), 'dist/ui')
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(path.join(candidate, 'index.html'))) {
      return candidate;
    }
  }
  return candidates[1] ?? path.resolve(process.cwd(), 'dist/ui');
}

function resolveUserGuideMarkdownPath(): string | null {
  const candidates = [
    path.resolve(__dirname, 'USER_GUIDE.md'),
    path.resolve(__dirname, '../../../../docs/USER_GUIDE.md'),
    path.resolve(process.cwd(), 'docs/USER_GUIDE.md'),
    path.resolve(process.cwd(), 'USER_GUIDE.md')
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      return candidate;
    }
  }
  return null;
}

function resolveUserGuidePdfPath(): string | null {
  const candidates = [
    path.resolve(__dirname, 'USER_GUIDE.pdf'),
    path.resolve(__dirname, 'desktop/ProdWeld-User-Guide.pdf'),
    path.resolve(__dirname, '../../../../dist/USER_GUIDE.pdf'),
    path.resolve(__dirname, '../../../../dist/desktop/ProdWeld-User-Guide.pdf'),
    path.resolve(process.cwd(), 'dist/USER_GUIDE.pdf'),
    path.resolve(process.cwd(), 'dist/desktop/ProdWeld-User-Guide.pdf')
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      return candidate;
    }
  }
  return null;
}

function sendJson(
  res: http.ServerResponse,
  statusCode: number,
  payload: unknown,
  extraHeaders?: Record<string, string>
): void {
  const body = JSON.stringify(payload);
  res.writeHead(
    statusCode,
    buildSecurityHeaders({
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': String(Buffer.byteLength(body, 'utf8')),
      ...(extraHeaders ?? {})
    })
  );
  res.end(body);
}

function sendError(res: http.ServerResponse, err: unknown): void {
  if (err instanceof DashboardHttpError) {
    const extra: Record<string, string> = {};
    if (err.retryAfterSec !== undefined) {
      extra['Retry-After'] = String(err.retryAfterSec);
    }
    sendJson(res, err.statusCode, { error: err.message }, extra);
    return;
  }
  const message = err instanceof Error ? err.message : 'Internal server error.';
  sendJson(res, 500, { error: message });
}

function computeBadgePayload(report: AuditReport): BadgeEligibilityResult & { bundle?: VerifiedBadgeBundle } {
  const eligibility = checkBadgeEligibility(report);
  if (!eligibility.eligible) {
    return eligibility;
  }
  const bundle = renderVerifiedBadge(report, {
    label: report.target.label
  });
  return { ...eligibility, bundle };
}

function collectRedactPaths(report: AuditReport): string[] {
  return [
    ...(report.target.repoPath ? [report.target.repoPath] : []),
    ...(report.target.staticDir ? [report.target.staticDir] : [])
  ];
}

function toPublicReport(report: AuditReport): AuditReport {
  return toWeldShieldPublicJsonReport(
    applyWeldShieldPublicTransform(report, { redactPaths: collectRedactPaths(report) })
  );
}

function sanitizeBrandName(raw: unknown, fallback: string): string {
  if (typeof raw !== 'string') return fallback;
  const cleaned = raw.replace(/[\u0000-\u001f\u007f]/g, '').replace(/\s+/g, ' ').trim();
  if (!cleaned) return fallback;
  return cleaned.slice(0, 60);
}

function validateBadgeUrl(rawUrl: string): string {
  const candidate = rawUrl.trim();
  if (!candidate) return candidate;
  if (/[\u0000-\u001f\u007f\s]/.test(candidate)) {
    throw new DashboardHttpError(
      400,
      'Invalid badgeUrl: whitespace and control characters are not allowed.'
    );
  }
  if (candidate.startsWith('//')) {
    throw new DashboardHttpError(
      400,
      'Invalid badgeUrl: protocol-relative URLs are not allowed.'
    );
  }
  const allowedPrefix =
    candidate.startsWith('https://') ||
    candidate.startsWith('http://') ||
    candidate.startsWith('/') ||
    candidate.startsWith('./') ||
    candidate.startsWith('#');
  if (!allowedPrefix) {
    throw new DashboardHttpError(
      400,
      'Invalid badgeUrl: only https://, http://, /, ./, or # URLs are permitted.'
    );
  }
  if (candidate.startsWith('https://') || candidate.startsWith('http://')) {
    try {
      const parsed = new URL(candidate);
      if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
        throw new Error('bad protocol');
      }
      if (!parsed.hostname) {
        throw new Error('missing host');
      }
    } catch {
      throw new DashboardHttpError(400, 'Invalid badgeUrl: malformed http/https URL.');
    }
  }
  return candidate;
}

function safeDecodeSegment(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    throw new DashboardHttpError(400, 'Malformed URL path segment.');
  }
}

function parseTier(raw: unknown): AuditTier {
  if (typeof raw !== 'string' || !VALID_TIERS.has(raw as AuditTier)) {
    throw new DashboardHttpError(400, 'Invalid tier. Expected fast, push, or release.');
  }
  return raw as AuditTier;
}

function parseStringArray(raw: unknown): string[] | undefined {
  if (raw === undefined) return undefined;
  if (!Array.isArray(raw)) {
    throw new DashboardHttpError(400, 'Expected an array of strings.');
  }
  const cleaned = raw
    .map((item) => (typeof item === 'string' ? item.trim() : ''))
    .filter(Boolean);
  return cleaned.length > 0 ? cleaned : undefined;
}

export async function startDashboardServer(
  options: DashboardServerOptions = {}
): Promise<StartedDashboardServer> {
  const host = '127.0.0.1' as const;
  const hasExplicitPort = options.port !== undefined;
  const requestedPort = hasExplicitPort ? options.port! : (options.preferPort ?? 4310);
  const allowEphemeralFallback = !hasExplicitPort && options.preferPort !== undefined;
  const companionOrigin = options.companionOrigin
    ? validateCompanionOrigin(options.companionOrigin)
    : undefined;
  const launchToken = options.launchToken ?? generateLaunchToken();
  const blockPrivateTargets = Boolean(options.blockPrivateTargets);
  const workspaceRoot = options.workspaceRoot ? path.resolve(options.workspaceRoot) : undefined;
  const brand = options.brand ?? 'ProdWeld';
  const store = new HistoryStore({ dataDir: options.dataDir });
  const exchangeDir = resolveDashboardExchangeDir({
    ...(options.exchangeDir ? { exchangeDir: options.exchangeDir } : {}),
    ...(workspaceRoot ? { workspaceRoot } : {}),
    dataDir: store.getDataDir()
  });
  const scanManager = new ScanManager(store);
  const approvalsService = new ApprovalsService({
    ...(options.approvalsConfigPath ? { configPath: options.approvalsConfigPath } : {}),
    ...(options.approvalsHistoryPath ? { historyPath: options.approvalsHistoryPath } : {}),
    ...(options.approvalsCommandRunner ? { commandRunner: options.approvalsCommandRunner } : {}),
    ...(workspaceRoot ? { workspaceRoot } : {}),
    exchangeDir
  });
  const effectiveWorkspaceRoot = workspaceRoot ?? process.cwd();
  const relExchangeFromWorkspace = path.relative(effectiveWorkspaceRoot, exchangeDir);
  const exchangeOutsideWorkspace =
    relExchangeFromWorkspace.startsWith('..') || path.isAbsolute(relExchangeFromWorkspace);
  const feedHarvestManager =
    options.feedHarvestManager ??
    new FeedHarvestManager({
      exchangeDir,
      workspaceRoot: effectiveWorkspaceRoot,
      runsDir: path.join(store.getDataDir(), 'runs'),
      isolateCalibrationWrites: Boolean(options.exchangeDir) && exchangeOutsideWorkspace
    });
  const evoLabBaseDir = options.evoLabBaseDir;
  const evoLabExecNodeFn = options.evoLabExecNodeFn;
  const evoLabWatchManager = new EvoLabTournamentWatchManager();
  const evoLabRunner =
    options.evoLabRunner ??
    new EvoLabZeroQuotaRunner({
      ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {}),
      stateDir: store.getDataDir(),
      workspaceRoot: effectiveWorkspaceRoot,
      exchangeDir
    });
  const sitePolishManager =
    options.sitePolishManager ??
    new SitePolishManager({
      ...(options.sitePolishRepoDir ? { repoDir: options.sitePolishRepoDir } : {})
    });
  const enrichEvoLabOverview = (overview: EvoLabOverviewResponse): EvoLabOverviewResponse => {
    let roster: EvoLabOverviewResponse['roster'] = [];
    let rosterPool: EvoLabOverviewResponse['rosterPool'] = null;
    let history: EvoLabOverviewResponse['history'] = [];
    let arenaLauncher: EvoLabOverviewResponse['arenaLauncher'];
    if (overview.available) {
      try {
        roster = evoLabRunner.getRoster(overview.activeHubSlug ?? undefined);
      } catch {
        roster = [];
      }
      try {
        rosterPool = getEvoLabRosterPool(overview.activeHubSlug ?? undefined, {
          ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {}),
          workspaceRoot: effectiveWorkspaceRoot,
          exchangeDir,
          ...(evoLabExecNodeFn ? { execNodeFn: evoLabExecNodeFn } : {})
        });
      } catch {
        rosterPool = null;
      }
      if (overview.activeHubSlug) {
        try {
          history = evoLabRunner.getHistory(overview.activeHubSlug);
        } catch {
          history = [];
        }
      }
      arenaLauncher = getEvoLabArenaLauncherReadiness({
        ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {}),
        ...(evoLabExecNodeFn ? { execNodeFn: evoLabExecNodeFn } : {})
      });
    }
    let goldMineJob: EvoLabOverviewResponse['goldMineJob'] = null;
    try {
      goldMineJob = getMineFreshWildJobStatusLocal({
        stateDir: store.getDataDir(),
        workspaceRoot: effectiveWorkspaceRoot,
        exchangeDir,
        ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {})
      }).job;
    } catch {
      goldMineJob = null;
    }
    return {
      ...overview,
      roster,
      ...(rosterPool ? { rosterPool } : {}),
      runJob: evoLabRunner.getStatus(),
      watchState: evoLabWatchManager.getState(),
      ...(goldMineJob ? { goldMineJob } : {}),
      engineReadiness: evoLabRunner.getEngineReadiness(),
      ...(arenaLauncher ? { arenaLauncher } : {}),
      history
    };
  };
  const sessions = new SessionStore(8);
  const pairingStore = new CompanionPairingStore();
  const unlockLimiter = new SlidingWindowRateLimiter(5, 60_000);
  const launchTokenLimiter = new SlidingWindowRateLimiter(5, 60_000);
  const pairLimiter = new SlidingWindowRateLimiter(5, 60_000);
  const mutateLimiter = new SlidingWindowRateLimiter(60, 60_000);
  const uiDir = resolveUiDir(options.uiDir);

  let boundPort = requestedPort;
  const discoveredAuditors = await discoverAuditors();
  const auditorCount = discoveredAuditors.length;
  const bugClassCount = discoveredAuditors.reduce((sum, a) => sum + a.bugClasses.length, 0);
  const auditorCatalog: AuditorCatalogEntry[] = discoveredAuditors.map((a) => {
    const meta = getAuditorProprietaryMeta(a.id);
    return {
      id: a.id,
      proprietaryName: meta?.name ?? mapAuditorIdToProprietaryName(a.id),
      code: meta?.code ?? `PW-${a.id.toUpperCase()}`,
      scope: a.scope,
      tier: a.tier,
      displayName: a.displayName,
      bugClasses: a.bugClasses,
      ...(meta?.rationale ? { rationale: meta.rationale } : {})
    };
  });

  const requireAuthenticatedSession = (
    req: http.IncomingMessage,
    requireCsrf: boolean
  ): DashboardSession => {
    const session = sessions.getFromRequest(req);
    if (!session) {
      throw new DashboardHttpError(401, 'Authentication required. Open the launch URL with ?token=.');
    }
    if (requireCsrf) {
      sessions.assertCsrf(req, session);
      rateLimit(mutateLimiter, session.sessionId);
    }
    return session;
  };

  const requireOperatorSession = (
    req: http.IncomingMessage,
    requireCsrf = true
  ): DashboardSession => {
    const session = requireAuthenticatedSession(req, requireCsrf);
    assertOperatorScope(session);
    return session;
  };

  const findLatestCompletedReport = (): AuditReport | undefined => {
    const runs = store.listRuns();
    for (const run of runs) {
      if (run.status !== 'COMPLETED') continue;
      const report = store.loadRunReport(run.runId);
      if (report) return report;
    }
    return undefined;
  };

  const buildLoopSummary = (): AutonomousLoopsResponse => {
    const latestReport = findLatestCompletedReport();
    return buildAutonomousLoopSummary({
      repoRoot: workspaceRoot ?? process.cwd(),
      exchangeDir,
      ...(latestReport ? { latestReport } : {})
    });
  };

  const serveArtifact = async (
    res: http.ServerResponse,
    subDir: 'runs' | 'packs',
    safeId: string,
    rawFileName: string,
    parsedUrl: URL
  ): Promise<void> => {
    const baseName = path.basename(rawFileName);
    if (!baseName || baseName !== rawFileName || !ALLOWED_ARTIFACT_FILES.has(baseName)) {
      throw new DashboardHttpError(400, 'Requested artifact file is not permitted.');
    }

    const wantDownload = parsedUrl.searchParams.get('download') === '1';
    const wantPreview = parsedUrl.searchParams.get('preview') === '1';
    const wantPublic = parsedUrl.searchParams.get('publicMode') === '1';
    const ext = path.extname(baseName).toLowerCase();

    const artifactPath = validateContainedArtifactPath(store.getDataDir(), subDir, safeId, baseName);
    let dataBuffer: Buffer;

    if (subDir === 'runs' && wantPublic) {
      const rawReport = store.loadRunReport(safeId);
      const redactPaths = rawReport ? collectRedactPaths(rawReport) : [];

      if (baseName === 'scorecard.json') {
        if (rawReport) {
          dataBuffer = Buffer.from(JSON.stringify(toPublicReport(rawReport), null, 2), 'utf8');
        } else {
          dataBuffer = Buffer.from(
            sanitizeTextForWeldShield(fs.readFileSync(artifactPath, 'utf8'), { redactPaths }),
            'utf8'
          );
        }
      } else if (baseName === 'scorecard.html') {
        if (rawReport) {
          const publicReport = toPublicReport(rawReport);
          dataBuffer = Buffer.from(renderScorecardHtml(publicReport, { publicMode: true }), 'utf8');
        } else {
          dataBuffer = Buffer.from(
            sanitizeTextForWeldShield(fs.readFileSync(artifactPath, 'utf8'), { redactPaths }),
            'utf8'
          );
        }
      } else if (baseName === 'scorecard.sarif') {
        if (rawReport) {
          dataBuffer = Buffer.from(renderSarif(toPublicReport(rawReport)), 'utf8');
        } else {
          dataBuffer = Buffer.from(
            sanitizeTextForWeldShield(fs.readFileSync(artifactPath, 'utf8'), { redactPaths }),
            'utf8'
          );
        }
      } else if (baseName === 'CURSOR_CLAUDE_FIX_PLAN.md') {
        if (rawReport) {
          const publicReport = toPublicReport(rawReport);
          dataBuffer = Buffer.from(
            sanitizeTextForWeldShield(renderCursorClaudeFixPlan(publicReport), { redactPaths }),
            'utf8'
          );
        } else {
          dataBuffer = Buffer.from(
            sanitizeTextForWeldShield(fs.readFileSync(artifactPath, 'utf8'), { redactPaths }),
            'utf8'
          );
        }
      } else if (baseName === 'RED_TEAM_HUNT.md') {
        if (rawReport) {
          const publicReport = toPublicReport(rawReport);
          dataBuffer = Buffer.from(
            sanitizeTextForWeldShield(renderRedTeamHuntPrompt(publicReport), { redactPaths }),
            'utf8'
          );
        } else {
          dataBuffer = Buffer.from(
            sanitizeTextForWeldShield(fs.readFileSync(artifactPath, 'utf8'), { redactPaths }),
            'utf8'
          );
        }
      } else if (baseName === 'welded-shut-proof.html') {
        if (rawReport) {
          const proofModel = buildWeldedShutProofModel({
            mode: 'single-audit',
            report: toPublicReport(rawReport),
            redactPaths
          });
          dataBuffer = Buffer.from(renderWeldedShutProofHtml(proofModel), 'utf8');
        } else {
          dataBuffer = Buffer.from(
            sanitizeTextForWeldShield(fs.readFileSync(artifactPath, 'utf8'), { redactPaths }),
            'utf8'
          );
        }
      } else if (baseName === 'welded-shut-proof.md') {
        if (rawReport) {
          const proofModel = buildWeldedShutProofModel({
            mode: 'single-audit',
            report: toPublicReport(rawReport),
            redactPaths
          });
          dataBuffer = Buffer.from(renderWeldedShutMarkdown(proofModel), 'utf8');
        } else {
          dataBuffer = Buffer.from(
            sanitizeTextForWeldShield(fs.readFileSync(artifactPath, 'utf8'), { redactPaths }),
            'utf8'
          );
        }
      } else if (baseName === 'sbom.cdx.json') {
        dataBuffer = Buffer.from(
          sanitizeTextForWeldShield(fs.readFileSync(artifactPath, 'utf8'), { redactPaths }),
          'utf8'
        );
      } else if (baseName === 'scorecard.pdf') {
        if (!rawReport) {
          throw new DashboardHttpError(
            409,
            'Cannot serve WeldShield-sanitized PDF without a saved source report.'
          );
        }
        const publicReport = toPublicReport(rawReport);
        const sanitizedHtml = renderScorecardHtml(publicReport, { publicMode: true });
        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pw-pub-pdf-'));
        const tmpPdfPath = path.join(tmpDir, 'scorecard.pdf');
        try {
          await renderHtmlToPdf(sanitizedHtml, tmpPdfPath);
          dataBuffer = fs.readFileSync(tmpPdfPath);
        } finally {
          fs.rmSync(tmpDir, { recursive: true, force: true });
        }
      } else {
        dataBuffer = fs.readFileSync(artifactPath);
      }
    } else if (subDir === 'runs' && !wantPublic && baseName === 'scorecard.html') {
      const rawReport = store.loadRunReport(safeId);
      if (rawReport) {
        dataBuffer = Buffer.from(renderScorecardHtml(rawReport), 'utf8');
      } else {
        dataBuffer = fs.readFileSync(artifactPath);
      }
    } else {
      dataBuffer = fs.readFileSync(artifactPath);
    }

    if (wantPreview) {
      if (!PREVIEWABLE_EXTENSIONS.has(ext)) {
        throw new DashboardHttpError(400, 'Preview is only supported for text, JSON, SARIF, Markdown, SVG, and HTML artifacts.');
      }
      const previewPayload: ArtifactPreviewResponse = {
        fileName: baseName,
        content: dataBuffer.toString('utf8')
      };
      sendJson(res, 200, previewPayload);
      return;
    }

    const contentType = MIME_TYPES[ext] ?? 'application/octet-stream';
    const headers: Record<string, string> = {
      'Content-Type': contentType,
      'Content-Length': String(dataBuffer.byteLength)
    };
    if (wantDownload) {
      headers['Content-Disposition'] = `attachment; filename="${baseName}"`;
    }
    res.writeHead(200, buildSecurityHeaders(headers));
    res.end(dataBuffer);
  };

  const serveStaticAsset = (res: http.ServerResponse, pathname: string): void => {
    if (!fs.existsSync(uiDir)) {
      sendJson(res, 503, { error: 'Dashboard UI assets are not built yet.' });
      return;
    }
    const resolvedUiRoot = fs.realpathSync(uiDir);
    const relativePath = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
    const candidate = path.resolve(resolvedUiRoot, relativePath);

    const hasExtension = path.extname(relativePath) !== '';
    let targetFile = candidate;

    if (!fs.existsSync(targetFile) || !fs.statSync(targetFile).isFile()) {
      if (hasExtension) {
        sendJson(res, 404, { error: 'Static asset not found.' });
        return;
      }
      targetFile = path.resolve(resolvedUiRoot, 'index.html');
      if (!fs.existsSync(targetFile)) {
        sendJson(res, 404, { error: 'Dashboard index.html not found.' });
        return;
      }
    }

    const realTarget = fs.realpathSync(targetFile);
    if (!realTarget.startsWith(resolvedUiRoot + path.sep)) {
      throw new DashboardHttpError(403, 'Static asset path traversal blocked.');
    }

    const ext = path.extname(realTarget).toLowerCase();
    const contentType = MIME_TYPES[ext] ?? 'application/octet-stream';
    const content = fs.readFileSync(realTarget);
    res.writeHead(
      200,
      buildSecurityHeaders({
        'Content-Type': contentType,
        'Content-Length': String(content.byteLength)
      })
    );
    res.end(content);
  };

  const handleRequest = async (req: http.IncomingMessage, res: http.ServerResponse): Promise<void> => {
    const method = (req.method ?? 'GET').toUpperCase();
    assertLocalHostHeader(req, boundPort, companionOrigin);

    const parsedUrl = new URL(req.url ?? '/', `http://${host}:${boundPort}`);
    const pathname = parsedUrl.pathname;
    const isApiRoute = pathname.startsWith('/api/');
    const isMutating = method === 'POST' || method === 'DELETE' || method === 'PUT' || method === 'PATCH';
    const isLaunchTokenExchange = method === 'GET' && pathname === '/' && parsedUrl.searchParams.has('token');

    assertOriginAndFetchMetadata(
      req,
      boundPort,
      isMutating,
      isApiRoute,
      companionOrigin,
      isLaunchTokenExchange
    );

    // 1. Launch-token exchange on GET /?token=<tok> -> 303 See Other Location: '/'
    if (method === 'GET' && pathname === '/' && parsedUrl.searchParams.has('token')) {
      const clientKey = req.socket.remoteAddress ?? 'local';
      rateLimit(launchTokenLimiter, clientKey);
      const providedToken = parsedUrl.searchParams.get('token') ?? '';
      if (!constantTimeTokenMatch(providedToken, launchToken)) {
        throw new DashboardHttpError(403, 'Invalid launch token.');
      }
      launchTokenLimiter.reset(clientKey);
      const session = sessions.create({ scope: 'operator', label: 'Desktop Operator' });
      res.writeHead(
        303,
        buildSecurityHeaders({
          Location: '/',
          'Set-Cookie': formatHttpOnlySessionCookie(
            session.sessionId,
            isForwardedHttpsFromLoopback(req)
          )
        })
      );
      res.end();
      return;
    }

    // 1b. Companion single-use pairing exchange on GET /?pair=<tok> -> 303 See Other Location: '/'
    if (method === 'GET' && pathname === '/' && parsedUrl.searchParams.has('pair')) {
      const clientKey = req.socket.remoteAddress ?? 'local';
      rateLimit(pairLimiter, clientKey);
      const providedPair = parsedUrl.searchParams.get('pair') ?? '';
      const redeemed = pairingStore.redeem(providedPair);
      if (!redeemed) {
        throw new DashboardHttpError(401, 'Invalid, expired, or already-used pairing token.');
      }
      pairLimiter.reset(clientKey);
      const session = sessions.create({ scope: redeemed.scope, label: 'Paired Phone' });
      res.writeHead(
        303,
        buildSecurityHeaders({
          Location: '/',
          'Set-Cookie': formatHttpOnlySessionCookie(
            session.sessionId,
            isForwardedHttpsFromLoopback(req)
          )
        })
      );
      res.end();
      return;
    }

    // 2. Public auth endpoints
    if (method === 'GET' && pathname === '/api/session') {
      const session = sessions.getFromRequest(req);
      const payload: SessionResponse = {
        authenticated: Boolean(session),
        ...(session
          ? {
              csrfToken: session.csrfToken,
              scope: session.scope,
              publicId: session.publicId,
              ...(session.scope === 'operator'
                ? {
                    ...(workspaceRoot ? { workspaceRoot } : {}),
                    exchangeDir
                  }
                : {})
            }
          : {}),
        auditorCount,
        bugClassCount,
        ...(companionOrigin ? { companionOrigin } : {}),
        activeSessionCount: sessions.size(),
        blockPrivateTargets
      };
      sendJson(res, 200, payload);
      return;
    }

    if (method === 'GET' && pathname === '/api/local-xray-health') {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 1200);
      try {
        const probe = await fetch('http://127.0.0.1:4179/api/health', {
          signal: controller.signal,
          cache: 'no-store'
        });
        if (probe.ok) {
          const data = (await probe.json()) as { ok?: unknown; app?: unknown };
          if (data && data.ok === true && data.app === 'prodweld-xray') {
            sendJson(res, 200, { available: true, url: 'http://127.0.0.1:4179/' });
            return;
          }
        }
      } catch {
        // Local companion viewer not running.
      } finally {
        clearTimeout(timer);
      }
      sendJson(res, 200, { available: false, url: null });
      return;
    }

    if (method === 'POST' && pathname === '/api/auth/unlock') {
      const clientKey = req.socket.remoteAddress ?? 'local';
      rateLimit(unlockLimiter, clientKey);
      const body = await readJsonBodyWithinLimit<{ token?: unknown }>(req);
      const providedToken = typeof body.token === 'string' ? body.token.trim() : '';
      if (!constantTimeTokenMatch(providedToken, launchToken)) {
        throw new DashboardHttpError(403, 'Invalid launch token.');
      }
      unlockLimiter.reset(clientKey);
      const session = sessions.create({ scope: 'operator', label: 'Desktop Operator' });
      sendJson(
        res,
        200,
        {
          authenticated: true,
          csrfToken: session.csrfToken,
          scope: session.scope,
          publicId: session.publicId
        },
        {
          'Set-Cookie': formatHttpOnlySessionCookie(
            session.sessionId,
            isForwardedHttpsFromLoopback(req)
          )
        }
      );
      return;
    }

    if (method === 'POST' && pathname === '/api/auth/logout') {
      const session = requireAuthenticatedSession(req, true);
      sessions.delete(session.sessionId);
      sendJson(
        res,
        200,
        { authenticated: false },
        { 'Set-Cookie': formatClearSessionCookie() }
      );
      return;
    }

    // 3. Static UI assets (non-/api/ GET)
    if (!isApiRoute) {
      if (method !== 'GET' && method !== 'HEAD') {
        throw new DashboardHttpError(405, 'Method not allowed.');
      }
      serveStaticAsset(res, pathname);
      return;
    }

    // 4. Authenticated API routes
    if (method === 'GET' && pathname === '/api/auditors') {
      const session = requireAuthenticatedSession(req, false);
      void session;
      const lifetimeMap = store.getAuditorLifetimeStats();
      const auditors: AuditorCatalogEntry[] = auditorCatalog.map((a) => ({
        ...a,
        lifetimeStats: lifetimeMap[a.id] ?? {
          scansRun: 0,
          findingsCaught: 0,
          p0Caught: 0,
          p1Caught: 0,
          p2Caught: 0,
          lastRunAt: null
        }
      }));
      const payload: AuditorsResponse = { auditors };
      sendJson(res, 200, payload);
      return;
    }

    if (method === 'GET' && pathname === '/api/guide') {
      const session = requireAuthenticatedSession(req, false);
      void session;
      const mdPath = resolveUserGuideMarkdownPath();
      if (!mdPath) {
        throw new DashboardHttpError(404, 'User Guide markdown file is not available.');
      }
      const payload: UserGuideResponse = {
        markdown: fs.readFileSync(mdPath, 'utf8'),
        pdfAvailable: resolveUserGuidePdfPath() !== null
      };
      sendJson(res, 200, payload);
      return;
    }

    if (method === 'GET' && pathname === '/api/guide/pdf') {
      const session = requireAuthenticatedSession(req, false);
      void session;
      const pdfPath = resolveUserGuidePdfPath();
      if (!pdfPath) {
        throw new DashboardHttpError(404, 'User Guide PDF has not been built yet. Run npm.cmd run build:guide.');
      }
      const pdfBytes = fs.readFileSync(pdfPath);
      res.writeHead(
        200,
        buildSecurityHeaders({
          'Content-Type': 'application/pdf',
          'Content-Length': String(pdfBytes.byteLength),
          'Content-Disposition': 'attachment; filename="ProdWeld-User-Guide.pdf"'
        })
      );
      res.end(pdfBytes);
      return;
    }

    if (method === 'GET' && pathname === '/api/runs') {
      const session = requireAuthenticatedSession(req, false);
      void session;
      const payload: RunsListResponse = {
        activeRunId: scanManager.getActiveRunId(),
        runs: store.listRuns()
      };
      sendJson(res, 200, payload);
      return;
    }

    if (method === 'POST' && pathname === '/api/runs') {
      const session = requireOperatorSession(req);
      void session;
      const body = await readJsonBodyWithinLimit<Partial<StartRunRequest>>(req);
      const tier = parseTier(body.tier);
      const repoPath =
        typeof body.repoPath === 'string' && body.repoPath.trim()
          ? validateOperatorPath(body.repoPath, 'dir', workspaceRoot)
          : undefined;
      const staticDir =
        typeof body.staticDir === 'string' && body.staticDir.trim()
          ? validateOperatorPath(body.staticDir, 'dir', workspaceRoot)
          : undefined;
      const storageStatePath =
        typeof body.storageStatePath === 'string' && body.storageStatePath.trim()
          ? validateOperatorPath(body.storageStatePath, 'json-file', workspaceRoot)
          : undefined;
      const url =
        typeof body.url === 'string' && body.url.trim()
          ? await validateTargetUrl(body.url, boundPort, blockPrivateTargets)
          : undefined;

      if (!repoPath && !url && !staticDir) {
        throw new DashboardHttpError(400, 'Provide at least one target: repoPath, url, or staticDir.');
      }

      const fuzzEnabled = body.fuzz === true && tier === 'release';
      const rawFuzzSeed = fuzzEnabled && typeof body.fuzzSeed === 'string' ? body.fuzzSeed : '';
      const sanitizedFuzzSeed = rawFuzzSeed.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 128);
      const rawBaseRef = typeof body.baseRef === 'string' ? body.baseRef.replace(/[\u0000-\u001f\u007f\s]/g, '').trim().slice(0, 128) : '';
      const rawTenantAToken = typeof body.tenantAToken === 'string' ? body.tenantAToken.replace(/[\r\n\u0000-\u001f\u007f]/g, '').trim().slice(0, 2048) : '';
      const rawTenantBToken = typeof body.tenantBToken === 'string' ? body.tenantBToken.replace(/[\r\n\u0000-\u001f\u007f]/g, '').trim().slice(0, 2048) : '';
      const gitHistoryLimit =
        typeof body.gitHistoryLimit === 'number' && Number.isFinite(body.gitHistoryLimit) && body.gitHistoryLimit > 0
          ? Math.min(500, Math.max(1, Math.floor(body.gitHistoryLimit)))
          : undefined;

      const startReq: StartRunRequest = {
        tier,
        ...(typeof body.label === 'string' && body.label.trim() ? { label: body.label.trim() } : {}),
        ...(repoPath ? { repoPath } : {}),
        ...(url ? { url } : {}),
        ...(staticDir ? { staticDir } : {}),
        ...(parseStringArray(body.routes) ? { routes: parseStringArray(body.routes) } : {}),
        ...(body.crawl !== undefined ? { crawl: Boolean(body.crawl) } : {}),
        ...(typeof body.maxPages === 'number' && Number.isFinite(body.maxPages) ? { maxPages: body.maxPages } : {}),
        ...(body.online !== undefined ? { online: Boolean(body.online) } : {}),
        ...(body.semgrep !== undefined ? { semgrep: Boolean(body.semgrep) } : {}),
        ...(body.publicMode !== undefined ? { publicMode: Boolean(body.publicMode) } : {}),
        ...(body.renderPdf !== undefined ? { renderPdf: Boolean(body.renderPdf) } : {}),
        ...(storageStatePath ? { storageStatePath } : {}),
        ...(fuzzEnabled ? { fuzz: true } : {}),
        ...(fuzzEnabled && sanitizedFuzzSeed ? { fuzzSeed: sanitizedFuzzSeed } : {}),
        ...(rawBaseRef ? { baseRef: rawBaseRef } : {}),
        ...(rawTenantAToken ? { tenantAToken: rawTenantAToken } : {}),
        ...(rawTenantBToken ? { tenantBToken: rawTenantBToken } : {}),
        ...(body.generateSbom === true ? { generateSbom: true } : {}),
        ...(body.verifySecrets === true ? { verifySecrets: true } : {}),
        ...(gitHistoryLimit !== undefined ? { gitHistoryLimit } : {})
      };

      const started = scanManager.startRun(startReq, { brand });
      sendJson(res, 202, started);
      return;
    }

    if (method === 'POST' && pathname === '/api/autofix/preview') {
      const session = requireOperatorSession(req);
      void session;
      const body = await readJsonBodyWithinLimit<Partial<AutofixPreviewRequest>>(req);
      const repoPath =
        typeof body.repoPath === 'string' && body.repoPath.trim()
          ? validateOperatorPath(body.repoPath, 'dir', workspaceRoot)
          : workspaceRoot;
      if (!repoPath) {
        throw new DashboardHttpError(400, 'Provide a valid local repoPath for WeldPatch preview.');
      }
      const validCodemodIds = new Set<string>(DETERMINISTIC_CODEMOD_CATALOG.map((c) => c.id));
      const validRecipeIds = new Set<string>(MULTI_FILE_RECIPE_IDS);
      const requestedCodemodId =
        typeof body.codemodId === 'string' && body.codemodId.trim() ? body.codemodId.trim() : undefined;
      const requestedRecipeId =
        typeof body.recipeId === 'string' && body.recipeId.trim() ? body.recipeId.trim() : undefined;
      if (requestedCodemodId && !validCodemodIds.has(requestedCodemodId)) {
        throw new DashboardHttpError(400, `Unknown WeldPatch codemodId "${requestedCodemodId}".`);
      }
      if (requestedRecipeId && !validRecipeIds.has(requestedRecipeId)) {
        throw new DashboardHttpError(400, `Unknown WeldPatch recipeId "${requestedRecipeId}".`);
      }
      const cfg = await loadProdWeldConfig(repoPath, { trustDeclarativeJson: true, tier: 'fast' });
      const ignoreDirs = cfg.ignoreDirs ?? DEFAULT_IGNORE_DIRS;
      const ignoreFiles = cfg.ignoreFiles ?? [];
      const warm = loadOrRefreshWarmContext(repoPath, { ignoreDirs, ignoreFiles });
      const report = await runAudit({
        tier: 'fast',
        repoPath,
        ignoreDirs,
        ignoreFiles,
        warmContext: warm
      });
      const files = warm.files;
      const requestedBugClass =
        typeof body.bugClass === 'string' && body.bugClass.trim() ? body.bugClass.trim() : undefined;

      const bundle = await planAutoFixBundle({
        repoRoot: repoPath,
        files,
        findings: report.findings,
        appContext: warm.appContext,
        ...(requestedBugClass ? { bugClass: requestedBugClass } : {}),
        ...(requestedCodemodId
          ? { codemodIds: [requestedCodemodId as DeterministicCodemodId] }
          : {}),
        ...(requestedRecipeId
          ? { recipeIds: [requestedRecipeId as MultiFileRecipeId] }
          : {})
      });
      const { proposals: planned, recipeResults, planDigest } = bundle;

      const buildFocusedDiff = (beforeText: string, afterText: string) => {
        const beforeLines = beforeText.split(/\r?\n/);
        const afterLines = afterText.split(/\r?\n/);
        let firstDiff = 0;
        const minLen = Math.min(beforeLines.length, afterLines.length);
        while (firstDiff < minLen && beforeLines[firstDiff] === afterLines[firstDiff]) {
          firstDiff += 1;
        }
        let bEnd = beforeLines.length - 1;
        let aEnd = afterLines.length - 1;
        while (bEnd >= firstDiff && aEnd >= firstDiff && beforeLines[bEnd] === afterLines[aEnd]) {
          bEnd -= 1;
          aEnd -= 1;
        }
        const ctxStart = Math.max(0, firstDiff - 2);
        const bSliceEnd = Math.min(beforeLines.length, bEnd + 3);
        const aSliceEnd = Math.min(afterLines.length, aEnd + 3);
        const hunkLines: string[] = [`@@ line ${firstDiff + 1} @@`];
        for (let i = ctxStart; i < firstDiff; i += 1) {
          hunkLines.push(`  ${beforeLines[i] ?? ''}`);
        }
        for (let i = firstDiff; i <= bEnd && i < beforeLines.length; i += 1) {
          hunkLines.push(`- ${beforeLines[i] ?? ''}`);
        }
        for (let i = firstDiff; i <= aEnd && i < afterLines.length; i += 1) {
          hunkLines.push(`+ ${afterLines[i] ?? ''}`);
        }
        for (let i = aEnd + 1; i < aSliceEnd; i += 1) {
          hunkLines.push(`  ${afterLines[i] ?? ''}`);
        }
        return {
          beforeSnippet: beforeLines.slice(ctxStart, bSliceEnd).join('\n').slice(0, 1200),
          afterSnippet: afterLines.slice(ctxStart, aSliceEnd).join('\n').slice(0, 1200),
          diffSnippet: hunkLines.join('\n').slice(0, 1400)
        };
      };
      const codemodDtos = planned.map((p) => {
        const focused = buildFocusedDiff(p.beforeContent, p.afterContent);
        return {
          codemodId: p.codemodId,
          kind: 'codemod' as const,
          filePath: p.filePath,
          bugClass: p.bugClass,
          description: p.description,
          beforeSnippet: focused.beforeSnippet,
          afterSnippet: focused.afterSnippet,
          diffSnippet: focused.diffSnippet
        };
      });
      const recipeDtos = recipeResults.flatMap((rr) => {
        const recipeBugClass =
          requestedBugClass ??
          MULTI_FILE_RECIPE_CATALOG.find((c) => c.id === rr.recipeId)?.bugClasses[0] ??
          rr.recipeId;
        return rr.edits.map((e) => {
          const focused = buildFocusedDiff(e.beforeContent ?? '', e.afterContent);
          return {
            codemodId: rr.recipeId,
            kind: 'recipe' as const,
            recipeId: rr.recipeId,
            filePath: e.relPath,
            bugClass: recipeBugClass,
            description: e.description,
            beforeSnippet: focused.beforeSnippet,
            afterSnippet: focused.afterSnippet,
            diffSnippet: focused.diffSnippet
          };
        });
      });
      const applicableRecipeIds = recipeResults
        .filter((rr) => rr.status === 'APPLICABLE' && rr.appliedEditCount > 0)
        .map((rr) => rr.recipeId);
      const payload: AutofixPreviewResponse = {
        proposals: [...codemodDtos, ...recipeDtos].slice(0, 16),
        planDigest,
        ...(applicableRecipeIds.length > 0 ? { recipeIds: applicableRecipeIds } : {})
      };
      sendJson(res, 200, payload);
      return;
    }

    if (method === 'POST' && pathname === '/api/autofix/apply') {
      const session = requireOperatorSession(req);
      void session;
      const body = await readJsonBodyWithinLimit<Partial<AutofixApplyRequest>>(req);
      const repoPath =
        typeof body.repoPath === 'string' && body.repoPath.trim()
          ? validateOperatorPath(body.repoPath, 'dir', workspaceRoot)
          : workspaceRoot;
      if (!repoPath) {
        throw new DashboardHttpError(400, 'Provide a valid local repoPath for WeldPatch apply.');
      }
      const validCodemodIds = new Set<string>(DETERMINISTIC_CODEMOD_CATALOG.map((c) => c.id));
      const validRecipeIds = new Set<string>(MULTI_FILE_RECIPE_IDS);
      let codemodIds: DeterministicCodemodId[] | undefined;
      let recipeIds: MultiFileRecipeId[] | undefined;

      if (Array.isArray(body.recipeIds) && body.recipeIds.length > 0) {
        const cleaned: MultiFileRecipeId[] = [];
        for (const rawId of body.recipeIds) {
          const trimmed = typeof rawId === 'string' ? rawId.trim() : '';
          if (!trimmed || !validRecipeIds.has(trimmed)) {
            throw new DashboardHttpError(400, `Unknown WeldPatch recipeId "${String(rawId)}".`);
          }
          cleaned.push(trimmed as MultiFileRecipeId);
        }
        recipeIds = cleaned;
      } else if (typeof body.recipeId === 'string' && body.recipeId.trim()) {
        const trimmed = body.recipeId.trim();
        if (!validRecipeIds.has(trimmed)) {
          throw new DashboardHttpError(400, `Unknown WeldPatch recipeId "${trimmed}".`);
        }
        recipeIds = [trimmed as MultiFileRecipeId];
      }

      const requestedBugClass =
        typeof body.bugClass === 'string' && body.bugClass.trim() ? body.bugClass.trim() : undefined;

      if (typeof body.codemodId === 'string' && body.codemodId.trim()) {
        const trimmedId = body.codemodId.trim();
        if (!validCodemodIds.has(trimmedId)) {
          throw new DashboardHttpError(400, `Unknown WeldPatch codemodId "${trimmedId}".`);
        }
        codemodIds = [trimmedId as DeterministicCodemodId];
      } else if (!recipeIds && requestedBugClass) {
        const matchingCodemods = DETERMINISTIC_CODEMOD_CATALOG.filter((c) =>
          c.bugClasses.includes(requestedBugClass)
        ).map((c) => c.id);
        const matchingRecipes = resolveMultiFileRecipeIdsForBugClass(requestedBugClass);
        if (matchingCodemods.length === 0 && matchingRecipes.length === 0) {
          throw new DashboardHttpError(
            400,
            `No deterministic WeldPatch codemod or recipe registered for bugClass "${requestedBugClass}".`
          );
        }
      }

      const planDigest =
        typeof body.planDigest === 'string' && body.planDigest.trim()
          ? body.planDigest.trim()
          : undefined;
      if (planDigest && !/^[a-f0-9]{64}$/i.test(planDigest)) {
        throw new DashboardHttpError(400, 'Invalid planDigest format (expected 64-char SHA-256 hex).');
      }

      const cfg = await loadProdWeldConfig(repoPath, { trustDeclarativeJson: true, tier: 'fast' });
      const resFix = await runVerifiedAutoFixWithChainZeroGate({
        repoPath,
        apply: true,
        ...(requestedBugClass ? { bugClass: requestedBugClass } : {}),
        ...(codemodIds ? { codemodIds } : {}),
        ...(recipeIds ? { recipeIds } : {}),
        ...(planDigest ? { planDigest } : {}),
        ...(cfg.ignoreDirs ? { ignoreDirs: cfg.ignoreDirs } : {}),
        ...(cfg.ignoreFiles ? { ignoreFiles: cfg.ignoreFiles } : {})
      });
      const payload: AutofixApplyResponse = {
        accepted: resFix.accepted,
        appliedToTarget: resFix.appliedToTarget,
        rolledBack: resFix.rolledBack,
        outcome: resFix.outcome,
        ...(resFix.journalId ? { journalId: resFix.journalId } : {}),
        planDigest: resFix.planDigest,
        ...(resFix.appliedRecipeIds && resFix.appliedRecipeIds.length > 0
          ? { appliedRecipeIds: resFix.appliedRecipeIds }
          : {}),
        reason: resFix.reason,
        scoreBefore: resFix.scoreBefore,
        scoreAfter: resFix.scoreAfter,
        chainsBefore: resFix.chainsBefore,
        chainsAfter: resFix.chainsAfter,
        chainZeroProven: resFix.chainZeroProven,
        resolvedFindingsCount: resFix.resolvedFindingsCount,
        newRegressionsCount: resFix.newRegressionsCount
      };
      sendJson(res, 200, payload);
      return;
    }

    if (method === 'POST' && pathname === '/api/autofix/rollback') {
      const session = requireOperatorSession(req);
      void session;
      const body = await readJsonBodyWithinLimit<Partial<AutofixRollbackRequest>>(req);
      const repoPath =
        typeof body.repoPath === 'string' && body.repoPath.trim()
          ? validateOperatorPath(body.repoPath, 'dir', workspaceRoot)
          : workspaceRoot;
      if (!repoPath) {
        throw new DashboardHttpError(400, 'Provide a valid local repoPath for WeldPatch rollback.');
      }
      const journalId = typeof body.journalId === 'string' ? body.journalId.trim() : '';
      if (!journalId || !/^[A-Za-z0-9._-]+$/.test(journalId) || journalId === '.' || journalId === '..') {
        throw new DashboardHttpError(400, 'Provide a valid rollback journalId.');
      }
      const rb = rollbackJournalById({
        repoRoot: repoPath,
        journalId,
        force: Boolean(body.force)
      });
      const payload: AutofixRollbackResponse = {
        ok: rb.ok,
        outcome: rb.outcome,
        journalId: rb.journalId,
        restoredFiles: rb.restoredFiles,
        removedFiles: rb.removedFiles,
        conflictedFiles: rb.conflictedFiles.map((c) => ({ relPath: c.relPath, hint: c.hint })),
        reason: rb.reason
      };
      sendJson(res, rb.ok ? 200 : 409, payload);
      return;
    }

    // /api/runs/:runId/events (SSE)
    const runEventsMatch = pathname.match(/^\/api\/runs\/([^/]+)\/events$/);
    if (method === 'GET' && runEventsMatch?.[1]) {
      const session = requireAuthenticatedSession(req, false);
      void session;
      const runId = safeDecodeSegment(runEventsMatch[1]);
      if (!RUN_ID_RE.test(runId)) {
        throw new DashboardHttpError(400, 'Invalid runId format.');
      }
      const meta = store.getRunMeta(runId);
      if (!meta) {
        throw new DashboardHttpError(404, 'Run not found.');
      }

      const headerLastId = req.headers['last-event-id'];
      const queryLastId = parsedUrl.searchParams.get('lastEventId');
      const rawLastId = (typeof headerLastId === 'string' ? headerLastId : queryLastId ?? '0').trim();
      const lastEventId = /^\d+$/.test(rawLastId) ? Number.parseInt(rawLastId, 10) : 0;

      res.writeHead(
        200,
        buildSecurityHeaders({
          'Content-Type': 'text/event-stream; charset=utf-8',
          Connection: 'keep-alive',
          'X-Accel-Buffering': 'no'
        })
      );
      res.flushHeaders();

      const writeEvent = (eventId: number, data: unknown): void => {
        if (res.writableEnded) return;
        res.write(`id: ${eventId}\ndata: ${JSON.stringify(data)}\n\n`);
      };

      const missed = scanManager.getEventsSince(runId, lastEventId);
      for (const entry of missed) {
        writeEvent(entry.id, entry.event);
      }

      if (!scanManager.isRunActive(runId)) {
        const latestMeta = store.getRunMeta(runId);
        if (!res.writableEnded) {
          res.write(`event: done\ndata: ${JSON.stringify({ runId, status: latestMeta?.status ?? meta.status })}\n\n`);
          res.end();
        }
        return;
      }

      const heartbeat = setInterval(() => {
        if (!res.writableEnded) {
          res.write(': heartbeat\n\n');
        }
      }, SSE_HEARTBEAT_MS);

      let cleanedUp = false;
      let unsubscribe = (): void => {};
      const cleanup = (): void => {
        if (cleanedUp) return;
        cleanedUp = true;
        clearInterval(heartbeat);
        unsubscribe();
      };

      unsubscribe = scanManager.subscribe(
        runId,
        (entry) => {
          writeEvent(entry.id, entry.event);
        },
        () => {
          const latestMeta = store.getRunMeta(runId);
          if (!res.writableEnded) {
            res.write(`event: done\ndata: ${JSON.stringify({ runId, status: latestMeta?.status ?? 'COMPLETED' })}\n\n`);
            res.end();
          }
          cleanup();
        }
      );

      req.on('close', cleanup);
      return;
    }

    // /api/runs/:runId/cancel
    const runCancelMatch = pathname.match(/^\/api\/runs\/([^/]+)\/cancel$/);
    if (method === 'POST' && runCancelMatch?.[1]) {
      const session = requireOperatorSession(req);
      void session;
      const runId = safeDecodeSegment(runCancelMatch[1]);
      if (!RUN_ID_RE.test(runId)) {
        throw new DashboardHttpError(400, 'Invalid runId format.');
      }
      const cancelled = scanManager.cancelRun(runId);
      sendJson(res, 200, cancelled);
      return;
    }

    // /api/runs/:runId/exchange-export
    const runExchangeExportMatch = pathname.match(/^\/api\/runs\/([^/]+)\/exchange-export$/);
    if (method === 'GET' && runExchangeExportMatch?.[1]) {
      const session = requireAuthenticatedSession(req, false);
      void session;
      const runId = safeDecodeSegment(runExchangeExportMatch[1]);
      if (!RUN_ID_RE.test(runId)) {
        throw new DashboardHttpError(400, 'Invalid runId format.');
      }
      const meta = store.getRunMeta(runId);
      if (!meta) {
        throw new DashboardHttpError(404, 'Run not found.');
      }
      const rawReport = store.loadRunReport(runId);
      if (!rawReport) {
        throw new DashboardHttpError(409, 'Report is not yet available for this run.');
      }
      const publicMode = parsedUrl.searchParams.get('publicMode') === '1';
      const report = publicMode ? toPublicReport(rawReport) : rawReport;
      const ruleCatalog = await buildRuleCatalog({ exchangeDir });
      const exchangeReport = assertValidExchangeReport(
        mapAuditReportToExchangeReport(report, { ruleCatalog })
      );
      const buf = Buffer.from(`${JSON.stringify(exchangeReport, null, 2)}\n`, 'utf8');
      res.writeHead(
        200,
        buildSecurityHeaders({
          'Content-Type': 'application/json; charset=utf-8',
          'Content-Length': String(buf.byteLength),
          'Content-Disposition': `attachment; filename="audit-exchange-${runId}.json"`
        })
      );
      res.end(buf);
      return;
    }

    // /api/runs/:runId/demo-snapshot
    const runDemoSnapshotMatch = pathname.match(/^\/api\/runs\/([^/]+)\/demo-snapshot$/);
    if (method === 'GET' && runDemoSnapshotMatch?.[1]) {
      const session = requireAuthenticatedSession(req, false);
      void session;
      const runId = safeDecodeSegment(runDemoSnapshotMatch[1]);
      if (!RUN_ID_RE.test(runId)) {
        throw new DashboardHttpError(400, 'Invalid runId format.');
      }
      const meta = store.getRunMeta(runId);
      if (!meta) {
        throw new DashboardHttpError(404, 'Run not found.');
      }
      const rawReport = store.loadRunReport(runId);
      if (!rawReport) {
        throw new DashboardHttpError(409, 'Report is not yet available for this run.');
      }
      const publicReport = toPublicReport(rawReport);
      const snapshotHtml = renderScorecardHtml(publicReport, { publicMode: true });
      const buf = Buffer.from(snapshotHtml, 'utf8');
      res.writeHead(
        200,
        buildSecurityHeaders({
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Length': String(buf.byteLength),
          'Content-Disposition': 'attachment; filename="prodweld-demo-snapshot.html"'
        })
      );
      res.end(buf);
      return;
    }

    // /api/runs/:runId/artifacts/:fileName
    const runArtifactMatch = pathname.match(/^\/api\/runs\/([^/]+)\/artifacts\/([^/]+)$/);
    if (method === 'GET' && runArtifactMatch?.[1] && runArtifactMatch[2]) {
      const session = requireAuthenticatedSession(req, false);
      void session;
      const runId = safeDecodeSegment(runArtifactMatch[1]);
      const fileName = safeDecodeSegment(runArtifactMatch[2]);
      await serveArtifact(res, 'runs', runId, fileName, parsedUrl);
      return;
    }

    // /api/runs/:runId (GET / DELETE)
    const runDetailMatch = pathname.match(/^\/api\/runs\/([^/]+)$/);
    if (runDetailMatch?.[1]) {
      const runId = safeDecodeSegment(runDetailMatch[1]);
      if (!RUN_ID_RE.test(runId)) {
        throw new DashboardHttpError(400, 'Invalid runId format.');
      }

      if (method === 'GET') {
        const session = requireAuthenticatedSession(req, false);
        void session;
        const meta = store.getRunMeta(runId);
        if (!meta) {
          throw new DashboardHttpError(404, 'Run not found.');
        }
        const rawReport = store.loadRunReport(runId);
        if (!rawReport) {
          throw new DashboardHttpError(409, 'Report is not yet available for this run.');
        }
        const publicMode = parsedUrl.searchParams.get('publicMode') === '1';
        const report = publicMode ? toPublicReport(rawReport) : rawReport;
        const compliance = summarizeCompliance(report);
        const badge = computeBadgePayload(report);
        const artifacts = store.listRunArtifacts(runId);
        const payload: RunDetailResponse = {
          meta,
          report,
          compliance,
          badge,
          artifacts,
          publicMode
        };
        sendJson(res, 200, payload);
        return;
      }

      if (method === 'DELETE') {
        const session = requireOperatorSession(req);
        void session;
        if (scanManager.isRunActive(runId)) {
          throw new DashboardHttpError(409, 'Cannot delete a run while it is actively executing.');
        }
        const deleted = store.deleteRun(runId);
        if (!deleted) {
          throw new DashboardHttpError(404, 'Run not found.');
        }
        sendJson(res, 200, { deleted: true });
        return;
      }
    }

    // /api/diff/export (GET HTML or PDF)
    if (method === 'GET' && pathname === '/api/diff/export') {
      const session = requireAuthenticatedSession(req, false);
      void session;
      const beforeRunId = (parsedUrl.searchParams.get('beforeRunId') ?? '').trim();
      const afterRunId = (parsedUrl.searchParams.get('afterRunId') ?? '').trim();
      const format = (parsedUrl.searchParams.get('format') ?? 'html').trim().toLowerCase();
      const publicMode = parsedUrl.searchParams.get('publicMode') === '1';

      if (!RUN_ID_RE.test(beforeRunId) || !RUN_ID_RE.test(afterRunId)) {
        throw new DashboardHttpError(400, 'Both beforeRunId and afterRunId must be valid run IDs.');
      }
      if (format !== 'html' && format !== 'pdf') {
        throw new DashboardHttpError(400, 'Invalid format. Expected html or pdf.');
      }

      const beforeRaw = store.loadRunReport(beforeRunId);
      const afterRaw = store.loadRunReport(afterRunId);
      if (!beforeRaw || !afterRaw) {
        throw new DashboardHttpError(404, 'One or both selected runs do not have a saved scorecard.');
      }

      const before = publicMode ? toPublicReport(beforeRaw) : beforeRaw;
      const after = publicMode ? toPublicReport(afterRaw) : afterRaw;
      const diff = diffReports(before, after);
      const diffHtml = renderDiffHtml(diff);

      if (format === 'html') {
        const htmlBuf = Buffer.from(diffHtml, 'utf8');
        res.writeHead(
          200,
          buildSecurityHeaders({
            'Content-Type': 'text/html; charset=utf-8',
            'Content-Length': String(htmlBuf.byteLength),
            'Content-Disposition': 'attachment; filename="diff-report.html"'
          })
        );
        res.end(htmlBuf);
        return;
      }

      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pw-diff-pdf-'));
      const tmpPdfPath = path.join(tmpDir, 'diff-report.pdf');
      try {
        await renderHtmlToPdf(diffHtml, tmpPdfPath);
        const pdfBuf = fs.readFileSync(tmpPdfPath);
        res.writeHead(
          200,
          buildSecurityHeaders({
            'Content-Type': 'application/pdf',
            'Content-Length': String(pdfBuf.byteLength),
            'Content-Disposition': 'attachment; filename="diff-report.pdf"'
          })
        );
        res.end(pdfBuf);
      } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      }
      return;
    }

    // /api/diff
    if (method === 'POST' && pathname === '/api/diff') {
      const session = requireOperatorSession(req);
      void session;
      const body = await readJsonBodyWithinLimit<Partial<DiffRequest>>(req);
      const beforeRunId = typeof body.beforeRunId === 'string' ? body.beforeRunId.trim() : '';
      const afterRunId = typeof body.afterRunId === 'string' ? body.afterRunId.trim() : '';
      if (!RUN_ID_RE.test(beforeRunId) || !RUN_ID_RE.test(afterRunId)) {
        throw new DashboardHttpError(400, 'Both beforeRunId and afterRunId must be valid run IDs.');
      }
      const beforeRaw = store.loadRunReport(beforeRunId);
      const afterRaw = store.loadRunReport(afterRunId);
      if (!beforeRaw || !afterRaw) {
        throw new DashboardHttpError(404, 'One or both selected runs do not have a saved scorecard.');
      }
      const publicMode = Boolean(body.publicMode);
      const before = publicMode ? toPublicReport(beforeRaw) : beforeRaw;
      const after = publicMode ? toPublicReport(afterRaw) : afterRaw;
      const diff = diffReports(before, after);
      const payload: DiffResponse = {
        diff,
        afterBadge: computeBadgePayload(after),
        afterRunId
      };
      sendJson(res, 200, payload);
      return;
    }

    // /api/packs (GET / POST)
    if (method === 'GET' && pathname === '/api/packs') {
      const session = requireAuthenticatedSession(req, false);
      void session;
      const payload: PacksListResponse = {
        packs: store.listPacks()
      };
      sendJson(res, 200, payload);
      return;
    }

    if (method === 'POST' && pathname === '/api/packs') {
      const session = requireOperatorSession(req);
      void session;
      const body = await readJsonBodyWithinLimit<Partial<CreatePackRequest>>(req);
      const clientName = typeof body.clientName === 'string' ? body.clientName.trim() : '';
      if (!clientName) {
        throw new DashboardHttpError(400, 'clientName is required.');
      }

      const sourceRunId =
        typeof body.sourceRunId === 'string' && body.sourceRunId.trim()
          ? body.sourceRunId.trim()
          : undefined;
      const beforeRunId =
        typeof body.beforeRunId === 'string' && body.beforeRunId.trim()
          ? body.beforeRunId.trim()
          : undefined;

      let precomputedReport: AuditReport | undefined;
      let beforeReport: AuditReport | undefined;
      let repoPath: string | undefined;
      let staticDir: string | undefined;
      let url: string | undefined;
      let stateFilePath: string | undefined;

      if (sourceRunId) {
        if (!RUN_ID_RE.test(sourceRunId)) {
          throw new DashboardHttpError(400, 'Invalid sourceRunId format.');
        }
        precomputedReport = store.loadRunReport(sourceRunId);
        if (!precomputedReport) {
          throw new DashboardHttpError(404, 'Source run scorecard not found.');
        }
      } else {
        repoPath =
          typeof body.repoPath === 'string' && body.repoPath.trim()
            ? validateOperatorPath(body.repoPath, 'dir', workspaceRoot)
            : undefined;
        staticDir =
          typeof body.staticDir === 'string' && body.staticDir.trim()
            ? validateOperatorPath(body.staticDir, 'dir', workspaceRoot)
            : undefined;
        stateFilePath =
          typeof body.storageStatePath === 'string' && body.storageStatePath.trim()
            ? validateOperatorPath(body.storageStatePath, 'json-file', workspaceRoot)
            : undefined;
        url =
          typeof body.url === 'string' && body.url.trim()
            ? await validateTargetUrl(body.url, boundPort, blockPrivateTargets)
            : undefined;
        if (!repoPath && !url && !staticDir) {
          throw new DashboardHttpError(400, 'Provide sourceRunId or at least one target (repoPath, url, staticDir).');
        }
      }

      if (beforeRunId) {
        if (!RUN_ID_RE.test(beforeRunId)) {
          throw new DashboardHttpError(400, 'Invalid beforeRunId format.');
        }
        beforeReport = store.loadRunReport(beforeRunId);
        if (!beforeReport) {
          throw new DashboardHttpError(404, 'Before run scorecard not found.');
        }
      }

      const rawBadgeUrl =
        typeof body.badgeUrl === 'string' && body.badgeUrl.trim()
          ? body.badgeUrl.trim()
          : undefined;
      const badgeUrl = rawBadgeUrl !== undefined ? validateBadgeUrl(rawBadgeUrl) : undefined;

      const cfg = repoPath
        ? await loadProdWeldConfig(repoPath, { trustDeclarativeJson: true, tier: 'release' })
        : {};
      const effectiveBrand = sanitizeBrandName(body.brand, sanitizeBrandName(cfg.brand, brand));

      const packId = store.generatePackId();
      const packDir = store.ensurePackDir(packId);

      const result = await runClientPack({
        clientName,
        packageName: typeof body.packageName === 'string' ? body.packageName : undefined,
        badgeUrl,
        brand: effectiveBrand,
        outDir: packDir,
        renderPdf: Boolean(body.renderPdf),
        precomputedReport,
        beforeReport,
        repoPath,
        url,
        staticDir,
        routes: parseStringArray(body.routes),
        crawl: body.crawl !== undefined ? Boolean(body.crawl) : cfg.crawl,
        maxPages: typeof body.maxPages === 'number' && Number.isFinite(body.maxPages) ? body.maxPages : cfg.maxPages,
        online: body.online !== undefined ? Boolean(body.online) : cfg.online,
        semgrep: body.semgrep !== undefined ? Boolean(body.semgrep) : cfg.semgrep,
        storageStatePath: stateFilePath ?? cfg.storageStatePath,
        ...(cfg.ignoreDirs ? { ignoreDirs: cfg.ignoreDirs } : {}),
        ...(cfg.ignoreFiles ? { ignoreFiles: cfg.ignoreFiles } : {}),
        ...(cfg.smokeFlows ? { smokeFlows: cfg.smokeFlows } : {})
      });

      const fileNames = result.files.map((f) => f.fileName);
      verifyPackWeldShield(packDir, fileNames);

      const packEntry: PackIndexEntry = {
        packId,
        createdAt: new Date().toISOString(),
        clientName: result.clientName,
        clientSlug: result.clientSlug,
        packageName: result.packageName,
        ...(sourceRunId ? { sourceRunId } : {}),
        ...(beforeRunId ? { beforeRunId } : {}),
        outDir: packDir,
        score: result.score,
        grade: result.grade,
        status: result.status,
        p0Count: result.p0Count,
        p1Count: result.p1Count,
        p2Count: result.p2Count,
        badgeIncluded: result.badgeIncluded,
        ...(result.badgeReason ? { badgeReason: result.badgeReason } : {}),
        weldShieldVerified: result.weldShieldVerified,
        files: result.files.map((f) => ({ fileName: f.fileName, bytes: f.bytes }))
      };

      store.upsertPack(packEntry);
      const payload: CreatePackResponse = { packId, pack: packEntry };
      sendJson(res, 201, payload);
      return;
    }

    // /api/packs/:packId/artifacts/:fileName
    const packArtifactMatch = pathname.match(/^\/api\/packs\/([^/]+)\/artifacts\/([^/]+)$/);
    if (method === 'GET' && packArtifactMatch?.[1] && packArtifactMatch[2]) {
      const session = requireAuthenticatedSession(req, false);
      void session;
      const packId = safeDecodeSegment(packArtifactMatch[1]);
      const fileName = safeDecodeSegment(packArtifactMatch[2]);
      await serveArtifact(res, 'packs', packId, fileName, parsedUrl);
      return;
    }

    // /api/packs/:packId (DELETE)
    const packDeleteMatch = pathname.match(/^\/api\/packs\/([^/]+)$/);
    if (method === 'DELETE' && packDeleteMatch?.[1]) {
      const session = requireOperatorSession(req);
      void session;
      const packId = safeDecodeSegment(packDeleteMatch[1]);
      if (!PACK_ID_RE.test(packId)) {
        throw new DashboardHttpError(400, 'Invalid packId format.');
      }
      const deleted = store.deletePack(packId);
      if (!deleted) {
        throw new DashboardHttpError(404, 'Client pack not found.');
      }
      sendJson(res, 200, { deleted: true });
      return;
    }

    // /api/packs/:packId/download.zip
    const packZipMatch = pathname.match(/^\/api\/packs\/([^/]+)\/download\.zip$/);
    if (method === 'GET' && packZipMatch?.[1]) {
      const session = requireAuthenticatedSession(req, false);
      void session;
      const packId = safeDecodeSegment(packZipMatch[1]);
      if (!PACK_ID_RE.test(packId)) {
        throw new DashboardHttpError(400, 'Invalid packId format.');
      }
      const pack = store.getPack(packId);
      if (!pack) {
        throw new DashboardHttpError(404, 'Client pack not found.');
      }

      const fileNames = pack.files.map((f) => f.fileName);
      const entries = fileNames.map((fileName) => {
        const containedPath = validateContainedArtifactPath(store.getDataDir(), 'packs', packId, fileName);
        return {
          fileName: path.basename(containedPath),
          data: fs.readFileSync(containedPath)
        };
      });

      const packDir = store.getPackDir(packId);
      verifyPackWeldShield(packDir, entries.map((e) => e.fileName));

      const zipBuf = buildZipBuffer(entries);
      const safeSlug = slugifyClientName(pack.clientSlug || pack.clientName);
      res.writeHead(
        200,
        buildSecurityHeaders({
          'Content-Type': 'application/zip',
          'Content-Length': String(zipBuf.byteLength),
          'Content-Disposition': `attachment; filename="${safeSlug}-prodweld-pack.zip"`
        })
      );
      res.end(zipBuf);
      return;
    }

    // /api/exchange/intel/refresh (POST: explicit on-demand ArcBeacon v2 live fetch — zero auto-fetch on Dashboard open)
    if (method === 'POST' && pathname === '/api/exchange/intel/refresh') {
      const session = requireOperatorSession(req);
      void session;
      const beacon = await fetchArcBeaconSummary({
        online: true,
        ...(options.beaconFetchFn ? { fetchFn: options.beaconFetchFn } : {})
      });
      let persisted = false;
      if (beacon.available) {
        saveArcBeaconSnapshot(exchangeDir, beacon);
        persisted = true;
      }
      const latestReport = findLatestCompletedReport();
      const loops = buildAutonomousLoopSummary({
        repoRoot: workspaceRoot ?? process.cwd(),
        exchangeDir,
        ...(latestReport ? { latestReport } : {}),
        beacon
      });
      const payload: IntelRefreshResponse = {
        beacon,
        persisted,
        loops
      };
      sendJson(res, 200, payload);
      return;
    }

    // /api/exchange/overview
    if (method === 'GET' && pathname === '/api/exchange/overview') {
      const session = requireAuthenticatedSession(req, false);
      const catalog = await buildRuleCatalog({ exchangeDir });
      const inbox = loadGapInbox(exchangeDir);
      const gaps = sortGapsForQueue(inbox?.gaps ?? []);
      const aliasesLedger = loadRuleAliases(exchangeDir);
      const fpInbox = loadFalsePositiveInbox(exchangeDir);
      const openFalsePositivesCount = (fpInbox?.fps ?? []).filter(
        (fp) => fp.status === 'open'
      ).length;
      const wbInbox = loadWeldBenchCandidatesInbox(exchangeDir);
      const weldBenchCandidates = sortWeldBenchCandidates(wbInbox.candidates);
      const openWeldBenchCandidatesCount = weldBenchCandidates.filter(
        (c) => c.status !== 'promoted' && c.status !== 'rejected'
      ).length;
      const backlogPath = path.join(exchangeDir, 'GAP_BACKLOG.md');
      const backlogMarkdown = fs.existsSync(backlogPath)
        ? fs.readFileSync(backlogPath, 'utf8')
        : '';
      const loops = buildLoopSummary();
      const radar = runStackRadar({
        repoRoot: workspaceRoot ?? process.cwd(),
        auditorIds: discoveredAuditors.map((a) => a.id)
      });
      const coverageGaps = radar.gaps.filter((g) => g.status !== 'covered');
      const openGaps = gaps.filter((g) => g.status === 'proposed' || g.status === 'accepted').length;
      const promotedGaps = gaps.filter((g) => g.status === 'implemented').length;
      const payload: ExchangeOverviewResponse = {
        ...(session.scope === 'operator' ? { exchangeDir } : {}),
        counts: {
          auditors: auditorCount,
          rules: catalog.length,
          learnedAliases: aliasesLedger.mappings.length,
          openGaps,
          promotedGaps,
          openFalsePositivesCount,
          openWeldBenchCandidatesCount,
          weldLabCatchRate: loops.weldLab.recallCatchRate ?? null,
          osvKevStatus: formatOsvKevStatus(loops),
          virtualPatchCount: loops.patches.virtualPatchCount
        },
        catalog,
        gaps,
        aliases: aliasesLedger.mappings,
        backlogMarkdown,
        loops,
        coverageGaps,
        weldBenchCandidates
      };
      sendJson(res, 200, payload);
      return;
    }

    // /api/exchange/taxonomy (GET: operator + readonly)
    if (method === 'GET' && pathname === '/api/exchange/taxonomy') {
      const session = requireAuthenticatedSession(req, false);
      void session;
      const bugClasses = discoveredAuditors.flatMap((a) => a.bugClasses);
      const auditorIds = discoveredAuditors.map((a) => a.id);
      const taxonomy = evaluateTaxonomyCoverage({ bugClasses, auditorIds });
      const radar = runStackRadar({
        repoRoot: workspaceRoot ?? process.cwd(),
        auditorIds
      });
      const payload: TaxonomyCoverageResponse = {
        taxonomy,
        radar
      };
      sendJson(res, 200, payload);
      return;
    }

    // /api/exchange/summary
    if (method === 'GET' && pathname === '/api/exchange/summary') {
      const session = requireAuthenticatedSession(req, false);
      const catalog = await buildRuleCatalog({ exchangeDir });
      const inbox = loadGapInbox(exchangeDir);
      const gaps = inbox?.gaps ?? [];
      const aliasesLedger = loadRuleAliases(exchangeDir);
      const fpInbox = loadFalsePositiveInbox(exchangeDir);
      const openGaps = gaps.filter((g) => g.status === 'proposed' || g.status === 'accepted').length;
      const promotedGaps = gaps.filter((g) => g.status === 'implemented').length;
      const openFalsePositivesCount = (fpInbox?.fps ?? []).filter(
        (fp) => fp.status === 'open'
      ).length;
      const payload: ExchangeSummaryResponse = {
        ...(session.scope === 'operator' ? { exchangeDir } : {}),
        auditors: auditorCount,
        rules: catalog.length,
        learnedAliases: aliasesLedger.mappings.length,
        openGaps,
        promotedGaps,
        openFalsePositivesCount
      };
      sendJson(res, 200, payload);
      return;
    }

    // /api/exchange/false-positives (GET: operator + readonly)
    if (method === 'GET' && pathname === '/api/exchange/false-positives') {
      const session = requireAuthenticatedSession(req, false);
      const fpInbox = loadFalsePositiveInbox(exchangeDir);
      const falsePositives = sortFpsForQueue(fpInbox?.fps ?? []);
      const openCount = falsePositives.filter((fp) => fp.status === 'open').length;
      const effectiveLedger = fpInbox ?? {
        schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
        updatedAt: new Date().toISOString(),
        fps: falsePositives
      };
      const payload: FalsePositivesListResponse = {
        ...(session.scope === 'operator' ? { exchangeDir } : {}),
        falsePositives,
        backlogMarkdown: renderFpBacklogMarkdown(effectiveLedger),
        openCount
      };
      sendJson(res, 200, payload);
      return;
    }

    // /api/exchange/false-positives (POST: operator-only, default 32_768 byte cap)
    if (method === 'POST' && pathname === '/api/exchange/false-positives') {
      const session = requireOperatorSession(req);
      void session;
      const body = await readJsonBodyWithinLimit<Partial<ReportFalsePositiveRequest>>(req);
      const auditorId = readRequiredString(body.auditorId, 'auditorId');
      if (!/^[a-z0-9][a-z0-9-]{0,63}$/i.test(auditorId)) {
        throw new DashboardHttpError(400, 'Invalid auditorId format.');
      }
      const ruleId = readRequiredString(body.ruleId, 'ruleId');
      if (!/^[a-z0-9][a-z0-9._:-]{0,95}$/i.test(ruleId)) {
        throw new DashboardHttpError(400, 'Invalid ruleId format.');
      }
      const reason = readRequiredString(body.reason, 'reason');
      const sanitizedSnippet = readRequiredString(body.sanitizedSnippet, 'sanitizedSnippet');
      const severity = typeof body.severity === 'string' ? body.severity.trim() : '';
      if (!VALID_FP_SEVERITIES.has(severity as 'P0' | 'P1' | 'P2')) {
        throw new DashboardHttpError(400, 'Invalid severity. Expected P0, P1, or P2.');
      }
      const redactList = [workspaceRoot, exchangeDir].filter((p): p is string => Boolean(p));
      const redactPaths = redactList.length > 0 ? redactList : undefined;
      const ruleFamily =
        typeof body.ruleFamily === 'string' && body.ruleFamily.trim().length > 0
          ? body.ruleFamily.trim()
          : resolveRuleFamily(ruleId);
      const sourceTool =
        typeof body.sourceTool === 'string' && body.sourceTool.trim().length > 0
          ? body.sourceTool.trim()
          : 'prodweld-dashboard';
      const target =
        typeof body.target === 'string' && body.target.trim().length > 0
          ? body.target.trim()
          : undefined;

      const scrubbedReason = sanitizeTextForWeldShield(reason, { redactPaths });
      const scrubbedSnippet = sanitizeTextForWeldShield(sanitizedSnippet, { redactPaths });
      const fpId = buildDeterministicFpId({
        auditorId,
        ruleId,
        reason: scrubbedReason,
        sanitizedSnippet: scrubbedSnippet
      });

      const proposal: FalsePositiveProposal = {
        schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
        fpId,
        sourceTool,
        reportedAt: new Date().toISOString(),
        auditorId,
        ruleId,
        ruleFamily,
        severity: severity as 'P0' | 'P1' | 'P2',
        reason: scrubbedReason,
        sanitizedSnippet: scrubbedSnippet,
        ...(target !== undefined ? { target } : {}),
        status: 'open',
        seenCount: 1
      };

      const result: IngestFpResult = ingestFalsePositives({
        proposals: [proposal],
        exchangeDir,
        redactPaths
      });
      sendJson(res, 201, result);
      return;
    }

    // /api/exchange/false-positives/:fpId/status (POST: operator-only)
    const fpStatusMatch = pathname.match(/^\/api\/exchange\/false-positives\/([^/]+)\/status$/);
    if (method === 'POST' && fpStatusMatch?.[1]) {
      const session = requireOperatorSession(req);
      void session;
      const fpId = validateSafeFpId(safeDecodeSegment(fpStatusMatch[1]));
      const body = await readJsonBodyWithinLimit<Partial<UpdateFalsePositiveStatusRequest>>(req);
      const status = typeof body.status === 'string' ? (body.status.trim() as ExchangeFpStatus) : undefined;
      if (!status || !VALID_FP_STATUSES.has(status)) {
        throw new DashboardHttpError(
          400,
          'Invalid status. Expected open, confirmed-fix, wont-fix, or resolved.'
        );
      }
      let updated: UpdateFpStatusResult;
      try {
        updated = updateFalsePositiveStatus({ fpId, status, exchangeDir });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (/not found/i.test(msg)) {
          throw new DashboardHttpError(404, msg);
        }
        throw err;
      }
      sendJson(res, 200, updated);
      return;
    }

    // /api/exchange/gaps/ingest (operator-only, 512 KB cap, max 200 proposals)
    if (method === 'POST' && pathname === '/api/exchange/gaps/ingest') {
      const session = requireOperatorSession(req);
      void session;
      const body = await readJsonBodyWithinLimit<IngestGapsApiRequest>(req, MAX_INGEST_JSON_BYTES);
      let proposals: unknown[];
      if (Array.isArray(body.proposals)) {
        proposals = body.proposals;
      } else if (typeof body.rawJson === 'string') {
        let parsed: unknown;
        try {
          parsed = JSON.parse(body.rawJson);
        } catch {
          throw new DashboardHttpError(400, 'rawJson must be valid JSON.');
        }
        if (Array.isArray(parsed)) {
          proposals = parsed;
        } else if (
          parsed !== null &&
          typeof parsed === 'object' &&
          Array.isArray((parsed as Record<string, unknown>).proposals)
        ) {
          proposals = (parsed as { proposals: unknown[] }).proposals;
        } else {
          throw new DashboardHttpError(
            400,
            'rawJson must be a JSON array or an object containing a "proposals" array.'
          );
        }
      } else {
        throw new DashboardHttpError(
          400,
          'Provide either a "proposals" array or a "rawJson" string.'
        );
      }
      if (proposals.length > MAX_INGEST_PROPOSALS) {
        throw new DashboardHttpError(
          400,
          `Too many gap proposals in one request (received ${proposals.length}, max ${MAX_INGEST_PROPOSALS}).`
        );
      }
      const result: IngestGapsApiResponse = await ingestGapProposals({
        proposals,
        exchangeDir
      });
      sendJson(res, 200, result);
      return;
    }

    // /api/exchange/discovery (GET: operator + readonly)
    if (method === 'GET' && pathname === '/api/exchange/discovery') {
      const session = requireAuthenticatedSession(req, false);
      void session;
      const catalog = await buildRuleCatalog({ exchangeDir });
      const inbox = loadGapInbox(exchangeDir);
      const fpInbox = loadFalsePositiveInbox(exchangeDir);
      const existingFeed = loadDiscoveryFeed(exchangeDir);
      const feed =
        existingFeed ??
        (await buildAndWriteDiscoveryFeed({ exchangeDir })).feed;
      const fusionProposals = loadFusionProposals(exchangeDir);
      const openGaps = (inbox?.gaps ?? []).filter(
        (g) => g.status === 'proposed' || g.status === 'accepted'
      ).length;
      const openFpCount = (fpInbox?.fps ?? []).filter((f) => f.status === 'open').length;

      let confirmed = 0;
      let overturned = 0;
      let lastHarvestAt: string | null = existingFeed?.generatedAt ?? null;
      const corpusBenchPath = path.join(workspaceRoot ?? process.cwd(), 'calibration', 'corpusBenchmark.json');
      if (fs.existsSync(corpusBenchPath)) {
        try {
          const bench = JSON.parse(fs.readFileSync(corpusBenchPath, 'utf8')) as {
            generatedAt?: string;
            findingsConfirmed?: number;
            findingsOverturnedByArbiter?: number;
          };
          confirmed = Number.isFinite(bench.findingsConfirmed) ? Number(bench.findingsConfirmed) : 0;
          overturned = Number.isFinite(bench.findingsOverturnedByArbiter)
            ? Number(bench.findingsOverturnedByArbiter)
            : 0;
          if (!lastHarvestAt && typeof bench.generatedAt === 'string') {
            lastHarvestAt = bench.generatedAt;
          }
        } catch {
          // keep defaults
        }
      }

      const totalAdj = confirmed + overturned;
      const precisionPct = totalAdj > 0 ? Math.round((confirmed / totalAdj) * 100) : null;

      // Compute next Mon/Thu 14:00 UTC deterministically
      const now = new Date();
      let nextRun = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), 14, 0, 0, 0));
      for (let i = 0; i < 8; i++) {
        const dow = nextRun.getUTCDay();
        if ((dow === 1 || dow === 4) && nextRun.getTime() > now.getTime()) break;
        nextRun = new Date(nextRun.getTime() + 86_400_000);
      }

      const forgeCatalog: ForgeCatalogEntry[] = Object.entries(FORGE_MEGA_AUDITOR_MAP).map(
        ([chainType, meta]) => ({
          chainType,
          megaAuditorName: meta.megaAuditorName,
          megaAuditorCode: meta.megaAuditorCode,
          title: FORGE_MEGA_AUDITOR_DESCRIPTIONS[chainType]?.title ?? chainType,
          description:
            FORGE_MEGA_AUDITOR_DESCRIPTIONS[chainType]?.description ??
            'Multi-auditor compound exploit fusion rule.',
          ruleKind: 'bespoke' as const
        })
      );
      forgeCatalog.push({
        chainType: 'hotspot-convergence-fusion',
        megaAuditorName: 'ForgeNexus (Rule 10 Dynamic)',
        megaAuditorCode: 'PW-FORGE-*',
        title: 'Dynamic Hotspot Convergence Synthesis',
        description: 'Automatically synthesizes a deterministic Forge<RootA><RootB> Mega-Auditor for any unseen co-occurring auditor pair.',
        ruleKind: 'dynamic-rule-10'
      });

      const payload: DiscoveryFeedResponse = {
        ...(session.scope === 'operator' ? { exchangeDir } : {}),
        mode: 'local',
        feed,
        fusionProposals,
        sentinel: {
          cadenceLabel: 'Mon & Thu 14:00 UTC',
          cron: '0 14 * * 1,4',
          nextRunUtc: nextRun.toISOString(),
          lastHarvestAt,
          workflowFile: '.github/workflows/prodweld-autonomous-evolution.yml'
        },
        arbiterPrecision: {
          confirmed,
          overturned,
          precisionPct,
          openFpCount
        },
        counts: {
          auditors: discoveredAuditors.length,
          bugClasses: catalog.length,
          forgeChains: Object.keys(FORGE_MEGA_AUDITOR_MAP).length,
          openGaps,
          fusionProposals: fusionProposals.length
        },
        forgeCatalog
      };
      sendJson(res, 200, payload);
      return;
    }

    // /api/exchange/fusions (GET: operator + readonly)
    if (method === 'GET' && pathname === '/api/exchange/fusions') {
      const session = requireAuthenticatedSession(req, false);
      void session;
      const proposals = loadFusionProposals(exchangeDir);
      const payload: FusionProposalsResponse = {
        ...(session.scope === 'operator' ? { exchangeDir } : {}),
        proposals,
        backlogMarkdown: renderFusionBacklogMarkdown(proposals)
      };
      sendJson(res, 200, payload);
      return;
    }

    // /api/exchange/fusions/mine (POST: operator-only)
    if (method === 'POST' && pathname === '/api/exchange/fusions/mine') {
      const session = requireOperatorSession(req);
      void session;
      const rootDir = workspaceRoot ?? process.cwd();
      const minedA = mineFusionProposalsFromDir(path.join(rootDir, 'out'), { minCoOccurrences: 1 });
      const minedB = mineFusionProposalsFromDir(path.join(store.getDataDir(), 'runs'), { minCoOccurrences: 1 });
      const combined = [...minedA.proposals, ...minedB.proposals];
      const ingestRes = ingestFusionProposals(exchangeDir, combined);
      const proposals = loadFusionProposals(exchangeDir);
      sendJson(res, 200, {
        reportsScanned: minedA.reportsScanned + minedB.reportsScanned,
        added: ingestRes.added,
        updated: ingestRes.updated,
        total: ingestRes.total,
        proposals
      });
      return;
    }

    // /api/exchange/fusions/:proposalId (PATCH: operator-only)
    const fusionPatchMatch = pathname.match(/^\/api\/exchange\/fusions\/([^/]+)$/);
    if (method === 'PATCH' && fusionPatchMatch?.[1]) {
      const session = requireOperatorSession(req);
      void session;
      const proposalId = safeDecodeSegment(fusionPatchMatch[1]);
      if (!/^[a-z0-9][a-z0-9._-]{0,120}$/i.test(proposalId)) {
        throw new DashboardHttpError(400, 'Invalid fusion proposalId format.');
      }
      const body = await readJsonBodyWithinLimit<{ status?: string }>(req);
      const status = typeof body.status === 'string' ? (body.status.trim() as FusionProposalStatus) : undefined;
      if (!status || !new Set(['proposed', 'accepted', 'implemented', 'wont-fix']).has(status)) {
        throw new DashboardHttpError(
          400,
          'Invalid status. Expected proposed, accepted, implemented, or wont-fix.'
        );
      }
      const updated = updateFusionProposalStatus(exchangeDir, proposalId, status);
      if (!updated) {
        throw new DashboardHttpError(404, `Fusion proposal "${proposalId}" not found.`);
      }
      sendJson(res, 200, {
        proposal: updated.proposal,
        proposals: updated.proposals
      });
      return;
    }

    // /api/exchange/discovery/run & /api/exchange/run (POST: operator-only bounded local harvest runner)
    if (
      method === 'POST' &&
      (pathname === '/api/exchange/discovery/run' || pathname === '/api/exchange/run')
    ) {
      const session = requireOperatorSession(req);
      void session;
      const body = await readJsonBodyWithinLimit<{ mode?: string }>(req);
      const modeRaw = typeof body.mode === 'string' ? body.mode.trim().toLowerCase() : 'full';
      const validModes = new Set<DiscoveryRunnerMode>(['full', 'quarry', 'corpus', 'radar']);
      if (!validModes.has(modeRaw as DiscoveryRunnerMode)) {
        throw new DashboardHttpError(400, 'Invalid discovery runner mode. Expected full, quarry, corpus, or radar.');
      }
      const mode = modeRaw as DiscoveryRunnerMode;
      const rootDir = workspaceRoot ?? process.cwd();
      const outputLines: string[] = [];
      let ossClusters: Awaited<ReturnType<typeof mineOssBugPatterns>>['clusters'] | undefined;

      if (mode === 'radar' || mode === 'full') {
        const radar = runStackRadar({
          repoRoot: rootDir,
          auditorIds: discoveredAuditors.map((a) => a.id)
        });
        const uncovered = radar.gaps.filter((g) => g.status === 'uncovered').length;
        outputLines.push(
          `ArcRadar: ${radar.detectedStacks.length} stack(s) detected, ${radar.partialCount} partial, ${uncovered} uncovered.`
        );
      }

      if (mode === 'quarry' || mode === 'full') {
        const quarry = await mineOssBugPatterns({ online: false });
        ossClusters = quarry.clusters;
        outputLines.push(
          `WeldQuarry (${quarry.mode}): ${quarry.reposScanned} repos, ${quarry.clusters.length} cluster(s), ${quarry.proposals.length} proposal(s).`
        );
      }

      if (mode === 'corpus' || mode === 'full') {
        const corpusOut = path.join(store.getDataDir(), 'discovery-corpus');
        const corpus = await runCorpusHarvest({
          online: false,
          ingest: true,
          exchangeDir,
          outDir: corpusOut
        });
        outputLines.push(
          `WeldCorpus (offline-safe): ${corpus.archetypesConfigured} archetypes configured, ${corpus.ghsaAdvisoriesAnalyzed} GHSA analyzed, ${corpus.stackGapsDetected.length} stack gap(s).`
        );
      }

      if (mode === 'full') {
        const minedA = mineFusionProposalsFromDir(path.join(rootDir, 'out'), { minCoOccurrences: 1 });
        const minedB = mineFusionProposalsFromDir(path.join(store.getDataDir(), 'runs'), { minCoOccurrences: 1 });
        const merged = [...minedA.proposals, ...minedB.proposals];
        if (merged.length > 0) {
          ingestFusionProposals(exchangeDir, merged);
        }
        outputLines.push(
          `WeldChain Fusion Miner: scanned ${minedA.reportsScanned + minedB.reportsScanned} report(s), ${merged.length} proposal(s).`
        );
      }

      const classified = await buildAndWriteDiscoveryFeed({
        exchangeDir,
        ...(ossClusters ? { ossClusters } : {})
      });
      outputLines.push(
        `Signal Classifier: ${classified.feed.summary.total} item(s) — ${classified.feed.summary.newAuditorCandidates} new, ${classified.feed.summary.existingAuditorUpgrades} upgrade, ${classified.feed.summary.alreadyCoveredAliases} covered, ${classified.feed.summary.outOfScopeNoise} noise.`
      );

      const payload: DiscoveryRunResponse = {
        ok: true,
        mode,
        status: 'COMPLETED',
        ranAt: new Date().toISOString(),
        outputLines,
        feed: classified.feed,
        fusionProposals: loadFusionProposals(exchangeDir)
      };
      sendJson(res, 200, payload);
      return;
    }

    // /api/exchange/bridge/sync (POST: operator-only fast source-read-only partner bridge sweep)
    if (method === 'POST' && pathname === '/api/exchange/bridge/sync') {
      const session = requireOperatorSession(req);
      void session;
      const body = await readJsonBodyWithinLimit<{ sources?: string[] }>(req);
      let sources: string[] | undefined;
      if (body.sources !== undefined) {
        if (!Array.isArray(body.sources) || body.sources.some((s) => typeof s !== 'string')) {
          throw new DashboardHttpError(400, 'Invalid "sources" field. Expected an array of path strings.');
        }
        sources = body.sources.map((s) => s.trim()).filter((s) => s.length > 0);
      }
      const rootDir = workspaceRoot ?? process.cwd();
      const result = await runBridgeKnowledgePass({
        exchangeDir,
        repoRoot: rootDir,
        ...(sources && sources.length > 0 ? { sources } : {})
      });
      const payload: import('./contract.js').BridgeSyncResponse = {
        ok: result.ok,
        exitCode: result.exitCode,
        status: result.status,
        ranAt: result.ranAt,
        durationMs: result.durationMs,
        sourcesScanned: result.sourcesScanned,
        ingestedNew: result.ingestedNew,
        duplicatesSkipped: result.duplicatesSkipped,
        rejectedInvalid: result.rejectedInvalid,
        quarantined: result.quarantined,
        fileErrors: result.fileErrors,
        gaps: result.gaps,
        fps: result.fps,
        weldbench: result.weldbench,
        outputLines: result.outputLines,
        feed: result.feed
      };
      sendJson(res, 200, payload);
      return;
    }

    // /api/evo-lab/overview (GET: authenticated)
    if (method === 'GET' && pathname === '/api/evo-lab/overview') {
      requireAuthenticatedSession(req, false);
      const hubParam = parsedUrl.searchParams.get('hub') ?? undefined;
      const rawOverview = getEvoLabOverview({
        stateDir: store.getDataDir(),
        ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {}),
        ...(hubParam ? { hubSlug: hubParam } : {})
      });
      sendJson(res, 200, enrichEvoLabOverview(rawOverview));
      return;
    }

    // /api/evo-lab/deliverable (GET: authenticated, ?hub=<slug>&file=<name>)
    if (method === 'GET' && pathname === '/api/evo-lab/deliverable') {
      requireAuthenticatedSession(req, false);
      const hubParam = readRequiredString(parsedUrl.searchParams.get('hub') ?? '', 'hub');
      const fileParam = readRequiredString(parsedUrl.searchParams.get('file') ?? '', 'file');
      const payload = readEvoLabDeliverable(
        hubParam,
        fileParam,
        evoLabBaseDir ? { baseDir: evoLabBaseDir } : {}
      );
      sendJson(res, 200, payload);
      return;
    }

    // /api/evo-lab/sync-feed (POST: operator-only local $0 feed sync)
    if (method === 'POST' && pathname === '/api/evo-lab/sync-feed') {
      requireOperatorSession(req);
      const body = await readJsonBodyWithinLimit<{ hubSlug?: unknown }>(req);
      let hubSlug: string | undefined;
      if (body.hubSlug !== undefined && body.hubSlug !== null && body.hubSlug !== '') {
        hubSlug = readRequiredString(body.hubSlug, 'hubSlug');
      }
      const payload = syncEvoLabFeedsLocal(hubSlug, {
        stateDir: store.getDataDir(),
        ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {}),
        ...(evoLabExecNodeFn ? { execNodeFn: evoLabExecNodeFn } : {})
      });
      sendJson(res, 200, { ...payload, overview: enrichEvoLabOverview(payload.overview) });
      return;
    }

    // /api/evo-lab/pause (POST: operator-only pause/resume toggle)
    if (method === 'POST' && pathname === '/api/evo-lab/pause') {
      requireOperatorSession(req);
      const body = await readJsonBodyWithinLimit<{ hubSlug?: unknown; paused?: unknown }>(req);
      const hubSlug = readRequiredString(body.hubSlug, 'hubSlug');
      if (typeof body.paused !== 'boolean') {
        throw new DashboardHttpError(400, 'paused must be a boolean.');
      }
      const payload = toggleEvoLabPauseLocal(hubSlug, body.paused, {
        stateDir: store.getDataDir(),
        ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {}),
        ...(evoLabExecNodeFn ? { execNodeFn: evoLabExecNodeFn } : {})
      });
      sendJson(res, 200, { ...payload, overview: enrichEvoLabOverview(payload.overview) });
      return;
    }

    // /api/evo-lab/ingest-staging (POST: operator-only strictly additive bridge ingest)
    if (method === 'POST' && pathname === '/api/evo-lab/ingest-staging') {
      requireOperatorSession(req);
      const body = await readJsonBodyWithinLimit<{ hubSlug?: unknown }>(req);
      const hubSlug = readRequiredString(body.hubSlug, 'hubSlug');
      const rootDir = workspaceRoot ?? process.cwd();
      const payload = await ingestEvoLabStagingToBridge(hubSlug, rootDir, {
        exchangeDir,
        ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {})
      });
      sendJson(res, 200, payload);
      return;
    }

    // /api/evo-lab/runner-config (POST: operator-only non-secret preference store)
    if (method === 'POST' && pathname === '/api/evo-lab/runner-config') {
      requireOperatorSession(req);
      const body = await readJsonBodyWithinLimit<unknown>(req);
      const runnerConfig = saveEvoLabRunnerConfig(store.getDataDir(), body);
      const arenaLauncher = getEvoLabArenaLauncherReadiness({
        ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {}),
        ...(evoLabExecNodeFn ? { execNodeFn: evoLabExecNodeFn } : {})
      });
      sendJson(res, 200, {
        ok: true,
        runnerConfig,
        engineReadiness: evoLabRunner.getEngineReadiness(),
        arenaLauncher
      });
      return;
    }

    // /api/evo-lab/run-status (GET: authenticated)
    if (method === 'GET' && pathname === '/api/evo-lab/run-status') {
      requireAuthenticatedSession(req, false);
      sendJson(res, 200, evoLabRunner.getStatus());
      return;
    }

    // /api/evo-lab/run-wild (POST: operator-only automated zero-quota single target run)
    if (method === 'POST' && pathname === '/api/evo-lab/run-wild') {
      requireOperatorSession(req);
      const body = await readJsonBodyWithinLimit<{
        hubSlug?: unknown;
        targetSlug?: unknown;
        engine?: unknown;
        autoIngest?: unknown;
      }>(req);
      const hubSlug = readRequiredString(body.hubSlug, 'hubSlug');
      const targetSlug = readRequiredString(body.targetSlug, 'targetSlug');
      if (body.engine !== undefined && (typeof body.engine !== 'string' || !body.engine.trim())) {
        throw new DashboardHttpError(400, 'engine must be a non-empty string when provided.');
      }
      if (body.autoIngest !== undefined && typeof body.autoIngest !== 'boolean') {
        throw new DashboardHttpError(400, 'autoIngest must be a boolean when provided.');
      }
      const payload = evoLabRunner.startSingle({
        hubSlug,
        targetSlug,
        ...(body.engine !== undefined ? { engine: body.engine.trim() as EvoLabRunnerEngine } : {}),
        ...(body.autoIngest !== undefined ? { autoIngest: body.autoIngest } : {})
      });
      sendJson(res, 202, payload);
      return;
    }

    // /api/evo-lab/run-batch (POST: operator-only automated batch auto-sweep 1..5)
    if (method === 'POST' && pathname === '/api/evo-lab/run-batch') {
      requireOperatorSession(req);
      const body = await readJsonBodyWithinLimit<{
        hubSlug?: unknown;
        count?: unknown;
        engine?: unknown;
        autoIngest?: unknown;
      }>(req);
      const hubSlug = readRequiredString(body.hubSlug, 'hubSlug');
      if (typeof body.count !== 'number' || !Number.isInteger(body.count)) {
        throw new DashboardHttpError(400, 'count must be an integer between 1 and 5.');
      }
      if (body.engine !== undefined && (typeof body.engine !== 'string' || !body.engine.trim())) {
        throw new DashboardHttpError(400, 'engine must be a non-empty string when provided.');
      }
      if (body.autoIngest !== undefined && typeof body.autoIngest !== 'boolean') {
        throw new DashboardHttpError(400, 'autoIngest must be a boolean when provided.');
      }
      const payload = evoLabRunner.startBatch({
        hubSlug,
        count: body.count,
        ...(body.engine !== undefined ? { engine: body.engine.trim() as EvoLabRunnerEngine } : {}),
        ...(body.autoIngest !== undefined ? { autoIngest: body.autoIngest } : {})
      });
      sendJson(res, 202, payload);
      return;
    }

    // /api/evo-lab/run-cancel (POST: operator-only active wild run cancellation)
    if (method === 'POST' && pathname === '/api/evo-lab/run-cancel') {
      requireOperatorSession(req);
      const job = evoLabRunner.cancel();
      sendJson(res, 200, { ok: true, job });
      return;
    }

    // /api/evo-lab/launch-arena (POST: operator-only 1-click full 3-round arena hunt launcher)
    if (method === 'POST' && pathname === '/api/evo-lab/launch-arena') {
      requireOperatorSession(req);
      const body = await readJsonBodyWithinLimit<{
        hubSlug?: unknown;
        lineageId?: unknown;
        targetMode?: unknown;
        targetSlug?: unknown;
        localRepoPath?: unknown;
        model?: unknown;
        dryRun?: unknown;
      }>(req);
      const hubSlug = readRequiredString(body.hubSlug, 'hubSlug');
      const targetModeRaw = readRequiredString(body.targetMode, 'targetMode');
      if (targetModeRaw !== 'roster' && targetModeRaw !== 'local') {
        throw new DashboardHttpError(400, 'targetMode must be "roster" or "local".');
      }
      const targetMode = targetModeRaw as EvoLabArenaTargetMode;
      if (body.lineageId !== undefined && typeof body.lineageId !== 'string') {
        throw new DashboardHttpError(400, 'lineageId must be a string when provided.');
      }
      if (body.targetSlug !== undefined && typeof body.targetSlug !== 'string') {
        throw new DashboardHttpError(400, 'targetSlug must be a string when provided.');
      }
      if (body.localRepoPath !== undefined && typeof body.localRepoPath !== 'string') {
        throw new DashboardHttpError(400, 'localRepoPath must be a string when provided.');
      }
      if (
        body.model !== undefined &&
        body.model !== 'local-ollama' &&
        body.model !== 'pro' &&
        body.model !== 'flash'
      ) {
        throw new DashboardHttpError(
          400,
          'model must be "local-ollama", "pro", or "flash" when provided.'
        );
      }
      if (body.dryRun !== undefined && typeof body.dryRun !== 'boolean') {
        throw new DashboardHttpError(400, 'dryRun must be a boolean when provided.');
      }
      const payload = launchEvoLabArenaHunt(
        {
          hubSlug,
          targetMode,
          ...(typeof body.lineageId === 'string' && body.lineageId.trim()
            ? { lineageId: body.lineageId.trim() }
            : {}),
          ...(typeof body.targetSlug === 'string' && body.targetSlug.trim()
            ? { targetSlug: body.targetSlug.trim() }
            : {}),
          ...(typeof body.localRepoPath === 'string' && body.localRepoPath.trim()
            ? { localRepoPath: body.localRepoPath.trim() }
            : {}),
          ...(body.model !== undefined ? { model: body.model as EvoLabArenaModelTier } : {}),
          ...(body.dryRun !== undefined ? { dryRun: body.dryRun } : {})
        },
        {
          stateDir: store.getDataDir(),
          ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {}),
          ...(evoLabExecNodeFn ? { execNodeFn: evoLabExecNodeFn } : {})
        }
      );
      sendJson(res, payload.hunt.dryRun ? 200 : 201, {
        ...payload,
        overview: enrichEvoLabOverview(payload.overview)
      });
      return;
    }

    // /api/evo-lab/reconcile-hunts (POST: operator-only live arena hunt reconciliation + feed refresh)
    if (method === 'POST' && pathname === '/api/evo-lab/reconcile-hunts') {
      requireOperatorSession(req);
      const body = await readJsonBodyWithinLimit<{ hubSlug?: unknown }>(req);
      const hubSlug = readRequiredString(body.hubSlug, 'hubSlug');
      const payload = reconcileEvoLabHuntsLocal(hubSlug, {
        stateDir: store.getDataDir(),
        workspaceRoot: effectiveWorkspaceRoot,
        exchangeDir,
        skipCliAutoIngest: true,
        ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {}),
        ...(evoLabExecNodeFn ? { execNodeFn: evoLabExecNodeFn } : {})
      });
      let autoIngested: { gapsNew: number; fpsNew: number; weldbenchNew: number; filesScanned: number } | null = null;
      if ((payload.affected ?? 0) > 0) {
        try {
          const ingestRes = await ingestEvoLabStagingToBridge(hubSlug, effectiveWorkspaceRoot, {
            exchangeDir,
            ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {})
          });
          if (ingestRes.status === 'COMPLETED') {
            autoIngested = {
              gapsNew: ingestRes.gaps.ingestedNew,
              fpsNew: ingestRes.fps.ingestedNew,
              weldbenchNew: ingestRes.weldbench?.ingestedNew ?? 0,
              filesScanned: ingestRes.filesScanned
            };
          }
        } catch {
          // Non-fatal best-effort additive ingest
        }
      }
      sendJson(res, 200, {
        ...payload,
        ...(autoIngested ? { autoIngested } : {}),
        overview: enrichEvoLabOverview(payload.overview)
      });
      return;
    }

    // /api/evo-lab/tick-tournament (POST: operator-only Darwinian tournament orchestration tick)
    if (method === 'POST' && pathname === '/api/evo-lab/tick-tournament') {
      requireOperatorSession(req);
      const body = await readJsonBodyWithinLimit<{
        hubSlug?: unknown;
        model?: unknown;
        maxConcurrent?: unknown;
        dryRun?: unknown;
      }>(req);
      const hubSlug = readRequiredString(body.hubSlug, 'hubSlug');
      if (
        body.model !== undefined &&
        body.model !== 'local-ollama' &&
        body.model !== 'pro' &&
        body.model !== 'flash'
      ) {
        throw new DashboardHttpError(
          400,
          'model must be "local-ollama", "pro", or "flash" when provided.'
        );
      }
      if (
        body.maxConcurrent !== undefined &&
        (typeof body.maxConcurrent !== 'number' || !Number.isInteger(body.maxConcurrent))
      ) {
        throw new DashboardHttpError(400, 'maxConcurrent must be an integer between 1 and 4.');
      }
      if (body.dryRun !== undefined && typeof body.dryRun !== 'boolean') {
        throw new DashboardHttpError(400, 'dryRun must be a boolean when provided.');
      }
      const payload = tickEvoLabTournamentLocal(
        {
          hubSlug,
          ...(body.model !== undefined ? { model: body.model as EvoLabArenaModelTier } : {}),
          ...(typeof body.maxConcurrent === 'number' ? { maxConcurrent: body.maxConcurrent } : {}),
          ...(body.dryRun !== undefined ? { dryRun: body.dryRun } : {})
        },
        {
          stateDir: store.getDataDir(),
          workspaceRoot: effectiveWorkspaceRoot,
          exchangeDir,
          skipCliAutoIngest: true,
          ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {}),
          ...(evoLabExecNodeFn ? { execNodeFn: evoLabExecNodeFn } : {})
        }
      );
      let autoIngested: { gapsNew: number; fpsNew: number; weldbenchNew: number; filesScanned: number } | null = null;
      if (!payload.dryRun && (payload.reconciledCount > 0 || payload.planAction === 'COMPLETE_CYCLE')) {
        try {
          const ingestRes = await ingestEvoLabStagingToBridge(hubSlug, effectiveWorkspaceRoot, {
            exchangeDir,
            ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {})
          });
          if (ingestRes.status === 'COMPLETED') {
            autoIngested = {
              gapsNew: ingestRes.gaps.ingestedNew,
              fpsNew: ingestRes.fps.ingestedNew,
              weldbenchNew: ingestRes.weldbench?.ingestedNew ?? 0,
              filesScanned: ingestRes.filesScanned
            };
          }
        } catch {
          // Non-fatal best-effort additive ingest
        }
      }
      sendJson(res, 200, {
        ...payload,
        ...(autoIngested ? { autoIngested } : {}),
        overview: enrichEvoLabOverview(payload.overview)
      });
      return;
    }

    // /api/evo-lab/new-cycle (POST: operator-only unlock next Darwinian breeding cycle)
    if (method === 'POST' && pathname === '/api/evo-lab/new-cycle') {
      requireOperatorSession(req);
      const body = await readJsonBodyWithinLimit<{ hubSlug?: unknown }>(req);
      const hubSlug = readRequiredString(body.hubSlug, 'hubSlug');
      const payload = unlockEvoLabNewCycleLocal(hubSlug, {
        stateDir: store.getDataDir(),
        ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {}),
        ...(evoLabExecNodeFn ? { execNodeFn: evoLabExecNodeFn } : {})
      });
      sendJson(res, 200, { ...payload, overview: enrichEvoLabOverview(payload.overview) });
      return;
    }

    // /api/evo-lab/watch-status (GET: authenticated)
    if (method === 'GET' && pathname === '/api/evo-lab/watch-status') {
      requireAuthenticatedSession(req, false);
      sendJson(res, 200, evoLabWatchManager.getState());
      return;
    }

    // /api/evo-lab/watch-start (POST: operator-only continuous Darwinian tournament autopilot)
    if (method === 'POST' && pathname === '/api/evo-lab/watch-start') {
      requireOperatorSession(req);
      const body = await readJsonBodyWithinLimit<{
        hubSlug?: unknown;
        model?: unknown;
        maxConcurrent?: unknown;
        intervalSec?: unknown;
        maxTicks?: unknown;
      }>(req);
      const hubSlug = readRequiredString(body.hubSlug, 'hubSlug');
      if (
        body.model !== undefined &&
        body.model !== 'local-ollama' &&
        body.model !== 'pro' &&
        body.model !== 'flash'
      ) {
        throw new DashboardHttpError(
          400,
          'model must be "local-ollama", "pro", or "flash" when provided.'
        );
      }
      if (
        body.maxConcurrent !== undefined &&
        (typeof body.maxConcurrent !== 'number' || !Number.isInteger(body.maxConcurrent))
      ) {
        throw new DashboardHttpError(400, 'maxConcurrent must be an integer between 1 and 4.');
      }
      if (
        body.intervalSec !== undefined &&
        (typeof body.intervalSec !== 'number' || !Number.isInteger(body.intervalSec))
      ) {
        throw new DashboardHttpError(400, 'intervalSec must be an integer between 3 and 3600.');
      }
      if (
        body.maxTicks !== undefined &&
        (typeof body.maxTicks !== 'number' || !Number.isInteger(body.maxTicks))
      ) {
        throw new DashboardHttpError(400, 'maxTicks must be an integer between 1 and 200.');
      }
      const watch = evoLabWatchManager.start(
        {
          hubSlug,
          ...(body.model !== undefined ? { model: body.model as EvoLabArenaModelTier } : {}),
          ...(typeof body.maxConcurrent === 'number' ? { maxConcurrent: body.maxConcurrent } : {}),
          ...(typeof body.intervalSec === 'number' ? { intervalSec: body.intervalSec } : {}),
          ...(typeof body.maxTicks === 'number' ? { maxTicks: body.maxTicks } : {})
        },
        {
          stateDir: store.getDataDir(),
          workspaceRoot: effectiveWorkspaceRoot,
          exchangeDir,
          ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {}),
          ...(evoLabExecNodeFn ? { execNodeFn: evoLabExecNodeFn } : {})
        }
      );
      const rawOverview = getEvoLabOverview({
        stateDir: store.getDataDir(),
        ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {}),
        hubSlug: watch.hubSlug ?? hubSlug
      });
      sendJson(res, 202, {
        ok: true,
        message: `Started Darwinian tournament autopilot on "${watch.hubSlug}" (${watch.model}, maxTicks=${watch.maxTicks}).`,
        watch,
        overview: enrichEvoLabOverview(rawOverview)
      });
      return;
    }

    // /api/evo-lab/watch-stop (POST: operator-only stop continuous tournament autopilot)
    if (method === 'POST' && pathname === '/api/evo-lab/watch-stop') {
      requireOperatorSession(req);
      const watch = await evoLabWatchManager.stopAndWait();
      sendJson(res, 200, {
        ok: true,
        message: 'Tournament autopilot stopped.',
        watch
      });
      return;
    }

    // /api/evo-lab/retry-failed (POST: operator-only re-enable FAILED runs for respawn)
    if (method === 'POST' && pathname === '/api/evo-lab/retry-failed') {
      requireOperatorSession(req);
      const body = await readJsonBodyWithinLimit<{ hubSlug?: unknown }>(req);
      const hubSlug = readRequiredString(body.hubSlug, 'hubSlug');
      const payload = retryEvoLabFailedRunsLocal(hubSlug, {
        stateDir: store.getDataDir(),
        ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {}),
        ...(evoLabExecNodeFn ? { execNodeFn: evoLabExecNodeFn } : {})
      });
      sendJson(res, 200, { ...payload, overview: enrichEvoLabOverview(payload.overview) });
      return;
    }

    // /api/evo-lab/clear-failed (POST: operator-only archive FAILED runs cleanly)
    if (method === 'POST' && pathname === '/api/evo-lab/clear-failed') {
      requireOperatorSession(req);
      const body = await readJsonBodyWithinLimit<{ hubSlug?: unknown }>(req);
      const hubSlug = readRequiredString(body.hubSlug, 'hubSlug');
      const payload = clearEvoLabFailedRunsLocal(hubSlug, {
        stateDir: store.getDataDir(),
        ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {}),
        ...(evoLabExecNodeFn ? { execNodeFn: evoLabExecNodeFn } : {})
      });
      sendJson(res, 200, { ...payload, overview: enrichEvoLabOverview(payload.overview) });
      return;
    }

    // /api/evo-lab/promote-champion (POST: operator-only graduate proven hub Champion to global/target hub)
    if (method === 'POST' && pathname === '/api/evo-lab/promote-champion') {
      requireOperatorSession(req);
      const body = await readJsonBodyWithinLimit<{
        fromHub?: unknown;
        toHub?: unknown;
        lineageId?: unknown;
        dryRun?: unknown;
      }>(req);
      const fromHub = readRequiredString(body.fromHub, 'fromHub');
      if (body.toHub !== undefined && typeof body.toHub !== 'string') {
        throw new DashboardHttpError(400, 'toHub must be a string when provided.');
      }
      if (body.lineageId !== undefined && typeof body.lineageId !== 'string') {
        throw new DashboardHttpError(400, 'lineageId must be a string when provided.');
      }
      if (body.dryRun !== undefined && typeof body.dryRun !== 'boolean') {
        throw new DashboardHttpError(400, 'dryRun must be a boolean when provided.');
      }
      const payload = promoteEvoLabChampionLocal(
        {
          fromHub,
          ...(typeof body.toHub === 'string' && body.toHub.trim() ? { toHub: body.toHub.trim() } : {}),
          ...(typeof body.lineageId === 'string' && body.lineageId.trim()
            ? { lineageId: body.lineageId.trim() }
            : {}),
          ...(typeof body.dryRun === 'boolean' ? { dryRun: body.dryRun } : {})
        },
        {
          stateDir: store.getDataDir(),
          ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {}),
          ...(evoLabExecNodeFn ? { execNodeFn: evoLabExecNodeFn } : {})
        }
      );
      sendJson(res, 200, { ...payload, overview: enrichEvoLabOverview(payload.overview) });
      return;
    }

    // /api/evo-lab/init-hub (POST: operator-only create & initialize a new scoped Evolution Lab hub)
    if (method === 'POST' && pathname === '/api/evo-lab/init-hub') {
      requireOperatorSession(req);
      const body = await readJsonBodyWithinLimit<{
        hubSlug?: unknown;
        benchmarkMode?: unknown;
        maxConcurrent?: unknown;
        maxCycles?: unknown;
        model?: unknown;
      }>(req);
      const hubSlug = readRequiredString(body.hubSlug, 'hubSlug');
      if (
        body.benchmarkMode !== undefined &&
        body.benchmarkMode !== 'paired-dev-holdout' &&
        body.benchmarkMode !== 'rotating'
      ) {
        throw new DashboardHttpError(
          400,
          'benchmarkMode must be "paired-dev-holdout" or "rotating" when provided.'
        );
      }
      if (
        body.maxConcurrent !== undefined &&
        (typeof body.maxConcurrent !== 'number' || !Number.isInteger(body.maxConcurrent))
      ) {
        throw new DashboardHttpError(400, 'maxConcurrent must be an integer between 1 and 4.');
      }
      if (
        body.maxCycles !== undefined &&
        (typeof body.maxCycles !== 'number' || !Number.isInteger(body.maxCycles))
      ) {
        throw new DashboardHttpError(400, 'maxCycles must be an integer between 1 and 10.');
      }
      if (
        body.model !== undefined &&
        body.model !== 'local-ollama' &&
        body.model !== 'pro' &&
        body.model !== 'flash'
      ) {
        throw new DashboardHttpError(
          400,
          'model must be "local-ollama", "pro", or "flash" when provided.'
        );
      }
      const payload = initEvoLabHubLocal(
        {
          hubSlug,
          ...(body.benchmarkMode !== undefined
            ? { benchmarkMode: body.benchmarkMode as 'paired-dev-holdout' | 'rotating' }
            : {}),
          ...(typeof body.maxConcurrent === 'number' ? { maxConcurrent: body.maxConcurrent } : {}),
          ...(typeof body.maxCycles === 'number' ? { maxCycles: body.maxCycles } : {}),
          ...(body.model !== undefined ? { model: body.model as EvoLabArenaModelTier } : {})
        },
        {
          stateDir: store.getDataDir(),
          ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {}),
          ...(evoLabExecNodeFn ? { execNodeFn: evoLabExecNodeFn } : {})
        }
      );
      sendJson(res, 201, { ...payload, overview: enrichEvoLabOverview(payload.overview) });
      return;
    }

    // /api/evo-lab/roster/add (POST: operator-only add GitHub repo to WILD_TARGET_ROSTER.json)
    if (method === 'POST' && pathname === '/api/evo-lab/roster/add') {
      requireOperatorSession(req);
      const body = await readJsonBodyWithinLimit<{ hubSlug?: unknown; repoSlug?: unknown }>(req);
      const repoSlug = readRequiredString(body.repoSlug, 'repoSlug');
      if (body.hubSlug !== undefined && typeof body.hubSlug !== 'string') {
        throw new DashboardHttpError(400, 'hubSlug must be a string when provided.');
      }
      const payload = addEvoLabRosterTargetLocal(
        {
          repoSlug,
          ...(typeof body.hubSlug === 'string' && body.hubSlug.trim()
            ? { hubSlug: body.hubSlug.trim() }
            : {})
        },
        {
          stateDir: store.getDataDir(),
          workspaceRoot: effectiveWorkspaceRoot,
          exchangeDir,
          ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {}),
          ...(evoLabExecNodeFn ? { execNodeFn: evoLabExecNodeFn } : {})
        }
      );
      sendJson(res, payload.added ? 201 : 200, {
        ...payload,
        overview: enrichEvoLabOverview(payload.overview)
      });
      return;
    }

    // /api/evo-lab/roster/rotate (POST: operator-only draft fresh SPDX-verified JS/TS repos from ProdWeld dev-tune pool)
    if (method === 'POST' && pathname === '/api/evo-lab/roster/rotate') {
      requireOperatorSession(req);
      const body = await readJsonBodyWithinLimit<{
        hubSlug?: unknown;
        replaceCount?: unknown;
        maxCachedClones?: unknown;
        dryRun?: unknown;
      }>(req);
      const hubSlug = readRequiredString(body.hubSlug, 'hubSlug');
      if (
        body.replaceCount !== undefined &&
        (typeof body.replaceCount !== 'number' || !Number.isInteger(body.replaceCount))
      ) {
        throw new DashboardHttpError(400, 'replaceCount must be an integer between 1 and 5.');
      }
      if (
        body.maxCachedClones !== undefined &&
        (typeof body.maxCachedClones !== 'number' || !Number.isInteger(body.maxCachedClones))
      ) {
        throw new DashboardHttpError(400, 'maxCachedClones must be an integer between 3 and 40.');
      }
      if (body.dryRun !== undefined && typeof body.dryRun !== 'boolean') {
        throw new DashboardHttpError(400, 'dryRun must be a boolean when provided.');
      }
      const payload = rotateEvoLabSeasonLocal(
        {
          hubSlug,
          ...(typeof body.replaceCount === 'number' ? { replaceCount: body.replaceCount } : {}),
          ...(typeof body.maxCachedClones === 'number'
            ? { maxCachedClones: body.maxCachedClones }
            : {}),
          ...(typeof body.dryRun === 'boolean' ? { dryRun: body.dryRun } : {})
        },
        {
          stateDir: store.getDataDir(),
          workspaceRoot: effectiveWorkspaceRoot,
          exchangeDir,
          ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {}),
          ...(evoLabExecNodeFn ? { execNodeFn: evoLabExecNodeFn } : {})
        }
      );
      sendJson(res, 200, { ...payload, overview: enrichEvoLabOverview(payload.overview) });
      return;
    }

    // /api/evo-lab/mine-fresh-wild/status (GET: authenticated poll live async gold-mine job + rotation cursor)
    if (method === 'GET' && pathname === '/api/evo-lab/mine-fresh-wild/status') {
      requireAuthenticatedSession(req, false);
      const payload = getMineFreshWildJobStatusLocal({
        stateDir: store.getDataDir(),
        workspaceRoot: effectiveWorkspaceRoot,
        exchangeDir,
        ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {})
      });
      sendJson(res, 200, payload);
      return;
    }

    // /api/evo-lab/mine-fresh-wild (POST: operator-only 1-tap async non-blocking $0 deterministic gold-mine pass)
    if (method === 'POST' && pathname === '/api/evo-lab/mine-fresh-wild') {
      requireOperatorSession(req);
      const body = await readJsonBodyWithinLimit<{ hubSlug?: unknown }>(req);
      const hubSlug = typeof body.hubSlug === 'string' && body.hubSlug.trim() ? body.hubSlug.trim() : 'global';
      const payload = mineFreshWildReposLocal(hubSlug, {
        stateDir: store.getDataDir(),
        workspaceRoot: effectiveWorkspaceRoot,
        exchangeDir,
        ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {}),
        ...(evoLabExecNodeFn ? { execNodeFn: evoLabExecNodeFn } : {})
      });
      sendJson(res, 202, {
        ...payload,
        ...(payload.overview ? { overview: enrichEvoLabOverview(payload.overview) } : {})
      });
      return;
    }

    // /api/evo-lab/auto-rotate (POST: operator-only toggle automatic wild roster rotation on cycle completion)
    if (method === 'POST' && pathname === '/api/evo-lab/auto-rotate') {
      requireOperatorSession(req);
      const body = await readJsonBodyWithinLimit<{ hubSlug?: unknown; enabled?: unknown }>(req);
      const hubSlug = readRequiredString(body.hubSlug, 'hubSlug');
      if (typeof body.enabled !== 'boolean') {
        throw new DashboardHttpError(400, 'enabled must be a boolean.');
      }
      const payload = setEvoLabAutoRotateSeasonLocal(
        { hubSlug, enabled: body.enabled },
        {
          stateDir: store.getDataDir(),
          workspaceRoot: effectiveWorkspaceRoot,
          exchangeDir,
          ...(evoLabBaseDir ? { baseDir: evoLabBaseDir } : {}),
          ...(evoLabExecNodeFn ? { execNodeFn: evoLabExecNodeFn } : {})
        }
      );
      sendJson(res, 200, { ...payload, overview: enrichEvoLabOverview(payload.overview) });
      return;
    }

    // /api/exchange/feed-harvest/status (GET: authenticated)
    if (method === 'GET' && pathname === '/api/exchange/feed-harvest/status') {
      requireAuthenticatedSession(req, false);
      const status: FeedHarvestStatusResponse = feedHarvestManager.getStatus();
      sendJson(res, 200, status);
      return;
    }

    // /api/exchange/feed-harvest/events (GET: authenticated SSE live step progress)
    if (method === 'GET' && pathname === '/api/exchange/feed-harvest/events') {
      requireAuthenticatedSession(req, false);
      res.writeHead(
        200,
        buildSecurityHeaders({
          'Content-Type': 'text/event-stream; charset=utf-8',
          Connection: 'keep-alive',
          'X-Accel-Buffering': 'no'
        })
      );
      res.flushHeaders();

      const writeSse = (eventName: string, data: unknown): void => {
        if (res.writableEnded) return;
        res.write(`event: ${eventName}\ndata: ${JSON.stringify(data)}\n\n`);
      };

      const snapshot = feedHarvestManager.getStatus();
      if (snapshot.job) {
        writeSse('snapshot', snapshot.job);
      }

      if (!snapshot.activeJobId) {
        writeSse('done', snapshot.job ?? { status: 'IDLE' });
        if (!res.writableEnded) res.end();
        return;
      }

      const heartbeat = setInterval(() => {
        if (!res.writableEnded) {
          res.write(': heartbeat\n\n');
        }
      }, SSE_HEARTBEAT_MS);

      let cleanedUp = false;
      let unsubscribe = (): void => {};
      const cleanup = (): void => {
        if (cleanedUp) return;
        cleanedUp = true;
        clearInterval(heartbeat);
        unsubscribe();
      };

      unsubscribe = feedHarvestManager.subscribe((event) => {
        if (event.type === 'step') {
          writeSse('step', { job: event.job, step: event.step });
        } else if (event.type === 'done') {
          writeSse('done', event.job);
          cleanup();
          if (!res.writableEnded) res.end();
        }
      });

      req.on('close', cleanup);
      res.on('close', cleanup);
      return;
    }

    // /api/exchange/feed-harvest (POST: operator-only 1-click bounded additive harvest with single-flight lock)
    if (method === 'POST' && pathname === '/api/exchange/feed-harvest') {
      requireOperatorSession(req);
      let online = true;
      try {
        const body = await readJsonBodyWithinLimit<{ online?: boolean }>(req);
        if (typeof body.online === 'boolean') {
          online = body.online;
        }
      } catch (err) {
        if (err instanceof DashboardHttpError && err.statusCode === 413) {
          throw err;
        }
      }
      const job = feedHarvestManager.startHarvest({ online });
      const payload: FeedHarvestStartResponse = {
        ok: true,
        jobId: job.jobId,
        status: 'RUNNING',
        job
      };
      sendJson(res, 202, payload);
      return;
    }

    // /api/exchange/candidates/:candidateId/queue & /dismiss (POST: operator-only 1-click Approve & Queue / Dismiss)
    const candidateActionMatch = pathname.match(
      /^\/api\/exchange\/candidates\/([^/]+)\/(queue|dismiss)$/
    );
    if (method === 'POST' && candidateActionMatch?.[1] && candidateActionMatch?.[2]) {
      requireOperatorSession(req);
      const candidateId = validateSafeGapId(safeDecodeSegment(candidateActionMatch[1]));
      const action = candidateActionMatch[2] as 'queue' | 'dismiss';
      const targetStatus: ExchangeGapStatus = action === 'queue' ? 'accepted' : 'wont-fix';
      const rationale =
        action === 'queue'
          ? 'Approved and queued via Discovery Hub'
          : 'Dismissed as out of scope via Discovery Hub';

      const inbox = loadGapInbox(exchangeDir);
      const feed = loadDiscoveryFeed(exchangeDir);
      const findCandidateAndGap = (
        id: string,
        gaps: ReadonlyArray<import('../exchange/schema.js').RuleGapProposal>
      ) => {
        const ossSlug = /^oss-(?:gap-)?(.+)$/i.exec(id)?.[1]?.toLowerCase();
        const ghsaCwe = /^ghsa-(?:gap-)?(cwe-\d+)$/i.exec(id)?.[1]?.toLowerCase();
        const disc = feed?.items.find((i) => {
          if (i.id === id || i.sourceId === id) return true;
          if (ossSlug && i.sourceKind === 'oss-commit-pattern') {
            return i.id.toLowerCase() === `oss-${ossSlug}` || i.sourceId.toLowerCase() === ossSlug;
          }
          if (ghsaCwe && i.sourceKind === 'ghsa-cluster') {
            return i.id.toLowerCase() === `ghsa-${ghsaCwe}` || i.cweId?.toLowerCase() === ghsaCwe;
          }
          return false;
        });
        const discRuleFamily = disc?.ruleFamily?.trim().toLowerCase();
        const discBugClass = disc?.suggestedBugClasses?.[0]?.trim().toLowerCase();
        const matched = gaps.find((g) => {
          const gIdLower = g.gapId.toLowerCase();
          if (g.gapId === id) return true;
          if (disc && (g.gapId === disc.sourceId || g.gapId === disc.id)) return true;
          if (ossSlug && (gIdLower === `oss-${ossSlug}` || gIdLower === `oss-gap-${ossSlug}`)) return true;
          if (ghsaCwe && (gIdLower === `ghsa-${ghsaCwe}` || gIdLower === `ghsa-gap-${ghsaCwe}`)) return true;
          if (discRuleFamily && g.ruleFamily.trim().toLowerCase() === discRuleFamily) return true;
          if (discBugClass && g.suggestedRuleId.trim().toLowerCase() === discBugClass) return true;
          return false;
        });
        return { discItem: disc, matchedGap: matched };
      };

      const initialMatch = findCandidateAndGap(candidateId, inbox?.gaps ?? []);
      const discItem = initialMatch.discItem;
      let existingGap = initialMatch.matchedGap;

      if (!existingGap) {
        if (!discItem) {
          throw new DashboardHttpError(404, `Discovery candidate "${candidateId}" not found.`);
        }
        const safeRuleSlug = (
          discItem.suggestedBugClasses?.[0] ||
          discItem.ruleFamily ||
          candidateId
        )
          .toLowerCase()
          .replace(/[^a-z0-9-]+/g, '-')
          .replace(/^-+|-+$/g, '') || 'custom-gap-rule';
        const sourceTool =
          discItem.sourceKind === 'ghsa-cluster'
            ? 'prodweld-ghsa-harvester'
            : discItem.sourceKind === 'oss-commit-pattern'
              ? 'prodweld-oss-quarry'
              : 'prodweld-discovery-hub';

        const ingested = await ingestGapProposals({
          exchangeDir,
          proposals: [
            {
              schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
              gapId: discItem.id,
              sourceTool,
              discoveredAt: discItem.discoveredAt || new Date().toISOString(),
              ruleFamily: discItem.ruleFamily || safeRuleSlug,
              severity: discItem.severity,
              title: discItem.title,
              genericPattern: discItem.sanitizedSummary || discItem.title,
              whyMissed: discItem.reason || 'Surfaced by Discovery Hub harvest.',
              sanitizedExample: `// Signal ${discItem.signalScore}/100 (${discItem.ruleFamily})`,
              suggestedRuleId: safeRuleSlug,
              generalizable: true,
              status: 'proposed',
              seenCount: Math.max(1, discItem.count)
            }
          ]
        });
        if (ingested.aliasedToCatalog > 0) {
          throw new DashboardHttpError(
            409,
            `Candidate "${candidateId}" matched an existing live rule alias and was already covered.`
          );
        }
        existingGap = findCandidateAndGap(candidateId, ingested.inbox.gaps).matchedGap;
        if (!existingGap) {
          throw new DashboardHttpError(
            409,
            `Candidate "${candidateId}" could not be persisted into gap-inbox.json.`
          );
        }
      }

      const updated = await updateGapStatus({
        gapId: existingGap.gapId,
        status: targetStatus,
        triageRationale: rationale,
        exchangeDir
      });
      const refreshed = await buildAndWriteDiscoveryFeed({ exchangeDir });
      const payload: CandidateActionResponse = {
        ok: true,
        candidateId,
        gapId: updated.gap.gapId,
        status: updated.gap.status,
        feed: refreshed.feed,
        message:
          action === 'queue'
            ? `Queued "${updated.gap.title}" in GAP_BACKLOG and Approvals Hub.`
            : `Dismissed "${updated.gap.title}" as out of scope.`
      };
      sendJson(res, 200, payload);
      return;
    }

    // /api/exchange/gaps/:gapId/scaffold-preview (POST: operator-only dry-run, zero disk writes)
    const gapPreviewMatch = pathname.match(/^\/api\/exchange\/gaps\/([^/]+)\/scaffold-preview$/);
    if (method === 'POST' && gapPreviewMatch?.[1]) {
      const session = requireOperatorSession(req);
      void session;
      const gapId = validateSafeGapId(safeDecodeSegment(gapPreviewMatch[1]));
      const inbox = loadGapInbox(exchangeDir);
      const feed = loadDiscoveryFeed(exchangeDir);
      const ossSlug = /^oss-(?:gap-)?(.+)$/i.exec(gapId)?.[1]?.toLowerCase();
      const ghsaCwe = /^ghsa-(?:gap-)?(cwe-\d+)$/i.exec(gapId)?.[1]?.toLowerCase();
      const discItem = feed?.items.find((i) => {
        if (i.id === gapId || i.sourceId === gapId) return true;
        if (ossSlug && i.sourceKind === 'oss-commit-pattern') {
          return i.id.toLowerCase() === `oss-${ossSlug}` || i.sourceId.toLowerCase() === ossSlug;
        }
        if (ghsaCwe && i.sourceKind === 'ghsa-cluster') {
          return i.id.toLowerCase() === `ghsa-${ghsaCwe}` || i.cweId?.toLowerCase() === ghsaCwe;
        }
        return false;
      });
      const gap = inbox?.gaps.find((g) => {
        const gIdLower = g.gapId.toLowerCase();
        if (g.gapId === gapId) return true;
        if (discItem && (g.gapId === discItem.sourceId || g.gapId === discItem.id)) return true;
        if (ossSlug && (gIdLower === `oss-${ossSlug}` || gIdLower === `oss-gap-${ossSlug}`)) return true;
        if (ghsaCwe && (gIdLower === `ghsa-${ghsaCwe}` || gIdLower === `ghsa-gap-${ghsaCwe}`)) return true;
        if (discItem?.ruleFamily && g.ruleFamily.toLowerCase() === discItem.ruleFamily.toLowerCase()) return true;
        return false;
      });
      if (!gap && !discItem) {
        throw new DashboardHttpError(404, `Gap or discovery candidate "${gapId}" not found.`);
      }

      const isUpgrade =
        discItem?.bucket === 'EXISTING_AUDITOR_UPGRADE' && Boolean(discItem.targetAuditorId);
      const bugClass = gap
        ? gap.suggestedRuleId || gap.ruleFamily
        : discItem?.suggestedBugClasses?.[0] || discItem?.ruleFamily || gapId;
      const scope = discItem?.suggestedScope ?? 'repo';
      const tier = discItem?.suggestedTier ?? (gap?.severity === 'P0' ? 'fast' : 'push');
      const title = gap?.title ?? discItem?.title ?? gapId;

      if (isUpgrade && discItem?.targetAuditorId) {
        const preview = previewUpgradeStarterScaffold({
          rootDir: workspaceRoot ?? process.cwd(),
          exchangeDir,
          targetAuditorId: discItem.targetAuditorId,
          proprietaryName:
            discItem.targetProprietaryName ??
            mapAuditorIdToProprietaryName(discItem.targetAuditorId),
          scope,
          tier,
          bugClass,
          title,
          summary: discItem.sanitizedSummary || gap?.genericPattern || title
        });
        sendJson(res, 200, preview);
        return;
      }

      const rawId = gap
        ? gap.suggestedRuleId || gap.gapId
        : discItem?.suggestedAuditorId || discItem?.targetAuditorId || discItem?.ruleFamily || gapId;

      const preview = previewBlindSpotScaffold({
        rootDir: workspaceRoot ?? process.cwd(),
        id: rawId,
        scope,
        tier,
        bugClass,
        title,
        proprietaryName: discItem?.suggestedProprietaryName
      });
      sendJson(res, 200, preview);
      return;
    }

    // /api/exchange/gaps/:gapId/scaffold-create (POST: operator-only starter file creation, zero git commits)
    const gapCreateMatch = pathname.match(/^\/api\/exchange\/gaps\/([^/]+)\/scaffold-create$/);
    if (method === 'POST' && gapCreateMatch?.[1]) {
      requireOperatorSession(req);
      const gapId = validateSafeGapId(safeDecodeSegment(gapCreateMatch[1]));
      const inbox = loadGapInbox(exchangeDir);
      const feed = loadDiscoveryFeed(exchangeDir);
      const ossSlug = /^oss-(?:gap-)?(.+)$/i.exec(gapId)?.[1]?.toLowerCase();
      const ghsaCwe = /^ghsa-(?:gap-)?(cwe-\d+)$/i.exec(gapId)?.[1]?.toLowerCase();
      const discItem = feed?.items.find((i) => {
        if (i.id === gapId || i.sourceId === gapId) return true;
        if (ossSlug && i.sourceKind === 'oss-commit-pattern') {
          return i.id.toLowerCase() === `oss-${ossSlug}` || i.sourceId.toLowerCase() === ossSlug;
        }
        if (ghsaCwe && i.sourceKind === 'ghsa-cluster') {
          return i.id.toLowerCase() === `ghsa-${ghsaCwe}` || i.cweId?.toLowerCase() === ghsaCwe;
        }
        return false;
      });
      const gap = inbox?.gaps.find((g) => {
        const gIdLower = g.gapId.toLowerCase();
        if (g.gapId === gapId) return true;
        if (discItem && (g.gapId === discItem.sourceId || g.gapId === discItem.id)) return true;
        if (ossSlug && (gIdLower === `oss-${ossSlug}` || gIdLower === `oss-gap-${ossSlug}`)) return true;
        if (ghsaCwe && (gIdLower === `ghsa-${ghsaCwe}` || gIdLower === `ghsa-gap-${ghsaCwe}`)) return true;
        if (discItem?.ruleFamily && g.ruleFamily.toLowerCase() === discItem.ruleFamily.toLowerCase()) return true;
        return false;
      });
      if (!gap && !discItem) {
        throw new DashboardHttpError(404, `Gap or discovery candidate "${gapId}" not found.`);
      }

      const rootDir = workspaceRoot ?? process.cwd();
      const isUpgrade =
        discItem?.bucket === 'EXISTING_AUDITOR_UPGRADE' && Boolean(discItem.targetAuditorId);
      const bugClass = (
        gap
          ? gap.suggestedRuleId || gap.ruleFamily
          : discItem?.suggestedBugClasses?.[0] || discItem?.ruleFamily || gapId
      )
        .toLowerCase()
        .replace(/[^a-z0-9-]+/g, '-')
        .replace(/^-+|-+$/g, '') || 'custom-bug-class';
      const scope = discItem?.suggestedScope ?? 'repo';
      const tier = discItem?.suggestedTier ?? (gap?.severity === 'P0' ? 'fast' : 'push');
      const title = gap?.title ?? discItem?.title ?? gapId;

      try {
        if (isUpgrade && discItem?.targetAuditorId) {
          const created = createUpgradeStarterScaffold({
            rootDir,
            exchangeDir,
            targetAuditorId: discItem.targetAuditorId,
            proprietaryName:
              discItem.targetProprietaryName ??
              mapAuditorIdToProprietaryName(discItem.targetAuditorId),
            scope,
            tier,
            bugClass,
            title,
            summary: discItem.sanitizedSummary || gap?.genericPattern || title
          });
          const payload: ScaffoldCreateResponse = {
            ok: true,
            mode: 'upgrade',
            auditorId: created.targetAuditorId,
            proprietaryName: created.proprietaryName,
            bugClass: created.bugClass,
            createdFiles: created.createdFiles.map((f) => path.relative(rootDir, f).replace(/\\/g, '/')),
            gitCommitted: false,
            message: `Created ${created.createdFiles.length} upgrade starter file(s) for ${created.proprietaryName} (no git commit made).`
          };
          sendJson(res, 200, payload);
          return;
        }

        const safeId = (
          gap
            ? gap.suggestedRuleId || gap.gapId
            : discItem?.suggestedAuditorId || discItem?.targetAuditorId || discItem?.ruleFamily || gapId
        )
          .toLowerCase()
          .replace(/[^a-z0-9-]+/g, '-')
          .replace(/^-+|-+$/g, '') || 'custom-blindspot';

        const created = scaffoldBlindSpotAuditor({
          rootDir,
          id: safeId,
          scope,
          tier,
          bugClass,
          title,
          proprietaryName: discItem?.suggestedProprietaryName,
          dryRun: false
        });
        const payload: ScaffoldCreateResponse = {
          ok: true,
          mode: 'new-auditor',
          auditorId: safeId,
          proprietaryName: created.proprietaryName,
          bugClass,
          createdFiles: [created.auditorPath, created.testPath, created.ledgerPath].map((f) =>
            path.relative(rootDir, f).replace(/\\/g, '/')
          ),
          gitCommitted: false,
          message: `Created starter auditor + test files for ${created.proprietaryName} (no git commit made).`
        };
        sendJson(res, 200, payload);
        return;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (/already exist/i.test(msg)) {
          throw new DashboardHttpError(409, msg);
        }
        throw new DashboardHttpError(400, msg);
      }
    }

    // /api/exchange/gaps/batch-plan (POST: authenticated read-only plan generation, zero disk writes)
    if (method === 'POST' && pathname === '/api/exchange/gaps/batch-plan') {
      const session = requireAuthenticatedSession(req, true);
      void session;
      let includeInLane = true;
      try {
        const body = await readJsonBodyWithinLimit<Partial<BuildGapBatchPlanApiRequest>>(req);
        if (typeof body.includeInLane === 'boolean') {
          includeInLane = body.includeInLane;
        }
      } catch (err) {
        if (err instanceof DashboardHttpError && err.statusCode === 413) {
          throw err;
        }
      }
      const plan = await buildGapPromotionBatchPlan({
        exchangeDir,
        rootDir: workspaceRoot ?? process.cwd(),
        includeInLane,
        writeFiles: false
      });
      sendJson(res, 200, plan);
      return;
    }

    // /api/exchange/gaps/verify-close (POST: operator-only catalog-verified closure)
    if (method === 'POST' && pathname === '/api/exchange/gaps/verify-close') {
      const session = requireOperatorSession(req);
      void session;
      let gapIds: string[] | undefined;
      try {
        const body = await readJsonBodyWithinLimit<Partial<VerifyCloseGapsApiRequest>>(req);
        if (Array.isArray(body.gapIds)) {
          gapIds = body.gapIds
            .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
            .map((v) => validateSafeGapId(v.trim()));
        }
      } catch (err) {
        if (err instanceof DashboardHttpError) {
          throw err;
        }
      }
      let result;
      try {
        result = await verifyAndCloseImplementedGaps({
          exchangeDir,
          ...(gapIds && gapIds.length > 0 ? { gapIds } : {})
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (/not found/i.test(msg)) {
          throw new DashboardHttpError(404, msg);
        }
        throw err;
      }
      sendJson(res, 200, result);
      return;
    }

    // /api/exchange/gaps/:gapId/promote (operator-only, catalog-verified)
    const gapPromoteMatch = pathname.match(/^\/api\/exchange\/gaps\/([^/]+)\/promote$/);
    if (method === 'POST' && gapPromoteMatch?.[1]) {
      const session = requireOperatorSession(req);
      void session;
      const gapId = validateSafeGapId(safeDecodeSegment(gapPromoteMatch[1]));
      let implementedBugClass: string | undefined;
      let implementedByAuditorId: string | undefined;
      try {
        const body = await readJsonBodyWithinLimit<Partial<PromoteGapApiRequest>>(req);
        if (typeof body.implementedBugClass === 'string' && body.implementedBugClass.trim()) {
          implementedBugClass = body.implementedBugClass.trim().slice(0, 120);
        }
        if (typeof body.implementedByAuditorId === 'string' && body.implementedByAuditorId.trim()) {
          implementedByAuditorId = body.implementedByAuditorId.trim().slice(0, 120);
        }
      } catch (err) {
        if (err instanceof DashboardHttpError && err.statusCode === 413) {
          throw err;
        }
      }
      let promoted;
      try {
        promoted = await promoteGap({
          gapId,
          exchangeDir,
          ...(implementedBugClass ? { implementedBugClass } : {}),
          ...(implementedByAuditorId ? { implementedByAuditorId } : {})
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (/not found/i.test(msg)) {
          throw new DashboardHttpError(404, msg);
        }
        if (/no live ArcCore rule catalog entry matches/i.test(msg)) {
          throw new DashboardHttpError(409, msg);
        }
        throw err;
      }
      const safeId = sanitizeScaffoldCommandArg(promoted.gap.suggestedRuleId) || sanitizeScaffoldCommandArg(promoted.gap.gapId);
      const safeTitle = sanitizeScaffoldCommandArg(promoted.gap.title);
      const scaffoldCommand = `npm.cmd run blindspot:add -- --id ${safeId} --scope repo --tier push --bug-class ${safeId} --title "${safeTitle}"`;
      const payload: PromoteGapApiResponse = {
        ...promoted,
        scaffoldCommand
      };
      sendJson(res, 200, payload);
      return;
    }

    // /api/exchange/gaps/:gapId/status (operator-only)
    const gapStatusMatch = pathname.match(/^\/api\/exchange\/gaps\/([^/]+)\/status$/);
    if (method === 'PATCH' && gapStatusMatch?.[1]) {
      const session = requireOperatorSession(req);
      void session;
      const gapId = validateSafeGapId(safeDecodeSegment(gapStatusMatch[1]));
      const body = await readJsonBodyWithinLimit<Partial<UpdateGapStatusApiRequest>>(req);
      const status = typeof body.status === 'string' ? (body.status.trim() as ExchangeGapStatus) : undefined;
      if (!status || !VALID_GAP_STATUSES.has(status)) {
        throw new DashboardHttpError(
          400,
          'Invalid status. Expected proposed, accepted, implemented, or wont-fix.'
        );
      }
      const triageRationale =
        typeof body.triageRationale === 'string'
          ? body.triageRationale.trim().slice(0, 500)
          : undefined;
      let updated;
      try {
        updated = await updateGapStatus({
          gapId,
          status,
          ...(triageRationale !== undefined ? { triageRationale } : {}),
          exchangeDir
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (/not found/i.test(msg)) {
          throw new DashboardHttpError(404, msg);
        }
        if (/no live ArcCore rule catalog entry matches/i.test(msg)) {
          throw new DashboardHttpError(409, msg);
        }
        throw err;
      }
      const payload: UpdateGapStatusApiResponse = {
        gap: updated.gap,
        backlogPath: updated.backlogPath
      };
      sendJson(res, 200, payload);
      return;
    }

    // /api/loops/summary
    if (method === 'GET' && pathname === '/api/loops/summary') {
      const session = requireAuthenticatedSession(req, false);
      void session;
      sendJson(res, 200, buildLoopSummary());
      return;
    }

    // /api/approvals/queue
    if (method === 'GET' && pathname === '/api/approvals/queue') {
      const session = requireAuthenticatedSession(req, false);
      const queue = await approvalsService.getQueue();
      if (session.scope !== 'operator') {
        sendJson(res, 200, {
          ...queue,
          items: queue.items.map((item) => ({ ...item, activeEditWarning: undefined }))
        });
        return;
      }
      sendJson(res, 200, queue);
      return;
    }

    // /api/approvals/repos
    if (pathname === '/api/approvals/repos') {
      if (method === 'GET') {
        const session = requireAuthenticatedSession(req, false);
        const repos = approvalsService.listMonitoredRepos();
        sendJson(res, 200, {
          repos: session.scope === 'operator'
            ? repos
            : repos.map((r) => ({ id: r.id, name: r.name, defaultBranch: r.defaultBranch, deployScript: r.deployScript, verifyScript: r.verifyScript, liveUrl: r.liveUrl, githubRepo: r.githubRepo }))
        });
        return;
      }
      if (method === 'POST') {
        requireOperatorSession(req);
        const body = await readJsonBodyWithinLimit<Partial<MonitoredRepoConfig>>(req);
        const saved = await approvalsService.upsertMonitoredRepo(body);
        sendJson(res, 200, { repo: saved });
        return;
      }
    }

    const approvalsRepoDeleteMatch = pathname.match(/^\/api\/approvals\/repos\/([^/]+)$/);
    if (method === 'DELETE' && approvalsRepoDeleteMatch?.[1]) {
      requireOperatorSession(req);
      const repoId = safeDecodeSegment(approvalsRepoDeleteMatch[1]);
      const deleted = approvalsService.deleteMonitoredRepo(repoId);
      if (!deleted) {
        throw new DashboardHttpError(404, `Monitored repo "${repoId}" not found.`);
      }
      sendJson(res, 200, { deleted: true, id: repoId });
      return;
    }

    // /api/approvals/preview (operator-only)
    if (method === 'POST' && pathname === '/api/approvals/preview') {
      requireOperatorSession(req);
      const body = await readJsonBodyWithinLimit<{
        itemId?: string;
        actionKind?: ApprovalActionKind;
        commitMessage?: string;
      }>(req);
      const itemId = readRequiredString(body.itemId, 'itemId');
      const actionKind = readRequiredString(body.actionKind, 'actionKind') as ApprovalActionKind;
      const plan = await approvalsService.previewAction({
        itemId,
        actionKind,
        commitMessage: typeof body.commitMessage === 'string' ? body.commitMessage : undefined
      });
      sendJson(res, 200, { plan });
      return;
    }

    // /api/approvals/execute (operator-only)
    if (method === 'POST' && pathname === '/api/approvals/execute') {
      requireOperatorSession(req);
      const body = await readJsonBodyWithinLimit<{
        itemId?: string;
        actionKind?: ApprovalActionKind;
        expectedHeadSha?: string;
        planDigest?: string;
        commitMessage?: string;
      }>(req);
      const itemId = readRequiredString(body.itemId, 'itemId');
      const actionKind = readRequiredString(body.actionKind, 'actionKind') as ApprovalActionKind;
      const expectedHeadSha = readRequiredString(body.expectedHeadSha, 'expectedHeadSha');
      const planDigest = readRequiredString(body.planDigest, 'planDigest');
      const result = await approvalsService.executeAction({
        itemId,
        actionKind,
        expectedHeadSha,
        planDigest,
        commitMessage: typeof body.commitMessage === 'string' ? body.commitMessage : undefined
      });
      sendJson(res, 200, result);
      return;
    }

    // /api/approvals/batch-execute (operator-only)
    if (method === 'POST' && pathname === '/api/approvals/batch-execute') {
      requireOperatorSession(req);
      const body = await readJsonBodyWithinLimit<{
        decisions?: Array<{ gapId?: string; decision?: 'approve' | 'dismiss' }>;
        batchDigest?: string;
      }>(req);
      const result = await approvalsService.executeReadyBatch({
        decisions: Array.isArray(body.decisions)
          ? (body.decisions as Array<{ gapId: string; decision: 'approve' | 'dismiss' }>)
          : [],
        batchDigest: typeof body.batchDigest === 'string' ? body.batchDigest : undefined
      });
      sendJson(res, 200, result);
      return;
    }

    // Dedicated isolated Site Polish endpoints (ElementaryMath — zero writes to Evo Lab or audit-exchange/)
    if (method === 'GET' && pathname === '/api/site-polish/overview') {
      requireAuthenticatedSession(req, false);
      sendJson(res, 200, sitePolishManager.getOverview());
      return;
    }

    if (method === 'POST' && pathname === '/api/site-polish/run') {
      requireOperatorSession(req);
      const body = await readJsonBodyWithinLimit<{ mode?: unknown }>(req);
      const mode = body.mode === 'deep' ? 'deep' : body.mode === 'quick' ? 'quick' : null;
      if (!mode) {
        throw new DashboardHttpError(400, 'mode must be "quick" or "deep".');
      }
      const job = sitePolishManager.startScan(mode, 'desktop');
      sendJson(res, 202, {
        ok: true,
        job,
        overview: sitePolishManager.getOverview()
      });
      return;
    }

    if (method === 'POST' && pathname === '/api/site-polish/cancel') {
      requireOperatorSession(req);
      const job = sitePolishManager.cancelScan();
      sendJson(res, 200, {
        ok: true,
        job,
        overview: sitePolishManager.getOverview()
      });
      return;
    }

    if (method === 'POST' && pathname === '/api/site-polish/state') {
      requireOperatorSession(req);
      const body = await readJsonBodyWithinLimit<{
        action?: unknown;
        findingId?: unknown;
        days?: unknown;
        reason?: unknown;
      }>(req);
      const action = body.action === 'dismiss' ? 'dismiss' : body.action === 'snooze' ? 'snooze' : null;
      if (!action) {
        throw new DashboardHttpError(400, 'action must be "dismiss" or "snooze".');
      }
      const findingId = readRequiredString(body.findingId, 'findingId');
      const result = await sitePolishManager.applyFindingState({
        action,
        findingId,
        ...(typeof body.days === 'number' ? { days: body.days } : {}),
        ...(typeof body.reason === 'string' ? { reason: body.reason } : {})
      });
      sendJson(res, 200, result);
      return;
    }

    if (method === 'POST' && pathname === '/api/site-polish/cloud-check') {
      requireOperatorSession(req);
      const result = await sitePolishManager.dispatchDesktopCloudCheck();
      sendJson(res, 202, {
        ...result,
        overview: sitePolishManager.getOverview()
      });
      return;
    }

    const sitePolishShotMatch = pathname.match(/^\/api\/site-polish\/shots\/([^/]+)$/);
    if (method === 'GET' && sitePolishShotMatch?.[1]) {
      requireAuthenticatedSession(req, false);
      const fileName = safeDecodeSegment(sitePolishShotMatch[1]);
      const safePath = sitePolishManager.resolveLocalScreenshotPath(fileName);
      const pngBytes = fs.readFileSync(safePath);
      res.writeHead(
        200,
        buildSecurityHeaders({
          'Content-Type': 'image/png',
          'Content-Length': String(pngBytes.byteLength)
        })
      );
      res.end(pngBytes);
      return;
    }

    // /api/companion/sessions (operator-only GET / DELETE revoke all others)
    if (pathname === '/api/companion/sessions') {
      if (method === 'GET') {
        const session = requireOperatorSession(req, false);
        const payload: CompanionSessionsResponse = {
          ...(companionOrigin ? { companionOrigin } : {}),
          sessions: sessions.list(session.sessionId)
        };
        sendJson(res, 200, payload);
        return;
      }
      if (method === 'DELETE') {
        const session = requireOperatorSession(req);
        const revokedCount = sessions.revokeAll(session.sessionId);
        sendJson(res, 200, { revokedCount, activeSessionCount: sessions.size() });
        return;
      }
    }

    // /api/companion/pair (operator-only)
    if (method === 'POST' && pathname === '/api/companion/pair') {
      const session = requireOperatorSession(req);
      void session;
      const body = await readJsonBodyWithinLimit<Partial<CreatePairingRequest>>(req);
      let scope: SessionScope = 'readonly';
      if (body.scope !== undefined) {
        if (body.scope !== 'readonly' && body.scope !== 'operator') {
          throw new DashboardHttpError(400, 'Invalid scope. Expected readonly or operator.');
        }
        scope = body.scope;
      }
      const created = pairingStore.create(scope);
      const serverOrigin = `http://${host}:${boundPort}`;
      const pairUrl = `${companionOrigin ?? serverOrigin}/?pair=${created.pairToken}`;
      const qrModules = encodeQrMatrix(pairUrl);
      const payload: CreatePairingResponse = {
        pairToken: created.pairToken,
        pairUrl,
        expiresAt: created.expiresAt,
        ttlSeconds: created.ttlSeconds,
        scope: created.scope,
        qrModules
      };
      sendJson(res, 201, payload);
      return;
    }

    // /api/companion/sessions/:publicId (operator-only DELETE)
    const companionSessionDeleteMatch = pathname.match(/^\/api\/companion\/sessions\/([^/]+)$/);
    if (method === 'DELETE' && companionSessionDeleteMatch?.[1]) {
      const session = requireOperatorSession(req);
      void session;
      const targetPublicId = safeDecodeSegment(companionSessionDeleteMatch[1]);
      const deleted = sessions.revokeByPublicId(targetPublicId);
      if (!deleted) {
        throw new DashboardHttpError(404, 'Session not found.');
      }
      sendJson(res, 200, { deleted: true, publicId: targetPublicId });
      return;
    }

    throw new DashboardHttpError(404, `API route not found: ${method} ${pathname}`);
  };

  const server = http.createServer((req, res) => {
    void handleRequest(req, res).catch((err) => {
      if (!res.headersSent) {
        sendError(res, err);
      } else if (!res.writableEnded) {
        res.end();
      }
    });
  });

  const listenOnPort = (targetPort: number): Promise<void> =>
    new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(targetPort, host, () => {
        server.removeListener('error', reject);
        const addr = server.address();
        if (addr && typeof addr === 'object') {
          boundPort = addr.port;
        }
        resolve();
      });
    });

  try {
    await listenOnPort(requestedPort);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    if (allowEphemeralFallback && requestedPort !== 0 && code === 'EADDRINUSE') {
      await listenOnPort(0);
    } else {
      throw err;
    }
  }

  const origin = `http://${host}:${boundPort}`;
  const launchUrl = `${origin}/?token=${encodeURIComponent(launchToken)}`;

  const close = async (): Promise<void> => {
    evoLabRunner.cancel();
    evoLabWatchManager.dispose();
    sitePolishManager.dispose();
    await new Promise<void>((resolve, reject) => {
      server.close((err) => {
        if (err) reject(err);
        else resolve();
      });
    });
  };

  return {
    host,
    port: boundPort,
    origin,
    launchToken,
    launchUrl,
    dataDir: store.getDataDir(),
    uiDir,
    close
  };
}
