import type {
  GapPromotionBatchPlan,
  VerifyCloseBatchResult
} from '../loops/promoteBatch.js';
import type {
  ExchangeFpStatus,
  ExchangeGapStatus,
  ExchangeRuleCatalogEntry,
  FalsePositiveProposal,
  RuleGapProposal
} from '../exchange/schema.js';
import type {
  IngestFpResult,
  UpdateFpStatusResult
} from '../exchange/fpQueue.js';
import type {
  IngestGapsResult,
  PromoteGapResult,
  RuleAliasMapping
} from '../exchange/gapQueue.js';
import type {
  StackCoverageGap,
  StackRadarReport
} from '../exchange/stackRadar.js';
import type {
  TaxonomyControlCoverage,
  TaxonomyCoverageReport,
  TaxonomyFramework,
  TaxonomyFrameworkSummary,
  TaxonomyStatus
} from '../exchange/taxonomyCoverage.js';
import type { AutonomousLoopSummary } from '../loops/autonomousLoopSummary.js';
import type { VerifiedBadgeBundle, BadgeEligibilityResult } from '../report/badgeRenderer.js';
import type { FrameworkSummaryRow } from '../report/complianceMap.js';
import type {
  AuditDiffReport,
  AuditProgressEvent,
  AuditProgressFindingSummary,
  AuditReport,
  AuditReportSummary,
  AuditScope,
  AuditTier
} from '../types.js';

export type {
  AuditProgressEvent,
  AuditProgressFindingSummary,
  AutonomousLoopSummary,
  ExchangeFpStatus,
  ExchangeGapStatus,
  ExchangeRuleCatalogEntry,
  FalsePositiveProposal,
  IngestFpResult,
  IngestGapsResult,
  PromoteGapResult,
  RuleAliasMapping,
  RuleGapProposal,
  StackCoverageGap,
  StackRadarReport,
  TaxonomyControlCoverage,
  TaxonomyCoverageReport,
  TaxonomyFramework,
  TaxonomyFrameworkSummary,
  TaxonomyStatus,
  UpdateFpStatusResult
};

export type SessionScope = 'operator' | 'readonly';

export const ALLOWED_ARTIFACT_FILES = new Set<string>([
  'scorecard.json',
  'scorecard.html',
  'scorecard.pdf',
  'scorecard.sarif',
  'executive-verdict.html',
  'executive-verdict.pdf',
  'CURSOR_CLAUDE_FIX_PLAN.md',
  'RED_TEAM_HUNT.md',
  'SOW_AND_SCAN_CONSENT.md',
  'DELIVERY_HANDOFF.md',
  'DELIVERY_MANIFEST.md',
  'verified-badge.svg',
  'badge-embed.md',
  'desktop.png',
  'mobile.png',
  'diff-report.json',
  'diff-report.html',
  'diff-report.pdf',
  'welded-shut-proof.html',
  'welded-shut-proof.md',
  'welded-shut-proof.png',
  'sbom.cdx.json'
]);

export const RUN_ID_RE = /^run-[0-9]{8}-[a-f0-9]{12}$/;
export const PACK_ID_RE = /^pack-[0-9]{8}-[a-f0-9]{12}$/;

export interface RunTargetSummary {
  label: string;
  repoPath?: string;
  url?: string;
  staticDir?: string;
}

export type RunExecutionStatus = 'RUNNING' | 'COMPLETED' | 'CANCELLED' | 'ERROR';

export interface RunIndexEntry {
  runId: string;
  status: RunExecutionStatus;
  createdAt: string;
  completedAt?: string;
  tier: AuditTier;
  target: RunTargetSummary;
  publicMode: boolean;
  summary?: AuditReportSummary;
  artifacts: string[];
  errorMessage?: string;
  badgeEligible?: boolean;
}

export interface PackFileSummary {
  fileName: string;
  bytes: number;
}

export interface PackIndexEntry {
  packId: string;
  createdAt: string;
  clientName: string;
  clientSlug: string;
  packageName: string;
  sourceRunId?: string;
  beforeRunId?: string;
  outDir: string;
  score: number;
  grade: AuditReportSummary['grade'];
  status: AuditReportSummary['status'];
  p0Count: number;
  p1Count: number;
  p2Count: number;
  badgeIncluded: boolean;
  badgeReason?: string;
  weldShieldVerified: boolean;
  files: PackFileSummary[];
}

export interface SessionResponse {
  authenticated: boolean;
  csrfToken?: string;
  auditorCount: number;
  bugClassCount: number;
  workspaceRoot?: string;
  blockPrivateTargets?: boolean;
  scope?: SessionScope;
  publicId?: string;
  companionOrigin?: string;
  exchangeDir?: string;
  activeSessionCount?: number;
}

export interface AuditorLifetimeStats {
  scansRun: number;
  findingsCaught: number;
  p0Caught: number;
  p1Caught: number;
  p2Caught: number;
  lastRunAt: string | null;
}

export interface AuditorCatalogEntry {
  id: string;
  proprietaryName: string;
  code: string;
  scope: AuditScope;
  tier: AuditTier;
  displayName: string;
  bugClasses: readonly string[];
  rationale?: string;
  lifetimeStats?: AuditorLifetimeStats;
}

export interface AuditorsResponse {
  auditors: AuditorCatalogEntry[];
}

export interface UserGuideResponse {
  markdown: string;
  pdfAvailable: boolean;
}

export interface RunsListResponse {
  activeRunId: string | null;
  runs: RunIndexEntry[];
}

export interface StartRunRequest {
  label?: string;
  tier: AuditTier;
  repoPath?: string;
  url?: string;
  staticDir?: string;
  routes?: string[];
  crawl?: boolean;
  maxPages?: number;
  online?: boolean;
  semgrep?: boolean;
  publicMode?: boolean;
  renderPdf?: boolean;
  storageStatePath?: string;
  fuzz?: boolean;
  fuzzSeed?: string;
  baseRef?: string;
  tenantAToken?: string;
  tenantBToken?: string;
  generateSbom?: boolean;
  verifySecrets?: boolean;
  gitHistoryLimit?: number;
}

export interface AutofixPreviewRequest {
  repoPath: string;
  bugClass?: string;
  codemodId?: string;
  recipeId?: string;
}

export interface AutofixProposalDto {
  codemodId: string;
  kind?: 'codemod' | 'recipe';
  recipeId?: string;
  filePath: string;
  bugClass: string;
  description: string;
  beforeSnippet: string;
  afterSnippet: string;
  diffSnippet?: string;
}

export interface AutofixPreviewResponse {
  proposals: AutofixProposalDto[];
  planDigest?: string;
  recipeIds?: string[];
}

export interface AutofixApplyRequest {
  repoPath: string;
  codemodId?: string;
  recipeId?: string;
  recipeIds?: string[];
  bugClass?: string;
  planDigest?: string;
}

export interface AutofixApplyResponse {
  accepted: boolean;
  appliedToTarget: boolean;
  rolledBack: boolean;
  outcome?: string;
  journalId?: string;
  planDigest?: string;
  appliedRecipeIds?: string[];
  reason: string;
  scoreBefore: number;
  scoreAfter: number;
  chainsBefore: number;
  chainsAfter: number;
  chainZeroProven: boolean;
  resolvedFindingsCount: number;
  newRegressionsCount: number;
}

export interface AutofixRollbackRequest {
  repoPath: string;
  journalId: string;
  force?: boolean;
}

export interface AutofixRollbackResponse {
  ok: boolean;
  outcome: string;
  journalId: string;
  restoredFiles: string[];
  removedFiles: string[];
  conflictedFiles: Array<{ relPath: string; hint: string }>;
  reason: string;
}

export interface IntelRefreshResponse {
  beacon: import('../feeds/cweTrendFeed.js').ArcBeaconSummary;
  persisted: boolean;
  loops: AutonomousLoopSummary;
}

export interface StartRunResponse {
  runId: string;
  status: 'RUNNING';
}

export interface CancelRunResponse {
  runId: string;
  status: 'CANCELLED';
}

export interface DeleteRunResponse {
  deleted: boolean;
}

export interface RunDetailResponse {
  meta: RunIndexEntry;
  report: AuditReport;
  compliance: FrameworkSummaryRow[];
  badge: BadgeEligibilityResult & { bundle?: VerifiedBadgeBundle };
  artifacts: string[];
  publicMode: boolean;
}

export interface ArtifactPreviewResponse {
  fileName: string;
  content: string;
}

export interface DiffRequest {
  beforeRunId: string;
  afterRunId: string;
  publicMode?: boolean;
}

export interface DiffResponse {
  diff: AuditDiffReport;
  afterBadge: BadgeEligibilityResult & { bundle?: VerifiedBadgeBundle };
  afterRunId: string;
}

export interface PacksListResponse {
  packs: PackIndexEntry[];
}

export interface CreatePackRequest {
  clientName: string;
  packageName?: string;
  brand?: string;
  sourceRunId?: string;
  beforeRunId?: string;
  badgeUrl?: string;
  renderPdf?: boolean;
  repoPath?: string;
  url?: string;
  staticDir?: string;
  routes?: string[];
  crawl?: boolean;
  maxPages?: number;
  online?: boolean;
  semgrep?: boolean;
  storageStatePath?: string;
}

export interface CreatePackResponse {
  packId: string;
  pack: PackIndexEntry;
}

export interface ExchangeOverviewCounts {
  auditors: number;
  rules: number;
  learnedAliases: number;
  openGaps: number;
  promotedGaps: number;
  openFalsePositivesCount: number;
  openWeldBenchCandidatesCount?: number;
  weldLabCatchRate: number | null;
  osvKevStatus: string;
  virtualPatchCount: number;
}

export interface ExchangeSummaryResponse {
  exchangeDir?: string;
  auditors: number;
  rules: number;
  learnedAliases: number;
  openGaps: number;
  promotedGaps: number;
  openFalsePositivesCount: number;
}

export interface FalsePositivesListResponse {
  exchangeDir?: string;
  falsePositives: FalsePositiveProposal[];
  backlogMarkdown: string;
  openCount: number;
}

export interface ReportFalsePositiveRequest {
  auditorId: string;
  ruleId: string;
  ruleFamily?: string;
  severity: 'P0' | 'P1' | 'P2';
  reason: string;
  sanitizedSnippet: string;
  target?: string;
  sourceTool?: string;
}

export interface UpdateFalsePositiveStatusRequest {
  status: ExchangeFpStatus;
}

export interface ExchangeOverviewResponse {
  exchangeDir?: string;
  counts: ExchangeOverviewCounts;
  catalog: ExchangeRuleCatalogEntry[];
  gaps: RuleGapProposal[];
  aliases: RuleAliasMapping[];
  backlogMarkdown: string;
  loops: AutonomousLoopSummary;
  coverageGaps?: StackCoverageGap[];
  weldBenchCandidates?: import('../exchange/weldBenchCandidatesQueue.js').WeldBenchCandidateRecord[];
}

export interface TaxonomyCoverageResponse {
  taxonomy: TaxonomyCoverageReport;
  radar: StackRadarReport;
}

export interface IngestGapsApiRequest {
  proposals?: unknown[];
  rawJson?: string;
}

export type IngestGapsApiResponse = IngestGapsResult;

export type {
  GapPromotionBatchPlan,
  VerifyCloseBatchResult
};

export interface PromoteGapApiRequest {
  implementedBugClass?: string;
  implementedByAuditorId?: string;
}

export interface PromoteGapApiResponse extends PromoteGapResult {
  scaffoldCommand: string;
}

export interface UpdateGapStatusApiRequest {
  status: ExchangeGapStatus;
  triageRationale?: string;
}

export interface UpdateGapStatusApiResponse {
  gap: RuleGapProposal;
  backlogPath: string;
}

export interface BuildGapBatchPlanApiRequest {
  includeInLane?: boolean;
}

export interface VerifyCloseGapsApiRequest {
  gapIds?: string[];
}

export type AutonomousLoopsResponse = AutonomousLoopSummary;

export interface CreatePairingRequest {
  scope?: SessionScope;
}

export interface CreatePairingResponse {
  pairToken: string;
  pairUrl: string;
  expiresAt: string;
  ttlSeconds: number;
  scope: SessionScope;
  qrModules: boolean[][];
}

export interface ActiveSessionSummary {
  publicId: string;
  scope: SessionScope;
  label: string;
  createdAt: string;
  current: boolean;
}

export interface CompanionSessionsResponse {
  companionOrigin?: string;
  sessions: ActiveSessionSummary[];
}

export interface DashboardServerOptions {
  port?: number;
  preferPort?: number;
  host?: '127.0.0.1';
  dataDir?: string;
  uiDir?: string;
  workspaceRoot?: string;
  exchangeDir?: string;
  companionOrigin?: string;
  blockPrivateTargets?: boolean;
  launchToken?: string;
  brand?: string;
  approvalsConfigPath?: string;
  approvalsHistoryPath?: string;
  approvalsCommandRunner?: import('./approvalsService.js').ApprovalCommandRunner;
  /** Optional custom FeedHarvestManager (used by tests for deterministic fast harvest runs). */
  feedHarvestManager?: import('./feedHarvestManager.js').FeedHarvestManager;
  /** Optional custom EvoLabZeroQuotaRunner (used by tests for isolated zero-quota runner checks). */
  evoLabRunner?: import('./evoLabZeroQuotaRunner.js').EvoLabZeroQuotaRunner;
  /** Optional Evo Lab base directory override (used by tests). */
  evoLabBaseDir?: string;
  /** Optional custom Node script executor for Evo Lab orchestration actions (used by tests). */
  evoLabExecNodeFn?: (scriptPath: string, args: string[], cwd: string) => string;
  /** Optional custom fetch implementation for explicit on-demand ArcBeacon intel refresh (used by tests). */
  beaconFetchFn?: typeof fetch;
  /** Optional custom SitePolishManager (used by tests for isolated Site Polish runs). */
  sitePolishManager?: import('./sitePolishService.js').SitePolishManager;
  /** Optional override path for 5th-Grade-Math-Studio checkout (used by tests). */
  sitePolishRepoDir?: string;
  onLog?: (message: string) => void;
}

export interface StartedDashboardServer {
  host: '127.0.0.1';
  port: number;
  origin: string;
  launchToken: string;
  launchUrl: string;
  dataDir: string;
  uiDir: string;
  close: () => Promise<void>;
}

export type DiscoveryRunnerMode = 'full' | 'quarry' | 'corpus' | 'radar';

export interface ForgeCatalogEntry {
  chainType: string;
  megaAuditorName: string;
  megaAuditorCode: string;
  title: string;
  description: string;
  ruleKind: 'bespoke' | 'dynamic-rule-10';
}

export interface SentinelScheduleInfo {
  cadenceLabel: string;
  cron: string;
  nextRunUtc: string;
  lastHarvestAt: string | null;
  workflowFile: string;
}

export interface ArbiterPrecisionSummary {
  confirmed: number;
  overturned: number;
  precisionPct: number | null;
  openFpCount: number;
}

export interface DiscoveryFeedResponse {
  exchangeDir?: string;
  mode: 'local' | 'cloud';
  feed: import('../calibration/discoveryClassifier.js').DiscoveryFeed;
  fusionProposals: import('../exchange/fusionProposals.js').FusionChainProposal[];
  sentinel: SentinelScheduleInfo;
  arbiterPrecision: ArbiterPrecisionSummary;
  counts: {
    auditors: number;
    bugClasses: number;
    forgeChains: number;
    openGaps: number;
    fusionProposals: number;
  };
  forgeCatalog: ForgeCatalogEntry[];
  // Optional Cloud-mode hydration fields so all 4 Discovery sub-tabs load with 0 404s
  catalog?: ExchangeRuleCatalogEntry[];
  aliases?: RuleAliasMapping[];
  gaps?: RuleGapProposal[];
  falsePositives?: FalsePositiveProposal[];
  taxonomy?: TaxonomyCoverageResponse;
  loops?: AutonomousLoopSummary | null;
}

export interface FusionProposalsResponse {
  exchangeDir?: string;
  proposals: import('../exchange/fusionProposals.js').FusionChainProposal[];
  backlogMarkdown: string;
}

export interface DiscoveryRunResponse {
  ok: boolean;
  mode: DiscoveryRunnerMode | 'cloud-dispatch';
  status: 'COMPLETED' | 'DISPATCHED';
  ranAt: string;
  outputLines: string[];
  workflow?: string;
  feed?: import('../calibration/discoveryClassifier.js').DiscoveryFeed;
  fusionProposals?: import('../exchange/fusionProposals.js').FusionChainProposal[];
}

export interface BridgeSyncResponse {
  ok: boolean;
  exitCode?: number;
  status: 'COMPLETED' | 'COMPLETED_WITH_ERRORS' | 'FAILED' | 'NO_PARTNERS';
  ranAt: string;
  durationMs: number;
  sourcesScanned: string[];
  ingestedNew?: number;
  duplicatesSkipped?: number;
  rejectedInvalid?: number;
  quarantined?: number;
  fileErrors?: Array<{
    file: string;
    kind: 'gap' | 'fp' | 'weldbench' | 'source' | 'ledger';
    code: string;
    message: string;
  }>;
  gaps: {
    filesScanned: number;
    totalReceived: number;
    ingestedNew: number;
    mergedExisting: number;
    aliasedToCatalog: number;
    ignoredAlreadyClosed: number;
    skippedCount: number;
  };
  fps: {
    filesScanned: number;
    totalReceived: number;
    ingestedNew: number;
    mergedExisting: number;
    ignoredAlreadyClosed: number;
    skippedCount: number;
    openCount: number;
    closedCount: number;
    totalInInbox: number;
  };
  weldbench?: {
    filesScanned: number;
    totalReceived: number;
    ingestedNew: number;
    mergedExisting: number;
    ignoredAlreadyClosed: number;
    skippedCount: number;
    openCount: number;
    totalInInbox: number;
  };
  outputLines: string[];
  feed?: import('../calibration/discoveryClassifier.js').DiscoveryFeed;
}

export type ScaffoldPreviewResponse = import('../loops/blindSpotScaffold.js').BlindSpotScaffoldPreview;

export interface ScaffoldCreateResponse {
  ok: true;
  mode: 'new-auditor' | 'upgrade';
  auditorId: string;
  proprietaryName: string;
  bugClass: string;
  createdFiles: string[];
  gitCommitted: false;
  message: string;
}

export interface CandidateActionResponse {
  ok: true;
  candidateId: string;
  gapId: string;
  status: ExchangeGapStatus;
  feed: import('../calibration/discoveryClassifier.js').DiscoveryFeed;
  message: string;
}

export type FeedHarvestStepId =
  | 'bridge-sync'
  | 'oss-mine'
  | 'corpus-harvest'
  | 'feed-mine'
  | 'fusion-mine'
  | 'classify'
  | 'fp-triage'
  | 'promote-plan';

export type FeedHarvestStepStatus =
  | 'pending'
  | 'running'
  | 'ok'
  | 'fallback'
  | 'failed';

export interface FeedHarvestStepState {
  id: FeedHarvestStepId;
  order: number;
  label: string;
  plainEnglish: string;
  status: FeedHarvestStepStatus;
  startedAt?: string;
  completedAt?: string;
  durationMs?: number;
  summary?: string;
  usedOfflineFallback?: boolean;
}

export interface FeedHarvestCountsSnapshot {
  totalGaps: number;
  openGaps: number;
  implementedGaps: number;
  openFps: number;
  fusionProposals: number;
  upgradeCandidates: number;
  newAuditorCandidates: number;
}

export interface FeedHarvestReport {
  jobId: string;
  ranAt: string;
  durationMs: number;
  mode: 'online' | 'offline-fallback' | 'offline';
  offlineFallbackTriggered: boolean;
  additiveIntegrityOk: boolean;
  additiveIntegrityNote: string;
  before: FeedHarvestCountsSnapshot;
  after: FeedHarvestCountsSnapshot;
  warnings: string[];
  steps: FeedHarvestStepState[];
  upgradeCandidates: import('../calibration/discoveryClassifier.js').ClassifiedDiscoveryItem[];
  newAuditorCandidates: import('../calibration/discoveryClassifier.js').ClassifiedDiscoveryItem[];
}

export interface FeedHarvestJobState {
  jobId: string;
  status: 'RUNNING' | 'COMPLETED' | 'FAILED';
  requestedOnline: boolean;
  mode: 'online' | 'offline-fallback' | 'offline';
  offlineFallbackTriggered: boolean;
  startedAt: string;
  completedAt?: string;
  currentStepIndex: number;
  totalSteps: number;
  steps: FeedHarvestStepState[];
  report: FeedHarvestReport | null;
  error?: string;
}

export interface FeedHarvestStatusResponse {
  activeJobId: string | null;
  job: FeedHarvestJobState | null;
}

export interface FeedHarvestStartResponse {
  ok: true;
  jobId: string;
  status: 'RUNNING';
  job: FeedHarvestJobState;
}

export type EvoLabRunnerEngine =
  | 'local-zero-quota'
  | 'gemini-flash-api'
  | 'local-llm-openai-compat';

export interface EvoLabDeliverableCounts {
  gapFiles: number;
  fpFiles: number;
  weldbenchFiles: number;
  prBundles: number;
  winnerPatches: number;
}

export interface EvoLabHubSummary {
  hubSlug: string;
  updatedAtUtc: string | null;
  paused: boolean;
  championId: string | null;
  championName?: string | null;
  bestFitness: number | null;
  activeRunningCount: number;
  cyclesCompleted: number;
  maxCycles: number;
  deliverableCounts: EvoLabDeliverableCounts;
}

export interface EvoLabBloodlineNode {
  lineageId: string;
  displayName?: string | null;
  generation: number;
  parentIds: string[];
  status: string;
  bestFitness: number | null;
  avgFitness: number | null;
  runsCount: number;
  experimentSummary: string | null;
  repoSlug: string | null;
}

export interface EvoLabRunSummary {
  conversationId?: string | null;
  role: string;
  lineageId: string;
  lineageName?: string | null;
  repoSlug: string | null;
  targetMode?: 'roster' | 'local' | null;
  runDirName?: string | null;
  model?: string | null;
  status: string;
  startedAtUtc: string | null;
  completedAtUtc: string | null;
  resultChildId: string | null;
  resultChildName?: string | null;
  fitness: number | null;
  failureReason: string | null;
}

export interface EvoLabLatestBout {
  repoSlug: string;
  runDirLabel: string | null;
  compVersion: number | null;
  lineageId: string;
  childId: string | null;
  fitnessTotal: number | null;
  breakdown: {
    patchYield?: number;
    bugSignal?: number;
    discipline?: number;
    leanEfficiency?: number;
  } | null;
  confirmedP0: number;
  confirmedP1: number;
  confirmedP2: number;
  winnerPatchStatus: string | null;
  evaluatedAtUtc: string | null;
}

export interface EvoLabFactoryDeliverables {
  counts: EvoLabDeliverableCounts;
  gapFiles: string[];
  fpFiles: string[];
  weldbenchFiles: string[];
  prBundleFiles: string[];
  winnerPatchFiles: string[];
}

export interface EvoLabLiveSnapshot {
  hubSlug: string;
  updatedAtUtc: string | null;
  paused: boolean;
  autoFrozen?: boolean;
  autoFreezeReason?: string | null;
  consecutiveFailedGenerations?: number;
  autoRotateSeason?: boolean;
  maxConcurrent: number;
  maxCycles: number;
  cyclesCompleted: number;
  championId: string | null;
  championName?: string | null;
  scopedChampions: Record<string, string>;
  bloodlineSummary: EvoLabBloodlineNode[];
  activeRunsCount: number;
  activeRuns?: EvoLabRunSummary[];
  recentRuns: EvoLabRunSummary[];
  latestBout: EvoLabLatestBout | null;
  factoryDeliverables: EvoLabFactoryDeliverables;
}

export interface EvoLabRunnerConfig {
  engine: EvoLabRunnerEngine;
  maxConcurrent: number;
  localEndpointUrl: string;
  modelName: string;
  hasGeminiApiKeyEnv: boolean;
}

export interface EvoLabRosterTarget {
  repoSlug: string;
  slug: string;
  pinnedSha?: string | null;
  repoUrl: string;
  installCmd: string | null;
  buildCmd: string | null;
  testCmd: string | null;
  category: string;
  notes: string | null;
  alreadyCloned: boolean;
  lastRunAtUtc: string | null;
}

export interface EvoLabEngineReadinessItem {
  engine: EvoLabRunnerEngine;
  label: string;
  ready: boolean;
  statusLabel: string;
  detail: string;
}

export interface EvoLabEngineReadiness {
  defaultEngine: EvoLabRunnerEngine;
  hasGeminiApiKeyEnv: boolean;
  localEndpointUrl: string;
  engines: EvoLabEngineReadinessItem[];
}

export interface EvoLabHistoryEntry {
  schemaVersion: 'prodweld-evo-history/v1';
  runId: string;
  completedAtUtc: string;
  hubSlug: string;
  repoSlug: string;
  commitSha: string;
  engine: string;
  score: number | null;
  grade: string | null;
  p0Count: number;
  p1Count: number;
  p2Count: number;
  stagedGapCount: number;
  stagedFpCount: number;
  weldbenchCount: number;
  baselineRelPath?: string | null;
  bundleRelPath: string | null;
  winnerPatchRelPath: string | null;
  autoIngested: boolean;
  verifiedPatch: boolean;
}

export type EvoLabRunJobStatus = 'IDLE' | 'RUNNING' | 'COMPLETED' | 'CANCELLED' | 'FAILED';

export interface EvoLabRunJobState {
  jobId: string | null;
  mode: 'single' | 'batch' | null;
  status: EvoLabRunJobStatus;
  hubSlug: string | null;
  engine: EvoLabRunnerEngine | null;
  autoIngest: boolean;
  currentTargetSlug: string | null;
  currentTargetRepoSlug: string | null;
  completedCount: number;
  totalCount: number;
  startedAtUtc: string | null;
  completedAtUtc: string | null;
  error: string | null;
  lastCompletedRunIds: string[];
  logs: string[];
}

export interface EvoLabStartRunRequest {
  hubSlug: string;
  targetSlug: string;
  engine?: EvoLabRunnerEngine;
  autoIngest?: boolean;
}

export interface EvoLabStartBatchRequest {
  hubSlug: string;
  count: number;
  engine?: EvoLabRunnerEngine;
  autoIngest?: boolean;
}

export interface EvoLabStartRunResponse {
  ok: true;
  job: EvoLabRunJobState;
}

export type EvoLabArenaTargetMode = 'roster' | 'local';
export type EvoLabArenaModelTier = 'local-ollama' | 'pro' | 'flash';

export interface EvoLabArenaLauncherReadiness {
  ready: boolean;
  cloudBridgeReady?: boolean;
  localOllamaReady?: boolean;
  statusLabel: string;
  detail: string;
}

export interface EvoLabLaunchArenaHuntRequest {
  hubSlug: string;
  lineageId?: string;
  targetMode: EvoLabArenaTargetMode;
  targetSlug?: string;
  localRepoPath?: string;
  model?: EvoLabArenaModelTier;
  dryRun?: boolean;
}

export interface EvoLabLaunchedArenaHunt {
  hubSlug: string;
  lineageId: string;
  lineageName?: string | null;
  targetMode: EvoLabArenaTargetMode;
  targetRepoSlug: string;
  targetSlug: string;
  conversationId: string | null;
  conversationRef: string | null;
  runDirName: string | null;
  model: EvoLabArenaModelTier;
  status: string;
  startedAtUtc: string | null;
  dryRun: boolean;
}

export interface EvoLabLaunchArenaHuntResponse {
  ok: true;
  message: string;
  hunt: EvoLabLaunchedArenaHunt;
  overview: EvoLabOverviewResponse;
}

export interface EvoLabPoolCandidate {
  repoSlug: string;
  slug: string;
  category: string;
  spdxLicense: string;
  pinnedSha: string | null;
  source: string;
}

export interface EvoLabRosterPoolSummary {
  poolSize: number;
  blindReposLocked: number;
  quarantinedCount: number;
  activeCount: number;
  availableFreshCount: number;
  suggestedTargets: EvoLabPoolCandidate[];
}

export interface EvoLabAddTargetRequest {
  hubSlug?: string;
  repoSlug: string;
}

export interface EvoLabAddTargetResponse {
  ok: true;
  added: boolean;
  repoSlug: string;
  targetSlug: string;
  message: string;
  overview: EvoLabOverviewResponse;
}

export interface EvoLabRotateSeasonRequest {
  hubSlug: string;
  replaceCount?: number;
  maxCachedClones?: number;
  dryRun?: boolean;
}

export interface EvoLabRotateSeasonResponse {
  ok: true;
  dryRun: boolean;
  hubSlug: string;
  poolSize: number;
  blindReposLocked: number;
  rotatedOut: string[];
  admitted: Array<{ repoSlug: string; category: string; split: string }>;
  newlyQuarantined: Array<{ repoSlug: string; reason: string }>;
  activeTargets: Array<{ repoSlug: string; category: string; split: string }>;
  prunedClones: string[];
  message: string;
  overview: EvoLabOverviewResponse;
}

export interface EvoLabSetAutoRotateRequest {
  hubSlug: string;
  enabled: boolean;
}

export interface EvoLabSetAutoRotateResponse {
  ok: true;
  hubSlug: string;
  autoRotateSeason: boolean;
  message: string;
  overview: EvoLabOverviewResponse;
}

export type EvoLabTournamentWatchStatus = 'IDLE' | 'RUNNING' | 'STOPPED' | 'COMPLETED' | 'FAILED';

export interface EvoLabTournamentWatchState {
  status: EvoLabTournamentWatchStatus;
  hubSlug: string | null;
  model: EvoLabArenaModelTier | null;
  maxConcurrent: number;
  intervalSec: number;
  maxTicks: number;
  ticksCompleted: number;
  lastAction: string | null;
  lastSummary: string | null;
  startedAtUtc: string | null;
  updatedAtUtc: string | null;
  finishedAtUtc: string | null;
  stopReason: string | null;
  error: string | null;
  lastAutoIngestAtUtc?: string | null;
  totalAutoIngestedGaps?: number;
  totalAutoIngestedFps?: number;
  totalAutoIngestedWeldbench?: number;
  logs: string[];
}

export interface EvoLabStartWatchRequest {
  hubSlug: string;
  model?: EvoLabArenaModelTier;
  maxConcurrent?: number;
  intervalSec?: number;
  maxTicks?: number;
}

export interface EvoLabWatchActionResponse {
  ok: true;
  message: string;
  watch: EvoLabTournamentWatchState;
  overview?: EvoLabOverviewResponse;
}

export interface EvoLabInitHubRequest {
  hubSlug: string;
  benchmarkMode?: 'paired-dev-holdout' | 'rotating';
  maxConcurrent?: number;
  maxCycles?: number;
  model?: EvoLabArenaModelTier;
}

export interface EvoLabPromoteChampionRequest {
  fromHub: string;
  toHub?: string;
  lineageId?: string;
  dryRun?: boolean;
}

export type EvoLabBridgeActionKind =
  | 'evo_tick'
  | 'evo_pause_resume'
  | 'evo_new_cycle'
  | 'evo_watch_start'
  | 'evo_rotate_season'
  | 'evo_mine_fresh_wild';

export interface EvoLabMineFreshWildStepResult {
  step: string;
  ok: boolean;
  detail?: string;
}

export type EvoLabMineFreshWildStatus = 'idle' | 'running' | 'completed' | 'failed';

export interface EvoLabMineFreshWildJobState {
  jobId: string | null;
  hubSlug: string;
  status: EvoLabMineFreshWildStatus;
  offset: number;
  nextOffset: number;
  totalRuns: number;
  currentStep: string | null;
  stepsCompleted: number;
  stepsTotal: number;
  steps: EvoLabMineFreshWildStepResult[];
  startedAtUtc: string | null;
  updatedAtUtc: string | null;
  finishedAtUtc: string | null;
  message: string;
  error: string | null;
}

export interface EvoLabMineFreshWildResponse {
  ok: boolean;
  started: boolean;
  alreadyRunning?: boolean;
  status: EvoLabMineFreshWildStatus;
  hubSlug: string;
  offset: number;
  nextOffset: number;
  message: string;
  stepsCompleted: number;
  stepsTotal: number;
  steps: EvoLabMineFreshWildStepResult[];
  job: EvoLabMineFreshWildJobState;
  overview?: EvoLabOverviewResponse;
}

export interface EvoLabMineFreshWildStatusResponse {
  ok: boolean;
  job: EvoLabMineFreshWildJobState;
}

export interface EvoLabPendingBridgeCommand {
  commandId: string;
  actionKind: EvoLabBridgeActionKind;
  hubSlug: string;
  displayLabel: string;
  createdAt?: string;
}

export interface EvoLabCloudBridgeMeta {
  online: boolean;
  statusLabel: string;
  lastSeenAt: string | null;
  syncedAtUtc: string | null;
  readOnlyCached: boolean;
  localGpuReady: boolean;
  localGpuStatusLabel: string;
  pendingCommands: EvoLabPendingBridgeCommand[];
}

export interface EvoLabCommandPlan {
  hubSlug: string;
  actionKind: EvoLabBridgeActionKind;
  displayLabel: string;
  riskTier: 'LOCAL ONLY';
  willRunSteps: string[];
  willNotDo: string[];
  confirmButtonLabel: string;
  planDigest: string;
  paused?: boolean;
  model?: EvoLabArenaModelTier;
  maxConcurrent?: number;
  intervalSec?: number;
  maxTicks?: number;
  replaceCount?: number;
}

export interface EvoLabCloudCommandRequest {
  mode: 'preview' | 'execute';
  hubSlug: string;
  actionKind: EvoLabBridgeActionKind;
  planDigest?: string;
  paused?: boolean;
  model?: EvoLabArenaModelTier;
  maxConcurrent?: number;
  intervalSec?: number;
  maxTicks?: number;
  replaceCount?: number;
}

export interface EvoLabCloudCommandResponse {
  ok: boolean;
  queuedOnBridge?: boolean;
  commandId?: string;
  plan: EvoLabCommandPlan;
  message?: string;
}

export interface EvoLabFlywheelSummary {
  hubSlug: string;
  localLab: {
    model: string;
    totalBouts: number;
    championId: string;
    championName: string;
    lineagesCount: number;
    tombstonesCount: number;
    cyclesCompleted: number;
    maxCycles: number;
    allHubsWinnerPatches: number;
    allHubsStagedBundles: number;
  };
  foodStaged: {
    filesChecked: number;
    verifiedBugs: number;
    p0: number;
    p1: number;
    p2: number;
    winnerPatches: number;
    disprovedClaims: number;
    stagedGapFiles: number;
    stagedFpFiles: number;
    stagedWeldbenchFiles: number;
  };
  firewall: {
    integrityOk: boolean;
    opsecLeaks: number;
    rejectedInvalid: number;
    quarantinedLocalCount: number;
    receiverQuarantined: number;
    bridgeQuarantineCount: number;
    warningsCount: number;
    duplicatesSkipped: number;
    tier1Approve: number;
    tier2Review: number;
    tier3Dismiss: number;
  };
  prodweldCore: {
    bugClassCount: number;
    processedFilesCount: number;
    digestEvaluated: number;
    digestNew: number;
    digestUpgrades: number;
    digestCovered: number;
    digestNoise: number;
    queuedTotal: number;
    lastIngestAtUtc: string | null;
  };
}

export interface EvoLabOverviewResponse {
  available: boolean;
  message?: string;
  configuredViaEnv: boolean;
  updatedAtUtc: string | null;
  activeHubSlug: string | null;
  hubs: EvoLabHubSummary[];
  activeHub: EvoLabLiveSnapshot | null;
  runnerConfig: EvoLabRunnerConfig;
  roster?: EvoLabRosterTarget[];
  rosterPool?: EvoLabRosterPoolSummary | null;
  runJob?: EvoLabRunJobState;
  watchState?: EvoLabTournamentWatchState;
  goldMineJob?: EvoLabMineFreshWildJobState | null;
  flywheel?: EvoLabFlywheelSummary | null;
  engineReadiness?: EvoLabEngineReadiness;
  arenaLauncher?: EvoLabArenaLauncherReadiness;
  history?: EvoLabHistoryEntry[];
  cloudBridge?: EvoLabCloudBridgeMeta;
}

export interface EvoLabDeliverablePreviewResponse {
  hubSlug: string;
  file: string;
  kind: 'markdown' | 'patch' | 'text';
  sizeBytes: number;
  truncated: boolean;
  content: string;
}

export interface EvoLabTickTournamentRequest {
  hubSlug: string;
  model?: EvoLabArenaModelTier;
  maxConcurrent?: number;
  dryRun?: boolean;
}

export interface EvoLabTickTournamentResponse {
  ok: true;
  action: 'tick-tournament';
  hubSlug: string;
  planAction: string;
  summary: string;
  executedCount: number;
  reconciledCount: number;
  dryRun: boolean;
  autoIngested?: { gapsNew: number; fpsNew: number; filesScanned: number } | null;
  message: string;
  overview: EvoLabOverviewResponse;
}

export interface EvoLabActionResponse {
  ok: boolean;
  action:
    | 'sync-feed'
    | 'pause'
    | 'resume'
    | 'reconcile-hunts'
    | 'tick-tournament'
    | 'new-cycle'
    | 'retry-failed'
    | 'clear-failed'
    | 'promote-champion'
    | 'init-hub';
  hubSlug: string | null;
  paused?: boolean;
  affected?: number;
  promotedId?: string | null;
  autoIngested?: { gapsNew: number; fpsNew: number; filesScanned: number } | null;
  message: string;
  overview: EvoLabOverviewResponse;
}

export interface EvoLabBridgeIngestResponse {
  ok: boolean;
  hubSlug: string;
  status: 'COMPLETED' | 'COMPLETED_WITH_ERRORS' | 'FAILED' | 'NO_PACKETS';
  ranAt: string;
  durationMs: number;
  filesScanned: number;
  ingestedNew?: number;
  duplicatesSkipped?: number;
  rejectedInvalid?: number;
  quarantined?: number;
  fileErrors?: Array<{
    file: string;
    kind: 'gap' | 'fp' | 'weldbench' | 'source' | 'ledger';
    code: string;
    message: string;
  }>;
  gaps: {
    filesScanned: number;
    totalReceived: number;
    ingestedNew: number;
    mergedExisting: number;
    aliasedToCatalog: number;
    ignoredAlreadyClosed: number;
    skippedCount: number;
  };
  fps: {
    filesScanned: number;
    totalReceived: number;
    ingestedNew: number;
    mergedExisting: number;
    ignoredAlreadyClosed: number;
    skippedCount: number;
    openCount: number;
    closedCount: number;
    totalInInbox: number;
  };
  weldbench?: {
    filesScanned: number;
    totalReceived: number;
    ingestedNew: number;
    mergedExisting: number;
    ignoredAlreadyClosed: number;
    skippedCount: number;
    openCount: number;
    totalInInbox: number;
  };
  message: string;
  warnings: string[];
}

export type {
  ExecuteReadyApprovalBatchResult,
  ReadyApprovalBatch,
  ReadyApprovalBatchCounts,
  ReadyApprovalBatchItem,
  ReadyApprovalDecision,
  ReadyApprovalDecisionInput,
  ReadyApprovalIngestSummary,
  ReadyApprovalSource,
  ReadyApprovalTier
} from '../exchange/readyApprovalBatch.js';

export class DashboardHttpError extends Error {
  readonly statusCode: number;
  readonly retryAfterSec?: number;

  constructor(statusCode: number, message: string, retryAfterSec?: number) {
    super(message);
    this.name = 'DashboardHttpError';
    this.statusCode = statusCode;
    this.retryAfterSec = retryAfterSec;
  }
}
