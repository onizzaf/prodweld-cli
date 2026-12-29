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
}

export interface AutofixProposalDto {
  codemodId: string;
  filePath: string;
  bugClass: string;
  description: string;
  beforeSnippet: string;
  afterSnippet: string;
  diffSnippet?: string;
}

export interface AutofixPreviewResponse {
  proposals: AutofixProposalDto[];
}

export interface AutofixApplyRequest {
  repoPath: string;
  codemodId?: string;
  bugClass?: string;
}

export interface AutofixApplyResponse {
  accepted: boolean;
  appliedToTarget: boolean;
  rolledBack: boolean;
  reason: string;
  scoreBefore: number;
  scoreAfter: number;
  chainsBefore: number;
  chainsAfter: number;
  chainZeroProven: boolean;
  resolvedFindingsCount: number;
  newRegressionsCount: number;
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

export type ScaffoldPreviewResponse = import('../loops/blindSpotScaffold.js').BlindSpotScaffoldPreview;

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
