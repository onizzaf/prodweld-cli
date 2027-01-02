import type { AiCrawlerMatrixReport } from './analysis/aiCrawlerMatrix.js';
import type { EdgeFingerprintReport } from './analysis/edgeFingerprint.js';
import type { ScopeCoverageReport, ScopeCoverageTier } from './analysis/scopeCoverage.js';
import type { SurfaceProfile } from './analysis/surfaceSignals.js';
import type { PreviewBypassHeader, PreviewProvenance } from './runner/previewUrlResolver.js';
import type { StackCoverageGap } from './exchange/stackRadar.js';
import type { FrameworkSummaryRow } from './report/complianceMap.js';

export type AuditTier = 'fast' | 'push' | 'release';
export type AuditScope = 'repo' | 'url';
export type FindingSeverity = 'P0' | 'P1' | 'P2';
export type AuditorStatus = 'PASS' | 'FAIL' | 'SKIP_WITH_REASON' | 'ERROR';
export type CoverageStatus = 'PROVEN_CLEAN' | 'FAILED' | 'SKIPPED' | 'ERROR';
export type BrowserEngineName = 'chromium' | 'firefox' | 'webkit';

export interface PerfBudgetConfig {
  maxLoadMs?: number;
  maxHeapGrowthMb?: number;
  maxDomNodeGrowth?: number;
  cpuThrottleRate?: number;
}

export interface TargetCapabilities {
  hasApi?: boolean;
  hasAuth?: boolean;
  hasPayments?: boolean;
  hasPrint?: boolean;
  hasPdf?: boolean;
  isZeroData?: boolean;
  isLocalDesktopApp?: boolean;
  allowedExternalOrigins?: readonly string[];
  dkimSelectors?: readonly string[];
  maxInitialPayloadKb?: number;
  perfBudget?: boolean | PerfBudgetConfig;
}

export interface AuditFinding {
  id: string;
  auditorId: string;
  bugClass: string;
  severity: FindingSeverity;
  title: string;
  detail: string;
  evidence: string;
  filePath?: string;
  line?: number;
  url?: string;
  viewport?: string;
  recommendation: string;
  /** Optional dependency advisory metadata populated by OSV.dev / CISA KEV lookups. */
  fixAvailable?: boolean;
  activelyExploited?: boolean;
  isMaliciousPackage?: boolean;
  fixedIn?: string;
  /** Optional deterministic replay metadata populated by WeldChaos (invariant-fuzzer). */
  fuzzSeed?: string;
  fuzzSteps?: string[];
  /** Cross-cutting WeldArbiter adjudication status. */
  adjudication?: 'CONFIRMED' | 'OVERTURNED';
  /** Rebuttal explanation when WeldArbiter overturns a false positive. */
  adjudicationReason?: string;
  /** Verification proof summary when WeldArbiter confirms a finding. */
  adjudicationProof?: string;
  /** Proof tier classifying how this finding was verified. */
  proofTier?: 'PROVEN' | 'AST_VERIFIED' | 'HEURISTIC';
  /** Short rationale explaining the verification proof basis. */
  proofBasis?: string;
  /** Signal importance tier for executive/triage prioritization. */
  signalTier?: 'user-impact' | 'defense-in-depth' | 'hygiene';
  /** Optional sibling-file cluster metadata when the same root cause spans multiple files. */
  siblingCluster?: {
    rootCauseKey: string;
    totalFiles: number;
    untouchedSiblingCount?: number;
    siblingFiles: string[];
  };
  /** Scope hint for URL findings: 'origin' findings are deduplicated once per origin across routes & browsers. */
  findingScope?: 'origin' | 'route';
  /** Symbol-level reachability proof attached to dependency CVE findings by ForgeSupply v2. */
  symbolReachability?: SymbolReachabilityProof;
  /** Original pre-downgrade severity when reachability or calibration adjusts a finding's severity. */
  originalSeverity?: FindingSeverity;
}

export type CompoundChainConfidence = 'PROVEN' | 'LIKELY' | 'HYPOTHESIS';
export type AttackPathStageRole = 'entry' | 'guard' | 'sink' | 'impact';

export type ChainVerificationBasis =
  | 'LIVE_VERIFIED'
  | 'SANDBOX_POC'
  | 'SYMBOL_CALL_REACHABLE'
  | 'STATIC_IMPORT_REACHABLE'
  | 'STATIC_PATTERN'
  | 'SEMANTIC_ONLY'
  | 'EDGE_MITIGATED'
  | 'UNREACHABLE_SYMBOL_PROVEN';

export type VerificationGateStatus = 'PASSED' | 'FAILED' | 'SKIPPED' | 'NOT_CONFIGURED';

export interface CompoundAttackPathStage {
  role: AttackPathStageRole;
  label: string;
  detail: string;
  target?: string;
  status: 'exposed' | 'missing' | 'weak' | 'verified' | 'mitigated';
}

export interface CompoundAttackPath {
  stages: CompoundAttackPathStage[];
  summary: string;
}

export interface CompoundChainLink {
  findingId: string;
  auditorId: string;
  proprietaryName: string;
  bugClass: string;
  severity: FindingSeverity;
  target: string;
  featureDomain: string;
}

export interface CompoundChainLiveProof {
  verified: boolean;
  statusCode?: number;
  probeUrl: string;
  summary: string;
  mitigatedByEdge?: boolean;
}

export interface CompoundExploitChain {
  id: string;
  chainType: string;
  title: string;
  megaAuditorName: string;
  megaAuditorCode: string;
  severity: FindingSeverity;
  fusionKind?: 'exploit-chain' | 'corroborated-root-cause';
  sharedAssets?: string[];
  confidence?: CompoundChainConfidence;
  confidenceScore?: number;
  confidenceRationale?: string;
  verificationBasis?: ChainVerificationBasis;
  hasMaliciousPackage?: boolean;
  hasCisaKev?: boolean;
  attackPath?: CompoundAttackPath;
  graphPath?: SynthesizedAttackPathV4;
  symbolReachability?: SymbolReachabilityProof;
  runtimeMitigation?: RuntimeMitigationProfile;
  cuttableNodeIds?: string[];
  auditorIds: string[];
  proprietaryNames: string[];
  findingIds: string[];
  links: CompoundChainLink[];
  impactedFeatures: string[];
  appImpactSummary: string;
  remediationOrder: string[];
  targetScope: string;
  liveProof?: CompoundChainLiveProof;
}

export interface KeystoneChainBreakerRecipe {
  actionTitle: string;
  steps: string[];
  agentPrompt: string;
  regressionAssertion: string;
}

export interface KeystoneFixRecommendation {
  target: string;
  chainsBrokenCount: number;
  corroboratedRootCausesResolvedCount?: number;
  chainIds: string[];
  chainNames: string[];
  findingsResolvedCount: number;
  findingIds: string[];
  impactedFeatures: string[];
  highestSeverity: FindingSeverity;
  leverageScore?: number;
  chainBreakerRecipe?: KeystoneChainBreakerRecipe;
  summary: string;
}

export interface AppContextRoute {
  method: string;
  path: string;
  filePath: string;
  line: number;
  hasAuthGuard: boolean;
  authGuardNames: string[];
  queryParams: string[];
  isPaymentRoute: boolean;
  isAdminOrSensitive: boolean;
}

export interface AppContextGlobalSecurity {
  hasGlobalHelmet: boolean;
  hasGlobalRateLimit: boolean;
  hasEdgeHeadersFile: boolean;
  hasEdgeCsp: boolean;
  hasEdgeHsts: boolean;
  hasCorsAllowlist: boolean;
  configFiles: string[];
}

export interface AppContextSummary {
  authGuards: Array<{ name: string; fileCount: number }>;
  globalSecurity: {
    hasGlobalHelmet: boolean;
    hasGlobalRateLimit: boolean;
    hasEdgeHeadersFile: boolean;
    hasEdgeCsp: boolean;
    hasEdgeHsts: boolean;
    hasCorsAllowlist: boolean;
    configFileCount: number;
  };
  totalRoutes: number;
  paymentRoutes: Array<{ method: string; path: string; hasAuthGuard: boolean }>;
  dbLayers: string[];
  unguardedSiblingRoutes: Array<{ method: string; path: string; isAdminOrSensitive: boolean }>;
  importEdgeCount?: number;
  importedPackageCount?: number;
}

export interface AppContextGraph {
  authGuards: Array<{ name: string; files: string[] }>;
  globalSecurity: AppContextGlobalSecurity;
  routes: AppContextRoute[];
  paymentRoutes: AppContextRoute[];
  dbLayers: string[];
  unguardedSiblingRoutes: AppContextRoute[];
  importEdges?: Record<string, string[]>;
  packageImports?: Record<string, string[]>;
  exportedSanitizers?: Record<string, string[]>;
}

export interface FeatureImpactSummary {
  featureDomain: string;
  label: string;
  severity: FindingSeverity;
  auditorIds: string[];
  findingCount: number;
  chainIds: string[];
  downstreamFeatures: string[];
  impactNote: string;
}

export interface CoverageWarning {
  code: 'UNVERIFIED_SURFACE' | 'PARTIAL_STACK_SCOPE';
  message: string;
  details: string[];
}

export type SelfDiagnosticCode = 'surface-contradiction' | 'single-rule-flood';

export interface SelfDiagnosticWarning {
  code: SelfDiagnosticCode;
  severity: 'advisory';
  ruleId: string;
  surfaceSignal?: string;
  findingCount?: number;
  message: string;
  guidance: string;
}

export type SemanticTagName =
  | 'h1'
  | 'h2'
  | 'h3'
  | 'h4'
  | 'h5'
  | 'h6'
  | 'nav'
  | 'main'
  | 'section'
  | 'article'
  | 'button'
  | 'a'
  | 'img';

export interface SemanticDomSnapshot {
  viewport: 'desktop' | 'mobile';
  tagCounts: Record<SemanticTagName, number>;
  visibleTextLength: number;
  hiddenInteractiveCount: number;
}

export interface SemanticDomRegression {
  viewport: 'desktop' | 'mobile';
  reason: string;
  beforeValue: number;
  afterValue: number;
}

export interface AuditTelemetrySummary {
  scannedFiles: number;
  routesProbed: number;
  domSnapshots?: SemanticDomSnapshot[];
}

export interface AuditorRunOutput {
  status: AuditorStatus;
  checksEvaluated: number;
  skipReason?: string;
  skippedBugClasses?: readonly string[];
  findings: AuditFinding[];
  artifacts?: {
    desktopScreenshotPath?: string;
    mobileScreenshotPath?: string;
    desktopDataUri?: string;
    mobileDataUri?: string;
    domSnapshots?: SemanticDomSnapshot[];
    aiCrawlerMatrix?: AiCrawlerMatrixReport;
  };
}

export interface AuditorResult {
  auditorId: string;
  displayName: string;
  scope: AuditScope;
  tier: AuditTier;
  status: AuditorStatus;
  checksEvaluated: number;
  skipReason?: string;
  skippedBugClasses?: readonly string[];
  bugClassesDeclared: readonly string[];
  findings: AuditFinding[];
  durationMs: number;
}

export interface RepoFileEntry {
  /** Normalized POSIX path relative to repoRoot */
  relPath: string;
  absPath: string;
  sizeBytes: number;
  /** Optional file modification timestamp (ms) captured during initial directory walk to avoid redundant statSync calls. */
  mtimeMs?: number;
  /** Lazily loaded UTF-8 text content for text files */
  readText: () => string;
}

export interface RepoAuditContext {
  scope: 'repo';
  repoRoot: string;
  files: readonly RepoFileEntry[];
  /** Production-only files filtered through canonical isNonProductionPath(relPath, repoRoot). */
  productionFiles?: readonly RepoFileEntry[];
  ignoreDirs: readonly string[];
  ignoreFiles: readonly string[];
  /** Opt-in live network checks (e.g. npm audit --json). Default false. */
  online?: boolean;
  /** Opt-in local Semgrep SAST scan (--semgrep). Default false. */
  semgrep?: boolean;
  /** Optional max git commit depth for git-history secret scanning (--git-history-limit). 0 disables git history scanning. */
  gitHistoryLimit?: number;
  /** Skip git-history secret scanning completely (e.g. fast live-edit guard). */
  skipGitHistory?: boolean;
  /** Strictly opt-in read-only secret liveness verification (--verify-secrets). Default false. */
  verifySecrets?: boolean;
  /** Declarative target capabilities from prodweld.config.ts or CLI options. */
  capabilities?: TargetCapabilities;
  /** Shared app architecture context graph populated by ArcContext (PW-CONTEXT). */
  appContext?: AppContextGraph;
  /**
   * Memory-only per-audit collector for raw secret material seen pre-redaction by repo auditors.
   * Values are HMAC-hashed immediately with a single per-audit random salt and never serialized.
   */
  recordEphemeralSecret?: (findingId: string, rawSecret: string) => void;
}

export interface NetworkRecord {
  url: string;
  status: number;
  resourceType: string;
  contentType: string;
  sizeBytes: number;
  headers: Record<string, string>;
}

export interface CoreWebVitals {
  lcpMs?: number;
  cls?: number;
}

export interface UrlTelemetry {
  initialUrl: string;
  finalUrl: string;
  mainStatus: number;
  mainHeaders: Record<string, string>;
  /** Individual Set-Cookie response headers preserved via Playwright res.headersArray() */
  setCookieHeaders?: string[];
  domContentLoadedMs: number;
  loadMs: number;
  /** Byte-0 PerformanceObserver metrics captured via page.addInitScript() */
  coreWebVitals?: CoreWebVitals;
  consoleErrors: string[];
  /** Optional parallel emitting script/frame URLs captured via Playwright msg.location().url */
  consoleErrorLocations?: Array<string | undefined>;
  pageErrors: string[];
  networkRecords: NetworkRecord[];
}

export type SmokeFlowStep =
  | { action: 'goto'; url: string }
  | { action: 'click'; selector: string }
  | { action: 'fill'; selector: string; value: string }
  | { action: 'expectText'; selector: string; text: string }
  | { action: 'expectStatusOk'; url?: string };

export interface SmokeFlowDefinition {
  name: string;
  steps: SmokeFlowStep[];
}

export interface PlaywrightCdpSessionLike {
  send(method: string, params?: Record<string, unknown>): Promise<unknown>;
  detach?(): Promise<void>;
}

export interface PlaywrightBrowserLike {
  newContext(options?: Record<string, unknown>): Promise<unknown>;
  close(): Promise<void>;
  isConnected?(): boolean;
}

export interface PlaywrightPageLike {
  url(): string;
  goto(url: string, options?: Record<string, unknown>): Promise<unknown>;
  setViewportSize(size: { width: number; height: number }): Promise<void>;
  waitForTimeout(ms: number): Promise<void>;
  screenshot(options?: Record<string, unknown>): Promise<Buffer>;
  evaluate<R, Arg = unknown>(pageFunction: string | ((arg: Arg) => R | Promise<R>), arg?: Arg): Promise<R>;
  click?(selector: string, options?: { timeout?: number }): Promise<void>;
  fill?(selector: string, value: string, options?: { timeout?: number }): Promise<void>;
  textContent?(selector: string, options?: { timeout?: number }): Promise<string | null>;
  waitForSelector?(selector: string, options?: { timeout?: number }): Promise<unknown>;
  keyboard?: {
    press(key: string, options?: { delay?: number }): Promise<void>;
  };
  goBack?(options?: Record<string, unknown>): Promise<unknown>;
  goForward?(options?: Record<string, unknown>): Promise<unknown>;
  emulateMedia?(params: { media?: 'screen' | 'print' | null }): Promise<void>;
  pdf?(options?: Record<string, unknown>): Promise<Buffer>;
  route?(url: string | RegExp | ((url: URL) => boolean), handler: (route: { request: () => { url: () => string; resourceType?: () => string }; fulfill: (res: { status: number; contentType?: string; body?: string }) => Promise<void>; abort: (errorCode?: string) => Promise<void>; continue: () => Promise<void> }) => Promise<void> | void): Promise<unknown>;
  unroute?(url: string | RegExp | ((url: URL) => boolean)): Promise<unknown>;
  context?(): {
    newCDPSession?(page: unknown): Promise<PlaywrightCdpSessionLike>;
    setOffline?(offline: boolean): Promise<void>;
  };
  on?(event: string, listener: (...args: any[]) => void): unknown;
  off?(event: string, listener: (...args: any[]) => void): unknown;
}

export interface UrlAuditContext {
  scope: 'url';
  url: string;
  outDir: string;
  page: PlaywrightPageLike;
  telemetry: UrlTelemetry;
  /** Opt-in live network/DNS/TLS checks (e.g. WeldDomain). Default false. */
  online?: boolean;
  /** Declarative post-login smoke flows from options/config. */
  smokeFlows?: readonly SmokeFlowDefinition[];
  /** Declarative target capabilities from prodweld.config.ts or CLI options. */
  capabilities?: TargetCapabilities;
  /** Opt-in CPU-throttled & heap/DOM budget probe (--perf-budget). Default false. */
  perfBudget?: boolean;
  /** Opt-in @media print / PDF quality verification (--check-print). Default false. */
  checkPrint?: boolean;
  /** Opt-in seeded invariant fuzzer & chaos auditor (--fuzz). Default false. */
  fuzz?: boolean;
  /** Deterministic seed for the invariant fuzzer (--fuzz-seed). */
  fuzzSeed?: string;
  /** Optional path to a Playwright storageState JSON file for authenticated probes. */
  storageStatePath?: string;
  /** Browser engine name running this route audit (default 'chromium'). */
  browserName?: BrowserEngineName;
  /** Full list of routes in the current sweep (used by multi-route leak checks). */
  allRoutes?: readonly string[];
  /** Optional same-origin-only preview bypass headers (never forwarded to third-party origins). */
  previewBypassHeaders?: readonly PreviewBypassHeader[];
  /** Shared app architecture context graph populated by ArcContext (PW-CONTEXT). */
  appContext?: AppContextGraph;
  /** Optional 2-token Tenant-A vs Tenant-B bearer/cookie tokens for BOLA/IDOR probing. */
  tenantAToken?: string;
  tenantBToken?: string;
  /** Opt-in static-guided 2-token live BOLA differential probing (--bola). */
  bola?: boolean;
  /** Evaluated CSP Level 3 / runtime mitigation profile for active URL audits. */
  runtimeMitigation?: RuntimeMitigationProfile;
  /** Shared per-audit origin-wide probe cache deduplicating site-level checks across routes & browsers. */
  originProbeCache?: Map<string, Promise<unknown>>;
  /** Strictly passive, read-only browser mode: skips dotfiles, API probing, POSTs, clicks, and fuzzing. */
  passiveOnly?: boolean;
}

export interface ProdWeldRepoAuditor {
  id: string;
  scope: 'repo';
  tier: AuditTier;
  displayName: string;
  description: string;
  bugClasses: readonly string[];
  run: (ctx: RepoAuditContext) => Promise<AuditorRunOutput> | AuditorRunOutput;
}

export interface ProdWeldUrlAuditor {
  id: string;
  scope: 'url';
  tier: AuditTier;
  displayName: string;
  description: string;
  bugClasses: readonly string[];
  run: (ctx: UrlAuditContext) => Promise<AuditorRunOutput> | AuditorRunOutput;
}

export type ProdWeldAuditor = ProdWeldRepoAuditor | ProdWeldUrlAuditor;

export interface BugClassCoverageEntry {
  bugClass: string;
  auditorId: string;
  scope: AuditScope;
  tier: AuditTier;
  status: CoverageStatus;
  findingCount: number;
}

export interface SuppressedFindingRecord {
  findingId: string;
  bugClass: string;
  severity?: FindingSeverity;
  filePath?: string;
  reason: string;
  owner: string;
  expiresAt: string;
}

export type AuditScoreCategoryKey =
  | 'security'
  | 'packagesReliability'
  | 'accessibilityMobile'
  | 'launchPerf';

export interface AuditCategorySubscore {
  key: AuditScoreCategoryKey;
  label: string;
  /** Numeric 0–100 score when the category ran (or had findings); `null` when `notRun: true`. */
  score: number | null;
  /** Letter grade when the category ran (or had findings); `null` when `notRun: true`. */
  grade: 'A' | 'B' | 'C' | 'D' | 'F' | null;
  p0Count: number;
  p1Count: number;
  p2Count: number;
  unverified?: boolean;
  /**
   * True when no auditor that owns this category executed in this run (and the category has no findings).
   * Both `score` and `grade` are `null`, and renderers must show "N/A".
   */
  notRun?: boolean;
  /** Plain-language reason shown next to an N/A category (e.g. which tier or flag would cover it). */
  notRunReason?: string;
}

export interface AuditCategorySubscores {
  security: AuditCategorySubscore;
  packagesReliability: AuditCategorySubscore;
  accessibilityMobile: AuditCategorySubscore;
  launchPerf: AuditCategorySubscore;
}

export interface AuditReportSummary {
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  p0Count: number;
  p1Count: number;
  p2Count: number;
  status: 'PASS' | 'FAIL';
  totalChecksEvaluated: number;
  auditorsRun: number;
  auditorsPassed: number;
  auditorsFailed: number;
  auditorsSkipped: number;
  auditorsErrored: number;
  categorySubscores?: AuditCategorySubscores;
  suppressedCount?: number;
  overturnedCount?: number;
  compoundChainCount?: number;
  p0ChainCount?: number;
  corroboratedRootCauseCount?: number;
  corroboratedDuplicatesMerged?: number;
  liveConfirmedChainCount?: number;
  chainZeroStatus?: 'PASS' | 'BLOCKED';
  keystoneFixCount?: number;
  unverifiedSurface?: boolean;
  scopeCoverageTier?: ScopeCoverageTier;
}

export interface AdaptiveCalibrationAuditAction {
  findingId: string;
  bugClass: string;
  severity: FindingSeverity;
  filePath?: string;
  action: 'suppressed-p2' | 'downgraded-p1-to-p2' | 'blocked-by-p0-rail';
  matchedFpId: string;
  seenCount: number;
  reason: string;
}

export interface AdaptiveCalibrationAuditTrail {
  actions: AdaptiveCalibrationAuditAction[];
  suppressedFindings: AuditFinding[];
  p0RailBlockedCount: number;
  downgradedP1Count: number;
  suppressedP2Count: number;
  loadedFpCount: number;
}

export interface BaselineEvaluationSummary {
  mode: 'check' | 'update';
  filePath: string;
  passed: boolean;
  verdict: 'PASS' | 'FAIL';
  totalFindings: number;
  baselinedCount: number;
  baselinedP1Count: number;
  baselinedP2Count: number;
  newFindingsCount: number;
  newP0Count: number;
  newP1Count: number;
  newP2Count: number;
  p0RailProtectedCount: number;
  blockingNewOrP0ChainCount: number;
  storedCount?: number;
  prunedCount?: number;
}

export interface WarmContextHandle {
  files: RepoFileEntry[];
  productionFiles: RepoFileEntry[];
  appContext: ArcContextGraphV2;
}

export interface AuditReport {
  schemaVersion: '1.0.0';
  brand: string;
  generatedAt: string;
  target: {
    label: string;
    repoPath?: string;
    url?: string;
    staticDir?: string;
  };
  tier: AuditTier;
  summary: AuditReportSummary;
  bugClassCoverage: BugClassCoverageEntry[];
  results: AuditorResult[];
  findings: AuditFinding[];
  overturnedFindings?: AuditFinding[];
  suppressedFindings?: SuppressedFindingRecord[];
  adaptiveCalibration?: AdaptiveCalibrationAuditTrail;
  baseline?: BaselineEvaluationSummary;
  compoundChains?: CompoundExploitChain[];
  featureImpacts?: FeatureImpactSummary[];
  keystoneFixes?: KeystoneFixRecommendation[];
  appContextSummary?: AppContextSummary | AppContextSummaryV2;
  arccontextV2Summary?: AppContextSummaryV2;
  runtimeMitigation?: RuntimeMitigationProfile;
  coverageGaps?: StackCoverageGap[];
  coverageWarnings?: CoverageWarning[];
  diagnosticWarnings?: SelfDiagnosticWarning[];
  telemetrySummary?: AuditTelemetrySummary;
  aiCrawlerMatrix?: AiCrawlerMatrixReport;
  edgeFingerprint?: EdgeFingerprintReport;
  surfaceProfile?: SurfaceProfile;
  scopeCoverage?: ScopeCoverageReport;
  previewProvenance?: PreviewProvenance;
  wafBlocked?: {
    blocked: true;
    vendor?: string;
    indicator: string;
    url: string;
    statusCode: number;
  };
  screenshots?: {
    desktopPath?: string;
    mobilePath?: string;
    desktopDataUri?: string;
    mobileDataUri?: string;
  };
}

export interface AuditDiffReport {
  schemaVersion: '1.0.0';
  brand: string;
  generatedAt: string;
  beforeLabel: string;
  afterLabel: string;
  scoreBefore: number;
  scoreAfter: number;
  scoreDelta: number;
  gradeBefore: AuditReportSummary['grade'];
  gradeAfter: AuditReportSummary['grade'];
  p0Before: number;
  p0After: number;
  p1Before: number;
  p1After: number;
  p2Before: number;
  p2After: number;
  resolvedFindings: AuditFinding[];
  remainingFindings: AuditFinding[];
  newRegressions: AuditFinding[];
  newCompoundChains?: CompoundExploitChain[];
  resolvedCompoundChains?: CompoundExploitChain[];
  semanticDomRegressions?: SemanticDomRegression[];
  chainsBeforeCount?: number;
  chainsAfterCount?: number;
  keystoneTargetsResolved?: string[];
  afterScopeCoverage?: ScopeCoverageReport;
  afterCompliance?: FrameworkSummaryRow[];
  afterAiCrawlerSummary?: {
    searchAllowed: number;
    searchBlocked: number;
    trainingOptOutActive: boolean;
    llmsTxtPresent: boolean;
  };
  afterEdgeLabel?: string;
  verdict: 'HARDENED' | 'IMPROVED' | 'UNCHANGED' | 'REGRESSED';
}

export interface AuditProgressFindingSummary {
  id: string;
  severity: FindingSeverity;
  title: string;
  bugClass: string;
  target?: string;
  recommendation?: string;
  isMaliciousPackage?: boolean;
}

export interface AuditProgressEvent {
  type: 'phase:start' | 'auditor:start' | 'auditor:complete' | 'route:start' | 'route:complete' | 'audit:cancelled' | 'log';
  timestamp: string;
  message: string;
  auditorId?: string;
  displayName?: string;
  status?: AuditorStatus;
  completed?: number;
  total?: number;
  route?: string;
  findingCount?: number;
  p0Count?: number;
  p1Count?: number;
  p2Count?: number;
  topFindings?: AuditProgressFindingSummary[];
}

export interface RunAuditOptions {
  label?: string;
  brand?: string;
  tier: AuditTier;
  repoPath?: string;
  url?: string;
  staticDir?: string;
  outDir?: string;
  routes?: readonly string[];
  concurrency?: number;
  /** Opt-in same-origin multi-page auto-discovery (WeldCrawl). Default false. */
  crawl?: boolean;
  /** Max pages for WeldCrawl (default 5, clamped 1..15). */
  maxPages?: number;
  online?: boolean;
  semgrep?: boolean;
  storageStatePath?: string;
  smokeFlows?: readonly SmokeFlowDefinition[];
  /** Declarative target capabilities (merged with prodweld.config.ts capabilities). */
  capabilities?: TargetCapabilities;
  /** Opt-in browser engine list (--browsers chromium,firefox,webkit). Default ['chromium']. */
  browsers?: readonly BrowserEngineName[];
  /** Opt-in CDP 4x CPU throttle & heap/DOM budget probe (--perf-budget). Default false. */
  perfBudget?: boolean;
  /** Opt-in @media print / PDF quality verification (--check-print). Default false. */
  checkPrint?: boolean;
  /** Opt-in seeded invariant fuzzer & chaos auditor (--fuzz). Default false. */
  fuzz?: boolean;
  /** Deterministic seed for the invariant fuzzer (--fuzz-seed). */
  fuzzSeed?: string;
  /** Strictly passive, read-only browser mode: disables fuzz/bola, skips active probes and DOM clicks. */
  passiveOnly?: boolean;
  /** Optional per-auditor timeout ceiling in milliseconds for URL auditors. */
  perAuditorTimeoutMs?: number;
  onlyAuditorIds?: readonly string[];
  ignoreDirs?: readonly string[];
  ignoreFiles?: readonly string[];
  /** Optional abort signal for cooperative cancellation. */
  signal?: AbortSignal;
  /** Enable cross-cutting WeldArbiter adjudication pass (default true). */
  adjudicate?: boolean;
  /** Optional progress callback for live SSE streaming. */
  onProgress?: (event: AuditProgressEvent) => void;
  /** Optional caller-owned Chromium browser instance to reuse across scans (fresh context per scan). */
  browser?: PlaywrightBrowserLike;
  /** Optional override for unit tests */
  auditors?: readonly ProdWeldAuditor[];
  /** Scope reported findings to specific changed file paths (PR-diff incremental mode). */
  changedFiles?: readonly string[];
  /** Git base ref for PR-diff incremental mode (e.g., origin/main or HEAD~1). */
  baseRef?: string;
  /** Optional max git commit depth for git-history secret scanning (--git-history-limit). 0 disables git history scanning. */
  gitHistoryLimit?: number;
  /** Skip git-history secret scanning completely (e.g. fast live-edit guard). */
  skipGitHistory?: boolean;
  /** Strictly opt-in read-only secret liveness verification (--verify-secrets). Default false. */
  verifySecrets?: boolean;
  /** Optional 2-token Tenant-A vs Tenant-B auth headers for BOLA/IDOR differential fuzzing. */
  tenantAToken?: string;
  tenantBToken?: string;
  /** Opt-in Preview-URL Static<->Live Fusion target (Vercel / CF Pages / Netlify). */
  previewUrl?: string;
  /** Optional allowlisted preview bypass header name (origin-locked via context.route). */
  previewBypassHeaderName?: string;
  /** Optional preview bypass secret value (never logged or persisted in scorecard.json). */
  previewBypassHeaderValue?: string;
  /** Optional explicit allowlisted preview bypass headers (origin-locked via context.route). */
  previewBypassHeaders?: readonly PreviewBypassHeader[];
  /** Strictly for local ephemeral HTTP tests — disabled by default to enforce SSRF loopback guard. */
  allowLoopbackPreviewForTest?: boolean;
  /** Opt-in local export of full ArcContextGraphV2 sidecar (arccontext-v2.json). Default false. */
  exportGraph?: boolean;
  /** Escalate CVE-scoped STATIC_IMPORT_REACHABLE (and unreachable KEV) chains to blocking. Default false. */
  strictCve?: boolean;
  /** Allow running untrusted target repository package scripts during verification. Default false. */
  trustTargetScripts?: boolean;
  /** Opt-in static-guided 2-token live BOLA differential probing (--bola). Default false. */
  bola?: boolean;
  /** Enable repo-local adaptive calibration from fp-inbox.json (with unbypassable P0 safety rail). Default true. */
  adaptiveCalibration?: boolean;
  /** Optional explicit exchange directory override for repo-local fp-inbox.json calibration. */
  adaptiveExchangeDir?: string;
  /** Optional pre-warmed repository context handle to avoid redundant repo walks & warmContextCache reloads. */
  warmContext?: WarmContextHandle;
}

export interface ProdWeldConfig {
  brand?: string;
  ignoreDirs?: string[];
  ignoreFiles?: string[];
  crawl?: boolean;
  maxPages?: number;
  online?: boolean;
  semgrep?: boolean;
  storageStatePath?: string;
  smokeFlows?: SmokeFlowDefinition[];
  capabilities?: TargetCapabilities;
  browsers?: BrowserEngineName[];
  perfBudget?: boolean;
  checkPrint?: boolean;
  thresholds?: {
    minScore?: number;
    maxP0?: number;
    maxP1?: number;
  };
}

export const TIER_ORDER: Record<AuditTier, number> = {
  fast: 1,
  push: 2,
  release: 3
};

export function tierIncludes(targetTier: AuditTier, auditorTier: AuditTier): boolean {
  return TIER_ORDER[auditorTier] <= TIER_ORDER[targetTier];
}

export function findingStableKey(f: AuditFinding): string {
  // Normalize volatile numeric measurements (e.g. 4120ms, 612 KB, 22×22px) to prevent false diff churn
  const normalizedTitle = f.title.replace(/\b\d+(?:\.\d+)?\s*(?:ms|kb|mb|px)\b/gi, '<N>');
  return [
    f.auditorId,
    f.bugClass,
    normalizedTitle,
    f.filePath ?? '',
    f.url ?? '',
    f.viewport ?? ''
  ].join('::');
}

// ============================================================================
// Waves G -> H -> I Additive Contracts (ArcContext v2, Fusion v4, Invariants)
// ============================================================================

export type AuthGuardVerdict =
  | 'VERIFIED_BLOCKING'
  | 'MIDDLEWARE_INHERITED'
  | 'FAIL_OPEN_CATCH'
  | 'METHOD_PARTIAL'
  | 'UNVERIFIED_SESSION_READ'
  | 'CLIENT_TRUSTED_JWT_DECODE'
  | 'IMPORTED_UNCALLED_OR_DEAD'
  | 'SECURITY_THEATER_STUB'
  | 'UNKNOWN_CUSTOM_GUARD';

export type AliasSourceKind =
  | 'tsconfig-paths'
  | 'tsconfig-baseUrl'
  | 'jsconfig-paths'
  | 'package-imports'
  | 'workspace-package'
  | 'sveltekit-lib'
  | 'vite-alias';

export type ImportResolutionStatus =
  | 'RESOLVED_LOCAL'
  | 'RESOLVED_BARREL'
  | 'RESOLVED_PACKAGE'
  | 'RESOLVED_SUBPATH'
  | 'DYNAMIC_UNKNOWN'
  | 'UNRESOLVED';

export type RouteKind =
  | 'http'
  | 'server-action'
  | 'trpc'
  | 'graphql'
  | 'fastapi'
  | 'sveltekit-action'
  | 'astro-api';

export type MiddlewareFramework =
  | 'nextjs-middleware'
  | 'nextjs-proxy'
  | 'cloudflare-pages'
  | 'express'
  | 'hono'
  | 'fastify'
  | 'fastapi'
  | 'sveltekit'
  | 'astro';

export type MatcherParseStatus = 'PARSED_EXACT' | 'PARSED_PREFIX' | 'UNPARSEABLE_UNKNOWN';

export type SymbolReachabilityVerdict =
  | 'REACHABLE_SYMBOL_CONFIRMED'
  | 'PACKAGE_ONLY_UNKNOWN_SYMBOL'
  | 'UNREACHABLE_SYMBOL_PROVEN';

export type DbDialect = 'postgres' | 'supabase' | 'sqlite-d1' | 'mysql' | 'unknown';
export type RlsOp = 'SELECT' | 'INSERT' | 'UPDATE' | 'DELETE' | 'ALL';

export type SanitizerTag =
  | 'html'
  | 'sql'
  | 'sql-numeric'
  | 'path'
  | 'url'
  | 'redirect'
  | 'cmd'
  | 'schema-strict'
  | 'tenant-scope'
  | 'human-approval';

export type TaintSourceKind =
  | 'http-param'
  | 'http-body'
  | 'http-header'
  | 'form-data'
  | 'trpc-input'
  | 'graphql-arg'
  | 'server-action-arg'
  | 'agent-web-fetch'
  | 'agent-rag-chunk'
  | 'agent-webhook-text'
  | 'agent-email-ticket'
  | 'agent-db-user-text';

export type TaintSinkKind =
  | 'sql'
  | 'ssrf'
  | 'redirect'
  | 'cmd'
  | 'path'
  | 'html-xss'
  | 'orm-write'
  | 'response-json'
  | 'rsc-prop'
  | 'llm-prompt'
  | 'mcp-db-write'
  | 'mcp-payment'
  | 'mcp-shell'
  | 'mcp-fs-write'
  | 'mcp-outbound-exfil'
  | 'mcp-secret-read';

export interface AliasRule {
  pattern: string;
  targets: string[];
  sourceKind: AliasSourceKind;
  configFile: string;
  scopeDir: string;
}

export interface SymbolBindingEdge {
  fromFile: string;
  importedName: string;
  localName: string;
  specifier: string;
  targetFile?: string;
  targetPackage?: string;
  targetSubpath?: string;
  resolution: ImportResolutionStatus;
  barrelHops: number;
  isCalled: boolean;
  calledMembers?: string[];
  callLines?: number[];
}

export interface MiddlewareMountSpec {
  id: string;
  framework: MiddlewareFramework;
  filePath: string;
  mountLine: number;
  basePrefix: string;
  includePatterns: string[];
  excludePatterns: string[];
  matcherStatus: MatcherParseStatus;
  guardVerdict: AuthGuardVerdict;
  guardNames: string[];
  callsNextBeforeAuth?: boolean;
}

export interface SecurityTheaterStubEntry {
  filePath: string;
  fnName: string;
  line: number;
  claimedRole: 'auth-guard' | 'webhook-verifier' | 'sanitizer' | 'origin-validator' | 'ownership-check';
  stubKind:
    | 'noop-return-allow'
    | 'fail-open-catch'
    | 'dead-branch-bypass'
    | 'identity-sanitizer'
    | 'non-timing-safe-hmac'
    | 'todo-unimplemented';
  evidence: string;
}

export interface AppContextRouteV2 extends AppContextRoute {
  routeKey: string;
  routeKind?: RouteKind;
  exportName?: string;
  paramNames?: string[];
  startLine?: number;
  endLine?: number;
  isMutation?: boolean;
  isPublicAllowlisted?: boolean;
  authVerdict: AuthGuardVerdict;
  authGuardValid: boolean;
  inheritedMiddlewareIds: string[];
  bypassedMiddlewareIds: string[];
  bypassReason?: 'MATCHER_EXCLUDED' | 'MISSING_WILDCARD' | 'MOUNTED_AFTER_ROUTE' | 'EARLY_NEXT_CALL';
  inputSchemaKind?:
    | 'zod-strict'
    | 'zod-passthrough'
    | 'zod-any'
    | 'pydantic-strict'
    | 'pydantic-extra'
    | 'none'
    | 'unknown';
  isInlineUseServer?: boolean;
  capturedClosureVars?: Array<{
    name: string;
    originKind: 'env-secret' | 'db-row' | 'auth-obj' | 'scalar' | 'unknown';
    line: number;
  }>;
  tablesTouched?: string[];
}

export interface MatcherBypassFindingHint {
  middlewareId: string;
  middlewareFile: string;
  routeKey: string;
  routeMethod: string;
  routePath: string;
  routeFile: string;
  routeLine: number;
  reason: NonNullable<AppContextRouteV2['bypassReason']>;
  evidence: string;
}

export interface DbColumnSchema {
  name: string;
  normalizedType: string;
  isPrimaryKey: boolean;
  isTenantKey: boolean;
  isPrivileged: boolean;
  isPii: boolean;
  isSecret: boolean;
}

export interface RlsPolicySummary {
  name: string;
  op: RlsOp;
  filePath: string;
  line: number;
  usingExpr: string;
  withCheckExpr?: string;
  isPermissiveTrue: boolean;
  referencesAuthUid: boolean;
  targetsPublicOrAnon: boolean;
  /** True when the policy applies to client-callable roles (`public`, `anon`, or `authenticated`), false for `service_role`-only policies. */
  targetsClientRole?: boolean;
  /** Parsed PostgreSQL `TO <roles>` list (empty means default `PUBLIC`). */
  roles?: string[];
  /** True when the policy was declared `AS RESTRICTIVE` (restricts access rather than granting it). */
  isRestrictive?: boolean;
  /** True when the unscrubbed SQL policy predicate explicitly gates writes to admin/owner/service_role. */
  isAdminGated?: boolean;
}

export interface DbTableSchema {
  name: string;
  schemaName: string;
  schemaSource: 'prisma' | 'drizzle' | 'sql-migration';
  filePath: string;
  line: number;
  columns: DbColumnSchema[];
  rlsEnabled: boolean;
  rlsExplicitlyDisabled?: boolean;
  rlsPolicies: RlsPolicySummary[];
  supabaseClientRefs: string[];
  ormClientRefs: string[];
}

export interface DbSchemaGraph {
  dialect: DbDialect;
  tables: Record<string, DbTableSchema>;
  securityDefinerFunctions: Array<{
    name: string;
    filePath: string;
    line: number;
    hasSafeSearchPath: boolean;
    checksAuthUid: boolean;
  }>;
  viewsWithoutSecurityInvoker: Array<{ name: string; filePath: string; line: number }>;
  droppedTables?: string[];
  migrationCount: number;
}

export interface FileTaintSummary {
  filePath: string;
  functions: Array<{
    fnName: string;
    isDefaultExport?: boolean;
    line: number;
    paramsTaintedToReturn: number[];
    sourcesRead: Array<{ sourceKind: TaintSourceKind; varName: string; line: number }>;
    directSinks: Array<{
      sinkKind: TaintSinkKind;
      argIdx: number;
      callee: string;
      line: number;
      sourceExpr: string;
      barriers: SanitizerTag[];
    }>;
    callsToLocalOrImported: Array<{
      calleeFile?: string;
      calleeFn: string;
      argParamOrigins: Array<{
        argIdx: number;
        origin: 'source' | 'param';
        sourceKind?: TaintSourceKind;
        paramIdx?: number;
        barriers: SanitizerTag[];
      }>;
    }>;
    paramsToSink: Array<{
      paramIdx: number;
      sinkKind: TaintSinkKind;
      argIdx: number;
      callee: string;
      line: number;
      barriers: SanitizerTag[];
    }>;
    verifiedSanitizerTags: SanitizerTag[];
  }>;
}

export interface RscBoundaryGraph {
  useClientFiles: string[];
  useServerFiles: string[];
  serverToClientPropEdges: Array<{
    serverFile: string;
    clientFile: string;
    propName: string;
    line: number;
    tableHint?: string;
    isUnprojectedOrmRow: boolean;
  }>;
  inlineServerActionCount: number;
}

export interface AgenticCapabilityGraph {
  untrustedInputs: Array<{ filePath: string; fnName: string; line: number; sourceKind: TaintSourceKind }>;
  llmCalls: Array<{ filePath: string; fnName: string; line: number; provider: string; acceptsTaintedPrompt: boolean }>;
  mcpTools: Array<{
    filePath: string;
    toolName: string;
    line: number;
    readOnlyHint: boolean;
    schemaKind: 'strict-bounded' | 'permissive-unbounded' | 'missing';
    sideEffectSinks: TaintSinkKind[];
    usesServerBoundTenantId: boolean;
    usesLlmSuppliedTenantId: boolean;
    hasApprovalGate: boolean;
  }>;
}

/**
 * Scan-time ephemeral hints ONLY — MUST NEVER be persisted to AuditReport,
 * arccontext-v2.json, D1/R2, or audit-exchange/v1!
 */
export interface EphemeralScanHints {
  manifestPaths: string[];
  staticSecretFingerprints: Array<{
    findingId: string;
    hmacSha256Prefix16: string;
    redactedHint: string;
  }>;
  staticSensitiveColumns: string[];
}

export interface ArcContextGraphV2 extends AppContextGraph {
  schemaVersion: '2.0.0';
  routes: AppContextRouteV2[];
  aliasRules: AliasRule[];
  symbolEdges: SymbolBindingEdge[];
  barrelExports: Record<string, Record<string, { targetFile: string; exportedName: string }>>;
  middlewareMounts: MiddlewareMountSpec[];
  matcherBypassHints: MatcherBypassFindingHint[];
  securityTheaterStubs: SecurityTheaterStubEntry[];
  multiHopSanitizers: Record<string, string[]>;
  envBindings: Record<string, string[]>;
  dbSchema?: DbSchemaGraph;
  dbTableRefs: Record<string, string[]>;
  taintSummaries?: Record<string, FileTaintSummary>;
  rscBoundaries?: RscBoundaryGraph;
  agenticSurface?: AgenticCapabilityGraph;
  externalOrMcpRefs: Record<string, string[]>;
  pythonFastApiDetected: boolean;
  unverifiedLanguages?: string[];
  truncationFlags?: {
    aliasCyclesBroken: number;
    barrelDepthCapped: number;
    unparseableMatchers: number;
    hubFanInCapped: number;
    symbolEdgesCapped: number;
  };
}

export interface AppContextSummaryV2 extends AppContextSummary {
  schemaVersion: '2.0.0';
  aliasRuleCount: number;
  middlewareCount: number;
  matcherBypassCount: number;
  securityTheaterStubCount: number;
  schemaTableCount: number;
  rlsGapTableCount: number;
  rscClosureLeakCount: number;
  mcpToolCount: number;
  toxicAgenticChainCount: number;
  authVerdictCounts: Partial<Record<AuthGuardVerdict, number>>;
  symbolProofCounts: Partial<Record<SymbolReachabilityVerdict, number>>;
  graphStats?: SecurityGraphV4Stats;
}

export type SecurityNodeKind =
  | 'EntrySurface'
  | 'Middleware'
  | 'RouteOrAction'
  | 'Symbol'
  | 'SecretOrEnv'
  | 'DbTable'
  | 'ExternalOrMcpTool'
  | 'ImpactSink';

export type SecurityEdgeKind =
  | 'PROTECTED_BY'
  | 'BYPASSES_MATCHER'
  | 'ROUTES_TO'
  | 'IMPORTS_SYMBOL'
  | 'REEXPORTS_SYMBOL'
  | 'CALLS_SYMBOL'
  | 'USES_ENV_SECRET'
  | 'QUERIES_TABLE'
  | 'INVOKES_TOOL'
  | 'REACHES_SINK'
  | 'FAIL_OPEN_PASSES_THROUGH';

export interface SecurityGraphNode {
  id: string;
  kind: SecurityNodeKind;
  label: string;
  filePath?: string;
  line?: number;
  symbolName?: string;
  severity?: 'P0' | 'P1' | 'P2';
  guardVerdict?: AuthGuardVerdict;
  findingIds: string[];
  auditorIds: string[];
  blastRadius: number;
  fixEffort: 1.0 | 1.5 | 2.5 | 4.0;
  weldPatchCodemodIds: string[];
}

export interface SecurityGraphEdge {
  id: string;
  from: string;
  to: string;
  kind: SecurityEdgeKind;
  hopWeight: number;
  symbolName?: string;
  bypassed?: boolean;
  evidence?: string;
}

export interface OsvSymbolHint {
  advisoryId: string;
  packageName: string;
  ecosystem: 'npm' | 'PyPI';
  vulnerableSymbols?: string[];
  vulnerableSubpaths?: string[];
  source: 'curated-seed' | 'osv-ecosystem-specific';
}

export interface SymbolReachabilityProof {
  advisoryId: string;
  packageName: string;
  verdict: SymbolReachabilityVerdict;
  matchedSymbols: string[];
  matchedSubpaths: string[];
  safeSymbolsObserved: string[];
  entryRoutes: string[];
  hopFiles: string[];
  hops: number;
  rationale: string;
}

export interface SynthesizedAttackPathV4 {
  nodeIds: string[];
  edgeIds: string[];
  depth: number;
  structuralSignature: string;
  defeatedGuardVerdict?: AuthGuardVerdict;
  symbolProof?: SymbolReachabilityProof;
}

export interface SecurityGraphV4Stats {
  totalNodes: number;
  totalEdges: number;
  vulnSubgraphNodes: number;
  vulnSubgraphEdges: number;
  dfsStatesVisited: number;
  flowAugmentsRun: number;
  solverMode: 'dominator-min-cut' | 'dominator-greedy' | 'greedy-budget-fallback';
  truncated: boolean;
  truncationReason?: string;
  elapsedMs: number;
}

export interface RuntimeMitigationProfile {
  csp3EffectiveForXss: boolean;
  nonceRotatedPerRequest: boolean | null;
  staticNonceReused: boolean;
  hasStrictDynamic: boolean;
  hasUnsafeEval: boolean;
  hasBaseUriAndObjectSrcNone: boolean;
  cookiesHardened: boolean;
  wafBotGateHit: boolean;
}

export interface CompoundExploitChainV4 extends CompoundExploitChain {
  verificationBasis?: ChainVerificationBasis;
  hasMaliciousPackage?: boolean;
  hasCisaKev?: boolean;
  graphPath?: SynthesizedAttackPathV4;
  symbolReachability?: SymbolReachabilityProof;
  runtimeMitigation?: RuntimeMitigationProfile;
  cuttableNodeIds?: string[];
}

export interface KeystoneScoringBasis {
  chainsBrokenWeighted: number;
  blastRadius: number;
  fixEffort: number;
  weldPatchMultiplier: number;
  cutRole: 'EXACT_DOMINATOR' | 'MIN_CUT_MEMBER' | 'DIRECT_FINDING_HOST';
  formula: string;
}

export interface KeystoneFixRecommendationV2 extends KeystoneFixRecommendation {
  nodeId: string;
  nodeKind: SecurityNodeKind;
  isUpstreamChokepoint: boolean;
  weldPatchVerifiable: boolean;
  codemodOrRecipeIds: string[];
  scoringBasis: KeystoneScoringBasis;
  minCutGroupId?: string;
  /** Fallback file/URL targets resolved from the graph node & covered findings for graph-free What-If simulation. */
  targetFiles?: string[];
}

export interface CounterfactualFixDiff {
  simulationKind: 'STATIC_COUNTERFACTUAL' | 'WELDPATCH_EXPECTED';
  appliedTargets: string[];
  appliedRecipeIds: string[];
  chainsBefore: number;
  chainsAfter: number;
  collapsedChainIds: string[];
  partiallySeveredChains: Array<{
    chainId: string;
    chainTitle: string;
    megaAuditorName: string;
    status: 'COLLAPSED' | 'PARTIALLY_SEVERED' | 'SURVIVING';
    pathsBefore: number;
    pathsAfter: number;
    residualEdgeIds: string[];
    blockingReason?: string;
  }>;
  survivingChainIds: string[];
  residualEdgeIds: string[];
  scoreBefore: number;
  scoreAfter: number;
  projectedChainZeroStatus: 'PASS' | 'BLOCKED';
  confidenceNote: string;
  stats: Pick<SecurityGraphV4Stats, 'dfsStatesVisited' | 'truncated' | 'elapsedMs'>;
}

export const INVARIANTS_SCHEMA_VERSION = 'invariants/v1' as const;
export type InvariantEnforcement = 'proposed' | 'warn' | 'enforce';

export type InvariantRule =
  | {
      kind: 'route-requires-guard';
      id: string;
      description: string;
      routePrefix: string;
      methods?: readonly ('GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE')[];
      requiredGuardsAnyOf: readonly string[];
      allowPublicPaths?: readonly string[];
    }
  | {
      kind: 'sql-tables-require-rls';
      id: string;
      description: string;
      schemaAllowlist: readonly string[];
      excludeTables?: readonly string[];
      dialect: 'postgres-supabase';
    }
  | {
      kind: 'forbidden-import-edge';
      id: string;
      description: string;
      fromGlob: string;
      toPatterns: readonly string[];
      ignoreTypeOnly: true;
    }
  | {
      kind: 'max-compound-chains';
      id: string;
      description: string;
      maxBlockingChains: number;
      maxByMegaAuditor?: Readonly<Record<string, number>>;
      excludeCorroborated: true;
    }
  | {
      kind: 'no-unscoped-orm-mutation';
      id: string;
      description: string;
      orms: readonly ('prisma' | 'drizzle' | 'supabase')[];
      requireTenantOrOwnerPredicate: boolean;
      requireExplicitSelectOnTables?: readonly string[];
    }
  | {
      kind: 'webhook-requires-raw-body-and-idempotency';
      id: string;
      description: string;
      routePattern: string;
      providers: readonly ('stripe' | 'github' | 'custom-hmac')[];
    }
  | {
      kind: 'no-new-suppression-for-severity';
      id: string;
      description: string;
      blockedSeverities: readonly ('P0')[];
      maxActiveSuppressions?: number;
    };

export interface ProdWeldInvariantsFile {
  schemaVersion: typeof INVARIANTS_SCHEMA_VERSION;
  contractDigest: string;
  updatedAt: string;
  invariants: ReadonlyArray<{
    rule: InvariantRule;
    severity: 'P0' | 'P1' | 'P2';
    enforcement: InvariantEnforcement;
    source: 'arc-context-inferred' | 'manual';
    inferredEvidence?: {
      observedCount: number;
      totalCount: number;
      confidence: number;
      sampleFiles: readonly string[];
    };
  }>;
  exceptions: ReadonlyArray<{
    invariantId: string;
    target: string;
    reason: string;
    owner: string;
    expiresAt: string;
  }>;
}
