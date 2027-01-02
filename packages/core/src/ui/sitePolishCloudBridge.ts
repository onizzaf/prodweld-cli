/**
 * Shared OpSec-scrubbed Site Polish <-> Cloud Companion Bridge contract,
 * deterministic command planner, and approval-first fix prompt builder.
 * ZERO `node:*` imports — safe across Node.js PC Bridge, Cloudflare Pages Functions, and Vite browser bundles.
 *
 * Strictly isolated from Evo Lab, GENEALOGY.json, WILD_TARGET_ROSTER.json, and audit-exchange/.
 */
import { sha256Utf8Hex } from './approvalsActions.js';
import { scrubEvoLabText } from './evoLabCloudBridge.js';

export const SITE_POLISH_SITE_KEY = 'elementarymath' as const;
export const SITE_POLISH_TARGET_SITE = 'https://elementarymath.org' as const;
export const SITE_POLISH_GITHUB_REPO = '5th-grade-math-studio/5th-grade-math-studio.github.io' as const;
export const SITE_POLISH_GITHUB_WORKFLOW = 'scheduled-site-audit.yml' as const;
export const SITE_POLISH_GITHUB_REF = 'main' as const;
export const SITE_POLISH_GITHUB_ACTIONS_URL =
  'https://github.com/5th-grade-math-studio/5th-grade-math-studio.github.io/actions/workflows/scheduled-site-audit.yml' as const;
export const SITE_POLISH_QUICK_WORKFLOW = 'site-polish-quick.yml' as const;
export const SITE_POLISH_QUICK_WORKFLOW_URL =
  'https://github.com/5th-grade-math-studio/5th-grade-math-studio.github.io/actions/workflows/site-polish-quick.yml' as const;

export const SITE_POLISH_INBOX_SCHEMA = 'elementary-math-polish-inbox/v1' as const;
export const SITE_POLISH_CLOUD_SNAPSHOT_SCHEMA = 'prodweld-site-polish-cloud/v1' as const;

export const SITE_POLISH_FINDING_ID_RE = /^(?:pol|evo)-[0-9a-f]{6,32}$/i;

export type SitePolishSeverity = 'P0' | 'P1' | 'P2';
export type SitePolishCategory =
  | 'live-canary'
  | 'functional'
  | 'security-bridge'
  | 'visual-layout'
  | 'bilingual-wording';
export type SitePolishMode = 'quick' | 'deep';
export type SitePolishStageOutcome = 'PASS' | 'WARN' | 'FAIL' | 'SKIPPED';
export type SitePolishFindingStatus = 'active' | 'dismissed' | 'snoozed';

export type SitePolishActionKind =
  | 'polish_quick'
  | 'polish_deep'
  | 'polish_dismiss'
  | 'polish_snooze';

export const SITE_POLISH_ACTION_KINDS: readonly SitePolishActionKind[] = [
  'polish_quick',
  'polish_deep',
  'polish_dismiss',
  'polish_snooze'
] as const;

const SITE_POLISH_ACTION_SET = new Set<string>(SITE_POLISH_ACTION_KINDS);

const VALID_SEVERITIES = new Set<SitePolishSeverity>(['P0', 'P1', 'P2']);
const VALID_CATEGORIES = new Set<SitePolishCategory>([
  'live-canary',
  'functional',
  'security-bridge',
  'visual-layout',
  'bilingual-wording'
]);
const VALID_STAGE_OUTCOMES = new Set<SitePolishStageOutcome>(['PASS', 'WARN', 'FAIL', 'SKIPPED']);
const VALID_FINDING_STATUSES = new Set<SitePolishFindingStatus>(['active', 'dismissed', 'snoozed']);
const SAFE_SHOT_FILENAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,119}\.png$/i;

const MAX_CLOUD_FINDINGS = 200;
const MAX_CLOUD_STAGES = 16;
const MAX_CLOUD_SHOTS = 24;
const MAX_JOB_PROGRESS_LINES = 25;

export const SITE_POLISH_CATEGORY_LABELS: Record<SitePolishCategory, string> = {
  'live-canary': 'Live Canary',
  functional: 'Functional & Math',
  'security-bridge': 'Security & Bridge',
  'visual-layout': 'Visual & Mobile',
  'bilingual-wording': 'EN/ES Wording'
};

export interface SitePolishRubricScores {
  firstReadClarity: number | null;
  warmthNaturalVoice: number | null;
  hintEmpathy: number | null;
  promptVisualHarmony: number | null;
}

export interface SitePolishFinding {
  id: string;
  severity: SitePolishSeverity;
  category: SitePolishCategory;
  ruleId: string;
  title: string;
  target: string;
  source: string;
  evidence: string;
  suggestedFix: string;
  sourcePath?: string;
  screenshotFile?: string;
  language?: 'en' | 'es';
  beforeText?: string;
  afterText?: string;
  rubricScores?: SitePolishRubricScores;
  status: SitePolishFindingStatus;
  statusNote?: string;
  snoozedUntil?: string;
  detectedBy: string[];
}

export interface SitePolishStageStatus {
  id: string;
  label: string;
  status: SitePolishStageOutcome;
  durationMs: number;
  summary: string;
}

export interface SitePolishShotMeta {
  id: string;
  label: string;
  route: string;
  language: 'en' | 'es';
  viewportLabel: string;
  fileName: string;
  width: number;
  height: number;
  ok: boolean;
  domIssues: string[];
  visionIssuesCount?: number;
}

export interface SitePolishCounts {
  total: number;
  active: number;
  dismissed: number;
  snoozed: number;
  activeP0: number;
  activeP1: number;
  activeP2: number;
  byCategory: Record<SitePolishCategory, number>;
}

export interface SitePolishInboxReport {
  schemaVersion: typeof SITE_POLISH_INBOX_SCHEMA;
  generatedAt: string;
  mode: SitePolishMode;
  targetSite: string;
  models: {
    visionModel: string | null;
    proseModel: string | null;
  };
  stages: SitePolishStageStatus[];
  counts: SitePolishCounts;
  shots: SitePolishShotMeta[];
  findings: SitePolishFinding[];
}

export type SitePolishJobStatus = 'IDLE' | 'QUEUED' | 'RUNNING' | 'COMPLETED' | 'FAILED' | 'CANCELLED';

export interface SitePolishJobState {
  jobId: string | null;
  status: SitePolishJobStatus;
  mode: SitePolishMode;
  triggeredBy: 'desktop' | 'cloud-bridge';
  commandId?: string | null;
  currentStageLabel: string | null;
  startedAt: string | null;
  updatedAt: string | null;
  completedAt: string | null;
  exitCode: number | null;
  error: string | null;
  progressLines: string[];
}

export interface SitePolishCloudSnapshot {
  schemaVersion: typeof SITE_POLISH_CLOUD_SNAPSHOT_SCHEMA;
  siteKey: typeof SITE_POLISH_SITE_KEY;
  syncedAtUtc: string;
  repoAvailable: boolean;
  report: SitePolishInboxReport | null;
  activeJob: SitePolishJobState | null;
}

export interface SitePolishRunRecord {
  runId: string;
  siteKey: string;
  source: 'pc-quick' | 'pc-deep' | 'github-cloud-check' | 'pc-state-sync';
  mode: 'quick' | 'deep' | 'cloud-check';
  status: 'QUEUED' | 'RUNNING' | 'COMPLETED' | 'FAILED' | 'DISPATCHED';
  generatedAt: string | null;
  activeCount: number;
  p0Count: number;
  p1Count: number;
  p2Count: number;
  dismissedCount: number;
  snoozedCount: number;
  shotsCount: number;
  workflowRunUrl: string | null;
  errorMessage: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface SitePolishPendingBridgeCommand {
  commandId: string;
  actionKind: SitePolishActionKind;
  siteKey: typeof SITE_POLISH_SITE_KEY;
  displayLabel: string;
  findingId?: string;
  days?: number;
  createdAt?: string;
}

export interface SitePolishCommandPlan {
  siteKey: typeof SITE_POLISH_SITE_KEY;
  actionKind: SitePolishActionKind;
  displayLabel: string;
  riskTier: 'LOCAL ONLY';
  willRunSteps: string[];
  willNotDo: string[];
  planDigest: string;
  findingId?: string;
  days?: number;
  reason?: string;
}

export interface SitePolishBridgeCommand {
  commandId: string;
  commandDomain: 'site_polish';
  siteKey: typeof SITE_POLISH_SITE_KEY;
  actionKind: SitePolishActionKind;
  planDigest: string;
  displayLabel: string;
  findingId?: string;
  days?: number;
  reason?: string;
  actorEmail?: string;
  createdAt?: string;
}

export interface SitePolishCloudCheckConfig {
  configured: boolean;
  ownerAllowed: boolean;
  repo: string;
  workflow: string;
  actionsUrl: string;
  hint?: string;
}

export interface SitePolishLiveCloudCheckJob {
  id: string;
  label: string;
  status: 'done' | 'active' | 'failed' | 'pending';
}

export interface SitePolishLiveCloudCheckRun {
  id: number;
  runNumber: number | null;
  status: string;
  conclusion: string | null;
  updatedAt: string | null;
  url: string;
}

export interface SitePolishLiveCloudCheck {
  running: boolean;
  runNumber: number | null;
  status: string;
  conclusion: string | null;
  url: string | null;
  updatedAt: string | null;
  jobsCompleted: number;
  jobsTotal: number;
  jobs: SitePolishLiveCloudCheckJob[];
  recentRuns: SitePolishLiveCloudCheckRun[];
}

export interface SitePolishOverviewResponse {
  siteKey: typeof SITE_POLISH_SITE_KEY;
  targetSite: string;
  githubRepo: string;
  workflowFile: string;
  actionsUrl: string;
  cloudMode: boolean;
  repoAvailable: boolean;
  localScreenshotsAvailable: boolean;
  bridgeOnline?: boolean;
  bridgeLastSeenAt?: string | null;
  bridgeStatusLabel?: string;
  syncedAtUtc?: string | null;
  report: SitePolishInboxReport | null;
  activeJob: SitePolishJobState | null;
  recentRuns: SitePolishRunRecord[];
  pendingCommands: SitePolishPendingBridgeCommand[];
  cloudCheckConfig: SitePolishCloudCheckConfig;
  liveCloudCheck?: SitePolishLiveCloudCheck | null;
  message?: string;
}

export function sitePolishSnapshotR2Key(
  tenantId: string,
  siteKey: string = SITE_POLISH_SITE_KEY
): string {
  const safeSite = /^[a-z0-9][a-z0-9_-]{0,48}$/.test(siteKey) ? siteKey : SITE_POLISH_SITE_KEY;
  return `tenants/${tenantId}/site-polish/${safeSite}/latest.json`;
}

export function isSitePolishActionKind(value: unknown): value is SitePolishActionKind {
  return typeof value === 'string' && SITE_POLISH_ACTION_SET.has(value);
}

export function isValidSitePolishFindingId(value: unknown): value is string {
  return typeof value === 'string' && SITE_POLISH_FINDING_ID_RE.test(value.trim());
}

export function clampSnoozeDays(raw: unknown, fallback = 7): number {
  const n = typeof raw === 'number' ? raw : Number(raw);
  if (!Number.isFinite(n) || n < 1) return fallback;
  return Math.max(1, Math.min(90, Math.floor(n)));
}

export function sanitizeSitePolishReason(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const cleaned = scrubEvoLabText(raw, 180);
  return cleaned ?? undefined;
}

function isPlainObj(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function toNonNegInt(value: unknown, fallback = 0): number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0
    ? Math.floor(value)
    : fallback;
}

function toIsoOrNull(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const t = value.trim();
  if (!t || t.length > 48) return null;
  const parsed = Date.parse(t);
  return Number.isFinite(parsed) ? new Date(parsed).toISOString() : null;
}

function sanitizeRelativeSourcePath(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim().replaceAll('\\', '/');
  if (!trimmed || trimmed.length > 180) return undefined;
  if (/^[A-Za-z]:\//.test(trimmed) || trimmed.startsWith('/') || trimmed.includes('..')) {
    return undefined;
  }
  return scrubEvoLabText(trimmed, 180) ?? undefined;
}

function sanitizeShotFileName(raw: unknown): string | undefined {
  if (typeof raw !== 'string') return undefined;
  const trimmed = raw.trim();
  return SAFE_SHOT_FILENAME_RE.test(trimmed) ? trimmed : undefined;
}

function toNullableScore(value: unknown): number | null {
  if (typeof value !== 'number' || !Number.isFinite(value)) return null;
  return Math.max(0, Math.min(5, Math.round(value * 10) / 10));
}

export function computeSitePolishCounts(findings: readonly SitePolishFinding[]): SitePolishCounts {
  const byCategory: Record<SitePolishCategory, number> = {
    'live-canary': 0,
    functional: 0,
    'security-bridge': 0,
    'visual-layout': 0,
    'bilingual-wording': 0
  };
  let active = 0;
  let dismissed = 0;
  let snoozed = 0;
  let activeP0 = 0;
  let activeP1 = 0;
  let activeP2 = 0;

  for (const f of findings) {
    if (f.status === 'active') {
      active += 1;
      byCategory[f.category] += 1;
      if (f.severity === 'P0') activeP0 += 1;
      else if (f.severity === 'P1') activeP1 += 1;
      else activeP2 += 1;
    } else if (f.status === 'dismissed') {
      dismissed += 1;
    } else {
      snoozed += 1;
    }
  }

  return {
    total: findings.length,
    active,
    dismissed,
    snoozed,
    activeP0,
    activeP1,
    activeP2,
    byCategory
  };
}

function sanitizeFinding(raw: unknown): SitePolishFinding | null {
  if (!isPlainObj(raw)) return null;
  const id = typeof raw.id === 'string' ? raw.id.trim() : '';
  if (!SITE_POLISH_FINDING_ID_RE.test(id)) return null;

  const severity: SitePolishSeverity = VALID_SEVERITIES.has(raw.severity as SitePolishSeverity)
    ? (raw.severity as SitePolishSeverity)
    : 'P2';
  const category: SitePolishCategory = VALID_CATEGORIES.has(raw.category as SitePolishCategory)
    ? (raw.category as SitePolishCategory)
    : 'functional';
  const status: SitePolishFindingStatus = VALID_FINDING_STATUSES.has(
    raw.status as SitePolishFindingStatus
  )
    ? (raw.status as SitePolishFindingStatus)
    : 'active';

  const ruleId = scrubEvoLabText(raw.ruleId, 120) ?? 'polish-finding';
  const title = scrubEvoLabText(raw.title, 180) ?? ruleId;
  const target = scrubEvoLabText(raw.target, 160) ?? 'elementarymath.org';
  const source = scrubEvoLabText(raw.source, 80) ?? 'polish-scan';
  const evidence = scrubEvoLabText(raw.evidence, 600) ?? title;
  const suggestedFix =
    scrubEvoLabText(raw.suggestedFix, 420) ??
    'Review this item and apply a targeted fix in 5th-Grade-Math-Studio.';

  const sourcePath = sanitizeRelativeSourcePath(raw.sourcePath);
  const screenshotFile = sanitizeShotFileName(raw.screenshotFile);
  const language = raw.language === 'es' ? 'es' : raw.language === 'en' ? 'en' : undefined;
  const beforeText = scrubEvoLabText(raw.beforeText, 360) ?? undefined;
  const afterText = scrubEvoLabText(raw.afterText, 360) ?? undefined;
  const statusNote = scrubEvoLabText(raw.statusNote, 180) ?? undefined;
  const snoozedUntil = toIsoOrNull(raw.snoozedUntil) ?? undefined;

  let rubricScores: SitePolishRubricScores | undefined;
  if (isPlainObj(raw.rubricScores)) {
    rubricScores = {
      firstReadClarity: toNullableScore(raw.rubricScores.firstReadClarity),
      warmthNaturalVoice: toNullableScore(raw.rubricScores.warmthNaturalVoice),
      hintEmpathy: toNullableScore(raw.rubricScores.hintEmpathy),
      promptVisualHarmony: toNullableScore(raw.rubricScores.promptVisualHarmony)
    };
  }

  const detectedBy = Array.isArray(raw.detectedBy)
    ? raw.detectedBy
        .slice(0, 6)
        .map((d) => scrubEvoLabText(d, 64))
        .filter((d): d is string => d !== null)
    : [source];

  return {
    id,
    severity,
    category,
    ruleId,
    title,
    target,
    source,
    evidence,
    suggestedFix,
    ...(sourcePath ? { sourcePath } : {}),
    ...(screenshotFile ? { screenshotFile } : {}),
    ...(language ? { language } : {}),
    ...(beforeText ? { beforeText } : {}),
    ...(afterText ? { afterText } : {}),
    ...(rubricScores ? { rubricScores } : {}),
    status,
    ...(statusNote ? { statusNote } : {}),
    ...(snoozedUntil ? { snoozedUntil } : {}),
    detectedBy: detectedBy.length > 0 ? detectedBy : [source]
  };
}

function sanitizeStage(raw: unknown): SitePolishStageStatus | null {
  if (!isPlainObj(raw)) return null;
  const id = scrubEvoLabText(raw.id, 64);
  const label = scrubEvoLabText(raw.label, 120);
  if (!id || !label) return null;
  const status: SitePolishStageOutcome = VALID_STAGE_OUTCOMES.has(raw.status as SitePolishStageOutcome)
    ? (raw.status as SitePolishStageOutcome)
    : 'WARN';
  return {
    id,
    label,
    status,
    durationMs: toNonNegInt(raw.durationMs, 0),
    summary: scrubEvoLabText(raw.summary, 240) ?? ''
  };
}

function sanitizeShotMeta(raw: unknown): SitePolishShotMeta | null {
  if (!isPlainObj(raw)) return null;
  const id = scrubEvoLabText(raw.id, 64);
  const label = scrubEvoLabText(raw.label, 120);
  const fileName = sanitizeShotFileName(raw.fileName);
  if (!id || !label || !fileName) return null;
  const domIssues = Array.isArray(raw.domIssues)
    ? raw.domIssues
        .slice(0, 8)
        .map((x) => scrubEvoLabText(x, 160))
        .filter((x): x is string => x !== null)
    : [];
  return {
    id,
    label,
    route: scrubEvoLabText(raw.route, 160) ?? '/',
    language: raw.language === 'es' ? 'es' : 'en',
    viewportLabel: scrubEvoLabText(raw.viewportLabel, 64) ?? 'desktop',
    fileName,
    width: toNonNegInt(raw.width, 1280),
    height: toNonNegInt(raw.height, 800),
    ok: Boolean(raw.ok),
    domIssues,
    ...(typeof raw.visionIssuesCount === 'number' && Number.isFinite(raw.visionIssuesCount)
      ? { visionIssuesCount: Math.max(0, Math.floor(raw.visionIssuesCount)) }
      : {})
  };
}

/**
 * Validates and compacts reports/polish-inbox.json for $0/month D1 sync.
 * Strips OS paths, secrets, and any binary payloads; keeps structured findings & metadata only.
 */
export function sanitizeSitePolishInboxReport(raw: unknown): SitePolishInboxReport | null {
  if (!isPlainObj(raw)) return null;
  if (raw.schemaVersion !== SITE_POLISH_INBOX_SCHEMA) return null;

  const generatedAt = toIsoOrNull(raw.generatedAt) ?? new Date().toISOString();
  const mode: SitePolishMode = raw.mode === 'deep' ? 'deep' : 'quick';
  const targetSite =
    typeof raw.targetSite === 'string' && raw.targetSite.startsWith('https://')
      ? raw.targetSite.slice(0, 160)
      : SITE_POLISH_TARGET_SITE;

  const rawModels = isPlainObj(raw.models) ? raw.models : {};
  const visionModel = scrubEvoLabText(rawModels.visionModel, 64);
  const proseModel = scrubEvoLabText(rawModels.proseModel, 64);

  const stages = Array.isArray(raw.stages)
    ? raw.stages
        .slice(0, MAX_CLOUD_STAGES)
        .map((s) => sanitizeStage(s))
        .filter((s): s is SitePolishStageStatus => s !== null)
    : [];

  const shots = Array.isArray(raw.shots)
    ? raw.shots
        .slice(0, MAX_CLOUD_SHOTS)
        .map((sh) => sanitizeShotMeta(sh))
        .filter((sh): sh is SitePolishShotMeta => sh !== null)
    : [];

  const findings = Array.isArray(raw.findings)
    ? raw.findings
        .slice(0, MAX_CLOUD_FINDINGS)
        .map((f) => sanitizeFinding(f))
        .filter((f): f is SitePolishFinding => f !== null)
    : [];

  return {
    schemaVersion: SITE_POLISH_INBOX_SCHEMA,
    generatedAt,
    mode,
    targetSite,
    models: {
      visionModel,
      proseModel
    },
    stages,
    counts: computeSitePolishCounts(findings),
    shots,
    findings
  };
}

const VALID_JOB_STATUSES = new Set<SitePolishJobStatus>([
  'IDLE',
  'QUEUED',
  'RUNNING',
  'COMPLETED',
  'FAILED',
  'CANCELLED'
]);

export function sanitizeSitePolishJobState(raw: unknown): SitePolishJobState | null {
  if (!isPlainObj(raw)) return null;
  const rawStatus = typeof raw.status === 'string' ? raw.status.trim().toUpperCase() : 'IDLE';
  const status: SitePolishJobStatus = VALID_JOB_STATUSES.has(rawStatus as SitePolishJobStatus)
    ? (rawStatus as SitePolishJobStatus)
    : 'IDLE';
  const mode: SitePolishMode = raw.mode === 'deep' ? 'deep' : 'quick';
  const triggeredBy = raw.triggeredBy === 'cloud-bridge' ? 'cloud-bridge' : 'desktop';
  const progressLines = Array.isArray(raw.progressLines)
    ? raw.progressLines
        .slice(-MAX_JOB_PROGRESS_LINES)
        .map((l) => scrubEvoLabText(l, 200))
        .filter((l): l is string => l !== null)
    : [];

  return {
    jobId: scrubEvoLabText(raw.jobId, 80),
    status,
    mode,
    triggeredBy,
    ...(typeof raw.commandId === 'string' && raw.commandId.trim()
      ? { commandId: scrubEvoLabText(raw.commandId, 80) }
      : {}),
    currentStageLabel: scrubEvoLabText(raw.currentStageLabel, 140),
    startedAt: toIsoOrNull(raw.startedAt),
    updatedAt: toIsoOrNull(raw.updatedAt),
    completedAt: toIsoOrNull(raw.completedAt),
    exitCode:
      typeof raw.exitCode === 'number' && Number.isFinite(raw.exitCode)
        ? Math.floor(raw.exitCode)
        : null,
    error: scrubEvoLabText(raw.error, 240),
    progressLines
  };
}

export function sanitizeIncomingSitePolishCloudSnapshot(raw: unknown): SitePolishCloudSnapshot | null {
  if (!isPlainObj(raw)) return null;
  const report = raw.report ? sanitizeSitePolishInboxReport(raw.report) : null;
  const activeJob = raw.activeJob ? sanitizeSitePolishJobState(raw.activeJob) : null;
  const repoAvailable = Boolean(raw.repoAvailable);
  if (!report && !activeJob && !repoAvailable) {
    return null;
  }
  return {
    schemaVersion: SITE_POLISH_CLOUD_SNAPSHOT_SCHEMA,
    siteKey: SITE_POLISH_SITE_KEY,
    syncedAtUtc: toIsoOrNull(raw.syncedAtUtc) ?? new Date().toISOString(),
    repoAvailable,
    report,
    activeJob
  };
}

export function extractPendingSitePolishCommands(
  rawPendingJson: string | null | undefined
): SitePolishPendingBridgeCommand[] {
  if (!rawPendingJson) return [];
  try {
    const parsed = JSON.parse(rawPendingJson) as unknown;
    if (!Array.isArray(parsed)) return [];
    const out: SitePolishPendingBridgeCommand[] = [];
    for (const item of parsed) {
      if (!isPlainObj(item)) continue;
      if (item.commandDomain !== 'site_polish') continue;
      if (!isSitePolishActionKind(item.actionKind)) continue;
      const commandId = scrubEvoLabText(item.commandId, 80);
      if (!commandId) continue;
      const findingId = isValidSitePolishFindingId(item.findingId)
        ? item.findingId.trim()
        : undefined;
      out.push({
        commandId,
        actionKind: item.actionKind,
        siteKey: SITE_POLISH_SITE_KEY,
        displayLabel: scrubEvoLabText(item.displayLabel, 120) ?? item.actionKind,
        ...(findingId ? { findingId } : {}),
        ...(typeof item.days === 'number' && Number.isFinite(item.days)
          ? { days: clampSnoozeDays(item.days) }
          : {}),
        ...(toIsoOrNull(item.createdAt) ? { createdAt: toIsoOrNull(item.createdAt)! } : {})
      });
    }
    return out;
  } catch {
    return [];
  }
}

export function applyOptimisticFindingState(
  report: SitePolishInboxReport,
  input: {
    actionKind: 'polish_dismiss' | 'polish_snooze';
    findingId: string;
    days?: number;
    reason?: string;
    nowIso?: string;
  }
): SitePolishInboxReport {
  const nowIso = input.nowIso ?? new Date().toISOString();
  const days = clampSnoozeDays(input.days, 7);
  const untilIso = new Date(Date.parse(nowIso) + days * 86_400_000).toISOString();

  const updatedFindings = report.findings.map((f) => {
    if (f.id !== input.findingId) return f;
    if (input.actionKind === 'polish_dismiss') {
      return {
        ...f,
        status: 'dismissed' as const,
        statusNote: input.reason ?? 'Dismissed (pending PC sync)',
        snoozedUntil: undefined
      };
    }
    return {
      ...f,
      status: 'snoozed' as const,
      snoozedUntil: untilIso,
      statusNote: `Snoozed until ${untilIso.slice(0, 10)}`
    };
  });

  return {
    ...report,
    findings: updatedFindings,
    counts: computeSitePolishCounts(updatedFindings)
  };
}

export interface DescribeSitePolishCommandInput {
  actionKind: SitePolishActionKind;
  findingId?: string;
  days?: number;
  reason?: string;
}

export function describeSitePolishCommandPlan(
  input: DescribeSitePolishCommandInput
): SitePolishCommandPlan {
  if (!isSitePolishActionKind(input.actionKind)) {
    throw new Error(`Unsupported Site Polish action "${String(input.actionKind)}".`);
  }

  let findingId: string | undefined;
  let days: number | undefined;
  let reason: string | undefined;
  let displayLabel: string;
  let willRunSteps: string[];
  const willNotDo: string[] = [
    'Will NOT edit elementarymath.org or push any git commits.',
    'Will NOT write to Evo Lab hubs, GENEALOGY.json, WILD_TARGET_ROSTER.json, or audit-exchange/.',
    'Will NOT upload PNG screenshots to Cloudflare D1 (stays $0/month).'
  ];

  if (input.actionKind === 'polish_quick') {
    displayLabel = 'Quick Polish ($0)';
    willRunSteps = [
      'Run `npm.cmd run polish:scan` (~2–3 min) in 5th-Grade-Math-Studio with `--no-sync`.',
      'Sync compact `reports/polish-inbox.json` back to the isolated `site_polish_runs` table.'
    ];
  } else if (input.actionKind === 'polish_deep') {
    displayLabel = 'Deep Sweep ($0)';
    willRunSteps = [
      'Run `npm.cmd run polish:scan:deep` (~8–10 min) in 5th-Grade-Math-Studio with `--no-sync`.',
      'Sync compact `reports/polish-inbox.json` back to the isolated `site_polish_runs` table.'
    ];
  } else if (input.actionKind === 'polish_dismiss') {
    if (!isValidSitePolishFindingId(input.findingId)) {
      throw new Error('Valid findingId (pol-<hex> or evo-<hex>) is required for polish_dismiss.');
    }
    findingId = input.findingId.trim();
    reason = sanitizeSitePolishReason(input.reason);
    displayLabel = `Dismiss ${findingId}`;
    willRunSteps = [
      `Run \`npm.cmd run polish:scan -- --dismiss ${findingId}\` in 5th-Grade-Math-Studio.`,
      'Refresh `reports/polish-inbox.json` and sync updated counts.'
    ];
  } else {
    if (!isValidSitePolishFindingId(input.findingId)) {
      throw new Error('Valid findingId (pol-<hex> or evo-<hex>) is required for polish_snooze.');
    }
    findingId = input.findingId.trim();
    days = clampSnoozeDays(input.days, 7);
    reason = sanitizeSitePolishReason(input.reason);
    displayLabel = `Snooze ${findingId} (${days}d)`;
    willRunSteps = [
      `Run \`npm.cmd run polish:scan -- --snooze ${findingId} --days ${days}\` in 5th-Grade-Math-Studio.`,
      'Refresh `reports/polish-inbox.json` and sync updated counts.'
    ];
  }

  const canonical = JSON.stringify({
    domain: 'site_polish',
    siteKey: SITE_POLISH_SITE_KEY,
    actionKind: input.actionKind,
    findingId: findingId ?? null,
    days: days ?? null,
    reason: reason ?? null
  });
  const planDigest = sha256Utf8Hex(canonical);

  return {
    siteKey: SITE_POLISH_SITE_KEY,
    actionKind: input.actionKind,
    displayLabel,
    riskTier: 'LOCAL ONLY',
    willRunSteps,
    willNotDo,
    planDigest,
    ...(findingId ? { findingId } : {}),
    ...(days !== undefined ? { days } : {}),
    ...(reason ? { reason } : {})
  };
}

export type SitePolishRecommendationAction = 'approve' | 'verify-first' | 'dismiss';
export type SitePolishRecommendationConfidence = 'high' | 'medium';

export interface SitePolishRecommendation {
  action: SitePolishRecommendationAction;
  label: string;
  shortLabel: string;
  confidence: SitePolishRecommendationConfidence;
  reasonCode: string;
  reason: string;
  suggestedDismissReason?: string;
}

export interface SitePolishTriagedFinding {
  finding: SitePolishFinding;
  recommendation: SitePolishRecommendation;
}

export interface SitePolishTriageSummary {
  totalActive: number;
  approve: SitePolishTriagedFinding[];
  verifyFirst: SitePolishTriagedFinding[];
  dismiss: SitePolishTriagedFinding[];
}

const SEVERITY_SORT_RANK: Record<SitePolishSeverity, number> = {
  P0: 0,
  P1: 1,
  P2: 2
};

const RECOMMENDATION_SORT_RANK: Record<SitePolishRecommendationAction, number> = {
  approve: 0,
  'verify-first': 1,
  dismiss: 2
};

const QUOTED_PHRASE_RE =
  /(?:^|[\s(:;,\u2014-])(['"\u2018\u201C`\u00AB])([^'"\u2018\u2019\u201C\u201D`\u00AB\u00BB]{3,60})(['"\u2019\u201D`\u00BB])(?=$|[\s.,;:!?)\u2014-])/g;

const EXAMPLE_OR_REPLACEMENT_PREFIX_RE =
  /(?:e\.g\.|for example|such as|por ejemplo|i\.e\.|or|with|to|by|como|con|por|en lugar de usar|use|try|like|as|meaning|similar to|prefer|suggests?|instead of saying|a|an)\s*[:,(]?\s*$/i;

const LOCAL_COMPLAINT_BEFORE_RE =
  /(?:literal(?:\s+translation)?\s+of|traducción\s+literal\s+de|elimina(?:r|ndo)?(?:\s+(?:el\s+t[eé]rmino(?:\s+t[eé]cnico)?|la\s+frase|la\s+palabra|el\s+uso\s+de))?|remov(?:e|es|ing)(?:\s+(?:the\s+)?(?:technical\s+)?(?:term|phrase|word|jargon))?|replac(?:e|es|ing)(?:\s+(?:the\s+)?(?:term|phrase|word))?|avoid(?:s|ing)?(?:\s+(?:the\s+)?(?:term|phrase|word))?|mentions?|uses?|says?|contains?|cites?|t[eé]rmino\s+t[eé]cnico|technical\s+term|jargon)\s*[:,]?\s*$/i;

const LOCAL_COMPLAINT_AFTER_RE =
  /^\s*(?:is\s+(?:awkward|unclear|confusing|technical|literal|unnatural|incorrect)|no\s+(?:es|suena)|sounds?\s+(?:awkward|unnatural)|does\s+not\s+fit)/i;

const UNQUOTED_COMPLAINT_BEFORE_RE =
  /(?:literal(?:\s+translation)?\s+of|traducción\s+literal\s+de|elimina(?:r|ndo)?(?:\s+(?:el\s+t[eé]rmino(?:\s+t[eé]cnico)?|la\s+frase|la\s+palabra|el\s+uso\s+de))?|remov(?:e|es|ing)(?:\s+(?:the\s+)?(?:technical\s+)?(?:term|phrase|word|jargon))?|avoid(?:s|ing)?(?:\s+(?:the\s+)?(?:term|phrase|word))?)\s+/i;

const SPANISH_LEAK_GUARD_TERMS: ReadonlyArray<{ label: string; re: RegExp }> = [
  { label: 'Box Division', re: /\bBox Division\b/i },
  { label: 'Number Bond', re: /\bNumber Bond\b/i },
  { label: 'Ten-Frame', re: /\bTen-Frame\b/i },
  { label: 'Quick Guide', re: /\bQuick Guide\b/i },
  { label: 'Story Mode', re: /\bStory Mode\b/i },
  { label: 'Answer Key', re: /\bAnswer Key\b/i },
  { label: 'Check Answer', re: /\bCheck Answer\b/i },
  { label: 'Show Steps', re: /\bShow Steps\b/i },
  { label: 'Skip Count', re: /\bSkip Count\b/i },
  { label: 'Place Value', re: /\bPlace Value\b/i }
];

const COMPACT_RANGE_RE = /\(?\b\d+\s*[–—-]\s*\d+\b\)?/;
const EXPANDED_RANGE_RE =
  /\b(?:del\s+\d+\s+al\s+\d+|from\s+\d+\s+to\s+\d+|de\s+\d+\s+a\s+\d+|entre\s+\d+\s+y\s+\d+|between\s+\d+\s+and\s+\d+)\b/i;

function normalizeCompareText(raw: string | undefined): string {
  return (raw ?? '').replace(/\s+/g, ' ').trim();
}

function quotesMatch(open: string, close: string): boolean {
  if (open === "'" && close === "'") return true;
  if (open === '"' && close === '"') return true;
  if (open === '`' && close === '`') return true;
  if (open === '\u2018' && close === '\u2019') return true;
  if (open === '\u201C' && close === '\u201D') return true;
  if (open === '\u00AB' && close === '\u00BB') return true;
  return false;
}

function sanitizeDismissArgReason(raw: string): string {
  const cleaned = raw
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/["`$\\]/g, "'")
    .replace(/\s+/g, ' ')
    .trim();
  return cleaned.length > 160 ? `${cleaned.slice(0, 157).trimEnd()}...` : cleaned;
}

function buildDismissCliCommand(findingId: string, reason: string): string {
  const safeId = findingId.replace(/[^A-Za-z0-9_-]/g, '').slice(0, 48) || 'pol-unknown';
  const safeReason = sanitizeDismissArgReason(reason);
  return `npm.cmd run polish:scan -- --dismiss ${safeId} --reason "${safeReason}"`;
}

function matchesMorphologicalStem(normPhrase: string, normBefore: string): boolean {
  // Single-word or hyphenated compound paraphrase (e.g. "skip-counting" vs "skip-count")
  if (/\s/.test(normPhrase)) return false;
  const stem = normPhrase.replace(/(?:ing|ed|es|s)$/i, '');
  return stem.length >= 5 && normBefore.includes(stem);
}

function findHallucinatedQuotedTerm(finding: SitePolishFinding): string | null {
  const normBefore = normalizeCompareText(finding.beforeText).toLowerCase();
  if (!normBefore) return null;
  const normAfter = normalizeCompareText(finding.afterText).toLowerCase();
  const normTarget = normalizeCompareText(finding.target).toLowerCase();

  for (const text of [finding.evidence, finding.title]) {
    QUOTED_PHRASE_RE.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = QUOTED_PHRASE_RE.exec(text)) !== null) {
      const openQ = match[1] ?? '';
      const phrase = (match[2] ?? '').trim();
      const closeQ = match[3] ?? '';
      if (!quotesMatch(openQ, closeQ)) continue;
      if (phrase.length < 3 || /[…]$|\.{3}$/.test(phrase)) continue;

      const quoteOffset = match.index + match[0].indexOf(openQ);
      const prefixStart = Math.max(0, quoteOffset - 48);
      const prefix = text.slice(prefixStart, quoteOffset);
      const suffixStart = match.index + match[0].length;
      const suffix = text.slice(suffixStart, Math.min(text.length, suffixStart + 36));

      if (EXAMPLE_OR_REPLACEMENT_PREFIX_RE.test(prefix)) continue;

      const isExplicitComplaint =
        LOCAL_COMPLAINT_BEFORE_RE.test(prefix) || LOCAL_COMPLAINT_AFTER_RE.test(suffix);
      if (!isExplicitComplaint) continue;

      const normPhrase = normalizeCompareText(phrase).toLowerCase();
      if (
        normBefore.includes(normPhrase) ||
        normAfter.includes(normPhrase) ||
        normTarget.includes(normPhrase) ||
        matchesMorphologicalStem(normPhrase, normBefore)
      ) {
        continue;
      }
      return phrase;
    }

    // Fallback: unquoted known English UI/math term cited in a removal/literal-translation complaint
    for (const term of SPANISH_LEAK_GUARD_TERMS) {
      const m = term.re.exec(text);
      if (!m) continue;
      const beforeSlice = text.slice(Math.max(0, m.index - 48), m.index);
      if (!UNQUOTED_COMPLAINT_BEFORE_RE.test(beforeSlice)) continue;
      const lowerLabel = term.label.toLowerCase();
      if (
        normBefore.includes(lowerLabel) ||
        normAfter.includes(lowerLabel) ||
        normTarget.includes(lowerLabel)
      ) {
        continue;
      }
      return term.label;
    }
  }
  return null;
}

function extractNormalizedRoutePath(target: string): string {
  const token = target.trim().split(/\s+/)[0] ?? '/';
  const withoutOrigin = token.replace(/^https?:\/\/[^/?#]+/i, '');
  const withoutHashRouter = withoutOrigin.replace(/^\/?#(?=\/)/, '').replace(/^#/, '');
  const withoutQuery = withoutHashRouter.split('?')[0]?.split('#')[0] ?? '/';
  const withoutIndex = withoutQuery.replace(/\/index\.html$/i, '');
  const trimmed = withoutIndex.replace(/\/+$/, '');
  if (trimmed === '') return '/';
  return trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
}

function isHubOrLandingRoute(target: string): boolean {
  const routePath = extractNormalizedRoutePath(target);
  return /^(?:\/|\/grade-[k1-5])$/i.test(routePath);
}

function findMatchedShot(
  finding: SitePolishFinding,
  shots?: readonly SitePolishShotMeta[]
): SitePolishShotMeta | undefined {
  if (!Array.isArray(shots) || shots.length === 0) return undefined;
  if (finding.screenshotFile) {
    const baseName = finding.screenshotFile.replaceAll('\\', '/').split('/').pop()?.trim();
    if (baseName) {
      const byFile = shots.find((s) => s.fileName === baseName);
      if (byFile) return byFile;
    }
  }
  const visionRuleMatch = /^vision:([^:]+):/i.exec(finding.ruleId);
  if (visionRuleMatch?.[1]) {
    const shotId = visionRuleMatch[1].trim().toLowerCase();
    const byId = shots.find((s) => s.id.toLowerCase() === shotId);
    if (byId) return byId;
  }
  return undefined;
}

function compactInlinePreview(raw: string, maxLen: number): string {
  const clean = raw.replace(/\s+/g, ' ').trim();
  if (clean.length <= maxLen) return clean;
  return `${clean.slice(0, Math.max(0, maxLen - 1)).trimEnd()}…`;
}

/**
 * Deterministic, zero-quota ($0 AI cost) triage engine for ElementaryMath Polish Inbox findings.
 * Evaluates structured scan metadata + Playwright DOM shot summaries purely in code so both
 * Phone/Desktop UI and copied fix prompts include clear Approve / Verify First / Dismiss guidance.
 */
export function recommendSitePolishFinding(
  finding: SitePolishFinding,
  shots?: readonly SitePolishShotMeta[]
): SitePolishRecommendation {
  const normBefore = normalizeCompareText(finding.beforeText);
  const normAfter = normalizeCompareText(finding.afterText);

  // 1. Identical Current/Proposed wording -> guaranteed no-op
  if (normBefore.length > 0 && normAfter.length > 0 && normBefore === normAfter) {
    return {
      action: 'dismiss',
      label: 'Recommended: Dismiss',
      shortLabel: 'Dismiss',
      confidence: 'high',
      reasonCode: 'noop-identical-text',
      reason:
        'No-op suggestion: Current and Proposed wording are identical, so there is nothing to change.',
      suggestedDismissReason: 'No-op suggestion: Current and Proposed wording are identical'
    };
  }

  // 2. Hub/landing page mobile fold heuristic (e.g. Home / or /grade-k..5)
  const isFoldHeuristic =
    finding.ruleId === 'mobile-workspace-fold-starvation' ||
    /fold-starvation|workspace below fold/i.test(`${finding.ruleId} ${finding.title}`);
  if (isFoldHeuristic) {
    if (isHubOrLandingRoute(finding.target)) {
      const routeLabel = extractNormalizedRoutePath(finding.target);
      return {
        action: 'dismiss',
        label: 'Recommended: Dismiss',
        shortLabel: 'Dismiss',
        confidence: 'high',
        reasonCode: 'hub-page-fold-heuristic',
        reason: `Landing/grade-hub route (${routeLabel}) is a navigation hub, not an interactive math input workspace — a search or filter input below the fold is expected.`,
        suggestedDismissReason: `Landing/grade-hub page (${routeLabel}), not an interactive math input screen`
      };
    }
    return {
      action: 'approve',
      label: 'Recommended: Approve',
      shortLabel: 'Approve',
      confidence: 'medium',
      reasonCode: 'interactive-studio-fold',
      reason: `Interactive studio route (${finding.target}) pushed its primary input below the mobile fold — worth compacting top chrome.`
    };
  }

  // 3. Visual/layout checks: compare local vision critic claims against deterministic Playwright DOM checks
  const matchedShot = findMatchedShot(finding, shots);

  if (finding.category === 'visual-layout') {
    const domConfirmed =
      finding.source.startsWith('audit-studio-visuals') ||
      finding.detectedBy.includes('audit-studio-visuals') ||
      Boolean(matchedShot && (!matchedShot.ok || matchedShot.domIssues.length > 0));

    if (domConfirmed) {
      return {
        action: 'approve',
        label: 'Recommended: Approve',
        shortLabel: 'Approve',
        confidence: 'high',
        reasonCode: 'visual-dom-confirmed',
        reason: matchedShot
          ? `Deterministic DOM check confirmed layout issues on ${matchedShot.fileName} — real layout defect to fix.`
          : 'Deterministic studio visual/DOM audit failed — real layout defect to fix.'
      };
    }

    const isVisionOnly =
      finding.source.startsWith('ollama-vision') || finding.ruleId.startsWith('vision:');
    if (isVisionOnly) {
      const isTruncationClaim = /(?:truncat|clip|cut\s*off|cutoff|overflow|overlap)/i.test(
        `${finding.ruleId} ${finding.title} ${finding.evidence}`
      );
      if (isTruncationClaim && matchedShot && matchedShot.ok && matchedShot.domIssues.length === 0) {
        return {
          action: 'verify-first',
          label: 'Verify First (Likely False Alarm)',
          shortLabel: 'Verify First',
          confidence: 'high',
          reasonCode: 'vision-zero-dom-overflow',
          reason: `Likely vision false alarm: Playwright DOM checks reported 0 overflow/layout issues on ${matchedShot.fileName}. Check the local PNG on your PC before changing CSS; if crisp, dismiss.`,
          suggestedDismissReason:
            'Visually verified crisp with zero cutoff; DOM overflow is 0 (vision false alarm)'
        };
      }
      return {
        action: 'verify-first',
        label: 'Verify First',
        shortLabel: 'Verify First',
        confidence: 'medium',
        reasonCode: 'vision-unverified-screenshot',
        reason:
          'Local vision critic flag without a deterministic DOM failure. Check the local PNG screenshot on your PC before changing CSS; if crisp, dismiss.',
        suggestedDismissReason:
          'Visually verified crisp on local PNG screenshot (vision false alarm)'
      };
    }
  }

  // 4. Bilingual wording false-alarm guards (English leaks in Spanish rewrites, hallucinated term complaints, compact mobile headings)
  if (finding.category === 'bilingual-wording') {
    if (finding.language === 'es' && normBefore.length > 0 && normAfter.length > 0) {
      const introducedEnglish = SPANISH_LEAK_GUARD_TERMS.find(
        (term) => term.re.test(normAfter) && !term.re.test(normBefore)
      );
      if (introducedEnglish) {
        return {
          action: 'dismiss',
          label: 'Recommended: Dismiss',
          shortLabel: 'Dismiss',
          confidence: 'high',
          reasonCode: 'rewrite-english-leak',
          reason: `Proposed Spanish rewrite introduces untranslated English term ("${introducedEnglish.label}"). Keep current Spanish text or edit manually.`,
          suggestedDismissReason: `Proposed Spanish rewrite introduced English term '${introducedEnglish.label}'`
        };
      }
    }

    const hallucinatedTerm = findHallucinatedQuotedTerm(finding);
    if (hallucinatedTerm) {
      return {
        action: 'dismiss',
        label: 'Recommended: Dismiss',
        shortLabel: 'Dismiss',
        confidence: 'high',
        reasonCode: 'hallucinated-term-complaint',
        reason: `Likely critic hallucination: references "${hallucinatedTerm}", which does not appear in the current text. Keep existing wording unless manually confirmed.`,
        suggestedDismissReason: `Critic cited '${hallucinatedTerm}' which does not appear in the current text`
      };
    }

    if (
      normBefore.length > 0 &&
      normBefore.length <= 56 &&
      !/[.?!]$/.test(normBefore) &&
      !normBefore.includes('|') &&
      normAfter.length > normBefore.length + 3 &&
      COMPACT_RANGE_RE.test(normBefore) &&
      EXPANDED_RANGE_RE.test(normAfter)
    ) {
      return {
        action: 'dismiss',
        label: 'Recommended: Dismiss',
        shortLabel: 'Dismiss',
        confidence: 'medium',
        reasonCode: 'compact-mobile-heading-tradeoff',
        reason: `Compact mobile heading tradeoff: keeping "${normBefore}" concise avoids line-wrapping on narrow 390px screens compared to "${normAfter}".`,
        suggestedDismissReason: `Keep compact mobile heading (${normBefore}) for narrow viewports`
      };
    }
  }

  // 5. High-confidence deterministic blockers & defects
  const isDeterministicSource =
    finding.source === 'deterministic-math-check' ||
    finding.source === 'deterministic-spanish-check' ||
    finding.source === 'audit-canary' ||
    finding.source === 'audit-site' ||
    finding.source === 'audit-studio-visuals';

  if (
    finding.severity === 'P0' ||
    finding.category === 'live-canary' ||
    finding.category === 'security-bridge' ||
    isDeterministicSource
  ) {
    let reason = `Confirmed by deterministic audit check (${finding.source}) — safe to approve and fix.`;
    if (finding.source === 'deterministic-math-check') {
      reason =
        'Deterministic math check caught an arithmetic or spoiler defect — high-confidence fix.';
    } else if (finding.source === 'deterministic-spanish-check') {
      reason =
        'Deterministic bilingual check caught an untranslated English leak or missing Spanish punctuation — high-confidence fix.';
    } else if (finding.category === 'live-canary' || finding.category === 'security-bridge') {
      reason = 'Live canary or security/CSP guardrail failed — high-priority fix.';
    }
    return {
      action: 'approve',
      label: 'Recommended: Approve',
      shortLabel: 'Approve',
      confidence: 'high',
      reasonCode: 'deterministic-blocker',
      reason
    };
  }

  // 6. Clean, concrete wording improvement that passed all false-alarm guards
  if (
    finding.category === 'bilingual-wording' &&
    normBefore.length > 0 &&
    normAfter.length > 0 &&
    normBefore !== normAfter
  ) {
    const langLabel =
      finding.language === 'es' ? 'Spanish' : finding.language === 'en' ? 'English' : 'bilingual';
    const whereSuffix = finding.sourcePath ? ` in ${finding.sourcePath}` : '';
    return {
      action: 'approve',
      label: 'Recommended: Approve',
      shortLabel: 'Approve',
      confidence: 'medium',
      reasonCode: 'clear-wording-improvement',
      reason: `Concrete ${langLabel} wording improvement with explicit Current -> Proposed text${whereSuffix} (no false-alarm signals detected).`
    };
  }

  // 7. General fallback
  return {
    action: 'verify-first',
    label: 'Verify First',
    shortLabel: 'Verify First',
    confidence: 'medium',
    reasonCode: 'general-verify',
    reason:
      'Review the target file/screen and evidence before editing to confirm this applies cleanly to elementarymath.org.'
  };
}

/**
 * Summarizes deterministic zero-quota recommendations across all active findings.
 */
export function summarizeSitePolishRecommendations(
  findings: readonly SitePolishFinding[],
  shots?: readonly SitePolishShotMeta[]
): SitePolishTriageSummary {
  const approve: SitePolishTriagedFinding[] = [];
  const verifyFirst: SitePolishTriagedFinding[] = [];
  const dismiss: SitePolishTriagedFinding[] = [];

  for (const finding of findings) {
    if (finding.status !== 'active') continue;
    const recommendation = recommendSitePolishFinding(finding, shots);
    const entry: SitePolishTriagedFinding = { finding, recommendation };
    if (recommendation.action === 'approve') approve.push(entry);
    else if (recommendation.action === 'verify-first') verifyFirst.push(entry);
    else dismiss.push(entry);
  }

  const bySeverity = (a: SitePolishTriagedFinding, b: SitePolishTriagedFinding) =>
    SEVERITY_SORT_RANK[a.finding.severity] - SEVERITY_SORT_RANK[b.finding.severity];
  approve.sort(bySeverity);
  verifyFirst.sort(bySeverity);
  dismiss.sort(bySeverity);

  return {
    totalActive: approve.length + verifyFirst.length + dismiss.length,
    approve,
    verifyFirst,
    dismiss
  };
}

/**
 * Builds an approval-first fix prompt for a single ElementaryMath Polish Inbox finding,
 * including a $0 deterministic triage recommendation and preserving the permanent
 * regression-test instruction for `audit:site`.
 */
export function buildSitePolishFixPrompt(
  finding: SitePolishFinding,
  shots?: readonly SitePolishShotMeta[]
): string {
  const rec = recommendSitePolishFinding(finding, shots);
  const openingDirective =
    rec.action === 'dismiss'
      ? 'Review (recommended: dismiss — do NOT blindly edit) the following ElementaryMath Polish Inbox finding in 5th-Grade-Math-Studio (elementarymath.org):'
      : rec.action === 'verify-first'
        ? 'Verify before editing the following ElementaryMath Polish Inbox finding in 5th-Grade-Math-Studio (elementarymath.org):'
        : 'Fix the following issue in 5th-Grade-Math-Studio (elementarymath.org):';
  const lines: string[] = [
    openingDirective,
    '',
    'Zero-Quota Recommendation ($0 deterministic):',
    `- Verdict: ${rec.label}`,
    `- Why: ${rec.reason}`
  ];
  if (rec.suggestedDismissReason) {
    lines.push(
      `- If dismissing instead of editing: ${buildDismissCliCommand(finding.id, rec.suggestedDismissReason)}`
    );
  }
  lines.push(
    '',
    `- ID: ${finding.id}`,
    `- Severity: ${finding.severity} (${SITE_POLISH_CATEGORY_LABELS[finding.category]})`,
    `- Rule: ${finding.ruleId}`,
    `- Target: ${finding.target}`,
    `- Summary: ${finding.title}`
  );
  if (finding.sourcePath) {
    lines.push(`- Source file: ${finding.sourcePath}`);
  }
  if (finding.screenshotFile) {
    lines.push(`- Screenshot: reports/polish-inbox-shots/${finding.screenshotFile}`);
  }
  if (finding.beforeText) {
    lines.push(`- Current wording: ${finding.beforeText}`);
  }
  if (finding.afterText) {
    lines.push(`- Suggested wording: ${finding.afterText}`);
  }
  lines.push(
    `- Evidence: ${finding.evidence}`,
    `- Suggested fix: ${finding.suggestedFix}`,
    '',
    'Guardrails:',
    '- Keep elementarymath.org strictly login-free, zero-telemetry, zero-inline-styles, and CSP-compliant.',
    '- Do not add external URLs, persistent browser storage, or internal tooling names to client code.',
    '',
    'Verification:',
    '- npm.cmd run typecheck',
    '- npx.cmd vitest run src/security.test.ts',
    '- npm.cmd test',
    '- If this catches a repeatable math, layout, or Spanish bug class, add a permanent regression test in src/ so npm.cmd run audit:site locks it down permanently.',
    `- Re-run npm.cmd run polish:scan and confirm ${finding.id} is resolved (or dismiss if verified non-issue).`
  );
  return lines.join('\n');
}

/**
 * Builds a batch fix prompt for active findings with an embedded $0 deterministic triage
 * recommendation (Approve vs. Verify First vs. Dismiss + ready-to-run dismiss commands),
 * preserving the permanent regression-test instruction for `audit:site`.
 */
export function buildSitePolishBatchFixPrompt(
  findings: readonly SitePolishFinding[],
  maxItems = 10,
  shots?: readonly SitePolishShotMeta[]
): string {
  const active = findings.filter((f) => f.status === 'active');
  if (active.length === 0) {
    return 'No active Polish Inbox findings remain. Verify with npm.cmd run polish:scan.';
  }

  const limit = Math.max(1, Math.floor(maxItems));
  const summary = summarizeSitePolishRecommendations(active, shots);
  const prioritized = [...summary.approve, ...summary.verifyFirst, ...summary.dismiss].sort(
    (a, b) => {
      const recDiff =
        RECOMMENDATION_SORT_RANK[a.recommendation.action] -
        RECOMMENDATION_SORT_RANK[b.recommendation.action];
      if (recDiff !== 0) return recDiff;
      return SEVERITY_SORT_RANK[a.finding.severity] - SEVERITY_SORT_RANK[b.finding.severity];
    }
  );
  const selected = prioritized.slice(0, limit);
  const omittedCount = Math.max(0, prioritized.length - selected.length);

  const selectedApprove = selected.filter((x) => x.recommendation.action === 'approve');
  const selectedVerify = selected.filter((x) => x.recommendation.action === 'verify-first');
  const selectedDismiss = selected.filter((x) => x.recommendation.action === 'dismiss');

  const lines: string[] = [
    `Review and act on the top ${selected.length} active findings from the ElementaryMath Polish Inbox in 5th-Grade-Math-Studio (elementarymath.org):`,
    '',
    `Zero-Quota Recommendation Summary ($0 deterministic — ${summary.approve.length} Approve · ${summary.verifyFirst.length} Verify First · ${summary.dismiss.length} Dismiss across ${summary.totalActive} active finding(s)):`,
    'Recommended Action Plan:',
    '- Approve & Apply: apply locally and verify (do NOT publish/deploy live unless explicitly asked).',
    '- Verify First: inspect the local PNG on disk before changing CSS; if crisp with zero cutoff, dismiss with the command below.',
    '- Dismiss: run the provided --dismiss commands unless manual review disagrees.',
    ''
  ];

  if (selectedApprove.length > 0) {
    lines.push(`Recommended: Approve & Apply (${selectedApprove.length}):`);
    for (const { finding: f, recommendation: rec } of selectedApprove) {
      lines.push(`- [${f.severity}] ${f.id} — ${f.title}`, `  Why: ${rec.reason}`);
      if (f.beforeText && f.afterText) {
        lines.push(
          `  Change: "${compactInlinePreview(f.beforeText, 90)}" -> "${compactInlinePreview(f.afterText, 90)}"`
        );
      } else if (f.sourcePath) {
        lines.push(`  File: ${f.sourcePath}`);
      }
    }
    lines.push('');
  }

  if (selectedVerify.length > 0) {
    lines.push(`Verify First Before Editing (${selectedVerify.length}):`);
    for (const { finding: f, recommendation: rec } of selectedVerify) {
      lines.push(`- [${f.severity}] ${f.id} — ${f.title}`, `  Why: ${rec.reason}`);
      if (rec.suggestedDismissReason) {
        lines.push(
          `  If verified non-issue, dismiss: ${buildDismissCliCommand(f.id, rec.suggestedDismissReason)}`
        );
      }
    }
    lines.push('');
  }

  if (selectedDismiss.length > 0) {
    lines.push(`Recommended: Dismiss / Likely Non-Issues (${selectedDismiss.length}):`);
    for (const { finding: f, recommendation: rec } of selectedDismiss) {
      lines.push(`- [${f.severity}] ${f.id} — ${f.title}`, `  Why: ${rec.reason}`);
      if (rec.suggestedDismissReason) {
        lines.push(
          `  Dismiss command: ${buildDismissCliCommand(f.id, rec.suggestedDismissReason)}`
        );
      }
    }
    lines.push('');
  }

  if (omittedCount > 0) {
    lines.push(
      `Note: Showing top ${selected.length} of ${prioritized.length} active findings (prioritized Approve -> Verify First -> Dismiss; ${omittedCount} additional item(s) omitted).`,
      ''
    );
  }

  lines.push('Detailed Findings:', '');
  selected.forEach(({ finding: f, recommendation: rec }, idx) => {
    lines.push(
      `${idx + 1}. [${f.severity}] [${rec.label}] ${f.id} — ${f.title}`,
      `   Target: ${f.target} | Rule: ${f.ruleId}${f.sourcePath ? ` | File: ${f.sourcePath}` : ''}${f.screenshotFile ? ` | Shot: reports/polish-inbox-shots/${f.screenshotFile}` : ''}`,
      `   Recommendation: ${rec.reason}`,
      `   Evidence: ${f.evidence}`,
      `   Fix: ${f.suggestedFix}`
    );
    if (f.beforeText) {
      lines.push(`   Current wording: ${f.beforeText}`);
    }
    if (f.afterText) {
      lines.push(`   Suggested wording: ${f.afterText}`);
    }
    lines.push('');
  });
  lines.push(
    'Guardrails:',
    '- Keep elementarymath.org strictly login-free, zero-telemetry, zero-inline-styles, and strict CSP-compliant.',
    '- Keep changes minimal and scoped strictly to approved findings (do not publish/deploy live unless explicitly asked).',
    '',
    'Verification:',
    '- npm.cmd run typecheck',
    '- npx.cmd vitest run src/security.test.ts',
    '- npm.cmd test',
    '- For any repeatable math, layout, or Spanish bug class fixed above, add a permanent regression test in src/ so npm.cmd run audit:site catches it forever.',
    '- npm.cmd run polish:scan'
  );
  return lines.join('\n');
}
