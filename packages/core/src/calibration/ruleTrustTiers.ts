import fs from 'node:fs';
import path from 'node:path';
import { loadFalsePositiveInbox } from '../exchange/fpQueue.js';
import type { FalsePositiveProposal } from '../exchange/schema.js';
import { discoverAuditors } from '../registry/auditorLoader.js';
import type { AuditFinding, AuditReport } from '../types.js';

export const DEFAULT_WILD_REPORTS_DIRS: readonly string[] = [
  path.join('out', 'harvest', 'corpus', 'reports'),
  path.join('out', 'web-corpus', 'reports')
];

export interface RuleTrustCatalogEntry {
  ruleId: string;
  auditorId: string;
  scope: 'repo' | 'url';
}

export type RuleTrustTier = 'proven' | 'probation' | 'watchlist';

export const TRUST_TIER_METADATA: Record<
  RuleTrustTier,
  { label: string; trustWeight: number; canOwnHeadlineBlocker: boolean; canFailSolo: boolean }
> = {
  proven: {
    label: 'Proven',
    trustWeight: 1.0,
    canOwnHeadlineBlocker: true,
    canFailSolo: true
  },
  watchlist: {
    label: 'Watchlist (Triage)',
    trustWeight: 0.75,
    canOwnHeadlineBlocker: true,
    canFailSolo: true
  },
  probation: {
    label: 'Probation (Experimental)',
    trustWeight: 0.5,
    canOwnHeadlineBlocker: false,
    canFailSolo: false
  }
};

export interface RuleTrustEvidence {
  wildAuditorRuns: number;
  wildReportsFlagged: number;
  wildHits: number;
  externalBenchmarkMatches: number;
  externalBenchmarkFps: number;
  externalBenchmarkMisses: number;
  messyControlFps: number;
  openFpCount: number;
  resolvedFpCount: number;
  recentResolvedFpCount: number;
  activeFpSeenCount: number;
  recentResolvedFpSeenCount: number;
  totalFpSeenCount: number;
}

export interface RuleTrustReceipt {
  ruleId: string;
  auditorId: string;
  scope: 'repo' | 'url';
  tier: RuleTrustTier;
  label: string;
  trustWeight: number;
  canOwnHeadlineBlocker: boolean;
  canFailSolo: boolean;
  hardP0SafetyRail: true;
  evidence: RuleTrustEvidence;
  reasons: string[];
}

export interface RuleTrustLedger {
  schemaVersion: '1.0.0';
  generatedAt: string;
  summary: {
    totalRules: number;
    provenCount: number;
    probationCount: number;
    watchlistCount: number;
    wildReportsScanned: number;
    externalCasesScanned: number;
    messyControlsScanned: number;
    fpEntriesScanned: number;
  };
  rules: RuleTrustReceipt[];
  warnings: string[];
}

export interface ExternalBenchmarkCaseLite {
  auditorClass?: string;
  matchedBugClasses?: string[];
  missedBugClasses?: string[];
  falsePositiveBugClasses?: string[];
}

export interface ExternalBenchmarkLite {
  cases?: ExternalBenchmarkCaseLite[];
}

export interface MessyControlLite {
  findingsCount?: number;
  passed?: boolean;
  topBugClasses?: string[];
}

export interface MessyBenchmarkLite {
  auditorHitCounts?: Record<string, number>;
  controls?: MessyControlLite[];
}

export interface WildReportLite {
  target?: unknown;
  results?: Array<{
    auditorId?: string;
    status?: string;
  }>;
  findings?: Array<{
    auditorId?: string;
    bugClass?: string;
  }>;
}

export interface RuleTrustComputeOptions {
  /** Number of days a high-volume resolved FP keeps a rule on watchlist (default: 14). */
  recentFpWindowDays?: number;
  /** Minimum total seenCount for recent resolved FPs to trigger watchlist cooling period (default: 3). */
  recentResolvedWatchlistMinSeen?: number;
  /** Injectable timestamp in ms for deterministic evaluation. */
  nowMs?: number;
}

export interface RuleTrustComputeInput {
  catalog: readonly RuleTrustCatalogEntry[];
  fps?: readonly FalsePositiveProposal[];
  externalBenchmark?: ExternalBenchmarkLite | null;
  messyBenchmark?: MessyBenchmarkLite | null;
  wildReports?: readonly WildReportLite[];
  warnings?: readonly string[];
  options?: RuleTrustComputeOptions;
}

export interface AnnotatedTrustFinding {
  finding: AuditFinding;
  trustTier: RuleTrustTier;
  trustLabel: string;
  trustWeight: number;
  hardP0SafetyRailApplied: boolean;
  experimentalOnly: boolean;
  watchlistTriageFlag: boolean;
}

export interface RuleTrustGatingResult {
  rankedFindings: AnnotatedTrustFinding[];
  headlineBlocker: AnnotatedTrustFinding | null;
  experimentalAdvisoryFindings: AnnotatedTrustFinding[];
  watchlistFindings: AnnotatedTrustFinding[];
  wouldFailBuildSolo: boolean;
  p0ProbationReviewRequired: boolean;
  hardP0SafetyRailCount: number;
}

const MS_PER_DAY = 86_400_000;
const SEVERITY_RANK: Record<string, number> = { P0: 3, P1: 2, P2: 1 };
const TIER_RANK: Record<RuleTrustTier, number> = { proven: 3, watchlist: 2, probation: 1 };

function normalizeToken(value?: string): string {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

function getOrInitCounter(map: Map<string, number>, key: string): number {
  return map.get(key) ?? 0;
}

function addCounter(map: Map<string, number>, key: string, delta = 1): void {
  if (!key) return;
  map.set(key, getOrInitCounter(map, key) + delta);
}

function emptyEvidence(): RuleTrustEvidence {
  return {
    wildAuditorRuns: 0,
    wildReportsFlagged: 0,
    wildHits: 0,
    externalBenchmarkMatches: 0,
    externalBenchmarkFps: 0,
    externalBenchmarkMisses: 0,
    messyControlFps: 0,
    openFpCount: 0,
    resolvedFpCount: 0,
    recentResolvedFpCount: 0,
    activeFpSeenCount: 0,
    recentResolvedFpSeenCount: 0,
    totalFpSeenCount: 0
  };
}

/**
 * Computes per-rule maturity/trust tiers strictly from calibration receipts.
 * Pure function with zero filesystem I/O.
 */
export function computeRuleTrustTiers(input: RuleTrustComputeInput): RuleTrustLedger {
  const nowMs =
    typeof input.options?.nowMs === 'number' && Number.isFinite(input.options.nowMs)
      ? input.options.nowMs
      : Date.now();
  const recentFpWindowDays = Math.max(0, input.options?.recentFpWindowDays ?? 14);
  const recentResolvedWatchlistMinSeen = Math.max(
    1,
    input.options?.recentResolvedWatchlistMinSeen ?? 3
  );
  const windowMs = recentFpWindowDays * MS_PER_DAY;

  const auditorWildRuns = new Map<string, number>();
  const ruleWildHits = new Map<string, number>();
  const ruleWildReportsFlagged = new Map<string, number>();

  const wildReports = input.wildReports ?? [];
  for (const report of wildReports) {
    const ranAuditors = new Set<string>();
    for (const res of report.results ?? []) {
      const aid = normalizeToken(res?.auditorId);
      const status = normalizeToken(res?.status).toUpperCase();
      if (aid && (status === 'PASS' || status === 'FAIL')) {
        ranAuditors.add(aid);
      }
    }
    for (const aid of ranAuditors) {
      addCounter(auditorWildRuns, aid, 1);
    }

    const flaggedInReport = new Set<string>();
    for (const finding of report.findings ?? []) {
      const ruleId = normalizeToken(finding?.bugClass);
      if (!ruleId) continue;
      addCounter(ruleWildHits, ruleId, 1);
      flaggedInReport.add(ruleId);
    }
    for (const ruleId of flaggedInReport) {
      addCounter(ruleWildReportsFlagged, ruleId, 1);
    }
  }

  const extMatches = new Map<string, number>();
  const extFps = new Map<string, number>();
  const extMisses = new Map<string, number>();
  const extCases = Array.isArray(input.externalBenchmark?.cases)
    ? input.externalBenchmark!.cases!
    : [];
  for (const extCase of extCases) {
    for (const bc of extCase.matchedBugClasses ?? []) {
      addCounter(extMatches, normalizeToken(bc), 1);
    }
    for (const bc of extCase.falsePositiveBugClasses ?? []) {
      addCounter(extFps, normalizeToken(bc), 1);
    }
    for (const bc of extCase.missedBugClasses ?? []) {
      addCounter(extMisses, normalizeToken(bc), 1);
    }
  }

  const messyRuleFps = new Map<string, number>();
  const messyAuditorHits = new Map<string, number>();
  const messyControls = Array.isArray(input.messyBenchmark?.controls)
    ? input.messyBenchmark!.controls!
    : [];
  for (const control of messyControls) {
    if ((control.findingsCount ?? 0) > 0 || control.passed === false) {
      for (const bc of control.topBugClasses ?? []) {
        addCounter(messyRuleFps, normalizeToken(bc), 1);
      }
    }
  }
  if (
    input.messyBenchmark?.auditorHitCounts &&
    typeof input.messyBenchmark.auditorHitCounts === 'object' &&
    !Array.isArray(input.messyBenchmark.auditorHitCounts)
  ) {
    for (const [aid, count] of Object.entries(input.messyBenchmark.auditorHitCounts)) {
      if (typeof count === 'number' && Number.isFinite(count) && count > 0) {
        addCounter(messyAuditorHits, normalizeToken(aid), count);
      }
    }
  }

  const fpByRule = new Map<string, RuleTrustEvidence>();
  const fps = input.fps ?? [];
  for (const fp of fps) {
    const ruleId = normalizeToken(fp.ruleId);
    if (!ruleId) continue;
    const seen =
      typeof fp.seenCount === 'number' && Number.isFinite(fp.seenCount) && fp.seenCount > 0
        ? fp.seenCount
        : 1;
    let bucket = fpByRule.get(ruleId);
    if (!bucket) {
      bucket = emptyEvidence();
      fpByRule.set(ruleId, bucket);
    }
    bucket.totalFpSeenCount += seen;
    const status = normalizeToken(fp.status);
    if (status === 'open' || status === 'confirmed-fix') {
      bucket.openFpCount += 1;
      bucket.activeFpSeenCount += seen;
    } else if (status === 'resolved') {
      bucket.resolvedFpCount += 1;
      const reportedMs = Date.parse(fp.reportedAt);
      const isRecent =
        recentFpWindowDays > 0 &&
        Number.isFinite(reportedMs) &&
        nowMs - reportedMs <= windowMs &&
        reportedMs <= nowMs + MS_PER_DAY;
      if (isRecent) {
        bucket.recentResolvedFpCount += 1;
        bucket.recentResolvedFpSeenCount += seen;
      }
    }
  }

  const rules: RuleTrustReceipt[] = [];
  let provenCount = 0;
  let probationCount = 0;
  let watchlistCount = 0;

  for (const entry of input.catalog) {
    const normRule = normalizeToken(entry.ruleId);
    const normAuditor = normalizeToken(entry.auditorId);
    const targetSingular = entry.scope === 'url' ? 'wild site' : 'wild repo';
    const targetCountNoun = entry.scope === 'url' ? 'wild site(s)' : 'wild repo(s)';
    const fpStats = fpByRule.get(normRule);

    const evidence: RuleTrustEvidence = {
      wildAuditorRuns: getOrInitCounter(auditorWildRuns, normAuditor),
      wildReportsFlagged: getOrInitCounter(ruleWildReportsFlagged, normRule),
      wildHits: getOrInitCounter(ruleWildHits, normRule),
      externalBenchmarkMatches: getOrInitCounter(extMatches, normRule),
      externalBenchmarkFps: getOrInitCounter(extFps, normRule),
      externalBenchmarkMisses: getOrInitCounter(extMisses, normRule),
      messyControlFps: getOrInitCounter(messyRuleFps, normRule),
      openFpCount: fpStats?.openFpCount ?? 0,
      resolvedFpCount: fpStats?.resolvedFpCount ?? 0,
      recentResolvedFpCount: fpStats?.recentResolvedFpCount ?? 0,
      activeFpSeenCount: fpStats?.activeFpSeenCount ?? 0,
      recentResolvedFpSeenCount: fpStats?.recentResolvedFpSeenCount ?? 0,
      totalFpSeenCount: fpStats?.totalFpSeenCount ?? 0
    };

    const reasons: string[] = [];
    let tier: RuleTrustTier;

    const auditorMessyHits = getOrInitCounter(messyAuditorHits, normAuditor);
    const hasWatchlistSignal =
      evidence.openFpCount > 0 ||
      evidence.externalBenchmarkFps > 0 ||
      evidence.messyControlFps > 0 ||
      evidence.recentResolvedFpSeenCount >= recentResolvedWatchlistMinSeen;

    if (hasWatchlistSignal) {
      tier = 'watchlist';
      if (evidence.openFpCount > 0) {
        reasons.push(
          `${evidence.openFpCount} active false-positive report(s) (${evidence.activeFpSeenCount} seen)`
        );
      }
      if (evidence.externalBenchmarkFps > 0) {
        reasons.push(`${evidence.externalBenchmarkFps} external benchmark false positive(s)`);
      }
      if (evidence.messyControlFps > 0) {
        reasons.push(`${evidence.messyControlFps} messy-corpus clean control hit(s)`);
      }
      if (evidence.recentResolvedFpSeenCount >= recentResolvedWatchlistMinSeen) {
        reasons.push(
          `${evidence.recentResolvedFpSeenCount} recent resolved FP occurrence(s) within ${recentFpWindowDays}d cooling window`
        );
      }
      reasons.push('Hard P0 safety rail preserved; softened on same-severity tie-breaks');
    } else if (
      evidence.wildAuditorRuns > 0 &&
      (evidence.wildReportsFlagged > 0 || evidence.externalBenchmarkMatches > 0)
    ) {
      tier = 'proven';
      reasons.push(`auditor exercised on ${evidence.wildAuditorRuns} ${targetCountNoun}`);
      if (evidence.wildReportsFlagged > 0) {
        reasons.push(
          `fired on ${evidence.wildReportsFlagged} wild report(s) (${evidence.wildHits} hit(s))`
        );
      }
      if (evidence.externalBenchmarkMatches > 0) {
        reasons.push(`matched ${evidence.externalBenchmarkMatches} external benchmark case(s)`);
      }
      if (auditorMessyHits > 0 && evidence.messyControlFps === 0) {
        reasons.push(`note: auditor recorded ${auditorMessyHits} messy-corpus hit(s)`);
      }
    } else {
      tier = 'probation';
      if (evidence.wildAuditorRuns === 0 && evidence.externalBenchmarkMatches === 0) {
        reasons.push(`0 ${targetSingular} runs and 0 external benchmark matches yet`);
      } else if (evidence.wildAuditorRuns === 0) {
        reasons.push(
          `matched ${evidence.externalBenchmarkMatches} external benchmark case(s), but 0 ${targetSingular} runs yet`
        );
      } else {
        reasons.push(
          `auditor ran on ${evidence.wildAuditorRuns} ${targetCountNoun}, but rule has 0 wild fires and 0 benchmark matches yet`
        );
      }
      reasons.push('experimental: cannot own headline blocker slot or fail a build solo');
    }

    if (tier === 'proven') provenCount += 1;
    else if (tier === 'watchlist') watchlistCount += 1;
    else probationCount += 1;

    const meta = TRUST_TIER_METADATA[tier];
    rules.push({
      ruleId: entry.ruleId,
      auditorId: entry.auditorId,
      scope: entry.scope,
      tier,
      label: meta.label,
      trustWeight: meta.trustWeight,
      canOwnHeadlineBlocker: meta.canOwnHeadlineBlocker,
      canFailSolo: meta.canFailSolo,
      hardP0SafetyRail: true,
      evidence,
      reasons
    });
  }

  const tierOrder: Record<RuleTrustTier, number> = { watchlist: 0, probation: 1, proven: 2 };
  rules.sort((a, b) => {
    const td = tierOrder[a.tier] - tierOrder[b.tier];
    if (td !== 0) return td;
    const aid = a.auditorId.localeCompare(b.auditorId);
    if (aid !== 0) return aid;
    return a.ruleId.localeCompare(b.ruleId);
  });

  return {
    schemaVersion: '1.0.0',
    generatedAt: new Date(nowMs).toISOString(),
    summary: {
      totalRules: rules.length,
      provenCount,
      probationCount,
      watchlistCount,
      wildReportsScanned: wildReports.length,
      externalCasesScanned: extCases.length,
      messyControlsScanned: messyControls.length,
      fpEntriesScanned: fps.length
    },
    rules,
    warnings: [...(input.warnings ?? [])]
  };
}

/**
 * Non-destructively ranks and gates findings using a RuleTrustLedger.
 * - Never drops or silently mutes any finding.
 * - Preserves the Hard P0 Safety Rail so critical findings stay visible and unmuted.
 * - Softens `watchlist` rules on same-severity tie-breaks behind `proven`.
 * - Prevents `probation` rules from taking the #1 headline blocker slot or failing a build solo.
 */
export function applyRuleTrustGating(
  findings: readonly AuditFinding[],
  ledger: RuleTrustLedger
): RuleTrustGatingResult {
  const byRule = new Map<string, RuleTrustReceipt>();
  for (const r of ledger.rules) {
    byRule.set(normalizeToken(r.ruleId), r);
  }

  const annotated: AnnotatedTrustFinding[] = findings.map((finding) => {
    const receipt = byRule.get(normalizeToken(finding.bugClass));
    const tier: RuleTrustTier = receipt?.tier ?? 'probation';
    const meta = TRUST_TIER_METADATA[tier];
    const normSeverity = String(finding.severity ?? '').trim().toUpperCase();
    const isP0 = normSeverity === 'P0';
    return {
      finding,
      trustTier: tier,
      trustLabel: meta.label,
      trustWeight: meta.trustWeight,
      hardP0SafetyRailApplied: isP0,
      experimentalOnly: tier === 'probation',
      watchlistTriageFlag: tier === 'watchlist'
    };
  });

  annotated.sort((a, b) => {
    const sevDiff =
      (SEVERITY_RANK[String(b.finding.severity ?? '').trim().toUpperCase()] ?? 0) -
      (SEVERITY_RANK[String(a.finding.severity ?? '').trim().toUpperCase()] ?? 0);
    if (sevDiff !== 0) return sevDiff;
    const tierDiff = TIER_RANK[b.trustTier] - TIER_RANK[a.trustTier];
    if (tierDiff !== 0) return tierDiff;
    return a.finding.id.localeCompare(b.finding.id);
  });

  const nonProbationBlocking = annotated.filter((item) => {
    const sev = String(item.finding.severity ?? '').trim().toUpperCase();
    return !item.experimentalOnly && (sev === 'P0' || sev === 'P1');
  });
  const headlineBlocker = nonProbationBlocking[0] ?? null;

  const experimentalAdvisoryFindings = annotated.filter((item) => item.experimentalOnly);
  const watchlistFindings = annotated.filter((item) => item.watchlistTriageFlag);
  const hardP0SafetyRailCount = annotated.filter((item) => item.hardP0SafetyRailApplied).length;
  const p0ProbationReviewRequired = experimentalAdvisoryFindings.some(
    (item) => item.hardP0SafetyRailApplied
  );

  // If the only blocking findings come from probation rules, do not fail a stranger's build solo.
  const wouldFailBuildSolo = nonProbationBlocking.length > 0;

  return {
    rankedFindings: annotated,
    headlineBlocker,
    experimentalAdvisoryFindings,
    watchlistFindings,
    wouldFailBuildSolo,
    p0ProbationReviewRequired,
    hardP0SafetyRailCount
  };
}

function readJsonIfExists<T>(filePath: string, label: string, warnings: string[]): T | null {
  if (!fs.existsSync(filePath)) {
    warnings.push(`${label} not found at ${filePath}`);
    return null;
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      warnings.push(`${label} at ${filePath} is not a JSON object`);
      return null;
    }
    return parsed as T;
  } catch (err) {
    warnings.push(
      `Failed to parse ${label} at ${filePath}: ${err instanceof Error ? err.message : String(err)}`
    );
    return null;
  }
}

function resolveWildReportsDirs(
  options: LoadRuleTrustLedgerOptions,
  warnings: string[]
): string[] {
  const hasExplicit = options.reportsDir !== undefined || options.reportsDirs !== undefined;
  const rawList: string[] = hasExplicit
    ? [
        ...(options.reportsDir !== undefined ? [options.reportsDir] : []),
        ...(options.reportsDirs ?? [])
      ]
    : [...DEFAULT_WILD_REPORTS_DIRS];

  const deduped: string[] = [];
  const seen = new Set<string>();
  const isWin = process.platform === 'win32';
  for (const raw of rawList) {
    const trimmed = typeof raw === 'string' ? raw.trim() : '';
    if (!trimmed) {
      if (hasExplicit) {
        warnings.push('Ignored empty wild reports directory path');
      }
      continue;
    }
    const resolved = path.resolve(trimmed);
    let canonical = resolved;
    try {
      canonical = fs.realpathSync(resolved);
    } catch {
      // Directory may not exist yet; keep resolved path so the caller emits the not-found warning.
    }
    const key = isWin ? canonical.toLowerCase() : canonical;
    if (seen.has(key)) continue;
    seen.add(key);
    deduped.push(resolved);
  }
  if (hasExplicit && deduped.length === 0) {
    warnings.push('No valid wild reports directories specified; 0 wild reports scanned');
  }
  return deduped;
}

export interface LoadRuleTrustLedgerOptions extends RuleTrustComputeOptions {
  exchangeDir?: string;
  /** Single wild-reports directory override (when set without reportsDirs, scans only this dir). */
  reportsDir?: string;
  /** Explicit list of wild-reports directories to scan. Defaults to both repo + web corpus dirs. */
  reportsDirs?: readonly string[];
  messyBenchmarkPath?: string;
  externalBenchmarkPath?: string;
  catalog?: readonly RuleTrustCatalogEntry[];
}

export async function loadRuleTrustLedger(
  options: LoadRuleTrustLedgerOptions = {}
): Promise<RuleTrustLedger> {
  const warnings: string[] = [];
  const exchangeDir = path.resolve(options.exchangeDir ?? 'audit-exchange');
  const reportsDirs = resolveWildReportsDirs(options, warnings);
  const messyPath = path.resolve(
    options.messyBenchmarkPath ?? path.join('calibration', 'messyCorpusBenchmark.json')
  );
  const externalPath = path.resolve(
    options.externalBenchmarkPath ?? path.join('calibration', 'externalBenchmark.json')
  );

  let catalog: readonly RuleTrustCatalogEntry[];
  if (options.catalog) {
    catalog = options.catalog;
  } else {
    const auditors = await discoverAuditors();
    const entries: RuleTrustCatalogEntry[] = [];
    const seen = new Set<string>();
    for (const auditor of auditors) {
      for (const bugClass of auditor.bugClasses) {
        if (seen.has(bugClass)) continue;
        seen.add(bugClass);
        entries.push({
          ruleId: bugClass,
          auditorId: auditor.id,
          scope: auditor.scope
        });
      }
    }
    catalog = entries;
  }
  let fpEntries: readonly FalsePositiveProposal[] = [];
  try {
    const fpInbox = loadFalsePositiveInbox(exchangeDir);
    if (!fpInbox) {
      warnings.push(`fp-inbox.json not found or empty in ${exchangeDir}`);
    } else {
      fpEntries = fpInbox.fps;
    }
  } catch (err) {
    warnings.push(
      `Failed to load fp-inbox.json in ${exchangeDir}: ${err instanceof Error ? err.message : String(err)}`
    );
  }
  const externalBenchmark = readJsonIfExists<ExternalBenchmarkLite>(
    externalPath,
    'externalBenchmark',
    warnings
  );
  const messyBenchmark = readJsonIfExists<MessyBenchmarkLite>(
    messyPath,
    'messyCorpusBenchmark',
    warnings
  );

  const wildReports: WildReportLite[] = [];
  const seenReportFiles = new Set<string>();
  const isWin = process.platform === 'win32';
  for (const reportsDir of reportsDirs) {
    if (!fs.existsSync(reportsDir)) {
      warnings.push(`Wild reports directory not found at ${reportsDir}`);
      continue;
    }
    let isDir = false;
    try {
      isDir = fs.statSync(reportsDir).isDirectory();
    } catch (err) {
      warnings.push(
        `Failed to inspect wild reports directory at ${reportsDir}: ${err instanceof Error ? err.message : String(err)}`
      );
      continue;
    }
    if (!isDir) {
      warnings.push(`Wild reports path is not a directory: ${reportsDir}`);
      continue;
    }
    let entries: fs.Dirent[];
    try {
      entries = fs
        .readdirSync(reportsDir, { withFileTypes: true })
        .filter((e) => e.name.toLowerCase().endsWith('.json') && (e.isFile() || e.isSymbolicLink()))
        .sort((a, b) => a.name.localeCompare(b.name));
    } catch (err) {
      warnings.push(
        `Failed to read wild reports directory at ${reportsDir}: ${err instanceof Error ? err.message : String(err)}`
      );
      continue;
    }
    for (const entry of entries) {
      const fullPath = path.join(reportsDir, entry.name);
      if (entry.isSymbolicLink()) {
        try {
          if (!fs.statSync(fullPath).isFile()) continue;
        } catch (err) {
          warnings.push(
            `Failed to inspect wildReport(${entry.name}) at ${fullPath}: ${err instanceof Error ? err.message : String(err)}`
          );
          continue;
        }
      }
      let canonicalFile = path.resolve(fullPath);
      try {
        canonicalFile = fs.realpathSync(fullPath);
      } catch {
        // Keep resolved path if realpath fails; readJsonIfExists will report any read error.
      }
      const fileKey = isWin ? canonicalFile.toLowerCase() : canonicalFile;
      if (seenReportFiles.has(fileKey)) continue;
      seenReportFiles.add(fileKey);
      const parsed = readJsonIfExists<AuditReport>(fullPath, `wildReport(${entry.name})`, warnings);
      if (parsed && (Array.isArray(parsed.results) || Array.isArray(parsed.findings))) {
        wildReports.push(parsed);
      }
    }
  }

  return computeRuleTrustTiers({
    catalog,
    fps: fpEntries,
    externalBenchmark,
    messyBenchmark,
    wildReports,
    warnings,
    options
  });
}

export function renderRuleTrustReportText(
  ledger: RuleTrustLedger,
  tierFilter?: RuleTrustTier
): string {
  const lines: string[] = [];
  const s = ledger.summary;
  lines.push('=== ProdWeld Rule Trust Tiers ===');
  lines.push(
    `Rules: ${s.totalRules} total | Proven: ${s.provenCount} | Watchlist: ${s.watchlistCount} | Probation: ${s.probationCount}`
  );
  lines.push(
    `Sources: ${s.wildReportsScanned} wild reports | ${s.externalCasesScanned} external benchmark cases | ${s.messyControlsScanned} messy controls | ${s.fpEntriesScanned} FP inbox entries`
  );
  lines.push(
    'Policy: Probation rules are experimental (no #1 headline blocker / no solo build fail). Hard P0 Safety Rail is always preserved.'
  );

  const filtered = tierFilter
    ? ledger.rules.filter((r) => r.tier === tierFilter)
    : ledger.rules;

  const showGroup = (tier: RuleTrustTier, maxRows: number): void => {
    const items = filtered.filter((r) => r.tier === tier);
    if (items.length === 0) return;
    lines.push('');
    lines.push(`--- ${TRUST_TIER_METADATA[tier].label} (${items.length}) ---`);
    for (const item of items.slice(0, maxRows)) {
      lines.push(`  [${item.auditorId}] ${item.ruleId} — ${item.reasons[0] ?? 'no signal'}`);
    }
    if (items.length > maxRows) {
      lines.push(`  ... and ${items.length - maxRows} more (pass --json for full list)`);
    }
  };

  if (tierFilter) {
    showGroup(tierFilter, filtered.length);
  } else {
    showGroup('watchlist', 20);
    showGroup('probation', 15);
    showGroup('proven', 15);
  }

  if (ledger.warnings.length > 0) {
    lines.push('');
    lines.push(`Warnings (${ledger.warnings.length}):`);
    for (const w of ledger.warnings.slice(0, 10)) {
      lines.push(`  - ${w}`);
    }
  }

  return lines.join('\n');
}
