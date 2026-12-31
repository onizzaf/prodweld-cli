import fs from 'node:fs';
import path from 'node:path';
import type { AuditFinding, AuditReport } from '../types.js';
import {
  clusterCweTrends,
  type ArcBeaconSummary,
  type CweInputItem
} from '../feeds/cweTrendFeed.js';
import { buildVirtualPatchPlan } from './virtualPatchPlanner.js';

export interface AutonomousLoopAdvisorySummary {
  id: string;
  packageName: string;
  severity: string;
  fixAvailable?: boolean;
  fixedIn?: string;
  activelyExploited: boolean;
}

export interface AutonomousLoopSummary {
  generatedAt: string;
  osvAndKev: {
    available: boolean;
    patchedCount: number;
    unpatchedCount: number;
    activelyExploitedCount: number;
    lastCheckedAt?: string;
    advisories: AutonomousLoopAdvisorySummary[];
  };
  ossMining: {
    watchlistPath?: string;
    watchlistTargetCount: number;
    minedClusters: number;
    minedProposals: number;
    lastRunAt?: string;
  };
  weldLab: {
    available: boolean;
    targetId?: string;
    pairsEvaluated?: number;
    recallCatchRate?: number;
    blindSpotsFound?: number;
    generatedAt?: string;
  };
  fuzz: {
    available: boolean;
    lastSeed?: string;
    totalFindings: number;
    authBoundaryLeaks: number;
    lastRunAt?: string;
  };
  patches: {
    virtualPatchCount: number;
    unpatchedCvePlans: number;
    reproVerifiedAccepted: number;
    reproVerifiedRejected: number;
    lastUpdatedAt?: string;
  };
  evolutionSchedule: {
    workflowPath: string;
    exists: boolean;
    cron: string;
    draftPrBranch: string;
    draftPrOnly: boolean;
  };
  beacon?: ArcBeaconSummary;
}

export interface BuildAutonomousLoopSummaryOptions {
  repoRoot?: string;
  exchangeDir?: string;
  latestReport?: AuditReport;
  beacon?: ArcBeaconSummary;
  now?: () => string;
}

const UNAVAILABLE_LOOKUP_IDS = new Set([
  'deps-cve-osv-unavailable',
  'deps-cve-audit-unavailable',
  'deps-cve-kev-unavailable'
]);

const WATCHLIST_REL_PATH = 'calibration/watchlists/oss-public.json';
const OSS_MINING_SUMMARY_REL_PATH = 'out/oss-mining/summary.json';
const REPRO_LOOP_SUMMARY_REL_PATH = 'out/repro-loop/summary.json';
const WORKFLOW_REL_PATH = '.github/workflows/prodweld-autonomous-evolution.yml';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readJsonSafe(filePath: string): Record<string, unknown> | null {
  try {
    if (!fs.existsSync(filePath)) return null;
    const raw = fs.readFileSync(filePath, 'utf8');
    const parsed: unknown = JSON.parse(raw);
    return isRecord(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function readTextSafe(filePath: string): string | null {
  try {
    if (!fs.existsSync(filePath)) return null;
    return fs.readFileSync(filePath, 'utf8');
  } catch {
    return null;
  }
}

function readNumber(obj: Record<string, unknown> | null, ...keys: string[]): number | undefined {
  if (!obj) return undefined;
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'number' && Number.isFinite(val)) return val;
  }
  return undefined;
}

function readString(obj: Record<string, unknown> | null, ...keys: string[]): string | undefined {
  if (!obj) return undefined;
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'string' && val.trim().length > 0) return val.trim();
  }
  return undefined;
}

function extractAdvisoryId(finding: AuditFinding): string {
  const evidenceMatch = /(?:^|,\s*)advisory=([^,\s]+)/i.exec(finding.evidence);
  if (evidenceMatch?.[1] && !/^https?:\/\//i.test(evidenceMatch[1])) {
    return evidenceMatch[1].trim();
  }
  const cveOrGhsa = /(CVE-\d{4}-\d+|GHSA-[a-z0-9-]+)/i.exec(
    `${finding.title} ${finding.detail} ${finding.evidence}`
  );
  if (cveOrGhsa?.[1]) return cveOrGhsa[1];
  return finding.id;
}

function extractPackageName(finding: AuditFinding): string {
  const evidenceMatch = /(?:^|,\s*)package=([^,\s]+)/i.exec(finding.evidence);
  if (evidenceMatch?.[1]) return evidenceMatch[1].trim();
  const titleMatch = /"([^"@\s]+)(?:@[^"\s]+)?"/.exec(finding.title);
  if (titleMatch?.[1]) return titleMatch[1].trim();
  return 'unknown';
}

function extractFixedIn(finding: AuditFinding): string | undefined {
  if (typeof finding.fixedIn === 'string' && finding.fixedIn.trim().length > 0) {
    return finding.fixedIn.trim();
  }
  const match = /(?:^|,\s*)fixedIn=([^,\s]+)/i.exec(finding.evidence);
  return match?.[1]?.trim();
}

function extractFixAvailable(finding: AuditFinding): boolean | undefined {
  if (typeof finding.fixAvailable === 'boolean') return finding.fixAvailable;
  const hasFalse = /\bfixAvailable=false\b/i.test(finding.evidence);
  const hasTrue = /\bfixAvailable=true\b/i.test(finding.evidence);
  if (hasFalse) return false;
  if (hasTrue) return true;
  return undefined;
}

function extractActivelyExploited(finding: AuditFinding): boolean {
  return finding.activelyExploited === true || /\bactivelyExploited=true\b/i.test(finding.evidence);
}

function summarizeOsvAndKev(latestReport: AuditReport | undefined): AutonomousLoopSummary['osvAndKev'] {
  if (!latestReport) {
    return {
      available: false,
      patchedCount: 0,
      unpatchedCount: 0,
      activelyExploitedCount: 0,
      advisories: []
    };
  }

  const advisories: AutonomousLoopAdvisorySummary[] = [];
  let patchedCount = 0;
  let unpatchedCount = 0;
  let activelyExploitedCount = 0;

  for (const finding of latestReport.findings) {
    if (UNAVAILABLE_LOOKUP_IDS.has(finding.id)) continue;
    const isAdvisory =
      finding.bugClass === 'known-dependency-cve' ||
      finding.fixAvailable !== undefined ||
      finding.activelyExploited === true;
    if (!isAdvisory) continue;

    const fixAvailable = extractFixAvailable(finding);
    const activelyExploited = extractActivelyExploited(finding);
    const fixedIn = extractFixedIn(finding);

    if (fixAvailable === true) {
      patchedCount += 1;
    } else if (fixAvailable === false) {
      unpatchedCount += 1;
    }
    if (activelyExploited) {
      activelyExploitedCount += 1;
    }

    advisories.push({
      id: extractAdvisoryId(finding),
      packageName: extractPackageName(finding),
      severity: finding.severity,
      ...(fixAvailable !== undefined ? { fixAvailable } : {}),
      ...(fixedIn !== undefined ? { fixedIn } : {}),
      activelyExploited
    });
  }

  const depResult = latestReport.results.find((r) => r.auditorId === 'dependencies');
  const depCveSkipped = depResult
    ? depResult.status === 'SKIP_WITH_REASON' ||
      (depResult.skippedBugClasses?.includes('known-dependency-cve') ?? false)
    : advisories.length === 0;
  const onlyUnavailableWarnings =
    advisories.length === 0 &&
    latestReport.findings.some((f) => UNAVAILABLE_LOOKUP_IDS.has(f.id));
  const available = !depCveSkipped && !onlyUnavailableWarnings;

  return {
    available,
    patchedCount,
    unpatchedCount,
    activelyExploitedCount,
    ...(available ? { lastCheckedAt: latestReport.generatedAt } : {}),
    advisories
  };
}

function summarizeFuzz(latestReport: AuditReport | undefined): AutonomousLoopSummary['fuzz'] {
  if (!latestReport) {
    return {
      available: false,
      totalFindings: 0,
      authBoundaryLeaks: 0
    };
  }

  const fuzzFindings = latestReport.findings.filter((f) => f.bugClass.startsWith('fuzz-'));
  const authBoundaryLeaks = fuzzFindings.filter(
    (f) => f.bugClass === 'fuzz-auth-boundary-leak'
  ).length;
  const lastSeed = fuzzFindings.find(
    (f) => typeof f.fuzzSeed === 'string' && f.fuzzSeed.trim().length > 0
  )?.fuzzSeed;
  const fuzzAuditorRan = latestReport.results.some(
    (r) => (r.auditorId === 'invariant-fuzzer' || r.auditorId.includes('fuzz')) && r.status !== 'SKIP_WITH_REASON'
  );
  const available = fuzzFindings.length > 0 || fuzzAuditorRan;

  return {
    available,
    ...(lastSeed !== undefined ? { lastSeed } : {}),
    totalFindings: fuzzFindings.length,
    authBoundaryLeaks,
    ...(available ? { lastRunAt: latestReport.generatedAt } : {})
  };
}

function summarizeOssMining(repoRoot: string): AutonomousLoopSummary['ossMining'] {
  const watchlistAbs = path.join(repoRoot, WATCHLIST_REL_PATH);
  const watchlist = readJsonSafe(watchlistAbs);
  const targets = watchlist && Array.isArray(watchlist.targets) ? watchlist.targets : [];

  const miningSummary = readJsonSafe(path.join(repoRoot, OSS_MINING_SUMMARY_REL_PATH));
  const minedClusters =
    readNumber(miningSummary, 'minedClusters', 'clusterCount', 'clusters') ?? 0;
  const minedProposals =
    readNumber(miningSummary, 'minedProposals', 'proposalCount', 'proposals') ?? 0;
  const lastRunAt = readString(miningSummary, 'lastRunAt', 'generatedAt', 'updatedAt');

  return {
    ...(watchlist ? { watchlistPath: WATCHLIST_REL_PATH } : {}),
    watchlistTargetCount: targets.length,
    minedClusters,
    minedProposals,
    ...(lastRunAt !== undefined ? { lastRunAt } : {})
  };
}

function summarizeWeldLab(repoRoot: string): AutonomousLoopSummary['weldLab'] {
  const reportsDir = path.join(repoRoot, 'calibration', 'reports');
  let entries: fs.Dirent[];
  try {
    if (!fs.existsSync(reportsDir)) {
      return { available: false };
    }
    entries = fs.readdirSync(reportsDir, { withFileTypes: true });
  } catch {
    return { available: false };
  }

  let best: { data: Record<string, unknown>; generatedAt: string; dirName: string } | null = null;

  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    const reportPath = path.join(reportsDir, entry.name, 'calibration-report.json');
    const data = readJsonSafe(reportPath);
    if (!data) continue;
    const generatedAt = readString(data, 'generatedAt') ?? '';
    if (
      best === null ||
      generatedAt > best.generatedAt ||
      (generatedAt === best.generatedAt && entry.name > best.dirName)
    ) {
      best = { data, generatedAt, dirName: entry.name };
    }
  }

  if (!best) {
    return { available: false };
  }

  const summary = isRecord(best.data.summary) ? best.data.summary : null;
  const targetId = readString(best.data, 'targetId');
  const pairsEvaluated =
    readNumber(summary, 'pairsReplayed', 'pairsEvaluated') ??
    readNumber(best.data, 'pairsEvaluated', 'pairsReplayed');
  const recallCatchRate =
    readNumber(summary, 'catchRatePct', 'recallCatchRate') ??
    readNumber(best.data, 'recallCatchRate', 'catchRatePct');
  const blindSpotsFound =
    readNumber(summary, 'blindSpotCandidateCount', 'blindSpotsFound') ??
    readNumber(best.data, 'blindSpotsFound', 'blindSpotCandidateCount');
  const generatedAt = best.generatedAt || undefined;

  return {
    available: true,
    ...(targetId !== undefined ? { targetId } : {}),
    ...(pairsEvaluated !== undefined ? { pairsEvaluated } : {}),
    ...(recallCatchRate !== undefined ? { recallCatchRate } : {}),
    ...(blindSpotsFound !== undefined ? { blindSpotsFound } : {}),
    ...(generatedAt !== undefined ? { generatedAt } : {})
  };
}

function summarizePatches(
  repoRoot: string,
  latestReport: AuditReport | undefined
): AutonomousLoopSummary['patches'] {
  const virtualPlan = latestReport ? buildVirtualPatchPlan(latestReport) : null;
  const reproSummary = readJsonSafe(path.join(repoRoot, REPRO_LOOP_SUMMARY_REL_PATH));

  const reproVerifiedAccepted =
    readNumber(reproSummary, 'reproVerifiedAccepted', 'acceptedCount', 'accepted') ?? 0;
  const reproVerifiedRejected =
    readNumber(reproSummary, 'reproVerifiedRejected', 'rejectedCount', 'rejected') ?? 0;
  const lastUpdatedAt = readString(reproSummary, 'lastUpdatedAt', 'updatedAt', 'generatedAt');

  return {
    virtualPatchCount: virtualPlan?.totalEligible ?? 0,
    unpatchedCvePlans: virtualPlan?.unpatchedCveCount ?? 0,
    reproVerifiedAccepted,
    reproVerifiedRejected,
    ...(lastUpdatedAt !== undefined ? { lastUpdatedAt } : {})
  };
}

function summarizeEvolutionSchedule(repoRoot: string): AutonomousLoopSummary['evolutionSchedule'] {
  const workflowAbs = path.join(repoRoot, WORKFLOW_REL_PATH);
  const content = readTextSafe(workflowAbs);
  if (content === null) {
    return {
      workflowPath: WORKFLOW_REL_PATH,
      exists: false,
      cron: '',
      draftPrBranch: '',
      draftPrOnly: false
    };
  }

  const cronMatch = /^\s*-\s*cron\s*:\s*['"]?([^'"\r\n]+)['"]?/m.exec(content);
  const branchMatch =
    /^\s*(?:branch|draft-pr-branch|DRAFT_PR_BRANCH)\s*:\s*['"]?([^'"\r\n]+)['"]?/m.exec(content) ??
    /git\s+checkout\s+-B\s+['"]?([^\s'"]+)['"]?/i.exec(content);
  let draftPrBranch = branchMatch?.[1]?.trim() ?? '';
  const varRefMatch = /^\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))$/.exec(
    draftPrBranch
  );
  if (varRefMatch) {
    const varName = varRefMatch[1] ?? varRefMatch[2]!;
    const assignRe = new RegExp(
      `^\\s*(?:export\\s+)?${varName}\\s*=\\s*['"]?([^'"\\r\\n]+)['"]?\\s*$`,
      'm'
    );
    const assignMatch = assignRe.exec(content);
    draftPrBranch = assignMatch?.[1]?.trim() ?? '';
  }
  const draftPrOnly =
    /^\s*draft\s*:\s*true\b/im.test(content) ||
    /^\s*draft-pr-only\s*:\s*true\b/im.test(content) ||
    /\bgh\s+pr\s+create\b[^\r\n]*--draft\b/i.test(content);

  return {
    workflowPath: WORKFLOW_REL_PATH,
    exists: true,
    cron: cronMatch?.[1]?.trim() ?? '',
    draftPrBranch,
    draftPrOnly
  };
}

function buildOfflineReportBeaconFallback(
  latestReport: AuditReport | undefined,
  now: () => string
): ArcBeaconSummary {
  if (!latestReport || latestReport.findings.length === 0) {
    return { available: false, topCwes: [], recentReleases: [] };
  }
  const items: CweInputItem[] = [];
  const publishedAt = latestReport.generatedAt || now();
  for (const finding of latestReport.findings) {
    const hay = `${finding.title} ${finding.detail} ${finding.evidence}`;
    const matches = hay.match(/\bCWE-\d+\b/gi);
    if (!matches || matches.length === 0) continue;
    items.push({
      id: finding.id,
      cweIds: matches,
      publishedAt
    });
  }
  const topCwes = items.length > 0 ? clusterCweTrends(items, 90, now).slice(0, 10) : [];
  return {
    available: false,
    topCwes,
    recentReleases: []
  };
}

export const ARC_BEACON_SNAPSHOT_FILE = 'arc-beacon-snapshot.json';

export function loadArcBeaconSnapshot(exchangeDir: string): ArcBeaconSummary | undefined {
  const filePath = path.join(exchangeDir, ARC_BEACON_SNAPSHOT_FILE);
  const parsed = readJsonSafe(filePath) as Partial<ArcBeaconSummary> | null;
  if (!parsed || typeof parsed !== 'object') return undefined;
  if (!Array.isArray(parsed.topCwes) || !Array.isArray(parsed.recentReleases)) return undefined;
  return {
    available: Boolean(parsed.available),
    ...(typeof parsed.windowDays === 'number' ? { windowDays: parsed.windowDays } : {}),
    ...(typeof parsed.fetchedAt === 'string' ? { fetchedAt: parsed.fetchedAt } : {}),
    topCwes: parsed.topCwes,
    recentReleases: parsed.recentReleases,
    ...(typeof parsed.unavailableReason === 'string'
      ? { unavailableReason: parsed.unavailableReason }
      : {})
  };
}

export function saveArcBeaconSnapshot(
  exchangeDir: string,
  summary: ArcBeaconSummary
): string {
  fs.mkdirSync(exchangeDir, { recursive: true });
  const filePath = path.join(exchangeDir, ARC_BEACON_SNAPSHOT_FILE);
  fs.writeFileSync(filePath, `${JSON.stringify(summary, null, 2)}\n`, 'utf8');
  return filePath;
}

export function buildAutonomousLoopSummary(
  opts: BuildAutonomousLoopSummaryOptions = {}
): AutonomousLoopSummary {
  const now = opts.now ?? (() => new Date().toISOString());
  const repoRoot = opts.repoRoot ?? process.cwd();
  const exchangeDir = opts.exchangeDir ?? path.join(repoRoot, 'audit-exchange');
  const cachedBeacon = opts.beacon ? undefined : loadArcBeaconSnapshot(exchangeDir);

  return {
    generatedAt: now(),
    osvAndKev: summarizeOsvAndKev(opts.latestReport),
    ossMining: summarizeOssMining(repoRoot),
    weldLab: summarizeWeldLab(repoRoot),
    fuzz: summarizeFuzz(opts.latestReport),
    patches: summarizePatches(repoRoot, opts.latestReport),
    evolutionSchedule: summarizeEvolutionSchedule(repoRoot),
    beacon: opts.beacon ?? cachedBeacon ?? buildOfflineReportBeaconFallback(opts.latestReport, now)
  };
}
