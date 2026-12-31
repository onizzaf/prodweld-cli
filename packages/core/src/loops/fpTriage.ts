import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { analyzeAuditorTestCoverage } from '../auditors/repo/falseGreen.auditor.js';
import {
  loadFalsePositiveInbox,
  renderFpBacklogMarkdown,
  sortFpsForQueue,
  type FalsePositiveInboxLedger
} from '../exchange/fpQueue.js';
import { resolveExchangeDir } from '../exchange/gapQueue.js';
import {
  AUDIT_EXCHANGE_SCHEMA_VERSION,
  type ExchangeSeverity,
  type FalsePositiveProposal
} from '../exchange/schema.js';
import { discoverAuditorEntries } from '../registry/auditorLoader.js';
import {
  mapAuditorIdToProprietaryName,
  sanitizeTextForWeldShield
} from '../report/sanitization.js';
import type { AuditReport, ProdWeldAuditor } from '../types.js';

const SEVERITY_WEIGHT: Readonly<Record<ExchangeSeverity, number>> = {
  P0: 3,
  P1: 2,
  P2: 1
};

const SEVERITY_RANK: Readonly<Record<ExchangeSeverity, number>> = {
  P0: 0,
  P1: 1,
  P2: 2
};

export interface FpTriageCluster {
  clusterId: string;
  auditorId: string;
  proprietaryName: string;
  bugClass: string;
  severity: ExchangeSeverity;
  sources: Array<'fp-inbox' | 'wild-corpus-outlier' | 'messy-corpus-outlier'>;
  inboxFpIds: string[];
  inboxSeenCount: number;
  wildReposHit: number;
  wildReposTotal: number;
  wildRepoHitRate: number;
  totalHits: number;
  priorityScore: number;
  isWildOutlier: boolean;
  auditorFilePath?: string;
  testFilePath?: string;
  anonymizedEvidenceSamples: string[];
  cleanControlFixBrief: string;
}

export interface FpTriagePlan {
  schemaVersion: 'fp-triage-plan/v1';
  generatedAt: string;
  exchangeDir: string;
  reportsDir?: string;
  messyBenchmarkPath?: string;
  wildOutlierThreshold: number;
  openInboxFpCount: number;
  wildReportsScanned: number;
  wildTotalConfirmedFindings: number;
  wildOutlierClusterCount: number;
  clusters: FpTriageCluster[];
  allWildRuleStats?: Array<{
    auditorId: string;
    bugClass: string;
    severity: ExchangeSeverity;
    reposHit: number;
    reposTotal: number;
    hitRatePct: number;
    totalHits: number;
  }>;
  planJsonPath?: string;
  planMarkdownPath?: string;
}

export interface BuildFpTriagePlanOptions {
  exchangeDir?: string;
  reportsDir?: string;
  messyBenchmarkPath?: string;
  rootDir?: string;
  outDir?: string;
  wildOutlierThreshold?: number;
  writeFiles?: boolean;
  auditors?: readonly ProdWeldAuditor[];
  now?: () => string;
}

export interface FpVerifyCloseGateSnapshot {
  messyOk: boolean;
  messyFalsePositives: number;
  messyDetail: string;
  ratchetOk: boolean;
  deltaYoudenJ: number | null;
  fpr: number | null;
  baselineFpr: number | null;
  ratchetDetail: string;
}

export interface VerifyCloseFpItemResult {
  fpId: string;
  auditorId: string;
  ruleId: string;
  alreadyResolved: boolean;
}

export interface VerifyCloseFpRefusalResult {
  fpId: string;
  auditorId: string;
  ruleId: string;
  reasons: string[];
}

export interface VerifyCloseFpResult {
  ok: boolean;
  exchangeDir: string;
  inboxPath: string;
  backlogPath: string;
  checkedCount: number;
  closed: VerifyCloseFpItemResult[];
  refused: VerifyCloseFpRefusalResult[];
  gates: FpVerifyCloseGateSnapshot;
  summary: string;
}

export interface VerifyCloseFpOptions {
  exchangeDir?: string;
  fpIds?: readonly string[];
  rootDir?: string;
  auditors?: readonly ProdWeldAuditor[];
  /** Optional test-file overrides keyed by auditorId (for deterministic unit testing). */
  testFileContentByAuditorId?: Readonly<Record<string, string>>;
  /** Optional callback to run paired regression tests for an auditor; defaults to running vitest on the test file when live CLI runs. */
  runPairedTests?: (auditorId: string, testFilePath: string) => { ok: boolean; detail?: string };
  /** Optional pre-evaluated bench:messy + benchRatchet gate results. */
  gateSnapshot?: FpVerifyCloseGateSnapshot;
  now?: () => string;
}

function writeUtf8Atomic(filePath: string, content: string): void {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2)}.tmp`;
  try {
    fs.writeFileSync(tmpPath, content, { encoding: 'utf8' });
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup failure
    }
    throw err;
  }
}

function resolveAuditorSourcePath(entryFilePath: string, rootDir: string): string {
  const absEntry = path.resolve(entryFilePath);
  if (fs.existsSync(absEntry)) return absEntry;
  const norm = absEntry.replace(/\\/g, '/');
  const marker = '/auditors/';
  const idx = norm.lastIndexOf(marker);
  if (idx >= 0) {
    const tail = norm.slice(idx + marker.length);
    const monorepoCandidate = path.join(rootDir, 'packages', 'core', 'src', 'auditors', ...tail.split('/'));
    if (fs.existsSync(monorepoCandidate)) return monorepoCandidate;
  }
  return absEntry;
}

export function parseBenchRatchetOutput(
  stdout: string,
  baseline?: { youdenJ?: number; fpr?: number }
): {
  ok: boolean;
  youdenJ: number | null;
  deltaYoudenJ: number | null;
  fpr: number | null;
  baselineFpr: number | null;
  detail: string;
} {
  const statusMatch = /\[WeldRatchet\s+(PASS|BLOCK)\]/i.exec(stdout);
  const jMatch = /\bYoudenJ=([0-9.]+)/i.exec(stdout);
  const fprMatch = /\bFPR=([0-9.]+)(%?)/i.exec(stdout);
  const deltaMatch = /\bdeltaJ=([+-]?[0-9.]+|null)/i.exec(stdout);

  const youdenJ = jMatch ? Number(jMatch[1]) : null;
  let fpr: number | null = null;
  if (fprMatch) {
    const rawVal = Number(fprMatch[1]);
    if (Number.isFinite(rawVal)) {
      fpr = fprMatch[2] === '%' ? rawVal / 100 : rawVal;
    }
  }
  let deltaYoudenJ: number | null = null;
  if (deltaMatch && deltaMatch[1]?.toLowerCase() !== 'null') {
    const parsedDelta = Number(deltaMatch[1]);
    if (Number.isFinite(parsedDelta)) deltaYoudenJ = parsedDelta;
  } else if (youdenJ !== null && typeof baseline?.youdenJ === 'number') {
    deltaYoudenJ = Number((youdenJ - baseline.youdenJ).toFixed(6));
  }
  const baselineFpr = typeof baseline?.fpr === 'number' ? baseline.fpr : null;

  if (!statusMatch || statusMatch[1]?.toUpperCase() !== 'PASS') {
    return {
      ok: false,
      youdenJ,
      deltaYoudenJ,
      fpr,
      baselineFpr,
      detail: `benchRatchet did not report PASS (status=${statusMatch?.[1] ?? 'missing'}, deltaYoudenJ=${String(deltaYoudenJ)}, fpr=${String(fpr)})`
    };
  }
  if (fpr === null) {
    return {
      ok: false,
      youdenJ,
      deltaYoudenJ,
      fpr: null,
      baselineFpr,
      detail: 'benchRatchet output missing parseable FPR metric (failing closed).'
    };
  }
  const fprCeiling = baselineFpr ?? 0.05;
  const ok = (deltaYoudenJ === null || deltaYoudenJ >= 0) && fpr <= fprCeiling;
  const detail = ok
    ? `benchRatchet PASS (YoudenJ=${youdenJ ?? 'n/a'}, deltaYoudenJ=${deltaYoudenJ ?? 0}, fpr=${fpr} <= ${fprCeiling})`
    : `benchRatchet FAILED (deltaYoudenJ=${String(deltaYoudenJ)}, fpr=${fpr}, baselineFpr=${fprCeiling})`;
  return { ok, youdenJ, deltaYoudenJ, fpr, baselineFpr, detail };
}

function collectJsonFiles(dirPath: string): string[] {
  if (!dirPath || !fs.existsSync(dirPath)) return [];
  const out: string[] = [];
  const walk = (cur: string): void => {
    for (const entry of fs.readdirSync(cur, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        if (entry.name === 'node_modules' || entry.name === '.git') continue;
        walk(path.join(cur, entry.name));
      } else if (entry.isFile() && entry.name.endsWith('.json')) {
        out.push(path.join(cur, entry.name));
      }
    }
  };
  walk(dirPath);
  return out.sort();
}

function isAuditReportJson(raw: unknown): raw is AuditReport {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return false;
  const obj = raw as Record<string, unknown>;
  return Array.isArray(obj.findings) && typeof obj.schemaVersion === 'string';
}

function worstSeverity(a: ExchangeSeverity, b: ExchangeSeverity): ExchangeSeverity {
  return SEVERITY_RANK[a] <= SEVERITY_RANK[b] ? a : b;
}

function buildFixBrief(cluster: {
  auditorId: string;
  proprietaryName: string;
  bugClass: string;
  severity: ExchangeSeverity;
  auditorFilePath?: string;
  testFilePath?: string;
  wildReposHit: number;
  wildReposTotal: number;
  inboxFpIds: string[];
}): string {
  const scopeNote =
    cluster.wildReposTotal > 0 && cluster.wildReposHit > 0
      ? `Observed across ${cluster.wildReposHit}/${cluster.wildReposTotal} wild OSS repos (${Math.round((cluster.wildReposHit / cluster.wildReposTotal) * 100)}%). `
      : '';
  const targetFile = cluster.auditorFilePath ?? `packages/core/src/auditors/**/${cluster.auditorId}.auditor.ts`;
  const testFile = cluster.testFilePath ?? targetFile.replace(/\.auditor\.ts$/, '.auditor.test.ts');
  const closeCmd =
    cluster.inboxFpIds.length > 0
      ? `node dist/prodweld-ops.mjs fp:verify-close --ids ${cluster.inboxFpIds.join(',')}`
      : `npm.cmd run bench:messy && npx.cmd tsx scripts/benchRatchet.ts --weld-sentinel`;
  return (
    `${scopeNote}Tighten \`${cluster.bugClass}\` (${cluster.severity}) in ${cluster.proprietaryName} (\`${targetFile}\`): ` +
    `add a paired clean-control PASS test (0 findings) and preserve the planted-defect FAIL test in \`${testFile}\`, then verify with \`${closeCmd}\`.`
  );
}

export function renderFpTriagePlanMarkdown(plan: FpTriagePlan): string {
  const lines: string[] = [
    '# ProdWeld False-Positive Triage & Precision Plan (`fp:triage`)',
    '',
    `- **Generated:** ${plan.generatedAt}`,
    `- **Open Semantic FPs (\`fp-inbox.json\`):** ${plan.openInboxFpCount}`,
    `- **Wild Corpus Reports Scanned:** ${plan.wildReportsScanned} (${plan.wildTotalConfirmedFindings} confirmed findings)`,
    `- **Wild Outlier Threshold:** >${Math.round(plan.wildOutlierThreshold * 100)}% repo hit-rate (${plan.wildOutlierClusterCount} outlier cluster(s))`,
    `- **Total Ranked Triage Clusters:** ${plan.clusters.length}`,
    ''
  ];

  if (plan.clusters.length === 0) {
    lines.push('_0 open semantic FP clusters or wild >40% outlier rules detected._', '');
  } else {
    lines.push('## Ranked Precision Triage Clusters', '');
    lines.push('| Score | Sev | Auditor | Rule (`bugClass`) | Wild Repo Rate | Total Hits | Sources |');
    lines.push('| ---: | :---: | :--- | :--- | ---: | ---: | :--- |');
    for (const c of plan.clusters.slice(0, 25)) {
      const rateLabel =
        c.wildReposTotal > 0 && c.wildReposHit > 0
          ? `${Math.round(c.wildRepoHitRate * 100)}% (${c.wildReposHit}/${c.wildReposTotal})`
          : 'inbox-only';
      lines.push(
        `| **${c.priorityScore.toFixed(2)}** | ${c.severity} | ${c.proprietaryName} (\`${c.auditorId}\`) | \`${c.bugClass}\` | ${rateLabel} | ${c.totalHits} | ${c.sources.join(', ')} |`
      );
    }
    lines.push('', '## Actionable Clean-Control Fix Briefs', '');
    for (const c of plan.clusters.slice(0, 15)) {
      lines.push(`### [${c.severity}] ${c.proprietaryName} — \`${c.bugClass}\` (score ${c.priorityScore.toFixed(2)})`, '');
      lines.push(c.cleanControlFixBrief, '');
      if (c.anonymizedEvidenceSamples.length > 0) {
        lines.push('**Anonymized Evidence Samples:**');
        for (const sample of c.anonymizedEvidenceSamples.slice(0, 3)) {
          lines.push(`- ${sample}`);
        }
        lines.push('');
      }
    }
  }

  if (plan.allWildRuleStats && plan.allWildRuleStats.length > 0) {
    lines.push('## Wild Corpus Confirmed Findings Breakdown (Top 20 Rules)', '');
    lines.push('| Sev | Auditor | Rule (`bugClass`) | Repos Hit | Hit Rate | Total Hits |');
    lines.push('| :---: | :--- | :--- | ---: | ---: | ---: |');
    for (const row of plan.allWildRuleStats.slice(0, 20)) {
      lines.push(
        `| ${row.severity} | \`${row.auditorId}\` | \`${row.bugClass}\` | ${row.reposHit}/${row.reposTotal} | ${row.hitRatePct}% | ${row.totalHits} |`
      );
    }
    lines.push('');
  }

  return lines.join('\n');
}

export async function buildFpTriagePlan(
  options: BuildFpTriagePlanOptions = {}
): Promise<FpTriagePlan> {
  const now = options.now ?? (() => new Date().toISOString());
  const nowIso = now();
  const rootDir = path.resolve(options.rootDir ?? process.cwd());
  const exchangeDir = resolveExchangeDir(options.exchangeDir);
  const reportsDir = options.reportsDir ? path.resolve(options.reportsDir) : undefined;
  const messyBenchmarkPath = options.messyBenchmarkPath
    ? path.resolve(options.messyBenchmarkPath)
    : path.join(rootDir, 'calibration', 'messyCorpusBenchmark.json');
  const outDir = path.resolve(options.outDir ?? path.join(exchangeDir, 'evolution-plan'));
  const wildOutlierThreshold = options.wildOutlierThreshold ?? 0.4;
  const writeFiles = options.writeFiles ?? true;

  const auditorEntries = await discoverAuditorEntries();
  const auditorFileById = new Map<string, string>();
  const ruleToAuditorId = new Map<string, string>();
  for (const entry of auditorEntries) {
    const resolvedAbs = resolveAuditorSourcePath(entry.filePath, rootDir);
    const rel = path.relative(rootDir, resolvedAbs).replace(/\\/g, '/');
    auditorFileById.set(entry.auditor.id, rel);
    for (const bc of entry.auditor.bugClasses) {
      if (!ruleToAuditorId.has(bc)) {
        ruleToAuditorId.set(bc, entry.auditor.id);
      }
    }
  }

  interface MutableCluster {
    auditorId: string;
    bugClass: string;
    severity: ExchangeSeverity;
    sources: Set<'fp-inbox' | 'wild-corpus-outlier' | 'messy-corpus-outlier'>;
    inboxFpIds: Set<string>;
    inboxSeenCount: number;
    wildReposHit: number;
    wildReposTotal: number;
    totalHits: number;
    samples: Set<string>;
  }

  const clustersMap = new Map<string, MutableCluster>();
  const getOrCreate = (
    auditorId: string,
    bugClass: string,
    severity: ExchangeSeverity
  ): MutableCluster => {
    const key = `${auditorId}::${bugClass}`;
    let cur = clustersMap.get(key);
    if (!cur) {
      cur = {
        auditorId,
        bugClass,
        severity,
        sources: new Set(),
        inboxFpIds: new Set(),
        inboxSeenCount: 0,
        wildReposHit: 0,
        wildReposTotal: 0,
        totalHits: 0,
        samples: new Set()
      };
      clustersMap.set(key, cur);
    } else {
      cur.severity = worstSeverity(cur.severity, severity);
    }
    return cur;
  };

  // 1. Open semantic FPs from audit-exchange/fp-inbox.json
  const fpInbox = loadFalsePositiveInbox(exchangeDir);
  const openFps = (fpInbox?.fps ?? []).filter(
    (fp) => fp.status === 'open' || fp.status === 'confirmed-fix'
  );
  for (const fp of openFps) {
    const c = getOrCreate(fp.auditorId, fp.ruleId, fp.severity);
    c.sources.add('fp-inbox');
    c.inboxFpIds.add(fp.fpId);
    c.inboxSeenCount += Math.max(1, fp.seenCount);
    c.totalHits += Math.max(1, fp.seenCount);
    const sample = sanitizeTextForWeldShield(`${fp.reason} (${fp.sanitizedSnippet})`, {
      redactPaths: [rootDir],
      rewriteToolNames: true
    }).slice(0, 180);
    if (sample) c.samples.add(sample);
  }

  // 2. Wild persisted reports from corpus-harvest (<reportsDir>/*.json)
  let wildReportsScanned = 0;
  let wildTotalConfirmedFindings = 0;
  const wildStatsMap = new Map<
    string,
    {
      auditorId: string;
      bugClass: string;
      severity: ExchangeSeverity;
      reposHit: Set<string>;
      totalHits: number;
      samples: Set<string>;
    }
  >();

  if (reportsDir && fs.existsSync(reportsDir)) {
    for (const file of collectJsonFiles(reportsDir)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as unknown;
        if (!isAuditReportJson(parsed)) continue;
        wildReportsScanned++;
        const repoKey = parsed.target?.label || path.basename(file, '.json');
        for (const f of parsed.findings) {
          wildTotalConfirmedFindings++;
          const key = `${f.auditorId}::${f.bugClass}`;
          let stat = wildStatsMap.get(key);
          if (!stat) {
            stat = {
              auditorId: f.auditorId,
              bugClass: f.bugClass,
              severity: f.severity,
              reposHit: new Set(),
              totalHits: 0,
              samples: new Set()
            };
            wildStatsMap.set(key, stat);
          } else {
            stat.severity = worstSeverity(stat.severity, f.severity);
          }
          stat.reposHit.add(repoKey);
          stat.totalHits += 1;
          if (stat.samples.size < 4) {
            const sample = sanitizeTextForWeldShield(
              `[${repoKey}] ${f.title}: ${f.evidence}`,
              { redactPaths: [rootDir], rewriteToolNames: true }
            ).slice(0, 180);
            if (sample) stat.samples.add(sample);
          }
        }
      } catch {
        // ignore non-report JSON
      }
    }
  }

  const allWildRuleStats: NonNullable<FpTriagePlan['allWildRuleStats']> = [];
  for (const stat of wildStatsMap.values()) {
    const reposHit = stat.reposHit.size;
    const hitRate = wildReportsScanned > 0 ? reposHit / wildReportsScanned : 0;
    allWildRuleStats.push({
      auditorId: stat.auditorId,
      bugClass: stat.bugClass,
      severity: stat.severity,
      reposHit,
      reposTotal: wildReportsScanned,
      hitRatePct: Math.round(hitRate * 1000) / 10,
      totalHits: stat.totalHits
    });
    const existingKey = `${stat.auditorId}::${stat.bugClass}`;
    if (hitRate > wildOutlierThreshold || clustersMap.has(existingKey)) {
      const c = getOrCreate(stat.auditorId, stat.bugClass, stat.severity);
      if (hitRate > wildOutlierThreshold) {
        c.sources.add('wild-corpus-outlier');
      }
      c.wildReposHit = Math.max(c.wildReposHit, reposHit);
      c.wildReposTotal = Math.max(c.wildReposTotal, wildReportsScanned);
      c.totalHits += stat.totalHits;
      for (const s of stat.samples) c.samples.add(s);
    }
  }
  allWildRuleStats.sort(
    (a, b) =>
      b.hitRatePct - a.hitRatePct ||
      b.totalHits - a.totalHits ||
      a.bugClass.localeCompare(b.bugClass)
  );

  // 3. Messy-corpus >40% suspectedFpClusters from calibration/messyCorpusBenchmark.json
  if (fs.existsSync(messyBenchmarkPath)) {
    try {
      const messy = JSON.parse(fs.readFileSync(messyBenchmarkPath, 'utf8')) as {
        controls?: unknown[];
        suspectedFpClusters?: Array<{ bugClass?: string; repoHitCount?: number }>;
      };
      const totalControls = Array.isArray(messy.controls) ? messy.controls.length : 0;
      for (const item of messy.suspectedFpClusters ?? []) {
        if (!item || typeof item.bugClass !== 'string' || !item.bugClass.trim()) continue;
        const bugClass = item.bugClass.trim();
        const repoHitCount = typeof item.repoHitCount === 'number' ? item.repoHitCount : 1;
        const auditorId = ruleToAuditorId.get(bugClass) ?? 'unknown';
        const c = getOrCreate(auditorId, bugClass, 'P1');
        c.sources.add('messy-corpus-outlier');
        c.wildReposHit = Math.max(c.wildReposHit, repoHitCount);
        c.wildReposTotal = Math.max(c.wildReposTotal, Math.max(totalControls, repoHitCount));
        c.totalHits = Math.max(c.totalHits, repoHitCount);
        c.samples.add(
          sanitizeTextForWeldShield(
            `bench:messy flagged "${bugClass}" across ${repoHitCount}/${Math.max(totalControls, repoHitCount)} repos (>40% outlier threshold).`,
            { redactPaths: [rootDir] }
          )
        );
      }
    } catch {
      // ignore malformed optional messy benchmark file
    }
  }

  // 4. Score and rank clusters by (wild repo hit-rate x severity x total hits)
  const clusters: FpTriageCluster[] = [...clustersMap.values()].map((raw) => {
    const wildRepoHitRate =
      raw.wildReposTotal > 0 ? Number((raw.wildReposHit / raw.wildReposTotal).toFixed(4)) : 0;
    const effectiveRate =
      wildRepoHitRate > 0
        ? wildRepoHitRate
        : Math.min(1, Math.max(0.25, raw.inboxSeenCount * 0.25));
    const sevWeight = SEVERITY_WEIGHT[raw.severity];
    const priorityScore = Number((effectiveRate * sevWeight * Math.max(1, raw.totalHits)).toFixed(2));
    const auditorFilePath = auditorFileById.get(raw.auditorId);
    const testFilePath = auditorFilePath
      ? auditorFilePath.replace(/\.auditor\.(ts|tsx|js|jsx|mts|mjs)$/i, '.auditor.test.$1')
      : undefined;
    const proprietaryName = mapAuditorIdToProprietaryName(raw.auditorId);
    const inboxFpIds = [...raw.inboxFpIds].sort();
    const isWildOutlier =
      raw.sources.has('wild-corpus-outlier') || raw.sources.has('messy-corpus-outlier');

    return {
      clusterId: `${raw.auditorId}::${raw.bugClass}`,
      auditorId: raw.auditorId,
      proprietaryName,
      bugClass: raw.bugClass,
      severity: raw.severity,
      sources: [...raw.sources].sort(),
      inboxFpIds,
      inboxSeenCount: raw.inboxSeenCount,
      wildReposHit: raw.wildReposHit,
      wildReposTotal: raw.wildReposTotal,
      wildRepoHitRate,
      totalHits: raw.totalHits,
      priorityScore,
      isWildOutlier,
      ...(auditorFilePath ? { auditorFilePath } : {}),
      ...(testFilePath ? { testFilePath } : {}),
      anonymizedEvidenceSamples: [...raw.samples].slice(0, 5),
      cleanControlFixBrief: buildFixBrief({
        auditorId: raw.auditorId,
        proprietaryName,
        bugClass: raw.bugClass,
        severity: raw.severity,
        ...(auditorFilePath ? { auditorFilePath } : {}),
        ...(testFilePath ? { testFilePath } : {}),
        wildReposHit: raw.wildReposHit,
        wildReposTotal: raw.wildReposTotal,
        inboxFpIds
      })
    };
  });

  clusters.sort(
    (a, b) =>
      b.priorityScore - a.priorityScore ||
      SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
      a.clusterId.localeCompare(b.clusterId)
  );

  const toPortablePath = (p: string): string => {
    const rel = path.relative(rootDir, p);
    if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
      return rel.split(path.sep).join('/');
    }
    if (!rel) return '.';
    return path.basename(p);
  };

  const plan: FpTriagePlan = {
    schemaVersion: 'fp-triage-plan/v1',
    generatedAt: nowIso,
    exchangeDir: toPortablePath(exchangeDir),
    ...(reportsDir ? { reportsDir: toPortablePath(reportsDir) } : {}),
    ...(fs.existsSync(messyBenchmarkPath)
      ? { messyBenchmarkPath: toPortablePath(messyBenchmarkPath) }
      : {}),
    wildOutlierThreshold,
    openInboxFpCount: openFps.length,
    wildReportsScanned,
    wildTotalConfirmedFindings,
    wildOutlierClusterCount: clusters.filter((c) => c.isWildOutlier).length,
    clusters,
    ...(allWildRuleStats.length > 0 ? { allWildRuleStats } : {})
  };

  if (writeFiles) {
    const planJsonPath = path.join(outDir, 'fp-triage-plan.json');
    const planMarkdownPath = path.join(outDir, 'FP_TRIAGE_PLAN.md');
    writeUtf8Atomic(planJsonPath, `${JSON.stringify(plan, null, 2)}\n`);
    writeUtf8Atomic(planMarkdownPath, renderFpTriagePlanMarkdown(plan));
    plan.planJsonPath = planJsonPath;
    plan.planMarkdownPath = planMarkdownPath;
  }

  return plan;
}

export function resolveFpGateToolInvocation(
  tool: 'npm' | 'tsx' | 'vitest',
  args: readonly string[],
  rootDir: string,
  platform: NodeJS.Platform = process.platform
): { file: string; args: string[] } {
  if (tool === 'npm') {
    if (platform === 'win32') {
      const npmCli = path.join(path.dirname(process.execPath), 'node_modules', 'npm', 'bin', 'npm-cli.js');
      if (fs.existsSync(npmCli)) {
        return { file: process.execPath, args: [npmCli, ...args] };
      }
      return { file: process.env.ComSpec || 'cmd.exe', args: ['/d', '/s', '/c', 'npm.cmd', ...args] };
    }
    return { file: 'npm', args: [...args] };
  }

  const localScript =
    tool === 'tsx'
      ? path.join(rootDir, 'node_modules', 'tsx', 'dist', 'cli.mjs')
      : path.join(rootDir, 'node_modules', 'vitest', 'vitest.mjs');
  if (fs.existsSync(localScript)) {
    return { file: process.execPath, args: [localScript, ...args] };
  }
  if (platform === 'win32') {
    return { file: process.env.ComSpec || 'cmd.exe', args: ['/d', '/s', '/c', 'npx.cmd', tool, ...args] };
  }
  return { file: 'npx', args: [tool, ...args] };
}

function evaluateDefaultLiveGates(rootDir: string): FpVerifyCloseGateSnapshot {
  const messyPath = path.join(rootDir, 'calibration', 'messyCorpusBenchmark.json');
  let messyOk = false;
  let messyFalsePositives = -1;
  let messyDetail = 'bench:messy did not pass with 0 FPs.';

  try {
    const messyInv = resolveFpGateToolInvocation('npm', ['run', 'bench:messy'], rootDir);
    execFileSync(messyInv.file, messyInv.args, {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 120_000,
      windowsHide: true
    });
    if (fs.existsSync(messyPath)) {
      const messy = JSON.parse(fs.readFileSync(messyPath, 'utf8')) as {
        offlineFalsePositives?: number;
        offlineControlsCount?: number;
      };
      messyFalsePositives = typeof messy.offlineFalsePositives === 'number' ? messy.offlineFalsePositives : -1;
      const controls = typeof messy.offlineControlsCount === 'number' ? messy.offlineControlsCount : 0;
      messyOk = controls > 0 && messyFalsePositives === 0;
      messyDetail = messyOk
        ? `bench:messy PASS (${controls}/${controls} controls, 0 FPs)`
        : `bench:messy FAILED (offlineFalsePositives=${messyFalsePositives}, controls=${controls})`;
    } else {
      messyDetail = 'bench:messy completed but calibration/messyCorpusBenchmark.json was not written.';
    }
  } catch (err) {
    messyDetail = `bench:messy execution failed: ${err instanceof Error ? err.message.slice(0, 140) : String(err)}`;
  }

  const ratchetBaselinePath = path.join(rootDir, 'calibration', 'externalBenchmark.json');
  let baselineMetrics: { youdenJ?: number; fpr?: number } | undefined;
  if (fs.existsSync(ratchetBaselinePath)) {
    try {
      const rawBase = JSON.parse(fs.readFileSync(ratchetBaselinePath, 'utf8')) as {
        metrics?: { youdenJ?: number; fpr?: number };
      };
      if (rawBase?.metrics) {
        baselineMetrics = {
          ...(typeof rawBase.metrics.youdenJ === 'number' ? { youdenJ: rawBase.metrics.youdenJ } : {}),
          ...(typeof rawBase.metrics.fpr === 'number' ? { fpr: rawBase.metrics.fpr } : {})
        };
      }
    } catch {
      // ignore malformed optional baseline
    }
  }

  let ratchetOk = false;
  let deltaYoudenJ: number | null = null;
  let fpr: number | null = null;
  let baselineFpr: number | null = baselineMetrics?.fpr ?? null;
  let ratchetDetail = 'benchRatchet execution failed.';

  try {
    const ratchetInv = resolveFpGateToolInvocation('tsx', ['scripts/benchRatchet.ts', '--weld-sentinel'], rootDir);
    const ratchetOut = execFileSync(ratchetInv.file, ratchetInv.args, {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 120_000,
      windowsHide: true
    });
    const parsed = parseBenchRatchetOutput(ratchetOut, baselineMetrics);
    ratchetOk = parsed.ok;
    deltaYoudenJ = parsed.deltaYoudenJ;
    fpr = parsed.fpr;
    baselineFpr = parsed.baselineFpr;
    ratchetDetail = parsed.detail;
  } catch (err) {
    ratchetDetail = `benchRatchet execution failed: ${err instanceof Error ? err.message.slice(0, 140) : String(err)}`;
  }

  return {
    messyOk,
    messyFalsePositives,
    messyDetail,
    ratchetOk,
    deltaYoudenJ,
    fpr,
    baselineFpr,
    ratchetDetail
  };
}

/**
 * Precision-gated FP closer (counterpart to `promote:batch --verify-close --precision-gate`).
 * Strictly refuses to mark any FP ticket `resolved` unless:
 * (a) a paired clean-control regression test exists for the rule and passes with 0 findings,
 * (b) the paired planted-defect TP test still fires (anti-vacuous-silencing), and
 * (c) `bench:messy` (0 FPs) + `benchRatchet` (delta Youden J >= 0, FPR <= baseline) pass.
 */
export async function verifyAndCloseFalsePositives(
  options: VerifyCloseFpOptions = {}
): Promise<VerifyCloseFpResult> {
  const now = options.now ?? (() => new Date().toISOString());
  const nowIso = now();
  const rootDir = path.resolve(options.rootDir ?? process.cwd());
  const exchangeDir = resolveExchangeDir(options.exchangeDir);
  const inboxPath = path.join(exchangeDir, 'fp-inbox.json');
  const backlogPath = path.join(exchangeDir, 'FP_BACKLOG.md');

  const inbox = loadFalsePositiveInbox(exchangeDir);
  if (!inbox) {
    throw new Error(`False-positive inbox ledger not found at "${inboxPath}".`);
  }

  const auditorEntries = await discoverAuditorEntries();
  const auditorTestPathById = new Map<string, string>();
  for (const entry of auditorEntries) {
    const resolvedAbs = resolveAuditorSourcePath(entry.filePath, rootDir);
    auditorTestPathById.set(
      entry.auditor.id,
      resolvedAbs.replace(/\.auditor\.(ts|tsx|js|jsx|mts|mjs)$/i, '.auditor.test.$1')
    );
  }

  const requestedIds = options.fpIds
    ? [...new Set(options.fpIds.map((id) => id.trim()).filter(Boolean))]
    : undefined;

  const targetFps: FalsePositiveProposal[] = [];
  const refused: VerifyCloseFpRefusalResult[] = [];

  if (requestedIds && requestedIds.length > 0) {
    for (const id of requestedIds) {
      const found = inbox.fps.find((fp) => fp.fpId === id);
      if (!found) {
        refused.push({
          fpId: id,
          auditorId: 'unknown',
          ruleId: 'unknown',
          reasons: [`FP ticket "${id}" was not found in "${inboxPath}".`]
        });
      } else {
        targetFps.push(found);
      }
    }
  } else {
    for (const fp of inbox.fps) {
      if (fp.status === 'open' || fp.status === 'confirmed-fix') {
        targetFps.push(fp);
      }
    }
  }

  const gates = options.gateSnapshot ?? evaluateDefaultLiveGates(rootDir);
  const closed: VerifyCloseFpItemResult[] = [];
  let ledgerMutated = false;

  const defaultRunTests = (auditorId: string, testFilePath: string): { ok: boolean; detail?: string } => {
    try {
      const vitestInv = resolveFpGateToolInvocation('vitest', ['run', testFilePath], rootDir);
      execFileSync(vitestInv.file, vitestInv.args, {
        cwd: rootDir,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: 60_000,
        windowsHide: true
      });
      return { ok: true };
    } catch (err) {
      return {
        ok: false,
        detail: `Paired vitest suite for ${auditorId} failed: ${err instanceof Error ? err.message.slice(0, 140) : String(err)}`
      };
    }
  };
  const testRunner = options.runPairedTests ?? defaultRunTests;
  const testRunCache = new Map<string, { ok: boolean; detail?: string }>();

  for (const fp of targetFps) {
    if (fp.status === 'resolved') {
      closed.push({
        fpId: fp.fpId,
        auditorId: fp.auditorId,
        ruleId: fp.ruleId,
        alreadyResolved: true
      });
      continue;
    }

    const reasons: string[] = [];

    // Gate (c): Global precision gates (bench:messy 0 FPs + benchRatchet deltaYoudenJ >= 0 & FPR <= baseline)
    if (!gates.messyOk || gates.messyFalsePositives !== 0) {
      reasons.push(`bench:messy gate failed: ${gates.messyDetail}`);
    }
    if (
      !gates.ratchetOk ||
      (gates.deltaYoudenJ !== null && gates.deltaYoudenJ < 0) ||
      (gates.fpr !== null && gates.baselineFpr !== null && gates.fpr > gates.baselineFpr)
    ) {
      reasons.push(`benchRatchet gate failed: ${gates.ratchetDetail}`);
    }

    // Gates (a) & (b): Paired clean-control TN test + planted-defect TP test (anti-vacuous-silencing)
    const overrideContent = options.testFileContentByAuditorId?.[fp.auditorId];
    const testPath = auditorTestPathById.get(fp.auditorId);
    const testContent =
      overrideContent ?? (testPath && fs.existsSync(testPath) ? fs.readFileSync(testPath, 'utf8') : undefined);

    if (!testContent) {
      reasons.push(
        `Missing paired auditor test suite for "${fp.auditorId}" (cannot verify clean-control + planted-defect tests for "${fp.ruleId}").`
      );
    } else {
      const cov = analyzeAuditorTestCoverage(testContent);
      const referencesRule = testContent.includes(fp.ruleId);
      if (!cov.hasCleanControlAssertion) {
        reasons.push(
          `Missing clean-control PASS regression test in "${fp.auditorId}" test suite (must assert 0 findings / PASS).`
        );
      }
      if (!cov.hasNegativeDefectAssertion) {
        reasons.push(
          `Anti-vacuous-silencing check failed: missing planted-defect FAIL assertion in "${fp.auditorId}" test suite.`
        );
      }
      if (!referencesRule) {
        reasons.push(
          `Paired test suite for "${fp.auditorId}" does not explicitly reference rule "${fp.ruleId}".`
        );
      }
      if (reasons.length === 0 && (testPath || options.runPairedTests)) {
        const cacheKey = `${fp.auditorId}::${testPath ?? 'override'}`;
        let runRes = testRunCache.get(cacheKey);
        if (!runRes) {
          runRes = testRunner(fp.auditorId, testPath ?? `${fp.auditorId}.auditor.test.ts`);
          testRunCache.set(cacheKey, runRes);
        }
        if (!runRes.ok) {
          reasons.push(runRes.detail ?? `Paired test execution failed for "${fp.auditorId}".`);
        }
      }
    }

    if (reasons.length > 0) {
      refused.push({
        fpId: fp.fpId,
        auditorId: fp.auditorId,
        ruleId: fp.ruleId,
        reasons
      });
      continue;
    }

    fp.status = 'resolved';
    ledgerMutated = true;
    closed.push({
      fpId: fp.fpId,
      auditorId: fp.auditorId,
      ruleId: fp.ruleId,
      alreadyResolved: false
    });
  }

  if (ledgerMutated) {
    const nextInbox: FalsePositiveInboxLedger = {
      schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
      updatedAt: nowIso,
      fps: sortFpsForQueue(inbox.fps)
    };
    writeUtf8Atomic(inboxPath, `${JSON.stringify(nextInbox, null, 2)}\n`);
    writeUtf8Atomic(backlogPath, renderFpBacklogMarkdown(nextInbox));
  }

  const ok = refused.length === 0;
  const newlyClosed = closed.filter((c) => !c.alreadyResolved).length;
  const summary = ok
    ? `Verified & resolved ${newlyClosed} FP ticket(s) (${closed.length} total verified across ${targetFps.length} checked).`
    : `Refused to resolve ${refused.length} FP ticket(s) (${newlyClosed} verified and resolved, refused tickets left untouched).`;

  return {
    ok,
    exchangeDir,
    inboxPath,
    backlogPath,
    checkedCount: targetFps.length + refused.filter((r) => r.reasons.some((m) => m.includes('was not found'))).length,
    closed,
    refused,
    gates,
    summary
  };
}
