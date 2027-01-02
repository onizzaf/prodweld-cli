import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { buildAndWriteDiscoveryFeed } from '../exchange/discoveryFeed.js';
import { ingestFalsePositives } from '../exchange/fpQueue.js';
import { ingestGapProposals } from '../exchange/gapQueue.js';
import { sanitizeReportForPublic, sanitizeTextForWeldShield } from '../report/sanitization.js';
import { buildFpProposalsFromOverturned } from '../runner/findingAdjudicator.js';
import { runAudit } from '../runner/runAudit.js';
import type { AuditTier } from '../types.js';
import {
  computeBinaryBenchmarkMetrics,
  computeCalibrationProbabilityMetrics,
  type BinaryBenchmarkMetrics,
  type CalibrationProbabilityMetrics,
  type ProbabilisticPrediction
} from './benchmarkMetrics.js';
import { harvestGhsaAdvisories } from './ghsaHarvester.js';
import {
  MAX_GITHUB_DISCOVERY_PER_RUN,
  discoverBalancedGitHubCandidates,
  loadHeldOutBlindSlugs,
  loadQuarantinedSlugsFromEvoLab,
  mergeDiscoveryRosterCandidates,
  type DiscoveryRosterCandidate,
  type GitHubSearchFetcher
} from './githubDiscoveryFeeder.js';

export interface CorpusRepoTarget {
  id: string;
  archetype: string;
  repoSlug: string;
  license?: string;
}

export interface CorpusWebTarget {
  id: string;
  archetype: string;
  url: string;
  isCleanControl?: boolean;
}

export interface PassiveUrlCheckResult {
  id: string;
  url: string;
  archetype: string;
  isCleanControl: boolean;
  ok: boolean;
  statusCode: number;
  hasCsp: boolean;
  hasHsts: boolean;
  hasNosniff: boolean;
  hasRobotsTxt: boolean;
  hasLlmsTxt: boolean;
  error?: string;
}

export interface CorpusHarvestOptions {
  ossWatchlistPath?: string;
  webWatchlistPath?: string;
  cacheDir?: string;
  outDir?: string;
  exchangeDir?: string;
  maxRepos?: number;
  maxUrls?: number;
  /** Non-negative rotation offset into archetype-ordered watchlists (wraps modulo list length). */
  offset?: number;
  tier?: AuditTier;
  online?: boolean;
  /** When online is false, allow scanning already-cloned cached repos inside cacheDir without cloning. */
  useCachedReposWhenOffline?: boolean;
  ingest?: boolean;
  /** Enable/disable capped GitHub discovery feeder (defaults to true when online=true). */
  githubDiscovery?: boolean;
  /** Cap for GitHub discovery feeder per run (hard-capped at 12). */
  githubDiscoveryMaxRepos?: number;
  /** Optional Evolution Lab directory for reading QUARANTINED_REPOS.json exclusions. */
  evoLabDir?: string;
  /** Injectable GitHub Search fetcher for deterministic offline testing. */
  githubSearchFetcher?: GitHubSearchFetcher;
  passiveFetcher?: (url: string) => Promise<{ status: number; headers: Record<string, string>; body: string } | null>;
}

export interface WatchlistHealthSummary {
  ossConfigured: number;
  ossAttempted: number;
  ossScanned: number;
  ossFailedSlugs: string[];
  webConfigured: number;
  webAttempted: number;
  webOk: number;
  webFailedUrls: string[];
}

export interface ArbiterMitigationBreakdown {
  testOrNonProdPath: number;
  generatedOrVendor: number;
  pureComment: number;
  devGuard: number;
  globalMiddlewareOrEdge: number;
  routeAuthGuard: number;
  otherSemantic: number;
}

export interface CorpusBenchmarkSummary {
  schemaVersion: '1.0.0';
  generatedAt: string;
  archetypesConfigured: number;
  reposConfigured: number;
  reposScanned: number;
  passiveUrlsAudited: number;
  ghsaAdvisoriesAnalyzed: number;
  ghsaUncoveredClusters: number;
  findingsConfirmed: number;
  findingsOverturnedByArbiter: number;
  arbiterMitigationBreakdown?: ArbiterMitigationBreakdown;
  persistedReportsCount?: number;
  tier?: AuditTier;
  watchlistHealth?: WatchlistHealthSummary;
  cleanControlUrlsAudited: number;
  cleanControlSecurityHeaderRatePct: number;
  stackGapsDetected: string[];
  warnings: string[];
}

export function classifyArbiterMitigation(
  adjudicationReason?: string
): keyof ArbiterMitigationBreakdown {
  const reason = (adjudicationReason ?? '').toLowerCase();
  if (/non-production test\/story\/seed\/example|inside fixture directory/.test(reason)) {
    return 'testOrNonProdPath';
  }
  if (/generated\/vendored\/minified/.test(reason)) {
    return 'generatedOrVendor';
  }
  if (/pure comment rather than executable code/.test(reason)) {
    return 'pureComment';
  }
  if (/development-only check|node_env/.test(reason)) {
    return 'devGuard';
  }
  if (
    /global helmet\(\)|global rate-limiting|global content-security-policy|global strict-transport-security/.test(
      reason
    )
  ) {
    return 'globalMiddlewareOrEdge';
  }
  if (/invokes verified blocking auth guard/.test(reason)) {
    return 'routeAuthGuard';
  }
  return 'otherSemantic';
}

function runGit(args: readonly string[], cwd: string, timeoutMs = 60_000): Promise<{ code: number; stderr: string }> {
  return new Promise((resolve) => {
    execFile('git', [...args], { cwd, shell: false, timeout: timeoutMs, windowsHide: true }, (err, _out, stderr) => {
      resolve({ code: err ? 1 : 0, stderr: String(stderr ?? (err ? err.message : '')) });
    });
  });
}

async function passiveFetch(url: string): Promise<{ status: number; headers: Record<string, string>; body: string } | null> {
  const attemptFetch = async (): Promise<{ status: number; headers: Record<string, string>; body: string } | null> => {
    try {
      const res = await fetch(url, {
        method: 'GET',
        redirect: 'follow',
        headers: {
          'User-Agent': 'ProdWeld-Corpus-Passive-Audit/1.0 (read-only header & robots check)',
          Accept: 'text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.8'
        },
        signal: AbortSignal.timeout(12_000)
      });
      const headers: Record<string, string> = {};
      res.headers.forEach((v, k) => {
        headers[k.toLowerCase()] = v;
      });
      const text = await res.text();
      return { status: res.status, headers, body: text.slice(0, 65_536) };
    } catch {
      return null;
    }
  };
  const first = await attemptFetch();
  if (first && first.status < 500) return first;
  await new Promise((r) => setTimeout(r, 350));
  return (await attemptFetch()) ?? first;
}

export function loadJsonWatchlist<T>(filePath: string): T[] {
  if (!fs.existsSync(filePath)) return [];
  const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as { targets?: T[] };
  return Array.isArray(parsed.targets) ? parsed.targets : [];
}

function renderCorpusReportMarkdown(summary: CorpusBenchmarkSummary, urlResults: readonly PassiveUrlCheckResult[]): string {
  const lines = [
    '# WeldCorpus Blind-Spot & Calibration Benchmark Report',
    '',
    `Generated: \`${summary.generatedAt}\` | Mode: Read-only shallow OSS clones + strictly passive URL checks`,
    '',
    '## Aggregate Metrics (Anonymized / Public-Safe)',
    '',
    `- **Archetypes configured:** ${summary.archetypesConfigured} (${summary.reposConfigured} OSS repos)`,
    `- **Repos scanned:** ${summary.reposScanned}`,
    `- **Passive URLs audited:** ${summary.passiveUrlsAudited} (${summary.cleanControlUrlsAudited} clean controls)`,
    `- **GHSA advisories analyzed:** ${summary.ghsaAdvisoriesAnalyzed} (${summary.ghsaUncoveredClusters} uncovered CWE cluster(s))`,
    `- **WeldArbiter adjudication:** ${summary.findingsConfirmed} confirmed · ${summary.findingsOverturnedByArbiter} overturned (FP prevented)`,
    `- **Clean-control header hygiene:** ${summary.cleanControlSecurityHeaderRatePct}%`,
    `- **Stack gaps detected:** ${summary.stackGapsDetected.length > 0 ? summary.stackGapsDetected.join(', ') : 'None'}`,
    ''
  ];

  if (urlResults.length > 0) {
    lines.push('## Passive Web Archetype Checks', '');
    lines.push('| Target | Archetype | Status | CSP | HSTS | nosniff | robots.txt | llms.txt |');
    lines.push('| :--- | :--- | ---: | :---: | :---: | :---: | :---: | :---: |');
    for (const r of urlResults) {
      lines.push(
        `| ${r.id} | ${r.archetype} | ${r.ok ? r.statusCode : 'ERR'} | ${r.hasCsp ? 'YES' : 'NO'} | ${r.hasHsts ? 'YES' : 'NO'} | ${r.hasNosniff ? 'YES' : 'NO'} | ${r.hasRobotsTxt ? 'YES' : 'NO'} | ${r.hasLlmsTxt ? 'YES' : 'NO'} |`
      );
    }
    lines.push('');
  }

  if (summary.watchlistHealth) {
    const wh = summary.watchlistHealth;
    lines.push('## Watchlist Health', '');
    lines.push(
      `- **OSS Archetypes:** ${wh.ossScanned}/${wh.ossAttempted} scanned (${wh.ossConfigured} configured)${wh.ossFailedSlugs.length > 0 ? ` — failed: ${wh.ossFailedSlugs.join(', ')}` : ' — 100% healthy'}`
    );
    lines.push(
      `- **Web Archetypes:** ${wh.webOk}/${wh.webAttempted} reachable (${wh.webConfigured} configured)${wh.webFailedUrls.length > 0 ? ` — unreachable: ${wh.webFailedUrls.join(', ')}` : ' — 100% healthy'}`
    );
    lines.push('');
  }

  if (summary.warnings.length > 0) {
    lines.push('## Warnings', '');
    for (const w of summary.warnings) lines.push(`- ${w}`);
    lines.push('');
  }

  return lines.join('\n');
}

export async function runCorpusHarvest(options: CorpusHarvestOptions = {}): Promise<CorpusBenchmarkSummary> {
  const root = process.cwd();
  const ossPath = options.ossWatchlistPath ?? path.join(root, 'calibration', 'watchlists', 'oss-archetypes.json');
  const webPath = options.webWatchlistPath ?? path.join(root, 'calibration', 'watchlists', 'web-archetypes.json');
  const cacheDir = options.cacheDir ?? path.join(os.homedir(), '.prodweld', 'corpus-cache');
  const outDir = options.outDir ?? path.join(root, 'calibration');
  const maxRepos = Math.max(0, options.maxRepos ?? 6);
  const maxUrls = Math.max(0, options.maxUrls ?? 10);
  const rawOffset = Number(options.offset ?? 0);
  const sliceOffset = Number.isFinite(rawOffset) && rawOffset >= 0 ? Math.floor(rawOffset) : 0;
  const auditTier: AuditTier = options.tier ?? 'fast';
  const fetcher = options.passiveFetcher ?? passiveFetch;

  const ossTargets = loadJsonWatchlist<CorpusRepoTarget>(ossPath);
  const webTargets = loadJsonWatchlist<CorpusWebTarget>(webPath);
  const archetypes = new Set(ossTargets.map((t) => t.archetype));

  const warnings: string[] = [];
  const ossFailedSlugs: string[] = [];
  const stackGapsSet = new Set<string>();
  const semanticOverturned: Parameters<typeof buildFpProposalsFromOverturned>[0][number][] = [];
  const arbiterMitigationBreakdown: ArbiterMitigationBreakdown = {
    testOrNonProdPath: 0,
    generatedOrVendor: 0,
    pureComment: 0,
    devGuard: 0,
    globalMiddlewareOrEdge: 0,
    routeAuthGuard: 0,
    otherSemantic: 0
  };
  let findingsConfirmed = 0;
  let findingsOverturnedByArbiter = 0;
  let ossAttempted = 0;
  let reposScanned = 0;
  let persistedReportsCount = 0;
  const reportsOutDir = path.join(outDir, 'reports');

  // Order diverse archetypes first (1 per archetype), then remaining targets; rotate by sliceOffset
  const seenArch = new Set<string>();
  const orderedRepos: CorpusRepoTarget[] = [];
  for (const t of ossTargets) {
    if (!seenArch.has(t.archetype)) {
      seenArch.add(t.archetype);
      orderedRepos.push(t);
    }
  }
  for (const t of ossTargets) {
    if (!orderedRepos.includes(t)) orderedRepos.push(t);
  }
  const pickedRepos: CorpusRepoTarget[] = [];
  if (orderedRepos.length > 0 && maxRepos > 0) {
    const startIdx = sliceOffset % orderedRepos.length;
    const count = Math.min(maxRepos, orderedRepos.length);
    for (let i = 0; i < count; i += 1) {
      pickedRepos.push(orderedRepos[(startIdx + i) % orderedRepos.length]!);
    }
  }

  const shouldScanRepos = (Boolean(options.online) || Boolean(options.useCachedReposWhenOffline)) && pickedRepos.length > 0;
  if (shouldScanRepos) {
    fs.mkdirSync(cacheDir, { recursive: true });
    for (const target of pickedRepos) {
      if (!/^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/.test(target.repoSlug)) {
        warnings.push(`Skipped invalid repoSlug: ${target.repoSlug}`);
        ossFailedSlugs.push(target.repoSlug);
        continue;
      }
      const destDir = path.join(cacheDir, target.id);
      if (!fs.existsSync(path.join(destDir, '.git'))) {
        if (!options.online) {
          continue;
        }
        ossAttempted++;
        const cloneUrl = `https://github.com/${target.repoSlug}.git`;
        const res = await runGit(['clone', '--depth', '1', '--single-branch', cloneUrl, destDir], cacheDir, 45_000);
        if (res.code !== 0) {
          warnings.push(`Clone skipped/failed for ${target.repoSlug}: ${res.stderr.trim().slice(0, 140)}`);
          ossFailedSlugs.push(target.repoSlug);
          continue;
        }
      } else {
        ossAttempted++;
      }
      try {
        const report = await runAudit({
          tier: auditTier,
          repoPath: destDir,
          label: target.id,
          online: false,
          adjudicate: true
        });
        reposScanned++;
        findingsConfirmed += report.findings.length;
        const overturned = report.overturnedFindings ?? [];
        findingsOverturnedByArbiter += overturned.length;
        for (const ov of overturned) {
          const bucket = classifyArbiterMitigation(ov.adjudicationReason);
          arbiterMitigationBreakdown[bucket] += 1;
          // Reserve fp-inbox.json for genuine unhandled/semantic FPs rather than routine WeldArbiter mitigations
          if (bucket === 'otherSemantic') {
            semanticOverturned.push(ov);
          }
        }
        for (const g of report.coverageGaps ?? []) {
          if (g.status === 'uncovered') stackGapsSet.add(g.stack);
        }
        // Persist sanitized per-repo AuditReport JSON for downstream fusion:mine & fp:triage
        const safeId = target.id.replace(/[^a-zA-Z0-9_.-]/g, '_');
        const sanitizedReport = sanitizeReportForPublic(report, {
          repoAlias: `repo://${safeId}`,
          redactPaths: [destDir, cacheDir, os.homedir(), root]
        });
        delete (sanitizedReport as { overturnedFindings?: unknown }).overturnedFindings;
        fs.mkdirSync(reportsOutDir, { recursive: true });
        fs.writeFileSync(
          path.join(reportsOutDir, `${safeId}.json`),
          `${JSON.stringify(sanitizedReport, null, 2)}\n`,
          'utf8'
        );
        persistedReportsCount++;
      } catch (err) {
        warnings.push(`Audit failed for ${target.id}: ${err instanceof Error ? err.message : String(err)}`);
        ossFailedSlugs.push(target.repoSlug);
      }
    }
  }

  // Strictly passive, polite, read-only URL checks (1 req/sec per host, zero fuzzing)
  const urlResults: PassiveUrlCheckResult[] = [];
  if (options.online && maxUrls > 0) {
    const pickedUrls: CorpusWebTarget[] = [];
    if (webTargets.length > 0) {
      const startUrlIdx = sliceOffset % webTargets.length;
      const urlCount = Math.min(maxUrls, webTargets.length);
      for (let i = 0; i < urlCount; i += 1) {
        pickedUrls.push(webTargets[(startUrlIdx + i) % webTargets.length]!);
      }
    }
    for (const target of pickedUrls) {
      const origin = new URL(target.url).origin;
      const home = await fetcher(target.url);
      if (!home) {
        urlResults.push({
          id: target.id,
          url: target.url,
          archetype: target.archetype,
          isCleanControl: Boolean(target.isCleanControl),
          ok: false,
          statusCode: 0,
          hasCsp: false,
          hasHsts: false,
          hasNosniff: false,
          hasRobotsTxt: false,
          hasLlmsTxt: false,
          error: 'unreachable'
        });
        continue;
      }
      const robots = await fetcher(`${origin}/robots.txt`);
      const llms = await fetcher(`${origin}/llms.txt`);
      urlResults.push({
        id: target.id,
        url: target.url,
        archetype: target.archetype,
        isCleanControl: Boolean(target.isCleanControl),
        ok: home.status >= 200 && home.status < 400,
        statusCode: home.status,
        hasCsp: Boolean(home.headers['content-security-policy']),
        hasHsts: Boolean(home.headers['strict-transport-security']),
        hasNosniff: (home.headers['x-content-type-options'] ?? '').toLowerCase().includes('nosniff'),
        hasRobotsTxt: Boolean(robots && robots.status === 200 && !/<!doctype\s+html/i.test(robots.body.slice(0, 120))),
        hasLlmsTxt: Boolean(llms && llms.status === 200 && !/<!doctype\s+html/i.test(llms.body.slice(0, 120)))
      });
    }
  }

  const ghsa = await harvestGhsaAdvisories({ online: Boolean(options.online) });
  warnings.push(...ghsa.warnings);

  if (options.ingest && options.exchangeDir) {
    if (ghsa.gapProposals.length > 0) {
      await ingestGapProposals({
        proposals: ghsa.gapProposals,
        exchangeDir: options.exchangeDir
      });
    }
    if (semanticOverturned.length > 0) {
      const fpProps = buildFpProposalsFromOverturned(semanticOverturned, 'weld-corpus-arbiter');
      ingestFalsePositives({
        proposals: fpProps,
        exchangeDir: options.exchangeDir
      });
    }
    await buildAndWriteDiscoveryFeed({
      exchangeDir: options.exchangeDir,
      ghsaClusters: ghsa.clusters
    });
  }

  const sanitizedWarnings = warnings.map((w) =>
    sanitizeTextForWeldShield(w, {
      redactPaths: [cacheDir, os.homedir(), root]
    })
  );

  const cleanControls = urlResults.filter((r) => r.isCleanControl && r.ok);
  const cleanControlsWithHeaders = cleanControls.filter((r) => r.hasHsts || r.hasCsp || r.hasNosniff);
  const cleanControlSecurityHeaderRatePct =
    cleanControls.length > 0
      ? Math.round((cleanControlsWithHeaders.length / cleanControls.length) * 100)
      : 100;

  const watchlistHealth: WatchlistHealthSummary = {
    ossConfigured: ossTargets.length,
    ossAttempted,
    ossScanned: reposScanned,
    ossFailedSlugs,
    webConfigured: webTargets.length,
    webAttempted: urlResults.length,
    webOk: urlResults.filter((r) => r.ok).length,
    webFailedUrls: urlResults.filter((r) => !r.ok).map((r) => r.url)
  };

  const summary: CorpusBenchmarkSummary = {
    schemaVersion: '1.0.0',
    generatedAt: new Date().toISOString(),
    archetypesConfigured: archetypes.size,
    reposConfigured: ossTargets.length,
    reposScanned,
    passiveUrlsAudited: urlResults.length,
    ghsaAdvisoriesAnalyzed: ghsa.advisoriesAnalyzed,
    ghsaUncoveredClusters: ghsa.clusters.filter((c) => !c.covered).length,
    findingsConfirmed,
    findingsOverturnedByArbiter,
    arbiterMitigationBreakdown,
    persistedReportsCount,
    tier: auditTier,
    watchlistHealth,
    cleanControlUrlsAudited: cleanControls.length,
    cleanControlSecurityHeaderRatePct,
    stackGapsDetected: [...stackGapsSet].sort(),
    warnings: sanitizedWarnings
  };

  fs.mkdirSync(outDir, { recursive: true });
  fs.writeFileSync(path.join(outDir, 'corpusBenchmark.json'), `${JSON.stringify(summary, null, 2)}\n`, 'utf8');
  fs.writeFileSync(
    path.join(outDir, 'CORPUS_BLIND_SPOT_REPORT.md'),
    renderCorpusReportMarkdown(summary, urlResults),
    'utf8'
  );

  // Wire SPDX-allowlisted, non-blind discovery candidates into outDir/discovery-roster-candidates.json
  // for downstream Evo Lab roster intake (skip default tracked calibration/ dir to avoid git noise).
  const defaultTrackedCalDir = path.resolve(root, 'calibration');
  if (options.outDir && path.resolve(outDir) !== defaultTrackedCalDir) {
    const blindSlugs = loadHeldOutBlindSlugs(root);
    const quarantinedSlugs = loadQuarantinedSlugsFromEvoLab(options.evoLabDir);
    const failedSet = new Set(ossFailedSlugs.map((s) => s.trim().toLowerCase()));
    const allowedUpper = new Set([...ALLOWED_CORPUS_V2_SPDX].map((l) => l.toUpperCase()));
    const rosterCandidates: DiscoveryRosterCandidate[] = ossTargets
      .filter((t) => {
        if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(t.repoSlug)) return false;
        const lowerSlug = t.repoSlug.trim().toLowerCase();
        if (blindSlugs.has(lowerSlug) || quarantinedSlugs.has(lowerSlug) || failedSet.has(lowerSlug)) return false;
        const lic = String(t.license ?? '').trim().toUpperCase();
        return allowedUpper.has(lic);
      })
      .map((t) => ({
        repoSlug: t.repoSlug,
        category: t.archetype,
        spdxLicense: String(t.license ?? ''),
        source: 'corpus-harvest'
      }));

    // Additive merge with any prior discovery-roster-candidates.json entries
    const candidatesPath = path.join(outDir, 'discovery-roster-candidates.json');
    let existingTargets: DiscoveryRosterCandidate[] = [];
    if (fs.existsSync(candidatesPath)) {
      try {
        const parsedExisting = JSON.parse(fs.readFileSync(candidatesPath, 'utf8')) as {
          targets?: DiscoveryRosterCandidate[];
        };
        if (Array.isArray(parsedExisting.targets)) {
          existingTargets = parsedExisting.targets;
        }
      } catch {
        // ignore unreadable prior candidates file
      }
    }

    // Capped GitHub discovery feeder (max 12 repos/run, balanced across supported-lane stacks)
    const runGitHubDiscovery =
      options.githubDiscovery !== false && (Boolean(options.online) || Boolean(options.githubDiscovery));
    let githubDiscovered: DiscoveryRosterCandidate[] = [];
    if (runGitHubDiscovery) {
      const ghRes = await discoverBalancedGitHubCandidates({
        prodweldDir: root,
        evoLabDir: options.evoLabDir,
        maxRepos: Math.min(MAX_GITHUB_DISCOVERY_PER_RUN, options.githubDiscoveryMaxRepos ?? MAX_GITHUB_DISCOVERY_PER_RUN),
        blindSlugs,
        quarantinedSlugs,
        ...(options.githubSearchFetcher ? { fetcher: options.githubSearchFetcher } : {})
      });
      githubDiscovered = ghRes.candidates;
      for (const w of ghRes.warnings) {
        sanitizedWarnings.push(sanitizeTextForWeldShield(w));
      }
    }

    const mergedTargets = mergeDiscoveryRosterCandidates(
      existingTargets,
      [...rosterCandidates, ...githubDiscovered],
      {
        blindSlugs,
        quarantinedSlugs,
        allowedSpdx: ALLOWED_CORPUS_V2_SPDX
      }
    );

    fs.writeFileSync(
      candidatesPath,
      `${JSON.stringify(
        {
          schemaVersion: 'prodweld-discovery-roster/v1',
          generatedAt: summary.generatedAt,
          githubDiscoveryAdded: githubDiscovered.length,
          targets: mergedTargets
        },
        null,
        2
      )}\n`,
      'utf8'
    );
  }

  return summary;
}

// ============================================================================
// WeldCorpus v2 (120 Repos, 80 dev-tune / 40 sealed blind, SPDX & Anti-Leakage)
// ============================================================================

export const ALLOWED_CORPUS_V2_SPDX = new Set([
  'MIT',
  'Apache-2.0',
  'BSD-2-Clause',
  'BSD-3-Clause',
  'ISC',
  'CC0-1.0'
]);

export const MAX_BLIND_EVAL_BUDGET_PER_WAVE = 2;

export type CorpusV2Tier = 'A' | 'B' | 'C';
export type CorpusV2Split = 'dev-tune' | 'held-out-blind';

export interface CorpusV2Entry {
  id: string;
  tier: CorpusV2Tier;
  split: CorpusV2Split;
  archetype: string;
  repoSlug: string;
  ownerFamily: string;
  spdxLicense: string;
  commitSha: string;
  tarballSha256: string;
  /** Tier B only: parent commit prior to security fix commit. */
  fixParentSha?: string;
  fixParentTarballSha256?: string;
  changedFiles?: string[];
  advisoryId?: string;
  cveRootCommit?: string;
  advisoryPublishedAt?: string;
  /** Present ONLY on dev-tune entries (strict Rule 4 sealed blind isolation). */
  expectedPositive?: boolean;
  expectedBugClasses?: string[];
  /** Present on held-out-blind entries referencing weldbench-v2-blind-labels.sealed.json. */
  sealedLabelRef?: string;
}

export interface CorpusV2Manifest {
  schemaVersion: 'weldbench-corpus/v2';
  generatedAt: string;
  temporalCutoffIso: string;
  allowlistedSpdx: string[];
  entries: CorpusV2Entry[];
}

export interface CorpusV2SealedLabelEntry {
  expectedPositive: boolean;
  expectedBugClasses: string[];
  cveRootCommit?: string;
  advisoryPublishedAt?: string;
}

export interface CorpusV2SealedLabelsFile {
  schemaVersion: 'weldbench-corpus-sealed-labels/v2';
  generatedAt: string;
  labels: Record<string, CorpusV2SealedLabelEntry>;
}

export interface CorpusV2AntiLeakageReport {
  valid: boolean;
  errors: string[];
  warnings: string[];
  summary: {
    totalEntries: number;
    devTuneCount: number;
    heldOutBlindCount: number;
    tierCounts: Record<CorpusV2Tier, number>;
    postCutoffBlindTierBCount: number;
  };
}

export interface CorpusV2BlindEvalBudgetState {
  schemaVersion: 'blind-eval-budget/v1';
  waveId: string;
  blindEvalCount: number;
  maxAllowed: number;
  lastEvaluatedAt?: string;
}

export interface CorpusV2EvaluationCaseResult {
  id: string;
  tier: CorpusV2Tier;
  split: CorpusV2Split;
  phase: 'single' | 'fix-parent' | 'fix-commit';
  expectedPositive: boolean;
  predictedPositive: boolean;
  outcome: 'TP' | 'FN' | 'FP' | 'TN' | 'UNLABELED';
  predictedProbability: number;
  p0Count: number;
  p1Count: number;
  latencyMs: number;
  findingBugClasses: string[];
}

export interface CorpusV2ReplayReport {
  schemaVersion: 'weldbench-corpus-replay/v2';
  generatedAt: string;
  splitFilter: CorpusV2Split | 'all';
  online: boolean;
  skippedRepos: number;
  skippedReasons: string[];
  evaluatedCases: number;
  binaryMetrics: BinaryBenchmarkMetrics;
  calibrationMetrics: CalibrationProbabilityMetrics;
  latencyP95Ms: number;
  antiLeakage: CorpusV2AntiLeakageReport;
  blindEvalBudget?: CorpusV2BlindEvalBudgetState;
  cases: CorpusV2EvaluationCaseResult[];
}

export function isAllowedSpdxLicense(spdx: string | undefined): boolean {
  if (!spdx) return false;
  return ALLOWED_CORPUS_V2_SPDX.has(spdx.trim());
}

export function buildCodeloadTarballUrl(repoSlug: string, commitSha: string): string {
  if (!/^[a-zA-Z0-9_.-]+\/[a-zA-Z0-9_.-]+$/.test(repoSlug)) {
    throw new Error(`Invalid repoSlug for tarball fetch: "${repoSlug}"`);
  }
  if (!/^[0-9a-f]{40}$/i.test(commitSha)) {
    throw new Error(`Invalid pinned 40-hex commitSha: "${commitSha}"`);
  }
  return `https://codeload.github.com/${repoSlug}/tar.gz/${commitSha}`;
}

function assertSafeTarMemberRelativePath(rawMember: string, stripFirstComponent = true): string | null {
  if (!rawMember || rawMember.includes('\0') || /[\x00-\x1f\x7f]/.test(rawMember)) {
    throw new Error(`SECURITY_VIOLATION_ZIPSLIP: Control or null byte in tar path "${rawMember}"`);
  }
  const slashNorm = rawMember.replace(/\\/g, '/');
  if (slashNorm.startsWith('/') || /^[A-Za-z]:/.test(slashNorm)) {
    throw new Error(`SECURITY_VIOLATION_ZIPSLIP: Absolute path in tar archive "${rawMember}"`);
  }
  const parts = slashNorm.split('/').filter((p) => p.length > 0 && p !== '.');
  if (parts.some((p) => p === '..')) {
    throw new Error(`SECURITY_VIOLATION_ZIPSLIP: Parent traversal in tar archive "${rawMember}"`);
  }
  const effective = stripFirstComponent && parts.length > 1 ? parts.slice(1) : parts;
  if (stripFirstComponent && parts.length <= 1) return null;
  for (const seg of effective) {
    if (
      seg === '.git' ||
      seg === 'node_modules' ||
      seg.includes(':') ||
      /[. ]$/.test(seg) ||
      /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?$/i.test(seg)
    ) {
      return null;
    }
  }
  return effective.join('/');
}

function parseOctalHeaderField(buf: Buffer, start: number, len: number): number {
  const raw = buf.subarray(start, start + len).toString('ascii').replace(/\0.*$/, '').trim();
  if (!raw) return 0;
  return parseInt(raw, 8);
}

function parseTarString(buf: Buffer, start: number, len: number): string {
  const slice = buf.subarray(start, start + len);
  const zeroIdx = slice.indexOf(0);
  return (zeroIdx >= 0 ? slice.subarray(0, zeroIdx) : slice).toString('utf8');
}

/**
 * Extracts a gzipped GitHub tarball buffer into `destDir` after verifying SHA-256,
 * refusing symlinks/hardlinks/devices and Zip-Slip traversals, with zero script execution.
 */
export function extractSafeTarGzBuffer(opts: {
  tarGzBuffer: Buffer;
  expectedSha256?: string;
  destDir: string;
  stripTopDir?: boolean;
  maxUncompressedBytes?: number;
}): { extractedFiles: number; sha256: string } {
  const actualSha = crypto.createHash('sha256').update(opts.tarGzBuffer).digest('hex');
  if (opts.expectedSha256 && actualSha.toLowerCase() !== opts.expectedSha256.toLowerCase()) {
    throw new Error(
      `TARBALL_SHA256_MISMATCH: expected ${opts.expectedSha256}, actual ${actualSha}`
    );
  }

  const maxBytes = opts.maxUncompressedBytes ?? 256 * 1024 * 1024;
  const tarBuf = zlib.gunzipSync(opts.tarGzBuffer, { maxOutputLength: maxBytes });
  fs.mkdirSync(opts.destDir, { recursive: true });
  const destReal = fs.realpathSync.native(path.resolve(opts.destDir));

  let offset = 0;
  let paxPathOverride: string | null = null;
  let gnuLongNameOverride: string | null = null;
  let extractedFiles = 0;
  const stripTop = opts.stripTopDir ?? true;

  while (offset + 512 <= tarBuf.length) {
    const header = tarBuf.subarray(offset, offset + 512);
    offset += 512;

    if (header.every((b) => b === 0)) {
      break;
    }

    const namePart = parseTarString(header, 0, 100);
    const prefixPart = parseTarString(header, 345, 155);
    const typeFlag = String.fromCharCode(header[156] || 48);
    const size = parseOctalHeaderField(header, 124, 12);
    const paddedSize = Math.ceil(size / 512) * 512;
    const dataSlice = tarBuf.subarray(offset, offset + size);
    offset += paddedSize;

    if (typeFlag === 'L') {
      gnuLongNameOverride = dataSlice.toString('utf8').replace(/\0+$/, '');
      continue;
    }
    if (typeFlag === 'x') {
      const paxText = dataSlice.toString('utf8');
      const m = /\d+\s+path=([^\n]+)/.exec(paxText);
      if (m?.[1]) paxPathOverride = m[1];
      continue;
    }
    if (typeFlag === 'g' || namePart === 'pax_global_header') {
      continue;
    }

    const fullEntryName =
      paxPathOverride ??
      gnuLongNameOverride ??
      (prefixPart ? `${prefixPart}/${namePart}` : namePart);
    paxPathOverride = null;
    gnuLongNameOverride = null;

    if (typeFlag === '1' || typeFlag === '2') {
      throw new Error(
        `SECURITY_VIOLATION_SYMLINK: Archive contains symlink/hardlink entry "${fullEntryName}".`
      );
    }
    if (typeFlag === '3' || typeFlag === '4' || typeFlag === '6') {
      throw new Error(
        `SECURITY_VIOLATION_SPECIAL_FILE: Archive contains special device/FIFO "${fullEntryName}".`
      );
    }

    if (typeFlag === '5' || fullEntryName.endsWith('/')) {
      const dirRel = assertSafeTarMemberRelativePath(fullEntryName, stripTop);
      if (dirRel) {
        const absDir = path.resolve(destReal, dirRel);
        if (absDir.startsWith(destReal + path.sep) || absDir === destReal) {
          fs.mkdirSync(absDir, { recursive: true });
        }
      }
      continue;
    }

    if (typeFlag !== '0' && typeFlag !== '\0') {
      continue;
    }

    const rel = assertSafeTarMemberRelativePath(fullEntryName, stripTop);
    if (!rel) continue;

    const absTarget = path.resolve(destReal, rel);
    const relCheck = path.relative(destReal, absTarget);
    if (!relCheck || relCheck === '..' || relCheck.startsWith(`..${path.sep}`) || path.isAbsolute(relCheck)) {
      throw new Error(`SECURITY_VIOLATION_ZIPSLIP: Tar target escapes destDir: "${fullEntryName}"`);
    }

    fs.mkdirSync(path.dirname(absTarget), { recursive: true });
    fs.writeFileSync(absTarget, dataSlice);
    extractedFiles++;
  }

  return { extractedFiles, sha256: actualSha };
}

export function validateCorpusV2AntiLeakage(
  manifest: CorpusV2Manifest,
  sealedLabels?: CorpusV2SealedLabelsFile
): CorpusV2AntiLeakageReport {
  const errors: string[] = [];
  const warnings: string[] = [];

  const ownerSplitMap = new Map<string, Set<CorpusV2Split>>();
  const cveSplitMap = new Map<string, Set<CorpusV2Split>>();
  const tierCounts: Record<CorpusV2Tier, number> = { A: 0, B: 0, C: 0 };
  let devTuneCount = 0;
  let heldOutBlindCount = 0;
  let postCutoffBlindTierBCount = 0;

  for (const entry of manifest.entries) {
    tierCounts[entry.tier] = (tierCounts[entry.tier] ?? 0) + 1;
    if (entry.split === 'dev-tune') devTuneCount++;
    else heldOutBlindCount++;

    if (!isAllowedSpdxLicense(entry.spdxLicense)) {
      errors.push(
        `Entry "${entry.id}" (${entry.repoSlug}) uses disallowed license "${entry.spdxLicense}". Allowlist: ${[...ALLOWED_CORPUS_V2_SPDX].join(', ')}`
      );
    }

    if (!/^[0-9a-f]{40}$/i.test(entry.commitSha)) {
      errors.push(`Entry "${entry.id}" does not have a pinned 40-hex commitSha.`);
    }
    if (!/^[0-9a-f]{64}$/i.test(entry.tarballSha256)) {
      errors.push(`Entry "${entry.id}" does not have a verified 64-hex tarballSha256.`);
    }

    const family = entry.ownerFamily.toLowerCase();
    const ownerSplits = ownerSplitMap.get(family) ?? new Set<CorpusV2Split>();
    ownerSplits.add(entry.split);
    ownerSplitMap.set(family, ownerSplits);

    const cveRoot =
      entry.cveRootCommit ??
      (entry.split === 'held-out-blind' ? sealedLabels?.labels[entry.id]?.cveRootCommit : undefined);
    if (cveRoot) {
      const cSplits = cveSplitMap.get(cveRoot) ?? new Set<CorpusV2Split>();
      cSplits.add(entry.split);
      cveSplitMap.set(cveRoot, cSplits);
    }

    // Rule 4: Sealed Manifest Isolation
    if (entry.split === 'held-out-blind') {
      if (entry.expectedPositive !== undefined || entry.expectedBugClasses !== undefined) {
        errors.push(
          `Rule 4 violation: held-out-blind entry "${entry.id}" exposes inline ground-truth labels in public manifest.`
        );
      }
      if (!entry.sealedLabelRef) {
        errors.push(`Rule 4 violation: held-out-blind entry "${entry.id}" missing sealedLabelRef.`);
      } else if (sealedLabels && !sealedLabels.labels[entry.sealedLabelRef]) {
        errors.push(
          `Rule 4 violation: sealed labels file missing label for "${entry.sealedLabelRef}".`
        );
      }

      if (entry.tier === 'B') {
        const pubAt = entry.advisoryPublishedAt ?? sealedLabels?.labels[entry.id]?.advisoryPublishedAt;
        if (pubAt && pubAt >= manifest.temporalCutoffIso) {
          postCutoffBlindTierBCount++;
        }
      }
    }
  }

  // Rule 1: Repo/Org/Fork-Family Grouping
  for (const [family, splits] of ownerSplitMap.entries()) {
    if (splits.size > 1) {
      errors.push(
        `Rule 1 leakage: ownerFamily "${family}" straddles both dev-tune and held-out-blind splits.`
      );
    }
  }

  // Rule 2: CVE Root-Commit Deduplication
  for (const [cveRoot, splits] of cveSplitMap.entries()) {
    if (splits.size > 1) {
      errors.push(
        `Rule 2 leakage: cveRootCommit "${cveRoot}" straddles both dev-tune and held-out-blind splits.`
      );
    }
  }

  if (tierCounts.B > 0 && postCutoffBlindTierBCount === 0) {
    warnings.push('Rule 5 notice: no Tier B held-out-blind advisories exceed temporalCutoffIso.');
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    summary: {
      totalEntries: manifest.entries.length,
      devTuneCount,
      heldOutBlindCount,
      tierCounts,
      postCutoffBlindTierBCount
    }
  };
}

export function readAndConsumeBlindEvalBudget(opts: {
  budgetPath: string;
  waveId: string;
  maxAllowed?: number;
  consume?: boolean;
}): { allowed: boolean; state: CorpusV2BlindEvalBudgetState } {
  const maxAllowed = opts.maxAllowed ?? MAX_BLIND_EVAL_BUDGET_PER_WAVE;
  let state: CorpusV2BlindEvalBudgetState = {
    schemaVersion: 'blind-eval-budget/v1',
    waveId: opts.waveId,
    blindEvalCount: 0,
    maxAllowed
  };

  if (fs.existsSync(opts.budgetPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(opts.budgetPath, 'utf8')) as CorpusV2BlindEvalBudgetState;
      if (parsed.waveId === opts.waveId && typeof parsed.blindEvalCount === 'number') {
        state = { ...parsed, maxAllowed };
      }
    } catch {
      // reset corrupted tracker cleanly
    }
  }

  if (state.blindEvalCount >= maxAllowed) {
    return { allowed: false, state };
  }

  if (opts.consume) {
    state.blindEvalCount += 1;
    state.lastEvaluatedAt = new Date().toISOString();
    fs.mkdirSync(path.dirname(opts.budgetPath), { recursive: true });
    fs.writeFileSync(opts.budgetPath, `${JSON.stringify(state, null, 2)}\n`, 'utf8');
  }

  return { allowed: true, state };
}

export async function ensureCorpusV2CommitExtracted(opts: {
  cacheDir: string;
  entryId: string;
  repoSlug: string;
  commitSha: string;
  tarballSha256: string;
  online: boolean;
  tarGzFetcher?: (url: string) => Promise<Buffer>;
}): Promise<{ repoDir: string }> {
  const repoDir = path.join(opts.cacheDir, opts.entryId, opts.commitSha);
  const markerPath = path.join(repoDir, '.prodweld-tarball.sha256');
  if (fs.existsSync(markerPath)) {
    const recorded = fs.readFileSync(markerPath, 'utf8').trim();
    if (recorded.toLowerCase() === opts.tarballSha256.toLowerCase()) {
      return { repoDir };
    }
  }

  if (!opts.online) {
    throw new Error(
      `CACHE_MISS_OFFLINE: Missing verified cached tarball directory for ${opts.entryId}@${opts.commitSha.slice(0, 8)} in "${repoDir}".`
    );
  }

  const url = buildCodeloadTarballUrl(opts.repoSlug, opts.commitSha);
  const buf = opts.tarGzFetcher
    ? await opts.tarGzFetcher(url)
    : await (async () => {
        const res = await fetch(url, {
          headers: { 'User-Agent': 'ProdWeld-WeldCorpus-v2/2.0' },
          signal: AbortSignal.timeout(45_000)
        });
        if (!res.ok) {
          throw new Error(`HTTP ${res.status} fetching tarball ${url}`);
        }
        return Buffer.from(await res.arrayBuffer());
      })();

  extractSafeTarGzBuffer({
    tarGzBuffer: buf,
    expectedSha256: opts.tarballSha256,
    destDir: repoDir,
    stripTopDir: true
  });
  fs.writeFileSync(markerPath, `${opts.tarballSha256}\n`, 'utf8');
  return { repoDir };
}

function percentile95(values: readonly number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.ceil(sorted.length * 0.95) - 1);
  return Number((sorted[idx] ?? 0).toFixed(2));
}

function derivePredictedProbability(findings: readonly { severity: string; confidence?: number }[]): number {
  const highFindings = findings.filter((f) => f.severity === 'P0' || f.severity === 'P1');
  if (highFindings.length === 0) return 0.03;
  let maxConf = 0.72;
  for (const f of highFindings) {
    const base = f.severity === 'P0' ? 0.9 : 0.78;
    const conf = typeof f.confidence === 'number' && Number.isFinite(f.confidence) ? f.confidence : base;
    if (conf > maxConf) maxConf = conf;
  }
  return Math.max(0.55, Math.min(0.99, Number(maxConf.toFixed(4))));
}

export async function runCorpusV2Replay(opts: {
  manifestPath: string;
  sealedLabelsPath?: string;
  cacheDir: string;
  splitFilter?: CorpusV2Split | 'all';
  online?: boolean;
  waveId?: string;
  budgetPath?: string;
  maxBlindEvalsPerWave?: number;
  tarGzFetcher?: (url: string) => Promise<Buffer>;
}): Promise<CorpusV2ReplayReport> {
  const splitFilter = opts.splitFilter ?? 'dev-tune';
  const online = opts.online ?? false;
  const manifest = JSON.parse(fs.readFileSync(opts.manifestPath, 'utf8')) as CorpusV2Manifest;

  let sealedLabels: CorpusV2SealedLabelsFile | undefined;
  if (splitFilter !== 'dev-tune') {
    if (!opts.sealedLabelsPath || !fs.existsSync(opts.sealedLabelsPath)) {
      throw new Error(
        `Sealed blind labels file required for split="${splitFilter}": ${String(opts.sealedLabelsPath)}`
      );
    }
    sealedLabels = JSON.parse(fs.readFileSync(opts.sealedLabelsPath, 'utf8')) as CorpusV2SealedLabelsFile;
  } else if (opts.sealedLabelsPath && fs.existsSync(opts.sealedLabelsPath)) {
    sealedLabels = JSON.parse(fs.readFileSync(opts.sealedLabelsPath, 'utf8')) as CorpusV2SealedLabelsFile;
  }

  const antiLeakage = validateCorpusV2AntiLeakage(manifest, sealedLabels);
  if (!antiLeakage.valid) {
    throw new Error(`WeldCorpus v2 anti-leakage validation failed: ${antiLeakage.errors.join('; ')}`);
  }

  let blindEvalBudget: CorpusV2BlindEvalBudgetState | undefined;
  if (splitFilter === 'held-out-blind' || splitFilter === 'all') {
    const budgetFile = opts.budgetPath ?? path.join(opts.cacheDir, 'blind-eval-budget.json');
    const budgetCheck = readAndConsumeBlindEvalBudget({
      budgetPath: budgetFile,
      waveId: opts.waveId ?? 'wave-h',
      maxAllowed: opts.maxBlindEvalsPerWave ?? MAX_BLIND_EVAL_BUDGET_PER_WAVE,
      consume: true
    });
    blindEvalBudget = budgetCheck.state;
    if (!budgetCheck.allowed) {
      throw new Error(
        `BLIND_EVAL_BUDGET_EXCEEDED: blindEvalCount=${budgetCheck.state.blindEvalCount} reached max=${budgetCheck.state.maxAllowed} for wave "${budgetCheck.state.waveId}".`
      );
    }
  }

  const targetEntries =
    splitFilter === 'all'
      ? manifest.entries
      : manifest.entries.filter((e) => e.split === splitFilter);

  const cases: CorpusV2EvaluationCaseResult[] = [];
  const skippedReasons: string[] = [];
  const predictions: ProbabilisticPrediction[] = [];
  const latencies: number[] = [];
  let tp = 0;
  let fn = 0;
  let fp = 0;
  let tn = 0;

  const evaluateRepoState = async (params: {
    entry: CorpusV2Entry;
    phase: 'single' | 'fix-parent' | 'fix-commit';
    commitSha: string;
    tarballSha256: string;
    expectedPositive: boolean;
    expectedBugClasses: readonly string[];
  }): Promise<void> => {
    const { repoDir } = await ensureCorpusV2CommitExtracted({
      cacheDir: opts.cacheDir,
      entryId: params.entry.id,
      repoSlug: params.entry.repoSlug,
      commitSha: params.commitSha,
      tarballSha256: params.tarballSha256,
      online,
      tarGzFetcher: opts.tarGzFetcher
    });

    const t0 = performance.now();
    const report = await runAudit({
      tier: 'fast',
      repoPath: repoDir,
      label: `${params.entry.id}:${params.phase}`,
      online: false,
      adjudicate: true
    });
    const latencyMs = Number((performance.now() - t0).toFixed(2));
    latencies.push(latencyMs);

    const rawP0P1 = report.findings.filter((f) => f.severity === 'P0' || f.severity === 'P1');
    const scopedSet =
      params.entry.changedFiles && params.entry.changedFiles.length > 0
        ? new Set(params.entry.changedFiles.map((cf) => cf.replace(/\\/g, '/')))
        : null;
    const p0p1Findings = scopedSet
      ? rawP0P1.filter((f) => f.filePath && scopedSet.has(f.filePath.replace(/\\/g, '/')))
      : rawP0P1;
    const bugClasses = p0p1Findings.map((f) => f.bugClass);
    const bugSet = new Set(bugClasses);
    const p0Count = p0p1Findings.filter((f) => f.severity === 'P0').length;
    const p1Count = p0p1Findings.filter((f) => f.severity === 'P1').length;

    const predictedProbability = derivePredictedProbability(p0p1Findings);
    const normalizedExpectedBugClasses = params.expectedBugClasses
      .map((bc) => bc.trim())
      .filter((bc) => bc.length > 0);

    // Fail closed on hollow positive labels: never credit arbitrary P0/P1 findings as a True Positive.
    if (params.expectedPositive && normalizedExpectedBugClasses.length === 0) {
      skippedReasons.push(
        `${params.entry.id}:${params.phase}: UNLABELED positive entry has empty expectedBugClasses (excluded from TP/FN/TPR scoring)`
      );
      cases.push({
        id: params.entry.id,
        tier: params.entry.tier,
        split: params.entry.split,
        phase: params.phase,
        expectedPositive: params.expectedPositive,
        predictedPositive: false,
        outcome: 'UNLABELED',
        predictedProbability,
        p0Count,
        p1Count,
        latencyMs,
        findingBugClasses: [...bugSet]
      });
      return;
    }

    const predictedPositive = params.expectedPositive
      ? normalizedExpectedBugClasses.every((bc) => bugSet.has(bc))
      : p0p1Findings.length > 0;

    let outcome: 'TP' | 'FN' | 'FP' | 'TN';
    if (params.expectedPositive) {
      if (predictedPositive) {
        tp++;
        outcome = 'TP';
      } else {
        fn++;
        outcome = 'FN';
      }
    } else {
      if (predictedPositive) {
        fp++;
        outcome = 'FP';
      } else {
        tn++;
        outcome = 'TN';
      }
    }

    predictions.push({
      predictedProbability,
      actualPositive: params.expectedPositive
    });

    cases.push({
      id: params.entry.id,
      tier: params.entry.tier,
      split: params.entry.split,
      phase: params.phase,
      expectedPositive: params.expectedPositive,
      predictedPositive,
      outcome,
      predictedProbability,
      p0Count,
      p1Count,
      latencyMs,
      findingBugClasses: [...bugSet]
    });
  };

  for (const entry of targetEntries) {
    try {
      const label =
        entry.split === 'held-out-blind'
          ? sealedLabels?.labels[entry.sealedLabelRef ?? entry.id]
          : {
              expectedPositive: Boolean(entry.expectedPositive),
              expectedBugClasses: entry.expectedBugClasses ?? []
            };
      if (!label) {
        skippedReasons.push(`${entry.id}: missing label`);
        continue;
      }

      if (entry.tier === 'B' && entry.fixParentSha && entry.fixParentTarballSha256) {
        // Evaluate vulnerable parent commit (expectedPositive: true) AND fixed commit (clean control: false)
        await evaluateRepoState({
          entry,
          phase: 'fix-parent',
          commitSha: entry.fixParentSha,
          tarballSha256: entry.fixParentTarballSha256,
          expectedPositive: true,
          expectedBugClasses: label.expectedBugClasses
        });
        await evaluateRepoState({
          entry,
          phase: 'fix-commit',
          commitSha: entry.commitSha,
          tarballSha256: entry.tarballSha256,
          expectedPositive: false,
          expectedBugClasses: []
        });
      } else {
        await evaluateRepoState({
          entry,
          phase: 'single',
          commitSha: entry.commitSha,
          tarballSha256: entry.tarballSha256,
          expectedPositive: label.expectedPositive,
          expectedBugClasses: label.expectedBugClasses
        });
      }
    } catch (err) {
      skippedReasons.push(`${entry.id}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  return {
    schemaVersion: 'weldbench-corpus-replay/v2',
    generatedAt: new Date().toISOString(),
    splitFilter,
    online,
    skippedRepos: skippedReasons.length,
    skippedReasons,
    evaluatedCases: cases.filter((c) => c.outcome !== 'UNLABELED').length,
    binaryMetrics: computeBinaryBenchmarkMetrics({ tp, fn, fp, tn }),
    calibrationMetrics: computeCalibrationProbabilityMetrics(predictions),
    latencyP95Ms: percentile95(latencies),
    antiLeakage,
    ...(blindEvalBudget ? { blindEvalBudget } : {}),
    cases
  };
}
