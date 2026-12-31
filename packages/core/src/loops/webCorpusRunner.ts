import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { evaluateRobotsTxtForAgent, ROBOTS_TXT_MAX_BYTES } from '../analysis/aiCrawlerMatrix.js';
import { validatePublicWebUrl } from '../analysis/publicTargetGuard.js';
import { ingestFalsePositives } from '../exchange/fpQueue.js';
import { ingestGapProposals, resolveExchangeDir } from '../exchange/gapQueue.js';
import {
  AUDIT_EXCHANGE_SCHEMA_VERSION,
  type FalsePositiveProposal,
  type RuleGapProposal
} from '../exchange/schema.js';
import { applyWeldShieldPublicTransform } from '../report/sanitization.js';
import { launchBrowserSafe, runAudit } from '../runner/runAudit.js';
import type { AuditReport, PlaywrightBrowserLike, RunAuditOptions } from '../types.js';
import { buildFpTriagePlan, type FpTriagePlan } from './fpTriage.js';

export type WebCorpusLane = 'active-authorized' | 'passive-polite';

export interface WebCorpusTarget {
  id: string;
  url: string;
  lane: WebCorpusLane;
  bucket: string;
  archetype: string;
  isCleanControl?: boolean;
  localDocker?: boolean;
  notes?: string;
}

export interface WebCorpusWatchlistFile {
  schemaVersion: string;
  description?: string;
  targets: WebCorpusTarget[];
}

export type WebCorpusOutcomeStatus =
  | 'DONE'
  | 'WAF_BLOCKED'
  | 'ROBOTS_DISALLOWED'
  | 'SSRF_BLOCKED'
  | 'TIMEOUT'
  | 'ERROR';

export interface WebCorpusCheckpointEntry {
  id: string;
  url: string;
  lane: WebCorpusLane;
  bucket: string;
  isCleanControl: boolean;
  status: WebCorpusOutcomeStatus;
  recordedAt: string;
  reportPath?: string;
  wafVendor?: string;
  wafIndicator?: string;
  reason?: string;
  score?: number;
  grade?: string;
  p0Count?: number;
  p1Count?: number;
  p2Count?: number;
  auditorErrors?: Array<{ auditorId: string; message: string }>;
  cleanControlDrift?: Array<{ auditorId: string; bugClass: string; severity: 'P0' | 'P1'; title: string }>;
  durationMs: number;
}

export interface WebCorpusHistoryEntry {
  recordedAt: string;
  corpusLabel: string;
  attempted: number;
  done: number;
  wafBlocked: number;
  robotsDisallowed: number;
  ssrfBlocked: number;
  timeout: number;
  error: number;
  cleanControlSites: number;
  cleanControlDriftFindings: number;
  wildOutlierClusters: number;
}

export interface WebCorpusHistoryFile {
  schemaVersion: typeof AUDIT_EXCHANGE_SCHEMA_VERSION;
  updatedAt: string;
  runs: WebCorpusHistoryEntry[];
}

export interface WebCorpusStateFile {
  schemaVersion: '1.0.0';
  poolCursor: number;
  updatedAt: string;
}

export interface WebCorpusBenchmarkSummary {
  schemaVersion: '1.0.0';
  generatedAt: string;
  corpusLabel: string;
  totalSelected: number;
  totalAttempted: number;
  allSitesFailed?: boolean;
  counts: {
    done: number;
    wafBlocked: number;
    robotsDisallowed: number;
    ssrfBlocked: number;
    timeout: number;
    error: number;
  };
  wafByVendor: Record<string, number>;
  auditorErrorHotspots: Array<{ auditorId: string; count: number; sampleMessage: string }>;
  cleanControlSummary: {
    sitesScanned: number;
    sitesWithP0OrP1: number;
    driftFindings: Array<{
      siteId: string;
      url: string;
      auditorId: string;
      bugClass: string;
      severity: 'P0' | 'P1';
      title: string;
    }>;
  };
  previousRunDelta?: {
    previousRecordedAt: string;
    doneDelta: number;
    wafBlockedDelta: number;
    cleanControlDriftDelta: number;
    wildOutlierClustersDelta: number;
  };
  fpTriageSummary?: {
    wildReportsScanned: number;
    wildOutlierClusterCount: number;
    totalClusters: number;
  };
  ingested?: {
    fpProposalsIngested: number;
    gapProposalsIngested: number;
    historyRecorded: boolean;
  };
  outDir: string;
  healthMarkdownPath: string;
  benchmarkJsonPath: string;
  checkpointPath: string;
  triageMarkdownPath?: string;
}

export interface RunWebCorpusOptions {
  /** 'core', 'pool', 'all', or path to a custom watchlist JSON file. */
  corpus?: string;
  rootDir?: string;
  bucket?: string;
  lane?: WebCorpusLane | 'all';
  includeLocalDocker?: boolean;
  localDockerIds?: readonly string[];
  offset?: number;
  maxSites?: number;
  rotateSlice?: number;
  concurrency?: number;
  hostDelayMs?: number;
  urlTimeoutMs?: number;
  perAuditorTimeoutMs?: number;
  browserRecycleEvery?: number;
  outDir?: string;
  exchangeDir?: string;
  resume?: boolean;
  fresh?: boolean;
  triage?: boolean;
  ingest?: boolean;
  verifyUrls?: boolean;
  online?: boolean;
  userAgent?: string;
  /** Test / DI hooks */
  auditFn?: (opts: RunAuditOptions) => Promise<AuditReport>;
  fetchFn?: typeof fetch;
  lookupFn?: (hostname: string) => Promise<Array<{ address: string; family: number }>>;
  launchBrowserFn?: () => Promise<PlaywrightBrowserLike>;
  now?: () => string;
}

export interface UrlReachabilityRow {
  id: string;
  url: string;
  bucket: string;
  ok: boolean;
  status: number;
  error?: string;
}

export const DEFAULT_PRODWELD_BOT_UA = 'ProdWeldBot/1.0 (+https://prodweld.com)';
const MAX_ALLOWED_CRAWL_DELAY_SEC = 15;
const CORE_WATCHLIST_REL = path.join('calibration', 'watchlists', 'web-corpus-core-150.json');
const POOL_WATCHLIST_REL = path.join('calibration', 'watchlists', 'web-corpus-pool-500.json');

export function makeWebCorpusSlug(target: Pick<WebCorpusTarget, 'id' | 'url'>): string {
  let hostPart = target.id;
  try {
    const parsed = new URL(target.url);
    const portSuffix = parsed.port ? `-${parsed.port}` : '';
    const pathPart =
      parsed.pathname && parsed.pathname !== '/'
        ? `-${parsed.pathname.replace(/^\/+|\/+$/g, '').replace(/[^a-z0-9-]+/gi, '-')}`
        : '';
    hostPart = `${parsed.hostname}${portSuffix}${pathPart}`.replace(/[^a-z0-9-]+/gi, '-').toLowerCase();
  } catch {
    hostPart = target.id.replace(/[^a-z0-9-]+/gi, '-').toLowerCase();
  }
  const hash = crypto.createHash('sha256').update(target.url.toLowerCase()).digest('hex').slice(0, 8);
  return `${hostPart.slice(0, 56).replace(/-+$/g, '') || 'site'}-${hash}`;
}

export function loadWebCorpusWatchlist(
  corpus: string,
  rootDir = process.cwd()
): { label: string; targets: WebCorpusTarget[]; isPool: boolean } {
  const trimmed = (corpus || 'core').trim();
  const readFile = (abs: string): WebCorpusTarget[] => {
    const parsed = JSON.parse(fs.readFileSync(abs, 'utf8')) as Partial<WebCorpusWatchlistFile>;
    if (!parsed || !Array.isArray(parsed.targets)) {
      throw new Error(`Invalid web corpus watchlist at "${abs}" (expected { targets: [...] }).`);
    }
    return parsed.targets;
  };

  if (trimmed === 'core') {
    const p = path.resolve(rootDir, CORE_WATCHLIST_REL);
    return { label: 'core-150', targets: readFile(p), isPool: false };
  }
  if (trimmed === 'pool') {
    const p = path.resolve(rootDir, POOL_WATCHLIST_REL);
    return { label: 'pool-500', targets: readFile(p), isPool: true };
  }
  if (trimmed === 'all') {
    const core = readFile(path.resolve(rootDir, CORE_WATCHLIST_REL));
    const pool = readFile(path.resolve(rootDir, POOL_WATCHLIST_REL));
    return { label: 'all-650', targets: [...core, ...pool], isPool: false };
  }
  const custom = path.resolve(trimmed);
  return { label: path.basename(custom, '.json'), targets: readFile(custom), isPool: false };
}

function loadCorpusState(exchangeDir: string): WebCorpusStateFile {
  const statePath = path.join(exchangeDir, 'web-corpus-state.json');
  if (fs.existsSync(statePath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(statePath, 'utf8')) as Partial<WebCorpusStateFile>;
      if (typeof parsed.poolCursor === 'number' && Number.isFinite(parsed.poolCursor) && parsed.poolCursor >= 0) {
        return {
          schemaVersion: '1.0.0',
          poolCursor: Math.floor(parsed.poolCursor),
          updatedAt: typeof parsed.updatedAt === 'string' ? parsed.updatedAt : new Date().toISOString()
        };
      }
    } catch {
      // fall through to default
    }
  }
  return { schemaVersion: '1.0.0', poolCursor: 0, updatedAt: new Date().toISOString() };
}

function saveCorpusState(exchangeDir: string, state: WebCorpusStateFile): void {
  fs.mkdirSync(exchangeDir, { recursive: true });
  fs.writeFileSync(
    path.join(exchangeDir, 'web-corpus-state.json'),
    JSON.stringify(state, null, 2) + '\n',
    'utf8'
  );
}

function loadCorpusHistory(exchangeDir: string): WebCorpusHistoryFile {
  const histPath = path.join(exchangeDir, 'web-corpus-history.json');
  if (fs.existsSync(histPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(histPath, 'utf8')) as Partial<WebCorpusHistoryFile>;
      if (Array.isArray(parsed.runs)) {
        return {
          schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
          updatedAt: typeof parsed.updatedAt === 'string' ? parsed.updatedAt : new Date().toISOString(),
          runs: parsed.runs as WebCorpusHistoryEntry[]
        };
      }
    } catch {
      // fall through
    }
  }
  return {
    schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
    updatedAt: new Date().toISOString(),
    runs: []
  };
}

function saveCorpusHistory(exchangeDir: string, history: WebCorpusHistoryFile): void {
  fs.mkdirSync(exchangeDir, { recursive: true });
  fs.writeFileSync(
    path.join(exchangeDir, 'web-corpus-history.json'),
    JSON.stringify(history, null, 2) + '\n',
    'utf8'
  );
}

function loadCheckpoint(checkpointPath: string): Map<string, WebCorpusCheckpointEntry> {
  const map = new Map<string, WebCorpusCheckpointEntry>();
  if (!fs.existsSync(checkpointPath)) return map;
  const raw = fs.readFileSync(checkpointPath, 'utf8');
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const entry = JSON.parse(trimmed) as WebCorpusCheckpointEntry;
      if (entry && typeof entry.id === 'string' && typeof entry.status === 'string') {
        map.set(entry.id, entry);
      }
    } catch {
      // skip truncated line
    }
  }
  return map;
}

function appendCheckpoint(checkpointPath: string, entry: WebCorpusCheckpointEntry): void {
  fs.appendFileSync(checkpointPath, JSON.stringify(entry) + '\n', 'utf8');
}

function sleep(ms: number): Promise<void> {
  return ms > 0 ? new Promise((resolve) => setTimeout(resolve, ms)) : Promise.resolve();
}

async function fetchPublicWithSafeRedirects(
  initialUrl: string,
  init: RequestInit,
  opts: {
    fetchFn: typeof fetch;
    allowLoopback: boolean;
    resolveDns: boolean;
    lookupFn?: (hostname: string) => Promise<Array<{ address: string; family: number }>>;
    maxRedirects?: number;
  }
): Promise<Response> {
  const maxRedirects = opts.maxRedirects ?? 5;
  let currentUrl = initialUrl;
  let method = (init.method ?? 'GET').toUpperCase();

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const res = await opts.fetchFn(currentUrl, {
      ...init,
      method,
      redirect: 'manual'
    });
    const isRedirect =
      res.status === 301 ||
      res.status === 302 ||
      res.status === 303 ||
      res.status === 307 ||
      res.status === 308;
    const location = isRedirect ? res.headers.get('location')?.trim() || null : null;
    if (!isRedirect || !location) {
      return res;
    }
    void res.body?.cancel?.().catch(() => {});
    if (hop === maxRedirects) {
      throw new Error(`Too many redirects (>${maxRedirects})`);
    }
    let nextUrl: string;
    try {
      nextUrl = new URL(location, currentUrl).href;
    } catch {
      throw new Error(`Invalid redirect Location "${location}"`);
    }
    const guard = await validatePublicWebUrl(nextUrl, {
      allowLoopback: opts.allowLoopback,
      resolveDns: opts.resolveDns,
      ...(opts.lookupFn ? { lookupFn: opts.lookupFn } : {})
    });
    if (!guard.ok) {
      throw new Error(`SSRF redirect blocked: ${guard.reason}`);
    }
    if (res.status === 303 && method !== 'HEAD') {
      method = 'GET';
    }
    currentUrl = guard.url.href;
  }
  throw new Error(`Too many redirects (>${maxRedirects})`);
}

export async function verifyWebCorpusUrls(
  targets: readonly WebCorpusTarget[],
  opts: {
    outDir: string;
    fetchFn?: typeof fetch;
    lookupFn?: (hostname: string) => Promise<Array<{ address: string; family: number }>>;
    userAgent?: string;
    concurrency?: number;
  }
): Promise<{ total: number; okCount: number; failCount: number; outPath: string; rows: UrlReachabilityRow[] }> {
  const fetchFn = opts.fetchFn ?? fetch;
  const ua = opts.userAgent ?? DEFAULT_PRODWELD_BOT_UA;
  const outDir = path.resolve(opts.outDir);
  fs.mkdirSync(outDir, { recursive: true });
  const maxWorkers = Math.max(1, Math.min(8, opts.concurrency ?? 4));
  const rows: UrlReachabilityRow[] = new Array(targets.length);
  let nextIdx = 0;

  const workers = Array.from({ length: Math.min(maxWorkers, targets.length || 1) }, async () => {
    while (true) {
      const i = nextIdx++;
      if (i >= targets.length) break;
      const t = targets[i]!;
      const allowLoopback = Boolean(t.localDocker && t.lane !== 'passive-polite');
      const guard = await validatePublicWebUrl(t.url, {
        allowLoopback,
        resolveDns: !allowLoopback,
        ...(opts.lookupFn ? { lookupFn: opts.lookupFn } : {})
      });
      if (!guard.ok) {
        rows[i] = { id: t.id, url: t.url, bucket: t.bucket, ok: false, status: 0, error: guard.reason };
        continue;
      }
      try {
        let res = await fetchPublicWithSafeRedirects(
          t.url,
          {
            method: 'HEAD',
            headers: { 'User-Agent': ua },
            signal: AbortSignal.timeout(6_000)
          },
          {
            fetchFn,
            allowLoopback,
            resolveDns: !allowLoopback,
            ...(opts.lookupFn ? { lookupFn: opts.lookupFn } : {})
          }
        );
        if (res.status === 405 || res.status === 501) {
          void res.body?.cancel?.().catch(() => {});
          res = await fetchPublicWithSafeRedirects(
            t.url,
            {
              method: 'GET',
              headers: { 'User-Agent': ua },
              signal: AbortSignal.timeout(6_000)
            },
            {
              fetchFn,
              allowLoopback,
              resolveDns: !allowLoopback,
              ...(opts.lookupFn ? { lookupFn: opts.lookupFn } : {})
            }
          );
        }
        void res.body?.cancel?.().catch(() => {});
        rows[i] = { id: t.id, url: t.url, bucket: t.bucket, ok: res.ok, status: res.status };
      } catch (err) {
        rows[i] = {
          id: t.id,
          url: t.url,
          bucket: t.bucket,
          ok: false,
          status: 0,
          error: err instanceof Error ? err.message : String(err)
        };
      }
    }
  });
  await Promise.all(workers);

  const okCount = rows.filter((r) => r.ok).length;
  const failCount = rows.length - okCount;
  const outPath = path.join(outDir, 'url-reachability.json');
  fs.writeFileSync(
    outPath,
    JSON.stringify({ generatedAt: new Date().toISOString(), total: rows.length, okCount, failCount, rows }, null, 2) + '\n',
    'utf8'
  );
  return { total: rows.length, okCount, failCount, outPath, rows };
}

export function renderWebCorpusHealthMarkdown(summary: WebCorpusBenchmarkSummary): string {
  const lines: string[] = [
    `# ProdWeld Web Corpus Health Report (\`${summary.corpusLabel}\`)`,
    '',
    `- **Generated:** ${summary.generatedAt}`,
    `- **Selected / Attempted:** ${summary.totalSelected} / ${summary.totalAttempted}`,
    `- **DONE:** ${summary.counts.done} · **WAF_BLOCKED:** ${summary.counts.wafBlocked} · **ROBOTS_DISALLOWED:** ${summary.counts.robotsDisallowed} · **SSRF_BLOCKED:** ${summary.counts.ssrfBlocked} · **TIMEOUT:** ${summary.counts.timeout} · **ERROR:** ${summary.counts.error}`,
    ''
  ];

  if (summary.allSitesFailed || (summary.totalAttempted > 0 && summary.counts.done === 0)) {
    lines.push(
      '> **FAIL-CLOSED OUTAGE:** 0/' +
        `${summary.totalAttempted} attempted site(s) completed (\`DONE=0\`). The rotating pool cursor and \`audit-exchange/\` history were preserved without advancement.`,
      ''
    );
  }

  if (summary.previousRunDelta) {
    const d = summary.previousRunDelta;
    lines.push(
      '## Trend vs Previous Run',
      '',
      `- **Previous Run:** ${d.previousRecordedAt}`,
      `- **Done Δ:** ${d.doneDelta >= 0 ? '+' : ''}${d.doneDelta} · **WAF Blocked Δ:** ${d.wafBlockedDelta >= 0 ? '+' : ''}${d.wafBlockedDelta} · **Clean-Control Drift Δ:** ${d.cleanControlDriftDelta >= 0 ? '+' : ''}${d.cleanControlDriftDelta} · **Wild Outlier Clusters Δ:** ${d.wildOutlierClustersDelta >= 0 ? '+' : ''}${d.wildOutlierClustersDelta}`,
      ''
    );
  }

  const wafEntries = Object.entries(summary.wafByVendor).sort((a, b) => b[1] - a[1]);
  if (wafEntries.length > 0) {
    lines.push('## WAF / Anti-Bot Block Breakdown', '', '| Vendor | Blocked Sites |', '| :--- | ---: |');
    for (const [vendor, count] of wafEntries) {
      lines.push(`| ${vendor} | ${count} |`);
    }
    lines.push('');
  }

  lines.push(
    '## Clean-Control Zero-FP Drift',
    '',
    `- **Clean-control sites scanned:** ${summary.cleanControlSummary.sitesScanned}`,
    `- **Clean-control sites with P0/P1 findings:** ${summary.cleanControlSummary.sitesWithP0OrP1}`,
    `- **Total P0/P1 drift findings:** ${summary.cleanControlSummary.driftFindings.length}`,
    ''
  );
  if (summary.cleanControlSummary.driftFindings.length > 0) {
    lines.push('| Sev | Site | Auditor | Rule (`bugClass`) | Title |', '| :---: | :--- | :--- | :--- | :--- |');
    for (const item of summary.cleanControlSummary.driftFindings.slice(0, 40)) {
      lines.push(`| ${item.severity} | ${item.siteId} | \`${item.auditorId}\` | \`${item.bugClass}\` | ${item.title.replace(/\|/g, '/')} |`);
    }
    lines.push('');
  }

  lines.push('## Auditor Crash & Timeout Hotspots', '');
  if (summary.auditorErrorHotspots.length === 0) {
    lines.push('_Zero auditor crashes or timeouts recorded._', '');
  } else {
    lines.push('| Auditor | Hits | Sample Error |', '| :--- | ---: | :--- |');
    for (const h of summary.auditorErrorHotspots) {
      lines.push(`| \`${h.auditorId}\` | ${h.count} | ${h.sampleMessage.replace(/\|/g, '/')} |`);
    }
    lines.push('');
  }

  if (summary.fpTriageSummary) {
    lines.push(
      '## False-Positive Triage Summary',
      '',
      `- **Reports scanned:** ${summary.fpTriageSummary.wildReportsScanned}`,
      `- **>40% wild outlier clusters:** ${summary.fpTriageSummary.wildOutlierClusterCount}`,
      `- **Total ranked clusters:** ${summary.fpTriageSummary.totalClusters}`,
      ''
    );
  }

  return lines.join('\n');
}

export async function runWebCorpus(options: RunWebCorpusOptions = {}): Promise<WebCorpusBenchmarkSummary> {
  const now = options.now ?? (() => new Date().toISOString());
  const rootDir = path.resolve(options.rootDir ?? process.cwd());
  const exchangeDir = resolveExchangeDir(options.exchangeDir);
  const outDir = path.resolve(options.outDir ?? path.join(rootDir, 'out', 'web-corpus'));
  const reportsDir = path.join(outDir, 'reports');
  const checkpointPath = path.join(outDir, 'checkpoint.jsonl');
  fs.mkdirSync(reportsDir, { recursive: true });

  if (options.fresh && fs.existsSync(checkpointPath)) {
    fs.unlinkSync(checkpointPath);
  }

  const loaded = loadWebCorpusWatchlist(options.corpus ?? 'core', rootDir);
  let selected = loaded.targets.slice();

  if (options.bucket) {
    const b = options.bucket.trim().toLowerCase();
    selected = selected.filter((t) => t.bucket.toLowerCase() === b);
  }
  if (options.lane && options.lane !== 'all') {
    selected = selected.filter((t) => t.lane === options.lane);
  }
  if (!options.includeLocalDocker) {
    selected = selected.filter((t) => !t.localDocker);
  } else if (options.localDockerIds && options.localDockerIds.length > 0) {
    const allowedDockerIds = new Set(options.localDockerIds.map((id) => id.trim().toLowerCase()).filter(Boolean));
    selected = selected.filter((t) => !t.localDocker || allowedDockerIds.has(t.id.toLowerCase()));
  }

  let nextPoolCursor: number | undefined;
  if (options.rotateSlice !== undefined && options.rotateSlice > 0 && selected.length > 0) {
    const state = loadCorpusState(exchangeDir);
    const sliceLen = Math.min(Math.floor(options.rotateSlice), selected.length);
    const start = state.poolCursor % selected.length;
    const rotated: WebCorpusTarget[] = [];
    for (let i = 0; i < sliceLen; i++) {
      rotated.push(selected[(start + i) % selected.length]!);
    }
    selected = rotated;
    nextPoolCursor = (start + sliceLen) % loaded.targets.length;
  } else {
    const offset = Math.max(0, Math.floor(options.offset ?? 0));
    if (offset > 0) {
      selected = selected.slice(offset);
    }
    if (options.maxSites !== undefined && options.maxSites > 0) {
      selected = selected.slice(0, Math.floor(options.maxSites));
    }
  }

  if (options.verifyUrls) {
    await verifyWebCorpusUrls(selected, {
      outDir,
      fetchFn: options.fetchFn,
      lookupFn: options.lookupFn,
      userAgent: options.userAgent,
      concurrency: options.concurrency
    });
  }

  const resume = options.resume !== false && !options.fresh;
  const checkpointMap = resume ? loadCheckpoint(checkpointPath) : new Map<string, WebCorpusCheckpointEntry>();
  const pendingTargets = selected.filter((t) => !checkpointMap.has(t.id));

  const fetchFn = options.fetchFn ?? fetch;
  const auditFn = options.auditFn ?? runAudit;
  const userAgent = options.userAgent ?? DEFAULT_PRODWELD_BOT_UA;
  const concurrency = Math.max(1, Math.min(4, options.concurrency ?? 2));
  const hostDelayMs = Math.max(0, Math.floor(options.hostDelayMs ?? 1000));
  const urlTimeoutMs = Math.max(1_000, Math.floor(options.urlTimeoutMs ?? 45_000));
  const perAuditorTimeoutMs = Math.max(1_000, Math.floor(options.perAuditorTimeoutMs ?? 20_000));
  const browserRecycleEvery = Math.max(1, Math.floor(options.browserRecycleEvery ?? 25));

  const launchBrowserFn: () => Promise<PlaywrightBrowserLike> =
    options.launchBrowserFn ??
    (async () => (await launchBrowserSafe('chromium')) as unknown as PlaywrightBrowserLike);

  interface ManagedBrowser {
    browser: PlaywrightBrowserLike;
    scansStarted: number;
    inFlight: number;
    retired: boolean;
    closed: boolean;
  }

  const activeBrowsers = new Set<ManagedBrowser>();
  let currentBrowser: ManagedBrowser | undefined;
  let browserLock: Promise<ManagedBrowser> | undefined;

  const closeManagedBrowser = async (handle: ManagedBrowser): Promise<void> => {
    if (handle.closed) return;
    handle.closed = true;
    activeBrowsers.delete(handle);
    await handle.browser.close().catch(() => {});
  };

  const checkoutBrowser = async (): Promise<ManagedBrowser> => {
    while (true) {
      if (
        currentBrowser &&
        (currentBrowser.scansStarted >= browserRecycleEvery ||
          (currentBrowser.browser.isConnected && !currentBrowser.browser.isConnected()))
      ) {
        const prev = currentBrowser;
        prev.retired = true;
        currentBrowser = undefined;
        if (prev.inFlight === 0) {
          await closeManagedBrowser(prev);
          continue;
        }
      }
      if (currentBrowser && !currentBrowser.retired && !currentBrowser.closed) {
        currentBrowser.scansStarted++;
        currentBrowser.inFlight++;
        return currentBrowser;
      }
      if (!browserLock) {
        browserLock = (async () => {
          const browser = await launchBrowserFn();
          if (browser.isConnected && !browser.isConnected()) {
            await browser.close().catch(() => {});
            throw new Error('Launched browser is already disconnected');
          }
          const handle: ManagedBrowser = {
            browser,
            scansStarted: 0,
            inFlight: 0,
            retired: false,
            closed: false
          };
          activeBrowsers.add(handle);
          currentBrowser = handle;
          return handle;
        })().finally(() => {
          browserLock = undefined;
        });
      }
      await browserLock;
    }
  };

  const releaseBrowser = async (handle: ManagedBrowser): Promise<void> => {
    handle.inFlight = Math.max(0, handle.inFlight - 1);
    if (handle.retired && handle.inFlight === 0) {
      await closeManagedBrowser(handle);
    }
  };

  const robotsCache = new Map<string, Promise<{ body: string; ok: boolean }>>();
  const lastHostRequestAt = new Map<string, number>();

  const fetchRobotsForOrigin = (origin: string): Promise<{ body: string; ok: boolean }> => {
    const existing = robotsCache.get(origin);
    if (existing) return existing;
    const promise = (async () => {
      try {
        const res = await fetchPublicWithSafeRedirects(
          `${origin}/robots.txt`,
          {
            method: 'GET',
            headers: { 'User-Agent': userAgent },
            signal: AbortSignal.timeout(5_000)
          },
          {
            fetchFn,
            allowLoopback: false,
            resolveDns: true,
            ...(options.lookupFn ? { lookupFn: options.lookupFn } : {})
          }
        );
        if (!res.ok) {
          void res.body?.cancel?.().catch(() => {});
          return { body: '', ok: false };
        }
        const text = (await res.text()).slice(0, ROBOTS_TXT_MAX_BYTES);
        return { body: text, ok: true };
      } catch {
        return { body: '', ok: false };
      }
    })();
    robotsCache.set(origin, promise);
    return promise;
  };

  const enforceHostThrottle = async (host: string, minDelayMs: number): Promise<void> => {
    const prev = lastHostRequestAt.get(host) ?? 0;
    const waitMs = Math.max(0, prev + minDelayMs - Date.now());
    lastHostRequestAt.set(host, Date.now() + waitMs);
    if (waitMs > 0) {
      await sleep(waitMs);
    }
  };

  let nextIdx = 0;
  try {
    const workers = Array.from({ length: Math.min(concurrency, pendingTargets.length || 1) }, async () => {
      while (true) {
        const i = nextIdx++;
        if (i >= pendingTargets.length) break;
        const target = pendingTargets[i]!;
        const startMs = Date.now();
        const isPassive = target.lane === 'passive-polite';

        // 1. SSRF / URL Guard
        const guard = await validatePublicWebUrl(target.url, {
          allowLoopback: Boolean(target.localDocker && !isPassive),
          resolveDns: !(target.localDocker && !isPassive),
          ...(options.lookupFn ? { lookupFn: options.lookupFn } : {})
        });
        if (!guard.ok) {
          const entry: WebCorpusCheckpointEntry = {
            id: target.id,
            url: target.url,
            lane: target.lane,
            bucket: target.bucket,
            isCleanControl: Boolean(target.isCleanControl),
            status: guard.code === 'DNS_ERROR' ? 'ERROR' : 'SSRF_BLOCKED',
            recordedAt: now(),
            reason: guard.reason,
            durationMs: Date.now() - startMs
          };
          checkpointMap.set(target.id, entry);
          appendCheckpoint(checkpointPath, entry);
          continue;
        }

        // 2. Polite robots.txt & per-host throttle for passive-polite targets
        if (isPassive) {
          const origin = guard.url.origin;
          const robots = await fetchRobotsForOrigin(origin);
          let effectiveDelayMs = hostDelayMs;
          if (robots.ok && robots.body.trim()) {
            const botEval = evaluateRobotsTxtForAgent(robots.body, 'ProdWeldBot', guard.url.pathname || '/');
            if (!botEval.allowed) {
              const entry: WebCorpusCheckpointEntry = {
                id: target.id,
                url: target.url,
                lane: target.lane,
                bucket: target.bucket,
                isCleanControl: Boolean(target.isCleanControl),
                status: 'ROBOTS_DISALLOWED',
                recordedAt: now(),
                reason: botEval.matchedRule ?? 'Disallowed by robots.txt',
                durationMs: Date.now() - startMs
              };
              checkpointMap.set(target.id, entry);
              appendCheckpoint(checkpointPath, entry);
              continue;
            }
            if (botEval.crawlDelaySec !== undefined) {
              if (botEval.crawlDelaySec > MAX_ALLOWED_CRAWL_DELAY_SEC) {
                const entry: WebCorpusCheckpointEntry = {
                  id: target.id,
                  url: target.url,
                  lane: target.lane,
                  bucket: target.bucket,
                  isCleanControl: Boolean(target.isCleanControl),
                  status: 'ROBOTS_DISALLOWED',
                  recordedAt: now(),
                  reason: `Crawl-delay (${botEval.crawlDelaySec}s) exceeds ${MAX_ALLOWED_CRAWL_DELAY_SEC}s ceiling`,
                  durationMs: Date.now() - startMs
                };
                checkpointMap.set(target.id, entry);
                appendCheckpoint(checkpointPath, entry);
                continue;
              }
              effectiveDelayMs = Math.max(hostDelayMs, Math.ceil(botEval.crawlDelaySec * 1000));
            }
          }
          await enforceHostThrottle(guard.url.hostname.toLowerCase(), effectiveDelayMs);
        }

        // 3. Execute bounded audit with AbortController hard timeout
        const controller = new AbortController();
        const hardTimer = setTimeout(() => controller.abort(), urlTimeoutMs);
        let managed: ManagedBrowser | undefined;
        try {
          managed = await checkoutBrowser();
          const rawReport = await auditFn({
            label: target.url,
            tier: 'release',
            url: target.url,
            browser: managed.browser,
            signal: controller.signal,
            ...(options.online ? { online: true } : {}),
            ...(isPassive
              ? {
                  passiveOnly: true,
                  fuzz: false,
                  bola: false,
                  crawl: false,
                  perAuditorTimeoutMs: Math.min(perAuditorTimeoutMs, 20_000)
                }
              : {
                  passiveOnly: false,
                  perAuditorTimeoutMs: Math.max(perAuditorTimeoutMs, 25_000)
                })
          });

          const sanitizedReport = applyWeldShieldPublicTransform(rawReport);
          const slug = makeWebCorpusSlug(target);
          const reportPath = path.join(reportsDir, `${slug}.json`);
          fs.writeFileSync(reportPath, JSON.stringify(sanitizedReport, null, 2), 'utf8');

          const auditorErrors = rawReport.results
            .filter((r) => r.status === 'ERROR')
            .map((r) => ({
              auditorId: r.auditorId,
              message: r.findings[0]?.title ?? 'Auditor error'
            }));

          const cleanControlDrift = target.isCleanControl
            ? rawReport.findings
                .filter((f): f is typeof f & { severity: 'P0' | 'P1' } => f.severity === 'P0' || f.severity === 'P1')
                .map((f) => ({
                  auditorId: f.auditorId,
                  bugClass: f.bugClass,
                  severity: f.severity,
                  title: f.title
                }))
            : [];

          const entry: WebCorpusCheckpointEntry = rawReport.wafBlocked?.blocked
            ? {
                id: target.id,
                url: target.url,
                lane: target.lane,
                bucket: target.bucket,
                isCleanControl: Boolean(target.isCleanControl),
                status: 'WAF_BLOCKED',
                recordedAt: now(),
                reportPath,
                ...(rawReport.wafBlocked.vendor ? { wafVendor: rawReport.wafBlocked.vendor } : {}),
                wafIndicator: rawReport.wafBlocked.indicator,
                durationMs: Date.now() - startMs
              }
            : {
                id: target.id,
                url: target.url,
                lane: target.lane,
                bucket: target.bucket,
                isCleanControl: Boolean(target.isCleanControl),
                status: 'DONE',
                recordedAt: now(),
                reportPath,
                score: rawReport.summary.score,
                grade: rawReport.summary.grade,
                p0Count: rawReport.summary.p0Count,
                p1Count: rawReport.summary.p1Count,
                p2Count: rawReport.summary.p2Count,
                ...(auditorErrors.length > 0 ? { auditorErrors } : {}),
                ...(cleanControlDrift.length > 0 ? { cleanControlDrift } : {}),
                durationMs: Date.now() - startMs
              };

          checkpointMap.set(target.id, entry);
          appendCheckpoint(checkpointPath, entry);
        } catch (err) {
          const isTimeout = controller.signal.aborted;
          const entry: WebCorpusCheckpointEntry = {
            id: target.id,
            url: target.url,
            lane: target.lane,
            bucket: target.bucket,
            isCleanControl: Boolean(target.isCleanControl),
            status: isTimeout ? 'TIMEOUT' : 'ERROR',
            recordedAt: now(),
            reason: isTimeout
              ? `Hard URL timeout after ${urlTimeoutMs}ms`
              : err instanceof Error
                ? err.message
                : String(err),
            durationMs: Date.now() - startMs
          };
          checkpointMap.set(target.id, entry);
          appendCheckpoint(checkpointPath, entry);
        } finally {
          clearTimeout(hardTimer);
          if (managed) {
            await releaseBrowser(managed);
          }
        }
      }
    });
    await Promise.all(workers);
  } finally {
    for (const handle of [...activeBrowsers]) {
      if (handle.closed) continue;
      handle.closed = true;
      activeBrowsers.delete(handle);
      await handle.browser.close().catch(() => {});
    }
  }

  // Summarize all checkpointed entries for the selected targets
  const selectedIds = new Set(selected.map((t) => t.id));
  const entries = [...checkpointMap.values()].filter((e) => selectedIds.has(e.id));

  const counts = {
    done: 0,
    wafBlocked: 0,
    robotsDisallowed: 0,
    ssrfBlocked: 0,
    timeout: 0,
    error: 0
  };
  const wafByVendor: Record<string, number> = {};
  const errorStats = new Map<string, { count: number; sampleMessage: string }>();
  const cleanControlDrift: WebCorpusBenchmarkSummary['cleanControlSummary']['driftFindings'] = [];
  let cleanControlSitesScanned = 0;
  let cleanControlSitesWithP0OrP1 = 0;

  for (const e of entries) {
    switch (e.status) {
      case 'DONE':
        counts.done++;
        if (e.isCleanControl) {
          cleanControlSitesScanned++;
          if (e.cleanControlDrift && e.cleanControlDrift.length > 0) {
            cleanControlSitesWithP0OrP1++;
            for (const d of e.cleanControlDrift) {
              cleanControlDrift.push({ siteId: e.id, url: e.url, ...d });
            }
          }
        }
        for (const ae of e.auditorErrors ?? []) {
          const prev = errorStats.get(ae.auditorId);
          if (prev) {
            prev.count++;
          } else {
            errorStats.set(ae.auditorId, { count: 1, sampleMessage: ae.message });
          }
        }
        break;
      case 'WAF_BLOCKED': {
        counts.wafBlocked++;
        const vendor = e.wafVendor ?? 'Unknown';
        wafByVendor[vendor] = (wafByVendor[vendor] ?? 0) + 1;
        break;
      }
      case 'ROBOTS_DISALLOWED':
        counts.robotsDisallowed++;
        break;
      case 'SSRF_BLOCKED':
        counts.ssrfBlocked++;
        break;
      case 'TIMEOUT':
        counts.timeout++;
        break;
      case 'ERROR':
        counts.error++;
        break;
    }
  }

  const allSitesFailed = entries.length > 0 && counts.done === 0;

  // Advance rotating pool cursor only when at least one site completed and ingest is not explicitly disabled
  if (nextPoolCursor !== undefined && !allSitesFailed && options.ingest !== false) {
    saveCorpusState(exchangeDir, {
      schemaVersion: '1.0.0',
      poolCursor: nextPoolCursor,
      updatedAt: now()
    });
  }

  const auditorErrorHotspots = [...errorStats.entries()]
    .map(([auditorId, info]) => ({ auditorId, count: info.count, sampleMessage: info.sampleMessage }))
    .sort((a, b) => b.count - a.count);

  // Run FP triage over persisted reports directory
  let triagePlan: FpTriagePlan | undefined;
  let triageMarkdownPath: string | undefined;
  if (options.triage !== false) {
    triagePlan = await buildFpTriagePlan({
      rootDir,
      exchangeDir,
      reportsDir,
      outDir,
      messyBenchmarkPath: path.join(rootDir, 'calibration', 'messyCorpusBenchmark.json'),
      writeFiles: true
    });
    const srcMd = path.join(outDir, 'FP_TRIAGE_PLAN.md');
    triageMarkdownPath = path.join(outDir, 'WEB_FP_TRIAGE_PLAN.md');
    if (fs.existsSync(srcMd)) {
      fs.copyFileSync(srcMd, triageMarkdownPath);
    }
  }

  const history = loadCorpusHistory(exchangeDir);
  const prevRun = history.runs.length > 0 ? history.runs[history.runs.length - 1] : undefined;
  const previousRunDelta = prevRun
    ? {
        previousRecordedAt: prevRun.recordedAt,
        doneDelta: counts.done - prevRun.done,
        wafBlockedDelta: counts.wafBlocked - prevRun.wafBlocked,
        cleanControlDriftDelta: cleanControlDrift.length - prevRun.cleanControlDriftFindings,
        wildOutlierClustersDelta: (triagePlan?.wildOutlierClusterCount ?? 0) - prevRun.wildOutlierClusters
      }
    : undefined;

  let fpProposalsIngested = 0;
  let gapProposalsIngested = 0;
  let historyRecorded = false;

  if (options.ingest && !allSitesFailed) {
    const recordedAt = now();
    if (cleanControlDrift.length > 0) {
      const fpProposals: FalsePositiveProposal[] = cleanControlDrift.map((d) => ({
        schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
        fpId: `web-ctrl-${crypto.createHash('sha256').update(`${d.siteId}::${d.auditorId}::${d.bugClass}`).digest('hex').slice(0, 12)}`,
        sourceTool: 'web-corpus-clean-control',
        reportedAt: recordedAt,
        auditorId: d.auditorId,
        ruleId: d.bugClass,
        ruleFamily: d.auditorId,
        severity: d.severity,
        reason: `Clean-control drift on ${d.siteId}: ${d.title}`,
        sanitizedSnippet: d.url,
        target: d.url,
        status: 'open',
        seenCount: 1
      }));
      const fpRes = ingestFalsePositives({
        proposals: fpProposals,
        exchangeDir,
        now
      });
      fpProposalsIngested = fpRes.ingestedNew + fpRes.mergedExisting;
    }

    const recurringHotspots = auditorErrorHotspots.filter((h) => h.count >= 3);
    if (recurringHotspots.length > 0) {
      const gapProposals: RuleGapProposal[] = recurringHotspots.map((h) => ({
        schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
        gapId: `web-hotspot-${h.auditorId}`,
        sourceTool: 'web-corpus-health',
        discoveredAt: recordedAt,
        ruleFamily: 'url-auditor-resilience',
        severity: 'P1',
        title: `Recurring URL auditor error/timeout in ${h.auditorId} (${h.count} sites)`,
        genericPattern: `URL auditor "${h.auditorId}" threw or timed out across >= 3 live web corpus sites.`,
        whyMissed: 'Observed during live web corpus sweep; needs defensive DOM/timeout hardening.',
        sanitizedExample: h.sampleMessage.slice(0, 200),
        suggestedRuleId: `harden-${h.auditorId}`,
        status: 'proposed',
        seenCount: h.count,
        generalizable: true
      }));
      const gapRes = await ingestGapProposals({
        proposals: gapProposals,
        exchangeDir,
        now
      });
      gapProposalsIngested = gapRes.ingestedNew + gapRes.mergedExisting;
    }

    history.updatedAt = recordedAt;
    history.runs = [
      ...history.runs.slice(-49),
      {
        recordedAt,
        corpusLabel: loaded.label,
        attempted: entries.length,
        done: counts.done,
        wafBlocked: counts.wafBlocked,
        robotsDisallowed: counts.robotsDisallowed,
        ssrfBlocked: counts.ssrfBlocked,
        timeout: counts.timeout,
        error: counts.error,
        cleanControlSites: cleanControlSitesScanned,
        cleanControlDriftFindings: cleanControlDrift.length,
        wildOutlierClusters: triagePlan?.wildOutlierClusterCount ?? 0
      }
    ];
    saveCorpusHistory(exchangeDir, history);
    historyRecorded = true;
  }

  const benchmarkJsonPath = path.join(outDir, 'webCorpusBenchmark.json');
  const healthMarkdownPath = path.join(outDir, 'WEB_CORPUS_HEALTH.md');

  const summary: WebCorpusBenchmarkSummary = {
    schemaVersion: '1.0.0',
    generatedAt: now(),
    corpusLabel: loaded.label,
    totalSelected: selected.length,
    totalAttempted: entries.length,
    ...(allSitesFailed ? { allSitesFailed: true } : {}),
    counts,
    wafByVendor,
    auditorErrorHotspots,
    cleanControlSummary: {
      sitesScanned: cleanControlSitesScanned,
      sitesWithP0OrP1: cleanControlSitesWithP0OrP1,
      driftFindings: cleanControlDrift
    },
    ...(previousRunDelta ? { previousRunDelta } : {}),
    ...(triagePlan
      ? {
          fpTriageSummary: {
            wildReportsScanned: triagePlan.wildReportsScanned,
            wildOutlierClusterCount: triagePlan.wildOutlierClusterCount,
            totalClusters: triagePlan.clusters.length
          }
        }
      : {}),
    ...(options.ingest ? { ingested: { fpProposalsIngested, gapProposalsIngested, historyRecorded } } : {}),
    outDir,
    healthMarkdownPath,
    benchmarkJsonPath,
    checkpointPath,
    ...(triageMarkdownPath ? { triageMarkdownPath } : {})
  };

  fs.writeFileSync(benchmarkJsonPath, JSON.stringify(summary, null, 2) + '\n', 'utf8');
  fs.writeFileSync(healthMarkdownPath, renderWebCorpusHealthMarkdown(summary), 'utf8');

  return summary;
}
