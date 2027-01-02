import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { Browser } from 'playwright';
import { discoverAuditors } from '../registry/auditorLoader.js';
import { runWithAstCache } from '../analysis/astHelper.js';
import type { AiCrawlerMatrixReport } from '../analysis/aiCrawlerMatrix.js';
import {
  buildEdgeAndStackFingerprint,
  type EdgeFingerprintReport,
  type RuntimeStackSignal
} from '../analysis/edgeFingerprint.js';
import {
  COLLECT_WAF_INTERSTITIAL_DOM_SCRIPT,
  detectWafInterstitialSignal,
  type WafInterstitialDomProbe
} from '../analysis/wafInterstitialDetector.js';
import { classifyScopeCoverage } from '../analysis/scopeCoverage.js';
import { evaluateSelfDiagnostics } from '../analysis/selfDiagnostics.js';
import {
  deriveSurfaceProfile,
  type DomSurfaceSignals,
  type SurfaceProfile
} from '../analysis/surfaceSignals.js';
import { evaluateInvariants } from '../invariants/invariantsEvaluator.js';
import { validateInvariantsFile } from '../invariants/invariantsSchema.js';
import { loadOrRefreshWarmContext } from '../mcp/warmContextCache.js';
import {
  applyGovernedSuppressions,
  extractInlineSuppressions,
  loadSuppressionsFile
} from './suppressions.js';
import {
  applyRepoLocalAdaptiveCalibration,
  loadRepoLocalFpFeedback
} from '../calibration/adaptiveCalibration.js';
import { adjudicateReportFindings } from './findingAdjudicator.js';
import { correlateAgenticFlowChains } from './agenticFlowCorrelator.js';
import { summarizeAppContextV2 } from './appContextGraph.js';
import { correlateCompoundChains } from './compoundChainCorrelator.js';
import { correlateContractDriftChains } from './contractDriftCorrelator.js';
import { rankKeystoneFixesWithTelemetry } from './keystoneFixRanker.js';
import { evaluateRuntimeMitigation } from './runtimeMitigationEvaluator.js';
import { buildAndTraverseSecurityGraphV4 } from './securityGraphV4.js';
import {
  buildSymbolProofIndex,
  matchSymbolProofForFinding
} from './symbolReachability.js';
import { correlateTaintLiteChains } from './taintLiteCorrelator.js';
import {
  attachLiveProofToChains,
  extractLiveProbeCandidates,
  runStaticLiveProbes,
  type LiveProbeObservation
} from './staticLiveFusion.js';
import { evaluateUnindictedGate } from './unindictedGate.js';
import {
  getSameOriginBypassHeaders,
  resolvePreviewTarget,
  stripPreviewSecretsFromHeaders,
  type PreviewBypassHeader,
  type PreviewProvenance
} from './previewUrlResolver.js';
import { clampMaxPages, discoverCrawlRoutes } from './routeCrawler.js';
import { runStackRadar } from '../exchange/stackRadar.js';
import { sanitizeTextForWeldShield } from '../report/sanitization.js';
import { computeScoreSummary, isMaliciousAdvisoryFinding } from '../report/scoring.js';
import { startStaticPreviewServer } from '../server/staticPreviewServer.js';
import {
  tierIncludes,
  type ArcContextGraphV2,
  type AuditFinding,
  type AuditProgressEvent,
  type AuditProgressFindingSummary,
  type AuditReport,
  type AuditReportSummary,
  type AuditorResult,
  type AuditTier,
  type BrowserEngineName,
  type BugClassCoverageEntry,
  type CoreWebVitals,
  type CoverageStatus,
  type EphemeralScanHints,
  type NetworkRecord,
  type ProdWeldAuditor,
  type ProdWeldConfig,
  type RepoAuditContext,
  type RepoFileEntry,
  type RunAuditOptions,
  type RuntimeMitigationProfile,
  type SemanticDomSnapshot,
  type TargetCapabilities,
  type UrlAuditContext,
  type UrlTelemetry
} from '../types.js';

export type { RunAuditOptions } from '../types.js';

export type NavigationFailureKind = 'tls-error' | 'network-error';

export interface ClassifiedNavigationError {
  kind: NavigationFailureKind;
  code: string;
  auditorId: 'domain-email-auth' | 'runtime-errors';
  bugClass: 'expiring-tls-cert' | 'failed-network-request';
  title: string;
  detail: string;
  recommendation: string;
}

const TLS_NAV_ERROR_RE =
  /(ERR_CERT_[A-Z0-9_]+|ERR_SSL_[A-Z0-9_]+|ERR_TLS_[A-Z0-9_]+|CERT_HAS_EXPIRED|DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN|UNABLE_TO_VERIFY_LEAF_SIGNATURE|SEC_ERROR_[A-Z0-9_]+|SSL_ERROR_[A-Z0-9_]+|MOZILLA_PKIX_ERROR_[A-Z0-9_]+|The certificate for this server is invalid)/i;
const NETWORK_NAV_ERROR_RE =
  /(ERR_CONNECTION_TIMED_OUT|ERR_TIMED_OUT|ERR_NAME_NOT_RESOLVED|ERR_CONNECTION_REFUSED|ERR_CONNECTION_RESET|ERR_CONNECTION_CLOSED|ERR_ADDRESS_UNREACHABLE|ERR_INTERNET_DISCONNECTED|ERR_EMPTY_RESPONSE|ERR_NETWORK_[A-Z0-9_]+)/i;

export function classifyNavigationError(err: unknown, targetUrl: string): ClassifiedNavigationError {
  const message = err instanceof Error ? err.message : String(err);
  const tlsMatch = TLS_NAV_ERROR_RE.exec(message);
  if (tlsMatch?.[1]) {
    const code = tlsMatch[1].toUpperCase();
    return {
      kind: 'tls-error',
      code,
      auditorId: 'domain-email-auth',
      bugClass: 'expiring-tls-cert',
      title: `TLS certificate verification failed for ${targetUrl} (${code})`,
      detail:
        'Chromium rejected the target server TLS certificate during navigation (expired, self-signed, hostname mismatch, or untrusted chain). Visitors see a blocking browser security warning.',
      recommendation:
        'Renew or reissue a valid publicly trusted TLS certificate matching the exact hostname and verify the full intermediate certificate chain.'
    };
  }
  const netMatch = NETWORK_NAV_ERROR_RE.exec(message);
  const timeoutMatch = /Timeout\s+(\d+ms)\s+exceeded/i.exec(message);
  const code = netMatch?.[1]?.toUpperCase() ?? (timeoutMatch ? 'NAVIGATION_TIMEOUT' : 'NAVIGATION_FAILED');
  return {
    kind: 'network-error',
    code,
    auditorId: 'runtime-errors',
    bugClass: 'failed-network-request',
    title: `Target URL unreachable or navigation failed for ${targetUrl} (${code})`,
    detail:
      'Headless navigation could not load the target URL due to a timeout, DNS failure, refused connection, or transport error. DOM checks were skipped honestly rather than emitting a false pass.',
    recommendation:
      'Confirm the server is online, DNS resolves cleanly, firewall rules permit inbound traffic, and the page responds within 30 seconds.'
  };
}

export class AuditCancelledError extends Error {
  constructor(message = 'Audit run was cancelled.') {
    super(message);
    this.name = 'AuditCancelledError';
  }
}

const SEVERITY_RANK: Record<AuditFinding['severity'], number> = {
  P0: 0,
  P1: 1,
  P2: 2
};

function normalizeProgressTarget(finding: AuditFinding, repoRoot?: string): string | undefined {
  if (finding.filePath) {
    let raw = finding.filePath.replace(/\\/g, '/');
    if (repoRoot) {
      const normRoot = repoRoot.replace(/\\/g, '/').replace(/\/+$/, '');
      if (raw.toLowerCase().startsWith(`${normRoot.toLowerCase()}/`)) {
        raw = raw.slice(normRoot.length + 1);
      }
    }
    const clean = sanitizeTextForWeldShield(raw, { redactPaths: repoRoot ? [repoRoot] : undefined });
    const parts = clean.split('/').filter(Boolean);
    const short = parts.length > 3 ? `…/${parts.slice(-3).join('/')}` : clean;
    const withLine = finding.line ? `${short}:${finding.line}` : short;
    return withLine.slice(0, 120);
  }
  if (finding.url) {
    try {
      const u = new URL(finding.url);
      return `${u.pathname || '/'}${u.search ? '?' : ''}`.slice(0, 120);
    } catch {
      return sanitizeTextForWeldShield(finding.url).slice(0, 120);
    }
  }
  return undefined;
}

export function summarizeFindingsForProgress(
  findings: readonly AuditFinding[],
  repoRoot?: string
): {
  findingCount: number;
  p0Count: number;
  p1Count: number;
  p2Count: number;
  topFindings: AuditProgressFindingSummary[];
} {
  let p0Count = 0;
  let p1Count = 0;
  let p2Count = 0;
  for (const f of findings) {
    if (f.severity === 'P0') p0Count += 1;
    else if (f.severity === 'P1') p1Count += 1;
    else p2Count += 1;
  }
  const redactPaths = repoRoot ? [repoRoot] : undefined;
  const topFindings = [...findings]
    .sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity])
    .slice(0, 3)
    .map((f): AuditProgressFindingSummary => {
      const target = normalizeProgressTarget(f, repoRoot);
      const recommendation = f.recommendation
        ? sanitizeTextForWeldShield(f.recommendation, { redactPaths }).slice(0, 240)
        : undefined;
      return {
        id: f.id.slice(0, 120),
        severity: f.severity,
        title: sanitizeTextForWeldShield(f.title, { redactPaths }).slice(0, 180),
        bugClass: f.bugClass.slice(0, 80),
        ...(target ? { target } : {}),
        ...(recommendation ? { recommendation } : {}),
        ...(f.isMaliciousPackage ? { isMaliciousPackage: true } : {})
      };
    });
  return {
    findingCount: findings.length,
    p0Count,
    p1Count,
    p2Count,
    topFindings
  };
}

function emitProgress(
  onProgress: RunAuditOptions['onProgress'],
  event: Omit<AuditProgressEvent, 'timestamp'>
): void {
  if (!onProgress) return;
  try {
    onProgress({
      ...event,
      timestamp: new Date().toISOString()
    });
  } catch {
    // Progress listeners must not crash an audit run.
  }
}

function throwIfAborted(signal: AbortSignal | undefined, onProgress: RunAuditOptions['onProgress']): void {
  if (signal?.aborted) {
    emitProgress(onProgress, {
      type: 'audit:cancelled',
      message: 'Audit cancelled by caller.'
    });
    throw new AuditCancelledError();
  }
}

export const DEFAULT_IGNORE_DIRS = [
  'node_modules',
  '.git',
  'dist',
  'out',
  '.next',
  '.svelte-kit',
  '.astro',
  '.nuxt',
  '.output',
  '.vercel',
  '.wrangler',
  '.turbo',
  '.cache',
  'storybook-static',
  '.storybook-out',
  'build',
  'coverage',
  'playwright-report',
  'test-results',
  'win-unpacked',
  'mac-arm64',
  'linux-unpacked',
  'app.asar.unpacked'
] as const;

const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.pdf', '.zip', '.tar', '.gz',
  '.woff', '.woff2', '.ttf', '.eot', '.mp4', '.mp3', '.wav', '.wasm', '.exe', '.dll', '.node'
]);

function toPosix(p: string): string {
  return p.split(path.sep).join('/');
}

function shouldIgnoreDir(relDir: string, ignoreDirs: readonly string[]): boolean {
  const norm = toPosix(relDir).replace(/^\/+|\/+$/g, '');
  if (!norm) return false;
  const segments = norm.split('/');
  for (const ig of ignoreDirs) {
    const cleanIg = toPosix(ig).replace(/^\/+|\/+$/g, '');
    if (!cleanIg) continue;
    if (cleanIg.includes('/')) {
      if (norm === cleanIg || norm.startsWith(`${cleanIg}/`)) return true;
    } else if (segments.includes(cleanIg)) {
      return true;
    }
  }
  return false;
}

export function collectRepoFiles(
  repoRoot: string,
  ignoreDirs: readonly string[] = DEFAULT_IGNORE_DIRS,
  ignoreFiles: readonly string[] = []
): RepoFileEntry[] {
  const absRoot = path.resolve(repoRoot);
  if (!fs.existsSync(absRoot) || !fs.statSync(absRoot).isDirectory()) {
    throw new Error(`Repository path does not exist or is not a directory: ${absRoot}`);
  }
  const ignoreFileSet = new Set(ignoreFiles.map((f) => toPosix(f).replace(/^\.\//, '')));
  const files: RepoFileEntry[] = [];
  const stack = [absRoot];

  while (stack.length > 0) {
    const dir = stack.pop()!;
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      const absPath = path.join(dir, entry.name);
      const relPath = toPosix(path.relative(absRoot, absPath));
      if (entry.isDirectory()) {
        if (!shouldIgnoreDir(relPath, ignoreDirs)) {
          stack.push(absPath);
        }
      } else if (entry.isFile()) {
        if (ignoreFileSet.has(relPath)) continue;
        const stat = fs.statSync(absPath);
        let cachedText: string | undefined;
        files.push({
          relPath,
          absPath,
          sizeBytes: stat.size,
          mtimeMs: stat.mtimeMs,
          readText: () => {
            if (cachedText !== undefined) return cachedText;
            const ext = path.extname(entry.name).toLowerCase();
            if (BINARY_EXTENSIONS.has(ext) || stat.size > 2_000_000) {
              cachedText = '';
              return cachedText;
            }
            cachedText = fs.readFileSync(absPath, 'utf8');
            return cachedText;
          }
        });
      }
    }
  }

  return files.sort((a, b) => a.relPath.localeCompare(b.relPath));
}

const DESKTOP_HOST_MARKERS = [
  'wrangler.toml',
  'wrangler.jsonc',
  'wrangler.json',
  'vercel.json',
  'netlify.toml',
  'firebase.json',
  'render.yaml',
  'railway.toml',
  'railway.json',
  'staticwebapp.config.json',
  'app.yaml',
  'docker-compose.yml',
  'docker-compose.yaml',
  'compose.yml',
  'compose.yaml',
  'Procfile',
  'CNAME',
  '_headers',
  path.join('public', '_headers'),
  'Dockerfile',
  'fly.toml'
] as const;

const NESTED_WEB_MARKERS = [
  'vercel.json',
  'wrangler.toml',
  'wrangler.jsonc',
  'wrangler.json',
  'netlify.toml',
  'firebase.json',
  'fly.toml',
  'Dockerfile',
  'docker-compose.yml',
  'docker-compose.yaml',
  '_headers',
  path.join('public', '_headers')
] as const;

export function detectLocalDesktopApp(
  repoPath?: string,
  hasExplicitLiveUrl = false
): boolean {
  if (!repoPath || hasExplicitLiveUrl) return false;
  const absRepo = path.resolve(repoPath);
  if (!fs.existsSync(absRepo) || !fs.statSync(absRepo).isDirectory()) {
    return false;
  }

  for (const marker of DESKTOP_HOST_MARKERS) {
    if (fs.existsSync(path.join(absRepo, marker))) {
      return false;
    }
  }

  for (const container of ['apps', 'packages']) {
    const containerDir = path.join(absRepo, container);
    if (!fs.existsSync(containerDir) || !fs.statSync(containerDir).isDirectory()) continue;
    try {
      for (const entry of fs.readdirSync(containerDir, { withFileTypes: true })) {
        if (!entry.isDirectory()) continue;
        const subDir = path.join(containerDir, entry.name);
        for (const marker of NESTED_WEB_MARKERS) {
          if (fs.existsSync(path.join(subDir, marker))) {
            return false;
          }
        }
      }
    } catch {
      // ignore unreadable workspace dirs
    }
  }

  if (fs.existsSync(path.join(absRepo, 'src-tauri', 'tauri.conf.json'))) {
    return true;
  }

  const pkgPath = path.join(absRepo, 'package.json');
  if (!fs.existsSync(pkgPath) || !fs.statSync(pkgPath).isFile()) {
    return false;
  }

  try {
    const raw = fs.readFileSync(pkgPath, 'utf8');
    const pkg = JSON.parse(raw) as {
      dependencies?: Record<string, unknown>;
      devDependencies?: Record<string, unknown>;
    };
    const deps = pkg.dependencies ?? {};
    const devDeps = pkg.devDependencies ?? {};
    return (
      'electron' in deps ||
      'electron' in devDeps ||
      '@tauri-apps/api' in deps ||
      '@tauri-apps/api' in devDeps
    );
  } catch {
    return false;
  }
}

export interface LoadProdWeldConfigOptions {
  /** Explicitly opt into executing JS/TS config files (`prodweld.config.{ts,mjs,js}`) and sensitive JSON config fields. Default false. */
  trustConfig?: boolean;
  /**
   * Allow safe declarative keys (`ignoreDirs`, `ignoreFiles`, `smokeFlows`) from a non-symlink
   * `prodweld.config.json` without executing JS/TS or enabling `storageStatePath`/`semgrep`/`online`.
   * Default false.
   */
  trustDeclarativeJson?: boolean;
  /** Optional audit tier context; when `trustDeclarativeJson` is enabled, `smokeFlows` is silently ignored outside `release`. */
  tier?: AuditTier;
}

const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const UNTRUSTED_JSON_CONFIG_KEYS = new Set([
  'storageStatePath',
  'ignoreDirs',
  'ignoreFiles',
  'smokeFlows',
  'semgrep',
  'online'
]);
const DECLARATIVE_FORBIDDEN_JSON_KEYS = new Set([
  'storageStatePath',
  'semgrep',
  'online'
]);

function deepSanitizeJsonValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => deepSanitizeJsonValue(item));
  }
  if (value && typeof value === 'object') {
    const clean: Record<string, unknown> = {};
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      if (FORBIDDEN_PROTO_KEYS.has(key)) continue;
      clean[key] = deepSanitizeJsonValue(entry);
    }
    return clean;
  }
  return value;
}

function isPlainConfigObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function isSafeRepoRelativePattern(entry: unknown, absRepo: string): entry is string {
  if (typeof entry !== 'string') return false;
  const trimmed = entry.trim();
  if (!trimmed || trimmed.includes('\0')) return false;
  if (path.isAbsolute(trimmed) || /^[a-zA-Z]:/.test(trimmed) || /^[/\\]/.test(trimmed)) {
    return false;
  }
  const normalized = trimmed.replace(/\\/g, '/');
  const segments = normalized.split('/');
  if (segments.some((seg) => seg === '..')) return false;
  const resolved = path.resolve(absRepo, normalized);
  const rel = path.relative(absRepo, resolved);
  if (!rel || rel === '.' || rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
    return false;
  }
  return true;
}

function isSafeRelativeSmokeUrl(url: unknown): boolean {
  if (typeof url !== 'string') return false;
  const trimmed = url.trim();
  if (!trimmed) return false;
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.startsWith('/\\')) {
    return false;
  }
  if (trimmed.includes('\\') || /[\r\n\0]/.test(trimmed) || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) {
    return false;
  }
  return true;
}

function areDeclarativeSmokeFlowsSafe(raw: unknown): boolean {
  if (!Array.isArray(raw)) return false;
  for (const flow of raw) {
    if (!isPlainConfigObject(flow) || typeof flow.name !== 'string' || !Array.isArray(flow.steps)) {
      return false;
    }
    for (const step of flow.steps) {
      if (!isPlainConfigObject(step) || typeof step.action !== 'string') {
        return false;
      }
      if (step.action === 'goto') {
        if (!isSafeRelativeSmokeUrl(step.url)) return false;
      } else if (step.url !== undefined && !isSafeRelativeSmokeUrl(step.url)) {
        return false;
      }
    }
  }
  return true;
}

function sanitizeJsonConfigObject(
  raw: unknown,
  configPath: string,
  absRepo: string,
  options: { trustConfig: boolean; trustDeclarativeJson: boolean; tier?: AuditTier }
): ProdWeldConfig {
  if (!isPlainConfigObject(raw)) {
    throw new Error(`Invalid JSON config object in "${configPath}".`);
  }
  const clean: Record<string, unknown> = {};
  const strippedKeys: string[] = [];
  for (const [key, value] of Object.entries(raw)) {
    if (FORBIDDEN_PROTO_KEYS.has(key)) continue;
    if (options.trustConfig) {
      clean[key] = deepSanitizeJsonValue(value);
      continue;
    }
    if (!options.trustDeclarativeJson) {
      if (UNTRUSTED_JSON_CONFIG_KEYS.has(key)) {
        strippedKeys.push(key);
        continue;
      }
      clean[key] = deepSanitizeJsonValue(value);
      continue;
    }

    // Declarative JSON mode: strip always-sensitive keys, validate repo-relative ignore paths and relative-only smokeFlows.
    if (DECLARATIVE_FORBIDDEN_JSON_KEYS.has(key)) {
      strippedKeys.push(key);
      continue;
    }
    if (key === 'ignoreDirs' || key === 'ignoreFiles') {
      if (!Array.isArray(value)) {
        strippedKeys.push(key);
        continue;
      }
      const validItems = value.filter((item) => isSafeRepoRelativePattern(item, absRepo));
      if (validItems.length !== value.length) {
        strippedKeys.push(key);
      }
      if (validItems.length > 0 || value.length === 0) {
        clean[key] = validItems;
      }
      continue;
    }
    if (key === 'smokeFlows') {
      if (options.tier !== undefined && options.tier !== 'release') {
        // Silently ignore smokeFlows outside release tier
        continue;
      }
      if (!areDeclarativeSmokeFlowsSafe(value)) {
        strippedKeys.push(key);
        continue;
      }
      clean[key] = deepSanitizeJsonValue(value);
      continue;
    }
    clean[key] = deepSanitizeJsonValue(value);
  }
  if (strippedKeys.length > 0) {
    process.stderr.write(
      `[ProdWeld] Ignoring security-sensitive key(s) (${strippedKeys.join(', ')}) in untrusted "${path.basename(configPath)}"; pass --trust-config / trustConfig: true to enable.\n`
    );
  }
  return clean as ProdWeldConfig;
}

export async function loadProdWeldConfig(
  repoPath?: string,
  options: LoadProdWeldConfigOptions = {}
): Promise<ProdWeldConfig> {
  if (!repoPath) return {};
  const absRepo = path.resolve(repoPath);
  const tsConfigPath = path.join(absRepo, 'prodweld.config.ts');
  const mjsConfigPath = path.join(absRepo, 'prodweld.config.mjs');
  const jsConfigPath = path.join(absRepo, 'prodweld.config.js');
  const jsonConfigPath = path.join(absRepo, 'prodweld.config.json');
  const trustConfig = options.trustConfig === true;
  const trustDeclarativeJson = !trustConfig && options.trustDeclarativeJson === true;

  const loadJsonConfig = (): ProdWeldConfig | undefined => {
    if (!fs.existsSync(jsonConfigPath)) return undefined;
    if (!trustConfig) {
      if (fs.lstatSync(jsonConfigPath).isSymbolicLink()) {
        process.stderr.write(
          `[ProdWeld] Refusing to read symlinked "${path.basename(jsonConfigPath)}" without --trust-config / trustConfig: true.\n`
        );
        return {};
      }
      const realRepo = fs.realpathSync(absRepo);
      const realCfg = fs.realpathSync(jsonConfigPath);
      const relCfg = path.relative(realRepo, realCfg);
      if (relCfg === '..' || relCfg.startsWith(`..${path.sep}`) || path.isAbsolute(relCfg)) {
        process.stderr.write(
          `[ProdWeld] Refusing to read out-of-repo "${path.basename(jsonConfigPath)}" without --trust-config / trustConfig: true.\n`
        );
        return {};
      }
    }
    const raw = fs.readFileSync(jsonConfigPath, 'utf8');
    return sanitizeJsonConfigObject(JSON.parse(raw), jsonConfigPath, absRepo, {
      trustConfig,
      trustDeclarativeJson,
      tier: options.tier
    });
  };

  if (!trustConfig) {
    const untrustedExecutable = [tsConfigPath, mjsConfigPath, jsConfigPath].find((p) => fs.existsSync(p));
    const jsonConfig = loadJsonConfig();
    if (untrustedExecutable) {
      process.stderr.write(
        `[ProdWeld] Refusing to execute untrusted config "${path.basename(untrustedExecutable)}" without explicit trustConfig: true / --trust-config.` +
          (jsonConfig !== undefined
            ? ' Using sanitized prodweld.config.json instead.\n'
            : ' Returning empty config (use prodweld.config.json for declarative config).\n')
      );
    }
    return jsonConfig ?? {};
  }

  const loadJsFallback = async (): Promise<ProdWeldConfig | undefined> => {
    const { pathToFileURL } = await import('node:url');
    for (const candidate of [mjsConfigPath, jsConfigPath]) {
      if (fs.existsSync(candidate)) {
        const mod = (await import(/* @vite-ignore */ pathToFileURL(candidate).href)) as {
          default?: ProdWeldConfig;
        };
        return isPlainConfigObject(mod.default) ? (mod.default as ProdWeldConfig) : {};
      }
    }
    return loadJsonConfig();
  };

  if (fs.existsSync(tsConfigPath)) {
    const { pathToFileURL } = await import('node:url');
    try {
      const mod = (await import(/* @vite-ignore */ pathToFileURL(tsConfigPath).href)) as {
        default?: ProdWeldConfig;
      };
      return isPlainConfigObject(mod.default) ? (mod.default as ProdWeldConfig) : {};
    } catch (err) {
      const code = (err as { code?: string } | null)?.code;
      const message = err instanceof Error ? err.message : String(err);
      if (code === 'ERR_UNKNOWN_FILE_EXTENSION' || /Unknown file extension "\.ts"/i.test(message)) {
        const fallback = await loadJsFallback();
        if (fallback !== undefined) {
          return fallback;
        }
        throw new Error(
          `Cannot load "${tsConfigPath}" natively on Node ${process.version} without tsx. Upgrade to Node >= 22.18, run via tsx, or add prodweld.config.mjs / prodweld.config.js / prodweld.config.json.`
        );
      }
      throw err;
    }
  }

  return (await loadJsFallback()) ?? {};
}

function enforceAntiFalseGreen(
  auditor: ProdWeldAuditor,
  raw: {
    status: AuditorResult['status'];
    checksEvaluated: number;
    skipReason?: string;
    skippedBugClasses?: readonly string[];
    findings: AuditFinding[];
  },
  durationMs: number
): AuditorResult {
  const findings = [...raw.findings];
  let status = raw.status;
  let skipReason = raw.skipReason;

  // Rule 1: PASS with 0 checks evaluated is a false green!
  if (status === 'PASS' && raw.checksEvaluated <= 0) {
    status = 'ERROR';
    findings.push({
      id: `${auditor.id}-false-green-zero-checks`,
      auditorId: auditor.id,
      bugClass: 'false-green-auditor-error',
      severity: 'P0',
      title: `Auditor "${auditor.id}" returned PASS with 0 checks evaluated`,
      detail: 'ProdWeld blocks silent false-green passes when zero assertions or inspections actually executed.',
      evidence: `checksEvaluated=${raw.checksEvaluated}`,
      recommendation: 'Ensure the auditor inspects at least one concrete target or returns SKIP_WITH_REASON with a clear explanation.'
    });
  }

  // Rule 2: SKIP_WITH_REASON must include a non-empty reason
  if (status === 'SKIP_WITH_REASON' && (!skipReason || !skipReason.trim())) {
    status = 'ERROR';
    skipReason = 'Missing skipReason (blocked by anti-false-green guard)';
    findings.push({
      id: `${auditor.id}-silent-skip`,
      auditorId: auditor.id,
      bugClass: 'false-green-auditor-error',
      severity: 'P0',
      title: `Auditor "${auditor.id}" skipped without declaring a reason`,
      detail: 'Every skipped auditor must explain explicitly why it did not apply.',
      evidence: 'status=SKIP_WITH_REASON, skipReason=""',
      recommendation: 'Provide an explicit non-empty skipReason or run the check.'
    });
  }

  // Rule 3: Never allow FAIL-level findings under a PASS badge
  if (status === 'PASS' && findings.some((f) => f.severity === 'P0' || f.severity === 'P1')) {
    status = 'FAIL';
  }

  return {
    auditorId: auditor.id,
    displayName: auditor.displayName,
    scope: auditor.scope,
    tier: auditor.tier,
    status,
    checksEvaluated: raw.checksEvaluated,
    ...(skipReason ? { skipReason } : {}),
    ...(raw.skippedBugClasses && raw.skippedBugClasses.length > 0
      ? { skippedBugClasses: [...raw.skippedBugClasses] }
      : {}),
    bugClassesDeclared: auditor.bugClasses,
    findings,
    durationMs
  };
}

function buildCoverageMatrix(results: readonly AuditorResult[]): BugClassCoverageEntry[] {
  const coverage: BugClassCoverageEntry[] = [];
  for (const r of results) {
    for (const bugClass of r.bugClassesDeclared) {
      const findingCount = r.findings.filter((f) => f.bugClass === bugClass).length;
      let status: CoverageStatus;
      if (r.status === 'ERROR') {
        status = 'ERROR';
      } else if (r.status === 'SKIP_WITH_REASON') {
        status = 'SKIPPED';
      } else if (findingCount > 0) {
        status = 'FAILED';
      } else if (r.skippedBugClasses?.includes(bugClass)) {
        status = 'SKIPPED';
      } else {
        status = 'PROVEN_CLEAN';
      }
      coverage.push({
        bugClass,
        auditorId: r.auditorId,
        scope: r.scope,
        tier: r.tier,
        status,
        findingCount
      });
    }
  }
  return coverage;
}

const CWV_INIT_SCRIPT = `(() => {
  const state = { lcpMs: undefined, cls: 0 };
  let sessionValue = 0;
  let sessionEntries = [];

  function handleLcpEntries(entries) {
    const last = entries[entries.length - 1];
    if (last && typeof last.startTime === 'number' && Number.isFinite(last.startTime)) {
      state.lcpMs = Math.round(last.startTime);
    }
  }

  function handleClsEntries(entries) {
    for (const entry of entries) {
      if (entry.hadRecentInput) continue;
      if (typeof entry.value !== 'number' || !Number.isFinite(entry.value)) continue;
      const first = sessionEntries[0];
      const last = sessionEntries[sessionEntries.length - 1];
      if (
        sessionValue > 0 &&
        first &&
        last &&
        entry.startTime - last.startTime < 1000 &&
        entry.startTime - first.startTime < 5000
      ) {
        sessionValue += entry.value;
        sessionEntries.push(entry);
      } else {
        sessionValue = entry.value;
        sessionEntries = [entry];
      }
      if (sessionValue > state.cls) {
        state.cls = sessionValue;
      }
    }
  }

  let lcpObserver;
  let clsObserver;

  if (typeof PerformanceObserver === 'function') {
    try {
      lcpObserver = new PerformanceObserver((list) => {
        handleLcpEntries(list.getEntries());
      });
      lcpObserver.observe({ type: 'largest-contentful-paint', buffered: true });
    } catch {
      lcpObserver = undefined;
    }

    try {
      clsObserver = new PerformanceObserver((list) => {
        handleClsEntries(list.getEntries());
      });
      clsObserver.observe({ type: 'layout-shift', buffered: true });
    } catch {
      clsObserver = undefined;
    }
  }

  window.__prodweldCwv = {
    get lcpMs() {
      return state.lcpMs;
    },
    get cls() {
      return state.cls;
    },
    flush() {
      try {
        if (lcpObserver) handleLcpEntries(lcpObserver.takeRecords());
      } catch {}
      try {
        if (clsObserver) handleClsEntries(clsObserver.takeRecords());
      } catch {}
      return {
        lcpMs: state.lcpMs,
        cls: Math.round(state.cls * 10000) / 10000
      };
    }
  };
})();`;

// Plain string script avoids esbuild/tsx `keepNames` injecting `__name(...)` into browser evaluations.
const COLLECT_SURFACE_AND_STACK_SCRIPT = `(() => {
  const hasDirectCardInputs = Boolean(
    document.querySelector(
      'input[autocomplete="cc-number"], input[autocomplete="cc-csc"], input[name*="cardnumber" i], input[name*="card_number" i]'
    )
  );
  const hasEmbeddedPaymentWidgets = Boolean(
    document.querySelector('stripe-buy-button, script[src*="js.stripe.com"], script[src*="cdn.paddle.com"], script[src*="braintreegateway.com"], form[action*="checkout.stripe.com"]')
  );
  const hasHostedPaymentLinks = [...document.querySelectorAll('a[href]')].some((a) => {
    const href = (a.getAttribute('href') || '').toLowerCase();
    return (
      href.includes('buy.stripe.com/') ||
      href.includes('checkout.stripe.com/') ||
      href.includes('.lemonsqueezy.com/checkout') ||
      href.includes('gumroad.com/l/') ||
      href.includes('paddle.com/')
    );
  });
  const hasPasswordInput = Boolean(document.querySelector('input[type="password"]'));
  const hasPiiFormInputs = Boolean(
    document.querySelector('form input[type="email"], form input[type="tel"], form input[autocomplete="email"], form input[autocomplete="name"]')
  );
  const bodyText = (document.body?.innerText || '').toLowerCase();
  const hasConsentBanner = /cookie\\s+(?:consent|preferences|settings|policy)|we use cookies/.test(bodyText);

  const runtimeStackSignals = [];
  const win = window;
  if (win.React && typeof win.React.version === 'string') {
    runtimeStackSignals.push({ framework: 'React', rawVersion: win.React.version, source: 'VERIFIED_RUNTIME_GLOBAL' });
  } else if (document.querySelector('[data-reactroot]') || Object.keys(document.getElementById('root') || {}).some((k) => k.startsWith('__reactContainer$'))) {
    runtimeStackSignals.push({ framework: 'React', rawVersion: null, source: 'DETECTED_VERSION_CONCEALED' });
  }
  if (win.jQuery && win.jQuery.fn && typeof win.jQuery.fn.jquery === 'string') {
    runtimeStackSignals.push({ framework: 'jQuery', rawVersion: win.jQuery.fn.jquery, source: 'VERIFIED_RUNTIME_GLOBAL' });
  }
  if (document.getElementById('__NEXT_DATA__') || win.__NEXT_DATA__) {
    runtimeStackSignals.push({ framework: 'Next.js', rawVersion: null, source: 'DETECTED_VERSION_CONCEALED' });
  }
  if (document.querySelector('astro-island, [data-astro-cid]')) {
    runtimeStackSignals.push({ framework: 'Astro', rawVersion: null, source: 'DETECTED_VERSION_CONCEALED' });
  }
  if (document.querySelector('[data-sveltekit-preload-data]') || Object.keys(win).some((k) => k.startsWith('__sveltekit_'))) {
    runtimeStackSignals.push({ framework: 'SvelteKit', rawVersion: null, source: 'DETECTED_VERSION_CONCEALED' });
  }
  const ngEl = document.querySelector('[ng-version]');
  if (ngEl) {
    runtimeStackSignals.push({ framework: 'Angular', rawVersion: ngEl.getAttribute('ng-version'), source: 'VERIFIED_RUNTIME_GLOBAL' });
  }
  if (win.__VUE__ || document.querySelector('[data-v-app]')) {
    runtimeStackSignals.push({ framework: 'Vue', rawVersion: null, source: 'DETECTED_VERSION_CONCEALED' });
  }

  const generatorMeta = document.querySelector('meta[name="generator"]')?.getAttribute('content') || '';
  const htmlHead = (document.head?.innerHTML || '').slice(0, 16000);

  return {
    hasDirectCardInputs,
    hasEmbeddedPaymentWidgets,
    hasHostedPaymentLinks,
    hasPasswordInput,
    hasPiiFormInputs,
    hasConsentBanner,
    runtimeStackSignals,
    generatorMeta,
    htmlHead
  };
})()`;

const COLLECT_PERF_TIMING_SCRIPT = `(async () => {
  const nav = performance.getEntriesByType('navigation')[0];
  const cwvApi = window.__prodweldCwv;
  let cwvRaw = cwvApi && typeof cwvApi.flush === 'function' ? cwvApi.flush() : cwvApi;

  if (cwvRaw && cwvRaw.lcpMs === undefined) {
    const hasPaintableContent = Boolean(
      document.body &&
        ((document.body.innerText || '').trim().length > 0 ||
          document.body.querySelector('img, svg, canvas, video'))
    );
    const settleBudgetMs = hasPaintableContent ? 1500 : 80;
    const deadline = performance.now() + settleBudgetMs;

    while (cwvRaw && cwvRaw.lcpMs === undefined && performance.now() < deadline) {
      await new Promise((resolve) => {
        if (typeof requestAnimationFrame === 'function') {
          requestAnimationFrame(() => setTimeout(resolve, 40));
        } else {
          setTimeout(resolve, 40);
        }
      });
      cwvRaw = cwvApi && typeof cwvApi.flush === 'function' ? cwvApi.flush() : cwvApi;
    }
  }

  let coreWebVitals;
  if (cwvRaw && (cwvRaw.lcpMs !== undefined || cwvRaw.cls !== undefined)) {
    coreWebVitals = {};
    if (cwvRaw.lcpMs !== undefined) coreWebVitals.lcpMs = Math.round(cwvRaw.lcpMs);
    if (cwvRaw.cls !== undefined) coreWebVitals.cls = Math.round(cwvRaw.cls * 10000) / 10000;
  }

  return {
    domContentLoadedMs: nav ? Math.round(nav.domContentLoadedEventEnd) : 0,
    coreWebVitals
  };
})()`;

async function loadPlaywright(): Promise<typeof import('playwright')> {
  try {
    return await import('playwright');
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(
      `Playwright is required for live URL/browser audits (${detail}). Install with: npm i -D playwright axe-core && npx playwright install chromium`
    );
  }
}

export async function launchBrowserSafe(browserName: BrowserEngineName = 'chromium'): Promise<Browser> {
  const pw = await loadPlaywright();
  if (browserName === 'firefox') {
    try {
      return await pw.firefox.launch({ headless: true });
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new Error(
        `Failed to launch Firefox (${detail}). Install with: npx playwright install firefox`
      );
    }
  }
  if (browserName === 'webkit') {
    try {
      return await pw.webkit.launch({ headless: true });
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new Error(
        `Failed to launch WebKit (${detail}). Install with: npx playwright install webkit`
      );
    }
  }
  try {
    return await pw.chromium.launch({ headless: true });
  } catch (err) {
    for (const channel of ['chrome', 'msedge'] as const) {
      try {
        return await pw.chromium.launch({ headless: true, channel });
      } catch {
        // continue to next system browser channel
      }
    }
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(
      `Browser launch failed (no bundled Chromium or system Chrome/Edge found: ${detail}). Install Chromium with: npx playwright install chromium`
    );
  }
}

const JS_CHUNK_URL_RE = /\.(?:js|mjs)(?:\?[^#]*)?$/i;

function normalizeBuiltChunkUrlPath(raw: string): string | null {
  const cleaned = raw.trim().replace(/\\/g, '/').replace(/^\.\//, '');
  if (!cleaned || cleaned.includes('..') || /^[a-z]+:\/\//i.test(cleaned)) return null;
  if (!JS_CHUNK_URL_RE.test(cleaned)) return null;
  if (cleaned.startsWith('/_next/')) return cleaned;
  if (cleaned.startsWith('_next/')) return `/${cleaned}`;
  if (cleaned.startsWith('static/chunks/') || cleaned.startsWith('static/js/')) {
    return cleaned.startsWith('static/chunks/') ? `/_next/${cleaned}` : `/${cleaned}`;
  }
  return cleaned.startsWith('/') ? cleaned : `/${cleaned}`;
}

export function collectBuiltJsChunkManifestPaths(
  repoPath?: string,
  staticDir?: string
): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  const addChunk = (raw: unknown): void => {
    if (out.length >= 32 || typeof raw !== 'string') return;
    const norm = normalizeBuiltChunkUrlPath(raw);
    if (!norm || seen.has(norm)) return;
    seen.add(norm);
    out.push(norm);
  };

  const readJsonIfExists = (absPath: string): Record<string, unknown> | null => {
    try {
      if (!fs.existsSync(absPath) || !fs.statSync(absPath).isFile()) return null;
      const parsed = JSON.parse(fs.readFileSync(absPath, 'utf8')) as unknown;
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>)
        : null;
    } catch {
      return null;
    }
  };

  const parseNextBuildManifest = (obj: Record<string, unknown>): void => {
    for (const key of ['rootMainFiles', 'polyfillFiles', 'lowPriorityFiles'] as const) {
      const arr = obj[key];
      if (Array.isArray(arr)) {
        for (const item of arr) addChunk(item);
      }
    }
    const pages = obj.pages;
    if (pages && typeof pages === 'object' && !Array.isArray(pages)) {
      for (const files of Object.values(pages as Record<string, unknown>)) {
        if (Array.isArray(files)) {
          for (const item of files) addChunk(item);
        }
      }
    }
  };

  const parseViteManifest = (obj: Record<string, unknown>): void => {
    for (const entry of Object.values(obj)) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
      const rec = entry as Record<string, unknown>;
      addChunk(rec.file);
      if (Array.isArray(rec.dynamicImports)) {
        for (const imp of rec.dynamicImports) {
          if (typeof imp === 'string' && obj[imp] && typeof obj[imp] === 'object') {
            addChunk((obj[imp] as Record<string, unknown>).file);
          }
        }
      }
    }
  };

  const parseAssetManifest = (obj: Record<string, unknown>): void => {
    const files = obj.files;
    if (files && typeof files === 'object' && !Array.isArray(files)) {
      for (const val of Object.values(files as Record<string, unknown>)) {
        addChunk(val);
      }
    }
    if (Array.isArray(obj.entrypoints)) {
      for (const item of obj.entrypoints) addChunk(item);
    }
  };

  const manifestBaseDirs: string[] = [];
  if (repoPath) {
    const absRepo = path.resolve(repoPath);
    manifestBaseDirs.push(absRepo, path.join(absRepo, 'dist'), path.join(absRepo, 'build'));
    const nextManifest = readJsonIfExists(path.join(absRepo, '.next', 'build-manifest.json'));
    if (nextManifest) parseNextBuildManifest(nextManifest);
  }
  if (staticDir) {
    const absStatic = path.resolve(staticDir);
    manifestBaseDirs.push(absStatic);
    const nextStaticManifest = readJsonIfExists(path.join(absStatic, '_next', 'build-manifest.json'));
    if (nextStaticManifest) parseNextBuildManifest(nextStaticManifest);
  }

  for (const baseDir of manifestBaseDirs) {
    if (out.length >= 32) break;
    const viteManifest = readJsonIfExists(path.join(baseDir, '.vite', 'manifest.json'));
    if (viteManifest) parseViteManifest(viteManifest);
    const assetManifest = readJsonIfExists(path.join(baseDir, 'asset-manifest.json'));
    if (assetManifest) parseAssetManifest(assetManifest);
  }

  if (staticDir && out.length < 32) {
    const absStatic = path.resolve(staticDir);
    if (fs.existsSync(absStatic) && fs.statSync(absStatic).isDirectory()) {
      const stack = [absStatic];
      while (stack.length > 0 && out.length < 32) {
        const cur = stack.pop()!;
        let entries: fs.Dirent[];
        try {
          entries = fs.readdirSync(cur, { withFileTypes: true });
        } catch {
          continue;
        }
        for (const entry of entries) {
          if (out.length >= 32) break;
          if (entry.name === 'node_modules' || entry.name === '.git') continue;
          const full = path.join(cur, entry.name);
          if (entry.isDirectory()) {
            stack.push(full);
          } else if (entry.isFile() && JS_CHUNK_URL_RE.test(entry.name)) {
            const rel = toPosix(path.relative(absStatic, full));
            addChunk(rel);
          }
        }
      }
    }
  }

  return out;
}

function normalizeScopeFilePath(repoRoot: string, rawPath: string): string {
  const trimmed = rawPath.trim();
  if (!trimmed) return '';
  const absCandidate = path.isAbsolute(trimmed) ? trimmed : path.resolve(repoRoot, trimmed);
  const rel = path.relative(repoRoot, absCandidate);
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
    return toPosix(rel).replace(/^\.\//, '');
  }
  return toPosix(trimmed).replace(/^\.\//, '').replace(/^\/+/, '');
}

export function resolveChangedFilesScope(
  repoRoot: string,
  changedFiles?: readonly string[],
  baseRef?: string
): Set<string> | undefined {
  if (changedFiles === undefined && !baseRef) return undefined;
  const absRoot = path.resolve(repoRoot);
  const scope = new Set<string>();

  if (changedFiles) {
    for (const f of changedFiles) {
      const norm = normalizeScopeFilePath(absRoot, f);
      if (norm) scope.add(norm);
    }
  }

  if (baseRef && baseRef.trim()) {
    const ref = baseRef.trim();
    const runGitLines = (args: string[]): string[] => {
      try {
        const out = execFileSync('git', ['-c', 'core.quotepath=false', ...args], {
          cwd: absRoot,
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'pipe'],
          timeout: 10_000
        });
        return out
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter(Boolean);
      } catch {
        return [];
      }
    };

    // Anti-false-green guard: verify the requested --base-ref resolves to a real git commit
    // so typos or unfetched refs never silently filter out 100% of findings into a fake 100/100 PASS.
    try {
      execFileSync('git', ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`], {
        cwd: absRoot,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: 10_000
      });
    } catch {
      throw new Error(
        `Invalid --base-ref "${ref}": could not resolve commit in "${absRoot}". Fetch the base branch or pass a valid git ref.`
      );
    }

    let diffLines = runGitLines(['diff', '--name-only', '--diff-filter=ACMR', `${ref}...HEAD`]);
    if (diffLines.length === 0) {
      diffLines = runGitLines(['diff', '--name-only', '--diff-filter=ACMR', ref]);
    }
    const unstaged = runGitLines(['diff', '--name-only', '--diff-filter=ACMR']);
    const staged = runGitLines(['diff', '--cached', '--name-only', '--diff-filter=ACMR']);
    const untracked = runGitLines(['ls-files', '--others', '--exclude-standard']);

    for (const p of [...diffLines, ...unstaged, ...staged, ...untracked]) {
      const norm = normalizeScopeFilePath(absRoot, p);
      if (norm) scope.add(norm);
    }
  }

  return scope;
}

export const AST_VERIFIED_AUDITOR_IDS = new Set([
  'injection-and-upload',
  'api-framework-security',
  'supabase-firebase-rules',
  'vibe-code-structural',
  'auth-crypto',
  'false-green',
  'llm-agent-security',
  'desktop-companion-security',
  'hygiene',
  'websocket-security',
  'edge-cache-and-resilience',
  'pwa-service-worker',
  'stripe-auth',
  'api-abuse-cors'
]);

export const USER_IMPACT_P1_AUDITOR_IDS = new Set([
  'runtime-errors',
  'responsive',
  'a11y',
  'interaction-resilience',
  'auth-flows',
  'secrets',
  'injection-and-upload',
  'stripe-auth',
  'supabase-firebase-rules',
  'api-framework-security',
  'auth-crypto',
  'llm-agent-security',
  'payment-readiness',
  'invariant-fuzzer'
]);

function enrichFindingProofAndSignalMetadata(finding: AuditFinding): AuditFinding {
  const next: AuditFinding = { ...finding };
  if (!next.proofTier) {
    if (Boolean(next.url) || Boolean(next.activelyExploited) || next.adjudicationProof?.includes('LIVE_VERIFIED')) {
      next.proofTier = 'PROVEN';
      if (!next.proofBasis) {
        next.proofBasis = next.url
          ? 'Live runtime/browser surface observation'
          : 'Actively exploited / verified runtime advisory';
      }
    } else if (AST_VERIFIED_AUDITOR_IDS.has(next.auditorId)) {
      next.proofTier = 'AST_VERIFIED';
      if (!next.proofBasis) {
        next.proofBasis = 'Static AST & control-flow verification';
      }
    } else {
      next.proofTier = 'HEURISTIC';
      if (!next.proofBasis) {
        next.proofBasis = 'Deterministic static pattern & config check';
      }
    }
  }
  if (!next.signalTier) {
    if (next.severity === 'P0') {
      next.signalTier = 'user-impact';
    } else if (next.severity === 'P1') {
      next.signalTier = USER_IMPACT_P1_AUDITOR_IDS.has(next.auditorId)
        ? 'user-impact'
        : 'defense-in-depth';
    } else {
      next.signalTier = 'hygiene';
    }
  }
  return next;
}

function attachZeroCostSiblingClusters(
  allAuditorFindings: readonly AuditFinding[],
  changedScope: ReadonlySet<string>,
  repoRoot: string
): AuditFinding[] {
  const matched: AuditFinding[] = [];
  const untouched: AuditFinding[] = [];
  for (const f of allAuditorFindings) {
    if (findingMatchesChangedScope(f, changedScope, repoRoot)) {
      matched.push(f);
    } else {
      untouched.push(f);
    }
  }
  if (matched.length === 0) return matched;

  const untouchedByBugClass = new Map<string, Set<string>>();
  const allFilesByBugClass = new Map<string, Set<string>>();
  for (const m of matched) {
    if (!m.filePath) continue;
    const rel = normalizeScopeFilePath(repoRoot, m.filePath);
    if (!rel) continue;
    let allBucket = allFilesByBugClass.get(m.bugClass);
    if (!allBucket) {
      allBucket = new Set<string>();
      allFilesByBugClass.set(m.bugClass, allBucket);
    }
    allBucket.add(sanitizeTextForWeldShield(rel, { redactPaths: [repoRoot] }));
  }
  for (const u of untouched) {
    if (!u.filePath) continue;
    const rel = normalizeScopeFilePath(repoRoot, u.filePath);
    if (!rel) continue;
    const scrubbedRel = sanitizeTextForWeldShield(rel, { redactPaths: [repoRoot] });
    let bucket = untouchedByBugClass.get(u.bugClass);
    if (!bucket) {
      bucket = new Set<string>();
      untouchedByBugClass.set(u.bugClass, bucket);
    }
    bucket.add(scrubbedRel);
    let allBucket = allFilesByBugClass.get(u.bugClass);
    if (!allBucket) {
      allBucket = new Set<string>();
      allFilesByBugClass.set(u.bugClass, allBucket);
    }
    allBucket.add(scrubbedRel);
  }

  return matched.map((f) => {
    const untouchedSet = untouchedByBugClass.get(f.bugClass);
    if (!untouchedSet || untouchedSet.size === 0) return f;
    const currentNorm = f.filePath
      ? sanitizeTextForWeldShield(normalizeScopeFilePath(repoRoot, f.filePath), { redactPaths: [repoRoot] })
      : '';
    const siblingFiles = [...untouchedSet].filter((p) => p !== currentNorm).sort();
    if (siblingFiles.length === 0) return f;
    const rootCauseKey = sanitizeTextForWeldShield(`${f.auditorId}:${f.bugClass}`, {
      redactPaths: [repoRoot]
    });
    const totalAffectedFiles = Math.max(
      allFilesByBugClass.get(f.bugClass)?.size ?? 0,
      siblingFiles.length + (currentNorm ? 1 : 0)
    );
    return {
      ...f,
      siblingCluster: {
        rootCauseKey,
        totalFiles: totalAffectedFiles,
        untouchedSiblingCount: siblingFiles.length,
        siblingFiles: siblingFiles.slice(0, 12)
      }
    };
  });
}

function findingMatchesChangedScope(
  finding: AuditFinding,
  changedScope: ReadonlySet<string>,
  repoRoot: string
): boolean {
  if (!finding.filePath) return false;
  const norm = normalizeScopeFilePath(repoRoot, finding.filePath);
  if (changedScope.has(norm)) return true;
  if (process.platform === 'win32') {
    const lower = norm.toLowerCase();
    for (const item of changedScope) {
      if (item.toLowerCase() === lower) return true;
    }
  }
  return false;
}

function normalizeBrowserList(browsers?: readonly BrowserEngineName[]): BrowserEngineName[] {
  if (!browsers || browsers.length === 0) return ['chromium'];
  const valid = new Set<BrowserEngineName>(['chromium', 'firefox', 'webkit']);
  const out: BrowserEngineName[] = [];
  for (const raw of browsers) {
    const clean = String(raw).trim().toLowerCase() as BrowserEngineName;
    if (!valid.has(clean)) {
      throw new Error(`Unsupported browser engine "${raw}". Expected chromium, firefox, or webkit.`);
    }
    if (!out.includes(clean)) {
      out.push(clean);
    }
  }
  return out.length > 0 ? out : ['chromium'];
}

function routeToSlug(route: string): string {
  const cleaned = route.replace(/^\/+/, '').replace(/[^a-z0-9_-]+/gi, '-').replace(/^-+|-+$/g, '').toLowerCase();
  return cleaned || 'root';
}

function normalizeRouteList(routes?: readonly string[]): string[] {
  if (!routes || routes.length === 0) return ['/'];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of routes) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const normalized = trimmed.startsWith('http://') || trimmed.startsWith('https://') || trimmed.startsWith('/')
      ? trimmed
      : `/${trimmed}`;
    if (!seen.has(normalized)) {
      seen.add(normalized);
      out.push(normalized);
    }
  }
  return out.length > 0 ? out : ['/'];
}

function combineStatuses(statuses: readonly AuditorResult['status'][]): AuditorResult['status'] {
  if (statuses.includes('ERROR')) return 'ERROR';
  if (statuses.includes('FAIL')) return 'FAIL';
  if (statuses.length > 0 && statuses.every((s) => s === 'SKIP_WITH_REASON')) return 'SKIP_WITH_REASON';
  return 'PASS';
}

function validateStorageStateFile(storageStatePath: string): string {
  const resolved = path.resolve(storageStatePath);
  if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
    throw new Error(`Playwright storageState file not found: ${resolved}`);
  }
  let parsed: unknown;
  try {
    const raw = fs.readFileSync(resolved, 'utf8');
    parsed = JSON.parse(raw);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid Playwright storageState JSON in "${resolved}": ${reason}`);
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error(
      `Invalid Playwright storageState JSON in "${resolved}": expected a JSON object.`
    );
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.cookies !== undefined && !Array.isArray(obj.cookies)) {
    throw new Error(
      `Invalid Playwright storageState JSON in "${resolved}": "cookies" must be an array.`
    );
  }
  if (obj.origins !== undefined && !Array.isArray(obj.origins)) {
    throw new Error(
      `Invalid Playwright storageState JSON in "${resolved}": "origins" must be an array.`
    );
  }
  return resolved;
}

export async function runAudit(options: RunAuditOptions): Promise<AuditReport> {
  if (options.storageStatePath !== undefined && options.storageStatePath.trim().length === 0) {
    throw new Error('Playwright storageStatePath cannot be empty.');
  }

  const explicitOutDir = options.outDir ? path.resolve(options.outDir) : undefined;
  if (explicitOutDir) {
    fs.mkdirSync(explicitOutDir, { recursive: true });
  }

  const allAuditors = options.auditors ? [...options.auditors] : await discoverAuditors();
  const filterSet = options.onlyAuditorIds ? new Set(options.onlyAuditorIds) : undefined;
  const activeAuditors = allAuditors.filter(
    (a) => tierIncludes(options.tier, a.tier) && (!filterSet || filterSet.has(a.id))
  );

  const results: AuditorResult[] = [];
  const allFindings: AuditFinding[] = [];
  let screenshots: AuditReport['screenshots'] | undefined;
  let coverageGaps: AuditReport['coverageGaps'] | undefined;
  let scannedFilesList: RepoFileEntry[] = [];
  let scannedFilesCount = 0;
  let routesProbedCount = 0;
  let appContext: RepoAuditContext['appContext'] | undefined;
  let effectiveLiveUrl: string | undefined = options.previewUrl || options.url;
  let resolvedPreviewBypassHeaders: PreviewBypassHeader[] = [];
  let previewProvenance: PreviewProvenance | undefined;
  let previewOrigin: string | undefined;

  if (options.previewUrl || options.previewBypassHeaderName || options.previewBypassHeaders?.length) {
    const candidatePreviewUrl = (options.previewUrl || options.url || '').trim();
    if (candidatePreviewUrl) {
      const resolvedPreview = resolvePreviewTarget({
        previewUrl: candidatePreviewUrl,
        bypassHeaderName: options.previewBypassHeaderName,
        bypassHeaderValue: options.previewBypassHeaderValue,
        extraBypassHeaders: options.previewBypassHeaders,
        allowLoopbackForTest: Boolean(options.allowLoopbackPreviewForTest)
      });
      if (!resolvedPreview.ok) {
        throw new Error(resolvedPreview.error ?? 'Invalid preview URL or bypass header configuration.');
      }
      effectiveLiveUrl = resolvedPreview.url;
      previewOrigin = resolvedPreview.origin;
      resolvedPreviewBypassHeaders = resolvedPreview.bypassHeaders;
      previewProvenance = resolvedPreview.provenance;
    }
  }

  let liveProbeObservations: LiveProbeObservation[] = [];
  let runtimeMitigation: RuntimeMitigationProfile | undefined;
  let primaryMainHeaders: Record<string, string> | undefined;
  let primarySetCookieHeaders: string[] | undefined;
  let primaryNetworkUrls: string[] | undefined;
  let primaryDomSurface: (DomSurfaceSignals & { generatorMeta?: string; htmlHead?: string }) | undefined;
  let primaryAiCrawlerMatrix: AiCrawlerMatrixReport | undefined;
  const domSnapshots: SemanticDomSnapshot[] = [];
  const repoAuditors = options.repoPath ? activeAuditors.filter((a) => a.scope === 'repo') : [];
  const urlAuditors = activeAuditors.filter((a) => a.scope === 'url');
  const willRunUrl = urlAuditors.length > 0 && Boolean(effectiveLiveUrl || options.staticDir);
  const totalAuditors = repoAuditors.length + (willRunUrl ? urlAuditors.length : 0);
  let completedAuditors = 0;

  const autoIsLocalDesktopApp =
    options.capabilities?.isLocalDesktopApp === undefined
      ? detectLocalDesktopApp(options.repoPath, Boolean(effectiveLiveUrl))
      : undefined;

  const buildEffectiveCapabilities = (): TargetCapabilities | undefined => {
    const shouldIncludeAutoDesktop = autoIsLocalDesktopApp === true;
    if (
      !options.capabilities &&
      !options.perfBudget &&
      !options.checkPrint &&
      !shouldIncludeAutoDesktop
    ) {
      return undefined;
    }
    return {
      ...(options.capabilities ?? {}),
      ...(shouldIncludeAutoDesktop ? { isLocalDesktopApp: true } : {}),
      ...(options.perfBudget ? { perfBudget: options.capabilities?.perfBudget || true } : {}),
      ...(options.checkPrint ? { hasPrint: true } : {})
    };
  };

  // Memory-only per-audit ephemeral secret collector (hashed immediately with a single per-audit random salt; never serialized)
  const scanSalt = crypto.randomBytes(16);
  const ephemeralSecretFingerprints: EphemeralScanHints['staticSecretFingerprints'] = [];
  const seenEphemeralSecretKeys = new Set<string>();
  const recordEphemeralSecret = (findingId: string, rawSecret: string): void => {
    if (ephemeralSecretFingerprints.length >= 64) return;
    const trimmed = rawSecret.trim();
    if (trimmed.length <= 12) return;
    const hmacSha256Prefix16 = crypto
      .createHmac('sha256', scanSalt)
      .update(trimmed)
      .digest('hex')
      .slice(0, 16);
    const dedupKey = `${findingId}::${hmacSha256Prefix16}`;
    if (seenEphemeralSecretKeys.has(dedupKey)) return;
    seenEphemeralSecretKeys.add(dedupKey);
    const redactedHint =
      trimmed.length > 10 ? `${trimmed.slice(0, 4)}...${trimmed.slice(-4)}` : '***';
    ephemeralSecretFingerprints.push({
      findingId,
      hmacSha256Prefix16,
      redactedHint
    });
  };

  // --- REPO AUDITS ---
  if (options.repoPath) {
    throwIfAborted(options.signal, options.onProgress);
    const repoRoot = path.resolve(options.repoPath);
    const ignoreDirs = options.ignoreDirs ?? DEFAULT_IGNORE_DIRS;
    const ignoreFiles = options.ignoreFiles ?? [];
    emitProgress(options.onProgress, {
      type: 'phase:start',
      message: `Scanning repository files (${repoAuditors.length} repo auditor${repoAuditors.length === 1 ? '' : 's'})`,
      completed: completedAuditors,
      total: totalAuditors
    });
    await runWithAstCache(async () => {
      const warm =
        options.warmContext ??
        loadOrRefreshWarmContext(repoRoot, { ignoreDirs, ignoreFiles });
      const files = warm.files;
      const productionFiles = warm.productionFiles;
      scannedFilesList = files;
      scannedFilesCount = files.length;
      appContext = warm.appContext;
      if (options.exportGraph && explicitOutDir) {
        fs.writeFileSync(
          path.join(explicitOutDir, 'arccontext-v2.json'),
          `${JSON.stringify(appContext, null, 2)}\n`,
          'utf8'
        );
      }
      const radar = runStackRadar({
        repoRoot,
        files,
        auditorIds: allAuditors.map((a) => a.id)
      });
      const actionableGaps = radar.gaps.filter(
        (g) => g.status === 'uncovered' || g.status === 'partial'
      );
      if (actionableGaps.length > 0) {
        coverageGaps = actionableGaps;
      }
      const effectiveCapabilities = buildEffectiveCapabilities();
      const repoCtx: RepoAuditContext = {
        scope: 'repo',
        repoRoot,
        files,
        productionFiles,
        ignoreDirs,
        ignoreFiles,
        online: Boolean(options.online),
        semgrep: Boolean(options.semgrep),
        ...(options.gitHistoryLimit !== undefined ? { gitHistoryLimit: options.gitHistoryLimit } : {}),
        ...(options.skipGitHistory ? { skipGitHistory: true } : {}),
        ...(options.verifySecrets ? { verifySecrets: true } : {}),
        appContext,
        recordEphemeralSecret,
        ...(effectiveCapabilities ? { capabilities: effectiveCapabilities } : {})
      };
      const changedScope = resolveChangedFilesScope(repoRoot, options.changedFiles, options.baseRef);

      for (const auditor of repoAuditors) {
        throwIfAborted(options.signal, options.onProgress);
        emitProgress(options.onProgress, {
          type: 'auditor:start',
          message: `Running ${auditor.displayName}`,
          auditorId: auditor.id,
          displayName: auditor.displayName,
          completed: completedAuditors,
          total: totalAuditors
        });
        const start = Date.now();
        let finalResult: AuditorResult;
        try {
          const out = await auditor.run(repoCtx as never);
          const scopedOut = changedScope
            ? (() => {
                const filteredFindings = attachZeroCostSiblingClusters(
                  out.findings,
                  changedScope,
                  repoRoot
                );
                const hasFail = filteredFindings.some((f) => f.severity === 'P0' || f.severity === 'P1');
                const nextStatus: AuditorResult['status'] =
                  out.status === 'ERROR' || out.status === 'SKIP_WITH_REASON'
                    ? out.status
                    : hasFail
                      ? 'FAIL'
                      : 'PASS';
                return {
                  ...out,
                  status: nextStatus,
                  findings: filteredFindings
                };
              })()
            : out;
          finalResult = enforceAntiFalseGreen(auditor, scopedOut, Date.now() - start);
          results.push(finalResult);
          allFindings.push(...finalResult.findings);
        } catch (err) {
          if (err instanceof AuditCancelledError) throw err;
          const message = err instanceof Error ? err.message : String(err);
          finalResult = {
            auditorId: auditor.id,
            displayName: auditor.displayName,
            scope: auditor.scope,
            tier: auditor.tier,
            status: 'ERROR',
            checksEvaluated: 0,
            bugClassesDeclared: auditor.bugClasses,
            findings: [
              {
                id: `${auditor.id}-runtime-exception`,
                auditorId: auditor.id,
                bugClass: 'false-green-auditor-error',
                severity: 'P0',
                title: `Auditor "${auditor.id}" threw an exception`,
                detail: message,
                evidence: message,
                recommendation: 'Fix the auditor failure before trusting this run.'
              }
            ],
            durationMs: Date.now() - start
          };
          results.push(finalResult);
          allFindings.push(...finalResult.findings);
        }
        completedAuditors += 1;
        const repoProgressStats = summarizeFindingsForProgress(finalResult.findings, repoRoot);
        emitProgress(options.onProgress, {
          type: 'auditor:complete',
          message: `${finalResult.displayName} finished with ${finalResult.status}`,
          auditorId: auditor.id,
          displayName: auditor.displayName,
          status: finalResult.status,
          completed: completedAuditors,
          total: totalAuditors,
          ...repoProgressStats
        });
        await new Promise<void>((r) => setImmediate(r));
      }
    });
  }

  let activeResults = results;
  let finalFindings = allFindings;
  let suppressedFindings: AuditReport['suppressedFindings'] | undefined;
  let overturnedFindings: AuditReport['overturnedFindings'] | undefined;
  let adaptiveCalibration: AuditReport['adaptiveCalibration'] | undefined;
  let reportWafBlocked: AuditReport['wafBlocked'] | undefined;
  let ephemeralServer: Awaited<ReturnType<typeof startStaticPreviewServer>> | undefined;
  let ephemeralUrlOutDir: string | undefined;

  try {
  // --- URL / LIVE BROWSER AUDITS (PARALLEL MULTI-ROUTE) ---
  if (urlAuditors.length > 0 && (effectiveLiveUrl || options.staticDir)) {
    throwIfAborted(options.signal, options.onProgress);
    const resolvedStorageStatePath =
      options.storageStatePath !== undefined
        ? validateStorageStateFile(options.storageStatePath)
        : undefined;

    const activeBrowsers: Browser[] = [];
    const onAbort = (): void => {
      for (const b of activeBrowsers) {
        void b.close().catch(() => {});
      }
      void ephemeralServer?.close().catch(() => {});
    };
    options.signal?.addEventListener('abort', onAbort, { once: true });

    try {
      const urlBaseOutDir =
        explicitOutDir ??
        (ephemeralUrlOutDir = fs.mkdtempSync(path.join(os.tmpdir(), 'prodweld-url-audit-')));
      const browserEngines = normalizeBrowserList(options.browsers);
      const effectiveCapabilities = buildEffectiveCapabilities();
      const effectivePerfBudget = Boolean(options.perfBudget || effectiveCapabilities?.perfBudget);
      const effectiveCheckPrint = Boolean(options.checkPrint || effectiveCapabilities?.hasPrint);

      emitProgress(options.onProgress, {
        type: 'phase:start',
        message: `Starting live browser verification (${urlAuditors.length} URL auditor${urlAuditors.length === 1 ? '' : 's'}, engines: ${browserEngines.join(', ')})`,
        completed: completedAuditors,
        total: totalAuditors
      });
      let baseUrl = effectiveLiveUrl;
      if (!baseUrl && options.staticDir) {
        ephemeralServer = await startStaticPreviewServer(options.staticDir);
        baseUrl = ephemeralServer.url;
      }
      if (!baseUrl) {
        throw new Error('No target URL or staticDir resolved for URL auditors.');
      }
      effectiveLiveUrl = baseUrl;

      throwIfAborted(options.signal, options.onProgress);
      const discoveredRoutes = options.crawl
        ? await discoverCrawlRoutes(baseUrl, {
            maxPages: clampMaxPages(options.maxPages),
            seedRoutes: options.routes
          })
        : options.routes;
      throwIfAborted(options.signal, options.onProgress);
      const routeList = normalizeRouteList(discoveredRoutes);
      const maxWorkers = Math.max(1, Math.min(6, options.concurrency ?? 3));
      const workerCount = Math.min(maxWorkers, routeList.length);

      interface RouteRunOutcome {
        route: string;
        routeIndex: number;
        browserName: BrowserEngineName;
        results: AuditorResult[];
        screenshots?: AuditReport['screenshots'];
        domSnapshots?: SemanticDomSnapshot[];
        aiCrawlerMatrix?: AiCrawlerMatrixReport;
        mainHeaders?: Record<string, string>;
        setCookieHeaders?: string[];
        networkUrls?: string[];
        domSurface?: DomSurfaceSignals & { generatorMeta?: string; htmlHead?: string };
        wafBlocked?: AuditReport['wafBlocked'];
      }

      const allOutcomes: RouteRunOutcome[] = [];
      const multiBrowser = browserEngines.length > 1;
      const originProbeCache = new Map<string, Promise<unknown>>();

      // Hoist ephemeralHints, scanSalt, and built JS chunk manifest discovery ONCE outside the per-browser x per-route loop
      const hoistedEphemeralHints: EphemeralScanHints | undefined =
        options.repoPath || options.staticDir
          ? (() => {
              const sensitiveCols = new Set<string>();
              const tables = (appContext as Partial<ArcContextGraphV2> | undefined)?.dbSchema?.tables;
              if (tables) {
                for (const tbl of Object.values(tables)) {
                  for (const col of tbl.columns) {
                    if (col.isPii || col.isSecret) {
                      sensitiveCols.add(col.name);
                    }
                  }
                }
              }
              const manifestPaths = collectBuiltJsChunkManifestPaths(
                options.repoPath,
                options.staticDir
              );
              return {
                manifestPaths,
                staticSecretFingerprints: [...ephemeralSecretFingerprints],
                staticSensitiveColumns: [...sensitiveCols]
              };
            })()
          : undefined;

      for (let bIdx = 0; bIdx < browserEngines.length; bIdx++) {
        const browserName = browserEngines[bIdx]!;
        const isPrimaryBrowser = bIdx === 0;
        const callerOwnedBrowser = browserName === 'chromium' && Boolean(options.browser);
        const browser = callerOwnedBrowser
          ? (options.browser as unknown as Browser)
          : await launchBrowserSafe(browserName);
        if (!callerOwnedBrowser) {
          activeBrowsers.push(browser);
        }
        throwIfAborted(options.signal, options.onProgress);

        const outcomes: RouteRunOutcome[] = new Array(routeList.length);
        let nextIdx = 0;

        const auditOneRoute = async (route: string, routeIndex: number): Promise<RouteRunOutcome> => {
        throwIfAborted(options.signal, options.onProgress);
        const targetUrl =
          route.startsWith('http://') || route.startsWith('https://')
            ? route
            : new URL(route, baseUrl).href;
        emitProgress(options.onProgress, {
          type: 'route:start',
          message: `Auditing route ${route}${multiBrowser ? ` [${browserName}]` : ''}`,
          route,
          completed: completedAuditors,
          total: totalAuditors
        });
        const isPrimaryRoot = routeIndex === 0 && isPrimaryBrowser;
        const slug = routeToSlug(route);
        const routeOutDir = isPrimaryRoot && routeList.length === 1
          ? urlBaseOutDir
          : isPrimaryRoot
            ? urlBaseOutDir
            : multiBrowser && !isPrimaryBrowser
              ? path.join(urlBaseOutDir, 'browsers', browserName, slug)
              : path.join(urlBaseOutDir, 'routes', slug);
        fs.mkdirSync(routeOutDir, { recursive: true });

        const context = await browser.newContext({
          viewport: { width: 1440, height: 900 },
          ...(resolvedStorageStatePath ? { storageState: resolvedStorageStatePath } : {})
        });
        // SECURITY: Attach preview bypass headers STRICTLY same-origin via context.route('**/*'),
        // NEVER global setExtraHTTPHeaders() (which leaks bypass secrets to third-party CDNs/analytics).
        // Use routeHandler.fetch({ maxRedirects: 0 }) + manual hop-by-hop redirect resolution so
        // Chromium NEVER forwards injected bypass headers across 301/302/303/307/308 cross-origin redirects.
        if (previewOrigin && resolvedPreviewBypassHeaders.length > 0) {
          const bypassNameSet = new Set(resolvedPreviewBypassHeaders.map((h) => h.name.toLowerCase()));
          await context.route('**/*', async (routeHandler) => {
            const req = routeHandler.request();
            const reqUrl = req.url();
            const sameOriginBypass = getSameOriginBypassHeaders(
              reqUrl,
              previewOrigin,
              resolvedPreviewBypassHeaders
            );
            if (!sameOriginBypass) {
              if (options.allowLoopbackPreviewForTest) {
                try {
                  const host = new URL(reqUrl).hostname.toLowerCase();
                  if (host === '127.0.0.1' || host === 'localhost' || host === '::1' || host === '[::1]') {
                    const strippedHeaders: Record<string, string> = {};
                    for (const [k, v] of Object.entries(req.headers())) {
                      if (!bypassNameSet.has(k.toLowerCase())) strippedHeaders[k] = v;
                    }
                    const response = await routeHandler.fetch({
                      maxRedirects: 0,
                      headers: strippedHeaders
                    });
                    await routeHandler.fulfill({ response });
                    return;
                  }
                } catch {
                  // fall through to normal browser continue
                }
              }
              await routeHandler.continue();
              return;
            }
            try {
              const baseHeaders: Record<string, string> = {};
              for (const [k, v] of Object.entries(req.headers())) {
                if (!bypassNameSet.has(k.toLowerCase())) {
                  baseHeaders[k] = v;
                }
              }
              let currentUrl = reqUrl;
              let currentMethod = req.method();
              let response = await routeHandler.fetch({
                maxRedirects: 0,
                headers: {
                  ...baseHeaders,
                  ...sameOriginBypass
                }
              });
              for (let hop = 0; hop < 10; hop++) {
                const status = response.status();
                const loc = response.headers()['location'];
                if (
                  (status !== 301 && status !== 302 && status !== 303 && status !== 307 && status !== 308) ||
                  !loc
                ) {
                  break;
                }
                const nextUrl = new URL(loc, currentUrl).href;
                if (status === 303 || ((status === 301 || status === 302) && currentMethod === 'POST')) {
                  currentMethod = 'GET';
                }
                const hopBypass = getSameOriginBypassHeaders(
                  nextUrl,
                  previewOrigin,
                  resolvedPreviewBypassHeaders
                );
                const hopHeaders: Record<string, string> = { ...baseHeaders };
                delete hopHeaders['host'];
                if (hopBypass) {
                  Object.assign(hopHeaders, hopBypass);
                }
                currentUrl = nextUrl;
                response = await context.request.fetch(nextUrl, {
                  method: currentMethod,
                  maxRedirects: 0,
                  headers: hopHeaders
                });
              }
              await routeHandler.fulfill({ response });
              return;
            } catch {
              await routeHandler.continue();
              return;
            }
          });
        }
        const page = await context.newPage();
        const routeResults: AuditorResult[] = [];
        let routeShots: AuditReport['screenshots'] | undefined;
        let routeDomSnapshots: SemanticDomSnapshot[] = [];
        let routeAiCrawlerMatrix: AiCrawlerMatrixReport | undefined;
        let routeMainHeaders: Record<string, string> | undefined;
        let routeSetCookieHeaders: string[] | undefined;
        let routeNetworkUrls: string[] | undefined;
        let routeDomSurface: (DomSurfaceSignals & { generatorMeta?: string; htmlHead?: string }) | undefined;

        try {
          const initialOrigin = new URL(targetUrl).origin;
          let currentMainOrigin = initialOrigin;
          const setCookieHeaders: string[] = [];
          const consoleErrors: string[] = [];
          const consoleErrorLocations: Array<string | undefined> = [];
          const pageErrors: string[] = [];
          const networkRecords: NetworkRecord[] = [];
          const pendingResponses: Promise<void>[] = [];

          page.on('framenavigated', (frame) => {
            if (frame === page.mainFrame()) {
              try {
                const navUrl = new URL(frame.url());
                if (navUrl.protocol === 'http:' || navUrl.protocol === 'https:') {
                  currentMainOrigin = navUrl.origin;
                }
              } catch {
                // ignore unparseable frame URLs
              }
            }
          });
          page.on('console', (msg) => {
            if (msg.type() === 'error') {
              consoleErrors.push(msg.text());
              let locUrl: string | undefined;
              try {
                locUrl = msg.location?.()?.url || undefined;
              } catch {
                locUrl = undefined;
              }
              consoleErrorLocations.push(locUrl);
            }
          });
          page.on('pageerror', (err) => {
            pageErrors.push(err.message);
          });
          page.on('response', (res) => {
            pendingResponses.push(
              (async () => {
                try {
                  let shouldCaptureCookies = false;
                  try {
                    const resUrl = new URL(res.url());
                    if (resUrl.protocol === 'http:' || resUrl.protocol === 'https:') {
                      const req = res.request();
                      const isMainNav = req.isNavigationRequest() && req.frame() === page.mainFrame();
                      shouldCaptureCookies =
                        resUrl.origin === initialOrigin ||
                        resUrl.origin === currentMainOrigin ||
                        isMainNav;
                    }
                  } catch {
                    shouldCaptureCookies = false;
                  }

                  if (shouldCaptureCookies) {
                    try {
                      const rawHeaders = await res.headersArray();
                      for (const h of rawHeaders) {
                        if (h.name.toLowerCase() === 'set-cookie' && h.value) {
                          setCookieHeaders.push(h.value);
                        }
                      }
                    } catch {
                      // ignore disposed response header reads
                    }
                  }

                  const rawRespHeaders = await res.allHeaders();
                  const headers = stripPreviewSecretsFromHeaders(
                    rawRespHeaders,
                    resolvedPreviewBypassHeaders
                  );
                  let sizeBytes = Number(headers['content-length'] ?? 0);
                  if (!sizeBytes || Number.isNaN(sizeBytes)) {
                    try {
                      const buf = await res.body();
                      sizeBytes = buf.byteLength;
                    } catch {
                      sizeBytes = 0;
                    }
                  }
                  networkRecords.push({
                    url: res.url(),
                    status: res.status(),
                    resourceType: res.request().resourceType(),
                    contentType: headers['content-type'] ?? '',
                    sizeBytes,
                    headers
                  });
                } catch {
                  // ignore aborted/disposed response reads
                }
              })()
            );
          });

          await page.addInitScript(CWV_INIT_SCRIPT);

          const navStart = Date.now();
          let mainResponse: Awaited<ReturnType<typeof page.goto>>;
          try {
            mainResponse = await page.goto(targetUrl, { waitUntil: 'load', timeout: 30000 });
          } catch (navErr) {
            if (navErr instanceof AuditCancelledError) throw navErr;
            if (options.signal?.aborted) {
              emitProgress(options.onProgress, {
                type: 'audit:cancelled',
                message: 'Audit cancelled by caller.',
                route
              });
              throw new AuditCancelledError();
            }
            const rawNavMsg = navErr instanceof Error ? navErr.message : String(navErr);
            const cleanNavMsg = rawNavMsg
              .replace(/\x1b\[[0-9;]*m/g, '')
              .split(/\r?\nCall log:/i)[0]!
              .replace(/\s+/g, ' ')
              .trim();
            const classified = classifyNavigationError(navErr, targetUrl);
            const skipReason = `Navigation failed (${classified.code}); DOM checks skipped.`;
            const findingIdPrefix = `${multiBrowser ? `${browserName}--` : ''}${routeList.length > 1 ? `${slug}--` : ''}`;
            const navRouteAuditors = [
              ...urlAuditors.filter((a) => a.id !== 'auth-flows' && a.id !== 'interaction-resilience'),
              ...urlAuditors.filter((a) => a.id === 'interaction-resilience'),
              ...urlAuditors.filter((a) => a.id === 'auth-flows' && isPrimaryRoot)
            ];
            const hasClassifiedAuditor = navRouteAuditors.some((a) => a.id === classified.auditorId);
            const attachAuditorId = hasClassifiedAuditor
              ? classified.auditorId
              : (navRouteAuditors[0]?.id ?? classified.auditorId);
            const navFinding: AuditFinding = {
              id: `${findingIdPrefix}nav-${classified.kind}-${slug}`,
              auditorId: attachAuditorId,
              bugClass: classified.bugClass,
              severity: 'P0',
              title: classified.title,
              detail: classified.detail,
              evidence: cleanNavMsg.slice(0, 260),
              url: targetUrl,
              recommendation: classified.recommendation
            };
            if (navRouteAuditors.length === 0) {
              routeResults.push({
                auditorId: classified.auditorId,
                displayName: classified.auditorId,
                scope: 'url',
                tier: 'fast',
                status: 'FAIL',
                checksEvaluated: 1,
                bugClassesDeclared: [classified.bugClass],
                findings: [navFinding],
                durationMs: Date.now() - navStart
              });
            } else {
              for (const auditor of navRouteAuditors) {
                if (auditor.id === attachAuditorId) {
                  routeResults.push({
                    auditorId: auditor.id,
                    displayName: auditor.displayName,
                    scope: auditor.scope,
                    tier: auditor.tier,
                    status: 'FAIL',
                    checksEvaluated: 1,
                    bugClassesDeclared: auditor.bugClasses,
                    findings: [navFinding],
                    durationMs: Date.now() - navStart
                  });
                } else {
                  routeResults.push({
                    auditorId: auditor.id,
                    displayName: auditor.displayName,
                    scope: auditor.scope,
                    tier: auditor.tier,
                    status: 'SKIP_WITH_REASON',
                    checksEvaluated: 0,
                    skipReason,
                    bugClassesDeclared: auditor.bugClasses,
                    findings: [],
                    durationMs: 0
                  });
                }
                if (isPrimaryRoot) {
                  completedAuditors += 1;
                }
              }
            }
            emitProgress(options.onProgress, {
              type: 'route:complete',
              message: `Navigation failed on route ${route} (${classified.code})`,
              route,
              completed: completedAuditors,
              total: totalAuditors
            });
            return {
              route,
              routeIndex,
              browserName,
              results: routeResults,
              screenshots: routeShots,
              domSnapshots: routeDomSnapshots
            };
          }

          const mainHttpStatus = mainResponse ? mainResponse.status() : 0;
          const orderedRouteAuditorsEarly = [
            ...urlAuditors.filter((a) => a.id !== 'auth-flows' && a.id !== 'interaction-resilience'),
            ...urlAuditors.filter((a) => a.id === 'interaction-resilience'),
            ...urlAuditors.filter((a) => a.id === 'auth-flows' && isPrimaryRoot)
          ];

          const runWafShortCircuit = (
            wafRes: ReturnType<typeof detectWafInterstitialSignal>,
            statusCode: number
          ): RouteRunOutcome => {
            const finalDocUrl = page.url() || targetUrl;
            const wafSkipReason = `WAF_BLOCKED: ${wafRes.indicator}`;
            for (const auditor of orderedRouteAuditorsEarly) {
              routeResults.push({
                auditorId: auditor.id,
                displayName: auditor.displayName,
                scope: auditor.scope,
                tier: auditor.tier,
                status: 'SKIP_WITH_REASON',
                checksEvaluated: 0,
                skipReason: wafSkipReason,
                skippedBugClasses: [...auditor.bugClasses],
                bugClassesDeclared: auditor.bugClasses,
                findings: [],
                durationMs: 0
              });
              if (isPrimaryRoot) {
                completedAuditors += 1;
              }
            }
            emitProgress(options.onProgress, {
              type: 'route:complete',
              message: `WAF/anti-bot interstitial detected on route ${route} (${wafRes.indicator})`,
              route,
              completed: completedAuditors,
              total: totalAuditors
            });
            return {
              route,
              routeIndex,
              browserName,
              results: routeResults,
              screenshots: routeShots,
              domSnapshots: routeDomSnapshots,
              wafBlocked: {
                blocked: true,
                ...(wafRes.vendor ? { vendor: wafRes.vendor } : {}),
                indicator: wafRes.indicator,
                url: finalDocUrl,
                statusCode
              }
            };
          };

          // Hoist WAF/anti-bot interstitial detection before HTTP 4xx/5xx fatal errors so
          // Cloudflare/DataDome/AWS WAF/Fastly/PerimeterX challenge screens are reported as WAF_BLOCKED
          // instead of being graded as broken app pages.
          if (mainHttpStatus === 403 || mainHttpStatus === 429 || mainHttpStatus === 503) {
            const challengeHeaders = mainResponse
              ? stripPreviewSecretsFromHeaders(
                  await mainResponse.allHeaders(),
                  resolvedPreviewBypassHeaders
                )
              : {};
            let domProbe: Partial<WafInterstitialDomProbe> | undefined;
            try {
              domProbe = await page.evaluate<WafInterstitialDomProbe>(COLLECT_WAF_INTERSTITIAL_DOM_SCRIPT);
            } catch {
              domProbe = undefined;
            }
            const wafSignal = detectWafInterstitialSignal({
              mainHeaders: challengeHeaders,
              mainStatus: mainHttpStatus,
              setCookieHeaders,
              isInterstitialDom: domProbe?.isInterstitialDom,
              hasAntiBotScript: domProbe?.hasAntiBotScript,
              pageTitle: domProbe?.title,
              htmlSnippet: domProbe?.htmlSnippet,
              bodyTextLength: domProbe?.bodyTextLength,
              hasCaptchaContainer: domProbe?.hasCaptchaContainer
            });
            if (wafSignal.fullInterstitial) {
              return runWafShortCircuit(wafSignal, mainHttpStatus);
            }
          }

          // Treat remaining HTTP 4xx/5xx main-document responses as fatal navigation failures (abort cleanly at 0/F
          // rather than running DOM/a11y/header auditors against an error page).
          if (mainHttpStatus >= 400) {
            const respWithText = mainResponse as { statusText?: () => string } | null;
            const statusText = typeof respWithText?.statusText === 'function' ? respWithText.statusText().trim() : '';
            const finalDocUrl = page.url() || targetUrl;
            const skipReason = `Main document returned HTTP ${mainHttpStatus}; DOM checks skipped.`;
            const findingIdPrefix = `${multiBrowser ? `${browserName}--` : ''}${routeList.length > 1 ? `${slug}--` : ''}`;
            const navRouteAuditors = [
              ...urlAuditors.filter((a) => a.id !== 'auth-flows' && a.id !== 'interaction-resilience'),
              ...urlAuditors.filter((a) => a.id === 'interaction-resilience'),
              ...urlAuditors.filter((a) => a.id === 'auth-flows' && isPrimaryRoot)
            ];
            const attachAuditorId = navRouteAuditors.some((a) => a.id === 'runtime-errors')
              ? 'runtime-errors'
              : (navRouteAuditors[0]?.id ?? 'runtime-errors');
            const httpNavFinding: AuditFinding = {
              id: `${findingIdPrefix}nav-http-error-${slug}`,
              auditorId: attachAuditorId,
              bugClass: 'failed-network-request',
              severity: 'P0',
              title: `Main document returned HTTP ${mainHttpStatus}${statusText ? ` ${statusText}` : ''} (${targetUrl})`,
              detail: `The target URL responded with HTTP ${mainHttpStatus} on the primary document navigation. Auditing an error page produces misleading results, so downstream DOM, accessibility, and header auditors were aborted cleanly.`,
              evidence: `HTTP ${mainHttpStatus}${statusText ? ` ${statusText}` : ''} on ${finalDocUrl}`,
              url: finalDocUrl,
              recommendation:
                'Resolve the broken deployment, routing rule, or upstream server error so the target URL serves HTTP 200 OK before auditing or releasing.'
            };
            if (navRouteAuditors.length === 0) {
              routeResults.push({
                auditorId: attachAuditorId,
                displayName: attachAuditorId,
                scope: 'url',
                tier: 'fast',
                status: 'FAIL',
                checksEvaluated: 1,
                bugClassesDeclared: ['failed-network-request'],
                findings: [httpNavFinding],
                durationMs: Date.now() - navStart
              });
            } else {
              for (const auditor of navRouteAuditors) {
                if (auditor.id === attachAuditorId) {
                  routeResults.push({
                    auditorId: auditor.id,
                    displayName: auditor.displayName,
                    scope: auditor.scope,
                    tier: auditor.tier,
                    status: 'FAIL',
                    checksEvaluated: 1,
                    bugClassesDeclared: auditor.bugClasses,
                    findings: [httpNavFinding],
                    durationMs: Date.now() - navStart
                  });
                } else {
                  routeResults.push({
                    auditorId: auditor.id,
                    displayName: auditor.displayName,
                    scope: auditor.scope,
                    tier: auditor.tier,
                    status: 'SKIP_WITH_REASON',
                    checksEvaluated: 0,
                    skipReason,
                    bugClassesDeclared: auditor.bugClasses,
                    findings: [],
                    durationMs: 0
                  });
                }
                if (isPrimaryRoot) {
                  completedAuditors += 1;
                }
              }
            }
            emitProgress(options.onProgress, {
              type: 'route:complete',
              message: `Main document returned HTTP ${mainHttpStatus} on route ${route}`,
              route,
              completed: completedAuditors,
              total: totalAuditors
            });
            return {
              route,
              routeIndex,
              browserName,
              results: routeResults,
              screenshots: routeShots,
              domSnapshots: routeDomSnapshots
            };
          }

          await page.waitForTimeout(300);
          await Promise.allSettled(pendingResponses);
          const loadMs = Date.now() - navStart;

          const perfTiming = await page.evaluate<{
            domContentLoadedMs: number;
            coreWebVitals?: CoreWebVitals;
          }>(COLLECT_PERF_TIMING_SCRIPT);

          const mainHeaders = mainResponse
            ? stripPreviewSecretsFromHeaders(
                await mainResponse.allHeaders(),
                resolvedPreviewBypassHeaders
              )
            : {};
          if (isPrimaryRoot) {
            routeMainHeaders = mainHeaders;
            routeSetCookieHeaders = [...setCookieHeaders];
            routeNetworkUrls = networkRecords.map((r) => r.url);
            try {
              routeDomSurface = await page.evaluate<
                DomSurfaceSignals & { generatorMeta?: string; htmlHead?: string }
              >(COLLECT_SURFACE_AND_STACK_SCRIPT);
            } catch {
              // ignore surface/stack collection failure on restricted pages
            }
          }
          const routeRuntimeMitigation = evaluateRuntimeMitigation(mainHeaders, setCookieHeaders);
          if (isPrimaryRoot) {
            runtimeMitigation = routeRuntimeMitigation;
          }

          // Hoist WAF/anti-bot interstitial detection on HTTP 200 challenge pages before running auditors
          let okDomWafProbe: Partial<WafInterstitialDomProbe> | undefined;
          try {
            okDomWafProbe = await page.evaluate<WafInterstitialDomProbe>(COLLECT_WAF_INTERSTITIAL_DOM_SCRIPT);
          } catch {
            okDomWafProbe = undefined;
          }
          const okWafSignal = detectWafInterstitialSignal({
            mainHeaders,
            mainStatus: mainHttpStatus,
            setCookieHeaders,
            isInterstitialDom: okDomWafProbe?.isInterstitialDom,
            hasAntiBotScript: okDomWafProbe?.hasAntiBotScript,
            pageTitle: okDomWafProbe?.title,
            htmlSnippet: okDomWafProbe?.htmlSnippet,
            bodyTextLength: okDomWafProbe?.bodyTextLength,
            hasCaptchaContainer: okDomWafProbe?.hasCaptchaContainer
          });
          if (okWafSignal.fullInterstitial) {
            return runWafShortCircuit(okWafSignal, mainHttpStatus);
          }
          const telemetry: UrlTelemetry = {
            initialUrl: targetUrl,
            finalUrl: page.url(),
            mainStatus: mainResponse ? mainResponse.status() : 0,
            mainHeaders,
            setCookieHeaders: [...setCookieHeaders],
            domContentLoadedMs: perfTiming.domContentLoadedMs || loadMs,
            loadMs,
            ...(perfTiming.coreWebVitals ? { coreWebVitals: perfTiming.coreWebVitals } : {}),
            // Freeze initial-load telemetry so downstream auditors (e.g. axe-core injection on WebKit)
            // cannot contaminate runtime-errors or security-perf with synthetic console/network events.
            consoleErrors: [...consoleErrors],
            ...(consoleErrorLocations.some(Boolean) ? { consoleErrorLocations: [...consoleErrorLocations] } : {}),
            pageErrors: [...pageErrors],
            networkRecords: [...networkRecords]
          };

          const urlCtx: UrlAuditContext & {
            ephemeralHints?: EphemeralScanHints;
            scanSalt?: Buffer;
          } = {
            scope: 'url',
            url: targetUrl,
            outDir: routeOutDir,
            page,
            telemetry,
            online: Boolean(options.online),
            browserName,
            allRoutes: routeList.map((r) =>
              r.startsWith('http://') || r.startsWith('https://') ? r : new URL(r, baseUrl).href
            ),
            ...(resolvedPreviewBypassHeaders.length > 0
              ? { previewBypassHeaders: resolvedPreviewBypassHeaders }
              : {}),
            ...(effectiveCapabilities ? { capabilities: effectiveCapabilities } : {}),
            ...(effectivePerfBudget ? { perfBudget: routeIndex === 0 } : {}),
            ...(effectiveCheckPrint ? { checkPrint: true } : {}),
            ...(options.passiveOnly ? { passiveOnly: true } : {}),
            ...(options.fuzz && !options.passiveOnly ? { fuzz: true } : {}),
            ...(options.fuzzSeed && !options.passiveOnly ? { fuzzSeed: options.fuzzSeed } : {}),
            ...(options.storageStatePath ? { storageStatePath: options.storageStatePath } : {}),
            ...(options.tenantAToken && !options.passiveOnly ? { tenantAToken: options.tenantAToken } : {}),
            ...(options.tenantBToken && !options.passiveOnly ? { tenantBToken: options.tenantBToken } : {}),
            ...(options.bola && !options.passiveOnly ? { bola: true } : {}),
            runtimeMitigation: routeRuntimeMitigation,
            originProbeCache,
            ...(isPrimaryRoot && options.smokeFlows !== undefined ? { smokeFlows: options.smokeFlows } : {}),
            ...(appContext ? { appContext } : {}),
            ...(hoistedEphemeralHints ? { ephemeralHints: hoistedEphemeralHints, scanSalt } : {})
          };

          const orderedRouteAuditors = [
            ...urlAuditors.filter((a) => a.id !== 'auth-flows' && a.id !== 'interaction-resilience'),
            ...urlAuditors.filter((a) => a.id === 'interaction-resilience'),
            ...urlAuditors.filter((a) => a.id === 'auth-flows' && isPrimaryRoot)
          ];

          for (const auditor of orderedRouteAuditors) {
            throwIfAborted(options.signal, options.onProgress);
            emitProgress(options.onProgress, {
              type: 'auditor:start',
              message: `Running ${auditor.displayName} on ${route}`,
              auditorId: auditor.id,
              displayName: auditor.displayName,
              route,
              completed: completedAuditors,
              total: totalAuditors
            });
            const start = Date.now();
            let routeAuditorResult: AuditorResult;
            try {
              const timeoutMs =
                typeof options.perAuditorTimeoutMs === 'number' && options.perAuditorTimeoutMs > 0
                  ? Math.floor(options.perAuditorTimeoutMs)
                  : 0;
              let out: Awaited<ReturnType<typeof auditor.run>>;
              if (timeoutMs > 0) {
                let timer: ReturnType<typeof setTimeout> | undefined;
                try {
                  out = await Promise.race([
                    Promise.resolve(auditor.run(urlCtx as never)),
                    new Promise<never>((_, reject) => {
                      timer = setTimeout(() => {
                        reject(new Error(`URL auditor "${auditor.id}" timed out after ${timeoutMs}ms`));
                      }, timeoutMs);
                    })
                  ]);
                } finally {
                  if (timer !== undefined) clearTimeout(timer);
                }
              } else {
                out = await auditor.run(urlCtx as never);
              }
              if (out.artifacts) {
                const nextDesktopPath = explicitOutDir
                  ? (out.artifacts.desktopScreenshotPath ?? routeShots?.desktopPath)
                  : undefined;
                const nextMobilePath = explicitOutDir
                  ? (out.artifacts.mobileScreenshotPath ?? routeShots?.mobilePath)
                  : undefined;
                routeShots = {
                  ...(nextDesktopPath ? { desktopPath: nextDesktopPath } : {}),
                  ...(nextMobilePath ? { mobilePath: nextMobilePath } : {}),
                  desktopDataUri: out.artifacts.desktopDataUri ?? routeShots?.desktopDataUri,
                  mobileDataUri: out.artifacts.mobileDataUri ?? routeShots?.mobileDataUri
                };
                if (out.artifacts.domSnapshots?.length && isPrimaryRoot) {
                  routeDomSnapshots = out.artifacts.domSnapshots;
                }
                if (out.artifacts.aiCrawlerMatrix && isPrimaryRoot) {
                  routeAiCrawlerMatrix = out.artifacts.aiCrawlerMatrix;
                }
              }
              const scopedFindings =
                routeList.length > 1 || multiBrowser
                  ? out.findings.map((f) => {
                      if (f.findingScope === 'origin') {
                        return {
                          ...f,
                          url: f.url ?? targetUrl
                        };
                      }
                      return {
                        ...f,
                        id: `${multiBrowser ? `${browserName}--` : ''}${routeList.length > 1 ? `${slug}--` : ''}${f.id}`,
                        url: f.url ?? targetUrl,
                        ...(multiBrowser && !isPrimaryBrowser
                          ? { viewport: f.viewport ? `${f.viewport} [${browserName}]` : browserName }
                          : {})
                      };
                    })
                  : out.findings;
              routeAuditorResult = enforceAntiFalseGreen(
                auditor,
                { ...out, findings: scopedFindings },
                Date.now() - start
              );
              routeResults.push(routeAuditorResult);
            } catch (err) {
              if (err instanceof AuditCancelledError) throw err;
              if (options.signal?.aborted) {
                emitProgress(options.onProgress, {
                  type: 'audit:cancelled',
                  message: 'Audit cancelled by caller.',
                  route
                });
                throw new AuditCancelledError();
              }
              const message = err instanceof Error ? err.message : String(err);
              routeAuditorResult = {
                auditorId: auditor.id,
                displayName: auditor.displayName,
                scope: auditor.scope,
                tier: auditor.tier,
                status: 'ERROR',
                checksEvaluated: 0,
                bugClassesDeclared: auditor.bugClasses,
                findings: [
                  {
                    id: `${slug}--${auditor.id}-runtime-exception`,
                    auditorId: auditor.id,
                    bugClass: 'false-green-auditor-error',
                    severity: 'P0',
                    title: `URL auditor "${auditor.id}" threw an exception on ${route}`,
                    detail: message,
                    evidence: message,
                    url: targetUrl,
                    recommendation: 'Fix the auditor failure or confirm target URL reachability.'
                  }
                ],
                durationMs: Date.now() - start
              };
              routeResults.push(routeAuditorResult);
            }
            if (isPrimaryRoot) {
              completedAuditors += 1;
            }
            const urlProgressStats = summarizeFindingsForProgress(routeAuditorResult.findings);
            emitProgress(options.onProgress, {
              type: 'auditor:complete',
              message: `${auditor.displayName} finished on ${route} with ${routeAuditorResult.status}`,
              auditorId: auditor.id,
              displayName: auditor.displayName,
              status: routeAuditorResult.status,
              route,
              completed: completedAuditors,
              total: totalAuditors,
              ...urlProgressStats
            });
            await new Promise<void>((r) => setImmediate(r));
          }
        } catch (err) {
          if (err instanceof AuditCancelledError) throw err;
          if (options.signal?.aborted) {
            throw new AuditCancelledError();
          }
          throw err;
        } finally {
          await context.close().catch(() => {});
        }

        emitProgress(options.onProgress, {
          type: 'route:complete',
          message: `Completed route ${route}`,
          route,
          completed: completedAuditors,
          total: totalAuditors
        });

        return {
          route,
          routeIndex,
          browserName,
          results: routeResults,
          screenshots: routeShots,
          domSnapshots: routeDomSnapshots,
          ...(routeAiCrawlerMatrix ? { aiCrawlerMatrix: routeAiCrawlerMatrix } : {}),
          ...(routeMainHeaders ? { mainHeaders: routeMainHeaders } : {}),
          ...(routeSetCookieHeaders ? { setCookieHeaders: routeSetCookieHeaders } : {}),
          ...(routeNetworkUrls ? { networkUrls: routeNetworkUrls } : {}),
          ...(routeDomSurface ? { domSurface: routeDomSurface } : {})
        };
      };

      const workers = Array.from({ length: workerCount }, async () => {
        while (true) {
          const i = nextIdx++;
          if (i >= routeList.length) break;
          outcomes[i] = await auditOneRoute(routeList[i]!, i);
        }
      });
      await Promise.all(workers);
      allOutcomes.push(...outcomes);
      if (!callerOwnedBrowser) {
        await browser.close().catch(() => {});
      }
      }

      // Keep primary route (index 0, primary browser) screenshots as the headline evidence
      routesProbedCount = allOutcomes.filter(Boolean).length;
      screenshots = allOutcomes[0]?.screenshots ?? allOutcomes.find((o) => o?.screenshots)?.screenshots;
      const primarySnaps = allOutcomes[0]?.domSnapshots ?? allOutcomes.find((o) => o?.domSnapshots?.length)?.domSnapshots;
      if (primarySnaps?.length) {
        domSnapshots.push(...primarySnaps);
      }
      primaryMainHeaders = allOutcomes[0]?.mainHeaders;
      primarySetCookieHeaders = allOutcomes[0]?.setCookieHeaders;
      primaryNetworkUrls = allOutcomes[0]?.networkUrls;
      primaryDomSurface = allOutcomes[0]?.domSurface;
      primaryAiCrawlerMatrix =
        allOutcomes[0]?.aiCrawlerMatrix ?? allOutcomes.find((o) => o?.aiCrawlerMatrix)?.aiCrawlerMatrix;
      const primaryWafBlocked =
        allOutcomes[0]?.wafBlocked ?? allOutcomes.find((o) => o?.wafBlocked)?.wafBlocked;

      // Hold onto primary WAF block metadata on the outer scope
      if (primaryWafBlocked) {
        reportWafBlocked = primaryWafBlocked;
      }
      // Aggregate per-auditor results cleanly across all routes & browsers,
      // deduplicating origin-scoped findings once per origin while preserving per-route findings.
      if (allOutcomes.length === 1) {
        const single = allOutcomes[0]!.results;
        results.push(...single);
        for (const r of single) allFindings.push(...r.findings);
      } else {
        const originOfUrl = (rawUrl?: string): string => {
          if (!rawUrl) return '';
          try {
            return new URL(rawUrl).origin.toLowerCase();
          } catch {
            return rawUrl;
          }
        };
        for (const auditor of urlAuditors) {
          const perRoute = allOutcomes
            .map((o) => o.results.find((r) => r.auditorId === auditor.id))
            .filter((r): r is AuditorResult => Boolean(r));
          const seenOriginFindings = new Set<string>();
          const mergedFindings: AuditFinding[] = [];
          for (const r of perRoute) {
            for (const f of r.findings) {
              if (f.findingScope === 'origin') {
                const originKey = `${f.auditorId}::${f.bugClass}::${originOfUrl(f.url)}::${f.id}`;
                if (seenOriginFindings.has(originKey)) continue;
                seenOriginFindings.add(originKey);
              }
              mergedFindings.push(f);
            }
          }
          const mergedChecks = perRoute.reduce((sum, r) => sum + r.checksEvaluated, 0);
          const mergedDuration = perRoute.reduce((sum, r) => sum + r.durationMs, 0);
          const mergedStatus = combineStatuses(perRoute.map((r) => r.status));
          const mergedSkipReason =
            mergedStatus === 'SKIP_WITH_REASON'
              ? perRoute.find((r) => r.skipReason?.trim())?.skipReason
              : undefined;
          const mergedSkippedBugClasses =
            perRoute.length > 0
              ? auditor.bugClasses.filter((bc) =>
                  perRoute.every((r) => Boolean(r.skippedBugClasses?.includes(bc)))
                )
              : [];
          results.push({
            auditorId: auditor.id,
            displayName: auditor.displayName,
            scope: auditor.scope,
            tier: auditor.tier,
            status: mergedStatus,
            checksEvaluated: mergedChecks,
            ...(mergedSkipReason ? { skipReason: mergedSkipReason } : {}),
            ...(mergedSkippedBugClasses.length > 0
              ? { skippedBugClasses: mergedSkippedBugClasses }
              : {}),
            bugClassesDeclared: auditor.bugClasses,
            findings: mergedFindings,
            durationMs: mergedDuration
          });
          allFindings.push(...mergedFindings);
        }
      }
    } finally {
      options.signal?.removeEventListener('abort', onAbort);
      for (const b of activeBrowsers) {
        await b.close().catch(() => {});
      }
    }
  } else if (urlAuditors.length > 0 && options.tier === 'release' && !options.onlyAuditorIds) {
    for (const auditor of urlAuditors) {
      results.push({
        auditorId: auditor.id,
        displayName: auditor.displayName,
        scope: auditor.scope,
        tier: auditor.tier,
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'No --url or --dir target provided for live browser audit.',
        bugClassesDeclared: auditor.bugClasses,
        findings: [],
        durationMs: 0
      });
    }
  }

  activeResults = results;
  finalFindings = allFindings;

  if (options.repoPath) {
    const loadedSup = loadSuppressionsFile(options.repoPath);
    const inlineSups = extractInlineSuppressions(scannedFilesList);
    const combinedSups = [...loadedSup.entries, ...inlineSups];
    if (combinedSups.length > 0 || loadedSup.loadError) {
      const supRes = applyGovernedSuppressions(allFindings, combinedSups, {
        loadError: loadedSup.loadError
      });
      finalFindings = supRes.activeFindings;
      if (supRes.suppressedFindings.length > 0) {
        suppressedFindings = supRes.suppressedFindings;
        const suppressedIds = new Set(supRes.suppressedFindings.map((s) => s.findingId));
        activeResults = activeResults.map((res) => {
          const remaining = res.findings.filter((f) => !suppressedIds.has(f.id));
          if (remaining.length === res.findings.length) return res;
          const stillFailing = remaining.some((f) => f.severity === 'P0' || f.severity === 'P1');
          const nextStatus: AuditorResult['status'] =
            res.status === 'ERROR' || res.status === 'SKIP_WITH_REASON'
              ? res.status
              : stillFailing
                ? 'FAIL'
                : 'PASS';
          return {
            ...res,
            status: nextStatus,
            findings: remaining
          };
        });
      }
    }
  }

  // Cross-cutting WeldArbiter adjudication pass (auto-inherited by all current & future auditors)
  if (options.adjudicate !== false && finalFindings.length > 0) {
    const adj = adjudicateReportFindings({
      findings: finalFindings,
      results: activeResults,
      files: scannedFilesList,
      repoRoot: options.repoPath ? path.resolve(options.repoPath) : undefined,
      appContext
    });
    finalFindings = adj.confirmedFindings;
    activeResults = adj.updatedResults;
    if (adj.overturnedFindings.length > 0) {
      overturnedFindings = adj.overturnedFindings;
    }
  }

  // Repo-local adaptive calibration from fp-inbox.json with unbypassable P0 safety rail
  if (options.repoPath && options.adaptiveCalibration !== false && finalFindings.length > 0) {
    const localFps = loadRepoLocalFpFeedback(
      path.resolve(options.repoPath),
      options.adaptiveExchangeDir
    );
    if (localFps.length > 0) {
      const calibrated = applyRepoLocalAdaptiveCalibration(finalFindings, localFps);
      if (calibrated.actions.length > 0) {
        adaptiveCalibration = {
          actions: calibrated.actions,
          suppressedFindings: calibrated.suppressedFindings,
          p0RailBlockedCount: calibrated.p0RailBlockedCount,
          downgradedP1Count: calibrated.downgradedP1Count,
          suppressedP2Count: calibrated.suppressedP2Count,
          loadedFpCount: calibrated.loadedFpCount
        };
      }
      if (calibrated.suppressedFindings.length > 0 || calibrated.downgradedP1Count > 0) {
        const suppressedIds = new Set(calibrated.suppressedFindings.map((f) => f.id));
        const tunedById = new Map(calibrated.findings.map((f) => [f.id, f]));
        finalFindings = calibrated.findings;
        activeResults = activeResults.map((r) => {
          const nextFindings = r.findings
            .filter((f) => !suppressedIds.has(f.id))
            .map((f) => tunedById.get(f.id) ?? f);
          const hasFail = nextFindings.some((f) => f.severity === 'P0' || f.severity === 'P1');
          return {
            ...r,
            status: r.status === 'ERROR' || r.status === 'SKIP_WITH_REASON' ? r.status : hasFail ? 'FAIL' : 'PASS',
            findings: nextFindings
          };
        });
      }
    }
  }

  // Active Static -> Live Proof Fusion runs strictly AFTER suppressions, WeldArbiter, and adaptiveCalibration
  // while the target or ephemeral static preview server is still alive.
  if (willRunUrl && options.repoPath && effectiveLiveUrl) {
    const probeCandidates = extractLiveProbeCandidates(appContext, finalFindings, effectiveLiveUrl, 8, {
      hasBolaTokens: Boolean(options.tenantAToken && options.tenantBToken)
    });
    if (probeCandidates.length > 0) {
      liveProbeObservations = await runStaticLiveProbes(probeCandidates, {
        baseUrl: effectiveLiveUrl,
        ...(resolvedPreviewBypassHeaders.length > 0
          ? { sameOriginBypassHeaders: resolvedPreviewBypassHeaders }
          : {})
      });
    }
  }
  } finally {
    if (ephemeralServer) {
      await ephemeralServer.close().catch(() => {});
    }
    if (ephemeralUrlOutDir) {
      fs.rmSync(ephemeralUrlOutDir, { recursive: true, force: true });
    }
  }

  // Consistently populate proofTier (PROVEN | AST_VERIFIED | HEURISTIC) & signalTier (user-impact | defense-in-depth | hygiene)
  finalFindings = finalFindings.map(enrichFindingProofAndSignalMetadata);
  const enrichedById = new Map(finalFindings.map((f) => [f.id, f]));
  activeResults = activeResults.map((r) => ({
    ...r,
    findings: r.findings.map((f) => enrichedById.get(f.id) ?? enrichFindingProofAndSignalMetadata(f))
  }));

  // Derive SurfaceProfile strictly from FULL unfiltered ArcContext + repo files + live telemetry
  // (never filtered by --base-ref / --changed-files so PR slices never falsely flip PCI/GDPR to N/A).
  const surfaceSource: SurfaceProfile['source'] =
    options.repoPath && (options.url || options.staticDir)
      ? 'hybrid'
      : options.repoPath
        ? 'repo'
        : 'url';
  const surfaceProfile = deriveSurfaceProfile({
    source: surfaceSource,
    appContext,
    repoFiles: scannedFilesList,
    domSignals: primaryDomSurface,
    headers: primaryMainHeaders,
    setCookieHeaders: primarySetCookieHeaders,
    networkUrls: primaryNetworkUrls,
    capabilities: buildEffectiveCapabilities(),
    hasTenantTokens: Boolean(options.tenantAToken || options.tenantBToken)
  });

  // Cross-auditor WeldChain v4 compound exploit chain, ArcContext attack graph, Taint-Lite, Contract-Drift, Agentic (ForgeOverlord v2), edge calibration & live proof fusion
  const arcV2 =
    appContext && (appContext as Partial<ArcContextGraphV2>).schemaVersion === '2.0.0'
      ? (appContext as ArcContextGraphV2)
      : undefined;
  const taintChains = arcV2 ? correlateTaintLiteChains(arcV2, finalFindings) : [];
  const contractDriftChains = arcV2 ? correlateContractDriftChains(arcV2, finalFindings) : [];
  const agenticChains = arcV2 ? correlateAgenticFlowChains(arcV2, finalFindings) : [];
  const {
    compoundChains: rawChains,
    featureImpacts,
    securityGraph,
    symbolProofs
  } = correlateCompoundChains(
    finalFindings,
    {
      liveUrl: effectiveLiveUrl,
      runtimeMitigation,
      appContext,
      strictCve: options.strictCve,
      taintChains,
      contractDriftChains,
      agenticChains
    }
  );

  // Propagate ForgeSupply symbolReachability onto known-dependency-cve findings.
  // UNREACHABLE_SYMBOL_PROVEN downgrades to P2 advisory (lifting <=74 cap) in non-strict mode,
  // while keeping MAL-* active malware, CISA KEV actively-exploited CVEs, and --strict-cve 100% hard-blocking.
  if (symbolProofs && symbolProofs.length > 0) {
    const symbolProofIndex = buildSymbolProofIndex(symbolProofs);
    const updatedCveById = new Map<string, AuditFinding>();
    finalFindings = finalFindings.map((f) => {
      if (f.bugClass !== 'known-dependency-cve') return f;
      const proof = matchSymbolProofForFinding(f, symbolProofIndex);
      if (!proof) return f;

      const isHardBlocking =
        isMaliciousAdvisoryFinding({ ...f, symbolReachability: proof }) ||
        Boolean(f.activelyExploited) ||
        Boolean(options.strictCve);
      const shouldDowngrade =
        proof.verdict === 'UNREACHABLE_SYMBOL_PROVEN' &&
        !isHardBlocking &&
        f.severity !== 'P2';

      const next: AuditFinding = {
        ...f,
        symbolReachability: proof,
        ...(shouldDowngrade
          ? {
              originalSeverity: f.originalSeverity ?? f.severity,
              severity: 'P2' as const,
              signalTier: 'hygiene' as const,
              proofTier: 'AST_VERIFIED' as const,
              proofBasis: proof.rationale,
              detail: `${f.detail} [Reachability-aware advisory: downgraded ${f.severity}->P2 because vulnerable symbol is proven unreachable (${proof.rationale})]`
            }
          : {})
      };
      updatedCveById.set(f.id, next);
      return next;
    });

    if (updatedCveById.size > 0) {
      activeResults = activeResults.map((r) => {
        let changed = false;
        const nextFindings = r.findings.map((f) => {
          const updated = updatedCveById.get(f.id);
          if (updated) {
            changed = true;
            return updated;
          }
          return f;
        });
        if (!changed) return r;
        const hasFail = nextFindings.some((f) => f.severity === 'P0' || f.severity === 'P1');
        return {
          ...r,
          status:
            r.status === 'ERROR' || r.status === 'SKIP_WITH_REASON'
              ? r.status
              : hasFail
                ? 'FAIL'
                : 'PASS',
          findings: nextFindings
        };
      });
    }
  }
  const urlFindingsForFusion = finalFindings.filter((f) => Boolean(f.url));
  const compoundChains = attachLiveProofToChains(
    rawChains,
    liveProbeObservations,
    urlFindingsForFusion
  );

  // Evaluate repository invariants/v1 contract if prodweld.invariants.json exists
  let hasBlockingInvariantViolation = false;
  if (options.repoPath && appContext) {
    const invariantsPath = path.join(path.resolve(options.repoPath), 'prodweld.invariants.json');
    if (fs.existsSync(invariantsPath) && fs.statSync(invariantsPath).isFile()) {
      let parsedInv: unknown;
      let parseErr: string | undefined;
      try {
        parsedInv = JSON.parse(fs.readFileSync(invariantsPath, 'utf8'));
      } catch (err) {
        parseErr = err instanceof Error ? err.message : String(err);
      }

      if (parseErr !== undefined) {
        hasBlockingInvariantViolation = true;
        finalFindings.push({
          id: 'invariant-contract-parse-error',
          auditorId: 'invariants-v1',
          bugClass: 'invariant-contract-invalid',
          severity: 'P0',
          title: 'Invalid prodweld.invariants.json contract',
          detail: `Failed to parse prodweld.invariants.json: ${parseErr}`,
          evidence: 'prodweld.invariants.json',
          filePath: 'prodweld.invariants.json',
          recommendation: 'Fix JSON syntax or regenerate with "prodweld invariants:infer --write".'
        });
      } else {
        const validated = validateInvariantsFile(parsedInv);
        if (!validated.ok) {
          hasBlockingInvariantViolation = true;
          finalFindings.push({
            id: 'invariant-contract-schema-invalid',
            auditorId: 'invariants-v1',
            bugClass: 'invariant-contract-invalid',
            severity: 'P0',
            title: 'Invalid prodweld.invariants.json schema',
            detail: validated.errors.join('; '),
            evidence: 'prodweld.invariants.json',
            filePath: 'prodweld.invariants.json',
            recommendation: 'Repair schema errors in prodweld.invariants.json or regenerate via "prodweld invariants:infer --write".'
          });
        } else {
          const evalRes = evaluateInvariants({
            invariantsFile: validated.value,
            appContext,
            compoundChains,
            findings: finalFindings,
            options: {
              strictCve: Boolean(options.strictCve),
              suppressedFindings
            }
          });
          if (evalRes.blockingViolations.length > 0) {
            hasBlockingInvariantViolation = true;
            evalRes.blockingViolations.forEach((v, idx) => {
              finalFindings.push({
                id: `invariant-${v.invariantId}-${idx}`,
                auditorId: 'invariants-v1',
                bugClass: `invariant-${v.ruleKind}`,
                severity: v.severity,
                title: `Architecture invariant violated (${v.invariantId}): ${v.message}`,
                detail: v.message,
                evidence: `${v.ruleKind} target=${v.target} enforcement=${v.enforcement}`,
                ...(v.filePath ? { filePath: v.filePath } : {}),
                ...(v.line ? { line: v.line } : {}),
                recommendation: `Satisfy invariant "${v.invariantId}" (${v.ruleKind}) for "${v.target}" or add a time-boxed exact-target exception in prodweld.invariants.json.`
              });
            });
          }
        }
      }
    }
  }

  const zeroUnverifiedCategorySubscores = (targetSummary: AuditReportSummary): void => {
    if (!targetSummary.categorySubscores) return;
    const sub = targetSummary.categorySubscores;
    targetSummary.categorySubscores = {
      security: { ...sub.security, score: 0, grade: 'F', unverified: true },
      packagesReliability: { ...sub.packagesReliability, score: 0, grade: 'F', unverified: true },
      accessibilityMobile: { ...sub.accessibilityMobile, score: 0, grade: 'F', unverified: true },
      launchPerf: { ...sub.launchPerf, score: 0, grade: 'F', unverified: true }
    };
  };

  const summary = computeScoreSummary(activeResults, finalFindings, compoundChains, {
    strictCve: options.strictCve
  });
  if (reportWafBlocked?.blocked && summary.totalChecksEvaluated === 0 && !options.repoPath) {
    summary.status = 'FAIL';
    summary.score = 0;
    summary.grade = 'F';
    summary.unverifiedSurface = true;
    zeroUnverifiedCategorySubscores(summary);
  }
  if (hasBlockingInvariantViolation) {
    summary.status = 'FAIL';
  }
  if (suppressedFindings && suppressedFindings.length > 0) {
    summary.suppressedCount = suppressedFindings.length;
  }
  if (overturnedFindings && overturnedFindings.length > 0) {
    summary.overturnedCount = overturnedFindings.length;
  }

  // Keystone Chain-Breaker ranking (reusing single-pass SecurityGraphV4Result with symbolProofs intact)
  const graphResult =
    securityGraph ?? (arcV2 ? buildAndTraverseSecurityGraphV4(arcV2, finalFindings) : undefined);
  const keystoneTelemetry = arcV2
    ? rankKeystoneFixesWithTelemetry(finalFindings, compoundChains, 5, {
        appContext: arcV2,
        graph: graphResult
      })
    : rankKeystoneFixesWithTelemetry(finalFindings, compoundChains, 5);
  const keystoneFixes = keystoneTelemetry.keystones;
  if (keystoneFixes.length > 0) {
    summary.keystoneFixCount = keystoneFixes.length;
  }

  // 4-tier Product Scope Coverage classification (computed strictly on FULL unfiltered repo files[])
  const scopeCoverage = classifyScopeCoverage({
    hasRepoPath: Boolean(options.repoPath),
    hasUrl: Boolean(options.url),
    hasStaticDir: Boolean(options.staticDir),
    liveSurfaceAudited: activeResults.some(
      (r) => r.scope === 'url' && (r.status === 'PASS' || r.status === 'FAIL')
    ),
    repoFilePaths: scannedFilesList.map((f) => f.relPath)
  });
  summary.scopeCoverageTier = scopeCoverage.tier;

  // Unindicted Coverage Sanity Gate (prevents 0-coverage rubber-stamped 100/100 passes)
  const unindictedWarning = evaluateUnindictedGate({
    findingsCount: finalFindings.length,
    hasRepoTarget: Boolean(options.repoPath),
    hasUrlTarget: Boolean(options.url || options.staticDir),
    scannedFiles: scannedFilesCount,
    routesProbed: routesProbedCount,
    totalChecksEvaluated: summary.totalChecksEvaluated,
    coverageGaps,
    scopeCoverage
  });
  const coverageWarnings = unindictedWarning ? [unindictedWarning] : undefined;
  const hasZeroCodeSurface =
    Boolean(options.repoPath) &&
    !options.url &&
    !options.staticDir &&
    scopeCoverage.inLaneAppFileCount === 0 &&
    scopeCoverage.universalSchemaIacFileCount === 0 &&
    scopeCoverage.outOfLaneAppFileCount === 0;
  if (unindictedWarning && unindictedWarning.code === 'UNVERIFIED_SURFACE') {
    summary.unverifiedSurface = true;
    if ((scannedFilesCount <= 0 || hasZeroCodeSurface) && routesProbedCount <= 0) {
      summary.status = 'FAIL';
      summary.score = 0;
      summary.grade = 'F';
      zeroUnverifiedCategorySubscores(summary);
    }
  }

  const bugClassCoverage = buildCoverageMatrix(activeResults);

  const label =
    options.label ??
    options.url ??
    (options.staticDir ? path.basename(options.staticDir) : undefined) ??
    (options.repoPath ? path.basename(path.resolve(options.repoPath)) : 'target');

  const appContextSummary = appContext ? summarizeAppContextV2(appContext) : undefined;
  if (appContextSummary) {
    if (agenticChains.length > 0) {
      appContextSummary.toxicAgenticChainCount = agenticChains.length;
    }
    if (graphResult) {
      appContextSummary.graphStats = {
        ...graphResult.stats,
        solverMode: keystoneTelemetry.solverMode
      };
    }
  }

  const diagnosticWarnings = evaluateSelfDiagnostics({
    findings: finalFindings,
    compoundChains,
    surfaceProfile
  });

  // Derive Edge/WAF + STRICT_SEMVER_RE Stack Fingerprint
  let manifestDeps: Record<string, string> | undefined;
  let lockfileExactVersions: Record<string, string> | undefined;
  if (scannedFilesList.length > 0) {
    const rootPkg = scannedFilesList.find((f) => f.relPath === 'package.json');
    if (rootPkg) {
      try {
        const parsed = JSON.parse(rootPkg.readText()) as {
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
        };
        manifestDeps = { ...(parsed.dependencies ?? {}), ...(parsed.devDependencies ?? {}) };
      } catch {
        // ignore invalid package.json
      }
    }
    const rootLock = scannedFilesList.find((f) => f.relPath === 'package-lock.json');
    if (rootLock) {
      try {
        const parsed = JSON.parse(rootLock.readText()) as {
          packages?: Record<string, { version?: string }>;
        };
        if (parsed.packages) {
          const exact: Record<string, string> = {};
          for (const [k, v] of Object.entries(parsed.packages)) {
            if (!k.startsWith('node_modules/') || !v?.version) continue;
            const pkgName = k.slice('node_modules/'.length);
            if (!pkgName.includes('node_modules/')) {
              exact[pkgName] = v.version;
            }
          }
          lockfileExactVersions = exact;
        }
      } catch {
        // ignore invalid lockfile
      }
    }
  }
  const edgeFingerprint: EdgeFingerprintReport | undefined =
    primaryMainHeaders || manifestDeps || primaryDomSurface
      ? buildEdgeAndStackFingerprint({
          headers: primaryMainHeaders,
          html: primaryDomSurface?.htmlHead,
          runtimeSignals: primaryDomSurface?.runtimeStackSignals as RuntimeStackSignal[] | undefined,
          manifestDeps,
          lockfileExactVersions
        })
      : undefined;

  return {
    schemaVersion: '1.0.0',
    brand: options.brand ?? 'ProdWeld',
    generatedAt: new Date().toISOString(),
    target: {
      label,
      ...(options.repoPath ? { repoPath: path.resolve(options.repoPath) } : {}),
      ...(effectiveLiveUrl && !options.staticDir ? { url: previewProvenance?.previewUrlSanitized ?? effectiveLiveUrl } : {}),
      ...(options.staticDir ? { staticDir: path.resolve(options.staticDir) } : {})
    },
    tier: options.tier,
    summary,
    bugClassCoverage,
    results: activeResults,
    findings: finalFindings,
    ...(overturnedFindings && overturnedFindings.length > 0 ? { overturnedFindings } : {}),
    ...(suppressedFindings && suppressedFindings.length > 0 ? { suppressedFindings } : {}),
    ...(adaptiveCalibration ? { adaptiveCalibration } : {}),
    ...(compoundChains.length > 0 ? { compoundChains } : {}),
    ...(featureImpacts.length > 0 ? { featureImpacts } : {}),
    ...(keystoneFixes.length > 0 ? { keystoneFixes } : {}),
    ...(appContextSummary ? { appContextSummary } : {}),
    ...(runtimeMitigation ? { runtimeMitigation } : {}),
    ...(coverageGaps && coverageGaps.length > 0 ? { coverageGaps } : {}),
    ...(coverageWarnings ? { coverageWarnings } : {}),
    ...(diagnosticWarnings.length > 0 ? { diagnosticWarnings } : {}),
    ...(primaryAiCrawlerMatrix ? { aiCrawlerMatrix: primaryAiCrawlerMatrix } : {}),
    ...(edgeFingerprint ? { edgeFingerprint } : {}),
    surfaceProfile,
    scopeCoverage,
    ...(previewProvenance ? { previewProvenance } : {}),
    ...(reportWafBlocked ? { wafBlocked: reportWafBlocked } : {}),
    telemetrySummary: {
      scannedFiles: scannedFilesCount,
      routesProbed: routesProbedCount,
      ...(domSnapshots.length > 0 ? { domSnapshots } : {})
    },
    ...(screenshots ? { screenshots } : {})
  };
}
