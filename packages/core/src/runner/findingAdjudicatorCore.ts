/**
 * Pure, zero-Node-dependency WeldArbiter Adjudicator Core.
 * Safe for Node CLI, browser bundles, and Cloudflare Workers (P7 allowlist).
 */
import type {
  AppContextGraph,
  AppContextRoute,
  AppContextRouteV2,
  ArcContextGraphV2,
  AuditFinding,
  AuditorResult,
  RepoFileEntry
} from '../types.js';
import { isAuthVerdictBlocking } from './authGuardSemantics.js';
import { hasGlobalAppUseMiddleware } from './middlewareChainExtractor.js';
import {
  canonicalizeRouteKey,
  fileKeysMatch,
  fileStemKey,
  isAbsoluteNormalizedPath,
  normalizeFileKey,
  normalizePosixPath
} from './posixPathUtils.js';

export interface AdjudicationInput {
  findings: readonly AuditFinding[];
  results: readonly AuditorResult[];
  files?: readonly RepoFileEntry[];
  repoRoot?: string;
  appContext?: AppContextGraph | ArcContextGraphV2;
}

export interface AdjudicationOutput {
  confirmedFindings: AuditFinding[];
  overturnedFindings: AuditFinding[];
  updatedResults: AuditorResult[];
}

const TEST_OR_FIXTURE_AUDITORS = new Set([
  'false-green',
  'test-env-isolation',
  'auditor-mutation-guard',
  'artifact-sync'
]);

export const COMMENT_EXEMPT_BUG_CLASSES = new Set([
  'ai-scaffold-leftover',
  'hardcoded-secret',
  'private-key-material',
  'env-secret-committed',
  'secret-exposure',
  'committed-env',
  'client-bundle-secret-leak',
  'git-history-secret',
  'client-service-role-key',
  'expired-or-invalid-suppression',
  'false-green-auditor-error'
]);

export const DEV_GUARD_BUG_CLASSES = new Set([
  'graphql-introspection-enabled-prod',
  'graphql-introspection-or-depth-unbounded',
  'graphql-batching-or-csrf-unprotected',
  'session-cookie-unsafe-options',
  'insecure-cookie-flags',
  'python-cors-wildcard-or-debug',
  'debug-mode-enabled',
  'cookie-missing-secure'
]);

export const GLOBAL_HELMET_BUG_CLASSES = new Set([
  'missing-security-headers',
  'missing-hsts',
  'missing-csp',
  'missing-x-content-type-options',
  'missing-x-frame-options'
]);

export const GLOBAL_RATELIMIT_BUG_CLASSES = new Set([
  'missing-rate-limit',
  'api-missing-rate-limit',
  'missing-api-rate-limit'
]);

export const GLOBAL_EDGE_CSP_BUG_CLASSES = new Set(['missing-csp', 'missing-csp-header']);
export const GLOBAL_EDGE_HSTS_BUG_CLASSES = new Set(['missing-hsts', 'missing-hsts-header']);
export const ROUTE_MISSING_AUTH_BUG_CLASSES = new Set([
  'api-missing-auth',
  'unauthenticated-api-route',
  'missing-auth-guard',
  'graphql-resolver-missing-auth-guard',
  'nextjs-unprotected-server-action',
  'unprotected-trpc-or-cron-endpoint'
]);

const TEST_PATH_RE =
  /(?:^|\/)(?:__tests__|__mocks__|e2e|tests?|\.storybook|stories|seeds?|examples?|demos?|playground|benchmarks?|mocks?)\/|\.(?:test|spec|stor(?:y|ies))\.[a-z0-9]+$|(?:^|\/)(?:prisma\/seed\.|supabase\/seed\.sql)/i;
const GENERATED_OR_VENDOR_PATH_RE =
  /\.(?:generated|min|bundle)\.[a-z0-9]+$|\.d\.ts$|(?:^|\/)(?:__generated__|vendor|third_party)\//i;
const FIXTURE_PATH_RE = /(?:^|\/)fixtures?\//i;
const DEV_GUARD_RE =
  /NODE_ENV\s*(?:!==|!=)\s*['"]production['"]|NODE_ENV\s*(?:===|==)\s*['"]development['"]|\b__DEV__\b|\bisDev\b/i;

function isScanningFixtureRoot(repoRoot?: string): boolean {
  if (!repoRoot) return false;
  const normalized = normalizePosixPath(repoRoot).toLowerCase();
  return /\/fixtures?(?:\/|$)/.test(normalized);
}

function isPureCommentLine(line: string | undefined): boolean {
  if (!line) return false;
  const trimmed = line.trim();
  if (!trimmed) return false;
  return (
    trimmed.startsWith('//') ||
    trimmed.startsWith('/*') ||
    trimmed.startsWith('*') ||
    trimmed.startsWith('<!--')
  );
}

function hasNearbyDevGuard(lines: readonly string[], lineNumber: number): boolean {
  const targetIdx = lineNumber - 1;
  const targetLine = lines[targetIdx] ?? '';
  if (DEV_GUARD_RE.test(targetLine)) return true;

  let braceBalance = 0;
  const start = Math.max(0, targetIdx - 12);
  for (let i = targetIdx - 1; i >= start; i--) {
    const line = lines[i] ?? '';
    const trimmed = line.trim();
    if (!trimmed) continue;
    for (let j = trimmed.length - 1; j >= 0; j--) {
      if (trimmed[j] === '}') braceBalance++;
      else if (trimmed[j] === '{') braceBalance--;
    }
    if (braceBalance < 0 && /\bif\s*\(/.test(trimmed) && DEV_GUARD_RE.test(trimmed)) {
      return true;
    }
    if (/\bif\s*\(/.test(trimmed) && !trimmed.includes('}') && DEV_GUARD_RE.test(trimmed)) {
      if (i === targetIdx - 1) return true;
    }
  }
  return false;
}

function detectGlobalMiddleware(files: readonly RepoFileEntry[]): {
  hasGlobalHelmet: boolean;
  hasGlobalRateLimit: boolean;
} {
  let hasGlobalHelmet = false;
  let hasGlobalRateLimit = false;
  for (const file of files) {
    const rel = normalizePosixPath(file.relPath);
    if (TEST_PATH_RE.test(rel) || GENERATED_OR_VENDOR_PATH_RE.test(rel) || /\.auditor\.ts$/i.test(rel)) {
      continue;
    }
    if (/(?:^|\/)_headers$/i.test(rel)) {
      const text = file.readText();
      if (/Content-Security-Policy|X-Content-Type-Options|X-Frame-Options/i.test(text)) {
        hasGlobalHelmet = true;
      }
      continue;
    }
    if (!/\.(?:ts|tsx|js|jsx|mjs|cjs)$/i.test(rel)) continue;
    const text = file.readText();
    if (!text) continue;
    if (
      hasGlobalAppUseMiddleware(text, 'helmet') ||
      (/(?:^|\/)next\.config\.[cm]?[jt]s$/i.test(rel) && /\basync\s+headers\s*\(/.test(text))
    ) {
      hasGlobalHelmet = true;
    }
    if (
      hasGlobalAppUseMiddleware(text, 'rateLimit') ||
      /@upstash\/ratelimit/.test(text) ||
      /\benv\.RATE_LIMITER\b/.test(text)
    ) {
      hasGlobalRateLimit = true;
    }
    if (hasGlobalHelmet && hasGlobalRateLimit) break;
  }
  return { hasGlobalHelmet, hasGlobalRateLimit };
}

function isRouteV2(route: AppContextRoute): route is AppContextRouteV2 {
  return 'authGuardValid' in route || 'authVerdict' in route;
}

function isRouteGuardValid(
  route: AppContextRoute,
  stubKeys: ReadonlySet<string>
): boolean {
  const baseValid = isRouteV2(route)
    ? (route.authGuardValid ?? route.hasAuthGuard)
    : route.hasAuthGuard;
  if (!baseValid) return false;

  if (isRouteV2(route) && route.authVerdict && !isAuthVerdictBlocking(route.authVerdict)) {
    return false;
  }

  const inheritedCount = isRouteV2(route) ? (route.inheritedMiddlewareIds?.length ?? 0) : 0;
  if (route.authGuardNames.length === 0 && inheritedCount === 0) {
    return false;
  }

  if (inheritedCount === 0 && route.authGuardNames.length > 0 && stubKeys.size > 0) {
    const normRouteFile = normalizePosixPath(route.filePath).toLowerCase();
    const hasNonStubGuard = route.authGuardNames.some(
      (g) => !stubKeys.has(`${normRouteFile}::${g}`)
    );
    if (!hasNonStubGuard) return false;
  }

  return true;
}

interface RouteIndex {
  byNorm: Map<string, AppContextRoute | AppContextRoute[]>;
  getByStem: () => Map<string, AppContextRoute[]>;
  getByBasename: () => Map<string, AppContextRoute[]>;
  absRoutes: AppContextRoute[];
}

function basenameOf(normLower: string): string {
  const idx = normLower.lastIndexOf('/');
  return idx >= 0 ? normLower.slice(idx + 1) : normLower;
}

function buildRouteIndex(routes: readonly AppContextRoute[]): RouteIndex {
  const byNorm = new Map<string, AppContextRoute | AppContextRoute[]>();
  let byStem: Map<string, AppContextRoute[]> | null = null;
  let byBasename: Map<string, AppContextRoute[]> | null = null;
  const absRoutes: AppContextRoute[] = [];

  for (const r of routes) {
    const norm = normalizeFileKey(r.filePath);
    if (!norm) continue;

    const existing = byNorm.get(norm);
    if (!existing) {
      byNorm.set(norm, r);
    } else if (Array.isArray(existing)) {
      existing.push(r);
    } else {
      byNorm.set(norm, [existing, r]);
    }

    if (isAbsoluteNormalizedPath(norm)) {
      absRoutes.push(r);
    }
  }

  const getByStem = (): Map<string, AppContextRoute[]> => {
    if (byStem) return byStem;
    byStem = new Map<string, AppContextRoute[]>();
    for (const [norm, val] of byNorm.entries()) {
      const stem = fileStemKey(norm);
      let stemList = byStem.get(stem);
      if (!stemList) {
        stemList = [];
        byStem.set(stem, stemList);
      }
      if (Array.isArray(val)) {
        stemList.push(...val);
      } else {
        stemList.push(val);
      }
    }
    return byStem;
  };

  const getByBasename = (): Map<string, AppContextRoute[]> => {
    if (byBasename) return byBasename;
    byBasename = new Map<string, AppContextRoute[]>();
    for (const [stem, list] of getByStem().entries()) {
      const base = basenameOf(stem);
      let baseList = byBasename.get(base);
      if (!baseList) {
        baseList = [];
        byBasename.set(base, baseList);
      }
      baseList.push(...list);
    }
    return byBasename;
  };

  return { byNorm, getByStem, getByBasename, absRoutes };
}

function matchRouteForFinding(
  finding: AuditFinding,
  normLower: string,
  routeIndex: RouteIndex
): AppContextRoute | undefined {
  const direct = routeIndex.byNorm.get(normLower);
  if (direct && !Array.isArray(direct)) {
    return direct;
  }
  let fileRoutes = Array.isArray(direct) ? direct : undefined;
  if (!fileRoutes) {
    const stem = fileStemKey(normLower);
    fileRoutes = routeIndex.getByStem().get(stem);
    if (!fileRoutes && (isAbsoluteNormalizedPath(normLower) || routeIndex.absRoutes.length > 0)) {
      const candidates = routeIndex.getByBasename().get(basenameOf(stem));
      if (candidates) {
        fileRoutes = candidates.filter((r) => fileKeysMatch(normLower, r.filePath));
      }
    }
  }

  if (!fileRoutes || fileRoutes.length === 0) return undefined;

  if (fileRoutes.length === 1) {
    return fileRoutes[0];
  }

  if (typeof finding.line === 'number' && finding.line > 0) {
    const exactRange = fileRoutes.find((r) => {
      if (!isRouteV2(r)) return false;
      return (
        typeof r.startLine === 'number' &&
        typeof r.endLine === 'number' &&
        finding.line! >= r.startLine &&
        finding.line! <= r.endLine
      );
    });
    if (exactRange) return exactRange;

    let bestPreceding: AppContextRoute | undefined;
    for (const r of fileRoutes) {
      if (r.line <= finding.line && (!bestPreceding || r.line > bestPreceding.line)) {
        bestPreceding = r;
      }
    }
    if (bestPreceding) return bestPreceding;
  }

  const haystack = `${finding.title} ${finding.evidence}`;
  let uniquePathMatch: AppContextRoute | undefined;
  let matchCount = 0;
  for (const r of fileRoutes) {
    if (r.path && haystack.includes(r.path)) {
      uniquePathMatch = r;
      matchCount++;
      if (matchCount > 1) break;
    }
  }
  if (matchCount === 1) {
    return uniquePathMatch;
  }

  return undefined;
}

/**
 * Pure WeldArbiter core adjudicator.
 * Pre-indexes files, lines, and routes ONCE (`O(1)` per finding) to stay well within
 * the combined Phase B `< 10ms` budget even on 2,000+ file repositories.
 */
export function adjudicateReportFindings(input: AdjudicationInput): AdjudicationOutput {
  const files = input.files ?? [];
  const fileMap = new Map<string, RepoFileEntry>();
  const rawFileMap = new Map<string, RepoFileEntry>();
  const neededRawPaths = new Set<string>();
  for (const finding of input.findings) {
    if (finding.filePath) neededRawPaths.add(finding.filePath);
  }
  if (neededRawPaths.size > 0) {
    for (const f of files) {
      if (neededRawPaths.has(f.relPath)) {
        rawFileMap.set(f.relPath, f);
      }
    }
  }
  const getFileEntry = (normPath: string, rawPath?: string): RepoFileEntry | undefined => {
    if (rawPath) {
      const direct = rawFileMap.get(rawPath);
      if (direct) return direct;
    }
    if (fileMap.size === 0 && files.length > 0) {
      for (const f of files) {
        fileMap.set(normalizePosixPath(f.relPath), f);
      }
    }
    return fileMap.get(normPath);
  };

  const fileLinesCache = new Map<string, string[]>();
  const getFileLines = (normPath: string, entry: RepoFileEntry): string[] => {
    let cached = fileLinesCache.get(normPath);
    if (!cached) {
      cached = entry.readText().split(/\r?\n/);
      fileLinesCache.set(normPath, cached);
    }
    return cached;
  };

  const scanningFixtureRoot = isScanningFixtureRoot(input.repoRoot);
  const globalMiddleware = input.appContext
    ? {
        hasGlobalHelmet: input.appContext.globalSecurity.hasGlobalHelmet,
        hasGlobalRateLimit: input.appContext.globalSecurity.hasGlobalRateLimit
      }
    : files.length > 0
      ? detectGlobalMiddleware(files)
      : { hasGlobalHelmet: false, hasGlobalRateLimit: false };

  const unguardedSiblingKeys = new Set<string>();
  const unguardedSiblingStems = new Set<string>();
  const unguardedSiblingByBasename = new Map<string, string[]>();
  let hasAbsUnguardedSibling = false;
  for (const r of input.appContext?.unguardedSiblingRoutes ?? []) {
    const normR = normalizePosixPath(r.filePath);
    const normLower = normR.toLowerCase();
    const stemR = fileStemKey(normLower);
    unguardedSiblingStems.add(stemR);
    unguardedSiblingKeys.add(canonicalizeRouteKey(normR, r.method, r.path));
    const baseR = basenameOf(stemR);
    let list = unguardedSiblingByBasename.get(baseR);
    if (!list) {
      list = [];
      unguardedSiblingByBasename.set(baseR, list);
    }
    list.push(normLower);
    if (isAbsoluteNormalizedPath(normLower)) {
      hasAbsUnguardedSibling = true;
    }
  }

  const edgeConfigFileSet = new Set<string>();
  for (const p of input.appContext?.globalSecurity.configFiles ?? []) {
    edgeConfigFileSet.add(normalizePosixPath(p));
  }

  const stubKeys = new Set<string>();
  const v2Stubs = (input.appContext as Partial<ArcContextGraphV2> | undefined)?.securityTheaterStubs ?? [];
  for (const s of v2Stubs) {
    stubKeys.add(`${normalizePosixPath(s.filePath).toLowerCase()}::${s.fnName}`);
  }

  const routeIndex = buildRouteIndex(input.appContext?.routes ?? []);
  const confirmedFindings: AuditFinding[] = [];
  const overturnedFindings: AuditFinding[] = [];
  const overturnedIds = new Set<string>();

  const getLineAt = (text: string, line1Based: number): string | undefined => {
    let start = 0;
    for (let cur = 1; cur < line1Based; cur++) {
      const nl = text.indexOf('\n', start);
      if (nl < 0) return undefined;
      start = nl + 1;
    }
    const end = text.indexOf('\n', start);
    const slice = end < 0 ? text.slice(start) : text.slice(start, end);
    return slice.endsWith('\r') ? slice.slice(0, -1) : slice;
  };

  for (const finding of input.findings) {
    const rawPath = finding.filePath;
    const normPath = rawPath ? normalizePosixPath(rawPath) : undefined;
    const normLower = normPath ? normPath.toLowerCase() : undefined;
    const fileEntry = normPath ? getFileEntry(normPath, rawPath) : undefined;
    let rebuttal: string | undefined;

    // Rule 1: Pure comment line for code-pattern findings (zero split-array allocation)
    if (
      !rebuttal &&
      fileEntry &&
      normPath &&
      typeof finding.line === 'number' &&
      finding.line >= 1 &&
      !COMMENT_EXEMPT_BUG_CLASSES.has(finding.bugClass)
    ) {
      const targetLine = getLineAt(fileEntry.readText(), finding.line);
      if (isPureCommentLine(targetLine)) {
        rebuttal = `Line ${finding.line} in ${normPath} is a pure comment rather than executable code.`;
      }
    }

    // Rule 2: Test, Storybook, seed, example, generated/vendored, or fixture isolation
    if (
      !rebuttal &&
      normPath &&
      !TEST_OR_FIXTURE_AUDITORS.has(finding.auditorId) &&
      finding.bugClass !== 'false-green-auditor-error'
    ) {
      if (TEST_PATH_RE.test(normPath)) {
        rebuttal = `Finding resides in non-production test/story/seed/example file "${normPath}" rather than production runtime code.`;
      } else if (GENERATED_OR_VENDOR_PATH_RE.test(normPath)) {
        rebuttal = `Finding resides in generated/vendored/minified artifact "${normPath}".`;
      } else if (!scanningFixtureRoot && FIXTURE_PATH_RE.test(normPath)) {
        rebuttal = `Finding resides inside fixture directory "${normPath}" outside production target.`;
      }
    }

    // Rule 3: Explicit dev-only guard wrapping the finding line
    if (
      !rebuttal &&
      fileEntry &&
      normPath &&
      typeof finding.line === 'number' &&
      DEV_GUARD_BUG_CLASSES.has(finding.bugClass)
    ) {
      const lines = getFileLines(normPath, fileEntry);
      if (hasNearbyDevGuard(lines, finding.line)) {
        rebuttal = `Finding is guarded by an explicit development-only check (NODE_ENV !== 'production') near line ${finding.line}.`;
      }
    }

    // Rule 4: Enclosing global middleware or edge header config mitigation
    if (!rebuttal && GLOBAL_HELMET_BUG_CLASSES.has(finding.bugClass) && globalMiddleware.hasGlobalHelmet) {
      rebuttal = 'Repository mounts global helmet() middleware covering application responses.';
    }
    if (!rebuttal && GLOBAL_RATELIMIT_BUG_CLASSES.has(finding.bugClass) && globalMiddleware.hasGlobalRateLimit) {
      rebuttal = 'Repository mounts global rate-limiting middleware (app.use(...rateLimit)).';
    }
    if (
      !rebuttal &&
      input.appContext?.globalSecurity.hasEdgeCsp &&
      GLOBAL_EDGE_CSP_BUG_CLASSES.has(finding.bugClass) &&
      (!normPath || !edgeConfigFileSet.has(normPath))
    ) {
      rebuttal = 'ArcContext confirmed a global Content-Security-Policy configuration covering application responses.';
    }
    if (
      !rebuttal &&
      input.appContext?.globalSecurity.hasEdgeHsts &&
      GLOBAL_EDGE_HSTS_BUG_CLASSES.has(finding.bugClass) &&
      (!normPath || !edgeConfigFileSet.has(normPath))
    ) {
      rebuttal = 'ArcContext confirmed a global Strict-Transport-Security configuration covering application responses.';
    }

    // Rule 5: Per-route auth guard verification (O(1) lookup, never collapses multi-route files)
    const matchedRoute =
      normLower && (ROUTE_MISSING_AUTH_BUG_CLASSES.has(finding.bugClass) || unguardedSiblingKeys.size > 0)
        ? matchRouteForFinding(finding, normLower, routeIndex)
        : undefined;
    if (
      !rebuttal &&
      normPath &&
      ROUTE_MISSING_AUTH_BUG_CLASSES.has(finding.bugClass) &&
      matchedRoute &&
      isRouteGuardValid(matchedRoute, stubKeys)
    ) {
      const guardLabels =
        matchedRoute.authGuardNames.length > 0
          ? matchedRoute.authGuardNames.join(', ')
          : isRouteV2(matchedRoute)
            ? matchedRoute.inheritedMiddlewareIds.join(', ')
            : 'verified-guard';
      rebuttal = `ArcContext confirmed route ${matchedRoute.method} ${matchedRoute.path} in "${normPath}" invokes verified blocking auth guard (${guardLabels}).`;
    }

    if (rebuttal) {
      overturnedIds.add(finding.id);
      overturnedFindings.push({
        ...finding,
        adjudication: 'OVERTURNED',
        adjudicationReason: rebuttal
      });
    } else {
      const proofParts = [
        `auditor=${finding.auditorId}`,
        `rule=${finding.bugClass}`,
        normPath
          ? `file=${normPath}${finding.line ? `:${finding.line}` : ''}`
          : finding.url
            ? `url=${finding.url}`
            : 'surface=runtime'
      ];
      const matchedKey = matchedRoute
        ? canonicalizeRouteKey(matchedRoute.filePath, matchedRoute.method, matchedRoute.path)
        : undefined;
      let isUnguardedSibling = matchedKey ? unguardedSiblingKeys.has(matchedKey) : false;
      if (!isUnguardedSibling && normLower) {
        const stem = fileStemKey(normLower);
        if (unguardedSiblingStems.has(stem)) {
          isUnguardedSibling = true;
        } else if (isAbsoluteNormalizedPath(normLower) || hasAbsUnguardedSibling) {
          const candidates = unguardedSiblingByBasename.get(basenameOf(stem));
          if (candidates?.some((u) => fileKeysMatch(normLower, u))) {
            isUnguardedSibling = true;
          }
        }
      }
      const siblingNote = isUnguardedSibling
        ? ' ArcContext flags this as an unguarded sibling route omitting the repo’s established auth guard.'
        : '';
      confirmedFindings.push({
        ...finding,
        adjudication: 'CONFIRMED',
        adjudicationProof: `Verified sink (${proofParts.join(', ')}) with no overturning mitigation found.${siblingNote}`
      });
    }
  }

  const updatedResults: AuditorResult[] = input.results.map((r) => {
    let anyOverturned = false;
    const active = r.findings
      .filter((f) => {
        if (overturnedIds.has(f.id)) {
          anyOverturned = true;
          return false;
        }
        return true;
      })
      .map((f) => ({
        ...f,
        adjudication: 'CONFIRMED' as const
      }));
    if (!anyOverturned) {
      return { ...r, findings: active };
    }
    const stillHasBlocking = active.some((f) => f.severity === 'P0' || f.severity === 'P1');
    const nextStatus =
      r.status === 'FAIL' && !stillHasBlocking && r.checksEvaluated > 0 ? 'PASS' : r.status;
    return {
      ...r,
      status: nextStatus,
      findings: active
    };
  });

  return { confirmedFindings, overturnedFindings, updatedResults };
}
