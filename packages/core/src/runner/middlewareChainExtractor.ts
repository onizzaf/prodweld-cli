/**
 * Pure, zero-Node-dependency Middleware Chain & Matcher Bypass Extractor.
 * Supports Next.js (middleware.ts / proxy.ts), Cloudflare Pages (_middleware.ts),
 * Express, Hono (.route(), createMiddleware()), Fastify, FastAPI (APIRouter Depends),
 * SvelteKit (hooks.server.ts), and Astro.
 *
 * CRITICAL SECURITY INVARIANT: Uses a linear-time literal/glob/prefix matcher parser ONLY.
 * NEVER compiles `new RegExp(repoMatcher)` on untrusted repository strings (ReDoS-proof).
 * Safe for Node CLI, browser bundles, and Cloudflare Workers (P7 allowlist).
 */
import {
  extractDelimitedWindow,
  findLineNumber,
  getStrippedCode,
  splitTopLevelArgs
} from '../auditors/repo/lexingHelpers.js';
import type {
  AppContextRouteV2,
  AuthGuardVerdict,
  MatcherBypassFindingHint,
  MatcherParseStatus,
  MiddlewareFramework,
  MiddlewareMountSpec,
  RepoFileEntry,
  SymbolBindingEdge
} from '../types.js';
import {
  evaluateBlockAuthVerdict,
  isAuthVerdictBlocking
} from './authGuardSemantics.js';
import { normalizePosixPath } from './posixPathUtils.js';

const CODE_OR_PY_EXT_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs|py)$/i;
const TEST_OR_AUDITOR_RE =
  /(?:^|\/)(?:__tests__|__mocks__|e2e|tests?|fixtures?)\/|\.(?:test|spec|auditor)\.[a-z0-9]+$/i;

const AUTH_MIDDLEWARE_HINT_RE =
  /\b(?:requireAuth|requireAccessAuth|requireSession|requireAdmin|requireUser|authenticateRequest|withAuth|ensureAuth|ensureAuthenticated|checkAuth|clerkMiddleware|bearerAuth|basicAuth|authMiddleware|verifyJwt|verifyIdToken|getSession|getUser|getClaims|createMiddleware|defineMiddleware|Depends)\b/;

const TELEMETRY_OR_UTILITY_MW_RE =
  /\b(?:helmet|cors|compression|morgan|pino|winston|bodyParser|json|urlencoded|cookieParser|metrics|telemetry|logger|rateLimit|limiter|serveStatic|static)\b/;

const PUBLIC_ROUTE_ALLOW_RE =
  /(?:^|\/)(?:health|healthz|ready|readyz|ping|status|metrics|login|logout|signin|signup|register|callback|oauth|(?:[a-z0-9_-]*[-_])?webhooks?|public|static|assets|docs|openapi|robots\.txt|sitemap\.xml|llms\.txt)(?:\/|$)/i;

export interface MiddlewareRouteBinding {
  inheritedMiddlewareIds: string[];
  bypassedMiddlewareIds: string[];
  bypassReason?: AppContextRouteV2['bypassReason'];
}

export interface MiddlewareExtractionResult {
  mounts: MiddlewareMountSpec[];
  routeBindings: Map<string, MiddlewareRouteBinding>;
  hints: MatcherBypassFindingHint[];
  unparseableMatchers: number;
}

interface ParsedMatcher {
  includePatterns: string[];
  excludePatterns: string[];
  status: MatcherParseStatus;
}

function isNestedQuantifierOrComplexRegex(pattern: string): boolean {
  // Linear scan for ReDoS-shaped constructs like (a+)+, (.*)*, backreferences \1, lookbehind
  if (pattern.length > 260) return true;
  if (/\\[1-9]/.test(pattern)) return true;
  if (/\(\?<=|\(\?<!/.test(pattern)) return true;
  let parenDepth = 0;
  let hasQuantifierInside = false;
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!;
    if (ch === '\\') {
      i++;
      continue;
    }
    if (ch === '(') {
      parenDepth++;
      hasQuantifierInside = false;
    } else if (ch === ')') {
      const next = pattern[i + 1];
      if (hasQuantifierInside && (next === '+' || next === '*' || next === '{')) {
        return true;
      }
      parenDepth = Math.max(0, parenDepth - 1);
    } else if (parenDepth > 0 && (ch === '+' || ch === '*')) {
      // Allow top-level negative lookahead `((?!a|b).*)`
      const sliceStart = Math.max(0, i - 3);
      if (!pattern.slice(sliceStart, i + 1).includes('(?!')) {
        hasQuantifierInside = true;
      }
    }
  }
  return false;
}

/**
 * Linear-time Next.js / glob matcher parser (never constructs `new RegExp(repoMatcher)`).
 */
export function parseMatcherPatternsLinear(rawMatchers: readonly string[]): ParsedMatcher {
  const includePatterns: string[] = [];
  const excludePatterns: string[] = [];
  let status: MatcherParseStatus = 'PARSED_EXACT';

  for (const raw of rawMatchers) {
    const pat = raw.trim();
    if (!pat) continue;

    if (isNestedQuantifierOrComplexRegex(pat)) {
      status = 'UNPARSEABLE_UNKNOWN';
      continue;
    }

    // Standard Next.js negative lookahead pattern: `/((?!api|_next/static|_next/image|favicon.ico).*)`
    const negLookaheadMatch = /^\/?\(\(\?!([A-Za-z0-9_./|-]+)\)\.\*\)$/.exec(pat);
    if (negLookaheadMatch?.[1]) {
      includePatterns.push('/*');
      for (const seg of negLookaheadMatch[1].split('|')) {
        const cleaned = seg.trim().replace(/^\/+/, '');
        if (cleaned) excludePatterns.push(cleaned);
      }
      if (status !== 'UNPARSEABLE_UNKNOWN') status = 'PARSED_PREFIX';
      continue;
    }

    // Lookahead embedded after prefix: `/api/((?!health|public).*)`
    const prefixNegMatch = /^(\/[A-Za-z0-9_/-]+)\/\(\(\?!([A-Za-z0-9_./|-]+)\)\.\*\)$/.exec(pat);
    if (prefixNegMatch?.[1] && prefixNegMatch[2]) {
      includePatterns.push(`${prefixNegMatch[1]}/*`);
      for (const seg of prefixNegMatch[2].split('|')) {
        const cleaned = seg.trim().replace(/^\/+/, '');
        if (cleaned) excludePatterns.push(`${prefixNegMatch[1].replace(/^\/+/, '')}/${cleaned}`);
      }
      if (status !== 'UNPARSEABLE_UNKNOWN') status = 'PARSED_PREFIX';
      continue;
    }

    // Contains unsupported regex syntax? Reject safely as UNPARSEABLE_UNKNOWN
    if (/[()[\]{}+?\\^$]/.test(pat.replace(/:[A-Za-z0-9_]+\*/g, '').replace(/:[A-Za-z0-9_]+/g, ''))) {
      status = 'UNPARSEABLE_UNKNOWN';
      continue;
    }

    includePatterns.push(pat.startsWith('/') ? pat : `/${pat}`);
    if (pat.includes('*') || pat.includes(':')) {
      if (status === 'PARSED_EXACT') status = 'PARSED_PREFIX';
    }
  }

  return {
    includePatterns: [...new Set(includePatterns)],
    excludePatterns: [...new Set(excludePatterns)],
    status
  };
}

function matchSinglePatternLinear(
  pattern: string,
  routePath: string
): { matched: boolean; missingWildcard: boolean } {
  const normRoute = (routePath.startsWith('/') ? routePath : `/${routePath}`).replace(/\/+$/, '') || '/';
  const normPat = (pattern.startsWith('/') ? pattern : `/${pattern}`).replace(/\/+$/, '') || '/';

  if (normPat === '/' || normPat === '/*' || normPat === '/:path*' || normPat === '/(.*)' || normPat === '/**') {
    return { matched: true, missingWildcard: false };
  }

  // Wildcard prefix patterns: /api/:path*, /api/*, /api/**
  const wildcardSuffixes = ['/:path*', '/*', '/**', '/(.*)'];
  for (const suf of wildcardSuffixes) {
    if (normPat.endsWith(suf)) {
      const prefix = normPat.slice(0, -suf.length) || '/';
      if (prefix === '/') return { matched: true, missingWildcard: false };
      if (normRoute === prefix || normRoute.startsWith(`${prefix}/`)) {
        return { matched: true, missingWildcard: false };
      }
      return { matched: false, missingWildcard: false };
    }
  }

  // Segment-by-segment linear match
  const patSegs = normPat.split('/').filter(Boolean);
  const routeSegs = normRoute.split('/').filter(Boolean);

  if (patSegs.length === routeSegs.length) {
    let allMatch = true;
    for (let i = 0; i < patSegs.length; i++) {
      const ps = patSegs[i]!;
      const rs = routeSegs[i]!;
      if (ps.startsWith(':')) continue;
      if (ps !== rs) {
        allMatch = false;
        break;
      }
    }
    if (allMatch) return { matched: true, missingWildcard: false };
  }

  // Check if route is strictly nested beneath an exact non-wildcard pattern (e.g. matcher: '/api' vs '/api/users')
  if (
    !normPat.includes('*') &&
    !normPat.includes(':') &&
    normRoute.startsWith(`${normPat}/`)
  ) {
    return { matched: false, missingWildcard: true };
  }

  return { matched: false, missingWildcard: false };
}

function isExcludedByLinearPatterns(excludePatterns: readonly string[], routePath: string): boolean {
  const cleanRoute = routePath.replace(/^\/+/, '');
  for (const excl of excludePatterns) {
    const cleanExcl = excl.replace(/^\/+/, '').replace(/\*+$/, '').replace(/\/+$/, '');
    if (!cleanExcl) continue;
    if (cleanRoute === cleanExcl || cleanRoute.startsWith(`${cleanExcl}/`)) {
      return true;
    }
  }
  return false;
}

const MIDDLEWARE_GUARD_NAME_REGEXES: ReadonlyArray<readonly [string, RegExp]> = [
  'requireAuth',
  'requireAccessAuth',
  'requireSession',
  'requireAdmin',
  'requireUser',
  'getServerSession',
  'verifyJwt',
  'verifyIdToken',
  'authenticateRequest',
  'withAuth',
  'ensureAuthenticated',
  'ensureAuth',
  'checkAuth',
  'supabase.auth.getUser',
  'auth.api.getSession',
  'clerkMiddleware',
  'bearerAuth',
  'basicAuth',
  'createMiddleware',
  'defineMiddleware'
].map((name) => [name, new RegExp(`\\b${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`)] as const);

function extractGuardNames(text: string): string[] {
  const names = new Set<string>();
  for (const [name, re] of MIDDLEWARE_GUARD_NAME_REGEXES) {
    if (re.test(text)) names.add(name);
  }
  for (const m of text.matchAll(/\b((?:require|ensure|verify|assert|check)[A-Z][A-Za-z0-9_]*)\b/g)) {
    if (m[1] && !TELEMETRY_OR_UTILITY_MW_RE.test(m[1])) {
      names.add(m[1]);
    }
  }
  for (const m of text.matchAll(/\bDepends\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)/g)) {
    if (m[1]) names.add(m[1]);
  }
  return [...names].sort();
}

function extractNextConfigMatchers(stripped: string): string[] {
  const m = /\bexport\s+const\s+config\s*=\s*\{([\s\S]{0,1200}?)\}/.exec(stripped);
  if (!m?.[1]) return [];
  const block = m[1];
  const single = /\bmatcher\s*:\s*['"`]([^'"`]+)['"`]/.exec(block);
  if (single?.[1]) return [single[1]];
  const arr = /\bmatcher\s*:\s*\[([\s\S]{0,900}?)\]/.exec(block);
  if (arr?.[1]) {
    const out: string[] = [];
    for (const item of arr[1].matchAll(/['"`]([^'"`]+)['"`]/g)) {
      if (item[1]) out.push(item[1]);
    }
    return out;
  }
  return [];
}

function hasEarlyNextBeforeAuth(stripped: string, isNextJsMiddleware = false): boolean {
  const authMatch = AUTH_MIDDLEWARE_HINT_RE.exec(stripped);
  if (!authMatch) return false;
  if (isNextJsMiddleware) {
    // In Next.js middleware/proxy, `const res = NextResponse.next()` only constructs a response object
    // (canonical pattern for @supabase/ssr & @supabase/auth-helpers-nextjs cookie refresh before `return res`).
    // Only an unconditional `return NextResponse.next(...)` before auth is an early-exit bypass.
    const nextReturnRe = /\breturn\s+NextResponse\.next\s*\(/g;
    let nr: RegExpExecArray | null;
    while ((nr = nextReturnRe.exec(stripped)) !== null) {
      if (nr.index >= authMatch.index) break;
      const prefixWindow = stripped.slice(Math.max(0, nr.index - 140), nr.index);
      if (!/\bif\s*\([^)]*\)\s*(?:\{\s*)?$/.test(prefixWindow.trimEnd())) {
        return true;
      }
    }
    return false;
  }
  const nextCall = /\b(?:await\s+)?(?:context\.|ctx\.)?next\s*\(\s*\)/.exec(stripped);
  if (!nextCall) return false;
  return nextCall.index < authMatch.index;
}

const GLOBAL_APP_USE_PREFIXES = new Set([
  '/',
  '*',
  '/*',
  '/api',
  '/api/*',
  '/api/:path*'
]);

/**
 * Checks whether comment-stripped JS/TS code mounts a global (unscoped or root/API-wildcard)
 * `app.use(...)` middleware for `helmet`/`secureHeaders` or `rateLimit`/`limiter`.
 * Route-scoped mounts like `app.use('/public', rateLimit(...))` return `false`.
 */
export function hasGlobalAppUseMiddleware(
  stripped: string,
  kind: 'helmet' | 'rateLimit'
): boolean {
  const appUseRe = /\bapp\s*\.\s*use\s*\(/g;
  let m: RegExpExecArray | null;
  while ((m = appUseRe.exec(stripped)) !== null) {
    const openIdx = m.index + m[0].length - 1;
    const callWin = extractDelimitedWindow(stripped, openIdx, '(', ')', 420);
    const args = splitTopLevelArgs(callWin);
    if (args.length === 0) continue;

    const firstArg = args[0]!.trim();
    const strMatch = /^['"`]([^'"`]+)['"`]$/.exec(firstArg);
    if (strMatch?.[1]) {
      const prefix = strMatch[1].trim();
      if (!GLOBAL_APP_USE_PREFIXES.has(prefix)) {
        continue;
      }
    } else if (/^\[[\s\S]*\]$/.test(firstArg)) {
      const arrPrefixes = [...firstArg.matchAll(/['"`]([^'"`]+)['"`]/g)]
        .map((am) => am[1]?.trim() ?? '')
        .filter(Boolean);
      if (arrPrefixes.length > 0 && !arrPrefixes.some((p) => GLOBAL_APP_USE_PREFIXES.has(p))) {
        continue;
      }
    }

    if (kind === 'helmet' && /\b(?:helmet|secureHeaders)\s*\(/.test(callWin)) {
      return true;
    }
    if (kind === 'rateLimit' && /\b(?:rateLimit|limiter)\b/i.test(callWin)) {
      return true;
    }
  }

  if (kind === 'helmet') {
    // Non-app.use global helmet / secureHeaders patterns (e.g. Fastify plugin or Hono top-level without path)
    if (/@fastify\/helmet/.test(stripped)) return true;
    if (/\bsecureHeaders\s*\(/.test(stripped) && !/\.\s*use\s*\(\s*['"][^'"]+['"]\s*,\s*secureHeaders/.test(stripped)) {
      return true;
    }
  }
  return false;
}

/**
 * Extracts framework middleware mounts and computes linear-time matcher coverage
 * & bypass hints for every route in `routes`.
 */
export function extractMiddlewareAndBypasses(
  files: readonly RepoFileEntry[],
  routes: readonly AppContextRouteV2[],
  opts?: {
    stubKeys?: ReadonlySet<string>;
    symbolEdges?: readonly SymbolBindingEdge[];
    preclassifiedFiles?: ReadonlyArray<{ rel: string; text: string; stripped: string; isPy: boolean }>;
  }
): MiddlewareExtractionResult {
  const mounts: MiddlewareMountSpec[] = [];
  const routeBindings = new Map<string, MiddlewareRouteBinding>();
  const hints: MatcherBypassFindingHint[] = [];
  let unparseableMatchers = 0;

  // Map imported Hono/Express sub-app variables: e.g. `import adminApp from './admin'` -> sub-file
  const subAppMountPrefixes = new Map<string, { prefix: string; mountId: string; mountLine: number; parentFile: string }[]>();

  const makeMountId = (fw: MiddlewareFramework, filePath: string, line: number, idx: number): string =>
    `mw:${fw}:${filePath}:${line}:${idx}`;

  let counter = 0;

  const scanEntries: ReadonlyArray<{ rel: string; text: string; stripped: string; isPy: boolean }> =
    opts?.preclassifiedFiles ??
    (() => {
      const out: Array<{ rel: string; text: string; stripped: string; isPy: boolean }> = [];
      for (const file of files) {
        const rel = normalizePosixPath(file.relPath);
        if (TEST_OR_AUDITOR_RE.test(rel)) continue;
        if (!CODE_OR_PY_EXT_RE.test(rel)) continue;
        const text = file.readText();
        if (!text) continue;
        const isPy = /\.py$/i.test(rel);
        const stripped = isPy ? text : getStrippedCode(file);
        out.push({ rel, text, stripped, isPy });
      }
      return out;
    })();

  for (const { rel, text, stripped, isPy } of scanEntries) {

    // 1. Next.js middleware.ts / proxy.ts
    if (/(?:^|\/)(?:src\/)?(middleware|proxy)\.[jt]sx?$/i.test(rel)) {
      const isProxy = /(?:^|\/)(?:src\/)?proxy\.[jt]sx?$/i.test(rel);
      const isAstroMiddleware =
        /\bdefineMiddleware\s*\(/.test(stripped) || /\bonRequest\b/.test(stripped) && /\bastro\b/i.test(stripped);
      if (isAstroMiddleware) {
        const guards = extractGuardNames(stripped);
        const verdict: AuthGuardVerdict = guards.length > 0
          ? evaluateBlockAuthVerdict(stripped, rel, {
              matchedGuardNames: guards,
              stubKeys: opts?.stubKeys,
              symbolEdges: opts?.symbolEdges
            })
          : 'UNKNOWN_CUSTOM_GUARD';
        if (guards.length > 0 || AUTH_MIDDLEWARE_HINT_RE.test(stripped)) {
          mounts.push({
            id: makeMountId('astro', rel, 1, ++counter),
            framework: 'astro',
            filePath: rel,
            mountLine: 1,
            basePrefix: '/',
            includePatterns: ['/*'],
            excludePatterns: [],
            matcherStatus: 'PARSED_PREFIX',
            guardVerdict: verdict,
            guardNames: guards
          });
        }
      } else {
        const rawMatchers = extractNextConfigMatchers(stripped);
        const parsed = rawMatchers.length > 0
          ? parseMatcherPatternsLinear(rawMatchers)
          : { includePatterns: ['/*'], excludePatterns: [], status: 'PARSED_PREFIX' as MatcherParseStatus };
        if (parsed.status === 'UNPARSEABLE_UNKNOWN') unparseableMatchers += 1;
        const guards = extractGuardNames(stripped);
        const callsNextBeforeAuth = hasEarlyNextBeforeAuth(stripped, true);
        const verdict: AuthGuardVerdict = guards.length > 0
          ? evaluateBlockAuthVerdict(stripped, rel, {
              matchedGuardNames: guards,
              stubKeys: opts?.stubKeys,
              symbolEdges: opts?.symbolEdges
            })
          : 'UNKNOWN_CUSTOM_GUARD';

        if (guards.length > 0 || rawMatchers.length > 0 || /\bexport\s+(?:async\s+)?function\s+(?:middleware|proxy)\b/.test(stripped)) {
          mounts.push({
            id: makeMountId(isProxy ? 'nextjs-proxy' : 'nextjs-middleware', rel, 1, ++counter),
            framework: isProxy ? 'nextjs-proxy' : 'nextjs-middleware',
            filePath: rel,
            mountLine: 1,
            basePrefix: '/',
            includePatterns: parsed.includePatterns,
            excludePatterns: parsed.excludePatterns,
            matcherStatus: parsed.status,
            guardVerdict: verdict,
            guardNames: guards,
            ...(callsNextBeforeAuth ? { callsNextBeforeAuth: true } : {})
          });
        }
      }
    }

    // 2. Cloudflare Pages Functions _middleware.ts
    const cfMwMatch = /(?:^|\/)functions\/(?:(.+)\/)?_middleware\.[jt]sx?$/i.exec(rel);
    if (cfMwMatch) {
      const subDir = cfMwMatch[1] ? `/${cfMwMatch[1]}` : '/';
      const guards = extractGuardNames(stripped);
      const callsNextBeforeAuth = hasEarlyNextBeforeAuth(stripped);
      const verdict: AuthGuardVerdict = guards.length > 0
        ? evaluateBlockAuthVerdict(stripped, rel, {
            matchedGuardNames: guards,
            stubKeys: opts?.stubKeys,
            symbolEdges: opts?.symbolEdges
          })
        : 'UNKNOWN_CUSTOM_GUARD';
      if (guards.length > 0 || AUTH_MIDDLEWARE_HINT_RE.test(stripped)) {
        mounts.push({
          id: makeMountId('cloudflare-pages', rel, 1, ++counter),
          framework: 'cloudflare-pages',
          filePath: rel,
          mountLine: 1,
          basePrefix: subDir,
          includePatterns: [subDir === '/' ? '/*' : `${subDir}/*`],
          excludePatterns: [],
          matcherStatus: 'PARSED_PREFIX',
          guardVerdict: verdict,
          guardNames: guards,
          ...(callsNextBeforeAuth ? { callsNextBeforeAuth: true } : {})
        });
      }
    }

    // 3. SvelteKit hooks.server.ts
    if (/(?:^|\/)hooks\.server\.[jt]s$/i.test(rel)) {
      const guards = extractGuardNames(stripped);
      const verdict: AuthGuardVerdict = guards.length > 0
        ? evaluateBlockAuthVerdict(stripped, rel, {
            matchedGuardNames: guards,
            stubKeys: opts?.stubKeys,
            symbolEdges: opts?.symbolEdges
          })
        : 'UNKNOWN_CUSTOM_GUARD';
      if (guards.length > 0 || AUTH_MIDDLEWARE_HINT_RE.test(stripped)) {
        mounts.push({
          id: makeMountId('sveltekit', rel, 1, ++counter),
          framework: 'sveltekit',
          filePath: rel,
          mountLine: 1,
          basePrefix: '/',
          includePatterns: ['/*'],
          excludePatterns: [],
          matcherStatus: 'PARSED_PREFIX',
          guardVerdict: verdict,
          guardNames: guards
        });
      }
    }

    // 4. Express / Hono / Fastify imperative mounts
    if (!isPy) {
      const isHonoFile = /hono|createMiddleware/.test(stripped);
      const fw: MiddlewareFramework = isHonoFile
        ? 'hono'
        : /\bfastify\b/.test(stripped)
          ? 'fastify'
          : 'express';

      // `.use('/path', mw)` or `.use(mw)`
      const useRe = /\b(?:app|router|server|api|hono)\s*\.\s*use\s*\(/g;
      for (const um of stripped.matchAll(useRe)) {
        const openIdx = um.index! + um[0].length - 1;
        const callWin = extractDelimitedWindow(stripped, openIdx, '(', ')', 420);
        const line = findLineNumber(text, um.index!);
        const firstArgStr = /^\(\s*['"]([^'"]+)['"]\s*,/.exec(callWin)?.[1];

        // Ignore pure telemetry/rateLimit/cors middleware unless it's actually an auth guard
        const isAuthUse = AUTH_MIDDLEWARE_HINT_RE.test(callWin);
        if (!isAuthUse) continue;

        const guards = extractGuardNames(callWin);
        const cleanBase = firstArgStr
          ? firstArgStr.replace(/\*+$/, '').replace(/\/+$/, '') || '/'
          : '/';
        const includePat = cleanBase === '/' ? '/*' : `${cleanBase}/*`;

        const verdict = evaluateBlockAuthVerdict(callWin, rel, {
          matchedGuardNames: guards,
          stubKeys: opts?.stubKeys,
          symbolEdges: opts?.symbolEdges
        });

        mounts.push({
          id: makeMountId(fw, rel, line, ++counter),
          framework: fw,
          filePath: rel,
          mountLine: line,
          basePrefix: cleanBase,
          includePatterns: [includePat],
          excludePatterns: [],
          matcherStatus: 'PARSED_PREFIX',
          guardVerdict: verdict,
          guardNames: guards
        });
      }

      // Hono `app.route('/admin', adminApp)` sub-router inheritance
      const honoRouteRe = /\b(?:app|router|api)\s*\.\s*route\s*\(\s*['"]([^'"]+)['"]\s*,\s*([A-Za-z_$][\w$]*)\s*\)/g;
      for (const hm of stripped.matchAll(honoRouteRe)) {
        const subPrefix = hm[1]!;
        const subVar = hm[2]!;
        const line = findLineNumber(text, hm.index!);
        const targetEdge = opts?.symbolEdges?.find(
          (e) => normalizePosixPath(e.fromFile) === rel && e.localName === subVar && e.targetFile
        );
        const targetFile = targetEdge?.targetFile ?? rel;
        const list = subAppMountPrefixes.get(targetFile) ?? [];
        list.push({
          prefix: subPrefix,
          mountId: `sub:${rel}:${line}`,
          mountLine: line,
          parentFile: rel
        });
        subAppMountPrefixes.set(targetFile, list);
      }

      // Fastify `fastify.addHook('onRequest' | 'preHandler', ...)`
      const fastifyHookRe = /\bfastify\s*\.\s*addHook\s*\(\s*['"](?:onRequest|preHandler)['"]\s*,/g;
      for (const fm of stripped.matchAll(fastifyHookRe)) {
        const openIdx = fm.index! + fm[0].length - 1;
        const callWin = extractDelimitedWindow(stripped, openIdx, '(', ')', 420);
        if (!AUTH_MIDDLEWARE_HINT_RE.test(callWin)) continue;
        const line = findLineNumber(text, fm.index!);
        const guards = extractGuardNames(callWin);
        const verdict = evaluateBlockAuthVerdict(callWin, rel, {
          matchedGuardNames: guards,
          stubKeys: opts?.stubKeys,
          symbolEdges: opts?.symbolEdges
        });
        mounts.push({
          id: makeMountId('fastify', rel, line, ++counter),
          framework: 'fastify',
          filePath: rel,
          mountLine: line,
          basePrefix: '/',
          includePatterns: ['/*'],
          excludePatterns: [],
          matcherStatus: 'PARSED_PREFIX',
          guardVerdict: verdict,
          guardNames: guards
        });
      }
    }

    // 5. FastAPI APIRouter(prefix=..., dependencies=[Depends(...)])
    if (isPy) {
      const routerRe = /\bAPIRouter\s*\(/g;
      for (const rm of stripped.matchAll(routerRe)) {
        const openIdx = rm.index! + rm[0].length - 1;
        const args = extractDelimitedWindow(stripped, openIdx, '(', ')', 420);
        if (!/\bdependencies\s*=/.test(args) || !/\bDepends\s*\(/.test(args)) continue;
        const line = findLineNumber(text, rm.index!);
        const prefixMatch = /\bprefix\s*=\s*['"]([^'"]+)['"]/.exec(args);
        const prefix = prefixMatch?.[1] ?? '/';
        const guards = extractGuardNames(args);
        mounts.push({
          id: makeMountId('fastapi', rel, line, ++counter),
          framework: 'fastapi',
          filePath: rel,
          mountLine: line,
          basePrefix: prefix,
          includePatterns: [prefix === '/' ? '/*' : `${prefix.replace(/\/+$/, '')}/*`],
          excludePatterns: [],
          matcherStatus: 'PARSED_PREFIX',
          guardVerdict: 'VERIFIED_BLOCKING',
          guardNames: guards.length > 0 ? guards : ['Depends']
        });
      }
    }
  }

  // Evaluate every route against applicable MiddlewareMountSpecs
  for (const route of routes) {
    const normRouteFile = normalizePosixPath(route.filePath);
    const inheritedMiddlewareIds: string[] = [];
    const bypassedMiddlewareIds: string[] = [];
    let bypassReason: AppContextRouteV2['bypassReason'];

    // Determine effective full paths for route (include Hono sub-router prefixes if mounted)
    const subMounts = subAppMountPrefixes.get(normRouteFile) ?? [];
    const effectivePaths = [route.path];
    for (const sm of subMounts) {
      const cleanSub = sm.prefix.replace(/\/+$/, '');
      const cleanRoutePath = route.path.startsWith('/') ? route.path : `/${route.path}`;
      effectivePaths.push(`${cleanSub}${cleanRoutePath === '/' ? '' : cleanRoutePath}` || '/');
    }

    for (const mw of mounts) {
      const isGlobalOrPrefixMw =
        mw.framework === 'nextjs-middleware' ||
        mw.framework === 'nextjs-proxy' ||
        mw.framework === 'sveltekit' ||
        mw.framework === 'astro' ||
        mw.framework === 'cloudflare-pages';

      // Imperative Express/Hono/Fastify/FastAPI middleware applies to routes in the same file
      // OR routes mounted via Hono `app.route(prefix, subApp)` from the middleware's file.
      const isSameFile = normalizePosixPath(mw.filePath) === normRouteFile;
      const isParentSubMount = subMounts.some((sm) => normalizePosixPath(sm.parentFile) === normalizePosixPath(mw.filePath));
      if (!isGlobalOrPrefixMw && !isSameFile && !isParentSubMount) {
        continue;
      }

      // Cloudflare Pages _middleware.ts only scopes beneath its functions/<dir>
      if (mw.framework === 'cloudflare-pages' && mw.basePrefix !== '/') {
        const matchesCfScope = effectivePaths.some(
          (p) => p === mw.basePrefix || p.startsWith(`${mw.basePrefix}/`)
        );
        if (!matchesCfScope) continue;
      }

      if (mw.matcherStatus === 'UNPARSEABLE_UNKNOWN') {
        continue;
      }

      // 1. Check negative-lookahead / exclude patterns first
      const excluded = effectivePaths.some((p) => isExcludedByLinearPatterns(mw.excludePatterns, p));
      if (excluded) {
        if (!PUBLIC_ROUTE_ALLOW_RE.test(route.path) && isAuthVerdictBlocking(mw.guardVerdict)) {
          bypassedMiddlewareIds.push(mw.id);
          bypassReason ??= 'MATCHER_EXCLUDED';
          hints.push({
            middlewareId: mw.id,
            middlewareFile: mw.filePath,
            routeKey: route.routeKey,
            routeMethod: route.method,
            routePath: route.path,
            routeFile: route.filePath,
            routeLine: route.line,
            reason: 'MATCHER_EXCLUDED',
            evidence: `${mw.filePath} excludes "${route.path}" via matcher lookahead`
          });
        }
        continue;
      }

      // 2. Check include patterns linearly
      let matchedAny = false;
      let missingWildcard = false;
      for (const pat of mw.includePatterns) {
        for (const p of effectivePaths) {
          const res = matchSinglePatternLinear(pat, p);
          if (res.matched) matchedAny = true;
          if (res.missingWildcard) missingWildcard = true;
        }
      }

      if (!matchedAny) {
        if (missingWildcard && !PUBLIC_ROUTE_ALLOW_RE.test(route.path) && isAuthVerdictBlocking(mw.guardVerdict)) {
          bypassedMiddlewareIds.push(mw.id);
          bypassReason ??= 'MISSING_WILDCARD';
          hints.push({
            middlewareId: mw.id,
            middlewareFile: mw.filePath,
            routeKey: route.routeKey,
            routeMethod: route.method,
            routePath: route.path,
            routeFile: route.filePath,
            routeLine: route.line,
            reason: 'MISSING_WILDCARD',
            evidence: `${mw.filePath} matcher "${mw.includePatterns.join(', ')}" omits wildcard /* for "${route.path}"`
          });
        }
        continue;
      }

      // 3. Check Express/Hono mount-after-route ordering
      if (isSameFile && !isGlobalOrPrefixMw && mw.mountLine > route.line) {
        if (!PUBLIC_ROUTE_ALLOW_RE.test(route.path)) {
          bypassedMiddlewareIds.push(mw.id);
          bypassReason ??= 'MOUNTED_AFTER_ROUTE';
          hints.push({
            middlewareId: mw.id,
            middlewareFile: mw.filePath,
            routeKey: route.routeKey,
            routeMethod: route.method,
            routePath: route.path,
            routeFile: route.filePath,
            routeLine: route.line,
            reason: 'MOUNTED_AFTER_ROUTE',
            evidence: `${mw.filePath}:${mw.mountLine} mounts middleware after route at line ${route.line}`
          });
        }
        continue;
      }

      // 4. Check Cloudflare / Next.js early next() before auth check
      if (mw.callsNextBeforeAuth) {
        if (!PUBLIC_ROUTE_ALLOW_RE.test(route.path)) {
          bypassedMiddlewareIds.push(mw.id);
          bypassReason ??= 'EARLY_NEXT_CALL';
          hints.push({
            middlewareId: mw.id,
            middlewareFile: mw.filePath,
            routeKey: route.routeKey,
            routeMethod: route.method,
            routePath: route.path,
            routeFile: route.filePath,
            routeLine: route.line,
            reason: 'EARLY_NEXT_CALL',
            evidence: `${mw.filePath} invokes next() before auth check`
          });
        }
        continue;
      }

      if (isAuthVerdictBlocking(mw.guardVerdict)) {
        inheritedMiddlewareIds.push(mw.id);
      }
    }

    routeBindings.set(route.routeKey, {
      inheritedMiddlewareIds,
      bypassedMiddlewareIds,
      ...(bypassReason ? { bypassReason } : {})
    });
  }

  return {
    mounts,
    routeBindings,
    hints,
    unparseableMatchers
  };
}
