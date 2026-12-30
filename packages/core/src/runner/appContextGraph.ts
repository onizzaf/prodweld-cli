import {
  extractDelimitedWindow,
  findLineNumber,
  getStrippedCode
} from '../auditors/repo/lexingHelpers.js';
import type {
  AgenticCapabilityGraph,
  AppContextGlobalSecurity,
  AppContextGraph,
  AppContextRouteV2,
  AppContextSummaryV2,
  ArcContextGraphV2,
  AuthGuardVerdict,
  DbSchemaGraph,
  RepoFileEntry,
  RouteKind,
  SymbolBindingEdge,
  TaintSinkKind,
  TaintSourceKind
} from '../types.js';
import { resolveAliasesAndBarrels } from './aliasAndBarrelResolver.js';
import {
  analyzeAuthGuardsAndStubs,
  evaluateBlockAuthVerdict,
  isAuthVerdictBlocking,
  makeStubKey
} from './authGuardSemantics.js';
import {
  extractMiddlewareAndBypasses,
  hasGlobalAppUseMiddleware
} from './middlewareChainExtractor.js';
import {
  canonicalizeRouteKey,
  FORGE_V4_LIMITS,
  normalizePosixPath
} from './posixPathUtils.js';

const TEST_OR_AUDITOR_RE =
  /(?:^|\/)(?:__tests__|__mocks__|e2e|tests?|fixtures?)\/|\.(?:test|spec|auditor)\.[a-z0-9]+$/i;
const CODE_EXT_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;
const PY_EXT_RE = /\.py$/i;
const CONFIG_NAME_RE =
  /(?:^|\/)(?:_headers|next\.config\.[a-z]+|vercel\.json|netlify\.toml|wrangler\.(?:toml|json|jsonc))$/i;

// Cleaned Wave G guard list: pruned bare 'auth', 'jwt', 'createServerClient',
// unverified 'auth.getSession', and raw header tokens 'x-hub-signature-256' / 'svix-signature'.
const KNOWN_AUTH_GUARD_NAMES = [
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
  'auth.getUser',
  'getAuth',
  'currentUser',
  'clerkMiddleware',
  'getClaims',
  'validateRequest',
  'auth.api.getSession',
  'bearerAuth',
  'basicAuth',
  'constructEvent',
  'verifyWebhook',
  'Webhook.verify'
] as const;

const PAYMENT_ROUTE_RE = /(?:stripe|billing|checkout|payment|webhook|invoice|refund|subscription)/i;
const ADMIN_SENSITIVE_RE = /(?:admin|internal|secret|debug|users|accounts|billing|settings|config|export)/i;
const PUBLIC_ROUTE_ALLOW_RE =
  /(?:^|\/)(?:health|healthz|ready|ping|status|login|logout|signin|signup|register|callback|oauth|auth|webhook|public|teaser|mcp|og|robots|sitemap|llms)(?:\/|$)/i;
const MUTATION_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

const DB_LAYER_PATTERNS: ReadonlyArray<readonly [string, RegExp]> = [
  ['supabase', /@supabase\/|createClient\s*\(/],
  ['firebase', /firebase-admin|firebase\/(?:firestore|auth)/],
  ['prisma', /@prisma\/client|new\s+PrismaClient/],
  ['drizzle', /drizzle-orm/],
  ['d1', /\benv\.DB\b|D1Database/],
  ['mongoose', /\bmongoose\b/],
  ['pg', /from\s+['"]pg['"]|require\(['"]pg['"]\)/],
  ['typeorm', /\btypeorm\b/],
  ['sequelize', /\bsequelize\b/]
];

const KNOWN_AUTH_GUARD_REGEXES: ReadonlyArray<readonly [string, RegExp]> =
  KNOWN_AUTH_GUARD_NAMES.map(
    (name) => [name, new RegExp(`\\b${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`)] as const
  );

function detectRawGuardsInText(
  text: string,
  allCustomGuards: ReadonlySet<string>,
  customGuardRegexCache?: Map<string, RegExp>
): string[] {
  const found = new Set<string>();
  for (const [name, re] of KNOWN_AUTH_GUARD_REGEXES) {
    if (re.test(text)) found.add(name);
  }
  for (const custom of allCustomGuards) {
    let re = customGuardRegexCache?.get(custom);
    if (!re) {
      const escaped = custom.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      re = new RegExp(`\\b${escaped}\\b`);
      customGuardRegexCache?.set(custom, re);
    }
    if (re.test(text)) {
      found.add(custom);
    }
  }
  return [...found].sort();
}

function filterOutStubbedGuards(
  rawGuards: readonly string[],
  filePath: string,
  stubKeys: ReadonlySet<string>,
  importedStubTargets: ReadonlyMap<string, string>
): string[] {
  const normFile = normalizePosixPath(filePath);
  return rawGuards.filter((name) => {
    if (stubKeys.has(makeStubKey(normFile, name))) return false;
    const targetFile = importedStubTargets.get(name);
    if (targetFile && stubKeys.has(targetFile)) return false;
    return true;
  });
}

function extractQueryParams(text: string): string[] {
  const params = new Set<string>();
  for (const m of text.matchAll(/(?:req\.query|searchParams\.get|url\.searchParams\.get)\s*(?:\.\s*([A-Za-z_][A-Za-z0-9_]*)|\(\s*['"]([A-Za-z_][A-Za-z0-9_-]*)['"])/g)) {
    const p = m[1] ?? m[2];
    if (p) params.add(p);
  }
  return [...params].sort();
}

function routePrefix(routePath: string): string {
  const parts = routePath.split('/').filter(Boolean);
  if (parts.length <= 1) return `/${parts[0] ?? ''}`;
  return `/${parts.slice(0, -1).join('/')}`;
}

function deriveFileBasedRoutePath(relPath: string): string | null {
  const norm = normalizePosixPath(relPath);

  const cfMatch = /(?:^|\/)functions\/(.+)\.[jt]sx?$/i.exec(norm);
  if (cfMatch?.[1]) {
    const base = cfMatch[1]
      .split('/')
      .filter((seg) => !seg.startsWith('_'))
      .map((seg) => (seg === 'index' ? '' : seg.replace(/^\[(.+)\]$/, ':$1')))
      .filter(Boolean)
      .join('/');
    return base ? `/${base}` : '/';
  }

  const nextAppMatch = /(?:^|\/)app\/(.+)\/route\.[jt]sx?$/i.exec(norm);
  if (nextAppMatch?.[1]) {
    const base = nextAppMatch[1]
      .split('/')
      .filter((seg) => !(seg.startsWith('(') && seg.endsWith(')')))
      .map((seg) => seg.replace(/^\[(.+)\]$/, ':$1'))
      .join('/');
    return `/${base}`;
  }

  const nextPagesMatch = /(?:^|\/)pages\/(api\/.+)\.[jt]sx?$/i.exec(norm);
  if (nextPagesMatch?.[1]) {
    const base = nextPagesMatch[1]
      .split('/')
      .map((seg) => (seg === 'index' ? '' : seg.replace(/^\[(.+)\]$/, ':$1')))
      .filter(Boolean)
      .join('/');
    return `/${base}`;
  }

  const standaloneApiMatch = /(?:^|\/)(?:src\/)?(api\/.+)\.[jt]sx?$/i.exec(norm);
  if (standaloneApiMatch?.[1]) {
    const segments = standaloneApiMatch[1].split('/');
    if (!segments.some((seg) => seg.startsWith('_'))) {
      const base = segments
        .map((seg) => (seg === 'index' ? '' : seg.replace(/^\[(.+)\]$/, ':$1')))
        .filter(Boolean)
        .join('/');
      return base ? `/${base}` : '/api';
    }
  }

  return null;
}

function extractEnvBindingsForFile(stripped: string): string[] {
  const vars = new Set<string>();
  for (const m of stripped.matchAll(/(?:process\.env|import\.meta\.env|env)\.([A-Z][A-Z0-9_]{2,})/g)) {
    if (m[1]) vars.add(m[1]);
  }
  return [...vars].sort();
}

function extractDbTableRefsForFile(stripped: string): string[] {
  const tables = new Set<string>();
  for (const m of stripped.matchAll(/\.from\s*\(\s*['"]([a-zA-Z_][a-zA-Z0-9_]{1,48})['"]\s*\)/g)) {
    if (m[1]) tables.add(m[1].toLowerCase());
  }
  for (const m of stripped.matchAll(/\bprisma\.([a-zA-Z_][a-zA-Z0-9_]{1,48})\.(?:findMany|findFirst|findUnique|create|update|delete|upsert|deleteMany|updateMany)/g)) {
    if (m[1]) tables.add(m[1].toLowerCase());
  }
  for (const m of stripped.matchAll(/\b(?:FROM|INTO|UPDATE|JOIN)\s+["'`]?(?:public\.)?([a-z][a-z0-9_]{2,32})["'`]?(?=[\s;),]|$)/g)) {
    if (m[1]) tables.add(m[1].toLowerCase());
  }
  return [...tables].sort();
}

function extractExternalOrMcpRefsForFile(stripped: string): string[] {
  const refs = new Set<string>();
  if (/@modelcontextprotocol|McpServer|registerTool|server\.tool\s*\(/.test(stripped)) {
    refs.add('mcp');
  }
  if (/\b(?:openai|OpenAI|@anthropic-ai|Anthropic|GoogleGenerativeAI|@google\/genai|generateText|streamText)\b/.test(stripped)) {
    refs.add('llm');
  }
  if (/\bstripe\b/i.test(stripped)) {
    refs.add('stripe');
  }
  if (/\bfetch\s*\(/.test(stripped)) {
    refs.add('fetch');
  }
  return [...refs].sort();
}

function detectInputSchemaKind(blockText: string): AppContextRouteV2['inputSchemaKind'] {
  if (/\.passthrough\s*\(\s*\)/.test(blockText)) return 'zod-passthrough';
  if (/\bz\.any\s*\(\s*\)/.test(blockText)) return 'zod-any';
  if (/\bz\.object\s*\(/.test(blockText) || /\.strict\s*\(\s*\)/.test(blockText)) return 'zod-strict';
  if (/ConfigDict\s*\([^)]*extra\s*=\s*['"]forbid['"]/.test(blockText)) return 'pydantic-strict';
  if (/ConfigDict\s*\([^)]*extra\s*=\s*['"]allow['"]/.test(blockText)) return 'pydantic-extra';
  return undefined;
}

/**
 * ArcContext v2 (`PW-CONTEXT`): Pure, deterministic, op-bounded repository context graph.
 * Integrates alias/barrel resolution, linear-time middleware/matcher bypass detection,
 * 9-state auth-guard semantics, and security-theater stub exclusion.
 */
export function buildAppContextGraphV2(
  files: readonly RepoFileEntry[],
  opts?: { dbSchema?: DbSchemaGraph }
): ArcContextGraphV2 {
  const authGuardFiles = new Map<string, Set<string>>();
  const discoveredCustomGuards = new Set<string>();
  const dbLayers = new Set<string>();
  const routes: AppContextRouteV2[] = [];
  const seenRouteKeys = new Set<string>();

  const globalSecurity: AppContextGlobalSecurity = {
    hasGlobalHelmet: false,
    hasGlobalRateLimit: false,
    hasEdgeHeadersFile: false,
    hasEdgeCsp: false,
    hasEdgeHsts: false,
    hasCorsAllowlist: false,
    configFiles: []
  };
  const configFileSet = new Set<string>();

  const allCodeFiles: Array<{ rel: string; text: string; stripped: string }> = [];
  const allCodeOrPyFiles: Array<{ rel: string; text: string; stripped: string; isPy: boolean }> = [];
  const codeFiles: Array<{ rel: string; text: string; stripped: string }> = [];
  const pyFiles: Array<{ rel: string; text: string }> = [];
  const configEntries: Array<{ rel: string; text: string }> = [];
  let pythonFastApiDetected = false;
  const customGuardRegexCache = new Map<string, RegExp>();

  // Pre-classify files once across all ArcContext v2 sub-phases (sharing P7-safe WeakMap stripped code)
  for (const file of files) {
    const rel = normalizePosixPath(file.relPath);
    if (TEST_OR_AUDITOR_RE.test(rel)) continue;

    const isConfig = CONFIG_NAME_RE.test(rel);
    const isPy = PY_EXT_RE.test(rel);
    const isCode = CODE_EXT_RE.test(rel);
    if (!isConfig && !isPy && !isCode) continue;

    const text = file.readText();
    if (!text) continue;

    if (isCode) {
      const stripped = getStrippedCode(file);
      const entry = { rel, text, stripped };
      allCodeFiles.push(entry);
      allCodeOrPyFiles.push({ rel, text, stripped, isPy: false });
      if (!isConfig) {
        codeFiles.push(entry);
      }
    } else if (isPy) {
      pyFiles.push({ rel, text });
      allCodeOrPyFiles.push({ rel, text, stripped: text, isPy: true });
    }

    if (isConfig) {
      configEntries.push({ rel, text });
    }
  }

  // Phase 1: Alias & barrel resolution + Security-theater stub detection
  const aliasResolution = resolveAliasesAndBarrels(files, allCodeFiles);
  const stubAnalysis = analyzeAuthGuardsAndStubs(files, allCodeFiles);

  // Build lookup from (fromFile -> localName -> stubKey) for imported stub functions
  const importedStubLookupByFile = new Map<string, Map<string, string>>();
  for (const edge of aliasResolution.symbolEdges) {
    if (!edge.targetFile) continue;
    const candidateStubKey = makeStubKey(edge.targetFile, edge.importedName);
    if (stubAnalysis.stubKeys.has(candidateStubKey)) {
      const fromNorm = normalizePosixPath(edge.fromFile);
      let map = importedStubLookupByFile.get(fromNorm);
      if (!map) {
        map = new Map<string, string>();
        importedStubLookupByFile.set(fromNorm, map);
      }
      map.set(edge.localName, candidateStubKey);
    }
  }

  for (const { rel, text } of configEntries) {
    configFileSet.add(rel);
    if (/(?:^|\/)_headers$/i.test(rel)) {
      globalSecurity.hasEdgeHeadersFile = true;
    }
    if (/Content-Security-Policy/i.test(text)) {
      globalSecurity.hasEdgeCsp = true;
    }
    if (/Strict-Transport-Security/i.test(text)) {
      globalSecurity.hasEdgeHsts = true;
    }
    if (/Access-Control-Allow-Origin/i.test(text) && !/Access-Control-Allow-Origin['":\s]+\*/i.test(text)) {
      globalSecurity.hasCorsAllowlist = true;
    }
  }

  for (const { text } of pyFiles) {
    if (/\b(?:FastAPI|APIRouter)\b/.test(text) || /from\s+fastapi\b/i.test(text)) {
      pythonFastApiDetected = true;
    }
  }

  for (const { rel, stripped } of codeFiles) {
    for (const m of stripped.matchAll(/\b(?:export\s+)?(?:async\s+)?function\s+((?:require|ensure|verify|assert)[A-Za-z0-9_]*(?:Auth|Session|Admin|User|Access|Token|Jwt)[A-Za-z0-9_]*)\s*\(/g)) {
      const name = m[1];
      if (name && !stubAnalysis.stubKeys.has(makeStubKey(rel, name))) {
        discoveredCustomGuards.add(name);
      }
    }
    for (const m of stripped.matchAll(/\bexport\s+const\s+((?:require|ensure|verify|assert)[A-Za-z0-9_]*(?:Auth|Session|Admin|User|Access|Token|Jwt)[A-Za-z0-9_]*)\s*=/g)) {
      const name = m[1];
      if (name && !stubAnalysis.stubKeys.has(makeStubKey(rel, name))) {
        discoveredCustomGuards.add(name);
      }
    }

    if (
      hasGlobalAppUseMiddleware(stripped, 'helmet') ||
      (/(?:^|\/)next\.config\.[cm]?[jt]s$/i.test(rel) && /\basync\s+headers\s*\(/.test(stripped))
    ) {
      globalSecurity.hasGlobalHelmet = true;
      configFileSet.add(rel);
    }
    if (
      hasGlobalAppUseMiddleware(stripped, 'rateLimit') ||
      /@upstash\/ratelimit/.test(stripped) ||
      /\benv\.RATE_LIMITER\b/.test(stripped)
    ) {
      globalSecurity.hasGlobalRateLimit = true;
      configFileSet.add(rel);
    }
    if (/\bcors\s*\(\s*\{[^}]*origin\s*:\s*(?:\[|['"]https?:\/\/)/i.test(stripped)) {
      globalSecurity.hasCorsAllowlist = true;
      configFileSet.add(rel);
    }

    for (const [layer, re] of DB_LAYER_PATTERNS) {
      if (re.test(stripped)) dbLayers.add(layer);
    }
  }

  globalSecurity.configFiles = [...configFileSet].sort();

  const pushRoute = (route: AppContextRouteV2): void => {
    if (seenRouteKeys.has(route.routeKey)) return;
    seenRouteKeys.add(route.routeKey);
    routes.push(route);
  };

  const envBindings: Record<string, string[]> = {};
  const dbTableRefs: Record<string, string[]> = {};
  const externalOrMcpRefs: Record<string, string[]> = {};

  for (const { rel, text, stripped } of codeFiles) {
    const importedStubMap = importedStubLookupByFile.get(rel) ?? new Map<string, string>();
    const rawFileGuards = detectRawGuardsInText(stripped, discoveredCustomGuards, customGuardRegexCache);
    const fileGuards = filterOutStubbedGuards(
      rawFileGuards,
      rel,
      stubAnalysis.stubKeys,
      importedStubMap
    );

    const queryParams = extractQueryParams(stripped);
    const envs = extractEnvBindingsForFile(stripped);
    if (envs.length > 0) envBindings[rel] = envs;
    const tbls = extractDbTableRefsForFile(stripped);
    if (tbls.length > 0) dbTableRefs[rel] = tbls;
    const extRefs = extractExternalOrMcpRefsForFile(stripped);
    if (extRefs.length > 0) externalOrMcpRefs[rel] = extRefs;

    // 1. Imperative Express / Fastify / Hono route registrations
    const routeRe = /\b(?:app|router|server|fastify|api|adminApp)\.(get|post|put|patch|delete|all)\s*\(/gi;
    const fileImperativeMatches: Array<{
      method: string;
      routePath: string;
      startIndex: number;
      callWin: string;
      line: number;
      endLine: number;
    }> = [];

    let rm: RegExpExecArray | null;
    while ((rm = routeRe.exec(stripped)) !== null) {
      const openParenIdx = rm.index + rm[0].length - 1;
      const callWin = extractDelimitedWindow(stripped, openParenIdx, '(', ')', 4000);
      const pathM = /^\(\s*['"]([^'"]+)['"]/.exec(callWin);
      if (!pathM?.[1]) continue;
      const method = rm[1]!.toUpperCase();
      const routePath = pathM[1];
      const line = findLineNumber(text, rm.index);
      const endLine = findLineNumber(text, Math.min(text.length, rm.index + rm[0].length - 1 + callWin.length));
      fileImperativeMatches.push({
        method,
        routePath,
        startIndex: rm.index,
        callWin,
        line,
        endLine
      });
    }

    for (const match of fileImperativeMatches) {
      const rawBlock = text.slice(
        match.startIndex,
        Math.min(text.length, match.startIndex + match.callWin.length + 40)
      );
      const rawRouteGuards = detectRawGuardsInText(match.callWin, discoveredCustomGuards, customGuardRegexCache);
      const verdict = evaluateBlockAuthVerdict(rawBlock, rel, {
        matchedGuardNames: rawRouteGuards,
        stubKeys: stubAnalysis.stubKeys,
        symbolEdges: aliasResolution.symbolEdges
      });
      const valid = isAuthVerdictBlocking(verdict);
      const cleanGuards = valid
        ? filterOutStubbedGuards(rawRouteGuards, rel, stubAnalysis.stubKeys, importedStubMap)
        : [];

      for (const g of cleanGuards) {
        const set = authGuardFiles.get(g) ?? new Set<string>();
        set.add(rel);
        authGuardFiles.set(g, set);
      }

      const routeKey = canonicalizeRouteKey(rel, match.method, match.routePath);
      pushRoute({
        routeKey,
        routeKind: 'http',
        method: match.method,
        path: match.routePath,
        filePath: rel,
        line: match.line,
        startLine: match.line,
        endLine: match.endLine,
        isMutation: MUTATION_METHODS.has(match.method),
        isPublicAllowlisted: PUBLIC_ROUTE_ALLOW_RE.test(match.routePath),
        hasAuthGuard: valid,
        authGuardNames: cleanGuards,
        authVerdict: verdict,
        authGuardValid: valid,
        inheritedMiddlewareIds: [],
        bypassedMiddlewareIds: [],
        queryParams,
        isPaymentRoute: PAYMENT_ROUTE_RE.test(match.routePath) || PAYMENT_ROUTE_RE.test(rel),
        isAdminOrSensitive: ADMIN_SENSITIVE_RE.test(match.routePath) || ADMIN_SENSITIVE_RE.test(rel),
        ...(detectInputSchemaKind(match.callWin) ? { inputSchemaKind: detectInputSchemaKind(match.callWin) } : {}),
        ...(tbls.length > 0 ? { tablesTouched: tbls } : {})
      });
    }

    // 2. File-based routes (Cloudflare Pages Functions, Next.js App/Pages API, standalone api/*)
    const fileRoutePath = deriveFileBasedRoutePath(rel);
    if (fileRoutePath) {
      const exportedHandlers: Array<{ method: string; line: number; endLine: number; blockText: string }> = [];
      for (const m of stripped.matchAll(/\bexport\s+(?:async\s+)?function\s+onRequest(Get|Post|Put|Patch|Delete)?\s*\(/g)) {
        const method = m[1] ? m[1].toUpperCase() : 'ALL';
        const line = findLineNumber(text, m.index!);
        const braceIdx = stripped.indexOf('{', m.index!);
        const body = braceIdx >= 0 ? extractDelimitedWindow(stripped, braceIdx, '{', '}', 4000) : stripped;
        const endLine = braceIdx >= 0 ? findLineNumber(text, braceIdx + body.length) : line;
        exportedHandlers.push({ method, line, endLine, blockText: body });
      }
      for (const m of stripped.matchAll(/\bexport\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\s*\(/g)) {
        const method = m[1]!;
        const line = findLineNumber(text, m.index!);
        const braceIdx = stripped.indexOf('{', m.index!);
        const body = braceIdx >= 0 ? extractDelimitedWindow(stripped, braceIdx, '{', '}', 4000) : stripped;
        const endLine = braceIdx >= 0 ? findLineNumber(text, braceIdx + body.length) : line;
        exportedHandlers.push({ method, line, endLine, blockText: body });
      }
      if (
        exportedHandlers.length === 0 &&
        (/\bexport\s+default\b/.test(stripped) ||
          /\bexport\s+(?:async\s+)?function\s+(?:handler|handle[A-Za-z0-9_]*)\s*\(/.test(stripped) ||
          /\bexport\s+(?:async\s+)?function\s+[a-zA-Z0-9_]+\s*\(\s*req\b/.test(stripped))
      ) {
        exportedHandlers.push({
          method: 'ALL',
          line: 1,
          endLine: text.split(/\r?\n/).length,
          blockText: text
        });
      }

      // Check method partiality across exported HTTP handlers in same file
      const handlerVerdicts = exportedHandlers.map((h) => {
        const rawBlockGuards = detectRawGuardsInText(h.blockText, discoveredCustomGuards, customGuardRegexCache);
        const rawVerdict = evaluateBlockAuthVerdict(h.blockText, rel, {
          matchedGuardNames: rawBlockGuards,
          stubKeys: stubAnalysis.stubKeys,
          symbolEdges: aliasResolution.symbolEdges
        });
        const blockGuards = filterOutStubbedGuards(
          rawBlockGuards,
          rel,
          stubAnalysis.stubKeys,
          importedStubMap
        );
        return { h, blockGuards, rawVerdict };
      });
      const hasUnguardedHandler = handlerVerdicts.some((v) => !isAuthVerdictBlocking(v.rawVerdict));

      for (const { h, blockGuards, rawVerdict } of handlerVerdicts) {
        const effectiveVerdict: AuthGuardVerdict =
          hasUnguardedHandler && rawVerdict === 'VERIFIED_BLOCKING' && handlerVerdicts.length > 1
            ? 'METHOD_PARTIAL'
            : rawVerdict;
        const valid = isAuthVerdictBlocking(effectiveVerdict) || (effectiveVerdict === 'METHOD_PARTIAL');
        const guardsToAttach = isAuthVerdictBlocking(rawVerdict) ? blockGuards : [];
        for (const g of guardsToAttach) {
          const set = authGuardFiles.get(g) ?? new Set<string>();
          set.add(rel);
          authGuardFiles.set(g, set);
        }

        const routeKey = canonicalizeRouteKey(rel, h.method, fileRoutePath);
        pushRoute({
          routeKey,
          routeKind: 'http',
          method: h.method,
          path: fileRoutePath,
          filePath: rel,
          line: h.line,
          startLine: h.line,
          endLine: h.endLine,
          isMutation: MUTATION_METHODS.has(h.method),
          isPublicAllowlisted: PUBLIC_ROUTE_ALLOW_RE.test(fileRoutePath),
          hasAuthGuard: isAuthVerdictBlocking(rawVerdict),
          authGuardNames: guardsToAttach,
          authVerdict: rawVerdict,
          authGuardValid: isAuthVerdictBlocking(rawVerdict),
          inheritedMiddlewareIds: [],
          bypassedMiddlewareIds: [],
          queryParams,
          isPaymentRoute: PAYMENT_ROUTE_RE.test(fileRoutePath) || PAYMENT_ROUTE_RE.test(rel),
          isAdminOrSensitive: ADMIN_SENSITIVE_RE.test(fileRoutePath) || ADMIN_SENSITIVE_RE.test(rel),
          ...(detectInputSchemaKind(h.blockText) ? { inputSchemaKind: detectInputSchemaKind(h.blockText) } : {}),
          ...(tbls.length > 0 ? { tablesTouched: tbls } : {})
        });
        void valid;
      }
    }

    // 3. Exported Next.js Server Actions ('use server')
    if (/['"]use server['"]/.test(text)) {
      const actionRe = /\bexport\s+(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(/g;
      for (const am of stripped.matchAll(actionRe)) {
        const fnName = am[1]!;
        const line = findLineNumber(text, am.index!);
        const braceIdx = stripped.indexOf('{', am.index!);
        const body = braceIdx >= 0 ? extractDelimitedWindow(stripped, braceIdx, '{', '}', 4000) : '';
        const endLine = braceIdx >= 0 ? findLineNumber(text, braceIdx + body.length) : line;
        const rawBlockGuards = detectRawGuardsInText(body, discoveredCustomGuards);
        const verdict = evaluateBlockAuthVerdict(body, rel, {
          matchedGuardNames: rawBlockGuards,
          stubKeys: stubAnalysis.stubKeys,
          symbolEdges: aliasResolution.symbolEdges
        });
        const valid = isAuthVerdictBlocking(verdict);
        const cleanGuards = valid
          ? filterOutStubbedGuards(rawBlockGuards, rel, stubAnalysis.stubKeys, importedStubMap)
          : [];
        for (const g of cleanGuards) {
          const set = authGuardFiles.get(g) ?? new Set<string>();
          set.add(rel);
          authGuardFiles.set(g, set);
        }
        const actionPath = `action:${fnName}`;
        pushRoute({
          routeKey: canonicalizeRouteKey(rel, 'POST', actionPath),
          routeKind: 'server-action' satisfies RouteKind,
          exportName: fnName,
          method: 'POST',
          path: actionPath,
          filePath: rel,
          line,
          startLine: line,
          endLine,
          isMutation: true,
          isPublicAllowlisted: false,
          hasAuthGuard: valid,
          authGuardNames: cleanGuards,
          authVerdict: verdict,
          authGuardValid: valid,
          inheritedMiddlewareIds: [],
          bypassedMiddlewareIds: [],
          queryParams: [],
          isPaymentRoute: PAYMENT_ROUTE_RE.test(fnName) || PAYMENT_ROUTE_RE.test(rel),
          isAdminOrSensitive: ADMIN_SENSITIVE_RE.test(fnName) || ADMIN_SENSITIVE_RE.test(rel),
          ...(detectInputSchemaKind(body) ? { inputSchemaKind: detectInputSchemaKind(body) } : {}),
          ...(tbls.length > 0 ? { tablesTouched: tbls } : {})
        });
      }
    }

    // Track file-level valid guards on authGuards map ONLY if not already stubbed
    for (const g of fileGuards) {
      // Only register file-level guard if it appears in a non-stub, non-unverified context
      if (g === 'auth.api.getSession') {
        const verdict = evaluateBlockAuthVerdict(stripped, rel, {
          matchedGuardNames: [g],
          stubKeys: stubAnalysis.stubKeys,
          symbolEdges: aliasResolution.symbolEdges
        });
        if (!isAuthVerdictBlocking(verdict)) continue;
      }
      const set = authGuardFiles.get(g) ?? new Set<string>();
      set.add(rel);
      authGuardFiles.set(g, set);
    }
  }

  // 4. Python FastAPI routes (@app.get / @router.post)
  for (const { rel, text } of pyFiles) {
    const pyRouteRe = /@\w+\.(get|post|put|patch|delete)\s*\(\s*['"]([^'"]+)['"][^\n]*\)\s*\r?\n\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(([^)]{0,300})\)/g;
    for (const pm of text.matchAll(pyRouteRe)) {
      const method = pm[1]!.toUpperCase();
      const routePath = pm[2]!;
      const fnName = pm[3]!;
      const params = pm[4] ?? '';
      const line = findLineNumber(text, pm.index!);
      const hasDepends = /\bDepends\s*\(/.test(params) || /\bDepends\s*\(/.test(pm[0]);
      const guards = hasDepends
        ? [...params.matchAll(/\bDepends\s*\(\s*([A-Za-z_]\w*)\s*\)/g)]
            .map((m) => m[1]!)
            .filter(Boolean)
        : [];
      const verdict: AuthGuardVerdict = hasDepends ? 'VERIFIED_BLOCKING' : 'UNKNOWN_CUSTOM_GUARD';
      pushRoute({
        routeKey: canonicalizeRouteKey(rel, method, routePath),
        routeKind: 'fastapi',
        exportName: fnName,
        method,
        path: routePath,
        filePath: rel,
        line,
        startLine: line,
        endLine: line + 10,
        isMutation: MUTATION_METHODS.has(method),
        isPublicAllowlisted: PUBLIC_ROUTE_ALLOW_RE.test(routePath),
        hasAuthGuard: hasDepends,
        authGuardNames: guards,
        authVerdict: verdict,
        authGuardValid: hasDepends,
        inheritedMiddlewareIds: [],
        bypassedMiddlewareIds: [],
        queryParams: [],
        isPaymentRoute: PAYMENT_ROUTE_RE.test(routePath),
        isAdminOrSensitive: ADMIN_SENSITIVE_RE.test(routePath)
      });
    }
  }

  // Phase 2: Middleware chain inheritance & linear-time matcher bypass detection
  const mwResult = extractMiddlewareAndBypasses(files, routes, {
    stubKeys: stubAnalysis.stubKeys,
    symbolEdges: aliasResolution.symbolEdges,
    preclassifiedFiles: allCodeOrPyFiles
  });

  for (const route of routes) {
    const binding = mwResult.routeBindings.get(route.routeKey);
    if (!binding) continue;
    route.inheritedMiddlewareIds = binding.inheritedMiddlewareIds;
    route.bypassedMiddlewareIds = binding.bypassedMiddlewareIds;
    if (binding.bypassReason) route.bypassReason = binding.bypassReason;

    if (
      !route.authGuardValid &&
      binding.inheritedMiddlewareIds.length > 0 &&
      !binding.bypassReason
    ) {
      route.authVerdict = 'MIDDLEWARE_INHERITED';
      route.authGuardValid = true;
      route.hasAuthGuard = true;
    }
  }

  routes.sort(
    (a, b) =>
      a.path.localeCompare(b.path) ||
      a.method.localeCompare(b.method) ||
      a.filePath.localeCompare(b.filePath)
  );

  const guardedPrefixes = new Set<string>();
  for (const r of routes) {
    if (r.authGuardValid && !PUBLIC_ROUTE_ALLOW_RE.test(r.path)) {
      guardedPrefixes.add(routePrefix(r.path));
    }
  }

  const unguardedSiblingRoutes = routes.filter((r) => {
    if (r.authGuardValid) return false;
    if (PUBLIC_ROUTE_ALLOW_RE.test(r.path)) return false;
    const prefix = routePrefix(r.path);
    return guardedPrefixes.has(prefix) && (prefix.startsWith('/api') || r.isAdminOrSensitive);
  });

  // Exported sanitizers excluding any security-theater stubs (e.g. identity-sanitizer)
  const exportedSanitizers: Record<string, string[]> = {};
  const SANITIZER_EXPORT_RE =
    /\bexport\s+(?:async\s+)?(?:function|const)\s+((?:sanitize|escape|validate|assert|isSafe|isAllowed|verify|check)[A-Za-z0-9_]*(?:Html|Url|Path|Redirect|Origin|Input|Host|Tenant|Owner)[A-Za-z0-9_]*)\b/g;

  for (const { rel, stripped } of codeFiles) {
    const foundSanitizers = new Set<string>();
    for (const sm of stripped.matchAll(SANITIZER_EXPORT_RE)) {
      const fnName = sm[1];
      if (!fnName) continue;
      if (stubAnalysis.stubKeys.has(makeStubKey(rel, fnName))) continue;
      foundSanitizers.add(fnName);
    }
    if (foundSanitizers.size > 0) {
      exportedSanitizers[rel] = [...foundSanitizers].sort();
    }
  }

  // Enforce MAX_HUB_FAN_IN cap accounting
  const fanInCounts = new Map<string, number>();
  for (const targets of Object.values(aliasResolution.importEdges)) {
    for (const tgt of targets) {
      fanInCounts.set(tgt, (fanInCounts.get(tgt) ?? 0) + 1);
    }
  }
  let hubFanInCapped = 0;
  for (const count of fanInCounts.values()) {
    if (count > FORGE_V4_LIMITS.MAX_HUB_FAN_IN) {
      hubFanInCapped += 1;
    }
  }

  // Guarantee zero stubbed (filePath, fnName) entries remain in authGuards
  const authGuards = [...authGuardFiles.entries()]
    .map(([name, fileSet]) => {
      const filteredFiles = [...fileSet]
        .filter((fp) => !stubAnalysis.stubKeys.has(makeStubKey(fp, name)))
        .sort();
      return { name, files: filteredFiles };
    })
    .filter((entry) => entry.files.length > 0)
    .sort((a, b) => a.name.localeCompare(b.name));

  const agenticSurface = extractAgenticCapabilityGraph(files, aliasResolution.symbolEdges, allCodeOrPyFiles);

  return {
    schemaVersion: '2.0.0',
    authGuards,
    globalSecurity,
    routes,
    paymentRoutes: routes.filter((r) => r.isPaymentRoute),
    dbLayers: [...dbLayers].sort(),
    unguardedSiblingRoutes,
    importEdges: aliasResolution.importEdges,
    packageImports: aliasResolution.packageImports,
    ...(Object.keys(exportedSanitizers).length > 0 ? { exportedSanitizers } : {}),
    aliasRules: aliasResolution.aliasRules,
    symbolEdges: aliasResolution.symbolEdges,
    barrelExports: aliasResolution.barrelExports,
    middlewareMounts: mwResult.mounts,
    matcherBypassHints: mwResult.hints,
    securityTheaterStubs: stubAnalysis.stubs,
    multiHopSanitizers: exportedSanitizers,
    envBindings,
    ...(opts?.dbSchema ? { dbSchema: opts.dbSchema } : {}),
    dbTableRefs,
    agenticSurface,
    externalOrMcpRefs,
    pythonFastApiDetected,
    truncationFlags: {
      aliasCyclesBroken: aliasResolution.truncationFlags.aliasCyclesBroken,
      barrelDepthCapped: aliasResolution.truncationFlags.barrelDepthCapped,
      unparseableMatchers: mwResult.unparseableMatchers,
      hubFanInCapped,
      symbolEdgesCapped: aliasResolution.truncationFlags.symbolEdgesCapped
    }
  };
}

const AGENTIC_QUICK_SIGNAL_RE =
  /(?:mcp|registerTool|\.tool\s*\(|createTool|defineTool|openai|anthropic|generateText|streamText|generateObject|streamObject|GoogleGenAI|getGenerativeModel|generateContent|langchain|ChatOpenAI|ChatAnthropic|vectorStore|similaritySearch|pinecone|qdrant|ragChunk|retrievedDoc|scrapeUrl|webhookPayload|emailBody|supportTicket|req\.body|req\.query|request\.json)/i;

function inferEnclosingFnName(lines: readonly string[], line1Based: number): string {
  const start = Math.max(0, line1Based - 1);
  const floor = Math.max(0, start - 35);
  for (let i = start; i >= floor; i--) {
    const line = lines[i] ?? '';
    const fnMatch =
      /(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/.exec(line) ??
      /(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>/.exec(
        line
      ) ??
      /(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/.exec(line);
    if (fnMatch?.[1]) return fnMatch[1];
  }
  return 'module';
}

function classifyToolSchemaKind(windowText: string): 'strict-bounded' | 'permissive-unbounded' | 'missing' {
  const hasPermissive =
    /\.passthrough\s*\(|z\.any\s*\(|z\.unknown\s*\(|z\.record\s*\(|additionalProperties\s*:\s*true|Record<\s*string\s*,\s*any\s*>|inputSchema\s*:\s*\{\s*\}/.test(
      windowText
    );
  if (hasPermissive) return 'permissive-unbounded';

  const hasSchema =
    /z\.object\s*\(|inputSchema\s*:|parameters\s*:|zodToJsonSchema|BaseModel\b/.test(windowText);
  if (!hasSchema) return 'missing';

  return 'strict-bounded';
}

function extractToolSideEffectSinks(windowText: string): TaintSinkKind[] {
  const sinks: TaintSinkKind[] = [];
  if (
    /\.(?:create|update|delete|upsert|insert|updateMany|deleteMany)\s*\(|\$executeRaw|\b(?:INSERT\s+INTO|UPDATE\s+[a-z_]+|DELETE\s+FROM)\b/i.test(
      windowText
    )
  ) {
    sinks.push('mcp-db-write');
  }
  if (/\bstripe\b|\b(?:refund|payout|createCharge|billing|subscription|transferFunds)\b/i.test(windowText)) {
    sinks.push('mcp-payment');
  }
  if (/\b(?:exec|execSync|execFile|spawn|spawnSync|os\.system|subprocess\.(?:run|Popen))\s*\(/.test(windowText)) {
    sinks.push('mcp-shell');
  }
  if (/\b(?:writeFile|writeFileSync|unlink|unlinkSync|rmSync|renameSync|mkdirSync)\b/.test(windowText)) {
    sinks.push('mcp-fs-write');
  }
  if (/\bfetch\s*\(|axios\.(?:post|put|patch)|http\.request\s*\(/i.test(windowText)) {
    sinks.push('mcp-outbound-exfil');
  }
  if (/\b(?:process\.env|os\.environ|getSecret)\b/.test(windowText)) {
    sinks.push('mcp-secret-read');
  }
  return sinks;
}

/**
 * Pure, P7-safe extractor producing `AgenticCapabilityGraph` (`untrustedInputs`, `llmCalls`,
 * and strictly per-tool-definition `mcpTools`) for `buildAppContextGraphV2` and `ForgeOverlord v2`.
 */
export function extractAgenticCapabilityGraph(
  files: readonly RepoFileEntry[],
  symbolEdges: readonly SymbolBindingEdge[] = [],
  preclassifiedFiles?: ReadonlyArray<{ rel: string; text: string; stripped: string; isPy: boolean }>
): AgenticCapabilityGraph {
  const untrustedInputs: AgenticCapabilityGraph['untrustedInputs'] = [];
  const llmCalls: AgenticCapabilityGraph['llmCalls'] = [];
  const mcpTools: AgenticCapabilityGraph['mcpTools'] = [];

  const packagesByNormFile = new Map<string, Set<string>>();
  for (const edge of symbolEdges) {
    if (!edge.targetPackage) continue;
    const nf = normalizePosixPath(edge.fromFile);
    let set = packagesByNormFile.get(nf);
    if (!set) {
      set = new Set<string>();
      packagesByNormFile.set(nf, set);
    }
    set.add(edge.targetPackage.toLowerCase());
  }

  const inputSpecs: Array<{ kind: TaintSourceKind; re: RegExp }> = [
    { kind: 'agent-rag-chunk', re: /\b(?:vectorStore|similaritySearch|pinecone|qdrant|weaviate|chroma|ragChunks?|retrievedDocs?|knowledgeBase\.search|embeddings\.query)\b/g },
    { kind: 'agent-web-fetch', re: /\b(?:scrapeUrl|crawlPage|webSearch|browseUrl|cheerio\.load)\b|\bfetch\s*\(/g },
    { kind: 'agent-webhook-text', re: /\b(?:webhookPayload|webhookBody|slackEvent|githubEvent|stripeEvent)\b/g },
    { kind: 'agent-email-ticket', re: /\b(?:emailBody|ticketBody|inboundEmail|supportTicket)\b/g },
    { kind: 'agent-db-user-text', re: /\b(?:userPrompt|userComment|userBio|ticket\.description|issue\.body)\b/g },
    { kind: 'http-body', re: /\b(?:req\.body|request\.json\s*\(|c\.req\.json\s*\(|formData\s*\()/g },
    { kind: 'http-param', re: /\b(?:req\.query|req\.params|searchParams\.get\s*\()/g }
  ];

  const llmSpecs: Array<{ provider: string; re: RegExp }> = [
    { provider: 'openai', re: /\b(?:openai\.(?:chat\.completions|responses)\.create|new\s+OpenAI)\b/g },
    { provider: 'anthropic', re: /\b(?:anthropic\.messages\.create|new\s+Anthropic)\b/g },
    { provider: 'gemini', re: /\b(?:GoogleGenAI|getGenerativeModel|models\.generateContent)\b/g },
    { provider: 'ai-sdk', re: /\b(?:generateText|streamText|generateObject|streamObject)\s*\(/g },
    { provider: 'langchain', re: /\b(?:ChatOpenAI|ChatAnthropic|PromptTemplate)\b/g }
  ];

  const scanEntries: ReadonlyArray<{ rel: string; text: string; stripped: string; isPy: boolean }> =
    preclassifiedFiles ??
    (() => {
      const out: Array<{ rel: string; text: string; stripped: string; isPy: boolean }> = [];
      for (const file of files) {
        const normPath = normalizePosixPath(file.relPath);
        if (TEST_OR_AUDITOR_RE.test(normPath)) continue;
        const isCode = CODE_EXT_RE.test(normPath);
        const isPy = PY_EXT_RE.test(normPath);
        if (!isCode && !isPy) continue;
        const raw = file.readText();
        if (!raw || !AGENTIC_QUICK_SIGNAL_RE.test(raw)) continue;
        out.push({ rel: normPath, text: raw, stripped: isCode ? getStrippedCode(file) : raw, isPy });
      }
      return out;
    })();

  for (const entry of scanEntries) {
    const normPath = entry.rel;
    const raw = entry.text;
    const isPy = entry.isPy;
    if (!raw || !AGENTIC_QUICK_SIGNAL_RE.test(raw)) continue;

    const stripped = entry.stripped;
    const lines = stripped.split(/\r?\n/);
    const fileStartInputs = untrustedInputs.length;

    // 1. Untrusted inputs
    for (const spec of inputSpecs) {
      spec.re.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = spec.re.exec(stripped)) !== null) {
        const line = findLineNumber(stripped, m.index);
        untrustedInputs.push({
          filePath: normPath,
          fnName: inferEnclosingFnName(lines, line),
          line,
          sourceKind: spec.kind
        });
        if (untrustedInputs.length - fileStartInputs >= 32) break;
      }
    }
    const fileHasUntrustedInput = untrustedInputs.length > fileStartInputs;
    const filePkgs = packagesByNormFile.get(normPath);

    // 2. LLM calls
    for (const spec of llmSpecs) {
      spec.re.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = spec.re.exec(stripped)) !== null) {
        const line = findLineNumber(stripped, m.index);
        const callEnd = stripped.indexOf(')', m.index + m[0].length);
        const callSnippet = stripped.slice(
          m.index,
          callEnd > m.index ? Math.min(stripped.length, callEnd + 240) : Math.min(stripped.length, m.index + 320)
        );
        let provider = spec.provider;
        if (provider === 'ai-sdk' && filePkgs) {
          if (filePkgs.has('@ai-sdk/openai')) provider = 'openai';
          else if (filePkgs.has('@ai-sdk/anthropic')) provider = 'anthropic';
          else if (filePkgs.has('@ai-sdk/google')) provider = 'gemini';
        }
        const acceptsTaintedPrompt =
          fileHasUntrustedInput ||
          /\b(?:prompt|messages|input|query|chunk|body|userText|userPrompt|context|content)\b/i.test(callSnippet);
        llmCalls.push({
          filePath: normPath,
          fnName: inferEnclosingFnName(lines, line),
          line,
          provider,
          acceptsTaintedPrompt
        });
      }
    }

    // 3. Per-tool MCP definitions (isolated window per individual tool; NEVER file-wide readOnlyHint!)
    const seenToolAt = new Set<string>();
    const addMcpToolFromWindow = (toolName: string, offset: number, windowText: string) => {
      const line = findLineNumber(stripped, offset);
      const dedupeKey = `${toolName}::${line}`;
      if (seenToolAt.has(dedupeKey)) return;
      seenToolAt.add(dedupeKey);

      const readOnlyHint = /\breadOnlyHint\s*:\s*true\b/i.test(windowText);
      const schemaKind = classifyToolSchemaKind(windowText);
      const sideEffectSinks = extractToolSideEffectSinks(windowText);
      const usesServerBoundTenantId =
        /\b(?:session|auth|ctx|context)\.(?:user\.)?(?:tenantId|orgId|organizationId|accountId|workspaceId|userId)\b|\bserverTenantId\b|\bgetServerSession\b/.test(
          windowText
        );
      const usesLlmSuppliedTenantId =
        /\b(?:args|input|params)\.(?:tenantId|orgId|organizationId|accountId|workspaceId|userId)\b|(?:async\s+)?\(\s*\{[^}]*\b(?:tenantId|orgId|organizationId|accountId|workspaceId)\b[^}]*\}\s*(?::|=>)/.test(
          windowText
        );
      const hasApprovalGate =
        /\b(?:requireApproval|humanApproval|confirmAction|requestConfirmation|approvalToken|elicitation)\b/i.test(
          windowText
        );

      mcpTools.push({
        filePath: normPath,
        toolName,
        line,
        readOnlyHint,
        schemaKind,
        sideEffectSinks,
        usesServerBoundTenantId,
        usesLlmSuppliedTenantId,
        hasApprovalGate
      });
    };

    const sdkToolRe =
      /\b(?:server|mcp|mcpServer)\.(?:tool|registerTool)\s*\(\s*['"`]([A-Za-z0-9_.:-]+)['"`]/g;
    let tm: RegExpExecArray | null;
    while ((tm = sdkToolRe.exec(stripped)) !== null) {
      const toolName = tm[1]!;
      const openParen = stripped.indexOf('(', tm.index);
      const windowText =
        openParen >= 0
          ? extractDelimitedWindow(stripped, openParen, '(', ')', 2500)
          : stripped.slice(tm.index, tm.index + 1200);
      addMcpToolFromWindow(toolName, tm.index, windowText);
    }

    const objToolRe = /(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:tool|createTool|defineTool)\s*\(/g;
    while ((tm = objToolRe.exec(stripped)) !== null) {
      const openParen = stripped.indexOf('(', tm.index);
      const windowText =
        openParen >= 0
          ? extractDelimitedWindow(stripped, openParen, '(', ')', 2500)
          : stripped.slice(tm.index, tm.index + 1200);
      const explicitName = /\bname\s*:\s*['"`]([A-Za-z0-9_.:-]+)['"`]/.exec(windowText)?.[1];
      addMcpToolFromWindow(explicitName ?? tm[1]!, tm.index, windowText);
    }

    if (isPy) {
      const pyToolRe = /@(?:mcp|server|app)\.tool(?:\([^)]*\))?\s*\r?\n\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/g;
      while ((tm = pyToolRe.exec(stripped)) !== null) {
        const toolName = tm[1]!;
        const nextDeco = stripped.indexOf('@', tm.index + tm[0].length);
        const windowText = stripped.slice(
          tm.index,
          nextDeco > tm.index ? Math.min(nextDeco, tm.index + 2500) : tm.index + 2000
        );
        addMcpToolFromWindow(toolName, tm.index, windowText);
      }
    }
  }

  return { untrustedInputs, llmCalls, mcpTools };
}

/**
 * Backward-compatible alias for `buildAppContextGraphV2(files)`.
 */
export function buildAppContextGraph(files: readonly RepoFileEntry[]): ArcContextGraphV2 {
  return buildAppContextGraphV2(files);
}

/**
 * Resolves exported sanitizer/guard helper names imported by `filePath` (up to 1 hop
 * across `appContext.importEdges` -> `appContext.exportedSanitizers`).
 * Zero Node builtins (P7 browser/Worker safe).
 */
export function getImportedSanitizersForFile(
  filePath: string,
  appContext?: AppContextGraph
): string[] {
  if (!appContext?.importEdges || !appContext.exportedSanitizers) return [];
  const norm = normalizePosixPath(filePath);
  const targets = appContext.importEdges[norm] ?? [];
  if (targets.length === 0) return [];
  const names = new Set<string>();
  for (const target of targets) {
    const exported = appContext.exportedSanitizers[target];
    if (!exported) continue;
    for (const fn of exported) names.add(fn);
  }
  return [...names];
}

const MAX_SUMMARY_BYTES = 64 * 1024;

/**
 * Produces a lightweight, path-free summary of ArcContext v2 (`<= 64 KB` hard cap)
 * safe for persistence on AuditReport JSON and rendering in Desktop & Cloud Findings Browser.
 */
export function summarizeAppContextV2(
  graph: ArcContextGraphV2 | AppContextGraph
): AppContextSummaryV2 {
  const importEdgeCount = Object.values(graph.importEdges ?? {}).reduce(
    (sum, targets) => sum + targets.length,
    0
  );
  const uniquePackages = new Set<string>();
  for (const pkgs of Object.values(graph.packageImports ?? {})) {
    for (const pkg of pkgs) uniquePackages.add(pkg);
  }

  const v2 = graph as Partial<ArcContextGraphV2>;
  const authVerdictCounts: Partial<Record<AuthGuardVerdict, number>> = {};
  for (const r of graph.routes) {
    const verdict = (r as Partial<AppContextRouteV2>).authVerdict;
    if (verdict) {
      authVerdictCounts[verdict] = (authVerdictCounts[verdict] ?? 0) + 1;
    }
  }

  const dbTables = v2.dbSchema ? Object.values(v2.dbSchema.tables) : [];
  const rlsGapTableCount = dbTables.filter(
    (t) => !t.rlsEnabled || t.rlsExplicitlyDisabled || t.rlsPolicies.length === 0
  ).length;

  const mcpTools = v2.agenticSurface?.mcpTools ?? [];

  const summary: AppContextSummaryV2 = {
    schemaVersion: '2.0.0',
    authGuards: graph.authGuards.slice(0, 20).map((g) => ({
      name: g.name,
      fileCount: g.files.length
    })),
    globalSecurity: {
      hasGlobalHelmet: graph.globalSecurity.hasGlobalHelmet,
      hasGlobalRateLimit: graph.globalSecurity.hasGlobalRateLimit,
      hasEdgeHeadersFile: graph.globalSecurity.hasEdgeHeadersFile,
      hasEdgeCsp: graph.globalSecurity.hasEdgeCsp,
      hasEdgeHsts: graph.globalSecurity.hasEdgeHsts,
      hasCorsAllowlist: graph.globalSecurity.hasCorsAllowlist,
      configFileCount: graph.globalSecurity.configFiles.length
    },
    totalRoutes: graph.routes.length,
    paymentRoutes: graph.paymentRoutes.slice(0, 20).map((r) => ({
      method: r.method,
      path: r.path,
      hasAuthGuard: r.hasAuthGuard
    })),
    dbLayers: [...graph.dbLayers].slice(0, 16),
    unguardedSiblingRoutes: graph.unguardedSiblingRoutes.slice(0, 20).map((r) => ({
      method: r.method,
      path: r.path,
      isAdminOrSensitive: r.isAdminOrSensitive
    })),
    ...(importEdgeCount > 0 ? { importEdgeCount } : {}),
    ...(uniquePackages.size > 0 ? { importedPackageCount: uniquePackages.size } : {}),
    aliasRuleCount: v2.aliasRules?.length ?? 0,
    middlewareCount: v2.middlewareMounts?.length ?? 0,
    matcherBypassCount: v2.matcherBypassHints?.length ?? 0,
    securityTheaterStubCount: v2.securityTheaterStubs?.length ?? 0,
    schemaTableCount: dbTables.length,
    rlsGapTableCount,
    rscClosureLeakCount: (v2.routes ?? []).filter((r) =>
      (r as Partial<AppContextRouteV2>).capturedClosureVars?.some(
        (c) => c.originKind === 'env-secret' || c.originKind === 'db-row'
      )
    ).length,
    mcpToolCount: mcpTools.length,
    toxicAgenticChainCount: 0,
    authVerdictCounts,
    symbolProofCounts: {}
  };

  if (JSON.stringify(summary).length > MAX_SUMMARY_BYTES) {
    summary.authGuards = summary.authGuards.slice(0, 8);
    summary.paymentRoutes = summary.paymentRoutes.slice(0, 8);
    summary.unguardedSiblingRoutes = summary.unguardedSiblingRoutes.slice(0, 8);
  }

  return summary;
}

export function summarizeAppContextGraph(
  graph: ArcContextGraphV2 | AppContextGraph
): AppContextSummaryV2 {
  return summarizeAppContextV2(graph);
}
