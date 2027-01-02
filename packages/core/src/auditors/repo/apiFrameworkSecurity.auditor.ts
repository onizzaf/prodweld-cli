import { findTaintedSinkCalls, parseSourceFile, walkAst } from '../../analysis/astHelper.js';
import { getImportedSanitizersForFile } from '../../runner/appContextGraph.js';
import type { ArcContextGraphV2, AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import { graphqlTrpcSecurityChecks } from './checks/graphqlTrpcSecurityChecks.js';
import { openRedirectChecks } from './checks/openRedirectCheck.js';
import { getStrippedCode } from './lexingHelpers.js';
import { mergeRepoAuditorOutputs } from './mergedAuditorHelper.js';
import { getProductionFiles } from '../../runner/posixPathUtils.js';

const AUDITOR_ID = 'api-framework-security';
const CODE_EXT_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;
const SKIP_PATH_RE = /(?:^|\/)node_modules\/|\.(?:test|spec)\.[^/]+$|\.auditor\.ts$/i;

const CHILD_PROCESS_IMPORT_RE =
  /from\s+['"](?:node:)?child_process['"]|require\s*\(\s*['"](?:node:)?child_process['"]\s*\)/;
const SHELL_EXEC_CALL_RE = /(?<!\.)\b(?:exec|execSync)\s*\(/g;
const SPAWN_CALL_RE = /(?<!\.)\b(?:spawn|spawnSync)\s*\(/g;
const UNTRUSTED_INPUT_RE = /\b(?:req\.|request\.|searchParams|body\.|query\.|params\.)/;
const LOCAL_TOOL_PATH_RE =
  /^(?:(?:packages|apps|libs|modules)\/[^/]+\/)?(?:scripts|cli|bin|tools|tooling|generators|scaffolds|codemods)\/|^(?:[^/]+\/)?(?:scripts|cli|bin|tools|tooling|turbo\/generators)\/|(?:^|\/)(?:plopfile|gulpfile|gruntfile)\.[a-z]+$/i;
const SERVER_API_ROUTE_PATH_RE =
  /(?:^|\/)(?:api|routes|controllers|handlers|endpoints)\/|\/route\.[cm]?[jt]sx?$/i;
const DEV_SCAFFOLD_GENERATOR_RE =
  /(?:from\s+|require\s*\(\s*)['"](?:@turbo\/gen|plop|node-plop|hygen|yeoman-generator)['"]|\bplop\.setGenerator\s*\(/;

/**
 * True when an UPPER_SNAKE name is bound dynamically in the file (function parameter or assigned a
 * non-literal value such as `process.argv[2]`, `process.env.*`, or another variable).
 */
function isDynamicallyBoundConstantName(name: string, source: string): boolean {
  // Parameter in a function declaration, method, or arrow function
  const paramRe = new RegExp(
    `(?:\\bfunction(?:\\s+[A-Za-z_$][\\w$]*)?\\s*\\([^)]{0,240}\\b${name}\\b|\\([^)\\n]{0,240}\\b${name}\\b[^)\\n]{0,240}\\)\\s*(?::[^={;\\n]{1,80})?\\s*(?:=>|\\{))`
  );
  if (paramRe.test(source)) return true;

  // Declaration or assignment whose RHS is not a static string/number literal
  const assignRe = new RegExp(
    `(?:\\b(?:const|let|var)\\s+${name}\\s*(?::[^=\\n;]{1,80})?|\\b${name}\\s*)=(?!=)\\s*([^;\\n]+)`,
    'g'
  );
  const staticLiteralRe = /^(?:['"`][^'"`$]*['"`]|-?\d+(?:\.\d+)?)(?:\s+as\s+const)?\s*$/;
  let am: RegExpExecArray | null;
  while ((am = assignRe.exec(source)) !== null) {
    const rhs = (am[1] ?? '').trim();
    if (!staticLiteralRe.test(rhs)) return true;
  }
  return false;
}

/**
 * True when every `${...}` in an exec() call window is an UPPER_SNAKE constant (e.g. `${BASELINE_REF}`)
 * that is not dynamically bound in the file (never a parameter or runtime/argv/env assignment).
 */
function allInterpolationsAreConstants(win: string, source: string): boolean {
  const exprs: string[] = [];
  let i = win.indexOf('${');
  while (i >= 0) {
    let depth = 1;
    let j = i + 2;
    while (j < win.length && depth > 0) {
      if (win[j] === '{') depth++;
      else if (win[j] === '}') depth--;
      j++;
    }
    exprs.push(win.slice(i + 2, j - 1).trim());
    i = win.indexOf('${', j);
  }
  return (
    exprs.length > 0 &&
    exprs.every((e) => /^[A-Z][A-Z0-9_]*$/.test(e) && !isDynamicallyBoundConstantName(e, source))
  );
}
const TEMPLATE_INTERP_RE = /`[^`]*\$\{/;
const STRING_CONCAT_RE = /['"`]\s*\+|\+\s*['"`]/;

const FS_SINK_RE =
  /(?:\bfs\.(?:promises\.)?(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream)|(?<!\.)\b(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream)|res\.sendFile)\s*\(/g;
const FS_UNTRUSTED_ARG_RE =
  /\b(?:req\.params|req\.query|req\.body|searchParams\.get|params\.)/;
const PATH_BASENAME_RE = /\bpath\.basename\s*\(/;
const PATH_BOUNDARY_RE =
  /\bstartsWith\s*\([^)]*(?:path\.sep|resolvedRoot|baseDir|ALLOWED_FILES)|\bALLOWED_FILES\b/;

const GRAPHQL_SERVER_RE = /\b(?:new\s+ApolloServer|createYoga)\s*\(|\bmercurius\b/g;
const GRAPHQL_INTROSPECTION_TRUE_RE = /\bintrospection\s*:\s*true\b/;
const GRAPHQL_INTROSPECTION_GATED_RE = /NODE_ENV\s*!==\s*['"]production['"]/;
const GRAPHQL_LIMIT_RE = /\b(?:depthLimit|maxDepth|validationRules|costLimit|complexityLimit)\b/;

const TRPC_PUBLIC_MUTATION_RE = /\bpublicProcedure[\s\S]{0,200}\.mutation\s*\(/g;
const DB_MUTATION_RE =
  /\.(?:create|update|delete|upsert|insert)\s*\(|\bDELETE\s+FROM\b|\bUPDATE\s+\w+\s+SET\b|\bINSERT\s+INTO\b/i;
const TRPC_AUTH_RE = /\b(?:ctx\.session|ctx\.user|protectedProcedure|requireAuth)\b/;
const CRON_ROUTE_RE = /(?:^|\/)(?:api|routes)\/cron\//i;
const CRON_AUTH_RE = /\b(?:CRON_SECRET|authorization|verifyCron|x-vercel-cron-secret)\b/i;
const EXPRESS_ERROR_MW_RE =
  /\(\s*(?:err|error)\s*(?::[^,)]+)?,\s*(?:req|_req|request)\s*(?::[^,)]+)?,\s*(?:res|response)\s*(?::[^,)]+)?,\s*(?:next|_next)\s*(?::[^,)]+)?\s*\)\s*(?:=>|\{)/g;
const BODY_PARSER_ERR_RE = /\bSyntaxError\b|entity\.too\.large|\berr\.type\b|\berror\.type\b/;
const NON_HEADER_GUARD_NEXT_ERR_RE =
  /(?<!headersSent\)\s*(?:return\s+)?)\bnext\s*\(\s*(?:err|error)\s*\)/g;

// Wave F0: Express/Node /api/* routes falling through to HTML 404 or SPA index.html
const EXPRESS_API_ROUTE_RE =
  /\b(?:app|router)\.(?:get|post|put|patch|delete|use)\s*\(\s*['"]\/api(?:\/|['"])/;
const EXPRESS_HTML_FALLBACK_RE =
  /\b(?:app|router)\.(?:get|all|use)\s*\(\s*(?:['"]\*['"]|['"]\/\*['"]|\/\.\*\/|(?:async\s*)?\(\s*_?req\s*,\s*res\s*\))[\s\S]{0,280}(?:sendFile\s*\([^)]*index\.html|res\.status\s*\(\s*404\s*\)\.(?:send|type)\s*\([^)]*(?:<html|<h1|text\/html|html))/i;
const EXPRESS_API_JSON_404_GUARD_RE =
  /\b(?:app|router)\.(?:use|all)\s*\(\s*['"]\/api(?:\/\*|\*)?['"][\s\S]{0,220}404[\s\S]{0,120}\.json\s*\(|\b(?:req\.path|req\.originalUrl|req\.url)\s*\.startsWith\s*\(\s*['"]\/api(?:\/|['"])\s*\)[\s\S]{0,160}404[\s\S]{0,120}\.json\s*\(/;

// Wave G: Linear-time middleware-matcher-bypass standalone fallback
const NEXT_MIDDLEWARE_OR_PROXY_FILE_RE = /(?:^|\/)(?:src\/)?(?:middleware|proxy)\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;
const MW_AUTH_SIGNAL_RE =
  /\b(?:requireAuth|requireSession|requireAdmin|getServerSession|getUser|verifySession|verifyJwt|authenticateRequest|clerkMiddleware|auth\.protect|auth\.api\.getSession)\b|\b(?:NextResponse\.redirect|status\s*\(\s*40[13]\s*\)|new\s+Response\s*\([^)]*40[13])/i;
const NON_AUTH_MW_RE =
  /\b(?:rateLimit|rateLimiter|cors|helmet|compression|morgan|pinoHttp|logger|metrics|checkMetrics|telemetry|express\.json|express\.urlencoded|cookieParser)\b/i;
const EXPLICIT_AUTH_MW_NAME_RE =
  /\b(?:requireAuth|requireSession|requireAdmin|requireUser|authMiddleware|verifyAuth|ensureAuth|authenticate(?:Request)?|withAuth|protectRoute|clerkMiddleware)\b/i;
const PUBLIC_API_ROUTE_RE =
  /(?:^|\/)(?:health|healthz|ready|ping|login|logout|signin|signup|register|auth|callback|oauth|(?:[a-z0-9_-]*[-_])?webhooks?|public)(?:\/|$)/i;
const SENSITIVE_API_ROUTE_RE =
  /(?:^|\/)(?:admin|billing|checkout|payment|users|accounts|orders|invoices|settings|internal|secrets?|export)(?:\/|$)/i;
const ROUTE_LOCAL_AUTH_RE =
  /\b(?:requireAuth|requireSession|requireAdmin|requireUser|getServerSession|verifySession|verifyJwt|auth\.api\.getSession|supabase\.auth\.getUser|clerkMiddleware|auth\.protect|Depends\s*\()\b/;

// CISA KEV CVE-2026-152654 (CWE-288, signal 79): Alternate-path REST API auth bypass
const AUTH_BYPASS_NEXT_ACTION_PART =
  `(?:\\{\\s*(?:return\\s+)?(?:next|NextResponse\\.next)\\s*\\(|return\\s+(?:next|NextResponse\\.next)\\s*\\()`;
const AUTH_BYPASS_SUBSTRING_URL_RE = new RegExp(
  `\\bif\\s*\\([^)\\n]{0,180}(?:\\b(?:req\\.(?:url|originalUrl|path)|request\\.url|pathname)(?:\\.(?:toLowerCase|toUpperCase|trim)\\s*\\(\\s*\\))*\\s*(?:\\.includes\\s*\\(\\s*['"\`]\\/[^'"\`\\n]+['"\`]\\s*\\)|\\.indexOf\\s*\\(\\s*['"\`]\\/[^'"\`\\n]+['"\`]\\s*\\)\\s*(?:!==|!=|>=|>)\\s*-?1)|\\/(?!\\^)[^/\\n]*\\\\\\/[^/\\n]+\\/[a-z]*\\.test\\s*\\(\\s*(?:req\\.(?:url|originalUrl|path)|request\\.url|pathname)\\b[^)\\n]*\\))[^)\\n]{0,120}\\)\\s*${AUTH_BYPASS_NEXT_ACTION_PART}`
);
const AUTH_BYPASS_RAW_URL_PREFIX_RE = new RegExp(
  `\\bif\\s*\\([^)\\n]{0,180}\\b(?:req\\.(?:url|originalUrl)|request\\.url)(?:\\.(?:toLowerCase|toUpperCase|trim)\\s*\\(\\s*\\))*\\s*\\.startsWith\\s*\\(\\s*['"\`]\\/[^'"\`\\n]+['"\`]\\s*\\)[^)\\n]{0,120}\\)\\s*${AUTH_BYPASS_NEXT_ACTION_PART}`
);
const AUTH_BYPASS_OVERRIDE_HEADER_RE =
  /['"`](?:x-original-url|x-rewrite-url|x-http-method-override)['"`]/gi;
const OVERRIDE_HEADER_REJECT_WINDOW_RE =
  /\b(?:status\s*\(\s*40[03]\b|sendStatus\s*\(\s*40[03]\b|status\s*:\s*40[03]\b|throw\s+new\b|delete\s+[A-Za-z_$][\w$.]*headers)/i;
const PATH_CANONICALIZATION_GUARD_RE =
  /\b(?:path\.posix\.normalize|path\.normalize|canonicalPath|normalizePath|decodeURIComponent)\b|\.\.\s*['"`]\)|(?:includes|indexOf)\s*\(\s*['"`]\.\.['"`]\s*\)|\/[^/\n]*\\\.\\\.[^/\n]*\/[a-z]*\.test\s*\(/;

function linearMatcherCoversPath(rawPattern: string, routePath: string): boolean {
  const p = rawPattern.trim();
  const route = routePath.startsWith('/') ? routePath : `/${routePath}`;
  if (!p) return false;
  if (p === '/' || p === '/*' || p === '/:path*' || p === '/(.*)') return true;

  // Next.js negative lookahead catch-all: /((?!_next|login|api/health).*)
  const negLookahead = /^\/\(\(\?!([^)]+)\)\.\*\)$/.exec(p);
  if (negLookahead?.[1]) {
    const excluded = negLookahead[1]
      .split('|')
      .map((s) => s.trim().replace(/^\^?\/?/, '/').replace(/\$$/, ''))
      .filter(Boolean);
    return !excluded.some((ex) => route === ex || route.startsWith(ex.endsWith('/') ? ex : `${ex}/`) || route.startsWith(ex));
  }

  const wildcardIdx = p.indexOf('/:');
  const starIdx = p.indexOf('*');
  const parenIdx = p.indexOf('(');
  const cutIndices = [wildcardIdx, starIdx, parenIdx].filter((i) => i >= 0);
  if (cutIndices.length > 0) {
    const prefix = p.slice(0, Math.min(...cutIndices)).replace(/\/+$/, '');
    if (!prefix) return true;
    return route === prefix || route.startsWith(`${prefix}/`);
  }
  const cleanExact = p.replace(/\/+$/, '') || '/';
  return route === cleanExact;
}

function extractNextConfigMatchers(text: string): string[] {
  const configMatch = /\bexport\s+const\s+config\s*=\s*\{([\s\S]{0,600}?)\}/m.exec(text);
  if (!configMatch?.[1]) return [];
  const matcherField = /\bmatcher\s*:\s*(\[[\s\S]*?\]|['"`][^'"`]+['"`])/m.exec(configMatch[1]);
  if (!matcherField?.[1]) return [];
  const patterns: string[] = [];
  for (const m of matcherField[1].matchAll(/['"]([^'"]+)['"]/g)) {
    if (m[1]) patterns.push(m[1]);
  }
  return patterns;
}

function findLineNumber(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

function isCommentLine(content: string, index: number): boolean {
  const lineStart = content.lastIndexOf('\n', index - 1) + 1;
  const prefix = content.slice(lineStart, index).trimStart();
  return prefix.startsWith('//') || prefix.startsWith('*') || prefix.startsWith('/*');
}

function extractCallWindow(source: string, openParenIdx: number, maxLen = 600): string {
  const limit = Math.min(source.length, openParenIdx + maxLen);
  let depth = 0;
  let quote: string | null = null;
  let i = openParenIdx;

  while (i < limit) {
    const ch = source[i]!;
    if (quote) {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === quote) quote = null;
      i++;
      continue;
    }
    if (ch === '\'' || ch === '"' || ch === '`') {
      quote = ch;
      i++;
      continue;
    }
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) return source.slice(openParenIdx, i + 1);
    }
    i++;
  }

  return source.slice(openParenIdx, limit);
}

const SYNC_SUBPROCESS_CALL_RE = /\b(?:execFileSync|execSync|spawnSync)\s*\(/;
const SYNC_SUBPROCESS_NAMES = new Set(['execFileSync', 'execSync', 'spawnSync']);
const HTTP_ROUTE_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'all', 'use']);
const HTTP_EXPORT_NAMES = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);
const HTTP_RECEIVER_NAMES = new Set(['app', 'router', 'server', 'fastify', 'hono']);

function detectSyncSubprocessInHttpHandler(
  raw: string,
  normPath: string
): { index: number; evidence: string } | null {
  if (LOCAL_TOOL_PATH_RE.test(normPath) || DEV_SCAFFOLD_GENERATOR_RE.test(raw)) return null;
  if (!CHILD_PROCESS_IMPORT_RE.test(raw) || !SYNC_SUBPROCESS_CALL_RE.test(raw)) return null;

  const parsed = parseSourceFile(normPath, raw);
  if (!parsed) return null;
  const { sourceFile, ts } = parsed;

  const handlerBodies: any[] = [];
  const isResCallPresent = (node: any): boolean => {
    let found = false;
    walkAst(ts, node, (sub: any) => {
      if (found || !ts.isCallExpression(sub)) return;
      const expr = sub.expression;
      if (
        ts.isPropertyAccessExpression(expr) &&
        ts.isIdentifier(expr.expression) &&
        /^(?:res|response)$/.test(expr.expression.text) &&
        /^(?:end|json|send|writeHead|status)$/.test(expr.name.text)
      ) {
        found = true;
      }
    });
    return found;
  };

  walkAst(ts, sourceFile, (node: any) => {
    if (ts.isCallExpression(node)) {
      const expr = node.expression;
      if (
        ts.isPropertyAccessExpression(expr) &&
        ts.isIdentifier(expr.expression) &&
        HTTP_RECEIVER_NAMES.has(expr.expression.text) &&
        HTTP_ROUTE_METHODS.has(expr.name.text)
      ) {
        for (const arg of node.arguments.slice(1)) {
          if (ts.isArrowFunction(arg) || ts.isFunctionExpression(arg)) {
            handlerBodies.push(arg.body);
          }
        }
      } else if (
        ((ts.isIdentifier(expr) && expr.text === 'createServer') ||
          (ts.isPropertyAccessExpression(expr) && expr.name.text === 'createServer')) &&
        node.arguments.length >= 1
      ) {
        const lastArg = node.arguments[node.arguments.length - 1];
        if (ts.isArrowFunction(lastArg) || ts.isFunctionExpression(lastArg)) {
          handlerBodies.push(lastArg.body);
        }
      }
    } else if (ts.isFunctionDeclaration(node) && node.body) {
      const name = node.name?.text ?? '';
      const isExported = Boolean(
        node.modifiers?.some((m: any) => m.kind === ts.SyntaxKind.ExportKeyword)
      );
      if (isExported && HTTP_EXPORT_NAMES.has(name)) {
        handlerBodies.push(node.body);
      } else if (node.parameters.length >= 2 && isResCallPresent(node.body)) {
        const p0 = ts.isIdentifier(node.parameters[0]?.name) ? node.parameters[0].name.text : '';
        const p1 = ts.isIdentifier(node.parameters[1]?.name) ? node.parameters[1].name.text : '';
        if (/^_?(?:req|request)$/.test(p0) && /^_?(?:res|response)$/.test(p1)) {
          handlerBodies.push(node.body);
        }
      }
    } else if (
      (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) &&
      node.parameters.length >= 2 &&
      node.body &&
      isResCallPresent(node.body)
    ) {
      const p0 = ts.isIdentifier(node.parameters[0]?.name) ? node.parameters[0].name.text : '';
      const p1 = ts.isIdentifier(node.parameters[1]?.name) ? node.parameters[1].name.text : '';
      if (/^_?(?:req|request)$/.test(p0) && /^_?(?:res|response)$/.test(p1)) {
        handlerBodies.push(node.body);
      }
    }
  });

  for (const body of handlerBodies) {
    let hit: { index: number; evidence: string } | null = null;
    walkAst(ts, body, (sub: any) => {
      if (hit || !ts.isCallExpression(sub)) return;
      const expr = sub.expression;
      const callee = ts.isIdentifier(expr)
        ? expr.text
        : ts.isPropertyAccessExpression(expr)
          ? expr.name.text
          : '';
      if (SYNC_SUBPROCESS_NAMES.has(callee)) {
        const start = sub.getStart(sourceFile);
        hit = {
          index: start,
          evidence: raw.slice(start, Math.min(raw.length, sub.getEnd())).replace(/\s+/g, ' ').slice(0, 120)
        };
      }
    });
    if (hit) return hit;
  }
  return null;
}

const SIBLING_AUTH_GUARD_RE =
  /\b(?:requireAuth|requireSession|requireAdmin|requireOperator|authenticate|verifySession|checkAuth|isAuthorized|ensureAuth)\b|\bstatus\s*\(\s*40[13]\s*\)|\bwriteHead\s*\(\s*40[13]\b/;
const ROUTER_WIDE_AUTH_RE =
  /\b(?:app|router)\.use\s*\(\s*(?:['"]\/api(?:\/[^'"]*)?['"]\s*,\s*)?(?:requireAuth|requireSession|requireAdmin|requireOperator|authenticate|verifySession|checkAuth|isAuthorized|ensureAuth)\b/;
const EXPRESS_ROUTE_DECL_RE =
  /\b(?:app|router)\.(get|post|put|patch|delete)\s*\(\s*['"](\/api\/[^'"]+)['"]/gi;
const NODE_DISPATCH_ROUTE_RE =
  /\b(?:req\.)?method\s*===\s*['"](GET|POST|PUT|PATCH|DELETE)['"]\s*&&\s*(?:url\.)?pathname\s*===\s*['"](\/api\/[^'"]+)['"]/gi;
const STATUS_SUFFIX_RE = /\/(?:status|progress|jobs|state|poll|result)\/?$/i;

function posixDirname(p: string): string {
  const clean = p.replace(/\/+$/, '');
  const idx = clean.lastIndexOf('/');
  return idx <= 0 ? '/' : clean.slice(0, idx);
}

function extractRouteBlock(source: string, startIdx: number): string {
  const openBrace = source.indexOf('{', startIdx);
  if (openBrace === -1 || openBrace - startIdx > 180) {
    return source.slice(startIdx, Math.min(source.length, startIdx + 240));
  }
  let depth = 0;
  const limit = Math.min(source.length, openBrace + 1200);
  for (let i = openBrace; i < limit; i++) {
    const ch = source[i];
    if (ch === '{') depth++;
    else if (ch === '}') {
      depth--;
      if (depth === 0) return source.slice(startIdx, i + 1);
    }
  }
  return source.slice(startIdx, limit);
}

function detectUnauthenticatedSiblingStatusRoute(
  stripped: string
): { index: number; evidence: string } | null {
  if (!stripped.includes('/api/') || !SIBLING_AUTH_GUARD_RE.test(stripped)) return null;
  if (ROUTER_WIDE_AUTH_RE.test(stripped)) return null;

  const routes: Array<{ method: string; path: string; index: number; block: string }> = [];
  for (const re of [EXPRESS_ROUTE_DECL_RE, NODE_DISPATCH_ROUTE_RE]) {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(stripped)) !== null) {
      const method = (m[1] ?? '').toUpperCase();
      const routePath = (m[2] ?? '').replace(/\/+$/, '');
      if (!method || !routePath) continue;
      routes.push({
        method,
        path: routePath,
        index: m.index,
        block: extractRouteBlock(stripped, m.index)
      });
    }
  }
  if (routes.length < 2) return null;

  const guardedMutations = routes.filter(
    (r) =>
      (r.method === 'POST' || r.method === 'PUT' || r.method === 'PATCH' || r.method === 'DELETE') &&
      SIBLING_AUTH_GUARD_RE.test(r.block)
  );
  if (guardedMutations.length === 0) return null;

  for (const r of routes) {
    if (r.method !== 'GET' || !STATUS_SUFFIX_RE.test(r.path)) continue;
    if (PUBLIC_API_ROUTE_RE.test(r.path)) continue;
    if (SIBLING_AUTH_GUARD_RE.test(r.block)) continue;
    const getDir = posixDirname(r.path);
    const hasGuardedSibling = guardedMutations.some(
      (mut) => r.path.startsWith(`${mut.path}/`) || (posixDirname(mut.path) === getDir && mut.path !== r.path)
    );
    if (hasGuardedSibling) {
      return { index: r.index, evidence: r.block.replace(/\s+/g, ' ').slice(0, 120) };
    }
  }
  return null;
}

export const auditor: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcConduit — API, Command/Path Injection, GraphQL, tRPC & Cron Auditor',
  description:
    'Detects shell command injection, filesystem path traversal, unbounded GraphQL servers with production introspection, and unprotected tRPC mutations or cron endpoints.',
  bugClasses: [
    'command-injection-shell-exec',
    'path-traversal-fs-sink',
    'graphql-introspection-or-depth-unbounded',
    'unprotected-trpc-or-cron-endpoint',
    'api-middleware-html-error-leak',
    'api-html-404-fallback',
    'middleware-matcher-bypass',
    'http-handler-sync-subprocess-block',
    'unauthenticated-sibling-status-route',
    ...graphqlTrpcSecurityChecks.bugClasses,
    ...openRedirectChecks.bugClasses
  ],
  async run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    // 0. Wave G: Middleware matcher bypasses (prefer ArcContextGraphV2.matcherBypassHints when populated;
    //    fallback to linear-time standalone middleware/route inspection otherwise).
    const arcV2 = ctx.appContext as Partial<ArcContextGraphV2> | undefined;
    if (arcV2?.matcherBypassHints && arcV2.matcherBypassHints.length > 0) {
      checksEvaluated++;
      const seenHint = new Set<string>();
      for (const hint of arcV2.matcherBypassHints) {
        if (PUBLIC_API_ROUTE_RE.test(hint.routePath)) continue;
        const key = `${hint.middlewareId}::${hint.routeKey}`;
        if (seenHint.has(key)) continue;
        seenHint.add(key);
        const isCritical =
          hint.reason === 'MOUNTED_AFTER_ROUTE' ||
          hint.reason === 'EARLY_NEXT_CALL' ||
          SENSITIVE_API_ROUTE_RE.test(hint.routePath);
        findings.push({
          id: `middleware-matcher-bypass-${hint.routeFile}-${hint.routeLine}`,
          auditorId: AUDITOR_ID,
          bugClass: 'middleware-matcher-bypass',
          severity: isCritical ? 'P0' : 'P1',
          title: `Route ${hint.routeMethod} ${hint.routePath} bypasses auth middleware (${hint.reason})`,
          detail:
            'Middleware matcher scope, mount order, or early next() execution allows requests to reach this route without passing through the auth middleware.',
          evidence: hint.evidence.slice(0, 140),
          filePath: hint.routeFile,
          line: hint.routeLine,
          recommendation:
            'Include the route prefix in the middleware matcher (Next.js middleware.ts/proxy.ts), mount auth middleware before all protected routes, and enforce route-level auth guards inside handlers.'
        });
      }
    } else if (!arcV2 || arcV2.schemaVersion !== '2.0.0') {
      // Standalone linear-time fallback
      const nextMiddlewares: Array<{ filePath: string; matchers: string[]; earlyNext: boolean }> = [];
      const nextApiRoutes: Array<{ filePath: string; routePath: string; hasOwnAuth: boolean }> = [];

      for (const file of getProductionFiles(ctx)) {
        const normPath = file.relPath.replace(/\\/g, '/');
        if (SKIP_PATH_RE.test(normPath) || !CODE_EXT_RE.test(normPath)) continue;
        const rawText = file.readText();
        if (!rawText) continue;
        const text = getStrippedCode(file);

        if (NEXT_MIDDLEWARE_OR_PROXY_FILE_RE.test(normPath) && MW_AUTH_SIGNAL_RE.test(text)) {
          const matchers = extractNextConfigMatchers(text);
          const authIdx = text.search(MW_AUTH_SIGNAL_RE);
          let earlyNext = false;
          if (authIdx >= 0) {
            const nextReturnRe = /\breturn\s+NextResponse\.next\s*\(/g;
            let nr: RegExpExecArray | null;
            while ((nr = nextReturnRe.exec(text)) !== null) {
              if (nr.index >= authIdx) break;
              const prefixWindow = text.slice(Math.max(0, nr.index - 140), nr.index);
              if (!/\bif\s*\([^)]*\)\s*(?:\{\s*)?$/.test(prefixWindow.trimEnd())) {
                earlyNext = true;
                break;
              }
            }
          }
          nextMiddlewares.push({ filePath: normPath, matchers, earlyNext });
        }

        const appApiMatch = /^(?:src\/)?app(\/api\/.+)\/route\.[a-z]+$/i.exec(normPath);
        const pagesApiMatch = /^(?:src\/)?pages(\/api\/.+)\.[a-z]+$/i.exec(normPath);
        const routePath = (appApiMatch?.[1] ?? pagesApiMatch?.[1])?.replace(/\/index$/i, '');
        if (routePath && !PUBLIC_API_ROUTE_RE.test(routePath)) {
          nextApiRoutes.push({
            filePath: normPath,
            routePath,
            hasOwnAuth: ROUTE_LOCAL_AUTH_RE.test(text)
          });
        }

        // Express / Hono / Fastify MOUNTED_AFTER_ROUTE & EARLY_NEXT_CALL
        if (/\b(?:app|router)\.(?:use|get|post|put|patch|delete)\s*\(/.test(text)) {
          let firstAuthMount: { prefix: string; line: number; name: string } | null = null;
          const mountedRoutes: Array<{ method: string; path: string; line: number; guarded: boolean }> = [];

          for (const m of text.matchAll(
            /\b(?:app|router)\.(use|get|post|put|patch|delete)\s*\(\s*([^;)\n]{1,220})/g
          )) {
            const verb = m[1]!.toLowerCase();
            const argsStr = m[2] ?? '';
            const line = findLineNumber(text, m.index ?? 0);
            const pathArgMatch = /^['"]([^'"]+)['"]/.exec(argsStr.trim());
            const mountedPath = pathArgMatch?.[1];

            if (verb === 'use') {
              if (NON_AUTH_MW_RE.test(argsStr) && !EXPLICIT_AUTH_MW_NAME_RE.test(argsStr)) {
                continue;
              }
              if (EXPLICIT_AUTH_MW_NAME_RE.test(argsStr)) {
                const prefix = mountedPath && mountedPath.startsWith('/') ? mountedPath : '/';
                if (!firstAuthMount) {
                  firstAuthMount = { prefix, line, name: argsStr.slice(0, 50).trim() };
                }
              }
            } else if (mountedPath && mountedPath.startsWith('/')) {
              const callOpenIdx = text.indexOf('(', m.index ?? 0);
              const callWin = callOpenIdx >= 0 ? extractCallWindow(text, callOpenIdx, 600) : argsStr;
              const hasRouteAuth =
                EXPLICIT_AUTH_MW_NAME_RE.test(argsStr) ||
                ROUTE_LOCAL_AUTH_RE.test(callWin);
              mountedRoutes.push({
                method: verb.toUpperCase(),
                path: mountedPath,
                line,
                guarded: hasRouteAuth
              });
            }
          }

          if (firstAuthMount) {
            for (const r of mountedRoutes) {
              if (r.guarded || PUBLIC_API_ROUTE_RE.test(r.path)) continue;
              if (r.line < firstAuthMount.line && linearMatcherCoversPath(`${firstAuthMount.prefix}/*`, r.path)) {
                checksEvaluated++;
                findings.push({
                  id: `middleware-matcher-bypass-${normPath}-${r.line}`,
                  auditorId: AUDITOR_ID,
                  bugClass: 'middleware-matcher-bypass',
                  severity: 'P0',
                  title: `Route ${r.method} ${r.path} is mounted before auth middleware (${firstAuthMount.prefix}) in ${normPath}`,
                  detail:
                    'Express/Hono/Fastify middleware executes in registration order; registering a route before app.use() auth middleware lets callers bypass authentication.',
                  evidence: `${r.method} ${r.path} (line ${r.line}) mounted before auth middleware (line ${firstAuthMount.line})`,
                  filePath: normPath,
                  line: r.line,
                  recommendation:
                    'Mount the authentication middleware before protected routes or attach the auth guard directly to the route.'
                });
              }
            }
          }

          // EARLY_NEXT_CALL in custom middleware function
          for (const mwFn of text.matchAll(
            /\b(?:async\s+)?function\s+([A-Za-z0-9_]*[Aa]uth[A-Za-z0-9_]*)\s*\([^)]*next[^)]*\)\s*\{([\s\S]{0,600}?)\}/g
          )) {
            const body = mwFn[2] ?? '';
            const nextCallIdx = body.search(/\bawait\s+next\s*\(\s*\)|\bnext\s*\(\s*\)/);
            const checkIdx = body.search(/\b(?:getSession|getUser|verify|401|403|throw)\b/);
            if (nextCallIdx >= 0 && (checkIdx < 0 || nextCallIdx < checkIdx)) {
              const line = findLineNumber(text, mwFn.index ?? 0);
              checksEvaluated++;
              findings.push({
                id: `middleware-matcher-bypass-early-next-${normPath}-${line}`,
                auditorId: AUDITOR_ID,
                bugClass: 'middleware-matcher-bypass',
                severity: 'P0',
                title: `Auth middleware ${mwFn[1]} calls next() before verifying auth in ${normPath}`,
                detail:
                  'Calling next() unconditionally or prior to authentication allows downstream handlers to run before the caller is verified.',
                evidence: `${mwFn[1]} calls next() before auth verification (line ${line})`,
                filePath: normPath,
                line,
                recommendation:
                  'Verify the session/token and return HTTP 401/403 before invoking next().'
              });
            }
          }
        }
      }

      if (nextMiddlewares.length > 0) {
        checksEvaluated++;
        for (const mw of nextMiddlewares) {
          if (mw.earlyNext) {
            findings.push({
              id: `middleware-matcher-bypass-early-${mw.filePath}`,
              auditorId: AUDITOR_ID,
              bugClass: 'middleware-matcher-bypass',
              severity: 'P0',
              title: `Middleware calls NextResponse.next() before auth check in ${mw.filePath}`,
              detail:
                'Returning or calling NextResponse.next() prior to authentication allows requests to bypass the edge guard.',
              evidence: `NextResponse.next() precedes auth check in ${mw.filePath}`,
              filePath: mw.filePath,
              line: 1,
              recommendation:
                'Verify the user session and redirect or return 401 before calling NextResponse.next().'
            });
          }
          if (mw.matchers.length > 0) {
            for (const route of nextApiRoutes) {
              if (route.hasOwnAuth) continue;
              const covered = mw.matchers.some((m) => linearMatcherCoversPath(m, route.routePath));
              if (!covered) {
                findings.push({
                  id: `middleware-matcher-bypass-${route.filePath}`,
                  auditorId: AUDITOR_ID,
                  bugClass: 'middleware-matcher-bypass',
                  severity: SENSITIVE_API_ROUTE_RE.test(route.routePath) ? 'P0' : 'P1',
                  title: `API route ${route.routePath} escapes ${mw.filePath} config.matcher`,
                  detail:
                    'The middleware/proxy config.matcher covers only a subset of paths, leaving this unguarded API route reachable without passing through auth middleware.',
                  evidence: `matcher=${JSON.stringify(mw.matchers)} does not match ${route.routePath}`,
                  filePath: route.filePath,
                  line: 1,
                  recommendation:
                    'Include "/api/:path*" in config.matcher (excluding only explicit public endpoints) AND enforce auth inside the route handler itself.'
                });
              }
            }
          }
        }
      }
    }

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(normPath)) continue;
      if (!CODE_EXT_RE.test(normPath)) continue;

      const text = file.readText();
      if (!text) continue;
      checksEvaluated++;

      // 1. Command injection via child_process exec/execSync or spawn(shell: true)
      if (CHILD_PROCESS_IMPORT_RE.test(text)) {
        let cmdHit: { index: number; evidence: string } | null = null;

        SHELL_EXEC_CALL_RE.lastIndex = 0;
        let em: RegExpExecArray | null;
        while ((em = SHELL_EXEC_CALL_RE.exec(text)) !== null) {
          if (isCommentLine(text, em.index)) continue;
          const openIdx = em.index + em[0].length - 1;
          const win = extractCallWindow(text, openIdx, 400);
          const hasConcat = STRING_CONCAT_RE.test(win);
          if (!hasConcat && !UNTRUSTED_INPUT_RE.test(text) && TEMPLATE_INTERP_RE.test(win) && allInterpolationsAreConstants(win, text)) {
            continue;
          }
          if (TEMPLATE_INTERP_RE.test(win) || hasConcat) {
            cmdHit = { index: em.index, evidence: `${em[0]}${win.slice(1)}`.slice(0, 130) };
            break;
          }
        }

        if (!cmdHit) {
          const isScriptFile = /^scripts\//i.test(normPath);
          const hasUntrusted = UNTRUSTED_INPUT_RE.test(text);
          if (!isScriptFile || hasUntrusted) {
            SPAWN_CALL_RE.lastIndex = 0;
            let sm: RegExpExecArray | null;
            while ((sm = SPAWN_CALL_RE.exec(text)) !== null) {
              if (isCommentLine(text, sm.index)) continue;
              const openIdx = sm.index + sm[0].length - 1;
              const win = extractCallWindow(text, openIdx, 500);
              if (/\bshell\s*:\s*true\b/.test(win)) {
                cmdHit = { index: sm.index, evidence: `${sm[0]}${win.slice(1)}`.replace(/\s+/g, ' ').slice(0, 130) };
                break;
              }
            }
          }
        }

        if (cmdHit) {
          // Local CLI / dev tooling or interactive scaffold generator with no request-derived input:
          // the shell string is built from the operator's own repo state or terminal prompts, not a
          // remote attacker -> never P0 RCE (P2 advisory for interactive dev scaffolds, P1 for CLI scripts).
          const hasUntrustedInput = UNTRUSTED_INPUT_RE.test(text);
          const isServerApiRoute = SERVER_API_ROUTE_PATH_RE.test(normPath);
          const isDevScaffoldGenerator =
            !hasUntrustedInput && !isServerApiRoute && DEV_SCAFFOLD_GENERATOR_RE.test(text);
          const isLocalDevScript =
            !hasUntrustedInput &&
            !isServerApiRoute &&
            (LOCAL_TOOL_PATH_RE.test(normPath) || isDevScaffoldGenerator);
          findings.push({
            id: `command-injection-shell-exec-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: 'command-injection-shell-exec',
            severity: isDevScaffoldGenerator ? 'P2' : isLocalDevScript ? 'P1' : 'P0',
            title: `Potential shell command injection in ${normPath}`,
            detail:
              'Passing interpolated/concatenated strings to exec()/execSync() or enabling shell: true in spawn()/spawnSync() exposes remote code execution if input reaches the shell.',
            evidence: cmdHit.evidence,
            filePath: normPath,
            line: findLineNumber(text, cmdHit.index),
            recommendation:
              'Use execFile() or spawn() with an argument array and shell: false, and strictly allowlist any user-controlled arguments.'
          });
        }
      }

      // 2. Filesystem path traversal sink (regex + AST variable-indirection taint tracking + ArcContext cross-file guards)
      const importedSanitizers = getImportedSanitizersForFile(normPath, ctx.appContext);
      const pathSanitizers = importedSanitizers.filter((fn) => /Path|File|Input/i.test(fn));
      const hasImportedPathGuard =
        pathSanitizers.length > 0 &&
        new RegExp(`\\b(?:${pathSanitizers.join('|')})\\s*\\(`).test(text);
      if (!PATH_BASENAME_RE.test(text) && !PATH_BOUNDARY_RE.test(text) && !hasImportedPathGuard) {
        let fsHit: { line: number; evidence: string } | null = null;
        FS_SINK_RE.lastIndex = 0;
        let fm: RegExpExecArray | null;
        while ((fm = FS_SINK_RE.exec(text)) !== null) {
          if (isCommentLine(text, fm.index)) continue;
          const openIdx = fm.index + fm[0].length - 1;
          const win = extractCallWindow(text, openIdx, 400);
          if (FS_UNTRUSTED_ARG_RE.test(win)) {
            fsHit = {
              line: findLineNumber(text, fm.index),
              evidence: `${fm[0]}${win.slice(1)}`.replace(/\s+/g, ' ').slice(0, 130)
            };
            break;
          }
        }
        if (!fsHit) {
          const taintedFs = findTaintedSinkCalls(
            text,
            [
              'fs.readFile',
              'fs.readFileSync',
              'fs.writeFile',
              'fs.writeFileSync',
              'fs.createReadStream',
              'readFile',
              'readFileSync',
              'writeFile',
              'writeFileSync',
              'createReadStream',
              'res.sendFile'
            ],
            normPath,
            pathSanitizers
          );
          if (taintedFs.length > 0) {
            const hit = taintedFs[0]!;
            fsHit = {
              line: hit.line,
              evidence: `${hit.text.slice(0, 90)} (tainted from ${hit.sourceExpr})`.slice(0, 130)
            };
          }
        }
        if (fsHit) {
          findings.push({
            id: `path-traversal-fs-sink-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: 'path-traversal-fs-sink',
            severity: 'P0',
            title: `Potential path traversal in filesystem access in ${normPath}`,
            detail:
              'Reading, writing, or sending files using caller-controlled paths without path.basename() or a resolved-root boundary check allows attackers to read/overwrite arbitrary server files.',
            evidence: fsHit.evidence,
            filePath: normPath,
            line: fsHit.line,
            recommendation:
              'Resolve paths against a fixed base directory with path.resolve() and assert candidate.startsWith(resolvedRoot + path.sep), or apply path.basename() + allowlist.'
          });
        }
      }

      // 3. GraphQL introspection or missing depth/cost limit
      GRAPHQL_SERVER_RE.lastIndex = 0;
      const gqlMatch = GRAPHQL_SERVER_RE.exec(text);
      if (gqlMatch && !isCommentLine(text, gqlMatch.index)) {
        const hasUnconditionalIntrospection =
          GRAPHQL_INTROSPECTION_TRUE_RE.test(text) && !GRAPHQL_INTROSPECTION_GATED_RE.test(text);
        const missingDepthLimit = !GRAPHQL_LIMIT_RE.test(text);
        if (hasUnconditionalIntrospection || missingDepthLimit) {
          findings.push({
            id: `graphql-introspection-or-depth-unbounded-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: 'graphql-introspection-or-depth-unbounded',
            severity: 'P1',
            title: `Hardening gap in GraphQL server configuration in ${normPath}`,
            detail: hasUnconditionalIntrospection
              ? 'GraphQL introspection is unconditionally enabled, exposing schema internals in production.'
              : 'GraphQL server lacks query depth/complexity limits, risking denial-of-service from deeply nested queries.',
            evidence: hasUnconditionalIntrospection ? 'introspection: true' : gqlMatch[0],
            filePath: normPath,
            line: findLineNumber(text, gqlMatch.index),
            recommendation:
              'Disable introspection when NODE_ENV === "production" and enforce depthLimit/costLimit validation rules.'
          });
        }
      }

      // 4. Unprotected tRPC public mutation OR unprotected cron endpoint
      let authGapHit: { index: number; evidence: string; detail: string } | null = null;
      TRPC_PUBLIC_MUTATION_RE.lastIndex = 0;
      let tm: RegExpExecArray | null;
      while ((tm = TRPC_PUBLIC_MUTATION_RE.exec(text)) !== null) {
        if (isCommentLine(text, tm.index)) continue;
        const bodySlice = text.slice(tm.index, Math.min(text.length, tm.index + 600));
        if (DB_MUTATION_RE.test(bodySlice) && !TRPC_AUTH_RE.test(bodySlice)) {
          authGapHit = {
            index: tm.index,
            evidence: tm[0].replace(/\s+/g, ' ').slice(0, 110),
            detail: 'A tRPC publicProcedure mutation performs a database write without visible session or user authorization.'
          };
          break;
        }
      }

      if (!authGapHit && CRON_ROUTE_RE.test(normPath) && !CRON_AUTH_RE.test(text)) {
        authGapHit = {
          index: 0,
          evidence: normPath,
          detail: 'Cron endpoint route lacks visible CRON_SECRET / authorization header verification, allowing anyone on the internet to trigger scheduled jobs.'
        };
      }

      if (authGapHit) {
        findings.push({
          id: `unprotected-trpc-or-cron-endpoint-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'unprotected-trpc-or-cron-endpoint',
          severity: 'P1',
          title: `Unprotected tRPC mutation or cron endpoint in ${normPath}`,
          detail: authGapHit.detail,
          evidence: authGapHit.evidence,
          filePath: normPath,
          line: findLineNumber(text, authGapHit.index),
          recommendation:
            'Use protectedProcedure with session checks for mutating tRPC endpoints, and verify Authorization: Bearer ${CRON_SECRET} with timingSafeEqual on cron routes.'
        });
      }

      // 5. Express API error middleware leaking default HTML error page on non-SyntaxError body-parser errors
      EXPRESS_ERROR_MW_RE.lastIndex = 0;
      let mw: RegExpExecArray | null;
      while ((mw = EXPRESS_ERROR_MW_RE.exec(text)) !== null) {
        if (isCommentLine(text, mw.index)) continue;
        const mwSlice = text.slice(mw.index, Math.min(text.length, mw.index + 1200));
        if (!BODY_PARSER_ERR_RE.test(mwSlice) || !/\.json\s*\(/.test(mwSlice)) continue;
        if (/encoding\.unsupported/.test(mwSlice)) continue;
        // Strip safe `if (res.headersSent) return next(err);` guards before checking fallback delegation
        const withoutHeadersSentGuard = mwSlice.replace(
          /if\s*\(\s*res\.headersSent\s*\)\s*(?:\{\s*)?(?:return\s+)?next\s*\(\s*(?:err|error)\s*\)\s*;?\s*\}?/g,
          ''
        );
        NON_HEADER_GUARD_NEXT_ERR_RE.lastIndex = 0;
        if (NON_HEADER_GUARD_NEXT_ERR_RE.test(withoutHeadersSentGuard)) {
          findings.push({
            id: `api-middleware-html-error-leak-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: 'api-middleware-html-error-leak',
            severity: 'P1',
            title: `Express error middleware delegates non-SyntaxError errors to default HTML handler in ${normPath}`,
            detail:
              'Handling only SyntaxError/entity.too.large as JSON and calling next(err) for other body-parser errors (such as encoding.unsupported HTTP 415) causes Express to leak default text/html error pages.',
            evidence: mw[0].replace(/\s+/g, ' ').slice(0, 120),
            filePath: normPath,
            line: findLineNumber(text, mw.index),
            recommendation:
              'Check res.headersSent first, then return structured JSON with Cache-Control: no-store for all remaining API middleware errors (including encoding.unsupported -> 415) instead of calling next(err).'
          });
          break;
        }
      }

      // 6. Node/Express /api/* routes falling through to HTML 404 or SPA index.html
      if (EXPRESS_API_ROUTE_RE.test(text) && !EXPRESS_API_JSON_404_GUARD_RE.test(text)) {
        const fallbackHit = EXPRESS_HTML_FALLBACK_RE.exec(text);
        if (fallbackHit && !isCommentLine(text, fallbackHit.index)) {
          const line = findLineNumber(text, fallbackHit.index);
          findings.push({
            id: `api-html-404-fallback-${normPath}-${line}`,
            auditorId: AUDITOR_ID,
            bugClass: 'api-html-404-fallback',
            severity: 'P1',
            title: `Express /api/* routes fall through to HTML fallback instead of JSON 404 in ${normPath}`,
            detail:
              'Unmatched /api/* requests fall through to a catch-all HTML/index.html fallback instead of returning a structured JSON 404 response, breaking API clients and masking missing endpoints.',
            evidence: fallbackHit[0].replace(/\s+/g, ' ').slice(0, 120),
            filePath: normPath,
            line,
            recommendation:
              'Mount an explicit JSON 404 guard before the SPA/HTML catch-all: `app.use("/api", (_req, res) => res.status(404).json({ error: "Not found" }));`.'
          });
        }
      }

      // 7. CISA KEV CVE-2026-152654 (CWE-288): Alternate-path REST API auth bypass in middleware
      if (MW_AUTH_SIGNAL_RE.test(text) || EXPLICIT_AUTH_MW_NAME_RE.test(text)) {
        const strippedForAuthBypass = getStrippedCode(file);
        const substrBypass = AUTH_BYPASS_SUBSTRING_URL_RE.exec(strippedForAuthBypass);
        const rawPrefixBypass =
          !substrBypass && !PATH_CANONICALIZATION_GUARD_RE.test(strippedForAuthBypass)
            ? AUTH_BYPASS_RAW_URL_PREFIX_RE.exec(strippedForAuthBypass)
            : null;
        let overrideHeaderBypass: RegExpExecArray | null = null;
        if (
          !substrBypass &&
          !rawPrefixBypass &&
          /\b(?:next|NextResponse\.next)\s*\(/.test(strippedForAuthBypass)
        ) {
          AUTH_BYPASS_OVERRIDE_HEADER_RE.lastIndex = 0;
          let om: RegExpExecArray | null;
          while ((om = AUTH_BYPASS_OVERRIDE_HEADER_RE.exec(strippedForAuthBypass)) !== null) {
            const winStart = Math.max(0, om.index - 40);
            const winEnd = Math.min(strippedForAuthBypass.length, om.index + 240);
            const localWin = strippedForAuthBypass.slice(winStart, winEnd);
            if (!OVERRIDE_HEADER_REJECT_WINDOW_RE.test(localWin)) {
              overrideHeaderBypass = om;
              break;
            }
          }
        }
        const altPathHit = substrBypass ?? rawPrefixBypass ?? overrideHeaderBypass;
        if (altPathHit) {
          const line = findLineNumber(text, altPathHit.index);
          findings.push({
            id: `middleware-matcher-bypass-alt-path-${normPath}-${line}`,
            auditorId: AUDITOR_ID,
            bugClass: 'middleware-matcher-bypass',
            severity: 'P0',
            title: `Alternate-path REST API authentication bypass in middleware (${normPath})`,
            detail: substrBypass
              ? 'Bypassing auth middleware using substring .includes() on req.url/req.path lets attackers append a public segment in the query string or path suffix (e.g., /api/admin?x=/health) to skip authentication (CWE-288).'
              : rawPrefixBypass
                ? 'Bypassing auth middleware via raw unnormalized req.url/req.originalUrl .startsWith() without path canonicalization or dot-segment rejection permits traversal bypasses such as /api/public/../admin (CWE-288).'
                : 'Trusting client-supplied override headers (X-Original-URL / X-Rewrite-URL / X-HTTP-Method-Override) inside auth middleware allows alternate-path authentication bypasses (CWE-288).',
            evidence: altPathHit[0].replace(/\s+/g, ' ').slice(0, 120),
            filePath: normPath,
            line,
            recommendation:
              'Parse with new URL() + path.posix.normalize(), reject dot-segments and override headers, and match exact canonical public route paths before calling next().'
          });
        }
      }

      const syncSubprocessHit = detectSyncSubprocessInHttpHandler(text, normPath);
      if (syncSubprocessHit) {
        const line = findLineNumber(text, syncSubprocessHit.index);
        findings.push({
          id: `http-handler-sync-subprocess-block-${normPath}-${line}`,
          auditorId: AUDITOR_ID,
          bugClass: 'http-handler-sync-subprocess-block',
          severity: 'P1',
          title: `Blocking synchronous subprocess call inside HTTP handler (${normPath})`,
          detail:
            'Invoking execFileSync, execSync, or spawnSync inside an HTTP request handler blocks the Node.js event loop for all concurrent requests and causes client or mobile timeouts.',
          evidence: syncSubprocessHit.evidence,
          filePath: normPath,
          line,
          recommendation:
            'Spawn long-running work asynchronously (child_process.spawn or a job queue), return HTTP 202 with a job ID, and expose an authenticated status endpoint.'
        });
      }

      const unauthSiblingHit = detectUnauthenticatedSiblingStatusRoute(getStrippedCode(file));
      if (unauthSiblingHit) {
        const line = findLineNumber(text, unauthSiblingHit.index);
        findings.push({
          id: `unauthenticated-sibling-status-route-${normPath}-${line}`,
          auditorId: AUDITOR_ID,
          bugClass: 'unauthenticated-sibling-status-route',
          severity: 'P1',
          title: `Unauthenticated sibling GET status route alongside protected mutation (${normPath})`,
          detail:
            'A mutating /api/* action route is protected by an authentication guard while its sibling GET status/progress polling route omits the guard, exposing operational state to unauthenticated callers.',
          evidence: unauthSiblingHit.evidence,
          filePath: normPath,
          line,
          recommendation:
            'Apply the same authentication and authorization guard used by the mutating route to its sibling GET status/polling route (or enforce auth at the shared router level).'
        });
      }
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    const hostOut = {
      status: (hasFail ? 'FAIL' : 'PASS') as 'FAIL' | 'PASS',
      checksEvaluated: Math.max(checksEvaluated, 1),
      findings
    };
    const gqlOut = await graphqlTrpcSecurityChecks.run(ctx);
    const redirectOut = await openRedirectChecks.run(ctx);
    return mergeRepoAuditorOutputs(AUDITOR_ID, [
      {
        output: hostOut,
        bugClasses: [
          'command-injection-shell-exec',
          'path-traversal-fs-sink',
          'graphql-introspection-or-depth-unbounded',
          'unprotected-trpc-or-cron-endpoint',
          'api-middleware-html-error-leak',
          'api-html-404-fallback',
          'middleware-matcher-bypass',
          'http-handler-sync-subprocess-block',
          'unauthenticated-sibling-status-route'
        ]
      },
      { output: gqlOut, bugClasses: graphqlTrpcSecurityChecks.bugClasses },
      { output: redirectOut, bugClasses: openRedirectChecks.bugClasses }
    ]);
  }
};
