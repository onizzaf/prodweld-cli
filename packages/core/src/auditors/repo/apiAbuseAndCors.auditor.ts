import { parseSourceFile, type ParsedSourceFile } from '../../analysis/astHelper.js';
import type { ArcContextGraphV2, AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import { hostHeaderRebindingChecks } from './checks/hostHeaderRebindingChecks.js';
import { checkoutIdorChecks } from './checks/checkoutIdorCheck.js';
import { mergeRepoAuditorOutputs } from './mergedAuditorHelper.js';
import { getStrippedCode } from './lexingHelpers.js';
import { isBrowserClientFile } from './sharedClientPath.js';
import { getProductionFiles } from '../../runner/posixPathUtils.js';

const CODE_EXT_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/;
const API_ROUTE_RE = /(?:^|\/)(?:api|routes|server|functions)\//i;
const PUBLIC_READONLY_CORS_ROUTE_RE =
  /(?:^|\/)(?:og|health|healthz|badge|public|rss|feed)(?:\/|\.[a-z]+$)|['"]\/api\/(?:og|health|badge|public\/|rss)\b/i;
const DEV_CONFIG_FILE_RE =
  /(?:^|\/)(?:vite|webpack|astro|next|vitest|storybook)\.config\.[cm]?[jt]s$/i;
const SKIP_API_FILE_RE =
  /\.(?:md|test\.[a-z]+|spec\.[a-z]+|stor(?:y|ies)\.[a-z]+|auditor\.[a-z]+|min\.js|bundle\.js)$/i;

function findLineNumber(content: string, index: number): number {
  let line = 1;
  const limit = Math.min(index, content.length);
  for (let i = 0; i < limit; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

const CORS_WILDCARD_RE = /Access-Control-Allow-Origin['"]?\s*[:=,]\s*['"]\*['"]|\borigin\s*:\s*(?:['"]\*['"]|true)/gi;
const LOOPBACK_LITERAL_RE =
  /^(?:https?:\/\/)?(?:localhost|127\.0\.0\.1|\[?::1\]?)(?::\d+)?\/?$/i;
const LOOPBACK_HELPER_NAME_RE = /^isLoopback(?:Host|Hostname|Address|Origin|Ip)?$/i;

function isFunctionBoundaryNode(ts: any, node: any): boolean {
  return (
    ts.isFunctionDeclaration(node) ||
    ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) ||
    ts.isGetAccessorDeclaration(node) ||
    ts.isSetAccessorDeclaration(node) ||
    ts.isConstructorDeclaration(node)
  );
}

function isLoopbackStringLiteral(ts: any, node: any): boolean {
  return (
    (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) &&
    LOOPBACK_LITERAL_RE.test(node.text.trim())
  );
}

const DISALLOWED_LOOPBACK_CALL_RE = /^(?:replace|replaceAll)$/i;

function unwrapLoopbackWrapperExpr(ts: any, rawNode: any): any {
  let node = rawNode;
  while (
    node &&
    (ts.isParenthesizedExpression(node) ||
      ts.isNonNullExpression(node) ||
      ts.isAsExpression(node) ||
      ts.isTypeAssertionExpression(node) ||
      (typeof ts.isSatisfiesExpression === 'function' && ts.isSatisfiesExpression(node)))
  ) {
    node = node.expression;
  }
  return node;
}

function isSafeLoopbackCallArg(ts: any, rawArg: any): boolean {
  const arg = unwrapLoopbackWrapperExpr(ts, rawArg);
  if (!arg) return false;
  if (ts.isNumericLiteral(arg)) return true;
  if (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg)) {
    return !isLoopbackStringLiteral(ts, arg);
  }
  return isSafeLoopbackSubjectExpr(ts, arg);
}

function isSafeLoopbackSubjectExpr(ts: any, rawNode: any): boolean {
  const node = unwrapLoopbackWrapperExpr(ts, rawNode);
  if (!node) return false;
  // Reject fallback/ternary/negation/literal expressions like `(host || 'localhost')` or `'localhost'`.
  if (ts.isIdentifier(node)) return true;
  if (ts.isPropertyAccessExpression(node)) {
    return isSafeLoopbackSubjectExpr(ts, node.expression);
  }
  if (ts.isElementAccessExpression(node)) {
    return (
      isSafeLoopbackSubjectExpr(ts, node.expression) &&
      isSafeLoopbackCallArg(ts, node.argumentExpression)
    );
  }
  if (ts.isCallExpression(node)) {
    const callee = unwrapLoopbackWrapperExpr(ts, node.expression);
    if (!callee) return false;
    if (ts.isPropertyAccessExpression(callee)) {
      if (DISALLOWED_LOOPBACK_CALL_RE.test(callee.name.text)) return false;
      if (!isSafeLoopbackSubjectExpr(ts, callee.expression)) return false;
    } else if (ts.isElementAccessExpression(callee)) {
      const arg = unwrapLoopbackWrapperExpr(ts, callee.argumentExpression);
      if (!arg || (!ts.isStringLiteral(arg) && !ts.isNoSubstitutionTemplateLiteral(arg))) {
        // Reject dynamic bracket method calls like `host[methodName](...)`.
        return false;
      }
      if (DISALLOWED_LOOPBACK_CALL_RE.test(arg.text)) {
        return false;
      }
      if (!isSafeLoopbackSubjectExpr(ts, callee.expression)) return false;
    } else if (!isSafeLoopbackSubjectExpr(ts, callee)) {
      return false;
    }
    return node.arguments.every((arg: any) => isSafeLoopbackCallArg(ts, arg));
  }
  return false;
}

function isPositiveLoopbackConditionAst(ts: any, cond: any): boolean {
  let node = cond;
  while (ts.isParenthesizedExpression(node)) {
    node = node.expression;
  }
  // Never allow negated, ternary, OR, or nullish-coalescing conditions to bypass the guard.
  if (ts.isBinaryExpression(node)) {
    const op = node.operatorToken.kind;
    if (op === ts.SyntaxKind.AmpersandAmpersandToken) {
      return (
        isPositiveLoopbackConditionAst(ts, node.left) ||
        isPositiveLoopbackConditionAst(ts, node.right)
      );
    }
    if (op === ts.SyntaxKind.EqualsEqualsEqualsToken || op === ts.SyntaxKind.EqualsEqualsToken) {
      let left = node.left;
      let right = node.right;
      while (ts.isParenthesizedExpression(left)) left = left.expression;
      while (ts.isParenthesizedExpression(right)) right = right.expression;
      if (isLoopbackStringLiteral(ts, right) && isSafeLoopbackSubjectExpr(ts, left)) {
        return true;
      }
      if (isLoopbackStringLiteral(ts, left) && isSafeLoopbackSubjectExpr(ts, right)) {
        return true;
      }
    }
    return false;
  }
  if (ts.isCallExpression(node)) {
    const callee = node.expression;
    if (
      ts.isIdentifier(callee) &&
      LOOPBACK_HELPER_NAME_RE.test(callee.text) &&
      node.arguments.length >= 1 &&
      isSafeLoopbackSubjectExpr(ts, node.arguments[0])
    ) {
      return true;
    }
    if (ts.isPropertyAccessExpression(callee)) {
      if (
        LOOPBACK_HELPER_NAME_RE.test(callee.name.text) &&
        node.arguments.length >= 1 &&
        isSafeLoopbackSubjectExpr(ts, node.arguments[0])
      ) {
        return true;
      }
      if (
        callee.name.text === 'includes' &&
        ts.isArrayLiteralExpression(callee.expression) &&
        callee.expression.elements.length > 0 &&
        callee.expression.elements.every((el: any) => isLoopbackStringLiteral(ts, el)) &&
        node.arguments.length === 1 &&
        isSafeLoopbackSubjectExpr(ts, node.arguments[0])
      ) {
        return true;
      }
    }
    return false;
  }
  return false;
}

function isInsideLoopbackCorsGuardAst(parsed: ParsedSourceFile | null, matchIndex: number): boolean {
  if (!parsed) return false;
  const { ts, sourceFile } = parsed;
  const ancestors: any[] = [];
  const locate = (node: any): boolean => {
    const start = node.getStart(sourceFile);
    const end = node.getEnd();
    if (matchIndex < start || matchIndex >= end) return false;
    ancestors.push(node);
    let foundChild = false;
    ts.forEachChild(node, (child: any) => {
      if (!foundChild && locate(child)) {
        foundChild = true;
      }
    });
    return true;
  };
  if (!locate(sourceFile) || ancestors.length === 0) return false;

  for (let i = ancestors.length - 2; i >= 0; i--) {
    const anc = ancestors[i]!;
    if (isFunctionBoundaryNode(ts, anc)) {
      return false;
    }
    if (ts.isIfStatement(anc)) {
      const child = ancestors[i + 1]!;
      if (child === anc.thenStatement && isPositiveLoopbackConditionAst(ts, anc.expression)) {
        return true;
      }
    }
  }
  return false;
}

const CLIENT_HTTP_WRAPPER_DESTRUCTIVE_RE =
  /\b(?:apiClient|httpClient|restClient|fetchClient|axios|ky|got|superagent)\s*\.\s*(?:delete|update|patch|put)\s*\(/gi;
const CLIENT_HOOK_PATH_RE = /(?:^|\/)(?:hooks|queries|mutations)\/use[A-Z]\w*\.[cm]?[jt]sx?$/i;
const REACT_QUERY_HOOK_RE = /\b(?:useMutation|useQuery|useInfiniteQuery)\s*\(/;
const REAL_DB_MUTATION_RE =
  /\b(?:prisma|drizzle|knex|sequelize|mongoose|kysely|tx|trx|db)\s*\.\s*(?:\$executeRaw|\$queryRaw|(?:delete|update|deleteMany|updateMany|destroy|exec|raw)\s*\(|[a-zA-Z0-9_]+\s*\.\s*(?:delete|update|deleteMany|updateMany|destroy)\s*\()|\b(?:knex|db)\s*\([^)]*\)[\s\S]{0,200}\.(?:delete|del|update)\s*\(|\bDELETE\s+FROM\b|\bUPDATE\s+[a-zA-Z0-9_."]+\s+SET\b|\bsupabase\s*\.\s*from\s*\([^)]*\)[\s\S]{0,120}\.(?:delete|update)\s*\(/i;
const CORS_CREDS_RE = /Access-Control-Allow-Credentials['"]?\s*[:=,]\s*['"]true['"]|\bcredentials\s*:\s*true/i;
const LLM_HOST_RE = /\b(?:api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|openrouter\.ai)\b/i;
const DANGEROUS_ALLOW_BROWSER_RE = /\bdangerouslyAllowBrowser\s*:\s*true\b/;
const SENSITIVE_ROUTE_RE =
  /\b(?:openai|anthropic|gemini|openrouter|GoogleGenAI|GoogleGenerativeAI|generateContent|chat\.completions\.create|messages\.create|login|signup|register|resetPassword|forgotPassword)\b/i;
const CONSOLE_LOG_CALL_RE = /\bconsole\.(?:log|info|warn|error|debug)\s*\([^)\n]*\)/g;
const PROSE_MSG_PROP_RE = /\b(?:message|error|detail|description)\s*:\s*(['"`])(?:\\.|(?!\1)[^\\])*\1/gi;
const REDIRECT_TO_LOGIN_RE =
  /\b(?:redirect|router\.push|router\.replace|NextResponse\.redirect)\s*\([^)\n]*['"`][^'"`]*\/(?:login|signin|sign_in|signup|sign_up|register)\b[^'"`]*['"`]/gi;
const REGEX_LOGIN_PATH_RE = /\/[^/\n]*\\\/(?:login|signin|signup|register)\b[^/\n]*\/[gimsuy]*/gi;
const TS_ACTION_UNION_RE = /\baction\s*:\s*['"](?:signup|login|register)['"](?:\s*\|\s*['"][^'"]+['"])*/gi;
const NON_HTTP_SERVER_HELPER_RE =
  /(?:^|\/)(?:client\/routes|emails?|mailers?)\/|(?:^|\/)[^/]*rate[-_]?limit[^/]*\.[a-z]+$|(?:^|\/)sitemap\.xml\/\+server\.[a-z]+$/i;
const OUTBOUND_BASIC_AUTH_LOGIN_PROP_RE =
  /\b(?:config|cfg|opts|options|creds|credentials|basicAuth|authConfig)\s*\.\s*login\b|\b(?:config|cfg|opts|options|creds|credentials|basicAuth|authConfig)\s*=\s*\{\s*login\s*:[^}\n]*|\{\s*login\s*:\s*(?:config|cfg|opts|options|creds|credentials|basicAuth|authConfig|process\.env)\b[^}\n]*/gi;
const RATE_LIMIT_RE = /\b(?:ratelimit|rateLimit|rate_limit|rate-limit|throttle|upstash|limiter|Ratelimit)\b/;
const DESTRUCTIVE_DB_RE = /\.(?:delete|del|update)\s*\(|DELETE\s+FROM\b|\bUPDATE\s+[a-zA-Z0-9_."]+\s+SET\b/i;
const PARAM_ID_RE = /\b(?:req\.params\.id|params\.id|req\.body\.id|body\.id)\b/;
const OWNER_SCOPE_RE = /\b(?:userId|ownerId|user_id|owner_id|session|auth\.uid|req\.user|actorId|tenantId)\b/;
const CALLER_MUTATION_ID_RE =
  /\bsearchParams\.get\s*\(\s*['"](?:userId|user_id|accountId|subscriptionId|id)['"]\s*\)|\b(?:const|let|var)\s*\{[^}]*\b(?:userId|user_id|accountId|subscriptionId|customerId)\b[^}]*\}\s*=\s*(?:await\s+(?:req|request)\.json\s*\(|(?:req|request)\.(?:body|params|query)\b)/;
const ROUTE_AUTH_PRESENT_RE =
  /\b(?:getUser|getSession|getServerSession|currentUser|requireAuth|requireSession|requireAdmin|verifySession|verifyJwt|verifyToken|auth\.protect|auth\.api\.getSession|authenticateRequest|constructEvent(?:Async)?|withAuth|verifyWebhook|CRON_SECRET)\b|\b(?:req|request)\.headers\.get\s*\(\s*['"](?:authorization|x-api-key|stripe-signature)['"]|\breq\.user\b|\bctx\.session\b|\bctx\.user\b/i;
const WEBHOOK_OR_CRON_ROUTE_RE = /(?:^|\/)(?:webhooks?|cron|stripe\/webhook)\b/i;
const RATE_LIMITER_FULL_SCAN_RE =
  /for\s*\([^)]*\bof\s+[^)]*(?:\.entries\(\)|buckets|store|map|cache)\b|\b(?:buckets|store|map|cache)\.forEach\s*\(|\bprune\s*\(/;
const O1_EVICTION_GUARD_RE = /\.keys\(\)\.next\(\)\.value|\blru-cache\b|\bLRUCache\b/;
const MAP_CAP_RE = /\b(?:MAX_BUCKETS|maxBuckets|MAX_ENTRIES|maxEntries|MAX_KEYS|maxKeys)\b|\.size\s*[>=]/;
const USE_CLIENT_RE = /^\s*['"]use client['"]/m;
const USE_SERVER_RE = /^\s*['"]use server['"]/m;

function hasDefaultHttpHandlerExport(code: string): boolean {
  const hasBroadHttpSignal =
    /\b(?:req|request|res|response|NextRequest|NextResponse|NextApiRequest|NextApiResponse|Response\.json|new\s+Response)\b/.test(
      code
    );
  if (!hasBroadHttpSignal) return false;
  if (
    /\bexport\s+default\s+(?:async\s+)?(?:function\b|\()|\bmodule\.exports\s*=\s*(?:async\s+)?(?:function\b|\()/.test(
      code
    )
  ) {
    return true;
  }
  const hasStrictHttpHandlerSignal =
    /\b(?:NextRequest|NextResponse|NextApiRequest|NextApiResponse|Response\.json|new\s+Response)\b|\(\s*(?:req|request)\b[^)\n]{0,80}\b(?:res|response)\b|\b(?:req|request)\s*:\s*(?:Request|NextRequest|NextApiRequest|IncomingMessage|FastifyRequest)\b/.test(
      code
    );
  if (!hasStrictHttpHandlerSignal) return false;
  if (
    /\bexport\s+default\s+(?!class\b)[A-Za-z_$][\w$]*\s*\(|\bmodule\.exports\s*=\s*(?!class\b)[A-Za-z_$][\w$]*\s*\(/.test(
      code
    )
  ) {
    return true;
  }
  const identMatch =
    /\bexport\s+default\s+(?!class\b)([A-Za-z_$][\w$]*)\s*(?:;|$)|\bmodule\.exports\s*=\s*(?!class\b)([A-Za-z_$][\w$]*)\s*(?:;|$)/m.exec(
      code
    );
  if (identMatch) {
    const ident = identMatch[1] ?? identMatch[2] ?? '';
    const esc = ident.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    if (ident && !new RegExp(`\\bclass\\s+${esc}\\b`).test(code)) {
      return true;
    }
  }
  return false;
}

export const auditor: ProdWeldRepoAuditor = {
  id: 'api-abuse-cors',
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcThrottle — API Abuse, CORS, IDOR & LLM Cost-Runaway Auditor',
  description: 'Detects wildcard CORS (especially with credentials), direct browser LLM calls, missing API rate limits, and IDOR-prone mutations.',
  bugClasses: [
    'cors-wildcard',
    'browser-llm-api-call',
    'missing-api-rate-limit',
    'idor-missing-owner-scope',
    'rate-limiter-quadratic-eviction-dos',
    ...hostHeaderRebindingChecks.bugClasses,
    ...checkoutIdorChecks.bugClasses
  ],
  async run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;
    const arcV2 = ctx.appContext as Partial<ArcContextGraphV2> | undefined;
    const hasGlobalRateLimit = Boolean(ctx.appContext?.globalSecurity.hasGlobalRateLimit);

    // Pre-index ArcContext v2 route auth & public-readonly metadata by normalized filePath
    const routesByFile = new Map<
      string,
      Array<{ authGuardValid: boolean; isPublicAllowlisted: boolean; isMutation: boolean }>
    >();
    for (const r of arcV2?.routes ?? []) {
      const norm = r.filePath.replace(/\\/g, '/').replace(/^\.\//, '');
      let list = routesByFile.get(norm);
      if (!list) {
        list = [];
        routesByFile.set(norm, list);
      }
      list.push({
        authGuardValid: Boolean(r.authGuardValid),
        isPublicAllowlisted: Boolean(r.isPublicAllowlisted),
        isMutation: Boolean(r.isMutation) || /^(?:POST|PUT|PATCH|DELETE)$/i.test(r.method)
      });
    }

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      const lower = normPath.toLowerCase();
      if (SKIP_API_FILE_RE.test(lower)) {
        continue;
      }
      if (!CODE_EXT_RE.test(lower)) continue;

      checksEvaluated++;
      const text = file.readText();
      if (!text) continue;
      const normRel = file.relPath.replace(/\\/g, '/').replace(/^\.\//, '');
      const fileRoutes = routesByFile.get(normRel);
      const allRoutesPublicReadOnly = Boolean(
        fileRoutes &&
          fileRoutes.length > 0 &&
          fileRoutes.every((r) => r.isPublicAllowlisted && !r.isMutation)
      );
      const allRoutesHaveVerifiedAuth = Boolean(
        fileRoutes &&
          fileRoutes.length > 0 &&
          fileRoutes.every((r) => r.authGuardValid)
      );

      const codeNoComments = getStrippedCode(file);

      // 1. Wildcard CORS (exempt non-credentialed public read-only routes, dev build configs, and strictly loopback-guarded branches)
      const hasCreds = CORS_CREDS_RE.test(codeNoComments);
      CORS_WILDCARD_RE.lastIndex = 0;
      let corsMatch: RegExpExecArray | null = null;
      let rawCorsMatch: RegExpExecArray | null;
      let parsedAst: ParsedSourceFile | null | undefined;
      while ((rawCorsMatch = CORS_WILDCARD_RE.exec(codeNoComments)) !== null) {
        if (!hasCreds) {
          if (parsedAst === undefined) {
            parsedAst = parseSourceFile(file.relPath, text);
          }
          if (isInsideLoopbackCorsGuardAst(parsedAst, rawCorsMatch.index)) {
            continue;
          }
        }
        corsMatch = rawCorsMatch;
        break;
      }
      if (corsMatch) {
        const isDevConfig = DEV_CONFIG_FILE_RE.test(lower);
        const isPublicReadOnly =
          PUBLIC_READONLY_CORS_ROUTE_RE.test(normPath) ||
          PUBLIC_READONLY_CORS_ROUTE_RE.test(codeNoComments) ||
          allRoutesPublicReadOnly;
        if (hasCreds || (!isDevConfig && !isPublicReadOnly)) {
          findings.push({
            id: `cors-wildcard-${file.relPath}`,
            auditorId: 'api-abuse-cors',
            bugClass: 'cors-wildcard',
            severity: hasCreds ? 'P0' : 'P1',
            title: hasCreds
              ? `Wildcard CORS combined with credentials in ${file.relPath}`
              : `Overly permissive wildcard CORS origin in ${file.relPath}`,
            detail: hasCreds
              ? 'Allowing any origin with credentials lets malicious sites make authenticated cross-origin requests.'
              : 'Wildcard CORS exposes API endpoints to requests from any third-party domain.',
            evidence: corsMatch[0],
            filePath: file.relPath,
            line: findLineNumber(text, corsMatch.index),
            recommendation: 'Restrict CORS origin to an explicit allowlist of your production frontend domain(s).'
          });
        }
      }

      // 2. Direct browser LLM API calls (key leak + runaway token bill)
      const isUseServer = USE_SERVER_RE.test(text);
      const isClientFile = isBrowserClientFile(file.relPath, text, ctx);
      if (isClientFile) {
        const allowBrowserMatch = DANGEROUS_ALLOW_BROWSER_RE.exec(text);
        const hostMatch = !allowBrowserMatch ? LLM_HOST_RE.exec(text) : null;
        let realHostCall = false;
        if (hostMatch) {
          const hasOutboundCall =
            /\b(?:fetch|axios|ky|got|sendBeacon|XMLHttpRequest|EventSource|WebSocket|OpenAI|Anthropic|GoogleGenerativeAI|GoogleGenAI)\s*[.(]/.test(
              text
            );
          const beforeMatch = text.slice(Math.max(0, hostMatch.index - 600), hostMatch.index);
          const inDenylistConst =
            /(?:FORBIDDEN|DENYLIST|DENY_LIST|BLOCKLIST|BLOCK_LIST|ALLOWLIST|ALLOW_LIST|IGNORED_HOSTS|OPSEC)\w*\s*(?::[^=]+)?=\s*(?:[^;\n]*\[|\s*\[)/i.test(
              beforeMatch
            ) && !/\bfetch\s*\(\s*[^)]*$/i.test(beforeMatch);
          realHostCall = hasOutboundCall && !inDenylistConst;
        }
        const llmMatch = allowBrowserMatch ?? (realHostCall ? hostMatch : null);
        if (llmMatch) {
          findings.push({
            id: `browser-llm-${file.relPath}`,
            auditorId: 'api-abuse-cors',
            bugClass: 'browser-llm-api-call',
            severity: 'P0',
            title: `Direct browser call to LLM provider API in ${file.relPath}`,
            detail:
              'Calling OpenAI/Anthropic/Gemini/OpenRouter directly from frontend code (or enabling dangerouslyAllowBrowser: true) risks leaking paid API keys and runaway billing.',
            evidence: llmMatch[0],
            filePath: file.relPath,
            line: findLineNumber(text, llmMatch.index),
            recommendation: 'Proxy all LLM calls through a server-side endpoint with per-user quotas and hard provider spending caps.'
          });
        }
      }

      // 3 & 4. API route & Server Action abuse controls
      const hasHttpVerbExport =
        /\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE|action)\b|\bexport\s+const\s+(?:GET|POST|PUT|PATCH|DELETE|action)\b(?:\s*:\s*[^=;\n]+)?\s*=/.test(
          codeNoComments
        );
      const isUiRouteComponent =
        /\.(?:tsx|jsx)$/.test(lower) && !isUseServer && !hasHttpVerbExport;
      if ((API_ROUTE_RE.test(normPath) || isUseServer) && !isClientFile && !isUiRouteComponent) {
        const definesEmailHelper =
          /\bexport\s+(?:default\s+)?(?:async\s+)?function\s+(?:render[A-Z]\w*Email|sendWelcomeEmail)\b|\bexport\s+const\s+(?:render[A-Z]\w*Email|sendWelcomeEmail)\b(?:\s*:\s*[^=;\n]+)?\s*=/.test(
            codeNoComments
          );
        const isHttpRouteHandler =
          hasHttpVerbExport ||
          /\bexport\s+(?:default\s+)?(?:async\s+)?function\s+(?:handler|onRequest\w*)\b|\bexport\s+const\s+(?:handler|onRequest\w*)\b(?:\s*:\s*[^=;\n]+)?\s*=|\b(?:[A-Za-z_$][\w$]*(?:Router|App|Server)|router|app|server|fastify|hono)\.(?:get|post|put|patch|delete|all|route)\s*\(|\b(?:defineEventHandler|eventHandler|Deno\.serve|Bun\.serve)\s*\(|\bexport\s+default\s*\{[\s\S]{0,120}\b(?:async\s+)?fetch\s*\(/.test(
            codeNoComments
          ) ||
          hasDefaultHttpHandlerExport(codeNoComments);
        const isNonHttpHelper =
          NON_HTTP_SERVER_HELPER_RE.test(normPath) || (definesEmailHelper && !isHttpRouteHandler);
        const sanitizedForSensitive = codeNoComments
          .replace(CONSOLE_LOG_CALL_RE, (m) => m.replace(/[^\r\n]/g, ' '))
          .replace(PROSE_MSG_PROP_RE, (m) => m.replace(/[^\r\n]/g, ' '))
          .replace(REDIRECT_TO_LOGIN_RE, (m) => m.replace(/[^\r\n]/g, ' '))
          .replace(REGEX_LOGIN_PATH_RE, (m) => m.replace(/[^\r\n]/g, ' '))
          .replace(TS_ACTION_UNION_RE, (m) => m.replace(/[^\r\n]/g, ' '))
          .replace(OUTBOUND_BASIC_AUTH_LOGIN_PROP_RE, (m) => m.replace(/[^\r\n]/g, ' '));
        const sensitiveMatch =
          !isNonHttpHelper && (isHttpRouteHandler || isUseServer)
            ? SENSITIVE_ROUTE_RE.exec(sanitizedForSensitive)
            : null;
        if (sensitiveMatch && !RATE_LIMIT_RE.test(codeNoComments) && !hasGlobalRateLimit) {
          findings.push({
            id: `missing-ratelimit-${file.relPath}`,
            auditorId: 'api-abuse-cors',
            bugClass: 'missing-api-rate-limit',
            severity: 'P1',
            title: `Auth or LLM endpoint missing rate limiting in ${file.relPath}`,
            detail: 'Endpoints handling auth or paid AI generation without rate limiting are vulnerable to brute-force attacks and API bill spikes.',
            evidence: `No rate-limiter detected in ${file.relPath}`,
            filePath: file.relPath,
            line: findLineNumber(text, sensitiveMatch.index),
            recommendation: 'Apply per-IP/per-user rate limiting (e.g., Upstash Ratelimit, Redis, or edge middleware) and provider budget caps.'
          });
        }

        const codeWithoutClientHttp = codeNoComments.replace(CLIENT_HTTP_WRAPPER_DESTRUCTIVE_RE, (m) =>
          m.replace(/[^\r\n]/g, ' ')
        );
        const hasRealDbMutation = REAL_DB_MUTATION_RE.test(codeWithoutClientHttp);
        const isClientQueryHook =
          !isUseServer &&
          !isHttpRouteHandler &&
          !hasRealDbMutation &&
          (CLIENT_HOOK_PATH_RE.test(normPath) || REACT_QUERY_HOOK_RE.test(codeNoComments));
        const destructiveMatch = isClientQueryHook ? null : DESTRUCTIVE_DB_RE.exec(codeWithoutClientHttp);
        const isStripeApiOnlyUpdate =
          destructiveMatch !== null &&
          /\bstripe\.subscriptions\.(?:update|cancel)\s*\(/.test(
            codeNoComments.slice(Math.max(0, destructiveMatch.index - 24), destructiveMatch.index + 32)
          ) &&
          !/\.(?:from|table)\s*\([^)]*\)[\s\S]{0,160}\.(?:update|delete)\s*\(|\bprisma\.[a-zA-Z0-9_]+\.(?:update|delete)\s*\(/i.test(
            codeNoComments
          );
        const isParamIdIdor = destructiveMatch && PARAM_ID_RE.test(codeNoComments) && !OWNER_SCOPE_RE.test(codeNoComments);
        const isUnauthCallerIdIdor =
          destructiveMatch &&
          !isStripeApiOnlyUpdate &&
          !WEBHOOK_OR_CRON_ROUTE_RE.test(normPath) &&
          CALLER_MUTATION_ID_RE.test(codeNoComments) &&
          !ROUTE_AUTH_PRESENT_RE.test(codeNoComments) &&
          !allRoutesHaveVerifiedAuth;
        if (destructiveMatch && (isParamIdIdor || isUnauthCallerIdIdor)) {
          findings.push({
            id: `idor-${file.relPath}`,
            auditorId: 'api-abuse-cors',
            bugClass: 'idor-missing-owner-scope',
            severity: 'P0',
            title: isUnauthCallerIdIdor
              ? `Unauthenticated IDOR: destructive DB mutation by caller-supplied ID without auth check in ${file.relPath}`
              : `Potential IDOR: mutation by ID without ownership check in ${file.relPath}`,
            detail: isUnauthCallerIdIdor
              ? 'API route updates or deletes database records using a caller-supplied user/subscription/account ID without verifying caller authentication.'
              : 'Endpoint updates or deletes a record by caller-supplied ID with no visible user/session/owner predicate.',
            evidence: isUnauthCallerIdIdor
              ? `Unauthenticated destructive mutation using caller-supplied ID in ${file.relPath}`
              : `Destructive query using params/body id without owner scope in ${file.relPath}`,
            filePath: file.relPath,
            line: findLineNumber(text, destructiveMatch.index),
            recommendation: 'Verify the authenticated session and scope every query with AND owner_id = session.userId.'
          });
        }
      }

      // 5. In-memory rate limiter quadratic O(N) full-table eviction scan DoS
      if (
        RATE_LIMIT_RE.test(text) &&
        /\bnew\s+Map\b/.test(text) &&
        MAP_CAP_RE.test(text) &&
        RATE_LIMITER_FULL_SCAN_RE.test(text) &&
        !O1_EVICTION_GUARD_RE.test(text)
      ) {
        const scanMatch = RATE_LIMITER_FULL_SCAN_RE.exec(text);
        findings.push({
          id: `rate-limiter-quadratic-eviction-${file.relPath}`,
          auditorId: 'api-abuse-cors',
          bugClass: 'rate-limiter-quadratic-eviction-dos',
          severity: 'P1',
          title: `In-memory rate limiter performs O(N) full-map eviction scan in ${file.relPath}`,
          detail:
            'Running a full-table scan or prune() once a bounded rate-limiter Map reaches capacity degrades to O(N^2) event-loop stalls under rotating-IP floods.',
          evidence: scanMatch?.[0] ?? 'Full Map scan in bounded rate limiter',
          filePath: file.relPath,
          line: scanMatch ? findLineNumber(text, scanMatch.index) : 1,
          recommendation:
            'Evict the oldest entry in O(1) via const oldest = map.keys().next().value; if (oldest !== undefined) map.delete(oldest); or use a dedicated LRU cache.'
        });
      }
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    const hostOut = {
      status: (hasFail ? 'FAIL' : 'PASS') as 'FAIL' | 'PASS',
      checksEvaluated: Math.max(checksEvaluated, 1),
      findings
    };
    const hostHeaderOut = await hostHeaderRebindingChecks.run(ctx);
    const checkoutIdorOut = await checkoutIdorChecks.run(ctx);
    return mergeRepoAuditorOutputs('api-abuse-cors', [
      {
        output: hostOut,
        bugClasses: [
          'cors-wildcard',
          'browser-llm-api-call',
          'missing-api-rate-limit',
          'idor-missing-owner-scope',
          'rate-limiter-quadratic-eviction-dos'
        ]
      },
      { output: hostHeaderOut, bugClasses: hostHeaderRebindingChecks.bugClasses },
      { output: checkoutIdorOut, bugClasses: checkoutIdorChecks.bugClasses }
    ]);
  }
};
