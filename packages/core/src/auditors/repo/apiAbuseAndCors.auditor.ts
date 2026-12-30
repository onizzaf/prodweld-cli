import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import { hostHeaderRebindingChecks } from './checks/hostHeaderRebindingChecks.js';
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

const CORS_WILDCARD_RE = /Access-Control-Allow-Origin['"]?\s*[:=,]\s*['"]\*['"]|\borigin\s*:\s*(?:['"]\*['"]|true)/i;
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
const DESTRUCTIVE_DB_RE = /\.(?:delete|update)\s*\(|DELETE\s+FROM\b|\bUPDATE\s+[a-zA-Z0-9_."]+\s+SET\b/i;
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
    ...hostHeaderRebindingChecks.bugClasses
  ],
  async run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    for (const file of getProductionFiles(ctx)) {
      const lower = file.relPath.toLowerCase();
      if (SKIP_API_FILE_RE.test(lower)) {
        continue;
      }
      if (!CODE_EXT_RE.test(lower)) continue;

      checksEvaluated++;
      const text = file.readText();
      if (!text) continue;

      // 1. Wildcard CORS (exempt non-credentialed public read-only routes & dev build configs)
      const corsMatch = CORS_WILDCARD_RE.exec(text);
      if (corsMatch) {
        const hasCreds = CORS_CREDS_RE.test(text);
        const isDevConfig = DEV_CONFIG_FILE_RE.test(lower);
        const isPublicReadOnly = PUBLIC_READONLY_CORS_ROUTE_RE.test(file.relPath) || PUBLIC_READONLY_CORS_ROUTE_RE.test(text);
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
      const codeNoComments = getStrippedCode(file);
      const hasHttpVerbExport =
        /\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE|action)\b|\bexport\s+const\s+(?:GET|POST|PUT|PATCH|DELETE|action)\s*=/.test(
          codeNoComments
        );
      const isUiRouteComponent =
        /\.(?:tsx|jsx)$/.test(lower) && !isUseServer && !hasHttpVerbExport;
      if ((API_ROUTE_RE.test(file.relPath) || isUseServer) && !isClientFile && !isUiRouteComponent) {
        const definesEmailHelper =
          /\bexport\s+(?:default\s+)?(?:async\s+)?function\s+(?:render[A-Z]\w*Email|sendWelcomeEmail)\b|\bexport\s+const\s+(?:render[A-Z]\w*Email|sendWelcomeEmail)\s*=/.test(
            codeNoComments
          );
        const isHttpRouteHandler =
          hasHttpVerbExport ||
          /\bexport\s+default\s+(?:async\s+)?function\s+handler\b|\b(?:router|app)\.(?:get|post|put|patch|delete)\s*\(/i.test(
            codeNoComments
          );
        const isNonHttpHelper =
          NON_HTTP_SERVER_HELPER_RE.test(file.relPath) || (definesEmailHelper && !isHttpRouteHandler);
        const sanitizedForSensitive = codeNoComments
          .replace(CONSOLE_LOG_CALL_RE, (m) => m.replace(/[^\r\n]/g, ' '))
          .replace(PROSE_MSG_PROP_RE, (m) => m.replace(/[^\r\n]/g, ' '))
          .replace(REDIRECT_TO_LOGIN_RE, (m) => m.replace(/[^\r\n]/g, ' '))
          .replace(REGEX_LOGIN_PATH_RE, (m) => m.replace(/[^\r\n]/g, ' '))
          .replace(TS_ACTION_UNION_RE, (m) => m.replace(/[^\r\n]/g, ' '))
          .replace(OUTBOUND_BASIC_AUTH_LOGIN_PROP_RE, (m) => m.replace(/[^\r\n]/g, ' '));
        const sensitiveMatch = !isNonHttpHelper ? SENSITIVE_ROUTE_RE.exec(sanitizedForSensitive) : null;
        if (sensitiveMatch && !RATE_LIMIT_RE.test(codeNoComments)) {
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

        const destructiveMatch = DESTRUCTIVE_DB_RE.exec(codeNoComments);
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
          !WEBHOOK_OR_CRON_ROUTE_RE.test(file.relPath) &&
          CALLER_MUTATION_ID_RE.test(codeNoComments) &&
          !ROUTE_AUTH_PRESENT_RE.test(codeNoComments);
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
      { output: hostHeaderOut, bugClasses: hostHeaderRebindingChecks.bugClasses }
    ]);
  }
};
