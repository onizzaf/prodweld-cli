import { parseSourceFile, walkAst } from '../../analysis/astHelper.js';
import { extractDbSchemaGraph } from '../../analysis/schemaExtractor.js';
import type {
  ArcContextGraphV2,
  AuditFinding,
  DbSchemaGraph,
  ProdWeldRepoAuditor,
  SecurityTheaterStubEntry
} from '../../types.js';
import { disabledButtonA11yChecks } from './checks/disabledButtonA11yChecks.js';
import { hashRouterQueryChecks } from './checks/hashRouterQueryChecks.js';
import { stateFileConcurrencyChecks } from './checks/stateFileConcurrencyChecks.js';
import { uncheckedDbMutationErrorChecks } from './checks/uncheckedDbMutationErrorCheck.js';
import { extractDelimitedWindow, getStrippedCode, stripJsCommentsPreserveLines } from './lexingHelpers.js';
import { mergeRepoAuditorOutputs } from './mergedAuditorHelper.js';
import { getProductionFiles } from '../../runner/posixPathUtils.js';

const AUDITOR_ID = 'vibe-code-structural';
const CODE_EXT_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;
const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|\.git|dist|out|coverage|fixtures|__tests__)\/|\.(?:test|spec)\.[^/]+$|\.auditor\.ts$/i;

const ORM_SIMPLE_QUERY_RE =
  /\b(?:prisma\.[A-Za-z0-9_]+\.(?:findUnique|findFirst|findMany|count)|(?:[A-Za-z0-9_]+Model|User|Order|Account)\.(?:findById|findOne))\s*\(/;

function isIdentCharCode(code: number): boolean {
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code === 95 ||
    code === 36
  );
}

function isWsCharCode(code: number): boolean {
  return code === 32 || code === 9 || code === 10 || code === 13;
}

/**
 * Strictly O(N) ORM query detector (no ReDoS, no lossy length caps):
 * - Matches Prisma/Model simple calls via word-anchored regex.
 * - Matches `db.select(...).from(` of arbitrary length in a single linear pass
 *   over comment-stripped text with string/template skipping and a paren stack.
 */
function hasOrmQuery(text: string): boolean {
  if (
    (text.includes('prisma.') ||
      text.includes('Model.') ||
      text.includes('User.') ||
      text.includes('Order.') ||
      text.includes('Account.')) &&
    ORM_SIMPLE_QUERY_RE.test(text)
  ) {
    return true;
  }
  if (!text.includes('db.select') || !text.includes('.from')) {
    return false;
  }

  const clean = stripJsCommentsPreserveLines(text, true, true);
  const len = clean.length;
  const parenStack: boolean[] = [];
  let i = 0;

  while (i < len) {
    const ch = clean.charCodeAt(i);

    if (
      ch === 100 &&
      clean.startsWith('db.select', i) &&
      (i === 0 || !isIdentCharCode(clean.charCodeAt(i - 1)))
    ) {
      let j = i + 9;
      if (j < len && !isIdentCharCode(clean.charCodeAt(j))) {
        while (j < len && isWsCharCode(clean.charCodeAt(j))) j++;
        if (j < len && clean.charCodeAt(j) === 40) {
          parenStack.push(true);
          i = j + 1;
          continue;
        }
      }
    }

    if (ch === 40) {
      parenStack.push(false);
    } else if (ch === 41) {
      const wasDbSelect = parenStack.pop();
      if (wasDbSelect) {
        let j = i + 1;
        while (j < len && isWsCharCode(clean.charCodeAt(j))) j++;
        if (clean.startsWith('.from', j)) {
          let k = j + 5;
          if (k < len && !isIdentCharCode(clean.charCodeAt(k))) {
            while (k < len && isWsCharCode(clean.charCodeAt(k))) k++;
            if (k < len && clean.charCodeAt(k) === 40) {
              return true;
            }
          }
        }
      }
    }

    i++;
  }

  return false;
}

const BALANCE_VAR_RE = /\b(?:balance|credits?|inventory|stock|walletBalance|quotaRemaining)\b/i;
const ATOMIC_GUARD_RE = /\$transaction\b|\.transaction\s*\(|FOR\s+UPDATE|\b(?:decrement|increment)\s*:|sql`[^`]*-\s*\$\{/i;
const NON_ATOMIC_READ_RE = /\b(?:findUnique|findFirst|findById|findOne|select\s*\()/;
const NON_ATOMIC_WRITE_RE = /\.(?:update|updateOne|save)\s*\(/;
const ARITHMETIC_WRITE_RE = /(?:balance|credits?|inventory|stock|walletBalance|quotaRemaining)\s*(?::\s*[^,\n}]*[-+]|\s*[-+]=)/i;

const MONEY_MUTATION_CALL_RE =
  /\b(?:charges\.create|transfers\.create|refunds\.create|paymentIntents\.create|payouts\.create|orders\.create)\s*\(/;
const IDEMPOTENCY_GUARD_RE =
  /\b(?:idempotencyKey|idempotency_key|Idempotency-Key|idempotency|processedEvents|seenEvents|webhookEvents|alreadyProcessed|upsert|onConflictDoNothing|onConflictDoUpdate|dedupKey)\b/i;

/**
 * Strictly O(N) Hono cors({ origin: "*", credentials: true }) detector (no ReDoS, no length cap):
 * Single-pass brace-stack scan over comment-stripped text supporting arbitrary block length
 * and either property order.
 */
function findUnsafeHonoCors(text: string): { index: number; evidence: string } | null {
  if (!text.includes('cors')) return null;
  const clean = stripJsCommentsPreserveLines(text, true, true);
  const len = clean.length;
  type CorsFrame = { start: number; hasOriginStar: boolean; hasCredTrue: boolean } | null;
  const braceStack: CorsFrame[] = [];
  let i = 0;

  const skipWs = (pos: number): number => {
    while (pos < len && isWsCharCode(clean.charCodeAt(pos))) pos++;
    return pos;
  };

  while (i < len) {
    const ch = clean.charCodeAt(i);

    if (
      ch === 99 &&
      clean.startsWith('cors', i) &&
      (i === 0 || !isIdentCharCode(clean.charCodeAt(i - 1))) &&
      (i + 4 >= len || !isIdentCharCode(clean.charCodeAt(i + 4)))
    ) {
      let j = skipWs(i + 4);
      if (j < len && clean.charCodeAt(j) === 40) {
        j = skipWs(j + 1);
        if (j < len && clean.charCodeAt(j) === 123) {
          braceStack.push({ start: i, hasOriginStar: false, hasCredTrue: false });
          i = j + 1;
          continue;
        }
      }
    }

    const top = braceStack.length > 0 ? braceStack[braceStack.length - 1] : null;

    if (ch === 123) {
      braceStack.push(null);
      i++;
      continue;
    }
    if (ch === 125) {
      const popped = braceStack.pop();
      if (popped && popped.hasOriginStar && popped.hasCredTrue) {
        return {
          index: popped.start,
          evidence: text.slice(popped.start, Math.min(i + 1, popped.start + 120)).replace(/\s+/g, ' ')
        };
      }
      i++;
      continue;
    }

    if (top) {
      if (
        ch === 111 &&
        clean.startsWith('origin', i) &&
        (i === 0 || !isIdentCharCode(clean.charCodeAt(i - 1))) &&
        (i + 6 >= len || !isIdentCharCode(clean.charCodeAt(i + 6)))
      ) {
        let j = skipWs(i + 6);
        if (j < len && clean.charCodeAt(j) === 58) {
          j = skipWs(j + 1);
          const q = j < len ? clean.charCodeAt(j) : 0;
          if (
            j + 2 < len &&
            (q === 39 || q === 34 || q === 96) &&
            text.charCodeAt(j) === q &&
            text.charCodeAt(j + 1) === 42 &&
            text.charCodeAt(j + 2) === q
          ) {
            top.hasOriginStar = true;
            i = j + 3;
            continue;
          }
        }
      }
      if (
        ch === 99 &&
        clean.startsWith('credentials', i) &&
        (i === 0 || !isIdentCharCode(clean.charCodeAt(i - 1))) &&
        (i + 11 >= len || !isIdentCharCode(clean.charCodeAt(i + 11)))
      ) {
        let j = skipWs(i + 11);
        if (j < len && clean.charCodeAt(j) === 58) {
          j = skipWs(j + 1);
          if (
            clean.startsWith('true', j) &&
            (j + 4 >= len || !isIdentCharCode(clean.charCodeAt(j + 4)))
          ) {
            top.hasCredTrue = true;
            i = j + 4;
            continue;
          }
        }
      }
    }

    i++;
  }

  return null;
}
const DRIZZLE_MUTATION_RE = /\bdb\.(?:delete|update)\s*\([^)]+\)/g;
const BULLMQ_WORKER_RE = /\bnew\s+Worker\s*\(/g;
const PUBLIC_CLAIM_FILE_RE =
  /(?:^|\/)(?:index\.html|README\.md|(?:docs\/)?(?:PRIVACY|SUBPROCESSORS)[^/]*\.md|public\/(?:[^/]+\/)*[^/]+\.html|public\/llms\.txt)$|(?:^|\/)(?:src|app|pages)\/.*(?:privacy|subprocessor|approval|about|trust).*\.(?:tsx?|jsx?|html|md|svelte|astro|vue)$/i;
const PRIVACY_SUBPROCESSOR_PAGE_RE =
  /(?:^|\/)(?:(?:docs\/)?(?:PRIVACY|SUBPROCESSORS)[^/]*\.md|public\/(?:[^/]+\/)*(?:privacy|subprocessors|it[-_]?approval)[^/]*\.html|(?:src|app|pages)\/.*(?:privacy|subprocessor|it[-_]?approval).*\.(?:tsx?|jsx?|html|md|svelte|astro|vue))$/i;
const PRIVACY_DISCLOSURE_SECTION_RE =
  /\b(?:subprocessors?|third[- ]party\s+(?:service\s+providers?|processors?|services|integrations?)|service\s+providers?\s*(?:&amp;|&|and)\s*data\s+flows?|data\s+processors?)\b/i;
const SERVER_OR_API_CODE_RE =
  /(?:^|\/)(?:server|api|functions|workers|backend|app\/api|src\/app\/api|pages\/api|src\/pages\/api)\/.*\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;
const STRICT_ZERO_EXTERNAL_CLAIM_RE =
  /\b(?:(?:100%\s+client[- ]side|strictly\s+static|offline[- ]only|zero\s+third[- ]party(?:\s+(?:requests?|calls?|apis?|servers?|subprocessors?|network|services?|backends?|processing|sharing|data\s+(?:sharing|transfers?)|dependencies))?(?!\s+(?:analytics|tracking|trackers|ads|advertising|cookies|telemetry|audit\s+telemetry))|no\s+external\s+(?:requests?|network\s+calls?|apis?|servers?))\b|connect-src\s+'none'(?!\w))/i;

const EXTERNAL_SUBPROCESSOR_PROVIDERS: ReadonlyArray<{
  id: string;
  label: string;
  codeRe: RegExp;
  disclosureRe: RegExp;
}> = [
  {
    id: 'google-gemini',
    label: 'Google Gemini / GenAI',
    codeRe: /@google\/(?:genai|generative-ai)|generativelanguage\.googleapis\.com/i,
    disclosureRe: /\b(?:gemini|google\s+(?:ai|genai|generative\s+ai)|vertex\s+ai|generativelanguage\.googleapis\.com)\b/i
  },
  {
    id: 'openai',
    label: 'OpenAI',
    codeRe: /(?:from\s+['"]openai(?:\/[^'"]*)?['"]|(?:require|import)\s*\(\s*['"]openai(?:\/[^'"]*)?['"]\s*\)|api\.openai\.com)/i,
    disclosureRe: /\b(?:openai|chatgpt|api\.openai\.com)\b/i
  },
  {
    id: 'anthropic',
    label: 'Anthropic',
    codeRe: /@anthropic-ai\/sdk|api\.anthropic\.com/i,
    disclosureRe: /\b(?:anthropic|claude|api\.anthropic\.com)\b/i
  },
  {
    id: 'stripe',
    label: 'Stripe',
    codeRe: /(?:from\s+['"]stripe(?:\/[^'"]*)?['"]|(?:require|import)\s*\(\s*['"]stripe(?:\/[^'"]*)?['"]\s*\)|api\.stripe\.com)/i,
    disclosureRe: /\b(?:stripe|api\.stripe\.com)\b/i
  },
  {
    id: 'sentry',
    label: 'Sentry',
    codeRe: /@sentry\/(?:node|nextjs|cloudflare|remix|sveltekit|astro)|ingest\.sentry\.io/i,
    disclosureRe: /\bsentry\b/i
  },
  {
    id: 'resend',
    label: 'Resend',
    codeRe: /(?:from\s+['"]resend(?:\/[^'"]*)?['"]|(?:require|import)\s*\(\s*['"]resend(?:\/[^'"]*)?['"]\s*\)|api\.resend\.com)/i,
    disclosureRe: /\bresend\b/i
  },
  {
    id: 'supabase',
    label: 'Supabase',
    codeRe: /@supabase\/(?:supabase-js|ssr)|\.supabase\.co\b/i,
    disclosureRe: /\bsupabase\b/i
  },
  {
    id: 'groq',
    label: 'Groq',
    codeRe: /(?:from\s+['"]groq-sdk(?:\/[^'"]*)?['"]|(?:require|import)\s*\(\s*['"]groq-sdk(?:\/[^'"]*)?['"]\s*\)|api\.groq\.com)/i,
    disclosureRe: /\b(?:groq|api\.groq\.com)\b/i
  },
  {
    id: 'mistral',
    label: 'Mistral AI',
    codeRe: /@mistralai\/|api\.mistral\.ai/i,
    disclosureRe: /\b(?:mistral|api\.mistral\.ai)\b/i
  },
  {
    id: 'deepseek',
    label: 'DeepSeek',
    codeRe: /api\.deepseek\.com/i,
    disclosureRe: /\b(?:deepseek|api\.deepseek\.com)\b/i
  },
  {
    id: 'cohere',
    label: 'Cohere',
    codeRe: /(?:from\s+['"]cohere-ai(?:\/[^'"]*)?['"]|api\.cohere\.(?:ai|com))/i,
    disclosureRe: /\b(?:cohere|api\.cohere\.(?:ai|com))\b/i
  },
  {
    id: 'together',
    label: 'Together AI',
    codeRe: /api\.together\.xyz/i,
    disclosureRe: /\b(?:together\s*ai|api\.together\.xyz)\b/i
  },
  {
    id: 'clerk',
    label: 'Clerk',
    codeRe: /@clerk\/(?:nextjs|backend|express|fastify|remix)/i,
    disclosureRe: /\bclerk\b/i
  },
  {
    id: 'posthog',
    label: 'PostHog',
    codeRe: /(?:from\s+['"]posthog(?:-node|-js)?(?:\/[^'"]*)?['"]|(?:require|import)\s*\(\s*['"]posthog(?:-node|-js)?(?:\/[^'"]*)?['"]\s*\)|(?:app|us|eu)\.posthog\.com)/i,
    disclosureRe: /\bposthog\b/i
  },
  {
    id: 'mixpanel',
    label: 'Mixpanel',
    codeRe: /(?:from\s+['"]mixpanel(?:\/[^'"]*)?['"]|(?:require|import)\s*\(\s*['"]mixpanel(?:\/[^'"]*)?['"]\s*\)|api(?:-eu)?\.mixpanel\.com)/i,
    disclosureRe: /\bmixpanel\b/i
  },
  {
    id: 'cloudflare-turnstile',
    label: 'Cloudflare Turnstile',
    codeRe: /challenges\.cloudflare\.com\/turnstile\/v0\/siteverify/i,
    disclosureRe: /\b(?:cloudflare\s+turnstile|turnstile|challenges\.cloudflare\.com)\b/i
  }
];

// Digest §3 net-new broad AI-app advisory checks (mapped onto existing bug classes for zero-conflict parity):
// 1) print-portal-afterprint-lifecycle (P2 advisory)
const WINDOW_PRINT_CALL_RE = /\bwindow\.print\s*\(\s*\)/;
const AFTERPRINT_GUARD_RE = /\bafterprint\b|\bmatchMedia\s*\(\s*['"]print['"]\s*\)/i;
const SHORT_PRINT_UNMOUNT_TIMEOUT_RE =
  /\bsetTimeout\s*\(\s*(?:(?:\(\s*\)\s*=>|function\s*\(\s*\))\s*\{?[\s\S]{0,180}?(?:setPrint\w*\s*\(\s*(?:false|null)\s*\)|setShowPrint\w*\s*\(\s*false\s*\)|setIsPrinting\s*\(\s*false\s*\)|(?:close|cleanup|unmount|clear|hide)Print\w*\s*\(|unmount\s*\(\s*\)|\.(?:remove|removeChild)\s*\()[\s\S]{0,80}?|(?:cleanup|close|unmount|clear|hide|end|finish)(?:Print\w*)?|(?:printCleanup|onPrintDone|onAfterPrint))\s*,\s*(\d{1,4})\s*\)/;

// 2) live-region-singleton-and-channel-isolation (shared single rAF canceling interleaved aria-live channels; P2 advisory)
const LIVE_REGION_EXPLICIT_CONTEXT_RE =
  /\baria-live\b|\bariaLive\b|\blive[-_]?region\b|\bsetAttribute\s*\(\s*['"]aria-live['"]/i;
const LIVE_REGION_LOCAL_ANNOUNCEMENT_RE =
  /\baria-live\b|\bariaLive\b|\blive[-_]?region\b|\bannounce\w*\b|\btextContent\b|\binnerText\b/i;
const SHARED_RAF_CANCEL_RE = /\bcancelAnimationFrame\s*\(\s*([A-Za-z_$][\w$.]*)\s*\)/g;

function stripProseCodeAndCommentsPreserveLines(raw: string, normPath: string): string {
  let out = raw;
  // Strip fenced markdown code blocks (``` or ~~~) while keeping line offsets intact
  out = out.replace(/(?:```|~~~)[\s\S]*?(?:```|~~~)/g, (m) => m.replace(/[^\r\n]/g, ' '));
  // Strip inline markdown backtick code spans in docs so quoted CSP syntax (e.g. `connect-src 'none'`) never FPs
  if (/\.(?:md|txt)$/i.test(normPath)) {
    out = out.replace(/`[^`\r\n]+`/g, (m) => ' '.repeat(m.length));
  }
  // Strip inline <code>/<pre>/<script>/<style> blocks and HTML comments
  out = out.replace(/<(?:code|pre|script|style)\b[^>]*>[\s\S]*?<\/(?:code|pre|script|style)>/gi, (m) =>
    m.replace(/[^\r\n]/g, ' ')
  );
  out = out.replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\r\n]/g, ' '));
  if (CODE_EXT_RE.test(normPath)) {
    out = stripJsCommentsPreserveLines(out);
  }
  return out;
}

const SVELTE_RAW_HTML_RE = /\{@html\s+/g;
const ASTRO_RAW_HTML_START_RE = /\bset:html\s*=\s*\{/g;
const ASTRO_FRONTMATTER_RE = /^(\s*---[ \t]*\r?\n(?:[\s\S]*?\r?\n)?---[ \t]*(?:\r?\n|$))/;
const HTML_SANITIZE_FN_NAME_RE = /^(?:sanitizeHtml|escapeHtml|sanitize|purifyHtml|cleanHtml)$/i;
const HTML_SANITIZE_METHOD_NAME_RE = /^(?:sanitize|sanitizeHtml|escapeHtml|purify|cleanHtml)$/i;
const SVELTE_SCRIPT_BLOCK_RE = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
const SVELTE_STYLE_BLOCK_RE = /<style\b[^>]*>([\s\S]*?)<\/style>/gi;

function isHtmlSanitizerCalleeAst(ts: any, rawCallee: any): boolean {
  const callee = unwrapTsExpr(ts, rawCallee);
  if (!callee) return false;
  if (ts.isIdentifier(callee)) {
    return HTML_SANITIZE_FN_NAME_RE.test(callee.text);
  }
  if (ts.isPropertyAccessExpression(callee) && !callee.questionDotToken) {
    return HTML_SANITIZE_METHOD_NAME_RE.test(callee.name.text);
  }
  return false;
}

function isSafeHtmlFragmentAst(ts: any, rawNode: any, depth = 0): boolean {
  if (depth > 8) return false;
  const node = unwrapTsExpr(ts, rawNode);
  if (!node) return false;
  if (isStaticStringNode(ts, node)) return true;
  return isSanitizedHtmlExprAst(ts, node, depth + 1);
}

function isSanitizedHtmlExprAst(ts: any, rawNode: any, depth = 0): boolean {
  if (depth > 8) return false;
  const node = unwrapTsExpr(ts, rawNode);
  if (!node) return false;
  if (ts.isCallExpression(node) && !node.questionDotToken) {
    if (node.arguments.length >= 1 && isHtmlSanitizerCalleeAst(ts, node.expression)) {
      return true;
    }
    // Allow pure string-trimming/case methods chained directly on an already-sanitized result
    if (
      ts.isPropertyAccessExpression(node.expression) &&
      !node.expression.questionDotToken &&
      /^(?:trim|trimStart|trimEnd|toLowerCase|toUpperCase)$/.test(node.expression.name.text) &&
      node.arguments.length === 0
    ) {
      return isSanitizedHtmlExprAst(ts, node.expression.expression, depth + 1);
    }
    return false;
  }
  if (ts.isTemplateExpression(node)) {
    let hasSanitizedSpan = false;
    for (const span of node.templateSpans) {
      if (!isSafeHtmlFragmentAst(ts, span.expression, depth + 1)) return false;
      if (isSanitizedHtmlExprAst(ts, span.expression, depth + 1)) hasSanitizedSpan = true;
    }
    return hasSanitizedSpan;
  }
  if (ts.isBinaryExpression(node)) {
    const op = node.operatorToken.kind;
    if (
      op === ts.SyntaxKind.PlusToken ||
      op === ts.SyntaxKind.BarBarToken ||
      op === ts.SyntaxKind.QuestionQuestionToken
    ) {
      const leftSafe = isSafeHtmlFragmentAst(ts, node.left, depth + 1);
      const rightSafe = isSafeHtmlFragmentAst(ts, node.right, depth + 1);
      if (!leftSafe || !rightSafe) return false;
      return (
        isSanitizedHtmlExprAst(ts, node.left, depth + 1) ||
        isSanitizedHtmlExprAst(ts, node.right, depth + 1)
      );
    }
    if (op === ts.SyntaxKind.AmpersandAmpersandToken) {
      return isSanitizedHtmlExprAst(ts, node.right, depth + 1);
    }
    return false;
  }
  if (ts.isConditionalExpression(node)) {
    const trueSafe = isSafeHtmlFragmentAst(ts, node.whenTrue, depth + 1);
    const falseSafe = isSafeHtmlFragmentAst(ts, node.whenFalse, depth + 1);
    if (!trueSafe || !falseSafe) return false;
    return (
      isSanitizedHtmlExprAst(ts, node.whenTrue, depth + 1) ||
      isSanitizedHtmlExprAst(ts, node.whenFalse, depth + 1)
    );
  }
  return false;
}

function maskAstroFrontmatterAndComments(astroText: string): string {
  let out = astroText.replace(ASTRO_FRONTMATTER_RE, (m) =>
    m.replace(/[^\r\n]/g, ' ')
  );
  out = out.replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\r\n]/g, ' '));
  // Strictly match single self-contained JSX comments `{/* ... */}` with no embedded `*/`
  // so `set:html={/* comment */ rawHtml}` followed by a later `*/}` is never swallowed.
  out = out.replace(/\{\s*\/\*(?:(?!\*\/)[\s\S])*\*\/\s*\}/g, (m) => m.replace(/[^\r\n]/g, ' '));
  out = out.replace(SVELTE_SCRIPT_BLOCK_RE, (m) => m.replace(/[^\r\n]/g, ' '));
  out = out.replace(SVELTE_STYLE_BLOCK_RE, (m) => m.replace(/[^\r\n]/g, ' '));
  return out;
}

function isSvelteJsScriptAttrs(attrs: string): boolean {
  const typeMatch = /\btype\s*=\s*['"]?([^'"\s>]+)/i.exec(attrs);
  if (!typeMatch) return true;
  const mime = (typeMatch[1] ?? '').toLowerCase();
  return (
    mime === 'module' ||
    mime === 'text/javascript' ||
    mime === 'application/javascript' ||
    mime === 'text/typescript'
  );
}

function unwrapTsExpr(ts: any, node: any): any {
  let cur = node;
  while (
    cur &&
    (ts.isParenthesizedExpression(cur) ||
      ts.isAsExpression(cur) ||
      ts.isSatisfiesExpression?.(cur) ||
      ts.isNonNullExpression(cur) ||
      ts.isTypeAssertionExpression(cur))
  ) {
    cur = cur.expression;
  }
  return cur;
}

function isStaticStringNode(ts: any, node: any): boolean {
  return Boolean(node && (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)));
}

function isPureJsonStringifyCallAst(ts: any, rawNode: any, jsonShadowed: boolean): boolean {
  if (jsonShadowed) return false;
  const node = unwrapTsExpr(ts, rawNode);
  if (!node || !ts.isCallExpression(node) || node.questionDotToken) return false;
  if (!ts.isPropertyAccessExpression(node.expression) || node.expression.questionDotToken) return false;
  const propName = node.expression.name.text;
  if (
    propName === 'stringify' &&
    ts.isIdentifier(node.expression.expression) &&
    node.expression.expression.text === 'JSON'
  ) {
    return true;
  }
  if ((propName === 'replace' || propName === 'replaceAll') && node.arguments.length === 2) {
    const arg0 = unwrapTsExpr(ts, node.arguments[0]);
    const arg1 = unwrapTsExpr(ts, node.arguments[1]);
    const validSearch = Boolean(arg0 && (ts.isRegularExpressionLiteral(arg0) || isStaticStringNode(ts, arg0)));
    const validReplacement = isStaticStringNode(ts, arg1);
    if (!validSearch || !validReplacement) return false;
    return isPureJsonStringifyCallAst(ts, node.expression.expression, jsonShadowed);
  }
  return false;
}

function unwrapDerivedCallAst(ts: any, rawNode: any): { kind: 'expr'; expr: any } | { kind: 'block'; block: any } | null {
  const node = unwrapTsExpr(ts, rawNode);
  if (!node || !ts.isCallExpression(node) || node.questionDotToken || node.arguments.length !== 1) return null;
  if (ts.isIdentifier(node.expression) && node.expression.text === '$derived') {
    return { kind: 'expr', expr: node.arguments[0] };
  }
  if (
    ts.isPropertyAccessExpression(node.expression) &&
    !node.expression.questionDotToken &&
    ts.isIdentifier(node.expression.expression) &&
    node.expression.expression.text === '$derived' &&
    node.expression.name.text === 'by'
  ) {
    const cb = unwrapTsExpr(ts, node.arguments[0]);
    if (!cb || !(ts.isArrowFunction(cb) || ts.isFunctionExpression(cb))) return null;
    if (cb.parameters.length !== 0) return null;
    if (cb.modifiers?.some((m: any) => m.kind === ts.SyntaxKind.AsyncKeyword)) return null;
    return ts.isBlock(cb.body) ? { kind: 'block', block: cb.body } : { kind: 'expr', expr: cb.body };
  }
  return null;
}

function everyDirectReturnMatches(ts: any, blockNode: any, predicate: (expr: any) => boolean): boolean {
  let returnCount = 0;
  let allSafe = true;
  walkAst(ts, blockNode, (node) => {
    if (!allSafe) return 'stop';
    if (node !== blockNode && (ts.isFunctionLike(node) || ts.isClassLike(node))) return false;
    if (ts.isReturnStatement(node)) {
      returnCount++;
      if (!node.expression || !predicate(node.expression)) {
        allSafe = false;
        return 'stop';
      }
      return false;
    }
  });
  return returnCount > 0 && allSafe;
}

function collectBindingIdentifiers(ts: any, nameNode: any, out: Set<string>): void {
  if (!nameNode) return;
  if (ts.isIdentifier(nameNode)) {
    out.add(nameNode.text);
    return;
  }
  if (ts.isObjectBindingPattern(nameNode) || ts.isArrayBindingPattern(nameNode)) {
    for (const el of nameNode.elements) {
      if (ts.isBindingElement(el)) collectBindingIdentifiers(ts, el.name, out);
    }
  }
}

function collectLhsAssignedIdentifiers(ts: any, lhs: any, out: Set<string>): void {
  const node = unwrapTsExpr(ts, lhs);
  if (!node) return;
  if (ts.isIdentifier(node)) {
    out.add(node.text);
    return;
  }
  if (ts.isArrayLiteralExpression(node)) {
    for (const el of node.elements) {
      collectLhsAssignedIdentifiers(ts, ts.isSpreadElement(el) ? el.expression : el, out);
    }
    return;
  }
  if (ts.isObjectLiteralExpression(node)) {
    for (const prop of node.properties) {
      if (ts.isShorthandPropertyAssignment(prop)) out.add(prop.name.text);
      else if (ts.isPropertyAssignment(prop)) collectLhsAssignedIdentifiers(ts, prop.initializer, out);
      else if (ts.isSpreadAssignment(prop)) collectLhsAssignedIdentifiers(ts, prop.expression, out);
    }
    return;
  }
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
    collectLhsAssignedIdentifiers(ts, node.left, out);
  }
}

function exprContainsLdJsonStaticMarkerAst(ts: any, rawNode: any): boolean {
  const node = unwrapTsExpr(ts, rawNode);
  if (!node) return false;
  if (isStaticStringNode(ts, node)) return /application\/ld\+json/i.test(node.text);
  if (ts.isTemplateExpression(node)) {
    if (/application\/ld\+json/i.test(node.head.text)) return true;
    for (const span of node.templateSpans) {
      if (/application\/ld\+json/i.test(span.literal.text)) return true;
      if (exprContainsLdJsonStaticMarkerAst(ts, span.expression)) return true;
    }
    return false;
  }
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    return (
      exprContainsLdJsonStaticMarkerAst(ts, node.left) ||
      exprContainsLdJsonStaticMarkerAst(ts, node.right)
    );
  }
  return false;
}

function isSafeJsonValueNodeAst(
  ts: any,
  rawNode: any,
  jsonStringifiedVars: Set<string>,
  jsonShadowed: boolean,
  depth = 0
): boolean {
  if (depth > 8) return false;
  const node = unwrapTsExpr(ts, rawNode);
  if (!node) return false;
  if (isStaticStringNode(ts, node)) return true;
  if (ts.isIdentifier(node)) return jsonStringifiedVars.has(node.text);
  if (isPureJsonStringifyCallAst(ts, node, jsonShadowed)) return true;
  if (ts.isTemplateExpression(node)) {
    return node.templateSpans.every((span: any) =>
      isSafeJsonValueNodeAst(ts, span.expression, jsonStringifiedVars, jsonShadowed, depth + 1)
    );
  }
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    return (
      isSafeJsonValueNodeAst(ts, node.left, jsonStringifiedVars, jsonShadowed, depth + 1) &&
      isSafeJsonValueNodeAst(ts, node.right, jsonStringifiedVars, jsonShadowed, depth + 1)
    );
  }
  return false;
}

function isSafeJsonLdNodeAst(
  ts: any,
  rawNode: any,
  jsonStringifiedVars: Set<string>,
  jsonShadowed: boolean
): boolean {
  return (
    exprContainsLdJsonStaticMarkerAst(ts, rawNode) &&
    isSafeJsonValueNodeAst(ts, rawNode, jsonStringifiedVars, jsonShadowed, 0)
  );
}

function analyzeSvelteJsonLdProvenance(
  svelteText: string,
  normPath: string
): {
  templateMarkup: string;
  jsonStringifiedVars: Set<string>;
  safeJsonLdVars: Set<string>;
  jsonShadowed: boolean;
} {
  const noHtmlComments = svelteText.replace(/<!--[\s\S]*?-->/g, (m) => m.replace(/[^\r\n]/g, ' '));
  const scriptBlocks: string[] = [];
  let templateMarkup = noHtmlComments.replace(SVELTE_SCRIPT_BLOCK_RE, (full, attrs: string, body: string) => {
    if (isSvelteJsScriptAttrs(attrs ?? '')) {
      scriptBlocks.push(body ?? '');
      return full.replace(/[^\r\n]/g, ' ');
    }
    return full;
  });
  templateMarkup = templateMarkup.replace(SVELTE_STYLE_BLOCK_RE, (full) => full.replace(/[^\r\n]/g, ' '));

  const mutatedVars = new Set<string>();
  const mutableCandidates = new Set<string>();
  const topLevelDecls: Array<{ name: string; rhs: any; ts: any }> = [];
  let jsonShadowed = false;

  for (let idx = 0; idx < scriptBlocks.length; idx++) {
    const parsed = parseSourceFile(`${normPath.replace(/\.svelte$/i, '')}.script${idx}.ts`, scriptBlocks[idx]!);
    if (!parsed) continue;
    const { ts, sourceFile } = parsed;
    const reactiveAssignments = new Set<any>();

    for (const stmt of sourceFile.statements) {
      if (ts.isVariableStatement(stmt)) {
        const isExported = Boolean(stmt.modifiers?.some((m: any) => m.kind === ts.SyntaxKind.ExportKeyword));
        const isConst = Boolean(stmt.declarationList.flags & ts.NodeFlags.Const);
        for (const decl of stmt.declarationList.declarations) {
          const bound = new Set<string>();
          collectBindingIdentifiers(ts, decl.name, bound);
          if (bound.has('JSON')) jsonShadowed = true;
          if (isExported) {
            for (const b of bound) mutatedVars.add(b);
            continue;
          }
          if (ts.isIdentifier(decl.name)) {
            if (!isConst) mutableCandidates.add(decl.name.text);
            if (decl.initializer) {
              topLevelDecls.push({ name: decl.name.text, rhs: decl.initializer, ts });
            }
          } else {
            for (const b of bound) mutatedVars.add(b);
          }
        }
      } else if (
        ts.isLabeledStatement(stmt) &&
        stmt.label.text === '$' &&
        ts.isExpressionStatement(stmt.statement) &&
        ts.isBinaryExpression(stmt.statement.expression) &&
        stmt.statement.expression.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
        ts.isIdentifier(stmt.statement.expression.left)
      ) {
        const bin = stmt.statement.expression;
        reactiveAssignments.add(bin);
        mutableCandidates.add(bin.left.text);
        topLevelDecls.push({ name: bin.left.text, rhs: bin.right, ts });
      }
    }

    for (const stmt of sourceFile.statements) {
      const stack: Array<{ node: any; isTopLevelStmt: boolean }> = [{ node: stmt, isTopLevelStmt: true }];
      while (stack.length > 0) {
        const { node, isTopLevelStmt } = stack.pop()!;
        if (!node) continue;
        if (
          ts.isBinaryExpression(node) &&
          node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
          node.operatorToken.kind <= ts.SyntaxKind.LastAssignment &&
          !reactiveAssignments.has(node)
        ) {
          collectLhsAssignedIdentifiers(ts, node.left, mutatedVars);
          if (mutatedVars.has('JSON')) jsonShadowed = true;
        } else if (
          (ts.isPrefixUnaryExpression(node) || ts.isPostfixUnaryExpression(node)) &&
          (node.operator === ts.SyntaxKind.PlusPlusToken || node.operator === ts.SyntaxKind.MinusMinusToken)
        ) {
          collectLhsAssignedIdentifiers(ts, node.operand, mutatedVars);
        } else if (!isTopLevelStmt && ts.isVariableDeclaration(node)) {
          const nested = new Set<string>();
          collectBindingIdentifiers(ts, node.name, nested);
          if (nested.has('JSON')) jsonShadowed = true;
        }
        const children: any[] = [];
        ts.forEachChild(node, (child: any) => {
          children.push(child);
        });
        for (let ci = children.length - 1; ci >= 0; ci--) {
          stack.push({ node: children[ci], isTopLevelStmt: false });
        }
      }
    }
  }

  for (const name of mutableCandidates) {
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const templateMutRe = new RegExp(
      `bind:[A-Za-z0-9_:]+\\s*=\\s*\\{\\s*${escaped}\\s*\\}|\\b${escaped}\\s*(?:[+\\-*/%&|^]?=|\\?\\?=|\\|\\|=|&&=)(?!=)`
    );
    if (templateMutRe.test(templateMarkup)) {
      mutatedVars.add(name);
    }
  }

  const jsonStringifiedVars = new Set<string>();
  const unsafeJsonStringifyVars = new Set<string>();
  for (const decl of topLevelDecls) {
    if (mutatedVars.has(decl.name) || unsafeJsonStringifyVars.has(decl.name)) continue;
    const { ts, rhs } = decl;
    const derived = unwrapDerivedCallAst(ts, rhs);
    const isSafe =
      isPureJsonStringifyCallAst(ts, rhs, jsonShadowed) ||
      Boolean(
        derived &&
          (derived.kind === 'block'
            ? everyDirectReturnMatches(ts, derived.block, (e) => isPureJsonStringifyCallAst(ts, e, jsonShadowed))
            : isPureJsonStringifyCallAst(ts, derived.expr, jsonShadowed))
      );
    if (isSafe) {
      jsonStringifiedVars.add(decl.name);
    } else {
      jsonStringifiedVars.delete(decl.name);
      unsafeJsonStringifyVars.add(decl.name);
    }
  }

  const safeJsonLdVars = new Set<string>();
  const unsafeJsonLdVars = new Set<string>();
  for (const decl of topLevelDecls) {
    if (mutatedVars.has(decl.name) || unsafeJsonLdVars.has(decl.name)) continue;
    const { ts, rhs } = decl;
    const derived = unwrapDerivedCallAst(ts, rhs);
    const isSafe =
      isSafeJsonLdNodeAst(ts, rhs, jsonStringifiedVars, jsonShadowed) ||
      Boolean(
        derived &&
          (derived.kind === 'block'
            ? everyDirectReturnMatches(ts, derived.block, (e) =>
                isSafeJsonLdNodeAst(ts, e, jsonStringifiedVars, jsonShadowed)
              )
            : isSafeJsonLdNodeAst(ts, derived.expr, jsonStringifiedVars, jsonShadowed))
      );
    if (isSafe) {
      safeJsonLdVars.add(decl.name);
    } else {
      safeJsonLdVars.delete(decl.name);
      unsafeJsonLdVars.add(decl.name);
    }
  }

  return { templateMarkup, jsonStringifiedVars, safeJsonLdVars, jsonShadowed };
}

// Wave F0 additions in ArcFrame:
const POLICY_SETTER_RE =
  /\bset[A-Z]\w*(?:Policy|Restriction|Overlay|Mode|Lock|Exam|Guard|Access|Feature|Tool|Tools)\s*\(/;
const POLICY_OWNER_OR_LOC_GUARD_RE =
  /\b(?:ownerToken|ownerId|ownerRef|currentOwner|activeOwner|isRestricted|window\.location|location\.hash|location\.search|prevPolicy|priorPolicy|resolveRoutePolicy)\b/i;
const RESTRICTION_QUERY_KEY_RE =
  /(?:policy|restrict|overlay|exam|lock|calc|calculator|hint|hints|tts|audio|speech|tool|tools|keypad|timer|answers|mode)/i;
const FEATURE_DETECT_FN_RE =
  /\b(?:function\s+(?:is\w*Supported|has\w*Support|canUse\w+|supports\w+)\b|(?:const|let|var)\s+(?:is\w*Supported|has\w*Support|canUse\w+|supports\w+)\s*=)/;
const RESTRICTED_BROWSER_GETTER_RE =
  /\b(?:window|globalThis|self)\.(?:speechSynthesis|localStorage|sessionStorage|indexedDB|caches|AudioContext|webkitAudioContext)\b|\bnavigator\.(?:clipboard|mediaDevices|storage)\b/;
const SMOOTH_SCROLL_LITERAL_RE =
  /\.(?:scrollTo|scrollBy|scrollIntoView)\s*\(\s*\{[^}]*\bbehavior\s*:\s*['"]smooth['"]/g;
const REDUCED_MOTION_GUARD_RE = /prefers-reduced-motion/i;
const EXEC_COMMAND_COPY_RE = /document\.execCommand\s*\(\s*['"]copy['"]\s*\)/g;
const CLIPBOARD_WRITE_SWALLOWED_RE =
  /navigator\.clipboard\??\.writeText\s*\([^)]*\)\s*\.catch\s*\(\s*(?:\(\s*(?:_?err)?\s*\)|_?err)?\s*=>\s*(?:\{\s*\}|false|null|undefined|void\s+0)\s*\)|(?:\bvoid\s+)?navigator\.clipboard\??\.writeText\s*\([^)]*\)\s*;/g;
const CLIPBOARD_SWALLOWED_TRY_CATCH_RE =
  /\btry\s*\{[^}]*navigator\.clipboard\??\.writeText\s*\([^)]*\)[^}]*\}\s*catch\s*(?:\([^)]*\))?\s*\{([^}]*)\}/g;
const COPIED_UI_STATE_RE = /\b(?:setCopied|setCopyStatus|Copied!|copied\s*:\s*true)\b/;

// Wave G: Security-theater stub AST fallback (excludes telemetry/metrics middleware like checkMetrics)
const AUTH_ROLE_NAME_RE =
  /^(?:(?:require|verify|ensure|check|validate|authenticate|authorize)(?:Auth|Session|User|Admin|Token|Jwt|Role|Access|Login)|withAuth|authMiddleware|authenticateRequest)$/i;
const WEBHOOK_ROLE_NAME_RE =
  /^(?:verify|validate|check)(?:Webhook|Signature|Hmac|StripeSignature|GithubSignature)$/i;
const SANITIZER_ROLE_NAME_RE =
  /^(?:sanitize|escape|clean)(?:Html|Sql|Path|Input|Url|Redirect|Output)$/i;
const ORIGIN_ROLE_NAME_RE =
  /^(?:isAllowed|validate|check|verify)(?:Origin|Host|Redirect|CorsOrigin)$/i;
const OWNERSHIP_ROLE_NAME_RE =
  /^(?:check|verify|assert|ensure)(?:Ownership|Owner|Tenant|TenantAccess)$/i;

const REAL_VERIFICATION_SIGNAL_RE =
  /\b(?:jwt\.verify|jwtVerify|verifyIdToken|getServerSession|getSession|getUser|auth\.api\.getSession|constructEvent|timingSafeEqual|crypto\.subtle\.verify|createHmac|DOMPurify|escapeHtml|ALLOWED_|allowlist|status\s*\(\s*40[13]|new\s+Response\s*\([^)]*40[13]|throw\s+new|userId\s*===|ownerId\s*===|tenantId\s*===|startsWith\s*\(|new\s+URL\s*\()/i;

function classifyClaimedSecurityRole(
  fnName: string
): SecurityTheaterStubEntry['claimedRole'] | null {
  if (AUTH_ROLE_NAME_RE.test(fnName)) return 'auth-guard';
  if (WEBHOOK_ROLE_NAME_RE.test(fnName)) return 'webhook-verifier';
  if (SANITIZER_ROLE_NAME_RE.test(fnName)) return 'sanitizer';
  if (ORIGIN_ROLE_NAME_RE.test(fnName)) return 'origin-validator';
  if (OWNERSHIP_ROLE_NAME_RE.test(fnName)) return 'ownership-check';
  return null;
}

function detectSecurityTheaterStubsAst(
  rawCode: string,
  filePath: string
): SecurityTheaterStubEntry[] {
  if (
    !/(?:require|verify|ensure|check|validate|authenticate|authorize|sanitize|escape|clean|isAllowed|assert|withAuth|authMiddleware)/i.test(
      rawCode
    )
  ) {
    return [];
  }
  const parsed = parseSourceFile(filePath, rawCode);
  if (!parsed) return [];
  const { ts, sourceFile } = parsed;
  const entries: SecurityTheaterStubEntry[] = [];

  const inspectFn = (fnName: string, bodyNode: any, line: number): void => {
    const claimedRole = classifyClaimedSecurityRole(fnName);
    if (!claimedRole || !bodyNode) return;
    const rawBody = bodyNode.getText(sourceFile);
    const strippedBody = stripJsCommentsPreserveLines(rawBody);
    const compact = strippedBody.replace(/\s+/g, ' ').trim();

    // 1. Fail-open catch: try { ... } catch { return true / next(); }
    const catchMatch = /\bcatch\s*(?:\([^)]*\))?\s*\{([^}]{0,260})\}/.exec(strippedBody);
    if (catchMatch?.[1]) {
      const catchBody = catchMatch[1];
      if (
        (/\breturn\s+(?:true|\{\s*ok\s*:\s*true|\{\s*valid\s*:\s*true)\b|\bnext\s*\(\s*\)/.test(catchBody)) &&
        !/\b(?:throw|401|403|return\s+false|return\s+null)\b/.test(catchBody)
      ) {
        entries.push({
          filePath,
          fnName,
          line,
          claimedRole,
          stubKind: 'fail-open-catch',
          evidence: `${fnName} catch block fails open: ${catchBody.replace(/\s+/g, ' ').trim()}`.slice(0, 140)
        });
        return;
      }
    }

    // 2. Non-timing-safe HMAC / webhook compare
    if (
      claimedRole === 'webhook-verifier' &&
      /(?:signature|sig|hmac|digest)\s*(?:===|!==|==|!=)\s*(?:expected|computed|hash|sig|signature|hmac)/i.test(
        strippedBody
      ) &&
      !/\b(?:timingSafeEqual|crypto\.subtle\.verify)\b/.test(strippedBody)
    ) {
      entries.push({
        filePath,
        fnName,
        line,
        claimedRole,
        stubKind: 'non-timing-safe-hmac',
        evidence: `${fnName} compares webhook signature using non-constant-time ===/!==`.slice(0, 140)
      });
      return;
    }

    // 3. Identity sanitizer: returns input unchanged
    if (claimedRole === 'sanitizer') {
      const idMatch = /^\{\s*return\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*;?\s*\}$/.exec(compact);
      if (idMatch) {
        entries.push({
          filePath,
          fnName,
          line,
          claimedRole,
          stubKind: 'identity-sanitizer',
          evidence: `${fnName} is an identity pass-through: ${compact}`.slice(0, 140)
        });
        return;
      }
    }

    // 4. Dead-branch bypass
    if (
      /\bif\s*\(\s*(?:true|1|!0|process\.env\.SKIP_AUTH|process\.env\.DISABLE_AUTH)\s*\)\s*(?:\{\s*)?(?:return\s+(?:true|next\s*\(\s*\))|next\s*\(\s*\))/.test(
        strippedBody
      )
    ) {
      entries.push({
        filePath,
        fnName,
        line,
        claimedRole,
        stubKind: 'dead-branch-bypass',
        evidence: `${fnName} contains dead-branch / env bypass returning allow`.slice(0, 140)
      });
      return;
    }

    // 5. No-op / TODO allow stub without real verification
    const allows =
      /\breturn\s+(?:true|\{\s*(?:ok|valid|allowed)\s*:\s*true[^}]*\}|\{\s*user\s*:)|\bnext\s*\(\s*\)/.test(
        strippedBody
      );
    if (allows && !REAL_VERIFICATION_SIGNAL_RE.test(strippedBody)) {
      const hasTodo = /\b(?:TODO|FIXME|STUB|PLACEHOLDER)\b/i.test(rawBody);
      entries.push({
        filePath,
        fnName,
        line,
        claimedRole,
        stubKind: hasTodo ? 'todo-unimplemented' : 'noop-return-allow',
        evidence: `${fnName} allows access without verification: ${compact}`.slice(0, 140)
      });
    }
  };

  walkAst(ts, sourceFile, (node) => {
    if (ts.isFunctionDeclaration(node) && node.name && node.body) {
      const pos = node.getStart(sourceFile);
      inspectFn(node.name.text, node.body, sourceFile.getLineAndCharacterOfPosition(pos).line + 1);
    } else if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.initializer &&
      (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))
    ) {
      const pos = node.getStart(sourceFile);
      inspectFn(
        node.name.text,
        node.initializer.body,
        sourceFile.getLineAndCharacterOfPosition(pos).line + 1
      );
    }
  });

  return entries;
}

function collectGlobalPrismaOmittedModels(files: readonly { relPath: string; readText: () => string }[]): Map<string, Set<string>> {
  const omittedByModel = new Map<string, Set<string>>();
  for (const f of files) {
    const p = f.relPath.replace(/\\/g, '/');
    if (SKIP_PATH_RE.test(p) || !CODE_EXT_RE.test(p)) continue;
    const txt = f.readText();
    if (!txt.includes('PrismaClient') || !txt.includes('omit')) continue;
    const omitMatch = /new\s+PrismaClient\s*\(\s*\{[\s\S]{0,600}?\bomit\s*:\s*\{([\s\S]{0,600}?)\}\s*\}/m.exec(txt);
    if (!omitMatch?.[1]) continue;
    for (const modelMatch of omitMatch[1].matchAll(/\b([A-Za-z0-9_]+)\s*:\s*\{([^}]*)\}/g)) {
      const modelName = modelMatch[1]!.toLowerCase();
      const fields = new Set<string>();
      for (const fm of modelMatch[2]!.matchAll(/\b([A-Za-z0-9_]+)\s*:\s*true\b/g)) {
        fields.add(fm[1]!.toLowerCase());
      }
      if (fields.size > 0) {
        omittedByModel.set(modelName, fields);
      }
    }
  }
  return omittedByModel;
}

interface OverfetchHit {
  line: number;
  severity: 'P0' | 'P1';
  tableName: string;
  sensitiveCols: string[];
  evidence: string;
}

function detectSilentPiiOverfetchAst(
  code: string,
  filePath: string,
  dbSchema: DbSchemaGraph,
  globalPrismaOmits: ReadonlyMap<string, ReadonlySet<string>>
): OverfetchHit[] {
  if (Object.keys(dbSchema.tables).length === 0) {
    return [];
  }
  if (!/\b(?:prisma|findUnique|findFirst|findMany|\.select\s*\(|supabase\s*\.\s*from)\b/.test(code)) {
    return [];
  }
  const parsed = parseSourceFile(filePath, code);
  if (!parsed) return [];
  const { ts, sourceFile } = parsed;
  const hits: OverfetchHit[] = [];

  const getSensitiveTableCols = (rawTable: string): { tableName: string; sensitive: string[]; hasSecret: boolean } | null => {
    const tName = rawTable.toLowerCase();
    const tbl = dbSchema.tables[tName];
    if (!tbl) return null;
    const omitted = globalPrismaOmits.get(tName);
    const sensitiveCols = tbl.columns.filter(
      (c) => (c.isPii || c.isSecret) && (!omitted || !omitted.has(c.name.toLowerCase()))
    );
    if (sensitiveCols.length === 0) return null;
    return {
      tableName: tbl.name,
      sensitive: sensitiveCols.map((c) => c.name),
      hasSecret: sensitiveCols.some((c) => c.isSecret)
    };
  };

  const inspectFunction = (fnNode: any): void => {
    if (!fnNode.body) return;
    const queries = new Map<string, { line: number; tableName: string; sensitive: string[]; hasSecret: boolean; callText: string }>();
    const dtoHelpers = new Set<string>();

    // Collect local DTO projection helpers in file
    for (const st of sourceFile.statements) {
      if (ts.isFunctionDeclaration(st) && st.name && /^toPublic|^mapToPublic|^pickPublic|^sanitize/i.test(st.name.text)) {
        dtoHelpers.add(st.name.text);
      }
    }

    walkAst(ts, fnNode.body, (node) => {
      if (node !== fnNode.body && (ts.isFunctionDeclaration(node) || ts.isArrowFunction(node) || ts.isFunctionExpression(node))) {
        return false;
      }

      if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
        const initText = node.initializer.getText(sourceFile);
        const line = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;

        // Prisma unprojected query
        const prismaM = /\bprisma(?:\?\.)?\s*\.\s*([A-Za-z0-9_]+)\s*\.\s*(findUnique|findFirst|findMany)\s*\(([\s\S]*)\)/.exec(initText);
        if (prismaM?.[1] && !/\b(?:select|omit)\s*:/.test(prismaM[3] ?? '')) {
          const info = getSensitiveTableCols(prismaM[1]);
          if (info) {
            queries.set(node.name.text, { line, ...info, callText: initText.replace(/\s+/g, ' ').slice(0, 100) });
          }
        }

        // Drizzle unprojected db.select().from(table)
        const drizzleM = /\bdb\s*\.\s*select\s*\(\s*\)\s*\.\s*from\s*\(\s*([A-Za-z0-9_]+)\s*\)/.exec(initText);
        if (drizzleM?.[1]) {
          const info = getSensitiveTableCols(drizzleM[1]);
          if (info) {
            queries.set(node.name.text, { line, ...info, callText: initText.replace(/\s+/g, ' ').slice(0, 100) });
          }
        }

        // Supabase unprojected .from('table').select('*') or .select()
        const supaM = /\bsupabase\s*\.\s*from\s*\(\s*['"]([A-Za-z0-9_.]+)['"]\s*\)\s*\.\s*select\s*\(\s*(?:['"]\*['"])?\s*\)/.exec(initText);
        if (supaM?.[1]) {
          const info = getSensitiveTableCols(supaM[1]);
          if (info) {
            queries.set(node.name.text, { line, ...info, callText: initText.replace(/\s+/g, ' ').slice(0, 100) });
          }
        }
      }
    });

    if (queries.size === 0) return;

    const isDtoProjectedReturn = (retText: string, varName: string): boolean => {
      const esc = varName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      // DTO function call: toPublicUser(row) / toPublicDto(row)
      if (new RegExp(`\\b(?:toPublic\\w*|mapTo\\w*Dto|project\\w*)\\s*\\(\\s*${esc}\\b`, 'i').test(retText)) {
        return true;
      }
      for (const helper of dtoHelpers) {
        if (new RegExp(`\\b${helper}\\s*\\(\\s*${esc}\\b`).test(retText)) return true;
      }
      // Explicit object literal projection without spreading ...row and without exposing sensitive cols
      if (/^\{[\s\S]*\}$/.test(retText.trim()) && !new RegExp(`\\.\\.\\.\\s*${esc}\\b`).test(retText)) {
        const sensitiveFieldAccessRe = new RegExp(
          `\\b${esc}\\.(?:password|passwordHash|hashedPassword|secret|token|apiKey|ssn|privateKey)\\b`,
          'i'
        );
        if (!sensitiveFieldAccessRe.test(retText)) return true;
      }
      return false;
    };

    walkAst(ts, fnNode.body, (node) => {
      if (node !== fnNode.body && (ts.isFunctionDeclaration(node) || ts.isArrowFunction(node) || ts.isFunctionExpression(node))) {
        return false;
      }

      if (ts.isReturnStatement(node) && node.expression) {
        const retText = node.expression.getText(sourceFile);
        for (const [varName, info] of queries.entries()) {
          const esc = varName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          if (!new RegExp(`\\b${esc}\\b`).test(retText)) continue;
          if (isDtoProjectedReturn(retText, varName)) continue;
          // Direct return of row, { row }, or res.json(row) / NextResponse.json(row)
          if (
            new RegExp(`^(?:${esc}|\\{\\s*(?:[A-Za-z0-9_]+\\s*:\\s*)?${esc}\\s*\\}|(?:res|NextResponse|c)\\.json\\s*\\(\\s*${esc}\\b)`).test(
              retText.trim()
            )
          ) {
            hits.push({
              line: info.line,
              severity: info.hasSecret ? 'P0' : 'P1',
              tableName: info.tableName,
              sensitiveCols: info.sensitive,
              evidence: `${info.callText} returned without select/omit projection`
            });
            return false;
          }
        }
      }

      if (ts.isCallExpression(node)) {
        const callee = node.expression.getText(sourceFile);
        if (/\.(?:json|send)$/.test(callee) && node.arguments.length >= 1) {
          const argText = node.arguments[0]!.getText(sourceFile);
          for (const [varName, info] of queries.entries()) {
            const esc = varName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
            if (new RegExp(`\\b${esc}\\b`).test(argText) && !isDtoProjectedReturn(argText, varName)) {
              hits.push({
                line: info.line,
                severity: info.hasSecret ? 'P0' : 'P1',
                tableName: info.tableName,
                sensitiveCols: info.sensitive,
                evidence: `${info.callText} serialized in ${callee}()`
              });
              return false;
            }
          }
        }
      }

      // JSX prop passing <ClientComponent user={row} />
      if (ts.isJsxAttribute(node) && node.initializer && ts.isJsxExpression(node.initializer) && node.initializer.expression) {
        const propExpr = node.initializer.expression.getText(sourceFile);
        for (const [varName, info] of queries.entries()) {
          const esc = varName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          if (new RegExp(`^${esc}$`).test(propExpr.trim())) {
            hits.push({
              line: info.line,
              severity: info.hasSecret ? 'P0' : 'P1',
              tableName: info.tableName,
              sensitiveCols: info.sensitive,
              evidence: `${info.callText} passed unprojected into JSX prop`
            });
            return false;
          }
        }
      }
    });
  };

  walkAst(ts, sourceFile, (node) => {
    if (ts.isFunctionDeclaration(node) && node.body) inspectFunction(node);
    else if (
      ts.isVariableDeclaration(node) &&
      node.initializer &&
      (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))
    ) {
      inspectFunction(node.initializer);
    }
  });

  return hits;
}

function findLineNumber(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

function detectOrmNPlusOneAst(code: string, filePath: string): { line: number; evidence: string } | null {
  const parsed = parseSourceFile(filePath, code);
  if (!parsed) return null;
  const { ts, sourceFile } = parsed;
  let hit: { line: number; evidence: string } | null = null;

  const stack: Array<{ node: any; insideLoop: boolean }> = [{ node: sourceFile, insideLoop: false }];
  while (stack.length > 0 && !hit) {
    const { node, insideLoop } = stack.pop()!;
    const isLoopNode =
      ts.isForStatement(node) ||
      ts.isForOfStatement(node) ||
      ts.isForInStatement(node) ||
      ts.isWhileStatement(node) ||
      ts.isDoStatement(node);

    let isAsyncArrayCallback = false;
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      (node.expression.name.text === 'map' || node.expression.name.text === 'forEach') &&
      node.arguments.length >= 1
    ) {
      const cb = node.arguments[0];
      if (
        (ts.isArrowFunction(cb) || ts.isFunctionExpression(cb)) &&
        cb.modifiers?.some((m: any) => m.kind === ts.SyntaxKind.AsyncKeyword)
      ) {
        isAsyncArrayCallback = true;
      }
    }

    const nextLoop = insideLoop || isLoopNode || isAsyncArrayCallback;

    if (nextLoop && ts.isAwaitExpression(node)) {
      const exprText = node.expression.getText(sourceFile);
      if (hasOrmQuery(exprText)) {
        const pos = node.getStart(sourceFile);
        const line = sourceFile.getLineAndCharacterOfPosition(pos).line + 1;
        hit = { line, evidence: node.getText(sourceFile).replace(/\s+/g, ' ').slice(0, 140) };
        break;
      }
    }

    const children: any[] = [];
    ts.forEachChild(node, (child: any) => {
      children.push(child);
    });
    for (let ci = children.length - 1; ci >= 0; ci--) {
      stack.push({ node: children[ci], insideLoop: nextLoop });
    }
  }

  return hit;
}

function detectReactSsrOrEffectRaceAst(
  code: string,
  filePath: string
): { line: number; evidence: string; detail: string } | null {
  if (!/\.(?:tsx|jsx)$/i.test(filePath)) return null;
  if (!/\b(?:useState|useEffect|from\s+['"]react['"]|['"]use client['"])/.test(code)) return null;

  const parsed = parseSourceFile(filePath, code);
  if (!parsed) return null;
  const { ts, sourceFile } = parsed;

  // 1. Check useEffect unmount cleanup clobbering global document.body / documentElement style without restoring previous value
  let effectHit: { line: number; evidence: string; detail: string } | null = null;
  walkAst(ts, sourceFile, (node) => {
    if (effectHit) return 'stop';
    if (
      ts.isCallExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === 'useEffect' &&
      node.arguments.length >= 1
    ) {
      const bodyText = node.arguments[0].getText(sourceFile);
      const hasReturnCleanup = /\breturn\s*\(\s*\)\s*=>|\breturn\s+function\b/.test(bodyText);
      const clobbersDocStyle =
        /document\.(?:body|documentElement)\.style\.(?:overflow|position|paddingRight|height|width)\s*=\s*['"][^'"]*['"]/.test(
          bodyText
        );
      const savesPrev =
        /\bconst\s+(?:prev|previous|orig|original|prior|old)[A-Za-z0-9_]*\s*=\s*document\.(?:body|documentElement)\.style\./i.test(
          bodyText
        );
      if (hasReturnCleanup && clobbersDocStyle && !savesPrev) {
        const pos = node.getStart(sourceFile);
        const line = sourceFile.getLineAndCharacterOfPosition(pos).line + 1;
        effectHit = {
          line,
          evidence: 'useEffect cleanup overwrites document.body/documentElement.style without restoring prior value',
          detail:
            'Child useEffect unmount cleanup resets document.body or document.documentElement styles to a hardcoded string instead of restoring the previous value, clobbering parent layout/modal policies.'
        };
        return 'stop';
      }
    }
  });
  if (effectHit) return effectHit;

  // 2. Check SSR hydration mismatch: direct window/localStorage access inside useState(...) initializer without typeof window guard
  let ssrHit: { line: number; evidence: string; detail: string } | null = null;
  walkAst(ts, sourceFile, (node) => {
    if (ssrHit) return 'stop';
    if (
      ts.isCallExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === 'useState' &&
      node.arguments.length >= 1
    ) {
      const argText = node.arguments[0].getText(sourceFile);
      const touchesBrowserGlobal = /\b(?:localStorage\.getItem|sessionStorage\.getItem|window\.innerWidth|window\.matchMedia)\s*\(/.test(
        argText
      );
      const hasWindowGuard = /typeof\s+window\s*[!=]==?\s*['"]undefined['"]/.test(argText);
      if (touchesBrowserGlobal && !hasWindowGuard) {
        const pos = node.getStart(sourceFile);
        const line = sourceFile.getLineAndCharacterOfPosition(pos).line + 1;
        ssrHit = {
          line,
          evidence: node.getText(sourceFile).replace(/\s+/g, ' ').slice(0, 140),
          detail:
            'Reading localStorage, sessionStorage, or window dimensions directly inside useState() without a `typeof window !== "undefined"` guard causes SSR crashes and React hydration mismatches.'
        };
        return 'stop';
      }
    }
  });
  return ssrHit;
}

function detectChildEffectLayoutClobberAst(
  code: string,
  filePath: string
): { line: number; evidence: string } | null {
  if (!/\buseEffect\s*\(/.test(code) || !POLICY_SETTER_RE.test(code)) return null;
  const parsed = parseSourceFile(filePath, code);
  if (!parsed) return null;
  const { ts, sourceFile } = parsed;
  let hit: { line: number; evidence: string } | null = null;

  walkAst(ts, sourceFile, (node) => {
    if (hit) return 'stop';
    if (
      ts.isCallExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === 'useEffect' &&
      node.arguments.length >= 1
    ) {
      const fnText = node.arguments[0].getText(sourceFile);
      const cleanupMatch = /\breturn\s*(?:\(\s*\)\s*=>|function\s*\(\s*\))\s*\{([\s\S]*)\}/.exec(fnText) ??
        /\breturn\s*\(\s*\)\s*=>\s*([^\n;]+)/.exec(fnText);
      if (cleanupMatch) {
        const cleanupBody = cleanupMatch[1] ?? '';
        if (POLICY_SETTER_RE.test(cleanupBody) && !POLICY_OWNER_OR_LOC_GUARD_RE.test(cleanupBody)) {
          const pos = node.getStart(sourceFile);
          const line = sourceFile.getLineAndCharacterOfPosition(pos).line + 1;
          hit = {
            line,
            evidence: cleanupBody.replace(/\s+/g, ' ').trim().slice(0, 140)
          };
          return 'stop';
        }
      }
    }
  });
  return hit;
}

function detectLazyRoutePolicyDeferralAst(
  code: string,
  filePath: string
): { line: number; evidence: string; detail: string } | null {
  // Pattern A: Parent route policy effect skips a lazy/restricted route via early return
  if (/\buse(?:Layout)?Effect\s*\(/.test(code) && POLICY_SETTER_RE.test(code)) {
    const parsed = parseSourceFile(filePath, code);
    if (!parsed) return null;
    const { ts, sourceFile } = parsed;
    let deferralHit: { line: number; evidence: string; detail: string } | null = null;
    walkAst(ts, sourceFile, (node) => {
      if (deferralHit) return 'stop';
      if (
        ts.isCallExpression(node) &&
        ts.isIdentifier(node.expression) &&
        (node.expression.text === 'useLayoutEffect' || node.expression.text === 'useEffect') &&
        node.arguments.length >= 1
      ) {
        const bodyText = node.arguments[0].getText(sourceFile);
        const skipsRoute =
          /\bif\s*\([^)]*(?:\bpath(?:name)?\b|\broute\b)[^)]*(?:===|!==|\.startsWith\s*\()\s*['"]\/[^'"]+['"][^)]*\)\s*(?:\{\s*)?return\s*;?/.test(
            bodyText
          );
        const setsPolicy = POLICY_SETTER_RE.test(bodyText);
        const hasSyncResolver = /\bresolveRoutePolicy\b/.test(bodyText);
        if (skipsRoute && setsPolicy && !hasSyncResolver) {
          const pos = node.getStart(sourceFile);
          const line = sourceFile.getLineAndCharacterOfPosition(pos).line + 1;
          deferralHit = {
            line,
            evidence: bodyText.replace(/\s+/g, ' ').slice(0, 140),
            detail:
              'Parent route policy effect skips a child route with an early return, leaving prior permissive UI open during Suspense lazy-chunk loading or chunk load failure.'
          };
          return 'stop';
        }
      }
    });
    if (deferralHit) return deferralHit;
  }

  // Pattern B: Case-sensitive first-value-wins query param check on a restriction flag (comment-stripped)
  if (!/(?:searchParams|params|queryParams|query)/.test(code)) return null;
  const strippedCode = stripJsCommentsPreserveLines(code);
  const caseSensParamRe =
    /(?:\b(?:searchParams|params|queryParams)\s*\.\s*get\s*\(\s*['"]([a-zA-Z0-9_-]+)['"]\s*\)|\b(?:params|query)\s*\.\s*([a-zA-Z0-9_]+))\s*===?\s*['"](?:off|false|disabled|0|none|locked)['"]/g;
  let pm: RegExpExecArray | null;
  while ((pm = caseSensParamRe.exec(strippedCode)) !== null) {
    const key = pm[1] ?? pm[2] ?? '';
    if (!RESTRICTION_QUERY_KEY_RE.test(key)) continue;
    const winStart = Math.max(0, pm.index - 200);
    const winEnd = Math.min(strippedCode.length, pm.index + pm[0].length + 180);
    const win = strippedCode.slice(winStart, winEnd);
    const normalized =
      /\.toLowerCase\s*\(\s*\)|\.toUpperCase\s*\(\s*\)|\.getAll\s*\(|for\s*\(\s*const\s*\[\s*\w+\s*,\s*\w+\s*\]\s+of\b/.test(
        win
      );
    if (!normalized) {
      const line = findLineNumber(code, pm.index);
      return {
        line,
        evidence: pm[0].slice(0, 140),
        detail:
          'Restriction query parameter check relies on case-sensitive first-value-wins lookup instead of iterating all entries case-insensitively and failing closed.'
      };
    }
  }
  return null;
}

function detectUnguardedFeatureDetectGetterAst(
  code: string,
  filePath: string
): { line: number; evidence: string } | null {
  if (!FEATURE_DETECT_FN_RE.test(code) || !RESTRICTED_BROWSER_GETTER_RE.test(code)) return null;
  const parsed = parseSourceFile(filePath, code);
  if (!parsed) return null;
  const { ts, sourceFile } = parsed;
  let hit: { line: number; evidence: string } | null = null;

  const isFeatureDetectName = (name: string): boolean =>
    /^(?:is\w*Supported|has\w*Support|canUse\w+|supports\w+)$/.test(name);

  const checkBodyForUnguardedGetter = (rootNode: any): void => {
    const stack: Array<{ node: any; insideTry: boolean }> = [{ node: rootNode, insideTry: false }];
    while (stack.length > 0 && !hit) {
      const { node, insideTry } = stack.pop()!;
      if (ts.isTryStatement(node)) {
        if (node.finallyBlock) stack.push({ node: node.finallyBlock, insideTry: false });
        if (node.catchClause) stack.push({ node: node.catchClause, insideTry: false });
        continue;
      }
      if (!insideTry && ts.isPropertyAccessExpression(node)) {
        const exprText = node.getText(sourceFile);
        if (RESTRICTED_BROWSER_GETTER_RE.test(exprText)) {
          const pos = node.getStart(sourceFile);
          const line = sourceFile.getLineAndCharacterOfPosition(pos).line + 1;
          hit = { line, evidence: exprText.slice(0, 120) };
          break;
        }
      }
      const children: any[] = [];
      ts.forEachChild(node, (child: any) => {
        children.push(child);
      });
      for (let ci = children.length - 1; ci >= 0; ci--) {
        stack.push({ node: children[ci], insideTry });
      }
    }
  };

  walkAst(ts, sourceFile, (node) => {
    if (hit) return 'stop';
    if (ts.isFunctionDeclaration(node) && node.name && isFeatureDetectName(node.name.text) && node.body) {
      checkBodyForUnguardedGetter(node.body);
      return false;
    }
    if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      isFeatureDetectName(node.name.text) &&
      node.initializer
    ) {
      checkBodyForUnguardedGetter(node.initializer);
      return false;
    }
  });

  return hit;
}

function getJsxAttributeStringValue(ts: any, attr: any): string | undefined {
  if (!ts.isJsxAttribute(attr) || !attr.initializer) return undefined;
  if (ts.isStringLiteral(attr.initializer)) return attr.initializer.text;
  if (
    ts.isJsxExpression(attr.initializer) &&
    attr.initializer.expression &&
    (ts.isStringLiteral(attr.initializer.expression) ||
      ts.isNoSubstitutionTemplateLiteral(attr.initializer.expression))
  ) {
    return attr.initializer.expression.text;
  }
  return undefined;
}

function unwrapJsxContainer(ts: any, node: any): any {
  let cur = node;
  while (cur && ts.isParenthesizedExpression(cur)) {
    cur = cur.expression;
  }
  return cur;
}

function inspectConditionalLiveRegionJsx(
  ts: any,
  expr: any,
  isShortCircuitAnd: boolean
): { kind: 'aria-live' | 'role-status'; attrText: string } | null {
  const unwrapped = unwrapJsxContainer(ts, expr);
  if (!unwrapped) return null;
  let opening: any = null;
  if (ts.isJsxElement(unwrapped)) {
    opening = unwrapped.openingElement;
  } else if (ts.isJsxSelfClosingElement(unwrapped)) {
    opening = unwrapped;
  }
  if (!opening?.attributes?.properties) return null;

  let ariaLiveVal: string | undefined;
  let roleVal: string | undefined;
  for (const prop of opening.attributes.properties) {
    if (!ts.isJsxAttribute(prop) || !ts.isIdentifier(prop.name)) continue;
    const name = prop.name.text;
    if (name === 'aria-live') ariaLiveVal = getJsxAttributeStringValue(ts, prop);
    if (name === 'role') roleVal = getJsxAttributeStringValue(ts, prop);
  }

  if (ariaLiveVal === 'polite' || ariaLiveVal === 'assertive') {
    return { kind: 'aria-live', attrText: `aria-live="${ariaLiveVal}"` };
  }
  if (isShortCircuitAnd && roleVal === 'status') {
    return { kind: 'role-status', attrText: 'role="status"' };
  }
  return null;
}

function detectConditionalAriaLiveMountAst(
  code: string,
  filePath: string
): { line: number; evidence: string } | null {
  if (!/\.(?:tsx|jsx)$/i.test(filePath)) return null;
  if (!/(?:aria-live|role\s*=\s*['"]status['"])/.test(code)) return null;
  const parsed = parseSourceFile(filePath, code);
  if (!parsed) return null;
  const { ts, sourceFile } = parsed;
  let hit: { line: number; evidence: string } | null = null;

  const isNullishBranch = (node: any): boolean => {
    const u = unwrapJsxContainer(ts, node);
    if (!u) return false;
    return (
      u.kind === ts.SyntaxKind.NullKeyword ||
      u.kind === ts.SyntaxKind.FalseKeyword ||
      (ts.isIdentifier(u) && u.text === 'undefined')
    );
  };

  walkAst(ts, sourceFile, (node) => {
    if (hit) return 'stop';
    if (ts.isJsxExpression(node) && node.expression) {
      const expr = unwrapJsxContainer(ts, node.expression);
      if (
        ts.isBinaryExpression(expr) &&
        expr.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken
      ) {
        const res = inspectConditionalLiveRegionJsx(ts, expr.right, true);
        if (res) {
          const pos = expr.getStart(sourceFile);
          const line = sourceFile.getLineAndCharacterOfPosition(pos).line + 1;
          hit = {
            line,
            evidence: `${expr.getText(sourceFile).replace(/\s+/g, ' ').slice(0, 120)} (${res.attrText})`
          };
          return 'stop';
        }
      } else if (ts.isConditionalExpression(expr)) {
        const whenTrueNull = isNullishBranch(expr.whenTrue);
        const whenFalseNull = isNullishBranch(expr.whenFalse);
        if (whenTrueNull || whenFalseNull) {
          const branch = whenFalseNull ? expr.whenTrue : expr.whenFalse;
          const res = inspectConditionalLiveRegionJsx(ts, branch, false);
          if (res) {
            const pos = expr.getStart(sourceFile);
            const line = sourceFile.getLineAndCharacterOfPosition(pos).line + 1;
            hit = {
              line,
              evidence: `${expr.getText(sourceFile).replace(/\s+/g, ' ').slice(0, 120)} (${res.attrText})`
            };
            return 'stop';
          }
        }
      }
    }
  });

  return hit;
}

function detectUncheckedClipboardCopy(
  code: string
): { index: number; evidence: string; detail: string } | null {
  if (!code.includes('execCommand') && !code.includes('clipboard')) {
    return null;
  }
  EXEC_COMMAND_COPY_RE.lastIndex = 0;
  let em: RegExpExecArray | null;
  while ((em = EXEC_COMMAND_COPY_RE.exec(code)) !== null) {
    const lineStart = code.lastIndexOf('\n', em.index - 1) + 1;
    const prefix = code.slice(lineStart, em.index).trim();
    const checked =
      /(?:=|return|if\s*\(|!|\?|\|\||&&|\()$/.test(prefix) ||
      /\b(?:const|let|var)\s+\w+\s*=\s*$/.test(prefix);
    if (!checked) {
      return {
        index: em.index,
        evidence: em[0],
        detail:
          'document.execCommand("copy") return value is ignored; browsers can return false when clipboard access is blocked while UI still reports success.'
      };
    }
  }

  CLIPBOARD_WRITE_SWALLOWED_RE.lastIndex = 0;
  let cm: RegExpExecArray | null;
  while ((cm = CLIPBOARD_WRITE_SWALLOWED_RE.exec(code)) !== null) {
    const lineStart = code.lastIndexOf('\n', cm.index - 1) + 1;
    const prefix = code.slice(lineStart, cm.index).trim();
    if (!cm[0].includes('.catch(') && /\bawait$/.test(prefix)) {
      continue;
    }
    const afterWin = code.slice(cm.index, Math.min(code.length, cm.index + 240));
    if (COPIED_UI_STATE_RE.test(afterWin)) {
      return {
        index: cm.index,
        evidence: afterWin.replace(/\s+/g, ' ').slice(0, 130),
        detail:
          'navigator.clipboard.writeText() error is swallowed or unawaited before setting "Copied!" UI feedback, misleading users when clipboard write fails.'
      };
    }
  }

  CLIPBOARD_SWALLOWED_TRY_CATCH_RE.lastIndex = 0;
  let tm: RegExpExecArray | null;
  while ((tm = CLIPBOARD_SWALLOWED_TRY_CATCH_RE.exec(code)) !== null) {
    const catchBody = tm[1] ?? '';
    if (/\b(?:return|throw)\b/.test(catchBody) || COPIED_UI_STATE_RE.test(tm[0])) {
      continue;
    }
    const afterTryEnd = tm.index + tm[0].length;
    const afterWin = code.slice(afterTryEnd, Math.min(code.length, afterTryEnd + 160));
    const nextStmt = afterWin.split(/[}\n]/).slice(0, 3).join(' ');
    if (COPIED_UI_STATE_RE.test(nextStmt) && !/\b(?:copied|ok|success)\s*\?/.test(nextStmt)) {
      return {
        index: tm.index,
        evidence: `${tm[0]} ${nextStmt}`.replace(/\s+/g, ' ').slice(0, 130),
        detail:
          'try { await navigator.clipboard.writeText(...) } swallows rejection in catch and still sets "Copied!" UI state unconditionally after the catch block.'
      };
    }
  }

  return null;
}

const UI_STUB_SKIP_PATH_RE =
  /(?:^|\/)(?:__mocks__|examples?|fixtures|stories|__storybook__|\.storybook)\/|\.(?:stories|test|spec)\.[^/]+$/i;
const UI_STUB_JSX_EXT_RE = /\.(?:tsx|jsx|js)$/i;
const UI_STUB_PRECHECK_RE = /<(?:button|form|a)\b/i;
const UI_STUB_EVENT_PRECHECK_RE = /\bon(?:Click|Submit)\b/;
const UI_STUB_POSITIVE_BOOL_SETTER_RE =
  /^set(?:Is)?(?:Submitted|Saved|Success|Succeeded|Sent|Paid|Subscribed|Created|Updated|Completed|Confirmed|Booked|Purchased|OrderComplete|PaymentSuccess|Done)$/i;
const UI_STUB_STATUS_SETTER_RE =
  /^set(?:Submit|Save|Payment|Order|Form|Checkout)?(?:Status|State|Step)$/i;
const UI_STUB_POSITIVE_STATUS_VAL_RE =
  /^(?:success|succeeded|saved|submitted|sent|paid|subscribed|created|updated|completed|confirmed|done|complete)$/i;
const UI_STUB_MSG_SETTER_RE = /^set(?:Success|Submit|Save|Payment|Order|Status)?(?:Message|Feedback|Notice|Banner)$/i;
const UI_STUB_POSITIVE_MSG_VAL_RE =
  /\b(?:saved|submitted|sent|success(?:fully)?|thank\s+you|paid|subscribed|confirmed|created|updated|order\s+placed|booking\s+confirmed|payment\s+complete)\b/i;
const UI_STUB_RESET_TIMER_SETTER_RE =
  /^set(?:Is)?(?:Copied|ShowToast|ToastVisible|Flash|Highlight|Animating|Open|Visible|Notification|Tooltip)$/i;
const UI_STUB_REAL_EFFECT_IDENT_RE =
  /^(?:fetch|axios|XMLHttpRequest|sendBeacon|WebSocket|EventSource|localStorage|sessionStorage|indexedDB|caches|postMessage|ipcRenderer|requestSubmit|createObjectURL|execCommand|navigate|redirect|dispatch|stripe|supabase|firebase|prisma|trpc|graphql|queryClient|router)$/i;
const UI_STUB_REAL_EFFECT_METHOD_RE =
  /^(?:mutate|mutateAsync|post|put|patch|delete|insert|upsert|update|rpc|invoke|signIn|signUp|signOut|checkout|createPayment|push|replace|assign|submit|writeText|print|sendBeacon|postMessage|requestSubmit|execCommand|pushState|replaceState)$/i;
const UI_STUB_EVENT_ONLY_METHOD_RE =
  /^(?:preventDefault|stopPropagation|stopImmediatePropagation|persist)$/;

function isRealEffectPropertyAccess(ts: any, propNode: any): boolean {
  const recv = unwrapTsExpr(ts, propNode.expression);
  if (!recv || !ts.isIdentifier(recv)) return false;
  const r = recv.text;
  const p = propNode.name.text;
  return (
    (r === 'window' &&
      (p === 'location' || p === 'localStorage' || p === 'sessionStorage' || p === 'fetch' || p === 'open' || p === 'print')) ||
    (r === 'location' && (p === 'href' || p === 'assign' || p === 'replace' || p === 'reload')) ||
    (r === 'history' && (p === 'pushState' || p === 'replaceState' || p === 'back' || p === 'forward' || p === 'go')) ||
    (r === 'navigator' && (p === 'clipboard' || p === 'sendBeacon' || p === 'share')) ||
    (r === 'document' && p === 'cookie')
  );
}

function isInsideParameterNode(ts: any, node: any): boolean {
  let cur = node?.parent;
  while (cur) {
    if (ts.isParameter(cur)) return true;
    cur = cur.parent;
  }
  return false;
}

function isPreventOrStopCall(ts: any, rawExpr: any): 'preventDefault' | 'stopPropagation' | null {
  const expr = unwrapTsExpr(ts, rawExpr);
  if (!expr || !ts.isCallExpression(expr)) return null;
  const callee = unwrapTsExpr(ts, expr.expression);
  if (ts.isPropertyAccessExpression(callee)) {
    const name = callee.name.text;
    if (name === 'preventDefault') return 'preventDefault';
    if (name === 'stopPropagation') return 'stopPropagation';
  }
  return null;
}

function isConsoleOrAlertCall(ts: any, rawExpr: any): boolean {
  const expr = unwrapTsExpr(ts, rawExpr);
  if (!expr || !ts.isCallExpression(expr)) return false;
  const callee = unwrapTsExpr(ts, expr.expression);
  if (ts.isIdentifier(callee) && callee.text === 'alert') return true;
  if (ts.isPropertyAccessExpression(callee)) {
    const recv = unwrapTsExpr(ts, callee.expression);
    if (ts.isIdentifier(recv) && recv.text === 'window' && callee.name.text === 'alert') {
      return true;
    }
    if (
      ts.isIdentifier(recv) &&
      recv.text === 'console' &&
      /^(?:log|info|warn|debug|dir|table)$/.test(callee.name.text)
    ) {
      return true;
    }
  }
  return false;
}

function isEmptyOrNullishExpr(ts: any, rawExpr: any): boolean {
  const expr = unwrapTsExpr(ts, rawExpr);
  if (!expr) return true;
  if (expr.kind === ts.SyntaxKind.NullKeyword || expr.kind === ts.SyntaxKind.UndefinedKeyword) return true;
  if (ts.isIdentifier(expr) && expr.text === 'undefined') return true;
  // Only `void 0` / `void undefined` / `void null` / `void ''` is a no-op; `void asyncHandler()` executes a real call!
  if (ts.isVoidExpression(expr)) {
    const inner = unwrapTsExpr(ts, expr.expression);
    if (!inner) return true;
    return (
      ts.isNumericLiteral(inner) ||
      ts.isStringLiteral(inner) ||
      ts.isNoSubstitutionTemplateLiteral(inner) ||
      inner.kind === ts.SyntaxKind.NullKeyword ||
      inner.kind === ts.SyntaxKind.UndefinedKeyword ||
      (ts.isIdentifier(inner) && inner.text === 'undefined')
    );
  }
  return false;
}

function isPositiveSuccessStateCall(ts: any, callNode: any): boolean {
  const callee = unwrapTsExpr(ts, callNode.expression);
  if (!callee) return false;

  // toast.success(...)
  if (
    ts.isPropertyAccessExpression(callee) &&
    callee.name.text === 'success' &&
    ts.isIdentifier(callee.expression) &&
    /toast/i.test(callee.expression.text)
  ) {
    return true;
  }

  if (ts.isIdentifier(callee)) {
    const fnName = callee.text;
    if (UI_STUB_RESET_TIMER_SETTER_RE.test(fnName)) return false;
    const arg0 = callNode.arguments.length >= 1 ? unwrapTsExpr(ts, callNode.arguments[0]) : null;
    if (!arg0) return false;
    // Never flag UI reset/clear calls (false, null, '', undefined)
    if (
      arg0.kind === ts.SyntaxKind.FalseKeyword ||
      arg0.kind === ts.SyntaxKind.NullKeyword ||
      (ts.isIdentifier(arg0) && arg0.text === 'undefined') ||
      ((ts.isStringLiteral(arg0) || ts.isNoSubstitutionTemplateLiteral(arg0)) && arg0.text.trim() === '')
    ) {
      return false;
    }
    if (UI_STUB_POSITIVE_BOOL_SETTER_RE.test(fnName) && arg0.kind === ts.SyntaxKind.TrueKeyword) {
      return true;
    }
    if (
      UI_STUB_STATUS_SETTER_RE.test(fnName) &&
      (ts.isStringLiteral(arg0) || ts.isNoSubstitutionTemplateLiteral(arg0)) &&
      UI_STUB_POSITIVE_STATUS_VAL_RE.test(arg0.text.trim())
    ) {
      return true;
    }
    if (
      UI_STUB_MSG_SETTER_RE.test(fnName) &&
      (ts.isStringLiteral(arg0) || ts.isNoSubstitutionTemplateLiteral(arg0)) &&
      UI_STUB_POSITIVE_MSG_VAL_RE.test(arg0.text)
    ) {
      return true;
    }
  }
  return false;
}

function collectEnclosingParamNames(ts: any, node: any): Set<string> {
  const names = new Set<string>();
  let cur = node?.parent;
  while (cur) {
    if (ts.isFunctionLike(cur) && Array.isArray(cur.parameters)) {
      for (const param of cur.parameters) {
        collectBindingIdentifiers(ts, param.name, names);
      }
    }
    cur = cur.parent;
  }
  return names;
}

function collectImportedIdentifiers(ts: any, sourceFile: any): Set<string> {
  const imported = new Set<string>();
  for (const stmt of sourceFile.statements) {
    if (!ts.isImportDeclaration(stmt) || !stmt.importClause) continue;
    const modSpec =
      stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)
        ? stmt.moduleSpecifier.text
        : '';
    // Ignore UI-only imports like react / toast libs when deciding whether a call is a real backend helper
    if (/^(?:react|react-dom|sonner|react-hot-toast|react-toastify|lucide-react)$/.test(modSpec)) {
      continue;
    }
    if (stmt.importClause.name) imported.add(stmt.importClause.name.text);
    const bindings = stmt.importClause.namedBindings;
    if (bindings) {
      if (ts.isNamespaceImport(bindings)) {
        imported.add(bindings.name.text);
      } else if (ts.isNamedImports(bindings)) {
        for (const el of bindings.elements) {
          imported.add(el.name.text);
        }
      }
    }
  }
  return imported;
}

function analyzeUiStubHandlerFn(
  ts: any,
  fnNode: any,
  sourceFile: any,
  enclosingProps: ReadonlySet<string>,
  importedIds: ReadonlySet<string>,
  hasRealAnchorHref: boolean
): { kind: 'empty' | 'console-alert' | 'fake-timeout'; callsPreventDefault: boolean } | null {
  if (!fnNode || !(ts.isArrowFunction(fnNode) || ts.isFunctionExpression(fnNode) || ts.isFunctionDeclaration(fnNode))) {
    return null;
  }
  const body = fnNode.body;
  if (!body) return null;

  let sawPreventDefault = false;

  // Concise arrow expression: () => ...
  if (!ts.isBlock(body)) {
    if (isEmptyOrNullishExpr(ts, body)) {
      return hasRealAnchorHref ? null : { kind: 'empty', callsPreventDefault: false };
    }
    const ps = isPreventOrStopCall(ts, body);
    if (ps === 'preventDefault') {
      return { kind: 'empty', callsPreventDefault: true };
    }
    if (ps === 'stopPropagation') {
      return null;
    }
    if (isConsoleOrAlertCall(ts, body)) {
      return hasRealAnchorHref ? null : { kind: 'console-alert', callsPreventDefault: false };
    }
  } else {
    // Block body: check empty / preventDefault-only / console-or-alert-only
    const meaningfulStmts = body.statements.filter(
      (s: any) => !ts.isEmptyStatement(s) && !(ts.isReturnStatement(s) && !s.expression)
    );
    if (meaningfulStmts.length === 0) {
      return hasRealAnchorHref ? null : { kind: 'empty', callsPreventDefault: false };
    }

    let allTrivial = true;
    let sawConsoleOrAlert = false;
    let sawOnlyStopProp = true;

    for (const stmt of meaningfulStmts) {
      const expr = ts.isExpressionStatement(stmt)
        ? stmt.expression
        : ts.isReturnStatement(stmt) && stmt.expression
          ? stmt.expression
          : null;
      if (!expr) {
        allTrivial = false;
        break;
      }
      const ps = isPreventOrStopCall(ts, expr);
      if (ps === 'preventDefault') {
        sawPreventDefault = true;
        sawOnlyStopProp = false;
        continue;
      }
      if (ps === 'stopPropagation') {
        continue;
      }
      if (isConsoleOrAlertCall(ts, expr)) {
        sawConsoleOrAlert = true;
        sawOnlyStopProp = false;
        continue;
      }
      if (isEmptyOrNullishExpr(ts, expr)) {
        sawOnlyStopProp = false;
        continue;
      }
      allTrivial = false;
      break;
    }

    if (allTrivial) {
      if (sawOnlyStopProp) return null;
      if (hasRealAnchorHref && !sawPreventDefault) return null;
      return {
        kind: sawConsoleOrAlert ? 'console-alert' : 'empty',
        callsPreventDefault: sawPreventDefault
      };
    }
  }

  // Check Case 3: setTimeout fake-backend positive success state with zero real effect
  // Fast pre-check only; real-effect and clearTimeout detection use AST nodes so comments/strings never bypass.
  const bodyText = body.getText(sourceFile);
  if (!/\bsetTimeout\b/.test(bodyText)) return null;

  const fnOwnParams = new Set<string>();
  for (const param of fnNode.parameters ?? []) {
    collectBindingIdentifiers(ts, param.name, fnOwnParams);
  }

  // Check if handler calls any imported helper, prop/parameter callback, clearTimeout, or real effect
  let callsExternalOrPropCallback = false;
  let hasClearTimeout = false;
  let hasRealEffect = false;
  let hasPositiveTimeoutSuccess = false;
  let hasPromiseTimeoutDelay = false;
  let hasBodyPositiveSuccess = false;

  const isInsidePromiseConstructor = (startNode: any): boolean => {
    let cur = startNode?.parent;
    while (cur && cur !== body) {
      if (
        ts.isNewExpression(cur) &&
        ts.isIdentifier(cur.expression) &&
        cur.expression.text === 'Promise'
      ) {
        return true;
      }
      cur = cur.parent;
    }
    return false;
  };

  walkAst(ts, body, (n) => {
    if (ts.isPropertyAccessExpression(n) && isRealEffectPropertyAccess(ts, n)) {
      hasRealEffect = true;
    }
    if (ts.isIdentifier(n)) {
      const parent = n.parent;
      const isNonRefIdent =
        (parent && ts.isPropertyAccessExpression(parent) && parent.name === n) ||
        (parent && ts.isPropertyAssignment(parent) && parent.name === n) ||
        (parent && (ts.isVariableDeclaration(parent) || ts.isParameter(parent)) && parent.name === n);
      if (!isNonRefIdent && UI_STUB_REAL_EFFECT_IDENT_RE.test(n.text)) {
        hasRealEffect = true;
      }
    }
    if (ts.isCallExpression(n)) {
      const callee = unwrapTsExpr(ts, n.expression);
      const isPositiveCall = isPositiveSuccessStateCall(ts, n);
      if (isPositiveCall) {
        hasBodyPositiveSuccess = true;
      }

      if (callee && ts.isIdentifier(callee)) {
        if (callee.text === 'clearTimeout') {
          hasClearTimeout = true;
        }
        if (
          importedIds.has(callee.text) ||
          enclosingProps.has(callee.text) ||
          (!isPositiveCall && fnOwnParams.has(callee.text))
        ) {
          callsExternalOrPropCallback = true;
        }
      } else if (callee && ts.isPropertyAccessExpression(callee)) {
        const recv = unwrapTsExpr(ts, callee.expression);
        if (
          callee.name.text === 'clearTimeout' &&
          recv &&
          ts.isIdentifier(recv) &&
          (recv.text === 'window' || recv.text === 'globalThis')
        ) {
          hasClearTimeout = true;
        }
        if (UI_STUB_REAL_EFFECT_METHOD_RE.test(callee.name.text)) {
          hasRealEffect = true;
        }
        if (
          recv &&
          ts.isIdentifier(recv) &&
          (importedIds.has(recv.text) ||
            enclosingProps.has(recv.text) ||
            (fnOwnParams.has(recv.text) && !UI_STUB_EVENT_ONLY_METHOD_RE.test(callee.name.text)))
        ) {
          callsExternalOrPropCallback = true;
        }
      }

      // Inspect setTimeout(cb, delay) callback or `await new Promise((r) => setTimeout(r, delay))`
      const isSetTimeoutCall =
        (callee && ts.isIdentifier(callee) && callee.text === 'setTimeout') ||
        (callee &&
          ts.isPropertyAccessExpression(callee) &&
          callee.name.text === 'setTimeout' &&
          ts.isIdentifier(callee.expression) &&
          (callee.expression.text === 'window' || callee.expression.text === 'globalThis'));
      if (isSetTimeoutCall && n.arguments.length >= 1) {
        if (isInsidePromiseConstructor(n)) {
          hasPromiseTimeoutDelay = true;
        }
        const cb = unwrapTsExpr(ts, n.arguments[0]);
        if (cb && (ts.isArrowFunction(cb) || ts.isFunctionExpression(cb))) {
          walkAst(ts, cb.body, (inner) => {
            if (ts.isCallExpression(inner) && isPositiveSuccessStateCall(ts, inner)) {
              hasPositiveTimeoutSuccess = true;
              return 'stop';
            }
          });
        }
      }
    }
  });

  if (
    !hasClearTimeout &&
    !hasRealEffect &&
    (hasPositiveTimeoutSuccess || (hasPromiseTimeoutDelay && hasBodyPositiveSuccess)) &&
    !callsExternalOrPropCallback
  ) {
    return { kind: 'fake-timeout', callsPreventDefault: sawPreventDefault };
  }

  return null;
}

function formHasLiveControlledInput(
  ts: any,
  formJsxElement: any,
  sourceFile: any,
  enclosingProps: ReadonlySet<string>,
  importedIds: ReadonlySet<string>,
  resolveLocalHandlerInScope: (name: string, jsxNode: any) => any
): boolean {
  let foundLive = false;
  const CONTROL_TAG_RE = /^(?:input|textarea|select)$|(?:input|search|field|combobox|textbox)$/i;
  walkAst(ts, formJsxElement, (child) => {
    if (foundLive) return 'stop';
    if (child === formJsxElement || child === formJsxElement.openingElement) return;
    if (!ts.isJsxOpeningElement(child) && !ts.isJsxSelfClosingElement(child)) return;
    const rawTag = ts.isIdentifier(child.tagName)
      ? child.tagName.text
      : ts.isPropertyAccessExpression(child.tagName)
        ? child.tagName.name.text
        : '';
    if (!rawTag || !CONTROL_TAG_RE.test(rawTag)) return;
    const childAttrs: any[] = Array.from(child.attributes?.properties ?? []);
    for (const cAttr of childAttrs) {
      if (!ts.isJsxAttribute(cAttr) || !ts.isIdentifier(cAttr.name)) continue;
      const cName = cAttr.name.text;
      if (cName !== 'onChange' && cName !== 'onInput' && cName !== 'onValueChange') continue;
      if (!cAttr.initializer || !ts.isJsxExpression(cAttr.initializer) || !cAttr.initializer.expression) {
        continue;
      }
      const cExpr = unwrapTsExpr(ts, cAttr.initializer.expression);
      if (ts.isArrowFunction(cExpr) || ts.isFunctionExpression(cExpr)) {
        const stubCheck = analyzeUiStubHandlerFn(
          ts,
          cExpr,
          sourceFile,
          enclosingProps,
          importedIds,
          false
        );
        if (!stubCheck) {
          foundLive = true;
          return 'stop';
        }
      } else if (ts.isIdentifier(cExpr)) {
        const target = enclosingProps.has(cExpr.text)
          ? null
          : resolveLocalHandlerInScope(cExpr.text, child);
        if (!target) {
          foundLive = true;
          return 'stop';
        }
        const stubCheck = analyzeUiStubHandlerFn(
          ts,
          target,
          sourceFile,
          enclosingProps,
          importedIds,
          false
        );
        if (!stubCheck) {
          foundLive = true;
          return 'stop';
        }
      } else {
        foundLive = true;
        return 'stop';
      }
    }
  });
  return foundLive;
}

function getJsxTagNameLower(ts: any, tagNameNode: any): string | null {
  if (!tagNameNode) return null;
  if (ts.isIdentifier(tagNameNode)) {
    const t = tagNameNode.text;
    // Lowercase intrinsic HTML tags only (<button>, <form>, <a>)
    if (t === 'button' || t === 'form' || t === 'a') return t;
  }
  return null;
}

function hasRealHrefAttribute(ts: any, attrs: readonly any[]): boolean {
  for (const attr of attrs) {
    if (!ts.isJsxAttribute(attr) || !ts.isIdentifier(attr.name) || attr.name.text !== 'href') {
      continue;
    }
    if (!attr.initializer) return false;
    if (ts.isStringLiteral(attr.initializer)) {
      const val = attr.initializer.text.trim();
      if (!val || val === '#' || /^javascript:/i.test(val)) return false;
      return true;
    }
    if (ts.isJsxExpression(attr.initializer) && attr.initializer.expression) {
      const expr = unwrapTsExpr(ts, attr.initializer.expression);
      if (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr)) {
        const val = expr.text.trim();
        if (!val || val === '#' || /^javascript:/i.test(val)) return false;
        return true;
      }
      // Dynamic href expression (e.g. href={item.url}) is treated as a real link
      return true;
    }
  }
  return false;
}

function exprHasSideEffectCall(ts: any, rawNode: any): boolean {
  let hasSideEffect = false;
  walkAst(ts, rawNode, (n) => {
    if (
      ts.isCallExpression(n) ||
      ts.isNewExpression(n) ||
      ts.isTaggedTemplateExpression(n) ||
      (ts.isBinaryExpression(n) &&
        n.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
        n.operatorToken.kind <= ts.SyntaxKind.LastAssignment) ||
      ((ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n)) &&
        (n.operator === ts.SyntaxKind.PlusPlusToken ||
          n.operator === ts.SyntaxKind.MinusMinusToken))
    ) {
      hasSideEffect = true;
      return 'stop';
    }
  });
  return hasSideEffect;
}

function unwrapForwardingCall(ts: any, rawExpr: any): { calleeName: string } | null {
  let expr = unwrapTsExpr(ts, rawExpr);
  while (expr && (ts.isAwaitExpression(expr) || ts.isVoidExpression(expr))) {
    expr = unwrapTsExpr(ts, expr.expression);
  }
  if (!expr || !ts.isCallExpression(expr) || expr.questionDotToken) return null;
  const callee = unwrapTsExpr(ts, expr.expression);
  if (!callee || !ts.isIdentifier(callee)) return null;
  for (const arg of expr.arguments) {
    if (exprHasSideEffectCall(ts, arg)) return null;
  }
  return { calleeName: callee.text };
}

function extractForwardedLocalCallee(
  ts: any,
  fnNode: any
): { calleeName: string; callsPreventDefault: boolean } | null {
  if (!fnNode || !(ts.isArrowFunction(fnNode) || ts.isFunctionExpression(fnNode))) {
    return null;
  }
  const body = fnNode.body;
  if (!body) return null;

  const wrapperParams = new Set<string>();
  if (ts.isFunctionExpression(fnNode) && fnNode.name) {
    wrapperParams.add(fnNode.name.text);
  }
  for (const p of fnNode.parameters ?? []) {
    collectBindingIdentifiers(ts, p.name, wrapperParams);
  }

  if (!ts.isBlock(body)) {
    const fwd = unwrapForwardingCall(ts, body);
    if (!fwd || wrapperParams.has(fwd.calleeName)) return null;
    return { calleeName: fwd.calleeName, callsPreventDefault: false };
  }

  const meaningfulStmts = body.statements.filter(
    (s: any) => !ts.isEmptyStatement(s) && !(ts.isReturnStatement(s) && !s.expression)
  );
  if (meaningfulStmts.length === 0) return null;

  let callsPreventDefault = false;
  let forwardedName: string | null = null;

  for (const stmt of meaningfulStmts) {
    const expr = ts.isExpressionStatement(stmt)
      ? stmt.expression
      : ts.isReturnStatement(stmt) && stmt.expression
        ? stmt.expression
        : null;
    if (!expr) return null;

    const ps = isPreventOrStopCall(ts, expr);
    if (ps === 'preventDefault') {
      callsPreventDefault = true;
      continue;
    }
    if (ps === 'stopPropagation') {
      continue;
    }
    if (isEmptyOrNullishExpr(ts, expr)) {
      continue;
    }
    const fwd = unwrapForwardingCall(ts, expr);
    if (fwd && !forwardedName) {
      forwardedName = fwd.calleeName;
      continue;
    }
    return null;
  }

  if (!forwardedName || wrapperParams.has(forwardedName)) return null;
  return { calleeName: forwardedName, callsPreventDefault };
}

function detectUiStubCtaOrFakeBackendAst(
  raw: string,
  normPath: string
): { line: number; tag: string; attrName: string; kind: 'empty' | 'console-alert' | 'fake-timeout'; evidence: string } | null {
  if (UI_STUB_SKIP_PATH_RE.test(normPath) || !UI_STUB_JSX_EXT_RE.test(normPath)) return null;
  if (!UI_STUB_PRECHECK_RE.test(raw) || !UI_STUB_EVENT_PRECHECK_RE.test(raw)) return null;

  const parsePath = normPath.endsWith('.js') ? `${normPath}x` : normPath;
  const parsed = parseSourceFile(parsePath, raw);
  if (!parsed) return null;
  const { ts, sourceFile } = parsed;

  // Collect local non-parameter function declarations, arrow/fn expressions, and useCallback(...) handlers keyed by scope,
  // plus all lexical scope bindings so shadowing props/hooks/imports never fall through to outer stubs.
  const localHandlers = new Map<string, Array<{ fnNode: any; ownerScope: any }>>();
  const scopeBindings = new Map<any, Set<string>>();
  const reassignedInScope = new Map<any, Set<string>>();
  const assignments: Array<{ name: string; node: any }> = [];
  const addLocalHandler = (name: string, fnNode: any, ownerScope: any): void => {
    const list = localHandlers.get(name);
    if (list) list.push({ fnNode, ownerScope });
    else localHandlers.set(name, [{ fnNode, ownerScope }]);
  };
  const addScopeBinding = (scope: any, name: string): void => {
    let set = scopeBindings.get(scope);
    if (!set) {
      set = new Set<string>();
      scopeBindings.set(scope, set);
    }
    set.add(name);
  };
  const addReassignedInScope = (scope: any, name: string): void => {
    let set = reassignedInScope.get(scope);
    if (!set) {
      set = new Set<string>();
      reassignedInScope.set(scope, set);
    }
    set.add(name);
  };
  const collectAssignedTargetNames = (target: any, out: Set<string>): void => {
    const u = unwrapTsExpr(ts, target);
    if (!u) return;
    if (ts.isIdentifier(u)) {
      out.add(u.text);
    } else if (ts.isArrayLiteralExpression(u)) {
      for (const el of u.elements) {
        if (ts.isSpreadElement(el)) collectAssignedTargetNames(el.expression, out);
        else collectAssignedTargetNames(el, out);
      }
    } else if (ts.isObjectLiteralExpression(u)) {
      for (const prop of u.properties) {
        if (ts.isShorthandPropertyAssignment(prop)) out.add(prop.name.text);
        else if (ts.isPropertyAssignment(prop)) collectAssignedTargetNames(prop.initializer, out);
        else if (ts.isSpreadAssignment(prop)) collectAssignedTargetNames(prop.expression, out);
      }
    }
  };
  const findOwnerScope = (n: any): any => {
    let cur = n?.parent;
    while (cur) {
      if (ts.isFunctionLike(cur) || ts.isSourceFile(cur)) return cur;
      cur = cur.parent;
    }
    return sourceFile;
  };
  const unwrapCallbackFn = (expr: any): any => {
    const u = unwrapTsExpr(ts, expr);
    if (!u) return null;
    if (ts.isArrowFunction(u) || ts.isFunctionExpression(u)) return u;
    if (ts.isCallExpression(u) && u.arguments.length >= 1) {
      const callee = unwrapTsExpr(ts, u.expression);
      const isUseCallback =
        (ts.isIdentifier(callee) && callee.text === 'useCallback') ||
        (ts.isPropertyAccessExpression(callee) &&
          ts.isIdentifier(callee.expression) &&
          callee.expression.text === 'React' &&
          callee.name.text === 'useCallback');
      if (isUseCallback) {
        const arg0 = unwrapTsExpr(ts, u.arguments[0]);
        if (arg0 && (ts.isArrowFunction(arg0) || ts.isFunctionExpression(arg0))) {
          return arg0;
        }
      }
    }
    return null;
  };
  const resolveLocalHandlerInScope = (name: string, jsxNode: any): any => {
    const candidates = localHandlers.get(name);
    if (!candidates || candidates.length === 0) return null;
    let cur = jsxNode?.parent;
    while (cur) {
      if (ts.isFunctionLike(cur) || ts.isSourceFile(cur)) {
        if (reassignedInScope.get(cur)?.has(name)) return null;
        const matched = candidates.filter((c) => c.ownerScope === cur);
        if (matched.length === 1) return matched[0]!.fnNode;
        if (matched.length > 1) return null;
        if (scopeBindings.get(cur)?.has(name)) return null;
      }
      cur = cur.parent;
    }
    return null;
  };

  walkAst(ts, sourceFile, (node) => {
    if (isInsideParameterNode(ts, node)) return false;
    if (ts.isFunctionLike(node) && Array.isArray(node.parameters)) {
      const paramNames = new Set<string>();
      for (const param of node.parameters) {
        collectBindingIdentifiers(ts, param.name, paramNames);
      }
      for (const pName of paramNames) {
        addScopeBinding(node, pName);
      }
    }
    if (ts.isImportDeclaration(node) && node.importClause) {
      if (node.importClause.name) addScopeBinding(sourceFile, node.importClause.name.text);
      const nb = node.importClause.namedBindings;
      if (nb) {
        if (ts.isNamespaceImport(nb)) addScopeBinding(sourceFile, nb.name.text);
        else if (ts.isNamedImports(nb)) {
          for (const el of nb.elements) addScopeBinding(sourceFile, el.name.text);
        }
      }
    }
    if (ts.isFunctionDeclaration(node) && node.name) {
      const owner = findOwnerScope(node);
      addScopeBinding(owner, node.name.text);
      if (node.body) {
        addLocalHandler(node.name.text, node, owner);
      }
    } else if (ts.isClassDeclaration(node) && node.name) {
      addScopeBinding(findOwnerScope(node), node.name.text);
    } else if (ts.isVariableDeclaration(node)) {
      const owner = findOwnerScope(node);
      const bound = new Set<string>();
      collectBindingIdentifiers(ts, node.name, bound);
      for (const b of bound) addScopeBinding(owner, b);
      if (ts.isIdentifier(node.name) && node.initializer) {
        const fn = unwrapCallbackFn(node.initializer);
        if (fn) {
          addLocalHandler(node.name.text, fn, owner);
        }
      }
    } else if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
      node.operatorToken.kind <= ts.SyntaxKind.LastAssignment
    ) {
      const assigned = new Set<string>();
      collectAssignedTargetNames(node.left, assigned);
      for (const name of assigned) {
        assignments.push({ name, node });
      }
    }
  });

  // Resolve each assignment to its nearest lexically owning binding scope so reassigned `let` handlers never FP.
  for (const { name, node } of assignments) {
    let cur = node?.parent;
    while (cur) {
      if (ts.isFunctionLike(cur) || ts.isSourceFile(cur)) {
        if (scopeBindings.get(cur)?.has(name)) {
          addReassignedInScope(cur, name);
          break;
        }
      }
      cur = cur.parent;
    }
  }

  const importedIds = collectImportedIdentifiers(ts, sourceFile);
  let hit: {
    line: number;
    tag: string;
    attrName: string;
    kind: 'empty' | 'console-alert' | 'fake-timeout';
    evidence: string;
  } | null = null;

  walkAst(ts, sourceFile, (node) => {
    if (hit) return 'stop';
    if (isInsideParameterNode(ts, node)) return false;

    if (ts.isJsxOpeningElement(node) || ts.isJsxSelfClosingElement(node)) {
      const tag = getJsxTagNameLower(ts, node.tagName);
      if (!tag) return;
      const attrs: any[] = Array.from(node.attributes.properties ?? []);
      const realAnchorHref = tag === 'a' ? hasRealHrefAttribute(ts, attrs) : false;

      for (const attr of attrs) {
        if (!ts.isJsxAttribute(attr) || !ts.isIdentifier(attr.name)) continue;
        const attrName = attr.name.text;
        if (attrName !== 'onClick' && attrName !== 'onSubmit') continue;
        if (!attr.initializer || !ts.isJsxExpression(attr.initializer) || !attr.initializer.expression) {
          continue;
        }

        const expr = unwrapTsExpr(ts, attr.initializer.expression);
        const enclosingProps = collectEnclosingParamNames(ts, node);
        let res: { kind: 'empty' | 'console-alert' | 'fake-timeout'; callsPreventDefault: boolean } | null = null;

        if (ts.isArrowFunction(expr) || ts.isFunctionExpression(expr)) {
          res = analyzeUiStubHandlerFn(
            ts,
            expr,
            sourceFile,
            enclosingProps,
            importedIds,
            realAnchorHref
          );
          if (!res) {
            // Bounded 1-hop inline wrapper forwarding: e.g. `() => handleStub()` or `(e) => handleSubmit(e)`
            const fwd = extractForwardedLocalCallee(ts, expr);
            if (fwd) {
              const forwardedFn = resolveLocalHandlerInScope(fwd.calleeName, node);
              if (forwardedFn) {
                res = analyzeUiStubHandlerFn(
                  ts,
                  forwardedFn,
                  sourceFile,
                  enclosingProps,
                  importedIds,
                  realAnchorHref && !fwd.callsPreventDefault
                );
              }
            }
          }
        } else if (ts.isIdentifier(expr)) {
          // Never treat a destructured prop parameter (e.g. `onClick = () => {}`) as a local stub;
          // resolve strictly within enclosing lexical scopes so sibling components never collide.
          if (!enclosingProps.has(expr.text)) {
            const targetFn = resolveLocalHandlerInScope(expr.text, node);
            if (targetFn) {
              res = analyzeUiStubHandlerFn(
                ts,
                targetFn,
                sourceFile,
                enclosingProps,
                importedIds,
                realAnchorHref
              );
            }
          }
        }

        if (res) {
          if (
            tag === 'form' &&
            attrName === 'onSubmit' &&
            res.kind === 'empty' &&
            res.callsPreventDefault &&
            ts.isJsxOpeningElement(node) &&
            node.parent &&
            ts.isJsxElement(node.parent) &&
            formHasLiveControlledInput(
              ts,
              node.parent,
              sourceFile,
              enclosingProps,
              importedIds,
              resolveLocalHandlerInScope
            )
          ) {
            continue;
          }
          const line =
            sourceFile.getLineAndCharacterOfPosition(attr.getStart(sourceFile)).line + 1;
          hit = {
            line,
            tag,
            attrName,
            kind: res.kind,
            evidence: `<${tag} ${attr.getText(sourceFile).replace(/\s+/g, ' ').slice(0, 110)}>`
          };
          return 'stop';
        }
      }
    }
  });

  return hit;
}

export const auditor: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcFrame — Vibe-Coded Structural & Modern Framework Auditor',
  description:
    'Detects ORM N+1 query loops, non-atomic balance/inventory race conditions, non-idempotent financial mutations, React/Next.js SSR hydration & useEffect unmount clobbers, UI stub CTAs / fake-backend timers, and Hono/Drizzle/Prisma/Svelte/Astro/BullMQ structural footguns.',
  bugClasses: [
    'orm-n-plus-one-loop',
    'non-atomic-balance-race',
    'mutation-missing-idempotency',
    'react-ssr-hydration-or-effect-race',
    'modern-framework-security-gap',
    'child-useeffect-unmount-clobbers-layout-policy',
    'lazy-route-policy-deferral-and-param-fail-open',
    'unguarded-browser-feature-detect-getter',
    'conditional-aria-live-mount',
    'js-smooth-scroll-reduced-motion',
    'unchecked-clipboard-copy-feedback',
    'security-theater-stub',
    'silent-pii-credential-overfetch',
    'stealth-subprocessor-claim-contradiction',
    'ui-stub-cta-or-fake-backend',
    ...hashRouterQueryChecks.bugClasses,
    ...disabledButtonA11yChecks.bugClasses,
    ...stateFileConcurrencyChecks.bugClasses,
    ...uncheckedDbMutationErrorChecks.bugClasses
  ],
  async run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    // 0. Wave G/H: Security-theater stub & DbSchemaGraph setup
    const arcV2 = ctx.appContext as Partial<ArcContextGraphV2> | undefined;
    const dbSchema = arcV2?.dbSchema ?? extractDbSchemaGraph(getProductionFiles(ctx));
    const globalPrismaOmits = collectGlobalPrismaOmittedModels(getProductionFiles(ctx));

    // 0b. Stealth subprocessor claim contradiction (strict zero-external public claims vs undisclosed server/API LLM/analytics SDKs)
    const publicClaimHits: Array<{ filePath: string; line: number; claim: string }> = [];
    const privacyDisclosurePages: Array<{ filePath: string; line: number; heading: string }> = [];
    const publicDisclosureParts: string[] = [];
    const serverProviderHits = new Map<string, { label: string; filePath: string; line: number; evidence: string }>();

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replaceAll('\\', '/');
      if (SKIP_PATH_RE.test(normPath)) continue;

      if (PUBLIC_CLAIM_FILE_RE.test(normPath)) {
        const raw = file.readText();
        if (raw) {
          checksEvaluated++;
          const prose = stripProseCodeAndCommentsPreserveLines(raw, normPath);
          publicDisclosureParts.push(prose);
          const cm = STRICT_ZERO_EXTERNAL_CLAIM_RE.exec(prose);
          if (cm) {
            publicClaimHits.push({
              filePath: normPath,
              line: findLineNumber(raw, cm.index),
              claim: cm[0]
            });
          }
          if (PRIVACY_SUBPROCESSOR_PAGE_RE.test(normPath)) {
            const pm = PRIVACY_DISCLOSURE_SECTION_RE.exec(prose);
            if (pm) {
              privacyDisclosurePages.push({
                filePath: normPath,
                line: findLineNumber(raw, pm.index),
                heading: pm[0]
              });
            }
          }
        }
      }

      if (SERVER_OR_API_CODE_RE.test(normPath)) {
        const raw = file.readText();
        if (raw) {
          checksEvaluated++;
          const stripped = stripJsCommentsPreserveLines(raw);
          for (const prov of EXTERNAL_SUBPROCESSOR_PROVIDERS) {
            if (serverProviderHits.has(prov.id)) continue;
            const pm = prov.codeRe.exec(stripped);
            if (pm) {
              serverProviderHits.set(prov.id, {
                label: prov.label,
                filePath: normPath,
                line: findLineNumber(raw, pm.index),
                evidence: pm[0]
              });
            }
          }
        }
      }
    }

    if ((publicClaimHits.length > 0 || privacyDisclosurePages.length > 0) && serverProviderHits.size > 0) {
      const combinedPublicDisclosure = publicDisclosureParts.join('\n');
      const primaryClaim = publicClaimHits[0];
      const primaryPrivacyPage = privacyDisclosurePages[0];
      for (const prov of EXTERNAL_SUBPROCESSOR_PROVIDERS) {
        const hit = serverProviderHits.get(prov.id);
        if (!hit) continue;
        if (prov.disclosureRe.test(combinedPublicDisclosure)) continue;
        if (primaryClaim) {
          findings.push({
            id: `vibe-stealth-subprocessor-${prov.id}-${primaryClaim.filePath}-${primaryClaim.line}`,
            auditorId: AUDITOR_ID,
            bugClass: 'stealth-subprocessor-claim-contradiction',
            severity: 'P1',
            title: `Undisclosed ${hit.label} backend subprocessor contradicts "${primaryClaim.claim}" claim in ${primaryClaim.filePath}`,
            detail:
              `Public-facing copy in ${primaryClaim.filePath} makes a strict isolation claim ("${primaryClaim.claim}") while server/API code in ${hit.filePath}:${hit.line} invokes ${hit.label} without disclosing that provider in public privacy/about docs.`,
            evidence: `claim="${primaryClaim.claim}" (${primaryClaim.filePath}:${primaryClaim.line}) vs server=${hit.filePath}:${hit.line} (${hit.evidence})`,
            filePath: primaryClaim.filePath,
            line: primaryClaim.line,
            recommendation:
              `Disclose ${hit.label} (and any optional/server-side data transfer) accurately in your privacy policy, README, and trust modals, or remove the external subprocessor call.`
          });
        } else if (primaryPrivacyPage) {
          findings.push({
            id: `vibe-subprocessor-omission-${prov.id}-${primaryPrivacyPage.filePath}-${primaryPrivacyPage.line}`,
            auditorId: AUDITOR_ID,
            bugClass: 'stealth-subprocessor-claim-contradiction',
            severity: 'P1',
            title: `Public privacy/subprocessor page omits active ${hit.label} backend integration in ${primaryPrivacyPage.filePath}`,
            detail:
              `Privacy/IT disclosure page ${primaryPrivacyPage.filePath} lists "${primaryPrivacyPage.heading}" but omits active backend subprocessor ${hit.label} invoked in ${hit.filePath}:${hit.line}.`,
            evidence: `disclosure=${primaryPrivacyPage.filePath}:${primaryPrivacyPage.line} missing ${hit.label} (active in ${hit.filePath}:${hit.line}: ${hit.evidence})`,
            filePath: primaryPrivacyPage.filePath,
            line: primaryPrivacyPage.line,
            recommendation:
              `Add ${hit.label} (including purpose and data categories processed) to ${primaryPrivacyPage.filePath} so privacy disclosures match live backend integrations.`
          });
        }
      }
    }
    if (arcV2?.securityTheaterStubs && arcV2.securityTheaterStubs.length > 0) {
      checksEvaluated++;
      const seenStub = new Set<string>();
      for (const stub of arcV2.securityTheaterStubs) {
        const key = `${stub.filePath}::${stub.fnName}::${stub.line}`;
        if (seenStub.has(key)) continue;
        seenStub.add(key);
        const isCritical =
          stub.claimedRole === 'auth-guard' ||
          stub.claimedRole === 'webhook-verifier' ||
          stub.claimedRole === 'ownership-check';
        findings.push({
          id: `security-theater-stub-${stub.filePath}-${stub.fnName}-${stub.line}`,
          auditorId: AUDITOR_ID,
          bugClass: 'security-theater-stub',
          severity: isCritical ? 'P0' : 'P1',
          title: `Security-theater stub "${stub.fnName}" (${stub.stubKind}) in ${stub.filePath}`,
          detail: `Function "${stub.fnName}" claims role "${stub.claimedRole}" but performs a ${stub.stubKind} bypass instead of real verification.`,
          evidence: stub.evidence.slice(0, 140),
          filePath: stub.filePath,
          line: stub.line,
          recommendation:
            'Replace the no-op/fail-open stub with strict fail-closed verification (verify session/signature/origin and reject invalid requests with 401/403 or false).'
        });
      }
    }

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replaceAll('\\', '/');
      if (SKIP_PATH_RE.test(normPath)) continue;

      const lower = normPath.toLowerCase();
      const isSvelte = lower.endsWith('.svelte');
      const isAstro = lower.endsWith('.astro');
      const isCode = CODE_EXT_RE.test(normPath);
      if (!isCode && !isSvelte && !isAstro) continue;

      const text = file.readText();
      if (!text) continue;
      checksEvaluated++;

      // Svelte {@html ...} raw XSS sink (exempt AST-verified sanitizer calls and canonical JSON-LD script blocks built via JSON.stringify)
      if (isSvelte) {
        const { templateMarkup, jsonStringifiedVars, safeJsonLdVars, jsonShadowed } =
          analyzeSvelteJsonLdProvenance(text, normPath);
        const seenSvelteLines = new Set<number>();
        SVELTE_RAW_HTML_RE.lastIndex = 0;
        let sm: RegExpExecArray | null;
        while ((sm = SVELTE_RAW_HTML_RE.exec(templateMarkup)) !== null) {
          const fullTag = extractDelimitedWindow(templateMarkup, sm.index, '{', '}', 4000);
          const rawExpr = fullTag
            .replace(/^\{@html\s+/, '')
            .replace(/\}$/, '')
            .trim();
          const expr = stripJsCommentsPreserveLines(rawExpr).trim();
          const parsedExpr = expr ? parseSourceFile('svelte-html-expr.ts', `(${expr});`) : null;
          if (
            parsedExpr &&
            parsedExpr.sourceFile.statements.length === 1 &&
            parsedExpr.ts.isExpressionStatement(parsedExpr.sourceFile.statements[0])
          ) {
            const exprNode = unwrapTsExpr(parsedExpr.ts, parsedExpr.sourceFile.statements[0].expression);
            if (isSanitizedHtmlExprAst(parsedExpr.ts, exprNode)) continue;
            if (parsedExpr.ts.isIdentifier(exprNode) && safeJsonLdVars.has(exprNode.text)) continue;
            if (isSafeJsonLdNodeAst(parsedExpr.ts, exprNode, jsonStringifiedVars, jsonShadowed)) continue;
          }
          const line = findLineNumber(text, sm.index);
          if (seenSvelteLines.has(line)) continue;
          seenSvelteLines.add(line);
          findings.push({
            id: `vibe-svelte-html-${normPath}-${line}`,
            auditorId: AUDITOR_ID,
            bugClass: 'modern-framework-security-gap',
            severity: 'P1',
            title: `Unsanitized Svelte {@html} sink in ${normPath}`,
            detail: 'Rendering untrusted values via Svelte `{@html ...}` without DOMPurify/sanitization exposes XSS.',
            evidence: fullTag.slice(0, 120),
            filePath: normPath,
            line,
            recommendation: 'Sanitize the HTML string via DOMPurify.sanitize(...) or render plain text interpolation `{value}`.'
          });
        }
        continue;
      }

      // Astro set:html={...} raw XSS sink (balanced brace window + AST call-expression sanitizer provenance)
      if (isAstro) {
        const astroTemplate = maskAstroFrontmatterAndComments(text);
        const seenAstroLines = new Set<number>();
        ASTRO_RAW_HTML_START_RE.lastIndex = 0;
        let am: RegExpExecArray | null;
        while ((am = ASTRO_RAW_HTML_START_RE.exec(astroTemplate)) !== null) {
          const openBraceIdx = am.index + am[0].length - 1;
          const bracedWindow = extractDelimitedWindow(astroTemplate, openBraceIdx, '{', '}', 4000);
          const rawExpr = bracedWindow.slice(1, bracedWindow.endsWith('}') ? -1 : bracedWindow.length).trim();
          const expr = stripJsCommentsPreserveLines(rawExpr).trim();
          const parsedExpr = expr ? parseSourceFile('astro-html-expr.ts', `(${expr});`) : null;
          if (
            parsedExpr &&
            parsedExpr.sourceFile.statements.length === 1 &&
            parsedExpr.ts.isExpressionStatement(parsedExpr.sourceFile.statements[0])
          ) {
            const exprNode = unwrapTsExpr(parsedExpr.ts, parsedExpr.sourceFile.statements[0].expression);
            if (isSanitizedHtmlExprAst(parsedExpr.ts, exprNode)) continue;
          }
          const line = findLineNumber(text, am.index);
          if (seenAstroLines.has(line)) continue;
          seenAstroLines.add(line);
          findings.push({
            id: `vibe-astro-html-${normPath}-${line}`,
            auditorId: AUDITOR_ID,
            bugClass: 'modern-framework-security-gap',
            severity: 'P1',
            title: `Unsanitized Astro set:html sink in ${normPath}`,
            detail: 'Injecting raw HTML via Astro `set:html={...}` without sanitization introduces XSS risk.',
            evidence: `${am[0].slice(0, -1)}${bracedWindow}`.slice(0, 120),
            filePath: normPath,
            line,
            recommendation: 'Sanitize HTML through DOMPurify.sanitize(...) before passing to set:html, or render escaped text.'
          });
        }
        continue;
      }

      // 1. ORM N+1 query inside loop / async map (AST-backed)
      if (hasOrmQuery(text)) {
        const nPlusOne = detectOrmNPlusOneAst(text, normPath);
        if (nPlusOne) {
          findings.push({
            id: `vibe-orm-n-plus-one-${normPath}-${nPlusOne.line}`,
            auditorId: AUDITOR_ID,
            bugClass: 'orm-n-plus-one-loop',
            severity: 'P1',
            title: `ORM N+1 query inside loop in ${normPath}`,
            detail:
              'Awaiting individual Prisma/Drizzle/Mongoose database queries inside a loop scales DB round-trips linearly with item count and stalls connection pools under traffic.',
            evidence: nPlusOne.evidence,
            filePath: normPath,
            line: nPlusOne.line,
            recommendation:
              'Batch-fetch records outside the loop using `where: { id: { in: ids } }` (Prisma) or `inArray(table.id, ids)` (Drizzle) and join in memory.'
          });
        }
      }

      // 2. Non-atomic balance / credit / inventory read-check-write race (TOCTOU double-spend)
      if (
        BALANCE_VAR_RE.test(text) &&
        NON_ATOMIC_READ_RE.test(text) &&
        NON_ATOMIC_WRITE_RE.test(text) &&
        ARITHMETIC_WRITE_RE.test(text) &&
        !ATOMIC_GUARD_RE.test(text)
      ) {
        const writeMatch = NON_ATOMIC_WRITE_RE.exec(text);
        const line = writeMatch ? findLineNumber(text, writeMatch.index) : 1;
        findings.push({
          id: `vibe-balance-race-${normPath}-${line}`,
          auditorId: AUDITOR_ID,
          bugClass: 'non-atomic-balance-race',
          severity: 'P0',
          title: `Non-atomic balance/inventory race condition in ${normPath}`,
          detail:
            'Reading a balance, credit, or inventory value and performing a separate non-atomic update without a transaction or atomic decrement allows concurrent requests to double-spend or oversell.',
          evidence: `Read-check-write mutation without $transaction / atomic decrement (line ${line})`,
          filePath: normPath,
          line,
          recommendation:
            'Wrap the check and update in a database transaction (`$transaction` / `SELECT ... FOR UPDATE`) or use conditional atomic `{ decrement: amount }` with a `gte` guard.'
        });
      }

      // 3. Financial / order mutation missing idempotency key
      const moneyHit = MONEY_MUTATION_CALL_RE.exec(text);
      if (moneyHit && !IDEMPOTENCY_GUARD_RE.test(text)) {
        const line = findLineNumber(text, moneyHit.index);
        findings.push({
          id: `vibe-mutation-idempotency-${normPath}-${line}`,
          auditorId: AUDITOR_ID,
          bugClass: 'mutation-missing-idempotency',
          severity: 'P1',
          title: `Financial/order mutation missing idempotency key in ${normPath}`,
          detail:
            'Creating charges, payouts, transfers, refunds, or orders without an idempotency key causes duplicate billing on client retries or network timeouts.',
          evidence: `${moneyHit[0]}...) without idempotencyKey (line ${line})`,
          filePath: normPath,
          line,
          recommendation:
            'Pass a deterministic `idempotencyKey` (or enforce a unique idempotency constraint / upsert) on every payment or order mutation.'
        });
      }

      // 4. React/Next.js SSR hydration & useEffect unmount layout clobber
      const reactHit = detectReactSsrOrEffectRaceAst(text, normPath);
      if (reactHit) {
        findings.push({
          id: `vibe-react-ssr-effect-${normPath}-${reactHit.line}`,
          auditorId: AUDITOR_ID,
          bugClass: 'react-ssr-hydration-or-effect-race',
          severity: 'P1',
          title: `React SSR hydration or useEffect unmount race in ${normPath}`,
          detail: reactHit.detail,
          evidence: reactHit.evidence,
          filePath: normPath,
          line: reactHit.line,
          recommendation:
            'Guard browser globals with `typeof window !== "undefined"` / `useEffect`, and save+restore previous `document.body.style` values in cleanup functions.'
        });
      }

      // 5. Modern framework structural footguns (Hono, Drizzle, BullMQ, Prisma unbounded findMany)
      const honoCors = /\bhono\b/i.test(text) ? findUnsafeHonoCors(text) : null;
      if (honoCors) {
        const line = findLineNumber(text, honoCors.index);
        findings.push({
          id: `vibe-hono-cors-${normPath}-${line}`,
          auditorId: AUDITOR_ID,
          bugClass: 'modern-framework-security-gap',
          severity: 'P0',
          title: `Hono CORS wildcard combined with credentials: true in ${normPath}`,
          detail: 'Configuring Hono cors() with `origin: "*"` and `credentials: true` exposes authenticated endpoints cross-origin.',
          evidence: honoCors.evidence,
          filePath: normPath,
          line,
          recommendation: 'Restrict Hono cors() `origin` to an explicit environment allowlist array.'
        });
      }

      if (/\bdrizzle-orm\b/.test(text)) {
        DRIZZLE_MUTATION_RE.lastIndex = 0;
        let dm: RegExpExecArray | null;
        while ((dm = DRIZZLE_MUTATION_RE.exec(text)) !== null) {
          const tail = text.slice(dm.index, Math.min(text.length, dm.index + 240));
          if (!/\.where\s*\(/.test(tail)) {
            const line = findLineNumber(text, dm.index);
            findings.push({
              id: `vibe-drizzle-unscoped-write-${normPath}-${line}`,
              auditorId: AUDITOR_ID,
              bugClass: 'modern-framework-security-gap',
              severity: 'P0',
              title: `Unscoped Drizzle delete/update without .where() in ${normPath}`,
              detail: 'Calling `db.delete(table)` or `db.update(table).set(...)` without a `.where(...)` clause mutates or wipes every row in the table.',
              evidence: dm[0],
              filePath: normPath,
              line,
              recommendation: 'Always attach an explicit `.where(eq(table.id, ...))` scope to Drizzle update/delete mutations.'
            });
            break;
          }
        }
      }

      if (/\bbullmq\b/i.test(text)) {
        BULLMQ_WORKER_RE.lastIndex = 0;
        const wm = BULLMQ_WORKER_RE.exec(text);
        if (wm && !/\b(?:removeOnComplete|removeOnFail|concurrency)\b/.test(text)) {
          const line = findLineNumber(text, wm.index);
          findings.push({
            id: `vibe-bullmq-worker-bounds-${normPath}-${line}`,
            auditorId: AUDITOR_ID,
            bugClass: 'modern-framework-security-gap',
            severity: 'P1',
            title: `BullMQ Worker missing concurrency and job retention bounds in ${normPath}`,
            detail:
              'BullMQ workers without explicit `concurrency`, `removeOnComplete`, or `removeOnFail` options risk Redis memory exhaustion and uncontrolled worker saturation.',
            evidence: `new Worker(...) missing concurrency/retention bounds (line ${line})`,
            filePath: normPath,
            line,
            recommendation:
              'Configure explicit `concurrency`, `removeOnComplete`, and `removeOnFail` limits on BullMQ workers and queues.'
          });
        }
      }

      // 6. Child passive useEffect unmount cleanup clobbering parent useLayoutEffect policy
      const childEffectHit = detectChildEffectLayoutClobberAst(text, normPath);
      if (childEffectHit) {
        findings.push({
          id: `child-useeffect-unmount-clobbers-layout-policy-${normPath}-${childEffectHit.line}`,
          auditorId: AUDITOR_ID,
          bugClass: 'child-useeffect-unmount-clobbers-layout-policy',
          severity: 'P1',
          title: `Child useEffect unmount cleanup overwrites shared route policy in ${normPath}`,
          detail:
            'Resetting a shared route/restriction policy inside a passive useEffect unmount cleanup executes after a parent useLayoutEffect on navigation and silently reverts the destination route policy.',
          evidence: childEffectHit.evidence,
          filePath: normPath,
          line: childEffectHit.line,
          recommendation:
            'Use useLayoutEffect with an owner token guard or re-evaluate current window.location before resetting shared route policy on unmount.'
        });
      }

      // 7. Suspense / lazy route policy deferral and case-sensitive first-value-wins query param fail-open
      const lazyPolicyHit = detectLazyRoutePolicyDeferralAst(text, normPath);
      if (lazyPolicyHit) {
        findings.push({
          id: `lazy-route-policy-deferral-and-param-fail-open-${normPath}-${lazyPolicyHit.line}`,
          auditorId: AUDITOR_ID,
          bugClass: 'lazy-route-policy-deferral-and-param-fail-open',
          severity: 'P1',
          title: `Lazy route policy deferral or fail-open query param check in ${normPath}`,
          detail: lazyPolicyHit.detail,
          evidence: lazyPolicyHit.evidence,
          filePath: normPath,
          line: lazyPolicyHit.line,
          recommendation:
            'Enforce route restrictions synchronously in the parent shell via a fail-closed resolveRoutePolicy() helper and iterate all URLSearchParams entries case-insensitively.'
        });
      }

      // 7b. Digest §3: Print portal unmounted by fixed short setTimeout instead of afterprint event (P2 advisory)
      if (WINDOW_PRINT_CALL_RE.test(text)) {
        const strippedForPrint = getStrippedCode(file);
        if (WINDOW_PRINT_CALL_RE.test(strippedForPrint) && !AFTERPRINT_GUARD_RE.test(strippedForPrint)) {
          const timeoutMatch = SHORT_PRINT_UNMOUNT_TIMEOUT_RE.exec(strippedForPrint);
          const delayMs = timeoutMatch?.[1] ? Number.parseInt(timeoutMatch[1], 10) : Number.NaN;
          if (timeoutMatch && Number.isFinite(delayMs) && delayMs <= 2000) {
            const line = findLineNumber(text, timeoutMatch.index);
            findings.push({
              id: `print-portal-afterprint-lifecycle-${normPath}-${line}`,
              auditorId: AUDITOR_ID,
              bugClass: 'react-ssr-hydration-or-effect-race',
              severity: 'P2',
              title: `Print portal unmounts via fixed ${delayMs}ms setTimeout instead of afterprint event in ${normPath}`,
              detail:
                'Unmounting a print portal/sheet with a short fixed setTimeout() after window.print() races the browser print preview dialog and produces blank printed pages on slower devices or Safari/WebKit.',
              evidence: timeoutMatch[0].replace(/\s+/g, ' ').slice(0, 120),
              filePath: normPath,
              line,
              recommendation:
                'Listen for window.addEventListener("afterprint", cleanup, { once: true }) (with a long fallback only if needed) instead of unmounting on a short fixed setTimeout.'
            });
          }
        }
      }

      // 8. Unguarded restricted browser API feature-detect getter outside try/catch
      const getterHit = detectUnguardedFeatureDetectGetterAst(text, normPath);
      if (getterHit) {
        findings.push({
          id: `unguarded-browser-feature-detect-getter-${normPath}-${getterHit.line}`,
          auditorId: AUDITOR_ID,
          bugClass: 'unguarded-browser-feature-detect-getter',
          severity: 'P2',
          title: `Feature-detect helper reads restricted browser global outside try/catch in ${normPath}`,
          detail:
            'Accessing privileged browser getters (e.g., window.speechSynthesis, localStorage, indexedDB) in a feature-detection helper without try/catch throws uncaught SecurityError in hardened browsers or sandboxed iframes.',
          evidence: getterHit.evidence,
          filePath: normPath,
          line: getterHit.line,
          recommendation:
            'Wrap feature-detection property accesses inside try { ... } catch { return false; }.'
        });
      }

      // 9. Static JSX conditional aria-live / role="status" mount + shared single-rAF channel cancellation
      const ariaLiveHit = detectConditionalAriaLiveMountAst(text, normPath);
      if (ariaLiveHit) {
        findings.push({
          id: `conditional-aria-live-mount-${normPath}-${ariaLiveHit.line}`,
          auditorId: AUDITOR_ID,
          bugClass: 'conditional-aria-live-mount',
          severity: 'P1',
          title: `Conditionally mounted ARIA live region in ${normPath}`,
          detail:
            'Conditionally mounting an aria-live="polite|assertive" or role="status" container on demand causes screen readers to miss announcements on mount.',
          evidence: ariaLiveHit.evidence,
          filePath: normPath,
          line: ariaLiveHit.line,
          recommendation:
            'Keep the live-region container persistently mounted in the DOM and update its text content dynamically.'
        });
      } else if (
        text.includes('cancelAnimationFrame') &&
        text.includes('requestAnimationFrame') &&
        LIVE_REGION_EXPLICIT_CONTEXT_RE.test(text)
      ) {
        const strippedForLiveRaf = getStrippedCode(file);
        const hasExplicitLiveRegionContext = LIVE_REGION_EXPLICIT_CONTEXT_RE.test(strippedForLiveRaf);
        const hasBothChannels =
          /\bpolite\b/.test(strippedForLiveRaf) && /\bassertive\b/.test(strippedForLiveRaf);
        const hasPerChannelRafMap =
          /\[\s*(?:channel|politeness|mode|priority)\s*\]|\b(?:politeRaf|assertiveRaf|rafByChannel|channelRaf)\b/i.test(
            strippedForLiveRaf
          );
        if (hasExplicitLiveRegionContext && hasBothChannels && !hasPerChannelRafMap) {
          SHARED_RAF_CANCEL_RE.lastIndex = 0;
          let matchedCancel: RegExpExecArray | null = null;
          let cancelHit: RegExpExecArray | null;
          while ((cancelHit = SHARED_RAF_CANCEL_RE.exec(strippedForLiveRaf)) !== null) {
            const winStart = Math.max(0, cancelHit.index - 220);
            const winEnd = Math.min(strippedForLiveRaf.length, cancelHit.index + 450);
            const localWin = strippedForLiveRaf.slice(winStart, winEnd);
            if (
              /\brequestAnimationFrame\s*\(/.test(localWin) &&
              LIVE_REGION_LOCAL_ANNOUNCEMENT_RE.test(localWin)
            ) {
              matchedCancel = cancelHit;
              break;
            }
          }
          if (matchedCancel) {
            const line = findLineNumber(text, matchedCancel.index);
            findings.push({
              id: `live-region-shared-raf-channel-collision-${normPath}-${line}`,
              auditorId: AUDITOR_ID,
              bugClass: 'conditional-aria-live-mount',
              severity: 'P2',
              title: `Shared single requestAnimationFrame handle cancels interleaved polite/assertive live-region channels in ${normPath}`,
              detail:
                'Canceling one shared rAF handle across both polite and assertive live-region announcement channels causes rapid status updates to silently drop the prior channel announcement.',
              evidence: matchedCancel[0],
              filePath: normPath,
              line,
              recommendation:
                'Isolate per-channel rAF handles (e.g., rafByChannel[channel] or separate politeRaf / assertiveRaf refs) on a persistent live-region singleton.'
            });
          }
        }
      }

      // 10. JS smooth scroll without prefers-reduced-motion guard (comment-stripped)
      const needsHygieneStrip =
        text.includes('smooth') || text.includes('execCommand') || text.includes('clipboard');
      const strippedForHygiene = needsHygieneStrip ? getStrippedCode(file) : '';
      if (text.includes('smooth')) {
        SMOOTH_SCROLL_LITERAL_RE.lastIndex = 0;
        const smoothHit = SMOOTH_SCROLL_LITERAL_RE.exec(strippedForHygiene);
        if (smoothHit && !REDUCED_MOTION_GUARD_RE.test(strippedForHygiene)) {
          const line = findLineNumber(text, smoothHit.index);
          findings.push({
            id: `js-smooth-scroll-reduced-motion-${normPath}-${line}`,
            auditorId: AUDITOR_ID,
            bugClass: 'js-smooth-scroll-reduced-motion',
            severity: 'P2',
            title: `Hardcoded JS smooth scroll without prefers-reduced-motion guard in ${normPath}`,
            detail:
              'Calling scrollTo/scrollBy/scrollIntoView with literal behavior: "smooth" without checking matchMedia("(prefers-reduced-motion: reduce)") ignores user vestibular motion preferences.',
            evidence: smoothHit[0].replace(/\s+/g, ' ').slice(0, 120),
            filePath: normPath,
            line,
            recommendation:
              'Check window.matchMedia("(prefers-reduced-motion: reduce)").matches and pass behavior: prefersReduced ? "auto" : "smooth".'
          });
        }
      }

      // 11. Unchecked clipboard copy feedback (comment-stripped)
      const clipHit =
        text.includes('execCommand') || text.includes('clipboard')
          ? detectUncheckedClipboardCopy(strippedForHygiene)
          : null;
      if (clipHit) {
        const line = findLineNumber(text, clipHit.index);
        findings.push({
          id: `unchecked-clipboard-copy-feedback-${normPath}-${line}`,
          auditorId: AUDITOR_ID,
          bugClass: 'unchecked-clipboard-copy-feedback',
          severity: 'P2',
          title: `Unchecked clipboard copy sets feedback unconditionally in ${normPath}`,
          detail: clipHit.detail,
          evidence: clipHit.evidence,
          filePath: normPath,
          line,
          recommendation:
            'Check the boolean return of document.execCommand("copy") or await navigator.clipboard.writeText() inside try/catch before showing "Copied!" UI state.'
        });
      }

      // 12. Security-theater stub standalone AST fallback (when ArcContext v2 stubs were not supplied)
      if (!arcV2 || arcV2.schemaVersion !== '2.0.0') {
        for (const stub of detectSecurityTheaterStubsAst(text, normPath)) {
          const isCritical =
            stub.claimedRole === 'auth-guard' ||
            stub.claimedRole === 'webhook-verifier' ||
            stub.claimedRole === 'ownership-check';
          findings.push({
            id: `security-theater-stub-${normPath}-${stub.fnName}-${stub.line}`,
            auditorId: AUDITOR_ID,
            bugClass: 'security-theater-stub',
            severity: isCritical ? 'P0' : 'P1',
            title: `Security-theater stub "${stub.fnName}" (${stub.stubKind}) in ${normPath}`,
            detail: `Function "${stub.fnName}" claims role "${stub.claimedRole}" but performs a ${stub.stubKind} bypass instead of real verification.`,
            evidence: stub.evidence.slice(0, 140),
            filePath: normPath,
            line: stub.line,
            recommendation:
              'Replace the no-op/fail-open stub with strict fail-closed verification (verify session/signature/origin and reject invalid requests with 401/403 or false).'
          });
        }
      }

      // 13. Wave H: Silent PII / credential over-fetch returned in responses or RSC props
      for (const overfetch of detectSilentPiiOverfetchAst(text, normPath, dbSchema, globalPrismaOmits)) {
        findings.push({
          id: `silent-pii-credential-overfetch-${normPath}-${overfetch.tableName}-${overfetch.line}`,
          auditorId: AUDITOR_ID,
          bugClass: 'silent-pii-credential-overfetch',
          severity: overfetch.severity,
          title: `Unprojected ORM query on "${overfetch.tableName}" leaks PII/credential columns in ${normPath}`,
          detail: `Query fetches unprojected "${overfetch.tableName}" record (containing sensitive columns: ${overfetch.sensitiveCols.slice(0, 4).join(', ')}) and returns/serializes it without select/omit or DTO projection.`,
          evidence: overfetch.evidence.slice(0, 140),
          filePath: normPath,
          line: overfetch.line,
          recommendation:
            'Add explicit select/omit projection (or Prisma 6 global omit) or map through a single-hop DTO helper before returning or passing to client components.'
        });
      }

      // 14. Static UI stub CTA or fake-backend setTimeout handler on <button>/<form>/<a>
      const uiStubHit = detectUiStubCtaOrFakeBackendAst(text, normPath);
      if (uiStubHit) {
        const kindLabel =
          uiStubHit.kind === 'fake-timeout'
            ? 'fake-backend setTimeout success state with no API/mutation call'
            : uiStubHit.kind === 'console-alert'
              ? 'console/alert-only stub handler'
              : 'empty or no-op stub handler';
        findings.push({
          id: `ui-stub-cta-or-fake-backend-${normPath}-${uiStubHit.line}`,
          auditorId: AUDITOR_ID,
          bugClass: 'ui-stub-cta-or-fake-backend',
          severity: 'P1',
          title: `UI CTA <${uiStubHit.tag} ${uiStubHit.attrName}> uses ${kindLabel} in ${normPath}`,
          detail:
            'An interactive <button>, <form>, or <a> handler is wired to an empty body, console/alert placeholder, or a setTimeout() that fakes a submit/save/payment success state without calling any backend API, mutation, router, or persistence layer.',
          evidence: uiStubHit.evidence,
          filePath: normPath,
          line: uiStubHit.line,
          recommendation:
            'Wire the handler to a real API/mutation/navigation call (or remove the placeholder CTA before shipping).'
        });
      }
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    const hostOut = {
      status: (hasFail ? 'FAIL' : 'PASS') as 'FAIL' | 'PASS',
      checksEvaluated: Math.max(checksEvaluated, 1),
      findings
    };
    const hashOut = await hashRouterQueryChecks.run(ctx);
    const btnOut = await disabledButtonA11yChecks.run(ctx);
    const stateLockOut = await stateFileConcurrencyChecks.run(ctx);
    const dbErrOut = await uncheckedDbMutationErrorChecks.run(ctx);
    return mergeRepoAuditorOutputs(AUDITOR_ID, [
      {
        output: hostOut,
        bugClasses: [
          'orm-n-plus-one-loop',
          'non-atomic-balance-race',
          'mutation-missing-idempotency',
          'react-ssr-hydration-or-effect-race',
          'modern-framework-security-gap',
          'child-useeffect-unmount-clobbers-layout-policy',
          'lazy-route-policy-deferral-and-param-fail-open',
          'unguarded-browser-feature-detect-getter',
          'conditional-aria-live-mount',
          'js-smooth-scroll-reduced-motion',
          'unchecked-clipboard-copy-feedback',
          'security-theater-stub',
          'silent-pii-credential-overfetch',
          'stealth-subprocessor-claim-contradiction',
          'ui-stub-cta-or-fake-backend'
        ]
      },
      { output: hashOut, bugClasses: hashRouterQueryChecks.bugClasses },
      { output: btnOut, bugClasses: disabledButtonA11yChecks.bugClasses },
      { output: stateLockOut, bugClasses: stateFileConcurrencyChecks.bugClasses },
      { output: dbErrOut, bugClasses: uncheckedDbMutationErrorChecks.bugClasses }
    ]);
  }
};
