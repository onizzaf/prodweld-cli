import {
  findCallExpressions,
  findEventListeners,
  isTypeScriptAstAvailable,
  parseSourceFile,
  walkAst
} from '../../analysis/astHelper.js';
import { stripHtmlCommentsPreserveLines } from '../../analysis/cspPolicyAnalyzer.js';
import type { AuditFinding, ProdWeldRepoAuditor, RepoFileEntry } from '../../types.js';
import {
  extractDelimitedWindow,
  findLineNumber,
  splitTopLevelArgs,
  getStrippedCode
} from './lexingHelpers.js';
import { getProductionFiles } from '../../runner/posixPathUtils.js';

const AUDITOR_ID = 'pwa-service-worker';
const BUG_SW_SENSITIVE = 'sw-caches-sensitive-api-or-token';
const BUG_MANIFEST = 'pwa-incomplete-manifest-or-icons';
const BUG_VIEWPORT = 'pwa-missing-mobile-viewport-meta';
const BUG_MANIFEST_CREDENTIALS = 'pwa-manifest-missing-credentials';

const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|\.git|dist|out|coverage|fixtures|\.next|playwright-report|test-results|__tests__|case-studies|reports)\/|\.(?:test|spec)\.[a-z]+$|\.auditor\.[a-z]+$|\.d\.ts$/i;
const SW_FILE_RE = /(?:^|\/)(?:sw|service-worker)\.[cm]?[jt]s$/i;
const WEBMANIFEST_RE = /(?:^|\/)(?:manifest|site)\.webmanifest$/i;
const MANIFEST_JSON_RE = /(?:^|\/)manifest\.json$/i;
const INDEX_HTML_RE = /(?:^|\/)index\.html$/i;
const HTML_FILE_RE = /\.html?$/i;
const AUTH_SIGNAL_FILE_RE = /\.(?:[cm]?[jt]sx?|jsonc?|toml|py|rb|go|php)$/i;
const AUTH_SIGNAL_SKIP_DIR_RE = /(?:^|\/)(?:scripts|reports|benchmarks|case-studies)\//i;
const AUTH_CONFIG_JSON_TOML_RE = /(?:^|\/)(?:package\.json|wrangler\.jsonc?|wrangler\.toml|vercel\.json|netlify\.toml|firebase\.json)$/i;

const REPO_COOKIE_OR_ZT_AUTH_RE =
  /\bCf-Access-Jwt-Assertion\b|\bCF_ACCESS_(?:AUD|TEAM_DOMAIN)\b|cloudflareaccess\.com|\b(?:express-session|cookie-session|iron-session|next-auth|better-auth|@auth\/core)\b|Set-Cookie[^\n]{0,120}(?:HttpOnly|session|auth|token)|credentials\s*:\s*['"](?:include|same-origin)['"]/i;
const LINK_MANIFEST_TAG_RE =
  /<link\b[^>]*\brel\s*=\s*['"]manifest['"][^>]*>|<link\b[^>]*\bhref\s*=\s*['"][^'"]*(?:manifest\.webmanifest|site\.webmanifest)['"][^>]*>/gi;
const CROSSORIGIN_USE_CREDENTIALS_RE = /\bcrossorigin\s*=\s*['"]?use-credentials['"]?/i;
const SW_MANIFEST_FETCH_CALL_RE = /\bfetch\s*\(\s*([^)]*?(?:manifest\.webmanifest|site\.webmanifest|manifest\.json)[^)]*)\)/gi;
const MANIFEST_PATH_LITERAL_RE = /(?:manifest\.webmanifest|site\.webmanifest|manifest\.json)/i;
const FETCH_CALL_RE = /\bfetch\s*\(/g;
const FETCH_CREDENTIALS_OPT_RE = /\bcredentials\s*:\s*['"](?:same-origin|include)['"]/i;
const JS_LIKE_EXT_RE = /\.[cm]?[jt]sx?$/i;

const SENSITIVE_ROUTE_LITERAL_RE = /['"`][^'"`]*(?:\/api\/|\/auth\/|[?&](?:token|pair)=|authorization)[^'"`]*['"`]/i;
const SENSITIVE_ROUTE_OR_PARAM_RE =
  /(?:\/api(?:\/|['"`\s)]|$)|\/auth(?:\/|['"`\s)]|$)|searchParams\s*\.\s*has\(\s*['"](?:token|pair|auth|code|session)['"]\s*\)|hasSensitiveQueryParam|\[\?&\]\(\?:token\|pair\)|[?&](?:token|pair)=|\btoken\b|\bpair\b)/i;
const WORKBOX_UNSAFE_STRATEGY_RE = /\b(?:CacheFirst|StaleWhileRevalidate)\b/;
const CACHE_WRITE_RE = /\b(?:cache|c)\.put\s*\(|\b(?:cache|c)\.add(?:All)?\s*\(|caches\.open\s*\(|precacheAndRoute\s*\(/;
const PRECACHE_CALL_NAME_RE = /\b(?:(?:cache|c)\.add(?:All)?|precacheAndRoute)\s*\(/g;
const REGISTER_ROUTE_RE = /\bregisterRoute\s*\(/g;
const IF_KEYWORD_RE = /\bif\s*\(/g;

const API_BYPASS_GUARD_RE =
  /pathname\s*\.\s*(?:startsWith|includes)\(\s*['"]\/api\/?['"]\s*\)|\/api\/?['"]?[^\n]{0,40}\btest\s*\(|pathname\s*===\s*['"]\/api|isApiRoute|bypassApi/i;
const SENSITIVE_QUERY_BYPASS_RE =
  /searchParams\.has\(\s*['"](?:token|pair|auth|code|session)['"]\s*\)|hasSensitiveQueryParam|\[\?&\]\(\?:token\|pair\)|token=|pair=/i;
const STRICT_STATIC_ALLOWLIST_RE =
  /isStatic(?:Shell)?Asset|STATIC_(?:PREFIXES|EXACT|PATHS|ASSETS)|pathname\s*\.\s*endsWith\(\s*['"]\.(?:js|css|png|svg|woff2?|ico|webmanifest)['"]\s*\)/i;
const BYPASS_HELPER_CALL_RE = /\b(isBypassedRequest|shouldBypass\w*|hasSensitiveQueryParam)\s*\(/gi;

function extractCalledHelperNames(condText: string): string[] {
  const names: string[] = [];
  BYPASS_HELPER_CALL_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = BYPASS_HELPER_CALL_RE.exec(condText)) !== null) {
    if (m[1]) names.push(m[1]);
  }
  return names;
}

function collectDeclaredFunctionBodies(stripped: string, normPath: string, astAvailable: boolean): Map<string, string> {
  const map = new Map<string, string>();
  if (astAvailable) {
    const parsed = parseSourceFile(normPath, stripped);
    if (parsed) {
      const { ts, sourceFile } = parsed;
      walkAst(ts, sourceFile, (node) => {
        if (ts.isFunctionDeclaration(node) && node.name && node.body) {
          map.set(node.name.text, node.body.getText(sourceFile));
        } else if (
          ts.isVariableDeclaration(node) &&
          ts.isIdentifier(node.name) &&
          node.initializer &&
          (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))
        ) {
          map.set(node.name.text, node.initializer.body.getText(sourceFile));
        }
      });
      return map;
    }
  }
  return map;
}

const MAX_VIEWPORT_FINDINGS_PER_REPO = 5;

interface ParsedManifest {
  file: RepoFileEntry;
  normPath: string;
  data: Record<string, unknown>;
}

type ClassifiedManifest =
  | { kind: 'extension'; dir: string }
  | { kind: 'pwa'; manifest: ParsedManifest };

function getParentDir(normPath: string): string {
  const idx = normPath.lastIndexOf('/');
  return idx >= 0 ? normPath.slice(0, idx) : '';
}

function getPwaRootDir(manifestPath: string): string {
  const dir = getParentDir(manifestPath);
  if (dir === 'public' || dir === 'static') return '';
  if (dir.endsWith('/public')) return dir.slice(0, -'/public'.length);
  if (dir.endsWith('/static')) return dir.slice(0, -'/static'.length);
  return dir;
}

function deepestMatchingDirDepth(normPath: string, dirs: ReadonlySet<string>): number {
  if (dirs.size === 0) return -1;
  let dir = getParentDir(normPath);
  while (dir) {
    if (dirs.has(dir)) return dir.split('/').length;
    const idx = dir.lastIndexOf('/');
    dir = idx >= 0 ? dir.slice(0, idx) : '';
  }
  return dirs.has('') ? 0 : -1;
}

function isUnderExtensionDir(
  normPath: string,
  extensionDirs: ReadonlySet<string>,
  pwaRootDirs: ReadonlySet<string>
): boolean {
  const extDepth = deepestMatchingDirDepth(normPath, extensionDirs);
  if (extDepth < 0) return false;
  const pwaDepth = deepestMatchingDirDepth(normPath, pwaRootDirs);
  // If a nested PWA manifest lives deeper than the enclosing extension manifest (e.g. root MV3 extension + web/public/manifest.webmanifest),
  // let the closer PWA own its index.html files.
  return extDepth >= pwaDepth;
}

function classifyManifestFile(file: RepoFileEntry, normPath: string): ClassifiedManifest | null {
  const isWebmanifest = WEBMANIFEST_RE.test(normPath);
  const isManifestJson = MANIFEST_JSON_RE.test(normPath);
  if (!isWebmanifest && !isManifestJson) return null;

  const raw = file.readText();
  if (!raw.trim()) return null;

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    if (isManifestJson && /"manifest_version"\s*:\s*\d+/.test(raw)) {
      return { kind: 'extension', dir: getParentDir(normPath) };
    }
    return isWebmanifest ? { kind: 'pwa', manifest: { file, normPath, data: {} } } : null;
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return null;
  }

  const data = parsed as Record<string, unknown>;
  // Ignore browser extension manifests (Chrome/Firefox MV2/MV3) and record their root dir
  if (typeof data.manifest_version === 'number') {
    return { kind: 'extension', dir: getParentDir(normPath) };
  }

  const hasPwaSignal =
    isWebmanifest ||
    'start_url' in data ||
    'display' in data ||
    'icons' in data ||
    'short_name' in data;
  if (!hasPwaSignal) {
    return null;
  }

  return { kind: 'pwa', manifest: { file, normPath, data } };
}

function hasIconSize(icons: unknown[], requiredSize: string): boolean {
  return icons.some((entry) => {
    if (!entry || typeof entry !== 'object') return false;
    const rec = entry as Record<string, unknown>;
    if (typeof rec.src !== 'string' || !rec.src.trim()) return false;
    const sizes = typeof rec.sizes === 'string' ? rec.sizes.toLowerCase() : '';
    const tokens = sizes.split(/\s+/).filter(Boolean);
    if (tokens.includes(requiredSize)) return true;
    if (tokens.includes('any') && typeof rec.type === 'string' && rec.type.includes('svg')) {
      return true;
    }
    return false;
  });
}

interface IfBranchInfo {
  condText: string;
  line: number;
  hasNonNegatedSensitive: boolean;
  outcome: 'early-return' | 'cache-write' | 'other';
  callsBypassHelper: boolean;
  calledHelperNames: string[];
  hasApiBypassCond: boolean;
  hasQueryBypassCond: boolean;
  hasStaticAllowlistCond: boolean;
}

function unwrapParens(ts: any, node: any): any {
  let cur = node;
  while (cur && ts.isParenthesizedExpression(cur)) {
    cur = cur.expression;
  }
  return cur;
}

function hasNonNegatedSensitiveAst(ts: any, expr: any, sourceFile: any): boolean {
  const node = unwrapParens(ts, expr);
  if (!node) return false;
  if (ts.isPrefixUnaryExpression(node) && node.operator === ts.SyntaxKind.ExclamationToken) {
    return false;
  }
  if (
    ts.isBinaryExpression(node) &&
    (node.operatorToken.kind === ts.SyntaxKind.BarBarToken ||
      node.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken)
  ) {
    return (
      hasNonNegatedSensitiveAst(ts, node.left, sourceFile) ||
      hasNonNegatedSensitiveAst(ts, node.right, sourceFile)
    );
  }
  return SENSITIVE_ROUTE_OR_PARAM_RE.test(node.getText(sourceFile));
}

function hasNonNegatedSensitiveBalanced(condInner: string): boolean {
  const trimmed = condInner.trim();
  if (!SENSITIVE_ROUTE_OR_PARAM_RE.test(trimmed)) return false;
  // Split at top-level || and && to check if any sensitive clause is non-negated
  const clauses: string[] = [];
  let depth = 0;
  let quote: '\'' | '"' | '`' | null = null;
  let start = 0;
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i]!;
    const next = trimmed[i + 1];
    if (quote) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '\'' || ch === '"' || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') {
      depth++;
    } else if (ch === ')' || ch === ']' || ch === '}') {
      depth = Math.max(0, depth - 1);
    } else if (depth === 0 && ((ch === '|' && next === '|') || (ch === '&' && next === '&'))) {
      clauses.push(trimmed.slice(start, i).trim());
      start = i + 2;
      i++;
    }
  }
  clauses.push(trimmed.slice(start).trim());
  for (let clause of clauses) {
    while (clause.startsWith('(') && clause.endsWith(')')) {
      clause = clause.slice(1, -1).trim();
    }
    if (clause.startsWith('!')) continue;
    if (SENSITIVE_ROUTE_OR_PARAM_RE.test(clause)) return true;
  }
  return false;
}

function classifyAstThenBranch(ts: any, thenNode: any, sourceFile: any): 'early-return' | 'cache-write' | 'other' {
  if (!thenNode) return 'other';
  if (ts.isBlock(thenNode)) {
    for (const stmt of thenNode.statements) {
      if (CACHE_WRITE_RE.test(stmt.getText(sourceFile))) {
        return 'cache-write';
      }
      if (ts.isReturnStatement(stmt) || ts.isThrowStatement(stmt)) {
        return 'early-return';
      }
    }
    return 'other';
  }
  if (CACHE_WRITE_RE.test(thenNode.getText(sourceFile))) {
    return 'cache-write';
  }
  if (ts.isReturnStatement(thenNode) || ts.isThrowStatement(thenNode)) {
    return 'early-return';
  }
  return 'other';
}

function classifyBalancedBlockBody(bodyInner: string): 'early-return' | 'cache-write' | 'other' {
  // Split into top-level statements so `return r;` inside a nested callback never counts as early return
  let depthParen = 0;
  let depthBrace = 0;
  let depthBracket = 0;
  let quote: '\'' | '"' | '`' | null = null;
  let start = 0;

  const inspectStmt = (rawStmt: string): 'early-return' | 'cache-write' | null => {
    const stmt = rawStmt.trim();
    if (!stmt) return null;
    if (CACHE_WRITE_RE.test(stmt)) {
      return 'cache-write';
    }
    if (/^(?:return|throw)\b/.test(stmt)) {
      return 'early-return';
    }
    return null;
  };

  for (let i = 0; i < bodyInner.length; i++) {
    const ch = bodyInner[i]!;
    if (quote) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '\'' || ch === '"' || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '(') depthParen++;
    else if (ch === ')') depthParen = Math.max(0, depthParen - 1);
    else if (ch === '{') depthBrace++;
    else if (ch === '}') depthBrace = Math.max(0, depthBrace - 1);
    else if (ch === '[') depthBracket++;
    else if (ch === ']') depthBracket = Math.max(0, depthBracket - 1);
    else if (ch === ';' && depthParen === 0 && depthBrace === 0 && depthBracket === 0) {
      const verdict = inspectStmt(bodyInner.slice(start, i));
      if (verdict) return verdict;
      start = i + 1;
    }
  }
  return inspectStmt(bodyInner.slice(start)) ?? 'other';
}

function collectIfBranchesAst(stripped: string, normPath: string): IfBranchInfo[] | null {
  const parsed = parseSourceFile(normPath, stripped);
  if (!parsed) return null;
  const { ts, sourceFile } = parsed;
  const branches: IfBranchInfo[] = [];

  walkAst(ts, sourceFile, (node) => {
    if (ts.isIfStatement(node)) {
      const condText = node.expression.getText(sourceFile);
      const pos = node.getStart(sourceFile);
      const line = sourceFile.getLineAndCharacterOfPosition(pos).line + 1;
      const calledHelperNames = extractCalledHelperNames(condText);
      branches.push({
        condText,
        line,
        hasNonNegatedSensitive: hasNonNegatedSensitiveAst(ts, node.expression, sourceFile),
        outcome: classifyAstThenBranch(ts, node.thenStatement, sourceFile),
        callsBypassHelper: calledHelperNames.length > 0,
        calledHelperNames,
        hasApiBypassCond: API_BYPASS_GUARD_RE.test(condText),
        hasQueryBypassCond: SENSITIVE_QUERY_BYPASS_RE.test(condText),
        hasStaticAllowlistCond: STRICT_STATIC_ALLOWLIST_RE.test(condText)
      });
    }
  });
  return branches;
}

function collectIfBranchesBalanced(stripped: string, raw: string): IfBranchInfo[] {
  const branches: IfBranchInfo[] = [];
  IF_KEYWORD_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = IF_KEYWORD_RE.exec(stripped)) !== null) {
    const openParenIdx = stripped.indexOf('(', m.index);
    if (openParenIdx < 0) continue;
    const condWin = extractDelimitedWindow(stripped, openParenIdx, '(', ')', 4000);
    if (!condWin.endsWith(')')) continue;
    const condText = condWin.slice(1, -1);
    const afterParenIdx = openParenIdx + condWin.length;

    let cursor = afterParenIdx;
    while (cursor < stripped.length && /\s/.test(stripped[cursor]!)) cursor++;

    let outcome: 'early-return' | 'cache-write' | 'other' = 'other';
    if (stripped[cursor] === '{') {
      const blockWin = extractDelimitedWindow(stripped, cursor, '{', '}', 6000);
      if (blockWin.endsWith('}')) {
        outcome = classifyBalancedBlockBody(blockWin.slice(1, -1));
      } else if (CACHE_WRITE_RE.test(blockWin)) {
        outcome = 'cache-write';
      }
    } else {
      // Single-statement braceless `if (...) stmt;`
      let end = cursor;
      let pDepth = 0;
      let bDepth = 0;
      let quote: '\'' | '"' | '`' | null = null;
      while (end < stripped.length && end < cursor + 1000) {
        const ch = stripped[end]!;
        if (quote) {
          if (ch === '\\') {
            end += 2;
            continue;
          }
          if (ch === quote) quote = null;
          end++;
          continue;
        }
        if (ch === '\'' || ch === '"' || ch === '`') {
          quote = ch;
          end++;
          continue;
        }
        if (ch === '(') pDepth++;
        else if (ch === ')') pDepth = Math.max(0, pDepth - 1);
        else if (ch === '{') bDepth++;
        else if (ch === '}') bDepth = Math.max(0, bDepth - 1);
        else if ((ch === ';' || ch === '\n') && pDepth === 0 && bDepth === 0) {
          break;
        }
        end++;
      }
      outcome = classifyBalancedBlockBody(stripped.slice(cursor, end));
    }

    const calledHelperNames = extractCalledHelperNames(condText);
    branches.push({
      condText,
      line: findLineNumber(raw, m.index),
      hasNonNegatedSensitive: hasNonNegatedSensitiveBalanced(condText),
      outcome,
      callsBypassHelper: calledHelperNames.length > 0,
      calledHelperNames,
      hasApiBypassCond: API_BYPASS_GUARD_RE.test(condText),
      hasQueryBypassCond: SENSITIVE_QUERY_BYPASS_RE.test(condText),
      hasStaticAllowlistCond: STRICT_STATIC_ALLOWLIST_RE.test(condText)
    });
  }
  return branches;
}

function collectPrecacheCalls(stripped: string, raw: string, normPath: string): Array<{ argsText: string; line: number }> {
  if (isTypeScriptAstAvailable()) {
    const astCalls = findCallExpressions(stripped, ['precacheAndRoute', 'add', 'addAll'], normPath);
    return astCalls
      .filter(
        (c) =>
          c.callee === 'precacheAndRoute' ||
          /(?:^|\.)(?:cache|c)\.add(?:All)?$/.test(c.callee)
      )
      .map((c) => ({ argsText: c.argsText.join(', '), line: c.line }));
  }
  const calls: Array<{ argsText: string; line: number }> = [];
  PRECACHE_CALL_NAME_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = PRECACHE_CALL_NAME_RE.exec(stripped)) !== null) {
    const openIdx = stripped.indexOf('(', m.index);
    if (openIdx < 0) continue;
    const win = extractDelimitedWindow(stripped, openIdx, '(', ')', 2000);
    calls.push({ argsText: win.slice(1, win.endsWith(')') ? -1 : undefined), line: findLineNumber(raw, m.index) });
  }
  return calls;
}

function collectRegisterRouteCalls(
  stripped: string,
  raw: string,
  normPath: string
): Array<{ matcher: string; handler: string; line: number }> {
  if (isTypeScriptAstAvailable()) {
    const astCalls = findCallExpressions(stripped, ['registerRoute'], normPath);
    return astCalls
      .filter((c) => c.argsText.length >= 2)
      .map((c) => ({ matcher: c.argsText[0] ?? '', handler: c.argsText[1] ?? '', line: c.line }));
  }
  const calls: Array<{ matcher: string; handler: string; line: number }> = [];
  REGISTER_ROUTE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = REGISTER_ROUTE_RE.exec(stripped)) !== null) {
    const openIdx = stripped.indexOf('(', m.index);
    if (openIdx < 0) continue;
    const win = extractDelimitedWindow(stripped, openIdx, '(', ')', 2500);
    const args = splitTopLevelArgs(win);
    if (args.length >= 2) {
      calls.push({ matcher: args[0] ?? '', handler: args[1] ?? '', line: findLineNumber(raw, m.index) });
    }
  }
  return calls;
}

function checkServiceWorker(
  file: RepoFileEntry,
  normPath: string,
  findings: AuditFinding[]
): { checks: number; astUnavailableSkip: boolean } {
  const raw = file.readText();
  if (!raw.trim()) return { checks: 0, astUnavailableSkip: false };

  const stripped = getStrippedCode(file);
  const astAvailable = isTypeScriptAstAvailable();
  let checks = 1;

  // 1. Flag explicit precaching of sensitive API/token/auth routes
  for (const call of collectPrecacheCalls(stripped, raw, normPath)) {
    if (SENSITIVE_ROUTE_LITERAL_RE.test(call.argsText)) {
      findings.push({
        id: `sw-precache-sensitive-${normPath}-${call.line}`,
        auditorId: AUDITOR_ID,
        bugClass: BUG_SW_SENSITIVE,
        severity: 'P0',
        title: `Service Worker precaches sensitive API/auth route in ${normPath}`,
        detail:
          'Precaching /api/, /auth/, or tokenized URLs stores private or session-scoped responses in shared browser Cache Storage.',
        evidence: `Precache call includes sensitive route/query pattern at line ${call.line}`,
        filePath: normPath,
        line: call.line,
        recommendation:
          'Remove /api/, /auth/, and token/pair URLs from Service Worker precache lists; only precache static public shell assets.'
      });
      return { checks, astUnavailableSkip: false };
    }
  }

  // 2. Flag Workbox registerRoute(...) matching /api/, /auth/, or token/pair with CacheFirst/StaleWhileRevalidate
  for (const route of collectRegisterRouteCalls(stripped, raw, normPath)) {
    checks++;
    if (SENSITIVE_ROUTE_OR_PARAM_RE.test(route.matcher) && WORKBOX_UNSAFE_STRATEGY_RE.test(route.handler)) {
      findings.push({
        id: `sw-workbox-sensitive-${normPath}-${route.line}`,
        auditorId: AUDITOR_ID,
        bugClass: BUG_SW_SENSITIVE,
        severity: 'P0',
        title: `Workbox registerRoute caches sensitive API or token request in ${normPath}`,
        detail:
          'A Workbox registerRoute() call matching /api/, /auth/, or token/pair parameters uses CacheFirst or StaleWhileRevalidate, risking cross-session data leakage.',
        evidence: `registerRoute matcher matches sensitive route with caching strategy at line ${route.line}`,
        filePath: normPath,
        line: route.line,
        recommendation:
          'Use NetworkOnly for /api/, /auth/, and tokenized URLs, or restrict CacheFirst/StaleWhileRevalidate strictly to static public shell assets.'
      });
      return { checks, astUnavailableSkip: false };
    }
  }

  // 3. Flag `if (<sensitive route>) { ... caches.open / cache.put / cache.add ... }` blocks that cache instead of returning early
  const fileBranches = astAvailable
    ? collectIfBranchesAst(stripped, normPath) ?? collectIfBranchesBalanced(stripped, raw)
    : collectIfBranchesBalanced(stripped, raw);

  for (const branch of fileBranches) {
    if (branch.hasNonNegatedSensitive && branch.outcome === 'cache-write') {
      findings.push({
        id: `sw-caches-sensitive-branch-${normPath}-${branch.line}`,
        auditorId: AUDITOR_ID,
        bugClass: BUG_SW_SENSITIVE,
        severity: 'P0',
        title: `Service Worker caches sensitive API or token request in ${normPath}`,
        detail:
          'A conditional branch matching /api/, /auth/, or token/pair parameters writes responses into Cache Storage instead of returning early to bypass caching.',
        evidence: `Sensitive route branch writes to Cache Storage at line ${branch.line}`,
        filePath: normPath,
        line: branch.line,
        recommendation:
          'Return early (bypass caching) for /api/*, /auth/*, and URLs containing token=/pair= query parameters or Authorization headers.'
      });
      return { checks, astUnavailableSkip: false };
    }
  }

  // 4. Inspect fetch event listeners using AST helper (with balanced fallback)
  const fetchListeners = astAvailable ? findEventListeners(stripped, ['fetch'], normPath) : [];
  const candidateHandlers =
    fetchListeners.length > 0
      ? fetchListeners.map((l) => ({ text: l.handlerText, line: l.line }))
      : /addEventListener\s*\(\s*['"]fetch['"]/.test(stripped)
        ? [{ text: stripped, line: findLineNumber(raw, stripped.search(/addEventListener\s*\(\s*['"]fetch['"]/)) }]
        : [];

  if (candidateHandlers.length === 0) {
    return { checks, astUnavailableSkip: false };
  }

  // Only count bypass guards whose matching `if` branch actually returns early BEFORE any cache write
  const fileHasApiEarlyReturn = fileBranches.some((b) => b.hasApiBypassCond && b.outcome === 'early-return');
  const fileHasQueryEarlyReturn = fileBranches.some((b) => b.hasQueryBypassCond && b.outcome === 'early-return');
  const fileHasStaticAllowlist = STRICT_STATIC_ALLOWLIST_RE.test(stripped);
  const declaredFunctions = collectDeclaredFunctionBodies(stripped, normPath, astAvailable);

  let foundAnyUnverifiedWrite = false;
  for (const handler of candidateHandlers) {
    if (!CACHE_WRITE_RE.test(handler.text)) continue;
    checks++;
    foundAnyUnverifiedWrite = true;

    const handlerBranches = astAvailable
      ? collectIfBranchesAst(handler.text, normPath) ?? collectIfBranchesBalanced(handler.text, handler.text)
      : collectIfBranchesBalanced(handler.text, handler.text);

    // Only credit bypass helpers whose own function body genuinely checks /api/ or sensitive query params
    // (never credit an unrelated uncalled helper elsewhere in the file).
    const calledEarlyReturnHelpers = new Set<string>();
    for (const b of handlerBranches) {
      if (b.outcome === 'early-return') {
        for (const name of b.calledHelperNames) {
          calledEarlyReturnHelpers.add(name);
        }
      }
    }
    const calledHelperMatches = (re: RegExp): boolean => {
      for (const name of calledEarlyReturnHelpers) {
        const body = declaredFunctions.get(name);
        if (body && re.test(body)) return true;
      }
      return false;
    };

    const handlerHasApiGuard =
      handlerBranches.some((b) => b.hasApiBypassCond && b.outcome === 'early-return') ||
      calledHelperMatches(API_BYPASS_GUARD_RE);
    const handlerHasTokenGuard =
      handlerBranches.some((b) => b.hasQueryBypassCond && b.outcome === 'early-return') ||
      calledHelperMatches(SENSITIVE_QUERY_BYPASS_RE);
    const handlerUsesStaticAllowlist =
      handlerBranches.some((b) => b.hasStaticAllowlistCond && b.outcome === 'early-return') ||
      (/\bisStatic(?:Shell)?Asset\s*\(/i.test(handler.text) && fileHasStaticAllowlist);

    const hasSafeBoundary =
      (handlerHasApiGuard && handlerHasTokenGuard) ||
      (handlerUsesStaticAllowlist && handlerHasApiGuard) ||
      (handlerUsesStaticAllowlist && fileHasApiEarlyReturn && fileHasQueryEarlyReturn);

    if (!hasSafeBoundary) {
      const missing: string[] = [];
      if (!handlerHasApiGuard) missing.push('/api/* early-return bypass guard');
      if (!handlerHasTokenGuard && !handlerUsesStaticAllowlist) {
        missing.push('?token=/?pair= query early-return bypass or static-asset allowlist');
      }
      findings.push({
        id: `sw-fetch-missing-bypass-${normPath}-${handler.line}`,
        auditorId: AUDITOR_ID,
        bugClass: BUG_SW_SENSITIVE,
        severity: 'P0',
        title: `Service Worker fetch handler caches requests without sensitive-route bypass in ${normPath}`,
        detail:
          `Dynamic fetch caching executes without verifying sensitive route boundaries (missing: ${missing.join(', ') || 'sensitive-route bypass'}). Authenticated API responses or tokenized URLs can leak across sessions.`,
        evidence: `fetch listener writes to Cache Storage at line ${handler.line} without complete bypass guards`,
        filePath: normPath,
        line: handler.line,
        recommendation:
          'Bypass non-GET requests, cross-origin requests, /api/* paths, and any URL containing token=/pair= query params before calling caches.open()/cache.put(), and restrict caching to explicit static shell prefixes.'
      });
    }
  }

  // If TypeScript AST is unavailable and a fetch handler writes to Cache Storage with no findings,
  // avoid emitting a false-green PASS when we couldn't parse via full AST.
  const astUnavailableSkip =
    !astAvailable &&
    foundAnyUnverifiedWrite &&
    !findings.some((f) => f.filePath === normPath && f.bugClass === BUG_SW_SENSITIVE);

  return { checks, astUnavailableSkip };
}

function checkManifest(manifest: ParsedManifest, findings: AuditFinding[]): number {
  const { data, normPath } = manifest;
  const missing: string[] = [];

  const hasName =
    (typeof data.name === 'string' && data.name.trim().length > 0) ||
    (typeof data.short_name === 'string' && data.short_name.trim().length > 0);
  if (!hasName) missing.push('name/short_name');

  if (typeof data.start_url !== 'string' || !data.start_url.trim()) {
    missing.push('start_url');
  }

  const validDisplays = new Set(['standalone', 'fullscreen', 'minimal-ui', 'browser']);
  if (typeof data.display !== 'string' || !validDisplays.has(data.display.trim().toLowerCase())) {
    missing.push('display');
  }

  const icons = Array.isArray(data.icons) ? data.icons : [];
  if (icons.length === 0) {
    missing.push('icons');
  } else {
    if (!hasIconSize(icons, '192x192')) missing.push('192x192 icon');
    if (!hasIconSize(icons, '512x512')) missing.push('512x512 icon');
  }

  if (missing.length > 0) {
    findings.push({
      id: `pwa-manifest-incomplete-${normPath}`,
      auditorId: AUDITOR_ID,
      bugClass: BUG_MANIFEST,
      severity: 'P2',
      title: `Incomplete PWA manifest or icons in ${normPath}`,
      detail: `Web App Manifest is missing required installability fields: ${missing.join(', ')}.`,
      evidence: `Missing: ${missing.join(', ')} in ${normPath}`,
      filePath: normPath,
      line: 1,
      recommendation:
        'Provide name/short_name, start_url, display ("standalone"), and icons covering both 192x192 and 512x512 PNG sizes (plus optional maskable icon).'
    });
  }

  return 1;
}

function checkViewportMeta(htmlFile: RepoFileEntry, normPath: string, findings: AuditFinding[]): number {
  const html = htmlFile.readText();
  if (!html.trim()) return 0;

  const viewportTag = html.match(/<meta\b[^>]*\bname\s*=\s*['"]viewport['"][^>]*>/i)?.[0];
  if (!viewportTag || !/width\s*=\s*device-width/i.test(viewportTag)) {
    findings.push({
      id: `pwa-missing-viewport-${normPath}`,
      auditorId: AUDITOR_ID,
      bugClass: BUG_VIEWPORT,
      severity: 'P2',
      title: `Missing mobile viewport meta tag in ${normPath}`,
      detail:
        'PWA entry HTML lacks a <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover" /> declaration, causing mobile scaling and safe-area layout defects.',
      evidence: viewportTag ? `Incomplete viewport tag: ${viewportTag}` : 'No <meta name="viewport"> tag found',
      filePath: normPath,
      line: 1,
      recommendation:
        'Add <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover" /> inside <head>.'
    });
  }

  return 1;
}

function checkManifestCredentialsInHtml(
  htmlFile: RepoFileEntry,
  normPath: string,
  findings: AuditFinding[]
): number {
  const html = htmlFile.readText();
  if (!html.trim()) return 0;
  const cleanedHtml = stripHtmlCommentsPreserveLines(html);

  LINK_MANIFEST_TAG_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  let checks = 0;
  while ((match = LINK_MANIFEST_TAG_RE.exec(cleanedHtml)) !== null) {
    checks++;
    const tag = match[0];
    if (!CROSSORIGIN_USE_CREDENTIALS_RE.test(tag)) {
      const line = findLineNumber(cleanedHtml, match.index);
      findings.push({
        id: `pwa-manifest-missing-credentials-${normPath}-${line}`,
        auditorId: AUDITOR_ID,
        bugClass: BUG_MANIFEST_CREDENTIALS,
        severity: 'P1',
        title: `Authenticated PWA manifest link missing crossorigin="use-credentials" in ${normPath}`,
        detail:
          'Browsers omit cookies on <link rel="manifest"> fetches by default. Behind cookie/session or Zero-Trust authentication (e.g., Cloudflare Access), omitting crossorigin="use-credentials" causes the manifest request to hit a 302 login redirect and breaks mobile PWA installability.',
        evidence: tag.trim().slice(0, 160),
        filePath: normPath,
        line,
        recommendation:
          'Add crossorigin="use-credentials" to <link rel="manifest" href="/manifest.webmanifest" crossorigin="use-credentials" />.'
      });
    }
  }
  return checks;
}

function checkManifestCredentialsInSw(
  swFile: RepoFileEntry,
  normPath: string,
  findings: AuditFinding[]
): number {
  const raw = swFile.readText();
  if (!raw.trim()) return 0;
  const stripped = getStrippedCode(swFile);
  let checks = 0;

  // Pattern A: direct fetch('/manifest.webmanifest', ...) without credentials
  SW_MANIFEST_FETCH_CALL_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = SW_MANIFEST_FETCH_CALL_RE.exec(stripped)) !== null) {
    checks++;
    const openIdx = stripped.indexOf('(', m.index);
    const callWin = openIdx >= 0 ? extractDelimitedWindow(stripped, openIdx, '(', ')', 400) : m[0];
    if (!FETCH_CREDENTIALS_OPT_RE.test(callWin)) {
      const line = findLineNumber(stripped, m.index);
      findings.push({
        id: `pwa-sw-manifest-missing-credentials-${normPath}-${line}`,
        auditorId: AUDITOR_ID,
        bugClass: BUG_MANIFEST_CREDENTIALS,
        severity: 'P1',
        title: `Service Worker fetches manifest without credentials in ${normPath}`,
        detail:
          'Fetching /manifest.webmanifest inside a Service Worker without credentials: "same-origin" can omit session/Zero-Trust cookies and cache or receive a login redirect instead of JSON.',
        evidence: callWin.replace(/\s+/g, ' ').trim().slice(0, 160),
        filePath: normPath,
        line,
        recommendation:
          'Pass { credentials: "same-origin" } when fetching /manifest.webmanifest inside the Service Worker.'
      });
      return checks;
    }
  }

  // Pattern B: conditional `if (...)` branch specifically matching manifest.webmanifest whose THEN body calls fetch(...)
  // Early-return bypass branches like `if (url.pathname === '/manifest.webmanifest') return;` are intentionally clean.
  IF_KEYWORD_RE.lastIndex = 0;
  while ((m = IF_KEYWORD_RE.exec(stripped)) !== null) {
    const openParenIdx = stripped.indexOf('(', m.index);
    if (openParenIdx < 0) continue;
    const condWin = extractDelimitedWindow(stripped, openParenIdx, '(', ')', 2000);
    if (!condWin.endsWith(')')) continue;
    const condText = condWin.slice(1, -1);
    if (!MANIFEST_PATH_LITERAL_RE.test(condText)) continue;

    let cursor = openParenIdx + condWin.length;
    while (cursor < stripped.length && /\s/.test(stripped[cursor]!)) cursor++;

    let thenBody = '';
    const thenStart = cursor;
    if (stripped[cursor] === '{') {
      const blockWin = extractDelimitedWindow(stripped, cursor, '{', '}', 4000);
      thenBody = blockWin.endsWith('}') ? blockWin.slice(1, -1) : blockWin;
    } else {
      let end = cursor;
      let pDepth = 0;
      let bDepth = 0;
      let quote: '\'' | '"' | '`' | null = null;
      while (end < stripped.length && end < cursor + 1000) {
        const ch = stripped[end]!;
        if (quote) {
          if (ch === '\\') {
            end += 2;
            continue;
          }
          if (ch === quote) quote = null;
          end++;
          continue;
        }
        if (ch === '\'' || ch === '"' || ch === '`') {
          quote = ch;
          end++;
          continue;
        }
        if (ch === '(') pDepth++;
        else if (ch === ')') pDepth = Math.max(0, pDepth - 1);
        else if (ch === '{') bDepth++;
        else if (ch === '}') bDepth = Math.max(0, bDepth - 1);
        else if ((ch === ';' || ch === '\n') && pDepth === 0 && bDepth === 0) {
          break;
        }
        end++;
      }
      thenBody = stripped.slice(cursor, end);
    }

    FETCH_CALL_RE.lastIndex = 0;
    const fetchMatch = FETCH_CALL_RE.exec(thenBody);
    if (!fetchMatch) continue;

    checks++;
    const fetchAbsIdx = thenStart + (stripped[thenStart] === '{' ? 1 : 0) + fetchMatch.index;
    const openIdx = stripped.indexOf('(', fetchAbsIdx);
    const callWin = openIdx >= 0 ? extractDelimitedWindow(stripped, openIdx, '(', ')', 400) : fetchMatch[0];
    if (!FETCH_CREDENTIALS_OPT_RE.test(callWin)) {
      const line = findLineNumber(stripped, fetchAbsIdx);
      findings.push({
        id: `pwa-sw-manifest-branch-missing-credentials-${normPath}-${line}`,
        auditorId: AUDITOR_ID,
        bugClass: BUG_MANIFEST_CREDENTIALS,
        severity: 'P1',
        title: `Service Worker manifest branch fetches without credentials in ${normPath}`,
        detail:
          'A Service Worker branch handling /manifest.webmanifest calls fetch() without credentials: "same-origin", risking unauthenticated 302 login redirects behind cookie/Zero-Trust auth.',
        evidence: callWin.replace(/\s+/g, ' ').trim().slice(0, 160),
        filePath: normPath,
        line,
        recommendation:
          'Use fetch(request.url, { credentials: "same-origin" }) when handling /manifest.webmanifest in the Service Worker.'
      });
      return checks;
    }
  }

  return checks;
}

export const auditor: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'WeldPWA — Service Worker & PWA Manifest Auditor',
  description:
    'Audits Service Workers for sensitive /api/ or token/pair caching, Web App Manifests for installability, authenticated credentials, and icon coverage, and PWA entry HTML for mobile viewport meta tags.',
  bugClasses: [BUG_SW_SENSITIVE, BUG_MANIFEST, BUG_VIEWPORT, BUG_MANIFEST_CREDENTIALS],
  run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    const swFiles: Array<{ file: RepoFileEntry; normPath: string }> = [];
    const manifests: ParsedManifest[] = [];
    const extensionDirs = new Set<string>();
    const indexHtmlFiles: Array<{ file: RepoFileEntry; normPath: string }> = [];
    const manifestLinkedHtmlFiles: Array<{ file: RepoFileEntry; normPath: string }> = [];
    let repoUsesCookieOrZeroTrustAuth = false;

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(normPath)) continue;

      if (SW_FILE_RE.test(normPath)) {
        swFiles.push({ file, normPath });
        continue;
      }

      const classifiedManifest = classifyManifestFile(file, normPath);
      if (classifiedManifest) {
        if (classifiedManifest.kind === 'extension') {
          extensionDirs.add(classifiedManifest.dir);
        } else {
          manifests.push(classifiedManifest.manifest);
        }
        continue;
      }

      if (HTML_FILE_RE.test(normPath)) {
        if (INDEX_HTML_RE.test(normPath)) {
          indexHtmlFiles.push({ file, normPath });
        }
        const htmlText = stripHtmlCommentsPreserveLines(file.readText());
        LINK_MANIFEST_TAG_RE.lastIndex = 0;
        if (LINK_MANIFEST_TAG_RE.test(htmlText)) {
          manifestLinkedHtmlFiles.push({ file, normPath });
        }
        continue;
      }

      if (!repoUsesCookieOrZeroTrustAuth && AUTH_SIGNAL_FILE_RE.test(normPath)) {
        if (AUTH_SIGNAL_SKIP_DIR_RE.test(normPath)) continue;
        if (/\.(?:jsonc?|toml)$/i.test(normPath) && !AUTH_CONFIG_JSON_TOML_RE.test(normPath)) continue;
        const text = file.readText();
        if (text) {
          const codeForAuthCheck = JS_LIKE_EXT_RE.test(normPath)
            ? getStrippedCode(file)
            : text;
          if (REPO_COOKIE_OR_ZT_AUTH_RE.test(codeForAuthCheck)) {
            repoUsesCookieOrZeroTrustAuth = true;
          }
        }
      }
    }

    if (swFiles.length === 0 && manifests.length === 0 && manifestLinkedHtmlFiles.length === 0) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'No Service Worker (sw.js / service-worker.*) or Web App Manifest detected in repository.',
        findings: []
      };
    }

    let astUnavailableSkip = false;
    for (const sw of swFiles) {
      const res = checkServiceWorker(sw.file, sw.normPath, findings);
      checksEvaluated += res.checks;
      if (res.astUnavailableSkip) {
        astUnavailableSkip = true;
      }
      if (repoUsesCookieOrZeroTrustAuth) {
        checksEvaluated += checkManifestCredentialsInSw(sw.file, sw.normPath, findings);
      }
    }

    for (const manifest of manifests) {
      checksEvaluated += checkManifest(manifest, findings);
    }

    const pwaRootDirs = new Set<string>(manifests.map((m) => getPwaRootDir(m.normPath)));
    const sortedIndexHtmlFiles = [...indexHtmlFiles].sort((a, b) => a.normPath.localeCompare(b.normPath));
    const viewportFindings: AuditFinding[] = [];
    for (const html of sortedIndexHtmlFiles) {
      if (isUnderExtensionDir(html.normPath, extensionDirs, pwaRootDirs)) {
        continue;
      }
      checksEvaluated += checkViewportMeta(html.file, html.normPath, viewportFindings);
    }
    if (viewportFindings.length > MAX_VIEWPORT_FINDINGS_PER_REPO) {
      const omitted = viewportFindings.length - MAX_VIEWPORT_FINDINGS_PER_REPO;
      const capped = viewportFindings.slice(0, MAX_VIEWPORT_FINDINGS_PER_REPO);
      const last = capped[capped.length - 1]!;
      last.evidence = `${last.evidence} (+${omitted} more index.html file${omitted === 1 ? '' : 's'} omitted)`;
      findings.push(...capped);
    } else {
      findings.push(...viewportFindings);
    }

    if (repoUsesCookieOrZeroTrustAuth) {
      for (const html of manifestLinkedHtmlFiles) {
        checksEvaluated += checkManifestCredentialsInHtml(html.file, html.normPath, findings);
      }
    }

    if (checksEvaluated === 0) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'PWA artifacts were empty or unreadable.',
        findings: []
      };
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    if (!hasFail && astUnavailableSkip) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated,
        skipReason:
          'TypeScript AST unavailable; unable to fully verify Service Worker fetch handler safety without risk of false-negative PASS.',
        findings
      };
    }

    return {
      status: hasFail ? 'FAIL' : 'PASS',
      checksEvaluated,
      findings
    };
  }
};
