import {
  findCallExpressions,
  isTypeScriptAstAvailable,
  parseSourceFile,
  walkAst
} from '../../analysis/astHelper.js';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import { crlfHashDriftChecks } from './checks/crlfHashDriftChecks.js';
import { findLineNumber, getStrippedCode } from './lexingHelpers.js';
import { mergeRepoAuditorOutputs } from './mergedAuditorHelper.js';
import { getProductionFiles, isEphemeralVerificationScriptPath } from '../../runner/posixPathUtils.js';

const AUDITOR_ID = 'edge-cache-and-resilience';
const BUG_CACHE_AUTH_LEAK = 'edge-cache-auth-leak';
const BUG_FETCH_TIMEOUT = 'outbound-fetch-missing-timeout';
const BUG_CSV_INJECTION = 'csv-formula-injection';
const BUG_BINARY_DOWNLOAD = 'unvalidated-200-binary-download';
const BUG_LAZY_RETRY = 'lazy-chunk-missing-transient-retry';
const BUG_API_ERROR_NO_STORE = 'api-error-missing-no-store-header';
const BUG_COLLAPSED_DOWNLOAD_ERROR = 'collapsed-download-error-feedback';
const BUG_FETCH_JSON_UNCHECKED = 'fetch-json-unchecked-response';

const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|\.git|dist|out|coverage|fixtures|\.next|playwright-report|test-results|__tests__|packages\/core\/src\/auditors)\/|\.(?:test|spec)\.[a-z]+$|\.auditor\.[a-z]+$|\.d\.ts$/i;
const SOURCE_FILE_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs|mts)$/i;

const CACHE_PUBLIC_RE =
  /['"`]cache-control['"`]\s*[,:]\s*['"`]([^'"`]*\b(?:public|s-maxage\s*=\s*[1-9]\d*)[^'"`]*)['"`]/gi;
const AUTH_AWARE_RE =
  /headers(?:\.get\(\s*['"](?:authorization|cookie)['"]\s*\)|\.(?:authorization|cookie)\b|\[['"](?:authorization|cookie)['"]\])|\bgetSession\s*\(|\bverifyToken\s*\(|\brequireAuth\s*\(|\bcurrentUser\b|\breq\.user\b|\bctx\.user\b|\blocals\.user\b|\bsession\.user\b/i;

const HTTP_METHOD_HANDLER_RE = /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|onRequest\w*)$/;
const ROUTE_REG_METHOD_RE = /^(?:get|post|put|patch|delete|all|use|route|handle)$/i;

function isRouteHandlerNode(ts: any, node: any): boolean {
  if (ts.isFunctionDeclaration(node) && node.name && HTTP_METHOD_HANDLER_RE.test(node.name.text)) {
    return true;
  }
  const parent = node.parent;
  if (
    parent &&
    ts.isVariableDeclaration(parent) &&
    ts.isIdentifier(parent.name) &&
    HTTP_METHOD_HANDLER_RE.test(parent.name.text)
  ) {
    return true;
  }
  if (
    parent &&
    ts.isCallExpression(parent) &&
    ts.isPropertyAccessExpression(parent.expression) &&
    ROUTE_REG_METHOD_RE.test(parent.expression.name.text)
  ) {
    return true;
  }
  return false;
}

function extractEnclosingHandlerSnippet(
  stripped: string,
  normPath: string,
  matchIndex: number
): string {
  const parsed = parseSourceFile(normPath, stripped);
  if (!parsed) return stripped;
  const { ts, sourceFile } = parsed;
  const enclosing: Array<{ node: any; span: number; isHandler: boolean }> = [];

  walkAst(ts, sourceFile, (node) => {
    if (
      ts.isFunctionDeclaration(node) ||
      ts.isFunctionExpression(node) ||
      ts.isArrowFunction(node) ||
      ts.isMethodDeclaration(node)
    ) {
      const start = node.getStart(sourceFile);
      const end = node.getEnd();
      if (matchIndex >= start && matchIndex <= end) {
        enclosing.push({
          node,
          span: end - start,
          isHandler: isRouteHandlerNode(ts, node)
        });
      }
    }
  });
  if (enclosing.length === 0) return stripped;

  const handlers = enclosing.filter((entry) => entry.isHandler);
  if (handlers.length > 0) {
    handlers.sort((a, b) => a.span - b.span);
    return handlers[0]!.node.getText(sourceFile);
  }
  enclosing.sort((a, b) => b.span - a.span);
  return enclosing[0]!.node.getText(sourceFile);
}

const SERVER_EDGE_PATH_RE =
  /(?:^|\/)(?:functions|api|server|routes?|controllers?|middleware|services?|workers?|edge)\//i;
const SERVER_EDGE_SKIP_RE =
  /(?:^|\/)(?:apps\/dashboard|packages\/core\/src\/report|packages\/core\/src\/calibration|packages\/core\/src\/cli\.ts)/i;
const SERVER_EDGE_EXPORT_RE =
  /export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|DELETE|PATCH|onRequest\w*)\b|\bfetch\s*\(\s*request\s*,\s*env\b/;

const CSV_EXPORT_SIGNAL_RE =
  /text\/csv|content-disposition[^;\n]{0,120}\.csv|\bfunction\s+(?:to|build|export|format|generate|serialize|render)\w*Csv\b|\bconst\s+(?:to|build|export|format|generate|serialize|render)\w*Csv\b/i;
const CSV_JOIN_RE = /\.join\s*\(\s*['"](?:,|","|\s*,\s*)['"]\s*\)|rows\.push\s*\(\s*`[^`]*,/i;
const CSV_FORMULA_NEUTRALIZE_RE =
  /\/\^?\[[^\]]*=[^\]]*\+[^\]]*-[^\]]*@|sanitizeCsv|escapeCsvCell|neutralize(?:Csv)?Formula|csvFormula|FORMULA_PREFIX/i;
const BINARY_BLOB_CALL_RE = /\.(?:blob|arrayBuffer)\s*\(\s*\)/;
const BINARY_DOWNLOAD_SIGNAL_RE =
  /\.pdf\b|\.zip\b|\.docx\b|\.xlsx\b|createObjectURL|\.download\b|application\/pdf|application\/zip/i;
const CONTENT_TYPE_CHECK_RE =
  /content-type/i;
const BINARY_MIME_CHECK_RE =
  /application\/pdf|application\/zip|application\/octet-stream|text\/html/i;
const MAGIC_BYTES_CHECK_RE =
  /%PDF|0x25|magicByte|hasPdfMagic|Uint8Array|slice\s*\(\s*0\s*,\s*[45]\s*\)|subarray\s*\(\s*0\s*,\s*[45]\s*\)/i;
const REACT_LAZY_RE = /\b(?:React\.)?lazy\s*\(\s*\(\s*\)\s*=>\s*import\s*\(/;
const LAZY_RETRY_GUARD_RE =
  /\b(?:lazyWithRetry|retryLazy|importWithRetry|retryDynamicImport|withRetry|attempt|retries|maxRetries|retryCount)\b/;
const INVALID_SIGNAL_RE = /\bsignal\s*:\s*(?:undefined|null|void\s+0)\b/;

// Wave F0 additions in ArcBuffer:
const NO_STORE_SET_RE = /['"`]cache-control['"`]\s*[,:]\s*['"`][^'"`]*no-store[^'"`]*['"`]/i;
const GLOBAL_NO_STORE_MW_RE =
  /(?:app|router)\.use\s*\(\s*(?:['"`][^'"`]*['"`]\s*,\s*)?(?:async\s*)?\(\s*_?req[^)]*res[^)]*next[^)]*\)\s*(?:=>|\{)[\s\S]{0,260}no-store[\s\S]{0,160}next\s*\(\s*\)/i;
const SHARED_NO_STORE_HELPER_RE = /\b(?:setNoStore|sendNoStoreJson|jsonError|cloudJson|errorResponse)\s*\(/;
const API_ERROR_STATUS_BRANCH_RE =
  /(?:res\.status\s*\(\s*(4\d\d|5\d\d)\s*\)|new\s+Response\s*\([\s\S]{0,160}\bstatus\s*:\s*(4\d\d|5\d\d)\b|\(\s*(?:err|error)\s*(?::[^,)]+)?,\s*(?:_?req|request)\s*(?::[^,)]+)?,\s*(?:res|response)\s*(?::[^,)]+)?,\s*(?:_?next)\s*(?::[^,)]+)?\s*\)\s*(?:=>|\{))/g;

const DOWNLOAD_UI_SIGNAL_RE =
  /\b(?:downloadPdf|downloadFile|exportPdf|downloadWorksheet|downloadReport|createObjectURL)\b|\.blob\s*\(\s*\)/;
const CATCH_BLOCK_RE = /\bcatch\s*(?:\(\s*([A-Za-z_$][\w$]*)?\s*\))?\s*\{/g;
const DOWNLOAD_FEEDBACK_SET_RE =
  /\b(?:setError|setNotice|setStatus|setMessage|setDownloadError|toast\.(?:error|warn)|showToast|alert)\s*\(/;
const SPECIFIC_DOWNLOAD_ERR_BRANCH_RE =
  /\b(?:429|RATE_LIMITED|RATE_LIMIT|TIMEOUT|ETIMEDOUT|AbortError|403|formatDownloadError|getDownloadErrorMessage|err\.status|error\.status|err\.code|error\.code|statusCode)\b/i;

function isFetchCallNode(ts: any, node: any): boolean {
  const unwrapped = unwrapTsExpr(ts, node);
  if (!unwrapped || !ts.isCallExpression(unwrapped)) return false;
  const callee = unwrapped.expression;
  if (ts.isIdentifier(callee) && callee.text === 'fetch') return true;
  if (
    ts.isPropertyAccessExpression(callee) &&
    callee.name.text === 'fetch' &&
    ts.isIdentifier(callee.expression) &&
    (callee.expression.text === 'globalThis' || callee.expression.text === 'window' || callee.expression.text === 'self')
  ) {
    return true;
  }
  return false;
}

function buildResponseGuardRe(varName: string): RegExp {
  const esc = varName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(
    `\\b${esc}\\s*(?:\\?\\.|\\.)\\s*(?:ok|status)\\b|\\b${esc}\\s*(?:\\?\\.|\\.)\\s*headers\\s*(?:\\?\\.|\\.)\\s*get\\s*\\(\\s*['"\`]content-type['"\`]\\s*\\)`,
    'i'
  );
}

function detectUncheckedFetchJsonAst(
  raw: string,
  normPath: string
): { line: number; title: string; detail: string; evidence: string; recommendation: string } | null {
  const parsed = parseSourceFile(normPath, raw);
  if (!parsed) return null;
  const { ts, sourceFile } = parsed;
  let hit: { line: number; title: string; detail: string; evidence: string; recommendation: string } | null = null;

  const lineOf = (node: any): number =>
    sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;

  walkAst(ts, sourceFile, (node) => {
    if (hit) return 'stop';

    // Pattern A: (await fetch(...)).json()
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      node.expression.name.text === 'json' &&
      node.arguments.length === 0
    ) {
      const receiver = unwrapTsExpr(ts, node.expression.expression);
      if (receiver && ts.isAwaitExpression(receiver) && isFetchCallNode(ts, receiver.expression)) {
        const line = lineOf(node);
        hit = {
          line,
          title: `Unchecked fetch().json() call without res.ok or Content-Type verification in ${normPath}`,
          detail:
            'Calling .json() directly on a fetch() response without checking response.ok or verifying application/json Content-Type throws opaque SyntaxErrors on HTML error pages or 502/429 responses.',
          evidence: node.getText(sourceFile).replace(/\s+/g, ' ').slice(0, 120),
          recommendation:
            'Check `if (!res.ok)` and verify `res.headers.get("content-type")?.includes("application/json")` before awaiting `res.json()`.'
        };
        return 'stop';
      }
    }

    // Pattern B: fetch(...).then((r) => r.json()) or fetch(...).then((r) => { return r.json(); })
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      node.expression.name.text === 'then' &&
      isFetchCallNode(ts, node.expression.expression) &&
      node.arguments.length >= 1
    ) {
      const cb = unwrapTsExpr(ts, node.arguments[0]);
      if (
        cb &&
        (ts.isArrowFunction(cb) || ts.isFunctionExpression(cb)) &&
        cb.parameters.length >= 1 &&
        ts.isIdentifier(cb.parameters[0].name)
      ) {
        const paramName = cb.parameters[0].name.text;
        const esc = paramName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const bodyText = cb.body.getText(sourceFile);
        const jsonRe = new RegExp(`\\b${esc}\\s*\\.\\s*json\\s*\\(\\s*\\)`);
        const jsonMatch = jsonRe.exec(bodyText);
        if (jsonMatch) {
          const beforeJson = bodyText.slice(0, jsonMatch.index);
          const guardRe = buildResponseGuardRe(paramName);
          if (!guardRe.test(beforeJson)) {
            const line = lineOf(node);
            hit = {
              line,
              title: `Unchecked fetch().then(${paramName} => ${paramName}.json()) without ${paramName}.ok or Content-Type verification in ${normPath}`,
              detail:
                'Calling .json() directly inside fetch().then() without checking response.ok or verifying application/json Content-Type throws opaque SyntaxErrors on HTML error pages or 502/429 responses.',
              evidence: node.getText(sourceFile).replace(/\s+/g, ' ').slice(0, 120),
              recommendation:
                `Check \`if (!${paramName}.ok)\` and verify JSON Content-Type inside the .then() handler before returning \`${paramName}.json()\`.`
            };
            return 'stop';
          }
        }
      }
    }

    // Pattern C: const res = await fetch(...); ... await res.json();
    if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.initializer
    ) {
      const init = unwrapTsExpr(ts, node.initializer);
      if (init && ts.isAwaitExpression(init) && isFetchCallNode(ts, init.expression)) {
        const varName = node.name.text;
        const declStmt = node.parent?.parent;
        const container = declStmt?.parent;
        if (declStmt && container && Array.isArray(container.statements)) {
          const idx = container.statements.indexOf(declStmt);
          if (idx >= 0) {
            const afterText = container.statements
              .slice(idx + 1)
              .map((s: any) => s.getText(sourceFile))
              .join('\n');
            const esc = varName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
            const jsonRe = new RegExp(`\\b${esc}\\s*\\.\\s*json\\s*\\(\\s*\\)`);
            const jsonMatch = jsonRe.exec(afterText);
            if (jsonMatch) {
              const beforeJson = afterText.slice(0, jsonMatch.index);
              const guardRe = buildResponseGuardRe(varName);
              const hasGuardBefore = guardRe.test(beforeJson);
              // Safe idiomatic patterns:
              // 1) `const body = await res.json().catch(() => null); if (!res.ok) ...`
              // 2) `try { data = (await res.json()) as { ... }; } catch { data = null; } if (res.ok && data) ...`
              const afterJsonStart = afterText.slice(jsonMatch.index + jsonMatch[0].length);
              const hasCatchOnJson = /^\s*\.catch\s*\(/.test(afterJsonStart);
              let jsonCallNode: any = null;
              for (let sIdx = idx + 1; sIdx < container.statements.length; sIdx++) {
                walkAst(ts, container.statements[sIdx], (n) => {
                  if (jsonCallNode) return 'stop';
                  if (
                    ts.isCallExpression(n) &&
                    ts.isPropertyAccessExpression(n.expression) &&
                    n.expression.name.text === 'json' &&
                    ts.isIdentifier(n.expression.expression) &&
                    n.expression.expression.text === varName
                  ) {
                    jsonCallNode = n;
                    return 'stop';
                  }
                });
                if (jsonCallNode) break;
              }
              let hasTryCatchAroundJson = false;
              let curParent = jsonCallNode?.parent;
              while (curParent && curParent !== container) {
                if (ts.isTryStatement(curParent) && curParent.catchClause) {
                  // Ensure jsonCallNode is inside tryBlock (not catchClause/finallyBlock)
                  const tryStart = curParent.tryBlock.getStart(sourceFile);
                  const tryEnd = curParent.tryBlock.getEnd();
                  const callPos = jsonCallNode.getStart(sourceFile);
                  if (callPos >= tryStart && callPos <= tryEnd) {
                    hasTryCatchAroundJson = true;
                    break;
                  }
                }
                curParent = curParent.parent;
              }
              const hasGuardAfterCatch =
                (hasCatchOnJson || hasTryCatchAroundJson) && guardRe.test(afterJsonStart);
              if (!hasGuardBefore && !hasGuardAfterCatch) {
                const jsonCallLine = jsonCallNode ? lineOf(jsonCallNode) : lineOf(node);
                hit = {
                  line: jsonCallLine,
                  title: `fetch() response calls ${varName}.json() without checking ${varName}.ok or Content-Type in ${normPath}`,
                  detail:
                    'Parsing a fetch() response via .json() before checking response.ok/status or JSON Content-Type fails ungracefully on HTML error pages or upstream 4xx/5xx responses.',
                  evidence: `${varName}.json() called without ${varName}.ok / Content-Type check (line ${jsonCallLine})`,
                  recommendation:
                    `Check \`if (!${varName}.ok)\` and verify JSON Content-Type before calling \`await ${varName}.json()\`.`
                };
                return 'stop';
              }
            }
          }
        }
      }
    }
  });
  return hit;
}

function extractBraceBlock(source: string, openBraceIdx: number, maxLen = 900): string {
  const limit = Math.min(source.length, openBraceIdx + maxLen);
  let depth = 0;
  let quote: string | null = null;
  let i = openBraceIdx;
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
    if (ch === '{') depth++;
    else if (ch === '}') {
      depth--;
      if (depth === 0) return source.slice(openBraceIdx, i + 1);
    }
    i++;
  }
  return source.slice(openBraceIdx, limit);
}

function unwrapTsExpr(ts: any, node: any): any {
  let cur = node;
  while (
    cur &&
    (ts.isParenthesizedExpression(cur) ||
      ts.isAsExpression?.(cur) ||
      ts.isSatisfiesExpression?.(cur) ||
      ts.isNonNullExpression?.(cur) ||
      ts.isTypeAssertionExpression?.(cur))
  ) {
    cur = cur.expression;
  }
  return cur;
}

function hasTopLevelSignalProperty(optsArg: string, normPath: string): boolean {
  const trimmed = optsArg.trim();
  if (!trimmed) return false;
  const parsed = parseSourceFile(normPath, `const __pw_opts = (${trimmed});`);
  if (!parsed) {
    return (
      /(?:^|[{,]\s*)signal\s*(?::|,|})/.test(trimmed) &&
      !INVALID_SIGNAL_RE.test(trimmed)
    );
  }
  const { ts, sourceFile } = parsed;
  const stmt = sourceFile.statements[0];
  if (!stmt || !ts.isVariableStatement(stmt)) return false;
  const decl = stmt.declarationList.declarations[0];
  const init = unwrapTsExpr(ts, decl?.initializer);
  if (!init || !ts.isObjectLiteralExpression(init)) {
    return false;
  }
  let lastSignalValid: boolean | undefined;
  for (const prop of init.properties) {
    if (ts.isShorthandPropertyAssignment(prop) && prop.name.text === 'signal') {
      lastSignalValid = true;
    } else if (ts.isPropertyAssignment(prop)) {
      const name = ts.isIdentifier(prop.name)
        ? prop.name.text
        : ts.isStringLiteral(prop.name) || ts.isNoSubstitutionTemplateLiteral(prop.name)
          ? prop.name.text
          : undefined;
      if (name === 'signal') {
        const val = unwrapTsExpr(ts, prop.initializer);
        const isNullish =
          val.kind === ts.SyntaxKind.NullKeyword ||
          (ts.isIdentifier(val) && val.text === 'undefined') ||
          (ts.isPropertyAccessExpression(val) &&
            ts.isIdentifier(val.expression) &&
            (val.expression.text === 'globalThis' ||
              val.expression.text === 'window' ||
              val.expression.text === 'self') &&
            val.name.text === 'undefined') ||
          ts.isVoidExpression(val);
        lastSignalValid = !isNullish;
      }
    }
  }
  return lastSignalValid ?? false;
}

export const auditor: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcBuffer — Edge Cache, Timeout & CSV Resilience Auditor',
  description:
    'Detects public Cache-Control headers on auth-aware responses, outbound server/edge fetch() calls missing AbortSignal timeouts, and CSV builders vulnerable to formula injection.',
  bugClasses: [
    BUG_CACHE_AUTH_LEAK,
    BUG_FETCH_TIMEOUT,
    BUG_CSV_INJECTION,
    BUG_BINARY_DOWNLOAD,
    BUG_LAZY_RETRY,
    BUG_API_ERROR_NO_STORE,
    BUG_COLLAPSED_DOWNLOAD_ERROR,
    BUG_FETCH_JSON_UNCHECKED,
    ...crlfHashDriftChecks.bugClasses
  ],
  async run(ctx) {
    const crlfOut = await crlfHashDriftChecks.run(ctx);
    const hostBugClasses = [
      BUG_CACHE_AUTH_LEAK,
      BUG_FETCH_TIMEOUT,
      BUG_CSV_INJECTION,
      BUG_BINARY_DOWNLOAD,
      BUG_LAZY_RETRY,
      BUG_API_ERROR_NO_STORE,
      BUG_COLLAPSED_DOWNLOAD_ERROR,
      BUG_FETCH_JSON_UNCHECKED
    ];
    if (!isTypeScriptAstAvailable()) {
      return mergeRepoAuditorOutputs(AUDITOR_ID, [
        {
          output: {
            status: 'SKIP_WITH_REASON',
            checksEvaluated: 0,
            skipReason: 'TypeScript AST parser unavailable in this runtime; skipped AST-backed checks.',
            findings: []
          },
          bugClasses: hostBugClasses
        },
        { output: crlfOut, bugClasses: crlfHashDriftChecks.bugClasses }
      ]);
    }

    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(normPath) || !SOURCE_FILE_RE.test(normPath)) continue;

      const raw = file.readText();
      if (!raw.trim()) continue;
      const stripped = getStrippedCode(file);

      // 1. Edge cache auth leak: Cache-Control: public / s-maxage in auth-aware handlers (scoped to enclosing handler)
      if (/cache-control/i.test(stripped)) {
        CACHE_PUBLIC_RE.lastIndex = 0;
        let match: RegExpExecArray | null;
        while ((match = CACHE_PUBLIC_RE.exec(stripped)) !== null) {
          checksEvaluated++;
          const directive = (match[1] ?? '').toLowerCase();
          if (directive.includes('private') || directive.includes('no-store')) continue;
          const handlerScope = extractEnclosingHandlerSnippet(stripped, normPath, match.index);
          if (AUTH_AWARE_RE.test(handlerScope)) {
            const line = findLineNumber(raw, match.index);
            findings.push({
              id: `edge-cache-auth-leak-${normPath}-${line}`,
              auditorId: AUDITOR_ID,
              bugClass: BUG_CACHE_AUTH_LEAK,
              severity: 'P0',
              title: `Auth-aware handler sets public Cache-Control in ${normPath}`,
              detail:
                'Returning Cache-Control: public (or s-maxage) from a handler that reads Authorization/Cookie/session data risks serving one user\'s response to another from shared edge or CDN caches.',
              evidence: `Cache-Control: "${match[1]}" in auth-aware handler (line ${line})`,
              filePath: normPath,
              line,
              recommendation:
                'Use Cache-Control: private, no-store on authenticated or user-specific responses.'
            });
          }
        }
      }

      // 2. Outbound fetch() missing timeout (scoped strictly to production server/edge handler code)
      const isEphemeralVerificationHarness = isEphemeralVerificationScriptPath(normPath);
      const isServerOrEdgeFile =
        !isEphemeralVerificationHarness &&
        !SERVER_EDGE_SKIP_RE.test(normPath) &&
        (SERVER_EDGE_PATH_RE.test(normPath) || SERVER_EDGE_EXPORT_RE.test(stripped));

      if (isServerOrEdgeFile && /\bfetch\s*\(/.test(stripped)) {
        const fetchCalls = findCallExpressions(stripped, ['fetch'], normPath);

        for (const call of fetchCalls) {
          // Only inspect direct fetch(...) calls (skip obj.fetch or browser self.fetch/window.fetch)
          if (call.callee !== 'fetch' && call.callee !== 'globalThis.fetch') continue;

          const firstArg = call.argsText[0]?.trim() ?? '';
          // Skip relative browser paths like '/api/...'
          if (/^['"`]\//.test(firstArg)) continue;

          checksEvaluated++;
          const optsArg = call.argsText[1] ?? '';
          const hasSignal = hasTopLevelSignalProperty(optsArg, normPath);

          if (!hasSignal) {
            findings.push({
              id: `outbound-fetch-no-timeout-${normPath}-${call.line}`,
              auditorId: AUDITOR_ID,
              bugClass: BUG_FETCH_TIMEOUT,
              severity: 'P2',
              title: `Outbound server/edge fetch() missing timeout signal in ${normPath}`,
              detail:
                'An outbound fetch() without AbortSignal.timeout() or an AbortController signal can hang indefinitely and exhaust worker/server concurrency.',
              evidence: `${call.text.slice(0, 90)} (line ${call.line})`,
              filePath: normPath,
              line: call.line,
              recommendation:
                'Pass signal: AbortSignal.timeout(10_000) (or an AbortController signal with a timer) in the fetch() options object.'
            });
          }
        }
      }

      // 3. CSV formula injection in CSV export builders
      if (CSV_EXPORT_SIGNAL_RE.test(stripped) && CSV_JOIN_RE.test(stripped)) {
        checksEvaluated++;
        if (!CSV_FORMULA_NEUTRALIZE_RE.test(stripped)) {
          const sigMatch = CSV_EXPORT_SIGNAL_RE.exec(stripped);
          const line = sigMatch ? findLineNumber(raw, sigMatch.index) : 1;
          findings.push({
            id: `csv-formula-injection-${normPath}-${line}`,
            auditorId: AUDITOR_ID,
            bugClass: BUG_CSV_INJECTION,
            severity: 'P1',
            title: `CSV export builder vulnerable to formula injection in ${normPath}`,
            detail:
              'Exported CSV fields are joined without neutralizing leading formula trigger characters (=, +, -, @, tab, CR), allowing spreadsheet software to execute attacker-controlled formulas.',
            evidence: `CSV builder at line ${line} lacks leading formula-character neutralization`,
            filePath: normPath,
            line,
            recommendation:
              'Prefix any CSV cell starting with =, +, -, @, \\t, or \\r with a single quote (\') before RFC 4180 quoting.'
          });
        }
      }

      // 4. Unvalidated 200 OK binary download (captive-portal HTML saved as .pdf/.zip)
      if (
        BINARY_BLOB_CALL_RE.test(stripped) &&
        BINARY_DOWNLOAD_SIGNAL_RE.test(stripped) &&
        /(?:\.ok\b|status\s*===?\s*200)/.test(stripped)
      ) {
        checksEvaluated++;
        const hasMimeCheck = CONTENT_TYPE_CHECK_RE.test(stripped) && BINARY_MIME_CHECK_RE.test(stripped);
        const hasMagicBytes = MAGIC_BYTES_CHECK_RE.test(stripped);
        if (!hasMimeCheck || !hasMagicBytes) {
          const hit = BINARY_BLOB_CALL_RE.exec(stripped);
          const line = hit ? findLineNumber(raw, hit.index) : 1;
          findings.push({
            id: `${BUG_BINARY_DOWNLOAD}-${normPath}-${line}`,
            auditorId: AUDITOR_ID,
            bugClass: BUG_BINARY_DOWNLOAD,
            severity: 'P1',
            title: `Binary download trusts response.ok without MIME and magic-byte validation in ${normPath}`,
            detail:
              'Saving a 200 OK response directly as .pdf/.zip without checking both Content-Type and binary magic bytes (e.g., %PDF-) allows Wi-Fi captive portals or firewall HTML pages to save as corrupt files.',
            evidence: `${hit?.[0] ?? '.blob()'} in ${normPath} missing ${!hasMimeCheck ? 'Content-Type check' : ''}${!hasMimeCheck && !hasMagicBytes ? ' and ' : ''}${!hasMagicBytes ? 'magic-byte check' : ''}`,
            filePath: normPath,
            line,
            recommendation:
              'Verify response Content-Type matches the expected binary MIME type (and is not text/html) and inspect leading magic bytes (e.g., %PDF-) before triggering file download.'
          });
        }
      }

      // 5. React.lazy() without bounded transient retry
      if (REACT_LAZY_RE.test(stripped) && !LAZY_RETRY_GUARD_RE.test(stripped)) {
        checksEvaluated++;
        const hit = REACT_LAZY_RE.exec(stripped);
        const line = hit ? findLineNumber(raw, hit.index) : 1;
        findings.push({
          id: `${BUG_LAZY_RETRY}-${normPath}-${line}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_LAZY_RETRY,
          severity: 'P1',
          title: `React.lazy() dynamic import lacks transient network retry wrapper in ${normPath}`,
          detail:
            'Calling React.lazy(() => import(...)) directly without bounded automatic retry causes a single-packet Wi-Fi hiccup to crash the route immediately to an ErrorBoundary.',
          evidence: hit?.[0] ?? 'React.lazy(() => import(',
          filePath: normPath,
          line,
          recommendation:
            'Wrap dynamic imports in a lazyWithRetry helper that retries once or twice with short backoff before rethrowing.'
        });
      }

      // 6. API error responses (4xx/5xx) omitting Cache-Control: no-store while success paths set it
      if (
        NO_STORE_SET_RE.test(stripped) &&
        !GLOBAL_NO_STORE_MW_RE.test(stripped) &&
        !SHARED_NO_STORE_HELPER_RE.test(stripped)
      ) {
        const noStoreHeaderConstNames = new Set<string>();
        const headerConstRe =
          /\b(?:const|let)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:new\s+Headers\s*\(\s*)?\{/g;
        let hcm: RegExpExecArray | null;
        while ((hcm = headerConstRe.exec(stripped)) !== null) {
          const constName = hcm[1];
          const constBraceIdx = hcm.index + hcm[0].length - 1;
          const constBlock = extractBraceBlock(stripped, constBraceIdx, 600);
          if (constName && /cache-control['"]?\s*[:=]\s*['"][^'"]*no-store/i.test(constBlock)) {
            noStoreHeaderConstNames.add(constName);
          }
        }

        API_ERROR_STATUS_BRANCH_RE.lastIndex = 0;
        let em: RegExpExecArray | null;
        while ((em = API_ERROR_STATUS_BRANCH_RE.exec(stripped)) !== null) {
          checksEvaluated++;
          const braceIdx = stripped.indexOf('{', em.index);
          let errScope: string;
          if (em[0].startsWith('(') && braceIdx >= em.index && braceIdx < em.index + em[0].length + 40) {
            errScope = extractBraceBlock(stripped, braceIdx, 600);
          } else {
            // Inspect current statement / block from nearest preceding '{' (capped at 140 chars) to 220 chars after
            const openBrace = stripped.lastIndexOf('{', em.index);
            const winStart = openBrace >= 0 ? Math.max(openBrace, em.index - 140) : Math.max(0, em.index - 80);
            const winEnd = Math.min(stripped.length, em.index + em[0].length + 220);
            errScope = stripped.slice(winStart, winEnd);
          }
          const usesNoStoreHeaderConst = [...noStoreHeaderConstNames].some((name) => {
            const esc = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
            return new RegExp(`(?:\\.\\.\\.${esc}\\b|headers\\s*:\\s*${esc}\\b)`).test(errScope);
          });
          if (!NO_STORE_SET_RE.test(errScope) && !/no-store/i.test(errScope) && !usesNoStoreHeaderConst) {
            const line = findLineNumber(raw, em.index);
            findings.push({
              id: `${BUG_API_ERROR_NO_STORE}-${normPath}-${line}`,
              auditorId: AUDITOR_ID,
              bugClass: BUG_API_ERROR_NO_STORE,
              severity: 'P2',
              title: `API 4xx/5xx error response omits Cache-Control: no-store in ${normPath}`,
              detail:
                'Success responses in this handler set Cache-Control: no-store, but 4xx/5xx error branches or Express error middleware omit it, risking intermediate proxies caching error payloads.',
              evidence: em[0].replace(/\s+/g, ' ').slice(0, 120),
              filePath: normPath,
              line,
              recommendation:
                'Set Cache-Control: no-store in shared API middleware or error response helpers so every 4xx/5xx response is explicitly non-cacheable.'
            });
            break;
          }
        }
      }

      // 7. Binary download catch block discarding HTTP 429 / timeout behind generic fallback copy
      if (DOWNLOAD_UI_SIGNAL_RE.test(stripped) && CATCH_BLOCK_RE.test(stripped)) {
        CATCH_BLOCK_RE.lastIndex = 0;
        let cm: RegExpExecArray | null;
        while ((cm = CATCH_BLOCK_RE.exec(stripped)) !== null) {
          const braceIdx = cm.index + cm[0].length - 1;
          const block = extractBraceBlock(stripped, braceIdx, 700);
          if (!DOWNLOAD_FEEDBACK_SET_RE.test(block)) continue;
          checksEvaluated++;
          if (!SPECIFIC_DOWNLOAD_ERR_BRANCH_RE.test(block)) {
            const line = findLineNumber(raw, cm.index);
            findings.push({
              id: `${BUG_COLLAPSED_DOWNLOAD_ERROR}-${normPath}-${line}`,
              auditorId: AUDITOR_ID,
              bugClass: BUG_COLLAPSED_DOWNLOAD_ERROR,
              severity: 'P2',
              title: `Binary download catch block collapses HTTP 429/timeout behind generic error copy in ${normPath}`,
              detail:
                'Catching all download failures identically hides retryable HTTP 429 rate-limit and timeout conditions behind generic unavailable notices.',
              evidence: block.replace(/\s+/g, ' ').slice(0, 130),
              filePath: normPath,
              line,
              recommendation:
                'Branch explicitly on HTTP 429 (RATE_LIMITED), timeout/AbortError, and 403/5xx status codes (or delegate to a dedicated formatDownloadError helper) so users get actionable guidance.'
            });
            break;
          }
        }
      }

      // 8. fetch().json() called without checking res.ok or JSON Content-Type (Part A hygiene — AST-backed)
      if (!isEphemeralVerificationHarness && /\bfetch\s*\(/.test(stripped) && /\.json\s*\(\s*\)/.test(stripped)) {
        checksEvaluated++;
        const uncheckedHit = detectUncheckedFetchJsonAst(raw, normPath);
        if (uncheckedHit) {
          findings.push({
            id: `${BUG_FETCH_JSON_UNCHECKED}-${normPath}-${uncheckedHit.line}`,
            auditorId: AUDITOR_ID,
            bugClass: BUG_FETCH_JSON_UNCHECKED,
            severity: 'P2',
            title: uncheckedHit.title,
            detail: uncheckedHit.detail,
            evidence: uncheckedHit.evidence,
            filePath: normPath,
            line: uncheckedHit.line,
            recommendation: uncheckedHit.recommendation
          });
        }
      }
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    const hostOut =
      checksEvaluated === 0
        ? {
            status: 'SKIP_WITH_REASON' as const,
            checksEvaluated: 0,
            skipReason: 'No Cache-Control headers, server/edge outbound fetch() calls, or CSV builders detected in repository.',
            findings: [] as AuditFinding[]
          }
        : {
            status: (hasFail ? 'FAIL' : 'PASS') as 'FAIL' | 'PASS',
            checksEvaluated,
            findings
          };
    return mergeRepoAuditorOutputs(AUDITOR_ID, [
      { output: hostOut, bugClasses: hostBugClasses },
      { output: crlfOut, bugClasses: crlfHashDriftChecks.bugClasses }
    ]);
  }
};
