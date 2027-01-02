import {
  findCallExpressions,
  isTypeScriptAstAvailable,
  parseSourceFile,
  walkAst
} from '../../analysis/astHelper.js';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import { batchPromiseResilienceChecks } from './checks/batchPromiseResilienceChecks.js';
import { crlfHashDriftChecks } from './checks/crlfHashDriftChecks.js';
import { streamAndCallbackOrderChecks } from './checks/streamAndCallbackOrderChecks.js';
import { findLineNumber, getStrippedCode, stripJsCommentsPreserveLines } from './lexingHelpers.js';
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

function extractInnermostEnclosingScope(
  stripped: string,
  normPath: string,
  matchIndex: number
): string {
  const parsed = parseSourceFile(normPath, stripped);
  if (parsed) {
    const { ts, sourceFile } = parsed;
    let best: { span: number; text: string } | null = null;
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
          const span = end - start;
          if (!best || span < best.span) {
            best = { span, text: node.getText(sourceFile) };
          }
        }
      }
    });
    if (best) return (best as { span: number; text: string }).text;
  }
  const winStart = Math.max(0, matchIndex - 600);
  const winEnd = Math.min(stripped.length, matchIndex + 600);
  return stripped.slice(winStart, winEnd);
}

const MIME_LOOKUP_ENTRY_RE =
  /['"`]\.?csv['"`]\s*:\s*['"`]text\/csv['"`]|case\s+['"`]\.?csv['"`]\s*:|['"`]\.?csv['"`]\s*,\s*['"`]text\/csv['"`]/i;
const CSV_HTTP_CONTEXT_RE = /\b(?:content-type|setHeader|headers|Blob|Response)\b/i;

function isLocalImportMetaAssetUrl(firstArg: string, stripped: string): boolean {
  if (/^new\s+URL\s*\([\s\S]*\bimport\.meta\.url\b[\s\S]*\)$/.test(firstArg)) {
    return true;
  }
  if (/^[A-Za-z_$][\w$]*$/.test(firstArg)) {
    const declRe = new RegExp(
      `\\b(?:const|let|var)\\s+${firstArg}\\s*=\\s*new\\s+URL\\s*\\([^;\\n]*\\bimport\\.meta\\.url\\b`
    );
    return declRe.test(stripped);
  }
  return false;
}

const REACT_UI_IMPORT_RE = /(?:from\s+|require\s*\(\s*)['"](?:react|preact\/compat|solid-js)['"]/;
const JSX_COMPONENT_OR_SUSPENSE_RE = /<[A-Z][\w.]*|\bSuspense\b/;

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
  /[A-Za-z_$][\w$]*\.use\s*\(\s*(?:['"`][^'"`]*['"`]\s*,\s*)?(?:async\s*)?\(\s*(?:_?req[^)]*res[^)]*next|c(?:tx)?\s*(?::[^,)]+)?,\s*next)[^)]*\)\s*(?:=>|\{)(?:[\s\S]{0,360}no-store[\s\S]{0,240}next\s*\(\s*\)|[\s\S]{0,240}next\s*\(\s*\)[\s\S]{0,360}no-store)/i;
const SHARED_NO_STORE_HELPER_RE = /\b(?:setNoStore|sendNoStoreJson|jsonError|cloudJson|errorResponse)\s*\(/;
const HANDLER_TOP_NO_STORE_STMT_RE =
  /(?:\.(?:header|setHeader|set)\s*\(\s*['"`]cache-control['"`]\s*,\s*['"`][^'"`]*no-store[^'"`]*['"`]\s*\)|\bsetNoStore\s*\()/i;

function isHttpErrorStatusLiteral(ts: any, rawNode: any): number | null {
  const node = unwrapTsExpr(ts, rawNode);
  if (!node || !ts.isNumericLiteral(node)) return null;
  const code = Number.parseInt(node.text, 10);
  return code >= 400 && code <= 599 ? code : null;
}

function getObjectStatusErrorCode(ts: any, rawNode: any): number | null {
  const node = unwrapTsExpr(ts, rawNode);
  if (!node || !ts.isObjectLiteralExpression(node)) return null;
  for (const prop of node.properties) {
    if (ts.isPropertyAssignment(prop)) {
      const name = ts.isIdentifier(prop.name)
        ? prop.name.text
        : ts.isStringLiteral(prop.name)
          ? prop.name.text
          : '';
      if (name === 'status') {
        const code = isHttpErrorStatusLiteral(ts, prop.initializer);
        if (code !== null) return code;
      }
    }
  }
  return null;
}

function hasNoStoreInTextOrConsts(text: string, noStoreConsts: ReadonlySet<string>): boolean {
  if (/no-store/i.test(text) || NO_STORE_SET_RE.test(text) || SHARED_NO_STORE_HELPER_RE.test(text)) {
    return true;
  }
  for (const name of noStoreConsts) {
    const esc = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    if (new RegExp(`(?:\\.\\.\\.${esc}\\b|headers\\s*:\\s*${esc}\\b|\\b${esc}\\b)`).test(text)) {
      return true;
    }
  }
  return false;
}

function isUnconditionalHeaderNoStoreStmt(ts: any, stmt: any, sourceFile: any): boolean {
  if (!ts.isExpressionStatement(stmt)) return false;
  const text = stmt.getText(sourceFile);
  if (/\bawait\b/.test(text)) return false;
  return HANDLER_TOP_NO_STORE_STMT_RE.test(text);
}

function hasEnclosingHandlerTopNoStore(ts: any, node: any, sourceFile: any): boolean {
  const blocks: any[] = [];
  let cur = node?.parent;
  while (cur) {
    if (ts.isBlock(cur)) {
      blocks.push(cur);
    }
    if (
      ts.isFunctionDeclaration(cur) ||
      ts.isFunctionExpression(cur) ||
      ts.isArrowFunction(cur) ||
      ts.isMethodDeclaration(cur)
    ) {
      break;
    }
    cur = cur.parent;
  }
  if (blocks.length === 0) return false;

  const nodePos = node.getStart(sourceFile);
  for (const block of blocks) {
    for (const stmt of block.statements) {
      const stmtStart = stmt.getStart(sourceFile);
      const stmtEnd = stmt.getEnd();
      if (nodePos >= stmtStart && nodePos <= stmtEnd) {
        // Inside catch: only leading unconditional header-setting statements at the very top of tryBlock
        // before any potentially throwing statement/await are guaranteed to execute before catch.
        if (ts.isTryStatement(stmt) && stmt.catchClause && nodePos >= stmt.catchClause.getStart(sourceFile)) {
          for (const tryStmt of stmt.tryBlock.statements) {
            if (isUnconditionalHeaderNoStoreStmt(ts, tryStmt, sourceFile)) {
              return true;
            }
            if (
              !ts.isExpressionStatement(tryStmt) ||
              !/\.(?:header|setHeader|set)\s*\(/.test(tryStmt.getText(sourceFile))
            ) {
              break;
            }
          }
        }
        break;
      }
      if (stmtEnd <= nodePos && isUnconditionalHeaderNoStoreStmt(ts, stmt, sourceFile)) {
        return true;
      }
    }
  }
  return false;
}

function hasSubsequentVarNoStoreSet(ts: any, callNode: any, sourceFile: any): boolean {
  let cur = callNode?.parent;
  let varName: string | null = null;
  let declStmt: any = null;
  while (cur) {
    if (ts.isVariableDeclaration(cur) && ts.isIdentifier(cur.name)) {
      varName = cur.name.text;
      declStmt = cur.parent?.parent;
      break;
    }
    if (ts.isReturnStatement(cur) || ts.isExpressionStatement(cur) || ts.isBlock(cur)) break;
    cur = cur.parent;
  }
  if (!varName || !declStmt || !declStmt.parent || !Array.isArray(declStmt.parent.statements)) {
    return false;
  }
  const stmts: any[] = declStmt.parent.statements;
  const idx = stmts.indexOf(declStmt);
  if (idx < 0) return false;
  const esc = varName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const setRe = new RegExp(`\\b${esc}\\.headers\\.set\\s*\\(\\s*['"\`]cache-control['"\`]\\s*,\\s*['"\`][^'"\`]*no-store`, 'i');
  for (let i = idx + 1; i < stmts.length; i++) {
    if (setRe.test(stmts[i].getText(sourceFile))) return true;
  }
  return false;
}

function hasEnclosingParamName(ts: any, node: any, name: string): boolean {
  let cur = node?.parent;
  while (cur) {
    if (ts.isFunctionLike(cur) && Array.isArray(cur.parameters)) {
      for (const p of cur.parameters) {
        if (ts.isIdentifier(p.name) && p.name.text === name) return true;
      }
    }
    cur = cur.parent;
  }
  return false;
}

function detectApiErrorMissingNoStoreAst(
  raw: string,
  normPath: string
): { line: number; evidence: string } | null {
  const parsed = parseSourceFile(normPath, raw);
  if (!parsed) return null;
  const { ts, sourceFile } = parsed;

  const noStoreConsts = new Set<string>();
  const helperCandidates: Array<{ name: string; bodyText: string; hasBranch: boolean }> = [];
  const collectHelperCandidate = (name: string, bodyNode: any) => {
    const bodyText = stripJsCommentsPreserveLines(bodyNode.getText(sourceFile));
    let hasBranch = false;
    walkAst(ts, bodyNode, (inner) => {
      if (
        ts.isIfStatement(inner) ||
        ts.isSwitchStatement(inner) ||
        ts.isConditionalExpression(inner) ||
        (ts.isBinaryExpression(inner) &&
          (inner.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken ||
            inner.operatorToken.kind === ts.SyntaxKind.BarBarToken) &&
          /cache-control|no-store/i.test(stripJsCommentsPreserveLines(inner.right.getText(sourceFile))))
      ) {
        hasBranch = true;
        return 'stop';
      }
    });
    if (/cache-control['"`]?\s*[:=,]\s*['"`][^'"`]*no-store/i.test(bodyText) && !hasBranch) {
      noStoreConsts.add(name);
    } else if (!hasBranch) {
      helperCandidates.push({ name, bodyText, hasBranch });
    }
  };
  walkAst(ts, sourceFile, (node) => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      const init = unwrapTsExpr(ts, node.initializer);
      if (init && (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) && init.body) {
        collectHelperCandidate(node.name.text, init.body);
      } else {
        const initText = stripJsCommentsPreserveLines(node.initializer.getText(sourceFile));
        if (/cache-control['"`]?\s*[:=]\s*['"`][^'"`]*no-store/i.test(initText)) {
          noStoreConsts.add(node.name.text);
        }
      }
    } else if (ts.isFunctionDeclaration(node) && node.name && node.body) {
      collectHelperCandidate(node.name.text, node.body);
    }
  });
  // One-hop resolution for local wrapper helpers (e.g., jsonResponse() calling baseHeaders())
  if (noStoreConsts.size > 0 && helperCandidates.length > 0) {
    for (const cand of helperCandidates) {
      if (hasNoStoreInTextOrConsts(cand.bodyText, noStoreConsts)) {
        noStoreConsts.add(cand.name);
      }
    }
  }

  let hit: { line: number; evidence: string } | null = null;
  const lineOf = (n: any): number =>
    sourceFile.getLineAndCharacterOfPosition(n.getStart(sourceFile)).line + 1;

  walkAst(ts, sourceFile, (node) => {
    if (hit) return 'stop';

    // A) NextResponse.json(body, { status: 4xx/5xx }) or Response.json(body, { status: 4xx/5xx })
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      node.expression.name.text === 'json' &&
      ts.isIdentifier(node.expression.expression) &&
      (node.expression.expression.text === 'NextResponse' ||
        node.expression.expression.text === 'Response') &&
      node.arguments.length >= 2
    ) {
      const initArg = node.arguments[1];
      const statusCode = getObjectStatusErrorCode(ts, initArg);
      if (statusCode !== null) {
        const initText = initArg.getText(sourceFile);
        if (
          !hasNoStoreInTextOrConsts(initText, noStoreConsts) &&
          !hasSubsequentVarNoStoreSet(ts, node, sourceFile) &&
          !hasEnclosingHandlerTopNoStore(ts, node, sourceFile)
        ) {
          hit = {
            line: lineOf(node),
            evidence: `${node.expression.expression.text}.json(..., { status: ${statusCode} })`
          };
          return 'stop';
        }
      }
    }

    // B) new Response(body, { status: 4xx/5xx }) — arbitrary body length, no 160-char regex cap
    if (
      ts.isNewExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === 'Response' &&
      node.arguments &&
      node.arguments.length >= 2
    ) {
      const initArg = node.arguments[1];
      const statusCode = getObjectStatusErrorCode(ts, initArg);
      if (statusCode !== null) {
        const initText = initArg.getText(sourceFile);
        if (
          !hasNoStoreInTextOrConsts(initText, noStoreConsts) &&
          !hasSubsequentVarNoStoreSet(ts, node, sourceFile) &&
          !hasEnclosingHandlerTopNoStore(ts, node, sourceFile)
        ) {
          hit = {
            line: lineOf(node),
            evidence: `new Response(..., { status: ${statusCode} })`
          };
          return 'stop';
        }
      }
    }

    // C) Hono c.json(body, 4xx/5xx, headers?) / c.json(body, { status: 4xx/5xx }) / c.text(body, 4xx/5xx)
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      (node.expression.name.text === 'json' || node.expression.name.text === 'text') &&
      ts.isIdentifier(node.expression.expression) &&
      (node.expression.expression.text === 'c' || node.expression.expression.text === 'ctx') &&
      node.arguments.length >= 2 &&
      hasEnclosingParamName(ts, node, node.expression.expression.text)
    ) {
      const arg1 = node.arguments[1];
      const statusCode =
        isHttpErrorStatusLiteral(ts, arg1) ?? getObjectStatusErrorCode(ts, arg1);
      if (statusCode !== null) {
        const hdrScopeText = [
          arg1.getText(sourceFile),
          node.arguments[2] ? node.arguments[2].getText(sourceFile) : ''
        ].join(' ');
        if (
          !hasNoStoreInTextOrConsts(hdrScopeText, noStoreConsts) &&
          !hasEnclosingHandlerTopNoStore(ts, node, sourceFile)
        ) {
          hit = {
            line: lineOf(node),
            evidence: `${node.expression.expression.text}.${node.expression.name.text}(..., ${statusCode})`
          };
          return 'stop';
        }
      }
    }

    // D) Express res.status(4xx/5xx)
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      node.expression.name.text === 'status' &&
      node.arguments.length === 1
    ) {
      const statusCode = isHttpErrorStatusLiteral(ts, node.arguments[0]);
      if (statusCode !== null) {
        // Inspect only the enclosing statement (e.g. res.status(400).set('Cache-Control', 'no-store').json(...))
        // plus preceding no-store statements in enclosing blocks (never subsequent statements in the handler).
        let stmtNode = node.parent;
        while (
          stmtNode &&
          !ts.isExpressionStatement(stmtNode) &&
          !ts.isReturnStatement(stmtNode) &&
          !ts.isBlock(stmtNode) &&
          !ts.isFunctionLike(stmtNode)
        ) {
          stmtNode = stmtNode.parent;
        }
        const localText =
          stmtNode && (ts.isExpressionStatement(stmtNode) || ts.isReturnStatement(stmtNode))
            ? stmtNode.getText(sourceFile)
            : node.getText(sourceFile);
        if (
          !hasNoStoreInTextOrConsts(localText, noStoreConsts) &&
          !hasEnclosingHandlerTopNoStore(ts, node, sourceFile)
        ) {
          hit = {
            line: lineOf(node),
            evidence: node.getText(sourceFile).replace(/\s+/g, ' ').slice(0, 120)
          };
          return 'stop';
        }
      }
    }

    // E) Express 4-arg error middleware (err, req, res, next) => { ... }
    if (
      (ts.isArrowFunction(node) || ts.isFunctionExpression(node) || ts.isFunctionDeclaration(node)) &&
      node.parameters.length === 4 &&
      node.body
    ) {
      const pNames = node.parameters.map((p: any) => (ts.isIdentifier(p.name) ? p.name.text : ''));
      if (
        /^_?(?:err|error)$/i.test(pNames[0]) &&
        /^_?(?:req|request)$/i.test(pNames[1]) &&
        /^_?(?:res|response)$/i.test(pNames[2]) &&
        /^_?next$/i.test(pNames[3])
      ) {
        const bodyText = node.body.getText(sourceFile);
        if (!hasNoStoreInTextOrConsts(bodyText, noStoreConsts)) {
          hit = {
            line: lineOf(node),
            evidence: node.getText(sourceFile).replace(/\s+/g, ' ').slice(0, 120)
          };
          return 'stop';
        }
      }
    }
  });

  return hit;
}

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
    `\\b${esc}\\s*(?:\\?\\.|\\.)\\s*(?:ok|status)\\b|\\b${esc}\\s*(?:\\?\\.|\\.)\\s*headers\\s*(?:\\?\\.|\\.)\\s*get\\s*\\(\\s*['"\`]content-type['"\`]\\s*\\)|\\b(?:assertOk|ensureOk|checkResponse|assertResponseOk|verifyResponseOk|throwIfNotOk)\\s*\\(\\s*${esc}\\b`,
    'i'
  );
}

const LOOPBACK_LITERAL_URL_RE =
  /^https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:[/?#][^\r\n]*)?$/i;

function isPureLoopbackLiteralFetchArg(rawExpr: string): boolean {
  const trimmed = rawExpr.trim();
  if (!/^[\s(]*['"`]https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\])/i.test(trimmed)) {
    return false;
  }
  const parsed = parseSourceFile('__loopback_arg.ts', `(${trimmed});`);
  if (!parsed) return false;
  const { ts, sourceFile } = parsed;
  const stmt = sourceFile.statements[0];
  if (!stmt || !ts.isExpressionStatement(stmt)) return false;
  let expr = stmt.expression;
  while (
    ts.isParenthesizedExpression(expr) ||
    ts.isAsExpression(expr) ||
    (typeof ts.isSatisfiesExpression === 'function' && ts.isSatisfiesExpression(expr))
  ) {
    expr = expr.expression;
  }
  if (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr)) {
    return LOOPBACK_LITERAL_URL_RE.test(expr.text);
  }
  return false;
}

const EMPTY_CTYPE_FAIL_OPEN_AND_RE =
  /\bif\s*\(\s*(?:[A-Za-z_$][\w$]*(?:\.trim\s*\(\s*\))?(?:\s*(?:!==|!=)\s*['"`]['"`]|\s*\.length\s*>\s*0)?|[A-Za-z_$][\w$]*\.headers\.(?:get|has)\s*\(\s*['"`]content-type['"`]\s*\))\s*&&\s*!\s*(?:[A-Za-z_$][\w$.?()]*\.(?:includes|startsWith)\s*\(\s*['"`][^'"`]*json[^'"`]*['"`]\s*\)|\/[^/\n]*json[^/\n]*\/[a-z]*\.test\s*\()/i;
const EMPTY_CTYPE_FAIL_OPEN_NESTED_RE =
  /\bif\s*\(\s*(?:[A-Za-z_$][\w$]*(?:\.trim\s*\(\s*\))?(?:\s*(?:!==|!=)\s*['"`]['"`]|\s*\.length\s*>\s*0)?|[A-Za-z_$][\w$]*\.headers\.(?:get|has)\s*\(\s*['"`]content-type['"`]\s*\))\s*\)\s*\{\s*if\s*\(\s*!\s*(?:[A-Za-z_$][\w$.?()]*\.(?:includes|startsWith)\s*\(\s*['"`][^'"`]*json[^'"`]*['"`]\s*\)|\/[^/\n]*json[^/\n]*\/[a-z]*\.test\s*\()/i;
const RUNTIME_JSON_SHAPE_GUARD_RE =
  /\b(?:safeParse|parseAsync|zod|valibot|yup|ajv|typebox|Array\.isArray|typeof\b|instanceof\b|Object\.keys|hasOwn|in\s+[A-Za-z_$][\w$]*|(?:validate|assert|isValid|parse|check|guard|normalize)[A-Z][A-Za-z0-9_]*)\b/;
const SAFE_UNKNOWN_CAST_TYPE_RE = /^(?:unknown|any|Record\s*<\s*string\s*,\s*(?:unknown|any)\s*>|JsonValue|null|undefined)$/;

function detectUncheckedFetchJsonAst(
  raw: string,
  normPath: string
): { line: number; severity?: 'P1' | 'P2'; title: string; detail: string; evidence: string; recommendation: string } | null {
  const parsed = parseSourceFile(normPath, raw);
  if (!parsed) return null;
  const { ts, sourceFile } = parsed;
  let hit: { line: number; severity?: 'P1' | 'P2'; title: string; detail: string; evidence: string; recommendation: string } | null = null;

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

              // Signal 72 (gap-seed-fetch-json-shape-and-empty-ctype):
              // 1) Fail-open empty Content-Type guard: `if (ct && !ct.includes('application/json'))` accepts empty/missing Content-Type!
              const failOpenCtMatch =
                EMPTY_CTYPE_FAIL_OPEN_AND_RE.exec(beforeJson) ??
                EMPTY_CTYPE_FAIL_OPEN_NESTED_RE.exec(beforeJson);
              if (failOpenCtMatch) {
                const jsonCallLine = jsonCallNode ? lineOf(jsonCallNode) : lineOf(node);
                hit = {
                  line: jsonCallLine,
                  severity: 'P1',
                  title: `Fetch JSON helper accepts empty Content-Type header (fail-open guard) in ${normPath}`,
                  detail:
                    'Guarding JSON parsing with `if (contentType && !contentType.includes("application/json"))` fails open whenever the upstream omits or returns an empty Content-Type header, allowing non-JSON or captive-portal bodies into .json().',
                  evidence: failOpenCtMatch[0].replace(/\s+/g, ' ').slice(0, 120),
                  recommendation:
                    'Fail closed on missing/empty Content-Type: require `const ct = res.headers.get("content-type") ?? ""; if (!ct.toLowerCase().includes("application/json")) throw ...;`.'
                };
                return 'stop';
              }

              // 2) Unchecked TypeScript `as` cast on `(await res.json()) as DomainType` OR `const raw = await res.json(); return raw as DomainType;`
              if (jsonCallNode) {
                let outerExpr: any = jsonCallNode.parent;
                while (
                  outerExpr &&
                  (ts.isAwaitExpression(outerExpr) || ts.isParenthesizedExpression(outerExpr))
                ) {
                  outerExpr = outerExpr.parent;
                }
                let castNode: any = outerExpr && ts.isAsExpression(outerExpr) ? outerExpr : null;
                let assignedVarName: string | null = null;
                const bindingParent = castNode ? castNode.parent : outerExpr;
                if (bindingParent && ts.isVariableDeclaration(bindingParent) && ts.isIdentifier(bindingParent.name)) {
                  assignedVarName = bindingParent.name.text;
                } else if (
                  bindingParent &&
                  ts.isBinaryExpression(bindingParent) &&
                  bindingParent.operatorToken?.kind === ts.SyntaxKind.EqualsToken &&
                  ts.isIdentifier(bindingParent.left)
                ) {
                  assignedVarName = bindingParent.left.text;
                }

                // Multi-statement cast: `const raw = await res.json(); ... return raw as DomainType;`
                if (!castNode && assignedVarName) {
                  for (let sIdx = idx + 1; sIdx < container.statements.length; sIdx++) {
                    walkAst(ts, container.statements[sIdx], (n) => {
                      if (castNode) return 'stop';
                      if (ts.isAsExpression(n) && n.type) {
                        let inner: any = n.expression;
                        while (inner && ts.isParenthesizedExpression(inner)) inner = inner.expression;
                        if (ts.isIdentifier(inner) && inner.text === assignedVarName) {
                          const candidateType = n.type.getText(sourceFile).trim();
                          if (!SAFE_UNKNOWN_CAST_TYPE_RE.test(candidateType)) {
                            castNode = n;
                            return 'stop';
                          }
                        }
                      }
                    });
                    if (castNode) break;
                  }
                }

                if (castNode && ts.isAsExpression(castNode) && castNode.type) {
                  const targetTypeText = castNode.type.getText(sourceFile).trim();
                  if (!SAFE_UNKNOWN_CAST_TYPE_RE.test(targetTypeText)) {
                    const hasAssignedPropGuard =
                      assignedVarName !== null &&
                      new RegExp(
                        `\\bif\\s*\\([^)\\n]*\\b${assignedVarName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?:\\?\\.|\\.|\\b)`
                      ).test(afterJsonStart);
                    if (!RUNTIME_JSON_SHAPE_GUARD_RE.test(afterJsonStart) && !hasAssignedPropGuard) {
                      const jsonCallLine = lineOf(castNode);
                      hit = {
                        line: jsonCallLine,
                        severity: 'P1',
                        title: `Fetch JSON helper casts ${varName}.json() as ${targetTypeText} without runtime shape validation in ${normPath}`,
                        detail:
                          'TypeScript `as` casts are erased at runtime; trusting unvalidated API JSON shapes without Zod/Valibot or explicit runtime property/type checks allows malformed or null payloads to corrupt downstream state.',
                        evidence: castNode.getText(sourceFile).replace(/\s+/g, ' ').slice(0, 120),
                        recommendation:
                          'Parse the raw unknown JSON payload through a runtime validator (e.g., Zod `.safeParse()` / Valibot) or explicit non-null object/field assertions before returning typed data.'
                      };
                      return 'stop';
                    }
                  }
                }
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
    ...crlfHashDriftChecks.bugClasses,
    ...streamAndCallbackOrderChecks.bugClasses,
    ...batchPromiseResilienceChecks.bugClasses
  ],
  async run(ctx) {
    const crlfOut = await crlfHashDriftChecks.run(ctx);
    const streamOrderOut = await streamAndCallbackOrderChecks.run(ctx);
    const batchOut = await batchPromiseResilienceChecks.run(ctx);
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
        { output: crlfOut, bugClasses: crlfHashDriftChecks.bugClasses },
        { output: streamOrderOut, bugClasses: streamAndCallbackOrderChecks.bugClasses },
        { output: batchOut, bugClasses: batchPromiseResilienceChecks.bugClasses }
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
          // Skip relative browser paths like '/api/...', local bundled import.meta.url assets,
          // and strictly literal loopback local-dev URLs (localhost / 127.0.0.1 / [::1]).
          if (/^['"`]\//.test(firstArg)) continue;
          if (isPureLoopbackLiteralFetchArg(firstArg)) continue;
          if (isLocalImportMetaAssetUrl(firstArg, stripped)) continue;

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

      // 3. CSV formula injection in CSV export builders (scoped co-location)
      const csvSigGlobalRe = new RegExp(CSV_EXPORT_SIGNAL_RE.source, 'gi');
      let csvSigMatch: RegExpExecArray | null;
      while ((csvSigMatch = csvSigGlobalRe.exec(stripped)) !== null) {
        const matchIdx = csvSigMatch.index;
        const matchedText = csvSigMatch[0];
        if (/^text\/csv$/i.test(matchedText)) {
          const lineStart = stripped.lastIndexOf('\n', matchIdx) + 1;
          const lineEndRaw = stripped.indexOf('\n', matchIdx);
          const lineText = stripped.slice(lineStart, lineEndRaw === -1 ? stripped.length : lineEndRaw);
          if (MIME_LOOKUP_ENTRY_RE.test(lineText) && !CSV_HTTP_CONTEXT_RE.test(lineText)) {
            continue;
          }
        }
        const scopeText = extractInnermostEnclosingScope(stripped, normPath, matchIdx);
        if (!CSV_JOIN_RE.test(scopeText)) continue;
        checksEvaluated++;
        if (!CSV_FORMULA_NEUTRALIZE_RE.test(scopeText) && !CSV_FORMULA_NEUTRALIZE_RE.test(stripped)) {
          const line = findLineNumber(raw, matchIdx);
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
          break;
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

      // 5. React.lazy() without bounded transient retry (require React/UI context for bare lazy();
      //    skip offline Electron/Tauri desktop apps loading local disk/asar chunks)
      const lazyHit =
        ctx.capabilities?.isLocalDesktopApp === true ? null : REACT_LAZY_RE.exec(stripped);
      if (lazyHit && !LAZY_RETRY_GUARD_RE.test(stripped)) {
        const isExplicitReactLazy = lazyHit[0].startsWith('React.');
        const hasUiContext =
          isExplicitReactLazy ||
          REACT_UI_IMPORT_RE.test(stripped) ||
          (/\.(?:tsx|jsx)$/i.test(normPath) && JSX_COMPONENT_OR_SUSPENSE_RE.test(stripped));
        if (hasUiContext) {
          checksEvaluated++;
          const line = findLineNumber(raw, lazyHit.index);
          findings.push({
            id: `${BUG_LAZY_RETRY}-${normPath}-${line}`,
            auditorId: AUDITOR_ID,
            bugClass: BUG_LAZY_RETRY,
            severity: 'P1',
            title: `React.lazy() dynamic import lacks transient network retry wrapper in ${normPath}`,
            detail:
              'Calling React.lazy(() => import(...)) directly without bounded automatic retry causes a single-packet Wi-Fi hiccup to crash the route immediately to an ErrorBoundary.',
            evidence: lazyHit[0],
            filePath: normPath,
            line,
            recommendation:
              'Wrap dynamic imports in a lazyWithRetry helper that retries once or twice with short backoff before rethrowing.'
          });
        }
      }

      // 6. API error responses (4xx/5xx) omitting Cache-Control: no-store while success paths set it
      if (
        NO_STORE_SET_RE.test(stripped) &&
        !GLOBAL_NO_STORE_MW_RE.test(stripped) &&
        !SHARED_NO_STORE_HELPER_RE.test(stripped)
      ) {
        checksEvaluated++;
        const apiErrHit = detectApiErrorMissingNoStoreAst(raw, normPath);
        if (apiErrHit) {
          findings.push({
            id: `${BUG_API_ERROR_NO_STORE}-${normPath}-${apiErrHit.line}`,
            auditorId: AUDITOR_ID,
            bugClass: BUG_API_ERROR_NO_STORE,
            severity: 'P2',
            title: `API 4xx/5xx error response omits Cache-Control: no-store in ${normPath}`,
            detail:
              'Success responses in this handler set Cache-Control: no-store, but 4xx/5xx error branches or Express error middleware omit it, risking intermediate proxies caching error payloads.',
            evidence: apiErrHit.evidence,
            filePath: normPath,
            line: apiErrHit.line,
            recommendation:
              'Set Cache-Control: no-store in shared API middleware or error response helpers so every 4xx/5xx response is explicitly non-cacheable.'
          });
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
            severity: uncheckedHit.severity ?? 'P2',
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
      { output: crlfOut, bugClasses: crlfHashDriftChecks.bugClasses },
      { output: streamOrderOut, bugClasses: streamAndCallbackOrderChecks.bugClasses },
      { output: batchOut, bugClasses: batchPromiseResilienceChecks.bugClasses }
    ]);
  }
};
