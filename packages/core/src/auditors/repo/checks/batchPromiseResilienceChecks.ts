import { isTypeScriptAstAvailable, parseSourceFile, walkAst } from '../../../analysis/astHelper.js';
import { getProductionFiles } from '../../../runner/posixPathUtils.js';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../../types.js';
import { getStrippedCode } from '../lexingHelpers.js';

const AUDITOR_ID = 'batch-promise-resilience';
export const BUG_PROMISE_ALL_BATCH_WIPEOUT = 'promise-all-batch-wipeout';

const SOURCE_FILE_RE = /\.(?:[cm]?[jt]sx?)$/i;
const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|dist|build|out|\.next|coverage|fixtures|__tests__|tests?|docs|launch-kit|packages\/core\/src\/auditors)\/|\.(?:test|spec|d)\.[cm]?[jt]sx?$|\.auditor\.[cm]?[jt]sx?$/i;

function isPromiseAllCall(ts: any, node: any): boolean {
  if (!ts.isCallExpression(node)) return false;
  if (!ts.isPropertyAccessExpression(node.expression)) return false;
  return (
    ts.isIdentifier(node.expression.expression) &&
    node.expression.expression.text === 'Promise' &&
    node.expression.name.text === 'all'
  );
}

function isMapCallArg(ts: any, arg: any, mapVarInits?: ReadonlyMap<string, any>): any | null {
  if (!arg) return null;
  if (ts.isParenthesizedExpression(arg) || ts.isAsExpression(arg) || ts.isSatisfiesExpression?.(arg)) {
    return isMapCallArg(ts, arg.expression, mapVarInits);
  }
  if (
    ts.isCallExpression(arg) &&
    ts.isPropertyAccessExpression(arg.expression) &&
    arg.expression.name.text === 'map' &&
    arg.arguments.length >= 1
  ) {
    return arg.arguments[0];
  }
  if (ts.isIdentifier(arg) && mapVarInits && mapVarInits.has(arg.text)) {
    return mapVarInits.get(arg.text) ?? null;
  }
  return null;
}

function isNestedFunctionNode(ts: any, node: any): boolean {
  return (
    ts.isArrowFunction(node) ||
    ts.isFunctionExpression(node) ||
    ts.isFunctionDeclaration(node) ||
    ts.isMethodDeclaration(node)
  );
}

function collectLocalMapBindings(ts: any, container: any): Map<string, any> {
  const bindings = new Map<string, any>();
  if (!container) return bindings;
  walkAst(ts, container, (node) => {
    if (node !== container && isNestedFunctionNode(ts, node)) return false;
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      const cb = isMapCallArg(ts, node.initializer);
      if (cb) bindings.set(node.name.text, cb);
    }
  });
  return bindings;
}

function hasPerItemErrorIsolation(ts: any, mapCallback: any): boolean {
  if (!mapCallback) return false;
  let isolated = false;
  walkAst(ts, mapCallback, (child) => {
    if (isolated) return;
    if (ts.isTryStatement(child) && child.catchClause) {
      isolated = true;
      return;
    }
    if (
      ts.isCallExpression(child) &&
      ts.isPropertyAccessExpression(child.expression) &&
      child.expression.name.text === 'catch'
    ) {
      isolated = true;
    }
  });
  return isolated;
}

function isEmptyCollectionExpression(ts: any, expr: any): boolean {
  if (!expr) return false;
  if (ts.isParenthesizedExpression(expr)) return isEmptyCollectionExpression(ts, expr.expression);
  if (ts.isAsExpression(expr) || ts.isSatisfiesExpression?.(expr)) {
    return isEmptyCollectionExpression(ts, expr.expression);
  }
  if (ts.isArrayLiteralExpression(expr) && expr.elements.length === 0) return true;
  if (ts.isNullKeyword && expr.kind === ts.SyntaxKind.NullKeyword) return true;
  if (ts.isIdentifier(expr) && expr.text === 'undefined') return true;
  if (ts.isObjectLiteralExpression(expr)) {
    if (expr.properties.length === 0) return true;
    // Also detect `{ states: {}, reachable: false }` or `{ items: [] }` empty-batch wrappers
    const hasEmptyCollectionProp = expr.properties.some(
      (p: any) =>
        ts.isPropertyAssignment(p) &&
        ((ts.isArrayLiteralExpression(p.initializer) && p.initializer.elements.length === 0) ||
          (ts.isObjectLiteralExpression(p.initializer) && p.initializer.properties.length === 0) ||
          (ts.isNewExpression(p.initializer) &&
            ts.isIdentifier(p.initializer.expression) &&
            (p.initializer.expression.text === 'Map' || p.initializer.expression.text === 'Set') &&
            (!p.initializer.arguments || p.initializer.arguments.length === 0)))
    );
    const hasErrorProp = expr.properties.some(
      (p: any) =>
        ts.isPropertyAssignment(p) &&
        ts.isIdentifier(p.name) &&
        /^(?:error|err|errors|failed|failure|reason)$/i.test(p.name.text)
    );
    // If it explicitly records an error field AND is a wrapper, still flag only when it wipes out
    // the entire collection silently; allow when caller surfaces partial results (not empty).
    return hasEmptyCollectionProp && !hasErrorProp;
  }
  if (
    ts.isNewExpression(expr) &&
    ts.isIdentifier(expr.expression) &&
    (expr.expression.text === 'Map' || expr.expression.text === 'Set') &&
    (!expr.arguments || expr.arguments.length === 0)
  ) {
    return true;
  }
  return false;
}

// Sinks that hand the failure to the caller/user (UI error state, HTTP error response, promise
// rejection, error-middleware, error events). These make the catch an intentional fail-fast.
const USER_VISIBLE_SINK_RE =
  /(?:^|\.)(?:setError|setErrors|setFailure|setErrorMessage|setStatus|showError|showToast|toast|notify|onError|handleError|reject|fail|next|emit)$/;
// Sinks that only record the failure for operators (console, logger, telemetry). The batch is
// still wiped out for the user, but it is no longer *silent*.
const LOG_ONLY_SINK_RE =
  /^(?:console\.(?:error|warn|log|info)|(?:[\w$]+\.)*(?:logger|log|logging|Sentry|sentry|telemetry|reporter|errorReporter)\.[\w$]+|(?:[\w$]+\.)*(?:captureException|captureError|reportError|logError))$/;

type CatchSurfacing = 'user' | 'log' | 'none';

function isHttpErrorStatusCall(ts: any, node: any, callee: string): boolean {
  if (!/^(?:res|response|reply|ctx)\.(?:status|code|sendStatus)$/.test(callee)) return false;
  const arg = node.arguments[0];
  if (!arg) return false;
  // `res.status(200)` / `res.status(204)` is not surfacing an error; non-literal codes get the benefit of the doubt.
  if (ts.isNumericLiteral(arg)) return Number(arg.text) >= 400;
  return true;
}

function classifyCatchSurfacing(ts: any, catchClause: any): CatchSurfacing {
  if (!catchClause || !ts.isCatchClause?.(catchClause)) return 'none';
  const block = catchClause.block;
  const binding =
    catchClause.variableDeclaration && ts.isIdentifier(catchClause.variableDeclaration.name)
      ? catchClause.variableDeclaration.name.text
      : null;
  let result: CatchSurfacing = 'none';
  walkAst(ts, block, (node) => {
    if (result === 'user') return 'stop';
    if (node !== block && isNestedFunctionNode(ts, node)) return false;
    if (!ts.isCallExpression(node)) return;
    const expr = node.expression;
    const callee = ts.isIdentifier(expr)
      ? expr.text
      : ts.isPropertyAccessExpression(expr)
        ? expr.getText().replace(/\s+/g, '')
        : '';
    if (!callee) return;
    const argsMentionBinding =
      !!binding && node.arguments.some((a: any) => new RegExp(`\\b${binding}\\b`).test(a.getText()));
    if (isHttpErrorStatusCall(ts, node, callee)) {
      result = 'user';
      return 'stop';
    }
    if (USER_VISIBLE_SINK_RE.test(callee)) {
      // Explicit error setters/rejecters count even without the binding; generic ones need it.
      const explicit = /(?:^|\.)(?:setError|setErrors|setFailure|setErrorMessage|showError|reject|fail)$/.test(callee);
      if (explicit || argsMentionBinding) {
        result = 'user';
        return 'stop';
      }
      return;
    }
    if (LOG_ONLY_SINK_RE.test(callee)) {
      const explicitLog =
        /^console\.error$/.test(callee) ||
        /\.(?:error|fatal)$/.test(callee) ||
        /(?:^|\.)(?:captureException|captureError|reportError|logError)$/.test(callee);
      if (explicitLog || argsMentionBinding) result = 'log';
    }
  });
  return result;
}

type WipeoutVerdict = 'none' | 'logged' | 'silent';

function catchBlockWipesOutBatch(ts: any, catchBlock: any): WipeoutVerdict {
  if (!catchBlock || !Array.isArray(catchBlock.statements)) return 'none';

  // Intentional fail-fast: the catch hands the batch failure to the caller/user (UI error state,
  // HTTP error response, reject/next/error event). That is a deliberate all-or-nothing design.
  // Log/telemetry-only catches still blank the batch for the user, so they stay reportable but as
  // a non-blocking advisory instead of a launch-blocking P1.
  const surfacing = classifyCatchSurfacing(ts, catchBlock.parent);
  if (surfacing === 'user') return 'none';
  const wipeVerdict: WipeoutVerdict = surfacing === 'log' ? 'logged' : 'silent';

  // Rethrowing is NOT a silent wipeout
  let rethrows = false;
  let returnsEmpty = false;
  let returnsNonEmpty = false;
  let assignsEmpty = false;
  walkAst(ts, catchBlock, (node) => {
    // Do not confuse returns/assignments inside nested callbacks with the catch block itself
    if (node !== catchBlock && isNestedFunctionNode(ts, node)) return false;
    if (ts.isThrowStatement(node)) {
      rethrows = true;
      return;
    }
    if (ts.isReturnStatement(node)) {
      if (!node.expression || isEmptyCollectionExpression(ts, node.expression)) {
        returnsEmpty = true;
      } else {
        returnsNonEmpty = true;
      }
      return;
    }
    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      isEmptyCollectionExpression(ts, node.right)
    ) {
      // Do not treat cleanup resets (`timer = null`, `inFlight = null`, `lock = null`) as batch wipeouts
      const lhsName = ts.isIdentifier(node.left)
        ? node.left.text
        : ts.isPropertyAccessExpression(node.left)
          ? node.left.name.text
          : '';
      const isCleanupNullReset =
        node.right.kind === ts.SyntaxKind.NullKeyword &&
        /(?:timer|timeout|interval|inFlight|pending|lock|handle|socket|conn|client|controller|abort|error|err)/i.test(
          lhsName
        );
      if (!isCleanupNullReset) {
        assignsEmpty = true;
      }
    }
  });

  if (rethrows) return 'none';
  if (catchBlock.statements.length === 0) return 'silent';
  if (returnsEmpty) return wipeVerdict;
  if (returnsNonEmpty) return 'none';
  return assignsEmpty ? wipeVerdict : 'none';
}

export const batchPromiseResilienceChecks: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcBuffer Batch Promise Isolation Checks',
  description:
    'Detects Promise.all(items.map(...)) wrapped in an outer try/catch that returns an empty fallback, letting one failing item silently wipe out the entire batch.',
  bugClasses: [BUG_PROMISE_ALL_BATCH_WIPEOUT],

  async run(ctx) {
    const started = Date.now();
    if (!isTypeScriptAstAvailable()) {
      return {
        auditorId: AUDITOR_ID,
        scope: 'repo',
        status: 'SKIP_WITH_REASON',
        durationMs: Date.now() - started,
        checksEvaluated: 0,
        skipReason: 'TypeScript AST parser unavailable in this runtime; skipped AST-backed batch promise checks.',
        findings: []
      };
    }

    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    for (const file of getProductionFiles(ctx)) {
      const norm = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(norm) || !SOURCE_FILE_RE.test(norm)) continue;

      const raw = file.readText();
      if (!raw.trim()) continue;
      const stripped = getStrippedCode(file);
      if (!stripped.includes('Promise.all') || !stripped.includes('.map')) continue;

      const parsed = parseSourceFile(norm, raw);
      if (!parsed) continue;
      const { ts, sourceFile } = parsed;
      const lineOf = (n: any): number =>
        sourceFile.getLineAndCharacterOfPosition(n.getStart(sourceFile)).line + 1;

      checksEvaluated++;
      const reportedTryNodes = new Set<any>();

      walkAst(ts, sourceFile, (node) => {
        if (!ts.isTryStatement(node) || !node.catchClause || reportedTryNodes.has(node)) return;
        const verdict = catchBlockWipesOutBatch(ts, node.catchClause.block);
        if (verdict === 'none') return;

        // Collect single-hop local `const tasks = items.map(...)` bindings in scope
        const scopeContainer = node.parent && ts.isBlock(node.parent) ? node.parent : node.tryBlock;
        const mapVarInits = collectLocalMapBindings(ts, scopeContainer);
        if (scopeContainer !== node.tryBlock) {
          for (const [k, v] of collectLocalMapBindings(ts, node.tryBlock)) {
            mapVarInits.set(k, v);
          }
        }

        let badCall: any = null;
        walkAst(ts, node.tryBlock, (inner) => {
          if (badCall) return 'stop';
          // Do not descend into nested try statements with their own catch or nested functions
          if (
            inner !== node.tryBlock &&
            ((ts.isTryStatement(inner) && inner.catchClause) || isNestedFunctionNode(ts, inner))
          ) {
            return false;
          }
          if (!isPromiseAllCall(ts, inner)) return;
          const mapCb = isMapCallArg(ts, inner.arguments[0], mapVarInits);
          if (!mapCb) return;
          if (hasPerItemErrorIsolation(ts, mapCb)) return;
          badCall = inner;
          return 'stop';
        });

        if (!badCall) return;
        reportedTryNodes.add(node);
        const line = lineOf(badCall);
        const logged = verdict === 'logged';
        findings.push({
          id: `${BUG_PROMISE_ALL_BATCH_WIPEOUT}-${norm}-${line}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_PROMISE_ALL_BATCH_WIPEOUT,
          severity: logged ? 'P2' : 'P1',
          title: logged
            ? `Logged Promise.all() batch fallback discards healthy items in ${norm}`
            : `One-bad-apple Promise.all() batch wipeout in ${norm}`,
          detail: logged
            ? 'The catch around Promise.all(items.map(...)) records the failure (console/logger/telemetry) but still returns an empty fallback, so one rejected item hides every healthy result from the caller. Advisory: confirm all-or-nothing is intended, or isolate errors per item.'
            : 'Wrapping Promise.all(items.map(...)) inside an outer try/catch that returns an empty fallback without per-item error isolation means a single rejected item (such as one 404 or timeout) silently discards results for every healthy item in the batch.',
          evidence: badCall.getText(sourceFile).replace(/\s+/g, ' ').slice(0, 140),
          filePath: norm,
          line,
          proofTier: 'AST_VERIFIED',
          proofBasis:
            'AST confirmed Promise.all(collection.map(...)) lacks per-item try/catch or .catch() and its enclosing try/catch returns/assigns an empty fallback without rethrowing or surfacing the error to the caller.',
          recommendation:
            'Use Promise.allSettled(items.map(...)) or isolate errors per item inside .map() so one bad item is recorded individually without blinding the rest of the batch.'
        });
      });
    }

    if (checksEvaluated === 0) {
      return {
        auditorId: AUDITOR_ID,
        scope: 'repo',
        status: 'SKIP_WITH_REASON',
        durationMs: Date.now() - started,
        checksEvaluated: 0,
        skipReason: 'No Promise.all(...map(...)) batch calls detected in repository.',
        findings: []
      };
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    return {
      auditorId: AUDITOR_ID,
      scope: 'repo',
      status: hasFail ? 'FAIL' : 'PASS',
      durationMs: Date.now() - started,
      checksEvaluated,
      findings
    };
  }
};
