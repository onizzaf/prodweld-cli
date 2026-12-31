import { isTypeScriptAstAvailable, parseSourceFile, walkAst } from '../../../analysis/astHelper.js';
import { getProductionFiles } from '../../../runner/posixPathUtils.js';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../../types.js';
import { getStrippedCode } from '../lexingHelpers.js';

const AUDITOR_ID = 'stream-and-callback-order';
export const BUG_UNBOUNDED_STREAM_OR_CALLBACK_ORDER =
  'unbounded-response-stream-and-callback-ordering';

const SOURCE_FILE_RE = /\.(?:[cm]?[jt]sx?)$/i;
const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|dist|build|out|\.next|coverage|fixtures|__tests__|tests?|docs|launch-kit|packages\/core\/src\/auditors)\/|\.(?:test|spec|d)\.[cm]?[jt]sx?$|\.auditor\.[cm]?[jt]sx?$/i;

const SERVER_FILE_PATH_RE =
  /(?:^|\/)(?:api|functions\/api|server|backend|workers?)\/|\/route\.[cm]?[jt]s$/i;
const SERVER_HANDLER_CODE_RE =
  /\b(?:onRequest\w*|NextResponse|createServer|app\.(?:get|post|put|patch|delete)|router\.(?:get|post|put|patch|delete))\b|\bc\.req\b/;

const BYTE_CAP_GUARD_RE =
  /\b(?:getReader|maxBytes|MAX_BYTES|MAX_BODY_BYTES|MAX_RESPONSE_BYTES|MAX_UPLOAD_BYTES|readStreamWithLimit|readWithByteLimit|contentLength|byteLength)\b|['"]content-length['"]/i;

const DURABLE_PUT_RE =
  /\.(?:put|putObject)\s*\(|\.upload\s*\(|\bPutObjectCommand\b/;

const COMPLETED_STATUS_RE =
  /['"`]completed['"`]|\bstatus\s*=\s*['"]?completed['"]?/i;

const DB_UPDATE_RE =
  /\.(?:prepare|update|run|execute|set)\s*\(/;

function findEnclosingFunctionBody(ts: any, node: any): any | null {
  let cur = node?.parent;
  while (cur) {
    if (
      ts.isFunctionDeclaration(cur) ||
      ts.isFunctionExpression(cur) ||
      ts.isArrowFunction(cur) ||
      ts.isMethodDeclaration(cur)
    ) {
      return cur.body ?? null;
    }
    cur = cur.parent;
  }
  return null;
}

function collectFetchResponseVars(ts: any, root: any): Set<string> {
  const vars = new Set<string>();
  walkAst(ts, root, (node) => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      let expr = node.initializer;
      if (ts.isAwaitExpression(expr)) expr = expr.expression;
      if (
        ts.isCallExpression(expr) &&
        ts.isIdentifier(expr.expression) &&
        expr.expression.text === 'fetch'
      ) {
        vars.add(node.name.text);
      }
    }
  });
  return vars;
}

function isErrorOrRollbackBlock(ts: any, node: any): boolean {
  let cur = node?.parent;
  while (cur) {
    if (ts.isCatchClause(cur)) return true;
    cur = cur.parent;
  }
  return false;
}

export const streamAndCallbackOrderChecks: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcBuffer Stream & Callback-Order Checks',
  description:
    'Detects unbounded server/worker fetch response buffering without byte limits and premature DB COMPLETED state writes before durable object-storage uploads.',
  bugClasses: [BUG_UNBOUNDED_STREAM_OR_CALLBACK_ORDER],

  async run(ctx) {
    const started = Date.now();
    if (!isTypeScriptAstAvailable()) {
      return {
        auditorId: AUDITOR_ID,
        scope: 'repo',
        status: 'SKIP_WITH_REASON',
        durationMs: Date.now() - started,
        checksEvaluated: 0,
        skipReason: 'TypeScript AST parser unavailable in this runtime; skipped AST-backed stream checks.',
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

      const isServerContext =
        SERVER_FILE_PATH_RE.test(norm) || SERVER_HANDLER_CODE_RE.test(stripped);
      if (!isServerContext) continue;

      const hasFetchBodyMethod =
        /\bfetch\s*\(/.test(stripped) && /\.(?:arrayBuffer|blob)\s*\(\s*\)/.test(stripped);
      const hasCompletedAndStorage =
        COMPLETED_STATUS_RE.test(stripped) &&
        DB_UPDATE_RE.test(stripped) &&
        DURABLE_PUT_RE.test(stripped);

      if (!hasFetchBodyMethod && !hasCompletedAndStorage) continue;

      const parsed = parseSourceFile(norm, raw);
      if (!parsed) continue;
      const { ts, sourceFile } = parsed;
      const lineOf = (n: any): number =>
        sourceFile.getLineAndCharacterOfPosition(n.getStart(sourceFile)).line + 1;

      checksEvaluated++;

      // Check A: Unbounded server/worker fetch() response buffering (no streaming byte cap)
      if (hasFetchBodyMethod) {
        const fetchVars = collectFetchResponseVars(ts, sourceFile);
        if (fetchVars.size > 0) {
          const reportedFns = new Set<any>();
          walkAst(ts, sourceFile, (node) => {
            if (
              ts.isCallExpression(node) &&
              ts.isPropertyAccessExpression(node.expression) &&
              (node.expression.name.text === 'arrayBuffer' ||
                node.expression.name.text === 'blob') &&
              node.arguments.length === 0 &&
              ts.isIdentifier(node.expression.expression) &&
              fetchVars.has(node.expression.expression.text)
            ) {
              const fnBody = findEnclosingFunctionBody(ts, node);
              if (!fnBody || reportedFns.has(fnBody)) return;
              const bodyText = fnBody.getText(sourceFile);
              if (BYTE_CAP_GUARD_RE.test(bodyText)) return;
              reportedFns.add(fnBody);
              const line = lineOf(node);
              const method = node.expression.name.text;
              const varName = node.expression.expression.text;
              findings.push({
                id: `${BUG_UNBOUNDED_STREAM_OR_CALLBACK_ORDER}-stream-${norm}-${line}`,
                auditorId: AUDITOR_ID,
                bugClass: BUG_UNBOUNDED_STREAM_OR_CALLBACK_ORDER,
                severity: 'P1',
                title: `Unbounded server fetch response buffering (${varName}.${method}()) in ${norm}`,
                detail:
                  'Calling .arrayBuffer() or .blob() directly on an upstream fetch() response inside a server/worker handler without a streaming byte limit or Content-Length ceiling allows oversized or chunked binary responses to exhaust memory.',
                evidence: `${varName}.${method}() at line ${line} lacks byte-cap/getReader() limit`,
                filePath: norm,
                line,
                recommendation:
                  'Stream via response.body.getReader() with a strict MAX_BYTES cap (and reject oversized Content-Length headers up front) before buffering.'
              });
            }
          });
        }
      }

      // Check B: Premature DB COMPLETED status before durable object-storage write in the same block
      if (hasCompletedAndStorage) {
        let reportedPremature = false;
        walkAst(ts, sourceFile, (node) => {
          if (reportedPremature || !ts.isBlock(node)) return;
          if (isErrorOrRollbackBlock(ts, node)) return;
          const stmts = node.statements;
          let completedPos = -1;
          let completedLine = 0;
          let completedEvidence = '';
          let putPos = -1;

          for (const stmt of stmts) {
            const stmtText = stmt.getText(sourceFile);
            if (
              completedPos === -1 &&
              DB_UPDATE_RE.test(stmtText) &&
              /\bUPDATE\b|\.(?:update|set)\s*\(/i.test(stmtText) &&
              COMPLETED_STATUS_RE.test(stmtText) &&
              !DURABLE_PUT_RE.test(stmtText)
            ) {
              completedPos = stmt.getStart(sourceFile);
              completedLine = lineOf(stmt);
              completedEvidence = stmtText.replace(/\s+/g, ' ').slice(0, 120);
            } else if (completedPos !== -1 && putPos === -1 && DURABLE_PUT_RE.test(stmtText)) {
              putPos = stmt.getStart(sourceFile);
              break;
            }
          }

          if (completedPos !== -1 && putPos > completedPos) {
            reportedPremature = true;
            findings.push({
              id: `${BUG_UNBOUNDED_STREAM_OR_CALLBACK_ORDER}-order-${norm}-${completedLine}`,
              auditorId: AUDITOR_ID,
              bugClass: BUG_UNBOUNDED_STREAM_OR_CALLBACK_ORDER,
              severity: 'P1',
              title: `Premature COMPLETED state update before durable storage write in ${norm}`,
              detail:
                'Database state is marked COMPLETED before the durable object-storage write (R2/S3/storage.upload) succeeds. If the storage write fails or times out, clients see a false COMPLETED status referencing a missing artifact.',
              evidence: completedEvidence,
              filePath: norm,
              line: completedLine,
              recommendation:
                'Await the durable object-storage write first, verify it succeeded, and only then update the database row to COMPLETED.'
            });
          }
        });
      }
    }

    if (checksEvaluated === 0) {
      return {
        auditorId: AUDITOR_ID,
        scope: 'repo',
        status: 'SKIP_WITH_REASON',
        durationMs: Date.now() - started,
        checksEvaluated: 0,
        skipReason: 'No server/worker fetch buffering or COMPLETED+storage ordering paths found.',
        findings: []
      };
    }

    return {
      auditorId: AUDITOR_ID,
      scope: 'repo',
      status: findings.length > 0 ? 'FAIL' : 'PASS',
      durationMs: Date.now() - started,
      checksEvaluated,
      findings
    };
  }
};
