import { isTypeScriptAstAvailable, parseSourceFile, walkAst } from '../../../analysis/astHelper.js';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../../types.js';

const AUDITOR_ID = 'fake-verified-stub';
export const BUG_FAKE_VERIFIED_TEST_STUB = 'fake-verified-test-stub';

const TEST_FILE_RE = /\.(?:test|spec)\.(?:[cm]?[jt]sx?)$/i;
const PROOF_SCRIPT_RE =
  /(?:^|\/)(?:repro|proof|verify|verification)[-_][^/]*\.(?:[cm]?[jt]s)$/i;
const SKIP_PATH_RE = /(?:^|\/)(?:node_modules|\.git|dist|out|coverage|fixtures)\//i;

const FAKE_PASS_TEXT_RE =
  /\b(?:verified|pass(?:ed)?|ok|success(?:ful)?|clean|all\s+good|looks\s+good|fixed|confirmed)\b/i;

const ASSERTION_CALLEE_RE =
  /^(?:expect|assert|should|deepEqual|strictEqual|equal|ok|throws|rejects|fail|t\.is|t\.true|t\.false|t\.deepEqual|t\.throws|assertEquals|assertStrictEquals)$/;

function isConsoleOrStdoutCall(ts: any, callNode: any): boolean {
  const expr = callNode.expression;
  if (!ts.isPropertyAccessExpression(expr)) return false;
  if (
    ts.isIdentifier(expr.expression) &&
    expr.expression.text === 'console' &&
    /^(?:log|info|warn|debug)$/.test(expr.name.text)
  ) {
    return true;
  }
  if (
    expr.name.text === 'write' &&
    ts.isPropertyAccessExpression(expr.expression) &&
    ts.isIdentifier(expr.expression.expression) &&
    expr.expression.expression.text === 'process' &&
    expr.expression.name.text === 'stdout'
  ) {
    return true;
  }
  return false;
}

function isProcessExitZeroCall(ts: any, callNode: any): boolean {
  const expr = callNode.expression;
  if (!ts.isPropertyAccessExpression(expr)) return false;
  if (
    ts.isIdentifier(expr.expression) &&
    expr.expression.text === 'process' &&
    expr.name.text === 'exit'
  ) {
    if (callNode.arguments.length === 0) return true;
    const first = callNode.arguments[0];
    return ts.isNumericLiteral(first) && first.text === '0';
  }
  return false;
}

function extractCalleeName(ts: any, expr: any): string {
  if (ts.isIdentifier(expr)) return expr.text;
  if (ts.isPropertyAccessExpression(expr)) {
    const left = extractCalleeName(ts, expr.expression);
    return left ? `${left}.${expr.name.text}` : expr.name.text;
  }
  return '';
}

function getStringLiteralText(ts: any, node: any): string | null {
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
    return node.text;
  }
  if (ts.isTemplateExpression(node)) {
    const parts: string[] = [node.head?.text ?? ''];
    for (const span of node.templateSpans ?? []) {
      parts.push(span.literal?.text ?? '');
    }
    return parts.join(' ');
  }
  return null;
}

const BENIGN_LOG_HELPER_RE = /^(?:Date\.now|String|Number|Boolean|JSON\.stringify)$/;

function isBenignLogHelperCall(ts: any, callNode: any): boolean {
  const full = extractCalleeName(ts, callNode.expression);
  return BENIGN_LOG_HELPER_RE.test(full) || /\.(?:toISOString|toString|trim)$/.test(full);
}

function isAssertionCall(ts: any, callNode: any): boolean {
  const full = extractCalleeName(ts, callNode.expression);
  if (!full) return false;
  const parts = full.split('.');
  const root = parts[0] ?? '';
  const tail = parts[parts.length - 1] ?? '';
  if (ASSERTION_CALLEE_RE.test(root) || ASSERTION_CALLEE_RE.test(full) || ASSERTION_CALLEE_RE.test(tail)) {
    return true;
  }
  if (/^to[A-Z]/.test(tail)) return true;
  return false;
}

function detectFakeTestBlockStubs(
  normPath: string,
  raw: string
): Array<{ line: number; evidence: string; detail: string }> {
  const parsed = parseSourceFile(normPath, raw);
  if (!parsed) return [];
  const { ts, sourceFile } = parsed;
  const lineOf = (n: any): number =>
    sourceFile.getLineAndCharacterOfPosition(n.getStart(sourceFile)).line + 1;

  const hits: Array<{ line: number; evidence: string; detail: string }> = [];

  walkAst(ts, sourceFile, (node) => {
    if (!ts.isCallExpression(node)) return;
    const callee = extractCalleeName(ts, node.expression);
    if (
      callee !== 'it' &&
      callee !== 'test' &&
      callee !== 'it.only' &&
      callee !== 'test.only' &&
      callee !== 'it.concurrent' &&
      callee !== 'test.concurrent'
    ) {
      return;
    }
    if (node.arguments.length < 2) return;

    const cb = node.arguments[1];
    if (!ts.isArrowFunction(cb) && !ts.isFunctionExpression(cb)) return;
    if (!cb.body) return;
    if (ts.isBlock(cb.body) && cb.body.statements.length === 0) return;

    let hasFakeLog = false;
    let fakeLogEvidence = '';
    let hasAssertion = false;
    let hasOtherCall = false;
    let hasThrow = false;

    walkAst(ts, cb.body, (inner) => {
      if (ts.isThrowStatement(inner)) {
        hasThrow = true;
        return;
      }
      if (!ts.isCallExpression(inner)) return;
      if (isAssertionCall(ts, inner)) {
        hasAssertion = true;
        return;
      }
      if (isConsoleOrStdoutCall(ts, inner)) {
        for (const arg of inner.arguments) {
          const lit = getStringLiteralText(ts, arg);
          if (lit && FAKE_PASS_TEXT_RE.test(lit)) {
            hasFakeLog = true;
            fakeLogEvidence = inner.getText(sourceFile).replace(/\s+/g, ' ').slice(0, 120);
          }
        }
        return;
      }
      if (isProcessExitZeroCall(ts, inner) || isBenignLogHelperCall(ts, inner)) {
        return;
      }
      hasOtherCall = true;
    });

    if (hasFakeLog && !hasAssertion && !hasOtherCall && !hasThrow) {
      hits.push({
        line: lineOf(node),
        evidence: fakeLogEvidence || node.getText(sourceFile).replace(/\s+/g, ' ').slice(0, 120),
        detail:
          'Test block prints a "verified"/"pass" message without executing any production code or running a single assertion.'
      });
    }
  });

  return hits;
}

function detectFakeProofScriptStub(
  normPath: string,
  raw: string
): { line: number; evidence: string; detail: string } | null {
  const parsed = parseSourceFile(normPath, raw);
  if (!parsed) return null;
  const { ts, sourceFile } = parsed;
  const lineOf = (n: any): number =>
    sourceFile.getLineAndCharacterOfPosition(n.getStart(sourceFile)).line + 1;

  let hasNonBuiltinImport = false;
  let hasFakeLog = false;
  let fakeLogLine = 1;
  let fakeLogEvidence = '';
  let hasAssertion = false;
  let hasNonStubCall = false;
  let hasThrow = false;

  const isBuiltinModule = (spec: string): boolean =>
    spec.startsWith('node:') ||
    /^(?:fs|path|os|url|util|process|console|events|stream|crypto|http|https|child_process|assert)$/.test(
      spec
    );

  walkAst(ts, sourceFile, (node) => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const spec = node.moduleSpecifier.text;
      if (!isBuiltinModule(spec)) hasNonBuiltinImport = true;
      return;
    }
    if (ts.isThrowStatement(node)) {
      hasThrow = true;
      return;
    }
    if (!ts.isCallExpression(node)) return;

    const callee = extractCalleeName(ts, node.expression);
    if (callee === 'require' && node.arguments.length >= 1) {
      const lit = getStringLiteralText(ts, node.arguments[0]);
      if (lit && !isBuiltinModule(lit)) {
        hasNonBuiltinImport = true;
      }
      return;
    }
    if (isAssertionCall(ts, node)) {
      hasAssertion = true;
      return;
    }
    if (isConsoleOrStdoutCall(ts, node)) {
      for (const arg of node.arguments) {
        const lit = getStringLiteralText(ts, arg);
        if (lit && FAKE_PASS_TEXT_RE.test(lit)) {
          hasFakeLog = true;
          fakeLogLine = lineOf(node);
          fakeLogEvidence = node.getText(sourceFile).replace(/\s+/g, ' ').slice(0, 120);
        }
      }
      return;
    }
    if (isProcessExitZeroCall(ts, node) || isBenignLogHelperCall(ts, node)) {
      return;
    }
    hasNonStubCall = true;
  });

  if (
    hasFakeLog &&
    !hasNonBuiltinImport &&
    !hasAssertion &&
    !hasNonStubCall &&
    !hasThrow
  ) {
    return {
      line: fakeLogLine,
      evidence: fakeLogEvidence,
      detail:
        'Standalone verification/repro script only logs a "verified"/"pass" string (and optional process.exit(0)) with zero target imports, zero assertions, and zero real execution.'
    };
  }
  return null;
}

export const fakeVerifiedStubChecks: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcPlumb Fake-Verified Stub Proof Checks',
  description:
    'Detects fake-green test cases and verification/repro scripts that log "verified"/"pass" and exit cleanly without invoking production code or executing real assertions.',
  bugClasses: [BUG_FAKE_VERIFIED_TEST_STUB],

  async run(ctx) {
    const started = Date.now();
    if (!isTypeScriptAstAvailable()) {
      return {
        auditorId: AUDITOR_ID,
        scope: 'repo',
        status: 'SKIP_WITH_REASON',
        durationMs: Date.now() - started,
        checksEvaluated: 0,
        skipReason: 'TypeScript AST parser unavailable in this runtime; skipped fake-verified stub checks.',
        findings: []
      };
    }

    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    for (const file of ctx.files) {
      const norm = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(norm)) continue;

      const isTestFile = TEST_FILE_RE.test(norm);
      const isProofScript = !isTestFile && PROOF_SCRIPT_RE.test(norm);
      if (!isTestFile && !isProofScript) continue;

      const raw = file.readText();
      if (!raw.trim()) continue;
      if (!/(?:console\.|process\.stdout\.write)/.test(raw)) continue;

      checksEvaluated++;

      if (isTestFile) {
        const hits = detectFakeTestBlockStubs(norm, raw);
        for (const hit of hits) {
          findings.push({
            id: `${BUG_FAKE_VERIFIED_TEST_STUB}-${norm}-${hit.line}`,
            auditorId: AUDITOR_ID,
            bugClass: BUG_FAKE_VERIFIED_TEST_STUB,
            severity: 'P0',
            title: `Fake "verified" stub test in ${norm}`,
            detail: hit.detail,
            evidence: hit.evidence,
            filePath: norm,
            line: hit.line,
            proofTier: 'AST_VERIFIED',
            proofBasis:
              'AST confirmed test block only logs a pass/verified string without calling target code or assertions.',
            recommendation:
              'Invoke the real unit under test and assert on its observable behavior so the test fails when the implementation regresses.'
          });
        }
      } else if (isProofScript) {
        const hit = detectFakeProofScriptStub(norm, raw);
        if (hit) {
          findings.push({
            id: `${BUG_FAKE_VERIFIED_TEST_STUB}-script-${norm}-${hit.line}`,
            auditorId: AUDITOR_ID,
            bugClass: BUG_FAKE_VERIFIED_TEST_STUB,
            severity: 'P0',
            title: `Fake "verified" proof/repro script stub in ${norm}`,
            detail: hit.detail,
            evidence: hit.evidence,
            filePath: norm,
            line: hit.line,
            proofTier: 'AST_VERIFIED',
            proofBasis:
              'AST confirmed repro/verify script contains zero non-builtin imports, zero assertions, and zero target calls.',
            recommendation:
              'Import and execute the actual target module in the repro/verification script and assert expected outputs with a non-zero exit on failure.'
          });
        }
      }
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    return {
      auditorId: AUDITOR_ID,
      scope: 'repo',
      status: hasFail ? 'FAIL' : 'PASS',
      durationMs: Date.now() - started,
      checksEvaluated: Math.max(checksEvaluated, 1),
      findings
    };
  }
};
