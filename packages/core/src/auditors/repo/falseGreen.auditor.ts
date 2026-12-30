import { parseSourceFile } from '../../analysis/astHelper.js';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import {
  analyzeAuditorTestCoverage,
  mutationGuardChecks,
  stripPureAuditorMetadataAssertions
} from './checks/mutationGuardChecks.js';
import {
  stripCommentsAndMaskStringsPreserveLines,
  testEnvIsolationChecks
} from './checks/testEnvIsolationChecks.js';
import { findLineNumber, getStrippedCode } from './lexingHelpers.js';
import { mergeRepoAuditorOutputs } from './mergedAuditorHelper.js';

export {
  analyzeAuditorTestCoverage,
  stripCommentsAndMaskStringsPreserveLines,
  stripPureAuditorMetadataAssertions
};

const SKIP_RE = new RegExp(`\\b(?:it|test|describe)\\.(?:${'skip'}|${'only'}|${'todo'})\\s*\\(`);
const TRIVIAL_EXPECT_RE = new RegExp(`expect\\(\\s*(?:true|false|1|0)\\s*\\)\\.to(?:Be|Equal)\\(\\s*(?:true|false|1|0)\\s*\\)`);
const EMPTY_TEST_RE = new RegExp(`\\b(?:it|test)\\s*\\([^,]+,\\s*(?:async\\s*)?\\([^)]*\\)\\s*=>\\s*\\{\\s*\\}\\s*\\)`);
const CI_MASK_RE = new RegExp(`(?:\\|\\|\\s*true\\b|continue-on-error\\s*:\\s*true)`);

const SECURITY_OR_HANDLER_KEYWORD_RE =
  /\b(?:onClick|onKeyDown|onSubmit|onChange|onPointerDown|auth|requireAuth|isAuthenticated|verify|verifyToken|verifySignature|sanitize|escapeHtml|csrf|rateLimit|rateLimiter|validate|helmet|cors|session|jwt|hmac|timingSafeEqual|permission|authorize|checkAuth|guard)\b/i;

const NON_CODE_FILE_EXT_RE =
  /\.(?:json|jsonc|md|txt|html|htm|xml|yml|yaml|css|scss|less|svg|csv|toml|ini|env|lock|sql|rules|sh|bat|ps1)$/i;

const GENERATED_ARTIFACT_PATH_RE =
  /\b(?:tmp|temp|tmpdir|tmpDir|outDir|outPath|outFile|dist|output|generated|rendered|scaffold|bundle|fixture|artifact|artifacts|scorecard|batch-plan)\b|['"](?:out|dist|apps\/web\/public|audit-exchange)['"]/i;

const CODE_SOURCE_HINT_RE =
  /\.(?:ts|tsx|js|jsx|mjs|cjs|vue|svelte|astro)['"`]|\b(?:src|app|components|routes|pages|server|api|middleware|hooks|handlers)\b/i;

const AST_PARSER_CALLEE_RE =
  /(?:^|\.)(?:parseSourceFile|createSourceFile|parseSync|parseAsync|parseModule|parseScript)$|^(?:babel|acorn|esprima|swc)\./;

const BUILTIN_HELPER_CALLEES = new Set([
  'expect',
  'assert',
  'it',
  'test',
  'describe',
  'beforeEach',
  'afterEach',
  'beforeAll',
  'afterAll',
  'Number',
  'String',
  'Boolean',
  'Array',
  'Object',
  'Symbol',
  'BigInt',
  'Error',
  'TypeError',
  'RangeError',
  'Date',
  'RegExp',
  'Map',
  'Set',
  'WeakMap',
  'WeakSet',
  'Promise',
  'JSON',
  'Math',
  'console',
  'setTimeout',
  'clearTimeout',
  'setInterval',
  'clearInterval',
  'queueMicrotask',
  'structuredClone',
  'Buffer',
  'URL',
  'URLSearchParams',
  'vi',
  'jest',
  'vitest'
]);

interface VacuousTestHit {
  kind: 'whole-file-substring' | 'circular-mock-only';
  line: number;
  evidence: string;
  detail: string;
}

function getCalleeFullName(ts: any, sourceFile: any, expr: any): string {
  if (!expr) return '';
  if (ts.isIdentifier(expr)) return expr.text;
  if (ts.isPropertyAccessExpression(expr)) {
    const left = getCalleeFullName(ts, sourceFile, expr.expression);
    return left ? `${left}.${expr.name.text}` : expr.name.text;
  }
  return expr.getText(sourceFile).replace(/\s+/g, '');
}

function getRootIdentifier(ts: any, expr: any): string | undefined {
  let cur = expr;
  while (cur) {
    if (ts.isIdentifier(cur)) return cur.text;
    if (ts.isPropertyAccessExpression(cur) || ts.isElementAccessExpression(cur)) {
      cur = cur.expression;
      continue;
    }
    if (ts.isCallExpression(cur)) {
      cur = cur.expression;
      continue;
    }
    if (ts.isAwaitExpression(cur) || ts.isParenthesizedExpression(cur) || ts.isAsExpression(cur) || ts.isNonNullExpression(cur)) {
      cur = cur.expression;
      continue;
    }
    break;
  }
  return undefined;
}

function collectBoundIdentifiers(ts: any, nameNode: any, out: Set<string>): void {
  if (!nameNode) return;
  if (ts.isIdentifier(nameNode)) {
    out.add(nameNode.text);
    return;
  }
  if (ts.isObjectBindingPattern(nameNode) || ts.isArrayBindingPattern(nameNode)) {
    for (const el of nameNode.elements ?? []) {
      if (ts.isBindingElement(el)) {
        collectBoundIdentifiers(ts, el.name, out);
      }
    }
  }
}

function collectReadFileAliases(ts: any, sourceFile: any): Set<string> {
  const aliases = new Set<string>(['readFileSync', 'readFile']);
  for (const stmt of sourceFile.statements) {
    if (!ts.isImportDeclaration(stmt) || !stmt.moduleSpecifier || !ts.isStringLiteral(stmt.moduleSpecifier)) {
      continue;
    }
    const mod = stmt.moduleSpecifier.text;
    if (!/^(?:node:)?fs(?:\/promises)?$/.test(mod)) continue;
    const named = stmt.importClause?.namedBindings;
    if (named && ts.isNamedImports(named)) {
      for (const spec of named.elements) {
        const importedName = spec.propertyName ? spec.propertyName.text : spec.name.text;
        if (importedName === 'readFileSync' || importedName === 'readFile') {
          aliases.add(spec.name.text);
        }
      }
    }
  }
  return aliases;
}

function isReadFileCall(
  ts: any,
  sourceFile: any,
  node: any,
  readFileAliases: ReadonlySet<string>
): { isRead: boolean; pathArgText: string } {
  let call = node;
  while (call && (ts.isAwaitExpression(call) || ts.isParenthesizedExpression(call) || ts.isAsExpression(call))) {
    call = call.expression;
  }
  if (!call || !ts.isCallExpression(call)) return { isRead: false, pathArgText: '' };
  const callee = getCalleeFullName(ts, sourceFile, call.expression);
  if (
    readFileAliases.has(callee) ||
    callee.endsWith('.readFileSync') ||
    callee.endsWith('.readFile')
  ) {
    const arg0 = call.arguments?.[0];
    return {
      isRead: true,
      pathArgText: arg0 ? arg0.getText(sourceFile) : ''
    };
  }
  return { isRead: false, pathArgText: '' };
}

function isProjectSourceReadArg(pathArgText: string): boolean {
  if (!pathArgText) return false;
  if (GENERATED_ARTIFACT_PATH_RE.test(pathArgText)) return false;
  // Exclude explicit non-code manifest/config/doc extensions
  const stringLiterals = [...pathArgText.matchAll(/['"`]([^'"`]+)['"`]/g)].map((m) => m[1]!);
  if (stringLiterals.length > 0 && stringLiterals.some((lit) => NON_CODE_FILE_EXT_RE.test(lit))) {
    return false;
  }
  // Require positive code-source path indicator (either code extension or src/app/components/routes/etc. path)
  return CODE_SOURCE_HINT_RE.test(pathArgText);
}

function isMockFactoryExpr(ts: any, sourceFile: any, expr: any): boolean {
  if (!expr) return false;
  const text = expr.getText(sourceFile);
  if (!/\b(?:vi|jest)\.fn\s*\(/.test(text)) return false;
  return /\.\s*mock(?:ReturnValue|ResolvedValue|ReturnValueOnce|ResolvedValueOnce)\s*\(/.test(text);
}

function isExpectChainCall(ts: any, sourceFile: any, node: any): {
  isExpect: boolean;
  expectCall?: any;
  matcherName?: string;
  isNegated: boolean;
  matcherArgs: any[];
} {
  if (!ts.isCallExpression(node) || !ts.isPropertyAccessExpression(node.expression)) {
    return { isExpect: false, isNegated: false, matcherArgs: [] };
  }
  const matcherName = node.expression.name.text;
  let cur: any = node.expression.expression;
  let isNegated = false;
  while (cur) {
    if (ts.isPropertyAccessExpression(cur)) {
      if (cur.name.text === 'not') isNegated = true;
      cur = cur.expression;
      continue;
    }
    if (ts.isCallExpression(cur) && ts.isIdentifier(cur.expression) && cur.expression.text === 'expect') {
      return {
        isExpect: true,
        expectCall: cur,
        matcherName,
        isNegated,
        matcherArgs: node.arguments ?? []
      };
    }
    break;
  }
  return { isExpect: false, isNegated: false, matcherArgs: [] };
}

function detectVacuousTestsAst(filePath: string, text: string): VacuousTestHit[] {
  const parsed = parseSourceFile(filePath, text);
  if (!parsed) return [];
  const { ts, sourceFile } = parsed;
  const hits: VacuousTestHit[] = [];
  const readFileAliases = collectReadFileAliases(ts, sourceFile);

  const lineOf = (node: any): number =>
    sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;

  const collectScopeDeclarations = (
    statements: readonly any[],
    rawSourceVars: Set<string>,
    mockVars: Set<string>
  ): void => {
    const inspectSetupNode = (n: any): void => {
      if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
        const readInfo = isReadFileCall(ts, sourceFile, n.initializer, readFileAliases);
        if (readInfo.isRead) {
          if (isProjectSourceReadArg(readInfo.pathArgText)) {
            rawSourceVars.add(n.name.text);
          } else {
            rawSourceVars.delete(n.name.text);
          }
        } else if (isMockFactoryExpr(ts, sourceFile, n.initializer)) {
          mockVars.add(n.name.text);
        }
      } else if (
        ts.isBinaryExpression(n) &&
        n.operatorToken?.kind === ts.SyntaxKind.EqualsToken &&
        ts.isIdentifier(n.left)
      ) {
        const readInfo = isReadFileCall(ts, sourceFile, n.right, readFileAliases);
        if (readInfo.isRead) {
          if (isProjectSourceReadArg(readInfo.pathArgText)) {
            rawSourceVars.add(n.left.text);
          } else {
            rawSourceVars.delete(n.left.text);
          }
        } else if (isMockFactoryExpr(ts, sourceFile, n.right)) {
          mockVars.add(n.left.text);
        }
      }
      ts.forEachChild(n, inspectSetupNode);
    };

    for (const stmt of statements) {
      if (ts.isVariableStatement(stmt)) {
        for (const decl of stmt.declarationList.declarations) {
          if (ts.isIdentifier(decl.name) && decl.initializer) {
            const readInfo = isReadFileCall(ts, sourceFile, decl.initializer, readFileAliases);
            if (readInfo.isRead) {
              if (isProjectSourceReadArg(readInfo.pathArgText)) {
                rawSourceVars.add(decl.name.text);
              } else {
                rawSourceVars.delete(decl.name.text);
              }
            } else if (isMockFactoryExpr(ts, sourceFile, decl.initializer)) {
              mockVars.add(decl.name.text);
            }
          }
        }
      } else if (
        ts.isExpressionStatement(stmt) &&
        ts.isCallExpression(stmt.expression)
      ) {
        const callee = getCalleeFullName(ts, sourceFile, stmt.expression.expression);
        if (callee === 'beforeAll' || callee === 'beforeEach') {
          const hookCb = stmt.expression.arguments?.[0];
          if (hookCb && (ts.isArrowFunction(hookCb) || ts.isFunctionExpression(hookCb))) {
            inspectSetupNode(hookCb);
          }
        }
      }
    }
  };

  const inspectTestCallback = (
    cbNode: any,
    inheritedRawSourceVars: ReadonlySet<string>,
    inheritedMockVars: ReadonlySet<string>
  ): void => {
    const localRawSourceVars = new Set<string>(inheritedRawSourceVars);
    const scopedVars = new Set<string>();
    const astParsedVars = new Set<string>();
    const mockVars = new Set<string>(inheritedMockVars);
    const mockDerivedVars = new Set<string>();
    let hasAstParserCall = false;

    // Pass 1: collect local raw source reads, AST parser usage, mock variables, and derived variables
    const collectVars = (n: any): void => {
      if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
        const varName = n.name.text;
        const readInfo = isReadFileCall(ts, sourceFile, n.initializer, readFileAliases);
        if (readInfo.isRead) {
          if (isProjectSourceReadArg(readInfo.pathArgText)) {
            localRawSourceVars.add(varName);
          } else {
            localRawSourceVars.delete(varName);
          }
        } else {
          // If a variable slices/scopes a raw source var, mark as scoped
          const initText = n.initializer.getText(sourceFile);
          if (/\.\s*(?:slice|substring|match|split)\s*\(/.test(initText)) {
            scopedVars.add(varName);
          }
          if (isMockFactoryExpr(ts, sourceFile, n.initializer)) {
            mockVars.add(varName);
          }
        }
      }
      if (ts.isCallExpression(n)) {
        const fullCallee = getCalleeFullName(ts, sourceFile, n.expression);
        if (AST_PARSER_CALLEE_RE.test(fullCallee)) {
          hasAstParserCall = true;
          for (const arg of n.arguments ?? []) {
            const root = getRootIdentifier(ts, arg);
            if (root) astParsedVars.add(root);
          }
        }
        if (ts.isPropertyAccessExpression(n.expression)) {
          const prop = n.expression.name.text;
          if (
            prop === 'mockReturnValue' ||
            prop === 'mockResolvedValue' ||
            prop === 'mockReturnValueOnce' ||
            prop === 'mockResolvedValueOnce'
          ) {
            const root = getRootIdentifier(ts, n.expression.expression);
            if (root && !BUILTIN_HELPER_CALLEES.has(root)) {
              mockVars.add(root);
            }
          }
        }
      }
      ts.forEachChild(n, collectVars);
    };
    collectVars(cbNode);

    // Collect variables directly assigned (or destructured) from calling a mock variable
    if (mockVars.size > 0) {
      const collectMockDerived = (n: any): void => {
        if (ts.isVariableDeclaration(n) && n.initializer) {
          let init = n.initializer;
          while (init && (ts.isAwaitExpression(init) || ts.isParenthesizedExpression(init))) {
            init = init.expression;
          }
          if (init && ts.isCallExpression(init)) {
            const root = getRootIdentifier(ts, init.expression);
            if (root && mockVars.has(root)) {
              collectBoundIdentifiers(ts, n.name, mockDerivedVars);
            }
          }
        }
        ts.forEachChild(n, collectMockDerived);
      };
      collectMockDerived(cbNode);
    }

    const isUnscopedRawSourceExpr = (expr: any): { matched: boolean; label: string } => {
      if (!expr) return { matched: false, label: '' };
      if (ts.isIdentifier(expr)) {
        if (
          localRawSourceVars.has(expr.text) &&
          !scopedVars.has(expr.text) &&
          !astParsedVars.has(expr.text)
        ) {
          return { matched: true, label: expr.text };
        }
        return { matched: false, label: '' };
      }
      const inlineRead = isReadFileCall(ts, sourceFile, expr, readFileAliases);
      if (inlineRead.isRead && isProjectSourceReadArg(inlineRead.pathArgText)) {
        return { matched: true, label: inlineRead.pathArgText.slice(0, 60) };
      }
      return { matched: false, label: '' };
    };

    // Pass 2: inspect expect() assertions and non-mocked unit invocations
    let reportedWholeFileInBlock = false;
    let expectCount = 0;
    let mockOnlyExpectCount = 0;
    let hasNonMockedUnitCall = false;
    let firstMockExpectNode: any = null;

    const inspectNodes = (n: any): void => {
      // Check for whole-file substring/regex assertions on unscoped raw source vars or inline readFileSync calls
      if (!reportedWholeFileInBlock) {
        const expectInfo = isExpectChainCall(ts, sourceFile, n);
        if (expectInfo.isExpect && !expectInfo.isNegated && expectInfo.expectCall) {
          const actualArg = expectInfo.expectCall.arguments?.[0];
          const matcher = expectInfo.matcherName ?? '';

          // Case A: expect(src).toContain('onClick') or expect(readFileSync('src/auth.ts')).toMatch(/auth/)
          const directSource = isUnscopedRawSourceExpr(actualArg);
          if (
            directSource.matched &&
            !(hasAstParserCall && ts.isIdentifier(actualArg) && astParsedVars.has(actualArg.text)) &&
            (matcher === 'toContain' || matcher === 'toMatch')
          ) {
            const matcherArgText = expectInfo.matcherArgs[0]?.getText(sourceFile) ?? '';
            if (SECURITY_OR_HANDLER_KEYWORD_RE.test(matcherArgText)) {
              reportedWholeFileInBlock = true;
              hits.push({
                kind: 'whole-file-substring',
                line: lineOf(n),
                evidence: n.getText(sourceFile).slice(0, 140),
                detail: `Test reads raw source (${directSource.label}) and asserts whole-file .${matcher}(${matcherArgText}) without AST or block scoping — passes falsely if the target handler is deleted while a sibling line still contains the token.`
              });
            }
          }

          // Case B: expect(src.includes('onClick')).toBe(true) / .toBeTruthy()
          if (
            !reportedWholeFileInBlock &&
            actualArg &&
            ts.isCallExpression(actualArg) &&
            ts.isPropertyAccessExpression(actualArg.expression) &&
            actualArg.expression.name.text === 'includes' &&
            ((matcher === 'toBe' && expectInfo.matcherArgs[0]?.getText(sourceFile) === 'true') ||
              matcher === 'toBeTruthy')
          ) {
            const targetSource = isUnscopedRawSourceExpr(actualArg.expression.expression);
            const needleText = actualArg.arguments?.[0]?.getText(sourceFile) ?? '';
            if (targetSource.matched && SECURITY_OR_HANDLER_KEYWORD_RE.test(needleText)) {
              reportedWholeFileInBlock = true;
              hits.push({
                kind: 'whole-file-substring',
                line: lineOf(n),
                evidence: n.getText(sourceFile).slice(0, 140),
                detail: `Test asserts whole-file ${targetSource.label}.includes(${needleText}) without AST or block scoping — passes falsely when unrelated sibling lines match.`
              });
            }
          }
        }
      }

      // Check circular mock-only test signals
      if (mockVars.size > 0) {
        if (ts.isNewExpression(n)) {
          const root = getRootIdentifier(ts, n.expression);
          if (root && !BUILTIN_HELPER_CALLEES.has(root) && !mockVars.has(root)) {
            hasNonMockedUnitCall = true;
          }
        }
        if (ts.isCallExpression(n)) {
          const expectInfo = isExpectChainCall(ts, sourceFile, n);
          if (expectInfo.isExpect && expectInfo.expectCall) {
            expectCount++;
            if (!firstMockExpectNode) firstMockExpectNode = n;
            const actualArg = expectInfo.expectCall.arguments?.[0];
            const actualRoot = getRootIdentifier(ts, actualArg);
            if (actualRoot && (mockVars.has(actualRoot) || mockDerivedVars.has(actualRoot))) {
              mockOnlyExpectCount++;
            }
          } else {
            const fullCallee = getCalleeFullName(ts, sourceFile, n.expression);
            const root = getRootIdentifier(ts, n.expression);
            const isExpectMatcherOuter =
              ts.isPropertyAccessExpression(n.expression) &&
              fullCallee.startsWith('expect(');
            const isMockMethod =
              root !== undefined &&
              (mockVars.has(root) || mockDerivedVars.has(root));
            const isBuiltinOrRunner =
              root !== undefined && BUILTIN_HELPER_CALLEES.has(root);
            if (!isExpectMatcherOuter && !isMockMethod && !isBuiltinOrRunner) {
              hasNonMockedUnitCall = true;
            }
          }
        }
      }

      ts.forEachChild(n, inspectNodes);
    };
    inspectNodes(cbNode);

    if (
      mockVars.size > 0 &&
      expectCount > 0 &&
      mockOnlyExpectCount === expectCount &&
      !hasNonMockedUnitCall &&
      firstMockExpectNode
    ) {
      hits.push({
        kind: 'circular-mock-only',
        line: lineOf(firstMockExpectNode),
        evidence: firstMockExpectNode.getText(sourceFile).slice(0, 140),
        detail:
          'Circular mock-only test: every expect() in this test block solely asserts on values returned by vi.fn()/jest.fn() mocks without invoking any non-mocked unit under test.'
      });
    }
  };

  const topLevelRawSourceVars = new Set<string>();
  const topLevelMockVars = new Set<string>();
  collectScopeDeclarations(sourceFile.statements, topLevelRawSourceVars, topLevelMockVars);

  const walk = (
    node: any,
    inheritedRawSourceVars: ReadonlySet<string>,
    inheritedMockVars: ReadonlySet<string>
  ): void => {
    if (ts.isCallExpression(node)) {
      const callee = getCalleeFullName(ts, sourceFile, node.expression);
      if (callee === 'describe') {
        const cb = node.arguments?.[1];
        if (cb && (ts.isArrowFunction(cb) || ts.isFunctionExpression(cb))) {
          const nextRaw = new Set<string>(inheritedRawSourceVars);
          const nextMocks = new Set<string>(inheritedMockVars);
          if (cb.body && ts.isBlock(cb.body) && Array.isArray(cb.body.statements)) {
            collectScopeDeclarations(cb.body.statements, nextRaw, nextMocks);
          }
          ts.forEachChild(cb, (child: any) => walk(child, nextRaw, nextMocks));
          return;
        }
      }
      if (callee === 'it' || callee === 'test') {
        const cb = node.arguments?.[1];
        if (cb && (ts.isArrowFunction(cb) || ts.isFunctionExpression(cb))) {
          inspectTestCallback(cb, inheritedRawSourceVars, inheritedMockVars);
          return;
        }
      }
    }
    ts.forEachChild(node, (child: any) => walk(child, inheritedRawSourceVars, inheritedMockVars));
  };
  walk(sourceFile, topLevelRawSourceVars, topLevelMockVars);

  return hits;
}

export const auditor: ProdWeldRepoAuditor = {
  id: 'false-green',
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcPlumb — False-Green Test & CI Gate Hunter',
  description: 'Detects skipped/focused/empty tests, trivial expect(true).toBe(true) assertions, vacuous whole-file substring or circular mock-only tests, and CI workflows that swallow failures.',
  bugClasses: [
    'false-green-test',
    'skipped-test-suite',
    'masked-ci-failure',
    'vacuous-source-substring-test',
    ...testEnvIsolationChecks.bugClasses,
    ...mutationGuardChecks.bugClasses
  ],
  async run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    for (const file of ctx.files) {
      checksEvaluated++;
      const lower = file.relPath.toLowerCase();

      // Test files (never inspect falseGreen.auditor.ts itself)
      if (/\.(?:test|spec)\.(?:ts|tsx|js|jsx|mjs)$/.test(lower)) {
        const text = file.readText();
        const code = getStrippedCode(file, true);
        const skipMatch = SKIP_RE.exec(code);
        if (skipMatch) {
          findings.push({
            id: `false-green-skip-${file.relPath}`,
            auditorId: 'false-green',
            bugClass: 'skipped-test-suite',
            severity: 'P1',
            title: `Skipped/focused/todo test in ${file.relPath}`,
            detail: 'Skipped or focused tests silently hide broken coverage while reporting a green suite.',
            evidence: skipMatch[0],
            filePath: file.relPath,
            line: findLineNumber(text, skipMatch.index),
            recommendation: 'Re-enable and fix the test or remove dead tests with clear rationale.'
          });
        }

        const trivialMatch = TRIVIAL_EXPECT_RE.exec(code);
        if (trivialMatch) {
          findings.push({
            id: `false-green-trivial-${file.relPath}`,
            auditorId: 'false-green',
            bugClass: 'false-green-test',
            severity: 'P0',
            title: `Trivial fake-green assertion in ${file.relPath}`,
            detail: 'Constant-value assertions pass even when application logic is completely broken.',
            evidence: trivialMatch[0],
            filePath: file.relPath,
            line: findLineNumber(text, trivialMatch.index),
            recommendation: 'Replace constant assertions with real behavioral assertions against production code.'
          });
        }

        const emptyMatch = EMPTY_TEST_RE.exec(code);
        if (emptyMatch) {
          findings.push({
            id: `false-green-empty-${file.relPath}`,
            auditorId: 'false-green',
            bugClass: 'false-green-test',
            severity: 'P1',
            title: `Empty test body in ${file.relPath}`,
            detail: 'A test block with no body or assertions passes trivially without verifying anything.',
            evidence: emptyMatch[0].slice(0, 80),
            filePath: file.relPath,
            line: findLineNumber(text, emptyMatch.index),
            recommendation: 'Implement real assertions for the behavior described by the test.'
          });
        }

        const vacuousHits = detectVacuousTestsAst(file.relPath, text);
        for (const hit of vacuousHits) {
          findings.push({
            id: `false-green-vacuous-${hit.kind}-${file.relPath}-${hit.line}`,
            auditorId: 'false-green',
            bugClass: 'vacuous-source-substring-test',
            severity: 'P1',
            title:
              hit.kind === 'whole-file-substring'
                ? `Vacuous whole-file source substring test in ${file.relPath}`
                : `Circular mock-only test in ${file.relPath}`,
            detail: hit.detail,
            evidence: hit.evidence,
            filePath: file.relPath,
            line: hit.line,
            proofTier: 'AST_VERIFIED',
            proofBasis:
              hit.kind === 'whole-file-substring'
                ? 'AST confirmed raw source file read asserted via whole-file substring/regex match without node or block scoping.'
                : 'AST confirmed all expect() assertions solely verify vi.fn()/jest.fn() mock return values with zero non-mocked unit invocations.',
            signalTier: 'hygiene',
            recommendation:
              hit.kind === 'whole-file-substring'
                ? 'Parse the target AST node or extract the exact function/JSX element block before asserting, or execute the unit behaviorally.'
                : 'Invoke the real production function or component under test and assert on its observable output or side effects.'
          });
        }
      }

      // GitHub Actions CI workflows
      if (lower.startsWith('.github/workflows/') && (lower.endsWith('.yml') || lower.endsWith('.yaml'))) {
        const text = file.readText();
        const maskMatch = CI_MASK_RE.exec(text);
        if (maskMatch) {
          findings.push({
            id: `false-green-ci-${file.relPath}`,
            auditorId: 'false-green',
            bugClass: 'masked-ci-failure',
            severity: 'P0',
            title: `CI workflow swallows failures in ${file.relPath}`,
            detail: 'Using "|| true" or "continue-on-error: true" allows broken builds, failing tests, or security issues to merge green.',
            evidence: maskMatch[0],
            filePath: file.relPath,
            line: findLineNumber(text, maskMatch.index),
            recommendation: 'Remove error masking so CI gates fail loudly on real regressions.'
          });
        }
      }
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    const hostOut = {
      status: (hasFail ? 'FAIL' : 'PASS') as 'FAIL' | 'PASS',
      checksEvaluated: Math.max(checksEvaluated, 1),
      findings
    };
    const envOut = await testEnvIsolationChecks.run(ctx);
    const mutOut = await mutationGuardChecks.run(ctx);
    return mergeRepoAuditorOutputs('false-green', [
      {
        output: hostOut,
        bugClasses: ['false-green-test', 'skipped-test-suite', 'masked-ci-failure', 'vacuous-source-substring-test']
      },
      { output: envOut, bugClasses: testEnvIsolationChecks.bugClasses },
      { output: mutOut, bugClasses: mutationGuardChecks.bugClasses }
    ]);
  }
};
