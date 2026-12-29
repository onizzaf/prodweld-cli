import { createRequire } from 'node:module';
import path from 'node:path';

export interface ParsedSourceFile {
  sourceFile: any;
  ts: any;
}

export interface ImportedSymbolInfo {
  moduleSpecifier: string;
  importedName: string;
}

export interface CallExpressionMatch {
  callee: string;
  line: number;
  text: string;
  argsText: string[];
  argCount: number;
  node?: any;
}

export interface EventListenerMatch {
  target: string;
  eventName: string;
  handlerText: string;
  handlerName?: string;
  line: number;
}

export interface PropertyAssignmentMatch {
  prop: string;
  valueText: string;
  line: number;
}

export interface TaintedSinkMatch {
  callee: string;
  line: number;
  text: string;
  taintedArg: string;
  sourceExpr: string;
  argIndex?: number;
}

export interface UnsafeDomSinkMatch {
  property: string;
  line: number;
  text: string;
}

let cachedTs: any | null | undefined;

function loadTypeScript(): any | null {
  if (cachedTs !== undefined) {
    return cachedTs;
  }
  try {
    const req = createRequire(import.meta.url);
    const mod = req('typescript');
    cachedTs = mod && typeof mod.createSourceFile === 'function' ? mod : null;
  } catch {
    cachedTs = null;
  }
  return cachedTs;
}

export function isTypeScriptAstAvailable(): boolean {
  return loadTypeScript() !== null;
}

function resolveScriptKind(ts: any, filePath: string): number {
  const ext = path.extname(filePath).toLowerCase();
  if (ext === '.tsx') return ts.ScriptKind.TSX;
  if (ext === '.jsx') return ts.ScriptKind.JSX;
  if (ext === '.js' || ext === '.mjs' || ext === '.cjs') return ts.ScriptKind.JS;
  if (ext === '.json') return ts.ScriptKind.JSON;
  return ts.ScriptKind.TS;
}

export function parseSourceFile(filePath: string, code: string): ParsedSourceFile | null {
  const ts = loadTypeScript();
  if (!ts) return null;
  try {
    const scriptKind = resolveScriptKind(ts, filePath);
    const sourceFile = ts.createSourceFile(
      filePath,
      code,
      ts.ScriptTarget.Latest,
      true,
      scriptKind
    );
    return { sourceFile, ts };
  } catch {
    return null;
  }
}

function getLineNumber(sourceFile: any, node: any): number {
  const pos = node.getStart(sourceFile);
  return sourceFile.getLineAndCharacterOfPosition(pos).line + 1;
}

function extractStringLiteralValue(ts: any, node: any): string | undefined {
  if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
    return node.text;
  }
  return undefined;
}

function extractCalleeText(ts: any, sourceFile: any, expr: any): string {
  if (ts.isIdentifier(expr)) {
    return expr.text;
  }
  if (ts.isPropertyAccessExpression(expr)) {
    return `${extractCalleeText(ts, sourceFile, expr.expression)}.${expr.name.text}`;
  }
  if (ts.isElementAccessExpression(expr) && expr.argumentExpression) {
    const key = extractStringLiteralValue(ts, expr.argumentExpression);
    if (key !== undefined) {
      return `${extractCalleeText(ts, sourceFile, expr.expression)}.${key}`;
    }
  }
  return expr.getText(sourceFile).replace(/\s+/g, '');
}

function resolveImportedSymbolsFromParsed(
  parsed: ParsedSourceFile
): Map<string, ImportedSymbolInfo> {
  const { ts, sourceFile } = parsed;
  const result = new Map<string, ImportedSymbolInfo>();

  const visit = (node: any): void => {
    // ESM imports: import Foo, { Bar as Baz } from 'mod'; import * as ns from 'mod';
    if (ts.isImportDeclaration(node) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) {
      const moduleSpecifier = node.moduleSpecifier.text;
      const clause = node.importClause;
      if (clause && !clause.isTypeOnly) {
        if (clause.name) {
          result.set(clause.name.text, { moduleSpecifier, importedName: 'default' });
        }
        const bindings = clause.namedBindings;
        if (bindings) {
          if (ts.isNamespaceImport(bindings)) {
            result.set(bindings.name.text, { moduleSpecifier, importedName: '*' });
          } else if (ts.isNamedImports(bindings)) {
            for (const element of bindings.elements) {
              if (element.isTypeOnly) continue;
              const importedName = element.propertyName ? element.propertyName.text : element.name.text;
              result.set(element.name.text, { moduleSpecifier, importedName });
            }
          }
        }
      }
      return;
    }

    // CommonJS require: const x = require('mod'); const { A: B, C } = require('mod');
    if (ts.isVariableDeclaration(node) && node.initializer && ts.isCallExpression(node.initializer)) {
      const init = node.initializer;
      if (
        ts.isIdentifier(init.expression) &&
        init.expression.text === 'require' &&
        init.arguments.length >= 1
      ) {
        const modSpec = extractStringLiteralValue(ts, init.arguments[0]);
        if (modSpec !== undefined) {
          if (ts.isIdentifier(node.name)) {
            result.set(node.name.text, { moduleSpecifier: modSpec, importedName: 'default' });
          } else if (ts.isObjectBindingPattern(node.name)) {
            for (const elem of node.name.elements) {
              if (!ts.isIdentifier(elem.name)) continue;
              const localName = elem.name.text;
              let importedName = localName;
              if (elem.propertyName) {
                if (ts.isIdentifier(elem.propertyName)) {
                  importedName = elem.propertyName.text;
                } else {
                  const strProp = extractStringLiteralValue(ts, elem.propertyName);
                  if (strProp !== undefined) importedName = strProp;
                }
              }
              result.set(localName, { moduleSpecifier: modSpec, importedName });
            }
          }
        }
      }
    }

    ts.forEachChild(node, visit);
  };

  visit(sourceFile);
  return result;
}

export function resolveImportedSymbols(
  code: string,
  filePath = 'module.ts'
): Map<string, ImportedSymbolInfo> {
  const parsed = parseSourceFile(filePath, code);
  if (!parsed) return new Map();
  return resolveImportedSymbolsFromParsed(parsed);
}

export function findCallExpressions(
  code: string,
  calleeNames: readonly string[],
  filePath = 'module.ts'
): CallExpressionMatch[] {
  if (calleeNames.length === 0) return [];
  const parsed = parseSourceFile(filePath, code);
  if (!parsed) return [];
  const { ts, sourceFile } = parsed;

  const targetSet = new Set(calleeNames);
  const imports = resolveImportedSymbolsFromParsed(parsed);
  const matches: CallExpressionMatch[] = [];

  const matchCallee = (expr: any): string | undefined => {
    const fullText = extractCalleeText(ts, sourceFile, expr);
    if (targetSet.has(fullText)) {
      return fullText;
    }

    // Direct identifier aliased via import/require
    if (ts.isIdentifier(expr)) {
      const sym = imports.get(expr.text);
      if (sym && sym.importedName !== '*' && sym.importedName !== 'default' && targetSet.has(sym.importedName)) {
        return sym.importedName;
      }
      return undefined;
    }

    // Chained or member access: res.setHeader(...) / ns.execSync(...) / window.addEventListener(...)
    if (ts.isPropertyAccessExpression(expr) || ts.isElementAccessExpression(expr)) {
      const propName = ts.isPropertyAccessExpression(expr)
        ? expr.name.text
        : extractStringLiteralValue(ts, expr.argumentExpression);
      if (propName && targetSet.has(propName)) {
        return fullText;
      }

      // Namespace or default import alias on receiver: cp.execSync when target is "execSync" or "module.execSync"
      if (ts.isIdentifier(expr.expression) && propName) {
        const sym = imports.get(expr.expression.text);
        if (sym) {
          const qualified = `${sym.moduleSpecifier}.${propName}`;
          if (targetSet.has(qualified) || targetSet.has(propName)) {
            return fullText;
          }
        }
      }
    }

    return undefined;
  };

  const visit = (node: any): void => {
    if (ts.isCallExpression(node)) {
      const matchedCallee = matchCallee(node.expression);
      if (matchedCallee !== undefined) {
        matches.push({
          callee: matchedCallee,
          line: getLineNumber(sourceFile, node),
          text: node.getText(sourceFile),
          argsText: node.arguments.map((arg: any) => arg.getText(sourceFile)),
          argCount: node.arguments.length,
          node
        });
      }
    }
    ts.forEachChild(node, visit);
  };

  visit(sourceFile);
  return matches;
}

const LISTENER_METHODS = new Set(['addEventListener', 'on', 'once']);

export function findEventListeners(
  code: string,
  eventNames: readonly string[],
  filePath = 'module.ts'
): EventListenerMatch[] {
  if (eventNames.length === 0) return [];
  const parsed = parseSourceFile(filePath, code);
  if (!parsed) return [];
  const { ts, sourceFile } = parsed;

  const eventSet = new Set(eventNames);
  const declaredHandlers = new Map<string, string>();

  const collectHandlers = (node: any): void => {
    if (ts.isFunctionDeclaration(node) && node.name) {
      declaredHandlers.set(node.name.text, node.getText(sourceFile));
    } else if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.initializer &&
      (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))
    ) {
      declaredHandlers.set(node.name.text, node.initializer.getText(sourceFile));
    } else if (ts.isMethodDeclaration(node) && node.name && ts.isIdentifier(node.name)) {
      declaredHandlers.set(node.name.text, node.getText(sourceFile));
    }
    ts.forEachChild(node, collectHandlers);
  };

  collectHandlers(sourceFile);

  const matches: EventListenerMatch[] = [];

  const visit = (node: any): void => {
    if (ts.isCallExpression(node) && node.arguments.length >= 2) {
      const expr = node.expression;
      let target: string | undefined;
      let methodName: string | undefined;

      if (ts.isPropertyAccessExpression(expr)) {
        methodName = expr.name.text;
        target = extractCalleeText(ts, sourceFile, expr.expression);
      } else if (ts.isIdentifier(expr)) {
        methodName = expr.text;
        target = 'global';
      }

      if (methodName && LISTENER_METHODS.has(methodName) && target !== undefined) {
        const eventName = extractStringLiteralValue(ts, node.arguments[0]);
        if (eventName !== undefined && eventSet.has(eventName)) {
          const handlerArg = node.arguments[1];
          let handlerName: string | undefined;
          let handlerText: string;

          if (ts.isIdentifier(handlerArg)) {
            const name: string = handlerArg.text;
            handlerName = name;
            handlerText = declaredHandlers.get(name) ?? handlerArg.getText(sourceFile);
          } else if (ts.isPropertyAccessExpression(handlerArg)) {
            const name: string = handlerArg.name.text;
            handlerName = name;
            handlerText = declaredHandlers.get(name) ?? handlerArg.getText(sourceFile);
          } else if (ts.isFunctionExpression(handlerArg) && handlerArg.name) {
            handlerName = handlerArg.name.text;
            handlerText = handlerArg.getText(sourceFile);
          } else {
            handlerText = handlerArg.getText(sourceFile);
          }

          matches.push({
            target,
            eventName,
            handlerText,
            ...(handlerName !== undefined ? { handlerName } : {}),
            line: getLineNumber(sourceFile, node)
          });
        }
      }
    }
    ts.forEachChild(node, visit);
  };

  visit(sourceFile);
  return matches;
}

function extractPropertyName(ts: any, nameNode: any): string | undefined {
  if (!nameNode) return undefined;
  if (ts.isIdentifier(nameNode)) return nameNode.text;
  if (ts.isStringLiteral(nameNode) || ts.isNoSubstitutionTemplateLiteral(nameNode)) {
    return nameNode.text;
  }
  if (ts.isNumericLiteral(nameNode)) return nameNode.text;
  return undefined;
}

export function findPropertyAssignments(
  code: string,
  propNames: readonly string[],
  filePath = 'module.ts'
): PropertyAssignmentMatch[] {
  if (propNames.length === 0) return [];
  const parsed = parseSourceFile(filePath, code);
  if (!parsed) return [];
  const { ts, sourceFile } = parsed;

  const targetSet = new Set(propNames);
  const matches: PropertyAssignmentMatch[] = [];

  const visit = (node: any): void => {
    if (ts.isPropertyAssignment(node)) {
      const prop = extractPropertyName(ts, node.name);
      if (prop !== undefined && targetSet.has(prop)) {
        matches.push({
          prop,
          valueText: node.initializer.getText(sourceFile),
          line: getLineNumber(sourceFile, node)
        });
      }
    } else if (ts.isShorthandPropertyAssignment(node)) {
      const prop = node.name.text;
      if (targetSet.has(prop)) {
        matches.push({
          prop,
          valueText: prop,
          line: getLineNumber(sourceFile, node)
        });
      }
    } else if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isPropertyAccessExpression(node.left)
    ) {
      const prop = node.left.name.text;
      if (targetSet.has(prop)) {
        matches.push({
          prop,
          valueText: node.right.getText(sourceFile),
          line: getLineNumber(sourceFile, node)
        });
      }
    }

    ts.forEachChild(node, visit);
  };

  visit(sourceFile);
  return matches;
}

const UNTRUSTED_SOURCE_TEXT_RE =
  /\b(?:req|request)\.(?:query|body|params|headers)\b|\bsearchParams\.get\s*\(|\bc\.req\.(?:query|param|header|json|text)\s*\(/;
const SANITIZER_WRAPPER_RE =
  /\b(?:path\.basename|basename|DOMPurify\.sanitize|sanitizeHtml|escapeHtml|encodeURIComponent|Number|parseInt|parseFloat|Boolean|ALLOWED(?:_HOSTS|_ORIGINS)?\.has)\s*\(/;
const GUARD_CHECK_IN_TEXT_RE =
  /\b(?:ALLOWED(?:_HOSTS|_ORIGINS|_FILES)?\.has|isAllowed(?:Redirect|Url|Host)|validate(?:OutboundUrl|Redirect|Path))\s*\(/i;

function buildExtraSanitizerCallRe(extraSanitizers?: readonly string[]): RegExp | null {
  if (!extraSanitizers || extraSanitizers.length === 0) return null;
  const escaped = extraSanitizers
    .map((s) => s.trim())
    .filter((s) => /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(s))
    .map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  if (escaped.length === 0) return null;
  return new RegExp(`\\b(?:${escaped.join('|')})\\s*\\(`);
}

/**
 * Lightweight intra-file TypeScript AST taint tracker:
 * Resolves local variables derived from untrusted HTTP input (`req.query.*`, `req.body.*`,
 * `req.params.*`, `searchParams.get(...)`, Hono `c.req.*`) through up to 3 hops of variable
 * bindings unless sanitized by a recognized sanitizer/guard (including cross-file imported
 * sanitizers propagated from ArcContext).
 */
export function findTaintedVariableBindings(
  code: string,
  filePath = 'module.ts',
  extraSanitizers?: readonly string[]
): Map<string, string> {
  const parsed = parseSourceFile(filePath, code);
  if (!parsed) return new Map();
  const { ts, sourceFile } = parsed;
  const extraSanitizerRe = buildExtraSanitizerCallRe(extraSanitizers);

  const tainted = new Map<string, string>();
  const declarations: Array<{ name: string; initText: string }> = [];

  const collect = (node: any): void => {
    if (ts.isVariableDeclaration(node) && node.initializer) {
      const initText = node.initializer.getText(sourceFile);
      if (ts.isIdentifier(node.name)) {
        declarations.push({ name: node.name.text, initText });
      } else if (ts.isObjectBindingPattern(node.name)) {
        for (const el of node.name.elements) {
          if (ts.isIdentifier(el.name)) {
            declarations.push({ name: el.name.text, initText });
          }
        }
      }
    }
    ts.forEachChild(node, collect);
  };
  collect(sourceFile);

  const isSanitizedExpr = (expr: string): boolean =>
    SANITIZER_WRAPPER_RE.test(expr) || Boolean(extraSanitizerRe && extraSanitizerRe.test(expr));

  // Pass 1: direct sources
  for (const d of declarations) {
    if (UNTRUSTED_SOURCE_TEXT_RE.test(d.initText) && !isSanitizedExpr(d.initText)) {
      tainted.set(d.name, d.initText.slice(0, 80));
    }
  }

  // Pass 2-3: propagate through path.join / template / string concat bindings
  for (let pass = 0; pass < 2; pass++) {
    for (const d of declarations) {
      if (tainted.has(d.name)) continue;
      if (isSanitizedExpr(d.initText)) continue;
      for (const [varName, origin] of tainted.entries()) {
        const refRe = new RegExp(`\\b${varName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`);
        if (refRe.test(d.initText)) {
          tainted.set(d.name, origin);
          break;
        }
      }
    }
  }

  return tainted;
}

function extractGuardTargets(
  ts: any,
  sourceFile: any,
  exprNode: any,
  guardRe: RegExp
): string[] {
  const targets: string[] = [];
  const visit = (n: any): void => {
    if (ts.isCallExpression(n)) {
      const calleeText = extractCalleeText(ts, sourceFile, n.expression);
      const callText = `${calleeText}(`;
      if (guardRe.test(callText)) {
        for (const arg of n.arguments) {
          targets.push(arg.getText(sourceFile));
        }
      }
    }
    ts.forEachChild(n, visit);
  };
  visit(exprNode);
  return targets;
}

function guardTargetMatchesArg(guardTargets: readonly string[], candidateExprs: readonly string[]): boolean {
  for (const g of guardTargets) {
    const gNorm = g.replace(/\s+/g, '');
    for (const c of candidateExprs) {
      const cNorm = c.replace(/\s+/g, '');
      if (!cNorm) continue;
      if (gNorm === cNorm || gNorm.includes(cNorm) || cNorm.includes(gNorm)) {
        return true;
      }
      const identMatch = /\b([A-Za-z_$][A-Za-z0-9_$]*)\b/.exec(c);
      if (identMatch?.[1] && !/^(?:req|request|res|response|ctx|c|url|searchParams|body|query|params)$/.test(identMatch[1])) {
        const idRe = new RegExp(`\\b${identMatch[1].replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`);
        if (idRe.test(g)) return true;
      }
    }
  }
  return false;
}

function statementExitsEarly(ts: any, stmt: any): boolean {
  if (!stmt) return false;
  if (ts.isReturnStatement(stmt) || ts.isThrowStatement(stmt)) return true;
  if (ts.isBlock(stmt)) {
    return stmt.statements.some((s: any) => ts.isReturnStatement(s) || ts.isThrowStatement(s));
  }
  return false;
}

function isCallNodeGuardedByEnclosingOrPreceding(
  ts: any,
  sourceFile: any,
  callNode: any,
  candidateExprs: readonly string[],
  extraSanitizerRe: RegExp | null
): boolean {
  const combinedCheck = (text: string): boolean =>
    GUARD_CHECK_IN_TEXT_RE.test(text) || Boolean(extraSanitizerRe && extraSanitizerRe.test(text));

  let cur: any = callNode;
  while (cur && cur.parent) {
    const parent = cur.parent;

    // 1. Inside `if (guard(x)) { ... sink(x) ... }`
    if (ts.isIfStatement(parent) && parent.thenStatement === cur) {
      const condText = parent.expression.getText(sourceFile);
      if (combinedCheck(condText)) {
        const targets = [
          ...extractGuardTargets(ts, sourceFile, parent.expression, GUARD_CHECK_IN_TEXT_RE),
          ...(extraSanitizerRe ? extractGuardTargets(ts, sourceFile, parent.expression, extraSanitizerRe) : [])
        ];
        if (guardTargetMatchesArg(targets, candidateExprs)) return true;
      }
    }

    // 2. Inside `guard(x) ? sink(x) : fallback`
    if (ts.isConditionalExpression(parent) && parent.whenTrue === cur) {
      const condText = parent.condition.getText(sourceFile);
      if (combinedCheck(condText)) {
        const targets = [
          ...extractGuardTargets(ts, sourceFile, parent.condition, GUARD_CHECK_IN_TEXT_RE),
          ...(extraSanitizerRe ? extractGuardTargets(ts, sourceFile, parent.condition, extraSanitizerRe) : [])
        ];
        if (guardTargetMatchesArg(targets, candidateExprs)) return true;
      }
    }

    // 3. Inside `guard(x) && sink(x)`
    if (
      ts.isBinaryExpression(parent) &&
      parent.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken &&
      parent.right === cur
    ) {
      const leftText = parent.left.getText(sourceFile);
      if (combinedCheck(leftText)) {
        const targets = [
          ...extractGuardTargets(ts, sourceFile, parent.left, GUARD_CHECK_IN_TEXT_RE),
          ...(extraSanitizerRe ? extractGuardTargets(ts, sourceFile, parent.left, extraSanitizerRe) : [])
        ];
        if (guardTargetMatchesArg(targets, candidateExprs)) return true;
      }
    }

    // 4. Preceding statement in same block/sourceFile:
    //    `if (!guard(x)) return/throw;` OR `assertGuard(x);`
    if ((ts.isBlock(parent) || ts.isSourceFile(parent)) && Array.isArray(parent.statements)) {
      const idx = parent.statements.indexOf(cur);
      if (idx > 0) {
        for (let i = 0; i < idx; i++) {
          const prevStmt = parent.statements[i];
          if (ts.isIfStatement(prevStmt) && statementExitsEarly(ts, prevStmt.thenStatement)) {
            const condText = prevStmt.expression.getText(sourceFile);
            if (combinedCheck(condText)) {
              const targets = [
                ...extractGuardTargets(ts, sourceFile, prevStmt.expression, GUARD_CHECK_IN_TEXT_RE),
                ...(extraSanitizerRe
                  ? extractGuardTargets(ts, sourceFile, prevStmt.expression, extraSanitizerRe)
                  : [])
              ];
              if (guardTargetMatchesArg(targets, candidateExprs)) return true;
            }
          } else if (ts.isExpressionStatement(prevStmt)) {
            const stmtText = prevStmt.expression.getText(sourceFile);
            if (extraSanitizerRe && extraSanitizerRe.test(stmtText)) {
              const targets = extractGuardTargets(ts, sourceFile, prevStmt.expression, extraSanitizerRe);
              if (guardTargetMatchesArg(targets, candidateExprs)) return true;
            }
          }
        }
      }
    }

    cur = parent;
  }

  return false;
}

/**
 * Finds calls to any of `calleeNames` where an argument is directly untrusted OR references
 * a tainted local variable tracked by `findTaintedVariableBindings`, excluding arguments
 * guarded by allowlists or sanitizers (including cross-file sanitizers from ArcContext).
 */
export function findTaintedSinkCalls(
  code: string,
  calleeNames: readonly string[],
  filePath = 'module.ts',
  extraSanitizers?: readonly string[]
): TaintedSinkMatch[] {
  const parsed = parseSourceFile(filePath, code);
  if (!parsed) return [];
  const calls = findCallExpressions(code, calleeNames, filePath);
  if (calls.length === 0) return [];
  const { ts, sourceFile } = parsed;
  const extraSanitizerRe = buildExtraSanitizerCallRe(extraSanitizers);
  const tainted = findTaintedVariableBindings(code, filePath, extraSanitizers);
  const results: TaintedSinkMatch[] = [];

  for (const call of calls) {
    if (call.argsText.length === 0) continue;

    for (let argIdx = 0; argIdx < call.argsText.length; argIdx++) {
      const argText = call.argsText[argIdx] ?? '';
      if (!argText) continue;

      if (
        SANITIZER_WRAPPER_RE.test(argText) ||
        GUARD_CHECK_IN_TEXT_RE.test(argText) ||
        (extraSanitizerRe && extraSanitizerRe.test(argText))
      ) {
        continue;
      }

      if (UNTRUSTED_SOURCE_TEXT_RE.test(argText)) {
        if (
          call.node &&
          isCallNodeGuardedByEnclosingOrPreceding(
            ts,
            sourceFile,
            call.node,
            [argText],
            extraSanitizerRe
          )
        ) {
          continue;
        }
        results.push({
          callee: call.callee,
          line: call.line,
          text: call.text,
          taintedArg: argText.slice(0, 80),
          sourceExpr: argText.slice(0, 80),
          argIndex: argIdx
        });
        break;
      }

      let matchedVar: { varName: string; origin: string } | null = null;
      for (const [varName, origin] of tainted.entries()) {
        const refRe = new RegExp(`\\b${varName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`);
        if (refRe.test(argText)) {
          matchedVar = { varName, origin };
          break;
        }
      }

      if (matchedVar) {
        if (
          call.node &&
          isCallNodeGuardedByEnclosingOrPreceding(
            ts,
            sourceFile,
            call.node,
            [argText, matchedVar.varName, matchedVar.origin],
            extraSanitizerRe
          )
        ) {
          continue;
        }
        results.push({
          callee: call.callee,
          line: call.line,
          text: call.text,
          taintedArg: matchedVar.varName,
          sourceExpr: matchedVar.origin,
          argIndex: argIdx
        });
        break;
      }
    }
  }

  return results;
}

/**
 * AST-backed DOM HTML sink detector: finds dynamic `.innerHTML = ...` / `.outerHTML = ...`
 * assignments (ignoring comments, static string literals, and DOMPurify/cross-file sanitized expressions).
 */
export function findUnsafeDomHtmlAssignments(
  code: string,
  filePath = 'module.ts',
  extraSanitizers?: readonly string[]
): UnsafeDomSinkMatch[] {
  const parsed = parseSourceFile(filePath, code);
  if (!parsed) return [];
  const { ts, sourceFile } = parsed;
  const extraSanitizerRe = buildExtraSanitizerCallRe(extraSanitizers);
  const matches: UnsafeDomSinkMatch[] = [];

  const visit = (node: any): void => {
    if (
      ts.isBinaryExpression(node) &&
      (node.operatorToken.kind === ts.SyntaxKind.EqualsToken ||
        node.operatorToken.kind === ts.SyntaxKind.PlusEqualsToken) &&
      ts.isPropertyAccessExpression(node.left)
    ) {
      const prop = node.left.name.text;
      if (prop === 'innerHTML' || prop === 'outerHTML') {
        const rhs = node.right;
        const isPureStaticString =
          ts.isStringLiteral(rhs) || ts.isNoSubstitutionTemplateLiteral(rhs);
        const rhsText = rhs.getText(sourceFile);
        const isSanitized =
          /\b(?:DOMPurify\.sanitize|sanitizeHtml|escapeHtml|escapeXml|renderSafeHtml)\s*\(/i.test(rhsText) ||
          Boolean(extraSanitizerRe && extraSanitizerRe.test(rhsText));
        if (!isPureStaticString && !isSanitized) {
          matches.push({
            property: prop,
            line: getLineNumber(sourceFile, node),
            text: node.getText(sourceFile).slice(0, 140)
          });
        }
      }
    }
    ts.forEachChild(node, visit);
  };

  visit(sourceFile);
  return matches;
}
