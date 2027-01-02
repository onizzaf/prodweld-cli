import { AsyncLocalStorage } from 'node:async_hooks';
import path from 'node:path';
// Statically imported so the standalone CLI bundle carries the TypeScript parser itself (only the
// parser APIs such as createSourceFile are used; the type checker is never invoked).
import * as typescriptNamespace from 'typescript';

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
    // CommonJS interop: Node ESM and esbuild expose the module object as `default` (named exports may be absent).
    const ns = typescriptNamespace as unknown as { default?: unknown };
    const mod = (ns.default ?? ns) as { createSourceFile?: unknown } | undefined;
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

interface AstCacheEntry {
  parsed: ParsedSourceFile | null;
  imports?: Map<string, ImportedSymbolInfo>;
  taintedBySanitizers?: Map<string, Map<string, string>>;
}

class AstParseCache {
  private readonly byPath = new Map<string, Map<string, AstCacheEntry>>();
  private totalEntries = 0;
  private readonly maxEntries: number;

  constructor(maxEntries = 2048) {
    this.maxEntries = Math.max(1, maxEntries);
  }

  get(filePath: string, code: string): AstCacheEntry | undefined {
    return this.byPath.get(filePath)?.get(code);
  }

  set(filePath: string, code: string, entry: AstCacheEntry): void {
    const existingByCode = this.byPath.get(filePath);
    if (existingByCode?.has(code)) {
      existingByCode.set(code, entry);
      return;
    }
    if (this.totalEntries >= this.maxEntries) {
      this.evictOldest();
    }
    let byCode = this.byPath.get(filePath);
    if (!byCode) {
      byCode = new Map();
      this.byPath.set(filePath, byCode);
    }
    byCode.set(code, entry);
    this.totalEntries++;
  }

  private evictOldest(): void {
    for (const [fp, byCode] of this.byPath) {
      const oldestCode = byCode.keys().next().value;
      if (oldestCode !== undefined) {
        byCode.delete(oldestCode);
        this.totalEntries--;
        if (byCode.size === 0) {
          this.byPath.delete(fp);
        }
        return;
      }
      this.byPath.delete(fp);
    }
  }

  clear(): void {
    this.byPath.clear();
    this.totalEntries = 0;
  }
}

const astCacheStorage = new AsyncLocalStorage<AstParseCache>();

export function isAstCacheActive(): boolean {
  return astCacheStorage.getStore() !== undefined;
}

/**
 * Activates a run-scoped, bounded AST parse cache via AsyncLocalStorage for the duration
 * of `fn` (sync or async), clearing all retained AST references in `finally`.
 * Concurrent calls receive isolated caches.
 */
export function runWithAstCache<T>(fn: () => T, maxEntries = 2048): T {
  const cache = new AstParseCache(maxEntries);
  return astCacheStorage.run(cache, () => {
    let isPromise = false;
    try {
      const result = fn();
      if (result && typeof (result as { then?: unknown }).then === 'function') {
        isPromise = true;
        return (result as unknown as Promise<unknown>).finally(() => {
          cache.clear();
        }) as unknown as T;
      }
      return result;
    } finally {
      if (!isPromise) {
        cache.clear();
      }
    }
  });
}

function parseSourceFileUncached(
  filePath: string,
  code: string,
  setParentNodes = true
): ParsedSourceFile | null {
  const ts = loadTypeScript();
  if (!ts) return null;
  try {
    const scriptKind = resolveScriptKind(ts, filePath);
    const sourceFile = ts.createSourceFile(
      filePath,
      code,
      ts.ScriptTarget.Latest,
      setParentNodes,
      scriptKind
    );
    return { sourceFile, ts };
  } catch {
    return null;
  }
}

function getOrParseCacheEntry(filePath: string, code: string): AstCacheEntry {
  const cache = astCacheStorage.getStore();
  if (cache) {
    const existing = cache.get(filePath, code);
    if (existing) return existing;
    const entry: AstCacheEntry = { parsed: parseSourceFileUncached(filePath, code, true) };
    cache.set(filePath, code, entry);
    return entry;
  }
  return { parsed: parseSourceFileUncached(filePath, code, true) };
}

export function parseSourceFile(filePath: string, code: string): ParsedSourceFile | null {
  return getOrParseCacheEntry(filePath, code).parsed;
}

/**
 * Lightweight parser for analyzers that track context top-down without reading `node.parent`.
 * Reuses an already-cached AST from `runWithAstCache` when present, otherwise parses with
 * `setParentNodes: false` (~30-35% faster) without polluting the parent-bearing cache.
 */
export function parseSourceFileLight(filePath: string, code: string): ParsedSourceFile | null {
  const cache = astCacheStorage.getStore();
  if (cache) {
    const existing = cache.get(filePath, code);
    if (existing) return existing.parsed;
  }
  return parseSourceFileUncached(filePath, code, false);
}

const STRING_ESCAPE_RISK_RE = /\\(?:u|x|\r|\n|[0-7])|['"`][^'"`\r\n]*\\(?!['"`\\$nrtbfv0])/;

function hasCodeEscapeRisk(code: string): boolean {
  return code.includes('\\') && STRING_ESCAPE_RISK_RE.test(code);
}

function canContainAnyCallee(code: string, calleeNames: readonly string[]): boolean {
  if (!code.includes('(')) return false;
  if (hasCodeEscapeRisk(code)) return true;
  for (const rawName of calleeNames) {
    const dotIdx = rawName.lastIndexOf('.');
    const leaf = dotIdx >= 0 ? rawName.slice(dotIdx + 1) : rawName;
    if (!leaf || /[\s()[\]{}]/.test(leaf)) return true;
    if (code.includes(leaf)) return true;
  }
  return false;
}

function canContainAnyEventListener(code: string, eventNames: readonly string[]): boolean {
  if (!code.includes('(')) return false;
  if (hasCodeEscapeRisk(code)) return true;
  if (!code.includes('addEventListener') && !code.includes('on')) return false;
  for (const ev of eventNames) {
    if (!ev || code.includes(ev)) return true;
  }
  return false;
}

function canContainAnyProperty(code: string, propNames: readonly string[]): boolean {
  if (hasCodeEscapeRisk(code)) return true;
  for (const prop of propNames) {
    if (!prop || code.includes(prop)) return true;
  }
  return false;
}

function canContainUnsafeDomHtml(code: string): boolean {
  if (code.includes('\\u')) return true;
  return code.includes('innerHTML') || code.includes('outerHTML');
}

function normalizeSanitizersKey(extraSanitizers?: readonly string[]): string {
  if (!extraSanitizers || extraSanitizers.length === 0) return '';
  const cleaned = extraSanitizers
    .map((s) => s.trim())
    .filter((s) => /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(s));
  if (cleaned.length === 0) return '';
  return [...new Set(cleaned)].sort().join('\0');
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

/**
 * Iterative depth-first pre-order AST walker immune to V8 stack overflow on
 * pathological deep expression chains (e.g. 50,000 chained property accesses or binary ops).
 * Return `false` from `onNode` to skip descending into that node's children;
 * return `'stop'` to halt traversal immediately.
 */
export function walkAst(
  ts: any,
  root: any,
  onNode: (node: any) => boolean | 'stop' | void
): void {
  if (!root) return;
  const stack: any[] = [root];
  while (stack.length > 0) {
    const node = stack.pop()!;
    const verdict = onNode(node);
    if (verdict === 'stop') return;
    if (verdict === false) continue;
    const children: any[] = [];
    ts.forEachChild(node, (child: any) => {
      children.push(child);
    });
    for (let i = children.length - 1; i >= 0; i--) {
      stack.push(children[i]);
    }
  }
}

function extractCalleeText(ts: any, sourceFile: any, expr: any): string {
  const segments: string[] = [];
  let cur = expr;
  while (cur) {
    if (ts.isIdentifier(cur)) {
      segments.push(cur.text);
      return segments.reverse().join('.');
    }
    if (ts.isPropertyAccessExpression(cur)) {
      segments.push(cur.name.text);
      cur = cur.expression;
      continue;
    }
    if (ts.isElementAccessExpression(cur) && cur.argumentExpression) {
      const key = extractStringLiteralValue(ts, cur.argumentExpression);
      if (key !== undefined) {
        segments.push(key);
        cur = cur.expression;
        continue;
      }
    }
    const base = cur.getText(sourceFile).replace(/\s+/g, '');
    if (segments.length === 0) return base;
    segments.push(base);
    return segments.reverse().join('.');
  }
  return segments.reverse().join('.');
}

export function resolveImportedSymbolsFromParsed(
  parsed: ParsedSourceFile
): Map<string, ImportedSymbolInfo> {
  const { ts, sourceFile } = parsed;
  const result = new Map<string, ImportedSymbolInfo>();

  walkAst(ts, sourceFile, (node) => {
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
      return false;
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
  });

  return result;
}

function getOrResolveImports(entry: AstCacheEntry): Map<string, ImportedSymbolInfo> {
  if (!entry.parsed) return new Map();
  if (!entry.imports) {
    entry.imports = resolveImportedSymbolsFromParsed(entry.parsed);
  }
  return entry.imports;
}

export function resolveImportedSymbols(
  code: string,
  filePath = 'module.ts'
): Map<string, ImportedSymbolInfo> {
  const entry = getOrParseCacheEntry(filePath, code);
  if (!entry.parsed) return new Map();
  return new Map(getOrResolveImports(entry));
}

function findCallExpressionsFromParsed(
  parsed: ParsedSourceFile,
  calleeNames: readonly string[],
  imports: ReadonlyMap<string, ImportedSymbolInfo>
): CallExpressionMatch[] {
  const { ts, sourceFile } = parsed;

  const targetSet = new Set(calleeNames);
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

  walkAst(ts, sourceFile, (node) => {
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
  });
  return matches;
}

export function findCallExpressions(
  code: string,
  calleeNames: readonly string[],
  filePath = 'module.ts'
): CallExpressionMatch[] {
  if (calleeNames.length === 0) return [];
  if (!canContainAnyCallee(code, calleeNames)) return [];
  const entry = getOrParseCacheEntry(filePath, code);
  if (!entry.parsed) return [];
  const imports = getOrResolveImports(entry);
  return findCallExpressionsFromParsed(entry.parsed, calleeNames, imports);
}

const LISTENER_METHODS = new Set(['addEventListener', 'on', 'once']);

function findEventListenersFromParsed(
  parsed: ParsedSourceFile,
  eventNames: readonly string[]
): EventListenerMatch[] {
  const { ts, sourceFile } = parsed;

  const eventSet = new Set(eventNames);
  const declaredHandlers = new Map<string, string>();

  walkAst(ts, sourceFile, (node) => {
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
  });

  const matches: EventListenerMatch[] = [];

  walkAst(ts, sourceFile, (node) => {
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
  });
  return matches;
}

export function findEventListeners(
  code: string,
  eventNames: readonly string[],
  filePath = 'module.ts'
): EventListenerMatch[] {
  if (eventNames.length === 0) return [];
  if (!canContainAnyEventListener(code, eventNames)) return [];
  const entry = getOrParseCacheEntry(filePath, code);
  if (!entry.parsed) return [];
  return findEventListenersFromParsed(entry.parsed, eventNames);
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

function findPropertyAssignmentsFromParsed(
  parsed: ParsedSourceFile,
  propNames: readonly string[]
): PropertyAssignmentMatch[] {
  const { ts, sourceFile } = parsed;

  const targetSet = new Set(propNames);
  const matches: PropertyAssignmentMatch[] = [];

  walkAst(ts, sourceFile, (node) => {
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
  });
  return matches;
}

export function findPropertyAssignments(
  code: string,
  propNames: readonly string[],
  filePath = 'module.ts'
): PropertyAssignmentMatch[] {
  if (propNames.length === 0) return [];
  if (!canContainAnyProperty(code, propNames)) return [];
  const entry = getOrParseCacheEntry(filePath, code);
  if (!entry.parsed) return [];
  return findPropertyAssignmentsFromParsed(entry.parsed, propNames);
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

function collectReferencedIdentifiers(ts: any, node: any): Set<string> {
  const names = new Set<string>();
  const stack: any[] = node ? [node] : [];
  while (stack.length > 0) {
    const n = stack.pop();
    if (!n) continue;
    if (
      ts.isStringLiteral(n) ||
      ts.isNoSubstitutionTemplateLiteral(n) ||
      ts.isNumericLiteral(n) ||
      ts.isRegularExpressionLiteral(n) ||
      ts.isTypeNode?.(n)
    ) {
      continue;
    }
    if (ts.isIdentifier(n)) {
      const parent = n.parent;
      // Skip non-computed property names (`obj.error`, `{ error: 1 }`), parameter/binding names, and labels
      if (parent && ts.isPropertyAccessExpression(parent) && parent.name === n) {
        continue;
      }
      if (parent && ts.isPropertyAssignment(parent) && parent.name === n) {
        continue;
      }
      if (parent && ts.isMethodDeclaration(parent) && parent.name === n) {
        continue;
      }
      if (parent && ts.isLabeledStatement(parent) && parent.label === n) {
        continue;
      }
      names.add(n.text);
      continue;
    }
    if (ts.isPropertyAssignment(n)) {
      if (n.initializer) stack.push(n.initializer);
      if (ts.isComputedPropertyName?.(n.name)) {
        stack.push(n.name.expression);
      }
      continue;
    }
    const children: any[] = [];
    ts.forEachChild(n, (c: any) => {
      children.push(c);
    });
    for (let i = children.length - 1; i >= 0; i--) {
      stack.push(children[i]);
    }
  }
  return names;
}

const SDK_ERROR_DESTRUCTURE_RE = /^(?:error|err|status|statusCode|ok|count)$/i;

/**
 * Lightweight intra-file TypeScript AST taint tracker:
 * Resolves local variables derived from untrusted HTTP input (`req.query.*`, `req.body.*`,
 * `req.params.*`, `searchParams.get(...)`, Hono `c.req.*`) through up to 3 hops of variable
 * bindings unless sanitized by a recognized sanitizer/guard (including cross-file imported
 * sanitizers propagated from ArcContext).
 */
function findTaintedVariableBindingsFromParsed(
  parsed: ParsedSourceFile,
  extraSanitizers?: readonly string[]
): Map<string, string> {
  const { ts, sourceFile } = parsed;
  const extraSanitizerRe = buildExtraSanitizerCallRe(extraSanitizers);

  const tainted = new Map<string, string>();
  const declarations: Array<{
    name: string;
    initText: string;
    initRefs: Set<string>;
    isDestructured: boolean;
    isAwaitOrCall: boolean;
  }> = [];

  walkAst(ts, sourceFile, (node) => {
    if (ts.isVariableDeclaration(node) && node.initializer) {
      const initText = node.initializer.getText(sourceFile);
      const initRefs = collectReferencedIdentifiers(ts, node.initializer);
      const isAwaitOrCall =
        ts.isAwaitExpression(node.initializer) || ts.isCallExpression(node.initializer);
      if (ts.isIdentifier(node.name)) {
        declarations.push({
          name: node.name.text,
          initText,
          initRefs,
          isDestructured: false,
          isAwaitOrCall
        });
      } else if (ts.isObjectBindingPattern(node.name)) {
        for (const el of node.name.elements) {
          if (ts.isIdentifier(el.name)) {
            declarations.push({
              name: el.name.text,
              initText,
              initRefs,
              isDestructured: true,
              isAwaitOrCall
            });
          }
        }
      }
    } else if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isIdentifier(node.left)
    ) {
      // Track reassignments such as `let redirectTo = new URL('/dashboard', origin); redirectTo = new URL(decodedNext, origin);`
      // Exclude ONLY specific identifiers guarded by a positive (non-negated) allowlist membership check
      // in an enclosing `if (allowlist.includes(x))` `then` branch (never `else`, never negated `!`, never deny/blocklist).
      const rhsText = node.right.getText(sourceFile);
      const rhsRefs = collectReferencedIdentifiers(ts, node.right);
      const guardedRefs = new Set<string>();
      let child: any = node;
      let cur: any = node.parent;
      while (cur) {
        if (ts.isIfStatement(cur) && child === cur.thenStatement) {
          const condText = cur.expression.getText(sourceFile);
          for (const ref of rhsRefs) {
            if (guardedRefs.has(ref)) continue;
            const esc = ref.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
            const m = new RegExp(
              `(!\\s*(?:\\(\\s*)?)?([A-Za-z_$][A-Za-z0-9_$.]*)\\.(?:includes|has)\\s*\\(\\s*${esc}\\s*\\)`
            ).exec(condText);
            const comparedFalse = new RegExp(
              `\\.(?:includes|has)\\s*\\(\\s*${esc}\\s*\\)\\s*===?\\s*false\\b`
            ).test(condText);
            if (
              m &&
              !m[1] &&
              !comparedFalse &&
              m[2] &&
              !/\b(?:deny|block|ban|blacklist|forbidden|disallowed|invalid|excluded)\w*/i.test(m[2])
            ) {
              guardedRefs.add(ref);
            }
          }
        }
        child = cur;
        cur = cur.parent;
      }
      const remainingRefs = new Set<string>();
      for (const ref of rhsRefs) {
        if (!guardedRefs.has(ref)) remainingRefs.add(ref);
      }
      const fullyAllowlistGuarded =
        guardedRefs.size > 0 && remainingRefs.size === 0 && !UNTRUSTED_SOURCE_TEXT_RE.test(rhsText);
      if (!fullyAllowlistGuarded) {
        declarations.push({
          name: node.left.text,
          initText: rhsText,
          initRefs: remainingRefs,
          isDestructured: false,
          isAwaitOrCall: ts.isAwaitExpression(node.right) || ts.isCallExpression(node.right)
        });
      }
    } else if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      ts.isIdentifier(node.expression.expression) &&
      node.expression.expression.text === 'Object' &&
      node.expression.name.text === 'assign' &&
      node.arguments.length >= 2 &&
      ts.isIdentifier(node.arguments[0])
    ) {
      // Track in-place `Object.assign(target, taintedSource)` mutation
      const targetName = node.arguments[0].text;
      const mergedRefs = new Set<string>();
      const sourceParts: string[] = [];
      for (let i = 1; i < node.arguments.length; i++) {
        sourceParts.push(node.arguments[i].getText(sourceFile));
        for (const ref of collectReferencedIdentifiers(ts, node.arguments[i])) {
          mergedRefs.add(ref);
        }
      }
      declarations.push({
        name: targetName,
        initText: sourceParts.join(', '),
        initRefs: mergedRefs,
        isDestructured: false,
        isAwaitOrCall: false
      });
    }
  });

  const isSanitizedExpr = (expr: string): boolean =>
    SANITIZER_WRAPPER_RE.test(expr) || Boolean(extraSanitizerRe && extraSanitizerRe.test(expr));

  // Pass 1: direct sources
  for (const d of declarations) {
    if (UNTRUSTED_SOURCE_TEXT_RE.test(d.initText) && !isSanitizedExpr(d.initText)) {
      tainted.set(d.name, d.initText.slice(0, 80));
    }
  }

  // Pass 2-4: propagate through path.join / template / reassignment / Object.assign / spread bindings
  for (let pass = 0; pass < 3; pass++) {
    for (const d of declarations) {
      if (tainted.has(d.name)) continue;
      if (isSanitizedExpr(d.initText)) continue;
      // Do not propagate untrusted URL/string taint into destructured SDK `{ error }` / `{ status }` metadata
      if (d.isDestructured && d.isAwaitOrCall && SDK_ERROR_DESTRUCTURE_RE.test(d.name)) {
        continue;
      }
      for (const [varName, origin] of tainted.entries()) {
        if (d.initRefs.has(varName)) {
          tainted.set(d.name, origin);
          break;
        }
      }
    }
  }

  return tainted;
}

function getOrResolveTaintedBindings(
  entry: AstCacheEntry,
  code: string,
  extraSanitizers?: readonly string[]
): Map<string, string> {
  if (!entry.parsed || !UNTRUSTED_SOURCE_TEXT_RE.test(code)) return new Map();
  const key = normalizeSanitizersKey(extraSanitizers);
  if (!entry.taintedBySanitizers) {
    entry.taintedBySanitizers = new Map();
  }
  let cached = entry.taintedBySanitizers.get(key);
  if (!cached) {
    cached = findTaintedVariableBindingsFromParsed(entry.parsed, extraSanitizers);
    entry.taintedBySanitizers.set(key, cached);
  }
  return cached;
}

export function findTaintedVariableBindings(
  code: string,
  filePath = 'module.ts',
  extraSanitizers?: readonly string[]
): Map<string, string> {
  if (!UNTRUSTED_SOURCE_TEXT_RE.test(code)) return new Map();
  const entry = getOrParseCacheEntry(filePath, code);
  if (!entry.parsed) return new Map();
  return new Map(getOrResolveTaintedBindings(entry, code, extraSanitizers));
}

function extractGuardTargets(
  ts: any,
  sourceFile: any,
  exprNode: any,
  guardRe: RegExp
): string[] {
  const targets: string[] = [];
  walkAst(ts, exprNode, (n) => {
    if (ts.isCallExpression(n)) {
      const calleeText = extractCalleeText(ts, sourceFile, n.expression);
      const callText = `${calleeText}(`;
      if (guardRe.test(callText)) {
        for (const arg of n.arguments) {
          targets.push(arg.getText(sourceFile));
        }
      }
    }
  });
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
function findTaintedSinkCallsFromParsed(
  entry: AstCacheEntry,
  code: string,
  calleeNames: readonly string[],
  extraSanitizers?: readonly string[]
): TaintedSinkMatch[] {
  if (!entry.parsed) return [];
  const imports = getOrResolveImports(entry);
  const calls = findCallExpressionsFromParsed(entry.parsed, calleeNames, imports);
  if (calls.length === 0) return [];
  const { ts, sourceFile } = entry.parsed;
  const extraSanitizerRe = buildExtraSanitizerCallRe(extraSanitizers);
  const tainted = getOrResolveTaintedBindings(entry, code, extraSanitizers);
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
      const argNode = call.node?.arguments?.[argIdx];
      const argIdents = argNode ? collectReferencedIdentifiers(ts, argNode) : null;
      for (const [varName, origin] of tainted.entries()) {
        if (argIdents) {
          if (argIdents.has(varName)) {
            matchedVar = { varName, origin };
            break;
          }
        } else {
          const refRe = new RegExp(`\\b${varName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`);
          if (refRe.test(argText)) {
            matchedVar = { varName, origin };
            break;
          }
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

export function findTaintedSinkCalls(
  code: string,
  calleeNames: readonly string[],
  filePath = 'module.ts',
  extraSanitizers?: readonly string[]
): TaintedSinkMatch[] {
  if (calleeNames.length === 0) return [];
  if (!canContainAnyCallee(code, calleeNames)) return [];
  if (!UNTRUSTED_SOURCE_TEXT_RE.test(code)) return [];
  const entry = getOrParseCacheEntry(filePath, code);
  if (!entry.parsed) return [];
  return findTaintedSinkCallsFromParsed(entry, code, calleeNames, extraSanitizers);
}

function findUnsafeDomHtmlAssignmentsFromParsed(
  parsed: ParsedSourceFile,
  extraSanitizers?: readonly string[]
): UnsafeDomSinkMatch[] {
  const { ts, sourceFile } = parsed;
  const extraSanitizerRe = buildExtraSanitizerCallRe(extraSanitizers);
  const matches: UnsafeDomSinkMatch[] = [];

  walkAst(ts, sourceFile, (node) => {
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
  });
  return matches;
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
  if (!canContainUnsafeDomHtml(code)) return [];
  const entry = getOrParseCacheEntry(filePath, code);
  if (!entry.parsed) return [];
  return findUnsafeDomHtmlAssignmentsFromParsed(entry.parsed, extraSanitizers);
}
