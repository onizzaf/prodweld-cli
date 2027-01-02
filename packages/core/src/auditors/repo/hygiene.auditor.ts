import fs from 'node:fs';
import path from 'node:path';
import { findUnsafeDomHtmlAssignments, parseSourceFile } from '../../analysis/astHelper.js';
import { stripHtmlCommentsPreserveLines } from '../../analysis/cspPolicyAnalyzer.js';
import { getImportedSanitizersForFile } from '../../runner/appContextGraph.js';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import { postmessageOriginChecks } from './checks/postmessageOriginChecks.js';
import { findLineNumber, getStrippedCode } from './lexingHelpers.js';
import { isProdWeldInternalCheckModule, mergeRepoAuditorOutputs } from './mergedAuditorHelper.js';
import { getProductionFiles } from '../../runner/posixPathUtils.js';

const XSS_SINK_RE = new RegExp(`(?:${'dangerouslySetInnerHTML'}|(?<!\\.)\\beval\\s*\\(|\\b(?:window|globalThis|self)\\.eval\\s*\\(|new\\s+Function\\s*\\()`);
const CANONICAL_JSON_LD_JSX_RE =
  /<script\b[^>]*\btype\s*=\s*["']application\/ld\+json["'][^>]*dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*JSON\.stringify\s*\(/gi;
// Canonical shadcn/ui <ChartStyle> component generating scoped CSS custom properties (--color-*) from static THEMES map.
// Never exempts DB/user-driven CSS (<style dangerouslySetInnerHTML={{ __html: page.custom_css }} />) or HTML sinks.
const CANONICAL_SHADCN_CHART_STYLE_RE =
  /<style\b[^>]*dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*Object\.entries\s*\(\s*THEMES\s*\)[\s\S]{0,600}?\[data-chart=[\s\S]{0,400}?--color-[\s\S]{0,300}?\}\}\s*\/>/gi;
// Canonical CSS-in-JS SSR style injection inside Next.js Pages Router _document.{tsx,jsx,ts,js}
const NEXT_DOCUMENT_FILE_RE = /(?:^|\/)_document\.[jt]sx?$/i;
const CANONICAL_SSR_STYLE_CALL_NAMES = new Set([
  'getCssText',
  'getSandpackCssText',
  'getStyleTagProperties',
  'getStyleTags',
  'extractCriticalToChunks',
  'constructStyleTagsFromChunks'
]);

const NON_EXECUTABLE_SCRIPT_TYPE_RE = /\btype\s*=\s*["']?\s*(?:application\/ld\+json|application\/json|importmap|speculationrules|text\/template)\s*["']?/i;

function maskToSpacesPreserveLines(segment: string): string {
  return segment.replace(/[^\r\n]/g, ' ');
}

function extractHtmlExecutableScriptAndHandlersPreserveLines(html: string): string {
  const out = html.split('');
  for (let i = 0; i < out.length; i++) {
    if (out[i] !== '\r' && out[i] !== '\n') out[i] = ' ';
  }
  const copyRange = (start: number, end: number) => {
    for (let i = Math.max(0, start); i < Math.min(html.length, end); i++) {
      out[i] = html[i]!;
    }
  };
  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
  let sm: RegExpExecArray | null;
  while ((sm = scriptRe.exec(html)) !== null) {
    const attrs = sm[1] ?? '';
    if (NON_EXECUTABLE_SCRIPT_TYPE_RE.test(attrs)) continue;
    const bodyOffset = sm[0].indexOf('>') + 1;
    copyRange(sm.index + bodyOffset, sm.index + bodyOffset + (sm[2]?.length ?? 0));
  }
  const handlerRe = /\bon[a-z]+\s*=\s*(?:"([^"]*)"|'([^']*)')/gi;
  let hm: RegExpExecArray | null;
  while ((hm = handlerRe.exec(html)) !== null) {
    const val = hm[1] ?? hm[2] ?? '';
    const quoteIdx = hm[0].indexOf(val);
    if (quoteIdx >= 0) {
      copyRange(hm.index + quoteIdx, hm.index + quoteIdx + val.length);
    }
  }
  // Keep helper referenced cleanly to avoid unused warning if refactored later
  void maskToSpacesPreserveLines;
  return out.join('');
}

function findFirstNonCommentLine(text: string): number {
  const lines = text.split(/\r?\n/);
  let firstNonBlank = 0;
  for (let i = 0; i < lines.length; i++) {
    const t = (lines[i] ?? '').trim();
    if (!t) continue;
    if (!firstNonBlank) firstNonBlank = i + 1;
    if (!t.startsWith('#')) return i + 1;
  }
  return firstNonBlank || 1;
}

function getCallTerminalName(ts: any, expr: any): string | null {
  if (!expr) return null;
  if (ts.isIdentifier(expr)) return expr.text;
  if (ts.isPropertyAccessExpression(expr)) return expr.name.text;
  return null;
}

const UNTRUSTED_STYLE_ARG_RE =
  /\b(?:req|request|query|params|body|searchParams|userInput|payload|untrusted|window\.location)\b/i;

function isCanonicalSsrStyleCall(ts: any, sourceFile: any, node: any): boolean {
  let cur = node;
  while (
    cur &&
    (ts.isParenthesizedExpression(cur) ||
      ts.isAsExpression(cur) ||
      ts.isNonNullExpression(cur) ||
      ts.isAwaitExpression(cur))
  ) {
    cur = cur.expression;
  }
  if (!cur || !ts.isCallExpression(cur)) return false;
  const name = getCallTerminalName(ts, cur.expression);
  if (name === null || !CANONICAL_SSR_STYLE_CALL_NAMES.has(name)) return false;
  for (const arg of cur.arguments ?? []) {
    if (UNTRUSTED_STYLE_ARG_RE.test(arg.getText(sourceFile))) return false;
  }
  return true;
}

/**
 * AST-based masking for canonical CSS-in-JS SSR style injection inside Next.js `_document.{tsx,jsx,ts,js}`.
 * Handles both inline `<style dangerouslySetInnerHTML={{ __html: getStyleTagProperties(sheet) }} />`
 * and destructured/bound locals (`const { id, textContent } = getStyleTagProperties(sheet); ... { dangerouslySetInnerHTML: { __html: textContent } }`)
 * while never exempting user/req/props/DB-driven HTML or mutated bindings.
 */
function maskCanonicalSsrStyleAttrs(code: string, filePath: string): string {
  const parsed = parseSourceFile(filePath, code);
  if (!parsed) return code;
  const { ts, sourceFile } = parsed;

  // Track identifiers mutated anywhere in the file (never trust reassigned or property-mutated vars)
  const mutatedIdents = new Set<string>();
  const getRootIdent = (expr: any): string | null => {
    let c = expr;
    while (c && (ts.isPropertyAccessExpression(c) || ts.isElementAccessExpression(c))) {
      c = c.expression;
    }
    return c && ts.isIdentifier(c) ? c.text : null;
  };
  const collectMutations = (node: any): void => {
    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
      node.operatorToken.kind <= ts.SyntaxKind.LastAssignment
    ) {
      const root = getRootIdent(node.left);
      if (root) mutatedIdents.add(root);
    }
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      ts.isIdentifier(node.expression.expression) &&
      node.expression.expression.text === 'Object' &&
      node.expression.name.text === 'assign' &&
      node.arguments?.[0]
    ) {
      const root = getRootIdent(node.arguments[0]);
      if (root) mutatedIdents.add(root);
    }
    ts.forEachChild(node, collectMutations);
  };
  collectMutations(sourceFile);

  const maskRanges: Array<{ start: number; end: number }> = [];

  const isTrustedHtmlExpr = (expr: any, safeVars: ReadonlySet<string>): boolean => {
    let cur = expr;
    while (cur && (ts.isParenthesizedExpression(cur) || ts.isAsExpression(cur) || ts.isNonNullExpression(cur))) {
      cur = cur.expression;
    }
    if (!cur) return false;
    if (isCanonicalSsrStyleCall(ts, sourceFile, cur)) return true;
    if (ts.isIdentifier(cur)) {
      return safeVars.has(cur.text) && !mutatedIdents.has(cur.text);
    }
    if (ts.isPropertyAccessExpression(cur) && ts.isIdentifier(cur.expression)) {
      return (
        safeVars.has(cur.expression.text) &&
        !mutatedIdents.has(cur.expression.text) &&
        /^(?:textContent|css|cssText|html|styles?)$/.test(cur.name.text)
      );
    }
    return false;
  };

  const getHtmlPropExpr = (objLit: any): any | null => {
    if (!objLit || !ts.isObjectLiteralExpression(objLit)) return null;
    for (const prop of objLit.properties) {
      if (ts.isPropertyAssignment(prop)) {
        const pname = ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name) ? prop.name.text : '';
        if (pname === '__html') return prop.initializer;
      }
    }
    return null;
  };

  const collectBindingNames = (bindingName: any, out: Set<string>): void => {
    if (!bindingName) return;
    if (ts.isIdentifier(bindingName)) {
      out.add(bindingName.text);
      return;
    }
    if (ts.isObjectBindingPattern(bindingName) || ts.isArrayBindingPattern(bindingName)) {
      for (const el of bindingName.elements ?? []) {
        if (ts.isBindingElement(el)) {
          collectBindingNames(el.name, out);
        }
      }
    }
  };

  const visit = (node: any, inheritedSafe: ReadonlySet<string>): void => {
    let localSafe = inheritedSafe;

    // Function-like nodes and catch clauses shadow any outer safe binding with the same parameter name
    if (
      ts.isFunctionDeclaration(node) ||
      ts.isFunctionExpression(node) ||
      ts.isArrowFunction(node) ||
      ts.isMethodDeclaration(node) ||
      ts.isConstructorDeclaration(node) ||
      ts.isGetAccessorDeclaration(node) ||
      ts.isSetAccessorDeclaration(node)
    ) {
      const shadowed = new Set<string>();
      for (const param of node.parameters ?? []) {
        collectBindingNames(param.name, shadowed);
      }
      if (shadowed.size > 0) {
        const filtered = new Set<string>(inheritedSafe);
        for (const name of shadowed) filtered.delete(name);
        localSafe = filtered;
      }
    } else if (ts.isCatchClause(node) && node.variableDeclaration) {
      const shadowed = new Set<string>();
      collectBindingNames(node.variableDeclaration.name, shadowed);
      if (shadowed.size > 0) {
        const filtered = new Set<string>(inheritedSafe);
        for (const name of shadowed) filtered.delete(name);
        localSafe = filtered;
      }
    }

    // Process Block / SourceFile statements sequentially (no hoisting; non-SSR re-declarations shadow outer safe vars)
    if (ts.isBlock(node) || ts.isSourceFile(node)) {
      const seqSafe = new Set<string>(localSafe);
      for (const stmt of node.statements ?? []) {
        if (ts.isVariableStatement(stmt)) {
          for (const decl of stmt.declarationList.declarations) {
            const declaredNames = new Set<string>();
            collectBindingNames(decl.name, declaredNames);
            // Visit initializer with current seqSafe before binding new names
            if (decl.initializer) {
              visit(decl.initializer, seqSafe);
            }
            // Any declaration shadows outer bindings of the same name first
            for (const name of declaredNames) {
              seqSafe.delete(name);
            }
            if (decl.initializer && isCanonicalSsrStyleCall(ts, sourceFile, decl.initializer)) {
              if (ts.isIdentifier(decl.name) && !mutatedIdents.has(decl.name.text)) {
                seqSafe.add(decl.name.text);
              } else if (ts.isObjectBindingPattern(decl.name)) {
                for (const el of decl.name.elements) {
                  if (ts.isBindingElement(el) && ts.isIdentifier(el.name) && !mutatedIdents.has(el.name.text)) {
                    const propName = el.propertyName
                      ? ts.isIdentifier(el.propertyName) || ts.isStringLiteral(el.propertyName)
                        ? el.propertyName.text
                        : ''
                      : el.name.text;
                    if (/^(?:textContent|css|cssText|html|styles?)$/.test(propName)) {
                      seqSafe.add(el.name.text);
                    }
                  }
                }
              }
            }
          }
        } else {
          visit(stmt, seqSafe);
        }
      }
      return;
    }

    // 1. JSX attribute: `<style dangerouslySetInnerHTML={{ __html: ... }} />`
    if (ts.isJsxOpeningLikeElement(node)) {
      const tagName = ts.isIdentifier(node.tagName) ? node.tagName.text.toLowerCase() : '';
      if (tagName === 'style') {
        for (const attr of node.attributes.properties ?? []) {
          if (
            ts.isJsxAttribute(attr) &&
            ts.isIdentifier(attr.name) &&
            attr.name.text === 'dangerouslySetInnerHTML' &&
            attr.initializer &&
            ts.isJsxExpression(attr.initializer)
          ) {
            const htmlExpr = getHtmlPropExpr(attr.initializer.expression);
            if (htmlExpr && isTrustedHtmlExpr(htmlExpr, localSafe)) {
              maskRanges.push({ start: attr.getStart(sourceFile), end: attr.getEnd() });
            }
          }
        }
      }
    }

    // 2. Object literal style props in `_document`: `const styleProps = { id, dangerouslySetInnerHTML: { __html: textContent } }`
    if (ts.isPropertyAssignment(node)) {
      const propName = ts.isIdentifier(node.name) || ts.isStringLiteral(node.name) ? node.name.text : '';
      if (propName === 'dangerouslySetInnerHTML') {
        const htmlExpr = getHtmlPropExpr(node.initializer);
        if (htmlExpr && isTrustedHtmlExpr(htmlExpr, localSafe)) {
          maskRanges.push({ start: node.getStart(sourceFile), end: node.getEnd() });
        }
      }
    }

    ts.forEachChild(node, (child: any) => visit(child, localSafe));
  };

  visit(sourceFile, new Set<string>());
  if (maskRanges.length === 0) return code;

  maskRanges.sort((a, b) => a.start - b.start);
  let out = '';
  let cursor = 0;
  for (const r of maskRanges) {
    if (r.start < cursor) continue;
    out += code.slice(cursor, r.start) + code.slice(r.start, r.end).replace(/[^\r\n]/g, ' ');
    cursor = r.end;
  }
  return out + code.slice(cursor);
}

/**
 * Masks non-runtime occurrences of `dangerouslySetInnerHTML` using TypeScript AST:
 * - Type-only declarations (`interface`/`type` PropertySignature, TypeLiteralNode)
 * - String literal comparisons (`key === 'dangerouslySetInnerHTML'`, `case 'dangerouslySetInnerHTML':`)
 * Never masks real JSX attributes, object literal assignments, or bare runtime identifier references.
 */
function maskNonRuntimeDangerouslySetInnerHtml(code: string, filePath: string): string {
  if (!code.includes('dangerouslySetInnerHTML')) return code;
  const parsed = parseSourceFile(filePath, code);
  if (!parsed) return code;
  const { ts, sourceFile } = parsed;
  const maskRanges: Array<{ start: number; end: number }> = [];

  const isStringLiteralToken = (n: any): boolean =>
    Boolean(
      n &&
        (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) &&
        n.text === 'dangerouslySetInnerHTML'
    );

  const visit = (node: any): void => {
    // 1. Type-only property signatures (e.g., JSX intrinsic element type definitions)
    if (ts.isPropertySignature(node) && node.name) {
      const pname =
        ts.isIdentifier(node.name) || ts.isStringLiteral(node.name) ? node.name.text : '';
      if (pname === 'dangerouslySetInnerHTML') {
        maskRanges.push({ start: node.getStart(sourceFile), end: node.getEnd() });
        return;
      }
    }
    // 2. String literal equality / switch-case checks inside JSX renderers/runtimes.
    //    Mask ONLY the literal operand so a real runtime sink on the opposite operand is preserved.
    if (ts.isBinaryExpression(node)) {
      const op = node.operatorToken?.kind;
      const isComparison =
        op === ts.SyntaxKind.EqualsEqualsEqualsToken ||
        op === ts.SyntaxKind.ExclamationEqualsEqualsToken ||
        op === ts.SyntaxKind.EqualsEqualsToken ||
        op === ts.SyntaxKind.ExclamationEqualsToken;
      if (isComparison) {
        if (isStringLiteralToken(node.left)) {
          maskRanges.push({ start: node.left.getStart(sourceFile), end: node.left.getEnd() });
        }
        if (isStringLiteralToken(node.right)) {
          maskRanges.push({ start: node.right.getStart(sourceFile), end: node.right.getEnd() });
        }
      }
    }
    if (ts.isCaseClause(node) && isStringLiteralToken(node.expression)) {
      maskRanges.push({
        start: node.expression.getStart(sourceFile),
        end: node.expression.getEnd()
      });
    }
    // 3. Property-key lookup string literal in prop-filter helpers (e.g. `set.has('dangerouslySetInnerHTML')` / `list.includes('dangerouslySetInnerHTML')`).
    //    Note: `new Set(['dangerouslySetInnerHTML'])` literals are intentionally left unmasked (conservative flagging).
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      (node.expression.name.text === 'has' || node.expression.name.text === 'includes') &&
      node.arguments.length === 1 &&
      isStringLiteralToken(node.arguments[0])
    ) {
      maskRanges.push({
        start: node.arguments[0].getStart(sourceFile),
        end: node.arguments[0].getEnd()
      });
    }
    // 4. `delete props['dangerouslySetInnerHTML']` / `delete props.dangerouslySetInnerHTML`.
    //    Mask ONLY the property name or string literal argument so the receiver expression stays inspected.
    if (ts.isDeleteExpression(node) && node.expression) {
      const target = node.expression;
      if (
        ts.isPropertyAccessExpression(target) &&
        target.name.text === 'dangerouslySetInnerHTML'
      ) {
        maskRanges.push({ start: target.name.getStart(sourceFile), end: target.name.getEnd() });
      } else if (
        ts.isElementAccessExpression(target) &&
        isStringLiteralToken(target.argumentExpression)
      ) {
        maskRanges.push({
          start: target.argumentExpression.getStart(sourceFile),
          end: target.argumentExpression.getEnd()
        });
      }
    }
    // 5. `'dangerouslySetInnerHTML' in props`
    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken?.kind === ts.SyntaxKind.InKeyword &&
      isStringLiteralToken(node.left)
    ) {
      maskRanges.push({ start: node.left.getStart(sourceFile), end: node.left.getEnd() });
    }
    ts.forEachChild(node, visit);
  };

  visit(sourceFile);
  if (maskRanges.length === 0) return code;

  maskRanges.sort((a, b) => a.start - b.start);
  let out = '';
  let cursor = 0;
  for (const r of maskRanges) {
    if (r.start < cursor) continue;
    out += code.slice(cursor, r.start) + code.slice(r.start, r.end).replace(/[^\r\n]/g, ' ');
    cursor = r.end;
  }
  return out + code.slice(cursor);
}
const SKIP_HYGIENE_FILE_RE =
  /\.(?:md|test\.[a-z]+|spec\.[a-z]+|stor(?:y|ies)\.[a-z]+|auditor\.[a-z]+|min\.js|bundle\.js)$/i;
const BLANK_LINK_RE = /<a\b[^>]*target=["']_blank["'][^>]*>/gi;
const PLACEHOLDER_RE = new RegExp(`(?:${'lorem ipsum'}|${'YOUR_API_KEY_HERE'}|${'REPLACE_WITH_REAL_KEY'})`, 'i');

export const auditor: ProdWeldRepoAuditor = {
  id: 'hygiene',
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcSlag — Code Hygiene & XSS Sink Auditor',
  description: 'Flags XSS sinks, unsafe target="_blank" links, leftover AI placeholders, and missing .gitignore protection.',
  bugClasses: [
    'xss-sink',
    'unsafe-external-link',
    'ai-scaffold-leftover',
    'missing-gitignore',
    ...postmessageOriginChecks.bugClasses
  ],
  async run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    const hasRootGit = (() => {
      try {
        return fs.existsSync(path.join(ctx.repoRoot, '.git'));
      } catch {
        return false;
      }
    })();
    const hasRootPackageJson = getProductionFiles(ctx).some((f) => f.relPath === 'package.json');
    const isStandaloneNonGitFolder = !hasRootGit && !hasRootPackageJson;
    const skippedBugClasses: string[] = [];

    // .gitignore check (skipped on standalone non-git local folders without package.json)
    if (!isStandaloneNonGitFolder) {
      checksEvaluated++;
      const gitignoreFile = getProductionFiles(ctx).find((f) => f.relPath === '.gitignore');
      if (!gitignoreFile) {
        findings.push({
          id: 'hygiene-missing-gitignore',
          auditorId: 'hygiene',
          bugClass: 'missing-gitignore',
          severity: 'P2',
          title: 'Missing .gitignore file',
          detail: 'Without a .gitignore file, node_modules, build artifacts, and .env secrets are easily committed.',
          evidence: 'No .gitignore found at repository root',
          recommendation: 'Add a .gitignore excluding node_modules/, dist/, out/, and .env* files.'
        });
      } else {
        const gi = gitignoreFile.readText();
        if (!/\.env/.test(gi) || !/node_modules/.test(gi)) {
          findings.push({
            id: 'hygiene-incomplete-gitignore',
            auditorId: 'hygiene',
            bugClass: 'missing-gitignore',
            severity: 'P2',
            title: 'Incomplete .gitignore rules',
            detail: '.gitignore should explicitly exclude both node_modules and .env files.',
            evidence: '.gitignore missing .env or node_modules entry',
            filePath: '.gitignore',
            line: findFirstNonCommentLine(gi),
            recommendation: 'Add "node_modules/" and ".env" entries to .gitignore.'
          });
        }
      }
    } else {
      skippedBugClasses.push('missing-gitignore');
    }

    for (const file of getProductionFiles(ctx)) {
      const lower = file.relPath.toLowerCase();
      if (SKIP_HYGIENE_FILE_RE.test(lower)) {
        continue;
      }
      if (!/\.(?:ts|tsx|js|jsx|mjs|html)$/.test(lower)) continue;

      checksEvaluated++;
      const text = file.readText();
      if (!text) continue;
      if (isProdWeldInternalCheckModule(file.relPath.replace(/\\/g, '/'), text)) continue;

      const isHtml = lower.endsWith('.html');
      const hasDangerously = text.includes('dangerouslySetInnerHTML');
      const hasPotentialXssSink =
        hasDangerously || text.includes('eval') || text.includes('Function');
      let xssMatch: RegExpExecArray | null = null;
      if (hasPotentialXssSink) {
        const stripped = isHtml
          ? extractHtmlExecutableScriptAndHandlersPreserveLines(stripHtmlCommentsPreserveLines(text))
          : getStrippedCode(file);
        let textWithoutSafeInline = hasDangerously && !isHtml
          ? stripped
              .replace(CANONICAL_JSON_LD_JSX_RE, (m) => m.replace(/[^\r\n]/g, ' '))
              .replace(CANONICAL_SHADCN_CHART_STYLE_RE, (m) => m.replace(/[^\r\n]/g, ' '))
          : stripped;
        if (hasDangerously && NEXT_DOCUMENT_FILE_RE.test(file.relPath.replace(/\\/g, '/'))) {
          textWithoutSafeInline = maskCanonicalSsrStyleAttrs(textWithoutSafeInline, file.relPath);
        }
        if (hasDangerously && !isHtml) {
          textWithoutSafeInline = maskNonRuntimeDangerouslySetInnerHtml(textWithoutSafeInline, file.relPath);
        }
        xssMatch = XSS_SINK_RE.exec(textWithoutSafeInline);
      }
      const importedSanitizers = getImportedSanitizersForFile(file.relPath, ctx.appContext);
      const domSinkHits = !isHtml && /\.(?:ts|tsx|js|jsx|mjs)$/.test(lower)
        ? findUnsafeDomHtmlAssignments(text, file.relPath, importedSanitizers)
        : [];
      if (xssMatch || domSinkHits.length > 0) {
        const domHit = domSinkHits[0];
        const line = xssMatch ? findLineNumber(text, xssMatch.index) : domHit!.line;
        findings.push({
          id: `hygiene-xss-${file.relPath}`,
          auditorId: 'hygiene',
          bugClass: 'xss-sink',
          severity: 'P1',
          title: `Potential XSS / code-injection sink in ${file.relPath}`,
          detail: 'Raw HTML injection or dynamic eval/Function execution creates XSS and CSP-breakage risks.',
          evidence: xssMatch ? xssMatch[0] : domHit!.text,
          filePath: file.relPath,
          line,
          recommendation: 'Render escaped text nodes or sanitize HTML with a strict allowlist library.'
        });
      }

      if (/_blank/i.test(text)) {
        for (const linkMatch of text.matchAll(BLANK_LINK_RE)) {
          // Per HTML Living Standard, rel="noreferrer" implies rel="noopener".
          if (!/\b(?:noopener|noreferrer)\b/i.test(linkMatch[0])) {
            const idx = linkMatch.index ?? 0;
            findings.push({
              id: `hygiene-blank-${file.relPath}-${idx}`,
              auditorId: 'hygiene',
              bugClass: 'unsafe-external-link',
              severity: 'P2',
              title: `External link missing rel="noopener noreferrer" in ${file.relPath}`,
              detail: 'Links with target="_blank" should include rel="noopener noreferrer" to protect opener context.',
              evidence: linkMatch[0].slice(0, 90),
              filePath: file.relPath,
              line: findLineNumber(text, idx),
              recommendation: 'Add rel="noopener noreferrer" to the anchor element.'
            });
          }
        }
      }

      const phMatch = PLACEHOLDER_RE.exec(text);
      if (phMatch) {
        findings.push({
          id: `hygiene-placeholder-${file.relPath}`,
          auditorId: 'hygiene',
          bugClass: 'ai-scaffold-leftover',
          severity: 'P2',
          title: `Leftover AI/template placeholder in ${file.relPath}`,
          detail: 'Placeholder copy or key templates should be replaced before launching to real users.',
          evidence: phMatch[0],
          filePath: file.relPath,
          line: findLineNumber(text, phMatch.index),
          recommendation: 'Replace placeholder content with verified production copy or environment bindings.'
        });
      }
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    const hostOut = {
      status: (hasFail ? 'FAIL' : 'PASS') as 'FAIL' | 'PASS',
      checksEvaluated: Math.max(checksEvaluated, 1),
      ...(skippedBugClasses.length > 0 ? { skippedBugClasses } : {}),
      findings
    };
    const pmOut = await postmessageOriginChecks.run(ctx);
    return mergeRepoAuditorOutputs('hygiene', [
      {
        output: hostOut,
        bugClasses: ['xss-sink', 'unsafe-external-link', 'ai-scaffold-leftover', 'missing-gitignore']
      },
      { output: pmOut, bugClasses: postmessageOriginChecks.bugClasses }
    ]);
  }
};
