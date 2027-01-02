import fs from 'node:fs';
import path from 'node:path';
import { findCallExpressions, parseSourceFile } from '../analysis/astHelper.js';
import {
  applyAstProtoPollutionKeyGuard,
  applyPortableWebCryptoTimingSafeCompare
} from './recipes/frameworkHardening.js';
import {
  convertSingleReportToToReportingEndpoints,
  META_IGNORED_CSP_DIRECTIVES
} from '../analysis/cspPolicyAnalyzer.js';
import { DESTRUCTIVE_TOOL_NAME_RE } from '../analysis/mcpManifestLock.js';
import type { AuditFinding, RepoFileEntry } from '../types.js';
import {
  AUTOFIXABLE_BUG_CLASSES,
  DETERMINISTIC_CODEMOD_CATALOG,
  type DeterministicCodemodId,
  type DeterministicCodemodSpec
} from './autofixCatalog.js';

export {
  AUTOFIXABLE_BUG_CLASSES,
  DETERMINISTIC_CODEMOD_CATALOG,
  type DeterministicCodemodId,
  type DeterministicCodemodSpec
};

export interface CodemodProposal {
  codemodId: DeterministicCodemodId;
  bugClass: string;
  filePath: string;
  description: string;
  beforeContent: string;
  afterContent: string;
}

const JS_TS_SYNTAX_CHECK_EXT_RE = /\.(?:ts|tsx|mts|cts|js|jsx|mjs|cjs)$/i;

/**
 * Post-transform TypeScript parser syntax gate.
 * Returns true if `afterSource` introduces any new parser syntax diagnostics
 * compared to `beforeSource` (e.g., dangling member expressions).
 */
export function hasNewTypeScriptSyntaxErrors(
  beforeSource: string,
  afterSource: string,
  relPath: string
): boolean {
  if (!JS_TS_SYNTAX_CHECK_EXT_RE.test(relPath)) return false;
  const parsedAfter = parseSourceFile(afterSource, relPath);
  if (!parsedAfter?.ts) return false;
  const ts = parsedAfter.ts;

  const countSyntaxDiags = (code: string, sf: any): number => {
    if (Array.isArray(sf?.parseDiagnostics) && sf.parseDiagnostics.length > 0) {
      return sf.parseDiagnostics.length;
    }
    if (typeof ts.transpileModule === 'function') {
      const res = ts.transpileModule(code, {
        fileName: relPath,
        reportDiagnostics: true,
        compilerOptions: {
          target: ts.ScriptTarget?.ESNext ?? 99,
          jsx: ts.JsxEmit?.Preserve ?? 1,
          allowJs: true
        }
      });
      if (Array.isArray(res?.diagnostics)) {
        return res.diagnostics.filter((d: any) => d?.category === (ts.DiagnosticCategory?.Error ?? 1)).length;
      }
    }
    return 0;
  };

  const afterCount = countSyntaxDiags(afterSource, parsedAfter.sourceFile);
  if (afterCount === 0) return false;
  const parsedBefore = parseSourceFile(beforeSource, relPath);
  const beforeCount = countSyntaxDiags(beforeSource, parsedBefore?.sourceFile);
  return afterCount > beforeCount;
}

/**
 * AST-backed replacement for unguarded `parseInt(x, 10)` and `Number.parseInt(x, 10)`.
 * Replaces the full CallExpression span so `Number.` is never left dangling, and skips
 * calls already guarded by `/^\d+$/.test(...)`.
 */
function fixStrictDigitParseIntAst(source: string, relPath: string): string {
  const calls = findCallExpressions(source, ['parseInt', 'Number.parseInt'], relPath).filter(
    (c) =>
      (c.callee === 'parseInt' || c.callee === 'Number.parseInt') &&
      c.argCount === 2 &&
      c.argsText[1]?.trim() === '10' &&
      c.node
  );
  if (calls.length === 0) return source;

  const edits: Array<{ start: number; end: number; replacement: string }> = [];
  for (const call of calls) {
    const argText = call.argsText[0]?.trim();
    if (!argText) continue;
    // Skip calls already wrapped in strict digit validation (e.g. `String(x).trim()`)
    if (/^String\s*\([\s\S]+\)\.trim\s*\(\s*\)$/.test(argText)) continue;
    const start = typeof call.node.getStart === 'function' ? call.node.getStart() : -1;
    const end = typeof call.node.getEnd === 'function' ? call.node.getEnd() : -1;
    if (start < 0 || end <= start) continue;
    const prefixWindow = source.slice(Math.max(0, start - 96), start);
    if (/\/\^\\d\+\$\/\.test\s*\(/.test(prefixWindow)) continue;
    edits.push({
      start,
      end,
      replacement: `(/^\\d+$/.test(String(${argText}).trim()) ? Number.parseInt(String(${argText}).trim(), 10) : Number.NaN)`
    });
  }
  if (edits.length === 0) return source;

  // Drop nested/overlapping edits (keep outermost spans) so reverse splicing never corrupts offsets
  const sortedAsc = [...edits].sort((a, b) => a.start - b.start || b.end - a.end);
  const nonOverlapping: Array<{ start: number; end: number; replacement: string }> = [];
  let lastEnd = -1;
  for (const e of sortedAsc) {
    if (e.start < lastEnd) continue;
    nonOverlapping.push(e);
    lastEnd = e.end;
  }

  let updated = source;
  for (const e of nonOverlapping.sort((a, b) => b.start - a.start)) {
    updated = `${updated.slice(0, e.start)}${e.replacement}${updated.slice(e.end)}`;
  }
  return updated;
}

const DEFAULT_HEADERS_CONTENT = `/*
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=()
  Strict-Transport-Security: max-age=31536000; includeSubDomains
`;

const KNOWN_ACTION_SHA_PINS: Readonly<Record<string, { shaRef: string; comment: string }>> = {
  'actions/checkout@v4': { shaRef: 'actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683', comment: 'v4.2.2' },
  'actions/setup-node@v4': { shaRef: 'actions/setup-node@39370e3970a6d050c480ffad4ff0ed4d3fdee5af', comment: 'v4.1.0' },
  'actions/upload-artifact@v4': { shaRef: 'actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02', comment: 'v4.6.2' },
  'actions/cache@v4': { shaRef: 'actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830', comment: 'v4.3.0' }
};

const BLANK_ANCHOR_RE = /<a\b([^>]*target=["']_blank["'][^>]*)>/gi;

const META_IGNORED_DIRECTIVE_SET: ReadonlySet<string> = new Set(META_IGNORED_CSP_DIRECTIVES);

function cleanMetaCspInHtml(html: string): {
  updated: string;
  changed: boolean;
  extractedFrameAncestors?: string;
} {
  let changed = false;
  let extractedFrameAncestors: string | undefined;

  // Preserve HTML comments intact while rewriting <meta> CSP tags outside comments
  const segments = html.split(/(<!--[\s\S]*?(?:-->|$))/g);
  const rewritten = segments.map((seg) => {
    if (seg.startsWith('<!--')) return seg;

    // 1. Remove unsupported <meta http-equiv="Content-Security-Policy-Report-Only">
    let out = seg.replace(
      /[ \t]*<meta\b[^>]*\bhttp-equiv\s*=\s*(?:"Content-Security-Policy-Report-Only"|'Content-Security-Policy-Report-Only'|Content-Security-Policy-Report-Only)[^>]*>\r?\n?/gi,
      () => {
        changed = true;
        return '';
      }
    );

    // 2. Strip ignored directives from <meta http-equiv="Content-Security-Policy" content="...">
    out = out.replace(
      /<meta\b([^>]*\bhttp-equiv\s*=\s*(?:"Content-Security-Policy"|'Content-Security-Policy'|Content-Security-Policy)[^>]*)>/gi,
      (full, attrs: string) => {
        const contentMatch = /(\bcontent\s*=\s*)(["'])([\s\S]*?)\2/i.exec(attrs);
        if (!contentMatch?.[3]) return full;
        const rawDirectives = contentMatch[3]
          .split(';')
          .map((d) => d.trim())
          .filter(Boolean);
        const kept: string[] = [];
        let strippedAny = false;
        for (const d of rawDirectives) {
          const name = d.split(/\s+/)[0]?.toLowerCase() ?? '';
          if (META_IGNORED_DIRECTIVE_SET.has(name)) {
            strippedAny = true;
            if (name === 'frame-ancestors' && !extractedFrameAncestors) {
              extractedFrameAncestors = d;
            }
            continue;
          }
          kept.push(d);
        }
        if (!strippedAny) return full;
        changed = true;
        if (kept.length === 0) return '';
        const newContent = kept.join('; ');
        const nextAttrs = attrs.replace(
          /(\bcontent\s*=\s*)(["'])([\s\S]*?)\2/i,
          (_m, prefix: string, quote: string) => `${prefix}${quote}${newContent}${quote}`
        );
        return `<meta${nextAttrs}>`;
      }
    );

    return out;
  });

  return { updated: rewritten.join(''), changed, extractedFrameAncestors };
}

function migrateFrameAncestorsIntoDotHeaders(
  rawHeaders: string,
  frameAncestorsDirective: string
): { updated: string; changed: boolean } {
  if (/\bframe-ancestors\b/i.test(rawHeaders)) {
    return { updated: rawHeaders, changed: false };
  }
  const eol = rawHeaders.includes('\r\n') ? '\r\n' : '\n';
  const lines = rawHeaders.split(/\r?\n/);

  // Locate the root wildcard `/*` block; if absent, prepend one cleanly.
  let rootIdx = -1;
  for (let i = 0; i < lines.length; i++) {
    if (lines[i]!.trim() === '/*') {
      rootIdx = i;
      break;
    }
  }

  if (rootIdx === -1) {
    const prefix = `/*${eol}  Content-Security-Policy: ${frameAncestorsDirective}${eol}`;
    const trimmed = rawHeaders.trim();
    return {
      updated: trimmed ? `${prefix}${eol}${rawHeaders}` : prefix,
      changed: true
    };
  }

  // Find end of the `/*` block (next non-indented non-comment path line or EOF)
  let blockEnd = lines.length;
  for (let i = rootIdx + 1; i < lines.length; i++) {
    const raw = lines[i]!;
    const trimmed = raw.trim();
    if (trimmed && !trimmed.startsWith('#') && !/^\s/.test(raw)) {
      blockEnd = i;
      break;
    }
  }

  // If `/*` already has a Content-Security-Policy header line, append `; frame-ancestors ...` to it
  for (let i = rootIdx + 1; i < blockEnd; i++) {
    const m = /^(\s+Content-Security-Policy\s*:\s*)(.+)$/i.exec(lines[i]!);
    if (m) {
      const existingVal = m[2]!.trim().replace(/;\s*$/, '');
      lines[i] = `${m[1]}${existingVal}; ${frameAncestorsDirective}`;
      return { updated: lines.join(eol), changed: true };
    }
  }

  // Otherwise insert directly inside the `/*` block (before any trailing blank lines)
  let insertAt = blockEnd;
  while (insertAt > rootIdx + 1 && lines[insertAt - 1]!.trim() === '') {
    insertAt -= 1;
  }
  lines.splice(insertAt, 0, `  Content-Security-Policy: ${frameAncestorsDirective}`);
  return { updated: lines.join(eol), changed: true };
}

function migrateReportToInDotHeaders(text: string): { updated: string; changed: boolean } {
  const lines = text.split(/\r?\n/);
  const eol = text.includes('\r\n') ? '\r\n' : '\n';
  let changed = false;

  // Group lines by path block to detect sibling NEL header per block
  let blockStart = 0;
  const processBlock = (start: number, end: number): void => {
    let nelVal: string | undefined;
    for (let i = start; i < end; i++) {
      const m = /^\s+NEL\s*:\s*(.+)$/i.exec(lines[i]!);
      if (m?.[1]) nelVal = m[1].trim();
    }
    for (let i = start; i < end; i++) {
      const m = /^(\s+)Report-To\s*:\s*(.+)$/i.exec(lines[i]!);
      if (!m?.[2]) continue;
      const converted = convertSingleReportToToReportingEndpoints(m[2].trim(), nelVal);
      if (!converted) continue;
      lines[i] = `${m[1]}Reporting-Endpoints: ${converted}`;
      changed = true;
    }
  };

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!;
    const trimmed = raw.trim();
    if (trimmed && !trimmed.startsWith('#') && !/^\s/.test(raw)) {
      if (i > blockStart) processBlock(blockStart, i);
      blockStart = i;
    }
  }
  if (blockStart < lines.length) processBlock(blockStart, lines.length);

  return { updated: lines.join(eol), changed };
}

function fixBlankAnchors(html: string): { updated: string; count: number } {
  let count = 0;
  const updated = html.replace(BLANK_ANCHOR_RE, (full, attrs: string) => {
    if (/noopener/i.test(attrs)) return full;
    count++;
    if (/\brel=["']([^"']*)["']/i.test(attrs)) {
      return `<a${attrs.replace(/\brel=["']([^"']*)["']/i, (_m, existing: string) => `rel="${existing.trim()} noopener noreferrer"`)}>`;
    }
    return `<a${attrs} rel="noopener noreferrer">`;
  });
  return { updated, count };
}

function fixHtmlBaselineMeta(html: string): { updated: string; changes: string[] } {
  let updated = html;
  const changes: string[] = [];
  if (/<html(?![^>]*\blang=)[^>]*>/i.test(updated)) {
    updated = updated.replace(/<html(\s*[^>]*?)>/i, '<html lang="en"$1>');
    changes.push('added lang="en"');
  }
  if (/<head[^>]*>/i.test(updated) && !/name=["']viewport["']/i.test(updated)) {
    updated = updated.replace(
      /<head[^>]*>/i,
      (m) => `${m}\n  <meta name="viewport" content="width=device-width, initial-scale=1.0" />`
    );
    changes.push('added viewport meta');
  }
  return { updated, changes };
}

function detectInstalledDomPurifyPackage(repoRoot: string): 'isomorphic-dompurify' | 'dompurify' | null {
  const pkgPath = path.join(repoRoot, 'package.json');
  if (!fs.existsSync(pkgPath)) return null;
  try {
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };
    const deps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
    if (typeof deps['isomorphic-dompurify'] === 'string') return 'isomorphic-dompurify';
    if (typeof deps.dompurify === 'string') return 'dompurify';
  } catch {
    // ignore malformed package.json
  }
  return null;
}

function insertObjectLiteralPropertiesAst(
  source: string,
  objLiteral: any,
  insertionProps: string
): { start: number; end: number; replacement: string } {
  const props = objLiteral.properties;
  if (!props || props.length === 0) {
    const closeBracePos = objLiteral.getEnd() - 1;
    return { start: closeBracePos, end: closeBracePos, replacement: ` ${insertionProps} ` };
  }
  const hasTrailingComma = Boolean(props.hasTrailingComma);
  if (hasTrailingComma) {
    const closeBracePos = objLiteral.getEnd() - 1;
    return { start: closeBracePos, end: closeBracePos, replacement: ` ${insertionProps}, ` };
  }
  const lastProp = props[props.length - 1];
  const insertPos = lastProp.getEnd();
  return { start: insertPos, end: insertPos, replacement: `, ${insertionProps}` };
}

function fixCookieSecureFlags(source: string, relPath = 'cookies.ts'): string {
  const parsed = parseSourceFile(relPath, source);
  if (!parsed) return source;
  const { ts, sourceFile } = parsed;
  const edits: Array<{ start: number; end: number; replacement: string }> = [];

  const visit = (node: any): void => {
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      node.expression.name.text === 'cookie' &&
      Array.isArray(node.arguments) &&
      node.arguments.length >= 2
    ) {
      if (node.arguments.length === 2) {
        const secondArg = node.arguments[1];
        const insertPos = secondArg.getEnd();
        edits.push({
          start: insertPos,
          end: insertPos,
          replacement: ", { httpOnly: true, secure: true, sameSite: 'lax' }"
        });
      } else if (node.arguments.length >= 3 && ts.isObjectLiteralExpression(node.arguments[2])) {
        const optsObj = node.arguments[2];
        let hasHttpOnly = false;
        let hasSecure = false;
        let hasSameSite = false;

        for (const prop of optsObj.properties) {
          if (!ts.isPropertyAssignment(prop)) continue;
          const propName = ts.isIdentifier(prop.name)
            ? prop.name.text
            : ts.isStringLiteral(prop.name)
              ? prop.name.text
              : '';
          const init = prop.initializer;
          if (propName === 'httpOnly') {
            hasHttpOnly = true;
            if (init.kind === ts.SyntaxKind.FalseKeyword) {
              edits.push({ start: init.getStart(sourceFile), end: init.getEnd(), replacement: 'true' });
            }
          } else if (propName === 'secure') {
            hasSecure = true;
            if (init.kind === ts.SyntaxKind.FalseKeyword) {
              edits.push({ start: init.getStart(sourceFile), end: init.getEnd(), replacement: 'true' });
            }
          } else if (propName === 'sameSite') {
            hasSameSite = true;
            if (ts.isStringLiteral(init) && init.text.toLowerCase() === 'none') {
              edits.push({ start: init.getStart(sourceFile), end: init.getEnd(), replacement: "'lax'" });
            }
          }
        }

        const additions: string[] = [];
        if (!hasHttpOnly) additions.push('httpOnly: true');
        if (!hasSecure) additions.push('secure: true');
        if (!hasSameSite) additions.push("sameSite: 'lax'");
        if (additions.length > 0) {
          edits.push(insertObjectLiteralPropertiesAst(source, optsObj, additions.join(', ')));
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sourceFile);

  if (edits.length === 0) return source;
  let updated = source;
  for (const e of edits.sort((a, b) => b.start - a.start)) {
    updated = `${updated.slice(0, e.start)}${e.replacement}${updated.slice(e.end)}`;
  }
  return updated;
}

function fixMcpToolShellFalseAst(source: string, relPath: string): string {
  const parsed = parseSourceFile(relPath, source);
  if (!parsed) return source;
  const { ts, sourceFile } = parsed;
  const edits: Array<{ start: number; end: number; replacement: string }> = [];
  const TARGET_CALLEES = new Set(['spawn', 'spawnSync', 'execFile', 'execFileSync']);

  const visit = (node: any): void => {
    if (ts.isCallExpression(node) && Array.isArray(node.arguments) && node.arguments.length >= 2) {
      const calleeName = ts.isIdentifier(node.expression)
        ? node.expression.text
        : ts.isPropertyAccessExpression(node.expression)
          ? node.expression.name.text
          : '';
      if (TARGET_CALLEES.has(calleeName)) {
        if (node.arguments.length === 2) {
          const secondArg = node.arguments[1];
          const insertPos = secondArg.getEnd();
          edits.push({ start: insertPos, end: insertPos, replacement: ', { shell: false }' });
        } else if (node.arguments.length >= 3 && ts.isObjectLiteralExpression(node.arguments[2])) {
          const optsObj = node.arguments[2];
          let hasShell = false;
          for (const prop of optsObj.properties) {
            if (!ts.isPropertyAssignment(prop)) continue;
            const propName = ts.isIdentifier(prop.name)
              ? prop.name.text
              : ts.isStringLiteral(prop.name)
                ? prop.name.text
                : '';
            if (propName === 'shell') {
              hasShell = true;
              if (prop.initializer.kind === ts.SyntaxKind.TrueKeyword) {
                edits.push({
                  start: prop.initializer.getStart(sourceFile),
                  end: prop.initializer.getEnd(),
                  replacement: 'false'
                });
              }
            }
          }
          if (!hasShell) {
            edits.push(insertObjectLiteralPropertiesAst(source, optsObj, 'shell: false'));
          }
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sourceFile);

  if (edits.length === 0) return source;
  let updated = source;
  for (const e of edits.sort((a, b) => b.start - a.start)) {
    updated = `${updated.slice(0, e.start)}${e.replacement}${updated.slice(e.end)}`;
  }
  return updated;
}

function insertPythonImportOs(source: string): string {
  if (/^\s*import\s+os\b/m.test(source) || /^\s*from\s+os\s+import\b/m.test(source)) {
    return source;
  }
  const eol = source.includes('\r\n') ? '\r\n' : '\n';
  const lines = source.split(/\r?\n/);
  let insertIdx = 0;

  // Preserve shebang and PEP 263 coding comments
  while (insertIdx < lines.length) {
    const t = lines[insertIdx]!.trim();
    if (insertIdx === 0 && t.startsWith('#!')) {
      insertIdx++;
      continue;
    }
    if (insertIdx <= 1 && /^#.*coding[:=]/.test(t)) {
      insertIdx++;
      continue;
    }
    if (t === '') {
      insertIdx++;
      continue;
    }
    break;
  }

  // Preserve leading module docstring
  if (insertIdx < lines.length) {
    const t = lines[insertIdx]!.trim();
    const docDelim = t.startsWith('"""') ? '"""' : t.startsWith("'''") ? "'''" : null;
    if (docDelim) {
      if (t.length >= 6 && t.endsWith(docDelim)) {
        insertIdx++;
      } else {
        insertIdx++;
        while (insertIdx < lines.length && !lines[insertIdx]!.includes(docDelim)) {
          insertIdx++;
        }
        if (insertIdx < lines.length) insertIdx++;
      }
    }
  }

  // Preserve all `from __future__ import ...` statements (Python requires them first)
  while (insertIdx < lines.length) {
    const t = lines[insertIdx]!.trim();
    if (t === '' || t.startsWith('#') || t.startsWith('from __future__ import ')) {
      insertIdx++;
      continue;
    }
    break;
  }

  lines.splice(insertIdx, 0, 'import os');
  return lines.join(eol);
}

/**
 * AST byte-offset codemod: wraps direct localStorage/sessionStorage/window accesses inside
 * React useState(...) initializers with `typeof window !== 'undefined'`.
 */
function fixReactSsrWindowGuardAst(source: string, relPath: string): string {
  const parsed = parseSourceFile(relPath, source);
  if (!parsed) return source;
  const { ts, sourceFile } = parsed;
  const edits: Array<{ start: number; end: number; replacement: string }> = [];

  const visit = (node: any): void => {
    if (
      ts.isCallExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === 'useState' &&
      node.arguments.length >= 1
    ) {
      const arg = node.arguments[0];
      const argText = arg.getText(sourceFile);
      const touchesBrowserGlobal =
        /\b(?:localStorage\.getItem|sessionStorage\.getItem|window\.innerWidth|window\.matchMedia)\s*\(/.test(
          argText
        );
      const hasWindowGuard = /typeof\s+window\s*[!=]==?\s*['"]undefined['"]/.test(argText);
      if (touchesBrowserGlobal && !hasWindowGuard) {
        const start = arg.getStart(sourceFile);
        const end = arg.getEnd();
        const isArrow = ts.isArrowFunction(arg) || ts.isFunctionExpression(arg);
        const fallback = /window\.innerWidth/.test(argText) ? '0' : 'null';
        if (isArrow && arg.body && !ts.isBlock(arg.body)) {
          const bodyStart = arg.body.getStart(sourceFile);
          const bodyEnd = arg.body.getEnd();
          const bodyExpr = arg.body.getText(sourceFile);
          edits.push({
            start: bodyStart,
            end: bodyEnd,
            replacement: `(typeof window !== 'undefined' ? (${bodyExpr}) : ${fallback})`
          });
        } else if (!isArrow) {
          edits.push({
            start,
            end,
            replacement: `() => (typeof window !== 'undefined' ? (${argText}) : ${fallback})`
          });
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sourceFile);

  if (edits.length === 0) return source;
  let updated = source;
  for (const e of edits.sort((a, b) => b.start - a.start)) {
    updated = `${updated.slice(0, e.start)}${e.replacement}${updated.slice(e.end)}`;
  }
  return updated;
}

/**
 * AST byte-offset codemod: saves prior document.body/documentElement.style.<prop> inside
 * useEffect() and restores it in the unmount cleanup callback instead of clobbering.
 */
function fixReactEffectStyleRestoreAst(source: string, relPath: string): string {
  const parsed = parseSourceFile(relPath, source);
  if (!parsed) return source;
  const { ts, sourceFile } = parsed;
  const edits: Array<{ start: number; end: number; replacement: string }> = [];

  const STYLE_ASSIGN_RE =
    /(document\.(?:body|documentElement)\.style\.(overflow|position|paddingRight|height|width))\s*=\s*(['"][^'"]*['"])/;

  const visit = (node: any): void => {
    if (
      ts.isCallExpression(node) &&
      ts.isIdentifier(node.expression) &&
      node.expression.text === 'useEffect' &&
      node.arguments.length >= 1
    ) {
      const cb = node.arguments[0];
      if ((ts.isArrowFunction(cb) || ts.isFunctionExpression(cb)) && cb.body && ts.isBlock(cb.body)) {
        const bodyText = cb.body.getText(sourceFile);
        const savesPrev =
          /\bconst\s+(?:prev|previous|orig|original|prior|old)[A-Za-z0-9_]*\s*=\s*document\.(?:body|documentElement)\.style\./i.test(
            bodyText
          );
        const m = STYLE_ASSIGN_RE.exec(bodyText);
        if (m && !savesPrev) {
          const stylePropRef = m[1]!;
          const propName = m[2]!;
          const prevVar = `prev${propName.charAt(0).toUpperCase()}${propName.slice(1)}`;
          const hasReturnCleanup = /\breturn\s*\(\s*\)\s*=>|\breturn\s+function\b/.test(bodyText);

          // Rewrite the block body deterministically
          let nextBody = bodyText;
          // Insert `const prevX = document.body.style.x;` immediately before the first style assignment
          const escapedRef = stylePropRef.replace(/\./g, '\\.');
          nextBody = nextBody.replace(
            new RegExp(`([ \\t]*)(${escapedRef}\\s*=\\s*['"][^'"]*['"])`),
            `$1const ${prevVar} = ${stylePropRef};\n$1$2`
          );
          if (hasReturnCleanup) {
            // Replace hardcoded string reset inside return cleanup with prevVar
            nextBody = nextBody.replace(
              new RegExp(`(return\\s*(?:\\(\\s*\\)\\s*=>|function\\s*\\(\\s*\\))[\\s\\S]*?${escapedRef}\\s*=\\s*)['"][^'"]*['"]`),
              `$1${prevVar}`
            );
          } else {
            // Append cleanup return before final closing brace
            nextBody = nextBody.replace(
              /\n?([ \t]*)\}$/,
              `\n$1  return () => { ${stylePropRef} = ${prevVar}; };\n$1}`
            );
          }
          if (nextBody !== bodyText) {
            edits.push({
              start: cb.body.getStart(sourceFile),
              end: cb.body.getEnd(),
              replacement: nextBody
            });
          }
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sourceFile);

  if (edits.length === 0) return source;
  let updated = source;
  for (const e of edits.sort((a, b) => b.start - a.start)) {
    updated = `${updated.slice(0, e.start)}${e.replacement}${updated.slice(e.end)}`;
  }
  return updated;
}

/**
 * AST byte-offset codemod: adds concurrency, removeOnComplete, and removeOnFail bounds
 * to BullMQ `new Worker(...)` calls without breaking nested arrow-function parens.
 */
function fixBullmqWorkerRetentionAst(source: string, relPath: string): string {
  if (!/\bbullmq\b/i.test(source) || /\b(?:removeOnComplete|removeOnFail|concurrency)\b/.test(source)) {
    return source;
  }
  const parsed = parseSourceFile(relPath, source);
  if (!parsed) return source;
  const { ts, sourceFile } = parsed;
  const edits: Array<{ start: number; end: number; replacement: string }> = [];
  const bounds = 'concurrency: 5, removeOnComplete: { count: 1000 }, removeOnFail: { count: 5000 }';

  const visit = (node: any): void => {
    if (
      ts.isNewExpression(node) &&
      node.expression &&
      ((ts.isIdentifier(node.expression) && node.expression.text === 'Worker') ||
        (ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === 'Worker')) &&
      Array.isArray(node.arguments) &&
      node.arguments.length >= 2
    ) {
      if (node.arguments.length === 2) {
        const lastArg = node.arguments[1];
        const insertPos = lastArg.getEnd();
        edits.push({ start: insertPos, end: insertPos, replacement: `, { ${bounds} }` });
      } else if (node.arguments.length >= 3 && ts.isObjectLiteralExpression(node.arguments[2])) {
        const optsObj = node.arguments[2];
        const rawObj = optsObj.getText(sourceFile);
        if (!/\b(?:removeOnComplete|removeOnFail|concurrency)\b/.test(rawObj)) {
          edits.push(insertObjectLiteralPropertiesAst(source, optsObj, bounds));
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sourceFile);

  if (edits.length === 0) return source;
  let updated = source;
  for (const e of edits.sort((a, b) => b.start - a.start)) {
    updated = `${updated.slice(0, e.start)}${e.replacement}${updated.slice(e.end)}`;
  }
  return updated;
}

/**
 * AST byte-offset codemod: inserts a property into an options ObjectLiteralExpression of matching LLM/Agent calls,
 * immune to nested `{ role: 'user', ... }` objects inside `messages: [...]`.
 */
function fixLlmCallOptionAst(params: {
  source: string;
  relPath: string;
  matchCallee: (callee: string) => boolean;
  requirePropPattern?: RegExp;
  skipIfMatches: RegExp;
  insertionProp: string;
}): string {
  const parsed = parseSourceFile(params.relPath, params.source);
  if (!parsed) return params.source;
  const { ts, sourceFile } = parsed;
  const edits: Array<{ start: number; end: number; replacement: string }> = [];

  const visit = (node: any): void => {
    if (ts.isCallExpression(node) && Array.isArray(node.arguments) && node.arguments.length >= 1) {
      const calleeText = node.expression.getText(sourceFile).replace(/\s+/g, '');
      if (params.matchCallee(calleeText)) {
        const firstArg = node.arguments[0];
        if (ts.isObjectLiteralExpression(firstArg)) {
          const objText = firstArg.getText(sourceFile);
          const hasReq = !params.requirePropPattern || params.requirePropPattern.test(objText);
          if (hasReq && !params.skipIfMatches.test(objText)) {
            edits.push(insertObjectLiteralPropertiesAst(params.source, firstArg, params.insertionProp));
          }
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sourceFile);

  if (edits.length === 0) return params.source;
  let updated = params.source;
  for (const e of edits.sort((a, b) => b.start - a.start)) {
    updated = `${updated.slice(0, e.start)}${e.replacement}${updated.slice(e.end)}`;
  }
  return updated;
}

export function planDeterministicCodemods(opts: {
  repoRoot: string;
  files: readonly RepoFileEntry[];
  findings?: readonly AuditFinding[];
  staticDir?: string;
  /** Optional subset of codemod IDs to plan independently (filtered BEFORE cumulative chaining). */
  codemodIds?: readonly DeterministicCodemodId[];
}): CodemodProposal[] {
  const proposals: CodemodProposal[] = [];
  const allowedCodemodIds =
    opts.codemodIds && opts.codemodIds.length > 0 ? new Set(opts.codemodIds) : undefined;
  const isCodemodAllowed = (id: DeterministicCodemodId): boolean =>
    !allowedCodemodIds || allowedCodemodIds.has(id);
  const findings = opts.findings ?? [];
  const findingsByFile = new Map<string, Set<string>>();
  for (const f of findings) {
    if (!f.filePath) continue;
    const norm = f.filePath.replaceAll('\\', '/');
    const set = findingsByFile.get(norm) ?? new Set<string>();
    set.add(f.bugClass);
    findingsByFile.set(norm, set);
  }

  // 1. .gitignore hardening
  const gitignorePath = path.join(opts.repoRoot, '.gitignore');
  const requiredEntries = ['node_modules/', 'dist/', 'out/', '.env', '.env.local'];
  if (isCodemodAllowed('gitignore-hardening')) {
    if (!fs.existsSync(gitignorePath)) {
      proposals.push({
        codemodId: 'gitignore-hardening',
        bugClass: 'missing-gitignore',
        filePath: '.gitignore',
        description: 'Create .gitignore excluding node_modules/, dist/, out/, .env, .env.local',
        beforeContent: '',
        afterContent: `${requiredEntries.join('\n')}\n`
      });
    } else {
      const current = fs.readFileSync(gitignorePath, 'utf8');
      const missing = requiredEntries.filter((e) => !current.includes(e.replace(/\/$/, '')));
      if (missing.length > 0) {
        const sep = current.endsWith('\n') ? '' : '\n';
        proposals.push({
          codemodId: 'gitignore-hardening',
          bugClass: 'missing-gitignore',
          filePath: '.gitignore',
          description: `Append missing .gitignore entries: ${missing.join(', ')}`,
          beforeContent: current,
          afterContent: `${current}${sep}${missing.join('\n')}\n`
        });
      }
    }
  }

  // 2. Baseline _headers for public/ or explicit staticDir
  const candidatePublic = opts.staticDir
    ? path.resolve(opts.staticDir)
    : fs.existsSync(path.join(opts.repoRoot, 'public'))
      ? path.join(opts.repoRoot, 'public')
      : undefined;
  if (
    isCodemodAllowed('edge-security-headers') &&
    candidatePublic &&
    fs.existsSync(candidatePublic) &&
    fs.statSync(candidatePublic).isDirectory()
  ) {
    const headersFile = path.join(candidatePublic, '_headers');
    if (!fs.existsSync(headersFile)) {
      const rel = path.relative(opts.repoRoot, headersFile).split(path.sep).join('/');
      proposals.push({
        codemodId: 'edge-security-headers',
        bugClass: 'missing-security-headers',
        filePath: rel,
        description: 'Add strict baseline _headers (nosniff, DENY, Referrer-Policy, HSTS)',
        beforeContent: '',
        afterContent: DEFAULT_HEADERS_CONTENT
      });
    }
  }

  // 3. Per-file deterministic codemods
  for (const file of opts.files) {
    const rel = file.relPath.replaceAll('\\', '/');
    const lower = rel.toLowerCase();
    if (/(?:^|\/)(?:__tests__|fixtures)\//.test(rel) || /\.(?:test|spec)\.[a-z]+$/i.test(lower) || lower.endsWith('.auditor.ts')) {
      continue;
    }

    const priorForRel = [...proposals].reverse().find((p) => p.filePath === rel);
    let current = priorForRel ? priorForRel.afterContent : file.readText();
    if (!current) continue;
    const fileBugs = findingsByFile.get(rel);

    const recordTransform = (
      codemodId: DeterministicCodemodId,
      bugClass: string,
      description: string,
      nextContent: string
    ): void => {
      if (!isCodemodAllowed(codemodId)) return;
      if (nextContent === current) return;
      if (hasNewTypeScriptSyntaxErrors(current, nextContent, rel)) return;
      proposals.push({
        codemodId,
        bugClass,
        filePath: rel,
        description,
        beforeContent: current,
        afterContent: nextContent
      });
      current = nextContent;
    };

    // 3a. target="_blank" noopener noreferrer
    if (/\.(?:html|tsx|jsx)$/.test(lower)) {
      const anchorRes = fixBlankAnchors(current);
      if (anchorRes.count > 0) {
        recordTransform(
          'noopener-noreferrer-links',
          'unsafe-external-link',
          `Add rel="noopener noreferrer" to ${anchorRes.count} target="_blank" link(s)`,
          anchorRes.updated
        );
      }
    }

    // 3b. HTML baseline meta & <meta> CSP ignored-directive cleanup
    if (lower.endsWith('index.html')) {
      const metaRes = fixHtmlBaselineMeta(current);
      if (metaRes.changes.length > 0) {
        recordTransform(
          'html-baseline-meta',
          'missing-document-lang',
          `HTML baseline: ${metaRes.changes.join(', ')}`,
          metaRes.updated
        );
      }
    }

    if (isCodemodAllowed('meta-csp-ignored-cleanup') && /\.html?$/.test(lower)) {
      const cspMetaRes = cleanMetaCspInHtml(current);
      if (cspMetaRes.changed) {
        recordTransform(
          'meta-csp-ignored-cleanup',
          'meta-csp-ignored-directive',
          'Remove ignored directives / Report-Only from <meta> CSP per W3C CSP Level 3 §3.3',
          cspMetaRes.updated
        );
        if (cspMetaRes.extractedFrameAncestors && candidatePublic) {
          const headersFile = path.join(candidatePublic, '_headers');
          const headersRel = path.relative(opts.repoRoot, headersFile).split(path.sep).join('/');
          const existingProposal = [...proposals].reverse().find((p) => p.filePath === headersRel);
          if (existingProposal) {
            const migrated = migrateFrameAncestorsIntoDotHeaders(
              existingProposal.afterContent,
              cspMetaRes.extractedFrameAncestors
            );
            if (migrated.changed) {
              proposals.push({
                codemodId: 'meta-csp-ignored-cleanup',
                bugClass: 'meta-csp-ignored-directive',
                filePath: headersRel,
                description: `Migrate ${cspMetaRes.extractedFrameAncestors} from <meta> CSP into HTTP ${headersRel}`,
                beforeContent: existingProposal.afterContent,
                afterContent: migrated.updated
              });
            }
          } else if (fs.existsSync(headersFile)) {
            const rawHeaders = fs.readFileSync(headersFile, 'utf8');
            const migrated = migrateFrameAncestorsIntoDotHeaders(
              rawHeaders,
              cspMetaRes.extractedFrameAncestors
            );
            if (migrated.changed) {
              proposals.push({
                codemodId: 'meta-csp-ignored-cleanup',
                bugClass: 'meta-csp-ignored-directive',
                filePath: headersRel,
                description: `Migrate ${cspMetaRes.extractedFrameAncestors} from <meta> CSP into HTTP ${headersRel}`,
                beforeContent: rawHeaders,
                afterContent: migrated.updated
              });
            }
          }
        }
      }
    }

    // 3c. Deprecated Permissions-Policy cleanup
    if (/(?:^|\/)_headers$|headers|config|next\.config|vercel\.json/i.test(rel)) {
      const cleanedPolicy = current
        .replace(/,?\s*(?:interest-cohort|document-domain|ambient-light-sensor|battery)=\(\)/gi, '')
        .replace(/Permissions-Policy:\s*,\s*/gi, 'Permissions-Policy: ');
      recordTransform(
        'deprecated-permissions-policy-cleanup',
        'deprecated-permissions-policy-directive',
        'Remove deprecated Permissions-Policy directives',
        cleanedPolicy
      );
    }

    // 3d. Deprecated HTTP headers cleanup & NEL-safe Report-To -> Reporting-Endpoints migration
    if (/(?:^|\/)_headers$/i.test(rel)) {
      const cleanedHeaders = current.replace(
        /^[ \t]*(?:X-XSS-Protection|Expect-CT|Public-Key-Pins):[^\r\n]*\r?\n?/gim,
        ''
      );
      recordTransform(
        'deprecated-http-headers-cleanup',
        'deprecated-http-header-or-csp',
        'Remove obsolete HTTP headers (X-XSS-Protection, Expect-CT, Public-Key-Pins)',
        cleanedHeaders
      );

      const rtRes = migrateReportToInDotHeaders(current);
      if (rtRes.changed) {
        recordTransform(
          'report-to-to-reporting-endpoints',
          'deprecated-http-header-or-csp',
          'Migrate non-NEL Report-To header to W3C Reporting-Endpoints',
          rtRes.updated
        );
      }
    }

    // 3e. CORS wildcard -> env allowlist (only when flagged or explicit wildcard header)
    if (fileBugs?.has('cors-wildcard') && /Access-Control-Allow-Origin['"]\s*,\s*['"]\*['"]/.test(current)) {
      const updated = current.replace(
        /(Access-Control-Allow-Origin['"]\s*,\s*)['"]\*['"]/g,
        "$1(process.env.ALLOWED_ORIGIN ?? '')"
      );
      recordTransform(
        'cors-env-allowlist',
        'cors-wildcard',
        'Replace wildcard Access-Control-Allow-Origin "*" with env allowlist',
        updated
      );
    }

    // 3f. Cookie secure flags (2-arg and 3-arg res.cookie with sameSite: 'lax')
    if (
      (fileBugs?.has('session-cookie-unsafe-options') || fileBugs?.has('insecure-cookie-flags')) &&
      /\.cookie\s*\(/.test(current)
    ) {
      const updated = fixCookieSecureFlags(current, rel);
      recordTransform(
        'cookie-secure-flags',
        'session-cookie-unsafe-options',
        'Enforce httpOnly, secure, and sameSite: "lax" flags on res.cookie()',
        updated
      );
    }

    // 3g. Portable standard Web Crypto constant-time secret compare (async callers; zero node:crypto / Buffer.from)
    if (fileBugs?.has('non-constant-time-secret-compare')) {
      const timingRes = applyPortableWebCryptoTimingSafeCompare(rel, current);
      if (timingRes.updated) {
        recordTransform(
          'timing-safe-secret-compare',
          'non-constant-time-secret-compare',
          'Replace === secret comparison with portable standard Web Crypto SHA-256 constant-time compare',
          timingRes.updated
        );
      }
    }

    // 3h. Edge cache / error response no-store
    if (fileBugs?.has('edge-cache-auth-leak') && /Cache-Control['"]\s*,\s*['"][^'"]*public/i.test(current)) {
      const updated = current.replace(
        /(Cache-Control['"]\s*,\s*)['"][^'"]*public[^'"]*['"]/gi,
        "$1'private, no-store'"
      );
      recordTransform(
        'express-json-error-no-store',
        'edge-cache-auth-leak',
        'Replace public Cache-Control on auth-aware response with private, no-store',
        updated
      );
    }

    // 3i. Strict digit parsing for unguarded parseInt / Number.parseInt (AST-backed)
    if (fileBugs?.has('unguarded-prefix-parseint-input') && /\bparseInt\s*\(/.test(current)) {
      const updated = fixStrictDigitParseIntAst(current, rel);
      if (updated !== current) {
        recordTransform(
          'strict-digit-parseint',
          'unguarded-prefix-parseint-input',
          'Guard parseInt(..., 10) / Number.parseInt(..., 10) with strict /^\\d+$/ numeric validation',
          updated
        );
      }
    }

    // 3j. Fetch AbortSignal.timeout(10_000) — AST-backed so method definitions like `async fetch(req)` are never mutated
    if (fileBugs?.has('outbound-fetch-missing-timeout')) {
      const fetchCalls = findCallExpressions(current, ['fetch'], rel).filter(
        (c) => c.callee === 'fetch' && c.argCount === 1 && c.node
      );
      if (fetchCalls.length > 0) {
        const edits: Array<{ start: number; end: number; replacement: string }> = [];
        for (const call of fetchCalls) {
          const argText = call.argsText[0]?.trim();
          if (!argText) continue;
          const start = typeof call.node.getStart === 'function' ? call.node.getStart() : -1;
          const end = typeof call.node.getEnd === 'function' ? call.node.getEnd() : -1;
          if (start >= 0 && end > start) {
            edits.push({
              start,
              end,
              replacement: `fetch(${argText}, { signal: AbortSignal.timeout(10_000) })`
            });
          }
        }
        if (edits.length > 0) {
          let updated = current;
          for (const e of edits.sort((a, b) => b.start - a.start)) {
            updated = `${updated.slice(0, e.start)}${e.replacement}${updated.slice(e.end)}`;
          }
          recordTransform(
            'fetch-abort-signal-timeout',
            'outbound-fetch-missing-timeout',
            'Attach AbortSignal.timeout(10_000) to outbound fetch() call',
            updated
          );
        }
      }
    }

    // 3k. Prototype pollution guard (AST-driven; handles for..in, Object.keys, Reflect.ownKeys, single-statement bodies)
    if (fileBugs?.has('prototype-pollution-unsafe-merge')) {
      const updated = applyAstProtoPollutionKeyGuard(rel, current);
      if (updated) {
        recordTransform(
          'proto-pollution-key-guard',
          'prototype-pollution-unsafe-merge',
          'Insert __proto__/constructor/prototype key guard inside object merge loop',
          updated
        );
      }
    }

    // 3l. Next.js poweredByHeader: false
    if (/^next\.config\.(?:js|mjs|ts|cjs)$/i.test(path.posix.basename(rel)) && !/poweredByHeader\s*:\s*false/.test(current)) {
      const cfgRe = /(const\s+\w+\s*(?::[^=]+)?=\s*\{|export\s+default\s*\{|module\.exports\s*=\s*\{)/;
      if (cfgRe.test(current)) {
        const updated = current.replace(cfgRe, '$1\n  poweredByHeader: false,');
        recordTransform(
          'nextjs-powered-by-false',
          'nextjs-unsafe-config',
          'Set poweredByHeader: false in Next.js config',
          updated
        );
      }
    }

    // 3m. Dockerfile non-root USER (uses `USER node` on Node base images, portable numeric UID `USER 1000:1000` otherwise)
    if (path.posix.basename(rel).toLowerCase() === 'dockerfile' && !/^\s*USER\s+(?!root\b)/im.test(current)) {
      const sep = current.endsWith('\n') ? '' : '\n';
      const userLine = /^\s*FROM\s+[^\r\n]*\bnode\b/im.test(current) ? 'USER node' : 'USER 1000:1000';
      recordTransform(
        'dockerfile-non-root-user',
        'docker-root-or-secret-arg',
        `Append non-root ${userLine} directive to Dockerfile`,
        `${current}${sep}${userLine}\n`
      );
    }

    // 3n. GitHub Actions permissions + SHA pinning (keeps inline version comment outside quotes)
    if (/(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i.test(rel)) {
      if (!/^\s*permissions\s*:/m.test(current)) {
        const updated = current.replace(/^(on\s*:[\s\S]*?)(\r?\njobs\s*:)/m, '$1\npermissions:\n  contents: read\n$2');
        recordTransform(
          'github-actions-permissions-least-privilege',
          'github-actions-missing-permissions',
          'Add least-privilege top-level permissions: contents: read block',
          updated
        );
      }

      let pinned = current;
      for (const [tagRef, { shaRef, comment }] of Object.entries(KNOWN_ACTION_SHA_PINS)) {
        const re = new RegExp(`(uses\\s*:\\s*)(['"]?)${tagRef.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(\\2)`, 'g');
        pinned = pinned.replace(re, `$1$2${shaRef}$3 # ${comment}`);
      }
      recordTransform(
        'github-actions-sha-pinning',
        'github-actions-unpinned-sha',
        'Pin official actions/*@v4 tags to immutable 40-char commit SHAs',
        pinned
      );

      // 3n2. Deploy/release GitHub Actions timeout-minutes hardening (only when workflow is deploy/publish/release or write-scoped and lacks timeout-minutes)
      if (
        (/(?:deploy|publish|release|cd)/i.test(path.posix.basename(rel)) ||
          /^\s*(?:contents|packages|id-token)\s*:\s*write\b/m.test(current)) &&
        !/^\s*timeout-minutes\s*:\s*\d+/m.test(current) &&
        /^([ \t]+)(runs-on\s*:[^\r\n]+)$/m.test(current)
      ) {
        const withTimeout = current.replace(
          /^([ \t]+)(runs-on\s*:[^\r\n]+)$/m,
          '$1$2\n$1timeout-minutes: 30'
        );
        recordTransform(
          'github-actions-timeout-minutes',
          'ci-checkout-timeout-and-dockerfile-digest',
          'Add explicit timeout-minutes: 30 to deploy/release GitHub Actions job',
          withTimeout
        );
      }
    }

    // --- Wave E3: 14 New Strictly Deterministic, Zero-New-Dependency Codemods (20 -> 34) ---

    // 3o. Hono CORS wildcard -> env allowlist
    if (/\.(?:ts|tsx|js|jsx|mjs|cjs)$/.test(lower) && /\bhono\b/i.test(current)) {
      if (/\bcors\s*\(\s*\{[\s\S]{0,160}\borigin\s*:\s*['"]\*['"]/.test(current)) {
        const updated = current.replace(
          /(\bcors\s*\(\s*\{[\s\S]{0,160}\borigin\s*:\s*)['"]\*['"]/g,
          "$1(process.env.ALLOWED_ORIGIN ?? '')"
        );
        recordTransform(
          'hono-cors-allowlist',
          'modern-framework-security-gap',
          'Replace Hono cors() wildcard origin "*" with environment origin allowlist',
          updated
        );
      }
    }

    // 3p. Svelte {@html} & Astro set:html sanitization — ONLY when dompurify/isomorphic-dompurify is already in package.json
    if (/\.(?:svelte|astro)$/.test(lower)) {
      const installedPurify = detectInstalledDomPurifyPackage(opts.repoRoot);
      if (installedPurify) {
        let updated = current;
        let touched = false;
        if (lower.endsWith('.svelte')) {
          updated = updated.replace(/\{@html\s+([^}]+)\}/g, (full, expr: string) => {
            if (/DOMPurify\.sanitize|sanitizeHtml/i.test(expr)) return full;
            touched = true;
            return `{@html DOMPurify.sanitize(${expr.trim()})}`;
          });
          if (touched && !/\bDOMPurify\b[\s\S]*from\s+['"]/.test(current)) {
            if (/<script\b[^>]*>/.test(updated)) {
              updated = updated.replace(
                /(<script\b[^>]*>)/,
                `$1\n  import DOMPurify from '${installedPurify}';`
              );
            } else {
              updated = `<script>\n  import DOMPurify from '${installedPurify}';\n</script>\n${updated}`;
            }
          }
        } else if (lower.endsWith('.astro')) {
          updated = updated.replace(/set:html=\{([^}]+)\}/g, (full, expr: string) => {
            if (/DOMPurify\.sanitize|sanitizeHtml/i.test(expr)) return full;
            touched = true;
            return `set:html={DOMPurify.sanitize(${expr.trim()})}`;
          });
          if (touched && !/\bDOMPurify\b[\s\S]*from\s+['"]/.test(current)) {
            if (/^---\r?\n/.test(updated)) {
              updated = updated.replace(/^---\r?\n/, `---\nimport DOMPurify from '${installedPurify}';\n`);
            } else {
              updated = `---\nimport DOMPurify from '${installedPurify}';\n---\n${updated}`;
            }
          }
        }
        if (touched) {
          recordTransform(
            'svelte-astro-html-sanitize',
            'modern-framework-security-gap',
            `Wrap raw HTML injection sink with DOMPurify.sanitize() using installed ${installedPurify}`,
            updated
          );
        }
      }
    }

    // 3q. React SSR window/localStorage guard inside useState() (AST byte-offset)
    if (/\.(?:tsx|jsx|ts|js)$/.test(lower) && /\buseState\s*\(/.test(current)) {
      const updated = fixReactSsrWindowGuardAst(current, rel);
      recordTransform(
        'react-ssr-window-guard',
        'react-ssr-hydration-or-effect-race',
        'Guard browser globals inside useState() with typeof window !== "undefined"',
        updated
      );
    }

    // 3r. React useEffect document.body/documentElement style save+restore (AST byte-offset)
    if (/\.(?:tsx|jsx|ts|js)$/.test(lower) && /\buseEffect\s*\(/.test(current)) {
      const updated = fixReactEffectStyleRestoreAst(current, rel);
      recordTransform(
        'react-effect-style-restore',
        'react-ssr-hydration-or-effect-race',
        'Save and restore previous document.body/documentElement.style in useEffect cleanup',
        updated
      );
    }

    // 3s. BullMQ Worker retention & concurrency bounds (AST byte-offset)
    if (/\.(?:ts|tsx|js|jsx|mjs|cjs)$/.test(lower) && /\bbullmq\b/i.test(current)) {
      const updated = fixBullmqWorkerRetentionAst(current, rel);
      recordTransform(
        'bullmq-worker-retention-bounds',
        'modern-framework-security-gap',
        'Add concurrency, removeOnComplete, and removeOnFail bounds to BullMQ Worker',
        updated
      );
    }

    // 3t. LLM max_tokens / maxTokens cap (AST byte-offset, immune to nested message objects)
    if (
      /\.(?:ts|tsx|js|jsx|mjs|cjs)$/.test(lower) &&
      (fileBugs?.has('llm-unbounded-token-cost') ||
        /\b(?:chat\.completions\.create|messages\.create|generateText|streamText|generateObject|streamObject)\s*\(/.test(current))
    ) {
      let updated = fixLlmCallOptionAst({
        source: current,
        relPath: rel,
        matchCallee: (c) => /(?:^|\.)(?:chat\.completions\.create|messages\.create)$/.test(c),
        skipIfMatches: /\b(?:max_tokens|max_completion_tokens|maxOutputTokens|maxTokens)\b/,
        insertionProp: 'max_tokens: 1024'
      });
      updated = fixLlmCallOptionAst({
        source: updated,
        relPath: rel,
        matchCallee: (c) => /^(?:generateText|streamText|generateObject|streamObject)$/.test(c),
        requirePropPattern: /\b(?:model|prompt|messages|schema)\b/,
        skipIfMatches: /\b(?:max_tokens|max_completion_tokens|maxOutputTokens|maxTokens)\b/,
        insertionProp: 'maxTokens: 1024'
      });
      recordTransform(
        'llm-max-tokens-cap',
        'llm-unbounded-token-cost',
        'Attach explicit output token cap (max_tokens / maxTokens: 1024) to LLM call',
        updated
      );
    }

    // 3u. Vercel AI SDK agent maxSteps cap (AST byte-offset)
    if (
      /\.(?:ts|tsx|js|jsx|mjs|cjs)$/.test(lower) &&
      /\b(?:generateText|streamText|generateObject|streamObject)\s*\(/.test(current)
    ) {
      const updated = fixLlmCallOptionAst({
        source: current,
        relPath: rel,
        matchCallee: (c) => /^(?:generateText|streamText|generateObject|streamObject)$/.test(c),
        requirePropPattern: /\btools\s*[:},]/,
        skipIfMatches: /\b(?:maxSteps|stopWhen|maxIterations|maxTurns)\b/,
        insertionProp: 'maxSteps: 5'
      });
      recordTransform(
        'llm-agent-max-steps-cap',
        'llm-agent-runaway-loop-or-drain',
        'Add explicit maxSteps: 5 cap to Vercel AI SDK agentic tool-calling invocation',
        updated
      );
    }

    // 3v. MCP tool shell: false enforcement (AST-backed per-call for 2-arg and 3-arg spawn/execFile)
    if (
      /\.(?:ts|tsx|js|jsx|mjs|cjs)$/.test(lower) &&
      /\b(?:server\.tool|server\.registerTool|CallToolRequestSchema)\b/.test(current) &&
      /\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(/.test(current)
    ) {
      const updated = fixMcpToolShellFalseAst(current, rel);
      recordTransform(
        'mcp-tool-shell-false',
        'mcp-tool-unvalidated-sink',
        'Enforce shell: false on child_process spawn/execFile inside MCP tool handler',
        updated
      );
    }

    // 3w. MCP destructive tool hint annotation
    if (
      /\.(?:ts|tsx|js|jsx|mjs|cjs)$/.test(lower) &&
      /\b(?:server\.tool|server\.registerTool)\s*\(/.test(current)
    ) {
      const updated = current.replace(
        /(\bserver\.(?:tool|registerTool)\s*\(\s*['"`]([a-zA-Z0-9_.-]+)['"`]\s*,\s*['"`][^'"`]*['"`]\s*,\s*)(async\s*\(|\()/g,
        (full, prefix: string, toolName: string, fnStart: string) => {
          if (!DESTRUCTIVE_TOOL_NAME_RE.test(toolName)) return full;
          if (/destructiveHint\s*:\s*true/.test(full)) return full;
          return `${prefix}{ annotations: { destructiveHint: true } }, ${fnStart}`;
        }
      );
      recordTransform(
        'mcp-destructive-tool-hint',
        'mcp-unguarded-destructive-tool',
        'Add { annotations: { destructiveHint: true } } to destructive MCP tool registration',
        updated
      );
    }

    // 3x. Production accidental noindex guard (HTML, Next.js layout.*, _headers)
    if (
      /\.html?$/i.test(lower) &&
      !/(?:^|\/)(?:404|500|offline|checkout-success|success|cancel|admin|preview|staging|draft)\.html$/i.test(lower)
    ) {
      const updated = current
        .split(/(<!--[\s\S]*?(?:-->|$))/g)
        .map((seg) =>
          seg.startsWith('<!--')
            ? seg
            : seg.replace(/[ \t]*<meta\b[^>]*>\r?\n?/gi, (full) =>
                /\bname\s*=\s*["']robots["']/i.test(full) &&
                /\bcontent\s*=\s*["'][^"']*\bnoindex\b[^"']*["']/i.test(full)
                  ? ''
                  : full
              )
        )
        .join('');
      recordTransform(
        'production-noindex-guard',
        'pr-accidental-noindex-or-bad-canonical',
        'Remove unconditional <meta name="robots" content="noindex"> from production HTML',
        updated
      );
    } else if (/(?:^|\/)(?:src\/)?app\/(?:.*\/)?(?:layout|page)\.(?:tsx|ts|jsx|js)$/i.test(lower) && /\bmetadata\b/.test(current)) {
      if (/\brobots\s*:\s*\{\s*[^}]{0,120}\bindex\s*:\s*false\b/.test(current) && !/\bVERCEL_ENV|NODE_ENV\b/.test(current)) {
        const updated = current.replace(
          /\brobots\s*:\s*\{[^}]*\bindex\s*:\s*false[^}]*\}/,
          "robots: process.env.VERCEL_ENV === 'production' ? { index: true, follow: true } : { index: false, follow: false }"
        );
        recordTransform(
          'production-noindex-guard',
          'pr-accidental-noindex-or-bad-canonical',
          'Gate Next.js metadata.robots noindex strictly behind non-production VERCEL_ENV check',
          updated
        );
      }
    } else if (/(?:^|\/)_headers$/i.test(lower)) {
      const lines = current.split(/\r?\n/);
      const eol = current.includes('\r\n') ? '\r\n' : '\n';
      let inRootBlock = false;
      let changedNoindexHeader = false;
      const keptLines: string[] = [];
      for (const line of lines) {
        const trimmed = line.trim();
        if (trimmed && !trimmed.startsWith('#') && !/^\s/.test(line)) {
          inRootBlock = trimmed === '/*';
        }
        if (inRootBlock && /^\s+X-Robots-Tag\s*:\s*.*\bnoindex\b/i.test(line)) {
          changedNoindexHeader = true;
          continue;
        }
        keptLines.push(line);
      }
      if (changedNoindexHeader) {
        recordTransform(
          'production-noindex-guard',
          'pr-accidental-noindex-or-bad-canonical',
          'Remove global X-Robots-Tag: noindex from root /* block in _headers',
          keptLines.join(eol)
        );
      }
    }

    // 3y. Python FastAPI CORSMiddleware wildcard -> env allowlist
    if (lower.endsWith('.py') && /allow_origins\s*=\s*\[\s*(['"])\*\1\s*\]/.test(current)) {
      let updated = current.replace(
        /allow_origins\s*=\s*\[\s*(['"])\*\1\s*\]/g,
        'allow_origins=[o.strip() for o in os.environ.get("ALLOWED_ORIGIN", "").split(",") if o.strip()]'
      );
      updated = insertPythonImportOs(updated);
      recordTransform(
        'python-fastapi-cors-allowlist',
        'python-cors-wildcard-or-debug',
        'Replace Python FastAPI allow_origins=["*"] with os.environ.get("ALLOWED_ORIGIN") allowlist',
        updated
      );
    }

    // 3z. Python debug=True / DEBUG = True -> False
    if (lower.endsWith('.py') && (/\bdebug\s*=\s*True\b/.test(current) || /^\s*DEBUG\s*=\s*True\b/m.test(current))) {
      const updated = current
        .replace(/\bdebug\s*=\s*True\b/g, 'debug=False')
        .replace(/^(\s*DEBUG\s*=\s*)True\b/gm, '$1False');
      recordTransform(
        'python-debug-mode-false',
        'python-cors-wildcard-or-debug',
        'Set Python debug=False / DEBUG = False for production safety',
        updated
      );
    }

    // 3aa. TLS certificate verification restoration (reject-unauthorized & env flag)
    if (/\.(?:ts|tsx|js|jsx|mjs|cjs)$/.test(lower)) {
      const tlsRejectFalseRe = new RegExp('\\breject' + 'Unauthorized\\s*:\\s*false\\b', 'g');
      const tlsEnvZeroRe = new RegExp('(NODE_TLS_' + 'REJECT_UNAUTHORIZED\\s*=\\s*)([\'"])0\\2', 'g');
      if (tlsRejectFalseRe.test(current) || tlsEnvZeroRe.test(current)) {
        tlsRejectFalseRe.lastIndex = 0;
        tlsEnvZeroRe.lastIndex = 0;
        const updated = current
          .replace(tlsRejectFalseRe, 'rejectUnauthorized: true')
          .replace(tlsEnvZeroRe, '$1$21$2');
        recordTransform(
          'tls-reject-unauthorized-true',
          'tls-verification-disabled',
          'Restore TLS certificate verification (rejectUnauthorized: true)',
          updated
        );
      }
    }

    // 3ab. Electron hardened webPreferences
    if (
      /\.(?:ts|tsx|js|jsx|mjs|cjs)$/.test(lower) &&
      /\bwebPreferences\s*:/.test(current) &&
      (/\bnodeIntegration\s*:\s*true\b/.test(current) ||
        /\bcontextIsolation\s*:\s*false\b/.test(current) ||
        /\bwebSecurity\s*:\s*false\b/.test(current))
    ) {
      const updated = current
        .replace(/\bnodeIntegration\s*:\s*true\b/g, 'nodeIntegration: false')
        .replace(/\bcontextIsolation\s*:\s*false\b/g, 'contextIsolation: true')
        .replace(/\bwebSecurity\s*:\s*false\b/g, 'webSecurity: true');
      recordTransform(
        'electron-hardened-webpreferences',
        'electron-insecure-webpreferences',
        'Harden Electron webPreferences (nodeIntegration: false, contextIsolation: true, webSecurity: true)',
        updated
      );
    }

    // 3z. Programmatic smooth scroll reduced-motion guard
    if (
      /\.(?:ts|tsx|js|jsx)$/.test(lower) &&
      /\.(?:scrollIntoView|scrollTo)\s*\(\s*\{[^}]*\bbehavior\s*:\s*['"]smooth['"]/.test(current) &&
      !/prefers-reduced-motion/i.test(current)
    ) {
      const guarded = current.replace(
        /(\.(?:scrollIntoView|scrollTo)\s*\(\s*\{[^}]*\bbehavior\s*:\s*)(['"])smooth\2/g,
        "$1(typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth')"
      );
      recordTransform(
        'js-smooth-scroll-reduced-motion-guard',
        'js-smooth-scroll-reduced-motion',
        'Guard programmatic smooth scroll calls with prefers-reduced-motion matchMedia check',
        guarded
      );
    }
  }

  const satisfiesFixedVersion = (currentSpec: string, fixedVer: string): boolean => {
    const trimmed = currentSpec.trim();
    const cleanFixed = fixedVer.trim().replace(/^v/, '');
    if (trimmed === `^${cleanFixed}` || trimmed === cleanFixed || trimmed === `>=${cleanFixed}`) {
      return true;
    }
    const curMatch = /^(?:\^|~|>=|=)?\s*v?(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.exec(trimmed);
    const fixMatch = /^v?(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.exec(cleanFixed);
    if (curMatch && fixMatch) {
      const cMaj = Number(curMatch[1]);
      const cMin = Number(curMatch[2]);
      const cPat = Number(curMatch[3]);
      const fMaj = Number(fixMatch[1]);
      const fMin = Number(fixMatch[2]);
      const fPat = Number(fixMatch[3]);
      if (cMaj !== fMaj) return cMaj > fMaj;
      if (cMin !== fMin) return cMin > fMin;
      if (cPat !== fPat) return cPat > fPat;
      if (!curMatch[4] && fixMatch[4]) return true;
      if (curMatch[4] && !fixMatch[4]) return false;
      return curMatch[4] === fixMatch[4];
    }
    return false;
  };

  // 4. Reachable CVE / KEV OSV fixedIn package.json dependency bumps
  const rootPkgPath = path.join(opts.repoRoot, 'package.json');
  const fixableCves = isCodemodAllowed('reachable-cve-package-bump')
    ? findings.filter(
        (f) =>
          f.bugClass === 'known-dependency-cve' &&
          f.fixAvailable === true &&
          typeof f.fixedIn === 'string' &&
          f.fixedIn.trim().length > 0 &&
          (f.severity === 'P0' || f.activelyExploited === true)
      )
    : [];
  if (fixableCves.length > 0 && fs.existsSync(rootPkgPath)) {
    const rawPkg = fs.readFileSync(rootPkgPath, 'utf8');
    try {
      const parsedPkg = JSON.parse(rawPkg) as {
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      };
      const bumpedByPkg = new Map<string, string>();
      for (const f of fixableCves) {
        const evidenceStr = f.evidence || '';
        const titleStr = f.title || '';
        const pkgMatch =
          /(?:^|,\s*)package=([@A-Za-z0-9._/-]+)/.exec(evidenceStr) ??
          /(@?[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)?)@\d/.exec(evidenceStr) ??
          /(@?[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)?)@\d/.exec(titleStr);
        const pkgName = pkgMatch?.[1]?.trim();
        const fixedVer = f.fixedIn!.trim();
        if (!pkgName) continue;
        if (parsedPkg.dependencies && parsedPkg.dependencies[pkgName]) {
          if (satisfiesFixedVersion(parsedPkg.dependencies[pkgName]!, fixedVer)) continue;
          parsedPkg.dependencies[pkgName] = `^${fixedVer}`;
          bumpedByPkg.set(pkgName, `${pkgName}@^${fixedVer}`);
        } else if (parsedPkg.devDependencies && parsedPkg.devDependencies[pkgName]) {
          if (satisfiesFixedVersion(parsedPkg.devDependencies[pkgName]!, fixedVer)) continue;
          parsedPkg.devDependencies[pkgName] = `^${fixedVer}`;
          bumpedByPkg.set(pkgName, `${pkgName}@^${fixedVer}`);
        }
      }
      const bumped = [...bumpedByPkg.values()];
      if (bumped.length > 0) {
        proposals.push({
          codemodId: 'reachable-cve-package-bump',
          bugClass: 'known-dependency-cve',
          filePath: 'package.json',
          description: `Bump reachable/KEV vulnerable dependencies to OSV fixedIn: ${bumped.join(', ')}`,
          beforeContent: rawPkg,
          afterContent: `${JSON.stringify(parsedPkg, null, 2)}\n`
        });
      }
    } catch {
      // ignore invalid package.json
    }
  }

  return proposals;
}
