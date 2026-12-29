import { parseSourceFile } from '../../analysis/astHelper.js';
import type { ArcContextGraphV2, AuditFinding, RepoFileEntry } from '../../types.js';
import type { RecipeFileEdit, RecipePlanResult } from './index.js';

const WEB_CRYPTO_HELPER_NAME = 'timingSafeEqualWebCrypto';
const WEB_CRYPTO_HELPER_DECL = `async function ${WEB_CRYPTO_HELPER_NAME}(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [da, db] = await Promise.all([
    globalThis.crypto.subtle.digest('SHA-256', enc.encode(a)),
    globalThis.crypto.subtle.digest('SHA-256', enc.encode(b))
  ]);
  const ua = new Uint8Array(da);
  const ub = new Uint8Array(db);
  let diff = a.length ^ b.length;
  for (let i = 0; i < 32; i++) diff |= ua[i]! ^ ub[i]!;
  return diff === 0;
}\n`;

const WEB_CRYPTO_HELPER_DECL_JS = `async function ${WEB_CRYPTO_HELPER_NAME}(a, b) {
  const enc = new TextEncoder();
  const [da, db] = await Promise.all([
    globalThis.crypto.subtle.digest('SHA-256', enc.encode(a)),
    globalThis.crypto.subtle.digest('SHA-256', enc.encode(b))
  ]);
  const ua = new Uint8Array(da);
  const ub = new Uint8Array(db);
  let diff = a.length ^ b.length;
  for (let i = 0; i < 32; i++) diff |= ua[i] ^ ub[i];
  return diff === 0;
}\n`;

function isInsideAsyncFunction(node: import('typescript').Node, ts: typeof import('typescript')): boolean {
  let cursor: import('typescript').Node | undefined = node.parent;
  while (cursor) {
    if (
      ts.isFunctionDeclaration(cursor) ||
      ts.isFunctionExpression(cursor) ||
      ts.isArrowFunction(cursor) ||
      ts.isMethodDeclaration(cursor)
    ) {
      const mods = ts.canHaveModifiers(cursor) ? ts.getModifiers(cursor) : undefined;
      return Boolean(mods?.some((m) => m.kind === ts.SyntaxKind.AsyncKeyword));
    }
    cursor = cursor.parent;
  }
  return false;
}

/**
 * Portable standard Web Crypto constant-time secret comparison transform:
 * replaces `return a === b;` inside an `async` function with `await webCryptoTimingSafeEqual(...)`
 * using `globalThis.crypto.subtle.digest('SHA-256', bytes)` + 32-byte XOR-fold loop.
 * Bails cleanly with `requiresAsyncRefactor: true` if enclosing function is synchronous.
 */
export function applyPortableWebCryptoTimingSafeCompare(
  relPath: string,
  content: string
): { updated: string | null; requiresAsyncRefactor: boolean } {
  const parsed = parseSourceFile(relPath, content);
  if (!parsed) return { updated: null, requiresAsyncRefactor: false };
  if (/timingSafeEqualWebCrypto|timingSafeEqual/.test(content)) {
    return { updated: null, requiresAsyncRefactor: false };
  }

  const { sourceFile } = parsed;
  const tsMod = parsed.ts as typeof import('typescript');
  const edits: Array<{ start: number; end: number; text: string }> = [];
  let requiresAsyncRefactor = false;

  const visit = (node: import('typescript').Node): void => {
    if (tsMod.isReturnStatement(node) && node.expression && tsMod.isBinaryExpression(node.expression)) {
      const op = node.expression.operatorToken.kind;
      if (op === tsMod.SyntaxKind.EqualsEqualsEqualsToken || op === tsMod.SyntaxKind.EqualsEqualsToken) {
        const leftText = node.expression.left.getText(sourceFile);
        const rightText = node.expression.right.getText(sourceFile);
        if (!isInsideAsyncFunction(node, tsMod)) {
          requiresAsyncRefactor = true;
          return;
        }
        edits.push({
          start: node.expression.getStart(sourceFile),
          end: node.expression.getEnd(),
          text: `await ${WEB_CRYPTO_HELPER_NAME}(String(${leftText}), String(${rightText}))`
        });
      }
    }
    tsMod.forEachChild(node, visit);
  };
  visit(sourceFile);

  if (edits.length === 0) {
    return { updated: null, requiresAsyncRefactor };
  }

  let updated = content;
  for (const e of edits.sort((a, b) => b.start - a.start)) {
    updated = `${updated.slice(0, e.start)}${e.text}${updated.slice(e.end)}`;
  }

  const isTs = /\.m?tsx?$/.test(relPath.toLowerCase());
  const helperDecl = isTs ? WEB_CRYPTO_HELPER_DECL : WEB_CRYPTO_HELPER_DECL_JS;
  const preambleRe = /^(?:#![^\r\n]*\r?\n)?(?:['"]use strict['"];?\r?\n)?/;
  const preamble = preambleRe.exec(updated)?.[0] ?? '';
  updated = preamble + helperDecl + updated.slice(preamble.length);

  const reparsed = parseSourceFile(relPath, updated);
  if (!reparsed || reparsed.sourceFile.parseDiagnostics.length > 0) {
    return { updated: null, requiresAsyncRefactor: false };
  }

  return { updated, requiresAsyncRefactor: false };
}

/**
 * Targeted AST `proto-pollution-key-guard` replacing fragile `forKeyRe` regex:
 * handles `for..in`, `for..of Object.keys(...)`, `for..of Reflect.ownKeys(...)`,
 * multi-line headers, and single-statement loop bodies safely.
 */
export function applyAstProtoPollutionKeyGuard(relPath: string, content: string): string | null {
  if (/__proto__/.test(content)) return null;
  const parsed = parseSourceFile(relPath, content);
  if (!parsed) return null;
  const { sourceFile } = parsed;
  const tsMod = parsed.ts as typeof import('typescript');

  const insertions: Array<{ start: number; end: number; text: string }> = [];

  const extractKeyVar = (
    initializer: import('typescript').ForInitializer,
    exprText: string
  ): string | null => {
    if (tsMod.isVariableDeclarationList(initializer)) {
      const decl = initializer.declarations[0];
      if (!decl) return null;
      if (tsMod.isIdentifier(decl.name)) return decl.name.text;
      if (tsMod.isArrayBindingPattern(decl.name) && /\bObject\.entries\b/.test(exprText)) {
        const first = decl.name.elements[0];
        if (first && tsMod.isBindingElement(first) && tsMod.isIdentifier(first.name)) {
          return first.name.text;
        }
      }
    } else if (tsMod.isIdentifier(initializer)) {
      return initializer.text;
    }
    return null;
  };

  const visit = (node: import('typescript').Node): void => {
    if (tsMod.isForInStatement(node) || tsMod.isForOfStatement(node)) {
      const exprText = node.expression.getText(sourceFile);
      const isObjectKeyLoop =
        tsMod.isForInStatement(node) ||
        /\b(?:Object\.keys|Reflect\.ownKeys|Object\.entries)\s*\(/.test(exprText);
      if (isObjectKeyLoop) {
        const keyVar = extractKeyVar(node.initializer, exprText);
        if (keyVar) {
          const guardLine = `if (${keyVar} === '__proto__' || ${keyVar} === 'constructor' || ${keyVar} === 'prototype') continue;`;
          if (tsMod.isBlock(node.statement)) {
            const bracePos = node.statement.getStart(sourceFile) + 1;
            insertions.push({ start: bracePos, end: bracePos, text: `\n    ${guardLine}` });
          } else {
            const stmtStart = node.statement.getStart(sourceFile);
            const stmtEnd = node.statement.getEnd();
            const stmtText = node.statement.getText(sourceFile);
            insertions.push({
              start: stmtStart,
              end: stmtEnd,
              text: `{\n    ${guardLine}\n    ${stmtText}\n  }`
            });
          }
        }
      }
    }
    tsMod.forEachChild(node, visit);
  };
  visit(sourceFile);

  if (insertions.length === 0) return null;
  let updated = content;
  for (const ins of insertions.sort((a, b) => b.start - a.start)) {
    updated = `${updated.slice(0, ins.start)}${ins.text}${updated.slice(ins.end)}`;
  }

  const reparsed = parseSourceFile(relPath, updated);
  if (!reparsed || reparsed.sourceFile.parseDiagnostics.length > 0) return null;
  return updated;
}

/**
 * Drizzle `.where()` hardening: attaches `.where(eq(table.<ownerCol>, <ownerExpr>))`
 * to unscoped `db.update(table).set(...)` or `db.delete(table)` calls when an in-scope
 * session/user variable and schema owner column are present.
 */
export function applyDrizzleWhereHardening(
  relPath: string,
  content: string,
  appContext: ArcContextGraphV2
): string | null {
  const parsed = parseSourceFile(relPath, content);
  if (!parsed) return null;
  const { sourceFile } = parsed;
  const tsMod = parsed.ts as typeof import('typescript');

  const ownerExprMatch =
    /\b(?:session\.userId|session\.user\.id|auth\.userId|userId|tenantId)\b/.exec(content);
  if (!ownerExprMatch) return null;
  const ownerExpr = ownerExprMatch[0]!;
  const preferredCol = ownerExpr.includes('tenant') ? 'tenantId' : 'userId';

  const edits: Array<{ start: number; end: number; text: string }> = [];

  const visit = (node: import('typescript').Node): void => {
    if (tsMod.isCallExpression(node)) {
      const fullText = node.getText(sourceFile);
      if (
        /\.update\s*\(\s*([A-Za-z0-9_]+)\s*\)\s*\.set\s*\(/.test(fullText) &&
        node.expression &&
        tsMod.isPropertyAccessExpression(node.expression) &&
        node.expression.name.text === 'set'
      ) {
        // Ensure outer expression does NOT already chain .where(...)
        const parentText = node.parent?.getText(sourceFile) ?? '';
        if (!/\.where\s*\(/.test(parentText)) {
          const tableMatch = /\.update\s*\(\s*([A-Za-z0-9_]+)\s*\)/.exec(fullText);
          const tableIdent = tableMatch?.[1];
          if (tableIdent) {
            const schemaTables = Object.values(appContext.dbSchema?.tables ?? {});
            const schemaMatch = schemaTables.find(
              (t) => t.name.toLowerCase() === tableIdent.toLowerCase()
            );
            const tenantCol =
              schemaMatch?.columns.find((c) => c.isTenantKey || /^(?:user_id|owner_id|tenant_id|org_id)$/i.test(c.name))
                ?.name ?? preferredCol;
            const camelCol = tenantCol.replace(/_([a-z])/g, (_, ch: string) => ch.toUpperCase());
            edits.push({
              start: node.getEnd(),
              end: node.getEnd(),
              text: `.where(eq(${tableIdent}.${camelCol}, ${ownerExpr}))`
            });
          }
        }
      } else if (
        /\.delete\s*\(\s*([A-Za-z0-9_]+)\s*\)/.test(fullText) &&
        tsMod.isPropertyAccessExpression(node.expression) &&
        node.expression.name.text === 'delete'
      ) {
        const parentText = node.parent?.getText(sourceFile) ?? '';
        if (!/\.where\s*\(/.test(parentText)) {
          const tableIdent = node.arguments[0]?.getText(sourceFile).trim();
          if (tableIdent && /^[A-Za-z0-9_]+$/.test(tableIdent)) {
            const schemaTables = Object.values(appContext.dbSchema?.tables ?? {});
            const schemaMatch = schemaTables.find(
              (t) => t.name.toLowerCase() === tableIdent.toLowerCase()
            );
            const tenantCol =
              schemaMatch?.columns.find((c) => c.isTenantKey || /^(?:user_id|owner_id|tenant_id|org_id)$/i.test(c.name))
                ?.name ?? preferredCol;
            const camelCol = tenantCol.replace(/_([a-z])/g, (_, ch: string) => ch.toUpperCase());
            edits.push({
              start: node.getEnd(),
              end: node.getEnd(),
              text: `.where(eq(${tableIdent}.${camelCol}, ${ownerExpr}))`
            });
          }
        }
      }
    }
    tsMod.forEachChild(node, visit);
  };
  visit(sourceFile);

  if (edits.length === 0) return null;
  let updated = content;
  for (const e of edits.sort((a, b) => b.start - a.start)) {
    updated = `${updated.slice(0, e.start)}${e.text}${updated.slice(e.end)}`;
  }

  if (!/\beq\b/.test(content)) {
    updated = `import { eq } from 'drizzle-orm';\n${updated}`;
  }

  const reparsed = parseSourceFile(relPath, updated);
  if (!reparsed || reparsed.sourceFile.parseDiagnostics.length > 0) return null;
  return updated;
}

export function planFrameworkHardeningRecipe(params: {
  files: readonly RepoFileEntry[];
  findings: readonly AuditFinding[];
  appContext: ArcContextGraphV2;
  maxChangedFiles?: number;
}): RecipePlanResult {
  const { files, findings, appContext } = params;
  const maxFiles = Math.min(5, Math.max(1, params.maxChangedFiles ?? 5));
  const fileMap = new Map(files.map((f) => [f.relPath.replace(/\\/g, '/'), f]));

  const timingPaths = new Set<string>();
  const protoPaths = new Set<string>();
  const drizzlePaths = new Set<string>();

  for (const f of findings) {
    const rel = f.filePath?.replace(/\\/g, '/');
    if (!rel) continue;
    if (f.bugClass === 'non-constant-time-secret-compare') timingPaths.add(rel);
    if (f.bugClass === 'prototype-pollution-unsafe-merge') protoPaths.add(rel);
    if (
      f.bugClass === 'schema-tenant-scope-omitted' ||
      f.bugClass === 'drizzle-unscoped-mutation' ||
      f.bugClass === 'no-unscoped-orm-mutation'
    ) {
      drizzlePaths.add(rel);
    }
  }

  const candidatePaths = new Set([...timingPaths, ...protoPaths, ...drizzlePaths]);
  const edits: RecipeFileEdit[] = [];
  const warnings: string[] = [];
  let sawSyncTimingBail = false;

  for (const rel of candidatePaths) {
    if (edits.length >= maxFiles) break;
    const file = fileMap.get(rel);
    if (!file) continue;

    const beforeText = file.readText();
    let current = beforeText;
    const appliedOps: string[] = [];

    if (timingPaths.has(rel)) {
      const timingRes = applyPortableWebCryptoTimingSafeCompare(rel, current);
      if (timingRes.updated) {
        current = timingRes.updated;
        appliedOps.push('portable Web Crypto SHA-256 constant-time secret compare');
      } else if (timingRes.requiresAsyncRefactor) {
        sawSyncTimingBail = true;
        warnings.push(`${rel}: secret comparison is inside a synchronous function (SKIPPED_REQUIRES_ASYNC_REFACTOR).`);
      }
    }

    if (protoPaths.has(rel)) {
      const protoNext = applyAstProtoPollutionKeyGuard(rel, current);
      if (protoNext) {
        current = protoNext;
        appliedOps.push('AST prototype-pollution key guard');
      }
    }

    if (drizzlePaths.has(rel)) {
      const drizzleNext = applyDrizzleWhereHardening(rel, current, appContext);
      if (drizzleNext) {
        current = drizzleNext;
        appliedOps.push('Drizzle .where(eq(...)) tenant/owner hardening');
      }
    }

    if (current !== beforeText && appliedOps.length > 0) {
      edits.push({
        relPath: rel,
        existedBefore: true,
        beforeContent: beforeText,
        afterContent: current,
        description: `Framework hardening (${appliedOps.join(', ')}) in ${rel}`
      });
    }
  }

  if (edits.length === 0 && sawSyncTimingBail) {
    return {
      recipeId: 'framework-cors-cookie-drizzle-hardening',
      status: 'SKIPPED_REQUIRES_ASYNC_REFACTOR',
      appliedEditCount: 0,
      edits: [],
      warnings,
      reason: 'Constant-time Web Crypto comparison requires an async enclosing function (SKIPPED_REQUIRES_ASYNC_REFACTOR).'
    };
  }

  return {
    recipeId: 'framework-cors-cookie-drizzle-hardening',
    status: edits.length > 0 ? 'APPLICABLE' : 'NO_TARGET',
    appliedEditCount: edits.length,
    edits,
    warnings,
    reason:
      edits.length > 0
        ? `Applied narrowed framework hardening across ${edits.length} file(s).`
        : 'No applicable Web Crypto timing, AST prototype-pollution, or Drizzle .where() hardening targets found.'
  };
}
