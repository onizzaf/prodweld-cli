import path from 'node:path';
import { parseSourceFile } from '../../analysis/astHelper.js';
import type { ArcContextGraphV2, AuditFinding, RepoFileEntry } from '../../types.js';
import type { RecipeFileEdit, RecipePlanResult } from './index.js';

function toPosixRelativeImport(fromFile: string, toFile: string): string {
  const fromDir = path.posix.dirname(fromFile.replace(/\\/g, '/'));
  let rel = path.posix.relative(fromDir, toFile.replace(/\\/g, '/'));
  if (!rel.startsWith('.')) rel = `./${rel}`;
  return rel.replace(/\.(?:tsx?|mts|cts|jsx?|mjs|cjs)$/, '.js');
}

type RouteFramework = 'next-app-router' | 'express' | 'hono' | 'unknown';

function detectFileFramework(
  relPath: string,
  content: string,
  appContext: ArcContextGraphV2
): RouteFramework {
  const norm = relPath.replace(/\\/g, '/');
  if (/(?:^|\/)app\/.*\/route\.[cm]?[jt]sx?$/.test(norm) || /export\s+async\s+function\s+(?:GET|POST|PUT|PATCH|DELETE)\s*\(/.test(content)) {
    return 'next-app-router';
  }
  const mount = appContext.middlewareMounts.find((m) => m.filePath.replace(/\\/g, '/') === norm);
  if (mount?.framework === 'hono') return 'hono';
  if (mount?.framework === 'express') return 'express';
  if (/\bHono\b|\bc\.json\s*\(/.test(content)) return 'hono';
  if (/\b(?:app|router)\.(?:get|post|put|patch|delete)\s*\(/.test(content)) return 'express';
  return 'unknown';
}

interface GuardCandidate {
  guardName: string;
  sourceFile?: string;
  frameworkKind: RouteFramework;
  requiredParams: number;
  arityCompatible: boolean;
}

function inspectGuardArityAndKind(
  guardName: string,
  files: readonly RepoFileEntry[],
  appContext: ArcContextGraphV2
): GuardCandidate {
  const guardedRoute = appContext.routes.find(
    (r) => !r.isPublicAllowlisted && r.authGuardNames.includes(guardName)
  );
  const fileMap = new Map(files.map((f) => [f.relPath.replace(/\\/g, '/'), f]));
  const guardedFile = guardedRoute ? fileMap.get(guardedRoute.filePath.replace(/\\/g, '/')) : undefined;
  const frameworkKind = guardedRoute && guardedFile
    ? detectFileFramework(guardedFile.relPath, guardedFile.readText(), appContext)
    : 'unknown';

  for (const file of files) {
    if (!/\.(?:[cm]?[jt]sx?)$/.test(file.relPath)) continue;
    const parsed = parseSourceFile(file.relPath, file.readText());
    if (!parsed) continue;
    const { sourceFile } = parsed;
    const tsMod = parsed.ts as typeof import('typescript');

    let found: GuardCandidate | null = null;
    const visit = (node: import('typescript').Node): void => {
      if (found) return;
      if (
        (tsMod.isFunctionDeclaration(node) && node.name?.text === guardName) ||
        (tsMod.isVariableDeclaration(node) &&
          tsMod.isIdentifier(node.name) &&
          node.name.text === guardName &&
          node.initializer &&
          (tsMod.isArrowFunction(node.initializer) || tsMod.isFunctionExpression(node.initializer)))
      ) {
        const fnNode = tsMod.isFunctionDeclaration(node)
          ? node
          : (node.initializer as import('typescript').ArrowFunction | import('typescript').FunctionExpression);
        const params = fnNode.parameters;
        const requiredParams = params.filter((p) => !p.questionToken && !p.initializer && !p.dotDotDotToken).length;
        const arityCompatible =
          frameworkKind === 'express'
            ? requiredParams === 3 || requiredParams === 0
            : frameworkKind === 'hono'
              ? requiredParams === 2 || requiredParams === 0
              : requiredParams <= 1;
        found = {
          guardName,
          sourceFile: file.relPath,
          frameworkKind,
          requiredParams,
          arityCompatible
        };
        return;
      }
      tsMod.forEachChild(node, visit);
    };
    visit(sourceFile);
    if (found) return found;
  }

  return {
    guardName,
    frameworkKind,
    requiredParams: 0,
    arityCompatible: true
  };
}

export function planWireAuthGuardRecipe(params: {
  files: readonly RepoFileEntry[];
  findings: readonly AuditFinding[];
  appContext: ArcContextGraphV2;
  maxChangedFiles?: number;
}): RecipePlanResult {
  const { files, appContext } = params;
  const maxFiles = Math.min(5, Math.max(1, params.maxChangedFiles ?? 5));
  const fileMap = new Map(files.map((f) => [f.relPath.replace(/\\/g, '/'), f]));

  const guardedRoutes = appContext.routes.filter(
    (r) => !r.isPublicAllowlisted && r.authGuardNames.length > 0 && !/\/(?:healthz?|readyz?)\b/i.test(r.path)
  );
  const unguardedRoutes = appContext.routes.filter(
    (r) =>
      !r.isPublicAllowlisted &&
      r.authGuardNames.length === 0 &&
      !r.hasAuthGuard &&
      r.routeKind !== 'server-action' &&
      !/\/(?:healthz?|readyz?|webhooks?|auth)\b/i.test(r.path)
  );

  if (guardedRoutes.length === 0 || unguardedRoutes.length === 0) {
    return {
      recipeId: 'wire-existing-auth-guard-to-sibling-routes',
      status: 'NO_TARGET',
      appliedEditCount: 0,
      edits: [],
      warnings: [],
      reason: 'No guarded sibling + unguarded protected route pair detected.'
    };
  }

  const freq = new Map<string, number>();
  for (const r of guardedRoutes) {
    for (const g of r.authGuardNames) {
      freq.set(g, (freq.get(g) ?? 0) + 1);
    }
  }
  const sortedGuards = [...freq.entries()].sort((a, b) => b[1] - a[1]);
  const primaryGuardName = sortedGuards[0]?.[0];
  if (!primaryGuardName) {
    return {
      recipeId: 'wire-existing-auth-guard-to-sibling-routes',
      status: 'NO_TARGET',
      appliedEditCount: 0,
      edits: [],
      warnings: [],
      reason: 'No dominant auth guard symbol found.'
    };
  }

  const guardMeta = inspectGuardArityAndKind(primaryGuardName, files, appContext);
  if (!guardMeta.arityCompatible) {
    return {
      recipeId: 'wire-existing-auth-guard-to-sibling-routes',
      status: 'SKIPPED_GUARD_ARITY_MISMATCH',
      appliedEditCount: 0,
      edits: [],
      warnings: [
        `Guard "${guardMeta.guardName}" requires ${guardMeta.requiredParams} parameters (${guardMeta.frameworkKind}), incompatible with safe zero/single-arg wiring.`
      ],
      reason: `Skipped wiring "${guardMeta.guardName}" due to incompatible guard arity (${guardMeta.requiredParams} required parameters).`
    };
  }

  const edits: RecipeFileEdit[] = [];
  const warnings: string[] = [];
  const touchedFiles = new Set<string>();

  for (const route of unguardedRoutes) {
    if (touchedFiles.size >= maxFiles) break;
    const rel = route.filePath.replace(/\\/g, '/');
    if (touchedFiles.has(rel)) continue;
    const file = fileMap.get(rel);
    if (!file) continue;

    const beforeText = file.readText();
    const targetFramework = detectFileFramework(rel, beforeText, appContext);

    if (
      guardMeta.frameworkKind === 'express' &&
      (targetFramework === 'next-app-router' || targetFramework === 'hono')
    ) {
      return {
        recipeId: 'wire-existing-auth-guard-to-sibling-routes',
        status: 'SKIPPED_GUARD_ARITY_MISMATCH',
        appliedEditCount: 0,
        edits: [],
        warnings: [
          `Refused cross-framework guard wiring: Express middleware "${guardMeta.guardName}" into ${targetFramework} route ${rel}.`
        ],
        reason: `Skipped cross-framework guard arity mismatch (${guardMeta.frameworkKind} -> ${targetFramework}).`
      };
    }

    const parsed = parseSourceFile(rel, beforeText);
    if (!parsed) continue;
    const { sourceFile } = parsed;
    const tsMod = parsed.ts as typeof import('typescript');

    let nextContent = beforeText;
    let changed = false;

    if (targetFramework === 'next-app-router') {
      const handlerRe = /export\s+async\s+function\s+(GET|POST|PUT|PATCH|DELETE)\s*\(([^)]*)\)\s*\{/;
      const m = handlerRe.exec(nextContent);
      if (m) {
        const paramName = m[2]!.split(',')[0]?.split(':')[0]?.trim();
        const callArg = guardMeta.requiredParams === 1 && paramName ? paramName : '';
        const guardCheck = `\n  const _authSession = await ${guardMeta.guardName}(${callArg});\n  if (!_authSession) return new Response(JSON.stringify({ error: 'Unauthorized' }), { status: 401, headers: { 'content-type': 'application/json' } });`;
        const idx = m.index + m[0].length;
        nextContent = `${nextContent.slice(0, idx)}${guardCheck}${nextContent.slice(idx)}`;
        changed = true;
      }
    } else if (targetFramework === 'express' || targetFramework === 'hono') {
      for (const st of sourceFile.statements) {
        if (!tsMod.isExpressionStatement(st) || !tsMod.isCallExpression(st.expression)) continue;
        const call = st.expression;
        if (!tsMod.isPropertyAccessExpression(call.expression)) continue;
        const method = call.expression.name.text.toLowerCase();
        if (!['get', 'post', 'put', 'patch', 'delete'].includes(method)) continue;
        if (call.arguments.length === 2 && tsMod.isStringLiteral(call.arguments[0]!)) {
          const arg0End = call.arguments[0]!.getEnd();
          nextContent = `${nextContent.slice(0, arg0End)}, ${guardMeta.guardName}${nextContent.slice(arg0End)}`;
          changed = true;
          break;
        }
      }
    }

    if (!changed) continue;

    if (
      guardMeta.sourceFile &&
      guardMeta.sourceFile.replace(/\\/g, '/') !== rel &&
      !new RegExp(`\\b${guardMeta.guardName}\\b`).test(beforeText)
    ) {
      const importSpec = toPosixRelativeImport(rel, guardMeta.sourceFile);
      nextContent = `import { ${guardMeta.guardName} } from '${importSpec}';\n${nextContent}`;
    }

    const reparsed = parseSourceFile(rel, nextContent);
    if (!reparsed || reparsed.sourceFile.parseDiagnostics.length > 0) {
      warnings.push(`Skipped ${rel}: generated AST failed syntax validation.`);
      continue;
    }

    touchedFiles.add(rel);
    edits.push({
      relPath: rel,
      existedBefore: true,
      beforeContent: beforeText,
      afterContent: nextContent,
      description: `Wire verified auth guard "${guardMeta.guardName}" to unguarded route ${route.path}`
    });
  }

  return {
    recipeId: 'wire-existing-auth-guard-to-sibling-routes',
    status: edits.length > 0 ? 'APPLICABLE' : 'NO_TARGET',
    appliedEditCount: edits.length,
    edits,
    warnings,
    reason:
      edits.length > 0
        ? `Wired verified guard "${guardMeta.guardName}" into ${edits.length} sibling route file(s).`
        : 'No compatible unguarded sibling routes could be wired safely.'
  };
}
