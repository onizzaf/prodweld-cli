import path from 'node:path';
import { parseSourceFile } from '../../analysis/astHelper.js';
import type { ArcContextGraphV2, AuditFinding, RepoFileEntry } from '../../types.js';
import type { RecipeFileEdit, RecipePlanResult } from './index.js';

const AUTH_HELPER_NAMES = ['requireSession', 'requireAuth', 'getSession', 'auth', 'currentUser'] as const;
const AUTH_GUARD_RE = /\b(?:requireSession|requireAuth|getSession|getServerSession|auth\s*\(|currentUser)\b/;

function toPosixRelativeImport(fromFile: string, toFile: string): string {
  const fromDir = path.posix.dirname(fromFile.replace(/\\/g, '/'));
  let rel = path.posix.relative(fromDir, toFile.replace(/\\/g, '/'));
  if (!rel.startsWith('.')) rel = `./${rel}`;
  return rel.replace(/\.(?:tsx?|mts|cts|jsx?|mjs|cjs)$/, '.js');
}

function discoverVerifiedAuthHelper(
  files: readonly RepoFileEntry[]
): { name: string; relPath: string } | null {
  for (const file of files) {
    if (!/\.(?:[cm]?[jt]sx?)$/.test(file.relPath)) continue;
    if (/\.(?:test|spec)\./.test(file.relPath)) continue;
    const parsed = parseSourceFile(file.relPath, file.readText());
    if (!parsed) continue;
    const { sourceFile } = parsed;
    const tsMod = parsed.ts as typeof import('typescript');

    for (const st of sourceFile.statements) {
      const modifiers = tsMod.canHaveModifiers(st) ? tsMod.getModifiers(st) : undefined;
      const isExported = Boolean(modifiers?.some((m: import('typescript').ModifierLike) => m.kind === tsMod.SyntaxKind.ExportKeyword));
      if (!isExported) continue;

      if (tsMod.isFunctionDeclaration(st) && st.name) {
        if (AUTH_HELPER_NAMES.includes(st.name.text as (typeof AUTH_HELPER_NAMES)[number])) {
          return { name: st.name.text, relPath: file.relPath.replace(/\\/g, '/') };
        }
      } else if (tsMod.isVariableStatement(st)) {
        for (const decl of st.declarationList.declarations) {
          if (
            tsMod.isIdentifier(decl.name) &&
            AUTH_HELPER_NAMES.includes(decl.name.text as (typeof AUTH_HELPER_NAMES)[number])
          ) {
            return { name: decl.name.text, relPath: file.relPath.replace(/\\/g, '/') };
          }
        }
      }
    }
  }
  return null;
}

export function planServerActionGuardRecipe(params: {
  files: readonly RepoFileEntry[];
  findings: readonly AuditFinding[];
  appContext: ArcContextGraphV2;
  maxChangedFiles?: number;
}): RecipePlanResult {
  const { files, findings, appContext } = params;
  const maxFiles = Math.min(5, Math.max(1, params.maxChangedFiles ?? 5));
  const fileMap = new Map(files.map((f) => [f.relPath.replace(/\\/g, '/'), f]));

  const targetPaths = new Set<string>();
  for (const f of findings) {
    if (f.bugClass === 'nextjs-unprotected-server-action' && f.filePath) {
      targetPaths.add(f.filePath.replace(/\\/g, '/'));
    }
  }
  for (const r of appContext.routes) {
    if (r.routeKind === 'server-action' && !r.isPublicAllowlisted && r.authGuardNames.length === 0) {
      targetPaths.add(r.filePath.replace(/\\/g, '/'));
    }
  }

  if (targetPaths.size === 0) {
    return {
      recipeId: 'nextjs-server-action-helper-guard',
      status: 'NO_TARGET',
      appliedEditCount: 0,
      edits: [],
      warnings: [],
      reason: 'No unprotected Next.js Server Action targets found.'
    };
  }

  const helper = discoverVerifiedAuthHelper(files);
  if (!helper) {
    return {
      recipeId: 'nextjs-server-action-helper-guard',
      status: 'SKIPPED_NO_VERIFIED_AUTH_HELPER',
      appliedEditCount: 0,
      edits: [],
      warnings: ['No verified auth helper exported in repository; skipped server action guard injection.'],
      reason: 'No verified repo auth helper (requireSession/requireAuth/auth/getSession) found.'
    };
  }

  const edits: RecipeFileEdit[] = [];
  const warnings: string[] = [];

  for (const rel of targetPaths) {
    if (edits.length >= maxFiles) break;
    const file = fileMap.get(rel);
    if (!file) continue;
    const beforeText = file.readText();
    if (!/['"]use server['"]/.test(beforeText)) continue;

    const parsed = parseSourceFile(rel, beforeText);
    if (!parsed) continue;
    const { sourceFile } = parsed;
    const tsMod = parsed.ts as typeof import('typescript');

    const insertions: Array<{ pos: number; text: string }> = [];

    for (const st of sourceFile.statements) {
      if (!tsMod.isFunctionDeclaration(st) || !st.body) continue;
      const mods = tsMod.canHaveModifiers(st) ? tsMod.getModifiers(st) : undefined;
      const isExported = Boolean(mods?.some((m: import('typescript').ModifierLike) => m.kind === tsMod.SyntaxKind.ExportKeyword));
      const isAsync = Boolean(mods?.some((m: import('typescript').ModifierLike) => m.kind === tsMod.SyntaxKind.AsyncKeyword));
      if (!isExported || !isAsync) continue;

      const bodyText = st.body.getText(sourceFile);
      if (AUTH_GUARD_RE.test(bodyText)) continue;

      const insertPos = st.body.getStart(sourceFile) + 1;
      insertions.push({
        pos: insertPos,
        text: `\n  const _session = await ${helper.name}();\n  if (!_session) {\n    throw new Error('Unauthorized');\n  }`
      });
    }

    if (insertions.length === 0) continue;

    let updated = beforeText;
    for (const ins of insertions.sort((a, b) => b.pos - a.pos)) {
      updated = `${updated.slice(0, ins.pos)}${ins.text}${updated.slice(ins.pos)}`;
    }

    if (
      helper.relPath !== rel &&
      !new RegExp(`\\b${helper.name}\\b`).test(beforeText)
    ) {
      const importSpec = toPosixRelativeImport(rel, helper.relPath);
      const useServerDirective = /^(['"]use server['"];?\r?\n)/m.exec(updated);
      if (useServerDirective) {
        const endOfDirective = useServerDirective.index + useServerDirective[0].length;
        updated = `${updated.slice(0, endOfDirective)}import { ${helper.name} } from '${importSpec}';\n${updated.slice(endOfDirective)}`;
      } else {
        updated = `import { ${helper.name} } from '${importSpec}';\n${updated}`;
      }
    }

    const reparsed = parseSourceFile(rel, updated);
    if (!reparsed || reparsed.sourceFile.parseDiagnostics.length > 0) {
      warnings.push(`Skipped ${rel}: syntax check failed after injecting server action guard.`);
      continue;
    }

    edits.push({
      relPath: rel,
      existedBefore: true,
      beforeContent: beforeText,
      afterContent: updated,
      description: `Insert verified auth check "${helper.name}()" at top of exported "use server" action(s) in ${rel}`
    });
  }

  return {
    recipeId: 'nextjs-server-action-helper-guard',
    status: edits.length > 0 ? 'APPLICABLE' : 'NO_TARGET',
    appliedEditCount: edits.length,
    edits,
    warnings,
    reason:
      edits.length > 0
        ? `Guarded exported "use server" action(s) with "${helper.name}()" in ${edits.length} file(s).`
        : 'All exported "use server" actions already guard authentication.'
  };
}
