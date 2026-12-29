import { parseSourceFile } from '../../analysis/astHelper.js';
import type { ArcContextGraphV2, AuditFinding, RepoFileEntry } from '../../types.js';
import type { RecipeFileEdit, RecipePlanResult } from './index.js';

const SENSITIVE_PII_FIELDS = new Set([
  'password',
  'passwordhash',
  'password_hash',
  'hashedpassword',
  'secret',
  'apikey',
  'api_key',
  'token',
  'refreshtoken',
  'refresh_token',
  'ssn',
  'taxid',
  'tax_id',
  'creditcard',
  'credit_card',
  'stripecustomerid',
  'stripe_customer_id',
  'privatekey',
  'private_key'
]);

const DEFAULT_SAFE_COLUMNS = ['id', 'name', 'displayName', 'avatarUrl', 'role', 'createdAt'] as const;

function collectDownstreamPropertyReads(
  sourceFile: import('typescript').SourceFile,
  ts: typeof import('typescript'),
  varName: string
): { readProps: Set<string>; sensitiveRead: boolean; rawReturned: boolean } {
  const readProps = new Set<string>();
  let sensitiveRead = false;
  let rawReturned = false;

  const visit = (node: import('typescript').Node): void => {
    if (ts.isPropertyAccessExpression(node) && ts.isIdentifier(node.expression)) {
      if (node.expression.text === varName) {
        const prop = node.name.text;
        readProps.add(prop);
        if (SENSITIVE_PII_FIELDS.has(prop.toLowerCase())) {
          sensitiveRead = true;
        }
      }
    } else if (ts.isReturnStatement(node) && node.expression) {
      const exprText = node.expression.getText(sourceFile);
      if (exprText === varName || new RegExp(`\\b${varName}\\b`).test(exprText)) {
        if (!ts.isPropertyAccessExpression(node.expression)) {
          rawReturned = true;
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sourceFile);

  return { readProps, sensitiveRead, rawReturned };
}

export function planExplicitPiiSelectRecipe(params: {
  files: readonly RepoFileEntry[];
  findings: readonly AuditFinding[];
  appContext: ArcContextGraphV2;
  maxChangedFiles?: number;
}): RecipePlanResult {
  const { files, findings, appContext } = params;
  const maxFiles = Math.min(5, Math.max(1, params.maxChangedFiles ?? 5));
  const fileMap = new Map(files.map((f) => [f.relPath.replace(/\\/g, '/'), f]));

  const targetFiles = new Set(
    findings
      .filter(
        (f) =>
          f.bugClass === 'silent-pii-credential-overfetch' ||
          f.bugClass === 'pii-overfetch' ||
          f.bugClass === 'unprojected-pii-query'
      )
      .map((f) => f.filePath?.replace(/\\/g, '/'))
      .filter((p): p is string => Boolean(p))
  );

  if (targetFiles.size === 0) {
    return {
      recipeId: 'explicit-pii-select-projection',
      status: 'NO_TARGET',
      appliedEditCount: 0,
      edits: [],
      warnings: [],
      reason: 'No unprojected PII/credential overfetch findings present.'
    };
  }

  const edits: RecipeFileEdit[] = [];
  const warnings: string[] = [];
  let sawCallerSensitiveRequirement = false;

  for (const rel of targetFiles) {
    if (edits.length >= maxFiles) break;
    const file = fileMap.get(rel);
    if (!file) continue;
    const beforeText = file.readText();
    const parsed = parseSourceFile(rel, beforeText);
    if (!parsed) continue;
    const { sourceFile } = parsed;
    const tsMod = parsed.ts as typeof import('typescript');

    const replacements: Array<{ start: number; end: number; text: string }> = [];

    const visit = (node: import('typescript').Node): void => {
      if (tsMod.isVariableDeclaration(node) && tsMod.isIdentifier(node.name) && node.initializer) {
        const varName = node.name.text;
        const initText = node.initializer.getText(sourceFile);

        // Case A: Supabase .select('*')
        if (/\.select\s*\(\s*['"]\*['"]\s*\)/.test(initText)) {
          const downstream = collectDownstreamPropertyReads(sourceFile, tsMod, varName);
          if (downstream.sensitiveRead) {
            sawCallerSensitiveRequirement = true;
            warnings.push(`${rel}: caller reads sensitive column from "${varName}"; bailed safely.`);
            return;
          }
          const safeCols =
            downstream.readProps.size > 0
              ? [...downstream.readProps].filter((c) => !SENSITIVE_PII_FIELDS.has(c.toLowerCase()) && c !== 'data')
              : [];
          const colList = safeCols.length > 0 ? safeCols : ['id', 'display_name', 'created_at'];
          const nextInit = initText.replace(/\.select\s*\(\s*['"]\*['"]\s*\)/, `.select('${colList.join(', ')}')`);
          if (nextInit !== initText) {
            replacements.push({
              start: node.initializer.getStart(sourceFile),
              end: node.initializer.getEnd(),
              text: nextInit
            });
          }
          return;
        }

        // Case B: Prisma findMany/findFirst/findUnique without select/omit
        if (
          /\.(?:findMany|findFirst|findUnique)\s*\(/.test(initText) &&
          !/\bselect\s*:/.test(initText) &&
          !/\bomit\s*:/.test(initText)
        ) {
          const downstream = collectDownstreamPropertyReads(sourceFile, tsMod, varName);
          if (downstream.sensitiveRead || (downstream.rawReturned && downstream.readProps.size === 0)) {
            sawCallerSensitiveRequirement = true;
            warnings.push(
              `${rel}: caller requires sensitive column or unprojected raw return for "${varName}"; bailed safely.`
            );
            return;
          }
          const schemaTable = Object.values(appContext.dbSchema?.tables ?? {})[0];
          const safeSchemaCols = schemaTable
            ? schemaTable.columns
                .filter((c) => !c.isSecret && !c.isPii && !SENSITIVE_PII_FIELDS.has(c.name.toLowerCase()))
                .map((c) => c.name)
                .slice(0, 6)
            : [];
          const safeKeys =
            downstream.readProps.size > 0
              ? [...downstream.readProps].filter((c) => !SENSITIVE_PII_FIELDS.has(c.toLowerCase()))
              : safeSchemaCols.length > 0
                ? safeSchemaCols
                : [...DEFAULT_SAFE_COLUMNS];

          const selectObj = `select: { ${safeKeys.map((k) => `${k}: true`).join(', ')} }`;
          let nextInit = initText;
          if (/\.\w+\s*\(\s*\)$/.test(initText.trim())) {
            nextInit = initText.replace(/\(\s*\)\s*$/, `({ ${selectObj} })`);
          } else if (/\.\w+\s*\(\s*\{/.test(initText)) {
            nextInit = initText.replace(/(\.\w+\s*\(\s*\{)/, `$1 ${selectObj},`);
          }
          if (nextInit !== initText) {
            replacements.push({
              start: node.initializer.getStart(sourceFile),
              end: node.initializer.getEnd(),
              text: nextInit
            });
          }
        }
      }
      tsMod.forEachChild(node, visit);
    };
    visit(sourceFile);

    if (replacements.length > 0) {
      let updated = beforeText;
      for (const r of replacements.sort((a, b) => b.start - a.start)) {
        updated = `${updated.slice(0, r.start)}${r.text}${updated.slice(r.end)}`;
      }
      const reparsed = parseSourceFile(rel, updated);
      if (reparsed && reparsed.sourceFile.parseDiagnostics.length === 0) {
        edits.push({
          relPath: rel,
          existedBefore: true,
          beforeContent: beforeText,
          afterContent: updated,
          description: `Replace unprojected PII query in ${rel} with explicit safe column select projection`
        });
      }
    }
  }

  if (edits.length === 0 && sawCallerSensitiveRequirement) {
    return {
      recipeId: 'explicit-pii-select-projection',
      status: 'SKIPPED_CALLER_REQUIRES_SENSITIVE_COLUMN',
      appliedEditCount: 0,
      edits: [],
      warnings,
      reason: 'Caller reads sensitive column or returns raw unprojected record; skipped projection rewrite safely.'
    };
  }

  return {
    recipeId: 'explicit-pii-select-projection',
    status: edits.length > 0 ? 'APPLICABLE' : 'NO_TARGET',
    appliedEditCount: edits.length,
    edits,
    warnings,
    reason:
      edits.length > 0
        ? `Added explicit safe select projection across ${edits.length} file(s).`
        : 'No safe PII select projection edits applied.'
  };
}
