import path from 'node:path';
import type { ArcContextGraphV2, AuditFinding, DbTableSchema, RepoFileEntry } from '../../types.js';
import type { RecipeFileEdit, RecipePlanResult } from './index.js';

const OWNER_COLUMN_PRIORITY = [
  'user_id',
  'owner_id',
  'account_id',
  'created_by',
  'author_id',
  'profile_id',
  'member_id'
] as const;

const TENANT_COLUMN_PRIORITY = ['tenant_id', 'org_id', 'organization_id', 'workspace_id'] as const;

function findOwnershipPredicate(table: DbTableSchema): { column: string; predicateSql: string } | null {
  const colNames = table.columns.map((c) => c.name.toLowerCase());
  const colSet = new Set(colNames);

  for (const col of OWNER_COLUMN_PRIORITY) {
    if (colSet.has(col)) {
      return { column: col, predicateSql: `auth.uid() = ${col}` };
    }
  }
  const tenantMarked = table.columns.find((c) => c.isTenantKey);
  if (tenantMarked) {
    const col = tenantMarked.name.toLowerCase();
    if (OWNER_COLUMN_PRIORITY.includes(col as (typeof OWNER_COLUMN_PRIORITY)[number])) {
      return { column: col, predicateSql: `auth.uid() = ${col}` };
    }
    return {
      column: col,
      predicateSql: `${col}::text = COALESCE(auth.jwt() ->> '${col}', current_setting('app.${col}', true))`
    };
  }
  for (const col of TENANT_COLUMN_PRIORITY) {
    if (colSet.has(col)) {
      return {
        column: col,
        predicateSql: `${col}::text = COALESCE(auth.jwt() ->> '${col}', current_setting('app.${col}', true))`
      };
    }
  }
  return null;
}

function resolveMigrationDir(files: readonly RepoFileEntry[]): string {
  const existingSql = files.find((f) =>
    /(?:supabase\/migrations|drizzle|migrations)\/[^/]+\.sql$/i.test(f.relPath.replace(/\\/g, '/'))
  );
  if (existingSql) {
    return path.posix.dirname(existingSql.relPath.replace(/\\/g, '/'));
  }
  return 'supabase/migrations';
}

export function planColumnMatchedRlsRecipe(params: {
  files: readonly RepoFileEntry[];
  findings: readonly AuditFinding[];
  appContext: ArcContextGraphV2;
  migrationTimestamp?: string;
}): RecipePlanResult {
  const { files, findings, appContext } = params;
  const rlsFindings = findings.filter(
    (f) =>
      f.bugClass === 'missing-rls' ||
      f.bugClass === 'schema-rls-operation-drift' ||
      f.bugClass === 'supabase-missing-rls' ||
      f.bugClass === 'rls-disabled'
  );

  const tables = Object.values(appContext.dbSchema?.tables ?? {});
  const driftTables = tables.filter((t) => {
    const ops = new Set(t.rlsPolicies.map((p) => p.op));
    const missingOps = ['SELECT', 'INSERT', 'UPDATE', 'DELETE'].filter(
      (op) => !t.rlsEnabled || (!ops.has(op as 'SELECT' | 'INSERT' | 'UPDATE' | 'DELETE') && !ops.has('ALL'))
    );
    const hasFinding = rlsFindings.some(
      (f) =>
        f.evidence.toLowerCase().includes(t.name.toLowerCase()) ||
        f.detail.toLowerCase().includes(t.name.toLowerCase())
    );
    return (!t.rlsEnabled && t.columns.length > 0 && hasFinding) || (missingOps.length > 0 && hasFinding);
  });

  if (driftTables.length === 0) {
    return {
      recipeId: 'supabase-column-matched-rls-migration',
      status: 'NO_TARGET',
      appliedEditCount: 0,
      edits: [],
      warnings: [],
      reason: 'No SQL table with missing or drifted RLS operations matched findings.'
    };
  }

  const sqlChunks: string[] = [];
  const ownerlessTables: string[] = [];
  const warnings: string[] = [];

  for (const table of driftTables) {
    const ownership = findOwnershipPredicate(table);
    if (!ownership) {
      ownerlessTables.push(`${table.schemaName}.${table.name}`);
      warnings.push(
        `Table ${table.schemaName}.${table.name} has no owner/tenant column; bailed instead of generating insecure USING (true).`
      );
      continue;
    }

    const qName = `${table.schemaName}.${table.name}`;
    const existingOps = new Set(table.rlsPolicies.map((p) => p.op));
    const statements: string[] = [];

    if (!table.rlsEnabled) {
      statements.push(`ALTER TABLE ${qName} ENABLE ROW LEVEL SECURITY;`);
    }

    if (!existingOps.has('ALL')) {
      if (!existingOps.has('SELECT')) {
        statements.push(
          `CREATE POLICY "${table.name}_owner_select" ON ${qName} FOR SELECT TO authenticated USING (${ownership.predicateSql});`
        );
      }
      if (!existingOps.has('INSERT')) {
        statements.push(
          `CREATE POLICY "${table.name}_owner_insert" ON ${qName} FOR INSERT TO authenticated WITH CHECK (${ownership.predicateSql});`
        );
      }
      if (!existingOps.has('UPDATE')) {
        statements.push(
          `CREATE POLICY "${table.name}_owner_update" ON ${qName} FOR UPDATE TO authenticated USING (${ownership.predicateSql}) WITH CHECK (${ownership.predicateSql});`
        );
      }
      if (!existingOps.has('DELETE')) {
        statements.push(
          `CREATE POLICY "${table.name}_owner_delete" ON ${qName} FOR DELETE TO authenticated USING (${ownership.predicateSql});`
        );
      }
    }

    if (statements.length > 0) {
      sqlChunks.push(`-- Column-matched RLS (${ownership.column}) for ${qName}\n${statements.join('\n')}`);
    }
  }

  if (sqlChunks.length === 0 && ownerlessTables.length > 0) {
    return {
      recipeId: 'supabase-column-matched-rls-migration',
      status: 'SKIPPED_OWNERLESS_TABLE',
      appliedEditCount: 0,
      edits: [],
      warnings,
      reason: `Refused unsafe RLS migration for ownerless table(s): ${ownerlessTables.join(', ')}`
    };
  }

  if (sqlChunks.length === 0) {
    return {
      recipeId: 'supabase-column-matched-rls-migration',
      status: 'NO_TARGET',
      appliedEditCount: 0,
      edits: [],
      warnings,
      reason: 'All drifted tables already satisfy RLS policies.'
    };
  }

  const stamp =
    params.migrationTimestamp ??
    new Date()
      .toISOString()
      .replace(/[-:T]/g, '')
      .slice(0, 14);
  const migDir = resolveMigrationDir(files);
  const relPath = `${migDir}/${stamp}_prodweld_column_matched_rls.sql`;

  const edit: RecipeFileEdit = {
    relPath,
    existedBefore: false,
    beforeContent: null,
    afterContent: `-- ProdWeld forward RLS migration (never mutates historical SQL)\n\n${sqlChunks.join('\n\n')}\n`,
    description: `Create forward column-matched RLS migration ${relPath}`
  };

  return {
    recipeId: 'supabase-column-matched-rls-migration',
    status: 'APPLICABLE',
    appliedEditCount: 1,
    edits: [edit],
    warnings,
    reason: `Generated forward timestamped RLS migration "${relPath}" covering ${sqlChunks.length} table(s).`
  };
}
