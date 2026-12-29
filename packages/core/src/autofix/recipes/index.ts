import type { ArcContextGraphV2, AuditFinding, RepoFileEntry } from '../../types.js';
import { planColumnMatchedRlsRecipe } from './columnMatchedRls.js';
import { planExplicitPiiSelectRecipe } from './explicitPiiSelect.js';
import {
  applyAstProtoPollutionKeyGuard,
  applyDrizzleWhereHardening,
  applyPortableWebCryptoTimingSafeCompare,
  planFrameworkHardeningRecipe
} from './frameworkHardening.js';
import { planServerActionGuardRecipe } from './serverActionGuard.js';
import { planWireAuthGuardRecipe } from './wireAuthGuard.js';
import { planWorkspaceCveBumpRecipe } from './workspaceCveBump.js';

export type MultiFileRecipeId =
  | 'wire-existing-auth-guard-to-sibling-routes'
  | 'supabase-column-matched-rls-migration'
  | 'explicit-pii-select-projection'
  | 'nextjs-server-action-helper-guard'
  | 'workspace-synced-reachable-cve-bump'
  | 'framework-cors-cookie-drizzle-hardening';

export const MULTI_FILE_RECIPE_IDS: readonly MultiFileRecipeId[] = [
  'wire-existing-auth-guard-to-sibling-routes',
  'supabase-column-matched-rls-migration',
  'explicit-pii-select-projection',
  'nextjs-server-action-helper-guard',
  'workspace-synced-reachable-cve-bump',
  'framework-cors-cookie-drizzle-hardening'
] as const;

export interface RecipeFileEdit {
  relPath: string;
  existedBefore: boolean;
  beforeContent: string | null;
  afterContent: string;
  description: string;
}

export type RecipePlanStatus =
  | 'APPLICABLE'
  | 'NO_TARGET'
  | 'SKIPPED_GUARD_ARITY_MISMATCH'
  | 'SKIPPED_OWNERLESS_TABLE'
  | 'SKIPPED_CALLER_REQUIRES_SENSITIVE_COLUMN'
  | 'SKIPPED_NO_VERIFIED_AUTH_HELPER'
  | 'SKIPPED_REQUIRES_ASYNC_REFACTOR'
  | 'SKIPPED_LOCKFILE_SYNC_OFFLINE';

export interface RecipePlanResult {
  recipeId: MultiFileRecipeId;
  status: RecipePlanStatus;
  appliedEditCount: number;
  edits: RecipeFileEdit[];
  warnings: string[];
  lockfileSyncStatus?: 'PASSED' | 'FAILED' | 'SKIPPED';
  reason: string;
}

export interface PlanMultiFileRecipesOptions {
  repoRoot: string;
  files: readonly RepoFileEntry[];
  findings: readonly AuditFinding[];
  appContext: ArcContextGraphV2;
  recipeIds?: readonly MultiFileRecipeId[];
  online?: boolean;
  syncLockfile?: boolean;
  maxChangedFiles?: number;
  migrationTimestamp?: string;
}

export async function planMultiFileRecipes(
  opts: PlanMultiFileRecipesOptions
): Promise<RecipePlanResult[]> {
  const selected = new Set<MultiFileRecipeId>(opts.recipeIds ?? MULTI_FILE_RECIPE_IDS);
  const results: RecipePlanResult[] = [];

  if (selected.has('wire-existing-auth-guard-to-sibling-routes')) {
    results.push(
      planWireAuthGuardRecipe({
        files: opts.files,
        findings: opts.findings,
        appContext: opts.appContext,
        maxChangedFiles: opts.maxChangedFiles
      })
    );
  }
  if (selected.has('supabase-column-matched-rls-migration')) {
    results.push(
      planColumnMatchedRlsRecipe({
        files: opts.files,
        findings: opts.findings,
        appContext: opts.appContext,
        migrationTimestamp: opts.migrationTimestamp
      })
    );
  }
  if (selected.has('explicit-pii-select-projection')) {
    results.push(
      planExplicitPiiSelectRecipe({
        files: opts.files,
        findings: opts.findings,
        appContext: opts.appContext,
        maxChangedFiles: opts.maxChangedFiles
      })
    );
  }
  if (selected.has('nextjs-server-action-helper-guard')) {
    results.push(
      planServerActionGuardRecipe({
        files: opts.files,
        findings: opts.findings,
        appContext: opts.appContext,
        maxChangedFiles: opts.maxChangedFiles
      })
    );
  }
  if (selected.has('workspace-synced-reachable-cve-bump')) {
    results.push(
      await planWorkspaceCveBumpRecipe({
        repoRoot: opts.repoRoot,
        files: opts.files,
        findings: opts.findings,
        online: opts.online,
        syncLockfile: opts.syncLockfile,
        maxChangedFiles: opts.maxChangedFiles
      })
    );
  }
  if (selected.has('framework-cors-cookie-drizzle-hardening')) {
    results.push(
      planFrameworkHardeningRecipe({
        files: opts.files,
        findings: opts.findings,
        appContext: opts.appContext,
        maxChangedFiles: opts.maxChangedFiles
      })
    );
  }

  return results;
}

export {
  planWireAuthGuardRecipe,
  planColumnMatchedRlsRecipe,
  planExplicitPiiSelectRecipe,
  planServerActionGuardRecipe,
  planWorkspaceCveBumpRecipe,
  planFrameworkHardeningRecipe,
  applyPortableWebCryptoTimingSafeCompare,
  applyAstProtoPollutionKeyGuard,
  applyDrizzleWhereHardening
};
