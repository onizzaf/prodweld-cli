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

export interface MultiFileRecipeCatalogEntry {
  id: MultiFileRecipeId;
  bugClasses: readonly string[];
  description: string;
}

export const MULTI_FILE_RECIPE_CATALOG: readonly MultiFileRecipeCatalogEntry[] = [
  {
    id: 'wire-existing-auth-guard-to-sibling-routes',
    bugClasses: [
      'idor-missing-owner-scope',
      'unguarded-sibling-route',
      'missing-route-auth-guard',
      'unauthenticated-admin-route'
    ],
    description: 'Wire the repository’s verified auth guard middleware onto unguarded sibling routes'
  },
  {
    id: 'supabase-column-matched-rls-migration',
    bugClasses: ['missing-rls', 'schema-rls-operation-drift', 'supabase-missing-rls', 'rls-disabled'],
    description: 'Generate column-matched Supabase Row-Level Security SQL migration for exposed tables'
  },
  {
    id: 'explicit-pii-select-projection',
    bugClasses: ['silent-pii-credential-overfetch', 'pii-overfetch', 'unprojected-pii-query'],
    description: 'Add explicit safe Prisma select projections to prevent PII/credential over-fetching'
  },
  {
    id: 'nextjs-server-action-helper-guard',
    bugClasses: ['nextjs-unprotected-server-action'],
    description: 'Wire existing verified server session guard into unprotected Next.js Server Actions'
  },
  {
    id: 'workspace-synced-reachable-cve-bump',
    bugClasses: ['known-dependency-cve', 'reachable-dependency-cve', 'vulnerable-dependency'],
    description: 'Bump reachable or KEV vulnerable packages consistently across workspace package manifests'
  },
  {
    id: 'framework-cors-cookie-drizzle-hardening',
    bugClasses: [
      'non-constant-time-secret-compare',
      'prototype-pollution-unsafe-merge',
      'schema-tenant-scope-omitted',
      'drizzle-unscoped-mutation',
      'no-unscoped-orm-mutation'
    ],
    description: 'Apply portable timing-safe compares, prototype-pollution key guards, and Drizzle WHERE tenant scoping'
  }
] as const;

export function resolveMultiFileRecipeIdsForBugClass(bugClass: string): MultiFileRecipeId[] {
  const norm = bugClass.trim().toLowerCase();
  if (!norm) return [];
  return MULTI_FILE_RECIPE_CATALOG.filter((entry) =>
    entry.bugClasses.some((bc) => bc.toLowerCase() === norm)
  ).map((entry) => entry.id);
}

/**
 * Selects only the multi-file recipes that have matching findings (or unguarded sibling route
 * signals in ArcContext when auth findings are present) so auto-selection stays fast and targeted.
 */
export function selectApplicableMultiFileRecipeIds(
  findings: readonly AuditFinding[],
  appContext?: ArcContextGraphV2
): MultiFileRecipeId[] {
  const bugClasses = new Set(findings.map((f) => f.bugClass.toLowerCase()));
  const selected = new Set<MultiFileRecipeId>();
  for (const entry of MULTI_FILE_RECIPE_CATALOG) {
    if (entry.bugClasses.some((bc) => bugClasses.has(bc.toLowerCase()))) {
      selected.add(entry.id);
    }
  }
  if (
    appContext &&
    appContext.unguardedSiblingRoutes.length > 0 &&
    appContext.authGuards.length > 0 &&
    findings.length > 0
  ) {
    selected.add('wire-existing-auth-guard-to-sibling-routes');
  }
  return MULTI_FILE_RECIPE_IDS.filter((id) => selected.has(id));
}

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
