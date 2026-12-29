import fs from 'node:fs';
import path from 'node:path';
import type {
  AppContextRouteV2,
  ArcContextGraphV2,
  CompoundExploitChainV4,
  InvariantEnforcement,
  ProdWeldInvariantsFile
} from '../types.js';
import { isBlockingChain } from '../report/scoring.js';
import {
  canonicalizeInvariantsJson,
  createDefaultForbiddenImportRule,
  createDefaultInvariantsFile,
  createDefaultMaxChainsRule,
  createDefaultRlsRule,
  createDefaultRouteGuardRule
} from './invariantsSchema.js';

export interface InferInvariantsOptions {
  appContext: ArcContextGraphV2;
  compoundChains?: readonly CompoundExploitChainV4[];
  updatedAt?: string;
}

const PUBLIC_PATH_HINT_RE =
  /(?:^|\/)(?:health|healthz|ready|ping|status|login|logout|signin|signup|register|callback|oauth|webhook|public|og|robots|sitemap|llms)(?:\/|$)/i;

const CLIENT_FILE_RE =
  /(?:^|\/)(?:components|client|hooks|pages|views)\/|(?:\.(?:tsx|jsx|svelte|vue))$/i;

const SERVER_TARGET_RE =
  /(?:^|\/)(?:server|db|prisma|drizzle|supabase\/admin|services\/admin)|node:|service[-_]?role/i;

function isNonPublicRoute(route: AppContextRouteV2): boolean {
  if (route.isPublicAllowlisted) return false;
  return !PUBLIC_PATH_HINT_RE.test(route.path);
}

function commonRoutePrefix(routes: readonly AppContextRouteV2[]): string {
  if (routes.length === 0) return '/api/';
  const apiCount = routes.filter((r) => r.path.startsWith('/api/')).length;
  if (apiCount / routes.length >= 0.6) return '/api/';
  return '/';
}

/**
 * Deterministically infers a `ProdWeldInvariantsFile` (`invariants/v1`) from
 * `ArcContextGraphV2` and optional compound chains.
 *
 * All auto-inferred invariants start strictly at `'proposed'` or `'warn'` —
 * NEVER `'enforce'`.
 */
export function inferInvariantsFromArcContext(
  opts: InferInvariantsOptions
): ProdWeldInvariantsFile {
  const { appContext } = opts;
  const chains = opts.compoundChains ?? [];
  const inferred: Array<ProdWeldInvariantsFile['invariants'][number]> = [];

  // 1. route-requires-guard: >= 2 non-public routes & >= 60% share a valid guard
  const nonPublicRoutes = appContext.routes.filter(isNonPublicRoute);
  if (nonPublicRoutes.length >= 2) {
    const middlewareMap = new Map(
      appContext.middlewareMounts.map((m) => [m.id, m] as const)
    );
    const guardRouteCounts = new Map<string, Set<string>>();

    for (const r of nonPublicRoutes) {
      const valid = r.authGuardValid;
      if (!valid) continue;
      const guardsForRoute = new Set<string>(r.authGuardNames);
      for (const mwId of r.inheritedMiddlewareIds) {
        const mw = middlewareMap.get(mwId);
        if (mw) {
          for (const g of mw.guardNames) guardsForRoute.add(g);
        }
      }
      for (const g of guardsForRoute) {
        const set = guardRouteCounts.get(g) ?? new Set<string>();
        set.add(r.routeKey);
        guardRouteCounts.set(g, set);
      }
    }

    const sharedGuards = [...guardRouteCounts.entries()]
      .filter(([, routeKeys]) => routeKeys.size / nonPublicRoutes.length >= 0.6)
      .sort((a, b) => b[1].size - a[1].size || a[0].localeCompare(b[0]));

    if (sharedGuards.length > 0) {
      const topEntry = sharedGuards[0]!;
      const topGuardCount = topEntry[1].size;
      const sampleFiles = [...new Set(
        nonPublicRoutes
          .filter((r) => topEntry[1].has(r.routeKey))
          .map((r) => r.filePath)
      )]
        .sort()
        .slice(0, 5);

      inferred.push({
        rule: createDefaultRouteGuardRule({
          routePrefix: commonRoutePrefix(nonPublicRoutes),
          requiredGuardsAnyOf: sharedGuards.map(([name]) => name)
        }),
        severity: 'P0',
        enforcement: 'proposed',
        source: 'arc-context-inferred',
        inferredEvidence: {
          observedCount: topGuardCount,
          totalCount: nonPublicRoutes.length,
          confidence: Number((topGuardCount / nonPublicRoutes.length).toFixed(4)),
          sampleFiles
        }
      });
    }
  }

  // 2. sql-tables-require-rls: >= 1 RLS migration / enabled table
  if (appContext.dbSchema) {
    const tables = Object.values(appContext.dbSchema.tables);
    const rlsTables = tables.filter((t) => t.rlsEnabled && !t.rlsExplicitlyDisabled);
    if (appContext.dbSchema.migrationCount >= 1 && rlsTables.length >= 1) {
      const schemas = [...new Set(rlsTables.map((t) => t.schemaName))].sort();
      const sampleFiles = [...new Set(rlsTables.map((t) => t.filePath))].sort().slice(0, 5);
      inferred.push({
        rule: createDefaultRlsRule({
          schemaAllowlist: schemas.length > 0 ? schemas : ['public']
        }),
        severity: 'P0',
        enforcement: 'proposed',
        source: 'arc-context-inferred',
        inferredEvidence: {
          observedCount: rlsTables.length,
          totalCount: tables.length,
          confidence:
            tables.length > 0
              ? Number((rlsTables.length / tables.length).toFixed(4))
              : 1,
          sampleFiles
        }
      });
    }
  }

  // 3. forbidden-import-edge: >= 90% client compliance
  const clientFilesSet = new Set<string>(appContext.rscBoundaries?.useClientFiles ?? []);
  for (const edge of appContext.symbolEdges) {
    if (CLIENT_FILE_RE.test(edge.fromFile)) clientFilesSet.add(edge.fromFile);
  }
  for (const fromFile of Object.keys(appContext.importEdges ?? {})) {
    if (CLIENT_FILE_RE.test(fromFile)) clientFilesSet.add(fromFile);
  }
  const clientFiles = [...clientFilesSet].sort();
  if (clientFiles.length >= 2) {
    const violatingClients = new Set<string>();
    for (const edge of appContext.symbolEdges) {
      if (!clientFilesSet.has(edge.fromFile)) continue;
      if ((edge as { isTypeOnly?: boolean }).isTypeOnly === true) continue;
      const target = edge.targetFile ?? edge.targetPackage ?? edge.specifier;
      if (SERVER_TARGET_RE.test(target)) {
        violatingClients.add(edge.fromFile);
      }
    }
    for (const [fromFile, targets] of Object.entries(appContext.importEdges ?? {})) {
      if (!clientFilesSet.has(fromFile)) continue;
      if (targets.some((t) => SERVER_TARGET_RE.test(t))) {
        violatingClients.add(fromFile);
      }
    }

    const compliantCount = clientFiles.length - violatingClients.size;
    const complianceRatio = compliantCount / clientFiles.length;
    if (complianceRatio >= 0.9) {
      inferred.push({
        rule: createDefaultForbiddenImportRule({
          fromGlob: 'src/components/**'
        }),
        severity: 'P1',
        enforcement: 'proposed',
        source: 'arc-context-inferred',
        inferredEvidence: {
          observedCount: compliantCount,
          totalCount: clientFiles.length,
          confidence: Number(complianceRatio.toFixed(4)),
          sampleFiles: clientFiles.slice(0, 5)
        }
      });
    }
  }

  // 4. max-compound-chains: 0, starts as 'warn' if currently > 0, else 'proposed'
  const blockingChainsCount = chains.filter(
    (c) => c.fusionKind !== 'corroborated-root-cause' && isBlockingChain(c)
  ).length;
  const maxChainsEnforcement: InvariantEnforcement =
    blockingChainsCount > 0 ? 'warn' : 'proposed';
  inferred.push({
    rule: createDefaultMaxChainsRule({ maxBlockingChains: 0 }),
    severity: 'P0',
    enforcement: maxChainsEnforcement,
    source: 'arc-context-inferred',
    inferredEvidence: {
      observedCount: blockingChainsCount,
      totalCount: chains.length,
      confidence: 1,
      sampleFiles: []
    }
  });

  return createDefaultInvariantsFile({
    invariants: inferred,
    updatedAt: opts.updatedAt ?? new Date().toISOString()
  });
}

export function writeInvariantsFile(
  outPath: string,
  file: ProdWeldInvariantsFile
): { filePath: string; contractDigest: string } {
  const abs = path.resolve(outPath);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, canonicalizeInvariantsJson(file), 'utf8');
  return { filePath: abs, contractDigest: file.contractDigest };
}
