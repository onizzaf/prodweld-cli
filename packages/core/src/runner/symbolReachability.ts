/**
 * Pure, zero-Node-dependency ForgeSupply v2 Symbol & Subpath Reachability Analyzer.
 * Evaluates 3-state SymbolReachabilityVerdict over ArcContextGraphV2 (`symbolEdges`,
 * `barrelExports`, `importEdges`, `routes`, `MAX_SYMBOL_HOPS = 5`).
 * Safe for Node CLI, browser bundles, and Cloudflare Workers (P7 allowlist).
 */
import rawSymbolSeeds from '../feeds/vulnerableSymbolSeeds.json' with { type: 'json' };
import type {
  AppContextGraph,
  AppContextRoute,
  ArcContextGraphV2,
  AuditFinding,
  OsvSymbolHint,
  SymbolBindingEdge,
  SymbolReachabilityProof,
  SymbolReachabilityVerdict
} from '../types.js';
import {
  fileKeysMatch,
  fileStemKey,
  FORGE_V4_LIMITS,
  normalizeFileKey,
  normalizePosixPath
} from './posixPathUtils.js';

export interface SymbolReachabilityAdvisoryInput {
  id: string;
  packageName: string;
  ecosystem?: 'npm' | 'PyPI';
  isMaliciousPackage?: boolean;
  symbolHint?: OsvSymbolHint;
}

const CURATED_SEEDS: readonly OsvSymbolHint[] = rawSymbolSeeds as OsvSymbolHint[];

function normalizeSubpath(raw: string): string {
  return raw
    .trim()
    .replace(/\\/g, '/')
    .replace(/^\/+|\/+$/g, '')
    .replace(/\.(?:[cm]?[jt]s|py)$/i, '')
    .toLowerCase();
}

function resolveCombinedHint(
  advisory: SymbolReachabilityAdvisoryInput,
  extraHints?: readonly OsvSymbolHint[]
): OsvSymbolHint | undefined {
  const pkgLower = advisory.packageName.trim().toLowerCase();
  const advUpper = advisory.id.trim().toUpperCase();
  const eco = advisory.ecosystem;

  const symbols = new Set<string>();
  const subpaths = new Set<string>();
  let source: OsvSymbolHint['source'] = 'curated-seed';

  const collectFrom = (hint: OsvSymbolHint): void => {
    if (hint.source === 'osv-ecosystem-specific') {
      source = 'osv-ecosystem-specific';
    }
    for (const s of hint.vulnerableSymbols ?? []) {
      if (s.trim()) symbols.add(s.trim());
    }
    for (const sp of hint.vulnerableSubpaths ?? []) {
      const norm = normalizeSubpath(sp);
      if (norm) subpaths.add(norm);
    }
  };

  if (advisory.symbolHint) {
    collectFrom(advisory.symbolHint);
  }

  // Match curated/extra hints strictly by exact advisory ID (or CVE/GHSA token embedded in advisory.id),
  // never by package+ecosystem alone, to prevent marking unrelated advisories as symbol-reachable.
  const candidateIds = new Set<string>([advUpper]);
  for (const tok of advUpper.matchAll(/\b(?:CVE-\d{4}-\d{4,}|GHSA-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}|MAL-\d{4}-\d+|PYSEC-\d{4}-\d+)\b/g)) {
    if (tok[0]) candidateIds.add(tok[0]);
  }
  for (const list of [extraHints ?? [], CURATED_SEEDS]) {
    const exact = list.filter(
      (h) =>
        h.packageName.toLowerCase() === pkgLower &&
        (!eco || h.ecosystem === eco) &&
        Boolean(h.advisoryId && candidateIds.has(h.advisoryId.toUpperCase()))
    );
    for (const h of exact) {
      collectFrom(h);
    }
  }

  if (symbols.size === 0 && subpaths.size === 0) return undefined;
  return {
    advisoryId: advisory.id,
    packageName: advisory.packageName,
    ecosystem: eco ?? 'npm',
    ...(symbols.size > 0 ? { vulnerableSymbols: [...symbols].sort() } : {}),
    ...(subpaths.size > 0 ? { vulnerableSubpaths: [...subpaths].sort() } : {}),
    source
  };
}

function buildReverseFileMap(
  appContext: AppContextGraph | ArcContextGraphV2 | undefined
): Map<string, string[]> {
  const rev = new Map<string, string[]>();
  if (!appContext) return rev;

  const addEdge = (srcFile: string, dstFile: string): void => {
    const srcNorm = normalizeFileKey(srcFile);
    const dstNorm = normalizeFileKey(dstFile);
    if (!srcNorm || !dstNorm || srcNorm === dstNorm) return;
    for (const key of [dstNorm, fileStemKey(dstNorm)]) {
      let list = rev.get(key);
      if (!list) {
        list = [];
        rev.set(key, list);
      }
      if (list.length < FORGE_V4_LIMITS.MAX_HUB_FAN_IN && !list.includes(srcFile)) {
        list.push(srcFile);
      }
    }
  };

  let edgeOps = 0;
  for (const [src, targets] of Object.entries(appContext.importEdges ?? {})) {
    if (edgeOps >= FORGE_V4_LIMITS.MAX_GRAPH_EDGES) break;
    for (const tgt of targets) {
      edgeOps++;
      if (edgeOps > FORGE_V4_LIMITS.MAX_GRAPH_EDGES) break;
      addEdge(src, tgt);
    }
  }

  const v2 = appContext as Partial<ArcContextGraphV2>;
  for (const se of v2.symbolEdges ?? []) {
    if (edgeOps >= FORGE_V4_LIMITS.MAX_GRAPH_EDGES) break;
    if (se.targetFile) {
      edgeOps++;
      addEdge(se.fromFile, se.targetFile);
    }
  }

  for (const [barrelFile, exportsMap] of Object.entries(v2.barrelExports ?? {})) {
    if (edgeOps >= FORGE_V4_LIMITS.MAX_GRAPH_EDGES) break;
    for (const entry of Object.values(exportsMap)) {
      edgeOps++;
      if (edgeOps > FORGE_V4_LIMITS.MAX_GRAPH_EDGES) break;
      addEdge(barrelFile, entry.targetFile);
    }
  }

  return rev;
}

interface RouteLookupMaps {
  routesByNorm: Map<string, AppContextRoute[]>;
  routesByStem: Map<string, AppContextRoute[]>;
}

function buildRouteLookupMaps(
  appContext: AppContextGraph | ArcContextGraphV2 | undefined
): RouteLookupMaps {
  const routesByNorm = new Map<string, AppContextRoute[]>();
  const routesByStem = new Map<string, AppContextRoute[]>();
  if (!appContext) return { routesByNorm, routesByStem };
  for (const r of appContext.routes) {
    const norm = normalizeFileKey(r.filePath);
    if (!norm) continue;
    let nList = routesByNorm.get(norm);
    if (!nList) {
      nList = [];
      routesByNorm.set(norm, nList);
    }
    nList.push(r);
    const stem = fileStemKey(norm);
    if (stem !== norm) {
      let sList = routesByStem.get(stem);
      if (!sList) {
        sList = [];
        routesByStem.set(stem, sList);
      }
      sList.push(r);
    }
  }
  return { routesByNorm, routesByStem };
}

function extractRootPkgName(specifier: string): string | null {
  if (!specifier || specifier.startsWith('.') || specifier.startsWith('/') || specifier.startsWith('@/')) {
    return null;
  }
  if (specifier.startsWith('@')) {
    const parts = specifier.split('/');
    return parts.length >= 2 ? `${parts[0]}/${parts[1]}`.toLowerCase() : specifier.toLowerCase();
  }
  const slash = specifier.indexOf('/');
  return (slash >= 0 ? specifier.slice(0, slash) : specifier).toLowerCase();
}

function findRoutesReachingFiles(
  seedFiles: readonly string[],
  appContext: AppContextGraph | ArcContextGraphV2 | undefined,
  reverseFileMap: ReadonlyMap<string, string[]>,
  routeMaps: RouteLookupMaps
): { entryRoutes: string[]; hopFiles: string[]; minHops: number } {
  if (!appContext || seedFiles.length === 0) {
    return { entryRoutes: [], hopFiles: seedFiles.slice(0, FORGE_V4_LIMITS.MAX_SYMBOL_HOPS), minHops: 0 };
  }

  const { routesByNorm, routesByStem } = routeMaps;
  const entryRoutes = new Set<string>();
  let bestHopFiles: string[] = [];
  let minHops = Infinity;

  for (const seed of seedFiles) {
    const seedNorm = normalizeFileKey(seed);
    if (!seedNorm) continue;

    const queue: Array<{ file: string; norm: string; chain: string[]; depth: number }> = [
      { file: seed, norm: seedNorm, chain: [normalizePosixPath(seed)], depth: 0 }
    ];
    const visited = new Set<string>([seedNorm, fileStemKey(seedNorm)]);
    let pops = 0;

    while (queue.length > 0 && pops < FORGE_V4_LIMITS.MAX_QUEUE_POPS) {
      const cur = queue.shift()!;
      pops++;

      const directRoutes =
        routesByNorm.get(cur.norm) ?? routesByStem.get(fileStemKey(cur.norm)) ?? [];
      for (const r of directRoutes) {
        entryRoutes.add(`${r.method} ${r.path}`);
        if (cur.depth < minHops) {
          minHops = cur.depth;
          bestHopFiles = [...cur.chain].reverse().slice(0, FORGE_V4_LIMITS.MAX_SYMBOL_HOPS);
        }
      }

      if (cur.depth >= FORGE_V4_LIMITS.MAX_SYMBOL_HOPS) continue;
      const callers =
        reverseFileMap.get(cur.norm) ?? reverseFileMap.get(fileStemKey(cur.norm)) ?? [];
      for (const caller of callers) {
        const cNorm = normalizeFileKey(caller);
        if (!cNorm) continue;
        const cStem = fileStemKey(cNorm);
        if (visited.has(cNorm) || visited.has(cStem)) continue;
        visited.add(cNorm);
        visited.add(cStem);
        queue.push({
          file: caller,
          norm: cNorm,
          chain: [...cur.chain, normalizePosixPath(caller)],
          depth: cur.depth + 1
        });
      }
    }
  }

  return {
    entryRoutes: [...entryRoutes].sort(),
    hopFiles:
      bestHopFiles.length > 0
        ? bestHopFiles
        : seedFiles.slice(0, FORGE_V4_LIMITS.MAX_SYMBOL_HOPS).map(normalizePosixPath),
    minHops: Number.isFinite(minHops) ? minHops : 0
  };
}

export interface FindingAdvisoryMeta {
  advisoryId?: string;
  packageName?: string;
  ecosystem: 'npm' | 'PyPI';
  isMaliciousPackage: boolean;
}

export function extractFindingAdvisoryMeta(f: AuditFinding): FindingAdvisoryMeta {
  const hay = [f.title, f.detail, f.evidence].filter(Boolean).join(' ');
  const pkgM =
    /\bpackage=([@a-zA-Z0-9._/-]+)/.exec(hay) ??
    /\b(?:CVE|MAL|vulnerability)\s+in\s+["'`]([@a-zA-Z0-9._/-]+)["'`]/i.exec(hay);
  const pkgRaw = pkgM?.[1]?.trim();
  let packageName: string | undefined;
  if (pkgRaw) {
    const atIdx = pkgRaw.lastIndexOf('@');
    packageName = atIdx > 0 ? pkgRaw.slice(0, atIdx) : pkgRaw;
  }
  const advM =
    /\badvisory=([A-Za-z0-9._-]+)/.exec(hay) ??
    /\b((?:MAL|CVE|GHSA|PYSEC)-\d{4}-[A-Za-z0-9_-]+)\b/i.exec(hay);
  const advisoryId = advM?.[1]?.trim();
  const ecoM = /\becosystem=(npm|PyPI)\b/i.exec(hay);
  const ecosystem: 'npm' | 'PyPI' =
    ecoM?.[1]?.toLowerCase() === 'pypi' ? 'PyPI' : 'npm';
  const isMaliciousPackage = Boolean(
    f.isMaliciousPackage || (advisoryId && /^MAL-/i.test(advisoryId)) || /\bMAL-\d{4}-\w+/i.test(f.id)
  );
  return {
    ...(advisoryId ? { advisoryId } : {}),
    ...(packageName ? { packageName } : {}),
    ecosystem,
    isMaliciousPackage
  };
}

export interface SymbolProofLookupIndex {
  byAdvisoryUpper: Map<string, SymbolReachabilityProof>;
  byPackageLower: Map<string, SymbolReachabilityProof[]>;
}

export function buildSymbolProofIndex(
  proofs: readonly SymbolReachabilityProof[]
): SymbolProofLookupIndex {
  const byAdvisoryUpper = new Map<string, SymbolReachabilityProof>();
  const byPackageLower = new Map<string, SymbolReachabilityProof[]>();
  for (const p of proofs) {
    const advKey = p.advisoryId.toUpperCase();
    if (!byAdvisoryUpper.has(advKey)) byAdvisoryUpper.set(advKey, p);
    const pkgKey = p.packageName.toLowerCase();
    let list = byPackageLower.get(pkgKey);
    if (!list) {
      list = [];
      byPackageLower.set(pkgKey, list);
    }
    list.push(p);
  }
  return { byAdvisoryUpper, byPackageLower };
}

/**
 * Matches a dependency CVE finding strictly to its own advisory's SymbolReachabilityProof.
 * Never cross-contaminates distinct advisories on the same package: only falls back to package-name
 * matching when no advisory ID was present on the finding AND the package has a single unique proof.
 */
export function matchSymbolProofForFinding(
  finding: AuditFinding,
  index: SymbolProofLookupIndex
): SymbolReachabilityProof | undefined {
  const meta = extractFindingAdvisoryMeta(finding);
  if (meta.advisoryId) {
    const exact = index.byAdvisoryUpper.get(meta.advisoryId.toUpperCase());
    if (exact) return exact;
    return index.byAdvisoryUpper.get(finding.id.toUpperCase());
  }
  const byId = index.byAdvisoryUpper.get(finding.id.toUpperCase());
  if (byId) return byId;
  if (meta.packageName) {
    const pkgProofs = index.byPackageLower.get(meta.packageName.toLowerCase());
    if (pkgProofs && pkgProofs.length === 1) {
      return pkgProofs[0];
    }
  }
  return undefined;
}

/**
 * Extracts advisory inputs from `known-dependency-cve` findings so `compoundChainCorrelator`
 * can invoke `evaluateSymbolReachability()` cleanly without needing raw OSV client records.
 */
export function extractSymbolAdvisoriesFromFindings(
  findings: readonly AuditFinding[]
): SymbolReachabilityAdvisoryInput[] {
  const out: SymbolReachabilityAdvisoryInput[] = [];
  const seen = new Set<string>();

  for (const f of findings) {
    if (f.bugClass !== 'known-dependency-cve') continue;
    const meta = extractFindingAdvisoryMeta(f);
    if (!meta.packageName) continue;
    const advId = meta.advisoryId || f.id;
    const key = `${meta.ecosystem}::${meta.packageName.toLowerCase()}::${advId.toUpperCase()}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({
      id: advId,
      packageName: meta.packageName,
      ecosystem: meta.ecosystem,
      isMaliciousPackage: meta.isMaliciousPackage
    });
  }

  return out;
}

/**
 * Evaluates 3-state symbol & subpath reachability for OSV/MAL advisories against ArcContextGraphV2.
 */
export function evaluateSymbolReachability(
  advisories: readonly SymbolReachabilityAdvisoryInput[],
  appContext: ArcContextGraphV2 | AppContextGraph | undefined,
  hints?: readonly OsvSymbolHint[]
): SymbolReachabilityProof[] {
  if (advisories.length === 0) return [];

  const v2 = appContext as Partial<ArcContextGraphV2> | undefined;
  const symbolEdges = v2?.symbolEdges ?? [];
  const packageImports = appContext?.packageImports ?? {};

  // Pre-index O(E + P + R) ONCE per evaluateSymbolReachability call instead of per advisory
  const edgesByPackage = new Map<string, SymbolBindingEdge[]>();
  let hasDynamicUnknown = false;
  for (const edge of symbolEdges) {
    if (edge.resolution === 'DYNAMIC_UNKNOWN') {
      hasDynamicUnknown = true;
    }
    const edgePkg = edge.targetPackage?.toLowerCase() ?? extractRootPkgName(edge.specifier);
    if (!edgePkg) continue;
    let list = edgesByPackage.get(edgePkg);
    if (!list) {
      list = [];
      edgesByPackage.set(edgePkg, list);
    }
    list.push(edge);
  }

  const filesByPackage = new Map<string, string[]>();
  for (const [file, pkgs] of Object.entries(packageImports)) {
    for (const rawPkg of pkgs) {
      const pkgKey = rawPkg.toLowerCase();
      let list = filesByPackage.get(pkgKey);
      if (!list) {
        list = [];
        filesByPackage.set(pkgKey, list);
      }
      list.push(file);
    }
  }

  const routeMaps = buildRouteLookupMaps(appContext);
  let cachedReverseFileMap: Map<string, string[]> | null = null;
  const getReverseFileMap = (): Map<string, string[]> => {
    if (!cachedReverseFileMap) {
      cachedReverseFileMap = buildReverseFileMap(appContext);
    }
    return cachedReverseFileMap;
  };
  const routeTraceByPkg = new Map<string, { entryRoutes: string[]; hopFiles: string[]; minHops: number }>();

  const proofs: SymbolReachabilityProof[] = [];

  for (const adv of advisories) {
    const pkgName = adv.packageName.trim();
    const pkgLower = pkgName.toLowerCase();
    const isMal = Boolean(adv.isMaliciousPackage || /^MAL-/i.test(adv.id));
    const hint = resolveCombinedHint(adv, hints);

    const vulnSymbols = new Set((hint?.vulnerableSymbols ?? []).map((s) => s.trim()));
    const vulnSubpaths = new Set((hint?.vulnerableSubpaths ?? []).map(normalizeSubpath));
    const hasExactHint = vulnSymbols.size > 0 || vulnSubpaths.size > 0;

    const matchingEdges = edgesByPackage.get(pkgLower) ?? [];
    const pkgImportFiles = filesByPackage.get(pkgLower) ?? [];

    const matchedSymbols = new Set<string>();
    const matchedSubpaths = new Set<string>();
    const safeSymbolsObserved = new Set<string>();
    const seedFiles = new Set<string>(pkgImportFiles);
    let hasOpaqueDefaultOrWildcard = false;

    for (const edge of matchingEdges) {
      seedFiles.add(edge.fromFile);

      const rawSubpath =
        edge.targetSubpath ??
        (edge.specifier.toLowerCase().startsWith(`${pkgLower}/`)
          ? edge.specifier.slice(pkgName.length + 1)
          : undefined);
      const normSub = rawSubpath ? normalizeSubpath(rawSubpath) : undefined;
      if (normSub) {
        const subLeaf = normSub.split('/').pop() ?? normSub;
        if (
          vulnSubpaths.has(normSub) ||
          [...vulnSubpaths].some((vp) => normSub === vp || normSub.startsWith(`${vp}/`)) ||
          vulnSymbols.has(normSub) ||
          vulnSymbols.has(subLeaf)
        ) {
          matchedSubpaths.add(normSub);
        } else if (hasExactHint && edge.importedName !== '*') {
          safeSymbolsObserved.add(normSub);
        }
      }

      if (edge.importedName !== '*' && edge.importedName !== 'default') {
        if (vulnSymbols.has(edge.importedName)) {
          matchedSymbols.add(edge.importedName);
        } else if (hasExactHint) {
          safeSymbolsObserved.add(edge.importedName);
        }
      }

      for (const mem of edge.calledMembers ?? []) {
        if (vulnSymbols.has(mem)) {
          matchedSymbols.add(mem);
        } else if (hasExactHint) {
          safeSymbolsObserved.add(mem);
        }
      }

      if (edge.importedName === 'default' || edge.importedName === '*') {
        if (vulnSymbols.has('default') && edge.isCalled) {
          matchedSymbols.add('default');
        } else if (!edge.calledMembers || edge.calledMembers.length === 0) {
          // e.g. `import _ from 'lodash'; _[fn]()` or passed as opaque object
          if (!normSub) {
            hasOpaqueDefaultOrWildcard = true;
          }
        }
      }
    }

    // Also match files where a route imports a barrel/helper referencing one of our seedFiles
    let routeTrace = routeTraceByPkg.get(pkgLower);
    if (!routeTrace) {
      routeTrace = findRoutesReachingFiles([...seedFiles], appContext, getReverseFileMap(), routeMaps);
      if (routeTrace.entryRoutes.length === 0 && appContext?.routes.length && seedFiles.size > 0) {
        for (const r of appContext.routes) {
          for (const sf of seedFiles) {
            if (fileKeysMatch(sf, r.filePath)) {
              routeTrace.entryRoutes.push(`${r.method} ${r.path}`);
              break;
            }
          }
        }
      }
      routeTraceByPkg.set(pkgLower, routeTrace);
    }

    let verdict: SymbolReachabilityVerdict;
    let rationale: string;

    if (matchedSymbols.size > 0 || matchedSubpaths.size > 0) {
      verdict = 'REACHABLE_SYMBOL_CONFIRMED';
      const hits = [...matchedSymbols, ...matchedSubpaths].join(', ');
      rationale = `Confirmed call/subpath edge to vulnerable symbol(s) [${hits}] of "${pkgName}"${routeTrace.entryRoutes.length > 0 ? ` reachable from ${routeTrace.entryRoutes.slice(0, 3).join(', ')}` : ''}.`;
    } else if (isMal) {
      // HARD INVARIANT: MAL-* packages execute on install/import and must NEVER be proven unreachable.
      verdict = 'PACKAGE_ONLY_UNKNOWN_SYMBOL';
      rationale = `OpenSSF MAL-* malicious package "${pkgName}" executes on install/top-level import (minimum PACKAGE_ONLY_UNKNOWN_SYMBOL; unreachable pruning forbidden).`;
    } else if (seedFiles.size === 0) {
      if (hasExactHint && appContext) {
        verdict = 'UNREACHABLE_SYMBOL_PROVEN';
        rationale = `Advisory lists exact vulnerable symbols [${[...vulnSymbols, ...vulnSubpaths].join(', ')}], and 0 application routes or files import "${pkgName}".`;
      } else {
        verdict = 'PACKAGE_ONLY_UNKNOWN_SYMBOL';
        rationale = `Package "${pkgName}" has no observed direct route imports${hasExactHint ? '' : ' and no curated symbol hint'}; treated conservatively as PACKAGE_ONLY_UNKNOWN_SYMBOL.`;
      }
    } else if (
      hasExactHint &&
      symbolEdges.length > 0 &&
      !hasDynamicUnknown &&
      !hasOpaqueDefaultOrWildcard &&
      safeSymbolsObserved.size > 0
    ) {
      verdict = 'UNREACHABLE_SYMBOL_PROVEN';
      rationale = `All observed imports/calls to "${pkgName}" use non-vulnerable symbol(s) [${[...safeSymbolsObserved].join(', ')}]; 0 routes reach vulnerable [${[...vulnSymbols, ...vulnSubpaths].join(', ')}].`;
    } else {
      verdict = 'PACKAGE_ONLY_UNKNOWN_SYMBOL';
      rationale = hasDynamicUnknown
        ? `Package "${pkgName}" is imported alongside dynamic template imports (DYNAMIC_UNKNOWN); symbol reachability cannot be statically disproven.`
        : `Package "${pkgName}" is imported (${seedFiles.size} file(s)) without exact symbol-level exclusion.`;
    }

    proofs.push({
      advisoryId: adv.id,
      packageName: pkgName,
      verdict,
      matchedSymbols: [...matchedSymbols].sort(),
      matchedSubpaths: [...matchedSubpaths].sort(),
      safeSymbolsObserved: [...safeSymbolsObserved].sort(),
      entryRoutes: routeTrace.entryRoutes,
      hopFiles: routeTrace.hopFiles,
      hops: routeTrace.minHops,
      rationale
    });
  }

  return proofs;
}
