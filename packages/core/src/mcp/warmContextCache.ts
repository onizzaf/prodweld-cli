import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { extractDbSchemaGraph } from '../analysis/schemaExtractor.js';
import { computeEngineFingerprint } from '../calibration/calibrationCache.js';
import {
  buildAppContextGraphV2
} from '../runner/appContextGraph.js';
import { normalizeRepoRootKey } from '../runner/posixPathUtils.js';
import { collectRepoFiles, DEFAULT_IGNORE_DIRS } from '../runner/runAudit.js';
import type {
  AppContextGraph,
  AppContextRouteV2,
  ArcContextGraphV2,
  RepoFileEntry
} from '../types.js';

export interface FileStatFingerprint {
  mtimeMs: number;
  sizeBytes: number;
}

interface PersistedWarmContextV2 {
  schemaVersion: 'prodweld-guard-cache/v2';
  repoRoot: string;
  engineFingerprint: string;
  invariantsDigest?: string;
  updatedAt: number;
  fileStats: Record<string, FileStatFingerprint>;
  appContext: ArcContextGraphV2;
}

interface MemoryWarmEntry {
  engineFingerprint: string;
  invariantsDigest?: string;
  updatedAt: number;
  fileStats: Record<string, FileStatFingerprint>;
  appContext: ArcContextGraphV2;
  reverseImports: Map<string, string[]>;
}

export interface WarmContextOptions {
  ignoreDirs?: readonly string[];
  ignoreFiles?: readonly string[];
  /** Explicit changed file hints (relative or absolute) for fast incremental refresh. */
  hintFiles?: readonly string[];
  forceRefresh?: boolean;
  cacheDir?: string;
  /** Optional override for engine fingerprint (useful for deterministic invalidation tests). */
  engineFingerprint?: string;
}

export interface WarmContextResult {
  cacheHit: 'memory' | 'disk' | 'cold';
  cacheFilePath: string;
  files: RepoFileEntry[];
  appContext: ArcContextGraphV2;
  reverseImports: Map<string, string[]>;
  changedFilesDetected: string[];
  engineFingerprint: string;
  invariantsDigest?: string;
  durationMs: number;
}

const WARM_CACHE_SCHEMA_VERSION = 'prodweld-guard-cache/v2' as const;
const MEMORY_CACHE = new Map<string, MemoryWarmEntry>();
const MAX_INCREMENTAL_MERGE_FILES = 12;
const CONFIG_OR_GRAPH_TRIGGER_RE =
  /(?:^|\/)(?:tsconfig(?:\.[^/]+)?\.json|jsconfig(?:\.[^/]+)?\.json|package\.json|svelte\.config\.[a-z]+|vite\.config\.[a-z]+|middleware\.[jt]sx?|proxy\.[jt]sx?|_middleware\.[jt]sx?|hooks\.server\.[jt]s|prodweld\.invariants\.json|schema\.prisma)$|\.(?:sql|prisma)$/i;

let cachedDefaultEngineFingerprint: string | undefined;

function resolveProdweldRoot(): string {
  const startDir = path.dirname(fileURLToPath(import.meta.url));
  let cur = startDir;
  for (let i = 0; i < 6; i++) {
    const pkgPath = path.join(cur, 'package.json');
    if (fs.existsSync(pkgPath) && fs.existsSync(path.join(cur, 'packages', 'core'))) {
      return cur;
    }
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return path.resolve(startDir, '..', '..', '..', '..');
}

function getDefaultEngineFingerprint(): string {
  if (!cachedDefaultEngineFingerprint) {
    cachedDefaultEngineFingerprint = computeEngineFingerprint(resolveProdweldRoot());
  }
  return cachedDefaultEngineFingerprint;
}

function computeInvariantsDigest(absRoot: string): string | undefined {
  const invPath = path.join(absRoot, 'prodweld.invariants.json');
  if (!fs.existsSync(invPath)) return undefined;
  try {
    const buf = fs.readFileSync(invPath);
    return crypto.createHash('sha256').update(buf).digest('hex');
  } catch {
    return undefined;
  }
}

function toPosix(p: string): string {
  return p.split(path.sep).join('/');
}

export function getDefaultGuardCacheDir(): string {
  return path.join(os.tmpdir(), 'prodweld-guard-cache');
}

export function getGuardCacheFilePath(repoRoot: string, cacheDir?: string): string {
  const normalized = normalizeRepoRootKey(path.resolve(repoRoot));
  const hash = crypto.createHash('sha256').update(normalized).digest('hex').slice(0, 16);
  return path.join(cacheDir ?? getDefaultGuardCacheDir(), `${hash}.json`);
}

function buildReverseImportsMap(appContext: AppContextGraph): Map<string, string[]> {
  const rev = new Map<string, string[]>();
  const edges = appContext.importEdges ?? {};
  for (const [importer, targets] of Object.entries(edges)) {
    for (const target of targets) {
      let list = rev.get(target);
      if (!list) {
        list = [];
        rev.set(target, list);
      }
      if (!list.includes(importer)) {
        list.push(importer);
      }
    }
  }
  for (const list of rev.values()) {
    list.sort();
  }
  return rev;
}

function statRepoFiles(files: readonly RepoFileEntry[]): Record<string, FileStatFingerprint> {
  const stats: Record<string, FileStatFingerprint> = {};
  for (const f of files) {
    try {
      const st = fs.statSync(f.absPath);
      stats[f.relPath] = {
        mtimeMs: Math.round(st.mtimeMs),
        sizeBytes: st.size
      };
    } catch {
      stats[f.relPath] = { mtimeMs: 0, sizeBytes: f.sizeBytes };
    }
  }
  return stats;
}

function diffFileStats(
  prev: Record<string, FileStatFingerprint>,
  curr: Record<string, FileStatFingerprint>
): { changed: string[]; removed: string[] } {
  const changed: string[] = [];
  const removed: string[] = [];
  for (const [rel, st] of Object.entries(curr)) {
    const old = prev[rel];
    if (!old || old.mtimeMs !== st.mtimeMs || old.sizeBytes !== st.sizeBytes) {
      changed.push(rel);
    }
  }
  for (const rel of Object.keys(prev)) {
    if (!(rel in curr)) {
      removed.push(rel);
    }
  }
  return { changed, removed };
}

function mergeIncrementalAppContext(
  base: ArcContextGraphV2,
  allFiles: readonly RepoFileEntry[],
  changedEntries: readonly RepoFileEntry[],
  removedRelPaths: readonly string[]
): ArcContextGraphV2 {
  const changedSet = new Set<string>(changedEntries.map((f) => f.relPath));
  const universeForPatch: RepoFileEntry[] = [
    ...changedEntries,
    ...allFiles
      .filter((f) => !changedSet.has(f.relPath))
      .map((f) => ({
        relPath: f.relPath,
        absPath: f.absPath,
        sizeBytes: f.sizeBytes,
        readText: () => ' '
      }))
  ];
  const patch = buildAppContextGraphV2(universeForPatch);
  const invalidated = new Set<string>([
    ...changedEntries.map((f) => f.relPath),
    ...removedRelPaths
  ]);

  const nextRoutes: AppContextRouteV2[] = [
    ...base.routes.filter((r) => !invalidated.has(r.filePath)),
    ...patch.routes
  ].sort(
    (a, b) =>
      a.path.localeCompare(b.path) ||
      a.method.localeCompare(b.method) ||
      a.filePath.localeCompare(b.filePath)
  );
  const nextPaymentRoutes = [
    ...base.paymentRoutes.filter((r) => !invalidated.has(r.filePath)),
    ...patch.paymentRoutes
  ];
  const guardedPrefixes = new Set<string>();
  const publicRouteAllowRe =
    /(?:^|\/)(?:health|healthz|ready|ping|status|login|logout|signin|signup|register|callback|oauth|auth|webhook|public|teaser|mcp|og|robots|sitemap|llms)(?:\/|$)/i;
  const routePrefix = (p: string): string => {
    const segs = p.split('/').filter(Boolean);
    if (segs.length === 0) return '/';
    if (segs[0] === 'api' && segs.length >= 2) return `/${segs[0]}/${segs[1]}`;
    return `/${segs[0]}`;
  };
  for (const r of nextRoutes) {
    if ((r.authGuardValid ?? r.hasAuthGuard) && !publicRouteAllowRe.test(r.path)) {
      guardedPrefixes.add(routePrefix(r.path));
    }
  }
  const nextUnguarded = nextRoutes.filter((r) => {
    if (r.authGuardValid ?? r.hasAuthGuard) return false;
    if (publicRouteAllowRe.test(r.path)) return false;
    const prefix = routePrefix(r.path);
    return guardedPrefixes.has(prefix) && (prefix.startsWith('/api') || r.isAdminOrSensitive);
  });

  const nextImportEdges: Record<string, string[]> = { ...(base.importEdges ?? {}) };
  for (const rel of invalidated) delete nextImportEdges[rel];
  for (const [k, v] of Object.entries(patch.importEdges ?? {})) {
    if (changedSet.has(k)) nextImportEdges[k] = v;
  }

  const nextPkgImports: Record<string, string[]> = { ...(base.packageImports ?? {}) };
  for (const rel of invalidated) delete nextPkgImports[rel];
  for (const [k, v] of Object.entries(patch.packageImports ?? {})) {
    if (changedSet.has(k)) nextPkgImports[k] = v;
  }

  const nextSanitizers: Record<string, string[]> = { ...(base.exportedSanitizers ?? {}) };
  for (const rel of invalidated) delete nextSanitizers[rel];
  for (const [k, v] of Object.entries(patch.exportedSanitizers ?? {})) {
    if (changedSet.has(k)) nextSanitizers[k] = v;
  }

  const nextSymbolEdges = [
    ...base.symbolEdges.filter((e) => !invalidated.has(e.fromFile)),
    ...patch.symbolEdges
  ];

  const nextStubs = [
    ...base.securityTheaterStubs.filter((s) => !invalidated.has(s.filePath)),
    ...patch.securityTheaterStubs
  ];

  const nextEnvBindings: Record<string, string[]> = { ...base.envBindings };
  const nextDbTableRefs: Record<string, string[]> = { ...base.dbTableRefs };
  const nextExternalRefs: Record<string, string[]> = { ...base.externalOrMcpRefs };
  for (const rel of invalidated) {
    delete nextEnvBindings[rel];
    delete nextDbTableRefs[rel];
    delete nextExternalRefs[rel];
  }
  for (const [k, v] of Object.entries(patch.envBindings)) {
    if (changedSet.has(k)) nextEnvBindings[k] = v;
  }
  for (const [k, v] of Object.entries(patch.dbTableRefs)) {
    if (changedSet.has(k)) nextDbTableRefs[k] = v;
  }
  for (const [k, v] of Object.entries(patch.externalOrMcpRefs)) {
    if (changedSet.has(k)) nextExternalRefs[k] = v;
  }

  const authMap = new Map<string, Set<string>>();
  for (const g of base.authGuards) {
    const kept = g.files.filter((f) => !invalidated.has(f));
    if (kept.length > 0) authMap.set(g.name, new Set(kept));
  }
  for (const g of patch.authGuards) {
    let set = authMap.get(g.name);
    if (!set) {
      set = new Set<string>();
      authMap.set(g.name, set);
    }
    for (const f of g.files) set.add(f);
  }
  const nextAuthGuards = [...authMap.entries()]
    .map(([name, set]) => ({ name, files: [...set].sort() }))
    .sort((a, b) => a.name.localeCompare(b.name));

  const nextDbLayers = [...new Set([...base.dbLayers, ...patch.dbLayers])].sort();

  return {
    schemaVersion: '2.0.0',
    authGuards: nextAuthGuards,
    globalSecurity: {
      hasGlobalHelmet: base.globalSecurity.hasGlobalHelmet || patch.globalSecurity.hasGlobalHelmet,
      hasGlobalRateLimit:
        base.globalSecurity.hasGlobalRateLimit || patch.globalSecurity.hasGlobalRateLimit,
      hasEdgeHeadersFile:
        base.globalSecurity.hasEdgeHeadersFile || patch.globalSecurity.hasEdgeHeadersFile,
      hasEdgeCsp: base.globalSecurity.hasEdgeCsp || patch.globalSecurity.hasEdgeCsp,
      hasEdgeHsts: base.globalSecurity.hasEdgeHsts || patch.globalSecurity.hasEdgeHsts,
      hasCorsAllowlist:
        base.globalSecurity.hasCorsAllowlist || patch.globalSecurity.hasCorsAllowlist,
      configFiles: [
        ...new Set([
          ...base.globalSecurity.configFiles.filter((f) => !removedRelPaths.includes(f)),
          ...patch.globalSecurity.configFiles
        ])
      ].sort()
    },
    routes: nextRoutes,
    paymentRoutes: nextPaymentRoutes,
    dbLayers: nextDbLayers,
    unguardedSiblingRoutes: nextUnguarded,
    importEdges: nextImportEdges,
    packageImports: nextPkgImports,
    exportedSanitizers: nextSanitizers,
    aliasRules: base.aliasRules,
    symbolEdges: nextSymbolEdges,
    barrelExports: { ...base.barrelExports, ...patch.barrelExports },
    middlewareMounts: base.middlewareMounts,
    matcherBypassHints: base.matcherBypassHints,
    securityTheaterStubs: nextStubs,
    multiHopSanitizers: nextSanitizers,
    envBindings: nextEnvBindings,
    ...(base.dbSchema ? { dbSchema: base.dbSchema } : {}),
    dbTableRefs: nextDbTableRefs,
    externalOrMcpRefs: nextExternalRefs,
    pythonFastApiDetected: base.pythonFastApiDetected || patch.pythonFastApiDetected,
    ...(base.truncationFlags ? { truncationFlags: base.truncationFlags } : {})
  };
}

function readDiskCache(
  cacheFilePath: string,
  repoRoot: string,
  engineFingerprint: string,
  invariantsDigest?: string
): PersistedWarmContextV2 | null {
  try {
    if (!fs.existsSync(cacheFilePath)) return null;
    const raw = fs.readFileSync(cacheFilePath, 'utf8');
    const parsed = JSON.parse(raw) as Partial<PersistedWarmContextV2>;
    if (
      !parsed ||
      parsed.schemaVersion !== WARM_CACHE_SCHEMA_VERSION ||
      typeof parsed.repoRoot !== 'string' ||
      normalizeRepoRootKey(parsed.repoRoot) !== normalizeRepoRootKey(repoRoot) ||
      parsed.engineFingerprint !== engineFingerprint ||
      (parsed.invariantsDigest ?? '') !== (invariantsDigest ?? '') ||
      !parsed.appContext ||
      parsed.appContext.schemaVersion !== '2.0.0'
    ) {
      return null;
    }
    return parsed as PersistedWarmContextV2;
  } catch {
    return null;
  }
}

function writeDiskCache(cacheFilePath: string, data: PersistedWarmContextV2): void {
  try {
    const dir = path.dirname(cacheFilePath);
    fs.mkdirSync(dir, { recursive: true });
    const tmp = `${cacheFilePath}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(data), 'utf8');
    fs.renameSync(tmp, cacheFilePath);
  } catch {
    // Ephemeral disk cache failures must never break guard execution or dirty target repos.
  }
}

/**
 * Dual-layer warm context cache v2 for WeldMCP Pre-Ship Guard:
 * - Bumps schemaVersion to 'prodweld-guard-cache/v2'
 * - Validates engineFingerprint (calibrationCache) + invariantsDigest + POSIX root key
 * - Layer 1: In-memory Map for persistent WeldMCP stdio sessions (<300ms)
 * - Layer 2: Ephemeral disk cache in os.tmpdir()/prodweld-guard-cache/<repoHash>.json
 */
export function loadOrRefreshWarmContext(
  repoRoot: string,
  opts: WarmContextOptions = {}
): WarmContextResult {
  const start = Date.now();
  const absRoot = path.resolve(repoRoot);
  const key = normalizeRepoRootKey(absRoot);
  const cacheFilePath = getGuardCacheFilePath(absRoot, opts.cacheDir);
  const ignoreDirs = opts.ignoreDirs ?? DEFAULT_IGNORE_DIRS;
  const ignoreFiles = opts.ignoreFiles ?? [];
  const engineFingerprint = opts.engineFingerprint ?? getDefaultEngineFingerprint();
  const invariantsDigest = computeInvariantsDigest(absRoot);

  const files = collectRepoFiles(absRoot, ignoreDirs, ignoreFiles);
  const currStats = statRepoFiles(files);
  const filesByRel = new Map<string, RepoFileEntry>(files.map((f) => [f.relPath, f]));

  let source: 'memory' | 'disk' | 'cold' = 'cold';
  let prevStats: Record<string, FileStatFingerprint> | undefined;
  let prevContext: ArcContextGraphV2 | undefined;
  let prevReverse: Map<string, string[]> | undefined;

  if (!opts.forceRefresh) {
    const mem = MEMORY_CACHE.get(key);
    if (
      mem &&
      mem.engineFingerprint === engineFingerprint &&
      (mem.invariantsDigest ?? '') === (invariantsDigest ?? '')
    ) {
      source = 'memory';
      prevStats = mem.fileStats;
      prevContext = mem.appContext;
      prevReverse = mem.reverseImports;
    } else {
      const disk = readDiskCache(cacheFilePath, absRoot, engineFingerprint, invariantsDigest);
      if (disk) {
        source = 'disk';
        prevStats = disk.fileStats;
        prevContext = disk.appContext;
      }
    }
  }

  let appContext: ArcContextGraphV2;
  let reverseImports: Map<string, string[]>;
  let changedFilesDetected: string[] = [];

  if (prevStats && prevContext) {
    const { changed, removed } = diffFileStats(prevStats, currStats);
    changedFilesDetected = changed;
    const touchesConfigOrGraph =
      changed.some((rel) => prevContext.globalSecurity.configFiles.includes(rel) || CONFIG_OR_GRAPH_TRIGGER_RE.test(rel)) ||
      removed.some((rel) => prevContext.globalSecurity.configFiles.includes(rel) || CONFIG_OR_GRAPH_TRIGGER_RE.test(rel));

    if (changed.length === 0 && removed.length === 0) {
      appContext = prevContext;
      reverseImports = prevReverse ?? buildReverseImportsMap(appContext);
    } else if (
      changed.length + removed.length <= MAX_INCREMENTAL_MERGE_FILES &&
      !touchesConfigOrGraph
    ) {
      const changedEntries = changed
        .map((rel) => filesByRel.get(rel))
        .filter((e): e is RepoFileEntry => Boolean(e));
      appContext = mergeIncrementalAppContext(prevContext, files, changedEntries, removed);
      reverseImports = buildReverseImportsMap(appContext);
    } else {
      source = 'cold';
      const dbSchema = extractDbSchemaGraph(files);
      appContext = buildAppContextGraphV2(files, { dbSchema });
      reverseImports = buildReverseImportsMap(appContext);
    }
  } else {
    source = 'cold';
    const dbSchema = extractDbSchemaGraph(files);
    appContext = buildAppContextGraphV2(files, { dbSchema });
    reverseImports = buildReverseImportsMap(appContext);
  }

  const now = Date.now();
  MEMORY_CACHE.set(key, {
    engineFingerprint,
    invariantsDigest,
    updatedAt: now,
    fileStats: currStats,
    appContext,
    reverseImports
  });

  if (source === 'cold' || changedFilesDetected.length > 0 || !fs.existsSync(cacheFilePath)) {
    writeDiskCache(cacheFilePath, {
      schemaVersion: WARM_CACHE_SCHEMA_VERSION,
      repoRoot: absRoot,
      engineFingerprint,
      ...(invariantsDigest ? { invariantsDigest } : {}),
      updatedAt: now,
      fileStats: currStats,
      appContext
    });
  }

  return {
    cacheHit: source,
    cacheFilePath,
    files,
    appContext,
    reverseImports,
    changedFilesDetected,
    engineFingerprint,
    ...(invariantsDigest ? { invariantsDigest } : {}),
    durationMs: Date.now() - start
  };
}

export function clearWarmContextCache(repoRoot?: string, cacheDir?: string): void {
  if (repoRoot) {
    const absRoot = path.resolve(repoRoot);
    MEMORY_CACHE.delete(normalizeRepoRootKey(absRoot));
    const cacheFile = getGuardCacheFilePath(absRoot, cacheDir);
    try {
      if (fs.existsSync(cacheFile)) fs.unlinkSync(cacheFile);
    } catch {
      // ignore cleanup failures
    }
    return;
  }
  MEMORY_CACHE.clear();
  const dir = cacheDir ?? getDefaultGuardCacheDir();
  try {
    if (fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  } catch {
    // ignore cleanup failures
  }
}

export function expandFilesWithOneHopImporters(
  repoRoot: string,
  rawPaths: readonly string[],
  reverseImports: ReadonlyMap<string, string[]>,
  maxExtraImporters = 20
): { targetFiles: string[]; oneHopImporters: string[]; scopedFiles: string[] } {
  const absRoot = path.resolve(repoRoot);
  const targetFiles: string[] = [];
  for (const raw of rawPaths) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const abs = path.isAbsolute(trimmed) ? trimmed : path.resolve(absRoot, trimmed);
    const rel = path.relative(absRoot, abs);
    const norm =
      rel && !rel.startsWith('..') && !path.isAbsolute(rel)
        ? toPosix(rel).replace(/^\.\//, '')
        : toPosix(trimmed).replace(/^\.\//, '').replace(/^\/+/, '');
    if (norm && !targetFiles.includes(norm)) {
      targetFiles.push(norm);
    }
  }

  const targetSet = new Set(targetFiles);
  const oneHopImporters: string[] = [];
  for (const target of targetFiles) {
    const importers = reverseImports.get(target) ?? [];
    for (const imp of importers) {
      if (!targetSet.has(imp) && !oneHopImporters.includes(imp)) {
        oneHopImporters.push(imp);
        if (oneHopImporters.length >= maxExtraImporters) break;
      }
    }
    if (oneHopImporters.length >= maxExtraImporters) break;
  }

  return {
    targetFiles,
    oneHopImporters,
    scopedFiles: [...targetFiles, ...oneHopImporters]
  };
}
