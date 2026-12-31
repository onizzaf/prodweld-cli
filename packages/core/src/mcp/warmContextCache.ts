import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { isAstCacheActive, runWithAstCache } from '../analysis/astHelper.js';
import { extractDbSchemaGraph } from '../analysis/schemaExtractor.js';
import {
  expandTaintSummariesForChangedFiles,
  extractTaintSummaries
} from '../analysis/taintSummaryExtractor.js';
import { computeEngineFingerprint } from '../calibration/calibrationCache.js';
import {
  buildAppContextGraphV2
} from '../runner/appContextGraph.js';
import { isNonProductionPath, normalizeRepoRootKey } from '../runner/posixPathUtils.js';
import { collectRepoFiles, DEFAULT_IGNORE_DIRS } from '../runner/runAudit.js';
import type {
  AgenticCapabilityGraph,
  AppContextGraph,
  AppContextRouteV2,
  ArcContextGraphV2,
  FileTaintSummary,
  RepoFileEntry,
  RscBoundaryGraph
} from '../types.js';

export interface FileStatFingerprint {
  mtimeMs: number;
  sizeBytes: number;
}

interface PersistedWarmContextV2 {
  schemaVersion: 'prodweld-guard-cache/v2';
  repoRoot: string;
  ignoreKey: string;
  engineFingerprint: string;
  invariantsDigest?: string;
  updatedAt: number;
  fileStats: Record<string, FileStatFingerprint>;
  appContext: ArcContextGraphV2;
}

interface MemoryWarmEntry {
  ignoreKey: string;
  engineFingerprint: string;
  invariantsDigest?: string;
  updatedAt: number;
  files: RepoFileEntry[];
  productionFiles: RepoFileEntry[];
  fileStats: Record<string, FileStatFingerprint>;
  appContext: ArcContextGraphV2;
  reverseImports: Map<string, string[]>;
}

export interface WarmContextOptions {
  ignoreDirs?: readonly string[];
  ignoreFiles?: readonly string[];
  /** Explicit changed file hints (relative or absolute) for fast sub-10ms incremental refresh. */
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
  productionFiles: RepoFileEntry[];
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
  /(?:^|\/)(?:tsconfig(?:\.[^/]+)?\.json|jsconfig(?:\.[^/]+)?\.json|package\.json|svelte\.config\.[a-z]+|vite\.config\.[a-z]+|middleware\.[jt]sx?|proxy\.[jt]sx?|_middleware\.[jt]sx?|hooks\.server\.[jt]s|prodweld\.invariants\.json|schema\.prisma|schema\.[jt]sx?)$|\.(?:sql|prisma)$/i;
const DRIZZLE_SCHEMA_CONTENT_RE = /\b(?:pgTable|sqliteTable|mysqlTable|pgSchema)\s*\(/;
const INLINE_USE_SERVER_RE = /(['"])use server\1/;

function touchesStructuralGraph(
  prevContext: ArcContextGraphV2,
  rel: string,
  entry?: RepoFileEntry
): boolean {
  if (
    prevContext.globalSecurity.configFiles.includes(rel) ||
    CONFIG_OR_GRAPH_TRIGGER_RE.test(rel)
  ) {
    return true;
  }
  const tables = prevContext.dbSchema?.tables;
  if (tables) {
    for (const tbl of Object.values(tables)) {
      if (tbl.filePath === rel) return true;
    }
  }
  if (entry && /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i.test(rel)) {
    const text = entry.readText();
    if (DRIZZLE_SCHEMA_CONTENT_RE.test(text)) return true;
    if (
      (prevContext.rscBoundaries?.inlineServerActionCount ?? 0) > 0 &&
      INLINE_USE_SERVER_RE.test(text)
    ) {
      return true;
    }
  }
  return false;
}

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

const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.pdf', '.zip', '.tar', '.gz',
  '.woff', '.woff2', '.ttf', '.eot', '.mp4', '.mp3', '.wav', '.wasm', '.exe', '.dll', '.node'
]);

let cachedDefaultIgnoreKey: string | undefined;

function getDefaultIgnoreKey(): string {
  if (!cachedDefaultIgnoreKey) {
    cachedDefaultIgnoreKey = computeIgnoreCacheKey(DEFAULT_IGNORE_DIRS, []);
  }
  return cachedDefaultIgnoreKey;
}

function canonicalizeIgnoreList(items: readonly string[]): string[] {
  const cleaned = new Set<string>();
  for (const raw of items) {
    const norm = toPosix(raw).trim().replace(/^\.\//, '').replace(/^\/+|\/+$/g, '');
    if (norm) cleaned.add(norm);
  }
  return [...cleaned].sort();
}

export function computeIgnoreCacheKey(
  ignoreDirs: readonly string[] = DEFAULT_IGNORE_DIRS,
  ignoreFiles: readonly string[] = []
): string {
  const canonicalDirs = canonicalizeIgnoreList(ignoreDirs);
  const canonicalFiles = canonicalizeIgnoreList(ignoreFiles);
  return crypto
    .createHash('sha256')
    .update(JSON.stringify({ dirs: canonicalDirs, files: canonicalFiles }))
    .digest('hex')
    .slice(0, 12);
}

function isIgnoredByConfig(
  relPath: string,
  ignoreDirs: readonly string[],
  ignoreFiles: readonly string[]
): boolean {
  const norm = toPosix(relPath).replace(/^\.\//, '').replace(/^\/+|\/+$/g, '');
  if (!norm) return true;
  for (const f of ignoreFiles) {
    if (toPosix(f).replace(/^\.\//, '').replace(/^\/+|\/+$/g, '') === norm) return true;
  }
  const segments = norm.split('/');
  const dirSegments = segments.slice(0, -1);
  for (const ig of ignoreDirs) {
    const cleanIg = toPosix(ig).replace(/^\/+|\/+$/g, '');
    if (!cleanIg) continue;
    if (cleanIg.includes('/')) {
      if (norm === cleanIg || norm.startsWith(`${cleanIg}/`)) return true;
    } else if (dirSegments.includes(cleanIg)) {
      return true;
    }
  }
  return false;
}

function createRepoFileEntry(relPath: string, absPath: string, sizeBytes: number): RepoFileEntry {
  let cachedText: string | undefined;
  return {
    relPath,
    absPath,
    sizeBytes,
    readText: () => {
      if (cachedText !== undefined) return cachedText;
      const ext = path.extname(relPath).toLowerCase();
      if (BINARY_EXTENSIONS.has(ext) || sizeBytes > 2_000_000) {
        cachedText = '';
        return cachedText;
      }
      cachedText = fs.readFileSync(absPath, 'utf8');
      return cachedText;
    }
  };
}

function withAstCacheSync<T>(fn: () => T): T {
  return isAstCacheActive() ? fn() : runWithAstCache(fn);
}

export function getDefaultGuardCacheDir(): string {
  return path.join(os.tmpdir(), 'prodweld-guard-cache');
}

export function getGuardCacheFilePath(
  repoRoot: string,
  cacheDir?: string,
  ignoreDirs?: readonly string[],
  ignoreFiles?: readonly string[]
): string {
  const normalized = normalizeRepoRootKey(path.resolve(repoRoot));
  const rootHash = crypto.createHash('sha256').update(normalized).digest('hex').slice(0, 16);
  const ignoreKey =
    ignoreDirs !== undefined || ignoreFiles !== undefined
      ? computeIgnoreCacheKey(ignoreDirs ?? DEFAULT_IGNORE_DIRS, ignoreFiles ?? [])
      : getDefaultIgnoreKey();
  const fileName =
    ignoreKey === getDefaultIgnoreKey() ? `${rootHash}.json` : `${rootHash}-${ignoreKey}.json`;
  return path.join(cacheDir ?? getDefaultGuardCacheDir(), fileName);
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
    if (typeof f.mtimeMs === 'number' && Number.isFinite(f.mtimeMs)) {
      stats[f.relPath] = {
        mtimeMs: f.mtimeMs,
        sizeBytes: f.sizeBytes
      };
      continue;
    }
    try {
      const st = fs.statSync(f.absPath);
      stats[f.relPath] = {
        mtimeMs: st.mtimeMs,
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

  const nextAgenticSurface: AgenticCapabilityGraph | undefined =
    base.agenticSurface || patch.agenticSurface
      ? {
          untrustedInputs: [
            ...(base.agenticSurface?.untrustedInputs ?? []).filter((x) => !invalidated.has(x.filePath)),
            ...(patch.agenticSurface?.untrustedInputs ?? [])
          ],
          llmCalls: [
            ...(base.agenticSurface?.llmCalls ?? []).filter((x) => !invalidated.has(x.filePath)),
            ...(patch.agenticSurface?.llmCalls ?? [])
          ],
          mcpTools: [
            ...(base.agenticSurface?.mcpTools ?? []).filter((x) => !invalidated.has(x.filePath)),
            ...(patch.agenticSurface?.mcpTools ?? [])
          ]
        }
      : undefined;

  const nextRscBoundaries: RscBoundaryGraph | undefined =
    base.rscBoundaries || patch.rscBoundaries
      ? {
          useClientFiles: [
            ...new Set([
              ...(base.rscBoundaries?.useClientFiles ?? []).filter((f) => !invalidated.has(f)),
              ...(patch.rscBoundaries?.useClientFiles ?? [])
            ])
          ].sort(),
          useServerFiles: [
            ...new Set([
              ...(base.rscBoundaries?.useServerFiles ?? []).filter((f) => !invalidated.has(f)),
              ...(patch.rscBoundaries?.useServerFiles ?? [])
            ])
          ].sort(),
          serverToClientPropEdges: [
            ...(base.rscBoundaries?.serverToClientPropEdges ?? []).filter(
              (e) => !invalidated.has(e.serverFile)
            ),
            ...(patch.rscBoundaries?.serverToClientPropEdges ?? [])
          ],
          inlineServerActionCount:
            (base.rscBoundaries?.inlineServerActionCount ?? 0) +
            (patch.rscBoundaries?.inlineServerActionCount ?? 0)
        }
      : undefined;

  const nextBarrelExports: ArcContextGraphV2['barrelExports'] = { ...base.barrelExports };
  for (const rel of invalidated) delete nextBarrelExports[rel];
  for (const [k, v] of Object.entries(patch.barrelExports)) {
    if (changedSet.has(k)) nextBarrelExports[k] = v;
  }

  const mergedBase: ArcContextGraphV2 = {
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
    barrelExports: nextBarrelExports,
    middlewareMounts: base.middlewareMounts,
    matcherBypassHints: base.matcherBypassHints,
    securityTheaterStubs: nextStubs,
    multiHopSanitizers: nextSanitizers,
    envBindings: nextEnvBindings,
    ...(base.dbSchema ? { dbSchema: base.dbSchema } : {}),
    dbTableRefs: nextDbTableRefs,
    ...(nextRscBoundaries ? { rscBoundaries: nextRscBoundaries } : {}),
    ...(nextAgenticSurface ? { agenticSurface: nextAgenticSurface } : {}),
    externalOrMcpRefs: nextExternalRefs,
    pythonFastApiDetected: base.pythonFastApiDetected || patch.pythonFastApiDetected,
    ...(base.truncationFlags ? { truncationFlags: base.truncationFlags } : {})
  };

  // Incrementally maintain taintSummaries for changed/removed files AND lazily expand up to 3 hops
  // along any newly introduced outgoing call edges so previously unparsed helpers stay in parity.
  const nextTaintSummaries: Record<string, FileTaintSummary> = {
    ...(base.taintSummaries ?? {})
  };
  for (const rel of invalidated) {
    delete nextTaintSummaries[rel];
  }
  expandTaintSummariesForChangedFiles(
    allFiles,
    mergedBase,
    nextTaintSummaries,
    changedEntries.map((e) => e.relPath)
  );
  if (Object.keys(nextTaintSummaries).length > 0) {
    mergedBase.taintSummaries = nextTaintSummaries;
  }

  return mergedBase;
}

function readDiskCache(
  cacheFilePath: string,
  repoRoot: string,
  ignoreKey: string,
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
      parsed.ignoreKey !== ignoreKey ||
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

function buildColdAppContext(files: readonly RepoFileEntry[]): ArcContextGraphV2 {
  return withAstCacheSync(() => {
    const dbSchema = extractDbSchemaGraph(files);
    const appContext = buildAppContextGraphV2(files, { dbSchema });
    const taintSummaries = extractTaintSummaries(files, appContext);
    if (Object.keys(taintSummaries).length > 0) {
      appContext.taintSummaries = taintSummaries;
    }
    return appContext;
  });
}

function normalizeHintRelPath(absRoot: string, rawHint: string): string | null {
  const trimmed = rawHint.trim();
  if (!trimmed) return null;
  const abs = path.isAbsolute(trimmed) ? path.resolve(trimmed) : path.resolve(absRoot, trimmed);
  const rel = path.relative(absRoot, abs);
  if (!rel || rel === '.' || rel.startsWith('..') || path.isAbsolute(rel)) return null;
  return toPosix(rel).replace(/^\.\//, '');
}

/**
 * Dual-layer warm context cache v2 for WeldMCP Pre-Ship Guard, CLI, and runAudit:
 * - Isolates memory + disk cache keys by canonical (repoRoot, ignoreDirs, ignoreFiles)
 * - Validates engineFingerprint (calibrationCache) + invariantsDigest + POSIX root key
 * - Preserves dbSchema, agenticSurface, rscBoundaries, taintSummaries, and productionFiles
 * - Fast hintFiles path avoids full-repo directory walks/stats for sub-10ms warm refreshes
 * - Runs cold & incremental AST builds inside runWithAstCache
 */
export function loadOrRefreshWarmContext(
  repoRoot: string,
  opts: WarmContextOptions = {}
): WarmContextResult {
  const start = Date.now();
  const absRoot = path.resolve(repoRoot);
  const ignoreDirs = opts.ignoreDirs ?? DEFAULT_IGNORE_DIRS;
  const ignoreFiles = opts.ignoreFiles ?? [];
  const ignoreKey = computeIgnoreCacheKey(ignoreDirs, ignoreFiles);
  const rootKey = normalizeRepoRootKey(absRoot);
  const memKey = `${rootKey}::${ignoreKey}`;
  const cacheFilePath = getGuardCacheFilePath(absRoot, opts.cacheDir, ignoreDirs, ignoreFiles);
  const engineFingerprint = opts.engineFingerprint ?? getDefaultEngineFingerprint();
  const invariantsDigest = computeInvariantsDigest(absRoot);

  // Ultra-fast <10ms hintFiles memory path: stat ONLY the hinted files without walking the whole repo!
  if (!opts.forceRefresh && opts.hintFiles && opts.hintFiles.length > 0) {
    const mem = MEMORY_CACHE.get(memKey);
    if (
      mem &&
      mem.ignoreKey === ignoreKey &&
      mem.engineFingerprint === engineFingerprint &&
      (mem.invariantsDigest ?? '') === (invariantsDigest ?? '')
    ) {
      const hintRels: string[] = [];
      for (const raw of opts.hintFiles) {
        const rel = normalizeHintRelPath(absRoot, raw);
        if (!rel || isIgnoredByConfig(rel, ignoreDirs, ignoreFiles)) continue;
        if (!hintRels.includes(rel)) hintRels.push(rel);
      }

      if (hintRels.length === 0) {
        return {
          cacheHit: 'memory',
          cacheFilePath,
          files: mem.files,
          productionFiles: mem.productionFiles,
          appContext: mem.appContext,
          reverseImports: mem.reverseImports,
          changedFilesDetected: [],
          engineFingerprint,
          ...(invariantsDigest ? { invariantsDigest } : {}),
          durationMs: Date.now() - start
        };
      }

      if (hintRels.length <= MAX_INCREMENTAL_MERGE_FILES) {
        const changedEntries: RepoFileEntry[] = [];
        const changedRels: string[] = [];
        const removedRels: string[] = [];
        let nextStats: Record<string, FileStatFingerprint> | null = null;
        let touchesConfigOrGraph = false;

        for (const rel of hintRels) {
          const absPath = path.join(absRoot, rel);
          const prevSt = mem.fileStats[rel];
          let st: fs.Stats | null = null;
          try {
            st = fs.statSync(absPath);
            if (!st.isFile()) st = null;
          } catch {
            st = null;
          }

          if (!st) {
            if (prevSt) {
              removedRels.push(rel);
              if (!nextStats) nextStats = { ...mem.fileStats };
              delete nextStats[rel];
              if (touchesStructuralGraph(mem.appContext, rel)) {
                touchesConfigOrGraph = true;
              }
            }
          } else {
            const mtimeMs = st.mtimeMs;
            const sizeBytes = st.size;
            if (!prevSt || prevSt.mtimeMs !== mtimeMs || prevSt.sizeBytes !== sizeBytes) {
              changedRels.push(rel);
              const entry = createRepoFileEntry(rel, absPath, sizeBytes);
              changedEntries.push(entry);
              if (!nextStats) nextStats = { ...mem.fileStats };
              nextStats[rel] = { mtimeMs, sizeBytes };
              if (touchesStructuralGraph(mem.appContext, rel, entry)) {
                touchesConfigOrGraph = true;
              }
            }
          }
        }

        if (!touchesConfigOrGraph) {
          if (changedRels.length === 0 && removedRels.length === 0) {
            return {
              cacheHit: 'memory',
              cacheFilePath,
              files: mem.files,
              productionFiles: mem.productionFiles,
              appContext: mem.appContext,
              reverseImports: mem.reverseImports,
              changedFilesDetected: [],
              engineFingerprint,
              ...(invariantsDigest ? { invariantsDigest } : {}),
              durationMs: Date.now() - start
            };
          }

          const removedSet = new Set(removedRels);
          const changedMap = new Map(changedEntries.map((e) => [e.relPath, e]));
          const nextFiles: RepoFileEntry[] = [];
          const seenRel = new Set<string>();
          for (const existing of mem.files) {
            if (removedSet.has(existing.relPath)) continue;
            const replacement = changedMap.get(existing.relPath);
            nextFiles.push(replacement ?? existing);
            seenRel.add(existing.relPath);
          }
          for (const added of changedEntries) {
            if (!seenRel.has(added.relPath)) {
              nextFiles.push(added);
            }
          }
          nextFiles.sort((a, b) => a.relPath.localeCompare(b.relPath));
          const nextProductionFiles = nextFiles.filter((f) => !isNonProductionPath(f.relPath, absRoot));

          const nextAppContext = withAstCacheSync(() =>
            mergeIncrementalAppContext(mem.appContext, nextFiles, changedEntries, removedRels)
          );
          const nextReverseImports = buildReverseImportsMap(nextAppContext);
          const now = Date.now();
          const finalStats = nextStats ?? mem.fileStats;

          MEMORY_CACHE.set(memKey, {
            ignoreKey,
            engineFingerprint,
            invariantsDigest,
            updatedAt: now,
            files: nextFiles,
            productionFiles: nextProductionFiles,
            fileStats: finalStats,
            appContext: nextAppContext,
            reverseImports: nextReverseImports
          });

          writeDiskCache(cacheFilePath, {
            schemaVersion: WARM_CACHE_SCHEMA_VERSION,
            repoRoot: absRoot,
            ignoreKey,
            engineFingerprint,
            ...(invariantsDigest ? { invariantsDigest } : {}),
            updatedAt: now,
            fileStats: finalStats,
            appContext: nextAppContext
          });

          return {
            cacheHit: 'memory',
            cacheFilePath,
            files: nextFiles,
            productionFiles: nextProductionFiles,
            appContext: nextAppContext,
            reverseImports: nextReverseImports,
            changedFilesDetected: changedRels,
            engineFingerprint,
            ...(invariantsDigest ? { invariantsDigest } : {}),
            durationMs: Date.now() - start
          };
        }
      }
    }
  }

  const files = collectRepoFiles(absRoot, ignoreDirs, ignoreFiles);
  const productionFiles = files.filter((f) => !isNonProductionPath(f.relPath, absRoot));
  const currStats = statRepoFiles(files);
  const filesByRel = new Map<string, RepoFileEntry>(files.map((f) => [f.relPath, f]));

  let source: 'memory' | 'disk' | 'cold' = 'cold';
  let prevStats: Record<string, FileStatFingerprint> | undefined;
  let prevContext: ArcContextGraphV2 | undefined;
  let prevReverse: Map<string, string[]> | undefined;

  if (!opts.forceRefresh) {
    const mem = MEMORY_CACHE.get(memKey);
    if (
      mem &&
      mem.ignoreKey === ignoreKey &&
      mem.engineFingerprint === engineFingerprint &&
      (mem.invariantsDigest ?? '') === (invariantsDigest ?? '')
    ) {
      source = 'memory';
      prevStats = mem.fileStats;
      prevContext = mem.appContext;
      prevReverse = mem.reverseImports;
    } else {
      const disk = readDiskCache(cacheFilePath, absRoot, ignoreKey, engineFingerprint, invariantsDigest);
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
      changed.some((rel) => touchesStructuralGraph(prevContext, rel, filesByRel.get(rel))) ||
      removed.some((rel) => touchesStructuralGraph(prevContext, rel));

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
      appContext = withAstCacheSync(() =>
        mergeIncrementalAppContext(prevContext, files, changedEntries, removed)
      );
      reverseImports = buildReverseImportsMap(appContext);
    } else {
      source = 'cold';
      appContext = buildColdAppContext(files);
      reverseImports = buildReverseImportsMap(appContext);
    }
  } else {
    source = 'cold';
    appContext = buildColdAppContext(files);
    reverseImports = buildReverseImportsMap(appContext);
  }

  const now = Date.now();
  MEMORY_CACHE.set(memKey, {
    ignoreKey,
    engineFingerprint,
    invariantsDigest,
    updatedAt: now,
    files,
    productionFiles,
    fileStats: currStats,
    appContext,
    reverseImports
  });

  if (source === 'cold' || changedFilesDetected.length > 0 || !fs.existsSync(cacheFilePath)) {
    writeDiskCache(cacheFilePath, {
      schemaVersion: WARM_CACHE_SCHEMA_VERSION,
      repoRoot: absRoot,
      ignoreKey,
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
    productionFiles,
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
    const rootKey = normalizeRepoRootKey(absRoot);
    const prefix = `${rootKey}::`;
    for (const k of [...MEMORY_CACHE.keys()]) {
      if (k === rootKey || k.startsWith(prefix)) {
        MEMORY_CACHE.delete(k);
      }
    }
    const rootHash = crypto.createHash('sha256').update(rootKey).digest('hex').slice(0, 16);
    const dir = cacheDir ?? getDefaultGuardCacheDir();
    try {
      if (fs.existsSync(dir)) {
        for (const entry of fs.readdirSync(dir)) {
          if (entry === `${rootHash}.json` || (entry.startsWith(`${rootHash}-`) && entry.endsWith('.json'))) {
            fs.unlinkSync(path.join(dir, entry));
          }
        }
      }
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
