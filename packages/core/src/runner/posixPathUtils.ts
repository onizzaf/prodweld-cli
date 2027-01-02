/**
 * Pure, zero-Node-dependency POSIX path & route-key normalization utilities.
 * Safe for Node CLI, browser bundles, and Cloudflare Workers (P7 allowlist).
 */

export const FORGE_V4_LIMITS = {
  MAX_ALIAS_RULES: 128,
  MAX_ALIAS_EXPANSIONS_PER_IMPORT: 16,
  MAX_TSCONFIG_EXTENDS: 5,
  MAX_BARREL_HOPS: 8,
  MAX_BARREL_VISITS_TOTAL: 2048,
  MAX_SYMBOL_HOPS: 5,
  MAX_GRAPH_NODES: 3000,
  MAX_GRAPH_EDGES: 16000,
  MAX_SYMBOL_EDGES: 16000,
  MAX_HUB_FAN_IN: 64,
  MAX_FANOUT_PER_NODE: 24,
  MAX_VULN_NODES: 512,
  MAX_VULN_EDGES: 2048,
  MAX_QUEUE_POPS: 16000,
  MAX_DFS_STATES: 8000,
  MAX_PATH_DEPTH: 5,
  MIN_EMERGENT_DEPTH: 3,
  MAX_RAW_PATHS: 256,
  MAX_EMERGENT_CHAINS: 24,
  MAX_TAINT_FANOUT_PER_FN: 16,
  MAX_TAINT_CALL_EDGES: 4000,
  MAX_DINIC_BFS_LEVELS: 32,
  MAX_DINIC_ITERATIONS: 200,
  MAX_INVARIANT_RULES: 64,
  MAX_INVARIANT_EVALS: 16000,
  MAX_SIM_TARGETS: 5,
  MAX_SIM_OPS_PER_TARGET: 4000
} as const;

const CODE_EXT_STRIP_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;

/**
 * Normalizes a Windows or POSIX path string into a clean forward-slash POSIX form:
 * - `\\?\UNC\server\share\...` -> `//server/share/...`
 * - `\\?\C:\...` -> `c:/...`
 * - `\\server\share\...` -> `//server/share/...`
 * - `C:\Foo\Bar` -> `c:/Foo/Bar` (Windows drive letter lowercased)
 * - Resolves `.` and `..` segments, strips leading `./` for relative paths, strips trailing `/`.
 */
function isCleanRelativePosix(s: string): boolean {
  const len = s.length;
  if (len === 0) return false;
  if (s.charCodeAt(0) <= 32 || s.charCodeAt(len - 1) <= 32) return false;
  if (s.charCodeAt(0) === 47 || s.charCodeAt(len - 1) === 47) return false; // leading/trailing '/'
  if (s.charCodeAt(0) === 46 && (len === 1 || s.charCodeAt(1) === 47 || s.charCodeAt(1) === 46)) return false;
  if (s.includes('\\') || s.includes('//') || s.includes('/./') || s.includes('/..') || s.includes(':')) {
    return false;
  }
  return true;
}

export function normalizePosixPath(raw: string): string {
  if (isCleanRelativePosix(raw)) return raw;
  const trimmed = raw.trim();
  if (!trimmed) return '';

  let s = trimmed.replace(/\\/g, '/');
  let prefix = '';

  // Handle extended-length Windows UNC paths: //?/UNC/server/share/...
  const uncExtMatch = /^\/\/\?\/UNC\/([^/]+)\/([^/]+)(?:\/(.*))?$/i.exec(s);
  if (uncExtMatch) {
    prefix = `//${uncExtMatch[1]}/${uncExtMatch[2]}`;
    s = uncExtMatch[3] ? `/${uncExtMatch[3]}` : '/';
  } else if (/^\/\/\?\/[A-Za-z]:(?:\/|$)/.test(s)) {
    // Extended-length local Windows drive: //?/C:/...
    s = s.slice(4);
  } else if (/^\/\/[^/?][^/]*\/[^/]+/.test(s)) {
    // Standard UNC path: //server/share/...
    const m = /^\/\/([^/]+)\/([^/]+)(?:\/(.*))?$/.exec(s);
    if (m) {
      prefix = `//${m[1]}/${m[2]}`;
      s = m[3] ? `/${m[3]}` : '/';
    }
  }

  // Lowercase Windows drive letter if present (e.g. C:/foo -> c:/foo)
  if (!prefix) {
    const driveMatch = /^([A-Za-z]):(\/.*)?$/.exec(s);
    if (driveMatch) {
      prefix = `${driveMatch[1]!.toLowerCase()}:`;
      s = driveMatch[2] ?? '/';
    }
  }

  const isRooted = Boolean(prefix) || s.startsWith('/');
  const rawParts = s.split('/');
  const stack: string[] = [];

  for (const part of rawParts) {
    if (!part || part === '.') continue;
    if (part === '..') {
      if (stack.length > 0 && stack[stack.length - 1] !== '..') {
        stack.pop();
      } else if (!isRooted) {
        stack.push('..');
      }
    } else {
      stack.push(part);
    }
  }

  if (prefix) {
    return stack.length > 0 ? `${prefix}/${stack.join('/')}` : `${prefix}/`;
  }
  if (s.startsWith('/')) {
    return `/${stack.join('/')}`;
  }
  return stack.join('/');
}

/**
 * Canonicalizes a repository root path for cache keys (e.g. warmContextCache v2).
 * Normalizes Windows extended/UNC prefixes and lowercases case-insensitive Windows roots.
 */
export function normalizeRepoRootKey(repoRoot: string): string {
  const norm = normalizePosixPath(repoRoot);
  if (!norm) return '';
  const stripped = norm.length > 1 && norm.endsWith('/') && !/^[a-z]:\/$/.test(norm)
    ? norm.slice(0, -1)
    : norm;
  if (/^[a-z]:\//.test(stripped) || stripped.startsWith('//')) {
    return stripped.toLowerCase();
  }
  return stripped;
}

/**
 * Produces the canonical line-insensitive route key:
 * `"${normalizedPosixFilePath}::${METHOD.toUpperCase()}::${routePath}"`
 */
export function canonicalizeRouteKey(
  filePath: string,
  method: string,
  routePath: string
): string {
  const normFile = normalizePosixPath(filePath);
  const normMethod = (method.trim() || 'ALL').toUpperCase();
  const trimmedRoute = routePath.trim() || '/';
  return `${normFile}::${normMethod}::${trimmedRoute}`;
}

export function normalizeFileKey(raw?: string): string | null {
  if (!raw) return null;
  if (isCleanRelativePosix(raw) && !raw.includes(':')) {
    return raw.toLowerCase();
  }
  const withoutLine = raw.trim().replace(/:\d+$/, '');
  const norm = normalizePosixPath(withoutLine).toLowerCase();
  return norm || null;
}

export function fileStemKey(normPath: string): string {
  const len = normPath.length;
  let end = len;
  if (normPath.endsWith('.ts') || normPath.endsWith('.js')) {
    end = len - 3;
  } else if (normPath.endsWith('.tsx') || normPath.endsWith('.jsx') || normPath.endsWith('.mjs') || normPath.endsWith('.cjs')) {
    end = len - 4;
  } else {
    const stripped = normPath.replace(CODE_EXT_STRIP_RE, '');
    return stripped.endsWith('/index') || stripped.endsWith('/INDEX')
      ? stripped.slice(0, -6)
      : stripped;
  }
  const base = end === len ? normPath : normPath.slice(0, end);
  return base.endsWith('/index') || base.endsWith('/INDEX') ? base.slice(0, -6) : base;
}

export function isAbsoluteNormalizedPath(normPath: string): boolean {
  return normPath.startsWith('/') || /^[a-z]:\//i.test(normPath);
}

/**
 * Compares two normalized or raw file paths.
 * Suffix matching is permitted ONLY when at least one path is absolute (`^[a-z]:/` or leading `/`),
 * preventing false basename collisions across relative monorepo paths.
 */
export function fileKeysMatch(a: string | null | undefined, b: string | null | undefined): boolean {
  const na = a ? normalizeFileKey(a) : null;
  const nb = b ? normalizeFileKey(b) : null;
  if (!na || !nb) return false;
  if (na === nb) return true;
  const sa = fileStemKey(na);
  const sb = fileStemKey(nb);
  if (sa === sb) return true;
  if (isAbsoluteNormalizedPath(na) || isAbsoluteNormalizedPath(nb)) {
    return (
      na.endsWith(`/${nb}`) ||
      nb.endsWith(`/${na}`) ||
      sa.endsWith(`/${sb}`) ||
      sb.endsWith(`/${sa}`)
    );
  }
  return false;
}

/**
 * Resolves a relative specifier from `baseFile` in pure POSIX space.
 */
export function resolvePosixRelative(baseFile: string, specifier: string): string {
  const cleanSpec = specifier.split(/[?#]/)[0]?.trim() ?? '';
  const normBase = normalizePosixPath(baseFile);
  const dirIdx = normBase.lastIndexOf('/');
  const baseDir = dirIdx >= 0 ? normBase.slice(0, dirIdx) : '';
  const combined = baseDir ? `${baseDir}/${cleanSpec}` : cleanSpec;
  return normalizePosixPath(combined);
}

/**
 * Canonical non-production path classification unified with WeldArbiter (findingAdjudicatorCore.ts).
 * Pure zero-Node-dependency helpers safe for CLI, browser, and Cloudflare Workers (P7).
 */
export const NON_PRODUCTION_TEST_PATH_RE =
  /(?:^|\/)(?:__tests__|__mocks__|e2e|tests?|\.storybook|stories|seeds?|examples?|demos?|playground|benchmarks?|mocks?|_archive)\/|(?:^|\/)(?!\.env\.)[^/]+\.(?:test|spec|stor(?:y|ies))\.[a-z0-9]+$|^test[-_][^/]+\.(?:[cm]?[jt]sx?|py)$|(?:^|\/)(?:prisma\/seed\.|supabase\/seed\.sql)/i;

export const GENERATED_OR_VENDOR_PATH_RE =
  /\.(?:generated|min|bundle)\.[a-z0-9]+$|\.d\.ts$|(?:^|\/)(?:__generated__|vendor|third[_-]party)\//i;

export const FIXTURE_PATH_RE = /(?:^|\/)fixtures?\//i;

/**
 * Ephemeral verification / canary / QA sweep scripts that spin up local test harnesses or probe
 * local pages rather than shipping as production runtime servers, routers, or outbound edge clients.
 */
export const EPHEMERAL_VERIFICATION_SCRIPT_PATH_RE =
  /(?:^|\/)(?:qa|verify)\/|(?:^|\/)scripts\/(?:browserAudit\/.+|(?:[^/]+\/)*(?:audit[^/]*|staticDistServer[^/]*|browserDiscovery[^/]*|[^/]*(?:canary|sweep|visuals?|contactsheet|sanity|smoke|verify)[^/]*)\.[cm]?[jt]sx?)$/i;

export function isScanningFixtureRoot(repoRoot?: string): boolean {
  if (!repoRoot) return false;
  const normalized = normalizePosixPath(repoRoot).toLowerCase();
  return /\/fixtures?(?:\/|$)/.test(normalized);
}

export function isNonProductionPath(relPath: string, repoRoot?: string): boolean {
  const norm = normalizePosixPath(relPath);
  if (!norm) return false;
  if (NON_PRODUCTION_TEST_PATH_RE.test(norm)) return true;
  if (GENERATED_OR_VENDOR_PATH_RE.test(norm)) return true;
  if (!isScanningFixtureRoot(repoRoot) && FIXTURE_PATH_RE.test(norm)) return true;
  return false;
}

export function isEphemeralVerificationScriptPath(relPath: string): boolean {
  const norm = normalizePosixPath(relPath);
  if (!norm) return false;
  return EPHEMERAL_VERIFICATION_SCRIPT_PATH_RE.test(norm);
}

export function getProductionFiles<T extends { relPath: string }>(ctx: {
  files: readonly T[];
  productionFiles?: readonly T[];
  repoRoot?: string;
}): readonly T[] {
  if (ctx.productionFiles) return ctx.productionFiles;
  return ctx.files.filter((f) => !isNonProductionPath(f.relPath, ctx.repoRoot));
}
