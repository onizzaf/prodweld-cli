/**
 * Pure, zero-Node-dependency Alias & Barrel Re-Export Resolver.
 * Resolves tsconfig/jsconfig paths/baseUrl/extends, package.json #imports,
 * workspace packages, SvelteKit $lib, Vite resolve.alias, and multi-hop barrel re-exports.
 * Safe for Node CLI, browser bundles, and Cloudflare Workers (P7 allowlist).
 */
import { getStrippedCode } from '../auditors/repo/lexingHelpers.js';
import type {
  AliasRule,
  AliasSourceKind,
  ImportResolutionStatus,
  RepoFileEntry,
  SymbolBindingEdge
} from '../types.js';
import { parseJsoncSafe } from './jsoncLite.js';
import {
  FORGE_V4_LIMITS,
  normalizePosixPath,
  resolvePosixRelative
} from './posixPathUtils.js';

const CODE_EXTS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'] as const;
const CODE_EXT_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;
const TEST_OR_AUDITOR_RE =
  /(?:^|\/)(?:__tests__|__mocks__|e2e|tests?|fixtures?)\/|\.(?:test|spec|auditor)\.[a-z0-9]+$/i;

export interface AliasAndBarrelResolutionResult {
  aliasRules: AliasRule[];
  symbolEdges: SymbolBindingEdge[];
  barrelExports: Record<string, Record<string, { targetFile: string; exportedName: string }>>;
  importEdges: Record<string, string[]>;
  packageImports: Record<string, string[]>;
  truncationFlags: {
    aliasCyclesBroken: number;
    barrelDepthCapped: number;
    symbolEdgesCapped: number;
  };
}

interface RawParsedTsConfig {
  extends?: string | string[];
  compilerOptions?: {
    baseUrl?: string;
    paths?: Record<string, unknown>;
  };
}

interface RawPackageJson {
  name?: string;
  main?: string;
  module?: string;
  exports?: unknown;
  imports?: Record<string, unknown>;
  workspaces?: unknown;
}

interface BarrelStarEdge {
  targetFile: string;
  namespaceAlias?: string;
}

interface FileBarrelGraph {
  named: Map<string, { targetFile: string; exportedName: string }>;
  stars: BarrelStarEdge[];
}

function dirnamePosix(p: string): string {
  const norm = normalizePosixPath(p);
  const idx = norm.lastIndexOf('/');
  return idx >= 0 ? norm.slice(0, idx) : '';
}

function joinPosix(baseDir: string, rel: string): string {
  const cleanRel = rel.replace(/\\/g, '/').trim();
  if (!baseDir) return normalizePosixPath(cleanRel);
  if (!cleanRel || cleanRel === '.') return normalizePosixPath(baseDir);
  return normalizePosixPath(`${baseDir}/${cleanRel}`);
}

function lineNumberAt(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function stripSpecifierQueryHash(spec: string): string {
  const trimmed = spec.trim();
  if (!trimmed) return '';
  const qIdx = trimmed.indexOf('?');
  const hIdx = trimmed.indexOf('#', 1); // preserve leading '#' for package.json #imports
  let end = trimmed.length;
  if (qIdx >= 0 && qIdx < end) end = qIdx;
  if (hIdx > 0 && hIdx < end) end = hIdx;
  return trimmed.slice(0, end).trim();
}

function resolveFileCandidate(
  candidatePosix: string,
  knownFiles: ReadonlySet<string>,
  lowerToCanonical: ReadonlyMap<string, string>
): string | null {
  const clean = normalizePosixPath(stripSpecifierQueryHash(candidatePosix));
  if (!clean) return null;
  const stem = clean.replace(CODE_EXT_RE, '');
  const candidates = [
    clean,
    ...CODE_EXTS.map((ext) => `${stem}${ext}`),
    ...CODE_EXTS.map((ext) => `${stem}/index${ext}`)
  ];
  for (const cand of candidates) {
    if (knownFiles.has(cand)) return cand;
    const byLower = lowerToCanonical.get(cand.toLowerCase());
    if (byLower) return byLower;
  }
  return null;
}

function extractConditionalTarget(val: unknown): string[] {
  if (typeof val === 'string') return [val];
  if (Array.isArray(val)) {
    const out: string[] = [];
    for (const item of val) out.push(...extractConditionalTarget(item));
    return out;
  }
  if (val && typeof val === 'object') {
    const obj = val as Record<string, unknown>;
    const out: string[] = [];
    for (const key of ['import', 'default', 'module', 'types', 'require', 'browser', 'node']) {
      if (key in obj) {
        out.push(...extractConditionalTarget(obj[key]));
      }
    }
    return out;
  }
  return [];
}

function normalizePackageName(specifier: string): string | null {
  const cleaned = stripSpecifierQueryHash(specifier);
  if (!cleaned) return null;
  if (
    cleaned.startsWith('.') ||
    cleaned.startsWith('/') ||
    cleaned.startsWith('node:') ||
    cleaned.startsWith('http:') ||
    cleaned.startsWith('https:') ||
    cleaned.startsWith('@/') ||
    cleaned.startsWith('~/') ||
    cleaned.startsWith('#') ||
    cleaned.startsWith('$')
  ) {
    return null;
  }
  if (cleaned.startsWith('@')) {
    const parts = cleaned.split('/');
    if (parts.length < 2 || !parts[0] || !parts[1]) return null;
    return `${parts[0]}/${parts[1]}`;
  }
  const first = cleaned.split('/')[0];
  if (!first || !/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/.test(first)) return null;
  return first;
}

function extractPackageSubpath(specifier: string, pkgName: string): string | undefined {
  const cleaned = stripSpecifierQueryHash(specifier);
  if (cleaned.length <= pkgName.length) return undefined;
  const sub = cleaned.slice(pkgName.length).replace(/^\/+/, '');
  return sub || undefined;
}

/**
 * Strips string literals (single/double/template text) into `\x00idx\x00` sentinels
 * AFTER `stripJsCommentsPreserveLines` has removed comments and preserved regex literals.
 */
function maskStringLiteralsForImports(commentStripped: string): {
  masked: string;
  literals: string[];
} {
  const out: string[] = [];
  const literals: string[] = [];
  const templateBraceDepths: number[] = [];
  let braceDepth = 0;
  const len = commentStripped.length;
  let i = 0;

  const scanTemplateChunk = (): void => {
    let rawTpl = '';
    let hasInterp = false;
    const startOutLen = out.length;
    while (i < len) {
      const ch = commentStripped[i]!;
      if (ch === '\\' && i + 1 < len) {
        rawTpl += commentStripped[i + 1]!;
        i += 2;
        continue;
      }
      if (ch === '`') {
        i += 1;
        if (!hasInterp) {
          const idx = literals.length;
          literals.push(rawTpl);
          out.push(`\x01${idx}\x01`);
        } else {
          out.push('\x02');
        }
        return;
      }
      if (ch === '$' && commentStripped[i + 1] === '{') {
        hasInterp = true;
        if (out.length === startOutLen) {
          out.push('\x02');
        }
        out.push(' ');
        i += 2;
        braceDepth += 1;
        templateBraceDepths.push(braceDepth);
        return;
      }
      rawTpl += ch;
      if (ch === '\n' || ch === '\r') out.push(ch);
      i += 1;
    }
  };

  while (i < len) {
    const ch = commentStripped[i]!;
    if (ch === '\'' || ch === '"') {
      const quote = ch;
      let val = '';
      i += 1;
      while (i < len && commentStripped[i] !== quote && commentStripped[i] !== '\n' && commentStripped[i] !== '\r') {
        if (commentStripped[i] === '\\' && i + 1 < len) {
          val += commentStripped[i + 1]!;
          i += 2;
        } else {
          val += commentStripped[i]!;
          i += 1;
        }
      }
      if (i < len && commentStripped[i] === quote) i += 1;
      const idx = literals.length;
      literals.push(val);
      out.push(`\x00${idx}\x00`);
      continue;
    }

    if (ch === '`') {
      i += 1;
      scanTemplateChunk();
      continue;
    }

    if (ch === '{') {
      braceDepth += 1;
      out.push(ch);
      i += 1;
      continue;
    }

    if (ch === '}') {
      if (
        templateBraceDepths.length > 0 &&
        templateBraceDepths[templateBraceDepths.length - 1] === braceDepth
      ) {
        templateBraceDepths.pop();
        braceDepth = Math.max(0, braceDepth - 1);
        out.push(' ');
        i += 1;
        scanTemplateChunk();
        continue;
      }
      braceDepth = Math.max(0, braceDepth - 1);
      out.push(ch);
      i += 1;
      continue;
    }

    out.push(ch);
    i += 1;
  }

  return { masked: out.join(''), literals };
}

function isTypeOnlyClause(clause: string): boolean {
  const trimmed = clause.trim();
  if (!trimmed) return false;
  if (/^type(?:\s+[\w*$]|\s*\{)/.test(trimmed)) return true;
  const braceMatch = /^\{\s*([\s\S]*?)\s*\}$/.exec(trimmed);
  if (braceMatch) {
    const items = braceMatch[1]!
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (items.length > 0 && items.every((s) => /^type\s+/.test(s))) return true;
  }
  return false;
}

interface ParsedImportItem {
  importedName: string;
  localName: string;
  specifier: string;
  isDynamicTemplate?: boolean;
}

function parseImportBindingsFromClause(clause: string): Array<{ importedName: string; localName: string }> {
  const out: Array<{ importedName: string; localName: string }> = [];
  const trimmed = clause.trim();
  if (!trimmed) return out;

  // Handle default + named: `Foo, { a, b as c }` or `* as NS` or `{ a }` or `Foo`
  const braceIdx = trimmed.indexOf('{');
  if (braceIdx >= 0) {
    const beforeBrace = trimmed.slice(0, braceIdx).replace(/,\s*$/, '').trim();
    if (beforeBrace && !/^type\b/.test(beforeBrace)) {
      if (/^\*\s+as\s+([A-Za-z_$][\w$]*)$/.test(beforeBrace)) {
        const m = /^\*\s+as\s+([A-Za-z_$][\w$]*)$/.exec(beforeBrace)!;
        out.push({ importedName: '*', localName: m[1]! });
      } else if (/^[A-Za-z_$][\w$]*$/.test(beforeBrace)) {
        out.push({ importedName: 'default', localName: beforeBrace });
      }
    }
    const closeBraceIdx = trimmed.lastIndexOf('}');
    if (closeBraceIdx > braceIdx) {
      const inner = trimmed.slice(braceIdx + 1, closeBraceIdx);
      for (const rawItem of inner.split(',')) {
        const item = rawItem.trim();
        if (!item || /^type\s+/.test(item)) continue;
        const asMatch = /^([A-Za-z_$][\w$]*)\s+as\s+([A-Za-z_$][\w$]*)$/.exec(item);
        if (asMatch) {
          out.push({ importedName: asMatch[1]!, localName: asMatch[2]! });
        } else if (/^[A-Za-z_$][\w$]*$/.test(item)) {
          out.push({ importedName: item, localName: item });
        }
      }
    }
    return out;
  }

  const nsMatch = /^\*\s+as\s+([A-Za-z_$][\w$]*)$/.exec(trimmed);
  if (nsMatch) {
    out.push({ importedName: '*', localName: nsMatch[1]! });
    return out;
  }

  if (/^[A-Za-z_$][\w$]*$/.test(trimmed)) {
    out.push({ importedName: 'default', localName: trimmed });
  }
  return out;
}

function collectCallSites(
  commentStripped: string,
  localName: string,
  isNamespace: boolean
): { isCalled: boolean; calledMembers: string[]; callLines: number[] } {
  if (!localName || localName === '*') {
    return { isCalled: false, calledMembers: [], callLines: [] };
  }
  const escaped = localName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const calledMembers = new Set<string>();
  const callLines = new Set<number>();

  // Member calls: `localName.foo(` or `localName.foo.bar(`
  const memberCallRe = new RegExp(`\\b${escaped}\\s*\\.\\s*([A-Za-z_$][\\w$]*)\\s*\\(`, 'g');
  let mm: RegExpExecArray | null;
  while ((mm = memberCallRe.exec(commentStripped)) !== null) {
    calledMembers.add(mm[1]!);
    callLines.add(lineNumberAt(commentStripped, mm.index));
  }

  // Member property accesses (for namespace or object references like `ns.bar`)
  if (isNamespace) {
    const memberReadRe = new RegExp(`\\b${escaped}\\s*\\.\\s*([A-Za-z_$][\\w$]*)\\b`, 'g');
    let mr: RegExpExecArray | null;
    while ((mr = memberReadRe.exec(commentStripped)) !== null) {
      calledMembers.add(mr[1]!);
    }
  }

  // Direct call: `localName(`
  const directCallRe = new RegExp(`(?<!\\.)\\b${escaped}\\s*\\(`, 'g');
  let dm: RegExpExecArray | null;
  while ((dm = directCallRe.exec(commentStripped)) !== null) {
    // Exclude function declarations with the same name
    const before = commentStripped.slice(Math.max(0, dm.index - 24), dm.index);
    if (/\bfunction\s+$/.test(before)) continue;
    callLines.add(lineNumberAt(commentStripped, dm.index));
  }

  const lines = [...callLines].sort((a, b) => a - b);
  return {
    isCalled: lines.length > 0,
    calledMembers: [...calledMembers].sort(),
    callLines: lines
  };
}

function collectAliasRules(
  files: readonly RepoFileEntry[],
  knownFiles: ReadonlySet<string>,
  lowerToCanonical: ReadonlyMap<string, string>
): { rules: AliasRule[]; cyclesBroken: number } {
  const rules: AliasRule[] = [];
  const fileByPosix = new Map<string, RepoFileEntry>();
  for (const f of files) {
    fileByPosix.set(normalizePosixPath(f.relPath), f);
  }

  let cyclesBroken = 0;
  const pushRule = (rule: AliasRule): void => {
    if (rules.length >= FORGE_V4_LIMITS.MAX_ALIAS_RULES) return;
    const dup = rules.some(
      (r) =>
        r.pattern === rule.pattern &&
        r.scopeDir === rule.scopeDir &&
        r.sourceKind === rule.sourceKind
    );
    if (!dup) rules.push(rule);
  };

  // 1. tsconfig*.json & jsconfig*.json with bounded extends traversal + tsconfigVisited cycle set
  const tsconfigCache = new Map<string, { baseUrl?: string; paths?: Record<string, string[]> }>();

  const resolveTsConfigChain = (
    cfgRel: string,
    visited: Set<string>,
    depth: number
  ): { baseUrl?: string; paths?: Record<string, string[]> } => {
    const normCfg = normalizePosixPath(cfgRel);
    if (tsconfigCache.has(normCfg)) return tsconfigCache.get(normCfg)!;
    if (visited.has(normCfg)) {
      cyclesBroken += 1;
      return {};
    }
    if (depth >= FORGE_V4_LIMITS.MAX_TSCONFIG_EXTENDS) {
      cyclesBroken += 1;
      return {};
    }
    const entry = fileByPosix.get(normCfg);
    if (!entry) return {};

    visited.add(normCfg);
    const parsed = parseJsoncSafe<RawParsedTsConfig>(entry.readText());
    if (!parsed) return {};

    let mergedBaseUrl: string | undefined;
    let mergedPaths: Record<string, string[]> | undefined;
    const cfgDir = dirnamePosix(normCfg);

    const extList = typeof parsed.extends === 'string'
      ? [parsed.extends]
      : Array.isArray(parsed.extends)
        ? parsed.extends.filter((x): x is string => typeof x === 'string')
        : [];

    for (const extSpec of extList) {
      if (!extSpec.startsWith('.')) continue;
      let extPath = joinPosix(cfgDir, extSpec);
      if (!fileByPosix.has(extPath) && !extPath.endsWith('.json')) {
        extPath = `${extPath}.json`;
      }
      const parentCfg = resolveTsConfigChain(extPath, visited, depth + 1);
      if (parentCfg.baseUrl) mergedBaseUrl = parentCfg.baseUrl;
      if (parentCfg.paths) {
        mergedPaths = { ...(mergedPaths ?? {}), ...parentCfg.paths };
      }
    }

    if (typeof parsed.compilerOptions?.baseUrl === 'string') {
      mergedBaseUrl = joinPosix(cfgDir, parsed.compilerOptions.baseUrl);
    }
    if (parsed.compilerOptions?.paths && typeof parsed.compilerOptions.paths === 'object') {
      const ownPaths: Record<string, string[]> = {};
      for (const [pat, rawTargets] of Object.entries(parsed.compilerOptions.paths)) {
        if (!Array.isArray(rawTargets)) continue;
        const base = mergedBaseUrl ?? cfgDir;
        ownPaths[pat] = rawTargets
          .filter((t): t is string => typeof t === 'string')
          .map((t) => joinPosix(base, t));
      }
      mergedPaths = { ...(mergedPaths ?? {}), ...ownPaths };
    }

    const res = { baseUrl: mergedBaseUrl, paths: mergedPaths };
    tsconfigCache.set(normCfg, res);
    return res;
  };

  const configFiles = [...fileByPosix.keys()]
    .filter((p) => /(?:^|\/)(?:tsconfig(?:\.[^/]+)?|jsconfig(?:\.[^/]+)?)\.json$/i.test(p))
    .sort();

  for (const cfgRel of configFiles) {
    const isJsConfig = /(?:^|\/)jsconfig/i.test(cfgRel);
    const scopeDir = dirnamePosix(cfgRel);
    const resolved = resolveTsConfigChain(cfgRel, new Set<string>(), 0);

    if (resolved.paths) {
      for (const [pattern, targets] of Object.entries(resolved.paths)) {
        if (targets.length === 0) continue;
        pushRule({
          pattern,
          targets,
          sourceKind: isJsConfig ? 'jsconfig-paths' : 'tsconfig-paths',
          configFile: cfgRel,
          scopeDir
        });
      }
    }
    if (resolved.baseUrl) {
      pushRule({
        pattern: '*',
        targets: [`${resolved.baseUrl}/*`],
        sourceKind: 'tsconfig-baseUrl',
        configFile: cfgRel,
        scopeDir
      });
    }
  }

  // 2. package.json #imports and workspace packages
  const pkgFiles = [...fileByPosix.keys()]
    .filter((p) => /(?:^|\/)package\.json$/i.test(p) && !p.includes('node_modules/'))
    .sort();

  for (const pkgRel of pkgFiles) {
    const entry = fileByPosix.get(pkgRel);
    if (!entry) continue;
    const pkg = parseJsoncSafe<RawPackageJson>(entry.readText());
    if (!pkg) continue;
    const pkgDir = dirnamePosix(pkgRel);

    if (pkg.imports && typeof pkg.imports === 'object') {
      for (const [pat, rawTarget] of Object.entries(pkg.imports)) {
        if (!pat.startsWith('#')) continue;
        const targets = extractConditionalTarget(rawTarget)
          .filter((t) => t.startsWith('.'))
          .map((t) => joinPosix(pkgDir, t));
        if (targets.length > 0) {
          pushRule({
            pattern: pat,
            targets,
            sourceKind: 'package-imports',
            configFile: pkgRel,
            scopeDir: pkgDir
          });
        }
      }
    }

    // Workspace package registration for nested package.json files
    if (pkgDir && typeof pkg.name === 'string' && pkg.name.trim()) {
      const pkgName = pkg.name.trim();
      const entryCandidates: string[] = [];
      if (pkg.exports) {
        if (typeof pkg.exports === 'string') {
          entryCandidates.push(joinPosix(pkgDir, pkg.exports));
        } else if (typeof pkg.exports === 'object') {
          const expObj = pkg.exports as Record<string, unknown>;
          for (const [subKey, subVal] of Object.entries(expObj)) {
            const targets = extractConditionalTarget(subVal)
              .filter((t) => t.startsWith('.'))
              .map((t) => joinPosix(pkgDir, t));
            if (targets.length === 0) continue;
            if (subKey === '.') {
              pushRule({
                pattern: pkgName,
                targets,
                sourceKind: 'workspace-package',
                configFile: pkgRel,
                scopeDir: ''
              });
            } else if (subKey.startsWith('./')) {
              pushRule({
                pattern: `${pkgName}/${subKey.slice(2)}`,
                targets,
                sourceKind: 'workspace-package',
                configFile: pkgRel,
                scopeDir: ''
              });
            }
          }
        }
      }
      if (typeof pkg.module === 'string') entryCandidates.push(joinPosix(pkgDir, pkg.module));
      if (typeof pkg.main === 'string') entryCandidates.push(joinPosix(pkgDir, pkg.main));
      entryCandidates.push(joinPosix(pkgDir, 'src/index.ts'), joinPosix(pkgDir, 'index.ts'));
      const resolvedEntry = entryCandidates
        .map((c) => resolveFileCandidate(c, knownFiles, lowerToCanonical) ?? c)
        .filter((c, i, arr) => Boolean(c) && arr.indexOf(c) === i);
      if (resolvedEntry.length > 0) {
        pushRule({
          pattern: pkgName,
          targets: [resolvedEntry[0]!],
          sourceKind: 'workspace-package',
          configFile: pkgRel,
          scopeDir: ''
        });
        pushRule({
          pattern: `${pkgName}/*`,
          targets: [`${pkgDir}/src/*`, `${pkgDir}/*`],
          sourceKind: 'workspace-package',
          configFile: pkgRel,
          scopeDir: ''
        });
      }
    }
  }

  // 3. SvelteKit $lib
  const svelteConfigs = [...fileByPosix.keys()].filter((p) =>
    /(?:^|\/)svelte\.config\.[a-z]+$/i.test(p)
  );
  const hasSvelteLib = [...knownFiles].some((f) => /(?:^|\/)src\/lib\//i.test(f));
  if (svelteConfigs.length > 0 || hasSvelteLib) {
    const cfg = svelteConfigs[0] ?? 'svelte.config.js';
    const scopeDir = dirnamePosix(cfg);
    pushRule({
      pattern: '$lib/*',
      targets: [joinPosix(scopeDir, 'src/lib/*')],
      sourceKind: 'sveltekit-lib',
      configFile: cfg,
      scopeDir
    });
    pushRule({
      pattern: '$lib',
      targets: [joinPosix(scopeDir, 'src/lib/index.ts'), joinPosix(scopeDir, 'src/lib')],
      sourceKind: 'sveltekit-lib',
      configFile: cfg,
      scopeDir
    });
  }

  // 4. Vite resolve.alias
  const viteConfigs = [...fileByPosix.keys()]
    .filter((p) => /(?:^|\/)vite\.config\.[a-z]+$/i.test(p))
    .sort();
  for (const viteRel of viteConfigs) {
    const entry = fileByPosix.get(viteRel);
    if (!entry) continue;
    const text = getStrippedCode(entry);
    const viteDir = dirnamePosix(viteRel);
    const aliasBlock = /\balias\s*:\s*\{([\s\S]{0,1200}?)\}/.exec(text);
    if (aliasBlock?.[1]) {
      for (const m of aliasBlock[1].matchAll(/['"]([^'"]+)['"]\s*:\s*(?:path\.resolve\s*\([^,]+,\s*['"]([^'"]+)['"]\)|new\s+URL\s*\(\s*['"]([^'"]+)['"]\s*,[^)]+\)|['"]([^'"]+)['"])/g)) {
        const key = m[1];
        const rawTarget = m[2] ?? m[3] ?? m[4];
        if (!key || !rawTarget) continue;
        const normTarget = joinPosix(viteDir, rawTarget.replace(/^\.\//, ''));
        const pattern = key.endsWith('/') ? `${key}*` : `${key}/*`;
        const targetPat = normTarget.endsWith('/') ? `${normTarget}*` : `${normTarget}/*`;
        pushRule({
          pattern,
          targets: [targetPat],
          sourceKind: 'vite-alias',
          configFile: viteRel,
          scopeDir: viteDir
        });
      }
    }
    const arrAlias = /\balias\s*:\s*\[([\s\S]{0,1200}?)\]/.exec(text);
    if (arrAlias?.[1]) {
      for (const m of arrAlias[1].matchAll(/find\s*:\s*['"]([^'"]+)['"]\s*,\s*replacement\s*:\s*(?:path\.resolve\s*\([^,]+,\s*['"]([^'"]+)['"]\)|['"]([^'"]+)['"])/g)) {
        const key = m[1];
        const rawTarget = m[2] ?? m[3];
        if (!key || !rawTarget) continue;
        const normTarget = joinPosix(viteDir, rawTarget.replace(/^\.\//, ''));
        pushRule({
          pattern: key.endsWith('/') ? `${key}*` : `${key}/*`,
          targets: [normTarget.endsWith('/') ? `${normTarget}*` : `${normTarget}/*`],
          sourceKind: 'vite-alias',
          configFile: viteRel,
          scopeDir: viteDir
        });
      }
    }
  }

  return { rules, cyclesBroken };
}

function matchAliasRules(
  specifier: string,
  fromFile: string,
  aliasRules: readonly AliasRule[]
): string[] {
  const cleanSpec = stripSpecifierQueryHash(specifier);
  if (!cleanSpec) return [];
  const normFrom = normalizePosixPath(fromFile);
  const candidates: string[] = [];

  // Sort scoped rules deepest-first, exact before wildcard, non-baseUrl before baseUrl
  const applicable = aliasRules
    .filter((r) => !r.scopeDir || normFrom === r.scopeDir || normFrom.startsWith(`${r.scopeDir}/`))
    .sort((a, b) => {
      const aBase = a.sourceKind === 'tsconfig-baseUrl' ? 1 : 0;
      const bBase = b.sourceKind === 'tsconfig-baseUrl' ? 1 : 0;
      if (aBase !== bBase) return aBase - bBase;
      if (b.scopeDir.length !== a.scopeDir.length) return b.scopeDir.length - a.scopeDir.length;
      const aWild = a.pattern.includes('*') ? 1 : 0;
      const bWild = b.pattern.includes('*') ? 1 : 0;
      if (aWild !== bWild) return aWild - bWild;
      return b.pattern.length - a.pattern.length;
    });

  for (const rule of applicable) {
    if (candidates.length >= FORGE_V4_LIMITS.MAX_ALIAS_EXPANSIONS_PER_IMPORT) break;
    const starIdx = rule.pattern.indexOf('*');
    if (starIdx === -1) {
      if (cleanSpec === rule.pattern) {
        for (const t of rule.targets) {
          if (candidates.length >= FORGE_V4_LIMITS.MAX_ALIAS_EXPANSIONS_PER_IMPORT) break;
          candidates.push(t);
        }
      }
      continue;
    }

    const prefix = rule.pattern.slice(0, starIdx);
    const suffix = rule.pattern.slice(starIdx + 1);
    if (
      cleanSpec.length >= prefix.length + suffix.length &&
      cleanSpec.startsWith(prefix) &&
      cleanSpec.endsWith(suffix)
    ) {
      const wildcardMatch = cleanSpec.slice(prefix.length, cleanSpec.length - suffix.length);
      for (const t of rule.targets) {
        if (candidates.length >= FORGE_V4_LIMITS.MAX_ALIAS_EXPANSIONS_PER_IMPORT) break;
        candidates.push(t.includes('*') ? t.replace('*', wildcardMatch) : t);
      }
    }
  }

  return candidates;
}

/**
 * Resolves imports, path aliases, workspace packages, SvelteKit $lib, Vite aliases,
 * and multi-hop barrel re-exports deterministically under FORGE_V4_LIMITS.
 */
export function resolveAliasesAndBarrels(
  files: readonly RepoFileEntry[],
  preclassifiedCodeFiles?: ReadonlyArray<{ rel: string; text: string; stripped: string }>
): AliasAndBarrelResolutionResult {
  const codeFiles: Array<{ rel: string; text: string; stripped: string }> = [];
  const knownFiles = new Set<string>();
  const lowerToCanonical = new Map<string, string>();

  if (preclassifiedCodeFiles) {
    for (const entry of preclassifiedCodeFiles) {
      knownFiles.add(entry.rel);
      const low = entry.rel.toLowerCase();
      if (!lowerToCanonical.has(low)) lowerToCanonical.set(low, entry.rel);
      codeFiles.push(entry);
    }
  } else {
    for (const file of files) {
      const rel = normalizePosixPath(file.relPath);
      if (TEST_OR_AUDITOR_RE.test(rel)) continue;
      if (!CODE_EXT_RE.test(rel)) continue;
      const text = file.readText();
      if (!text) continue;
      knownFiles.add(rel);
      const low = rel.toLowerCase();
      if (!lowerToCanonical.has(low)) lowerToCanonical.set(low, rel);
      codeFiles.push({
        rel,
        text,
        stripped: getStrippedCode(file)
      });
    }
  }

  const { rules: aliasRules, cyclesBroken } = collectAliasRules(
    files,
    knownFiles,
    lowerToCanonical
  );

  const resolveSpecifierToLocalFile = (fromFile: string, spec: string): string | null => {
    const clean = stripSpecifierQueryHash(spec);
    if (!clean) return null;
    if (clean.startsWith('./') || clean.startsWith('../')) {
      const relTarget = resolvePosixRelative(fromFile, clean);
      return resolveFileCandidate(relTarget, knownFiles, lowerToCanonical);
    }
    const aliasCandidates = matchAliasRules(clean, fromFile, aliasRules);
    for (const cand of aliasCandidates) {
      const resolved = resolveFileCandidate(cand, knownFiles, lowerToCanonical);
      if (resolved) return resolved;
    }
    return null;
  };

  // Pass 1: Build raw 1-hop barrel export graph across all code files
  const fileBarrels = new Map<string, FileBarrelGraph>();
  for (const { rel, stripped } of codeFiles) {
    const { masked, literals } = maskStringLiteralsForImports(stripped);
    const named = new Map<string, { targetFile: string; exportedName: string }>();
    const stars: BarrelStarEdge[] = [];

    // export { a, b as c } from 'spec'
    const namedReExportRe =
      /(?:^|[\r\n;])[ \t]*export(?:\s+type)?\s*\{([\s\S]*?)\}\s*from\s*\x00(\d+)\x00/g;
    for (const m of masked.matchAll(namedReExportRe)) {
      const fullMatch = m[0];
      if (/export\s+type\s*\{/.test(fullMatch)) continue;
      const spec = literals[Number(m[2])]?.trim();
      if (!spec) continue;
      const targetFile = resolveSpecifierToLocalFile(rel, spec);
      if (!targetFile || targetFile === rel) continue;

      for (const rawItem of m[1]!.split(',')) {
        const item = rawItem.trim();
        if (!item || /^type\s+/.test(item)) continue;
        const asMatch = /^([A-Za-z_$][\w$]*)\s+as\s+([A-Za-z_$][\w$]*)$/.exec(item);
        if (asMatch) {
          named.set(asMatch[2]!, { targetFile, exportedName: asMatch[1]! });
        } else if (/^[A-Za-z_$][\w$]*$/.test(item)) {
          named.set(item, { targetFile, exportedName: item });
        }
      }
    }

    // export * from 'spec' or export * as ns from 'spec'
    const starReExportRe =
      /(?:^|[\r\n;])[ \t]*export(?:\s+type)?\s*\*(?:\s+as\s+([A-Za-z_$][\w$]*))?\s+from\s*\x00(\d+)\x00/g;
    for (const m of masked.matchAll(starReExportRe)) {
      if (/export\s+type\s*\*/.test(m[0])) continue;
      const spec = literals[Number(m[2])]?.trim();
      if (!spec) continue;
      const targetFile = resolveSpecifierToLocalFile(rel, spec);
      if (!targetFile || targetFile === rel) continue;
      stars.push({ targetFile, namespaceAlias: m[1] });
    }

    if (named.size > 0 || stars.length > 0) {
      fileBarrels.set(rel, { named, stars });
    }
  }

  // Pass 2: Memoized barrel symbol resolution capped by MAX_BARREL_HOPS & MAX_BARREL_VISITS_TOTAL
  const visitedBarrelExports = new Map<
    string,
    { targetFile: string; exportedName: string; hops: number } | null
  >();
  let totalBarrelVisits = 0;
  let barrelDepthCapped = 0;

  const resolveThroughBarrel = (
    barrelFile: string,
    symbolName: string,
    depth: number,
    activeStack: Set<string>
  ): { targetFile: string; exportedName: string; hops: number } | null => {
    const memoKey = `${barrelFile}::${symbolName}`;
    if (depth === 0 && visitedBarrelExports.has(memoKey)) {
      const cached = visitedBarrelExports.get(memoKey);
      return cached ? { ...cached } : null;
    }

    if (totalBarrelVisits >= FORGE_V4_LIMITS.MAX_BARREL_VISITS_TOTAL) {
      barrelDepthCapped += 1;
      return null;
    }
    if (depth >= FORGE_V4_LIMITS.MAX_BARREL_HOPS) {
      barrelDepthCapped += 1;
      return null;
    }
    if (activeStack.has(memoKey)) {
      return null;
    }

    const graph = fileBarrels.get(barrelFile);
    if (!graph) {
      return { targetFile: barrelFile, exportedName: symbolName, hops: depth };
    }

    totalBarrelVisits += 1;
    activeStack.add(memoKey);

    let result: { targetFile: string; exportedName: string; hops: number } | null = null;
    const direct = graph.named.get(symbolName);
    if (direct) {
      const deeper = fileBarrels.has(direct.targetFile)
        ? resolveThroughBarrel(direct.targetFile, direct.exportedName, depth + 1, activeStack)
        : null;
      result = deeper
        ? { targetFile: deeper.targetFile, exportedName: deeper.exportedName, hops: deeper.hops }
        : { targetFile: direct.targetFile, exportedName: direct.exportedName, hops: depth + 1 };
    } else if (symbolName !== 'default') {
      for (const star of graph.stars) {
        if (star.namespaceAlias && star.namespaceAlias === symbolName) {
          result = { targetFile: star.targetFile, exportedName: '*', hops: depth + 1 };
          break;
        }
        if (!star.namespaceAlias) {
          const deeper = resolveThroughBarrel(star.targetFile, symbolName, depth + 1, activeStack);
          if (deeper) {
            result = deeper;
            break;
          }
        }
      }
    }

    activeStack.delete(memoKey);
    if (depth === 0) {
      visitedBarrelExports.set(
        memoKey,
        result
          ? { targetFile: result.targetFile, exportedName: result.exportedName, hops: result.hops }
          : null
      );
    }
    return result;
  };

  // Build materialized barrelExports summary
  const barrelExports: Record<string, Record<string, { targetFile: string; exportedName: string }>> = {};
  for (const [bFile, graph] of fileBarrels.entries()) {
    const entries: Record<string, { targetFile: string; exportedName: string }> = {};
    for (const sym of graph.named.keys()) {
      const resolved = resolveThroughBarrel(bFile, sym, 0, new Set<string>());
      if (resolved) {
        entries[sym] = {
          targetFile: resolved.targetFile,
          exportedName: resolved.exportedName
        };
      }
    }
    if (Object.keys(entries).length > 0) {
      barrelExports[bFile] = entries;
    }
  }

  // Pass 3: Extract SymbolBindingEdge[], importEdges, packageImports for each file
  const symbolEdges: SymbolBindingEdge[] = [];
  const importEdges: Record<string, string[]> = {};
  const packageImports: Record<string, string[]> = {};
  let symbolEdgesCapped = 0;

  for (const { rel, stripped } of codeFiles) {
    const { masked, literals } = maskStringLiteralsForImports(stripped);
    const parsedItems: ParsedImportItem[] = [];

    // Static ESM imports & re-exports
    const esmRe =
      /(?:^|[\r\n;])[ \t]*(import|export)(?:\s+([\w\s{},*$]+?)\s+from\s*|\s*(\{[\w\s,{}*$]*\})\s*from\s*|\s+)(\x00(\d+)\x00|\x01(\d+)\x01)/g;
    for (const m of masked.matchAll(esmRe)) {
      const keyword = m[1];
      const clause = (m[2] ?? m[3])?.trim();
      const strIdx = Number(m[5] ?? m[6]);
      const spec = literals[strIdx]?.trim();
      if (!spec) continue;
      if (keyword === 'export' && !clause) continue;
      if (clause && isTypeOnlyClause(clause)) continue;
      if (clause && /\b(?:const|let|var|function|class|return|interface)\b/.test(clause)) continue;

      if (!clause) {
        parsedItems.push({ importedName: '*', localName: '*', specifier: spec });
      } else {
        const bindings = parseImportBindingsFromClause(clause);
        for (const b of bindings) {
          parsedItems.push({
            importedName: b.importedName,
            localName: b.localName,
            specifier: spec
          });
        }
      }
    }

    // Dynamic import(...) / require(...) with static literal or non-interpolated template
    const callRe = /(?<!\.)\b(?:import|require)\s*\(\s*(\x00(\d+)\x00|\x01(\d+)\x01)\s*\)/g;
    for (const m of masked.matchAll(callRe)) {
      const strIdx = Number(m[2] ?? m[3]);
      const spec = literals[strIdx]?.trim();
      if (!spec) continue;
      // Check preceding assignment: `const foo = require(...)` or `const { a, b: c } = await import(...)`
      const prefixSlice = masked.slice(Math.max(0, (m.index ?? 0) - 120), m.index ?? 0);
      const assignMatch = /\b(?:const|let|var)\s+(\{[^}]+\}|[A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?$/.exec(prefixSlice);
      if (assignMatch?.[1]) {
        const lhs = assignMatch[1].trim();
        if (lhs.startsWith('{')) {
          const inner = lhs.slice(1, -1);
          for (const rawPart of inner.split(',')) {
            const p = rawPart.trim();
            if (!p) continue;
            const colonM = /^([A-Za-z_$][\w$]*)\s*:\s*([A-Za-z_$][\w$]*)$/.exec(p);
            if (colonM) {
              parsedItems.push({ importedName: colonM[1]!, localName: colonM[2]!, specifier: spec });
            } else if (/^[A-Za-z_$][\w$]*$/.test(p)) {
              parsedItems.push({ importedName: p, localName: p, specifier: spec });
            }
          }
          continue;
        }
        parsedItems.push({ importedName: 'default', localName: lhs, specifier: spec });
      } else {
        parsedItems.push({ importedName: '*', localName: '*', specifier: spec });
      }
    }

    // Dynamic template imports: import(`./foo/${x}`) or require(`./foo/${x}`)
    const dynCallRe = /(?<!\.)\b(?:import|require)\s*\(\s*\x02[^)]*\)/g;
    for (const m of masked.matchAll(dynCallRe)) {
      const prefixSlice = masked.slice(Math.max(0, (m.index ?? 0) - 80), m.index ?? 0);
      const assignMatch = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?$/.exec(prefixSlice);
      parsedItems.push({
        importedName: '*',
        localName: assignMatch?.[1] ?? '*',
        specifier: '<dynamic-template>',
        isDynamicTemplate: true
      });
    }

    const fileRelTargets = new Set<string>();
    const filePackages = new Set<string>();
    const seenEdgeKey = new Set<string>();

    for (const item of parsedItems) {
      const edgeKey = `${item.specifier}::${item.importedName}::${item.localName}`;
      if (seenEdgeKey.has(edgeKey)) continue;
      seenEdgeKey.add(edgeKey);

      const calls = collectCallSites(stripped, item.localName, item.importedName === '*');

      if (item.isDynamicTemplate) {
        if (symbolEdges.length < FORGE_V4_LIMITS.MAX_SYMBOL_EDGES) {
          symbolEdges.push({
            fromFile: rel,
            importedName: item.importedName,
            localName: item.localName,
            specifier: item.specifier,
            resolution: 'DYNAMIC_UNKNOWN',
            barrelHops: 0,
            isCalled: calls.isCalled,
            ...(calls.calledMembers.length > 0 ? { calledMembers: calls.calledMembers } : {}),
            ...(calls.callLines.length > 0 ? { callLines: calls.callLines } : {})
          });
        } else {
          symbolEdgesCapped += 1;
        }
        continue;
      }

      const localTarget = resolveSpecifierToLocalFile(rel, item.specifier);
      let targetFile: string | undefined;
      let targetPackage: string | undefined;
      let targetSubpath: string | undefined;
      let resolution: ImportResolutionStatus = 'UNRESOLVED';
      let barrelHops = 0;

      if (localTarget) {
        if (fileBarrels.has(localTarget) && item.importedName !== '*') {
          const barrelRes = resolveThroughBarrel(
            localTarget,
            item.importedName,
            0,
            new Set<string>()
          );
          if (barrelRes && barrelRes.targetFile !== localTarget) {
            targetFile = barrelRes.targetFile;
            barrelHops = barrelRes.hops;
            resolution = 'RESOLVED_BARREL';
          } else {
            targetFile = localTarget;
            resolution = 'RESOLVED_LOCAL';
          }
        } else {
          targetFile = localTarget;
          resolution = 'RESOLVED_LOCAL';
        }
        if (targetFile.toLowerCase() !== rel.toLowerCase()) {
          fileRelTargets.add(targetFile);
        }
        if (localTarget.toLowerCase() !== rel.toLowerCase() && localTarget !== targetFile) {
          fileRelTargets.add(localTarget);
        }
      } else if (item.specifier.startsWith('./') || item.specifier.startsWith('../')) {
        const joined = resolvePosixRelative(rel, item.specifier);
        if (CODE_EXT_RE.test(joined) && joined.toLowerCase() !== rel.toLowerCase()) {
          fileRelTargets.add(joined);
          targetFile = joined;
          resolution = 'RESOLVED_LOCAL';
        }
      } else {
        const pkg = normalizePackageName(item.specifier);
        if (pkg) {
          filePackages.add(pkg);
          targetPackage = pkg;
          targetSubpath = extractPackageSubpath(item.specifier, pkg);
          resolution = targetSubpath ? 'RESOLVED_SUBPATH' : 'RESOLVED_PACKAGE';
        }
      }

      if (symbolEdges.length < FORGE_V4_LIMITS.MAX_SYMBOL_EDGES) {
        symbolEdges.push({
          fromFile: rel,
          importedName: item.importedName,
          localName: item.localName,
          specifier: item.specifier,
          ...(targetFile ? { targetFile } : {}),
          ...(targetPackage ? { targetPackage } : {}),
          ...(targetSubpath ? { targetSubpath } : {}),
          resolution,
          barrelHops,
          isCalled: calls.isCalled,
          ...(calls.calledMembers.length > 0 ? { calledMembers: calls.calledMembers } : {}),
          ...(calls.callLines.length > 0 ? { callLines: calls.callLines } : {})
        });
      } else {
        symbolEdgesCapped += 1;
      }
    }

    if (fileRelTargets.size > 0) {
      importEdges[rel] = [...fileRelTargets].sort();
    }
    if (filePackages.size > 0) {
      packageImports[rel] = [...filePackages].sort();
    }
  }

  return {
    aliasRules,
    symbolEdges,
    barrelExports,
    importEdges,
    packageImports,
    truncationFlags: {
      aliasCyclesBroken: cyclesBroken,
      barrelDepthCapped,
      symbolEdgesCapped
    }
  };
}
