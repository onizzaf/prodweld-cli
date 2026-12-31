import path from 'node:path';
import { stripJsoncCommentsAndTrailingCommas } from '../runner/jsoncLite.js';
import type { FindingSeverity, OsvSymbolHint, RepoFileEntry } from '../types.js';
import rawSymbolSeeds from './vulnerableSymbolSeeds.json' with { type: 'json' };

export type OsvEcosystem = 'npm' | 'PyPI';

export interface ParsedRepoDependency {
  name: string;
  version: string;
  ecosystem: OsvEcosystem;
  sourceFile: string;
  /** True when every lockfile occurrence of this dependency is marked dev-only (`dev: true`). */
  isDevOnly?: boolean;
}

export interface OsvAdvisory {
  id: string;
  aliases: string[];
  cveId?: string;
  ghsaId?: string;
  packageName: string;
  ecosystem: OsvEcosystem;
  installedVersion: string;
  sourceFile: string;
  severity: FindingSeverity;
  summary: string;
  fixedIn?: string;
  fixAvailable: boolean;
  isMaliciousPackage?: boolean;
  isDevOnly?: boolean;
  symbolHint?: OsvSymbolHint;
  advisoryUrl: string;
}

export interface OsvBatchQueryResult {
  ok: boolean;
  advisories: OsvAdvisory[];
  queriedCount: number;
  unavailableReason?: string;
}

export interface OsvClientOptions {
  fetchFn?: typeof fetch;
  timeoutMs?: number;
  maxHydrateConcurrency?: number;
}

export type OsvQueryRunner = (
  deps: readonly ParsedRepoDependency[],
  opts?: OsvClientOptions
) => Promise<OsvBatchQueryResult>;

const OSV_QUERYBATCH_URL = 'https://api.osv.dev/v1/querybatch';
const OSV_VULN_URL_PREFIX = 'https://api.osv.dev/v1/vulns/';
const OSV_BATCH_SIZE = 1000;
const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_HYDRATE_CONCURRENCY = 8;

const SKIP_DIR_RE = /(?:^|\/)(?:node_modules|\.git|dist|out|coverage|fixtures|\.next)\//i;
const SEMVER_LIKE_RE = /^\d+\.\d+(?:\.\d+)?(?:[-+][0-9A-Za-z.-]+)?$/;

interface RawOsvSeverity {
  type?: string;
  score?: string;
}

interface RawOsvRangeEvent {
  introduced?: string;
  fixed?: string;
  last_affected?: string;
}

interface RawOsvRange {
  type?: string;
  events?: RawOsvRangeEvent[];
}

interface RawOsvAffected {
  package?: {
    name?: string;
    ecosystem?: string;
  };
  ranges?: RawOsvRange[];
  ecosystem_specific?: {
    severity?: string;
    imports?: Array<{
      path?: string;
      symbols?: string[];
    }>;
    functions?: string[];
    symbols?: string[];
  };
}

interface RawOsvReference {
  type?: string;
  url?: string;
}

interface RawOsvVuln {
  id: string;
  modified?: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  severity?: RawOsvSeverity[];
  affected?: RawOsvAffected[];
  references?: RawOsvReference[];
  database_specific?: {
    severity?: string;
  };
}

interface RawOsvBatchResponse {
  results?: Array<{
    vulns?: RawOsvVuln[];
  }>;
}

function addUniqueDep(
  out: ParsedRepoDependency[],
  seen: Set<string>,
  dep: ParsedRepoDependency
): void {
  const name = dep.name.trim();
  const version = dep.version.trim();
  if (!name || !version) return;
  const normalizedName = dep.ecosystem === 'PyPI' ? name.toLowerCase() : name;
  const key = `${dep.ecosystem}::${normalizedName}::${version}`;
  if (seen.has(key)) {
    // If a package appears as both dev and prod in the lockfile, production wins (never mark dev-only).
    if (!dep.isDevOnly) {
      const existing = out.find(
        (d) =>
          d.ecosystem === dep.ecosystem &&
          (d.ecosystem === 'PyPI' ? d.name.toLowerCase() : d.name) === normalizedName &&
          d.version === version
      );
      if (existing && existing.isDevOnly) {
        delete existing.isDevOnly;
      }
    }
    return;
  }
  seen.add(key);
  out.push({
    name,
    version,
    ecosystem: dep.ecosystem,
    sourceFile: dep.sourceFile,
    ...(dep.isDevOnly ? { isDevOnly: true } : {})
  });
}

function parsePackageLockJson(
  relPath: string,
  text: string,
  out: ParsedRepoDependency[],
  seen: Set<string>
): void {
  let parsed: {
    packages?: Record<string, { name?: string; version?: string; link?: boolean; dev?: boolean; devOptional?: boolean }>;
    dependencies?: Record<string, unknown>;
  };
  try {
    const raw = JSON.parse(text) as unknown;
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return;
    parsed = raw as typeof parsed;
  } catch {
    return;
  }

  let addedFromPackages = 0;
  if (parsed.packages && typeof parsed.packages === 'object') {
    for (const [pkgPath, entry] of Object.entries(parsed.packages)) {
      if (!pkgPath || pkgPath === '') continue;
      if (!entry || typeof entry !== 'object' || entry.link === true) continue;
      const version = typeof entry.version === 'string' ? entry.version.trim() : '';
      if (!version || /^(?:file:|link:|workspace:)/i.test(version)) continue;

      const nmMarker = 'node_modules/';
      const nmIdx = pkgPath.lastIndexOf(nmMarker);
      const derivedName = nmIdx >= 0 ? pkgPath.slice(nmIdx + nmMarker.length) : pkgPath;
      const name = typeof entry.name === 'string' && entry.name.trim() ? entry.name.trim() : derivedName;
      if (!name || name.includes(nmMarker)) continue;

      addUniqueDep(out, seen, {
        name,
        version,
        ecosystem: 'npm',
        sourceFile: relPath,
        ...(entry.dev === true || entry.devOptional === true ? { isDevOnly: true } : {})
      });
      addedFromPackages++;
    }
  }

  if (addedFromPackages === 0 && parsed.dependencies && typeof parsed.dependencies === 'object') {
    const walkV1 = (depsObj: Record<string, unknown>): void => {
      for (const [name, rawEntry] of Object.entries(depsObj)) {
        if (!rawEntry || typeof rawEntry !== 'object' || Array.isArray(rawEntry)) continue;
        const entry = rawEntry as { version?: unknown; dev?: unknown; dependencies?: unknown };
        if (typeof entry.version === 'string') {
          const ver = entry.version.trim();
          if (ver && !/^(?:file:|link:|workspace:|git\+|https?:)/i.test(ver)) {
            addUniqueDep(out, seen, {
              name,
              version: ver,
              ecosystem: 'npm',
              sourceFile: relPath,
              ...(entry.dev === true ? { isDevOnly: true } : {})
            });
          }
        }
        if (entry.dependencies && typeof entry.dependencies === 'object' && !Array.isArray(entry.dependencies)) {
          walkV1(entry.dependencies as Record<string, unknown>);
        }
      }
    };
    walkV1(parsed.dependencies);
  }
}

function stripPnpmVersionSuffix(rawVersion: string): string {
  const clean = rawVersion.replace(/['"]/g, '').trim();
  const parenIdx = clean.indexOf('(');
  const withoutParen = parenIdx >= 0 ? clean.slice(0, parenIdx) : clean;
  const underscoreIdx = withoutParen.indexOf('_');
  return underscoreIdx >= 0 ? withoutParen.slice(0, underscoreIdx) : withoutParen;
}

function parsePnpmPackageKey(rawKey: string): { name: string; version: string } | null {
  let key = rawKey.trim();
  if ((key.startsWith("'") && key.endsWith("'")) || (key.startsWith('"') && key.endsWith('"'))) {
    key = key.slice(1, -1).trim();
  }
  if (!key) return null;

  // Strip peer suffix inside parentheses before splitting name/version
  const parenIdx = key.indexOf('(');
  if (parenIdx > 0) {
    key = key.slice(0, parenIdx);
  }

  if (key.startsWith('/')) {
    key = key.slice(1);
  }
  if (!key) return null;

  const atIdx = key.lastIndexOf('@');
  const slashIdx = key.lastIndexOf('/');
  // Handles @scope/pkg@1.2.3 and pkg@1.2.3
  if (atIdx > 0 && (key[0] !== '@' || atIdx > key.indexOf('/'))) {
    const name = key.slice(0, atIdx).trim();
    const version = stripPnpmVersionSuffix(key.slice(atIdx + 1));
    if (name && SEMVER_LIKE_RE.test(version)) {
      return { name, version };
    }
    return null;
  }

  // Handles pnpm v5 slash format: /lodash/4.17.20 or /@scope/pkg/1.2.3
  if (slashIdx > 0) {
    const name = key.slice(0, slashIdx).trim();
    const version = stripPnpmVersionSuffix(key.slice(slashIdx + 1));
    if (name && SEMVER_LIKE_RE.test(version)) {
      return { name, version };
    }
  }

  return null;
}

function parsePnpmLockYaml(
  relPath: string,
  text: string,
  out: ParsedRepoDependency[],
  seen: Set<string>
): void {
  const lines = text.split(/\r?\n/);
  let topSection = '';
  let currentImporterPkg = '';
  let inImporterDeps = false;

  for (const rawLine of lines) {
    const line = rawLine.replace(/\r$/, '');
    if (!line.trim() || line.trim().startsWith('#')) continue;

    // Top-level YAML key (indent 0)
    const topMatch = /^([A-Za-z0-9_-]+):\s*(?:#.*)?$/.exec(line);
    if (topMatch) {
      topSection = topMatch[1]!;
      currentImporterPkg = '';
      inImporterDeps = false;
      continue;
    }

    if (topSection === 'packages' || topSection === 'snapshots') {
      const pkgKeyMatch = /^ {2}(?![ \t#])(.+?):\s*(?:#.*)?$/.exec(line);
      if (pkgKeyMatch) {
        const parsed = parsePnpmPackageKey(pkgKeyMatch[1]!);
        if (parsed) {
          addUniqueDep(out, seen, {
            name: parsed.name,
            version: parsed.version,
            ecosystem: 'npm',
            sourceFile: relPath
          });
        }
      }
      continue;
    }

    if (topSection === 'importers') {
      const depGroupMatch = /^ {4}(?:dependencies|devDependencies|optionalDependencies):\s*(?:#.*)?$/.exec(line);
      if (depGroupMatch) {
        inImporterDeps = true;
        currentImporterPkg = '';
        continue;
      }
      if (/^ {2}(?![ \t#])/.test(line)) {
        inImporterDeps = false;
        currentImporterPkg = '';
        continue;
      }
      if (inImporterDeps) {
        const depNameMatch = /^ {6}(['"]?[@A-Za-z0-9._/-]+['"]?):\s*(?:#.*)?$/.exec(line);
        if (depNameMatch) {
          currentImporterPkg = depNameMatch[1]!.replace(/^['"]|['"]$/g, '');
          continue;
        }
        const verMatch = /^ {8}version:\s*['"]?([^'"\s#]+)['"]?/.exec(line);
        if (verMatch && currentImporterPkg) {
          const version = stripPnpmVersionSuffix(verMatch[1]!);
          if (SEMVER_LIKE_RE.test(version)) {
            addUniqueDep(out, seen, {
              name: currentImporterPkg,
              version,
              ecosystem: 'npm',
              sourceFile: relPath
            });
          }
        }
      }
    }
  }
}

function extractYarnHeaderPackageName(headerLine: string): string | null {
  const withoutColon = headerLine.replace(/:\s*$/, '').trim();
  if (!withoutColon) return null;

  // Take the first descriptor before comma
  let first = '';
  let quote: string | null = null;
  for (let i = 0; i < withoutColon.length; i++) {
    const ch = withoutColon[i]!;
    if (quote) {
      if (ch === quote) quote = null;
      else first += ch;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === ',') {
      break;
    } else {
      first += ch;
    }
  }
  first = first.trim();
  if (!first) return null;

  const atIdx = first.indexOf('@', 1);
  if (atIdx <= 0) return null;
  return first.slice(0, atIdx).trim() || null;
}

function parseYarnLock(
  relPath: string,
  text: string,
  out: ParsedRepoDependency[],
  seen: Set<string>
): void {
  const lines = text.split(/\r?\n/);
  let currentName: string | null = null;

  for (const rawLine of lines) {
    const line = rawLine.replace(/\r$/, '');
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (!/^\s/.test(line)) {
      if (trimmed.startsWith('__metadata')) {
        currentName = null;
        continue;
      }
      if (trimmed.endsWith(':')) {
        currentName = extractYarnHeaderPackageName(trimmed);
      } else {
        currentName = null;
      }
      continue;
    }

    if (!currentName) continue;
    // Classic v1: `  version "1.2.3"` or Berry v2+: `  version: 1.2.3`
    const verMatch = /^\s+version(?::\s*|\s+)["']?([^"'\s#]+)["']?/.exec(line);
    if (verMatch) {
      const version = verMatch[1]!.trim();
      if (SEMVER_LIKE_RE.test(version) && !version.startsWith('0.0.0-use.local')) {
        addUniqueDep(out, seen, {
          name: currentName,
          version,
          ecosystem: 'npm',
          sourceFile: relPath
        });
      }
      currentName = null;
    }
  }
}

function stripInlineCommentOutsideQuotes(line: string): string {
  let quote: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (quote) {
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '#') {
      return line.slice(0, i);
    }
  }
  return line;
}

function parsePep508PinnedSpec(rawSpec: string): { name: string; version: string } | null {
  const withoutMarker = rawSpec.split(';')[0]?.trim() ?? '';
  if (!withoutMarker) return null;
  const match = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===\s*([^\s,;]+)$|^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([^\s,;]+)$/.exec(
    withoutMarker
  );
  if (!match) return null;
  const name = (match[1] ?? match[3] ?? '').trim();
  const version = (match[2] ?? match[4] ?? '').trim();
  if (!name || !version || version.includes('*')) return null;
  return { name, version };
}

function parseRequirementsTxt(
  relPath: string,
  text: string,
  out: ParsedRepoDependency[],
  seen: Set<string>
): void {
  for (const rawLine of text.split(/\r?\n/)) {
    const clean = stripInlineCommentOutsideQuotes(rawLine).trim();
    if (!clean || clean.startsWith('-')) continue;
    const parsed = parsePep508PinnedSpec(clean);
    if (parsed) {
      addUniqueDep(out, seen, {
        name: parsed.name,
        version: parsed.version,
        ecosystem: 'PyPI',
        sourceFile: relPath
      });
    }
  }
}

function parsePyprojectToml(
  relPath: string,
  text: string,
  out: ParsedRepoDependency[],
  seen: Set<string>
): void {
  const lines = text.split(/\r?\n/);
  let section = '';
  let inPep621Array = false;

  for (const rawLine of lines) {
    const clean = stripInlineCommentOutsideQuotes(rawLine).trim();
    if (!clean) continue;

    const sectionMatch = /^\[([^\]]+)\]$/.exec(clean);
    if (sectionMatch) {
      section = sectionMatch[1]!.trim();
      inPep621Array = false;
      continue;
    }

    if (section === 'project' || section === 'project.optional-dependencies') {
      if (
        (section === 'project' && /^dependencies\s*=\s*\[/.test(clean)) ||
        (section === 'project.optional-dependencies' && /^[A-Za-z0-9_.-]+\s*=\s*\[/.test(clean))
      ) {
        inPep621Array = true;
      }
      if (inPep621Array) {
        for (const strMatch of clean.matchAll(/["']([^"']+)["']/g)) {
          const parsed = parsePep508PinnedSpec(strMatch[1]!);
          if (parsed) {
            addUniqueDep(out, seen, {
              name: parsed.name,
              version: parsed.version,
              ecosystem: 'PyPI',
              sourceFile: relPath
            });
          }
        }
        if (clean.includes(']')) {
          inPep621Array = false;
        }
      }
      continue;
    }

    if (
      section === 'tool.poetry.dependencies' ||
      section === 'tool.poetry.dev-dependencies' ||
      /^tool\.poetry\.group\.[^.]+\.dependencies$/.test(section)
    ) {
      const simplePin = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*["'](?:==)?(\d+(?:\.\d+)+(?:[A-Za-z0-9._+-]*)?)["']$/.exec(
        clean
      );
      if (simplePin) {
        const name = simplePin[1]!;
        const version = simplePin[2]!;
        if (name.toLowerCase() !== 'python') {
          addUniqueDep(out, seen, {
            name,
            version,
            ecosystem: 'PyPI',
            sourceFile: relPath
          });
        }
        continue;
      }

      const inlineTablePin =
        /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*\{[^}]*\bversion\s*=\s*["'](?:==)?(\d+(?:\.\d+)+(?:[A-Za-z0-9._+-]*)?)["'][^}]*\}$/.exec(
          clean
        );
      if (inlineTablePin) {
        const name = inlineTablePin[1]!;
        const version = inlineTablePin[2]!;
        if (name.toLowerCase() !== 'python') {
          addUniqueDep(out, seen, {
            name,
            version,
            ecosystem: 'PyPI',
            sourceFile: relPath
          });
        }
      }
    }
  }
}

function parseBunLock(
  relPath: string,
  text: string,
  out: ParsedRepoDependency[],
  seen: Set<string>
): void {
  let parsed: { packages?: Record<string, unknown> };
  try {
    const cleaned = stripJsoncCommentsAndTrailingCommas(text);
    const raw = JSON.parse(cleaned) as unknown;
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return;
    parsed = raw as { packages?: Record<string, unknown> };
  } catch {
    return;
  }

  if (!parsed.packages || typeof parsed.packages !== 'object') return;
  for (const [, entry] of Object.entries(parsed.packages)) {
    if (!Array.isArray(entry) || typeof entry[0] !== 'string') continue;
    const spec = entry[0].trim();
    const atIdx = spec.lastIndexOf('@');
    if (atIdx <= 0) continue;
    const name = spec.slice(0, atIdx).trim();
    const version = spec.slice(atIdx + 1).trim();
    if (!name || !SEMVER_LIKE_RE.test(version)) continue;
    addUniqueDep(out, seen, {
      name,
      version,
      ecosystem: 'npm',
      sourceFile: relPath
    });
  }
}

function parseTomlPackageLock(
  relPath: string,
  text: string,
  out: ParsedRepoDependency[],
  seen: Set<string>
): void {
  const lines = text.split(/\r?\n/);
  let inPackage = false;
  let currentName = '';
  let currentVersion = '';
  let isVirtualLocal = false;

  const flush = (): void => {
    if (inPackage && currentName && currentVersion && !isVirtualLocal) {
      addUniqueDep(out, seen, {
        name: currentName,
        version: currentVersion,
        ecosystem: 'PyPI',
        sourceFile: relPath
      });
    }
    currentName = '';
    currentVersion = '';
    isVirtualLocal = false;
  };

  for (const rawLine of lines) {
    const clean = stripInlineCommentOutsideQuotes(rawLine).trim();
    if (!clean) continue;

    if (clean === '[[package]]') {
      flush();
      inPackage = true;
      continue;
    }
    if (/^\[/.test(clean)) {
      // Sub-tables like [package.dependencies] or [package.source] or top-level [metadata]
      if (!/^\[{1,2}package\./.test(clean)) {
        flush();
        inPackage = false;
      }
      continue;
    }

    if (!inPackage) continue;

    const nameMatch = /^name\s*=\s*["']([^"']+)["']$/.exec(clean);
    if (nameMatch && !currentName) {
      currentName = nameMatch[1]!.trim();
      continue;
    }
    const verMatch = /^version\s*=\s*["']([^"']+)["']$/.exec(clean);
    if (verMatch && !currentVersion) {
      currentVersion = verMatch[1]!.trim();
      continue;
    }
    if (/^source\s*=\s*\{[^}]*\b(?:virtual|editable)\s*=/.test(clean)) {
      isVirtualLocal = true;
    }
  }
  flush();
}

export function parseRepoDependencies(files: readonly RepoFileEntry[]): ParsedRepoDependency[] {
  const out: ParsedRepoDependency[] = [];
  const seen = new Set<string>();

  for (const file of files) {
    const normPath = file.relPath.replace(/\\/g, '/');
    if (SKIP_DIR_RE.test(normPath)) continue;
    const base = path.posix.basename(normPath).toLowerCase();

    if (base === 'package-lock.json') {
      const text = file.readText();
      if (text) parsePackageLockJson(normPath, text, out, seen);
    } else if (base === 'pnpm-lock.yaml') {
      const text = file.readText();
      if (text) parsePnpmLockYaml(normPath, text, out, seen);
    } else if (base === 'yarn.lock') {
      const text = file.readText();
      if (text) parseYarnLock(normPath, text, out, seen);
    } else if (base === 'bun.lock') {
      const text = file.readText();
      if (text) parseBunLock(normPath, text, out, seen);
    } else if (base === 'poetry.lock' || base === 'uv.lock') {
      const text = file.readText();
      if (text) parseTomlPackageLock(normPath, text, out, seen);
    } else if (/^requirements(?:[-_.][^/]*)?\.txt$/i.test(base)) {
      const text = file.readText();
      if (text) parseRequirementsTxt(normPath, text, out, seen);
    } else if (base === 'pyproject.toml') {
      const text = file.readText();
      if (text) parsePyprojectToml(normPath, text, out, seen);
    }
  }

  return out;
}

function roundUpCvss1Decimal(x: number): number {
  const intInput = Math.round(x * 100_000);
  if (intInput % 10_000 === 0) {
    return intInput / 100_000;
  }
  return (Math.floor(intInput / 10_000) + 1) / 10;
}

function computeCvssV3BaseScore(vector: string): number | undefined {
  if (!/^CVSS:3\.[01]\//i.test(vector)) return undefined;
  const metrics = new Map<string, string>();
  for (const part of vector.split('/').slice(1)) {
    const [k, v] = part.split(':');
    if (k && v) metrics.set(k.toUpperCase(), v.toUpperCase());
  }

  const avMap: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
  const acMap: Record<string, number> = { L: 0.77, H: 0.44 };
  const uiMap: Record<string, number> = { N: 0.85, R: 0.62 };
  const ciaMap: Record<string, number> = { N: 0, L: 0.22, H: 0.56 };

  const scope = metrics.get('S');
  const av = avMap[metrics.get('AV') ?? ''];
  const ac = acMap[metrics.get('AC') ?? ''];
  const ui = uiMap[metrics.get('UI') ?? ''];
  const c = ciaMap[metrics.get('C') ?? ''];
  const i = ciaMap[metrics.get('I') ?? ''];
  const a = ciaMap[metrics.get('A') ?? ''];
  const prKey = metrics.get('PR') ?? '';
  const pr =
    scope === 'C'
      ? { N: 0.85, L: 0.68, H: 0.5 }[prKey]
      : scope === 'U'
        ? { N: 0.85, L: 0.62, H: 0.27 }[prKey]
        : undefined;

  if (
    av === undefined ||
    ac === undefined ||
    pr === undefined ||
    ui === undefined ||
    c === undefined ||
    i === undefined ||
    a === undefined ||
    (scope !== 'U' && scope !== 'C')
  ) {
    return undefined;
  }

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact =
    scope === 'U'
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  if (impact <= 0) return 0;

  const exploitability = 8.22 * av * ac * pr * ui;
  const raw = scope === 'U' ? impact + exploitability : 1.08 * (impact + exploitability);
  return roundUpCvss1Decimal(Math.min(raw, 10));
}

function mapCvssScoreToSeverity(score: number): FindingSeverity {
  if (score >= 9.0) return 'P0';
  if (score >= 7.0) return 'P1';
  return 'P2';
}

function mapTextSeverityToFinding(rawSeverity: string | undefined): FindingSeverity | undefined {
  switch ((rawSeverity ?? '').trim().toUpperCase()) {
    case 'CRITICAL':
      return 'P0';
    case 'HIGH':
      return 'P1';
    case 'MODERATE':
    case 'MEDIUM':
    case 'LOW':
      return 'P2';
    default:
      return undefined;
  }
}

function isMaliciousPackageAdvisory(vuln: RawOsvVuln): boolean {
  if (/^MAL-/i.test(vuln.id)) return true;
  if (Array.isArray(vuln.aliases)) {
    return vuln.aliases.some((a) => typeof a === 'string' && /^MAL-/i.test(a.trim()));
  }
  return false;
}

function resolveAdvisorySeverity(vuln: RawOsvVuln): FindingSeverity {
  // OpenSSF Malicious Packages (MAL-*) advisories are active supply-chain malware — ALWAYS P0.
  if (isMaliciousPackageAdvisory(vuln)) {
    return 'P0';
  }

  const candidates: FindingSeverity[] = [];

  if (Array.isArray(vuln.severity)) {
    for (const s of vuln.severity) {
      if (!s || typeof s.score !== 'string') continue;
      const trimmed = s.score.trim();
      const numeric = Number(trimmed);
      if (Number.isFinite(numeric) && trimmed.length > 0) {
        candidates.push(mapCvssScoreToSeverity(numeric));
        continue;
      }
      const cvssScore = computeCvssV3BaseScore(trimmed);
      if (cvssScore !== undefined) {
        candidates.push(mapCvssScoreToSeverity(cvssScore));
      }
    }
  }

  const dbSev = mapTextSeverityToFinding(vuln.database_specific?.severity);
  if (dbSev) candidates.push(dbSev);

  if (Array.isArray(vuln.affected)) {
    for (const aff of vuln.affected) {
      const ecoSev = mapTextSeverityToFinding(aff.ecosystem_specific?.severity);
      if (ecoSev) candidates.push(ecoSev);
    }
  }

  if (candidates.includes('P0')) return 'P0';
  if (candidates.includes('P1')) return 'P1';
  return 'P2';
}

interface SemverTuple {
  major: number;
  minor: number;
  patch: number;
  prerelease: string[];
}

function parseSemverTuple(raw: string): SemverTuple | null {
  const cleaned = raw.trim().replace(/^v/i, '');
  if (!cleaned) return null;
  const plusIdx = cleaned.indexOf('+');
  const withoutBuild = plusIdx >= 0 ? cleaned.slice(0, plusIdx) : cleaned;
  const m = /^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?$/.exec(withoutBuild);
  if (!m) return null;
  return {
    major: Number(m[1]),
    minor: m[2] !== undefined ? Number(m[2]) : 0,
    patch: m[3] !== undefined ? Number(m[3]) : 0,
    prerelease: m[4] ? m[4].split('.').filter(Boolean) : []
  };
}

export function compareSemverVersions(aRaw: string, bRaw: string): number | null {
  const a = parseSemverTuple(aRaw);
  const b = parseSemverTuple(bRaw);
  if (!a || !b) return null;
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  if (a.patch !== b.patch) return a.patch - b.patch;
  if (a.prerelease.length === 0 && b.prerelease.length === 0) return 0;
  if (a.prerelease.length === 0) return 1;
  if (b.prerelease.length === 0) return -1;
  const len = Math.max(a.prerelease.length, b.prerelease.length);
  for (let i = 0; i < len; i++) {
    const ai = a.prerelease[i];
    const bi = b.prerelease[i];
    if (ai === undefined) return -1;
    if (bi === undefined) return 1;
    const aNum = /^\d+$/.test(ai);
    const bNum = /^\d+$/.test(bi);
    if (aNum && bNum) {
      const diff = Number(ai) - Number(bi);
      if (diff !== 0) return diff;
    } else if (aNum !== bNum) {
      return aNum ? -1 : 1;
    } else if (ai !== bi) {
      return ai < bi ? -1 : 1;
    }
  }
  return 0;
}

interface Pep440Tuple {
  epoch: number;
  release: number[];
  stageRank: number; // -2=dev, -1=pre(a/b/rc), 0=final, 1=post
  stageSubType: number; // a=0, b=1, rc=2
  stageNum: number;
}

function parsePep440Tuple(raw: string): Pep440Tuple | null {
  const cleaned = raw.trim().toLowerCase().replace(/^v/, '');
  if (!cleaned) return null;
  const withoutLocal = cleaned.split('+')[0] ?? cleaned;
  const m =
    /^(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[._-]?(?:(a|alpha|b|beta|c|rc|pre)[._-]?(\d*)|(post|rev|r)[._-]?(\d*)|(dev)[._-]?(\d*)))?$/.exec(
      withoutLocal
    );
  if (!m) return null;
  const epoch = m[1] ? Number(m[1]) : 0;
  const release = m[2]!.split('.').map((n) => Number(n));
  let stageRank = 0;
  let stageSubType = 0;
  let stageNum = 0;
  if (m[3]) {
    stageRank = -1;
    stageSubType = m[3].startsWith('a') ? 0 : m[3].startsWith('b') ? 1 : 2;
    stageNum = m[4] ? Number(m[4]) : 0;
  } else if (m[5]) {
    stageRank = 1;
    stageNum = m[6] ? Number(m[6]) : 0;
  } else if (m[7]) {
    stageRank = -2;
    stageNum = m[8] ? Number(m[8]) : 0;
  }
  return { epoch, release, stageRank, stageSubType, stageNum };
}

function comparePep440Versions(aRaw: string, bRaw: string): number | null {
  const a = parsePep440Tuple(aRaw);
  const b = parsePep440Tuple(bRaw);
  if (!a || !b) return null;
  if (a.epoch !== b.epoch) return a.epoch - b.epoch;
  const len = Math.max(a.release.length, b.release.length);
  for (let i = 0; i < len; i++) {
    const ai = a.release[i] ?? 0;
    const bi = b.release[i] ?? 0;
    if (ai !== bi) return ai - bi;
  }
  if (a.stageRank !== b.stageRank) return a.stageRank - b.stageRank;
  if (a.stageRank === -1 && a.stageSubType !== b.stageSubType) {
    return a.stageSubType - b.stageSubType;
  }
  return a.stageNum - b.stageNum;
}

function compareVersionsSafe(aRaw: string, bRaw: string): number | null {
  return compareSemverVersions(aRaw, bRaw) ?? comparePep440Versions(aRaw, bRaw);
}

function extractFixedInVersion(vuln: RawOsvVuln, dep: ParsedRepoDependency): string | undefined {
  if (!Array.isArray(vuln.affected)) return undefined;
  const targetName = dep.name.toLowerCase();
  const installedTuple = parseSemverTuple(dep.version);
  const installedPep = installedTuple ? null : parsePep440Tuple(dep.version);

  const containingRangeFixes: string[] = [];
  const allFixes: string[] = [];

  for (const aff of vuln.affected) {
    if (aff.package) {
      if (aff.package.ecosystem && aff.package.ecosystem !== dep.ecosystem) continue;
      if (aff.package.name && aff.package.name.toLowerCase() !== targetName) continue;
    }
    if (!Array.isArray(aff.ranges)) continue;
    for (const range of aff.ranges) {
      if (!Array.isArray(range.events)) continue;
      let currentIntroduced: string | undefined;
      for (const evt of range.events) {
        if (typeof evt.introduced === 'string' && evt.introduced.trim().length > 0) {
          currentIntroduced = evt.introduced.trim();
        }
        if (typeof evt.fixed === 'string' && evt.fixed.trim().length > 0) {
          const fixStr = evt.fixed.trim();
          allFixes.push(fixStr);

          if (installedTuple || installedPep) {
            const cmpFix = compareVersionsSafe(fixStr, dep.version);
            if (cmpFix !== null && cmpFix > 0) {
              const introMatches =
                !currentIntroduced ||
                currentIntroduced === '0' ||
                (() => {
                  const cmpIntro = compareVersionsSafe(dep.version, currentIntroduced);
                  return cmpIntro !== null && cmpIntro >= 0;
                })();
              if (introMatches) {
                containingRangeFixes.push(fixStr);
              }
            }
          }
          currentIntroduced = undefined;
        }
      }
    }
  }

  if (allFixes.length === 0) return undefined;

  if (!installedTuple && !installedPep) {
    // Truly opaque ecosystem version string: return first fix strictly different from installed version
    return allFixes.find((f) => f !== dep.version);
  }

  const pickLowestCompatible = (candidates: readonly string[]): string | undefined => {
    const valid = candidates
      .filter((c) => {
        const cmp = compareVersionsSafe(c, dep.version);
        return cmp !== null && cmp > 0;
      })
      .sort((a, b) => compareVersionsSafe(a, b) ?? 0);
    if (valid.length === 0) return undefined;

    if (installedTuple) {
      const installedIsStable = installedTuple.prerelease.length === 0;
      const stableValid = installedIsStable
        ? valid.filter((c) => {
            const t = parseSemverTuple(c);
            return t !== null && t.prerelease.length === 0;
          })
        : valid;
      const pool = stableValid.length > 0 ? stableValid : valid;
      // Prefer minimal upgrade on the same major release line to avoid breaking major jumps
      const sameMajor = pool.find((c) => parseSemverTuple(c)?.major === installedTuple.major);
      return sameMajor ?? pool[0];
    }

    // PEP 440 / numeric-release fallback (prefer non-pre/dev releases when installed is final/post)
    const installedIsStablePep = (installedPep?.stageRank ?? 0) >= 0;
    const stablePep = installedIsStablePep
      ? valid.filter((c) => (parsePep440Tuple(c)?.stageRank ?? 0) >= 0)
      : valid;
    const pool = stablePep.length > 0 ? stablePep : valid;
    return pool[0];
  };

  return pickLowestCompatible(containingRangeFixes) ?? pickLowestCompatible(allFixes);
}

function extractAdvisoryUrl(vuln: RawOsvVuln): string {
  if (Array.isArray(vuln.references)) {
    const advisoryRef = vuln.references.find(
      (r) => r.type === 'ADVISORY' && typeof r.url === 'string' && /^https?:\/\//i.test(r.url)
    );
    if (advisoryRef?.url) return advisoryRef.url;
  }
  return `https://osv.dev/vulnerability/${encodeURIComponent(vuln.id)}`;
}

const CURATED_SYMBOL_SEEDS: readonly OsvSymbolHint[] = rawSymbolSeeds as OsvSymbolHint[];

export function getCuratedSymbolSeeds(): readonly OsvSymbolHint[] {
  return CURATED_SYMBOL_SEEDS;
}

function normalizeImportSubpath(rawPath: string, pkgName: string): string | undefined {
  const cleaned = rawPath.trim().replace(/\\/g, '/').replace(/^\/+/, '');
  if (!cleaned) return undefined;
  const pkgLower = pkgName.toLowerCase();
  const cleanLower = cleaned.toLowerCase();
  if (cleanLower === pkgLower) return undefined;
  if (cleanLower.startsWith(`${pkgLower}/`)) {
    const sub = cleaned.slice(pkgName.length + 1).replace(/\.(?:[cm]?[jt]s|py)$/i, '');
    return sub || undefined;
  }
  return cleaned.replace(/\.(?:[cm]?[jt]s|py)$/i, '') || undefined;
}

export function resolveSymbolHintForAdvisory(
  vuln: RawOsvVuln,
  dep: ParsedRepoDependency
): OsvSymbolHint | undefined {
  const allIds = new Set(
    [vuln.id, ...(Array.isArray(vuln.aliases) ? vuln.aliases : [])]
      .filter((x): x is string => typeof x === 'string')
      .map((x) => x.trim().toUpperCase())
  );
  const depPkgLower = dep.name.toLowerCase();

  const osvSymbols = new Set<string>();
  const osvSubpaths = new Set<string>();

  if (Array.isArray(vuln.affected)) {
    for (const aff of vuln.affected) {
      if (aff.package?.ecosystem && aff.package.ecosystem !== dep.ecosystem) continue;
      if (aff.package?.name && aff.package.name.toLowerCase() !== depPkgLower) continue;
      const eco = aff.ecosystem_specific;
      if (!eco) continue;

      if (Array.isArray(eco.imports)) {
        for (const imp of eco.imports) {
          if (typeof imp?.path === 'string') {
            const sub = normalizeImportSubpath(imp.path, dep.name);
            if (sub) osvSubpaths.add(sub);
          }
          if (Array.isArray(imp?.symbols)) {
            for (const sym of imp.symbols) {
              if (typeof sym === 'string' && sym.trim()) {
                osvSymbols.add(sym.trim());
              }
            }
          }
        }
      }
      for (const extraList of [eco.symbols, eco.functions]) {
        if (Array.isArray(extraList)) {
          for (const sym of extraList) {
            if (typeof sym === 'string' && sym.trim()) {
              osvSymbols.add(sym.trim());
            }
          }
        }
      }
    }
  }

  // Match curated seeds strictly by exact advisory ID (never fall back to package+ecosystem,
  // which falsely attaches an unrelated CVE's vulnerable symbols to other advisories on the same package).
  const pkgSeeds = CURATED_SYMBOL_SEEDS.filter(
    (s) =>
      s.ecosystem === dep.ecosystem &&
      s.packageName.toLowerCase() === depPkgLower &&
      allIds.has(s.advisoryId.toUpperCase())
  );

  const seedSymbols = new Set<string>();
  const seedSubpaths = new Set<string>();
  for (const s of pkgSeeds) {
    for (const sym of s.vulnerableSymbols ?? []) seedSymbols.add(sym);
    for (const sub of s.vulnerableSubpaths ?? []) seedSubpaths.add(sub);
  }

  const mergedSymbols = [...new Set([...osvSymbols, ...seedSymbols])];
  const mergedSubpaths = [...new Set([...osvSubpaths, ...seedSubpaths])];

  if (mergedSymbols.length === 0 && mergedSubpaths.length === 0) {
    return undefined;
  }

  return {
    advisoryId: vuln.id,
    packageName: dep.name,
    ecosystem: dep.ecosystem,
    ...(mergedSymbols.length > 0 ? { vulnerableSymbols: mergedSymbols } : {}),
    ...(mergedSubpaths.length > 0 ? { vulnerableSubpaths: mergedSubpaths } : {}),
    source: osvSymbols.size > 0 || osvSubpaths.size > 0 ? 'osv-ecosystem-specific' : 'curated-seed'
  };
}

function needsVulnHydration(vuln: RawOsvVuln): boolean {
  return (
    !vuln.affected &&
    (!Array.isArray(vuln.severity) || vuln.severity.length === 0) &&
    !vuln.summary &&
    !vuln.database_specific
  );
}

async function hydrateVulnsById(
  ids: readonly string[],
  fetchFn: typeof fetch,
  timeoutMs: number,
  concurrency: number
): Promise<Map<string, RawOsvVuln>> {
  const hydrated = new Map<string, RawOsvVuln>();
  if (ids.length === 0) return hydrated;

  let cursor = 0;
  const workerCount = Math.min(Math.max(1, concurrency), ids.length);

  const workers = Array.from({ length: workerCount }, async () => {
    while (true) {
      const idx = cursor++;
      if (idx >= ids.length) break;
      const id = ids[idx]!;
      try {
        const res = await fetchFn(`${OSV_VULN_URL_PREFIX}${encodeURIComponent(id)}`, {
          method: 'GET',
          signal: AbortSignal.timeout(timeoutMs)
        });
        if (!res.ok) continue;
        const json = (await res.json()) as unknown;
        if (json && typeof json === 'object' && !Array.isArray(json) && typeof (json as RawOsvVuln).id === 'string') {
          hydrated.set(id, json as RawOsvVuln);
        }
      } catch {
        // Leave unhydrated; partial vuln record still reports the ID safely
      }
    }
  });

  await Promise.all(workers);
  return hydrated;
}

export async function queryOsvBatch(
  deps: readonly ParsedRepoDependency[],
  opts: OsvClientOptions = {}
): Promise<OsvBatchQueryResult> {
  if (deps.length === 0) {
    return { ok: true, advisories: [], queriedCount: 0 };
  }

  const fetchFn = opts.fetchFn ?? fetch;
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const concurrency = opts.maxHydrateConcurrency ?? DEFAULT_HYDRATE_CONCURRENCY;

  const rawHits: Array<{ dep: ParsedRepoDependency; vuln: RawOsvVuln }> = [];

  try {
    for (let offset = 0; offset < deps.length; offset += OSV_BATCH_SIZE) {
      const chunk = deps.slice(offset, offset + OSV_BATCH_SIZE);
      const res = await fetchFn(OSV_QUERYBATCH_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          queries: chunk.map((d) => ({
            package: { name: d.name, ecosystem: d.ecosystem },
            version: d.version
          }))
        }),
        signal: AbortSignal.timeout(timeoutMs)
      });

      if (!res.ok) {
        return {
          ok: false,
          advisories: [],
          queriedCount: deps.length,
          unavailableReason: `OSV API returned HTTP ${res.status}`
        };
      }

      let body: RawOsvBatchResponse;
      try {
        body = (await res.json()) as RawOsvBatchResponse;
      } catch {
        return {
          ok: false,
          advisories: [],
          queriedCount: deps.length,
          unavailableReason: 'OSV API returned invalid JSON'
        };
      }

      if (!body || !Array.isArray(body.results)) {
        return {
          ok: false,
          advisories: [],
          queriedCount: deps.length,
          unavailableReason: 'OSV API response missing results array'
        };
      }

      for (let i = 0; i < chunk.length; i++) {
        const dep = chunk[i]!;
        const vulns = body.results[i]?.vulns;
        if (!Array.isArray(vulns)) continue;
        for (const vuln of vulns) {
          if (!vuln || typeof vuln.id !== 'string' || !vuln.id.trim()) continue;
          rawHits.push({ dep, vuln });
        }
      }
    }
  } catch (err) {
    return {
      ok: false,
      advisories: [],
      queriedCount: deps.length,
      unavailableReason: err instanceof Error ? err.message : String(err)
    };
  }

  const idsToHydrate = [
    ...new Set(rawHits.filter((h) => needsVulnHydration(h.vuln)).map((h) => h.vuln.id))
  ];
  const hydratedMap = await hydrateVulnsById(idsToHydrate, fetchFn, timeoutMs, concurrency);

  const advisories: OsvAdvisory[] = [];
  const seenAdv = new Set<string>();

  for (const { dep, vuln: rawVuln } of rawHits) {
    const vuln = hydratedMap.get(rawVuln.id) ?? rawVuln;
    const dedupKey = `${dep.ecosystem}::${dep.name.toLowerCase()}::${dep.version}::${vuln.id}`;
    if (seenAdv.has(dedupKey)) continue;
    seenAdv.add(dedupKey);

    const aliases = Array.isArray(vuln.aliases)
      ? vuln.aliases.filter((a): a is string => typeof a === 'string' && a.trim().length > 0)
      : [];
    const allIds = [vuln.id, ...aliases];
    const cveId = allIds.find((id) => /^CVE-/i.test(id));
    const ghsaId = allIds.find((id) => /^GHSA-/i.test(id));
    const fixedIn = extractFixedInVersion(vuln, dep);
    const summary =
      vuln.summary?.trim() ||
      (vuln.details ? vuln.details.trim().replace(/\s+/g, ' ').slice(0, 140) : '') ||
      `Known vulnerability ${vuln.id}`;

    const isMalicious = isMaliciousPackageAdvisory(vuln);
    const symbolHint = resolveSymbolHintForAdvisory(vuln, dep);
    advisories.push({
      id: vuln.id,
      aliases,
      ...(cveId ? { cveId } : {}),
      ...(ghsaId ? { ghsaId } : {}),
      packageName: dep.name,
      ecosystem: dep.ecosystem,
      installedVersion: dep.version,
      sourceFile: dep.sourceFile,
      severity: resolveAdvisorySeverity(vuln),
      summary,
      ...(fixedIn ? { fixedIn } : {}),
      fixAvailable: Boolean(fixedIn),
      ...(isMalicious ? { isMaliciousPackage: true } : {}),
      ...(dep.isDevOnly ? { isDevOnly: true } : {}),
      ...(symbolHint ? { symbolHint } : {}),
      advisoryUrl: extractAdvisoryUrl(vuln)
    });
  }

  return {
    ok: true,
    advisories,
    queriedCount: deps.length
  };
}
