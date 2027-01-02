import type { AuditFinding, ProdWeldRepoAuditor } from '../../../types.js';
import { getProductionFiles } from '../../../runner/posixPathUtils.js';

const RISKY_SCRIPT_KEYS = ['preinstall', 'install', 'postinstall', 'prepublish'] as const;
const RISKY_SCRIPT_CMD_RE =
  /(?:\bcurl\b|\bwget\b|\bpowershell(?:\.exe)?\b|\biwr\b|\bInvoke-WebRequest\b|\bbash\s+-c\b|\bsh\s+-c\b|\bnode\s+-e\b|\bpython3?\s+-c\b)/i;
const UNPINNED_DEP_RE = /^(?:git\+(?:https?|ssh):\/\/|github:|gitlab:|bitbucket:|https?:\/\/)/i;
const COMMIT_SHA_PIN_RE = /#[0-9a-f]{40}$/i;
const REGISTRY_TIMEOUT_MS = 3_000;
const MAX_ONLINE_CHECKS = 40;
const REGISTRY_HEAD_CONCURRENCY = 6;

async function mapBoundedConcurrent<T, R>(
  items: readonly T[],
  concurrency: number,
  worker: (item: T, index: number) => Promise<R>
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let nextIdx = 0;
  const workerCount = Math.max(1, Math.min(concurrency, items.length));
  await Promise.all(
    Array.from({ length: workerCount }, async () => {
      while (true) {
        const i = nextIdx++;
        if (i >= items.length) break;
        results[i] = await worker(items[i]!, i);
      }
    })
  );
  return results;
}

const BENIGN_NATIVE_INSTALL_PKGS = new Set([
  'esbuild',
  'sharp',
  'playwright',
  'playwright-core',
  'better-sqlite3',
  'sqlite3',
  'canvas',
  'fsevents',
  'core-js',
  'core-js-pure',
  'electron',
  'puppeteer',
  'node-sass',
  'bcrypt',
  'argon2',
  'prisma',
  '@prisma/engines',
  '@prisma/client',
  'protobufjs',
  'unrs-resolver',
  'workerd',
  'wrangler',
  'msw',
  'husky',
  'simple-git-hooks',
  '@parcel/watcher',
  'lightningcss',
  '@swc/core',
  're2',
  'bufferutil',
  'utf-8-validate',
  'tree-sitter',
  'keytar',
  'robotjs'
]);

const TYPOSQUAT_POPULAR_PYPI = new Set([
  'requests',
  'urllib3',
  'numpy',
  'pandas',
  'fastapi',
  'uvicorn',
  'django',
  'flask',
  'pydantic',
  'sqlalchemy',
  'openai',
  'anthropic',
  'httpx',
  'pytest',
  'boto3',
  'cryptography'
]);

export interface PackageJsonLike {
  name?: string;
  scripts?: Record<string, string>;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
}

export interface SupplyChainCheckOptions {
  online?: boolean;
  fetchFn?: typeof fetch;
  timeoutMs?: number;
}

function isPinnedUrlSpec(spec: string): boolean {
  const trimmed = spec.trim();
  if (COMMIT_SHA_PIN_RE.test(trimmed)) return true;
  // Allow npm: alias or file:/workspace:/link: local refs
  return false;
}

function parsePackageJson(raw: string): PackageJsonLike | null {
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    return parsed as PackageJsonLike;
  } catch {
    return null;
  }
}

/** 1-based line of the first `"key"` occurrence in the raw manifest (falls back to line 1 when raw is known). */
function manifestKeyLine(rawText: string | undefined, key: string, section?: string): number | undefined {
  if (rawText === undefined) return undefined;
  const sectionIdx = section ? rawText.indexOf(JSON.stringify(section)) : -1;
  const keyRe = new RegExp(`${JSON.stringify(key).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*:`, 'g');
  keyRe.lastIndex = Math.max(0, sectionIdx);
  const m = keyRe.exec(rawText) ?? (sectionIdx > 0 ? ((keyRe.lastIndex = 0), keyRe.exec(rawText)) : null);
  if (!m) return 1;
  return rawText.slice(0, m.index).split('\n').length;
}

export function checkPackageJsonSupplyChainOffline(
  relPath: string,
  pkg: PackageJsonLike,
  rawText?: string
): { findings: AuditFinding[]; checksEvaluated: number } {
  const findings: AuditFinding[] = [];
  let checksEvaluated = 0;

  // 1. Suspicious lifecycle scripts
  if (pkg.scripts && typeof pkg.scripts === 'object') {
    for (const hook of RISKY_SCRIPT_KEYS) {
      const cmd = pkg.scripts[hook];
      if (typeof cmd !== 'string' || !cmd.trim()) continue;
      checksEvaluated++;
      const hit = RISKY_SCRIPT_CMD_RE.exec(cmd);
      if (hit) {
        findings.push({
          id: `risky-install-script-${relPath}-${hook}`,
          auditorId: 'supply-chain-hygiene',
          bugClass: 'risky-install-lifecycle-script',
          severity: 'P1',
          title: `Risky install lifecycle script "${hook}" in ${relPath}`,
          detail: `The "${hook}" script invokes "${hit[0]}" automatically during package install, a common supply-chain execution vector.`,
          evidence: `"${hook}": "${cmd.slice(0, 120)}"`,
          filePath: relPath,
          ...(rawText !== undefined ? { line: manifestKeyLine(rawText, hook, 'scripts') } : {}),
          recommendation: `Remove remote fetch or shell-eval commands from "${hook}" or replace with a committed, reviewed build script run explicitly.`
        });
      }
    }
  }

  // 2. Unpinned git / URL dependencies
  const depSections: ReadonlyArray<[string, Record<string, string> | undefined]> = [
    ['dependencies', pkg.dependencies],
    ['devDependencies', pkg.devDependencies],
    ['optionalDependencies', pkg.optionalDependencies]
  ];

  for (const [section, deps] of depSections) {
    if (!deps || typeof deps !== 'object') continue;
    for (const [depName, spec] of Object.entries(deps)) {
      if (typeof spec !== 'string') continue;
      checksEvaluated++;
      if (UNPINNED_DEP_RE.test(spec.trim()) && !isPinnedUrlSpec(spec)) {
        findings.push({
          id: `unpinned-url-dep-${relPath}-${section}-${depName}`,
          auditorId: 'supply-chain-hygiene',
          bugClass: 'unpinned-git-or-url-dependency',
          severity: 'P1',
          title: `Unpinned remote dependency "${depName}" in ${relPath}`,
          detail: `Dependency "${depName}" (${section}) references a mutable git/URL source without a 40-character commit SHA pin.`,
          evidence: `"${depName}": "${spec.slice(0, 120)}"`,
          filePath: relPath,
          ...(rawText !== undefined ? { line: manifestKeyLine(rawText, depName, section) } : {}),
          recommendation: 'Install from the npm registry with an exact semver range and lockfile integrity, or pin git dependencies to a full 40-char commit SHA (#<sha>).'
        });
      }
    }
  }

  return { findings, checksEvaluated };
}

export function checkLockfileTransitiveInstallScripts(
  relPath: string,
  lockJsonText: string
): { findings: AuditFinding[]; checksEvaluated: number } {
  const findings: AuditFinding[] = [];
  let checksEvaluated = 0;

  let parsed: {
    packages?: Record<string, { name?: string; version?: string; hasInstallScript?: boolean; scripts?: Record<string, string> }>;
  };
  try {
    const raw = JSON.parse(lockJsonText) as unknown;
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { findings, checksEvaluated };
    parsed = raw as typeof parsed;
  } catch {
    return { findings, checksEvaluated };
  }

  if (!parsed.packages || typeof parsed.packages !== 'object') return { findings, checksEvaluated };

  for (const [pkgKey, entry] of Object.entries(parsed.packages)) {
    if (!pkgKey || !entry || typeof entry !== 'object') continue;
    const nmMarker = 'node_modules/';
    const nmIdx = pkgKey.lastIndexOf(nmMarker);
    const derivedName = nmIdx >= 0 ? pkgKey.slice(nmIdx + nmMarker.length) : pkgKey;
    const pkgName = (entry.name || derivedName).trim();
    if (!pkgName) continue;

    // Check explicit risky scripts inside lockfile entry if present
    if (entry.scripts && typeof entry.scripts === 'object') {
      for (const hook of RISKY_SCRIPT_KEYS) {
        const cmd = entry.scripts[hook];
        if (typeof cmd !== 'string') continue;
        checksEvaluated++;
        const hit = RISKY_SCRIPT_CMD_RE.exec(cmd);
        if (hit) {
          findings.push({
            id: `transitive-install-script-${relPath}-${pkgName}-${hook}`,
            auditorId: 'supply-chain-hygiene',
            bugClass: 'risky-install-lifecycle-script',
            severity: 'P0',
            title: `Risky transitive install script "${hook}" in "${pkgName}" (${relPath})`,
            detail: `Transitive package "${pkgName}@${entry.version ?? '?'}" defines a "${hook}" script invoking "${hit[0]}", a classic npm supply-chain compromise pattern.`,
            evidence: `${pkgName} -> "${hook}": "${cmd.slice(0, 120)}"`,
            filePath: relPath,
            recommendation: `Audit or remove "${pkgName}" and run npm ci --ignore-scripts where feasible.`
          });
        }
      }
    } else if (entry.hasInstallScript === true && !BENIGN_NATIVE_INSTALL_PKGS.has(pkgName)) {
      checksEvaluated++;
      // Flag unknown/non-allowlisted transitive packages with opaque install scripts as P2 advisory (doesn't false-fail common build chains)
      if (/^(?:@[a-z0-9-]+\/)?[a-z0-9-]+(?:setup|loader|helper|util|install|patch|fix)[0-9]*$/i.test(pkgName)) {
        findings.push({
          id: `transitive-has-install-script-${relPath}-${pkgName}`,
          auditorId: 'supply-chain-hygiene',
          bugClass: 'risky-install-lifecycle-script',
          severity: 'P2',
          title: `Unverified transitive install script in "${pkgName}" (${relPath})`,
          detail: `Transitive dependency "${pkgName}@${entry.version ?? '?'}" declares hasInstallScript=true in ${relPath}.`,
          evidence: `${pkgName}@${entry.version ?? '?'} (hasInstallScript: true)`,
          filePath: relPath,
          recommendation: `Verify "${pkgName}" install lifecycle script is legitimate or run installs with --ignore-scripts.`
        });
      }
    }
  }

  return { findings, checksEvaluated };
}

export async function checkHallucinatedPypiDependenciesOnline(
  relPath: string,
  text: string,
  opts: SupplyChainCheckOptions = {}
): Promise<{ findings: AuditFinding[]; checksEvaluated: number }> {
  const fetchFn = opts.fetchFn ?? fetch;
  const timeoutMs = opts.timeoutMs ?? REGISTRY_TIMEOUT_MS;
  const findings: AuditFinding[] = [];
  let checksEvaluated = 0;

  const pkgNames = new Set<string>();
  const base = relPath.split('/').pop()?.toLowerCase() ?? '';
  if (/^requirements.*\.txt$/i.test(base)) {
    for (const rawLine of text.split(/\r?\n/)) {
      const clean = rawLine.replace(/#.*$/, '').trim();
      if (!clean || clean.startsWith('-')) continue;
      const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(clean);
      if (m?.[1]) pkgNames.add(m[1].toLowerCase());
    }
  } else if (base === 'pyproject.toml') {
    for (const m of text.matchAll(/["']([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(?:==|>=|<=|~=|!=|<|>)[^"']+["']/g)) {
      if (m[1]) pkgNames.add(m[1].toLowerCase());
    }
  }

  const candidates = [...pkgNames].filter((n) => !TYPOSQUAT_POPULAR_PYPI.has(n)).slice(0, MAX_ONLINE_CHECKS);
  checksEvaluated = candidates.length;
  const perCandidate = await mapBoundedConcurrent(
    candidates,
    REGISTRY_HEAD_CONCURRENCY,
    async (depName): Promise<AuditFinding | null> => {
      const registryUrl = `https://pypi.org/pypi/${encodeURIComponent(depName)}/json`;
      try {
        const signal =
          typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
            ? AbortSignal.timeout(timeoutMs)
            : undefined;
        const res = await fetchFn(registryUrl, {
          method: 'HEAD',
          ...(signal ? { signal } : {})
        });
        if (res.status === 404) {
          return {
            id: `hallucinated-pypi-dep-${relPath}-${depName}`,
            auditorId: 'supply-chain-hygiene',
            bugClass: 'hallucinated-dependency-package',
            severity: 'P0',
            title: `Unpublished or hallucinated PyPI dependency "${depName}" in ${relPath}`,
            detail: `PyPI returned HTTP 404 for "${depName}". AI-hallucinated or non-existent PyPI packages are prime slopsquatting targets.`,
            evidence: `HEAD ${registryUrl} -> HTTP 404`,
            filePath: relPath,
            recommendation: `Verify the exact PyPI package name or remove "${depName}" from ${relPath}.`
          };
        }
      } catch {
        // Transient network error never triggers a false P0 failure
      }
      return null;
    }
  );
  for (const finding of perCandidate) {
    if (finding) findings.push(finding);
  }

  return { findings, checksEvaluated };
}

export async function checkHallucinatedDependenciesOnline(
  relPath: string,
  pkg: PackageJsonLike,
  opts: SupplyChainCheckOptions = {}
): Promise<{ findings: AuditFinding[]; checksEvaluated: number; skippedReason?: string }> {
  const deps = pkg.dependencies;
  if (!deps || typeof deps !== 'object') {
    return { findings: [], checksEvaluated: 0 };
  }

  const fetchFn = opts.fetchFn ?? fetch;
  const timeoutMs = opts.timeoutMs ?? REGISTRY_TIMEOUT_MS;
  const findings: AuditFinding[] = [];
  let checksEvaluated = 0;

  const entries = Object.entries(deps)
    .filter(([name, spec]) => {
      if (typeof spec !== 'string') return false;
      const trimmed = spec.trim();
      if (/^(?:file:|workspace:|link:|portal:|git\+|github:|gitlab:|bitbucket:|https?:\/\/|npm:)/i.test(trimmed)) {
        return false;
      }
      return /^(?:@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/i.test(name);
    })
    .slice(0, MAX_ONLINE_CHECKS);

  checksEvaluated = entries.length;
  const perEntry = await mapBoundedConcurrent(
    entries,
    REGISTRY_HEAD_CONCURRENCY,
    async ([depName, spec]): Promise<AuditFinding | null> => {
      const encoded = depName.startsWith('@')
        ? `@${encodeURIComponent(depName.slice(1))}`
        : encodeURIComponent(depName);
      const registryUrl = `https://registry.npmjs.org/${encoded}`;

      try {
        const signal =
          typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
            ? AbortSignal.timeout(timeoutMs)
            : undefined;
        const res = await fetchFn(registryUrl, {
          method: 'HEAD',
          ...(signal ? { signal } : {})
        });
        if (res.status === 404) {
          return {
            id: `hallucinated-dep-${relPath}-${depName}`,
            auditorId: 'supply-chain-hygiene',
            bugClass: 'hallucinated-dependency-package',
            severity: 'P0',
            title: `Unpublished or hallucinated npm dependency "${depName}" in ${relPath}`,
            detail: `The npm registry returned HTTP 404 for "${depName}" (${spec}). AI-invented or deleted package names are high-risk slopsquatting targets.`,
            evidence: `HEAD ${registryUrl} -> HTTP 404`,
            filePath: relPath,
            recommendation: `Verify the exact package name or remove "${depName}" from dependencies before installing in CI or production.`
          };
        }
      } catch {
        // Transient network error never triggers a false P0 failure
      }
      return null;
    }
  );
  for (const finding of perEntry) {
    if (finding) findings.push(finding);
  }

  return { findings, checksEvaluated };
}

export function createSupplyChainHygieneChecks(opts?: SupplyChainCheckOptions): ProdWeldRepoAuditor {
  return {
    id: 'supply-chain-hygiene',
    scope: 'repo',
    tier: 'push',
    displayName: 'ArcLink — Supply-Chain Lifecycle & Hallucinated Package Auditor',
    description: 'Detects risky npm install lifecycle hooks, unpinned git/URL dependencies, and (with --online) AI-hallucinated non-existent npm packages.',
    bugClasses: [
      'risky-install-lifecycle-script',
      'unpinned-git-or-url-dependency',
      'hallucinated-dependency-package'
    ],
    async run(ctx) {
      const findings: AuditFinding[] = [];
      let checksEvaluated = 0;

      const pkgFiles = getProductionFiles(ctx).filter((f) => {
        const base = f.relPath.split('/').pop()?.toLowerCase();
        return base === 'package.json';
      });
      const lockFiles = getProductionFiles(ctx).filter((f) => {
        const base = f.relPath.split('/').pop()?.toLowerCase();
        return base === 'package-lock.json';
      });
      const pythonDepFiles = getProductionFiles(ctx).filter((f) => {
        const base = f.relPath.split('/').pop()?.toLowerCase() ?? '';
        return base === 'pyproject.toml' || /^requirements(?:[-_.][^/]*)?\.txt$/i.test(base);
      });

      if (pkgFiles.length === 0 && lockFiles.length === 0 && pythonDepFiles.length === 0) {
        return {
          status: 'SKIP_WITH_REASON',
          checksEvaluated: 0,
          skipReason: 'No package.json, package-lock.json, or Python dependency manifests found in repository.',
          findings: []
        };
      }

      for (const file of pkgFiles) {
        const rawManifest = file.readText();
        const pkg = parsePackageJson(rawManifest);
        if (!pkg) continue;
        checksEvaluated++;

        const offline = checkPackageJsonSupplyChainOffline(file.relPath, pkg, rawManifest);
        findings.push(...offline.findings);
        checksEvaluated += offline.checksEvaluated;

        if (ctx.online) {
          const online = await checkHallucinatedDependenciesOnline(file.relPath, pkg, opts);
          findings.push(...online.findings);
          checksEvaluated += online.checksEvaluated;
        }
      }

      for (const lockFile of lockFiles) {
        const text = lockFile.readText();
        if (!text) continue;
        checksEvaluated++;
        const lockRes = checkLockfileTransitiveInstallScripts(lockFile.relPath, text);
        findings.push(...lockRes.findings);
        checksEvaluated += lockRes.checksEvaluated;
      }

      if (ctx.online) {
        for (const pyFile of pythonDepFiles) {
          const text = pyFile.readText();
          if (!text) continue;
          checksEvaluated++;
          const pyRes = await checkHallucinatedPypiDependenciesOnline(pyFile.relPath, text, opts);
          findings.push(...pyRes.findings);
          checksEvaluated += pyRes.checksEvaluated;
        }
      }

      const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
      return {
        status: hasFail ? 'FAIL' : 'PASS',
        checksEvaluated: Math.max(checksEvaluated, 1),
        findings
      };
    }
  };
}

export const supplyChainHygieneChecks: ProdWeldRepoAuditor = createSupplyChainHygieneChecks();
