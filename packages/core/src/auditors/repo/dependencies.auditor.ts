import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import type { AuditFinding, FindingSeverity, ProdWeldRepoAuditor } from '../../types.js';
import {
  checkHallucinatedDependenciesOnline,
  checkHallucinatedPypiDependenciesOnline,
  checkLockfileTransitiveInstallScripts,
  checkPackageJsonSupplyChainOffline,
  createSupplyChainHygieneChecks,
  supplyChainHygieneChecks,
  type PackageJsonLike,
  type SupplyChainCheckOptions
} from './checks/supplyChainHygieneChecks.js';
import { mergeRepoAuditorOutputs } from './mergedAuditorHelper.js';

export {
  checkHallucinatedDependenciesOnline,
  checkHallucinatedPypiDependenciesOnline,
  checkLockfileTransitiveInstallScripts,
  checkPackageJsonSupplyChainOffline,
  type PackageJsonLike,
  type SupplyChainCheckOptions
};
import {
  applyCisaKevEscalation,
  fetchCisaKevCatalog,
  type CisaKevCatalogResult
} from '../../feeds/cisaKevClient.js';
import {
  parseRepoDependencies,
  queryOsvBatch,
  type OsvAdvisory,
  type OsvQueryRunner
} from '../../feeds/osvAdvisoryClient.js';

export type CisaKevRunner = () => Promise<CisaKevCatalogResult>;

const LOCKFILES = ['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lockb', 'bun.lock'];
const NPM_AUDIT_TIMEOUT_MS = 20_000;
const NPM_AUDIT_MAX_BUFFER = 10 * 1024 * 1024;

export interface NpmAuditExecResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
  error?: {
    message: string;
    code?: string | number;
    killed?: boolean;
  };
}

export type NpmAuditRunner = (repoRoot: string) => Promise<NpmAuditExecResult>;

interface NpmAuditViaAdvisory {
  source?: number | string;
  name?: string;
  title?: string;
  url?: string;
  severity?: string;
  range?: string;
}

interface NpmAuditV2Vulnerability {
  name?: string;
  severity?: string;
  via?: unknown[];
  range?: string;
  fixAvailable?: unknown;
}

interface NpmAuditV1Advisory {
  id?: number | string;
  module_name?: string;
  severity?: string;
  title?: string;
  url?: string;
  vulnerable_versions?: string;
}

interface NpmAuditJsonReport {
  auditReportVersion?: number;
  vulnerabilities?: Record<string, NpmAuditV2Vulnerability>;
  advisories?: Record<string, NpmAuditV1Advisory>;
  error?: {
    code?: string;
    summary?: string;
    detail?: string;
  };
}

function defaultRunNpmAudit(repoRoot: string): Promise<NpmAuditExecResult> {
  return new Promise((resolve) => {
    const command = process.platform === 'win32' ? 'cmd.exe' : 'npm';
    const args =
      process.platform === 'win32'
        ? ['/d', '/s', '/c', 'npm.cmd', 'audit', '--json']
        : ['audit', '--json'];

    execFile(
      command,
      args,
      {
        cwd: repoRoot,
        timeout: NPM_AUDIT_TIMEOUT_MS,
        maxBuffer: NPM_AUDIT_MAX_BUFFER,
        windowsHide: true
      },
      (err, stdout, stderr) => {
        const execErr = err as (NodeJS.ErrnoException & { killed?: boolean; code?: string | number }) | null;
        const exitCode = execErr
          ? typeof execErr.code === 'number'
            ? execErr.code
            : null
          : 0;
        resolve({
          exitCode,
          stdout: typeof stdout === 'string' ? stdout : String(stdout ?? ''),
          stderr: typeof stderr === 'string' ? stderr : String(stderr ?? ''),
          ...(execErr
            ? {
                error: {
                  message: execErr.message,
                  ...(execErr.code !== undefined ? { code: execErr.code } : {}),
                  ...(execErr.killed !== undefined ? { killed: execErr.killed } : {})
                }
              }
            : {})
        });
      }
    );
  });
}

function mapNpmSeverity(severity: string | undefined): FindingSeverity | undefined {
  switch ((severity ?? '').toLowerCase()) {
    case 'critical':
      return 'P0';
    case 'high':
      return 'P1';
    case 'moderate':
      return 'P2';
    default:
      return undefined;
  }
}

function sanitizePackageId(pkgName: string): string {
  return pkgName.replace(/[^a-z0-9._-]+/gi, '-').replace(/^-+|-+$/g, '') || 'unknown';
}

function isAdvisoryObject(v: unknown): v is NpmAuditViaAdvisory {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function buildUnavailableFinding(auditRes: NpmAuditExecResult, parsedError?: NpmAuditJsonReport['error']): AuditFinding {
  const details: string[] = [];
  if (parsedError?.code) details.push(`npmCode=${parsedError.code}`);
  if (parsedError?.summary) details.push(`summary=${parsedError.summary}`);
  if (auditRes.error?.code !== undefined) details.push(`execCode=${String(auditRes.error.code)}`);
  if (auditRes.error?.killed) details.push('killed=true');
  if (auditRes.exitCode !== null) details.push(`exitCode=${auditRes.exitCode}`);
  const stderrSnippet = auditRes.stderr.trim().slice(0, 240);
  if (stderrSnippet) details.push(`stderr=${stderrSnippet}`);
  if (details.length === 0 && auditRes.error?.message) {
    details.push(`error=${auditRes.error.message}`);
  }

  const evidence = details.join('; ') || 'npm audit --json returned no valid audit report';
  return {
    id: 'deps-cve-audit-unavailable',
    auditorId: 'dependencies',
    bugClass: 'known-dependency-cve',
    severity: 'P2',
    title: 'Live npm CVE audit unavailable (offline, blocked, or timed out)',
    detail:
      'Live dependency vulnerability lookup could not complete because the npm registry was unreachable, blocked, timed out, or returned invalid JSON.',
    evidence,
    filePath: 'package-lock.json',
    recommendation:
      'Verify network/npm registry access and re-run with --online, or run "npm audit --json" manually before release.'
  };
}

function extractFindingsFromNpmReport(report: NpmAuditJsonReport): AuditFinding[] {
  const findings: AuditFinding[] = [];

  if (report.vulnerabilities && typeof report.vulnerabilities === 'object') {
    const vulns = report.vulnerabilities;
    for (const [key, entry] of Object.entries(vulns)) {
      if (!entry || typeof entry !== 'object') continue;

      // Skip transitive ancestor entries that only point to other entries in `vulnerabilities`
      if (
        Array.isArray(entry.via) &&
        entry.via.length > 0 &&
        entry.via.every((v) => typeof v === 'string' && v in vulns)
      ) {
        continue;
      }

      const severity = mapNpmSeverity(entry.severity);
      if (!severity) continue;

      const pkgName = entry.name?.trim() || key;
      const advisoryObjs = Array.isArray(entry.via) ? entry.via.filter(isAdvisoryObject) : [];
      const titles = advisoryObjs.map((a) => a.title?.trim()).filter((t): t is string => Boolean(t));
      const urls = advisoryObjs.map((a) => a.url?.trim()).filter((u): u is string => Boolean(u));
      const ranges = advisoryObjs
        .map((a) => a.range?.trim())
        .filter((r): r is string => Boolean(r));
      const rangeText = ranges[0] ?? entry.range ?? 'affected range';
      const advisoryTitle = titles[0];
      const rawLevel = (entry.severity ?? 'unknown').toLowerCase();

      findings.push({
        id: `deps-cve-${sanitizePackageId(pkgName)}`,
        auditorId: 'dependencies',
        bugClass: 'known-dependency-cve',
        severity,
        title: advisoryTitle
          ? `${rawLevel.toUpperCase()} CVE in "${pkgName}": ${advisoryTitle}`
          : `${rawLevel.toUpperCase()} vulnerability in "${pkgName}"`,
        detail: `npm audit reported a ${rawLevel} vulnerability in "${pkgName}" (${rangeText}).`,
        evidence: [
          `package=${pkgName}`,
          `severity=${rawLevel}`,
          `range=${rangeText}`,
          ...(urls.length > 0 ? [`advisory=${urls[0]}`] : [])
        ].join(', '),
        filePath: 'package-lock.json',
        recommendation: entry.fixAvailable
          ? `Upgrade "${pkgName}" (or run "npm audit fix") and verify tests pass.`
          : `Upgrade or replace "${pkgName}" to a patched version and re-run "npm audit".`
      });
    }
    return findings;
  }

  if (report.advisories && typeof report.advisories === 'object') {
    const sevRank: Record<FindingSeverity, number> = { P0: 3, P1: 2, P2: 1 };
    const byPkg = new Map<string, { severity: FindingSeverity; adv: NpmAuditV1Advisory; rawLevel: string }>();

    for (const adv of Object.values(report.advisories)) {
      if (!adv || typeof adv !== 'object') continue;
      const severity = mapNpmSeverity(adv.severity);
      if (!severity) continue;
      const pkgName = adv.module_name?.trim() || String(adv.id ?? 'unknown');
      const rawLevel = (adv.severity ?? 'unknown').toLowerCase();
      const prev = byPkg.get(pkgName);
      if (!prev || sevRank[severity] > sevRank[prev.severity]) {
        byPkg.set(pkgName, { severity, adv, rawLevel });
      }
    }

    for (const [pkgName, { severity, adv, rawLevel }] of byPkg.entries()) {
      const rangeText = adv.vulnerable_versions ?? 'affected range';
      findings.push({
        id: `deps-cve-${sanitizePackageId(pkgName)}`,
        auditorId: 'dependencies',
        bugClass: 'known-dependency-cve',
        severity,
        title: adv.title
          ? `${rawLevel.toUpperCase()} CVE in "${pkgName}": ${adv.title}`
          : `${rawLevel.toUpperCase()} vulnerability in "${pkgName}"`,
        detail: `npm audit reported a ${rawLevel} vulnerability in "${pkgName}" (${rangeText}).`,
        evidence: [
          `package=${pkgName}`,
          `severity=${rawLevel}`,
          `range=${rangeText}`,
          ...(adv.url ? [`advisory=${adv.url}`] : [])
        ].join(', '),
        filePath: 'package-lock.json',
        recommendation: `Upgrade "${pkgName}" to a non-vulnerable release and re-run "npm audit".`
      });
    }
  }

  return findings;
}

const SEV_RANK: Record<FindingSeverity, number> = { P0: 3, P1: 2, P2: 1 };

function buildOsvUnavailableFinding(sourceFile: string, reason?: string): AuditFinding {
  return {
    id: 'deps-cve-osv-unavailable',
    auditorId: 'dependencies',
    bugClass: 'known-dependency-cve',
    severity: 'P2',
    title: 'Live OSV.dev CVE lookup unavailable (offline, blocked, or timed out)',
    detail:
      'OSV.dev batch vulnerability lookup could not complete because api.osv.dev was unreachable, blocked, timed out, or returned invalid JSON.',
    evidence: reason ? `osv=${reason}` : 'OSV.dev querybatch unavailable',
    filePath: sourceFile,
    recommendation:
      'Verify network access to https://api.osv.dev and re-run with --online before release.'
  };
}

function buildKevUnavailableFinding(sourceFile: string, reason?: string): AuditFinding {
  return {
    id: 'deps-cve-kev-unavailable',
    auditorId: 'dependencies',
    bugClass: 'known-dependency-cve',
    severity: 'P2',
    title: 'CISA KEV active-exploit feed unavailable (fail-open warning)',
    detail:
      'OSV.dev advisory lookup succeeded, but the CISA Known Exploited Vulnerabilities (KEV) catalog could not be fetched; actively exploited CVEs could not be escalated.',
    evidence: reason ?? 'unavailable',
    filePath: sourceFile,
    recommendation:
      'Verify network access to the CISA KEV feed and re-run with --online before release.'
  };
}

function buildOsvFinding(adv: OsvAdvisory & { activelyExploited?: boolean }): AuditFinding {
  const malId = [adv.id, ...adv.aliases].find((id) => /^MAL-/i.test(id));
  const isMalicious = Boolean(adv.isMaliciousPackage || malId);
  const advLabel = isMalicious && malId ? malId : (adv.cveId ?? adv.ghsaId ?? adv.id);
  const safeFixedIn = adv.fixAvailable ? adv.fixedIn : undefined;
  const unpatchedTag = adv.fixAvailable ? '' : ' (unpatched — no fix available)';
  const kevTag = adv.activelyExploited ? ' [CISA KEV ACTIVE EXPLOIT]' : '';
  const malTag = isMalicious ? ' [MALICIOUS PACKAGE]' : '';
  const evidenceParts = [
    `package=${adv.packageName}`,
    `ecosystem=${adv.ecosystem}`,
    `version=${adv.installedVersion}`,
    `advisory=${advLabel}`,
    `fixAvailable=${String(adv.fixAvailable)}`,
    ...(adv.activelyExploited ? ['activelyExploited=true'] : []),
    ...(isMalicious ? ['isMaliciousPackage=true'] : []),
    ...(safeFixedIn ? [`fixedIn=${safeFixedIn}`] : []),
    `url=${adv.advisoryUrl}`
  ];

  return {
    id: `deps-cve-osv-${sanitizePackageId(adv.packageName)}-${sanitizePackageId(advLabel)}`,
    auditorId: 'dependencies',
    bugClass: 'known-dependency-cve',
    severity: isMalicious || adv.activelyExploited ? 'P0' : adv.severity,
    title: `${advLabel} in "${adv.packageName}@${adv.installedVersion}"${malTag}${kevTag}${unpatchedTag}: ${adv.summary}`,
    detail: adv.fixAvailable
      ? `OSV.dev reported a ${isMalicious ? 'P0 (OpenSSF Malicious Package)' : adv.activelyExploited ? 'P0 (CISA KEV actively exploited)' : adv.severity} vulnerability (${[adv.id, ...adv.aliases].join(', ')}) in ${adv.ecosystem} package "${adv.packageName}@${adv.installedVersion}" (${adv.sourceFile}). Fixed in ${safeFixedIn ?? 'unknown'}.`
      : `OSV.dev reported a ${isMalicious ? 'P0 (OpenSSF Malicious Package)' : adv.activelyExploited ? 'P0 (CISA KEV actively exploited)' : adv.severity} vulnerability (${[adv.id, ...adv.aliases].join(', ')}) in ${adv.ecosystem} package "${adv.packageName}@${adv.installedVersion}" (${adv.sourceFile}) with fixAvailable=false (no patched version released yet).`,
    evidence: evidenceParts.join(', '),
    filePath: adv.sourceFile,
    recommendation:
      isMalicious
        ? `Remove malicious package "${adv.packageName}" (${advLabel}) immediately, rotate all credentials exposed to build/runtime environments, and audit lockfile integrity (${adv.advisoryUrl}).`
        : adv.fixAvailable && safeFixedIn
          ? `Upgrade "${adv.packageName}" in ${adv.sourceFile} to >= ${safeFixedIn} (${adv.advisoryUrl}).`
          : `No patched release is available yet for "${adv.packageName}" (${advLabel}). Apply a compensating control / virtual patch immediately (${adv.advisoryUrl}).`,
    fixAvailable: adv.fixAvailable,
    ...(adv.activelyExploited ? { activelyExploited: true } : {}),
    ...(isMalicious ? { isMaliciousPackage: true } : {}),
    ...(safeFixedIn ? { fixedIn: safeFixedIn } : {})
  };
}

export function createDependenciesAuditor(deps?: {
  runNpmAudit?: NpmAuditRunner;
  queryOsv?: OsvQueryRunner;
  fetchKev?: CisaKevRunner;
  supplyChainFetchFn?: SupplyChainCheckOptions['fetchFn'];
}): ProdWeldRepoAuditor {
  const runNpmAudit = deps?.runNpmAudit ?? defaultRunNpmAudit;
  const queryOsv = deps?.queryOsv ?? queryOsvBatch;
  const fetchKev = deps?.fetchKev ?? (() => fetchCisaKevCatalog());
  const supplyChecks = deps?.supplyChainFetchFn
    ? createSupplyChainHygieneChecks({ fetchFn: deps.supplyChainFetchFn })
    : supplyChainHygieneChecks;

  return {
    id: 'dependencies',
    scope: 'repo',
    tier: 'push',
    displayName: 'WeldSupply — Dependencies, Lockfile, CVE & CI Gate Auditor',
    description:
      'Verifies deterministic lockfiles, pinned dependency ranges, an automated GitHub Actions CI gate, and optional live npm + OSV.dev CVE audits.',
    bugClasses: [
      'missing-lockfile',
      'unpinned-dependency',
      'missing-ci-gate',
      'known-dependency-cve',
      ...supplyChainHygieneChecks.bugClasses
    ],
    async run(ctx) {
      const findings: AuditFinding[] = [];
      let checksEvaluated = 0;

      const pkgFile = ctx.files.find((f) => f.relPath === 'package.json');
      if (pkgFile) {
        checksEvaluated++;
        const hasLock = ctx.files.some((f) => LOCKFILES.includes(f.relPath));
        if (!hasLock) {
          findings.push({
            id: 'deps-missing-lockfile',
            auditorId: 'dependencies',
            bugClass: 'missing-lockfile',
            severity: 'P1',
            title: 'Missing package lockfile',
            detail: 'Without a lockfile (package-lock.json / pnpm-lock.yaml / yarn.lock), installs are non-deterministic and can break silently in production.',
            evidence: 'No lockfile detected alongside package.json',
            filePath: 'package.json',
            recommendation: 'Run your package manager install and commit the generated lockfile.'
          });
        }

        checksEvaluated++;
        try {
          const pkgText = pkgFile.readText();
          const pkg = JSON.parse(pkgText) as {
            dependencies?: Record<string, string>;
            devDependencies?: Record<string, string>;
          };
          const allDeps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
          const findDepLine = (depName: string): number => {
            const escaped = depName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
            const m = new RegExp(`"${escaped}"\\s*:`).exec(pkgText);
            if (!m) return 1;
            let line = 1;
            for (let i = 0; i < m.index; i++) {
              if (pkgText.charCodeAt(i) === 10) line++;
            }
            return line;
          };
          for (const [name, version] of Object.entries(allDeps)) {
            if (version === '*' || version === 'latest' || version.trim() === '') {
              findings.push({
                id: `deps-unpinned-${name}`,
                auditorId: 'dependencies',
                bugClass: 'unpinned-dependency',
                severity: 'P1',
                title: `Unpinned dependency range: ${name}@${version}`,
                detail: 'Using "*" or "latest" pulls breaking updates unpredictably during deploys.',
                evidence: `"${name}": "${version}"`,
                filePath: 'package.json',
                line: findDepLine(name),
                recommendation: `Pin "${name}" to an explicit semver version range.`
              });
            }
          }
        } catch {
          findings.push({
            id: 'deps-invalid-pkg-json',
            auditorId: 'dependencies',
            bugClass: 'unpinned-dependency',
            severity: 'P0',
            title: 'Invalid package.json',
            detail: 'package.json failed to parse as valid JSON.',
            evidence: 'JSON.parse failed',
            filePath: 'package.json',
            recommendation: 'Fix syntax errors in package.json.'
          });
        }
      }

      const hasRootGit = (() => {
        try {
          return fs.existsSync(path.join(ctx.repoRoot, '.git'));
        } catch {
          return false;
        }
      })();
      const isStandaloneNonGitFolder = !hasRootGit && !pkgFile;
      const skippedBugClasses: string[] = [];

      if (!isStandaloneNonGitFolder) {
        checksEvaluated++;
        const hasCi = ctx.files.some(
          (f) => f.relPath.startsWith('.github/workflows/') && (f.relPath.endsWith('.yml') || f.relPath.endsWith('.yaml'))
        );
        if (!hasCi) {
          findings.push({
            id: 'deps-missing-ci-gate',
            auditorId: 'dependencies',
            bugClass: 'missing-ci-gate',
            severity: 'P1',
            title: 'Missing automated GitHub Actions CI gate',
            detail: 'No workflow exists under .github/workflows/ to block broken pull requests before deploy.',
            evidence: '0 workflow files found under .github/workflows/',
            recommendation: 'Install the ProdWeld pre-deploy CI workflow so regressions fail automatically on every push/PR.'
          });
        }
      } else {
        skippedBugClasses.push('missing-ci-gate');
      }

      const hasPackageLock = ctx.files.some((f) => f.relPath === 'package-lock.json');
      if (ctx.online === true) {
        let npmAuditSucceeded = false;
        let npmUnavailableEmitted = false;
        const npmFindingByPkg = new Map<string, AuditFinding>();
        const npmOriginalEvidenceByFinding = new Map<AuditFinding, string>();
        const mergedNpmFindings = new Set<AuditFinding>();

        const parsedDeps = parseRepoDependencies(ctx.files);
        if (hasPackageLock) checksEvaluated++;
        if (parsedDeps.length > 0) checksEvaluated++;

        // Overlap I/O-bound npm audit, OSV.dev batch query, and CISA KEV catalog fetch concurrently,
        // then process results in deterministic order (npm audit first, then OSV/KEV merge).
        const [auditRes, osvRes, kevRes] = await Promise.all([
          hasPackageLock ? runNpmAudit(ctx.repoRoot) : Promise.resolve(null),
          parsedDeps.length > 0 ? queryOsv(parsedDeps) : Promise.resolve(null),
          parsedDeps.length > 0
            ? fetchKev().catch((): CisaKevCatalogResult => ({
                ok: false,
                cveIds: new Set(),
                unavailableReason: 'CISA KEV fetch threw unexpectedly'
              }))
            : Promise.resolve(null)
        ]);

        if (auditRes) {
          const trimmedStdout = auditRes.stdout.trim();
          let parsed: NpmAuditJsonReport | undefined;

          if (trimmedStdout.length > 0) {
            try {
              const candidate = JSON.parse(trimmedStdout) as unknown;
              if (candidate && typeof candidate === 'object' && !Array.isArray(candidate)) {
                parsed = candidate as NpmAuditJsonReport;
              }
            } catch {
              parsed = undefined;
            }
          }

          if (!parsed) {
            findings.push(buildUnavailableFinding(auditRes));
            npmUnavailableEmitted = true;
          } else if (parsed.error && !parsed.vulnerabilities && !parsed.advisories) {
            findings.push(buildUnavailableFinding(auditRes, parsed.error));
            npmUnavailableEmitted = true;
          } else if (!parsed.vulnerabilities && !parsed.advisories) {
            findings.push(buildUnavailableFinding(auditRes));
            npmUnavailableEmitted = true;
          } else {
            npmAuditSucceeded = true;
            const npmFindings = extractFindingsFromNpmReport(parsed);
            for (const nf of npmFindings) {
              findings.push(nf);
              const pkgMatch = /(?:^|,\s*)package=([^,]+)/.exec(nf.evidence);
              if (pkgMatch && pkgMatch[1]) {
                npmFindingByPkg.set(pkgMatch[1].trim().toLowerCase(), nf);
                npmOriginalEvidenceByFinding.set(nf, nf.evidence.toLowerCase());
              }
            }
          }
        }

        if (parsedDeps.length > 0 && osvRes && kevRes) {
          if (osvRes.ok) {
            const escalated = kevRes.ok
              ? applyCisaKevEscalation(osvRes.advisories, kevRes.cveIds).advisories
              : osvRes.advisories.map((a) => ({ ...a, activelyExploited: false }));
            const seenOsvTokensByPkg = new Map<string, Set<string>>();
            for (const adv of escalated) {
              const pkgKey = `${adv.ecosystem}::${adv.packageName.toLowerCase()}`;
              const allIds = [adv.id, ...adv.aliases].map((id) => id.toLowerCase());

              if (adv.ecosystem === 'npm') {
                const existingNpm = npmFindingByPkg.get(adv.packageName.toLowerCase());
                if (existingNpm && !mergedNpmFindings.has(existingNpm)) {
                  const originalEvidence =
                    npmOriginalEvidenceByFinding.get(existingNpm) ?? existingNpm.evidence.toLowerCase();
                  const matchesSameAdvisory = allIds.some(
                    (id) => id.length > 0 && originalEvidence.includes(id)
                  );
                  const hasMetadataConflict =
                    (existingNpm.fixAvailable !== undefined &&
                      existingNpm.fixAvailable !== adv.fixAvailable) ||
                    (existingNpm.activelyExploited === true && !adv.activelyExploited) ||
                    (adv.activelyExploited === true && existingNpm.activelyExploited === false);

                  if (matchesSameAdvisory && !hasMetadataConflict) {
                    mergedNpmFindings.add(existingNpm);
                    if (SEV_RANK[adv.severity] > SEV_RANK[existingNpm.severity]) {
                      existingNpm.severity = adv.severity;
                    }
                    if (adv.activelyExploited) {
                      existingNpm.severity = 'P0';
                      existingNpm.activelyExploited = true;
                    }
                    if (adv.isMaliciousPackage) {
                      existingNpm.severity = 'P0';
                      existingNpm.isMaliciousPackage = true;
                    }
                    existingNpm.fixAvailable = adv.fixAvailable;
                    const safeFixedIn = adv.fixAvailable ? adv.fixedIn : undefined;
                    if (adv.fixAvailable === false) {
                      delete existingNpm.fixedIn;
                    } else if (safeFixedIn) {
                      existingNpm.fixedIn = safeFixedIn;
                    }
                    const advLabel = adv.cveId ?? adv.ghsaId ?? adv.id;
                    if (!existingNpm.evidence.toLowerCase().includes(advLabel.toLowerCase())) {
                      existingNpm.evidence = `${existingNpm.evidence}, osv=${advLabel}, fixAvailable=${String(adv.fixAvailable)}${adv.activelyExploited ? ', activelyExploited=true' : ''}${safeFixedIn ? `, fixedIn=${safeFixedIn}` : ''}`;
                    }
                    let seenTokens = seenOsvTokensByPkg.get(pkgKey);
                    if (!seenTokens) {
                      seenTokens = new Set<string>();
                      seenOsvTokensByPkg.set(pkgKey, seenTokens);
                    }
                    for (const id of allIds) {
                      seenTokens.add(id);
                    }
                    continue;
                  }
                }
              }

              let seenTokens = seenOsvTokensByPkg.get(pkgKey);
              if (!seenTokens) {
                seenTokens = new Set<string>();
                seenOsvTokensByPkg.set(pkgKey, seenTokens);
              }
              if (allIds.some((id) => seenTokens.has(id))) {
                continue;
              }
              for (const id of allIds) {
                seenTokens.add(id);
              }

              findings.push(buildOsvFinding(adv));
            }
            if (!kevRes.ok) {
              findings.push(
                buildKevUnavailableFinding(parsedDeps[0]!.sourceFile, kevRes.unavailableReason)
              );
            }
          } else {
            const hasNonNpmLock = parsedDeps.some((d) => d.sourceFile !== 'package-lock.json');
            if (!npmUnavailableEmitted && (!npmAuditSucceeded || hasNonNpmLock)) {
              findings.push(buildOsvUnavailableFinding(parsedDeps[0]!.sourceFile, osvRes.unavailableReason));
            }
          }
        }
      }

      const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
      if (ctx.online !== true) {
        skippedBugClasses.push('known-dependency-cve');
      }
      const hostOut = {
        status: (hasFail ? 'FAIL' : 'PASS') as 'FAIL' | 'PASS',
        checksEvaluated: Math.max(checksEvaluated, 1),
        ...(skippedBugClasses.length > 0 ? { skippedBugClasses } : {}),
        findings
      };
      const supplyOut = await supplyChecks.run(ctx);
      return mergeRepoAuditorOutputs('dependencies', [
        {
          output: hostOut,
          bugClasses: ['missing-lockfile', 'unpinned-dependency', 'missing-ci-gate', 'known-dependency-cve']
        },
        { output: supplyOut, bugClasses: supplyChainHygieneChecks.bugClasses }
      ]);
    }
  };
}

export const auditor: ProdWeldRepoAuditor = createDependenciesAuditor();
