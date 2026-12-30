import path from 'node:path';
import type { AuditFinding, AuditReport, CompoundExploitChainV4 } from '../types.js';
import { getAuditorProprietaryMeta } from '../report/sanitization.js';
import { resolveRuleCategory, resolveRuleFamily } from './catalog.js';
import {
  AUDIT_EXCHANGE_SCHEMA_VERSION,
  buildExchangeFingerprint,
  normalizeExchangeSubject,
  normalizeExchangeTarget,
  normalizeLineBucket,
  type ExchangeFinding,
  type ExchangeReport,
  type ExchangeRuleCatalogEntry,
  type ExchangeSeverity
} from './schema.js';

export interface MapAuditReportOptions {
  ruleCatalog: readonly ExchangeRuleCatalogEntry[];
  producerVersion?: string;
  cwd?: string;
}

const SEVERITY_RANK: Record<ExchangeSeverity, number> = {
  P0: 0,
  P1: 1,
  P2: 2
};

const STRUCTURED_EVIDENCE_TOKEN_RE =
  /\b(rule|target|header|selector)\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s,;]+))/i;

function resolveSafeTargetRepo(report: AuditReport, cwdOption?: string): string {
  const rawRepo = report.target.repoPath?.trim();
  if (!rawRepo) {
    return report.target.label.trim() || 'repo';
  }

  if (/^repo:\/\//i.test(rawRepo)) {
    return rawRepo.replaceAll('\\', '/');
  }

  const isWinRepoPath = /^[A-Za-z]:[\\/]/.test(rawRepo) || /^\\\\/.test(rawRepo);
  const rawCwd = cwdOption ?? process.cwd();
  const isWinCwd = /^[A-Za-z]:[\\/]/.test(rawCwd) || /^\\\\/.test(rawCwd);

  if (isWinRepoPath && !isWinCwd) {
    return path.win32.basename(rawRepo.replace(/[\\/]+$/, '')) || 'repo';
  }

  const pmod = isWinRepoPath && isWinCwd ? path.win32 : path;
  const cwd = pmod.resolve(rawCwd);
  const resolvedRepo = pmod.resolve(cwd, rawRepo);
  const rel = pmod.relative(cwd, resolvedRepo);
  const isInsideCwd =
    rel === '' ||
    (rel !== '..' &&
      !rel.startsWith(`..${pmod.sep}`) &&
      !rel.startsWith('../') &&
      !pmod.isAbsolute(rel));

  if (isInsideCwd) {
    return rel === '' ? '.' : rel.replaceAll('\\', '/');
  }

  return pmod.basename(resolvedRepo) || 'repo';
}

function extractExchangeSubject(finding: AuditFinding): string {
  const lineBucket = normalizeLineBucket(finding.line);
  if (lineBucket) {
    return normalizeExchangeSubject(lineBucket);
  }

  const evidenceMatch = finding.evidence.match(STRUCTURED_EVIDENCE_TOKEN_RE);
  if (evidenceMatch) {
    const key = (evidenceMatch[1] ?? '').toLowerCase();
    const val = evidenceMatch[2] ?? evidenceMatch[3] ?? evidenceMatch[4] ?? '';
    if (key && val) {
      return normalizeExchangeSubject(`${key}:${val}`);
    }
  }

  if (finding.viewport && finding.viewport.trim().length > 0) {
    return normalizeExchangeSubject(`viewport:${finding.viewport}`);
  }

  return normalizeExchangeSubject(finding.id || finding.title);
}

function normalizeAttackPathSegment(rawSeg: string, repoRoot?: string): string {
  const seg = rawSeg.trim();
  if (!seg) return seg;

  // Normalize parenthesized path fragments such as `POST /api/export (C:\Users\...\src\export.ts)`.
  let out = seg.replace(/\(([^()]+)\)/g, (full, inner: string) => {
    const trimmedInner = inner.trim();
    const looksLikeOsPath =
      /[\\]|^[A-Za-z]:[\\/]|^\/(?:Users|home)\//i.test(trimmedInner) ||
      Boolean(
        repoRoot &&
          trimmedInner
            .replaceAll('\\', '/')
            .toLowerCase()
            .startsWith(repoRoot.trim().replaceAll('\\', '/').replace(/\/+$/, '').toLowerCase())
      );
    if (!looksLikeOsPath) return full;
    return `(${normalizeExchangeTarget(trimmedInner, repoRoot)})`;
  });

  // Normalize standalone path tokens (e.g. `C:\repo\src\a.ts` or `imports C:\repo\src\a.ts`).
  if (
    /[\\]|^[A-Za-z]:[\\/]/i.test(out) &&
    !/\s/.test(out)
  ) {
    return normalizeExchangeTarget(out, repoRoot);
  }
  out = out.replace(
    /(?:[A-Za-z]:[\\/][^\s),;]+|\/(?:Users|home)\/[^\s),;]+)/g,
    (match) => normalizeExchangeTarget(match, repoRoot)
  );
  if (out.includes('\\')) {
    out = out.replaceAll('\\', '/');
  }
  return out;
}

/**
 * Splits arrow-delimited paths/scopes independently on `' -> '` (preserving trailing `+ N more` suffixes)
 * and normalizes each segment against `repoRoot` so Windows/absolute prefixes never survive.
 */
export function normalizeArrowDelimitedScope(
  raw: string,
  repoRoot?: string,
  mode: 'target' | 'path-segment' = 'target'
): string {
  const trimmed = raw.trim();
  if (!trimmed) return raw;
  const suffixMatch = /\s+(\+\s+\d+\s+more)$/i.exec(trimmed);
  const rawPrimary = suffixMatch
    ? trimmed.slice(0, suffixMatch.index).trim()
    : trimmed;
  const normalizeSeg = (seg: string) =>
    mode === 'path-segment'
      ? normalizeAttackPathSegment(seg, repoRoot)
      : normalizeExchangeTarget(seg, repoRoot);
  const normPrimary = rawPrimary
    .split(' -> ')
    .map(normalizeSeg)
    .join(' -> ');
  return suffixMatch ? `${normPrimary} ${suffixMatch[1]}` : normPrimary;
}

export interface NormalizedV4ScopeView {
  targetScope: string;
  attackPathSummary?: string;
  hopFiles: string[];
  nodeIds: string[];
  structuralSignature?: string;
  residualEdgeIds: string[];
}

export function normalizeCompoundChainV4Fields(
  chain: CompoundExploitChainV4,
  repoRoot?: string,
  residualEdgeIds: readonly string[] = []
): NormalizedV4ScopeView {
  const hopFilesSource = [
    ...(chain.graphPath?.symbolProof?.hopFiles ?? []),
    ...(chain.symbolReachability?.hopFiles ?? [])
  ];
  const nodeIdsSource = [
    ...(chain.graphPath?.nodeIds ?? []),
    ...(chain.cuttableNodeIds ?? [])
  ];
  const edgeIdsSource = [
    ...(chain.graphPath?.edgeIds ?? []),
    ...residualEdgeIds
  ];
  return {
    targetScope: normalizeArrowDelimitedScope(chain.targetScope, repoRoot, 'target'),
    ...(chain.attackPath?.summary
      ? {
          attackPathSummary: normalizeArrowDelimitedScope(
            chain.attackPath.summary,
            repoRoot,
            'path-segment'
          )
        }
      : {}),
    hopFiles: hopFilesSource.map((h) => normalizeArrowDelimitedScope(h, repoRoot, 'target')),
    nodeIds: nodeIdsSource.map((n) => normalizeArrowDelimitedScope(n, repoRoot, 'path-segment')),
    ...(chain.graphPath?.structuralSignature
      ? {
          structuralSignature: normalizeArrowDelimitedScope(
            chain.graphPath.structuralSignature,
            repoRoot,
            'path-segment'
          )
        }
      : {}),
    residualEdgeIds: edgeIdsSource.map((e) => normalizeArrowDelimitedScope(e, repoRoot, 'path-segment'))
  };
}

export function mapAuditReportToExchangeReport(
  report: AuditReport,
  options: MapAuditReportOptions
): ExchangeReport {
  const catalogByRuleId = new Map<string, ExchangeRuleCatalogEntry>();
  for (const entry of options.ruleCatalog) {
    if (!catalogByRuleId.has(entry.ruleId)) {
      catalogByRuleId.set(entry.ruleId, entry);
    }
  }

  const findings: ExchangeFinding[] = report.findings.map((finding) => {
    const catalogEntry = catalogByRuleId.get(finding.bugClass);
    const ruleFamily = catalogEntry?.ruleFamily ?? resolveRuleFamily(finding.bugClass);
    const category = resolveRuleCategory(finding.bugClass, finding.auditorId);
    const target = normalizeExchangeTarget(
      finding.filePath ?? finding.url ?? 'global',
      report.target.repoPath
    );
    const subject = extractExchangeSubject(finding);
    const fingerprint = buildExchangeFingerprint({
      category,
      ruleFamily,
      target,
      subject
    });

    const auditorMeta = getAuditorProprietaryMeta(finding.auditorId);
    return {
      fingerprint,
      tool: 'prodweld',
      ruleId: finding.bugClass,
      ruleFamily,
      severity: finding.severity,
      target,
      subject,
      title: finding.title.trim() || finding.bugClass,
      evidence: finding.evidence ?? '',
      recommendedFix: finding.recommendation.trim() || finding.title.trim() || finding.bugClass,
      generalizable: true,
      ...(finding.activelyExploited !== undefined
        ? { activelyExploited: finding.activelyExploited }
        : {}),
      ...(auditorMeta
        ? { auditorBrand: { name: auditorMeta.name, code: auditorMeta.code } }
        : {})
    };
  });

  findings.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    if (sevDiff !== 0) return sevDiff;
    const fpDiff = a.fingerprint.localeCompare(b.fingerprint);
    if (fpDiff !== 0) return fpDiff;
    return a.ruleId.localeCompare(b.ruleId);
  });

  const sortedCatalog: ExchangeRuleCatalogEntry[] = options.ruleCatalog
    .map((entry) => ({
      ruleId: entry.ruleId,
      ruleFamily: entry.ruleFamily,
      aliases: [...entry.aliases],
      description: entry.description
    }))
    .sort((a, b) => a.ruleId.localeCompare(b.ruleId));

  return {
    schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
    producer: 'prodweld',
    producerVersion: options.producerVersion?.trim() || '1.0.0',
    generatedAt: report.generatedAt,
    targetRepo: resolveSafeTargetRepo(report, options.cwd),
    ...(report.target.url !== undefined ? { targetUrl: report.target.url } : {}),
    score: report.summary.score,
    grade: report.summary.grade,
    findings,
    ruleCatalog: sortedCatalog,
    ...(report.coverageGaps && report.coverageGaps.length > 0
      ? { coverageGaps: report.coverageGaps.map((g) => ({ ...g, matchedAuditors: [...g.matchedAuditors] })) }
      : {}),
    ...(report.compoundChains && report.compoundChains.length > 0
      ? {
          compoundChains: report.compoundChains.map((c) => {
            const targetScope = normalizeArrowDelimitedScope(
              c.targetScope,
              report.target.repoPath,
              'target'
            );
            const attackPathSummary = c.attackPath?.summary
              ? normalizeArrowDelimitedScope(
                  c.attackPath.summary,
                  report.target.repoPath,
                  'path-segment'
                )
              : undefined;
            return {
              chainId: c.id,
              chainType: c.chainType,
              title: c.title,
              megaAuditorName: c.megaAuditorName,
              megaAuditorCode: c.megaAuditorCode,
              severity: c.severity,
              ...(c.fusionKind ? { fusionKind: c.fusionKind } : {}),
              ...(c.sharedAssets && c.sharedAssets.length > 0
                ? {
                    sharedAssets: c.sharedAssets.map((a) =>
                      normalizeArrowDelimitedScope(a, report.target.repoPath, 'path-segment')
                    )
                  }
                : {}),
              ...(c.confidence ? { confidence: c.confidence } : {}),
              targetScope,
              ...(attackPathSummary ? { attackPathSummary } : {}),
              ...(c.liveProof?.verified ? { liveConfirmed: true } : {})
            };
          })
        }
      : {})
  };
}
