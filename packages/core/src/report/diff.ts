import {
  findingStableKey,
  type AuditDiffReport,
  type AuditFinding,
  type AuditReport,
  type CompoundExploitChain,
  type CompoundExploitChainV4
} from '../types.js';
import { summarizeCompliance } from './complianceMap.js';
import { compareSemanticDomSnapshots } from './semanticDomDiff.js';
import { isBlockingChain } from './scoring.js';

function normalizeScopeKey(raw: string): string {
  return raw
    .replace(/\s+\+\s+\d+\s+more$/i, '')
    .replace(/\\/g, '/')
    .replace(/:\d+$/, '')
    .trim()
    .toLowerCase();
}

function chainStableKey(chain: CompoundExploitChain): string {
  const sig = (chain as CompoundExploitChainV4).graphPath?.structuralSignature?.trim();
  if (sig) return sig;

  // Multi-instance fusion rules (Rule 11 shared-asset & Rule 12 Reachable-CVE) can emit
  // multiple independent chains per chainType (e.g., pkg:lodash + pkg:axios).
  if (
    chain.chainType === 'shared-asset-coupling-fusion' ||
    chain.chainType === 'reachable-cve-fusion'
  ) {
    const primaryAsset = chain.sharedAssets?.[0]?.trim().toLowerCase();
    return `${chain.chainType}::${primaryAsset || normalizeScopeKey(chain.targetScope)}`;
  }
  if (
    chain.chainType === 'hotspot-convergence-fusion' ||
    chain.chainType === 'emergent-graph-chain' ||
    chain.chainType.startsWith('taint-lite-') ||
    chain.chainType.startsWith('contract-drift-') ||
    chain.chainType.startsWith('agentic-')
  ) {
    return `${chain.chainType}::${normalizeScopeKey(chain.targetScope)}`;
  }
  // Semantic chain rules emit at most one chain per chainType, so keying on chainType
  // prevents false regressions when a finding is fixed and "+ N more" or line numbers shift.
  return chain.chainType;
}

function isChainBlockingWithFindings(
  chain: CompoundExploitChain,
  findingById: ReadonlyMap<string, AuditFinding>,
  strictCve?: boolean
): boolean {
  const v4 = chain as CompoundExploitChainV4;
  const hasMaliciousPackage = Boolean(
    v4.hasMaliciousPackage || chain.findingIds.some((id) => findingById.get(id)?.isMaliciousPackage)
  );
  const hasCisaKev = Boolean(
    v4.hasCisaKev || chain.findingIds.some((id) => findingById.get(id)?.activelyExploited)
  );
  return isBlockingChain(chain, {
    strictCve,
    hasMaliciousPackage,
    hasCisaKev
  });
}

export function diffReports(
  before: AuditReport,
  after: AuditReport,
  opts?: { strictCve?: boolean }
): AuditDiffReport {
  const beforeMap = new Map<string, typeof before.findings[number]>();
  for (const f of before.findings) {
    beforeMap.set(findingStableKey(f), f);
  }

  const afterMap = new Map<string, typeof after.findings[number]>();
  for (const f of after.findings) {
    afterMap.set(findingStableKey(f), f);
  }

  const resolvedFindings = before.findings.filter((f) => !afterMap.has(findingStableKey(f)));
  const remainingFindings = after.findings.filter((f) => beforeMap.has(findingStableKey(f)));
  const newRegressions = after.findings.filter((f) => !beforeMap.has(findingStableKey(f)));

  // Exclude non-blocking single-line corroborations so they never trip Chain-Completion
  // Tripwires or flip diff verdicts to REGRESSED.
  const beforeChains = (before.compoundChains ?? []).filter(
    (c) => c.fusionKind !== 'corroborated-root-cause'
  );
  const afterChains = (after.compoundChains ?? []).filter(
    (c) => c.fusionKind !== 'corroborated-root-cause'
  );
  const beforeChainMap = new Map<string, CompoundExploitChain>(
    beforeChains.map((c) => [chainStableKey(c), c])
  );
  const afterChainMap = new Map<string, CompoundExploitChain>(
    afterChains.map((c) => [chainStableKey(c), c])
  );

  const newCompoundChains = afterChains.filter((c) => {
    const prev = beforeChainMap.get(chainStableKey(c));
    if (!prev) return true;
    // Escalation from unverified to LIVE-CONFIRMED also trips the Chain-Completion Tripwire.
    return !prev.liveProof?.verified && Boolean(c.liveProof?.verified);
  });
  const resolvedCompoundChains = beforeChains.filter((c) => !afterChainMap.has(chainStableKey(c)));
  const afterFindingById = new Map<string, AuditFinding>();
  for (const f of after.findings) {
    afterFindingById.set(f.id, f);
  }
  const hasNewBlockingChain = newCompoundChains.some((c) =>
    isChainBlockingWithFindings(c, afterFindingById, opts?.strictCve)
  );

  const domDiff = compareSemanticDomSnapshots(
    before.telemetrySummary?.domSnapshots,
    after.telemetrySummary?.domSnapshots
  );
  if (domDiff.findings.length > 0) {
    newRegressions.push(...domDiff.findings);
  }

  const scoreDelta = after.summary.score - before.summary.score;

  let verdict: AuditDiffReport['verdict'];
  if (domDiff.regressions.length > 0 || hasNewBlockingChain) {
    verdict = 'REGRESSED';
  } else if (newRegressions.length > 0 && after.summary.p0Count >= before.summary.p0Count && scoreDelta <= 0) {
    verdict = 'REGRESSED';
  } else if (
    after.summary.p0Count === 0 &&
    after.summary.p1Count === 0 &&
    newRegressions.length === 0 &&
    !afterChains.some((c) => isChainBlockingWithFindings(c, afterFindingById, opts?.strictCve)) &&
    after.summary.score >= 90
  ) {
    verdict = 'HARDENED';
  } else if (scoreDelta > 0 || resolvedFindings.length > newRegressions.length) {
    verdict = 'IMPROVED';
  } else if (scoreDelta < 0 || newRegressions.length > 0 || newCompoundChains.length > 0) {
    verdict = 'REGRESSED';
  } else {
    verdict = 'UNCHANGED';
  }

  const afterKeystoneTargets = new Set((after.keystoneFixes ?? []).map((k) => k.target));
  const keystoneTargetsResolved = (before.keystoneFixes ?? [])
    .filter((k) => !afterKeystoneTargets.has(k.target))
    .map((k) => k.target)
    .slice(0, 6);
  const afterCompliance = summarizeCompliance(after);
  const afterAiCrawlerSummary = after.aiCrawlerMatrix
    ? {
        searchAllowed: after.aiCrawlerMatrix.summary.searchAllowed,
        searchBlocked: after.aiCrawlerMatrix.summary.searchBlocked,
        trainingOptOutActive: after.aiCrawlerMatrix.summary.trainingOptOutActive,
        llmsTxtPresent: after.aiCrawlerMatrix.llmsTxtPresent
      }
    : undefined;
  const afterEdgeLabel = after.edgeFingerprint
    ? after.edgeFingerprint.edgeProvider
      ? `${after.edgeFingerprint.edgeProvider}${after.edgeFingerprint.popCode ? ` (${after.edgeFingerprint.popCode})` : ''} (Passive)`
      : 'No public CDN signature (Passive)'
    : undefined;

  return {
    schemaVersion: '1.0.0',
    brand: after.brand || before.brand || 'ProdWeld',
    generatedAt: new Date().toISOString(),
    beforeLabel: before.target.label,
    afterLabel: after.target.label,
    scoreBefore: before.summary.score,
    scoreAfter: after.summary.score,
    scoreDelta,
    gradeBefore: before.summary.grade,
    gradeAfter: after.summary.grade,
    p0Before: before.summary.p0Count,
    p0After: after.summary.p0Count,
    p1Before: before.summary.p1Count,
    p1After: after.summary.p1Count,
    p2Before: before.summary.p2Count,
    p2After: after.summary.p2Count,
    resolvedFindings,
    remainingFindings,
    newRegressions,
    ...(newCompoundChains.length > 0 ? { newCompoundChains } : {}),
    ...(resolvedCompoundChains.length > 0 ? { resolvedCompoundChains } : {}),
    ...(domDiff.regressions.length > 0 ? { semanticDomRegressions: domDiff.regressions } : {}),
    chainsBeforeCount: beforeChains.length,
    chainsAfterCount: afterChains.length,
    ...(keystoneTargetsResolved.length > 0 ? { keystoneTargetsResolved } : {}),
    ...(after.scopeCoverage ? { afterScopeCoverage: after.scopeCoverage } : {}),
    afterCompliance,
    ...(afterAiCrawlerSummary ? { afterAiCrawlerSummary } : {}),
    ...(afterEdgeLabel ? { afterEdgeLabel } : {}),
    verdict
  };
}
