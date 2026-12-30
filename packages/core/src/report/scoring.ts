import type {
  AuditFinding,
  AuditReportSummary,
  AuditorResult,
  ChainVerificationBasis,
  CompoundChainConfidence,
  CompoundExploitChain,
  CompoundExploitChainV4
} from '../types.js';

export function computeGrade(score: number): AuditReportSummary['grade'] {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 55) return 'D';
  return 'F';
}

/**
 * Canonical Proof-Ladder resolver (SVL-hardened).
 * Enforces that PROVEN is mathematically unreachable without empirical (`LIVE_VERIFIED`)
 * or sandbox (`SANDBOX_POC`) verification, and normalizes MAL-* out of unreachable/mitigated bases.
 */
export function resolveChainConfidence(
  rawScore: number,
  basis: ChainVerificationBasis,
  opts?: { fusionKind?: 'exploit-chain' | 'corroborated-root-cause'; hasMaliciousPackage?: boolean }
): {
  confidence: CompoundChainConfidence;
  confidenceScore: number;
  verificationBasis: ChainVerificationBasis;
} {
  const floor = opts?.fusionKind === 'corroborated-root-cause' ? 78 : 35;
  const effectiveBasis: ChainVerificationBasis =
    opts?.hasMaliciousPackage &&
    (basis === 'UNREACHABLE_SYMBOL_PROVEN' || basis === 'EDGE_MITIGATED' || basis === 'SEMANTIC_ONLY')
      ? 'STATIC_IMPORT_REACHABLE'
      : basis;
  const canBeProven = effectiveBasis === 'LIVE_VERIFIED' || effectiveBasis === 'SANDBOX_POC';
  const maxByBasis = canBeProven
    ? 98
    : effectiveBasis === 'SYMBOL_CALL_REACHABLE'
      ? 87
      : effectiveBasis === 'STATIC_IMPORT_REACHABLE' || effectiveBasis === 'STATIC_PATTERN'
        ? 81
        : 64;
  const effectiveFloor = Math.min(
    maxByBasis,
    opts?.hasMaliciousPackage ? Math.max(floor, 75) : floor
  );
  const finiteRaw = Number.isFinite(rawScore) ? rawScore : effectiveFloor;
  const score = Math.max(effectiveFloor, Math.min(maxByBasis, finiteRaw));
  const confidence: CompoundChainConfidence =
    canBeProven && score >= 88 ? 'PROVEN' : score >= 65 ? 'LIKELY' : 'HYPOTHESIS';
  return { confidence, confidenceScore: score, verificationBasis: effectiveBasis };
}

/**
 * Canonical Chain-Zero blocking predicate shared across scoring, diff, and invariants.
 */
export function isBlockingChain(
  chain: CompoundExploitChain | CompoundExploitChainV4,
  opts?: { strictCve?: boolean; hasMaliciousPackage?: boolean; hasCisaKev?: boolean }
): boolean;
export function isBlockingChain(
  chain: CompoundExploitChain | CompoundExploitChainV4,
  index: number,
  array: readonly (CompoundExploitChain | CompoundExploitChainV4)[]
): boolean;
export function isBlockingChain(
  chain: CompoundExploitChain | CompoundExploitChainV4,
  optsOrIndex?: { strictCve?: boolean; hasMaliciousPackage?: boolean; hasCisaKev?: boolean } | number
): boolean {
  const opts = typeof optsOrIndex === 'object' && optsOrIndex !== null ? optsOrIndex : undefined;
  if (chain.fusionKind === 'corroborated-root-cause') return false;
  const v4 = chain as CompoundExploitChainV4;
  const hasMaliciousPackage = Boolean(opts?.hasMaliciousPackage ?? v4.hasMaliciousPackage);
  if (hasMaliciousPackage) return true;

  const basis = v4.verificationBasis;
  const isEmpiricalBasis = basis === 'LIVE_VERIFIED' || basis === 'SANDBOX_POC';
  if (chain.confidence === 'PROVEN' && isEmpiricalBasis) return true;

  const hasCisaKev = Boolean(opts?.hasCisaKev ?? v4.hasCisaKev);
  if (hasCisaKev) {
    if (basis !== 'UNREACHABLE_SYMBOL_PROVEN') return true;
    return Boolean(opts?.strictCve);
  }

  if (basis === 'SYMBOL_CALL_REACHABLE' && chain.severity === 'P0') return true;

  const isCveScopedChain =
    chain.chainType === 'reachable-cve-fusion' || Boolean(v4.symbolReachability);
  if (basis === 'STATIC_IMPORT_REACHABLE' && opts?.strictCve && isCveScopedChain) return true;

  return false;
}

export function computeScoreSummary(
  results: readonly AuditorResult[],
  findings: readonly AuditFinding[],
  compoundChains: readonly CompoundExploitChain[] = [],
  opts?: { strictCve?: boolean }
): AuditReportSummary {
  const p0Count = findings.filter((f) => f.severity === 'P0').length;
  const p1Count = findings.filter((f) => f.severity === 'P1').length;
  const p2Count = findings.filter((f) => f.severity === 'P2').length;

  const findingById = new Map<string, AuditFinding>();
  for (const f of findings) {
    findingById.set(f.id, f);
  }

  const exploitChains = compoundChains.filter((c) => c.fusionKind !== 'corroborated-root-cause');
  const corroboratedRootCauseCount = compoundChains.length - exploitChains.length;
  const p0ChainCount = exploitChains.filter((c) => c.severity === 'P0').length;
  const liveConfirmedChainCount = exploitChains.filter((c) => c.liveProof?.verified === true).length;
  const blockingChains = exploitChains.filter((chain) => {
    const v4 = chain as CompoundExploitChainV4;
    const hasMaliciousPackage = Boolean(
      v4.hasMaliciousPackage || chain.findingIds.some((id) => findingById.get(id)?.isMaliciousPackage)
    );
    const hasCisaKev = Boolean(
      v4.hasCisaKev || chain.findingIds.some((id) => findingById.get(id)?.activelyExploited)
    );
    return isBlockingChain(chain, {
      strictCve: opts?.strictCve,
      hasMaliciousPackage,
      hasCisaKev
    });
  });
  const hasBlockingChain = blockingChains.length > 0;

  // Diminishing-returns per-severity saturation (caps sum to 100: 66 + 24 + 10)
  // Exact continuity at n=1 (P0=-15 capped<=74, P1=-6, P2=-2) while preventing
  // multi-finding repos from collapsing identically to 0/100 and rewarding every P0 fixed.
  const p0Penalty = p0Count === 0 ? 0 : Math.min(66, Math.round(66 * (1 - Math.exp(-0.26 * p0Count))));
  const p1Penalty = p1Count === 0 ? 0 : Math.min(24, Math.round(24 * (1 - Math.exp(-0.29 * p1Count))));
  const p2Penalty = p2Count === 0 ? 0 : Math.min(10, Math.round(10 * (1 - Math.exp(-0.223 * p2Count))));
  const raw = 100 - p0Penalty - p1Penalty - p2Penalty;
  let score = Math.max(0, Math.min(100, raw));
  if (p0Count > 0 || hasBlockingChain) {
    score = Math.min(score, 74);
  }

  const grade = computeGrade(score);
  const totalChecksEvaluated = results.reduce((sum, r) => sum + r.checksEvaluated, 0);
  const auditorsPassed = results.filter((r) => r.status === 'PASS').length;
  const auditorsFailed = results.filter((r) => r.status === 'FAIL').length;
  const auditorsSkipped = results.filter((r) => r.status === 'SKIP_WITH_REASON').length;
  const auditorsErrored = results.filter((r) => r.status === 'ERROR').length;

  const status: AuditReportSummary['status'] =
    auditorsErrored > 0 || p0Count > 0 || p1Count > 0 || hasBlockingChain ? 'FAIL' : 'PASS';

  return {
    score,
    grade,
    p0Count,
    p1Count,
    p2Count,
    status,
    totalChecksEvaluated,
    auditorsRun: results.length,
    auditorsPassed,
    auditorsFailed,
    auditorsSkipped,
    auditorsErrored,
    ...(compoundChains.length > 0
      ? {
          compoundChainCount: exploitChains.length,
          p0ChainCount,
          ...(corroboratedRootCauseCount > 0 ? { corroboratedRootCauseCount } : {}),
          ...(liveConfirmedChainCount > 0 ? { liveConfirmedChainCount } : {}),
          chainZeroStatus: hasBlockingChain ? ('BLOCKED' as const) : ('PASS' as const)
        }
      : { chainZeroStatus: 'PASS' as const })
  };
}
