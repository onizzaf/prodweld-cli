import type {
  AuditCategorySubscore,
  AuditCategorySubscores,
  AuditFinding,
  AuditReportSummary,
  AuditScoreCategoryKey,
  AuditorResult,
  ChainVerificationBasis,
  CompoundChainConfidence,
  CompoundExploitChain,
  CompoundExploitChainV4,
  FindingSeverity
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

export function isMaliciousAdvisoryFinding(finding: AuditFinding): boolean {
  if (finding.isMaliciousPackage) return true;
  if (finding.symbolReachability?.advisoryId && /^MAL-/i.test(finding.symbolReachability.advisoryId)) {
    return true;
  }
  const hay = [finding.id, finding.title, finding.evidence].filter(Boolean).join(' ');
  return /\bMAL-\d{4}-[A-Za-z0-9_-]+\b/i.test(hay);
}

/**
 * Resolves effective scoring severity for a finding, honoring ForgeSupply symbol-level
 * reachability pruning (`UNREACHABLE_SYMBOL_PROVEN` -> P2 advisory in non-strict mode)
 * while keeping active malware (`MAL-*`), CISA KEV actively-exploited CVEs, and `--strict-cve`
 * 100% hard-blocking.
 */
export function resolveEffectiveFindingSeverity(
  finding: AuditFinding,
  opts?: { strictCve?: boolean }
): AuditFinding['severity'] {
  if (
    finding.bugClass === 'known-dependency-cve' &&
    finding.symbolReachability?.verdict === 'UNREACHABLE_SYMBOL_PROVEN' &&
    !isMaliciousAdvisoryFinding(finding) &&
    !finding.activelyExploited &&
    !opts?.strictCve
  ) {
    return 'P2';
  }
  return finding.severity;
}

const SEVERITY_RANK: Record<FindingSeverity, number> = { P0: 3, P1: 2, P2: 1 };

const SECURITY_AUDITORS = new Set([
  'secrets',
  'auth-crypto',
  'oauth-session-security',
  'api-abuse-cors',
  'api-framework-security',
  'injection-and-upload',
  'supabase-firebase-rules',
  'stripe-auth',
  'llm-agent-security',
  'github-actions-security',
  'browser-extension-security',
  'desktop-companion-security',
  'websocket-security',
  'python-backend',
  'infra-config',
  'semgrep-sast',
  'auth-flows',
  'privacy-consent',
  'domain-email-auth',
  'live-bundle-api-probe',
  'payment-readiness'
]);

const ACCESSIBILITY_MOBILE_AUDITORS = new Set([
  'a11y',
  'responsive',
  'rich-media-canvas'
]);

const LAUNCH_PERF_AUDITORS = new Set([
  'launch-exposure',
  'pwa-service-worker'
]);

const SECURITY_PERF_LAUNCH_BUG_CLASSES = new Set([
  'missing-seo-meta',
  'oversized-asset',
  'slow-page-load',
  'poor-core-web-vitals',
  'excessive-initial-payload'
]);

const HYGIENE_SECURITY_BUG_CLASSES = new Set([
  'xss-sink',
  'unsafe-html-sink',
  'unsafe-eval',
  'prototype-pollution',
  'dom-clobbering'
]);

const A11Y_MOBILE_REPO_BUG_CLASSES = new Set([
  'js-smooth-scroll-reduced-motion',
  'unstyled-disabled-button',
  'missing-aria-label',
  'a11y-color-contrast'
]);

export function classifyFindingCategory(finding: AuditFinding): AuditScoreCategoryKey {
  if (ACCESSIBILITY_MOBILE_AUDITORS.has(finding.auditorId) || A11Y_MOBILE_REPO_BUG_CLASSES.has(finding.bugClass)) {
    return 'accessibilityMobile';
  }
  if (finding.auditorId === 'security-perf') {
    if (SECURITY_PERF_LAUNCH_BUG_CLASSES.has(finding.bugClass)) return 'launchPerf';
    if (finding.bugClass === 'live-api-html-404-fallback') return 'packagesReliability';
    return 'security';
  }
  if (LAUNCH_PERF_AUDITORS.has(finding.auditorId)) {
    return 'launchPerf';
  }
  if (SECURITY_AUDITORS.has(finding.auditorId)) {
    return 'security';
  }
  if (finding.auditorId === 'hygiene' && HYGIENE_SECURITY_BUG_CLASSES.has(finding.bugClass)) {
    return 'security';
  }
  return 'packagesReliability';
}

function computeDiminishingScore(
  p0Count: number,
  p1Count: number,
  p2Count: number,
  cap74: boolean
): number {
  const p0Penalty = p0Count === 0 ? 0 : Math.min(66, Math.round(66 * (1 - Math.exp(-0.26 * p0Count))));
  const p1Penalty = p1Count === 0 ? 0 : Math.min(24, Math.round(24 * (1 - Math.exp(-0.29 * p1Count))));
  const p2Penalty = p2Count === 0 ? 0 : Math.min(10, Math.round(10 * (1 - Math.exp(-0.223 * p2Count))));
  let score = Math.max(0, Math.min(100, 100 - p0Penalty - p1Penalty - p2Penalty));
  if (cap74) {
    score = Math.min(score, 74);
  }
  return score;
}

/**
 * Deduplicates findings grouped under `corroborated-root-cause` chains so two auditors
 * flagging the same root cause are counted once (at the highest effective severity)
 * rather than double-penalizing `p0Count`, `p1Count`, `p2Count`, and the score.
 */
function deduplicateCorroboratedFindings(
  findings: readonly AuditFinding[],
  compoundChains: readonly CompoundExploitChain[],
  opts?: { strictCve?: boolean }
): Array<{ finding: AuditFinding; effectiveSeverity: FindingSeverity }> {
  const effectiveById = new Map<string, FindingSeverity>();
  for (const f of findings) {
    effectiveById.set(f.id, resolveEffectiveFindingSeverity(f, opts));
  }

  const corroboratedChains = compoundChains.filter((c) => c.fusionKind === 'corroborated-root-cause');
  if (corroboratedChains.length === 0) {
    return findings.map((finding) => ({
      finding,
      effectiveSeverity: effectiveById.get(finding.id) ?? finding.severity
    }));
  }

  // Union-find across corroborated findingIds that actually exist in `findings`
  const parent = new Map<string, string>();
  const find = (x: string): string => {
    let cur = x;
    while (parent.get(cur) !== undefined && parent.get(cur) !== cur) {
      cur = parent.get(cur)!;
    }
    let node = x;
    while (parent.get(node) !== undefined && parent.get(node) !== cur) {
      const next = parent.get(node)!;
      parent.set(node, cur);
      node = next;
    }
    return cur;
  };
  const union = (a: string, b: string): void => {
    const ra = find(a);
    const rb = find(b);
    if (ra !== rb) parent.set(rb, ra);
  };

  for (const chain of corroboratedChains) {
    const validIds = chain.findingIds.filter((id) => effectiveById.has(id));
    if (validIds.length < 2) continue;
    for (const id of validIds) {
      if (!parent.has(id)) parent.set(id, id);
    }
    const rootId = validIds[0]!;
    for (let i = 1; i < validIds.length; i++) {
      union(rootId, validIds[i]!);
    }
  }

  // Pick one highest-severity representative per union-find group
  const bestInGroup = new Map<string, string>();
  for (const f of findings) {
    if (!parent.has(f.id)) continue;
    const root = find(f.id);
    const curBest = bestInGroup.get(root);
    if (!curBest) {
      bestInGroup.set(root, f.id);
    } else {
      const curRank = SEVERITY_RANK[effectiveById.get(curBest) ?? 'P2'];
      const nextRank = SEVERITY_RANK[effectiveById.get(f.id) ?? 'P2'];
      if (nextRank > curRank) {
        bestInGroup.set(root, f.id);
      }
    }
  }

  const keepIds = new Set<string>(bestInGroup.values());
  const deduped: Array<{ finding: AuditFinding; effectiveSeverity: FindingSeverity }> = [];
  for (const finding of findings) {
    if (parent.has(finding.id) && !keepIds.has(finding.id)) {
      continue;
    }
    deduped.push({
      finding,
      effectiveSeverity: effectiveById.get(finding.id) ?? finding.severity
    });
  }
  return deduped;
}

/**
 * Evaluates whether a live URL lacks core browser-enforced HTTP security locks
 * (missing CSP + multiple missing baseline locks such as HSTS, X-Frame-Options, nosniff).
 * Returns a score cap (< 80, below Grade B) for unlocked sites so Observatory-F targets
 * cannot coast into Grade B.
 */
function computeUnlockedSecurityHeaderCap(findings: readonly AuditFinding[]): number | undefined {
  const missingCsp = findings.some(
    (f) =>
      f.bugClass === 'missing-security-headers' &&
      (/(?:^|--)sec-missing-csp$/.test(f.id) || /content-security-policy/i.test(f.evidence || f.title))
  );
  if (!missingCsp) return undefined;

  const missingXfo = findings.some(
    (f) =>
      f.bugClass === 'missing-security-headers' &&
      (/(?:^|--)sec-missing-xfo$/.test(f.id) || /x-frame-options|frame-ancestors/i.test(f.evidence || f.title))
  );
  const missingNosniff = findings.some(
    (f) =>
      f.bugClass === 'missing-security-headers' &&
      (/(?:^|--)sec-missing-nosniff$/.test(f.id) || /x-content-type-options|nosniff/i.test(f.evidence || f.title))
  );
  const missingHsts = findings.some(
    (f) => f.bugClass === 'missing-hsts' && f.severity !== 'P2'
  );

  const missingCriticalLockCount =
    1 + (missingXfo ? 1 : 0) + (missingNosniff ? 1 : 0) + (missingHsts ? 1 : 0);

  if (missingCriticalLockCount >= 4) return 74; // Missing CSP + XFO + nosniff + HSTS (Observatory F)
  if (missingCriticalLockCount >= 3) return 78; // Missing CSP + 2 other critical HTTP locks
  return undefined;
}

export function computeScoreSummary(
  results: readonly AuditorResult[],
  findings: readonly AuditFinding[],
  compoundChains: readonly CompoundExploitChain[] = [],
  opts?: { strictCve?: boolean }
): AuditReportSummary {
  const dedupedFindings = deduplicateCorroboratedFindings(findings, compoundChains, opts);
  const p0Count = dedupedFindings.filter((e) => e.effectiveSeverity === 'P0').length;
  const p1Count = dedupedFindings.filter((e) => e.effectiveSeverity === 'P1').length;
  const p2Count = dedupedFindings.filter((e) => e.effectiveSeverity === 'P2').length;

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
  const hasFatalNavigationFailure = findings.some((f) => /(?:^|--)nav-(?:tls|network|http)-error-/.test(f.id));
  const unlockedSecurityCap = computeUnlockedSecurityHeaderCap(findings);
  let score = computeDiminishingScore(p0Count, p1Count, p2Count, p0Count > 0 || hasBlockingChain);
  if (unlockedSecurityCap !== undefined) {
    score = Math.min(score, unlockedSecurityCap);
  }

  const totalChecksEvaluated = results.reduce((sum, r) => sum + r.checksEvaluated, 0);
  const auditorsPassed = results.filter((r) => r.status === 'PASS').length;
  const auditorsFailed = results.filter((r) => r.status === 'FAIL').length;
  const auditorsSkipped = results.filter((r) => r.status === 'SKIP_WITH_REASON').length;
  const auditorsErrored = results.filter((r) => r.status === 'ERROR').length;

  if (hasFatalNavigationFailure) {
    score = auditorsPassed === 0 ? 0 : Math.min(score, 54);
  }

  const grade = computeGrade(score);

  const status: AuditReportSummary['status'] =
    auditorsErrored > 0 || p0Count > 0 || p1Count > 0 || hasBlockingChain ? 'FAIL' : 'PASS';

  // Additive 4-category subscores (Security, Packages/Reliability, Accessibility/Mobile, Launch/Perf)
  const categoryMeta: ReadonlyArray<{ key: AuditScoreCategoryKey; label: string }> = [
    { key: 'security', label: 'Security' },
    { key: 'packagesReliability', label: 'Packages & Reliability' },
    { key: 'accessibilityMobile', label: 'Accessibility & Mobile' },
    { key: 'launchPerf', label: 'Launch & Performance' }
  ];
  const catBuckets: Record<AuditScoreCategoryKey, { p0: number; p1: number; p2: number }> = {
    security: { p0: 0, p1: 0, p2: 0 },
    packagesReliability: { p0: 0, p1: 0, p2: 0 },
    accessibilityMobile: { p0: 0, p1: 0, p2: 0 },
    launchPerf: { p0: 0, p1: 0, p2: 0 }
  };
  for (const entry of dedupedFindings) {
    const cat = classifyFindingCategory(entry.finding);
    if (entry.effectiveSeverity === 'P0') catBuckets[cat].p0++;
    else if (entry.effectiveSeverity === 'P1') catBuckets[cat].p1++;
    else catBuckets[cat].p2++;
  }
  const buildSubscore = (key: AuditScoreCategoryKey, label: string): AuditCategorySubscore => {
    const b = catBuckets[key];
    let catScore = computeDiminishingScore(b.p0, b.p1, b.p2, b.p0 > 0);
    if (key === 'security' && unlockedSecurityCap !== undefined) {
      catScore = Math.min(catScore, unlockedSecurityCap);
    }
    if (hasFatalNavigationFailure && auditorsPassed === 0) {
      catScore = 0;
    }
    return {
      key,
      label,
      score: catScore,
      grade: computeGrade(catScore),
      p0Count: b.p0,
      p1Count: b.p1,
      p2Count: b.p2
    };
  };
  const categorySubscores: AuditCategorySubscores = {
    security: buildSubscore('security', categoryMeta[0]!.label),
    packagesReliability: buildSubscore('packagesReliability', categoryMeta[1]!.label),
    accessibilityMobile: buildSubscore('accessibilityMobile', categoryMeta[2]!.label),
    launchPerf: buildSubscore('launchPerf', categoryMeta[3]!.label)
  };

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
    categorySubscores,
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
