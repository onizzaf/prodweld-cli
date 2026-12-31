import fs from 'node:fs';
import path from 'node:path';
import {
  computeAttackChainMetrics,
  computeBinaryBenchmarkMetrics,
  type BinaryBenchmarkMetrics
} from './benchmarkMetrics.js';
import type { FusionChainProposal } from '../exchange/fusionProposals.js';
import { AUDIT_EXCHANGE_SCHEMA_VERSION } from '../exchange/schema.js';
import { mapAuditorIdToProprietaryName } from '../report/sanitization.js';
import {
  correlateCompoundChains,
  resolveBugFamily,
  resolveMegaAuditorIdentity
} from '../runner/compoundChainCorrelator.js';
import type { AuditReport, FindingSeverity } from '../types.js';

const SEVERITY_RANK: Readonly<Record<FindingSeverity, number>> = {
  P0: 0,
  P1: 1,
  P2: 2
};

const PRESENTATION_UX_SEO_AUDITORS = new Set([
  'a11y',
  'responsive',
  'rich-media-canvas'
]);
const PRESENTATION_UX_SEO_FAMILY_RE =
  /^(?:accessibility-|seo-metadata|mobile-touch-target|core-web-vitals|asset-integrity|web-audio-resilience|svg-)/i;
const SECURITY_EXPLOIT_AUDITORS = new Set([
  'live-bundle-api-probe',
  'secrets',
  'auth-crypto',
  'stripe-auth',
  'injection-and-upload',
  'api-framework-security',
  'api-abuse-cors',
  'supabase-firebase-rules',
  'llm-agent-security',
  'websocket-security',
  'github-actions-security',
  'dependencies'
]);
const SECURITY_EXPLOIT_FAMILY_RE =
  /^(?:secret-|auth-|oauth-|jwt-|sql-|ssrf-|xss-|injection-|supply-chain-|ci-|llm-|mcp-|rls-|cors-|crypto-|tls-|webhook-|bola-|idor-|sensitive-endpoint-exposure|exposed-)/i;

/**
 * Returns true when two co-occurring findings cross unrelated UX/a11y/SEO
 * presentation surfaces and security/secret-exposure findings with no causal
 * exploit-chain mechanism (e.g., `a11y + live-bundle-api-probe` or
 * `responsive + secret-exposure`).
 */
export function isCoincidentalNonCausalFusionPair(
  auditorA: string,
  auditorB: string,
  familyA: string,
  familyB: string
): boolean {
  const isUxA = PRESENTATION_UX_SEO_AUDITORS.has(auditorA) || PRESENTATION_UX_SEO_FAMILY_RE.test(familyA);
  const isUxB = PRESENTATION_UX_SEO_AUDITORS.has(auditorB) || PRESENTATION_UX_SEO_FAMILY_RE.test(familyB);
  const isSecA = SECURITY_EXPLOIT_AUDITORS.has(auditorA) || SECURITY_EXPLOIT_FAMILY_RE.test(familyA);
  const isSecB = SECURITY_EXPLOIT_AUDITORS.has(auditorB) || SECURITY_EXPLOIT_FAMILY_RE.test(familyB);
  return (isUxA && !isSecA && isSecB && !isUxB) || (isUxB && !isSecB && isSecA && !isUxA);
}

export interface MineFusionOptions {
  minCoOccurrences?: number;
  nowIso?: string;
  /** Strictly dev-tune only; passing held-out-blind throws FUSION_MINER_SPLIT_ISOLATION_VIOLATION. */
  split?: 'dev-tune' | 'held-out-blind';
  /** Optional map of report target.label -> split to filter out any blind cases automatically. */
  splitByTargetLabel?: ReadonlyMap<string, 'dev-tune' | 'held-out-blind'>;
}

export interface FusionDevTuneCase {
  report: AuditReport;
  expectedPositive: boolean;
  expectedChainPositive?: boolean;
}

export interface FusionProposalGateResult {
  proposal: FusionChainProposal;
  promoted: boolean;
  baselineYoudenJ: number | null;
  candidateYoudenJ: number | null;
  deltaYoudenJ: number | null;
  baselineChainF1: number | null;
  candidateChainF1: number | null;
  deltaChainF1: number | null;
  candidateMetrics: BinaryBenchmarkMetrics;
  rejectionReason?: string;
}

function collectJsonFilesRecursive(dirPath: string): string[] {
  if (!fs.existsSync(dirPath)) return [];
  const out: string[] = [];
  const stack = [dirPath];
  while (stack.length > 0) {
    const cur = stack.pop()!;
    for (const entry of fs.readdirSync(cur, { withFileTypes: true })) {
      const full = path.join(cur, entry.name);
      if (entry.isDirectory()) stack.push(full);
      else if (entry.isFile() && entry.name.endsWith('.json')) out.push(full);
    }
  }
  return out.sort();
}

function isAuditReportShape(raw: unknown): raw is AuditReport {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return false;
  const obj = raw as Record<string, unknown>;
  return Array.isArray(obj.findings) && typeof obj.schemaVersion === 'string';
}

/**
 * Deterministically mines AuditReports for recurring multi-auditor finding
 * pairs not yet covered by a bespoke semantic Forge* chain rule.
 */
export function mineFusionProposalsFromReports(
  reports: readonly AuditReport[],
  opts: MineFusionOptions = {}
): FusionChainProposal[] {
  if (opts.split === 'held-out-blind') {
    throw new Error(
      'FUSION_MINER_SPLIT_ISOLATION_VIOLATION: fusionMiner must operate strictly on dev-tune data, never held-out-blind.'
    );
  }
  const minCount = Math.max(1, Math.floor(opts.minCoOccurrences ?? 2));
  const nowIso = opts.nowIso ?? new Date().toISOString();

  const buckets = new Map<
    string,
    {
      auditorIds: [string, string];
      families: [string, string];
      count: number;
      worstSeverity: FindingSeverity;
    }
  >();

  for (const report of reports) {
    if (opts.splitByTargetLabel?.get(report.target?.label) === 'held-out-blind') {
      continue;
    }
    if (!report.findings || report.findings.length < 2) continue;

    // Pairs already covered by semantic (non-hotspot) chains are excluded.
    const { compoundChains } = correlateCompoundChains(report.findings);
    const coveredAuditorPairs = new Set<string>();
    for (const chain of compoundChains) {
      if (chain.chainType === 'hotspot-convergence-fusion') continue;
      const aids = [...chain.auditorIds].sort();
      for (let i = 0; i < aids.length; i += 1) {
        for (let j = i + 1; j < aids.length; j += 1) {
          coveredAuditorPairs.add(`${aids[i]}::${aids[j]}`);
        }
      }
    }

    const seenInReport = new Set<string>();
    const items = report.findings.map((f) => ({
      auditorId: f.auditorId,
      family: resolveBugFamily(f),
      severity: f.severity
    }));

    for (let i = 0; i < items.length; i += 1) {
      for (let j = i + 1; j < items.length; j += 1) {
        const a = items[i]!;
        const b = items[j]!;
        if (a.auditorId === b.auditorId) continue;

        const [first, second] =
          a.auditorId.localeCompare(b.auditorId) <= 0 ? [a, b] : [b, a];
        const auditorPairKey = `${first.auditorId}::${second.auditorId}`;
        if (coveredAuditorPairs.has(auditorPairKey)) continue;
        if (
          isCoincidentalNonCausalFusionPair(
            first.auditorId,
            second.auditorId,
            first.family,
            second.family
          )
        ) {
          continue;
        }

        const fullKey = `${auditorPairKey}||${first.family}::${second.family}`;
        if (seenInReport.has(fullKey)) continue;
        seenInReport.add(fullKey);

        const worst: FindingSeverity =
          SEVERITY_RANK[first.severity] <= SEVERITY_RANK[second.severity]
            ? first.severity
            : second.severity;

        const existing = buckets.get(fullKey);
        if (existing) {
          existing.count += 1;
          if (SEVERITY_RANK[worst] < SEVERITY_RANK[existing.worstSeverity]) {
            existing.worstSeverity = worst;
          }
        } else {
          buckets.set(fullKey, {
            auditorIds: [first.auditorId, second.auditorId],
            families: [first.family, second.family],
            count: 1,
            worstSeverity: worst
          });
        }
      }
    }
  }

  const proposals: FusionChainProposal[] = [];
  for (const bucket of buckets.values()) {
    if (bucket.count < minCount) continue;
    const names = [
      mapAuditorIdToProprietaryName(bucket.auditorIds[0]),
      mapAuditorIdToProprietaryName(bucket.auditorIds[1])
    ];
    const identity = resolveMegaAuditorIdentity('candidate-mined-fusion', names);
    const proposalId = `fusion-${bucket.auditorIds[0]}-${bucket.auditorIds[1]}`
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, '-');
    proposals.push({
      schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
      proposalId,
      suggestedMegaAuditorName: identity.megaAuditorName,
      suggestedMegaAuditorCode: identity.megaAuditorCode,
      auditorIds: bucket.auditorIds,
      families: bucket.families,
      severity: bucket.worstSeverity,
      coOccurrenceCount: bucket.count,
      discoveredAt: nowIso,
      rationale: `${names[0]} (${bucket.families[0]}) and ${names[1]} (${bucket.families[1]}) co-occurred in ${bucket.count} report(s) without a dedicated semantic Forge* chain rule.`,
      status: 'proposed'
    });
  }

  return proposals.sort(
    (a, b) =>
      b.coOccurrenceCount - a.coOccurrenceCount ||
      a.proposalId.localeCompare(b.proposalId)
  );
}

/**
 * Loads AuditReport JSON artifacts recursively from a directory (e.g. out/ or
 * WeldCorpus output) and mines candidate Forge* fusion proposals.
 */
export function mineFusionProposalsFromDir(
  dirPath: string,
  opts: MineFusionOptions = {}
): { reportsScanned: number; proposals: FusionChainProposal[] } {
  const files = collectJsonFilesRecursive(dirPath);
  const reports: AuditReport[] = [];
  for (const file of files) {
    try {
      const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as unknown;
      if (isAuditReportShape(parsed)) {
        reports.push(parsed);
      }
    } catch {
      // Skip non-JSON or unrelated metadata files cleanly.
    }
  }
  return {
    reportsScanned: reports.length,
    proposals: mineFusionProposalsFromReports(reports, opts)
  };
}

/**
 * End-to-end evolution runner helper: mines candidate Forge* fusion proposals from a
 * directory of AuditReports and gates every candidate through `evaluateAndPromoteFusionProposals`
 * strictly on `dev-tune` cases (never `held-out-blind`), returning both evaluated proposals
 * and promotion/rejection telemetry.
 */
export function mineAndEvaluateFusionProposalsFromDir(
  dirPath: string,
  opts: MineFusionOptions & {
    cleanControlReports?: readonly AuditReport[];
    cleanControlsDir?: string;
    /** Explicit labeled positive ground-truth dev-tune reports; unlabeled wild reports are NEVER self-labeled as ground truth. */
    labeledPositiveReports?: readonly AuditReport[];
  } = {}
): {
  reportsScanned: number;
  cleanControlsEvaluated: number;
  proposals: FusionChainProposal[];
  evaluated: FusionProposalGateResult[];
  promotedProposals: FusionChainProposal[];
  rejectedProposals: FusionChainProposal[];
} {
  if (opts.split === 'held-out-blind') {
    throw new Error(
      'FUSION_MINER_SPLIT_ISOLATION_VIOLATION: fusionMiner must operate strictly on dev-tune data, never held-out-blind.'
    );
  }
  const files = collectJsonFilesRecursive(dirPath);
  const reports: AuditReport[] = [];
  for (const file of files) {
    try {
      const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as unknown;
      if (isAuditReportShape(parsed)) {
        if (opts.splitByTargetLabel?.get(parsed.target?.label) === 'held-out-blind') {
          continue;
        }
        reports.push(parsed);
      }
    } catch {
      // Skip non-JSON or unrelated metadata files cleanly.
    }
  }

  const externalCleanControls: AuditReport[] = [...(opts.cleanControlReports ?? [])];
  if (opts.cleanControlsDir) {
    for (const file of collectJsonFilesRecursive(opts.cleanControlsDir)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as unknown;
        if (isAuditReportShape(parsed)) {
          externalCleanControls.push(parsed);
        }
      } catch {
        // ignore non-report JSON
      }
    }
  }

  const mined = mineFusionProposalsFromReports(reports, { ...opts, split: 'dev-tune' });
  if (mined.length === 0) {
    return {
      reportsScanned: reports.length,
      cleanControlsEvaluated: externalCleanControls.length,
      proposals: [],
      evaluated: [],
      promotedProposals: [],
      rejectedProposals: []
    };
  }

  const cleanControls: AuditReport[] = [...externalCleanControls];
  for (const report of reports) {
    const isExplicitCleanReport =
      report.findings.length === 0 &&
      (report.summary?.p0Count ?? 0) === 0 &&
      (report.summary?.p1Count ?? 0) === 0;
    if (isExplicitCleanReport) {
      cleanControls.push(report);
    }
  }

  const realCleanControlsCount = cleanControls.length;

  // Never fabricate an empty synthetic clean-control report: require real clean controls
  // (e.g., bench:messy / fixtures clean-app / Tier C controls) before evaluating any chain.
  if (realCleanControlsCount === 0) {
    const emptyBin = computeBinaryBenchmarkMetrics({ tp: 0, fn: 0, fp: 0, tn: 0 });
    const evaluated: FusionProposalGateResult[] = mined.map((proposal) => ({
      proposal: { ...proposal, status: 'proposed' },
      promoted: false,
      baselineYoudenJ: null,
      candidateYoudenJ: null,
      deltaYoudenJ: null,
      baselineChainF1: null,
      candidateChainF1: null,
      deltaChainF1: null,
      candidateMetrics: emptyBin,
      rejectionReason:
        'Missing real clean-control reports (bench:messy / Tier C controls); refusing synthetic empty baseline evaluation.'
    }));
    return {
      reportsScanned: reports.length,
      cleanControlsEvaluated: 0,
      proposals: evaluated.map((e) => e.proposal),
      evaluated,
      promotedProposals: [],
      rejectedProposals: evaluated.map((e) => e.proposal)
    };
  }

  const labeledPositives = opts.labeledPositiveReports ?? [];

  // When explicit labeled ground-truth positive reports are supplied, run full Youden J + Chain F1 promotion gate.
  if (labeledPositives.length > 0) {
    const devTuneCases: FusionDevTuneCase[] = [
      ...labeledPositives.map((report) => ({
        report,
        expectedPositive: true,
        expectedChainPositive: true
      })),
      ...cleanControls.map((report) => ({
        report,
        expectedPositive: false,
        expectedChainPositive: false
      }))
    ];

    const evaluated = evaluateAndPromoteFusionProposals({
      proposals: mined,
      devTuneCases,
      split: 'dev-tune'
    });

    const proposals = evaluated.map((e) => e.proposal);
    const promotedProposals = evaluated.filter((e) => e.promoted).map((e) => e.proposal);
    const rejectedProposals = evaluated.filter((e) => !e.promoted).map((e) => e.proposal);

    return {
      reportsScanned: reports.length,
      cleanControlsEvaluated: realCleanControlsCount,
      proposals,
      evaluated,
      promotedProposals,
      rejectedProposals
    };
  }

  // Unlabeled wild reports (e.g. corpus-harvest): NEVER self-label wild findings as ground truth.
  // Screen every candidate strictly against real clean controls (rejecting any chain that fires on
  // any clean control as `wont-fix`), while keeping clean-control-passing candidates `proposed`
  // until validated against labeled ground-truth dev-tune positive cases.
  const cleanAuditorSets = cleanControls.map((c) => new Set(c.findings.map((f) => f.auditorId)));
  const evaluated: FusionProposalGateResult[] = mined.map((proposal) => {
    let firedOnCleanControlCount = 0;
    for (const aset of cleanAuditorSets) {
      if (proposal.auditorIds.every((aid) => aset.has(aid))) {
        firedOnCleanControlCount += 1;
      }
    }
    const candidateMetrics = computeBinaryBenchmarkMetrics({
      tp: 0,
      fn: 0,
      fp: firedOnCleanControlCount,
      tn: Math.max(0, realCleanControlsCount - firedOnCleanControlCount)
    });
    if (firedOnCleanControlCount > 0) {
      return {
        proposal: { ...proposal, status: 'wont-fix' },
        promoted: false,
        baselineYoudenJ: null,
        candidateYoudenJ: null,
        deltaYoudenJ: null,
        baselineChainF1: null,
        candidateChainF1: null,
        deltaChainF1: null,
        candidateMetrics,
        rejectionReason: `Candidate fusion chain fired on ${firedOnCleanControlCount} clean-control report(s).`
      };
    }
    return {
      proposal: { ...proposal, status: 'proposed' },
      promoted: false,
      baselineYoudenJ: null,
      candidateYoudenJ: null,
      deltaYoudenJ: null,
      baselineChainF1: null,
      candidateChainF1: null,
      deltaChainF1: null,
      candidateMetrics,
      rejectionReason:
        'Passed clean-control screening (0 clean-control FPs); held at status="proposed" because unlabeled wild findings are never self-labeled as positive ground truth.'
    };
  });

  const proposals = evaluated.map((e) => e.proposal);
  const rejectedProposals = evaluated
    .filter((e) => e.proposal.status === 'wont-fix')
    .map((e) => e.proposal);

  return {
    reportsScanned: reports.length,
    cleanControlsEvaluated: realCleanControlsCount,
    proposals,
    evaluated,
    promotedProposals: [],
    rejectedProposals
  };
}

/**
 * FusionMiner v2 Precision Gate: evaluates mined candidate fusion rules strictly on
 * dev-tune cases and promotes ONLY proposals achieving ΔYouden J >= 0 and ΔChain F1 >= 0
 * with Wilson 95% CIs disclosed.
 */
export function evaluateAndPromoteFusionProposals(opts: {
  proposals: readonly FusionChainProposal[];
  devTuneCases: readonly FusionDevTuneCase[];
  split?: 'dev-tune' | 'held-out-blind';
}): FusionProposalGateResult[] {
  if (opts.split === 'held-out-blind') {
    throw new Error(
      'FUSION_MINER_SPLIT_ISOLATION_VIOLATION: precision gate must evaluate dev-tune only, never held-out-blind.'
    );
  }

  let baseTp = 0;
  let baseFn = 0;
  let baseFp = 0;
  let baseTn = 0;
  let baseChainTp = 0;
  let baseChainFn = 0;
  let baseChainFp = 0;

  const caseBaseline = opts.devTuneCases.map((c) => {
    const existingChains = c.report.compoundChains ?? correlateCompoundChains(c.report.findings).compoundChains;
    const activeChain = existingChains.some((ch) => ch.chainType !== 'hotspot-convergence-fusion');
    const highFindings = c.report.findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    const basePredPos = highFindings || activeChain;
    const expectChain = c.expectedChainPositive ?? c.expectedPositive;

    if (c.expectedPositive) {
      if (basePredPos) baseTp++;
      else baseFn++;
    } else {
      if (basePredPos) baseFp++;
      else baseTn++;
    }

    if (expectChain) {
      if (activeChain) baseChainTp++;
      else baseChainFn++;
    } else if (activeChain) {
      baseChainFp++;
    }

    const auditorSet = new Set(c.report.findings.map((f) => f.auditorId));
    return { c, activeChain, basePredPos, expectChain, auditorSet };
  });

  const baseBin = computeBinaryBenchmarkMetrics({ tp: baseTp, fn: baseFn, fp: baseFp, tn: baseTn });
  const baseChain = computeAttackChainMetrics({
    tpChains: baseChainTp,
    fnChains: baseChainFn,
    fpChains: baseChainFp,
    exactStageMatches: baseChainTp,
    totalMatchedChains: Math.max(1, baseChainTp),
    liveEscalationCorrect: 0,
    totalLiveEscalations: 0,
    predictions: []
  });

  return opts.proposals.map((proposal) => {
    let tp = 0;
    let fn = 0;
    let fp = 0;
    let tn = 0;
    let cTp = 0;
    let cFn = 0;
    let cFp = 0;

    let firedOnCleanControlCount = 0;
    for (const item of caseBaseline) {
      const triggered = proposal.auditorIds.every((aid) => item.auditorSet.has(aid));
      if (!item.c.expectedPositive && triggered) {
        firedOnCleanControlCount += 1;
      }
      const candChain = item.activeChain || triggered;
      const candPredPos = item.basePredPos || triggered;

      if (item.c.expectedPositive) {
        if (candPredPos) tp++;
        else fn++;
      } else {
        if (candPredPos) fp++;
        else tn++;
      }

      if (item.expectChain) {
        if (candChain) cTp++;
        else cFn++;
      } else if (candChain) {
        cFp++;
      }
    }

    const candBin = computeBinaryBenchmarkMetrics({ tp, fn, fp, tn });
    const candChainM = computeAttackChainMetrics({
      tpChains: cTp,
      fnChains: cFn,
      fpChains: cFp,
      exactStageMatches: cTp,
      totalMatchedChains: Math.max(1, cTp),
      liveEscalationCorrect: 0,
      totalLiveEscalations: 0,
      predictions: []
    });

    const deltaYoudenJ =
      baseBin.youdenJ !== null && candBin.youdenJ !== null
        ? Number((candBin.youdenJ - baseBin.youdenJ).toFixed(6))
        : null;
    const deltaChainF1 =
      baseChain.chainF1 !== null && candChainM.chainF1 !== null
        ? Number((candChainM.chainF1 - baseChain.chainF1).toFixed(6))
        : candChainM.chainF1 !== null && baseChain.chainF1 === null
          ? candChainM.chainF1
          : null;

    let rejectionReason: string | undefined;
    if (
      isCoincidentalNonCausalFusionPair(
        proposal.auditorIds[0],
        proposal.auditorIds[1],
        proposal.families[0],
        proposal.families[1]
      )
    ) {
      rejectionReason = `Coincidental non-causal cross-domain pair (${proposal.auditorIds[0]}/${proposal.families[0]} + ${proposal.auditorIds[1]}/${proposal.families[1]}) lacks a valid exploit-chain mechanism.`;
    } else if (firedOnCleanControlCount > 0) {
      rejectionReason = `Candidate fusion chain fired on ${firedOnCleanControlCount} clean-control report(s) (ΔYouden J ${String(deltaYoudenJ)}).`;
    } else if (deltaYoudenJ === null || deltaYoudenJ < 0) {
      rejectionReason = `ΔYouden J (${String(deltaYoudenJ)}) < 0 precision regression on dev-tune.`;
    } else if (deltaChainF1 !== null && deltaChainF1 < 0) {
      rejectionReason = `ΔChain F1 (${deltaChainF1}) < 0 chain regression on dev-tune.`;
    } else if (fp > baseFp) {
      rejectionReason = `Candidate introduced ${fp - baseFp} additional false positive(s) on dev-tune controls.`;
    }

    const promoted = !rejectionReason;
    return {
      proposal: {
        ...proposal,
        status: promoted ? 'accepted' : 'wont-fix'
      },
      promoted,
      baselineYoudenJ: baseBin.youdenJ,
      candidateYoudenJ: candBin.youdenJ,
      deltaYoudenJ,
      baselineChainF1: baseChain.chainF1,
      candidateChainF1: candChainM.chainF1,
      deltaChainF1,
      candidateMetrics: candBin,
      ...(rejectionReason ? { rejectionReason } : {})
    };
  });
}
