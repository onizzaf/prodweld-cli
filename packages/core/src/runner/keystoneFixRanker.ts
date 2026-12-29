import { solveMinCutKeystones } from './minCutKeystoneSolver.js';
import type { SecurityGraphV4Result } from './securityGraphV4.js';
import type {
  AppContextGraph,
  ArcContextGraphV2,
  AuditFinding,
  CompoundExploitChain,
  FindingSeverity,
  KeystoneChainBreakerRecipe,
  KeystoneFixRecommendation,
  KeystoneFixRecommendationV2,
  SecurityGraphV4Stats
} from '../types.js';

const SEVERITY_RANK: Readonly<Record<FindingSeverity, number>> = {
  P0: 0,
  P1: 1,
  P2: 2
};

function normalizeKeystoneTarget(raw: string): string {
  const clean = raw.replace(/\\/g, '/').trim();
  if (!clean) return 'app-wide';
  if (/^https?:\/\//i.test(clean)) {
    try {
      const u = new URL(clean);
      return u.pathname || '/';
    } catch {
      return clean;
    }
  }
  return clean.replace(/:\d+$/, '').trim() || 'app-wide';
}

function findingTarget(finding: AuditFinding): string {
  if (finding.filePath) return normalizeKeystoneTarget(finding.filePath);
  if (finding.url) return normalizeKeystoneTarget(finding.url);
  return 'app-wide';
}

function dedupe(items: readonly string[]): string[] {
  return [...new Set(items)];
}

interface CandidateBucket {
  target: string;
  findings: AuditFinding[];
  findingIds: string[];
  chainIds: Set<string>;
  chainMap: Map<string, CompoundExploitChain>;
  corroboratedIds: Set<string>;
  corroboratedMap: Map<string, CompoundExploitChain>;
  impactedFeatures: Set<string>;
  highestSeverity: FindingSeverity;
}

/**
 * Pure, zero-Node-dependency greedy set-cover ranker identifying the top 1-5
 * files/routes whose remediation breaks the maximum number of Forge* compound
 * chains and findings simultaneously.
 */
/**
 * Returns both V2 min-cut/dominator keystone recommendations AND the underlying solverMode
 * (`dominator-min-cut` | `dominator-greedy` | `greedy-budget-fallback`) for runAudit telemetry.
 */
export function rankKeystoneFixesWithTelemetry(
  findings: readonly AuditFinding[],
  compoundChains: readonly CompoundExploitChain[],
  maxItems = 5,
  opts?: { appContext?: ArcContextGraphV2 | AppContextGraph; graph?: SecurityGraphV4Result }
): { keystones: KeystoneFixRecommendationV2[]; solverMode: SecurityGraphV4Stats['solverMode'] } {
  if (
    (findings.length === 0 && (!opts?.graph || opts.graph.nodes.length === 0)) ||
    maxItems <= 0
  ) {
    return {
      keystones: [],
      solverMode: opts?.graph?.stats.solverMode ?? 'dominator-min-cut'
    };
  }
  return solveMinCutKeystones({
    findings,
    chains: compoundChains,
    appContext: opts?.appContext,
    graph: opts?.graph,
    maxItems
  });
}

export function rankKeystoneFixes(
  findings: readonly AuditFinding[],
  compoundChains: readonly CompoundExploitChain[],
  maxItems?: number
): KeystoneFixRecommendation[];
export function rankKeystoneFixes(
  findings: readonly AuditFinding[],
  compoundChains: readonly CompoundExploitChain[],
  maxItems: number,
  opts: { appContext?: ArcContextGraphV2 | AppContextGraph; graph?: SecurityGraphV4Result }
): KeystoneFixRecommendationV2[];
export function rankKeystoneFixes(
  findings: readonly AuditFinding[],
  compoundChains: readonly CompoundExploitChain[],
  maxItems = 5,
  opts?: { appContext?: ArcContextGraphV2 | AppContextGraph; graph?: SecurityGraphV4Result }
): KeystoneFixRecommendation[] {
  if (findings.length === 0 && (!opts?.graph || opts.graph.nodes.length === 0)) {
    return [];
  }
  if (maxItems <= 0) return [];
  if (opts?.appContext || opts?.graph) {
    return solveMinCutKeystones({
      findings,
      chains: compoundChains,
      appContext: opts.appContext,
      graph: opts.graph,
      maxItems
    }).keystones;
  }

  const limit = Math.max(1, Math.min(10, Math.floor(maxItems)));
  const buckets = new Map<string, CandidateBucket>();

  const ensureBucket = (target: string): CandidateBucket => {
    let b = buckets.get(target);
    if (!b) {
      b = {
        target,
        findings: [],
        findingIds: [],
        chainIds: new Set(),
        chainMap: new Map(),
        corroboratedIds: new Set(),
        corroboratedMap: new Map(),
        impactedFeatures: new Set(),
        highestSeverity: 'P2'
      };
      buckets.set(target, b);
    }
    return b;
  };

  for (const finding of findings) {
    const target = findingTarget(finding);
    const b = ensureBucket(target);
    b.findings.push(finding);
    if (!b.findingIds.includes(finding.id)) {
      b.findingIds.push(finding.id);
    }
    if (SEVERITY_RANK[finding.severity] < SEVERITY_RANK[b.highestSeverity]) {
      b.highestSeverity = finding.severity;
    }
  }

  for (const chain of compoundChains) {
    const isCorroborated = chain.fusionKind === 'corroborated-root-cause';
    const touchedTargets = new Set<string>();
    for (const link of chain.links) {
      const target = normalizeKeystoneTarget(link.target);
      touchedTargets.add(target);
      const b = ensureBucket(target);
      if (SEVERITY_RANK[chain.severity] < SEVERITY_RANK[b.highestSeverity]) {
        b.highestSeverity = chain.severity;
      }
      b.impactedFeatures.add(link.featureDomain);
    }
    for (const target of touchedTargets) {
      const b = ensureBucket(target);
      if (isCorroborated) {
        b.corroboratedIds.add(chain.id);
        b.corroboratedMap.set(chain.id, chain);
      } else {
        b.chainIds.add(chain.id);
        b.chainMap.set(chain.id, chain);
      }
      for (const feat of chain.impactedFeatures) {
        b.impactedFeatures.add(feat);
      }
    }
  }

  const remaining = new Map(buckets);
  const brokenChains = new Set<string>();
  const resolvedCorroborated = new Set<string>();
  const resolvedFindings = new Set<string>();
  const selected: KeystoneFixRecommendation[] = [];

  while (selected.length < limit && remaining.size > 0) {
    let best: CandidateBucket | null = null;
    let bestNewChains = -1;
    let bestNewP0Chains = -1;
    let bestNewProvenChains = -1;
    let bestNewFindings = -1;
    let bestNewCorroborated = -1;

    for (const candidate of remaining.values()) {
      let newChains = 0;
      let newP0Chains = 0;
      let newProvenChains = 0;
      for (const [cid, chain] of candidate.chainMap.entries()) {
        if (brokenChains.has(cid)) continue;
        newChains += 1;
        if (chain.severity === 'P0') newP0Chains += 1;
        if (chain.liveProof?.verified || chain.confidence === 'PROVEN') newProvenChains += 1;
      }
      let newCorroborated = 0;
      for (const cid of candidate.corroboratedIds) {
        if (!resolvedCorroborated.has(cid)) newCorroborated += 1;
      }
      let newFindings = 0;
      for (const fid of candidate.findingIds) {
        if (!resolvedFindings.has(fid)) newFindings += 1;
      }

      if (newChains === 0 && newCorroborated === 0 && newFindings === 0) continue;

      const isBetter =
        !best ||
        newChains > bestNewChains ||
        (newChains === bestNewChains && newP0Chains > bestNewP0Chains) ||
        (newChains === bestNewChains &&
          newP0Chains === bestNewP0Chains &&
          newProvenChains > bestNewProvenChains) ||
        (newChains === bestNewChains &&
          newP0Chains === bestNewP0Chains &&
          newProvenChains === bestNewProvenChains &&
          newFindings > bestNewFindings) ||
        (newChains === bestNewChains &&
          newP0Chains === bestNewP0Chains &&
          newProvenChains === bestNewProvenChains &&
          newFindings === bestNewFindings &&
          newCorroborated > bestNewCorroborated) ||
        (newChains === bestNewChains &&
          newP0Chains === bestNewP0Chains &&
          newProvenChains === bestNewProvenChains &&
          newFindings === bestNewFindings &&
          newCorroborated === bestNewCorroborated &&
          SEVERITY_RANK[candidate.highestSeverity] < SEVERITY_RANK[best.highestSeverity]) ||
        (newChains === bestNewChains &&
          newP0Chains === bestNewP0Chains &&
          newProvenChains === bestNewProvenChains &&
          newFindings === bestNewFindings &&
          newCorroborated === bestNewCorroborated &&
          SEVERITY_RANK[candidate.highestSeverity] === SEVERITY_RANK[best.highestSeverity] &&
          candidate.target.localeCompare(best.target) < 0);

      if (isBetter) {
        best = candidate;
        bestNewChains = newChains;
        bestNewP0Chains = newP0Chains;
        bestNewProvenChains = newProvenChains;
        bestNewFindings = newFindings;
        bestNewCorroborated = newCorroborated;
      }
    }

    if (!best) break;
    remaining.delete(best.target);

    const newlyBrokenIds = [...best.chainIds].filter((cid) => !brokenChains.has(cid)).sort();
    const effectiveChainIds = newlyBrokenIds.length > 0 ? newlyBrokenIds : [...best.chainIds].sort();
    for (const cid of effectiveChainIds) brokenChains.add(cid);

    const newlyResolvedCorroboratedIds = [...best.corroboratedIds]
      .filter((cid) => !resolvedCorroborated.has(cid))
      .sort();
    const effectiveCorroboratedIds =
      newlyResolvedCorroboratedIds.length > 0
        ? newlyResolvedCorroboratedIds
        : [...best.corroboratedIds].sort();
    for (const cid of effectiveCorroboratedIds) resolvedCorroborated.add(cid);

    for (const fid of best.findingIds) resolvedFindings.add(fid);

    const chainNames = dedupe(
      effectiveChainIds
        .map((cid) => best!.chainMap.get(cid)?.megaAuditorName)
        .filter((name): name is string => Boolean(name))
    );
    const brokenChainObjects = effectiveChainIds
      .map((cid) => best!.chainMap.get(cid))
      .filter((c): c is CompoundExploitChain => Boolean(c));
    const corroboratedObjects = effectiveCorroboratedIds
      .map((cid) => best!.corroboratedMap.get(cid))
      .filter((c): c is CompoundExploitChain => Boolean(c));
    const impactedFeatures = [...best.impactedFeatures].sort();
    const sortedFindingIds = [...best.findingIds].sort();

    let leverageScore = sortedFindingIds.length * 10;
    for (const c of brokenChainObjects) {
      leverageScore += c.severity === 'P0' ? 40 : c.severity === 'P1' ? 22 : 10;
      if (c.liveProof?.verified) leverageScore += 25;
      else if (c.confidence === 'PROVEN') leverageScore += 15;
    }
    for (const c of corroboratedObjects) {
      leverageScore += c.severity === 'P0' ? 12 : c.severity === 'P1' ? 6 : 3;
    }

    const sortedFindings = [...best.findings].sort(
      (a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.id.localeCompare(b.id)
    );
    const uniqueSteps = dedupe([
      ...brokenChainObjects
        .map((c) => c.remediationOrder[0])
        .filter((step): step is string => Boolean(step)),
      ...corroboratedObjects
        .map((c) => c.remediationOrder[0])
        .filter((step): step is string => Boolean(step)),
      ...sortedFindings.map((f) => f.recommendation).filter(Boolean)
    ]).slice(0, 4);

    const uniqueBugClasses = dedupe(sortedFindings.map((f) => f.bugClass)).slice(0, 4);
    const chainTitles = dedupe(brokenChainObjects.map((c) => c.title));
    const corroboratedTitles = dedupe(corroboratedObjects.map((c) => c.title));
    const exploitCount = effectiveChainIds.length;
    const corroboratedCount = effectiveCorroboratedIds.length;

    const actionTitle =
      exploitCount > 0 && corroboratedCount > 0
        ? `Harden ${best.target} to collapse ${exploitCount} exploit chain${exploitCount === 1 ? '' : 's'} and resolve ${corroboratedCount} corroborated root cause${corroboratedCount === 1 ? '' : 's'}`
        : exploitCount > 0
          ? `Harden ${best.target} to collapse ${exploitCount} exploit chain${exploitCount === 1 ? '' : 's'}`
          : corroboratedCount > 0
            ? `Fix ${corroboratedCount} corroborated root cause${corroboratedCount === 1 ? '' : 's'} in ${best.target}`
            : `Remediate ${sortedFindingIds.length} defect${sortedFindingIds.length === 1 ? '' : 's'} in ${best.target}`;

    const agentPrompt =
      exploitCount > 0 && corroboratedCount > 0
        ? `Fix ${best.target} to break ${exploitCount} compound chain(s) (${chainTitles.join('; ')} — ${chainNames.join(', ')}), resolve ${corroboratedCount} corroborated root cause(s) (${corroboratedTitles.join('; ')}), and clear ${sortedFindingIds.length} finding(s) [${uniqueBugClasses.join(', ')}]. Required steps: ${uniqueSteps.join(' ')} Keep edits minimal, add a regression test proving the attack path is blocked, and re-run ProdWeld verification.`
        : exploitCount > 0
          ? `Fix ${best.target} to break ${exploitCount} compound chain(s) (${chainTitles.join('; ')} — ${chainNames.join(', ')}) and resolve ${sortedFindingIds.length} finding(s) [${uniqueBugClasses.join(', ')}]. Required steps: ${uniqueSteps.join(' ')} Keep edits minimal, add a regression test proving the attack path is blocked, and re-run ProdWeld verification.`
          : corroboratedCount > 0
            ? `Fix ${corroboratedCount} corroborated root cause(s) in ${best.target} (${corroboratedTitles.join('; ')}) to resolve ${sortedFindingIds.length} corroborated finding(s) [${uniqueBugClasses.join(', ')}] in 1 coordinated edit. Required steps: ${uniqueSteps.join(' ')} Keep edits minimal, add a regression test, and re-run ProdWeld verification.`
            : `Fix ${sortedFindingIds.length} ${best.highestSeverity} finding(s) [${uniqueBugClasses.join(', ')}] in ${best.target}. Required steps: ${uniqueSteps.join(' ')} Keep edits minimal and re-run ProdWeld verification.`;

    const regressionAssertion =
      exploitCount > 0
        ? `Verify ${best.target} passes with 0 open findings for [${uniqueBugClasses.join(', ')}] and confirms ${chainTitles.join(' + ')} no longer correlates (Chain-Zero PASS).`
        : corroboratedCount > 0
          ? `Verify ${best.target} passes with 0 open findings for [${uniqueBugClasses.join(', ')}] and confirms ${corroboratedTitles.join(' + ')} is resolved.`
          : `Verify ${best.target} passes with 0 open findings for [${uniqueBugClasses.join(', ')}].`;

    const chainBreakerRecipe: KeystoneChainBreakerRecipe = {
      actionTitle,
      steps: uniqueSteps.length > 0 ? uniqueSteps : [`Harden ${best.target} and re-run verification.`],
      agentPrompt,
      regressionAssertion
    };

    const summary =
      exploitCount > 0 && corroboratedCount > 0
        ? `Fixing ${best.target} breaks ${exploitCount} Forge chain${exploitCount === 1 ? '' : 's'} (${chainNames.join(', ')}), resolves ${corroboratedCount} corroborated root cause${corroboratedCount === 1 ? '' : 's'}, and clears ${sortedFindingIds.length} finding${sortedFindingIds.length === 1 ? '' : 's'}.`
        : exploitCount > 0
          ? `Fixing ${best.target} breaks ${exploitCount} Forge chain${exploitCount === 1 ? '' : 's'} (${chainNames.join(', ')}) and resolves ${sortedFindingIds.length} finding${sortedFindingIds.length === 1 ? '' : 's'}.`
          : corroboratedCount > 0
            ? `Fixing ${best.target} resolves ${corroboratedCount} corroborated root cause${corroboratedCount === 1 ? '' : 's'} (1 coordinated fix clears ${sortedFindingIds.length} finding${sortedFindingIds.length === 1 ? '' : 's'}).`
            : `Fixing ${best.target} resolves ${sortedFindingIds.length} finding${sortedFindingIds.length === 1 ? '' : 's'} (highest severity ${best.highestSeverity}).`;

    selected.push({
      target: best.target,
      chainsBrokenCount: exploitCount,
      ...(corroboratedCount > 0 ? { corroboratedRootCausesResolvedCount: corroboratedCount } : {}),
      chainIds: effectiveChainIds,
      chainNames,
      findingsResolvedCount: sortedFindingIds.length,
      findingIds: sortedFindingIds,
      impactedFeatures,
      highestSeverity: best.highestSeverity,
      leverageScore,
      chainBreakerRecipe,
      summary
    });
  }

  return selected;
}
