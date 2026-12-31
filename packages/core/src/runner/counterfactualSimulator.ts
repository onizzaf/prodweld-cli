import { computeScoreSummary, isBlockingChain } from '../report/scoring.js';
import { correlateAgenticFlowChains } from './agenticFlowCorrelator.js';
import { correlateCompoundChains } from './compoundChainCorrelator.js';
import { correlateContractDriftChains } from './contractDriftCorrelator.js';
import { FORGE_V4_LIMITS, fileKeysMatch, normalizeFileKey, normalizePosixPath } from './posixPathUtils.js';
import { buildAndTraverseSecurityGraphV4, type SecurityGraphV4Result } from './securityGraphV4.js';
import { correlateTaintLiteChains } from './taintLiteCorrelator.js';
import type {
  AppContextGraph,
  ArcContextGraphV2,
  AuditFinding,
  AuditorResult,
  CompoundExploitChain,
  CompoundExploitChainV4,
  CounterfactualFixDiff,
  RuntimeMitigationProfile,
  SecurityGraphEdge,
  SecurityGraphNode
} from '../types.js';

export interface SimulateKeystoneFixInput {
  findings: readonly AuditFinding[];
  chains: readonly CompoundExploitChain[];
  targetNodeIds: readonly string[];
  /** Optional fallback file/URL paths resolved from KeystoneFixRecommendationV2 for graph-free callers (e.g. Dashboard). */
  fallbackTargetFiles?: readonly string[];
  recipeIds?: readonly string[];
  appContext?: ArcContextGraphV2 | AppContextGraph;
  results?: readonly AuditorResult[];
  scoreBefore?: number;
  strictCve?: boolean;
  liveUrl?: string;
  runtimeMitigation?: RuntimeMitigationProfile;
  graph?: SecurityGraphV4Result;
}

function nowMs(): number {
  if (typeof globalThis.performance !== 'undefined' && typeof globalThis.performance.now === 'function') {
    return globalThis.performance.now();
  }
  return 0;
}

function normalizeScopeKey(raw: string): string {
  return raw
    .replace(/\s+\+\s+\d+\s+more$/i, '')
    .replace(/\\/g, '/')
    .replace(/:\d+$/, '')
    .trim()
    .toLowerCase();
}

function canonicalChainKey(chain: CompoundExploitChain): string {
  const sig = (chain as CompoundExploitChainV4).graphPath?.structuralSignature?.trim();
  if (sig) return sig;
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
  return chain.chainType;
}

function normalizeTargetPath(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const u = new URL(trimmed);
      const pathname = u.pathname && u.pathname !== '/' ? u.pathname : '';
      return `${u.origin}${pathname}`;
    } catch {
      return trimmed;
    }
  }
  const clean = normalizePosixPath(trimmed).trim();
  if (!clean) return '';
  return clean.replace(/:\d+$/, '').trim();
}

function extractPathFromGraphNodeId(raw: string): string | null {
  const trimmed = raw.trim();
  const sinkMatch = /^sink::[^:]+::(.*)$/i.exec(trimmed);
  if (sinkMatch?.[1]) {
    const sinkRest = sinkMatch[1].trim();
    if (!sinkRest) return null;
    if (/^https?:\/\//i.test(sinkRest)) return sinkRest;
    const sinkPath = sinkRest.split('::')[0]?.trim() ?? '';
    return sinkPath || null;
  }
  const match =
    /^(?:target|entry|route|file|file-sym|middleware|mw|mw-inline|action|sym|symbol|credential|dataasset|financialsurface|externalsink|trustboundary|authguard)::(.*)$/i.exec(
      trimmed
    );
  if (!match?.[1]) return null;
  const rest = match[1].trim();
  if (!rest) return null;
  if (/^https?:\/\//i.test(rest)) return rest;
  const firstPart = rest.split('::')[0]?.trim() ?? '';
  return firstPart || null;
}

function targetMatchesScopePath(target: string, scopePath: string): boolean {
  const normTarget = normalizeFileKey(normalizeTargetPath(target));
  const normScope = normalizeFileKey(normalizeTargetPath(scopePath));
  if (!normTarget || !normScope) return false;
  return normScope === normTarget || fileKeysMatch(normScope, normTarget);
}

function targetMatchesFinding(target: string, finding: AuditFinding): boolean {
  const normTarget = normalizeFileKey(normalizeTargetPath(target));
  if (!normTarget) return false;
  if (finding.filePath) {
    const normFinding = normalizeFileKey(finding.filePath);
    if (normFinding && (normFinding === normTarget || fileKeysMatch(normFinding, normTarget))) {
      return true;
    }
  }
  if (finding.url) {
    const urlPath = normalizeFileKey(normalizeTargetPath(finding.url));
    if (urlPath && urlPath === normTarget) {
      return true;
    }
  }
  return false;
}

function filterResultsByFindings(
  results: readonly AuditorResult[] | undefined,
  remainingFindings: readonly AuditFinding[]
): AuditorResult[] {
  if (!results || results.length === 0) {
    return remainingFindings.length === 0
      ? []
      : [
          {
            auditorId: 'counterfactual-sim',
            displayName: 'CounterfactualSim',
            scope: 'repo',
            tier: 'fast',
            status: 'FAIL',
            checksEvaluated: remainingFindings.length,
            bugClassesDeclared: [...new Set(remainingFindings.map((f) => f.bugClass))],
            findings: [...remainingFindings],
            durationMs: 0
          }
        ];
  }
  const keepIds = new Set(remainingFindings.map((f) => f.id));
  return results.map((r) => {
    const filtered = r.findings.filter((f) => keepIds.has(f.id));
    if (filtered.length === r.findings.length) return r;
    const status =
      filtered.length === 0 && r.status === 'FAIL' ? ('PASS' as const) : r.status;
    return {
      ...r,
      status,
      findings: filtered
    };
  });
}

/**
 * Pure, zero-disk-write Counterfactual Keystone Fix Simulator.
 * Bounded strictly by FORGE_V4_LIMITS (MAX_SIM_TARGETS=5, MAX_SIM_OPS_PER_TARGET=4000).
 * Guarantees counterfactual <-> real WeldDiff parity on repository target fixes.
 */
export function simulateKeystoneFix(input: SimulateKeystoneFixInput): CounterfactualFixDiff {
  const tStart = nowMs();
  const appliedTargets = input.targetNodeIds
    .map((t) => t.trim())
    .filter(Boolean)
    .slice(0, FORGE_V4_LIMITS.MAX_SIM_TARGETS);
  const appliedRecipeIds = [...new Set((input.recipeIds ?? []).map((r) => r.trim()).filter(Boolean))];
  const simulationKind: CounterfactualFixDiff['simulationKind'] =
    appliedRecipeIds.length > 0 ? 'WELDPATCH_EXPECTED' : 'STATIC_COUNTERFACTUAL';

  const beforeExploitChains = input.chains.filter((c) => c.fusionKind !== 'corroborated-root-cause');
  const beforeResults = filterResultsByFindings(input.results, input.findings);
  const scoreBefore =
    input.scoreBefore ??
    computeScoreSummary(beforeResults, input.findings, input.chains, { strictCve: input.strictCve }).score;

  // Build or reuse SecurityGraphV4 for residual path & edge analysis
  const graph: SecurityGraphV4Result | undefined =
    input.graph ??
    (input.appContext ? buildAndTraverseSecurityGraphV4(input.appContext, input.findings) : undefined);

  const nodeById = new Map<string, SecurityGraphNode>();
  const adjByNodeId = new Map<string, SecurityGraphEdge[]>();
  const entryNodeIds: string[] = [];
  if (graph) {
    for (const node of graph.nodes) {
      nodeById.set(node.id, node);
      if (node.kind === 'EntrySurface') entryNodeIds.push(node.id);
    }
    for (const edge of graph.edges) {
      let list = adjByNodeId.get(edge.from);
      if (!list) {
        list = [];
        adjByNodeId.set(edge.from, list);
      }
      list.push(edge);
    }
  }

  // Match appliedTargets to graph nodes (by nodeId, filePath, or label) & directly remediated findingIds
  const cutNodeIds = new Set<string>();
  const normalizedTargets: string[] = [];
  const pushNormalizedTarget = (candidate: string): void => {
    const trimmed = candidate.trim();
    if (trimmed && !normalizedTargets.includes(trimmed)) {
      normalizedTargets.push(trimmed);
    }
  };
  for (const t of appliedTargets) {
    if (nodeById.has(t)) {
      cutNodeIds.add(t);
      const node = nodeById.get(t)!;
      if (node.filePath) pushNormalizedTarget(node.filePath);
      else if (node.label) pushNormalizedTarget(node.label);
    } else {
      const extracted = extractPathFromGraphNodeId(t);
      if (extracted) {
        cutNodeIds.add(t);
        pushNormalizedTarget(extracted);
      } else {
        pushNormalizedTarget(t);
      }
      const normT = normalizeFileKey(normalizeTargetPath(extracted ?? t));
      if (graph && normT) {
        for (const node of graph.nodes) {
          const nf = node.filePath ? normalizeFileKey(node.filePath) : null;
          if (nf && (nf === normT || fileKeysMatch(nf, normT))) {
            cutNodeIds.add(node.id);
          }
        }
      }
    }
  }
  for (const fb of input.fallbackTargetFiles ?? []) {
    pushNormalizedTarget(fb);
    const normFb = normalizeFileKey(normalizeTargetPath(fb));
    if (graph && normFb) {
      for (const node of graph.nodes) {
        const nf = node.filePath ? normalizeFileKey(node.filePath) : null;
        if (nf && (nf === normFb || fileKeysMatch(nf, normFb))) {
          cutNodeIds.add(node.id);
        }
      }
    }
  }

  let opsUsed = 0;
  let truncated = false;
  const maxOps = Math.max(1, appliedTargets.length) * FORGE_V4_LIMITS.MAX_SIM_OPS_PER_TARGET;

  // Bounded BFS counting reachable paths from entries to sink nodes before vs after cutting `cutNodeIds`
  const countGraphPathsToFindings = (
    targetFindingIds: ReadonlySet<string>,
    blockedNodes: ReadonlySet<string>
  ): { pathCount: number; residualEdges: string[] } => {
    if (!graph || graph.nodes.length === 0 || entryNodeIds.length === 0) {
      return { pathCount: 0, residualEdges: [] };
    }
    let pathCount = 0;
    const residualEdges: string[] = [];
    const seenEdge = new Set<string>();

    for (const entryId of entryNodeIds) {
      if (blockedNodes.has(entryId)) continue;
      const q: Array<{ id: string; depth: number; lastEdge?: string }> = [{ id: entryId, depth: 0 }];
      const visited = new Set<string>([entryId]);

      while (q.length > 0 && opsUsed < maxOps) {
        const cur = q.shift()!;
        opsUsed++;
        const node = nodeById.get(cur.id);
        if (node && node.findingIds.some((fid) => targetFindingIds.has(fid))) {
          pathCount++;
          if (cur.lastEdge && !seenEdge.has(cur.lastEdge)) {
            seenEdge.add(cur.lastEdge);
            residualEdges.push(cur.lastEdge);
          }
          continue;
        }
        if (cur.depth >= FORGE_V4_LIMITS.MAX_PATH_DEPTH) continue;

        for (const edge of adjByNodeId.get(cur.id) ?? []) {
          if (blockedNodes.has(edge.to)) continue;
          if (!visited.has(edge.to)) {
            visited.add(edge.to);
            q.push({ id: edge.to, depth: cur.depth + 1, lastEdge: edge.id });
          }
        }
      }
      if (opsUsed >= maxOps) {
        truncated = true;
        break;
      }
    }
    return { pathCount, residualEdges };
  };

  // Identify all remediated findings (direct file/URL match + findings exclusively hosted on cut nodes)
  const remediatedFindingIds = new Set<string>();
  for (const finding of input.findings) {
    if (normalizedTargets.some((t) => targetMatchesFinding(t, finding))) {
      remediatedFindingIds.add(finding.id);
    }
  }
  for (const cutId of cutNodeIds) {
    const node = nodeById.get(cutId);
    if (node) {
      for (const fid of node.findingIds) {
        remediatedFindingIds.add(fid);
      }
    }
  }

  // If a cut node is an upstream chokepoint (no direct findings) and cuts ALL paths to downstream findings, include those severed findings
  if (graph && cutNodeIds.size > 0 && entryNodeIds.length > 0) {
    const remainingReachableFindings = new Set<string>();
    const q: string[] = [];
    const visited = new Set<string>();
    for (const entryId of entryNodeIds) {
      if (!cutNodeIds.has(entryId)) {
        visited.add(entryId);
        q.push(entryId);
      }
    }
    let head = 0;
    while (head < q.length && opsUsed < maxOps) {
      const cur = q[head++]!;
      opsUsed++;
      const node = nodeById.get(cur);
      if (node) {
        for (const fid of node.findingIds) remainingReachableFindings.add(fid);
      }
      for (const edge of adjByNodeId.get(cur) ?? []) {
        if (!cutNodeIds.has(edge.to) && !visited.has(edge.to)) {
          visited.add(edge.to);
          q.push(edge.to);
        }
      }
    }
    if (opsUsed >= maxOps) truncated = true;

    for (const cutId of cutNodeIds) {
      // Find findings downstream of cutId in the uncut graph that are NO LONGER reachable after cutting cutNodeIds
      const dq: string[] = [cutId];
      const dSeen = new Set<string>([cutId]);
      let dHead = 0;
      while (dHead < dq.length && opsUsed < maxOps) {
        const cur = dq[dHead++]!;
        opsUsed++;
        const node = nodeById.get(cur);
        if (node) {
          for (const fid of node.findingIds) {
            if (!remainingReachableFindings.has(fid)) {
              remediatedFindingIds.add(fid);
            }
          }
        }
        for (const edge of adjByNodeId.get(cur) ?? []) {
          if (!dSeen.has(edge.to)) {
            dSeen.add(edge.to);
            dq.push(edge.to);
          }
        }
      }
    }
  }

  const remainingFindings = input.findings.filter((f) => !remediatedFindingIds.has(f.id));
  const arcV2 =
    input.appContext && (input.appContext as Partial<ArcContextGraphV2>).schemaVersion === '2.0.0'
      ? (input.appContext as ArcContextGraphV2)
      : undefined;

  const isContextChainTouched = (chain: CompoundExploitChain): boolean => {
    const v4 = chain as CompoundExploitChainV4;
    if (chain.findingIds.some((fid) => remediatedFindingIds.has(fid))) {
      return true;
    }
    for (const nid of v4.cuttableNodeIds ?? []) {
      if (cutNodeIds.has(nid) || appliedTargets.includes(nid)) return true;
      const extracted = extractPathFromGraphNodeId(nid);
      if (extracted && normalizedTargets.some((t) => targetMatchesScopePath(t, extracted))) {
        return true;
      }
    }
    for (const nid of v4.graphPath?.nodeIds ?? []) {
      if (cutNodeIds.has(nid) || appliedTargets.includes(nid)) return true;
      const extracted = extractPathFromGraphNodeId(nid);
      if (extracted && normalizedTargets.some((t) => targetMatchesScopePath(t, extracted))) {
        return true;
      }
    }
    for (const link of chain.links) {
      if (normalizedTargets.some((t) => targetMatchesScopePath(t, link.target))) {
        return true;
      }
    }
    for (const rawScopePart of chain.targetScope.split(/->|,/)) {
      const cleaned = rawScopePart.trim();
      if (cleaned && normalizedTargets.some((t) => targetMatchesScopePath(t, cleaned))) {
        return true;
      }
    }
    for (const hopFile of v4.symbolReachability?.hopFiles ?? []) {
      if (hopFile && normalizedTargets.some((t) => targetMatchesScopePath(t, hopFile))) {
        return true;
      }
    }
    if (
      v4.symbolReachability?.packageName &&
      normalizedTargets.some(
        (t) =>
          t === v4.symbolReachability!.packageName ||
          t === `pkg:${v4.symbolReachability!.packageName}` ||
          t.endsWith(`::${v4.symbolReachability!.packageName}`)
      )
    ) {
      return true;
    }
    for (const asset of chain.sharedAssets ?? []) {
      const stripped = asset.replace(/^(?:file|pkg|route|table):/, '');
      if (
        normalizedTargets.some(
          (t) => t === asset || (stripped && targetMatchesScopePath(t, stripped))
        )
      ) {
        return true;
      }
    }
    return false;
  };

  const afterTaintChains = arcV2?.taintSummaries
    ? correlateTaintLiteChains(arcV2, remainingFindings).filter((c) => !isContextChainTouched(c))
    : beforeExploitChains
        .filter((c) => c.chainType.startsWith('taint-lite-') && !isContextChainTouched(c))
        .map((c) => c as CompoundExploitChainV4);
  const afterContractDriftChains = arcV2
    ? correlateContractDriftChains(arcV2, remainingFindings).filter((c) => !isContextChainTouched(c))
    : beforeExploitChains
        .filter((c) => c.chainType.startsWith('contract-drift-') && !isContextChainTouched(c))
        .map((c) => c as CompoundExploitChainV4);
  const afterAgenticChains = arcV2
    ? correlateAgenticFlowChains(arcV2, remainingFindings).filter((c) => !isContextChainTouched(c))
    : beforeExploitChains
        .filter((c) => c.chainType.startsWith('agentic-') && !isContextChainTouched(c))
        .map((c) => c as CompoundExploitChainV4);

  const afterCorrelation = correlateCompoundChains(remainingFindings, {
    appContext: input.appContext,
    strictCve: input.strictCve,
    ...(input.liveUrl ? { liveUrl: input.liveUrl } : {}),
    ...(input.runtimeMitigation ? { runtimeMitigation: input.runtimeMitigation } : {}),
    taintChains: afterTaintChains,
    contractDriftChains: afterContractDriftChains,
    agenticChains: afterAgenticChains
  });
  const afterCompoundChains = [...afterCorrelation.compoundChains];
  if (!arcV2) {
    const existingAfterKeys = new Set(afterCompoundChains.map((c) => canonicalChainKey(c)));
    for (const bc of beforeExploitChains) {
      const isGraphDependentChain =
        bc.chainType === 'emergent-graph-chain' ||
        bc.chainType === 'reachable-cve-fusion' ||
        bc.id.startsWith('chain-import-hotspot-');
      if (!isGraphDependentChain) continue;
      if (isContextChainTouched(bc)) continue;
      const key = canonicalChainKey(bc);
      if (!existingAfterKeys.has(key)) {
        existingAfterKeys.add(key);
        afterCompoundChains.push(bc);
      }
    }
  }
  const afterExploitChains = afterCompoundChains.filter(
    (c) => c.fusionKind !== 'corroborated-root-cause'
  );
  const afterResults = filterResultsByFindings(input.results, remainingFindings);
  const afterSummary = computeScoreSummary(
    afterResults,
    remainingFindings,
    afterCompoundChains,
    { strictCve: input.strictCve }
  );

  const afterByKey = new Map<string, CompoundExploitChain>();
  for (const ac of afterExploitChains) {
    afterByKey.set(canonicalChainKey(ac), ac);
  }

  const collapsedChainIds: string[] = [];
  const survivingChainIds: string[] = [];
  const partiallySeveredChains: CounterfactualFixDiff['partiallySeveredChains'] = [];
  const allResidualEdges = new Set<string>();

  for (const beforeChain of beforeExploitChains) {
    const key = canonicalChainKey(beforeChain);
    const matchingAfter = afterByKey.get(key) ?? afterExploitChains.find((ac) => ac.id === beforeChain.id);
    const chainFindingSet = new Set(beforeChain.findingIds);
    const beforeGraphStats = countGraphPathsToFindings(chainFindingSet, new Set<string>());
    const afterGraphStats = countGraphPathsToFindings(chainFindingSet, cutNodeIds);
    const pathsBefore = Math.max(1, beforeGraphStats.pathCount);

    if (!matchingAfter) {
      collapsedChainIds.push(beforeChain.id);
      partiallySeveredChains.push({
        chainId: beforeChain.id,
        chainTitle: beforeChain.title,
        megaAuditorName: beforeChain.megaAuditorName,
        status: 'COLLAPSED',
        pathsBefore,
        pathsAfter: 0,
        residualEdgeIds: []
      });
    } else {
      survivingChainIds.push(beforeChain.id);
      for (const re of afterGraphStats.residualEdges) allResidualEdges.add(re);

      const pathsAfter = Math.max(
        matchingAfter.findingIds.length > 0 ? 1 : 0,
        afterGraphStats.pathCount
      );
      const isPartial =
        matchingAfter.findingIds.length < beforeChain.findingIds.length ||
        (beforeGraphStats.pathCount > 0 && afterGraphStats.pathCount < beforeGraphStats.pathCount);

      const status: 'PARTIALLY_SEVERED' | 'SURVIVING' = isPartial ? 'PARTIALLY_SEVERED' : 'SURVIVING';
      partiallySeveredChains.push({
        chainId: beforeChain.id,
        chainTitle: beforeChain.title,
        megaAuditorName: beforeChain.megaAuditorName,
        status,
        pathsBefore,
        pathsAfter,
        residualEdgeIds: afterGraphStats.residualEdges,
        blockingReason:
          isBlockingChain(matchingAfter, { strictCve: input.strictCve })
            ? `Remaining target "${matchingAfter.targetScope}" still keeps ${matchingAfter.megaAuditorName} blocking.`
            : `Residual non-cut paths persist on "${matchingAfter.targetScope}".`
      });
    }
  }

  const residualEdgeIds = [...allResidualEdges].sort();
  const projectedChainZeroStatus: 'PASS' | 'BLOCKED' =
    afterSummary.chainZeroStatus ??
    (afterExploitChains.some((c) => isBlockingChain(c, { strictCve: input.strictCve })) ? 'BLOCKED' : 'PASS');

  const confidenceNote =
    simulationKind === 'WELDPATCH_EXPECTED'
      ? `Projected via ${appliedRecipeIds.join(', ')} on ${appliedTargets.length} target(s): ${collapsedChainIds.length}/${beforeExploitChains.length} exploit chain(s) collapse cleanly; re-run post-patch audit to verify.`
      : `Static counterfactual over ${appliedTargets.length} target(s): ${collapsedChainIds.length}/${beforeExploitChains.length} exploit chain(s) collapse and score shifts ${scoreBefore} -> ${afterSummary.score}.`;

  const tEnd = nowMs();

  return {
    simulationKind,
    appliedTargets,
    appliedRecipeIds,
    chainsBefore: beforeExploitChains.length,
    chainsAfter: afterExploitChains.length,
    collapsedChainIds,
    partiallySeveredChains,
    survivingChainIds,
    residualEdgeIds,
    scoreBefore,
    scoreAfter: afterSummary.score,
    projectedChainZeroStatus,
    confidenceNote,
    stats: {
      dfsStatesVisited: opsUsed,
      truncated,
      elapsedMs: Math.max(0, tEnd - tStart)
    }
  };
}
