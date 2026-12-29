import {
  FORGE_V4_LIMITS,
  fileKeysMatch,
  normalizeFileKey,
  normalizePosixPath,
} from './posixPathUtils.js';
import type {
  AppContextGraph,
  AppContextRouteV2,
  ArcContextGraphV2,
  AuditFinding,
  AuthGuardVerdict,
  SecurityEdgeKind,
  SecurityGraphEdge,
  SecurityGraphNode,
  SecurityGraphV4Stats,
  SecurityNodeKind,
  SymbolReachabilityProof,
  SynthesizedAttackPathV4,
} from '../types.js';

export interface SecurityGraphV4Options {
  symbolProofs?: readonly SymbolReachabilityProof[];
  maxNodes?: number;
  maxEdges?: number;
  maxHubFanIn?: number;
  maxFanoutPerNode?: number;
  maxVulnNodes?: number;
  maxVulnEdges?: number;
  maxQueuePops?: number;
  maxDfsStates?: number;
  maxPathDepth?: number;
  minEmergentDepth?: number;
  maxRawPaths?: number;
  maxEmergentChains?: number;
}

export interface SecurityGraphV4Result {
  nodes: SecurityGraphNode[];
  edges: SecurityGraphEdge[];
  emergentPaths: SynthesizedAttackPathV4[];
  stats: SecurityGraphV4Stats;
}

const NON_BLOCKING_VERDICTS = new Set<AuthGuardVerdict>([
  'FAIL_OPEN_CATCH',
  'METHOD_PARTIAL',
  'UNVERIFIED_SESSION_READ',
  'CLIENT_TRUSTED_JWT_DECODE',
  'IMPORTED_UNCALLED_OR_DEAD',
  'SECURITY_THEATER_STUB',
  'UNKNOWN_CUSTOM_GUARD',
]);

function nowMs(): number {
  if (typeof globalThis.performance !== 'undefined' && typeof globalThis.performance.now === 'function') {
    return globalThis.performance.now();
  }
  return 0;
}

function sanitizeSigPart(value: string): string {
  const cleaned = value
    .trim()
    .toLowerCase()
    .replace(/::/g, ':')
    .replace(/\s+/g, '-')
    .replace(/[^a-z0-9_./:-]+/g, '-');
  return cleaned.length > 0 ? cleaned.slice(0, 72) : 'unknown';
}

function severityRank(sev: 'P0' | 'P1' | 'P2' | undefined): number {
  if (sev === 'P0') return 3;
  if (sev === 'P1') return 2;
  if (sev === 'P2') return 1;
  return 0;
}

function maxSeverity(
  a: 'P0' | 'P1' | 'P2' | undefined,
  b: 'P0' | 'P1' | 'P2' | undefined
): 'P0' | 'P1' | 'P2' | undefined {
  return severityRank(a) >= severityRank(b) ? a : b;
}

function inferImpactCategory(finding: AuditFinding): { label: string; severity: 'P0' | 'P1' | 'P2'; blastRadius: number } {
  const bug = (finding.bugClass ?? '').toLowerCase();
  const sev = finding.severity === 'P0' || finding.severity === 'P1' ? finding.severity : 'P2';

  if (bug.includes('rce') || bug.includes('command') || bug.includes('eval') || bug.includes('prototype-pollution')) {
    return { label: 'remote-code-exec', severity: sev === 'P2' ? 'P1' : sev, blastRadius: 95 };
  }
  if (bug.includes('sql') || bug.includes('rls') || bug.includes('bola') || bug.includes('idor') || bug.includes('overfetch') || bug.includes('tenant')) {
    return { label: 'data-exfiltration', severity: sev === 'P2' ? 'P1' : sev, blastRadius: 90 };
  }
  if (bug.includes('secret') || bug.includes('env') || bug.includes('token') || bug.includes('credential') || bug.includes('rsc-')) {
    return { label: 'secret-exposure', severity: sev === 'P2' ? 'P1' : sev, blastRadius: 88 };
  }
  if (bug.includes('ssrf') || bug.includes('mcp') || bug.includes('tool')) {
    return { label: 'ssrf-tool-pivot', severity: sev === 'P2' ? 'P1' : sev, blastRadius: 82 };
  }
  if (bug.includes('billing') || bug.includes('webhook') || bug.includes('mass-assignment') || bug.includes('priv') || bug.includes('auth')) {
    return { label: 'privilege-escalation', severity: sev === 'P2' ? 'P1' : sev, blastRadius: 85 };
  }
  if (bug.includes('xss') || bug.includes('redirect') || bug.includes('csrf') || bug.includes('cors')) {
    return { label: 'client-session-compromise', severity: sev, blastRadius: 72 };
  }
  if (bug.includes('cve') || bug.includes('malicious') || bug.includes('supply') || bug.includes('dependency')) {
    return { label: 'supply-chain-exploit', severity: sev, blastRadius: 80 };
  }
  return { label: sanitizeSigPart(bug || 'security-impact'), severity: sev, blastRadius: 65 };
}

function classifyFindingNodeTarget(finding: AuditFinding): SecurityNodeKind {
  const bug = (finding.bugClass ?? '').toLowerCase();
  if (bug.includes('secret') || bug.includes('env') || bug.includes('key') || bug.includes('credential') || bug.includes('jwt')) {
    return 'SecretOrEnv';
  }
  if (bug.includes('sql') || bug.includes('rls') || bug.includes('schema') || bug.includes('tenant') || bug.includes('bola') || bug.includes('overfetch') || bug.includes('table') || bug.includes('orm')) {
    return 'DbTable';
  }
  if (bug.includes('ssrf') || bug.includes('mcp') || bug.includes('webhook') || bug.includes('fetch') || bug.includes('tool')) {
    return 'ExternalOrMcpTool';
  }
  if (bug.includes('middleware') || bug.includes('matcher')) {
    return 'Middleware';
  }
  if (bug.includes('cve') || bug.includes('malicious') || bug.includes('prototype') || bug.includes('symbol')) {
    return 'Symbol';
  }
  return 'ImpactSink';
}

function isRouteV2(route: unknown): route is AppContextRouteV2 {
  return Boolean(route && typeof route === 'object' && ('routeKey' in route || 'authVerdict' in route));
}

function edgePassability(
  edge: SecurityGraphEdge,
  fromNode: SecurityGraphNode,
  toNode: SecurityGraphNode
): { admissible: boolean; defeatedVerdict?: AuthGuardVerdict } {
  if (edge.kind === 'PROTECTED_BY') {
    if (edge.bypassed) {
      return {
        admissible: true,
        defeatedVerdict: toNode.guardVerdict ?? fromNode.guardVerdict ?? 'SECURITY_THEATER_STUB',
      };
    }
    const verdict = toNode.guardVerdict;
    if (verdict && NON_BLOCKING_VERDICTS.has(verdict)) {
      return { admissible: true, defeatedVerdict: verdict };
    }
    // Verified blocking middleware/guard blocks direct traversal unless bypassed
    return { admissible: false };
  }

  if (edge.kind === 'BYPASSES_MATCHER' || edge.kind === 'FAIL_OPEN_PASSES_THROUGH') {
    return {
      admissible: true,
      defeatedVerdict:
        toNode.guardVerdict ??
        fromNode.guardVerdict ??
        (edge.kind === 'FAIL_OPEN_PASSES_THROUGH' ? 'FAIL_OPEN_CATCH' : 'UNKNOWN_CUSTOM_GUARD'),
    };
  }

  return { admissible: true };
}

/**
 * Pure CSR traversal & emergent attack path synthesizer over pre-built or context-derived
 * SecurityGraphV4 nodes and edges. Enforces all FORGE_V4_LIMITS integer op-counters
 * deterministically without wall-clock termination loops.
 */
export function traverseSecurityGraphV4(
  rawNodes: readonly SecurityGraphNode[],
  rawEdges: readonly SecurityGraphEdge[],
  opts?: SecurityGraphV4Options
): SecurityGraphV4Result {
  const tStart = nowMs();

  const maxNodes = opts?.maxNodes ?? FORGE_V4_LIMITS.MAX_GRAPH_NODES;
  const maxEdges = opts?.maxEdges ?? FORGE_V4_LIMITS.MAX_GRAPH_EDGES;
  const maxHubFanIn = opts?.maxHubFanIn ?? FORGE_V4_LIMITS.MAX_HUB_FAN_IN;
  const maxFanoutPerNode = opts?.maxFanoutPerNode ?? FORGE_V4_LIMITS.MAX_FANOUT_PER_NODE;
  const maxVulnNodes = opts?.maxVulnNodes ?? FORGE_V4_LIMITS.MAX_VULN_NODES;
  const maxVulnEdges = opts?.maxVulnEdges ?? FORGE_V4_LIMITS.MAX_VULN_EDGES;
  const maxQueuePops = opts?.maxQueuePops ?? FORGE_V4_LIMITS.MAX_QUEUE_POPS;
  const maxDfsStates = opts?.maxDfsStates ?? FORGE_V4_LIMITS.MAX_DFS_STATES;
  const maxPathDepth = opts?.maxPathDepth ?? FORGE_V4_LIMITS.MAX_PATH_DEPTH;
  const minEmergentDepth = opts?.minEmergentDepth ?? FORGE_V4_LIMITS.MIN_EMERGENT_DEPTH;
  const maxRawPaths = opts?.maxRawPaths ?? FORGE_V4_LIMITS.MAX_RAW_PATHS;
  const maxEmergentChains = opts?.maxEmergentChains ?? FORGE_V4_LIMITS.MAX_EMERGENT_CHAINS;

  let truncated = false;
  const truncationReasons: string[] = [];
  const markTruncated = (reason: string) => {
    truncated = true;
    if (!truncationReasons.includes(reason)) {
      truncationReasons.push(reason);
    }
  };

function cmpAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

  // 1. Canonical node deduplication + MAX_GRAPH_NODES bound
  const sortedInputNodes = [...rawNodes].sort((a, b) => cmpAscii(a.id, b.id));
  const nodes: SecurityGraphNode[] = [];
  const nodeIndexById = new Map<string, number>();

  for (const node of sortedInputNodes) {
    if (nodeIndexById.has(node.id)) continue;
    if (nodes.length >= maxNodes) {
      markTruncated(`MAX_GRAPH_NODES(${maxNodes})`);
      break;
    }
    nodeIndexById.set(node.id, nodes.length);
    nodes.push(node);
  }

  // 2. Deduplicate edges + enforce MAX_HUB_FAN_IN, MAX_FANOUT_PER_NODE, MAX_GRAPH_EDGES
  const sortedInputEdges = [...rawEdges].sort((a, b) => {
    const cmpFrom = cmpAscii(a.from, b.from);
    if (cmpFrom !== 0) return cmpFrom;
    const cmpTo = cmpAscii(a.to, b.to);
    if (cmpTo !== 0) return cmpTo;
    const cmpKind = cmpAscii(a.kind, b.kind);
    if (cmpKind !== 0) return cmpKind;
    return cmpAscii(a.id, b.id);
  });

  const numNodes = nodes.length;
  const outDegree = new Int32Array(numNodes);
  const inDegree = new Int32Array(numNodes);
  const edges: SecurityGraphEdge[] = [];
  const seenEdgeKey = new Set<string>();

  for (const edge of sortedInputEdges) {
    const u = nodeIndexById.get(edge.from);
    const v = nodeIndexById.get(edge.to);
    if (u === undefined || v === undefined || u === v) continue;

    const dedupeKey = `${u}->${v}::${edge.kind}::${edge.symbolName ?? ''}`;
    if (seenEdgeKey.has(dedupeKey)) continue;

    if ((outDegree[u] ?? 0) >= maxFanoutPerNode) {
      markTruncated(`MAX_FANOUT_PER_NODE(${maxFanoutPerNode})`);
      continue;
    }
    if ((inDegree[v] ?? 0) >= maxHubFanIn) {
      markTruncated(`MAX_HUB_FAN_IN(${maxHubFanIn})`);
      continue;
    }
    if (edges.length >= maxEdges) {
      markTruncated(`MAX_GRAPH_EDGES(${maxEdges})`);
      break;
    }

    seenEdgeKey.add(dedupeKey);
    outDegree[u] = (outDegree[u] ?? 0) + 1;
    inDegree[v] = (inDegree[v] ?? 0) + 1;
    edges.push(edge);
  }

  const numEdges = edges.length;

  // 3. Build Forward CSR & Reverse CSR integer arrays
  const rowPtr = new Int32Array(numNodes + 1);
  const revRowPtr = new Int32Array(numNodes + 1);

  for (let i = 0; i < numNodes; i++) {
    rowPtr[i + 1] = (rowPtr[i] ?? 0) + (outDegree[i] ?? 0);
    revRowPtr[i + 1] = (revRowPtr[i] ?? 0) + (inDegree[i] ?? 0);
  }

  const colIdx = new Int32Array(numEdges);
  const edgeRef = new Int32Array(numEdges);
  const revColIdx = new Int32Array(numEdges);
  const revEdgeRef = new Int32Array(numEdges);

  const fwdCursor = new Int32Array(rowPtr);
  const revCursor = new Int32Array(revRowPtr);

  for (let eIdx = 0; eIdx < numEdges; eIdx++) {
    const edge = edges[eIdx]!;
    const u = nodeIndexById.get(edge.from)!;
    const v = nodeIndexById.get(edge.to)!;

    const fPos = fwdCursor[u]!;
    fwdCursor[u] = fPos + 1;
    colIdx[fPos] = v;
    edgeRef[fPos] = eIdx;

    const rPos = revCursor[v]!;
    revCursor[v] = rPos + 1;
    revColIdx[rPos] = u;
    revEdgeRef[rPos] = eIdx;
  }

  // 4. Identify Entry seeds & Sink targets
  const entryNodeIndices: number[] = [];
  const sinkNodeIndices: number[] = [];

  for (let i = 0; i < numNodes; i++) {
    const node = nodes[i]!;
    if (node.kind === 'EntrySurface') {
      entryNodeIndices.push(i);
    }
    if (node.kind === 'ImpactSink') {
      sinkNodeIndices.push(i);
    }
  }
  // If no explicit EntrySurface nodes, unguarded public RouteOrAction nodes act as entry surfaces
  if (entryNodeIndices.length === 0) {
    for (let i = 0; i < numNodes; i++) {
      const node = nodes[i]!;
      if (node.kind === 'RouteOrAction') {
        entryNodeIndices.push(i);
      }
    }
  }

  // 5. Bidirectional BFS Prune: G -> G_vuln
  const fwdDist = new Int32Array(numNodes).fill(-1);
  const bwdDist = new Int32Array(numNodes).fill(-1);
  const queue = new Int32Array(numNodes);
  let totalQueuePops = 0;

  let qHead = 0;
  let qTail = 0;
  for (const s of entryNodeIndices) {
    if (fwdDist[s] === -1) {
      fwdDist[s] = 0;
      queue[qTail++] = s;
    }
  }

  while (qHead < qTail) {
    if (totalQueuePops >= maxQueuePops) {
      markTruncated(`MAX_QUEUE_POPS(${maxQueuePops})`);
      break;
    }
    const u = queue[qHead++]!;
    totalQueuePops++;
    const d = fwdDist[u]!;
    if (d >= maxPathDepth) continue;

    const fromNode = nodes[u]!;
    const start = rowPtr[u]!;
    const end = rowPtr[u + 1]!;
    for (let p = start; p < end; p++) {
      const v = colIdx[p]!;
      if (fwdDist[v] !== -1) continue;
      const e = edges[edgeRef[p]!]!;
      const toNode = nodes[v]!;
      if (!edgePassability(e, fromNode, toNode).admissible) continue;
      fwdDist[v] = d + 1;
      queue[qTail++] = v;
    }
  }

  qHead = 0;
  qTail = 0;
  for (const t of sinkNodeIndices) {
    if (bwdDist[t] === -1) {
      bwdDist[t] = 0;
      queue[qTail++] = t;
    }
  }

  while (qHead < qTail) {
    if (totalQueuePops >= maxQueuePops) {
      markTruncated(`MAX_QUEUE_POPS(${maxQueuePops})`);
      break;
    }
    const v = queue[qHead++]!;
    totalQueuePops++;
    const d = bwdDist[v]!;
    if (d >= maxPathDepth) continue;

    const toNode = nodes[v]!;
    const start = revRowPtr[v]!;
    const end = revRowPtr[v + 1]!;
    for (let p = start; p < end; p++) {
      const u = revColIdx[p]!;
      if (bwdDist[u] !== -1) continue;
      const e = edges[revEdgeRef[p]!]!;
      const fromNode = nodes[u]!;
      if (!edgePassability(e, fromNode, toNode).admissible) continue;
      bwdDist[u] = d + 1;
      queue[qTail++] = u;
    }
  }

  // Pruned subgraph mask G_vuln
  const inVulnSubgraph = new Uint8Array(numNodes);
  let vulnSubgraphNodes = 0;
  for (let i = 0; i < numNodes; i++) {
    const fd = fwdDist[i]!;
    const bd = bwdDist[i]!;
    if (fd >= 0 && bd >= 0 && fd + bd <= maxPathDepth) {
      if (vulnSubgraphNodes >= maxVulnNodes) {
        markTruncated(`MAX_VULN_NODES(${maxVulnNodes})`);
        break;
      }
      inVulnSubgraph[i] = 1;
      vulnSubgraphNodes++;
    }
  }

  let vulnSubgraphEdges = 0;
  for (let eIdx = 0; eIdx < numEdges; eIdx++) {
    const e = edges[eIdx]!;
    const u = nodeIndexById.get(e.from)!;
    const v = nodeIndexById.get(e.to)!;
    if (inVulnSubgraph[u] === 1 && inVulnSubgraph[v] === 1) {
      vulnSubgraphEdges++;
      if (vulnSubgraphEdges >= maxVulnEdges) {
        markTruncated(`MAX_VULN_EDGES(${maxVulnEdges})`);
        break;
      }
    }
  }

  // 6. Symbol proof lookup by symbolName or filePath
  const symbolProofBySymbol = new Map<string, SymbolReachabilityProof>();
  if (opts?.symbolProofs) {
    for (const proof of opts.symbolProofs) {
      for (const sym of proof.matchedSymbols) {
        const key = `${proof.packageName}::${sym}`.toLowerCase();
        if (!symbolProofBySymbol.has(key)) {
          symbolProofBySymbol.set(key, proof);
        }
        if (!symbolProofBySymbol.has(sym.toLowerCase())) {
          symbolProofBySymbol.set(sym.toLowerCase(), proof);
        }
      }
    }
  }

  // 7. Cycle-pruned Admissible DFS synthesizing emergent chains (depth 3..5)
  const onPath = new Uint8Array(numNodes);
  const pathNodes: number[] = [];
  const pathEdges: number[] = [];
  const rawPaths: SynthesizedAttackPathV4[] = [];
  let dfsStatesVisited = 0;
  let flowAugmentsRun = 0;

  const dfs = (
    u: number,
    depth: number,
    defeatedVerdict: AuthGuardVerdict | undefined,
    matchedProof: SymbolReachabilityProof | undefined
  ): void => {
    if (rawPaths.length >= maxRawPaths || dfsStatesVisited >= maxDfsStates) {
      if (rawPaths.length >= maxRawPaths) markTruncated(`MAX_RAW_PATHS(${maxRawPaths})`);
      if (dfsStatesVisited >= maxDfsStates) markTruncated(`MAX_DFS_STATES(${maxDfsStates})`);
      return;
    }
    dfsStatesVisited++;

    const uNode = nodes[u]!;
    let nextProof = matchedProof;
    if (!nextProof && uNode.symbolName) {
      nextProof = symbolProofBySymbol.get(uNode.symbolName.toLowerCase());
    }

    if (uNode.kind === 'ImpactSink' && depth >= minEmergentDepth && pathEdges.length >= minEmergentDepth - 1) {
      flowAugmentsRun++;
      const entryNode = nodes[pathNodes[0]!]!;
      const pivotNode = nodes[pathNodes[Math.max(1, pathNodes.length - 2)]!]!;
      const sinkNode = uNode;
      const structuralSignature = `emergent-graph-chain::${sanitizeSigPart(entryNode.label)}::${sanitizeSigPart(pivotNode.label)}::${sanitizeSigPart(sinkNode.label)}`;

      rawPaths.push({
        nodeIds: pathNodes.map((idx) => nodes[idx]!.id),
        edgeIds: pathEdges.map((eIdx) => edges[eIdx]!.id),
        depth,
        structuralSignature,
        ...(defeatedVerdict ? { defeatedGuardVerdict: defeatedVerdict } : {}),
        ...(nextProof ? { symbolProof: nextProof } : {}),
      });
      return;
    }

    if (depth >= maxPathDepth) return;

    const start = rowPtr[u]!;
    const end = rowPtr[u + 1]!;
    for (let p = start; p < end; p++) {
      if (rawPaths.length >= maxRawPaths || dfsStatesVisited >= maxDfsStates) break;

      const v = colIdx[p]!;
      if (inVulnSubgraph[v] !== 1 || onPath[v] === 1) continue;

      // Admissible distance bound check: can we still reach a sink within maxPathDepth?
      const remBwd = bwdDist[v]!;
      if (remBwd < 0 || depth + 1 + remBwd > maxPathDepth + 1) continue;

      const eIdx = edgeRef[p]!;
      const e = edges[eIdx]!;
      const toNode = nodes[v]!;
      const pass = edgePassability(e, uNode, toNode);
      if (!pass.admissible) continue;

      onPath[v] = 1;
      pathNodes.push(v);
      pathEdges.push(eIdx);

      dfs(
        v,
        depth + 1,
        defeatedVerdict ?? pass.defeatedVerdict,
        nextProof
      );

      pathEdges.pop();
      pathNodes.pop();
      onPath[v] = 0;
    }
  };

  for (const entryIdx of entryNodeIndices) {
    if (inVulnSubgraph[entryIdx] !== 1) continue;
    if (rawPaths.length >= maxRawPaths || dfsStatesVisited >= maxDfsStates) break;
    onPath[entryIdx] = 1;
    pathNodes.push(entryIdx);
    dfs(entryIdx, 1, nodes[entryIdx]!.guardVerdict, undefined);
    pathNodes.pop();
    onPath[entryIdx] = 0;
  }

  // 8. Deduplicate emergent paths by structuralSignature, preferring higher severity/depth within 3..5
  const bySignature = new Map<string, SynthesizedAttackPathV4>();
  for (const p of rawPaths) {
    const existing = bySignature.get(p.structuralSignature);
    if (!existing) {
      bySignature.set(p.structuralSignature, p);
      continue;
    }
    // Deterministic preference: path with defeatedGuardVerdict or symbolProof or shorter depth
    const pScore = (p.defeatedGuardVerdict ? 2 : 0) + (p.symbolProof ? 2 : 0) - p.depth * 0.1;
    const eScore = (existing.defeatedGuardVerdict ? 2 : 0) + (existing.symbolProof ? 2 : 0) - existing.depth * 0.1;
    if (pScore > eScore) {
      bySignature.set(p.structuralSignature, p);
    }
  }

  const emergentPaths = Array.from(bySignature.values())
    .sort((a, b) => cmpAscii(a.structuralSignature, b.structuralSignature))
    .slice(0, maxEmergentChains);

  if (bySignature.size > maxEmergentChains) {
    markTruncated(`MAX_EMERGENT_CHAINS(${maxEmergentChains})`);
  }

  const solverMode: SecurityGraphV4Stats['solverMode'] = truncated
    ? 'greedy-budget-fallback'
    : vulnSubgraphNodes <= 256 && emergentPaths.length < maxEmergentChains
      ? 'dominator-min-cut'
      : 'dominator-greedy';

  const tEnd = nowMs();

  return {
    nodes,
    edges,
    emergentPaths,
    stats: {
      totalNodes: nodes.length,
      totalEdges: edges.length,
      vulnSubgraphNodes,
      vulnSubgraphEdges,
      dfsStatesVisited,
      flowAugmentsRun,
      solverMode,
      truncated,
      ...(truncationReasons.length > 0 ? { truncationReason: truncationReasons.join('; ') } : {}),
      elapsedMs: Math.max(0, tEnd - tStart),
    },
  };
}

/**
 * Builds the typed 8-node CSR SecurityGraphV4 from ArcContextGraphV2 (or AppContextGraph)
 * plus AuditFinding[] and optional SymbolReachabilityProof[], then runs bidirectional
 * BFS pruning and cycle-pruned admissible DFS to synthesize emergent 3..5 hop attack paths.
 */
export function buildAndTraverseSecurityGraphV4(
  appContext: ArcContextGraphV2 | AppContextGraph | undefined,
  findings: readonly AuditFinding[],
  opts?: SecurityGraphV4Options
): SecurityGraphV4Result {
  const nodesMap = new Map<string, SecurityGraphNode>();
  const edgesList: SecurityGraphEdge[] = [];
  let edgeSeq = 0;

  const ensureNode = (spec: Omit<SecurityGraphNode, 'findingIds' | 'auditorIds'> & {
    findingIds?: string[];
    auditorIds?: string[];
  }): SecurityGraphNode => {
    const existing = nodesMap.get(spec.id);
    if (existing) {
      if (spec.findingIds) {
        for (const fid of spec.findingIds) {
          if (!existing.findingIds.includes(fid)) existing.findingIds.push(fid);
        }
      }
      if (spec.auditorIds) {
        for (const aid of spec.auditorIds) {
          if (!existing.auditorIds.includes(aid)) existing.auditorIds.push(aid);
        }
      }
      existing.severity = maxSeverity(existing.severity, spec.severity);
      existing.blastRadius = Math.max(existing.blastRadius, spec.blastRadius);
      for (const cm of spec.weldPatchCodemodIds) {
        if (!existing.weldPatchCodemodIds.includes(cm)) existing.weldPatchCodemodIds.push(cm);
      }
      if (spec.guardVerdict && !existing.guardVerdict) {
        existing.guardVerdict = spec.guardVerdict;
      }
      return existing;
    }
    const created: SecurityGraphNode = {
      ...spec,
      findingIds: [...(spec.findingIds ?? [])],
      auditorIds: [...(spec.auditorIds ?? [])],
      weldPatchCodemodIds: [...spec.weldPatchCodemodIds],
    };
    nodesMap.set(spec.id, created);
    return created;
  };

  const addEdge = (
    from: string,
    to: string,
    kind: SecurityEdgeKind,
    extra?: { hopWeight?: number; symbolName?: string; bypassed?: boolean; evidence?: string }
  ): void => {
    edgesList.push({
      id: `edge::${++edgeSeq}`,
      from,
      to,
      kind,
      hopWeight: extra?.hopWeight ?? 1,
      ...(extra?.symbolName ? { symbolName: extra.symbolName } : {}),
      ...(extra?.bypassed !== undefined ? { bypassed: extra.bypassed } : {}),
      ...(extra?.evidence ? { evidence: extra.evidence } : {}),
    });
  };

  const routes = appContext?.routes ?? [];
  const v2Context = appContext as ArcContextGraphV2 | undefined;
  const middlewareMounts = v2Context?.middlewareMounts ?? [];
  const bypassHints = v2Context?.matcherBypassHints ?? [];
  const bypassHintRouteKeys =
    bypassHints.length > 0
      ? new Set<string>(bypassHints.map((h) => h.routeKey).filter(Boolean))
      : null;
  const failOpenMwIds = new Set<string>();
  for (const mw of middlewareMounts) {
    if (mw.callsNextBeforeAuth || NON_BLOCKING_VERDICTS.has(mw.guardVerdict)) {
      failOpenMwIds.add(mw.id);
    }
  }

  // Zero-allocation pre-pass: identify whether ANY route is admissible before creating Sets/Maps/Nodes
  let hasAdmissibleRoute = false;
  if (routes.length > 0) {
    for (const route of routes) {
      const rV2 = route as Partial<AppContextRouteV2>;
      const authVerdict: AuthGuardVerdict | undefined = rV2.authVerdict;
      const isProtectedBlocking =
        Boolean(rV2.authGuardValid ?? route.hasAuthGuard) &&
        (authVerdict === undefined || authVerdict === 'VERIFIED_BLOCKING' || authVerdict === 'MIDDLEWARE_INHERITED');
      if (!isProtectedBlocking) {
        hasAdmissibleRoute = true;
        break;
      }
      if (rV2.bypassedMiddlewareIds && rV2.bypassedMiddlewareIds.length > 0) {
        hasAdmissibleRoute = true;
        break;
      }
      if (rV2.inheritedMiddlewareIds?.some((mwId) => failOpenMwIds.has(mwId))) {
        hasAdmissibleRoute = true;
        break;
      }
      if (bypassHintRouteKeys) {
        const normFile = normalizeFileKey(route.filePath) ?? route.filePath.toLowerCase();
        const routeKey = rV2.routeKey ?? `${normFile}::${route.method.toUpperCase()}::${route.path}`;
        if (bypassHintRouteKeys.has(routeKey)) {
          hasAdmissibleRoute = true;
          break;
        }
      }
    }
  }

  // Fast exit when there are zero admissible routes and zero standalone findings outside route files
  if (routes.length > 0 && !hasAdmissibleRoute) {
    let anyStandalone = false;
    if (findings.length > 0) {
      const guardedFiles = new Set<string>();
      for (const route of routes) {
        const nf = normalizeFileKey(route.filePath);
        if (nf) guardedFiles.add(nf);
      }
      for (const f of findings) {
        const nf = f.filePath ? normalizeFileKey(f.filePath) : null;
        if (nf && !guardedFiles.has(nf)) {
          anyStandalone = true;
          break;
        }
      }
    }
    if (!anyStandalone) {
      return {
        nodes: [],
        edges: [],
        emergentPaths: [],
        stats: {
          totalNodes: 0,
          totalEdges: 0,
          vulnSubgraphNodes: 0,
          vulnSubgraphEdges: 0,
          dfsStatesVisited: 0,
          flowAugmentsRun: 0,
          solverMode: 'dominator-min-cut',
          truncated: false,
          elapsedMs: 0,
        },
      };
    }
  }

  const routeNodesByNormFile = new Map<string, SecurityGraphNode[]>();
  const routeNodeByKey = new Map<string, SecurityGraphNode>();

  // 1. EntrySurface, Middleware, RouteOrAction nodes & edges (pruned to admissible/unblocked surfaces)
  const middlewareMountById = new Map(middlewareMounts.map((mw) => [mw.id, mw]));
  const middlewareNodeById = new Map<string, SecurityGraphNode>();
  const middlewareNodesByNormFile = new Map<string, SecurityGraphNode[]>();

  const ensureMiddlewareNode = (mwId: string): SecurityGraphNode | undefined => {
    const existing = middlewareNodeById.get(mwId);
    if (existing) return existing;
    const mw = middlewareMountById.get(mwId);
    if (!mw) return undefined;
    const mwNodeId = `mw::${mw.id}`;
    const verdict: AuthGuardVerdict = mw.callsNextBeforeAuth
      ? 'FAIL_OPEN_CATCH'
      : mw.guardVerdict;
    const label = mw.guardNames.length > 0 ? mw.guardNames[0]! : `${mw.framework}:${mw.basePrefix || mw.id}`;
    const mwNode = ensureNode({
      id: mwNodeId,
      kind: 'Middleware',
      label,
      filePath: normalizePosixPath(mw.filePath),
      line: mw.mountLine,
      guardVerdict: verdict,
      blastRadius: 70,
      fixEffort: 1.5,
      weldPatchCodemodIds: [],
    });
    middlewareNodeById.set(mw.id, mwNode);
    const nf = normalizeFileKey(mw.filePath) ?? mw.filePath.toLowerCase();
    const arr = middlewareNodesByNormFile.get(nf) ?? [];
    arr.push(mwNode);
    middlewareNodesByNormFile.set(nf, arr);
    return mwNode;
  };

  const admissibleRouteNorms = new Set<string>();
  const guardedRouteFiles = new Set<string>();

  for (const route of routes) {
    const normFile = normalizeFileKey(route.filePath) ?? route.filePath.toLowerCase();
    const routeKey = isRouteV2(route) && route.routeKey
      ? route.routeKey
      : `${normFile}::${route.method.toUpperCase()}::${route.path}`;

    const rV2 = route as Partial<AppContextRouteV2>;
    const authVerdict: AuthGuardVerdict | undefined = rV2.authVerdict;
    const isProtectedBlocking =
      Boolean(rV2.authGuardValid ?? route.hasAuthGuard) &&
      (authVerdict === undefined || authVerdict === 'VERIFIED_BLOCKING' || authVerdict === 'MIDDLEWARE_INHERITED');
    const inheritedMwIds = rV2.inheritedMiddlewareIds ?? [];
    const bypassedMwIds = rV2.bypassedMiddlewareIds ?? [];
    const hasFailOpenInheritedMw = inheritedMwIds.some((mwId) => {
      const mw = middlewareMountById.get(mwId);
      return Boolean(mw && (mw.callsNextBeforeAuth || NON_BLOCKING_VERDICTS.has(mw.guardVerdict)));
    });
    const isAdmissibleRoute =
      !isProtectedBlocking ||
      bypassedMwIds.length > 0 ||
      Boolean(bypassHintRouteKeys?.has(routeKey)) ||
      hasFailOpenInheritedMw;

    if (!isAdmissibleRoute) {
      guardedRouteFiles.add(normFile);
      continue;
    }

    admissibleRouteNorms.add(normFile);
    const entryId = `entry::${routeKey}`;
    const routeId = `route::${routeKey}`;

    ensureNode({
      id: entryId,
      kind: 'EntrySurface',
      label: `${route.method.toUpperCase()} ${route.path}`,
      filePath: normalizePosixPath(route.filePath),
      ...(rV2.startLine ? { line: rV2.startLine } : {}),
      blastRadius: 55,
      fixEffort: 1.0,
      weldPatchCodemodIds: [],
    });

    const routeNode = ensureNode({
      id: routeId,
      kind: 'RouteOrAction',
      label: `${route.method.toUpperCase()} ${route.path}`,
      filePath: normalizePosixPath(route.filePath),
      ...(rV2.startLine ? { line: rV2.startLine } : {}),
      ...(authVerdict ? { guardVerdict: authVerdict } : {}),
      blastRadius: route.isAdminOrSensitive || route.isPaymentRoute || (rV2.tablesTouched?.length ?? 0) > 0 ? 78 : 60,
      fixEffort: 1.5,
      weldPatchCodemodIds: [],
    });

    routeNodeByKey.set(routeKey, routeNode);
    const arr = routeNodesByNormFile.get(normFile) ?? [];
    arr.push(routeNode);
    routeNodesByNormFile.set(normFile, arr);

    if (bypassedMwIds.length > 0) {
      for (const mwId of bypassedMwIds) {
        const mwNode = ensureMiddlewareNode(mwId);
        if (mwNode) {
          addEdge(entryId, mwNode.id, 'BYPASSES_MATCHER', {
            bypassed: true,
            evidence: rV2.bypassReason ?? 'matcher-bypass',
          });
          addEdge(mwNode.id, routeId, 'ROUTES_TO');
        }
      }
    } else if (inheritedMwIds.length > 0) {
      for (const mwId of inheritedMwIds) {
        const mwNode = ensureMiddlewareNode(mwId);
        if (mwNode) {
          if (mwNode.guardVerdict === 'FAIL_OPEN_CATCH') {
            addEdge(entryId, mwNode.id, 'FAIL_OPEN_PASSES_THROUGH', { evidence: 'fail-open-catch' });
            addEdge(mwNode.id, routeId, 'ROUTES_TO');
          } else {
            addEdge(entryId, mwNode.id, 'PROTECTED_BY', { bypassed: !isProtectedBlocking });
            addEdge(mwNode.id, routeId, 'ROUTES_TO');
          }
        } else {
          addEdge(entryId, routeId, 'ROUTES_TO');
        }
      }
    } else if (isProtectedBlocking) {
      const inlineGuardNode = ensureNode({
        id: `mw-inline::${routeKey}`,
        kind: 'Middleware',
        label: route.authGuardNames[0] ?? 'inlineAuthGuard',
        filePath: normalizePosixPath(route.filePath),
        ...(rV2.startLine ? { line: rV2.startLine } : {}),
        guardVerdict: authVerdict ?? 'VERIFIED_BLOCKING',
        blastRadius: 30,
        fixEffort: 1.0,
        weldPatchCodemodIds: [],
      });
      addEdge(entryId, inlineGuardNode.id, 'PROTECTED_BY', { bypassed: false });
      addEdge(inlineGuardNode.id, routeId, 'ROUTES_TO');
    } else {
      addEdge(entryId, routeId, 'ROUTES_TO');
    }

    for (const tbl of rV2.tablesTouched ?? []) {
      const tblId = `table::${tbl.toLowerCase()}`;
      ensureNode({
        id: tblId,
        kind: 'DbTable',
        label: `table:${tbl}`,
        filePath: normalizePosixPath(route.filePath),
        blastRadius: 82,
        fixEffort: 2.5,
        weldPatchCodemodIds: [],
      });
      addEdge(routeId, tblId, 'QUERIES_TABLE');
    }
  }

  // Env bindings & External/MCP tool refs from ArcContextGraphV2
  for (const [rawFile, envKeys] of Object.entries(v2Context?.envBindings ?? {})) {
    const nf = normalizeFileKey(rawFile) ?? rawFile.toLowerCase();
    for (const envKey of envKeys) {
      const envId = `env::${envKey}`;
      ensureNode({
        id: envId,
        kind: 'SecretOrEnv',
        label: `env:${envKey}`,
        filePath: normalizePosixPath(rawFile),
        blastRadius: 80,
        fixEffort: 1.5,
        weldPatchCodemodIds: [],
      });
      for (const rn of routeNodesByNormFile.get(nf) ?? []) {
        addEdge(rn.id, envId, 'USES_ENV_SECRET', { evidence: envKey });
      }
    }
  }

  for (const [rawFile, extRefs] of Object.entries(v2Context?.externalOrMcpRefs ?? {})) {
    const nf = normalizeFileKey(rawFile) ?? rawFile.toLowerCase();
    for (const ref of extRefs) {
      const extId = `ext::${sanitizeSigPart(ref)}`;
      ensureNode({
        id: extId,
        kind: 'ExternalOrMcpTool',
        label: ref,
        filePath: normalizePosixPath(rawFile),
        blastRadius: 75,
        fixEffort: 1.5,
        weldPatchCodemodIds: [],
      });
      for (const rn of routeNodesByNormFile.get(nf) ?? []) {
        addEdge(rn.id, extId, 'INVOKES_TOOL', { evidence: ref });
      }
    }
  }

  // Matcher bypass hints
  for (const hint of v2Context?.matcherBypassHints ?? []) {
    const mwNode = ensureMiddlewareNode(hint.middlewareId);
    const routeNode = hint.routeKey ? routeNodeByKey.get(hint.routeKey) : undefined;
    if (mwNode && routeNode) {
      const entryId = `entry::${hint.routeKey}`;
      if (nodesMap.has(entryId)) {
        addEdge(entryId, mwNode.id, 'BYPASSES_MATCHER', {
          bypassed: true,
          evidence: hint.reason,
        });
        addEdge(mwNode.id, routeNode.id, 'ROUTES_TO');
      }
    }
  }

  const hasAdmissibleSurface = admissibleRouteNorms.size > 0 || routes.length === 0;

  // Fast exit already handled above when routes.length > 0 && !hasAdmissibleRoute && !anyStandalone

  // Pre-seed backward cone of files reachable to any ImpactSink / finding / env / db / external / symbolProof
  const findingSeedFiles = new Set<string>();
  const advisoryPkgNames = new Set<string>();
  const backwardConeFiles = new Set<string>();
  const rawImportEntries =
    hasAdmissibleSurface && findings.length > 0
      ? Object.entries(appContext?.importEdges ?? {})
      : [];

  if (hasAdmissibleSurface && findings.length > 0) {
    for (const f of findings) {
      if (f.filePath) {
        const nf = normalizeFileKey(f.filePath);
        if (nf) findingSeedFiles.add(nf);
      }
    }
    for (const rawFile of Object.keys(v2Context?.envBindings ?? {})) {
      const nf = normalizeFileKey(rawFile);
      if (nf) findingSeedFiles.add(nf);
    }
    for (const rawFile of Object.keys(v2Context?.dbTableRefs ?? {})) {
      const nf = normalizeFileKey(rawFile);
      if (nf) findingSeedFiles.add(nf);
    }
    for (const rawFile of Object.keys(v2Context?.externalOrMcpRefs ?? {})) {
      const nf = normalizeFileKey(rawFile);
      if (nf) findingSeedFiles.add(nf);
    }
    for (const proof of opts?.symbolProofs ?? []) {
      if (proof.verdict === 'UNREACHABLE_SYMBOL_PROVEN') continue;
      advisoryPkgNames.add(proof.packageName.toLowerCase());
      for (const hf of proof.hopFiles) {
        const nf = normalizeFileKey(hf);
        if (nf) findingSeedFiles.add(nf);
      }
    }
    for (const nf of findingSeedFiles) backwardConeFiles.add(nf);
  }

  if (rawImportEntries.length > 0 && findingSeedFiles.size > 0) {
    const revImport = new Map<string, string[]>();
    let revOps = 0;
    for (const [fromRaw, targets] of rawImportEntries) {
      if (revOps >= FORGE_V4_LIMITS.MAX_GRAPH_EDGES) break;
      const fromNorm = normalizeFileKey(fromRaw);
      if (!fromNorm) continue;
      for (const toRaw of targets) {
        if (revOps >= FORGE_V4_LIMITS.MAX_GRAPH_EDGES) break;
        const toNorm = normalizeFileKey(toRaw);
        if (!toNorm || fromNorm === toNorm) continue;
        revOps++;
        let list = revImport.get(toNorm);
        if (!list) {
          list = [];
          revImport.set(toNorm, list);
        }
        if (list.length < FORGE_V4_LIMITS.MAX_HUB_FAN_IN) list.push(fromNorm);
      }
    }
    let frontier = [...findingSeedFiles];
    for (let hop = 0; hop < 2 && frontier.length > 0; hop++) {
      const next: string[] = [];
      for (const f of frontier) {
        for (const caller of revImport.get(f) ?? []) {
          if (!backwardConeFiles.has(caller)) {
            backwardConeFiles.add(caller);
            next.push(caller);
          }
        }
      }
      frontier = next;
    }
  }

  // 2. Symbol edges & SymbolReachabilityProofs (pruned to active advisory packages & sink-reaching files)
  if (hasAdmissibleSurface && findings.length > 0) {
    for (const se of v2Context?.symbolEdges ?? []) {
      const pkgLower = se.targetPackage?.toLowerCase();
      const targetFileNorm = se.targetFile ? normalizeFileKey(se.targetFile) : null;
      const isAdvisoryPkg = Boolean(pkgLower && advisoryPkgNames.has(pkgLower));
      const reachesSinkFile = Boolean(targetFileNorm && backwardConeFiles.has(targetFileNorm));
      if (!isAdvisoryPkg && !reachesSinkFile) continue;

      const fromNorm = normalizeFileKey(se.fromFile) ?? se.fromFile.toLowerCase();
      const symName = se.calledMembers?.[0] ?? se.importedName ?? se.localName;
      const targetRaw = se.targetFile ?? se.targetPackage ?? se.specifier;
      const targetNorm = normalizeFileKey(targetRaw) ?? targetRaw.toLowerCase();
      const symId = `sym::${targetNorm}::${symName}`;
      ensureNode({
        id: symId,
        kind: 'Symbol',
        label: symName,
        filePath: se.targetFile ? normalizePosixPath(se.targetFile) : undefined,
        symbolName: symName,
        blastRadius: 70,
        fixEffort: 1.5,
        weldPatchCodemodIds: [],
      });

      const routeMatches = routeNodesByNormFile.get(fromNorm) ?? [];
      for (const rn of routeMatches) {
        addEdge(
          rn.id,
          symId,
          se.isCalled ? 'CALLS_SYMBOL' : se.resolution === 'RESOLVED_BARREL' ? 'REEXPORTS_SYMBOL' : 'IMPORTS_SYMBOL',
          { symbolName: symName }
        );
      }
    }
  }

  for (const proof of opts?.symbolProofs ?? []) {
    if (proof.verdict === 'UNREACHABLE_SYMBOL_PROVEN') continue;
    const syms = proof.matchedSymbols.length > 0 ? proof.matchedSymbols : [proof.packageName];
    for (const sym of syms) {
      const symId = `sym::${proof.packageName}::${sym}`;
      ensureNode({
        id: symId,
        kind: 'Symbol',
        label: `${proof.packageName}.${sym}`,
        symbolName: sym,
        severity: proof.verdict === 'REACHABLE_SYMBOL_CONFIRMED' ? 'P0' : 'P1',
        blastRadius: proof.verdict === 'REACHABLE_SYMBOL_CONFIRMED' ? 88 : 76,
        fixEffort: 2.5,
        weldPatchCodemodIds: [],
      });
      for (const hopFile of proof.hopFiles) {
        const nf = normalizeFileKey(hopFile) ?? hopFile.toLowerCase();
        const routeMatches = routeNodesByNormFile.get(nf) ?? [];
        for (const rn of routeMatches) {
          addEdge(rn.id, symId, 'CALLS_SYMBOL', { symbolName: sym });
        }
      }
      for (const routeEntry of proof.entryRoutes) {
        const rn = routeNodeByKey.get(routeEntry);
        if (rn) {
          addEdge(rn.id, symId, 'CALLS_SYMBOL', { symbolName: sym });
        }
      }
    }
  }

  // 3. DbSchema / DbTableRefs (Record<filePath, tableNames[]>)
  for (const [rawFile, tables] of Object.entries(v2Context?.dbTableRefs ?? {})) {
    const nf = normalizeFileKey(rawFile) ?? rawFile.toLowerCase();
    for (const tbl of tables) {
      const tblId = `table::${tbl.toLowerCase()}`;
      ensureNode({
        id: tblId,
        kind: 'DbTable',
        label: `table:${tbl}`,
        filePath: normalizePosixPath(rawFile),
        blastRadius: 85,
        fixEffort: 2.5,
        weldPatchCodemodIds: [],
      });
      for (const rn of routeNodesByNormFile.get(nf) ?? []) {
        addEdge(rn.id, tblId, 'QUERIES_TABLE', { evidence: tbl });
      }
    }
  }

  // 4. Import edges linking intermediate files (pruned strictly to files in backwardConeFiles)
  const fileIntermediateNode = (normFile: string, rawPath: string): SecurityGraphNode => {
    const id = `file-sym::${normFile}`;
    return ensureNode({
      id,
      kind: 'Symbol',
      label: normalizePosixPath(rawPath).split('/').pop() ?? normFile,
      filePath: normalizePosixPath(rawPath),
      blastRadius: 55,
      fixEffort: 1.0,
      weldPatchCodemodIds: [],
    });
  };

  if (findings.length > 0 && backwardConeFiles.size > 0) {
    for (const [fromRaw, targets] of rawImportEntries) {
      const fromNorm = normalizeFileKey(fromRaw);
      if (!fromNorm) continue;
      const fromRoutes = routeNodesByNormFile.get(fromNorm) ?? [];
      if (fromRoutes.length === 0 && !backwardConeFiles.has(fromNorm)) continue;

      for (const toRaw of targets) {
        const toNorm = normalizeFileKey(toRaw);
        if (!toNorm || fromNorm === toNorm) continue;
        if (!backwardConeFiles.has(toNorm)) continue;

        const toSym = fileIntermediateNode(toNorm, toRaw);
        if (fromRoutes.length > 0) {
          for (const rn of fromRoutes) {
            addEdge(rn.id, toSym.id, 'IMPORTS_SYMBOL');
          }
        } else {
          const fromSym = fileIntermediateNode(fromNorm, fromRaw);
          addEdge(fromSym.id, toSym.id, 'IMPORTS_SYMBOL');
        }
      }
    }
  }

  // Build stem map once for O(1) finding -> route lookup
  const routeNodesByStem = new Map<string, SecurityGraphNode[]>();
  let hasAbsRoute = false;
  for (const [nf, rList] of routeNodesByNormFile.entries()) {
    if (nf.startsWith('/') || /^[a-z]:\//.test(nf)) hasAbsRoute = true;
    const stem = nf.replace(/\.(?:[cm]?[jt]sx?|py)$/, '').replace(/\/index$/, '');
    let sList = routeNodesByStem.get(stem);
    if (!sList) {
      sList = [];
      routeNodesByStem.set(stem, sList);
    }
    sList.push(...rList);
  }

  // 5. Wire AuditFindings into Asset/Intermediate nodes -> ImpactSink nodes
  for (const finding of findings) {
    const fNorm = finding.filePath ? normalizeFileKey(finding.filePath) ?? '' : '';
    if (!hasAdmissibleSurface && (!fNorm || guardedRouteFiles.has(fNorm))) {
      continue;
    }
    if (fNorm && guardedRouteFiles.has(fNorm) && !admissibleRouteNorms.has(fNorm)) {
      continue;
    }
    const impact = inferImpactCategory(finding);
    const sinkId = `sink::${impact.label}::${fNorm || finding.id}`;
    const sinkNode = ensureNode({
      id: sinkId,
      kind: 'ImpactSink',
      label: impact.label,
      ...(finding.filePath ? { filePath: normalizePosixPath(finding.filePath) } : {}),
      ...(finding.line ? { line: finding.line } : {}),
      severity: impact.severity,
      findingIds: [finding.id],
      auditorIds: finding.auditorId ? [finding.auditorId] : [],
      blastRadius: impact.blastRadius,
      fixEffort: impact.severity === 'P0' ? 4.0 : impact.severity === 'P1' ? 2.5 : 1.5,
      weldPatchCodemodIds: [],
    });

    const targetKind = classifyFindingNodeTarget(finding);

    // O(1) route lookup with stem & absolute suffix fallback
    let sourceNodes: SecurityGraphNode[] = [];
    if (fNorm) {
      const exactRoutes = routeNodesByNormFile.get(fNorm);
      if (exactRoutes && exactRoutes.length > 0) {
        sourceNodes = exactRoutes;
      } else {
        const fStem = fNorm.replace(/\.(?:[cm]?[jt]sx?|py)$/, '').replace(/\/index$/, '');
        const stemRoutes = routeNodesByStem.get(fStem);
        if (stemRoutes && stemRoutes.length > 0) {
          sourceNodes = stemRoutes;
        } else if (hasAbsRoute || fNorm.startsWith('/') || /^[a-z]:\//.test(fNorm)) {
          for (const [rFile, rList] of routeNodesByNormFile.entries()) {
            if (fileKeysMatch(rFile, fNorm)) {
              sourceNodes.push(...rList);
            }
          }
        }
      }
    }

    if (targetKind !== 'ImpactSink' && fNorm) {
      const assetId = `${targetKind.toLowerCase()}::${fNorm}::${sanitizeSigPart(finding.bugClass ?? finding.id)}`;
      const assetNode = ensureNode({
        id: assetId,
        kind: targetKind,
        label: sanitizeSigPart(finding.bugClass ?? targetKind),
        ...(finding.filePath ? { filePath: normalizePosixPath(finding.filePath) } : {}),
        ...(finding.line ? { line: finding.line } : {}),
        severity: impact.severity,
        findingIds: [finding.id],
        auditorIds: finding.auditorId ? [finding.auditorId] : [],
        blastRadius: impact.blastRadius - 5,
        fixEffort: 1.5,
        weldPatchCodemodIds: [],
      });

      const edgeKindToAsset: SecurityEdgeKind =
        targetKind === 'SecretOrEnv'
          ? 'USES_ENV_SECRET'
          : targetKind === 'DbTable'
            ? 'QUERIES_TABLE'
            : targetKind === 'ExternalOrMcpTool'
              ? 'INVOKES_TOOL'
              : 'CALLS_SYMBOL';

      if (sourceNodes.length > 0) {
        for (const sn of sourceNodes) {
          addEdge(sn.id, assetNode.id, edgeKindToAsset);
        }
      } else {
        const fileNode = nodesMap.get(`file-sym::${fNorm}`);
        if (fileNode) {
          addEdge(fileNode.id, assetNode.id, edgeKindToAsset);
        } else {
          // Synthetic entry surface for standalone file finding with reachable asset
          const entryNode = ensureNode({
            id: `entry::${fNorm}`,
            kind: 'EntrySurface',
            label: normalizePosixPath(finding.filePath ?? fNorm),
            ...(finding.filePath ? { filePath: normalizePosixPath(finding.filePath) } : {}),
            blastRadius: 50,
            fixEffort: 1.0,
            weldPatchCodemodIds: [],
          });
          addEdge(entryNode.id, assetNode.id, edgeKindToAsset);
        }
      }

      addEdge(assetNode.id, sinkNode.id, 'REACHES_SINK', { evidence: finding.bugClass });
    } else if (sourceNodes.length > 0) {
      for (const sn of sourceNodes) {
        addEdge(sn.id, sinkNode.id, 'REACHES_SINK', { evidence: finding.bugClass });
      }
    } else if (fNorm) {
      const fileNode = nodesMap.get(`file-sym::${fNorm}`);
      if (fileNode) {
        addEdge(fileNode.id, sinkNode.id, 'REACHES_SINK', { evidence: finding.bugClass });
      }
    }

    // Link security theater stub findings directly as fail-open middleware edges if matching file
    if (finding.bugClass === 'security-theater-stub' && fNorm) {
      const mws = middlewareNodesByNormFile.get(fNorm) ?? [];
      for (const mw of mws) {
        mw.guardVerdict = 'SECURITY_THEATER_STUB';
        if (!mw.findingIds.includes(finding.id)) mw.findingIds.push(finding.id);
      }
    }
  }

  return traverseSecurityGraphV4(Array.from(nodesMap.values()), edgesList, opts);
}
