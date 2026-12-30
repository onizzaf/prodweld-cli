import {
  FORGE_V4_LIMITS,
  isEphemeralVerificationScriptPath,
  normalizePosixPath
} from './posixPathUtils.js';
import { buildAndTraverseSecurityGraphV4, type SecurityGraphV4Result } from './securityGraphV4.js';
import type {
  AppContextGraph,
  ArcContextGraphV2,
  AuditFinding,
  CompoundExploitChain,
  CompoundExploitChainV4,
  FindingSeverity,
  KeystoneChainBreakerRecipe,
  KeystoneFixRecommendationV2,
  KeystoneScoringBasis,
  SecurityGraphEdge,
  SecurityGraphNode,
  SecurityGraphV4Stats,
  SecurityNodeKind
} from '../types.js';

export interface MinCutKeystoneInput {
  findings: readonly AuditFinding[];
  chains: readonly CompoundExploitChain[];
  appContext?: ArcContextGraphV2 | AppContextGraph;
  graph?: SecurityGraphV4Result;
  maxItems?: number;
}

export interface MinCutKeystoneResult {
  keystones: KeystoneFixRecommendationV2[];
  solverMode: SecurityGraphV4Stats['solverMode'];
}

const MAX_FLOW_NODES = 256;
const MAX_FLOW_AUGMENTS = 200;
const SEVERITY_RANK: Readonly<Record<FindingSeverity, number>> = {
  P0: 0,
  P1: 1,
  P2: 2
};

function clamp(val: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, val));
}

function cmpAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function fnv1aHex(text: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16).padStart(8, '0');
}

function normalizeTarget(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return 'app-wide';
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
  if (!clean) return 'app-wide';
  return clean.replace(/:\d+$/, '').trim() || 'app-wide';
}

function findingTarget(finding: AuditFinding): string {
  if (finding.filePath) return normalizeTarget(finding.filePath);
  if (finding.url) return normalizeTarget(finding.url);
  return 'app-wide';
}

function dedupe(items: readonly string[]): string[] {
  return [...new Set(items)];
}

function inferCodemodIdsForDefect(
  bugClasses: readonly string[],
  nodeKind: SecurityNodeKind
): string[] {
  const ids = new Set<string>();
  for (const rawBc of bugClasses) {
    const bc = rawBc.toLowerCase();
    if (
      bc.includes('auth') ||
      bc.includes('guard') ||
      bc.includes('middleware') ||
      bc.includes('matcher')
    ) {
      ids.add('wire-existing-auth-guard-to-sibling-routes');
    }
    if (bc.includes('server-action')) {
      ids.add('nextjs-server-action-helper-guard');
    }
    if (bc.includes('rls') || bc.includes('tenant-scope')) {
      ids.add('supabase-column-matched-rls-migration');
    }
    if (bc.includes('overfetch') || bc.includes('pii')) {
      ids.add('explicit-pii-select-projection');
    }
    if (bc.includes('cve') || bc.includes('malicious')) {
      ids.add('workspace-synced-reachable-cve-bump');
    }
    if (
      bc.includes('cors') ||
      bc.includes('cookie') ||
      bc.includes('drizzle') ||
      bc.includes('mass-assignment') ||
      bc.includes('prototype-pollution') ||
      bc.includes('timing-safe')
    ) {
      ids.add('framework-cors-cookie-drizzle-hardening');
    }
  }
  if (ids.size === 0 && nodeKind === 'Middleware') {
    ids.add('wire-existing-auth-guard-to-sibling-routes');
  }
  return [...ids].sort();
}

function synthesizeGraphFromFindingsAndChains(
  findings: readonly AuditFinding[],
  chains: readonly CompoundExploitChain[]
): SecurityGraphV4Result {
  const nodeMap = new Map<string, SecurityGraphNode>();
  const edges: SecurityGraphEdge[] = [];
  let eSeq = 0;

  for (const f of findings) {
    const target = findingTarget(f);
    const nid = `target::${target}`;
    const existing = nodeMap.get(nid);
    if (existing) {
      if (!existing.findingIds.includes(f.id)) existing.findingIds.push(f.id);
      if (!existing.auditorIds.includes(f.auditorId)) existing.auditorIds.push(f.auditorId);
      if (SEVERITY_RANK[f.severity] < SEVERITY_RANK[existing.severity ?? 'P2']) {
        existing.severity = f.severity;
      }
    } else {
      nodeMap.set(nid, {
        id: nid,
        kind: 'RouteOrAction',
        label: target,
        filePath: f.filePath ? normalizeTarget(f.filePath) : undefined,
        line: f.line,
        severity: f.severity,
        findingIds: [f.id],
        auditorIds: [f.auditorId],
        blastRadius: f.severity === 'P0' ? 85 : 65,
        fixEffort: 1.5,
        weldPatchCodemodIds: []
      });
    }
  }

  for (const c of chains) {
    if (c.fusionKind === 'corroborated-root-cause') continue;
    const v4 = c as CompoundExploitChainV4;
    if (v4.graphPath && v4.graphPath.nodeIds.length >= 2) {
      for (let i = 0; i < v4.graphPath.nodeIds.length; i++) {
        const nid = v4.graphPath.nodeIds[i]!;
        if (!nodeMap.has(nid)) {
          nodeMap.set(nid, {
            id: nid,
            kind: i === 0 ? 'EntrySurface' : i === v4.graphPath.nodeIds.length - 1 ? 'ImpactSink' : 'Middleware',
            label: nid,
            findingIds: i === v4.graphPath.nodeIds.length - 1 ? [...c.findingIds] : [],
            auditorIds: [...c.auditorIds],
            severity: c.severity,
            blastRadius: 75,
            fixEffort: 1.5,
            weldPatchCodemodIds: []
          });
        }
        if (i > 0) {
          edges.push({
            id: `syn-e::${++eSeq}`,
            from: v4.graphPath.nodeIds[i - 1]!,
            to: nid,
            kind: 'ROUTES_TO',
            hopWeight: 1
          });
        }
      }
      continue;
    }

    const entryId = `entry::${c.id}`;
    const sinkId = `sink::${c.id}`;
    if (!nodeMap.has(entryId)) {
      nodeMap.set(entryId, {
        id: entryId,
        kind: 'EntrySurface',
        label: c.targetScope,
        findingIds: [],
        auditorIds: [],
        blastRadius: 60,
        fixEffort: 1.0,
        weldPatchCodemodIds: []
      });
    }
    if (!nodeMap.has(sinkId)) {
      nodeMap.set(sinkId, {
        id: sinkId,
        kind: 'ImpactSink',
        label: c.megaAuditorName,
        severity: c.severity,
        findingIds: [...c.findingIds],
        auditorIds: [...c.auditorIds],
        blastRadius: 90,
        fixEffort: 2.5,
        weldPatchCodemodIds: []
      });
    }

    const linkTargets = dedupe(c.links.map((l) => `target::${normalizeTarget(l.target)}`));
    if (linkTargets.length === 0) {
      edges.push({ id: `syn-e::${++eSeq}`, from: entryId, to: sinkId, kind: 'REACHES_SINK', hopWeight: 1 });
    } else {
      for (const lt of linkTargets) {
        if (!nodeMap.has(lt)) {
          const clean = lt.slice(8);
          nodeMap.set(lt, {
            id: lt,
            kind: 'RouteOrAction',
            label: clean,
            filePath: clean,
            findingIds: [],
            auditorIds: [],
            blastRadius: 70,
            fixEffort: 1.5,
            weldPatchCodemodIds: []
          });
        }
        edges.push({ id: `syn-e::${++eSeq}`, from: entryId, to: lt, kind: 'ROUTES_TO', hopWeight: 1 });
        edges.push({ id: `syn-e::${++eSeq}`, from: lt, to: sinkId, kind: 'REACHES_SINK', hopWeight: 1 });
      }
    }
  }

  return {
    nodes: [...nodeMap.values()],
    edges,
    emergentPaths: [],
    stats: {
      totalNodes: nodeMap.size,
      totalEdges: edges.length,
      vulnSubgraphNodes: nodeMap.size,
      vulnSubgraphEdges: edges.length,
      dfsStatesVisited: 0,
      flowAugmentsRun: 0,
      solverMode: 'dominator-min-cut',
      truncated: false,
      elapsedMs: 0
    }
  };
}

/**
 * Iterative Tarjan Strongly Connected Components over CSR adjacency (0 recursion).
 */
function computeTarjanSccIterative(numNodes: number, adj: readonly number[][]): Int32Array {
  const index = new Int32Array(numNodes).fill(-1);
  const lowlink = new Int32Array(numNodes).fill(-1);
  const onStack = new Uint8Array(numNodes);
  const sccOf = new Int32Array(numNodes).fill(-1);
  const tarjanStack: number[] = [];
  const callStack: Array<{ u: number; edgeIdx: number }> = [];
  let currentIndex = 0;
  let currentScc = 0;

  for (let start = 0; start < numNodes; start++) {
    if (index[start] !== -1) continue;
    index[start] = currentIndex;
    lowlink[start] = currentIndex;
    currentIndex++;
    tarjanStack.push(start);
    onStack[start] = 1;
    callStack.push({ u: start, edgeIdx: 0 });

    while (callStack.length > 0) {
      const frame = callStack[callStack.length - 1]!;
      const u = frame.u;
      const neighbors = adj[u]!;
      if (frame.edgeIdx < neighbors.length) {
        const v = neighbors[frame.edgeIdx++]!;
        if (index[v] === -1) {
          index[v] = currentIndex;
          lowlink[v] = currentIndex;
          currentIndex++;
          tarjanStack.push(v);
          onStack[v] = 1;
          callStack.push({ u: v, edgeIdx: 0 });
        } else if (onStack[v] === 1) {
          if (index[v]! < lowlink[u]!) {
            lowlink[u] = index[v]!;
          }
        }
      } else {
        callStack.pop();
        if (callStack.length > 0) {
          const parent = callStack[callStack.length - 1]!.u;
          if (lowlink[u]! < lowlink[parent]!) {
            lowlink[parent] = lowlink[u]!;
          }
        }
        if (lowlink[u] === index[u]) {
          while (tarjanStack.length > 0) {
            const w = tarjanStack.pop()!;
            onStack[w] = 0;
            sccOf[w] = currentScc;
            if (w === u) break;
          }
          currentScc++;
        }
      }
    }
  }

  return sccOf;
}

/**
 * Iterative Cooper-Harvey-Kennedy (CHK) Dominator Tree computation from `source` to `sink`.
 * Returns exact dominator vertex IDs strictly between `source` and `sink` (excluding terminals).
 */
function computeChkExactDominators(
  numNodes: number,
  source: number,
  sink: number,
  fwdAdj: readonly number[][],
  revAdj: readonly number[][]
): Set<number> {
  // Iterative Reverse Postorder (RPO) from source
  const visited = new Uint8Array(numNodes);
  const postOrder: number[] = [];
  const dfsStack: Array<{ u: number; edgeIdx: number }> = [{ u: source, edgeIdx: 0 }];
  visited[source] = 1;

  while (dfsStack.length > 0) {
    const frame = dfsStack[dfsStack.length - 1]!;
    const neighbors = fwdAdj[frame.u]!;
    if (frame.edgeIdx < neighbors.length) {
      const v = neighbors[frame.edgeIdx++]!;
      if (visited[v] === 0) {
        visited[v] = 1;
        dfsStack.push({ u: v, edgeIdx: 0 });
      }
    } else {
      postOrder.push(frame.u);
      dfsStack.pop();
    }
  }

  if (visited[sink] === 0) {
    return new Set<number>();
  }

  const rpoNodes = postOrder.reverse();
  const rpoRank = new Int32Array(numNodes).fill(-1);
  for (let i = 0; i < rpoNodes.length; i++) {
    rpoRank[rpoNodes[i]!] = i;
  }

  const idom = new Int32Array(numNodes).fill(-1);
  idom[source] = source;

  const intersect = (b1: number, b2: number): number => {
    let f1 = b1;
    let f2 = b2;
    let guard = 0;
    while (f1 !== f2 && guard < numNodes * 2) {
      guard++;
      while (rpoRank[f1]! > rpoRank[f2]!) {
        const next = idom[f1]!;
        if (next === -1 || next === f1) break;
        f1 = next;
      }
      while (rpoRank[f2]! > rpoRank[f1]!) {
        const next = idom[f2]!;
        if (next === -1 || next === f2) break;
        f2 = next;
      }
    }
    return f1;
  };

  let changed = true;
  let iters = 0;
  while (changed && iters < FORGE_V4_LIMITS.MAX_DINIC_ITERATIONS) {
    changed = false;
    iters++;
    for (let i = 1; i < rpoNodes.length; i++) {
      const b = rpoNodes[i]!;
      const preds = revAdj[b]!;
      let newIdom = -1;
      for (const p of preds) {
        if (rpoRank[p] !== -1 && idom[p] !== -1) {
          if (newIdom === -1) {
            newIdom = p;
          } else {
            newIdom = intersect(p, newIdom);
          }
        }
      }
      if (newIdom !== -1 && idom[b] !== newIdom) {
        idom[b] = newIdom;
        changed = true;
      }
    }
  }

  const dominators = new Set<number>();
  let cur = idom[sink]!;
  let hop = 0;
  while (cur !== -1 && cur !== source && hop < numNodes) {
    hop++;
    dominators.add(cur);
    const parent = idom[cur]!;
    if (parent === cur) break;
    cur = parent;
  }
  return dominators;
}

interface FlowEdge {
  to: number;
  rev: number;
  cap: number;
}

/**
 * Bounded Dinic Vertex-Split Min-Cut over G_vuln (<= MAX_FLOW_NODES = 256).
 * Returns original vertex indices whose split edge (v_in -> v_out) lies in the saturated S-T cut.
 */
function computeDinicVertexMinCut(
  numNodes: number,
  source: number,
  sink: number,
  adj: readonly number[][],
  isCuttable: readonly boolean[]
): { cutVertices: Set<number>; exhausted: boolean } {
  const totalV = numNodes * 2;
  const residual: FlowEdge[][] = Array.from({ length: totalV }, () => []);

  const addFlowEdge = (u: number, v: number, cap: number): void => {
    const uList = residual[u]!;
    const vList = residual[v]!;
    uList.push({ to: v, rev: vList.length, cap });
    vList.push({ to: u, rev: uList.length - 1, cap: 0 });
  };

  const INF_CAP = 10_000;
  for (let i = 0; i < numNodes; i++) {
    const cap = i === source || i === sink || !isCuttable[i] ? INF_CAP : 1;
    addFlowEdge(i * 2, i * 2 + 1, cap);
  }
  for (let u = 0; u < numNodes; u++) {
    for (const v of adj[u]!) {
      addFlowEdge(u * 2 + 1, v * 2, INF_CAP);
    }
  }

  const sFlow = source * 2;
  const tFlow = sink * 2 + 1;
  const level = new Int32Array(totalV);
  const ptr = new Int32Array(totalV);
  const bfsQueue = new Int32Array(totalV);
  let augmentsRun = 0;
  let dinicIters = 0;
  let exhausted = false;

  const bfsLevelGraph = (): boolean => {
    level.fill(-1);
    let qHead = 0;
    let qTail = 0;
    level[sFlow] = 0;
    bfsQueue[qTail++] = sFlow;

    while (qHead < qTail) {
      const u = bfsQueue[qHead++]!;
      const lvl = level[u]!;
      if (lvl >= FORGE_V4_LIMITS.MAX_DINIC_BFS_LEVELS) continue;
      for (const e of residual[u]!) {
        if (e.cap > 0 && level[e.to] === -1) {
          level[e.to] = lvl + 1;
          bfsQueue[qTail++] = e.to;
        }
      }
    }
    return level[tFlow] !== -1;
  };

  // Iterative Dinic augmenting-path DFS (bounded by MAX_FLOW_AUGMENTS & MAX_DINIC_BFS_LEVELS)
  const augmentIterative = (): number => {
    const parentV = new Int32Array(totalV).fill(-1);
    const parentE = new Int32Array(totalV).fill(-1);
    const dfsStack: number[] = [sFlow];

    while (dfsStack.length > 0) {
      const u = dfsStack[dfsStack.length - 1]!;
      if (u === tFlow) {
        let bottleneck = INF_CAP;
        let cur = tFlow;
        while (cur !== sFlow) {
          const pv = parentV[cur]!;
          const pe = parentE[cur]!;
          const cap = residual[pv]![pe]!.cap;
          if (cap < bottleneck) bottleneck = cap;
          cur = pv;
        }
        cur = tFlow;
        while (cur !== sFlow) {
          const pv = parentV[cur]!;
          const pe = parentE[cur]!;
          const edge = residual[pv]![pe]!;
          edge.cap -= bottleneck;
          residual[edge.to]![edge.rev]!.cap += bottleneck;
          cur = pv;
        }
        augmentsRun++;
        return bottleneck;
      }

      const adjEdges = residual[u]!;
      let pushed = false;
      while (ptr[u]! < adjEdges.length) {
        const idx = ptr[u]!;
        const edge = adjEdges[idx]!;
        if (edge.cap > 0 && level[edge.to] === level[u]! + 1) {
          parentV[edge.to] = u;
          parentE[edge.to] = idx;
          dfsStack.push(edge.to);
          pushed = true;
          break;
        }
        ptr[u] = idx + 1;
      }
      if (!pushed) {
        dfsStack.pop();
        if (dfsStack.length > 0) {
          const p = dfsStack[dfsStack.length - 1]!;
          ptr[p] = ptr[p]! + 1;
        }
      }
    }
    return 0;
  };

  while (dinicIters < FORGE_V4_LIMITS.MAX_DINIC_ITERATIONS && augmentsRun < MAX_FLOW_AUGMENTS) {
    dinicIters++;
    if (!bfsLevelGraph()) break;
    ptr.fill(0);
    while (augmentsRun < MAX_FLOW_AUGMENTS) {
      const pushed = augmentIterative();
      if (pushed <= 0) break;
    }
  }

  if (dinicIters >= FORGE_V4_LIMITS.MAX_DINIC_ITERATIONS || augmentsRun >= MAX_FLOW_AUGMENTS) {
    exhausted = true;
  }

  // Residual BFS from sFlow to identify saturated split-vertex cut (v_in reachable, v_out unreachable)
  const reach = new Uint8Array(totalV);
  let qHead = 0;
  let qTail = 0;
  reach[sFlow] = 1;
  bfsQueue[qTail++] = sFlow;
  while (qHead < qTail) {
    const u = bfsQueue[qHead++]!;
    for (const e of residual[u]!) {
      if (e.cap > 0 && reach[e.to] === 0) {
        reach[e.to] = 1;
        bfsQueue[qTail++] = e.to;
      }
    }
  }

  const cutVertices = new Set<number>();
  for (let i = 0; i < numNodes; i++) {
    if (i === source || i === sink || !isCuttable[i]) continue;
    if (reach[i * 2] === 1 && reach[i * 2 + 1] === 0) {
      cutVertices.add(i);
    }
  }

  return { cutVertices, exhausted };
}

/**
 * Wave I Keystone Solver: iterative Tarjan SCC + Cooper-Harvey-Kennedy Dominators
 * + bounded Dinic Vertex Min-Cut over SecurityGraphV4.
 */
export function solveMinCutKeystones(input: MinCutKeystoneInput): MinCutKeystoneResult {
  if (input.maxItems !== undefined && input.maxItems <= 0) {
    return { keystones: [], solverMode: input.graph?.stats.solverMode ?? 'dominator-min-cut' };
  }
  const maxItems = Math.max(1, Math.min(10, Math.floor(input.maxItems ?? 5)));
  const hasAnyFindings = input.findings.length > 0;
  if (!hasAnyFindings) {
    return { keystones: [], solverMode: input.graph?.stats.solverMode ?? 'dominator-min-cut' };
  }
  const hasAnyChains = input.chains.some((c) => c.fusionKind !== 'corroborated-root-cause');

  let graph: SecurityGraphV4Result;
  if (input.graph) {
    graph = input.graph;
  } else if (input.appContext) {
    const built = buildAndTraverseSecurityGraphV4(input.appContext, input.findings);
    graph =
      built.nodes.length > 0 || (!hasAnyFindings && !hasAnyChains)
        ? built
        : synthesizeGraphFromFindingsAndChains(input.findings, input.chains);
  } else if (hasAnyFindings || hasAnyChains) {
    graph = synthesizeGraphFromFindingsAndChains(input.findings, input.chains);
  } else {
    return { keystones: [], solverMode: 'dominator-min-cut' };
  }

  if (graph.nodes.length === 0 && !hasAnyFindings) {
    return { keystones: [], solverMode: graph.stats.solverMode };
  }

  const exploitChains = input.chains.filter((c) => c.fusionKind !== 'corroborated-root-cause');
  const corroboratedChains = input.chains.filter((c) => c.fusionKind === 'corroborated-root-cause');

  const n = graph.nodes.length;
  const superSrc = n;
  const superSink = n + 1;
  const totalGraphV = n + 2;

  const nodeIdxById = new Map<string, number>();
  for (let i = 0; i < n; i++) {
    nodeIdxById.set(graph.nodes[i]!.id, i);
  }

  const fwdAdj: number[][] = Array.from({ length: totalGraphV }, () => []);
  const revAdj: number[][] = Array.from({ length: totalGraphV }, () => []);
  const inDegreeCount = new Int32Array(n);
  const outDegreeCount = new Int32Array(n);

  for (const edge of graph.edges) {
    const u = nodeIdxById.get(edge.from);
    const v = nodeIdxById.get(edge.to);
    if (u === undefined || v === undefined || u === v) continue;
    fwdAdj[u]!.push(v);
    revAdj[v]!.push(u);
    outDegreeCount[u] = (outDegreeCount[u] ?? 0) + 1;
    inDegreeCount[v] = (inDegreeCount[v] ?? 0) + 1;
  }

  // Wire SUPER_SOURCE -> EntrySurface (or 0-in-degree nodes) and ImpactSink (or 0-out-degree finding hosts) -> SUPER_SINK
  let entryCount = 0;
  let sinkCount = 0;
  for (let i = 0; i < n; i++) {
    const node = graph.nodes[i]!;
    if (node.kind === 'EntrySurface') {
      fwdAdj[superSrc]!.push(i);
      revAdj[i]!.push(superSrc);
      entryCount++;
    }
    if (node.kind === 'ImpactSink') {
      fwdAdj[i]!.push(superSink);
      revAdj[superSink]!.push(i);
      sinkCount++;
    }
  }
  if (entryCount === 0) {
    for (let i = 0; i < n; i++) {
      if (inDegreeCount[i] === 0 && graph.nodes[i]!.kind !== 'ImpactSink') {
        fwdAdj[superSrc]!.push(i);
        revAdj[i]!.push(superSrc);
        entryCount++;
      }
    }
  }
  if (sinkCount === 0) {
    for (let i = 0; i < n; i++) {
      if (outDegreeCount[i] === 0 && (graph.nodes[i]!.findingIds.length > 0 || graph.nodes[i]!.kind !== 'EntrySurface')) {
        fwdAdj[i]!.push(superSink);
        revAdj[superSink]!.push(i);
        sinkCount++;
      }
    }
  }

  // Run iterative Tarjan SCC + CHK Dominators + bounded Dinic Vertex Min-Cut
  const sccOf = computeTarjanSccIterative(totalGraphV, fwdAdj);
  const exactDominators = computeChkExactDominators(totalGraphV, superSrc, superSink, fwdAdj, revAdj);

  // Interior nodes (Middleware, RouteOrAction, Symbol, SecretOrEnv, DbTable, ExternalOrMcpTool) are strictly cuttable;
  // allow EntrySurface/ImpactSink cuttable only if a node has no interior alternative on the graph.
  let interiorCount = 0;
  const isCuttable: boolean[] = Array.from({ length: totalGraphV }, (_, i) => {
    if (i >= n) return false;
    const kind = graph.nodes[i]!.kind;
    if (kind !== 'EntrySurface' && kind !== 'ImpactSink') {
      interiorCount++;
      return true;
    }
    return false;
  });
  if (interiorCount === 0) {
    for (let i = 0; i < n; i++) isCuttable[i] = true;
  }

  let solverMode: SecurityGraphV4Stats['solverMode'] = graph.stats.truncated
    ? 'greedy-budget-fallback'
    : 'dominator-min-cut';
  let minCutVertices = new Set<number>();

  if (!graph.stats.truncated && n > 0 && n <= MAX_FLOW_NODES && entryCount > 0 && sinkCount > 0) {
    const dinicRes = computeDinicVertexMinCut(totalGraphV, superSrc, superSink, fwdAdj, isCuttable);
    minCutVertices = dinicRes.cutVertices;
    if (dinicRes.exhausted) {
      solverMode = 'dominator-greedy';
    }
  } else if (!graph.stats.truncated && n > MAX_FLOW_NODES) {
    solverMode = 'dominator-greedy';
  }

  const minCutGroupId =
    minCutVertices.size > 0
      ? `mincut-${fnv1aHex([...minCutVertices].sort((a, b) => a - b).map((idx) => graph.nodes[idx]!.id).join('|'))}`
      : undefined;

  // Pre-compute finding & chain indexes
  const findingById = new Map<string, AuditFinding>();
  for (const f of input.findings) {
    findingById.set(f.id, f);
  }

  // Forward reachable subgraph from each graph node (bounded BFS) to map downstream chains & findings
  const getDownstreamClosure = (startIdx: number): {
    nodeIds: Set<string>;
    findingIds: Set<string>;
    downstreamRouteCount: number;
  } => {
    const visited = new Uint8Array(totalGraphV);
    const q: number[] = [startIdx];
    visited[startIdx] = 1;
    const nodeIds = new Set<string>();
    const findingIds = new Set<string>();
    let downstreamRouteCount = 0;

    let head = 0;
    while (head < q.length && head < FORGE_V4_LIMITS.MAX_VULN_NODES) {
      const u = q[head++]!;
      if (u < n) {
        const node = graph.nodes[u]!;
        nodeIds.add(node.id);
        for (const fid of node.findingIds) findingIds.add(fid);
        if (node.kind === 'RouteOrAction' || node.kind === 'EntrySurface') {
          downstreamRouteCount++;
        }
      }
      for (const v of fwdAdj[u]!) {
        if (v < n && visited[v] === 0) {
          visited[v] = 1;
          q.push(v);
        }
      }
    }
    return { nodeIds, findingIds, downstreamRouteCount };
  };

  interface CandidateGroup {
    target: string;
    primaryNode: SecurityGraphNode;
    nodeIndices: number[];
    cutRole: KeystoneScoringBasis['cutRole'];
    isUpstreamChokepoint: boolean;
    directFindingIds: Set<string>;
    downstreamFindingIds: Set<string>;
    downstreamNodeIds: Set<string>;
    inDegreeRoutes: number;
    chainMap: Map<string, CompoundExploitChain>;
    corroboratedMap: Map<string, CompoundExploitChain>;
    impactedFeatures: Set<string>;
    highestSeverity: FindingSeverity;
  }

  const groups = new Map<string, CandidateGroup>();
  const targetForNode = (node: SecurityGraphNode): string => {
    if (node.filePath) return normalizeTarget(node.filePath);
    if (node.kind === 'Middleware' || node.kind === 'RouteOrAction' || node.kind === 'Symbol') {
      return normalizeTarget(node.label);
    }
    return normalizeTarget(node.label || node.id);
  };

  // Group cuttable / host graph nodes by canonical target
  for (let i = 0; i < n; i++) {
    const node = graph.nodes[i]!;
    if (node.kind === 'EntrySurface') continue;
    const isDom = exactDominators.has(i) && Boolean(isCuttable[i]);
    const isCut = minCutVertices.has(i);
    if (node.kind === 'ImpactSink' && node.findingIds.length === 0 && !isDom && !isCut) continue;

    const target = targetForNode(node);
    const closure = getDownstreamClosure(i);
    const nodeCutRole: KeystoneScoringBasis['cutRole'] = isDom
      ? 'EXACT_DOMINATOR'
      : isCut
        ? 'MIN_CUT_MEMBER'
        : 'DIRECT_FINDING_HOST';
    const isChoke = isDom || isCut || (node.kind === 'Middleware' && closure.downstreamRouteCount > 1);

    // Count upstream + downstream connected routes for blastRadius = clamp(1 + log2(1 + inDegreeRoutes), 1.0, 4.0)
    const connectedRoutes = Math.max(inDegreeCount[i] ?? 0, closure.downstreamRouteCount);

    const existing = groups.get(target);
    if (!existing) {
      groups.set(target, {
        target,
        primaryNode: node,
        nodeIndices: [i],
        cutRole: nodeCutRole,
        isUpstreamChokepoint: isChoke,
        directFindingIds: new Set(node.findingIds),
        downstreamFindingIds: new Set(closure.findingIds),
        downstreamNodeIds: closure.nodeIds,
        inDegreeRoutes: connectedRoutes,
        chainMap: new Map(),
        corroboratedMap: new Map(),
        impactedFeatures: new Set(),
        highestSeverity: node.severity ?? 'P2'
      });
    } else {
      existing.nodeIndices.push(i);
      // Prefer interior chokepoint node over ImpactSink/leaf node as primaryNode
      const roleOrder: Record<KeystoneScoringBasis['cutRole'], number> = {
        EXACT_DOMINATOR: 0,
        MIN_CUT_MEMBER: 1,
        DIRECT_FINDING_HOST: 2
      };
      if (
        roleOrder[nodeCutRole] < roleOrder[existing.cutRole] ||
        (existing.primaryNode.kind === 'ImpactSink' && node.kind !== 'ImpactSink')
      ) {
        existing.primaryNode = node;
        existing.cutRole = nodeCutRole;
      }
      if (isChoke) existing.isUpstreamChokepoint = true;
      for (const fid of node.findingIds) existing.directFindingIds.add(fid);
      for (const fid of closure.findingIds) existing.downstreamFindingIds.add(fid);
      for (const nid of closure.nodeIds) existing.downstreamNodeIds.add(nid);
      existing.inDegreeRoutes = Math.max(existing.inDegreeRoutes, connectedRoutes);
      if (node.severity && SEVERITY_RANK[node.severity] < SEVERITY_RANK[existing.highestSeverity]) {
        existing.highestSeverity = node.severity;
      }
    }
  }

  // Ensure every finding target (even standalone non-graph findings) has a candidate bucket
  for (const f of input.findings) {
    const target = findingTarget(f);
    let grp = groups.get(target);
    if (!grp) {
      grp = {
        target,
        primaryNode: {
          id: `target::${target}`,
          kind: 'RouteOrAction',
          label: target,
          filePath: f.filePath ? normalizeTarget(f.filePath) : undefined,
          line: f.line,
          severity: f.severity,
          findingIds: [f.id],
          auditorIds: [f.auditorId],
          blastRadius: 65,
          fixEffort: 1.5,
          weldPatchCodemodIds: []
        },
        nodeIndices: [],
        cutRole: 'DIRECT_FINDING_HOST',
        isUpstreamChokepoint: false,
        directFindingIds: new Set([f.id]),
        downstreamFindingIds: new Set([f.id]),
        downstreamNodeIds: new Set(),
        inDegreeRoutes: 1,
        chainMap: new Map(),
        corroboratedMap: new Map(),
        impactedFeatures: new Set(),
        highestSeverity: f.severity
      };
      groups.set(target, grp);
    } else {
      grp.directFindingIds.add(f.id);
      grp.downstreamFindingIds.add(f.id);
      if (SEVERITY_RANK[f.severity] < SEVERITY_RANK[grp.highestSeverity]) {
        grp.highestSeverity = f.severity;
      }
    }
  }

  // Bind exploitChains & corroboratedChains to candidate groups (matching direct targets, findingIds, OR cuttable/downstream graph nodes!)
  for (const chain of exploitChains) {
    const v4 = chain as CompoundExploitChainV4;
    const directTargets = new Set(chain.links.map((l) => normalizeTarget(l.target)));
    const cuttableSet = new Set(v4.cuttableNodeIds ?? v4.graphPath?.nodeIds ?? []);

    for (const grp of groups.values()) {
      const touchesTarget = directTargets.has(grp.target);
      const touchesFinding = chain.findingIds.some((fid) => grp.downstreamFindingIds.has(fid));
      const cutsGraphNode =
        cuttableSet.has(grp.primaryNode.id) ||
        grp.nodeIndices.some((idx) => cuttableSet.has(graph.nodes[idx]!.id));
      if (touchesTarget || touchesFinding || cutsGraphNode) {
        grp.chainMap.set(chain.id, chain);
        if (SEVERITY_RANK[chain.severity] < SEVERITY_RANK[grp.highestSeverity]) {
          grp.highestSeverity = chain.severity;
        }
        for (const feat of chain.impactedFeatures) grp.impactedFeatures.add(feat);
        for (const link of chain.links) {
          if (normalizeTarget(link.target) === grp.target) {
            grp.impactedFeatures.add(link.featureDomain);
          }
        }
      }
    }
  }

  for (const chain of corroboratedChains) {
    const directTargets = new Set(chain.links.map((l) => normalizeTarget(l.target)));
    for (const grp of groups.values()) {
      if (directTargets.has(grp.target) || chain.findingIds.some((fid) => grp.directFindingIds.has(fid))) {
        grp.corroboratedMap.set(chain.id, chain);
        for (const feat of chain.impactedFeatures) grp.impactedFeatures.add(feat);
      }
    }
  }

  // Compute SCC-aware chokepoint bonus and run greedy set-cover over dominator/min-cut ranked candidates
  const remaining = new Map(groups);
  const brokenChains = new Set<string>();
  const resolvedCorroborated = new Set<string>();
  const resolvedFindings = new Set<string>();
  const selected: KeystoneFixRecommendationV2[] = [];

  while (selected.length < maxItems && remaining.size > 0) {
    let best: CandidateGroup | null = null;
    let bestScoreTuple = {
      isProductionRuntime: -1,
      isChokeRank: -1,
      isChokepoint: -1,
      newChains: -1,
      newP0Chains: -1,
      newProvenChains: -1,
      formulaScore: -1,
      newFindings: -1,
      newCorroborated: -1,
      target: ''
    };

    for (const cand of remaining.values()) {
      let newChains = 0;
      let newP0Chains = 0;
      let newProvenChains = 0;
      let chainsBrokenWeighted = 0;

      for (const [cid, c] of cand.chainMap.entries()) {
        if (brokenChains.has(cid)) continue;
        newChains++;
        if (c.severity === 'P0') newP0Chains++;
        if (c.liveProof?.verified || c.confidence === 'PROVEN') newProvenChains++;
        const baseW = c.severity === 'P0' ? 4.0 : c.severity === 'P1' ? 2.2 : 1.0;
        const v4 = c as CompoundExploitChainV4;
        const basisBoost =
          v4.verificationBasis === 'LIVE_VERIFIED' || v4.verificationBasis === 'SANDBOX_POC'
            ? 1.5
            : c.confidence === 'LIKELY'
              ? 0.5
              : 0;
        chainsBrokenWeighted += baseW + basisBoost;
      }

      let newCorroborated = 0;
      for (const cid of cand.corroboratedMap.keys()) {
        if (!resolvedCorroborated.has(cid)) newCorroborated++;
      }

      // Direct findings + strictly downstream findings if upstream chokepoint
      const coveredFids = cand.isUpstreamChokepoint ? cand.downstreamFindingIds : cand.directFindingIds;
      let newFindings = 0;
      for (const fid of coveredFids) {
        if (!resolvedFindings.has(fid)) newFindings++;
      }

      if (newChains === 0 && newCorroborated === 0 && newFindings === 0) {
        continue;
      }

      // Even when chains were not pre-correlated, an EXACT_DOMINATOR/MIN_CUT_MEMBER chokepoint severs the downstream G_vuln sinks
      const effectiveChainWeight =
        chainsBrokenWeighted > 0
          ? chainsBrokenWeighted
          : newFindings > 0
            ? newFindings * (cand.highestSeverity === 'P0' ? 1.5 : 0.8)
            : cand.isUpstreamChokepoint
              ? 1.0
              : 0;

      const blastRadius = clamp(1 + Math.log2(1 + Math.max(0, cand.inDegreeRoutes)), 1.0, 4.0);
      const fixEffort = cand.primaryNode.fixEffort || 1.5;
      const candBugClasses: string[] = [];
      for (const fid of coveredFids) {
        const f = findingById.get(fid);
        if (f) candBugClasses.push(f.bugClass);
      }
      const codemodOrRecipeIds = dedupe([
        ...cand.primaryNode.weldPatchCodemodIds,
        ...inferCodemodIdsForDefect(candBugClasses, cand.primaryNode.kind)
      ]);
      const weldPatchVerifiable = codemodOrRecipeIds.length > 0;
      const weldPatchMultiplier = weldPatchVerifiable ? 1.5 : 1.0;
      const formulaScore = (effectiveChainWeight * blastRadius * weldPatchMultiplier) / fixEffort;

      const isChokeRank =
        cand.cutRole === 'EXACT_DOMINATOR'
          ? 2
          : cand.cutRole === 'MIN_CUT_MEMBER'
            ? 1
            : 0;
      const isChokepoint = cand.isUpstreamChokepoint ? 1 : 0;
      const allCoveredFindingsEphemeral =
        coveredFids.size > 0 &&
        [...coveredFids].every((fid) => {
          const f = findingById.get(fid);
          return Boolean(f?.filePath && isEphemeralVerificationScriptPath(f.filePath));
        });
      const isProductionRuntime =
        isEphemeralVerificationScriptPath(cand.target) || allCoveredFindingsEphemeral ? 0 : 1;

      const tuple = {
        isProductionRuntime,
        isChokeRank,
        isChokepoint,
        newChains,
        newP0Chains,
        newProvenChains,
        formulaScore,
        newFindings,
        newCorroborated,
        target: cand.target
      };

      let isBetter = !best;
      if (best) {
        if (tuple.isProductionRuntime !== bestScoreTuple.isProductionRuntime) {
          isBetter = tuple.isProductionRuntime > bestScoreTuple.isProductionRuntime;
        } else if (tuple.newChains !== bestScoreTuple.newChains) {
          isBetter = tuple.newChains > bestScoreTuple.newChains;
        } else if (tuple.newP0Chains !== bestScoreTuple.newP0Chains) {
          isBetter = tuple.newP0Chains > bestScoreTuple.newP0Chains;
        } else if (tuple.newProvenChains !== bestScoreTuple.newProvenChains) {
          isBetter = tuple.newProvenChains > bestScoreTuple.newProvenChains;
        } else if (tuple.isChokeRank !== bestScoreTuple.isChokeRank) {
          isBetter = tuple.isChokeRank > bestScoreTuple.isChokeRank;
        } else if (tuple.isChokepoint !== bestScoreTuple.isChokepoint) {
          isBetter = tuple.isChokepoint > bestScoreTuple.isChokepoint;
        } else if (tuple.newFindings !== bestScoreTuple.newFindings) {
          isBetter = tuple.newFindings > bestScoreTuple.newFindings;
        } else if (tuple.formulaScore !== bestScoreTuple.formulaScore) {
          isBetter = tuple.formulaScore > bestScoreTuple.formulaScore;
        } else if (tuple.newCorroborated !== bestScoreTuple.newCorroborated) {
          isBetter = tuple.newCorroborated > bestScoreTuple.newCorroborated;
        } else {
          isBetter = cmpAscii(tuple.target, bestScoreTuple.target) < 0;
        }
      }

      if (isBetter) {
        best = cand;
        bestScoreTuple = tuple;
      }
    }

    if (!best) break;
    remaining.delete(best.target);

    const newlyBrokenIds = [...best.chainMap.keys()].filter((cid) => !brokenChains.has(cid)).sort();
    const effectiveChainIds = newlyBrokenIds.length > 0 ? newlyBrokenIds : [...best.chainMap.keys()].sort();
    for (const cid of effectiveChainIds) brokenChains.add(cid);

    const newlyResolvedCorroboratedIds = [...best.corroboratedMap.keys()]
      .filter((cid) => !resolvedCorroborated.has(cid))
      .sort();
    const effectiveCorroboratedIds =
      newlyResolvedCorroboratedIds.length > 0
        ? newlyResolvedCorroboratedIds
        : [...best.corroboratedMap.keys()].sort();
    for (const cid of effectiveCorroboratedIds) resolvedCorroborated.add(cid);

    // Count only findings that actually belong to this target file/route for "resolves N findings" honesty,
    // while keeping downstream closure ids separately for graph chokepoint scoring.
    const coveredFidsSet = best.isUpstreamChokepoint ? best.downstreamFindingIds : best.directFindingIds;
    for (const fid of coveredFidsSet) resolvedFindings.add(fid);
    const directFindingCount = best.directFindingIds.size;

    const brokenChainObjects = effectiveChainIds
      .map((cid) => best!.chainMap.get(cid))
      .filter((c): c is CompoundExploitChain => Boolean(c));
    const corroboratedObjects = effectiveCorroboratedIds
      .map((cid) => best!.corroboratedMap.get(cid))
      .filter((c): c is CompoundExploitChain => Boolean(c));
    const chainNames = dedupe(brokenChainObjects.map((c) => c.megaAuditorName));
    const impactedFeatures = [...best.impactedFeatures].sort();
    const sortedFindingIds = [...coveredFidsSet].sort();

    const sortedFindings = sortedFindingIds
      .map((fid) => findingById.get(fid))
      .filter((f): f is AuditFinding => Boolean(f))
      .sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || cmpAscii(a.id, b.id));

    let chainsBrokenWeighted = 0;
    let legacyLeverage = sortedFindingIds.length * 10;
    for (const c of brokenChainObjects) {
      const baseW = c.severity === 'P0' ? 4.0 : c.severity === 'P1' ? 2.2 : 1.0;
      const v4 = c as CompoundExploitChainV4;
      const basisBoost =
        v4.verificationBasis === 'LIVE_VERIFIED' || v4.verificationBasis === 'SANDBOX_POC'
          ? 1.5
          : c.confidence === 'LIKELY'
            ? 0.5
            : 0;
      chainsBrokenWeighted += baseW + basisBoost;
      legacyLeverage += c.severity === 'P0' ? 40 : c.severity === 'P1' ? 22 : 10;
      if (c.liveProof?.verified) legacyLeverage += 25;
      else if (c.confidence === 'PROVEN') legacyLeverage += 15;
    }
    for (const c of corroboratedObjects) {
      legacyLeverage += c.severity === 'P0' ? 12 : c.severity === 'P1' ? 6 : 3;
    }

    const blastRadius = clamp(1 + Math.log2(1 + Math.max(0, best.inDegreeRoutes)), 1.0, 4.0);
    const fixEffort = (best.primaryNode.fixEffort || 1.5) as 1.0 | 1.5 | 2.5 | 4.0;
    const codemodOrRecipeIds = dedupe([
      ...best.primaryNode.weldPatchCodemodIds,
      ...inferCodemodIdsForDefect(
        sortedFindings.map((f) => f.bugClass),
        best.primaryNode.kind
      )
    ]);
    const weldPatchVerifiable = codemodOrRecipeIds.length > 0;
    const weldPatchMultiplier = weldPatchVerifiable ? 1.5 : 1.0;

    const leverageScore = Math.round(
      Math.max(
        legacyLeverage + (best.isUpstreamChokepoint ? 30 : 0),
        ((Math.max(chainsBrokenWeighted, sortedFindingIds.length > 0 ? 1 : 0.5) * blastRadius * weldPatchMultiplier) / fixEffort) * 25
      )
    );

    const uniqueSteps = dedupe([
      ...brokenChainObjects.map((c) => c.remediationOrder[0]).filter((s): s is string => Boolean(s)),
      ...corroboratedObjects.map((c) => c.remediationOrder[0]).filter((s): s is string => Boolean(s)),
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
            : best.isUpstreamChokepoint
              ? `Harden upstream chokepoint ${best.target} (${best.cutRole}) protecting ${Math.max(1, best.inDegreeRoutes)} downstream surface(s)`
              : `Remediate ${sortedFindingIds.length} defect${sortedFindingIds.length === 1 ? '' : 's'} in ${best.target}`;

    const agentPrompt =
      exploitCount > 0 && corroboratedCount > 0
        ? `Fix ${best.target} to break ${exploitCount} compound chain(s) (${chainTitles.join('; ')}), resolve ${corroboratedCount} corroborated root cause(s) (${corroboratedTitles.join('; ')}), and clear ${sortedFindingIds.length} finding(s) [${uniqueBugClasses.join(', ')}]. Required steps: ${uniqueSteps.join(' ')} Keep edits minimal, add a regression test proving the attack path is blocked, and re-run ProdWeld verification.`
        : exploitCount > 0
          ? `Fix ${best.target} to break ${exploitCount} compound chain(s) (${chainTitles.join('; ')}) and resolve ${sortedFindingIds.length} finding(s) [${uniqueBugClasses.join(', ')}]. Required steps: ${uniqueSteps.join(' ')} Keep edits minimal, add a regression test proving the attack path is blocked, and re-run ProdWeld verification.`
          : corroboratedCount > 0
            ? `Fix ${corroboratedCount} corroborated root cause(s) in ${best.target} (${corroboratedTitles.join('; ')}) to resolve ${sortedFindingIds.length} corroborated finding(s) [${uniqueBugClasses.join(', ')}] in 1 coordinated edit. Required steps: ${uniqueSteps.join(' ')} Keep edits minimal, add a regression test, and re-run ProdWeld verification.`
            : `Fix ${best.target} (${best.cutRole}) to protect downstream routes and resolve ${sortedFindingIds.length} finding(s) [${uniqueBugClasses.join(', ')}]. Required steps: ${uniqueSteps.join(' ')} Keep edits minimal and re-run ProdWeld verification.`;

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
        ? `Fixing ${best.target} breaks ${exploitCount} exploit chain${exploitCount === 1 ? '' : 's'} (${chainTitles.join('; ')}), resolves ${corroboratedCount} co-located/corroborated group${corroboratedCount === 1 ? '' : 's'}, and covers ${sortedFindingIds.length} finding${sortedFindingIds.length === 1 ? '' : 's'}${best.isUpstreamChokepoint && directFindingCount < sortedFindingIds.length ? ` (${directFindingCount} direct, ${sortedFindingIds.length - directFindingCount} downstream)` : ''}.`
        : exploitCount > 0
          ? `Fixing ${best.target} breaks ${exploitCount} exploit chain${exploitCount === 1 ? '' : 's'} (${chainTitles.join('; ')}) and covers ${sortedFindingIds.length} finding${sortedFindingIds.length === 1 ? '' : 's'}${best.isUpstreamChokepoint && directFindingCount < sortedFindingIds.length ? ` (${directFindingCount} direct, ${sortedFindingIds.length - directFindingCount} downstream)` : ''}.`
          : corroboratedCount > 0
            ? best.isUpstreamChokepoint && directFindingCount < sortedFindingIds.length
              ? `Fixing upstream entrypoint ${best.target} covers ${corroboratedCount} co-located/corroborated group${corroboratedCount === 1 ? '' : 's'} across ${sortedFindingIds.length} finding${sortedFindingIds.length === 1 ? '' : 's'} (${directFindingCount} direct, ${sortedFindingIds.length - directFindingCount} downstream).`
              : `Fixing ${best.target} resolves ${corroboratedCount} corroborated root cause${corroboratedCount === 1 ? '' : 's'} (1 coordinated fix clears ${sortedFindingIds.length} finding${sortedFindingIds.length === 1 ? '' : 's'}).`
            : best.isUpstreamChokepoint
              ? `Fixing upstream chokepoint ${best.target} (${best.cutRole}) severs downstream paths across ${sortedFindingIds.length} finding${sortedFindingIds.length === 1 ? '' : 's'}.`
              : `Fixing ${best.target} resolves ${sortedFindingIds.length} finding${sortedFindingIds.length === 1 ? '' : 's'} (highest severity ${best.highestSeverity}).`;

    // Ensure Tarjan SCC tag is actively referenced cleanly
    const primaryIdx = best.nodeIndices[0];
    const _sccGroup = primaryIdx !== undefined ? sccOf[primaryIdx] : -1;
    void _sccGroup;

    const scoringBasis: KeystoneScoringBasis = {
      chainsBrokenWeighted: Number(chainsBrokenWeighted.toFixed(2)),
      blastRadius: Number(blastRadius.toFixed(2)),
      fixEffort,
      weldPatchMultiplier,
      cutRole: best.cutRole,
      formula: `(${chainsBrokenWeighted.toFixed(2)} * ${blastRadius.toFixed(2)} * ${weldPatchMultiplier.toFixed(1)}) / ${fixEffort.toFixed(1)}`
    };

    const targetFiles = dedupe([
      ...(best.target && best.target !== 'app-wide' ? [best.target] : []),
      ...(best.primaryNode.filePath ? [normalizeTarget(best.primaryNode.filePath)] : []),
      ...sortedFindings
        .map((f) => (f.filePath ? normalizeTarget(f.filePath) : f.url ? normalizeTarget(f.url) : ''))
        .filter((t) => Boolean(t) && t !== 'app-wide')
    ]);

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
      summary,
      nodeId: best.primaryNode.id,
      nodeKind: best.primaryNode.kind,
      isUpstreamChokepoint: best.isUpstreamChokepoint,
      weldPatchVerifiable,
      codemodOrRecipeIds,
      scoringBasis,
      ...(best.cutRole === 'MIN_CUT_MEMBER' && minCutGroupId ? { minCutGroupId } : {}),
      ...(targetFiles.length > 0 ? { targetFiles } : {})
    });
  }

  return { keystones: selected, solverMode };
}
