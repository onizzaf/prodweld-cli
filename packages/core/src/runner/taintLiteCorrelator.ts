import { resolveChainConfidence } from '../report/scoring.js';
import type {
  ArcContextGraphV2,
  AuditFinding,
  CompoundChainLink,
  CompoundExploitChainV4,
  FileTaintSummary,
  SanitizerTag,
  TaintSinkKind,
  TaintSourceKind
} from '../types.js';
import { FORGE_V4_LIMITS } from './posixPathUtils.js';

export const MAX_TAINT_DEPTH = 3;
export const MAX_TAINT_STATES = 2000;
const EMPTY_BARRIERS: readonly SanitizerTag[] = [];

const REQUIRED_BARRIERS_BY_SINK: Readonly<Record<TaintSinkKind, readonly SanitizerTag[]>> = {
  sql: ['sql', 'sql-numeric'],
  ssrf: ['url'],
  redirect: ['redirect', 'url'],
  cmd: ['cmd'],
  path: ['path'],
  'html-xss': ['html'],
  'orm-write': ['schema-strict', 'tenant-scope'],
  'response-json': ['schema-strict'],
  'rsc-prop': ['schema-strict'],
  'llm-prompt': ['human-approval', 'schema-strict'],
  'mcp-db-write': ['human-approval', 'tenant-scope'],
  'mcp-payment': ['human-approval'],
  'mcp-shell': ['human-approval', 'cmd'],
  'mcp-fs-write': ['human-approval', 'path'],
  'mcp-outbound-exfil': ['human-approval', 'url'],
  'mcp-secret-read': ['human-approval']
};

function hasRequiredBarrier(sinkKind: TaintSinkKind, barriers: readonly SanitizerTag[]): boolean {
  const required = REQUIRED_BARRIERS_BY_SINK[sinkKind];
  if (!required || required.length === 0) return false;
  return barriers.some((b) => required.includes(b));
}

function sinkToMegaAuditor(sinkKind: TaintSinkKind): {
  name: string;
  code: string;
  impactedFeature: string;
  severity: 'P0' | 'P1';
} {
  if (sinkKind === 'sql' || sinkKind === 'cmd' || sinkKind === 'path' || sinkKind === 'ssrf' || sinkKind === 'orm-write') {
    return {
      name: 'ForgeCrucible',
      code: 'PW-FORGE-CRUCIBLE',
      impactedFeature: 'Database & API Data Perimeter',
      severity: 'P0'
    };
  }
  if (sinkKind === 'redirect' || sinkKind === 'html-xss') {
    return {
      name: 'ForgeMasterkey',
      code: 'PW-FORGE-MASTERKEY',
      impactedFeature: 'Authentication, OAuth & Session Perimeter',
      severity: 'P1'
    };
  }
  if (sinkKind.startsWith('mcp-') || sinkKind === 'llm-prompt') {
    return {
      name: 'ForgeOverlord',
      code: 'PW-FORGE-OVERLORD',
      impactedFeature: 'AI & Agentic Execution Safety',
      severity: 'P0'
    };
  }
  return {
    name: 'ForgeSiphon',
    code: 'PW-FORGE-SIPHON',
    impactedFeature: 'Database & API Data Perimeter',
    severity: 'P1'
  };
}

type FnSummary = FileTaintSummary['functions'][number];

function hasAnySourceCall(fn: FnSummary): boolean {
  const calls = fn.callsToLocalOrImported;
  const limit = Math.min(calls.length, FORGE_V4_LIMITS.MAX_TAINT_FANOUT_PER_FN);
  for (let i = 0; i < limit; i++) {
    const origins = calls[i]!.argParamOrigins;
    for (let j = 0; j < origins.length; j++) {
      const a = origins[j]!;
      if (a.origin === 'source' && a.sourceKind) return true;
    }
  }
  return false;
}

function mergeBarriers(
  base: readonly SanitizerTag[],
  extraA: readonly SanitizerTag[],
  extraB: readonly SanitizerTag[]
): readonly SanitizerTag[] {
  if (extraA.length === 0 && extraB.length === 0) return base;
  if (base.length === 0 && extraB.length === 0) return extraA;
  if (base.length === 0 && extraA.length === 0) return extraB;
  return [...base, ...extraA, ...extraB];
}

/**
 * Bounded 1–3 hop summary-based dataflow correlator (Taint-Lite).
 * Explicitly NOT SSA/CFG/TypeChecker taint: emits LIKELY / SYMBOL_CALL_REACHABLE
 * witnesses under integer op-budgets (FORGE_V4_LIMITS) and never static PROVEN.
 */
export function correlateTaintLiteChains(
  appContext: ArcContextGraphV2,
  findings: readonly AuditFinding[]
): CompoundExploitChainV4[] {
  const summaries = appContext.taintSummaries;
  if (!summaries) return [];

  // Zero-allocation fast pre-check: exit immediately unless at least one function
  // has a paramsToSink AND at least one function has an outgoing tainted source call.
  let hasAnySink = false;
  let hasAnyEntrySourceCall = false;
  for (const filePath in summaries) {
    const summary = summaries[filePath];
    if (!summary) continue;
    const fns = summary.functions;
    for (let i = 0; i < fns.length; i++) {
      const fn = fns[i]!;
      if (!hasAnySink && fn.paramsToSink.length > 0) {
        hasAnySink = true;
      }
      if (!hasAnyEntrySourceCall && fn.callsToLocalOrImported.length > 0 && hasAnySourceCall(fn)) {
        hasAnyEntrySourceCall = true;
      }
      if (hasAnySink && hasAnyEntrySourceCall) break;
    }
    if (hasAnySink && hasAnyEntrySourceCall) break;
  }
  if (!hasAnySink || !hasAnyEntrySourceCall) {
    return [];
  }

  const chains: CompoundExploitChainV4[] = [];
  const seenSignatures = new Set<string>();
  let totalStates = 0;
  let totalCallEdges = 0;

  let findingsByFile: Map<string, AuditFinding[]> | null = null;
  const getFindingsForFile = (filePath: string): readonly AuditFinding[] | undefined => {
    if (!findingsByFile) {
      findingsByFile = new Map<string, AuditFinding[]>();
      for (let i = 0; i < findings.length; i++) {
        const f = findings[i]!;
        if (!f.filePath) continue;
        const norm = f.filePath.includes('\\') ? f.filePath.replace(/\\/g, '/') : f.filePath;
        let arr = findingsByFile.get(norm);
        if (!arr) {
          arr = [];
          findingsByFile.set(norm, arr);
        }
        arr.push(f);
      }
    }
    return findingsByFile.get(filePath);
  };

  let functionsByName: Map<string, Array<{ filePath: string; fn: FnSummary }>> | null = null;
  const getFunctionsByName = (): Map<string, Array<{ filePath: string; fn: FnSummary }>> => {
    if (!functionsByName) {
      functionsByName = new Map();
      for (const fPath in summaries) {
        const summary = summaries[fPath];
        if (!summary) continue;
        const fns = summary.functions;
        for (let i = 0; i < fns.length; i++) {
          const fn = fns[i]!;
          if (fn.paramsToSink.length === 0 && fn.callsToLocalOrImported.length === 0) continue;
          let bucket = functionsByName.get(fn.fnName);
          if (!bucket) {
            bucket = [];
            functionsByName.set(fn.fnName, bucket);
          }
          if (bucket.length < 4) {
            bucket.push({ filePath: fPath, fn });
          }
        }
      }
    }
    return functionsByName;
  };

  const pushChain = (params: {
    entryFile: string;
    entryFn: string;
    sourceKind: TaintSourceKind;
    sinkFile: string;
    sinkFn: string;
    sinkKind: TaintSinkKind;
    sinkCallee: string;
    sinkLine: number;
    hops: number;
    hopFiles: string[];
  }): void => {
    const signature = `taint-lite::${params.entryFile}::${params.sinkFile}::${params.sinkCallee}::${params.sinkKind}`;
    if (seenSignatures.has(signature)) return;
    seenSignatures.add(signature);

    const mega = sinkToMegaAuditor(params.sinkKind);
    const entryMatches = getFindingsForFile(params.entryFile) ?? [];
    const sinkMatches = params.sinkFile !== params.entryFile ? getFindingsForFile(params.sinkFile) ?? [] : [];
    const matchedFindings =
      sinkMatches.length === 0 ? entryMatches : [...entryMatches, ...sinkMatches];
    const findingIds = [...new Set(matchedFindings.map((f) => f.id))];
    const auditorIds = [...new Set(matchedFindings.map((f) => f.auditorId))];
    if (auditorIds.length === 0) auditorIds.push('injection-and-upload');

    const links: CompoundChainLink[] = matchedFindings.slice(0, 6).map((f) => ({
      findingId: f.id,
      auditorId: f.auditorId,
      proprietaryName: mega.name,
      bugClass: f.bugClass,
      severity: f.severity,
      target: f.filePath ?? params.sinkFile,
      featureDomain: mega.impactedFeature
    }));

    const conf = resolveChainConfidence(84, 'SYMBOL_CALL_REACHABLE', {
      fusionKind: 'exploit-chain'
    });

    const chainScope =
      params.hopFiles.length > 1
        ? params.hopFiles.join(' -> ')
        : `${params.entryFile} -> ${params.sinkCallee}`;

    chains.push({
      id: `taint-lite-${chains.length + 1}`,
      chainType: 'taint-lite-dataflow-fusion',
      title: `Cross-file ${params.sourceKind} -> ${params.sinkKind} dataflow (${params.hops}-hop Taint-Lite witness)`,
      megaAuditorName: mega.name,
      megaAuditorCode: mega.code,
      severity: mega.severity,
      fusionKind: 'exploit-chain',
      sharedAssets: [`file:${params.entryFile}`, `file:${params.sinkFile}`, `sink:${params.sinkKind}`],
      confidence: conf.confidence,
      confidenceScore: conf.confidenceScore,
      verificationBasis: conf.verificationBasis,
      confidenceRationale: `LIKELY (${conf.confidenceScore}/100, SYMBOL_CALL_REACHABLE): Bounded ${params.hops}-hop summary-based dataflow witness (Taint-Lite; not SSA/CFG/TypeChecker taint) from ${params.sourceKind} in ${params.entryFile} to ${params.sinkCallee} (${params.sinkKind}) without category-verified sanitizer.`,
      graphPath: {
        nodeIds: params.hopFiles.map((f) => `file:${f}`),
        edgeIds: params.hopFiles.slice(1).map((f, idx) => `call:${params.hopFiles[idx]}->${f}`),
        depth: Math.max(1, params.hops + 1),
        structuralSignature: signature
      },
      attackPath: {
        summary: chainScope,
        stages: [
          {
            role: 'entry',
            label: `${params.sourceKind} in ${params.entryFn}`,
            detail: `Untrusted ${params.sourceKind} enters ${params.entryFile}.`,
            target: params.entryFile,
            status: 'exposed'
          },
          {
            role: 'guard',
            label: 'Category Sanitizer Missing',
            detail: `No AST-verified "${params.sinkKind}" barrier along ${params.hops}-hop call path.`,
            status: 'missing'
          },
          {
            role: 'sink',
            label: `${params.sinkCallee} (${params.sinkKind})`,
            detail: `Tainted data reaches ${params.sinkCallee} at ${params.sinkFile}:${params.sinkLine}.`,
            target: params.sinkFile,
            status: 'exposed'
          }
        ]
      },
      auditorIds,
      proprietaryNames: [mega.name],
      findingIds,
      links,
      impactedFeatures: [mega.impactedFeature],
      appImpactSummary: `Bounded 1-3 hop summary-based dataflow tracker (Taint-Lite) traced ${params.sourceKind} across ${params.hops} hop(s) into ${params.sinkCallee} (${params.sinkKind}) without an effective sanitizer.`,
      remediationOrder: [
        `Apply a category-appropriate sanitizer/validator for "${params.sinkKind}" before reaching ${params.sinkCallee} at ${params.sinkFile}:${params.sinkLine}.`
      ],
      targetScope: chainScope
    });
  };

  interface BfsState {
    filePath: string;
    fn: FnSummary;
    paramIdx: number;
    sourceKind: TaintSourceKind;
    entryFile: string;
    entryFn: string;
    barriers: readonly SanitizerTag[];
    hops: number;
    hopFiles: string[];
  }

  // Reuse BFS containers across entry functions to keep young-gen allocation near zero.
  const queue: BfsState[] = [];
  const visited = new Set<string>();

  const enqueueTargets = (
    calleeFn: string,
    calleeFile: string | undefined,
    argIdx: number,
    argBarriers: readonly SanitizerTag[],
    sourceKind: TaintSourceKind,
    entryFile: string,
    entryFnName: string,
    baseBarriers: readonly SanitizerTag[],
    hops: number,
    baseHopFiles: string[] | null
  ): void => {
    const pushTarget = (tFile: string, tFn: FnSummary): void => {
      if (tFn.paramsToSink.length === 0 && tFn.callsToLocalOrImported.length === 0) return;
      const visitKey = `${tFile}::${tFn.fnName}::${argIdx}`;
      if (visited.has(visitKey)) return;
      visited.add(visitKey);

      const hopFiles =
        baseHopFiles === null
          ? tFile !== entryFile
            ? [entryFile, tFile]
            : [entryFile]
          : baseHopFiles.includes(tFile)
            ? baseHopFiles
            : [...baseHopFiles, tFile];

      queue.push({
        filePath: tFile,
        fn: tFn,
        paramIdx: argIdx,
        sourceKind,
        entryFile,
        entryFn: entryFnName,
        barriers: mergeBarriers(baseBarriers, argBarriers, tFn.verifiedSanitizerTags),
        hops,
        hopFiles
      });
    };

    if (calleeFile) {
      const targetSummary = summaries[calleeFile];
      if (targetSummary) {
        let matched = false;
        const fns = targetSummary.functions;
        for (let i = 0; i < fns.length; i++) {
          const fn = fns[i]!;
          if (fn.fnName === calleeFn) {
            matched = true;
            pushTarget(calleeFile, fn);
          }
        }
        if (matched) return;
      }
    }

    const fallbackMatches = getFunctionsByName().get(calleeFn);
    if (!fallbackMatches) return;
    for (let i = 0; i < fallbackMatches.length; i++) {
      const match = fallbackMatches[i]!;
      pushTarget(match.filePath, match.fn);
    }
  };

  for (const entryFile in summaries) {
    if (totalStates >= MAX_TAINT_STATES || totalCallEdges >= FORGE_V4_LIMITS.MAX_TAINT_CALL_EDGES) {
      break;
    }
    const summary = summaries[entryFile];
    if (!summary) continue;

    const entryFunctions = summary.functions;
    for (let fi = 0; fi < entryFunctions.length; fi++) {
      if (totalStates >= MAX_TAINT_STATES) break;
      const entryFn = entryFunctions[fi]!;
      const entryCalls = entryFn.callsToLocalOrImported;
      if (entryCalls.length === 0 || !hasAnySourceCall(entryFn)) continue;

      queue.length = 0;
      visited.clear();

      const entryFanout = Math.min(entryCalls.length, FORGE_V4_LIMITS.MAX_TAINT_FANOUT_PER_FN);
      for (let ci = 0; ci < entryFanout; ci++) {
        if (totalCallEdges >= FORGE_V4_LIMITS.MAX_TAINT_CALL_EDGES) break;
        totalCallEdges++;
        const call = entryCalls[ci]!;

        let sourceArg: (typeof call.argParamOrigins)[number] | undefined;
        for (let ai = 0; ai < call.argParamOrigins.length; ai++) {
          const a = call.argParamOrigins[ai]!;
          if (a.origin === 'source' && a.sourceKind) {
            sourceArg = a;
            break;
          }
        }
        if (!sourceArg || !sourceArg.sourceKind) continue;

        enqueueTargets(
          call.calleeFn,
          call.calleeFile,
          sourceArg.argIdx,
          sourceArg.barriers,
          sourceArg.sourceKind,
          entryFile,
          entryFn.fnName,
          EMPTY_BARRIERS,
          1,
          null
        );
      }

      let qIdx = 0;
      while (qIdx < queue.length && totalStates < MAX_TAINT_STATES) {
        const cur = queue[qIdx++]!;
        totalStates++;

        const sinks = cur.fn.paramsToSink;
        for (let si = 0; si < sinks.length; si++) {
          const ps = sinks[si]!;
          if (ps.paramIdx !== cur.paramIdx) continue;
          if (hasRequiredBarrier(ps.sinkKind, cur.barriers) || hasRequiredBarrier(ps.sinkKind, ps.barriers)) {
            continue;
          }

          pushChain({
            entryFile: cur.entryFile,
            entryFn: cur.entryFn,
            sourceKind: cur.sourceKind,
            sinkFile: cur.filePath,
            sinkFn: cur.fn.fnName,
            sinkKind: ps.sinkKind,
            sinkCallee: ps.callee,
            sinkLine: ps.line,
            hops: cur.hops,
            hopFiles: cur.hopFiles
          });
        }

        if (cur.hops >= MAX_TAINT_DEPTH) continue;

        const nextCalls = cur.fn.callsToLocalOrImported;
        const nextFanout = Math.min(nextCalls.length, FORGE_V4_LIMITS.MAX_TAINT_FANOUT_PER_FN);
        for (let ci = 0; ci < nextFanout; ci++) {
          if (totalCallEdges >= FORGE_V4_LIMITS.MAX_TAINT_CALL_EDGES) break;
          totalCallEdges++;
          const nextCall = nextCalls[ci]!;

          let forwarded: (typeof nextCall.argParamOrigins)[number] | undefined;
          for (let ai = 0; ai < nextCall.argParamOrigins.length; ai++) {
            const a = nextCall.argParamOrigins[ai]!;
            if (a.origin === 'param' && a.paramIdx === cur.paramIdx) {
              forwarded = a;
              break;
            }
          }
          if (!forwarded) continue;

          enqueueTargets(
            nextCall.calleeFn,
            nextCall.calleeFile,
            forwarded.argIdx,
            forwarded.barriers,
            cur.sourceKind,
            cur.entryFile,
            cur.entryFn,
            cur.barriers,
            cur.hops + 1,
            cur.hopFiles
          );
        }
      }
    }
  }

  return chains;
}
