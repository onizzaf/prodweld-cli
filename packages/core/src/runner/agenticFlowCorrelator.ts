import { resolveChainConfidence } from '../report/scoring.js';
import type {
  ArcContextGraphV2,
  AuditFinding,
  CompoundChainLink,
  CompoundExploitChainV4,
  TaintSinkKind
} from '../types.js';

const CRITICAL_AGENTIC_SINKS = new Set<TaintSinkKind>([
  'mcp-db-write',
  'mcp-payment',
  'mcp-shell',
  'mcp-fs-write',
  'mcp-outbound-exfil',
  'mcp-secret-read',
  'sql',
  'cmd',
  'ssrf',
  'orm-write'
]);

function isLinkedAcrossFiles(
  sourceFile: string,
  targetFile: string,
  edges: ArcContextGraphV2['symbolEdges']
): boolean {
  if (sourceFile === targetFile) return true;
  if (edges.length === 0) return false;
  const visited = new Set<string>([sourceFile]);
  const queue: string[] = [sourceFile];
  let head = 0;
  while (head < queue.length && visited.size <= 64) {
    const cur = queue[head++]!;
    for (let i = 0; i < edges.length; i++) {
      const e = edges[i]!;
      const next =
        e.fromFile === cur && e.targetFile
          ? e.targetFile
          : e.targetFile === cur
            ? e.fromFile
            : undefined;
      if (next) {
        if (next === targetFile) return true;
        if (!visited.has(next)) {
          visited.add(next);
          queue.push(next);
        }
      }
    }
  }
  return false;
}

/**
 * Pure P7-safe ForgeOverlord v2 correlator for cross-file toxic agentic chains:
 * - 3-leg dataflows: untrustedSource -> llmPrompt -> sideEffectTool lacking HITL approval or strict schema
 * - Tenant ID confusion: LLM-supplied tenantId/userId/orgId without server-bound ctx.tenantId
 * Emits LIKELY / SYMBOL_CALL_REACHABLE (never static PROVEN), cleanly sparing readOnlyHint
 * and HITL/server-bound controls.
 */
export function correlateAgenticFlowChains(
  appContext: ArcContextGraphV2,
  findings: readonly AuditFinding[]
): CompoundExploitChainV4[] {
  const surface = appContext.agenticSurface;
  if (!surface || surface.mcpTools.length === 0) return [];

  let chains: CompoundExploitChainV4[] | null = null;
  let seen: Set<string> | null = null;
  let findingsByFile: Map<string, AuditFinding[]> | null = null;

  const getFindingsForFile = (filePath: string): readonly AuditFinding[] => {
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
    return findingsByFile.get(filePath) ?? [];
  };

  const markSigIfNew = (sig: string): boolean => {
    if (!seen) seen = new Set<string>();
    if (seen.has(sig)) return false;
    seen.add(sig);
    if (!chains) chains = [];
    return true;
  };

  const buildLinks = (filePaths: readonly string[]): {
    findingIds: string[];
    auditorIds: string[];
    links: CompoundChainLink[];
  } => {
    const fSet = new Set<string>();
    const aSet = new Set<string>();
    const links: CompoundChainLink[] = [];
    for (let i = 0; i < filePaths.length; i++) {
      const list = getFindingsForFile(filePaths[i]!);
      for (let j = 0; j < list.length; j++) {
        const f = list[j]!;
        if (!fSet.has(f.id)) {
          fSet.add(f.id);
          aSet.add(f.auditorId);
          if (links.length < 6) {
            links.push({
              findingId: f.id,
              auditorId: f.auditorId,
              proprietaryName: 'ForgeOverlord',
              bugClass: f.bugClass,
              severity: f.severity,
              target: f.filePath ?? filePaths[i]!,
              featureDomain: 'AI & Agentic Execution Safety'
            });
          }
        }
      }
    }
    if (aSet.size === 0) aSet.add('llm-agent-security');
    return {
      findingIds: [...fSet],
      auditorIds: [...aSet],
      links
    };
  };

  const symbolEdges = appContext.symbolEdges ?? [];
  const untrustedInputs = surface.untrustedInputs;
  const llmCalls = surface.llmCalls;

  for (let ti = 0; ti < surface.mcpTools.length; ti++) {
    const tool = surface.mcpTools[ti]!;

    // Cleanly spare read-only annotated tools
    if (tool.readOnlyHint) continue;

    // 1. LLM-supplied tenantId confusion (spares server-bound ctx.tenantId)
    if (tool.usesLlmSuppliedTenantId && !tool.usesServerBoundTenantId) {
      const sig = `agent-tenant-confusion::${tool.filePath}::${tool.toolName}`;
      if (markSigIfNew(sig)) {
        const conf = resolveChainConfidence(83, 'SYMBOL_CALL_REACHABLE', {
          fusionKind: 'exploit-chain'
        });
        const bound = buildLinks([tool.filePath]);
        chains!.push({
          id: `forge-overlord-${chains!.length + 1}`,
          chainType: 'agentic-tenant-confusion-fusion',
          title: `Agent tool "${tool.toolName}" trusts LLM-supplied tenant/user identifier without server binding`,
          megaAuditorName: 'ForgeOverlord',
          megaAuditorCode: 'PW-FORGE-OVERLORD',
          severity: 'P0',
          fusionKind: 'exploit-chain',
          sharedAssets: [`file:${tool.filePath}`, `tool:${tool.toolName}`, 'bugClass:agent-llm-tenant-id-confusion'],
          confidence: conf.confidence,
          confidenceScore: conf.confidenceScore,
          verificationBasis: conf.verificationBasis,
          confidenceRationale: `LIKELY (${conf.confidenceScore}/100, SYMBOL_CALL_REACHABLE): Tool "${tool.toolName}" reads tenant/org/user identity from LLM-controlled tool parameters instead of server session context (ctx.tenantId).`,
          graphPath: {
            nodeIds: [`file:${tool.filePath}`, `tool:${tool.toolName}`],
            edgeIds: [`invoke:${tool.filePath}->${tool.toolName}`],
            depth: 2,
            structuralSignature: sig
          },
          attackPath: {
            summary: `${tool.filePath} (${tool.toolName}) -> LLM-controlled tenantId -> Cross-Tenant Data/Action`,
            stages: [
              {
                role: 'entry',
                label: 'LLM Tool Arguments',
                detail: `Prompt injection manipulates tool arguments passed to ${tool.toolName}.`,
                target: tool.filePath,
                status: 'exposed'
              },
              {
                role: 'guard',
                label: 'Server-Bound ctx.tenantId Missing',
                detail: 'Tool accepts model-supplied tenant/user ID rather than overwriting from authenticated server context.',
                status: 'missing'
              },
              {
                role: 'sink',
                label: `Tool "${tool.toolName}"`,
                detail: `Executes cross-tenant operation at ${tool.filePath}:${tool.line}.`,
                target: tool.filePath,
                status: 'exposed'
              }
            ]
          },
          auditorIds: bound.auditorIds,
          proprietaryNames: ['ForgeOverlord'],
          findingIds: bound.findingIds,
          links: bound.links,
          impactedFeatures: ['AI & Agentic Execution Safety', 'Authorization & Multi-Tenant Isolation'],
          appImpactSummary: `Tool "${tool.toolName}" allows indirect prompt injection to pivot across tenant boundaries by choosing tenantId/userId in LLM tool arguments.`,
          remediationOrder: [
            `Remove tenant/user identity fields from "${tool.toolName}" tool input schema and bind tenantId strictly from server auth context (ctx.tenantId).`
          ],
          targetScope: tool.filePath
        });
      }
    }

    // 2. 3-leg Toxic Agentic Dataflow: untrustedSource -> llmPrompt -> sideEffectTool
    const hasSideEffectSink = tool.sideEffectSinks.some((s) => CRITICAL_AGENTIC_SINKS.has(s));
    if (!hasSideEffectSink) continue;

    // Cleanly spare HITL-gated tools when schema is not unguarded, or any explicit approval gate
    if (tool.hasApprovalGate) continue;

    const matchingLlm = llmCalls.find(
      (c) =>
        c.acceptsTaintedPrompt &&
        (c.filePath === tool.filePath ||
          isLinkedAcrossFiles(c.filePath, tool.filePath, symbolEdges))
    );
    const matchingInput =
      matchingLlm !== undefined
        ? untrustedInputs.find(
            (u) =>
              u.filePath === matchingLlm.filePath ||
              isLinkedAcrossFiles(u.filePath, matchingLlm.filePath, symbolEdges)
          )
        : undefined;

    if (!matchingLlm || !matchingInput) continue;

    const sinkList = tool.sideEffectSinks.join(', ');
    const sig = `agent-toxic-flow::${matchingInput.filePath}::${matchingLlm.filePath}::${tool.filePath}::${tool.toolName}`;
    if (!markSigIfNew(sig)) continue;

    const conf = resolveChainConfidence(86, 'SYMBOL_CALL_REACHABLE', {
      fusionKind: 'exploit-chain'
    });
    const hopFiles: string[] = [];
    for (const fp of [matchingInput.filePath, matchingLlm.filePath, tool.filePath]) {
      if (!hopFiles.includes(fp)) hopFiles.push(fp);
    }
    const bound = buildLinks(hopFiles);
    const scopeStr =
      hopFiles.length > 1 ? hopFiles.join(' -> ') : `${tool.filePath} -> ${tool.toolName}`;

    chains!.push({
      id: `forge-overlord-${chains!.length + 1}`,
      chainType: 'agentic-toxic-dataflow-fusion',
      title: `Toxic 3-leg agentic dataflow: ${matchingInput.sourceKind} -> ${matchingLlm.provider} -> ${tool.toolName} (${sinkList})`,
      megaAuditorName: 'ForgeOverlord',
      megaAuditorCode: 'PW-FORGE-OVERLORD',
      severity: 'P0',
      fusionKind: 'exploit-chain',
      sharedAssets: [
        ...hopFiles.map((f) => `file:${f}`),
        `tool:${tool.toolName}`,
        `schema:${tool.schemaKind}`
      ],
      confidence: conf.confidence,
      confidenceScore: conf.confidenceScore,
      verificationBasis: conf.verificationBasis,
      confidenceRationale: `LIKELY (${conf.confidenceScore}/100, SYMBOL_CALL_REACHABLE): 3-leg toxic agentic flow from ${matchingInput.sourceKind} (${matchingInput.filePath}) into LLM prompt (${matchingLlm.filePath}) to side-effect tool "${tool.toolName}" (${tool.filePath}:${tool.line}, schema=${tool.schemaKind}) without human-in-the-loop approval gate.`,
      graphPath: {
        nodeIds: [...hopFiles.map((f) => `file:${f}`), `tool:${tool.toolName}`],
        edgeIds: [
          `source:${matchingInput.filePath}->${matchingLlm.filePath}`,
          `tool:${matchingLlm.filePath}->${tool.toolName}`
        ],
        depth: hopFiles.length + 1,
        structuralSignature: sig
      },
      attackPath: {
        summary: scopeStr,
        stages: [
          {
            role: 'entry',
            label: `${matchingInput.sourceKind} (${matchingInput.fnName})`,
            detail: `Untrusted external content enters prompt assembly in ${matchingInput.filePath}.`,
            target: matchingInput.filePath,
            status: 'exposed'
          },
          {
            role: 'guard',
            label: 'HITL / Strict Tool Schema Gate Missing',
            detail: `Tool "${tool.toolName}" lacks human confirmation (hasApprovalGate=false, schemaKind=${tool.schemaKind}).`,
            status: 'missing'
          },
          {
            role: 'sink',
            label: `LLM (${matchingLlm.provider}) -> ${tool.toolName} (${sinkList})`,
            detail: `Model in ${matchingLlm.filePath} triggers autonomous side-effect sink at ${tool.filePath}:${tool.line}.`,
            target: tool.filePath,
            status: 'exposed'
          }
        ]
      },
      auditorIds: bound.auditorIds,
      proprietaryNames: ['ForgeOverlord'],
      findingIds: bound.findingIds,
      links: bound.links,
      impactedFeatures: ['AI & Agentic Execution Safety'],
      appImpactSummary: `Cross-file toxic agentic flow connects untrusted ${matchingInput.sourceKind} through ${matchingLlm.provider} directly into side-effect tool "${tool.toolName}" (${sinkList}) without human approval.`,
      remediationOrder: [
        `Require an explicit human-in-the-loop approval gate (confirm/approvalToken) and strict-bounded Zod schema on "${tool.toolName}", and isolate untrusted external data from privileged tool invocation.`
      ],
      targetScope: scopeStr
    });
  }

  return chains ?? [];
}
