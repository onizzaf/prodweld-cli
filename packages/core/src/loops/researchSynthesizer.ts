import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { findCallExpressions, parseSourceFile } from '../analysis/astHelper.js';
import { extractParseableCodeHunksFromUnifiedDiff } from '../calibration/ossBugMiner.js';
import { classifyGapLane } from '../exchange/gapLaneRouter.js';
import type { RuleGapProposal } from '../exchange/schema.js';
import { AUDITOR_PROPRIETARY_REGISTRY } from '../report/sanitization.js';
import { runReproPatchLoop } from './reproPatchLoop.js';
import { adjudicateReportFindings } from '../runner/findingAdjudicator.js';
import type { AuditFinding, AuditTier, FindingSeverity, RepoFileEntry } from '../types.js';

export interface ResearchDiffSignal {
  id: string;
  title: string;
  framework: string;
  sink: string;
  ruleFamily: string;
  bugClass: string;
  severity: FindingSeverity;
  tier?: AuditTier;
  vulnerableCode: string;
  fixedCode: string;
  unifiedDiff?: string;
  /** Optional existing target auditor ID for upgrade-first synthesis (from gapLaneRouter). */
  targetAuditorId?: string;
  /** Optional existing proprietary brand name matching targetAuditorId. */
  targetProprietaryName?: string;
  /** False when no concrete AST sink call could be extracted from a gap proposal (blocks synthetic toy-stub promotion). */
  hasConcreteAstSink?: boolean;
  /** Explicit synthesis status: non-code GHSA / feed advisories without parseable AST sinks are marked `needs-human-spec`. */
  synthesisStatus?: 'synthesized' | 'needs-human-spec';
}

export interface ClusteredResearchTopic {
  clusterKey: string;
  framework: string;
  sink: string;
  ruleFamily: string;
  bugClass: string;
  severity: FindingSeverity;
  targetAuditorId?: string;
  targetProprietaryName?: string;
  hasConcreteAstSink: boolean;
  synthesisStatus: 'synthesized' | 'needs-human-spec';
  signals: ResearchDiffSignal[];
}

export interface DiffAnalysisResult {
  sinkCallees: string[];
  guardTokens: string[];
  vulnerableFixture: string;
  cleanControlFixture: string;
  synthesisMode: 'deterministic-ast' | 'byo-llm-assisted';
}

export interface SynthesizedCodemodCandidate {
  codemodId: string;
  bugClass: string;
  beforeSnippet: string;
  afterSnippet: string;
  verifiedByPatchLoop: boolean;
  idempotent: boolean;
  reason: string;
}

export interface SynthesizedAuditorBundle {
  auditorId: string;
  proprietaryBrandName: string;
  bugClass: string;
  ruleFamily: string;
  severity: FindingSeverity;
  synthesisStatus: 'synthesized' | 'needs-human-spec';
  synthesisTargetMode: 'upgrade-existing' | 'new-auditor';
  targetAuditorId?: string;
  ruleSnippet?: string;
  pairedTestStub?: string;
  auditorSource: string;
  testSource: string;
  familyRegistrationLine: string;
  complianceRegistrationLine: string;
  codemodCandidate?: SynthesizedCodemodCandidate;
  gateResult: {
    hasConcreteAstSink: boolean;
    trapCaught: boolean;
    cleanControlZeroFp: boolean;
    ud01LocalScopePassed: boolean;
    benchMessyZeroFp: boolean;
    benchMessyFpCount: number;
    benchMessyFilesChecked: number;
    arbiterConfirmed: boolean;
    promotionReady: boolean;
    reasons: string[];
  };
}

export interface ResearchSynthesizeOptions {
  signals: readonly ResearchDiffSignal[];
  outDir?: string;
  writeFiles?: boolean;
  /** Synthesis mode: 'upgrade-first' emits targeted rule snippets + paired test stubs for existing auditors; 'standalone' forces new auditor source; 'auto' (default) upgrades whenever targetAuditorId is present. */
  mode?: 'auto' | 'upgrade-first' | 'standalone';
  /** Optional explicit existing auditor ID override for upgrade-first mode. */
  targetAuditorId?: string;
  /** Optional explicit proprietary brand name override. */
  targetProprietaryName?: string;
  /** Verify candidate detector emits 0 FPs against offline bench:messy clean controls (default: true). */
  verifyBenchMessy?: boolean;
  /** Optional override directory for bench:messy fixtures. */
  benchMessyDir?: string;
  /** Optional in-memory clean-control corpus files for deterministic bench:messy FP testing. */
  cleanControlCorpusFiles?: readonly RepoFileEntry[];
  /** Opt-in Stage 3b: synthesize & verify a deterministic candidate codemod gated by isolated reproPatchLoop/verifiedFixRunner semantics. */
  synthesizeCodemod?: boolean;
  /** Strictly opt-in BYO-LLM adapter (reads env PRODWELD_SYNTHESIS_API_URL / API_KEY when enabled). */
  byoLlm?: {
    enabled?: boolean;
    fetchFn?: typeof fetch;
    apiUrl?: string;
    apiKey?: string;
  };
}

const KNOWN_GUARD_RE =
  /\b(?:sanitize|escape|encode|validate|verify|allowlist|allowedHosts|timingSafeEqual|basename|startsWith|AbortSignal|requireAuth|permissions|\$transaction|hasOwn)[A-Za-z0-9_]*/gi;

const SKIP_SINK_CALLEES = new Set(['expect', 'console.log', 'String', 'Number', 'Boolean', 'Array']);

/** Strip JS/TS single-line and block comments while preserving string literals so comment prose never acts as a code guard. */
function stripCommentsPreservingStrings(code: string): string {
  let out = '';
  let i = 0;
  const len = code.length;
  while (i < len) {
    const ch = code[i]!;
    const next = code[i + 1];
    if (ch === "'" || ch === '"' || ch === '`') {
      const quote = ch;
      out += ch;
      i += 1;
      while (i < len) {
        const c = code[i]!;
        out += c;
        if (c === '\\' && i + 1 < len) {
          out += code[i + 1]!;
          i += 2;
          continue;
        }
        i += 1;
        if (c === quote) break;
      }
      continue;
    }
    if (ch === '/' && next === '/') {
      i += 2;
      while (i < len && code[i] !== '\n') i += 1;
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < len && !(code[i] === '*' && code[i + 1] === '/')) i += 1;
      i = Math.min(len, i + 2);
      out += ' ';
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

/** Extract a concrete sink callee name from a TS CallExpression, supporting chained calls like `res.status(200).send(html)`. */
function extractSinkCalleeName(ts: any, sourceFile: any, callNode: any): string | null {
  const expr = callNode.expression;
  const rawExpr = expr.getText(sourceFile).replace(/\s+/g, '');
  if (rawExpr && /^[A-Za-z0-9_.$]+$/.test(rawExpr)) {
    KNOWN_GUARD_RE.lastIndex = 0;
    if (!SKIP_SINK_CALLEES.has(rawExpr) && !KNOWN_GUARD_RE.test(rawExpr)) {
      return rawExpr;
    }
    return null;
  }
  // Chained call expression: e.g. `res.status(200).send(html)` -> terminal property `send`
  if (ts.isPropertyAccessExpression(expr) && expr.name && ts.isIdentifier(expr.name)) {
    const terminalName = expr.name.text;
    KNOWN_GUARD_RE.lastIndex = 0;
    if (
      terminalName &&
      /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(terminalName) &&
      !SKIP_SINK_CALLEES.has(terminalName) &&
      !KNOWN_GUARD_RE.test(terminalName)
    ) {
      return terminalName;
    }
  }
  return null;
}

function toKebab(raw: string): string {
  return raw
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'custom-rule';
}

function kebabToCamel(slug: string): string {
  return slug.replace(/-([a-z0-9])/g, (_m, c: string) => c.toUpperCase());
}

/**
 * Canonical WeldRatchet proprietary brand generator (`Arc<Pascal>`), replacing banned `'ArcSynth'`.
 */
export function toCanonicalArcBrandName(auditorId: string): string {
  const pascal = auditorId
    .split(/[^a-zA-Z0-9]+/)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1).toLowerCase())
    .join('');
  return `Arc${pascal || 'Ratchet'}`;
}

/**
 * Adapter: converts an `audit-exchange/v1` RuleGapProposal into a concrete
 * ResearchDiffSignal, resolving upgrade-first `targetAuditorId` via `gapLaneRouter.ts`.
 */
export function ruleGapProposalToResearchSignal(
  gap: RuleGapProposal,
  overrides?: { targetAuditorId?: string; targetProprietaryName?: string }
): ResearchDiffSignal {
  const lane = classifyGapLane(gap);
  const targetAuditorId = overrides?.targetAuditorId ?? lane.recommendedTargetAuditorId;
  const targetProprietaryName =
    overrides?.targetProprietaryName ??
    lane.recommendedTargetProprietaryName ??
    (targetAuditorId ? AUDITOR_PROPRIETARY_REGISTRY[targetAuditorId]?.name : undefined);

  const bugClass = lane.suggestedBugClass || toKebab(gap.suggestedRuleId || gap.ruleFamily);
  const ruleFamily = toKebab(gap.ruleFamily || bugClass);
  const framework = targetAuditorId ?? ruleFamily.split('-')[0] ?? 'web';

  // Strip unified-diff +/- prefixes if present so AST parsing inspects clean JS/TS hunks.
  const rawExample = gap.sanitizedExample.trim();
  const isUnifiedDiffLike = /(?:^|\n)[+-](?![+-]{2})/.test(rawExample);
  const diffHunks = isUnifiedDiffLike
    ? extractParseableCodeHunksFromUnifiedDiff(rawExample)
    : undefined;
  const example =
    diffHunks && diffHunks.hasCodeHunk
      ? diffHunks.vulnerableSnippet || diffHunks.fixedSnippet
      : rawExample;

  // Non-code GHSA / feed / KEV advisories with only CVE/GHSA/CWE IDs or prose are explicitly marked needs-human-spec.
  // Split on delimiter tokens and validate each token independently for O(n) evaluation without nested quantifiers.
  const isAdvisorySource = /\b(?:ghsa|feed|kev|advisory)\b/i.test(gap.sourceTool);
  const advisoryTokens = example.split(/[\s,;()]+/).filter(Boolean);
  const looksLikeAdvisoryIdOnly =
    advisoryTokens.length > 0 &&
    advisoryTokens.every((token) => /^(?:CVE-\d{4}-\d+|GHSA-[a-z0-9-]+|CWE-\d+)$/i.test(token));

  // Extract a real non-guard AST CallExpression sink from sanitizedExample; never silently promote a fake stub sink
  let detectedSink = '';
  let detectedSinkCallText = '';
  const exampleNoComments = stripCommentsPreservingStrings(example);
  const parsed = looksLikeAdvisoryIdOnly ? null : parseSourceFile('example.ts', example);
  const parseDiagnostics = (parsed?.sourceFile as { parseDiagnostics?: readonly unknown[] } | undefined)
    ?.parseDiagnostics;
  const hasSyntaxErrors = Array.isArray(parseDiagnostics) && parseDiagnostics.length > 0;
  if (parsed && !(isAdvisorySource && hasSyntaxErrors)) {
    const { ts, sourceFile } = parsed;
    const visit = (node: any): void => {
      if (detectedSink) return;
      if (ts.isCallExpression(node)) {
        const candidate = extractSinkCalleeName(ts, sourceFile, node);
        if (candidate) {
          detectedSink = candidate;
          detectedSinkCallText = node.getText(sourceFile).trim();
          return;
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sourceFile);
  }
  const hasConcreteAstSink = Boolean(detectedSink) && !(isAdvisorySource && (looksLikeAdvisoryIdOnly || hasSyntaxErrors));
  const synthesisStatus: 'synthesized' | 'needs-human-spec' = hasConcreteAstSink
    ? 'synthesized'
    : 'needs-human-spec';
  const sink = detectedSink || `${kebabToCamel(bugClass)}Sink`;
  const guardMatch = exampleNoComments.match(KNOWN_GUARD_RE);
  const guardToken = guardMatch?.[0] ?? 'validateInput';
  const usesAwait = /\bawait\b/.test(exampleNoComments);
  const asyncKw = usesAwait ? 'async ' : '';
  const exampleAlreadyFunction = /\b(?:export\s+)?(?:async\s+)?function\b/.test(exampleNoComments);

  let vulnerableCode: string;
  let fixedCode: string;
  if (diffHunks && diffHunks.hasCodeHunk && diffHunks.vulnerableSnippet && diffHunks.fixedSnippet && hasConcreteAstSink) {
    vulnerableCode = /\b(?:export\s+)?(?:async\s+)?function\b/.test(diffHunks.vulnerableSnippet)
      ? diffHunks.vulnerableSnippet
      : `export ${asyncKw}function handlePlantedDefect(res: any, input: any) {\n  ${diffHunks.vulnerableSnippet}\n}`;
    fixedCode = /\b(?:export\s+)?(?:async\s+)?function\b/.test(diffHunks.fixedSnippet)
      ? diffHunks.fixedSnippet
      : `export ${asyncKw}function handleCleanControl(res: any, input: any) {\n  ${diffHunks.fixedSnippet}\n}`;
  } else if (hasConcreteAstSink && example) {
    KNOWN_GUARD_RE.lastIndex = 0;
    const sinkCallContainsGuard =
      Boolean(detectedSinkCallText) && KNOWN_GUARD_RE.test(stripCommentsPreservingStrings(detectedSinkCallText));
    const rawSinkExpr =
      detectedSinkCallText && !sinkCallContainsGuard
        ? detectedSinkCallText
        : `${sink.includes('.') ? sink : sink}(input)`;
    if (guardMatch) {
      // sanitizedExample shows the guarded pattern: preserve it as fixedCode and strip guard for vulnerableCode
      fixedCode = exampleAlreadyFunction
        ? example
        : `export ${asyncKw}function handleCleanControl(res: any, input: any) {\n  ${example}\n}`;
      vulnerableCode = `export ${asyncKw}function handlePlantedDefect(res: any, input: any) {\n  const raw = ${usesAwait ? 'await ' : ''}${rawSinkExpr};\n  return raw;\n}`;
    } else {
      // sanitizedExample shows the defective pattern: preserve it as vulnerableCode and wrap with local guard in fixedCode
      vulnerableCode = exampleAlreadyFunction
        ? example
        : `export ${asyncKw}function handlePlantedDefect(res: any, input: any) {\n  ${example}\n}`;
      const fixedSinkCall = sink.includes('.') ? `${sink}(safe)` : `${sink}(safe)`;
      fixedCode = `export ${asyncKw}function handleCleanControl(res: any, input: any) {\n  const safe = ${guardToken}(input);\n  return ${fixedSinkCall};\n}`;
    }
  } else {
    vulnerableCode = `export function handlePlantedDefect(input: any) {\n  return ${sink}(input);\n}`;
    fixedCode = `export function handleCleanControl(input: any) {\n  const safe = ${guardToken}(input);\n  return ${sink}(safe);\n}`;
  }

  return {
    id: gap.gapId,
    title: gap.title,
    framework,
    sink,
    ruleFamily,
    bugClass,
    severity: gap.severity,
    tier: 'fast',
    vulnerableCode,
    fixedCode,
    hasConcreteAstSink,
    synthesisStatus,
    ...(targetAuditorId ? { targetAuditorId } : {}),
    ...(targetProprietaryName ? { targetProprietaryName } : {})
  };
}

/**
 * Stage 1: Cluster incoming signals by concrete (framework, sink) pair.
 */
export function clusterResearchSignals(
  signals: readonly ResearchDiffSignal[]
): ClusteredResearchTopic[] {
  const map = new Map<string, ClusteredResearchTopic>();
  for (const sig of signals) {
    const fw = toKebab(sig.framework);
    const sink = toKebab(sig.sink);
    const key = `${fw}::${sink}`;
    let cluster = map.get(key);
    if (!cluster) {
      cluster = {
        clusterKey: key,
        framework: fw,
        sink: sig.sink.trim(),
        ruleFamily: toKebab(sig.ruleFamily),
        bugClass: toKebab(sig.bugClass),
        severity: sig.severity,
        hasConcreteAstSink: sig.hasConcreteAstSink !== false,
        synthesisStatus:
          sig.synthesisStatus === 'needs-human-spec' || sig.hasConcreteAstSink === false
            ? 'needs-human-spec'
            : 'synthesized',
        ...(sig.targetAuditorId ? { targetAuditorId: sig.targetAuditorId } : {}),
        ...(sig.targetProprietaryName ? { targetProprietaryName: sig.targetProprietaryName } : {}),
        signals: []
      };
      map.set(key, cluster);
    }
    cluster.signals.push(sig);
    if (sig.hasConcreteAstSink === false || sig.synthesisStatus === 'needs-human-spec') {
      cluster.hasConcreteAstSink = false;
      cluster.synthesisStatus = 'needs-human-spec';
    }
    if (!cluster.targetAuditorId && sig.targetAuditorId) {
      cluster.targetAuditorId = sig.targetAuditorId;
    }
    if (!cluster.targetProprietaryName && sig.targetProprietaryName) {
      cluster.targetProprietaryName = sig.targetProprietaryName;
    }
    if (sig.severity === 'P0') cluster.severity = 'P0';
    else if (sig.severity === 'P1' && cluster.severity === 'P2') cluster.severity = 'P1';
  }
  return [...map.values()].sort((a, b) => b.signals.length - a.signals.length);
}

/**
 * Stage 2: Extract concrete AST sink callees and added guard/sanitizer tokens from vulnerable vs. fixed code.
 */
export function analyzeVulnFixDiff(
  topic: ClusteredResearchTopic
): DiffAnalysisResult {
  const rep = topic.signals[0]!;
  const vulnParsed = parseSourceFile('vuln.ts', rep.vulnerableCode);
  const sinkCallees = new Set<string>();

  if (topic.sink && /^[A-Za-z0-9_.$]+$/.test(topic.sink)) {
    sinkCallees.add(topic.sink);
  }

  if (vulnParsed) {
    const { ts, sourceFile } = vulnParsed;
    const visit = (node: any): void => {
      if (ts.isCallExpression(node)) {
        // Do not add intermediate fluent chain receivers (e.g. `res.status(200)` in `res.status(200).send(html)`)
        const isChainReceiver =
          node.parent &&
          ts.isPropertyAccessExpression(node.parent) &&
          node.parent.expression === node &&
          node.parent.parent &&
          ts.isCallExpression(node.parent.parent);
        if (!isChainReceiver) {
          const candidate = extractSinkCalleeName(ts, sourceFile, node);
          if (candidate) {
            sinkCallees.add(candidate);
          }
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sourceFile);
  }

  const vulnGuards = new Set(
    [...stripCommentsPreservingStrings(rep.vulnerableCode).matchAll(KNOWN_GUARD_RE)].map((m) =>
      m[0]!.toLowerCase()
    )
  );
  const fixedGuards = new Set<string>();
  for (const m of stripCommentsPreservingStrings(rep.fixedCode).matchAll(KNOWN_GUARD_RE)) {
    const tok = m[0]!;
    if (!vulnGuards.has(tok.toLowerCase())) {
      fixedGuards.add(tok);
    }
  }

  return {
    sinkCallees: [...sinkCallees].slice(0, 5),
    guardTokens: [...fixedGuards].slice(0, 6),
    vulnerableFixture: rep.vulnerableCode,
    cleanControlFixture: rep.fixedCode,
    synthesisMode: 'deterministic-ast'
  };
}

let cachedTsModule: any = null;
function getCachedTs(): any {
  if (!cachedTsModule) {
    cachedTsModule = parseSourceFile('_.ts', '')?.ts ?? null;
  }
  return cachedTsModule;
}

function isFunctionLikeNode(ts: any, node: any): boolean {
  return (
    ts.isFunctionDeclaration(node) ||
    ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) ||
    ts.isConstructorDeclaration(node) ||
    ts.isGetAccessorDeclaration(node) ||
    ts.isSetAccessorDeclaration(node)
  );
}

function containsEarlyExitStatement(ts: any, node: any): boolean {
  if (!node) return false;
  if (
    ts.isReturnStatement(node) ||
    ts.isThrowStatement(node) ||
    ts.isContinueStatement(node) ||
    ts.isBreakStatement(node)
  ) {
    return true;
  }
  if (ts.isBlock(node) && Array.isArray(node.statements)) {
    return node.statements.some((st: any) => containsEarlyExitStatement(ts, st));
  }
  return false;
}

/**
 * UD-01-safe local-scope guard check: evaluates whether a specific AST CallExpression
 * is protected by `guardRe` inside its own enclosing statement / block / function
 * neighborhood rather than file-wide, so a safe sibling function, prior safe call,
 * or unrelated non-exiting conditional branch never masks an unguarded sink in the same file.
 */
export function isCallGuardedInLocalScope(
  callNode: any,
  guardRe: RegExp | null,
  allSinkCallNodes: readonly any[] = []
): boolean {
  if (!guardRe || !callNode) return false;
  const sourceFile = typeof callNode.getSourceFile === 'function' ? callNode.getSourceFile() : undefined;
  if (!sourceFile) return false;
  const ts = getCachedTs();
  if (!ts) return false;

  const callText: string = callNode.getText(sourceFile);
  if (guardRe.test(callText)) return true;

  // Collect identifier names used inside this call's arguments
  const argIdentifiers = new Set<string>();
  const collectIdents = (n: any): void => {
    if (ts.isIdentifier(n)) {
      argIdentifiers.add(n.text);
    }
    ts.forEachChild(n, collectIdents);
  };
  if (Array.isArray(callNode.arguments)) {
    for (const arg of callNode.arguments) {
      collectIdents(arg);
    }
  }

  // Walk ancestors up to enclosing function boundary, collecting statement-block frames along the way
  const blockFrames: Array<{ statements: any[]; currentStmt: any }> = [];
  let leafStatement: any = null;
  let enclosingScope: any = null;
  let cursor = callNode.parent;
  let prevChild = callNode;

  while (cursor) {
    if (!leafStatement && ts.isStatement(cursor)) {
      leafStatement = cursor;
    }
    if (ts.isIfStatement(cursor) && cursor.expression) {
      if (guardRe.test(cursor.expression.getText(sourceFile))) {
        return true;
      }
    }
    if (
      (ts.isBlock(cursor) || ts.isCaseClause(cursor) || ts.isDefaultClause(cursor) || ts.isSourceFile(cursor)) &&
      Array.isArray(cursor.statements) &&
      ts.isStatement(prevChild)
    ) {
      blockFrames.push({ statements: cursor.statements, currentStmt: prevChild });
    }
    if (isFunctionLikeNode(ts, cursor)) {
      enclosingScope = cursor;
      break;
    }
    prevChild = cursor;
    cursor = cursor.parent;
  }

  // Check the immediate leaf statement (e.g. `return execSink(sanitize(x));` or `const r = guard() && execSink(x);`)
  if (leafStatement && !ts.isBlock(leafStatement) && !ts.isIfStatement(leafStatement) && !ts.isTryStatement(leafStatement)) {
    if (guardRe.test(leafStatement.getText(sourceFile))) {
      return true;
    }
  }

  const callStart = callNode.getStart(sourceFile);

  // Inspect preceding statements in each enclosing block frame (innermost -> enclosing function body)
  for (const frame of blockFrames) {
    const stmtIdx = frame.statements.indexOf(frame.currentStmt);
    if (stmtIdx <= 0) continue;

    // Nearest preceding statement containing another matched sink call in this same block
    let prevSinkStmtIdx = -1;
    for (let i = 0; i < stmtIdx; i++) {
      const st = frame.statements[i];
      const stStart = st.getStart(sourceFile);
      const stEnd = st.getEnd();
      const hasOtherSink = allSinkCallNodes.some((other) => {
        if (other === callNode) return false;
        const oStart = other.getStart(sourceFile);
        return oStart >= stStart && oStart <= stEnd && oStart < callStart;
      });
      if (hasOtherSink) {
        prevSinkStmtIdx = i;
      }
    }

    for (let i = 0; i < stmtIdx; i++) {
      const st = frame.statements[i];
      const stText: string = st.getText(sourceFile);
      if (!guardRe.test(stText)) continue;

      // 1. Variable declaration or direct assignment binding an identifier passed to THIS call
      if (ts.isVariableStatement(st) && st.declarationList?.declarations) {
        for (const decl of st.declarationList.declarations) {
          if (ts.isIdentifier(decl.name) && argIdentifiers.has(decl.name.text)) {
            return true;
          }
        }
      }
      if (
        ts.isExpressionStatement(st) &&
        ts.isBinaryExpression(st.expression) &&
        ts.isIdentifier(st.expression.left) &&
        argIdentifiers.has(st.expression.left.text)
      ) {
        return true;
      }

      // 2. Guard clause strictly between previous sink and this sink inside the same enclosing function
      if (enclosingScope && i > prevSinkStmtIdx) {
        // Early-exit guard: `if (!validate(x)) return/throw;`
        if (ts.isIfStatement(st)) {
          const condText = st.expression ? st.expression.getText(sourceFile) : '';
          const exits =
            containsEarlyExitStatement(ts, st.thenStatement) ||
            containsEarlyExitStatement(ts, st.elseStatement);
          if (exits && guardRe.test(condText)) {
            return true;
          }
          continue;
        }
        // Standalone guard call statement (e.g. `requireAuth(req);` or `await verifySession(ctx);`)
        if (ts.isExpressionStatement(st)) {
          return true;
        }
      }
    }
  }

  return false;
}

export function runCandidateDetectorInMemory(
  auditorId: string,
  bugClass: string,
  severity: FindingSeverity,
  title: string,
  analysis: DiffAnalysisResult,
  files: readonly RepoFileEntry[]
): AuditFinding[] {
  const findings: AuditFinding[] = [];
  const guardRe =
    analysis.guardTokens.length > 0
      ? new RegExp(
          analysis.guardTokens.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|'),
          'i'
        )
      : null;

  for (const file of files) {
    const code = file.readText();
    if (!code) continue;
    const calls = findCallExpressions(code, analysis.sinkCallees, file.relPath);
    if (calls.length === 0) continue;
    const allNodes = calls.map((c) => c.node).filter(Boolean);
    for (const hit of calls) {
      if (guardRe && isCallGuardedInLocalScope(hit.node, guardRe, allNodes)) {
        continue;
      }
      findings.push({
        id: `${auditorId}-${file.relPath}-${hit.line}`,
        auditorId,
        bugClass,
        severity,
        title,
        detail: `AST sink "${hit.callee}" invoked without required guard (${analysis.guardTokens.join(', ') || 'explicit validation'}).`,
        evidence: hit.text.slice(0, 140),
        filePath: file.relPath,
        line: hit.line,
        recommendation: `Guard "${hit.callee}" with ${analysis.guardTokens[0] ?? 'explicit validation'} before invoking it on untrusted input.`
      });
    }
  }
  return findings;
}

const BENCH_MESSY_SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  '.next',
  '.svelte-kit',
  '.astro',
  'dist',
  'out',
  'build'
]);

function collectBenchMessyCleanFiles(benchMessyDir?: string): RepoFileEntry[] {
  const rootDir = benchMessyDir
    ? path.resolve(benchMessyDir)
    : path.resolve(process.cwd(), 'fixtures', 'bench-messy');
  if (!fs.existsSync(rootDir)) return [];
  const entries: RepoFileEntry[] = [];
  const stack: string[] = [rootDir];
  while (stack.length > 0) {
    const cur = stack.pop()!;
    for (const dirent of fs.readdirSync(cur, { withFileTypes: true })) {
      const full = path.join(cur, dirent.name);
      if (dirent.isDirectory()) {
        if (!BENCH_MESSY_SKIP_DIRS.has(dirent.name)) {
          stack.push(full);
        }
        continue;
      }
      if (!dirent.isFile() || !/\.(?:ts|tsx|js|jsx|mjs|cjs)$/i.test(dirent.name)) continue;
      const content = fs.readFileSync(full, 'utf8');
      entries.push({
        relPath: path.relative(rootDir, full).replace(/\\/g, '/'),
        absPath: full,
        sizeBytes: Buffer.byteLength(content, 'utf8'),
        readText: () => content
      });
    }
  }
  return entries.sort((a, b) => a.relPath.localeCompare(b.relPath));
}

function buildUd01MixedScopeFixture(analysis: DiffAnalysisResult): string {
  const safeBody = analysis.cleanControlFixture
    .replace(/\bexport\s+(?:default\s+)?/g, '')
    .replace(/\bfunction\s+([A-Za-z0-9_$]+)/, 'function safeSiblingControl');
  const vulnBody = analysis.vulnerableFixture
    .replace(/\bexport\s+(?:default\s+)?/g, '')
    .replace(/\bfunction\s+([A-Za-z0-9_$]+)/, 'function unguardedSiblingTrap');
  return `// UD-01 call-scoped guard isolation fixture\n${safeBody}\n\n${vulnBody}\n`;
}

/**
 * Stages 3 & 4: Synthesize AST-first candidate auditor + paired trap/clean tests + registrations,
 * then gate via WeldBench (100% trap catch / 0% FP) + UD-01 call-scope check + bench:messy 0-FP + WeldArbiter.
 */
export async function runResearchSynthesisPipeline(
  opts: ResearchSynthesizeOptions
): Promise<SynthesizedAuditorBundle[]> {
  const clusters = clusterResearchSignals(opts.signals);
  const bundles: SynthesizedAuditorBundle[] = [];
  const shouldVerifyBenchMessy = opts.verifyBenchMessy !== false;
  const benchMessyFiles = shouldVerifyBenchMessy
    ? (opts.cleanControlCorpusFiles ?? collectBenchMessyCleanFiles(opts.benchMessyDir))
    : [];

  for (const cluster of clusters) {
    const analysis = analyzeVulnFixDiff(cluster);
    const hasConcreteAstSink = cluster.hasConcreteAstSink && analysis.sinkCallees.length > 0;
    const resolvedTargetId =
      opts.mode === 'standalone'
        ? undefined
        : (opts.targetAuditorId ?? cluster.targetAuditorId);
    const isUpgradeMode = Boolean(resolvedTargetId) || opts.mode === 'upgrade-first';
    const auditorId = resolvedTargetId ?? toKebab(`${cluster.framework}-${cluster.ruleFamily}`).slice(0, 48);
    const proprietaryBrandName =
      (resolvedTargetId ? AUDITOR_PROPRIETARY_REGISTRY[resolvedTargetId]?.name : undefined) ??
      opts.targetProprietaryName ??
      cluster.targetProprietaryName ??
      toCanonicalArcBrandName(auditorId);
    const baseName = kebabToCamel(auditorId);
    const title = cluster.signals[0]!.title;
    const tier: AuditTier = cluster.signals[0]!.tier ?? 'fast';

    const vulnFiles: RepoFileEntry[] = [
      {
        relPath: 'src/plantedTrap.ts',
        absPath: '/virtual/src/plantedTrap.ts',
        sizeBytes: analysis.vulnerableFixture.length,
        readText: () => analysis.vulnerableFixture
      }
    ];
    const cleanFiles: RepoFileEntry[] = [
      {
        relPath: 'src/cleanControl.ts',
        absPath: '/virtual/src/cleanControl.ts',
        sizeBytes: analysis.cleanControlFixture.length,
        readText: () => analysis.cleanControlFixture
      }
    ];

    const trapFindings = runCandidateDetectorInMemory(
      auditorId,
      cluster.bugClass,
      cluster.severity,
      title,
      analysis,
      vulnFiles
    );
    const cleanFindings = runCandidateDetectorInMemory(
      auditorId,
      cluster.bugClass,
      cluster.severity,
      title,
      analysis,
      cleanFiles
    );

    const mixedScopeCode = buildUd01MixedScopeFixture(analysis);
    const mixedScopeFindings = runCandidateDetectorInMemory(
      auditorId,
      cluster.bugClass,
      cluster.severity,
      title,
      analysis,
      [
        {
          relPath: 'src/ud01MixedScope.ts',
          absPath: '/virtual/src/ud01MixedScope.ts',
          sizeBytes: mixedScopeCode.length,
          readText: () => mixedScopeCode
        }
      ]
    );
    // In mixedScopeCode, safeSiblingControl must NOT be masked/flagged while unguardedSiblingTrap MUST be caught
    const ud01LocalScopePassed =
      trapFindings.length > 0 &&
      cleanFindings.length === 0 &&
      mixedScopeFindings.length === trapFindings.length;

    const benchMessyFindings =
      shouldVerifyBenchMessy && benchMessyFiles.length > 0
        ? runCandidateDetectorInMemory(
            auditorId,
            cluster.bugClass,
            cluster.severity,
            title,
            analysis,
            benchMessyFiles
          )
        : [];
    const benchMessyFpCount = benchMessyFindings.length;
    const benchMessyZeroFp = benchMessyFpCount === 0;

    const arbiterRes = adjudicateReportFindings({
      findings: trapFindings,
      results: [
        {
          auditorId,
          displayName: title,
          scope: 'repo',
          tier,
          status: trapFindings.length > 0 ? 'FAIL' : 'PASS',
          checksEvaluated: 1,
          bugClassesDeclared: [cluster.bugClass],
          findings: trapFindings,
          durationMs: 1
        }
      ],
      files: vulnFiles
    });

    const trapCaught = trapFindings.length > 0;
    const cleanControlZeroFp = cleanFindings.length === 0;
    const arbiterConfirmed = arbiterRes.confirmedFindings.length > 0 && arbiterRes.overturnedFindings.length === 0;
    const reasons: string[] = [];
    if (!hasConcreteAstSink) {
      reasons.push('No concrete AST sink extracted from signal; synthetic toy-stub promotion blocked.');
    }
    if (!trapCaught) reasons.push('Planted-defect trap was not detected by synthesized AST rule.');
    if (!cleanControlZeroFp) reasons.push(`Clean FP control triggered ${cleanFindings.length} false positive(s).`);
    if (trapCaught && cleanControlZeroFp && !ud01LocalScopePassed) {
      reasons.push('UD-01 call-scoped guard isolation check failed on mixed guarded/unguarded sibling fixture.');
    }
    if (!benchMessyZeroFp) {
      reasons.push(`bench:messy clean-control verification triggered ${benchMessyFpCount} false positive(s).`);
    }
    if (trapCaught && !arbiterConfirmed) reasons.push('WeldArbiter overturned synthesized trap finding.');

    const promotionReady =
      hasConcreteAstSink &&
      trapCaught &&
      cleanControlZeroFp &&
      ud01LocalScopePassed &&
      benchMessyZeroFp &&
      arbiterConfirmed;

    const guardRegexLiteral =
      analysis.guardTokens.length > 0
        ? `/${analysis.guardTokens.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')}/i`
        : 'null';
    const escapedTitle = title.replaceAll("'", "\\'");

    const ruleSnippet = `// Targeted upgrade snippet for ${proprietaryBrandName} (${auditorId}) — bugClass: '${cluster.bugClass}'
// Add '${cluster.bugClass}' to bugClasses[] and invoke check${kebabToCamel(`-${cluster.bugClass}`)}(file, code, findings) in run(ctx).
import { findCallExpressions } from '../../analysis/astHelper.js';
import { isCallGuardedInLocalScope } from '../../loops/researchSynthesizer.js';
import type { AuditFinding, RepoFileEntry } from '../../types.js';

const SINK_CALLEES_${cluster.bugClass.replace(/[^a-z0-9]/gi, '_').toUpperCase()} = ${JSON.stringify(analysis.sinkCallees)} as const;
const GUARD_RE_${cluster.bugClass.replace(/[^a-z0-9]/gi, '_').toUpperCase()}: RegExp | null = ${guardRegexLiteral};

export function check${kebabToCamel(`-${cluster.bugClass}`)}(
  file: RepoFileEntry,
  code: string,
  findings: AuditFinding[]
): void {
  const calls = findCallExpressions(code, SINK_CALLEES_${cluster.bugClass.replace(/[^a-z0-9]/gi, '_').toUpperCase()}, file.relPath);
  const allNodes = calls.map((c) => c.node).filter(Boolean);
  for (const hit of calls) {
    if (GUARD_RE_${cluster.bugClass.replace(/[^a-z0-9]/gi, '_').toUpperCase()} && isCallGuardedInLocalScope(hit.node, GUARD_RE_${cluster.bugClass.replace(/[^a-z0-9]/gi, '_').toUpperCase()}, allNodes)) {
      continue;
    }
    findings.push({
      id: \`${auditorId}-${cluster.bugClass}-\${file.relPath}-\${hit.line}\`,
      auditorId: '${auditorId}',
      bugClass: '${cluster.bugClass}',
      severity: '${cluster.severity}',
      title: '${escapedTitle}',
      detail: \`AST sink "\${hit.callee}" invoked without local-scope guard.\`,
      evidence: hit.text.slice(0, 140),
      filePath: file.relPath,
      line: hit.line,
      recommendation: 'Apply the verified sanitizer/guard inside the enclosing function scope before invoking this sink.'
    });
  }
}
`;

    const pairedTestStub = `// Paired ArcMirror negative-mutation (FAIL) + clean-control (PASS) test stub for ${proprietaryBrandName} (${auditorId})
import { describe, it, expect } from 'vitest';
import { auditor } from './${baseName}.auditor.js';

describe('${auditorId} — ${cluster.bugClass}', () => {
  it('catches planted ${cluster.bugClass} defect (FAIL)', async () => {
    const out = await auditor.run({
      scope: 'repo',
      repoRoot: '.',
      files: [{ relPath: 'src/plantedTrap.ts', absPath: '/src/plantedTrap.ts', sizeBytes: 120, readText: () => ${JSON.stringify(analysis.vulnerableFixture)} }],
      ignoreDirs: [],
      ignoreFiles: []
    });
    expect(out.status).toBe('FAIL');
    expect(out.findings.some((f) => f.bugClass === '${cluster.bugClass}')).toBe(true);
  });

  it('passes clean ${cluster.bugClass} control with zero findings (PASS)', async () => {
    const out = await auditor.run({
      scope: 'repo',
      repoRoot: '.',
      files: [{ relPath: 'src/cleanControl.ts', absPath: '/src/cleanControl.ts', sizeBytes: 120, readText: () => ${JSON.stringify(analysis.cleanControlFixture)} }],
      ignoreDirs: [],
      ignoreFiles: []
    });
    expect(out.findings.filter((f) => f.bugClass === '${cluster.bugClass}')).toEqual([]);
  });
});
`;

    const auditorSource = `import { findCallExpressions } from '../../analysis/astHelper.js';
import { isCallGuardedInLocalScope } from '../../loops/researchSynthesizer.js';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';

const SINK_CALLEES = ${JSON.stringify(analysis.sinkCallees)} as const;
const GUARD_RE: RegExp | null = ${guardRegexLiteral};

export const auditor: ProdWeldRepoAuditor = {
  id: '${auditorId}',
  scope: 'repo',
  tier: '${tier}',
  displayName: '${proprietaryBrandName} — ${escapedTitle}',
  description: 'Synthesized AST-first auditor for ${cluster.framework} (${cluster.bugClass}) via WeldRatchet.',
  bugClasses: ['${cluster.bugClass}'],
  run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;
    for (const file of ctx.files) {
      if (!/\\.(?:ts|tsx|js|jsx|mjs|cjs)$/i.test(file.relPath)) continue;
      const code = file.readText();
      if (!code) continue;
      checksEvaluated++;
      const calls = findCallExpressions(code, SINK_CALLEES, file.relPath);
      if (calls.length === 0) continue;
      const allNodes = calls.map((c) => c.node).filter(Boolean);
      for (const hit of calls) {
        if (GUARD_RE && isCallGuardedInLocalScope(hit.node, GUARD_RE, allNodes)) continue;
        findings.push({
          id: \`${auditorId}-\${file.relPath}-\${hit.line}\`,
          auditorId: '${auditorId}',
          bugClass: '${cluster.bugClass}',
          severity: '${cluster.severity}',
          title: '${escapedTitle}',
          detail: \`AST sink "\${hit.callee}" invoked without required local-scope guard.\`,
          evidence: hit.text.slice(0, 140),
          filePath: file.relPath,
          line: hit.line,
          recommendation: 'Apply the verified sanitizer/guard pattern before calling this sink.'
        });
      }
    }
    return {
      status: findings.some((f) => f.severity === 'P0' || f.severity === 'P1') ? 'FAIL' : 'PASS',
      checksEvaluated: Math.max(checksEvaluated, 1),
      findings
    };
  }
};
`;

    const testSource = `import { describe, it, expect } from 'vitest';
import { auditor } from './${baseName}.auditor.js';

describe('${baseName}.auditor (synthesized)', () => {
  it('catches planted ${cluster.bugClass} trap', async () => {
    const out = await auditor.run({
      scope: 'repo',
      repoRoot: '.',
      files: [{ relPath: 'src/trap.ts', absPath: '/src/trap.ts', sizeBytes: 100, readText: () => ${JSON.stringify(analysis.vulnerableFixture)} }],
      ignoreDirs: [],
      ignoreFiles: []
    });
    expect(out.status).toBe('FAIL');
    expect(out.findings.some((f) => f.bugClass === '${cluster.bugClass}')).toBe(true);
  });

  it('passes clean FP control with zero findings', async () => {
    const out = await auditor.run({
      scope: 'repo',
      repoRoot: '.',
      files: [{ relPath: 'src/clean.ts', absPath: '/src/clean.ts', sizeBytes: 100, readText: () => ${JSON.stringify(analysis.cleanControlFixture)} }],
      ignoreDirs: [],
      ignoreFiles: []
    });
    expect(out.status).toBe('PASS');
    expect(out.findings).toEqual([]);
  });
});
`;

    // Opt-in Stage 3b: deterministic candidate codemod synthesis verified in an isolated sandbox
    let codemodCandidate: SynthesizedCodemodCandidate | undefined;
    if (opts.synthesizeCodemod && promotionReady) {
      const beforeSnippet = analysis.vulnerableFixture.trim();
      const afterSnippet = analysis.cleanControlFixture.trim();
      const codemodId = `${cluster.bugClass}-autofix`;
      if (beforeSnippet && afterSnippet && beforeSnippet !== afterSnippet) {
        const tmpSandbox = fs.mkdtempSync(path.join(os.tmpdir(), 'pw-synth-codemod-'));
        try {
          const relTarget = 'src/target.ts';
          const absTarget = path.join(tmpSandbox, relTarget);
          fs.mkdirSync(path.dirname(absTarget), { recursive: true });
          fs.writeFileSync(absTarget, `${beforeSnippet}\n`, 'utf8');

          const loopRes = await runReproPatchLoop({
            workspaceDir: tmpSandbox,
            edits: [{ relPath: relTarget, content: `${afterSnippet}\n` }],
            maxChangedFiles: 1,
            maxChangedLines: 40,
            runRepro: async () => {
              const current = fs.readFileSync(absTarget, 'utf8');
              const hits = runCandidateDetectorInMemory(
                auditorId,
                cluster.bugClass,
                cluster.severity,
                title,
                analysis,
                [{ relPath: relTarget, absPath: absTarget, sizeBytes: current.length, readText: () => current }]
              );
              return {
                passed: hits.length === 0,
                output: hits.length === 0 ? '0 findings' : `${hits.length} finding(s) remaining`
              };
            },
            runRegressionSuite: async () => {
              const cleanCheck = runCandidateDetectorInMemory(
                auditorId,
                cluster.bugClass,
                cluster.severity,
                title,
                analysis,
                cleanFiles
              );
              return {
                passed: cleanCheck.length === 0,
                output: cleanCheck.length === 0 ? 'Clean control 0 FP' : `${cleanCheck.length} FP(s)`
              };
            }
          });
          // Idempotency check on clean fixture
          const cleanAgain = afterSnippet.replace(beforeSnippet, afterSnippet);
          const idempotent = cleanAgain === afterSnippet;
          codemodCandidate = {
            codemodId,
            bugClass: cluster.bugClass,
            beforeSnippet,
            afterSnippet,
            verifiedByPatchLoop: loopRes.accepted,
            idempotent,
            reason: loopRes.accepted
              ? 'Verified FAIL -> PASS transition & idempotency in isolated sandbox.'
              : loopRes.reason
          };
        } finally {
          fs.rmSync(tmpSandbox, { recursive: true, force: true });
        }
      }
    }

    const bundle: SynthesizedAuditorBundle = {
      auditorId,
      proprietaryBrandName,
      bugClass: cluster.bugClass,
      ruleFamily: cluster.ruleFamily,
      severity: cluster.severity,
      synthesisStatus:
        hasConcreteAstSink && cluster.synthesisStatus !== 'needs-human-spec'
          ? 'synthesized'
          : 'needs-human-spec',
      synthesisTargetMode: isUpgradeMode ? 'upgrade-existing' : 'new-auditor',
      ...(resolvedTargetId ? { targetAuditorId: resolvedTargetId } : {}),
      ...(isUpgradeMode ? { ruleSnippet, pairedTestStub } : {}),
      auditorSource,
      testSource,
      familyRegistrationLine: `  '${cluster.bugClass}': '${cluster.ruleFamily}',`,
      complianceRegistrationLine: `  '${cluster.bugClass}': { owasp: 'A03:2021 Injection', soc2: 'CC6.1' },`,
      ...(codemodCandidate ? { codemodCandidate } : {}),
      gateResult: {
        hasConcreteAstSink,
        trapCaught,
        cleanControlZeroFp,
        ud01LocalScopePassed,
        benchMessyZeroFp,
        benchMessyFpCount,
        benchMessyFilesChecked: benchMessyFiles.length,
        arbiterConfirmed,
        promotionReady,
        reasons
      }
    };

    if (opts.writeFiles && opts.outDir && promotionReady) {
      fs.mkdirSync(opts.outDir, { recursive: true });
      if (isUpgradeMode) {
        const snippetBase = `${baseName}--${kebabToCamel(cluster.bugClass)}`;
        fs.writeFileSync(path.join(opts.outDir, `${snippetBase}.rule-snippet.ts`), ruleSnippet, 'utf8');
        fs.writeFileSync(path.join(opts.outDir, `${snippetBase}.test-stub.ts`), pairedTestStub, 'utf8');
        fs.writeFileSync(
          path.join(opts.outDir, `${snippetBase}.registration.json`),
          `${JSON.stringify(
            {
              synthesisTargetMode: 'upgrade-existing',
              targetAuditorId: resolvedTargetId ?? auditorId,
              proprietaryBrandName,
              bugClass: cluster.bugClass,
              familyRegistrationLine: bundle.familyRegistrationLine,
              complianceRegistrationLine: bundle.complianceRegistrationLine,
              gateResult: bundle.gateResult
            },
            null,
            2
          )}\n`,
          'utf8'
        );
      } else {
        fs.writeFileSync(path.join(opts.outDir, `${baseName}.auditor.ts`), auditorSource, 'utf8');
        fs.writeFileSync(path.join(opts.outDir, `${baseName}.auditor.test.ts`), testSource, 'utf8');
        fs.writeFileSync(
          path.join(opts.outDir, `${baseName}.registration.json`),
          `${JSON.stringify(
            {
              synthesisTargetMode: 'new-auditor',
              auditorId,
              bugClass: cluster.bugClass,
              familyRegistrationLine: bundle.familyRegistrationLine,
              complianceRegistrationLine: bundle.complianceRegistrationLine,
              gateResult: bundle.gateResult
            },
            null,
            2
          )}\n`,
          'utf8'
        );
      }
    }

    bundles.push(bundle);
  }

  return bundles;
}
