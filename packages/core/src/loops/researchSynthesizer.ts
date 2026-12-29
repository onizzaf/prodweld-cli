import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { findCallExpressions, parseSourceFile } from '../analysis/astHelper.js';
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
}

export interface ClusteredResearchTopic {
  clusterKey: string;
  framework: string;
  sink: string;
  ruleFamily: string;
  bugClass: string;
  severity: FindingSeverity;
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
  auditorSource: string;
  testSource: string;
  familyRegistrationLine: string;
  complianceRegistrationLine: string;
  codemodCandidate?: SynthesizedCodemodCandidate;
  gateResult: {
    trapCaught: boolean;
    cleanControlZeroFp: boolean;
    arbiterConfirmed: boolean;
    promotionReady: boolean;
    reasons: string[];
  };
}

export interface ResearchSynthesizeOptions {
  signals: readonly ResearchDiffSignal[];
  outDir?: string;
  writeFiles?: boolean;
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
        signals: []
      };
      map.set(key, cluster);
    }
    cluster.signals.push(sig);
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
        const text = node.expression.getText(sourceFile).replace(/\s+/g, '');
        if (text && !['String', 'Number', 'Boolean', 'Array', 'console.log'].includes(text)) {
          sinkCallees.add(text);
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sourceFile);
  }

  const vulnGuards = new Set(
    [...rep.vulnerableCode.matchAll(KNOWN_GUARD_RE)].map((m) => m[0]!.toLowerCase())
  );
  const fixedGuards = new Set<string>();
  for (const m of rep.fixedCode.matchAll(KNOWN_GUARD_RE)) {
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

function runCandidateDetectorInMemory(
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
    if (guardRe && guardRe.test(code)) continue;
    const hit = calls[0]!;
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
  return findings;
}

/**
 * Stages 3 & 4: Synthesize AST-first candidate auditor + paired trap/clean tests + registrations,
 * then gate via WeldBench (100% trap catch / 0% FP) + WeldArbiter adjudication.
 */
export async function runResearchSynthesisPipeline(
  opts: ResearchSynthesizeOptions
): Promise<SynthesizedAuditorBundle[]> {
  const clusters = clusterResearchSignals(opts.signals);
  const bundles: SynthesizedAuditorBundle[] = [];

  for (const cluster of clusters) {
    const analysis = analyzeVulnFixDiff(cluster);
    const auditorId = toKebab(`${cluster.framework}-${cluster.ruleFamily}`).slice(0, 48);
    const proprietaryBrandName = toCanonicalArcBrandName(auditorId);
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
    if (!trapCaught) reasons.push('Planted-defect trap was not detected by synthesized AST rule.');
    if (!cleanControlZeroFp) reasons.push(`Clean FP control triggered ${cleanFindings.length} false positive(s).`);
    if (trapCaught && !arbiterConfirmed) reasons.push('WeldArbiter overturned synthesized trap finding.');

    const promotionReady = trapCaught && cleanControlZeroFp && arbiterConfirmed;

    const guardRegexLiteral =
      analysis.guardTokens.length > 0
        ? `/${analysis.guardTokens.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')}/i`
        : 'null';

    const auditorSource = `import { findCallExpressions } from '../../analysis/astHelper.js';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';

const SINK_CALLEES = ${JSON.stringify(analysis.sinkCallees)} as const;
const GUARD_RE: RegExp | null = ${guardRegexLiteral};

export const auditor: ProdWeldRepoAuditor = {
  id: '${auditorId}',
  scope: 'repo',
  tier: '${tier}',
  displayName: '${proprietaryBrandName} — ${title.replaceAll("'", "\\'")}',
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
      if (GUARD_RE && GUARD_RE.test(code)) continue;
      const hit = calls[0]!;
      findings.push({
        id: \`${auditorId}-\${file.relPath}-\${hit.line}\`,
        auditorId: '${auditorId}',
        bugClass: '${cluster.bugClass}',
        severity: '${cluster.severity}',
        title: '${title.replaceAll("'", "\\'")}',
        detail: \`AST sink "\${hit.callee}" invoked without required guard.\`,
        evidence: hit.text.slice(0, 140),
        filePath: file.relPath,
        line: hit.line,
        recommendation: 'Apply the verified sanitizer/guard pattern before calling this sink.'
      });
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
      auditorSource,
      testSource,
      familyRegistrationLine: `  '${cluster.bugClass}': '${cluster.ruleFamily}',`,
      complianceRegistrationLine: `  '${cluster.bugClass}': { owasp: 'A03:2021 Injection', soc2: 'CC6.1' },`,
      ...(codemodCandidate ? { codemodCandidate } : {}),
      gateResult: {
        trapCaught,
        cleanControlZeroFp,
        arbiterConfirmed,
        promotionReady,
        reasons
      }
    };

    if (opts.writeFiles && opts.outDir && promotionReady) {
      fs.mkdirSync(opts.outDir, { recursive: true });
      fs.writeFileSync(path.join(opts.outDir, `${baseName}.auditor.ts`), auditorSource, 'utf8');
      fs.writeFileSync(path.join(opts.outDir, `${baseName}.auditor.test.ts`), testSource, 'utf8');
      fs.writeFileSync(
        path.join(opts.outDir, `${baseName}.registration.json`),
        `${JSON.stringify(
          {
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

    bundles.push(bundle);
  }

  return bundles;
}
