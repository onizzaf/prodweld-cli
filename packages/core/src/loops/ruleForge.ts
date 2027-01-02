import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import * as typescriptNamespace from 'typescript';
import { resolveExchangeDir } from '../exchange/gapQueue.js';
import { inferGapProvenanceTier, type ExchangeProvenanceTier } from '../exchange/schema.js';
import {
  isPromotionReadyWeldBenchCandidate,
  loadWeldBenchCandidatesInbox,
  sortWeldBenchCandidates,
  type WeldBenchCandidateRecord
} from '../exchange/weldBenchCandidatesQueue.js';
import {
  buildGapPromotionBatchPlan,
  type GapPromotionBatchPlan,
  type GapPromotionItemPlan
} from './promoteBatch.js';
import {
  ruleGapProposalToResearchSignal,
  runResearchSynthesisPipeline
} from './researchSynthesizer.js';

export const RULE_FORGE_SCHEMA_VERSION = 'prodweld-rule-forge/v1' as const;

export interface RuleForgeCandidateSelection {
  rank: number;
  score: number;
  targetAuditorId: string;
  targetProprietaryName: string;
  fileTouchList: string[];
  item: GapPromotionItemPlan;
}

export interface RuleForgeStagedItem {
  rank: number;
  score: number;
  gapId: string;
  severity: string;
  seenCount: number;
  sourceTool: string;
  title: string;
  targetAuditorId: string;
  targetProprietaryName: string;
  bugClass: string;
  promotionReady: boolean;
  arcMirrorChecklist: string[];
  fileTouchList: string[];
  ruleSnippetRelPath?: string;
  testStubRelPath?: string;
  registrationRelPath?: string;
  matchedWeldBenchCandidateIds?: string[];
}

export interface RuleForgeProofGateReport {
  skipped: boolean;
  messyCorpusPassed: boolean;
  messyCorpusDetail: string;
  benchRatchetPassed: boolean;
  benchRatchetDetail: string;
  snippetCompiled?: boolean;
  snippetSyntaxDetail?: string;
  allPassed: boolean;
}

export interface RuleForgeResult {
  schemaVersion: typeof RULE_FORGE_SCHEMA_VERSION;
  ok: boolean;
  exitCode: 0 | 1;
  generatedAt: string;
  dateSlug: string;
  recommendedBranch: string;
  draftPrEligible: boolean;
  selectedCount: number;
  openWeldBenchCandidatesCount?: number;
  stagedItems: RuleForgeStagedItem[];
  proofGates: RuleForgeProofGateReport;
  bundleRelPath?: string;
  prBodyRelPath?: string;
  summary: string;
}

export interface RunRuleForgeOptions {
  rootDir?: string;
  exchangeDir?: string;
  outDir?: string;
  maxItems?: number;
  skipGates?: boolean;
  dryRun?: boolean;
  now?: () => string;
  runProofGatesFn?: (rootDir: string) => RuleForgeProofGateReport;
}

const SEVERITY_WEIGHT: Record<string, number> = {
  P0: 300,
  P1: 200,
  P2: 100
};

const PROVENANCE_WEIGHT: Record<ExchangeProvenanceTier, number> = {
  'executable-repro': 120,
  'deterministic-advisory': 100,
  'frontier-verified': 80,
  'local-llm-patch-verified': 40,
  'local-llm-unverified': 0
};

export interface RuleForgeSnippetSyntaxCheck {
  passed: boolean;
  checkedCount: number;
  detail: string;
  errors: string[];
}

export function verifyRuleForgeSnippetSyntax(
  snippetPaths: readonly string[]
): RuleForgeSnippetSyntaxCheck {
  const existing = snippetPaths.filter((p) => typeof p === 'string' && fs.existsSync(p));
  if (existing.length === 0) {
    return {
      passed: false,
      checkedCount: 0,
      detail: 'No generated TypeScript snippet files to compile/verify (snippetCompiled=false).',
      errors: []
    };
  }
  const ts: typeof typescriptNamespace =
    ((typescriptNamespace as unknown as { default?: typeof typescriptNamespace }).default ??
      typescriptNamespace);
  const errors: string[] = [];
  for (const filePath of existing) {
    try {
      const code = fs.readFileSync(filePath, 'utf8');
      const transpiled = ts.transpileModule(code, {
        fileName: path.basename(filePath),
        reportDiagnostics: true,
        compilerOptions: {
          target: ts.ScriptTarget.ES2022,
          module: ts.ModuleKind.ESNext
        }
      });
      const diags = (transpiled.diagnostics ?? []).filter(
        (d) => d.category === ts.DiagnosticCategory.Error
      );
      for (const d of diags) {
        const msg = ts.flattenDiagnosticMessageText(d.messageText, ' ');
        errors.push(`${path.basename(filePath)}: ${msg}`);
      }
    } catch (err) {
      errors.push(
        `${path.basename(filePath)}: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }
  const passed = errors.length === 0;
  return {
    passed,
    checkedCount: existing.length,
    detail: passed
      ? `Verified TypeScript syntax for ${existing.length} generated snippet file(s).`
      : `TypeScript syntax check failed (${errors.length} error(s) across ${existing.length} file(s)): ${errors[0]}`,
    errors
  };
}

function writeUtf8Atomic(filePath: string, content: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2)}.tmp`;
  try {
    fs.writeFileSync(tmpPath, content, 'utf8');
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup error
    }
    throw err;
  }
}

function toPosixRelative(rootDir: string, targetPath: string): string {
  const rel = path.relative(path.resolve(rootDir), path.resolve(targetPath)).replace(/\\/g, '/');
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) {
    return path.basename(targetPath);
  }
  return rel;
}

function formatDateSlug(iso: string): string {
  const d = new Date(iso);
  const eff = Number.isNaN(d.getTime()) ? new Date() : d;
  const yyyy = eff.getUTCFullYear();
  const mm = String(eff.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(eff.getUTCDate()).padStart(2, '0');
  return `${yyyy}-${mm}-${dd}`;
}

export function scoreRuleForgeCandidate(item: GapPromotionItemPlan): number {
  const statusScore = item.gap.status === 'accepted' ? 1000 : 0;
  const sevScore = SEVERITY_WEIGHT[String(item.gap.severity || 'P2').toUpperCase()] ?? 100;
  const provenanceTier = inferGapProvenanceTier(item.gap);
  const provenanceScore = PROVENANCE_WEIGHT[provenanceTier] ?? 0;
  const distinctRepos =
    typeof item.gap.distinctRepos === 'number' && Number.isFinite(item.gap.distinctRepos)
      ? Math.max(1, Math.floor(item.gap.distinctRepos))
      : 1;
  const distinctRepoBonus = Math.min(50, (distinctRepos - 1) * 15);
  const seenScore = Math.min(100, Math.max(0, Number(item.gap.seenCount || 1)));
  return statusScore + sevScore + provenanceScore + distinctRepoBonus + seenScore;
}

export function selectTopBlindSpotsForRuleForge(
  plan: GapPromotionBatchPlan,
  maxItems = 2
): RuleForgeCandidateSelection[] {
  const boundedMax = Math.max(1, Math.min(2, Math.floor(Number(maxItems) || 2)));
  const pool: Array<Omit<RuleForgeCandidateSelection, 'rank'>> = [];

  for (const group of plan.groups) {
    if (group.mode !== 'upgrade' || !group.targetAuditorId) continue;
    const proprietaryName = group.targetProprietaryName ?? group.targetAuditorId;
    for (const item of group.gaps) {
      if (item.gap.status !== 'accepted') continue;
      pool.push({
        score: scoreRuleForgeCandidate(item),
        targetAuditorId: group.targetAuditorId,
        targetProprietaryName: proprietaryName,
        fileTouchList: group.fileTouchList.map((p) => p.replace(/\\/g, '/').replace(/^\.\.\//, '')),
        item
      });
    }
  }

  pool.sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    return a.item.gap.gapId.localeCompare(b.item.gap.gapId);
  });

  return pool.slice(0, boundedMax).map((entry, idx) => ({
    ...entry,
    rank: idx + 1
  }));
}

export function runDefaultRuleForgeProofGates(
  rootDir: string,
  snippetPaths: readonly string[] = []
): RuleForgeProofGateReport {
  const tsxCliPath = path.join(rootDir, 'node_modules', 'tsx', 'dist', 'cli.mjs');
  const runTsx = (scriptArgs: string[], timeoutMs: number): string => {
    if (fs.existsSync(tsxCliPath)) {
      return execFileSync(process.execPath, [tsxCliPath, ...scriptArgs], {
        cwd: rootDir,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
        timeout: timeoutMs
      });
    }
    return execFileSync('npx', ['tsx', ...scriptArgs], {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: timeoutMs
    });
  };
  let messyCorpusPassed = false;
  let messyCorpusDetail = 'Not run';
  try {
    const out = runTsx(['scripts/benchMessyCorpus.ts'], 120_000);
    const benchmarkPath = path.join(rootDir, 'calibration', 'messyCorpusBenchmark.json');
    if (fs.existsSync(benchmarkPath)) {
      const bench = JSON.parse(fs.readFileSync(benchmarkPath, 'utf8')) as {
        offlineControlsCount?: number;
        offlineFalsePositives?: number;
      };
      const fp = Number(bench.offlineFalsePositives ?? -1);
      const controls = Number(bench.offlineControlsCount ?? 0);
      messyCorpusPassed = fp === 0 && controls > 0;
      messyCorpusDetail = `controls=${controls}, offlineFP=${fp}`;
    } else {
      messyCorpusPassed = /FP=0\b/.test(out);
      messyCorpusDetail = out.trim().split(/\r?\n/).pop() || 'Completed';
    }
  } catch (err) {
    messyCorpusPassed = false;
    messyCorpusDetail = `FAILED: ${err instanceof Error ? err.message.slice(0, 140) : String(err).slice(0, 140)}`;
  }

  let benchRatchetPassed = false;
  let benchRatchetDetail = 'Not run';
  try {
    const out = runTsx(['scripts/benchRatchet.ts', '--weld-sentinel'], 180_000);
    benchRatchetPassed = /\[WeldRatchet PASS\]/.test(out);
    benchRatchetDetail = out.trim().split(/\r?\n/).pop() || 'PASS';
  } catch (err) {
    benchRatchetPassed = false;
    benchRatchetDetail = `BLOCKED: ${err instanceof Error ? err.message.slice(0, 140) : String(err).slice(0, 140)}`;
  }

  const syntaxCheck = verifyRuleForgeSnippetSyntax(snippetPaths);
  const snippetCompiled = syntaxCheck.passed && syntaxCheck.checkedCount > 0;

  return {
    skipped: false,
    messyCorpusPassed,
    messyCorpusDetail,
    benchRatchetPassed,
    benchRatchetDetail,
    snippetCompiled,
    snippetSyntaxDetail: syntaxCheck.detail,
    allPassed: messyCorpusPassed && benchRatchetPassed && snippetCompiled
  };
}

export function renderRuleForgePrBodyMarkdown(result: Omit<RuleForgeResult, 'prBodyRelPath'>): string {
  const lines: string[] = [
    '# Weekly Rule Forge Promotion Bundle (Human-Gated Draft PR)',
    '',
    `- **Generated:** ${result.generatedAt}`,
    `- **Recommended Branch:** \`${result.recommendedBranch}\``,
    `- **Selected Blind Spots:** ${result.selectedCount} (bounded top 1–2 in-lane upgrades)`,
    `- **Draft PR Proof Gates:** ${result.proofGates.skipped ? 'SKIPPED (dry-run)' : result.proofGates.allPassed ? 'PASS' : 'BLOCKED'}`,
    `  - Messy-Corpus 0-FP Gate: \`${result.proofGates.messyCorpusPassed ? 'PASS' : 'FAIL'}\` (${result.proofGates.messyCorpusDetail})`,
    `  - WeldSentinel Ratchet Gate: \`${result.proofGates.benchRatchetPassed ? 'PASS' : 'FAIL'}\` (${result.proofGates.benchRatchetDetail})`,
    `  - Generated Snippet Syntax Check: \`${result.proofGates.snippetCompiled ? 'PASS' : 'UNCOMPILED / FAIL'}\`${result.proofGates.snippetSyntaxDetail ? ` (${result.proofGates.snippetSyntaxDetail})` : ''}`,
    '',
    '> This Draft PR is strictly human-gated. Review the staged rule snippets and paired TP/TN test stubs below, wire them into the target auditor files, run `npm test`, and run `promote:batch --verify-close --precision-gate` before merging.',
    ''
  ];

  if (result.stagedItems.length === 0) {
    lines.push('_No eligible in-lane blind spots were available to stage this week._', '');
  } else {
    lines.push('## Selected Top Blind Spots', '');
    for (const item of result.stagedItems) {
      lines.push(
        `### #${item.rank} [${item.severity}] \`${item.gapId}\` → \`${item.targetProprietaryName}\` (\`${item.targetAuditorId}\`)`
      );
      lines.push('');
      lines.push(`- **Title:** ${item.title}`);
      lines.push(`- **Bug Class:** \`${item.bugClass}\``);
      lines.push(`- **Evidence:** seenCount=${item.seenCount}, source=\`${item.sourceTool}\`, score=${item.score}`);
      lines.push(`- **Synthesis Ready:** ${item.promotionReady ? 'yes' : 'manual-review'}`);
      if (item.ruleSnippetRelPath) {
        lines.push(`- **Rule Snippet:** \`${item.ruleSnippetRelPath}\``);
      }
      if (item.testStubRelPath) {
        lines.push(`- **Paired Test Stub:** \`${item.testStubRelPath}\``);
      }
      if (item.registrationRelPath) {
        lines.push(`- **Registration Metadata:** \`${item.registrationRelPath}\``);
      }
      if (item.matchedWeldBenchCandidateIds && item.matchedWeldBenchCandidateIds.length > 0) {
        lines.push(
          `- **Matched WeldBench Candidate Triplets:** ${item.matchedWeldBenchCandidateIds.map((id) => `\`${id}\``).join(', ')} (from \`audit-exchange/weldbench-candidates-inbox.json\`)`
        );
      }
      lines.push('', '**ArcMirror Verification Checklist:**');
      for (const step of item.arcMirrorChecklist) {
        lines.push(`- [ ] ${step}`);
      }
      lines.push('');
    }
  }

  return `${lines.join('\n')}\n`;
}

export async function runRuleForgeBundle(
  options: RunRuleForgeOptions = {}
): Promise<RuleForgeResult> {
  const rootDir = path.resolve(options.rootDir ?? process.cwd());
  const exchangeDir = resolveExchangeDir(options.exchangeDir ?? path.join(rootDir, 'audit-exchange'));
  const nowIso = (options.now ?? (() => new Date().toISOString()))();
  const dateSlug = formatDateSlug(nowIso);
  const maxItems = Math.max(1, Math.min(2, Math.floor(Number(options.maxItems ?? 2))));
  const dryRun = Boolean(options.dryRun);
  const outRoot = path.resolve(options.outDir ?? path.join(exchangeDir, 'rule-forge'));
  const bundleDir = path.join(outRoot, dateSlug);
  const recommendedBranch = `chore/rule-forge-${dateSlug}`;

  const batchPlanPath = path.join(exchangeDir, 'evolution-plan', 'batch-plan.json');
  const gapInboxPath = path.join(exchangeDir, 'gap-inbox.json');
  const batchPlanFresh =
    fs.existsSync(batchPlanPath) &&
    (!fs.existsSync(gapInboxPath) ||
      fs.statSync(batchPlanPath).mtimeMs >= fs.statSync(gapInboxPath).mtimeMs);
  let plan: GapPromotionBatchPlan;
  if (batchPlanFresh) {
    plan = JSON.parse(fs.readFileSync(batchPlanPath, 'utf8')) as GapPromotionBatchPlan;
  } else {
    plan = await buildGapPromotionBatchPlan({
      exchangeDir,
      rootDir,
      includeInLane: true,
      writeFiles: false,
      now: () => nowIso
    });
  }

  const selected = selectTopBlindSpotsForRuleForge(plan, maxItems);
  const wbInbox = loadWeldBenchCandidatesInbox(exchangeDir);
  const openWeldBenchCandidates = sortWeldBenchCandidates(wbInbox.candidates).filter((c) =>
    isPromotionReadyWeldBenchCandidate(c)
  );
  const matchWeldBenchCandidates = (
    targetAuditorId: string,
    bugClass: string,
    gapId: string
  ): string[] => {
    const normAuditor = targetAuditorId.toLowerCase();
    const normBug = bugClass.toLowerCase();
    const normGap = gapId.toLowerCase();
    const matches: WeldBenchCandidateRecord[] = [];
    for (const cand of openWeldBenchCandidates) {
      const cAuditor = cand.targetAuditorId.toLowerCase();
      const cBug = cand.bugClass.toLowerCase();
      const cId = cand.candidateId.toLowerCase();
      if (
        (cAuditor !== 'general' && cAuditor === normAuditor) ||
        cBug === normBug ||
        cBug.includes(normBug) ||
        normBug.includes(cBug) ||
        cId.includes(normGap)
      ) {
        matches.push(cand);
      }
    }
    return matches.slice(0, 5).map((c) => c.candidateId);
  };
  const stagedItems: RuleForgeStagedItem[] = [];
  const generatedSnippetPaths: string[] = [];

  for (const cand of selected) {
    const signal = ruleGapProposalToResearchSignal(cand.item.gap, {
      targetAuditorId: cand.targetAuditorId,
      targetProprietaryName: cand.targetProprietaryName
    });
    const scaffoldDir = path.join(bundleDir, cand.targetAuditorId);
    const bundles = await runResearchSynthesisPipeline({
      signals: [signal],
      mode: 'upgrade-first',
      targetAuditorId: cand.targetAuditorId,
      targetProprietaryName: cand.targetProprietaryName,
      writeFiles: !dryRun,
      outDir: scaffoldDir
    });
    const synth = bundles[0];
    const bugClass = synth?.bugClass ?? cand.item.classification.suggestedBugClass;
    const promotionReady = Boolean(synth?.gateResult.promotionReady);
    const baseAuditor = cand.targetAuditorId.replace(/-([a-z0-9])/g, (_m, c: string) => c.toUpperCase());
    const baseBug = bugClass.replace(/-([a-z0-9])/g, (_m, c: string) => c.toUpperCase());
    const snippetBase = `${baseAuditor}--${baseBug}`;

    const ruleSnippetPath = path.join(scaffoldDir, `${snippetBase}.rule-snippet.ts`);
    const testStubPath = path.join(scaffoldDir, `${snippetBase}.test-stub.ts`);
    const regPath = path.join(scaffoldDir, `${snippetBase}.registration.json`);

    const hasRuleSnippet = !dryRun && fs.existsSync(ruleSnippetPath);
    const hasTestStub = !dryRun && fs.existsSync(testStubPath);
    if (hasRuleSnippet) generatedSnippetPaths.push(ruleSnippetPath);
    if (hasTestStub) generatedSnippetPaths.push(testStubPath);

    stagedItems.push({
      rank: cand.rank,
      score: cand.score,
      gapId: cand.item.gap.gapId,
      severity: cand.item.gap.severity,
      seenCount: cand.item.gap.seenCount,
      sourceTool: cand.item.gap.sourceTool,
      title: cand.item.gap.title,
      targetAuditorId: cand.targetAuditorId,
      targetProprietaryName: cand.targetProprietaryName,
      bugClass,
      promotionReady,
      arcMirrorChecklist: cand.item.arcMirrorChecklist,
      fileTouchList: cand.fileTouchList,
      ...(hasRuleSnippet
        ? { ruleSnippetRelPath: toPosixRelative(rootDir, ruleSnippetPath) }
        : {}),
      ...(hasTestStub
        ? { testStubRelPath: toPosixRelative(rootDir, testStubPath) }
        : {}),
      ...(!dryRun && fs.existsSync(regPath)
        ? { registrationRelPath: toPosixRelative(rootDir, regPath) }
        : {}),
      ...(() => {
        const matched = matchWeldBenchCandidates(cand.targetAuditorId, bugClass, cand.item.gap.gapId);
        return matched.length > 0 ? { matchedWeldBenchCandidateIds: matched } : {};
      })()
    });
  }

  let proofGates: RuleForgeProofGateReport;
  if (options.skipGates) {
    proofGates = {
      skipped: true,
      messyCorpusPassed: true,
      messyCorpusDetail: 'Skipped via --skip-gates',
      benchRatchetPassed: true,
      benchRatchetDetail: 'Skipped via --skip-gates',
      snippetCompiled: false,
      snippetSyntaxDetail: 'Skipped via --skip-gates',
      allPassed: true
    };
  } else if (options.runProofGatesFn) {
    const rawGates = options.runProofGatesFn(rootDir);
    if (rawGates.snippetCompiled !== undefined) {
      proofGates = {
        ...rawGates,
        allPassed: rawGates.allPassed && rawGates.snippetCompiled
      };
    } else if (!dryRun && generatedSnippetPaths.length > 0) {
      const syntaxCheck = verifyRuleForgeSnippetSyntax(generatedSnippetPaths);
      const snippetCompiled = syntaxCheck.passed && syntaxCheck.checkedCount > 0;
      proofGates = {
        ...rawGates,
        snippetCompiled,
        snippetSyntaxDetail: syntaxCheck.detail,
        allPassed: rawGates.allPassed && snippetCompiled
      };
    } else {
      proofGates = {
        ...rawGates,
        snippetCompiled: false,
        snippetSyntaxDetail:
          'No generated TypeScript snippet files were compiled/verified (snippetCompiled=false).',
        allPassed: false
      };
    }
  } else {
    proofGates = runDefaultRuleForgeProofGates(rootDir, generatedSnippetPaths);
  }

  const ok =
    stagedItems.length === 0
      ? proofGates.messyCorpusPassed && proofGates.benchRatchetPassed
      : proofGates.allPassed;
  const draftPrEligible =
    ok && stagedItems.length > 0 && !proofGates.skipped && proofGates.snippetCompiled === true;

  const baseResult: Omit<RuleForgeResult, 'prBodyRelPath'> = {
    schemaVersion: RULE_FORGE_SCHEMA_VERSION,
    ok,
    exitCode: ok ? 0 : 1,
    generatedAt: nowIso,
    dateSlug,
    recommendedBranch,
    draftPrEligible,
    selectedCount: stagedItems.length,
    openWeldBenchCandidatesCount: openWeldBenchCandidates.length,
    stagedItems,
    proofGates,
    summary: ok
      ? `Rule Forge staged ${stagedItems.length} blind spot(s) with $0 proof gates PASS (draftPrEligible=${draftPrEligible}).`
      : `Rule Forge BLOCKED: $0 proof gates failed (messy=${proofGates.messyCorpusPassed}, ratchet=${proofGates.benchRatchetPassed}, snippetCompiled=${Boolean(proofGates.snippetCompiled)}).`
  };

  let bundleRelPath: string | undefined;
  let prBodyRelPath: string | undefined;
  if (!dryRun) {
    const latestJsonPath = path.join(outRoot, 'latest-bundle.json');
    const prBodyPath = path.join(outRoot, 'RULE_FORGE_PR_BODY.md');
    bundleRelPath = toPosixRelative(rootDir, latestJsonPath);
    prBodyRelPath = toPosixRelative(rootDir, prBodyPath);
    const prBodyMd = renderRuleForgePrBodyMarkdown({
      ...baseResult,
      bundleRelPath
    });
    writeUtf8Atomic(prBodyPath, prBodyMd);
    writeUtf8Atomic(
      latestJsonPath,
      `${JSON.stringify({ ...baseResult, bundleRelPath, prBodyRelPath }, null, 2)}\n`
    );
  }

  return {
    ...baseResult,
    ...(bundleRelPath ? { bundleRelPath } : {}),
    ...(prBodyRelPath ? { prBodyRelPath } : {})
  };
}
