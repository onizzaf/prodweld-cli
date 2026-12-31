import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { analyzeAuditorTestCoverage } from '../auditors/repo/falseGreen.auditor.js';
import { buildRuleCatalog } from '../exchange/catalog.js';
import {
  loadFusionProposals,
  type FusionChainProposal
} from '../exchange/fusionProposals.js';
import {
  classifyGapLane,
  type GapLaneClassification
} from '../exchange/gapLaneRouter.js';
import {
  loadGapInbox,
  refreshDiscoveryDigest,
  renderGapBacklogMarkdown,
  resolveExchangeDir,
  sortGapsForQueue,
  verifyGapAgainstLiveCatalog,
  type GapInboxLedger
} from '../exchange/gapQueue.js';
import {
  AUDIT_EXCHANGE_SCHEMA_VERSION,
  type RuleGapProposal
} from '../exchange/schema.js';
import {
  ruleGapProposalToResearchSignal,
  runResearchSynthesisPipeline
} from './researchSynthesizer.js';
import { discoverAuditorEntries } from '../registry/auditorLoader.js';
import type { ProdWeldAuditor } from '../types.js';

export interface GapPromotionItemPlan {
  gap: RuleGapProposal;
  classification: GapLaneClassification;
  arcMirrorChecklist: string[];
}

export interface GapPromotionAuditorGroup {
  mode: 'upgrade' | 'new-auditor';
  targetAuditorId?: string;
  targetProprietaryName?: string;
  fileTouchList: string[];
  gaps: GapPromotionItemPlan[];
}

export interface GapPromotionScaffoldArtifact {
  gapId: string;
  targetAuditorId: string;
  targetProprietaryName: string;
  bugClass: string;
  promotionReady: boolean;
  ruleSnippet: string;
  pairedTestStub: string;
  ruleSnippetPath?: string;
  testStubPath?: string;
  registrationPath?: string;
}

export interface GapPromotionBatchPlan {
  generatedAt: string;
  exchangeDir: string;
  recommendedBranch: string;
  highestAutoId: number;
  nextAutoId: string;
  highestBlindSpotId: number;
  nextBlindSpotId: string;
  totalOpenGaps: number;
  eligibleCount: number;
  outOfLaneCount: number;
  groups: GapPromotionAuditorGroup[];
  outOfLaneGaps: Array<{
    gap: RuleGapProposal;
    classification: GapLaneClassification;
  }>;
  /** Accepted Forge* fusion proposals from audit-exchange/fusion-proposals.json (strictly research-only until clean-control verified). */
  acceptedFusionProposals?: FusionChainProposal[];
  scaffolds?: GapPromotionScaffoldArtifact[];
  executionBrief: string;
  planJsonPath?: string;
  planMarkdownPath?: string;
}

export interface BuildGapPromotionBatchPlanOptions {
  exchangeDir?: string;
  rootDir?: string;
  outDir?: string;
  includeInLane?: boolean;
  /** Emit deterministic upgrade-first rule snippets + paired TP/TN test stubs for in-lane-upgrade items (never mints duplicate auditors or touches main). */
  scaffold?: boolean;
  writeFiles?: boolean;
  auditors?: readonly ProdWeldAuditor[];
  now?: () => string;
}

export interface VerifyCloseBatchOptions {
  exchangeDir?: string;
  gapIds?: readonly string[];
  auditors?: readonly ProdWeldAuditor[];
  /** Require live buildRuleCatalog() registration AND paired negative-fixture (FAIL) + clean-control (PASS) test coverage before closing as implemented. */
  precisionGate?: boolean;
  /** Optional test-file overrides keyed by auditorId (primarily for unit testing precisionGate). */
  testFileContentByAuditorId?: Readonly<Record<string, string>>;
  now?: () => string;
}

export interface VerifyCloseItemResult {
  gapId: string;
  implementedByAuditorId?: string;
  implementedBugClass: string;
  alreadyImplemented: boolean;
}

export interface VerifyCloseMissingResult {
  gapId: string;
  suggestedRuleId: string;
  ruleFamily: string;
  reason: string;
}

export interface VerifyCloseBatchResult {
  ok: boolean;
  exchangeDir: string;
  inboxPath: string;
  backlogPath: string;
  checkedCount: number;
  closed: VerifyCloseItemResult[];
  unverified: VerifyCloseMissingResult[];
  summary: string;
}

const SHARED_REGISTRY_FILES = [
  'packages/core/src/exchange/bugClassFamilyMap.ts',
  'packages/core/src/exchange/catalog.ts',
  'packages/core/src/report/complianceMap.ts',
  'packages/core/src/report/weldFaults.ts'
] as const;

function writeUtf8Atomic(filePath: string, content: string): void {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2)}.tmp`;
  try {
    fs.writeFileSync(tmpPath, content, { encoding: 'utf8' });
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

function extractMaxId(content: string, prefix: 'AUTO' | 'BS'): number {
  const re = prefix === 'AUTO' ? /\bAUTO-(\d+)\b/g : /\bBS-(\d+)\b/g;
  let maxId = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(content)) !== null) {
    const num = Number.parseInt(m[1]!, 10);
    if (Number.isFinite(num) && num > maxId) {
      maxId = num;
    }
  }
  return maxId;
}

function readOriginMainFileOrNull(rootDir: string, relPosixPath: string): string | undefined {
  try {
    return execFileSync('git', ['show', `origin/main:${relPosixPath}`], {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 3000
    });
  } catch {
    return undefined;
  }
}

function detectHighestLedgerId(
  rootDir: string,
  relPosixPath: string,
  prefix: 'AUTO' | 'BS'
): number {
  const localPath = path.join(rootDir, ...relPosixPath.split('/'));
  const localContent = fs.existsSync(localPath) ? fs.readFileSync(localPath, 'utf8') : '';
  const originContent = readOriginMainFileOrNull(rootDir, relPosixPath) ?? '';
  return Math.max(extractMaxId(localContent, prefix), extractMaxId(originContent, prefix));
}

function formatUtcDateSlug(isoTimestamp: string): string {
  const parsed = new Date(isoTimestamp);
  const effective = Number.isNaN(parsed.getTime()) ? new Date() : parsed;
  const yyyy = effective.getUTCFullYear();
  const mm = String(effective.getUTCMonth() + 1).padStart(2, '0');
  const dd = String(effective.getUTCDate()).padStart(2, '0');
  return `${yyyy}-${mm}-${dd}`;
}

function buildArcMirrorChecklist(gap: RuleGapProposal, classification: GapLaneClassification): string[] {
  const bugClass = classification.suggestedBugClass;
  const targetLabel = classification.recommendedTargetProprietaryName
    ? `${classification.recommendedTargetProprietaryName} (${classification.recommendedTargetAuditorId})`
    : 'new auditor';
  return [
    `Planted-defect FAIL test in ${targetLabel} proving \`${bugClass}\` emits severity \`${gap.severity}\` finding.`,
    `Clean-control PASS test proving zero false positives for \`${bugClass}\` on compliant code/markup.`,
    `Register \`${bugClass}\` in \`bugClassFamilyMap.ts\`, \`catalog.ts\`, \`complianceMap.ts\`, and \`weldFaults.ts\` (if new family).`
  ];
}

export function renderBatchPromotionPlanMarkdown(plan: GapPromotionBatchPlan): string {
  const lines: string[] = [
    '# ProdWeld Batch Gap Promotion Plan (`WeldRatchet`)',
    '',
    `- **Generated:** ${plan.generatedAt}`,
    `- **Recommended Branch:** \`${plan.recommendedBranch}\``,
    `- **Next Safe Ledger IDs:** \`${plan.nextAutoId}\` (highest observed: \`AUTO-${plan.highestAutoId}\`) | \`${plan.nextBlindSpotId}\` (highest observed: \`BS-${plan.highestBlindSpotId}\`)`,
    `- **Open Gaps:** ${plan.totalOpenGaps} total | **Eligible for Batch:** ${plan.eligibleCount} | **Out-of-Lane / Niche:** ${plan.outOfLaneCount}`,
    ''
  ];

  if (plan.eligibleCount === 0) {
    lines.push('_0 eligible gaps queued for promotion. Accept gaps or re-run with `--include-in-lane`._', '');
  } else {
    lines.push('## Grouped Target Auditors (Upgrade-First)', '');
    for (const group of plan.groups) {
      const heading =
        group.mode === 'upgrade'
          ? `### Upgrade ${group.targetProprietaryName ?? group.targetAuditorId ?? 'Existing Auditor'} (\`${group.targetAuditorId ?? 'catalog-match'}\`) — ${group.gaps.length} gap(s)`
          : `### New Auditor Candidates — ${group.gaps.length} gap(s)`;
      lines.push(heading, '');
      lines.push('**Files to touch:**');
      for (const rel of group.fileTouchList) {
        lines.push(`- \`${rel}\``);
      }
      lines.push('', '**Queued Gaps & `ArcMirror` Negative-Mutation Checklist:**');
      for (const item of group.gaps) {
        lines.push(
          `- **[${item.gap.severity}] \`${item.gap.gapId}\`** → \`${item.classification.suggestedBugClass}\` — ${item.gap.title}`
        );
        lines.push(`  - *Why missed:* ${item.gap.whyMissed}`);
        for (const check of item.arcMirrorChecklist) {
          lines.push(`  - [ ] ${check}`);
        }
      }
      lines.push('');
    }
  }

  if (plan.outOfLaneGaps.length > 0) {
    lines.push('## Out-of-Lane / Niche Gaps (`wont-fix` Candidates)', '');
    lines.push('| Severity | Gap ID | Rationale |');
    lines.push('| :--- | :--- | :--- |');
    for (const entry of plan.outOfLaneGaps) {
      const safeRationale = entry.classification.rationale.replaceAll('|', '\\|');
      lines.push(`| ${entry.gap.severity} | \`${entry.gap.gapId}\` | ${safeRationale} |`);
    }
    lines.push('');
  }

  if (plan.acceptedFusionProposals && plan.acceptedFusionProposals.length > 0) {
    lines.push(
      '## Accepted Forge* Fusion Proposals (Research-Only Until Clean-Control Verified)',
      '',
      '_Note: These `status: "accepted"` proposals from `audit-exchange/fusion-proposals.json` remain strictly research-only until verified against real clean controls (`bench:messy` + paired TP/TN tests)._',
      '',
      '| Sev | Proposal ID | Suggested Chain | Auditors | Co-Occurrences | Rationale |',
      '| :---: | :--- | :--- | :--- | ---: | :--- |'
    );
    for (const fp of plan.acceptedFusionProposals) {
      const safeRationale = fp.rationale.replaceAll('|', '\\|');
      lines.push(
        `| ${fp.severity} | \`${fp.proposalId}\` | ${fp.suggestedMegaAuditorName} (\`${fp.suggestedMegaAuditorCode}\`) | \`${fp.auditorIds.join('` + `')}\` | ${fp.coOccurrenceCount} | ${safeRationale} |`
      );
    }
    lines.push('');
  }

  lines.push('## Copy-Paste Agent Execution Brief', '', '```markdown', plan.executionBrief, '```', '');
  return lines.join('\n');
}

function buildExecutionBrief(plan: Omit<GapPromotionBatchPlan, 'executionBrief'>): string {
  if (plan.eligibleCount === 0) {
    return [
      '# ProdWeld Gap Promotion Batch — 0 Eligible Gaps',
      'No accepted or in-lane gaps are currently queued in audit-exchange/gap-inbox.json.'
    ].join('\n');
  }

  const lines: string[] = [
    `# Promote ${plan.eligibleCount} Queued ProdWeld Gap(s) on \`${plan.recommendedBranch}\``,
    '',
    `1. Create an isolated git worktree on branch \`${plan.recommendedBranch}\` (never edit \`main\` directly; never auto-push or auto-merge).`,
    `2. Preserve every entry in \`audit-exchange/gap-inbox.json\` and \`audit-exchange/GAP_BACKLOG.md\`.`,
    `3. Use \`${plan.nextAutoId}\` / \`${plan.nextBlindSpotId}\` if appending ledger rows.`,
    '4. Implement the grouped rules below with paired `ArcMirror` planted-defect FAIL + clean-control PASS tests:',
    ''
  ];

  for (const group of plan.groups) {
    const label =
      group.mode === 'upgrade'
        ? `${group.targetProprietaryName ?? 'Existing Auditor'} (\`${group.targetAuditorId ?? 'existing'}\`)`
        : 'New Auditor Candidate';
    lines.push(`- **${label}** (${group.gaps.length} gap(s)):`);
    for (const item of group.gaps) {
      lines.push(`  - \`${item.gap.gapId}\` → \`${item.classification.suggestedBugClass}\` (${item.gap.severity})`);
    }
  }

  lines.push(
    '',
    '5. Run `prodweld promote:batch --verify-close` to confirm every rule is live in `buildRuleCatalog()` and stamp `status: "implemented"`.',
    '6. Run `npm.cmd run typecheck`, `npm.cmd test`, and `npm.cmd run audit:full`, then stop for human review.'
  );
  return lines.join('\n');
}

export async function buildGapPromotionBatchPlan(
  options: BuildGapPromotionBatchPlanOptions = {}
): Promise<GapPromotionBatchPlan> {
  const now = options.now ?? (() => new Date().toISOString());
  const nowIso = now();
  const rootDir = path.resolve(options.rootDir ?? process.cwd());
  const exchangeDir = resolveExchangeDir(options.exchangeDir);
  const outDir = path.resolve(options.outDir ?? path.join(rootDir, 'out', 'gap-promotion'));
  const includeInLane = Boolean(options.includeInLane);
  const writeFiles = options.writeFiles ?? true;

  const inbox = loadGapInbox(exchangeDir);
  const allGaps = inbox?.gaps ?? [];
  const openGaps = allGaps.filter((g) => g.status === 'proposed' || g.status === 'accepted');

  const auditorEntries = await discoverAuditorEntries();
  const auditors = options.auditors ?? auditorEntries.map((e) => e.auditor);
  const catalog = await buildRuleCatalog({ exchangeDir, auditors });
  const auditorTestPathById = new Map<string, string>();
  for (const entry of auditorEntries) {
    auditorTestPathById.set(
      entry.auditor.id,
      entry.filePath.replace(/\.auditor\.(ts|tsx|js|jsx|mts|mjs)$/i, '.auditor.test.$1')
    );
  }

  const auditorFileById = new Map<string, string>();
  for (const entry of auditorEntries) {
    const rel = path.relative(rootDir, entry.filePath).replace(/\\/g, '/');
    auditorFileById.set(entry.auditor.id, rel);
  }

  const eligiblePairs: Array<{ gap: RuleGapProposal; classification: GapLaneClassification }> = [];
  const outOfLaneGaps: Array<{ gap: RuleGapProposal; classification: GapLaneClassification }> = [];

  for (const gap of openGaps) {
    const classification = classifyGapLane(gap, catalog);
    const isEligible =
      gap.status === 'accepted' ||
      (includeInLane &&
        gap.status === 'proposed' &&
        (classification.laneVerdict === 'in-lane-upgrade' ||
          classification.laneVerdict === 'in-lane-new-auditor'));

    if (isEligible) {
      eligiblePairs.push({ gap, classification });
    } else if (classification.laneVerdict === 'out-of-lane-niche') {
      outOfLaneGaps.push({ gap, classification });
    }
  }

  const upgradeGroupsMap = new Map<string, GapPromotionAuditorGroup>();
  const newAuditorItems: GapPromotionItemPlan[] = [];

  for (const { gap, classification } of eligiblePairs) {
    const itemPlan: GapPromotionItemPlan = {
      gap,
      classification,
      arcMirrorChecklist: buildArcMirrorChecklist(gap, classification)
    };

    if (classification.laneVerdict === 'in-lane-upgrade') {
      const auditorId =
        classification.recommendedTargetAuditorId ??
        auditors.find((a) => a.bugClasses.includes(classification.suggestedBugClass))?.id ??
        'catalog-match';
      let group = upgradeGroupsMap.get(auditorId);
      if (!group) {
        const auditorRel = auditorFileById.get(auditorId);
        const testRel = auditorRel ? auditorRel.replace(/\.auditor\.ts$/, '.auditor.test.ts') : undefined;
        const fileTouchList = [
          ...(auditorRel ? [auditorRel] : []),
          ...(testRel ? [testRel] : []),
          ...SHARED_REGISTRY_FILES
        ];
        group = {
          mode: 'upgrade',
          targetAuditorId: auditorId,
          ...(classification.recommendedTargetProprietaryName
            ? { targetProprietaryName: classification.recommendedTargetProprietaryName }
            : {}),
          fileTouchList,
          gaps: []
        };
        upgradeGroupsMap.set(auditorId, group);
      }
      group.gaps.push(itemPlan);
    } else {
      newAuditorItems.push(itemPlan);
    }
  }

  const groups: GapPromotionAuditorGroup[] = [...upgradeGroupsMap.values()].sort((a, b) =>
    (a.targetAuditorId ?? '').localeCompare(b.targetAuditorId ?? '')
  );

  if (newAuditorItems.length > 0) {
    groups.push({
      mode: 'new-auditor',
      fileTouchList: [
        'packages/core/src/auditors/<scope>/<newAuditor>.auditor.ts',
        'packages/core/src/auditors/<scope>/<newAuditor>.auditor.test.ts',
        'packages/core/src/report/sanitization.ts',
        'packages/core/src/report/auditorSprites.ts',
        ...SHARED_REGISTRY_FILES
      ],
      gaps: newAuditorItems
    });
  }

  const highestAutoId = detectHighestLedgerId(rootDir, 'docs/AUTOMATION_LEDGER.md', 'AUTO');
  const highestBlindSpotId = detectHighestLedgerId(rootDir, 'docs/AUDIT_BLIND_SPOT_LEDGER.md', 'BS');
  const recommendedBranch = `audit-bridge/promote-${formatUtcDateSlug(nowIso)}`;

  const acceptedFusionProposals = loadFusionProposals(exchangeDir)
    .filter((p) => p.status === 'accepted')
    .sort((a, b) => b.coOccurrenceCount - a.coOccurrenceCount || a.proposalId.localeCompare(b.proposalId));

  const toPortablePath = (p: string): string => {
    const rel = path.relative(rootDir, p);
    if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
      return rel.split(path.sep).join('/');
    }
    if (!rel) return '.';
    return path.basename(p);
  };

  const partialPlan: Omit<GapPromotionBatchPlan, 'executionBrief'> = {
    generatedAt: nowIso,
    exchangeDir: toPortablePath(exchangeDir),
    recommendedBranch,
    highestAutoId,
    nextAutoId: `AUTO-${highestAutoId + 1}`,
    highestBlindSpotId,
    nextBlindSpotId: `BS-${highestBlindSpotId + 1}`,
    totalOpenGaps: openGaps.length,
    eligibleCount: eligiblePairs.length,
    outOfLaneCount: outOfLaneGaps.length,
    groups,
    outOfLaneGaps,
    ...(acceptedFusionProposals.length > 0 ? { acceptedFusionProposals } : {})
  };

  const executionBrief = buildExecutionBrief(partialPlan);
  const fullPlan: GapPromotionBatchPlan = {
    ...partialPlan,
    executionBrief
  };

  if (options.scaffold) {
    const scaffolds: GapPromotionScaffoldArtifact[] = [];
    for (const group of groups) {
      if (group.mode !== 'upgrade' || !group.targetAuditorId) continue;
      const scaffoldOutDir = path.join(outDir, 'scaffolds', group.targetAuditorId);
      for (const item of group.gaps) {
        const signal = ruleGapProposalToResearchSignal(item.gap, {
          targetAuditorId: group.targetAuditorId,
          ...(group.targetProprietaryName
            ? { targetProprietaryName: group.targetProprietaryName }
            : {})
        });
        const bundles = await runResearchSynthesisPipeline({
          signals: [signal],
          mode: 'upgrade-first',
          targetAuditorId: group.targetAuditorId,
          ...(group.targetProprietaryName
            ? { targetProprietaryName: group.targetProprietaryName }
            : {}),
          writeFiles,
          outDir: scaffoldOutDir
        });
        const bundle = bundles[0];
        if (!bundle) continue;
        const baseAuditor = group.targetAuditorId.replace(/-([a-z0-9])/g, (_m, c: string) => c.toUpperCase());
        const baseBug = bundle.bugClass.replace(/-([a-z0-9])/g, (_m, c: string) => c.toUpperCase());
        const snippetBase = `${baseAuditor}--${baseBug}`;
        scaffolds.push({
          gapId: item.gap.gapId,
          targetAuditorId: group.targetAuditorId,
          targetProprietaryName: bundle.proprietaryBrandName,
          bugClass: bundle.bugClass,
          promotionReady: bundle.gateResult.promotionReady,
          ruleSnippet: bundle.ruleSnippet ?? bundle.auditorSource,
          pairedTestStub: bundle.pairedTestStub ?? bundle.testSource,
          ...(writeFiles && bundle.gateResult.promotionReady
            ? {
                ruleSnippetPath: path.join(scaffoldOutDir, `${snippetBase}.rule-snippet.ts`),
                testStubPath: path.join(scaffoldOutDir, `${snippetBase}.test-stub.ts`),
                registrationPath: path.join(scaffoldOutDir, `${snippetBase}.registration.json`)
              }
            : {})
        });
      }
    }
    fullPlan.scaffolds = scaffolds;
  }

  if (writeFiles) {
    const planJsonPath = path.join(outDir, 'batch-plan.json');
    const planMarkdownPath = path.join(outDir, 'BATCH_PROMOTION_PLAN.md');
    writeUtf8Atomic(planJsonPath, `${JSON.stringify(fullPlan, null, 2)}\n`);
    writeUtf8Atomic(planMarkdownPath, renderBatchPromotionPlanMarkdown(fullPlan));
    fullPlan.planJsonPath = planJsonPath;
    fullPlan.planMarkdownPath = planMarkdownPath;
  }

  return fullPlan;
}

export async function verifyAndCloseImplementedGaps(
  options: VerifyCloseBatchOptions = {}
): Promise<VerifyCloseBatchResult> {
  const now = options.now ?? (() => new Date().toISOString());
  const nowIso = now();
  const exchangeDir = resolveExchangeDir(options.exchangeDir);
  const inboxPath = path.join(exchangeDir, 'gap-inbox.json');
  const backlogPath = path.join(exchangeDir, 'GAP_BACKLOG.md');

  const inbox = loadGapInbox(exchangeDir);
  if (!inbox) {
    throw new Error(`Gap inbox ledger not found at "${inboxPath}". Run ingest-gaps first.`);
  }

  const auditorEntries = await discoverAuditorEntries();
  const auditors = options.auditors ?? auditorEntries.map((e) => e.auditor);
  const catalog = await buildRuleCatalog({ exchangeDir, auditors });
  const auditorTestPathById = new Map<string, string>();
  for (const entry of auditorEntries) {
    auditorTestPathById.set(
      entry.auditor.id,
      entry.filePath.replace(/\.auditor\.(ts|tsx|js|jsx|mts|mjs)$/i, '.auditor.test.$1')
    );
  }

  const requestedIds = options.gapIds
    ? [...new Set(options.gapIds.map((id) => id.trim()).filter(Boolean))]
    : undefined;

  const targetGaps: RuleGapProposal[] = [];
  const unverified: VerifyCloseMissingResult[] = [];

  if (requestedIds && requestedIds.length > 0) {
    for (const id of requestedIds) {
      const found = inbox.gaps.find((g) => g.gapId === id);
      if (!found) {
        unverified.push({
          gapId: id,
          suggestedRuleId: '',
          ruleFamily: '',
          reason: `Gap "${id}" was not found in "${inboxPath}".`
        });
      } else {
        targetGaps.push(found);
      }
    }
  } else {
    const openGaps = inbox.gaps.filter((g) => g.status === 'proposed' || g.status === 'accepted');
    if (openGaps.length === 0) {
      return {
        ok: true,
        exchangeDir,
        inboxPath,
        backlogPath,
        checkedCount: 0,
        closed: [],
        unverified: [],
        summary: '0 open gaps to verify.'
      };
    }

    const acceptedGaps = openGaps.filter((g) => g.status === 'accepted');
    const matchedProposedGaps: RuleGapProposal[] = [];
    for (const g of openGaps) {
      if (g.status !== 'proposed') continue;
      const match = await verifyGapAgainstLiveCatalog(g, { exchangeDir, auditors });
      if (match) {
        matchedProposedGaps.push(g);
      }
    }

    if (acceptedGaps.length > 0 || matchedProposedGaps.length > 0) {
      const seen = new Set<string>();
      for (const g of [...acceptedGaps, ...matchedProposedGaps]) {
        if (!seen.has(g.gapId)) {
          seen.add(g.gapId);
          targetGaps.push(g);
        }
      }
    } else {
      // Nothing accepted and nothing matched yet: check all in-lane proposed gaps so premature close fails loudly.
      for (const g of openGaps) {
        const lane = classifyGapLane(g, catalog);
        if (lane.laneVerdict !== 'out-of-lane-niche') {
          targetGaps.push(g);
        }
      }
    }
  }

  const closed: VerifyCloseItemResult[] = [];
  let ledgerMutated = false;

  for (const gap of targetGaps) {
    if (gap.status === 'implemented') {
      closed.push({
        gapId: gap.gapId,
        ...(gap.implementedByAuditorId ? { implementedByAuditorId: gap.implementedByAuditorId } : {}),
        implementedBugClass: gap.implementedBugClass ?? gap.suggestedRuleId,
        alreadyImplemented: true
      });
      continue;
    }

    const verified = await verifyGapAgainstLiveCatalog(gap, { exchangeDir, auditors });
    if (!verified) {
      unverified.push({
        gapId: gap.gapId,
        suggestedRuleId: gap.suggestedRuleId,
        ruleFamily: gap.ruleFamily,
        reason: `No live ArcCore rule catalog entry matches suggestedRuleId="${gap.suggestedRuleId}" or ruleFamily="${gap.ruleFamily}" (nor any alias in rule-aliases.json).`
      });
      continue;
    }

    if (options.precisionGate) {
      const targetAuditorId = verified.auditorId;
      const overrideContent =
        targetAuditorId && options.testFileContentByAuditorId
          ? options.testFileContentByAuditorId[targetAuditorId]
          : undefined;
      const testPath = targetAuditorId ? auditorTestPathById.get(targetAuditorId) : undefined;
      const testContent =
        overrideContent ??
        (testPath && fs.existsSync(testPath) ? fs.readFileSync(testPath, 'utf8') : undefined);

      if (!testContent) {
        unverified.push({
          gapId: gap.gapId,
          suggestedRuleId: gap.suggestedRuleId,
          ruleFamily: gap.ruleFamily,
          reason: `Precision gate failed: paired auditor test file not found for auditor "${targetAuditorId ?? 'unknown'}" (bugClass "${verified.matchedRuleId}").`
        });
        continue;
      }

      const cov = analyzeAuditorTestCoverage(testContent);
      const referencesRule = testContent.includes(verified.matchedRuleId);
      if (!cov.hasNegativeDefectAssertion || !cov.hasCleanControlAssertion || !referencesRule) {
        const missingParts: string[] = [];
        if (!cov.hasNegativeDefectAssertion) missingParts.push('planted-defect FAIL assertion');
        if (!cov.hasCleanControlAssertion) missingParts.push('clean-control PASS assertion');
        if (!referencesRule) missingParts.push(`explicit test reference to "${verified.matchedRuleId}"`);
        unverified.push({
          gapId: gap.gapId,
          suggestedRuleId: gap.suggestedRuleId,
          ruleFamily: gap.ruleFamily,
          reason: `Precision gate failed for "${verified.matchedRuleId}": missing ${missingParts.join(', ')} in paired auditor test suite.`
        });
        continue;
      }
    }

    gap.status = 'implemented';
    gap.implementedBugClass = verified.matchedRuleId;
    if (verified.auditorId) {
      gap.implementedByAuditorId = verified.auditorId;
    }
    ledgerMutated = true;
    closed.push({
      gapId: gap.gapId,
      ...(verified.auditorId ? { implementedByAuditorId: verified.auditorId } : {}),
      implementedBugClass: verified.matchedRuleId,
      alreadyImplemented: false
    });
  }

  if (ledgerMutated) {
    const nextInbox: GapInboxLedger = {
      schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
      updatedAt: nowIso,
      gaps: sortGapsForQueue(inbox.gaps)
    };
    writeUtf8Atomic(inboxPath, `${JSON.stringify(nextInbox, null, 2)}\n`);
    writeUtf8Atomic(backlogPath, renderGapBacklogMarkdown(nextInbox));
    await refreshDiscoveryDigest(exchangeDir, nowIso);
  } else if (closed.length > 0 && unverified.length === 0) {
    await refreshDiscoveryDigest(exchangeDir, nowIso);
  }

  const ok = unverified.length === 0;
  const newlyClosed = closed.filter((c) => !c.alreadyImplemented).length;
  const summary = ok
    ? `Verified & closed ${newlyClosed} gap(s) (${closed.length} total verified across ${targetGaps.length} checked).`
    : `Verification failed: ${unverified.length} gap(s) missing from live ArcCore catalog (${newlyClosed} verified gap(s) closed, unverified gaps left untouched).`;

  return {
    ok,
    exchangeDir,
    inboxPath,
    backlogPath,
    checkedCount: targetGaps.length + (requestedIds ? unverified.filter((u) => u.reason.includes('not found')).length : 0),
    closed,
    unverified,
    summary
  };
}
