import fs from 'node:fs';
import path from 'node:path';
import { buildRuleCatalog } from './catalog.js';
import { buildAndWriteDiscoveryFeed } from './discoveryFeed.js';
import { classifyGapLane, type GapLaneClassification, type GapLaneVerdict } from './gapLaneRouter.js';
import { loadGapInbox, resolveExchangeDir, updateGapStatus } from './gapQueue.js';
import {
  inferGapProvenanceTier,
  type ExchangeProvenanceTier,
  type ExchangeRuleCatalogEntry,
  type ExchangeSeverity,
  type RuleGapProposal
} from './schema.js';
import { buildGapPromotionBatchPlan } from '../loops/promoteBatch.js';
import { sha256Utf8Hex } from '../ui/approvalsActions.js';

export const READY_APPROVAL_BATCH_SCHEMA_VERSION = 'prodweld-ready-approval-batch/v1' as const;
export const READY_APPROVAL_BATCH_FILENAME = 'ready-approval-batch.json';

export type ReadyApprovalTier = 'tier1-approve' | 'tier2-review' | 'tier3-dismiss';
export type ReadyApprovalDecision = 'approve' | 'dismiss' | 'skip';
export type ReadyApprovalSource = 'evo-match' | 'evo-batch' | 'evo-night-shift' | 'manual-refresh';

export interface ReadyApprovalIngestSummary {
  gapsNew: number;
  gapsMerged: number;
  fpsNew: number;
  weldbenchNew: number;
}

export interface ReadyApprovalBatchItem {
  gapId: string;
  title: string;
  severity: ExchangeSeverity;
  ruleFamily: string;
  seenCount: number;
  sourceTool: string;
  provenanceTier: ExchangeProvenanceTier;
  distinctRepos: number;
  evidenceQuote?: string;
  reproCommand?: string;
  laneVerdict: GapLaneVerdict;
  targetAuditorId?: string;
  targetProprietaryName?: string;
  tier: ReadyApprovalTier;
  recommendedAction: ReadyApprovalDecision;
  preselected: boolean;
  confidence: 'high' | 'medium' | 'low';
  rationale: string;
}

export interface ReadyApprovalBatchCounts {
  total: number;
  tier1Approve: number;
  tier2Review: number;
  tier3Dismiss: number;
  preselectedApprove: number;
  preselectedDismiss: number;
}

export interface ReadyApprovalBatch {
  schemaVersion: typeof READY_APPROVAL_BATCH_SCHEMA_VERSION;
  batchId: string;
  batchDigest: string;
  generatedAt: string;
  hubSlug?: string;
  source: ReadyApprovalSource;
  runsCompleted: number;
  ingestSummary?: ReadyApprovalIngestSummary;
  counts: ReadyApprovalBatchCounts;
  items: ReadyApprovalBatchItem[];
  summaryLines: string[];
}

export interface ReadyApprovalDecisionInput {
  gapId: string;
  decision: 'approve' | 'dismiss';
}

export interface BuildReadyApprovalBatchOptions {
  exchangeDir?: string;
  hubSlug?: string;
  source?: ReadyApprovalSource;
  runsCompleted?: number;
  ingestSummary?: ReadyApprovalIngestSummary;
  catalog?: readonly ExchangeRuleCatalogEntry[];
  now?: () => string;
}

export interface ExecuteReadyApprovalBatchOptions {
  exchangeDir?: string;
  decisions: readonly ReadyApprovalDecisionInput[];
  outDir?: string;
  now?: () => string;
}

export interface ExecuteReadyApprovalBatchResult {
  ok: boolean;
  approvedIds: string[];
  dismissedIds: string[];
  skippedIds: string[];
  promotionPlanPath?: string;
  eligibleForPromotionCount: number;
  remainingProposedCount: number;
  summary: string;
}

const TIER_ORDER: Record<ReadyApprovalTier, number> = {
  'tier1-approve': 0,
  'tier2-review': 1,
  'tier3-dismiss': 2
};

const SEVERITY_ORDER: Record<ExchangeSeverity, number> = {
  P0: 0,
  P1: 1,
  P2: 2
};

function writeUtf8Atomic(filePath: string, content: string): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2)}.tmp`;
  try {
    fs.writeFileSync(tmpPath, content, { encoding: 'utf8' });
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup failure
    }
    throw err;
  }
}

/**
 * Smart 3-Tier Auto-Triage classifier:
 * - Tier 1 (`tier1-approve`, preselected): High-confidence general SaaS/AI P0/P1 in-lane rules.
 * - Tier 3 (`tier3-dismiss`, preselected): Out-of-lane niche, single-app (`generalizable: false`), or low-signal P2 noise.
 * - Tier 2 (`tier2-review`, unchecked): Borderline upgrades (e.g., P2 in-lane upgrades or single-sighting P1 new-auditor candidates).
 */
export function classifyGapForReadyBatch(
  gap: RuleGapProposal,
  catalog?: readonly ExchangeRuleCatalogEntry[]
): ReadyApprovalBatchItem {
  const classification: GapLaneClassification = classifyGapLane(gap, catalog);
  const seenCount = Number.isFinite(gap.seenCount) ? gap.seenCount : 1;
  const provenanceTier: ExchangeProvenanceTier = inferGapProvenanceTier(gap);
  const distinctRepos =
    typeof gap.distinctRepos === 'number' && Number.isFinite(gap.distinctRepos)
      ? Math.max(0, Math.floor(gap.distinctRepos))
      : 1;
  const isLocalLlm =
    provenanceTier === 'local-llm-unverified' || provenanceTier === 'local-llm-patch-verified';
  const isVerifiedProvenance =
    provenanceTier === 'deterministic-advisory' ||
    provenanceTier === 'executable-repro' ||
    provenanceTier === 'frontier-verified';
  const isNiche = classification.laneVerdict === 'out-of-lane-niche';
  const isSingleApp = gap.generalizable === false;
  const isLowSignalP2 =
    gap.severity === 'P2' &&
    seenCount <= 1 &&
    classification.laneVerdict !== 'in-lane-upgrade';

  let tier: ReadyApprovalTier;
  let recommendedAction: ReadyApprovalDecision;
  let preselected: boolean;
  let confidence: 'high' | 'medium' | 'low';
  let rationale: string;

  if (isNiche || isSingleApp || isLowSignalP2) {
    tier = 'tier3-dismiss';
    recommendedAction = 'dismiss';
    preselected = true;
    confidence = isNiche || isSingleApp ? 'high' : 'medium';
    rationale = isSingleApp
      ? `Single-app / non-generalizable signal; recommended dismiss. ${classification.rationale}`
      : isNiche
        ? classification.rationale
        : 'Low-signal single-sighting P2 outside existing auditor upgrades; recommended dismiss.';
  } else if (isLocalLlm) {
    tier = 'tier2-review';
    recommendedAction = 'skip';
    preselected = false;
    confidence = provenanceTier === 'local-llm-patch-verified' ? 'medium' : 'low';
    rationale =
      provenanceTier === 'local-llm-patch-verified'
        ? `Patch-verified local-LLM proposal (provenanceTier=local-llm-patch-verified, distinctRepos=${distinctRepos}); capped at Tier 2 manual review — never auto-preselected for 1-click approve. ${classification.rationale}`
        : `Unverified local-LLM proposal (provenanceTier=local-llm-unverified, distinctRepos=${distinctRepos}); capped at Tier 2 manual review — never auto-preselected for 1-click approve. ${classification.rationale}`;
  } else {
    const isHighSev = gap.severity === 'P0' || gap.severity === 'P1';
    const isHighConfidenceUpgrade =
      classification.laneVerdict === 'in-lane-upgrade' &&
      Boolean(classification.recommendedTargetAuditorId);
    const isCorroborated = distinctRepos >= 2 || isVerifiedProvenance;

    if (isHighSev && (isHighConfidenceUpgrade || gap.severity === 'P0' || isCorroborated)) {
      tier = 'tier1-approve';
      recommendedAction = 'approve';
      preselected = true;
      confidence = 'high';
      rationale = classification.rationale;
    } else {
      tier = 'tier2-review';
      recommendedAction = 'skip';
      preselected = false;
      confidence = 'medium';
      rationale =
        gap.severity === 'P2'
          ? `Borderline P2 upgrade candidate (${classification.recommendedTargetProprietaryName ?? 'in-lane'}); left unchecked for manual call.`
          : `Single-sighting P1 new-auditor candidate; left unchecked for manual call. ${classification.rationale}`;
    }
  }

  const evidenceQuote =
    typeof gap.evidenceQuote === 'string' && gap.evidenceQuote.trim().length > 0
      ? gap.evidenceQuote.trim()
      : undefined;
  const reproCommand =
    typeof gap.reproCommand === 'string' && gap.reproCommand.trim().length > 0
      ? gap.reproCommand.trim()
      : undefined;

  return {
    gapId: gap.gapId,
    title: gap.title,
    severity: gap.severity,
    ruleFamily: gap.ruleFamily,
    seenCount,
    sourceTool: gap.sourceTool,
    provenanceTier,
    distinctRepos,
    ...(evidenceQuote ? { evidenceQuote } : {}),
    ...(reproCommand ? { reproCommand } : {}),
    laneVerdict: classification.laneVerdict,
    ...(classification.recommendedTargetAuditorId
      ? { targetAuditorId: classification.recommendedTargetAuditorId }
      : {}),
    ...(classification.recommendedTargetProprietaryName
      ? { targetProprietaryName: classification.recommendedTargetProprietaryName }
      : {}),
    tier,
    recommendedAction,
    preselected,
    confidence,
    rationale
  };
}

function sortReadyBatchItems(items: ReadyApprovalBatchItem[]): ReadyApprovalBatchItem[] {
  return [...items].sort((a, b) => {
    const tierDiff = TIER_ORDER[a.tier] - TIER_ORDER[b.tier];
    if (tierDiff !== 0) return tierDiff;
    const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (sevDiff !== 0) return sevDiff;
    if (b.seenCount !== a.seenCount) return b.seenCount - a.seenCount;
    return a.gapId.localeCompare(b.gapId);
  });
}

function computeCounts(items: readonly ReadyApprovalBatchItem[]): ReadyApprovalBatchCounts {
  let tier1Approve = 0;
  let tier2Review = 0;
  let tier3Dismiss = 0;
  let preselectedApprove = 0;
  let preselectedDismiss = 0;

  for (const item of items) {
    if (item.tier === 'tier1-approve') tier1Approve += 1;
    else if (item.tier === 'tier2-review') tier2Review += 1;
    else tier3Dismiss += 1;

    if (item.preselected && item.recommendedAction === 'approve') preselectedApprove += 1;
    if (item.preselected && item.recommendedAction === 'dismiss') preselectedDismiss += 1;
  }

  return {
    total: items.length,
    tier1Approve,
    tier2Review,
    tier3Dismiss,
    preselectedApprove,
    preselectedDismiss
  };
}

function computeBatchDigest(items: readonly ReadyApprovalBatchItem[], ledgerUpdatedAt: string): string {
  const canonical = JSON.stringify({
    ledgerUpdatedAt,
    items: items.map(
      (i) => `${i.gapId}:${i.tier}:${i.recommendedAction}:${i.seenCount}:${i.provenanceTier}:${i.distinctRepos}`
    )
  });
  return sha256Utf8Hex(canonical);
}

export function formatReadyApprovalBatchSummary(batch: ReadyApprovalBatch): string[] {
  const lines: string[] = [];
  const sourceLabel =
    batch.source === 'evo-batch'
      ? `Evo Batch (${batch.runsCompleted} run${batch.runsCompleted === 1 ? '' : 's'})`
      : batch.source === 'evo-match'
        ? 'Evo Match'
        : batch.source === 'evo-night-shift'
          ? 'Evo Night Shift'
          : 'Approvals Refresh';
  const hubSuffix = batch.hubSlug ? ` [${batch.hubSlug}]` : '';
  lines.push(`=== Ready-to-Approve Batch · ${sourceLabel}${hubSuffix} ===`);

  if (batch.ingestSummary) {
    const { gapsNew, gapsMerged, fpsNew, weldbenchNew } = batch.ingestSummary;
    const wbPart = weldbenchNew > 0 ? `, +${weldbenchNew} WeldBench` : '';
    lines.push(
      `Ingested: +${gapsNew} new gap(s), ${gapsMerged} merged, +${fpsNew} FP(s)${wbPart}`
    );
  }

  if (batch.counts.total === 0) {
    lines.push('Queue: 0 proposed gaps awaiting review. All clear.');
    return lines;
  }

  lines.push(
    `Pre-triaged ${batch.counts.total} item(s): ${batch.counts.preselectedApprove} Approve (Tier 1) · ${batch.counts.tier2Review} Manual Review (Tier 2) · ${batch.counts.preselectedDismiss} Dismiss (Tier 3)`
  );

  const previewItems = batch.items.slice(0, 6);
  for (const item of previewItems) {
    const tag =
      item.recommendedAction === 'approve'
        ? '[x] APPROVE'
        : item.recommendedAction === 'dismiss'
          ? '[x] DISMISS'
          : '[ ] REVIEW ';
    const target = item.targetProprietaryName ? ` -> ${item.targetProprietaryName}` : '';
    lines.push(`  ${tag} [${item.severity}] ${item.gapId}${target} — ${item.title}`);
  }
  if (batch.items.length > previewItems.length) {
    lines.push(`  ... +${batch.items.length - previewItems.length} more item(s) in Approvals Hub`);
  }

  lines.push('Next: Open ProdWeld Dashboard -> Approvals Hub -> Final Approve Batch (1 click).');
  return lines;
}

export async function buildReadyApprovalBatch(
  opts: BuildReadyApprovalBatchOptions = {}
): Promise<ReadyApprovalBatch> {
  const exchangeDir = resolveExchangeDir(opts.exchangeDir);
  const nowIso = (opts.now ?? (() => new Date().toISOString()))();
  const ledger = loadGapInbox(exchangeDir);
  const proposedGaps = ledger ? ledger.gaps.filter((g) => g.status === 'proposed') : [];
  const catalog = opts.catalog ?? (await buildRuleCatalog());

  const items = sortReadyBatchItems(
    proposedGaps.map((gap) => classifyGapForReadyBatch(gap, catalog))
  );
  const counts = computeCounts(items);
  const ledgerUpdatedAt = ledger?.updatedAt ?? nowIso;
  const batchDigest = computeBatchDigest(items, ledgerUpdatedAt);
  const batchId = `batch-${batchDigest.slice(0, 12)}`;
  const runsCompleted = Math.max(1, Math.floor(opts.runsCompleted ?? 1));
  const source: ReadyApprovalSource =
    opts.source ?? (runsCompleted > 1 ? 'evo-batch' : 'manual-refresh');

  const draft: ReadyApprovalBatch = {
    schemaVersion: READY_APPROVAL_BATCH_SCHEMA_VERSION,
    batchId,
    batchDigest,
    generatedAt: nowIso,
    ...(opts.hubSlug ? { hubSlug: opts.hubSlug } : {}),
    source,
    runsCompleted,
    ...(opts.ingestSummary ? { ingestSummary: opts.ingestSummary } : {}),
    counts,
    items,
    summaryLines: []
  };
  draft.summaryLines = formatReadyApprovalBatchSummary(draft);
  return draft;
}

export async function buildAndWriteReadyApprovalBatch(
  opts: BuildReadyApprovalBatchOptions = {}
): Promise<{ batch: ReadyApprovalBatch; batchPath: string }> {
  const exchangeDir = resolveExchangeDir(opts.exchangeDir);
  const batch = await buildReadyApprovalBatch({ ...opts, exchangeDir });
  const batchPath = path.join(exchangeDir, READY_APPROVAL_BATCH_FILENAME);
  writeUtf8Atomic(batchPath, `${JSON.stringify(batch, null, 2)}\n`);
  return { batch, batchPath };
}

export function loadPersistedReadyApprovalBatch(exchangeDir?: string): ReadyApprovalBatch | null {
  const resolved = resolveExchangeDir(exchangeDir);
  const batchPath = path.join(resolved, READY_APPROVAL_BATCH_FILENAME);
  if (!fs.existsSync(batchPath)) return null;
  try {
    const parsed = JSON.parse(fs.readFileSync(batchPath, 'utf8')) as Partial<ReadyApprovalBatch>;
    if (
      !parsed ||
      parsed.schemaVersion !== READY_APPROVAL_BATCH_SCHEMA_VERSION ||
      !Array.isArray(parsed.items)
    ) {
      return null;
    }
    return parsed as ReadyApprovalBatch;
  } catch {
    return null;
  }
}

/**
 * Reconciles any persisted Ready-to-Approve batch metadata (hubSlug, source,
 * runsCompleted, ingestSummary, generatedAt) against the live `gap-inbox.json`
 * so the Dashboard Approvals Hub never displays stale or already-processed gaps.
 */
export async function getLiveReadyApprovalBatch(
  exchangeDir?: string,
  opts: { catalog?: readonly ExchangeRuleCatalogEntry[]; now?: () => string } = {}
): Promise<ReadyApprovalBatch> {
  const resolved = resolveExchangeDir(exchangeDir);
  const persisted = loadPersistedReadyApprovalBatch(resolved);
  return buildReadyApprovalBatch({
    exchangeDir: resolved,
    hubSlug: persisted?.hubSlug,
    source: persisted?.source ?? 'manual-refresh',
    runsCompleted: persisted?.runsCompleted ?? 1,
    ingestSummary: persisted?.ingestSummary,
    catalog: opts.catalog,
    now: persisted?.generatedAt ? () => persisted.generatedAt : opts.now
  });
}

/**
 * 1-Click Batch Execute:
 * Applies all checked Approve (`accepted`) and Dismiss (`wont-fix`) decisions
 * in one shot, immediately refreshes `discovery-feed.json`, `BATCH_PROMOTION_PLAN.md`,
 * and `ready-approval-batch.json`. Keeps all code edits strictly human-gated.
 */
export async function executeReadyApprovalBatch(
  opts: ExecuteReadyApprovalBatchOptions
): Promise<ExecuteReadyApprovalBatchResult> {
  const exchangeDir = resolveExchangeDir(opts.exchangeDir);
  const nowFn = opts.now ?? (() => new Date().toISOString());

  // Deduplicate decisions by gapId (last write wins)
  const deduped = new Map<string, 'approve' | 'dismiss'>();
  for (const entry of opts.decisions) {
    const gapId = String(entry.gapId ?? '').trim();
    if (!gapId) continue;
    if (entry.decision !== 'approve' && entry.decision !== 'dismiss') continue;
    deduped.set(gapId, entry.decision);
  }

  const ledger = loadGapInbox(exchangeDir);
  const gapById = new Map<string, RuleGapProposal>();
  if (ledger) {
    for (const g of ledger.gaps) {
      gapById.set(g.gapId, g);
    }
  }

  const approvedIds: string[] = [];
  const dismissedIds: string[] = [];
  const skippedIds: string[] = [];

  for (const [gapId, decision] of deduped.entries()) {
    const existing = gapById.get(gapId);
    if (!existing || existing.status !== 'proposed') {
      skippedIds.push(gapId);
      continue;
    }

    if (decision === 'approve') {
      await updateGapStatus({
        gapId,
        status: 'accepted',
        triageRationale: 'Batch-approved via Ready-to-Approve Queue (human-gated build)',
        exchangeDir,
        now: nowFn
      });
      approvedIds.push(gapId);
    } else {
      await updateGapStatus({
        gapId,
        status: 'wont-fix',
        triageRationale: 'Batch-dismissed via Ready-to-Approve Queue (out-of-scope / low-signal)',
        exchangeDir,
        now: nowFn
      });
      dismissedIds.push(gapId);
    }
  }

  // Refresh discovery feed (non-fatal)
  try {
    await buildAndWriteDiscoveryFeed({ exchangeDir });
  } catch {
    // non-fatal feed refresh
  }

  // Immediately refresh BATCH_PROMOTION_PLAN.md (human-gated plan only, never edits source code)
  const planOutDir = opts.outDir ?? path.join(exchangeDir, 'evolution-plan');
  const promotionPlan = await buildGapPromotionBatchPlan({
    exchangeDir,
    outDir: planOutDir,
    writeFiles: true,
    now: nowFn
  });

  // Re-persist ready-approval-batch.json with any remaining proposed items
  const persisted = loadPersistedReadyApprovalBatch(exchangeDir);
  const refreshed = await buildAndWriteReadyApprovalBatch({
    exchangeDir,
    hubSlug: persisted?.hubSlug,
    source: persisted?.source ?? 'manual-refresh',
    runsCompleted: persisted?.runsCompleted ?? 1,
    ingestSummary: persisted?.ingestSummary,
    now: nowFn
  });

  const parts: string[] = [];
  if (approvedIds.length > 0) parts.push(`${approvedIds.length} approved`);
  if (dismissedIds.length > 0) parts.push(`${dismissedIds.length} dismissed`);
  if (skippedIds.length > 0) parts.push(`${skippedIds.length} skipped`);
  const summary =
    parts.length > 0
      ? `Batch executed: ${parts.join(', ')}. BATCH_PROMOTION_PLAN.md refreshed (${promotionPlan.eligibleCount} eligible for build; code edits stay human-gated).`
      : 'No pending gaps were modified.';

  return {
    ok: true,
    approvedIds,
    dismissedIds,
    skippedIds,
    ...(promotionPlan.planMarkdownPath ? { promotionPlanPath: promotionPlan.planMarkdownPath } : {}),
    eligibleForPromotionCount: promotionPlan.eligibleCount,
    remainingProposedCount: refreshed.batch.counts.total,
    summary
  };
}
