import fs from 'node:fs';
import path from 'node:path';
import {
  classifyDiscoveryFeed,
  renderDiscoveryDigestMarkdown,
  type DiscoveryCandidateInput,
  type DiscoveryFeed
} from '../calibration/discoveryClassifier.js';
import { CWE_RULE_TOKENS, type GhsaCweCluster } from '../calibration/ghsaHarvester.js';
import type { MinedBugCluster } from '../calibration/ossBugMiner.js';
import { AUDITOR_PROPRIETARY_REGISTRY } from '../report/sanitization.js';
import { buildRuleCatalog } from './catalog.js';
import { loadGapInbox, loadRuleAliases } from './gapQueue.js';
import type { RuleGapProposal } from './schema.js';

export interface BuildDiscoveryFeedOptions {
  exchangeDir: string;
  ghsaClusters?: readonly GhsaCweCluster[];
  ossClusters?: readonly MinedBugCluster[];
  recallGaps?: readonly RuleGapProposal[];
  nowIso?: string;
}

export function loadDiscoveryFeed(exchangeDir: string): DiscoveryFeed | null {
  const filePath = path.join(exchangeDir, 'discovery-feed.json');
  if (!fs.existsSync(filePath)) return null;
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as DiscoveryFeed;
    if (!parsed || typeof parsed !== 'object' || !Array.isArray(parsed.items)) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function writeDiscoveryFeed(
  exchangeDir: string,
  feed: DiscoveryFeed
): { jsonPath: string; digestPath: string } {
  fs.mkdirSync(exchangeDir, { recursive: true });
  const jsonPath = path.join(exchangeDir, 'discovery-feed.json');
  const digestPath = path.join(exchangeDir, 'DISCOVERY_DIGEST.md');
  fs.writeFileSync(jsonPath, `${JSON.stringify(feed, null, 2)}\n`, 'utf8');
  fs.writeFileSync(digestPath, renderDiscoveryDigestMarkdown(feed), 'utf8');
  return { jsonPath, digestPath };
}

export async function buildAndWriteDiscoveryFeed(
  opts: BuildDiscoveryFeedOptions
): Promise<{ feed: DiscoveryFeed; jsonPath: string; digestPath: string }> {
  const catalog = await buildRuleCatalog({ exchangeDir: opts.exchangeDir });
  const aliasLedger = loadRuleAliases(opts.exchangeDir);
  const gapInbox = loadGapInbox(opts.exchangeDir);
  const existingFeed = loadDiscoveryFeed(opts.exchangeDir);

  const aliasTokens = new Set<string>();
  for (const a of aliasLedger?.mappings ?? []) {
    aliasTokens.add(a.alias.toLowerCase());
    aliasTokens.add(a.ruleFamily.toLowerCase());
    aliasTokens.add(a.ruleId.toLowerCase());
  }

  const inputs: DiscoveryCandidateInput[] = [];
  const byId = new Map<string, DiscoveryCandidateInput>();
  const byGhsaCwe = new Map<string, DiscoveryCandidateInput>();
  const byOssPattern = new Map<string, DiscoveryCandidateInput>();
  const SEV_ORDER: Record<DiscoveryCandidateInput['severity'], number> = { P0: 0, P1: 1, P2: 2 };

  const extractGhsaCweKey = (item: DiscoveryCandidateInput): string | undefined => {
    if (item.sourceKind !== 'ghsa-cluster') return undefined;
    const explicit = item.cweId?.trim().toUpperCase();
    if (explicit && /^CWE-\d+$/.test(explicit)) return explicit;
    const idMatch = /^ghsa-(?:gap-)?(cwe-\d+)$/i.exec(item.id.trim());
    return idMatch?.[1]?.toUpperCase();
  };

  const extractOssPatternKey = (item: DiscoveryCandidateInput): string | undefined => {
    if (item.sourceKind !== 'oss-commit-pattern') return undefined;
    const idMatch = /^oss-(?:gap-)?(.+)$/i.exec(item.id.trim());
    return idMatch?.[1] ? idMatch[1].toLowerCase() : undefined;
  };

  const mergeIntoExisting = (existing: DiscoveryCandidateInput, incoming: DiscoveryCandidateInput) => {
    existing.count = Math.max(existing.count, incoming.count);
    if (SEV_ORDER[incoming.severity] < SEV_ORDER[existing.severity]) {
      existing.severity = incoming.severity;
    }
    if (incoming.coveredByRuleIds?.length) {
      existing.coveredByRuleIds = [...new Set([...(existing.coveredByRuleIds ?? []), ...incoming.coveredByRuleIds])];
    }
    if (incoming.coveredByAuditorIds?.length) {
      existing.coveredByAuditorIds = [...new Set([...(existing.coveredByAuditorIds ?? []), ...incoming.coveredByAuditorIds])];
    }
    if (incoming.evidenceBadges?.length) {
      existing.evidenceBadges = [...new Set([...(existing.evidenceBadges ?? []), ...incoming.evidenceBadges])];
    }
    if (!existing.status && incoming.status) {
      existing.status = incoming.status;
    }
  };

  const pushUnique = (rawItem: DiscoveryCandidateInput) => {
    const ghsaCwe = extractGhsaCweKey(rawItem);
    const ossKey = !ghsaCwe ? extractOssPatternKey(rawItem) : undefined;
    const item: DiscoveryCandidateInput = ghsaCwe
      ? {
          ...rawItem,
          id: `ghsa-${ghsaCwe.toLowerCase()}`,
          cweId: ghsaCwe
        }
      : ossKey
        ? {
            ...rawItem,
            id: `oss-${ossKey}`
          }
        : { ...rawItem };

    if (ghsaCwe) {
      const existingCwe = byGhsaCwe.get(ghsaCwe);
      if (existingCwe) {
        mergeIntoExisting(existingCwe, item);
        return;
      }
      byGhsaCwe.set(ghsaCwe, item);
    }

    if (ossKey) {
      const existingOss = byOssPattern.get(ossKey);
      if (existingOss) {
        mergeIntoExisting(existingOss, item);
        return;
      }
      byOssPattern.set(ossKey, item);
    }

    const existingId = byId.get(item.id);
    if (existingId) {
      mergeIntoExisting(existingId, item);
      return;
    }
    byId.set(item.id, item);
    inputs.push(item);
  };

  for (const cluster of opts.ghsaClusters ?? []) {
    if (cluster.cweId === 'CWE-UNCLASSIFIED') continue;
    pushUnique({
      id: `ghsa-${cluster.cweId.toLowerCase()}`,
      sourceKind: 'ghsa-cluster',
      sourceId: cluster.cweId,
      title: `GHSA cluster: ${cluster.cweId}`,
      summary: cluster.sampleSummary,
      cweId: cluster.cweId,
      ruleFamily: `ghsa-${cluster.cweId.toLowerCase()}`,
      severity: cluster.count >= 3 ? 'P0' : 'P1',
      count: cluster.count,
      coveredByRuleIds: cluster.matchedRuleIds,
      evidenceBadges: [cluster.cweId, ...cluster.sampleAdvisoryIds.slice(0, 2)],
      discoveredAt: opts.nowIso
    });
  }

  for (const cluster of opts.ossClusters ?? []) {
    pushUnique({
      id: `oss-${cluster.patternId}`,
      sourceKind: 'oss-commit-pattern',
      sourceId: cluster.patternId,
      title: cluster.title,
      summary: cluster.genericPattern,
      ruleFamily: cluster.ruleFamily,
      severity: cluster.severity,
      count: Math.max(1, cluster.commitCount),
      suggestedRuleId: cluster.suggestedRuleId,
      evidenceBadges: [`${cluster.reposMatched} repo(s)`, `${cluster.commitCount} commit(s)`],
      discoveredAt: opts.nowIso
    });
  }

  for (const gap of [...(opts.recallGaps ?? []), ...(gapInbox?.gaps ?? [])]) {
    const cweMatch = /\b(CWE-\d+)\b/i.exec(`${gap.title} ${gap.ruleFamily} ${gap.gapId}`);
    const sourceKind = gap.sourceTool.includes('ghsa')
      ? 'ghsa-cluster'
      : gap.sourceTool.includes('oss') || gap.sourceTool.includes('quarry')
        ? 'oss-commit-pattern'
        : gap.sourceTool.includes('lab')
          ? 'weldlab-recall-gap'
          : 'weldrelay-gap-proposal';
    pushUnique({
      id: gap.gapId,
      sourceKind,
      sourceId: gap.gapId,
      title: gap.title,
      summary: gap.genericPattern,
      ruleFamily: gap.ruleFamily,
      severity: gap.severity,
      count: Math.max(1, gap.seenCount),
      cweId: cweMatch?.[1]?.toUpperCase(),
      suggestedRuleId: gap.suggestedRuleId,
      evidenceBadges: [gap.sourceTool, ...(gap.seenCount > 1 ? [`×${gap.seenCount}`] : [])],
      status: gap.status,
      discoveredAt: gap.discoveredAt,
      whyMissed: gap.whyMissed,
      generalizable: gap.generalizable
    });
  }

  // Preserve and merge previously harvested GHSA and OSS clusters so `discovery:classify`
  // or single-source runs never overwrite existing clusters in discovery-feed.json.
  for (const prev of existingFeed?.items ?? []) {
    if (prev.sourceKind !== 'ghsa-cluster' && prev.sourceKind !== 'oss-commit-pattern') {
      continue;
    }
    pushUnique({
      id: prev.id,
      sourceKind: prev.sourceKind,
      sourceId: prev.sourceId,
      title: prev.title,
      summary: prev.sanitizedSummary,
      ruleFamily: prev.ruleFamily,
      severity: prev.severity,
      count: Math.max(1, prev.count),
      ...(prev.cweId ? { cweId: prev.cweId } : {}),
      ...(prev.suggestedBugClasses?.[0] ? { suggestedRuleId: prev.suggestedBugClasses[0] } : {}),
      ...(prev.coveringAuditorIds?.length ? { coveredByAuditorIds: prev.coveringAuditorIds } : {}),
      evidenceBadges: prev.evidenceBadges,
      ...(prev.status ? { status: prev.status } : {}),
      ...(prev.discoveredAt ? { discoveredAt: prev.discoveredAt } : {})
    });
  }

  const catalogRuleIds = catalog.map((e) => {
    const m = /^((?:Arc|Weld)[A-Z][A-Za-z0-9]*)\s+[—-]/.exec((e.description ?? '').trim());
    const propName = m?.[1];
    const auditorId = propName
      ? Object.entries(AUDITOR_PROPRIETARY_REGISTRY).find(([, meta]) => meta.name === propName)?.[0]
      : undefined;
    return {
      ruleId: e.ruleId,
      ruleFamily: e.ruleFamily,
      ...(auditorId ? { auditorId } : {})
    };
  });

  const feed = classifyDiscoveryFeed(
    inputs,
    {
      catalogRuleIds,
      aliasTokens,
      cweRuleTokens: CWE_RULE_TOKENS
    },
    opts.nowIso
  );

  const { jsonPath, digestPath } = writeDiscoveryFeed(opts.exchangeDir, feed);
  return { feed, jsonPath, digestPath };
}
