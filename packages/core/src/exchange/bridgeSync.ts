import fs from 'node:fs';
import path from 'node:path';
import type { DiscoveryFeed } from '../calibration/discoveryClassifier.js';
import { buildAndWriteDiscoveryFeed } from './discoveryFeed.js';
import { ingestFalsePositives, syncFpBacklog } from './fpQueue.js';
import { ingestGapProposals, resolveExchangeDir } from './gapQueue.js';

export interface DiscoveredBridgePackets {
  gapFiles: string[];
  fpFiles: string[];
}

export interface BridgePartnersConfig {
  partnerRepos: string[];
  bridgeDirs: string[];
}

export interface BridgeKnowledgePassOptions {
  exchangeDir?: string;
  sources?: readonly string[];
  repoRoot?: string;
  now?: () => string;
}

export interface BridgeKnowledgePassResult {
  ok: boolean;
  status: 'COMPLETED' | 'NO_PARTNERS';
  ranAt: string;
  durationMs: number;
  exchangeDir: string;
  sourcesScanned: string[];
  gaps: {
    filesScanned: number;
    totalReceived: number;
    ingestedNew: number;
    mergedExisting: number;
    aliasedToCatalog: number;
    ignoredAlreadyClosed: number;
    skippedCount: number;
  };
  fps: {
    filesScanned: number;
    totalReceived: number;
    ingestedNew: number;
    mergedExisting: number;
    ignoredAlreadyClosed: number;
    skippedCount: number;
    openCount: number;
    closedCount: number;
    totalInInbox: number;
  };
  discoverySummary: DiscoveryFeed['summary'];
  warnings: string[];
  outputLines: string[];
  feed: DiscoveryFeed;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Accepts bare arrays `[...]`, `{ proposals: [...] }`, or `{ gaps: [...] }`
 * (matching both `audit-exchange/v1` exporters and Reality War harvesters).
 */
export function extractProposalsFromPayload(parsed: unknown, sourceLabel = 'payload'): unknown[] {
  if (Array.isArray(parsed)) {
    return parsed;
  }
  if (isPlainObject(parsed)) {
    if (Array.isArray(parsed.proposals)) {
      return parsed.proposals;
    }
    if (Array.isArray(parsed.gaps)) {
      return parsed.gaps;
    }
  }
  throw new Error(
    `Invalid gap proposals payload in "${sourceLabel}": expected a JSON array or an object with a "proposals" or "gaps" array.`
  );
}

/**
 * Accepts bare arrays `[...]`, `{ fps: [...] }`, `{ falsePositives: [...] }`, or `{ proposals: [...] }`.
 */
export function extractFalsePositivesFromPayload(parsed: unknown, sourceLabel = 'payload'): unknown[] {
  if (Array.isArray(parsed)) {
    return parsed;
  }
  if (isPlainObject(parsed)) {
    if (Array.isArray(parsed.fps)) {
      return parsed.fps;
    }
    if (Array.isArray(parsed.falsePositives)) {
      return parsed.falsePositives;
    }
    if (Array.isArray(parsed.proposals)) {
      return parsed.proposals;
    }
  }
  throw new Error(
    `Invalid false-positive payload in "${sourceLabel}": expected a JSON array or an object with an "fps", "falsePositives", or "proposals" array.`
  );
}

/**
 * Discovers `outgoing-*.json` packet files in a bridge directory (or a single file path),
 * ignoring `incoming-*`, `siphon-*`, and non-JSON files.
 */
export function discoverBridgePacketFiles(sourcePath: string): DiscoveredBridgePackets {
  const resolved = path.resolve(sourcePath);
  if (!fs.existsSync(resolved)) {
    return { gapFiles: [], fpFiles: [] };
  }
  const stat = fs.statSync(resolved);
  if (stat.isFile()) {
    const base = path.basename(resolved).toLowerCase();
    if (!base.endsWith('.json')) return { gapFiles: [], fpFiles: [] };
    if (base.startsWith('outgoing-fp-')) {
      return { gapFiles: [], fpFiles: [resolved] };
    }
    return { gapFiles: [resolved], fpFiles: [] };
  }
  if (!stat.isDirectory()) {
    return { gapFiles: [], fpFiles: [] };
  }

  const gapFiles: string[] = [];
  const fpFiles: string[] = [];
  const entries = fs.readdirSync(resolved, { withFileTypes: true });
  for (const entry of entries) {
    if (!entry.isFile()) continue;
    const lower = entry.name.toLowerCase();
    if (!lower.endsWith('.json')) continue;
    if (lower.startsWith('incoming-') || lower.startsWith('siphon-')) continue;
    if (!lower.startsWith('outgoing-')) continue;
    const full = path.join(resolved, entry.name);
    if (lower.startsWith('outgoing-fp-')) {
      fpFiles.push(full);
    } else {
      gapFiles.push(full);
    }
  }

  gapFiles.sort((a, b) => a.localeCompare(b));
  fpFiles.sort((a, b) => a.localeCompare(b));
  return { gapFiles, fpFiles };
}

/**
 * Reads optional git-ignored `.bridge-partners.json` and/or `PRODWELD_BRIDGE_PARTNERS` env var.
 * Returns only existing paths on disk; zero hardcoded personal paths are stored in source control.
 */
export function readLocalBridgePartnersConfig(repoRoot: string): BridgePartnersConfig {
  const partnerRepos = new Set<string>();
  const bridgeDirs = new Set<string>();

  const addCandidate = (rawPath: string, kind: 'repo' | 'bridge'): void => {
    const trimmed = rawPath.trim();
    if (!trimmed) return;
    const resolved = path.resolve(trimmed);
    if (!fs.existsSync(resolved)) return;
    if (kind === 'repo') {
      partnerRepos.add(resolved);
      const bridgeSub = path.join(resolved, 'reports', 'audit-bridge');
      if (fs.existsSync(bridgeSub) && fs.statSync(bridgeSub).isDirectory()) {
        bridgeDirs.add(bridgeSub);
      }
    } else {
      bridgeDirs.add(resolved);
    }
  };

  const configPath = path.join(path.resolve(repoRoot), '.bridge-partners.json');
  if (fs.existsSync(configPath) && fs.statSync(configPath).isFile()) {
    try {
      const parsed: unknown = JSON.parse(fs.readFileSync(configPath, 'utf8'));
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          if (typeof item === 'string') addCandidate(item, 'bridge');
        }
      } else if (isPlainObject(parsed)) {
        if (Array.isArray(parsed.bridgeDirs)) {
          for (const item of parsed.bridgeDirs) {
            if (typeof item === 'string') addCandidate(item, 'bridge');
          }
        }
        if (Array.isArray(parsed.partnerRepos)) {
          for (const item of parsed.partnerRepos) {
            if (typeof item === 'string') addCandidate(item, 'repo');
          }
        }
      }
    } catch {
      // Malformed optional local config fails soft with empty list
    }
  }

  const envRaw = process.env.PRODWELD_BRIDGE_PARTNERS ?? '';
  if (envRaw.trim().length > 0) {
    for (const part of envRaw.split(/[;,]/)) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      const resolved = path.resolve(trimmed);
      if (!fs.existsSync(resolved)) continue;
      const nested = path.join(resolved, 'reports', 'audit-bridge');
      if (fs.existsSync(nested) && fs.statSync(nested).isDirectory()) {
        addCandidate(resolved, 'repo');
      } else {
        addCandidate(resolved, 'bridge');
      }
    }
  }

  return {
    partnerRepos: [...partnerRepos].sort((a, b) => a.localeCompare(b)),
    bridgeDirs: [...bridgeDirs].sort((a, b) => a.localeCompare(b))
  };
}

export function syncFpBacklogMarkdown(exchangeDir: string): {
  total: number;
  openCount: number;
  closedCount: number;
  backlogPath: string;
} {
  const res = syncFpBacklog(exchangeDir);
  return {
    total: res.total,
    openCount: res.openCount,
    closedCount: res.closedCount,
    backlogPath: res.backlogPath
  };
}

function readJsonFileSafe(filePath: string): unknown {
  const raw = fs.readFileSync(filePath, 'utf8');
  return JSON.parse(raw);
}

/**
 * Runs a fast, strictly source-read-only bidirectional knowledge pass:
 * 1. Sweeps all `outgoing-*.json` gap packets and `outgoing-fp-*.json` FP packets from configured partners.
 * 2. Regenerates `FP_BACKLOG.md` so it never drifts from `fp-inbox.json`.
 * 3. Rebuilds `discovery-feed.json` and `DISCOVERY_DIGEST.md`.
 */
export async function runBridgeKnowledgePass(
  options: BridgeKnowledgePassOptions = {}
): Promise<BridgeKnowledgePassResult> {
  const startedAt = Date.now();
  const now = options.now ?? (() => new Date().toISOString());
  const ranAt = now();
  const exchangeDir = resolveExchangeDir(options.exchangeDir);
  const repoRoot = path.resolve(options.repoRoot ?? process.cwd());

  const resolvedSources: string[] = [];
  if (options.sources && options.sources.length > 0) {
    for (const s of options.sources) {
      const trimmed = s.trim();
      if (trimmed) resolvedSources.push(path.resolve(trimmed));
    }
  } else {
    const cfg = readLocalBridgePartnersConfig(repoRoot);
    resolvedSources.push(...cfg.bridgeDirs);
  }

  const seenGapFiles = new Set<string>();
  const seenFpFiles = new Set<string>();
  const scannedSources = new Set<string>();
  for (const src of resolvedSources) {
    if (!fs.existsSync(src)) continue;
    scannedSources.add(src);
    const found = discoverBridgePacketFiles(src);
    for (const f of found.gapFiles) seenGapFiles.add(f);
    for (const f of found.fpFiles) seenFpFiles.add(f);
  }

  const gapFiles = [...seenGapFiles].sort((a, b) => a.localeCompare(b));
  const fpFiles = [...seenFpFiles].sort((a, b) => a.localeCompare(b));
  const warnings: string[] = [];

  const gapTotals = {
    filesScanned: gapFiles.length,
    totalReceived: 0,
    ingestedNew: 0,
    mergedExisting: 0,
    aliasedToCatalog: 0,
    ignoredAlreadyClosed: 0,
    skippedCount: 0
  };

  for (const filePath of gapFiles) {
    try {
      const parsed = readJsonFileSafe(filePath);
      const proposals = extractProposalsFromPayload(parsed, filePath);
      if (proposals.length === 0) continue;
      const res = await ingestGapProposals({ proposals, exchangeDir, now });
      gapTotals.totalReceived += res.totalReceived;
      gapTotals.ingestedNew += res.ingestedNew;
      gapTotals.mergedExisting += res.mergedExisting;
      gapTotals.aliasedToCatalog += res.aliasedToCatalog;
      gapTotals.ignoredAlreadyClosed += res.ignoredAlreadyClosed;
      gapTotals.skippedCount += res.skippedCount;
      warnings.push(...res.warnings);
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      warnings.push(`[BridgeSync WARN] Skipped gap packet "${path.basename(filePath)}": ${detail}`);
      gapTotals.skippedCount += 1;
    }
  }

  const fpTotals = {
    filesScanned: fpFiles.length,
    totalReceived: 0,
    ingestedNew: 0,
    mergedExisting: 0,
    ignoredAlreadyClosed: 0,
    skippedCount: 0,
    openCount: 0,
    closedCount: 0,
    totalInInbox: 0
  };

  for (const filePath of fpFiles) {
    try {
      const parsed = readJsonFileSafe(filePath);
      const proposals = extractFalsePositivesFromPayload(parsed, filePath);
      if (proposals.length === 0) continue;
      const res = ingestFalsePositives({ proposals, exchangeDir, now });
      fpTotals.totalReceived += res.totalReceived;
      fpTotals.ingestedNew += res.ingestedNew;
      fpTotals.mergedExisting += res.mergedExisting;
      fpTotals.ignoredAlreadyClosed += res.ignoredAlreadyClosed;
      fpTotals.skippedCount += res.skippedCount;
      warnings.push(...res.warnings);
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      warnings.push(`[BridgeSync WARN] Skipped FP packet "${path.basename(filePath)}": ${detail}`);
      fpTotals.skippedCount += 1;
    }
  }

  const fpSync = syncFpBacklogMarkdown(exchangeDir);
  fpTotals.openCount = fpSync.openCount;
  fpTotals.closedCount = fpSync.closedCount;
  fpTotals.totalInInbox = fpSync.total;

  const classified = await buildAndWriteDiscoveryFeed({
    exchangeDir,
    nowIso: ranAt
  });

  const status: 'COMPLETED' | 'NO_PARTNERS' =
    scannedSources.size === 0 ? 'NO_PARTNERS' : 'COMPLETED';
  const durationMs = Math.max(1, Date.now() - startedAt);

  const outputLines: string[] = [];
  if (status === 'NO_PARTNERS') {
    outputLines.push(
      'No partner bridge directories configured (add git-ignored .bridge-partners.json or PRODWELD_BRIDGE_PARTNERS).'
    );
  } else {
    outputLines.push(
      `Bridge Gap Sweep: ${gapTotals.filesScanned} file(s) scanned, ${gapTotals.totalReceived} received (new=${gapTotals.ingestedNew}, merged=${gapTotals.mergedExisting}, aliased=${gapTotals.aliasedToCatalog}, closed=${gapTotals.ignoredAlreadyClosed}, skipped=${gapTotals.skippedCount}).`
    );
    outputLines.push(
      `Bridge FP Sweep: ${fpTotals.filesScanned} file(s) scanned, ${fpTotals.totalReceived} received (new=${fpTotals.ingestedNew}, merged=${fpTotals.mergedExisting}).`
    );
  }
  outputLines.push(
    `FP Backlog synced: ${fpTotals.totalInInbox} total (${fpTotals.openCount} open, ${fpTotals.closedCount} closed).`
  );
  outputLines.push(
    `Discovery Digest refreshed: ${classified.feed.summary.total} item(s) — ${classified.feed.summary.newAuditorCandidates} new, ${classified.feed.summary.existingAuditorUpgrades} upgrade, ${classified.feed.summary.alreadyCoveredAliases} covered, ${classified.feed.summary.outOfScopeNoise} noise.`
  );

  return {
    ok: true,
    status,
    ranAt,
    durationMs,
    exchangeDir,
    sourcesScanned: [...scannedSources],
    gaps: gapTotals,
    fps: fpTotals,
    discoverySummary: classified.feed.summary,
    warnings,
    outputLines,
    feed: classified.feed
  };
}
