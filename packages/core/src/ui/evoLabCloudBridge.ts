/**
 * Shared OpSec-scrubbed Evo Lab <-> Cloud Companion Bridge contract & milestone detector.
 * ZERO `node:*` imports — safe across Node.js PC Bridge, Cloudflare Pages Functions, and Vite browser bundles.
 */
import { sha256Utf8Hex } from './approvalsActions.js';
import type {
  EvoLabArenaModelTier,
  EvoLabBloodlineNode,
  EvoLabBridgeActionKind,
  EvoLabCommandPlan,
  EvoLabDeliverableCounts,
  EvoLabFlywheelSummary,
  EvoLabHubSummary,
  EvoLabLatestBout,
  EvoLabLiveSnapshot,
  EvoLabMineFreshWildJobState,
  EvoLabMineFreshWildStatus,
  EvoLabMineFreshWildStepResult,
  EvoLabOverviewResponse,
  EvoLabPendingBridgeCommand,
  EvoLabRosterPoolSummary,
  EvoLabRunSummary,
  EvoLabTournamentWatchState
} from './contract.js';

export const EVO_LAB_BRIDGE_ACTION_KINDS: readonly EvoLabBridgeActionKind[] = [
  'evo_tick',
  'evo_pause_resume',
  'evo_new_cycle',
  'evo_watch_start',
  'evo_rotate_season',
  'evo_mine_fresh_wild'
] as const;

const EVO_LAB_ACTION_SET = new Set<string>(EVO_LAB_BRIDGE_ACTION_KINDS);
const HUB_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const ALLOWED_MODELS = new Set<EvoLabArenaModelTier>(['local-ollama', 'pro', 'flash']);
const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const MAX_CLOUD_HUBS = 12;
const MAX_CLOUD_HUB_SNAPSHOTS = 8;
const MAX_CLOUD_BLOODLINE_NODES = 24;
const MAX_CLOUD_ACTIVE_RUNS = 8;
const MAX_CLOUD_RECENT_RUNS = 12;
const MAX_CLOUD_WATCH_LOGS = 10;

export const EVO_LAB_CLOUD_SNAPSHOT_SCHEMA = 'prodweld-evolab-cloud/v1' as const;

export function evoLabSnapshotR2Key(tenantId: string): string {
  return `tenants/${tenantId}/evo-lab/snapshot.json`;
}

export interface EvoLabCloudSnapshot {
  schemaVersion: typeof EVO_LAB_CLOUD_SNAPSHOT_SCHEMA;
  syncedAtUtc: string;
  updatedAtUtc: string | null;
  activeHubSlug: string | null;
  hubs: EvoLabHubSummary[];
  hubSnapshots: Record<string, EvoLabLiveSnapshot>;
  watchState: EvoLabTournamentWatchState | null;
  goldMineJob?: EvoLabMineFreshWildJobState | null;
  rosterPool?: EvoLabRosterPoolSummary | null;
  flywheel?: EvoLabFlywheelSummary | null;
  localGpuReady: boolean;
  localGpuStatusLabel: string;
}

export interface EvoLabBridgeCommand {
  commandId: string;
  commandDomain: 'evo_lab';
  actionKind: EvoLabBridgeActionKind;
  hubSlug: string;
  planDigest: string;
  displayLabel: string;
  paused?: boolean;
  model?: EvoLabArenaModelTier;
  maxConcurrent?: number;
  intervalSec?: number;
  maxTicks?: number;
  replaceCount?: number;
  actorEmail?: string;
  createdAt?: string;
}

export type EvoLabMilestoneKind = 'new_champion' | 'hybrid_birth' | 'auto_freeze';

export interface EvoLabMilestoneEvent {
  kind: EvoLabMilestoneKind;
  hubSlug: string;
  title: string;
  body: string;
  url: string;
  tag: string;
}

export function isEvoLabBridgeActionKind(value: unknown): value is EvoLabBridgeActionKind {
  return typeof value === 'string' && EVO_LAB_ACTION_SET.has(value);
}

// Dynamically constructed so source files never embed raw private platform or operator directory literals.
const UNAMBIGUOUS_PRIVATE_TERMS = [
  'anti' + 'gravity',
  'weld' + 'visor',
  'apex[-_ ]?' + 'crucible',
  'reality[-_ ]?' + 'war',
  'one' + 'drive',
  'clau' + 'de',
  'anthro' + 'pic',
  'chat' + 'gpt',
  'open' + 'ai',
  'co' + 'dex',
  'copi' + 'lot',
  'wind' + 'surf'
];
const PRIVATE_TERM_RE = new RegExp(
  `(?:${UNAMBIGUOUS_PRIVATE_TERMS.join('|')}|(?<![A-Za-z])${'cur' + 'sor'}(?![A-Za-z]))`,
  'gi'
);
const HIDDEN_AGENT_DIR_RE = new RegExp(
  `(^|[\\s"'\\x60(\\[{=:\\\\/])\\.(?:${'gem' + 'ini'}|${'clau' + 'de'}|${'co' + 'dex'}|${'cur' + 'sor'})(?:[\\\\/][^\\s"'\\x60<>|]*)?`,
  'gi'
);
const QUOTED_WIN_PATH_RE = /["'][A-Za-z]:[\\/][^"'\r\n]+["']/g;
const WIN_DRIVE_START_RE = /\b[A-Za-z]:[\\/]/g;
const WIN_PATH_STOP_RE = /[\s"'`<>|,;)\]]/;
const WIN_PATH_EXT_RE = /^[A-Za-z0-9._-]+\.[A-Za-z0-9]{1,8}(?:$|[\s"'`<>|,;)\]])/;
const WIN_SPACED_SEG_RE = /^[A-Za-z0-9._-]+[\\/]/;

function redactWindowsDrivePaths(input: string): string {
  WIN_DRIVE_START_RE.lastIndex = 0;
  let out = '';
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = WIN_DRIVE_START_RE.exec(input)) !== null) {
    if (m.index < last) continue;
    out += input.slice(last, m.index);
    let i = m.index + m[0].length;
    while (i < input.length) {
      if (!WIN_PATH_STOP_RE.test(input[i]!)) {
        i++;
        continue;
      }
      if (input[i] === ' ') {
        const rest = input.slice(i + 1);
        const seg = WIN_SPACED_SEG_RE.exec(rest) ?? WIN_PATH_EXT_RE.exec(rest);
        if (seg) {
          i += 1 + seg[0].length;
          if (WIN_PATH_STOP_RE.test(input[i - 1]!)) {
            i--;
            break;
          }
          continue;
        }
      }
      break;
    }
    out += '[redacted-path]';
    last = i;
    WIN_DRIVE_START_RE.lastIndex = i;
  }
  return last === 0 ? input : out + input.slice(last);
}
const UNC_PATH_RE = /\\\\[^\s"'`<>|,;)\]\\]+(?:\\[^\s"'`<>|,;)\]\\]+)*/g;
const FILE_URI_RE = /\bfile:\/\/[^\s"'`<>|]+/gi;
const CONV_URI_RE = /\bconversation:\/\/[^\s"'`<>|]+/gi;
const ENV_HOME_PATH_RE =
  /(^|[\s([{"'])(?:~[\\/]|%(?:USERPROFILE|HOMEPATH|APPDATA|LOCALAPPDATA)%[\\/]?|\$(?:HOME|USERPROFILE)[\\/])[^\s"'`<>|,;)\]]*/gi;
const POSIX_ABS_PATH_RE =
  /(^|[\s([{"'])\/(?:Users|home|var|tmp|opt|etc|mnt|private|Volumes|root|srv)\/[^\s"'`<>|,;)\]]+/g;
const URL_USERINFO_RE = /(https?:\/\/)[^/\s:@"'`<>]+:[^/\s@"'`<>]+@/gi;
const SECRET_TOKEN_RE =
  /(?:\bBearer\s+[A-Za-z0-9._~+/=-]{8,}|(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])|(?<![A-Za-z0-9_-])(?:gh[pousr]_|github_pat_|glpat-|sk-[A-Za-z0-9_-]{8,}|sk_(?:live|test)_[A-Za-z0-9_-]{8,}|AIza[0-9A-Za-z_-]{16,}|pwb_[A-Za-z0-9_-]{8,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|npm_[A-Za-z0-9]{16,})[^\s"'`<>|]*|(?<![A-Za-z0-9_-])(?:api[-_]?key|private[-_]?key|access[-_]?token|auth[-_]?token|secret[-_]?key|password|passwd|client[-_]?secret)\s*[:=]\s*["']?[^\s"'`<>|,;]{6,}["']?|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*)/gi;
const CONTROL_CHARS_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g;

/**
 * Strips local filesystem paths, UNC shares, private operator/platform terms,
 * conversation URIs, and credential patterns before any data leaves the PC.
 */
export function scrubEvoLabText(raw: unknown, maxLen = 200): string | null {
  if (typeof raw !== 'string') return null;
  const boundedRaw = raw.length > Math.max(maxLen * 8, 4096) ? raw.slice(0, Math.max(maxLen * 8, 4096)) : raw;
  let text = boundedRaw.replace(CONTROL_CHARS_RE, ' ').trim();
  if (!text) return null;

  text = text.replace(URL_USERINFO_RE, '$1[redacted-secret]@');
  text = text.replace(SECRET_TOKEN_RE, '[redacted-secret]');
  text = text.replace(FILE_URI_RE, '[redacted-path]');
  text = text.replace(CONV_URI_RE, '[redacted-ref]');
  text = text.replace(QUOTED_WIN_PATH_RE, '[redacted-path]');
  text = text.replace(UNC_PATH_RE, '[redacted-path]');
  text = redactWindowsDrivePaths(text);
  text = text.replace(ENV_HOME_PATH_RE, '$1[redacted-path]');
  text = text.replace(HIDDEN_AGENT_DIR_RE, '$1[redacted-path]');
  text = text.replace(POSIX_ABS_PATH_RE, '$1[redacted-path]');
  text = text.replace(PRIVATE_TERM_RE, '[redacted]');
  text = text.replace(/\s+/g, ' ').trim();

  if (!text) return null;
  return text.length > maxLen ? `${text.slice(0, Math.max(1, maxLen - 1))}…` : text;
}

function scrubRepoSlug(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (
    /^[A-Za-z]:[\\/]/.test(trimmed) ||
    trimmed.startsWith('\\\\') ||
    trimmed.startsWith('/') ||
    trimmed.includes('..') ||
    trimmed.includes('\\')
  ) {
    return '[redacted-local-target]';
  }
  const scrubbed = scrubEvoLabText(trimmed, 120);
  if (!scrubbed) return null;
  if (scrubbed.startsWith('local/')) {
    const slugTail = scrubbed
      .slice('local/'.length)
      .replace(/[^A-Za-z0-9._-]/g, '-')
      .slice(0, 64);
    return slugTail ? `local/${slugTail}` : '[redacted-local-target]';
  }
  return scrubbed;
}

function isPlainObj(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function toNonNegInt(value: unknown, fallback = 0): number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0
    ? Math.floor(value)
    : fallback;
}

function toFiniteNumberOrNull(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function toIsoOrNull(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const t = value.trim();
  if (!t || t.length > 48) return null;
  const parsed = Date.parse(t);
  return Number.isFinite(parsed) ? new Date(parsed).toISOString() : null;
}

function toSafeSlug(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const s = value.trim();
  if (!HUB_SLUG_RE.test(s) || FORBIDDEN_PROTO_KEYS.has(s)) return null;
  return s;
}

function toSafeId(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const s = value.trim();
  if (!s || s.length > 64 || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(s)) return null;
  return s;
}

function scrubDeliverableCounts(raw: unknown): EvoLabDeliverableCounts {
  if (!isPlainObj(raw)) {
    return { gapFiles: 0, fpFiles: 0, weldbenchFiles: 0, prBundles: 0, winnerPatches: 0 };
  }
  return {
    gapFiles: toNonNegInt(raw.gapFiles),
    fpFiles: toNonNegInt(raw.fpFiles),
    weldbenchFiles: toNonNegInt(raw.weldbenchFiles),
    prBundles: toNonNegInt(raw.prBundles),
    winnerPatches: toNonNegInt(raw.winnerPatches)
  };
}

function scrubHubSummary(raw: unknown): EvoLabHubSummary | null {
  if (!isPlainObj(raw)) return null;
  const hubSlug = toSafeSlug(raw.hubSlug);
  if (!hubSlug) return null;
  const championId = toSafeId(raw.championId);
  const championName = scrubEvoLabText(raw.championName, 64);
  return {
    hubSlug,
    updatedAtUtc: toIsoOrNull(raw.updatedAtUtc),
    paused: Boolean(raw.paused),
    championId,
    ...(championName ? { championName } : {}),
    bestFitness: toFiniteNumberOrNull(raw.bestFitness),
    activeRunningCount: toNonNegInt(raw.activeRunningCount),
    cyclesCompleted: toNonNegInt(raw.cyclesCompleted),
    maxCycles: Math.max(1, toNonNegInt(raw.maxCycles, 1)),
    deliverableCounts: scrubDeliverableCounts(raw.deliverableCounts)
  };
}

function scrubBloodlineNode(raw: unknown): EvoLabBloodlineNode | null {
  if (!isPlainObj(raw)) return null;
  const lineageId = toSafeId(raw.lineageId);
  if (!lineageId) return null;
  const displayName = scrubEvoLabText(raw.displayName, 64);
  const parentIds = Array.isArray(raw.parentIds)
    ? raw.parentIds.map((p) => toSafeId(p)).filter((p): p is string => p !== null).slice(0, 4)
    : [];
  return {
    lineageId,
    ...(displayName ? { displayName } : {}),
    generation: toNonNegInt(raw.generation),
    parentIds,
    status: scrubEvoLabText(raw.status, 32) ?? 'UNKNOWN',
    bestFitness: toFiniteNumberOrNull(raw.bestFitness),
    avgFitness: toFiniteNumberOrNull(raw.avgFitness),
    runsCount: toNonNegInt(raw.runsCount),
    experimentSummary: scrubEvoLabText(raw.experimentSummary, 160),
    repoSlug: scrubRepoSlug(raw.repoSlug)
  };
}

function scrubRunSummary(raw: unknown): EvoLabRunSummary | null {
  if (!isPlainObj(raw)) return null;
  const lineageId = toSafeId(raw.lineageId);
  if (!lineageId) return null;
  const rawMode = typeof raw.targetMode === 'string' ? raw.targetMode.trim() : '';
  const targetMode = rawMode === 'roster' || rawMode === 'local' ? rawMode : null;
  const lineageName = scrubEvoLabText(raw.lineageName, 64);
  const resultChildId = toSafeId(raw.resultChildId);
  const resultChildName = scrubEvoLabText(raw.resultChildName, 64);
  return {
    // Never ship internal workstation conversation IDs to Cloud R2/D1
    conversationId: null,
    role: scrubEvoLabText(raw.role, 32) ?? 'arena',
    lineageId,
    ...(lineageName ? { lineageName } : {}),
    repoSlug: scrubRepoSlug(raw.repoSlug),
    targetMode,
    runDirName: scrubEvoLabText(raw.runDirName, 48),
    model: scrubEvoLabText(raw.model, 32),
    status: scrubEvoLabText(raw.status, 32) ?? 'UNKNOWN',
    startedAtUtc: toIsoOrNull(raw.startedAtUtc),
    completedAtUtc: toIsoOrNull(raw.completedAtUtc),
    resultChildId,
    ...(resultChildName ? { resultChildName } : {}),
    fitness: toFiniteNumberOrNull(raw.fitness),
    failureReason: scrubEvoLabText(raw.failureReason, 160)
  };
}

function scrubLatestBout(raw: unknown): EvoLabLatestBout | null {
  if (!isPlainObj(raw)) return null;
  const repoSlug = scrubRepoSlug(raw.repoSlug);
  const lineageId = toSafeId(raw.lineageId);
  if (!repoSlug || !lineageId) return null;
  const rawBd = isPlainObj(raw.breakdown) ? raw.breakdown : null;
  return {
    repoSlug,
    runDirLabel: scrubEvoLabText(raw.runDirLabel, 48),
    compVersion: toFiniteNumberOrNull(raw.compVersion),
    lineageId,
    childId: toSafeId(raw.childId),
    fitnessTotal: toFiniteNumberOrNull(raw.fitnessTotal),
    breakdown: rawBd
      ? {
          ...(toFiniteNumberOrNull(rawBd.patchYield) !== null
            ? { patchYield: toFiniteNumberOrNull(rawBd.patchYield)! }
            : {}),
          ...(toFiniteNumberOrNull(rawBd.bugSignal) !== null
            ? { bugSignal: toFiniteNumberOrNull(rawBd.bugSignal)! }
            : {}),
          ...(toFiniteNumberOrNull(rawBd.discipline) !== null
            ? { discipline: toFiniteNumberOrNull(rawBd.discipline)! }
            : {}),
          ...(toFiniteNumberOrNull(rawBd.leanEfficiency) !== null
            ? { leanEfficiency: toFiniteNumberOrNull(rawBd.leanEfficiency)! }
            : {})
        }
      : null,
    confirmedP0: toNonNegInt(raw.confirmedP0),
    confirmedP1: toNonNegInt(raw.confirmedP1),
    confirmedP2: toNonNegInt(raw.confirmedP2),
    winnerPatchStatus: scrubEvoLabText(raw.winnerPatchStatus, 32),
    evaluatedAtUtc: toIsoOrNull(raw.evaluatedAtUtc)
  };
}

function scrubLiveSnapshot(raw: unknown): EvoLabLiveSnapshot | null {
  if (!isPlainObj(raw)) return null;
  const hubSlug = toSafeSlug(raw.hubSlug);
  if (!hubSlug) return null;
  const championId = toSafeId(raw.championId);
  const championName = scrubEvoLabText(raw.championName, 64);

  const scopedChampions: Record<string, string> = Object.create(null) as Record<string, string>;
  if (isPlainObj(raw.scopedChampions)) {
    let count = 0;
    for (const k of Object.keys(raw.scopedChampions)) {
      if (count >= 12) break;
      if (FORBIDDEN_PROTO_KEYS.has(k) || !Object.hasOwn(raw.scopedChampions, k)) continue;
      const safeKey = scrubRepoSlug(k);
      const safeVal = toSafeId(raw.scopedChampions[k]);
      if (safeKey && safeVal) {
        scopedChampions[safeKey] = safeVal;
        count += 1;
      }
    }
  }

  const bloodlineSummary = Array.isArray(raw.bloodlineSummary)
    ? raw.bloodlineSummary
        .slice(0, MAX_CLOUD_BLOODLINE_NODES * 4)
        .map((n) => scrubBloodlineNode(n))
        .filter((n): n is EvoLabBloodlineNode => n !== null)
        .slice(0, MAX_CLOUD_BLOODLINE_NODES)
    : [];
  const activeRuns = Array.isArray(raw.activeRuns)
    ? raw.activeRuns
        .slice(0, MAX_CLOUD_ACTIVE_RUNS * 4)
        .map((r) => scrubRunSummary(r))
        .filter((r): r is EvoLabRunSummary => r !== null)
        .slice(0, MAX_CLOUD_ACTIVE_RUNS)
    : [];
  const recentRuns = Array.isArray(raw.recentRuns)
    ? raw.recentRuns
        .slice(0, MAX_CLOUD_RECENT_RUNS * 4)
        .map((r) => scrubRunSummary(r))
        .filter((r): r is EvoLabRunSummary => r !== null)
        .slice(0, MAX_CLOUD_RECENT_RUNS)
    : [];

  const rawDeliverables = isPlainObj(raw.factoryDeliverables) ? raw.factoryDeliverables : null;
  const counts = scrubDeliverableCounts(rawDeliverables?.counts);

  const autoFreezeReason = scrubEvoLabText(raw.autoFreezeReason, 200);
  return {
    hubSlug,
    updatedAtUtc: toIsoOrNull(raw.updatedAtUtc),
    paused: Boolean(raw.paused),
    ...(typeof raw.autoFrozen === 'boolean' ? { autoFrozen: raw.autoFrozen } : {}),
    ...(autoFreezeReason ? { autoFreezeReason } : {}),
    ...(typeof raw.consecutiveFailedGenerations === 'number' &&
    Number.isFinite(raw.consecutiveFailedGenerations) &&
    raw.consecutiveFailedGenerations >= 0
      ? { consecutiveFailedGenerations: Math.floor(raw.consecutiveFailedGenerations) }
      : {}),
    ...(typeof raw.autoRotateSeason === 'boolean'
      ? { autoRotateSeason: raw.autoRotateSeason }
      : {}),
    maxConcurrent: Math.max(1, Math.min(4, toNonNegInt(raw.maxConcurrent, 1))),
    maxCycles: Math.max(1, Math.min(100, toNonNegInt(raw.maxCycles, 1))),
    cyclesCompleted: toNonNegInt(raw.cyclesCompleted),
    championId,
    ...(championName ? { championName } : {}),
    scopedChampions,
    bloodlineSummary,
    activeRunsCount: Math.max(activeRuns.length, toNonNegInt(raw.activeRunsCount)),
    activeRuns,
    recentRuns,
    latestBout: scrubLatestBout(raw.latestBout),
    // Keep exact counts while stripping all local filesystem paths from cloud storage
    factoryDeliverables: {
      counts,
      gapFiles: [],
      fpFiles: [],
      weldbenchFiles: [],
      prBundleFiles: [],
      winnerPatchFiles: []
    }
  };
}

function scrubWatchState(raw: unknown): EvoLabTournamentWatchState | null {
  if (!isPlainObj(raw)) return null;
  const rawStatus = typeof raw.status === 'string' ? raw.status.trim().toUpperCase() : 'IDLE';
  const status: EvoLabTournamentWatchState['status'] =
    rawStatus === 'RUNNING' ||
    rawStatus === 'STOPPED' ||
    rawStatus === 'COMPLETED' ||
    rawStatus === 'FAILED'
      ? rawStatus
      : 'IDLE';
  const rawModel = typeof raw.model === 'string' ? raw.model.trim() : '';
  const model: EvoLabArenaModelTier | null = ALLOWED_MODELS.has(rawModel as EvoLabArenaModelTier)
    ? (rawModel as EvoLabArenaModelTier)
    : null;
  const logs = Array.isArray(raw.logs)
    ? raw.logs
        .slice(-MAX_CLOUD_WATCH_LOGS)
        .map((line) => scrubEvoLabText(line, 180))
        .filter((line): line is string => line !== null)
    : [];

  return {
    status,
    hubSlug: toSafeSlug(raw.hubSlug),
    model,
    maxConcurrent: Math.max(1, Math.min(4, toNonNegInt(raw.maxConcurrent, 1))),
    intervalSec: Math.max(3, Math.min(3600, toNonNegInt(raw.intervalSec, 15))),
    maxTicks: Math.max(1, Math.min(200, toNonNegInt(raw.maxTicks, 60))),
    ticksCompleted: toNonNegInt(raw.ticksCompleted),
    lastAction: scrubEvoLabText(raw.lastAction, 48),
    lastSummary: scrubEvoLabText(raw.lastSummary, 180),
    startedAtUtc: toIsoOrNull(raw.startedAtUtc),
    updatedAtUtc: toIsoOrNull(raw.updatedAtUtc),
    finishedAtUtc: toIsoOrNull(raw.finishedAtUtc),
    stopReason: scrubEvoLabText(raw.stopReason, 48),
    error: scrubEvoLabText(raw.error, 180),
    lastAutoIngestAtUtc: toIsoOrNull(raw.lastAutoIngestAtUtc),
    totalAutoIngestedGaps: toNonNegInt(raw.totalAutoIngestedGaps),
    totalAutoIngestedFps: toNonNegInt(raw.totalAutoIngestedFps),
    ...(typeof raw.totalAutoIngestedWeldbench === 'number'
      ? { totalAutoIngestedWeldbench: toNonNegInt(raw.totalAutoIngestedWeldbench) }
      : {}),
    logs
  };
}

function scrubRosterPool(raw: unknown): EvoLabRosterPoolSummary | null {
  if (!isPlainObj(raw)) return null;
  const poolSize = toNonNegInt(raw.poolSize);
  const blindReposLocked = toNonNegInt(raw.blindReposLocked);
  const quarantinedCount = toNonNegInt(raw.quarantinedCount);
  const activeCount = toNonNegInt(raw.activeCount);
  const availableFreshCount = toNonNegInt(raw.availableFreshCount);
  const suggestedTargets = Array.isArray(raw.suggestedTargets)
    ? raw.suggestedTargets
        .slice(0, 12)
        .map((item) => {
          if (!isPlainObj(item)) return null;
          const repoSlug = scrubRepoSlug(item.repoSlug);
          const slug = toSafeSlug(item.slug);
          if (!repoSlug || !slug) return null;
          return {
            repoSlug,
            slug,
            category: scrubEvoLabText(item.category, 64) ?? 'general-js-ts',
            spdxLicense: scrubEvoLabText(item.spdxLicense, 32) ?? 'MIT',
            pinnedSha: scrubEvoLabText(item.pinnedSha, 48),
            source: scrubEvoLabText(item.source, 48) ?? 'dev-tune'
          };
        })
        .filter((x): x is EvoLabRosterPoolSummary['suggestedTargets'][number] => x !== null)
    : [];
  return {
    poolSize,
    blindReposLocked,
    quarantinedCount,
    activeCount,
    availableFreshCount,
    suggestedTargets
  };
}

const ALLOWED_GOLD_MINE_STATUSES = new Set<EvoLabMineFreshWildStatus>([
  'idle',
  'running',
  'completed',
  'failed'
]);

function scrubGoldMineJobState(raw: unknown): EvoLabMineFreshWildJobState | null {
  if (!isPlainObj(raw)) return null;
  const rawStatus = typeof raw.status === 'string' ? raw.status : 'idle';
  const status: EvoLabMineFreshWildStatus = ALLOWED_GOLD_MINE_STATUSES.has(
    rawStatus as EvoLabMineFreshWildStatus
  )
    ? (rawStatus as EvoLabMineFreshWildStatus)
    : 'idle';
  const rawSteps = Array.isArray(raw.steps) ? raw.steps.slice(0, 12) : [];
  const steps: EvoLabMineFreshWildStepResult[] = [];
  for (const item of rawSteps) {
    if (!isPlainObj(item)) continue;
    const step = scrubEvoLabText(item.step, 48);
    if (!step) continue;
    const detail = scrubEvoLabText(item.detail, 140);
    steps.push({
      step,
      ok: Boolean(item.ok),
      ...(detail ? { detail } : {})
    });
  }
  const offset = toNonNegInt(raw.offset, 0);
  const nextOffset = toNonNegInt(raw.nextOffset, offset);
  const totalRuns = toNonNegInt(raw.totalRuns, 0);
  const stepsTotal = Math.max(1, Math.min(20, toNonNegInt(raw.stepsTotal, 5)));
  const stepsCompleted = Math.min(stepsTotal, toNonNegInt(raw.stepsCompleted, 0));
  return {
    jobId: scrubEvoLabText(raw.jobId, 80),
    hubSlug: toSafeSlug(raw.hubSlug) ?? 'global',
    status,
    offset,
    nextOffset,
    totalRuns,
    currentStep: scrubEvoLabText(raw.currentStep, 48),
    stepsCompleted,
    stepsTotal,
    steps,
    startedAtUtc: toIsoOrNull(raw.startedAtUtc),
    updatedAtUtc: toIsoOrNull(raw.updatedAtUtc),
    finishedAtUtc: toIsoOrNull(raw.finishedAtUtc),
    message: scrubEvoLabText(raw.message, 200) ?? `Ready (offset ${offset}).`,
    error: scrubEvoLabText(raw.error, 160)
  };
}

/**
 * Produces an OpSec-scrubbed Evo Lab cloud snapshot on the workstation PC before upload.
 */
function scrubFlywheelSummary(raw: unknown): EvoLabFlywheelSummary | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const r = raw as Record<string, unknown>;
  const hubSlug = toSafeSlug(r.hubSlug);
  const lab = r.localLab as Record<string, unknown> | undefined;
  const food = r.foodStaged as Record<string, unknown> | undefined;
  const wall = r.firewall as Record<string, unknown> | undefined;
  const core = r.prodweldCore as Record<string, unknown> | undefined;
  if (!hubSlug || !lab || !food || !wall || !core) return null;
  const n = (v: unknown): number => {
    const num = Number(v);
    return Number.isFinite(num) && num >= 0 ? Math.trunc(num) : 0;
  };
  return {
    hubSlug,
    localLab: {
      model: scrubEvoLabText(lab.model, 40) ?? 'local-ollama',
      totalBouts: n(lab.totalBouts),
      championId: scrubEvoLabText(lab.championId, 32) ?? 'root',
      championName: scrubEvoLabText(lab.championName, 48) ?? 'Root',
      lineagesCount: n(lab.lineagesCount),
      tombstonesCount: n(lab.tombstonesCount),
      cyclesCompleted: n(lab.cyclesCompleted),
      maxCycles: Math.max(1, n(lab.maxCycles)),
      allHubsWinnerPatches: n(lab.allHubsWinnerPatches),
      allHubsStagedBundles: n(lab.allHubsStagedBundles)
    },
    foodStaged: {
      filesChecked: n(food.filesChecked),
      verifiedBugs: n(food.verifiedBugs),
      p0: n(food.p0),
      p1: n(food.p1),
      p2: n(food.p2),
      winnerPatches: n(food.winnerPatches),
      disprovedClaims: n(food.disprovedClaims),
      stagedGapFiles: n(food.stagedGapFiles),
      stagedFpFiles: n(food.stagedFpFiles),
      stagedWeldbenchFiles: n(food.stagedWeldbenchFiles)
    },
    firewall: {
      integrityOk: wall.integrityOk !== false,
      opsecLeaks: n(wall.opsecLeaks),
      rejectedInvalid: n(wall.rejectedInvalid),
      quarantinedLocalCount: n(wall.quarantinedLocalCount),
      receiverQuarantined: n(wall.receiverQuarantined),
      bridgeQuarantineCount: n(wall.bridgeQuarantineCount),
      warningsCount: n(wall.warningsCount),
      duplicatesSkipped: n(wall.duplicatesSkipped),
      tier1Approve: n(wall.tier1Approve),
      tier2Review: n(wall.tier2Review),
      tier3Dismiss: n(wall.tier3Dismiss)
    },
    prodweldCore: {
      bugClassCount: n(core.bugClassCount) || 314,
      processedFilesCount: n(core.processedFilesCount),
      digestEvaluated: n(core.digestEvaluated),
      digestNew: n(core.digestNew),
      digestUpgrades: n(core.digestUpgrades),
      digestCovered: n(core.digestCovered),
      digestNoise: n(core.digestNoise),
      queuedTotal: n(core.queuedTotal),
      lastIngestAtUtc: toIsoOrNull(core.lastIngestAtUtc)
    }
  };
}

export function scrubEvoLabOverviewForCloud(
  overview: EvoLabOverviewResponse,
  extraHubSnapshots: Readonly<Record<string, EvoLabLiveSnapshot>> = {},
  syncedAtUtc = new Date().toISOString()
): EvoLabCloudSnapshot | null {
  if (!overview.available) return null;

  const hubs = overview.hubs
    .map((h) => scrubHubSummary(h))
    .filter((h): h is EvoLabHubSummary => h !== null)
    .slice(0, MAX_CLOUD_HUBS);

  const hubSnapshots: Record<string, EvoLabLiveSnapshot> = {};
  const addSnapshot = (snap: EvoLabLiveSnapshot | null | undefined) => {
    if (!snap) return;
    if (Object.keys(hubSnapshots).length >= MAX_CLOUD_HUB_SNAPSHOTS) return;
    const scrubbed = scrubLiveSnapshot(snap);
    if (scrubbed && !FORBIDDEN_PROTO_KEYS.has(scrubbed.hubSlug)) {
      hubSnapshots[scrubbed.hubSlug] = scrubbed;
    }
  };

  addSnapshot(overview.activeHub);
  for (const key of Object.keys(extraHubSnapshots)) {
    if (FORBIDDEN_PROTO_KEYS.has(key) || !Object.hasOwn(extraHubSnapshots, key)) continue;
    addSnapshot(extraHubSnapshots[key]);
  }

  const localGpuReady = Boolean(
    overview.arenaLauncher?.localOllamaReady ||
      overview.engineReadiness?.engines.some(
        (e) => e.engine === 'local-llm-openai-compat' && e.ready
      )
  );
  const localGpuStatusLabel = localGpuReady
    ? 'Local GPU Ready ($0)'
    : 'Local GPU Offline';

  const activeHubSlug =
    toSafeSlug(overview.activeHubSlug) ??
    hubs[0]?.hubSlug ??
    Object.keys(hubSnapshots)[0] ??
    null;

  const rosterPool = scrubRosterPool(overview.rosterPool);
  const goldMineJob = scrubGoldMineJobState(overview.goldMineJob);
  const flywheel = scrubFlywheelSummary(overview.flywheel);

  return {
    schemaVersion: EVO_LAB_CLOUD_SNAPSHOT_SCHEMA,
    syncedAtUtc: toIsoOrNull(syncedAtUtc) ?? new Date().toISOString(),
    updatedAtUtc: toIsoOrNull(overview.updatedAtUtc),
    activeHubSlug,
    hubs,
    hubSnapshots,
    watchState: scrubWatchState(overview.watchState),
    ...(goldMineJob ? { goldMineJob } : {}),
    ...(rosterPool ? { rosterPool } : {}),
    ...(flywheel ? { flywheel } : {}),
    localGpuReady,
    localGpuStatusLabel
  };
}

/**
 * Validates and re-scrubs an untrusted incoming cloud snapshot at the Cloudflare Pages boundary.
 */
export function sanitizeIncomingEvoLabCloudSnapshot(raw: unknown): EvoLabCloudSnapshot | null {
  if (!isPlainObj(raw)) return null;
  const hubs = Array.isArray(raw.hubs)
    ? raw.hubs
        .slice(0, MAX_CLOUD_HUBS * 4)
        .map((h) => scrubHubSummary(h))
        .filter((h): h is EvoLabHubSummary => h !== null)
        .slice(0, MAX_CLOUD_HUBS)
    : [];

  const hubSnapshots: Record<string, EvoLabLiveSnapshot> = Object.create(null) as Record<
    string,
    EvoLabLiveSnapshot
  >;
  if (isPlainObj(raw.hubSnapshots)) {
    for (const key of Object.keys(raw.hubSnapshots).slice(0, MAX_CLOUD_HUB_SNAPSHOTS * 4)) {
      if (Object.keys(hubSnapshots).length >= MAX_CLOUD_HUB_SNAPSHOTS) break;
      if (FORBIDDEN_PROTO_KEYS.has(key) || !Object.hasOwn(raw.hubSnapshots, key)) continue;
      const scrubbed = scrubLiveSnapshot(raw.hubSnapshots[key]);
      if (scrubbed && !FORBIDDEN_PROTO_KEYS.has(scrubbed.hubSlug)) {
        hubSnapshots[scrubbed.hubSlug] = scrubbed;
      }
    }
  } else if (isPlainObj(raw.activeHub)) {
    const scrubbed = scrubLiveSnapshot(raw.activeHub);
    if (scrubbed && !FORBIDDEN_PROTO_KEYS.has(scrubbed.hubSlug)) {
      hubSnapshots[scrubbed.hubSlug] = scrubbed;
    }
  }

  if (hubs.length === 0 && Object.keys(hubSnapshots).length === 0) {
    return null;
  }

  const activeHubSlug =
    toSafeSlug(raw.activeHubSlug) ??
    hubs[0]?.hubSlug ??
    Object.keys(hubSnapshots)[0] ??
    null;

  const localGpuReady = Boolean(raw.localGpuReady);
  const localGpuStatusLabel =
    scrubEvoLabText(raw.localGpuStatusLabel, 64) ??
    (localGpuReady ? 'Local GPU Ready ($0)' : 'Local GPU Offline');

  const rosterPool = scrubRosterPool(raw.rosterPool);
  const goldMineJob = scrubGoldMineJobState(raw.goldMineJob);
  const flywheel = scrubFlywheelSummary(raw.flywheel);

  return {
    schemaVersion: EVO_LAB_CLOUD_SNAPSHOT_SCHEMA,
    syncedAtUtc: toIsoOrNull(raw.syncedAtUtc) ?? new Date().toISOString(),
    updatedAtUtc: toIsoOrNull(raw.updatedAtUtc),
    activeHubSlug,
    hubs,
    hubSnapshots,
    watchState: scrubWatchState(raw.watchState),
    ...(goldMineJob ? { goldMineJob } : {}),
    ...(rosterPool ? { rosterPool } : {}),
    ...(flywheel ? { flywheel } : {}),
    localGpuReady,
    localGpuStatusLabel
  };
}

export interface DescribeEvoLabCommandInput {
  hubSlug: string;
  actionKind: EvoLabBridgeActionKind;
  paused?: boolean;
  model?: EvoLabArenaModelTier;
  maxConcurrent?: number;
  intervalSec?: number;
  maxTicks?: number;
  replaceCount?: number;
}

/**
 * Deterministic operator-confirmed plan & SHA-256 digest for Evo Lab remote bridge commands.
 */
export function describeEvoLabCommandPlan(input: DescribeEvoLabCommandInput): EvoLabCommandPlan {
  const hubSlug = typeof input.hubSlug === 'string' ? input.hubSlug.trim() : '';
  if (!HUB_SLUG_RE.test(hubSlug) || FORBIDDEN_PROTO_KEYS.has(hubSlug)) {
    throw new Error('Invalid Evolution Lab hub slug.');
  }
  if (hubSlug === 'global') {
    throw new Error('Remote Evo Lab actions require a scoped hub (global root hub cannot be mutated remotely).');
  }
  if (!isEvoLabBridgeActionKind(input.actionKind)) {
    throw new Error(`Unsupported Evo Lab remote command "${String(input.actionKind)}".`);
  }

  if (input.model !== undefined && !ALLOWED_MODELS.has(input.model)) {
    throw new Error(`Unsupported Evo Lab model tier "${String(input.model)}".`);
  }
  const model: EvoLabArenaModelTier = input.model ?? 'local-ollama';
  const defaultConcurrent = model === 'local-ollama' ? 1 : 2;
  let maxConcurrent = defaultConcurrent;
  if (input.maxConcurrent !== undefined) {
    const rawC = Number(input.maxConcurrent);
    if (!Number.isFinite(rawC)) {
      throw new Error('maxConcurrent must be a finite integer between 1 and 4.');
    }
    maxConcurrent = Math.max(1, Math.min(4, Math.floor(rawC)));
  }

  let intervalSec = 15;
  if (input.intervalSec !== undefined) {
    const rawI = Number(input.intervalSec);
    if (!Number.isFinite(rawI)) {
      throw new Error('intervalSec must be a finite integer between 3 and 3600.');
    }
    intervalSec = Math.max(3, Math.min(3600, Math.floor(rawI)));
  }

  let maxTicks = 60;
  if (input.maxTicks !== undefined) {
    const rawT = Number(input.maxTicks);
    if (!Number.isFinite(rawT)) {
      throw new Error('maxTicks must be a finite integer between 1 and 200.');
    }
    maxTicks = Math.max(1, Math.min(200, Math.floor(rawT)));
  }

  let replaceCount = 2;
  if (input.replaceCount !== undefined) {
    const rawR = Number(input.replaceCount);
    if (!Number.isFinite(rawR)) {
      throw new Error('replaceCount must be a finite integer between 1 and 5.');
    }
    replaceCount = Math.max(1, Math.min(5, Math.floor(rawR)));
  }

  let displayLabel: string;
  let confirmButtonLabel: string;
  let willRunSteps: string[];
  let willNotDo: string[];
  const canonicalPayload: Record<string, unknown> = {
    domain: 'evo_lab',
    actionKind: input.actionKind,
    hubSlug
  };

  if (input.actionKind === 'evo_tick') {
    displayLabel = `Advance Tournament Tick (${model === 'local-ollama' ? '$0 Local GPU' : model})`;
    confirmButtonLabel = 'Confirm & Queue Tournament Tick';
    willRunSteps = [
      `Queue 1 Darwinian tournament tick on local PC for hub "${hubSlug}"`,
      `Use model tier "${model}" with maxConcurrent=${maxConcurrent}`,
      'Sync updated OpSec-scrubbed bloodline snapshot back on next bridge heartbeat'
    ];
    willNotDo = [
      model === 'local-ollama'
        ? 'Will NOT spend cloud AI API quota ($0 local GPU)'
        : 'Will NOT modify or commit your local git repository',
      'Will NOT push to GitHub or trigger a live production deploy',
      'Will NOT upload local file paths or secrets to Cloud storage'
    ];
    canonicalPayload.model = model;
    canonicalPayload.maxConcurrent = maxConcurrent;
  } else if (input.actionKind === 'evo_pause_resume') {
    if (typeof input.paused !== 'boolean') {
      throw new Error('evo_pause_resume requires boolean "paused" field.');
    }
    const targetPaused = input.paused;
    displayLabel = targetPaused ? `Pause Hub "${hubSlug}"` : `Resume Hub "${hubSlug}"`;
    confirmButtonLabel = targetPaused ? 'Confirm & Queue Pause' : 'Confirm & Queue Resume';
    willRunSteps = targetPaused
      ? [
          `Set hub "${hubSlug}" to PAUSED on your local workstation`,
          'Stop active local autopilot watch loop if currently running on this hub'
        ]
      : [
          `Set hub "${hubSlug}" to ACTIVE on your local workstation`,
          'Allow manual tournament ticks and autopilot loops to resume'
        ];
    willNotDo = [
      'Will NOT delete lineage history or staged deliverables',
      'Will NOT spend cloud AI API quota',
      'Will NOT push git commits or run a production deploy'
    ];
    canonicalPayload.paused = targetPaused;
  } else if (input.actionKind === 'evo_new_cycle') {
    displayLabel = `Unlock Next Breeding Cycle ("${hubSlug}")`;
    confirmButtonLabel = 'Confirm & Unlock Next Cycle';
    willRunSteps = [
      `Increment maxCycles cap by +1 on hub "${hubSlug}" (capped at 100)`,
      'Resume hub so the next Darwinian breeding cycle can run'
    ];
    willNotDo = [
      'Will NOT start an unbounded infinite loop (strict cycle cap enforced)',
      'Will NOT push git commits or deploy to production',
      'Will NOT upload local paths or private artifacts to Cloud'
    ];
  } else if (input.actionKind === 'evo_rotate_season') {
    displayLabel = `Rotate Wild Roster (+${replaceCount} Fresh Repos)`;
    confirmButtonLabel = `Confirm & Rotate +${replaceCount} Fresh Repos`;
    willRunSteps = [
      `Draft up to ${replaceCount} fresh SPDX-allowlisted JS/TS repos from ProdWeld's dev-tune pool into WILD_TARGET_ROSTER.json`,
      `Verify JS/TS app scope post-clone, quarantine unhealthy candidates, and record $0 ProdWeld baselines for hub "${hubSlug}"`,
      'Prune oldest unused wild-* clone caches while preserving active targets and non-wild folders'
    ];
    willNotDo = [
      'Will NOT touch or admit any of the 40 sealed held-out-blind benchmark repos',
      'Will NOT spend cloud AI API quota ($0 local baseline verification)',
      'Will NOT modify your git repository, commit, push, or trigger a deploy'
    ];
    canonicalPayload.replaceCount = replaceCount;
  } else if (input.actionKind === 'evo_mine_fresh_wild') {
    displayLabel = 'Mine Fresh Wild Repos ($0)';
    confirmButtonLabel = 'Confirm & Mine Fresh Wild Repos ($0)';
    willRunSteps = [
      'Launch non-blocking background job (single-flight guarded) advancing persistent repo rotation cursor',
      'Sync local bridge packets additively (bridge:sync)',
      'Harvest next 3 fresh wild repos & 3 live URLs on fast tier (corpus-harvest --max-repos 3 --max-urls 3 --offset <cursor> --tier fast --online --ingest)',
      'Ingest fresh CISA KEV / advisory feeds (feed:mine --online --ingest)',
      'Classify discovery signals & prepare verified Approvals Hub queue (discovery:classify + approvals:prepare)'
    ];
    willNotDo = [
      'Will NOT block the dashboard or PC Bridge heartbeat while mining runs',
      'Will NOT run local GPU LLM inference or invent unverified LLM gaps ($0 / ~0W GPU / 100% deterministic)',
      'Will NOT overwrite implemented gap statuses, shrink gap-inbox.json, or edit source files',
      'Will NOT commit, push to GitHub, or trigger a live production deploy'
    ];
  } else {
    // evo_watch_start
    displayLabel = `Start Autopilot Watch Loop (${model === 'local-ollama' ? '$0 Local GPU' : model})`;
    confirmButtonLabel = 'Confirm & Start Autopilot on PC';
    willRunSteps = [
      `Start continuous bounded autopilot on local PC for hub "${hubSlug}"`,
      `Run up to ${maxTicks} tick(s) every ${intervalSec}s (model=${model}, maxConcurrent=${maxConcurrent})`,
      'Auto-stop when cycles complete, hub pauses, or auto-freeze triggers'
    ];
    willNotDo = [
      model === 'local-ollama'
        ? 'Will NOT spend cloud AI API quota ($0 local GPU)'
        : 'Will NOT run unbounded past maxTicks or cycle caps',
      'Will NOT commit, push, or trigger a production deploy',
      'Will NOT expose local workstation paths to Cloud'
    ];
    canonicalPayload.model = model;
    canonicalPayload.maxConcurrent = maxConcurrent;
    canonicalPayload.intervalSec = intervalSec;
    canonicalPayload.maxTicks = maxTicks;
  }

  const planDigest = sha256Utf8Hex(JSON.stringify(canonicalPayload));

  return {
    hubSlug,
    actionKind: input.actionKind,
    displayLabel,
    riskTier: 'LOCAL ONLY',
    willRunSteps,
    willNotDo,
    confirmButtonLabel,
    planDigest,
    ...(input.actionKind === 'evo_pause_resume' ? { paused: Boolean(input.paused) } : {}),
    ...(input.actionKind === 'evo_tick' || input.actionKind === 'evo_watch_start'
      ? { model, maxConcurrent }
      : {}),
    ...(input.actionKind === 'evo_watch_start' ? { intervalSec, maxTicks } : {}),
    ...(input.actionKind === 'evo_rotate_season' ? { replaceCount } : {})
  };
}

/**
 * Compares previous vs incoming OpSec-scrubbed Evo Lab snapshots to detect
 * New Champion, Hybrid Birth, and Auto-Freeze milestones for Web Push alerts.
 * Returns empty array on initial first sync (`prev === null`) to avoid stale spam.
 */
export function detectEvoLabMilestones(
  prev: EvoLabCloudSnapshot | null,
  next: EvoLabCloudSnapshot
): EvoLabMilestoneEvent[] {
  if (!prev) return [];

  const events: EvoLabMilestoneEvent[] = [];
  const seenTags = new Set<string>();
  const pushUnique = (event: EvoLabMilestoneEvent) => {
    if (seenTags.has(event.tag) || events.length >= 5) return;
    seenTags.add(event.tag);
    events.push(event);
  };

  const prevHubSummaryBySlug = new Map(prev.hubs.map((h) => [h.hubSlug, h]));
  const nextHubSummaryBySlug = new Map(next.hubs.map((h) => [h.hubSlug, h]));

  const candidateHubs = new Set<string>([
    ...nextHubSummaryBySlug.keys(),
    ...Object.keys(next.hubSnapshots)
  ]);

  for (const hubSlug of candidateHubs) {
    if (hubSlug === 'global') continue;
    const prevSummary = prevHubSummaryBySlug.get(hubSlug) ?? null;
    const nextSummary = nextHubSummaryBySlug.get(hubSlug) ?? null;
    const prevSnap = prev.hubSnapshots[hubSlug] ?? null;
    const nextSnap = next.hubSnapshots[hubSlug] ?? null;

    if (!prevSummary && !prevSnap) {
      // Newly discovered hub on this heartbeat — do not fire spurious diff alerts.
      continue;
    }

    const deepLink = `/?view=evolab&hub=${encodeURIComponent(hubSlug)}`;

    // 1. New Champion milestone
    const prevChamp = prevSnap?.championId ?? prevSummary?.championId ?? null;
    const nextChamp = nextSnap?.championId ?? nextSummary?.championId ?? null;
    if (nextChamp && nextChamp !== 'root' && nextChamp !== prevChamp) {
      const champNode = nextSnap?.bloodlineSummary.find((n) => n.lineageId === nextChamp) ?? null;
      const champName =
        nextSnap?.championName ??
        nextSummary?.championName ??
        champNode?.displayName ??
        nextChamp;
      const bestFit = champNode?.bestFitness ?? nextSummary?.bestFitness ?? null;
      const fitPart = bestFit !== null ? ` at ${bestFit.toFixed(1)} fitness` : '';
      pushUnique({
        kind: 'new_champion',
        hubSlug,
        title: `Evo Lab New Champion: ${champName}`,
        body: `${champName} (${nextChamp}) claimed the crown in ${hubSlug}${fitPart}.`,
        url: deepLink,
        tag: `evolab-champion-${hubSlug}-${nextChamp}`
      });
    }

    // 2. Hybrid Birth milestone (newly added bloodline node with >= 2 parents)
    if (prevSnap && nextSnap) {
      const prevLineageIds = new Set(prevSnap.bloodlineSummary.map((n) => n.lineageId));
      const nameById = new Map(
        nextSnap.bloodlineSummary.map((n) => [n.lineageId, n.displayName ?? n.lineageId])
      );
      for (const node of nextSnap.bloodlineSummary) {
        if (!prevLineageIds.has(node.lineageId) && node.parentIds.length >= 2) {
          const hybridName = node.displayName ?? node.lineageId;
          const parentsLabel = node.parentIds
            .map((pid) => nameById.get(pid) ?? pid)
            .join(' × ');
          pushUnique({
            kind: 'hybrid_birth',
            hubSlug,
            title: `Evo Lab Hybrid Born: ${hybridName}`,
            body: `${parentsLabel} bred ${hybridName} (${node.lineageId}, G${node.generation}) in ${hubSlug}.`,
            url: deepLink,
            tag: `evolab-hybrid-${hubSlug}-${node.lineageId}`
          });
        }
      }
    }

    // 3. Auto-Freeze / Cycle Cap milestone
    const prevCycles = prevSnap?.cyclesCompleted ?? prevSummary?.cyclesCompleted ?? 0;
    const nextCycles = nextSnap?.cyclesCompleted ?? nextSummary?.cyclesCompleted ?? 0;
    const prevMaxCycles = prevSnap?.maxCycles ?? prevSummary?.maxCycles ?? 1;
    const nextMaxCycles = nextSnap?.maxCycles ?? nextSummary?.maxCycles ?? 1;

    const isAutoFreezeStopReason =
      next.watchState?.hubSlug === hubSlug &&
      (next.watchState.stopReason === 'AUTO_FROZEN' ||
        next.watchState.stopReason === 'CYCLE_LIMIT_REACHED' ||
        next.watchState.stopReason === 'COMPLETE_CYCLE_AT_CAP');
    const samePriorWatchStop =
      prev.watchState?.hubSlug === hubSlug &&
      prev.watchState?.stopReason === next.watchState?.stopReason &&
      prev.watchState?.finishedAtUtc === next.watchState?.finishedAtUtc;
    const watchAutoFrozen = isAutoFreezeStopReason && !samePriorWatchStop;

    const hitCycleCap =
      nextCycles >= nextMaxCycles && prevCycles < prevMaxCycles;
    const directAutoFrozen =
      nextSnap?.autoFrozen === true && prevSnap?.autoFrozen !== true;

    if (watchAutoFrozen || hitCycleCap || directAutoFrozen) {
      const reasonText = directAutoFrozen
        ? nextSnap?.autoFreezeReason
          ? `Auto-Freeze triggered: ${nextSnap.autoFreezeReason}`
          : 'Auto-Freeze safety brake triggered'
        : next.watchState?.hubSlug === hubSlug && next.watchState.stopReason === 'AUTO_FROZEN'
          ? 'Auto-Freeze triggered'
          : `Cycle cap reached (${nextCycles}/${nextMaxCycles})`;
      pushUnique({
        kind: 'auto_freeze',
        hubSlug,
        title: `Evo Lab Auto-Freeze: ${hubSlug}`,
        body: `${reasonText} in ${hubSlug}. Open Evo Lab to review bloodlines or unlock next cycle.`,
        url: deepLink,
        tag: `evolab-autofreeze-${hubSlug}-${nextCycles}-${directAutoFrozen ? 'frozen' : next.watchState?.stopReason ?? 'cap'}`.slice(0, 64)
      });
    }
  }

  return events;
}

export function extractPendingEvoLabCommands(rawPendingJson: string): EvoLabPendingBridgeCommand[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawPendingJson || '[]');
  } catch {
    return [];
  }
  if (!Array.isArray(parsed)) return [];
  const out: EvoLabPendingBridgeCommand[] = [];
  for (const entry of parsed) {
    if (!isPlainObj(entry)) continue;
    if (entry.commandDomain !== 'evo_lab' && !isEvoLabBridgeActionKind(entry.actionKind)) continue;
    const commandId = typeof entry.commandId === 'string' ? entry.commandId.trim() : '';
    const hubSlug = toSafeSlug(entry.hubSlug);
    if (!commandId || !hubSlug || !isEvoLabBridgeActionKind(entry.actionKind)) continue;
    out.push({
      commandId,
      actionKind: entry.actionKind,
      hubSlug,
      displayLabel: scrubEvoLabText(entry.displayLabel, 80) ?? entry.actionKind,
      ...(typeof entry.createdAt === 'string' ? { createdAt: entry.createdAt } : {})
    });
  }
  return out;
}

/**
 * Builds the Cloud `/api/cloud/evo-lab/overview` response from a cached R2/D1 snapshot.
 */
export function buildCloudEvoLabOverviewResponse(
  snapshot: EvoLabCloudSnapshot | null,
  opts: {
    requestedHubSlug?: string | null;
    bridgeOnline: boolean;
    bridgeLastSeenAt: string | null;
    bridgeStatusLabel: string;
    pendingCommands?: EvoLabPendingBridgeCommand[];
  }
): EvoLabOverviewResponse {
  const pendingCommands = opts.pendingCommands ?? [];
  const baseRunnerConfig: EvoLabOverviewResponse['runnerConfig'] = {
    engine: 'local-llm-openai-compat',
    maxConcurrent: 1,
    localEndpointUrl: '',
    modelName: '',
    hasGeminiApiKeyEnv: false
  };

  if (!snapshot) {
    return {
      available: false,
      message: opts.bridgeOnline
        ? 'PC Bridge is online, waiting for first Evolution Lab snapshot sync.'
        : 'Local PC GPU Bridge is offline and no cached Evolution Lab snapshot has been synced yet. Run `prodweld connect` on your workstation to sync.',
      configuredViaEnv: false,
      updatedAtUtc: null,
      activeHubSlug: null,
      hubs: [],
      activeHub: null,
      runnerConfig: baseRunnerConfig,
      cloudBridge: {
        online: opts.bridgeOnline,
        statusLabel: opts.bridgeStatusLabel,
        lastSeenAt: opts.bridgeLastSeenAt,
        syncedAtUtc: null,
        readOnlyCached: !opts.bridgeOnline,
        localGpuReady: false,
        localGpuStatusLabel: 'Local GPU Offline',
        pendingCommands
      }
    };
  }

  const reqSlug = toSafeSlug(opts.requestedHubSlug);
  const isHubPaused = (hubSlug: string): boolean => {
    const snap = snapshot.hubSnapshots[hubSlug];
    if (snap) return Boolean(snap.paused);
    const summary = snapshot.hubs.find((h) => h.hubSlug === hubSlug);
    return Boolean(summary?.paused);
  };
  const preferredActiveScoped = (() => {
    const unpausedScoped = snapshot.hubs.filter(
      (h) =>
        h.hubSlug !== 'global' &&
        !isHubPaused(h.hubSlug) &&
        Boolean(snapshot.hubSnapshots[h.hubSlug])
    );
    return (
      unpausedScoped.find((h) => h.activeRunningCount > 0)?.hubSlug ??
      unpausedScoped.find((h) => h.cyclesCompleted < h.maxCycles)?.hubSlug ??
      unpausedScoped[0]?.hubSlug ??
      null
    );
  })();
  const defaultSnapshotSlug =
    snapshot.activeHubSlug &&
    snapshot.activeHubSlug !== 'global' &&
    !isHubPaused(snapshot.activeHubSlug)
      ? snapshot.activeHubSlug
      : preferredActiveScoped ??
        snapshot.activeHubSlug ??
        snapshot.hubs.find((h) => h.hubSlug !== 'global')?.hubSlug ??
        snapshot.hubs[0]?.hubSlug ??
        Object.keys(snapshot.hubSnapshots)[0] ??
        null;

  const resolvedSlug =
    (reqSlug && (snapshot.hubSnapshots[reqSlug] || snapshot.hubs.some((h) => h.hubSlug === reqSlug))
      ? reqSlug
      : null) ?? defaultSnapshotSlug;

  const activeHub = resolvedSlug ? snapshot.hubSnapshots[resolvedSlug] ?? null : null;

  return {
    available: true,
    configuredViaEnv: false,
    updatedAtUtc: snapshot.updatedAtUtc ?? snapshot.syncedAtUtc,
    activeHubSlug: resolvedSlug,
    hubs: snapshot.hubs,
    activeHub,
    runnerConfig: baseRunnerConfig,
    ...(snapshot.rosterPool ? { rosterPool: snapshot.rosterPool } : {}),
    ...(snapshot.watchState ? { watchState: snapshot.watchState } : {}),
    ...(snapshot.goldMineJob ? { goldMineJob: snapshot.goldMineJob } : {}),
    ...(snapshot.flywheel ? { flywheel: snapshot.flywheel } : {}),
    arenaLauncher: {
      ready: opts.bridgeOnline && snapshot.localGpuReady,
      cloudBridgeReady: opts.bridgeOnline,
      localOllamaReady: snapshot.localGpuReady,
      statusLabel: opts.bridgeOnline
        ? snapshot.localGpuStatusLabel
        : 'PC Bridge Offline (Cached View)',
      detail: opts.bridgeOnline
        ? 'Remote GPU commands execute on your workstation via the signed PC Bridge.'
        : 'Showing last OpSec-scrubbed snapshot in read-only mode until your PC Bridge reconnects.'
    },
    cloudBridge: {
      online: opts.bridgeOnline,
      statusLabel: opts.bridgeStatusLabel,
      lastSeenAt: opts.bridgeLastSeenAt,
      syncedAtUtc: snapshot.syncedAtUtc,
      readOnlyCached: !opts.bridgeOnline,
      localGpuReady: snapshot.localGpuReady,
      localGpuStatusLabel: snapshot.localGpuStatusLabel,
      pendingCommands
    }
  };
}
