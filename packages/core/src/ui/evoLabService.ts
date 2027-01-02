import { execFile, execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runBridgeKnowledgePass } from '../exchange/bridgeSync.js';
import { buildAndWriteReadyApprovalBatch } from '../exchange/readyApprovalBatch.js';
import {
  DashboardHttpError,
  type EvoLabActionResponse,
  type EvoLabAddTargetRequest,
  type EvoLabAddTargetResponse,
  type EvoLabArenaLauncherReadiness,
  type EvoLabArenaModelTier,
  type EvoLabArenaTargetMode,
  type EvoLabBloodlineNode,
  type EvoLabBridgeIngestResponse,
  type EvoLabDeliverableCounts,
  type EvoLabDeliverablePreviewResponse,
  type EvoLabFactoryDeliverables,
  type EvoLabFlywheelSummary,
  type EvoLabHubSummary,
  type EvoLabInitHubRequest,
  type EvoLabLatestBout,
  type EvoLabLaunchArenaHuntRequest,
  type EvoLabLaunchArenaHuntResponse,
  type EvoLabLaunchedArenaHunt,
  type EvoLabLiveSnapshot,
  type EvoLabMineFreshWildJobState,
  type EvoLabMineFreshWildResponse,
  type EvoLabMineFreshWildStatusResponse,
  type EvoLabMineFreshWildStepResult,
  type EvoLabOverviewResponse,
  type EvoLabPoolCandidate,
  type EvoLabPromoteChampionRequest,
  type EvoLabRosterPoolSummary,
  type EvoLabRotateSeasonRequest,
  type EvoLabRotateSeasonResponse,
  type EvoLabRunnerConfig,
  type EvoLabRunnerEngine,
  type EvoLabRunSummary,
  type EvoLabSetAutoRotateRequest,
  type EvoLabSetAutoRotateResponse,
  type EvoLabStartWatchRequest,
  type EvoLabTickTournamentRequest,
  type EvoLabTickTournamentResponse,
  type EvoLabTournamentWatchState
} from './contract.js';
import { validateOperatorPath } from './validation.js';

export const EVO_LAB_HUB_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
export const EVO_LAB_LINEAGE_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/i;
export const EVO_LAB_TARGET_SLUG_RE = /^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)?$/;
export const MAX_EVO_LAB_DELIVERABLE_BYTES = 256 * 1024;
export const EVO_LAB_RUNNER_CONFIG_FILE = 'evo-lab-runner-config.json';
const EVO_LAB_MAX_CYCLES_CAP = 100;

const ALLOWED_DELIVERABLE_EXTENSIONS = new Set(['.md', '.patch', '.diff', '.txt', '.json']);
const ALLOWED_ARENA_MODELS = new Set<EvoLabArenaModelTier>(['local-ollama', 'pro', 'flash']);
const ALLOWED_RUNNER_ENGINES = new Set<EvoLabRunnerEngine>([
  'local-zero-quota',
  'gemini-flash-api',
  'local-llm-openai-compat'
]);
const ALLOWED_RUNNER_CONFIG_KEYS = new Set([
  'engine',
  'maxConcurrent',
  'localEndpointUrl',
  'modelName'
]);
const FORBIDDEN_SECRET_KEY_RE = /(?:api[_-]?key|secret|token|password|passwd|auth|credential)/i;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost']);
const DRIVE_LETTER_RE = /^[A-Za-z]:/;

const ROOT_LINEAGE_DISPLAY_NAME = 'Iron Prime';
const LINEAGE_NAME_PREFIXES = [
  'Cinder', 'Cobalt', 'Obsidian', 'Ashen', 'Sable', 'Flint', 'Vesper', 'Ember',
  'Pyre', 'Gale', 'Aegis', 'Basalt', 'Solar', 'Drift', 'Rift', 'Tempest',
  'Vortex', 'Onyx', 'Quartz', 'Talon', 'Crimson', 'Silver', 'Brimstone', 'Helios',
  'Nyx', 'Echo', 'Zephyr', 'Titan', 'Copper', 'Mirage', 'Siren', 'Apex'
] as const;
const LINEAGE_NAME_NOUNS = [
  'Hawk', 'Lynx', 'Viper', 'Kestrel', 'Falcon', 'Strider', 'Wolf', 'Rook',
  'Owl', 'Fox', 'Warden', 'Draco', 'Raptor', 'Hound', 'Stag', 'Raven',
  'Mantis', 'Spark', 'Blade', 'Anvil', 'Cairn', 'Vector', 'Phantom', 'Sentinel',
  'Prowler', 'Harrier', 'Vanguard', 'Griffin', 'Valkyrie', 'Shrike', 'Osprey', 'Condor'
] as const;

function fnv1aHash32(input: string): number {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

export function resolveEvoLabLineageDisplayName(
  lineageId: string,
  hubSlug = 'global',
  explicitName?: string | null
): string {
  if (explicitName && explicitName.trim().length > 0) {
    return explicitName.trim();
  }
  const id = lineageId.trim();
  if (!id || id === 'root') return ROOT_LINEAGE_DISPLAY_NAME;
  const slug = hubSlug.trim().toLowerCase() || 'global';
  const h1 = fnv1aHash32(`${slug}::${id}`);
  const h2 = fnv1aHash32(`${id}::${slug}::noun`);
  const prefix = LINEAGE_NAME_PREFIXES[h1 % LINEAGE_NAME_PREFIXES.length]!;
  let nounIdx = h2 % LINEAGE_NAME_NOUNS.length;
  if (LINEAGE_NAME_NOUNS[nounIdx]!.toLowerCase() === prefix.toLowerCase()) {
    nounIdx = (nounIdx + 1) % LINEAGE_NAME_NOUNS.length;
  }
  return `${prefix} ${LINEAGE_NAME_NOUNS[nounIdx]!}`;
}

export interface EvoLabServiceOptions {
  baseDir?: string;
  scratchRoot?: string;
  stateDir: string;
  workspaceRoot?: string;
  exchangeDir?: string;
  autoIngestStaging?: boolean;
  /** Skip CLI-side bridge:sync auto-ingest when the caller handles additive ingest in-process. */
  skipCliAutoIngest?: boolean;
  execNodeFn?: (scriptPath: string, args: string[], cwd: string) => string;
}

/**
 * Resolves the real ProdWeld repository root containing `calibration/manifests/weldbench-v2-manifest.json`.
 * Prevents installed desktop bundles (where `cwd` is `%LOCALAPPDATA%\ProdWeld` without `calibration/`)
 * from shadowing the real repo root via `--prodweld-dir`.
 */
export function resolveEvoLabProdWeldDir(
  opts: Pick<EvoLabServiceOptions, 'workspaceRoot' | 'exchangeDir' | 'scratchRoot'> = {}
): string | undefined {
  const companion = readCompanionEvoLabDefaults();
  const configuredScratch = resolveConfiguredScratchRootArg(opts.scratchRoot) ?? companion.evoLabScratchDir;
  const candidates: Array<string | undefined> = [
    opts.workspaceRoot?.trim() ? path.resolve(opts.workspaceRoot.trim()) : undefined,
    process.env.PRODWELD_REPO_DIR?.trim() ? path.resolve(process.env.PRODWELD_REPO_DIR.trim()) : undefined,
    opts.exchangeDir?.trim() ? path.dirname(path.resolve(opts.exchangeDir.trim())) : undefined,
    companion.exchangeDir ? path.dirname(path.resolve(companion.exchangeDir)) : undefined,
    configuredScratch ? path.join(path.resolve(configuredScratch), 'prodweld') : undefined
  ];
  for (const cand of candidates) {
    if (!cand) continue;
    const manifestPath = path.join(cand, 'calibration', 'manifests', 'weldbench-v2-manifest.json');
    if (fs.existsSync(manifestPath)) {
      return cand;
    }
  }
  return opts.workspaceRoot?.trim() ? path.resolve(opts.workspaceRoot.trim()) : undefined;
}

export interface CompanionEvoLabDefaults {
  evoLabDir?: string;
  evoLabScratchDir?: string;
  exchangeDir?: string;
}

/**
 * Reads optional `~/.prodweld/companion.json` local directory settings
 * (shared with ProdWeld Desktop launcher) without hardcoding usernames.
 */
export function readCompanionEvoLabDefaults(): CompanionEvoLabDefaults {
  const cfgPath = path.join(os.homedir(), '.prodweld', 'companion.json');
  if (!fs.existsSync(cfgPath)) return {};
  try {
    const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8')) as unknown;
    if (!isPlainObject(parsed)) return {};
    const checkDir = (raw: unknown): string | undefined => {
      if (typeof raw !== 'string') return undefined;
      const trimmed = raw.trim().replace(/^["']|["']$/g, '').trim();
      if (!trimmed || CONTROL_CHAR_RE.test(trimmed) || !path.isAbsolute(trimmed)) return undefined;
      if (trimmed.startsWith('\\\\') || trimmed.startsWith('//') || trimmed.includes('..')) return undefined;
      const resolved = path.resolve(trimmed);
      if (!fs.existsSync(resolved) || !fs.statSync(resolved).isDirectory()) return undefined;
      return resolved;
    };
    const evoLabDir = checkDir(parsed.evoLabDir);
    const evoLabScratchDir = checkDir(parsed.evoLabScratchDir);
    const exchangeDir = checkDir(parsed.exchangeDir);
    return {
      ...(evoLabDir ? { evoLabDir } : {}),
      ...(evoLabScratchDir ? { evoLabScratchDir } : {}),
      ...(exchangeDir ? { exchangeDir } : {})
    };
  } catch {
    return {};
  }
}

function emptyDeliverableCounts(): EvoLabDeliverableCounts {
  return {
    gapFiles: 0,
    fpFiles: 0,
    weldbenchFiles: 0,
    prBundles: 0,
    winnerPatches: 0
  };
}

function emptyFactoryDeliverables(): EvoLabFactoryDeliverables {
  return {
    counts: emptyDeliverableCounts(),
    gapFiles: [],
    fpFiles: [],
    weldbenchFiles: [],
    prBundleFiles: [],
    winnerPatchFiles: []
  };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function normalizePathForCompare(p: string): string {
  return process.platform === 'win32' ? p.toLowerCase() : p;
}

function isStrictlyInside(candidateReal: string, rootReal: string): boolean {
  const c = normalizePathForCompare(candidateReal);
  const r = normalizePathForCompare(rootReal.endsWith(path.sep) ? rootReal.slice(0, -1) : rootReal);
  return c.startsWith(`${r}${path.sep}`);
}

/**
 * Resolves the Evolution Lab base directory from explicit option,
 * `PRODWELD_EVO_LAB_DIR`, or the user home default without hardcoding usernames.
 */
export function resolveEvoLabBaseDir(explicitBaseDir?: string): {
  baseDir: string;
  configuredViaEnv: boolean;
} {
  if (explicitBaseDir && explicitBaseDir.trim()) {
    return {
      baseDir: path.resolve(explicitBaseDir.trim()),
      configuredViaEnv: false
    };
  }
  const envDir = process.env.PRODWELD_EVO_LAB_DIR;
  if (envDir && envDir.trim()) {
    return {
      baseDir: path.resolve(envDir.trim()),
      configuredViaEnv: true
    };
  }
  return {
    baseDir: path.join(os.homedir(), '.prodweld', 'evo-lab'),
    configuredViaEnv: false
  };
}

export function validateEvoLabHubSlug(rawSlug: string): string {
  const slug = rawSlug.trim();
  if (
    !slug ||
    slug.includes('..') ||
    slug.includes('/') ||
    slug.includes('\\') ||
    !EVO_LAB_HUB_SLUG_RE.test(slug)
  ) {
    throw new DashboardHttpError(400, 'Invalid Evolution Lab hub slug.');
  }
  return slug;
}

export function validateEvoLabLineageId(rawLineage?: string): string {
  if (rawLineage === undefined || rawLineage === null || rawLineage.trim() === '') {
    return 'champion';
  }
  const lineage = rawLineage.trim();
  if (
    lineage.includes('..') ||
    lineage.includes('/') ||
    lineage.includes('\\') ||
    CONTROL_CHAR_RE.test(lineage) ||
    !EVO_LAB_LINEAGE_ID_RE.test(lineage)
  ) {
    throw new DashboardHttpError(400, 'Invalid Evolution Lab lineage identifier.');
  }
  return lineage;
}

export function validateEvoLabTargetSlug(rawTarget: string): string {
  const target = rawTarget.trim();
  if (
    !target ||
    target.length > 160 ||
    target.startsWith('-') ||
    target.includes('..') ||
    target.includes('\\') ||
    CONTROL_CHAR_RE.test(target) ||
    !EVO_LAB_TARGET_SLUG_RE.test(target)
  ) {
    throw new DashboardHttpError(400, 'Invalid roster target identifier.');
  }
  return target;
}

function stripMatchingOuterQuotes(raw: string): string {
  const trimmed = raw.trim();
  if (
    trimmed.length >= 2 &&
    ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith("'") && trimmed.endsWith("'")))
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

export function validateEvoLabLocalRepoDir(rawPath: string): string {
  if (typeof rawPath !== 'string') {
    throw new DashboardHttpError(400, 'Local project path must be a non-empty string.');
  }
  const cleaned = stripMatchingOuterQuotes(rawPath);
  if (!cleaned) {
    throw new DashboardHttpError(400, 'Local project path cannot be empty.');
  }
  if (!path.isAbsolute(cleaned)) {
    throw new DashboardHttpError(
      400,
      'Local project path must be an absolute directory path on disk (for example, C:\\projects\\my-app).'
    );
  }
  const canonical = validateOperatorPath(cleaned, 'dir');
  if (path.dirname(canonical) === canonical) {
    throw new DashboardHttpError(400, 'Cannot target a filesystem root directory.');
  }
  let realHome: string;
  try {
    realHome = fs.realpathSync(path.resolve(os.homedir()));
  } catch {
    realHome = path.resolve(os.homedir());
  }
  if (normalizePathForCompare(canonical) === normalizePathForCompare(realHome)) {
    throw new DashboardHttpError(
      400,
      'Cannot target the user home directory directly. Select a specific project folder.'
    );
  }
  return canonical;
}

/**
 * Safely resolves a relative path strictly contained inside `rootDir`.
 * Rejects absolute paths, drive letters, `..` traversal, control characters,
 * and symlink/junction escapes outside `rootDir`.
 */
export function resolveContainedPath(rootDir: string, relativePath: string): string {
  if (typeof relativePath !== 'string') {
    throw new DashboardHttpError(400, 'Path must be a string.');
  }
  const trimmed = relativePath.trim();
  if (!trimmed) {
    throw new DashboardHttpError(400, 'Path cannot be empty.');
  }
  if (CONTROL_CHAR_RE.test(trimmed)) {
    throw new DashboardHttpError(400, 'Path contains invalid control characters.');
  }
  if (path.isAbsolute(trimmed) || DRIVE_LETTER_RE.test(trimmed) || trimmed.startsWith('\\\\') || trimmed.startsWith('//')) {
    throw new DashboardHttpError(400, 'Absolute and network paths are not permitted.');
  }
  const normalizedSlashes = trimmed.replace(/\\/g, '/');
  const segments = normalizedSlashes.split('/');
  if (segments.some((seg) => seg === '..' || seg === '')) {
    throw new DashboardHttpError(400, 'Path traversal segments are not permitted.');
  }

  let realRoot: string;
  try {
    realRoot = fs.realpathSync(path.resolve(rootDir));
  } catch {
    throw new DashboardHttpError(404, 'Evolution Lab directory is unavailable.');
  }

  const candidate = path.resolve(realRoot, ...segments);
  if (!isStrictlyInside(candidate, realRoot)) {
    throw new DashboardHttpError(403, 'Path escapes allowed Evolution Lab directory.');
  }
  if (!fs.existsSync(candidate)) {
    throw new DashboardHttpError(404, 'Requested Evolution Lab item was not found.');
  }

  let realTarget: string;
  try {
    realTarget = fs.realpathSync(candidate);
  } catch {
    throw new DashboardHttpError(404, 'Unable to resolve requested Evolution Lab item.');
  }

  if (!isStrictlyInside(realTarget, realRoot)) {
    throw new DashboardHttpError(403, 'Symlink or junction escape blocked.');
  }

  return realTarget;
}

export function resolveHubDir(baseDir: string, hubSlug: string): string {
  const safeSlug = validateEvoLabHubSlug(hubSlug);
  let realBase: string;
  try {
    realBase = fs.realpathSync(path.resolve(baseDir));
  } catch {
    throw new DashboardHttpError(404, 'Evolution Lab base directory is unavailable.');
  }
  if (safeSlug === 'global') {
    return realBase;
  }
  const hubsDir = path.join(realBase, 'hubs');
  if (!fs.existsSync(hubsDir)) {
    throw new DashboardHttpError(404, `Evolution Lab hub "${safeSlug}" was not found.`);
  }
  const realHubsDir = resolveContainedPath(realBase, 'hubs');
  const realHub = resolveContainedPath(realHubsDir, safeSlug);
  const stat = fs.statSync(realHub);
  if (!stat.isDirectory()) {
    throw new DashboardHttpError(404, `Evolution Lab hub "${safeSlug}" is not a directory.`);
  }
  return realHub;
}

function readJsonSafe(filePath: string): unknown {
  const raw = fs.readFileSync(filePath, 'utf8');
  return JSON.parse(raw);
}

function toFiniteNumberOrNull(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function toNonNegInt(value: unknown, fallback = 0): number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0
    ? Math.floor(value)
    : fallback;
}

function toStringOrNull(value: unknown): string | null {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : null;
}

function toStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((item): item is string => typeof item === 'string' && item.trim().length > 0);
}

function parseDeliverableCounts(raw: unknown): EvoLabDeliverableCounts {
  if (!isPlainObject(raw)) return emptyDeliverableCounts();
  return {
    gapFiles: toNonNegInt(raw.gapFiles),
    fpFiles: toNonNegInt(raw.fpFiles),
    weldbenchFiles: toNonNegInt(raw.weldbenchFiles),
    prBundles: toNonNegInt(raw.prBundles),
    winnerPatches: toNonNegInt(raw.winnerPatches)
  };
}

function parseHubSummary(raw: unknown): EvoLabHubSummary | null {
  if (!isPlainObject(raw)) return null;
  const rawSlug = toStringOrNull(raw.hubSlug);
  if (!rawSlug || !EVO_LAB_HUB_SLUG_RE.test(rawSlug)) return null;
  const championId = toStringOrNull(raw.championId);
  const championName = championId
    ? resolveEvoLabLineageDisplayName(championId, rawSlug, toStringOrNull(raw.championName))
    : null;
  return {
    hubSlug: rawSlug,
    updatedAtUtc: toStringOrNull(raw.updatedAtUtc),
    paused: Boolean(raw.paused),
    championId,
    ...(championName ? { championName } : {}),
    bestFitness: toFiniteNumberOrNull(raw.bestFitness),
    activeRunningCount: toNonNegInt(raw.activeRunningCount),
    cyclesCompleted: toNonNegInt(raw.cyclesCompleted),
    maxCycles: toNonNegInt(raw.maxCycles, 1),
    deliverableCounts: parseDeliverableCounts(raw.deliverableCounts)
  };
}

function parseBloodlineNode(raw: unknown, hubSlug = 'global'): EvoLabBloodlineNode | null {
  if (!isPlainObject(raw)) return null;
  const lineageId = toStringOrNull(raw.lineageId);
  if (!lineageId) return null;
  const displayName = resolveEvoLabLineageDisplayName(
    lineageId,
    hubSlug,
    toStringOrNull(raw.displayName)
  );
  return {
    lineageId,
    displayName,
    generation: toNonNegInt(raw.generation),
    parentIds: toStringArray(raw.parentIds),
    status: toStringOrNull(raw.status) ?? 'UNKNOWN',
    bestFitness: toFiniteNumberOrNull(raw.bestFitness),
    avgFitness: toFiniteNumberOrNull(raw.avgFitness),
    runsCount: toNonNegInt(raw.runsCount),
    experimentSummary: toStringOrNull(raw.experimentSummary),
    repoSlug: toStringOrNull(raw.repoSlug)
  };
}

function parseRunSummary(
  raw: unknown,
  hubSlug = 'global',
  nameById?: ReadonlyMap<string, string>,
  championId?: string | null,
  championName?: string | null
): EvoLabRunSummary | null {
  if (!isPlainObject(raw)) return null;
  const lineageId = toStringOrNull(raw.lineageId);
  if (!lineageId) return null;
  const rawMode = toStringOrNull(raw.targetMode);
  const targetMode: EvoLabArenaTargetMode | null =
    rawMode === 'roster' || rawMode === 'local' ? rawMode : null;
  const resultChildId = toStringOrNull(raw.resultChildId);
  const lineageName =
    lineageId.toLowerCase() === 'champion'
      ? (championName ?? (championId ? resolveEvoLabLineageDisplayName(championId, hubSlug) : null))
      : resolveEvoLabLineageDisplayName(
          lineageId,
          hubSlug,
          toStringOrNull(raw.lineageName) ?? nameById?.get(lineageId) ?? null
        );
  const resultChildName = resultChildId
    ? resolveEvoLabLineageDisplayName(
        resultChildId,
        hubSlug,
        toStringOrNull(raw.resultChildName) ?? nameById?.get(resultChildId) ?? null
      )
    : null;
  return {
    conversationId: toStringOrNull(raw.conversationId),
    role: toStringOrNull(raw.role) ?? 'run',
    lineageId,
    ...(lineageName ? { lineageName } : {}),
    repoSlug: toStringOrNull(raw.repoSlug),
    ...(targetMode ? { targetMode } : {}),
    runDirName: toStringOrNull(raw.runDirName),
    ...(toStringOrNull(raw.model) ? { model: toStringOrNull(raw.model) } : {}),
    status: toStringOrNull(raw.status) ?? 'UNKNOWN',
    startedAtUtc: toStringOrNull(raw.startedAtUtc),
    completedAtUtc: toStringOrNull(raw.completedAtUtc),
    resultChildId,
    ...(resultChildName ? { resultChildName } : {}),
    fitness: toFiniteNumberOrNull(raw.fitness),
    failureReason: toStringOrNull(raw.failureReason)
  };
}

function parseLatestBout(raw: unknown): EvoLabLatestBout | null {
  if (!isPlainObject(raw)) return null;
  const repoSlug = toStringOrNull(raw.repoSlug);
  const lineageId = toStringOrNull(raw.lineageId);
  if (!repoSlug || !lineageId) return null;
  const rawBreakdown = isPlainObject(raw.breakdown) ? raw.breakdown : null;
  return {
    repoSlug,
    runDirLabel: toStringOrNull(raw.runDirLabel),
    compVersion: toFiniteNumberOrNull(raw.compVersion),
    lineageId,
    childId: toStringOrNull(raw.childId),
    fitnessTotal: toFiniteNumberOrNull(raw.fitnessTotal),
    breakdown: rawBreakdown
      ? {
          ...(toFiniteNumberOrNull(rawBreakdown.patchYield) !== null
            ? { patchYield: Number(rawBreakdown.patchYield) }
            : {}),
          ...(toFiniteNumberOrNull(rawBreakdown.bugSignal) !== null
            ? { bugSignal: Number(rawBreakdown.bugSignal) }
            : {}),
          ...(toFiniteNumberOrNull(rawBreakdown.discipline) !== null
            ? { discipline: Number(rawBreakdown.discipline) }
            : {}),
          ...(toFiniteNumberOrNull(rawBreakdown.leanEfficiency) !== null
            ? { leanEfficiency: Number(rawBreakdown.leanEfficiency) }
            : {})
        }
      : null,
    confirmedP0: toNonNegInt(raw.confirmedP0),
    confirmedP1: toNonNegInt(raw.confirmedP1),
    confirmedP2: toNonNegInt(raw.confirmedP2),
    winnerPatchStatus: toStringOrNull(raw.winnerPatchStatus),
    evaluatedAtUtc: toStringOrNull(raw.evaluatedAtUtc)
  };
}

function parseLiveSnapshot(raw: unknown, fallbackHubSlug: string): EvoLabLiveSnapshot | null {
  if (!isPlainObject(raw)) return null;
  const hubSlug = toStringOrNull(raw.hubSlug) ?? fallbackHubSlug;
  const rawChampions = isPlainObject(raw.scopedChampions) ? raw.scopedChampions : {};
  const scopedChampions: Record<string, string> = {};
  for (const [k, v] of Object.entries(rawChampions)) {
    if (typeof v === 'string' && v.trim()) {
      scopedChampions[k] = v.trim();
    }
  }
  const rawDeliv = isPlainObject(raw.factoryDeliverables) ? raw.factoryDeliverables : null;
  const factoryDeliverables: EvoLabFactoryDeliverables = rawDeliv
    ? {
        counts: parseDeliverableCounts(rawDeliv.counts),
        gapFiles: toStringArray(rawDeliv.gapFiles),
        fpFiles: toStringArray(rawDeliv.fpFiles),
        weldbenchFiles: toStringArray(rawDeliv.weldbenchFiles),
        prBundleFiles: toStringArray(rawDeliv.prBundleFiles),
        winnerPatchFiles: toStringArray(rawDeliv.winnerPatchFiles)
      }
    : emptyFactoryDeliverables();

  const bloodlineRaw = Array.isArray(raw.bloodlineSummary) ? raw.bloodlineSummary : [];
  const bloodlineSummary = bloodlineRaw
    .map((entry) => parseBloodlineNode(entry, hubSlug))
    .filter((item): item is EvoLabBloodlineNode => item !== null);
  const nameById = new Map<string, string>();
  for (const node of bloodlineSummary) {
    if (node.displayName) nameById.set(node.lineageId, node.displayName);
  }
  const championId = toStringOrNull(raw.championId);
  const matchedChampionNode = championId
    ? bloodlineSummary.find((n) => n.lineageId === championId)
    : undefined;
  const championName = championId
    ? resolveEvoLabLineageDisplayName(
        championId,
        hubSlug,
        toStringOrNull(raw.championName) ?? matchedChampionNode?.displayName ?? null
      )
    : null;

  const recentRaw = Array.isArray(raw.recentRuns) ? raw.recentRuns : [];
  const recentRuns = recentRaw
    .map((entry) => parseRunSummary(entry, hubSlug, nameById, championId, championName))
    .filter((item): item is EvoLabRunSummary => item !== null)
    .slice(0, 12);

  const activeRaw = Array.isArray(raw.activeRuns) ? raw.activeRuns : [];
  const activeRuns = activeRaw
    .map((entry) => parseRunSummary(entry, hubSlug, nameById, championId, championName))
    .filter((item): item is EvoLabRunSummary => item !== null)
    .slice(0, 12);
  const activeRunsCount = activeRaw.length;

  return {
    hubSlug,
    updatedAtUtc: toStringOrNull(raw.updatedAtUtc),
    paused: Boolean(raw.paused),
    ...(typeof raw.autoFrozen === 'boolean' ? { autoFrozen: raw.autoFrozen } : {}),
    ...(raw.autoFreezeReason !== undefined
      ? { autoFreezeReason: toStringOrNull(raw.autoFreezeReason) }
      : {}),
    ...(typeof raw.consecutiveFailedGenerations === 'number' &&
    Number.isFinite(raw.consecutiveFailedGenerations) &&
    raw.consecutiveFailedGenerations >= 0
      ? { consecutiveFailedGenerations: Math.floor(raw.consecutiveFailedGenerations) }
      : {}),
    autoRotateSeason: Boolean(raw.autoRotateSeason),
    maxConcurrent: toNonNegInt(raw.maxConcurrent, 1),
    maxCycles: toNonNegInt(raw.maxCycles, 1),
    cyclesCompleted: toNonNegInt(raw.cyclesCompleted),
    championId,
    ...(championName ? { championName } : {}),
    scopedChampions,
    bloodlineSummary,
    activeRunsCount,
    activeRuns,
    recentRuns,
    latestBout: parseLatestBout(raw.latestBout),
    factoryDeliverables
  };
}

function defaultRunnerConfig(): EvoLabRunnerConfig {
  return {
    engine: 'local-zero-quota',
    maxConcurrent: 1,
    localEndpointUrl: '',
    modelName: '',
    hasGeminiApiKeyEnv: hasGeminiApiKeyEnv()
  };
}

function hasGeminiApiKeyEnv(): boolean {
  const val = process.env.GEMINI_API_KEY;
  return typeof val === 'string' && val.trim().length > 0;
}

export function validateLocalEndpointUrl(raw: unknown): string {
  if (raw === undefined || raw === null || raw === '') return '';
  if (typeof raw !== 'string') {
    throw new DashboardHttpError(400, 'localEndpointUrl must be a string.');
  }
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (trimmed.length > 256 || CONTROL_CHAR_RE.test(trimmed)) {
    throw new DashboardHttpError(400, 'Invalid localEndpointUrl.');
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new DashboardHttpError(400, 'localEndpointUrl must be a valid loopback HTTP URL.');
  }
  if (parsed.protocol !== 'http:') {
    throw new DashboardHttpError(400, 'localEndpointUrl must use http:// on loopback only.');
  }
  if (parsed.username || parsed.password) {
    throw new DashboardHttpError(400, 'localEndpointUrl must not contain credentials.');
  }
  if (parsed.search || parsed.hash) {
    throw new DashboardHttpError(400, 'localEndpointUrl must not contain query strings or fragments.');
  }
  if (!LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())) {
    throw new DashboardHttpError(
      400,
      'localEndpointUrl must point to a loopback host (127.0.0.1 or localhost).'
    );
  }
  return parsed.toString().replace(/\/$/, '');
}

export function getEvoLabRunnerConfig(stateDir: string): EvoLabRunnerConfig {
  const fallback = defaultRunnerConfig();
  const cfgPath = path.join(path.resolve(stateDir), EVO_LAB_RUNNER_CONFIG_FILE);
  if (!fs.existsSync(cfgPath)) {
    return fallback;
  }
  try {
    const parsed = readJsonSafe(cfgPath);
    if (!isPlainObject(parsed)) return fallback;
    const engine =
      typeof parsed.engine === 'string' && ALLOWED_RUNNER_ENGINES.has(parsed.engine as EvoLabRunnerEngine)
        ? (parsed.engine as EvoLabRunnerEngine)
        : 'local-zero-quota';
    const rawMax = parsed.maxConcurrent;
    const maxConcurrent =
      typeof rawMax === 'number' && Number.isInteger(rawMax) && rawMax >= 1 && rawMax <= 4
        ? rawMax
        : 1;
    let localEndpointUrl = '';
    try {
      localEndpointUrl = validateLocalEndpointUrl(parsed.localEndpointUrl);
    } catch {
      localEndpointUrl = '';
    }
    const modelName =
      typeof parsed.modelName === 'string' && !CONTROL_CHAR_RE.test(parsed.modelName)
        ? parsed.modelName.trim().slice(0, 120)
        : '';
    return {
      engine,
      maxConcurrent,
      localEndpointUrl,
      modelName,
      hasGeminiApiKeyEnv: hasGeminiApiKeyEnv()
    };
  } catch {
    return fallback;
  }
}

export function saveEvoLabRunnerConfig(
  stateDir: string,
  input: unknown
): EvoLabRunnerConfig {
  if (!isPlainObject(input)) {
    throw new DashboardHttpError(400, 'Runner config body must be a JSON object.');
  }

  for (const key of Object.keys(input)) {
    if (FORBIDDEN_SECRET_KEY_RE.test(key)) {
      throw new DashboardHttpError(
        400,
        `Refusing secret field "${key}". Raw API keys and tokens are never accepted or stored on disk.`
      );
    }
    if (!ALLOWED_RUNNER_CONFIG_KEYS.has(key)) {
      throw new DashboardHttpError(400, `Unsupported runner config field "${key}".`);
    }
  }

  const rawEngine = input.engine;
  if (typeof rawEngine !== 'string' || !ALLOWED_RUNNER_ENGINES.has(rawEngine as EvoLabRunnerEngine)) {
    throw new DashboardHttpError(
      400,
      'Invalid runner engine. Expected local-zero-quota, gemini-flash-api, or local-llm-openai-compat.'
    );
  }
  const engine = rawEngine as EvoLabRunnerEngine;

  let maxConcurrent = 1;
  if (input.maxConcurrent !== undefined) {
    if (
      typeof input.maxConcurrent !== 'number' ||
      !Number.isInteger(input.maxConcurrent) ||
      input.maxConcurrent < 1 ||
      input.maxConcurrent > 4
    ) {
      throw new DashboardHttpError(400, 'maxConcurrent must be an integer between 1 and 4.');
    }
    maxConcurrent = input.maxConcurrent;
  }

  const localEndpointUrl = validateLocalEndpointUrl(input.localEndpointUrl);

  let modelName = '';
  if (input.modelName !== undefined) {
    if (typeof input.modelName !== 'string') {
      throw new DashboardHttpError(400, 'modelName must be a string.');
    }
    if (CONTROL_CHAR_RE.test(input.modelName)) {
      throw new DashboardHttpError(400, 'modelName contains invalid control characters.');
    }
    modelName = input.modelName.trim();
    if (modelName.length > 120) {
      throw new DashboardHttpError(400, 'modelName must be 120 characters or fewer.');
    }
  }

  const persisted = {
    engine,
    maxConcurrent,
    localEndpointUrl,
    modelName
  };

  const resolvedStateDir = path.resolve(stateDir);
  fs.mkdirSync(resolvedStateDir, { recursive: true });
  const targetPath = path.join(resolvedStateDir, EVO_LAB_RUNNER_CONFIG_FILE);
  const tmpPath = `${targetPath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmpPath, `${JSON.stringify(persisted, null, 2)}\n`, 'utf8');
  fs.renameSync(tmpPath, targetPath);

  return {
    ...persisted,
    hasGeminiApiKeyEnv: hasGeminiApiKeyEnv()
  };
}

function isValidUtf8Tail(buffer: Buffer): number {
  let end = buffer.length;
  if (end === 0) return 0;
  // Walk back up to 3 continuation bytes (0b10xxxxxx) to inspect the lead byte.
  let idx = end - 1;
  let continuations = 0;
  while (idx >= 0 && continuations < 3 && (buffer[idx]! & 0xc0) === 0x80) {
    idx -= 1;
    continuations += 1;
  }
  if (idx < 0) return end;
  const lead = buffer[idx]!;
  let expectedLen = 1;
  if ((lead & 0x80) === 0) expectedLen = 1;
  else if ((lead & 0xe0) === 0xc0) expectedLen = 2;
  else if ((lead & 0xf0) === 0xe0) expectedLen = 3;
  else if ((lead & 0xf8) === 0xf0) expectedLen = 4;
  else return end;
  const availableLen = end - idx;
  if (availableLen < expectedLen) {
    return idx;
  }
  return end;
}

export function sanitizeExecErrorMessage(err: unknown, fallback: string): string {
  const stderr =
    err && typeof err === 'object' && 'stderr' in err && err.stderr !== undefined
      ? String(err.stderr)
      : '';
  const raw = stderr.trim() || (err instanceof Error ? err.message : fallback);
  const nonEmptyLines = raw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  const errorLine =
    [...nonEmptyLines].reverse().find((line) => /\bERROR:\s*/i.test(line)) ??
    nonEmptyLines[0] ??
    fallback;
  const withoutCmd = errorLine.replace(/^Command failed:\s+.+$/i, fallback);
  return withoutCmd
    .replace(/"[A-Za-z]:\\[^"]+"/g, '"<local-path>"')
    .replace(/[A-Za-z]:\\[^\s"']+/g, '<local-path>')
    .replace(/\/(?:Users|home)\/[^\s"']+/g, '<local-path>')
    .slice(0, 240);
}

export function assertExistingHubWithGenealogy(baseDir: string, hubSlug: string): string {
  const hubDir = resolveHubDir(baseDir, hubSlug);
  const genealogyPath = path.join(hubDir, 'GENEALOGY.json');
  if (!fs.existsSync(genealogyPath)) {
    throw new DashboardHttpError(404, `Evolution Lab hub "${hubSlug}" was not found.`);
  }
  return resolveContainedPath(hubDir, 'GENEALOGY.json');
}

function defaultExecNode(
  scriptPath: string,
  args: string[],
  cwd: string,
  timeoutMs = 20_000
): string {
  return execFileSync(process.execPath, [scriptPath, ...args], {
    cwd,
    encoding: 'utf8',
    timeout: timeoutMs,
    maxBuffer: 2 * 1024 * 1024,
    windowsHide: true
  });
}

function resolveBreedLabScript(baseDir: string): string {
  const realBase = fs.realpathSync(path.resolve(baseDir));
  const scriptsDir = path.join(realBase, 'scripts');
  if (!fs.existsSync(scriptsDir)) {
    throw new DashboardHttpError(404, 'Evolution Lab runner scripts directory is missing.');
  }
  const realScriptsDir = resolveContainedPath(realBase, 'scripts');
  return resolveContainedPath(realScriptsDir, 'breed-lab.mjs');
}

function readEvoLabFlywheelSummary(
  baseDir: string,
  hubSlug: string,
  activeHub: EvoLabLiveSnapshot | null,
  hubs: EvoLabHubSummary[],
  prodweldDir?: string,
  modelName?: string
): EvoLabFlywheelSummary | null {
  try {
    const hubDir = resolveHubDir(baseDir, hubSlug);
    const genealogy = (readJsonSafe(path.join(hubDir, 'GENEALOGY.json')) ?? {}) as Record<string, unknown>;
    const evalHistory = Array.isArray(genealogy.evalHistory) ? genealogy.evalHistory : [];
    let p0 = 0;
    let p1 = 0;
    let p2 = 0;
    let winnerPatches = 0;
    let disprovedClaims = 0;
    let opsecLeaks = 0;
    for (const rawEv of evalHistory) {
      const ev = (rawEv ?? {}) as Record<string, unknown>;
      const k = (ev.kpiSnapshot ?? {}) as Record<string, unknown>;
      p0 += Number(k.confirmedP0 || 0);
      p1 += Number(k.confirmedP1 || 0);
      p2 += Number(k.confirmedP2 || 0);
      if (String(k.winnerPatchStatus || '').toUpperCase() === 'QUALIFIED') winnerPatches += 1;
      disprovedClaims += Number(k.disprovedClaimsCount || 0);
      opsecLeaks += Number(k.opSecLeaksCount || 0);
    }
    const nodesObj = isPlainObject(genealogy.nodes) ? genealogy.nodes : {};
    const lineagesCount = Object.keys(nodesObj).length || (activeHub?.bloodlineSummary?.length ?? 0);
    const tombstonesCount = Array.isArray(genealogy.tombstones) ? genealogy.tombstones.length : 0;

    const receipt = (readJsonSafe(path.join(hubDir, 'AUTO_INGEST_RECEIPT.json')) ?? {}) as Record<string, unknown>;
    const delivCounts = activeHub?.factoryDeliverables?.counts;

    const exchangeDir =
      prodweldDir && fs.existsSync(path.join(prodweldDir, 'audit-exchange'))
        ? path.join(prodweldDir, 'audit-exchange')
        : (() => {
            const resolvedPw = resolveEvoLabProdWeldDir({ workspaceRoot: prodweldDir });
            return resolvedPw ? path.join(resolvedPw, 'audit-exchange') : '';
          })();
    const readExchange = (file: string): Record<string, unknown> => {
      if (!exchangeDir) return {};
      const fp = path.join(exchangeDir, file);
      if (!fs.existsSync(fp)) return {};
      const parsed = readJsonSafe(fp);
      return isPlainObject(parsed) ? parsed : {};
    };

    const bridgeState = readExchange('bridge-sync-state.json');
    const processedFilesCount = isPlainObject(bridgeState.processedFiles)
      ? Object.keys(bridgeState.processedFiles).length
      : 0;
    const quarantineJson = readExchange('bridge-quarantine.json');
    const bridgeQuarantineCount = Array.isArray(quarantineJson.entries) ? quarantineJson.entries.length : 0;
    const discoveryJson = readExchange('discovery-feed.json');
    const ds = isPlainObject(discoveryJson.summary) ? discoveryJson.summary : {};
    const approvalBatch = readExchange('ready-approval-batch.json');
    const ac = isPlainObject(approvalBatch.counts) ? approvalBatch.counts : {};
    const manifestJson = readExchange('auditor-manifest.json');
    const bugClassCount = Array.isArray(manifestJson.auditors)
      ? manifestJson.auditors.reduce((sum: number, a: unknown) => {
          const obj = isPlainObject(a) ? a : {};
          return sum + (Array.isArray(obj.bugClasses) ? obj.bugClasses.length : Number(obj.bugClassCount || 0));
        }, 0) || 314
      : 314;

    const allHubsWinnerPatches = hubs.reduce(
      (sum, h) => sum + Number(h.deliverableCounts?.winnerPatches || 0),
      0
    );
    const allHubsStagedBundles = hubs.reduce(
      (sum, h) => sum + Number(h.deliverableCounts?.gapFiles || 0),
      0
    );

    const activeSummary = hubs.find((h) => h.hubSlug === hubSlug);
    const resolvedModel = typeof modelName === 'string' && modelName.trim() ? modelName.trim() : 'local-ollama';
    return {
      hubSlug,
      localLab: {
        model: resolvedModel,
        totalBouts: evalHistory.length,
        championId: activeHub?.championId ?? activeSummary?.championId ?? 'root',
        championName: activeHub?.championName ?? activeSummary?.championName ?? 'Root',
        lineagesCount,
        tombstonesCount,
        cyclesCompleted: activeHub?.cyclesCompleted ?? activeSummary?.cyclesCompleted ?? 0,
        maxCycles: activeHub?.maxCycles ?? activeSummary?.maxCycles ?? 1,
        allHubsWinnerPatches,
        allHubsStagedBundles
      },
      foodStaged: {
        filesChecked: Number(receipt.filesChecked || 0),
        verifiedBugs: p0 + p1 + p2,
        p0,
        p1,
        p2,
        winnerPatches,
        disprovedClaims,
        stagedGapFiles: Number(delivCounts?.gapFiles ?? activeSummary?.deliverableCounts?.gapFiles ?? 0),
        stagedFpFiles: Number(delivCounts?.fpFiles ?? activeSummary?.deliverableCounts?.fpFiles ?? 0),
        stagedWeldbenchFiles: Number(delivCounts?.weldbenchFiles ?? activeSummary?.deliverableCounts?.weldbenchFiles ?? 0)
      },
      firewall: {
        integrityOk: receipt.integrityOk !== false,
        opsecLeaks,
        rejectedInvalid: Number(receipt.rejectedInvalid || 0),
        quarantinedLocalCount: Number(receipt.quarantinedLocalCount || 0),
        receiverQuarantined: Number(receipt.receiverQuarantined || 0),
        bridgeQuarantineCount,
        warningsCount: Number(receipt.warningsCount || 0),
        duplicatesSkipped: Number(receipt.duplicatesSkipped || 0),
        tier1Approve: Number(ac.tier1Approve || 0),
        tier2Review: Number(ac.tier2Review || 0),
        tier3Dismiss: Number(ac.tier3Dismiss || 0)
      },
      prodweldCore: {
        bugClassCount,
        processedFilesCount,
        digestEvaluated: Number(ds.total || 0),
        digestNew: Number(ds.newAuditorCandidates || 0),
        digestUpgrades: Number(ds.existingAuditorUpgrades || 0),
        digestCovered: Number(ds.alreadyCoveredAliases || 0),
        digestNoise: Number(ds.outOfScopeNoise || 0),
        queuedTotal: Number(ac.total || 0),
        lastIngestAtUtc: typeof receipt.atUtc === 'string' ? receipt.atUtc : null
      }
    };
  } catch {
    return null;
  }
}

export function getEvoLabOverview(
  opts: EvoLabServiceOptions & { hubSlug?: string }
): EvoLabOverviewResponse {
  const { baseDir, configuredViaEnv } = resolveEvoLabBaseDir(opts.baseDir);
  const runnerConfig = getEvoLabRunnerConfig(opts.stateDir);
  const indexPath = path.join(baseDir, 'hubs', 'EVO_LAB_INDEX.json');

  if (!fs.existsSync(baseDir) || !fs.existsSync(indexPath)) {
    return {
      available: false,
      message: 'Evolution Lab index was not found on this machine. Run a local $0 feed sync to initialize.',
      configuredViaEnv,
      updatedAtUtc: null,
      activeHubSlug: null,
      hubs: [],
      activeHub: null,
      runnerConfig
    };
  }

  let parsedIndex: unknown;
  try {
    const safeIndexPath = resolveContainedPath(baseDir, 'hubs/EVO_LAB_INDEX.json');
    parsedIndex = readJsonSafe(safeIndexPath);
  } catch (err) {
    if (err instanceof DashboardHttpError && err.statusCode === 403) {
      throw err;
    }
    return {
      available: false,
      message: 'Evolution Lab index could not be parsed cleanly.',
      configuredViaEnv,
      updatedAtUtc: null,
      activeHubSlug: null,
      hubs: [],
      activeHub: null,
      runnerConfig
    };
  }

  if (!isPlainObject(parsedIndex) || !Array.isArray(parsedIndex.hubs)) {
    return {
      available: false,
      message: 'Evolution Lab index format is invalid.',
      configuredViaEnv,
      updatedAtUtc: null,
      activeHubSlug: null,
      hubs: [],
      activeHub: null,
      runnerConfig
    };
  }

  const hubs = parsedIndex.hubs
    .map(parseHubSummary)
    .filter((h): h is EvoLabHubSummary => h !== null);

  if (hubs.length === 0) {
    return {
      available: true,
      configuredViaEnv,
      updatedAtUtc: toStringOrNull(parsedIndex.updatedAtUtc),
      activeHubSlug: null,
      hubs: [],
      activeHub: null,
      runnerConfig
    };
  }

  let requestedSlug: string | null = null;
  if (opts.hubSlug && opts.hubSlug.trim()) {
    requestedSlug = validateEvoLabHubSlug(opts.hubSlug);
  }

  const loadLiveSnapshotForHub = (hubSlug: string): EvoLabLiveSnapshot | null => {
    try {
      const hubDir = resolveHubDir(baseDir, hubSlug);
      const livePath = resolveContainedPath(hubDir, 'EVO_LAB_LIVE.json');
      const rawLive = readJsonSafe(livePath);
      return parseLiveSnapshot(rawLive, hubSlug);
    } catch (err) {
      if (err instanceof DashboardHttpError && err.statusCode === 403) {
        throw err;
      }
      return null;
    }
  };

  let selectedSummary: EvoLabHubSummary | undefined = requestedSlug
    ? hubs.find((h) => h.hubSlug === requestedSlug)
    : undefined;
  let activeHub: EvoLabLiveSnapshot | null = null;

  if (selectedSummary) {
    activeHub = loadLiveSnapshotForHub(selectedSummary.hubSlug);
  } else {
    const unpausedScoped = hubs.filter((h) => h.hubSlug !== 'global' && !h.paused);
    const rankedActiveCandidates = [
      ...unpausedScoped.filter((h) => h.activeRunningCount > 0),
      ...unpausedScoped.filter((h) => h.activeRunningCount === 0 && h.cyclesCompleted < h.maxCycles),
      ...unpausedScoped.filter((h) => h.activeRunningCount === 0 && h.cyclesCompleted >= h.maxCycles)
    ];

    for (const candidate of rankedActiveCandidates) {
      const live = loadLiveSnapshotForHub(candidate.hubSlug);
      if (!live || !live.paused) {
        selectedSummary = candidate;
        activeHub = live;
        break;
      }
    }

    if (!selectedSummary) {
      selectedSummary =
        hubs.find((h) => h.hubSlug === 'wild-advisoryguard') ??
        hubs.find((h) => h.hubSlug !== 'global') ??
        hubs[0]!;
      activeHub = loadLiveSnapshotForHub(selectedSummary.hubSlug);
    }
  }

  const flywheel = readEvoLabFlywheelSummary(
    baseDir,
    selectedSummary.hubSlug,
    activeHub,
    hubs,
    opts.workspaceRoot,
    runnerConfig.modelName
  );

  return {
    available: true,
    configuredViaEnv,
    updatedAtUtc: toStringOrNull(parsedIndex.updatedAtUtc),
    activeHubSlug: selectedSummary.hubSlug,
    hubs,
    activeHub,
    runnerConfig,
    ...(flywheel ? { flywheel } : {})
  };
}

export function readEvoLabDeliverable(
  hubSlug: string,
  relFile: string,
  opts: Pick<EvoLabServiceOptions, 'baseDir'> = {}
): EvoLabDeliverablePreviewResponse {
  const safeSlug = validateEvoLabHubSlug(hubSlug);
  const { baseDir } = resolveEvoLabBaseDir(opts.baseDir);
  if (!fs.existsSync(baseDir)) {
    throw new DashboardHttpError(404, 'Evolution Lab directory is unavailable.');
  }
  const hubDir = resolveHubDir(baseDir, safeSlug);
  const deliverablesDir = path.join(hubDir, 'deliverables');
  if (!fs.existsSync(deliverablesDir)) {
    throw new DashboardHttpError(404, 'No deliverables directory found for this hub.');
  }
  const realDeliverablesDir = resolveContainedPath(hubDir, 'deliverables');

  const cleanedInput = relFile.trim().replace(/\\/g, '/');
  if (!cleanedInput) {
    throw new DashboardHttpError(400, 'Deliverable file name is required.');
  }
  if (
    path.isAbsolute(relFile.trim()) ||
    DRIVE_LETTER_RE.test(relFile.trim()) ||
    cleanedInput.split('/').some((seg) => seg === '..' || seg === '')
  ) {
    throw new DashboardHttpError(400, 'Deliverable path traversal is not permitted.');
  }

  const innerRel = cleanedInput.startsWith('deliverables/')
    ? cleanedInput.slice('deliverables/'.length)
    : cleanedInput;
  if (!innerRel || innerRel.includes('/')) {
    throw new DashboardHttpError(400, 'Deliverable file must reside directly inside deliverables/.');
  }

  const ext = path.extname(innerRel).toLowerCase();
  if (!ALLOWED_DELIVERABLE_EXTENSIONS.has(ext)) {
    throw new DashboardHttpError(400, 'Deliverable file extension is not permitted for preview.');
  }

  const realFile = resolveContainedPath(realDeliverablesDir, innerRel);
  const stat = fs.statSync(realFile);
  if (!stat.isFile()) {
    throw new DashboardHttpError(404, 'Requested deliverable is not a regular file.');
  }

  const truncated = stat.size > MAX_EVO_LAB_DELIVERABLE_BYTES;
  const readBytes = truncated ? MAX_EVO_LAB_DELIVERABLE_BYTES : stat.size;
  const buffer = Buffer.allocUnsafe(readBytes);
  const fd = fs.openSync(realFile, 'r');
  try {
    fs.readSync(fd, buffer, 0, readBytes, 0);
  } finally {
    fs.closeSync(fd);
  }

  const finalBuffer = truncated ? buffer.subarray(0, isValidUtf8Tail(buffer)) : buffer;

  const kind: EvoLabDeliverablePreviewResponse['kind'] =
    ext === '.md' ? 'markdown' : ext === '.patch' || ext === '.diff' ? 'patch' : 'text';

  return {
    hubSlug: safeSlug,
    file: `deliverables/${innerRel}`,
    kind,
    sizeBytes: stat.size,
    truncated,
    content: finalBuffer.toString('utf8')
  };
}

export function syncEvoLabFeedsLocal(
  hubSlug: string | undefined,
  opts: EvoLabServiceOptions
): EvoLabActionResponse {
  const { baseDir } = resolveEvoLabBaseDir(opts.baseDir);
  if (!fs.existsSync(baseDir)) {
    throw new DashboardHttpError(404, 'Evolution Lab directory is unavailable.');
  }
  const safeSlug = hubSlug && hubSlug.trim() ? validateEvoLabHubSlug(hubSlug) : undefined;
  if (safeSlug) {
    assertExistingHubWithGenealogy(baseDir, safeSlug);
  }
  const scriptPath = resolveBreedLabScript(baseDir);
  const execFn = opts.execNodeFn ?? defaultExecNode;

  const args = safeSlug
    ? ['--crucible-dir', baseDir, '--sync-feed', '--scoped-hub', safeSlug]
    : ['--crucible-dir', baseDir, '--sync-feed', '--all-hubs'];
  try {
    execFn(scriptPath, args, baseDir);
  } catch (err) {
    const msg = sanitizeExecErrorMessage(err, 'Feed sync failed.');
    throw new DashboardHttpError(500, `Evolution Lab feed sync failed: ${msg}`);
  }

  const overview = getEvoLabOverview({ ...opts, hubSlug: safeSlug });
  return {
    ok: true,
    action: 'sync-feed',
    hubSlug: safeSlug ?? overview.activeHubSlug,
    message: safeSlug
      ? `Synced live feed for hub "${safeSlug}" ($0 AI quota).`
      : 'Synced all Evolution Lab hub feeds ($0 AI quota).',
    overview
  };
}

export function toggleEvoLabPauseLocal(
  hubSlug: string,
  paused: boolean,
  opts: EvoLabServiceOptions
): EvoLabActionResponse {
  const safeSlug = validateEvoLabHubSlug(hubSlug);
  if (safeSlug === 'global') {
    throw new DashboardHttpError(
      400,
      'Cannot pause or resume the global root hub directly. Select a scoped hub.'
    );
  }
  const { baseDir } = resolveEvoLabBaseDir(opts.baseDir);
  if (!fs.existsSync(baseDir)) {
    throw new DashboardHttpError(404, 'Evolution Lab directory is unavailable.');
  }
  // Verify the scoped hub exists and is contained before invoking breed-lab.mjs,
  // preventing ensureScopedCrucibleDir from creating phantom hub directories on disk.
  assertExistingHubWithGenealogy(baseDir, safeSlug);
  const scriptPath = resolveBreedLabScript(baseDir);
  const execFn = opts.execNodeFn ?? defaultExecNode;

  const flag = paused ? '--pause' : '--resume';
  try {
    execFn(scriptPath, ['--crucible-dir', baseDir, '--scoped-hub', safeSlug, flag], baseDir);
  } catch (err) {
    const msg = sanitizeExecErrorMessage(err, 'Pause toggle failed.');
    throw new DashboardHttpError(500, `Evolution Lab ${paused ? 'pause' : 'resume'} failed: ${msg}`);
  }

  const overview = getEvoLabOverview({ ...opts, hubSlug: safeSlug });
  return {
    ok: true,
    action: paused ? 'pause' : 'resume',
    hubSlug: safeSlug,
    paused,
    message: paused
      ? `Paused hub "${safeSlug}". No new competition cycles will launch.`
      : `Resumed hub "${safeSlug}".`,
    overview
  };
}

export function setEvoLabAutoRotateSeasonLocal(
  input: EvoLabSetAutoRotateRequest,
  opts: EvoLabServiceOptions
): EvoLabSetAutoRotateResponse {
  const safeSlug = validateEvoLabHubSlug(input.hubSlug);
  if (safeSlug === 'global') {
    throw new DashboardHttpError(
      400,
      'Cannot configure automatic season rotation on the global root hub directly. Select a scoped hub.'
    );
  }
  if (typeof input.enabled !== 'boolean') {
    throw new DashboardHttpError(400, 'enabled must be a boolean.');
  }
  const { baseDir } = resolveEvoLabBaseDir(opts.baseDir);
  if (!fs.existsSync(baseDir)) {
    throw new DashboardHttpError(404, 'Evolution Lab directory is unavailable.');
  }
  assertExistingHubWithGenealogy(baseDir, safeSlug);
  const hubDir = resolveHubDir(baseDir, safeSlug);
  const statePath = path.join(hubDir, 'BREEDING_STATE.json');
  const livePath = path.join(hubDir, 'EVO_LAB_LIVE.json');
  const nowIso = new Date().toISOString();

  // Primary path: delegate to breed-lab.mjs --set-auto-rotate <on|off> so mutations acquire
  // BREEDING_STATE.json.lock and atomically refresh EVO_LAB_LIVE.json + EVO_LAB_INDEX.json.
  let cliPersisted = false;
  try {
    const scriptPath = resolveBreedLabScript(baseDir);
    const execFn = opts.execNodeFn ?? defaultExecNode;
    execFn(
      scriptPath,
      [
        '--crucible-dir',
        baseDir,
        '--scoped-hub',
        safeSlug,
        '--set-auto-rotate',
        input.enabled ? 'on' : 'off',
        '--json'
      ],
      baseDir
    );
    if (fs.existsSync(statePath)) {
      const checkParsed = JSON.parse(fs.readFileSync(statePath, 'utf8')) as unknown;
      if (isPlainObject(checkParsed) && checkParsed.autoRotateSeason === input.enabled) {
        cliPersisted = true;
      }
    }
  } catch {
    // Fallback below if breed-lab.mjs is an older version without --set-auto-rotate
    // or a test stub does not write disk state.
  }

  if (!cliPersisted) {
    let stateObj: Record<string, unknown>;
    if (fs.existsSync(statePath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(statePath, 'utf8')) as unknown;
        stateObj = isPlainObject(parsed) ? { ...parsed } : {};
      } catch {
        throw new DashboardHttpError(500, 'Unable to parse hub BREEDING_STATE.json.');
      }
    } else {
      stateObj = {
        schemaVersion: 'evo-lab-breeding-state/v1',
        hubSlug: safeSlug,
        benchmarkMode: 'paired-dev-holdout',
        championGateMode: 'blind-spot-2-of-3',
        cascadeEnabled: false,
        paused: false,
        maxConcurrent: 2,
        maxCycles: 1,
        cyclesCompleted: 0,
        trackedRuns: [],
        history: []
      };
    }

    stateObj.autoRotateSeason = input.enabled;
    stateObj.updatedAtUtc = nowIso;

    const tmpPath = `${statePath}.${process.pid}.${Date.now()}.tmp`;
    try {
      fs.writeFileSync(tmpPath, `${JSON.stringify(stateObj, null, 2)}\n`, 'utf8');
      fs.renameSync(tmpPath, statePath);
    } catch (err) {
      try {
        if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
      } catch {
        // ignore cleanup failure
      }
      const msg = sanitizeExecErrorMessage(err, 'Failed to persist autoRotateSeason.');
      throw new DashboardHttpError(500, `Evolution Lab auto-rotate update failed: ${msg}`);
    }
  }

  if (fs.existsSync(livePath)) {
    try {
      const liveParsed = JSON.parse(fs.readFileSync(livePath, 'utf8')) as unknown;
      if (isPlainObject(liveParsed) && liveParsed.autoRotateSeason !== input.enabled) {
        const updatedLive = {
          ...liveParsed,
          autoRotateSeason: input.enabled,
          updatedAtUtc: nowIso
        };
        const liveTmp = `${livePath}.${process.pid}.${Date.now()}.tmp`;
        fs.writeFileSync(liveTmp, `${JSON.stringify(updatedLive, null, 2)}\n`, 'utf8');
        fs.renameSync(liveTmp, livePath);
      }
    } catch {
      // non-fatal if live snapshot is absent or locked
    }
  }

  const overview = getEvoLabOverview({ ...opts, hubSlug: safeSlug });
  return {
    ok: true,
    hubSlug: safeSlug,
    autoRotateSeason: input.enabled,
    message: input.enabled
      ? `Enabled automatic wild roster rotation on cycle completion for "${safeSlug}".`
      : `Disabled automatic wild roster rotation on cycle completion for "${safeSlug}".`,
    overview
  };
}

function resolveConfiguredScratchRootArg(explicitScratchRoot?: string): string | null {
  if (explicitScratchRoot && explicitScratchRoot.trim()) {
    return path.resolve(explicitScratchRoot.trim());
  }
  const envRoot = process.env.PRODWELD_EVO_LAB_SCRATCH_DIR;
  if (envRoot && envRoot.trim()) {
    return path.resolve(envRoot.trim());
  }
  return null;
}

export function getEvoLabArenaLauncherReadiness(
  opts: Pick<EvoLabServiceOptions, 'baseDir' | 'execNodeFn'> = {}
): EvoLabArenaLauncherReadiness {
  const { baseDir } = resolveEvoLabBaseDir(opts.baseDir);
  if (!fs.existsSync(baseDir)) {
    return {
      ready: false,
      statusLabel: 'Lab Offline',
      detail: 'Evolution Lab directory was not found on this machine.'
    };
  }
  let scriptPath: string;
  try {
    scriptPath = resolveBreedLabScript(baseDir);
  } catch {
    return {
      ready: false,
      statusLabel: 'Script Missing',
      detail: 'Evolution Lab orchestration script was not found.'
    };
  }
  const execFn = opts.execNodeFn ?? defaultExecNode;
  try {
    const raw = execFn(
      scriptPath,
      ['--crucible-dir', baseDir, '--launcher-status', '--json'],
      baseDir
    );
    const trimmed = String(raw ?? '').trim();
    if (!trimmed) {
      return {
        ready: false,
        statusLabel: 'Unavailable',
        detail: 'Local multi-agent orchestration bridge status is unavailable.'
      };
    }
    const parsed = JSON.parse(trimmed) as unknown;
    if (!isPlainObject(parsed)) {
      return {
        ready: false,
        statusLabel: 'Unavailable',
        detail: 'Local multi-agent orchestration bridge returned an unreadable status.'
      };
    }
    const ready = Boolean(parsed.ready);
    const cloudBridgeReady =
      typeof parsed.cloudBridgeReady === 'boolean' ? parsed.cloudBridgeReady : ready;
    const localOllamaReady =
      typeof parsed.localOllamaReady === 'boolean' ? parsed.localOllamaReady : false;
    const statusLabel =
      toStringOrNull(parsed.statusLabel) ?? (ready ? 'Bridge Ready' : 'Session Required');
    const detail =
      toStringOrNull(parsed.detail) ??
      (ready
        ? 'Local multi-agent orchestration bridge is ready.'
        : 'Multi-agent 3-round arena launch requires an active local agent session.');
    return { ready, cloudBridgeReady, localOllamaReady, statusLabel, detail };
  } catch {
    return {
      ready: false,
      statusLabel: 'Unavailable',
      detail: 'Unable to query local multi-agent orchestration bridge status.'
    };
  }
}

export function launchEvoLabArenaHunt(
  input: EvoLabLaunchArenaHuntRequest,
  opts: EvoLabServiceOptions
): EvoLabLaunchArenaHuntResponse {
  const safeHub = validateEvoLabHubSlug(input.hubSlug);
  const safeLineage = validateEvoLabLineageId(input.lineageId);
  const targetMode = input.targetMode;
  if (targetMode !== 'roster' && targetMode !== 'local') {
    throw new DashboardHttpError(400, 'targetMode must be "roster" or "local".');
  }
  const model: EvoLabArenaModelTier = input.model ?? 'pro';
  if (!ALLOWED_ARENA_MODELS.has(model)) {
    throw new DashboardHttpError(400, 'model must be "local-ollama", "pro", or "flash".');
  }
  const dryRun = Boolean(input.dryRun);

  let safeTargetSlug: string | null = null;
  let canonicalLocalDir: string | null = null;
  if (targetMode === 'roster') {
    if (input.localRepoPath && input.localRepoPath.trim()) {
      throw new DashboardHttpError(
        400,
        'localRepoPath cannot be provided when targetMode is "roster".'
      );
    }
    if (typeof input.targetSlug !== 'string' || !input.targetSlug.trim()) {
      throw new DashboardHttpError(400, 'targetSlug is required when targetMode is "roster".');
    }
    safeTargetSlug = validateEvoLabTargetSlug(input.targetSlug);
  } else {
    if (input.targetSlug && input.targetSlug.trim()) {
      throw new DashboardHttpError(
        400,
        'targetSlug cannot be provided when targetMode is "local".'
      );
    }
    if (typeof input.localRepoPath !== 'string' || !input.localRepoPath.trim()) {
      throw new DashboardHttpError(400, 'localRepoPath is required when targetMode is "local".');
    }
    canonicalLocalDir = validateEvoLabLocalRepoDir(input.localRepoPath);
  }

  const { baseDir } = resolveEvoLabBaseDir(opts.baseDir);
  if (!fs.existsSync(baseDir)) {
    throw new DashboardHttpError(404, 'Evolution Lab directory is unavailable.');
  }
  assertExistingHubWithGenealogy(baseDir, safeHub);
  const scriptPath = resolveBreedLabScript(baseDir);
  const execFn = opts.execNodeFn ?? defaultExecNode;

  const args = [
    '--crucible-dir',
    baseDir,
    '--scoped-hub',
    safeHub,
    '--launch-hunt',
    '--lineage',
    safeLineage,
    '--model',
    model,
    '--json'
  ];
  if (targetMode === 'roster' && safeTargetSlug) {
    args.push('--target', safeTargetSlug);
  } else if (canonicalLocalDir) {
    args.push('--local-repo', canonicalLocalDir);
  }
  const configuredScratch = resolveConfiguredScratchRootArg(opts.scratchRoot);
  if (configuredScratch) {
    args.push('--scratch-root', configuredScratch);
  }
  const prodweldDir = resolveEvoLabProdWeldDir(opts);
  if (prodweldDir) {
    args.push('--prodweld-dir', prodweldDir);
  }
  if (opts.exchangeDir && opts.exchangeDir.trim()) {
    args.push('--exchange-dir', path.resolve(opts.exchangeDir));
  }
  if (dryRun) {
    args.push('--dry-run');
  }

  let stdout: string;
  try {
    stdout = execFn(scriptPath, args, baseDir);
  } catch (err) {
    const stderrText =
      err && typeof err === 'object' && 'stderr' in err && err.stderr !== undefined
        ? String(err.stderr).trim()
        : '';
    const rawDetail = stderrText || (err instanceof Error ? err.message : '');
    if (/\[LAUNCHER_UNAVAILABLE\]/i.test(rawDetail)) {
      throw new DashboardHttpError(
        503,
        'Multi-agent 3-round arena launch is unavailable in this session. Start ProdWeld Desktop from an active agent session with local conversation API credentials to launch live hunts.'
      );
    }
    if (/\[DUPLICATE_ACTIVE_HUNT\]/i.test(rawDetail)) {
      const msg = sanitizeExecErrorMessage(err, 'An arena hunt for this lineage and target is already running.');
      throw new DashboardHttpError(409, msg.replace(/^\[breed-lab\]\s*ERROR:\s*/i, '').replace(/\[DUPLICATE_ACTIVE_HUNT\]\s*/i, ''));
    }
    if (/\[INVALID_INPUT\]/i.test(rawDetail)) {
      const msg = sanitizeExecErrorMessage(err, 'Invalid arena hunt parameters.');
      throw new DashboardHttpError(400, msg.replace(/^\[breed-lab\]\s*ERROR:\s*/i, '').replace(/\[INVALID_INPUT\]\s*/i, ''));
    }
    const msg = sanitizeExecErrorMessage(err, 'Arena hunt launch failed.');
    throw new DashboardHttpError(500, `Evolution Lab arena hunt launch failed: ${msg}`);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(String(stdout ?? '').trim());
  } catch {
    throw new DashboardHttpError(500, 'Evolution Lab arena launcher returned an invalid response.');
  }
  if (!isPlainObject(parsed) || parsed.ok !== true) {
    throw new DashboardHttpError(500, 'Evolution Lab arena launcher did not confirm launch.');
  }

  const resolvedLineage = toStringOrNull(parsed.lineageId) ?? safeLineage;
  const targetRepoSlug =
    toStringOrNull(parsed.targetRepoSlug) ??
    (targetMode === 'roster' ? (safeTargetSlug ?? 'unknown') : `local/${path.basename(canonicalLocalDir ?? 'project')}`);
  const targetSlug = toStringOrNull(parsed.targetSlug) ?? (safeTargetSlug ?? 'local-project');
  const conversationId = toStringOrNull(parsed.conversationId);
  const runDirName = toStringOrNull(parsed.runDirName);
  const usedModel: EvoLabArenaModelTier =
    parsed.model === 'local-ollama'
      ? 'local-ollama'
      : parsed.model === 'flash'
        ? 'flash'
        : 'pro';
  const status = toStringOrNull(parsed.status) ?? (dryRun ? 'DRY_RUN' : 'RUNNING');
  const startedAtUtc = toStringOrNull(parsed.startedAtUtc);

  const overview = getEvoLabOverview({ ...opts, hubSlug: safeHub });
  const matchedNode = overview.activeHub?.bloodlineSummary.find(
    (n) => n.lineageId === resolvedLineage
  );
  const resolvedLineageName =
    resolvedLineage.toLowerCase() === 'champion'
      ? (overview.activeHub?.championName ??
        (overview.activeHub?.championId
          ? resolveEvoLabLineageDisplayName(overview.activeHub.championId, safeHub)
          : null))
      : resolveEvoLabLineageDisplayName(
          resolvedLineage,
          safeHub,
          matchedNode?.displayName ?? null
        );

  const hunt: EvoLabLaunchedArenaHunt = {
    hubSlug: safeHub,
    lineageId: resolvedLineage,
    ...(resolvedLineageName ? { lineageName: resolvedLineageName } : {}),
    targetMode,
    targetRepoSlug,
    targetSlug,
    conversationId,
    conversationRef:
      usedModel === 'local-ollama'
        ? null
        : (toStringOrNull(parsed.conversationRef) ??
          (conversationId ? `conversation://${conversationId}` : null)),
    runDirName,
    model: usedModel,
    status,
    startedAtUtc,
    dryRun
  };
  return {
    ok: true,
    message: dryRun
      ? `Dry-run validated: ${usedModel === 'local-ollama' ? '$0 local GPU' : '3-round'} arena hunt ready for "${resolvedLineage}" on "${targetRepoSlug}" (${runDirName ?? 'next round'}).`
      : usedModel === 'local-ollama'
        ? `Launched $0 local GPU arena hunt (Ollama) for "${resolvedLineage}" on "${targetRepoSlug}"${runDirName ? ` (${runDirName})` : ''}.`
        : `Launched full 3-round arena hunt for "${resolvedLineage}" on "${targetRepoSlug}"${runDirName ? ` (${runDirName})` : ''}.`,
    hunt,
    overview
  };
}

export function reconcileEvoLabHuntsLocal(
  hubSlug: string,
  opts: EvoLabServiceOptions
): EvoLabActionResponse {
  const safeSlug = validateEvoLabHubSlug(hubSlug);
  const { baseDir } = resolveEvoLabBaseDir(opts.baseDir);
  if (!fs.existsSync(baseDir)) {
    throw new DashboardHttpError(404, 'Evolution Lab directory is unavailable.');
  }
  assertExistingHubWithGenealogy(baseDir, safeSlug);
  const scriptPath = resolveBreedLabScript(baseDir);
  const execFn = opts.execNodeFn ?? defaultExecNode;

  const args = ['--crucible-dir', baseDir, '--scoped-hub', safeSlug, '--reconcile-hunts', '--json'];
  const configuredScratch = resolveConfiguredScratchRootArg(opts.scratchRoot);
  if (configuredScratch) {
    args.push('--scratch-root', configuredScratch);
  }
  const prodweldDir = resolveEvoLabProdWeldDir(opts);
  if (prodweldDir) {
    args.push('--prodweld-dir', prodweldDir);
  }
  if (opts.exchangeDir && opts.exchangeDir.trim()) {
    args.push('--exchange-dir', path.resolve(opts.exchangeDir));
  }
  if (opts.skipCliAutoIngest) {
    args.push('--no-auto-ingest');
  }

  let activeCount = 0;
  let reconciledCount = 0;
  try {
    const raw = execFn(scriptPath, args, baseDir);
    const trimmed = String(raw ?? '').trim();
    if (trimmed) {
      const parsed = JSON.parse(trimmed) as unknown;
      if (isPlainObject(parsed)) {
        activeCount = toNonNegInt(parsed.activeCount);
        reconciledCount = toNonNegInt(parsed.reconciledCount);
      }
    }
  } catch (err) {
    const msg = sanitizeExecErrorMessage(err, 'Hunt status sync failed.');
    throw new DashboardHttpError(500, `Evolution Lab hunt status refresh failed: ${msg}`);
  }

  const overview = getEvoLabOverview({ ...opts, hubSlug: safeSlug });
  return {
    ok: true,
    action: 'reconcile-hunts',
    hubSlug: safeSlug,
    affected: reconciledCount,
    message:
      reconciledCount > 0
        ? `Refreshed "${safeSlug}": ${reconciledCount} hunt(s) updated, ${activeCount} active.`
        : `Refreshed "${safeSlug}" hunt tracker (${activeCount} active).`,
    overview
  };
}

export function tickEvoLabTournamentLocal(
  input: EvoLabTickTournamentRequest,
  opts: EvoLabServiceOptions
): EvoLabTickTournamentResponse {
  const safeSlug = validateEvoLabHubSlug(input.hubSlug);
  if (safeSlug === 'global') {
    throw new DashboardHttpError(
      400,
      'Cannot run a breeding tournament tick on the global root hub directly. Select a scoped hub.'
    );
  }
  const model: EvoLabArenaModelTier = input.model ?? 'local-ollama';
  if (!ALLOWED_ARENA_MODELS.has(model)) {
    throw new DashboardHttpError(400, 'model must be "local-ollama", "pro", or "flash".');
  }
  let maxConcurrent: number | null = null;
  if (input.maxConcurrent !== undefined) {
    if (
      typeof input.maxConcurrent !== 'number' ||
      !Number.isInteger(input.maxConcurrent) ||
      input.maxConcurrent < 1 ||
      input.maxConcurrent > 4
    ) {
      throw new DashboardHttpError(400, 'maxConcurrent must be an integer between 1 and 4.');
    }
    maxConcurrent = input.maxConcurrent;
  }
  const dryRun = Boolean(input.dryRun);

  const { baseDir } = resolveEvoLabBaseDir(opts.baseDir);
  if (!fs.existsSync(baseDir)) {
    throw new DashboardHttpError(404, 'Evolution Lab directory is unavailable.');
  }
  assertExistingHubWithGenealogy(baseDir, safeSlug);
  const scriptPath = resolveBreedLabScript(baseDir);
  const execFn = opts.execNodeFn ?? defaultExecNode;

  const args = [
    '--crucible-dir',
    baseDir,
    '--scoped-hub',
    safeSlug,
    '--tick',
    '--model',
    model,
    '--json'
  ];
  if (maxConcurrent !== null) {
    args.push('--max-concurrent', String(maxConcurrent));
  }
  const configuredScratch = resolveConfiguredScratchRootArg(opts.scratchRoot);
  if (configuredScratch) {
    args.push('--scratch-root', configuredScratch);
  }
  const prodweldDir = resolveEvoLabProdWeldDir(opts);
  if (prodweldDir) {
    args.push('--prodweld-dir', prodweldDir);
  }
  if (opts.exchangeDir && opts.exchangeDir.trim()) {
    args.push('--exchange-dir', path.resolve(opts.exchangeDir));
  }
  if (opts.skipCliAutoIngest) {
    args.push('--no-auto-ingest');
  }
  if (dryRun) {
    args.push('--dry-run');
  }

  let stdout: string;
  try {
    stdout = execFn(scriptPath, args, baseDir);
  } catch (err) {
    const stderrText =
      err && typeof err === 'object' && 'stderr' in err && err.stderr !== undefined
        ? String(err.stderr).trim()
        : '';
    const rawDetail = stderrText || (err instanceof Error ? err.message : '');
    if (/\[LAUNCHER_UNAVAILABLE\]/i.test(rawDetail)) {
      throw new DashboardHttpError(
        503,
        model === 'local-ollama'
          ? 'Local Ollama runner is unavailable. Verify Ollama is configured on loopback (http://127.0.0.1:11434/v1).'
          : 'Multi-agent tournament launcher is unavailable in this session.'
      );
    }
    const msg = sanitizeExecErrorMessage(err, 'Tournament tick failed.');
    throw new DashboardHttpError(500, `Evolution Lab tournament tick failed: ${msg}`);
  }

  const parsed = parseTrailingJsonObject(stdout);
  if (!parsed) {
    throw new DashboardHttpError(500, 'Evolution Lab tournament runner returned an invalid response.');
  }

  const planAction = toStringOrNull(parsed.action) ?? 'WAIT';
  const summary = toStringOrNull(parsed.summary) ?? `Tournament tick completed (${planAction}).`;
  const executedCount = Array.isArray(parsed.executedActions) ? parsed.executedActions.length : 0;
  const reconciledCount = Array.isArray(parsed.reconciledEvents) ? parsed.reconciledEvents.length : 0;
  const overview = getEvoLabOverview({ ...opts, hubSlug: safeSlug });

  return {
    ok: true,
    action: 'tick-tournament',
    hubSlug: safeSlug,
    planAction,
    summary,
    executedCount,
    reconciledCount,
    dryRun,
    message: dryRun
      ? `Dry-run tournament preview (${planAction}): ${summary}`
      : `Tournament tick (${planAction}): ${summary}`,
    overview
  };
}

export function unlockEvoLabNewCycleLocal(
  hubSlug: string,
  opts: EvoLabServiceOptions
): EvoLabActionResponse {
  const safeSlug = validateEvoLabHubSlug(hubSlug);
  if (safeSlug === 'global') {
    throw new DashboardHttpError(
      400,
      'Cannot unlock a breeding cycle on the global root hub directly. Select a scoped hub.'
    );
  }
  const { baseDir } = resolveEvoLabBaseDir(opts.baseDir);
  if (!fs.existsSync(baseDir)) {
    throw new DashboardHttpError(404, 'Evolution Lab directory is unavailable.');
  }
  assertExistingHubWithGenealogy(baseDir, safeSlug);
  const scriptPath = resolveBreedLabScript(baseDir);
  const execFn = opts.execNodeFn ?? defaultExecNode;

  let maxCycles: number | null = null;
  try {
    const raw = execFn(
      scriptPath,
      ['--crucible-dir', baseDir, '--scoped-hub', safeSlug, '--new-cycle', '--json'],
      baseDir
    );
    const trimmed = String(raw ?? '').trim();
    if (trimmed) {
      const parsed = JSON.parse(trimmed) as unknown;
      if (isPlainObject(parsed) && typeof parsed.maxCycles === 'number') {
        maxCycles = parsed.maxCycles;
      }
    }
  } catch (err) {
    const msg = sanitizeExecErrorMessage(err, 'Unlocking next cycle failed.');
    if (/hard cap of \d+/i.test(msg)) {
      throw new DashboardHttpError(409, msg.replace(/^\[breed-lab\]\s*ERROR:\s*/i, ''));
    }
    throw new DashboardHttpError(500, `Evolution Lab new-cycle unlock failed: ${msg}`);
  }

  const overview = getEvoLabOverview({ ...opts, hubSlug: safeSlug });
  return {
    ok: true,
    action: 'new-cycle',
    hubSlug: safeSlug,
    message:
      maxCycles !== null
        ? `Unlocked next Darwinian breeding cycle for "${safeSlug}" (maxCycles=${maxCycles}).`
        : `Unlocked next Darwinian breeding cycle for "${safeSlug}".`,
    overview
  };
}

function parseTrailingJsonObject(raw: string): Record<string, unknown> | null {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) return null;
  try {
    const direct = JSON.parse(trimmed) as unknown;
    return isPlainObject(direct) ? direct : null;
  } catch {
    // Fall back only when stdout ends with a JSON object preceded by leading log/warning lines.
    if (!trimmed.endsWith('}')) return null;
    let searchFrom = trimmed.length;
    while (searchFrom > 0) {
      const idx = trimmed.lastIndexOf('\n{', searchFrom - 1);
      if (idx === -1) break;
      try {
        const candidate = JSON.parse(trimmed.slice(idx + 1)) as unknown;
        if (isPlainObject(candidate)) return candidate;
      } catch {
        // Keep scanning backwards for an earlier newline-aligned opening brace.
      }
      searchFrom = idx;
    }
    return null;
  }
}

function defaultExecNodeAsync(
  scriptPath: string,
  args: string[],
  cwd: string,
  signal?: AbortSignal
): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    execFile(
      process.execPath,
      [scriptPath, ...args],
      {
        cwd,
        encoding: 'utf8',
        timeout: 20_000,
        maxBuffer: 2 * 1024 * 1024,
        windowsHide: true,
        ...(signal ? { signal } : {})
      },
      (err, stdout, stderr) => {
        if (err) {
          const enriched = err as Error & { stderr?: string; stdout?: string };
          if (stderr && !enriched.stderr) enriched.stderr = String(stderr);
          if (stdout && !enriched.stdout) enriched.stdout = String(stdout);
          reject(enriched);
          return;
        }
        resolve(String(stdout ?? ''));
      }
    );
  });
}

export function retryEvoLabFailedRunsLocal(
  hubSlug: string,
  opts: EvoLabServiceOptions
): EvoLabActionResponse {
  return manageEvoLabFailedRunsLocal(hubSlug, 'retry-failed', opts);
}

export function clearEvoLabFailedRunsLocal(
  hubSlug: string,
  opts: EvoLabServiceOptions
): EvoLabActionResponse {
  return manageEvoLabFailedRunsLocal(hubSlug, 'clear-failed', opts);
}

function manageEvoLabFailedRunsLocal(
  hubSlug: string,
  action: 'retry-failed' | 'clear-failed',
  opts: EvoLabServiceOptions
): EvoLabActionResponse {
  const safeSlug = validateEvoLabHubSlug(hubSlug);
  if (safeSlug === 'global') {
    throw new DashboardHttpError(
      400,
      'Cannot modify failed runs on the global root hub directly. Select a scoped hub.'
    );
  }
  const { baseDir } = resolveEvoLabBaseDir(opts.baseDir);
  if (!fs.existsSync(baseDir)) {
    throw new DashboardHttpError(404, 'Evolution Lab directory is unavailable.');
  }
  assertExistingHubWithGenealogy(baseDir, safeSlug);
  const scriptPath = resolveBreedLabScript(baseDir);
  const execFn = opts.execNodeFn ?? defaultExecNode;

  let affected = 0;
  try {
    const raw = execFn(
      scriptPath,
      ['--crucible-dir', baseDir, '--scoped-hub', safeSlug, `--${action}`, '--json'],
      baseDir
    );
    const trimmed = String(raw ?? '').trim();
    if (trimmed) {
      const parsed = JSON.parse(trimmed) as unknown;
      if (isPlainObject(parsed)) {
        affected = toNonNegInt(parsed.affected);
      }
    }
  } catch (err) {
    const msg = sanitizeExecErrorMessage(err, `Failed to run ${action}.`);
    throw new DashboardHttpError(500, `Evolution Lab ${action} failed: ${msg}`);
  }

  const overview = getEvoLabOverview({ ...opts, hubSlug: safeSlug });
  const verb = action === 'retry-failed' ? 're-queued for retry' : 'archived cleanly';
  return {
    ok: true,
    action,
    hubSlug: safeSlug,
    affected,
    message:
      affected > 0
        ? `Marked ${affected} failed run(s) in "${safeSlug}" as ${verb} (audit history preserved).`
        : `No FAILED runs found in "${safeSlug}".`,
    overview
  };
}

export function promoteEvoLabChampionLocal(
  input: EvoLabPromoteChampionRequest,
  opts: EvoLabServiceOptions
): EvoLabActionResponse {
  const safeFromHub = validateEvoLabHubSlug(input.fromHub);
  if (safeFromHub === 'global') {
    throw new DashboardHttpError(
      400,
      'Cannot promote from the global hub. Select a scoped hub as the promotion source.'
    );
  }
  const safeToHub = input.toHub !== undefined ? validateEvoLabHubSlug(input.toHub) : 'global';
  if (safeFromHub === safeToHub) {
    throw new DashboardHttpError(400, 'Source hub and destination hub must be different.');
  }
  const safeLineage =
    input.lineageId !== undefined && input.lineageId.trim().length > 0
      ? validateEvoLabLineageId(input.lineageId)
      : null;
  const dryRun = Boolean(input.dryRun);

  const { baseDir } = resolveEvoLabBaseDir(opts.baseDir);
  if (!fs.existsSync(baseDir)) {
    throw new DashboardHttpError(404, 'Evolution Lab directory is unavailable.');
  }
  assertExistingHubWithGenealogy(baseDir, safeFromHub);
  const scriptPath = resolveBreedLabScript(baseDir);
  const execFn = opts.execNodeFn ?? defaultExecNode;

  const args = [
    '--crucible-dir',
    baseDir,
    '--promote-champion',
    '--from-hub',
    safeFromHub,
    '--to-hub',
    safeToHub,
    '--json'
  ];
  if (safeLineage) {
    args.push('--lineage', safeLineage);
  }
  if (dryRun) {
    args.push('--dry-run');
  }

  let promotedId: string | null = null;
  let srcLineageId: string | null = safeLineage;
  try {
    const raw = execFn(scriptPath, args, baseDir);
    const trimmed = String(raw ?? '').trim();
    if (trimmed) {
      const parsed = JSON.parse(trimmed) as unknown;
      if (isPlainObject(parsed)) {
        promotedId = toStringOrNull(parsed.promotedId);
        srcLineageId = toStringOrNull(parsed.srcLineageId) ?? srcLineageId;
      }
    }
  } catch (err) {
    const msg = sanitizeExecErrorMessage(err, 'Champion promotion failed.');
    if (/not found|requires|cannot promote|unrun|archived|safety spine/i.test(msg)) {
      throw new DashboardHttpError(409, msg.replace(/^\[breed-lab\]\s*ERROR:\s*/i, ''));
    }
    throw new DashboardHttpError(500, `Evolution Lab champion promotion failed: ${msg}`);
  }

  const overview = getEvoLabOverview({ ...opts, hubSlug: safeFromHub });
  return {
    ok: true,
    action: 'promote-champion',
    hubSlug: safeFromHub,
    promotedId,
    message: dryRun
      ? `Dry-run validated: would promote "${safeFromHub}:${srcLineageId ?? 'champion'}" -> "${safeToHub}:${promotedId ?? 'candidate'}".`
      : `Promoted "${safeFromHub}:${srcLineageId ?? 'champion'}" -> "${safeToHub}:${promotedId ?? 'candidate'}".`,
    overview
  };
}

export function initEvoLabHubLocal(
  input: EvoLabInitHubRequest,
  opts: EvoLabServiceOptions
): EvoLabActionResponse {
  const safeSlug = validateEvoLabHubSlug(input.hubSlug);
  if (safeSlug === 'global') {
    throw new DashboardHttpError(
      400,
      'Hub slug "global" is reserved. Choose a scoped hub name (e.g., wild-darwin-v2).'
    );
  }
  const benchmarkMode = input.benchmarkMode ?? 'paired-dev-holdout';
  if (benchmarkMode !== 'paired-dev-holdout' && benchmarkMode !== 'rotating') {
    throw new DashboardHttpError(
      400,
      'benchmarkMode must be "paired-dev-holdout" or "rotating".'
    );
  }
  const maxConcurrent = input.maxConcurrent ?? 1;
  if (!Number.isInteger(maxConcurrent) || maxConcurrent < 1 || maxConcurrent > 4) {
    throw new DashboardHttpError(400, 'maxConcurrent must be an integer between 1 and 4.');
  }
  const maxCycles = input.maxCycles ?? 2;
  if (!Number.isInteger(maxCycles) || maxCycles < 1 || maxCycles > EVO_LAB_MAX_CYCLES_CAP) {
    throw new DashboardHttpError(400, `maxCycles must be an integer between 1 and ${EVO_LAB_MAX_CYCLES_CAP}.`);
  }
  const model: EvoLabArenaModelTier = input.model ?? 'local-ollama';
  if (!ALLOWED_ARENA_MODELS.has(model)) {
    throw new DashboardHttpError(400, 'model must be "local-ollama", "pro", or "flash".');
  }

  const { baseDir } = resolveEvoLabBaseDir(opts.baseDir);
  if (!fs.existsSync(baseDir)) {
    throw new DashboardHttpError(404, 'Evolution Lab directory is unavailable.');
  }
  const existingHubDir = path.join(baseDir, 'hubs', safeSlug);
  if (fs.existsSync(path.join(existingHubDir, 'GENEALOGY.json'))) {
    throw new DashboardHttpError(
      409,
      `Evolution Lab hub "${safeSlug}" already exists. Select it from the hub picker instead.`
    );
  }
  const scriptPath = resolveBreedLabScript(baseDir);
  const execFn = opts.execNodeFn ?? defaultExecNode;

  const args = [
    '--crucible-dir',
    baseDir,
    '--scoped-hub',
    safeSlug,
    '--init',
    '--benchmark-mode',
    benchmarkMode,
    '--max-concurrent',
    String(maxConcurrent),
    '--max-cycles',
    String(maxCycles),
    '--model',
    model,
    '--json'
  ];

  try {
    execFn(scriptPath, args, baseDir);
  } catch (err) {
    const msg = sanitizeExecErrorMessage(err, 'Hub initialization failed.');
    throw new DashboardHttpError(500, `Evolution Lab hub initialization failed: ${msg}`);
  }

  const overview = getEvoLabOverview({ ...opts, hubSlug: safeSlug });
  return {
    ok: true,
    action: 'init-hub',
    hubSlug: safeSlug,
    message: `Initialized new Evolution Lab hub "${safeSlug}" (${benchmarkMode}, maxCycles=${maxCycles}, model=${model}).`,
    overview
  };
}

const GITHUB_OWNER_REPO_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$/;

export function validateEvoLabGitHubRepoSlug(rawSlug: string): string {
  const cleaned = String(rawSlug ?? '')
    .trim()
    .replace(/^https?:\/\/github\.com\//i, '')
    .replace(/\.git$/i, '')
    .replace(/\/+$/, '');
  if (
    !cleaned ||
    cleaned.startsWith('-') ||
    cleaned.includes('..') ||
    cleaned.includes('\\') ||
    CONTROL_CHAR_RE.test(cleaned) ||
    !GITHUB_OWNER_REPO_RE.test(cleaned)
  ) {
    throw new DashboardHttpError(
      400,
      'Invalid repository slug. Expected GitHub format "<owner>/<repo>" (no flags or path traversal).'
    );
  }
  return cleaned;
}

export function getEvoLabRosterPool(
  hubSlug: string | undefined,
  opts: Pick<EvoLabServiceOptions, 'baseDir' | 'workspaceRoot' | 'exchangeDir' | 'scratchRoot' | 'execNodeFn'> = {}
): EvoLabRosterPoolSummary | null {
  const { baseDir } = resolveEvoLabBaseDir(opts.baseDir);
  if (!fs.existsSync(baseDir)) return null;
  let scriptPath: string;
  try {
    scriptPath = resolveBreedLabScript(baseDir);
  } catch {
    return null;
  }
  const args = ['--crucible-dir', baseDir, '--pool-status', '--pool-limit', '12', '--json'];
  if (hubSlug && hubSlug.trim() && hubSlug.trim() !== 'global') {
    try {
      args.push('--scoped-hub', validateEvoLabHubSlug(hubSlug));
    } catch {
      // ignore invalid hub override for read-only pool probe
    }
  }
  const prodweldDir = resolveEvoLabProdWeldDir(opts);
  if (prodweldDir) {
    args.push('--prodweld-dir', prodweldDir);
  }
  if (opts.exchangeDir && opts.exchangeDir.trim()) {
    args.push('--exchange-dir', path.resolve(opts.exchangeDir));
  }
  const configuredScratch = resolveConfiguredScratchRootArg(opts.scratchRoot);
  if (configuredScratch) {
    args.push('--scratch-root', configuredScratch);
  }
  const execFn = opts.execNodeFn ?? defaultExecNode;
  try {
    const raw = execFn(scriptPath, args, baseDir);
    const parsed = parseTrailingJsonObject(raw);
    if (!parsed) return null;
    const suggestedTargets: EvoLabPoolCandidate[] = Array.isArray(parsed.suggestedTargets)
      ? parsed.suggestedTargets
          .map((item): EvoLabPoolCandidate | null => {
            if (!isPlainObject(item)) return null;
            const repoSlug = toStringOrNull(item.repoSlug);
            const slug = toStringOrNull(item.slug);
            if (!repoSlug || !slug) return null;
            return {
              repoSlug,
              slug,
              category: toStringOrNull(item.category) ?? 'general-js-ts',
              spdxLicense: toStringOrNull(item.spdxLicense) ?? 'MIT',
              pinnedSha: toStringOrNull(item.pinnedSha),
              source: toStringOrNull(item.source) ?? 'dev-tune'
            };
          })
          .filter((x): x is EvoLabPoolCandidate => x !== null)
      : [];
    return {
      poolSize: toNonNegInt(parsed.poolSize),
      blindReposLocked: toNonNegInt(parsed.blindReposLocked),
      quarantinedCount: toNonNegInt(parsed.quarantinedCount),
      activeCount: toNonNegInt(parsed.activeCount),
      availableFreshCount: toNonNegInt(parsed.availableFreshCount),
      suggestedTargets
    };
  } catch {
    return null;
  }
}

export function addEvoLabRosterTargetLocal(
  input: EvoLabAddTargetRequest,
  opts: EvoLabServiceOptions
): EvoLabAddTargetResponse {
  const safeRepoSlug = validateEvoLabGitHubRepoSlug(input.repoSlug);
  const safeHub =
    input.hubSlug && input.hubSlug.trim() ? validateEvoLabHubSlug(input.hubSlug) : undefined;
  const { baseDir } = resolveEvoLabBaseDir(opts.baseDir);
  if (!fs.existsSync(baseDir)) {
    throw new DashboardHttpError(404, 'Evolution Lab directory is unavailable.');
  }
  const scriptPath = resolveBreedLabScript(baseDir);
  const execFn = opts.execNodeFn ?? defaultExecNode;

  const args = ['--crucible-dir', baseDir, '--add-target', safeRepoSlug, '--json'];
  if (safeHub && safeHub !== 'global') {
    args.push('--scoped-hub', safeHub);
  }
  const prodweldDir = resolveEvoLabProdWeldDir(opts);
  if (prodweldDir) {
    args.push('--prodweld-dir', prodweldDir);
  }
  if (opts.exchangeDir && opts.exchangeDir.trim()) {
    args.push('--exchange-dir', path.resolve(opts.exchangeDir));
  }
  const configuredScratch = resolveConfiguredScratchRootArg(opts.scratchRoot);
  if (configuredScratch) {
    args.push('--scratch-root', configuredScratch);
  }

  let raw: string;
  try {
    raw = execFn(scriptPath, args, baseDir);
  } catch (err) {
    const stderrText =
      err && typeof err === 'object' && 'stderr' in err && err.stderr !== undefined
        ? String(err.stderr).trim()
        : '';
    const rawDetail = stderrText || (err instanceof Error ? err.message : '');
    if (/\[BLIND_HOLDOUT_BLOCKED\]/i.test(rawDetail)) {
      throw new DashboardHttpError(
        409,
        `Cannot add "${safeRepoSlug}": it belongs to ProdWeld's sealed held-out-blind benchmark split and is permanently locked out of WILD_TARGET_ROSTER.json.`
      );
    }
    const msg = sanitizeExecErrorMessage(err, 'Adding wild repository target failed.');
    throw new DashboardHttpError(500, `Evolution Lab add target failed: ${msg}`);
  }

  const parsed = parseTrailingJsonObject(raw);
  if (!parsed) {
    throw new DashboardHttpError(500, 'Evolution Lab add-target returned an unreadable response.');
  }
  const added = Boolean(parsed.added);
  const targetObj = isPlainObject(parsed.target) ? parsed.target : null;
  const targetSlug = toStringOrNull(targetObj?.slug) ?? safeRepoSlug;
  const overview = getEvoLabOverview({ ...opts, hubSlug: safeHub });

  return {
    ok: true,
    added,
    repoSlug: toStringOrNull(targetObj?.repoSlug) ?? safeRepoSlug,
    targetSlug,
    message: added
      ? `Added "${safeRepoSlug}" (${targetSlug}) to WILD_TARGET_ROSTER.json.`
      : `"${safeRepoSlug}" is already in WILD_TARGET_ROSTER.json.`,
    overview
  };
}

export function rotateEvoLabSeasonLocal(
  input: EvoLabRotateSeasonRequest,
  opts: EvoLabServiceOptions
): EvoLabRotateSeasonResponse {
  const safeHub = validateEvoLabHubSlug(input.hubSlug);
  if (safeHub === 'global') {
    throw new DashboardHttpError(
      400,
      'Cannot rotate wild targets from the global root hub directly. Select a scoped hub.'
    );
  }
  const replaceCount = input.replaceCount ?? 2;
  if (!Number.isInteger(replaceCount) || replaceCount < 1 || replaceCount > 5) {
    throw new DashboardHttpError(400, 'replaceCount must be an integer between 1 and 5.');
  }
  const maxCachedClones = input.maxCachedClones ?? 12;
  if (!Number.isInteger(maxCachedClones) || maxCachedClones < 3 || maxCachedClones > 40) {
    throw new DashboardHttpError(400, 'maxCachedClones must be an integer between 3 and 40.');
  }
  const dryRun = Boolean(input.dryRun);

  const { baseDir } = resolveEvoLabBaseDir(opts.baseDir);
  if (!fs.existsSync(baseDir)) {
    throw new DashboardHttpError(404, 'Evolution Lab directory is unavailable.');
  }
  assertExistingHubWithGenealogy(baseDir, safeHub);
  const scriptPath = resolveBreedLabScript(baseDir);

  const args = [
    '--crucible-dir',
    baseDir,
    '--scoped-hub',
    safeHub,
    '--rotate-season',
    '--replace-count',
    String(replaceCount),
    '--max-cached',
    String(maxCachedClones),
    '--json'
  ];
  const prodweldDir = resolveEvoLabProdWeldDir(opts);
  if (prodweldDir) {
    args.push('--prodweld-dir', prodweldDir);
  }
  if (opts.exchangeDir && opts.exchangeDir.trim()) {
    args.push('--exchange-dir', path.resolve(opts.exchangeDir));
  }
  const configuredScratch = resolveConfiguredScratchRootArg(opts.scratchRoot);
  if (configuredScratch) {
    args.push('--scratch-root', configuredScratch);
  }
  if (dryRun) {
    args.push('--dry-run');
  }

  let raw: string;
  try {
    raw = opts.execNodeFn
      ? opts.execNodeFn(scriptPath, args, baseDir)
      : defaultExecNode(scriptPath, args, baseDir, dryRun ? 20_000 : 180_000);
  } catch (err) {
    const msg = sanitizeExecErrorMessage(err, 'Season roster rotation failed.');
    throw new DashboardHttpError(500, `Evolution Lab season rotation failed: ${msg}`);
  }

  const parsed = parseTrailingJsonObject(raw);
  if (!parsed) {
    throw new DashboardHttpError(500, 'Evolution Lab season rotation returned an invalid response.');
  }

  const poolSize = toNonNegInt(parsed.poolSize);
  const blindReposLocked = toNonNegInt(parsed.blindReposLocked);
  const rotatedOut = Array.isArray(parsed.rotatedOut)
    ? parsed.rotatedOut.map((s) => String(s)).filter(Boolean)
    : [];
  const admitted = Array.isArray(parsed.admitted)
    ? parsed.admitted
        .filter((a): a is Record<string, unknown> => isPlainObject(a))
        .map((a) => ({
          repoSlug: String(a.repoSlug ?? ''),
          category: String(a.category ?? 'general-js-ts'),
          split: String(a.split ?? 'dev')
        }))
        .filter((a) => a.repoSlug.length > 0)
    : [];
  const newlyQuarantined = Array.isArray(parsed.newlyQuarantined)
    ? parsed.newlyQuarantined
        .filter((q): q is Record<string, unknown> => isPlainObject(q))
        .map((q) => ({
          repoSlug: String(q.repoSlug ?? ''),
          reason: String(q.reason ?? 'Failed validation')
        }))
        .filter((q) => q.repoSlug.length > 0)
    : [];
  const activeTargets = Array.isArray(parsed.activeTargets)
    ? parsed.activeTargets
        .filter((t): t is Record<string, unknown> => isPlainObject(t))
        .map((t) => ({
          repoSlug: String(t.repoSlug ?? ''),
          category: String(t.category ?? 'general-js-ts'),
          split: String(t.split ?? 'dev')
        }))
        .filter((t) => t.repoSlug.length > 0)
    : [];
  const prunedClones = Array.isArray(parsed.prunedClones)
    ? parsed.prunedClones.map((s) => String(s)).filter(Boolean)
    : [];

  const overview = getEvoLabOverview({ ...opts, hubSlug: safeHub });
  const admittedSummary = admitted.map((a) => a.repoSlug).join(', ') || 'none';
  const message = dryRun
    ? `Rotation preview (${poolSize} pool, ${blindReposLocked} blind locked): would draft ${admitted.length} fresh repo(s) [${admittedSummary}].`
    : `Rotated wild roster for "${safeHub}": drafted ${admitted.length} fresh repo(s) [${admittedSummary}]${
        newlyQuarantined.length > 0 ? `, quarantined ${newlyQuarantined.length}` : ''
      } (${blindReposLocked} sealed blind locked).`;

  return {
    ok: true,
    dryRun,
    hubSlug: safeHub,
    poolSize,
    blindReposLocked,
    rotatedOut,
    admitted,
    newlyQuarantined,
    activeTargets,
    prunedClones,
    message,
    overview
  };
}

const MAX_WATCH_LOG_LINES = 60;
const DEFAULT_WATCH_INTERVAL_SEC = 15;
const DEFAULT_WATCH_MAX_TICKS = 60;

export interface EvoLabTournamentWatchManagerOptions {
  now?: () => string;
  sleepMs?: (ms: number, signal: AbortSignal) => Promise<void>;
}

export const GOLD_MINE_CURSOR_FILENAME = 'gold-mine-cursor.json';
export const GOLD_MINE_JOB_FILENAME = 'gold-mine-job.json';
export const GOLD_MINE_BATCH_SIZE = 3;

export interface GoldMineCursorState {
  schemaVersion: 'prodweld-gold-mine-cursor/v1';
  offset: number;
  batchSize: number;
  totalRuns: number;
  lastHubSlug: string | null;
  lastRunAtUtc: string | null;
}

function writeJsonAtomic(filePath: string, data: unknown): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const serialized = JSON.stringify(data, null, 2) + '\n';
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmpPath, serialized, 'utf8');
  try {
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup errors
    }
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code === 'EPERM' || code === 'EBUSY' || code === 'EACCES') {
      fs.writeFileSync(filePath, serialized, 'utf8');
      return;
    }
    throw err;
  }
}

export function readGoldMineCursor(exchangeDir: string): GoldMineCursorState {
  const cursorPath = path.join(path.resolve(exchangeDir), GOLD_MINE_CURSOR_FILENAME);
  if (fs.existsSync(cursorPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(cursorPath, 'utf8')) as Record<string, unknown>;
      const offset =
        typeof parsed.offset === 'number' && Number.isInteger(parsed.offset) && parsed.offset >= 0
          ? parsed.offset
          : 0;
      const totalRuns =
        typeof parsed.totalRuns === 'number' && Number.isInteger(parsed.totalRuns) && parsed.totalRuns >= 0
          ? parsed.totalRuns
          : 0;
      return {
        schemaVersion: 'prodweld-gold-mine-cursor/v1',
        offset,
        batchSize: GOLD_MINE_BATCH_SIZE,
        totalRuns,
        lastHubSlug: typeof parsed.lastHubSlug === 'string' ? parsed.lastHubSlug : null,
        lastRunAtUtc: typeof parsed.lastRunAtUtc === 'string' ? parsed.lastRunAtUtc : null
      };
    } catch {
      // fall through to clean default
    }
  }
  return {
    schemaVersion: 'prodweld-gold-mine-cursor/v1',
    offset: 0,
    batchSize: GOLD_MINE_BATCH_SIZE,
    totalRuns: 0,
    lastHubSlug: null,
    lastRunAtUtc: null
  };
}

export function advanceGoldMineCursor(
  exchangeDir: string,
  stepSize: number = GOLD_MINE_BATCH_SIZE,
  hubSlug?: string
): GoldMineCursorState {
  const prev = readGoldMineCursor(exchangeDir);
  const delta = Number.isInteger(stepSize) && stepSize > 0 ? stepSize : GOLD_MINE_BATCH_SIZE;
  const next: GoldMineCursorState = {
    schemaVersion: 'prodweld-gold-mine-cursor/v1',
    offset: prev.offset + delta,
    batchSize: delta,
    totalRuns: prev.totalRuns + 1,
    lastHubSlug: hubSlug ?? prev.lastHubSlug,
    lastRunAtUtc: new Date().toISOString()
  };
  writeJsonAtomic(path.join(path.resolve(exchangeDir), GOLD_MINE_CURSOR_FILENAME), next);
  return next;
}

function execNodeAsyncWithTimeout(
  scriptPath: string,
  args: string[],
  cwd: string,
  timeoutMs: number
): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    execFile(
      process.execPath,
      [scriptPath, ...args],
      {
        cwd,
        encoding: 'utf8',
        timeout: timeoutMs,
        windowsHide: true,
        maxBuffer: 8 * 1024 * 1024
      },
      (err, stdout) => {
        if (err) {
          reject(err);
          return;
        }
        resolve(String(stdout ?? ''));
      }
    );
  });
}

interface ActiveGoldMineRuntime {
  job: EvoLabMineFreshWildJobState;
  promise: Promise<EvoLabMineFreshWildJobState>;
}

const activeGoldMineJobs = new Map<string, ActiveGoldMineRuntime>();

function isPidAlive(pid: unknown): boolean {
  if (typeof pid !== 'number' || !Number.isInteger(pid) || pid <= 0) {
    return false;
  }
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException | null)?.code === 'EPERM';
  }
}

function resolveGoldMineExchangeDir(opts: EvoLabServiceOptions): { prodweldDir: string; exchangeDir: string } {
  const prodweldDir =
    resolveEvoLabProdWeldDir(opts) ||
    (opts.workspaceRoot?.trim() ? path.resolve(opts.workspaceRoot) : process.cwd());
  const exchangeDir = opts.exchangeDir?.trim()
    ? path.resolve(opts.exchangeDir)
    : path.join(prodweldDir, 'audit-exchange');
  return { prodweldDir, exchangeDir };
}

export function getMineFreshWildJobStatusLocal(
  opts: EvoLabServiceOptions
): EvoLabMineFreshWildStatusResponse {
  const { exchangeDir } = resolveGoldMineExchangeDir(opts);
  const active = activeGoldMineJobs.get(exchangeDir);
  if (active) {
    return { ok: true, job: { ...active.job, steps: [...active.job.steps] } };
  }
  const cursor = readGoldMineCursor(exchangeDir);
  const jobPath = path.join(exchangeDir, GOLD_MINE_JOB_FILENAME);
  if (fs.existsSync(jobPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(jobPath, 'utf8')) as Partial<EvoLabMineFreshWildJobState> & {
        ownerPid?: unknown;
      };
      if (parsed && typeof parsed === 'object' && typeof parsed.status === 'string') {
        // Keep status 'running' if another live local process owns the job; otherwise mark stale/interrupted
        const ownedByOtherLivePid =
          parsed.status === 'running' &&
          typeof parsed.ownerPid === 'number' &&
          parsed.ownerPid !== process.pid &&
          isPidAlive(parsed.ownerPid);
        const normalizedStatus =
          parsed.status === 'running' && !ownedByOtherLivePid ? 'failed' : parsed.status;
        const wasInterrupted = normalizedStatus === 'failed' && parsed.status === 'running';
        return {
          ok: true,
          job: {
            jobId: typeof parsed.jobId === 'string' ? parsed.jobId : null,
            hubSlug: typeof parsed.hubSlug === 'string' ? parsed.hubSlug : cursor.lastHubSlug || 'global',
            status: normalizedStatus as EvoLabMineFreshWildJobState['status'],
            offset: typeof parsed.offset === 'number' ? parsed.offset : cursor.offset,
            nextOffset: typeof parsed.nextOffset === 'number' ? parsed.nextOffset : cursor.offset + GOLD_MINE_BATCH_SIZE,
            totalRuns: cursor.totalRuns,
            currentStep: wasInterrupted ? null : (parsed.currentStep ?? null),
            stepsCompleted: typeof parsed.stepsCompleted === 'number' ? parsed.stepsCompleted : 0,
            stepsTotal: typeof parsed.stepsTotal === 'number' ? parsed.stepsTotal : 5,
            steps: Array.isArray(parsed.steps) ? parsed.steps : [],
            startedAtUtc: parsed.startedAtUtc ?? null,
            updatedAtUtc: parsed.updatedAtUtc ?? null,
            finishedAtUtc: parsed.finishedAtUtc ?? null,
            message: wasInterrupted
              ? 'Previous gold-mine job was interrupted before completing.'
              : (typeof parsed.message === 'string' ? parsed.message : 'Ready to mine fresh wild repos.'),
            error: wasInterrupted ? 'Interrupted before completion.' : (parsed.error ?? null)
          }
        };
      }
    } catch {
      // fall through to idle default
    }
  }
  return {
    ok: true,
    job: {
      jobId: null,
      hubSlug: cursor.lastHubSlug || 'global',
      status: 'idle',
      offset: cursor.offset,
      nextOffset: cursor.offset + GOLD_MINE_BATCH_SIZE,
      totalRuns: cursor.totalRuns,
      currentStep: null,
      stepsCompleted: 0,
      stepsTotal: 5,
      steps: [],
      startedAtUtc: null,
      updatedAtUtc: cursor.lastRunAtUtc,
      finishedAtUtc: cursor.lastRunAtUtc,
      message: `Ready to mine next ${GOLD_MINE_BATCH_SIZE} wild repos (cursor offset ${cursor.offset}).`,
      error: null
    }
  };
}

export async function waitForMineFreshWildJob(
  opts: EvoLabServiceOptions
): Promise<EvoLabMineFreshWildJobState> {
  const { exchangeDir } = resolveGoldMineExchangeDir(opts);
  const active = activeGoldMineJobs.get(exchangeDir);
  if (active) {
    return active.promise;
  }
  return getMineFreshWildJobStatusLocal(opts).job;
}

export function mineFreshWildReposLocal(
  hubSlug: string,
  opts: EvoLabServiceOptions
): EvoLabMineFreshWildResponse {
  const safeHub = validateEvoLabHubSlug(hubSlug);
  const { prodweldDir, exchangeDir } = resolveGoldMineExchangeDir(opts);

  // Single-flight guard: return immediately if a gold-mine job is already running (in-process or sibling local PID)
  const existing = activeGoldMineJobs.get(exchangeDir);
  if (existing && existing.job.status === 'running') {
    const snap: EvoLabMineFreshWildJobState = { ...existing.job, steps: [...existing.job.steps] };
    return {
      ok: true,
      started: false,
      alreadyRunning: true,
      status: 'running',
      hubSlug: snap.hubSlug,
      offset: snap.offset,
      nextOffset: snap.nextOffset,
      message: `Gold-mine job already running (${snap.stepsCompleted}/${snap.stepsTotal} · ${snap.currentStep ?? 'working'} · offset ${snap.offset}).`,
      stepsCompleted: snap.stepsCompleted,
      stepsTotal: snap.stepsTotal,
      steps: snap.steps,
      job: snap
    };
  }
  const persistedStatus = getMineFreshWildJobStatusLocal(opts).job;
  if (persistedStatus.status === 'running') {
    return {
      ok: true,
      started: false,
      alreadyRunning: true,
      status: 'running',
      hubSlug: persistedStatus.hubSlug,
      offset: persistedStatus.offset,
      nextOffset: persistedStatus.nextOffset,
      message: `Gold-mine job already running in another local process (${persistedStatus.stepsCompleted}/${persistedStatus.stepsTotal} · ${persistedStatus.currentStep ?? 'working'} · offset ${persistedStatus.offset}).`,
      stepsCompleted: persistedStatus.stepsCompleted,
      stepsTotal: persistedStatus.stepsTotal,
      steps: persistedStatus.steps,
      job: persistedStatus
    };
  }

  const outCorpusDir = path.join(prodweldDir, 'out', 'harvest', 'corpus');
  const kevStatePath = path.join(exchangeDir, 'cisa-kev-snapshot.json');
  const corpusSummaryPath = path.join(outCorpusDir, 'corpusBenchmark.json');
  const cliBundlePath = path.join(prodweldDir, 'dist', 'prodweld-ops.mjs');
  const cliFallbackPath = path.join(prodweldDir, 'packages', 'core', 'dist', 'cli.js');
  const cliPath = fs.existsSync(cliBundlePath)
    ? cliBundlePath
    : fs.existsSync(cliFallbackPath)
      ? cliFallbackPath
      : cliBundlePath;

  if (!opts.execNodeFn && !fs.existsSync(cliPath)) {
    throw new DashboardHttpError(
      500,
      'ProdWeld ops CLI bundle not found (dist/prodweld-ops.mjs). Run npm run build:cli first.'
    );
  }

  const cursor = readGoldMineCursor(exchangeDir);
  const offset = cursor.offset;
  const nextOffset = offset + GOLD_MINE_BATCH_SIZE;
  const nowUtc = new Date().toISOString();
  const jobId = `goldmine-${Date.now()}-${offset}`;
  const jobPath = path.join(exchangeDir, GOLD_MINE_JOB_FILENAME);

  const pipeline: Array<{ step: string; args: string[]; timeoutMs: number }> = [
    {
      step: 'bridge:sync',
      args: ['bridge:sync', '--exchange-dir', exchangeDir],
      timeoutMs: 45_000
    },
    {
      step: 'corpus-harvest',
      args: [
        'corpus-harvest',
        '--max-repos',
        String(GOLD_MINE_BATCH_SIZE),
        '--max-urls',
        String(GOLD_MINE_BATCH_SIZE),
        '--offset',
        String(offset),
        '--tier',
        'fast',
        '--online',
        '--ingest',
        '--exchange-dir',
        exchangeDir,
        '--out',
        outCorpusDir
      ],
      timeoutMs: 180_000
    },
    {
      step: 'feed:mine',
      args: [
        'feed:mine',
        '--online',
        '--ingest',
        '--exchange-dir',
        exchangeDir,
        '--kev-state',
        kevStatePath
      ],
      timeoutMs: 60_000
    },
    {
      step: 'discovery:classify',
      args: [
        'discovery:classify',
        '--exchange-dir',
        exchangeDir,
        '--corpus-summary',
        corpusSummaryPath
      ],
      timeoutMs: 45_000
    },
    {
      step: 'approvals:prepare',
      args: [
        'approvals:prepare',
        '--exchange-dir',
        exchangeDir,
        '--hub',
        safeHub,
        '--source',
        'manual-refresh'
      ],
      timeoutMs: 45_000
    }
  ];

  const job: EvoLabMineFreshWildJobState = {
    jobId,
    hubSlug: safeHub,
    status: 'running',
    offset,
    nextOffset,
    totalRuns: cursor.totalRuns,
    currentStep: pipeline[0]?.step ?? null,
    stepsCompleted: 0,
    stepsTotal: pipeline.length,
    steps: [],
    startedAtUtc: nowUtc,
    updatedAtUtc: nowUtc,
    finishedAtUtc: null,
    message: `Started $0 deterministic gold-mine (offset ${offset} -> ${nextOffset}, ${pipeline.length} steps).`,
    error: null
  };

  const persistJob = () => {
    try {
      // Persist internal ownerPid for cross-process liveness detection without exposing it in API/cloud payloads
      writeJsonAtomic(jobPath, { ...job, ownerPid: process.pid });
    } catch {
      // non-fatal persistence error
    }
  };
  persistJob();

  // Launch asynchronously after yielding to I/O so HTTP 202 / PC Bridge heartbeat flushes immediately
  const runPromise = (async (): Promise<EvoLabMineFreshWildJobState> => {
    await new Promise<void>((resolve) => setImmediate(resolve));
    try {
      for (const item of pipeline) {
        job.currentStep = item.step;
        job.updatedAtUtc = new Date().toISOString();
        persistJob();
        try {
          const rawOut = opts.execNodeFn
            ? await Promise.resolve().then(() => opts.execNodeFn!(cliPath, item.args, prodweldDir))
            : await execNodeAsyncWithTimeout(cliPath, item.args, prodweldDir, item.timeoutMs);
          const stdoutText = String(rawOut || '');
          const lastLine = stdoutText
            .split(/\r?\n/)
            .map((l) => l.trim())
            .filter(Boolean)
            .slice(-1)[0];

          // Defense-in-depth: detect silent exit-0 failures from online miners so the cursor never skips unmined repos
          const corpusZeroRepos =
            item.step === 'corpus-harvest' && /\brepos=0(?:\/\d+)?\b/i.test(stdoutText);
          const feedMineFailedOnline =
            item.step === 'feed:mine' &&
            (/\bAll online feeds failed\b/i.test(stdoutText) ||
              (/\b0 in-scope web\/JS\/API signal\(s\)/i.test(stdoutText) &&
                !/CISA KEV Delta Watcher:/i.test(stdoutText) &&
                (/ArcBeacon v2 skipped\/unavailable/i.test(stdoutText) || /\bfetch failed\b/i.test(stdoutText))));

          if (corpusZeroRepos) {
            job.steps.push({
              step: item.step,
              ok: false,
              detail: sanitizeExecErrorMessage(
                new Error(lastLine || 'Online corpus harvest scanned 0 repos (cursor held).'),
                'Online corpus harvest scanned 0 repos.'
              ).slice(0, 160)
            });
          } else if (feedMineFailedOnline) {
            job.steps.push({
              step: item.step,
              ok: false,
              detail: sanitizeExecErrorMessage(
                new Error(lastLine || 'Online feed mining failed (fetch failed / feeds unavailable).'),
                'Online feed mining failed.'
              ).slice(0, 160)
            });
          } else {
            job.steps.push({
              step: item.step,
              ok: true,
              ...(lastLine ? { detail: sanitizeExecErrorMessage(new Error(lastLine), 'Completed.').slice(0, 160) } : {})
            });
          }
          job.stepsCompleted = job.steps.filter((s) => s.ok).length;
        } catch (err) {
          job.steps.push({
            step: item.step,
            ok: false,
            detail: sanitizeExecErrorMessage(err, `${item.step} failed.`).slice(0, 160)
          });
        }
        job.updatedAtUtc = new Date().toISOString();
        persistJob();
      }

      const doneUtc = new Date().toISOString();
      job.currentStep = null;
      job.finishedAtUtc = doneUtc;
      job.updatedAtUtc = doneUtc;

      if (job.stepsCompleted === 0) {
        job.status = 'failed';
        job.nextOffset = offset;
        job.error = job.steps[0]?.detail ?? 'All gold-mine steps failed.';
        job.message = `Mine Fresh Wild Repos failed on all ${job.stepsTotal} step(s): ${job.error}`;
      } else {
        const corpusStepOk = job.steps.some((s) => s.step === 'corpus-harvest' && s.ok);
        const failedSteps = job.steps.filter((s) => !s.ok).map((s) => s.step);
        job.status = 'completed';
        if (corpusStepOk) {
          const updatedCursor = advanceGoldMineCursor(exchangeDir, GOLD_MINE_BATCH_SIZE, safeHub);
          job.totalRuns = updatedCursor.totalRuns;
          job.nextOffset = updatedCursor.offset;
          job.message =
            failedSteps.length === 0
              ? `Mined fresh wild repos (offset ${offset} -> ${updatedCursor.offset}): ${job.stepsCompleted}/${job.stepsTotal} steps completed and queued into Approvals Hub.`
              : `Mined fresh wild repos (offset ${offset} -> ${updatedCursor.offset}): ${job.stepsCompleted}/${job.stepsTotal} steps completed (${failedSteps.join(', ')} warned).`;
        } else {
          // Hold cursor at current offset so failed corpus-harvest repos are retried instead of skipped
          job.nextOffset = offset;
          job.message = `Gold-mine partially completed (${job.stepsCompleted}/${job.stepsTotal} steps; ${failedSteps.join(', ')} warned). Repo cursor held at offset ${offset} for retry.`;
        }
      }
      persistJob();
      return { ...job, steps: [...job.steps] };
    } finally {
      const cur = activeGoldMineJobs.get(exchangeDir);
      if (cur && cur.job.jobId === jobId) {
        activeGoldMineJobs.delete(exchangeDir);
      }
    }
  })();

  activeGoldMineJobs.set(exchangeDir, { job, promise: runPromise });

  const initialSnap: EvoLabMineFreshWildJobState = { ...job, steps: [...job.steps] };
  return {
    ok: true,
    started: true,
    alreadyRunning: false,
    status: 'running',
    hubSlug: safeHub,
    offset,
    nextOffset,
    message: initialSnap.message,
    stepsCompleted: 0,
    stepsTotal: pipeline.length,
    steps: [],
    job: initialSnap
  };
}

function defaultAbortableSleep(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) return Promise.resolve();
  return new Promise<void>((resolve) => {
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    if (typeof timer.unref === 'function') {
      timer.unref();
    }
    signal.addEventListener('abort', onAbort, { once: true });
  });
}

export class EvoLabTournamentWatchManager {
  private readonly now: () => string;
  private readonly sleepMs: (ms: number, signal: AbortSignal) => Promise<void>;
  private state: EvoLabTournamentWatchState;
  private abortController: AbortController | null = null;
  private activePromise: Promise<void> | null = null;

  constructor(opts: EvoLabTournamentWatchManagerOptions = {}) {
    this.now = opts.now ?? (() => new Date().toISOString());
    this.sleepMs = opts.sleepMs ?? defaultAbortableSleep;
    this.state = {
      status: 'IDLE',
      hubSlug: null,
      model: null,
      maxConcurrent: 1,
      intervalSec: DEFAULT_WATCH_INTERVAL_SEC,
      maxTicks: DEFAULT_WATCH_MAX_TICKS,
      ticksCompleted: 0,
      lastAction: null,
      lastSummary: null,
      startedAtUtc: null,
      updatedAtUtc: null,
      finishedAtUtc: null,
      stopReason: null,
      error: null,
      lastAutoIngestAtUtc: null,
      totalAutoIngestedGaps: 0,
      totalAutoIngestedFps: 0,
      logs: []
    };
  }

  getState(): EvoLabTournamentWatchState {
    return {
      ...this.state,
      logs: [...this.state.logs]
    };
  }

  private pushLog(line: string): void {
    const ts = this.now().slice(11, 19);
    this.state.logs.push(`[${ts}] ${line}`);
    if (this.state.logs.length > MAX_WATCH_LOG_LINES) {
      this.state.logs.splice(0, this.state.logs.length - MAX_WATCH_LOG_LINES);
    }
  }

  start(
    input: EvoLabStartWatchRequest,
    opts: EvoLabServiceOptions
  ): EvoLabTournamentWatchState {
    if (this.state.status === 'RUNNING' || this.activePromise !== null) {
      throw new DashboardHttpError(
        409,
        `Tournament autopilot is already running for "${this.state.hubSlug ?? 'unknown'}". Stop it before starting another.`
      );
    }

    const safeSlug = validateEvoLabHubSlug(input.hubSlug);
    if (safeSlug === 'global') {
      throw new DashboardHttpError(
        400,
        'Cannot start tournament autopilot on the global root hub directly. Select a scoped hub.'
      );
    }
    const model: EvoLabArenaModelTier = input.model ?? 'local-ollama';
    if (!ALLOWED_ARENA_MODELS.has(model)) {
      throw new DashboardHttpError(400, 'model must be "local-ollama", "pro", or "flash".');
    }
    const maxConcurrent = input.maxConcurrent ?? (model === 'local-ollama' ? 1 : 2);
    if (!Number.isInteger(maxConcurrent) || maxConcurrent < 1 || maxConcurrent > 4) {
      throw new DashboardHttpError(400, 'maxConcurrent must be an integer between 1 and 4.');
    }
    const intervalSec = input.intervalSec ?? DEFAULT_WATCH_INTERVAL_SEC;
    if (!Number.isInteger(intervalSec) || intervalSec < 3 || intervalSec > 3600) {
      throw new DashboardHttpError(400, 'intervalSec must be an integer between 3 and 3600.');
    }
    const maxTicks = input.maxTicks ?? DEFAULT_WATCH_MAX_TICKS;
    if (!Number.isInteger(maxTicks) || maxTicks < 1 || maxTicks > 200) {
      throw new DashboardHttpError(400, 'maxTicks must be an integer between 1 and 200.');
    }

    const { baseDir } = resolveEvoLabBaseDir(opts.baseDir);
    if (!fs.existsSync(baseDir)) {
      throw new DashboardHttpError(404, 'Evolution Lab directory is unavailable.');
    }
    assertExistingHubWithGenealogy(baseDir, safeSlug);
    const scriptPath = resolveBreedLabScript(baseDir);

    const startedAtUtc = this.now();
    this.state = {
      status: 'RUNNING',
      hubSlug: safeSlug,
      model,
      maxConcurrent,
      intervalSec,
      maxTicks,
      ticksCompleted: 0,
      lastAction: null,
      lastSummary: null,
      startedAtUtc,
      updatedAtUtc: startedAtUtc,
      finishedAtUtc: null,
      stopReason: null,
      error: null,
      lastAutoIngestAtUtc: null,
      totalAutoIngestedGaps: 0,
      totalAutoIngestedFps: 0,
      logs: []
    };
    this.pushLog(
      `Started autopilot on "${safeSlug}" (model=${model}, maxConcurrent=${maxConcurrent}, interval=${intervalSec}s, maxTicks=${maxTicks}).`
    );

    const controller = new AbortController();
    this.abortController = controller;
    const configuredScratch = resolveConfiguredScratchRootArg(opts.scratchRoot);
    const runExecAsync = (args: string[]): Promise<string> => {
      if (opts.execNodeFn) {
        return Promise.resolve().then(() => opts.execNodeFn!(scriptPath, args, baseDir));
      }
      return defaultExecNodeAsync(scriptPath, args, baseDir, controller.signal);
    };

    let runPromise: Promise<void> | null = null;
    runPromise = (async () => {
      try {
        for (let tickNum = 1; tickNum <= maxTicks; tickNum++) {
          if (controller.signal.aborted) {
            this.state.status = 'STOPPED';
            this.state.stopReason = 'USER_STOPPED';
            this.state.finishedAtUtc = this.now();
            this.state.updatedAtUtc = this.state.finishedAtUtc;
            this.pushLog('Autopilot stopped by operator.');
            return;
          }

          const tickArgs = [
            '--crucible-dir',
            baseDir,
            '--scoped-hub',
            safeSlug,
            '--tick',
            '--model',
            model,
            '--max-concurrent',
            String(maxConcurrent),
            '--json'
          ];
          if (configuredScratch) {
            tickArgs.push('--scratch-root', configuredScratch);
          }
          const resolvedPwDir = resolveEvoLabProdWeldDir(opts);
          if (resolvedPwDir) {
            tickArgs.push('--prodweld-dir', resolvedPwDir);
          }
          if (opts.exchangeDir && opts.exchangeDir.trim()) {
            tickArgs.push('--exchange-dir', path.resolve(opts.exchangeDir));
          }
          const shouldAutoIngestInProcess = Boolean(
            opts.autoIngestStaging !== false && (resolvedPwDir || (opts.workspaceRoot && opts.workspaceRoot.trim()))
          );
          if (shouldAutoIngestInProcess) {
            tickArgs.push('--no-auto-ingest');
          }

          const stdout = await runExecAsync(tickArgs);
          const parsed = parseTrailingJsonObject(stdout);
          if (!parsed) {
            throw new Error('Tournament runner returned invalid JSON output.');
          }

          const planAction = toStringOrNull(parsed.action) ?? 'WAIT';
          const summary =
            toStringOrNull(parsed.summary) ?? `Tick #${tickNum} finished (${planAction}).`;
          const nowUtc = this.now();
          this.state.ticksCompleted = tickNum;
          this.state.lastAction = planAction;
          this.state.lastSummary = summary;
          this.state.updatedAtUtc = nowUtc;
          this.pushLog(`Tick #${tickNum}: ${planAction} — ${summary}`);

          const reconciledList = Array.isArray(parsed.reconciledEvents) ? parsed.reconciledEvents : [];
          const hasCompletedRun = reconciledList.some(
            (ev) => isPlainObject(ev) && String(ev.type ?? '').toUpperCase() === 'COMPLETED'
          );
          const ingestRepoRoot = resolvedPwDir ?? (opts.workspaceRoot?.trim() ? path.resolve(opts.workspaceRoot) : null);
          if (
            shouldAutoIngestInProcess &&
            ingestRepoRoot &&
            (hasCompletedRun || planAction === 'COMPLETE_CYCLE')
          ) {
            try {
              const ingestRes = await ingestEvoLabStagingToBridge(safeSlug, ingestRepoRoot, {
                baseDir: opts.baseDir,
                exchangeDir: opts.exchangeDir,
                now: this.now
              });
              if (ingestRes.status === 'COMPLETED') {
                this.state.lastAutoIngestAtUtc = ingestRes.ranAt;
                this.state.totalAutoIngestedGaps =
                  (this.state.totalAutoIngestedGaps ?? 0) + ingestRes.gaps.ingestedNew;
                this.state.totalAutoIngestedFps =
                  (this.state.totalAutoIngestedFps ?? 0) + ingestRes.fps.ingestedNew;
                const wbNew = ingestRes.weldbench?.ingestedNew ?? 0;
                this.state.totalAutoIngestedWeldbench =
                  (this.state.totalAutoIngestedWeldbench ?? 0) + wbNew;
                const wbNote = wbNew > 0 ? `, +${wbNew} new WeldBench candidate(s)` : '';
                this.pushLog(
                  `Auto-fed ProdWeld Discovery (additive): +${ingestRes.gaps.ingestedNew} new gap(s), +${ingestRes.fps.ingestedNew} new FP(s)${wbNote} from ${ingestRes.filesScanned} staged packet(s).`
                );
              }
            } catch (ingestErr) {
              const safeIngestMsg = sanitizeExecErrorMessage(
                ingestErr,
                'Auto-ingest of staged packets skipped.'
              );
              this.pushLog(`Auto-ingest notice: ${safeIngestMsg}`);
            }
          }

          if (controller.signal.aborted) {
            this.state.status = 'STOPPED';
            this.state.stopReason = 'USER_STOPPED';
            this.state.finishedAtUtc = this.now();
            this.state.updatedAtUtc = this.state.finishedAtUtc;
            this.pushLog('Autopilot stopped by operator.');
            return;
          }

          const parsedState = isPlainObject(parsed.state) ? parsed.state : null;
          const cyclesCompleted = parsedState ? toNonNegInt(parsedState.cyclesCompleted) : 0;
          const maxCyclesVal = parsedState ? Math.max(1, toNonNegInt(parsedState.maxCycles, 1)) : 1;

          if (
            planAction === 'PAUSED' ||
            planAction === 'AUTO_FROZEN' ||
            planAction === 'CYCLE_LIMIT_REACHED'
          ) {
            this.state.status = 'COMPLETED';
            this.state.stopReason = planAction;
            this.state.finishedAtUtc = this.now();
            this.state.updatedAtUtc = this.state.finishedAtUtc;
            this.pushLog(`Autopilot finished cleanly (${planAction}).`);
            return;
          }

          if (planAction === 'COMPLETE_CYCLE' && cyclesCompleted >= maxCyclesVal) {
            this.state.status = 'COMPLETED';
            this.state.stopReason = 'COMPLETE_CYCLE_AT_CAP';
            this.state.finishedAtUtc = this.now();
            this.state.updatedAtUtc = this.state.finishedAtUtc;
            this.pushLog(
              `Autopilot completed all ${cyclesCompleted}/${maxCyclesVal} cycle(s).`
            );
            return;
          }

          if (tickNum < maxTicks) {
            await this.sleepMs(intervalSec * 1000, controller.signal);
          }
        }

        if (controller.signal.aborted) {
          this.state.status = 'STOPPED';
          this.state.stopReason = 'USER_STOPPED';
          this.pushLog('Autopilot stopped by operator.');
        } else {
          this.state.status = 'COMPLETED';
          this.state.stopReason = 'MAX_TICKS_REACHED';
          this.pushLog(`Autopilot reached maxTicks (${maxTicks}).`);
        }
        this.state.finishedAtUtc = this.now();
        this.state.updatedAtUtc = this.state.finishedAtUtc;
      } catch (err) {
        if (controller.signal.aborted) {
          this.state.status = 'STOPPED';
          this.state.stopReason = 'USER_STOPPED';
          this.state.finishedAtUtc = this.now();
          this.state.updatedAtUtc = this.state.finishedAtUtc;
          this.pushLog('Autopilot stopped by operator.');
        } else {
          const stderrText =
            err && typeof err === 'object' && 'stderr' in err && err.stderr !== undefined
              ? String(err.stderr).trim()
              : '';
          const rawDetail = stderrText || (err instanceof Error ? err.message : '');
          const msg = /\[LAUNCHER_UNAVAILABLE\]/i.test(rawDetail)
            ? model === 'local-ollama'
              ? 'Local Ollama runner is unavailable. Verify Ollama is configured on loopback (http://127.0.0.1:11434/v1).'
              : 'Multi-agent tournament launcher is unavailable in this session.'
            : sanitizeExecErrorMessage(err, 'Tournament autopilot tick failed.');
          this.state.status = 'FAILED';
          this.state.stopReason = 'ERROR';
          this.state.error = msg;
          this.state.finishedAtUtc = this.now();
          this.state.updatedAtUtc = this.state.finishedAtUtc;
          this.pushLog(`ERROR: ${msg}`);
        }
      } finally {
        if (this.abortController === controller) {
          this.abortController = null;
        }
        if (this.activePromise === runPromise) {
          this.activePromise = null;
        }
      }
    })();
    this.activePromise = runPromise;

    return this.getState();
  }

  stop(): EvoLabTournamentWatchState {
    if (this.abortController) {
      this.abortController.abort();
    }
    if (this.state.status === 'RUNNING') {
      this.state.status = 'STOPPED';
      this.state.stopReason = 'USER_STOPPED';
      this.state.finishedAtUtc = this.now();
      this.state.updatedAtUtc = this.state.finishedAtUtc;
    }
    return this.getState();
  }

  async stopAndWait(timeoutMs = 2000): Promise<EvoLabTournamentWatchState> {
    this.stop();
    const pending = this.activePromise;
    if (pending) {
      let timer: ReturnType<typeof setTimeout> | null = null;
      await Promise.race([
        pending.catch(() => {}),
        new Promise<void>((resolve) => {
          timer = setTimeout(resolve, timeoutMs);
          if (typeof timer.unref === 'function') {
            timer.unref();
          }
        })
      ]);
      if (timer) clearTimeout(timer);
    }
    return this.getState();
  }

  dispose(): void {
    this.stop();
  }

  async waitForIdle(): Promise<EvoLabTournamentWatchState> {
    if (this.activePromise) {
      await this.activePromise;
    }
    return this.getState();
  }
}

export async function ingestEvoLabStagingToBridge(
  hubSlug: string,
  repoRoot: string,
  opts: { baseDir?: string; exchangeDir?: string; now?: () => string } = {}
): Promise<EvoLabBridgeIngestResponse> {
  const safeSlug = validateEvoLabHubSlug(hubSlug);
  const { baseDir } = resolveEvoLabBaseDir(opts.baseDir);
  if (!fs.existsSync(baseDir)) {
    throw new DashboardHttpError(404, 'Evolution Lab directory is unavailable.');
  }

  const hubDir = resolveHubDir(baseDir, safeSlug);
  const stagingRel = 'staging/audit-bridge';
  if (!fs.existsSync(path.join(hubDir, stagingRel))) {
    return {
      ok: true,
      hubSlug: safeSlug,
      status: 'NO_PACKETS',
      ranAt: (opts.now ?? (() => new Date().toISOString()))(),
      durationMs: 0,
      filesScanned: 0,
      gaps: {
        filesScanned: 0,
        totalReceived: 0,
        ingestedNew: 0,
        mergedExisting: 0,
        aliasedToCatalog: 0,
        ignoredAlreadyClosed: 0,
        skippedCount: 0
      },
      fps: {
        filesScanned: 0,
        totalReceived: 0,
        ingestedNew: 0,
        mergedExisting: 0,
        ignoredAlreadyClosed: 0,
        skippedCount: 0,
        openCount: 0,
        closedCount: 0,
        totalInInbox: 0
      },
      message: `No staging/audit-bridge directory found for hub "${safeSlug}".`,
      warnings: []
    };
  }

  const realStagingDir = resolveContainedPath(hubDir, stagingRel);
  const entries = fs.readdirSync(realStagingDir, { withFileTypes: true });
  const safePacketPaths: string[] = [];
  for (const entry of entries) {
    const lower = entry.name.toLowerCase();
    const isBridgePacket =
      (lower.startsWith('outgoing-') || lower.startsWith('weldbench-candidates-')) &&
      lower.endsWith('.json');
    if (!isBridgePacket) continue;
    const realFile = resolveContainedPath(realStagingDir, entry.name);
    if (fs.statSync(realFile).isFile()) {
      safePacketPaths.push(realFile);
    }
  }

  if (safePacketPaths.length === 0) {
    return {
      ok: true,
      hubSlug: safeSlug,
      status: 'NO_PACKETS',
      ranAt: (opts.now ?? (() => new Date().toISOString()))(),
      durationMs: 0,
      filesScanned: 0,
      gaps: {
        filesScanned: 0,
        totalReceived: 0,
        ingestedNew: 0,
        mergedExisting: 0,
        aliasedToCatalog: 0,
        ignoredAlreadyClosed: 0,
        skippedCount: 0
      },
      fps: {
        filesScanned: 0,
        totalReceived: 0,
        ingestedNew: 0,
        mergedExisting: 0,
        ignoredAlreadyClosed: 0,
        skippedCount: 0,
        openCount: 0,
        closedCount: 0,
        totalInInbox: 0
      },
      weldbench: {
        filesScanned: 0,
        totalReceived: 0,
        ingestedNew: 0,
        mergedExisting: 0,
        ignoredAlreadyClosed: 0,
        skippedCount: 0,
        openCount: 0,
        totalInInbox: 0
      },
      message: `No outgoing-*.json or weldbench-candidates-*.json packets found in staging/audit-bridge for hub "${safeSlug}".`,
      warnings: []
    };
  }

  const result = await runBridgeKnowledgePass({
    exchangeDir: opts.exchangeDir,
    repoRoot,
    sources: safePacketPaths,
    now: opts.now
  });

  try {
    await buildAndWriteReadyApprovalBatch({
      exchangeDir: opts.exchangeDir,
      hubSlug: safeSlug,
      source: 'evo-match',
      runsCompleted: 1,
      ingestSummary: {
        gapsNew: result.gaps.ingestedNew,
        gapsMerged: result.gaps.mergedExisting,
        fpsNew: result.fps.ingestedNew,
        weldbenchNew: result.weldbench.ingestedNew
      },
      now: opts.now
    });
  } catch {
    // Non-fatal ready-approval batch refresh
  }

  const wbSummary =
    result.weldbench.ingestedNew > 0 || result.weldbench.totalReceived > 0
      ? `, ${result.weldbench.ingestedNew} new WeldBench candidate(s)`
      : '';

  return {
    ok: result.ok,
    hubSlug: safeSlug,
    status: result.status === 'NO_PARTNERS' ? 'NO_PACKETS' : result.status,
    ranAt: result.ranAt,
    durationMs: result.durationMs,
    filesScanned: safePacketPaths.length,
    ingestedNew: result.ingestedNew,
    duplicatesSkipped: result.duplicatesSkipped,
    rejectedInvalid: result.rejectedInvalid,
    quarantined: result.quarantined,
    fileErrors: result.fileErrors,
    gaps: result.gaps,
    fps: result.fps,
    weldbench: result.weldbench,
    message: `Ingested ${result.gaps.ingestedNew} new gap(s), ${result.fps.ingestedNew} new FP(s)${wbSummary} from "${safeSlug}" into audit-exchange (strictly additive).`,
    warnings: result.warnings
  };
}
