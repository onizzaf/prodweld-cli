import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runBridgeKnowledgePass } from '../exchange/bridgeSync.js';
import {
  DashboardHttpError,
  type EvoLabActionResponse,
  type EvoLabBloodlineNode,
  type EvoLabBridgeIngestResponse,
  type EvoLabDeliverableCounts,
  type EvoLabDeliverablePreviewResponse,
  type EvoLabFactoryDeliverables,
  type EvoLabHubSummary,
  type EvoLabLatestBout,
  type EvoLabLiveSnapshot,
  type EvoLabOverviewResponse,
  type EvoLabRunnerConfig,
  type EvoLabRunnerEngine,
  type EvoLabRunSummary
} from './contract.js';

export const EVO_LAB_HUB_SLUG_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
export const MAX_EVO_LAB_DELIVERABLE_BYTES = 256 * 1024;
export const EVO_LAB_RUNNER_CONFIG_FILE = 'evo-lab-runner-config.json';

const ALLOWED_DELIVERABLE_EXTENSIONS = new Set(['.md', '.patch', '.diff', '.txt', '.json']);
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

export interface EvoLabServiceOptions {
  baseDir?: string;
  stateDir: string;
  execNodeFn?: (scriptPath: string, args: string[], cwd: string) => string;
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
    baseDir: path.join(os.homedir(), '.gemini', 'config', 'skills', 'apex-crucible'),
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
  return {
    hubSlug: rawSlug,
    updatedAtUtc: toStringOrNull(raw.updatedAtUtc),
    paused: Boolean(raw.paused),
    championId: toStringOrNull(raw.championId),
    bestFitness: toFiniteNumberOrNull(raw.bestFitness),
    activeRunningCount: toNonNegInt(raw.activeRunningCount),
    cyclesCompleted: toNonNegInt(raw.cyclesCompleted),
    maxCycles: toNonNegInt(raw.maxCycles, 1),
    deliverableCounts: parseDeliverableCounts(raw.deliverableCounts)
  };
}

function parseBloodlineNode(raw: unknown): EvoLabBloodlineNode | null {
  if (!isPlainObject(raw)) return null;
  const lineageId = toStringOrNull(raw.lineageId);
  if (!lineageId) return null;
  return {
    lineageId,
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

function parseRunSummary(raw: unknown): EvoLabRunSummary | null {
  if (!isPlainObject(raw)) return null;
  const lineageId = toStringOrNull(raw.lineageId);
  if (!lineageId) return null;
  return {
    role: toStringOrNull(raw.role) ?? 'run',
    lineageId,
    repoSlug: toStringOrNull(raw.repoSlug),
    status: toStringOrNull(raw.status) ?? 'UNKNOWN',
    startedAtUtc: toStringOrNull(raw.startedAtUtc),
    completedAtUtc: toStringOrNull(raw.completedAtUtc),
    resultChildId: toStringOrNull(raw.resultChildId),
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
    .map(parseBloodlineNode)
    .filter((item): item is EvoLabBloodlineNode => item !== null);

  const recentRaw = Array.isArray(raw.recentRuns) ? raw.recentRuns : [];
  const recentRuns = recentRaw
    .map(parseRunSummary)
    .filter((item): item is EvoLabRunSummary => item !== null)
    .slice(0, 12);

  const activeRunsCount = Array.isArray(raw.activeRuns) ? raw.activeRuns.length : 0;

  return {
    hubSlug,
    updatedAtUtc: toStringOrNull(raw.updatedAtUtc),
    paused: Boolean(raw.paused),
    maxConcurrent: toNonNegInt(raw.maxConcurrent, 1),
    maxCycles: toNonNegInt(raw.maxCycles, 1),
    cyclesCompleted: toNonNegInt(raw.cyclesCompleted),
    championId: toStringOrNull(raw.championId),
    scopedChampions,
    bloodlineSummary,
    activeRunsCount,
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
  const firstLine = raw.split(/\r?\n/).find((line) => line.trim().length > 0)?.trim() ?? fallback;
  const withoutCmd = firstLine.replace(/^Command failed:\s+.+$/i, fallback);
  return withoutCmd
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

function defaultExecNode(scriptPath: string, args: string[], cwd: string): string {
  return execFileSync(process.execPath, [scriptPath, ...args], {
    cwd,
    encoding: 'utf8',
    timeout: 20_000,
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

  const selectedSummary =
    (requestedSlug ? hubs.find((h) => h.hubSlug === requestedSlug) : undefined) ??
    hubs.find((h) => h.hubSlug === 'wild-advisoryguard') ??
    hubs.find((h) => h.hubSlug !== 'global') ??
    hubs[0]!;

  let activeHub: EvoLabLiveSnapshot | null = null;
  try {
    const hubDir = resolveHubDir(baseDir, selectedSummary.hubSlug);
    const livePath = resolveContainedPath(hubDir, 'EVO_LAB_LIVE.json');
    const rawLive = readJsonSafe(livePath);
    activeHub = parseLiveSnapshot(rawLive, selectedSummary.hubSlug);
  } catch (err) {
    if (err instanceof DashboardHttpError && err.statusCode === 403) {
      throw err;
    }
    activeHub = null;
  }

  return {
    available: true,
    configuredViaEnv,
    updatedAtUtc: toStringOrNull(parsedIndex.updatedAtUtc),
    activeHubSlug: selectedSummary.hubSlug,
    hubs,
    activeHub,
    runnerConfig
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
    if (!lower.startsWith('outgoing-') || !lower.endsWith('.json')) continue;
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
      message: `No outgoing-*.json packets found in staging/audit-bridge for hub "${safeSlug}".`,
      warnings: []
    };
  }

  const result = await runBridgeKnowledgePass({
    exchangeDir: opts.exchangeDir,
    repoRoot,
    sources: safePacketPaths,
    now: opts.now
  });

  return {
    ok: result.ok,
    hubSlug: safeSlug,
    status: 'COMPLETED',
    ranAt: result.ranAt,
    durationMs: result.durationMs,
    filesScanned: safePacketPaths.length,
    gaps: result.gaps,
    fps: result.fps,
    message: `Ingested ${result.gaps.ingestedNew} new gap(s) and ${result.fps.ingestedNew} new FP(s) from "${safeSlug}" into audit-exchange (strictly additive).`,
    warnings: result.warnings
  };
}
