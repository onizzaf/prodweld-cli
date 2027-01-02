import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { DiscoveryFeed } from '../calibration/discoveryClassifier.js';
import { buildAndWriteDiscoveryFeed } from './discoveryFeed.js';
import { ingestFalsePositives, loadFalsePositiveInbox, syncFpBacklog } from './fpQueue.js';
import { ingestGapProposals, loadGapInbox, loadRuleAliases, resolveExchangeDir } from './gapQueue.js';
import {
  AdditiveQueueIntegrityError,
  appendBridgeQuarantineEntries,
  BRIDGE_QUARANTINE_FILE,
  buildBridgeQuarantineEntry,
  detectDeepOpSecOrPrivacyLeak,
  scrubOpSecAndPrivacyText,
  withExchangeDirLock,
  type BridgeQuarantineCategory,
  type BridgeQuarantineEntry
} from './ingestGuard.js';
import { AUDIT_EXCHANGE_SCHEMA_VERSION } from './schema.js';
import {
  ingestWeldBenchCandidates,
  isPromotionReadyWeldBenchCandidate,
  isSyntheticSafeControl,
  loadWeldBenchCandidatesInbox,
  WELDBENCH_CANDIDATES_BACKLOG_FILE,
  WELDBENCH_CANDIDATES_INBOX_FILE
} from './weldBenchCandidatesQueue.js';

export const BRIDGE_SYNC_REPORT_SCHEMA_VERSION = 'prodweld-bridge-sync-report/v1' as const;
export const MAX_BRIDGE_PACKET_BYTES = 16 * 1024 * 1024;

export interface DiscoveredBridgePackets {
  gapFiles: string[];
  fpFiles: string[];
  weldbenchFiles: string[];
}

export interface BridgePartnersConfig {
  partnerRepos: string[];
  bridgeDirs: string[];
}

export interface BridgeKnowledgePassOptions {
  exchangeDir?: string;
  sources?: readonly string[];
  repoRoot?: string;
  strict?: boolean;
  now?: () => string;
}

export type BridgeSyncFileErrorCode =
  | 'PARSE_ERROR'
  | 'INVALID_ENVELOPE'
  | 'MISSING_SOURCE'
  | 'READ_ERROR'
  | 'CORRUPT_LEDGER'
  | 'INTEGRITY_ERROR';

export interface BridgeSyncFileError {
  file: string;
  kind: 'gap' | 'fp' | 'weldbench' | 'source' | 'ledger';
  code: BridgeSyncFileErrorCode;
  message: string;
}

export interface BridgeKnowledgePassResult {
  schemaVersion: typeof BRIDGE_SYNC_REPORT_SCHEMA_VERSION;
  ok: boolean;
  exitCode: number;
  status: 'COMPLETED' | 'COMPLETED_WITH_ERRORS' | 'FAILED' | 'NO_PARTNERS';
  ranAt: string;
  durationMs: number;
  exchangeDir: string;
  sourcesScanned: string[];
  ingestedNew: number;
  duplicatesSkipped: number;
  unchangedFilesSkipped: number;
  rejectedInvalid: number;
  quarantined: number;
  fileErrors: BridgeSyncFileError[];
  quarantinePath: string | null;
  quarantinedThisRun: BridgeQuarantineEntry[];
  gaps: {
    filesScanned: number;
    unchangedFilesSkipped: number;
    totalReceived: number;
    ingestedNew: number;
    mergedExisting: number;
    aliasedToCatalog: number;
    ignoredAlreadyClosed: number;
    duplicatesSkipped: number;
    rejectedInvalid: number;
    quarantined: number;
    skippedCount: number;
    fileErrorCount: number;
  };
  fps: {
    filesScanned: number;
    unchangedFilesSkipped: number;
    totalReceived: number;
    ingestedNew: number;
    mergedExisting: number;
    ignoredAlreadyClosed: number;
    duplicatesSkipped: number;
    rejectedInvalid: number;
    quarantined: number;
    skippedCount: number;
    fileErrorCount: number;
    openCount: number;
    closedCount: number;
    totalInInbox: number;
  };
  weldbench: {
    stagedSeparately: true;
    inboxFile: typeof WELDBENCH_CANDIDATES_INBOX_FILE;
    backlogFile: typeof WELDBENCH_CANDIDATES_BACKLOG_FILE;
    filesScanned: number;
    unchangedFilesSkipped: number;
    totalReceived: number;
    ingestedNew: number;
    mergedExisting: number;
    ignoredAlreadyClosed: number;
    duplicatesSkipped: number;
    rejectedInvalid: number;
    quarantined: number;
    skippedCount: number;
    fileErrorCount: number;
    openCount: number;
    promotionReadyCount: number;
    missingRealControlCount: number;
    quarantinedSyntheticCount: number;
    totalInInbox: number;
  };
  discoverySummary: DiscoveryFeed['summary'];
  warnings: string[];
  outputLines: string[];
  feed: DiscoveryFeed;
}

class PacketEnvelopeError extends Error {
  readonly code: BridgeSyncFileErrorCode;
  constructor(code: BridgeSyncFileErrorCode, message: string) {
    super(message);
    this.name = 'PacketEnvelopeError';
    this.code = code;
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

const GAP_PAYLOAD_KEYS = new Set<string>(['proposals', 'gaps']);
const FP_PAYLOAD_KEYS = new Set<string>(['fps', 'falsePositives', 'proposals']);
const WELDBENCH_PAYLOAD_KEYS = new Set<string>(['candidates']);
const VALID_WELDBENCH_ENVELOPE_SCHEMAS = new Set<string>([
  ['apex', 'crucible', 'weldbench', 'candidates/v1'].join('-'),
  AUDIT_EXCHANGE_SCHEMA_VERSION
]);

function assertCleanEnvelopeMetadata(
  parsed: unknown,
  sourceLabel: string,
  ignoreTopLevelKeys: ReadonlySet<string>
): void {
  if (!isPlainObject(parsed)) return;
  const leak = detectDeepOpSecOrPrivacyLeak(parsed, { ignoreTopLevelKeys });
  if (leak) {
    throw new PacketEnvelopeError(
      'INVALID_ENVELOPE',
      `Packet envelope "${path.basename(sourceLabel)}" blocked due to ${leak.category} leak (${leak.label} in "${leak.field}").`
    );
  }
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
    if (
      parsed.schemaVersion !== undefined &&
      parsed.schemaVersion !== AUDIT_EXCHANGE_SCHEMA_VERSION
    ) {
      throw new PacketEnvelopeError(
        'INVALID_ENVELOPE',
        `Invalid gap packet schemaVersion in "${path.basename(sourceLabel)}": expected "${AUDIT_EXCHANGE_SCHEMA_VERSION}".`
      );
    }
    assertCleanEnvelopeMetadata(parsed, sourceLabel, GAP_PAYLOAD_KEYS);
    if (Array.isArray(parsed.proposals)) {
      return parsed.proposals;
    }
    if (Array.isArray(parsed.gaps)) {
      return parsed.gaps;
    }
  }
  throw new PacketEnvelopeError(
    'INVALID_ENVELOPE',
    `Invalid gap proposals payload in "${path.basename(sourceLabel)}": expected a JSON array or an object with a "proposals" or "gaps" array.`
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
    if (
      parsed.schemaVersion !== undefined &&
      parsed.schemaVersion !== AUDIT_EXCHANGE_SCHEMA_VERSION
    ) {
      throw new PacketEnvelopeError(
        'INVALID_ENVELOPE',
        `Invalid false-positive packet schemaVersion in "${path.basename(sourceLabel)}": expected "${AUDIT_EXCHANGE_SCHEMA_VERSION}".`
      );
    }
    assertCleanEnvelopeMetadata(parsed, sourceLabel, FP_PAYLOAD_KEYS);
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
  throw new PacketEnvelopeError(
    'INVALID_ENVELOPE',
    `Invalid false-positive payload in "${path.basename(sourceLabel)}": expected a JSON array or an object with an "fps", "falsePositives", or "proposals" array.`
  );
}

/**
 * Accepts `{ candidates: [...] }` (from Evo Lab's `weldbench-candidates-*.json`) or a bare array.
 */
export function extractWeldBenchCandidatesFromPayload(
  parsed: unknown,
  sourceLabel = 'payload'
): { candidates: unknown[]; sourceTool?: string; repoSlug?: string; sourceRun?: string } {
  if (Array.isArray(parsed)) {
    return { candidates: parsed };
  }
  if (isPlainObject(parsed) && Array.isArray(parsed.candidates)) {
    if (
      parsed.schemaVersion !== undefined &&
      (typeof parsed.schemaVersion !== 'string' ||
        !VALID_WELDBENCH_ENVELOPE_SCHEMAS.has(parsed.schemaVersion))
    ) {
      throw new PacketEnvelopeError(
        'INVALID_ENVELOPE',
        `Invalid WeldBench packet schemaVersion in "${path.basename(sourceLabel)}".`
      );
    }
    assertCleanEnvelopeMetadata(parsed, sourceLabel, WELDBENCH_PAYLOAD_KEYS);
    return {
      candidates: parsed.candidates,
      ...(typeof parsed.producer === 'string' && parsed.producer.trim()
        ? { sourceTool: parsed.producer.trim() }
        : {}),
      ...(typeof parsed.repoSlug === 'string' && parsed.repoSlug.trim()
        ? { repoSlug: parsed.repoSlug.trim() }
        : {}),
      ...(typeof parsed.sourceRun === 'string' && parsed.sourceRun.trim()
        ? { sourceRun: parsed.sourceRun.trim() }
        : {})
    };
  }
  throw new PacketEnvelopeError(
    'INVALID_ENVELOPE',
    `Invalid WeldBench candidates payload in "${path.basename(sourceLabel)}": expected a JSON array or an object with a "candidates" array.`
  );
}

/**
 * Discovers `outgoing-*.json` gap/FP packets and `weldbench-candidates-*.json` benchmark triplets
 * in a bridge directory (or a single file path), ignoring `incoming-*`, `siphon-*`, and non-JSON files.
 */
export function discoverBridgePacketFiles(sourcePath: string): DiscoveredBridgePackets {
  const resolved = path.resolve(sourcePath);
  if (!fs.existsSync(resolved)) {
    return { gapFiles: [], fpFiles: [], weldbenchFiles: [] };
  }
  const stat = fs.statSync(resolved);
  if (stat.isFile()) {
    const base = path.basename(resolved).toLowerCase();
    if (!base.endsWith('.json')) return { gapFiles: [], fpFiles: [], weldbenchFiles: [] };
    if (base.startsWith('outgoing-fp-')) {
      return { gapFiles: [], fpFiles: [resolved], weldbenchFiles: [] };
    }
    if (base.startsWith('weldbench-candidates-')) {
      return { gapFiles: [], fpFiles: [], weldbenchFiles: [resolved] };
    }
    return { gapFiles: [resolved], fpFiles: [], weldbenchFiles: [] };
  }
  if (!stat.isDirectory()) {
    return { gapFiles: [], fpFiles: [], weldbenchFiles: [] };
  }

  const gapFiles: string[] = [];
  const fpFiles: string[] = [];
  const weldbenchFiles: string[] = [];
  const entries = fs.readdirSync(resolved, { withFileTypes: true });
  for (const entry of entries) {
    if (!entry.isFile()) continue;
    const lower = entry.name.toLowerCase();
    if (!lower.endsWith('.json')) continue;
    if (lower.startsWith('incoming-') || lower.startsWith('siphon-')) continue;
    const full = path.join(resolved, entry.name);
    if (lower.startsWith('weldbench-candidates-')) {
      weldbenchFiles.push(full);
      continue;
    }
    if (!lower.startsWith('outgoing-')) continue;
    if (lower.startsWith('outgoing-fp-')) {
      fpFiles.push(full);
    } else {
      gapFiles.push(full);
    }
  }

  gapFiles.sort((a, b) => a.localeCompare(b));
  fpFiles.sort((a, b) => a.localeCompare(b));
  weldbenchFiles.sort((a, b) => a.localeCompare(b));
  return { gapFiles, fpFiles, weldbenchFiles };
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

interface BridgeSyncProcessedFileEntry {
  sha256: string;
  kind: 'gap' | 'fp' | 'weldbench';
  processedAt: string;
}

interface BridgeSyncStateLedger {
  schemaVersion: 'prodweld-bridge-sync-state/v1';
  updatedAt: string;
  processedFiles: Record<string, BridgeSyncProcessedFileEntry>;
}

const BRIDGE_SYNC_STATE_FILENAME = 'bridge-sync-state.json';
const SAFE_HASHED_STATE_KEY_RE = /^[A-Za-z0-9._-]+::[0-9a-f]{16}$/;

function normalizeLegacyBridgeFileKey(filePath: string): string {
  const resolved = path.resolve(filePath).replace(/\\/g, '/');
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

/**
 * Produces a privacy-safe deterministic key (`<safe-basename>::<sha256-16>`) so
 * raw local workstation paths are never persisted inside `audit-exchange/bridge-sync-state.json`.
 */
export function buildSafeBridgeFileKey(filePath: string): string {
  const normalized = normalizeLegacyBridgeFileKey(filePath);
  const pathHash = crypto.createHash('sha256').update(normalized).digest('hex').slice(0, 16);
  const safeBase = scrubOpSecAndPrivacyText(path.basename(filePath)).replace(/[^A-Za-z0-9._-]/g, '_') || 'packet.json';
  return `${safeBase}::${pathHash}`;
}

function migrateLegacyStateKey(rawKey: string): string {
  if (SAFE_HASHED_STATE_KEY_RE.test(rawKey)) {
    return rawKey;
  }
  const normalized = rawKey.replace(/\\/g, '/');
  const canonical = process.platform === 'win32' ? normalized.toLowerCase() : normalized;
  const pathHash = crypto.createHash('sha256').update(canonical).digest('hex').slice(0, 16);
  const baseSegment = normalized.split('/').pop() || 'packet.json';
  const safeBase = scrubOpSecAndPrivacyText(baseSegment).replace(/[^A-Za-z0-9._-]/g, '_') || 'packet.json';
  return `${safeBase}::${pathHash}`;
}

function readPacketBufferBounded(filePath: string): { buf: Buffer; sha256: string } {
  let lstat: fs.Stats;
  try {
    lstat = fs.lstatSync(filePath);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new PacketEnvelopeError('READ_ERROR', `Failed to stat "${path.basename(filePath)}": ${detail}`);
  }
  if (lstat.isSymbolicLink() || !lstat.isFile()) {
    throw new PacketEnvelopeError(
      'READ_ERROR',
      `Refused non-regular or symlinked packet "${path.basename(filePath)}".`
    );
  }
  if (lstat.size > MAX_BRIDGE_PACKET_BYTES) {
    throw new PacketEnvelopeError(
      'READ_ERROR',
      `Packet "${path.basename(filePath)}" exceeds maximum allowed size (${lstat.size} > ${MAX_BRIDGE_PACKET_BYTES} bytes).`
    );
  }
  let buf: Buffer;
  try {
    buf = fs.readFileSync(filePath);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new PacketEnvelopeError('READ_ERROR', `Failed to read "${path.basename(filePath)}": ${detail}`);
  }
  if (buf.byteLength > MAX_BRIDGE_PACKET_BYTES) {
    throw new PacketEnvelopeError(
      'READ_ERROR',
      `Packet "${path.basename(filePath)}" exceeds maximum allowed size (${buf.byteLength} > ${MAX_BRIDGE_PACKET_BYTES} bytes).`
    );
  }
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  return { buf, sha256 };
}

function parsePacketBufferStrict(buf: Buffer, filePath: string): unknown {
  try {
    return JSON.parse(buf.toString('utf8'));
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new PacketEnvelopeError('PARSE_ERROR', `Malformed JSON in "${path.basename(filePath)}": ${detail}`);
  }
}

function loadBridgeSyncState(
  exchangeDir: string,
  fallbackIso: string
): { ledger: BridgeSyncStateLedger; migrated: boolean } {
  const statePath = path.join(exchangeDir, BRIDGE_SYNC_STATE_FILENAME);
  if (!fs.existsSync(statePath)) {
    return {
      ledger: {
        schemaVersion: 'prodweld-bridge-sync-state/v1',
        updatedAt: fallbackIso,
        processedFiles: {}
      },
      migrated: false
    };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(statePath, 'utf8')) as Partial<BridgeSyncStateLedger>;
    if (parsed && typeof parsed === 'object' && parsed.processedFiles && typeof parsed.processedFiles === 'object') {
      const sanitizedEntries: Record<string, BridgeSyncProcessedFileEntry> = {};
      let migrated = false;
      for (const [rawKey, entry] of Object.entries(parsed.processedFiles)) {
        if (!entry || typeof entry !== 'object' || typeof entry.sha256 !== 'string') continue;
        const safeKey = migrateLegacyStateKey(rawKey);
        if (safeKey !== rawKey) {
          migrated = true;
        }
        sanitizedEntries[safeKey] = {
          sha256: entry.sha256,
          kind: entry.kind,
          processedAt: typeof entry.processedAt === 'string' ? entry.processedAt : fallbackIso
        };
      }
      return {
        ledger: {
          schemaVersion: 'prodweld-bridge-sync-state/v1',
          updatedAt: typeof parsed.updatedAt === 'string' ? parsed.updatedAt : fallbackIso,
          processedFiles: sanitizedEntries
        },
        migrated
      };
    }
  } catch {
    // Corrupted file-hash cache falls back to fresh ledger (inboxes still deduplicate by ID/ruleFamily)
  }
  return {
    ledger: {
      schemaVersion: 'prodweld-bridge-sync-state/v1',
      updatedAt: fallbackIso,
      processedFiles: {}
    },
    migrated: false
  };
}

function saveBridgeSyncState(exchangeDir: string, state: BridgeSyncStateLedger): void {
  fs.mkdirSync(exchangeDir, { recursive: true });
  const statePath = path.join(exchangeDir, BRIDGE_SYNC_STATE_FILENAME);
  const tmpPath = `${statePath}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2)}.tmp`;
  try {
    fs.writeFileSync(tmpPath, `${JSON.stringify(state, null, 2)}\n`, 'utf8');
    fs.renameSync(tmpPath, statePath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup error
    }
    throw err;
  }
}

function classifyBridgeError(
  err: unknown,
  defaultKind: 'gap' | 'fp' | 'weldbench'
): { kind: 'gap' | 'fp' | 'weldbench' | 'ledger'; code: BridgeSyncFileErrorCode; message: string } {
  if (err instanceof AdditiveQueueIntegrityError) {
    return {
      kind: 'ledger',
      code: 'INTEGRITY_ERROR',
      message: scrubOpSecAndPrivacyText(err.message)
    };
  }
  if (err instanceof PacketEnvelopeError) {
    return {
      kind: defaultKind,
      code: err.code,
      message: scrubOpSecAndPrivacyText(err.message)
    };
  }
  const rawMessage = err instanceof Error ? err.message : String(err);
  if (/Corrupted .* ledger/i.test(rawMessage)) {
    return {
      kind: 'ledger',
      code: 'CORRUPT_LEDGER',
      message: scrubOpSecAndPrivacyText(rawMessage)
    };
  }
  return {
    kind: defaultKind,
    code: 'INVALID_ENVELOPE',
    message: scrubOpSecAndPrivacyText(rawMessage)
  };
}

function buildFallbackDiscoveryFeed(ranAt: string): DiscoveryFeed {
  return {
    schemaVersion: '1.0.0',
    generatedAt: ranAt,
    summary: {
      total: 0,
      newAuditorCandidates: 0,
      existingAuditorUpgrades: 0,
      alreadyCoveredAliases: 0,
      outOfScopeNoise: 0,
      avgSignalScore: 0
    },
    items: []
  };
}

/**
 * Runs a fast, strictly source-read-only, additive-only bidirectional knowledge pass:
 * 1. Sweeps all `outgoing-*.json` gap packets, `outgoing-fp-*.json` FP packets, and
 *    `weldbench-candidates-*.json` benchmark triplets from configured partners.
 * 2. Enforces strict schema, evidence, OpSec/privacy, and additive queue integrity gates,
 *    quarantining rejected/malformed inputs into `bridge-quarantine.json`.
 * 3. Regenerates `FP_BACKLOG.md` so it never drifts from `fp-inbox.json`.
 * 4. Rebuilds `discovery-feed.json` and `DISCOVERY_DIGEST.md`.
 */
export async function runBridgeKnowledgePass(
  options: BridgeKnowledgePassOptions = {}
): Promise<BridgeKnowledgePassResult> {
  const exchangeDir = resolveExchangeDir(options.exchangeDir);
  return withExchangeDirLock(exchangeDir, () =>
    runBridgeKnowledgePassUnlocked(exchangeDir, options)
  );
}

async function runBridgeKnowledgePassUnlocked(
  exchangeDir: string,
  options: BridgeKnowledgePassOptions
): Promise<BridgeKnowledgePassResult> {
  const startedAt = Date.now();
  const now = options.now ?? (() => new Date().toISOString());
  const ranAt = now();
  const repoRoot = path.resolve(options.repoRoot ?? process.cwd());

  const warnings: string[] = [];
  const fileErrors: BridgeSyncFileError[] = [];
  const quarantinedEntries: BridgeQuarantineEntry[] = [];

  const resolvedSources: string[] = [];
  const explicitSourcesProvided = Boolean(options.sources && options.sources.length > 0);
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
  const seenWeldbenchFiles = new Set<string>();
  const scannedSources = new Set<string>();
  for (const src of resolvedSources) {
    if (!fs.existsSync(src)) {
      if (explicitSourcesProvided) {
        const safeName = scrubOpSecAndPrivacyText(path.basename(src)) || 'missing-source';
        const message = `Explicit bridge source "${safeName}" does not exist.`;
        fileErrors.push({
          file: safeName,
          kind: 'source',
          code: 'MISSING_SOURCE',
          message
        });
        warnings.push(`[BridgeSync ERROR] ${message}`);
      }
      continue;
    }
    scannedSources.add(src);
    const found = discoverBridgePacketFiles(src);
    for (const f of found.gapFiles) seenGapFiles.add(f);
    for (const f of found.fpFiles) seenFpFiles.add(f);
    for (const f of found.weldbenchFiles) seenWeldbenchFiles.add(f);
  }

  const gapFiles = [...seenGapFiles].sort((a, b) => a.localeCompare(b));
  const fpFiles = [...seenFpFiles].sort((a, b) => a.localeCompare(b));
  const weldbenchFiles = [...seenWeldbenchFiles].sort((a, b) => a.localeCompare(b));

  const loadedState = loadBridgeSyncState(exchangeDir, ranAt);
  const syncState = loadedState.ledger;
  let syncStateDirty = loadedState.migrated;

  const readAndCheckProcessed = (
    filePath: string
  ): { skip: boolean; key: string; sha256: string; buf: Buffer } => {
    const key = buildSafeBridgeFileKey(filePath);
    const { buf, sha256 } = readPacketBufferBounded(filePath);
    const prev = syncState.processedFiles[key];
    return { skip: Boolean(prev && prev.sha256 === sha256), key, sha256, buf };
  };

  const markProcessed = (key: string, sha256: string, kind: 'gap' | 'fp' | 'weldbench'): void => {
    syncState.processedFiles[key] = { sha256, kind, processedAt: ranAt };
    syncStateDirty = true;
  };

  const gapTotals = {
    filesScanned: gapFiles.length,
    unchangedFilesSkipped: 0,
    totalReceived: 0,
    ingestedNew: 0,
    mergedExisting: 0,
    aliasedToCatalog: 0,
    ignoredAlreadyClosed: 0,
    duplicatesSkipped: 0,
    rejectedInvalid: 0,
    quarantined: 0,
    skippedCount: 0,
    fileErrorCount: 0
  };

  let filesProcessedSuccessfully = 0;
  let fatalLedgerFailure = false;
  let gapLedgerCorrupted = false;

  // Pre-validate existing gap ledgers once so corrupted local ledgers fail fast cleanly
  try {
    loadGapInbox(exchangeDir);
    loadRuleAliases(exchangeDir);
  } catch (err) {
    gapLedgerCorrupted = true;
    fatalLedgerFailure = true;
    const classified = classifyBridgeError(err, 'gap');
    const ledgerFile = /rule-aliases/i.test(classified.message)
      ? 'rule-aliases.json'
      : 'gap-inbox.json';
    fileErrors.push({
      file: ledgerFile,
      kind: 'ledger',
      code: classified.code,
      message: classified.message
    });
    warnings.push(`[BridgeSync ERROR] ${classified.message}`);
  }

  if (!gapLedgerCorrupted) {
    for (const filePath of gapFiles) {
      let fileSha256: string | undefined;
      try {
        const check = readAndCheckProcessed(filePath);
        fileSha256 = check.sha256;
        if (check.skip) {
          gapTotals.unchangedFilesSkipped += 1;
          filesProcessedSuccessfully += 1;
          continue;
        }
        const parsed = parsePacketBufferStrict(check.buf, filePath);
        const proposals = extractProposalsFromPayload(parsed, filePath);
        if (proposals.length === 0) {
          markProcessed(check.key, check.sha256, 'gap');
          filesProcessedSuccessfully += 1;
          continue;
        }
        const res = await ingestGapProposals({ proposals, exchangeDir, now });
        gapTotals.totalReceived += res.totalReceived;
        gapTotals.ingestedNew += res.ingestedNew;
        gapTotals.mergedExisting += res.mergedExisting;
        gapTotals.aliasedToCatalog += res.aliasedToCatalog;
        gapTotals.ignoredAlreadyClosed += res.ignoredAlreadyClosed;
        gapTotals.skippedCount += res.skippedCount;
        gapTotals.rejectedInvalid += res.skipped.length;
        warnings.push(...res.warnings);
        for (const skippedItem of res.skipped) {
          quarantinedEntries.push(
            buildBridgeQuarantineEntry({
              recordedAt: ranAt,
              lane: 'gap',
              file: filePath,
              itemId: skippedItem.gapId,
              category: skippedItem.reason as BridgeQuarantineCategory,
              reason: skippedItem.warning,
              contentSha256: check.sha256
            })
          );
          gapTotals.quarantined += 1;
        }
        if (!(options.strict === true && res.skipped.length > 0)) {
          markProcessed(check.key, check.sha256, 'gap');
          filesProcessedSuccessfully += 1;
        }
      } catch (err) {
        const classified = classifyBridgeError(err, 'gap');
        if (classified.kind === 'ledger') {
          fatalLedgerFailure = true;
          gapLedgerCorrupted = true;
        }
        const safeFile = scrubOpSecAndPrivacyText(path.basename(filePath));
        fileErrors.push({
          file: safeFile,
          kind: classified.kind,
          code: classified.code,
          message: classified.message
        });
        warnings.push(`[BridgeSync ERROR] Failed gap packet "${safeFile}": ${classified.message}`);
        gapTotals.fileErrorCount += 1;
        if (classified.kind !== 'ledger') {
          gapTotals.skippedCount += 1;
          gapTotals.rejectedInvalid += 1;
          quarantinedEntries.push(
            buildBridgeQuarantineEntry({
              recordedAt: ranAt,
              lane: 'packet',
              file: filePath,
              category: classified.code === 'PARSE_ERROR' ? 'parse-error' : 'invalid-envelope',
              reason: classified.message,
              ...(fileSha256 ? { contentSha256: fileSha256 } : {})
            })
          );
          gapTotals.quarantined += 1;
        } else {
          break;
        }
      }
    }
  }
  gapTotals.duplicatesSkipped =
    gapTotals.unchangedFilesSkipped +
    gapTotals.mergedExisting +
    gapTotals.aliasedToCatalog +
    gapTotals.ignoredAlreadyClosed;

  const fpTotals = {
    filesScanned: fpFiles.length,
    unchangedFilesSkipped: 0,
    totalReceived: 0,
    ingestedNew: 0,
    mergedExisting: 0,
    ignoredAlreadyClosed: 0,
    duplicatesSkipped: 0,
    rejectedInvalid: 0,
    quarantined: 0,
    skippedCount: 0,
    fileErrorCount: 0,
    openCount: 0,
    closedCount: 0,
    totalInInbox: 0
  };

  let fpLedgerCorrupted = false;
  try {
    loadFalsePositiveInbox(exchangeDir);
  } catch (err) {
    fpLedgerCorrupted = true;
    fatalLedgerFailure = true;
    const classified = classifyBridgeError(err, 'fp');
    fileErrors.push({
      file: 'fp-inbox.json',
      kind: 'ledger',
      code: classified.code,
      message: classified.message
    });
    warnings.push(`[BridgeSync ERROR] ${classified.message}`);
  }

  if (!fpLedgerCorrupted) {
    for (const filePath of fpFiles) {
      let fileSha256: string | undefined;
      try {
        const check = readAndCheckProcessed(filePath);
        fileSha256 = check.sha256;
        if (check.skip) {
          fpTotals.unchangedFilesSkipped += 1;
          filesProcessedSuccessfully += 1;
          continue;
        }
        const parsed = parsePacketBufferStrict(check.buf, filePath);
        const proposals = extractFalsePositivesFromPayload(parsed, filePath);
        if (proposals.length === 0) {
          markProcessed(check.key, check.sha256, 'fp');
          filesProcessedSuccessfully += 1;
          continue;
        }
        const res = ingestFalsePositives({ proposals, exchangeDir, now });
        fpTotals.totalReceived += res.totalReceived;
        fpTotals.ingestedNew += res.ingestedNew;
        fpTotals.mergedExisting += res.mergedExisting;
        fpTotals.ignoredAlreadyClosed += res.ignoredAlreadyClosed;
        fpTotals.skippedCount += res.skippedCount;
        fpTotals.rejectedInvalid += res.skipped.length;
        warnings.push(...res.warnings);
        for (const skippedItem of res.skipped) {
          quarantinedEntries.push(
            buildBridgeQuarantineEntry({
              recordedAt: ranAt,
              lane: 'fp',
              file: filePath,
              itemId: skippedItem.fpId,
              category: skippedItem.reason as BridgeQuarantineCategory,
              reason: skippedItem.warning,
              contentSha256: check.sha256
            })
          );
          fpTotals.quarantined += 1;
        }
        if (!(options.strict === true && res.skipped.length > 0)) {
          markProcessed(check.key, check.sha256, 'fp');
          filesProcessedSuccessfully += 1;
        }
      } catch (err) {
        const classified = classifyBridgeError(err, 'fp');
        if (classified.kind === 'ledger') {
          fatalLedgerFailure = true;
          fpLedgerCorrupted = true;
        }
        const safeFile = scrubOpSecAndPrivacyText(path.basename(filePath));
        fileErrors.push({
          file: safeFile,
          kind: classified.kind,
          code: classified.code,
          message: classified.message
        });
        warnings.push(`[BridgeSync ERROR] Failed FP packet "${safeFile}": ${classified.message}`);
        fpTotals.fileErrorCount += 1;
        if (classified.kind !== 'ledger') {
          fpTotals.skippedCount += 1;
          fpTotals.rejectedInvalid += 1;
          quarantinedEntries.push(
            buildBridgeQuarantineEntry({
              recordedAt: ranAt,
              lane: 'packet',
              file: filePath,
              category: classified.code === 'PARSE_ERROR' ? 'parse-error' : 'invalid-envelope',
              reason: classified.message,
              ...(fileSha256 ? { contentSha256: fileSha256 } : {})
            })
          );
          fpTotals.quarantined += 1;
        } else {
          break;
        }
      }
    }
  }
  fpTotals.duplicatesSkipped =
    fpTotals.unchangedFilesSkipped + fpTotals.mergedExisting + fpTotals.ignoredAlreadyClosed;

  if (!fpLedgerCorrupted) {
    try {
      const fpSync = syncFpBacklogMarkdown(exchangeDir);
      fpTotals.openCount = fpSync.openCount;
      fpTotals.closedCount = fpSync.closedCount;
      fpTotals.totalInInbox = fpSync.total;
    } catch (err) {
      const classified = classifyBridgeError(err, 'fp');
      fatalLedgerFailure = true;
      fileErrors.push({
        file: 'fp-inbox.json',
        kind: 'ledger',
        code: classified.code,
        message: classified.message
      });
      warnings.push(`[BridgeSync ERROR] Failed syncing FP backlog: ${classified.message}`);
    }
  }

  let initialWbOpen = 0;
  let initialWbTotal = 0;
  let initialWbPromotionReady = 0;
  let initialWbMissingControl = 0;
  let initialWbQuarantinedSynthetic = 0;
  let wbLedgerCorrupted = false;

  try {
    const existingWb = loadWeldBenchCandidatesInbox(exchangeDir);
    initialWbTotal = existingWb.candidates.length;
    initialWbOpen = existingWb.candidates.filter(
      (c) => c.status !== 'promoted' && c.status !== 'rejected'
    ).length;
    initialWbPromotionReady = existingWb.candidates.filter((c) =>
      isPromotionReadyWeldBenchCandidate(c)
    ).length;
    initialWbMissingControl = existingWb.candidates.filter(
      (c) =>
        c.status !== 'promoted' &&
        c.status !== 'rejected' &&
        (c.cleanControlStatus === 'missing-real-control' || !c.clean || !c.clean.trim())
    ).length;
    initialWbQuarantinedSynthetic = existingWb.candidates.filter(
      (c) => c.cleanControlStatus === 'quarantined-synthetic' || isSyntheticSafeControl(c.clean)
    ).length;
  } catch (err) {
    wbLedgerCorrupted = true;
    fatalLedgerFailure = true;
    const classified = classifyBridgeError(err, 'weldbench');
    fileErrors.push({
      file: WELDBENCH_CANDIDATES_INBOX_FILE,
      kind: 'ledger',
      code: classified.code,
      message: classified.message
    });
    warnings.push(`[BridgeSync ERROR] ${classified.message}`);
  }

  const weldbenchTotals = {
    stagedSeparately: true as const,
    inboxFile: WELDBENCH_CANDIDATES_INBOX_FILE,
    backlogFile: WELDBENCH_CANDIDATES_BACKLOG_FILE,
    filesScanned: weldbenchFiles.length,
    unchangedFilesSkipped: 0,
    totalReceived: 0,
    ingestedNew: 0,
    mergedExisting: 0,
    ignoredAlreadyClosed: 0,
    duplicatesSkipped: 0,
    rejectedInvalid: 0,
    quarantined: 0,
    skippedCount: 0,
    fileErrorCount: 0,
    openCount: initialWbOpen,
    promotionReadyCount: initialWbPromotionReady,
    missingRealControlCount: initialWbMissingControl,
    quarantinedSyntheticCount: initialWbQuarantinedSynthetic,
    totalInInbox: initialWbTotal
  };

  if (!wbLedgerCorrupted) {
    for (const filePath of weldbenchFiles) {
      let fileSha256: string | undefined;
      try {
        const check = readAndCheckProcessed(filePath);
        fileSha256 = check.sha256;
        if (check.skip) {
          weldbenchTotals.unchangedFilesSkipped += 1;
          filesProcessedSuccessfully += 1;
          continue;
        }
        const parsed = parsePacketBufferStrict(check.buf, filePath);
        const extracted = extractWeldBenchCandidatesFromPayload(parsed, filePath);
        if (extracted.candidates.length === 0) {
          markProcessed(check.key, check.sha256, 'weldbench');
          filesProcessedSuccessfully += 1;
          continue;
        }
        const res = ingestWeldBenchCandidates({
          candidates: extracted.candidates,
          exchangeDir,
          ...(extracted.sourceTool ? { sourceTool: extracted.sourceTool } : {}),
          ...(extracted.repoSlug ? { repoSlug: extracted.repoSlug } : {}),
          ...(extracted.sourceRun ? { sourceRun: extracted.sourceRun } : {}),
          now
        });
        weldbenchTotals.totalReceived += res.totalReceived;
        weldbenchTotals.ingestedNew += res.ingestedNew;
        weldbenchTotals.mergedExisting += res.mergedExisting;
        weldbenchTotals.ignoredAlreadyClosed += res.ignoredAlreadyClosed;
        weldbenchTotals.skippedCount += res.skippedCount;
        weldbenchTotals.rejectedInvalid += res.skipped.length;
        weldbenchTotals.openCount = res.openCount;
        weldbenchTotals.promotionReadyCount = res.promotionReadyCount;
        weldbenchTotals.missingRealControlCount = res.missingRealControlCount;
        weldbenchTotals.quarantinedSyntheticCount += res.skipped.filter(
          (s) => s.reason === 'synthetic-control'
        ).length;
        weldbenchTotals.totalInInbox = res.totalInInbox;
        warnings.push(...res.warnings);
        for (const skippedItem of res.skipped) {
          quarantinedEntries.push(
            buildBridgeQuarantineEntry({
              recordedAt: ranAt,
              lane: 'weldbench',
              file: filePath,
              itemId: skippedItem.candidateId,
              category: skippedItem.reason as BridgeQuarantineCategory,
              reason: skippedItem.warning,
              contentSha256: check.sha256
            })
          );
          weldbenchTotals.quarantined += 1;
        }
        if (!(options.strict === true && res.skipped.length > 0)) {
          markProcessed(check.key, check.sha256, 'weldbench');
          filesProcessedSuccessfully += 1;
        }
      } catch (err) {
        const classified = classifyBridgeError(err, 'weldbench');
        if (classified.kind === 'ledger') {
          fatalLedgerFailure = true;
          wbLedgerCorrupted = true;
        }
        const safeFile = scrubOpSecAndPrivacyText(path.basename(filePath));
        fileErrors.push({
          file: safeFile,
          kind: classified.kind,
          code: classified.code,
          message: classified.message
        });
        warnings.push(
          `[BridgeSync ERROR] Failed WeldBench candidate packet "${safeFile}": ${classified.message}`
        );
        weldbenchTotals.fileErrorCount += 1;
        if (classified.kind !== 'ledger') {
          weldbenchTotals.skippedCount += 1;
          weldbenchTotals.rejectedInvalid += 1;
          quarantinedEntries.push(
            buildBridgeQuarantineEntry({
              recordedAt: ranAt,
              lane: 'packet',
              file: filePath,
              category: classified.code === 'PARSE_ERROR' ? 'parse-error' : 'invalid-envelope',
              reason: classified.message,
              ...(fileSha256 ? { contentSha256: fileSha256 } : {})
            })
          );
          weldbenchTotals.quarantined += 1;
        } else {
          break;
        }
      }
    }
  }
  weldbenchTotals.duplicatesSkipped =
    weldbenchTotals.unchangedFilesSkipped +
    weldbenchTotals.mergedExisting +
    weldbenchTotals.ignoredAlreadyClosed;

  let quarantinePath: string | null = null;
  if (quarantinedEntries.length > 0) {
    try {
      const qRes = appendBridgeQuarantineEntries(exchangeDir, quarantinedEntries, ranAt);
      quarantinePath = qRes.quarantinePath;
    } catch (err) {
      fatalLedgerFailure = true;
      const classified = classifyBridgeError(err, 'gap');
      fileErrors.push({
        file: BRIDGE_QUARANTINE_FILE,
        kind: 'ledger',
        code: classified.code,
        message: classified.message
      });
      warnings.push(`[BridgeSync ERROR] Failed writing quarantine ledger: ${classified.message}`);
    }
  } else {
    const existingQuarantinePath = path.join(exchangeDir, BRIDGE_QUARANTINE_FILE);
    if (fs.existsSync(existingQuarantinePath)) {
      quarantinePath = existingQuarantinePath;
    }
  }

  if (syncStateDirty) {
    syncState.updatedAt = ranAt;
    saveBridgeSyncState(exchangeDir, syncState);
  }

  let feed: DiscoveryFeed;
  if (gapLedgerCorrupted) {
    feed = buildFallbackDiscoveryFeed(ranAt);
  } else {
    try {
      const classified = await buildAndWriteDiscoveryFeed({
        exchangeDir,
        nowIso: ranAt
      });
      feed = classified.feed;
    } catch (err) {
      fatalLedgerFailure = true;
      const classified = classifyBridgeError(err, 'gap');
      fileErrors.push({
        file: 'gap-inbox.json',
        kind: 'ledger',
        code: classified.code,
        message: classified.message
      });
      warnings.push(`[BridgeSync ERROR] Failed refreshing discovery feed: ${classified.message}`);
      feed = buildFallbackDiscoveryFeed(ranAt);
    }
  }

  const ingestedNew =
    gapTotals.ingestedNew + fpTotals.ingestedNew + weldbenchTotals.ingestedNew;
  const unchangedFilesSkipped =
    gapTotals.unchangedFilesSkipped +
    fpTotals.unchangedFilesSkipped +
    weldbenchTotals.unchangedFilesSkipped;
  const duplicatesSkipped =
    gapTotals.duplicatesSkipped + fpTotals.duplicatesSkipped + weldbenchTotals.duplicatesSkipped;
  const rejectedInvalid =
    gapTotals.rejectedInvalid + fpTotals.rejectedInvalid + weldbenchTotals.rejectedInvalid;
  const quarantined = quarantinedEntries.length;

  const hasFailure =
    fatalLedgerFailure ||
    fileErrors.length > 0 ||
    (options.strict === true && rejectedInvalid > 0);
  const ok = !hasFailure;
  const exitCode = ok ? 0 : 1;

  let status: BridgeKnowledgePassResult['status'];
  if (fatalLedgerFailure) {
    status = 'FAILED';
  } else if (hasFailure) {
    status = filesProcessedSuccessfully > 0 ? 'COMPLETED_WITH_ERRORS' : 'FAILED';
  } else if (scannedSources.size === 0) {
    status = 'NO_PARTNERS';
  } else {
    status = 'COMPLETED';
  }

  const durationMs = Math.max(1, Date.now() - startedAt);

  const outputLines: string[] = [];
  if (status === 'NO_PARTNERS') {
    outputLines.push(
      'No partner bridge directories configured (add git-ignored .bridge-partners.json or PRODWELD_BRIDGE_PARTNERS).'
    );
  } else {
    outputLines.push(
      `Bridge Gap Sweep: ${gapTotals.filesScanned} file(s) scanned (${gapTotals.unchangedFilesSkipped} unchanged), ${gapTotals.totalReceived} received (new=${gapTotals.ingestedNew}, merged=${gapTotals.mergedExisting}, aliased=${gapTotals.aliasedToCatalog}, closed=${gapTotals.ignoredAlreadyClosed}, rejected=${gapTotals.rejectedInvalid}, errors=${gapTotals.fileErrorCount}).`
    );
    outputLines.push(
      `Bridge FP Sweep: ${fpTotals.filesScanned} file(s) scanned (${fpTotals.unchangedFilesSkipped} unchanged), ${fpTotals.totalReceived} received (new=${fpTotals.ingestedNew}, merged=${fpTotals.mergedExisting}, rejected=${fpTotals.rejectedInvalid}, errors=${fpTotals.fileErrorCount}).`
    );
    if (weldbenchTotals.filesScanned > 0 || weldbenchTotals.totalInInbox > 0) {
      outputLines.push(
        `Bridge WeldBench Sweep (staged in ${WELDBENCH_CANDIDATES_INBOX_FILE}): ${weldbenchTotals.filesScanned} file(s) scanned (${weldbenchTotals.unchangedFilesSkipped} unchanged), ${weldbenchTotals.totalReceived} received (new=${weldbenchTotals.ingestedNew}, merged=${weldbenchTotals.mergedExisting}, rejected=${weldbenchTotals.rejectedInvalid}, ready=${weldbenchTotals.promotionReadyCount}, open=${weldbenchTotals.openCount}/${weldbenchTotals.totalInInbox}).`
      );
    }
    if (quarantined > 0 || fileErrors.length > 0) {
      outputLines.push(
        `Bridge Guard Summary: quarantined=${quarantined}, rejectedInvalid=${rejectedInvalid}, fileErrors=${fileErrors.length}, exitCode=${exitCode}.`
      );
    }
  }
  outputLines.push(
    `FP Backlog synced: ${fpTotals.totalInInbox} total (${fpTotals.openCount} open, ${fpTotals.closedCount} closed).`
  );
  outputLines.push(
    `Discovery Digest refreshed: ${feed.summary.total} item(s) — ${feed.summary.newAuditorCandidates} new, ${feed.summary.existingAuditorUpgrades} upgrade, ${feed.summary.alreadyCoveredAliases} covered, ${feed.summary.outOfScopeNoise} noise.`
  );

  return {
    schemaVersion: BRIDGE_SYNC_REPORT_SCHEMA_VERSION,
    ok,
    exitCode,
    status,
    ranAt,
    durationMs,
    exchangeDir,
    sourcesScanned: [...scannedSources],
    ingestedNew,
    duplicatesSkipped,
    unchangedFilesSkipped,
    rejectedInvalid,
    quarantined,
    fileErrors,
    quarantinePath,
    quarantinedThisRun: quarantinedEntries,
    gaps: gapTotals,
    fps: fpTotals,
    weldbench: weldbenchTotals,
    discoverySummary: feed.summary,
    warnings,
    outputLines,
    feed
  };
}
