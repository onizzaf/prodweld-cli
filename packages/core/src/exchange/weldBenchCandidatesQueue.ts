import fs from 'node:fs';
import path from 'node:path';
import {
  AUDIT_EXCHANGE_SCHEMA_VERSION,
  type ExchangeSeverity
} from './schema.js';
import { resolveExchangeDir } from './gapQueue.js';
import {
  assertAdditiveQueueIntegrity,
  detectDeepOpSecOrPrivacyLeak,
  detectOpSecOrPrivacyLeak,
  SAFE_EXCHANGE_ID_RE,
  scrubOpSecAndPrivacyText,
  validateIncomingWeldBenchEvidence
} from './ingestGuard.js';

export type WeldBenchCandidateSkipReason =
  | 'malformed'
  | 'privacy-leak'
  | 'opsec-leak'
  | 'low-signal-stub'
  | 'unverified-claim'
  | 'synthetic-control';

export interface SkippedWeldBenchCandidateEntry {
  index: number;
  candidateId?: string;
  reason: WeldBenchCandidateSkipReason;
  warning: string;
}

export const WELDBENCH_CANDIDATES_INBOX_SCHEMA = 'prodweld-weldbench-candidates-inbox/v1' as const;
export const WELDBENCH_CANDIDATES_INBOX_FILE = 'weldbench-candidates-inbox.json' as const;
export const WELDBENCH_CANDIDATES_BACKLOG_FILE = 'WELDBENCH_CANDIDATES_BACKLOG.md' as const;

export type WeldBenchCandidateStatus = 'proposed' | 'accepted' | 'promoted' | 'rejected';
export type WeldBenchCleanControlStatus =
  | 'real-control'
  | 'missing-real-control'
  | 'quarantined-synthetic';

export const SYNTHETIC_SAFE_CONTROL_RE =
  /\bexport\s+function\s+safeControl\s*\(\s*(?:value|input|v|s)\s*:\s*string\s*\)/i;

export function isSyntheticSafeControl(code: string | undefined): boolean {
  if (typeof code !== 'string') return false;
  return SYNTHETIC_SAFE_CONTROL_RE.test(code);
}

export function isPromotionReadyWeldBenchCandidate(
  candidate: Pick<WeldBenchCandidateRecord, 'status' | 'clean' | 'cleanControlStatus'>
): boolean {
  if (CLOSED_STATUSES.has(candidate.status)) return false;
  if (
    candidate.cleanControlStatus === 'missing-real-control' ||
    candidate.cleanControlStatus === 'quarantined-synthetic'
  ) {
    return false;
  }
  const clean = typeof candidate.clean === 'string' ? candidate.clean.trim() : '';
  if (!clean || isSyntheticSafeControl(clean)) return false;
  return true;
}

export interface WeldBenchCandidateRecord {
  schemaVersion: typeof AUDIT_EXCHANGE_SCHEMA_VERSION;
  candidateId: string;
  sourceKind: string;
  sourceId: string;
  sourceTool: string;
  repoSlug?: string;
  sourceRun?: string;
  severity: ExchangeSeverity;
  bugClass: string;
  targetAuditorId: string;
  summary: string;
  broken: string;
  fixed: string;
  clean: string;
  cleanControlStatus?: WeldBenchCleanControlStatus;
  status: WeldBenchCandidateStatus;
  seenCount: number;
  firstSeenAt: string;
  lastSeenAt: string;
}

export interface WeldBenchCandidatesInboxLedger {
  schemaVersion: typeof WELDBENCH_CANDIDATES_INBOX_SCHEMA;
  updatedAt: string;
  candidates: WeldBenchCandidateRecord[];
}

export interface IngestWeldBenchCandidatesOptions {
  candidates: readonly unknown[];
  exchangeDir?: string;
  sourceTool?: string;
  repoSlug?: string;
  sourceRun?: string;
  now?: () => string;
}

export interface IngestWeldBenchCandidatesResult {
  exchangeDir: string;
  inboxPath: string;
  backlogPath: string;
  totalReceived: number;
  ingestedNew: number;
  mergedExisting: number;
  ignoredAlreadyClosed: number;
  skippedCount: number;
  skipped: SkippedWeldBenchCandidateEntry[];
  totalInInbox: number;
  openCount: number;
  promotionReadyCount: number;
  missingRealControlCount: number;
  quarantinedSyntheticCount: number;
  warnings: string[];
}

const VALID_SEVERITIES = new Set<ExchangeSeverity>(['P0', 'P1', 'P2']);
const SEVERITY_RANK: Readonly<Record<ExchangeSeverity, number>> = { P0: 0, P1: 1, P2: 2 };
const CLOSED_STATUSES = new Set<WeldBenchCandidateStatus>(['promoted', 'rejected']);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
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

export function loadWeldBenchCandidatesInbox(exchangeDir: string): WeldBenchCandidatesInboxLedger {
  const inboxPath = path.join(exchangeDir, WELDBENCH_CANDIDATES_INBOX_FILE);
  if (!fs.existsSync(inboxPath)) {
    return {
      schemaVersion: WELDBENCH_CANDIDATES_INBOX_SCHEMA,
      updatedAt: new Date(0).toISOString(),
      candidates: []
    };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(inboxPath, 'utf8')) as unknown;
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(`Corrupted weldbench-candidates-inbox ledger at "${inboxPath}": ${detail}`);
  }
  if (!isPlainObject(parsed)) {
    throw new Error(
      `Corrupted weldbench-candidates-inbox ledger at "${inboxPath}": expected a JSON object.`
    );
  }
  if (
    parsed.schemaVersion !== undefined &&
    parsed.schemaVersion !== WELDBENCH_CANDIDATES_INBOX_SCHEMA
  ) {
    throw new Error(
      `Corrupted weldbench-candidates-inbox ledger at "${inboxPath}": schemaVersion must equal "${WELDBENCH_CANDIDATES_INBOX_SCHEMA}".`
    );
  }
  if (!Array.isArray(parsed.candidates)) {
    throw new Error(
      `Corrupted weldbench-candidates-inbox ledger at "${inboxPath}": "candidates" must be an array.`
    );
  }
  const validatedCandidates: WeldBenchCandidateRecord[] = [];
  for (let i = 0; i < parsed.candidates.length; i += 1) {
    const entry = parsed.candidates[i];
    if (
      !isPlainObject(entry) ||
      typeof entry.candidateId !== 'string' ||
      entry.candidateId.trim().length === 0
    ) {
      throw new Error(
        `Corrupted weldbench-candidates-inbox ledger at "${inboxPath}": candidates[${i}] must be an object with a non-empty string "candidateId".`
      );
    }
    validatedCandidates.push({ ...(entry as unknown as WeldBenchCandidateRecord) });
  }
  return {
    schemaVersion: WELDBENCH_CANDIDATES_INBOX_SCHEMA,
    updatedAt: typeof parsed.updatedAt === 'string' ? parsed.updatedAt : new Date(0).toISOString(),
    candidates: validatedCandidates
  };
}

function validateCandidate(
  raw: unknown,
  meta: { sourceTool: string; repoSlug?: string; sourceRun?: string; nowIso: string }
):
  | { ok: true; record: WeldBenchCandidateRecord }
  | { ok: false; candidateId?: string; skipReason: WeldBenchCandidateSkipReason; reason: string } {
  if (!isPlainObject(raw)) {
    return { ok: false, skipReason: 'malformed', reason: 'Candidate entry must be an object.' };
  }
  const candidateId = typeof raw.candidateId === 'string' ? raw.candidateId.trim() : '';
  if (!candidateId || !SAFE_EXCHANGE_ID_RE.test(candidateId)) {
    return { ok: false, skipReason: 'malformed', reason: `Invalid candidateId "${candidateId}".` };
  }
  const broken = typeof raw.broken === 'string' ? raw.broken.trim() : '';
  const fixed = typeof raw.fixed === 'string' ? raw.fixed.trim() : '';
  const clean = typeof raw.clean === 'string' ? raw.clean.trim() : '';
  if (!broken || !fixed || broken === fixed) {
    return {
      ok: false,
      candidateId,
      skipReason: 'low-signal-stub',
      reason: `Candidate "${candidateId}" lacks distinct broken/fixed code snippets.`
    };
  }
  if (isSyntheticSafeControl(clean)) {
    return {
      ok: false,
      candidateId,
      skipReason: 'synthetic-control',
      reason: `Candidate "${candidateId}" uses a fabricated synthetic safeControl(...) placeholder; provide a real extracted clean control or omit clean to mark missing-real-control.`
    };
  }
  const cleanControlStatus: WeldBenchCleanControlStatus =
    clean.length > 0 ? 'real-control' : 'missing-real-control';
  const rawSev = typeof raw.severity === 'string' ? raw.severity.trim().toUpperCase() : 'P1';
  const severity: ExchangeSeverity = VALID_SEVERITIES.has(rawSev as ExchangeSeverity)
    ? (rawSev as ExchangeSeverity)
    : 'P1';
  const bugClass =
    typeof raw.bugClass === 'string' && raw.bugClass.trim()
      ? raw.bugClass.trim().slice(0, 80)
      : 'evasion-candidate';
  const targetAuditorId =
    typeof raw.targetAuditorId === 'string' && raw.targetAuditorId.trim()
      ? raw.targetAuditorId.trim().slice(0, 80)
      : 'general';
  if (raw.status === 'promoted' || raw.status === 'rejected') {
    return {
      ok: false,
      candidateId,
      skipReason: 'unverified-claim',
      reason: `Candidate "${candidateId}" cannot self-certify closed status "${raw.status}" in an incoming packet.`
    };
  }
  const summary = typeof raw.summary === 'string' ? raw.summary.trim().slice(0, 400) : '';
  const sourceKind =
    typeof raw.sourceKind === 'string' && raw.sourceKind.trim()
      ? raw.sourceKind.trim().slice(0, 64)
      : 'evasion-finding';
  const sourceId =
    typeof raw.sourceId === 'string' && raw.sourceId.trim()
      ? raw.sourceId.trim().slice(0, 80)
      : candidateId;

  // Privacy / OpSec gate: reject absolute paths, secrets, or internal AI platform terms (including unknown fields)
  const leak =
    detectOpSecOrPrivacyLeak({
      candidateId,
      sourceId,
      sourceTool: meta.sourceTool,
      ...(meta.sourceRun ? { sourceRun: meta.sourceRun } : {}),
      bugClass,
      targetAuditorId,
      summary,
      broken,
      fixed,
      clean,
      ...(meta.repoSlug ? { repoSlug: meta.repoSlug } : {})
    }) ?? detectDeepOpSecOrPrivacyLeak(raw);
  if (leak) {
    return {
      ok: false,
      candidateId,
      skipReason: leak.category === 'opsec' ? 'opsec-leak' : 'privacy-leak',
      reason: `Privacy/OpSec leak blocked in "${candidateId}": ${leak.label} in "${leak.field}"`
    };
  }

  const evidenceCheck = validateIncomingWeldBenchEvidence({
    candidateId,
    summary,
    broken,
    fixed,
    clean
  });
  if (!evidenceCheck.ok) {
    return {
      ok: false,
      candidateId,
      skipReason: 'low-signal-stub',
      reason: evidenceCheck.detail ?? `Candidate "${candidateId}" failed low-signal evidence check.`
    };
  }

  return {
    ok: true,
    record: {
      schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
      candidateId,
      sourceKind,
      sourceId,
      sourceTool: meta.sourceTool,
      ...(meta.repoSlug ? { repoSlug: meta.repoSlug } : {}),
      ...(meta.sourceRun ? { sourceRun: meta.sourceRun } : {}),
      severity,
      bugClass,
      targetAuditorId,
      summary,
      broken,
      fixed,
      clean,
      cleanControlStatus,
      status: 'proposed',
      seenCount: 1,
      firstSeenAt: meta.nowIso,
      lastSeenAt: meta.nowIso
    }
  };
}

export function sortWeldBenchCandidates(
  candidates: readonly WeldBenchCandidateRecord[]
): WeldBenchCandidateRecord[] {
  return [...candidates].sort((a, b) => {
    const aClosed = CLOSED_STATUSES.has(a.status) ? 1 : 0;
    const bClosed = CLOSED_STATUSES.has(b.status) ? 1 : 0;
    if (aClosed !== bClosed) return aClosed - bClosed;
    const sevDiff = (SEVERITY_RANK[a.severity] ?? 2) - (SEVERITY_RANK[b.severity] ?? 2);
    if (sevDiff !== 0) return sevDiff;
    if (b.seenCount !== a.seenCount) return b.seenCount - a.seenCount;
    return a.candidateId.localeCompare(b.candidateId);
  });
}

function escapeCell(raw: string, maxLen = 100): string {
  const cleaned = raw.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ').trim();
  return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen - 3)}...` : cleaned;
}

export function renderWeldBenchCandidatesBacklogMarkdown(
  ledger: WeldBenchCandidatesInboxLedger
): string {
  const sorted = sortWeldBenchCandidates(ledger.candidates);
  const open = sorted.filter((c) => !CLOSED_STATUSES.has(c.status));
  const promotionReady = open.filter((c) => isPromotionReadyWeldBenchCandidate(c));
  const closed = sorted.filter((c) => CLOSED_STATUSES.has(c.status));
  const lines = [
    '# WeldBench Candidate Triplets Backlog',
    '',
    `> Auto-generated from \`${WELDBENCH_CANDIDATES_INBOX_FILE}\` (${ledger.updatedAt}).`,
    `> Promotion-ready (real clean control): **${promotionReady.length}** | Open total: **${open.length}** | Promoted/Closed: **${closed.length}** | Total: **${sorted.length}**`,
    '',
    '| ID | Sev | Status | Clean Control | Auditor | Bug Class | Seen | Summary |',
    '| :--- | :---: | :---: | :---: | :--- | :--- | :---: | :--- |'
  ];

  if (sorted.length === 0) {
    lines.push('| — | — | — | — | — | — | 0 | No WeldBench candidates ingested yet. |');
  } else {
    for (const c of sorted) {
      const controlTag =
        c.cleanControlStatus ??
        (isSyntheticSafeControl(c.clean)
          ? 'quarantined-synthetic'
          : c.clean && c.clean.trim().length > 0
            ? 'real-control'
            : 'missing-real-control');
      lines.push(
        `| \`${escapeCell(c.candidateId, 56)}\` | **${c.severity}** | \`${c.status}\` | \`${controlTag}\` | \`${escapeCell(c.targetAuditorId, 32)}\` | \`${escapeCell(c.bugClass, 36)}\` | ${c.seenCount} | ${escapeCell(c.summary, 110)} |`
      );
    }
  }
  lines.push('');
  return lines.join('\n');
}

export function ingestWeldBenchCandidates(
  options: IngestWeldBenchCandidatesOptions
): IngestWeldBenchCandidatesResult {
  const nowIso = (options.now ?? (() => new Date().toISOString()))();
  const exchangeDir = resolveExchangeDir(options.exchangeDir);
  const inboxPath = path.join(exchangeDir, WELDBENCH_CANDIDATES_INBOX_FILE);
  const backlogPath = path.join(exchangeDir, WELDBENCH_CANDIDATES_BACKLOG_FILE);

  const ledger = loadWeldBenchCandidatesInbox(exchangeDir);
  const previousSnapshot = ledger.candidates.map((c) => ({ ...c }));
  const byId = new Map<string, WeldBenchCandidateRecord>();
  for (const existing of ledger.candidates) {
    if (existing?.candidateId) {
      byId.set(existing.candidateId, existing);
    }
  }

  const warnings: string[] = [];
  const skipped: SkippedWeldBenchCandidateEntry[] = [];
  let ingestedNew = 0;
  let mergedExisting = 0;
  let ignoredAlreadyClosed = 0;
  const sourceTool = options.sourceTool?.trim() || 'evo-lab';

  for (let index = 0; index < options.candidates.length; index += 1) {
    const raw = options.candidates[index];
    const validated = validateCandidate(raw, {
      sourceTool,
      ...(options.repoSlug ? { repoSlug: options.repoSlug } : {}),
      ...(options.sourceRun ? { sourceRun: options.sourceRun } : {}),
      nowIso
    });
    if (!validated.ok) {
      const warning = scrubOpSecAndPrivacyText(`[WeldBenchCandidates WARN] ${validated.reason}`);
      warnings.push(warning);
      skipped.push({
        index,
        ...(validated.candidateId ? { candidateId: validated.candidateId } : {}),
        reason: validated.skipReason,
        warning
      });
      continue;
    }
    const incoming = validated.record;
    const existing = byId.get(incoming.candidateId);
    if (existing) {
      if (CLOSED_STATUSES.has(existing.status)) {
        ignoredAlreadyClosed += 1;
        continue;
      }
      existing.seenCount = Math.max(1, Number(existing.seenCount || 1)) + 1;
      existing.lastSeenAt = nowIso;
      if ((SEVERITY_RANK[incoming.severity] ?? 2) < (SEVERITY_RANK[existing.severity] ?? 2)) {
        existing.severity = incoming.severity;
      }
      if (
        incoming.cleanControlStatus === 'real-control' &&
        incoming.clean.trim().length > 0 &&
        !isPromotionReadyWeldBenchCandidate(existing)
      ) {
        existing.clean = incoming.clean;
        existing.cleanControlStatus = 'real-control';
      }
      mergedExisting += 1;
    } else {
      byId.set(incoming.candidateId, incoming);
      ingestedNew += 1;
    }
  }

  const nextLedger: WeldBenchCandidatesInboxLedger = {
    schemaVersion: WELDBENCH_CANDIDATES_INBOX_SCHEMA,
    updatedAt: nowIso,
    candidates: sortWeldBenchCandidates([...byId.values()])
  };

  assertAdditiveQueueIntegrity({
    ledgerName: WELDBENCH_CANDIDATES_INBOX_FILE,
    previousItems: previousSnapshot,
    nextItems: nextLedger.candidates,
    getId: (c) => c.candidateId,
    isClosedStatus: (c) => CLOSED_STATUSES.has(c.status),
    getStatus: (c) => c.status
  });

  if (options.candidates.length > 0 || fs.existsSync(inboxPath)) {
    writeUtf8Atomic(inboxPath, `${JSON.stringify(nextLedger, null, 2)}\n`);
    writeUtf8Atomic(backlogPath, renderWeldBenchCandidatesBacklogMarkdown(nextLedger));
  }

  const openCount = nextLedger.candidates.filter((c) => !CLOSED_STATUSES.has(c.status)).length;
  const promotionReadyCount = nextLedger.candidates.filter((c) =>
    isPromotionReadyWeldBenchCandidate(c)
  ).length;
  const missingRealControlCount = nextLedger.candidates.filter(
    (c) =>
      !CLOSED_STATUSES.has(c.status) &&
      (c.cleanControlStatus === 'missing-real-control' || !c.clean || !c.clean.trim())
  ).length;
  const quarantinedSyntheticCount =
    skipped.filter((s) => s.reason === 'synthetic-control').length +
    nextLedger.candidates.filter(
      (c) => c.cleanControlStatus === 'quarantined-synthetic' || isSyntheticSafeControl(c.clean)
    ).length;

  return {
    exchangeDir,
    inboxPath,
    backlogPath,
    totalReceived: options.candidates.length,
    ingestedNew,
    mergedExisting,
    ignoredAlreadyClosed,
    skippedCount: skipped.length,
    skipped,
    totalInInbox: nextLedger.candidates.length,
    openCount,
    promotionReadyCount,
    missingRealControlCount,
    quarantinedSyntheticCount,
    warnings
  };
}
