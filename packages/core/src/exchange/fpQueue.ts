import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { sanitizeTextForWeldShield } from '../report/sanitization.js';
import { resolveExchangeDir } from './gapQueue.js';
import {
  assertAdditiveQueueIntegrity,
  detectDeepOpSecOrPrivacyLeak,
  detectOpSecOrPrivacyLeak,
  scrubOpSecAndPrivacyText,
  validateIncomingFpEvidence
} from './ingestGuard.js';
import {
  AUDIT_EXCHANGE_SCHEMA_VERSION,
  normalizeExchangeTarget,
  validateFalsePositiveProposal,
  type ExchangeFpStatus,
  type ExchangeSchemaVersion,
  type ExchangeSeverity,
  type FalsePositiveProposal
} from './schema.js';

export interface FalsePositiveInboxLedger {
  schemaVersion: ExchangeSchemaVersion;
  updatedAt: string;
  fps: FalsePositiveProposal[];
}

export type FpSkipReason =
  | 'malformed'
  | 'privacy-leak'
  | 'opsec-leak'
  | 'low-signal-stub'
  | 'unverified-claim';

export interface SkippedFpEntry {
  index: number;
  fpId?: string;
  reason: FpSkipReason;
  warning: string;
}

export interface IngestFpOptions {
  proposals: readonly unknown[];
  exchangeDir?: string;
  redactPaths?: readonly string[];
  now?: () => string;
}

export interface IngestFpResult {
  exchangeDir: string;
  inboxPath: string;
  backlogPath: string;
  totalReceived: number;
  ingestedNew: number;
  mergedExisting: number;
  ignoredAlreadyClosed: number;
  skippedCount: number;
  warnings: string[];
  skipped: SkippedFpEntry[];
  inbox: FalsePositiveInboxLedger;
}

export interface UpdateFpStatusOptions {
  fpId: string;
  status: ExchangeFpStatus;
  exchangeDir?: string;
  now?: () => string;
}

export interface UpdateFpStatusResult {
  exchangeDir: string;
  inboxPath: string;
  backlogPath: string;
  fp: FalsePositiveProposal;
}

export interface ResolveFpOptions {
  fpId: string;
  status?: Exclude<ExchangeFpStatus, 'open'> | ExchangeFpStatus;
  exchangeDir?: string;
  now?: () => string;
}

const VALID_FP_STATUSES = new Set<ExchangeFpStatus>([
  'open',
  'confirmed-fix',
  'wont-fix',
  'resolved'
]);

const CLOSED_FP_STATUSES = new Set<ExchangeFpStatus>(['wont-fix', 'resolved']);

const SEVERITY_RANK: Record<ExchangeSeverity, number> = {
  P0: 0,
  P1: 1,
  P2: 2
};

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function getFpLedgerPaths(exchangeDir: string): {
  inboxPath: string;
  backlogPath: string;
} {
  return {
    inboxPath: path.join(exchangeDir, 'fp-inbox.json'),
    backlogPath: path.join(exchangeDir, 'FP_BACKLOG.md')
  };
}

function writeUtf8NoBomAtomic(filePath: string, content: string): void {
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
      // ignore cleanup failure
    }
    throw err;
  }
}

const FP_KNOWN_SCHEMA_KEYS = new Set<string>([
  'schemaVersion',
  'fpId',
  'sourceTool',
  'reportedAt',
  'auditorId',
  'ruleId',
  'ruleFamily',
  'severity',
  'reason',
  'sanitizedSnippet',
  'target',
  'status',
  'seenCount'
]);

function sanitizeFpProposal(
  proposal: FalsePositiveProposal,
  redactPaths?: readonly string[]
): FalsePositiveProposal {
  const scrubOpts = redactPaths ? { redactPaths } : undefined;
  const sanitizedTarget =
    proposal.target !== undefined
      ? normalizeExchangeTarget(sanitizeTextForWeldShield(proposal.target, scrubOpts))
      : undefined;

  return {
    schemaVersion: proposal.schemaVersion,
    fpId: sanitizeTextForWeldShield(proposal.fpId, scrubOpts),
    sourceTool: sanitizeTextForWeldShield(proposal.sourceTool, scrubOpts),
    reportedAt: proposal.reportedAt,
    auditorId: sanitizeTextForWeldShield(proposal.auditorId, scrubOpts),
    ruleId: sanitizeTextForWeldShield(proposal.ruleId, scrubOpts),
    ruleFamily: sanitizeTextForWeldShield(proposal.ruleFamily, scrubOpts),
    severity: proposal.severity,
    reason: sanitizeTextForWeldShield(proposal.reason, scrubOpts),
    sanitizedSnippet: sanitizeTextForWeldShield(proposal.sanitizedSnippet, scrubOpts),
    ...(sanitizedTarget !== undefined ? { target: sanitizedTarget } : {}),
    status: proposal.status,
    seenCount: Math.max(1, proposal.seenCount)
  };
}

export function buildDeterministicFpId(parts: {
  auditorId: string;
  ruleId: string;
  reason: string;
  sanitizedSnippet: string;
}): string {
  const norm = (v: string): string => v.trim().toLowerCase().replace(/\s+/g, ' ');
  const digest = crypto
    .createHash('sha256')
    .update([norm(parts.auditorId), norm(parts.ruleId), norm(parts.reason), norm(parts.sanitizedSnippet)].join('::'))
    .digest('hex')
    .slice(0, 12);
  return `fp-${digest}`;
}

function normalizeDedupKey(fp: Pick<FalsePositiveProposal, 'auditorId' | 'ruleId' | 'reason' | 'sanitizedSnippet'>): string {
  const norm = (v: string): string => v.trim().toLowerCase().replace(/\s+/g, ' ');
  return [
    norm(fp.auditorId),
    norm(fp.ruleId),
    norm(fp.reason),
    norm(fp.sanitizedSnippet)
  ].join('::');
}

export function sortFpsForQueue(fps: readonly FalsePositiveProposal[]): FalsePositiveProposal[] {
  return [...fps].sort((a, b) => {
    const aClosed = CLOSED_FP_STATUSES.has(a.status) ? 1 : 0;
    const bClosed = CLOSED_FP_STATUSES.has(b.status) ? 1 : 0;
    if (aClosed !== bClosed) {
      return aClosed - bClosed;
    }

    const sevDiff = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    if (sevDiff !== 0) {
      return sevDiff;
    }

    const seenDiff = b.seenCount - a.seenCount;
    if (seenDiff !== 0) {
      return seenDiff;
    }

    return a.fpId.localeCompare(b.fpId);
  });
}

function readFpInboxOrNull(inboxPath: string): FalsePositiveInboxLedger | undefined {
  if (!fs.existsSync(inboxPath)) {
    return undefined;
  }

  let parsed: unknown;
  try {
    const raw = fs.readFileSync(inboxPath, 'utf8');
    parsed = JSON.parse(raw);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(`Corrupted fp-inbox ledger at "${inboxPath}": ${detail}`);
  }

  if (!isPlainObject(parsed)) {
    throw new Error(`Corrupted fp-inbox ledger at "${inboxPath}": expected a JSON object.`);
  }
  if (parsed.schemaVersion !== AUDIT_EXCHANGE_SCHEMA_VERSION) {
    throw new Error(
      `Corrupted fp-inbox ledger at "${inboxPath}": schemaVersion must equal "${AUDIT_EXCHANGE_SCHEMA_VERSION}".`
    );
  }
  if (typeof parsed.updatedAt !== 'string' || Number.isNaN(Date.parse(parsed.updatedAt))) {
    throw new Error(
      `Corrupted fp-inbox ledger at "${inboxPath}": updatedAt must be a valid ISO timestamp.`
    );
  }
  if (!Array.isArray(parsed.fps)) {
    throw new Error(`Corrupted fp-inbox ledger at "${inboxPath}": "fps" must be an array.`);
  }

  const validated: FalsePositiveProposal[] = [];
  for (let i = 0; i < parsed.fps.length; i += 1) {
    const res = validateFalsePositiveProposal(parsed.fps[i]);
    if (!res.ok || !res.value) {
      throw new Error(
        `Corrupted fp-inbox ledger at "${inboxPath}": fps[${i}] is invalid (${res.errors.join('; ')}).`
      );
    }
    validated.push({ ...res.value });
  }

  return {
    schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
    updatedAt: parsed.updatedAt,
    fps: validated
  };
}

function escapeMdCell(value: string): string {
  return value.replaceAll('\\', '\\\\').replaceAll('|', '\\|').replaceAll('`', '\\`').replace(/\r?\n+/g, ' ').trim();
}

function renderFpTable(fps: readonly FalsePositiveProposal[]): string[] {
  const lines = [
    '| Priority | Seen | FP ID | Auditor | Rule ID | Status | Source | Reason |',
    '| :--- | ---: | :--- | :--- | :--- | :--- | :--- | :--- |'
  ];
  for (const fp of fps) {
    lines.push(
      `| ${fp.severity} | ${fp.seenCount} | \`${escapeMdCell(fp.fpId)}\` | \`${escapeMdCell(fp.auditorId)}\` | \`${escapeMdCell(fp.ruleId)}\` | ${fp.status} | ${escapeMdCell(fp.sourceTool)} | ${escapeMdCell(fp.reason)} |`
    );
  }
  return lines;
}

export function renderFpBacklogMarkdown(ledger: FalsePositiveInboxLedger): string {
  const sorted = sortFpsForQueue(ledger.fps);
  const open = sorted.filter((fp) => !CLOSED_FP_STATUSES.has(fp.status));
  const closed = sorted.filter((fp) => CLOSED_FP_STATUSES.has(fp.status));

  const lines: string[] = [
    '# WeldRelay False-Positive Backlog',
    '',
    `Schema: \`${ledger.schemaVersion}\` | Updated: ${ledger.updatedAt} | Open: ${open.length} | Closed: ${closed.length}`,
    '',
    '## Open False-Positive Reports',
    ''
  ];

  if (open.length === 0) {
    lines.push('_No open false-positive reports queued._');
  } else {
    lines.push(...renderFpTable(open));
  }

  lines.push('', '## Closed / Resolved False Positives', '');

  if (closed.length === 0) {
    lines.push('_No closed false-positive reports._');
  } else {
    lines.push(...renderFpTable(closed));
  }

  lines.push('');
  return lines.join('\n');
}

export function loadFalsePositiveInbox(exchangeDir?: string): FalsePositiveInboxLedger | undefined {
  const resolvedDir = resolveExchangeDir(exchangeDir);
  const { inboxPath } = getFpLedgerPaths(resolvedDir);
  return readFpInboxOrNull(inboxPath);
}

export function ingestFalsePositives(options: IngestFpOptions): IngestFpResult {
  if (!Array.isArray(options.proposals)) {
    throw new Error('ingestFalsePositives requires "proposals" to be an array.');
  }

  const now = options.now ?? (() => new Date().toISOString());
  const nowIso = now();
  const exchangeDir = resolveExchangeDir(options.exchangeDir);
  const { inboxPath, backlogPath } = getFpLedgerPaths(exchangeDir);

  const existingInbox = readFpInboxOrNull(inboxPath);
  const fps: FalsePositiveProposal[] = existingInbox
    ? existingInbox.fps.map((fp) => ({ ...fp }))
    : [];

  const warnings: string[] = [];
  const skipped: SkippedFpEntry[] = [];
  let ingestedNew = 0;
  let mergedExisting = 0;
  let ignoredAlreadyClosed = 0;

  for (let index = 0; index < options.proposals.length; index += 1) {
    const raw = options.proposals[index];
    const validation = validateFalsePositiveProposal(raw);
    if (!validation.ok || !validation.value) {
      const maybeFpId =
        isPlainObject(raw) && typeof raw.fpId === 'string' ? raw.fpId.trim() : undefined;
      const warning = scrubOpSecAndPrivacyText(
        `[WeldRelay FP WARN] Skipped malformed false-positive entry at index ${index}: ${validation.errors.join('; ')}`
      );
      warnings.push(warning);
      skipped.push({
        index,
        ...(maybeFpId ? { fpId: maybeFpId } : {}),
        reason: 'malformed',
        warning
      });
      continue;
    }

    const rawProposal = validation.value;
    const rawOpSecLeak = detectDeepOpSecOrPrivacyLeak(raw, { onlyCategories: ['opsec'] });
    if (rawOpSecLeak) {
      const warning = scrubOpSecAndPrivacyText(
        `[WeldRelay FP WARN] Skipped false-positive "${rawProposal.fpId}" due to opsec-leak (${rawOpSecLeak.label} in "${rawOpSecLeak.field}").`
      );
      warnings.push(warning);
      skipped.push({
        index,
        fpId: rawProposal.fpId,
        reason: 'opsec-leak',
        warning
      });
      continue;
    }

    const extraFieldLeak = detectDeepOpSecOrPrivacyLeak(raw, {
      ignoreTopLevelKeys: FP_KNOWN_SCHEMA_KEYS
    });
    if (extraFieldLeak) {
      const skipReason: FpSkipReason =
        extraFieldLeak.category === 'opsec' ? 'opsec-leak' : 'privacy-leak';
      const warning = scrubOpSecAndPrivacyText(
        `[WeldRelay FP WARN] Skipped false-positive "${rawProposal.fpId}" due to ${skipReason} (${extraFieldLeak.label} in "${extraFieldLeak.field}").`
      );
      warnings.push(warning);
      skipped.push({
        index,
        fpId: rawProposal.fpId,
        reason: skipReason,
        warning
      });
      continue;
    }

    const sanitized = sanitizeFpProposal(rawProposal, options.redactPaths);
    const residualLeak = detectOpSecOrPrivacyLeak({
      fpId: sanitized.fpId,
      sourceTool: sanitized.sourceTool,
      auditorId: sanitized.auditorId,
      ruleId: sanitized.ruleId,
      ruleFamily: sanitized.ruleFamily,
      reason: sanitized.reason,
      sanitizedSnippet: sanitized.sanitizedSnippet,
      target: sanitized.target
    });
    if (residualLeak) {
      const skipReason: FpSkipReason =
        residualLeak.category === 'opsec' ? 'opsec-leak' : 'privacy-leak';
      const warning = scrubOpSecAndPrivacyText(
        `[WeldRelay FP WARN] Skipped false-positive "${sanitized.fpId}" due to ${skipReason} (${residualLeak.label} in "${residualLeak.field}").`
      );
      warnings.push(warning);
      skipped.push({
        index,
        fpId: sanitized.fpId,
        reason: skipReason,
        warning
      });
      continue;
    }

    const evidenceCheck = validateIncomingFpEvidence(sanitized);
    if (!evidenceCheck.ok) {
      const skipReason: FpSkipReason =
        evidenceCheck.reason === 'unverified-claim' ? 'unverified-claim' : 'low-signal-stub';
      const warning = scrubOpSecAndPrivacyText(
        `[WeldRelay FP WARN] Skipped false-positive "${sanitized.fpId}" due to ${skipReason}: ${evidenceCheck.detail}`
      );
      warnings.push(warning);
      skipped.push({
        index,
        fpId: sanitized.fpId,
        reason: skipReason,
        warning
      });
      continue;
    }
    const dedupKey = normalizeDedupKey(sanitized);
    const existingIdx = fps.findIndex(
      (item) => item.fpId === sanitized.fpId || normalizeDedupKey(item) === dedupKey
    );

    if (existingIdx !== -1) {
      const existing = fps[existingIdx]!;
      if (CLOSED_FP_STATUSES.has(existing.status)) {
        ignoredAlreadyClosed += 1;
        continue;
      }

      existing.seenCount += sanitized.seenCount;
      if (SEVERITY_RANK[sanitized.severity] < SEVERITY_RANK[existing.severity]) {
        existing.severity = sanitized.severity;
      }
      if (Date.parse(sanitized.reportedAt) > Date.parse(existing.reportedAt)) {
        existing.reportedAt = sanitized.reportedAt;
      }
      mergedExisting += 1;
      continue;
    }

    fps.push(sanitized);
    ingestedNew += 1;
  }

  const nextInbox: FalsePositiveInboxLedger = {
    schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
    updatedAt: nowIso,
    fps: sortFpsForQueue(fps)
  };

  assertAdditiveQueueIntegrity({
    ledgerName: 'fp-inbox.json',
    previousItems: existingInbox?.fps ?? [],
    nextItems: nextInbox.fps,
    getId: (fp) => fp.fpId,
    isClosedStatus: (fp) => CLOSED_FP_STATUSES.has(fp.status),
    getStatus: (fp) => fp.status
  });

  fs.mkdirSync(exchangeDir, { recursive: true });
  writeUtf8NoBomAtomic(inboxPath, `${JSON.stringify(nextInbox, null, 2)}\n`);
  writeUtf8NoBomAtomic(backlogPath, renderFpBacklogMarkdown(nextInbox));

  return {
    exchangeDir,
    inboxPath,
    backlogPath,
    totalReceived: options.proposals.length,
    ingestedNew,
    mergedExisting,
    ignoredAlreadyClosed,
    skippedCount: skipped.length,
    warnings,
    skipped,
    inbox: nextInbox
  };
}

export function updateFalsePositiveStatus(options: UpdateFpStatusOptions): UpdateFpStatusResult {
  const fpId = options.fpId.trim();
  if (!fpId) {
    throw new Error('updateFalsePositiveStatus requires a non-empty fpId.');
  }
  if (!VALID_FP_STATUSES.has(options.status)) {
    throw new Error(
      `Invalid false-positive status "${options.status}". Expected open, confirmed-fix, wont-fix, or resolved.`
    );
  }

  const now = options.now ?? (() => new Date().toISOString());
  const nowIso = now();
  const exchangeDir = resolveExchangeDir(options.exchangeDir);
  const { inboxPath, backlogPath } = getFpLedgerPaths(exchangeDir);

  const inbox = readFpInboxOrNull(inboxPath);
  if (!inbox) {
    throw new Error(`False-positive inbox ledger not found at "${inboxPath}". Run report-fp first.`);
  }

  const target = inbox.fps.find((fp) => fp.fpId === fpId);
  if (!target) {
    throw new Error(`False-positive "${fpId}" was not found in "${inboxPath}".`);
  }

  target.status = options.status;
  const nextInbox: FalsePositiveInboxLedger = {
    schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
    updatedAt: nowIso,
    fps: sortFpsForQueue(inbox.fps)
  };

  writeUtf8NoBomAtomic(inboxPath, `${JSON.stringify(nextInbox, null, 2)}\n`);
  writeUtf8NoBomAtomic(backlogPath, renderFpBacklogMarkdown(nextInbox));

  const updatedTarget = nextInbox.fps.find((fp) => fp.fpId === fpId) ?? target;
  return {
    exchangeDir,
    inboxPath,
    backlogPath,
    fp: { ...updatedTarget }
  };
}

export function syncFpBacklog(exchangeDir?: string): {
  exchangeDir: string;
  inboxPath: string;
  backlogPath: string;
  total: number;
  openCount: number;
  closedCount: number;
} {
  const resolvedDir = resolveExchangeDir(exchangeDir);
  const { inboxPath, backlogPath } = getFpLedgerPaths(resolvedDir);
  const existing = readFpInboxOrNull(inboxPath);
  const ledger: FalsePositiveInboxLedger = existing ?? {
    schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
    updatedAt: new Date().toISOString(),
    fps: []
  };
  const sorted = sortFpsForQueue(ledger.fps);
  const nextLedger: FalsePositiveInboxLedger = {
    schemaVersion: ledger.schemaVersion,
    updatedAt: ledger.updatedAt,
    fps: sorted
  };
  fs.mkdirSync(resolvedDir, { recursive: true });
  writeUtf8NoBomAtomic(backlogPath, renderFpBacklogMarkdown(nextLedger));
  const openCount = sorted.filter((fp) => !CLOSED_FP_STATUSES.has(fp.status)).length;
  return {
    exchangeDir: resolvedDir,
    inboxPath,
    backlogPath,
    total: sorted.length,
    openCount,
    closedCount: sorted.length - openCount
  };
}

export function resolveFalsePositive(options: ResolveFpOptions): UpdateFpStatusResult {
  return updateFalsePositiveStatus({
    fpId: options.fpId,
    status: options.status ?? 'resolved',
    ...(options.exchangeDir ? { exchangeDir: options.exchangeDir } : {}),
    ...(options.now ? { now: options.now } : {})
  });
}
