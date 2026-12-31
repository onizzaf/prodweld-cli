import fs from 'node:fs';
import path from 'node:path';
import { discoverAuditors } from '../registry/auditorLoader.js';
import type { ProdWeldAuditor } from '../types.js';
import { buildRuleCatalog, findCatalogMatch, normalizeRuleToken } from './catalog.js';
import {
  buildStackGapProposals,
  type StackRadarReport
} from './stackRadar.js';
import {
  AUDIT_EXCHANGE_SCHEMA_VERSION,
  validateRuleGapProposal,
  type ExchangeGapStatus,
  type ExchangeRuleCatalogEntry,
  type ExchangeSchemaVersion,
  type ExchangeSeverity,
  type RuleGapProposal
} from './schema.js';

export interface GapInboxLedger {
  schemaVersion: ExchangeSchemaVersion;
  updatedAt: string;
  gaps: RuleGapProposal[];
}

export interface RuleAliasMapping {
  ruleId: string;
  ruleFamily: string;
  alias: string;
  sourceTool: string;
  recordedAt: string;
}

export interface RuleAliasesLedger {
  schemaVersion: ExchangeSchemaVersion;
  updatedAt: string;
  mappings: RuleAliasMapping[];
}

export type GapSkipReason = 'malformed' | 'non-generalizable' | 'privacy-leak';

export interface SkippedGapEntry {
  index: number;
  gapId?: string;
  reason: GapSkipReason;
  warning: string;
}

export interface AliasRecordedEntry {
  gapId: string;
  matchedRuleId: string;
  matchedRuleFamily: string;
  aliases: string[];
}

export interface IngestGapsOptions {
  proposals: readonly unknown[];
  exchangeDir?: string;
  now?: () => string;
}

export interface IngestGapsResult {
  exchangeDir: string;
  inboxPath: string;
  backlogPath: string;
  aliasesPath: string;
  totalReceived: number;
  ingestedNew: number;
  mergedExisting: number;
  ignoredAlreadyClosed: number;
  aliasedToCatalog: number;
  skippedCount: number;
  warnings: string[];
  skipped: SkippedGapEntry[];
  aliasesRecorded: AliasRecordedEntry[];
  inbox: GapInboxLedger;
}

export interface PromoteGapOptions {
  gapId: string;
  exchangeDir?: string;
  implementedByAuditorId?: string;
  implementedBugClass?: string;
  auditors?: readonly ProdWeldAuditor[];
  now?: () => string;
}

export interface PromoteGapResult {
  exchangeDir: string;
  inboxPath: string;
  backlogPath: string;
  gap: RuleGapProposal;
  alreadyImplemented: boolean;
}

export interface UpdateGapStatusOptions {
  gapId: string;
  status: ExchangeGapStatus;
  triageRationale?: string;
  implementedByAuditorId?: string;
  implementedBugClass?: string;
  auditors?: readonly ProdWeldAuditor[];
  exchangeDir?: string;
  now?: () => string;
}

export interface UpdateGapStatusResult {
  exchangeDir: string;
  inboxPath: string;
  backlogPath: string;
  gap: RuleGapProposal;
}

const VALID_GAP_STATUSES = new Set<ExchangeGapStatus>([
  'proposed',
  'accepted',
  'implemented',
  'wont-fix'
]);

const SEVERITY_RANK: Record<ExchangeSeverity, number> = {
  P0: 0,
  P1: 1,
  P2: 2
};

const CLOSED_STATUSES = new Set<ExchangeGapStatus>(['implemented', 'wont-fix']);

const PROPOSAL_STRING_FIELDS = [
  'gapId',
  'sourceTool',
  'ruleFamily',
  'title',
  'genericPattern',
  'whyMissed',
  'sanitizedExample',
  'suggestedRuleId',
  'triageRationale'
] as const;

interface PrivacyRule {
  label: string;
  regex: RegExp;
}

// Sensitive token prefixes and PEM markers are assembled dynamically so repository secret scans do not self-flag.
const PRIVACY_RULES: readonly PrivacyRule[] = [
  {
    label: 'absolute Windows drive path',
    regex: /[A-Za-z]:\\[^\s"'`]+/
  },
  {
    label: 'absolute Windows drive path',
    regex: /(?<![A-Za-z0-9_])[A-Za-z]:\/(?!\/)[^\s"'`]+/
  },
  {
    label: 'absolute POSIX user home path',
    regex: /(?<![A-Za-z0-9_])\/(?:Users|home)\/[^\s"'`]+/
  },
  {
    label: 'spaced user home path',
    regex:
      /[A-Za-z]:[\\/][Uu]sers[\\/][^\\/\s"'`]+[ \t]+[^\\/"'`]+[\\/][^\s"'`]+|(?<![A-Za-z0-9_])\/(?:Users|home)\/[^/\s"'`]+[ \t]+[^/"'`]+\/[^\s"'`]+/i
  },
  {
    label: 'absolute POSIX system path',
    regex: /(?<![A-Za-z0-9_])\/(?:etc|var|opt|root|srv|proc|mnt)\/[^\s"'`]+/
  },
  {
    label: 'residual backslash path segment',
    regex: /repo:\/\/[^\s"'`]*\\[^\s"'`]+/i
  },
  {
    label: 'UNC network path',
    regex: /\\\\[A-Za-z0-9._-]+\\[^\s"'`]+/
  },
  {
    label: 'UNC network path',
    regex: /(?<![A-Za-z0-9_:/])\/\/[A-Za-z0-9._-]+\/[^\s"'`]+/
  },
  {
    label: 'provider secret token',
    regex: new RegExp(
      '\\b(?:' +
        'sk' +
        '_live_|' +
        'rk' +
        '_live_|' +
        'whsec' +
        '_|' +
        'sk' +
        '-ant-|' +
        'sk' +
        '-proj-|' +
        'ghp' +
        '_|' +
        'github' +
        '_pat_|' +
        'xox' +
        '[baprs]-)[A-Za-z0-9._-]{8,}'
    )
  },
  {
    label: 'Google/cloud API key',
    regex: new RegExp('\\b' + 'AI' + 'za[0-9A-Za-z_-]{35}\\b')
  },
  {
    label: 'AWS access key ID',
    regex: new RegExp('\\b' + 'AK' + 'IA[0-9A-Z]{16}\\b')
  },
  {
    label: 'JWT token',
    regex: new RegExp(
      '\\b' + 'ey' + 'J[0-9A-Za-z_-]{10,}\\.' + 'ey' + 'J[0-9A-Za-z_-]{10,}\\.[0-9A-Za-z_-]{10,}\\b'
    )
  },
  {
    label: 'PEM private key header',
    regex: new RegExp('-----BEGIN\\s+(?:[A-Z0-9 ]+\\s+)?' + 'PRIVATE' + '\\s+' + 'KEY-----')
  },
  {
    label: 'embedded URL credentials',
    regex: /[a-z][a-z0-9+.-]*:\/\/[^:\s"'`/@]+:[^@\s"'`]+@[^\s"'`]+/i
  },
  {
    label: 'partially redacted URL credentials',
    regex: /:\/\/[^/\s"'`]+:\[REDACTED_EMAIL\]/i
  },
  {
    label: 'Bearer authorization token',
    regex: /\bBearer\s+[A-Za-z0-9._\-/+=]{16,}/i
  },
  {
    label: 'hardcoded secret assignment',
    regex: new RegExp(
      '\\b(?:api[_-]?key|secret|password|auth[_-]?token|access[_-]?token|private[_-]?key)\\s*[:=]\\s*["\'][A-Za-z0-9._\\-/+=]{12,}["\']',
      'i'
    )
  }
];

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export function resolveExchangeDir(exchangeDir?: string): string {
  return exchangeDir
    ? path.resolve(exchangeDir)
    : path.resolve(process.cwd(), 'audit-exchange');
}

function getLedgerPaths(exchangeDir: string): {
  inboxPath: string;
  backlogPath: string;
  aliasesPath: string;
} {
  return {
    inboxPath: path.join(exchangeDir, 'gap-inbox.json'),
    backlogPath: path.join(exchangeDir, 'GAP_BACKLOG.md'),
    aliasesPath: path.join(exchangeDir, 'rule-aliases.json')
  };
}

function detectPrivacyLeak(proposal: RuleGapProposal): string | undefined {
  for (const field of PROPOSAL_STRING_FIELDS) {
    const value = proposal[field];
    if (typeof value !== 'string' || value.length === 0) continue;
    for (const rule of PRIVACY_RULES) {
      if (rule.regex.test(value)) {
        return `${rule.label} in "${field}"`;
      }
    }
  }
  return undefined;
}

export function sortGapsForQueue(gaps: readonly RuleGapProposal[]): RuleGapProposal[] {
  return [...gaps].sort((a, b) => {
    const aClosed = CLOSED_STATUSES.has(a.status) ? 1 : 0;
    const bClosed = CLOSED_STATUSES.has(b.status) ? 1 : 0;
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

    return a.gapId.localeCompare(b.gapId);
  });
}

function readGapInboxOrNull(inboxPath: string): GapInboxLedger | undefined {
  if (!fs.existsSync(inboxPath)) {
    return undefined;
  }

  let parsed: unknown;
  try {
    const raw = fs.readFileSync(inboxPath, 'utf8');
    parsed = JSON.parse(raw);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(`Corrupted gap-inbox ledger at "${inboxPath}": ${detail}`);
  }

  if (!isPlainObject(parsed)) {
    throw new Error(`Corrupted gap-inbox ledger at "${inboxPath}": expected a JSON object.`);
  }
  if (parsed.schemaVersion !== AUDIT_EXCHANGE_SCHEMA_VERSION) {
    throw new Error(
      `Corrupted gap-inbox ledger at "${inboxPath}": schemaVersion must equal "${AUDIT_EXCHANGE_SCHEMA_VERSION}".`
    );
  }
  if (typeof parsed.updatedAt !== 'string' || Number.isNaN(Date.parse(parsed.updatedAt))) {
    throw new Error(
      `Corrupted gap-inbox ledger at "${inboxPath}": updatedAt must be a valid ISO timestamp.`
    );
  }
  if (!Array.isArray(parsed.gaps)) {
    throw new Error(`Corrupted gap-inbox ledger at "${inboxPath}": "gaps" must be an array.`);
  }

  const validatedGaps: RuleGapProposal[] = [];
  for (let i = 0; i < parsed.gaps.length; i += 1) {
    const res = validateRuleGapProposal(parsed.gaps[i]);
    if (!res.ok || !res.value) {
      throw new Error(
        `Corrupted gap-inbox ledger at "${inboxPath}": gaps[${i}] is invalid (${res.errors.join('; ')}).`
      );
    }
    validatedGaps.push({ ...res.value });
  }

  return {
    schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
    updatedAt: parsed.updatedAt,
    gaps: validatedGaps
  };
}

function readRuleAliasesOrEmpty(aliasesPath: string, nowIso: string): RuleAliasesLedger {
  if (!fs.existsSync(aliasesPath)) {
    return {
      schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
      updatedAt: nowIso,
      mappings: []
    };
  }

  let parsed: unknown;
  try {
    const raw = fs.readFileSync(aliasesPath, 'utf8');
    parsed = JSON.parse(raw);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(`Corrupted rule-aliases ledger at "${aliasesPath}": ${detail}`);
  }

  if (!isPlainObject(parsed)) {
    throw new Error(`Corrupted rule-aliases ledger at "${aliasesPath}": expected a JSON object.`);
  }
  if (
    parsed.schemaVersion !== undefined &&
    parsed.schemaVersion !== AUDIT_EXCHANGE_SCHEMA_VERSION
  ) {
    throw new Error(
      `Corrupted rule-aliases ledger at "${aliasesPath}": schemaVersion must equal "${AUDIT_EXCHANGE_SCHEMA_VERSION}".`
    );
  }
  if (!Array.isArray(parsed.mappings)) {
    throw new Error(
      `Corrupted rule-aliases ledger at "${aliasesPath}": "mappings" must be an array.`
    );
  }

  const mappings: RuleAliasMapping[] = [];
  for (let i = 0; i < parsed.mappings.length; i += 1) {
    const item = parsed.mappings[i];
    if (!isPlainObject(item)) {
      throw new Error(
        `Corrupted rule-aliases ledger at "${aliasesPath}": mappings[${i}] must be an object.`
      );
    }
    const alias = typeof item.alias === 'string' ? item.alias.trim() : '';
    const ruleId = typeof item.ruleId === 'string' ? item.ruleId.trim() : '';
    const ruleFamily = typeof item.ruleFamily === 'string' ? item.ruleFamily.trim() : '';
    if (!alias || (!ruleId && !ruleFamily)) {
      throw new Error(
        `Corrupted rule-aliases ledger at "${aliasesPath}": mappings[${i}] requires non-empty "alias" and "ruleId" or "ruleFamily".`
      );
    }
    mappings.push({
      ruleId,
      ruleFamily,
      alias,
      sourceTool:
        typeof item.sourceTool === 'string' && item.sourceTool.trim().length > 0
          ? item.sourceTool.trim()
          : 'external',
      recordedAt:
        typeof item.recordedAt === 'string' && !Number.isNaN(Date.parse(item.recordedAt))
          ? item.recordedAt
          : nowIso
    });
  }

  return {
    schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
    updatedAt: typeof parsed.updatedAt === 'string' ? parsed.updatedAt : nowIso,
    mappings
  };
}

function escapeMdCell(value: string): string {
  return value.replaceAll('|', '\\|').replace(/\r?\n+/g, ' ').trim();
}

function formatGapResolutionNote(gap: RuleGapProposal): string {
  const parts: string[] = [];
  if (gap.implementedByAuditorId || gap.implementedBugClass) {
    const auditorPart = gap.implementedByAuditorId ? `\`${escapeMdCell(gap.implementedByAuditorId)}\`` : '';
    const bugPart = gap.implementedBugClass ? `\`${escapeMdCell(gap.implementedBugClass)}\`` : '';
    const joined = [auditorPart, bugPart].filter(Boolean).join(' / ');
    if (joined) parts.push(`Implemented: ${joined}`);
  }
  if (gap.triageRationale && gap.triageRationale.trim().length > 0) {
    parts.push(escapeMdCell(gap.triageRationale));
  }
  return parts.length > 0 ? parts.join(' — ') : '—';
}

function renderGapTable(gaps: readonly RuleGapProposal[], includeResolution = false): string[] {
  if (!includeResolution) {
    const lines = [
      '| Priority | Seen | Gap ID | Rule Family | Suggested Rule | Status | Source | Title |',
      '| :--- | ---: | :--- | :--- | :--- | :--- | :--- | :--- |'
    ];
    for (const gap of gaps) {
      lines.push(
        `| ${gap.severity} | ${gap.seenCount} | \`${escapeMdCell(gap.gapId)}\` | \`${escapeMdCell(gap.ruleFamily)}\` | \`${escapeMdCell(gap.suggestedRuleId)}\` | ${gap.status} | ${escapeMdCell(gap.sourceTool)} | ${escapeMdCell(gap.title)} |`
      );
    }
    return lines;
  }

  const lines = [
    '| Priority | Seen | Gap ID | Rule Family | Suggested Rule | Status | Source | Title | Resolution / Rationale |',
    '| :--- | ---: | :--- | :--- | :--- | :--- | :--- | :--- | :--- |'
  ];
  for (const gap of gaps) {
    lines.push(
      `| ${gap.severity} | ${gap.seenCount} | \`${escapeMdCell(gap.gapId)}\` | \`${escapeMdCell(gap.ruleFamily)}\` | \`${escapeMdCell(gap.suggestedRuleId)}\` | ${gap.status} | ${escapeMdCell(gap.sourceTool)} | ${escapeMdCell(gap.title)} | ${formatGapResolutionNote(gap)} |`
    );
  }
  return lines;
}

export function renderGapBacklogMarkdown(inbox: GapInboxLedger): string {
  const sorted = sortGapsForQueue(inbox.gaps);
  const unimplemented = sorted.filter((g) => !CLOSED_STATUSES.has(g.status));
  const closed = sorted.filter((g) => CLOSED_STATUSES.has(g.status));

  const lines: string[] = [
    '# ProdWeld Rule Gap Backlog',
    '',
    `Schema: \`${inbox.schemaVersion}\` | Updated: ${inbox.updatedAt} | Unimplemented: ${unimplemented.length} | Closed: ${closed.length}`,
    '',
    '## Unimplemented Gaps',
    ''
  ];

  if (unimplemented.length === 0) {
    lines.push('_No unimplemented gaps queued._');
  } else {
    lines.push(...renderGapTable(unimplemented, false));
  }

  lines.push('', '## Closed / Implemented Gaps', '');

  if (closed.length === 0) {
    lines.push('_No closed gaps._');
  } else {
    lines.push(...renderGapTable(closed, true));
  }

  lines.push('');
  return lines.join('\n');
}

function writeUtf8NoBom(filePath: string, content: string): void {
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

function collectNonSelfAliases(
  proposal: RuleGapProposal,
  matchedRule: ExchangeRuleCatalogEntry
): string[] {
  const candidates = [proposal.suggestedRuleId.trim(), proposal.ruleFamily.trim()];
  const out: string[] = [];
  const seenNorm = new Set<string>();
  const selfRuleIdNorm = normalizeRuleToken(matchedRule.ruleId);
  const selfRuleFamilyNorm = normalizeRuleToken(matchedRule.ruleFamily);

  for (const rawCandidate of candidates) {
    if (!rawCandidate) continue;
    if (rawCandidate === matchedRule.ruleId || rawCandidate === matchedRule.ruleFamily) {
      continue;
    }
    const candNorm = normalizeRuleToken(rawCandidate);
    if (!candNorm || candNorm === selfRuleIdNorm || candNorm === selfRuleFamilyNorm) {
      continue;
    }
    if (seenNorm.has(candNorm)) {
      continue;
    }
    seenNorm.add(candNorm);
    out.push(rawCandidate);
  }

  return out;
}

export function loadGapInbox(exchangeDir?: string): GapInboxLedger | undefined {
  const resolvedDir = resolveExchangeDir(exchangeDir);
  const { inboxPath } = getLedgerPaths(resolvedDir);
  return readGapInboxOrNull(inboxPath);
}

export function loadRuleAliases(exchangeDir?: string): RuleAliasesLedger {
  const resolvedDir = resolveExchangeDir(exchangeDir);
  const { aliasesPath } = getLedgerPaths(resolvedDir);
  return readRuleAliasesOrEmpty(aliasesPath, new Date().toISOString());
}

export async function ingestGapProposals(
  options: IngestGapsOptions
): Promise<IngestGapsResult> {
  if (!Array.isArray(options.proposals)) {
    throw new Error('ingestGapProposals requires "proposals" to be an array.');
  }

  const now = options.now ?? (() => new Date().toISOString());
  const nowIso = now();
  const exchangeDir = resolveExchangeDir(options.exchangeDir);
  const { inboxPath, backlogPath, aliasesPath } = getLedgerPaths(exchangeDir);

  // Validate existing ledgers before modifying anything so corrupted files fail loudly.
  const existingInbox = readGapInboxOrNull(inboxPath);
  const aliasesLedger = readRuleAliasesOrEmpty(aliasesPath, nowIso);
  const catalog = await buildRuleCatalog({ exchangeDir });

  const gaps: RuleGapProposal[] = existingInbox
    ? existingInbox.gaps.map((g) => ({ ...g }))
    : [];

  const warnings: string[] = [];
  const skipped: SkippedGapEntry[] = [];
  const aliasesRecorded: AliasRecordedEntry[] = [];

  let ingestedNew = 0;
  let mergedExisting = 0;
  let ignoredAlreadyClosed = 0;
  let aliasedToCatalog = 0;
  let aliasesDirty = false;

  for (let index = 0; index < options.proposals.length; index += 1) {
    const raw = options.proposals[index];
    const validation = validateRuleGapProposal(raw);
    if (!validation.ok || !validation.value) {
      const maybeGapId =
        isPlainObject(raw) && typeof raw.gapId === 'string' ? raw.gapId.trim() : undefined;
      const warning = `[ProdWeld GapFilter WARN] Skipped malformed gap entry at index ${index}: ${validation.errors.join('; ')}`;
      warnings.push(warning);
      skipped.push({
        index,
        ...(maybeGapId ? { gapId: maybeGapId } : {}),
        reason: 'malformed',
        warning
      });
      continue;
    }

    const proposal = validation.value;

    if (proposal.generalizable === false) {
      const warning = `[ProdWeld GapFilter WARN] Skipped non-generalizable gap "${proposal.gapId}" (generalizable=false).`;
      warnings.push(warning);
      skipped.push({
        index,
        gapId: proposal.gapId,
        reason: 'non-generalizable',
        warning
      });
      continue;
    }

    const leakReason = detectPrivacyLeak(proposal);
    if (leakReason) {
      const warning = `[ProdWeld GapFilter WARN] Skipped gap "${proposal.gapId}" due to privacy leak (${leakReason}).`;
      warnings.push(warning);
      skipped.push({
        index,
        gapId: proposal.gapId,
        reason: 'privacy-leak',
        warning
      });
      continue;
    }

    const matchedRule = findCatalogMatch(
      { ruleFamily: proposal.ruleFamily, suggestedRuleId: proposal.suggestedRuleId },
      catalog
    );
    if (matchedRule) {
      aliasedToCatalog += 1;
      const newAliases = collectNonSelfAliases(proposal, matchedRule);
      const addedForEntry: string[] = [];

      for (const alias of newAliases) {
        const aliasNorm = normalizeRuleToken(alias);
        const alreadyPresent = aliasesLedger.mappings.some(
          (m) =>
            m.ruleId === matchedRule.ruleId &&
            normalizeRuleToken(m.alias) === aliasNorm
        );
        if (!alreadyPresent) {
          aliasesLedger.mappings.push({
            ruleId: matchedRule.ruleId,
            ruleFamily: matchedRule.ruleFamily,
            alias,
            sourceTool: proposal.sourceTool,
            recordedAt: nowIso
          });
          aliasesDirty = true;
          addedForEntry.push(alias);
        }

        if (!matchedRule.aliases.some((a) => normalizeRuleToken(a) === aliasNorm)) {
          matchedRule.aliases = [...matchedRule.aliases, alias].sort((a, b) =>
            a.localeCompare(b)
          );
        }
      }

      aliasesRecorded.push({
        gapId: proposal.gapId,
        matchedRuleId: matchedRule.ruleId,
        matchedRuleFamily: matchedRule.ruleFamily,
        aliases: addedForEntry
      });
      continue;
    }

    const proposalFamilyLower = proposal.ruleFamily.trim().toLowerCase();
    const proposalSuggestedNorm = normalizeRuleToken(proposal.suggestedRuleId);
    const isExternalFeedProposal = /^prodweld-rule-feed-/i.test(proposal.sourceTool.trim());
    const isGenericFeedFamily = proposalFamilyLower === 'web-api-security-pattern';
    const existingIdx = gaps.findIndex((g) => {
      if (g.gapId === proposal.gapId) return true;
      const existingIsExternalFeed = /^prodweld-rule-feed-/i.test(g.sourceTool.trim());
      if (isExternalFeedProposal || existingIsExternalFeed || isGenericFeedFamily) {
        return (
          proposalSuggestedNorm.length > 0 &&
          normalizeRuleToken(g.suggestedRuleId) === proposalSuggestedNorm
        );
      }
      return g.ruleFamily.trim().toLowerCase() === proposalFamilyLower;
    });

    if (existingIdx !== -1) {
      const existing = gaps[existingIdx]!;
      if (CLOSED_STATUSES.has(existing.status)) {
        ignoredAlreadyClosed += 1;
        continue;
      }

      existing.seenCount += Math.max(1, proposal.seenCount);
      if (SEVERITY_RANK[proposal.severity] < SEVERITY_RANK[existing.severity]) {
        existing.severity = proposal.severity;
      }
      if (Date.parse(proposal.discoveredAt) > Date.parse(existing.discoveredAt)) {
        existing.discoveredAt = proposal.discoveredAt;
      }
      mergedExisting += 1;
      continue;
    }

    gaps.push({
      ...proposal,
      seenCount: Math.max(1, proposal.seenCount)
    });
    ingestedNew += 1;
  }

  const nextInbox: GapInboxLedger = {
    schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
    updatedAt: nowIso,
    gaps: sortGapsForQueue(gaps)
  };

  fs.mkdirSync(exchangeDir, { recursive: true });
  writeUtf8NoBom(inboxPath, `${JSON.stringify(nextInbox, null, 2)}\n`);
  writeUtf8NoBom(backlogPath, renderGapBacklogMarkdown(nextInbox));

  if (aliasesDirty) {
    aliasesLedger.updatedAt = nowIso;
    aliasesLedger.mappings.sort((a, b) => {
      const ruleDiff = a.ruleId.localeCompare(b.ruleId);
      if (ruleDiff !== 0) return ruleDiff;
      return a.alias.localeCompare(b.alias);
    });
    writeUtf8NoBom(aliasesPath, `${JSON.stringify(aliasesLedger, null, 2)}\n`);
  }

  return {
    exchangeDir,
    inboxPath,
    backlogPath,
    aliasesPath,
    totalReceived: options.proposals.length,
    ingestedNew,
    mergedExisting,
    ignoredAlreadyClosed,
    aliasedToCatalog,
    skippedCount: skipped.length,
    warnings,
    skipped,
    aliasesRecorded,
    inbox: nextInbox
  };
}

export interface CatalogVerificationMatch {
  matchedRuleId: string;
  matchedRuleFamily: string;
  auditorId?: string;
}

export async function verifyGapAgainstLiveCatalog(
  target: Pick<RuleGapProposal, 'gapId' | 'ruleFamily' | 'suggestedRuleId'>,
  options: {
    exchangeDir?: string;
    implementedBugClass?: string;
    implementedByAuditorId?: string;
    auditors?: readonly ProdWeldAuditor[];
  } = {}
): Promise<CatalogVerificationMatch | undefined> {
  const exchangeDir = resolveExchangeDir(options.exchangeDir);
  const auditors = options.auditors ?? (await discoverAuditors());
  const catalog = await buildRuleCatalog({ exchangeDir, auditors });

  let matchedEntry: ExchangeRuleCatalogEntry | undefined;
  const requestedBugClass = options.implementedBugClass?.trim();
  if (requestedBugClass) {
    const normRequested = normalizeRuleToken(requestedBugClass);
    matchedEntry = catalog.find(
      (entry) =>
        normalizeRuleToken(entry.ruleId) === normRequested ||
        entry.aliases.some((alias) => normalizeRuleToken(alias) === normRequested)
    );
    if (!matchedEntry) {
      return undefined;
    }
  } else {
    matchedEntry = findCatalogMatch(
      { ruleFamily: target.ruleFamily, suggestedRuleId: target.suggestedRuleId },
      catalog
    );
  }

  if (!matchedEntry) {
    return undefined;
  }

  const resolvedAuditorId =
    options.implementedByAuditorId?.trim() ||
    auditors.find((a) => a.bugClasses.includes(matchedEntry!.ruleId))?.id;

  return {
    matchedRuleId: matchedEntry.ruleId,
    matchedRuleFamily: matchedEntry.ruleFamily,
    ...(resolvedAuditorId ? { auditorId: resolvedAuditorId } : {})
  };
}

export async function refreshDiscoveryDigest(
  exchangeDir: string,
  nowIso: string
): Promise<{ jsonPath: string; digestPath: string }> {
  const { buildAndWriteDiscoveryFeed } = await import('./discoveryFeed.js');
  return buildAndWriteDiscoveryFeed({ exchangeDir, nowIso });
}

export async function promoteGap(options: PromoteGapOptions): Promise<PromoteGapResult> {
  const gapId = options.gapId.trim();
  if (!gapId) {
    throw new Error('promoteGap requires a non-empty gapId.');
  }

  const now = options.now ?? (() => new Date().toISOString());
  const nowIso = now();
  const exchangeDir = resolveExchangeDir(options.exchangeDir);
  const { inboxPath, backlogPath } = getLedgerPaths(exchangeDir);

  const inbox = readGapInboxOrNull(inboxPath);
  if (!inbox) {
    throw new Error(`Gap inbox ledger not found at "${inboxPath}". Run ingest-gaps first.`);
  }

  const target = inbox.gaps.find((g) => g.gapId === gapId);
  if (!target) {
    throw new Error(`Gap "${gapId}" was not found in "${inboxPath}".`);
  }

  if (target.status === 'implemented') {
    writeUtf8NoBom(backlogPath, renderGapBacklogMarkdown(inbox));
    await refreshDiscoveryDigest(exchangeDir, nowIso);
    return {
      exchangeDir,
      inboxPath,
      backlogPath,
      gap: { ...target },
      alreadyImplemented: true
    };
  }

  const verified = await verifyGapAgainstLiveCatalog(target, {
    exchangeDir,
    implementedBugClass: options.implementedBugClass,
    implementedByAuditorId: options.implementedByAuditorId,
    auditors: options.auditors
  });
  if (!verified) {
    const requestedHint = options.implementedBugClass?.trim()
      ? `implementedBugClass="${options.implementedBugClass.trim()}"`
      : `suggestedRuleId="${target.suggestedRuleId}" or ruleFamily="${target.ruleFamily}"`;
    throw new Error(
      `Cannot close gap "${gapId}" as implemented: no live ArcCore rule catalog entry matches ${requestedHint} (nor any alias in rule-aliases.json). Implement the rule in ArcCore first, then run "prodweld promote:batch --verify-close".`
    );
  }

  target.status = 'implemented';
  target.implementedBugClass = verified.matchedRuleId;
  if (verified.auditorId) {
    target.implementedByAuditorId = verified.auditorId;
  }

  const nextInbox: GapInboxLedger = {
    schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
    updatedAt: nowIso,
    gaps: sortGapsForQueue(inbox.gaps)
  };

  writeUtf8NoBom(inboxPath, `${JSON.stringify(nextInbox, null, 2)}\n`);
  writeUtf8NoBom(backlogPath, renderGapBacklogMarkdown(nextInbox));
  await refreshDiscoveryDigest(exchangeDir, nowIso);

  const updatedTarget = nextInbox.gaps.find((g) => g.gapId === gapId) ?? target;
  return {
    exchangeDir,
    inboxPath,
    backlogPath,
    gap: { ...updatedTarget },
    alreadyImplemented: false
  };
}

export async function updateGapStatus(
  options: UpdateGapStatusOptions
): Promise<UpdateGapStatusResult> {
  const gapId = options.gapId.trim();
  if (!gapId) {
    throw new Error('updateGapStatus requires a non-empty gapId.');
  }
  if (!VALID_GAP_STATUSES.has(options.status)) {
    throw new Error(
      `Invalid gap status "${options.status}". Expected proposed, accepted, implemented, or wont-fix.`
    );
  }

  const now = options.now ?? (() => new Date().toISOString());
  const nowIso = now();
  const exchangeDir = resolveExchangeDir(options.exchangeDir);
  const { inboxPath, backlogPath } = getLedgerPaths(exchangeDir);

  const inbox = readGapInboxOrNull(inboxPath);
  if (!inbox) {
    throw new Error(`Gap inbox ledger not found at "${inboxPath}". Run ingest-gaps first.`);
  }

  const target = inbox.gaps.find((g) => g.gapId === gapId);
  if (!target) {
    throw new Error(`Gap "${gapId}" was not found in "${inboxPath}".`);
  }

  if (options.status === 'implemented') {
    const verified = await verifyGapAgainstLiveCatalog(target, {
      exchangeDir,
      implementedBugClass: options.implementedBugClass,
      implementedByAuditorId: options.implementedByAuditorId,
      auditors: options.auditors
    });
    if (!verified) {
      throw new Error(
        `Cannot set gap "${gapId}" to "implemented": no live ArcCore rule catalog entry matches suggestedRuleId="${target.suggestedRuleId}" or ruleFamily="${target.ruleFamily}". Queue as "accepted" first and close via "prodweld promote:batch --verify-close" after shipping the rule.`
      );
    }
    target.implementedBugClass = verified.matchedRuleId;
    if (verified.auditorId) {
      target.implementedByAuditorId = verified.auditorId;
    }
  }

  target.status = options.status;
  if (options.triageRationale !== undefined) {
    const cleanRationale = options.triageRationale.trim();
    if (cleanRationale.length > 0) {
      target.triageRationale = cleanRationale;
    } else {
      delete target.triageRationale;
    }
  }

  const nextInbox: GapInboxLedger = {
    schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
    updatedAt: nowIso,
    gaps: sortGapsForQueue(inbox.gaps)
  };

  writeUtf8NoBom(inboxPath, `${JSON.stringify(nextInbox, null, 2)}\n`);
  writeUtf8NoBom(backlogPath, renderGapBacklogMarkdown(nextInbox));
  await refreshDiscoveryDigest(exchangeDir, nowIso);

  const updatedTarget = nextInbox.gaps.find((g) => g.gapId === gapId) ?? target;
  return {
    exchangeDir,
    inboxPath,
    backlogPath,
    gap: { ...updatedTarget }
  };
}

export interface IngestStackRadarGapsOptions {
  report: StackRadarReport;
  sourceTool?: string;
  includePartial?: boolean;
  exchangeDir?: string;
  now?: () => string;
}

export async function ingestStackRadarGaps(
  options: IngestStackRadarGapsOptions
): Promise<IngestGapsResult> {
  const proposals = buildStackGapProposals(
    options.report,
    options.sourceTool ?? 'arc-radar',
    { includePartial: options.includePartial ?? true }
  );
  return ingestGapProposals({
    proposals,
    exchangeDir: options.exchangeDir,
    now: options.now
  });
}
