export const AUDIT_EXCHANGE_SCHEMA_VERSION = 'audit-exchange/v1' as const;

export type ExchangeSchemaVersion = typeof AUDIT_EXCHANGE_SCHEMA_VERSION;
export type ExchangeSeverity = 'P0' | 'P1' | 'P2';
export type ExchangeGapStatus = 'proposed' | 'accepted' | 'implemented' | 'wont-fix';
export type ExchangeFpStatus = 'open' | 'confirmed-fix' | 'wont-fix' | 'resolved';
export type ExchangeProvenanceTier =
  | 'deterministic-advisory'
  | 'executable-repro'
  | 'frontier-verified'
  | 'local-llm-patch-verified'
  | 'local-llm-unverified';

export interface ExchangeAuditorBrand {
  name: string;
  code: string;
}

export interface ExchangeVirtualPatch {
  findingId: string;
  ruleId: string;
  strategy: string;
  summary: string;
  autoRetireCheck?: string;
}

export interface ExchangeStackCoverageGap {
  stack: string;
  evidence: string;
  status: 'covered' | 'partial' | 'uncovered' | 'out-of-lane';
  matchedAuditors: string[];
  recommendation: string;
}

export interface ExchangeFinding {
  fingerprint: string; // "<category>::<ruleFamily>::<normalizedTarget>::<subject>"
  tool: string;        // "prodweld" or external tool id
  ruleId: string;
  ruleFamily: string;
  severity: ExchangeSeverity;
  target: string;      // normalized repo-relative POSIX file path or URL path
  subject: string;     // stable line-bucket, selector, header name, or symbol
  title: string;
  evidence: string;
  recommendedFix: string;
  generalizable: boolean;
  activelyExploited?: boolean;
  auditorBrand?: ExchangeAuditorBrand;
}

export interface ExchangeRuleCatalogEntry {
  ruleId: string;
  ruleFamily: string;
  aliases: string[];
  description: string;
}

export interface ExchangeCompoundChain {
  chainId: string;
  chainType: string;
  title: string;
  megaAuditorName: string;
  megaAuditorCode: string;
  severity: ExchangeSeverity;
  fusionKind?: 'exploit-chain' | 'corroborated-root-cause';
  sharedAssets?: string[];
  confidence?: 'PROVEN' | 'LIKELY' | 'HYPOTHESIS';
  targetScope: string;
  attackPathSummary?: string;
  liveConfirmed?: boolean;
}

export interface ExchangeReport {
  schemaVersion: ExchangeSchemaVersion;
  producer: string;
  producerVersion: string;
  generatedAt: string;
  targetRepo: string;
  targetUrl?: string;
  score?: number;
  grade?: 'A' | 'B' | 'C' | 'D' | 'F';
  findings: ExchangeFinding[];
  ruleCatalog: ExchangeRuleCatalogEntry[];
  coverageGaps?: ExchangeStackCoverageGap[];
  virtualPatches?: ExchangeVirtualPatch[];
  compoundChains?: ExchangeCompoundChain[];
}

export interface RuleGapProposal {
  schemaVersion: ExchangeSchemaVersion;
  gapId: string;
  sourceTool: string;
  discoveredAt: string;
  ruleFamily: string;
  severity: ExchangeSeverity;
  title: string;
  genericPattern: string;
  whyMissed: string;
  sanitizedExample: string;
  suggestedRuleId: string;
  status: ExchangeGapStatus;
  seenCount: number;
  generalizable?: boolean;
  triageRationale?: string;
  implementedByAuditorId?: string;
  implementedBugClass?: string;
  provenanceTier?: ExchangeProvenanceTier;
  distinctRepos?: number;
  evidenceQuote?: string;
  reproCommand?: string;
}

export interface FalsePositiveProposal {
  schemaVersion: ExchangeSchemaVersion;
  fpId: string;
  sourceTool: string;
  reportedAt: string;
  auditorId: string;
  ruleId: string;
  ruleFamily: string;
  severity: ExchangeSeverity;
  reason: string;
  sanitizedSnippet: string;
  target?: string;
  status: ExchangeFpStatus;
  seenCount: number;
}

export interface ExchangeValidationResult<T> {
  ok: boolean;
  value?: T;
  errors: string[];
}

const VALID_SEVERITIES = new Set<ExchangeSeverity>(['P0', 'P1', 'P2']);
const VALID_GRADES = new Set<'A' | 'B' | 'C' | 'D' | 'F'>(['A', 'B', 'C', 'D', 'F']);
const VALID_GAP_STATUSES = new Set<ExchangeGapStatus>([
  'proposed',
  'accepted',
  'implemented',
  'wont-fix'
]);
const VALID_PROVENANCE_TIERS = new Set<ExchangeProvenanceTier>([
  'deterministic-advisory',
  'executable-repro',
  'frontier-verified',
  'local-llm-patch-verified',
  'local-llm-unverified'
]);
const DETERMINISTIC_ADVISORY_SOURCE_RE =
  /(?:^prodweld-rule-feed|rule-feed|cisa-kev|ghsa|osv|semgrep|codeql|npm-audit|advisory|\bcve\b|arcbeacon|beacon|weldchain|fusion-mine|corpus-harvest|weldcorpus|lab-mine|weldlab)/i;
const LOCAL_LLM_SOURCE_RE =
  /(?:local-ollama|local-14b|local-llm|qwen|ollama|evo-lab|reality-war)/i;
const FRONTIER_VERIFIED_SOURCE_RE =
  /(?:frontier-verified|frontier|manual-audit|human-verified|verified-audit|red-team-verified)/i;

export function inferGapProvenanceTier(
  proposal: Pick<RuleGapProposal, 'sourceTool' | 'provenanceTier' | 'reproCommand'>
): ExchangeProvenanceTier {
  if (
    typeof proposal.provenanceTier === 'string' &&
    VALID_PROVENANCE_TIERS.has(proposal.provenanceTier as ExchangeProvenanceTier)
  ) {
    return proposal.provenanceTier;
  }
  if (typeof proposal.reproCommand === 'string' && proposal.reproCommand.trim().length > 0) {
    return 'executable-repro';
  }
  const src = String(proposal.sourceTool ?? '').trim();
  if (DETERMINISTIC_ADVISORY_SOURCE_RE.test(src)) {
    return 'deterministic-advisory';
  }
  if (LOCAL_LLM_SOURCE_RE.test(src)) {
    return 'local-llm-unverified';
  }
  if (FRONTIER_VERIFIED_SOURCE_RE.test(src)) {
    return 'frontier-verified';
  }
  return 'local-llm-unverified';
}
const VALID_FP_STATUSES = new Set<ExchangeFpStatus>([
  'open',
  'confirmed-fix',
  'wont-fix',
  'resolved'
]);
const VALID_STACK_COVERAGE_STATUSES = new Set<'covered' | 'partial' | 'uncovered'>([
  'covered',
  'partial',
  'uncovered'
]);
const VALID_CHAIN_CONFIDENCES = new Set<'PROVEN' | 'LIKELY' | 'HYPOTHESIS'>([
  'PROVEN',
  'LIKELY',
  'HYPOTHESIS'
]);
const DRIVE_PREFIX_RE = /^[A-Za-z]:/;
const EMBEDDED_DRIVE_PREFIX_RE = /(?:^|[\s(])[A-Za-z]:[\\/]/;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.trim().length > 0;
}

function isValidIsoTimestamp(value: unknown): value is string {
  return isNonEmptyString(value) && !Number.isNaN(Date.parse(value));
}

export function normalizeExchangeTarget(rawTarget: string, repoRoot?: string): string {
  const trimmed = rawTarget.trim();
  if (!trimmed) {
    return 'global';
  }

  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      const pathname = parsed.pathname
        .replaceAll('\\', '/')
        .replace(/^[A-Za-z]:[\\/]*/, '')
        .replace(/\/{2,}/g, '/');
      return pathname || '/';
    } catch {
      // Fall through to path normalization if malformed URL
    }
  }

  let candidate = trimmed;

  if (repoRoot && repoRoot.trim().length > 0) {
    const rootNorm = repoRoot.trim().replaceAll('\\', '/').replace(/\/+$/, '');
    const rawNorm = candidate.replaceAll('\\', '/');
    const caseInsensitive =
      process.platform === 'win32' ||
      DRIVE_PREFIX_RE.test(rootNorm) ||
      DRIVE_PREFIX_RE.test(rawNorm);
    const rootCmp = caseInsensitive ? rootNorm.toLowerCase() : rootNorm;
    const rawCmp = caseInsensitive ? rawNorm.toLowerCase() : rawNorm;

    if (
      rootCmp.length > 0 &&
      (rawCmp === rootCmp || rawCmp.startsWith(`${rootCmp}/`))
    ) {
      candidate = rawNorm.slice(rootNorm.length);
    }
  }

  candidate = candidate
    .replace(/^repo:\/\/[^/]+\/?/i, '')
    .replace(/^\\\\[^\\]+\\[^\\]+[\\/]*/, '')
    .replace(/^\/\/[^/]+\/[^/]+\/*/, '')
    .replaceAll('\\', '/')
    .replace(/^[A-Za-z]:\/*/, '')
    .replace(/\/{2,}/g, '/')
    .replace(/^(?:\.\/)+/, '')
    .replace(/^\/+/, '')
    .replace(/\/+$/, '');

  return candidate || 'global';
}

export function normalizeExchangeSubject(rawSubject: string): string {
  const normalized = rawSubject
    .trim()
    .replace(/\b\d+(?:\.\d+)?\s*(?:ms|kb|mb|px)\b/gi, '<N>')
    .replace(/::+/g, ':')
    .replace(/\s+/g, ' ')
    .toLowerCase()
    .slice(0, 120)
    .trim();

  return normalized || 'general';
}

export function normalizeLineBucket(line: number | undefined): string | undefined {
  if (typeof line !== 'number' || !Number.isInteger(line) || line < 1) {
    return undefined;
  }
  const start = Math.floor((line - 1) / 10) * 10 + 1;
  return `l${start}-l${start + 9}`;
}

function normalizeFingerprintSegment(segment: string, label: string): string {
  const normalized = segment
    .trim()
    .toLowerCase()
    .replace(/::+/g, '-')
    .trim();
  if (!normalized) {
    throw new Error(`Exchange fingerprint segment "${label}" must be non-empty.`);
  }
  return normalized;
}

export function buildExchangeFingerprint(parts: {
  category: string;
  ruleFamily: string;
  target: string;
  subject: string;
}): string {
  const category = normalizeFingerprintSegment(parts.category, 'category');
  const ruleFamily = normalizeFingerprintSegment(parts.ruleFamily, 'ruleFamily');
  const target = normalizeFingerprintSegment(parts.target, 'target');
  const subject = normalizeFingerprintSegment(parts.subject, 'subject');
  return `${category}::${ruleFamily}::${target}::${subject}`;
}

export function validateExchangeFinding(input: unknown): ExchangeValidationResult<ExchangeFinding> {
  const errors: string[] = [];
  if (!isPlainObject(input)) {
    return { ok: false, errors: ['Expected finding to be a non-null object.'] };
  }

  if (!isNonEmptyString(input.fingerprint)) {
    errors.push('fingerprint must be a non-empty string.');
  } else {
    const parts = input.fingerprint.split('::');
    if (parts.length !== 4 || parts.some((p) => p.trim().length === 0)) {
      errors.push('fingerprint must contain exactly 4 non-empty "::"-delimited segments.');
    }
  }

  const requiredStrings = [
    'tool',
    'ruleId',
    'ruleFamily',
    'target',
    'subject',
    'title',
    'recommendedFix'
  ] as const;
  for (const field of requiredStrings) {
    if (!isNonEmptyString(input[field])) {
      errors.push(`${field} must be a non-empty string.`);
    }
  }

  if (typeof input.target === 'string') {
    if (input.target.includes('\\')) {
      errors.push('target must not contain backslashes.');
    }
    if (DRIVE_PREFIX_RE.test(input.target)) {
      errors.push('target must not contain an OS drive prefix.');
    }
  }

  if (typeof input.evidence !== 'string') {
    errors.push('evidence must be a string.');
  }

  if (
    typeof input.severity !== 'string' ||
    !VALID_SEVERITIES.has(input.severity as ExchangeSeverity)
  ) {
    errors.push('severity must be one of "P0", "P1", or "P2".');
  }

  if (typeof input.generalizable !== 'boolean') {
    errors.push('generalizable must be a boolean.');
  }

  if (
    input.activelyExploited !== undefined &&
    typeof input.activelyExploited !== 'boolean'
  ) {
    errors.push('activelyExploited must be a boolean when provided.');
  }

  if (input.auditorBrand !== undefined) {
    if (!isPlainObject(input.auditorBrand)) {
      errors.push('auditorBrand must be a plain object when provided.');
    } else {
      if (!isNonEmptyString(input.auditorBrand.name)) {
        errors.push('auditorBrand.name must be a non-empty string.');
      }
      if (!isNonEmptyString(input.auditorBrand.code)) {
        errors.push('auditorBrand.code must be a non-empty string.');
      }
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: input as unknown as ExchangeFinding,
    errors: []
  };
}

export function validateExchangeReport(input: unknown): ExchangeValidationResult<ExchangeReport> {
  const errors: string[] = [];
  if (!isPlainObject(input)) {
    return { ok: false, errors: ['Expected ExchangeReport to be a non-null object.'] };
  }

  if (input.schemaVersion !== AUDIT_EXCHANGE_SCHEMA_VERSION) {
    errors.push(`schemaVersion must equal "${AUDIT_EXCHANGE_SCHEMA_VERSION}".`);
  }
  if (!isNonEmptyString(input.producer)) {
    errors.push('producer must be a non-empty string.');
  }
  if (!isNonEmptyString(input.producerVersion)) {
    errors.push('producerVersion must be a non-empty string.');
  }
  if (!isValidIsoTimestamp(input.generatedAt)) {
    errors.push('generatedAt must be a valid ISO timestamp string.');
  }
  if (!isNonEmptyString(input.targetRepo)) {
    errors.push('targetRepo must be a non-empty string.');
  }
  if (input.targetUrl !== undefined && typeof input.targetUrl !== 'string') {
    errors.push('targetUrl must be a string when provided.');
  }
  if (
    input.score !== undefined &&
    (typeof input.score !== 'number' ||
      !Number.isFinite(input.score) ||
      input.score < 0 ||
      input.score > 100)
  ) {
    errors.push('score must be a finite number between 0 and 100 when provided.');
  }
  if (
    input.grade !== undefined &&
    (typeof input.grade !== 'string' ||
      !VALID_GRADES.has(input.grade as 'A' | 'B' | 'C' | 'D' | 'F'))
  ) {
    errors.push('grade must be one of A, B, C, D, or F when provided.');
  }

  if (!Array.isArray(input.findings)) {
    errors.push('findings must be an array.');
  } else {
    input.findings.forEach((finding, index) => {
      const res = validateExchangeFinding(finding);
      if (!res.ok) {
        for (const err of res.errors) {
          errors.push(`findings[${index}]: ${err}`);
        }
      }
    });
  }

  if (!Array.isArray(input.ruleCatalog)) {
    errors.push('ruleCatalog must be an array.');
  } else {
    input.ruleCatalog.forEach((entry, index) => {
      if (!isPlainObject(entry)) {
        errors.push(`ruleCatalog[${index}]: expected non-null object.`);
        return;
      }
      if (!isNonEmptyString(entry.ruleId)) {
        errors.push(`ruleCatalog[${index}].ruleId must be a non-empty string.`);
      }
      if (!isNonEmptyString(entry.ruleFamily)) {
        errors.push(`ruleCatalog[${index}].ruleFamily must be a non-empty string.`);
      }
      if (!isNonEmptyString(entry.description)) {
        errors.push(`ruleCatalog[${index}].description must be a non-empty string.`);
      }
      if (
        !Array.isArray(entry.aliases) ||
        entry.aliases.some((alias) => typeof alias !== 'string')
      ) {
        errors.push(`ruleCatalog[${index}].aliases must be an array of strings.`);
      }
    });
  }

  if (input.coverageGaps !== undefined) {
    if (!Array.isArray(input.coverageGaps)) {
      errors.push('coverageGaps must be an array when provided.');
    } else {
      input.coverageGaps.forEach((gap, index) => {
        if (!isPlainObject(gap)) {
          errors.push(`coverageGaps[${index}]: expected non-null object.`);
          return;
        }
        if (!isNonEmptyString(gap.stack)) {
          errors.push(`coverageGaps[${index}].stack must be a non-empty string.`);
        }
        if (typeof gap.evidence !== 'string') {
          errors.push(`coverageGaps[${index}].evidence must be a string.`);
        }
        if (
          typeof gap.status !== 'string' ||
          !VALID_STACK_COVERAGE_STATUSES.has(gap.status as 'covered' | 'partial' | 'uncovered')
        ) {
          errors.push(
            `coverageGaps[${index}].status must be one of "covered", "partial", or "uncovered".`
          );
        }
        if (
          !Array.isArray(gap.matchedAuditors) ||
          gap.matchedAuditors.some((a) => typeof a !== 'string')
        ) {
          errors.push(`coverageGaps[${index}].matchedAuditors must be an array of strings.`);
        }
        if (!isNonEmptyString(gap.recommendation)) {
          errors.push(`coverageGaps[${index}].recommendation must be a non-empty string.`);
        }
      });
    }
  }

  if (input.virtualPatches !== undefined) {
    if (!Array.isArray(input.virtualPatches)) {
      errors.push('virtualPatches must be an array when provided.');
    } else {
      input.virtualPatches.forEach((patch, index) => {
        if (!isPlainObject(patch)) {
          errors.push(`virtualPatches[${index}]: expected non-null object.`);
          return;
        }
        if (!isNonEmptyString(patch.findingId)) {
          errors.push(`virtualPatches[${index}].findingId must be a non-empty string.`);
        }
        if (!isNonEmptyString(patch.ruleId)) {
          errors.push(`virtualPatches[${index}].ruleId must be a non-empty string.`);
        }
        if (!isNonEmptyString(patch.strategy)) {
          errors.push(`virtualPatches[${index}].strategy must be a non-empty string.`);
        }
        if (!isNonEmptyString(patch.summary)) {
          errors.push(`virtualPatches[${index}].summary must be a non-empty string.`);
        }
        if (
          patch.autoRetireCheck !== undefined &&
          typeof patch.autoRetireCheck !== 'string'
        ) {
          errors.push(`virtualPatches[${index}].autoRetireCheck must be a string when provided.`);
        }
      });
    }
  }

  if (input.compoundChains !== undefined) {
    if (!Array.isArray(input.compoundChains)) {
      errors.push('compoundChains must be an array when provided.');
    } else {
      input.compoundChains.forEach((chain, index) => {
        if (!isPlainObject(chain)) {
          errors.push(`compoundChains[${index}]: expected non-null object.`);
          return;
        }
        if (!isNonEmptyString(chain.chainId)) {
          errors.push(`compoundChains[${index}].chainId must be a non-empty string.`);
        }
        if (!isNonEmptyString(chain.chainType)) {
          errors.push(`compoundChains[${index}].chainType must be a non-empty string.`);
        }
        if (!isNonEmptyString(chain.title)) {
          errors.push(`compoundChains[${index}].title must be a non-empty string.`);
        }
        if (!isNonEmptyString(chain.megaAuditorName)) {
          errors.push(`compoundChains[${index}].megaAuditorName must be a non-empty string.`);
        }
        if (!isNonEmptyString(chain.megaAuditorCode)) {
          errors.push(`compoundChains[${index}].megaAuditorCode must be a non-empty string.`);
        }
        if (typeof chain.severity !== 'string' || !VALID_SEVERITIES.has(chain.severity as ExchangeSeverity)) {
          errors.push(`compoundChains[${index}].severity must be P0, P1, or P2.`);
        }
        if (!isNonEmptyString(chain.targetScope)) {
          errors.push(`compoundChains[${index}].targetScope must be a non-empty string.`);
        } else {
          if (chain.targetScope.includes('\\')) {
            errors.push(`compoundChains[${index}].targetScope must not contain backslashes.`);
          }
          const hasDrivePrefix =
            DRIVE_PREFIX_RE.test(chain.targetScope) ||
            EMBEDDED_DRIVE_PREFIX_RE.test(chain.targetScope) ||
            chain.targetScope.split(' -> ').some((seg) => DRIVE_PREFIX_RE.test(seg.trim()));
          if (hasDrivePrefix) {
            errors.push(`compoundChains[${index}].targetScope must not contain an OS drive prefix.`);
          }
        }
        if (
          chain.confidence !== undefined &&
          (typeof chain.confidence !== 'string' ||
            !VALID_CHAIN_CONFIDENCES.has(chain.confidence as 'PROVEN' | 'LIKELY' | 'HYPOTHESIS'))
        ) {
          errors.push(`compoundChains[${index}].confidence must be PROVEN, LIKELY, or HYPOTHESIS when provided.`);
        }
        if (chain.attackPathSummary !== undefined) {
          if (typeof chain.attackPathSummary !== 'string') {
            errors.push(`compoundChains[${index}].attackPathSummary must be a string when provided.`);
          } else if (
            chain.attackPathSummary.includes('\\') ||
            EMBEDDED_DRIVE_PREFIX_RE.test(chain.attackPathSummary)
          ) {
            errors.push(
              `compoundChains[${index}].attackPathSummary must not contain backslashes or OS drive prefixes.`
            );
          }
        }
        if (chain.liveConfirmed !== undefined && typeof chain.liveConfirmed !== 'boolean') {
          errors.push(`compoundChains[${index}].liveConfirmed must be a boolean when provided.`);
        }
        if (
          chain.fusionKind !== undefined &&
          chain.fusionKind !== 'exploit-chain' &&
          chain.fusionKind !== 'corroborated-root-cause'
        ) {
          errors.push(
            `compoundChains[${index}].fusionKind must be "exploit-chain" or "corroborated-root-cause" when provided.`
          );
        }
        if (chain.sharedAssets !== undefined) {
          if (
            !Array.isArray(chain.sharedAssets) ||
            chain.sharedAssets.some((a) => typeof a !== 'string' || !a.trim())
          ) {
            errors.push(`compoundChains[${index}].sharedAssets must be an array of non-empty strings when provided.`);
          } else if (
            chain.sharedAssets.some(
              (a) => a.includes('\\') || DRIVE_PREFIX_RE.test(a) || EMBEDDED_DRIVE_PREFIX_RE.test(a)
            )
          ) {
            errors.push(`compoundChains[${index}].sharedAssets must not contain backslashes or OS drive prefixes.`);
          }
        }
      });
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: input as unknown as ExchangeReport,
    errors: []
  };
}

export function validateRuleGapProposal(input: unknown): ExchangeValidationResult<RuleGapProposal> {
  const errors: string[] = [];
  if (!isPlainObject(input)) {
    return { ok: false, errors: ['Expected RuleGapProposal to be a non-null object.'] };
  }

  if (input.schemaVersion !== AUDIT_EXCHANGE_SCHEMA_VERSION) {
    errors.push(`schemaVersion must equal "${AUDIT_EXCHANGE_SCHEMA_VERSION}".`);
  }

  const requiredStrings = [
    'gapId',
    'sourceTool',
    'ruleFamily',
    'title',
    'genericPattern',
    'whyMissed',
    'sanitizedExample',
    'suggestedRuleId'
  ] as const;
  for (const field of requiredStrings) {
    if (!isNonEmptyString(input[field])) {
      errors.push(`${field} must be a non-empty string.`);
    }
  }

  if (isNonEmptyString(input.gapId) && !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,159}$/.test(input.gapId.trim())) {
    errors.push('gapId must contain only safe identifier characters (max 160 chars).');
  }

  if (!isValidIsoTimestamp(input.discoveredAt)) {
    errors.push('discoveredAt must be a valid ISO timestamp string.');
  }

  if (
    typeof input.severity !== 'string' ||
    !VALID_SEVERITIES.has(input.severity as ExchangeSeverity)
  ) {
    errors.push('severity must be one of "P0", "P1", or "P2".');
  }

  if (
    typeof input.status !== 'string' ||
    !VALID_GAP_STATUSES.has(input.status as ExchangeGapStatus)
  ) {
    errors.push('status must be one of "proposed", "accepted", "implemented", or "wont-fix".');
  }

  if (
    typeof input.seenCount !== 'number' ||
    !Number.isInteger(input.seenCount) ||
    input.seenCount < 1
  ) {
    errors.push('seenCount must be an integer >= 1.');
  }

  if (input.generalizable !== undefined && typeof input.generalizable !== 'boolean') {
    errors.push('generalizable must be a boolean when provided.');
  }

  if (input.triageRationale !== undefined && typeof input.triageRationale !== 'string') {
    errors.push('triageRationale must be a string when provided.');
  }

  if (
    input.implementedByAuditorId !== undefined &&
    typeof input.implementedByAuditorId !== 'string'
  ) {
    errors.push('implementedByAuditorId must be a string when provided.');
  }

  if (
    input.implementedBugClass !== undefined &&
    typeof input.implementedBugClass !== 'string'
  ) {
    errors.push('implementedBugClass must be a string when provided.');
  }

  if (
    input.provenanceTier !== undefined &&
    (typeof input.provenanceTier !== 'string' ||
      !VALID_PROVENANCE_TIERS.has(input.provenanceTier as ExchangeProvenanceTier))
  ) {
    errors.push(
      'provenanceTier must be one of "deterministic-advisory", "executable-repro", "frontier-verified", "local-llm-patch-verified", or "local-llm-unverified" when provided.'
    );
  }

  if (
    input.distinctRepos !== undefined &&
    (typeof input.distinctRepos !== 'number' ||
      !Number.isInteger(input.distinctRepos) ||
      input.distinctRepos < 0)
  ) {
    errors.push('distinctRepos must be an integer >= 0 when provided.');
  }

  if (input.evidenceQuote !== undefined && typeof input.evidenceQuote !== 'string') {
    errors.push('evidenceQuote must be a string when provided.');
  }

  if (input.reproCommand !== undefined && typeof input.reproCommand !== 'string') {
    errors.push('reproCommand must be a string when provided.');
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: input as unknown as RuleGapProposal,
    errors: []
  };
}

export function assertValidExchangeReport(input: unknown): ExchangeReport {
  const result = validateExchangeReport(input);
  if (!result.ok || !result.value) {
    throw new Error(`Invalid ExchangeReport (${AUDIT_EXCHANGE_SCHEMA_VERSION}): ${result.errors.join('; ')}`);
  }
  return result.value;
}

export function assertValidRuleGapProposal(input: unknown): RuleGapProposal {
  const result = validateRuleGapProposal(input);
  if (!result.ok || !result.value) {
    throw new Error(`Invalid RuleGapProposal (${AUDIT_EXCHANGE_SCHEMA_VERSION}): ${result.errors.join('; ')}`);
  }
  return result.value;
}

export function validateFalsePositiveProposal(
  input: unknown
): ExchangeValidationResult<FalsePositiveProposal> {
  const errors: string[] = [];
  if (!isPlainObject(input)) {
    return { ok: false, errors: ['Expected FalsePositiveProposal to be a non-null object.'] };
  }

  if (input.schemaVersion !== AUDIT_EXCHANGE_SCHEMA_VERSION) {
    errors.push(`schemaVersion must equal "${AUDIT_EXCHANGE_SCHEMA_VERSION}".`);
  }

  const requiredStrings = [
    'fpId',
    'sourceTool',
    'auditorId',
    'ruleId',
    'ruleFamily',
    'reason',
    'sanitizedSnippet'
  ] as const;
  for (const field of requiredStrings) {
    if (!isNonEmptyString(input[field])) {
      errors.push(`${field} must be a non-empty string.`);
    }
  }

  if (isNonEmptyString(input.fpId) && !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,159}$/.test(input.fpId.trim())) {
    errors.push('fpId must contain only safe identifier characters (max 160 chars).');
  }

  if (!isValidIsoTimestamp(input.reportedAt)) {
    errors.push('reportedAt must be a valid ISO timestamp string.');
  }

  if (input.target !== undefined && typeof input.target !== 'string') {
    errors.push('target must be a string when provided.');
  }

  if (
    typeof input.severity !== 'string' ||
    !VALID_SEVERITIES.has(input.severity as ExchangeSeverity)
  ) {
    errors.push('severity must be one of "P0", "P1", or "P2".');
  }

  if (
    typeof input.status !== 'string' ||
    !VALID_FP_STATUSES.has(input.status as ExchangeFpStatus)
  ) {
    errors.push('status must be one of "open", "confirmed-fix", "wont-fix", or "resolved".');
  }

  if (
    typeof input.seenCount !== 'number' ||
    !Number.isInteger(input.seenCount) ||
    input.seenCount < 1
  ) {
    errors.push('seenCount must be an integer >= 1.');
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: input as unknown as FalsePositiveProposal,
    errors: []
  };
}

export function assertValidFalsePositiveProposal(input: unknown): FalsePositiveProposal {
  const result = validateFalsePositiveProposal(input);
  if (!result.ok || !result.value) {
    throw new Error(
      `Invalid FalsePositiveProposal (${AUDIT_EXCHANGE_SCHEMA_VERSION}): ${result.errors.join('; ')}`
    );
  }
  return result.value;
}
