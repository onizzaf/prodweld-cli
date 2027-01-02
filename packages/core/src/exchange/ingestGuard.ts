import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { FalsePositiveProposal, RuleGapProposal } from './schema.js';

export const SAFE_EXCHANGE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,159}$/;
export const BRIDGE_QUARANTINE_SCHEMA_VERSION = 'prodweld-bridge-quarantine/v1' as const;
export const BRIDGE_QUARANTINE_FILE = 'bridge-quarantine.json';

export type LeakCategory = 'privacy' | 'secret' | 'opsec';

export interface LeakDetection {
  label: string;
  field: string;
  category: LeakCategory;
}

interface DetectionRule {
  label: string;
  category: LeakCategory;
  regex: RegExp;
}

// Sensitive prefixes, private config folder names, and internal AI platform names are
// assembled via a non-folded helper so bundlers and OpSec audits do not emit literal tokens.
const joinParts = (...parts: string[]): string => parts.join('');
const OPSEC_DIR_GROUP = joinParts('(?:', 'gem', 'ini|', 'clau', 'de|', 'co', 'dex|', 'cur', 'sor)');
const ONEDRIVE_WORD = joinParts('One', 'Drive');
const BRAIN_UUID_SEGMENT = joinParts(
  'br',
  'ain[\\\\/][0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'
);

const OPSEC_PLATFORM_CORE = [
  joinParts('anti', 'gravity'),
  joinParts('google\\s+deep', 'mind'),
  joinParts('deep', 'mind'),
  joinParts('clau', 'de'),
  joinParts('chat', 'gpt'),
  joinParts('wind', 'surf'),
  joinParts('co', 'pilot'),
  joinParts('gem', 'ini'),
  joinParts('weld', 'visor'),
  joinParts('prodweld-vi', 'sor'),
  joinParts('litrpg-', 'lite'),
  joinParts('dungeon\\s+crawler\\s+', 'carl')
].join('|');

const OPSEC_IDE_CONTEXT = joinParts(
  '(?:cur',
  'sor\\s+(?:ide|ai|editor|rules|agent|composer)|cur',
  'sorrules|(?:open',
  'ai\\s+)?co',
  'dex\\s+(?:cli|agent))'
);

const PRIVACY_AND_SECRET_RULES: readonly DetectionRule[] = [
  {
    label: 'absolute Windows drive path',
    category: 'privacy',
    regex: /[A-Za-z]:\\[^\s"'`]+/
  },
  {
    label: 'absolute Windows drive path',
    category: 'privacy',
    regex: /(?<![A-Za-z0-9_])[A-Za-z]:\/(?!\/)[^\s"'`]+/
  },
  {
    label: 'spaced user home path',
    category: 'privacy',
    regex:
      /[A-Za-z]:[\\/][Uu]sers[\\/][^\\/\s"'`]+[ \t]+[^\\/"'`]+[\\/][^\s"'`]+|(?<![A-Za-z0-9_])\/(?:Users|home)\/[^/\s"'`]+[ \t]+[^/"'`]+\/[^\s"'`]+/i
  },
  {
    label: 'absolute POSIX user home path',
    category: 'privacy',
    regex: /(?<![A-Za-z0-9_])\/(?:Users|home)\/[^\s"'`]+/
  },
  {
    label: 'absolute POSIX system path',
    category: 'privacy',
    regex: /(?<![A-Za-z0-9_])\/(?:etc|var|opt|root|srv|proc|mnt)\/[^\s"'`]+/
  },
  {
    label: 'Windows user profile or AppData path',
    category: 'privacy',
    regex: /(?:%(?:USERPROFILE|LOCALAPPDATA|APPDATA)%|(?<![A-Za-z0-9_])AppData[\\/](?:Local|Roaming|LocalLow)(?:[\\/]|$))/i
  },
  {
    label: 'residual backslash path segment',
    category: 'privacy',
    regex: /repo:\/\/[^\s"'`]*\\[^\s"'`]+/i
  },
  {
    label: 'UNC network path',
    category: 'privacy',
    regex: /\\\\[A-Za-z0-9._-]+\\[^\s"'`]+/
  },
  {
    label: 'UNC network path',
    category: 'privacy',
    regex: /(?<![A-Za-z0-9_:/])\/\/[A-Za-z0-9._-]+\/[^\s"'`]+/
  },
  {
    label: 'private operator workspace segment',
    category: 'privacy',
    regex: new RegExp(
      `(?:(?<![A-Za-z0-9])${ONEDRIVE_WORD}(?![A-Za-z0-9])|(?:^|[\\s"'\\x60(\\[,:;=\\\\/])\\.${OPSEC_DIR_GROUP}(?:[\\\\/]|$|[\\s"'\\x60),:;\\]])|(?<![A-Za-z0-9])${BRAIN_UUID_SEGMENT})`,
      'i'
    )
  },
  {
    label: 'POSIX tilde home path',
    category: 'privacy',
    regex: /(?<![A-Za-z0-9_])~\/[^\s"'`)]+/
  },
  {
    label: 'provider secret token',
    category: 'secret',
    regex: new RegExp(
      '(?<![A-Za-z0-9_-])(?:' +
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
        'gh[pousr]' +
        '_|' +
        'github' +
        '_pat_|' +
        'glpat-|' +
        'npm_|' +
        'hf_|' +
        'xox' +
        '[baprs]-)[A-Za-z0-9._-]{8,}(?![A-Za-z0-9_-])'
    )
  },
  {
    label: 'OpenAI-style secret key',
    category: 'secret',
    regex: new RegExp('(?<![A-Za-z0-9_-])sk-[A-Za-z0-9]{20,}(?![A-Za-z0-9_-])')
  },
  {
    label: 'Google/cloud API key',
    category: 'secret',
    regex: new RegExp('(?<![A-Za-z0-9_-])' + 'AI' + 'za[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])')
  },
  {
    label: 'AWS access key ID',
    category: 'secret',
    regex: new RegExp('(?<![A-Za-z0-9_-])(?:AK' + 'IA|AS' + 'IA)[0-9A-Z]{16}(?![A-Za-z0-9_-])')
  },
  {
    label: 'JWT token',
    category: 'secret',
    regex: new RegExp(
      '(?<![A-Za-z0-9_-])' +
        'ey' +
        'J[0-9A-Za-z_-]{10,}\\.' +
        'ey' +
        'J[0-9A-Za-z_-]{10,}\\.[0-9A-Za-z_=-]{10,}(?![A-Za-z0-9_=-])'
    )
  },
  {
    label: 'PEM private key header',
    category: 'secret',
    regex: new RegExp('-----BEGIN\\s+(?:[A-Z0-9 ]+\\s+)?' + 'PRIVATE' + '\\s+' + 'KEY-----')
  },
  {
    label: 'embedded URL credentials',
    category: 'secret',
    regex: /[a-z][a-z0-9+.-]*:\/\/[^:\s"'`/@]+:[^@\s"'`]+@[^\s"'`]+/i
  },
  {
    label: 'partially redacted URL credentials',
    category: 'secret',
    regex: /:\/\/[^/\s"'`]+:\[REDACTED_EMAIL\]/i
  },
  {
    label: 'Bearer authorization token',
    category: 'secret',
    regex: /(?<![A-Za-z0-9_-])Bearer\s+[A-Za-z0-9._\-/+=]{16,}(?![A-Za-z0-9._\-/+=])/i
  },
  {
    label: 'hardcoded secret assignment',
    category: 'secret',
    regex: new RegExp(
      '(?<![A-Za-z0-9_-])(?:api[_-]?key|client[_-]?secret|secret|password|auth[_-]?token|access[_-]?token|private[_-]?key)\\s*[:=]\\s*["\'][A-Za-z0-9._\\-/+=]{12,}["\']',
      'i'
    )
  },
  {
    label: 'unquoted env secret assignment',
    category: 'secret',
    regex: /(?<![A-Za-z0-9_-])(?:[A-Z0-9]+_)?(?:API_KEY|CLIENT_SECRET|SECRET_KEY|AUTH_TOKEN|ACCESS_TOKEN|PRIVATE_KEY|DB_PASSWORD|PASSWORD)\s*=\s*(?!process\.env\b|req\b|env\b|config\b|\$\{)[A-Za-z0-9._\-/+=]{12,}(?![A-Za-z0-9._\-/+=])/
  },
  {
    label: 'internal AI platform or tooling reference',
    category: 'opsec',
    regex: new RegExp(
      `(?<![A-Za-z0-9])(?:${OPSEC_PLATFORM_CORE}|${OPSEC_IDE_CONTEXT})(?![A-Za-z0-9])`,
      'i'
    )
  }
];

export function detectOpSecOrPrivacyLeak(
  fields: Record<string, string | undefined>,
  options?: { onlyCategories?: readonly LeakCategory[] }
): LeakDetection | null {
  const allowed = options?.onlyCategories ? new Set(options.onlyCategories) : null;
  for (const [field, value] of Object.entries(fields)) {
    if (typeof value !== 'string' || value.length === 0) continue;
    for (const rule of PRIVACY_AND_SECRET_RULES) {
      if (allowed && !allowed.has(rule.category)) continue;
      if (rule.regex.test(value)) {
        return {
          label: rule.label,
          field,
          category: rule.category
        };
      }
    }
  }
  return null;
}

export function detectDeepOpSecOrPrivacyLeak(
  value: unknown,
  options?: {
    rootField?: string;
    ignoreTopLevelKeys?: ReadonlySet<string>;
    onlyCategories?: readonly LeakCategory[];
    maxDepth?: number;
  }
): LeakDetection | null {
  const allowed = options?.onlyCategories ? new Set(options.onlyCategories) : null;
  const maxDepth = options?.maxDepth ?? 8;
  const seen = new Set<unknown>();

  const walk = (node: unknown, fieldPath: string, depth: number): LeakDetection | null => {
    if (depth > maxDepth || node === null || node === undefined) return null;
    if (typeof node === 'string') {
      if (node.length === 0) return null;
      for (const rule of PRIVACY_AND_SECRET_RULES) {
        if (allowed && !allowed.has(rule.category)) continue;
        if (rule.regex.test(node)) {
          return {
            label: rule.label,
            field: fieldPath || 'value',
            category: rule.category
          };
        }
      }
      return null;
    }
    if (typeof node !== 'object') return null;
    if (seen.has(node)) return null;
    seen.add(node);

    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        const hit = walk(node[i], `${fieldPath}[${i}]`, depth + 1);
        if (hit) return hit;
      }
      return null;
    }

    for (const [key, child] of Object.entries(node as Record<string, unknown>)) {
      if (depth === 0 && options?.ignoreTopLevelKeys?.has(key)) continue;
      const nextPath = fieldPath ? `${fieldPath}.${key}` : key;
      const hit = walk(child, nextPath, depth + 1);
      if (hit) return hit;
    }
    return null;
  };

  return walk(value, options?.rootField ?? '', 0);
}

const SCRUB_REPLACEMENTS: ReadonlyArray<readonly [RegExp, string]> = [
  [
    new RegExp(
      '-----BEGIN\\s+(?:[A-Z0-9 ]+\\s+)?' +
        'PRIVATE' +
        '\\s+' +
        'KEY-----[\\s\\S]*?(?:-----END\\s+(?:[A-Z0-9 ]+\\s+)?' +
        'PRIVATE' +
        '\\s+' +
        'KEY-----|$)',
      'g'
    ),
    '[REDACTED_KEY]'
  ],
  [
    new RegExp(
      '(?<![A-Za-z0-9_-])(?:' +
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
        'gh[pousr]' +
        '_|' +
        'github' +
        '_pat_|' +
        'glpat-|' +
        'npm_|' +
        'hf_|' +
        'xox' +
        '[baprs]-)[A-Za-z0-9._-]{8,}(?![A-Za-z0-9_-])',
      'g'
    ),
    '[REDACTED_SECRET]'
  ],
  [new RegExp('(?<![A-Za-z0-9_-])sk-[A-Za-z0-9]{20,}(?![A-Za-z0-9_-])', 'g'), '[REDACTED_SECRET]'],
  [new RegExp('(?<![A-Za-z0-9_-])' + 'AI' + 'za[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])', 'g'), '[REDACTED_SECRET]'],
  [new RegExp('(?<![A-Za-z0-9_-])(?:AK' + 'IA|AS' + 'IA)[0-9A-Z]{16}(?![A-Za-z0-9_-])', 'g'), '[REDACTED_SECRET]'],
  [
    new RegExp(
      '(?<![A-Za-z0-9_-])' +
        'ey' +
        'J[0-9A-Za-z_-]{10,}\\.' +
        'ey' +
        'J[0-9A-Za-z_-]{10,}\\.[0-9A-Za-z_=-]{10,}(?![A-Za-z0-9_=-])',
      'g'
    ),
    '[REDACTED_JWT]'
  ],
  [/([a-z][a-z0-9+.-]*:\/\/)[^:\s"'`/@]+:[^@\s"'`]+@/gi, '$1[REDACTED_CREDENTIALS]@'],
  [/(?<![A-Za-z0-9_-])Bearer\s+[A-Za-z0-9._\-/+=]{16,}(?![A-Za-z0-9._\-/+=])/gi, 'Bearer [REDACTED_TOKEN]'],
  [
    /(?<![A-Za-z0-9_-])((?:api[_-]?key|client[_-]?secret|secret|password|auth[_-]?token|access[_-]?token|private[_-]?key)\s*[:=]\s*["'])[A-Za-z0-9._\-/+=]{12,}(["'])/gi,
    '$1[REDACTED_SECRET]$2'
  ],
  [
    /(?<![A-Za-z0-9_-])((?:[A-Z0-9]+_)?(?:API_KEY|CLIENT_SECRET|SECRET_KEY|AUTH_TOKEN|ACCESS_TOKEN|PRIVATE_KEY|DB_PASSWORD|PASSWORD)\s*=\s*)(?!process\.env\b|req\b|env\b|config\b|\$\{)[A-Za-z0-9._\-/+=]{12,}(?![A-Za-z0-9._\-/+=])/g,
    '$1[REDACTED_SECRET]'
  ],
  [/(")[A-Za-z]:[\\/][^"\r\n]+(")/g, '$1<local-path>$2'],
  [/(')[A-Za-z]:[\\/][^'\r\n]+(')/g, '$1<local-path>$2'],
  [/(`)[A-Za-z]:[\\/][^`\r\n]+(`)/g, '$1<local-path>$2'],
  [/(")\/(?:Users|home|etc|var|opt|root|srv|proc|mnt)\/[^"\r\n]+(")/g, '$1<local-path>$2'],
  [/(')\/(?:Users|home|etc|var|opt|root|srv|proc|mnt)\/[^'\r\n]+(')/g, '$1<local-path>$2'],
  [/(`)\/(?:Users|home|etc|var|opt|root|srv|proc|mnt)\/[^`\r\n]+(`)/g, '$1<local-path>$2'],
  [
    /[A-Za-z]:[\\/][Uu]sers[\\/][^\\/\s"'`]+(?:[ \t]+[^\\/\s"'`:;,()]+){0,5}[\\/][^\s"'`)]+/g,
    '<local-path>'
  ],
  [/[A-Za-z]:\\[^\s"'`)]+/g, '<local-path>'],
  [/(?<![A-Za-z0-9_])[A-Za-z]:\/(?!\/)[^\s"'`)]+/g, '<local-path>'],
  [/(?<![A-Za-z0-9_])\/(?:Users|home)\/[^\s"'`)]+/g, '<local-path>'],
  [/(?<![A-Za-z0-9_])~\/[^\s"'`)]+/g, '<local-path>'],
  [/(?<![A-Za-z0-9_])\/(?:etc|var|opt|root|srv|proc|mnt)\/[^\s"'`)]+/g, '<system-path>'],
  [/\\\\[A-Za-z0-9._-]+\\[^\s"'`)]+/g, '<unc-path>'],
  [/(?<![A-Za-z0-9_:/])\/\/[A-Za-z0-9._-]+\/[^\s"'`)]+/g, '<unc-path>'],
  [
    /(?:%(?:USERPROFILE|LOCALAPPDATA|APPDATA)%|(?<![A-Za-z0-9_])AppData[\\/](?:Local|Roaming|LocalLow)(?:[\\/][^\s"'`)]*)?)/gi,
    '<local-path>'
  ],
  [
    new RegExp(
      `(^|[\\s"'\\x60(\\[,:;=\\\\/])(?:${ONEDRIVE_WORD}(?:[\\\\/][^\\s"'\\x60)]*)?|\\.${OPSEC_DIR_GROUP}(?:[\\\\/][^\\s"'\\x60)]*)?|${BRAIN_UUID_SEGMENT}(?:[\\\\/][^\\s"'\\x60)]*)?)`,
      'gi'
    ),
    '$1<private-path>'
  ],
  [
    new RegExp(
      `(?<![A-Za-z0-9])(?:${OPSEC_PLATFORM_CORE}|${OPSEC_IDE_CONTEXT})(?![A-Za-z0-9])`,
      'gi'
    ),
    '[REDACTED_TOOL]'
  ]
];

export function scrubOpSecAndPrivacyText(input: string): string {
  let out = String(input ?? '');
  for (const [pattern, replacement] of SCRUB_REPLACEMENTS) {
    pattern.lastIndex = 0;
    out = out.replace(pattern, replacement);
  }
  return out;
}

const PLACEHOLDER_ONLY_RE =
  /^(?:todo|tbd|n\/?a|none|null|undefined|placeholder|fixme|stub|sample|example|lorem\s+ipsum|test|foo|bar|baz|xxx+|\.+|-+|_+|\?+|\/\/\s*(?:todo|tbd|broken|fixed|clean|placeholder))$/i;

const BOILERPLATE_GAP_EXAMPLE_RE =
  /export\s+(?:async\s+)?function\s+checkPattern\s*\(\s*input\s*:\s*Record<\s*string\s*,\s*unknown\s*>\s*\)\s*\{\s*return\s+processUntrustedInput\s*\(\s*input\s*\)\s*;?\s*\}/i;

export function isPlaceholderOnlyText(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return true;
  if (PLACEHOLDER_ONLY_RE.test(trimmed)) return true;
  // Reject pure punctuation / symbol noise with zero alphanumeric characters
  const alnum = trimmed.replace(/[^A-Za-z0-9]/g, '');
  return alnum.length === 0;
}

export function isBoilerplateGapExample(code: string): boolean {
  const trimmed = code.trim();
  if (!trimmed) return true;
  if (isPlaceholderOnlyText(trimmed)) return true;
  return BOILERPLATE_GAP_EXAMPLE_RE.test(trimmed);
}

export interface IncomingEvidenceValidationResult {
  ok: boolean;
  reason?: 'low-signal-stub' | 'unverified-claim' | 'synthetic-control';
  detail?: string;
}

export function validateIncomingGapEvidence(
  proposal: RuleGapProposal
): IncomingEvidenceValidationResult {
  if (!SAFE_EXCHANGE_ID_RE.test(proposal.gapId.trim())) {
    return {
      ok: false,
      reason: 'low-signal-stub',
      detail: `gapId "${proposal.gapId.slice(0, 60)}" contains unsafe identifier characters.`
    };
  }
  if (isPlaceholderOnlyText(proposal.title) || proposal.title.trim().length < 6) {
    return {
      ok: false,
      reason: 'low-signal-stub',
      detail: 'title is empty, too short (< 6 chars), or placeholder text.'
    };
  }
  if (isPlaceholderOnlyText(proposal.genericPattern) || proposal.genericPattern.trim().length < 10) {
    return {
      ok: false,
      reason: 'low-signal-stub',
      detail: 'genericPattern is empty, too short (< 10 chars), or placeholder text.'
    };
  }
  if (isPlaceholderOnlyText(proposal.whyMissed) || proposal.whyMissed.trim().length < 6) {
    return {
      ok: false,
      reason: 'low-signal-stub',
      detail: 'whyMissed is empty, too short (< 6 chars), or placeholder text.'
    };
  }
  if (isPlaceholderOnlyText(proposal.sanitizedExample) || proposal.sanitizedExample.trim().length < 6) {
    return {
      ok: false,
      reason: 'low-signal-stub',
      detail: 'sanitizedExample is empty, too short (< 6 chars), or placeholder text.'
    };
  }
  if (isPlaceholderOnlyText(proposal.suggestedRuleId) || proposal.suggestedRuleId.trim().length < 3) {
    return {
      ok: false,
      reason: 'low-signal-stub',
      detail: 'suggestedRuleId is empty or placeholder text.'
    };
  }

  const hasEvidenceQuote =
    typeof proposal.evidenceQuote === 'string' &&
    proposal.evidenceQuote.trim().length >= 8 &&
    !isPlaceholderOnlyText(proposal.evidenceQuote);
  const hasReproCommand =
    typeof proposal.reproCommand === 'string' &&
    proposal.reproCommand.trim().length >= 4 &&
    !isPlaceholderOnlyText(proposal.reproCommand);

  if (isBoilerplateGapExample(proposal.sanitizedExample) && !hasEvidenceQuote && !hasReproCommand) {
    return {
      ok: false,
      reason: 'low-signal-stub',
      detail:
        'sanitizedExample uses a generic checkPattern/processUntrustedInput boilerplate stub without concrete evidenceQuote or reproCommand.'
    };
  }

  if (proposal.provenanceTier === 'executable-repro' && !hasReproCommand) {
    return {
      ok: false,
      reason: 'unverified-claim',
      detail:
        'provenanceTier="executable-repro" requires a non-empty, non-placeholder reproCommand.'
    };
  }

  if (
    proposal.status === 'implemented' ||
    proposal.status === 'wont-fix' ||
    (typeof proposal.implementedByAuditorId === 'string' &&
      proposal.implementedByAuditorId.trim().length > 0) ||
    (typeof proposal.implementedBugClass === 'string' &&
      proposal.implementedBugClass.trim().length > 0)
  ) {
    return {
      ok: false,
      reason: 'unverified-claim',
      detail:
        'incoming external gap proposal cannot self-certify closed status ("implemented"/"wont-fix") or implementation provenance; triage or promote locally instead.'
    };
  }

  return { ok: true };
}

export function validateIncomingFpEvidence(
  proposal: FalsePositiveProposal
): IncomingEvidenceValidationResult {
  if (isPlaceholderOnlyText(proposal.reason) || proposal.reason.trim().length < 6) {
    return {
      ok: false,
      reason: 'low-signal-stub',
      detail: 'reason is empty, too short (< 6 chars), or placeholder text.'
    };
  }
  if (isPlaceholderOnlyText(proposal.sanitizedSnippet) || proposal.sanitizedSnippet.trim().length < 4) {
    return {
      ok: false,
      reason: 'low-signal-stub',
      detail: 'sanitizedSnippet is empty, too short (< 4 chars), or placeholder text.'
    };
  }
  if (proposal.status === 'resolved' || proposal.status === 'wont-fix') {
    return {
      ok: false,
      reason: 'unverified-claim',
      detail:
        'incoming external false-positive proposal cannot self-certify closed status ("resolved"/"wont-fix"); resolve via verified FP triage instead.'
    };
  }
  return { ok: true };
}

export function validateIncomingWeldBenchEvidence(candidate: {
  candidateId: string;
  summary: string;
  broken: string;
  fixed: string;
  clean: string;
}): IncomingEvidenceValidationResult {
  if (isPlaceholderOnlyText(candidate.summary) || candidate.summary.trim().length < 6) {
    return {
      ok: false,
      reason: 'low-signal-stub',
      detail: `Candidate "${candidate.candidateId}" has empty, too-short, or placeholder summary.`
    };
  }
  const brokenTrim = candidate.broken.trim();
  const fixedTrim = candidate.fixed.trim();
  if (
    isPlaceholderOnlyText(brokenTrim) ||
    isPlaceholderOnlyText(fixedTrim) ||
    brokenTrim.length < 3 ||
    fixedTrim.length < 3 ||
    brokenTrim.replace(/\s+/g, ' ') === fixedTrim.replace(/\s+/g, ' ')
  ) {
    return {
      ok: false,
      reason: 'low-signal-stub',
      detail: `Candidate "${candidate.candidateId}" has empty, too-short (< 3 chars), whitespace-only-diff, or placeholder broken/fixed snippets.`
    };
  }
  if (candidate.clean.trim().length > 0 && isPlaceholderOnlyText(candidate.clean)) {
    return {
      ok: false,
      reason: 'low-signal-stub',
      detail: `Candidate "${candidate.candidateId}" has a placeholder-only clean control snippet.`
    };
  }
  return { ok: true };
}

export class AdditiveQueueIntegrityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AdditiveQueueIntegrityError';
  }
}

export function assertAdditiveQueueIntegrity<T>(options: {
  ledgerName: string;
  previousItems: readonly T[];
  nextItems: readonly T[];
  getId: (item: T) => string;
  isClosedStatus: (item: T) => boolean;
  getStatus: (item: T) => string;
  getClosedSignature?: (item: T) => string;
}): void {
  const { ledgerName, previousItems, nextItems, getId, isClosedStatus, getStatus, getClosedSignature } =
    options;

  if (nextItems.length < previousItems.length) {
    throw new AdditiveQueueIntegrityError(
      `Additive queue integrity violation in ${ledgerName}: item count would shrink from ${previousItems.length} to ${nextItems.length}.`
    );
  }

  const nextById = new Map<string, T>();
  for (const item of nextItems) {
    nextById.set(getId(item), item);
  }

  for (const prev of previousItems) {
    const id = getId(prev);
    const next = nextById.get(id);
    if (!next) {
      throw new AdditiveQueueIntegrityError(
        `Additive queue integrity violation in ${ledgerName}: existing entry "${id}" was dropped.`
      );
    }
    if (isClosedStatus(prev)) {
      const prevStatus = getStatus(prev);
      const nextStatus = getStatus(next);
      if (nextStatus !== prevStatus) {
        throw new AdditiveQueueIntegrityError(
          `Additive queue integrity violation in ${ledgerName}: closed entry "${id}" status changed from "${prevStatus}" to "${nextStatus}".`
        );
      }
      if (getClosedSignature) {
        const prevSig = getClosedSignature(prev);
        const nextSig = getClosedSignature(next);
        if (prevSig !== nextSig) {
          throw new AdditiveQueueIntegrityError(
            `Additive queue integrity violation in ${ledgerName}: closed entry "${id}" provenance metadata was modified.`
          );
        }
      }
    }
  }
}

export type BridgeQuarantineCategory =
  | 'parse-error'
  | 'invalid-envelope'
  | 'malformed'
  | 'privacy-leak'
  | 'opsec-leak'
  | 'low-signal-stub'
  | 'unverified-claim'
  | 'synthetic-control'
  | 'non-generalizable';

export interface BridgeQuarantineEntry {
  quarantineId: string;
  recordedAt: string;
  lane: 'gap' | 'fp' | 'weldbench' | 'packet';
  file: string;
  itemId?: string;
  category: BridgeQuarantineCategory;
  reason: string;
  contentSha256?: string;
}

export interface BridgeQuarantineLedger {
  schemaVersion: typeof BRIDGE_QUARANTINE_SCHEMA_VERSION;
  updatedAt: string;
  entries: BridgeQuarantineEntry[];
}

export function buildBridgeQuarantineEntry(input: {
  recordedAt: string;
  lane: 'gap' | 'fp' | 'weldbench' | 'packet';
  file: string;
  itemId?: string;
  category: BridgeQuarantineCategory;
  reason: string;
  contentSha256?: string;
}): BridgeQuarantineEntry {
  const safeFile = scrubOpSecAndPrivacyText(path.basename(input.file || 'unknown.json')).slice(0, 160);
  const rawItemId = input.itemId ? input.itemId.trim() : '';
  const safeItemId =
    rawItemId && SAFE_EXCHANGE_ID_RE.test(rawItemId) && !detectOpSecOrPrivacyLeak({ id: rawItemId })
      ? rawItemId
      : undefined;
  const safeReason = scrubOpSecAndPrivacyText(input.reason).slice(0, 400);
  const digest = crypto
    .createHash('sha256')
    .update(
      [
        input.lane,
        safeFile,
        safeItemId ?? '',
        input.category,
        safeReason,
        input.contentSha256 ?? ''
      ].join('::')
    )
    .digest('hex')
    .slice(0, 16);

  return {
    quarantineId: `q-${digest}`,
    recordedAt: input.recordedAt,
    lane: input.lane,
    file: safeFile,
    ...(safeItemId ? { itemId: safeItemId } : {}),
    category: input.category,
    reason: safeReason,
    ...(input.contentSha256 ? { contentSha256: input.contentSha256 } : {})
  };
}

export function loadBridgeQuarantineLedger(exchangeDir: string): BridgeQuarantineLedger {
  const quarantinePath = path.join(exchangeDir, BRIDGE_QUARANTINE_FILE);
  if (!fs.existsSync(quarantinePath)) {
    return {
      schemaVersion: BRIDGE_QUARANTINE_SCHEMA_VERSION,
      updatedAt: new Date(0).toISOString(),
      entries: []
    };
  }
  const raw = fs.readFileSync(quarantinePath, 'utf8');
  const parsed = JSON.parse(raw) as unknown;
  if (
    !parsed ||
    typeof parsed !== 'object' ||
    Array.isArray(parsed) ||
    (parsed as Partial<BridgeQuarantineLedger>).schemaVersion !== BRIDGE_QUARANTINE_SCHEMA_VERSION ||
    !Array.isArray((parsed as Partial<BridgeQuarantineLedger>).entries)
  ) {
    throw new Error(`Corrupted bridge quarantine ledger at "${quarantinePath}".`);
  }
  return {
    schemaVersion: BRIDGE_QUARANTINE_SCHEMA_VERSION,
    updatedAt:
      typeof (parsed as Partial<BridgeQuarantineLedger>).updatedAt === 'string'
        ? (parsed as BridgeQuarantineLedger).updatedAt
        : new Date(0).toISOString(),
    entries: [...(parsed as BridgeQuarantineLedger).entries]
  };
}

export function appendBridgeQuarantineEntries(
  exchangeDir: string,
  newEntries: readonly BridgeQuarantineEntry[],
  nowIso: string
): { quarantinePath: string; addedCount: number; totalCount: number } {
  const quarantinePath = path.join(exchangeDir, BRIDGE_QUARANTINE_FILE);
  const existing = loadBridgeQuarantineLedger(exchangeDir);
  const byId = new Map<string, BridgeQuarantineEntry>();
  for (const entry of existing.entries) {
    if (entry?.quarantineId) {
      byId.set(entry.quarantineId, entry);
    }
  }
  let addedCount = 0;
  for (const entry of newEntries) {
    if (!byId.has(entry.quarantineId)) {
      byId.set(entry.quarantineId, entry);
      addedCount += 1;
    }
  }
  const nextEntries = [...byId.values()].sort((a, b) =>
    a.quarantineId.localeCompare(b.quarantineId)
  );
  assertAdditiveQueueIntegrity({
    ledgerName: BRIDGE_QUARANTINE_FILE,
    previousItems: existing.entries,
    nextItems: nextEntries,
    getId: (e) => e.quarantineId,
    isClosedStatus: () => false,
    getStatus: () => 'quarantined'
  });

  if (addedCount > 0 || (newEntries.length > 0 && !fs.existsSync(quarantinePath))) {
    const nextLedger: BridgeQuarantineLedger = {
      schemaVersion: BRIDGE_QUARANTINE_SCHEMA_VERSION,
      updatedAt: nowIso,
      entries: nextEntries
    };
    fs.mkdirSync(exchangeDir, { recursive: true });
    const tmpPath = `${quarantinePath}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2)}.tmp`;
    try {
      fs.writeFileSync(tmpPath, `${JSON.stringify(nextLedger, null, 2)}\n`, 'utf8');
      fs.renameSync(tmpPath, quarantinePath);
    } catch (err) {
      try {
        if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
      } catch {
        // ignore cleanup failure
      }
      throw err;
    }
  }

  return {
    quarantinePath,
    addedCount,
    totalCount: nextEntries.length
  };
}

export const BRIDGE_SYNC_LOCK_FILE = '.bridge-sync.lock';

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  if (pid === process.pid) return true;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    return code === 'EPERM';
  }
}

/**
 * Serializes concurrent in-process and cross-process writes to an `audit-exchange/`
 * directory using an atomic `O_EXCL` lockfile with stale-PID recovery.
 */
export async function withExchangeDirLock<T>(
  exchangeDir: string,
  fn: () => Promise<T> | T,
  options?: { timeoutMs?: number; staleMs?: number }
): Promise<T> {
  fs.mkdirSync(exchangeDir, { recursive: true });
  const lockPath = path.join(exchangeDir, BRIDGE_SYNC_LOCK_FILE);
  const timeoutMs = options?.timeoutMs ?? 20_000;
  const staleMs = options?.staleMs ?? 120_000;
  const token = `${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}`;
  const deadline = Date.now() + timeoutMs;

  let acquired = false;
  while (!acquired) {
    try {
      const fd = fs.openSync(lockPath, 'wx');
      try {
        fs.writeFileSync(
          fd,
          JSON.stringify({ pid: process.pid, token, acquiredAt: new Date().toISOString() }),
          'utf8'
        );
      } finally {
        fs.closeSync(fd);
      }
      acquired = true;
      break;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code !== 'EEXIST') {
        throw err;
      }
      // Check if an existing lockfile is stale (dead PID or expired TTL)
      try {
        const stat = fs.statSync(lockPath);
        const ageMs = Date.now() - stat.mtimeMs;
        let isStale = ageMs > staleMs;
        if (!isStale && ageMs > 250) {
          const raw = fs.readFileSync(lockPath, 'utf8');
          const parsed = JSON.parse(raw) as { pid?: unknown };
          if (typeof parsed.pid === 'number' && !isPidAlive(parsed.pid)) {
            isStale = true;
          }
        }
        if (isStale) {
          try {
            fs.unlinkSync(lockPath);
          } catch {
            // Another waiter may have already unlinked it
          }
          continue;
        }
      } catch {
        // Lockfile disappeared or mid-write; retry briefly
      }

      if (Date.now() >= deadline) {
        throw new Error(
          `Timed out after ${timeoutMs}ms waiting for audit-exchange lock "${BRIDGE_SYNC_LOCK_FILE}".`
        );
      }
      const delayMs = 15 + Math.floor(Math.random() * 35);
      await new Promise((resolve) => setTimeout(resolve, delayMs));
    }
  }

  try {
    return await fn();
  } finally {
    try {
      const raw = fs.readFileSync(lockPath, 'utf8');
      const parsed = JSON.parse(raw) as { token?: string };
      if (parsed.token === token) {
        fs.unlinkSync(lockPath);
      }
    } catch {
      // Lockfile already cleaned up
    }
  }
}
