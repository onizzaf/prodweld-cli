/**
 * Shared, strictly zero-node:* RFC 9309 + 18-Bot AI Crawler Access Matrix engine.
 * Safe for Node CLI, browser bundles, and Cloudflare Workers (explicit P7 allowlist).
 *
 * Strictly separates Live Search / Retrieval / Citation bots (9) from
 * Model Training / Bulk Scraping bots (9) so intentional training opt-outs
 * are NEVER penalized as failures.
 */

import { stripHtmlCommentsPreserveLines } from './cspPolicyAnalyzer.js';

export const ROBOTS_TXT_MAX_BYTES = 65_536;
const MAX_PATTERN_LENGTH = 256;

export type AiCrawlerTier = 'live-search' | 'model-training';
export type AiCrawlerKind = 'crawler' | 'user-fetcher' | 'control-token';

export interface AiCrawlerSpec {
  id: string;
  userAgent: string;
  vendor: string;
  tier: AiCrawlerTier;
  kind: AiCrawlerKind;
  purpose: string;
  honorsRobotsNote: string;
}

export const AI_CRAWLER_REGISTRY: readonly AiCrawlerSpec[] = [
  // Live Search, Retrieval & Citation (9)
  {
    id: 'oai-searchbot',
    userAgent: 'OAI-SearchBot',
    vendor: 'OpenAI',
    tier: 'live-search',
    kind: 'crawler',
    purpose: 'ChatGPT Search indexing & live citations',
    honorsRobotsNote: 'Honored'
  },
  {
    id: 'chatgpt-user',
    userAgent: 'ChatGPT-User',
    vendor: 'OpenAI',
    tier: 'live-search',
    kind: 'user-fetcher',
    purpose: 'User-prompted live link fetches in ChatGPT',
    honorsRobotsNote: 'User-triggered (may bypass robots.txt)'
  },
  {
    id: 'claude-searchbot',
    userAgent: 'Claude-SearchBot',
    vendor: 'Anthropic',
    tier: 'live-search',
    kind: 'crawler',
    purpose: 'Claude web search indexing & citations',
    honorsRobotsNote: 'Honored'
  },
  {
    id: 'claude-user',
    userAgent: 'Claude-User',
    vendor: 'Anthropic',
    tier: 'live-search',
    kind: 'user-fetcher',
    purpose: 'User-directed Claude web fetches',
    honorsRobotsNote: 'Honored per Anthropic docs'
  },
  {
    id: 'perplexitybot',
    userAgent: 'PerplexityBot',
    vendor: 'Perplexity',
    tier: 'live-search',
    kind: 'crawler',
    purpose: 'Perplexity search index & citations',
    honorsRobotsNote: 'Honored'
  },
  {
    id: 'perplexity-user',
    userAgent: 'Perplexity-User',
    vendor: 'Perplexity',
    tier: 'live-search',
    kind: 'user-fetcher',
    purpose: 'User-prompted Perplexity link fetches',
    honorsRobotsNote: 'User-triggered (may bypass robots.txt)'
  },
  {
    id: 'googlebot',
    userAgent: 'Googlebot',
    vendor: 'Google',
    tier: 'live-search',
    kind: 'crawler',
    purpose: 'Google Search & AI Overviews indexing',
    honorsRobotsNote: 'Honored'
  },
  {
    id: 'bingbot',
    userAgent: 'Bingbot',
    vendor: 'Microsoft',
    tier: 'live-search',
    kind: 'crawler',
    purpose: 'Bing Search & Copilot grounding',
    honorsRobotsNote: 'Honored'
  },
  {
    id: 'applebot',
    userAgent: 'Applebot',
    vendor: 'Apple',
    tier: 'live-search',
    kind: 'crawler',
    purpose: 'Siri, Spotlight & Safari Search',
    honorsRobotsNote: 'Honored'
  },

  // Model Training & Bulk Scraping (9) — intentional opt-out NEVER penalized
  {
    id: 'gptbot',
    userAgent: 'GPTBot',
    vendor: 'OpenAI',
    tier: 'model-training',
    kind: 'crawler',
    purpose: 'OpenAI foundation model training corpus',
    honorsRobotsNote: 'Honored'
  },
  {
    id: 'claudebot',
    userAgent: 'ClaudeBot',
    vendor: 'Anthropic',
    tier: 'model-training',
    kind: 'crawler',
    purpose: 'Anthropic model training corpus',
    honorsRobotsNote: 'Honored'
  },
  {
    id: 'google-extended',
    userAgent: 'Google-Extended',
    vendor: 'Google',
    tier: 'model-training',
    kind: 'control-token',
    purpose: 'Gemini / Vertex AI training opt-out control token',
    honorsRobotsNote: 'Honored (product token, not crawler UA)'
  },
  {
    id: 'meta-externalagent',
    userAgent: 'Meta-ExternalAgent',
    vendor: 'Meta',
    tier: 'model-training',
    kind: 'crawler',
    purpose: 'Meta AI model training & indexing',
    honorsRobotsNote: 'Honored (case-insensitive)'
  },
  {
    id: 'applebot-extended',
    userAgent: 'Applebot-Extended',
    vendor: 'Apple',
    tier: 'model-training',
    kind: 'control-token',
    purpose: 'Apple Intelligence training opt-out control token',
    honorsRobotsNote: 'Honored (product token, not crawler UA)'
  },
  {
    id: 'amazonbot',
    userAgent: 'Amazonbot',
    vendor: 'Amazon',
    tier: 'model-training',
    kind: 'crawler',
    purpose: 'Amazon Alexa / AI indexing & training',
    honorsRobotsNote: 'Honored'
  },
  {
    id: 'bytespider',
    userAgent: 'Bytespider',
    vendor: 'ByteDance',
    tier: 'model-training',
    kind: 'crawler',
    purpose: 'ByteDance LLM training scraper',
    honorsRobotsNote: 'Inconsistent compliance reported'
  },
  {
    id: 'deepseekbot',
    userAgent: 'DeepSeekBot',
    vendor: 'DeepSeek',
    tier: 'model-training',
    kind: 'crawler',
    purpose: 'DeepSeek model training crawler',
    honorsRobotsNote: 'Honored (claimed)'
  },
  {
    id: 'ccbot',
    userAgent: 'CCBot',
    vendor: 'Common Crawl',
    tier: 'model-training',
    kind: 'crawler',
    purpose: 'Open Common Crawl dataset archive',
    honorsRobotsNote: 'Honored'
  }
];

export type AiCrawlerAccessStatus =
  | 'EXPLICITLY_ALLOWED'
  | 'EXPLICITLY_BLOCKED'
  | 'DEFAULT_ALLOWED'
  | 'DEFAULT_BLOCKED'
  | 'CLOUDFLARE_MANAGED_OR_UNKNOWN';

export interface AiCrawlerBotOutcome {
  id: string;
  userAgent: string;
  vendor: string;
  tier: AiCrawlerTier;
  kind: AiCrawlerKind;
  status: AiCrawlerAccessStatus;
  matchedGroup: string | null;
  matchedRule: string | null;
  metaOrHeaderDirective?: string;
  note: string;
}

export interface ContentSignalDirectives {
  search?: 'yes' | 'no';
  aiInput?: 'yes' | 'no';
  aiTrain?: 'yes' | 'no';
  raw: string[];
}

export interface AiCrawlerMatrixReport {
  robotsStatus: number;
  robotsPresent: boolean;
  robotsUrl?: string;
  llmsTxtPresent: boolean;
  llmsTxtLength: number;
  llmsTxtContradiction: boolean;
  llmsTxtContradictedBots: string[];
  blanketDisallowAll: boolean;
  contentSignals: ContentSignalDirectives;
  metaRobotsDirectives: string[];
  xRobotsTagDirectives: string[];
  bots: AiCrawlerBotOutcome[];
  summary: {
    searchAllowed: number;
    searchBlocked: number;
    searchUnknown: number;
    trainingAllowed: number;
    trainingBlocked: number;
    trainingUnknown: number;
    trainingOptOutActive: boolean;
  };
}

export interface AnalyzeAiCrawlerInput {
  robotsStatus: number;
  robotsBody: string;
  robotsHeaders?: Record<string, string>;
  robotsContentType?: string;
  robotsUrl?: string;
  targetPath?: string;
  html?: string;
  mainHeaders?: Record<string, string>;
  llmsTxtStatus?: number;
  llmsTxtBody?: string;
  llmsTxtContentType?: string;
}

interface RobotsRule {
  kind: 'allow' | 'disallow';
  rawPattern: string;
  canonicalPattern: string;
  octetLength: number;
}

interface ParsedRobotsDocument {
  groups: Map<string, RobotsRule[]>;
  crawlDelays: Map<string, number>;
  contentSignals: string[];
}

const UTF8_ENCODER = new TextEncoder();

function isUnreservedAsciiByte(byte: number): boolean {
  return (
    (byte >= 0x41 && byte <= 0x5a) || // A-Z
    (byte >= 0x61 && byte <= 0x7a) || // a-z
    (byte >= 0x30 && byte <= 0x39) || // 0-9
    byte === 0x2d || // -
    byte === 0x2e || // .
    byte === 0x5f || // _
    byte === 0x7e // ~
  );
}

/**
 * RFC 9309 §2.2.2 path/pattern canonicalization (zero node:*).
 * - Decodes unreserved ASCII %XX octets
 * - Normalizes other valid %XX to uppercase hex
 * - Percent-encodes non-ASCII UTF-8 bytes
 */
export function canonicalizeRobotsValue(input: string): string {
  const capped = input.slice(0, MAX_PATTERN_LENGTH);
  let out = '';
  for (let i = 0; i < capped.length; i++) {
    const ch = capped[i]!;
    if (ch === '%' && i + 2 < capped.length) {
      const hex = capped.slice(i + 1, i + 3);
      if (/^[0-9A-Fa-f]{2}$/.test(hex)) {
        const byteVal = Number.parseInt(hex, 16);
        if (isUnreservedAsciiByte(byteVal)) {
          out += String.fromCharCode(byteVal);
        } else {
          out += `%${hex.toUpperCase()}`;
        }
        i += 2;
        continue;
      }
    }
    const code = ch.charCodeAt(0);
    if (code >= 0x20 && code <= 0x7e) {
      out += ch;
    } else {
      // Handle surrogate pairs properly
      const cp = capped.codePointAt(i);
      const slice = cp !== undefined && cp > 0xffff ? capped.slice(i, i + 2) : ch;
      if (slice.length === 2) i++;
      const bytes = UTF8_ENCODER.encode(slice);
      for (const b of bytes) {
        out += `%${b.toString(16).toUpperCase().padStart(2, '0')}`;
      }
    }
  }
  return out;
}

/**
 * ReDoS-safe O(N*M) iterative DP wildcard matcher per RFC 9309 §2.2.2.
 * Supports `*` (0+ chars) and trailing `$` (end-of-path anchor).
 * Patterns without trailing `$` match any prefix of `path`.
 */
export function matchesRobotsPattern(canonicalPath: string, canonicalPattern: string): boolean {
  if (!canonicalPattern) return false;
  const anchored = canonicalPattern.endsWith('$');
  const pat = (anchored ? canonicalPattern.slice(0, -1) : canonicalPattern).slice(
    0,
    MAX_PATTERN_LENGTH
  );
  const pLen = pat.length;
  const sLen = canonicalPath.length;

  // dp[j] = whether pat[0..j-1] matches canonicalPath[0..i-1]
  let dp = new Uint8Array(pLen + 1);
  dp[0] = 1;
  for (let j = 1; j <= pLen; j++) {
    if (pat.charCodeAt(j - 1) === 42 /* '*' */) {
      dp[j] = dp[j - 1]!;
    }
  }
  if (!anchored && dp[pLen] === 1) return true;

  for (let i = 1; i <= sLen; i++) {
    const next = new Uint8Array(pLen + 1);
    const sc = canonicalPath.charCodeAt(i - 1);
    for (let j = 1; j <= pLen; j++) {
      const pc = pat.charCodeAt(j - 1);
      if (pc === 42 /* '*' */) {
        next[j] = dp[j]! | next[j - 1]!;
      } else if (pc === sc) {
        next[j] = dp[j - 1]!;
      }
    }
    dp = next;
    if (!anchored && dp[pLen] === 1) return true;
  }

  return dp[pLen] === 1;
}

function getHeaderCI(headers: Record<string, string> | undefined, name: string): string | undefined {
  if (!headers) return undefined;
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) return v;
  }
  return undefined;
}

function isHtmlLike(body: string, contentType?: string): boolean {
  if (contentType && contentType.toLowerCase().includes('text/html')) return true;
  return /^\s*(?:<!doctype\s+html|<html\b)/i.test(body.slice(0, 512));
}

function parseRobotsTxt(rawBody: string): ParsedRobotsDocument {
  const capped = rawBody.slice(0, ROBOTS_TXT_MAX_BYTES).replace(/^\uFEFF/, '');
  const lines = capped.split(/\r\n|\r|\n/);

  const groups = new Map<string, RobotsRule[]>();
  const crawlDelays = new Map<string, number>();
  const contentSignals: string[] = [];

  let currentAgents: string[] = [];
  let hasSeenNonUaInGroup = false;

  const ensureGroup = (agent: string): RobotsRule[] => {
    let list = groups.get(agent);
    if (!list) {
      list = [];
      groups.set(agent, list);
    }
    return list;
  };

  for (const rawLine of lines) {
    const hashIdx = rawLine.indexOf('#');
    const clean = (hashIdx >= 0 ? rawLine.slice(0, hashIdx) : rawLine).trim();
    if (!clean) continue;

    const colonIdx = clean.indexOf(':');
    if (colonIdx <= 0) continue;

    const field = clean.slice(0, colonIdx).trim().toLowerCase();
    const value = clean.slice(colonIdx + 1).trim();

    if (field === 'user-agent') {
      if (!value) continue;
      if (hasSeenNonUaInGroup) {
        currentAgents = [];
        hasSeenNonUaInGroup = false;
      }
      const agent = value.toLowerCase();
      if (!currentAgents.includes(agent)) {
        currentAgents.push(agent);
      }
      ensureGroup(agent);
      continue;
    }

    if (field === 'content-signal') {
      if (value) contentSignals.push(value);
      // Content-signal can sit inside a group without breaking group rules, and is NOT a Disallow.
      if (currentAgents.length > 0) hasSeenNonUaInGroup = true;
      continue;
    }

    if (currentAgents.length === 0) continue;

    if (field === 'allow' || field === 'disallow') {
      hasSeenNonUaInGroup = true;
      // RFC 9309: empty Disallow or empty Allow matches nothing
      if (!value) continue;
      const canonicalPattern = canonicalizeRobotsValue(value);
      const octetLength = UTF8_ENCODER.encode(canonicalPattern).length;
      const rule: RobotsRule = {
        kind: field,
        rawPattern: value,
        canonicalPattern,
        octetLength
      };
      for (const agent of currentAgents) {
        ensureGroup(agent).push(rule);
      }
    } else if (field === 'crawl-delay') {
      hasSeenNonUaInGroup = true;
      const delay = Number.parseFloat(value);
      if (Number.isFinite(delay) && delay > 0) {
        for (const agent of currentAgents) {
          crawlDelays.set(agent, delay);
        }
      }
    }
  }

  return { groups, crawlDelays, contentSignals };
}

function parseContentSignalDirectives(rawValues: readonly string[]): ContentSignalDirectives {
  const out: ContentSignalDirectives = { raw: [] };
  const seen = new Set<string>();

  for (const raw of rawValues) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      out.raw.push(trimmed);
    }
    for (const part of trimmed.split(/[;,]/)) {
      const m = /^\s*(search|ai-input|ai-train)\s*=\s*(yes|no)\s*$/i.exec(part);
      if (!m || !m[1] || !m[2]) continue;
      const key = m[1].toLowerCase();
      const val = m[2].toLowerCase() as 'yes' | 'no';
      if (key === 'search') out.search = val;
      else if (key === 'ai-input') out.aiInput = val;
      else if (key === 'ai-train') out.aiTrain = val;
    }
  }

  return out;
}

interface RobotsMetaSignals {
  globalDirectives: string[];
  perBotDirectives: Map<string, string[]>;
}

function extractMetaRobotsSignals(html?: string): RobotsMetaSignals {
  const globalDirectives = new Set<string>();
  const perBotDirectives = new Map<string, Set<string>>();
  if (!html) return { globalDirectives: [], perBotDirectives: new Map() };

  const stripped = stripHtmlCommentsPreserveLines(html);
  for (const m of stripped.matchAll(/<meta\b([^>]*)>/gi)) {
    const attrs = m[1] ?? '';
    const nameMatch = /(?:^|[\s/])name\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i.exec(attrs);
    const contentMatch = /(?:^|[\s/])content\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i.exec(attrs);
    const name = (nameMatch?.[1] ?? nameMatch?.[2] ?? nameMatch?.[3] ?? '').trim().toLowerCase();
    const content = (contentMatch?.[1] ?? contentMatch?.[2] ?? contentMatch?.[3] ?? '').trim();
    if (!name || !content) continue;

    const tokens = content
      .split(/[,\s]+/)
      .map((t) => t.trim().toLowerCase())
      .filter((t) => t === 'noindex' || t === 'none' || t === 'noai' || t === 'noimageai');
    if (tokens.length === 0) continue;

    if (name === 'robots') {
      for (const tok of tokens) globalDirectives.add(tok);
    } else {
      const set = perBotDirectives.get(name) ?? new Set<string>();
      for (const tok of tokens) set.add(tok);
      perBotDirectives.set(name, set);
    }
  }

  const perBotMap = new Map<string, string[]>();
  for (const [k, v] of perBotDirectives.entries()) {
    perBotMap.set(k, [...v]);
  }
  return { globalDirectives: [...globalDirectives], perBotDirectives: perBotMap };
}

function extractXRobotsTagSignals(headers?: Record<string, string>): RobotsMetaSignals {
  const raw = getHeaderCI(headers, 'x-robots-tag');
  if (!raw || !raw.trim()) return { globalDirectives: [], perBotDirectives: new Map() };

  const globalDirectives = new Set<string>();
  const perBotDirectives = new Map<string, Set<string>>();

  for (const headerLine of raw.split(/\r?\n/)) {
    let activeBot: string | null = null;
    for (const segment of headerLine.split(',')) {
      const trimmed = segment.trim();
      if (!trimmed) continue;
      const colonIdx = trimmed.indexOf(':');
      let directiveStr = trimmed;
      if (colonIdx > 0) {
        const prefix = trimmed.slice(0, colonIdx).trim().toLowerCase();
        if (
          /^[a-z0-9_-]+$/.test(prefix) &&
          prefix !== 'unavailable_after' &&
          prefix !== 'max-snippet' &&
          prefix !== 'max-image-preview' &&
          prefix !== 'max-video-preview'
        ) {
          activeBot = prefix;
          directiveStr = trimmed.slice(colonIdx + 1).trim();
        }
      }
      const tokens = directiveStr
        .split(/\s+/)
        .map((t) => t.trim().toLowerCase())
        .filter((t) => t === 'noindex' || t === 'none' || t === 'noai' || t === 'noimageai');
      for (const tok of tokens) {
        if (activeBot) {
          const set = perBotDirectives.get(activeBot) ?? new Set<string>();
          set.add(tok);
          perBotDirectives.set(activeBot, set);
        } else {
          globalDirectives.add(tok);
        }
      }
    }
  }

  const perBotMap = new Map<string, string[]>();
  for (const [k, v] of perBotDirectives.entries()) {
    perBotMap.set(k, [...v]);
  }
  return { globalDirectives: [...globalDirectives], perBotDirectives: perBotMap };
}

function evaluateRulesForPath(
  rules: readonly RobotsRule[],
  canonicalPath: string
): { allowed: boolean; matchedRule: string | null } {
  let bestMatch: RobotsRule | null = null;

  for (const rule of rules) {
    if (!matchesRobotsPattern(canonicalPath, rule.canonicalPattern)) continue;
    if (!bestMatch) {
      bestMatch = rule;
      continue;
    }
    if (rule.octetLength > bestMatch.octetLength) {
      bestMatch = rule;
    } else if (rule.octetLength === bestMatch.octetLength && rule.kind === 'allow' && bestMatch.kind === 'disallow') {
      // RFC 9309 §2.2.2: Allow wins exact octet-length ties
      bestMatch = rule;
    }
  }

  if (!bestMatch) {
    return { allowed: true, matchedRule: null };
  }
  return {
    allowed: bestMatch.kind === 'allow',
    matchedRule: `${bestMatch.kind === 'allow' ? 'Allow' : 'Disallow'}: ${bestMatch.rawPattern}`
  };
}

export interface RobotsAgentEvaluation {
  allowed: boolean;
  matchedRule: string | null;
  crawlDelaySec?: number;
}

/**
 * Evaluates whether a given user-agent is allowed to fetch `targetPath` per RFC 9309,
 * matching the exact agent group first and falling back to `*`. Also returns any positive
 * `Crawl-delay` value declared in the matched group.
 */
export function evaluateRobotsTxtForAgent(
  robotsBody: string,
  userAgent: string,
  targetPath = '/'
): RobotsAgentEvaluation {
  if (!robotsBody || !robotsBody.trim()) {
    return { allowed: true, matchedRule: null };
  }
  const parsed = parseRobotsTxt(robotsBody);
  const agentKey = userAgent.trim().toLowerCase();
  const matchedKey = parsed.groups.has(agentKey)
    ? agentKey
    : parsed.groups.has('*')
      ? '*'
      : undefined;
  if (!matchedKey) {
    return { allowed: true, matchedRule: null };
  }
  const rules = parsed.groups.get(matchedKey) ?? [];
  const canonicalPath = canonicalizeRobotsValue(targetPath || '/');
  const outcome = evaluateRulesForPath(rules, canonicalPath);
  const crawlDelaySec = parsed.crawlDelays.get(matchedKey) ?? parsed.crawlDelays.get('*');
  return {
    allowed: outcome.allowed,
    matchedRule: outcome.matchedRule,
    ...(crawlDelaySec !== undefined ? { crawlDelaySec } : {})
  };
}

/**
 * Evaluates full 18-bot AI Crawler Access Matrix from `/robots.txt`, `/llms.txt`,
 * HTML `<meta name="robots">`, HTTP `X-Robots-Tag`, and Cloudflare `Content-Signal`.
 */
export function analyzeAiCrawlerAccess(input: AnalyzeAiCrawlerInput): AiCrawlerMatrixReport {
  const canonicalPath = canonicalizeRobotsValue(input.targetPath ?? '/');
  const robotsCfMitigated = Boolean(getHeaderCI(input.robotsHeaders, 'cf-mitigated'));
  const mainCfMitigated = Boolean(getHeaderCI(input.mainHeaders, 'cf-mitigated'));
  const robotsIsHtml = isHtmlLike(input.robotsBody, input.robotsContentType);
  const robotsChallenge =
    robotsCfMitigated ||
    mainCfMitigated ||
    ((input.robotsStatus === 403 || input.robotsStatus === 503) &&
      (robotsIsHtml || /cloudflare|just a moment|attention required/i.test(input.robotsBody))) ||
    input.robotsStatus === 429 ||
    input.robotsStatus >= 500 ||
    input.robotsStatus === 0;

  const robotsValid = input.robotsStatus === 200 && !robotsIsHtml && !robotsChallenge;
  const parsed = robotsValid ? parseRobotsTxt(input.robotsBody) : { groups: new Map(), contentSignals: [] };

  const httpContentSignal = getHeaderCI(input.mainHeaders, 'content-signal');
  const robotsContentSignal = getHeaderCI(input.robotsHeaders, 'content-signal');
  const contentSignals = parseContentSignalDirectives([
    ...parsed.contentSignals,
    ...(robotsContentSignal ? [robotsContentSignal] : []),
    ...(httpContentSignal ? [httpContentSignal] : [])
  ]);

  const metaSignals = extractMetaRobotsSignals(input.html);
  const xRobotsSignals = extractXRobotsTagSignals(input.mainHeaders);

  const llmsIsHtml = isHtmlLike(input.llmsTxtBody ?? '', input.llmsTxtContentType);
  const llmsTrimmed = (input.llmsTxtBody ?? '').trim();
  const llmsTxtPresent =
    input.llmsTxtStatus === 200 && !llmsIsHtml && llmsTrimmed.length >= 20;

  const wildcardRules = parsed.groups.get('*');
  const wildcardEval = wildcardRules ? evaluateRulesForPath(wildcardRules, canonicalPath) : null;
  const blanketDisallowAll = Boolean(robotsValid && wildcardEval && !wildcardEval.allowed);

  const bots: AiCrawlerBotOutcome[] = AI_CRAWLER_REGISTRY.map((spec) => {
    const lowerUa = spec.userAgent.toLowerCase();
    const botMetaTokens = [
      ...metaSignals.globalDirectives,
      ...(metaSignals.perBotDirectives.get(lowerUa) ?? []),
      ...xRobotsSignals.globalDirectives,
      ...(xRobotsSignals.perBotDirectives.get(lowerUa) ?? [])
    ];
    const uniqueMetaTokens = [...new Set(botMetaTokens)];
    const metaBlocksSearch =
      spec.tier === 'live-search' &&
      (uniqueMetaTokens.includes('noindex') || uniqueMetaTokens.includes('none'));
    const metaBlocksTraining =
      spec.tier === 'model-training' &&
      (uniqueMetaTokens.includes('noai') ||
        uniqueMetaTokens.includes('noimageai') ||
        uniqueMetaTokens.includes('none'));
    const metaDirectiveSummary = uniqueMetaTokens.length > 0 ? uniqueMetaTokens.join(', ') : undefined;

    if (robotsChallenge) {
      return {
        id: spec.id,
        userAgent: spec.userAgent,
        vendor: spec.vendor,
        tier: spec.tier,
        kind: spec.kind,
        status: 'CLOUDFLARE_MANAGED_OR_UNKNOWN',
        matchedGroup: null,
        matchedRule: null,
        ...(metaDirectiveSummary ? { metaOrHeaderDirective: metaDirectiveSummary } : {}),
        note: 'robots.txt returned challenge / 429 / 5xx or unreachable — access state managed at edge or unknown.'
      };
    }

    if (!robotsValid) {
      // RFC 9309 §2.3: 404 or non-challenge 4xx implies default allow
      const blockedByMeta = metaBlocksSearch || metaBlocksTraining;
      return {
        id: spec.id,
        userAgent: spec.userAgent,
        vendor: spec.vendor,
        tier: spec.tier,
        kind: spec.kind,
        status: blockedByMeta ? 'EXPLICITLY_BLOCKED' : 'DEFAULT_ALLOWED',
        matchedGroup: null,
        matchedRule: null,
        ...(metaDirectiveSummary ? { metaOrHeaderDirective: metaDirectiveSummary } : {}),
        note: blockedByMeta
          ? `Restricted via page meta/header directive (${metaDirectiveSummary}).`
          : 'No robots.txt restrictions found (RFC 9309 §2.3 default allow).'
      };
    }

    // RFC 9309 §2.2.1: specific <bot> group overrides `*` with zero inheritance
    const specificRules = parsed.groups.get(lowerUa);
    if (specificRules !== undefined) {
      const ev = evaluateRulesForPath(specificRules, canonicalPath);
      if (!ev.allowed) {
        return {
          id: spec.id,
          userAgent: spec.userAgent,
          vendor: spec.vendor,
          tier: spec.tier,
          kind: spec.kind,
          status: 'EXPLICITLY_BLOCKED',
          matchedGroup: spec.userAgent,
          matchedRule: ev.matchedRule,
          ...(metaDirectiveSummary ? { metaOrHeaderDirective: metaDirectiveSummary } : {}),
          note:
            spec.tier === 'model-training'
              ? 'Training opt-out active (intentional — never penalized).'
              : `Blocked explicitly via User-agent: ${spec.userAgent}.`
        };
      }
      if (metaBlocksSearch || metaBlocksTraining) {
        return {
          id: spec.id,
          userAgent: spec.userAgent,
          vendor: spec.vendor,
          tier: spec.tier,
          kind: spec.kind,
          status: 'EXPLICITLY_BLOCKED',
          matchedGroup: spec.userAgent,
          matchedRule: ev.matchedRule,
          ...(metaDirectiveSummary ? { metaOrHeaderDirective: metaDirectiveSummary } : {}),
          note: `Restricted via meta/X-Robots-Tag (${metaDirectiveSummary}).`
        };
      }
      return {
        id: spec.id,
        userAgent: spec.userAgent,
        vendor: spec.vendor,
        tier: spec.tier,
        kind: spec.kind,
        status: 'EXPLICITLY_ALLOWED',
        matchedGroup: spec.userAgent,
        matchedRule: ev.matchedRule ?? 'Allow (empty Disallow)',
        ...(metaDirectiveSummary ? { metaOrHeaderDirective: metaDirectiveSummary } : {}),
        note: `Explicitly allowed via User-agent: ${spec.userAgent}.`
      };
    }

    // Fall back to wildcard `*` group
    if (wildcardRules !== undefined && wildcardEval) {
      if (!wildcardEval.allowed) {
        return {
          id: spec.id,
          userAgent: spec.userAgent,
          vendor: spec.vendor,
          tier: spec.tier,
          kind: spec.kind,
          status: 'DEFAULT_BLOCKED',
          matchedGroup: '*',
          matchedRule: wildcardEval.matchedRule,
          ...(metaDirectiveSummary ? { metaOrHeaderDirective: metaDirectiveSummary } : {}),
          note: 'Blocked via wildcard User-agent: *.'
        };
      }
      if (metaBlocksSearch || metaBlocksTraining) {
        return {
          id: spec.id,
          userAgent: spec.userAgent,
          vendor: spec.vendor,
          tier: spec.tier,
          kind: spec.kind,
          status: 'EXPLICITLY_BLOCKED',
          matchedGroup: '*',
          matchedRule: wildcardEval.matchedRule,
          ...(metaDirectiveSummary ? { metaOrHeaderDirective: metaDirectiveSummary } : {}),
          note: `Restricted via meta/X-Robots-Tag (${metaDirectiveSummary}).`
        };
      }
      if (spec.tier === 'model-training' && contentSignals.aiTrain === 'no') {
        return {
          id: spec.id,
          userAgent: spec.userAgent,
          vendor: spec.vendor,
          tier: spec.tier,
          kind: spec.kind,
          status: 'EXPLICITLY_BLOCKED',
          matchedGroup: 'Content-Signal',
          matchedRule: 'Content-signal: ai-train=no',
          ...(metaDirectiveSummary ? { metaOrHeaderDirective: metaDirectiveSummary } : {}),
          note: 'Training opt-out active via Content-Signal: ai-train=no (intentional — never penalized).'
        };
      }
      return {
        id: spec.id,
        userAgent: spec.userAgent,
        vendor: spec.vendor,
        tier: spec.tier,
        kind: spec.kind,
        status: 'DEFAULT_ALLOWED',
        matchedGroup: '*',
        matchedRule: wildcardEval.matchedRule ?? 'Allowed via User-agent: *',
        ...(metaDirectiveSummary ? { metaOrHeaderDirective: metaDirectiveSummary } : {}),
        note: 'Allowed via wildcard User-agent: *.'
      };
    }

    // No matching group in robots.txt -> default allowed unless meta/Content-Signal blocks
    if (metaBlocksSearch || metaBlocksTraining) {
      return {
        id: spec.id,
        userAgent: spec.userAgent,
        vendor: spec.vendor,
        tier: spec.tier,
        kind: spec.kind,
        status: 'EXPLICITLY_BLOCKED',
        matchedGroup: null,
        matchedRule: null,
        ...(metaDirectiveSummary ? { metaOrHeaderDirective: metaDirectiveSummary } : {}),
        note: `Restricted via meta/X-Robots-Tag (${metaDirectiveSummary}).`
      };
    }
    if (spec.tier === 'model-training' && contentSignals.aiTrain === 'no') {
      return {
        id: spec.id,
        userAgent: spec.userAgent,
        vendor: spec.vendor,
        tier: spec.tier,
        kind: spec.kind,
        status: 'EXPLICITLY_BLOCKED',
        matchedGroup: 'Content-Signal',
        matchedRule: 'Content-signal: ai-train=no',
        ...(metaDirectiveSummary ? { metaOrHeaderDirective: metaDirectiveSummary } : {}),
        note: 'Training opt-out active via Content-Signal: ai-train=no (intentional — never penalized).'
      };
    }

    return {
      id: spec.id,
      userAgent: spec.userAgent,
      vendor: spec.vendor,
      tier: spec.tier,
      kind: spec.kind,
      status: 'DEFAULT_ALLOWED',
      matchedGroup: null,
      matchedRule: null,
      ...(metaDirectiveSummary ? { metaOrHeaderDirective: metaDirectiveSummary } : {}),
      note: 'No restrictive rule found (default allowed).'
    };
  });

  const searchBots = bots.filter((b) => b.tier === 'live-search');
  const trainingBots = bots.filter((b) => b.tier === 'model-training');

  const isAllowed = (s: AiCrawlerAccessStatus) =>
    s === 'EXPLICITLY_ALLOWED' || s === 'DEFAULT_ALLOWED';
  const isBlocked = (s: AiCrawlerAccessStatus) =>
    s === 'EXPLICITLY_BLOCKED' || s === 'DEFAULT_BLOCKED';

  const summary = {
    searchAllowed: searchBots.filter((b) => isAllowed(b.status)).length,
    searchBlocked: searchBots.filter((b) => isBlocked(b.status)).length,
    searchUnknown: searchBots.filter((b) => b.status === 'CLOUDFLARE_MANAGED_OR_UNKNOWN').length,
    trainingAllowed: trainingBots.filter((b) => isAllowed(b.status)).length,
    trainingBlocked: trainingBots.filter((b) => isBlocked(b.status)).length,
    trainingUnknown: trainingBots.filter((b) => b.status === 'CLOUDFLARE_MANAGED_OR_UNKNOWN').length,
    trainingOptOutActive: trainingBots.some((b) => isBlocked(b.status))
  };

  // Contradiction ONLY when /llms.txt is valid AND live AI Search/Citation crawlers are blocked
  const AI_SEARCH_CITATION_BOTS = new Set(['oai-searchbot', 'claude-searchbot', 'perplexitybot']);
  const llmsTxtContradictedBots = llmsTxtPresent
    ? bots
        .filter((b) => AI_SEARCH_CITATION_BOTS.has(b.id) && isBlocked(b.status))
        .map((b) => b.userAgent)
    : [];

  return {
    robotsStatus: input.robotsStatus,
    robotsPresent: robotsValid,
    ...(input.robotsUrl ? { robotsUrl: input.robotsUrl } : {}),
    llmsTxtPresent,
    llmsTxtLength: llmsTrimmed.length,
    llmsTxtContradiction: llmsTxtContradictedBots.length > 0,
    llmsTxtContradictedBots,
    blanketDisallowAll,
    contentSignals,
    metaRobotsDirectives: metaSignals.globalDirectives,
    xRobotsTagDirectives: xRobotsSignals.globalDirectives,
    bots,
    summary
  };
}
