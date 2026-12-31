import {
  AUDIT_EXCHANGE_SCHEMA_VERSION,
  validateRuleGapProposal,
  type ExchangeSeverity,
  type RuleGapProposal
} from '../exchange/schema.js';
import { sanitizeTextForWeldShield } from '../report/sanitization.js';

export type ExternalRuleFeedSource = 'nuclei-templates' | 'semgrep-rules';

export interface ExternalRuleDiffItem {
  source: ExternalRuleFeedSource;
  rulePath: string;
  ruleId: string;
  title: string;
  severity: ExchangeSeverity;
  frameworkOrSink: string;
  cweId?: string;
  summary: string;
  discoveredAt: string;
}

export interface RuleFeedMineResult {
  mode: 'offline-fixtures' | 'online-github' | 'offline-skipped';
  signals: ExternalRuleDiffItem[];
  proposals: RuleGapProposal[];
  skippedOutOfScopeCount: number;
  warnings: string[];
}

// Scope Guard: strictly keep web/JS/TS/Python/API/GraphQL/CI rules; reject network/appliance/IoT and out-of-lane ecosystem templates.
const IN_SCOPE_RULE_PATH_RE =
  /^(?:javascript|typescript|python|html|dockerfile|yaml\/github|http\/exposures|http\/misconfiguration|http\/vulnerabilities|http\/cves)\//i;
const OUT_OF_SCOPE_APPLIANCE_RE =
  /(?:^|[^a-z0-9])(?:cisco|fortinet|fortios|fortigate|ivanti|paloalto|palo-alto|juniper|mikrotik|vmware|esxi|citrix|netscaler|pulse-secure|sonicwall|sma1000|mitel|micollab|papercut|big-ip|checkpoint|watchguard|barracuda|zyxel|tplink|tp-link|netgear|qnap|synology|hikvision|dahua|solarwinds|moveit|screenconnect|firmware|iot|scada|modbus|snmp|telnet|ssh-banner)(?:$|[^a-z0-9])/i;
const OUT_OF_SCOPE_DOCKER_OR_HTTP_ECOSYSTEM_RE =
  /(?:^|[^a-z0-9])(?:php|php\d+|composer|laravel|symfony|wordpress|wp-content|wp-admin|wp-includes|drupal|joomla|magento|java|jdk|jre|maven|gradle|spring|struts|tomcat|weblogic|jboss|wildfly|ruby|rails|bundler|golang|dotnet|aspnet|asp\.net|csharp|coldfusion|sharepoint|confluence|jira|jenkins)(?:$|[^a-z0-9])/i;
const HTTP_APPLIANCE_HARDWARE_RE = /\b(?:router|camera|printer)\b/i;
const WEB_FRAMEWORK_ROUTER_RE =
  /\b(?:app|react|vue|express|next|nuxt|svelte|angular|hono|koa|fastify|trpc|hash|url|client|page|file|api|tanstack|solid|remix)[-_\s]?router\b/i;
const NON_RULE_YAML_RE =
  /(?:^|\/)(?:metadata|semgrep|config|index)\.ya?ml$|\.test\.ya?ml$/i;
const HOUSEKEEPING_COMMIT_RE =
  /^(?:(?:chore|style|docs|ci|build)(?:\([^)]*\))?:|merge\s+(?:branch|pull\s+request|remote-tracking)\b)/i;
const HOUSEKEEPING_BOT_BULK_RE =
  /\b(?:sign\s+templates?|update\s+epss|bump\b|deps?\b|dependabot|renovate|release\b|changelog|readme|lint|format(?:ting)?|typo|metadata|remove\s+deprecated)\b/i;
const RULE_ADDITION_SIGNAL_RE =
  /\b(?:(?:add(?:ed|ing)?|new|create(?:d)?)\s+(?:[\w.-]+\s+){0,4}(?:rule|rules|template|templates|check|checks|detector)|cve-\d{4}-\d+)\b/i;

function isHousekeepingCommitMessage(commitMessage: string): boolean {
  const headline = commitMessage.split(/\r?\n/)[0]?.trim() ?? '';
  if (!HOUSEKEEPING_COMMIT_RE.test(headline)) return false;
  if (/^merge\s+/i.test(headline)) return true;
  if (HOUSEKEEPING_BOT_BULK_RE.test(headline)) return true;
  if (/^chore(?:\([^)]*\))?:/i.test(headline) && RULE_ADDITION_SIGNAL_RE.test(headline)) {
    return false;
  }
  return true;
}

function isWebJsApiRuleInScope(rulePath: string, title: string): boolean {
  if (NON_RULE_YAML_RE.test(rulePath)) return false;
  if (!IN_SCOPE_RULE_PATH_RE.test(rulePath)) return false;
  const combined = `${rulePath} ${title}`;
  if (OUT_OF_SCOPE_APPLIANCE_RE.test(combined)) return false;
  if (/^(?:dockerfile|http)\//i.test(rulePath) && OUT_OF_SCOPE_DOCKER_OR_HTTP_ECOSYSTEM_RE.test(combined)) {
    return false;
  }
  // Hardware terms ("router"/"camera"/"printer") are appliance templates under http/* (Nuclei),
  // whereas under JS/TS/Python SAST rules "router" refers to web framework routers (Next.js App Router, Express Router).
  if (
    /^http\//i.test(rulePath) &&
    HTTP_APPLIANCE_HARDWARE_RE.test(combined) &&
    !WEB_FRAMEWORK_ROUTER_RE.test(combined)
  ) {
    return false;
  }
  return true;
}

const SINK_CLASSIFIERS: ReadonlyArray<{ re: RegExp; sink: string }> = [
  { re: /(?:^|[^a-z0-9])(?:nextjs|next-js)(?:$|[^a-z0-9])/i, sink: 'nextjs::server-route' },
  { re: /(?:^|[^a-z0-9])hono(?:$|[^a-z0-9])/i, sink: 'hono::middleware' },
  { re: /(?:^|[^a-z0-9])graphql(?:$|[^a-z0-9])/i, sink: 'graphql::query-layer' },
  { re: /(?:^|[^a-z0-9])(?:github|workflow|workflows)(?:$|[^a-z0-9])/i, sink: 'github-actions::workflow' },
  {
    re: /(?:^|[^a-z0-9])(?:dockerfile|container|containers)(?:$|[^a-z0-9])/i,
    sink: 'dockerfile::container-hardening'
  },
  { re: /(?:^|[^a-z0-9])(?:prisma|drizzle|sqli|sql|sequelize|typeorm)(?:$|[^a-z0-9])/i, sink: 'orm::raw-query' },
  { re: /(?:^|[^a-z0-9])(?:jwt|oauth|auth-bypass)(?:$|[^a-z0-9])/i, sink: 'auth::token-verify' },
  {
    re: /(?:^|[^a-z0-9])(?:cryptography|crypto|pycryptodome|tls|ssl|cipher|dsa|rsa|ecdsa|key-size|weak-hash|md5|sha1)(?:$|[^a-z0-9])/i,
    sink: 'crypto::tls-key-strength'
  },
  {
    re: /(?:^|[^a-z0-9])(?:command-injection|shell-injection|subprocess|child-process|exec|execfile|execsync|shell-exec|os-exec)(?:$|[^a-z0-9])/i,
    sink: 'cmd::exec-sink'
  },
  {
    re: /(?:^|[^a-z0-9])(?:path-traversal|directory-traversal|zip-slip|tar-slip|lfi)(?:$|[^a-z0-9])/i,
    sink: 'fs::path-traversal'
  },
  { re: /(?:^|[^a-z0-9])(?:ssrf|request-forgery)(?:$|[^a-z0-9])/i, sink: 'http::outbound-fetch' },
  { re: /(?:^|[^a-z0-9])cors(?:$|[^a-z0-9])/i, sink: 'http::cors-header' },
  { re: /(?:^|[^a-z0-9])(?:open-redirect|redirect)(?:$|[^a-z0-9])/i, sink: 'http::open-redirect' },
  {
    re: /(?:^|[^a-z0-9])(?:deserialize|deserialization|pickle|yaml-load|unsafe-load)(?:$|[^a-z0-9])/i,
    sink: 'deserialize::unsafe-load'
  },
  {
    re: /(?:^|[^a-z0-9])(?:ssti|template-injection|jinja|jinja2|mustache|handlebars|nunjucks)(?:$|[^a-z0-9])/i,
    sink: 'template::ssti-sink'
  },
  { re: /(?:^|[^a-z0-9])(?:cookie|cookies|csrf|samesite)(?:$|[^a-z0-9])/i, sink: 'cookie::session-flag' },
  { re: /(?:^|[^a-z0-9])(?:redos|regex-dos)(?:$|[^a-z0-9])/i, sink: 'regex::redos-pattern' },
  { re: /(?:^|[^a-z0-9])(?:xss|innerhtml|svelte)(?:$|[^a-z0-9])/i, sink: 'dom::html-sink' },
  {
    re: /(?:^|[^a-z0-9])(?:mcp|llm|ai-agent|prompt-injection|prompt-hijack|jailbreak)(?:$|[^a-z0-9])|(?:^|[^a-z0-9])(?:ai|llm|agent|rag|mcp|model)(?:[^a-z0-9]+[\w-]+){0,4}[^a-z0-9]+prompts?(?:$|[^a-z0-9])/i,
    sink: 'ai-agent::tool-sink'
  }
];

function matchFrameworkOrSink(text: string): string | null {
  for (const { re, sink } of SINK_CLASSIFIERS) {
    if (re.test(text)) return sink;
  }
  return null;
}

function inferFrameworkOrSink(rulePath: string, title: string): string {
  return (
    matchFrameworkOrSink(rulePath.toLowerCase()) ??
    matchFrameworkOrSink(title.toLowerCase()) ??
    'web-api::security-pattern'
  );
}

function slugifyRuleToken(raw: string): string {
  return (
    raw
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, '-')
      .replace(/-+/g, '-')
      .replace(/^-+|-+$/g, '') || 'rule'
  );
}

function shortPathHash(input: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16).padStart(8, '0');
}

function deriveRuleFamily(sig: ExternalRuleDiffItem): string {
  const baseFamily = sig.frameworkOrSink.replace(/::/g, '-').toLowerCase();
  if (baseFamily !== 'web-api-security-pattern') {
    return baseFamily;
  }
  const strippedId = sig.ruleId.replace(/^(?:semgrep|nuclei)-/i, '');
  const slug = slugifyRuleToken(strippedId);
  return `web-api-${slug}`.slice(0, 80).replace(/-+$/g, '');
}

function buildDisambiguatedRuleId(sig: ExternalRuleDiffItem, forceHash = false): string {
  const prefix = sig.source === 'nuclei-templates' ? 'nuclei' : 'semgrep';
  const parts = sig.rulePath
    .replace(/\\/g, '/')
    .replace(/\.ya?ml$/i, '')
    .split('/')
    .filter(Boolean);
  const baseName = parts[parts.length - 1] ?? 'rule';
  const contextParts = parts
    .slice(0, -1)
    .filter((seg) => !/^(?:security|audit|correctness|best-practice)$/i.test(seg));
  const combined = [...contextParts, baseName].join('-');
  const fullId = `${prefix}-${slugifyRuleToken(combined)}`;
  if (!forceHash && fullId.length <= 70) {
    return fullId;
  }
  const suffix = shortPathHash(sig.rulePath);
  const head = fullId.slice(0, 70 - suffix.length - 1).replace(/-+$/g, '');
  return `${head}-${suffix}`;
}

function mapGitHubCommitToRuleItem(
  source: ExternalRuleFeedSource,
  filePath: string,
  commitMessage: string,
  committedAt: string
): ExternalRuleDiffItem | null {
  if (!/\.(?:ya?ml)$/i.test(filePath)) return null;
  if (!isWebJsApiRuleInScope(filePath, commitMessage)) return null;
  const baseName = filePath.split('/').pop()?.replace(/\.ya?ml$/i, '') ?? 'rule';
  const slug = slugifyRuleToken(baseName);
  const cweMatch = /\b(CWE-\d+)\b/i.exec(`${filePath} ${commitMessage}`);
  const sev: ExchangeSeverity = /\b(?:critical|rce|sqli|auth[- ]?bypass|injection)\b/i.test(
    `${filePath} ${commitMessage}`
  )
    ? 'P0'
    : /\b(?:high|ssrf|xss|csrf|idor|unpinned|traversal|deserializ)\b/i.test(`${filePath} ${commitMessage}`)
      ? 'P1'
      : 'P2';
  const headline = sanitizeTextForWeldShield(commitMessage.split(/\r?\n/)[0]?.trim() || slug);
  const normHeadline = headline.toLowerCase().replace(/[^a-z0-9]+/g, '-');
  const title = (normHeadline.includes(slug) ? headline : `[${slug}] ${headline}`).slice(0, 140);
  return {
    source,
    rulePath: filePath,
    ruleId: `${source === 'nuclei-templates' ? 'nuclei' : 'semgrep'}-${slug}`,
    title,
    severity: sev,
    frameworkOrSink: inferFrameworkOrSink(filePath, title),
    ...(cweMatch ? { cweId: cweMatch[1]!.toUpperCase() } : {}),
    summary: sanitizeTextForWeldShield(`${source} web/API rule delta (${filePath}): ${title}`).slice(0, 240),
    discoveredAt: committedAt
  };
}

export async function mineExternalRuleFeeds(opts: {
  online?: boolean;
  fixtures?: readonly ExternalRuleDiffItem[];
  fetchFn?: typeof fetch;
  timeoutMs?: number;
  nowIso?: string;
  githubToken?: string;
} = {}): Promise<RuleFeedMineResult> {
  const nowIso = opts.nowIso ?? new Date().toISOString();
  const warnings: string[] = [];
  let skippedOutOfScopeCount = 0;
  let signals: ExternalRuleDiffItem[] = [];
  let mode: RuleFeedMineResult['mode'] = 'offline-skipped';

  if (opts.fixtures) {
    mode = 'offline-fixtures';
    for (const item of opts.fixtures) {
      if (isWebJsApiRuleInScope(item.rulePath, item.title)) {
        signals.push(item);
      } else {
        skippedOutOfScopeCount++;
      }
    }
  } else if (opts.online) {
    mode = 'online-github';
    const fetchFn = opts.fetchFn ?? fetch;
    const timeoutMs = opts.timeoutMs ?? 8_000;
    const token = (opts.githubToken ?? process.env.GITHUB_TOKEN ?? process.env.GH_TOKEN ?? '').trim();
    const githubHeaders: Record<string, string> = {
      Accept: 'application/vnd.github+json',
      'User-Agent': 'ProdWeld-RuleFeedMiner',
      ...(token ? { Authorization: `Bearer ${token}` } : {})
    };
    const repos: ReadonlyArray<{ source: ExternalRuleFeedSource; slug: string }> = [
      { source: 'semgrep-rules', slug: 'semgrep/semgrep-rules' },
      { source: 'nuclei-templates', slug: 'projectdiscovery/nuclei-templates' }
    ];

    for (const repo of repos) {
      try {
        const res = await fetchFn(
          `https://api.github.com/repos/${repo.slug}/commits?per_page=15`,
          {
            method: 'GET',
            headers: githubHeaders,
            signal: AbortSignal.timeout(timeoutMs)
          }
        );
        if (!res.ok) {
          warnings.push(`${repo.slug} commits API returned HTTP ${res.status}`);
          continue;
        }
        const commits = (await res.json()) as Array<{
          sha?: string;
          commit?: { message?: string; author?: { date?: string } };
          files?: Array<{ filename?: string; status?: string }>;
        }>;
        const actionableCommits: typeof commits = [];
        for (const c of Array.isArray(commits) ? commits : []) {
          const msg = c.commit?.message ?? '';
          if (isHousekeepingCommitMessage(msg)) {
            skippedOutOfScopeCount++;
            continue;
          }
          actionableCommits.push(c);
          if (actionableCommits.length >= 5) break;
        }
        for (const c of actionableCommits) {
          const msg = c.commit?.message ?? '';
          const date = c.commit?.author?.date ?? nowIso;
          let files = Array.isArray(c.files) ? c.files : [];
          // GitHub's list-commits endpoint omits `files`; hydrate via single-commit endpoint when sha is present.
          if (files.length === 0 && typeof c.sha === 'string' && c.sha.trim().length > 0) {
            const sha = c.sha.trim();
            try {
              const detailRes = await fetchFn(
                `https://api.github.com/repos/${repo.slug}/commits/${encodeURIComponent(sha)}`,
                {
                  method: 'GET',
                  headers: githubHeaders,
                  signal: AbortSignal.timeout(timeoutMs)
                }
              );
              if (detailRes.ok) {
                const detail = (await detailRes.json()) as {
                  files?: Array<{ filename?: string; status?: string }>;
                };
                if (Array.isArray(detail.files)) {
                  files = detail.files;
                }
              } else {
                warnings.push(`${repo.slug} commit ${sha.slice(0, 8)} returned HTTP ${detailRes.status}`);
              }
            } catch (err) {
              warnings.push(
                `${repo.slug} commit ${sha.slice(0, 8)} hydration failed: ${err instanceof Error ? err.message : String(err)}`
              );
            }
          }
          for (const f of files) {
            if (!f.filename || f.status === 'removed') {
              if (f.filename && f.status === 'removed') skippedOutOfScopeCount++;
              continue;
            }
            const mapped = mapGitHubCommitToRuleItem(repo.source, f.filename, msg, date);
            if (mapped) signals.push(mapped);
            else skippedOutOfScopeCount++;
          }
        }
      } catch (err) {
        warnings.push(`${repo.slug} fetch failed: ${err instanceof Error ? err.message : String(err)}`);
      }
    }
  }

  // Disambiguate colliding ruleIds when distinct rule paths share the same filename
  // (e.g., javascript/express/security/open-redirect.yaml vs python/django/security/open-redirect.yaml),
  // and hash-disambiguate if long nested paths or Unicode slugs still collide after path prefixing.
  const pathsByRuleId = new Map<string, Set<string>>();
  for (const sig of signals) {
    const existingPaths = pathsByRuleId.get(sig.ruleId) ?? new Set<string>();
    existingPaths.add(sig.rulePath);
    pathsByRuleId.set(sig.ruleId, existingPaths);
  }

  const candidateIds = signals.map((sig) => {
    const hasPathCollision = (pathsByRuleId.get(sig.ruleId)?.size ?? 0) > 1;
    return hasPathCollision ? buildDisambiguatedRuleId(sig) : sig.ruleId;
  });
  const pathsByCandidateId = new Map<string, Set<string>>();
  signals.forEach((sig, index) => {
    const candidateId = candidateIds[index]!;
    const existingPaths = pathsByCandidateId.get(candidateId) ?? new Set<string>();
    existingPaths.add(sig.rulePath);
    pathsByCandidateId.set(candidateId, existingPaths);
  });

  const proposals: RuleGapProposal[] = [];
  const seenIds = new Set<string>();
  signals.forEach((sig, index) => {
    const initialId = candidateIds[index]!;
    const stillCollides = (pathsByCandidateId.get(initialId)?.size ?? 0) > 1;
    const effectiveRuleId = stillCollides ? buildDisambiguatedRuleId(sig, true) : initialId;
    const gapId = `gap-feed-${effectiveRuleId}`.slice(0, 80).replace(/-+$/g, '');
    if (seenIds.has(gapId)) return;
    seenIds.add(gapId);
    const effectiveSig: ExternalRuleDiffItem =
      effectiveRuleId === sig.ruleId ? sig : { ...sig, ruleId: effectiveRuleId };
    const candidate: RuleGapProposal = {
      schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
      gapId,
      sourceTool: `prodweld-rule-feed-${sig.source}`,
      discoveredAt: sig.discoveredAt || nowIso,
      ruleFamily: deriveRuleFamily(effectiveSig),
      severity: sig.severity,
      title: sig.title,
      genericPattern: sig.summary,
      whyMissed: `Observed in weekly ${sig.source} web/JS/API rule delta (${sig.frameworkOrSink}).`,
      sanitizedExample: `${sig.frameworkOrSink} -> ${sig.rulePath}`,
      suggestedRuleId: effectiveRuleId,
      status: 'proposed',
      seenCount: 1,
      generalizable: true
    };
    if (validateRuleGapProposal(candidate).ok) {
      proposals.push(candidate);
    }
  });

  return {
    mode,
    signals,
    proposals,
    skippedOutOfScopeCount,
    warnings
  };
}
