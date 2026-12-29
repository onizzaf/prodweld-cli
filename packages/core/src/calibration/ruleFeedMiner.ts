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

// Scope Guard: strictly keep web/JS/TS/Python/API/GraphQL/CI rules; reject network/appliance/IoT templates.
const IN_SCOPE_RULE_PATH_RE =
  /^(?:javascript|typescript|python|html|dockerfile|yaml\/github|http\/exposures|http\/misconfiguration|http\/vulnerabilities|http\/cves)\//i;
const OUT_OF_SCOPE_APPLIANCE_RE =
  /\b(?:cisco|fortinet|ivanti|paloalto|juniper|mikrotik|vmware|esxi|citrix|netscaler|pulse-secure|sonicwall|router|firmware|iot|camera|printer|scada|modbus|snmp|telnet|ssh-banner)\b/i;

function isWebJsApiRuleInScope(rulePath: string, title: string): boolean {
  if (!IN_SCOPE_RULE_PATH_RE.test(rulePath)) return false;
  if (OUT_OF_SCOPE_APPLIANCE_RE.test(`${rulePath} ${title}`)) return false;
  return true;
}

function inferFrameworkOrSink(rulePath: string, title: string): string {
  const combined = `${rulePath} ${title}`.toLowerCase();
  if (combined.includes('nextjs') || combined.includes('next-js')) return 'nextjs::server-route';
  if (combined.includes('hono')) return 'hono::middleware';
  if (combined.includes('graphql')) return 'graphql::query-layer';
  if (combined.includes('github') || combined.includes('workflow')) return 'github-actions::workflow';
  if (combined.includes('prisma') || combined.includes('drizzle') || combined.includes('sql')) return 'orm::raw-query';
  if (combined.includes('jwt') || combined.includes('oauth')) return 'auth::token-verify';
  if (combined.includes('ssrf')) return 'http::outbound-fetch';
  if (combined.includes('cors')) return 'http::cors-header';
  if (combined.includes('xss') || combined.includes('innerhtml') || combined.includes('svelte')) return 'dom::html-sink';
  if (combined.includes('mcp') || combined.includes('llm') || combined.includes('prompt')) return 'ai-agent::tool-sink';
  return 'web-api::security-pattern';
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
  const slug = baseName.toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '') || 'rule';
  const cweMatch = /\b(CWE-\d+)\b/i.exec(`${filePath} ${commitMessage}`);
  const sev: ExchangeSeverity = /\b(?:critical|rce|sqli|auth[- ]?bypass|injection)\b/i.test(commitMessage)
    ? 'P0'
    : /\b(?:high|ssrf|xss|csrf|idor|unpinned)\b/i.test(commitMessage)
      ? 'P1'
      : 'P2';
  const title = sanitizeTextForWeldShield(commitMessage.split(/\r?\n/)[0]?.trim() || slug).slice(0, 140);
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
    const repos: ReadonlyArray<{ source: ExternalRuleFeedSource; slug: string }> = [
      { source: 'semgrep-rules', slug: 'semgrep/semgrep-rules' },
      { source: 'nuclei-templates', slug: 'projectdiscovery/nuclei-templates' }
    ];

    for (const repo of repos) {
      try {
        const res = await fetchFn(
          `https://api.github.com/repos/${repo.slug}/commits?per_page=8`,
          {
            method: 'GET',
            headers: {
              Accept: 'application/vnd.github+json',
              'User-Agent': 'ProdWeld-RuleFeedMiner'
            },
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
          files?: Array<{ filename?: string }>;
        }>;
        for (const c of (Array.isArray(commits) ? commits : []).slice(0, 5)) {
          const msg = c.commit?.message ?? '';
          const date = c.commit?.author?.date ?? nowIso;
          let files = Array.isArray(c.files) ? c.files : [];
          // GitHub's list-commits endpoint omits `files`; hydrate via single-commit endpoint when sha is present.
          if (files.length === 0 && typeof c.sha === 'string' && c.sha.trim().length > 0) {
            try {
              const detailRes = await fetchFn(
                `https://api.github.com/repos/${repo.slug}/commits/${encodeURIComponent(c.sha.trim())}`,
                {
                  method: 'GET',
                  headers: {
                    Accept: 'application/vnd.github+json',
                    'User-Agent': 'ProdWeld-RuleFeedMiner'
                  },
                  signal: AbortSignal.timeout(timeoutMs)
                }
              );
              if (detailRes.ok) {
                const detail = (await detailRes.json()) as { files?: Array<{ filename?: string }> };
                if (Array.isArray(detail.files)) {
                  files = detail.files;
                }
              }
            } catch {
              // ignore individual commit hydration failure
            }
          }
          for (const f of files) {
            if (!f.filename) continue;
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

  const proposals: RuleGapProposal[] = [];
  const seenIds = new Set<string>();
  for (const sig of signals) {
    const gapId = `gap-feed-${sig.ruleId}`.slice(0, 80);
    if (seenIds.has(gapId)) continue;
    seenIds.add(gapId);
    const candidate: RuleGapProposal = {
      schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
      gapId,
      sourceTool: `prodweld-rule-feed-${sig.source}`,
      discoveredAt: sig.discoveredAt || nowIso,
      ruleFamily: sig.frameworkOrSink.replace(/::/g, '-'),
      severity: sig.severity,
      title: sig.title,
      genericPattern: sig.summary,
      whyMissed: `Observed in weekly ${sig.source} web/JS/API rule delta (${sig.frameworkOrSink}).`,
      sanitizedExample: `${sig.frameworkOrSink} -> ${sig.rulePath}`,
      suggestedRuleId: sig.ruleId,
      status: 'proposed',
      seenCount: 1,
      generalizable: true
    };
    if (validateRuleGapProposal(candidate).ok) {
      proposals.push(candidate);
    }
  }

  return {
    mode,
    signals,
    proposals,
    skippedOutOfScopeCount,
    warnings
  };
}
