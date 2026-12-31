import {
  analyzeAiCrawlerAccess,
  ROBOTS_TXT_MAX_BYTES
} from '../../analysis/aiCrawlerMatrix.js';
import { getOrRunOriginProbe } from '../../analysis/urlParseSafe.js';
import type { AuditFinding, ProdWeldUrlAuditor } from '../../types.js';

interface ProbeResult {
  ok: boolean;
  status: number;
  contentType: string;
  headers: Record<string, string>;
  body: string;
}

async function safeProbe(
  targetUrl: string,
  fetchFn: typeof fetch,
  readOnError = false,
  maxBytes = 16000
): Promise<ProbeResult> {
  try {
    const res = await fetchFn(targetUrl, {
      method: 'GET',
      redirect: 'follow',
      signal: AbortSignal.timeout(5000)
    });
    const contentType = (res.headers.get('content-type') ?? '').toLowerCase();
    const headers: Record<string, string> = {};
    res.headers.forEach((v, k) => {
      headers[k.toLowerCase()] = v;
    });
    const text = res.ok || readOnError ? (await res.text()).slice(0, maxBytes) : '';
    return { ok: res.ok, status: res.status, contentType, headers, body: text };
  } catch {
    return { ok: false, status: 0, contentType: '', headers: {}, body: '' };
  }
}

function isHtmlBody(probe: ProbeResult): boolean {
  return probe.contentType.includes('text/html') || /^\s*(?:<!doctype\s+html|<html\b)/i.test(probe.body);
}

export function extractHtmlAssetRefs(html: string): Array<{ kind: 'stylesheet' | 'script'; rawUrl: string }> {
  const refs: Array<{ kind: 'stylesheet' | 'script'; rawUrl: string }> = [];

  for (const m of html.matchAll(/<link\b([^>]+)>/gi)) {
    const attrs = m[1] ?? '';
    const rel = /\brel\s*=\s*["']([^"']+)["']/i.exec(attrs)?.[1]?.toLowerCase() ?? '';
    if (!rel.split(/\s+/).includes('stylesheet')) continue;
    const href = /\bhref\s*=\s*["']([^"']+)["']/i.exec(attrs)?.[1]?.trim();
    if (href) refs.push({ kind: 'stylesheet', rawUrl: href });
  }

  for (const m of html.matchAll(/<script\b([^>]*)>/gi)) {
    const attrs = m[1] ?? '';
    const src = /\bsrc\s*=\s*["']([^"']+)["']/i.exec(attrs)?.[1]?.trim();
    if (src) refs.push({ kind: 'script', rawUrl: src });
  }

  return refs;
}

function isRelativeAssetRef(rawUrl: string): boolean {
  const trimmed = rawUrl.trim();
  if (!trimmed) return false;
  if (trimmed.startsWith('/') || /^https?:\/\//i.test(trimmed) || /^data:/i.test(trimmed)) {
    return false;
  }
  return true;
}

export function createLaunchExposureAuditor(deps?: {
  fetchFn?: typeof fetch;
}): ProdWeldUrlAuditor {
  const fetchFn = deps?.fetchFn ?? fetch;

  return {
    id: 'launch-exposure',
    scope: 'url',
    tier: 'release',
    displayName: 'WeldSeal — Live Exposure, Source Maps, Nested 404, OG & AI-Readiness Auditor',
    description:
      'Signature-checks /.env & /.git/HEAD exposure, public JS source maps, nested 404 asset integrity, Open Graph social cards, robots.txt blocks, and /llms.txt.',
    bugClasses: [
      'exposed-env-or-git',
      'exposed-source-map',
      'missing-social-og',
      'robots-blocks-indexing',
      'missing-llms-txt',
      'llms-txt-robots-contradiction',
      'broken-nested-404-assets',
      'empty-spa-crawl-shell'
    ],
    async run(ctx) {
      const findings: AuditFinding[] = [];
      const skippedBugClasses: string[] = [];
      let checksEvaluated = 0;
      const origin = new URL(ctx.url).origin;
      const isLocalDesktop = ctx.capabilities?.isLocalDesktopApp === true;
      const passiveOnly = ctx.passiveOnly === true;

      if (passiveOnly) {
        skippedBugClasses.push('exposed-env-or-git', 'exposed-source-map');
      } else {
      // 1. /.env exposure (signature-verified non-HTML; origin-wide cached)
      checksEvaluated++;
      const envProbe = await getOrRunOriginProbe(
        ctx.originProbeCache,
        `${origin}::launch-dot-env`,
        () => safeProbe(`${origin}/.env`, fetchFn)
      );
      if (envProbe.ok && !isHtmlBody(envProbe) && /^[A-Z0-9_]{2,}=.+$/m.test(envProbe.body)) {
        findings.push({
          id: 'exposure-dot-env',
          auditorId: 'launch-exposure',
          bugClass: 'exposed-env-or-git',
          severity: 'P0',
          findingScope: 'origin',
          title: 'Live /.env file publicly readable',
          detail: 'A non-HTML /.env file containing key=value entries is publicly served by the web server.',
          evidence: `HTTP ${envProbe.status} ${origin}/.env`,
          url: `${origin}/.env`,
          recommendation: 'Block dotfiles at the host/CDN immediately and rotate every secret stored in that file.'
        });
      }

      // 2. /.git/HEAD exposure (signature-verified non-HTML; origin-wide cached)
      checksEvaluated++;
      const gitProbe = await getOrRunOriginProbe(
        ctx.originProbeCache,
        `${origin}::launch-dot-git`,
        () => safeProbe(`${origin}/.git/HEAD`, fetchFn)
      );
      if (gitProbe.ok && !isHtmlBody(gitProbe) && /^(?:ref:\s*refs\/|[0-9a-f]{40}\b)/i.test(gitProbe.body.trim())) {
        findings.push({
          id: 'exposure-dot-git',
          auditorId: 'launch-exposure',
          bugClass: 'exposed-env-or-git',
          severity: 'P0',
          findingScope: 'origin',
          title: 'Live /.git/HEAD metadata publicly readable',
          detail: 'Exposed .git directories let attackers reconstruct source code and commit history.',
          evidence: `HTTP ${gitProbe.status} ${origin}/.git/HEAD`,
          url: `${origin}/.git/HEAD`,
          recommendation: 'Disable public serving of .git/ immediately and scrub sensitive history.'
        });
      }

      // 3. Exposed JS source maps (up to 5 loaded scripts; cached per mapUrl)
      checksEvaluated++;
      const scriptUrls = [...new Set(
        ctx.telemetry.networkRecords
          .filter((r) => r.resourceType === 'script' && /^https?:\/\//i.test(r.url))
          .map((r) => r.url.split('?')[0]!)
      )].slice(0, 5);
      for (const sUrl of scriptUrls) {
        if (!sUrl.endsWith('.js') && !sUrl.endsWith('.mjs')) continue;
        const mapUrl = `${sUrl}.map`;
        const mapProbe = await getOrRunOriginProbe(
          ctx.originProbeCache,
          `${origin}::launch-sourcemap::${mapUrl}`,
          () => safeProbe(mapUrl, fetchFn)
        );
        if (mapProbe.ok && !isHtmlBody(mapProbe) && /"mappings"\s*:/.test(mapProbe.body) && /"sources"\s*:/.test(mapProbe.body)) {
          findings.push({
            id: `exposure-sourcemap-${encodeURIComponent(mapUrl).slice(0, 48)}`,
            auditorId: 'launch-exposure',
            bugClass: 'exposed-source-map',
            severity: 'P1',
            findingScope: 'origin',
            title: `Public JavaScript source map exposed`,
            detail: 'Production .js.map files reveal original unminified source code, comments, and internal route structures.',
            evidence: `HTTP ${mapProbe.status} ${mapUrl}`,
            url: mapUrl,
            recommendation: 'Disable public sourcemap emission in Vite/Next production builds or restrict .map files to private error trackers.'
          });
        }
      }
      }

      // 4. Open Graph social share meta
      if (isLocalDesktop) {
        skippedBugClasses.push('missing-social-og');
      } else {
        checksEvaluated++;
        const og = await ctx.page.evaluate(() => ({
          hasOgTitle: Boolean(document.querySelector('meta[property="og:title"]')?.getAttribute('content')?.trim()),
          hasOgDesc: Boolean(document.querySelector('meta[property="og:description"]')?.getAttribute('content')?.trim())
        }));
        if (!og.hasOgTitle || !og.hasOgDesc) {
          findings.push({
            id: 'meta-missing-og',
            auditorId: 'launch-exposure',
            bugClass: 'missing-social-og',
            severity: 'P2',
            findingScope: 'route',
            title: 'Missing Open Graph social preview tags (og:title / og:description)',
            detail: 'Links shared on Slack, X, LinkedIn, and Discord look blank or broken without Open Graph metadata.',
            evidence: `og:title=${og.hasOgTitle ? 'present' : 'missing'}, og:description=${og.hasOgDesc ? 'present' : 'missing'}`,
            url: ctx.url,
            recommendation: 'Add <meta property="og:title" content="..." /> and <meta property="og:description" content="..." />.'
          });
        }
      }

      // 5. robots.txt RFC 9309 + 18-Bot AI Crawler Matrix & /llms.txt readiness (origin-wide cached)
      checksEvaluated++;
      const robotsProbe = await getOrRunOriginProbe(
        ctx.originProbeCache,
        `${origin}::launch-robots-txt`,
        () => safeProbe(`${origin}/robots.txt`, fetchFn, true, ROBOTS_TXT_MAX_BYTES)
      );
      const llmsProbe = isLocalDesktop
        ? undefined
        : await getOrRunOriginProbe(
            ctx.originProbeCache,
            `${origin}::launch-llms-txt`,
            () => safeProbe(`${origin}/llms.txt`, fetchFn, false, 32_768)
          );
      const rootHtmlProbe = isLocalDesktop
        ? undefined
        : await getOrRunOriginProbe(
            ctx.originProbeCache,
            `${origin}::launch-route-html::${ctx.url}`,
            () => safeProbe(ctx.url, fetchFn)
          );

      const aiCrawlerMatrix = analyzeAiCrawlerAccess({
        robotsStatus: robotsProbe.status,
        robotsBody: robotsProbe.body,
        robotsHeaders: robotsProbe.headers,
        robotsContentType: robotsProbe.contentType,
        robotsUrl: `${origin}/robots.txt`,
        targetPath: '/',
        html: rootHtmlProbe?.ok && isHtmlBody(rootHtmlProbe) ? rootHtmlProbe.body : undefined,
        mainHeaders: ctx.telemetry.mainHeaders,
        llmsTxtStatus: llmsProbe?.status,
        llmsTxtBody: llmsProbe?.body,
        llmsTxtContentType: llmsProbe?.contentType
      });

      if (aiCrawlerMatrix.blanketDisallowAll) {
        findings.push({
          id: 'seo-robots-disallow-all',
          auditorId: 'launch-exposure',
          bugClass: 'robots-blocks-indexing',
          severity: 'P1',
          findingScope: 'origin',
          title: 'robots.txt blocks all search engines from indexing the site',
          detail: 'A blanket "User-agent: * / Disallow: /" left over from staging prevents Google and AI search from discovering the product.',
          evidence: `HTTP ${robotsProbe.status} ${origin}/robots.txt enforces blanket Disallow: /`,
          url: `${origin}/robots.txt`,
          recommendation: 'Update robots.txt to "Allow: /" on production while blocking only private API/admin paths.'
        });
      }

      // 6. /llms.txt AI-discoverability advisory + live search-bot contradiction check
      if (isLocalDesktop) {
        skippedBugClasses.push('missing-llms-txt', 'llms-txt-robots-contradiction');
      } else {
        checksEvaluated++;
        if (!aiCrawlerMatrix.llmsTxtPresent) {
          findings.push({
            id: 'geo-missing-llms-txt',
            auditorId: 'launch-exposure',
            bugClass: 'missing-llms-txt',
            severity: 'P2',
            findingScope: 'origin',
            title: 'Missing /llms.txt for AI agent & search readiness',
            detail: 'Adding a concise markdown /llms.txt helps LLM search engines and coding agents accurately summarize your product.',
            evidence: `HTTP ${llmsProbe?.status ?? 0} ${origin}/llms.txt`,
            url: `${origin}/llms.txt`,
            recommendation: 'Publish a concise markdown /llms.txt summarizing your product, pricing, and key URLs.'
          });
        } else if (aiCrawlerMatrix.llmsTxtContradiction) {
          findings.push({
            id: 'geo-llms-txt-robots-contradiction',
            auditorId: 'launch-exposure',
            bugClass: 'llms-txt-robots-contradiction',
            severity: 'P2',
            findingScope: 'origin',
            title: `/llms.txt published but live AI search crawler(s) blocked in robots.txt (${aiCrawlerMatrix.llmsTxtContradictedBots.join(', ')})`,
            detail:
              'Your site publishes /llms.txt to welcome AI assistants, yet robots.txt blocks one or more live AI Search/Citation crawlers (training-bot opt-outs like GPTBot/ClaudeBot are never flagged).',
            evidence: `Blocked live search bots: ${aiCrawlerMatrix.llmsTxtContradictedBots.join(', ')} alongside valid ${origin}/llms.txt`,
            url: `${origin}/robots.txt`,
            recommendation:
              'Explicitly allow live search/citation crawlers (OAI-SearchBot, Claude-SearchBot, PerplexityBot) in robots.txt while keeping any intentional training opt-outs (GPTBot, ClaudeBot, Google-Extended).'
          });
        }
      }

      // 7. Nested 2-segment 404 asset integrity check (/prodweld-probe/nested-404; origin-wide cached)
      if (passiveOnly) {
        skippedBugClasses.push('broken-nested-404-assets');
      } else {
      checksEvaluated++;
      const nested404Url = `${origin}/prodweld-probe/nested-404`;
      const nestedOutcome = await getOrRunOriginProbe(
        ctx.originProbeCache,
        `${origin}::launch-nested-404`,
        async () => {
          const nestedProbe = await safeProbe(nested404Url, fetchFn, true);
          if (nestedProbe.status !== 404 || !isHtmlBody(nestedProbe)) {
            return { relativeRefs: [] as string[], failedRefs: [] as string[] };
          }
          const assetRefs = extractHtmlAssetRefs(nestedProbe.body);
          const relativeRefs: string[] = [];
          const failedRefs: string[] = [];

          for (const ref of assetRefs) {
            if (isRelativeAssetRef(ref.rawUrl)) {
              relativeRefs.push(`${ref.kind}: ${ref.rawUrl}`);
            }
            try {
              const resolved = new URL(ref.rawUrl, nested404Url).href;
              const assetProbe = await safeProbe(resolved, fetchFn);
              if (!assetProbe.ok || isHtmlBody(assetProbe)) {
                failedRefs.push(
                  `${ref.kind} ${ref.rawUrl} -> HTTP ${assetProbe.status}${isHtmlBody(assetProbe) ? ' (HTML fallback)' : ''}`
                );
              }
            } catch {
              failedRefs.push(`${ref.kind} ${ref.rawUrl} (unresolvable URL)`);
            }
          }
          return { relativeRefs, failedRefs };
        }
      );

      if (nestedOutcome.relativeRefs.length > 0 || nestedOutcome.failedRefs.length > 0) {
        const evidenceParts: string[] = [];
        if (nestedOutcome.relativeRefs.length > 0) {
          evidenceParts.push(`relative refs: ${nestedOutcome.relativeRefs.join(', ')}`);
        }
        if (nestedOutcome.failedRefs.length > 0) {
          evidenceParts.push(`failed loads: ${nestedOutcome.failedRefs.join(', ')}`);
        }
        findings.push({
          id: 'exposure-broken-nested-404-assets',
          auditorId: 'launch-exposure',
          bugClass: 'broken-nested-404-assets',
          severity: 'P1',
          findingScope: 'origin',
          title: 'Custom 404.html breaks on nested routes due to relative or failing CSS/JS assets',
          detail:
            'When served on a nested 2-segment missing path (/prodweld-probe/nested-404), relative ./ asset paths resolve under the nonexistent directory and fail to load.',
          evidence: evidenceParts.join(' | '),
          url: nested404Url,
          recommendation:
            'Use root-absolute asset paths (e.g., href="/404.css", src="/app.js") in 404.html and verify every referenced stylesheet/script returns HTTP 200.'
        });
      }
      }

      // 8. Empty pre-JS SPA crawl shell advisory
      if (isLocalDesktop) {
        skippedBugClasses.push('empty-spa-crawl-shell');
      } else {
        checksEvaluated++;
        if (rootHtmlProbe && rootHtmlProbe.ok && isHtmlBody(rootHtmlProbe)) {
          const hasEmptyMount = /<div\b[^>]*\bid\s*=\s*["'](?:root|app|__next)["'][^>]*>\s*<\/div>/i.test(
            rootHtmlProbe.body
          );
          if (hasEmptyMount) {
            const bodyMatch = /<body\b[^>]*>([\s\S]*?)<\/body>/i.exec(rootHtmlProbe.body);
            const bodyRaw = bodyMatch?.[1] ?? rootHtmlProbe.body;
            const visibleText = bodyRaw
              .replace(/<script\b[\s\S]*?<\/script>/gi, ' ')
              .replace(/<style\b[\s\S]*?<\/style>/gi, ' ')
              .replace(/<[^>]+>/g, ' ')
              .replace(/\s+/g, ' ')
              .trim();
            const words = visibleText ? visibleText.split(' ').filter(Boolean) : [];
            if (words.length < 20) {
              findings.push({
                id: 'geo-empty-spa-crawl-shell',
                auditorId: 'launch-exposure',
                bugClass: 'empty-spa-crawl-shell',
                severity: 'P2',
                findingScope: 'route',
                title: 'Unhydrated HTML serves an empty SPA mount shell to crawlers',
                detail:
                  'Search engines and AI agents that do not execute JavaScript see an empty #root/#app/#__next container with fewer than 20 readable words.',
                evidence: `Empty mount container found; ${words.length} readable word(s) in raw HTML <body>`,
                url: ctx.url,
                recommendation:
                  'Add concise semantic fallback HTML (<h1>, description, key links) inside #root or <noscript>, or pre-render/SSR the landing route.'
              });
            }
          }
        }
      }

      const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
      return {
        status: hasFail ? 'FAIL' : 'PASS',
        checksEvaluated,
        ...(skippedBugClasses.length > 0 ? { skippedBugClasses } : {}),
        findings,
        artifacts: {
          aiCrawlerMatrix
        }
      };
    }
  };
}

export const auditor: ProdWeldUrlAuditor = createLaunchExposureAuditor();
