import path from 'node:path';
import { parseHtmlAttr } from '../../../analysis/cspPolicyAnalyzer.js';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../../types.js';
import { findDeprecatedPermissionsPolicyTokens } from '../../../feeds/deprecatedWebFeatures.js';
import {
  extractDelimitedWindow,
  findLineNumber,
  getStrippedCode,
  stripJsCommentsPreserveLines
} from '../lexingHelpers.js';
import { getProductionFiles } from '../../../runner/posixPathUtils.js';

const AUDITOR_ID = 'deprecated-permissions-policy';

const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|\.git|dist|out|coverage|fixtures|\.next|playwright-report|test-results)\//i;
const TEST_OR_DOC_RE = /\.(?:test|spec)\.[a-z]+$|\.auditor\.[a-z]+$|\.md$/i;
const SELF_FEED_EXCLUDE_RE = /(?:^|\/)packages\/core\/src\/feeds\//i;

const HEADER_FILE_NAMES = new Set(['_headers', 'firebase.json', 'vercel.json', 'netlify.toml']);
const NGINX_CONF_RE = /(?:^|\/)[^/]*nginx[^/]*\.conf$/i;
const HTML_FILE_RE = /\.html?$/i;
const JS_TS_HEADER_RE = /\.(?:ts|js|mjs|cjs)$/i;

interface ExtractedPolicyValue {
  value: string;
  line: number;
  contextLabel: string;
}

const HEADER_SETTER_CALL_RE =
  /(?:\.(?:setHeader|appendHeader|header)|headers\.(?:set|append)|res\.set|reply\.header)\s*\(\s*(['"])permissions-policy\1\s*,\s*(['"`])((?:\\.|(?!\2)[\s\S])*?)\2/gi;

const EDGE_CANARY_SIGNAL_RE = /(?:canary|probeEdgeHeaders|auditCanary)/i;
const EDGE_HTTP_PROBE_RE = /\b(?:fetch|fetchFn|http\.get|https\.get)\s*\(\s*[^)\s]/;
const EDGE_HEADER_CHECK_RE = /permissions-policy|content-security-policy|cache-control/i;
const HTML_ROUTE_PROBE_RE = /['"`]\/(?:|about|pricing|faq)['"`]/;
const METADATA_ROUTE_PROBE_RE = /\/robots\.txt|\/sitemap\.xml/;
const NOT_FOUND_ROUTE_PROBE_RE = /\/404(?:\.html)?\b/;
const URL_ORIGIN_STRIP_RE = /new\s+URL\s*\([^)]*\)\s*\.origin\b|\.origin\b/;
const SUBPATH_PRESERVED_RE = /\bpathname\b[\s\S]{0,200}\bsearch\b|\bsearch\b[\s\S]{0,200}\bpathname\b/;
const NAIVE_FRAME_ANCESTORS_RE = /\/frame-ancestors\/i?\s*\.test\s*\(|\.includes\s*\(\s*['"`]frame-ancestors['"`]\s*\)/;
const FRAME_ANCESTORS_WILDCARD_GUARD_RE = /parseCspDirectives|frameAncestors\.includes\s*\(\s*['"`]\*['"`]\s*\)|frame-ancestors\s+(?:[^;\n]*)\*/i;
const STATIC_HTML_SUBRESOURCE_RE = /<script\b|<link\b|extractExternalSubresourcesFromHtml/i;
const ZERO_THIRD_PARTY_CLAIM_RE = /zero\s+(?:unexpected\s+)?third-party|no\s+(?:unexpected\s+)?third-party|external\.length\s*===\s*0/i;
const DYNAMIC_THIRD_PARTY_CHECK_RE = /modulepreload|createElement\s*\(|runtimeThirdPartyOrigins|\bimport\s*\(/i;
const HTTP_200_HTML_CHECK_RE = /(?:status\s*===?\s*200|status\s*!==?\s*200)[\s\S]{0,300}\.text\s*\(\s*\)/;
const ANTIBOT_INTERSTITIAL_GUARD_RE = /_fs-ch-|_fs_ch_st_|cf-mitigated|challenge-platform|awswaf|captcha-delivery|_pxCaptcha|detectAntiBotInterstitial|anti-?bot|interstitial/i;

const HEADERS_BLOCK_START_RE = /\b(?:headers\s*:|new\s+Headers\s*\()\s*\{/g;
const QUOTED_PP_PAIR_RE = /(['"])permissions-policy\1\s*:\s*(['"`])((?:\\.|(?!\2)[\s\S])*?)\2/gi;
const OBJECT_PP_PAIR_RE =
  /(?:^|[\s,{])(['"])permissions-policy\1\s*:\s*(['"`])((?:\\.|(?!\2)[\s\S])*?)\2/gim;

function extractFromDotHeaders(text: string): ExtractedPolicyValue[] {
  const results: ExtractedPolicyValue[] = [];
  const lines = text.split(/\r?\n/);
  let currentRoute = '/*';

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (!/^\s/.test(raw)) {
      currentRoute = trimmed;
      continue;
    }

    if (trimmed.startsWith('!')) continue;
    const colonIdx = trimmed.indexOf(':');
    if (colonIdx <= 0) continue;
    const name = trimmed.slice(0, colonIdx).trim().toLowerCase();
    const value = trimmed.slice(colonIdx + 1).trim();
    if (name === 'permissions-policy' && value) {
      results.push({ value, line: i + 1, contextLabel: `_headers (${currentRoute})` });
    }
  }

  return results;
}

function findJsonHeaderLine(text: string, value: string): number {
  const keyRe = /"permissions-policy"\s*:\s*"[^"]*"|"key"\s*:\s*"permissions-policy"/i;
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.includes(value) || keyRe.test(line)) {
      return i + 1;
    }
  }
  return 1;
}

function extractFromJsonConfig(text: string): ExtractedPolicyValue[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return [];
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return [];
  const results: ExtractedPolicyValue[] = [];

  const collectHeaderRules = (rules: unknown, labelPrefix: string): void => {
    if (!Array.isArray(rules)) return;
    for (const rule of rules) {
      if (!rule || typeof rule !== 'object' || Array.isArray(rule)) continue;
      const r = rule as { source?: unknown; headers?: unknown };
      if (!Array.isArray(r.headers)) continue;
      for (const h of r.headers) {
        if (!h || typeof h !== 'object' || Array.isArray(h)) continue;
        const entry = h as { key?: unknown; value?: unknown };
        if (
          typeof entry.key === 'string' &&
          entry.key.trim().toLowerCase() === 'permissions-policy' &&
          typeof entry.value === 'string' &&
          entry.value.trim().length > 0
        ) {
          const val = entry.value.trim();
          const sourceLabel = typeof r.source === 'string' ? `${labelPrefix}:${r.source}` : labelPrefix;
          results.push({
            value: val,
            line: findJsonHeaderLine(text, val),
            contextLabel: sourceLabel
          });
        }
      }
    }
  };

  const root = parsed as { headers?: unknown; hosting?: unknown };
  collectHeaderRules(root.headers, 'headers');
  if (Array.isArray(root.hosting)) {
    for (const target of root.hosting) {
      if (target && typeof target === 'object' && !Array.isArray(target)) {
        collectHeaderRules((target as { headers?: unknown }).headers, 'hosting');
      }
    }
  } else if (root.hosting && typeof root.hosting === 'object') {
    collectHeaderRules((root.hosting as { headers?: unknown }).headers, 'hosting');
  }

  return results;
}

function extractFromNetlifyToml(text: string): ExtractedPolicyValue[] {
  const results: ExtractedPolicyValue[] = [];
  let inHeadersValues = false;
  const lines = text.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const clean = lines[i]!.replace(/#.*$/, '').trim();
    if (!clean) continue;

    if (clean === '[headers.values]') {
      inHeadersValues = true;
      continue;
    }
    if (/^\[/.test(clean)) {
      inHeadersValues = false;
      continue;
    }

    if (inHeadersValues) {
      const kv = /^(?:['"]([A-Za-z0-9-]+)['"]|([A-Za-z0-9-]+))\s*=\s*(['"])([\s\S]*?)\3$/.exec(clean);
      if (kv) {
        const key = (kv[1] ?? kv[2] ?? '').trim().toLowerCase();
        const val = (kv[4] ?? '').trim();
        if (key === 'permissions-policy' && val) {
          results.push({ value: val, line: i + 1, contextLabel: 'netlify.toml [headers.values]' });
        }
      }
    }
  }

  return results;
}

function extractFromNginxConf(text: string): ExtractedPolicyValue[] {
  const results: ExtractedPolicyValue[] = [];
  const lines = text.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const clean = lines[i]!.replace(/#.*$/, '').trim();
    if (!clean) continue;
    const m = /^add_header\s+([A-Za-z0-9-]+)\s+(['"]?)([^;]+?)\2(?:\s+always)?\s*;$/i.exec(clean);
    if (m && m[1]?.toLowerCase() === 'permissions-policy' && m[3]) {
      const val = m[3].replace(/^['"]|['"]$/g, '').trim();
      if (val) {
        results.push({ value: val, line: i + 1, contextLabel: 'nginx add_header' });
      }
    }
  }

  return results;
}

function extractFromHtml(text: string): ExtractedPolicyValue[] {
  const results: ExtractedPolicyValue[] = [];
  for (const m of text.matchAll(/<meta\b([^>]*)>/gi)) {
    const attrs = m[1] ?? '';
    const httpEquiv = parseHtmlAttr(attrs, 'http-equiv');
    const content = parseHtmlAttr(attrs, 'content');
    if (httpEquiv && httpEquiv.toLowerCase() === 'permissions-policy' && content) {
      results.push({
        value: content,
        line: findLineNumber(text, m.index ?? 0),
        contextLabel: '<meta http-equiv="Permissions-Policy">'
      });
    }
  }
  return results;
}

function extractFromJsTs(strippedCode: string, originalText: string): ExtractedPolicyValue[] {
  const results: ExtractedPolicyValue[] = [];
  const seenOffsets = new Set<number>();

  const pushMatch = (value: string, offset: number, contextLabel: string): void => {
    const trimmed = value.trim();
    if (!trimmed || seenOffsets.has(offset)) return;
    seenOffsets.add(offset);
    results.push({
      value: trimmed,
      line: findLineNumber(originalText, offset),
      contextLabel
    });
  };

  for (const m of strippedCode.matchAll(HEADER_SETTER_CALL_RE)) {
    pushMatch(m[3] ?? '', m.index ?? 0, 'JS/TS HTTP header setter');
  }

  for (const blockMatch of strippedCode.matchAll(HEADERS_BLOCK_START_RE)) {
    const braceIdx = strippedCode.indexOf('{', blockMatch.index ?? 0);
    if (braceIdx < 0) continue;
    const objWindow = extractDelimitedWindow(strippedCode, braceIdx, '{', '}', 2000);
    for (const kv of objWindow.matchAll(OBJECT_PP_PAIR_RE)) {
      pushMatch(kv[3] ?? '', braceIdx + (kv.index ?? 0), 'JS/TS headers object');
    }
  }

  for (const kv of strippedCode.matchAll(QUOTED_PP_PAIR_RE)) {
    pushMatch(kv[3] ?? '', kv.index ?? 0, 'JS/TS quoted header map');
  }

  return results;
}

export const deprecatedPermissionsPolicyChecks: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcPolicy — Deprecated Permissions-Policy Auditor',
  description:
    'Detects deprecated Permissions-Policy directives (such as interest-cohort=(), document-domain=(), and ambient-light-sensor) in _headers, hosting configs, server/edge files, and HTML meta tags.',
  bugClasses: [
    'deprecated-permissions-policy-directive',
    'incomplete-edge-header-canary-paths',
    'canary-silent-subpath-strip',
    'canary-frame-ancestors-wildcard-clickjacking',
    'canary-static-html-misses-dynamic-third-party',
    'canary-antibot-interstitial-false-signal'
  ],
  run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(normPath) || TEST_OR_DOC_RE.test(normPath) || SELF_FEED_EXCLUDE_RE.test(normPath)) {
        continue;
      }

      const base = path.posix.basename(normPath);
      const isHeaderConfig = HEADER_FILE_NAMES.has(base) || NGINX_CONF_RE.test(normPath);
      const isHtml = HTML_FILE_RE.test(normPath);
      const isJsTs = JS_TS_HEADER_RE.test(normPath);

      if (!isHeaderConfig && !isHtml && !isJsTs) continue;

      const text = file.readText();
      if (!text) continue;
      checksEvaluated++;

      let policies: ExtractedPolicyValue[] = [];
      if (base === '_headers') {
        policies = extractFromDotHeaders(text);
      } else if (base === 'firebase.json' || base === 'vercel.json') {
        policies = extractFromJsonConfig(text);
      } else if (base === 'netlify.toml') {
        policies = extractFromNetlifyToml(text);
      } else if (NGINX_CONF_RE.test(normPath)) {
        policies = extractFromNginxConf(text);
      } else if (isHtml) {
        policies = extractFromHtml(text);
      } else if (isJsTs) {
        if (/permissions-policy/i.test(text)) {
          const stripped = getStrippedCode(file);
          policies = extractFromJsTs(stripped, text);
        }
      }

      const seenTokensInFile = new Set<string>();
      for (const policy of policies) {
        const deprecated = findDeprecatedPermissionsPolicyTokens(policy.value);
        for (const entry of deprecated) {
          if (seenTokensInFile.has(entry.token)) continue;
          seenTokensInFile.add(entry.token);

          findings.push({
            id: `deprecated-permissions-policy-${normPath}-${entry.token}`,
            auditorId: AUDITOR_ID,
            bugClass: 'deprecated-permissions-policy-directive',
            severity: entry.severity,
            title: `Deprecated Permissions-Policy directive "${entry.token}" in ${normPath}`,
            detail: `${entry.reason} (${policy.contextLabel}).`,
            evidence: `Permissions-Policy contains "${entry.token}" in ${normPath} (line ${policy.line})`,
            filePath: normPath,
            line: policy.line,
            recommendation: entry.replacement
          });
        }
      }

      // Check live edge header canary route coverage & monitor integrity rules
      if (isJsTs && EDGE_CANARY_SIGNAL_RE.test(normPath + '\n' + text)) {
        const stripped = getStrippedCode(file);
        const commentFree = stripJsCommentsPreserveLines(text);
        if (EDGE_CANARY_SIGNAL_RE.test(normPath + '\n' + commentFree) && EDGE_HTTP_PROBE_RE.test(stripped)) {
          if (EDGE_HEADER_CHECK_RE.test(commentFree) && HTML_ROUTE_PROBE_RE.test(commentFree)) {
            const hasMetadata = METADATA_ROUTE_PROBE_RE.test(commentFree);
            const hasNotFound = NOT_FOUND_ROUTE_PROBE_RE.test(commentFree);
            if (!hasMetadata || !hasNotFound) {
              const missing: string[] = [];
              if (!hasMetadata) missing.push('/robots.txt or /sitemap.xml');
              if (!hasNotFound) missing.push('/404.html or /404');
              findings.push({
                id: `incomplete-edge-header-canary-${normPath}`,
                auditorId: AUDITOR_ID,
                bugClass: 'incomplete-edge-header-canary-paths',
                severity: 'P1',
                title: `Edge header canary omits ${missing.join(' and ')} in ${normPath}`,
                detail:
                  'Live edge header canaries that probe only primary HTML pages miss stale Permissions-Policy tokens on /robots.txt and missing Cache-Control: no-store headers on /404.html redirects.',
                evidence: `Canary probes HTML routes in ${normPath} without checking ${missing.join(' and ')}`,
                filePath: normPath,
                line: 1,
                recommendation:
                  'Include /robots.txt (or /sitemap.xml) and both /404.html and /404 in live edge header canary checks.'
              });
            }
          }

          // 1. canary-silent-subpath-strip: URL.origin discards requested pathname + query string
          const originStripMatch = /new\s+URL\s*\([^)]*\)\s*\.origin\b/.exec(stripped) ??
            (/\bnormalize(?:Base)?Url\b[\s\S]{0,220}\.origin\b/.exec(stripped));
          if (originStripMatch && URL_ORIGIN_STRIP_RE.test(originStripMatch[0]) && !SUBPATH_PRESERVED_RE.test(stripped)) {
            const line = findLineNumber(stripped, originStripMatch.index);
            findings.push({
              id: `canary-silent-subpath-strip-${normPath}`,
              auditorId: AUDITOR_ID,
              bugClass: 'canary-silent-subpath-strip',
              severity: 'P1',
              title: `Live canary silently strips subpath and query string in ${normPath}`,
              detail:
                'Extracting only URL.origin drops pathname and query parameters, causing the live canary to probe "/" instead of the requested subpath or filtered route.',
              evidence: `URL.origin extraction without pathname/search preservation in ${normPath} (line ${line})`,
              filePath: normPath,
              line,
              recommendation:
                'Preserve parsed.pathname and parsed.search for the primary target probe while keeping parsed.origin strictly for origin-level probes (/robots.txt, /404.html, nested 404).'
            });
          }

          // 2. canary-frame-ancestors-wildcard-clickjacking: naive /frame-ancestors/ check passes wildcard *
          const naiveFaMatch = NAIVE_FRAME_ANCESTORS_RE.exec(commentFree);
          if (
            naiveFaMatch &&
            !FRAME_ANCESTORS_WILDCARD_GUARD_RE.test(commentFree) &&
            !/frameAncestors\.includes\s*\(\s*['"`]\*['"`]\s*\)/.test(commentFree)
          ) {
            const line = findLineNumber(commentFree, naiveFaMatch.index);
            findings.push({
              id: `canary-frame-ancestors-wildcard-clickjacking-${normPath}`,
              auditorId: AUDITOR_ID,
              bugClass: 'canary-frame-ancestors-wildcard-clickjacking',
              severity: 'P1',
              title: `Live canary accepts wildcard CSP frame-ancestors * in ${normPath}`,
              detail:
                'Checking only whether the CSP header mentions "frame-ancestors" treats permissive "frame-ancestors *" as valid clickjacking protection.',
              evidence: `Naive frame-ancestors presence check without wildcard rejection in ${normPath} (line ${line})`,
              filePath: normPath,
              line,
              recommendation:
                'Parse CSP directives with parseCspDirectives() (W3C first-wins) and fail if frame-ancestors contains "*".'
            });
          }

          // 3. canary-static-html-misses-dynamic-third-party: static-only HTML parse claims zero 3rd-party resources
          const zeroClaimMatch = ZERO_THIRD_PARTY_CLAIM_RE.exec(commentFree);
          if (
            zeroClaimMatch &&
            STATIC_HTML_SUBRESOURCE_RE.test(commentFree) &&
            !DYNAMIC_THIRD_PARTY_CHECK_RE.test(commentFree)
          ) {
            const line = findLineNumber(commentFree, zeroClaimMatch.index);
            findings.push({
              id: `canary-static-html-misses-dynamic-third-party-${normPath}`,
              auditorId: AUDITOR_ID,
              bugClass: 'canary-static-html-misses-dynamic-third-party',
              severity: 'P1',
              title: `Static-HTML third-party canary misses runtime external origins in ${normPath}`,
              detail:
                'Parsing only initial HTML <script src> and <link rel="stylesheet"> tags misses JS-injected external scripts, dynamic imports, and modulepreload/preconnect third-party origins.',
              evidence: `Static HTML subresource check reports zero third-party origins without dynamic loader or runtime origin checks in ${normPath} (line ${line})`,
              filePath: normPath,
              line,
              recommendation:
                'Inspect modulepreload/preload/preconnect links, inline dynamic script loaders, and accept runtimeThirdPartyOrigins from a live browser sweep (or disclose static-only scope honestly).'
            });
          }

          // 4. canary-antibot-interstitial-false-signal: HTTP-200 HTML canary without WAF/Fastly challenge check
          const http200Match = HTTP_200_HTML_CHECK_RE.exec(stripped);
          const checksHtmlResponse =
            /\bhtml\b|text\/html|<script|<link|frame-ancestors|content-security-policy/i.test(commentFree);
          if (http200Match && checksHtmlResponse && !ANTIBOT_INTERSTITIAL_GUARD_RE.test(commentFree)) {
            const line = findLineNumber(stripped, http200Match.index);
            findings.push({
              id: `canary-antibot-interstitial-false-signal-${normPath}`,
              auditorId: AUDITOR_ID,
              bugClass: 'canary-antibot-interstitial-false-signal',
              severity: 'P1',
              title: `Live canary lacks HTTP-200 anti-bot interstitial detection in ${normPath}`,
              detail:
                'Checking only HTTP status 200 lets Cloudflare, AWS WAF, DataDome, PerimeterX, or Fastly (/_fs-ch-) bot-challenge interstitials produce false-green header and SRI results.',
              evidence: `HTTP 200 HTML response parsed without anti-bot/challenge interstitial guard in ${normPath} (line ${line})`,
              filePath: normPath,
              line,
              recommendation:
                'Inspect response headers and HTML body with detectAntiBotInterstitial() before trusting HTTP 200 HTML content for header or SRI checks.'
            });
          }
        }
      }
    }

    if (checksEvaluated === 0) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'No header configs, HTML files, or server/edge JS/TS files found in repository.',
        findings: []
      };
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    return {
      status: hasFail ? 'FAIL' : 'PASS',
      checksEvaluated,
      findings
    };
  }
};
