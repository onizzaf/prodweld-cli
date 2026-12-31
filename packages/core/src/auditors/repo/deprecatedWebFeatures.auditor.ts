import path from 'node:path';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import { deprecatedPermissionsPolicyChecks } from './checks/deprecatedPermissionsPolicyChecks.js';
import { mergeRepoAuditorOutputs } from './mergedAuditorHelper.js';
import {
  analyzeMetaCsp,
  analyzeReportToHeader,
  extractMetaCspTags,
  parseHtmlAttr,
  stripHtmlCommentsPreserveLines
} from '../../analysis/cspPolicyAnalyzer.js';
import {
  findDeprecatedCspDirectives,
  findDeprecatedHttpHeaders,
  getDeprecatedWebFeatures,
  type DeprecatedBrowserApiEntry
} from '../../feeds/deprecatedWebFeatures.js';
import {
  extractDelimitedWindow,
  findLineNumber,
  getStrippedCode,
  stripJsCommentsPreserveLines
} from './lexingHelpers.js';
import { getProductionFiles } from '../../runner/posixPathUtils.js';

const AUDITOR_ID = 'deprecated-web-features';

const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|\.git|dist|out|coverage|fixtures|\.next|playwright-report|test-results)\//i;
const TEST_OR_DOC_RE = /\.(?:test|spec)\.[a-z]+$|\.auditor\.[a-z]+$|\.md$/i;
const SELF_FEED_EXCLUDE_RE =
  /(?:^|\/)(?:packages\/core\/src\/feeds\/deprecatedWebFeatures\.[a-z]+|scripts\/syncDeprecationFeed\.[a-z]+)$/i;

const HEADER_FILE_NAMES = new Set(['_headers', 'firebase.json', 'vercel.json', 'netlify.toml']);
const NGINX_CONF_RE = /(?:^|\/)[^/]*nginx[^/]*\.conf$/i;
const HTML_FILE_RE = /\.html?$/i;
const JS_TS_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;
const BROWSER_CODE_RE = /\.(?:ts|tsx|js|jsx|mjs)$/i;

interface HeaderBlock {
  headers: Record<string, string>;
  headerLines?: Record<string, number>;
  line: number;
  contextLabel: string;
}

const HEADER_SETTER_CALL_RE =
  /(?:\.(?:setHeader|appendHeader|header)|headers\.(?:set|append)|res\.set|reply\.header)\s*\(\s*['"]([A-Za-z0-9-]+)['"]\s*,\s*(['"`])((?:\\.|(?!\2)[\s\S])*?)\2/gi;

const HEADERS_BLOCK_START_RE = /\b(?:headers\s*:|new\s+Headers\s*\()\s*\{/g;
const QUOTED_HEADER_PAIR_RE = /(['"])([A-Za-z0-9-]+)\1\s*:\s*(['"`])((?:\\.|(?!\3)[\s\S])*?)\3/g;
const OBJECT_HEADER_PAIR_RE = /(?:^|[\s,{])(?:(['"])([A-Za-z0-9-]+)\1|([A-Za-z][A-Za-z0-9-]*))\s*:\s*(['"`])((?:\\.|(?!\4)[\s\S])*?)\4/gm;
const NEXTJS_KEY_VALUE_HEADER_RE =
  /\{\s*(?:['"]?key['"]?\s*:\s*(['"])([A-Za-z0-9-]+)\1\s*,\s*['"]?value['"]?\s*:\s*(['"`])((?:\\.|(?!\3)[\s\S])*?)\3|['"]?value['"]?\s*:\s*(['"`])((?:\\.|(?!\5)[\s\S])*?)\5\s*,\s*['"]?key['"]?\s*:\s*(['"])([A-Za-z0-9-]+)\7)\s*,?\s*\}/gi;

function extractHeadersFromDotHeaders(text: string): HeaderBlock[] {
  const blocks: HeaderBlock[] = [];
  let current: HeaderBlock | null = null;
  const lines = text.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (!/^\s/.test(raw)) {
      if (current && Object.keys(current.headers).length > 0) {
        blocks.push(current);
      }
      current = { headers: {}, headerLines: {}, line: i + 1, contextLabel: trimmed };
      continue;
    }

    if (trimmed.startsWith('!')) continue;
    const colonIdx = trimmed.indexOf(':');
    if (colonIdx <= 0) continue;
    const name = trimmed.slice(0, colonIdx).trim();
    const value = trimmed.slice(colonIdx + 1).trim();
    if (!name || !value) continue;
    if (!current) {
      current = { headers: {}, headerLines: {}, line: i + 1, contextLabel: '/*' };
    }
    current.headers[name] = value;
    current.headerLines ??= {};
    current.headerLines[name.toLowerCase()] = i + 1;
  }

  if (current && Object.keys(current.headers).length > 0) {
    blocks.push(current);
  }
  return blocks;
}

function extractHeadersFromJsonConfig(text: string): HeaderBlock[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return [];
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return [];
  const blocks: HeaderBlock[] = [];

  const collectHeaderRules = (rules: unknown, labelPrefix: string): void => {
    if (!Array.isArray(rules)) return;
    for (const rule of rules) {
      if (!rule || typeof rule !== 'object' || Array.isArray(rule)) continue;
      const r = rule as { source?: unknown; headers?: unknown };
      if (!Array.isArray(r.headers)) continue;
      const headersObj: Record<string, string> = {};
      const headerLines: Record<string, number> = {};
      for (const h of r.headers) {
        if (!h || typeof h !== 'object' || Array.isArray(h)) continue;
        const entry = h as { key?: unknown; value?: unknown };
        if (typeof entry.key === 'string' && typeof entry.value === 'string') {
          headersObj[entry.key] = entry.value;
          const escKey = entry.key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          const keyMatch = new RegExp(`["']${escKey}["']`, 'i').exec(text);
          if (keyMatch) {
            headerLines[entry.key.toLowerCase()] = findLineNumber(text, keyMatch.index);
          }
        }
      }
      if (Object.keys(headersObj).length > 0) {
        blocks.push({
          headers: headersObj,
          headerLines,
          line: 1,
          contextLabel: typeof r.source === 'string' ? `${labelPrefix}:${r.source}` : labelPrefix
        });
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

  return blocks;
}

function extractHeadersFromNetlifyToml(text: string): HeaderBlock[] {
  const blocks: HeaderBlock[] = [];
  let current: HeaderBlock | null = null;
  let inHeadersValues = false;
  const lines = text.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const clean = lines[i]!.replace(/#.*$/, '').trim();
    if (!clean) continue;

    if (clean === '[[headers]]') {
      if (current && Object.keys(current.headers).length > 0) blocks.push(current);
      current = { headers: {}, line: i + 1, contextLabel: 'netlify.toml [[headers]]' };
      inHeadersValues = false;
      continue;
    }
    if (clean === '[headers.values]') {
      if (!current) {
        current = { headers: {}, line: i + 1, contextLabel: 'netlify.toml [headers.values]' };
      }
      inHeadersValues = true;
      continue;
    }
    if (/^\[/.test(clean)) {
      if (current && Object.keys(current.headers).length > 0) blocks.push(current);
      current = null;
      inHeadersValues = false;
      continue;
    }

    if (inHeadersValues && current) {
      const kv = /^(?:['"]([A-Za-z0-9-]+)['"]|([A-Za-z0-9-]+))\s*=\s*(['"])([\s\S]*?)\3$/.exec(clean);
      if (kv) {
        const key = kv[1] ?? kv[2] ?? '';
        const val = kv[4] ?? '';
        if (key && val) current.headers[key] = val;
      }
    }
  }

  if (current && Object.keys(current.headers).length > 0) {
    blocks.push(current);
  }
  return blocks;
}

function extractHeadersFromNginxConf(text: string): HeaderBlock[] {
  const headers: Record<string, string> = {};
  let firstLine = 1;
  let matchedAny = false;
  const lines = text.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const clean = lines[i]!.replace(/#.*$/, '').trim();
    if (!clean) continue;
    const m = /^add_header\s+([A-Za-z0-9-]+)\s+(['"]?)([^;]+?)\2(?:\s+always)?\s*;$/i.exec(clean);
    if (m && m[1] && m[3]) {
      if (!matchedAny) {
        firstLine = i + 1;
        matchedAny = true;
      }
      headers[m[1]] = m[3].replace(/^['"]|['"]$/g, '').trim();
    }
  }

  return matchedAny ? [{ headers, line: firstLine, contextLabel: 'nginx add_header' }] : [];
}

function extractHeadersFromHtml(text: string): HeaderBlock[] {
  const stripped = stripHtmlCommentsPreserveLines(text);
  const headers: Record<string, string> = {};
  let firstLine = 1;
  let matchedAny = false;

  for (const m of stripped.matchAll(/<meta\b([^>]*)>/gi)) {
    const attrs = m[1] ?? '';
    const httpEquiv = parseHtmlAttr(attrs, 'http-equiv');
    const content = parseHtmlAttr(attrs, 'content');
    if (!httpEquiv || !content) continue;
    const lowerEquiv = httpEquiv.toLowerCase();
    // Permissions-Policy is owned by deprecated-permissions-policy;
    // <meta> CSP tags are analyzed individually via extractMetaCspTags + analyzeMetaCsp.
    if (
      lowerEquiv === 'permissions-policy' ||
      lowerEquiv === 'content-security-policy' ||
      lowerEquiv === 'content-security-policy-report-only'
    ) {
      continue;
    }
    if (!matchedAny) {
      firstLine = findLineNumber(stripped, m.index ?? 0);
      matchedAny = true;
    }
    headers[httpEquiv] = content;
  }

  return matchedAny ? [{ headers, line: firstLine, contextLabel: '<meta http-equiv>' }] : [];
}

function extractHeadersFromJsTs(strippedCode: string, originalText: string): HeaderBlock[] {
  const headers: Record<string, string> = {};
  const headerLines: Record<string, number> = {};
  let firstLine = 1;
  let matchedAny = false;

  const recordHeader = (name: string, value: string, index: number): void => {
    const trimmedName = name.trim();
    const trimmedVal = value.trim();
    if (!trimmedName || !trimmedVal) return;
    // Permissions-Policy is owned exclusively by deprecated-permissions-policy
    if (trimmedName.toLowerCase() === 'permissions-policy') return;
    const exactLine = findLineNumber(originalText, index);
    if (!matchedAny) {
      firstLine = exactLine;
      matchedAny = true;
    }
    headers[trimmedName] = trimmedVal;
    if (!(trimmedName.toLowerCase() in headerLines)) {
      headerLines[trimmedName.toLowerCase()] = exactLine;
    }
  };

  for (const m of strippedCode.matchAll(HEADER_SETTER_CALL_RE)) {
    recordHeader(m[1] ?? '', m[3] ?? '', m.index ?? 0);
  }

  for (const blockMatch of strippedCode.matchAll(HEADERS_BLOCK_START_RE)) {
    const braceIdx = strippedCode.indexOf('{', blockMatch.index ?? 0);
    if (braceIdx < 0) continue;
    const objWindow = extractDelimitedWindow(strippedCode, braceIdx, '{', '}', 2000);
    for (const kv of objWindow.matchAll(OBJECT_HEADER_PAIR_RE)) {
      const name = kv[2] ?? kv[3] ?? '';
      const val = kv[5] ?? '';
      const nameOffset = name ? kv[0].indexOf(name) : 0;
      recordHeader(name, val, braceIdx + (kv.index ?? 0) + Math.max(0, nameOffset));
    }
  }

  // Also catch standalone quoted HTTP header map keys (e.g. const securityHeaders = { 'X-XSS-Protection': '1; mode=block' })
  for (const kv of strippedCode.matchAll(QUOTED_HEADER_PAIR_RE)) {
    const name = kv[2] ?? '';
    const val = kv[4] ?? '';
    recordHeader(name, val, kv.index ?? 0);
  }

  // Next.js next.config.* headers() entries: { key: 'Report-To', value: '...' }
  for (const nkv of strippedCode.matchAll(NEXTJS_KEY_VALUE_HEADER_RE)) {
    const name = nkv[2] ?? nkv[8] ?? '';
    const val = nkv[4] ?? nkv[6] ?? '';
    const nameOffset = name ? nkv[0].indexOf(name) : 0;
    recordHeader(name, val, (nkv.index ?? 0) + Math.max(0, nameOffset));
  }

  return matchedAny ? [{ headers, headerLines, line: firstLine, contextLabel: 'JS/TS HTTP header config' }] : [];
}

function getHeaderCaseInsensitive(headers: Record<string, string>, target: string): string | undefined {
  const lowerTarget = target.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lowerTarget) return v;
  }
  return undefined;
}

function evaluateHeaderBlocks(
  relPath: string,
  blocks: readonly HeaderBlock[],
  findings: AuditFinding[]
): void {
  const seenKeys = new Set<string>();
  const globalReportingEndpoints = blocks.some(
    (b) => Boolean(getHeaderCaseInsensitive(b.headers, 'reporting-endpoints'))
  );

  for (const block of blocks) {
    // Exclude Permissions-Policy from HTTP header checks just in case
    const filteredHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(block.headers)) {
      if (k.toLowerCase() === 'permissions-policy') continue;
      filteredHeaders[k] = v;
    }

    const deprecatedHeaders = findDeprecatedHttpHeaders(filteredHeaders);
    for (const entry of deprecatedHeaders) {
      const dedupKey = `header::${entry.header}`;
      if (seenKeys.has(dedupKey)) continue;
      seenKeys.add(dedupKey);
      const headerLine = block.headerLines?.[entry.header.toLowerCase()] ?? block.line;

      findings.push({
        id: `deprecated-http-header-${relPath}-${entry.header}`,
        auditorId: AUDITOR_ID,
        bugClass: 'deprecated-http-header-or-csp',
        severity: entry.severity,
        title: `Deprecated HTTP header "${entry.header}" in ${relPath}`,
        detail: `${entry.reason} (${block.contextLabel}).`,
        evidence: `${entry.header} configured in ${relPath} (line ${headerLine})`,
        filePath: relPath,
        line: headerLine,
        recommendation: entry.replacement
      });
    }

    const reportToVal = getHeaderCaseInsensitive(filteredHeaders, 'report-to');
    if (reportToVal) {
      const nelVal = getHeaderCaseInsensitive(filteredHeaders, 'nel');
      const reportToAnalysis = analyzeReportToHeader(reportToVal, nelVal, filteredHeaders);
      if (reportToAnalysis.shouldFlag && !seenKeys.has('header::report-to')) {
        seenKeys.add('header::report-to');
        const groupNames = reportToAnalysis.deprecatedGroups.map((g) => g.group).join(', ');
        findings.push({
          id: `deprecated-http-header-${relPath}-report-to`,
          auditorId: AUDITOR_ID,
          bugClass: 'deprecated-http-header-or-csp',
          severity: 'P2',
          title: `Deprecated HTTP header "Report-To" in ${relPath}`,
          detail: `Reporting API v1 Report-To group(s) (${groupNames}) are deprecated for CSP/security reporting when not required by W3C NEL (${block.contextLabel}).`,
          evidence: `Report-To group(s) [${groupNames}] configured in ${relPath} (line ${block.line})`,
          filePath: relPath,
          line: block.line,
          recommendation:
            'Migrate non-NEL Report-To endpoints to W3C Reporting API v2 Reporting-Endpoints: <group>="https://..." (keep Report-To only if paired with a matching NEL header).'
        });
      }
    }

    const hasReportingEndpoints =
      globalReportingEndpoints || Boolean(getHeaderCaseInsensitive(filteredHeaders, 'reporting-endpoints'));
    const cspValues = [
      getHeaderCaseInsensitive(filteredHeaders, 'content-security-policy'),
      getHeaderCaseInsensitive(filteredHeaders, 'content-security-policy-report-only')
    ].filter((v): v is string => Boolean(v && v.trim()));

    for (const cspVal of cspValues) {
      const deprecatedCsp = findDeprecatedCspDirectives(cspVal, hasReportingEndpoints);
      for (const entry of deprecatedCsp) {
        const dedupKey = `csp::${entry.directive}`;
        if (seenKeys.has(dedupKey)) continue;
        seenKeys.add(dedupKey);

        findings.push({
          id: `deprecated-csp-directive-${relPath}-${entry.directive}`,
          auditorId: AUDITOR_ID,
          bugClass: 'deprecated-http-header-or-csp',
          severity: entry.severity,
          title: `Deprecated CSP directive "${entry.directive}" in ${relPath}`,
          detail: `${entry.reason} (${block.contextLabel}).`,
          evidence: `CSP directive "${entry.directive}" in ${relPath} (line ${block.line})`,
          filePath: relPath,
          line: block.line,
          recommendation: entry.replacement
        });
      }
    }
  }
}

function compileBrowserApiMatchers(
  entries: readonly DeprecatedBrowserApiEntry[]
): Array<{ entry: DeprecatedBrowserApiEntry; regex: RegExp }> {
  return entries.map((entry) => ({
    entry,
    regex: new RegExp(entry.pattern, entry.flags ?? '')
  }));
}

function scanBrowserApisInCode(
  relPath: string,
  strippedCode: string,
  originalText: string,
  lineOffset: number,
  matchers: ReadonlyArray<{ entry: DeprecatedBrowserApiEntry; regex: RegExp }>,
  findings: AuditFinding[],
  seenIds: Set<string>
): void {
  for (const { entry, regex } of matchers) {
    if (seenIds.has(entry.id)) continue;
    const match = regex.exec(strippedCode);
    if (!match) continue;
    seenIds.add(entry.id);
    const line = lineOffset + findLineNumber(originalText, match.index) - 1;
    findings.push({
      id: `deprecated-browser-api-${relPath}-${entry.id}`,
      auditorId: AUDITOR_ID,
      bugClass: 'deprecated-browser-api',
      severity: entry.severity,
      title: `Deprecated browser API "${entry.id}" used in ${relPath}`,
      detail: entry.reason,
      evidence: `${match[0].trim().slice(0, 120)} (line ${line})`,
      filePath: relPath,
      line,
      recommendation: entry.replacement
    });
  }
}

export const auditor: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'push',
  displayName: 'ArcLegacy — Deprecated HTTP Headers, CSP & Web API Auditor',
  description:
    'Detects deprecated HTTP headers, obsolete CSP directives, and deprecated/removed browser APIs using the shared deprecation registry.',
  bugClasses: [
    'deprecated-http-header-or-csp',
    'deprecated-browser-api',
    'meta-csp-ignored-directive',
    ...deprecatedPermissionsPolicyChecks.bugClasses
  ],
  async run(ctx) {
    const registry = getDeprecatedWebFeatures();
    const browserApiMatchers = compileBrowserApiMatchers(registry.browserApis);
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    // Pre-collect HTTP headers configured in repo-level header files so <meta> CSP
    // severity accurately distinguishes unmitigated clickjacking (P1) vs HTTP fallback (P2).
    const repoHttpHeaders: Record<string, string> = {};
    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(normPath) || TEST_OR_DOC_RE.test(normPath) || SELF_FEED_EXCLUDE_RE.test(normPath)) {
        continue;
      }
      const base = path.posix.basename(normPath);
      let blocks: HeaderBlock[] = [];
      if (base === '_headers') blocks = extractHeadersFromDotHeaders(file.readText());
      else if (base === 'firebase.json' || base === 'vercel.json') blocks = extractHeadersFromJsonConfig(file.readText());
      else if (base === 'netlify.toml') blocks = extractHeadersFromNetlifyToml(file.readText());
      else if (NGINX_CONF_RE.test(normPath)) blocks = extractHeadersFromNginxConf(file.readText());
      else if (/^next\.config\.(?:js|mjs|cjs|ts)$/i.test(base)) {
        const raw = file.readText();
        blocks = extractHeadersFromJsTs(getStrippedCode(file), raw);
      }
      for (const b of blocks) {
        for (const [k, v] of Object.entries(b.headers)) {
          repoHttpHeaders[k.toLowerCase()] = v;
        }
      }
    }

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(normPath) || TEST_OR_DOC_RE.test(normPath) || SELF_FEED_EXCLUDE_RE.test(normPath)) {
        continue;
      }

      const base = path.posix.basename(normPath);
      const isHeaderConfig = HEADER_FILE_NAMES.has(base) || NGINX_CONF_RE.test(normPath);
      const isHtml = HTML_FILE_RE.test(normPath);
      const isJsTs = JS_TS_RE.test(normPath);

      if (!isHeaderConfig && !isHtml && !isJsTs) continue;

      const text = file.readText();
      if (!text) continue;
      checksEvaluated++;

      if (base === '_headers') {
        evaluateHeaderBlocks(normPath, extractHeadersFromDotHeaders(text), findings);
      } else if (base === 'firebase.json' || base === 'vercel.json') {
        evaluateHeaderBlocks(normPath, extractHeadersFromJsonConfig(text), findings);
      } else if (base === 'netlify.toml') {
        evaluateHeaderBlocks(normPath, extractHeadersFromNetlifyToml(text), findings);
      } else if (NGINX_CONF_RE.test(normPath)) {
        evaluateHeaderBlocks(normPath, extractHeadersFromNginxConf(text), findings);
      } else if (isHtml) {
        evaluateHeaderBlocks(normPath, extractHeadersFromHtml(text), findings);

        const metaCspTags = extractMetaCspTags(text);
        if (metaCspTags.length > 0) {
          const metaAnalysis = analyzeMetaCsp(metaCspTags, repoHttpHeaders, { mode: 'repo' });
          for (const [idx, issue] of metaAnalysis.issues.entries()) {
            const label = issue.isReportOnly
              ? 'Content-Security-Policy-Report-Only'
              : issue.ignoredDirectives.join(', ');
            findings.push({
              id: `meta-csp-ignored-${normPath}-${issue.line}-${idx}`,
              auditorId: AUDITOR_ID,
              bugClass: 'meta-csp-ignored-directive',
              severity: issue.severity,
              title: issue.isReportOnly
                ? `Unsupported <meta http-equiv="Content-Security-Policy-Report-Only"> in ${normPath}`
                : `Ignored <meta> CSP directive(s) (${label}) in ${normPath}`,
              detail: issue.detail,
              evidence: `<meta> CSP at ${normPath}:${issue.line} (${label})`,
              filePath: normPath,
              line: issue.line,
              recommendation: issue.recommendation
            });
          }

          // Still check non-ignored deprecated CSP directives (excluding report-uri, owned by meta-csp-ignored-directive)
          const seenMetaDeprecatedCsp = new Set<string>();
          for (const tag of metaCspTags) {
            for (const entry of findDeprecatedCspDirectives(tag.content, false)) {
              if (entry.directive === 'report-uri') continue;
              if (seenMetaDeprecatedCsp.has(entry.directive)) continue;
              seenMetaDeprecatedCsp.add(entry.directive);
              findings.push({
                id: `deprecated-csp-directive-${normPath}-${entry.directive}`,
                auditorId: AUDITOR_ID,
                bugClass: 'deprecated-http-header-or-csp',
                severity: entry.severity,
                title: `Deprecated CSP directive "${entry.directive}" in ${normPath}`,
                detail: `${entry.reason} (<meta http-equiv>).`,
                evidence: `CSP directive "${entry.directive}" in ${normPath} (line ${tag.line})`,
                filePath: normPath,
                line: tag.line,
                recommendation: entry.replacement
              });
            }
          }
        }

        const seenApiIds = new Set<string>();
        for (const scriptMatch of text.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
          const attrs = scriptMatch[1] ?? '';
          if (/\bsrc\s*=/i.test(attrs)) continue;
          const scriptType = (parseHtmlAttr(attrs, 'type') ?? '').toLowerCase();
          if (scriptType === 'application/ld+json' || scriptType === 'application/json') continue;
          const scriptBody = scriptMatch[2] ?? '';
          if (!scriptBody.trim()) continue;
          const openTagEnd = (scriptMatch.index ?? 0) + scriptMatch[0].indexOf('>') + 1;
          const lineOffset = findLineNumber(text, openTagEnd);
          const strippedScript = stripJsCommentsPreserveLines(scriptBody);
          scanBrowserApisInCode(
            normPath,
            strippedScript,
            scriptBody,
            lineOffset,
            browserApiMatchers,
            findings,
            seenApiIds
          );
        }
      } else if (isJsTs) {
        const stripped = getStrippedCode(file);
        evaluateHeaderBlocks(normPath, extractHeadersFromJsTs(stripped, text), findings);
        if (BROWSER_CODE_RE.test(normPath)) {
          scanBrowserApisInCode(
            normPath,
            stripped,
            text,
            1,
            browserApiMatchers,
            findings,
            new Set<string>()
          );
        }
      }
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    const hostOut =
      checksEvaluated === 0
        ? {
            status: 'SKIP_WITH_REASON' as const,
            checksEvaluated: 0,
            skipReason: 'No web header config, HTML, or JS/TS source files found in repository.',
            findings: [] as AuditFinding[]
          }
        : {
            status: (hasFail ? 'FAIL' : 'PASS') as 'FAIL' | 'PASS',
            checksEvaluated,
            findings
          };
    const ppOut = await deprecatedPermissionsPolicyChecks.run(ctx);
    return mergeRepoAuditorOutputs(AUDITOR_ID, [
      {
        output: hostOut,
        bugClasses: [
          'deprecated-http-header-or-csp',
          'deprecated-browser-api',
          'meta-csp-ignored-directive'
        ]
      },
      { output: ppOut, bugClasses: deprecatedPermissionsPolicyChecks.bugClasses }
    ]);
  }
};
