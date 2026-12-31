import type { AuditFinding, ProdWeldRepoAuditor } from '../../../types.js';
import {
  extractDelimitedWindow,
  extractEnclosingScope,
  findLineNumber,
  getStrippedCode
} from '../lexingHelpers.js';
import { getProductionFiles, isEphemeralVerificationScriptPath } from '../../../runner/posixPathUtils.js';

const AUDITOR_ID = 'hash-router-query';
const BUG_CLASS = 'hash-router-root-query-drop';
const BUG_RESTRICTION_FLAG = 'url-restriction-flag-case-or-search-bypass';

const RESTRICTION_FLAG_EQ_RE =
  /(?:\b(?:params|queryParams|hashParams)\s*\.\s*([a-zA-Z0-9_]+)|\b(?:searchParams|params|hashParams)\s*\.\s*get\s*\(\s*['"]([a-zA-Z0-9_-]+)['"]\s*\))\s*===?\s*['"](?:off|false|0|disabled|none|locked|hide)['"]/g;
const RESTRICTION_FLAG_KEY_RE =
  /(?:tool|tools|mode|overlay|calc|calculator|hint|hints|tts|audio|speech|exam|restrict|lock|policy|timer|keypad|answers|solution)/i;
const CASE_INSENSITIVE_NORM_RE = /\.toLowerCase\s*\(\s*\)|\.toUpperCase\s*\(\s*\)|\/[^/\n]+\/i\.test\s*\(/;

const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|\.git|dist|out|coverage|fixtures|\.next|playwright-report|test-results)\//i;
const SOURCE_FILE_RE = /\.(?:ts|tsx|js|jsx)$/i;
const EXCLUDED_SOURCE_RE = /\.(?:test|spec)\.[a-z]+$|\.auditor\.[a-z]+$|\.d\.ts$/i;
const BROWSER_AUTOMATION_IMPORT_RE =
  /(?:from\s+|import\s*\(\s*|require\s*\(\s*)['"](?:@playwright\/test|playwright(?:-core)?|puppeteer(?:-core)?|vitest)['"]/;
const BROWSER_EVAL_CALL_RE = /\b(?:page|frame)\.(?:waitForFunction|evaluate)\s*\(/g;

const READS_LOCATION_HASH_RE = /(?:window\.)?location\.hash(?!\s*=[^=])/;
const HASH_ROUTING_SIGNAL_RE =
  /\bhashchange\b|(?:window\.)?location\.hash\s*\.\s*(?:replace|slice|substring|substr|split|match|startsWith|includes|indexOf)|new\s+URLSearchParams\s*\([^)]*location\.hash/;
const HASH_ROUTE_SEMANTICS_RE =
  /new\s+URLSearchParams\s*\([^)]*location\.hash|(?:window\.)?location\.hash\s*\.\s*(?:split|indexOf|includes)\s*\(\s*['"]\?['"]|\bhashParams\b|['"`]#\/|\/#\^?\\\/|\/\^#\\\/|\.replace\s*\(\s*\/\^#\\\/\?\/|\.startsWith\s*\(\s*['"`]#\/|(?:window\.)?location\.hash[\s\S]{0,80}\.split\s*\(\s*['"]\/['"]|\b(?:HashRouter|useHashRoute|hashRoute|parseHashRoute|navigateHash|routeFromHash|activeRoute|currentRoute|renderRoute|setRoute|getRoute|routes|routePath)\b|(?:window\.)?location\.hash\s*=\s*['"`]#\//;

const READS_ROOT_SEARCH_RE = /(?:window\.)?location\.search\b/;
const PARSES_LOCATION_HREF_URL_RE =
  /new\s+URL\s*\(\s*(?:window\.)?location\.href\s*\)[\s\S]{0,240}\.(?:searchParams|search)\b/;
const PARSES_PRE_HASH_HREF_SEARCH_RE =
  /(?:window\.)?location\.href\.split\(\s*['"]#['"]\s*\)\[0\][\s\S]{0,200}(?:split\(\s*['"]\?['"]\s*\)|indexOf\(\s*['"]\?['"]\s*\)|URLSearchParams)/;
const CALLS_ROOT_QUERY_HYDRATION_HELPER_RE =
  /\b(?:hydrate|normalize|migrate|parse|extract)[A-Z]\w*(?:Root)?(?:Search|Query)Params?\s*\(/;

const HREF_SPLIT_HASH_RE = /(?:window\.)?location\.href\.split\(\s*['"]#['"]\s*\)\[0\]/g;
const STRIPS_QUERY_PARAMS_IN_SCOPE_RE =
  /\.searchParams\.delete\s*\(|\bURLSearchParams\b[\s\S]{0,300}\.delete\s*\(|\.search\s*=\s*['"]['"]|\.split\(\s*['"]\?['"]\s*\)\[0\]|\.split\(\s*\/\s*\\\?\s*\/\s*\)\[0\]|\.indexOf\(\s*['"]\?['"]\s*\)|\.replace\(\s*\/\\\?[^/]*\/\s*,|(?:window\.)?location\.origin[\s\S]{0,60}(?:window\.)?location\.pathname/;
const APPENDS_HASH_IN_SCOPE_RE = /\$\{[^}]*\}#|`[^`]*#|\+\s*['"]#/;

function maskBrowserEvalCallsPreserveLines(code: string): string {
  const matches = [...code.matchAll(BROWSER_EVAL_CALL_RE)];
  if (matches.length === 0) return code;

  let out = '';
  let cursor = 0;
  for (const m of matches) {
    const start = m.index ?? 0;
    if (start < cursor) continue;
    const parenIdx = code.indexOf('(', start);
    if (parenIdx < 0) continue;
    const callWindow = extractDelimitedWindow(code, parenIdx, '(', ')', 8000);
    const end = parenIdx + callWindow.length;
    out += code.slice(cursor, parenIdx);
    out += callWindow.replace(/[^\n]/g, ' ');
    cursor = end;
  }
  out += code.slice(cursor);
  return out;
}

export const hashRouterQueryChecks: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcCompass — Hash Router Root Query Integrity Auditor',
  description:
    'Flags hash-based SPA routers that drop root window.location.search params during hydration and share-URL builders that append hashes to location.href.split("#")[0] without stripping stale query params.',
  bugClasses: [BUG_CLASS, BUG_RESTRICTION_FLAG],
  run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(normPath) || EXCLUDED_SOURCE_RE.test(normPath)) continue;
      if (isEphemeralVerificationScriptPath(normPath)) continue;
      if (!SOURCE_FILE_RE.test(normPath)) continue;

      const rawText = file.readText();
      if (!rawText) continue;
      if (!rawText.includes('hash') && !rawText.includes('#') && !rawText.includes('URLSearchParams')) continue;

      const commentFree = getStrippedCode(file);
      if (BROWSER_AUTOMATION_IMPORT_RE.test(commentFree)) continue;

      const stripped = maskBrowserEvalCallsPreserveLines(commentFree);
      const hashMatch = READS_LOCATION_HASH_RE.exec(stripped);
      const isHashRouter = Boolean(
        hashMatch &&
          HASH_ROUTING_SIGNAL_RE.test(stripped) &&
          (HASH_ROUTE_SEMANTICS_RE.test(stripped) || /\.split\s*\(\s*['"]\?['"]\s*\)/.test(stripped))
      );

      let touchedFile = false;

      if (isHashRouter && hashMatch) {
        checksEvaluated++;
        touchedFile = true;

        const hydratesRootQuery =
          READS_ROOT_SEARCH_RE.test(stripped) ||
          PARSES_LOCATION_HREF_URL_RE.test(stripped) ||
          PARSES_PRE_HASH_HREF_SEARCH_RE.test(stripped) ||
          CALLS_ROOT_QUERY_HYDRATION_HELPER_RE.test(stripped);

        if (!hydratesRootQuery) {
          const line = findLineNumber(rawText, hashMatch.index);
          findings.push({
            id: `hash-router-root-query-drop-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: BUG_CLASS,
            severity: 'P1',
            title: `Hash router drops root query params in ${normPath}`,
            detail:
              'This file implements hash-based routing via location.hash without inspecting or hydrating root window.location.search / pre-hash URLSearchParams, causing root ?param= links to be lost.',
            evidence: `${hashMatch[0]} paired with hash routing without root location.search hydration (line ${line})`,
            filePath: normPath,
            line,
            recommendation:
              'Read and normalize root window.location.search (or new URL(window.location.href).searchParams) during initial hash route hydration and migrate query state cleanly into the hash route.'
          });
        }
      }

      const splitMatches = [...stripped.matchAll(HREF_SPLIT_HASH_RE)];
      for (const m of splitMatches) {
        const matchIdx = m.index ?? 0;
        const scope = extractEnclosingScope(stripped, matchIdx, 400, 600);
        if (!APPENDS_HASH_IN_SCOPE_RE.test(scope)) continue;

        if (!touchedFile) {
          checksEvaluated++;
          touchedFile = true;
        }

        if (!STRIPS_QUERY_PARAMS_IN_SCOPE_RE.test(scope)) {
          const line = findLineNumber(rawText, matchIdx);
          findings.push({
            id: `hash-router-share-query-leak-${normPath}-${line}`,
            auditorId: AUDITOR_ID,
            bugClass: BUG_CLASS,
            severity: 'P1',
            title: `Share-URL builder leaks stale root query params in ${normPath}`,
            detail:
              'Building a hash URL from location.href.split("#")[0] preserves stale root ?param= query strings when sharing updated hash state.',
            evidence: `${m[0]} appended with "#" without stripping migrated query params (line ${line})`,
            filePath: normPath,
            line,
            recommendation:
              'Use window.location.origin + window.location.pathname, strip query params via indexOf("?") / split("?")[0], or delete migrated keys with URLSearchParams before appending the hash fragment.'
          });
          break;
        }
      }

      // Check hash-router restriction flags for case-sensitive exact lowercase checks or missing root location.search merge
      if (/(?:location\.hash|hashParams|URLSearchParams|hashchange)/.test(stripped)) {
        RESTRICTION_FLAG_EQ_RE.lastIndex = 0;
        let fm: RegExpExecArray | null;
        while ((fm = RESTRICTION_FLAG_EQ_RE.exec(stripped)) !== null) {
          const flagKey = fm[1] ?? fm[2] ?? '';
          if (!RESTRICTION_FLAG_KEY_RE.test(flagKey)) continue;
          if (!touchedFile) {
            checksEvaluated++;
            touchedFile = true;
          }
          const scope = extractEnclosingScope(stripped, fm.index, 260, 260);
          const hasCaseNorm = CASE_INSENSITIVE_NORM_RE.test(scope);
          const readsRootSearch =
            READS_ROOT_SEARCH_RE.test(stripped) ||
            PARSES_LOCATION_HREF_URL_RE.test(stripped) ||
            CALLS_ROOT_QUERY_HYDRATION_HELPER_RE.test(stripped) ||
            /\bsearch\b/.test(scope);

          if (!hasCaseNorm || !readsRootSearch) {
            const line = findLineNumber(rawText, fm.index);
            const reason = !hasCaseNorm && !readsRootSearch
              ? 'checks lowercase value case-sensitively and omits root window.location.search'
              : !hasCaseNorm
                ? 'checks restriction flag case-sensitively (bypassed by uppercase e.g. ?tool=OFF)'
                : 'checks only hash query params without merging root window.location.search (bypassed by /?tool=off#/route)';
            findings.push({
              id: `${BUG_RESTRICTION_FLAG}-${normPath}-${line}`,
              auditorId: AUDITOR_ID,
              bugClass: BUG_RESTRICTION_FLAG,
              severity: 'P2',
              title: `Hash-router URL restriction flag bypassable (${flagKey}) in ${normPath}`,
              detail: `URL restriction flag "${flagKey}" ${reason}.`,
              evidence: fm[0].slice(0, 120),
              filePath: normPath,
              line,
              recommendation:
                'Merge both root window.location.search and hash query parameters and normalize keys/values with .trim().toLowerCase() before checking restriction flags.'
            });
            break;
          }
        }
      }
    }

    if (checksEvaluated === 0) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'No hash-based routing or location.href.split("#")[0] share-URL builders detected in repository.',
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
