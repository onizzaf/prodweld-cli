import {
  findCallExpressions,
  findPropertyAssignments,
  isTypeScriptAstAvailable,
  parseSourceFile,
  walkAst
} from '../../analysis/astHelper.js';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import { findLineNumber, getStrippedCode } from './lexingHelpers.js';
import { getProductionFiles, isEphemeralVerificationScriptPath } from '../../runner/posixPathUtils.js';
import { hasHostGuardHelperCall } from './checks/hostHeaderRebindingChecks.js';

const AUDITOR_ID = 'desktop-companion-security';
const BUG_ELECTRON_PREFS = 'electron-insecure-webpreferences';
const BUG_ELECTRON_IPC = 'electron-unvalidated-ipc-or-shell';
const BUG_NON_LOOPBACK = 'local-server-non-loopback-bind';
const BUG_MISSING_GUARD = 'local-server-missing-host-or-token-guard';
const BUG_TOKEN_OR_EXPORT_LEAK = 'local-server-token-or-export-leak';
const BUG_HOST_HEADER_REBINDING = 'host-header-dns-rebinding';
const BUG_LOCALHOST_ORIGIN_REJECT = 'localhost-bridge-missing-origin-rejection';

const ORIGIN_REJECTION_GUARD_RE =
  /headers\.origin\b|headers\[['"]origin['"]\]|getHeader\s*\(\s*['"]origin['"]\s*\)|headers\.get\s*\(\s*['"]origin['"]\s*\)|\b(?:isAllowedOrigin|originHeader|rejectOrigin|checkOrigin|assertOriginAndFetchMetadata|assertAllowedOrigin|validateOrigin)\b/i;

const HOST_HEADER_URL_BUILD_RE =
  /(?:https?:\/\/[^`"'\n]{0,8}\$\{[^}\n]*(?:req\.headers(?:\.host|\[['"](?:x-forwarded-)?host['"]\])|headers\.get\s*\(\s*['"](?:x-forwarded-)?host['"]\s*\))|new\s+URL\s*\([^,\n]+,\s*(?:`https?:\/\/\$\{|['"]https?:\/\/['"]\s*\+)[^)\n]*(?:req\.headers(?:\.host|\[['"](?:x-forwarded-)?host['"]\])|headers\.get\s*\(\s*['"](?:x-forwarded-)?host['"]\s*\)))/i;
const HOST_ALLOWLIST_GUARD_RE =
  /\b(?:ALLOWED_HOSTS|HOST_ALLOWLIST|TRUSTED_HOSTS|trustedHosts|allowedHosts|isAllowedHost|isLoopbackHost|assertLocalHostHeader|validateHost)\b/i;
const LOCAL_WILDCARD_ORIGIN_ECHO_RE =
  /['"]Access-Control-Allow-Origin['"]\s*[,:]\s*(?:req\.headers\.origin|req\.headers\[['"]origin['"]\]|headers\.get\s*\(\s*['"]origin['"]\s*\))/i;

const SEC_FETCH_SITE_GUARD_RE = /sec-fetch-site|assertOriginAndFetchMetadata/i;
const GET_BOOTSTRAP_TOKEN_RE =
  /method\s*===\s*['"]GET['"][\s\S]{0,280}\b(?:csrfToken|authToken|sessionToken|apiToken|launchToken)\b/i;
const GET_EXPORT_ROUTE_RE =
  /\/api\/(?:export|backup|download|files?)\b|pathname\s*===\s*['"]\/(?:export|backup|download)['"]/i;
const AUTH_SESSION_CHECK_RE =
  /\brequire(?:Operator|Authenticated)?Session\b|\bgetSession\b|\bassertAuth\b|\bconstantTimeTokenMatch\b|\btimingSafeEqual\b|\bverifyToken\b/i;

const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|\.git|dist|out|coverage|fixtures|\.next|playwright-report|test-results|__tests__|packages\/core\/src\/auditors)\/|\.(?:test|spec)\.[a-z]+$|\.auditor\.[a-z]+$|\.d\.ts$/i;
const SOURCE_FILE_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs|mts)$/i;
const TAURI_CONF_RE = /(?:^|\/)tauri\.conf\.json$/i;

const ELECTRON_SIGNAL_RE =
  /(?:from\s+|require\s*\(\s*)['"]electron['"]|\bBrowserWindow\b|\bipcMain\b|\bwebPreferences\b|\bshell\.openExternal\b/;
const TAURI_SIGNAL_RE = /@tauri-apps\//;
const HTTP_SERVER_IMPORT_RE =
  /(?:from\s+|require\s*\(\s*)['"](?:node:)?https?['"]|\bhttps?\.createServer\s*\(/;
const CREATE_SERVER_RE = /\bcreateServer\s*\(/;

const NON_LOOPBACK_HOST_LITERAL_RE = /^['"`](?:0\.0\.0\.0|::|::0|\*)['"`]$/;
const DEFAULT_NON_LOOPBACK_VAR_RE =
  /\b(?:const|let|var)\s+host\b[^=\n]{0,40}=\s*[^;\n]{0,80}['"](?:0\.0\.0\.0|::)['"]/i;

const HOST_GUARD_RE =
  /\bassertLocalHostHeader\b|\bisLoopbackHost\b|\ballowedHosts?\b|\bALLOWED_HOSTS?\b|(?:headers\.host|headers\[['"]host['"]\])\s*(?:(?:===|!==|==|!=)(?![=])(?!\s*(?:undefined|null)\b)|\??\.(?:match|includes|startsWith)\s*\()|\bhost\s*(?:===?|!==?)\s*['"](?:127\.0\.0\.1|localhost|::1)(?::\d+)?['"]|\bhost\s*\??\.(?:match|includes|startsWith)\s*\(\s*(?:['"](?:127\.0\.0\.1|localhost|::1)|\/|\^)|\bALLOWED_[\w$]*\.(?:has|includes)\s*\([^)]*host/i;
const TOKEN_OR_AUTH_GUARD_RE =
  /\blaunchToken\b|\bconstantTimeTokenMatch\b|\btimingSafeEqual\b|\bauthorization\b|\brequireOperatorSession\b|\brequireSession\b|\bsessionStore\b|\bHttpOnly\b|\bpairToken\b|\bbearer\b|\bverifyToken\b|\bgetSession\b/i;
const MUTATING_OR_API_SERVER_RE =
  /\/api\/|method\s*===\s*['"](?:POST|PUT|DELETE|PATCH)['"]|child_process|\bexec(?:Sync|File)?\s*\(|\bspawn\s*\(|fs\.writeFile|fs\.unlink|fs\.rm/i;
const STRICT_API_OR_MUTATION_RE =
  /\/api\/|method\s*===\s*['"](?:POST|PUT|DELETE|PATCH)['"]/i;
const LOOPBACK_SCRIPT_RE = /(?:^|\/)scripts\//i;
const LOOPBACK_BIND_RE = /['"](?:127\.0\.0\.1|localhost|::1)['"]|listen\s*\(\s*0\s*[,)]/i;
const STATIC_EPHEMERAL_ONLY_RE =
  /listen\s*\(\s*0\s*,\s*['"]127\.0\.0\.1['"]/i;

const URL_PROTOCOL_VALIDATION_RE =
  /\.protocol\s*(?:===?|!==?)\s*['"]https?:['"]|['"]https?:['"]\s*(?:===?|!==?)\s*[\w$.]*\.protocol\b|\.(?:has|includes)\s*\(\s*(?:[\w$]+\.)*protocol\b|\bALLOWED_(?:ORIGINS|HOSTS|URLS|PROTOCOLS)\s*\.(?:has|includes)\s*\(|\bstartsWith\s*\(\s*['"]https:\/\/['"]\)|\b(?:validateUrl|isSafeUrl)\s*\(/i;

function collectOpenExternalScopes(code: string, filePath: string): Map<string, string> {
  const parsed = parseSourceFile(filePath, code);
  if (!parsed) return new Map();
  const { ts, sourceFile } = parsed;
  const scopes = new Map<string, string>();

  const isFunctionLike = (node: any): boolean =>
    ts.isFunctionDeclaration(node) ||
    ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node) ||
    ts.isGetAccessor(node) ||
    ts.isSetAccessor(node) ||
    ts.isConstructorDeclaration(node);

  const isOpenExternalCall = (expr: any): boolean => {
    if (ts.isPropertyAccessExpression(expr) && expr.name.text === 'openExternal') return true;
    if (
      ts.isElementAccessExpression(expr) &&
      expr.argumentExpression &&
      (ts.isStringLiteral(expr.argumentExpression) || ts.isNoSubstitutionTemplateLiteral(expr.argumentExpression)) &&
      expr.argumentExpression.text === 'openExternal'
    ) {
      return true;
    }
    return ts.isIdentifier(expr) && expr.text === 'openExternal';
  };

  const stripNestedFnBodies = (rootNode: any): string => {
    const start = rootNode.getStart(sourceFile);
    const end = rootNode.getEnd();
    const raw = code.slice(start, end);
    const blankRanges: Array<[number, number]> = [];
    walkAst(ts, rootNode, (cur) => {
      if (cur !== rootNode && isFunctionLike(cur) && cur.body) {
        blankRanges.push([cur.body.getStart(sourceFile) - start, cur.body.getEnd() - start]);
        return false;
      }
    });
    if (blankRanges.length === 0) return raw;
    blankRanges.sort((a, b) => a[0] - b[0]);
    let out = '';
    let cursor = 0;
    for (const [s, e] of blankRanges) {
      if (s > cursor) out += raw.slice(cursor, s);
      out += '{}';
      cursor = Math.max(cursor, e);
    }
    if (cursor < raw.length) out += raw.slice(cursor);
    return out;
  };

  const stack: Array<{ node: any; enclosingFnNode: any | undefined; enclosingCondNode: any | undefined }> = [
    { node: sourceFile, enclosingFnNode: undefined, enclosingCondNode: undefined }
  ];
  while (stack.length > 0) {
    const { node, enclosingFnNode, enclosingCondNode } = stack.pop()!;
    const nextFn = isFunctionLike(node) ? node : enclosingFnNode;
    const nextCond =
      !nextFn && (ts.isIfStatement(node) || ts.isConditionalExpression(node))
        ? node
        : enclosingCondNode;

    if (ts.isCallExpression(node) && isOpenExternalCall(node.expression)) {
      const targetScope = nextFn ?? nextCond ?? node;
      scopes.set(`${node.pos}:${node.end}`, stripNestedFnBodies(targetScope));
    }

    const children: any[] = [];
    ts.forEachChild(node, (child: any) => {
      children.push(child);
    });
    for (let i = children.length - 1; i >= 0; i--) {
      stack.push({ node: children[i], enclosingFnNode: nextFn, enclosingCondNode: nextCond });
    }
  }
  return scopes;
}
const IPC_VALIDATION_RE =
  /\bsenderFrame\b|\bevent\.sender\b|\bvalidateSender\b|\bassertOrigin\b|\bALLOWED_|\bschema\b|\bsafeParse\b|\bzod\b|\btypeof\s+\w+\s*[!=]==|\bstartsWith\s*\(|\bvalidate[A-Z]\w*\s*\(/;
const DANGEROUS_IPC_SINK_RE =
  /\bchild_process\b|\bexec(?:Sync|File)?\s*\(|\bspawn(?:Sync)?\s*\(|\bshell\.openExternal\s*\(|\bfs\.writeFile|\bfs\.unlink|\bfs\.rm(?:Sync)?\s*\(/;

export const auditor: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcDesktop — Electron, Tauri & Local Companion Security Auditor',
  description:
    'Inspects Electron webPreferences, IPC/shell handlers, Tauri CSP configuration, and local companion HTTP servers for non-loopback binds or missing Host/token guards.',
  bugClasses: [
    BUG_ELECTRON_PREFS,
    BUG_ELECTRON_IPC,
    BUG_NON_LOOPBACK,
    BUG_MISSING_GUARD,
    BUG_TOKEN_OR_EXPORT_LEAK,
    BUG_HOST_HEADER_REBINDING,
    BUG_LOCALHOST_ORIGIN_REJECT
  ],
  run(ctx) {
    if (!isTypeScriptAstAvailable()) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'TypeScript AST parser unavailable in this runtime; skipped AST-backed checks.',
        findings: []
      };
    }

    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(normPath)) continue;

      // Tauri JSON configuration check
      if (TAURI_CONF_RE.test(normPath)) {
        const raw = file.readText();
        if (!raw.trim()) continue;
        checksEvaluated++;
        try {
          const parsed = JSON.parse(raw) as Record<string, any>;
          const security = parsed?.app?.security ?? parsed?.tauri?.security;
          if (security && (security.csp === null || security.dangerousDisableAssetCspModification === true)) {
            findings.push({
              id: `tauri-csp-disabled-${normPath}`,
              auditorId: AUDITOR_ID,
              bugClass: BUG_ELECTRON_PREFS,
              severity: 'P0',
              title: `Tauri CSP disabled in ${normPath}`,
              detail:
                'Setting security.csp to null or dangerousDisableAssetCspModification to true disables WebView script isolation and widens XSS to native command execution.',
              evidence: security.csp === null ? 'security.csp: null' : 'dangerousDisableAssetCspModification: true',
              filePath: normPath,
              recommendation:
                'Configure a strict Tauri CSP policy (e.g., "default-src \'self\'; script-src \'self\'") and keep asset CSP modification enabled.'
            });
          }
        } catch {
          // ignore malformed json
        }
        continue;
      }

      if (!SOURCE_FILE_RE.test(normPath)) continue;

      const raw = file.readText();
      if (!raw.trim()) continue;
      const stripped = getStrippedCode(file);

      const hasElectron = ELECTRON_SIGNAL_RE.test(stripped);
      const hasTauri = TAURI_SIGNAL_RE.test(stripped);
      const hasHttpServer = HTTP_SERVER_IMPORT_RE.test(stripped) && CREATE_SERVER_RE.test(stripped);
      const hasHostHeaderUrl = HOST_HEADER_URL_BUILD_RE.test(stripped);
      const hasLocalOriginEcho = hasHttpServer && LOCAL_WILDCARD_ORIGIN_ECHO_RE.test(stripped);

      if (!hasElectron && !hasTauri && !hasHttpServer && !hasHostHeaderUrl) continue;

      // 1. Electron insecure webPreferences (AST-based for multi-line objects)
      if (hasElectron) {
        checksEvaluated++;
        const props = findPropertyAssignments(
          stripped,
          [
            'nodeIntegration',
            'contextIsolation',
            'webSecurity',
            'allowRunningInsecureContent',
            'enableRemoteModule',
            'sandbox'
          ],
          normPath
        );

        const insecureProps: Array<{ prop: string; value: string; line: number }> = [];
        for (const p of props) {
          const val = p.valueText.trim();
          if (
            (p.prop === 'nodeIntegration' && val === 'true') ||
            (p.prop === 'contextIsolation' && val === 'false') ||
            (p.prop === 'webSecurity' && val === 'false') ||
            (p.prop === 'allowRunningInsecureContent' && val === 'true') ||
            (p.prop === 'enableRemoteModule' && val === 'true') ||
            (p.prop === 'sandbox' && val === 'false')
          ) {
            insecureProps.push({ prop: p.prop, value: val, line: p.line });
          }
        }

        if (insecureProps.length > 0) {
          const summary = insecureProps.map((i) => `${i.prop}: ${i.value}`).join(', ');
          findings.push({
            id: `electron-insecure-webprefs-${normPath}-${insecureProps[0]!.line}`,
            auditorId: AUDITOR_ID,
            bugClass: BUG_ELECTRON_PREFS,
            severity: 'P0',
            title: `Insecure Electron webPreferences in ${normPath}`,
            detail:
              `BrowserWindow webPreferences weaken renderer isolation (${summary}), allowing untrusted content or XSS to escalate to host OS code execution.`,
            evidence: `${summary} (line ${insecureProps[0]!.line})`,
            filePath: normPath,
            line: insecureProps[0]!.line,
            recommendation:
              'Set nodeIntegration: false, contextIsolation: true, sandbox: true, webSecurity: true, and allowRunningInsecureContent: false.'
          });
        }

        // 2. Unvalidated Electron IPC or shell.openExternal
        const ipcCalls = findCallExpressions(
          stripped,
          ['ipcMain.handle', 'ipcMain.on', 'shell.openExternal'],
          normPath
        );
        const openExternalScopes = ipcCalls.some((c) => c.callee.endsWith('openExternal'))
          ? collectOpenExternalScopes(stripped, normPath)
          : new Map<string, string>();

        for (const call of ipcCalls) {
          checksEvaluated++;
          if (call.callee.endsWith('openExternal')) {
            const firstArg = call.argsText[0]?.trim() ?? '';
            const isStaticHttps = /^['"`]https:\/\/[^'"`${}]+['"`]$/.test(firstArg);
            const scopeKey = call.node ? `${call.node.pos}:${call.node.end}` : '';
            const enclosingBody = openExternalScopes.get(scopeKey) ?? call.text;
            if (!isStaticHttps && !URL_PROTOCOL_VALIDATION_RE.test(enclosingBody)) {
              findings.push({
                id: `electron-shell-openexternal-${normPath}-${call.line}`,
                auditorId: AUDITOR_ID,
                bugClass: BUG_ELECTRON_IPC,
                severity: 'P1',
                title: `Unvalidated shell.openExternal call in ${normPath}`,
                detail:
                  'Passing dynamic URLs to shell.openExternal without validating protocol (https: only) can trigger arbitrary OS protocol handlers or file execution.',
                evidence: `${call.callee}(${firstArg.slice(0, 60)}) at line ${call.line}`,
                filePath: normPath,
                line: call.line,
                recommendation:
                  'Parse the URL with new URL(raw) and allow only "https:" (or explicit safe host allowlist) before calling shell.openExternal.'
              });
            }
          } else {
            const handlerBody = call.argsText[1] ?? call.text;
            if (DANGEROUS_IPC_SINK_RE.test(handlerBody) && !IPC_VALIDATION_RE.test(handlerBody)) {
              findings.push({
                id: `electron-ipc-unvalidated-${normPath}-${call.line}`,
                auditorId: AUDITOR_ID,
                bugClass: BUG_ELECTRON_IPC,
                severity: 'P1',
                title: `Unvalidated privileged IPC handler in ${normPath}`,
                detail:
                  'This ipcMain handler executes sensitive OS/filesystem/shell operations without validating the sender frame or input payload.',
                evidence: `${call.callee} executes dangerous sink at line ${call.line} without sender/input validation`,
                filePath: normPath,
                line: call.line,
                recommendation:
                  'Validate event.senderFrame.url origin and strictly schema-check all IPC arguments before invoking shell, child_process, or fs APIs.'
              });
            }
          }
        }
      }

      // 3 & 4. Local companion HTTP server bind & Host/token guards
      if (hasHttpServer) {
        checksEvaluated++;
        const listenCalls = findCallExpressions(stripped, ['listen'], normPath);
        let foundNonLoopback = false;

        for (const call of listenCalls) {
          const secondArg = call.argsText[1]?.trim() ?? '';
          if (NON_LOOPBACK_HOST_LITERAL_RE.test(secondArg)) {
            foundNonLoopback = true;
            findings.push({
              id: `local-server-non-loopback-${normPath}-${call.line}`,
              auditorId: AUDITOR_ID,
              bugClass: BUG_NON_LOOPBACK,
              severity: 'P1',
              title: `Local companion server binds non-loopback interface in ${normPath}`,
              detail:
                `Calling listen() with ${secondArg} exposes a local companion server to the LAN/network instead of loopback only (127.0.0.1).`,
              evidence: `${call.text.slice(0, 100)} (line ${call.line})`,
              filePath: normPath,
              line: call.line,
              recommendation:
                'Bind local companion servers strictly to "127.0.0.1" (or "::1") instead of "0.0.0.0" or "::".'
            });
          } else {
            const firstArg = call.argsText[0]?.trim() ?? '';
            if (/\bhost\s*:\s*['"`](?:0\.0\.0\.0|::|::0|\*)['"`]/.test(firstArg)) {
              foundNonLoopback = true;
              findings.push({
                id: `local-server-non-loopback-opt-${normPath}-${call.line}`,
                auditorId: AUDITOR_ID,
                bugClass: BUG_NON_LOOPBACK,
                severity: 'P1',
                title: `Local companion server binds non-loopback host option in ${normPath}`,
                detail:
                  'Server listen options specify a wildcard/non-loopback host, exposing local endpoints beyond localhost.',
                evidence: `${firstArg.slice(0, 100)} (line ${call.line})`,
                filePath: normPath,
                line: call.line,
                recommendation: 'Set host: "127.0.0.1" in server.listen options for local companion servers.'
              });
            }
          }
        }

        if (!foundNonLoopback) {
          const varMatch = DEFAULT_NON_LOOPBACK_VAR_RE.exec(stripped);
          if (varMatch) {
            const line = findLineNumber(raw, varMatch.index);
            findings.push({
              id: `local-server-host-var-${normPath}-${line}`,
              auditorId: AUDITOR_ID,
              bugClass: BUG_NON_LOOPBACK,
              severity: 'P1',
              title: `Local companion server defaults host to non-loopback address in ${normPath}`,
              detail:
                'The server host variable defaults to 0.0.0.0 or ::, exposing the local HTTP server to other devices on the network.',
              evidence: `${varMatch[0].trim()} (line ${line})`,
              filePath: normPath,
              line,
              recommendation: 'Default host strictly to "127.0.0.1".'
            });
          }
        }

        // Skip missing-guard check for purely static ephemeral preview servers, ephemeral QA/verification harnesses,
        // or read-only scripts/ loopback servers (keep production apps/desktop*, electron/, src/server/, server/ guarded).
        const isEphemeralVerificationHarness = isEphemeralVerificationScriptPath(normPath);
        const isEphemeralStaticOnly =
          STATIC_EPHEMERAL_ONLY_RE.test(stripped) && !MUTATING_OR_API_SERVER_RE.test(stripped);
        const isReadOnlyLoopbackScript =
          LOOPBACK_SCRIPT_RE.test(normPath) &&
          LOOPBACK_BIND_RE.test(stripped) &&
          !STRICT_API_OR_MUTATION_RE.test(stripped);

        if (
          !isEphemeralVerificationHarness &&
          !isEphemeralStaticOnly &&
          !isReadOnlyLoopbackScript &&
          MUTATING_OR_API_SERVER_RE.test(stripped)
        ) {
          const hasHostGuard = HOST_GUARD_RE.test(stripped) || hasHostGuardHelperCall(stripped);
          const hasTokenGuard = TOKEN_OR_AUTH_GUARD_RE.test(stripped);
          if (!hasHostGuard && !hasTokenGuard) {
            const createMatch = CREATE_SERVER_RE.exec(stripped);
            const line = createMatch ? findLineNumber(raw, createMatch.index) : 1;
            findings.push({
              id: `local-server-missing-guard-${normPath}-${line}`,
              auditorId: AUDITOR_ID,
              bugClass: BUG_MISSING_GUARD,
              severity: 'P1',
              title: `Local HTTP server lacks Host header and token/session guard in ${normPath}`,
              detail:
                'A local companion HTTP server exposing /api/ or mutating routes lacks both Host-header validation (DNS rebinding protection) and session/token authentication.',
              evidence: `createServer() handles API/mutating requests at line ${line} with no Host or token guard`,
              filePath: normPath,
              line,
              recommendation:
                'Validate req.headers.host against exact loopback hostnames/ports and require a high-entropy launch token exchanged for an HttpOnly session cookie (or constant-time Bearer token).'
            });
          }

          // 5. Local companion token/export leak or missing Sec-Fetch-Site check
          const bootstrapLeak = GET_BOOTSTRAP_TOKEN_RE.exec(stripped);
          const bootstrapAuthWindow = bootstrapLeak
            ? stripped.slice(
                Math.max(0, bootstrapLeak.index - 40),
                bootstrapLeak.index + bootstrapLeak[0].length + 160
              )
            : '';
          if (
            bootstrapLeak &&
            !AUTH_SESSION_CHECK_RE.test(bootstrapAuthWindow) &&
            !/if\s*\(\s*session\b|authenticated/.test(bootstrapAuthWindow)
          ) {
            const line = findLineNumber(raw, bootstrapLeak.index);
            findings.push({
              id: `${BUG_TOKEN_OR_EXPORT_LEAK}-bootstrap-${normPath}-${line}`,
              auditorId: AUDITOR_ID,
              bugClass: BUG_TOKEN_OR_EXPORT_LEAK,
              severity: 'P1',
              title: `Unauthenticated GET bootstrap route exposes auth/mutation token in ${normPath}`,
              detail:
                'Returning CSRF, session, or mutation tokens from an unauthenticated GET endpoint lets local/browser callers harvest control credentials.',
              evidence: bootstrapLeak[0].replace(/\s+/g, ' ').slice(0, 120),
              filePath: normPath,
              line,
              recommendation: 'Return mutation tokens only after authenticating a session cookie or constant-time launch token.'
            });
          } else if (GET_EXPORT_ROUTE_RE.test(stripped) && !AUTH_SESSION_CHECK_RE.test(stripped)) {
            const expMatch = GET_EXPORT_ROUTE_RE.exec(stripped)!;
            const line = findLineNumber(raw, expMatch.index);
            findings.push({
              id: `${BUG_TOKEN_OR_EXPORT_LEAK}-export-${normPath}-${line}`,
              auditorId: AUDITOR_ID,
              bugClass: BUG_TOKEN_OR_EXPORT_LEAK,
              severity: 'P1',
              title: `Unauthenticated local export/download route in ${normPath}`,
              detail:
                'Sensitive GET export/backup/download routes on a local companion server should enforce session or token authentication.',
              evidence: expMatch[0],
              filePath: normPath,
              line,
              recommendation: 'Protect export/backup/file GET endpoints with requireAuthenticatedSession or constant-time token verification.'
            });
          } else if (STRICT_API_OR_MUTATION_RE.test(stripped) && !SEC_FETCH_SITE_GUARD_RE.test(stripped) && !/assertOriginAndFetchMetadata/.test(stripped)) {
            const createMatch = CREATE_SERVER_RE.exec(stripped);
            const line = createMatch ? findLineNumber(raw, createMatch.index) : 1;
            findings.push({
              id: `${BUG_TOKEN_OR_EXPORT_LEAK}-fetchsite-${normPath}-${line}`,
              auditorId: AUDITOR_ID,
              bugClass: BUG_TOKEN_OR_EXPORT_LEAK,
              severity: 'P1',
              title: `Local companion API server omits Sec-Fetch-Site cross-site guard in ${normPath}`,
              detail:
                'Mutating local /api/ servers should inspect Sec-Fetch-Site (rejecting cross-site browser requests) in addition to Origin and Host checks.',
              evidence: `createServer() handles /api/ mutations without Sec-Fetch-Site check (line ${line})`,
              filePath: normPath,
              line,
              recommendation: 'Reject /api/ requests when req.headers["sec-fetch-site"] is not "same-origin".'
            });
          }

          const hasConstTimeHeaderAuth =
            /\b(?:constantTimeTokenMatch|timingSafeEqual)\s*\([\s\S]{0,120}\bauthorization\b/i.test(stripped);
          if (
            LOOPBACK_BIND_RE.test(stripped) &&
            !ORIGIN_REJECTION_GUARD_RE.test(stripped) &&
            !(hasConstTimeHeaderAuth && SEC_FETCH_SITE_GUARD_RE.test(stripped))
          ) {
            const createMatch = CREATE_SERVER_RE.exec(stripped);
            const line = createMatch ? findLineNumber(raw, createMatch.index) : 1;
            findings.push({
              id: `${BUG_LOCALHOST_ORIGIN_REJECT}-${normPath}-${line}`,
              auditorId: AUDITOR_ID,
              bugClass: BUG_LOCALHOST_ORIGIN_REJECT,
              severity: 'P1',
              title: `Loopback HTTP bridge lacks browser Origin header rejection in ${normPath}`,
              detail:
                'A loopback HTTP control server accepting browser requests without validating or rejecting the Origin header is vulnerable to cross-site localhost CSRF from any webpage the user visits.',
              evidence: `Loopback createServer() handles API/mutating requests at line ${line} without checking Origin header`,
              filePath: normPath,
              line,
              recommendation:
                'Reject requests with a disallowed or unexpected req.headers.origin header (HTTP 403) before executing any control or API handler.'
            });
          }
        }
      }

      // 6. Host-header injection / DNS rebinding guard (CWE-290 / CWE-346 / CWE-1286)
      if (hasHostHeaderUrl || hasLocalOriginEcho) {
        const hit = HOST_HEADER_URL_BUILD_RE.exec(stripped) ?? LOCAL_WILDCARD_ORIGIN_ECHO_RE.exec(stripped);
        if (hit) {
          const localWindow = stripped.slice(
            Math.max(0, hit.index - 220),
            Math.min(stripped.length, hit.index + hit[0].length + 180)
          );
          if (!HOST_ALLOWLIST_GUARD_RE.test(localWindow) && !hasHostGuardHelperCall(localWindow)) {
            checksEvaluated++;
            const line = findLineNumber(raw, hit.index);
            findings.push({
              id: `${BUG_HOST_HEADER_REBINDING}-${normPath}-${line}`,
              auditorId: AUDITOR_ID,
              bugClass: BUG_HOST_HEADER_REBINDING,
              severity: 'P1',
              title: `Unvalidated Host / X-Forwarded-Host or reflected Origin in ${normPath}`,
              detail:
                'Constructing URLs/redirects directly from unvalidated Host/X-Forwarded-Host headers or echoing arbitrary Origin headers enables password-reset poisoning, cache poisoning, and DNS-rebinding bypasses.',
              evidence: `${hit[0].replace(/\s+/g, ' ').slice(0, 120)} (line ${line})`,
              filePath: normPath,
              line,
              recommendation:
                'Use a configured canonical origin constant (e.g., PUBLIC_APP_ORIGIN) or validate Host/Origin strictly against an explicit ALLOWED_HOSTS/loopback allowlist before constructing URLs or CORS headers.'
            });
          }
        }
      }
    }

    if (checksEvaluated === 0) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'No Electron, Tauri, or local companion HTTP server code detected in repository.',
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
