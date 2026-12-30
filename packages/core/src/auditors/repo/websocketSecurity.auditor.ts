import {
  findEventListeners,
  isTypeScriptAstAvailable,
  parseSourceFile,
  resolveImportedSymbols,
  walkAst
} from '../../analysis/astHelper.js';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import { getStrippedCode } from './lexingHelpers.js';
import { getProductionFiles } from '../../runner/posixPathUtils.js';

const AUDITOR_ID = 'websocket-security';
const BUG_WS_ORIGIN = 'websocket-missing-origin-check';
const BUG_WS_AUTH = 'websocket-unauthenticated-connection';
const BUG_WS_PAYLOAD = 'websocket-missing-payload-limit';

const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|\.git|dist|out|coverage|fixtures|\.next|playwright-report|test-results|__tests__|packages\/core\/src\/auditors)\/|\.(?:test|spec)\.[a-z]+$|\.auditor\.[a-z]+$|\.d\.ts$/i;
const SOURCE_FILE_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs|mts)$/i;

const WS_MODULES = new Set(['ws', 'ws/index.js', 'ws/lib/websocket-server.js']);
const SOCKET_IO_MODULES = new Set(['socket.io']);

const ORIGIN_CHECK_RE =
  /\bverifyClient\b[\s\S]{0,400}\borigin\b|\bheaders\.origin\b|\bheaders\[['"]origin['"]\]|\ballowedOrigins?\b|\bcheckOrigin\s*\(|\bisAllowedOrigin\s*\(/i;
const AUTH_SIGNAL_RE =
  /\bauthorization\b|\bheaders\.cookie\b|\bcookie\b|\btoken\b|\bjwt\b|\bverifyToken\b|\bverifySession\b|\bgetSession\b|\bauthenticate\b|\bapiKey\b|\bhandshake\.auth\b|\bhandshake\.headers\b|\btimingSafeEqual\b|\bconstantTime\b|\brequireAuth\b/i;

interface WsConstruction {
  kind: 'ws' | 'socket.io';
  line: number;
  optionsText: string;
  optionsNode?: any;
  varName?: string;
}

interface ParsedFileWsInfo {
  constructions: WsConstruction[];
  ts: any;
  sourceFile: any;
  declaredHandlers: Map<string, string>;
  declaredValues: Map<string, any>;
}

function unwrapExpression(ts: any, node: any): any {
  let cur = node;
  while (
    cur &&
    (ts.isParenthesizedExpression(cur) ||
      ts.isAsExpression?.(cur) ||
      ts.isSatisfiesExpression?.(cur) ||
      ts.isNonNullExpression?.(cur) ||
      ts.isTypeAssertionExpression?.(cur))
  ) {
    cur = cur.expression;
  }
  return cur;
}

function resolveExpressionNode(
  ts: any,
  node: any,
  declaredValues: Map<string, any>,
  seen: Set<string> = new Set()
): any {
  let cur = unwrapExpression(ts, node);
  while (cur && ts.isIdentifier(cur) && declaredValues.has(cur.text) && !seen.has(cur.text)) {
    seen.add(cur.text);
    cur = unwrapExpression(ts, declaredValues.get(cur.text));
  }
  return cur;
}

function getPropertyNameText(ts: any, nameNode: any): string | undefined {
  if (!nameNode) return undefined;
  if (ts.isIdentifier(nameNode)) return nameNode.text;
  if (ts.isStringLiteral(nameNode) || ts.isNoSubstitutionTemplateLiteral(nameNode)) {
    return nameNode.text;
  }
  return undefined;
}

function findObjectPropertyInitializer(ts: any, objNode: any, propName: string): any | undefined {
  if (!objNode || !ts.isObjectLiteralExpression(objNode)) return undefined;
  for (const prop of objNode.properties) {
    if (ts.isPropertyAssignment(prop) && getPropertyNameText(ts, prop.name) === propName) {
      return prop.initializer;
    }
    if (ts.isShorthandPropertyAssignment(prop) && prop.name.text === propName) {
      return prop.name;
    }
  }
  return undefined;
}

function isCatchAllOriginRegex(pattern: string, flags: string): boolean {
  const safeFlags = flags.replace(/[gy]/g, '');
  try {
    const re = new RegExp(pattern, safeFlags);
    return (
      re.test('https://evil-attacker.invalid') &&
      re.test('http://untrusted-origin.example')
    );
  } catch {
    return false;
  }
}

function isUnconditionalOriginCallback(ts: any, sourceFile: any, fnNode: any): boolean {
  const firstParam = fnNode.parameters?.[0];
  const originParamName =
    firstParam && ts.isIdentifier(firstParam.name) ? firstParam.name.text : undefined;
  const bodyText = fnNode.body ? fnNode.body.getText(sourceFile) : '';

  const callsAllowTrue =
    /\b\w+\s*\(\s*null\s*,\s*true\s*\)/.test(bodyText) ||
    /\breturn\s+true\b/.test(bodyText);
  if (!callsAllowTrue) return false;

  if (!originParamName) return true;
  const paramRefRe = new RegExp(`\\b${originParamName.replace(/\$/g, '\\$')}\\b`);
  if (!paramRefRe.test(bodyText)) return true;

  // Parameter appears, but verify it participates in an actual check rather than e.g. `void origin;`
  const checksOrigin =
    /\bif\s*\(/.test(bodyText) ||
    /\?/.test(bodyText) ||
    /(?:===?|!==?)/.test(bodyText) ||
    /\.(?:has|includes|test|match|startsWith|endsWith)\s*\(/.test(bodyText) ||
    /\b(?:isAllowed|isTrusted|checkOrigin|validateOrigin)\w*\s*\(/i.test(bodyText);
  return !checksOrigin;
}

function checkSocketIoCorsOrigin(
  ts: any,
  sourceFile: any,
  optionsNode: any,
  declaredValues: Map<string, any>
): { invalid: boolean; evidence: string } {
  const resolvedOptions = resolveExpressionNode(ts, optionsNode, declaredValues);
  const rawCorsNode = findObjectPropertyInitializer(ts, resolvedOptions, 'cors');
  if (!rawCorsNode) {
    return { invalid: true, evidence: 'No cors.origin allowlist configured' };
  }
  const corsNode = resolveExpressionNode(ts, rawCorsNode, declaredValues);
  const rawOriginNode = findObjectPropertyInitializer(ts, corsNode, 'origin');
  if (!rawOriginNode) {
    return { invalid: true, evidence: 'No cors.origin allowlist configured' };
  }
  const originNode = resolveExpressionNode(ts, rawOriginNode, declaredValues);

  const originText = rawOriginNode.getText(sourceFile).trim();

  if (ts.isStringLiteral(originNode) || ts.isNoSubstitutionTemplateLiteral(originNode)) {
    if (originNode.text.trim() === '*') {
      return { invalid: true, evidence: `cors.origin set to ${originText}` };
    }
    return { invalid: false, evidence: '' };
  }

  if (originNode.kind === ts.SyntaxKind.TrueKeyword) {
    return { invalid: true, evidence: 'cors.origin set to true' };
  }

  if (ts.isArrayLiteralExpression(originNode)) {
    if (originNode.elements.length === 0) {
      return { invalid: true, evidence: 'cors.origin set to empty array []' };
    }
    for (const rawElem of originNode.elements) {
      const elem = resolveExpressionNode(ts, rawElem, declaredValues);
      if (
        (ts.isStringLiteral(elem) || ts.isNoSubstitutionTemplateLiteral(elem)) &&
        elem.text.trim() === '*'
      ) {
        return { invalid: true, evidence: `cors.origin array contains wildcard "*" (${originText})` };
      }
      if (elem.kind === ts.SyntaxKind.TrueKeyword) {
        return { invalid: true, evidence: `cors.origin array contains true (${originText})` };
      }
      if (ts.isRegularExpressionLiteral(elem)) {
        const rawRe = elem.getText(sourceFile);
        const lastSlash = rawRe.lastIndexOf('/');
        if (lastSlash > 0 && isCatchAllOriginRegex(rawRe.slice(1, lastSlash), rawRe.slice(lastSlash + 1))) {
          return { invalid: true, evidence: `cors.origin array contains catch-all regex ${rawRe}` };
        }
      }
    }
    return { invalid: false, evidence: '' };
  }

  if (ts.isRegularExpressionLiteral(originNode)) {
    const rawRe = originNode.getText(sourceFile);
    const lastSlash = rawRe.lastIndexOf('/');
    if (lastSlash > 0 && isCatchAllOriginRegex(rawRe.slice(1, lastSlash), rawRe.slice(lastSlash + 1))) {
      return { invalid: true, evidence: `cors.origin set to catch-all regex ${rawRe}` };
    }
    return { invalid: false, evidence: '' };
  }

  if (
    ts.isNewExpression(originNode) &&
    ts.isIdentifier(originNode.expression) &&
    originNode.expression.text === 'RegExp' &&
    originNode.arguments &&
    originNode.arguments.length >= 1
  ) {
    const patArg = resolveExpressionNode(ts, originNode.arguments[0], declaredValues);
    const flagArg = originNode.arguments[1]
      ? resolveExpressionNode(ts, originNode.arguments[1], declaredValues)
      : undefined;
    if (ts.isStringLiteral(patArg) || ts.isNoSubstitutionTemplateLiteral(patArg)) {
      const flags =
        flagArg && (ts.isStringLiteral(flagArg) || ts.isNoSubstitutionTemplateLiteral(flagArg))
          ? flagArg.text
          : '';
      if (isCatchAllOriginRegex(patArg.text, flags)) {
        return { invalid: true, evidence: `cors.origin set to catch-all ${originText}` };
      }
    }
    return { invalid: false, evidence: '' };
  }

  if (ts.isArrowFunction(originNode) || ts.isFunctionExpression(originNode) || ts.isFunctionDeclaration(originNode)) {
    if (isUnconditionalOriginCallback(ts, sourceFile, originNode)) {
      return { invalid: true, evidence: `cors.origin callback unconditionally allows origins (${originText.slice(0, 80)})` };
    }
    return { invalid: false, evidence: '' };
  }

  return { invalid: false, evidence: '' };
}

function findWsServerConstructions(code: string, filePath: string): ParsedFileWsInfo | null {
  const imports = resolveImportedSymbols(code, filePath);
  const wsServerConstructors = new Set<string>();
  const wsDefaultNamespaces = new Set<string>();
  const socketIoConstructors = new Set<string>();

  for (const [localName, info] of imports.entries()) {
    if (WS_MODULES.has(info.moduleSpecifier)) {
      if (info.importedName === 'WebSocketServer' || info.importedName === 'Server') {
        wsServerConstructors.add(localName);
      } else if (info.importedName === 'default' || info.importedName === '*') {
        wsDefaultNamespaces.add(localName);
      }
    } else if (SOCKET_IO_MODULES.has(info.moduleSpecifier)) {
      if (info.importedName === 'Server' || info.importedName === 'default') {
        socketIoConstructors.add(localName);
      }
    }
  }

  if (
    wsServerConstructors.size === 0 &&
    wsDefaultNamespaces.size === 0 &&
    socketIoConstructors.size === 0
  ) {
    return null;
  }

  const parsed = parseSourceFile(filePath, code);
  if (!parsed) return null;
  const { ts, sourceFile } = parsed;

  const declaredHandlers = new Map<string, string>();
  const declaredValues = new Map<string, any>();
  walkAst(ts, sourceFile, (node) => {
    if (ts.isFunctionDeclaration(node) && node.name) {
      declaredHandlers.set(node.name.text, node.getText(sourceFile));
      declaredValues.set(node.name.text, node);
    } else if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      declaredValues.set(node.name.text, node.initializer);
      if (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer)) {
        declaredHandlers.set(node.name.text, node.initializer.getText(sourceFile));
      }
    }
  });

  const matches: WsConstruction[] = [];

  const getLine = (node: any): number =>
    sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;

  const extractOptions = (
    args: any[] | undefined,
    kind: 'ws' | 'socket.io'
  ): { text: string; node?: any } => {
    if (!args || args.length === 0) return { text: '' };
    const optArg = kind === 'socket.io' ? (args.length >= 2 ? args[1] : args[0]) : args[0];
    return optArg ? { text: optArg.getText(sourceFile), node: optArg } : { text: '' };
  };

  const stack: Array<{ node: any; assignedVarName: string | undefined }> = [
    { node: sourceFile, assignedVarName: undefined }
  ];
  while (stack.length > 0) {
    const { node, assignedVarName } = stack.pop()!;
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      stack.push({ node: node.initializer, assignedVarName: node.name.text });
      continue;
    }
    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isIdentifier(node.left)
    ) {
      stack.push({ node: node.right, assignedVarName: node.left.text });
      continue;
    }

    if (ts.isNewExpression(node)) {
      const expr = node.expression;
      if (ts.isIdentifier(expr)) {
        if (wsServerConstructors.has(expr.text)) {
          const opts = extractOptions(node.arguments, 'ws');
          matches.push({
            kind: 'ws',
            line: getLine(node),
            optionsText: opts.text,
            optionsNode: opts.node,
            ...(assignedVarName ? { varName: assignedVarName } : {})
          });
        } else if (socketIoConstructors.has(expr.text)) {
          const opts = extractOptions(node.arguments, 'socket.io');
          matches.push({
            kind: 'socket.io',
            line: getLine(node),
            optionsText: opts.text,
            optionsNode: opts.node,
            ...(assignedVarName ? { varName: assignedVarName } : {})
          });
        }
      } else if (ts.isPropertyAccessExpression(expr) && ts.isIdentifier(expr.expression)) {
        const receiver = expr.expression.text;
        const prop = expr.name.text;
        if (
          wsDefaultNamespaces.has(receiver) &&
          (prop === 'Server' || prop === 'WebSocketServer')
        ) {
          const opts = extractOptions(node.arguments, 'ws');
          matches.push({
            kind: 'ws',
            line: getLine(node),
            optionsText: opts.text,
            optionsNode: opts.node,
            ...(assignedVarName ? { varName: assignedVarName } : {})
          });
        }
      }
    }
    const children: any[] = [];
    ts.forEachChild(node, (child: any) => {
      children.push(child);
    });
    for (let i = children.length - 1; i >= 0; i--) {
      stack.push({ node: children[i], assignedVarName: undefined });
    }
  }
  if (matches.length === 0) return null;
  return { constructions: matches, ts, sourceFile, declaredHandlers, declaredValues };
}

function hasScopedSocketIoUseAuth(
  info: ParsedFileWsInfo,
  varName: string | undefined
): boolean {
  if (!varName) return false;
  const { ts, sourceFile, declaredHandlers } = info;
  let found = false;

  const isTargetIoReceiver = (expr: any): boolean => {
    if (ts.isIdentifier(expr) && expr.text === varName) return true;
    // Also support io.of('/ns').use(...)
    if (
      ts.isCallExpression(expr) &&
      ts.isPropertyAccessExpression(expr.expression) &&
      expr.expression.name.text === 'of' &&
      ts.isIdentifier(expr.expression.expression) &&
      expr.expression.expression.text === varName
    ) {
      return true;
    }
    return false;
  };

  walkAst(ts, sourceFile, (node) => {
    if (found) return 'stop';
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      node.expression.name.text === 'use' &&
      isTargetIoReceiver(node.expression.expression) &&
      node.arguments.length >= 1
    ) {
      const arg = node.arguments[0];
      const argText = ts.isIdentifier(arg)
        ? declaredHandlers.get(arg.text) ?? arg.getText(sourceFile)
        : arg.getText(sourceFile);
      if (AUTH_SIGNAL_RE.test(argText)) {
        found = true;
        return 'stop';
      }
    }
  });
  return found;
}

export const auditor: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcSocket — WebSocket & Socket.IO Server Security Auditor',
  description:
    'Resolves aliased ESM/CommonJS imports for ws and socket.io servers to enforce origin validation, connection authentication, and payload size limits.',
  bugClasses: [BUG_WS_ORIGIN, BUG_WS_AUTH, BUG_WS_PAYLOAD],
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
      if (SKIP_PATH_RE.test(normPath) || !SOURCE_FILE_RE.test(normPath)) continue;

      const raw = file.readText();
      if (!raw.trim()) continue;
      if (!/['"](?:ws|socket\.io)(?:\/[^'"]*)?['"]/.test(raw)) continue;

      const stripped = getStrippedCode(file);
      const wsInfo = findWsServerConstructions(stripped, normPath);
      if (!wsInfo) continue;

      const upgradeListeners = findEventListeners(stripped, ['upgrade'], normPath);
      const connectionListeners = findEventListeners(stripped, ['connection'], normPath);
      const hasUpgradeOriginGuard =
        upgradeListeners.some((l) => ORIGIN_CHECK_RE.test(l.handlerText)) ||
        (/\bverifyClient\b/.test(stripped) && ORIGIN_CHECK_RE.test(stripped));
      const hasUpgradeAuthGuard = upgradeListeners.some((l) => AUTH_SIGNAL_RE.test(l.handlerText));
      const hasConnectionAuthGuard = connectionListeners.some((l) =>
        AUTH_SIGNAL_RE.test(l.handlerText)
      );

      for (const ctor of wsInfo.constructions) {
        checksEvaluated++;

        // 1. Origin check
        if (ctor.kind === 'ws') {
          const hasVerifyOrigin =
            /\bverifyClient\b/.test(ctor.optionsText) &&
            (ORIGIN_CHECK_RE.test(ctor.optionsText) || ORIGIN_CHECK_RE.test(stripped));
          if (!hasVerifyOrigin && !hasUpgradeOriginGuard) {
            findings.push({
              id: `ws-missing-origin-${normPath}-${ctor.line}`,
              auditorId: AUDITOR_ID,
              bugClass: BUG_WS_ORIGIN,
              severity: 'P1',
              title: `WebSocket server missing Origin header validation in ${normPath}`,
              detail:
                'Cross-Site WebSocket Hijacking (CSWSH) allows malicious websites to open authenticated WebSocket connections when the server does not verify the Origin header.',
              evidence: `ws server created at line ${ctor.line} without verifyClient or upgrade Origin check`,
              filePath: normPath,
              line: ctor.line,
              recommendation:
                'Verify req.headers.origin against an exact allowlist inside verifyClient or the HTTP upgrade event handler before accepting the handshake.'
            });
          }
        } else {
          const corsCheck = checkSocketIoCorsOrigin(
            wsInfo.ts,
            wsInfo.sourceFile,
            ctor.optionsNode,
            wsInfo.declaredValues
          );
          if (corsCheck.invalid) {
            findings.push({
              id: `socketio-missing-origin-${normPath}-${ctor.line}`,
              auditorId: AUDITOR_ID,
              bugClass: BUG_WS_ORIGIN,
              severity: 'P1',
              title: `Socket.IO server missing strict CORS origin allowlist in ${normPath}`,
              detail:
                'Socket.IO server accepts connections without a restrictive CORS origin allowlist (or allows wildcard "*", array containing "*", true, catch-all regex, or unconditional callback).',
              evidence: `${corsCheck.evidence} at line ${ctor.line}`,
              filePath: normPath,
              line: ctor.line,
              recommendation:
                'Set cors: { origin: [EXACT_ALLOWED_ORIGINS], credentials: true } on the Socket.IO Server options.'
            });
          }
        }

        // 2. Authentication check
        const hasAuthInOpts =
          /\bverifyClient\b/.test(ctor.optionsText) &&
          (AUTH_SIGNAL_RE.test(ctor.optionsText) || AUTH_SIGNAL_RE.test(stripped));
        const hasIoUseAuth =
          ctor.kind === 'socket.io' && hasScopedSocketIoUseAuth(wsInfo, ctor.varName);
        const hasAuthGuard =
          hasAuthInOpts || hasUpgradeAuthGuard || hasConnectionAuthGuard || hasIoUseAuth;

        if (!hasAuthGuard) {
          findings.push({
            id: `ws-unauth-connection-${normPath}-${ctor.line}`,
            auditorId: AUDITOR_ID,
            bugClass: BUG_WS_AUTH,
            severity: 'P1',
            title: `WebSocket server lacks connection authentication in ${normPath}`,
            detail:
              'Incoming WebSocket connections are accepted without verifying a session cookie, JWT, Authorization header, or handshake auth token.',
            evidence: `${ctor.kind} server at line ${ctor.line} has no authentication check in verifyClient/upgrade/connection/use`,
            filePath: normPath,
            line: ctor.line,
            recommendation:
              'Authenticate clients during the upgrade handshake (verifyClient/upgrade) or Socket.IO io.use() middleware and close unauthenticated sockets immediately.'
          });
        }

        // 3. Payload limit check
        if (ctor.kind === 'ws') {
          if (!/\bmaxPayload\s*:/.test(ctor.optionsText)) {
            findings.push({
              id: `ws-missing-max-payload-${normPath}-${ctor.line}`,
              auditorId: AUDITOR_ID,
              bugClass: BUG_WS_PAYLOAD,
              severity: 'P2',
              title: `WebSocket server missing maxPayload limit in ${normPath}`,
              detail:
                'Without an explicit maxPayload limit, oversized WebSocket frames can exhaust server memory (DoS).',
              evidence: `ws server options at line ${ctor.line} omit maxPayload`,
              filePath: normPath,
              line: ctor.line,
              recommendation: 'Configure a conservative maxPayload (e.g., maxPayload: 64 * 1024).'
            });
          }
        } else if (!/\bmaxHttpBufferSize\s*:/.test(ctor.optionsText)) {
          findings.push({
            id: `socketio-missing-buffer-limit-${normPath}-${ctor.line}`,
            auditorId: AUDITOR_ID,
            bugClass: BUG_WS_PAYLOAD,
            severity: 'P2',
            title: `Socket.IO server missing maxHttpBufferSize limit in ${normPath}`,
            detail:
              'Without an explicit maxHttpBufferSize limit, large payloads can consume excessive memory per client socket.',
            evidence: `Socket.IO Server options at line ${ctor.line} omit maxHttpBufferSize`,
            filePath: normPath,
            line: ctor.line,
            recommendation:
              'Configure an explicit maxHttpBufferSize (e.g., maxHttpBufferSize: 1e5) matching your application protocol needs.'
          });
        }
      }
    }

    if (checksEvaluated === 0) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'No ws or socket.io WebSocket server code detected in repository.',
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
