import {
  findCallExpressions,
  findEventListeners,
  isTypeScriptAstAvailable,
  parseSourceFile,
  walkAst
} from '../../../analysis/astHelper.js';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../../types.js';
import { getStrippedCode } from '../lexingHelpers.js';
import { getProductionFiles } from '../../../runner/posixPathUtils.js';

const AUDITOR_ID = 'postmessage-origin';
const BUG_MISSING_ORIGIN = 'postmessage-missing-origin-check';
const BUG_WILDCARD_SECRET = 'postmessage-wildcard-secret-leak';
const BUG_BROADCAST_ACTION = 'broadcast-channel-unvalidated-action';

const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|\.git|dist|out|coverage|fixtures|\.next|playwright-report|test-results|__tests__|packages\/core\/src\/auditors)\/|\.(?:test|spec)\.[a-z]+$|\.auditor\.[a-z]+$|\.d\.ts$/i;
const SOURCE_FILE_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs|mts)$/i;

const BROADCAST_TARGET_HINT_RE = /\b(?:channel|bc|broadcastChannel)\b/i;

const NON_WINDOW_TARGET_RE =
  /\b(?:worker|port\d*|channel|bc|socket|ws|eventsource|sse|process|parentPort|child|childProcess|messagePort|sharedWorker|serviceWorker|broadcastChannel|webSocket|transport|server|client|cluster|emitter)\b/i;

const EXPLICIT_WINDOW_PROP_RE = /(?:^|\.)(?:contentWindow|defaultView|opener)$/;
const WINDOW_FRAMES_RE =
  /^(?:(?:window|self|globalThis|top|parent|opener)\.)?frames(?:\[[^\]]+\])?$/;
const MESSAGE_EVENT_SOURCE_RE = /^(?:e|ev|evt|event|msg|message)\.source$/;

const WINDOW_TARGET_ALLOWLIST_RE =
  /^(?:window|self|globalThis|global|top|parent|opener|frame|iframe|popup|frames(?:\[[^\]]+\])?)$|(?:^|\.)(?:contentWindow|defaultView|window|opener|top|parent)$|(?:^|\.)(?:[A-Za-z_$][\w$]*(?:Window|Win|Frame|Iframe|Popup)|(?:window|frame|iframe|popup)[A-Z_][\w$]*)$/i;

const BROWSER_VIEW_TARGET_RE = /(?:^|\.)[A-Za-z_$][\w$]*View$/;
const BROWSER_WINDOW_CONTEXT_RE =
  /\b(?:HTMLIFrameElement|contentWindow|window\.open|document\.defaultView)\b|:\s*Window\b|\bwindow\.(?:addEventListener|onmessage|postMessage|location)\b/;

function findWindowTypedTargets(code: string): Set<string> {
  const names = new Set<string>();
  const typedParamRe = /\b([A-Za-z_$][\w$]*)\s*\??:\s*Window\b/g;
  let m: RegExpExecArray | null;
  while ((m = typedParamRe.exec(code)) !== null) {
    if (m[1]) names.add(m[1]);
  }
  const windowAssignRe =
    /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:window\.open\s*\(|document\.defaultView(?![\w$.[])|[\w$.]+\.contentWindow(?![\w$.[])|(?:window|self|globalThis|top|parent|opener)(?![\w$.[]))/g;
  while ((m = windowAssignRe.exec(code)) !== null) {
    if (m[1]) names.add(m[1]);
  }
  return names;
}

function isWindowMessageTarget(
  target: string,
  windowTypedTargets: ReadonlySet<string>,
  hasBrowserWindowContext: boolean,
  options?: { isPostMessageCall?: boolean }
): boolean {
  const trimmed = target.trim();
  if (!trimmed) return false;
  if (EXPLICIT_WINDOW_PROP_RE.test(trimmed) || WINDOW_FRAMES_RE.test(trimmed)) {
    return true;
  }
  if (options?.isPostMessageCall && MESSAGE_EVENT_SOURCE_RE.test(trimmed)) {
    return true;
  }
  if (WINDOW_TARGET_ALLOWLIST_RE.test(trimmed)) {
    return !NON_WINDOW_TARGET_RE.test(trimmed);
  }
  if (windowTypedTargets.has(trimmed)) {
    return true;
  }
  if (
    hasBrowserWindowContext &&
    BROWSER_VIEW_TARGET_RE.test(trimmed) &&
    !NON_WINDOW_TARGET_RE.test(trimmed)
  ) {
    return true;
  }
  return false;
}

function findEventSourceTargets(code: string): Set<string> {
  const names = new Set<string>();
  const re = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*new\s+EventSource\s*\(/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(code)) !== null) {
    if (m[1]) names.add(m[1]);
  }
  return names;
}

function findBroadcastChannelTargets(code: string): Set<string> {
  const names = new Set<string>();
  const re = /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*new\s+BroadcastChannel\s*\(/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(code)) !== null) {
    if (m[1]) names.add(m[1]);
  }
  return names;
}

interface OnMessageAssignment {
  target: string;
  handlerText: string;
  line: number;
}

function findOnMessageAssignments(code: string, filePath: string): OnMessageAssignment[] {
  const parsed = parseSourceFile(filePath, code);
  if (!parsed) return [];
  const { ts, sourceFile } = parsed;

  const declaredHandlers = new Map<string, string>();
  walkAst(ts, sourceFile, (node) => {
    if (ts.isFunctionDeclaration(node) && node.name) {
      declaredHandlers.set(node.name.text, node.getText(sourceFile));
    } else if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.initializer &&
      (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))
    ) {
      declaredHandlers.set(node.name.text, node.initializer.getText(sourceFile));
    }
  });

  const matches: OnMessageAssignment[] = [];
  const getLine = (node: any): number =>
    sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;

  walkAst(ts, sourceFile, (node) => {
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken) {
      let target: string | undefined;
      if (ts.isPropertyAccessExpression(node.left) && node.left.name.text === 'onmessage') {
        target = node.left.expression.getText(sourceFile).replace(/\s+/g, '');
      } else if (
        ts.isElementAccessExpression(node.left) &&
        node.left.argumentExpression &&
        (ts.isStringLiteral(node.left.argumentExpression) ||
          ts.isNoSubstitutionTemplateLiteral(node.left.argumentExpression)) &&
        node.left.argumentExpression.text === 'onmessage'
      ) {
        target = node.left.expression.getText(sourceFile).replace(/\s+/g, '');
      } else if (ts.isIdentifier(node.left) && node.left.text === 'onmessage') {
        target = 'global';
      }

      if (target !== undefined) {
        const rhs = node.right;
        const handlerText = ts.isIdentifier(rhs)
          ? declaredHandlers.get(rhs.text) ?? rhs.getText(sourceFile)
          : rhs.getText(sourceFile);
        matches.push({ target, handlerText, line: getLine(node) });
      }
    }
  });
  return matches;
}

const ORIGIN_CHECK_RE =
  /\.origin\s*(?:===|!==)|(?:===|!==)\s*[\w$.]*\.origin\b|\.(?:has)\s*\(\s*[\w$.]*\.origin\b|\b(?:ALLOWED|TRUSTED|VALID|SAFE)_[A-Z0-9_]*\.includes\s*\(\s*[\w$.]*\.origin\b|\b(?:allowed|trusted|valid|safe)Origins?\.includes\s*\(\s*[\w$.]*\.origin\b/i;
const TAUTOLOGICAL_ORIGIN_CMP_RE = /\b([\w$.]+\.origin)\s*(?:===?|!==?)\s*\1\b/gi;

function hasStrictOriginCheck(text: string): boolean {
  const withoutTautologies = text.replace(TAUTOLOGICAL_ORIGIN_CMP_RE, ' ');
  return ORIGIN_CHECK_RE.test(withoutTautologies);
}
const SENSITIVE_PAYLOAD_RE =
  /\b(?:token|accessToken|access_token|refreshToken|idToken|id_token|secret|jwt|password|passwd|apiKey|api_key|credential|authHeader|authorization|bearer|sessionId|sessionToken|cookie|csrf|ssn|privateKey)\b/i;

const BROADCAST_SINK_RE =
  /(?:innerHTML|outerHTML|document\.write|\beval\s*\(|new\s+Function\s*\(|location\.(?:href|assign|replace)|window\.open\s*\(|\bfetch\s*\(|localStorage\.setItem|sessionStorage\.setItem|\bexec\s*\(|\[[^\]]*\.(?:action|command|type)\]\s*\()/i;
const BROADCAST_VALIDATION_RE =
  /\btypeof\b|\bswitch\s*\(|\bschema\b|\bsafeParse\b|\bzod\b|\bALLOWED_|\ballowlist\b|\bisValid[A-Z]\w*\s*\(|\bArray\.isArray\b|\.(?:has|includes)\s*\(/i;

export const postmessageOriginChecks: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcSignal — Cross-Window postMessage & BroadcastChannel Auditor',
  description:
    'Uses AST listener and call-expression analysis to detect missing event.origin checks on window message handlers, sensitive postMessage wildcard leaks, and unvalidated BroadcastChannel actions.',
  bugClasses: [BUG_MISSING_ORIGIN, BUG_WILDCARD_SECRET, BUG_BROADCAST_ACTION],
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
      if (!/\b(?:postMessage|BroadcastChannel|onmessage)\b|['"]message['"]/.test(raw)) {
        continue;
      }

      const stripped = getStrippedCode(file);
      const hasBroadcastChannel = /\bnew\s+BroadcastChannel\s*\(/.test(stripped);
      const eventSourceTargets = findEventSourceTargets(stripped);
      const broadcastChannelTargets = findBroadcastChannelTargets(stripped);
      const windowTypedTargets = findWindowTypedTargets(stripped);
      const hasBrowserWindowContext = BROWSER_WINDOW_CONTEXT_RE.test(stripped);

      // 1. Cross-window `message` listeners missing event.origin validation
      const messageListeners = findEventListeners(stripped, ['message'], normPath);
      for (const listener of messageListeners) {
        if (eventSourceTargets.has(listener.target)) {
          continue;
        }
        const isBroadcastTarget =
          broadcastChannelTargets.has(listener.target) ||
          (hasBroadcastChannel && BROADCAST_TARGET_HINT_RE.test(listener.target));
        if (isBroadcastTarget) {
          checksEvaluated++;
          const body = listener.handlerText;
          if (BROADCAST_SINK_RE.test(body) && !BROADCAST_VALIDATION_RE.test(body)) {
            findings.push({
              id: `broadcast-unvalidated-action-${normPath}-${listener.line}`,
              auditorId: AUDITOR_ID,
              bugClass: BUG_BROADCAST_ACTION,
              severity: 'P2',
              title: `Unvalidated BroadcastChannel message triggers action in ${normPath}`,
              detail:
                'A BroadcastChannel message listener feeds incoming data directly into a navigation, DOM, storage, or dynamic dispatch sink without validating message shape or allowed action types.',
              evidence: `${listener.target} message listener at line ${listener.line} lacks shape/allowlist validation`,
              filePath: normPath,
              line: listener.line,
              recommendation:
                'Validate event.data type/schema and switch on an explicit allowlist of known action strings before performing side effects.'
            });
          }
          continue;
        }
        if (!isWindowMessageTarget(listener.target, windowTypedTargets, hasBrowserWindowContext)) {
          continue;
        }

        checksEvaluated++;
        if (!hasStrictOriginCheck(listener.handlerText)) {
          // Check if the handler delegates to a helper defined in the file that validates origin
          const delegatesToOriginHelper =
            /\b(?:verifyOrigin|checkOrigin|validateOrigin|isAllowedOrigin|isTrustedOrigin)\s*\(/i.test(
              listener.handlerText
            ) && hasStrictOriginCheck(stripped);

          if (!delegatesToOriginHelper) {
            findings.push({
              id: `postmessage-missing-origin-${normPath}-${listener.line}`,
              auditorId: AUDITOR_ID,
              bugClass: BUG_MISSING_ORIGIN,
              severity: 'P1',
              title: `Window message listener missing event.origin check in ${normPath}`,
              detail:
                'Cross-window message handlers that skip strict event.origin verification accept spoofed payloads from any third-party frame or popup window.',
              evidence: `${listener.target}.addEventListener('message', ...) at line ${listener.line} lacks event.origin validation`,
              filePath: normPath,
              line: listener.line,
              recommendation:
                'Check event.origin strictly against an exact allowed origin (e.g., if (event.origin !== EXPECTED_ORIGIN) return;) before reading event.data.'
            });
          }
        }
      }

      // Check `.onmessage = (...) => { ... }` and `['onmessage'] = ...` unconditionally for window/self/globalThis and non-BC targets,
      // and for BroadcastChannel action validation when assigned to a BroadcastChannel instance.
      if (/\bonmessage\b/.test(stripped)) {
        const assignments = findOnMessageAssignments(stripped, normPath);
        for (const assign of assignments) {
          if (eventSourceTargets.has(assign.target)) continue;

          const isBroadcastTarget =
            broadcastChannelTargets.has(assign.target) ||
            (hasBroadcastChannel && BROADCAST_TARGET_HINT_RE.test(assign.target));

          if (isBroadcastTarget) {
            checksEvaluated++;
            if (BROADCAST_SINK_RE.test(assign.handlerText) && !BROADCAST_VALIDATION_RE.test(assign.handlerText)) {
              findings.push({
                id: `broadcast-onmessage-unvalidated-${normPath}-${assign.line}`,
                auditorId: AUDITOR_ID,
                bugClass: BUG_BROADCAST_ACTION,
                severity: 'P2',
                title: `Unvalidated BroadcastChannel onmessage triggers action in ${normPath}`,
                detail:
                  'BroadcastChannel.onmessage invokes a sensitive sink without validating payload structure or an action allowlist.',
                evidence: `${assign.target}.onmessage handler at line ${assign.line} lacks shape/allowlist validation`,
                filePath: normPath,
                line: assign.line,
                recommendation:
                  'Validate event.data with typeof checks or a schema parser and allowlist action names before executing side effects.'
              });
            }
            continue;
          }

          if (!isWindowMessageTarget(assign.target, windowTypedTargets, hasBrowserWindowContext)) {
            continue;
          }

          checksEvaluated++;
          if (!hasStrictOriginCheck(assign.handlerText)) {
            const delegatesToOriginHelper =
              /\b(?:verifyOrigin|checkOrigin|validateOrigin|isAllowedOrigin|isTrustedOrigin)\s*\(/i.test(
                assign.handlerText
              ) && hasStrictOriginCheck(stripped);

            if (!delegatesToOriginHelper) {
              findings.push({
                id: `postmessage-onmessage-missing-origin-${normPath}-${assign.line}`,
                auditorId: AUDITOR_ID,
                bugClass: BUG_MISSING_ORIGIN,
                severity: 'P1',
                title: `Window onmessage handler missing event.origin check in ${normPath}`,
                detail:
                  'Assigning a window/self/globalThis onmessage handler without strict event.origin verification accepts spoofed payloads from any third-party frame or popup window.',
                evidence: `${assign.target}.onmessage at line ${assign.line} lacks strict event.origin validation`,
                filePath: normPath,
                line: assign.line,
                recommendation:
                  'Check event.origin strictly against an exact allowed origin (e.g., if (event.origin !== EXPECTED_ORIGIN) return;) before reading event.data.'
              });
            }
          }
        }
      }

      // 2. postMessage wildcard '*' with sensitive payload
      const postCalls = findCallExpressions(stripped, ['postMessage'], normPath);
      for (const call of postCalls) {
        if (call.argCount < 2) continue;
        const postReceiver = call.callee === 'postMessage' ? 'window' : call.callee.replace(/\.postMessage$/, '');
        if (!isWindowMessageTarget(postReceiver, windowTypedTargets, hasBrowserWindowContext, { isPostMessageCall: true })) continue;

        checksEvaluated++;
        const targetOriginArg = call.argsText[1]?.trim() ?? '';
        if (/^['"`]\*['"`]$/.test(targetOriginArg)) {
          const payloadArg = call.argsText[0] ?? '';
          if (SENSITIVE_PAYLOAD_RE.test(payloadArg)) {
            findings.push({
              id: `postmessage-wildcard-secret-${normPath}-${call.line}`,
              auditorId: AUDITOR_ID,
              bugClass: BUG_WILDCARD_SECRET,
              severity: 'P1',
              title: `postMessage sends sensitive data with wildcard '*' origin in ${normPath}`,
              detail:
                'Passing "*" as targetOrigin delivers sensitive tokens, credentials, or session payloads to whichever origin currently occupies the target frame.',
              evidence: `${call.callee}(..., '*') with sensitive payload at line ${call.line}`,
              filePath: normPath,
              line: call.line,
              recommendation:
                'Replace "*" with the exact expected target origin (e.g., "https://app.example.com" or window.location.origin).'
            });
          }
        }
      }
    }

    if (checksEvaluated === 0) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'No window message listeners, postMessage calls, or BroadcastChannel usage detected in repository.',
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
