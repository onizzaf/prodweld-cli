import { parseSourceFile, walkAst } from '../../analysis/astHelper.js';
import type { ArcContextGraphV2, AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import { oauthSessionSecurityChecks } from './checks/oauthSessionSecurityChecks.js';
import { mergeRepoAuditorOutputs } from './mergedAuditorHelper.js';
import {
  extractDelimitedWindow,
  findLineNumber,
  getStrippedCode,
  stripJsCommentsPreserveLines
} from './lexingHelpers.js';
import { getProductionFiles } from '../../runner/posixPathUtils.js';

const AUDITOR_ID = 'auth-crypto';
const CODE_EXT_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;
const SKIP_PATH_RE = /(?:^|\/)node_modules\/|\.(?:test|spec)\.[^/]+$|\.auditor\.ts$/i;

const SECURITY_GATE_CTX_RE =
  /(?:verify|validate|check|require|authenticate|authorize|guard|turnstile|recaptcha|hcaptcha|captcha|webhook|cron|signature|hmac|csrf|bearer|token)/i;
const ROUTE_HANDLER_EXPORT_RE = /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|onRequest\w*|handler|middleware)$/;
const FAIL_OPEN_SECRET_VAR_RE =
  /(?:^|[^A-Za-z0-9])(?:secret|secret_?key|api_?key|signing_?(?:key|secret)|hmac_?(?:key|secret)|private_?key|encryption_?key|verification_?key|master_?key|shared_?secret|app_?secret|internal_?secret|admin_?(?:secret|key|token)|webhook_?(?:secret|key|token)|cron_?(?:secret|key|token)|turnstile_?(?:secret|key)|recaptcha_?(?:secret|key)|hcaptcha_?(?:secret|key)|captcha_?(?:secret|key)|csrf_?(?:secret|key)|jwt_?(?:secret|key)|auth_?(?:secret|key)|session_?(?:secret|key)|bearer_?(?:secret|key|token)|expected_?(?:secret|key|token))(?:$|[^A-Za-z0-9])|(?:secretKey|apiKey|signingKey|signingSecret|hmacKey|hmacSecret|privateKey|encryptionKey|verificationKey|masterKey|sharedSecret|appSecret|internalSecret|adminSecret|adminKey|adminToken|webhookSecret|webhookKey|webhookToken|cronSecret|cronKey|cronToken|turnstileSecret|turnstileKey|recaptchaSecret|recaptchaKey|hcaptchaSecret|hcaptchaKey|captchaSecret|captchaKey|csrfSecret|csrfKey|jwtSecret|jwtKey|authSecret|authKey|sessionSecret|sessionKey|bearerSecret|bearerKey|bearerToken|expectedSecret|expectedKey|expectedToken)/i;
const NON_SECRET_TELEMETRY_VAR_RE =
  /(?:SENTRY_DSN|DSN|POSTHOG|MIXPANEL|GA_|GTM_|ANALYTICS|TELEMETRY|OTEL|METRICS|DATADOG|LOG_LEVEL|DEBUG|FEATURE_FLAG)/i;
const NON_PROD_ENV_CONJUNCT_RE =
  /\b(?:NODE_ENV|APP_ENV|VERCEL_ENV|ENV)\s*(?:===|==)\s*['"`](?:test|development|dev|local)['"`]|\b(?:NODE_ENV|APP_ENV|VERCEL_ENV|ENV)\s*(?:!==|!=)\s*['"`]production['"`]|\bimport\.meta\.env\.DEV\b|\bimport\.meta\.env\.MODE\s*(?:===|==)\s*['"`](?:test|development)['"`]|\b(?:isDev|isTest|isDevelopment)\b/;
const DEV_TEST_BYPASS_OPTIN_RE =
  /(?:ALLOW|ENABLE|SKIP|BYPASS|DISABLE|OPT_IN|UNSAFE)[A-Z0-9_]*(?:DEV|TEST|LOCAL|BYPASS|AUTH|CAPTCHA|TURNSTILE|WEBHOOK|CRON|VERIFY|CHECK|CSRF|SECRET|SECURITY)|(?:DEV|TEST|LOCAL)[A-Z0-9_]*(?:BYPASS|SKIP|DISABLE|NO_AUTH)|(?:allow|enable|skip|bypass|disable)(?:Dev|Test|Local)?(?:Bypass|Auth|Captcha|Turnstile|Webhook|Cron|Verify|Check|Csrf|Secret|Security)/;
const ALLOW_RETURN_PROP_RE = /^(?:ok|valid|success|allowed|verified|authenticated)$/;

function unwrapAstExpr(ts: any, node: any): any {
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

function getExprIdentOrPropName(ts: any, rawNode: any): string | null {
  const node = unwrapAstExpr(ts, rawNode);
  if (!node) return null;
  if (ts.isIdentifier(node)) return node.text;
  if (ts.isPropertyAccessExpression(node)) return node.name.text;
  if (ts.isElementAccessExpression(node)) {
    const arg = unwrapAstExpr(ts, node.argumentExpression);
    if (arg && (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg))) {
      return arg.text;
    }
  }
  if (
    ts.isCallExpression(node) &&
    ts.isPropertyAccessExpression(node.expression) &&
    (node.expression.name.text === 'trim' || node.expression.name.text === 'toString') &&
    node.arguments.length === 0
  ) {
    return getExprIdentOrPropName(ts, node.expression.expression);
  }
  if (
    ts.isCallExpression(node) &&
    ts.isPropertyAccessExpression(node.expression) &&
    node.expression.name.text === 'get' &&
    node.arguments.length === 1
  ) {
    const arg = unwrapAstExpr(ts, node.arguments[0]);
    if (arg && (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg))) {
      return arg.text;
    }
  }
  return null;
}

function isSecretLikeExpr(
  ts: any,
  rawNode: any,
  secretLocalVars: ReadonlySet<string>
): boolean {
  const node = unwrapAstExpr(ts, rawNode);
  if (!node) return false;
  if (ts.isIdentifier(node) && secretLocalVars.has(node.text)) {
    return true;
  }
  if (
    ts.isCallExpression(node) &&
    ts.isPropertyAccessExpression(node.expression) &&
    (node.expression.name.text === 'trim' || node.expression.name.text === 'toString') &&
    node.arguments.length === 0
  ) {
    return isSecretLikeExpr(ts, node.expression.expression, secretLocalVars);
  }
  const name = getExprIdentOrPropName(ts, node);
  if (!name) return false;
  if (NON_SECRET_TELEMETRY_VAR_RE.test(name)) return false;
  return FAIL_OPEN_SECRET_VAR_RE.test(name);
}

function isNullishOrEmptyLiteral(ts: any, rawNode: any): boolean {
  const node = unwrapAstExpr(ts, rawNode);
  if (!node) return false;
  if (node.kind === ts.SyntaxKind.NullKeyword) return true;
  if (ts.isIdentifier(node) && node.text === 'undefined') return true;
  if ((ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) && node.text.trim() === '') {
    return true;
  }
  return false;
}

function isSingleFalsySecretCheck(
  ts: any,
  rawNode: any,
  secretLocalVars: ReadonlySet<string>
): boolean {
  const node = unwrapAstExpr(ts, rawNode);
  if (!node) return false;
  if (ts.isPrefixUnaryExpression(node) && node.operator === ts.SyntaxKind.ExclamationToken) {
    return isSecretLikeExpr(ts, node.operand, secretLocalVars);
  }
  if (ts.isBinaryExpression(node)) {
    const op = node.operatorToken.kind;
    if (op === ts.SyntaxKind.BarBarToken) {
      return (
        isSingleFalsySecretCheck(ts, node.left, secretLocalVars) ||
        isSingleFalsySecretCheck(ts, node.right, secretLocalVars)
      );
    }
    if (
      op === ts.SyntaxKind.EqualsEqualsEqualsToken ||
      op === ts.SyntaxKind.EqualsEqualsToken
    ) {
      const left = unwrapAstExpr(ts, node.left);
      const right = unwrapAstExpr(ts, node.right);
      if (isSecretLikeExpr(ts, left, secretLocalVars) && isNullishOrEmptyLiteral(ts, right)) {
        return true;
      }
      if (isSecretLikeExpr(ts, right, secretLocalVars) && isNullishOrEmptyLiteral(ts, left)) {
        return true;
      }
      // secret.length === 0
      if (
        ts.isPropertyAccessExpression(left) &&
        left.name.text === 'length' &&
        isSecretLikeExpr(ts, left.expression, secretLocalVars) &&
        ts.isNumericLiteral(right) &&
        right.text === '0'
      ) {
        return true;
      }
      // typeof secret === 'undefined'
      if (
        ts.isTypeOfExpression(left) &&
        isSecretLikeExpr(ts, left.expression, secretLocalVars) &&
        (ts.isStringLiteral(right) || ts.isNoSubstitutionTemplateLiteral(right)) &&
        right.text === 'undefined'
      ) {
        return true;
      }
    }
    if (
      op === ts.SyntaxKind.ExclamationEqualsEqualsToken ||
      op === ts.SyntaxKind.ExclamationEqualsToken
    ) {
      const left = unwrapAstExpr(ts, node.left);
      const right = unwrapAstExpr(ts, node.right);
      if (
        ts.isTypeOfExpression(left) &&
        isSecretLikeExpr(ts, left.expression, secretLocalVars) &&
        (ts.isStringLiteral(right) || ts.isNoSubstitutionTemplateLiteral(right)) &&
        right.text === 'string'
      ) {
        return true;
      }
    }
  }
  return false;
}

function isTruthySecretCheck(
  ts: any,
  rawNode: any,
  secretLocalVars: ReadonlySet<string>
): boolean {
  const node = unwrapAstExpr(ts, rawNode);
  if (!node) return false;
  if (isSecretLikeExpr(ts, node, secretLocalVars)) return true;
  if (
    ts.isCallExpression(node) &&
    ts.isIdentifier(node.expression) &&
    node.expression.text === 'Boolean' &&
    node.arguments.length === 1
  ) {
    return isSecretLikeExpr(ts, node.arguments[0], secretLocalVars);
  }
  if (ts.isBinaryExpression(node)) {
    const op = node.operatorToken.kind;
    if (
      op === ts.SyntaxKind.ExclamationEqualsEqualsToken ||
      op === ts.SyntaxKind.ExclamationEqualsToken
    ) {
      const left = unwrapAstExpr(ts, node.left);
      const right = unwrapAstExpr(ts, node.right);
      if (isSecretLikeExpr(ts, left, secretLocalVars) && isNullishOrEmptyLiteral(ts, right)) {
        return true;
      }
      if (isSecretLikeExpr(ts, right, secretLocalVars) && isNullishOrEmptyLiteral(ts, left)) {
        return true;
      }
    }
  }
  return false;
}

function collectAndConjuncts(ts: any, rawNode: any, out: any[]): void {
  const node = unwrapAstExpr(ts, rawNode);
  if (!node) return;
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken) {
    collectAndConjuncts(ts, node.left, out);
    collectAndConjuncts(ts, node.right, out);
    return;
  }
  out.push(node);
}

function hasSuppressedDevTestBypass(
  ts: any,
  condNode: any,
  nodeForParentWalk: any,
  sourceFile: any
): boolean {
  const conjuncts: any[] = [];
  collectAndConjuncts(ts, condNode, conjuncts);
  // Also include directly enclosing `if` THEN-branch conditions inside the same function (never `else` branches)
  let prev = nodeForParentWalk;
  let cur = nodeForParentWalk?.parent;
  while (cur && !ts.isFunctionLike(cur)) {
    if (ts.isIfStatement(cur) && cur.thenStatement === prev && cur.expression) {
      collectAndConjuncts(ts, cur.expression, conjuncts);
    }
    prev = cur;
    cur = cur.parent;
  }
  const texts = conjuncts.map((c) => c.getText(sourceFile));
  const hasNonProd = texts.some((t) => NON_PROD_ENV_CONJUNCT_RE.test(t));
  const hasOptIn = texts.some((t) => DEV_TEST_BYPASS_OPTIN_RE.test(t));
  return hasNonProd && hasOptIn;
}

function isNextZeroArgCall(ts: any, rawNode: any): boolean {
  let node = unwrapAstExpr(ts, rawNode);
  if (node && ts.isAwaitExpression(node)) {
    node = unwrapAstExpr(ts, node.expression);
  }
  if (!node || !ts.isCallExpression(node)) return false;
  if (node.arguments.length !== 0) return false;
  const callee = unwrapAstExpr(ts, node.expression);
  if (ts.isIdentifier(callee) && callee.text === 'next') return true;
  if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'next') {
    const recv = unwrapAstExpr(ts, callee.expression);
    if (ts.isIdentifier(recv) && /^(?:c|ctx|NextResponse)$/.test(recv.text)) {
      return true;
    }
  }
  return false;
}

function isExplicitAllowReturnExpr(ts: any, rawNode: any): boolean {
  let node = unwrapAstExpr(ts, rawNode);
  if (!node) return false;
  if (ts.isAwaitExpression(node)) {
    node = unwrapAstExpr(ts, node.expression);
  }
  if (!node) return false;
  if (node.kind === ts.SyntaxKind.TrueKeyword) return true;
  if (ts.isObjectLiteralExpression(node)) {
    for (const prop of node.properties) {
      if (ts.isPropertyAssignment(prop)) {
        const key = ts.isIdentifier(prop.name)
          ? prop.name.text
          : ts.isStringLiteral(prop.name)
            ? prop.name.text
            : '';
        if (ALLOW_RETURN_PROP_RE.test(key)) {
          const val = unwrapAstExpr(ts, prop.initializer);
          if (val && val.kind === ts.SyntaxKind.TrueKeyword) {
            return true;
          }
        }
      }
    }
    return false;
  }
  if (ts.isCallExpression(node)) {
    const callee = unwrapAstExpr(ts, node.expression);
    if (ts.isIdentifier(callee) && /^allow[A-Za-z0-9_$]*$/.test(callee.text)) {
      return true;
    }
    if (ts.isPropertyAccessExpression(callee) && /^allow[A-Za-z0-9_$]*$/.test(callee.name.text)) {
      return true;
    }
    if (ts.isIdentifier(callee) && callee.text === 'next' && node.arguments.length === 0) {
      return true;
    }
    if (ts.isPropertyAccessExpression(callee) && callee.name.text === 'next') {
      const recv = unwrapAstExpr(ts, callee.expression);
      if (ts.isIdentifier(recv) && recv.text === 'NextResponse') {
        return true;
      }
      if (ts.isIdentifier(recv) && /^(?:c|ctx)$/.test(recv.text) && node.arguments.length === 0) {
        return true;
      }
    }
    // Promise.resolve(true) / Promise.resolve({ ok: true })
    if (
      ts.isPropertyAccessExpression(callee) &&
      ts.isIdentifier(callee.expression) &&
      callee.expression.text === 'Promise' &&
      callee.name.text === 'resolve' &&
      node.arguments.length === 1
    ) {
      return isExplicitAllowReturnExpr(ts, node.arguments[0]);
    }
  }
  return false;
}

function branchFailsOpenExplicitly(ts: any, branchNode: any): boolean {
  if (!branchNode) return false;
  const stmts: any[] = ts.isBlock(branchNode) ? Array.from(branchNode.statements) : [branchNode];
  let sawNextCall = false;
  for (const stmt of stmts) {
    if (ts.isThrowStatement(stmt)) return false;
    if (ts.isReturnStatement(stmt)) {
      if (stmt.expression && isExplicitAllowReturnExpr(ts, stmt.expression)) {
        return true;
      }
      if (!stmt.expression && sawNextCall) {
        return true;
      }
      return false;
    }
    if (ts.isExpressionStatement(stmt) && isNextZeroArgCall(ts, stmt.expression)) {
      sawNextCall = true;
    }
  }
  return sawNextCall;
}

function hasSecurityGateContext(
  ts: any,
  node: any,
  sourceFile: any,
  normPath: string
): boolean {
  let cur = node.parent;
  let sawRouteExport = false;
  while (cur) {
    if (ts.isFunctionDeclaration(cur)) {
      if (cur.name) {
        const fnName = cur.name.text;
        if (SECURITY_GATE_CTX_RE.test(fnName)) return true;
        if (ROUTE_HANDLER_EXPORT_RE.test(fnName)) sawRouteExport = true;
      } else if (
        Array.isArray(cur.modifiers) &&
        cur.modifiers.some((m: any) => m.kind === ts.SyntaxKind.DefaultKeyword)
      ) {
        sawRouteExport = true;
      }
    } else if (ts.isExportAssignment(cur)) {
      sawRouteExport = true;
    } else if (ts.isMethodDeclaration(cur) && cur.name) {
      const nameText = ts.isIdentifier(cur.name) ? cur.name.text : cur.name.getText(sourceFile);
      if (SECURITY_GATE_CTX_RE.test(nameText)) return true;
    } else if (ts.isVariableDeclaration(cur) && ts.isIdentifier(cur.name)) {
      const varName = cur.name.text;
      if (SECURITY_GATE_CTX_RE.test(varName)) return true;
      if (ROUTE_HANDLER_EXPORT_RE.test(varName)) sawRouteExport = true;
    } else if (ts.isPropertyAssignment(cur) && cur.name) {
      const propName = ts.isIdentifier(cur.name)
        ? cur.name.text
        : ts.isStringLiteral(cur.name)
          ? cur.name.text
          : '';
      if (SECURITY_GATE_CTX_RE.test(propName)) return true;
    } else if (ts.isCallExpression(cur)) {
      const calleeText = cur.expression.getText(sourceFile);
      if (SECURITY_GATE_CTX_RE.test(calleeText)) return true;
      if (cur.arguments.length >= 1) {
        const arg0 = unwrapAstExpr(ts, cur.arguments[0]);
        if (arg0 && (ts.isStringLiteral(arg0) || ts.isNoSubstitutionTemplateLiteral(arg0))) {
          if (SECURITY_GATE_CTX_RE.test(arg0.text)) return true;
        }
      }
    }
    cur = cur.parent;
  }
  if (sawRouteExport && SECURITY_GATE_CTX_RE.test(normPath)) {
    return true;
  }
  return false;
}

function collectSecretLocalVars(ts: any, sourceFile: any): Set<string> {
  const vars = new Set<string>();
  walkAst(ts, sourceFile, (node) => {
    if (ts.isVariableDeclaration(node) && node.initializer) {
      if (ts.isIdentifier(node.name)) {
        const init = unwrapAstExpr(ts, node.initializer);
        // Direct assignment or fallback chain: const key = process.env.WEBHOOK_SECRET ?? '';
        const checkExpr = (e: any): boolean => {
          const u = unwrapAstExpr(ts, e);
          if (!u) return false;
          if (isSecretLikeExpr(ts, u, vars)) return true;
          if (
            ts.isBinaryExpression(u) &&
            (u.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken ||
              u.operatorToken.kind === ts.SyntaxKind.BarBarToken)
          ) {
            return checkExpr(u.left) || checkExpr(u.right);
          }
          return false;
        };
        if (checkExpr(init)) {
          vars.add(node.name.text);
        }
      } else if (ts.isObjectBindingPattern(node.name)) {
        // Destructured secret alias: const { WEBHOOK_SECRET: s } = process.env;
        for (const el of node.name.elements) {
          if (!ts.isBindingElement(el) || !ts.isIdentifier(el.name)) continue;
          const propName = el.propertyName
            ? ts.isIdentifier(el.propertyName)
              ? el.propertyName.text
              : ts.isStringLiteral(el.propertyName)
                ? el.propertyName.text
                : ''
            : el.name.text;
          if (
            propName &&
            !NON_SECRET_TELEMETRY_VAR_RE.test(propName) &&
            FAIL_OPEN_SECRET_VAR_RE.test(propName)
          ) {
            vars.add(el.name.text);
          }
        }
      }
    }
  });
  return vars;
}

function detectFailOpenMissingSecretAst(
  raw: string,
  normPath: string
): { line: number; evidence: string } | null {
  const parsed = parseSourceFile(normPath, raw);
  if (!parsed) return null;
  const { ts, sourceFile } = parsed;
  const secretLocalVars = collectSecretLocalVars(ts, sourceFile);
  let hit: { line: number; evidence: string } | null = null;

  walkAst(ts, sourceFile, (node) => {
    if (hit) return 'stop';

    if (ts.isIfStatement(node)) {
      const conjuncts: any[] = [];
      collectAndConjuncts(ts, node.expression, conjuncts);
      const hasFalsySecret = conjuncts.some((c) => isSingleFalsySecretCheck(ts, c, secretLocalVars));

      if (hasFalsySecret && branchFailsOpenExplicitly(ts, node.thenStatement)) {
        if (
          hasSecurityGateContext(ts, node, sourceFile, normPath) &&
          !hasSuppressedDevTestBypass(ts, node.expression, node, sourceFile)
        ) {
          const line = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
          hit = {
            line,
            evidence: node.getText(sourceFile).replace(/\s+/g, ' ').slice(0, 140)
          };
          return 'stop';
        }
      }

      if (
        node.elseStatement &&
        isTruthySecretCheck(ts, node.expression, secretLocalVars) &&
        branchFailsOpenExplicitly(ts, node.elseStatement)
      ) {
        if (
          hasSecurityGateContext(ts, node, sourceFile, normPath) &&
          !hasSuppressedDevTestBypass(ts, node.expression, node, sourceFile)
        ) {
          const line =
            sourceFile.getLineAndCharacterOfPosition(node.elseStatement.getStart(sourceFile)).line + 1;
          hit = {
            line,
            evidence: node.getText(sourceFile).replace(/\s+/g, ' ').slice(0, 140)
          };
          return 'stop';
        }
      }
    }

    if (ts.isConditionalExpression(node)) {
      const conjuncts: any[] = [];
      collectAndConjuncts(ts, node.condition, conjuncts);
      const hasFalsySecret = conjuncts.some((c) => isSingleFalsySecretCheck(ts, c, secretLocalVars));
      if (
        hasFalsySecret &&
        isExplicitAllowReturnExpr(ts, node.whenTrue) &&
        hasSecurityGateContext(ts, node, sourceFile, normPath) &&
        !hasSuppressedDevTestBypass(ts, node.condition, node, sourceFile)
      ) {
        const line = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
        hit = {
          line,
          evidence: node.getText(sourceFile).replace(/\s+/g, ' ').slice(0, 140)
        };
        return 'stop';
      }
      if (
        isTruthySecretCheck(ts, node.condition, secretLocalVars) &&
        isExplicitAllowReturnExpr(ts, node.whenFalse) &&
        hasSecurityGateContext(ts, node, sourceFile, normPath) &&
        !hasSuppressedDevTestBypass(ts, node.condition, node, sourceFile)
      ) {
        const line = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
        hit = {
          line,
          evidence: node.getText(sourceFile).replace(/\s+/g, ' ').slice(0, 140)
        };
        return 'stop';
      }
    }
  });

  return hit;
}

const JWT_VERIFY_RE = /\b(?:jwt\.verify|jwtVerify|verifyJwt)\s*\(/;
const JWT_DECODE_RE = /\b(?:jwt\.decode|decodeJwt)\s*\(/;
const MANUAL_JWT_PAYLOAD_RE =
  /JSON\.parse\s*\(\s*(?:atob|Buffer\.from)\s*\([^)]*split\s*\(\s*['"]\.['"]\s*\)\s*\[\s*1\s*\]/;
const JWT_ALG_NONE_RE = /\balgorithms\s*:\s*\[\s*['"]none['"]\s*\]/i;
const JWT_IGNORE_EXP_RE = /\bignoreExpiration\s*:\s*true\b/;

const WEAK_HASH_RE = /\bcreateHash\s*\(\s*['"](?:md5|sha1|sha256|sha-256)['"]\s*\)/gi;
const PASSWORD_CTX_RE = /\b(?:password|passwd|pwd|passHash|hashedPassword|userPass)\b/i;
const STRONG_KDF_RE = /\b(?:bcrypt|argon2|scrypt(?:Sync)?|pbkdf2(?:Sync)?)\b/i;
const PLAINTEXT_PWD_CMP_RE =
  /\b(?:password|passwd|pwd)\s*(?:===|==|!==|!=)\s*[\w$.]*\.(?:password|passwd|pwd)\b|\b[\w$.]*\.(?:password|passwd|pwd)\s*(?:===|==|!==|!=)\s*(?:password|passwd|pwd)\b/;
const SAFE_PWD_CMP_RE = /\b(?:compare|verify|timingSafeEqual)\b/;

const STORAGE_TOKEN_RE =
  /\b(?:localStorage|sessionStorage)\.setItem\s*\(\s*['"`]([^'"`]+)['"`]/g;
const SENSITIVE_STORAGE_KEY_RE =
  /(?:^|[_.\-/])(?:token|jwt|auth|session|access_token|refresh_token|bearer|id_token)(?:$|[_.\-/])|(?:access|refresh|auth|id)Token/i;
const NON_AUTH_TELEMETRY_STORAGE_KEY_RE =
  /(?:^|[_.\-/])(?:ab|analytics|telemetry|tracking|visitor|experiment|utm|funnel|perf|metrics)[_.\-/]|[_.\-/](?:timestamp|ts|count|started_at|expires_at|duration)$/i;
const EXPLICIT_AUTH_TOKEN_KEY_RE = /(?:token|jwt|bearer|auth|credential)/i;

const TIMING_SAFE_RE = /\btimingSafeEqual\b/;
const SECRET_CMP_OP_RE = /===|!==/g;
const SECRET_IDENT_RE =
  /\b(?:signature|hmac|digest|webhookSecret|apiKey|secretKey|expectedSig|computedSig|cronSecret|portalToken|sessionToken|csrfToken|authToken|adminToken|accessToken|resetToken|inviteToken|verifyToken|bearerToken|webhookToken|(?:expected|computed|provided|received|actual|stored|valid)(?:Digest|Hmac|Signature|Sig|Secret|Token))\b|process\.env\.[A-Z0-9_]*(?:SECRET|API_KEY|WEBHOOK_SECRET|CRON_SECRET|_TOKEN)\b/;
const TRIVIAL_LITERAL_RE =
  /^\s*(?:['"`]{2}|null|undefined|true|false|0|'string'|"string"|'object'|"object"|'undefined'|"undefined"|'boolean'|"boolean"|'number'|"number")\s*$/;
const LENGTH_PROP_END_RE = /\.(?:length|byteLength)$/;
const BUFFER_BYTE_LENGTH_CALL_RE = /^(?:Buffer\.)?byteLength\s*\([\s\S]*\)$/;
const LENGTH_ATOM_RE =
  /^(?:\d+(?:_\d+)*|0x[0-9a-f_]+|(?:[\w$.]+\.)?(?:length|byteLength)|(?:Buffer\.)?byteLength\s*\([\s\S]*\)|(?:[\w$.]+\.)?(?:[A-Z0-9_]*(?:LEN|LENGTH|BYTES|SIZE)|[a-z_$][\w$]*(?:Len|Length|Bytes|Size)))$/;
const NEXTJS_DIGEST_CONST_RE =
  /^(?:['"`]NEXT_(?:NOT_FOUND|REDIRECT|HTTP_ERROR_FALLBACK|FORBIDDEN|UNAUTHORIZED)[^'"`]*['"`]|(?:[\w$.]+\.)?(?:NEXT_(?:NOT_FOUND|REDIRECT|HTTP_ERROR_FALLBACK|FORBIDDEN|UNAUTHORIZED)(?:_ERROR_CODE|_DIGEST)?|(?:NOT_FOUND|REDIRECT|HTTP_ERROR_FALLBACK|FORBIDDEN|UNAUTHORIZED)_ERROR_CODE))$/;

function isDigestOnlyExpr(codeExpr: string): boolean {
  const s = stripOuterParens(codeExpr);
  if (!/(?:^|\.)digest$/.test(s)) return false;
  return !SECRET_IDENT_RE.test(s.replace(/\bdigest\b/g, ' '));
}

function isNextJsDigestComparison(
  lhsRaw: string,
  rhsRaw: string,
  lhsCode: string,
  rhsCode: string
): boolean {
  const lhsRawTrim = stripOuterParens(lhsRaw);
  const rhsRawTrim = stripOuterParens(rhsRaw);
  return (
    (isDigestOnlyExpr(lhsCode) && NEXTJS_DIGEST_CONST_RE.test(rhsRawTrim)) ||
    (isDigestOnlyExpr(rhsCode) && NEXTJS_DIGEST_CONST_RE.test(lhsRawTrim))
  );
}

function stripOuterParens(expr: string): string {
  let s = expr.trim();
  while (s.startsWith('(') && s.endsWith(')')) {
    let depth = 0;
    let matchesOuter = true;
    for (let i = 0; i < s.length - 1; i++) {
      const ch = s[i]!;
      if (ch === '(') depth++;
      else if (ch === ')') {
        depth--;
        if (depth === 0) {
          matchesOuter = false;
          break;
        }
      }
    }
    if (!matchesOuter) break;
    s = s.slice(1, -1).trim();
  }
  return s;
}

function isLengthAccessExpr(raw: string): boolean {
  const s = stripOuterParens(raw);
  return LENGTH_PROP_END_RE.test(s) || BUFFER_BYTE_LENGTH_CALL_RE.test(s);
}

function isNumericOrLengthExpr(raw: string): boolean {
  const s = stripOuterParens(raw);
  if (!s) return false;
  if (LENGTH_ATOM_RE.test(s)) return true;
  const parts = s.split(/\s*[+\-*/]\s*/);
  return parts.length > 1 && parts.every((p) => LENGTH_ATOM_RE.test(stripOuterParens(p)));
}

function extractBoundedEqualityOperands(
  codeLine: string,
  opStart: number,
  opLen: number
): { lhs: string; rhs: string } {
  // Walk left from opStart stopping at logical/statement/delimiter boundaries outside balanced parens/brackets
  let leftIdx = opStart - 1;
  let parenDepth = 0;
  let bracketDepth = 0;
  let quote: string | null = null;
  while (leftIdx >= 0) {
    const ch = codeLine[leftIdx]!;
    if (quote) {
      if (ch === quote && codeLine[leftIdx - 1] !== '\\') quote = null;
      leftIdx--;
      continue;
    }
    if (ch === '\'' || ch === '"' || ch === '`') {
      quote = ch;
      leftIdx--;
      continue;
    }
    if (ch === ')') parenDepth++;
    else if (ch === '(') {
      if (parenDepth === 0) break;
      parenDepth--;
    } else if (ch === ']') bracketDepth++;
    else if (ch === '[') {
      if (bracketDepth === 0) break;
      bracketDepth--;
    } else if (parenDepth === 0 && bracketDepth === 0) {
      if (ch === ';' || ch === ',' || ch === '{' || ch === '}' || ch === ':' || (ch === '?' && codeLine[leftIdx + 1] !== '.')) break;
      if ((ch === '&' && codeLine[leftIdx - 1] === '&') || (ch === '|' && codeLine[leftIdx - 1] === '|')) break;
      if (ch === '=' && codeLine[leftIdx - 1] !== '=' && codeLine[leftIdx - 1] !== '!' && codeLine[leftIdx - 1] !== '>' && codeLine[leftIdx - 1] !== '<') {
        break;
      }
      if (ch === ' ' && /\b(?:return|if|while|case|const|let|var)\s*$/.test(codeLine.slice(0, leftIdx + 1))) {
        break;
      }
    }
    leftIdx--;
  }
  const lhs = codeLine.slice(leftIdx + 1, opStart).trim();

  // Walk right from opStart + opLen stopping at logical/statement/delimiter boundaries outside balanced parens/brackets
  let rightIdx = opStart + opLen;
  parenDepth = 0;
  bracketDepth = 0;
  quote = null;
  while (rightIdx < codeLine.length) {
    const ch = codeLine[rightIdx]!;
    if (quote) {
      if (ch === '\\') {
        rightIdx += 2;
        continue;
      }
      if (ch === quote) quote = null;
      rightIdx++;
      continue;
    }
    if (ch === '\'' || ch === '"' || ch === '`') {
      quote = ch;
      rightIdx++;
      continue;
    }
    if (ch === '(') parenDepth++;
    else if (ch === ')') {
      if (parenDepth === 0) break;
      parenDepth--;
    } else if (ch === '[') bracketDepth++;
    else if (ch === ']') {
      if (bracketDepth === 0) break;
      bracketDepth--;
    } else if (parenDepth === 0 && bracketDepth === 0) {
      if (ch === ';' || ch === ',' || ch === '{' || ch === '}' || ch === ':' || (ch === '?' && codeLine[rightIdx + 1] !== '.')) break;
      if ((ch === '&' && codeLine[rightIdx + 1] === '&') || (ch === '|' && codeLine[rightIdx + 1] === '|')) break;
    }
    rightIdx++;
  }
  const rhs = codeLine.slice(opStart + opLen, rightIdx).trim();
  return { lhs, rhs };
}

function isCommentLine(content: string, index: number): boolean {
  const lineStart = content.lastIndexOf('\n', index - 1) + 1;
  const prefix = content.slice(lineStart, index).trimStart();
  return prefix.startsWith('//') || prefix.startsWith('*') || prefix.startsWith('/*');
}

function hasTypeofPrefix(lhs: string): boolean {
  return /\btypeof\s+/.test(lhs);
}

function extractFunctionBodiesForCrypto(
  code: string
): Array<{ nameLower: string; body: string }> {
  const out: Array<{ nameLower: string; body: string }> = [];
  const fnRe =
    /(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\([^)]*\)(?:\s*:\s*[^{=;]+)?\s*\{|(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)(?:\s*:\s*[^=]+)?\s*=>\s*(\{)?/g;
  let m: RegExpExecArray | null;
  while ((m = fnRe.exec(code)) !== null) {
    const name = m[1] ?? m[2];
    if (!name) continue;
    const matched = m[0];
    if (matched.endsWith('{')) {
      const openIdx = m.index + matched.length - 1;
      const body = extractDelimitedWindow(code, openIdx, '{', '}', 6000);
      out.push({ nameLower: name.toLowerCase(), body });
    } else {
      const exprStart = m.index + matched.length;
      const semiIdx = code.indexOf(';', exprStart);
      const nlIdx = code.indexOf('\n', exprStart);
      const endIdx =
        semiIdx !== -1 && (nlIdx === -1 || semiIdx < nlIdx + 200)
          ? semiIdx
          : nlIdx !== -1
            ? nlIdx
            : Math.min(code.length, exprStart + 300);
      out.push({ nameLower: name.toLowerCase(), body: code.slice(exprStart, endIdx) });
    }
  }
  return out;
}

export const auditor: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcCipher — Auth, JWT & Crypto Hygiene Auditor',
  description:
    'Detects unverified JWT decoding, weak password hashing or plaintext comparisons, auth tokens stored in Web Storage, and non-constant-time secret comparisons.',
  bugClasses: [
    'jwt-unverified-decode',
    'weak-password-hashing',
    'client-token-localstorage',
    'non-constant-time-secret-compare',
    'fail-open-missing-secret-default',
    ...oauthSessionSecurityChecks.bugClasses
  ],
  async run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;
    const prodFiles = getProductionFiles(ctx);
    const arcV2 = ctx.appContext as Partial<ArcContextGraphV2> | undefined;

    // Pre-index ArcContext v2 route auth verdicts & resolved symbol edges for cross-file FP reduction
    const verifiedRouteFiles = new Set<string>();
    const routesByNormFile = new Map<string, Array<{ authGuardValid: boolean; authVerdict?: string }>>();
    for (const r of arcV2?.routes ?? []) {
      const rf = r.filePath.replace(/\\/g, '/').replace(/^\.\//, '');
      let list = routesByNormFile.get(rf);
      if (!list) {
        list = [];
        routesByNormFile.set(rf, list);
      }
      list.push({ authGuardValid: Boolean(r.authGuardValid), authVerdict: r.authVerdict });
    }
    for (const [rf, list] of routesByNormFile.entries()) {
      if (
        list.length > 0 &&
        list.every(
          (r) =>
            r.authGuardValid &&
            (r.authVerdict === 'MIDDLEWARE_INHERITED' || r.authVerdict === 'VERIFIED_BLOCKING')
        )
      ) {
        verifiedRouteFiles.add(rf);
      }
    }

    const theaterAuthStubKeys = new Set<string>(
      (arcV2?.securityTheaterStubs ?? [])
        .filter((s) => s.claimedRole === 'auth-guard')
        .map(
          (s) =>
            `${s.filePath.replace(/\\/g, '/').replace(/^\.\//, '')}::${s.fnName.toLowerCase()}`
        )
    );
    const jwtSymbolsByFile = new Map<string, Set<string>>();
    const kdfSymbolsByFile = new Map<string, Set<string>>();
    const filesWithDefaultJwtVerify = new Set<string>();
    const filesWithDefaultStrongKdf = new Set<string>();
    if (arcV2?.symbolEdges && arcV2.symbolEdges.length > 0) {
      for (const f of prodFiles) {
        const np = f.relPath.replace(/\\/g, '/').replace(/^\.\//, '');
        if (!CODE_EXT_RE.test(np) || SKIP_PATH_RE.test(np)) continue;
        const txt = f.readText();
        if (!txt) continue;
        const strippedTarget = getStrippedCode(f);
        const fns = extractFunctionBodiesForCrypto(strippedTarget);
        const jwtSyms = new Set<string>();
        const kdfSyms = new Set<string>();
        for (const fn of fns) {
          if (theaterAuthStubKeys.has(`${np}::${fn.nameLower}`)) continue;
          if (JWT_VERIFY_RE.test(fn.body)) jwtSyms.add(fn.nameLower);
          if (STRONG_KDF_RE.test(fn.body)) kdfSyms.add(fn.nameLower);
        }
        if (jwtSyms.size > 0) {
          jwtSymbolsByFile.set(np, jwtSyms);
          if (/\bexport\s+default\b/.test(strippedTarget)) {
            filesWithDefaultJwtVerify.add(np);
          }
        } else if (
          /\bexport\s+default\b/.test(strippedTarget) &&
          JWT_VERIFY_RE.test(strippedTarget) &&
          ![...theaterAuthStubKeys].some((k) => k.startsWith(`${np}::`))
        ) {
          filesWithDefaultJwtVerify.add(np);
        }
        if (kdfSyms.size > 0) {
          kdfSymbolsByFile.set(np, kdfSyms);
          if (/\bexport\s+default\b/.test(strippedTarget)) {
            filesWithDefaultStrongKdf.add(np);
          }
        } else if (
          /\bexport\s+default\b/.test(strippedTarget) &&
          STRONG_KDF_RE.test(strippedTarget)
        ) {
          filesWithDefaultStrongKdf.add(np);
        }
      }
    }
    const edgesByFromFile = new Map<string, NonNullable<ArcContextGraphV2['symbolEdges']>>();
    for (const se of arcV2?.symbolEdges ?? []) {
      const fromNorm = se.fromFile.replace(/\\/g, '/').replace(/^\.\//, '');
      let list = edgesByFromFile.get(fromNorm);
      if (!list) {
        list = [];
        edgesByFromFile.set(fromNorm, list);
      }
      list.push(se);
    }

    for (const file of prodFiles) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(normPath)) continue;
      if (!CODE_EXT_RE.test(normPath)) continue;

      const text = file.readText();
      if (!text) continue;
      checksEvaluated++;

      const fileEdges = edgesByFromFile.get(normPath.replace(/^\.\//, '')) ?? [];
      const importsCalledJwtVerifier = fileEdges.some((se) => {
        if (!se.isCalled || !se.targetFile) return false;
        const targetNorm = se.targetFile.replace(/\\/g, '/').replace(/^\.\//, '');
        if (se.importedName === 'default') {
          return filesWithDefaultJwtVerify.has(targetNorm);
        }
        const syms = jwtSymbolsByFile.get(targetNorm);
        if (!syms || syms.size === 0) return false;
        if (se.importedName === '*') {
          const escLocal = se.localName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          return [...syms].some((sym) =>
            new RegExp(`\\b${escLocal}\\s*\\.\\s*${sym}\\s*\\(`, 'i').test(text)
          );
        }
        return syms.has(se.importedName.toLowerCase());
      });
      const importsCalledStrongKdf = fileEdges.some((se) => {
        if (!se.isCalled || !se.targetFile) return false;
        const targetNorm = se.targetFile.replace(/\\/g, '/').replace(/^\.\//, '');
        if (se.importedName === 'default') {
          return filesWithDefaultStrongKdf.has(targetNorm);
        }
        const syms = kdfSymbolsByFile.get(targetNorm);
        if (!syms || syms.size === 0) return false;
        if (se.importedName === '*') {
          const escLocal = se.localName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          return [...syms].some((sym) =>
            new RegExp(`\\b${escLocal}\\s*\\.\\s*${sym}\\s*\\(`, 'i').test(text)
          );
        }
        return syms.has(se.importedName.toLowerCase());
      });

      // 1. Unverified JWT decode / alg:none / ignoreExpiration
      const hasJwtVerify =
        JWT_VERIFY_RE.test(text) ||
        importsCalledJwtVerifier ||
        verifiedRouteFiles.has(normPath.replace(/^\.\//, ''));
      const algNoneMatch = JWT_ALG_NONE_RE.exec(text);
      const ignoreExpMatch = JWT_IGNORE_EXP_RE.exec(text);
      const decodeMatch = !hasJwtVerify ? JWT_DECODE_RE.exec(text) : null;
      const manualMatch = !hasJwtVerify ? MANUAL_JWT_PAYLOAD_RE.exec(text) : null;
      const jwtHit = algNoneMatch ?? ignoreExpMatch ?? decodeMatch ?? manualMatch;

      if (jwtHit && !isCommentLine(text, jwtHit.index)) {
        findings.push({
          id: `jwt-unverified-decode-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'jwt-unverified-decode',
          severity: 'P0',
          title: `Unverified JWT decode or weakened verification in ${normPath}`,
          detail:
            'Decoding a JWT without verifying its signature, allowing algorithms: ["none"], or ignoring expiration enables attackers to forge authentication claims.',
          evidence: jwtHit[0].slice(0, 120),
          filePath: normPath,
          line: findLineNumber(text, jwtHit.index),
          recommendation:
            'Always verify JWT signatures and expiration with jwt.verify() / jose jwtVerify() using an explicit strong algorithm allowlist (e.g. RS256 or HS256).'
        });
      }

      // 2. Weak password hashing (only in password context — never token/checksum helpers) or plaintext comparison
      let weakHashHit: { index: number; evidence: string } | null = null;
      WEAK_HASH_RE.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = WEAK_HASH_RE.exec(text)) !== null) {
        if (isCommentLine(text, m.index)) continue;
        // Scope to the local enclosing function/declaration line(s) rather than bleeding into sibling functions
        const stmtStart = Math.max(0, text.lastIndexOf('\n', Math.max(0, m.index - 1) - 60));
        const stmtEnd = Math.min(text.length, text.indexOf('\n', m.index + m[0].length) + 1 || text.length);
        const localStmt = text.slice(stmtStart, stmtEnd);
        const isExplicitTokenHash =
          /\b(?:hashToken|tokenHash|hashApiKey|hashSession|digestToken|createTokenHash)\b/i.test(localStmt) &&
          !/\b(?:password|passwd|pwd)\b/i.test(localStmt);
        if (isExplicitTokenHash) continue;
        const winStart = Math.max(0, m.index - 120);
        const winEnd = Math.min(text.length, m.index + m[0].length + 120);
        const windowText = text.slice(winStart, winEnd);
        if (PASSWORD_CTX_RE.test(windowText) && !STRONG_KDF_RE.test(windowText)) {
          weakHashHit = { index: m.index, evidence: m[0] };
          break;
        }
      }
      if (!weakHashHit && !SAFE_PWD_CMP_RE.test(text) && !importsCalledStrongKdf) {
        const plainCmp = PLAINTEXT_PWD_CMP_RE.exec(text);
        if (plainCmp && !isCommentLine(text, plainCmp.index)) {
          weakHashHit = { index: plainCmp.index, evidence: plainCmp[0].slice(0, 120) };
        }
      }
      if (weakHashHit) {
        findings.push({
          id: `weak-password-hashing-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'weak-password-hashing',
          severity: 'P0',
          title: `Weak password hashing or plaintext comparison in ${normPath}`,
          detail:
            'Using fast hashes (MD5/SHA-1/SHA-256) or direct equality checks for passwords exposes user credentials to rapid offline cracking and timing attacks.',
          evidence: weakHashHit.evidence,
          filePath: normPath,
          line: findLineNumber(text, weakHashHit.index),
          recommendation:
            'Use a slow salted password KDF such as Argon2id, bcrypt, or crypto.scrypt with constant-time comparison.'
        });
      }

      // 3. Auth tokens stored in localStorage / sessionStorage
      STORAGE_TOKEN_RE.lastIndex = 0;
      while ((m = STORAGE_TOKEN_RE.exec(text)) !== null) {
        if (isCommentLine(text, m.index)) continue;
        const storageKey = m[1] ?? '';
        if (
          SENSITIVE_STORAGE_KEY_RE.test(storageKey) &&
          !(NON_AUTH_TELEMETRY_STORAGE_KEY_RE.test(storageKey) && !EXPLICIT_AUTH_TOKEN_KEY_RE.test(storageKey))
        ) {
          findings.push({
            id: `client-token-localstorage-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: 'client-token-localstorage',
            severity: 'P1',
            title: `Authentication token stored in Web Storage in ${normPath}`,
            detail:
              'Storing JWTs, session IDs, or bearer tokens in localStorage or sessionStorage exposes them to theft by any XSS payload or compromised third-party script.',
            evidence: `${m[0].slice(0, 90)})`,
            filePath: normPath,
            line: findLineNumber(text, m.index),
            recommendation:
              'Store session tokens in HttpOnly, Secure, SameSite=Lax/Strict cookies set by the server instead of Web Storage.'
          });
          break;
        }
      }

      // 4. Non-constant-time secret comparison
      if (!TIMING_SAFE_RE.test(text)) {
        const hasMagicByteArraySig =
          /\b(?:const|let|var)\s+expectedSig\s*=\s*(?:new\s+Uint8Array\s*\(\s*)?\[\s*(?:0x[0-9a-f]+|\d+)/i.test(text);
        const rawStrippedLines = getStrippedCode(file, false).split('\n');
        const maskedLines = getStrippedCode(file, true, true).split('\n');
        let foundSecretCmp = false;
        for (let lineIdx = 0; lineIdx < maskedLines.length && !foundSecretCmp; lineIdx++) {
          const maskedLine = maskedLines[lineIdx]!;
          if (!maskedLine.trim()) continue;
          if (maskedLine.trimStart().startsWith('*')) continue;
          const rawLine = rawStrippedLines[lineIdx] ?? maskedLine;

          SECRET_CMP_OP_RE.lastIndex = 0;
          while ((m = SECRET_CMP_OP_RE.exec(maskedLine)) !== null) {
            const { lhs: lhsMasked, rhs: rhsMasked } = extractBoundedEqualityOperands(
              maskedLine,
              m.index,
              m[0].length
            );
            if (!lhsMasked || !rhsMasked) continue;
            const { lhs, rhs } = extractBoundedEqualityOperands(rawLine, m.index, m[0].length);
            if (!lhs || !rhs) continue;
            if (hasTypeofPrefix(lhsMasked) || hasTypeofPrefix(rhsMasked)) continue;
            if (TRIVIAL_LITERAL_RE.test(lhs) || TRIVIAL_LITERAL_RE.test(rhs)) continue;
            // Exclude PNG/binary file magic-byte array comparisons (e.g. bytes[i] !== expectedSig[i])
            if (
              hasMagicByteArraySig &&
              /\bexpectedSig\s*\[/.test(lhsMasked + rhsMasked) &&
              !/(?:hmac|digest|webhookSecret|apiKey|secretKey|cronSecret)/i.test(lhsMasked + rhsMasked)
            ) {
              continue;
            }
            // Exclude boolean negations/empty checks like !sig or sig === ''
            if (/^['"`][^'"`]{0,2}['"`]$/.test(rhs) || /^['"`][^'"`]{0,2}['"`]$/.test(lhs)) continue;

            const lhsCode = lhsMasked.trim();
            const rhsCode = rhsMasked.trim();
            // Exclude integer length / byteLength guards (e.g. signature.length !== 44, (signature.length) !== config.sigLength)
            if (
              (isLengthAccessExpr(lhsCode) && isNumericOrLengthExpr(rhsCode)) ||
              (isLengthAccessExpr(rhsCode) && isNumericOrLengthExpr(lhsCode))
            ) {
              continue;
            }
            // Exclude Next.js internal control-flow error digest checks (e.g. error.digest === NOT_FOUND_ERROR_CODE)
            if (isNextJsDigestComparison(lhs, rhs, lhsCode, rhsCode)) {
              continue;
            }
            const hasSecretMatch = SECRET_IDENT_RE.test(lhsCode) || SECRET_IDENT_RE.test(rhsCode);
            const combinedCode = `${lhsCode} ${rhsCode}`;

            // Exclude public SRI / file-integrity checksum comparisons only when neither operand
            // matches SECRET_IDENT_RE (with a narrow SRI exception for explicit integrity* checks
            // against actualDigest when no other secret identifier is present).
            const isSriIntegrityDigest =
              /(?:^|[^a-z0-9_])(?:expected|actual|sri|computed|resource)?integrity(?:Match|Hash|Value|Attr|Header)?\b/i.test(
                combinedCode
              ) &&
              /\bactualDigest\b/.test(combinedCode) &&
              !SECRET_IDENT_RE.test(combinedCode.replace(/\bactualDigest\b/g, ' '));
            if (
              (/(?:integrity|checksum)/i.test(combinedCode) && !hasSecretMatch) ||
              isSriIntegrityDigest
            ) {
              continue;
            }

            if (hasSecretMatch) {
              findings.push({
                id: `non-constant-time-secret-compare-${normPath}`,
                auditorId: AUDITOR_ID,
                bugClass: 'non-constant-time-secret-compare',
                severity: 'P1',
                title: `Non-constant-time secret/signature comparison in ${normPath}`,
                detail:
                  'Comparing HMAC signatures, webhook secrets, or API keys with === / !== can leak byte-by-byte timing differences.',
                evidence: `${lhs} ${m[0]} ${rhs}`.trim().slice(0, 120),
                filePath: normPath,
                line: lineIdx + 1,
                recommendation:
                  'Use crypto.timingSafeEqual() on equal-length Buffers when verifying signatures, API keys, or cron/webhook secrets.'
              });
              foundSecretCmp = true;
              break;
            }
          }
        }
      }

      // 5. Fail-open security gate when secret env var or key parameter is missing/falsy
      if (
        FAIL_OPEN_SECRET_VAR_RE.test(text) &&
        (SECURITY_GATE_CTX_RE.test(text) || SECURITY_GATE_CTX_RE.test(normPath))
      ) {
        const failOpenHit = detectFailOpenMissingSecretAst(text, normPath);
        if (failOpenHit) {
          findings.push({
            id: `fail-open-missing-secret-default-${normPath}-${failOpenHit.line}`,
            auditorId: AUDITOR_ID,
            bugClass: 'fail-open-missing-secret-default',
            severity: 'P1',
            title: `Security gate fails open when secret or key is missing in ${normPath}`,
            detail:
              'Auth, webhook, cron, CSRF, CAPTCHA/Turnstile, HMAC, or token verification explicitly returns an allow/pass-through value when its configured secret env var or key parameter is missing or empty, disabling protection if deployment env config drifts.',
            evidence: failOpenHit.evidence,
            filePath: normPath,
            line: failOpenHit.line,
            recommendation:
              'Fail closed when a verification secret is missing (throw, return false / { ok: false }, or respond 500/503), and only allow dev/test bypasses behind BOTH NODE_ENV !== "production" AND an explicit opt-in bypass flag.'
          });
        }
      }
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    const hostOut = {
      status: (hasFail ? 'FAIL' : 'PASS') as 'FAIL' | 'PASS',
      checksEvaluated: Math.max(checksEvaluated, 1),
      findings
    };
    const oauthOut = await oauthSessionSecurityChecks.run(ctx);
    return mergeRepoAuditorOutputs(AUDITOR_ID, [
      {
        output: hostOut,
        bugClasses: [
          'jwt-unverified-decode',
          'weak-password-hashing',
          'client-token-localstorage',
          'non-constant-time-secret-compare',
          'fail-open-missing-secret-default'
        ]
      },
      { output: oauthOut, bugClasses: oauthSessionSecurityChecks.bugClasses }
    ]);
  }
};
