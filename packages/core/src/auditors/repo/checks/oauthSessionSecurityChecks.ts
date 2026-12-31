import { parseSourceFile } from '../../../analysis/astHelper.js';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../../types.js';
import {
  extractDelimitedWindow,
  extractEnclosingScope,
  findLineNumber,
  splitTopLevelArgs,
  getStrippedCode
} from '../lexingHelpers.js';
import { isProdWeldInternalCheckModule } from '../mergedAuditorHelper.js';
import { getProductionFiles } from '../../../runner/posixPathUtils.js';

const AUDITOR_ID = 'oauth-session-security';
const CODE_EXT_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;
const SKIP_PATH_RE = /(?:^|\/)(?:node_modules|dist|out|coverage)\/|\.(?:test|spec)\.[^/]+$|\.auditor\.ts$/i;

// 1. OAuth 2.0 missing state / PKCE
const OAUTH_AUTHORIZE_RE =
  /(?:[?&]response_type=code\b|\bresponse_type['"]?\s*[:=]\s*['"]code['"]|\/oauth2?\/authorize\b|accounts\.google\.com\/o\/oauth2|github\.com\/login\/oauth\/authorize)/gi;
const OAUTH_STATE_OR_PKCE_EXPLICIT_RE =
  /\b(?:oauth[_-]?state|stateParam|generateState|verifyState|code_challenge|codeChallenge|code_verifier|codeVerifier|pkce)\b|(?:params|searchParams|query)\.(?:set|append)\s*\(\s*['"]state['"]|[?&]state=/i;
const OAUTH_STATE_IN_PARAMS_OBJ_RE =
  /(?:URLSearchParams|stringify)\s*\(\s*\{[^}]{0,400}\bstate\b(?:\s*:\s*(?!undefined\b|null\b|['"]{2})|(?=\s*[,}]))|\{[^}]{0,300}\b(?:response_type|client_id|redirect_uri)\b[^}]{0,300}\bstate\b(?:\s*:\s*(?!undefined\b|null\b|['"]{2})|(?=\s*[,}]))|\{[^}]{0,300}\bstate\b(?:\s*:\s*(?!undefined\b|null\b|['"]{2})|(?=\s*[,}]))[^}]{0,300}\b(?:response_type|client_id|redirect_uri)\b/i;
const OAUTH_TOKEN_EXCHANGE_RE =
  /\bgrant_type['"]?\s*[:=]\s*['"]authorization_code['"]|\/oauth2?\/(?:access_)?token\b/gi;
const OAUTH_CALLBACK_CODE_RE =
  /\b(?:req\.query\.code|query\.code|params\.code)\b|searchParams\.get\s*\(\s*['"]code['"]\s*\)/;
const OAUTH_CALLBACK_STATE_VERIFY_RE =
  /\b(?:expectedState|storedState|savedState|verifyState|code_verifier|codeVerifier)\b|cookies\.get\s*\(\s*['"][^'"]*state[^'"]*['"]\s*\)|req\.cookies\.[\w$]*state\b|session\.[\w$]*state\b|\bstate\s*(?:===|!==)|\bstate\b[\s\S]{0,140}\btimingSafeEqual\b|\btimingSafeEqual\b[\s\S]{0,140}\bstate\b/i;

// 2. OAuth unverified email account takeover
const DANGEROUS_EMAIL_LINKING_RE = /\ballowDangerousEmailAccountLinking\s*:\s*true\b/g;
const OAUTH_PROFILE_CTX_RE =
  /\b(?:userinfo|oauthUser|oauthProfile|id_token|idToken|providerAccountId|profile\.email)\b/i;
const OAUTH_FILE_PATH_RE = /(?:^|\/)(?:oauth|callback|auth\/callback)/i;
const EMAIL_DB_LINK_RE =
  /\.(?:findUnique|findFirst|upsert|update)\s*\([\s\S]{0,220}?\bemail\s*:|\bWHERE\s+email\s*=/gi;
const EMAIL_VERIFIED_CHECK_RE = /\b(?:email_verified|verified_email|emailVerified)\b/i;

// 3. JWT missing expiration (jwt.sign / jose SignJWT) or algorithm pinning (jwt.verify / jwtVerify)
const JWT_SIGN_CALL_RE = /\bjwt\.sign\s*\(/g;
const JOSE_SIGN_JWT_RE = /\bnew\s+SignJWT\s*\(/g;
const JWT_VERIFY_CALL_RE = /\b(?:jwt\.verify|jwtVerify)\s*\(/g;
const JWT_EXPIRES_RE = /\b(?:expiresIn|exp)\b/;
const JWT_ALGORITHMS_RE = /\balgorithms\s*:/;

// 4. Server-side session / auth cookie unsafe options
const COOKIE_SET_CALL_RE =
  /(?:\bres\.cookie|\breply\.setCookie|\bcookies\s*\(\s*\)\.set|\bcookieStore\.set|(?<!\.)\bsetCookie)\s*\(/g;
const EXPRESS_SESSION_CALL_RE = /(?<!\.)\bsession\s*\(\s*\{/g;
const AUTH_COOKIE_NAME_RE =
  /(?:^|[_.\-/])(?:session|sid|token|jwt|auth|refresh|access|id_token)(?:$|[_.\-/])|(?:session|auth|access|refresh|id)Token/i;
const COOKIE_HTTPONLY_FALSE_RE = /\bhttpOnly\s*:\s*false\b/i;
const COOKIE_SECURE_FALSE_RE = /\bsecure\s*:\s*false\b/i;
const COOKIE_SECURE_TRUE_OR_ENV_RE =
  /\bsecure\s*:\s*(?:true|process\.env\.NODE_ENV\s*===\s*['"]production['"]|isProd\b)/i;
const COOKIE_SAMESITE_NONE_RE = /\bsameSite\s*:\s*['"]none['"]/i;
const OAUTH_WILDCARD_REDIRECT_RE =
  /\b(?:redirect_uri|redirectUri|redirectUris|callbackURL|callbackUrl)\s*[:=]\s*(?:\[\s*)?['"`][^'"`]*\*[^'"`]*['"`]/i;
const SESSION_LOGIN_SET_RE = /\breq\.session\.(?:userId|user|accountId|role)\s*=/;
const SESSION_REGENERATE_RE = /\breq\.session\.regenerate\s*\(/;
const SIMPLE_IDENT_RE = /^[a-zA-Z_$][a-zA-Z0-9_$]*$/;

function resolveLocalObjectLiteral(code: string, ident: string): string | null {
  if (!SIMPLE_IDENT_RE.test(ident)) return null;
  const declRe = new RegExp(`\\b(?:const|let|var)\\s+${ident}\\b(?:\\s*:\\s*[^=;\\n]+)?\\s*=\\s*\\{`);
  const m = declRe.exec(code);
  if (!m) return null;
  const braceIdx = m.index + m[0].length - 1;
  return extractDelimitedWindow(code, braceIdx, '{', '}', 900);
}

function extractFluentChain(code: string, startAfterFirstCloseIdx: number): string {
  let pos = startAfterFirstCloseIdx;
  const maxPos = Math.min(code.length, startAfterFirstCloseIdx + 2000);
  while (pos < maxPos) {
    const rest = code.slice(pos, maxPos);
    const nextCall = /^\s*\.\s*[a-zA-Z_$][a-zA-Z0-9_$]*\s*\(/.exec(rest);
    if (!nextCall) break;
    const openIdx = pos + nextCall[0].length - 1;
    const win = extractDelimitedWindow(code, openIdx, '(', ')', 800);
    pos = openIdx + win.length;
  }
  return code.slice(startAfterFirstCloseIdx, pos);
}

function getAstSafeJoseJwtVerifyLines(code: string, filePath: string): Set<number> {
  const safeLines = new Set<number>();
  const parsed = parseSourceFile(filePath, code);
  if (!parsed) return safeLines;
  const { ts, sourceFile } = parsed;

  const jwksFactoryNames = new Set<string>();
  const jwksTypeNames = new Set<string>();
  const jwtVerifyNames = new Set<string>();
  const joseNamespaces = new Set<string>();

  for (const stmt of sourceFile.statements ?? []) {
    if (!ts.isImportDeclaration(stmt) || !ts.isStringLiteral(stmt.moduleSpecifier)) continue;
    const mod = stmt.moduleSpecifier.text;
    if (mod !== 'jose' && !mod.startsWith('jose/')) continue;
    const clause = stmt.importClause;
    if (!clause) continue;
    if (clause.name && ts.isIdentifier(clause.name)) {
      joseNamespaces.add(clause.name.text);
    }
    const bindings = clause.namedBindings;
    if (!bindings) continue;
    if (ts.isNamespaceImport(bindings) && ts.isIdentifier(bindings.name)) {
      joseNamespaces.add(bindings.name.text);
    } else if (ts.isNamedImports(bindings)) {
      for (const el of bindings.elements ?? []) {
        const imported = el.propertyName ? el.propertyName.text : el.name.text;
        const local = el.name.text;
        if (imported === 'createRemoteJWKSet' || imported === 'createLocalJWKSet') {
          jwksFactoryNames.add(local);
        } else if (imported === 'JWTVerifyGetKey') {
          jwksTypeNames.add(local);
        } else if (imported === 'jwtVerify') {
          jwtVerifyNames.add(local);
        }
      }
    }
  }

  // Also support CommonJS `const { createRemoteJWKSet } = require('jose')`
  const collectCjs = (node: any): void => {
    if (
      ts.isVariableDeclaration(node) &&
      node.initializer &&
      ts.isCallExpression(node.initializer) &&
      ts.isIdentifier(node.initializer.expression) &&
      node.initializer.expression.text === 'require' &&
      node.initializer.arguments?.[0] &&
      ts.isStringLiteral(node.initializer.arguments[0])
    ) {
      const mod = node.initializer.arguments[0].text;
      if (mod === 'jose' || mod.startsWith('jose/')) {
        if (ts.isIdentifier(node.name)) {
          joseNamespaces.add(node.name.text);
        } else if (ts.isObjectBindingPattern(node.name)) {
          for (const el of node.name.elements ?? []) {
            if (!ts.isBindingElement(el) || !ts.isIdentifier(el.name)) continue;
            const imported =
              el.propertyName && ts.isIdentifier(el.propertyName) ? el.propertyName.text : el.name.text;
            const local = el.name.text;
            if (imported === 'createRemoteJWKSet' || imported === 'createLocalJWKSet') {
              jwksFactoryNames.add(local);
            } else if (imported === 'jwtVerify') {
              jwtVerifyNames.add(local);
            }
          }
        }
      }
    }
    ts.forEachChild(node, collectCjs);
  };
  collectCjs(sourceFile);

  if (
    jwksFactoryNames.size === 0 &&
    jwksTypeNames.size === 0 &&
    jwtVerifyNames.size === 0 &&
    joseNamespaces.size === 0
  ) {
    return safeLines;
  }

  const mutatedIdents = new Set<string>();
  const collectMutations = (node: any): void => {
    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
      node.operatorToken.kind <= ts.SyntaxKind.LastAssignment &&
      ts.isIdentifier(node.left)
    ) {
      mutatedIdents.add(node.left.text);
    }
    ts.forEachChild(node, collectMutations);
  };
  collectMutations(sourceFile);

  const unwrap = (expr: any): any => {
    let cur = expr;
    while (cur && (ts.isParenthesizedExpression(cur) || ts.isAsExpression(cur) || ts.isNonNullExpression(cur))) {
      cur = cur.expression;
    }
    return cur;
  };

  const isJwksFactoryCall = (expr: any): boolean => {
    const cur = unwrap(expr);
    if (!cur || !ts.isCallExpression(cur)) return false;
    if (ts.isIdentifier(cur.expression)) return jwksFactoryNames.has(cur.expression.text);
    if (
      ts.isPropertyAccessExpression(cur.expression) &&
      ts.isIdentifier(cur.expression.expression) &&
      joseNamespaces.has(cur.expression.expression.text)
    ) {
      return cur.expression.name.text === 'createRemoteJWKSet' || cur.expression.name.text === 'createLocalJWKSet';
    }
    return false;
  };

  const isJwksTypeNode = (typeNode: any): boolean => {
    if (!typeNode || !ts.isTypeReferenceNode(typeNode)) return false;
    const tn = typeNode.typeName;
    if (ts.isIdentifier(tn)) return jwksTypeNames.has(tn.text);
    if (ts.isQualifiedName(tn) && ts.isIdentifier(tn.left) && ts.isIdentifier(tn.right)) {
      return joseNamespaces.has(tn.left.text) && tn.right.text === 'JWTVerifyGetKey';
    }
    return false;
  };

  const isJwtVerifyCall = (expr: any): boolean => {
    if (ts.isIdentifier(expr)) return jwtVerifyNames.has(expr.text);
    if (
      ts.isPropertyAccessExpression(expr) &&
      ts.isIdentifier(expr.expression) &&
      joseNamespaces.has(expr.expression.text)
    ) {
      return expr.name.text === 'jwtVerify';
    }
    return false;
  };

  const collectBindingNames = (bindingName: any, out: Set<string>): void => {
    if (!bindingName) return;
    if (ts.isIdentifier(bindingName)) {
      out.add(bindingName.text);
      return;
    }
    if (ts.isObjectBindingPattern(bindingName) || ts.isArrayBindingPattern(bindingName)) {
      for (const el of bindingName.elements ?? []) {
        if (ts.isBindingElement(el)) collectBindingNames(el.name, out);
      }
    }
  };

  const visit = (node: any, inheritedSafe: ReadonlySet<string>): void => {
    let localSafe = inheritedSafe;

    if (
      ts.isFunctionDeclaration(node) ||
      ts.isFunctionExpression(node) ||
      ts.isArrowFunction(node) ||
      ts.isMethodDeclaration(node) ||
      ts.isConstructorDeclaration(node) ||
      ts.isGetAccessorDeclaration(node) ||
      ts.isSetAccessorDeclaration(node)
    ) {
      const nextSafe = new Set<string>(inheritedSafe);
      for (const param of node.parameters ?? []) {
        const names = new Set<string>();
        collectBindingNames(param.name, names);
        for (const n of names) nextSafe.delete(n);
        if (ts.isIdentifier(param.name) && isJwksTypeNode(param.type) && !mutatedIdents.has(param.name.text)) {
          nextSafe.add(param.name.text);
        }
      }
      localSafe = nextSafe;
    } else if (ts.isCatchClause(node) && node.variableDeclaration) {
      const nextSafe = new Set<string>(inheritedSafe);
      const names = new Set<string>();
      collectBindingNames(node.variableDeclaration.name, names);
      for (const n of names) nextSafe.delete(n);
      localSafe = nextSafe;
    }

    if (ts.isBlock(node) || ts.isSourceFile(node)) {
      const seqSafe = new Set<string>(localSafe);
      for (const stmt of node.statements ?? []) {
        if (ts.isVariableStatement(stmt)) {
          for (const decl of stmt.declarationList.declarations) {
            if (decl.initializer) visit(decl.initializer, seqSafe);
            const names = new Set<string>();
            collectBindingNames(decl.name, names);
            for (const n of names) seqSafe.delete(n);
            if (
              ts.isIdentifier(decl.name) &&
              !mutatedIdents.has(decl.name.text) &&
              ((decl.initializer && isJwksFactoryCall(decl.initializer)) ||
                (isJwksTypeNode(decl.type) &&
                  (!decl.initializer || !ts.isAsExpression(decl.initializer))))
            ) {
              seqSafe.add(decl.name.text);
            }
          }
        } else {
          visit(stmt, seqSafe);
        }
      }
      return;
    }

    if (ts.isCallExpression(node) && isJwtVerifyCall(node.expression)) {
      const keyArg = unwrap(node.arguments?.[1]);
      if (
        keyArg &&
        (isJwksFactoryCall(keyArg) ||
          (ts.isIdentifier(keyArg) && localSafe.has(keyArg.text) && !mutatedIdents.has(keyArg.text)))
      ) {
        const startLine = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
        const exprEndLine = sourceFile.getLineAndCharacterOfPosition(node.expression.getEnd()).line + 1;
        for (let ln = startLine; ln <= exprEndLine; ln++) {
          safeLines.add(ln);
        }
      }
    }

    ts.forEachChild(node, (child: any) => visit(child, localSafe));
  };

  visit(sourceFile, new Set<string>());
  return safeLines;
}

export const oauthSessionSecurityChecks: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcLatch — OAuth 2.0, OIDC & Session Lifecycle Security Auditor',
  description:
    'Detects OAuth authorization/callback flows missing CSRF state or PKCE, unverified-email account takeover linking, JWT signing/verification without expiration or algorithm pinning, and unsafe session cookie flags.',
  bugClasses: [
    'oauth-missing-state-or-pkce',
    'oauth-unverified-email-account-takeover',
    'jwt-missing-expiration-or-alg-pinning',
    'session-cookie-unsafe-options',
    'oauth-wildcard-redirect-uri',
    'session-fixation-missing-regenerate'
  ],
  run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(normPath)) continue;
      if (!CODE_EXT_RE.test(normPath)) continue;

      const text = file.readText();
      if (!text) continue;
      if (isProdWeldInternalCheckModule(normPath, text)) continue;
      const code = getStrippedCode(file);
      checksEvaluated++;

      // 1. OAuth 2.0 missing state / PKCE
      let oauthHit: { index: number; evidence: string; detail: string } | null = null;

      OAUTH_AUTHORIZE_RE.lastIndex = 0;
      let authzMatch: RegExpExecArray | null;
      while ((authzMatch = OAUTH_AUTHORIZE_RE.exec(code)) !== null) {
        const scope = extractEnclosingScope(code, authzMatch.index, 400, 500);
        const hasStateOrPkce =
          OAUTH_STATE_OR_PKCE_EXPLICIT_RE.test(scope) ||
          OAUTH_STATE_IN_PARAMS_OBJ_RE.test(scope);
        if (!hasStateOrPkce) {
          oauthHit = {
            index: authzMatch.index,
            evidence: authzMatch[0].slice(0, 120),
            detail:
              'OAuth authorization URL construction omits a cryptographic state parameter and PKCE code_challenge, exposing users to login CSRF and authorization-code interception.'
          };
          break;
        }
      }

      if (!oauthHit) {
        OAUTH_TOKEN_EXCHANGE_RE.lastIndex = 0;
        let tokenMatch: RegExpExecArray | null;
        while ((tokenMatch = OAUTH_TOKEN_EXCHANGE_RE.exec(code)) !== null) {
          const scope = extractEnclosingScope(code, tokenMatch.index, 800, 600);
          if (OAUTH_CALLBACK_CODE_RE.test(scope) && !OAUTH_CALLBACK_STATE_VERIFY_RE.test(scope)) {
            oauthHit = {
              index: tokenMatch.index,
              evidence: tokenMatch[0].slice(0, 120),
              detail:
                'OAuth callback exchanges an authorization code for tokens without validating the returned state parameter against a session/cookie value or PKCE code_verifier.'
            };
            break;
          }
        }
      }

      if (oauthHit) {
        findings.push({
          id: `oauth-missing-state-or-pkce-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'oauth-missing-state-or-pkce',
          severity: 'P0',
          title: `OAuth flow missing state CSRF check or PKCE in ${normPath}`,
          detail: oauthHit.detail,
          evidence: oauthHit.evidence,
          filePath: normPath,
          line: findLineNumber(text, oauthHit.index),
          recommendation:
            'Generate a high-entropy per-request state nonce stored in an HttpOnly cookie (verified with timingSafeEqual on callback) and enforce PKCE (S256 code_challenge / code_verifier).'
        });
      }

      // 2. OAuth unverified-email account takeover
      DANGEROUS_EMAIL_LINKING_RE.lastIndex = 0;
      const dangerousLinkMatch = DANGEROUS_EMAIL_LINKING_RE.exec(code);
      if (dangerousLinkMatch) {
        findings.push({
          id: `oauth-unverified-email-account-takeover-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'oauth-unverified-email-account-takeover',
          severity: 'P0',
          title: `Dangerous OAuth email auto-linking enabled in ${normPath}`,
          detail:
            'Enabling allowDangerousEmailAccountLinking: true allows an attacker controlling an unverified OAuth provider email to hijack existing user accounts with the same address.',
          evidence: dangerousLinkMatch[0],
          filePath: normPath,
          line: findLineNumber(text, dangerousLinkMatch.index),
          recommendation:
            'Remove allowDangerousEmailAccountLinking: true and require explicit verified email ownership plus authenticated re-confirmation before linking OAuth providers.'
        });
      } else if (
        (OAUTH_PROFILE_CTX_RE.test(code) || OAUTH_FILE_PATH_RE.test(normPath)) &&
        !EMAIL_VERIFIED_CHECK_RE.test(code)
      ) {
        EMAIL_DB_LINK_RE.lastIndex = 0;
        const emailDbMatch = EMAIL_DB_LINK_RE.exec(code);
        if (emailDbMatch) {
          findings.push({
            id: `oauth-unverified-email-account-takeover-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: 'oauth-unverified-email-account-takeover',
            severity: 'P0',
            title: `OAuth callback links user account by email without email_verified check in ${normPath}`,
            detail:
              'Looking up or upserting a user record solely by an OAuth provider email without asserting email_verified === true enables pre-account takeover attacks.',
            evidence: emailDbMatch[0].replace(/\s+/g, ' ').slice(0, 120),
            filePath: normPath,
            line: findLineNumber(text, emailDbMatch.index),
            recommendation:
              'Require profile.email_verified === true (or verified_email) and key provider accounts by (provider, providerAccountId) before linking to existing accounts.'
          });
        }
      }

      // 3. JWT signing without expiration (jwt.sign / jose SignJWT) OR JWT verification without algorithm allowlist
      let jwtHardeningHit: { index: number; evidence: string; detail: string } | null = null;

      JWT_SIGN_CALL_RE.lastIndex = 0;
      let sm: RegExpExecArray | null;
      while ((sm = JWT_SIGN_CALL_RE.exec(code)) !== null) {
        const openIdx = sm.index + sm[0].length - 1;
        const win = extractDelimitedWindow(code, openIdx, '(', ')', 500);
        const args = splitTopLevelArgs(win);
        const payloadArg = args[0] ?? '';
        const optionsArg = args[2] ?? '';
        let resolvedOpts = optionsArg;
        let resolvedLocally = false;
        if (optionsArg && SIMPLE_IDENT_RE.test(optionsArg)) {
          const localObj = resolveLocalObjectLiteral(code, optionsArg);
          if (localObj) {
            resolvedOpts = localObj;
            resolvedLocally = true;
          }
        }
        const hasExpInCall = JWT_EXPIRES_RE.test(payloadArg) || JWT_EXPIRES_RE.test(resolvedOpts);
        const unresolvedIdentifier =
          !resolvedLocally && optionsArg.length > 0 && /^[a-zA-Z_$][a-zA-Z0-9_$.]*$/.test(optionsArg);
        if (!hasExpInCall && !(unresolvedIdentifier && /\bexpiresIn\b/.test(code))) {
          jwtHardeningHit = {
            index: sm.index,
            evidence: `jwt.sign${win}`.replace(/\s+/g, ' ').slice(0, 120),
            detail:
              'Signing a JWT without expiresIn (or an explicit exp claim) creates non-expiring bearer tokens that remain valid indefinitely if leaked.'
          };
          break;
        }
      }

      if (!jwtHardeningHit) {
        JOSE_SIGN_JWT_RE.lastIndex = 0;
        let jm: RegExpExecArray | null;
        while ((jm = JOSE_SIGN_JWT_RE.exec(code)) !== null) {
          const openIdx = jm.index + jm[0].length - 1;
          const ctorWin = extractDelimitedWindow(code, openIdx, '(', ')', 500);
          const chain = extractFluentChain(code, openIdx + ctorWin.length);
          if (!/\.sign\s*\(/.test(chain)) continue;
          const hasExp = JWT_EXPIRES_RE.test(ctorWin) || /\.setExpirationTime\s*\(/.test(chain);
          if (!hasExp) {
            jwtHardeningHit = {
              index: jm.index,
              evidence: `new SignJWT${ctorWin}${chain}`.replace(/\s+/g, ' ').slice(0, 120),
              detail:
                'Signing a JWT with jose SignJWT without .setExpirationTime() (or an explicit exp claim) creates non-expiring bearer tokens that remain valid indefinitely if leaked.'
            };
            break;
          }
        }
      }

      if (!jwtHardeningHit) {
        const importsJose = /(?:from\s+|require\s*\(\s*)['"]jose(?:\/[^'"]*)?['"]/.test(code);
        const safeJoseJwksLines = importsJose
          ? getAstSafeJoseJwtVerifyLines(text, file.relPath)
          : new Set<number>();
        JWT_VERIFY_CALL_RE.lastIndex = 0;
        let vm: RegExpExecArray | null;
        while ((vm = JWT_VERIFY_CALL_RE.exec(code)) !== null) {
          const openIdx = vm.index + vm[0].length - 1;
          const win = extractDelimitedWindow(code, openIdx, '(', ')', 500);
          const args = splitTopLevelArgs(win);
          // Single-argument `jwtVerify(token)` when file does not import `jose` is a local helper wrapper
          // (whose underlying `jwt.verify(..., { algorithms: [...] })` is audited in its own module).
          if (/^jwtVerify\s*\($/.test(vm[0]) && !importsJose && args.length < 2) {
            continue;
          }
          // In `jose`, `jwtVerify(token, jwks, ...)` with an AST-verified `createRemoteJWKSet`/
          // `createLocalJWKSet` or unshadowed `JWTVerifyGetKey` binding strictly rejects `alg: "none"`,
          // validates `exp`, and enforces JWK key-type/alg matching.
          if (importsJose && /^jwtVerify\s*\($/.test(vm[0])) {
            const callLine = findLineNumber(code, vm.index);
            if (safeJoseJwksLines.has(callLine)) {
              continue;
            }
          }
          const optionsArg = args[2] ?? '';
          let resolvedOpts = optionsArg;
          let resolvedLocally = false;
          if (optionsArg && SIMPLE_IDENT_RE.test(optionsArg)) {
            const localObj = resolveLocalObjectLiteral(code, optionsArg);
            if (localObj) {
              resolvedOpts = localObj;
              resolvedLocally = true;
            }
          }
          const hasAlgInCall = JWT_ALGORITHMS_RE.test(resolvedOpts);
          const unresolvedIdentifier =
            !resolvedLocally && optionsArg.length > 0 && /^[a-zA-Z_$][a-zA-Z0-9_$.]*$/.test(optionsArg);
          if (!hasAlgInCall && !(unresolvedIdentifier && JWT_ALGORITHMS_RE.test(code))) {
            jwtHardeningHit = {
              index: vm.index,
              evidence: `${vm[0].slice(0, -1)}${win}`.replace(/\s+/g, ' ').slice(0, 120),
              detail:
                'Calling jwt.verify() / jwtVerify() without an explicit algorithms allowlist risks algorithm confusion attacks (e.g. asymmetric RS256 public key abused as HS256 HMAC secret).'
            };
            break;
          }
        }
      }

      if (jwtHardeningHit) {
        findings.push({
          id: `jwt-missing-expiration-or-alg-pinning-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'jwt-missing-expiration-or-alg-pinning',
          severity: 'P1',
          title: `JWT missing expiration or explicit algorithm pinning in ${normPath}`,
          detail: jwtHardeningHit.detail,
          evidence: jwtHardeningHit.evidence,
          filePath: normPath,
          line: findLineNumber(text, jwtHardeningHit.index),
          recommendation:
            'Always pass a bounded expiresIn (e.g. "15m") to jwt.sign() / .setExpirationTime("15m") on jose SignJWT and an explicit algorithms allowlist (e.g. { algorithms: ["RS256"] }) to jwt.verify().'
        });
      }

      // 4. Server-side session / auth cookie unsafe options
      let cookieHit: { index: number; evidence: string; detail: string } | null = null;

      COOKIE_SET_CALL_RE.lastIndex = 0;
      let cm: RegExpExecArray | null;
      while ((cm = COOKIE_SET_CALL_RE.exec(code)) !== null) {
        const openIdx = cm.index + cm[0].length - 1;
        const win = extractDelimitedWindow(code, openIdx, '(', ')', 500);
        const args = splitTopLevelArgs(win);
        const firstArg = args[0] ?? '';
        let cookieName = firstArg.replace(/^['"`]|['"`]$/g, '').trim();
        let optionsArg = args[2] ?? args[1] ?? '';
        // Handle Next.js object form: cookies().set({ name: 'session_id', value: tok, httpOnly: false })
        if (firstArg.startsWith('{')) {
          const nameProp = /\bname\s*:\s*['"`]([^'"`]+)['"`]/.exec(firstArg);
          cookieName = nameProp?.[1] ?? '';
          optionsArg = firstArg;
        }
        if (!cookieName || !AUTH_COOKIE_NAME_RE.test(cookieName)) continue;

        if (optionsArg && SIMPLE_IDENT_RE.test(optionsArg)) {
          const localObj = resolveLocalObjectLiteral(code, optionsArg);
          if (localObj) optionsArg = localObj;
        }

        if (COOKIE_HTTPONLY_FALSE_RE.test(optionsArg)) {
          cookieHit = {
            index: cm.index,
            evidence: `${cm[0].slice(0, -1)}${win}`.replace(/\s+/g, ' ').slice(0, 120),
            detail: 'Auth/session cookie explicitly sets httpOnly: false, exposing the session credential to document.cookie theft on any XSS.'
          };
          break;
        }
        if (COOKIE_SAMESITE_NONE_RE.test(optionsArg) && !COOKIE_SECURE_TRUE_OR_ENV_RE.test(optionsArg)) {
          cookieHit = {
            index: cm.index,
            evidence: `${cm[0].slice(0, -1)}${win}`.replace(/\s+/g, ' ').slice(0, 120),
            detail: 'Auth/session cookie sets sameSite: "none" without secure: true, enabling cross-site leakage and browser rejection.'
          };
          break;
        }
        if (COOKIE_SECURE_FALSE_RE.test(optionsArg)) {
          cookieHit = {
            index: cm.index,
            evidence: `${cm[0].slice(0, -1)}${win}`.replace(/\s+/g, ' ').slice(0, 120),
            detail: 'Auth/session cookie unconditionally sets secure: false, allowing session tokens to transmit over unencrypted HTTP.'
          };
          break;
        }
      }

      if (!cookieHit) {
        EXPRESS_SESSION_CALL_RE.lastIndex = 0;
        let esm: RegExpExecArray | null;
        while ((esm = EXPRESS_SESSION_CALL_RE.exec(code)) !== null) {
          const braceIdx = esm.index + esm[0].length - 1;
          const win = extractDelimitedWindow(code, braceIdx, '{', '}', 700);
          const cookiePropMatch = /\bcookie\s*:\s*([a-zA-Z_$][a-zA-Z0-9_$]*|\{)/.exec(win);
          if (!cookiePropMatch) continue;
          let cookieTarget = win;
          if (cookiePropMatch[1] && cookiePropMatch[1] !== '{') {
            const localCookie = resolveLocalObjectLiteral(code, cookiePropMatch[1]);
            if (localCookie) cookieTarget = localCookie;
          }
          if (
            COOKIE_HTTPONLY_FALSE_RE.test(cookieTarget) ||
            COOKIE_SECURE_FALSE_RE.test(cookieTarget) ||
            (COOKIE_SAMESITE_NONE_RE.test(cookieTarget) && !COOKIE_SECURE_TRUE_OR_ENV_RE.test(cookieTarget))
          ) {
            cookieHit = {
              index: esm.index,
              evidence: `session(${win})`.replace(/\s+/g, ' ').slice(0, 120),
              detail:
                'Session middleware configures an insecure session cookie (httpOnly: false, unconditional secure: false, or sameSite: "none" without secure: true).'
            };
            break;
          }
        }
      }

      if (cookieHit) {
        findings.push({
          id: `session-cookie-unsafe-options-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'session-cookie-unsafe-options',
          severity: 'P1',
          title: `Unsafe session/auth cookie configuration in ${normPath}`,
          detail: cookieHit.detail,
          evidence: cookieHit.evidence,
          filePath: normPath,
          line: findLineNumber(text, cookieHit.index),
          recommendation:
            'Configure auth/session cookies with httpOnly: true, secure: process.env.NODE_ENV === "production" (or true), and sameSite: "lax" or "strict".'
        });
      }

      // 5. OAuth wildcard redirect URI (CWE-601)
      const wildcardHit = OAUTH_WILDCARD_REDIRECT_RE.exec(code);
      if (wildcardHit) {
        findings.push({
          id: `oauth-wildcard-redirect-uri-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'oauth-wildcard-redirect-uri',
          severity: 'P0',
          title: `Wildcard OAuth redirect_uri / callback URL in ${normPath}`,
          detail:
            'Wildcard redirect URIs let attackers steal OAuth authorization codes or tokens via subdomain/path abuse (CWE-601).',
          evidence: wildcardHit[0].slice(0, 120),
          filePath: normPath,
          line: findLineNumber(text, wildcardHit.index),
          recommendation: 'Register and match exact HTTPS redirect URIs with zero wildcards.'
        });
      }

      // 6. Session fixation missing req.session.regenerate() (CWE-384)
      const sessSetHit = SESSION_LOGIN_SET_RE.exec(code);
      if (sessSetHit && /(?:login|signin|auth|callback)/i.test(`${normPath} ${code.slice(0, 400)}`) && !SESSION_REGENERATE_RE.test(code)) {
        findings.push({
          id: `session-fixation-missing-regenerate-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'session-fixation-missing-regenerate',
          severity: 'P1',
          title: `Session fixation risk: auth assignment without req.session.regenerate() in ${normPath}`,
          detail:
            'Assigning authenticated user identity onto an existing session object without rotating the session ID enables session-fixation attacks (CWE-384).',
          evidence: sessSetHit[0],
          filePath: normPath,
          line: findLineNumber(text, sessSetHit.index),
          recommendation: 'Call req.session.regenerate() immediately upon authentication before assigning user/session identity fields.'
        });
      }
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    return {
      status: hasFail ? 'FAIL' : 'PASS',
      checksEvaluated: Math.max(checksEvaluated, 1),
      findings
    };
  }
};
