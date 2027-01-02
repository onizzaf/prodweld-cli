/**
 * Pure, zero-Node-dependency Auth-Guard Semantics & Security-Theater Stub Evaluator.
 * Evaluates the 9-state AuthGuardVerdict and detects 6 security-theater stub kinds.
 * Safe for Node CLI, browser bundles, and Cloudflare Workers (P7 allowlist).
 */
import {
  extractDelimitedWindow,
  findLineNumber,
  getStrippedCode,
  stripJsCommentsPreserveLines
} from '../auditors/repo/lexingHelpers.js';
import type {
  AuthGuardVerdict,
  RepoFileEntry,
  SecurityTheaterStubEntry,
  SymbolBindingEdge
} from '../types.js';
import { normalizePosixPath } from './posixPathUtils.js';

const CODE_EXT_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;
const TEST_OR_AUDITOR_RE =
  /(?:^|\/)(?:__tests__|__mocks__|e2e|tests?|fixtures?)\/|\.(?:test|spec|auditor)\.[a-z0-9]+$/i;

const CLAIMED_AUTH_GUARD_NAME_RE =
  /^(?:require|ensure|verify|assert|enforce|guard|check|validate|is|has|authorize|authenticate)[A-Za-z0-9_]*(?:Auth|Session|Admin|User|Owner|Tenant|Role|Permission|Jwt|Token|Access|Login|LoggedIn|Authenticated)[A-Za-z0-9_]*$/i;

const CLAIMED_WEBHOOK_NAME_RE =
  /^(?:verify|validate|check|assert|require)[A-Za-z0-9_]*(?:Webhook|Signature|Hmac|Stripe|Svix|GithubSig)[A-Za-z0-9_]*$/i;

const CLAIMED_SANITIZER_NAME_RE =
  /^(?:sanitize|escape|clean|purify|validate|isSafe|isAllowed|checkSafe)[A-Za-z0-9_]*(?:Html|Sql|Url|Path|Redirect|Input|Cmd|Shell|Output)[A-Za-z0-9_]*$/i;

const CLAIMED_ORIGIN_NAME_RE =
  /^(?:verify|validate|check|isAllowed|isSafe|assert)[A-Za-z0-9_]*(?:Origin|Cors|Host|Csrf|Referer)[A-Za-z0-9_]*$/i;

const CLAIMED_OWNERSHIP_NAME_RE =
  /^(?:verify|validate|check|assert|require|ensure|is)[A-Za-z0-9_]*(?:Owner|Ownership|Tenant|WorkspaceMember|OrgMember|BelongsTo)[A-Za-z0-9_]*$/i;

const AUTH_ACTION_OR_DENY_RE =
  /\b(?:401|403|Unauthorized|Forbidden|HttpError|TRPCError|throw\s+new|jwt\.verify|jwtVerify|verifyJwt|verifyIdToken|timingSafeEqual|crypto\.subtle\.verify|constructEvent|Webhook|getUser|getClaims|auth\.api\.getSession|getServerSession|requireAuth|requireSession|requireAdmin|requireUser|authenticateRequest|validateRequest|clerkMiddleware|bearerAuth|basicAuth|Depends)\b/;

const DENY_RESPONSE_RE =
  /(?:status\s*\(\s*(?:401|403)\s*\)|\{\s*status\s*:\s*(?:401|403)\s*\}|NextResponse\.redirect|throw\s+new\s+\w*Error|return\s+false\b|return\s+null\b|return\s*\{\s*(?:ok|valid|allowed|safe|authorized|authenticated)\s*:\s*false\b|return\s+[A-Za-z_$][\w$.]*\.(?:some|every|includes|has)\s*\(|abort\s*\(\s*(?:401|403))/;

const ALLOW_RETURN_RE =
  /\breturn\s+(?:true|\{\s*(?:ok|valid|allowed|authenticated|authorized)\s*:\s*true[^}]*\}|next\s*\(\s*\))\s*;?|\bnext\s*\(\s*\)\s*;?\s*return\b/;

const NON_AUTH_TELEMETRY_RE = /(?:metrics|telemetry|logging|logger|tracing|timing|perf|analytics|corsHeaders|compression)/i;

const TODO_BYPASS_RE =
  /\/\/\s*(?:TODO|FIXME|HACK|XXX)\b[^\n]*(?:auth|guard|verify|check|security|token|session|signature|implement|stub|bypass|later|temp)/i;

export interface AuthGuardAnalysisResult {
  stubs: SecurityTheaterStubEntry[];
  stubKeys: Set<string>;
}

export function makeStubKey(filePath: string, fnName: string): string {
  return `${normalizePosixPath(filePath).toLowerCase()}::${fnName}`;
}

function classifyClaimedRole(
  fnName: string
): SecurityTheaterStubEntry['claimedRole'] | null {
  if (NON_AUTH_TELEMETRY_RE.test(fnName)) return null;
  if (CLAIMED_WEBHOOK_NAME_RE.test(fnName)) return 'webhook-verifier';
  if (CLAIMED_OWNERSHIP_NAME_RE.test(fnName)) return 'ownership-check';
  if (CLAIMED_ORIGIN_NAME_RE.test(fnName)) return 'origin-validator';
  if (CLAIMED_SANITIZER_NAME_RE.test(fnName)) return 'sanitizer';
  if (CLAIMED_AUTH_GUARD_NAME_RE.test(fnName)) return 'auth-guard';
  return null;
}

function scrubEvidence(raw: string): string {
  return raw.replace(/\s+/g, ' ').trim().slice(0, 140);
}

function extractBodyLines(rawFnBody: string, strippedBody: string): {
  meaningfulCode: string;
  hasTodoComment: boolean;
} {
  const hasTodoComment = TODO_BYPASS_RE.test(rawFnBody);
  const meaningfulCode = strippedBody.slice(1, -1).trim();
  return { meaningfulCode, hasTodoComment };
}

function detectStubInFunction(
  filePath: string,
  fnName: string,
  line: number,
  paramsText: string,
  rawBody: string,
  strippedBody: string,
  claimedRole: SecurityTheaterStubEntry['claimedRole']
): SecurityTheaterStubEntry | null {
  const { meaningfulCode, hasTodoComment } = extractBodyLines(rawBody, strippedBody);
  if (!meaningfulCode) {
    return {
      filePath,
      fnName,
      line,
      claimedRole,
      stubKind: 'todo-unimplemented',
      evidence: scrubEvidence(`${fnName}(${paramsText}) has empty body`)
    };
  }

  // 1. Identity sanitizer: `return input` / `return x` / `return true` with no transformation or validation
  if (claimedRole === 'sanitizer' || claimedRole === 'origin-validator') {
    const paramNames = paramsText
      .split(',')
      .map((p) => p.trim().split(/[:=]/)[0]?.trim() ?? '')
      .filter((p) => /^[A-Za-z_$][\w$]*$/.test(p));
    const firstParam = paramNames[0];
    const isIdentity =
      (firstParam &&
        new RegExp(`^return\\s+${firstParam}\\s*;?$`).test(meaningfulCode)) ||
      /^return\s+true\s*;?$/.test(meaningfulCode) ||
      /^return\s+['"`]?ok['"`]?\s*;?$/.test(meaningfulCode);
    if (isIdentity) {
      return {
        filePath,
        fnName,
        line,
        claimedRole,
        stubKind: 'identity-sanitizer',
        evidence: scrubEvidence(`${fnName}(${paramsText}) { ${meaningfulCode} }`)
      };
    }
  }

  // 2. Non-timing-safe HMAC / signature comparison (`===` or `==` on digest/signature/hmac)
  const codeNoStrings = meaningfulCode
    .replace(/`(?:\\[\s\S]|[^`\\])*`/g, '""')
    .replace(/"(?:\\.|[^"\\])*"/g, '""')
    .replace(/'(?:\\.|[^'\\])*'/g, "''");
  if (
    claimedRole === 'webhook-verifier' ||
    /\b(?:createHmac|hmac|signature|digest)\b/i.test(codeNoStrings)
  ) {
    const hasHmac = /\b(?:createHmac|hmac|digest|signature|expectedSig)\b/i.test(codeNoStrings);
    const hasTimingSafe = /\b(?:timingSafeEqual|crypto\.subtle\.verify|crypto\.verify|constructEvent|Webhook\.verify)\b/.test(
      codeNoStrings
    );
    const hasDirectSigCompare =
      /\b(?:sig|signature|hmac|digest|expectedSig|expectedHmac|computedSig|computedHmac|headerSig)\w*\s*(?<![!=])===?(?!=)\s*(?!""|''|null\b|undefined\b|true\b|false\b)[A-Za-z_$]|\b[A-Za-z_$]\w*\s*(?<![!=])===?(?!=)\s*(?:sig|signature|hmac|digest|expectedSig|expectedHmac|computedSig|computedHmac|headerSig)\w*\b|\b(?:expected|computed)\w*\s*(?<![!=])===?(?!=)\s*(?!""|''|null\b|undefined\b|true\b|false\b)[A-Za-z_$]\w*(?:sig|signature|hmac|digest|header)/i.test(
        codeNoStrings
      );
    if (hasHmac && !hasTimingSafe && hasDirectSigCompare) {
      return {
        filePath,
        fnName,
        line,
        claimedRole: claimedRole === 'auth-guard' ? 'webhook-verifier' : claimedRole,
        stubKind: 'non-timing-safe-hmac',
        evidence: scrubEvidence(`${fnName}: compares HMAC/signature with non-constant-time ===`)
      };
    }
  }

  // 3. Fail-open catch block: `catch (...) { return true; }` / `catch (...) { next(); }` / empty catch followed by allow
  const catchMatches = [...meaningfulCode.matchAll(/\bcatch\s*(?:\([^)]*\))?\s*\{([^}]{0,260})\}/g)];
  for (const cm of catchMatches) {
    const catchBody = (cm[1] ?? '').trim();
    if (
      !catchBody ||
      /\breturn\s+(?:true|next\s*\(\s*\)|\{\s*(?:ok|valid)\s*:\s*true)/i.test(catchBody) ||
      /^\s*next\s*\(\s*\)\s*;?\s*$/.test(catchBody)
    ) {
      if (!DENY_RESPONSE_RE.test(catchBody)) {
        return {
          filePath,
          fnName,
          line,
          claimedRole,
          stubKind: 'fail-open-catch',
          evidence: scrubEvidence(`${fnName}: catch block fails open (${catchBody || 'empty catch'})`)
        };
      }
    }
  }

  // 4. Dead-branch bypass: `if (true) return next()`, `if (false) { 401 }`, `SKIP_AUTH` env bypass without production guard
  if (
    /\bif\s*\(\s*true\s*\)\s*(?:\{?\s*)?(?:return\s+true|return\s+next\s*\(\s*\)|next\s*\(\s*\))/.test(
      meaningfulCode
    ) ||
    /\bif\s*\(\s*false\s*\)/.test(meaningfulCode) ||
    (/\b(?:SKIP_AUTH|BYPASS_AUTH|DISABLE_AUTH)\b/.test(meaningfulCode) &&
      !/NODE_ENV\s*!==\s*['"]production['"]/.test(meaningfulCode))
  ) {
    return {
      filePath,
      fnName,
      line,
      claimedRole,
      stubKind: 'dead-branch-bypass',
      evidence: scrubEvidence(`${fnName}: contains dead-branch or env auth bypass`)
    };
  }

  // 5. TODO-unimplemented stub or noop-return-allow (returns true / calls next() with zero deny or verification)
  const hasDenyOrVerify =
    DENY_RESPONSE_RE.test(meaningfulCode) || AUTH_ACTION_OR_DENY_RE.test(meaningfulCode);
  const returnsAllow =
    ALLOW_RETURN_RE.test(meaningfulCode) ||
    /\bnext\s*\(\s*\)/.test(meaningfulCode) ||
    /\breturn\s+true\b/.test(meaningfulCode);

  if (hasTodoComment && (!hasDenyOrVerify || returnsAllow)) {
    return {
      filePath,
      fnName,
      line,
      claimedRole,
      stubKind: 'todo-unimplemented',
      evidence: scrubEvidence(`${fnName}: TODO placeholder without blocking auth enforcement`)
    };
  }

  // A body with a boolean-deniable predicate return (`return !hasActiveSubscription`, `return a === b`,
  // `return count > 0`) can evaluate to `false` to reject, distinguishing computed business predicates
  // (e.g. `isPurchasableForUser`) from always-allow auth stubs like `if (req.user) return req.user; return true;`.
  const hasBooleanDeniableReturn = [...meaningfulCode.matchAll(/\breturn\b[ \t]*([^;\n}]*)/g)].some((rm) => {
    const expr = (rm[1] ?? '').trim();
    if (!expr || /\|\|\s*true\b/.test(expr)) return false;
    return (
      /^!(?!=)/.test(expr) ||
      /(?:===|!==|==|!=|<=|>=|<|>|\binstanceof\b|\bin\b|&&)/.test(expr) ||
      /\.(?:some|every|includes|has|test|startsWith|endsWith)\s*\(/.test(expr)
    );
  });

  if (
    !hasDenyOrVerify &&
    !hasBooleanDeniableReturn &&
    (returnsAllow || /^(?:return\s+\{\s*(?:id|role|user)\s*:|const\s+\w+\s*=[\s\S]*return\s+true)/i.test(meaningfulCode))
  ) {
    // Allow small structural wrappers only if they call another real guard
    if (!/\b(?:verify|authenticate|authorize|require|check|validate|getUser|getSession)[A-Z]\w*\s*\(/.test(meaningfulCode)) {
      return {
        filePath,
        fnName,
        line,
        claimedRole,
        stubKind: 'noop-return-allow',
        evidence: scrubEvidence(`${fnName}: always allows/returns truthy without rejecting unauthenticated callers`)
      };
    }
  }

  return null;
}

/**
 * Scans all repo files for Security-Theater Stubs (`noop-return-allow`,
 * `fail-open-catch`, `dead-branch-bypass`, `identity-sanitizer`,
 * `non-timing-safe-hmac`, `todo-unimplemented`).
 */
export function analyzeAuthGuardsAndStubs(
  files: readonly RepoFileEntry[],
  preclassifiedCodeFiles?: ReadonlyArray<{ rel: string; text: string; stripped: string }>
): AuthGuardAnalysisResult {
  const stubs: SecurityTheaterStubEntry[] = [];
  const stubKeys = new Set<string>();

  const recordStub = (entry: SecurityTheaterStubEntry | null): void => {
    if (!entry) return;
    const key = makeStubKey(entry.filePath, entry.fnName);
    if (stubKeys.has(key)) return;
    stubKeys.add(key);
    stubs.push(entry);
  };

  const scanEntries: ReadonlyArray<{ rel: string; text: string; stripped: string }> =
    preclassifiedCodeFiles ??
    (() => {
      const out: Array<{ rel: string; text: string; stripped: string }> = [];
      for (const file of files) {
        const rel = normalizePosixPath(file.relPath);
        if (TEST_OR_AUDITOR_RE.test(rel)) continue;
        if (!CODE_EXT_RE.test(rel)) continue;
        const text = file.readText();
        if (!text) continue;
        out.push({ rel, text, stripped: getStrippedCode(file) });
      }
      return out;
    })();

  for (const { rel, text, stripped } of scanEntries) {

    // 1. Named function declarations: `[export] [async] function name(params) { ... }`
    const fnDeclRe =
      /\b(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)(?:\s*:\s*[^{=;]+)?\s*\{/g;
    for (const m of stripped.matchAll(fnDeclRe)) {
      const fnName = m[1]!;
      const paramsText = m[2] ?? '';
      const claimedRole = classifyClaimedRole(fnName);
      if (!claimedRole) continue;
      const braceOffset = m.index! + m[0].length - 1;
      const strippedBody = extractDelimitedWindow(stripped, braceOffset, '{', '}', 2400);
      const rawBody = extractDelimitedWindow(text, braceOffset, '{', '}', 2400);
      const line = findLineNumber(text, m.index!);
      recordStub(
        detectStubInFunction(rel, fnName, line, paramsText, rawBody, strippedBody, claimedRole)
      );
    }

    // 2. Const arrow / function expressions: `const name = [async] (params) => { ... }` or `=> expr`
    const constArrowRe =
      /\b(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?\(([^)]*)\)(?:\s*:\s*[^=>{;]+)?\s*=>\s*(\{|[^\n;]+)/g;
    for (const m of stripped.matchAll(constArrowRe)) {
      const fnName = m[1]!;
      const paramsText = m[2] ?? '';
      const claimedRole = classifyClaimedRole(fnName);
      if (!claimedRole) continue;
      const line = findLineNumber(text, m.index!);
      if (m[3] === '{') {
        const braceOffset = m.index! + m[0].length - 1;
        const strippedBody = extractDelimitedWindow(stripped, braceOffset, '{', '}', 2400);
        const rawBody = extractDelimitedWindow(text, braceOffset, '{', '}', 2400);
        recordStub(
          detectStubInFunction(rel, fnName, line, paramsText, rawBody, strippedBody, claimedRole)
        );
      } else {
        const expr = m[3]!.trim();
        const syntheticBody = `{ return ${expr}; }`;
        recordStub(
          detectStubInFunction(rel, fnName, line, paramsText, syntheticBody, syntheticBody, claimedRole)
        );
      }
    }
  }

  return { stubs, stubKeys };
}

/**
 * Evaluates a block of route/middleware code to determine its 9-state AuthGuardVerdict.
 */
export function evaluateBlockAuthVerdict(
  blockText: string,
  filePath: string,
  opts?: {
    matchedGuardNames?: readonly string[];
    stubKeys?: ReadonlySet<string>;
    symbolEdges?: readonly SymbolBindingEdge[];
    inheritedFromMiddleware?: boolean;
    hasUnprotectedSiblingMethod?: boolean;
  }
): AuthGuardVerdict {
  const normFile = normalizePosixPath(filePath);
  const stripped = stripJsCommentsPreserveLines(blockText);
  const guards = opts?.matchedGuardNames ?? [];

  // 1. Check if any matched guard is a known Security Theater Stub
  if (opts?.stubKeys && guards.length > 0) {
    for (const g of guards) {
      if (opts.stubKeys.has(makeStubKey(normFile, g))) {
        return 'SECURITY_THEATER_STUB';
      }
      // Also check imported guard definitions via symbolEdges
      const edge = opts.symbolEdges?.find(
        (e) =>
          normalizePosixPath(e.fromFile) === normFile &&
          (e.localName === g || e.importedName === g) &&
          e.targetFile
      );
      if (edge?.targetFile && opts.stubKeys.has(makeStubKey(edge.targetFile, edge.importedName))) {
        return 'SECURITY_THEATER_STUB';
      }
    }
  }

  // 2. Check for fail-open catch around auth verification in the block itself
  const failOpenCatchRe =
    /\btry\s*\{[\s\S]{0,600}?(?:verify|auth|session|jwt|token|getUser)[\s\S]{0,600}?\}\s*catch\s*(?:\([^)]*\))?\s*\{\s*(?:return\s+(?:true|next\s*\(\s*\))|next\s*\(\s*\)|\/\*|\s*\})/i;
  if (failOpenCatchRe.test(blockText)) {
    return 'FAIL_OPEN_CATCH';
  }

  // 3. Client-trusted JWT decode without verify
  const hasJwtDecode = /\b(?:jwt\.decode|decodeJwt|jwtDecode|atob\s*\([^)]*split\s*\(\s*['"]\.['"]\s*\))\b/.test(
    stripped
  );
  const hasJwtVerify = /\b(?:jwt\.verify|jwtVerify|verifyJwt|verifyIdToken|createRemoteJWKSet)\b/.test(
    stripped
  );
  if (hasJwtDecode && !hasJwtVerify) {
    return 'CLIENT_TRUSTED_JWT_DECODE';
  }

  // 4. Supabase unverified auth.getSession() vs verified auth.getUser() / getClaims()
  const hasSupabaseGetSession = /\b(?:supabase|createServerClient|createClient)[\s\S]{0,160}\.auth\.getSession\s*\(/.test(
    stripped
  ) || /\bauth\.getSession\s*\(/.test(stripped);
  const hasBetterAuthGetSession = /\bauth\.api\.getSession\s*\(/.test(stripped);
  const hasVerifiedSupabaseCall = /\bauth\.(?:getUser|getClaims)\s*\(/.test(stripped);

  if (hasSupabaseGetSession && !hasBetterAuthGetSession && !hasVerifiedSupabaseCall) {
    return 'UNVERIFIED_SESSION_READ';
  }

  // 5. Better Auth: `auth.api.getSession({ headers })` MUST have an explicit null/!session guard to be VERIFIED_BLOCKING
  if (hasBetterAuthGetSession) {
    const assignMatch =
      /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?auth\.api\.getSession\s*\(/.exec(
        stripped
      );
    const assignedVar = assignMatch?.[1];
    const escapedVar = assignedVar
      ? assignedVar.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
      : undefined;
    const hasAssignedVarGuard = escapedVar
      ? new RegExp(
          `(?:!\\s*${escapedVar}\\b|\\b${escapedVar}\\s*===?\\s*(?:null|undefined))`
        ).test(stripped)
      : false;
    const hasSessionRejection =
      (hasAssignedVarGuard ||
        /(?:!\s*session\b|session\s*===?\s*(?:null|undefined)|!\s*session\?\.user|if\s*\(\s*!(?:data|res|auth|session|user)\b)/.test(
          stripped
        )) &&
      DENY_RESPONSE_RE.test(stripped);
    if (!hasSessionRejection) {
      return 'UNVERIFIED_SESSION_READ';
    }
    return opts?.hasUnprotectedSiblingMethod ? 'METHOD_PARTIAL' : 'VERIFIED_BLOCKING';
  }

  // 6. Webhook signature headers WITHOUT paired cryptographic verifier
  const mentionsWebhookHeader = /['"](?:x-hub-signature-256|svix-signature|stripe-signature)['"]/i.test(
    stripped
  );
  if (mentionsWebhookHeader) {
    const hasWebhookVerifier =
      /\b(?:constructEvent|Webhook\.verify|timingSafeEqual|crypto\.subtle\.verify|verifyWebhook)\b/.test(
        stripped
      ) ||
      (/\bcreateHmac\b/.test(stripped) && /\btimingSafeEqual\b/.test(stripped));
    if (!hasWebhookVerifier) {
      return 'SECURITY_THEATER_STUB';
    }
  }

  // 7. Imported guard symbol that is NEVER called in the file
  if (opts?.symbolEdges && guards.length > 0) {
    const fileEdges = opts.symbolEdges.filter(
      (e) => normalizePosixPath(e.fromFile) === normFile
    );
    const matchingEdges = fileEdges.filter((e) => guards.includes(e.localName));
    if (matchingEdges.length > 0 && matchingEdges.every((e) => !e.isCalled)) {
      return 'IMPORTED_UNCALLED_OR_DEAD';
    }
  }

  // 8. Inherited middleware
  if (opts?.inheritedFromMiddleware) {
    return 'MIDDLEWARE_INHERITED';
  }

  // 9. Established blocking guard present
  if (guards.length > 0) {
    if (opts?.hasUnprotectedSiblingMethod) {
      return 'METHOD_PARTIAL';
    }
    // Check if guard is known strong or verified custom guard
    return 'VERIFIED_BLOCKING';
  }

  return 'UNKNOWN_CUSTOM_GUARD';
}

export function isAuthVerdictBlocking(verdict: AuthGuardVerdict): boolean {
  return verdict === 'VERIFIED_BLOCKING' || verdict === 'MIDDLEWARE_INHERITED';
}
