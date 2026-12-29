import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';

const AUDITOR_ID = 'auth-crypto';
const CODE_EXT_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;
const SKIP_PATH_RE = /(?:^|\/)node_modules\/|\.(?:test|spec)\.[^/]+$|\.auditor\.ts$/i;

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

const TIMING_SAFE_RE = /\btimingSafeEqual\b/;
const SECRET_CMP_LINE_RE = /([^\n;]+?)\s*(?:===|!==)\s*([^\n;]+)/g;
const SECRET_IDENT_RE =
  /\b(?:signature|hmac|digest|webhookSecret|apiKey|secretKey|expectedSig|computedSig|cronSecret|portalToken|sessionToken|csrfToken|authToken|adminToken|accessToken|resetToken|inviteToken|verifyToken|bearerToken|webhookToken|(?:expected|computed|provided|received|actual|stored|valid)(?:Digest|Hmac|Signature|Sig|Secret|Token))\b|process\.env\.[A-Z0-9_]*(?:SECRET|API_KEY|WEBHOOK_SECRET|CRON_SECRET|_TOKEN)\b/;
const TRIVIAL_LITERAL_RE =
  /^\s*(?:['"`]{2}|null|undefined|true|false|0|'string'|"string"|'object'|"object"|'undefined'|"undefined"|'boolean'|"boolean"|'number'|"number")\s*$/;

function findLineNumber(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

function isCommentLine(content: string, index: number): boolean {
  const lineStart = content.lastIndexOf('\n', index - 1) + 1;
  const prefix = content.slice(lineStart, index).trimStart();
  return prefix.startsWith('//') || prefix.startsWith('*') || prefix.startsWith('/*');
}

function hasTypeofPrefix(lhs: string): boolean {
  return /\btypeof\s+/.test(lhs);
}

function skipQuotedString(expr: string, startIndex: number): number {
  const quote = expr[startIndex]!;
  let i = startIndex + 1;
  while (i < expr.length) {
    if (expr[i] === '\\' && i + 1 < expr.length) {
      i += 2;
      continue;
    }
    if (expr[i] === quote) {
      return i + 1;
    }
    i++;
  }
  return expr.length;
}

function findTemplateLiteralEnd(expr: string, startIndex: number): number {
  let i = startIndex + 1;
  while (i < expr.length) {
    const ch = expr[i]!;
    if (ch === '\\' && i + 1 < expr.length) {
      i += 2;
      continue;
    }
    if (ch === '`') {
      return i + 1;
    }
    if (ch === '$' && expr[i + 1] === '{') {
      i += 2;
      let depth = 1;
      while (i < expr.length && depth > 0) {
        const ech = expr[i]!;
        if (ech === "'" || ech === '"') {
          i = skipQuotedString(expr, i);
          continue;
        }
        if (ech === '`') {
          i = findTemplateLiteralEnd(expr, i);
          continue;
        }
        if (ech === '\\' && i + 1 < expr.length) {
          i += 2;
          continue;
        }
        if (ech === '{') depth++;
        else if (ech === '}') depth--;
        i++;
      }
      continue;
    }
    i++;
  }
  return expr.length;
}

function stripInlineComments(
  line: string,
  startInBlockComment: boolean
): { code: string; inBlockComment: boolean } {
  let out = '';
  let i = 0;
  let inBlock = startInBlockComment;

  while (i < line.length) {
    if (inBlock) {
      const end = line.indexOf('*/', i);
      if (end === -1) {
        return { code: out, inBlockComment: true };
      }
      out += ' ';
      i = end + 2;
      inBlock = false;
      continue;
    }

    const ch = line[i]!;
    const next = line[i + 1];

    if (ch === "'" || ch === '"') {
      const end = skipQuotedString(line, i);
      out += line.slice(i, end);
      i = end;
      continue;
    }

    if (ch === '`') {
      const end = findTemplateLiteralEnd(line, i);
      out += line.slice(i, end);
      i = end;
      continue;
    }

    if (ch === '/' && next === '/') {
      break;
    }

    if (ch === '/' && next === '*') {
      const end = line.indexOf('*/', i + 2);
      if (end === -1) {
        return { code: out, inBlockComment: true };
      }
      out += ' ';
      i = end + 2;
      continue;
    }

    out += ch;
    i++;
  }

  return { code: out, inBlockComment: false };
}

function stripQuotedStringLiterals(expr: string): string {
  // Single-pass lexer: blank single/double-quoted literals, and in template literals
  // blank only static text while preserving ${...} expressions so apostrophes inside
  // static template text never swallow subsequent interpolations.
  let out = '';
  let i = 0;

  while (i < expr.length) {
    const ch = expr[i]!;
    if (ch === "'" || ch === '"') {
      out += ' ';
      i = skipQuotedString(expr, i);
      continue;
    }
    if (ch === '`') {
      i++;
      const exprs: string[] = [];
      while (i < expr.length) {
        const tch = expr[i]!;
        if (tch === '\\' && i + 1 < expr.length) {
          i += 2;
          continue;
        }
        if (tch === '`') {
          i++;
          break;
        }
        if (tch === '$' && expr[i + 1] === '{') {
          i += 2;
          let depth = 1;
          const exprStart = i;
          while (i < expr.length && depth > 0) {
            const ech = expr[i]!;
            if (ech === "'" || ech === '"') {
              i = skipQuotedString(expr, i);
              continue;
            }
            if (ech === '`') {
              i = findTemplateLiteralEnd(expr, i);
              continue;
            }
            if (ech === '\\' && i + 1 < expr.length) {
              i += 2;
              continue;
            }
            if (ech === '{') depth++;
            else if (ech === '}') depth--;
            i++;
          }
          const innerExpr = expr.slice(exprStart, Math.max(exprStart, i - (depth === 0 ? 1 : 0)));
          exprs.push(stripQuotedStringLiterals(innerExpr));
          continue;
        }
        i++;
      }
      out += exprs.length > 0 ? ` ${exprs.join(' ')} ` : ' ';
      continue;
    }
    out += ch;
    i++;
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
    'non-constant-time-secret-compare'
  ],
  run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    for (const file of ctx.files) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(normPath)) continue;
      if (!CODE_EXT_RE.test(normPath)) continue;

      const text = file.readText();
      if (!text) continue;
      checksEvaluated++;

      // 1. Unverified JWT decode / alg:none / ignoreExpiration
      const hasJwtVerify = JWT_VERIFY_RE.test(text);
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

      // 2. Weak password hashing (only in password context — never checksums) or plaintext comparison
      let weakHashHit: { index: number; evidence: string } | null = null;
      WEAK_HASH_RE.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = WEAK_HASH_RE.exec(text)) !== null) {
        if (isCommentLine(text, m.index)) continue;
        const winStart = Math.max(0, m.index - 160);
        const winEnd = Math.min(text.length, m.index + m[0].length + 160);
        const windowText = text.slice(winStart, winEnd);
        if (PASSWORD_CTX_RE.test(windowText) && !STRONG_KDF_RE.test(windowText)) {
          weakHashHit = { index: m.index, evidence: m[0] };
          break;
        }
      }
      if (!weakHashHit && !SAFE_PWD_CMP_RE.test(text)) {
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
        if (SENSITIVE_STORAGE_KEY_RE.test(storageKey)) {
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
        const lines = text.split('\n');
        let inBlockComment = false;
        let foundSecretCmp = false;
        for (let lineIdx = 0; lineIdx < lines.length && !foundSecretCmp; lineIdx++) {
          const rawLine = lines[lineIdx]!;
          const stripped = stripInlineComments(rawLine, inBlockComment);
          inBlockComment = stripped.inBlockComment;
          const codeLine = stripped.code;
          if (!codeLine.trim()) continue;
          if (codeLine.trimStart().startsWith('*')) continue;

          SECRET_CMP_LINE_RE.lastIndex = 0;
          while ((m = SECRET_CMP_LINE_RE.exec(codeLine)) !== null) {
            const lhs = (m[1] ?? '').trim();
            const rhs = (m[2] ?? '').trim();
            if (hasTypeofPrefix(lhs) || hasTypeofPrefix(rhs)) continue;
            if (TRIVIAL_LITERAL_RE.test(lhs) || TRIVIAL_LITERAL_RE.test(rhs)) continue;
            // Exclude PNG/binary file magic-byte array comparisons (e.g. bytes[i] !== expectedSig[i])
            if (
              hasMagicByteArraySig &&
              /\bexpectedSig\s*\[/.test(lhs + rhs) &&
              !/(?:hmac|digest|webhookSecret|apiKey|secretKey|cronSecret)/i.test(lhs + rhs)
            ) {
              continue;
            }
            // Exclude boolean negations/empty checks like !sig or sig === ''
            if (/^['"`][^'"`]{0,2}['"`]$/.test(rhs)) continue;

            const lhsCode = stripQuotedStringLiterals(lhs);
            const rhsCode = stripQuotedStringLiterals(rhs);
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
                evidence: m[0].trim().slice(0, 120),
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
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    return {
      status: hasFail ? 'FAIL' : 'PASS',
      checksEvaluated: Math.max(checksEvaluated, 1),
      findings
    };
  }
};
