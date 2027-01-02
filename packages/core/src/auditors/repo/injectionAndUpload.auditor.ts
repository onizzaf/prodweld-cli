import {
  findTaintedSinkCalls,
  findTaintedVariableBindings,
  parseSourceFile,
  walkAst
} from '../../analysis/astHelper.js';
import { extractDbSchemaGraph } from '../../analysis/schemaExtractor.js';
import { getImportedSanitizersForFile } from '../../runner/appContextGraph.js';
import type { ArcContextGraphV2, AuditFinding, DbSchemaGraph, ProdWeldRepoAuditor } from '../../types.js';
import { fileParsingAndPrototypeChecks } from './checks/fileParsingAndPrototypeChecks.js';
import { jsSandboxTemplateChecks } from './checks/jsSandboxTemplateChecks.js';
import { symlinkAndUserinfoChecks } from './checks/symlinkAndUserinfoChecks.js';
import { weldBenchPromotedChecks } from './checks/weldBenchPromotedChecks.js';
import { getStrippedCode, stripJsCommentsPreserveLines } from './lexingHelpers.js';
import { mergeRepoAuditorOutputs } from './mergedAuditorHelper.js';
import { getProductionFiles, isEphemeralVerificationScriptPath } from '../../runner/posixPathUtils.js';

const AUDITOR_ID = 'injection-and-upload';
const CODE_EXT_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;
const PY_EXT_RE = /\.py$/i;
const SKIP_PATH_RE = /(?:^|\/)(?:node_modules|packages\/core\/src\/auditors)\/|\.(?:test|spec)\.[^/]+$|\.auditor\.ts$/i;

const DECOMPRESS_OR_IMAGE_RE =
  /\b(?:zlib\.(?:gunzip|gunzipSync|inflate|inflateSync|brotliDecompress|brotliDecompressSync)|createGunzip|createInflate|new\s+AdmZip|unzipper\.(?:Extract|Open)|zipfile\.ZipFile|Image\.open|sharp)\s*\(/;
const UPLOAD_OR_REQ_CTX_RE =
  /(?:req\.|request\.|multipart|formData|form_data|UploadFile|multer|formidable|handle_?upload|upload(?:ed|ing|file|image|zip|archive|handler)?\b|\b(?:POST|PUT|PATCH)\b|\/api\/|Content-Type)/i;
const DECOMPRESS_CAP_GUARD_RE =
  /\b(?:maxOutputLength|limitInputPixels|MAX_IMAGE_PIXELS|maxFileSize|maxBytes|maxSize|maxUncompressed|max_size|max_bytes|file_size|fileSize|byteLength|limits|MAX_UPLOAD|MAX_BYTES|maxPixels|MAX_DECOMPRESSED)\b/i;

const ARCHIVE_EXTRACT_RE =
  /\.(?:extractAllTo|extractEntryTo|extractall)\s*\(|\bunzipper\.Extract\s*\(|\btar\.(?:extract|x)\s*\(/;
const ARCHIVE_CONTAINMENT_GUARD_RE =
  /\b(?:preservePaths\s*:\s*false|commonpath|realpath|isAbsolute|is_absolute|entryName\.includes\s*\(\s*['"]\.\.['"]\)|path\.relative|startsWith\s*\(|filter\s*:)\b|\^\[A-Za-z\]:/;

function stripPyCommentsPreserveLines(code: string): string {
  return code
    .split(/\r?\n/)
    .map((line) => {
      const idx = line.indexOf('#');
      if (idx === -1) return line;
      const before = line.slice(0, idx);
      const singles = (before.match(/'/g) ?? []).length;
      const doubles = (before.match(/"/g) ?? []).length;
      if (singles % 2 === 1 || doubles % 2 === 1) return line;
      return before + ' '.repeat(line.length - idx);
    })
    .join('\n');
}

// 1. SQL raw query interpolation
const PRISMA_UNSAFE_RAW_RE = /\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(/g;
const DRIZZLE_SQL_RAW_RE = /\bsql\.raw\s*\(/g;
const RAW_SQL_TEMPLATE_PREFIX_RE =
  /\.(?:query|execute|raw)\s*\(\s*`\s*(?:SELECT|INSERT|UPDATE|DELETE)\b/gi;
const TEMPLATE_INTERP_RE = /`[^`]*\$\{/;
const STRING_CONCAT_RE = /['"`]\s*\+|\+\s*['"`]/;

// 2. SSRF unvalidated fetch / axios
const OUTBOUND_HTTP_RE = /(?<![.\w$])(?:fetch|axios(?:\.(?:get|post|put|patch|delete|head|request))?)\s*\(/g;
const OUTBOUND_FETCH_CALLEE_RE =
  /^(?:fetch|(?:[\w$.]+\.)?(?:globalThis|global|window|self|undici|crossFetch|nodeFetch|httpClient|fetchClient|event)\.fetch)$/i;
const UNTRUSTED_URL_SOURCE_RE =
  /\breq\.(?:body|query|params)\.[a-zA-Z0-9_$.]+|\bsearchParams\.get\s*\(\s*['"][^'"]+['"]\s*\)/;
const AXIOS_CONFIG_URL_UNTRUSTED_RE =
  /\burl\s*:\s*[^,\n}]*(?:\breq\.(?:body|query|params)\.[a-zA-Z0-9_$.]+|\bsearchParams\.get\s*\()/;
const HAS_SSRF_ALLOWLIST_RE =
  /\b(?:ALLOWED_HOSTS|ALLOW_HOSTS|HOST_ALLOWLIST|ALLOWED_DOMAINS|ALLOWED_ORIGINS|allowlist|allowList|allowedHosts|allowedDomains|allowedOrigins|isAllowedHost|isAllowedUrl|isSafeUrl|validateOutboundUrl|validateTargetUrl)\b/i;

// GHSA CWE-441: Sending attestation or credential headers to a dynamic target host before host validation
const DYNAMIC_REMOTE_URL_ARG_RE =
  /\b(?:targetUrl|remoteUrl|callbackUrl|webhookUrl|endpointUrl|peerUrl|attestationUrl|serverUrl|upstreamUrl|destinationUrl|redirectUrl|endpoint)\b/;
const HARDCODED_URL_OR_RELATIVE_PREFIX_RE =
  /^(?:['"`]\s*(?:https?:\/\/|\/)|new\s+URL\s*\(\s*['"`][^'"`]+['"`]\s*,\s*['"`]https?:\/\/)/i;
const CREDENTIAL_OR_ATTESTATION_HEADER_RE =
  /['"`]?(?:authorization|x-api-key|x-attestation|x-client-attestation|attestation|proxy-authorization)['"`]?\s*:|\bBearer\s+\$\{|\battestationToken\b|\battestationProof\b/i;
const HOST_VALIDATION_GUARD_RE =
  /\b(?:ALLOWED_HOSTS|ALLOW_HOSTS|HOST_ALLOWLIST|ALLOWED_DOMAINS|ALLOWED_ORIGINS|allowlist|allowList|allowedHosts|allowedDomains|allowedOrigins|isAllowedHost|isAllowedUrl|isSafeUrl|validateOutboundUrl|validateTargetUrl|verifyHost|assertTrustedHost|assertSafeUrl|isTrustedHost|checkHost)\b|\.hostname\s*(?:===|!==)\s*['"`]/i;

// 3. Open redirect
const REDIRECT_CALL_RE = /(?:\bres\.redirect|\bNextResponse\.redirect|(?<![.\w$])redirect)\s*\(/g;
const UNTRUSTED_REDIRECT_RE =
  /\breq\.query\.(?:next|redirect|returnTo|callbackUrl|url)\b|\bsearchParams\.get\s*\(\s*['"](?:next|redirect|returnTo|callbackUrl)['"]\s*\)/;
const INLINE_RELATIVE_GUARD_RE = /startsWith\s*\(\s*['"]\/['"]\s*\)[\s\S]{0,60}!\s*[\w$.]+\.startsWith\s*\(\s*['"]\/\/['"]\s*\)/;

// 4. Mass assignment on ORM write
const ORM_WRITE_RE = /\.(?:create|update|upsert|insert)\s*\(/g;
const MASS_ASSIGN_DATA_RE =
  /\bdata\s*:\s*(?:\breq\.body\b|\{\s*\.\.\.\s*req\.body\b|\bbody\b(?!\s*(?:\.[a-zA-Z0-9_$]|Parser\b)))/;
const MASS_ASSIGN_UPSERT_RE =
  /\b(?:create|update)\s*:\s*(?:\breq\.body\b|\{\s*\.\.\.\s*req\.body\b)/;

// 5. Unsafe file upload handling
const MULTER_OR_FORMIDABLE_RE = /\b(?:multer|formidable)\s*\(/g;
const FORM_DATA_GET_RE = /\bformData\.get\s*\(/g;
const UPLOAD_FILE_HINT_RE = /\b(?:file|upload|avatar|image|attachment|document|blob)\b/i;
const UPLOAD_BINARY_HINT_RE = /\binstanceof\s+File\b|\.(?:arrayBuffer|stream)\s*\(|\.type\b|multipart\/form-data/i;
const UPLOAD_LIMIT_KEYWORD_RE =
  /\b(?:maxFileSize|maxSize|MAX_FILE_SIZE|MAX_UPLOAD_BYTES|sizeLimit)\b/i;
const UPLOAD_SIZE_CHECK_RE = /(?:\.size|\bfileSize)\s*(?:>|>=|<|<=|===|!==)/;
const RISKY_SVG_HTML_RE = /(?:image\/svg\+xml|\.svg\b|text\/html|\.html\b)/i;
const RISKY_SVG_ONLY_RE = /(?:image\/svg\+xml|\.svg\b)/i;
const CONTENT_DISPOSITION_ATTACHMENT_RE = /Content-Disposition['"]?\s*[:=,]\s*['"`][^'"`]*attachment/i;
const RESPONSE_SEND_RE =
  /\b(?:res\.send|res\.end|sendFile|createReadStream|readFile|new\s+Response|setHeader|headers\.set)\b/;
const SERVE_UPLOAD_CONTEXT_RE =
  /\b(?:req\.file|req\.files|formData|uploaded|upload|multer|formidable|storageKey|bucket)\b/i;

// 6. Path prefix traversal (CWE-22): resolve/join + startsWith(base) without trailing path.sep
const PATH_STARTS_WITH_RE = /(?<![A-Za-z0-9_$.])([A-Za-z_$][\w$.]*)\.startsWith\s*\(\s*([A-Za-z_$][\w$.]*)\s*\)/g;
const PATH_RESOLVE_OR_JOIN_RE = /\bpath\.(?:resolve|join|normalize)\s*\(|(?<![.\w$])(?:resolve|join)\s*\([^)\n]*(?:__dirname|process\.cwd|dir|root|base|folder|dest|upload|storage|path)/i;
const PATH_BINDING_HELPER_RE = /\b(?:path\.(?:resolve|join|normalize)|fs\.(?:realpathSync|promises\.realpath)|realpathSync|realpath)\s*\(/;
const PATH_SEP_GUARD_RE =
  /path\.sep|\+\s*['"`][\\/]['"`]|endsWith\s*\(\s*['"`][\\/]['"`]\s*\)|\bpath\.relative\s*\(/;
const NON_FS_PREFIX_IDENT_RE =
  /(?:answer|expected|actual|student|oracle|grade|grading|prompt|label|text|title|heading|message|token|word|digit|fraction|decimal|equation|expr|formula|query|hash|route|origin|host|url|href|slug|className|selector|color|hex|currency|unit|locale|lang|substr|prefix|pattern|choice|option|problem|step)/i;
const EXPLICIT_FS_IDENT_RE =
  /(?:dir|folder|path|file|dest|upload|storage|workspace|repo|sandbox|outDir|rootDir|baseDir|safeDir|safeRoot|resolved|candidatePath|targetPath|fullPath)/i;

// 7. Raw node:http base64 upload extension-only check & inline serving without sandbox CSP/nosniff
const BASE64_SUFFIX_RE = /,\s*['"]base64['"]\s*$/;
const EXTNAME_ONLY_RE = /\bpath\.extname\s*\(/;
const MAGIC_BYTE_CHECK_RE = /magic|subarray\s*\(\s*0|slice\s*\(\s*0|fileTypeFromBuffer|0x89|0xff,\s*0xd8|%PDF-/i;
const INLINE_DISPOSITION_RE = /Content-Disposition['"]?\s*[:=,]\s*['"`][^'"`]*inline/i;
const SANDBOX_CSP_RE = /script-src\s+'none'|sandbox\b/i;
const NOSNIFF_RE = /nosniff/i;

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

function extractCallWindow(source: string, openParenIdx: number, maxLen = 450): string {
  const limit = Math.min(source.length, openParenIdx + maxLen);
  let depth = 0;
  let quote: string | null = null;
  let i = openParenIdx;

  while (i < limit) {
    const ch = source[i]!;
    if (quote) {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === quote) {
        quote = null;
      }
      i++;
      continue;
    }

    if (ch === '\'' || ch === '"' || ch === '`') {
      quote = ch;
      i++;
      continue;
    }
    if (ch === '(') {
      depth++;
    } else if (ch === ')') {
      depth--;
      if (depth === 0) {
        return source.slice(openParenIdx, i + 1);
      }
    }
    i++;
  }

  return source.slice(openParenIdx, limit);
}

function splitTopLevelArgs(callWindow: string): string[] {
  const inner = callWindow.startsWith('(')
    ? callWindow.slice(1, callWindow.endsWith(')') ? -1 : undefined)
    : callWindow;
  const args: string[] = [];
  let parenDepth = 0;
  let braceDepth = 0;
  let bracketDepth = 0;
  let quote: string | null = null;
  let start = 0;

  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i]!;
    if (quote) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '\'' || ch === '"' || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '(') parenDepth++;
    else if (ch === ')') parenDepth = Math.max(0, parenDepth - 1);
    else if (ch === '{') braceDepth++;
    else if (ch === '}') braceDepth = Math.max(0, braceDepth - 1);
    else if (ch === '[') bracketDepth++;
    else if (ch === ']') bracketDepth = Math.max(0, bracketDepth - 1);
    else if (ch === ',' && parenDepth === 0 && braceDepth === 0 && bracketDepth === 0) {
      args.push(inner.slice(start, i).trim());
      start = i + 1;
    }
  }
  const tail = inner.slice(start).trim();
  if (tail.length > 0) args.push(tail);
  return args;
}

function findFirstNonCommentMatch(text: string, re: RegExp): RegExpExecArray | null {
  re.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = re.exec(text)) !== null) {
    if (!isCommentLine(text, match.index)) {
      return match;
    }
  }
  return null;
}

function hasExplicitUrlAllowlist(text: string): boolean {
  if (HAS_SSRF_ALLOWLIST_RE.test(text)) return true;
  return (
    /\bnew\s+URL\s*\(/.test(text) &&
    /\.protocol\b/.test(text) &&
    /\.(?:hostname|host|origin)\b/.test(text) &&
    /\.(?:includes|has)\s*\(/.test(text)
  );
}

function isIdentCharCode(code: number): boolean {
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code === 95 ||
    code === 36
  );
}

function isWsCharCode(code: number): boolean {
  return code === 32 || code === 9 || code === 10 || code === 13;
}

/**
 * Strictly O(N) raw SQL template-literal interpolation finder (zero length cap).
 */
const SQL_IDENT_EXPR_NAME_RE =
  /(?:^|[.\s_])(?:tables?|schema|schemaName|tableName|relation|qualified\w*|ident\w*)\b|tables?\.[A-Za-z_$][\w$]*$|(?:Table|Schema)(?:Name)?$/i;
const SQL_IDENT_POSITION_BEFORE_RE = /\b(?:FROM|INTO|UPDATE|JOIN|TABLE|EXISTS|ONLY)\s*["`]?$/i;
const SQL_IDENT_VALIDATOR_FN_NAMES =
  'assertIdentifier|validateIdentifier|sanitizeIdentifier|quoteIdent|escapeIdentifier|escapeIdent|pgFormat';
const SQL_IDENT_VALIDATOR_RE = new RegExp(
  `\\b(?:${SQL_IDENT_VALIDATOR_FN_NAMES})\\s*\\(|\\^\\s*\\[a-zA-Z_\\]\\[a-zA-Z0-9_\\]\\*\\$`
);
const SQL_UNTRUSTED_REQUEST_CTX_RE =
  /\b(?:req\.(?:body|query|params|headers)|request\.(?:body|query|params|headers)|searchParams\.get|ctx\.req)\b|\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)\s*\(/;

function escapeRegexIdent(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Verifies that the specific interpolated identifier expression (`schema`, `tables.documentRevisions`)
 * is backed by explicit identifier validation in `cleanCode` — not merely an unrelated validator
 * elsewhere in the file or a `testing/` file path.
 */
function isSqlIdentifierExprValidated(expr: string, cleanCode: string): boolean {
  const rawParts = expr.split(/\??\./);
  const parts = rawParts[0] === 'this' && rawParts.length > 1 ? rawParts.slice(1) : rawParts;
  const rootVar = parts[0]!;
  const esc = escapeRegexIdent(rootVar);

  // Direct validator call on the root variable: `assertIdentifier(schema)`, `quoteIdent(table)`
  const directCallRe = new RegExp(
    `\\b(?:${SQL_IDENT_VALIDATOR_FN_NAMES})\\s*\\([^)\\n]{0,80}\\b${esc}\\b`
  );
  if (directCallRe.test(cleanCode)) return true;

  // Anchored regex test on the variable: `IDENTIFIER_PATTERN.test(schema)` or `/^[a-zA-Z_][a-zA-Z0-9_]*$/.test(schema)`
  const regexTestRe = new RegExp(
    `(?:\\b[A-Z0-9_]*IDENT[A-Z0-9_]*\\b|/\\^[^/\\n]+\\$/[a-z]*)\\.test\\s*\\(\\s*${esc}\\b`
  );
  if (regexTestRe.test(cleanCode)) return true;

  // Variable assigned from an identifier validator or anchored `.regex(/^...$/).parse(...)` (e.g. Zod schema)
  const validatedAssignRe = new RegExp(
    `\\b(?:const|let|var)\\s+${esc}\\b[^;=]{0,80}=[\\s\\S]{0,160}?(?:(?:${SQL_IDENT_VALIDATOR_FN_NAMES})\\s*\\(|\\.regex\\s*\\(\\s*/\\^[^/\\n]+\\$/[a-z]*\\s*\\)\\s*\\.parse\\s*\\()`
  );
  if (validatedAssignRe.test(cleanCode)) return true;

  // Dotted lookup into a schema/table map (`tables.documentRevisions`, `this.schema.tables.durableMetadata`)
  // constructed/typed in a file with identifier validation
  if (parts.length >= 2 && SQL_IDENT_VALIDATOR_RE.test(cleanCode)) {
    const containerVar = parts[parts.length - 2]!;
    const escContainer = escapeRegexIdent(containerVar);
    const mapDeclRe = new RegExp(
      `\\b(?:const|let|var)\\s+${escContainer}\\s*=\\s*(?:Object\\.fromEntries\\s*\\(|\\{)|\\breadonly\\s+${escContainer}\\s*:|\\b${escContainer}\\s*:\\s*[A-Za-z_$][\\w$]*Identifiers\\b`
    );
    if (mapDeclRe.test(cleanCode)) return true;
  }

  return false;
}

/**
 * A raw SQL template whose every `${...}` is a validated table/schema identifier (`FROM ${tables.revisions}`,
 * `INTO "${schema}".receipts`) while all values go through `$1`/`?` placeholders is identifier composition,
 * not value interpolation. Requires per-symbol validation in the file and zero HTTP/request input —
 * unvalidated `SELECT * FROM ${tableName}` always fires (even in files that validate a different identifier).
 */
function isValidatedIdentifierOnlySqlTemplate(
  text: string,
  literalStart: number,
  cleanCode: string
): boolean {
  if (SQL_UNTRUSTED_REQUEST_CTX_RE.test(cleanCode)) return false;

  let i = literalStart;
  let literalSoFar = '';
  let interpCount = 0;
  while (i < text.length) {
    const ch = text[i]!;
    if (ch === '\\') {
      literalSoFar += text.slice(i, i + 2);
      i += 2;
      continue;
    }
    if (ch === '`') break;
    if (ch === '$' && text[i + 1] === '{') {
      let depth = 1;
      let j = i + 2;
      while (j < text.length && depth > 0) {
        if (text[j] === '{') depth++;
        else if (text[j] === '}') depth--;
        j++;
      }
      const expr = text.slice(i + 2, j - 1).trim();
      if (!/^[A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)*$/.test(expr)) return false;
      if (/^(?:req|request|body|query|params|input|args|searchParams|ctx|event|payload|data)\b/.test(expr)) return false;
      if (!SQL_IDENT_EXPR_NAME_RE.test(expr)) return false;
      if (!SQL_IDENT_POSITION_BEFORE_RE.test(literalSoFar)) return false;
      if (!isSqlIdentifierExprValidated(expr, cleanCode)) return false;
      interpCount++;
      literalSoFar += 'IDENT';
      i = j;
      continue;
    }
    literalSoFar += ch;
    i++;
  }
  return interpCount > 0;
}

function findRawSqlTemplateCall(
  text: string,
  cleanCode: string
): { index: number; evidence: string } | null {
  if (!text.includes('`') || !text.includes('${')) return null;
  RAW_SQL_TEMPLATE_PREFIX_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = RAW_SQL_TEMPLATE_PREFIX_RE.exec(text)) !== null) {
    if (isCommentLine(text, m.index)) continue;
    let i = m.index + m[0].length;
    let hasInterp = false;
    while (i < text.length) {
      const ch = text.charCodeAt(i);
      if (ch === 92) {
        i += 2;
        continue;
      }
      if (ch === 36 && i + 1 < text.length && text.charCodeAt(i + 1) === 123) {
        hasInterp = true;
        break;
      }
      if (ch === 96) {
        break;
      }
      i++;
    }
    if (hasInterp) {
      if (isValidatedIdentifierOnlySqlTemplate(text, m.index + m[0].indexOf('`') + 1, cleanCode)) {
        RAW_SQL_TEMPLATE_PREFIX_RE.lastIndex = Math.max(RAW_SQL_TEMPLATE_PREFIX_RE.lastIndex, i + 2);
        continue;
      }
      return { index: m.index, evidence: text.slice(m.index, Math.min(text.length, m.index + 140)) };
    }
    if (i > RAW_SQL_TEMPLATE_PREFIX_RE.lastIndex) {
      RAW_SQL_TEMPLATE_PREFIX_RE.lastIndex = i + 1;
    }
  }
  return null;
}

/**
 * Strictly O(N) upload size-limit detector (no ReDoS on nested/unclosed `limits:{`,
 * no lossy length cap on long comments/options inside `limits: { ... fileSize: ... }`).
 */
function hasUploadLimit(text: string): boolean {
  if (UPLOAD_LIMIT_KEYWORD_RE.test(text)) return true;
  if (!/limits/i.test(text) || !/fileSize/i.test(text)) return false;

  const clean = stripJsCommentsPreserveLines(text, true, true);
  const lower = clean.toLowerCase();
  const len = lower.length;
  const braceStack: Array<{ isLimits: boolean; hasFileSize: boolean }> = [];
  let i = 0;

  const skipWs = (pos: number): number => {
    while (pos < len && isWsCharCode(lower.charCodeAt(pos))) pos++;
    return pos;
  };

  while (i < len) {
    const ch = lower.charCodeAt(i);

    if (
      ch === 108 && // 'l'
      lower.startsWith('limits', i) &&
      (i === 0 || !isIdentCharCode(lower.charCodeAt(i - 1))) &&
      (i + 6 >= len || !isIdentCharCode(lower.charCodeAt(i + 6)))
    ) {
      let j = skipWs(i + 6);
      if (j < len && lower.charCodeAt(j) === 58) {
        j = skipWs(j + 1);
        if (j < len && lower.charCodeAt(j) === 123) {
          braceStack.push({ isLimits: true, hasFileSize: false });
          i = j + 1;
          continue;
        }
      }
    }

    if (ch === 123) {
      braceStack.push({ isLimits: false, hasFileSize: false });
      i++;
      continue;
    }

    if (ch === 125) {
      const popped = braceStack.pop();
      if (popped && popped.isLimits && popped.hasFileSize) {
        return true;
      }
      i++;
      continue;
    }

    const top = braceStack.length > 0 ? braceStack[braceStack.length - 1] : null;
    if (top && top.isLimits) {
      if (
        ch === 102 && // 'f'
        lower.startsWith('filesize', i) &&
        (i === 0 || !isIdentCharCode(lower.charCodeAt(i - 1))) &&
        (i + 8 >= len || !isIdentCharCode(lower.charCodeAt(i + 8)))
      ) {
        const j = skipWs(i + 8);
        if (j < len && lower.charCodeAt(j) === 58) {
          top.hasFileSize = true;
          i = j + 1;
          continue;
        }
      }
    }

    i++;
  }

  return false;
}

/**
 * Strictly O(N) Buffer.from(..., 'base64') finder (no ReDoS, no lossy length cap).
 */
function findBase64Uploads(text: string): Array<{ index: number; matchText: string; firstArg: string }> {
  if (!text.includes('Buffer.from') || !text.includes('base64')) return [];
  const clean = stripJsCommentsPreserveLines(text, true, true);
  const results: Array<{ index: number; matchText: string; firstArg: string }> = [];
  const len = clean.length;
  const parenStack: Array<{ start: number; openParenIdx: number; firstCommaIdx: number } | null> = [];
  let i = 0;

  while (i < len) {
    const ch = clean.charCodeAt(i);

    if (
      ch === 66 && // 'B'
      clean.startsWith('Buffer.from', i) &&
      (i === 0 || !isIdentCharCode(clean.charCodeAt(i - 1))) &&
      (i + 11 >= len || !isIdentCharCode(clean.charCodeAt(i + 11)))
    ) {
      let j = i + 11;
      while (j < len && isWsCharCode(clean.charCodeAt(j))) j++;
      if (j < len && clean.charCodeAt(j) === 40) {
        parenStack.push({ start: i, openParenIdx: j, firstCommaIdx: -1 });
        i = j + 1;
        continue;
      }
    }

    if (ch === 40) {
      parenStack.push(null);
    } else if (ch === 44) {
      const top = parenStack.length > 0 ? parenStack[parenStack.length - 1] : null;
      if (top && top.firstCommaIdx === -1) {
        top.firstCommaIdx = i;
      }
    } else if (ch === 41) {
      const popped = parenStack.pop();
      if (popped) {
        const tailStart = Math.max(popped.openParenIdx + 1, i - 32);
        const tailSlice = text.slice(tailStart, i);
        if (BASE64_SUFFIX_RE.test(tailSlice)) {
          const matchText = text.slice(popped.start, i + 1);
          const commaIdx = popped.firstCommaIdx;
          const firstArg =
            commaIdx > popped.openParenIdx && commaIdx < i
              ? text.slice(popped.openParenIdx + 1, commaIdx).trim()
              : '';
          results.push({ index: popped.start, matchText, firstArg });
        }
      }
    }

    i++;
  }

  return results;
}

function detectSqlInterpolation(
  text: string,
  cleanCode: string
): { index: number; evidence: string } | null {
  PRISMA_UNSAFE_RAW_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = PRISMA_UNSAFE_RAW_RE.exec(text)) !== null) {
    if (isCommentLine(text, m.index)) continue;
    const openIdx = m.index + m[0].length - 1;
    const win = extractCallWindow(text, openIdx, 500);
    const firstArg = splitTopLevelArgs(win)[0] ?? '';
    if (TEMPLATE_INTERP_RE.test(firstArg) || STRING_CONCAT_RE.test(firstArg)) {
      return { index: m.index, evidence: `${m[0]}${firstArg})`.slice(0, 140) };
    }
  }

  DRIZZLE_SQL_RAW_RE.lastIndex = 0;
  while ((m = DRIZZLE_SQL_RAW_RE.exec(text)) !== null) {
    if (isCommentLine(text, m.index)) continue;
    const openIdx = m.index + m[0].length - 1;
    const win = extractCallWindow(text, openIdx, 500);
    const firstArg = splitTopLevelArgs(win)[0] ?? '';
    if (/^\s*`[^`]*\$\{/.test(firstArg) || STRING_CONCAT_RE.test(firstArg)) {
      return { index: m.index, evidence: `${m[0]}${firstArg})`.slice(0, 140) };
    }
  }

  const tplHit = findRawSqlTemplateCall(text, cleanCode);
  if (tplHit) {
    return tplHit;
  }

  return null;
}

function extractEnclosingFunctionSnippet(text: string, filePath: string, targetLine: number): string {
  const parsed = parseSourceFile(filePath, text);
  if (!parsed) return '';
  const { ts, sourceFile } = parsed;
  let bestText = '';
  let bestSpan = Infinity;

  walkAst(ts, sourceFile, (node) => {
    if (
      ts.isFunctionDeclaration(node) ||
      ts.isFunctionExpression(node) ||
      ts.isArrowFunction(node) ||
      ts.isMethodDeclaration(node)
    ) {
      const startLine = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
      const endLine = sourceFile.getLineAndCharacterOfPosition(node.getEnd()).line + 1;
      if (targetLine >= startLine && targetLine <= endLine) {
        const span = endLine - startLine;
        if (span < bestSpan) {
          bestSpan = span;
          bestText = node.getText(sourceFile);
        }
      }
    }
  });
  return bestText;
}

function detectSsrf(
  text: string,
  filePath = 'module.ts',
  extraSanitizers?: readonly string[]
): { index: number; evidence: string; line?: number } | null {
  if (!/\b(?:fetch|axios)\b/.test(text)) {
    return null;
  }
  const builtinUrlGuards = [
    'isSafeUrl',
    'isAllowedUrl',
    'isAllowedHost',
    'validateOutboundUrl',
    'validateTargetUrl'
  ];
  const urlSanitizers = [
    ...new Set([
      ...builtinUrlGuards,
      ...(extraSanitizers ?? []).filter((fn) => /Url|Host|Origin|Redirect/i.test(fn))
    ])
  ];

  // Collect module-level `const NAME = 'static-literal'` bindings from comment-stripped source so
  // static-constant template URLs (e.g., `https://api.github.com/repos/${GITHUB_REPO}/...`) are
  // recognized when taint is only in init/body args — while excluding any identifier that is
  // shadowed or re-declared dynamically inside the file or enclosing function.
  const strippedForConsts = stripJsCommentsPreserveLines(text);
  const staticLiteralConsts = new Set<string>();
  const staticConstRe = /\bconst\s+([A-Za-z_$][\w$]*)\s*(?::\s*string\s*)?=\s*(['"`])(?:\\.|(?!\2)[^$`\\\r\n])*\2\s*(?:[;\r\n]|$)/g;
  let cm: RegExpExecArray | null;
  while ((cm = staticConstRe.exec(strippedForConsts)) !== null) {
    if (cm[1]) staticLiteralConsts.add(cm[1]);
  }
  const isIdentShadowedInSnippet = (ident: string, snippet: string | null): boolean => {
    if (!snippet) return false;
    const esc = ident.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    // Parameter shadowing: `function f(a, REPO)` / `(a, REPO: string) =>`
    const headerMatch = snippet.match(/^[^{=>]*/);
    const header = headerMatch ? headerMatch[0] : '';
    if (new RegExp(`[\\(,\\{\\s]${esc}\\s*(?:[:=,\\)\\}\\]])`).test(header)) {
      return true;
    }
    // Local variable declaration shadowing inside the enclosing function body
    const body = snippet.slice(header.length);
    if (new RegExp(`\\b(?:let|var|const)\\s+${esc}\\b`).test(body)) {
      return true;
    }
    return false;
  };
  const isStaticUrlArg = (expr: string, enclosingSnippet: string | null): boolean => {
    if (/^'(?:\\.|[^'\\\r\n])*'$/.test(expr) || /^"(?:\\.|[^"\\\r\n])*"$/.test(expr)) {
      return true;
    }
    if (
      /^[A-Za-z_$][\w$]*$/.test(expr) &&
      staticLiteralConsts.has(expr) &&
      !isIdentShadowedInSnippet(expr, enclosingSnippet)
    ) {
      return true;
    }
    if (expr.startsWith('`') && expr.endsWith('`') && expr.length >= 2) {
      const inner = expr.slice(1, -1);
      // Reject concatenated backtick expressions like `` `a` + dynamicHost + `b` ``
      if (inner.replace(/\\./g, '').includes('`')) return false;
      const exprMatches = [...inner.matchAll(/\$\{([^}]*)\}/g)];
      if (exprMatches.length === 0) return true;
      // Ensure every `${...}` interpolation is strictly a known unshadowed static literal constant
      if (inner.replace(/\$\{[^}]*\}/g, '').includes('${')) return false;
      return exprMatches.every((em) => {
        const ident = (em[1] ?? '').trim();
        return (
          /^[A-Za-z_$][\w$]*$/.test(ident) &&
          staticLiteralConsts.has(ident) &&
          !isIdentShadowedInSnippet(ident, enclosingSnippet)
        );
      });
    }
    return false;
  };

  // AST-scoped SSRF check (direct untrusted args + variable-indirection taint tracking).
  // Guards and allowlists are scoped strictly to the sink's enclosing guard/function, never file-wide.
  const taintedHits = findTaintedSinkCalls(
    text,
    ['fetch', 'axios', 'axios.get', 'axios.post', 'axios.put', 'axios.patch', 'axios.delete', 'axios.request'],
    filePath,
    urlSanitizers
  ).filter((hit) => {
    // Exclude in-process WinterCG/router dispatch calls like Hono `app.fetch(request, env, ctx)`
    // while keeping global `fetch(...)` and explicit outbound HTTP-client `.fetch(...)` calls.
    if (hit.callee.endsWith('.fetch') && !OUTBOUND_FETCH_CALLEE_RE.test(hit.callee)) {
      return false;
    }
    const fnSnippet = extractEnclosingFunctionSnippet(text, filePath, hit.line);
    // Second/third args to fetch(url, init) or axios.post(url, data, config) are body/init payloads, not the target URL,
    // when the first argument is a static string literal or a template interpolating only static literal constants.
    if ((hit.argIndex ?? 0) > 0 && /^(?:fetch|axios\.(?:get|post|put|patch|delete))$/.test(hit.callee)) {
      const openIdx = hit.text.indexOf('(');
      const args = openIdx >= 0 ? splitTopLevelArgs(hit.text.slice(openIdx)) : [];
      const first = (args[0] ?? '').trim();
      const nonUrlArgsText = args.slice(1).join(' ');
      const overridesAxiosTarget =
        hit.callee.startsWith('axios.') && /\b(?:baseURL|url)\s*:/.test(nonUrlArgsText);
      if (!overridesAxiosTarget && isStaticUrlArg(first, fnSnippet)) {
        return false;
      }
    }
    if (fnSnippet && hasExplicitUrlAllowlist(fnSnippet)) {
      return false;
    }
    return true;
  });
  if (taintedHits.length > 0) {
    const hit = taintedHits[0]!;
    return { index: 0, line: hit.line, evidence: `${hit.text.slice(0, 100)} (tainted from ${hit.sourceExpr})`.slice(0, 140) };
  }

  // Fallback for JS/TS snippets that fail AST or match config object patterns directly
  OUTBOUND_HTTP_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = OUTBOUND_HTTP_RE.exec(text)) !== null) {
    if (isCommentLine(text, m.index)) continue;
    const openIdx = m.index + m[0].length - 1;
    const win = extractCallWindow(text, openIdx, 350);
    const firstArg = splitTopLevelArgs(win)[0] ?? '';
    if (!firstArg) continue;
    const line = findLineNumber(text, m.index);
    const fnSnippet = extractEnclosingFunctionSnippet(text, filePath, line);
    if (fnSnippet && hasExplicitUrlAllowlist(fnSnippet)) continue;
    if (
      fnSnippet &&
      urlSanitizers.length > 0 &&
      new RegExp(`\\b(?:${urlSanitizers.join('|')})\\s*\\(`).test(fnSnippet)
    ) {
      continue;
    }

    if (firstArg.startsWith('{')) {
      if (AXIOS_CONFIG_URL_UNTRUSTED_RE.test(firstArg)) {
        return { index: m.index, line, evidence: `${m[0]}${firstArg})`.slice(0, 140) };
      }
      continue;
    }

    if (UNTRUSTED_URL_SOURCE_RE.test(firstArg)) {
      return { index: m.index, line, evidence: `${m[0]}${firstArg})`.slice(0, 140) };
    }
  }
  return null;
}

const REDIRECT_ALLOWLIST_RE = /\b(?:ALLOWED(?:_REDIRECTS|_PATHS|_ORIGINS|_URLS)?\.has|isAllowedRedirect|validateRedirect)\s*\(/i;
const REDIRECT_WRAPPER_NAMES = ['safeRedirect', 'safeNext', 'sanitizeNext', 'sanitizeRedirect', 'normalizeRedirect'] as const;
const REDIRECT_WRAPPER_RE = /\b(?:safeRedirect|safeNext|sanitizeNext|sanitizeRedirect|normalizeRedirect)\s*\(/i;
const STATIC_SAFE_REDIRECT_URL_RE =
  /^\s*new\s+URL\s*\(\s*['"`]\/(?!\/)[^'"`$]*['"`]\s*,\s*(?:requestUrl|reqUrl|url|request\.nextUrl)\.origin\s*\)\s*$/;

function isRegexAllowlistedLocaleVar(varName: string, sourceText: string): boolean {
  const esc = varName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  // Matches `const m = ...match(/^\/(en|fi|sv)(\/|$)/); ... userLocale = m[1];` where capture group 1 is strictly alphanumeric locale tokens
  const matchVarRe = new RegExp(
    `\\b(?:const|let|var)\\s+([A-Za-z_$][A-Za-z0-9_$]*)\\s*=[^;\\n]*\\.match\\s*\\(\\s*\\/\\^\\\\\\/\\(([a-z]{2}(?:-[a-z]{2})?(?:\\|[a-z]{2}(?:-[a-z]{2})?)*)\\)(?:\\(\\\\\\/\\|\\$\\)|\\\\\\/\\|\\$|\\$)\\/[i]?\\s*\\)`,
    'i'
  );
  const m = matchVarRe.exec(sourceText);
  if (!m?.[1]) return false;
  const matchIdent = m[1].replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const assignRe = new RegExp(`\\b${esc}\\s*=\\s*${matchIdent}\\s*\\[\\s*1\\s*\\]`);
  return assignRe.test(sourceText);
}

function isStaticRelativeUrlConstruction(
  argText: string,
  sourceText: string,
  taintedVars?: ReadonlyMap<string, string>
): boolean {
  const trimmed = argText.trim();
  // Pure static relative path literal `new URL('/login?error=auth-failed', requestUrl.origin)` (zero interpolation)
  if (/^new\s+URL\s*\(\s*['"`]\/(?!\/)[^'"`$]*['"`]\s*,\s*[^,)]+\.origin\s*\)$/.test(trimmed)) {
    return true;
  }
  // Static relative path or allowlisted/untainted locale-prefixed URL variable built strictly with requestUrl.origin
  if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(trimmed)) {
    const esc = trimmed.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    // Check regex-allowlisted locale URL variable even when searchParams.append(tainted) or referer-derived regex match caused taint propagation
    const localeDeclRe = new RegExp(
      `\\b(?:const|let|var)\\s+${esc}\\s*=\\s*new\\s+URL\\s*\\(\\s*\`\\/\\$\\{(locale|userLocale|defaultLocale|lang)\\}\\/[^\`$]*\`\\s*,\\s*[^,)]+\\.origin\\s*\\)`
    );
    const localeMatch = localeDeclRe.exec(sourceText);
    const isReassigned = new RegExp(`(?<!(?:const|let|var)\\s+)\\b${esc}\\s*=(?!=)`).test(sourceText);
    if (
      localeMatch?.[1] &&
      !isReassigned &&
      (!taintedVars?.has(localeMatch[1]) || isRegexAllowlistedLocaleVar(localeMatch[1], sourceText))
    ) {
      return true;
    }

    // If AST taint tracking proves this variable was initialized or reassigned from untrusted input, never exempt it!
    if (taintedVars?.has(trimmed)) {
      return false;
    }
    const staticDeclRe = new RegExp(
      `\\b(?:const|let|var)\\s+${esc}\\s*=\\s*new\\s+URL\\s*\\(\\s*['"\`]\\/(?!\\/)[^'"\`$]*['"\`]\\s*,\\s*[^,)]+\\.origin\\s*\\)`
    );
    if (staticDeclRe.test(sourceText)) {
      return true;
    }
  }
  return STATIC_SAFE_REDIRECT_URL_RE.test(trimmed);
}

function detectOpenRedirect(
  text: string,
  filePath = 'module.ts',
  extraSanitizers?: readonly string[]
): { index: number; evidence: string; line?: number } | null {
  if (!/\bredirect\b/.test(text)) {
    return null;
  }
  const codeNoComments = stripJsCommentsPreserveLines(text);
  if (REDIRECT_ALLOWLIST_RE.test(codeNoComments)) return null;
  const redirectSanitizers = [
    ...(extraSanitizers ?? []).filter((fn) => /Redirect|Url|Origin|Host/i.test(fn)),
    ...REDIRECT_WRAPPER_NAMES
  ];
  const externalRedirectSanitizers = (extraSanitizers ?? []).filter((fn) => /Redirect|Url|Origin|Host/i.test(fn));
  if (
    externalRedirectSanitizers.length > 0 &&
    new RegExp(`\\b(?:${externalRedirectSanitizers.join('|')})\\s*\\(`).test(codeNoComments)
  ) {
    return null;
  }
  const taintedVars = findTaintedVariableBindings(text, filePath, redirectSanitizers);

  REDIRECT_CALL_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = REDIRECT_CALL_RE.exec(text)) !== null) {
    if (isCommentLine(text, m.index)) continue;
    const openIdx = m.index + m[0].length - 1;
    const win = extractCallWindow(text, openIdx, 300);
    const args = splitTopLevelArgs(win);
    if (args.length === 0) continue;

    const targetArg = /^\d{3}$/.test(args[0]!) ? (args[1] ?? '') : args[0]!;
    if (!targetArg) continue;
    if (INLINE_RELATIVE_GUARD_RE.test(targetArg)) continue;
    if (REDIRECT_WRAPPER_RE.test(targetArg)) continue;
    if (isStaticRelativeUrlConstruction(targetArg, text, taintedVars)) continue;

    if (UNTRUSTED_REDIRECT_RE.test(targetArg)) {
      return { index: m.index, evidence: `${m[0]}${targetArg})`.slice(0, 140) };
    }
  }

  // AST variable-indirection taint tracking (e.g., const to = req.query.to; res.redirect(to);)
  if (!INLINE_RELATIVE_GUARD_RE.test(text)) {
    const taintedHits = findTaintedSinkCalls(
      text,
      ['res.redirect', 'NextResponse.redirect', 'redirect'],
      filePath,
      redirectSanitizers
    ).filter((hit) => {
      const openIdx = hit.text.indexOf('(');
      const args = openIdx >= 0 ? splitTopLevelArgs(hit.text.slice(openIdx)) : [];
      const targetArg = args.length > 0 && /^\d{3}$/.test(args[0]!) ? (args[1] ?? '') : (args[0] ?? '');
      return !isStaticRelativeUrlConstruction(targetArg, text, taintedVars);
    });
    if (taintedHits.length > 0) {
      const hit = taintedHits[0]!;
      return { index: 0, line: hit.line, evidence: `${hit.text.slice(0, 100)} (tainted from ${hit.sourceExpr})`.slice(0, 140) };
    }
  }
  return null;
}

function detectMassAssignment(
  text: string,
  filePath = 'module.ts',
  dbSchema?: DbSchemaGraph
): { index: number; line?: number; evidence: string; touchesPrivilegedSchema: boolean } | null {
  const hasPrivilegedTableForExpr = (expr: string): boolean => {
    if (!dbSchema) return false;
    const m = /\b(?:prisma(?:\?\.)?\.)?([A-Za-z0-9_]+)\.(?:create|update|upsert)|\.from\s*\(\s*['"]([A-Za-z0-9_]+)['"]|\b(?:update|insert)\s*\(\s*([A-Za-z0-9_]+)/i.exec(
      expr
    );
    const tblName = (m?.[1] ?? m?.[2] ?? m?.[3] ?? '').toLowerCase();
    if (!tblName) return false;
    const tbl = dbSchema.tables[tblName];
    return Boolean(tbl?.columns.some((c) => c.isPrivileged));
  };

  ORM_WRITE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = ORM_WRITE_RE.exec(text)) !== null) {
    if (isCommentLine(text, m.index)) continue;
    const openIdx = m.index + m[0].length - 1;
    const win = extractCallWindow(text, openIdx, 500);
    const isUpsert = m[0].startsWith('.upsert');
    const contextSlice = text.slice(Math.max(0, m.index - 48), m.index + m[0].length + 40);
    if (MASS_ASSIGN_DATA_RE.test(win) || (isUpsert && MASS_ASSIGN_UPSERT_RE.test(win))) {
      return {
        index: m.index,
        evidence: `${m[0]}${win.slice(1)}`.replace(/\s+/g, ' ').slice(0, 140),
        touchesPrivilegedSchema: hasPrivilegedTableForExpr(contextSlice)
      };
    }
  }

  // Wave H AST check: permissive Zod (.passthrough() / z.any() / z.record()) or raw req.json()
  // variables passed directly to Prisma / Drizzle / Supabase writes.
  if (
    !/(?:\.passthrough\s*\(|\bz\.(?:any|record)\s*\(|\.(?:json)\s*\(\s*\))/.test(text) ||
    !/\.(?:create|update|upsert|insert|set|values)\s*\(/.test(text)
  ) {
    return null;
  }
  const parsed = parseSourceFile(filePath, text);
  if (!parsed) return null;
  const { ts, sourceFile } = parsed;

  const permissiveSchemaNames = new Set<string>();
  const permissiveVars = new Map<string, string>();

  walkAst(ts, sourceFile, (node) => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      const initText = node.initializer.getText(sourceFile);
      if (/\.passthrough\s*\(\s*\)|\bz\.(?:any|record)\s*\(/.test(initText)) {
        if (/\b(?:Schema|schema|Validator)\b/.test(node.name.text) || /\bz\.object\s*\(/.test(initText)) {
          permissiveSchemaNames.add(node.name.text);
        }
        if (/\.(?:parse|safeParse)\s*\(/.test(initText)) {
          permissiveVars.set(node.name.text, initText.slice(0, 60));
        }
      } else if (/\bawait\s+(?:req|request)\.json\s*\(\s*\)/.test(initText)) {
        permissiveVars.set(node.name.text, 'req.json()');
      } else if (/\.(?:parse|safeParse)\s*\(\s*(?:req\.body|await\s+(?:req|request)\.json)/.test(initText)) {
        for (const sName of permissiveSchemaNames) {
          if (new RegExp(`\\b${sName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\.(?:parse|safeParse)`).test(initText)) {
            permissiveVars.set(node.name.text, `${sName}.passthrough().parse(...)`);
            break;
          }
        }
      }
    }
  });

  if (permissiveVars.size === 0) return null;

  let astHit: { index: number; line: number; evidence: string; touchesPrivilegedSchema: boolean } | null = null;
  walkAst(ts, sourceFile, (node) => {
    if (astHit) return 'stop';
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
      const method = node.expression.name.text;
      if (/^(?:create|update|upsert|insert|set|values)$/.test(method)) {
        const callText = node.getText(sourceFile);
        for (const [varName, origin] of permissiveVars.entries()) {
          const esc = varName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          const directSpreadOrDataRe = new RegExp(
            `(?:\\bdata\\s*:\\s*(?:${esc}\\b|\\{[^}]*\\.\\.\\.\\s*${esc}\\b|Object\\.assign\\s*\\([^)]*\\b${esc}\\b)|\\.(?:set|values|update|insert)\\s*\\(\\s*(?:${esc}\\s*\\)|\\[?\\s*\\{[^}]*\\.\\.\\.\\s*${esc}\\b|Object\\.assign\\s*\\([^)]*\\b${esc}\\b))`
          );
          if (directSpreadOrDataRe.test(callText)) {
            const pos = node.getStart(sourceFile);
            const line = sourceFile.getLineAndCharacterOfPosition(pos).line + 1;
            astHit = {
              index: pos,
              line,
              evidence: `${callText.replace(/\s+/g, ' ').slice(0, 100)} (${origin})`.slice(0, 140),
              touchesPrivilegedSchema: hasPrivilegedTableForExpr(callText)
            };
            return 'stop';
          }
        }
      }
    }
  });
  return astHit;
}

function isVarPathBoundInFile(text: string, ident: string): boolean {
  const rootIdent = ident.split('.')[0]?.trim();
  if (!rootIdent || !/^[A-Za-z_$][\w$]*$/.test(rootIdent)) return false;
  const escaped = rootIdent.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const assignRe = new RegExp(
    `\\b(?:const|let|var)\\s+${escaped}\\s*=\\s*[^;\\n]*(?:path\\.(?:resolve|join|normalize)|realpathSync|realpath)\\s*\\(`
  );
  return assignRe.test(text);
}

function detectPathPrefixTraversal(text: string): { index: number; evidence: string } | null {
  if (!text.includes('.startsWith')) return null;
  if (!PATH_RESOLVE_OR_JOIN_RE.test(text) && !PATH_BINDING_HELPER_RE.test(text)) return null;
  const boundCache = new Map<string, boolean>();
  const isCachedPathBound = (ident: string): boolean => {
    const key = ident.split('.')[0]?.trim() ?? '';
    if (!key) return false;
    const hit = boundCache.get(key);
    if (hit !== undefined) return hit;
    const res = isVarPathBoundInFile(text, key);
    boundCache.set(key, res);
    return res;
  };
  PATH_STARTS_WITH_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = PATH_STARTS_WITH_RE.exec(text)) !== null) {
    if (isCommentLine(text, m.index)) continue;
    const receiverExpr = (m[1] ?? '').trim();
    const baseExpr = (m[2] ?? '').trim();
    if (!baseExpr || /^(?:['"`]|\/|http|https|prefix|root|baseUrl)/i.test(baseExpr)) continue;
    if (!/(?:dir|root|base|folder|dest|target|upload|storage|safe)/i.test(baseExpr)) continue;

    // Exclude non-filesystem string/grading/oracle comparisons unless explicitly path-named
    if (
      (NON_FS_PREFIX_IDENT_RE.test(baseExpr) && !EXPLICIT_FS_IDENT_RE.test(baseExpr)) ||
      (NON_FS_PREFIX_IDENT_RE.test(receiverExpr) && !EXPLICIT_FS_IDENT_RE.test(receiverExpr))
    ) {
      continue;
    }

    // Require path.resolve / path.join / realpath inside the local block window or variable binding
    const localStart = Math.max(0, m.index - 360);
    const localEnd = Math.min(text.length, m.index + m[0].length + 220);
    const localWin = text.slice(localStart, localEnd);
    const hasLocalPathOp =
      PATH_RESOLVE_OR_JOIN_RE.test(localWin) ||
      PATH_BINDING_HELPER_RE.test(localWin) ||
      isCachedPathBound(receiverExpr) ||
      isCachedPathBound(baseExpr);
    if (!hasLocalPathOp) continue;

    const guardStart = Math.max(0, m.index - 220);
    const guardWin = text.slice(guardStart, localEnd);
    if (!PATH_SEP_GUARD_RE.test(guardWin)) {
      return {
        index: m.index,
        evidence: guardWin
          .slice(Math.max(0, m.index - guardStart - 40), m.index - guardStart + m[0].length + 20)
          .replace(/\s+/g, ' ')
          .trim()
          .slice(0, 140)
      };
    }
  }
  return null;
}

const AI_SDK_BASE64_RESPONSE_RE = /\b(?:inlineData\.data|b64_json|bytesBase64Encoded|generatedImages|candidates\s*\[)/;

function isAiSdkBase64Arg(argExpr: string, matchIndex: number, text: string): boolean {
  const rootVar = argExpr.split('.')[0]?.trim() ?? '';
  if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(rootVar)) {
    const esc = rootVar.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const declRe = new RegExp(`\\b(?:const|let|var)\\s+${esc}\\s*=\\s*([^;\\n]+)`, 'g');
    let dm: RegExpExecArray | null;
    while ((dm = declRe.exec(text)) !== null) {
      if (dm[1] && AI_SDK_BASE64_RESPONSE_RE.test(dm[1])) return true;
    }
    // Match Vertex AI / Imagen callback parameter e.g. `generatedImages.forEach((imageData) => Buffer.from(imageData.imageBytes, 'base64'))`
    if (
      /\.imageBytes$/.test(argExpr) &&
      /\bbytesBase64Encoded\b/.test(text) &&
      new RegExp(`generatedImages\\s*\\.\\s*(?:forEach|map)\\s*\\(\\s*\\(?\\s*${esc}\\b`).test(
        text.slice(Math.max(0, matchIndex - 420), matchIndex)
      )
    ) {
      return true;
    }
  }
  // Check immediate preceding lines for inline `if (part.inlineData) ... Buffer.from(x, 'base64')`
  const localPrefix = text.slice(Math.max(0, matchIndex - 140), matchIndex);
  return /\b(?:part\.inlineData\.data|prediction\.bytesBase64Encoded)\b/.test(localPrefix);
}

function detectUnsafeUpload(text: string): { index: number; evidence: string; reason: string } | null {
  if (
    EXTNAME_ONLY_RE.test(text) &&
    !MAGIC_BYTE_CHECK_RE.test(text) &&
    /(?:file|upload|avatar|image|attachment|document|blob|filename)/i.test(text)
  ) {
    for (const b64Hit of findBase64Uploads(text)) {
      if (isCommentLine(text, b64Hit.index)) continue;
      if (AI_SDK_BASE64_RESPONSE_RE.test(b64Hit.matchText)) continue;
      if (b64Hit.firstArg && isAiSdkBase64Arg(b64Hit.firstArg, b64Hit.index, text)) continue;
      return {
        index: b64Hit.index,
        evidence: b64Hit.matchText.slice(0, 120),
        reason: 'Base64/Buffer upload validates only path.extname() without inspecting file magic bytes.'
      };
    }
  }

  const inlineMatch = findFirstNonCommentMatch(text, new RegExp(INLINE_DISPOSITION_RE.source, 'gi'));
  if (inlineMatch && RESPONSE_SEND_RE.test(text) && (!SANDBOX_CSP_RE.test(text) || !NOSNIFF_RE.test(text))) {
    return {
      index: inlineMatch.index,
      evidence: inlineMatch[0].slice(0, 120),
      reason: 'Inline file serving (Content-Disposition: inline) lacks script-src \'none\' / sandbox CSP and X-Content-Type-Options: nosniff.'
    };
  }
  const libMatch = findFirstNonCommentMatch(text, MULTER_OR_FORMIDABLE_RE);
  const formMatch = findFirstNonCommentMatch(text, FORM_DATA_GET_RE);
  const isFormUpload =
    formMatch !== null &&
    UPLOAD_FILE_HINT_RE.test(text) &&
    UPLOAD_BINARY_HINT_RE.test(text);
  const uploadMatch = libMatch ?? (isFormUpload ? formMatch : null);

  if (uploadMatch) {
    const hasLimit = hasUploadLimit(text) || UPLOAD_SIZE_CHECK_RE.test(text);
    if (!hasLimit) {
      return {
        index: uploadMatch.index,
        evidence: uploadMatch[0],
        reason: 'Multipart/file upload handler lacks a fileSize/limits/size restriction.'
      };
    }

    const riskyMatch = findFirstNonCommentMatch(text, new RegExp(RISKY_SVG_HTML_RE.source, 'gi'));
    if (riskyMatch && RESPONSE_SEND_RE.test(text) && !CONTENT_DISPOSITION_ATTACHMENT_RE.test(text)) {
      return {
        index: riskyMatch.index,
        evidence: riskyMatch[0],
        reason: 'Uploaded SVG/HTML content appears to be served without Content-Disposition: attachment.'
      };
    }
  }

  const svgServeMatch = findFirstNonCommentMatch(text, new RegExp(RISKY_SVG_ONLY_RE.source, 'gi'));
  if (
    svgServeMatch &&
    SERVE_UPLOAD_CONTEXT_RE.test(text) &&
    RESPONSE_SEND_RE.test(text) &&
    !CONTENT_DISPOSITION_ATTACHMENT_RE.test(text)
  ) {
    return {
      index: svgServeMatch.index,
      evidence: svgServeMatch[0],
      reason: 'User-uploaded SVG content appears to be served inline without Content-Disposition: attachment.'
    };
  }

  return null;
}

// 8. JS / template sandbox escape (CWE-95 / CWE-913 / CWE-1336)
const VM2_IMPORT_RE = /(?:from\s+|(?:require|import)\s*\(\s*)['"]vm2['"]/;
const DYNAMIC_CODE_SINK_RE = /\b(?:new\s+Function|vm\.(?:runInNewContext|runInContext|Script))\s*\(/g;
const TEMPLATE_COMPILER_SINK_RE =
  /\b(?:ejs\.render|pug\.render|Handlebars\.compile|nunjucks\.renderString|eta\.renderString|(?:_|lodash)\.template)\s*\(/g;
const UNTRUSTED_CODE_SOURCE_RE =
  /\b(?:req\.(?:body|query|params)|searchParams\.get|userCode|userInput|userTemplate|prompt|expr|formula|payload)\b/;

function detectJsTemplateSandboxEscape(
  source: string,
  getStripped?: () => string
): { index: number; evidence: string; reason: string } | null {
  if (
    !source.includes('vm2') &&
    !source.includes('Function') &&
    !source.includes('vm.') &&
    !source.includes('.render') &&
    !source.includes('.compile') &&
    !source.includes('.template')
  ) {
    return null;
  }
  const clean = getStripped ? getStripped() : stripJsCommentsPreserveLines(source);
  const vm2Hit = VM2_IMPORT_RE.exec(clean);
  if (vm2Hit) {
    return {
      index: vm2Hit.index,
      evidence: vm2Hit[0],
      reason: 'Deprecated vm2 sandbox has multiple known sandbox-escape CVEs enabling host RCE.'
    };
  }

  DYNAMIC_CODE_SINK_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = DYNAMIC_CODE_SINK_RE.exec(clean)) !== null) {
    const parenIdx = m.index + m[0].length - 1;
    const callText = extractCallWindow(clean, parenIdx, 360);
    if (UNTRUSTED_CODE_SOURCE_RE.test(callText)) {
      return {
        index: m.index,
        evidence: `${m[0]}${callText.slice(1, 90).replace(/\s+/g, ' ').trim()}`,
        reason: 'Dynamic JS execution sink (new Function / node:vm) receives untrusted user/request input, allowing sandbox escape to host RCE.'
      };
    }
  }

  TEMPLATE_COMPILER_SINK_RE.lastIndex = 0;
  while ((m = TEMPLATE_COMPILER_SINK_RE.exec(clean)) !== null) {
    const parenIdx = m.index + m[0].length - 1;
    const callText = extractCallWindow(clean, parenIdx, 320);
    const firstArg = splitTopLevelArgs(callText)[0] ?? '';
    if (UNTRUSTED_CODE_SOURCE_RE.test(firstArg)) {
      return {
        index: m.index,
        evidence: `${m[0]}${firstArg.slice(0, 90).replace(/\s+/g, ' ').trim()}`,
        reason: 'Server-side template compiler executes untrusted user/request input, enabling Server-Side Template Injection (SSTI) / sandbox escape.'
      };
    }
  }

  return null;
}

// 10. Unicode confusable / zero-width safety filter bypass
const UNICODE_SAFETY_REGEX_CALL_RE =
  /\b([A-Za-z_$][\w$]*(?:unsafe|block(?:list)?|deny(?:list)?|forbid|ban(?:list|ned)?|moderat|safety|profan|slur|inject|pii|jailbreak|toxic|abuse|spam|(?:prompt|content|text|word|comment|message|input|chat)_?filter)[\w$]*)\.(?:test|exec)\s*\(\s*([A-Za-z_$][\w$.]*)\s*\)/gi;
const UNICODE_SAFETY_EXCLUDE_NAME_RE =
  /(?:url|path|email|uuid|semver|date|phone|hex|color|route|origin|host|file|ext|repo|relative|dir|folder|workspace|prefilter|auth_?guard|known_?guard|dev_?guard|command|claimed_?sanitizer|deny_?response)/i;
const UNICODE_SAFETY_ARG_EXCLUDE_RE =
  /(?:^|\.)(?:fnName|exprText|bodyText|rawExpr|targetLine|command|codeLine|astNode|nodeText|sourceLine|meaningfulCode|sourceCode|strippedCode|cleanCode|rawCode|fileText|fileContent)$/i;
const UNICODE_SAFETY_FUNC_RE =
  /\b(?:function\s+)?((?:check|validate|is|filter|sanitize|block|moderate|guard|screen)(?:Safe(?:Text|Input|Prompt|Content|Message|Comment|Name|Query|Chat|User)?|Text|Input|Prompt|Content|Message|Comment|Name|Query)(?:$|(?=[A-Z0-9_]))[\w$]*)\s*(?:=\s*(?:async\s*)?)?\([^)]*\)/g;
const UNICODE_NORM_GUARD_RE =
  /\.(?:normalize)\s*\(\s*['"]NFK[CD]['"]\s*\)|\\u200[bBcCdD]|\\uFEFF|\\p\{Cf\}|\\u\{E00|stripInvisible|removeZeroWidth|normalizeUnicode|foldConfusables|deconfuse/i;
const ASCII_FILTER_TEST_RE =
  /\/(?:\^)?[^/\n]*(?:[a-zA-Z0-9]|\\w|\\d)[^/\n]*\/\w*\.(?:test|exec)\s*\(|\.\s*match\s*\(\s*\/[^/\n]*(?:[a-zA-Z0-9]|\\w|\\d)[^/\n]*\//;

function detectUnicodeConfusableSafetyBypass(
  raw: string,
  getStripped: () => string
): { index: number; evidence: string } | null {
  if (!/\.(?:test|exec|match)\s*\(/.test(raw)) return null;
  const code = getStripped();
  if (UNICODE_NORM_GUARD_RE.test(code)) return null;

  UNICODE_SAFETY_REGEX_CALL_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = UNICODE_SAFETY_REGEX_CALL_RE.exec(code)) !== null) {
    const reName = m[1] ?? '';
    const argName = m[2] ?? '';
    if (UNICODE_SAFETY_EXCLUDE_NAME_RE.test(reName)) continue;
    if (UNICODE_SAFETY_ARG_EXCLUDE_RE.test(argName)) continue;
    return { index: m.index, evidence: m[0].slice(0, 120) };
  }

  UNICODE_SAFETY_FUNC_RE.lastIndex = 0;
  while ((m = UNICODE_SAFETY_FUNC_RE.exec(code)) !== null) {
    const fnName = m[1] ?? '';
    if (UNICODE_SAFETY_EXCLUDE_NAME_RE.test(fnName)) continue;
    if (/^isSafe/i.test(fnName) && /Pattern|Relative|Drive|Redirect|Key|Token|Header|Cookie|Slug|Id$/i.test(fnName)) {
      continue;
    }
    const bodyStart = m.index;
    const bodyWin = code.slice(bodyStart, Math.min(code.length, bodyStart + 360));
    const hit = ASCII_FILTER_TEST_RE.exec(bodyWin);
    if (hit) {
      if (/^\/\^\[a-zA-Z\]:/.test(hit[0])) continue;
      return { index: bodyStart + hit.index, evidence: hit[0].slice(0, 120) };
    }
  }
  return null;
}

// 11. Unvalidated dynamic path-segment interpolation inside outbound HTTP URLs
const URL_PROP_PATH_INTERP_RE =
  /\burl\s*:\s*`([^`]*)`/g;
const OUTBOUND_CALL_PATH_INTERP_RE =
  /(?<![.\w$])(?:fetch|axios(?:\.(?:get|post|put|patch|delete|head|request))?)\s*\(\s*`([^`]*)`/g;
const PATH_INTERP_IDENT_RE = /\$\{\s*([A-Za-z_$][\w$]*)\s*\}/g;
const UPPER_CONST_IDENT_RE = /^[A-Z][A-Z0-9_]*$/;
const GENERIC_ENDPOINT_HELPER_PARAM_RE =
  /^(?:endpoint|apiPath|subpath|pathname|route|uri|resourcePath|path)$/i;
const SAFE_INIT_CALLEE_RE =
  /^(?:encodeURIComponent|parseInt|Number|isValid\w*|validate\w*|assert\w*|sanitize\w*|normalize\w*)$/i;
const SAFE_GUARD_CALLEE_RE =
  /^(?:isValid\w*|validate\w*|assert\w*|check(?:Id|Slug|Uuid|Key|Path)\w*)$/i;
const SAFE_THROWING_GUARD_CALLEE_RE =
  /^(?:validate\w*|assert\w*|check(?:Id|Slug|Uuid|Key|Path)\w*)$/i;
const SAFE_SCHEMA_RECEIVER_RE = /\b(?:z|schema|validator|idSchema|uuid)\b/i;
const SAFE_ALLOWLIST_RECEIVER_RE = /^(?:ALLOWED_|ALLOWLIST|allow[Ll]ist|VALID_)|(?:Set|Allowlist|AllowList)$/;
const SAFE_REGEX_IDENT_RE = /(?:RE|_RE|REGEX|PATTERN)$|^SAFE_|^VALID_/i;

function isParamValidatedOrSafe(_code: string, _callIdx: number, ident: string): boolean {
  return UPPER_CONST_IDENT_RE.test(ident);
}

const SAFE_STATIC_PATH_LITERAL_RE = /^[A-Za-z0-9._-]+$/;

function unwrapTsExprLocal(ts: any, expr: any): any {
  let cur = expr;
  while (
    cur &&
    (ts.isParenthesizedExpression(cur) ||
      ts.isAsExpression(cur) ||
      ts.isNonNullExpression(cur) ||
      (typeof ts.isSatisfiesExpression === 'function' && ts.isSatisfiesExpression(cur)))
  ) {
    cur = cur.expression;
  }
  return cur;
}

function isSafeBindingInitializer(ts: any, sourceFile: any, rawInit: any, isConst: boolean): boolean {
  const init = unwrapTsExprLocal(ts, rawInit);
  if (!init) return false;
  if (isConst && ts.isNumericLiteral(init)) return true;
  if (
    isConst &&
    (ts.isStringLiteral(init) || ts.isNoSubstitutionTemplateLiteral(init)) &&
    SAFE_STATIC_PATH_LITERAL_RE.test(init.text) &&
    !init.text.includes('..')
  ) {
    return true;
  }
  if (isConst && ts.isCallExpression(init)) {
    const callee = unwrapTsExprLocal(ts, init.expression);
    if (ts.isIdentifier(callee) && SAFE_INIT_CALLEE_RE.test(callee.text)) {
      return true;
    }
    if (ts.isPropertyAccessExpression(callee)) {
      const mName = callee.name.text;
      const recv = callee.expression;
      if (ts.isIdentifier(recv) && recv.text === 'Number' && mName === 'parseInt') {
        return true;
      }
      if (
        (mName === 'parse' || mName === 'safeParse' || mName === 'parseAsync') &&
        SAFE_SCHEMA_RECEIVER_RE.test(recv.getText(sourceFile))
      ) {
        return true;
      }
    }
  }
  return false;
}

function isDirectIdentArg(ts: any, args: readonly any[], ident: string): boolean {
  return args.some((a) => {
    const u = unwrapTsExprLocal(ts, a);
    return Boolean(u && ts.isIdentifier(u) && u.text === ident);
  });
}

function isDirectThrowingGuardCall(ts: any, sourceFile: any, node: any, ident: string): boolean {
  if (!ts.isCallExpression(node)) return false;
  const callee = unwrapTsExprLocal(ts, node.expression);
  if (!callee) return false;
  if (ts.isIdentifier(callee) && SAFE_THROWING_GUARD_CALLEE_RE.test(callee.text)) {
    return isDirectIdentArg(ts, node.arguments, ident);
  }
  if (ts.isPropertyAccessExpression(callee)) {
    const mName = callee.name.text;
    const recv = unwrapTsExprLocal(ts, callee.expression);
    if (
      (mName === 'assert' || mName === 'parse') &&
      node.arguments.length >= 1 &&
      isDirectIdentArg(ts, node.arguments.slice(0, 1), ident) &&
      SAFE_SCHEMA_RECEIVER_RE.test(recv.getText(sourceFile))
    ) {
      return true;
    }
  }
  return false;
}

function isDirectInPlaceGuardCall(ts: any, sourceFile: any, node: any, ident: string): boolean {
  if (!ts.isCallExpression(node)) return false;
  if (isDirectThrowingGuardCall(ts, sourceFile, node, ident)) return true;
  const callee = unwrapTsExprLocal(ts, node.expression);
  if (!callee) return false;
  if (ts.isIdentifier(callee) && SAFE_GUARD_CALLEE_RE.test(callee.text)) {
    return isDirectIdentArg(ts, node.arguments, ident);
  }
  if (ts.isPropertyAccessExpression(callee)) {
    const mName = callee.name.text;
    const recv = unwrapTsExprLocal(ts, callee.expression);
    if (
      ts.isIdentifier(recv) &&
      recv.text === 'Number' &&
      (mName === 'isInteger' || mName === 'isFinite' || mName === 'isSafeInteger') &&
      isDirectIdentArg(ts, node.arguments.slice(0, 1), ident)
    ) {
      return true;
    }
    if (
      mName === 'test' &&
      node.arguments.length >= 1 &&
      isDirectIdentArg(ts, node.arguments.slice(0, 1), ident) &&
      (ts.isRegularExpressionLiteral(recv) ||
        (ts.isIdentifier(recv) && SAFE_REGEX_IDENT_RE.test(recv.text)))
    ) {
      return true;
    }
    if (
      (mName === 'has' || mName === 'includes') &&
      node.arguments.length >= 1 &&
      isDirectIdentArg(ts, node.arguments.slice(0, 1), ident) &&
      SAFE_ALLOWLIST_RECEIVER_RE.test(recv.getText(sourceFile))
    ) {
      return true;
    }
  }
  return false;
}

function statementAlwaysExits(ts: any, stmt: any): boolean {
  if (!stmt) return false;
  if (
    ts.isReturnStatement(stmt) ||
    ts.isThrowStatement(stmt) ||
    ts.isContinueStatement(stmt) ||
    ts.isBreakStatement(stmt)
  ) {
    return true;
  }
  if (ts.isBlock(stmt) && stmt.statements.length > 0) {
    return statementAlwaysExits(ts, stmt.statements[stmt.statements.length - 1]);
  }
  return false;
}

function exprContainsGuardCall(ts: any, sourceFile: any, expr: any, ident: string, negated: boolean): boolean {
  const u = unwrapTsExprLocal(ts, expr);
  if (!u) return false;
  if (ts.isPrefixUnaryExpression(u) && u.operator === ts.SyntaxKind.ExclamationToken) {
    return exprContainsGuardCall(ts, sourceFile, u.operand, ident, !negated);
  }
  if (ts.isBinaryExpression(u)) {
    const op = u.operatorToken?.kind;
    if (op === ts.SyntaxKind.BarBarToken) {
      if (negated) {
        return (
          exprContainsGuardCall(ts, sourceFile, u.left, ident, true) ||
          exprContainsGuardCall(ts, sourceFile, u.right, ident, true)
        );
      }
      return (
        exprContainsGuardCall(ts, sourceFile, u.left, ident, false) &&
        exprContainsGuardCall(ts, sourceFile, u.right, ident, false)
      );
    }
    if (op === ts.SyntaxKind.AmpersandAmpersandToken) {
      if (!negated) {
        return (
          exprContainsGuardCall(ts, sourceFile, u.left, ident, false) ||
          exprContainsGuardCall(ts, sourceFile, u.right, ident, false)
        );
      }
      return (
        exprContainsGuardCall(ts, sourceFile, u.left, ident, true) &&
        exprContainsGuardCall(ts, sourceFile, u.right, ident, true)
      );
    }
  }
  if (negated) {
    return false;
  }
  return isDirectInPlaceGuardCall(ts, sourceFile, u, ident);
}

function isSafeStaticOrValidatedPathIdent(
  code: string,
  normPath: string,
  callIdx: number,
  ident: string
): boolean {
  const parsed = parseSourceFile(normPath, code);
  if (!parsed) return false;
  const { ts, sourceFile } = parsed;

  const isBlockScopeNode = (n: any): boolean =>
    Boolean(
      ts.isSourceFile(n) ||
        ts.isBlock(n) ||
        ts.isModuleBlock(n) ||
        ts.isCaseBlock(n) ||
        ts.isForStatement(n) ||
        ts.isForInStatement(n) ||
        ts.isForOfStatement(n) ||
        ts.isCatchClause(n)
    );

  const isFnNode = (n: any): boolean =>
    Boolean(
      ts.isFunctionDeclaration(n) ||
        ts.isFunctionExpression(n) ||
        ts.isArrowFunction(n) ||
        ts.isMethodDeclaration(n)
    );

  const findNearestAncestor = (n: any, pred: (x: any) => boolean): any => {
    let cur = n.parent;
    while (cur) {
      if (pred(cur)) return cur;
      cur = cur.parent;
    }
    return sourceFile;
  };

  interface LexicalBinding {
    kind: 'param' | 'var' | 'catch';
    node: any;
    scopeStart: number;
    scopeEnd: number;
    declPos: number;
    isConst: boolean;
  }

  let enclosingFn: any = null;
  const bindings: LexicalBinding[] = [];

  walkAst(ts, sourceFile, (node) => {
    if (isFnNode(node)) {
      const start = node.getStart(sourceFile);
      const end = node.getEnd();
      if (callIdx >= start && callIdx <= end) {
        if (!enclosingFn || end - start < enclosingFn.getEnd() - enclosingFn.getStart(sourceFile)) {
          enclosingFn = node;
        }
        if (Array.isArray(node.parameters)) {
          for (const p of node.parameters) {
            if (ts.isIdentifier(p.name) && p.name.text === ident) {
              bindings.push({
                kind: 'param',
                node: p,
                scopeStart: start,
                scopeEnd: end,
                declPos: p.getStart(sourceFile),
                isConst: false
              });
            }
          }
        }
      }
    }

    if (
      ts.isCatchClause(node) &&
      node.variableDeclaration &&
      ts.isIdentifier(node.variableDeclaration.name) &&
      node.variableDeclaration.name.text === ident
    ) {
      const scopeStart = node.getStart(sourceFile);
      const scopeEnd = node.getEnd();
      if (callIdx >= scopeStart && callIdx <= scopeEnd) {
        bindings.push({
          kind: 'catch',
          node: node.variableDeclaration,
          scopeStart,
          scopeEnd,
          declPos: node.variableDeclaration.getStart(sourceFile),
          isConst: false
        });
      }
    }

    if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.name.text === ident
    ) {
      const declList = node.parent;
      const flags = declList && ts.isVariableDeclarationList(declList) ? declList.flags : 0;
      const isConst = (flags & ts.NodeFlags.Const) !== 0;
      const isBlockScoped = isConst || (flags & ts.NodeFlags.Let) !== 0;
      const scopeNode = isBlockScoped
        ? findNearestAncestor(node, isBlockScopeNode)
        : findNearestAncestor(node, (x) => isFnNode(x) || ts.isSourceFile(x));
      const scopeStart = scopeNode.getStart(sourceFile);
      const scopeEnd = scopeNode.getEnd();
      const declPos = node.getStart(sourceFile);
      if (callIdx >= scopeStart && callIdx <= scopeEnd && declPos < callIdx) {
        bindings.push({
          kind: 'var',
          node,
          scopeStart,
          scopeEnd,
          declPos,
          isConst
        });
      }
    }
  });

  if (bindings.length === 0) return false;

  // Pick the innermost enclosing lexical binding (smallest enclosing scope, tie-broken by latest declPos < callIdx).
  bindings.sort((a, b) => {
    const spanA = a.scopeEnd - a.scopeStart;
    const spanB = b.scopeEnd - b.scopeStart;
    if (spanA !== spanB) return spanA - spanB;
    return b.declPos - a.declPos;
  });
  const activeBinding = bindings[0]!;

  const isSafeTypeNode = (typeNode: any): boolean => {
    if (!typeNode) return false;
    if (
      typeNode.kind === ts.SyntaxKind.NumberKeyword ||
      typeNode.kind === ts.SyntaxKind.BigIntKeyword ||
      typeNode.kind === ts.SyntaxKind.BooleanKeyword
    ) {
      return true;
    }
    if (ts.isLiteralTypeNode(typeNode)) {
      const lit = typeNode.literal;
      if (ts.isNumericLiteral(lit)) return true;
      if (
        ts.isStringLiteral(lit) &&
        SAFE_STATIC_PATH_LITERAL_RE.test(lit.text) &&
        !lit.text.includes('..')
      ) {
        return true;
      }
    }
    if (ts.isUnionTypeNode(typeNode) && typeNode.types.length > 0) {
      return typeNode.types.every((t: any) => isSafeTypeNode(t));
    }
    return false;
  };

  if (activeBinding.kind === 'param' && isSafeTypeNode(activeBinding.node.type)) {
    return true;
  }

  if (activeBinding.kind === 'var' && activeBinding.node.initializer) {
    if (
      isSafeBindingInitializer(ts, sourceFile, activeBinding.node.initializer, activeBinding.isConst)
    ) {
      return true;
    }
  }

  // Otherwise require a direct in-place validation/assertion guard dominating `callIdx`
  // inside the active binding's scope (never pure encoders like `encodeURIComponent(id)` or unrelated calls).
  const guardRoot = enclosingFn ?? sourceFile;
  let guarded = false;
  walkAst(ts, guardRoot, (node) => {
    if (guarded) return 'stop';
    const nStart = node.getStart(sourceFile);
    if (nStart < activeBinding.scopeStart || nStart >= callIdx) return;

    if (ts.isExpressionStatement(node)) {
      const block = node.parent;
      if (block && callIdx >= block.getStart(sourceFile) && callIdx <= block.getEnd()) {
        if (isDirectThrowingGuardCall(ts, sourceFile, unwrapTsExprLocal(ts, node.expression), ident)) {
          guarded = true;
          return 'stop';
        }
      }
      return;
    }

    if (ts.isIfStatement(node)) {
      const thenStart = node.thenStatement.getStart(sourceFile);
      const thenEnd = node.thenStatement.getEnd();
      if (callIdx >= thenStart && callIdx <= thenEnd) {
        if (exprContainsGuardCall(ts, sourceFile, node.expression, ident, false)) {
          guarded = true;
          return 'stop';
        }
      } else if (
        node.elseStatement &&
        callIdx >= node.elseStatement.getStart(sourceFile) &&
        callIdx <= node.elseStatement.getEnd()
      ) {
        if (exprContainsGuardCall(ts, sourceFile, node.expression, ident, true)) {
          guarded = true;
          return 'stop';
        }
      } else if (callIdx > node.getEnd()) {
        const block = node.parent;
        if (
          block &&
          callIdx >= block.getStart(sourceFile) &&
          callIdx <= block.getEnd() &&
          statementAlwaysExits(ts, node.thenStatement) &&
          exprContainsGuardCall(ts, sourceFile, node.expression, ident, true)
        ) {
          guarded = true;
          return 'stop';
        }
      }
    }
  });
  return guarded;
}

function detectUnvalidatedUrlPathParamInterpolation(
  raw: string,
  normPath: string,
  getStripped: () => string
): { index: number; evidence: string } | null {
  if (!raw.includes('${') || !raw.includes('`')) return null;
  const code = getStripped();
  for (const re of [URL_PROP_PATH_INTERP_RE, OUTBOUND_CALL_PATH_INTERP_RE]) {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(code)) !== null) {
      const tpl = m[1] ?? '';
      if (!tpl.includes('/')) continue;
      if (/^\s*\$\{/.test(tpl)) continue;
      const slashIdx = tpl.indexOf('/');
      const afterPathStart = tpl.startsWith('http://') || tpl.startsWith('https://')
        ? tpl.indexOf('/', tpl.indexOf('://') + 3)
        : slashIdx;
      if (afterPathStart === -1) continue;
      const pathPart = tpl.slice(afterPathStart);
      if (!pathPart.includes('${')) continue;
      PATH_INTERP_IDENT_RE.lastIndex = 0;
      let im: RegExpExecArray | null;
      while ((im = PATH_INTERP_IDENT_RE.exec(pathPart)) !== null) {
        const ident = im[1] ?? '';
        if (!ident) continue;
        // Skip generic endpoint/route helper params immediately after host `/` with no trailing segment
        if (
          GENERIC_ENDPOINT_HELPER_PARAM_RE.test(ident) &&
          pathPart === `/\${${ident}}`
        ) {
          continue;
        }
        if (isParamValidatedOrSafe(code, m.index, ident)) continue;
        if (isSafeStaticOrValidatedPathIdent(code, normPath, m.index, ident)) continue;
        return { index: m.index, evidence: m[0].replace(/\s+/g, ' ').slice(0, 120) };
      }
    }
  }
  return null;
}

export const auditor: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcCrucible — Injection, SSRF, Redirect, Mass Assignment & Upload Auditor',
  description:
    'Detects interpolated raw SQL queries, unvalidated outbound fetch/axios URLs (SSRF), open redirects, ORM mass assignment, unsafe file uploads, path-prefix traversal, and JS/template sandbox escapes.',
  bugClasses: [
    'sql-raw-query-interpolation',
    'ssrf-unvalidated-fetch',
    'open-redirect-unvalidated',
    'mass-assignment-orm-write',
    'unsafe-file-upload-handling',
    'path-prefix-traversal',
    'js-template-sandbox-escape',
    'upload-decompression-bomb-uncapped',
    'archive-extract-path-escape',
    'unicode-confusable-safety-bypass',
    'missing-validation',
    ...jsSandboxTemplateChecks.bugClasses,
    ...fileParsingAndPrototypeChecks.bugClasses,
    ...symlinkAndUserinfoChecks.bugClasses,
    ...weldBenchPromotedChecks.bugClasses
  ],
  async run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;
    const arcV2 = ctx.appContext as Partial<ArcContextGraphV2> | undefined;
    const dbSchema = arcV2?.dbSchema ?? extractDbSchemaGraph(getProductionFiles(ctx));

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(normPath)) continue;
      const isPy = PY_EXT_RE.test(normPath);
      if (!CODE_EXT_RE.test(normPath) && !isPy) continue;

      const text = file.readText();
      if (!text) continue;
      checksEvaluated++;

      const cleanForArchive = isPy ? stripPyCommentsPreserveLines(text) : getStrippedCode(file);
      const decompMatch = DECOMPRESS_OR_IMAGE_RE.exec(cleanForArchive);
      const decompLocalWindow = decompMatch
        ? cleanForArchive.slice(
            Math.max(0, decompMatch.index - 320),
            Math.min(cleanForArchive.length, decompMatch.index + decompMatch[0].length + 200)
          )
        : '';
      if (
        decompMatch &&
        !isEphemeralVerificationScriptPath(normPath) &&
        UPLOAD_OR_REQ_CTX_RE.test(decompLocalWindow) &&
        !DECOMPRESS_CAP_GUARD_RE.test(cleanForArchive)
      ) {
        const line = findLineNumber(text, decompMatch.index);
        findings.push({
          id: `upload-decompression-bomb-uncapped-${normPath}-${line}`,
          auditorId: AUDITOR_ID,
          bugClass: 'upload-decompression-bomb-uncapped',
          severity: 'P0',
          title: `Uncapped upload decompression or image decode in ${normPath}`,
          detail:
            'Decompressing or decoding untrusted uploaded archives/images without an explicit uncompressed size or pixel cap allows a tiny crafted payload to exhaust server memory and crash the process (CWE-409).',
          evidence: decompMatch[0].trim(),
          filePath: normPath,
          line,
          recommendation:
            'Enforce strict uncompressed byte/pixel caps before decoding (e.g., zlib maxOutputLength, sharp limitInputPixels, Pillow MAX_IMAGE_PIXELS, or streaming byte counters).'
        });
      }

      const extractMatch = ARCHIVE_EXTRACT_RE.exec(cleanForArchive);
      if (extractMatch && !ARCHIVE_CONTAINMENT_GUARD_RE.test(cleanForArchive)) {
        const line = findLineNumber(text, extractMatch.index);
        findings.push({
          id: `archive-extract-path-escape-${normPath}-${line}`,
          auditorId: AUDITOR_ID,
          bugClass: 'archive-extract-path-escape',
          severity: 'P1',
          title: `Archive extraction lacks path containment guard in ${normPath}`,
          detail:
            'Extracting archive entries without validating resolved entry paths against the target directory enables Zip-Slip traversal or Windows drive-root overwrite outside the destination (CWE-22 / CWE-180).',
          evidence: extractMatch[0].trim(),
          filePath: normPath,
          line,
          recommendation:
            'Normalize and resolve every archive entry against the destination directory, reject absolute paths, Windows drive prefixes (C:/), ".." segments, and symlink escapes (e.g., preservePaths: false plus an explicit filter).'
        });
      }

      if (isPy) continue;

      const cleanCode = cleanForArchive;
      const sqlHit = detectSqlInterpolation(text, cleanCode);
      if (sqlHit) {
        findings.push({
          id: `sql-raw-query-interpolation-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'sql-raw-query-interpolation',
          severity: 'P0',
          title: `Raw SQL query interpolation in ${normPath}`,
          detail:
            'Interpolating or concatenating values directly into raw SQL queries enables SQL injection and full database compromise.',
          evidence: sqlHit.evidence,
          filePath: normPath,
          line: findLineNumber(text, sqlHit.index),
          recommendation:
            'Use parameterized queries (e.g., Prisma $queryRaw tagged templates, Drizzle sql tagged templates, or positional $1/? placeholders).'
        });
      }

      const importedSanitizers = getImportedSanitizersForFile(normPath, ctx.appContext);
      const ssrfHit = detectSsrf(text, normPath, importedSanitizers);
      if (ssrfHit) {
        findings.push({
          id: `ssrf-unvalidated-fetch-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'ssrf-unvalidated-fetch',
          severity: 'P0',
          title: `Unvalidated outbound URL passed to HTTP client in ${normPath}`,
          detail:
            'Passing caller-controlled URLs directly into fetch() or axios without an explicit host allowlist exposes internal services and cloud metadata endpoints (SSRF).',
          evidence: ssrfHit.evidence,
          filePath: normPath,
          line: ssrfHit.line ?? findLineNumber(text, ssrfHit.index),
          recommendation:
            'Parse with new URL(), enforce https:, reject private/loopback IPs, and check hostname against an explicit ALLOWED_HOSTS allowlist before fetching.'
        });
      } else {
        // GHSA CWE-441: Attestation or credential headers sent to a dynamic URL before host validation
        const strippedForCwe441 = getStrippedCode(file);
        if (
          CREDENTIAL_OR_ATTESTATION_HEADER_RE.test(strippedForCwe441) &&
          !HOST_VALIDATION_GUARD_RE.test(strippedForCwe441) &&
          !importedSanitizers.some((fn) => /Url|Host|Ssrf/i.test(fn))
        ) {
          OUTBOUND_HTTP_RE.lastIndex = 0;
          let om: RegExpExecArray | null;
          while ((om = OUTBOUND_HTTP_RE.exec(strippedForCwe441)) !== null) {
            const openIdx = om.index + om[0].length - 1;
            const win = extractCallWindow(strippedForCwe441, openIdx, 650);
            const args = splitTopLevelArgs(win);
            if (args.length === 0) continue;
            const firstArg = args[0]!.trim();
            let targetUrlExpr = firstArg;
            let optionsText = args.slice(1).join(', ');
            if (firstArg.startsWith('{')) {
              const urlPropMatch = /\burl\s*:\s*([^,\n}]+)/.exec(firstArg);
              if (!urlPropMatch?.[1]) continue;
              targetUrlExpr = urlPropMatch[1].trim();
              optionsText = firstArg;
            }
            if (!targetUrlExpr || !optionsText) continue;
            if (HARDCODED_URL_OR_RELATIVE_PREFIX_RE.test(targetUrlExpr)) continue;
            if (/process\.env\./.test(targetUrlExpr)) continue;
            // Skip plain identifiers bound to a hardcoded literal URL in the same file
            if (/^[A-Za-z_$][\w$]*$/.test(targetUrlExpr)) {
              const escIdent = targetUrlExpr.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
              const literalBindingRe = new RegExp(
                `\\b(?:const|let|var)\\s+${escIdent}\\s*=\\s*['"\`](?:https?:\\/\\/|\\/)`
              );
              if (literalBindingRe.test(strippedForCwe441)) continue;
            }
            if (
              DYNAMIC_REMOTE_URL_ARG_RE.test(targetUrlExpr) &&
              CREDENTIAL_OR_ATTESTATION_HEADER_RE.test(optionsText)
            ) {
              findings.push({
                id: `ssrf-credential-before-host-validation-${normPath}`,
                auditorId: AUDITOR_ID,
                bugClass: 'ssrf-unvalidated-fetch',
                severity: 'P0',
                title: `Attestation or credential header sent before host validation in ${normPath}`,
                detail:
                  'Attaching Authorization, API key, or attestation headers to an outbound HTTP request targeting a dynamic URL without prior host allowlist validation leaks credentials to attacker-controlled hosts (CWE-441).',
                evidence: `${om[0]}${win.slice(1)}`.replace(/\s+/g, ' ').slice(0, 130),
                filePath: normPath,
                line: findLineNumber(text, om.index),
                recommendation:
                  'Parse the target URL with new URL(), enforce https: and an explicit ALLOWED_HOSTS check, and block private/loopback IPs BEFORE attaching Authorization or attestation headers.'
              });
              break;
            }
          }
        }
      }

      const redirectHit = detectOpenRedirect(text, normPath, importedSanitizers);
      if (redirectHit) {
        findings.push({
          id: `open-redirect-unvalidated-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'open-redirect-unvalidated',
          severity: 'P1',
          title: `Unvalidated redirect target from request query in ${normPath}`,
          detail:
            'Redirecting directly to caller-supplied query parameters enables phishing redirects and OAuth token interception.',
          evidence: redirectHit.evidence,
          filePath: normPath,
          line: redirectHit.line ?? findLineNumber(text, redirectHit.index),
          recommendation:
            'Restrict redirects to verified relative paths (startsWith("/") && !startsWith("//")) or an explicit origin allowlist.'
        });
      }

      const massAssignHit = detectMassAssignment(text, normPath, dbSchema);
      if (massAssignHit) {
        findings.push({
          id: `mass-assignment-orm-write-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'mass-assignment-orm-write',
          severity: massAssignHit.touchesPrivilegedSchema ? 'P0' : 'P1',
          title: `Potential mass assignment in ORM write in ${normPath}`,
          detail:
            'Passing raw request body objects or permissive .passthrough()/z.any() payloads directly to ORM create/update/upsert/insert calls lets attackers overwrite privileged fields such as role, isAdmin, or billing plan.',
          evidence: massAssignHit.evidence,
          filePath: normPath,
          line: massAssignHit.line ?? findLineNumber(text, massAssignHit.index),
          recommendation:
            'Use a strict Zod .object({...}) allowlist (without .passthrough()) and explicitly pick only the writable fields before passing them to ORM mutation methods.'
        });
      }

      const uploadHit = detectUnsafeUpload(text);
      if (uploadHit) {
        findings.push({
          id: `unsafe-file-upload-handling-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'unsafe-file-upload-handling',
          severity: 'P1',
          title: `Unsafe file upload handling in ${normPath}`,
          detail: uploadHit.reason,
          evidence: uploadHit.evidence,
          filePath: normPath,
          line: findLineNumber(text, uploadHit.index),
          recommendation:
            'Enforce strict file size limits, magic-byte validation, and serve untrusted downloads with Content-Disposition: attachment (or sandbox CSP + nosniff).'
        });
      }

      const pathTraversalHit = detectPathPrefixTraversal(text);
      if (pathTraversalHit) {
        findings.push({
          id: `path-prefix-traversal-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'path-prefix-traversal',
          severity: 'P0',
          title: `Path prefix traversal guard missing trailing separator in ${normPath}`,
          detail:
            'Checking resolved.startsWith(baseDir) without a trailing path.sep allows sibling-directory bypasses (e.g., /app/data-secret matches /app/data).',
          evidence: pathTraversalHit.evidence,
          filePath: normPath,
          line: findLineNumber(text, pathTraversalHit.index),
          recommendation:
            'Append path.sep (resolved.startsWith(baseDir + path.sep) || resolved === baseDir) or verify path.relative(baseDir, resolved) does not start with "..".'
        });
      }

      const sandboxHit = detectJsTemplateSandboxEscape(text, () => getStrippedCode(file));
      if (sandboxHit) {
        findings.push({
          id: `js-template-sandbox-escape-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'js-template-sandbox-escape',
          severity: 'P0',
          title: `JS / template sandbox escape risk in ${normPath}`,
          detail: sandboxHit.reason,
          evidence: sandboxHit.evidence,
          filePath: normPath,
          line: findLineNumber(text, sandboxHit.index),
          recommendation:
            'Remove vm2 and avoid passing untrusted input to new Function, node:vm, or server template compilers. Use a logic-less template or isolated WebAssembly/OS sandbox.'
        });
      }

      if (!isPy) {
        const unicodeHit = detectUnicodeConfusableSafetyBypass(text, () => getStrippedCode(file));
        if (unicodeHit) {
          findings.push({
            id: `unicode-confusable-safety-bypass-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: 'unicode-confusable-safety-bypass',
            severity: 'P1',
            title: `Safety regex check lacks Unicode normalization / invisible-character stripping in ${normPath}`,
            detail:
              'Running ASCII-only safety, blocklist, or moderation regexes without NFKC/NFKD normalization or invisible-character stripping (ZWSP, BOM, Unicode Tag chars) lets confusable payloads bypass checks.',
            evidence: unicodeHit.evidence,
            filePath: normPath,
            line: findLineNumber(text, unicodeHit.index),
            recommendation:
              'Normalize user text with .normalize("NFKC") and strip invisible format characters (/\\p{Cf}|[\\u200B-\\u200D\\uFEFF]/gu) before evaluating safety or blocklist regexes.'
          });
        }

        const missingValHit = detectUnvalidatedUrlPathParamInterpolation(text, normPath, () => getStrippedCode(file));
        if (missingValHit) {
          findings.push({
            id: `missing-validation-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: 'missing-validation',
            severity: 'P2',
            title: `Unvalidated path parameter interpolated into outbound request URL in ${normPath}`,
            detail:
              'Interpolating a dynamic identifier directly into an outbound HTTP URL path segment without format validation or encodeURIComponent() permits path traversal or request-target manipulation.',
            evidence: missingValHit.evidence,
            filePath: normPath,
            line: findLineNumber(text, missingValHit.index),
            recommendation:
              'Validate the identifier against a strict allowlist pattern (e.g. UUID or /^[A-Za-z0-9_-]+$/) and wrap it with encodeURIComponent() before interpolating into outbound request URLs.'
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
    const sandboxOut = await jsSandboxTemplateChecks.run(ctx);
    const parseOut = await fileParsingAndPrototypeChecks.run(ctx);
    const symlinkUserinfoOut = await symlinkAndUserinfoChecks.run(ctx);
    const weldBenchPromotedOut = await weldBenchPromotedChecks.run(ctx);
    return mergeRepoAuditorOutputs(AUDITOR_ID, [
      {
        output: hostOut,
        bugClasses: [
          'sql-raw-query-interpolation',
          'ssrf-unvalidated-fetch',
          'open-redirect-unvalidated',
          'mass-assignment-orm-write',
          'unsafe-file-upload-handling',
          'path-prefix-traversal',
          'js-template-sandbox-escape',
          'upload-decompression-bomb-uncapped',
          'archive-extract-path-escape',
          'unicode-confusable-safety-bypass',
          'missing-validation'
        ]
      },
      { output: sandboxOut, bugClasses: jsSandboxTemplateChecks.bugClasses },
      { output: parseOut, bugClasses: fileParsingAndPrototypeChecks.bugClasses },
      { output: symlinkUserinfoOut, bugClasses: symlinkAndUserinfoChecks.bugClasses },
      { output: weldBenchPromotedOut, bugClasses: weldBenchPromotedChecks.bugClasses }
    ]);
  }
};
