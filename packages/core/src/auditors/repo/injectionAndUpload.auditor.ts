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
import { getStrippedCode, stripJsCommentsPreserveLines } from './lexingHelpers.js';
import { mergeRepoAuditorOutputs } from './mergedAuditorHelper.js';
import { getProductionFiles } from '../../runner/posixPathUtils.js';

const AUDITOR_ID = 'injection-and-upload';
const CODE_EXT_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;
const SKIP_PATH_RE = /(?:^|\/)node_modules\/|\.(?:test|spec)\.[^/]+$|\.auditor\.ts$/i;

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
function findRawSqlTemplateCall(text: string): { index: number; evidence: string } | null {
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

function detectSqlInterpolation(text: string): { index: number; evidence: string } | null {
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

  const tplHit = findRawSqlTemplateCall(text);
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
    // Second/third args to fetch(url, init) or axios.post(url, data, config) are body/init payloads, not the target URL,
    // when the first argument is a static string literal.
    if ((hit.argIndex ?? 0) > 0 && /^(?:fetch|axios\.(?:get|post|put|patch|delete))$/.test(hit.callee)) {
      const openIdx = hit.text.indexOf('(');
      const args = openIdx >= 0 ? splitTopLevelArgs(hit.text.slice(openIdx)) : [];
      const first = (args[0] ?? '').trim();
      if (/^['"`][^$`]*['"`]$/.test(first)) {
        return false;
      }
    }
    const fnSnippet = extractEnclosingFunctionSnippet(text, filePath, hit.line);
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
    ...jsSandboxTemplateChecks.bugClasses,
    ...fileParsingAndPrototypeChecks.bugClasses,
    ...symlinkAndUserinfoChecks.bugClasses
  ],
  async run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;
    const arcV2 = ctx.appContext as Partial<ArcContextGraphV2> | undefined;
    const dbSchema = arcV2?.dbSchema ?? extractDbSchemaGraph(getProductionFiles(ctx));

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(normPath)) continue;
      if (!CODE_EXT_RE.test(normPath)) continue;

      const text = file.readText();
      if (!text) continue;
      checksEvaluated++;

      const sqlHit = detectSqlInterpolation(text);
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
          'js-template-sandbox-escape'
        ]
      },
      { output: sandboxOut, bugClasses: jsSandboxTemplateChecks.bugClasses },
      { output: parseOut, bugClasses: fileParsingAndPrototypeChecks.bugClasses },
      { output: symlinkUserinfoOut, bugClasses: symlinkAndUserinfoChecks.bugClasses }
    ]);
  }
};
