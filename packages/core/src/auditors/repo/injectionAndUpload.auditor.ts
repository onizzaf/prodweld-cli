import { findTaintedSinkCalls, parseSourceFile } from '../../analysis/astHelper.js';
import { extractDbSchemaGraph } from '../../analysis/schemaExtractor.js';
import { getImportedSanitizersForFile } from '../../runner/appContextGraph.js';
import type { ArcContextGraphV2, AuditFinding, DbSchemaGraph, ProdWeldRepoAuditor } from '../../types.js';
import { stripJsCommentsPreserveLines } from './lexingHelpers.js';

const AUDITOR_ID = 'injection-and-upload';
const CODE_EXT_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;
const SKIP_PATH_RE = /(?:^|\/)node_modules\/|\.(?:test|spec)\.[^/]+$|\.auditor\.ts$/i;

// 1. SQL raw query interpolation
const PRISMA_UNSAFE_RAW_RE = /\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(/g;
const DRIZZLE_SQL_RAW_RE = /\bsql\.raw\s*\(/g;
const RAW_SQL_TEMPLATE_CALL_RE =
  /\.(?:query|execute|raw)\s*\(\s*`\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{/gi;
const TEMPLATE_INTERP_RE = /`[^`]*\$\{/;
const STRING_CONCAT_RE = /['"`]\s*\+|\+\s*['"`]/;

// 2. SSRF unvalidated fetch / axios
const OUTBOUND_HTTP_RE = /(?<![.\w$])(?:fetch|axios(?:\.(?:get|post|put|patch|delete|head|request))?)\s*\(/g;
const UNTRUSTED_URL_SOURCE_RE =
  /\breq\.(?:body|query|params)\.[a-zA-Z0-9_$.]+|\bsearchParams\.get\s*\(\s*['"][^'"]+['"]\s*\)/;
const AXIOS_CONFIG_URL_UNTRUSTED_RE =
  /\burl\s*:\s*[^,\n}]*(?:\breq\.(?:body|query|params)\.[a-zA-Z0-9_$.]+|\bsearchParams\.get\s*\()/;
const HAS_SSRF_ALLOWLIST_RE =
  /\b(?:ALLOWED_HOSTS|ALLOW_HOSTS|HOST_ALLOWLIST|ALLOWED_DOMAINS|ALLOWED_ORIGINS|allowlist|allowList|allowedHosts|allowedDomains|allowedOrigins|isAllowedHost|isAllowedUrl|isSafeUrl|validateOutboundUrl|validateTargetUrl)\b/i;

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
const UPLOAD_LIMIT_RE =
  /\b(?:limits|fileSize|maxFileSize|maxSize|MAX_FILE_SIZE|MAX_UPLOAD_BYTES|sizeLimit)\b/i;
const UPLOAD_SIZE_CHECK_RE = /\.size\s*(?:>|>=|<|<=|===|!==)/;
const RISKY_SVG_HTML_RE = /(?:image\/svg\+xml|\.svg\b|text\/html|\.html\b)/i;
const RISKY_SVG_ONLY_RE = /(?:image\/svg\+xml|\.svg\b)/i;
const CONTENT_DISPOSITION_ATTACHMENT_RE = /Content-Disposition['"]?\s*[:=,]\s*['"`][^'"`]*attachment/i;
const RESPONSE_SEND_RE =
  /\b(?:res\.send|res\.end|sendFile|createReadStream|readFile|new\s+Response|setHeader|headers\.set)\b/;
const SERVE_UPLOAD_CONTEXT_RE =
  /\b(?:req\.file|req\.files|formData|uploaded|upload|multer|formidable|storageKey|bucket)\b/i;

// 6. Path prefix traversal (CWE-22): resolve/join + startsWith(base) without trailing path.sep
const PATH_STARTS_WITH_RE = /([A-Za-z_$][\w$.]*)\.startsWith\s*\(\s*([A-Za-z_$][\w$.]*)\s*\)/g;
const PATH_RESOLVE_OR_JOIN_RE = /\bpath\.(?:resolve|join|normalize)\s*\(|(?<![.\w$])(?:resolve|join)\s*\([^)\n]*(?:__dirname|process\.cwd|dir|root|base|folder|dest|upload|storage|path)/i;
const PATH_BINDING_HELPER_RE = /\b(?:path\.(?:resolve|join|normalize)|fs\.(?:realpathSync|promises\.realpath)|realpathSync|realpath)\s*\(/;
const PATH_SEP_GUARD_RE =
  /path\.sep|\+\s*['"`][\\/]['"`]|endsWith\s*\(\s*['"`][\\/]['"`]\s*\)|\bpath\.relative\s*\(/;
const NON_FS_PREFIX_IDENT_RE =
  /(?:answer|expected|actual|student|oracle|grade|grading|prompt|label|text|title|heading|message|token|word|digit|fraction|decimal|equation|expr|formula|query|hash|route|origin|host|url|href|slug|className|selector|color|hex|currency|unit|locale|lang|substr|prefix|pattern|choice|option|problem|step)/i;
const EXPLICIT_FS_IDENT_RE =
  /(?:dir|folder|path|file|dest|upload|storage|workspace|repo|sandbox|outDir|rootDir|baseDir|safeDir|safeRoot|resolved|candidatePath|targetPath|fullPath)/i;

// 7. Raw node:http base64 upload extension-only check & inline serving without sandbox CSP/nosniff
const BASE64_UPLOAD_RE = /Buffer\.from\s*\([^)]*,\s*['"]base64['"]\s*\)/;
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

  const tplMatch = findFirstNonCommentMatch(text, RAW_SQL_TEMPLATE_CALL_RE);
  if (tplMatch) {
    return { index: tplMatch.index, evidence: tplMatch[0].slice(0, 140) };
  }

  return null;
}

function extractEnclosingFunctionSnippet(text: string, filePath: string, targetLine: number): string {
  const parsed = parseSourceFile(filePath, text);
  if (!parsed) return '';
  const { ts, sourceFile } = parsed;
  let bestText = '';
  let bestSpan = Infinity;

  const visit = (node: any): void => {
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
    ts.forEachChild(node, visit);
  };
  visit(sourceFile);
  return bestText;
}

function detectSsrf(
  text: string,
  filePath = 'module.ts',
  extraSanitizers?: readonly string[]
): { index: number; evidence: string; line?: number } | null {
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

const REDIRECT_ALLOWLIST_RE = /\b(?:ALLOWED(?:_REDIRECTS|_PATHS|_ORIGINS|_URLS)?\.has|isAllowedRedirect|validateRedirect|safeRedirect)\s*\(/i;

function detectOpenRedirect(
  text: string,
  filePath = 'module.ts',
  extraSanitizers?: readonly string[]
): { index: number; evidence: string; line?: number } | null {
  if (REDIRECT_ALLOWLIST_RE.test(text)) return null;
  const redirectSanitizers = (extraSanitizers ?? []).filter((fn) => /Redirect|Url|Origin|Host/i.test(fn));
  if (redirectSanitizers.length > 0 && new RegExp(`\\b(?:${redirectSanitizers.join('|')})\\s*\\(`).test(text)) {
    return null;
  }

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
    );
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
  const parsed = parseSourceFile(filePath, text);
  if (!parsed) return null;
  const { ts, sourceFile } = parsed;

  const permissiveSchemaNames = new Set<string>();
  const permissiveVars = new Map<string, string>();

  const collect = (node: any): void => {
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
    ts.forEachChild(node, collect);
  };
  collect(sourceFile);

  if (permissiveVars.size === 0) return null;

  let astHit: { index: number; line: number; evidence: string; touchesPrivilegedSchema: boolean } | null = null;
  const visitCalls = (node: any): void => {
    if (astHit) return;
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
      const method = node.expression.name.text;
      if (/^(?:create|update|upsert|insert|set|values)$/.test(method)) {
        const callText = node.getText(sourceFile);
        for (const [varName, origin] of permissiveVars.entries()) {
          const esc = varName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          const directSpreadOrDataRe = new RegExp(
            `(?:\\bdata\\s*:\\s*(?:${esc}|\\{\\s*\\.\\.\\.\\s*${esc})|\\.(?:set|values|update|insert)\\s*\\(\\s*(?:${esc}|\\{\\s*\\.\\.\\.\\s*${esc})\\s*\\))`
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
            return;
          }
        }
      }
    }
    ts.forEachChild(node, visitCalls);
  };
  visitCalls(sourceFile);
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
  if (!PATH_RESOLVE_OR_JOIN_RE.test(text) && !PATH_BINDING_HELPER_RE.test(text)) return null;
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
      isVarPathBoundInFile(text, receiverExpr) ||
      isVarPathBoundInFile(text, baseExpr);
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

function detectUnsafeUpload(text: string): { index: number; evidence: string; reason: string } | null {
  const b64Match = findFirstNonCommentMatch(text, new RegExp(BASE64_UPLOAD_RE.source, 'g'));
  if (
    b64Match &&
    EXTNAME_ONLY_RE.test(text) &&
    !MAGIC_BYTE_CHECK_RE.test(text) &&
    /(?:file|upload|avatar|image|attachment|document|blob|filename)/i.test(text)
  ) {
    return {
      index: b64Match.index,
      evidence: b64Match[0].slice(0, 120),
      reason: 'Base64/Buffer upload validates only path.extname() without inspecting file magic bytes.'
    };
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
    const hasLimit = UPLOAD_LIMIT_RE.test(text) || UPLOAD_SIZE_CHECK_RE.test(text);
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

function detectJsTemplateSandboxEscape(source: string): { index: number; evidence: string; reason: string } | null {
  const clean = stripJsCommentsPreserveLines(source);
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
    'js-template-sandbox-escape'
  ],
  run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;
    const arcV2 = ctx.appContext as Partial<ArcContextGraphV2> | undefined;
    const dbSchema = arcV2?.dbSchema ?? extractDbSchemaGraph(ctx.files);

    for (const file of ctx.files) {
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

      const sandboxHit = detectJsTemplateSandboxEscape(text);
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
    return {
      status: hasFail ? 'FAIL' : 'PASS',
      checksEvaluated: Math.max(checksEvaluated, 1),
      findings
    };
  }
};
