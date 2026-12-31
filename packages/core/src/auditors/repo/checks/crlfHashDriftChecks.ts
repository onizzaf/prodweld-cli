import type { AuditFinding, ProdWeldRepoAuditor } from '../../../types.js';
import {
  extractDelimitedWindow,
  extractEnclosingScope,
  findLineNumber,
  splitTopLevelArgs,
  getStrippedCode
} from '../lexingHelpers.js';

const AUDITOR_ID = 'crlf-hash-drift';

const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|\.git|dist|out|coverage|fixtures|\.next|playwright-report|test-results)\//i;
const EXCLUDE_FILE_RE = /\.auditor\.[a-z]+$|\.md$/i;
const CODE_FILE_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;

const NON_MANIFEST_DEV_HELPER_PATH_RE =
  /(?:^|\/)(?:scripts\/(?:testing|test|coverage)\/|testing\/|test-?utils\/)|(?:^|\/)[^/]*coverage[^/]*\.[cm]?[jt]sx?$/i;
const MANIFEST_OR_RELEASE_HASHER_PATH_RE =
  /(?:manifest|lock|sync|cache|release|gate|publish|checksum|integrity|sri|audit|verify)/i;

function isNonManifestDevHelperPath(normPath: string): boolean {
  if (MANIFEST_OR_RELEASE_HASHER_PATH_RE.test(normPath)) return false;
  return NON_MANIFEST_DEV_HELPER_PATH_RE.test(normPath);
}

const CREATE_HASH_RE = /\bcreateHash\s*\(/g;
const UTF8_READ_CALL_RE = /\b(?:(?:fs|fsPromises|promises|fsp)\s*\.\s*)?(readFileSync|readFile|readUtf8)\s*\(/g;
const UTF8_ENCODING_ARG_RE = /^['"`]utf-?8['"`]$/i;
const UTF8_ENCODING_OPT_RE = /\bencoding\s*:\s*['"`]utf-?8['"`]/i;
const CRLF_NORMALIZE_RE =
  /\.replace\s*\(\s*\/(?:\\r\??\\n|\\r\\n\|\\r|\\r\\n\|\\n\|\\r)\/[gimsuy]*\s*,\s*['"`]\\n['"`]\s*\)|\.replaceAll\s*\(\s*['"`]\\r\\n['"`]\s*,\s*['"`]\\n['"`]\s*\)|\.split\s*\(\s*(?:\/\\r\??\\n\/[gimsuy]*|['"`]\\r\\n['"`])\s*\)/;

function computeStringSpans(source: string): Array<[number, number]> {
  const spans: Array<[number, number]> = [];
  let i = 0;
  let quote: "'" | '"' | null = null;
  let strStart = -1;
  let inTemplateText = false;
  let tmplStart = -1;
  const templateBraceDepths: number[] = [];

  while (i < source.length) {
    const ch = source[i]!;
    const next = source[i + 1];

    if (quote) {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === quote) {
        spans.push([strStart, i + 1]);
        quote = null;
        strStart = -1;
      }
      i++;
      continue;
    }

    if (inTemplateText) {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === '`') {
        spans.push([tmplStart, i + 1]);
        inTemplateText = false;
        tmplStart = -1;
        i++;
        continue;
      }
      if (ch === '$' && next === '{') {
        spans.push([tmplStart, i]);
        templateBraceDepths.push(0);
        inTemplateText = false;
        tmplStart = -1;
        i += 2;
        continue;
      }
      i++;
      continue;
    }

    if (ch === "'" || ch === '"') {
      quote = ch;
      strStart = i;
      i++;
      continue;
    }

    if (ch === '`') {
      inTemplateText = true;
      tmplStart = i;
      i++;
      continue;
    }

    if (templateBraceDepths.length > 0) {
      if (ch === '{') {
        templateBraceDepths[templateBraceDepths.length - 1]!++;
      } else if (ch === '}') {
        const top = templateBraceDepths[templateBraceDepths.length - 1]!;
        if (top === 0) {
          templateBraceDepths.pop();
          inTemplateText = true;
          tmplStart = i + 1;
        } else {
          templateBraceDepths[templateBraceDepths.length - 1] = top - 1;
        }
      }
    }

    i++;
  }

  return spans;
}

function isInsideStringSpan(spans: ReadonlyArray<[number, number]>, idx: number): boolean {
  let lo = 0;
  let hi = spans.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const [start, end] = spans[mid]!;
    if (idx < start) {
      hi = mid - 1;
    } else if (idx >= end) {
      lo = mid + 1;
    } else {
      return true;
    }
  }
  return false;
}

function isUtf8ReadCall(fnName: string, callWindow: string): boolean {
  if (fnName === 'readUtf8') return true;
  const args = splitTopLevelArgs(callWindow);
  if (args.length < 2) return false;
  const encArg = args[1]!.trim();
  return UTF8_ENCODING_ARG_RE.test(encArg) || UTF8_ENCODING_OPT_RE.test(encArg);
}

interface UnnormalizedReadHit {
  index: number;
  snippet: string;
}

function extractImmediateChainSuffix(segment: string, startIdx: number): string {
  let i = startIdx;
  while (i < segment.length && /\s/.test(segment[i]!)) i++;
  if (segment[i] !== '.') return '';
  let end = i;
  while (i < segment.length) {
    while (i < segment.length && /\s/.test(segment[i]!)) i++;
    if (segment[i] !== '.') break;
    i++;
    while (i < segment.length && /[A-Za-z0-9_$]/.test(segment[i]!)) i++;
    while (i < segment.length && /\s/.test(segment[i]!)) i++;
    if (segment[i] === '(') {
      const win = extractDelimitedWindow(segment, i, '(', ')', 400);
      i += win.length;
      end = i;
    } else {
      end = i;
    }
  }
  return segment.slice(startIdx, end);
}

function findUnnormalizedUtf8Reads(
  segment: string,
  normalizedHelpers: ReadonlySet<string>,
  unnormalizedHelpers: ReadonlySet<string>,
  stringSpans?: ReadonlyArray<[number, number]>
): UnnormalizedReadHit[] {
  const hits: UnnormalizedReadHit[] = [];
  const spans = stringSpans ?? computeStringSpans(segment);
  const re = new RegExp(UTF8_READ_CALL_RE.source, 'g');
  let m: RegExpExecArray | null;

  while ((m = re.exec(segment)) !== null) {
    if (isInsideStringSpan(spans, m.index)) continue;
    const fnName = m[1]!;
    if (fnName === 'readUtf8' && normalizedHelpers.has('readUtf8')) continue;
    const openParenIdx = segment.indexOf('(', m.index);
    if (openParenIdx < 0) continue;
    const callWindow = extractDelimitedWindow(segment, openParenIdx, '(', ')', 500);
    if (!isUtf8ReadCall(fnName, callWindow)) continue;

    // Check immediate chained normalization: readFileSync(..., 'utf8').replace(/\r\n/g, '\n')
    const afterCall = extractImmediateChainSuffix(segment, openParenIdx + callWindow.length);
    if (CRLF_NORMALIZE_RE.test(afterCall)) continue;

    hits.push({
      index: m.index,
      snippet: segment.slice(m.index, openParenIdx + callWindow.length).replace(/\s+/g, ' ').trim()
    });
  }

  for (const helperName of unnormalizedHelpers) {
    const helperRe = new RegExp(`\\b${helperName}\\s*\\(`, 'g');
    let hm: RegExpExecArray | null;
    while ((hm = helperRe.exec(segment)) !== null) {
      if (isInsideStringSpan(spans, hm.index)) continue;
      const openParenIdx = segment.indexOf('(', hm.index);
      const callWindow = extractDelimitedWindow(segment, openParenIdx, '(', ')', 300);
      const afterCall = extractImmediateChainSuffix(segment, openParenIdx + callWindow.length);
      if (CRLF_NORMALIZE_RE.test(afterCall)) continue;
      hits.push({
        index: hm.index,
        snippet: segment.slice(hm.index, openParenIdx + callWindow.length).replace(/\s+/g, ' ').trim()
      });
    }
  }

  return hits;
}

interface HelperClassification {
  normalizedReadHelpers: Set<string>;
  unnormalizedReadHelpers: Set<string>;
  normalizedHashHelpers: Set<string>;
  unnormalizedHashHelpers: Set<string>;
}

function stripJsonParseCalls(source: string): string {
  const re = /\bJSON\s*\.\s*parse\s*\(/g;
  let result = '';
  let lastIdx = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(source)) !== null) {
    const openParenIdx = source.indexOf('(', m.index);
    if (openParenIdx < 0) continue;
    const callWindow = extractDelimitedWindow(source, openParenIdx, '(', ')', 1200);
    result += source.slice(lastIdx, m.index) + '""';
    lastIdx = openParenIdx + callWindow.length;
    re.lastIndex = lastIdx;
  }
  result += source.slice(lastIdx);
  return result;
}

function classifyFileHelpers(
  stripped: string,
  spans: ReadonlyArray<[number, number]>
): HelperClassification {
  const normalizedReadHelpers = new Set<string>();
  const unnormalizedReadHelpers = new Set<string>();
  const normalizedHashHelpers = new Set<string>();
  const unnormalizedHashHelpers = new Set<string>();

  const fnDeclRe =
    /(?:^|\n)\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(([^)]*)\)[^{]*\{/g;
  const arrowDeclRe =
    /(?:^|\n)\s*(?:export\s+)?const\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s+)?\(([^)]*)\)(?:\s*:\s*[^=]+)?\s*=>\s*\{/g;

  const inspectHelper = (name: string, params: string, body: string): void => {
    if (/\b(?:readFileSync|readFile)\b/.test(body)) {
      const reads = findUnnormalizedUtf8Reads(stripJsonParseCalls(body), new Set(), new Set());
      if (CRLF_NORMALIZE_RE.test(body)) {
        normalizedReadHelpers.add(name);
      } else if (reads.length > 0) {
        unnormalizedReadHelpers.add(name);
      }
    }

    if (/\bcreateHash\s*\(/.test(body) && /\.update\s*\(/.test(body)) {
      if (/\b(?:Buffer|Uint8Array)\b/.test(params)) return;
      if (CRLF_NORMALIZE_RE.test(body)) {
        normalizedHashHelpers.add(name);
      } else {
        unnormalizedHashHelpers.add(name);
      }
    }
  };

  for (const re of [fnDeclRe, arrowDeclRe]) {
    let m: RegExpExecArray | null;
    while ((m = re.exec(stripped)) !== null) {
      if (isInsideStringSpan(spans, m.index)) continue;
      const name = m[1]!;
      const params = m[2] ?? '';
      const openBraceIdx = stripped.indexOf('{', m.index);
      if (openBraceIdx < 0) continue;
      const body = extractDelimitedWindow(stripped, openBraceIdx, '{', '}', 4000);
      inspectHelper(name, params, body);
    }
  }

  return {
    normalizedReadHelpers,
    unnormalizedReadHelpers,
    normalizedHashHelpers,
    unnormalizedHashHelpers
  };
}

function extractInitializerExpr(segment: string, eqAfterIdx: number): string {
  let depthParen = 0;
  let depthBracket = 0;
  let depthBrace = 0;
  let quote: "'" | '"' | null = null;
  let inTemplate = false;
  let i = eqAfterIdx;
  const limit = Math.min(segment.length, eqAfterIdx + 1200);

  while (i < limit) {
    const ch = segment[i]!;
    if (quote) {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === quote) quote = null;
      i++;
      continue;
    }
    if (inTemplate) {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === '`') inTemplate = false;
      i++;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      i++;
      continue;
    }
    if (ch === '`') {
      inTemplate = true;
      i++;
      continue;
    }
    if (ch === '(') depthParen++;
    else if (ch === ')') depthParen = Math.max(0, depthParen - 1);
    else if (ch === '[') depthBracket++;
    else if (ch === ']') depthBracket = Math.max(0, depthBracket - 1);
    else if (ch === '{') depthBrace++;
    else if (ch === '}') depthBrace = Math.max(0, depthBrace - 1);
    else if (depthParen === 0 && depthBracket === 0 && depthBrace === 0) {
      if (ch === ';') break;
      if (ch === '\n') {
        // ASI boundary unless next non-space token is `.` (chained call) or binary continuation
        const rest = segment.slice(i + 1).trimStart();
        if (rest && !rest.startsWith('.')) {
          break;
        }
      }
    }
    i++;
  }
  return segment.slice(eqAfterIdx, i).trim();
}

function collectRawReadVariables(
  segment: string,
  normalizedReadHelpers: ReadonlySet<string>,
  unnormalizedReadHelpers: ReadonlySet<string>,
  spans?: ReadonlyArray<[number, number]>
): Map<string, string> {
  const rawVars = new Map<string, string>();
  const localSpans = spans ?? computeStringSpans(segment);
  const declRe = /(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*:\s*[^=]+)?\s*=\s*/g;
  let m: RegExpExecArray | null;

  while ((m = declRe.exec(segment)) !== null) {
    if (isInsideStringSpan(localSpans, m.index)) continue;
    const varName = m[1]!;
    const initExpr = extractInitializerExpr(segment, m.index + m[0].length);
    if (!initExpr || /\bJSON\.parse\s*\(/.test(initExpr)) continue;

    if (CRLF_NORMALIZE_RE.test(initExpr)) {
      rawVars.delete(varName);
      continue;
    }

    const directReads = findUnnormalizedUtf8Reads(
      initExpr,
      normalizedReadHelpers,
      unnormalizedReadHelpers
    );
    if (directReads.length > 0) {
      rawVars.set(varName, directReads[0]!.snippet);
      continue;
    }

    // Propagate derived variables like `const body = raw.trim()` or `` `${rel}:${raw}` ``
    for (const [prevVar, prevSnippet] of rawVars.entries()) {
      if (new RegExp(`\\b${prevVar}\\b`).test(initExpr)) {
        rawVars.set(varName, prevSnippet);
        break;
      }
    }
  }

  // Handle reassignments like `raw = raw.replace(/\r\n/g, '\n');`
  const assignRe = /(?:^|[;\n])\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*/g;
  while ((m = assignRe.exec(segment)) !== null) {
    if (isInsideStringSpan(localSpans, m.index)) continue;
    const varName = m[1]!;
    const rhs = extractInitializerExpr(segment, m.index + m[0].length);
    if (rawVars.has(varName) && CRLF_NORMALIZE_RE.test(rhs)) {
      rawVars.delete(varName);
    }
  }

  return rawVars;
}

function expressionUsesNormalizedTransform(expr: string, rawVars: ReadonlyMap<string, string>): boolean {
  if (CRLF_NORMALIZE_RE.test(expr)) return true;
  if (/\bJSON\.parse\s*\(/.test(expr)) return true;
  for (const varName of rawVars.keys()) {
    if (new RegExp(`\\b${varName}\\s*\\.\\s*(?:replace|replaceAll|split)\\s*\\(`).test(expr)) {
      if (CRLF_NORMALIZE_RE.test(expr)) return true;
    }
  }
  return false;
}

export const crlfHashDriftChecks: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcLinefeed — Cross-OS CRLF/LF Hash Determinism Auditor',
  description:
    'Detects UTF-8 file reads passed into crypto.createHash(...).update(...) without normalizing CRLF (\\r\\n) to LF (\\n), preventing Windows vs Linux manifest hash drift.',
  bugClasses: ['crlf-lf-manifest-hash-drift'],
  run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    for (const file of ctx.files) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(normPath) || EXCLUDE_FILE_RE.test(normPath) || !CODE_FILE_RE.test(normPath)) {
        continue;
      }

      const text = file.readText();
      if (!text || !text.includes('createHash')) continue;

      const stripped = getStrippedCode(file);
      const spans = computeStringSpans(stripped);

      const createHashIndices: number[] = [];
      const hashRe = new RegExp(CREATE_HASH_RE.source, 'g');
      let hm: RegExpExecArray | null;
      while ((hm = hashRe.exec(stripped)) !== null) {
        if (!isInsideStringSpan(spans, hm.index)) {
          createHashIndices.push(hm.index);
        }
      }

      if (createHashIndices.length === 0) continue;
      checksEvaluated++;

      const helpers = classifyFileHelpers(stripped, spans);
      const fileRawVars = collectRawReadVariables(
        stripped,
        helpers.normalizedReadHelpers,
        helpers.unnormalizedReadHelpers,
        spans
      );
      const seenLines = new Set<number>();

      const recordFinding = (idx: number, evidenceText: string): void => {
        const line = findLineNumber(text, idx);
        if (seenLines.has(line)) return;
        seenLines.add(line);
        const isDevHelper = isNonManifestDevHelperPath(normPath);
        findings.push({
          id: `crlf-hash-drift-${normPath}-${line}`,
          auditorId: AUDITOR_ID,
          bugClass: 'crlf-lf-manifest-hash-drift',
          severity: isDevHelper ? 'P2' : 'P1',
          title: `Unnormalized UTF-8 file read hashed in ${normPath} (CRLF/LF drift risk)`,
          detail:
            'Passing raw UTF-8 readFileSync/readFile text into createHash(...).update(...) without normalizing \\r\\n to \\n produces different SHA digests on Windows CRLF vs Linux LF checkouts.',
          evidence: `${evidenceText.slice(0, 140)} (line ${line})`,
          filePath: normPath,
          line,
          recommendation:
            "Normalize line endings with `.replace(/\\r\\n/g, '\\n')` before hashing UTF-8 text, or hash raw binary bytes intentionally if binary parity is expected."
        });
      };

      // 1. Inspect every createHash(...) scope in the file
      for (const hashIdx of createHashIndices) {
        let scope = extractEnclosingScope(stripped, hashIdx, 1800, 1800);
        // If top-level statement didn't include multi-statement context, use a broader top-level window
        if (!scope.includes('.update(')) {
          const winStart = Math.max(0, hashIdx - 2000);
          const winEnd = Math.min(stripped.length, hashIdx + 2000);
          scope = stripped.slice(winStart, winEnd);
        }

        const scopeSpans = computeStringSpans(scope);
        const rawVars = collectRawReadVariables(
          scope,
          helpers.normalizedReadHelpers,
          helpers.unnormalizedReadHelpers,
          scopeSpans
        );
        const braceIdx = scope.indexOf('{');
        const scopeHeader = braceIdx >= 0 ? scope.slice(0, braceIdx) : '';
        const isFnHeader = /\)\s*(?::[\s\S]*)?(?:=>)?\s*$/.test(scopeHeader);
        for (const [k, v] of fileRawVars.entries()) {
          if (
            !rawVars.has(k) &&
            !new RegExp(`\\b(?:const|let|var)\\s+${k}\\b`).test(scope) &&
            !(isFnHeader && new RegExp(`\\b${k}\\b`).test(scopeHeader))
          ) {
            rawVars.set(k, v);
          }
        }

        const updateRe = /\.update\s*\(/g;
        let um: RegExpExecArray | null;
        while ((um = updateRe.exec(scope)) !== null) {
          if (isInsideStringSpan(scopeSpans, um.index)) continue;
          const openParenIdx = scope.indexOf('(', um.index);
          if (openParenIdx < 0) continue;
          const callWindow = extractDelimitedWindow(scope, openParenIdx, '(', ')', 600);
          const args = splitTopLevelArgs(callWindow);
          const firstArg = args[0]?.trim() ?? '';
          if (!firstArg) continue;

          if (expressionUsesNormalizedTransform(firstArg, rawVars)) continue;

          // Case A: Inline unnormalized UTF-8 read inside .update(fs.readFileSync(p, 'utf8'))
          const inlineReads = findUnnormalizedUtf8Reads(
            firstArg,
            helpers.normalizedReadHelpers,
            helpers.unnormalizedReadHelpers
          );
          if (inlineReads.length > 0) {
            recordFinding(hashIdx, inlineReads[0]!.snippet);
            break;
          }

          // Case B: Variable holding an unnormalized UTF-8 read flows into .update(raw)
          for (const [varName, readSnippet] of rawVars.entries()) {
            if (new RegExp(`\\b${varName}\\b`).test(firstArg)) {
              recordFinding(hashIdx, `${readSnippet} -> .update(${firstArg})`);
              break;
            }
          }
        }
      }

      // 2. Inspect calls to local unnormalized hash helpers: sha256Text(rawUtf8Read)
      if (helpers.unnormalizedHashHelpers.size > 0) {
        const fileRawVars = collectRawReadVariables(
          stripped,
          helpers.normalizedReadHelpers,
          helpers.unnormalizedReadHelpers,
          spans
        );
        for (const helperName of helpers.unnormalizedHashHelpers) {
          const callRe = new RegExp(`\\b${helperName}\\s*\\(`, 'g');
          let cm: RegExpExecArray | null;
          while ((cm = callRe.exec(stripped)) !== null) {
            if (isInsideStringSpan(spans, cm.index)) continue;
            // Skip the helper declaration itself (`function sha256Text(`)
            const before = stripped.slice(Math.max(0, cm.index - 20), cm.index);
            if (/\bfunction\s+$/.test(before)) continue;

            const openParenIdx = stripped.indexOf('(', cm.index);
            const callWindow = extractDelimitedWindow(stripped, openParenIdx, '(', ')', 500);
            const firstArg = splitTopLevelArgs(callWindow)[0]?.trim() ?? '';
            if (!firstArg || CRLF_NORMALIZE_RE.test(firstArg)) continue;

            const inlineReads = findUnnormalizedUtf8Reads(
              firstArg,
              helpers.normalizedReadHelpers,
              helpers.unnormalizedReadHelpers
            );
            if (inlineReads.length > 0) {
              recordFinding(cm.index, `${helperName}(${inlineReads[0]!.snippet})`);
              continue;
            }

            for (const [varName, readSnippet] of fileRawVars.entries()) {
              if (new RegExp(`\\b${varName}\\b`).test(firstArg)) {
                recordFinding(cm.index, `${readSnippet} -> ${helperName}(${firstArg})`);
                break;
              }
            }
          }
        }
      }
    }

    if (checksEvaluated === 0) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'No crypto.createHash(...) calls found in repository source or test files.',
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
