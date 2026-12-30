import type { RepoFileEntry } from '../../types.js';

export const SQL_SKIP_RE =
  /(?:^|\/)(?:seeds?|tests?|__tests__|fixtures?|rollbacks?)\/|(?:^|\/)(?:reset|seed|rollback|down)\.sql$|[._-](?:down|rollback|seed)\.sql$/i;

export interface SqlStatement {
  text: string;
  codeOnly: string;
  startIndex: number;
}

export function findLineNumber(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

const REGEX_PRECEDING_KEYWORDS = new Set([
  'return',
  'case',
  'throw',
  'in',
  'instanceof',
  'typeof',
  'void',
  'delete',
  'new',
  'yield',
  'await',
  'else',
  'do',
  'of'
]);

const REGEX_PRECEDING_CHARS = new Set([
  '(',
  '[',
  '{',
  ',',
  ';',
  ':',
  '=',
  '!',
  '?',
  '&',
  '|',
  '^',
  '~',
  '+',
  '-',
  '*',
  '%',
  '<',
  '>'
]);

const CONTROL_FLOW_PAREN_KEYWORDS = new Set([
  'if',
  'for',
  'while',
  'switch',
  'with',
  'catch',
  'await'
]);

function isIdentStartCode(c: number): boolean {
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 36;
}

function isIdentPartCode(c: number): boolean {
  return (
    (c >= 65 && c <= 90) ||
    (c >= 97 && c <= 122) ||
    (c >= 48 && c <= 57) ||
    c === 95 ||
    c === 36
  );
}

function isAsciiAlphaCode(c: number): boolean {
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
}

function isNumPartCode(c: number): boolean {
  return (
    (c >= 48 && c <= 57) ||
    (c >= 65 && c <= 70) ||
    (c >= 97 && c <= 102) ||
    c === 120 ||
    c === 88 ||
    c === 111 ||
    c === 79 ||
    c === 98 ||
    c === 66 ||
    c === 110 ||
    c === 46 ||
    c === 95
  );
}

function isWhitespaceAt(source: string, idx: number, c: number): boolean {
  return c === 32 || (c >= 9 && c <= 13) || (c >= 128 && /\s/.test(source[idx]!));
}

function pushMaskedSpan(
  chunks: string[],
  source: string,
  start: number,
  end: number,
  preserveCr: boolean
): void {
  let segStart = start;
  for (let k = start; k < end; k++) {
    const code = source.charCodeAt(k);
    if (code === 10 || (preserveCr && code === 13)) {
      if (k > segStart) {
        chunks.push(' '.repeat(k - segStart));
      }
      chunks.push(code === 10 ? '\n' : '\r');
      segStart = k + 1;
    }
  }
  if (end > segStart) {
    chunks.push(' '.repeat(end - segStart));
  }
}

function isIdentStart(ch: string): boolean {
  return ch.length > 0 && isIdentStartCode(ch.charCodeAt(0));
}

function isIdentPart(ch: string): boolean {
  return ch.length > 0 && isIdentPartCode(ch.charCodeAt(0));
}

function tryFindJsRegexEnd(
  source: string,
  slashIdx: number,
  noCloseBracketBefore = -1
): { end: number; reachedEolInCharClass?: boolean; eolIdx?: number } {
  const len = source.length;
  let i = slashIdx + 1;
  let inCharClass = false;
  while (i < len) {
    const c = source.charCodeAt(i);
    if (c === 10 || c === 13) {
      return { end: -1, reachedEolInCharClass: inCharClass, eolIdx: i };
    }
    if (c === 92) {
      if (i + 1 >= len) {
        return { end: -1, reachedEolInCharClass: inCharClass, eolIdx: i + 1 };
      }
      const nc = source.charCodeAt(i + 1);
      if (nc === 10 || nc === 13) {
        return { end: -1, reachedEolInCharClass: inCharClass, eolIdx: i + 1 };
      }
      i += 2;
      continue;
    }
    if (c === 91) {
      if (i < noCloseBracketBefore) {
        return { end: -1 };
      }
      inCharClass = true;
      i++;
      continue;
    }
    if (c === 93) {
      inCharClass = false;
      i++;
      continue;
    }
    if (c === 47 && !inCharClass) {
      return { end: i };
    }
    i++;
  }
  return { end: -1, reachedEolInCharClass: inCharClass, eolIdx: len };
}

interface StrippedCodeCacheEntry {
  raw: string;
  v00?: string;
  v10?: string;
  v01?: string;
  v11?: string;
}

const strippedCodeCache = new WeakMap<RepoFileEntry, StrippedCodeCacheEntry>();

/**
 * Pure, P7-safe 1-pass comment-strip cache keyed by `RepoFileEntry` via ES2015 WeakMap.
 * Auto-invalidates if `file.readText()` changes, leaks zero memory across runs, and works
 * transparently on synthetic `RepoFileEntry` stubs.
 */
export function getStrippedCode(
  file: RepoFileEntry,
  maskStrings = false,
  maskRegex = false
): string {
  const raw = file.readText();
  if (!raw) return '';
  let entry = strippedCodeCache.get(file);
  if (!entry || entry.raw !== raw) {
    entry = { raw };
    strippedCodeCache.set(file, entry);
  }
  const key: 'v00' | 'v10' | 'v01' | 'v11' = maskStrings
    ? (maskRegex ? 'v11' : 'v10')
    : (maskRegex ? 'v01' : 'v00');
  let cached = entry[key];
  if (cached === undefined) {
    cached = stripJsCommentsPreserveLines(raw, maskStrings, maskRegex);
    entry[key] = cached;
  }
  return cached;
}

export function stripJsCommentsAndMaskStringsPreserveLines(source: string): string {
  return stripJsCommentsPreserveLines(source, true);
}

export function stripJsCommentsPreserveLines(
  source: string,
  maskStrings = false,
  maskRegex = false
): string {
  const len = source.length;
  if (len === 0) return '';

  const chunks: string[] = [];
  let flushStart = 0;
  let i = 0;
  let inTemplateText = false;
  const templateBraceDepths: number[] = [];
  let canStartRegex = true;
  let noCloseBracketBefore = -1;
  let noSlashBefore = -1;

  while (i < len) {
    if (inTemplateText) {
      if (maskStrings) {
        if (flushStart < i) chunks.push(source.slice(flushStart, i));
        const maskStart = i;
        let closed = false;
        while (i < len) {
          const tc = source.charCodeAt(i);
          if (tc === 92 && i + 1 < len) {
            i += 2;
            continue;
          }
          if (tc === 96) {
            pushMaskedSpan(chunks, source, maskStart, i, true);
            flushStart = i;
            i++;
            inTemplateText = false;
            canStartRegex = false;
            closed = true;
            break;
          }
          if (tc === 36 && i + 1 < len && source.charCodeAt(i + 1) === 123) {
            pushMaskedSpan(chunks, source, maskStart, i, true);
            flushStart = i;
            templateBraceDepths.push(0);
            inTemplateText = false;
            canStartRegex = true;
            i += 2;
            closed = true;
            break;
          }
          i++;
        }
        if (!closed) {
          pushMaskedSpan(chunks, source, maskStart, i, true);
          flushStart = i;
        }
      } else {
        while (i < len) {
          const tc = source.charCodeAt(i);
          if (tc === 92 && i + 1 < len) {
            i += 2;
            continue;
          }
          if (tc === 96) {
            i++;
            inTemplateText = false;
            canStartRegex = false;
            break;
          }
          if (tc === 36 && i + 1 < len && source.charCodeAt(i + 1) === 123) {
            templateBraceDepths.push(0);
            inTemplateText = false;
            canStartRegex = true;
            i += 2;
            break;
          }
          i++;
        }
      }
      continue;
    }

    const c = source.charCodeAt(i);

    if (c === 47) {
      const nc = i + 1 < len ? source.charCodeAt(i + 1) : -1;
      if (nc === 47) {
        if (flushStart < i) chunks.push(source.slice(flushStart, i));
        const start = i;
        i += 2;
        while (i < len && source.charCodeAt(i) !== 10) {
          i++;
        }
        chunks.push(' '.repeat(i - start));
        flushStart = i;
        continue;
      }

      if (nc === 42) {
        if (flushStart < i) chunks.push(source.slice(flushStart, i));
        const start = i;
        i += 2;
        while (i < len) {
          if (source.charCodeAt(i) === 42 && i + 1 < len && source.charCodeAt(i + 1) === 47) {
            i += 2;
            break;
          }
          i++;
        }
        pushMaskedSpan(chunks, source, start, i, false);
        flushStart = i;
        continue;
      }

      // JS regex literal (skip JSX closing tags like </div> where previous char is '<')
      if (canStartRegex && (i === 0 || source.charCodeAt(i - 1) !== 60) && i >= noSlashBefore) {
        const regexRes = tryFindJsRegexEnd(source, i, noCloseBracketBefore);
        if (regexRes.end > i) {
          if (maskRegex) {
            chunks.push(source.slice(flushStart, i + 1));
            if (regexRes.end > i + 1) {
              chunks.push(' '.repeat(regexRes.end - i - 1));
            }
            flushStart = regexRes.end;
          }
          i = regexRes.end + 1;
          while (i < len && isAsciiAlphaCode(source.charCodeAt(i))) {
            i++;
          }
          canStartRegex = false;
          continue;
        }
        if (regexRes.eolIdx !== undefined) {
          if (regexRes.reachedEolInCharClass) {
            noCloseBracketBefore = Math.max(noCloseBracketBefore, regexRes.eolIdx);
          } else {
            noSlashBefore = Math.max(noSlashBefore, regexRes.eolIdx);
          }
        }
      }
    }

    if (c === 39 || c === 34) {
      const quoteCode = c;
      i++;
      if (maskStrings) {
        if (flushStart < i) chunks.push(source.slice(flushStart, i));
        const maskStart = i;
        let closed = false;
        while (i < len) {
          const qc = source.charCodeAt(i);
          if (qc === 92 && i + 1 < len) {
            i += 2;
            continue;
          }
          if (qc === quoteCode) {
            pushMaskedSpan(chunks, source, maskStart, i, true);
            flushStart = i;
            i++;
            canStartRegex = false;
            closed = true;
            break;
          }
          i++;
        }
        if (!closed) {
          pushMaskedSpan(chunks, source, maskStart, i, true);
          flushStart = i;
        }
      } else {
        while (i < len) {
          const qc = source.charCodeAt(i);
          if (qc === 92 && i + 1 < len) {
            i += 2;
            continue;
          }
          if (qc === quoteCode) {
            i++;
            canStartRegex = false;
            break;
          }
          i++;
        }
      }
      continue;
    }

    if (c === 96) {
      inTemplateText = true;
      i++;
      continue;
    }

    if (templateBraceDepths.length > 0) {
      if (c === 123) {
        templateBraceDepths[templateBraceDepths.length - 1]!++;
        canStartRegex = true;
        i++;
        continue;
      }
      if (c === 125) {
        const top = templateBraceDepths[templateBraceDepths.length - 1]!;
        i++;
        if (top === 0) {
          templateBraceDepths.pop();
          inTemplateText = true;
        } else {
          templateBraceDepths[templateBraceDepths.length - 1] = top - 1;
          canStartRegex = false;
        }
        continue;
      }
    }

    if (isIdentStartCode(c)) {
      const start = i;
      i++;
      while (i < len && isIdentPartCode(source.charCodeAt(i))) {
        i++;
      }
      const word = source.slice(start, i);
      canStartRegex = REGEX_PRECEDING_KEYWORDS.has(word);
      continue;
    }

    if (c >= 48 && c <= 57) {
      i++;
      while (i < len && isNumPartCode(source.charCodeAt(i))) {
        i++;
      }
      canStartRegex = false;
      continue;
    }

    if (!isWhitespaceAt(source, i, c)) {
      if (c === 41 || c === 93 || c === 125) {
        canStartRegex = false;
      } else if (REGEX_PRECEDING_CHARS.has(source[i]!)) {
        canStartRegex = true;
      } else {
        canStartRegex = false;
      }
    }

    i++;
  }

  if (chunks.length === 0) {
    return flushStart === 0 ? source : source.slice(flushStart);
  }
  if (flushStart < len) {
    chunks.push(source.slice(flushStart));
  }
  return chunks.join('');
}

export function extractDelimitedWindow(
  source: string,
  openIdx: number,
  openChar: '(' | '{',
  closeChar: ')' | '}',
  maxLen = 900
): string {
  const limit = Math.min(source.length, openIdx + maxLen);
  let depth = 0;
  let quote: '\'' | '"' | null = null;
  let inTemplateText = false;
  const templateBraceDepths: number[] = [];
  let canStartRegex = true;
  let i = openIdx;

  while (i < limit) {
    const ch = source[i]!;
    const next = source[i + 1];

    if (quote) {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === quote) {
        quote = null;
        canStartRegex = false;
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
        inTemplateText = false;
        canStartRegex = false;
        i++;
        continue;
      }
      if (ch === '$' && next === '{') {
        templateBraceDepths.push(0);
        inTemplateText = false;
        canStartRegex = true;
        i += 2;
        continue;
      }
      i++;
      continue;
    }

    if (ch === '/' && canStartRegex && next !== '/' && next !== '*' && source[i - 1] !== '<') {
      const regexEnd = tryFindJsRegexEnd(source, i).end;
      if (regexEnd > i && regexEnd < limit) {
        i = regexEnd + 1;
        while (i < limit && /[a-z]/i.test(source[i]!)) i++;
        canStartRegex = false;
        continue;
      }
    }

    if (ch === '\'' || ch === '"') {
      quote = ch;
      i++;
      continue;
    }
    if (ch === '`') {
      inTemplateText = true;
      i++;
      continue;
    }

    if (templateBraceDepths.length > 0) {
      if (ch === '{') {
        templateBraceDepths[templateBraceDepths.length - 1]!++;
        canStartRegex = true;
        i++;
        continue;
      }
      if (ch === '}') {
        const top = templateBraceDepths[templateBraceDepths.length - 1]!;
        if (top === 0) {
          templateBraceDepths.pop();
          inTemplateText = true;
          i++;
          continue;
        }
        templateBraceDepths[templateBraceDepths.length - 1] = top - 1;
        canStartRegex = false;
        i++;
        continue;
      }
    }

    if (ch === openChar) {
      depth++;
      canStartRegex = true;
    } else if (ch === closeChar) {
      depth--;
      canStartRegex = false;
      if (depth === 0) return source.slice(openIdx, i + 1);
    } else if (isIdentStart(ch)) {
      const start = i;
      while (i < limit && isIdentPart(source[i]!)) i++;
      canStartRegex = REGEX_PRECEDING_KEYWORDS.has(source.slice(start, i));
      continue;
    } else if (!/\s/.test(ch)) {
      canStartRegex = REGEX_PRECEDING_CHARS.has(ch);
    }
    i++;
  }

  return source.slice(openIdx, limit);
}

function skipWsBackward(source: string, idx: number): number {
  let i = idx;
  while (i >= 0 && /\s/.test(source[i]!)) i--;
  return i;
}

function readIdentBackward(source: string, endIdx: number): { word: string; startIdx: number } {
  let i = endIdx;
  while (i >= 0 && isIdentPart(source[i]!)) i--;
  const startIdx = i + 1;
  return { word: source.slice(startIdx, endIdx + 1), startIdx };
}

function findPrecedingParamListOpen(
  source: string,
  beforeIdx: number,
  closeToOpen: Map<number, number>
): number {
  const pos = skipWsBackward(source, beforeIdx);
  if (pos < 0) return -1;

  // Direct `(...) {` or `(...) =>`
  if (source[pos] === ')') {
    return closeToOpen.get(pos) ?? -1;
  }

  // Optional TypeScript return type annotation `(...): ReturnType {` (including `Promise<{ ok: boolean }>` or `{ ok: boolean }`)
  // Require at least one non-whitespace token between `:` and `beforeIdx + 1` so ternary `: { ... }` is never misclassified.
  if (source[pos] === ':') return -1;

  let i = pos;
  let angleDepth = 0;
  const floor = Math.max(0, beforeIdx - 260);
  while (i >= floor) {
    const ch = source[i]!;
    if (ch === '}' || ch === ']' || ch === ')') {
      const opener = closeToOpen.get(i);
      if (opener === undefined) return -1;
      i = opener - 1;
      continue;
    }
    if (ch === '>') {
      // Avoid confusing `=>` inside function return types like `() => void`
      if (i > 0 && source[i - 1] === '=') {
        i -= 2;
        continue;
      }
      angleDepth++;
      i--;
      continue;
    }
    if (ch === '<') {
      if (angleDepth === 0) return -1;
      angleDepth--;
      i--;
      continue;
    }
    if (angleDepth === 0) {
      if (ch === ';') return -1;
      if (ch === '{') return -1;
      if (ch === ':') {
        const beforeColon = skipWsBackward(source, i - 1);
        if (beforeColon >= 0 && source[beforeColon] === ')') {
          return closeToOpen.get(beforeColon) ?? -1;
        }
        return -1;
      }
    }
    i--;
  }
  return -1;
}

function classifyFunctionBrace(
  source: string,
  braceIdx: number,
  closeToOpen: Map<number, number>
): { isFunction: boolean; anchorIdx: number } {
  const prev = skipWsBackward(source, braceIdx - 1);
  if (prev < 0) return { isFunction: false, anchorIdx: braceIdx };

  // Arrow function `=> {`
  if (source[prev] === '>' && prev > 0 && source[prev - 1] === '=') {
    const beforeArrow = skipWsBackward(source, prev - 2);
    if (beforeArrow < 0) return { isFunction: true, anchorIdx: prev - 1 };
    const paramOpen = findPrecedingParamListOpen(source, beforeArrow, closeToOpen);
    if (paramOpen >= 0) {
      return { isFunction: true, anchorIdx: paramOpen };
    }
    // Single unparenthesized parameter `req => {`
    if (isIdentPart(source[beforeArrow]!)) {
      const { startIdx } = readIdentBackward(source, beforeArrow);
      return { isFunction: true, anchorIdx: startIdx };
    }
    return { isFunction: true, anchorIdx: prev - 1 };
  }

  // Function declaration, expression, or method `name(...) [: RetType] {`
  const paramOpen = findPrecedingParamListOpen(source, prev, closeToOpen);
  if (paramOpen < 0) return { isFunction: false, anchorIdx: braceIdx };

  let beforeParam = skipWsBackward(source, paramOpen - 1);
  // Skip optional generic parameter list `<T, U>` before `(`
  if (beforeParam >= 0 && source[beforeParam] === '>') {
    let aDepth = 1;
    beforeParam--;
    while (beforeParam >= 0 && aDepth > 0) {
      if (source[beforeParam] === '>') aDepth++;
      else if (source[beforeParam] === '<') aDepth--;
      beforeParam--;
    }
    beforeParam = skipWsBackward(source, beforeParam);
  }

  if (beforeParam >= 0 && isIdentPart(source[beforeParam]!)) {
    const { word } = readIdentBackward(source, beforeParam);
    if (CONTROL_FLOW_PAREN_KEYWORDS.has(word)) {
      return { isFunction: false, anchorIdx: braceIdx };
    }
  }

  return { isFunction: true, anchorIdx: paramOpen };
}

export function extractEnclosingScope(
  source: string,
  index: number,
  fallbackBefore = 500,
  fallbackAfter = 500
): string {
  // Single forward pass up to `index` tracks exact delimiter pairs & enclosing braces
  // while respecting JS strings, template literals (${...}), and regex literals.
  const openBraces: number[] = [];
  const openParens: number[] = [];
  const openBrackets: number[] = [];
  const closeToOpen = new Map<number, number>();

  let quote: '\'' | '"' | null = null;
  let inTemplateText = false;
  const templateBraceDepths: number[] = [];
  let canStartRegex = true;

  for (let i = 0; i < index; i++) {
    const ch = source[i]!;
    const next = source[i + 1];

    if (quote) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === quote) {
        quote = null;
        canStartRegex = false;
      }
      continue;
    }

    if (inTemplateText) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === '`') {
        inTemplateText = false;
        canStartRegex = false;
        continue;
      }
      if (ch === '$' && next === '{') {
        templateBraceDepths.push(0);
        inTemplateText = false;
        canStartRegex = true;
        i++;
        continue;
      }
      continue;
    }

    if (ch === '/' && canStartRegex && next !== '/' && next !== '*' && source[i - 1] !== '<') {
      const regexEnd = tryFindJsRegexEnd(source, i).end;
      if (regexEnd > i && regexEnd < index) {
        i = regexEnd;
        while (i + 1 < index && /[a-z]/i.test(source[i + 1]!)) i++;
        canStartRegex = false;
        continue;
      }
    }

    if (ch === '\'' || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === '`') {
      inTemplateText = true;
      continue;
    }

    if (templateBraceDepths.length > 0) {
      if (ch === '{') {
        templateBraceDepths[templateBraceDepths.length - 1]!++;
        openBraces.push(i);
        canStartRegex = true;
        continue;
      }
      if (ch === '}') {
        const top = templateBraceDepths[templateBraceDepths.length - 1]!;
        if (top === 0) {
          templateBraceDepths.pop();
          inTemplateText = true;
          continue;
        }
        templateBraceDepths[templateBraceDepths.length - 1] = top - 1;
        const opener = openBraces.pop();
        if (opener !== undefined) closeToOpen.set(i, opener);
        canStartRegex = false;
        continue;
      }
    }

    if (ch === '{') {
      openBraces.push(i);
      canStartRegex = true;
    } else if (ch === '}') {
      const opener = openBraces.pop();
      if (opener !== undefined) closeToOpen.set(i, opener);
      canStartRegex = false;
    } else if (ch === '(') {
      openParens.push(i);
      canStartRegex = true;
    } else if (ch === ')') {
      const opener = openParens.pop();
      if (opener !== undefined) closeToOpen.set(i, opener);
      canStartRegex = false;
    } else if (ch === '[') {
      openBrackets.push(i);
      canStartRegex = true;
    } else if (ch === ']') {
      const opener = openBrackets.pop();
      if (opener !== undefined) closeToOpen.set(i, opener);
      canStartRegex = false;
    } else if (isIdentStart(ch)) {
      const start = i;
      while (i + 1 < index && isIdentPart(source[i + 1]!)) i++;
      canStartRegex = REGEX_PRECEDING_KEYWORDS.has(source.slice(start, i + 1));
    } else if (!/\s/.test(ch)) {
      canStartRegex = REGEX_PRECEDING_CHARS.has(ch);
    }
  }

  // Walk enclosing braces from innermost to outermost to find the enclosing function/method/arrow body
  for (let b = openBraces.length - 1; b >= 0; b--) {
    const openBrace = openBraces[b]!;
    const { isFunction, anchorIdx } = classifyFunctionBrace(source, openBrace, closeToOpen);
    if (!isFunction) continue;

    let headerStart = Math.max(0, anchorIdx - 160);
    let pDepth = 0;
    for (let i = anchorIdx - 1; i >= headerStart; i--) {
      const ch = source[i]!;
      if (ch === ')') pDepth++;
      else if (ch === '(') pDepth = Math.max(0, pDepth - 1);
      else if ((ch === '}' || ch === ';' || ch === '{') && pDepth === 0) {
        headerStart = i + 1;
        break;
      }
    }
    const body = extractDelimitedWindow(source, openBrace, '{', '}', 6000);
    return source.slice(headerStart, openBrace) + body;
  }

  // Top-level / braceless arrow function: stop at top-level statement boundaries (`;`)
  let start = Math.max(0, index - fallbackBefore);
  let pDepth = 0;
  let bDepth = 0;
  for (let i = index - 1; i >= start; i--) {
    const ch = source[i]!;
    if (ch === ')') pDepth++;
    else if (ch === '(') pDepth = Math.max(0, pDepth - 1);
    else if (ch === '}') bDepth++;
    else if (ch === '{') bDepth = Math.max(0, bDepth - 1);
    else if (ch === ';' && pDepth === 0 && bDepth === 0) {
      start = i + 1;
      break;
    }
  }
  let end = Math.min(source.length, index + fallbackAfter);
  pDepth = 0;
  bDepth = 0;
  for (let i = index; i < end; i++) {
    const ch = source[i]!;
    if (ch === '(') pDepth++;
    else if (ch === ')') pDepth = Math.max(0, pDepth - 1);
    else if (ch === '{') bDepth++;
    else if (ch === '}') bDepth = Math.max(0, bDepth - 1);
    else if (ch === ';' && pDepth === 0 && bDepth === 0) {
      end = i + 1;
      break;
    }
  }
  return source.slice(start, end);
}

export function splitTopLevelArgs(callWindow: string): string[] {
  const inner = callWindow.startsWith('(')
    ? callWindow.slice(1, callWindow.endsWith(')') ? -1 : undefined)
    : callWindow;
  const args: string[] = [];
  let depthParen = 0;
  let depthBrace = 0;
  let depthBracket = 0;
  let quote: '\'' | '"' | null = null;
  let inTemplateText = false;
  const templateBraceDepths: number[] = [];
  let canStartRegex = true;
  let start = 0;

  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i]!;
    const next = inner[i + 1];

    if (quote) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === quote) {
        quote = null;
        canStartRegex = false;
      }
      continue;
    }
    if (inTemplateText) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === '`') {
        inTemplateText = false;
        canStartRegex = false;
        continue;
      }
      if (ch === '$' && next === '{') {
        templateBraceDepths.push(0);
        inTemplateText = false;
        canStartRegex = true;
        i++;
        continue;
      }
      continue;
    }
    if (ch === '/' && canStartRegex && next !== '/' && next !== '*' && inner[i - 1] !== '<') {
      const regexEnd = tryFindJsRegexEnd(inner, i).end;
      if (regexEnd > i) {
        i = regexEnd;
        while (i + 1 < inner.length && /[a-z]/i.test(inner[i + 1]!)) i++;
        canStartRegex = false;
        continue;
      }
    }
    if (ch === '\'' || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === '`') {
      inTemplateText = true;
      continue;
    }
    if (templateBraceDepths.length > 0) {
      if (ch === '{') {
        templateBraceDepths[templateBraceDepths.length - 1]!++;
        canStartRegex = true;
        continue;
      }
      if (ch === '}') {
        const top = templateBraceDepths[templateBraceDepths.length - 1]!;
        if (top === 0) {
          templateBraceDepths.pop();
          inTemplateText = true;
        } else {
          templateBraceDepths[templateBraceDepths.length - 1] = top - 1;
          canStartRegex = false;
        }
        continue;
      }
    }
    if (ch === '(') {
      depthParen++;
      canStartRegex = true;
    } else if (ch === ')') {
      depthParen = Math.max(0, depthParen - 1);
      canStartRegex = false;
    } else if (ch === '{') {
      depthBrace++;
      canStartRegex = true;
    } else if (ch === '}') {
      depthBrace = Math.max(0, depthBrace - 1);
      canStartRegex = false;
    } else if (ch === '[') {
      depthBracket++;
      canStartRegex = true;
    } else if (ch === ']') {
      depthBracket = Math.max(0, depthBracket - 1);
      canStartRegex = false;
    } else if (ch === ',' && depthParen === 0 && depthBrace === 0 && depthBracket === 0) {
      args.push(inner.slice(start, i).trim());
      start = i + 1;
      canStartRegex = true;
    } else if (isIdentStart(ch)) {
      const wordStart = i;
      while (i + 1 < inner.length && isIdentPart(inner[i + 1]!)) i++;
      canStartRegex = REGEX_PRECEDING_KEYWORDS.has(inner.slice(wordStart, i + 1));
    } else if (!/\s/.test(ch)) {
      canStartRegex = REGEX_PRECEDING_CHARS.has(ch);
    }
  }
  const tail = inner.slice(start).trim();
  if (tail) args.push(tail);
  return args;
}

export function stripLeadingSqlCte(codeOnly: string): string {
  const withHead = /^\s*WITH\s+(?:RECURSIVE\s+)?/i.exec(codeOnly);
  if (!withHead) return codeOnly;

  let i = withHead[0].length;
  const len = codeOnly.length;

  while (i < len) {
    // Skip CTE name and optional column list `(col1, col2)` and `AS [NOT] MATERIALIZED`
    while (i < len && codeOnly[i] !== '(') i++;
    if (i >= len) return codeOnly;

    // Skip optional column list before AS: if what follows `)` is `AS`, consume the CTE body `(...)` next
    const skipBalancedParen = (start: number): number => {
      let depth = 0;
      let pos = start;
      while (pos < len) {
        if (codeOnly[pos] === '(') depth++;
        else if (codeOnly[pos] === ')') {
          depth--;
          if (depth === 0) return pos + 1;
        }
        pos++;
      }
      return len;
    };

    let afterParen = skipBalancedParen(i);
    // Check if the paren we just skipped was a CTE column list followed by `AS (...)`
    const maybeAs = /^\s*AS\b(?:\s+(?:NOT\s+)?MATERIALIZED\b)?\s*\(/i.exec(codeOnly.slice(afterParen));
    if (maybeAs) {
      const bodyOpen = afterParen + maybeAs[0].length - 1;
      afterParen = skipBalancedParen(bodyOpen);
    }

    // Skip optional PostgreSQL SEARCH / CYCLE clauses after CTE body before comma or main query
    i = afterParen;
    while (i < len && /\s/.test(codeOnly[i]!)) i++;
    if (codeOnly[i] === ',') {
      i++;
      continue;
    }
    return codeOnly.slice(i);
  }

  return codeOnly;
}

export function hasTopLevelSqlKeyword(codeOnly: string, keyword: string): boolean {
  const target = keyword.toUpperCase();
  const len = codeOnly.length;
  let depth = 0;
  let i = 0;

  while (i < len) {
    const ch = codeOnly[i]!;
    if (ch === '(') {
      depth++;
      i++;
      continue;
    }
    if (ch === ')') {
      depth = Math.max(0, depth - 1);
      i++;
      continue;
    }
    if (depth === 0 && /[A-Za-z_]/.test(ch)) {
      const start = i;
      while (i < len && /[A-Za-z0-9_$]/.test(codeOnly[i]!)) i++;
      if (codeOnly.slice(start, i).toUpperCase() === target) {
        return true;
      }
      continue;
    }
    i++;
  }
  return false;
}

function stripLeadingPlpgsqlControlPrefix(stmt: SqlStatement): SqlStatement {
  let code = stmt.codeOnly;
  let text = stmt.text;
  let offset = 0;

  while (code.length > 0) {
    const simpleKw = /^(?:BEGIN|ELSE|LOOP)\b\s*/i.exec(code);
    if (simpleKw) {
      const n = simpleKw[0].length;
      code = code.slice(n);
      text = text.slice(Math.min(n, text.length));
      offset += n;
      continue;
    }
    const ifHead = /^(?:IF|ELSIF)\b/i.exec(code);
    if (ifHead) {
      let depth = 0;
      let i = ifHead[0].length;
      let foundThenEnd = -1;
      while (i < code.length) {
        const ch = code[i]!;
        if (ch === '(') {
          depth++;
          i++;
          continue;
        }
        if (ch === ')') {
          depth = Math.max(0, depth - 1);
          i++;
          continue;
        }
        if (depth === 0 && /[A-Za-z_]/.test(ch)) {
          const wStart = i;
          while (i < code.length && /[A-Za-z0-9_$]/.test(code[i]!)) i++;
          if (code.slice(wStart, i).toUpperCase() === 'THEN') {
            while (i < code.length && /\s/.test(code[i]!)) i++;
            foundThenEnd = i;
            break;
          }
          continue;
        }
        i++;
      }
      if (foundThenEnd > 0) {
        code = code.slice(foundThenEnd);
        text = text.slice(Math.min(foundThenEnd, text.length));
        offset += foundThenEnd;
        continue;
      }
    }
    break;
  }

  return {
    text: text.trim(),
    codeOnly: code.trim(),
    startIndex: stmt.startIndex + offset
  };
}

export function lexSqlStatements(sql: string, depth = 0): SqlStatement[] {
  const len = sql.length;
  const cleanChars: string[] = [];
  const codeChars: string[] = [];
  const statements: SqlStatement[] = [];

  let i = 0;
  let stmtStart = 0;

  const flushStatement = (endIdx: number): void => {
    const rawClean = cleanChars.slice(stmtStart, endIdx).join('');
    const rawCode = codeChars.slice(stmtStart, endIdx).join('');
    const trimmedClean = rawClean.trim();
    if (trimmedClean) {
      const leadWs = rawClean.length - rawClean.trimStart().length;
      const trimmedCode = rawCode.trim();

      // Expand PostgreSQL immediate `DO [LANGUAGE ...] $tag$ ... $tag$;` blocks so destructive
      // SQL executed at migration time is still audited while strings/comments inside stay safe.
      if (depth < 3 && /^\s*DO\b/i.test(trimmedCode)) {
        const tagMatch = /\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$/.exec(rawClean);
        if (tagMatch) {
          const tag = tagMatch[0];
          const bodyStartInRaw = tagMatch.index + tag.length;
          const bodyEndInRaw = rawClean.indexOf(tag, bodyStartInRaw);
          if (bodyEndInRaw > bodyStartInRaw) {
            const body = rawClean.slice(bodyStartInRaw, bodyEndInRaw);
            const innerStmts = lexSqlStatements(body, depth + 1);
            const baseOffset = stmtStart + bodyStartInRaw;
            for (const inner of innerStmts) {
              const unwrapped = stripLeadingPlpgsqlControlPrefix({
                text: inner.text,
                codeOnly: inner.codeOnly,
                startIndex: baseOffset + inner.startIndex
              });
              if (unwrapped.text) {
                statements.push(unwrapped);
              }
            }
            stmtStart = endIdx;
            return;
          }
        }
      }

      statements.push({
        text: trimmedClean,
        codeOnly: trimmedCode,
        startIndex: stmtStart + leadWs
      });
    }
    stmtStart = endIdx;
  };

  while (i < len) {
    const ch = sql[i]!;
    const next = sql[i + 1];

    // Line comment --
    if (ch === '-' && next === '-') {
      cleanChars.push(' ', ' ');
      codeChars.push(' ', ' ');
      i += 2;
      while (i < len && sql[i] !== '\n') {
        cleanChars.push(' ');
        codeChars.push(' ');
        i++;
      }
      continue;
    }

    // Block comment /* ... */ (supports PostgreSQL nested block comments)
    if (ch === '/' && next === '*') {
      let nest = 1;
      cleanChars.push(' ', ' ');
      codeChars.push(' ', ' ');
      i += 2;
      while (i < len && nest > 0) {
        if (sql[i] === '/' && sql[i + 1] === '*') {
          nest++;
          cleanChars.push(' ', ' ');
          codeChars.push(' ', ' ');
          i += 2;
        } else if (sql[i] === '*' && sql[i + 1] === '/') {
          nest--;
          cleanChars.push(' ', ' ');
          codeChars.push(' ', ' ');
          i += 2;
        } else {
          const keep = sql[i] === '\n' ? '\n' : ' ';
          cleanChars.push(keep);
          codeChars.push(keep);
          i++;
        }
      }
      continue;
    }

    // Single-quoted string literal '...' (including PostgreSQL E'...' backslash escapes)
    if (ch === '\'') {
      const prev = i > 0 ? sql[i - 1]! : '';
      const beforePrev = i > 1 ? sql[i - 2]! : '';
      const isEscapeString =
        (prev === 'E' || prev === 'e') && !/[A-Za-z0-9_$]/.test(beforePrev);

      cleanChars.push('\'');
      codeChars.push('\'');
      i++;
      while (i < len) {
        const sc = sql[i]!;
        if (isEscapeString && sc === '\\' && i + 1 < len) {
          const escNext = sql[i + 1]!;
          cleanChars.push(sc, escNext);
          codeChars.push(' ', escNext === '\n' ? '\n' : ' ');
          i += 2;
          continue;
        }
        if (sc === '\'' && sql[i + 1] === '\'') {
          cleanChars.push('\'', '\'');
          codeChars.push(' ', ' ');
          i += 2;
          continue;
        }
        cleanChars.push(sc);
        if (sc === '\'') {
          codeChars.push('\'');
          i++;
          break;
        }
        codeChars.push(sc === '\n' ? '\n' : ' ');
        i++;
      }
      continue;
    }

    // Double-quoted identifier "..."
    if (ch === '"') {
      cleanChars.push('"');
      codeChars.push('"');
      i++;
      while (i < len) {
        const dc = sql[i]!;
        cleanChars.push(dc);
        codeChars.push(dc);
        if (dc === '"' && sql[i + 1] === '"') {
          cleanChars.push('"');
          codeChars.push('"');
          i += 2;
          continue;
        }
        i++;
        if (dc === '"') break;
      }
      continue;
    }

    // MySQL / SQLite backtick-quoted identifier `...`
    if (ch === '`') {
      cleanChars.push('`');
      codeChars.push('`');
      i++;
      while (i < len) {
        const bc = sql[i]!;
        cleanChars.push(bc);
        codeChars.push(bc);
        if (bc === '`' && sql[i + 1] === '`') {
          cleanChars.push('`');
          codeChars.push('`');
          i += 2;
          continue;
        }
        i++;
        if (bc === '`') break;
      }
      continue;
    }

    // PostgreSQL dollar-quoted block $$ ... $$ or $tag$ ... $tag$
    if (ch === '$') {
      const tagMatch = /^\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$/.exec(sql.slice(i, Math.min(len, i + 64)));
      if (tagMatch) {
        const tag = tagMatch[0];
        for (let k = 0; k < tag.length; k++) {
          cleanChars.push(tag[k]!);
          codeChars.push(tag[k]!);
        }
        i += tag.length;
        const closeIdx = sql.indexOf(tag, i);
        const bodyEnd = closeIdx >= 0 ? closeIdx : len;
        for (; i < bodyEnd; i++) {
          const bc = sql[i]!;
          cleanChars.push(bc);
          codeChars.push(bc === '\n' ? '\n' : ' ');
        }
        if (closeIdx >= 0) {
          for (let k = 0; k < tag.length; k++) {
            cleanChars.push(tag[k]!);
            codeChars.push(tag[k]!);
          }
          i += tag.length;
        }
        continue;
      }
    }

    // Top-level statement terminator
    if (ch === ';') {
      cleanChars.push(';');
      codeChars.push(';');
      i++;
      flushStatement(i);
      continue;
    }

    cleanChars.push(ch);
    codeChars.push(ch);
    i++;
  }

  flushStatement(len);
  return statements;
}
