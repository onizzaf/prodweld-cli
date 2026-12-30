import type { AuditFinding, ProdWeldRepoAuditor } from '../../../types.js';
import { extractEnclosingScope, findLineNumber, getStrippedCode } from '../lexingHelpers.js';
import { getProductionFiles } from '../../../runner/posixPathUtils.js';

const AUDITOR_ID = 'file-parsing-prototype';
const BUG_ZIP_SLIP = 'zip-slip-archive-extraction';
const BUG_PROTO = 'prototype-pollution-unsafe-merge';
const BUG_XXE = 'xml-xxe-external-entity';
const BUG_REDOS = 'redos-catastrophic-regex';
const BUG_COMMA_STRIP = 'blind-comma-strip-numeric-parser';
const BUG_PREFIX_PARSEINT = 'unguarded-prefix-parseint-input';

const CODE_EXT_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs|mts|py)$/i;
const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|\.git|dist|out|coverage|fixtures|\.next|playwright-report|test-results|__tests__|packages\/core\/src\/auditors|scripts\/audit|audit)\/|\.(?:test|spec)\.[a-z]+$|\.auditor\.[a-z]+$|\.d\.ts$/i;

// 1. Zip-Slip (CWE-22)
const ARCHIVE_LIB_RE = /\b(?:adm-zip|AdmZip|yauzl|unzipper|jszip|JSZip|extractAllTo|extractEntryTo)\b/;
const ZIP_WRITE_RE =
  /\b(?:extractAllTo|extractEntryTo)\s*\(|(?:path\.join|path\.resolve)\s*\([^,\n]+,\s*[\w$.]*\.(?:entryName|fileName|name)\b/;
const ZIP_SLIP_GUARD_RE =
  /path\.sep|\+\s*['"`][\\/]['"`]|endsWith\s*\(\s*['"`][\\/]['"`]\s*\)|\bpath\.relative\s*\(|includes\s*\(\s*['"]\.\.['"]\s*\)|isAbsolute\s*\(/;

// 2. Prototype pollution unsafe merge (CWE-1321)
const MERGE_LOOP_RE =
  /\bfor\s*\(\s*(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s+in\s+|\bObject\.keys\s*\([^)]+\)\s*\.forEach\s*\(\s*\(?\s*([A-Za-z_$][\w$]*)/g;
const PROTO_GUARD_RE = /__proto__|constructor|prototype/;

// 3. XML XXE (CWE-611)
const XXE_UNSAFE_OPTS_RE = /\b(?:noent\s*:\s*true|dtdload\s*:\s*true|resolve_entities\s*=\s*True|load_dtd\s*=\s*True)\b/;
const PY_UNSAFE_XML_RE =
  /(?:from\s+xml\.(?:etree\.ElementTree|dom\.minidom|sax)|import\s+xml\.(?:etree\.ElementTree|dom\.minidom|sax))/;
const PY_DEFUSED_XML_RE = /\bdefusedxml\b/;

// 4. ReDoS catastrophic nested quantifier (CWE-1333)
const REDOS_PATTERN_RE =
  /\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)\s*[+*]|\(\.\*\+\)|\(\.\+\*\)|\(\.\*[^)]{1,12}\)\s*\{\s*[2-9]\d*,?\s*\}/;

// 5. Blind comma stripping in numeric parsers
const BLIND_COMMA_STRIP_RE =
  /\.replace\s*\(\s*\/,\/g\s*,\s*['"]{2}\s*\)|\.replaceAll\s*\(\s*['"],['"]\s*,\s*['"]{2}\s*\)/g;
const NUMERIC_PARSE_SIGNAL_RE =
  /\b(?:Number|parseFloat|parseInt)\s*\(|Number\.(?:parseFloat|parseInt|isFinite)\s*\(|\bisNaN\s*\(|\/\^\\d\*\\?\.\?\\d\*\$\//;
const VALID_THOUSANDS_GUARD_RE =
  /stripValidThousandsCommas|formatDecimalCommaError|Intl\.NumberFormat|\\d\{1,3\}\(\?:,\\d\{3\}\)|\\d\{1,3\},\\d\{3\}|decimalComma/i;
const DISPLAY_OR_SVG_FORMAT_RE =
  /\b(?:aria-label|ariaLabel|formatLabel|formatDisplay|toLocaleString|speechText|spokenText|viewBox|strokeDasharray|svgPath|pathD|displayLabel|displayText)\b|<svg\b|<text\b/i;

// 6. Unguarded prefix-truncating parseInt(..., 10) on user text input
const PARSE_INT_RADIX10_RE = /(?<!\.)\b(?:Number\.)?parseInt\s*\(\s*([^,)\n]+)\s*,\s*10\s*\)/g;
const USER_INPUT_SIGNAL_RE =
  /\b(?:onChange|target\.value|currentTarget\.value|raw|trimmed|userInput|formData|searchParams|customVal|inputStr|answerInput)\b|\breq\.(?:query|body|params)\b|<input\b/;
const STRICT_INT_GUARD_RE =
  /\/\^\\s\*\[?\+\-\]\?\\d\+\\s\*\$\/|\/\^-\?\\d\+\$\/|\/\^\\d\+\$\/|\bparseStrictInt\b|\bstrictInt\b|\bisIntegerString\b|\bassertInteger\b/;
const MODULE_INT_REGEX_DECL_RE =
  /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\/\^(?:\\s\*)?(?:\[\+-\]\?|\[\-\+\]\?|-?\?|\+?\?)?\\d(?:\+|\{\d+(?:,\d*)?\})(?:\\s\*)?\$\//g;
const STRICT_INT_HELPER_DEF_RE =
  /(?:export\s+)?(?:function\s+(?:parseStrictInt|strictInt|parseStrictInteger)\s*\(|(?:const|let|var)\s+(?:parseStrictInt|strictInt|parseStrictInteger)\s*=\s*(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>)/g;
const SAFE_PARSEINT_ARG_RE =
  /^(?:['"`]?\d+['"`]?|[A-Za-z_$][\w$]*\[\d+\]|.*\.(?:slice|substring|substr|split)\s*\(.*|.*\b(?:year|month|day|hour|min|minute|sec|second|port|statusCode|version|line|col|index|width|height|padding|margin)\b.*)$/i;

function isInsideStringOrRegexLiteral(lineText: string, colOffset: number): boolean {
  let quote: string | null = null;
  for (let i = 0; i < colOffset && i < lineText.length; i++) {
    const ch = lineText[i]!;
    if (quote) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '\'' || ch === '"' || ch === '`') {
      quote = ch;
    }
  }
  return quote !== null;
}

function collectModuleIntRegexNames(code: string): string[] {
  const names: string[] = [];
  MODULE_INT_REGEX_DECL_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = MODULE_INT_REGEX_DECL_RE.exec(code)) !== null) {
    if (m[1]) names.push(m[1]);
  }
  return names;
}

function isInsideGuardedStrictIntHelper(code: string, matchIndex: number, intRegexNames: readonly string[]): boolean {
  const searchStart = Math.max(0, matchIndex - 1200);
  const before = code.slice(searchStart, matchIndex);
  STRICT_INT_HELPER_DEF_RE.lastIndex = 0;
  let lastDef: RegExpExecArray | null = null;
  let m: RegExpExecArray | null;
  while ((m = STRICT_INT_HELPER_DEF_RE.exec(before)) !== null) {
    lastDef = m;
  }
  if (!lastDef) return false;
  const helperStart = searchStart + lastDef.index;
  const helperBody = code.slice(helperStart, Math.min(code.length, matchIndex + 160));
  // Ensure we didn't cross out of the helper body (brace balance > 0 up to matchIndex)
  let depth = 0;
  let sawOpen = false;
  for (let i = helperStart; i < matchIndex; i++) {
    const ch = code[i];
    if (ch === '{') {
      depth++;
      sawOpen = true;
    } else if (ch === '}') {
      depth--;
      if (sawOpen && depth <= 0) return false;
    }
  }
  if (STRICT_INT_GUARD_RE.test(helperBody.replace(/\b(?:parseStrictInt|strictInt)\b/g, ''))) {
    return true;
  }
  if (/\.test\s*\(/.test(helperBody)) {
    if (intRegexNames.some((n) => new RegExp(`\\b${n}\\.test\\s*\\(`).test(helperBody))) {
      return true;
    }
    if (/\/\^[^/\n]*\\d\+[^/\n]*\$\/\.test\s*\(/.test(helperBody) || /\b[A-Z0-9_]*(?:INT|DIGIT|WHOLE)[A-Z0-9_]*\.test\s*\(/.test(helperBody)) {
      return true;
    }
  }
  return false;
}

function commaStripFlowsIntoNumericParse(code: string, matchIndex: number, matchLen: number): boolean {
  const lineStart = code.lastIndexOf('\n', matchIndex - 1) + 1;
  const lineEndIdx = code.indexOf('\n', matchIndex + matchLen);
  const lineEnd = lineEndIdx === -1 ? code.length : lineEndIdx;
  const lineText = code.slice(lineStart, lineEnd);
  const colOffset = matchIndex - lineStart;

  // Exclude string/regex source literals (e.g. pattern descriptions or audit regexes)
  if (isInsideStringOrRegexLiteral(lineText, colOffset)) return false;
  if (/new\s+RegExp\s*\(/.test(lineText) || /\/[^/\n]*\\\.replace/.test(lineText)) return false;

  // Exclude SVG/display-label formatters on the same statement
  if (DISPLAY_OR_SVG_FORMAT_RE.test(lineText)) return false;

  // Inspect the enclosing statement prefix (supporting multi-line fluent chains like Number(\n  input\n    .trim()\n    .replace(/,/g, '')\n))
  const stmtLookbackStart = Math.max(0, matchIndex - 240);
  const rawLookback = code.slice(stmtLookbackStart, matchIndex);
  const lastBoundary = Math.max(
    rawLookback.lastIndexOf(';'),
    rawLookback.lastIndexOf('{'),
    rawLookback.lastIndexOf('}')
  );
  const stmtPrefix = lastBoundary >= 0 ? rawLookback.slice(lastBoundary + 1) : rawLookback;
  if (DISPLAY_OR_SVG_FORMAT_RE.test(stmtPrefix)) return false;

  // Case A: inline inside Number(...), parseFloat(...), parseInt(...), unary +(...)
  if (/(?:\b(?:Number|parseFloat|parseInt|Number\.parseFloat|Number\.parseInt)\s*\(|[=,(]\s*\+\s*\(?)\s*[^;]*$/s.test(stmtPrefix)) {
    return true;
  }

  // Case B: assigned to a variable (const/let/var x = ...replace(/,/g, '')) that flows into numeric parsing
  const assignMatch = /(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=\s*[^;]*$/s.exec(stmtPrefix);
  if (assignMatch?.[1]) {
    const varName = assignMatch[1];
    if (DISPLAY_OR_SVG_FORMAT_RE.test(varName)) return false;
    const escaped = varName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const afterWin = code.slice(matchIndex + matchLen, Math.min(code.length, matchIndex + matchLen + 450));
    const directFlowRe = new RegExp(
      `\\b(?:Number|parseFloat|parseInt|Number\\.parseFloat|Number\\.parseInt|Number\\.isFinite|isNaN)\\s*\\(\\s*[^)]*\\b${escaped}\\b|\\+\\s*${escaped}\\b|\\/\\^\\\\d\\*\\\\\\?\\.\\?\\\\d\\*\\$\\/\\.test\\s*\\(\\s*${escaped}\\b`
    );
    if (directFlowRe.test(afterWin)) {
      return true;
    }
    return false;
  }

  // Case C: direct return inside a numeric-parsing helper
  if (/\breturn\b/.test(stmtPrefix)) {
    const surrounding = code.slice(Math.max(0, matchIndex - 180), Math.min(code.length, matchIndex + 220));
    return /\b(?:parseNum|parseDecimal|parseAmount|parseNumeric|normalizeNumber|cleanNumber)\b/i.test(surrounding) &&
      NUMERIC_PARSE_SIGNAL_RE.test(code);
  }

  return false;
}

export const fileParsingAndPrototypeChecks: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcParse — Archive, Prototype, XML & ReDoS Parser Auditor',
  description:
    'Detects Zip-Slip archive extraction without path containment, recursive merge prototype pollution, unsafe XML XXE parsing options, and catastrophic nested-quantifier regexes (ReDoS).',
  bugClasses: [BUG_ZIP_SLIP, BUG_PROTO, BUG_XXE, BUG_REDOS, BUG_COMMA_STRIP, BUG_PREFIX_PARSEINT],
  run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(normPath)) continue;
      if (!CODE_EXT_RE.test(normPath)) continue;

      const raw = file.readText();
      if (!raw.trim()) continue;
      checksEvaluated++;
      const isPy = normPath.endsWith('.py');
      const code = isPy ? raw : getStrippedCode(file);

      // 1. Zip-Slip
      if (ARCHIVE_LIB_RE.test(code)) {
        const zipHit = ZIP_WRITE_RE.exec(code);
        if (zipHit && !ZIP_SLIP_GUARD_RE.test(code)) {
          const line = findLineNumber(raw, zipHit.index);
          findings.push({
            id: `${BUG_ZIP_SLIP}-${normPath}-${line}`,
            auditorId: AUDITOR_ID,
            bugClass: BUG_ZIP_SLIP,
            severity: 'P0',
            title: `Zip-Slip archive extraction risk in ${normPath}`,
            detail:
              'Extracting archive entries without verifying resolved target paths stay within the destination directory (+ path.sep) enables arbitrary file overwrite (CWE-22).',
            evidence: zipHit[0].slice(0, 120),
            filePath: normPath,
            line,
            recommendation:
              'Resolve each entry path with path.resolve(dest, entryName) and reject any entry that does not start with path.resolve(dest) + path.sep (and reject symlinks).'
          });
        }
      }

      // 2. Prototype pollution in recursive merge
      if (!isPy) {
        MERGE_LOOP_RE.lastIndex = 0;
        let m: RegExpExecArray | null;
        while ((m = MERGE_LOOP_RE.exec(code)) !== null) {
          const keyVar = m[1] ?? m[2];
          if (!keyVar) continue;
          const bodyWin = code.slice(m.index, Math.min(code.length, m.index + 420));
          const assignsDynamic = new RegExp(`\\w+\\s*\\[\\s*${keyVar}\\s*\\]\\s*=`).test(bodyWin);
          const isRecursiveOrNested =
            /\b(?:merge|assign|extend|clone|deepMerge|copy)\b/i.test(bodyWin) ||
            new RegExp(`typeof\\s+\\w+\\s*\\[\\s*${keyVar}\\s*\\]\\s*===\\s*['"]object['"]`).test(bodyWin);
          if (assignsDynamic && isRecursiveOrNested && !PROTO_GUARD_RE.test(bodyWin)) {
            const line = findLineNumber(raw, m.index);
            findings.push({
              id: `${BUG_PROTO}-${normPath}-${line}`,
              auditorId: AUDITOR_ID,
              bugClass: BUG_PROTO,
              severity: 'P1',
              title: `Unsafe recursive object merge (prototype pollution risk) in ${normPath}`,
              detail:
                'Copying dynamic keys recursively onto plain objects without blocking __proto__, constructor, and prototype enables prototype pollution (CWE-1321).',
              evidence: bodyWin.replace(/\s+/g, ' ').slice(0, 120),
              filePath: normPath,
              line,
              recommendation:
                'Skip "__proto__", "constructor", and "prototype" keys, check Object.hasOwn(), or use Map / Object.create(null).'
            });
            break;
          }
        }
      }

      // 3. XML XXE
      const xxeHit = XXE_UNSAFE_OPTS_RE.exec(code);
      if (xxeHit) {
        const line = findLineNumber(raw, xxeHit.index);
        findings.push({
          id: `${BUG_XXE}-${normPath}-${line}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_XXE,
          severity: 'P0',
          title: `XML parser enables external entity resolution (XXE) in ${normPath}`,
          detail:
            'Enabling noent, dtdload, or resolve_entities allows attackers to read local files or trigger SSRF via crafted XML payloads (CWE-611).',
          evidence: xxeHit[0],
          filePath: normPath,
          line,
          recommendation: 'Disable DTD loading and external entity resolution explicitly (noent: false, resolve_entities=False).'
        });
      } else if (isPy && PY_UNSAFE_XML_RE.test(code) && !PY_DEFUSED_XML_RE.test(code)) {
        const pyMatch = PY_UNSAFE_XML_RE.exec(code)!;
        const line = findLineNumber(raw, pyMatch.index);
        findings.push({
          id: `${BUG_XXE}-py-${normPath}-${line}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_XXE,
          severity: 'P0',
          title: `Unsafe Python stdlib XML parser import in ${normPath}`,
          detail: 'Standard Python xml.etree/dom/sax modules are vulnerable to entity expansion and XXE attacks on untrusted XML.',
          evidence: pyMatch[0],
          filePath: normPath,
          line,
          recommendation: 'Switch to defusedxml equivalents for parsing untrusted XML inputs.'
        });
      }

      // 4. ReDoS nested quantifiers in new RegExp(...) or literals (skip pure comment/auditor regex strings)
      const regExpCtorRe = /\bnew\s+RegExp\s*\(\s*(['"`])((?:\\.|(?!\1).)+)\1/g;
      let rm: RegExpExecArray | null;
      while ((rm = regExpCtorRe.exec(code)) !== null) {
        const pattern = rm[2] ?? '';
        if (REDOS_PATTERN_RE.test(pattern)) {
          const line = findLineNumber(raw, rm.index);
          findings.push({
            id: `${BUG_REDOS}-${normPath}-${line}`,
            auditorId: AUDITOR_ID,
            bugClass: BUG_REDOS,
            severity: 'P1',
            title: `Catastrophic backtracking (ReDoS) regex in ${normPath}`,
            detail:
              'Nested quantifiers such as (a+)+ or ([a-z]+)* can cause exponential CPU stalls on crafted input strings (CWE-1333).',
            evidence: pattern.slice(0, 100),
            filePath: normPath,
            line,
            recommendation: 'Rewrite the pattern to remove nested quantifiers, use atomic/possessive alternatives, or enforce bounded input lengths.'
          });
          break;
        }
      }

      // 5. Blind comma stripping in JS/TS numeric parsers (call-scoped guard check; P1 reliability/data-parsing defect)
      if (!isPy) {
        const moduleIntRegexNames = collectModuleIntRegexNames(code);
        BLIND_COMMA_STRIP_RE.lastIndex = 0;
        let cm: RegExpExecArray | null;
        while ((cm = BLIND_COMMA_STRIP_RE.exec(code)) !== null) {
          const localScope = extractEnclosingScope(code, cm.index, 240, 240);
          if (VALID_THOUSANDS_GUARD_RE.test(localScope)) continue;
          if (!commaStripFlowsIntoNumericParse(code, cm.index, cm[0].length)) continue;
          const line = findLineNumber(raw, cm.index);
          findings.push({
            id: `${BUG_COMMA_STRIP}-${normPath}-${line}`,
            auditorId: AUDITOR_ID,
            bugClass: BUG_COMMA_STRIP,
            severity: 'P1',
            title: `Blind comma stripping in numeric parser in ${normPath}`,
            detail:
              'Removing all commas unconditionally before numeric parsing silently turns decimal-comma inputs (e.g., "1,5") into integers (15), causing 10x/100x wrong calculations without an error.',
            evidence: cm[0],
            filePath: normPath,
            line,
            recommendation:
              'Validate strict thousands grouping (/^\\d{1,3}(?:,\\d{3})+(?:\\.\\d+)?$/) or use a locale-aware parser / stripValidThousandsCommas helper and reject ambiguous comma-decimal strings.'
          });
        }

        // 6. Unguarded prefix-truncating parseInt(..., 10) on user text input
        PARSE_INT_RADIX10_RE.lastIndex = 0;
        let pm: RegExpExecArray | null;
        while ((pm = PARSE_INT_RADIX10_RE.exec(code)) !== null) {
          const argExpr = (pm[1] ?? '').trim();
          if (!argExpr || SAFE_PARSEINT_ARG_RE.test(argExpr)) continue;
          if (isInsideGuardedStrictIntHelper(code, pm.index, moduleIntRegexNames)) continue;
          const winStart = Math.max(0, pm.index - 320);
          const winEnd = Math.min(code.length, pm.index + 280);
          const scope = code.slice(winStart, winEnd);
          if (!USER_INPUT_SIGNAL_RE.test(scope)) continue;
          if (STRICT_INT_GUARD_RE.test(scope)) continue;
          if (
            moduleIntRegexNames.some((n) => new RegExp(`\\b${n}\\.test\\s*\\(`).test(scope)) ||
            /\b[A-Z0-9_]*(?:INT|DIGIT|WHOLE)[A-Z0-9_]*_RE(?:GEX)?\.test\s*\(/.test(scope)
          ) {
            continue;
          }
          const line = findLineNumber(raw, pm.index);
          findings.push({
            id: `${BUG_PREFIX_PARSEINT}-${normPath}-${line}`,
            auditorId: AUDITOR_ID,
            bugClass: BUG_PREFIX_PARSEINT,
            severity: 'P1',
            title: `Unguarded prefix-truncating parseInt() on user input in ${normPath}`,
            detail:
              'Calling Number.parseInt(value, 10) or parseInt(value, 10) without full-string digit validation silently accepts malformed suffixes such as "2.5" -> 2 or "24abc" -> 24.',
            evidence: pm[0].slice(0, 120),
            filePath: normPath,
            line,
            recommendation:
              'Validate full-string integer syntax (/^\\s*[+-]?\\d+\\s*$/) before calling Number.parseInt(value, 10), or use a shared parseStrictInt helper.'
          });
          break;
        }
      }
    }

    if (checksEvaluated === 0) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'No source files matched parser/prototype security scanning criteria.',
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
