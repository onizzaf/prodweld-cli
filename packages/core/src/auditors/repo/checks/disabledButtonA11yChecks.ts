import { stripHtmlCommentsPreserveLines } from '../../../analysis/cspPolicyAnalyzer.js';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../../types.js';
import { findLineNumber, getStrippedCode } from '../lexingHelpers.js';
import { getProductionFiles } from '../../../runner/posixPathUtils.js';

const AUDITOR_ID = 'disabled-button-a11y';
const BUG_CLASS = 'unstyled-disabled-button';
const BUG_PORTAL_RACE = 'portal-modal-useeffect-webkit-race';
const BUG_KEYPAD_CONTRACT = 'virtual-keypad-separator-or-fallback-shadow';

const PORTAL_DIALOG_RE = /\bcreatePortal\s*\(/;
const DIALOG_MODAL_SIGNAL_RE = /role\s*=\s*["']dialog["']|aria-modal|modal-open/;
const MODAL_EFFECT_RACE_BODY_RE =
  /classList\.add\s*\([^)]*modal|overflow\s*=\s*['"]hidden['"]|addEventListener\s*\(\s*['"]keydown['"][\s\S]{0,240}Escape/;
// Digest §3: webkit-modal-opener-focus-restore — capturing document.activeElement as opener without explicit trigger ref fallback
const MODAL_ACTIVE_ELEMENT_CAPTURE_RE = /(?<![=!<>])=\s*(?:\(\s*)?document\.activeElement\b/;
const MODAL_ESCAPE_HANDLER_RE = /['"]Escape['"]/;
const MODAL_FOCUS_RESTORE_CALL_RE = /\.focus\s*\(/;
const MODAL_EXPLICIT_OPENER_GUARD_RE =
  /\b(?:openerRef|triggerRef|returnFocusRef|returnFocusTo|openerEl|triggerEl|openerElement|triggerElement|fallbackFocus|restoreFocusTo|lastFocusedTrigger|captureModalOpener|restoreModalOpener|restoreFocus|previousOpener)\b|activeElement\s*!==\s*document\.body|document\.body\s*!==\s*activeElement|instanceof\s+HTMLButtonElement/;
const VIRTUAL_KEYPAD_FILE_RE =
  /\b(?:registerKeypadHandler|onKeypadPress|handleKeypadKey|virtualKeypad)\b/;
const DECIMAL_INPUT_SIGNAL_RE =
  /\b(?:decimal|parseFloat|allowDecimal)\b|inputMode\s*=\s*\{?\s*['"]decimal['"]/i;
const DIGIT_ONLY_KEY_FILTER_RE =
  /\/\^\[0-9\]\$\/|\/\^\\d\$\/|!\s*\/\^\[0-9\]\$\/\.test/;
const KEYPAD_SWALLOW_EARLY_RETURN_RE =
  /if\s*\(\s*![A-Za-z_$][\w$.]*\.current\s*\)\s*(?:\{\s*)?return\s*;/;

const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|\.git|dist|out|coverage|fixtures|\.next|playwright-report|test-results)\//i;
const EXCLUDED_SOURCE_RE = /\.(?:test|spec)\.[a-z]+$|\.auditor\.[a-z]+$|\.d\.ts$/i;
const MARKUP_FILE_RE = /\.(?:tsx|jsx|html?)$/i;
const CSS_FILE_RE = /\.css$/i;

const CSS_VISUAL_CUE_RE =
  /(?:^|[;\s])(?:opacity|cursor|background(?:-color|-image)?|color|filter|pointer-events|border(?:-color)?|box-shadow)\s*:/i;

const DISABLED_INLINE_STYLE_CUE_RE =
  /\bdisabled:(?:opacity|cursor|bg|text|border|grayscale|pointer-events|shadow|ring)-|\bdisabled:grayscale\b|\bdisabled:opacity-\[|\bcursor-not-allowed\b|\bopacity-(?:30|40|45|50|60|70|75)\b|\baria-disabled:(?:opacity|cursor|bg|text|grayscale|pointer-events)-|\bdata-\[disabled\]:/;

const INLINE_STYLE_DISABLED_RE = /\bstyle\s*=\s*(?:\{\{[\s\S]*?\b(?:opacity|cursor)\b[\s\S]*?\}\}|["'][^"']*\b(?:opacity|cursor)\s*:)/i;

interface DisabledCssIndex {
  hasGlobalButtonDisabledCss: boolean;
  styledClasses: Set<string>;
}

function stripCssCommentsPreserveLines(css: string): string {
  return css.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '));
}

function stripCssNotPseudo(selector: string): string {
  let out = '';
  let i = 0;
  const lower = selector.toLowerCase();
  while (i < selector.length) {
    if (lower.startsWith(':not(', i)) {
      let depth = 1;
      i += 5;
      while (i < selector.length && depth > 0) {
        if (selector[i] === '(') depth++;
        else if (selector[i] === ')') depth--;
        i++;
      }
      continue;
    }
    out += selector[i]!;
    i++;
  }
  return out;
}

function splitTopLevelCommas(text: string): string[] {
  const parts: string[] = [];
  let parenDepth = 0;
  let bracketDepth = 0;
  let quote: '\'' | '"' | null = null;
  let start = 0;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (quote) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '\'' || ch === '"') {
      quote = ch;
    } else if (ch === '(') {
      parenDepth++;
    } else if (ch === ')') {
      parenDepth = Math.max(0, parenDepth - 1);
    } else if (ch === '[') {
      bracketDepth++;
    } else if (ch === ']') {
      bracketDepth = Math.max(0, bracketDepth - 1);
    } else if (ch === ',' && parenDepth === 0 && bracketDepth === 0) {
      parts.push(text.slice(start, i).trim());
      start = i + 1;
    }
  }
  parts.push(text.slice(start).trim());
  return parts.filter(Boolean);
}

function extractCssDisabledTargetsFromBlock(
  cssBody: string,
  index: DisabledCssIndex
): void {
  let i = 0;
  const n = cssBody.length;

  while (i < n) {
    while (i < n && /\s/.test(cssBody[i]!)) i++;
    if (i >= n) break;

    const preludeStart = i;
    let quote: '\'' | '"' | null = null;
    while (i < n) {
      const ch = cssBody[i]!;
      if (quote) {
        if (ch === '\\') {
          i += 2;
          continue;
        }
        if (ch === quote) quote = null;
        i++;
        continue;
      }
      if (ch === '\'' || ch === '"') {
        quote = ch;
        i++;
        continue;
      }
      if (ch === '{' || ch === ';') break;
      i++;
    }

    if (i >= n) break;
    if (cssBody[i] === ';') {
      i++;
      continue;
    }

    const prelude = cssBody.slice(preludeStart, i).trim();
    const blockStart = i + 1;
    let depth = 1;
    i = blockStart;
    quote = null;

    while (i < n && depth > 0) {
      const ch = cssBody[i]!;
      if (quote) {
        if (ch === '\\') {
          i += 2;
          continue;
        }
        if (ch === quote) quote = null;
        i++;
        continue;
      }
      if (ch === '\'' || ch === '"') {
        quote = ch;
      } else if (ch === '{') {
        depth++;
      } else if (ch === '}') {
        depth--;
      }
      i++;
    }

    const blockInner = cssBody.slice(blockStart, depth === 0 ? i - 1 : i);
    if (!prelude) continue;

    if (prelude.startsWith('@')) {
      const lowerPrelude = prelude.toLowerCase();
      if (
        lowerPrelude.startsWith('@media') ||
        lowerPrelude.startsWith('@supports') ||
        lowerPrelude.startsWith('@layer') ||
        lowerPrelude.startsWith('@scope') ||
        lowerPrelude.startsWith('@container')
      ) {
        extractCssDisabledTargetsFromBlock(blockInner, index);
      }
      continue;
    }

    if (!CSS_VISUAL_CUE_RE.test(blockInner)) continue;

    for (const rawSel of splitTopLevelCommas(prelude)) {
      const cleanedSel = stripCssNotPseudo(rawSel).trim();
      if (!/:disabled\b|\[disabled(?:=|\])/i.test(cleanedSel)) continue;

      // Get the rightmost compound selector (subject of the selector)
      const subjectMatch = /([^\s>+~]+)\s*$/.exec(cleanedSel);
      const subject = (subjectMatch?.[1] ?? cleanedSel).trim();

      // Ignore rules scoped explicitly to non-button form controls
      if (/^(?:input|select|textarea|fieldset|optgroup|option)\b/i.test(subject)) {
        continue;
      }

      const classTokens = [...subject.matchAll(/\.([A-Za-z_-][A-Za-z0-9_-]*)/g)].map((m) => m[1]!);
      if (classTokens.length > 0) {
        for (const cls of classTokens) {
          index.styledClasses.add(cls);
        }
      } else if (
        /^(?:button)?(?::disabled|\[disabled(?:=[^\]]*)?\])/i.test(subject) ||
        /\bbutton(?::disabled|\[disabled)/i.test(subject)
      ) {
        index.hasGlobalButtonDisabledCss = true;
      }
    }
  }
}

function buildDisabledCssIndex(files: ReadonlyArray<{ relPath: string; readText: () => string }>): DisabledCssIndex {
  const index: DisabledCssIndex = {
    hasGlobalButtonDisabledCss: false,
    styledClasses: new Set<string>()
  };

  for (const file of files) {
    const normPath = file.relPath.replace(/\\/g, '/');
    if (SKIP_PATH_RE.test(normPath) || !CSS_FILE_RE.test(normPath)) continue;
    const rawCss = file.readText();
    if (!rawCss || !/disabled/i.test(rawCss)) continue;
    const cleaned = stripCssCommentsPreserveLines(rawCss);
    extractCssDisabledTargetsFromBlock(cleaned, index);
  }

  return index;
}

function skipQuotedLiteral(src: string, startQuoteIdx: number): number {
  const quote = src[startQuoteIdx];
  if (quote === '`') {
    let i = startQuoteIdx + 1;
    while (i < src.length) {
      const ch = src[i]!;
      if (ch === '\\' && i + 1 < src.length) {
        i += 2;
        continue;
      }
      if (ch === '$' && src[i + 1] === '{') {
        i = skipBraceBlock(src, i + 1);
        continue;
      }
      i++;
      if (ch === '`') break;
    }
    return i;
  }

  let i = startQuoteIdx + 1;
  while (i < src.length) {
    const ch = src[i]!;
    if (ch === '\\' && i + 1 < src.length) {
      i += 2;
      continue;
    }
    i++;
    if (ch === quote) break;
  }
  return i;
}

function skipBraceBlock(src: string, openBraceIdx: number): number {
  if (src[openBraceIdx] !== '{') return openBraceIdx + 1;
  let depth = 0;
  let i = openBraceIdx;
  while (i < src.length) {
    const ch = src[i]!;
    if (ch === '\'' || ch === '"' || ch === '`') {
      i = skipQuotedLiteral(src, i);
      continue;
    }
    if (ch === '{') depth++;
    else if (ch === '}') {
      depth--;
      if (depth === 0) return i + 1;
    }
    i++;
  }
  return src.length;
}

function extractBalancedOpeningTag(
  src: string,
  ltIndex: number,
  allowJsxBraces: boolean
): { tagText: string; endIndex: number } | null {
  if (ltIndex < 0 || src[ltIndex] !== '<') return null;
  let i = ltIndex + 1;
  let braceDepth = 0;

  while (i < src.length) {
    const ch = src[i]!;
    if (ch === '\'' || ch === '"' || (allowJsxBraces && ch === '`')) {
      i = skipQuotedLiteral(src, i);
      continue;
    }
    if (allowJsxBraces) {
      if (ch === '{') {
        braceDepth++;
        i++;
        continue;
      }
      if (ch === '}') {
        if (braceDepth > 0) braceDepth--;
        i++;
        continue;
      }
    }
    if (ch === '>' && braceDepth === 0) {
      return { tagText: src.slice(ltIndex, i + 1), endIndex: i + 1 };
    }
    i++;
  }
  return null;
}

interface ParsedAttr {
  name: string;
  rawValue: string | null;
}

function parseOpeningTagAttributes(tagText: string, allowJsxBraces: boolean): ParsedAttr[] {
  const attrs: ParsedAttr[] = [];
  const nameMatch = /^<\s*[A-Za-z_][\w$.-]*/.exec(tagText);
  if (!nameMatch) return attrs;

  let i = nameMatch[0].length;
  const n = tagText.length;

  while (i < n) {
    while (i < n && /\s/.test(tagText[i]!)) i++;
    if (i >= n || tagText[i] === '>' || (tagText[i] === '/' && tagText[i + 1] === '>')) {
      break;
    }
    if (allowJsxBraces && tagText[i] === '{') {
      i = skipBraceBlock(tagText, i);
      continue;
    }

    const attrStart = i;
    while (i < n && /[\w:-]/.test(tagText[i]!)) i++;
    const name = tagText.slice(attrStart, i);
    if (!name) {
      i++;
      continue;
    }

    while (i < n && /\s/.test(tagText[i]!)) i++;
    if (tagText[i] !== '=') {
      attrs.push({ name, rawValue: null });
      continue;
    }

    i++;
    while (i < n && /\s/.test(tagText[i]!)) i++;
    if (i >= n) {
      attrs.push({ name, rawValue: '' });
      break;
    }

    const valStart = i;
    if (tagText[i] === '\'' || tagText[i] === '"' || (allowJsxBraces && tagText[i] === '`')) {
      i = skipQuotedLiteral(tagText, i);
    } else if (allowJsxBraces && tagText[i] === '{') {
      i = skipBraceBlock(tagText, i);
    } else {
      while (i < n && !/[\s/>]/.test(tagText[i]!)) i++;
    }
    attrs.push({ name, rawValue: tagText.slice(valStart, i) });
  }

  return attrs;
}

function collectLocalClassStringConsts(cleaned: string): Map<string, string> {
  const consts = new Map<string, string>();
  const re =
    /\bconst\s+([A-Za-z_$][\w$]*)\s*(?::\s*string)?\s*=\s*(?:(['"])((?:\\.|(?!\2)[\s\S])*?)\2|`([^`$]*(?:\$(?!\{)[^`$]*)*)`)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(cleaned)) !== null) {
    const name = m[1];
    const value = m[3] ?? m[4];
    if (name && value !== undefined) {
      consts.set(name, value);
    }
  }
  return consts;
}

function extractResolvedClassValuesFromExpr(
  rawValue: string | null,
  localConsts: ReadonlyMap<string, string>
): string[] {
  if (!rawValue || localConsts.size === 0) return [];
  const trimmed = rawValue.trim();
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) return [];
  const withoutLiterals = trimmed
    .replace(/(['"])(?:\\.|(?!\1)[\s\S])*?\1/g, ' ')
    .replace(/`[^`]*`/g, (tmpl) => {
      const exprs: string[] = [];
      for (const em of tmpl.matchAll(/\$\{([\s\S]*?)\}/g)) {
        exprs.push(em[1] ?? '');
      }
      return ` ${exprs.join(' ')} `;
    });
  const resolved: string[] = [];
  for (const idMatch of withoutLiterals.matchAll(/\b([A-Za-z_$][\w$]*)\b/g)) {
    const val = localConsts.get(idMatch[1]!);
    if (val !== undefined) resolved.push(val);
  }
  return resolved;
}

function extractClassTokensFromAttrValue(rawValue: string | null): string[] {
  if (!rawValue) return [];
  const trimmed = rawValue.trim();
  const tokens = new Set<string>();

  const addSplit = (s: string): void => {
    for (const part of s.split(/\s+/)) {
      const clean = part.trim();
      if (clean && /^[A-Za-z_-][A-Za-z0-9_-]*$/.test(clean)) {
        tokens.add(clean);
      }
    }
  };

  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    addSplit(trimmed.slice(1, -1));
    return [...tokens];
  }

  // JSX expression: extract string literals and static template literal segments
  for (const m of trimmed.matchAll(/(['"])((?:\\.|(?!\1)[\s\S])*?)\1/g)) {
    addSplit(m[2] ?? '');
  }
  for (const tmpl of trimmed.matchAll(/`([\s\S]*?)`/g)) {
    const body = (tmpl[1] ?? '').replace(/\$\{[\s\S]*?\}/g, ' ');
    addSplit(body);
  }

  return [...tokens];
}

export const disabledButtonA11yChecks: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcTactile — Disabled Button Visual Affordance Auditor',
  description:
    'Detects disabled <button> elements in JSX, TSX, and HTML that omit explicit disabled visual cues in utility classes or repository CSS :disabled rules.',
  bugClasses: [BUG_CLASS, BUG_PORTAL_RACE, BUG_KEYPAD_CONTRACT],
  run(ctx) {
    const cssIndex = buildDisabledCssIndex(getProductionFiles(ctx));
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(normPath) || EXCLUDED_SOURCE_RE.test(normPath)) continue;
      const isMarkup = MARKUP_FILE_RE.test(normPath);
      const isScript = /\.(?:ts|js)$/i.test(normPath);
      if (!isMarkup && !isScript) continue;

      const rawText = file.readText();
      if (!rawText) continue;

      const isHtml = /\.html?$/i.test(normPath);
      const cleaned = isHtml
        ? stripHtmlCommentsPreserveLines(rawText)
        : getStrippedCode(file);

      // Check virtual keypad separator drop or fallback-shadowing early return
      if (!isHtml && VIRTUAL_KEYPAD_FILE_RE.test(cleaned)) {
        checksEvaluated++;
        const dropsDecimalSeparator =
          DECIMAL_INPUT_SIGNAL_RE.test(cleaned) &&
          DIGIT_ONLY_KEY_FILTER_RE.test(cleaned) &&
          !/['"]\.['"]|\\\./.test(DIGIT_ONLY_KEY_FILTER_RE.exec(cleaned)?.[0] ?? '');
        const swallowsFallback =
          KEYPAD_SWALLOW_EARLY_RETURN_RE.test(cleaned) &&
          !/if\s*\(\s*![A-Za-z_$][\w$.]*\.current\s*\)\s*(?:\{\s*)?return\s+false\b/.test(cleaned);
        if (dropsDecimalSeparator || swallowsFallback) {
          const hit = dropsDecimalSeparator
            ? DIGIT_ONLY_KEY_FILTER_RE.exec(cleaned)
            : KEYPAD_SWALLOW_EARLY_RETURN_RE.exec(cleaned);
          const line = hit ? findLineNumber(rawText, hit.index) : 1;
          findings.push({
            id: `${BUG_KEYPAD_CONTRACT}-${normPath}-${line}`,
            auditorId: AUDITOR_ID,
            bugClass: BUG_KEYPAD_CONTRACT,
            severity: 'P1',
            title: dropsDecimalSeparator
              ? `Virtual keypad handler drops decimal separator key in ${normPath}`
              : `Virtual keypad handler swallows keys instead of returning false in ${normPath}`,
            detail: dropsDecimalSeparator
              ? 'A custom on-screen keypad filter accepts only digits [0-9] in a decimal-capable context, preventing touch users from entering ".".'
              : 'Returning undefined/bare return when the active target ref is null shadows fallback dispatch to the focused input element.',
            evidence: hit?.[0] ?? 'virtual keypad contract violation',
            filePath: normPath,
            line,
            recommendation: dropsDecimalSeparator
              ? 'Allow the required separator key (e.g., "." or locale decimal token) in the virtual keypad filter.'
              : 'Return false when activeRef.current is null so the keypad caller can dispatch to the fallback focused input.'
          });
        }
      }

      if (!isMarkup) continue;
      checksEvaluated++;

      // Check React portal modal useEffect scroll-lock / Escape WebKit race + WebKit opener focus-restore drop
      let flaggedPortalRace = false;
      if (
        !isHtml &&
        PORTAL_DIALOG_RE.test(cleaned) &&
        DIALOG_MODAL_SIGNAL_RE.test(cleaned) &&
        /\buseEffect\s*\(/.test(cleaned) &&
        !/\buseLayoutEffect\s*\(/.test(cleaned)
      ) {
        const effMatch = /\buseEffect\s*\(/.exec(cleaned);
        if (effMatch) {
          const effWin = cleaned.slice(effMatch.index, Math.min(cleaned.length, effMatch.index + 650));
          if (MODAL_EFFECT_RACE_BODY_RE.test(effWin)) {
            flaggedPortalRace = true;
            const line = findLineNumber(rawText, effMatch.index);
            findings.push({
              id: `${BUG_PORTAL_RACE}-${normPath}-${line}`,
              auditorId: AUDITOR_ID,
              bugClass: BUG_PORTAL_RACE,
              severity: 'P1',
              title: `Portal modal uses async useEffect for scroll-lock or Escape listener in ${normPath}`,
              detail:
                'React portal dialogs that attach root scroll-lock classes or Escape keydown listeners in useEffect paint before those invariants are active, causing WebKit/Safari race failures.',
              evidence: `useEffect() in portal modal (line ${line})`,
              filePath: normPath,
              line,
              recommendation:
                'Switch the scroll-lock and Escape keydown listener hook in portal modals from useEffect to synchronous useLayoutEffect.'
            });
          }
        }
      }

      if (
        !isHtml &&
        !flaggedPortalRace &&
        PORTAL_DIALOG_RE.test(cleaned) &&
        DIALOG_MODAL_SIGNAL_RE.test(cleaned) &&
        MODAL_ESCAPE_HANDLER_RE.test(cleaned) &&
        MODAL_FOCUS_RESTORE_CALL_RE.test(cleaned) &&
        MODAL_ACTIVE_ELEMENT_CAPTURE_RE.test(cleaned) &&
        !MODAL_EXPLICIT_OPENER_GUARD_RE.test(cleaned)
      ) {
        const aeMatch = MODAL_ACTIVE_ELEMENT_CAPTURE_RE.exec(cleaned);
        const line = aeMatch ? findLineNumber(rawText, aeMatch.index) : 1;
        findings.push({
          id: `${BUG_PORTAL_RACE}-webkit-opener-${normPath}-${line}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_PORTAL_RACE,
          severity: 'P1',
          title: `Portal modal Escape-close relies solely on document.activeElement for focus restore (WebKit body drop) in ${normPath}`,
          detail:
            'In Safari/WebKit, pointer clicks on <button> openers do not move document.activeElement off document.body; restoring focus strictly from document.activeElement strands keyboard focus on document.body after Escape close.',
          evidence: `document.activeElement focus restore without openerRef/triggerRef fallback (line ${line})`,
          filePath: normPath,
          line,
          recommendation:
            'Pass an explicit openerRef / triggerRef (or guard activeElement !== document.body with a trigger fallback) when restoring focus on portal modal close.'
        });
      }

      const buttonOpenRe = isHtml ? /<button(?=\s|>|\/)/gi : /<button(?=\s|>|\/)/g;
      const localClassConsts = isHtml ? new Map<string, string>() : collectLocalClassStringConsts(cleaned);
      let match: RegExpExecArray | null;

      while ((match = buttonOpenRe.exec(cleaned)) !== null) {
        const tag = extractBalancedOpeningTag(cleaned, match.index, !isHtml);
        if (!tag) continue;
        buttonOpenRe.lastIndex = tag.endIndex;

        const attrs = parseOpeningTagAttributes(tag.tagText, !isHtml);
        const disabledAttr = attrs.find((a) => a.name.toLowerCase() === 'disabled');
        if (!disabledAttr) continue;

        if (
          disabledAttr.rawValue !== null &&
          /^(?:\{\s*false\s*\}|["']false["'])$/.test(disabledAttr.rawValue.trim())
        ) {
          continue;
        }

        if (
          DISABLED_INLINE_STYLE_CUE_RE.test(tag.tagText) ||
          INLINE_STYLE_DISABLED_RE.test(tag.tagText)
        ) {
          continue;
        }

        if (cssIndex.hasGlobalButtonDisabledCss) {
          continue;
        }

        const classAttr = attrs.find((a) =>
          isHtml ? a.name.toLowerCase() === 'class' : a.name === 'className' || a.name === 'class'
        );
        const resolvedConstClasses = isHtml
          ? []
          : extractResolvedClassValuesFromExpr(classAttr?.rawValue ?? null, localClassConsts);
        if (resolvedConstClasses.some((val) => DISABLED_INLINE_STYLE_CUE_RE.test(val))) {
          continue;
        }
        const buttonClasses = extractClassTokensFromAttrValue(classAttr?.rawValue ?? null);
        for (const val of resolvedConstClasses) {
          for (const part of val.split(/\s+/)) {
            const clean = part.trim();
            if (clean && /^[A-Za-z_-][A-Za-z0-9_-]*$/.test(clean)) {
              buttonClasses.push(clean);
            }
          }
        }
        if (buttonClasses.some((cls) => cssIndex.styledClasses.has(cls))) {
          continue;
        }

        const line = findLineNumber(rawText, match.index);
        findings.push({
          id: `unstyled-disabled-button-${normPath}-${line}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_CLASS,
          severity: 'P2',
          title: `Disabled <button> lacks explicit disabled visual styling in ${normPath}`,
          detail:
            'This disabled <button> has neither utility disabled visual cues (disabled:opacity-*, disabled:cursor-not-allowed, cursor-not-allowed, opacity-30..75, aria-disabled:*) nor a matching CSS :disabled rule.',
          evidence: `${tag.tagText.replace(/\s+/g, ' ').slice(0, 140)} (line ${line})`,
          filePath: normPath,
          line,
          recommendation:
            'Add disabled visual cues such as disabled:opacity-50 disabled:cursor-not-allowed (or define .className:disabled / button:disabled in your stylesheet).'
        });
      }
    }

    if (checksEvaluated === 0) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'No .tsx, .jsx, or .html files found in repository.',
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
