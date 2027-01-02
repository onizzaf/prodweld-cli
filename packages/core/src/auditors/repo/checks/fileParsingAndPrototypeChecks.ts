import { parseSourceFile, walkAst } from '../../../analysis/astHelper.js';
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

// 4. ReDoS linear-time balanced-group quantifier & overlapping alternation analyzer (CWE-1333)
const BIT_DIGIT = 1;
const BIT_LOWER = 2;
const BIT_UPPER = 4;
const BIT_UNDER = 8;
const BIT_HWS = 16;
const BIT_NL = 32;
const BIT_OTHER = 64;
const BIT_WORD = BIT_DIGIT | BIT_LOWER | BIT_UPPER | BIT_UNDER;
const BIT_WS = BIT_HWS | BIT_NL;
const BIT_ALL = 127;
const BIT_DOT = BIT_ALL & ~BIT_NL;

interface CharSummary {
  exact: Set<string> | null;
  mask: number;
  extraExactChars?: Set<string>;
  excludedChars?: Set<string>;
}

function charToMaskBit(ch: string): number {
  const code = ch.charCodeAt(0);
  if (code >= 48 && code <= 57) return BIT_DIGIT;
  if (code >= 97 && code <= 122) return BIT_LOWER;
  if (code >= 65 && code <= 90) return BIT_UPPER;
  if (code === 95) return BIT_UNDER;
  if (code === 10 || code === 13) return BIT_NL;
  if (code === 32 || code === 9 || code === 12 || code === 11) return BIT_HWS;
  return BIT_OTHER;
}

function exactCharSummary(ch: string): CharSummary {
  return { exact: new Set([ch]), mask: 0 };
}

function broadCharSummary(mask: number): CharSummary {
  return { exact: null, mask };
}

function summaryToMask(s: CharSummary): number {
  if (!s.exact) return s.mask;
  let mask = 0;
  for (const ch of s.exact) mask |= charToMaskBit(ch);
  return mask;
}

function summariesOverlap(a: CharSummary, b: CharSummary): boolean {
  if (a.exact && b.exact) {
    for (const ch of a.exact) {
      if (b.exact.has(ch)) return true;
    }
    return false;
  }
  if (a.exact && !b.exact) {
    for (const ch of a.exact) {
      if (b.excludedChars?.has(ch)) continue;
      if (b.extraExactChars?.has(ch)) return true;
      if ((charToMaskBit(ch) & b.mask) !== 0) return true;
    }
    return false;
  }
  if (!a.exact && b.exact) {
    for (const ch of b.exact) {
      if (a.excludedChars?.has(ch)) continue;
      if (a.extraExactChars?.has(ch)) return true;
      if ((charToMaskBit(ch) & a.mask) !== 0) return true;
    }
    return false;
  }
  if ((a.mask & b.mask) !== 0) return true;
  if (a.extraExactChars && b.extraExactChars) {
    for (const ch of a.extraExactChars) {
      if (b.extraExactChars.has(ch)) return true;
    }
  }
  if (a.extraExactChars) {
    for (const ch of a.extraExactChars) {
      if (!b.excludedChars?.has(ch) && (charToMaskBit(ch) & b.mask) !== 0) return true;
    }
  }
  if (b.extraExactChars) {
    for (const ch of b.extraExactChars) {
      if (!a.excludedChars?.has(ch) && (charToMaskBit(ch) & a.mask) !== 0) return true;
    }
  }
  return false;
}

function mergeSummaries(a: CharSummary | null, b: CharSummary | null): CharSummary | null {
  if (!a) return b;
  if (!b) return a;
  if (a.exact && b.exact && a.exact.size + b.exact.size <= 16) {
    return { exact: new Set([...a.exact, ...b.exact]), mask: 0 };
  }
  let mask = 0;
  const extra = new Set<string>();
  for (const s of [a, b]) {
    if (s.exact) {
      for (const ch of s.exact) {
        const bit = charToMaskBit(ch);
        if (bit === BIT_OTHER) extra.add(ch);
        else mask |= bit;
      }
    } else {
      mask |= s.mask;
      if (s.extraExactChars) {
        for (const ch of s.extraExactChars) extra.add(ch);
      }
    }
  }
  return {
    exact: null,
    mask,
    ...(extra.size > 0 && !(mask & BIT_OTHER) ? { extraExactChars: extra } : {})
  };
}

function parseTrailingQuantifier(
  pattern: string,
  pos: number
): { unbounded: boolean; hasQuant: boolean; nextPos: number } {
  if (pos >= pattern.length) return { unbounded: false, hasQuant: false, nextPos: pos };
  const ch = pattern[pos]!;
  if (ch === '*' || ch === '+') {
    let next = pos + 1;
    if (next < pattern.length && pattern[next] === '?') next++;
    return { unbounded: true, hasQuant: true, nextPos: next };
  }
  if (ch === '?') {
    let next = pos + 1;
    if (next < pattern.length && pattern[next] === '?') next++;
    return { unbounded: false, hasQuant: true, nextPos: next };
  }
  if (ch === '{') {
    let j = pos + 1;
    const minStart = j;
    while (j < pattern.length && pattern.charCodeAt(j) >= 48 && pattern.charCodeAt(j) <= 57) j++;
    if (j > minStart && j < pattern.length) {
      if (pattern[j] === '}') {
        let next = j + 1;
        if (next < pattern.length && pattern[next] === '?') next++;
        return { unbounded: false, hasQuant: true, nextPos: next };
      }
      if (pattern[j] === ',') {
        j++;
        const maxStart = j;
        while (j < pattern.length && pattern.charCodeAt(j) >= 48 && pattern.charCodeAt(j) <= 57) j++;
        if (j < pattern.length && pattern[j] === '}') {
          const isUnbounded = j === maxStart;
          let next = j + 1;
          if (next < pattern.length && pattern[next] === '?') next++;
          return { unbounded: isUnbounded, hasQuant: true, nextPos: next };
        }
      }
    }
  }
  return { unbounded: false, hasQuant: false, nextPos: pos };
}

function parseEscapeAtom(pattern: string, pos: number): { summary: CharSummary | null; nextPos: number } {
  if (pos + 1 >= pattern.length) return { summary: null, nextPos: pattern.length };
  const esc = pattern[pos + 1]!;
  switch (esc) {
    case 'b':
    case 'B':
      return { summary: null, nextPos: pos + 2 };
    case 'd':
      return { summary: broadCharSummary(BIT_DIGIT), nextPos: pos + 2 };
    case 'D':
      return { summary: broadCharSummary(BIT_ALL & ~BIT_DIGIT), nextPos: pos + 2 };
    case 'w':
      return { summary: broadCharSummary(BIT_WORD), nextPos: pos + 2 };
    case 'W':
      return { summary: broadCharSummary(BIT_ALL & ~BIT_WORD), nextPos: pos + 2 };
    case 's':
      return { summary: broadCharSummary(BIT_WS), nextPos: pos + 2 };
    case 'S':
      return { summary: broadCharSummary(BIT_ALL & ~BIT_WS), nextPos: pos + 2 };
    case 'n':
      return { summary: exactCharSummary('\n'), nextPos: pos + 2 };
    case 'r':
      return { summary: exactCharSummary('\r'), nextPos: pos + 2 };
    case 't':
      return { summary: exactCharSummary('\t'), nextPos: pos + 2 };
    case 'f':
      return { summary: exactCharSummary('\f'), nextPos: pos + 2 };
    case 'v':
      return { summary: exactCharSummary('\v'), nextPos: pos + 2 };
    case 'p':
    case 'P': {
      if (pattern[pos + 2] === '{') {
        const close = pattern.indexOf('}', pos + 3);
        if (close !== -1) {
          if (esc === 'p') {
            const prop = pattern.slice(pos + 3, close).trim();
            if (/^(?:White_Space|Space|Z|Zs|Zl|Zp|Separator|Space_Separator)$/i.test(prop)) {
              return { summary: broadCharSummary(BIT_WS), nextPos: close + 1 };
            }
            if (/^(?:N|Nd|Number|Decimal_Number)$/i.test(prop)) {
              return { summary: broadCharSummary(BIT_DIGIT | BIT_OTHER), nextPos: close + 1 };
            }
            if (/^(?:L|Lu|Ll|Lt|Lm|Lo|Letter|Alphabetic|ID_Start|ID_Continue|Script=.+)$/i.test(prop)) {
              return { summary: broadCharSummary(BIT_LOWER | BIT_UPPER | BIT_OTHER), nextPos: close + 1 };
            }
            if (/^(?:Emoji_Presentation|Extended_Pictographic)$/i.test(prop)) {
              return {
                summary: {
                  exact: null,
                  mask: BIT_OTHER,
                  excludedChars: new Set(['\uFE0E', '\uFE0F', '\u200D'])
                },
                nextPos: close + 1
              };
            }
            if (
              /^(?:Emoji|Symbol|S|So|Sm|Sc|Sk|Punctuation|P|Pc|Pd|Ps|Pe|Pi|Pf|Po)$/i.test(
                prop
              )
            ) {
              return { summary: broadCharSummary(BIT_OTHER), nextPos: close + 1 };
            }
          }
          return { summary: broadCharSummary(BIT_ALL), nextPos: close + 1 };
        }
      }
      return { summary: exactCharSummary(esc), nextPos: pos + 2 };
    }
    case 'u': {
      if (pattern[pos + 2] === '{') {
        const close = pattern.indexOf('}', pos + 3);
        if (close !== -1) {
          return { summary: broadCharSummary(BIT_OTHER), nextPos: close + 1 };
        }
      }
      if (pos + 6 <= pattern.length) {
        const hex = pattern.slice(pos + 2, pos + 6);
        if (/^[0-9a-fA-F]{4}$/.test(hex)) {
          return { summary: exactCharSummary(String.fromCharCode(parseInt(hex, 16))), nextPos: pos + 6 };
        }
      }
      return { summary: exactCharSummary('u'), nextPos: pos + 2 };
    }
    case 'x': {
      if (pos + 4 <= pattern.length) {
        const hex = pattern.slice(pos + 2, pos + 4);
        if (/^[0-9a-fA-F]{2}$/.test(hex)) {
          return { summary: exactCharSummary(String.fromCharCode(parseInt(hex, 16))), nextPos: pos + 4 };
        }
      }
      return { summary: exactCharSummary('x'), nextPos: pos + 2 };
    }
    default:
      return { summary: exactCharSummary(esc), nextPos: pos + 2 };
  }
}

function parseCharClass(pattern: string, pos: number): { summary: CharSummary; nextPos: number } {
  let i = pos + 1;
  let negated = false;
  if (i < pattern.length && pattern[i] === '^') {
    negated = true;
    i++;
  }
  const exactChars = new Set<string>();
  const extraOtherChars = new Set<string>();
  let mask = 0;
  let isBroad = false;
  let firstInClass = true;

  while (i < pattern.length) {
    const ch = pattern[i]!;
    if (ch === ']' && !firstInClass) {
      i++;
      break;
    }
    firstInClass = false;
    if (ch === '\\' && i + 1 < pattern.length) {
      const esc = parseEscapeAtom(pattern, i);
      if (esc.summary) {
        if (esc.summary.exact) {
          for (const c of esc.summary.exact) {
            exactChars.add(c);
            const bit = charToMaskBit(c);
            if (bit === BIT_OTHER) extraOtherChars.add(c);
            else mask |= bit;
          }
        } else {
          isBroad = true;
          mask |= esc.summary.mask;
        }
      }
      i = esc.nextPos;
      continue;
    }
    // Check character range like a-z, A-Z, 0-9
    if (i + 2 < pattern.length && pattern[i + 1] === '-' && pattern[i + 2] !== ']') {
      const startCh = ch;
      const endCh = pattern[i + 2]!;
      const startCode = startCh.charCodeAt(0);
      const endCode = endCh.charCodeAt(0);
      if (startCode <= endCode) {
        if (endCode - startCode <= 10 && !negated) {
          for (let c = startCode; c <= endCode; c++) {
            const s = String.fromCharCode(c);
            exactChars.add(s);
            const bit = charToMaskBit(s);
            if (bit === BIT_OTHER) extraOtherChars.add(s);
            else mask |= bit;
          }
        } else {
          isBroad = true;
          if (startCode <= 57 && endCode >= 48) mask |= BIT_DIGIT;
          if (startCode <= 122 && endCode >= 97) mask |= BIT_LOWER;
          if (startCode <= 90 && endCode >= 65) mask |= BIT_UPPER;
          if (startCode <= 95 && endCode >= 95) mask |= BIT_UNDER;
          if (startCode < 48 || endCode > 122 || (startCode <= 64 && endCode >= 58)) mask |= BIT_OTHER;
        }
      }
      i += 3;
      continue;
    }
    exactChars.add(ch);
    const bit = charToMaskBit(ch);
    if (bit === BIT_OTHER) extraOtherChars.add(ch);
    else mask |= bit;
    i++;
  }

  if (negated) {
    // Negated class [^...] matches broadly; preserve explicitly excluded exact chars so
    // escaped-string patterns like (?:[^"\\]|\\.)* or (?:\\.|[^\\)])* are provably disjoint.
    let negMask = BIT_ALL;
    if (exactChars.size === 1) {
      const only = [...exactChars][0]!;
      if (only === '\n' || only === '\r') negMask = BIT_DOT;
    } else if (isBroad && mask !== 0 && mask !== BIT_ALL) {
      negMask = BIT_ALL & ~mask;
      if (negMask === 0) negMask = BIT_ALL;
    }
    return {
      summary: {
        exact: null,
        mask: negMask,
        ...(exactChars.size > 0 ? { excludedChars: exactChars } : {})
      },
      nextPos: i
    };
  }
  if (!isBroad && exactChars.size > 0 && exactChars.size <= 12) {
    return { summary: { exact: exactChars, mask: 0 }, nextPos: i };
  }
  return {
    summary: {
      exact: null,
      mask: mask || (extraOtherChars.size > 0 ? 0 : BIT_OTHER),
      ...(extraOtherChars.size > 0 && !(mask & BIT_OTHER) ? { extraExactChars: extraOtherChars } : {})
    },
    nextPos: i
  };
}

interface RecordedAtom {
  summary: CharSummary;
  unbounded: boolean;
  optional: boolean;
  flexible: boolean;
  canBeEmpty?: boolean;
  hasFlexibleQuantifier?: boolean;
  ambiguousInner?: boolean;
}

interface AltState {
  hasUnbounded: boolean;
  unboundedCount: number;
  unboundedAtomSummary: CharSummary | null;
  mandatoryAtoms: CharSummary[];
  firstAtom: CharSummary | null;
  atoms: RecordedAtom[];
  overflowedAtoms: boolean;
}

interface GroupFrame {
  isLookaround: boolean;
  alternatives: AltState[];
}

function makeEmptyAlt(): AltState {
  return {
    hasUnbounded: false,
    unboundedCount: 0,
    unboundedAtomSummary: null,
    mandatoryAtoms: [],
    firstAtom: null,
    atoms: [],
    overflowedAtoms: false
  };
}

function recordAltAtom(
  alt: AltState,
  summary: CharSummary,
  q: { unbounded: boolean; hasQuant: boolean; isOptional: boolean }
): void {
  if (!alt.firstAtom) alt.firstAtom = summary;
  if (alt.atoms.length < 32) {
    alt.atoms.push({
      summary,
      unbounded: q.unbounded,
      optional: q.isOptional,
      flexible: q.hasQuant,
      canBeEmpty: q.isOptional,
      hasFlexibleQuantifier: q.hasQuant
    });
  } else {
    alt.overflowedAtoms = true;
  }
  if (q.unbounded) {
    alt.hasUnbounded = true;
    alt.unboundedCount++;
    alt.unboundedAtomSummary = mergeSummaries(alt.unboundedAtomSummary, summary);
  } else if (!q.isOptional) {
    if (alt.mandatoryAtoms.length < 16) {
      alt.mandatoryAtoms.push(summary);
    }
  }
}

function alternativesOverlap(a: AltState, b: AltState): boolean {
  if (a.atoms.length === 0 || b.atoms.length === 0) return false;
  const minLen = Math.min(a.atoms.length, b.atoms.length);
  for (let k = 0; k < minLen; k++) {
    const atomA = a.atoms[k]!;
    const atomB = b.atoms[k]!;
    if (!summariesOverlap(atomA.summary, atomB.summary)) {
      if (!atomA.optional && !atomB.optional) {
        return false;
      }
      return true;
    }
    if (atomA.flexible || atomB.flexible) {
      return true;
    }
  }
  return true;
}

function altCanBeEmpty(alt: AltState): boolean {
  return alt.atoms.length === 0 || alt.atoms.every((a) => a.optional || a.canBeEmpty === true);
}

function passesCyclicDisjointBarrier(atoms: RecordedAtom[]): boolean {
  const n = atoms.length;
  if (n < 2) return false;
  for (let idx = 0; idx < n; idx++) {
    const atom = atoms[idx]!;
    if (!(atom.unbounded || atom.optional || atom.flexible || atom.hasFlexibleQuantifier)) {
      continue;
    }
    let reachedBarrier = false;
    for (let step = 1; step < n; step++) {
      const next = atoms[(idx + step) % n]!;
      if (summariesOverlap(atom.summary, next.summary)) {
        return false;
      }
      const nextIsNonEmpty = !next.optional && next.canBeEmpty !== true;
      const nextIsBarrier = nextIsNonEmpty && (!next.hasFlexibleQuantifier || next.unbounded);
      if (nextIsBarrier) {
        reachedBarrier = true;
        break;
      }
    }
    if (!reachedBarrier) return false;
  }
  return true;
}

function isNegatedVsDelimitedSafePair(a: AltState, b: AltState): boolean {
  const check = (neg: AltState, delim: AltState): boolean => {
    if (neg.atoms.length !== 1 || delim.overflowedAtoms || delim.atoms.length < 2) return false;
    const negAtom = neg.atoms[0]!;
    if (negAtom.unbounded || negAtom.optional || negAtom.canBeEmpty === true) return false;
    const excluded = negAtom.summary.excludedChars;
    if (!excluded || excluded.size === 0) return false;
    if (delim.atoms.some((at) => at.ambiguousInner)) return false;

    const first = delim.atoms[0]!;
    const last = delim.atoms[delim.atoms.length - 1]!;
    const isFixedMandatory = (at: RecordedAtom): boolean =>
      !at.unbounded &&
      !at.optional &&
      !at.flexible &&
      at.canBeEmpty !== true &&
      !at.hasFlexibleQuantifier;
    if (!isFixedMandatory(first) || !isFixedMandatory(last)) return false;
    if (!last.summary.exact || last.summary.exact.size === 0) return false;
    for (const ch of last.summary.exact) {
      if (!excluded.has(ch)) return false;
    }
    for (let i = 0; i < delim.atoms.length - 1; i++) {
      if (summariesOverlap(delim.atoms[i]!.summary, last.summary)) return false;
    }
    for (let i = 1; i < delim.atoms.length; i++) {
      if (summariesOverlap(delim.atoms[i]!.summary, first.summary)) return false;
    }
    if (delim.hasUnbounded && !isDisjointDelimitedSafeAlt(delim)) {
      return false;
    }
    return true;
  };
  return check(a, b) || check(b, a);
}

function altHasDisjointMandatoryFromOther(alt: AltState, other: AltState): boolean {
  if (alt.overflowedAtoms || other.overflowedAtoms) return false;
  let otherAll: CharSummary | null = null;
  for (const atom of other.atoms) {
    otherAll = mergeSummaries(otherAll, atom.summary);
  }
  if (!otherAll) return false;
  return alt.atoms.some(
    (atom) =>
      !atom.optional &&
      atom.canBeEmpty !== true &&
      !summariesOverlap(atom.summary, otherAll!)
  );
}

function areAlternativesPairwiseDisjoint(alts: readonly AltState[]): boolean {
  if (alts.length <= 1) return true;
  if (alts.length > 32) return false;
  for (let aIdx = 0; aIdx < alts.length; aIdx++) {
    for (let bIdx = aIdx + 1; bIdx < alts.length; bIdx++) {
      const a = alts[aIdx]!;
      const b = alts[bIdx]!;
      if (
        !alternativesOverlap(a, b) ||
        isNegatedVsDelimitedSafePair(a, b) ||
        altHasDisjointMandatoryFromOther(a, b) ||
        altHasDisjointMandatoryFromOther(b, a)
      ) {
        continue;
      }
      return false;
    }
  }
  return true;
}

function hasSameLengthOverlappingFixedAlts(alts: readonly AltState[]): boolean {
  if (alts.length < 2 || alts.length > 32) return false;
  const isFixedSeq = (alt: AltState): boolean =>
    !alt.overflowedAtoms &&
    alt.atoms.length > 0 &&
    alt.atoms.every(
      (a) =>
        !a.unbounded &&
        !a.optional &&
        a.canBeEmpty !== true &&
        !a.hasFlexibleQuantifier
    );
  for (let aIdx = 0; aIdx < alts.length; aIdx++) {
    const a = alts[aIdx]!;
    if (!isFixedSeq(a)) continue;
    for (let bIdx = aIdx + 1; bIdx < alts.length; bIdx++) {
      const b = alts[bIdx]!;
      if (!isFixedSeq(b) || a.atoms.length !== b.atoms.length) continue;
      let allPosOverlap = true;
      for (let k = 0; k < a.atoms.length; k++) {
        if (!summariesOverlap(a.atoms[k]!.summary, b.atoms[k]!.summary)) {
          allPosOverlap = false;
          break;
        }
      }
      if (allPosOverlap) return true;
    }
  }
  return false;
}

function isInternallyLinearNonRepeatedAlt(alt: AltState): boolean {
  if (alt.overflowedAtoms) return false;
  if (alt.atoms.some((a) => a.ambiguousInner)) return false;
  if (alt.unboundedCount <= 1) return true;
  // For multiple unbounded atoms inside a non-repeated alternative (e.g. SemVer `\d*[a-zA-Z-][0-9a-zA-Z-]*`),
  // verify that each unbounded atom reaches a mandatory non-empty disjoint barrier before the next unbounded atom.
  for (let idx = 0; idx < alt.atoms.length; idx++) {
    const atom = alt.atoms[idx]!;
    if (!atom.unbounded) continue;
    let hasLaterUnbounded = false;
    for (let k = idx + 1; k < alt.atoms.length; k++) {
      if (alt.atoms[k]!.unbounded) {
        hasLaterUnbounded = true;
        break;
      }
    }
    if (!hasLaterUnbounded) continue;
    let reachedBarrier = false;
    for (let k = idx + 1; k < alt.atoms.length; k++) {
      const next = alt.atoms[k]!;
      if (summariesOverlap(atom.summary, next.summary)) {
        return false;
      }
      const nextIsNonEmpty = !next.optional && next.canBeEmpty !== true;
      if (nextIsNonEmpty) {
        reachedBarrier = true;
        break;
      }
    }
    if (!reachedBarrier) return false;
  }
  return true;
}

function isDisjointDelimitedSafeAlt(alt: AltState): boolean {
  if (!alt.unboundedAtomSummary) {
    return false;
  }
  if (alt.atoms.some((a) => a.ambiguousInner)) {
    return false;
  }
  // 0) Provably linear alternating non-optional disjoint sequence (e.g. `(?:[\s:,-]+[A-Z]{2,}){2,}`
  //    or RFC SemVer `(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*`):
  //    every atom is non-empty and non-ambiguous, and every flexible/unbounded atom hits a mandatory
  //    disjoint barrier cyclically around the loop.
  if (
    !alt.overflowedAtoms &&
    alt.atoms.length >= 2 &&
    alt.atoms.every((a) => !a.ambiguousInner && !a.optional && a.canBeEmpty !== true) &&
    passesCyclicDisjointBarrier(alt.atoms)
  ) {
    return true;
  }
  if (alt.mandatoryAtoms.length === 0) {
    return false;
  }
  // 1) Safe single-quantifier separator pattern (e.g. (?:\.[A-Z0-9-]+)*, (?:\s+●)*):
  if (alt.unboundedCount === 1) {
    if (!alt.mandatoryAtoms.some((delim) => !summariesOverlap(delim, alt.unboundedAtomSummary!))) {
      return false;
    }
    if (alt.overflowedAtoms) return true;
    return passesCyclicDisjointBarrier(alt.atoms);
  }
  // 2) Safe anchored multi-quantifier delimited tuple:
  if (!alt.overflowedAtoms && alt.unboundedCount >= 2 && alt.atoms.length >= 4) {
    const first = alt.atoms[0]!;
    const last = alt.atoms[alt.atoms.length - 1]!;
    const isFixedAnchor = (at: RecordedAtom): boolean =>
      !at.unbounded &&
      !at.optional &&
      at.canBeEmpty !== true &&
      !at.hasFlexibleQuantifier;

    // 2a) Both ends mandatory non-quantified anchors (e.g. (?:,\s*[A-Z]\(\d+,\s*\d+\))*):
    if (isFixedAnchor(first) && isFixedAnchor(last)) {
      const unboundedDisjointFromEnds = alt.atoms.every(
        (atom) =>
          !atom.unbounded ||
          (!summariesOverlap(atom.summary, first.summary) &&
            !summariesOverlap(atom.summary, last.summary))
      );
      if (unboundedDisjointFromEnds) {
        let strictNextOk = true;
        for (let idx = 0; idx < alt.atoms.length; idx++) {
          const atom = alt.atoms[idx]!;
          if (!atom.unbounded) continue;
          let reachedMandatory = false;
          for (let k = idx + 1; k < alt.atoms.length; k++) {
            const next = alt.atoms[k]!;
            if (summariesOverlap(atom.summary, next.summary)) {
              strictNextOk = false;
              break;
            }
            if (!next.optional && next.canBeEmpty !== true) {
              reachedMandatory = true;
              break;
            }
          }
          if (!strictNextOk || !reachedMandatory) {
            strictNextOk = false;
            break;
          }
        }
        if (strictNextOk) return true;
      }
    }

    // 2b) Unique leading start anchor with optional trailing delimiter (e.g. (?:\(\d+,\s*\d+\)(?:,\s*)?)+):
    if (isFixedAnchor(first)) {
      let startAnchorUnique = true;
      for (let idx = 1; idx < alt.atoms.length; idx++) {
        if (summariesOverlap(alt.atoms[idx]!.summary, first.summary)) {
          startAnchorUnique = false;
          break;
        }
      }
      if (startAnchorUnique) {
        let ok = true;
        for (let idx = 0; idx < alt.atoms.length; idx++) {
          const atom = alt.atoms[idx]!;
          if (!atom.unbounded) continue;
          if (summariesOverlap(atom.summary, first.summary)) {
            ok = false;
            break;
          }
          for (let k = idx + 1; k < alt.atoms.length; k++) {
            const next = alt.atoms[k]!;
            if (summariesOverlap(atom.summary, next.summary)) {
              ok = false;
              break;
            }
            if (!next.optional && next.canBeEmpty !== true) break;
          }
          if (!ok) break;
        }
        if (ok) return true;
      }
    }

    // 2c) Paired-delimiter token with optional disjoint trailing separator (e.g. ("([^"]*)"(?:,\s*)?)*):
    if (isFixedAnchor(first) && !first.flexible && first.summary.exact?.size === 1) {
      const openChar = [...first.summary.exact][0]!;
      let closeIdx = -1;
      for (let idx = 2; idx < alt.atoms.length; idx++) {
        const cand = alt.atoms[idx]!;
        if (
          isFixedAnchor(cand) &&
          !cand.flexible &&
          cand.summary.exact?.size === 1 &&
          cand.summary.exact.has(openChar)
        ) {
          closeIdx = idx;
          break;
        }
      }
      if (closeIdx >= 2) {
        let innerOk = true;
        let innerUnboundedCount = 0;
        let lastInnerUnboundedIdx = -1;
        for (let idx = 1; idx < closeIdx; idx++) {
          const innerAtom = alt.atoms[idx]!;
          if (summariesOverlap(innerAtom.summary, first.summary)) {
            innerOk = false;
            break;
          }
          if (innerAtom.unbounded) {
            innerUnboundedCount++;
            if (innerUnboundedCount > 1 && lastInnerUnboundedIdx >= 0) {
              let hasDisjointSep = false;
              for (let s = lastInnerUnboundedIdx + 1; s < idx; s++) {
                const sep = alt.atoms[s]!;
                if (
                  !sep.optional &&
                  sep.canBeEmpty !== true &&
                  !summariesOverlap(sep.summary, innerAtom.summary) &&
                  !summariesOverlap(sep.summary, alt.atoms[lastInnerUnboundedIdx]!.summary)
                ) {
                  hasDisjointSep = true;
                  break;
                }
              }
              if (!hasDisjointSep) {
                innerOk = false;
                break;
              }
            }
            lastInnerUnboundedIdx = idx;
          }
        }
        let trailingOk = innerOk;
        for (let idx = closeIdx + 1; idx < alt.atoms.length && trailingOk; idx++) {
          const trailAtom = alt.atoms[idx]!;
          if (summariesOverlap(trailAtom.summary, first.summary)) {
            trailingOk = false;
            break;
          }
          if (idx > closeIdx + 1) {
            const prevTrail = alt.atoms[idx - 1]!;
            if (
              prevTrail.unbounded &&
              trailAtom.unbounded &&
              summariesOverlap(prevTrail.summary, trailAtom.summary)
            ) {
              trailingOk = false;
              break;
            }
          }
        }
        if (trailingOk) return true;
      }
    }

    // 2d) Safe delimited tuple with at least one non-unbounded end anchor and mandatory separator
    // (excludes first.unbounded && last.unbounded such as /(?:[a-z0-9]+\s*,\s*)+$/):
    const hasNonUnboundedEnd = !first.unbounded || isFixedAnchor(last);
    const hasMandatorySep = alt.atoms.some(isFixedAnchor);
    if (hasNonUnboundedEnd && hasMandatorySep && passesCyclicDisjointBarrier(alt.atoms)) {
      return true;
    }
  }
  return false;
}

export function hasCatastrophicBacktracking(pattern: string): boolean {
  if (!pattern || pattern.length < 4 || pattern.length > 8000) return false;

  const stack: GroupFrame[] = [
    { isLookaround: false, alternatives: [makeEmptyAlt()] }
  ];
  let i = 0;

  while (i < pattern.length) {
    const ch = pattern[i]!;
    const frame = stack[stack.length - 1]!;
    const curAlt = frame.alternatives[frame.alternatives.length - 1]!;

    if (ch === '\\') {
      const esc = parseEscapeAtom(pattern, i);
      const q = parseTrailingQuantifier(pattern, esc.nextPos);
      const isOptional = pattern[esc.nextPos] === '?' || pattern[esc.nextPos] === '*' || pattern.startsWith('{0,', esc.nextPos);
      if (esc.summary) {
        recordAltAtom(curAlt, esc.summary, { ...q, isOptional });
      }
      i = q.nextPos;
      continue;
    }

    if (ch === '[') {
      const cls = parseCharClass(pattern, i);
      const q = parseTrailingQuantifier(pattern, cls.nextPos);
      const isOptional = pattern[cls.nextPos] === '?' || pattern[cls.nextPos] === '*' || pattern.startsWith('{0,', cls.nextPos);
      recordAltAtom(curAlt, cls.summary, { ...q, isOptional });
      i = q.nextPos;
      continue;
    }

    if (ch === '(') {
      let isLookaround = false;
      let nextIdx = i + 1;
      if (nextIdx < pattern.length && pattern[nextIdx] === '?') {
        const c2 = pattern[nextIdx + 1];
        if (c2 === ':') {
          nextIdx += 2;
        } else if (c2 === '=' || c2 === '!') {
          isLookaround = true;
          nextIdx += 2;
        } else if (c2 === '<') {
          const c3 = pattern[nextIdx + 2];
          if (c3 === '=' || c3 === '!') {
            isLookaround = true;
            nextIdx += 3;
          } else {
            const closeName = pattern.indexOf('>', nextIdx + 2);
            nextIdx = closeName !== -1 ? closeName + 1 : nextIdx + 2;
          }
        } else {
          // Inline modifier group like (?i:...)
          const colon = pattern.indexOf(':', nextIdx + 1);
          if (colon !== -1 && colon - nextIdx <= 8) nextIdx = colon + 1;
        }
      }
      stack.push({
        isLookaround,
        alternatives: [makeEmptyAlt()]
      });
      i = nextIdx;
      continue;
    }

    if (ch === '|') {
      frame.alternatives.push(makeEmptyAlt());
      i++;
      continue;
    }

    if (ch === ')') {
      if (stack.length <= 1) {
        i++;
        continue;
      }
      const closed = stack.pop()!;
      const q = parseTrailingQuantifier(pattern, i + 1);
      const isOptional = pattern[i + 1] === '?' || pattern[i + 1] === '*' || pattern.startsWith('{0,', i + 1);
      const innerHasUnbounded = closed.alternatives.some((a) => a.hasUnbounded);

      if (!closed.isLookaround && q.unbounded) {
        // 1) Nested unbounded quantifier: (a+)+, ((a+))+, ([a-z]{1,})+, (\w+){2,}, (?:[a-z0-9]+\s*,\s*)+
        // Exclude provably linear single-quantifier separator patterns like (?:\.[A-Z0-9-]+)* or (?:\s+●)*.
        const hasAmbiguousInnerUnbounded = closed.alternatives.some(
          (a) => a.hasUnbounded && !isDisjointDelimitedSafeAlt(a)
        );
        if (hasAmbiguousInnerUnbounded) return true;

        // 1b) Inner group with ambiguous overlapping alternatives inside a repeated outer loop
        // (e.g. `(?:\.(?:a|a))*`, `(?:\.(?:a+|a+))*`): every outer iteration multiplies choices by 2x.
        const hasAmbiguousInnerAtom = closed.alternatives.some((a) =>
          a.atoms.some((atom) => atom.ambiguousInner)
        );
        if (hasAmbiguousInnerAtom) return true;

        // 2) Repeated overlapping alternations: (a|aa)+, (\w|\d)+ (ignoring diverging multi-char literals like (?:POST|PUT)+)
        const alts = closed.alternatives;
        if (alts.length >= 2 && alts.length <= 32) {
          for (let aIdx = 0; aIdx < alts.length; aIdx++) {
            for (let bIdx = aIdx + 1; bIdx < alts.length; bIdx++) {
              if (
                alternativesOverlap(alts[aIdx]!, alts[bIdx]!) &&
                !isNegatedVsDelimitedSafePair(alts[aIdx]!, alts[bIdx]!)
              ) {
                return true;
              }
            }
          }
        }
      }

      const parentFrame = stack[stack.length - 1]!;
      const parentAlt = parentFrame.alternatives[parentFrame.alternatives.length - 1]!;
      if (!closed.isLookaround) {
        const singleAlt =
          closed.alternatives.length === 1 && !q.hasQuant ? closed.alternatives[0]! : null;
        if (
          singleAlt &&
          !singleAlt.overflowedAtoms &&
          parentAlt.atoms.length + singleAlt.atoms.length <= 32
        ) {
          for (const childAtom of singleAlt.atoms) {
            parentAlt.atoms.push(childAtom);
          }
          for (const mand of singleAlt.mandatoryAtoms) {
            if (parentAlt.mandatoryAtoms.length < 16) {
              parentAlt.mandatoryAtoms.push(mand);
            }
          }
          if (singleAlt.hasUnbounded) {
            parentAlt.hasUnbounded = true;
            parentAlt.unboundedCount += singleAlt.unboundedCount;
            parentAlt.unboundedAtomSummary = mergeSummaries(
              parentAlt.unboundedAtomSummary,
              singleAlt.unboundedAtomSummary
            );
          }
          if (!parentAlt.firstAtom && singleAlt.firstAtom) {
            parentAlt.firstAtom = singleAlt.firstAtom;
          }
          i = q.nextPos;
          continue;
        }

        let mergedFirst: CharSummary | null = null;
        let mergedAll: CharSummary | null = null;
        let mergedUnbounded: CharSummary | null = null;
        let maxInnerUnboundedCount = 0;
        let childAltsSafe = true;
        let childAltsLinearWhenUnrepeated = true;
        let childCanBeEmpty = false;
        let childHasFlexibleQuant = false;
        for (const alt of closed.alternatives) {
          mergedFirst = mergeSummaries(mergedFirst, alt.firstAtom);
          mergedUnbounded = mergeSummaries(mergedUnbounded, alt.unboundedAtomSummary);
          if (altCanBeEmpty(alt)) childCanBeEmpty = true;
          for (const a of alt.atoms) {
            mergedAll = mergeSummaries(mergedAll, a.summary);
            if (a.flexible || a.optional || a.hasFlexibleQuantifier) {
              childHasFlexibleQuant = true;
            }
          }
          if (alt.hasUnbounded && !isDisjointDelimitedSafeAlt(alt)) {
            childAltsSafe = false;
          }
          if (alt.hasUnbounded && !isInternallyLinearNonRepeatedAlt(alt)) {
            childAltsLinearWhenUnrepeated = false;
          }
          if (alt.unboundedCount > maxInnerUnboundedCount) {
            maxInnerUnboundedCount = alt.unboundedCount;
          }
        }
        const groupCanBeEmpty = isOptional || childCanBeEmpty;
        const groupHasFlexibleQuantifier = q.hasQuant || childHasFlexibleQuant;
        const collapsedSummary = mergedAll ?? mergedUnbounded ?? mergedFirst;
        const childAltsPairwiseDisjoint = areAlternativesPairwiseDisjoint(closed.alternatives);
        const childHasDuplicateFixedAlts =
          !innerHasUnbounded && hasSameLengthOverlappingFixedAlts(closed.alternatives);
        const isSafeUnrepeatedLinearGroup =
          !q.unbounded && childAltsLinearWhenUnrepeated && childAltsPairwiseDisjoint;
        if (collapsedSummary) {
          if (parentAlt.atoms.length < 32) {
            parentAlt.atoms.push({
              summary: q.unbounded ? (mergedFirst ?? collapsedSummary) : collapsedSummary,
              unbounded: q.unbounded || innerHasUnbounded,
              optional: groupCanBeEmpty,
              canBeEmpty: groupCanBeEmpty,
              hasFlexibleQuantifier: groupHasFlexibleQuantifier,
              flexible: groupHasFlexibleQuantifier || closed.alternatives.length > 1,
              ambiguousInner:
                q.unbounded ||
                childHasDuplicateFixedAlts ||
                (innerHasUnbounded && !childAltsSafe && !isSafeUnrepeatedLinearGroup)
            });
          } else {
            parentAlt.overflowedAtoms = true;
          }
        }
        if (q.unbounded || innerHasUnbounded) {
          parentAlt.hasUnbounded = true;
          parentAlt.unboundedCount +=
            q.unbounded || isSafeUnrepeatedLinearGroup ? 1 : maxInnerUnboundedCount;
          const groupAtomSummary = q.unbounded ? mergedFirst : mergedUnbounded;
          if (groupAtomSummary) {
            parentAlt.unboundedAtomSummary = mergeSummaries(
              parentAlt.unboundedAtomSummary,
              groupAtomSummary
            );
          }
        } else if (!groupCanBeEmpty && mergedFirst) {
          if (parentAlt.mandatoryAtoms.length < 16) {
            parentAlt.mandatoryAtoms.push(mergedFirst);
          }
        }
        if (!parentAlt.firstAtom && mergedFirst) {
          parentAlt.firstAtom = mergedFirst;
        }
      }
      i = q.nextPos;
      continue;
    }

    if (ch === '^' || ch === '$') {
      i++;
      continue;
    }

    const atomSummary = ch === '.' ? broadCharSummary(BIT_DOT) : exactCharSummary(ch);
    const q = parseTrailingQuantifier(pattern, i + 1);
    const isOptional = pattern[i + 1] === '?' || pattern[i + 1] === '*' || pattern.startsWith('{0,', i + 1);
    recordAltAtom(curAlt, atomSummary, { ...q, isOptional });
    i = q.nextPos;
  }

  return false;
}

const COMPILED_JS_EXT_RE = /\.(?:mjs|cjs|js)$/i;
const ESBUILD_SHIM_RE =
  /\bvar\s+(?:__commonJS|__getOwnPropNames|__toESM|__defProp|__copyProps)\s*=/;
const BUNDLE_MODULE_BANNER_RE =
  /^\/\/\s+(?:src|packages|apps|node_modules)\/[^\r\n]+\.(?:[cm]?[jt]sx?)\r?\n(?![ \t]*\/\/)/gm;

function isCompiledBundledArtifact(normPath: string, raw: string): boolean {
  if (!COMPILED_JS_EXT_RE.test(normPath)) return false;
  const head = raw.slice(0, 8192);
  if (ESBUILD_SHIM_RE.test(head)) return true;
  BUNDLE_MODULE_BANNER_RE.lastIndex = 0;
  let bannerCount = 0;
  while (BUNDLE_MODULE_BANNER_RE.exec(head) !== null) {
    bannerCount++;
    if (bannerCount >= 2) return true;
  }
  return false;
}

function detectCatastrophicRegexInFile(
  raw: string,
  normPath: string,
  isPy: boolean
): { line: number; pattern: string } | null {
  if (!isPy && isCompiledBundledArtifact(normPath, raw)) {
    return null;
  }
  if (!isPy) {
    const parsed = parseSourceFile(normPath, raw);
    if (parsed) {
      const { ts, sourceFile } = parsed;
      let hit: { line: number; pattern: string } | null = null;
      walkAst(ts, sourceFile, (node) => {
        if (hit) return 'stop';

        if (ts.isRegularExpressionLiteral(node)) {
          const text: string = node.text ?? node.getText(sourceFile);
          const lastSlash = text.lastIndexOf('/');
          if (text.startsWith('/') && lastSlash > 1) {
            const pattern = text.slice(1, lastSlash);
            if (hasCatastrophicBacktracking(pattern)) {
              const line = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
              hit = { line, pattern };
              return 'stop';
            }
          }
        } else if (
          (ts.isNewExpression(node) || ts.isCallExpression(node)) &&
          ts.isIdentifier(node.expression) &&
          node.expression.text === 'RegExp' &&
          node.arguments &&
          node.arguments.length >= 1
        ) {
          const arg0 = node.arguments[0];
          if (ts.isStringLiteral(arg0) || ts.isNoSubstitutionTemplateLiteral(arg0)) {
            const pattern: string = arg0.text;
            if (hasCatastrophicBacktracking(pattern)) {
              const line = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
              hit = { line, pattern };
              return 'stop';
            }
          }
        }
      });
      return hit;
    }
  }

  // Fallback for Python or when TS AST is unavailable
  const ctorRe = /\b(?:new\s+RegExp|re\.compile)\s*\(\s*r?(['"`])((?:\\.|(?!\1).)+)\1/g;
  let rm: RegExpExecArray | null;
  while ((rm = ctorRe.exec(raw)) !== null) {
    const pattern = rm[2] ?? '';
    if (hasCatastrophicBacktracking(pattern)) {
      return { line: findLineNumber(raw, rm.index), pattern };
    }
  }
  return null;
}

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
    // Recognize local regex alias variables assigned from a known strict-int regex name or strict-int literal
    const aliasRe = /\b(?:const|let)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)/g;
    let am: RegExpExecArray | null;
    while ((am = aliasRe.exec(helperBody)) !== null) {
      const aliasName = am[1]!;
      const rhs = am[2] ?? '';
      const referencesIntRegex =
        intRegexNames.some((n) => new RegExp(`\\b${n}\\b`).test(rhs)) ||
        /\b[A-Z0-9_]*(?:INT|DIGIT|WHOLE)[A-Z0-9_]*_RE(?:GEX)?\b/.test(rhs) ||
        /\/\^[^/\n]*\\d\+[^/\n]*\$\//.test(rhs);
      if (referencesIntRegex && new RegExp(`\\b${aliasName}\\.test\\s*\\(`).test(helperBody)) {
        return true;
      }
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

      // 4. ReDoS catastrophic backtracking in regex literals (TS AST) and new RegExp(...)
      const redosHit =
        code.includes('/') || code.includes('RegExp') || (isPy && code.includes('re.compile'))
          ? detectCatastrophicRegexInFile(raw, normPath, isPy)
          : null;
      if (redosHit) {
        findings.push({
          id: `${BUG_REDOS}-${normPath}-${redosHit.line}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_REDOS,
          severity: 'P1',
          title: `Catastrophic backtracking (ReDoS) regex in ${normPath}`,
          detail:
            'Nested unbounded quantifiers (e.g. ((a+))+, ([a-z]{1,})+, (\\w+){2,}) or repeated overlapping alternations (e.g. (a|aa)+, (\\w|\\d)+) can cause exponential CPU stalls on crafted inputs (CWE-1333).',
          evidence: redosHit.pattern.slice(0, 100),
          filePath: normPath,
          line: redosHit.line,
          recommendation:
            'Rewrite the pattern to remove nested unbounded quantifiers or overlapping alternations, or enforce bounded input lengths.'
        });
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
          const scopeAliasMatch = /\b(?:const|let)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)/g;
          let sam: RegExpExecArray | null;
          let hasGuardedAlias = false;
          while ((sam = scopeAliasMatch.exec(scope)) !== null) {
            const aliasName = sam[1]!;
            const rhs = sam[2] ?? '';
            const refsIntRe =
              moduleIntRegexNames.some((n) => new RegExp(`\\b${n}\\b`).test(rhs)) ||
              /\b[A-Z0-9_]*(?:INT|DIGIT|WHOLE)[A-Z0-9_]*_RE(?:GEX)?\b/.test(rhs) ||
              /\/\^[^/\n]*\\d\+[^/\n]*\$\//.test(rhs);
            if (refsIntRe && new RegExp(`\\b${aliasName}\\.test\\s*\\(`).test(scope)) {
              hasGuardedAlias = true;
              break;
            }
          }
          if (hasGuardedAlias) continue;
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
