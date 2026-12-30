import path from 'node:path';
import type { AuditFinding, ProdWeldRepoAuditor, RepoFileEntry } from '../../../types.js';
import { getStrippedCode, stripJsCommentsPreserveLines } from '../lexingHelpers.js';

const AUDITOR_ID = 'auditor-mutation-guard';
const BUG_CLASS = 'auditor-negative-mutation-self-test';
const BUG_NARROW_PARSEINT_REGEX = 'narrow-regex-parseint-static-audit';

const STATIC_AUDIT_FILE_RE =
  /(?:Audit\.test\.|\.auditor\.|scripts\/audit\/)/i;
const NARROW_PARSEINT_REGEX_RE =
  /parseInt\\s\*\\\(\\s\*(?:\(\?:[A-Za-z_$][\w$]*(?:\|[A-Za-z_$][\w$]*)+\)|[A-Za-z_$][\w$]*\\b)/;

const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|\.git|dist|out|coverage|fixtures|\.next|playwright-report|test-results)\//i;

const AUDITOR_IMPL_RE = /\.auditor\.(?:ts|js|mts|mjs)$/i;
const TEST_OR_SPEC_RE = /\.(?:test|spec)\.(?:ts|tsx|js|jsx|mts|mjs)$/i;
const DECL_FILE_RE = /\.d\.ts$/i;

const EXPLICIT_AUDITOR_TEST_RE =
  /(?:\.auditor\.test\.|(?:^|\/)auditTheAuditor[^/]*\.test\.)(?:ts|js|mts|mjs)$/i;
const LOOSE_AUDITOR_TEST_RE =
  /(?:^|\/)[^/]*auditor[^/]*\.test\.(?:ts|js|mts|mjs)$/i;

const STANDALONE_DETECTOR_RE =
  /(?:(?:^|\/)[^/]*auditor[^/]*|(?:^|\/)audit\/[^/]*Audit[^/]*)\.(?:ts|js|mts|mjs)$/i;
const DETECTOR_SEMANTICS_RE =
  /\b(?:findings|bugClasses|checksEvaluated|hardDefects|violations|failures|runAudit|runDetector|ProdWeldRepoAuditor|ProdWeldUrlAuditor)\b/;

const INFRASTRUCTURE_BASENAMES = new Set([
  'types.ts',
  'types.js',
  'cli.ts',
  'cli.js',
  'index.ts',
  'index.js',
  'runaudit.ts',
  'runaudit.js',
  'orchestrator.ts',
  'orchestrator.js',
  'coveragefloor.ts',
  'coveragefloor.js',
  'browserdiscovery.ts',
  'browserdiscovery.js',
  'pluginloader.ts',
  'pluginloader.js',
  'auditorloader.ts',
  'auditorloader.js',
  'auditorloader.test.ts',
  'auditorloader.test.js',
  'completenessaudit.test.ts'
]);

function skipBalancedParens(source: string, openParenIdx: number): number {
  let depth = 1;
  let quote: '\'' | '"' | '`' | null = null;
  let escaped = false;
  for (let i = openParenIdx + 1; i < source.length; i++) {
    const ch = source[i]!;
    if (quote) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '\'' || ch === '"' || ch === '`') {
      quote = ch;
    } else if (ch === '(') {
      depth++;
    } else if (ch === ')') {
      depth--;
      if (depth === 0) return i + 1;
    }
  }
  return source.length;
}

export function stripPureAuditorMetadataAssertions(source: string): string {
  const re = /expect\s*\(\s*(?:[A-Za-z_$][\w$]*\.)?auditor\.(?:id|scope|tier|bugClasses)\b/g;
  const spans: Array<[number, number]> = [];
  let match: RegExpExecArray | null;

  while ((match = re.exec(source)) !== null) {
    const openIdx = source.indexOf('(', match.index);
    if (openIdx === -1) continue;
    let cursor = skipBalancedParens(source, openIdx);
    while (cursor < source.length) {
      while (cursor < source.length && /\s/.test(source[cursor]!)) cursor++;
      if (source[cursor] !== '.') break;
      cursor++;
      while (cursor < source.length && /[A-Za-z0-9_$]/.test(source[cursor]!)) cursor++;
      while (cursor < source.length && /\s/.test(source[cursor]!)) cursor++;
      if (source[cursor] === '(') {
        cursor = skipBalancedParens(source, cursor);
      }
    }
    while (cursor < source.length && /[ \t;]/.test(source[cursor]!)) cursor++;
    spans.push([match.index, cursor]);
    re.lastIndex = cursor;
  }

  if (spans.length === 0) return source;
  let out = '';
  let prev = 0;
  for (const [start, end] of spans) {
    out += source.slice(prev, start);
    prev = end;
  }
  out += source.slice(prev);
  return out;
}

export function analyzeAuditorTestCoverage(rawSource: string): {
  hasNegativeDefectAssertion: boolean;
  hasCleanControlAssertion: boolean;
} {
  const commentFree = stripJsCommentsPreserveLines(rawSource);
  const stripped = stripPureAuditorMetadataAssertions(commentFree);

  const hasNegativeDefectAssertion =
    /(?:toBe|toEqual|toStrictEqual)\s*\(\s*['"]FAIL['"]\s*\)/.test(stripped) ||
    /status\s*:\s*['"]FAIL['"]/.test(stripped) ||
    /expect\s*\([^;)]*\.(?:findings|issues|violations|hardDefects|failures|errors|details)(?:\?\.)?\.length(?:\s*,[^)]*)?\)\s*\.\s*(?:toBeGreaterThan\(\s*0\s*\)|toBeGreaterThanOrEqual\(\s*[1-9]\d*\s*\)|toBe\(\s*[1-9]\d*\s*\))/.test(
      stripped
    ) ||
    /\.(?:findings|issues|violations|hardDefects|failures)(?:\?\.)?\.length\s*>\s*0/.test(
      stripped
    ) ||
    /\.(?:findings|issues|violations|hardDefects|failures)\b[^\n;]*\.(?:toHaveLength\(\s*[1-9]\d*\s*\)|not\.toHaveLength\(\s*0\s*\)|not\.toEqual\(\s*\[\s*\]\s*\))/.test(
      stripped
    ) ||
    /\.(?:findings|issues|violations|hardDefects|failures)\b[^\n;]*\.(?:some|filter|find|map)\([\s\S]{0,180}?(?:toBe\(\s*true\s*\)|toBe\(\s*[1-9]\d*\s*\)|toHaveLength\(\s*[1-9]\d*\s*\)|toBeGreaterThan|toContain\(|toMatchObject\()/.test(
      stripped
    ) ||
    /expect\s*\([^)]*\bbugClass\b[^)]*\)\s*\.\s*(?:toBe|toEqual|toContain|toMatchObject)\s*\(/.test(
      stripped
    ) ||
    /expect\s*\([^)]*\.findings\[0\][^)]*\)\s*\.\s*toMatchObject\s*\(/.test(stripped) ||
    /\.toThrow(?:Error)?\s*\(/.test(stripped) ||
    /\bok\s*:\s*false\b/.test(stripped) ||
    /expect\s*\(\s*(?!false\b)[^;)]+\)\s*\.\s*(?:toBe|toEqual)\s*\(\s*false\s*\)/.test(stripped);

  const hasCleanControlAssertion =
    /(?:toBe|toEqual|toStrictEqual)\s*\(\s*['"]PASS['"]\s*\)/.test(stripped) ||
    /status\s*:\s*['"]PASS['"]/.test(stripped) ||
    /\.(?:toHaveLength\(\s*0\s*\)|(?:toEqual|toStrictEqual)\(\s*\[\s*\]\s*\)|length\s*(?:,[^)]*)?\)\s*\.\s*toBe\(\s*0\s*\))/.test(
      stripped
    ) ||
    /\bok\s*:\s*true\b/.test(stripped) ||
    /expect\s*\(\s*(?!true\b)[^;)]+\)\s*\.\s*(?:toBe|toEqual)\s*\(\s*true\s*\)/.test(stripped) ||
    /\.not\.toThrow(?:Error)?\s*\(/.test(stripped);

  return {
    hasNegativeDefectAssertion,
    hasCleanControlAssertion
  };
}

export const mutationGuardChecks: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcMirror — Auditor Negative-Mutation Self-Test Guard',
  description:
    'Verifies auto-discovered auditors and standalone audit detector suites pair with negative-mutation and clean-control self-tests rather than happy-path-only checks.',
  bugClasses: [BUG_CLASS, BUG_NARROW_PARSEINT_REGEX],
  run(ctx) {
    // 0ms file-presence gate: skip immediately on external user repos with zero auditor/static-audit files
    const hasRelevantAuditorFile = ctx.files.some((f) => {
      const n = f.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(n) || DECL_FILE_RE.test(n)) return false;
      return (
        AUDITOR_IMPL_RE.test(n) ||
        EXPLICIT_AUDITOR_TEST_RE.test(n) ||
        LOOSE_AUDITOR_TEST_RE.test(n) ||
        STANDALONE_DETECTOR_RE.test(n) ||
        STATIC_AUDIT_FILE_RE.test(n)
      );
    });
    if (!hasRelevantAuditorFile) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'No auditor detector modules or auditor test suites found in repository.',
        findings: []
      };
    }

    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    const fileMap = new Map<string, RepoFileEntry>();
    const auditorFiles: Array<{ normPath: string; file: RepoFileEntry }> = [];
    const auditorTestFiles: Array<{ normPath: string; file: RepoFileEntry }> = [];
    const standaloneDetectors: string[] = [];

    for (const file of ctx.files) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(normPath) || DECL_FILE_RE.test(normPath)) continue;
      fileMap.set(normPath, file);

      const baseLower = path.posix.basename(normPath).toLowerCase();

      if (AUDITOR_IMPL_RE.test(normPath) && !TEST_OR_SPEC_RE.test(normPath)) {
        auditorFiles.push({ normPath, file });
        continue;
      }

      if (
        (EXPLICIT_AUDITOR_TEST_RE.test(normPath) ||
          (LOOSE_AUDITOR_TEST_RE.test(normPath) && DETECTOR_SEMANTICS_RE.test(file.readText()))) &&
        !INFRASTRUCTURE_BASENAMES.has(baseLower)
      ) {
        auditorTestFiles.push({ normPath, file });
        continue;
      }

      if (
        !TEST_OR_SPEC_RE.test(normPath) &&
        !INFRASTRUCTURE_BASENAMES.has(baseLower) &&
        STANDALONE_DETECTOR_RE.test(normPath) &&
        DETECTOR_SEMANTICS_RE.test(file.readText())
      ) {
        standaloneDetectors.push(normPath);
      }

      // 4. Flag static audit files matching parseInt() only for hardcoded variable names
      if (
        STATIC_AUDIT_FILE_RE.test(normPath) &&
        !normPath.endsWith('mutationGuardChecks.ts') &&
        !normPath.endsWith('falseGreen.auditor.test.ts')
      ) {
        const content = getStrippedCode(file);
        const narrowHit = NARROW_PARSEINT_REGEX_RE.exec(content);
        if (narrowHit) {
          checksEvaluated++;
          findings.push({
            id: `${BUG_NARROW_PARSEINT_REGEX}-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: BUG_NARROW_PARSEINT_REGEX,
            severity: 'P1',
            title: `Static parseInt() audit uses narrow hardcoded variable regex in ${normPath}`,
            detail:
              'Matching Number.parseInt() or parseInt() only against hardcoded variable names lets sibling unguarded calls (e.g., parseInt(trimmed, 10)) bypass the audit.',
            evidence: narrowHit[0].slice(0, 120),
            filePath: normPath,
            recommendation:
              'Scan all parseInt( call sites broadly (e.g., /\\b(?:Number\\.)?parseInt\\s*\\(/) and allowlist only explicitly validated safe helpers.'
          });
        }
      }
    }

    // 1. Verify 1-to-1 pairing for every *.auditor.ts file
    for (const { normPath } of auditorFiles) {
      checksEvaluated++;
      const expectedTestPath = normPath.replace(/\.auditor\.([a-z]+)$/i, '.auditor.test.$1');
      if (!fileMap.has(expectedTestPath)) {
        findings.push({
          id: `auditor-missing-pair-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_CLASS,
          severity: 'P1',
          title: `Missing paired negative-mutation test for ${normPath}`,
          detail: `Auto-discovered auditor "${normPath}" has no paired "${expectedTestPath}" suite proving it fails loudly on a planted defect.`,
          evidence: `Expected paired test file not found: ${expectedTestPath}`,
          filePath: normPath,
          recommendation: `Create ${expectedTestPath} with both a failing planted-defect test and a clean-control test.`
        });
      }
    }

    // 2. Verify every collected auditor test file includes BOTH negative-defect and clean-control assertions
    for (const { normPath, file } of auditorTestFiles) {
      checksEvaluated++;
      const content = file.readText();
      const analysis = analyzeAuditorTestCoverage(content);

      if (!analysis.hasNegativeDefectAssertion || !analysis.hasCleanControlAssertion) {
        const missing: string[] = [];
        if (!analysis.hasNegativeDefectAssertion) missing.push('negative-defect assertion (FAIL / findings > 0 / ok: false)');
        if (!analysis.hasCleanControlAssertion) missing.push('clean-control assertion (PASS / empty findings / ok: true)');

        findings.push({
          id: `auditor-weak-mutation-test-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_CLASS,
          severity: 'P1',
          title: `Auditor test lacks ${missing.join(' and ')} in ${normPath}`,
          detail:
            'After stripping pure metadata assertions (auditor.id/scope/tier/bugClasses), this auditor test suite does not assert both planted-defect failure and clean-control pass behavior.',
          evidence: `Missing: ${missing.join('; ')} in ${normPath}`,
          filePath: normPath,
          recommendation:
            'Add both a negative-mutation fixture test asserting status === "FAIL" / findings.length > 0 (or ok === false) and a clean-control test asserting status === "PASS" / findings = [] (or ok === true).'
        });
      }
    }

    // 3. Flag repos with standalone auditor detector modules and ZERO auditor/meta-audit test suites
    if (standaloneDetectors.length > 0 && auditorFiles.length === 0 && auditorTestFiles.length === 0) {
      checksEvaluated++;
      findings.push({
        id: 'auditor-standalone-no-mutation-suite',
        auditorId: AUDITOR_ID,
        bugClass: BUG_CLASS,
        severity: 'P1',
        title: 'Audit detector modules exist without an auditor mutation self-test suite',
        detail: `Found ${standaloneDetectors.length} standalone audit/auditor module(s) (${standaloneDetectors.slice(0, 3).join(', ')}) but zero *.auditor.test.ts or auditTheAuditor*.test.ts mutation suites.`,
        evidence: `Detectors: ${standaloneDetectors.slice(0, 5).join(', ')} (0 auditor test suites)`,
        filePath: standaloneDetectors[0],
        recommendation:
          'Add an auditTheAuditor.test.ts or paired *.auditor.test.ts suite proving each detector fails loudly on planted defects and passes on clean controls.'
      });
    }

    if (checksEvaluated === 0) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'No auditor detector modules or auditor test suites found in repository.',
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
