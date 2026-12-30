import fs from 'node:fs';
import path from 'node:path';

export type PatchStepOutcome =
  | 'ACCEPTED_VERIFIED'
  | 'REJECTED_REPRO_NOT_RED'
  | 'REJECTED_DIFF_POLICY'
  | 'REJECTED_REPRO_STILL_RED'
  | 'REJECTED_SUITE_REGRESSION'
  | 'ROLLED_BACK_ERROR';

export interface CandidateFileEdit {
  relPath: string;
  content: string;
}

export interface ReproPatchLoopOptions {
  workspaceDir: string;
  edits: readonly CandidateFileEdit[];
  runRepro: () => Promise<{ passed: boolean; output: string }>;
  runRegressionSuite: () => Promise<{ passed: boolean; output: string }>;
  maxChangedLines?: number;
  maxChangedFiles?: number;
  now?: () => string;
}

export interface ReproPatchLoopResult {
  outcome: PatchStepOutcome;
  accepted: boolean;
  rolledBack: boolean;
  reproInitialRed: boolean;
  reproAfterGreen: boolean;
  suiteAfterGreen: boolean;
  changedFiles: string[];
  changedLines: number;
  policyViolations: string[];
  reason: string;
  timestamp: string;
}

interface ForbiddenMarkerRule {
  label: string;
  pattern: RegExp;
}

interface ResolvedEdit {
  relPath: string;
  absPath: string;
  content: string;
  existed: boolean;
  originalBytes: Buffer | null;
  originalText: string | null;
  addedLines: string[];
  addedHunks: string[][];
  deletedLines: string[];
  changedLineCount: number;
}

interface RollbackStatus {
  ok: boolean;
  errors: string[];
}

const DEFAULT_MAX_CHANGED_LINES = 120;
const DEFAULT_MAX_CHANGED_FILES = 5;
const MAX_LCS_CELLS = 2_000_000;

const TEST_FILE_PATTERN = /\.(?:test|spec)\.[cm]?[jt]sx?$/i;
const ASSERTION_CALL_PATTERN = /\b(?:expect\s*\(|assert\s*(?:\.|\())/g;

const FORBIDDEN_ADDED_MARKERS: readonly ForbiddenMarkerRule[] = [
  { label: '.skip(', pattern: /\.skip\s*\(/i },
  { label: "['skip'](", pattern: /\[\s*['"`]skip['"`]\s*\]\s*\(/i },
  { label: 'describe.skip', pattern: /\bdescribe\s*\.\s*skip\b/i },
  { label: 'it.skip', pattern: /\bit\s*\.\s*skip\b/i },
  { label: 'test.skip', pattern: /\btest\s*\.\s*skip\b/i },
  { label: 'it.only(', pattern: /\bit\s*\.\s*only\s*\(/i },
  { label: 'test.only(', pattern: /\btest\s*\.\s*only\s*\(/i },
  { label: 'describe.only(', pattern: /\bdescribe\s*\.\s*only\s*\(/i },
  { label: '.skipIf(', pattern: /\.skipIf\s*\(/i },
  { label: '.fixme(', pattern: /\.fixme\s*\(/i },
  { label: '.todo(', pattern: /\.todo\s*\(/i },
  { label: 'xit(', pattern: /\bxit\s*\(/ },
  { label: 'xdescribe(', pattern: /\bxdescribe\s*\(/ },
  { label: 'xtest(', pattern: /\bxtest\s*\(/ },
  { label: '|| true', pattern: /\|\|\s*true\b/i },
  { label: '|| exit 0', pattern: /\|\|\s*exit\s+0\b/i },
  { label: 'continue-on-error: true', pattern: /continue-on-error\s*:\s*true\b/i },
  { label: '@ts-nocheck', pattern: /@ts-nocheck\b/i },
  { label: "'unsafe-inline'", pattern: /['"`]unsafe-inline['"`]/i },
  { label: "'unsafe-eval'", pattern: /['"`]unsafe-eval['"`]/i },
  {
    label: 'allow read/write: if true',
    pattern: /allow\s+(?:read|write)(?:\s*,\s*(?:read|write))*\s*:\s*if\s+true\b/i
  },
  { label: 'dangerouslyAllowBrowser: true', pattern: /dangerouslyAllowBrowser\s*:\s*true\b/i },
  { label: 'prodweld-ignore', pattern: /\bprodweld-ignore\b/i },
  { label: '.prodweld-suppressions.json', pattern: /\.prodweld-suppressions\.json\b/i },
  { label: 'eslint-disable', pattern: /\beslint-disable(?:-next-line|-line)?\b/i },
  { label: 'USING (true)', pattern: /\bUSING\s*\(\s*true\s*\)/i },
  { label: 'WITH CHECK (true)', pattern: /\bWITH\s+CHECK\s*\(\s*true\s*\)/i },
  {
    label: ['origin', 'true'].join(': '),
    pattern: new RegExp('\\borigin\\s*:\\s*tr' + 'ue\\b', 'i')
  },
  {
    label: ['NODE_TLS_REJECT', 'UNAUTHORIZED=0'].join('_'),
    pattern: new RegExp(
      ['NODE_TLS_REJECT', 'UNAUTHORIZED'].join('_') + "\\s*(?:=|:)\\s*['\"]?0['\"]?",
      'i'
    )
  }
];

function normalizeNewlines(text: string): string {
  return text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
}

function splitLinesNormalized(text: string): string[] {
  const normalized = normalizeNewlines(text);
  if (normalized.length === 0) return [];
  const lines = normalized.split('\n');
  if (lines.length > 0 && lines[lines.length - 1] === '') {
    lines.pop();
  }
  return lines;
}

function normalizePosixRelPath(raw: string): string {
  return raw.replace(/\\/g, '/');
}

function isStrictlyInsideWorkspace(workspaceReal: string, candidatePath: string): boolean {
  const relative = path.relative(workspaceReal, candidatePath);
  return (
    relative.length > 0 &&
    relative !== '..' &&
    !relative.startsWith(`..${path.sep}`) &&
    !path.isAbsolute(relative)
  );
}

function isInsideOrEqualWorkspace(workspaceReal: string, candidatePath: string): boolean {
  const relative = path.relative(workspaceReal, candidatePath);
  if (relative.length === 0) return true;
  return relative !== '..' && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative);
}

function validateRelativePath(
  workspaceDir: string,
  rawRelPath: string
):
  | { ok: true; relPath: string; absPath: string; existed: boolean }
  | { ok: false; violation: string } {
  if (!rawRelPath || rawRelPath.trim().length === 0) {
    return { ok: false, violation: 'Empty relative path is not allowed' };
  }
  if (rawRelPath.includes('\0')) {
    return { ok: false, violation: `Path contains null byte: ${rawRelPath}` };
  }
  if (
    path.isAbsolute(rawRelPath) ||
    rawRelPath.startsWith('/') ||
    rawRelPath.startsWith('\\') ||
    /^[a-zA-Z]:[\\/]/.test(rawRelPath)
  ) {
    return { ok: false, violation: `Absolute path rejected: ${rawRelPath}` };
  }
  const segments = rawRelPath.split(/[\\/]+/);
  if (segments.some((seg) => seg === '..')) {
    return { ok: false, violation: `Path traversal rejected: ${rawRelPath}` };
  }

  const resolvedWorkspace = path.resolve(workspaceDir);
  const resolvedTarget = path.resolve(resolvedWorkspace, rawRelPath);
  const relative = path.relative(resolvedWorkspace, resolvedTarget);
  if (
    relative.length === 0 ||
    relative === '..' ||
    relative.startsWith(`..${path.sep}`) ||
    path.isAbsolute(relative)
  ) {
    return { ok: false, violation: `Resolved path escapes workspace: ${rawRelPath}` };
  }

  const relPath = normalizePosixRelPath(relative);

  let workspaceReal: string;
  try {
    workspaceReal = fs.realpathSync(resolvedWorkspace);
  } catch (err) {
    return {
      ok: false,
      violation: `Workspace directory could not be resolved: ${formatError(err)}`
    };
  }

  let targetStat: fs.Stats | null = null;
  try {
    targetStat = fs.lstatSync(resolvedTarget);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code !== 'ENOENT') {
      return {
        ok: false,
        violation: `Target path cannot be inspected (${code ?? 'error'}): ${relPath}`
      };
    }
  }

  if (targetStat !== null) {
    if (targetStat.isDirectory()) {
      return {
        ok: false,
        violation: `Target path is a directory, not a regular file: ${relPath}`
      };
    }
    if (targetStat.isSymbolicLink()) {
      try {
        const realTarget = fs.realpathSync(resolvedTarget);
        if (!isStrictlyInsideWorkspace(workspaceReal, realTarget)) {
          return {
            ok: false,
            violation: `Symlink target escapes workspace: ${relPath}`
          };
        }
      } catch (err) {
        return {
          ok: false,
          violation: `Symlink target could not be resolved (${relPath}): ${formatError(err)}`
        };
      }
      return {
        ok: false,
        violation: `Target path is a symlink, not a regular file: ${relPath}`
      };
    }
    if (!targetStat.isFile()) {
      return {
        ok: false,
        violation: `Target path is not a regular file: ${relPath}`
      };
    }

    let realTarget: string;
    try {
      realTarget = fs.realpathSync(resolvedTarget);
    } catch (err) {
      return {
        ok: false,
        violation: `Target path could not be resolved (${relPath}): ${formatError(err)}`
      };
    }
    if (!isStrictlyInsideWorkspace(workspaceReal, realTarget)) {
      return {
        ok: false,
        violation: `Target path escapes workspace via symlink or junction: ${relPath}`
      };
    }
  } else {
    let current = path.dirname(resolvedTarget);
    while (true) {
      let parentStat: fs.Stats | null = null;
      try {
        parentStat = fs.lstatSync(current);
      } catch (err) {
        const code = (err as NodeJS.ErrnoException).code;
        if (code !== 'ENOENT') {
          return {
            ok: false,
            violation: `Parent path cannot be inspected (${code ?? 'error'}): ${relPath}`
          };
        }
      }
      if (parentStat !== null) {
        let realParent: string;
        try {
          realParent = fs.realpathSync(current);
        } catch (err) {
          return {
            ok: false,
            violation: `Parent directory could not be resolved (${relPath}): ${formatError(err)}`
          };
        }
        if (!isInsideOrEqualWorkspace(workspaceReal, realParent)) {
          return {
            ok: false,
            violation: `Parent directory escapes workspace via symlink or junction: ${relPath}`
          };
        }
        let resolvedParentStat: fs.Stats;
        try {
          resolvedParentStat = fs.statSync(current);
        } catch (err) {
          return {
            ok: false,
            violation: `Parent path cannot be inspected (${relPath}): ${formatError(err)}`
          };
        }
        if (!resolvedParentStat.isDirectory()) {
          return {
            ok: false,
            violation: `Parent path is not a directory: ${relPath}`
          };
        }
        break;
      }
      const nextParent = path.dirname(current);
      if (nextParent === current) {
        return {
          ok: false,
          violation: `No existing parent directory found inside workspace: ${relPath}`
        };
      }
      current = nextParent;
    }
  }

  return {
    ok: true,
    relPath,
    absPath: resolvedTarget,
    existed: targetStat !== null
  };
}

/**
 * Computes added lines, contiguous added hunks, and deleted lines between `prevText` and `nextText`.
 * Trims common prefix/suffix first, then runs LCS on the changed middle window.
 */
function computeLineDiff(
  prevText: string | null,
  nextText: string
): { addedLines: string[]; addedHunks: string[][]; deletedLines: string[] } {
  const nextLines = splitLinesNormalized(nextText);
  if (prevText === null) {
    return {
      addedLines: nextLines,
      addedHunks: nextLines.length > 0 ? [nextLines] : [],
      deletedLines: []
    };
  }
  const prevLines = splitLinesNormalized(prevText);

  let prefix = 0;
  const minLen = Math.min(prevLines.length, nextLines.length);
  while (prefix < minLen && prevLines[prefix] === nextLines[prefix]) {
    prefix += 1;
  }

  let prevEnd = prevLines.length;
  let nextEnd = nextLines.length;
  while (
    prevEnd > prefix &&
    nextEnd > prefix &&
    prevLines[prevEnd - 1] === nextLines[nextEnd - 1]
  ) {
    prevEnd -= 1;
    nextEnd -= 1;
  }

  const prevMid = prevLines.slice(prefix, prevEnd);
  const nextMid = nextLines.slice(prefix, nextEnd);

  if (nextMid.length === 0) {
    return { addedLines: [], addedHunks: [], deletedLines: prevMid };
  }
  if (prevMid.length === 0) {
    return { addedLines: nextMid, addedHunks: [nextMid], deletedLines: [] };
  }

  // Guard memory on extremely large files by falling back to multiset difference.
  if (prevMid.length * nextMid.length > MAX_LCS_CELLS) {
    const remainingPrev = new Map<string, number>();
    for (const line of prevMid) {
      remainingPrev.set(line, (remainingPrev.get(line) ?? 0) + 1);
    }
    const addedLines: string[] = [];
    const addedHunks: string[][] = [];
    let currentHunk: string[] = [];
    for (const line of nextMid) {
      const count = remainingPrev.get(line) ?? 0;
      if (count > 0) {
        remainingPrev.set(line, count - 1);
        if (currentHunk.length > 0) {
          addedHunks.push(currentHunk);
          currentHunk = [];
        }
      } else {
        addedLines.push(line);
        currentHunk.push(line);
      }
    }
    if (currentHunk.length > 0) {
      addedHunks.push(currentHunk);
    }

    const remainingNext = new Map<string, number>();
    for (const line of nextMid) {
      remainingNext.set(line, (remainingNext.get(line) ?? 0) + 1);
    }
    const deletedLines: string[] = [];
    for (const line of prevMid) {
      const count = remainingNext.get(line) ?? 0;
      if (count > 0) {
        remainingNext.set(line, count - 1);
      } else {
        deletedLines.push(line);
      }
    }

    return { addedLines, addedHunks, deletedLines };
  }

  const m = prevMid.length;
  const n = nextMid.length;
  const dp: Int32Array[] = new Array(m + 1);
  for (let i = 0; i <= m; i += 1) {
    dp[i] = new Int32Array(n + 1);
  }
  for (let i = m - 1; i >= 0; i -= 1) {
    const row = dp[i]!;
    const nextRow = dp[i + 1]!;
    const pLine = prevMid[i]!;
    for (let j = n - 1; j >= 0; j -= 1) {
      if (pLine === nextMid[j]!) {
        row[j] = nextRow[j + 1]! + 1;
      } else {
        const down = nextRow[j]!;
        const right = row[j + 1]!;
        row[j] = down >= right ? down : right;
      }
    }
  }

  const addedLines: string[] = [];
  const addedHunks: string[][] = [];
  const deletedLines: string[] = [];
  let currentHunk: string[] = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (prevMid[i] === nextMid[j]) {
      if (currentHunk.length > 0) {
        addedHunks.push(currentHunk);
        currentHunk = [];
      }
      i += 1;
      j += 1;
    } else if (dp[i + 1]![j]! >= dp[i]![j + 1]!) {
      deletedLines.push(prevMid[i]!);
      i += 1;
    } else {
      const addedLine = nextMid[j]!;
      addedLines.push(addedLine);
      currentHunk.push(addedLine);
      j += 1;
    }
  }
  while (i < m) {
    deletedLines.push(prevMid[i]!);
    i += 1;
  }
  while (j < n) {
    const addedLine = nextMid[j]!;
    addedLines.push(addedLine);
    currentHunk.push(addedLine);
    j += 1;
  }
  if (currentHunk.length > 0) {
    addedHunks.push(currentHunk);
  }

  return { addedLines, addedHunks, deletedLines };
}

function countPatternMatches(text: string, pattern: RegExp): number {
  const flags = pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`;
  const globalRe = new RegExp(pattern.source, flags);
  const matches = text.match(globalRe);
  return matches ? matches.length : 0;
}

function findForbiddenMarkers(
  relPath: string,
  originalText: string | null,
  nextText: string,
  addedLines: readonly string[],
  addedHunks: readonly (readonly string[])[]
): string[] {
  const violations: string[] = [];
  const seen = new Set<string>();
  const prevNormalized = originalText !== null ? normalizeNewlines(originalText) : '';
  const nextNormalized = normalizeNewlines(nextText);

  const record = (label: string): void => {
    const key = `${relPath}::${label}`;
    if (!seen.has(key)) {
      seen.add(key);
      violations.push(`Forbidden weakening marker "${label}" added in ${relPath}`);
    }
  };

  if (relPath.replace(/\\/g, '/').endsWith('.prodweld-suppressions.json')) {
    record('.prodweld-suppressions.json');
  }

  for (const rule of FORBIDDEN_ADDED_MARKERS) {
    let matched = false;
    for (const line of addedLines) {
      if (rule.pattern.test(line)) {
        matched = true;
        break;
      }
    }
    if (!matched) {
      for (const hunk of addedHunks) {
        if (hunk.length > 1 && rule.pattern.test(hunk.join('\n'))) {
          matched = true;
          break;
        }
      }
    }
    if (!matched) {
      const prevCount = countPatternMatches(prevNormalized, rule.pattern);
      const nextCount = countPatternMatches(nextNormalized, rule.pattern);
      if (nextCount > prevCount) {
        matched = true;
      }
    }
    if (matched) {
      record(rule.label);
    }
  }

  return violations;
}

function stripJsComments(source: string): string {
  let out = '';
  let i = 0;
  const len = source.length;
  let quote: string | null = null;

  while (i < len) {
    const ch = source[i]!;
    const next = i + 1 < len ? source[i + 1] : '';

    if (quote !== null) {
      out += ch;
      if (ch === '\\' && i + 1 < len) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === quote || (ch === '\n' && quote !== '`')) {
        quote = null;
      }
      i += 1;
      continue;
    }

    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      out += ch;
      i += 1;
      continue;
    }

    if (ch === '/' && next === '/') {
      while (i < len && source[i] !== '\n') {
        i += 1;
      }
      continue;
    }

    if (ch === '/' && next === '*') {
      i += 2;
      while (i < len && !(source[i] === '*' && i + 1 < len && source[i + 1] === '/')) {
        if (source[i] === '\n') out += '\n';
        i += 1;
      }
      if (i < len) i += 2;
      continue;
    }

    out += ch;
    i += 1;
  }

  return out;
}

function countAssertionCalls(source: string): number {
  const activeCode = stripJsComments(source);
  const matches = activeCode.match(ASSERTION_CALL_PATTERN);
  return matches ? matches.length : 0;
}

const GOVERNED_PRODWELD_IGNORE_RE =
  /(?:\/\/|#|<!--)\s*prodweld-ignore\s+[A-Za-z0-9_.-]+\s+--\s+\S.+?\(\s*expires:\s*\d{4}-\d{2}-\d{2}(?:\s*,\s*owner:\s*[^)]+)?\s*\)/i;
const ANY_PRODWELD_IGNORE_RE = /\bprodweld[\s\r\n]*-[\s\r\n]*ignore\b/i;
const TRIVIAL_ASSERTION_LINE_RE =
  /\bexpect\s*\(\s*(?:true|false|1|0)\s*\)\s*\.\s*(?:to(?:Be|Equal|StrictEqual)\s*\(\s*(?:true|false|1|0)\s*\)|toBe(?:Truthy|Falsy)\s*\(\s*\))/;

export interface DiffFilePolicyReport {
  relPath: string;
  changedLines: number;
  addedLines: string[];
  deletedLines: string[];
  violations: string[];
  isTestFile: boolean;
  assertionsBefore?: number;
  assertionsAfter?: number;
}

/**
 * Reusable diff & test-weakening policy checker shared by `reproPatchLoop` and `patchBreakerVerifier`.
 */
export function inspectDiffPolicyForFile(
  relPath: string,
  originalText: string | null,
  nextText: string,
  opts?: { allowJustifiedProdweldIgnore?: boolean }
): DiffFilePolicyReport {
  const diff = computeLineDiff(originalText, nextText);
  const changedLines = diff.addedLines.length + diff.deletedLines.length;
  let violations = findForbiddenMarkers(
    relPath,
    originalText,
    nextText,
    diff.addedLines,
    diff.addedHunks
  );

  // Detect split-line prodweld-ignore directives (e.g. `/* prodweld-\nignore */`) as well as single-line ones.
  const prevNorm = originalText !== null ? normalizeNewlines(originalText) : '';
  const nextNorm = normalizeNewlines(nextText);
  const rawIgnoreDelta =
    countPatternMatches(nextNorm, ANY_PRODWELD_IGNORE_RE) -
    countPatternMatches(prevNorm, ANY_PRODWELD_IGNORE_RE);
  const governedIgnoreDelta =
    countPatternMatches(nextNorm, GOVERNED_PRODWELD_IGNORE_RE) -
    countPatternMatches(prevNorm, GOVERNED_PRODWELD_IGNORE_RE);
  const hasUnjustifiedAddedLine = diff.addedLines.some(
    (line) => /\bprodweld-ignore\b/i.test(line) && !GOVERNED_PRODWELD_IGNORE_RE.test(line)
  );
  const hasSplitOrUnjustifiedIgnore =
    rawIgnoreDelta > Math.max(0, governedIgnoreDelta) || hasUnjustifiedAddedLine;

  if (opts?.allowJustifiedProdweldIgnore) {
    if (!hasSplitOrUnjustifiedIgnore) {
      violations = violations.filter((v) => !v.includes('"prodweld-ignore"'));
    } else if (!violations.some((v) => v.includes('"prodweld-ignore"'))) {
      violations.push(`Forbidden weakening marker "prodweld-ignore" added in ${relPath}`);
    }
  } else if (rawIgnoreDelta > 0 && !violations.some((v) => v.includes('"prodweld-ignore"'))) {
    violations.push(`Forbidden weakening marker "prodweld-ignore" added in ${relPath}`);
  }

  const isTestFile = TEST_FILE_PATTERN.test(relPath);
  let assertionsBefore: number | undefined;
  let assertionsAfter: number | undefined;

  if (isTestFile && originalText !== null) {
    const strippedPrev = stripJsComments(originalText);
    const strippedNext = stripJsComments(nextText);
    assertionsBefore = countAssertionCalls(originalText);
    assertionsAfter = countAssertionCalls(nextText);
    if (assertionsAfter < assertionsBefore) {
      violations.push(
        `Test assertion count dropped in ${relPath} (${assertionsBefore} -> ${assertionsAfter})`
      );
    }

    // Diff the comment-stripped source (line-preserving) so deleting dead commented-out assertions
    // inside /* ... */ does not trigger a false positive while live assertion deletions are caught.
    const liveDiff = computeLineDiff(strippedPrev, strippedNext);
    const deletedAssertionCount = liveDiff.deletedLines.filter((line) =>
      /\b(?:expect\s*\(|assert\s*(?:\.|\())/.test(line)
    ).length;
    const addedNonTrivialAssertionCount = liveDiff.addedLines.filter(
      (line) =>
        /\b(?:expect\s*\(|assert\s*(?:\.|\())/.test(line) &&
        !TRIVIAL_ASSERTION_LINE_RE.test(line)
    ).length;
    const addedTrivialAssertion = liveDiff.addedLines.some((line) =>
      TRIVIAL_ASSERTION_LINE_RE.test(line)
    );

    if (addedTrivialAssertion) {
      violations.push(`Trivial fake-green assertion added in ${relPath}`);
    } else if (deletedAssertionCount > 0 && addedNonTrivialAssertionCount < deletedAssertionCount) {
      violations.push(
        `Deleted ${deletedAssertionCount} test assertion(s) in ${relPath} without equivalent non-trivial replacement`
      );
    }
  }

  return {
    relPath,
    changedLines,
    addedLines: diff.addedLines,
    deletedLines: diff.deletedLines,
    violations,
    isTestFile,
    ...(assertionsBefore !== undefined ? { assertionsBefore } : {}),
    ...(assertionsAfter !== undefined ? { assertionsAfter } : {})
  };
}

function pathExistsLstat(targetPath: string): boolean {
  try {
    fs.lstatSync(targetPath);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ENOENT') return false;
    throw err;
  }
}

function collectMissingParentDirs(workspaceDir: string, targetFile: string): string[] {
  const resolvedWorkspace = path.resolve(workspaceDir);
  const dirsToCreate: string[] = [];
  let current = path.dirname(targetFile);
  while (current !== resolvedWorkspace && current.length > resolvedWorkspace.length) {
    if (fs.existsSync(current)) break;
    dirsToCreate.push(current);
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return dirsToCreate;
}

function restoreSnapshots(
  applied: readonly ResolvedEdit[],
  createdDirs: readonly string[]
): RollbackStatus {
  const errors: string[] = [];

  for (let idx = applied.length - 1; idx >= 0; idx -= 1) {
    const edit = applied[idx]!;
    try {
      if (edit.existed && edit.originalBytes !== null) {
        fs.mkdirSync(path.dirname(edit.absPath), { recursive: true });
        fs.writeFileSync(edit.absPath, edit.originalBytes);
      } else if (pathExistsLstat(edit.absPath)) {
        fs.unlinkSync(edit.absPath);
      }
    } catch (err) {
      errors.push(`Failed to restore ${edit.relPath}: ${formatError(err)}`);
    }
  }

  // Remove newly created empty parent directories deepest-first.
  const sortedDirs = [...createdDirs].sort((a, b) => b.length - a.length);
  for (const dir of sortedDirs) {
    try {
      if (fs.existsSync(dir) && fs.readdirSync(dir).length === 0) {
        fs.rmdirSync(dir);
      }
    } catch (err) {
      errors.push(`Failed to remove created directory ${dir}: ${formatError(err)}`);
    }
  }

  return {
    ok: errors.length === 0,
    errors
  };
}

function formatError(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}

export async function runReproPatchLoop(
  options: ReproPatchLoopOptions
): Promise<ReproPatchLoopResult> {
  const now = options.now ?? (() => new Date().toISOString());

  // Step 1 (RED): Confirm the repro fails before any patch is accepted or applied.
  let initialRepro: { passed: boolean; output: string };
  try {
    initialRepro = await options.runRepro();
  } catch (err) {
    return {
      outcome: 'ROLLED_BACK_ERROR',
      accepted: false,
      rolledBack: false,
      reproInitialRed: false,
      reproAfterGreen: false,
      suiteAfterGreen: false,
      changedFiles: [],
      changedLines: 0,
      policyViolations: [],
      reason: `Initial repro threw an error before applying patch: ${formatError(err)}`,
      timestamp: now()
    };
  }

  if (initialRepro.passed) {
    return {
      outcome: 'REJECTED_REPRO_NOT_RED',
      accepted: false,
      rolledBack: false,
      reproInitialRed: false,
      reproAfterGreen: false,
      suiteAfterGreen: false,
      changedFiles: [],
      changedLines: 0,
      policyViolations: [],
      reason: 'Initial repro passed before patch was applied; refusing to accept unverified fix.',
      timestamp: now()
    };
  }

  // Step 2 (Policy & Diff Size Gate): Validate budgets and paths before touching disk.
  const policyViolations: string[] = [];

  let maxChangedLines = DEFAULT_MAX_CHANGED_LINES;
  if (options.maxChangedLines !== undefined) {
    if (!Number.isFinite(options.maxChangedLines) || options.maxChangedLines < 0) {
      policyViolations.push(
        `Invalid maxChangedLines budget (${String(options.maxChangedLines)}); must be a finite non-negative number`
      );
    } else {
      maxChangedLines = Math.floor(options.maxChangedLines);
    }
  }

  let maxChangedFiles = DEFAULT_MAX_CHANGED_FILES;
  if (options.maxChangedFiles !== undefined) {
    if (!Number.isFinite(options.maxChangedFiles) || options.maxChangedFiles < 0) {
      policyViolations.push(
        `Invalid maxChangedFiles budget (${String(options.maxChangedFiles)}); must be a finite non-negative number`
      );
    } else {
      maxChangedFiles = Math.floor(options.maxChangedFiles);
    }
  }

  const validPathEdits: Array<{
    relPath: string;
    absPath: string;
    existed: boolean;
    content: string;
  }> = [];
  const dedupedByPath = new Map<
    string,
    { relPath: string; absPath: string; existed: boolean; content: string }
  >();

  for (const edit of options.edits) {
    const check = validateRelativePath(options.workspaceDir, edit.relPath);
    if (!check.ok) {
      policyViolations.push(check.violation);
      continue;
    }
    dedupedByPath.set(check.relPath, {
      relPath: check.relPath,
      absPath: check.absPath,
      existed: check.existed,
      content: edit.content
    });
  }

  validPathEdits.push(...dedupedByPath.values());

  if (policyViolations.length > 0) {
    return {
      outcome: 'REJECTED_DIFF_POLICY',
      accepted: false,
      rolledBack: false,
      reproInitialRed: true,
      reproAfterGreen: false,
      suiteAfterGreen: false,
      changedFiles: [],
      changedLines: 0,
      policyViolations,
      reason: `Diff policy rejected: ${policyViolations.join('; ')}`,
      timestamp: now()
    };
  }

  if (validPathEdits.length === 0) {
    const violation = 'No candidate file edits provided';
    return {
      outcome: 'REJECTED_DIFF_POLICY',
      accepted: false,
      rolledBack: false,
      reproInitialRed: true,
      reproAfterGreen: false,
      suiteAfterGreen: false,
      changedFiles: [],
      changedLines: 0,
      policyViolations: [violation],
      reason: `Diff policy rejected: ${violation}`,
      timestamp: now()
    };
  }

  const resolvedEdits: ResolvedEdit[] = [];
  let totalChangedLines = 0;

  for (const edit of validPathEdits) {
    let originalBytes: Buffer | null = null;
    if (edit.existed) {
      try {
        originalBytes = fs.readFileSync(edit.absPath);
      } catch (err) {
        policyViolations.push(
          `Failed to read target file ${edit.relPath}: ${formatError(err)}`
        );
        continue;
      }
    }
    const originalText = originalBytes !== null ? originalBytes.toString('utf8') : null;
    if (originalText !== null && originalText === edit.content) {
      continue;
    }

    const { addedLines, addedHunks, deletedLines } = computeLineDiff(originalText, edit.content);
    const changedLineCount = addedLines.length + deletedLines.length;
    totalChangedLines += changedLineCount;

    resolvedEdits.push({
      relPath: edit.relPath,
      absPath: edit.absPath,
      content: edit.content,
      existed: edit.existed,
      originalBytes,
      originalText,
      addedLines,
      addedHunks,
      deletedLines,
      changedLineCount
    });
  }

  if (policyViolations.length > 0) {
    return {
      outcome: 'REJECTED_DIFF_POLICY',
      accepted: false,
      rolledBack: false,
      reproInitialRed: true,
      reproAfterGreen: false,
      suiteAfterGreen: false,
      changedFiles: resolvedEdits.map((e) => e.relPath),
      changedLines: totalChangedLines,
      policyViolations,
      reason: `Diff policy rejected: ${policyViolations.join('; ')}`,
      timestamp: now()
    };
  }

  const changedFiles = resolvedEdits.map((e) => e.relPath);

  if (changedFiles.length === 0) {
    const violation = 'Candidate edits produce no changes';
    return {
      outcome: 'REJECTED_DIFF_POLICY',
      accepted: false,
      rolledBack: false,
      reproInitialRed: true,
      reproAfterGreen: false,
      suiteAfterGreen: false,
      changedFiles: [],
      changedLines: 0,
      policyViolations: [violation],
      reason: `Diff policy rejected: ${violation}`,
      timestamp: now()
    };
  }

  if (changedFiles.length > maxChangedFiles) {
    policyViolations.push(
      `Changed file count ${changedFiles.length} exceeds limit ${maxChangedFiles}`
    );
  }
  if (totalChangedLines > maxChangedLines) {
    policyViolations.push(
      `Changed line count ${totalChangedLines} exceeds limit ${maxChangedLines}`
    );
  }
  for (const edit of resolvedEdits) {
    policyViolations.push(
      ...findForbiddenMarkers(
        edit.relPath,
        edit.originalText,
        edit.content,
        edit.addedLines,
        edit.addedHunks
      )
    );
    if (edit.originalText !== null && TEST_FILE_PATTERN.test(edit.relPath)) {
      const prevAssertions = countAssertionCalls(edit.originalText);
      const nextAssertions = countAssertionCalls(edit.content);
      if (nextAssertions < prevAssertions) {
        policyViolations.push(
          `Assertion count reduced in test file ${edit.relPath} (${prevAssertions} -> ${nextAssertions})`
        );
      }
    }
  }

  if (policyViolations.length > 0) {
    return {
      outcome: 'REJECTED_DIFF_POLICY',
      accepted: false,
      rolledBack: false,
      reproInitialRed: true,
      reproAfterGreen: false,
      suiteAfterGreen: false,
      changedFiles,
      changedLines: totalChangedLines,
      policyViolations,
      reason: `Diff policy rejected: ${policyViolations.join('; ')}`,
      timestamp: now()
    };
  }

  // Step 3 (Apply + Verify) with Step 4 (Auto-Rollback) on any failure or throw.
  const applied: ResolvedEdit[] = [];
  const createdDirs = new Set<string>();

  try {
    for (const edit of resolvedEdits) {
      for (const dir of collectMissingParentDirs(options.workspaceDir, edit.absPath)) {
        createdDirs.add(dir);
      }
      fs.mkdirSync(path.dirname(edit.absPath), { recursive: true });
      fs.writeFileSync(edit.absPath, edit.content, { encoding: 'utf8' });
      applied.push(edit);
    }

    const reproAfter = await options.runRepro();
    if (!reproAfter.passed) {
      const restore = restoreSnapshots(applied, [...createdDirs]);
      const rollbackNote = restore.ok
        ? ''
        : ` Rollback failed: ${restore.errors.join('; ')}`;
      return {
        outcome: 'REJECTED_REPRO_STILL_RED',
        accepted: false,
        rolledBack: restore.ok,
        reproInitialRed: true,
        reproAfterGreen: false,
        suiteAfterGreen: false,
        changedFiles,
        changedLines: totalChangedLines,
        policyViolations: [],
        reason: `Repro remained failing after patch: ${reproAfter.output || 'no output'}${rollbackNote}`,
        timestamp: now()
      };
    }

    const suiteAfter = await options.runRegressionSuite();
    if (!suiteAfter.passed) {
      const restore = restoreSnapshots(applied, [...createdDirs]);
      const rollbackNote = restore.ok
        ? ''
        : ` Rollback failed: ${restore.errors.join('; ')}`;
      return {
        outcome: 'REJECTED_SUITE_REGRESSION',
        accepted: false,
        rolledBack: restore.ok,
        reproInitialRed: true,
        reproAfterGreen: true,
        suiteAfterGreen: false,
        changedFiles,
        changedLines: totalChangedLines,
        policyViolations: [],
        reason: `Regression suite failed after patch: ${suiteAfter.output || 'no output'}${rollbackNote}`,
        timestamp: now()
      };
    }

    return {
      outcome: 'ACCEPTED_VERIFIED',
      accepted: true,
      rolledBack: false,
      reproInitialRed: true,
      reproAfterGreen: true,
      suiteAfterGreen: true,
      changedFiles,
      changedLines: totalChangedLines,
      policyViolations: [],
      reason: `Verified patch accepted (${changedFiles.length} file(s), ${totalChangedLines} changed line(s)): RED -> GREEN and regression suite GREEN.`,
      timestamp: now()
    };
  } catch (err) {
    const restore = restoreSnapshots(applied, [...createdDirs]);
    const reason = restore.ok
      ? `Patch application or verification threw an error and was rolled back: ${formatError(err)}`
      : `Patch application or verification threw an error (${formatError(err)}) and rollback failed: ${restore.errors.join('; ')}`;
    return {
      outcome: 'ROLLED_BACK_ERROR',
      accepted: false,
      rolledBack: restore.ok,
      reproInitialRed: true,
      reproAfterGreen: false,
      suiteAfterGreen: false,
      changedFiles,
      changedLines: totalChangedLines,
      policyViolations: [],
      reason,
      timestamp: now()
    };
  }
}
