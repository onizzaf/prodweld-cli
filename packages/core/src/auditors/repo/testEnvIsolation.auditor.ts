import path from 'node:path';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import {
  extractDelimitedWindow,
  findLineNumber,
  stripJsCommentsPreserveLines
} from './lexingHelpers.js';

const AUDITOR_ID = 'test-env-isolation';

const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|\.git|dist|out|coverage|fixtures|\.next|playwright-report|test-results)\//i;
const UNIT_TEST_RE = /\.(?:test|spec)\.(?:ts|tsx|js|jsx|mjs)$/i;
const AUDITOR_TEST_RE = /\.auditor\.(?:test|spec)\.[a-z]+$/i;
const SOURCE_CODE_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;

const BUILD_ENV_VAR_RE =
  /\b(?:import\.meta\??\.env|process\??\.env)\s*\??\.\s*(?:VITE|NEXT_PUBLIC|REACT_APP|EXPO_PUBLIC)_[A-Z0-9_]+\b/g;

const OFFLINE_DISABLED_ASSERTION_RE =
  /\.(?:toBe|toEqual|toStrictEqual)\s*\(\s*(?:false|null|undefined|['"]\s*['"])\s*\)|\.toBeFalsy\s*\(|\.toBeNull\s*\(|\.toBeUndefined\s*\(|\.(?:toBe|toEqual|toContain|toMatch)\s*\([^)\n]*(?:NOT_CONFIGURED|offline|disabled|unconfigured)/i;

const ISOLATION_CALL_RE =
  /\bvi\.(?:stubEnv|unstubAllEnvs|mock|doMock)\s*\(|\bjest\.(?:mock|doMock|replaceProperty)\s*\(|\bObject\.defineProperty\s*\(\s*(?:process|import\.meta)\b|\bdelete\s+process\.env\./;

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

function tryFindRegexEnd(source: string, slashIdx: number): number {
  let i = slashIdx + 1;
  let inCharClass = false;
  while (i < source.length) {
    const ch = source[i]!;
    if (ch === '\n' || ch === '\r') return -1;
    if (ch === '\\') {
      if (i + 1 >= source.length || source[i + 1] === '\n' || source[i + 1] === '\r') return -1;
      i += 2;
      continue;
    }
    if (ch === '[') {
      inCharClass = true;
      i++;
      continue;
    }
    if (ch === ']') {
      inCharClass = false;
      i++;
      continue;
    }
    if (ch === '/' && !inCharClass) return i;
    i++;
  }
  return -1;
}

/**
 * Strips JS/TS comments AND replaces single/double-quoted string bodies and template literal
 * text segments with spaces (preserving newlines and `${...}` expressions) so embedded fixture
 * strings in test files never false-positive.
 */
export function stripCommentsAndMaskStringsPreserveLines(source: string): string {
  const noComments = stripJsCommentsPreserveLines(source);
  const out: string[] = [];
  let i = 0;
  let quote: "'" | '"' | null = null;
  let inTemplateText = false;
  const templateBraceDepths: number[] = [];
  let canStartRegex = true;

  while (i < noComments.length) {
    const ch = noComments[i]!;
    const next = noComments[i + 1];

    if (quote) {
      if (ch === '\\' && i + 1 < noComments.length) {
        out.push(' ', noComments[i + 1] === '\n' ? '\n' : ' ');
        i += 2;
        continue;
      }
      if (ch === quote) {
        out.push(quote);
        quote = null;
        canStartRegex = false;
        i++;
        continue;
      }
      out.push(ch === '\n' ? '\n' : ' ');
      i++;
      continue;
    }

    if (inTemplateText) {
      if (ch === '\\' && i + 1 < noComments.length) {
        out.push(' ', noComments[i + 1] === '\n' ? '\n' : ' ');
        i += 2;
        continue;
      }
      if (ch === '`') {
        out.push('`');
        inTemplateText = false;
        canStartRegex = false;
        i++;
        continue;
      }
      if (ch === '$' && next === '{') {
        out.push('$', '{');
        templateBraceDepths.push(0);
        inTemplateText = false;
        canStartRegex = true;
        i += 2;
        continue;
      }
      out.push(ch === '\n' ? '\n' : ' ');
      i++;
      continue;
    }

    if (ch === '/' && canStartRegex && noComments[i - 1] !== '<') {
      const regexEnd = tryFindRegexEnd(noComments, i);
      if (regexEnd > i) {
        for (let k = i; k <= regexEnd; k++) {
          out.push(noComments[k]!);
        }
        i = regexEnd + 1;
        while (i < noComments.length && /[a-z]/i.test(noComments[i]!)) {
          out.push(noComments[i]!);
          i++;
        }
        canStartRegex = false;
        continue;
      }
    }

    if (ch === "'" || ch === '"') {
      quote = ch;
      out.push(ch);
      i++;
      continue;
    }

    if (ch === '`') {
      inTemplateText = true;
      out.push('`');
      i++;
      continue;
    }

    if (templateBraceDepths.length > 0) {
      if (ch === '{') {
        templateBraceDepths[templateBraceDepths.length - 1]!++;
        out.push(ch);
        canStartRegex = true;
        i++;
        continue;
      }
      if (ch === '}') {
        const top = templateBraceDepths[templateBraceDepths.length - 1]!;
        out.push(ch);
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

    if (/[A-Za-z_$]/.test(ch)) {
      const start = i;
      while (i < noComments.length && /[A-Za-z0-9_$]/.test(noComments[i]!)) {
        out.push(noComments[i]!);
        i++;
      }
      canStartRegex = REGEX_PRECEDING_KEYWORDS.has(noComments.slice(start, i));
      continue;
    }

    if (!/\s/.test(ch)) {
      if (ch === ')' || ch === ']' || ch === '}') {
        canStartRegex = false;
      } else if (REGEX_PRECEDING_CHARS.has(ch)) {
        canStartRegex = true;
      } else {
        canStartRegex = false;
      }
    }

    out.push(ch);
    i++;
  }

  return out.join('');
}

interface EnvDependentModuleInfo {
  relPath: string;
  envVars: string[];
  taintedExports: Set<string>;
  hasDefaultExportTainted: boolean;
}

function indexEnvDependentModules(files: readonly { relPath: string; readText: () => string }[]): Map<string, EnvDependentModuleInfo> {
  const indexed = new Map<string, EnvDependentModuleInfo>();

  for (const file of files) {
    const normPath = file.relPath.replace(/\\/g, '/');
    if (SKIP_PATH_RE.test(normPath) || UNIT_TEST_RE.test(normPath) || AUDITOR_TEST_RE.test(normPath)) {
      continue;
    }
    if (/\.auditor\.[a-z]+$/i.test(normPath) || !SOURCE_CODE_RE.test(normPath)) continue;

    const text = file.readText();
    if (!text) continue;
    const masked = stripCommentsAndMaskStringsPreserveLines(text);
    const envMatches = [...masked.matchAll(BUILD_ENV_VAR_RE)].map((m) => m[0]);
    if (envMatches.length === 0) continue;

    const taintedSymbols = new Set<string>();
    const taintedExports = new Set<string>();
    let hasDefaultExportTainted = false;

    // 1. Collect module-level variables initialized with build-time env vars
    const varDeclRe = /(?:^|\n)\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*:\s*[^=]+)?\s*=\s*([^;]+)/g;
    let m: RegExpExecArray | null;
    while ((m = varDeclRe.exec(masked)) !== null) {
      const name = m[1]!;
      const rhs = m[2]!;
      const isExported = /\bexport\s+/.test(m[0]);
      // Skip arrow functions here (handled below with full block bodies)
      if (/^\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>/.test(rhs)) continue;
      if (new RegExp(BUILD_ENV_VAR_RE.source).test(rhs)) {
        taintedSymbols.add(name);
        if (isExported) taintedExports.add(name);
      }
    }

    // 2. Inspect functions & arrow functions (exported or internal helpers)
    const fnRe =
      /(?:^|\n)\s*(export\s+(?:default\s+)?)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)?\s*\([^)]*\)[^{]*\{/g;
    while ((m = fnRe.exec(masked)) !== null) {
      const exportPrefix = m[1] ?? '';
      const fnName = m[2];
      const braceIdx = masked.indexOf('{', m.index);
      if (braceIdx < 0) continue;
      const body = extractDelimitedWindow(masked, braceIdx, '{', '}', 4000);
      const isTainted =
        new RegExp(BUILD_ENV_VAR_RE.source).test(body) ||
        [...taintedSymbols].some((sym) => new RegExp(`\\b${sym}\\b`).test(body));
      if (isTainted) {
        if (fnName) taintedSymbols.add(fnName);
        if (exportPrefix.includes('default')) hasDefaultExportTainted = true;
        if (exportPrefix && fnName) taintedExports.add(fnName);
      }
    }

    const arrowExportRe =
      /(?:^|\n)\s*(export\s+)?const\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s+)?\([^)]*\)(?:\s*:\s*[^=]+)?\s*=>\s*/g;
    while ((m = arrowExportRe.exec(masked)) !== null) {
      const isExported = Boolean(m[1]);
      const fnName = m[2]!;
      const afterArrowIdx = m.index + m[0].length;
      const body =
        masked[afterArrowIdx] === '{'
          ? extractDelimitedWindow(masked, afterArrowIdx, '{', '}', 4000)
          : masked.slice(afterArrowIdx, Math.min(masked.length, afterArrowIdx + 300)).split('\n')[0] ?? '';
      const isTainted =
        new RegExp(BUILD_ENV_VAR_RE.source).test(body) ||
        [...taintedSymbols].some((sym) => new RegExp(`\\b${sym}\\b`).test(body));
      if (isTainted) {
        taintedSymbols.add(fnName);
        if (isExported) taintedExports.add(fnName);
      }
    }

    // 3. Re-export lists: `export { foo, bar as baz }`
    for (const expList of masked.matchAll(/\bexport\s*\{([^}]+)\}/g)) {
      const items = (expList[1] ?? '').split(',');
      for (const item of items) {
        const parts = item.trim().split(/\s+as\s+/);
        const orig = parts[0]?.trim();
        const alias = (parts[1] ?? parts[0])?.trim();
        if (orig && alias && taintedSymbols.has(orig)) {
          taintedExports.add(alias);
        }
      }
    }

    if (taintedExports.size === 0 && !hasDefaultExportTainted) {
      // Fallback: if module reads env at top-level or default-exports an anonymous expression
      if (/\bexport\s+default\b/.test(masked)) {
        hasDefaultExportTainted = true;
      }
    }

    if (taintedExports.size > 0 || hasDefaultExportTainted) {
      indexed.set(normPath, {
        relPath: normPath,
        envVars: [...new Set(envMatches)],
        taintedExports,
        hasDefaultExportTainted
      });
    }
  }

  return indexed;
}

function resolveRelativeModule(
  fromTestPath: string,
  specifier: string,
  indexedModules: ReadonlyMap<string, EnvDependentModuleInfo>
): EnvDependentModuleInfo | undefined {
  if (!specifier.startsWith('.')) return undefined;
  if (/\?(?:raw|url|inline)\b/i.test(specifier)) return undefined;

  const cleanSpec = specifier.split('?')[0]!.split('#')[0]!;
  const baseDir = path.posix.dirname(fromTestPath);
  const joined = path.posix.normalize(path.posix.join(baseDir, cleanSpec));

  const candidates = new Set<string>([joined]);
  const ext = path.posix.extname(joined);
  if (ext === '.js' || ext === '.mjs' || ext === '.cjs') {
    const stem = joined.slice(0, -ext.length);
    candidates.add(`${stem}.ts`);
    candidates.add(`${stem}.tsx`);
    candidates.add(`${stem}.mts`);
    candidates.add(`${stem}.js`);
    candidates.add(`${stem}.jsx`);
  } else if (!ext) {
    for (const tryExt of ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs']) {
      candidates.add(`${joined}${tryExt}`);
      candidates.add(path.posix.join(joined, `index${tryExt}`));
    }
  }

  for (const c of candidates) {
    const hit = indexedModules.get(c);
    if (hit) return hit;
  }
  return undefined;
}

interface ImportedBindingCheck {
  moduleInfo: EnvDependentModuleInfo;
  localNames: string[];
  namespaceNames: string[];
}

function collectImportedTaintedBindings(
  testPath: string,
  strippedComments: string,
  indexedModules: ReadonlyMap<string, EnvDependentModuleInfo>
): ImportedBindingCheck[] {
  const results: ImportedBindingCheck[] = [];
  const importRe =
    /(?:^|\n)\s*import\s+(?!type\b)([\s\S]*?)\s+from\s+(['"])([^'"]+)\2\s*;?/g;

  for (const m of strippedComments.matchAll(importRe)) {
    const clause = (m[1] ?? '').trim();
    const specifier = m[3] ?? '';
    const mod = resolveRelativeModule(testPath, specifier, indexedModules);
    if (!mod) continue;

    const localNames: string[] = [];
    const namespaceNames: string[] = [];

    // Namespace import: `* as ns`
    const nsMatch = /\*\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)/.exec(clause);
    if (nsMatch?.[1]) {
      namespaceNames.push(nsMatch[1]);
    }

    // Named imports: `{ a, b as c, type Ignored }`
    const braceMatch = /\{([^}]*)\}/.exec(clause);
    if (braceMatch?.[1]) {
      for (const rawSpec of braceMatch[1].split(',')) {
        const trimmed = rawSpec.trim();
        if (!trimmed || /^type\s+/.test(trimmed)) continue;
        const parts = trimmed.split(/\s+as\s+/);
        const importedName = parts[0]?.trim();
        const localName = (parts[1] ?? parts[0])?.trim();
        if (importedName && localName && mod.taintedExports.has(importedName)) {
          localNames.push(localName);
        }
      }
    }

    // Default import: `defName` (before `,` or standalone)
    const defaultPart = clause.replace(/\{[^}]*\}/, '').replace(/\*\s+as\s+\S+/, '').replace(/,/g, '').trim();
    if (defaultPart && mod.hasDefaultExportTainted) {
      localNames.push(defaultPart);
    }

    if (localNames.length > 0 || namespaceNames.length > 0) {
      results.push({ moduleInfo: mod, localNames, namespaceNames });
    }
  }

  const requireRe =
    /(?:const|let|var)\s+(?:\{([^}]+)\}|([A-Za-z_$][A-Za-z0-9_$]*))\s*=\s*require\s*\(\s*(['"])([^'"]+)\3\s*\)/g;
  for (const m of strippedComments.matchAll(requireRe)) {
    const destructured = m[1];
    const wholeVar = m[2];
    const specifier = m[4] ?? '';
    const mod = resolveRelativeModule(testPath, specifier, indexedModules);
    if (!mod) continue;

    const localNames: string[] = [];
    const namespaceNames: string[] = [];
    if (destructured) {
      for (const part of destructured.split(',')) {
        const [orig, alias] = part.split(':').map((s) => s.trim());
        const local = alias || orig;
        if (orig && local && mod.taintedExports.has(orig)) {
          localNames.push(local);
        }
      }
    } else if (wholeVar) {
      namespaceNames.push(wholeVar);
      if (mod.hasDefaultExportTainted) localNames.push(wholeVar);
    }
    if (localNames.length > 0 || namespaceNames.length > 0) {
      results.push({ moduleInfo: mod, localNames, namespaceNames });
    }
  }

  return results;
}

function hasExplicitEnvIsolation(maskedCode: string): boolean {
  if (ISOLATION_CALL_RE.test(maskedCode)) return true;

  // `process.env` save + restore (`const prev = process.env...` + `afterEach`/`afterAll`/`finally`)
  const savesProcessEnv =
    /(?:const|let|var)\s+[A-Za-z_$][A-Za-z0-9_$]*\s*=\s*(?:\{\s*\.\.\.process\.env\s*\}|process\.env\.[A-Za-z0-9_]+)/.test(
      maskedCode
    );
  const hasCleanupHook = /\b(?:afterEach|afterAll|finally)\b/.test(maskedCode);
  if (savesProcessEnv && hasCleanupHook) return true;

  // Direct `process.env.X = ...` paired with restore in cleanup hook
  if (/\bprocess\.env\.[A-Za-z0-9_]+\s*=/.test(maskedCode) && hasCleanupHook) {
    return true;
  }

  return false;
}

function symbolInvokedWithoutExplicitOverride(maskedCode: string, symbolExpr: string): boolean {
  const escaped = symbolExpr.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const callRe = new RegExp(`\\b${escaped}\\s*\\(`, 'g');
  let matchedCall = false;
  let m: RegExpExecArray | null;

  while ((m = callRe.exec(maskedCode)) !== null) {
    // Skip import/declaration lines
    const lineStart = maskedCode.lastIndexOf('\n', m.index) + 1;
    const linePrefix = maskedCode.slice(lineStart, m.index);
    if (/^\s*import\b/.test(linePrefix)) continue;

    matchedCall = true;
    const openIdx = maskedCode.indexOf('(', m.index);
    const callWindow = extractDelimitedWindow(maskedCode, openIdx, '(', ')', 300);
    const inner = callWindow.slice(1, -1).trim();
    if (!inner || inner === 'undefined' || inner === 'null') {
      return true;
    }
  }

  if (matchedCall) return false;

  // Non-call constant/property reference (outside import lines)
  const refRe = new RegExp(`\\b${escaped}\\b`, 'g');
  while ((m = refRe.exec(maskedCode)) !== null) {
    const lineStart = maskedCode.lastIndexOf('\n', m.index) + 1;
    const linePrefix = maskedCode.slice(lineStart, m.index);
    if (!/^\s*import\b/.test(linePrefix)) {
      return true;
    }
  }
  return false;
}

export const auditor: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcSandbox — Build-Env Unit Test Isolation Auditor',
  description:
    'Detects unit tests that read build-time client env vars (VITE_*, NEXT_PUBLIC_*, REACT_APP_*, EXPO_PUBLIC_*) or assert offline/disabled behavior on env-dependent modules without explicit env stubbing or module mocking.',
  bugClasses: ['build-env-leaking-into-unit-tests'],
  run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    const envModules = indexEnvDependentModules(ctx.files);

    for (const file of ctx.files) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (
        SKIP_PATH_RE.test(normPath) ||
        AUDITOR_TEST_RE.test(normPath) ||
        !UNIT_TEST_RE.test(normPath)
      ) {
        continue;
      }

      const text = file.readText();
      if (!text) continue;
      checksEvaluated++;

      const strippedComments = stripJsCommentsPreserveLines(text);
      const masked = stripCommentsAndMaskStringsPreserveLines(text);

      if (hasExplicitEnvIsolation(masked)) {
        continue;
      }

      // (a) Direct access to build-time client env var in non-string test code
      const directRe = new RegExp(BUILD_ENV_VAR_RE.source);
      const directMatch = directRe.exec(masked);
      if (directMatch) {
        const line = findLineNumber(text, directMatch.index);
        findings.push({
          id: `test-env-isolation-direct-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'build-env-leaking-into-unit-tests',
          severity: 'P1',
          title: `Unstubbed build-time env access in unit test ${normPath}`,
          detail:
            'Unit test reads a build-time client env variable (VITE_*, NEXT_PUBLIC_*, REACT_APP_*, EXPO_PUBLIC_*) without vi.stubEnv(), vi.mock(), or process.env save/restore, causing deployment-env test failures.',
          evidence: `${directMatch[0]} (line ${line})`,
          filePath: normPath,
          line,
          recommendation:
            "Isolate the test with `vi.stubEnv('VAR_NAME', '')` + `afterEach(() => vi.unstubAllEnvs())` or `vi.mock(...)`."
        });
        continue;
      }

      // (b) Imports an env-dependent repo module and asserts offline/disabled/null/false behavior
      const importedBindings = collectImportedTaintedBindings(normPath, strippedComments, envModules);
      if (importedBindings.length === 0) continue;

      if (!OFFLINE_DISABLED_ASSERTION_RE.test(strippedComments)) continue;

      for (const binding of importedBindings) {
        const usedTainted =
          binding.localNames.some((name) => symbolInvokedWithoutExplicitOverride(masked, name)) ||
          binding.namespaceNames.some((ns) =>
            [...binding.moduleInfo.taintedExports].some((exp) =>
              symbolInvokedWithoutExplicitOverride(masked, `${ns}.${exp}`)
            )
          );

        if (usedTainted) {
          findings.push({
            id: `test-env-isolation-module-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: 'build-env-leaking-into-unit-tests',
            severity: 'P1',
            title: `Unisolated build-env dependency in unit test ${normPath}`,
            detail: `Unit test imports env-dependent module "${binding.moduleInfo.relPath}" (${binding.moduleInfo.envVars.join(', ')}) and asserts offline/disabled/null/false behavior without vi.stubEnv(), vi.mock(), or process.env isolation.`,
            evidence: `Imports ${binding.moduleInfo.relPath} without env stubbing/mocking`,
            filePath: normPath,
            line: 1,
            recommendation:
              'Stub the build-time env vars with `vi.stubEnv(...)` / `vi.unstubAllEnvs()` or mock the env-dependent module with `vi.mock(...)`.'
          });
          break;
        }
      }
    }

    if (checksEvaluated === 0) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'No unit test files (*.test.* / *.spec.*) found in repository.',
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
