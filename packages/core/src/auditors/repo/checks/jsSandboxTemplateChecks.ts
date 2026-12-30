import type { AuditFinding, ProdWeldRepoAuditor } from '../../../types.js';
import { findLineNumber, getStrippedCode } from '../lexingHelpers.js';
import { getProductionFiles } from '../../../runner/posixPathUtils.js';

const AUDITOR_ID = 'js-sandbox-template';
const BUG_VM2 = 'vm2-sandbox-escape-usage';
const BUG_DYNAMIC_FN = 'dynamic-function-code-sink';
const BUG_TEMPLATE_SSTI = 'unsafe-template-compiler-sink';

const SOURCE_FILE_RE = /\.(?:[cm]?[jt]sx?)$/i;
const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|dist|build|out|\.next|coverage|fixtures|__tests__|tests?|docs|launch-kit)\/|\.(?:test|spec|d)\.[cm]?[jt]sx?$|\.auditor\.[cm]?[jt]sx?$/i;

const VM2_IMPORT_RE = /(?:from\s+|(?:require|import)\s*\(\s*)['"]vm2['"]/;
const DYNAMIC_FN_SINK_RE =
  /(?:\bnew\s+Function|(?<![.\w$])Function|\bvm\.(?:runInNewContext|runInContext|runInThisContext|Script))\s*\(/g;
const TEMPLATE_COMPILER_SINK_RE =
  /\b(?:ejs\.render|pug\.render|Handlebars\.compile|nunjucks\.renderString|eta\.renderString|(?:_|lodash)\.template)\s*\(/g;
const UNTRUSTED_INPUT_RE =
  /\b(?:req\.(?:body|query|params)|request\.(?:body|query|params)|searchParams\.get|userCode|userInput|userTemplate|untrusted|expr|formula|prompt|payload)\b/;
const TAINT_ASSIGN_RE =
  /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=[^;\n]*\b(?:req\.(?:body|query|params)|request\.(?:body|query|params)|searchParams\.get)\b/g;

function extractTaintedIdentifiers(clean: string): Set<string> {
  const vars = new Set<string>();
  TAINT_ASSIGN_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = TAINT_ASSIGN_RE.exec(clean)) !== null) {
    if (m[1]) vars.add(m[1]);
  }
  return vars;
}

function hasUntrustedInput(expr: string, taintedVars: ReadonlySet<string>): boolean {
  if (UNTRUSTED_INPUT_RE.test(expr)) return true;
  for (const v of taintedVars) {
    const re = new RegExp(`\\b${v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`);
    if (re.test(expr)) return true;
  }
  return false;
}

function extractBalancedParen(source: string, openParenIdx: number, maxChars = 360): string {
  const limit = Math.min(source.length, openParenIdx + maxChars);
  let depth = 0;
  let quote: string | null = null;
  for (let i = openParenIdx; i < limit; i++) {
    const ch = source[i]!;
    if (quote) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) return source.slice(openParenIdx, i + 1);
    }
  }
  return source.slice(openParenIdx, limit);
}

function firstTopLevelArg(callParen: string): string {
  const inner = callParen.startsWith('(')
    ? callParen.slice(1, callParen.endsWith(')') ? -1 : undefined)
    : callParen;
  let depth = 0;
  let quote: string | null = null;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i]!;
    if (quote) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
    else if (ch === ',' && depth === 0) return inner.slice(0, i).trim();
  }
  return inner.trim();
}

export const jsSandboxTemplateChecks: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcCage — JS Sandbox & Dynamic Template Compiler Auditor',
  description:
    'Detects deprecated vm2 sandboxes, untrusted new Function()/node:vm sinks, and server-side template compiler injection (SSTI) vectors.',
  bugClasses: [BUG_VM2, BUG_DYNAMIC_FN, BUG_TEMPLATE_SSTI],

  async run(ctx) {
    const started = Date.now();
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    for (const file of getProductionFiles(ctx)) {
      const norm = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(norm)) continue;

      if (norm === 'package.json' || norm.endsWith('/package.json')) {
        const rawPkg = file.readText();
        checksEvaluated++;
        try {
          const parsed = JSON.parse(rawPkg) as {
            dependencies?: Record<string, string>;
            devDependencies?: Record<string, string>;
          };
          const deps = { ...(parsed.dependencies ?? {}), ...(parsed.devDependencies ?? {}) };
          if (Object.prototype.hasOwnProperty.call(deps, 'vm2')) {
            findings.push({
              id: `arccage-vm2-pkg-${norm}`,
              auditorId: AUDITOR_ID,
              bugClass: BUG_VM2,
              severity: 'P0',
              title: `Deprecated vm2 sandbox dependency in ${norm}`,
              detail:
                'The vm2 package is discontinued with critical sandbox-escape CVEs enabling full host Node.js RCE.',
              evidence: `"vm2": "${deps.vm2}"`,
              filePath: norm,
              recommendation:
                'Remove vm2 immediately and migrate untrusted code execution to isolated-vm, WebAssembly, or an OS-level microVM/container.'
            });
          }
        } catch {
          // ignore malformed json
        }
        continue;
      }

      if (!SOURCE_FILE_RE.test(norm)) continue;
      const raw = file.readText();
      if (!raw.trim()) continue;
      checksEvaluated++;
      const clean = getStrippedCode(file);
      const taintedVars = extractTaintedIdentifiers(clean);

      const vm2Hit = VM2_IMPORT_RE.exec(clean);
      if (vm2Hit) {
        const line = findLineNumber(raw, vm2Hit.index);
        findings.push({
          id: `arccage-vm2-import-${norm}-${line}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_VM2,
          severity: 'P0',
          title: `Deprecated vm2 sandbox import in ${norm}`,
          detail:
            'Importing vm2 exposes the runtime to documented sandbox-escape exploits that break out to host process RCE.',
          evidence: vm2Hit[0],
          filePath: norm,
          line,
          recommendation:
            'Replace vm2 with isolated-vm or an external OS/Wasm sandbox boundary with strict memory and CPU caps.'
        });
      }

      DYNAMIC_FN_SINK_RE.lastIndex = 0;
      let fnMatch: RegExpExecArray | null;
      while ((fnMatch = DYNAMIC_FN_SINK_RE.exec(clean)) !== null) {
        const parenIdx = fnMatch.index + fnMatch[0].length - 1;
        const callWindow = extractBalancedParen(clean, parenIdx);
        if (!hasUntrustedInput(callWindow, taintedVars)) continue;
        const line = findLineNumber(raw, fnMatch.index);
        findings.push({
          id: `arccage-dynfn-${norm}-${line}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_DYNAMIC_FN,
          severity: 'P0',
          title: `Untrusted input passed to dynamic JS execution sink in ${norm}`,
          detail:
            'Passing request/user-controlled input into new Function() or node:vm allows trivial sandbox escape and arbitrary server code execution.',
          evidence: `${fnMatch[0]}${callWindow.slice(1, 90).replace(/\s+/g, ' ').trim()}`,
          filePath: norm,
          line,
          recommendation:
            'Replace dynamic code compilation with a declarative parser/evaluator (e.g. AST allowlist or safe expression interpreter) with zero Function/vm execution.'
        });
        break;
      }

      TEMPLATE_COMPILER_SINK_RE.lastIndex = 0;
      let tplMatch: RegExpExecArray | null;
      while ((tplMatch = TEMPLATE_COMPILER_SINK_RE.exec(clean)) !== null) {
        const parenIdx = tplMatch.index + tplMatch[0].length - 1;
        const callWindow = extractBalancedParen(clean, parenIdx);
        const templateArg = firstTopLevelArg(callWindow);
        if (!hasUntrustedInput(templateArg, taintedVars)) continue;
        const line = findLineNumber(raw, tplMatch.index);
        findings.push({
          id: `arccage-ssti-${norm}-${line}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_TEMPLATE_SSTI,
          severity: 'P0',
          title: `Server-Side Template Injection (SSTI) sink in ${norm}`,
          detail:
            'Compiling or rendering an untrusted template string enables Server-Side Template Injection (CWE-1336) and remote code execution.',
          evidence: `${tplMatch[0]}${templateArg.slice(0, 90).replace(/\s+/g, ' ').trim()}`,
          filePath: norm,
          line,
          recommendation:
            'Compile only static, developer-authored template files and pass untrusted values strictly as escaped data context parameters.'
        });
        break;
      }
    }

    if (checksEvaluated === 0) {
      return {
        auditorId: AUDITOR_ID,
        scope: 'repo',
        status: 'SKIP_WITH_REASON',
        durationMs: Date.now() - started,
        checksEvaluated: 0,
        skipReason: 'No JS/TS source files or package manifests found to audit for sandbox/template sinks.',
        findings: []
      };
    }

    return {
      auditorId: AUDITOR_ID,
      scope: 'repo',
      status: findings.length > 0 ? 'FAIL' : 'PASS',
      durationMs: Date.now() - started,
      checksEvaluated,
      findings
    };
  }
};
