import path from 'node:path';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import { getProductionFiles } from '../../runner/posixPathUtils.js';

const IGNORED_PYTHON_DIR_SEGMENTS = new Set(['.venv', 'venv', '__pycache__']);
const LOCKFILE_BASENAMES = new Set(['poetry.lock', 'uv.lock', 'Pipfile.lock']);

function isIgnoredPythonPath(relPath: string): boolean {
  const segments = relPath.split('/');
  for (let i = 0; i < segments.length - 1; i++) {
    if (IGNORED_PYTHON_DIR_SEGMENTS.has(segments[i]!)) {
      return true;
    }
  }
  return false;
}

function isPythonBackendFile(relPath: string): boolean {
  const lower = relPath.toLowerCase();
  const base = path.posix.basename(lower);
  return lower.endsWith('.py') || base === 'requirements.txt' || base === 'pyproject.toml';
}

function findLineNumber(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

/**
 * Strips Python `#` comments and masks triple-quoted docstrings/strings (plus
 * standalone single-line docstring statements) with spaces while preserving
 * newlines and outer quote delimiters so line numbers and expression strings
 * (`allow_origins=["*"]`, `exec("...")`) remain intact.
 */
function stripPythonComments(source: string): string {
  const out: string[] = [];
  let i = 0;
  const len = source.length;

  const isStandaloneDocstringStart = (quoteStartIdx: number): boolean => {
    const lineStart = source.lastIndexOf('\n', quoteStartIdx - 1) + 1;
    let prefix = source.slice(lineStart, quoteStartIdx);
    // Strip optional string prefix (r, u, f, b, fr, rf, etc.)
    prefix = prefix.replace(/[rRuUfFbB]{1,2}$/, '');
    if (/^[ \t]*$/.test(prefix)) return true;
    // One-line suite docstring: `def foo(): "docstring"` or `class Bar: "docstring"`
    if (/^[ \t]*(?:async\s+)?(?:def|class)\b[^#\n]*:[ \t]*$/.test(prefix)) return true;
    return false;
  };

  while (i < len) {
    const ch = source[i]!;

    // Triple-quoted or single-quoted string literals
    if (ch === '\'' || ch === '"') {
      const triple = source.slice(i, i + 3);
      if (triple === '\'\'\'' || triple === '"""') {
        out.push(triple);
        i += 3;
        while (i < len) {
          if (source[i] === '\\' && i + 1 < len) {
            const nextCh = source[i + 1]!;
            out.push(' ', nextCh === '\n' || nextCh === '\r' ? nextCh : ' ');
            i += 2;
            continue;
          }
          if (source.slice(i, i + 3) === triple) {
            out.push(triple);
            i += 3;
            break;
          }
          const c = source[i]!;
          out.push(c === '\n' || c === '\r' ? c : ' ');
          i++;
        }
        continue;
      }

      // Single-line string literal
      const quoteStart = i;
      const standaloneDocstring = isStandaloneDocstringStart(quoteStart);
      const literalChars: string[] = [ch];
      i++;
      let closedOnSameLine = false;
      while (i < len) {
        const sc = source[i]!;
        if (sc === '\\' && i + 1 < len) {
          const nextCh = source[i + 1]!;
          literalChars.push(
            standaloneDocstring ? ' ' : sc,
            standaloneDocstring && nextCh !== '\n' && nextCh !== '\r' ? ' ' : nextCh
          );
          i += 2;
          continue;
        }
        if (sc === ch) {
          literalChars.push(ch);
          i++;
          closedOnSameLine = true;
          break;
        }
        if (sc === '\n' || sc === '\r') {
          literalChars.push(sc);
          i++;
          break;
        }
        literalChars.push(standaloneDocstring ? ' ' : sc);
        i++;
      }
      // Verify trailing tokens on the line are only whitespace/comment if we masked as a standalone docstring
      if (standaloneDocstring && closedOnSameLine) {
        const restOfLineEnd = source.indexOf('\n', i);
        const rest = source.slice(i, restOfLineEnd === -1 ? len : restOfLineEnd);
        if (/^[ \t]*(?:;?[ \t]*)(?:#.*)?\r?$/.test(rest)) {
          out.push(...literalChars);
        } else {
          out.push(source.slice(quoteStart, i));
        }
      } else {
        out.push(source.slice(quoteStart, i));
      }
      continue;
    }

    // Comment outside string
    if (ch === '#') {
      while (i < len && source[i] !== '\n') {
        out.push(' ');
        i++;
      }
      continue;
    }

    out.push(ch);
    i++;
  }

  return out.join('');
}

interface CallSpan {
  matchStart: number;
  openParenIndex: number;
  closeParenIndex: number;
  fullCall: string;
  argsText: string;
}

/**
 * Extracts balanced-paren call spans starting from a regex whose match ends at `(`
 * (or contains the opening `(` as its final character).
 */
function extractCallSpans(code: string, callStartRegex: RegExp): CallSpan[] {
  const spans: CallSpan[] = [];
  const re = new RegExp(
    callStartRegex.source,
    callStartRegex.flags.includes('g') ? callStartRegex.flags : `${callStartRegex.flags}g`
  );

  let match: RegExpExecArray | null;
  while ((match = re.exec(code)) !== null) {
    const matchText = match[0];
    const openParenOffset = matchText.lastIndexOf('(');
    if (openParenOffset === -1) continue;
    const openParenIndex = match.index + openParenOffset;

    let depth = 1;
    let i = openParenIndex + 1;
    const len = code.length;

    while (i < len && depth > 0) {
      const ch = code[i]!;

      if (ch === '\'' || ch === '"') {
        const triple = code.slice(i, i + 3);
        if (triple === '\'\'\'' || triple === '"""') {
          i += 3;
          while (i < len) {
            if (code[i] === '\\' && i + 1 < len) {
              i += 2;
              continue;
            }
            if (code.slice(i, i + 3) === triple) {
              i += 3;
              break;
            }
            i++;
          }
          continue;
        }
        i++;
        while (i < len) {
          const sc = code[i]!;
          if (sc === '\\' && i + 1 < len) {
            i += 2;
            continue;
          }
          i++;
          if (sc === ch || sc === '\n') {
            break;
          }
        }
        continue;
      }

      if (ch === '(') {
        depth++;
      } else if (ch === ')') {
        depth--;
        if (depth === 0) {
          spans.push({
            matchStart: match.index,
            openParenIndex,
            closeParenIndex: i,
            fullCall: code.slice(match.index, i + 1),
            argsText: code.slice(openParenIndex + 1, i)
          });
          break;
        }
      }
      i++;
    }
  }

  return spans;
}

const FASTAPI_CORS_CALL_RE = /\b(?:CORSMiddleware\s*\(|add_middleware\s*\(\s*CORSMiddleware\b)/g;
const ALLOW_ORIGINS_WILDCARD_RE = /\ballow_origins\s*=\s*(?:\[[^\]]*['"]\*['"][^\]]*\]|['"]\*['"])/;
const ALLOW_CREDENTIALS_TRUE_RE = /\ballow_credentials\s*=\s*True\b/;

const FLASK_CORS_CALL_RE = /\bCORS\s*\(/g;
const FLASK_ORIGINS_WILDCARD_RE = /\borigins\s*=\s*(?:\[[^\]]*['"]\*['"][^\]]*\]|['"]\*['"])/;
const FLASK_SUPPORTS_CREDS_TRUE_RE = /\bsupports_credentials\s*=\s*True\b/;

const FLASK_CFG_ORIGINS_WILDCARD_RE = /\bCORS_ORIGINS\s*=\s*(?:\[[^\]]*['"]\*['"][^\]]*\]|['"]\*['"])/;
const FLASK_CFG_CREDS_TRUE_RE = /\bCORS_SUPPORTS_CREDENTIALS\s*=\s*True\b/;

const DJANGO_CORS_ALL_RE = /\b(?:CORS_ALLOW_ALL_ORIGINS|CORS_ORIGIN_ALLOW_ALL)\s*=\s*True\b/;
const DJANGO_CORS_CREDS_RE = /\bCORS_ALLOW_CREDENTIALS\s*=\s*True\b/;

const DEBUG_ARG_TRUE_RE = /\bdebug\s*=\s*True\b/;
const APP_DEBUG_ASSIGN_TRUE_RE = /\b[A-Za-z_]\w*\.debug\s*=\s*True\b/;
const DJANGO_DEBUG_TRUE_RE = /^\s*DEBUG\s*=\s*True\b/m;

const BARE_EVAL_RE = /(?<![.\w])eval\s*\(/g;
const BARE_EXEC_RE = /(?<![.\w])exec\s*\(/g;
const PICKLE_LOAD_RE = /\bpickle\.loads?\s*\(/g;
const YAML_LOAD_RE = /\byaml\.load\s*\(/g;
const YAML_SAFE_LOADER_RE = /\bLoader\s*=\s*(?:yaml\.)?(?:SafeLoader|CSafeLoader)\b/;
const SUBPROCESS_CALL_RE = /\bsubprocess\.(?:run|Popen|call|check_call|check_output)\s*\(/g;
const SHELL_TRUE_RE = /\bshell\s*=\s*True\b/;

const PY_AGENT_LLM_RE =
  /\b(?:create_tool_calling_agent|AgentExecutor|chat\.completions\.create|messages\.create|generate_content)\s*\(/;
const PY_TOOL_DECORATOR_RE = /@(?:[A-Za-z_]\w*\.)?(?:tool|structured_tool)\b(?:\([^)]*\))?/;
const PY_UNTRUSTED_INPUT_RE =
  /\b(?:request\.json|request\.body|fetch_url|fetch_webpage|email_body|ticket_body|webhook_payload|similarity_search|untrusted_text)\b/;
const PY_SIDE_EFFECT_SINK_RE =
  /\b(?:subprocess\.(?:run|Popen|call)|os\.system|session\.(?:add|delete|execute)|db\.execute|cursor\.execute|httpx\.(?:post|delete)|requests\.(?:post|delete)|stripe\.(?:Refund|Transfer))\b/;
const PY_HITL_GATE_RE =
  /\b(?:require_approval|human_in_the_loop|approval_token|interrupt_before|confirm\s*=\s*True|read_only_hint\s*=\s*True|readOnlyHint\s*=\s*True)\b/i;
const PY_PYDANTIC_EXTRA_ALLOW_RE =
  /ConfigDict\s*\([^)]*\bextra\s*=\s*['"]allow['"]/;
const PY_TOOL_DEF_TENANT_RE =
  /@(?:[A-Za-z_]\w*\.)?(?:tool|structured_tool)\b(?:\([^)]*\))?[\s\S]{0,200}?(?:async\s+)?def\s+(\w+)\s*\(([^)]*)\)/g;
const PY_SERVER_TENANT_DEPENDS_RE =
  /\bDepends\s*\(\s*(?:get_tenant_id|get_current_tenant|get_current_user|get_auth_context|verify_tenant)\s*\)|\bcurrent_user\.(?:tenant_id|org_id|id)\b/;
const PY_TENANT_DB_OR_RAG_RE =
  /\b(?:session\.|db\.|cursor\.|similarity_search|qdrant\.|httpx\.|requests\.)/;

function extractPythonDecoratedBlock(
  code: string,
  decoratorStartIdx: number,
  defKeywordOffsetFromDecorator: number
): string {
  const defLineStart = code.lastIndexOf('\n', decoratorStartIdx + defKeywordOffsetFromDecorator) + 1;
  const defLinePrefix = code.slice(defLineStart, decoratorStartIdx + defKeywordOffsetFromDecorator);
  const indentMatch = /^[ \t]*/.exec(defLinePrefix);
  const defIndent = indentMatch ? indentMatch[0].length : 0;

  // Walk past the `def fn(...):` header (may span multiple lines) to find body start
  let pos = decoratorStartIdx + defKeywordOffsetFromDecorator;
  let parenDepth = 0;
  let sawOpenParen = false;
  while (pos < code.length) {
    const ch = code[pos]!;
    if (ch === '(') {
      parenDepth++;
      sawOpenParen = true;
    } else if (ch === ')' && parenDepth > 0) {
      parenDepth--;
    } else if (ch === ':' && (!sawOpenParen || parenDepth === 0)) {
      const nl = code.indexOf('\n', pos);
      pos = nl === -1 ? code.length : nl + 1;
      break;
    }
    pos++;
  }

  let sawBodyLine = false;
  while (pos < code.length) {
    const nextNl = code.indexOf('\n', pos);
    const lineEnd = nextNl === -1 ? code.length : nextNl;
    const line = code.slice(pos, lineEnd);
    const trimmed = line.trim();
    if (trimmed.length > 0 && !trimmed.startsWith('#')) {
      const lineIndent = /^[ \t]*/.exec(line)?.[0].length ?? 0;
      if (sawBodyLine && lineIndent <= defIndent) {
        return code.slice(decoratorStartIdx, pos);
      }
      if (lineIndent > defIndent) {
        sawBodyLine = true;
      }
    }
    if (nextNl === -1) break;
    pos = nextNl + 1;
  }
  return code.slice(decoratorStartIdx);
}

function stripInlineTomlComment(line: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (ch === '\\' && inDouble && i + 1 < line.length) {
      i++;
      continue;
    }
    if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
    } else if (ch === '\'' && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '#' && !inSingle && !inDouble) {
      return line.slice(0, i);
    }
  }
  return line;
}

function isPinnedRequirementSpec(rawSpec: string): boolean {
  // Strip environment marker (e.g. `; python_version >= "3.10"`)
  const withoutMarker = rawSpec.split(';')[0]!.trim();
  if (!withoutMarker) return true;
  if (withoutMarker.includes('==') || withoutMarker.includes('@')) {
    return true;
  }
  return false;
}

function isPoetryExactPin(versionSpec: string): boolean {
  const trimmed = versionSpec.trim();
  if (!trimmed) return false;
  // Exact pins like "1.2.3" or "==1.2.3" with no range operators (^, ~, *, >, <, !=, comma, whitespace)
  const clean = trimmed.startsWith('==') ? trimmed.slice(2).trim() : trimmed;
  if (!clean) return false;
  if (/[~^*><!=,\s|]/.test(clean)) {
    return false;
  }
  return /^[A-Za-z0-9][A-Za-z0-9._+-]*$/.test(clean);
}

interface UnpinnedEntry {
  spec: string;
  line: number;
}

function findUnpinnedRequirements(content: string): UnpinnedEntry[] {
  const unpinned: UnpinnedEntry[] = [];
  const lines = content.split(/\r?\n/);

  for (let idx = 0; idx < lines.length; idx++) {
    const raw = lines[idx]!;
    // Strip `#` comments (requirements.txt comments start at `#` outside URL fragments; handle `#` at start or preceded by whitespace)
    const noComment = raw.replace(/(?:^|\s)#.*$/, '').trim();
    if (!noComment) continue;
    // Skip pip options (-r, -c, -e, -f, --index-url, etc.)
    if (noComment.startsWith('-')) continue;
    // Skip line-continuation fragments ending/starting cleanly (handle trailing backslash gracefully)
    if (noComment === '\\') continue;

    const cleanSpec = noComment.replace(/\\$/, '').trim();
    if (!cleanSpec) continue;

    if (!isPinnedRequirementSpec(cleanSpec)) {
      unpinned.push({ spec: cleanSpec, line: idx + 1 });
    }
  }

  return unpinned;
}

const QUOTED_TOML_STRING_RE = /(?:"((?:\\.|[^"\\])*)"|'([^']*)')/g;

function extractTomlQuotedStrings(text: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(QUOTED_TOML_STRING_RE)) {
    const val = (m[1] ?? m[2] ?? '').trim();
    if (val) out.push(val);
  }
  return out;
}

function hasClosingArrayBracket(text: string): boolean {
  return text.replace(QUOTED_TOML_STRING_RE, '').includes(']');
}

function findUnpinnedPyprojectDeps(content: string): UnpinnedEntry[] {
  const unpinned: UnpinnedEntry[] = [];
  const lines = content.split(/\r?\n/);

  let currentSection = '';
  let inProjectDepsArray = false;

  for (let idx = 0; idx < lines.length; idx++) {
    const stripped = stripInlineTomlComment(lines[idx]!).trim();
    if (!stripped) continue;

    if (!inProjectDepsArray) {
      const sectionMatch = /^\[([^\]]+)\]$/.exec(stripped);
      if (sectionMatch) {
        currentSection = sectionMatch[1]!.trim();
        continue;
      }
    }

    // PEP 621: [project] dependencies = [ ... ]
    if (currentSection === 'project') {
      if (!inProjectDepsArray) {
        const depsStart = /^dependencies\s*=\s*\[(.*)$/.exec(stripped);
        if (depsStart) {
          const rest = depsStart[1]!;
          for (const spec of extractTomlQuotedStrings(rest)) {
            if (!isPinnedRequirementSpec(spec)) {
              unpinned.push({ spec, line: idx + 1 });
            }
          }
          if (!hasClosingArrayBracket(rest)) {
            inProjectDepsArray = true;
          }
        }
      } else {
        for (const spec of extractTomlQuotedStrings(stripped)) {
          if (!isPinnedRequirementSpec(spec)) {
            unpinned.push({ spec, line: idx + 1 });
          }
        }
        if (hasClosingArrayBracket(stripped)) {
          inProjectDepsArray = false;
        }
      }
      continue;
    }

    // Poetry: [tool.poetry.dependencies] (and [tool.poetry.group.*.dependencies])
    if (
      currentSection === 'tool.poetry.dependencies' ||
      /^tool\.poetry\.group\.[^.]+\.dependencies$/.test(currentSection)
    ) {
      const kvMatch = /^([A-Za-z0-9._-]+)\s*=\s*(.+)$/.exec(stripped);
      if (!kvMatch) continue;
      const pkgName = kvMatch[1]!.trim();
      if (pkgName.toLowerCase() === 'python') continue;

      const rhs = kvMatch[2]!.trim();
      // Simple string pin: pkg = "1.2.3" or pkg = "^1.0"
      const strPin = /^['"]([^'"]*)['"]$/.exec(rhs);
      if (strPin) {
        if (!isPoetryExactPin(strPin[1]!)) {
          unpinned.push({ spec: `${pkgName} = "${strPin[1]}"`, line: idx + 1 });
        }
        continue;
      }

      // Inline table: pkg = { version = "1.2.3", extras = ["..."] } or git/path/url
      if (rhs.startsWith('{')) {
        const verMatch = /\bversion\s*=\s*['"]([^'"]*)['"]/.exec(rhs);
        if (verMatch) {
          if (!isPoetryExactPin(verMatch[1]!)) {
            unpinned.push({ spec: `${pkgName} = { version = "${verMatch[1]}" }`, line: idx + 1 });
          }
        } else if (!/\b(?:rev|tag|path)\s*=/.test(rhs)) {
          unpinned.push({ spec: `${pkgName} = ${rhs}`, line: idx + 1 });
        }
      }
    }
  }

  return unpinned;
}

export const auditor: ProdWeldRepoAuditor = {
  id: 'python-backend',
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcPyre — Python / FastAPI / Flask AI-Backend Auditor',
  description:
    'Detects wildcard CORS with credentials or debug mode, dangerous Python code-injection/deserialization/shell sinks, and unpinned Python dependencies.',
  bugClasses: [
    'python-cors-wildcard-or-debug',
    'python-code-injection-sink',
    'python-unpinned-deps',
    'python-agent-toxic-dataflow',
    'python-llm-tenant-id-confusion'
  ] as const,
  run(ctx) {
    const candidateFiles = getProductionFiles(ctx).filter(
      (f) => !isIgnoredPythonPath(f.relPath) && isPythonBackendFile(f.relPath)
    );

    if (candidateFiles.length === 0) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'No Python backend files detected in repository',
        findings: []
      };
    }

    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    const hasLockfile = getProductionFiles(ctx).some(
      (f) => !isIgnoredPythonPath(f.relPath) && LOCKFILE_BASENAMES.has(path.posix.basename(f.relPath))
    );

    for (const file of candidateFiles) {
      const lower = file.relPath.toLowerCase();
      const base = path.posix.basename(lower);

      if (lower.endsWith('.py')) {
        checksEvaluated++;
        const raw = file.readText();
        if (!raw) continue;
        const code = stripPythonComments(raw);

        // 1. CORS wildcard + credentials (P0)
        let corsHitLine: number | undefined;
        let corsEvidence = '';

        // Check FastAPI CORSMiddleware / add_middleware(CORSMiddleware, ...)
        for (const call of extractCallSpans(code, FASTAPI_CORS_CALL_RE)) {
          if (ALLOW_ORIGINS_WILDCARD_RE.test(call.fullCall) && ALLOW_CREDENTIALS_TRUE_RE.test(call.fullCall)) {
            corsHitLine = findLineNumber(code, call.matchStart);
            corsEvidence = 'CORSMiddleware(allow_origins=["*"], allow_credentials=True)';
            break;
          }
        }

        // Check Flask-CORS call: CORS(app, origins="*", supports_credentials=True)
        if (corsHitLine === undefined) {
          for (const call of extractCallSpans(code, FLASK_CORS_CALL_RE)) {
            if (FLASK_ORIGINS_WILDCARD_RE.test(call.fullCall) && FLASK_SUPPORTS_CREDS_TRUE_RE.test(call.fullCall)) {
              corsHitLine = findLineNumber(code, call.matchStart);
              corsEvidence = 'CORS(..., origins="*", supports_credentials=True)';
              break;
            }
          }
        }

        // Check Flask-CORS / Django module-level settings
        if (corsHitLine === undefined) {
          const flaskCfgMatch = FLASK_CFG_ORIGINS_WILDCARD_RE.exec(code);
          if (flaskCfgMatch && FLASK_CFG_CREDS_TRUE_RE.test(code)) {
            corsHitLine = findLineNumber(code, flaskCfgMatch.index);
            corsEvidence = `${flaskCfgMatch[0]} + CORS_SUPPORTS_CREDENTIALS = True`;
          }
        }

        if (corsHitLine === undefined) {
          const djangoCorsMatch = DJANGO_CORS_ALL_RE.exec(code);
          if (djangoCorsMatch && DJANGO_CORS_CREDS_RE.test(code)) {
            corsHitLine = findLineNumber(code, djangoCorsMatch.index);
            corsEvidence = `${djangoCorsMatch[0]} + CORS_ALLOW_CREDENTIALS = True`;
          }
        }

        if (corsHitLine !== undefined) {
          findings.push({
            id: `python-cors-wildcard-${file.relPath}-${corsHitLine}`,
            auditorId: 'python-backend',
            bugClass: 'python-cors-wildcard-or-debug',
            severity: 'P0',
            title: `Wildcard CORS combined with credentials enabled in ${file.relPath}`,
            detail:
              'Allowing wildcard origins ("*") together with credentialed requests permits any malicious site to make authenticated cross-origin requests.',
            evidence: `${corsEvidence} (line ${corsHitLine})`,
            filePath: file.relPath,
            line: corsHitLine,
            recommendation:
              'Replace "*" with an explicit allowlist of trusted production frontend origins before enabling credentials.'
          });
        }

        // 1b. Debug mode enabled (P1)
        const debugMatches: Array<{ index: number; evidence: string }> = [];
        for (const m of code.matchAll(new RegExp(DEBUG_ARG_TRUE_RE.source, 'g'))) {
          // Covers app.run(debug=True), FastAPI(debug=True), uvicorn.run(debug=True), app.debug = True
          debugMatches.push({ index: m.index ?? 0, evidence: m[0] });
        }
        if (debugMatches.length === 0) {
          for (const m of code.matchAll(new RegExp(APP_DEBUG_ASSIGN_TRUE_RE.source, 'g'))) {
            debugMatches.push({ index: m.index ?? 0, evidence: m[0] });
          }
        }
        const djangoDebug = DJANGO_DEBUG_TRUE_RE.exec(code);
        if (djangoDebug) {
          debugMatches.push({ index: djangoDebug.index, evidence: 'DEBUG = True' });
        }
        if (debugMatches.length > 0) {
          const first = debugMatches[0]!;
          const line = findLineNumber(code, first.index);
          findings.push({
            id: `python-debug-enabled-${file.relPath}-${line}`,
            auditorId: 'python-backend',
            bugClass: 'python-cors-wildcard-or-debug',
            severity: 'P1',
            title: `Production debug mode enabled (${first.evidence}) in ${file.relPath}`,
            detail:
              'Running Flask, FastAPI, or Django with debug=True / DEBUG=True exposes interactive tracebacks, source code, and environment internals to callers.',
            evidence: `${first.evidence} (line ${line})`,
            filePath: file.relPath,
            line,
            recommendation: 'Set debug=False / DEBUG=False by default and toggle debug only via explicit local-dev environment configuration.'
          });
        }

        // 2. Code injection / unsafe deserialization / shell=True sinks (P1)
        for (const m of code.matchAll(BARE_EVAL_RE)) {
          const line = findLineNumber(code, m.index ?? 0);
          findings.push({
            id: `python-eval-${file.relPath}-${line}`,
            auditorId: 'python-backend',
            bugClass: 'python-code-injection-sink',
            severity: 'P1',
            title: `Unsafe dynamic eval() call in ${file.relPath}`,
            detail: 'Calling Python eval() on untrusted or LLM-generated strings allows arbitrary code execution.',
            evidence: `eval(...) (line ${line})`,
            filePath: file.relPath,
            line,
            recommendation: 'Use json.loads() or ast.literal_eval() for structured data instead of eval().'
          });
        }

        for (const m of code.matchAll(BARE_EXEC_RE)) {
          const line = findLineNumber(code, m.index ?? 0);
          findings.push({
            id: `python-exec-${file.relPath}-${line}`,
            auditorId: 'python-backend',
            bugClass: 'python-code-injection-sink',
            severity: 'P1',
            title: `Unsafe dynamic exec() call in ${file.relPath}`,
            detail: 'Calling Python exec() executes arbitrary Python statements and is a critical code-injection risk in AI backends.',
            evidence: `exec(...) (line ${line})`,
            filePath: file.relPath,
            line,
            recommendation: 'Remove exec() and dispatch explicitly whitelisted operations or run untrusted code inside an isolated sandbox.'
          });
        }

        for (const m of code.matchAll(PICKLE_LOAD_RE)) {
          const line = findLineNumber(code, m.index ?? 0);
          findings.push({
            id: `python-pickle-${file.relPath}-${line}`,
            auditorId: 'python-backend',
            bugClass: 'python-code-injection-sink',
            severity: 'P1',
            title: `Unsafe pickle deserialization in ${file.relPath}`,
            detail: 'Deserializing data with pickle.load() / pickle.loads() can execute arbitrary code on untrusted payloads.',
            evidence: `${m[0].trim()}...) (line ${line})`,
            filePath: file.relPath,
            line,
            recommendation: 'Use JSON, MessagePack, or safetensors instead of pickle for untrusted or persisted payloads.'
          });
        }

        for (const call of extractCallSpans(code, YAML_LOAD_RE)) {
          if (!YAML_SAFE_LOADER_RE.test(call.argsText)) {
            const line = findLineNumber(code, call.matchStart);
            findings.push({
              id: `python-yaml-load-${file.relPath}-${line}`,
              auditorId: 'python-backend',
              bugClass: 'python-code-injection-sink',
              severity: 'P1',
              title: `Unsafe yaml.load() without SafeLoader in ${file.relPath}`,
              detail: 'Calling yaml.load() without SafeLoader/CSafeLoader can instantiate arbitrary Python objects from YAML input.',
              evidence: `yaml.load(...) without SafeLoader (line ${line})`,
              filePath: file.relPath,
              line,
              recommendation: 'Use yaml.safe_load(...) or pass Loader=yaml.SafeLoader explicitly.'
            });
          }
        }

        for (const call of extractCallSpans(code, SUBPROCESS_CALL_RE)) {
          if (SHELL_TRUE_RE.test(call.argsText)) {
            const line = findLineNumber(code, call.matchStart);
            findings.push({
              id: `python-subprocess-shell-${file.relPath}-${line}`,
              auditorId: 'python-backend',
              bugClass: 'python-code-injection-sink',
              severity: 'P1',
              title: `subprocess invoked with shell=True in ${file.relPath}`,
              detail: 'Passing shell=True to subprocess exposes command arguments to shell metacharacter injection.',
              evidence: `subprocess.*(..., shell=True) (line ${line})`,
              filePath: file.relPath,
              line,
              recommendation: 'Pass an argument array with shell=False (or omit shell=True).'
            });
          }
        }

        // 3. Wave I: Pydantic v2 ConfigDict(extra='allow') vs extra='forbid' & Python agentic toxic flows
        const extraAllowMatch = PY_PYDANTIC_EXTRA_ALLOW_RE.exec(code);
        if (extraAllowMatch) {
          const line = findLineNumber(code, extraAllowMatch.index);
          findings.push({
            id: `python-pydantic-extra-allow-${file.relPath}-${line}`,
            auditorId: 'python-backend',
            bugClass: 'python-agent-toxic-dataflow',
            severity: 'P1',
            title: `Pydantic model uses ConfigDict(extra='allow') in ${file.relPath}`,
            detail:
              "Permissive Pydantic v2 ConfigDict(extra='allow') forwards arbitrary unvalidated keys into FastAPI/agent tool handlers instead of rejecting unexpected properties.",
            evidence: `${extraAllowMatch[0]} (line ${line})`,
            filePath: file.relPath,
            line,
            recommendation: "Configure model_config = ConfigDict(extra='forbid') on request and agent tool schemas."
          });
        }

        const toxicLlm = PY_AGENT_LLM_RE.exec(code);
        const toxicInput = PY_UNTRUSTED_INPUT_RE.exec(code);
        const toxicSink = PY_SIDE_EFFECT_SINK_RE.exec(code);
        if (toxicLlm && toxicInput && toxicSink) {
          let toxicLine: number | null = null;
          let matchedToolBlocks = false;
          PY_TOOL_DEF_TENANT_RE.lastIndex = 0;
          let toolMatch: RegExpExecArray | null;
          while ((toolMatch = PY_TOOL_DEF_TENANT_RE.exec(code)) !== null) {
            matchedToolBlocks = true;
            const defRelIdx = toolMatch[0].search(/(?:async\s+)?def\s+/);
            const fnBlock = extractPythonDecoratedBlock(
              code,
              toolMatch.index,
              defRelIdx >= 0 ? defRelIdx : 0
            );
            if (PY_HITL_GATE_RE.test(fnBlock)) continue;
            const blockSink = PY_SIDE_EFFECT_SINK_RE.exec(fnBlock);
            if (blockSink) {
              toxicLine = findLineNumber(code, toolMatch.index + blockSink.index);
              break;
            }
          }
          if (
            toxicLine === null &&
            !matchedToolBlocks &&
            /\bAgentExecutor\b|\bcreate_tool_calling_agent\b/.test(code) &&
            !PY_HITL_GATE_RE.test(code)
          ) {
            toxicLine = findLineNumber(code, toxicSink.index);
          }
          if (toxicLine !== null) {
            findings.push({
              id: `python-agent-toxic-dataflow-${file.relPath}-${toxicLine}`,
              auditorId: 'python-backend',
              bugClass: 'python-agent-toxic-dataflow',
              severity: 'P0',
              title: `Python agentic toxic dataflow from untrusted input to side-effect sink in ${file.relPath}`,
              detail:
                'Untrusted input reaches a Python LLM/agent tool pipeline with side-effect execution (DB write/subprocess/payment) without a human-in-the-loop approval gate.',
              evidence: `${toxicInput[0]} -> ${toxicLlm[0]} -> ${toxicSink[0]} (line ${toxicLine})`,
              filePath: file.relPath,
              line: toxicLine,
              recommendation:
                'Add an explicit HITL approval gate (interrupt_before / require_approval) and strict Pydantic ConfigDict(extra="forbid") schemas.'
            });
          }
        }

        // 4. Wave I: Python LLM tool tenant_id / org_id / user_id parameter without Depends(get_tenant_id)
        // Scoped strictly per @tool / @mcp.tool function block so read_only_hint=True or Depends() on one tool never masks another.
        PY_TOOL_DEF_TENANT_RE.lastIndex = 0;
        let tm: RegExpExecArray | null;
        while ((tm = PY_TOOL_DEF_TENANT_RE.exec(code)) !== null) {
          const fnName = tm[1] ?? 'tool';
          const params = tm[2] ?? '';
          const defRelIdx = tm[0].search(/(?:async\s+)?def\s+/);
          const fnBlock = extractPythonDecoratedBlock(
            code,
            tm.index,
            defRelIdx >= 0 ? defRelIdx : 0
          );
          if (/\bread_only_hint\s*=\s*True\b|\breadOnlyHint\s*=\s*True\b/.test(fnBlock)) {
            continue;
          }
          if (PY_SERVER_TENANT_DEPENDS_RE.test(fnBlock)) {
            continue;
          }
          const tenantParam = /\b(tenant_id|org_id|organization_id|user_id)\b/.exec(params);
          if (tenantParam && !/Depends\s*\(/.test(params) && PY_TENANT_DB_OR_RAG_RE.test(fnBlock)) {
            const line = findLineNumber(code, tm.index);
            findings.push({
              id: `python-llm-tenant-id-confusion-${file.relPath}-${fnName}`,
              auditorId: 'python-backend',
              bugClass: 'python-llm-tenant-id-confusion',
              severity: 'P0',
              title: `Python agent tool "${fnName}" accepts LLM-supplied ${tenantParam[1]} without server Depends() binding in ${file.relPath}`,
              detail:
                'Agent/MCP tool reads tenant_id/org_id/user_id from LLM tool arguments instead of injecting server-verified auth context via FastAPI Depends(get_tenant_id).',
              evidence: `def ${fnName}(${params.replace(/\s+/g, ' ').slice(0, 80)}) (line ${line})`,
              filePath: file.relPath,
              line,
              recommendation:
                'Inject tenant identity exclusively via server-side FastAPI Depends(get_tenant_id) / Depends(get_current_user) rather than LLM tool arguments.'
            });
          }
        }
      } else if (base === 'requirements.txt') {
        checksEvaluated++;
        if (!hasLockfile) {
          const text = file.readText();
          const unpinned = findUnpinnedRequirements(text);
          if (unpinned.length > 0) {
            const sample = unpinned.slice(0, 5).map((u) => u.spec).join(', ');
            findings.push({
              id: `python-unpinned-req-${file.relPath}`,
              auditorId: 'python-backend',
              bugClass: 'python-unpinned-deps',
              severity: 'P2',
              title: `Unpinned Python dependencies in ${file.relPath} (no lockfile)`,
              detail: `${unpinned.length} dependency entry/entries lack exact "==" or "@" pins and no poetry.lock/uv.lock/Pipfile.lock is present.`,
              evidence: `${sample} (line ${unpinned[0]!.line})`,
              filePath: file.relPath,
              line: unpinned[0]!.line,
              recommendation: 'Pin exact versions with "==" or commit a deterministic lockfile (uv.lock, poetry.lock, or Pipfile.lock).'
            });
          }
        }
      } else if (base === 'pyproject.toml') {
        checksEvaluated++;
        if (!hasLockfile) {
          const text = file.readText();
          const unpinned = findUnpinnedPyprojectDeps(text);
          if (unpinned.length > 0) {
            const sample = unpinned.slice(0, 5).map((u) => u.spec).join(', ');
            findings.push({
              id: `python-unpinned-pyproject-${file.relPath}`,
              auditorId: 'python-backend',
              bugClass: 'python-unpinned-deps',
              severity: 'P2',
              title: `Unpinned Python dependencies in ${file.relPath} (no lockfile)`,
              detail: `${unpinned.length} dependency entry/entries use unpinned or range specs without a committed poetry.lock/uv.lock/Pipfile.lock.`,
              evidence: `${sample} (line ${unpinned[0]!.line})`,
              filePath: file.relPath,
              line: unpinned[0]!.line,
              recommendation: 'Commit uv.lock / poetry.lock / Pipfile.lock or pin exact dependency versions.'
            });
          }
        }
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
