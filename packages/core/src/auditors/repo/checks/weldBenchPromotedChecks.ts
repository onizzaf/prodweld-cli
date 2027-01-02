import { isTypeScriptAstAvailable, parseSourceFile, walkAst } from '../../../analysis/astHelper.js';
import { getProductionFiles } from '../../../runner/posixPathUtils.js';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../../types.js';
import { findLineNumber, getStrippedCode } from '../lexingHelpers.js';

const AUDITOR_ID = 'weldbench-promoted-checks';

export const BUG_SYMLINK_JUNCTION_ROOT_ESCAPE = 'symlink-junction-root-escape';
export const BUG_PROTOTYPE_POLLUTION_INSTANCE_HIJACK = 'prototype-pollution-and-instance-hijack';
export const BUG_OBJECT_PROTOTYPE_COLLISION_BYPASS = 'object-prototype-collision-bypass';
export const BUG_REDOS_QUADRATIC_REGEX = 'redos-quadratic-regex';
export const BUG_EXEC_ARGV_EVAL_FORK_LOOP = 'exec-argv-eval-fork-loop';
export const BUG_URL_NORM_USERINFO_SCHEME = 'url-normalization-userinfo-drop-and-scheme-confusion';
export const BUG_FEATURE_FLAG_BYPASS = 'feature-flag-bypass';
export const BUG_STATEFUL_GLOBAL_REGEXP_LASTINDEX = 'stateful-global-regexp-lastindex';
export const BUG_ANSI_CONTROL_CHAR_INJECTION = 'ansi-control-char-injection';

export const WELDBENCH_PROMOTED_BUG_CLASSES = [
  BUG_SYMLINK_JUNCTION_ROOT_ESCAPE,
  BUG_PROTOTYPE_POLLUTION_INSTANCE_HIJACK,
  BUG_OBJECT_PROTOTYPE_COLLISION_BYPASS,
  BUG_REDOS_QUADRATIC_REGEX,
  BUG_EXEC_ARGV_EVAL_FORK_LOOP,
  BUG_URL_NORM_USERINFO_SCHEME,
  BUG_FEATURE_FLAG_BYPASS,
  BUG_STATEFUL_GLOBAL_REGEXP_LASTINDEX,
  BUG_ANSI_CONTROL_CHAR_INJECTION
] as const;

const SOURCE_FILE_RE = /\.(?:[cm]?[jt]sx?)$/i;
const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|dist|build|out|\.next|coverage|fixtures|__tests__|tests?|docs|launch-kit|scripts|packages\/core\/src\/auditors)\/|\.(?:test|spec|d)\.[cm]?[jt]sx?$|\.auditor\.[cm]?[jt]sx?$/i;

// 1. symlink-junction-root-escape (P0)
const REALPATH_GUARD_RE = /\b(?:realpathSync|realpath|lstatSync|lstat|isSymbolicLink|O_NOFOLLOW)\b/;
const HTTP_ROOT_HANDLER_RE =
  /(?:\bfunction\s+[A-Za-z_$][\w$]*|\b(?:const|let|var)\s+[A-Za-z_$][\w$]*\s*=\s*(?:async\s*)?)\s*\(\s*[^)]*\b(?:IncomingMessage|ServerResponse)\b[^)]*\b(?:root|serverRoot|staticRoot|publicDir|staticDir|baseDir)\s*(?::|\s*,|\))/;
const HTTP_LEXICAL_CONTAINMENT_RE =
  /\b(?:isInsideRoot\s*\(|path\.relative\s*\([^)]+\)[\s\S]{0,140}(?:['"`]\.\.['"`]|startsWith\s*\(\s*['"`]\.\.['"`]\s*\)))|\.startsWith\s*\(\s*(?:[A-Za-z_$][\w$.]*\s*\+\s*(?:path\.sep|['"`][\\/]['"`])|`\$\{[A-Za-z_$][\w$.]*\}(?:\$\{path\.sep\}|[\\/])`)/;
const HTTP_FS_SERVE_RE =
  /\b(?:readFile|readFileSync|createReadStream|sendFile|fs\.stat|fs\.promises\.readFile|new\s+URL\s*\(\s*(?:req|request)\.url)\b/;

function detectSymlinkJunctionRootEscape(
  raw: string,
  stripped: string
): { line: number; evidence: string } | null {
  if (REALPATH_GUARD_RE.test(stripped)) return null;

  const handlerMatch = HTTP_ROOT_HANDLER_RE.exec(stripped);
  if (handlerMatch && /\bnew\s+URL\s*\(\s*(?:req|request)\.url\b|\bpath\.(?:resolve|join)\s*\(/.test(stripped)) {
    return {
      line: findLineNumber(raw, handlerMatch.index),
      evidence: handlerMatch[0].replace(/\s+/g, ' ').trim().slice(0, 140)
    };
  }

  const lexicalMatch = HTTP_LEXICAL_CONTAINMENT_RE.exec(stripped);
  if (
    lexicalMatch &&
    HTTP_FS_SERVE_RE.test(stripped) &&
    /\b(?:IncomingMessage|ServerResponse|createServer|req\.url|request\.url|res\.writeHead|response\.writeHead|serveStatic|app\.get|router\.get|fastify\.get|hono\.get)\b/.test(
      stripped
    )
  ) {
    return {
      line: findLineNumber(raw, lexicalMatch.index),
      evidence: lexicalMatch[0].replace(/\s+/g, ' ').trim().slice(0, 140)
    };
  }

  return null;
}

// 2. prototype-pollution-and-instance-hijack (P1)
const DYNAMIC_THIS_ASSIGN_RE =
  /(?:\bthis|\(\s*this\s+as\s+[^)]+\))\s*\[\s*([A-Za-z_$][\w$]*)\s*\]\s*=(?!=)/g;
const SETTER_METHOD_HEAD_RE =
  /\b(?!setTimeout\b|setInterval\b|setImmediate\b)(?:set[A-Z]\w*|assign[A-Z]\w*|store[A-Z]\w*|put[A-Z]\w*|define[A-Z]\w*)\s*\(\s*([A-Za-z_$][\w$]*)(?:\s*:\s*string)?\s*,[^)]*\)\s*(?::[^{]*)?\{/g;
const PROTO_KEY_GUARD_RE =
  /\b(?:__proto__|constructor|prototype|UNSAFE_[A-Z0-9_]*KEYS?|FORBIDDEN_[A-Z0-9_]*KEYS?|BLOCKED_[A-Z0-9_]*KEYS?|DANGEROUS_[A-Z0-9_]*KEYS?|DISALLOWED_[A-Z0-9_]*KEYS?|isSafeKey|isUnsafeKey|Object\.create\s*\(\s*null\s*\)|Object\.defineProperty)\b/;

function isNullProtoField(stripped: string, propName: string): boolean {
  const escaped = propName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`\\b${escaped}\\b[^;=\\n]{0,80}=\\s*Object\\.create\\s*\\(\\s*null\\s*\\)`).test(stripped);
}

function detectPrototypePollutionInstanceHijack(
  raw: string,
  stripped: string
): { line: number; evidence: string } | null {
  DYNAMIC_THIS_ASSIGN_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = DYNAMIC_THIS_ASSIGN_RE.exec(stripped)) !== null) {
    const keyVar = m[1]!;
    const before = stripped.slice(Math.max(0, m.index - 400), m.index);
    const localWindow = stripped.slice(Math.max(0, m.index - 400), Math.min(stripped.length, m.index + 160));

    // Skip if guarded against dangerous prototype keys
    if (PROTO_KEY_GUARD_RE.test(localWindow)) continue;
    // Skip if key is typed as `keyof ...`
    if (new RegExp(`\\b${keyVar}\\s*:\\s*keyof\\b`).test(before)) continue;
    // Confirm keyVar is a parameter of an enclosing method/function
    const isParam = new RegExp(
      `(?:\\bfunction\\b[^(]*|\\b[A-Za-z_$][\\w$]*\\s*)\\([^)]*\\b${keyVar}\\b[^)]*\\)\\s*(?::[^{]*)?\\{`
    ).test(before);
    if (!isParam) continue;

    return {
      line: findLineNumber(raw, m.index),
      evidence: m[0].replace(/\s+/g, ' ').trim().slice(0, 140)
    };
  }

  // Also check explicit setter method/function declarations writing target[key] = value without key guard
  SETTER_METHOD_HEAD_RE.lastIndex = 0;
  let sm: RegExpExecArray | null;
  while ((sm = SETTER_METHOD_HEAD_RE.exec(stripped)) !== null) {
    const keyParam = sm[1]!;
    const win = stripped.slice(sm.index, Math.min(stripped.length, sm.index + 320));
    if (PROTO_KEY_GUARD_RE.test(win)) continue;
    const assignRe = new RegExp(`\\b(this(?:\\.[A-Za-z_$][\\w$]*)?|[A-Za-z_$][\\w$.]*)\\s*\\[\\s*${keyParam}\\s*\\]\\s*=(?!=)`);
    const assignMatch = assignRe.exec(win);
    if (assignMatch) {
      const targetExpr = assignMatch[1]!;
      const dotIdx = targetExpr.lastIndexOf('.');
      const targetProp = dotIdx >= 0 ? targetExpr.slice(dotIdx + 1) : targetExpr;
      if (targetExpr !== 'this' && isNullProtoField(stripped, targetProp)) continue;
      return {
        line: findLineNumber(raw, sm.index + assignMatch.index),
        evidence: assignMatch[0].replace(/\s+/g, ' ').trim().slice(0, 140)
      };
    }
  }

  return null;
}

// 3. object-prototype-collision-bypass (P1)
const DYNAMIC_IN_PROCESS_ENV_RE = /(?<![.'"`\w$])([A-Za-z_$][\w$]*)\s+in\s+process\.env\b/g;
const DYNAMIC_IN_LOOKUP_OBJ_RE =
  /(?<![.'"`\w$])([A-Za-z_$][\w$]*)\s+in\s+(this\.[A-Za-z_$][\w$]*|[A-Za-z_$][\w$]*(?:Values|Sources|Options|Lookup|Registry|Description|Descriptions|Env|Cache|Map|Dict))\b/g;
const OWN_PROP_GUARD_RE = /\b(?:Object\.hasOwn|hasOwnProperty\.call|Object\.create\s*\(\s*null\s*\))\b/;

function detectObjectPrototypeCollisionBypass(
  raw: string,
  stripped: string
): { line: number; evidence: string } | null {
  DYNAMIC_IN_PROCESS_ENV_RE.lastIndex = 0;
  let em: RegExpExecArray | null;
  while ((em = DYNAMIC_IN_PROCESS_ENV_RE.exec(stripped)) !== null) {
    const keyVar = em[1]!;
    if (keyVar === 'const' || keyVar === 'let' || keyVar === 'var' || keyVar === 'for') continue;
    // Skip `for (const k in process.env)` and TS mapped types `[K in ...]`
    const prefix = stripped.slice(Math.max(0, em.index - 24), em.index);
    if (/\bfor\s*\(\s*(?:const|let|var)?\s*$/.test(prefix) || /\[\s*$/.test(prefix)) continue;
    const localWin = stripped.slice(Math.max(0, em.index - 180), Math.min(stripped.length, em.index + 180));
    if (OWN_PROP_GUARD_RE.test(localWin)) continue;
    return {
      line: findLineNumber(raw, em.index),
      evidence: em[0].trim().slice(0, 140)
    };
  }

  DYNAMIC_IN_LOOKUP_OBJ_RE.lastIndex = 0;
  let om: RegExpExecArray | null;
  while ((om = DYNAMIC_IN_LOOKUP_OBJ_RE.exec(stripped)) !== null) {
    const keyVar = om[1]!;
    const targetExpr = om[2]!;
    if (keyVar === 'const' || keyVar === 'let' || keyVar === 'var' || keyVar === 'for') continue;
    const prefix = stripped.slice(Math.max(0, om.index - 24), om.index);
    if (/\bfor\s*\(\s*(?:const|let|var)?\s*$/.test(prefix) || /\[\s*$/.test(prefix)) continue;
    const localWin = stripped.slice(Math.max(0, om.index - 240), Math.min(stripped.length, om.index + 200));
    if (OWN_PROP_GUARD_RE.test(localWin)) continue;
    const dotIdx = targetExpr.lastIndexOf('.');
    const targetProp = dotIdx >= 0 ? targetExpr.slice(dotIdx + 1) : targetExpr;
    if (isNullProtoField(stripped, targetProp)) continue;
    return {
      line: findLineNumber(raw, om.index),
      evidence: om[0].trim().slice(0, 140)
    };
  }

  return null;
}

// 4. redos-quadratic-regex (P1)
// Matches unanchored global whitespace-prefix token regexes such as /[\s]*[^\s]+/g or /\s*\S+/g
const QUADRATIC_WS_TOKEN_REGEX_RE =
  /\/(?:\[\\s\]|\\s|\[[ \t]+\])[*+](?:\[\^\\s\]|\\S|\[\^[ \t]+\])[+*]\/[a-z]*g[a-z]*|new\s+RegExp\s*\(\s*['"`](?:\[\\\\s\]|\\\\s)[*+](?:\[\^\\\\s\]|\\\\S)[+*]['"`]\s*,\s*['"`][^'"`]*g[^'"`]*['"`]\s*\)/g;
const TRIM_GUARD_RE = /\.(?:trimEnd|trimRight|trim)\s*\(\s*\)/;

function detectRedosQuadraticRegex(
  raw: string,
  stripped: string
): { line: number; evidence: string } | null {
  QUADRATIC_WS_TOKEN_REGEX_RE.lastIndex = 0;
  let rm: RegExpExecArray | null;
  while ((rm = QUADRATIC_WS_TOKEN_REGEX_RE.exec(stripped)) !== null) {
    const afterWindow = stripped.slice(rm.index, Math.min(stripped.length, rm.index + 420));
    const beforeWindow = stripped.slice(Math.max(0, rm.index - 200), rm.index);
    if (TRIM_GUARD_RE.test(afterWindow) || TRIM_GUARD_RE.test(beforeWindow)) continue;
    if (
      /\.(?:match|exec|matchAll|replace)\s*\(/.test(afterWindow) ||
      /\.(?:match|exec|matchAll|replace)\s*\(\s*$/.test(beforeWindow)
    ) {
      return {
        line: findLineNumber(raw, rm.index),
        evidence: rm[0].trim().slice(0, 140)
      };
    }
  }
  return null;
}

// 5. exec-argv-eval-fork-loop (P1)
const PROCESS_EXEC_ARGV_RE = /\bprocess\.execArgv\b/g;
const CHILD_SPAWN_RE = /\b(?:childProcess|child_process|cp)?\.?(?:spawn|spawnSync|fork|execFile|execFileSync)\s*\(/;
const EVAL_FLAG_STRIP_RE =
  /\b(?:stripEvalExecArgv|filter[A-Za-z0-9_]*ExecArgv|sanitize[A-Za-z0-9_]*ExecArgv|isEvalExecArg|EVAL_FLAGS)\b|\.(?:filter)\s*\([\s\S]{0,180}(?:'--eval'|"--eval"|`--eval`|'-e'|"-e"|-eval\b)/;

function detectExecArgvEvalForkLoop(
  raw: string,
  stripped: string
): { line: number; evidence: string } | null {
  if (!stripped.includes('process.execArgv')) return null;
  if (!CHILD_SPAWN_RE.test(stripped)) return null;
  if (EVAL_FLAG_STRIP_RE.test(stripped)) return null;

  PROCESS_EXEC_ARGV_RE.lastIndex = 0;
  let em: RegExpExecArray | null;
  while ((em = PROCESS_EXEC_ARGV_RE.exec(stripped)) !== null) {
    const localWin = stripped.slice(Math.max(0, em.index - 120), Math.min(stripped.length, em.index + 260));
    // Must be forwarded into child args or execArgv option, not merely inspected with .includes()/.some()
    if (
      /\.(?:concat|push)\s*\(|execArgv\s*:\s*[^,\n}]*process\.execArgv|\.\.\.\s*process\.execArgv|\(\s*process\.execArgv\s*\)\.concat\s*\(/.test(
        localWin
      )
    ) {
      return {
        line: findLineNumber(raw, em.index),
        evidence: localWin.replace(/\s+/g, ' ').trim().slice(0, 140)
      };
    }
  }
  return null;
}

// 6. url-normalization-userinfo-drop-and-scheme-confusion (P1)
// Reconstructing a parsed URL from protocol + host + path/search/hash without preserving or rejecting username/password
const URL_RECONSTRUCT_TEMPLATE_RE =
  /`\$\{([A-Za-z_$][\w$]*)\.protocol\}(?:\/\/|\$\{[^}]*AUTHORITY[^}]*\})\$\{\1\.host(?:name)?\}(?:[^`]*\$\{(?:\1\.pathname|[a-zA-Z_$][\w$]*|\1\.search|\1\.hash)\})[^`]*`/g;
const URL_RECONSTRUCT_CONCAT_RE =
  /\b([A-Za-z_$][\w$]*)\.protocol\s*\+\s*(?:['"`]\/\/['"`]|[A-Za-z_$][\w$]*AUTHORITY[A-Za-z0-9_$]*)\s*\+\s*\1\.host(?:name)?\b/g;
const URL_USERINFO_HANDLED_RE = /\.(?:username|password)\b/;

function detectUrlNormalizationUserinfoDrop(
  raw: string,
  stripped: string
): { line: number; evidence: string } | null {
  for (const re of [URL_RECONSTRUCT_TEMPLATE_RE, URL_RECONSTRUCT_CONCAT_RE]) {
    re.lastIndex = 0;
    let um: RegExpExecArray | null;
    while ((um = re.exec(stripped)) !== null) {
      const urlVar = um[1]!;
      const winStart = Math.max(0, um.index - 500);
      const winEnd = Math.min(stripped.length, um.index + um[0].length + 160);
      const localWin = stripped.slice(winStart, winEnd);
      // Require actual parsed URL path/search/hash manipulation context (not a base-URL origin builder)
      const hasUrlNormContext = new RegExp(`\\b${urlVar}\\.(?:pathname|search|hash)\\b`).test(localWin);
      if (!hasUrlNormContext) continue;
      if (URL_USERINFO_HANDLED_RE.test(localWin)) continue;

      return {
        line: findLineNumber(raw, um.index),
        evidence: um[0].replace(/\s+/g, ' ').trim().slice(0, 140)
      };
    }
  }
  return null;
}

// 7. feature-flag-bypass (P2)
const HARDCODED_FEATURE_FLAG_RE =
  /\bconst\s+((?:ALLOW|ENABLE|DISABLE|FEATURE|FLAG|BYPASS|SKIP)_[A-Z0-9_]{3,})\s*=\s*(true|false)\s*(?:;|\r?\n|$)/g;
const API_HANDLER_CONTEXT_RE =
  /\b(?:NextApiRequest|NextApiResponse|NextRequest|NextResponse|validateSession|getServerSession|export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)|(?:app|router)\.(?:get|post|put|patch|delete)\s*\()\b/;
const API_ROUTE_PATH_RE = /(?:^|\/)(?:pages\/api|app\/api|api|routes|handlers|controllers)\//i;

function detectFeatureFlagBypass(
  normPath: string,
  raw: string,
  stripped: string
): { line: number; evidence: string } | null {
  if (!API_HANDLER_CONTEXT_RE.test(stripped) && !API_ROUTE_PATH_RE.test(normPath)) return null;

  HARDCODED_FEATURE_FLAG_RE.lastIndex = 0;
  const fm = HARDCODED_FEATURE_FLAG_RE.exec(stripped);
  if (!fm) return null;

  return {
    line: findLineNumber(raw, fm.index),
    evidence: fm[0].trim().slice(0, 140)
  };
}

// 8. stateful-global-regexp-lastindex (P2)
const GLOBAL_OR_STICKY_REGEX_DECL_RE =
  /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\/(?:\\.|[^/\\\r\n])+\/([a-z]*[gy][a-z]*)\b/g;

function detectStatefulGlobalRegexpLastIndex(
  normPath: string,
  raw: string,
  stripped: string
): { line: number; evidence: string } | null {
  // Pattern A: Named global/sticky RegExp literal invoked with .test() or non-loop .exec() without resetting .lastIndex = 0
  GLOBAL_OR_STICKY_REGEX_DECL_RE.lastIndex = 0;
  let dm: RegExpExecArray | null;
  while ((dm = GLOBAL_OR_STICKY_REGEX_DECL_RE.exec(stripped)) !== null) {
    const varName = dm[1]!;
    const callRe = new RegExp(`\\b${varName}\\.(test|exec)\\s*\\(`, 'g');
    let tm: RegExpExecArray | null;
    while ((tm = callRe.exec(stripped)) !== null) {
      const method = tm[1]!;
      const beforeCall = stripped.slice(Math.max(0, tm.index - 320), tm.index);
      if (new RegExp(`\\b${varName}\\.lastIndex\\s*=\\s*0\\b`).test(beforeCall)) continue;
      // Skip intentional while-loop iteration over global/sticky matches
      const immediateBefore = stripped.slice(Math.max(0, tm.index - 48), tm.index);
      if (/\bwhile\s*\([^;\n]*$/.test(immediateBefore)) continue;
      return {
        line: findLineNumber(raw, tm.index),
        evidence: `${varName} (/${dm[2]}/) invoked via ${varName}.${method}() without lastIndex = 0 reset`
      };
    }
  }

  // Pattern B (AST): Exported function / class method accepting a RegExp parameter (or runtime `instanceof RegExp`)
  // and invoking `.exec()` directly without resetting `.lastIndex = 0` or stripping `g`/`y` flags.
  if (
    stripped.includes('.exec(') &&
    (stripped.includes('RegExp') || stripped.includes('instanceof RegExp')) &&
    isTypeScriptAstAvailable()
  ) {
    const parsed = parseSourceFile(normPath, raw);
    if (parsed) {
      const { ts, sourceFile } = parsed;
      let hit: { line: number; evidence: string } | null = null;
      const lineOf = (n: any): number =>
        sourceFile.getLineAndCharacterOfPosition(n.getStart(sourceFile)).line + 1;

      walkAst(ts, sourceFile, (node) => {
        if (hit) return 'stop';
        const isFn =
          ts.isFunctionDeclaration(node) ||
          ts.isMethodDeclaration(node) ||
          ts.isArrowFunction(node) ||
          ts.isFunctionExpression(node);
        if (!isFn || !node.body) return;

        const isPublicOrMethod =
          ts.isMethodDeclaration(node) ||
          (ts.isFunctionDeclaration(node) &&
            Array.isArray(node.modifiers) &&
            node.modifiers.some((mod: any) => mod.kind === ts.SyntaxKind.ExportKeyword));

        const regexpParams = new Set<string>();
        if (isPublicOrMethod) {
          for (const p of node.parameters) {
            if (ts.isIdentifier(p.name)) {
              if (p.type && p.type.getText(sourceFile).includes('RegExp')) {
                regexpParams.add(p.name.text);
              }
            }
          }
        }
        const bodyText = node.body.getText(sourceFile);
        const instRe = /\b([A-Za-z_$][\w$]*)\s+instanceof\s+RegExp\b/g;
        let im: RegExpExecArray | null;
        while ((im = instRe.exec(bodyText)) !== null) {
          regexpParams.add(im[1]!);
        }

        for (const param of regexpParams) {
          const callRe = new RegExp(`\\b${param}\\.exec\\s*\\(`);
          if (!callRe.test(bodyText)) continue;
          const hasReset = new RegExp(`\\b${param}\\.lastIndex\\s*=\\s*0\\b`).test(bodyText);
          const hasStripFlags =
            new RegExp(`\\b${param}\\.flags\\b[\\s\\S]{0,80}replace\\s*\\(`).test(bodyText) ||
            /\bnew\s+RegExp\s*\(/.test(bodyText);
          if (!hasReset && !hasStripFlags) {
            hit = {
              line: lineOf(node),
              evidence: `${param}.exec() called on RegExp parameter without stripping g/y flags or resetting lastIndex`
            };
            return 'stop';
          }
        }
      });

      if (hit) return hit;
    }
  }

  return null;
}

// 9. ansi-control-char-injection (P2)
const STRIP_VT_CALL_RE = /\bstripVTControlCharacters\s*\(/g;
const CONTROL_CHAR_STRIP_RE =
  /\\u000[0-8]|\\x0[0-8]|\\u001[0-9a-fA-F]|\\x1[0-9a-fA-F]|\\u007f|\\x7f|\\p\{Cc\}|CONTROL_CHARS_RE|sanitizeTerminal/i;
const TERMINAL_WRITE_UNTRUSTED_RE =
  /\bprocess\.(?:stderr|stdout)\.write\s*\(\s*`[^`]*\$\{\s*(?:req\.url|request\.url|req\.headers|process\.argv|unknownOption|rawArg|argName|untrusted[A-Za-z0-9_]*|userInput)\b[^}]*\}[^`]*`/;

function detectAnsiControlCharInjection(
  raw: string,
  stripped: string
): { line: number; evidence: string } | null {
  // Pattern A: Relying solely on stripVTControlCharacters() without stripping C0/C1 control chars (BEL/BS/CR)
  STRIP_VT_CALL_RE.lastIndex = 0;
  const vtMatch = STRIP_VT_CALL_RE.exec(stripped);
  if (vtMatch && !CONTROL_CHAR_STRIP_RE.test(raw)) {
    return {
      line: findLineNumber(raw, vtMatch.index),
      evidence: 'stripVTControlCharacters() used without stripping C0/C1 control characters (BEL/BS/CR)'
    };
  }

  // Pattern B: Direct interpolation of untrusted CLI/HTTP token into process.stderr.write / process.stdout.write
  const termMatch = TERMINAL_WRITE_UNTRUSTED_RE.exec(raw);
  if (termMatch && !CONTROL_CHAR_STRIP_RE.test(raw) && !/\bstripAnsi\b/.test(raw)) {
    return {
      line: findLineNumber(raw, termMatch.index),
      evidence: termMatch[0].replace(/\s+/g, ' ').trim().slice(0, 140)
    };
  }

  return null;
}

export const weldBenchPromotedChecks: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'WeldBench Promoted Security & Reliability Checks',
  description:
    'Detects symlink/junction root escapes, dynamic instance prototype hijack, Object.prototype collision bypasses, quadratic whitespace ReDoS, eval execArgv fork loops, URL normalization userinfo drop, hardcoded API feature flags, stateful global RegExp lastIndex bugs, and ANSI/control-char terminal injection.',
  bugClasses: [...WELDBENCH_PROMOTED_BUG_CLASSES],

  async run(ctx) {
    const started = Date.now();
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    for (const file of getProductionFiles(ctx)) {
      const norm = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(norm) || !SOURCE_FILE_RE.test(norm)) continue;

      const raw = file.readText();
      if (!raw.trim()) continue;
      const stripped = getStrippedCode(file);
      checksEvaluated++;

      const symlinkHit = detectSymlinkJunctionRootEscape(raw, stripped);
      if (symlinkHit) {
        findings.push({
          id: `${BUG_SYMLINK_JUNCTION_ROOT_ESCAPE}-${norm}-${symlinkHit.line}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_SYMLINK_JUNCTION_ROOT_ESCAPE,
          severity: 'P0',
          title: `Static HTTP file handler lacks realpath containment against symlink/junction root escape in ${norm}`,
          detail:
            'Resolving request paths against a server root using lexical path checks alone allows symlinks or directory junctions inside the root to escape and serve arbitrary files outside the root directory.',
          evidence: symlinkHit.evidence,
          filePath: norm,
          line: symlinkHit.line,
          recommendation:
            'Resolve both the server root and target file path with fs.realpath() / fs.realpathSync() and verify containment on the canonical real paths before serving.'
        });
      }

      const protoHijackHit = detectPrototypePollutionInstanceHijack(raw, stripped);
      if (protoHijackHit) {
        findings.push({
          id: `${BUG_PROTOTYPE_POLLUTION_INSTANCE_HIJACK}-${norm}-${protoHijackHit.line}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_PROTOTYPE_POLLUTION_INSTANCE_HIJACK,
          severity: 'P1',
          title: `Unvalidated dynamic key assignment risks prototype pollution or instance hijack in ${norm}`,
          detail:
            'Assigning dynamic keys directly onto an object or class instance (e.g. this[key] = value) without rejecting __proto__, constructor, and prototype allows attackers to mutate prototypes or hijack instance behavior.',
          evidence: protoHijackHit.evidence,
          filePath: norm,
          line: protoHijackHit.line,
          recommendation:
            'Reject forbidden keys (__proto__, constructor, prototype) via an explicit denylist Set before bracket assignment, or store dynamic options in a Map or Object.create(null) dictionary.'
        });
      }

      const protoCollisionHit = detectObjectPrototypeCollisionBypass(raw, stripped);
      if (protoCollisionHit) {
        findings.push({
          id: `${BUG_OBJECT_PROTOTYPE_COLLISION_BYPASS}-${norm}-${protoCollisionHit.line}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_OBJECT_PROTOTYPE_COLLISION_BYPASS,
          severity: 'P1',
          title: `Unguarded "in" lookup against plain object or process.env risks Object.prototype collision bypass in ${norm}`,
          detail:
            'Using the "in" operator with a dynamic key against a plain object or process.env walks the prototype chain and matches inherited properties like toString, constructor, and valueOf.',
          evidence: protoCollisionHit.evidence,
          filePath: norm,
          line: protoCollisionHit.line,
          recommendation:
            'Use Object.hasOwn(target, key) (or Map / Object.create(null)) instead of the "in" operator when checking dynamic keys.'
        });
      }

      const redosHit = detectRedosQuadraticRegex(raw, stripped);
      if (redosHit) {
        findings.push({
          id: `${BUG_REDOS_QUADRATIC_REGEX}-${norm}-${redosHit.line}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_REDOS_QUADRATIC_REGEX,
          severity: 'P1',
          title: `Unanchored global whitespace token regex applied to untrimmed input risks O(n^2) ReDoS in ${norm}`,
          detail:
            'Applying a global whitespace-prefixed token regex such as /[\\s]*[^\\s]+/g directly to untrimmed strings causes quadratic backtracking on long whitespace-only or trailing-whitespace lines.',
          evidence: redosHit.evidence,
          filePath: norm,
          line: redosHit.line,
          recommendation:
            'Trim trailing whitespace (line.trimEnd()) and short-circuit empty strings before matching, or split on whitespace linearly.'
        });
      }

      const execArgvHit = detectExecArgvEvalForkLoop(raw, stripped);
      if (execArgvHit) {
        findings.push({
          id: `${BUG_EXEC_ARGV_EVAL_FORK_LOOP}-${norm}-${execArgvHit.line}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_EXEC_ARGV_EVAL_FORK_LOOP,
          severity: 'P1',
          title: `Subprocess spawn forwards process.execArgv without stripping eval/print flags in ${norm}`,
          detail:
            'Forwarding process.execArgv directly to a spawned Node child process preserves -e/--eval/-p/--print flags, causing the child process to re-execute the parent eval snippet in a recursive fork loop.',
          evidence: execArgvHit.evidence,
          filePath: norm,
          line: execArgvHit.line,
          recommendation:
            'Strip -e, --eval, -p, --print, -pe, -ep, and --eval=/--print= flags from process.execArgv before passing arguments to child_process.spawn() or fork().'
        });
      }

      const urlNormHit = detectUrlNormalizationUserinfoDrop(raw, stripped);
      if (urlNormHit) {
        findings.push({
          id: `${BUG_URL_NORM_USERINFO_SCHEME}-${norm}-${urlNormHit.line}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_URL_NORM_USERINFO_SCHEME,
          severity: 'P1',
          title: `URL normalization reconstructs host without handling userinfo or non-authority schemes in ${norm}`,
          detail:
            'Rebuilding a parsed URL as `${u.protocol}//${u.host}${path}` silently drops u.username/u.password and assumes an authority prefix, enabling credential spoofing and single-colon scheme confusion.',
          evidence: urlNormHit.evidence,
          filePath: norm,
          line: urlNormHit.line,
          recommendation:
            'Explicitly reject or preserve u.username/u.password and verify the URL scheme/authority before reconstructing normalized URLs.'
        });
      }

      const featureFlagHit = detectFeatureFlagBypass(norm, raw, stripped);
      if (featureFlagHit) {
        findings.push({
          id: `${BUG_FEATURE_FLAG_BYPASS}-${norm}-${featureFlagHit.line}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_FEATURE_FLAG_BYPASS,
          severity: 'P2',
          title: `Hardcoded boolean feature gate in API handler in ${norm}`,
          detail:
            'Hardcoding a boolean feature or access gate constant inside an API handler prevents runtime configuration and makes security/feature toggles brittle.',
          evidence: featureFlagHit.evidence,
          filePath: norm,
          line: featureFlagHit.line,
          recommendation:
            'Read feature/access flags from environment configuration (e.g. process.env.ALLOW_* === "true") or a centralized config store.'
        });
      }

      const regexpHit = detectStatefulGlobalRegexpLastIndex(norm, raw, stripped);
      if (regexpHit) {
        findings.push({
          id: `${BUG_STATEFUL_GLOBAL_REGEXP_LASTINDEX}-${norm}-${regexpHit.line}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_STATEFUL_GLOBAL_REGEXP_LASTINDEX,
          severity: 'P2',
          title: `Stateful global/sticky RegExp invoked without resetting lastIndex or stripping flags in ${norm}`,
          detail:
            'Calling .exec() or .test() on a RegExp with the global (g) or sticky (y) flag mutates lastIndex across calls, causing alternating or skipped matches on identical inputs.',
          evidence: regexpHit.evidence,
          filePath: norm,
          line: regexpHit.line,
          recommendation:
            'Strip g/y flags into a fresh stateless RegExp (new RegExp(re.source, re.flags.replace(/[gy]/g, ""))) or reset re.lastIndex = 0 before each call.'
        });
      }

      const ansiHit = detectAnsiControlCharInjection(raw, stripped);
      if (ansiHit) {
        findings.push({
          id: `${BUG_ANSI_CONTROL_CHAR_INJECTION}-${norm}-${ansiHit.line}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_ANSI_CONTROL_CHAR_INJECTION,
          severity: 'P2',
          title: `Terminal output lacks full ANSI and C0/C1 control-character sanitization in ${norm}`,
          detail:
            'Interpolating untrusted tokens into terminal streams or relying solely on stripVTControlCharacters() leaves C0/C1 control characters (BEL, BS, CR) or ANSI/OSC sequences able to spoof terminal output.',
          evidence: ansiHit.evidence,
          filePath: norm,
          line: ansiHit.line,
          recommendation:
            'Strip both ANSI CSI/OSC escape sequences and C0/C1 control characters ([\\u0000-\\u0008\\u000b-\\u001f\\u007f-\\u009f]) before writing untrusted strings to terminal output.'
        });
      }
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    return {
      auditorId: AUDITOR_ID,
      scope: 'repo',
      status: hasFail ? 'FAIL' : 'PASS',
      durationMs: Date.now() - started,
      checksEvaluated: Math.max(checksEvaluated, 1),
      findings
    };
  }
};
