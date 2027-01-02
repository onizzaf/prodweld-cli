import { isTypeScriptAstAvailable, parseSourceFile, walkAst } from '../../../analysis/astHelper.js';
import { getProductionFiles } from '../../../runner/posixPathUtils.js';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../../types.js';
import { findLineNumber, getStrippedCode } from '../lexingHelpers.js';

const AUDITOR_ID = 'state-file-concurrency';
export const BUG_LOCKLESS_STATE_FILE_RACE = 'lockless-state-file-race';

const SOURCE_FILE_RE = /\.(?:[cm]?[jt]sx?)$/i;
const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|dist|build|out|\.next|coverage|fixtures|__tests__|tests?|docs|launch-kit|scripts|packages\/core\/src\/auditors)\/|\.(?:test|spec|d)\.[cm]?[jt]sx?$|\.auditor\.[cm]?[jt]sx?$/i;

const FS_PROMISES_IMPORT_RE =
  /(?:from\s+['"](?:node:)?fs\/promises['"]|require\s*\(\s*['"](?:node:)?fs\/promises['"]\s*\))/;

const ASYNC_JSON_READ_RE =
  /\b(?:promises\.readFile|fsp\.readFile|fsPromises\.readFile)\s*\([\s\S]{0,240}\bJSON\.parse\b|\bJSON\.parse\s*\(\s*await\s+(?:fs\.promises|fsp|fsPromises)\.readFile\s*\(/;

const ASYNC_DESTRUCTURED_JSON_READ_RE =
  /\bawait\s+readFile\s*\([\s\S]{0,240}\bJSON\.parse\b|\bJSON\.parse\s*\(\s*await\s+readFile\s*\(/;

const ASYNC_ATOMIC_RENAME_RE =
  /\b(?:promises\.rename|fsp\.rename|fsPromises\.rename)\s*\(/;

const ASYNC_DESTRUCTURED_RENAME_RE =
  /\bawait\s+rename\s*\(/;

const SYNC_JSON_READ_RE =
  /\b(?:readFileSync)\s*\([\s\S]{0,240}\bJSON\.parse\b|\bJSON\.parse\s*\(\s*(?:fs\.)?readFileSync\s*\(/;

const SYNC_ATOMIC_RENAME_RE =
  /\b(?:renameSync)\s*\(/;

// A fully synchronous read -> mutate -> renameSync cycle cannot interleave inside one Node.js
// process (no event-loop yield), so in-process servers/intervals are NOT a concurrency context for
// Pattern B. Only multi-process / multi-thread writers can race a sync cycle.
const CONCURRENT_WORKER_CONTEXT_RE =
  /\b(?:worker_threads|node:cluster|cluster\.fork|new\s+Worker\s*\(|fork\s*\(|spawn(?:Sync)?\s*\(\s*(?:['"`](?:node|bun|deno|tsx|ts-node)['"`]|process\.(?:execPath|argv\s*\[\s*0\s*\])))/;

const WRITE_AND_STRINGIFY_RE =
  /\bJSON\.stringify\s*\(/;

const STATE_STORE_HINT_RE =
  /\b(?:state|queue|ledger|inbox|registry|genealogy|checkpoint|history|manifest|store|index|backlog|snapshot|db|cache|sessions?|jobs?|tasks?|bookmarks?|config|settings)(?:Path|File|Json|Data|Store|Ledger|State)?\b/i;

const LOCK_PRIMITIVE_RE =
  /\b(?:O_EXCL|withLock|withAdvisoryLock|withStateLock|withFileLock|acquireLock|releaseLock|lockfile|lockPath|proper-lockfile|flock|async-mutex|Mutex|Semaphore|exclusiveLock|runExclusive|p-queue|p-limit|PQueue|pLimit)\b|['"`](?:wx|wx\+|ax|ax\+)['"`]/;

// In-process promise-chain serialization (`this.chain = this.chain.then(...)`, `queue = queue.then(...)`)
const PROMISE_CHAIN_SERIALIZATION_RE = /(?:^|[^\w$.])((?:this\.)?[A-Za-z_$][\w$]*)\s*=\s*\1\s*\.\s*(?:then|finally|catch)\s*\(/;

const ASYNC_READ_CALLEE_RE = /^(?:(?:fs\.)?promises|fsp|fsPromises)\.readFile$/;
const ASYNC_RENAME_CALLEE_RE = /^(?:(?:fs\.)?promises|fsp|fsPromises)\.rename$/;
const SYNC_READ_CALLEE_RE = /^(?:fs\.)?readFileSync$/;
const SYNC_RENAME_CALLEE_RE = /^(?:fs\.)?renameSync$/;

interface FnFacts {
  node: any;
  isAsync: boolean;
  asyncRead: any | null;
  asyncRename: any | null;
  syncRead: any | null;
  syncRename: any | null;
  jsonParse: boolean;
  localCalls: Array<{ name: string; node: any }>;
}

function calleeText(ts: any, expr: any): string {
  if (ts.isIdentifier(expr)) return expr.text;
  if (expr.kind === ts.SyntaxKind.ThisKeyword) return 'this';
  if (ts.isPropertyAccessExpression(expr)) {
    const left = calleeText(ts, expr.expression);
    return left ? `${left}.${expr.name.text}` : expr.name.text;
  }
  return '';
}

function isFunctionLike(ts: any, node: any): boolean {
  return (
    ts.isFunctionDeclaration(node) ||
    ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node)
  );
}

function functionName(ts: any, node: any): string {
  if ((ts.isFunctionDeclaration(node) || ts.isMethodDeclaration(node)) && node.name && ts.isIdentifier(node.name)) {
    return node.name.text;
  }
  const p = node.parent;
  if (p && ts.isVariableDeclaration(p) && ts.isIdentifier(p.name)) return p.name.text;
  if (p && ts.isPropertyAssignment(p) && ts.isIdentifier(p.name)) return p.name.text;
  if (p && ts.isPropertyDeclaration?.(p) && ts.isIdentifier(p.name)) return p.name.text;
  return '';
}

function collectFnFacts(ts: any, fn: any, allowBareFsPromises: boolean): FnFacts {
  const facts: FnFacts = {
    node: fn,
    isAsync: !!fn.modifiers?.some((m: any) => m.kind === ts.SyntaxKind.AsyncKeyword),
    asyncRead: null,
    asyncRename: null,
    syncRead: null,
    syncRename: null,
    jsonParse: false,
    localCalls: []
  };
  if (!fn.body) return facts;
  walkAst(ts, fn.body, (node) => {
    if (node !== fn.body && isFunctionLike(ts, node)) return false;
    if (!ts.isCallExpression(node)) return;
    const callee = calleeText(ts, node.expression);
    if (!callee) return;
    if (callee === 'JSON.parse') facts.jsonParse = true;
    else if (ASYNC_READ_CALLEE_RE.test(callee) || (allowBareFsPromises && callee === 'readFile')) {
      facts.asyncRead ??= node;
    } else if (ASYNC_RENAME_CALLEE_RE.test(callee) || (allowBareFsPromises && callee === 'rename')) {
      facts.asyncRename ??= node;
    } else if (SYNC_READ_CALLEE_RE.test(callee)) facts.syncRead ??= node;
    else if (SYNC_RENAME_CALLEE_RE.test(callee)) facts.syncRename ??= node;
    else if (ts.isIdentifier(node.expression)) facts.localCalls.push({ name: callee, node });
    else if (/^this\.[A-Za-z_$][\w$]*$/.test(callee)) facts.localCalls.push({ name: callee.slice(5), node });
  });
  return facts;
}

interface RaceHit {
  kind: 'async' | 'sync';
  renameNode: any;
}

const PATH_TOKEN_STOPWORDS = new Set([
  'path', 'join', 'resolve', 'dirname', '__dirname', '__filename', 'process', 'cwd', 'env', 'utf8', 'utf',
  'tmp', 'temp', 'this', 'os', 'tmpdir', 'fs', 'node', 'url', 'fileurltopath', 'import', 'meta', 'string',
  'concat', 'tostring', 'encoding', 'json', 'pid', 'date', 'now', 'random', 'math', 'toisostring', 'dir',
  'root', 'basedir', 'rootdir'
]);

function normalizePathToken(t: string): string {
  const lower = t.toLowerCase().replace(/_/g, '');
  // A bare `file`/`path`/`filePath` carries no identity; returning '' drops it (unknown => conservative).
  return lower.replace(/(?:filepath|filename|path|file|json)$/, '');
}

/**
 * Rough identity of the file a path expression points at: identifier names (with Path/File suffixes
 * stripped) plus literal basenames, expanded one or two hops through local variable initializers.
 */
function pathTokens(exprText: string, varInits: Map<string, string>, depth = 0): Set<string> {
  const out = new Set<string>();
  const literalRe = /(['"`])((?:\\.|(?!\1)[^\\])*)\1/g;
  let lm: RegExpExecArray | null;
  while ((lm = literalRe.exec(exprText)) !== null) {
    const base = (lm[2]!.split(/[\\/]/).pop() ?? '').replace(/\$\{[^}]*\}/g, '');
    const stem = base.replace(/(?:\.(?:tmp|temp|bak|new|lock|swp))+$/i, '').replace(/\.[A-Za-z0-9]+$/, '');
    for (const part of stem.split(/[^A-Za-z0-9]+/)) {
      const n = normalizePathToken(part);
      if (n.length > 1 && !PATH_TOKEN_STOPWORDS.has(n)) out.add(n);
    }
  }
  const code = exprText.replace(literalRe, ' ');
  for (const id of code.match(/[A-Za-z_$][\w$]*/g) ?? []) {
    const n = normalizePathToken(id);
    if (n.length > 1 && !PATH_TOKEN_STOPWORDS.has(n)) out.add(n);
    if (depth < 2 && varInits.has(id)) {
      for (const t of pathTokens(varInits.get(id)!, varInits, depth + 1)) out.add(t);
    }
  }
  return out;
}

/** True only when both path expressions are known and provably name different files. */
function pathsProvablyDiffer(readText: string, writeText: string, varInits: Map<string, string>): boolean {
  if (!readText || !writeText) return false;
  const a = pathTokens(readText, varInits);
  const b = pathTokens(writeText, varInits);
  if (a.size === 0 || b.size === 0) return false;
  for (const t of a) if (b.has(t)) return false;
  return true;
}

/**
 * Function-scoped read -> rename detection. The JSON read and the atomic rename must belong to the
 * SAME read-modify-write cycle: either both inside one function, or one function that (in source
 * order) first calls a local loader that reads+parses JSON and then calls a local saver that renames.
 * A file that merely contains an unrelated JSON loader and an unrelated atomic report writer is not
 * a race.
 */
function detectFunctionScopedRace(
  normPath: string,
  raw: string,
  allowBareFsPromises: boolean,
  allowSyncPattern: boolean
): { hit: RaceHit; lineOf: (n: any) => number } | null {
  const parsed = parseSourceFile(normPath, raw);
  if (!parsed) return null;
  const { ts, sourceFile } = parsed;
  const lineOf = (n: any): number => sourceFile.getLineAndCharacterOfPosition(n.getStart(sourceFile)).line + 1;

  const all: FnFacts[] = [];
  const byName = new Map<string, FnFacts>();
  const varInits = new Map<string, string>();
  walkAst(ts, sourceFile, (node) => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && !varInits.has(node.name.text)) {
      varInits.set(node.name.text, node.initializer.getText(sourceFile));
    }
    if (!isFunctionLike(ts, node)) return;
    const facts = collectFnFacts(ts, node, allowBareFsPromises);
    all.push(facts);
    const name = functionName(ts, node);
    if (name && !byName.has(name)) byName.set(name, facts);
  });

  const argText = (call: any, idx: number): string =>
    call?.arguments?.[idx] ? call.arguments[idx].getText(sourceFile) : '';

  const resolveSide = (
    f: FnFacts,
    direct: (x: FnFacts) => any | null,
    needsJson: boolean,
    pathArgIdx: number
  ): { pos: number; renameNode: any | null; pathText: string } | null => {
    const d = direct(f);
    if (d && (!needsJson || f.jsonParse)) {
      return { pos: d.getStart(sourceFile), renameNode: d, pathText: argText(d, pathArgIdx) };
    }
    for (const call of f.localCalls) {
      const target = byName.get(call.name);
      if (!target || target === f) continue;
      const td = direct(target);
      if (td && (!needsJson || target.jsonParse)) {
        // Union of the caller's arguments (they usually name the concrete file) and the helper's own
        // path expression. A union can only add overlap, so it never manufactures a "different file" verdict.
        const callArgs = (call.node.arguments ?? []).map((a: any) => a.getText(sourceFile));
        const pathText = [...callArgs, argText(td, pathArgIdx)].filter(Boolean).join(', ');
        return { pos: call.node.getStart(sourceFile), renameNode: td, pathText };
      }
    }
    return null;
  };

  for (const f of all) {
    if (f.isAsync) {
      const read = resolveSide(f, (x) => x.asyncRead, true, 0);
      const write = read ? resolveSide(f, (x) => x.asyncRename, false, 1) : null;
      if (read && write && read.pos < write.pos && !pathsProvablyDiffer(read.pathText, write.pathText, varInits)) {
        return { hit: { kind: 'async', renameNode: write.renameNode }, lineOf };
      }
    }
    if (allowSyncPattern) {
      const read = resolveSide(f, (x) => x.syncRead, true, 0);
      const write = read ? resolveSide(f, (x) => x.syncRename, false, 1) : null;
      if (read && write && read.pos < write.pos && !pathsProvablyDiffer(read.pathText, write.pathText, varInits)) {
        return { hit: { kind: 'sync', renameNode: write.renameNode }, lineOf };
      }
    }
  }
  return null;
}

export const stateFileConcurrencyChecks: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcFrame Lockless State-File Race Checks',
  description:
    'Detects async or multi-worker JSON read-modify-write state persistence using atomic temp-file rename without an exclusive/advisory lock or mutex, which prevents torn writes but loses concurrent updates.',
  bugClasses: [BUG_LOCKLESS_STATE_FILE_RACE],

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

      if (!WRITE_AND_STRINGIFY_RE.test(stripped)) continue;
      if (!STATE_STORE_HINT_RE.test(stripped)) continue;
      if (LOCK_PRIMITIVE_RE.test(stripped) || PROMISE_CHAIN_SERIALIZATION_RE.test(stripped)) continue;

      // Pattern A: Async read-modify-write (`await fs.promises.readFile` or destructured `fs/promises` -> mutate -> `await rename`)
      // Yields to the event loop between read and rename, so concurrent requests/tasks overwrite each other even in 1 process.
      const hasFsPromisesImport = FS_PROMISES_IMPORT_RE.test(stripped);
      const isDirectAsyncRace =
        ASYNC_JSON_READ_RE.test(stripped) && ASYNC_ATOMIC_RENAME_RE.test(stripped);
      const isDestructuredAsyncRace =
        !isDirectAsyncRace &&
        hasFsPromisesImport &&
        ASYNC_DESTRUCTURED_JSON_READ_RE.test(stripped) &&
        ASYNC_DESTRUCTURED_RENAME_RE.test(stripped);
      const isAsyncRace = isDirectAsyncRace || isDestructuredAsyncRace;

      // Pattern B: Multi-worker/server/interval sync read-modify-write (`readFileSync` + `renameSync`) without lockfile
      const isMultiWorkerSyncRace =
        !isAsyncRace &&
        SYNC_JSON_READ_RE.test(stripped) &&
        SYNC_ATOMIC_RENAME_RE.test(stripped) &&
        CONCURRENT_WORKER_CONTEXT_RE.test(stripped);

      if (!isAsyncRace && !isMultiWorkerSyncRace) continue;

      // File-wide regexes above are only a cheap pre-filter. Confirm with the AST that the JSON read
      // and the rename belong to the same read-modify-write cycle (same function, or one function
      // calling a local loader then a local saver). Without the AST we stay silent rather than guess.
      if (!isTypeScriptAstAvailable()) continue;
      const scoped = detectFunctionScopedRace(norm, raw, hasFsPromisesImport, isMultiWorkerSyncRace);
      if (!scoped) continue;
      if (scoped.hit.kind === 'sync' && !isMultiWorkerSyncRace) continue;

      const renameNode = scoped.hit.renameNode;
      const line = scoped.lineOf(renameNode);
      const rawLines = raw.split(/\r?\n/);
      const evidence = (rawLines[line - 1] ?? 'readFile + JSON.parse + atomic rename without advisory lock')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, 140);

      findings.push({
        id: `${BUG_LOCKLESS_STATE_FILE_RACE}-${norm}-${line}`,
        auditorId: AUDITOR_ID,
        bugClass: BUG_LOCKLESS_STATE_FILE_RACE,
        severity: 'P1',
        title: `Lockless JSON read-modify-write state race despite atomic rename in ${norm}`,
        detail:
          'Performing concurrent async or multi-worker JSON read-modify-write updates with a temp-file rename protects against torn files, but concurrent callers still silently overwrite each other unless the full read-modify-write cycle is serialized behind an exclusive lockfile (O_EXCL/"wx") or mutex.',
        evidence,
        filePath: norm,
        line,
        recommendation:
          'Wrap the full read -> mutate -> write/rename cycle inside an exclusive lockfile (e.g., fs.openSync(lockPath, "wx") with stale-lock recovery or proper-lockfile) or async mutex, and re-read fresh state inside the lock before saving.'
      });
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
