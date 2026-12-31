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

const CONCURRENT_WORKER_CONTEXT_RE =
  /\b(?:worker_threads|node:cluster|cluster\.fork|spawn\s*\(|fork\s*\(|createServer|app\.(?:post|put|patch|delete)|router\.(?:post|put|patch|delete)|setInterval\s*\()/;

const WRITE_AND_STRINGIFY_RE =
  /\bJSON\.stringify\s*\(/;

const STATE_STORE_HINT_RE =
  /\b(?:state|queue|ledger|inbox|registry|genealogy|checkpoint|history|manifest|store|index|backlog|snapshot|db|cache|sessions?|jobs?|tasks?|bookmarks?|config|settings)(?:Path|File|Json|Data|Store|Ledger|State)?\b/i;

const LOCK_PRIMITIVE_RE =
  /\b(?:O_EXCL|withLock|withAdvisoryLock|withStateLock|acquireLock|releaseLock|lockfile|lockPath|proper-lockfile|flock|async-mutex|Mutex|Semaphore|exclusiveLock)\b|['"`](?:wx|wx\+|ax|ax\+)['"`]/;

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
      if (LOCK_PRIMITIVE_RE.test(stripped)) continue;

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

      const renameMatch = isDirectAsyncRace
        ? ASYNC_ATOMIC_RENAME_RE.exec(stripped)
        : isDestructuredAsyncRace
          ? ASYNC_DESTRUCTURED_RENAME_RE.exec(stripped)
          : SYNC_ATOMIC_RENAME_RE.exec(stripped);
      const line = renameMatch ? findLineNumber(raw, renameMatch.index) : 1;
      const evidence = renameMatch
        ? stripped
            .slice(Math.max(0, renameMatch.index - 40), renameMatch.index + 80)
            .replace(/\s+/g, ' ')
            .trim()
            .slice(0, 140)
        : 'readFile + JSON.parse + atomic rename without advisory lock';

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
