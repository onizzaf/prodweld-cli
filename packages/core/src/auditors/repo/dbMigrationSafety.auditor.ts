import path from 'node:path';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import {
  findLineNumber,
  hasTopLevelSqlKeyword,
  lexSqlStatements,
  SQL_SKIP_RE,
  getStrippedCode,
  stripLeadingSqlCte
} from './lexingHelpers.js';
import { getProductionFiles } from '../../runner/posixPathUtils.js';

const AUDITOR_ID = 'db-migration-safety';
const SKIP_DIR_RE = /(?:^|\/)(?:node_modules|\.git|dist|out|coverage)\//i;
const TEST_OR_AUDITOR_RE = /\.(?:test|spec)\.[^/]+$|\.auditor\.ts$/i;

const SQL_FILE_RE = /\.sql$/i;
const WORKFLOW_RE = /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i;
const DOCKERFILE_RE = /(?:^|\/)(?:Dockerfile(?:\.[^/]+)?|[^/]+\.dockerfile)$/i;
const SHELL_SCRIPT_RE = /\.sh$/i;
const CODE_OR_CONFIG_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs|yml|yaml|toml|prisma|env(?:\.[^/]+)?)$/i;
const JS_TS_FILE_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;

const COMMITTED_BACKUP_RE =
  /\.(?:sql\.bak|pgdump|dump|sqlite\.bak)$/i;
const PUBLIC_DUMP_FILE_RE =
  /(?:^|\/)(?:public|static|dist)\/[^/]*\.(?:sql|dump|bak)$/i;

const SQL_APPROVED_LOCK_RE = /--\s*prodweld-approved-lock\b/i;
const SQL_APPROVED_DESTRUCTIVE_RE = /--\s*prodweld-approved-destructive\b/i;

const SQL_CREATE_TABLE_RE = /\bCREATE\s+(?:TEMP(?:ORARY)?\s+|UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([\w."`]+)/gi;
const SQL_CREATE_INDEX_RE = /\bCREATE\s+(?:UNIQUE\s+)?INDEX\s+(?!CONCURRENTLY\b)(?:IF\s+NOT\s+EXISTS\s+)?(?:[\w."`]+\s+)?ON\s+(?:ONLY\s+)?([\w."`]+)/i;
const SQL_ALTER_TABLE_HEAD_RE = /^\s*ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([\w."`]+)\s+([\s\S]+)$/i;
const SQL_ADD_COL_ACTION_RE = /^\s*ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?[\w."`]+\s+[\s\S]*\bNOT\s+NULL\b/i;
const SQL_ALTER_COL_TYPE_ACTION_RE = /^\s*ALTER\s+(?:COLUMN\s+)?[\w."`]+\s+(?:SET\s+DATA\s+)?TYPE\b/i;

const SQL_DROP_DB_OR_SCHEMA_RE = /\bDROP\s+(?:DATABASE|SCHEMA)\b/i;
const SQL_DROP_COLUMN_RE =
  /\bALTER\s+TABLE\s+[\w."`]+\s+DROP\s+(?:COLUMN\s+(?:IF\s+EXISTS\s+)?[\w."`]+|(?!CONSTRAINT\b|INDEX\b|POLICY\b|TRIGGER\b|DEFAULT\b)[\w."`]+)/i;
const SQL_UPDATE_SET_RE = /^\s*UPDATE\s+(?:ONLY\s+)?([\w."`]+)\s+SET\b/i;
const SQL_ADD_COLUMN_ACTION_NAME_RE =
  /^\s*ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(?!CONSTRAINT\b|PRIMARY\b|UNIQUE\b|FOREIGN\b|CHECK\b|INDEX\b|VALUE\b)([\w"`]+)/i;

function unquoteSqlIdent(id: string): string {
  return id.replace(/^[\w"`]+\./, '').replace(/["`]/g, '').toLowerCase();
}

function recordAddedColumnsFromAlter(coreSql: string, addedColsByTable: Map<string, Set<string>>): void {
  const alterHead = SQL_ALTER_TABLE_HEAD_RE.exec(coreSql);
  if (!alterHead?.[1] || !alterHead[2]) return;
  const targetTable = normalizeTableName(alterHead[1]);
  const actions = splitTopLevelCommas(alterHead[2].replace(/;\s*$/, ''));
  for (const action of actions) {
    const am = SQL_ADD_COLUMN_ACTION_NAME_RE.exec(action);
    if (!am?.[1]) continue;
    let cols = addedColsByTable.get(targetTable);
    if (!cols) {
      cols = new Set<string>();
      addedColsByTable.set(targetTable, cols);
    }
    cols.add(unquoteSqlIdent(am[1]));
  }
}

function extractUpdateSetClause(updateSql: string, startIdx: number): string {
  let depthParen = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = startIdx; i < updateSql.length; i++) {
    const ch = updateSql[i]!;
    if (inSingle) {
      if (ch === '\'') {
        if (updateSql[i + 1] === '\'') i++;
        else inSingle = false;
      }
      continue;
    }
    if (inDouble) {
      if (ch === '"') {
        if (updateSql[i + 1] === '"') i++;
        else inDouble = false;
      }
      continue;
    }
    if (ch === '\'') {
      inSingle = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      continue;
    }
    if (ch === '(') {
      depthParen++;
      continue;
    }
    if (ch === ')') {
      if (depthParen > 0) depthParen--;
      continue;
    }
    if (depthParen === 0) {
      if (ch === ';') return updateSql.slice(startIdx, i);
      const prev = i > 0 ? updateSql[i - 1]! : ' ';
      if (!/[A-Za-z0-9_$]/.test(prev)) {
        const tail = updateSql.slice(i);
        if (/^(?:FROM|WHERE|RETURNING)\b/i.test(tail)) {
          return updateSql.slice(startIdx, i);
        }
      }
    }
  }
  return updateSql.slice(startIdx);
}

/**
 * `UPDATE t SET "new_col" = "old_col"` with no WHERE is a whole-table backfill, not data loss, only when
 * every assigned column was created by a preceding `ALTER TABLE t ADD COLUMN` on the same table in the
 * same migration file (comment-free SQL statements walked in order).
 */
function isBackfillOfColumnsAddedOnSameTable(
  updateSql: string,
  addedColsByTable: ReadonlyMap<string, ReadonlySet<string>>
): boolean {
  const head = SQL_UPDATE_SET_RE.exec(updateSql);
  if (!head?.[1]) return false;
  const targetTable = normalizeTableName(head[1]);
  const added = addedColsByTable.get(targetTable);
  if (!added || added.size === 0) return false;

  const setClause = extractUpdateSetClause(updateSql, head.index + head[0].length);
  const parts = splitTopLevelCommas(setClause);
  if (parts.length === 0) return false;
  for (const part of parts) {
    const m = /^\s*([\w."`]+)\s*=/.exec(part);
    if (!m?.[1]) return false;
    if (!added.has(unquoteSqlIdent(m[1]))) return false;
  }
  return true;
}

const ORM_ALWAYS_DANGEROUS_RE =
  /\b(?:prisma\s+db\s+push\b[^\n]*(?:--force-reset|--accept-data-loss)|drizzle-kit\s+push\b[^\n]*--force|typeorm\s+schema:drop|sequelize(?:-cli)?\s+db:drop|knex\s+migrate:rollback\s+--all)\b/gi;
const ORM_RESET_RE = /\b(?:prisma\s+migrate\s+reset|supabase\s+db\s+reset)\b/gi;
const LOCAL_DEV_SCRIPT_NAME_RE =
  /(?:^(?:dev|local|test|seed)(?:[:_-]|$)|^(?:supabase:)?db:(?:reset|seed)$)/i;
const LOCAL_DEV_SHELL_SCRIPT_RE =
  /(?:^|\/)(?:dev|local|test|seed|reset[-_](?:local|dev|and[-_]seed|env)|(?:local|dev)[-_].*reset)[^/]*\.sh$/i;
const REMOTE_RESET_FLAG_RE = /--force-reset|--accept-data-loss|--linked\b|--db-url\b|--project-ref\b|--remote\b/i;
const PROD_OR_DEPLOY_SCRIPT_NAME_RE =
  /(?:^|[:_-])(?:prod|production|(?:pre|post)?(?:deploy|build|start)|preinstall|postinstall|release|staging|migrate)(?:[:_-]|$)/i;
const SHELL_CHAIN_RE = /(?:&&|\|\||[;|&`\r\n]|\$\()/;
const DEPLOY_JOB_NAME_RE = /(?:deploy|release|prod|production|staging|migrate[-_]?prod)/i;
const WORKFLOW_EPHEMERAL_DB_RE =
  /(?:^\s*services\s*:[\s\S]*?\b(?:postgres|postgresql|mysql|mariadb|mongo|timescale|supabase)\b|\bsupabase\s+start\b|\bdocker[\s-]+compose\b[^\n]*\bup\b)/im;
const WORKFLOW_DB_SECRET_RE =
  /\$\{\{\s*secrets\.[A-Z0-9_]*(?:DATABASE|DB|POSTGRES|MYSQL|SUPABASE|PROD|PRISMA|DIRECT_URL)/i;

const DUMP_TO_PUBLIC_RE =
  /\b(?:pg_dump|mysqldump|mongodump|sqlite3\b[^\n]*\.backup)\b[^\n]*(?:>|--file\s*=?\s*|-f\s+|-o\s+|--out\s*=?\s*)[^\n]*(?:^|[\s"'=/])(?:apps\/[^/\s]+\/)?(?:public|static|dist)\//gi;
const DB_URL_SSLMODE_DISABLE_RE =
  /\b(?:postgres(?:ql)?|mysql|mariadb):\/\/([^\s'"`]*)\bsslmode=disable\b/gi;
const LOCALHOST_HOST_RE =
  /(?:\/\/|@)(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|host\.docker\.internal|example\.com)(?:[:/?#]|$)/i;
const TYPEORM_CTX_RE = /\b(?:DataSource|TypeOrmModule|createConnection|typeorm)\b/;
const TYPEORM_SYNC_TRUE_RE = /\bsynchronize\s*:\s*true\b/g;
const SEQUELIZE_FORCE_SYNC_RE = /\.sync\s*\(\s*\{[^}]*\bforce\s*:\s*true\b/g;
const DEV_TEST_IF_HEADER_RE =
  /\bif\s*\([^)]*NODE_ENV[^)]*(?:!==\s*['"]production['"]|===\s*['"](?:development|dev|test)['"])/;

function normalizeTableName(raw: string): string {
  const unquoted = raw.replace(/["`]/g, '').trim().toLowerCase();
  const dotIdx = unquoted.lastIndexOf('.');
  return dotIdx >= 0 ? unquoted.slice(dotIdx + 1) : unquoted;
}

function isCommentLine(content: string, index: number): boolean {
  const lineStart = content.lastIndexOf('\n', index - 1) + 1;
  const prefix = content.slice(lineStart, index).trimStart();
  return prefix.startsWith('//') || prefix.startsWith('#') || prefix.startsWith('*') || prefix.startsWith('/*');
}

function isInsideDevTestIfGuard(source: string, index: number): boolean {
  let depth = 0;
  for (let i = index - 1; i >= Math.max(0, index - 800); i--) {
    const ch = source[i]!;
    if (ch === '}') depth++;
    else if (ch === '{') {
      if (depth === 0) {
        const header = source.slice(Math.max(0, i - 140), i);
        if (DEV_TEST_IF_HEADER_RE.test(header)) return true;
        // Continue outward in case of nested object literal inside an if block
      } else {
        depth--;
      }
    }
  }
  return false;
}

function splitTopLevelCommas(expr: string): string[] {
  const parts: string[] = [];
  let depthParen = 0;
  let inSingle = false;
  let start = 0;
  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i]!;
    if (ch === '\'') {
      if (inSingle && expr[i + 1] === '\'') {
        i++;
      } else {
        inSingle = !inSingle;
      }
      continue;
    }
    if (inSingle) continue;
    if (ch === '(') depthParen++;
    else if (ch === ')') depthParen = Math.max(0, depthParen - 1);
    else if (ch === ',' && depthParen === 0) {
      parts.push(expr.slice(start, i).trim());
      start = i + 1;
    }
  }
  const tail = expr.slice(start).trim();
  if (tail) parts.push(tail);
  return parts;
}

interface WorkflowJobBlock {
  name: string;
  text: string;
  startIndex: number;
}

function parseWorkflowJobs(yaml: string): WorkflowJobBlock[] {
  const lines = yaml.split('\n');
  const lineOffsets: number[] = [];
  let offset = 0;
  for (const line of lines) {
    lineOffsets.push(offset);
    offset += line.length + 1;
  }

  let jobsLineIdx = -1;
  for (let i = 0; i < lines.length; i++) {
    if (/^jobs\s*:/.test(lines[i]!)) {
      jobsLineIdx = i;
      break;
    }
  }
  if (jobsLineIdx < 0) return [];

  let jobIndent = -1;
  const jobs: WorkflowJobBlock[] = [];
  let current: { name: string; startLine: number } | null = null;

  const finalize = (endLineExclusive: number): void => {
    if (!current) return;
    const startIdx = lineOffsets[current.startLine] ?? 0;
    const endIdx =
      endLineExclusive < lineOffsets.length
        ? lineOffsets[endLineExclusive]!
        : yaml.length;
    jobs.push({
      name: current.name,
      text: yaml.slice(startIdx, endIdx),
      startIndex: startIdx
    });
    current = null;
  };

  for (let i = jobsLineIdx + 1; i < lines.length; i++) {
    const line = lines[i]!;
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const indent = line.length - line.trimStart().length;
    if (indent === 0) {
      finalize(i);
      break;
    }
    if (jobIndent < 0) {
      jobIndent = indent;
    }
    if (indent === jobIndent) {
      const m = /^([A-Za-z0-9_-]+)\s*:/.exec(trimmed);
      if (m?.[1]) {
        finalize(i);
        current = { name: m[1], startLine: i };
      }
    }
  }
  finalize(lines.length);
  return jobs;
}

function findFirstNonCommentMatch(
  text: string,
  patterns: readonly RegExp[]
): { match: string; index: number } | null {
  for (const re of patterns) {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      if (!isCommentLine(text, m.index)) {
        return { match: m[0], index: m.index };
      }
    }
  }
  return null;
}

function isEphemeralTestWorkflowJob(jobName: string, jobText: string): boolean {
  if (DEPLOY_JOB_NAME_RE.test(jobName)) return false;
  if (WORKFLOW_DB_SECRET_RE.test(jobText)) return false;
  return WORKFLOW_EPHEMERAL_DB_RE.test(jobText);
}

export const auditor: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcSeam — Database Migration, Lock, Backup & Schema Safety Auditor',
  description:
    'Detects blocking SQL DDL locks (non-concurrent indexes, NOT NULL without DEFAULT, column type rewrites), destructive DROP COLUMN/SCHEMA or unbounded UPDATEs, destructive ORM reset commands in CI/scripts, and exposed DB backups or unsafe ORM/TLS connection configs.',
  bugClasses: [
    'migration-unsafe-table-lock-ddl',
    'migration-destructive-column-or-schema-drop',
    'orm-destructive-reset-in-ci-or-script',
    'db-backup-and-connection-safety-gap'
  ],
  run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    const repoHasD1Wrangler = getProductionFiles(ctx).some((f) => {
      const p = f.relPath.replace(/\\/g, '/').toLowerCase();
      return /(?:^|\/)wrangler\.(?:toml|jsonc|json)$/.test(p) && /\bd1_databases\b/i.test(f.readText());
    });

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_DIR_RE.test(normPath)) continue;
      if (TEST_OR_AUDITOR_RE.test(normPath)) continue;

      const base = path.posix.basename(normPath);

      // 4A. Committed database dump/backup files (especially under public/static)
      if (COMMITTED_BACKUP_RE.test(normPath) || PUBLIC_DUMP_FILE_RE.test(normPath)) {
        checksEvaluated++;
        findings.push({
          id: `db-backup-and-connection-safety-gap-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'db-backup-and-connection-safety-gap',
          severity: 'P1',
          title: `Database dump or backup file committed in ${normPath}`,
          detail:
            'Committing SQL backup/dump files to source control or placing them in a web-served public directory risks leaking production customer records and credentials.',
          evidence: normPath,
          filePath: normPath,
          line: 1,
          recommendation:
            'Remove database dumps from Git and public directories, store encrypted backups in private object storage with retention policies, and add *.dump / *.sql.bak to .gitignore.'
        });
        continue;
      }

      const isSql = SQL_FILE_RE.test(normPath) && !SQL_SKIP_RE.test(normPath);
      const isPackageJson = base === 'package.json';
      const isWorkflow = WORKFLOW_RE.test(normPath);
      const isDockerfile = DOCKERFILE_RE.test(normPath) && !base.endsWith('.md');
      const isShell = SHELL_SCRIPT_RE.test(normPath);
      const isCodeOrCfg = CODE_OR_CONFIG_RE.test(normPath) && !base.endsWith('.example') && !base.includes('.env.example');

      if (!isSql && !isPackageJson && !isWorkflow && !isDockerfile && !isShell && !isCodeOrCfg) continue;

      const text = file.readText();
      if (!text) continue;

      // Only count general code/config files as evaluated when they have DB/ORM/dump signals
      const hasDbConfigSignal =
        isSql ||
        isPackageJson ||
        isWorkflow ||
        isDockerfile ||
        isShell ||
        /(?:sslmode=disable|synchronize\s*:\s*true|\.sync\s*\(|pg_dump|mysqldump|mongodump|prisma|drizzle|typeorm|sequelize)/i.test(
          text
        );
      if (!hasDbConfigSignal) continue;
      checksEvaluated++;

      // 1 & 2. SQL Migration DDL Lock & Destructive Column/Schema Drop checks
      if (isSql) {
        const statements = lexSqlStatements(text);

        const createdTables = new Set<string>();
        for (const stmt of statements) {
          SQL_CREATE_TABLE_RE.lastIndex = 0;
          let tm: RegExpExecArray | null;
          while ((tm = SQL_CREATE_TABLE_RE.exec(stmt.codeOnly)) !== null) {
            if (tm[1]) createdTables.add(normalizeTableName(tm[1]));
          }
        }

        if (!SQL_APPROVED_LOCK_RE.test(text)) {
          // SQLite / Cloudflare D1 does not support `CREATE INDEX CONCURRENTLY`.
          const isSqliteD1Migration =
            (repoHasD1Wrangler || /-->\s*statement-breakpoint/.test(text)) &&
            !/\b(?:CONCURRENTLY|SERIAL|TIMESTAMPTZ|JSONB|UUID|ENABLE\s+ROW\s+LEVEL\s+SECURITY|CREATE\s+POLICY)\b/i.test(
              text
            ) &&
            (/`[^`]+`/.test(text) || /\bINTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\b/i.test(text));
          for (const stmt of statements) {
            let lockHit: string | null = null;
            const idxMatch = SQL_CREATE_INDEX_RE.exec(stmt.codeOnly);
            if (!isSqliteD1Migration && idxMatch?.[1] && !createdTables.has(normalizeTableName(idxMatch[1]))) {
              lockHit = idxMatch[0];
            } else {
              const alterHead = SQL_ALTER_TABLE_HEAD_RE.exec(stmt.codeOnly);
              if (alterHead?.[1] && alterHead[2]) {
                const targetTable = normalizeTableName(alterHead[1]);
                if (!createdTables.has(targetTable)) {
                  const actions = splitTopLevelCommas(alterHead[2].replace(/;\s*$/, ''));
                  for (const action of actions) {
                    const addColMatch = SQL_ADD_COL_ACTION_RE.exec(action);
                    if (
                      addColMatch &&
                      !/\bDEFAULT\b/i.test(action) &&
                      !/\bGENERATED\s+ALWAYS\b/i.test(action)
                    ) {
                      lockHit = `ALTER TABLE ${alterHead[1]} ${action}`;
                      break;
                    }
                    const alterTypeMatch = SQL_ALTER_COL_TYPE_ACTION_RE.exec(action);
                    if (alterTypeMatch) {
                      lockHit = `ALTER TABLE ${alterHead[1]} ${action}`;
                      break;
                    }
                  }
                }
              }
            }

            if (lockHit) {
              findings.push({
                id: `migration-unsafe-table-lock-ddl-${normPath}`,
                auditorId: AUDITOR_ID,
                bugClass: 'migration-unsafe-table-lock-ddl',
                severity: 'P1',
                title: `Blocking table-lock DDL in SQL migration ${normPath}`,
                detail:
                  'Migration executes CREATE INDEX without CONCURRENTLY on an existing table, ADD COLUMN ... NOT NULL without DEFAULT, or ALTER COLUMN ... TYPE, which acquires heavy locks and can cause production downtime.',
                evidence: lockHit.replace(/\s+/g, ' ').slice(0, 120),
                filePath: normPath,
                line: findLineNumber(text, stmt.startIndex),
                recommendation:
                  'Use CREATE INDEX CONCURRENTLY, add nullable columns or explicit DEFAULT values before backfilling NOT NULL, and use expand-and-contract migrations for column type changes (or annotate `-- prodweld-approved-lock`).'
              });
              break;
            }
          }
        }

        if (!SQL_APPROVED_DESTRUCTIVE_RE.test(text)) {
          const addedColsByTable = new Map<string, Set<string>>();
          for (const stmt of statements) {
            const coreSql = stripLeadingSqlCte(stmt.codeOnly);
            recordAddedColumnsFromAlter(coreSql, addedColsByTable);
            let destructiveHit: string | null = null;
            const dropDbMatch = SQL_DROP_DB_OR_SCHEMA_RE.exec(coreSql);
            const dropColMatch = SQL_DROP_COLUMN_RE.exec(coreSql);
            if (dropDbMatch) {
              destructiveHit = dropDbMatch[0];
            } else if (dropColMatch) {
              destructiveHit = dropColMatch[0];
            } else if (
              SQL_UPDATE_SET_RE.test(coreSql) &&
              !hasTopLevelSqlKeyword(coreSql, 'WHERE') &&
              !isBackfillOfColumnsAddedOnSameTable(coreSql, addedColsByTable)
            ) {
              destructiveHit = stmt.text;
            }

            if (destructiveHit) {
              findings.push({
                id: `migration-destructive-column-or-schema-drop-${normPath}`,
                auditorId: AUDITOR_ID,
                bugClass: 'migration-destructive-column-or-schema-drop',
                severity: 'P0',
                title: `Destructive SQL migration (DROP COLUMN/SCHEMA or unbounded UPDATE) in ${normPath}`,
                detail:
                  'Migration drops a database/schema/column or runs UPDATE ... SET without a WHERE clause, risking irreversible data loss and zero-downtime deployment crashes.',
                evidence: destructiveHit.replace(/\s+/g, ' ').slice(0, 120),
                filePath: normPath,
                line: findLineNumber(text, stmt.startIndex),
                recommendation:
                  'Verify PITR/backups, add explicit WHERE filters on UPDATEs, decouple column removal across two deploys, or mark audited intentional changes with `-- prodweld-approved-destructive`.'
              });
              break;
            }
          }
        }
      }

      // 3. Destructive ORM reset commands in package.json, CI workflows, Dockerfiles, or shell scripts
      if (isPackageJson) {
        try {
          const parsed = JSON.parse(text) as { scripts?: Record<string, unknown> };
          if (parsed.scripts && typeof parsed.scripts === 'object') {
            for (const [scriptName, cmdVal] of Object.entries(parsed.scripts)) {
              if (typeof cmdVal !== 'string') continue;
              const hasShellChain = SHELL_CHAIN_RE.test(cmdVal);
              const isLocalSupabaseReset =
                !PROD_OR_DEPLOY_SCRIPT_NAME_RE.test(scriptName) &&
                /^supabase\s+db\s+reset\b/i.test(cmdVal.trim()) &&
                !hasShellChain &&
                !REMOTE_RESET_FLAG_RE.test(cmdVal);
              const isLocalDevScript =
                !hasShellChain &&
                ((LOCAL_DEV_SCRIPT_NAME_RE.test(scriptName) && !PROD_OR_DEPLOY_SCRIPT_NAME_RE.test(scriptName)) ||
                  isLocalSupabaseReset);
              ORM_ALWAYS_DANGEROUS_RE.lastIndex = 0;
              const alwaysHit = ORM_ALWAYS_DANGEROUS_RE.exec(cmdVal);
              ORM_RESET_RE.lastIndex = 0;
              const resetHit = ORM_RESET_RE.exec(cmdVal);
              const hit = alwaysHit ?? resetHit;
              if (hit && (alwaysHit || (resetHit && (!isLocalDevScript || REMOTE_RESET_FLAG_RE.test(cmdVal))))) {
                findings.push({
                  id: `orm-destructive-reset-in-ci-or-script-${normPath}`,
                  auditorId: AUDITOR_ID,
                  bugClass: 'orm-destructive-reset-in-ci-or-script',
                  severity: 'P0',
                  title: `Destructive ORM reset/drop command in ${normPath} script "${scriptName}"`,
                  detail:
                    'Package script runs a destructive database reset or schema-drop command (e.g. prisma migrate reset, --force-reset, --accept-data-loss, drizzle-kit push --force, or db:drop) that can wipe production data.',
                  evidence: `"${scriptName}": "${hit[0].slice(0, 100)}"`,
                  filePath: normPath,
                  line: findLineNumber(text, Math.max(0, text.indexOf(hit[0]))),
                  recommendation:
                    'Use non-destructive versioned migrations (`prisma migrate deploy` / `drizzle-kit migrate`) in production scripts and isolate any local reset helpers behind explicit dev-only guards.'
                });
                break;
              }
            }
          }
        } catch {
          // Malformed JSON handled by other auditors
        }
      } else if (isWorkflow) {
        const jobs = parseWorkflowJobs(text);
        let wfHit: { match: string; index: number } | null = null;
        if (jobs.length > 0) {
          for (const job of jobs) {
            const hit = findFirstNonCommentMatch(job.text, [ORM_ALWAYS_DANGEROUS_RE, ORM_RESET_RE]);
            if (hit && !isEphemeralTestWorkflowJob(job.name, job.text)) {
              wfHit = { match: hit.match, index: job.startIndex + hit.index };
              break;
            }
          }
        } else {
          wfHit = findFirstNonCommentMatch(text, [ORM_ALWAYS_DANGEROUS_RE, ORM_RESET_RE]);
        }

        if (wfHit) {
          findings.push({
            id: `orm-destructive-reset-in-ci-or-script-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: 'orm-destructive-reset-in-ci-or-script',
            severity: 'P0',
            title: `Destructive ORM reset/drop command in ${normPath}`,
            detail:
              'Workflow invokes a destructive database wipe/reset command outside an ephemeral local test container, risking catastrophic production data loss if executed against a live database.',
            evidence: wfHit.match.trim().slice(0, 120),
            filePath: normPath,
            line: findLineNumber(text, wfHit.index),
            recommendation:
              'Replace reset/force-push commands with forward-only `prisma migrate deploy` / versioned SQL migrations and verify backup snapshots before schema changes.'
          });
        }
      } else if (isDockerfile || isShell) {
        const scriptStem = base.replace(/\.sh$/i, '');
        const isLocalDevShell =
          isShell &&
          !DEPLOY_JOB_NAME_RE.test(scriptStem) &&
          LOCAL_DEV_SHELL_SCRIPT_RE.test(normPath) &&
          !REMOTE_RESET_FLAG_RE.test(text) &&
          !(/DATABASE_URL/i.test(text) && !LOCALHOST_HOST_RE.test(text));
        const hit = isLocalDevShell
          ? findFirstNonCommentMatch(text, [ORM_ALWAYS_DANGEROUS_RE])
          : findFirstNonCommentMatch(text, [ORM_ALWAYS_DANGEROUS_RE, ORM_RESET_RE]);
        if (hit) {
          findings.push({
            id: `orm-destructive-reset-in-ci-or-script-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: 'orm-destructive-reset-in-ci-or-script',
            severity: 'P0',
            title: `Destructive ORM reset/drop command in ${normPath}`,
            detail:
              'Workflow, container, or shell script invokes a destructive database wipe/reset command, risking catastrophic production data loss if executed against a live database.',
            evidence: hit.match.trim().slice(0, 120),
            filePath: normPath,
            line: findLineNumber(text, hit.index),
            recommendation:
              'Replace reset/force-push commands with forward-only `prisma migrate deploy` / versioned SQL migrations and verify backup snapshots before schema changes.'
          });
        }
      }

      // 4B/C/D. Backup export to public dir, sslmode=disable on remote DB, or destructive ORM auto-sync
      let dbSafetyHit: { index: number; evidence: string; detail: string } | null = null;
      const scanText = JS_TS_FILE_RE.test(normPath) ? getStrippedCode(file) : text;

      const dumpHit = findFirstNonCommentMatch(scanText, [DUMP_TO_PUBLIC_RE]);
      if (dumpHit) {
        dbSafetyHit = {
          index: dumpHit.index,
          evidence: dumpHit.match.trim().slice(0, 120),
          detail:
            'Database backup command writes an unencrypted dump directly into a public/static web directory where anyone can download it.'
        };
      }

      if (!dbSafetyHit && !base.endsWith('.example') && !base.includes('.env.example')) {
        DB_URL_SSLMODE_DISABLE_RE.lastIndex = 0;
        let sm: RegExpExecArray | null;
        while ((sm = DB_URL_SSLMODE_DISABLE_RE.exec(scanText)) !== null) {
          if (isCommentLine(scanText, sm.index)) continue;
          if (LOCALHOST_HOST_RE.test(sm[0])) continue;
          dbSafetyHit = {
            index: sm.index,
            evidence: 'Database URL configured with sslmode=disable',
            detail:
              'Remote database connection string explicitly disables TLS encryption (sslmode=disable), exposing credentials and customer data to network interception.'
          };
          break;
        }
      }

      if (!dbSafetyHit && isCodeOrCfg) {
        if (TYPEORM_CTX_RE.test(scanText)) {
          TYPEORM_SYNC_TRUE_RE.lastIndex = 0;
          let tsMatch: RegExpExecArray | null;
          while ((tsMatch = TYPEORM_SYNC_TRUE_RE.exec(scanText)) !== null) {
            if (isCommentLine(scanText, tsMatch.index)) continue;
            if (isInsideDevTestIfGuard(scanText, tsMatch.index)) continue;
            dbSafetyHit = {
              index: tsMatch.index,
              evidence: tsMatch[0],
              detail:
                'TypeORM synchronize: true is unconditionally enabled, which can automatically drop columns and destroy production data on application startup.'
            };
            break;
          }
        }
        if (!dbSafetyHit) {
          SEQUELIZE_FORCE_SYNC_RE.lastIndex = 0;
          let seqMatch: RegExpExecArray | null;
          while ((seqMatch = SEQUELIZE_FORCE_SYNC_RE.exec(scanText)) !== null) {
            if (isCommentLine(scanText, seqMatch.index)) continue;
            if (isInsideDevTestIfGuard(scanText, seqMatch.index)) continue;
            dbSafetyHit = {
              index: seqMatch.index,
              evidence: seqMatch[0].replace(/\s+/g, ' ').slice(0, 120),
              detail:
                'Sequelize .sync({ force: true }) drops and recreates every database table on boot, causing immediate total data loss in production.'
            };
            break;
          }
        }
      }

      if (dbSafetyHit) {
        findings.push({
          id: `db-backup-and-connection-safety-gap-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'db-backup-and-connection-safety-gap',
          severity: 'P1',
          title: `Database backup or connection safety gap in ${normPath}`,
          detail: dbSafetyHit.detail,
          evidence: dbSafetyHit.evidence,
          filePath: normPath,
          line: findLineNumber(text, dbSafetyHit.index),
          recommendation:
            'Store encrypted backups outside web roots, require sslmode=require/verify-full for remote databases, and disable synchronize: true / force: true in favor of reviewed migrations.'
        });
      }
    }

    if (checksEvaluated === 0) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'No SQL migrations, ORM configs, or DB CI/backup files detected in repository',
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
