import { getStrippedCode } from '../auditors/repo/lexingHelpers.js';
import type {
  DbColumnSchema,
  DbDialect,
  DbSchemaGraph,
  DbTableSchema,
  RepoFileEntry,
  RlsOp,
  RlsPolicySummary
} from '../types.js';

const SKIP_PATH_RE = /(?:^|\/)(?:node_modules|\.git|dist|out|coverage|__tests__|__mocks__|fixtures)\/|\.(?:test|spec|auditor)\.[^/]+$/i;
const SQL_EXT_RE = /\.sql$/i;
const CODE_EXT_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;
const PRISMA_RE = /(?:^|\/)schema\.prisma$/i;

const TENANT_KEY_RE =
  /^(?:user_?id|owner_?id|tenant_?id|org_?id|organization_?id|account_?id|workspace_?id|team_?id|customer_?id|member_?id|author_?id|created_?by)$/i;
const PRIVILEGED_COL_RE =
  /^(?:role|roles|is_?admin|admin|is_?superadmin|superadmin|permissions?|scopes?|plan|tier|credits?|balance|wallet_?balance|quota|subscription_?status|stripe_?customer_?id|is_?verified|verified|approved|is_?pro)$/i;
const PII_COL_RE =
  /^(?:email|e_?mail|phone|phone_?number|mobile|ssn|social_?security|dob|date_?of_?birth|address|street|zip|postal|passport|license|tax_?id|ip_?address|full_?name|first_?name|last_?name|birth_?date)$/i;
const SECRET_COL_RE =
  /^(?:password|password_?hash|pass_?hash|hashed_?password|secret|api_?key|token|access_?token|refresh_?token|private_?key|signing_?secret|salt|otp|mfa_?secret|two_?factor_?secret|recovery_?codes?)$/i;

const NON_POSTGRES_DDL_RE =
  /\b(?:INTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT|AUTO_INCREMENT|ENGINE\s*=\s*InnoDB|PRAGMA\s+\w+)\b/i;

function classifyColumn(name: string, normalizedType: string, isPrimaryKey: boolean): DbColumnSchema {
  return {
    name,
    normalizedType,
    isPrimaryKey,
    isTenantKey: TENANT_KEY_RE.test(name),
    isPrivileged: PRIVILEGED_COL_RE.test(name),
    isPii: PII_COL_RE.test(name),
    isSecret: SECRET_COL_RE.test(name)
  };
}

function unquoteSqlIdent(raw: string): string {
  return raw.trim().replace(/^["`[\]]+|["`[\]]+$/g, '').toLowerCase();
}

function parseQualifiedSqlName(raw: string): { schemaName: string; name: string } {
  const cleaned = raw.trim();
  const dotIdx = cleaned.indexOf('.');
  if (dotIdx >= 0) {
    const schemaName = unquoteSqlIdent(cleaned.slice(0, dotIdx)) || 'public';
    const name = unquoteSqlIdent(cleaned.slice(dotIdx + 1));
    return { schemaName, name };
  }
  return { schemaName: 'public', name: unquoteSqlIdent(cleaned) };
}

function makeTableKey(schemaName: string, name: string): string {
  const s = schemaName.toLowerCase();
  const n = name.toLowerCase();
  return s === 'public' ? n : `${s}.${n}`;
}

function findLineNumber(text: string, index: number): number {
  let line = 1;
  const limit = Math.min(index, text.length);
  for (let i = 0; i < limit; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

export function stripSqlCommentsPreserveLines(sql: string): string {
  let out = '';
  let i = 0;
  const len = sql.length;
  let inSingle = false;
  let inDouble = false;
  let dollarTag: string | null = null;

  while (i < len) {
    const ch = sql[i]!;
    const next = sql[i + 1];

    if (dollarTag) {
      if (sql.startsWith(dollarTag, i)) {
        out += dollarTag;
        i += dollarTag.length;
        dollarTag = null;
        continue;
      }
      out += ch;
      i++;
      continue;
    }

    if (inSingle) {
      out += ch;
      if (ch === "'" && next === "'") {
        out += next;
        i += 2;
        continue;
      }
      if (ch === "'") inSingle = false;
      i++;
      continue;
    }

    if (inDouble) {
      out += ch;
      if (ch === '"' && next === '"') {
        out += next;
        i += 2;
        continue;
      }
      if (ch === '"') inDouble = false;
      i++;
      continue;
    }

    if (ch === '-' && next === '-') {
      out += '  ';
      i += 2;
      while (i < len && sql[i] !== '\n' && sql[i] !== '\r') {
        out += ' ';
        i++;
      }
      continue;
    }

    if (ch === '/' && next === '*') {
      out += '  ';
      i += 2;
      while (i < len) {
        if (sql[i] === '*' && sql[i + 1] === '/') {
          out += '  ';
          i += 2;
          break;
        }
        out += sql[i] === '\n' || sql[i] === '\r' ? sql[i] : ' ';
        i++;
      }
      continue;
    }

    if (ch === "'") {
      inSingle = true;
      out += ch;
      i++;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      out += ch;
      i++;
      continue;
    }
    if (ch === '$') {
      const m = /^\$([A-Za-z0-9_]*)\$/.exec(sql.slice(i));
      if (m) {
        dollarTag = m[0];
        out += dollarTag;
        i += dollarTag.length;
        continue;
      }
    }

    out += ch;
    i++;
  }

  return out;
}

interface SqlStatement {
  text: string;
  line: number;
}

function splitSqlStatements(sql: string): SqlStatement[] {
  const stripped = stripSqlCommentsPreserveLines(sql);
  const stmts: SqlStatement[] = [];
  let start = 0;
  let i = 0;
  const len = stripped.length;
  let inSingle = false;
  let inDouble = false;
  let dollarTag: string | null = null;

  while (i < len) {
    const ch = stripped[i]!;
    const next = stripped[i + 1];

    if (dollarTag) {
      if (stripped.startsWith(dollarTag, i)) {
        i += dollarTag.length;
        dollarTag = null;
        continue;
      }
      i++;
      continue;
    }

    if (inSingle) {
      if (ch === "'" && next === "'") {
        i += 2;
        continue;
      }
      if (ch === "'") inSingle = false;
      i++;
      continue;
    }

    if (inDouble) {
      if (ch === '"' && next === '"') {
        i += 2;
        continue;
      }
      if (ch === '"') inDouble = false;
      i++;
      continue;
    }

    if (ch === "'") {
      inSingle = true;
      i++;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      i++;
      continue;
    }
    if (ch === '$') {
      const m = /^\$([A-Za-z0-9_]*)\$/.exec(stripped.slice(i));
      if (m) {
        dollarTag = m[0];
        i += dollarTag.length;
        continue;
      }
    }

    if (ch === ';') {
      const raw = stripped.slice(start, i);
      const trimmed = raw.trim();
      if (trimmed) {
        const leadOffset = raw.search(/\S/);
        stmts.push({
          text: trimmed,
          line: findLineNumber(stripped, start + Math.max(0, leadOffset))
        });
      }
      start = i + 1;
    }
    i++;
  }

  const tail = stripped.slice(start);
  const trimmedTail = tail.trim();
  if (trimmedTail) {
    const leadOffset = tail.search(/\S/);
    stmts.push({
      text: trimmedTail,
      line: findLineNumber(stripped, start + Math.max(0, leadOffset))
    });
  }

  return stmts;
}

function extractBalancedParens(text: string, openIdx: number): { content: string; endIdx: number } | null {
  if (text[openIdx] !== '(') return null;
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = openIdx; i < text.length; i++) {
    const ch = text[i]!;
    const next = text[i + 1];
    if (inSingle) {
      if (ch === "'" && next === "'") {
        i++;
        continue;
      }
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '"' && next === '"') {
        i++;
        continue;
      }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      continue;
    }
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) {
        return { content: text.slice(openIdx + 1, i), endIdx: i };
      }
    }
  }
  return null;
}

function splitTopLevelCommas(text: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    const next = text[i + 1];
    if (inSingle) {
      if (ch === "'" && next === "'") {
        i++;
        continue;
      }
      if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '"' && next === '"') {
        i++;
        continue;
      }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      continue;
    }
    if (ch === '(') depth++;
    else if (ch === ')') depth = Math.max(0, depth - 1);
    else if (ch === ',' && depth === 0) {
      parts.push(text.slice(start, i).trim());
      start = i + 1;
    }
  }
  const last = text.slice(start).trim();
  if (last) parts.push(last);
  return parts;
}

function scrubSqlExpr(expr: string): string {
  const scrubbed = expr
    .replace(/'(?:[^']|'')*'/g, "'[STR]'")
    .replace(/\s+/g, ' ')
    .trim();
  return scrubbed.length > 160 ? `${scrubbed.slice(0, 157)}...` : scrubbed;
}

function isPermissiveTrueExpr(expr: string): boolean {
  const compact = expr.replace(/^\(+|\)+$/g, '').replace(/\s+/g, ' ').trim().toLowerCase();
  return compact === 'true' || compact === '1=1' || compact === '1 = 1';
}

function hasAuthUidCheck(expr: string): boolean {
  return /\bauth\.(?:uid|jwt|role)\s*\(|\bcurrent_setting\s*\(\s*['"]request\.jwt/i.test(expr);
}

function parseSqlColumns(body: string): DbColumnSchema[] {
  const items = splitTopLevelCommas(body);
  const pkCols = new Set<string>();
  const rawCols: Array<{ name: string; type: string; inlinePk: boolean }> = [];

  for (const item of items) {
    const pkConstraint = /^(?:CONSTRAINT\s+"?[A-Za-z0-9_]+"?\s+)?PRIMARY\s+KEY\s*\(([^)]+)\)/i.exec(item);
    if (pkConstraint?.[1]) {
      for (const col of pkConstraint[1].split(',')) {
        pkCols.add(unquoteSqlIdent(col));
      }
      continue;
    }
    if (/^(?:CONSTRAINT|UNIQUE|FOREIGN\s+KEY|CHECK|EXCLUDE|LIKE)\b/i.test(item)) {
      continue;
    }
    const colMatch = /^("?[A-Za-z_][A-Za-z0-9_$]*"?)\s+([A-Za-z0-9_]+(?:\s*\([^)]*\))?(?:\s*\[\s*\])?)/i.exec(
      item
    );
    if (!colMatch?.[1] || !colMatch[2]) continue;
    const name = unquoteSqlIdent(colMatch[1]);
    const normalizedType = colMatch[2].replace(/\s+/g, ' ').trim().toLowerCase();
    const inlinePk = /\bPRIMARY\s+KEY\b/i.test(item);
    rawCols.push({ name, type: normalizedType, inlinePk });
  }

  return rawCols.map((c) => classifyColumn(c.name, c.type, c.inlinePk || pkCols.has(c.name)));
}

function extractClauseExpr(stmt: string, keyword: 'USING' | 'WITH CHECK'): string | undefined {
  const re =
    keyword === 'USING'
      ? /\bUSING\s*\(/gi
      : /\bWITH\s+CHECK\s*\(/gi;
  let lastMatch: RegExpExecArray | null = null;
  let m: RegExpExecArray | null;
  while ((m = re.exec(stmt)) !== null) {
    lastMatch = m;
  }
  if (!lastMatch) return undefined;
  const openIdx = lastMatch.index + lastMatch[0].length - 1;
  const balanced = extractBalancedParens(stmt, openIdx);
  return balanced ? balanced.content : undefined;
}

function parsePolicyToRoles(stmt: string): string[] {
  const toMatch = /\bTO\s+([A-Za-z0-9_,"'\s]+?)(?=\s+(?:USING|WITH\s+CHECK)\b|$)/i.exec(stmt);
  if (!toMatch?.[1]) return [];
  return toMatch[1]
    .split(',')
    .map((r) => unquoteSqlIdent(r))
    .filter(Boolean);
}

function isPublicOrAnonRoles(roles: readonly string[]): boolean {
  if (roles.length === 0) return true; // PostgreSQL CREATE POLICY defaults to PUBLIC
  return roles.some((r) => r === 'public' || r === 'anon');
}

function isClientCallableRoles(roles: readonly string[]): boolean {
  if (roles.length === 0) return true; // PostgreSQL CREATE POLICY defaults to PUBLIC (includes anon & authenticated)
  return roles.some((r) => r === 'public' || r === 'anon' || r === 'authenticated');
}

const RAW_ADMIN_OR_SERVICE_PREDICATE_RE =
  /\b(?:service_role|is_admin|is_superadmin|has_role|admin_users)\b|\brole\s*(?:=|in\s*\([^)]*)\s*'(?:admin|owner|superadmin|service_role)'/i;

function hasAdminOrServiceRolePredicate(rawSql: string): boolean {
  return RAW_ADMIN_OR_SERVICE_PREDICATE_RE.test(rawSql);
}

function parsePrismaModels(
  file: RepoFileEntry,
  tables: Record<string, DbTableSchema>
): 'postgres' | 'sqlite-d1' | 'mysql' | null {
  const raw = file.readText();
  const text = raw.replace(/\/\/[^\r\n]*/g, (m) => ' '.repeat(m.length));
  let detectedDialect: 'postgres' | 'sqlite-d1' | 'mysql' | null = null;
  const providerMatch = /\bprovider\s*=\s*["']([^"']+)["']/i.exec(text);
  if (providerMatch?.[1]) {
    const p = providerMatch[1].toLowerCase();
    if (p.includes('postgres')) detectedDialect = 'postgres';
    else if (p.includes('sqlite')) detectedDialect = 'sqlite-d1';
    else if (p.includes('mysql')) detectedDialect = 'mysql';
  }

  const modelRe = /\bmodel\s+([A-Za-z0-9_]+)\s*\{/g;
  let mm: RegExpExecArray | null;
  while ((mm = modelRe.exec(text)) !== null) {
    const modelName = mm[1]!;
    const line = findLineNumber(text, mm.index);
    const openBrace = text.indexOf('{', mm.index);
    let depth = 0;
    let closeBrace = -1;
    for (let i = openBrace; i < text.length; i++) {
      if (text[i] === '{') depth++;
      else if (text[i] === '}') {
        depth--;
        if (depth === 0) {
          closeBrace = i;
          break;
        }
      }
    }
    if (closeBrace < 0) continue;
    const body = text.slice(openBrace + 1, closeBrace);
    const mapMatch = /@@map\s*\(\s*["']([^"']+)["']\s*\)/.exec(body);
    const schemaMatch = /@@schema\s*\(\s*["']([^"']+)["']\s*\)/.exec(body);
    const tableName = (mapMatch?.[1] ?? modelName).toLowerCase();
    const schemaName = (schemaMatch?.[1] ?? 'public').toLowerCase();
    const key = makeTableKey(schemaName, tableName);

    const compositeIdMatch = /@@id\s*\(\s*\[([^\]]+)\]\s*\)/.exec(body);
    const compositeIds = new Set(
      (compositeIdMatch?.[1] ?? '')
        .split(',')
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean)
    );

    const columns: DbColumnSchema[] = [];
    for (const rawLine of body.split(/\r?\n/)) {
      const trimmed = rawLine.trim();
      if (!trimmed || trimmed.startsWith('@@')) continue;
      const fieldMatch = /^([A-Za-z_][A-Za-z0-9_]*)\s+([A-Za-z0-9_?[\]]+)(.*)$/.exec(trimmed);
      if (!fieldMatch?.[1] || !fieldMatch[2]) continue;
      const fieldName = fieldMatch[1].toLowerCase();
      const fieldType = fieldMatch[2];
      const attrs = fieldMatch[3] ?? '';
      // Skip virtual relation fields unless they are scalar types
      const baseType = fieldType.replace(/[?[\]]/g, '');
      const isScalar = /^(?:String|Int|BigInt|Float|Decimal|Boolean|DateTime|Json|Bytes)$/i.test(baseType);
      if (!isScalar && /\[\]/.test(fieldType)) continue;
      if (!isScalar && /@relation\b/.test(attrs)) continue;
      const isPk = /@id\b/.test(attrs) || compositeIds.has(fieldName);
      columns.push(classifyColumn(fieldName, baseType.toLowerCase(), isPk));
    }

    if (!tables[key]) {
      tables[key] = {
        name: tableName,
        schemaName,
        schemaSource: 'prisma',
        filePath: file.relPath.replace(/\\/g, '/'),
        line,
        columns,
        rlsEnabled: false,
        rlsPolicies: [],
        supabaseClientRefs: [],
        ormClientRefs: []
      };
    }
  }

  return detectedDialect;
}

function parseDrizzleTables(
  file: RepoFileEntry,
  tables: Record<string, DbTableSchema>
): 'postgres' | 'sqlite-d1' | 'mysql' | null {
  const raw = file.readText();
  if (!/(?:pgTable|sqliteTable|mysqlTable|pgSchema)\s*\(/.test(raw)) return null;
  const text = getStrippedCode(file);
  let detectedDialect: 'postgres' | 'sqlite-d1' | 'mysql' | null = null;

  const schemaVarMap = new Map<string, string>();
  for (const sm of text.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*pgSchema\s*\(\s*['"]([^'"]+)['"]\s*\)/g)) {
    if (sm[1] && sm[2]) {
      schemaVarMap.set(sm[1], sm[2].toLowerCase());
    }
  }

  const tableCallRe = /\b(pgTable|sqliteTable|mysqlTable|([A-Za-z_$][A-Za-z0-9_$]*)\.table)\s*\(\s*['"]([A-Za-z0-9_]+)['"]\s*,\s*\{/g;
  let tm: RegExpExecArray | null;
  while ((tm = tableCallRe.exec(text)) !== null) {
    const fnName = tm[1]!;
    const schemaVar = tm[2];
    const tableName = tm[3]!.toLowerCase();
    const schemaName = schemaVar ? (schemaVarMap.get(schemaVar) ?? 'public') : 'public';
    if (fnName === 'pgTable' || schemaVar) detectedDialect ??= 'postgres';
    else if (fnName === 'sqliteTable') detectedDialect ??= 'sqlite-d1';
    else if (fnName === 'mysqlTable') detectedDialect ??= 'mysql';

    const line = findLineNumber(text, tm.index);
    const openBrace = text.indexOf('{', tm.index + tm[0].length - 1);
    let depth = 0;
    let closeBrace = -1;
    for (let i = openBrace; i < text.length; i++) {
      if (text[i] === '{') depth++;
      else if (text[i] === '}') {
        depth--;
        if (depth === 0) {
          closeBrace = i;
          break;
        }
      }
    }
    if (closeBrace < 0) continue;
    const body = text.slice(openBrace + 1, closeBrace);
    const columns: DbColumnSchema[] = [];

    for (const part of splitTopLevelCommas(body)) {
      const propMatch = /^([A-Za-z_$][A-Za-z0-9_$]*)\s*:\s*([A-Za-z0-9_.$]+)\s*\(([\s\S]*)$/.exec(part);
      if (!propMatch?.[1] || !propMatch[2]) continue;
      const propName = propMatch[1].toLowerCase();
      const builder = propMatch[2].toLowerCase();
      const rest = propMatch[3] ?? '';
      const sqlNameMatch = /^\s*['"]([A-Za-z0-9_]+)['"]/.exec(rest);
      const colName = (sqlNameMatch?.[1] ?? propName).toLowerCase();
      const isPk = /\.primaryKey\s*\(/.test(part);
      columns.push(classifyColumn(colName, builder, isPk));
    }

    const key = makeTableKey(schemaName, tableName);
    if (!tables[key]) {
      tables[key] = {
        name: tableName,
        schemaName,
        schemaSource: 'drizzle',
        filePath: file.relPath.replace(/\\/g, '/'),
        line,
        columns,
        rlsEnabled: false,
        rlsPolicies: [],
        supabaseClientRefs: [],
        ormClientRefs: []
      };
    }
  }

  return detectedDialect;
}

function getOrCreateSqlTable(
  tables: Record<string, DbTableSchema>,
  schemaName: string,
  name: string,
  filePath: string,
  line: number
): DbTableSchema {
  const key = makeTableKey(schemaName, name);
  if (!tables[key]) {
    tables[key] = {
      name,
      schemaName,
      schemaSource: 'sql-migration',
      filePath,
      line,
      columns: [],
      rlsEnabled: false,
      rlsPolicies: [],
      supabaseClientRefs: [],
      ormClientRefs: []
    };
  }
  return tables[key]!;
}

export function extractDbSchemaGraph(files: readonly RepoFileEntry[]): DbSchemaGraph {
  const tables: Record<string, DbTableSchema> = {};
  const droppedTables = new Set<string>();
  const securityDefinerFunctions: DbSchemaGraph['securityDefinerFunctions'] = [];
  const viewsWithoutSecurityInvoker: DbSchemaGraph['viewsWithoutSecurityInvoker'] = [];

  let hasSupabaseSignal = false;
  let hasD1Wrangler = false;
  let hasSqliteDdl = false;
  let hasMysqlDdl = false;
  let hasPostgresDdl = false;
  let ormDialect: 'postgres' | 'sqlite-d1' | 'mysql' | null = null;

  const sqlFiles: RepoFileEntry[] = [];
  const codeFiles: RepoFileEntry[] = [];

  for (const file of files) {
    const rel = file.relPath.replace(/\\/g, '/');
    const lower = rel.toLowerCase();
    if (SKIP_PATH_RE.test(lower)) continue;

    if (lower.includes('supabase/config.toml') || lower.includes('supabase/migrations/')) {
      hasSupabaseSignal = true;
    }
    if (lower === 'package.json' || lower.endsWith('/package.json')) {
      const txt = file.readText();
      if (/@supabase\/|postgrest/i.test(txt)) hasSupabaseSignal = true;
    }
    if (/(?:^|\/)wrangler\.(?:toml|json|jsonc)$/i.test(lower)) {
      if (/d1_databases/i.test(file.readText())) hasD1Wrangler = true;
    }
    if (PRISMA_RE.test(lower)) {
      const d = parsePrismaModels(file, tables);
      if (d) ormDialect ??= d;
    } else if (SQL_EXT_RE.test(lower)) {
      sqlFiles.push(file);
    } else if (CODE_EXT_RE.test(lower)) {
      codeFiles.push(file);
      const d = parseDrizzleTables(file, tables);
      if (d) ormDialect ??= d;
      const txt = file.readText();
      if (/@supabase\/|SUPABASE_SERVICE_ROLE_KEY|SUPABASE_ANON_KEY/i.test(txt)) {
        hasSupabaseSignal = true;
      }
    }
  }

  // Sort SQL migrations chronologically
  sqlFiles.sort((a, b) =>
    a.relPath.replace(/\\/g, '/').localeCompare(b.relPath.replace(/\\/g, '/'), 'en', { numeric: true })
  );

  for (const file of sqlFiles) {
    const rel = file.relPath.replace(/\\/g, '/');
    const rawSql = file.readText();
    if (!rawSql.trim()) continue;

    if (
      /\bauth\.uid\s*\(|\bstorage\.(?:buckets|objects)\b|\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b|\bCREATE\s+POLICY\b/i.test(
        rawSql
      )
    ) {
      hasSupabaseSignal = true;
    }
    if (/\bINTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\b|\bPRAGMA\s+\w+/i.test(rawSql)) {
      hasSqliteDdl = true;
    }
    if (/\bAUTO_INCREMENT\b|\bENGINE\s*=\s*InnoDB\b/i.test(rawSql)) {
      hasMysqlDdl = true;
    }
    if (/\b(?:BIGSERIAL|SERIAL|UUID|JSONB|TIMESTAMPTZ)\b|\bSECURITY\s+DEFINER\b/i.test(rawSql)) {
      hasPostgresDdl = true;
    }

    const statements = splitSqlStatements(rawSql);
    for (const stmt of statements) {
      const s = stmt.text;

      // 1. CREATE TABLE
      const createTableMatch =
        /^CREATE\s+(?:TEMP(?:ORARY)?\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_."`[\]]+)\s*\(/i.exec(
          s
        );
      if (createTableMatch?.[1]) {
        const { schemaName, name } = parseQualifiedSqlName(createTableMatch[1]);
        const key = makeTableKey(schemaName, name);
        droppedTables.delete(key);
        const openIdx = createTableMatch[0].length - 1;
        const balanced = extractBalancedParens(s, openIdx);
        const cols = balanced ? parseSqlColumns(balanced.content) : [];
        const table = getOrCreateSqlTable(tables, schemaName, name, rel, stmt.line);
        table.schemaSource = 'sql-migration';
        table.filePath = rel;
        table.line = stmt.line;
        if (cols.length > 0) {
          const existingNames = new Set(table.columns.map((c) => c.name));
          for (const col of cols) {
            if (!existingNames.has(col.name)) table.columns.push(col);
          }
        }
        continue;
      }

      // 1b. DROP TABLE (chronological schema replay removes obsolete tables)
      const dropTableMatch =
        /^DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?([A-Za-z0-9_."`[\]]+)/i.exec(s);
      if (dropTableMatch?.[1]) {
        const { schemaName, name } = parseQualifiedSqlName(dropTableMatch[1]);
        const key = makeTableKey(schemaName, name);
        delete tables[key];
        droppedTables.add(key);
        continue;
      }

      // 2. ALTER TABLE
      const alterTableMatch =
        /^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([A-Za-z0-9_."`[\]]+)\s+([\s\S]+)$/i.exec(
          s
        );
      if (alterTableMatch?.[1] && alterTableMatch[2]) {
        const { schemaName, name } = parseQualifiedSqlName(alterTableMatch[1]);
        const rest = alterTableMatch[2];
        const table = getOrCreateSqlTable(tables, schemaName, name, rel, stmt.line);

        if (/\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b/i.test(rest)) {
          table.rlsEnabled = true;
          table.rlsExplicitlyDisabled = false;
        }
        if (/\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b/i.test(rest)) {
          table.rlsEnabled = false;
          table.rlsExplicitlyDisabled = true;
        }

        for (const addMatch of rest.matchAll(
          /\bADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?("?[A-Za-z_][A-Za-z0-9_$]*"?)\s+([A-Za-z0-9_]+(?:\s*\([^)]*\))?)/gi
        )) {
          if (addMatch[1] && addMatch[2]) {
            const colName = unquoteSqlIdent(addMatch[1]);
            if (
              !/^(?:constraint|primary|unique|foreign|check)$/i.test(colName) &&
              !table.columns.some((c) => c.name === colName)
            ) {
              table.columns.push(
                classifyColumn(colName, addMatch[2].toLowerCase(), /\bPRIMARY\s+KEY\b/i.test(rest))
              );
            }
          }
        }

        for (const dropMatch of rest.matchAll(
          /\bDROP\s+(?:COLUMN\s+)?(?:IF\s+EXISTS\s+)?("?[A-Za-z_][A-Za-z0-9_$]*"?)/gi
        )) {
          if (dropMatch[1]) {
            const colName = unquoteSqlIdent(dropMatch[1]);
            table.columns = table.columns.filter((c) => c.name !== colName);
          }
        }
        continue;
      }

      // 3. CREATE POLICY
      const createPolicyMatch =
        /^CREATE\s+POLICY\s+(?:IF\s+NOT\s+EXISTS\s+)?("[^"]+"|[A-Za-z0-9_]+)\s+ON\s+([A-Za-z0-9_."`[\]]+)\b([\s\S]*)$/i.exec(
          s
        );
      if (createPolicyMatch?.[1] && createPolicyMatch[2]) {
        const policyName = unquoteSqlIdent(createPolicyMatch[1]);
        const { schemaName, name } = parseQualifiedSqlName(createPolicyMatch[2]);
        const tail = createPolicyMatch[3] ?? '';
        const table = getOrCreateSqlTable(tables, schemaName, name, rel, stmt.line);

        const isRestrictive = /\bAS\s+RESTRICTIVE\b/i.test(tail);
        const opMatch = /\bFOR\s+(ALL|SELECT|INSERT|UPDATE|DELETE)\b/i.exec(tail);
        const op = (opMatch?.[1]?.toUpperCase() ?? 'ALL') as RlsOp;
        const roles = parsePolicyToRoles(tail);
        const rawUsing = extractClauseExpr(tail, 'USING');
        const rawWithCheck = extractClauseExpr(tail, 'WITH CHECK');
        const usingExpr = rawUsing ? scrubSqlExpr(rawUsing) : '';
        const withCheckExpr = rawWithCheck ? scrubSqlExpr(rawWithCheck) : undefined;
        const combinedRaw = `${rawUsing ?? ''} ${rawWithCheck ?? ''}`;

        const summary: RlsPolicySummary = {
          name: policyName,
          op,
          filePath: rel,
          line: stmt.line,
          usingExpr,
          ...(withCheckExpr !== undefined ? { withCheckExpr } : {}),
          isPermissiveTrue:
            !isRestrictive &&
            ((rawUsing !== undefined && isPermissiveTrueExpr(rawUsing)) ||
              (rawWithCheck !== undefined && isPermissiveTrueExpr(rawWithCheck))),
          referencesAuthUid: hasAuthUidCheck(combinedRaw),
          targetsPublicOrAnon: isPublicOrAnonRoles(roles),
          targetsClientRole: isClientCallableRoles(roles),
          ...(roles.length > 0 ? { roles } : {}),
          ...(isRestrictive ? { isRestrictive: true } : {}),
          ...(hasAdminOrServiceRolePredicate(combinedRaw) ? { isAdminGated: true } : {})
        };

        // Replace existing policy if same name recreated after drop, or push
        const existingIdx = table.rlsPolicies.findIndex((p) => p.name === policyName);
        if (existingIdx >= 0) {
          table.rlsPolicies[existingIdx] = summary;
        } else {
          table.rlsPolicies.push(summary);
        }
        continue;
      }

      // 4. ALTER POLICY
      const alterPolicyMatch =
        /^ALTER\s+POLICY\s+("[^"]+"|[A-Za-z0-9_]+)\s+ON\s+([A-Za-z0-9_."`[\]]+)\b([\s\S]*)$/i.exec(
          s
        );
      if (alterPolicyMatch?.[1] && alterPolicyMatch[2]) {
        const policyName = unquoteSqlIdent(alterPolicyMatch[1]);
        const { schemaName, name } = parseQualifiedSqlName(alterPolicyMatch[2]);
        const tail = alterPolicyMatch[3] ?? '';
        const table = tables[makeTableKey(schemaName, name)];
        const existing = table?.rlsPolicies.find((p) => p.name === policyName);
        if (existing) {
          const roles = parsePolicyToRoles(tail);
          const rawUsing = extractClauseExpr(tail, 'USING');
          const rawWithCheck = extractClauseExpr(tail, 'WITH CHECK');
          if (rawUsing !== undefined) existing.usingExpr = scrubSqlExpr(rawUsing);
          if (rawWithCheck !== undefined) existing.withCheckExpr = scrubSqlExpr(rawWithCheck);
          if (roles.length > 0) {
            existing.targetsPublicOrAnon = isPublicOrAnonRoles(roles);
            existing.targetsClientRole = isClientCallableRoles(roles);
            existing.roles = roles;
          }
          if (rawUsing !== undefined || rawWithCheck !== undefined) {
            const rawCombined = `${rawUsing ?? ''} ${rawWithCheck ?? ''}`;
            const untouchedClause =
              rawUsing === undefined
                ? existing.usingExpr
                : rawWithCheck === undefined
                  ? (existing.withCheckExpr ?? '')
                  : '';
            const updatedAdminGate =
              hasAdminOrServiceRolePredicate(rawCombined) ||
              (untouchedClause.length > 0 && hasAdminOrServiceRolePredicate(untouchedClause));
            if (updatedAdminGate) {
              existing.isAdminGated = true;
            } else {
              delete existing.isAdminGated;
            }
          }
          const combined = `${existing.usingExpr} ${existing.withCheckExpr ?? ''}`;
          existing.isPermissiveTrue =
            !existing.isRestrictive &&
            (isPermissiveTrueExpr(existing.usingExpr) ||
              (existing.withCheckExpr !== undefined && isPermissiveTrueExpr(existing.withCheckExpr)));
          existing.referencesAuthUid = hasAuthUidCheck(combined);
          existing.filePath = rel;
          existing.line = stmt.line;
        }
        continue;
      }

      // 5. DROP POLICY
      const dropPolicyMatch =
        /^DROP\s+POLICY\s+(?:IF\s+EXISTS\s+)?("[^"]+"|[A-Za-z0-9_]+)\s+ON\s+([A-Za-z0-9_."`[\]]+)/i.exec(
          s
        );
      if (dropPolicyMatch?.[1] && dropPolicyMatch[2]) {
        const policyName = unquoteSqlIdent(dropPolicyMatch[1]);
        const { schemaName, name } = parseQualifiedSqlName(dropPolicyMatch[2]);
        const table = tables[makeTableKey(schemaName, name)];
        if (table) {
          table.rlsPolicies = table.rlsPolicies.filter((p) => p.name !== policyName);
        }
        continue;
      }

      // 6. SECURITY DEFINER functions (deduplicate chronologically on CREATE OR REPLACE FUNCTION)
      const createFnMatch =
        /^CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+([A-Za-z0-9_."`[\]]+)\s*\(/i.exec(s);
      if (createFnMatch?.[1]) {
        const { schemaName, name } = parseQualifiedSqlName(createFnMatch[1]);
        const fullName = schemaName === 'public' ? name : `${schemaName}.${name}`;
        const existingIdx = securityDefinerFunctions.findIndex((fn) => fn.name === fullName);
        if (/\bSECURITY\s+DEFINER\b/i.test(s)) {
          // PostgreSQL requires empty search_path or pg_temp strictly LAST (pg_temp first is vulnerable to search_path hijacking).
          const hasSafeSearchPath =
            /\bSET\s+search_path\s*(?:=|\bTO\b)\s*(?:''|""|['"]\s*['"]|(?:['"]?[a-zA-Z0-9_$]+['"]?\s*,\s*)*['"]?pg_temp['"]?(?!\s*,))/i.test(
              s
            );
          const entry = {
            name: fullName,
            filePath: rel,
            line: stmt.line,
            hasSafeSearchPath,
            checksAuthUid: hasAuthUidCheck(s)
          };
          if (existingIdx >= 0) {
            securityDefinerFunctions[existingIdx] = entry;
          } else {
            securityDefinerFunctions.push(entry);
          }
        } else if (existingIdx >= 0) {
          // Later CREATE OR REPLACE FUNCTION removed SECURITY DEFINER
          securityDefinerFunctions.splice(existingIdx, 1);
        }
        continue;
      }

      // 7. Regular views missing security_invoker = true (PostgreSQL MATERIALIZED VIEW does not support security_invoker)
      const createViewMatch =
        /^CREATE\s+(?:OR\s+REPLACE\s+)?(?:TEMP(?:ORARY)?\s+)?VIEW\s+(?:IF\s+NOT\s+EXISTS\s+)?([A-Za-z0-9_."`[\]]+)\b([\s\S]*)$/i.exec(
          s
        );
      if (createViewMatch?.[1]) {
        const { schemaName, name } = parseQualifiedSqlName(createViewMatch[1]);
        if (schemaName !== 'private' && !schemaName.startsWith('pg_')) {
          const rest = createViewMatch[2] ?? '';
          const hasSecurityInvoker =
            /\bWITH\s*\([^)]*\bsecurity_invoker\s*=\s*(?:true|on|1)\b/i.test(rest);
          const fullName = schemaName === 'public' ? name : `${schemaName}.${name}`;
          const existingIdx = viewsWithoutSecurityInvoker.findIndex((v) => v.name === fullName);
          if (!hasSecurityInvoker) {
            const entry = {
              name: fullName,
              filePath: rel,
              line: stmt.line
            };
            if (existingIdx >= 0) {
              viewsWithoutSecurityInvoker[existingIdx] = entry;
            } else {
              viewsWithoutSecurityInvoker.push(entry);
            }
          } else if (existingIdx >= 0) {
            viewsWithoutSecurityInvoker.splice(existingIdx, 1);
          }
        }
        continue;
      }

      // 8. Chronological ALTER VIEW ... SET/RESET (security_invoker = ...)
      const alterViewSetMatch =
        /^ALTER\s+VIEW\s+(?:IF\s+EXISTS\s+)?([A-Za-z0-9_."`[\]]+)\s+(SET|RESET)\s*\(([^)]*)\)/i.exec(s);
      if (alterViewSetMatch?.[1] && alterViewSetMatch[2] && alterViewSetMatch[3]) {
        const { schemaName, name } = parseQualifiedSqlName(alterViewSetMatch[1]);
        if (schemaName !== 'private' && !schemaName.startsWith('pg_')) {
          const verb = alterViewSetMatch[2].toUpperCase();
          const opts = alterViewSetMatch[3];
          const fullName = schemaName === 'public' ? name : `${schemaName}.${name}`;
          const existingIdx = viewsWithoutSecurityInvoker.findIndex((v) => v.name === fullName);
          if (verb === 'SET' && /\bsecurity_invoker\s*=\s*(?:true|on|1)\b/i.test(opts)) {
            if (existingIdx >= 0) {
              viewsWithoutSecurityInvoker.splice(existingIdx, 1);
            }
          } else if (
            (verb === 'SET' && /\bsecurity_invoker\s*=\s*(?:false|off|0)\b/i.test(opts)) ||
            (verb === 'RESET' && /\bsecurity_invoker\b/i.test(opts))
          ) {
            const entry = { name: fullName, filePath: rel, line: stmt.line };
            if (existingIdx >= 0) {
              viewsWithoutSecurityInvoker[existingIdx] = entry;
            } else {
              viewsWithoutSecurityInvoker.push(entry);
            }
          }
        }
      }
    }
  }

  // Attach Supabase & ORM client usage refs to discovered tables
  for (const file of codeFiles) {
    const rel = file.relPath.replace(/\\/g, '/');
    const text = getStrippedCode(file);
    const usesServiceRoleClient =
      /\bSUPABASE_SERVICE_ROLE_KEY\b|\bcreate(?:ServiceRole|Admin|Service)Client\s*\(/i.test(text);

    if (!usesServiceRoleClient) {
      for (const m of text.matchAll(
        /\bsupabase\s*\.\s*from\s*\(\s*['"]([A-Za-z0-9_.]+)['"]\s*\)\s*(?:\.\s*(select|insert|update|delete|upsert)\b)?/g
      )) {
        const rawName = m[1];
        if (!rawName) continue;
        const op = (m[2] ?? 'query').toLowerCase();
        const { schemaName, name } = parseQualifiedSqlName(rawName);
        const table = tables[makeTableKey(schemaName, name)] ?? tables[name];
        if (table) {
          const ref = `${rel}:${op}`;
          if (!table.supabaseClientRefs.includes(ref)) table.supabaseClientRefs.push(ref);
        }
      }
    }

    for (const m of text.matchAll(
      /\bprisma(?:\?\.)?\s*\.\s*([A-Za-z0-9_]+)\s*\.\s*(findUnique|findFirst|findMany|create|update|delete|upsert|createMany|updateMany|deleteMany)\b/g
    )) {
      const model = m[1]?.toLowerCase();
      const op = m[2]?.toLowerCase();
      if (!model || !op) continue;
      const table = tables[model];
      if (table) {
        const ref = `${rel}:${op}`;
        if (!table.ormClientRefs.includes(ref)) table.ormClientRefs.push(ref);
      }
    }

    for (const m of text.matchAll(
      /\bdb\s*\.\s*(insert|update|delete)\s*\(\s*([A-Za-z0-9_]+)\s*\)/g
    )) {
      const op = m[1]?.toLowerCase();
      const varName = m[2]?.toLowerCase();
      if (!op || !varName) continue;
      const table = tables[varName];
      if (table) {
        const ref = `${rel}:${op}`;
        if (!table.ormClientRefs.includes(ref)) table.ormClientRefs.push(ref);
      }
    }
  }

  let dialect: DbDialect = 'unknown';
  if (hasSupabaseSignal) {
    dialect = 'supabase';
  } else if ((hasD1Wrangler && hasSqliteDdl) || (hasSqliteDdl && !hasPostgresDdl)) {
    dialect = 'sqlite-d1';
  } else if (hasPostgresDdl) {
    dialect = 'postgres';
  } else if (hasMysqlDdl) {
    dialect = 'mysql';
  } else if (ormDialect) {
    dialect = ormDialect;
  }

  // Only report viewsWithoutSecurityInvoker for Postgres/Supabase dialects (SQLite views lack security_invoker)
  const effectiveViews =
    dialect === 'postgres' || dialect === 'supabase' ? viewsWithoutSecurityInvoker : [];

  return {
    dialect,
    tables,
    securityDefinerFunctions,
    viewsWithoutSecurityInvoker: effectiveViews,
    ...(droppedTables.size > 0 ? { droppedTables: [...droppedTables].sort() } : {}),
    migrationCount: sqlFiles.length
  };
}
