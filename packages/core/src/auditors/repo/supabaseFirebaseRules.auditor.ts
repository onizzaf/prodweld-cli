import { parseSourceFile, walkAst } from '../../analysis/astHelper.js';
import { extractDbSchemaGraph, stripSqlCommentsPreserveLines } from '../../analysis/schemaExtractor.js';
import type { ArcContextGraphV2, AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import { extractDelimitedWindow, findLineNumber, stripJsCommentsPreserveLines } from './lexingHelpers.js';
import { isBrowserClientFile } from './sharedClientPath.js';
import { getProductionFiles } from '../../runner/posixPathUtils.js';

const OPEN_FIRESTORE_RE = new RegExp(`allow\\s+(?:read\\s*,\\s*write|write|create|update|delete)\\s*:\\s*if\\s+true\\b`, 'i');
const AUTH_ONLY_FIRESTORE_RE = /allow\s+(?:read\s*,\s*write|write|update|delete)\s*:\s*if\s+request\.auth\s*!=\s*null\s*;/i;
const CREATE_TABLE_RE = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_."]+)/gi;
const ALTER_TABLE_ENABLE_RLS_RE =
  /ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?([a-zA-Z0-9_."]+)(?:\s+[^;]{0,200})?\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY/gi;
const SUPABASE_SQL_PATH_RE = /(?:^|\/|_)supabase/i;
const PERMISSIVE_POLICY_RE = /CREATE\s+POLICY[\s\S]{0,240}?(?:FOR\s+(?:ALL|INSERT|UPDATE|DELETE))[\s\S]{0,240}?(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/i;
const SERVICE_ROLE_RE = new RegExp(`SUPABASE_${'SERVICE_ROLE'}_KEY`);
const NON_SUPABASE_ORM_PATH_RE = /(?:^|\/)(?:prisma\/migrations|drizzle|alembic)\//i;
const NON_POSTGRES_DDL_RE =
  /\b(?:INTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT|AUTO_INCREMENT|ENGINE\s*=\s*InnoDB|PRAGMA\s+\w+)\b/i;

function normalizeSqlTableName(raw: string): string {
  const cleaned = raw.replaceAll('"', '').trim().toLowerCase();
  return cleaned.startsWith('public.') ? cleaned.slice('public.'.length) : cleaned;
}

const STORAGE_BUCKET_INSERT_RE = /INSERT\s+INTO\s+(?:"?storage"?\.)?"?buckets"?(?:\s*\(([^;)]*)\))?\s*VALUES\s*/gi;
const OPEN_STORAGE_POLICY_RE = /CREATE\s+POLICY\s+[^;]{0,240}?\bON\s+(?:"?storage"?\.)?"?objects"?\b[^;]{0,240}?(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/i;
const USE_SERVER_RE = /(?:^|[;{\r\n])\s*(['"])use server\1\s*(?:;|$|[\r\n])/m;
const SERVER_ACTION_MUTATION_RE = /\b(?:prisma(?:\?\.)?\.[a-zA-Z0-9_$]+(?:\?\.)?\.(?:create|update|delete|upsert)(?:Many)?|supabase\s*\.\s*from\s*\([^)]*\)\s*\.\s*(?:insert|update|delete|upsert)|stripe\s*\.\s*[a-zA-Z0-9_$.]+\s*\.\s*create|db\s*\.\s*(?:insert|update|delete)|deleteDoc|setDoc|updateDoc)\s*\(/;
// Wave G: Remove bare `getSession` and `\bauth\s*\(`. Require verified auth calls or Better Auth `auth.api.getSession` with `!varName` guard.
const VERIFIED_SERVER_ACTION_AUTH_RE =
  /\b(?:supabase\s*\.\s*auth\s*\.\s*getUser|getUser|currentUser|getServerSession|requireAuth|verifySession|verifyToken|getClaims|validateRequest|auth\.protect)\s*\(/;
const BETTER_AUTH_GET_SESSION_RE = /\bauth\s*\.\s*api\s*\.\s*getSession\s*\(/;
const BETTER_AUTH_ASSIGN_RE =
  /\b(?:const|let|var)\s+(?:([A-Za-z_$][A-Za-z0-9_$]*)|\{\s*(?:session|user)(?:\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*))?\s*\})\s*=\s*(?:await\s+)?auth\s*\.\s*api\s*\.\s*getSession\s*\(/g;
const GUARD_EXIT_RE = /\b(?:throw|return|redirect|notFound|unauthorized)\b/;
const IF_STMT_RE = /\bif\s*\(/g;
const SUPABASE_UNVERIFIED_GET_SESSION_RE = /\b(?:supabase\s*\.\s*)?auth\s*\.\s*getSession\s*\(/;
const SKIP_SERVER_ACTION_FILE_RE = /\.(?:test|spec)\.[^./]+$|\.auditor\.ts$/i;

function extractIfThenRange(
  code: string,
  afterCloseParenIdx: number
): { start: number; end: number; text: string } | null {
  let i = afterCloseParenIdx;
  while (i < code.length && /\s/.test(code[i]!)) i++;
  if (i >= code.length) return null;
  if (code[i] === '{') {
    const win = extractDelimitedWindow(code, i, '{', '}', 4000);
    return { start: i, end: i + win.length, text: win };
  }
  const semi = code.indexOf(';', i);
  const nl = code.indexOf('\n', i);
  const end =
    semi >= 0 && (nl < 0 || semi < nl)
      ? semi + 1
      : nl >= 0
        ? nl
        : Math.min(code.length, i + 200);
  return { start: i, end, text: code.slice(i, end) };
}

function isPositiveSessionCondition(cond: string, varNames: ReadonlySet<string>): boolean {
  const trimmed = cond.trim();
  if (!trimmed || /\|\|\s*true\b/i.test(trimmed)) return false;
  const targets = new Set<string>(['session', ...varNames]);
  for (const v of targets) {
    const esc = v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    // Match `session`, `session?.user`, `session.user`, `session !== null`, `session != undefined`, etc., never preceded by `!`
    const posRe = new RegExp(
      `(?:^|&&|\\|\\||\\()\\s*(?:[A-Za-z0-9_$.]*\\.)?${esc}(?:\\??\\.(?:user|session)(?:\\??\\.[A-Za-z0-9_$]+)?)?\\s*(?:!==?\\s*(?:null|undefined)\\b|(?:&&|\\)|$))`
    );
    if (posRe.test(trimmed)) return true;
  }
  return false;
}

function hasExitingIfGuardForVars(prefixText: string, varNames: ReadonlySet<string>): boolean {
  IF_STMT_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = IF_STMT_RE.exec(prefixText)) !== null) {
    const openParenIdx = m.index + m[0].length - 1;
    const condWin = extractDelimitedWindow(prefixText, openParenIdx, '(', ')', 400);
    if (!condWin.endsWith(')')) continue;
    const cond = condWin.slice(1, -1);

    let isNegSessionCond =
      /!\s*[A-Za-z0-9_$.]*session\b|[A-Za-z0-9_$.]*session(?:\?\.(?:user|session))?\s*===?\s*(?:null|undefined)\b|!\s*(?:await\s+)?auth\s*\.\s*api\s*\.\s*getSession\s*\(/i.test(
        cond
      );

    if (!isNegSessionCond) {
      for (const v of varNames) {
        const esc = v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const re = new RegExp(
          `!\\s*${esc}(?:\\?\\.(?:user|session))?\\b|\\b${esc}(?:\\?\\.(?:user|session))?\\s*===?\\s*(?:null|undefined)\\b`
        );
        if (re.test(cond)) {
          isNegSessionCond = true;
          break;
        }
      }
    }

    if (!isNegSessionCond) continue;
    const thenRange = extractIfThenRange(prefixText, openParenIdx + condWin.length);
    if (thenRange && GUARD_EXIT_RE.test(stripJsCommentsPreserveLines(thenRange.text, true))) {
      return true;
    }
  }
  return false;
}

function hasEnclosingPositiveIfGuard(
  fullStrippedBody: string,
  mutIndex: number,
  varNames: ReadonlySet<string>
): boolean {
  IF_STMT_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = IF_STMT_RE.exec(fullStrippedBody)) !== null) {
    if (m.index >= mutIndex) break;
    const openParenIdx = m.index + m[0].length - 1;
    const condWin = extractDelimitedWindow(fullStrippedBody, openParenIdx, '(', ')', 400);
    if (!condWin.endsWith(')')) continue;
    const cond = condWin.slice(1, -1);
    if (!isPositiveSessionCondition(cond, varNames)) continue;
    const thenRange = extractIfThenRange(fullStrippedBody, openParenIdx + condWin.length);
    if (thenRange && thenRange.start <= mutIndex && mutIndex < thenRange.end) {
      return true;
    }
  }
  return false;
}

function hasBetterAuthSessionGuard(strippedBody: string, mutIndex?: number): boolean {
  const prefixText = mutIndex !== undefined ? strippedBody.slice(0, mutIndex) : strippedBody;
  if (!BETTER_AUTH_GET_SESSION_RE.test(prefixText)) return false;

  const assignedVars = new Set<string>();
  BETTER_AUTH_ASSIGN_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = BETTER_AUTH_ASSIGN_RE.exec(prefixText)) !== null) {
    const varName = m[1] ?? m[2];
    if (varName) assignedVars.add(varName);
  }

  if (hasExitingIfGuardForVars(prefixText, assignedVars)) return true;
  if (mutIndex !== undefined && hasEnclosingPositiveIfGuard(strippedBody, mutIndex, assignedVars)) {
    return true;
  }
  return false;
}

function hasValidServerActionAuth(
  strippedBody: string,
  mutIndex?: number
): { valid: boolean; unverifiedSessionRead: boolean } {
  const prefixText = mutIndex !== undefined ? strippedBody.slice(0, mutIndex) : strippedBody;
  if (VERIFIED_SERVER_ACTION_AUTH_RE.test(prefixText)) {
    return { valid: true, unverifiedSessionRead: false };
  }
  if (hasBetterAuthSessionGuard(strippedBody, mutIndex)) {
    return { valid: true, unverifiedSessionRead: false };
  }
  const unverifiedSessionRead =
    SUPABASE_UNVERIFIED_GET_SESSION_RE.test(prefixText) && !BETTER_AUTH_GET_SESSION_RE.test(prefixText);
  return { valid: false, unverifiedSessionRead };
}

interface ServerActionCheckHit {
  exportName: string;
  line: number;
  evidence: string;
  unverifiedSessionRead: boolean;
}

function findUnprotectedExportedServerActions(code: string, filePath: string): ServerActionCheckHit[] {
  const parsed = parseSourceFile(filePath, code);
  if (!parsed) return [];
  const { ts, sourceFile } = parsed;

  const hasModuleUseServer = sourceFile.statements.some(
    (st: any) =>
      ts.isExpressionStatement(st) &&
      ts.isStringLiteral(st.expression) &&
      st.expression.text === 'use server'
  );

  // Collect explicit `export { a, b as c }` names when module-level `'use server'` is present
  const reExportedNames = new Set<string>();
  const localHelperAuthMap = new Map<string, boolean>();

  for (const st of sourceFile.statements) {
    if (ts.isExportDeclaration(st) && !st.moduleSpecifier && st.exportClause && ts.isNamedExports(st.exportClause)) {
      for (const el of st.exportClause.elements) {
        const localName = el.propertyName ? el.propertyName.text : el.name.text;
        reExportedNames.add(localName);
      }
    }
    if (ts.isFunctionDeclaration(st) && st.name && st.body) {
      const bodyTxt = stripJsCommentsPreserveLines(st.body.getText(sourceFile));
      localHelperAuthMap.set(st.name.text, hasValidServerActionAuth(bodyTxt).valid);
    } else if (ts.isVariableStatement(st)) {
      for (const decl of st.declarationList.declarations) {
        if (ts.isIdentifier(decl.name) && decl.initializer) {
          localHelperAuthMap.set(
            decl.name.text,
            hasValidServerActionAuth(stripJsCommentsPreserveLines(decl.initializer.getText(sourceFile))).valid
          );
        }
      }
    }
  }

  const callsVerifiedLocalHelper = (bodyText: string): boolean => {
    for (const [fnName, isVerified] of localHelperAuthMap.entries()) {
      if (!isVerified) continue;
      if (new RegExp(`\\b${fnName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*\\(`).test(bodyText)) {
        return true;
      }
    }
    return false;
  };

  const hasExportModifier = (node: any): boolean =>
    Boolean(node.modifiers?.some((m: any) => m.kind === ts.SyntaxKind.ExportKeyword));
  const hasAsyncModifier = (node: any): boolean =>
    Boolean(node.modifiers?.some((m: any) => m.kind === ts.SyntaxKind.AsyncKeyword));

  const hits: ServerActionCheckHit[] = [];

  if (hasModuleUseServer) {
    for (const st of sourceFile.statements) {
      if (ts.isFunctionDeclaration(st) && st.body && hasAsyncModifier(st)) {
        const fnName = st.name?.text ?? 'default';
        const isExported = hasExportModifier(st) || (st.name && reExportedNames.has(st.name.text));
        if (!isExported) continue;
        const bodyText = stripJsCommentsPreserveLines(st.body.getText(sourceFile));
        const mut = SERVER_ACTION_MUTATION_RE.exec(bodyText);
        if (!mut) continue;
        const beforeMutation = bodyText.slice(0, mut.index);
        const authStatus = hasValidServerActionAuth(bodyText, mut.index);
        if (!authStatus.valid && !callsVerifiedLocalHelper(beforeMutation)) {
          const line = sourceFile.getLineAndCharacterOfPosition(st.getStart(sourceFile)).line + 1;
          hits.push({
            exportName: fnName,
            line,
            evidence: mut[0].replace(/\s+/g, ' ').slice(0, 120),
            unverifiedSessionRead: authStatus.unverifiedSessionRead
          });
        }
      } else if (ts.isVariableStatement(st) && hasExportModifier(st)) {
        for (const decl of st.declarationList.declarations) {
          if (
            ts.isIdentifier(decl.name) &&
            decl.initializer &&
            (ts.isArrowFunction(decl.initializer) || ts.isFunctionExpression(decl.initializer)) &&
            hasAsyncModifier(decl.initializer)
          ) {
            const bodyText = stripJsCommentsPreserveLines(decl.initializer.body.getText(sourceFile));
            const mut = SERVER_ACTION_MUTATION_RE.exec(bodyText);
            if (!mut) continue;
            const beforeMutation = bodyText.slice(0, mut.index);
            const authStatus = hasValidServerActionAuth(bodyText, mut.index);
            if (!authStatus.valid && !callsVerifiedLocalHelper(beforeMutation)) {
              const line = sourceFile.getLineAndCharacterOfPosition(decl.getStart(sourceFile)).line + 1;
              hits.push({
                exportName: decl.name.text,
                line,
                evidence: mut[0].replace(/\s+/g, ' ').slice(0, 120),
                unverifiedSessionRead: authStatus.unverifiedSessionRead
              });
            }
          }
        }
      }
    }
  }

  // Also detect inline `'use server'` directives inside function bodies (e.g. inside React components)
  walkAst(ts, sourceFile, (node) => {
    if (
      (ts.isFunctionDeclaration(node) || ts.isArrowFunction(node) || ts.isFunctionExpression(node)) &&
      node.body &&
      ts.isBlock(node.body)
    ) {
      const hasInlineUseServer = node.body.statements.some(
        (st: any) =>
          ts.isExpressionStatement(st) &&
          ts.isStringLiteral(st.expression) &&
          st.expression.text === 'use server'
      );
      if (hasInlineUseServer) {
        const bodyText = stripJsCommentsPreserveLines(node.body.getText(sourceFile));
        const mut = SERVER_ACTION_MUTATION_RE.exec(bodyText);
        if (mut) {
          const beforeMutation = bodyText.slice(0, mut.index);
          const authStatus = hasValidServerActionAuth(bodyText, mut.index);
          if (!authStatus.valid && !callsVerifiedLocalHelper(beforeMutation)) {
            const line = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
            const fnName = node.name && ts.isIdentifier(node.name) ? node.name.text : 'inlineAction';
            hits.push({
              exportName: fnName,
              line,
              evidence: mut[0].replace(/\s+/g, ' ').slice(0, 120),
              unverifiedSessionRead: authStatus.unverifiedSessionRead
            });
          }
        }
      }
    }
  });

  return hits;
}

interface ClosureCaptureLeakHit {
  varName: string;
  originKind: 'env-secret' | 'db-row' | 'auth-obj';
  line: number;
  evidence: string;
}

function classifyOuterBindingOrigin(
  varName: string,
  initText: string
): 'env-secret' | 'db-row' | 'auth-obj' | 'scalar' {
  const trimmed = initText.trim();
  if (!trimmed) {
    if (/^(?:session|authUser|currentUser|authSession)$/i.test(varName)) return 'auth-obj';
    return 'scalar';
  }
  if (
    /\bprocess\.env\b|\benv\.[A-Z0-9_]+/.test(trimmed) &&
    /(?:SECRET|KEY|TOKEN|PASSWORD|PRIVATE|DATABASE_URL|API_KEY|SIGNING)/i.test(`${varName} ${trimmed}`)
  ) {
    return 'env-secret';
  }
  // Scalar property access (e.g. `const id = user.id;`, `const id = props.itemId;`, `const count = 42;`)
  if (
    /^(?:['"`].*['"`]|\d+|true|false)$/.test(trimmed) ||
    /\.(?:id|slug|name|title|count|index)\s*$/i.test(trimmed) ||
    /^(?:String|Number|Boolean)\s*\(/.test(trimmed)
  ) {
    return 'scalar';
  }
  if (
    /\b(?:prisma(?:\?\.)?\.[A-Za-z0-9_]+\.(?:findUnique|findFirst|findMany)|db\.select|supabase\s*\.\s*from)\b/.test(
      trimmed
    )
  ) {
    return 'db-row';
  }
  if (/\b(?:getServerSession|auth\.api\.getSession|supabase\.auth\.getUser|getUser|currentUser)\s*\(/.test(trimmed)) {
    return 'auth-obj';
  }
  return 'scalar';
}

function findInlineClosureCaptureLeaks(code: string, filePath: string): ClosureCaptureLeakHit[] {
  if (!USE_SERVER_RE.test(code)) return [];
  const parsed = parseSourceFile(filePath, code);
  if (!parsed) return [];
  const { ts, sourceFile } = parsed;
  const hits: ClosureCaptureLeakHit[] = [];

  type OuterScopeMap = Map<string, 'env-secret' | 'db-row' | 'auth-obj' | 'scalar'>;
  const stack: Array<{ node: any; outerMap: OuterScopeMap }> = [{ node: sourceFile, outerMap: new Map() }];

  while (stack.length > 0) {
    const { node, outerMap } = stack.pop()!;
    const nextMap: OuterScopeMap = new Map(outerMap);
    const isFn =
      ts.isFunctionDeclaration(node) ||
      ts.isArrowFunction(node) ||
      ts.isFunctionExpression(node);

    if (isFn && node.body && ts.isBlock(node.body)) {
      const hasInlineUseServer = node.body.statements.some(
        (st: any) =>
          ts.isExpressionStatement(st) &&
          ts.isStringLiteral(st.expression) &&
          st.expression.text === 'use server'
      );
      if (hasInlineUseServer && outerMap.size > 0) {
        const innerLocals = new Set<string>();
        for (const p of node.parameters ?? []) {
          if (ts.isIdentifier(p.name)) innerLocals.add(p.name.text);
        }
        walkAst(ts, node.body, (n) => {
          if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name)) {
            innerLocals.add(n.name.text);
          }
        });

        const bodyText = node.body.getText(sourceFile);
        const line = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
        for (const [varName, originKind] of outerMap.entries()) {
          if (originKind === 'scalar' || innerLocals.has(varName)) continue;
          const refRe = new RegExp(`\\b${varName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`);
          if (refRe.test(bodyText)) {
            hits.push({
              varName,
              originKind,
              line,
              evidence: `inline 'use server' closure captures ${originKind} "${varName}"`
            });
          }
        }
      }
      for (const p of node.parameters ?? []) {
        if (ts.isIdentifier(p.name)) {
          nextMap.set(p.name.text, classifyOuterBindingOrigin(p.name.text, ''));
        }
      }
    }

    if (ts.isBlock(node) || ts.isSourceFile(node)) {
      for (const st of node.statements) {
        if (ts.isVariableStatement(st)) {
          for (const decl of st.declarationList.declarations) {
            if (ts.isIdentifier(decl.name) && decl.initializer) {
              nextMap.set(
                decl.name.text,
                classifyOuterBindingOrigin(decl.name.text, decl.initializer.getText(sourceFile))
              );
            }
          }
        }
      }
    }

    const children: any[] = [];
    ts.forEachChild(node, (child: any) => {
      children.push(child);
    });
    for (let i = children.length - 1; i >= 0; i--) {
      stack.push({ node: children[i], outerMap: nextMap });
    }
  }
  return hits;
}

function splitSqlTuples(valuesClause: string): string[] {
  const tuples: string[] = [];
  let depth = 0;
  let inQuote = false;
  let start = -1;
  for (let i = 0; i < valuesClause.length; i++) {
    const ch = valuesClause[i]!;
    if (ch === "'") {
      if (inQuote && valuesClause[i + 1] === "'") {
        i++;
      } else {
        inQuote = !inQuote;
      }
      continue;
    }
    if (inQuote) continue;
    if (depth === 0) {
      if (ch === '(') {
        start = i + 1;
        depth = 1;
      } else if (tuples.length > 0 && ch !== ',' && !/\s/.test(ch)) {
        break;
      } else if (tuples.length === 0 && !/\s/.test(ch)) {
        break;
      }
    } else if (ch === '(') {
      depth++;
    } else if (ch === ')') {
      depth--;
      if (depth === 0 && start >= 0) {
        tuples.push(valuesClause.slice(start, i));
        start = -1;
      }
    }
  }
  return tuples;
}

function splitSqlValues(tuple: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let inQuote = false;
  let start = 0;
  for (let i = 0; i < tuple.length; i++) {
    const ch = tuple[i]!;
    if (ch === "'") {
      if (inQuote && tuple[i + 1] === "'") {
        i++;
      } else {
        inQuote = !inQuote;
      }
      continue;
    }
    if (inQuote) continue;
    if (ch === '(') depth++;
    else if (ch === ')') depth = Math.max(0, depth - 1);
    else if (ch === ',' && depth === 0) {
      parts.push(tuple.slice(start, i).trim());
      start = i + 1;
    }
  }
  parts.push(tuple.slice(start).trim());
  return parts;
}

const INTENTIONAL_PUBLIC_MEDIA_BUCKET_RE =
  /^(?:avatars?|account_images?|profile_images?|user_avatars?|public_images?|thumbnails?|logos?|banners?|covers?)$/i;
const STORAGE_OBJECT_POLICY_RE =
  /CREATE\s+POLICY\s+[^;]{0,600}?\bON\s+(?:"?storage"?\.)?"?objects"?\b[^;]{0,1200};/gi;

function unquoteSqlStringLiteral(val: string | undefined): string | null {
  if (!val) return null;
  const trimmed = val.trim();
  if (trimmed.length >= 2 && trimmed.startsWith("'") && trimmed.endsWith("'")) {
    return trimmed.slice(1, -1).replace(/''/g, "'").trim().toLowerCase();
  }
  return null;
}

function collectScopedStorageBuckets(sqlTexts: readonly string[]): {
  ownerScopedBuckets: Set<string>;
  openPolicyBuckets: Set<string>;
} {
  const ownerScopedBuckets = new Set<string>();
  const openPolicyBuckets = new Set<string>();
  for (const sqlText of sqlTexts) {
    STORAGE_OBJECT_POLICY_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = STORAGE_OBJECT_POLICY_RE.exec(sqlText)) !== null) {
      const stmt = m[0];
      const bucketMatches = [...stmt.matchAll(/\bbucket_id\s*=\s*'([^']+)'/gi)].map((bm) =>
        bm[1]!.trim().toLowerCase()
      );
      if (bucketMatches.length === 0) continue;
      const isReadOnlySelect = /\bFOR\s+SELECT\b/i.test(stmt);
      const isPermissive = /(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/i.test(stmt);
      const hasAuthScope = /\bauth\.(?:uid|role|jwt)\s*\(/i.test(stmt);
      for (const b of bucketMatches) {
        if (isPermissive || (!isReadOnlySelect && !hasAuthScope)) {
          openPolicyBuckets.add(b);
        } else if (!isReadOnlySelect && hasAuthScope) {
          ownerScopedBuckets.add(b);
        }
      }
    }
  }
  return { ownerScopedBuckets, openPolicyBuckets };
}

function findPublicStorageBucketInsert(
  text: string,
  ownerScopedBuckets: ReadonlySet<string>,
  openPolicyBuckets: ReadonlySet<string>
): { evidence: string; index: number } | null {
  STORAGE_BUCKET_INSERT_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = STORAGE_BUCKET_INSERT_RE.exec(text)) !== null) {
    const colListRaw = match[1];
    const tuples = splitSqlTuples(text.slice(match.index + match[0].length));
    if (colListRaw !== undefined) {
      const cols = colListRaw
        .split(',')
        .map((c) => c.trim().replace(/^"|"$/g, '').toLowerCase());
      const publicIdx = cols.indexOf('public');
      if (publicIdx === -1) continue;
      const idIdx = cols.indexOf('id');
      const nameIdx = cols.indexOf('name');
      for (const tuple of tuples) {
        const vals = splitSqlValues(tuple);
        if (vals[publicIdx]?.toLowerCase() === 'true') {
          const bucketId =
            unquoteSqlStringLiteral(idIdx >= 0 ? vals[idIdx] : undefined) ??
            unquoteSqlStringLiteral(nameIdx >= 0 ? vals[nameIdx] : undefined);
          if (
            bucketId &&
            INTENTIONAL_PUBLIC_MEDIA_BUCKET_RE.test(bucketId) &&
            ownerScopedBuckets.has(bucketId) &&
            !openPolicyBuckets.has(bucketId)
          ) {
            continue;
          }
          return { evidence: `${match[0]}(${tuple})`, index: match.index };
        }
      }
    } else {
      for (const tuple of tuples) {
        const vals = splitSqlValues(tuple);
        if (vals.some((v) => v.toLowerCase() === 'true')) {
          const bucketId = unquoteSqlStringLiteral(vals[0]);
          if (
            bucketId &&
            INTENTIONAL_PUBLIC_MEDIA_BUCKET_RE.test(bucketId) &&
            ownerScopedBuckets.has(bucketId) &&
            !openPolicyBuckets.has(bucketId)
          ) {
            continue;
          }
          return { evidence: `${match[0]}(${tuple})`, index: match.index };
        }
      }
    }
  }
  return null;
}

export const auditor: ProdWeldRepoAuditor = {
  id: 'supabase-firebase-rules',
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcFence — Supabase RLS & Firebase Rules Auditor',
  description: 'Detects missing Row-Level Security on SQL tables, wide-open Firestore/Storage rules, client service_role usage, public Supabase storage buckets, and unprotected Next.js Server Actions.',
  bugClasses: ['missing-rls', 'open-firestore-rules', 'client-service-role-key', 'supabase-public-storage-bucket', 'nextjs-unprotected-server-action', 'schema-rls-operation-drift', 'rsc-closure-capture-leak'],
  run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    // Precompute chronological DbSchemaGraph (preferring ArcContextGraphV2.dbSchema when populated)
    // so earlier migrations whose permissive policies were later dropped/replaced are never false-flagged.
    const arcV2 = ctx.appContext as Partial<ArcContextGraphV2> | undefined;
    const schemaGraph = arcV2?.dbSchema ?? extractDbSchemaGraph(getProductionFiles(ctx));

    // Aggregate ENABLE ROW LEVEL SECURITY per normalized table name across ALL repo .sql migrations
    // so split migrations (e.g. 0001_tables.sql + 0002_rls.sql) produce zero false positives.
    const rlsEnabledTables = new Set<string>();
    const allStrippedSqlTexts: string[] = [];
    let repoHasSupabaseSignal = false;
    let repoHasNonSupabaseOrmOnly = false;
    let repoHasExplicitOrmManifest = false;

    for (const f of getProductionFiles(ctx)) {
      const p = f.relPath.replace(/\\/g, '/').toLowerCase();
      if (p.includes('supabase/config.toml') || p.includes('supabase/migrations/')) {
        repoHasSupabaseSignal = true;
      }
      if (p === 'package.json' || p.endsWith('/package.json')) {
        const txt = f.readText();
        if (/@supabase\/|postgrest/i.test(txt)) repoHasSupabaseSignal = true;
        if (/"(?:prisma|@prisma\/client|drizzle-orm|better-sqlite3|mysql2|sqlite3)"\s*:/.test(txt)) {
          repoHasExplicitOrmManifest = true;
        }
      }
      if (p.endsWith('schema.prisma') || p.includes('drizzle.config.')) {
        repoHasExplicitOrmManifest = true;
      }
      if (p.endsWith('.sql')) {
        const sqlText = stripSqlCommentsPreserveLines(f.readText());
        allStrippedSqlTexts.push(sqlText);
        if (/\bauth\.uid\b|\bstorage\.buckets\b|\bstorage\.objects\b|\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b|\bCREATE\s+POLICY\b/i.test(sqlText)) {
          repoHasSupabaseSignal = true;
        }
        for (const m of sqlText.matchAll(ALTER_TABLE_ENABLE_RLS_RE)) {
          if (m[1]) rlsEnabledTables.add(normalizeSqlTableName(m[1]));
        }
      } else if (/\.(?:ts|tsx|js|jsx|mjs)$/.test(p) && !p.endsWith('.test.ts') && !p.endsWith('.auditor.ts')) {
        const txt = f.readText();
        if (/@supabase\/|SUPABASE_SERVICE_ROLE_KEY|SUPABASE_ANON_KEY/i.test(txt)) {
          repoHasSupabaseSignal = true;
        }
      }
    }
    repoHasNonSupabaseOrmOnly = repoHasExplicitOrmManifest && !repoHasSupabaseSignal;
    const { ownerScopedBuckets, openPolicyBuckets } = collectScopedStorageBuckets(allStrippedSqlTexts);

    const reportedPermissivePolicies = new Set<string>();

    for (const file of getProductionFiles(ctx)) {
      checksEvaluated++;
      const lower = file.relPath.toLowerCase();

      // Firestore / Storage rules
      if (lower.endsWith('firestore.rules') || lower.endsWith('storage.rules')) {
        const text = file.readText();
        const match = OPEN_FIRESTORE_RE.exec(text);
        if (match) {
          findings.push({
            id: `open-rules-${file.relPath}`,
            auditorId: 'supabase-firebase-rules',
            bugClass: 'open-firestore-rules',
            severity: 'P0',
            title: `Wide-open database/storage rule in ${file.relPath}`,
            detail: 'A rule grants unauthenticated public write (or read/write) access using "if true". Anyone on the internet can modify or wipe data.',
            evidence: match[0],
            filePath: file.relPath,
            line: findLineNumber(text, match.index),
            recommendation: 'Require authenticated ownership checks (e.g., request.auth != null && request.auth.uid == resource.data.userId).'
          });
        }
        const authOnlyMatch = AUTH_ONLY_FIRESTORE_RE.exec(text);
        if (authOnlyMatch) {
          findings.push({
            id: `auth-only-rules-${file.relPath}`,
            auditorId: 'supabase-firebase-rules',
            bugClass: 'open-firestore-rules',
            severity: 'P1',
            title: `Overly broad authenticated-only rule in ${file.relPath}`,
            detail: 'Checking only "request.auth != null" allows ANY signed-in user to read/modify ANY other user\'s records (cross-tenant leak).',
            evidence: authOnlyMatch[0],
            filePath: file.relPath,
            line: findLineNumber(text, authOnlyMatch.index),
            recommendation: 'Scope access to document ownership (request.auth.uid == resource.data.userId) or verified admin roles.'
          });
        }
      }

      // Supabase / PostgREST SQL migrations (skip Prisma/Drizzle/SQLite/MySQL/D1 non-Supabase migrations;
      // aggregate ENABLE ROW LEVEL SECURITY per table across all repo .sql files for split migrations)
      if (lower.endsWith('.sql')) {
        const rawText = file.readText();
        const text = stripSqlCommentsPreserveLines(rawText);
        const rawTables = [...text.matchAll(CREATE_TABLE_RE)].map((m) => m[1] ?? 'unknown');
        const migrationDirMatch = /^(.*)\/migrations\/[^/]+\.sql$/i.exec(lower);
        const appRootPrefix = migrationDirMatch?.[1] ?? '';
        const hasD1Wrangler = getProductionFiles(ctx).some((candidate) => {
          const cLower = candidate.relPath.toLowerCase();
          const inSameApp = appRootPrefix
            ? cLower === `${appRootPrefix}/wrangler.jsonc` ||
              cLower === `${appRootPrefix}/wrangler.json` ||
              cLower === `${appRootPrefix}/wrangler.toml`
            : cLower === 'wrangler.jsonc' ||
              cLower === 'wrangler.json' ||
              cLower === 'wrangler.toml';
          if (!inSameApp) return false;
          return /d1_databases/i.test(candidate.readText());
        });
        const looksLikeSqliteDdl =
          NON_POSTGRES_DDL_RE.test(text) &&
          !/\bauth\.uid\b|\bpublic\.|\bCREATE\s+POLICY\b|\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b/i.test(text);
        const hasPostgresOrSupabaseDdl =
          /\bauth\.uid\b|\bpublic\.|\bCREATE\s+POLICY\b|\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b|\bUUID\b|\bTIMESTAMPTZ\b|\bBIGSERIAL\b|\bSERIAL\b|\bJSONB\b|\bBYTEA\b|\bVARCHAR\b/i.test(
            text
          );
        const isCloudflareD1Sqlite = hasD1Wrangler && (looksLikeSqliteDdl || !hasPostgresOrSupabaseDdl);
        const isNonSupabaseOrmFile =
          (NON_SUPABASE_ORM_PATH_RE.test(lower) && !repoHasSupabaseSignal) ||
          repoHasNonSupabaseOrmOnly ||
          looksLikeSqliteDdl;

        const fileHasSupabaseSignal =
          SUPABASE_SQL_PATH_RE.test(lower) ||
          /\bauth\.uid\b|\bstorage\.buckets\b|\bstorage\.objects\b|\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b|\bCREATE\s+POLICY\b/i.test(
            text
          );
        const isSupabaseContext = repoHasSupabaseSignal || fileHasSupabaseSignal;
        const droppedTableSet = new Set(schemaGraph.droppedTables ?? []);

        const uncoveredTables = rawTables.filter((t) => {
          const cleaned = t.replaceAll('"', '').trim().toLowerCase();
          if (cleaned.startsWith('private.') || cleaned.startsWith('internal.')) return false;
          const schemaName = cleaned.includes('.') ? cleaned.split('.')[0]! : 'public';
          const tableName = cleaned.includes('.') ? cleaned.split('.')[1]! : cleaned;
          const key = schemaName === 'public' ? tableName : `${schemaName}.${tableName}`;
          if (droppedTableSet.has(key)) return false;
          const mergedTable = schemaGraph.tables[key];
          if (mergedTable?.rlsEnabled && !mergedTable.rlsExplicitlyDisabled) return false;
          return !rlsEnabledTables.has(normalizeSqlTableName(t));
        });

        if (
          uncoveredTables.length > 0 &&
          isSupabaseContext &&
          !isCloudflareD1Sqlite &&
          !isNonSupabaseOrmFile
        ) {
          const firstCreateMatch = new RegExp(
            `CREATE\\s+TABLE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?${uncoveredTables[0]!.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`,
            'i'
          ).exec(text);
          findings.push({
            id: `missing-rls-${file.relPath}`,
            auditorId: 'supabase-firebase-rules',
            bugClass: 'missing-rls',
            severity: 'P0',
            title: `SQL table(s) created without Row-Level Security in ${file.relPath}`,
            detail: `Tables created (${uncoveredTables.join(', ')}) have no ENABLE ROW LEVEL SECURITY statement across repository migrations.`,
            evidence: `CREATE TABLE ${uncoveredTables.slice(0, 3).join(', ')}`,
            filePath: file.relPath,
            line: firstCreateMatch ? findLineNumber(text, firstCreateMatch.index) : 1,
            recommendation: 'Add ALTER TABLE <table> ENABLE ROW LEVEL SECURITY; and explicit least-privilege policies for each table.'
          });
        }
        const policyMatch = PERMISSIVE_POLICY_RE.exec(text);
        if (policyMatch) {
          // Verify against merged chronological DbSchemaGraph whether this permissive policy
          // survived or was dropped/hardened in a subsequent migration, AND avoid double-emitting
          // when the schemaGraph drift pass below already reports the exact permissive policy on public.*.
          let mitigatedByLaterMigration = false;
          let handledBySchemaGraph = false;
          let isInsertOnly = /\bFOR\s+INSERT\b/i.test(policyMatch[0]);
          const createPolicyHeader =
            /^CREATE\s+POLICY\s+(?:IF\s+NOT\s+EXISTS\s+)?("[^"]+"|[A-Za-z0-9_]+)\s+ON\s+([A-Za-z0-9_."`[\]]+)/i.exec(
              policyMatch[0]
            );
          if (createPolicyHeader?.[1] && createPolicyHeader[2]) {
            const rawPolName = createPolicyHeader[1].replace(/^"+|"+$/g, '').trim().toLowerCase();
            const rawTbl = createPolicyHeader[2].replaceAll('"', '').trim().toLowerCase();
            const schemaName = rawTbl.includes('.') ? rawTbl.split('.')[0]! : 'public';
            const tableName = rawTbl.includes('.') ? rawTbl.split('.')[1]! : rawTbl;
            const tableKey = schemaName === 'public' ? tableName : `${schemaName}.${tableName}`;
            const mergedTable = schemaGraph.tables[tableKey];
            if (mergedTable) {
              const survivingPermissive = mergedTable.rlsPolicies.find(
                (p) =>
                  p.name === rawPolName &&
                  p.isPermissiveTrue &&
                  p.targetsPublicOrAnon &&
                  p.op !== 'SELECT'
              );
              const anyPermissiveWriteLeft = mergedTable.rlsPolicies.some(
                (p) => p.isPermissiveTrue && p.targetsPublicOrAnon && p.op !== 'SELECT'
              );
              if (!survivingPermissive && !anyPermissiveWriteLeft) {
                mitigatedByLaterMigration = true;
              } else if (
                (schemaGraph.dialect === 'supabase' || schemaGraph.dialect === 'postgres') &&
                mergedTable.schemaName === 'public' &&
                mergedTable.schemaSource === 'sql-migration'
              ) {
                handledBySchemaGraph = true;
              }
              if (survivingPermissive) {
                isInsertOnly = survivingPermissive.op === 'INSERT';
              }
            }
          }
          if (!mitigatedByLaterMigration && !handledBySchemaGraph) {
            if (createPolicyHeader?.[1] && createPolicyHeader[2]) {
              const rawPolName = createPolicyHeader[1].replace(/^"+|"+$/g, '').trim().toLowerCase();
              const rawTbl = createPolicyHeader[2].replaceAll('"', '').trim().toLowerCase();
              const tblName = rawTbl.includes('.') ? rawTbl.split('.')[1]! : rawTbl;
              reportedPermissivePolicies.add(`${file.relPath.replace(/\\/g, '/')}::${tblName}::${rawPolName}`);
            }
            findings.push({
              id: `permissive-rls-${file.relPath}`,
              auditorId: 'supabase-firebase-rules',
              bugClass: 'missing-rls',
              severity: isInsertOnly ? 'P1' : 'P0',
              title: `Overly permissive SQL RLS write policy in ${file.relPath}`,
              detail: isInsertOnly
                ? 'A public INSERT policy uses WITH CHECK (true), allowing unauthenticated spam/flood inserts unless rate-limited or scoped.'
                : 'A write/all policy uses USING (true) or WITH CHECK (true), bypassing tenant isolation.',
              evidence: policyMatch[0].replace(/\s+/g, ' ').slice(0, 120),
              filePath: file.relPath,
              line: findLineNumber(text, policyMatch.index),
              recommendation: 'Restrict the policy predicate to auth.uid() = user_id or a verified service role.'
            });
          }
        }
        const publicBucketMatch = findPublicStorageBucketInsert(
          text,
          ownerScopedBuckets,
          openPolicyBuckets
        );
        if (publicBucketMatch) {
          findings.push({
            id: `public-storage-bucket-${file.relPath}`,
            auditorId: 'supabase-firebase-rules',
            bugClass: 'supabase-public-storage-bucket',
            severity: 'P1',
            title: `Public Supabase storage bucket created in ${file.relPath}`,
            detail: 'Creating a storage bucket with public = true exposes objects in the bucket to unauthenticated public reads.',
            evidence: publicBucketMatch.evidence.replace(/\s+/g, ' ').slice(0, 120),
            filePath: file.relPath,
            line: findLineNumber(text, publicBucketMatch.index),
            recommendation: 'Set public to false for private or user-owned assets and serve files via signed URLs with strict storage.objects RLS policies.'
          });
        }
        const openStoragePolicyMatch = OPEN_STORAGE_POLICY_RE.exec(text);
        if (openStoragePolicyMatch) {
          findings.push({
            id: `open-storage-policy-${file.relPath}`,
            auditorId: 'supabase-firebase-rules',
            bugClass: 'supabase-public-storage-bucket',
            severity: 'P1',
            title: `Wide-open Supabase storage.objects policy in ${file.relPath}`,
            detail: 'A storage.objects RLS policy uses USING (true) or WITH CHECK (true), allowing anonymous access or writes.',
            evidence: openStoragePolicyMatch[0].replace(/\s+/g, ' ').slice(0, 120),
            filePath: file.relPath,
            line: findLineNumber(text, openStoragePolicyMatch.index),
            recommendation: 'Restrict storage.objects policies to specific buckets and authenticated ownership predicates (e.g., auth.uid()::text = (storage.foldername(name))[1]).'
          });
        }
      }

      // Client-side service role key reference (uses shared isBrowserClientFile to avoid backend src/ FPs)
      if (
        !file.relPath.endsWith('.test.ts') &&
        !file.relPath.endsWith('.spec.ts') &&
        !file.relPath.endsWith('.auditor.ts') &&
        /\.(?:ts|tsx|js|jsx|mjs|svelte|astro|vue)$/.test(lower)
      ) {
        const text = file.readText();
        const svcMatch = SERVICE_ROLE_RE.exec(text);
        if (svcMatch && isBrowserClientFile(file.relPath, text, ctx)) {
          const findingId = `service-role-client-${file.relPath}`;
          if (ctx.recordEphemeralSecret) {
            const lineStart = text.lastIndexOf('\n', svcMatch.index) + 1;
            const lineEnd = text.indexOf('\n', svcMatch.index);
            const matchedLine = text.slice(lineStart, lineEnd === -1 ? text.length : lineEnd);
            const litAssign = /(?:[:=]|\|\||\?\?)\s*(['"`])([^'"`\r\n]{13,512})\1/.exec(
              matchedLine.slice(Math.max(0, svcMatch.index - lineStart + svcMatch[0].length))
            );
            const rawVal = litAssign?.[2]?.trim();
            if (rawVal && !/\s/.test(rawVal) && !/^(?:your[_-]|placeholder|example|dummy)/i.test(rawVal)) {
              ctx.recordEphemeralSecret(findingId, rawVal);
            }
          }
          findings.push({
            id: findingId,
            auditorId: 'supabase-firebase-rules',
            bugClass: 'client-service-role-key',
            severity: 'P0',
            title: `Supabase service role key referenced in client code: ${file.relPath}`,
            detail: 'The Supabase service role key bypasses all Row-Level Security and must never appear in browser code.',
            evidence: `Found SUPABASE_SERVICE_ROLE_KEY in ${file.relPath}`,
            filePath: file.relPath,
            line: findLineNumber(text, svcMatch.index),
            recommendation: 'Move privileged queries to a server endpoint and use only the anon key with strict RLS on the client.'
          });
        }
      }

      // Unprotected exported Next.js Server Action mutations (or inline 'use server' actions)
      if (
        /\.(?:ts|tsx|js|jsx|mjs)$/.test(lower) &&
        !SKIP_SERVER_ACTION_FILE_RE.test(lower)
      ) {
        const text = file.readText();
        if (USE_SERVER_RE.test(text)) {
          const actionHits = findUnprotectedExportedServerActions(text, file.relPath);
          for (const hit of actionHits) {
            findings.push({
              id: `unprotected-server-action-${file.relPath}-${hit.exportName}-${hit.line}`,
              auditorId: 'supabase-firebase-rules',
              bugClass: 'nextjs-unprotected-server-action',
              severity: 'P1',
              title: hit.unverifiedSessionRead
                ? `Server Action "${hit.exportName}" relies on unverified auth.getSession() in ${file.relPath}`
                : `Unprotected Next.js Server Action "${hit.exportName}" mutation in ${file.relPath}`,
              detail: hit.unverifiedSessionRead
                ? 'Calling supabase.auth.getSession() reads unverified session cookies (UNVERIFIED_SESSION_READ) without server-side JWT verification. Use supabase.auth.getUser() or Better Auth auth.api.getSession() with a !session guard.'
                : 'This exported "use server" action runs a state-mutating backend operation without a verified auth or session check.',
              evidence: hit.evidence,
              filePath: file.relPath,
              line: hit.line,
              recommendation:
                'Verify the caller session inside the exported Server Action using supabase.auth.getUser(), auth.api.getSession() with an explicit `if (!session)` guard, getServerSession(), or requireAuth().'
            });
          }

          // Wave H: Inline "use server" closure capture leaks (env-secret -> ForgeBreach, db-row/auth-obj -> ForgeSiphon)
          const closureHits = findInlineClosureCaptureLeaks(text, file.relPath);
          for (const ch of closureHits) {
            findings.push({
              id: `rsc-closure-capture-leak-${file.relPath}-${ch.varName}-${ch.line}`,
              auditorId: 'supabase-firebase-rules',
              bugClass: 'rsc-closure-capture-leak',
              severity: ch.originKind === 'env-secret' ? 'P0' : 'P1',
              title: `Inline Server Action closure captures ${ch.originKind} "${ch.varName}" in ${file.relPath}`,
              detail:
                ch.originKind === 'env-secret'
                  ? 'Inline "use server" functions serialize captured outer variables into client-bound action payloads; capturing env secrets risks secret disclosure if the closure payload is decoded or key-rotated.'
                  : 'Inline "use server" functions serialize captured outer DB rows or auth objects across the RSC boundary, leaking unprojected PII/credentials into client payloads.',
              evidence: ch.evidence,
              filePath: file.relPath,
              line: ch.line,
              recommendation:
                'Move the Server Action to a top-level "use server" module, pass only scalar IDs as arguments, and fetch secrets or DB rows inside the server action body.'
            });
          }
        }
      }
    }

    // Chronological DbSchemaGraph RLS operation drift, SECURITY DEFINER search_path & view security_invoker checks
    if (schemaGraph.dialect === 'supabase' || schemaGraph.dialect === 'postgres') {
      const seenDriftIds = new Set<string>();
      const pushDrift = (f: AuditFinding): void => {
        if (seenDriftIds.has(f.id)) return;
        seenDriftIds.add(f.id);
        findings.push(f);
      };

      const SENSITIVE_BILLING_ENTITLEMENT_TABLE_RE =
        /^(?:subscriptions?|user_?subscriptions?|billing(?:_?accounts?)?|entitlements?|licenses?|user_?trials?|trials?|credits?|credit_?balances?|wallets?|stripe_?customers?|plans?)$/i;
      const ADMIN_OR_SERVICE_PREDICATE_RE =
        /\b(?:service_role|is_admin|is_superadmin|has_role|admin_users)\b|\brole\s*(?:=|in\s*\([^)]*)\s*'(?:admin|owner|superadmin|service_role)'/i;

      const allSqlCombined = getProductionFiles(ctx)
        .filter((f) => f.relPath.toLowerCase().endsWith('.sql'))
        .map((f) => stripSqlCommentsPreserveLines(f.readText()))
        .join('\n');

      const reportedWithCheckTables = new Set<string>();
      const reportedClientPrivTables = new Set<string>();
      const reportedSecDefinerFns = new Set<string>();
      for (const table of Object.values(schemaGraph.tables)) {
        if (table.schemaName !== 'public' || table.schemaSource !== 'sql-migration') continue;
        checksEvaluated++;

        // 1. Chronological DISABLE ROW LEVEL SECURITY
        if (table.rlsExplicitlyDisabled) {
          pushDrift({
            id: `schema-rls-disabled-${table.filePath}-${table.name}`,
            auditorId: 'supabase-firebase-rules',
            bugClass: 'schema-rls-operation-drift',
            severity: 'P0',
            title: `Row-Level Security explicitly disabled on public.${table.name} in ${table.filePath}`,
            detail:
              'A later migration executed DISABLE ROW LEVEL SECURITY, leaving the table exposed across PostgREST/Supabase clients.',
            evidence: `ALTER TABLE ${table.schemaName}.${table.name} DISABLE ROW LEVEL SECURITY`,
            filePath: table.filePath,
            line: table.line,
            recommendation: `Re-enable RLS with ALTER TABLE ${table.schemaName}.${table.name} ENABLE ROW LEVEL SECURITY; and enforce scoped policies.`
          });
        }

        // 2. Permissive write/ALL policy (deduplicated from regex pass; INSERT-only WITH CHECK (true) is P1 spam risk, UPDATE/DELETE/ALL is P0)
        const isBillingTable = SENSITIVE_BILLING_ENTITLEMENT_TABLE_RE.test(table.name);
        const privilegedCols = table.columns.filter((c) => c.isPrivileged).map((c) => c.name);
        const hasPrivilegedColGuardInSql = (colName: string): boolean => {
          const escCol = colName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          const escTable = table.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          // Column-level REVOKE UPDATE(role) or BEFORE UPDATE trigger checking/resetting OLD.role / NEW.role
          return (
            new RegExp(`\\bREVOKE\\s+UPDATE\\s*\\([^)]*\\b${escCol}\\b[^)]*\\)\\s+ON\\s+(?:public\\.)?"?${escTable}"?`, 'i').test(allSqlCombined) ||
            new RegExp(`\\b(?:OLD|NEW)\\.${escCol}\\b[^;]{0,120}\\b(?:RAISE\\s+EXCEPTION|IS\\s+DISTINCT\\s+FROM|<>|!=)`, 'i').test(allSqlCombined) ||
            new RegExp(`\\bNEW\\.${escCol}\\s*:=\\s*OLD\\.${escCol}\\b`, 'i').test(allSqlCombined)
          );
        };

        for (const p of table.rlsPolicies) {
          if (p.isRestrictive) continue;
          const isPermissiveWrite = p.isPermissiveTrue && p.targetsPublicOrAnon && p.op !== 'SELECT';
          const policyDedupKey = `${p.filePath.replace(/\\/g, '/')}::${table.name}::${p.name}`;
          if (isPermissiveWrite && !reportedPermissivePolicies.has(policyDedupKey)) {
            const isInsertOnly = p.op === 'INSERT' && !isBillingTable;
            pushDrift({
              id: `schema-rls-permissive-op-${p.filePath}-${table.name}-${p.name}`,
              auditorId: 'supabase-firebase-rules',
              bugClass: 'schema-rls-operation-drift',
              severity: isInsertOnly ? 'P1' : 'P0',
              title: `Permissive RLS ${p.op} policy "${p.name}" on public.${table.name} in ${p.filePath}`,
              detail: isInsertOnly
                ? `Policy "${p.name}" permits unauthenticated public INSERTs (WITH CHECK true) on public.${table.name}, risking spam/table flooding unless rate-limited or scoped.`
                : isBillingTable && p.op === 'INSERT'
                  ? `Policy "${p.name}" permits unauthenticated public INSERTs (WITH CHECK true) on sensitive billing table public.${table.name}, allowing anyone to forge subscriptions or entitlements.`
                  : `Policy "${p.name}" evaluates to true for public/anon on ${p.op}, bypassing tenant isolation.`,
              evidence: `${p.op}: ${p.usingExpr || p.withCheckExpr || 'true'}`.slice(0, 140),
              filePath: p.filePath,
              line: p.line,
              recommendation: 'Scope the policy USING and WITH CHECK expressions to auth.uid() or a verified tenant claim.'
            });
          }

          // 2b. Client-writable RLS privilege escalation on sensitive billing/entitlement tables
          // (e.g., `CREATE POLICY ... ON public.subscriptions FOR INSERT/UPDATE USING (auth.uid() = user_id)`)
          const targetsClient = p.targetsClientRole !== undefined ? p.targetsClientRole : p.targetsPublicOrAnon;
          const isWriteOp = p.op === 'INSERT' || p.op === 'UPDATE' || p.op === 'ALL';
          const policyPredicates = `${p.usingExpr} ${p.withCheckExpr ?? ''}`;
          const isAdminGated = Boolean(p.isAdminGated) || ADMIN_OR_SERVICE_PREDICATE_RE.test(policyPredicates);

          if (isBillingTable && targetsClient && isWriteOp && !isPermissiveWrite && !isAdminGated) {
            const billingKey = `billing::${table.name}::${p.op}`;
            if (!reportedClientPrivTables.has(billingKey)) {
              reportedClientPrivTables.add(billingKey);
              pushDrift({
                id: `schema-rls-client-writable-billing-${p.filePath}-${table.name}-${p.op.toLowerCase()}`,
                auditorId: 'supabase-firebase-rules',
                bugClass: 'schema-rls-operation-drift',
                severity: 'P0',
                title: `Client-writable RLS ${p.op} policy "${p.name}" on sensitive billing table public.${table.name}`,
                detail: `Policy "${p.name}" allows authenticated/client users to ${p.op} rows directly in public.${table.name} (${policyPredicates.trim() || 'unrestricted'}). Any signed-in user can forge an active subscription, extend trials, or tamper with billing/entitlement records from the browser.`,
                evidence: `CREATE POLICY "${p.name}" ON public.${table.name} FOR ${p.op} (${policyPredicates.trim().slice(0, 110)})`,
                filePath: p.filePath,
                line: p.line,
                recommendation: `Drop client ${p.op} policies on public.${table.name}, restrict authenticated clients to SELECT only, and perform all billing/entitlement mutations from server-side webhooks using service_role.`
              });
            }
          } else if (
            !isBillingTable &&
            privilegedCols.length > 0 &&
            targetsClient &&
            (p.op === 'UPDATE' || p.op === 'ALL') &&
            !isPermissiveWrite &&
            !isAdminGated
          ) {
            // 2c. Client-writable self-update on tables containing privileged columns (e.g., profiles.role, users.plan/is_admin)
            const withCheck = p.withCheckExpr ?? '';
            const unprotectedPrivCols = privilegedCols.filter((col) => {
              const escCol = col.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
              const lockedInWithCheck =
                withCheck.length > 0 &&
                new RegExp(`\\b${escCol}\\b`, 'i').test(withCheck);
              return !lockedInWithCheck && !hasPrivilegedColGuardInSql(col);
            });
            if (unprotectedPrivCols.length > 0) {
              const privKey = `privcol::${table.name}`;
              if (!reportedClientPrivTables.has(privKey)) {
                reportedClientPrivTables.add(privKey);
                pushDrift({
                  id: `schema-rls-privileged-col-update-${p.filePath}-${table.name}-${p.name}`,
                  auditorId: 'supabase-firebase-rules',
                  bugClass: 'schema-rls-operation-drift',
                  severity: 'P0',
                  title: `Client-writable RLS ${p.op} policy "${p.name}" on public.${table.name} exposes privileged column(s): ${unprotectedPrivCols.join(', ')}`,
                  detail: `Policy "${p.name}" allows authenticated/client ${p.op} on public.${table.name} without locking privileged column(s) (${unprotectedPrivCols.join(', ')}) in WITH CHECK, column-level REVOKE/GRANT, or a BEFORE UPDATE trigger. Any signed-in user can self-escalate privileges (e.g., update their own role to admin).`,
                  evidence: `table=public.${table.name}, privilegedCols=[${unprotectedPrivCols.join(', ')}], policy="${p.name}" FOR ${p.op}`,
                  filePath: p.filePath,
                  line: p.line,
                  recommendation: `Protect privileged column(s) (${unprotectedPrivCols.join(', ')}) by enforcing immutability in WITH CHECK (e.g., ${unprotectedPrivCols[0]} = (SELECT ${unprotectedPrivCols[0]} FROM public.${table.name} WHERE id = auth.uid())), restricting column-level UPDATE GRANTs, or moving privileged attributes to a server-managed table.`
                });
              }
            }
          }

          // 3. UPDATE policy missing explicit WITH CHECK (skip when already flagged as permissive USING(true))
          // Note: PostgreSQL reuses USING as the implicit WITH CHECK when WITH CHECK is omitted,
          // so when USING already scopes auth.uid()/tenant ownership this is a P2 explicit-clarity recommendation.
          // Deduplicate per table for P2 implicit-WITH-CHECK notices to avoid noisy repeats across migrations.
          if (p.op === 'UPDATE' && !p.withCheckExpr && !isPermissiveWrite) {
            const tableDedupKey = `${table.schemaName}.${table.name}`.toLowerCase();
            if (p.referencesAuthUid && reportedWithCheckTables.has(tableDedupKey)) {
              continue;
            }
            if (p.referencesAuthUid) {
              reportedWithCheckTables.add(tableDedupKey);
            }
            pushDrift({
              id: `schema-rls-update-missing-with-check-${p.filePath}-${table.name}-${p.name}`,
              auditorId: 'supabase-firebase-rules',
              bugClass: 'schema-rls-operation-drift',
              severity: p.referencesAuthUid ? 'P2' : 'P1',
              title: `RLS UPDATE policy "${p.name}" on public.${table.name} missing WITH CHECK`,
              detail: p.referencesAuthUid
                ? 'PostgreSQL falls back to the USING clause when WITH CHECK is omitted, but declaring an explicit WITH CHECK prevents future policy refactors from allowing cross-tenant ownership reassignment.'
                : 'An UPDATE policy without WITH CHECK and without an auth.uid() predicate risks allowing authenticated users to reassign ownership/tenant columns to another tenant.',
              evidence: `CREATE/ALTER POLICY "${p.name}" ON ${table.name} FOR UPDATE USING (${p.usingExpr}) (no WITH CHECK)`,
              filePath: p.filePath,
              line: p.line,
              recommendation: 'Add an explicit WITH CHECK (auth.uid() = user_id) matching the USING ownership predicate.'
            });
          }
        }

        // 4. Operation-level policy coverage gaps on mutated tables (cleanly allows public-catalog SELECT USING(true) with no mutations!)
        if (table.rlsEnabled) {
          const opsCovered = new Set(table.rlsPolicies.map((p) => p.op));
          const hasAll = opsCovered.has('ALL');
          const mutatedOps = new Set<'INSERT' | 'UPDATE' | 'DELETE'>();
          for (const ref of table.supabaseClientRefs) {
            const op = ref.split(':').pop();
            if (op === 'insert') mutatedOps.add('INSERT');
            else if (op === 'update') mutatedOps.add('UPDATE');
            else if (op === 'delete') mutatedOps.add('DELETE');
            else if (op === 'upsert') {
              mutatedOps.add('INSERT');
              mutatedOps.add('UPDATE');
            }
          }

          if (!hasAll && mutatedOps.size > 0) {
            const missingOps = [...mutatedOps].filter((op) => !opsCovered.has(op));
            if (missingOps.length > 0) {
              pushDrift({
                id: `schema-rls-op-gap-${table.filePath}-${table.name}`,
                auditorId: 'supabase-firebase-rules',
                bugClass: 'schema-rls-operation-drift',
                severity: 'P1',
                title: `RLS policy gap on mutated table public.${table.name}: missing ${missingOps.join(', ')} policy`,
                detail: `Application code mutates public.${table.name} (${missingOps.join(', ')}), but chronological RLS policies only cover [${[...opsCovered].join(', ') || 'none'}].`,
                evidence: `policies=[${[...opsCovered].join(',') || 'none'}], clientMutations=[${[...mutatedOps].join(',')}]`,
                filePath: table.filePath,
                line: table.line,
                recommendation: `Add explicit ${missingOps.join('/')} RLS policies (or review whether mutations require service-role server endpoints).`
              });
            }
          } else if (table.rlsPolicies.length === 0 && table.supabaseClientRefs.length > 0) {
            pushDrift({
              id: `schema-rls-no-policies-${table.filePath}-${table.name}`,
              auditorId: 'supabase-firebase-rules',
              bugClass: 'schema-rls-operation-drift',
              severity: 'P1',
              title: `RLS-enabled table public.${table.name} has 0 active policies after migration replay`,
              detail: `All RLS policies on public.${table.name} were dropped or omitted while Supabase client queries reference the table.`,
              evidence: `rlsEnabled=true, policies=0, refs=${table.supabaseClientRefs.slice(0, 2).join(', ')}`,
              filePath: table.filePath,
              line: table.line,
              recommendation: `Define explicit least-privilege RLS policies on public.${table.name}.`
            });
          }
        }
      }

      // 5. SECURITY DEFINER functions missing safe search_path (deduplicated per function name across migrations)
      for (const fn of schemaGraph.securityDefinerFunctions) {
        checksEvaluated++;
        const fnKey = fn.name.toLowerCase();
        if (!fn.hasSafeSearchPath && !reportedSecDefinerFns.has(fnKey)) {
          reportedSecDefinerFns.add(fnKey);
          pushDrift({
            id: `schema-rls-sec-definer-search-path-${fn.filePath}-${fn.name}-${fn.line}`,
            auditorId: 'supabase-firebase-rules',
            bugClass: 'schema-rls-operation-drift',
            severity: 'P1',
            title: `SECURITY DEFINER function "${fn.name}" missing SET search_path = '' in ${fn.filePath}`,
            detail:
              'PostgreSQL SECURITY DEFINER functions without an immutable `SET search_path = ""` or `pg_temp` are vulnerable to search_path object-shadowing privilege escalation.',
            evidence: `FUNCTION ${fn.name} SECURITY DEFINER without SET search_path = ''`,
            filePath: fn.filePath,
            line: fn.line,
            recommendation: `Add \`SET search_path = ''\` (or \`SET search_path = pg_catalog, pg_temp\`) to function "${fn.name}".`
          });
        }
      }

      // 6. Views missing security_invoker = true
      for (const view of schemaGraph.viewsWithoutSecurityInvoker) {
        checksEvaluated++;
        pushDrift({
          id: `schema-rls-view-security-invoker-${view.filePath}-${view.name}-${view.line}`,
          auditorId: 'supabase-firebase-rules',
          bugClass: 'schema-rls-operation-drift',
          severity: 'P1',
          title: `View "${view.name}" missing WITH (security_invoker = true) in ${view.filePath}`,
          detail:
            'PostgreSQL views default to security_definer semantics (executing as the view owner and bypassing underlying table RLS) unless `WITH (security_invoker = true)` is set.',
          evidence: `CREATE VIEW ${view.name} without security_invoker = true`,
          filePath: view.filePath,
          line: view.line,
          recommendation: `Recreate or alter view "${view.name}" with \`WITH (security_invoker = true)\`.`
        });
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
