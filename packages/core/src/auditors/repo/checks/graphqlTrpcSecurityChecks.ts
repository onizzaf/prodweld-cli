import { extractDbSchemaGraph } from '../../../analysis/schemaExtractor.js';
import type { ArcContextGraphV2, AuditFinding, DbTableSchema, ProdWeldRepoAuditor } from '../../../types.js';
import {
  extractDelimitedWindow,
  findLineNumber,
  getStrippedCode
} from '../lexingHelpers.js';
import { isProdWeldInternalCheckModule } from '../mergedAuditorHelper.js';
import { getProductionFiles } from '../../../runner/posixPathUtils.js';

const AUDITOR_ID = 'graphql-trpc-security';
const CODE_EXT_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;
const SKIP_PATH_RE = /(?:^|\/)(?:node_modules|dist|out|coverage)\/|\.(?:test|spec)\.[^/]+$|\.auditor\.ts$/i;

const GRAPHQL_SERVER_RE = /\b(?:new\s+ApolloServer|createYoga)\s*\(|\bmercurius\b/g;
const GRAPHQL_RELEVANT_RE =
  /\b(?:new\s+ApolloServer|createYoga|mercurius|makeExecutableSchema|buildSchema|graphql-yoga)\b|\bMutation\s*:\s*\{/;
const TRPC_RELEVANT_RE =
  /\b(?:publicProcedure|protectedProcedure|adminProcedure|t\.procedure|initTRPC)\b/;

// 1. GraphQL CSRF / batching / production stacktrace leakage
const GQL_CSRF_FALSE_RE = /\bcsrfPrevention\s*:\s*false\b/g;
const GQL_BATCH_TRUE_RE = /\ballowBatchedHttpRequests\s*:\s*true\b/g;
const GQL_BATCH_GUARD_RE = /\b(?:batchLimit|maxBatchSize|rateLimit|costLimit|complexityLimit)\b/;
const GQL_DEBUG_STACK_RE = /\b(?:debug|includeStacktraceInErrorResponses)\s*:\s*true\b/g;
const GQL_INTROSPECTION_TRUE_RE = /\bintrospection\s*:\s*true\b/g;
const GQL_DEPTH_LIMIT_GUARD_RE =
  /\b(?:depthLimit|validationRules|complexityLimit|costLimit|queryComplexity|createComplexityRule|armor|maxDepth|maxComplexity)\b/i;
const GQL_IF_DEV_GUARD_RE = /\bif\s*\([^)]*NODE_ENV[^)]*(?:!==\s*['"]production['"]|===\s*['"](?:development|dev|test)['"])/;

// 2. GraphQL Mutation resolver missing auth guard
const GQL_MUTATION_BLOCK_RE = /\bMutation\s*:\s*\{/g;
const DB_MUTATION_RE =
  /\.(?:create|update|delete|upsert|insert|updateMany|deleteMany)\s*\(|\bDELETE\s+FROM\b|\bUPDATE\s+[\w."]+\s+SET\b|\bINSERT\s+INTO\b/i;
const GQL_FILE_MIDDLEWARE_AUTH_RE = /\b(?:authChecker|createAuthDirective)\b|\bshield\s*\(|@auth\b/i;
const GQL_BLOCK_AUTH_GUARD_RE =
  /\b(?:context\.user|ctx\.user|context\.session|ctx\.session|context\.auth|ctx\.auth|context\.currentUser|ctx\.currentUser|requireAuth|assertAuth|isAuthenticated)\b/i;
const PUBLIC_AUTH_MUTATION_NAME_RE =
  /^(?:login|logIn|signin|signIn|register|signup|signUp|forgotPassword|requestPasswordReset|resetPassword|verifyEmail|confirmEmail|resendVerification|refreshToken|logout|logOut|signout|signOut|subscribeNewsletter|contactUs)$/i;

// 3. tRPC missing/permissive input validation OR protected mutation IDOR
const TRPC_PROC_START_RE = /\b(protectedProcedure|publicProcedure|adminProcedure|t\.procedure)\b/g;
const TRPC_WEAK_INPUT_RE = /\(\s*z\.(?:any|unknown)\s*\(\s*\)\s*\)/;
const TRPC_DESTRUCTIVE_WRITE_RE = /\.(?:update|delete|updateMany|deleteMany)\s*\(/;
const TRPC_INPUT_ID_RE = /\binput\.(?:id|userId|accountId|orgId|projectId|teamId|recordId)\b/;
const TRPC_OWNER_SCOPE_RE =
  /\b(?:ctx\.session|ctx\.user|ownerId|owner_id|tenantId|tenant_id|user_id)\b|\buserId\s*:\s*ctx\.|\borgId\s*:\s*ctx\.|\brole\s*===\s*['"]ADMIN['"]/i;

interface ObjectEntry {
  name: string;
  text: string;
  startIndex: number;
}

function splitObjectEntries(block: string, blockStartInCode: number): ObjectEntry[] {
  const innerStart = block.startsWith('{') ? 1 : 0;
  const innerEnd = block.endsWith('}') ? block.length - 1 : block.length;
  const entries: ObjectEntry[] = [];
  let depthParen = 0;
  let depthBrace = 0;
  let depthBracket = 0;
  let quote: string | null = null;
  let segStart = innerStart;

  const pushSegment = (start: number, end: number): void => {
    const raw = block.slice(start, end);
    const trimmed = raw.trim();
    if (!trimmed) return;
    const leadWs = raw.length - raw.trimStart().length;
    const nameMatch = /^(?:async\s+)?(?:['"`]([^'"`]+)['"`]|([a-zA-Z_$][a-zA-Z0-9_$]*))\s*(?::|\()/.exec(trimmed);
    const name = nameMatch?.[1] ?? nameMatch?.[2] ?? '';
    entries.push({
      name,
      text: trimmed,
      startIndex: blockStartInCode + start + leadWs
    });
  };

  for (let i = innerStart; i < innerEnd; i++) {
    const ch = block[i]!;
    if (quote) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '\'' || ch === '"' || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '(') depthParen++;
    else if (ch === ')') depthParen = Math.max(0, depthParen - 1);
    else if (ch === '{') depthBrace++;
    else if (ch === '}') depthBrace = Math.max(0, depthBrace - 1);
    else if (ch === '[') depthBracket++;
    else if (ch === ']') depthBracket = Math.max(0, depthBracket - 1);
    else if (ch === ',' && depthParen === 0 && depthBrace === 0 && depthBracket === 0) {
      pushSegment(segStart, i);
      segStart = i + 1;
    }
  }
  pushSegment(segStart, innerEnd);
  return entries;
}

interface ChainedCall {
  name: string;
  argsWindow: string;
  openIdx: number;
}

function walkTrpcProcedureChain(code: string, startAfterProcIdx: number): ChainedCall[] {
  const calls: ChainedCall[] = [];
  let pos = startAfterProcIdx;
  const maxPos = Math.min(code.length, startAfterProcIdx + 12000);

  while (pos < maxPos) {
    const rest = code.slice(pos, Math.min(maxPos, pos + 200));
    const m = /^\s*\.\s*([a-zA-Z_$][a-zA-Z0-9_$]*)\s*\(/.exec(rest);
    if (!m?.[1]) break;
    const name = m[1];
    const openIdx = pos + m[0].length - 1;
    const argsWindow = extractDelimitedWindow(code, openIdx, '(', ')', 8000);
    calls.push({ name, argsWindow, openIdx });
    pos = openIdx + argsWindow.length;
    if (name === 'mutation' || name === 'query' || name === 'subscription') {
      break;
    }
  }

  return calls;
}

export const graphqlTrpcSecurityChecks: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcSchema — GraphQL & tRPC Authorization, Batching & Input Validation Auditor',
  description:
    'Detects GraphQL servers with disabled CSRF prevention, unguarded batching, or production stack traces; GraphQL Mutation resolvers missing auth checks; and tRPC mutations with missing/z.any() input validation or cross-tenant IDOR.',
  bugClasses: [
    'graphql-batching-or-csrf-unprotected',
    'graphql-resolver-missing-auth-guard',
    'trpc-missing-input-validation-or-idor',
    'graphql-introspection-enabled-prod',
    'graphql-missing-depth-or-complexity-limit',
    'schema-tenant-scope-omitted'
  ],
  run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    const arcV2 = ctx.appContext as Partial<ArcContextGraphV2> | undefined;
    const dbSchema = arcV2?.dbSchema ?? extractDbSchemaGraph(getProductionFiles(ctx));
    const tenantKeyedTables = new Map<string, DbTableSchema>();
    for (const tbl of Object.values(dbSchema.tables)) {
      if (tbl.columns.some((c) => c.isTenantKey)) {
        tenantKeyedTables.set(tbl.name.toLowerCase(), tbl);
      }
    }

    const checkTenantScopeInBody = (
      body: string,
      normPath: string,
      text: string,
      baseIdx: number,
      isMutation: boolean
    ): void => {
      if (tenantKeyedTables.size === 0) return;
      const queryRe =
        /\b(?:prisma|ctx\.db|context\.db|db)(?:\?\.)?\s*\.\s*([A-Za-z0-9_]+)\s*\.\s*(findUnique|findFirst|findMany|update|delete|updateMany|deleteMany)\s*\(/g;
      let qm: RegExpExecArray | null;
      while ((qm = queryRe.exec(body)) !== null) {
        const rawModel = qm[1]!.toLowerCase();
        const op = qm[2]!;
        const tbl = tenantKeyedTables.get(rawModel);
        if (!tbl) continue;
        const callWin = extractDelimitedWindow(body, qm.index + qm[0].length - 1, '(', ')', 800);
        const tenantCols = tbl.columns.filter((c) => c.isTenantKey).map((c) => c.name);
        const hasTenantPredicate =
          /\b(?:userId|user_id|ownerId|owner_id|tenantId|tenant_id|orgId|org_id|organizationId|accountId|workspaceId|teamId)\s*:/.test(
            callWin
          ) ||
          tenantCols.some((tc) => new RegExp(`\\b${tc.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*:`, 'i').test(callWin));
        if (!hasTenantPredicate) {
          const line = findLineNumber(text, baseIdx + qm.index);
          findings.push({
            id: `schema-tenant-scope-omitted-${normPath}-${tbl.name}-${line}`,
            auditorId: AUDITOR_ID,
            bugClass: 'schema-tenant-scope-omitted',
            severity: isMutation || /^(?:update|delete)/.test(op) ? 'P0' : 'P1',
            title: `Query on tenant-keyed table "${tbl.name}" omits tenant/owner scope in ${normPath}`,
            detail: `Schema table "${tbl.name}" defines tenant key column(s) [${tenantCols.join(', ')}], but ${rawModel}.${op}() omits a tenant/owner predicate in its where clause.`,
            evidence: `${rawModel}.${op}${callWin.replace(/\s+/g, ' ').slice(0, 100)}`,
            filePath: normPath,
            line,
            recommendation: `Include the authenticated caller's tenant/owner key (${tenantCols[0] ?? 'tenantId'}) in the where clause.`
          });
        }
      }
    };

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(normPath)) continue;
      if (!CODE_EXT_RE.test(normPath)) continue;

      const text = file.readText();
      if (!text) continue;
      if (isProdWeldInternalCheckModule(normPath, text)) continue;
      if (!GRAPHQL_RELEVANT_RE.test(text) && !TRPC_RELEVANT_RE.test(text)) continue;
      const code = getStrippedCode(file);

      const isGql = GRAPHQL_RELEVANT_RE.test(code);
      const isTrpc = TRPC_RELEVANT_RE.test(code);
      if (!isGql && !isTrpc) continue;
      checksEvaluated++;

      // 1. GraphQL CSRF / batching / production error stacktrace exposure
      if (isGql) {
        GRAPHQL_SERVER_RE.lastIndex = 0;
        let srvMatch: RegExpExecArray | null;
        while ((srvMatch = GRAPHQL_SERVER_RE.exec(code)) !== null) {
          const isCall = srvMatch[0].endsWith('(');
          const configSlice = isCall
            ? extractDelimitedWindow(code, srvMatch.index + srvMatch[0].length - 1, '(', ')', 4000)
            : code;
          const configOffset = isCall ? srvMatch.index + srvMatch[0].length - 1 : 0;

          const issues: string[] = [];
          let hitIdx = srvMatch.index;

          GQL_CSRF_FALSE_RE.lastIndex = 0;
          const csrfMatch = GQL_CSRF_FALSE_RE.exec(configSlice);
          if (csrfMatch) {
            issues.push('csrfPrevention: false');
            hitIdx = configOffset + csrfMatch.index;
          }

          GQL_BATCH_TRUE_RE.lastIndex = 0;
          const batchMatch = GQL_BATCH_TRUE_RE.exec(configSlice);
          if (batchMatch && !GQL_BATCH_GUARD_RE.test(code)) {
            issues.push('allowBatchedHttpRequests: true without batch/rate/cost limit');
            if (!csrfMatch) hitIdx = configOffset + batchMatch.index;
          }

          GQL_DEBUG_STACK_RE.lastIndex = 0;
          const debugMatch = GQL_DEBUG_STACK_RE.exec(configSlice);
          if (debugMatch) {
            const absDebugIdx = configOffset + debugMatch.index;
            const beforeContext = code.slice(Math.max(0, srvMatch.index - 160), srvMatch.index);
            const propContext = code.slice(Math.max(0, absDebugIdx - 80), absDebugIdx);
            const isDevGuarded =
              GQL_IF_DEV_GUARD_RE.test(beforeContext) || GQL_IF_DEV_GUARD_RE.test(propContext);
            if (!isDevGuarded) {
              issues.push(`${debugMatch[0]} unconditionally enabled in production`);
              if (!csrfMatch && !batchMatch) hitIdx = absDebugIdx;
            }
          }

          if (issues.length > 0) {
            findings.push({
              id: `graphql-batching-or-csrf-unprotected-${normPath}`,
              auditorId: AUDITOR_ID,
              bugClass: 'graphql-batching-or-csrf-unprotected',
              severity: 'P1',
              title: `GraphQL CSRF, batching, or debug exposure in ${normPath}`,
              detail: `GraphQL server configuration has hardening gap(s): ${issues.join('; ')}.`,
              evidence: issues.join(' | ').slice(0, 150),
              filePath: normPath,
              line: findLineNumber(text, hitIdx),
              recommendation:
                'Keep csrfPrevention: true, cap batched queries with rate/cost/batch limits (or disable batching), and gate debug/stacktrace flags to NODE_ENV !== "production".'
            });
            break;
          }

          GQL_INTROSPECTION_TRUE_RE.lastIndex = 0;
          const introMatch = GQL_INTROSPECTION_TRUE_RE.exec(configSlice);
          if (introMatch) {
            const absIntroIdx = configOffset + introMatch.index;
            const beforeCtx = code.slice(Math.max(0, srvMatch.index - 160), srvMatch.index);
            const propCtx = code.slice(Math.max(0, absIntroIdx - 120), absIntroIdx + 80);
            if (!GQL_IF_DEV_GUARD_RE.test(beforeCtx) && !/NODE_ENV\s*(?:!==|!=)\s*['"]production['"]/i.test(propCtx)) {
              findings.push({
                id: `graphql-introspection-enabled-prod-${normPath}`,
                auditorId: AUDITOR_ID,
                bugClass: 'graphql-introspection-enabled-prod',
                severity: 'P1',
                title: `GraphQL introspection unconditionally enabled in ${normPath}`,
                detail:
                  'Exposing GraphQL introspection in production reveals full schema types, queries, and mutations to attackers (CWE-200).',
                evidence: introMatch[0],
                filePath: normPath,
                line: findLineNumber(text, absIntroIdx),
                recommendation: 'Set introspection: process.env.NODE_ENV !== "production".'
              });
            }
          }

          if (!GQL_DEPTH_LIMIT_GUARD_RE.test(code)) {
            findings.push({
              id: `graphql-missing-depth-or-complexity-limit-${normPath}`,
              auditorId: AUDITOR_ID,
              bugClass: 'graphql-missing-depth-or-complexity-limit',
              severity: 'P1',
              title: `GraphQL server missing query depth or complexity limit in ${normPath}`,
              detail:
                'GraphQL endpoints without depth or query-complexity limits are vulnerable to deeply nested denial-of-service queries (CWE-400).',
              evidence: srvMatch[0].slice(0, 100),
              filePath: normPath,
              line: findLineNumber(text, srvMatch.index),
              recommendation: 'Add validationRules with graphql-depth-limit, query complexity limits, or GraphQL Armor.'
            });
          }
        }

        // 2. GraphQL Mutation resolvers missing auth guard (per-resolver check so siblings cannot mask each other)
        if (!GQL_FILE_MIDDLEWARE_AUTH_RE.test(code)) {
          let resolverHit: { startIndex: number; evidence: string } | null = null;
          GQL_MUTATION_BLOCK_RE.lastIndex = 0;
          let mm: RegExpExecArray | null;
          while ((mm = GQL_MUTATION_BLOCK_RE.exec(code)) !== null && !resolverHit) {
            const braceIdx = mm.index + mm[0].length - 1;
            const block = extractDelimitedWindow(code, braceIdx, '{', '}', 50000);
            const entries = splitObjectEntries(block, braceIdx);
            for (const entry of entries) {
              if (entry.name && PUBLIC_AUTH_MUTATION_NAME_RE.test(entry.name)) continue;
              if (DB_MUTATION_RE.test(entry.text) && !GQL_BLOCK_AUTH_GUARD_RE.test(entry.text)) {
                resolverHit = {
                  startIndex: entry.startIndex,
                  evidence: entry.text.replace(/\s+/g, ' ').slice(0, 130)
                };
                break;
              }
            }
          }

          if (resolverHit) {
            findings.push({
              id: `graphql-resolver-missing-auth-guard-${normPath}`,
              auditorId: AUDITOR_ID,
              bugClass: 'graphql-resolver-missing-auth-guard',
              severity: 'P0',
              title: `GraphQL Mutation resolver writes to DB without auth check in ${normPath}`,
              detail:
                'GraphQL Mutation resolver executes a database write without checking context.user / context.session or enforcing graphql-shield / @auth directives.',
              evidence: resolverHit.evidence,
              filePath: normPath,
              line: findLineNumber(text, resolverHit.startIndex),
              recommendation:
                'Enforce authentication and ownership checks in every Mutation resolver (e.g. if (!ctx.user) throw new GraphQLError("UNAUTHENTICATED")) or apply graphql-shield middleware.'
            });
          }
          // Check GraphQL Query & Mutation resolvers for schema-tenant-scope-omitted
          for (const blockKindRe of [/\bQuery\s*:\s*\{/g, /\bMutation\s*:\s*\{/g]) {
            let bkm: RegExpExecArray | null;
            while ((bkm = blockKindRe.exec(code)) !== null) {
              const braceIdx = bkm.index + bkm[0].length - 1;
              const block = extractDelimitedWindow(code, braceIdx, '{', '}', 50000);
              const isMut = bkm[0].startsWith('Mutation');
              for (const entry of splitObjectEntries(block, braceIdx)) {
                if (entry.name && PUBLIC_AUTH_MUTATION_NAME_RE.test(entry.name)) continue;
                checkTenantScopeInBody(entry.text, normPath, text, entry.startIndex, isMut);
              }
            }
          }
        }
      }

      // 3. tRPC missing/permissive input validation OR protected mutation IDOR (balanced chain walker)
      if (isTrpc) {
        TRPC_PROC_START_RE.lastIndex = 0;
        let pm: RegExpExecArray | null;
        while ((pm = TRPC_PROC_START_RE.exec(code)) !== null) {
          const procKind = pm[1] ?? '';
          const chain = walkTrpcProcedureChain(code, pm.index + pm[0].length);
          const procCall = chain.find((c) => c.name === 'mutation' || c.name === 'query');
          if (procCall && procKind !== 'adminProcedure') {
            checkTenantScopeInBody(
              procCall.argsWindow,
              normPath,
              text,
              procCall.openIdx,
              procCall.name === 'mutation'
            );
          }
          const mutCall = chain.find((c) => c.name === 'mutation');
          if (!mutCall) continue;

          const mutBody = mutCall.argsWindow;
          if (!DB_MUTATION_RE.test(mutBody)) continue;

          const inputCall = chain.find((c) => c.name === 'input');
          let trpcIssue: { detail: string; evidence: string } | null = null;

          if (inputCall && TRPC_WEAK_INPUT_RE.test(inputCall.argsWindow)) {
            trpcIssue = {
              detail:
                'tRPC mutation uses permissive z.any() / z.unknown() input schema before mutating the database, bypassing runtime field validation and enabling mass assignment.',
              evidence: `${procKind}.input${inputCall.argsWindow}.mutation(...)`.replace(/\s+/g, ' ').slice(0, 130)
            };
          } else if (
            procKind !== 'publicProcedure' &&
            !inputCall &&
            /\binput\b/.test(mutBody)
          ) {
            trpcIssue = {
              detail:
                'tRPC mutation accesses input and writes to the database without a strict .input(z.object(...)) validation schema.',
              evidence: `${procKind}.mutation(${mutBody.slice(1, 100)}`.replace(/\s+/g, ' ').slice(0, 130)
            };
          } else if (
            procKind === 'protectedProcedure' &&
            TRPC_DESTRUCTIVE_WRITE_RE.test(mutBody) &&
            TRPC_INPUT_ID_RE.test(mutBody) &&
            !TRPC_OWNER_SCOPE_RE.test(mutBody)
          ) {
            trpcIssue = {
              detail:
                'tRPC protectedProcedure updates or deletes a record by caller-supplied input ID without scoping the query to ctx.session / ctx.user ownership (cross-tenant IDOR).',
              evidence: `${procKind}...mutation(${mutBody.slice(1, 110)}`.replace(/\s+/g, ' ').slice(0, 130)
            };
          }

          if (trpcIssue) {
            findings.push({
              id: `trpc-missing-input-validation-or-idor-${normPath}`,
              auditorId: AUDITOR_ID,
              bugClass: 'trpc-missing-input-validation-or-idor',
              severity: 'P1',
              title: `tRPC mutation input validation or IDOR gap in ${normPath}`,
              detail: trpcIssue.detail,
              evidence: trpcIssue.evidence,
              filePath: normPath,
              line: findLineNumber(text, pm.index),
              recommendation:
                'Validate every tRPC mutation with a strict Zod schema (.input(z.object({...}))) and always scope update/delete where clauses to ctx.session.user.id / tenant ownership.'
            });
            break;
          }
        }
      }
    }

    if (checksEvaluated === 0) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'No GraphQL or tRPC server/router files detected in repository',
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
