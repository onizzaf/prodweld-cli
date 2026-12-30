import { parseSourceFileLight, resolveImportedSymbolsFromParsed, walkAst } from './astHelper.js';
import type {
  ArcContextGraphV2,
  FileTaintSummary,
  RepoFileEntry,
  SanitizerTag,
  TaintSinkKind,
  TaintSourceKind
} from '../types.js';

export const TAINT_CODE_EXT_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;
export const TAINT_SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|\.git|dist|out|coverage|__tests__|__mocks__|fixtures)\/|\.(?:test|spec|auditor|bench)\.[^/]+$/i;
const CODE_EXT_RE = TAINT_CODE_EXT_RE;
const SKIP_PATH_RE = TAINT_SKIP_PATH_RE;

const USE_SERVER_RE = /(?:^|[;{\r\n])\s*(['"])use server\1\s*(?:;|$|[\r\n])/m;

/** Fast single-pass prefilter matching any taint source, tRPC .query/.mutation, or GraphQL Query/Mutation. */
const FAST_TAINT_ENTRY_PREFILTER_RE =
  /(?:\b(?:req|request)\.(?:query|params|body|json|formData)|\b(?:req|request)\.headers\b(?!\s*\()|\bsearchParams\.get\s*\(|\bc\.req\.(?:query|param|json|text|header)\s*\(|\bformData\.get\s*\(|\b(?:fetchUrl|scrapePage|fetchWeb|crawlUrl|readExternalUrl|vectorSearch|ragSearch|similaritySearch|queryEmbeddings|retrieveChunks)\s*\(|\b(?:webhookPayload|githubIssue|pullRequestBody|slackMessage|emailBody|ticketBody|supportTicket|inboundEmail|userBio|commentText|postContent|userNote)\b|\.(?:query|mutation)\s*\(\s*(?:async\s*)?\(\s*(?:\{|input\b)|\b(?:Query|Mutation)\s*:\s*\{)/;

const FAST_SOURCE_PREFILTER_RE =
  /(?:(?:req|request)\.(?:query|params|body|json|formData)|(?:req|request)\.headers\b(?!\s*\()|searchParams\.get|c\.req\.|formData\.get|fetchUrl|scrapePage|fetchWeb|crawlUrl|readExternalUrl|vectorSearch|ragSearch|similaritySearch|queryEmbeddings|retrieveChunks|webhookPayload|githubIssue|pullRequestBody|slackMessage|emailBody|ticketBody|supportTicket|inboundEmail|userBio|commentText|postContent|userNote)/;

const FAST_BARRIER_PREFILTER_RE =
  /DOMPurify|sanitizeHtml|escapeHtml|\.replace\s*\(|\$queryRaw|\$executeRaw|\bsql`|Number|parseInt|BigInt|path\.(?:basename|resolve)|new\s+URL|startsWith|execFile|spawn|z\.object|tenantId|tenant_id|userId|user_id|ownerId|owner_id|requireApproval|humanApproved|confirmAction|hitlApproved|\.(?:query|execute)\s*\(/i;

const FAST_SINK_PREFILTER_RE =
  /(?:\$queryRawUnsafe|\$executeRawUnsafe|sql\.raw|\.(?:query|execute)\s*\(|(?:res|NextResponse|c)\.json\s*\(|\b(?:fetch|axios|redirect|exec|execSync|spawn|spawnSync|readFile|readFileSync|writeFile|writeFileSync|createReadStream|sendFile|create|update|upsert|insert|updateMany|deleteMany|generateText|streamText|generateObject|invoke|callModel|runShellTool|execTool|executeSqlTool|writeDbTool)\s*\()/;

const SOURCE_PATTERNS: ReadonlyArray<{ kind: TaintSourceKind; re: RegExp }> = [
  {
    kind: 'http-param',
    re: /\b(?:req|request)\.(?:query|params)\b|\bsearchParams\.get\s*\(|\bc\.req\.(?:query|param)\s*\(/
  },
  {
    kind: 'http-body',
    re: /\b(?:req|request)\.body\b|\b(?:req|request)\.json\s*\(|\bc\.req\.(?:json|text)\s*\(/
  },
  {
    kind: 'http-header',
    re: /\b(?:req|request)\.headers\b(?!\s*\()|\bc\.req\.header\s*\(/
  },
  {
    kind: 'form-data',
    re: /\b(?:req|request)\.formData\s*\(|\bformData\.get\s*\(/
  },
  {
    kind: 'agent-web-fetch',
    re: /\b(?:fetchUrl|scrapePage|fetchWeb|crawlUrl|readExternalUrl)\s*\(/
  },
  {
    kind: 'agent-rag-chunk',
    re: /\b(?:vectorSearch|ragSearch|similaritySearch|queryEmbeddings|retrieveChunks)\s*\(/
  },
  {
    kind: 'agent-webhook-text',
    re: /\b(?:webhookPayload|githubIssue|pullRequestBody|slackMessage)\b/
  },
  {
    kind: 'agent-email-ticket',
    re: /\b(?:emailBody|ticketBody|supportTicket|inboundEmail)\b/
  },
  {
    kind: 'agent-db-user-text',
    re: /\b(?:userBio|commentText|postContent|userNote)\b/
  }
];

const SINK_LEAF_NAMES = new Set<string>([
  '$queryRawUnsafe',
  '$executeRawUnsafe',
  'raw',
  'query',
  'execute',
  'fetch',
  'axios',
  'get',
  'post',
  'put',
  'patch',
  'delete',
  'head',
  'request',
  'redirect',
  'exec',
  'execSync',
  'spawn',
  'spawnSync',
  'readFile',
  'readFileSync',
  'writeFile',
  'writeFileSync',
  'createReadStream',
  'sendFile',
  'create',
  'update',
  'upsert',
  'insert',
  'updateMany',
  'deleteMany',
  'json',
  'generateText',
  'streamText',
  'generateObject',
  'invoke',
  'callModel',
  'runShellTool',
  'execTool',
  'executeSqlTool',
  'writeDbTool'
]);
interface SinkRule {
  sinkKind: TaintSinkKind;
  calleeRe: RegExp;
  urlArgIdx?: number;
}

const SINK_RULES: readonly SinkRule[] = [
  {
    sinkKind: 'sql',
    calleeRe: /^(?:[\w$.]+\.)?(?:\$queryRawUnsafe|\$executeRawUnsafe|sql\.raw|query|execute)$/
  },
  {
    sinkKind: 'ssrf',
    calleeRe: /^(?:fetch|axios|axios\.(?:get|post|put|patch|delete|head|request))$/,
    urlArgIdx: 0
  },
  {
    sinkKind: 'redirect',
    calleeRe: /^(?:res\.redirect|NextResponse\.redirect|redirect)$/
  },
  {
    sinkKind: 'cmd',
    calleeRe: /^(?:[\w$.]+\.)?(?:exec|execSync|spawn|spawnSync)$/
  },
  {
    sinkKind: 'path',
    calleeRe:
      /^(?:(?:fs\.(?:promises\.)?)?(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream)|res\.sendFile)$/
  },
  {
    sinkKind: 'orm-write',
    calleeRe: /^(?:[\w$.]+\.)?(?:create|update|upsert|insert|updateMany|deleteMany)$/
  },
  {
    sinkKind: 'response-json',
    calleeRe: /^(?:res\.json|NextResponse\.json|c\.json)$/
  },
  {
    sinkKind: 'llm-prompt',
    calleeRe:
      /^(?:[\w$.]+\.)?(?:generateText|streamText|generateObject|completions\.create|messages\.create|invoke|callModel)$/
  },
  {
    sinkKind: 'mcp-shell',
    calleeRe: /^(?:[\w$.]+\.)?(?:runShellTool|execTool)$/
  },
  {
    sinkKind: 'mcp-db-write',
    calleeRe: /^(?:[\w$.]+\.)?(?:executeSqlTool|writeDbTool)$/
  }
];

const IDENT_TOKEN_RE = /[A-Za-z_$][\w$]*/g;

function isBooleanComparisonNode(ts: any, node: any): boolean {
  if (!node) return false;
  if (ts.isParenthesizedExpression(node)) return isBooleanComparisonNode(ts, node.expression);
  if (ts.isPrefixUnaryExpression(node) && node.operator === ts.SyntaxKind.ExclamationToken) return true;
  if (!ts.isBinaryExpression(node)) return false;
  const op = node.operatorToken?.kind;
  if (
    op === ts.SyntaxKind.EqualsEqualsEqualsToken ||
    op === ts.SyntaxKind.ExclamationEqualsEqualsToken ||
    op === ts.SyntaxKind.EqualsEqualsToken ||
    op === ts.SyntaxKind.ExclamationEqualsToken ||
    op === ts.SyntaxKind.LessThanToken ||
    op === ts.SyntaxKind.GreaterThanToken ||
    op === ts.SyntaxKind.LessThanEqualsToken ||
    op === ts.SyntaxKind.GreaterThanEqualsToken
  ) {
    return true;
  }
  if (op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.AmpersandAmpersandToken) {
    return isBooleanComparisonNode(ts, node.left) && isBooleanComparisonNode(ts, node.right);
  }
  return false;
}

function isTrivialLiteralNode(ts: any, node: any): boolean {
  const k = node.kind;
  return (
    k === ts.SyntaxKind.NumericLiteral ||
    k === ts.SyntaxKind.StringLiteral ||
    k === ts.SyntaxKind.NoSubstitutionTemplateLiteral ||
    k === ts.SyntaxKind.TrueKeyword ||
    k === ts.SyntaxKind.FalseKeyword ||
    k === ts.SyntaxKind.NullKeyword ||
    k === ts.SyntaxKind.RegularExpressionLiteral
  );
}

function fastNodeText(ts: any, sourceFile: any, node: any): string {
  if (ts.isIdentifier(node)) return node.text;
  if (ts.isPropertyAccessExpression(node) && ts.isIdentifier(node.expression)) {
    return `${node.expression.text}.${node.name.text}`;
  }
  return node.getText(sourceFile);
}

function classifySourceExpr(exprText: string): TaintSourceKind | null {
  if (!FAST_SOURCE_PREFILTER_RE.test(exprText)) return null;
  for (const { kind, re } of SOURCE_PATTERNS) {
    if (re.test(exprText)) return kind;
  }
  return null;
}

/**
 * Verifies sanitizer barriers strictly from AST body / expression semantics — NEVER from function name alone!
 */
export function detectVerifiedBarriersInText(exprOrBody: string): SanitizerTag[] {
  if (
    !exprOrBody ||
    (!exprOrBody.includes('(') && !exprOrBody.includes('`') && !exprOrBody.includes(':')) ||
    !FAST_BARRIER_PREFILTER_RE.test(exprOrBody)
  ) {
    return [];
  }
  const tags = new Set<SanitizerTag>();

  // HTML escaping / DOMPurify
  if (
    /\bDOMPurify\.sanitize\s*\(|\bsanitizeHtml\s*\(|\bescapeHtml\s*\(/i.test(exprOrBody) ||
    /\.replace\s*\(\s*\/[^/]*[<>&]/i.test(exprOrBody)
  ) {
    tags.add('html');
  }

  // SQL parameterization or tagged template (never sql.raw / $queryRawUnsafe; never encodeURIComponent!)
  if (
    (!/\$queryRawUnsafe|\$executeRawUnsafe|\bsql\.raw\b/.test(exprOrBody) &&
      /\b(?:prisma(?:\?\.)?\.\$queryRaw|prisma(?:\?\.)?\.\$executeRaw|sql)`/.test(exprOrBody)) ||
    /\.(?:query|execute)\s*\(\s*['"][^'"]*(?:\$\d+|\?)[^'"]*['"]\s*,\s*\[/.test(exprOrBody)
  ) {
    tags.add('sql');
  }

  // Strict numeric coercion + finiteness/integer validation
  if (
    /(?:Number|parseInt|BigInt)\s*\(/.test(exprOrBody) &&
    /\b(?:Number\.isFinite|Number\.isInteger|isNaN)\b|\/\^\\d\+\$\//.test(exprOrBody)
  ) {
    tags.add('sql-numeric');
  }

  // Path containment
  if (
    /\bpath\.basename\s*\(/.test(exprOrBody) ||
    (/\bpath\.resolve\s*\(/.test(exprOrBody) &&
      (/\bpath\.sep\b/.test(exprOrBody) || /\bpath\.relative\s*\(/.test(exprOrBody)))
  ) {
    tags.add('path');
  }

  // URL / SSRF allowlist
  if (
    /\bnew\s+URL\s*\(/.test(exprOrBody) &&
    /\.protocol\b/.test(exprOrBody) &&
    /\b(?:ALLOWED_HOSTS|ALLOWED_ORIGINS|allowlist|allowedHosts)\b|\.(?:has|includes)\s*\(/i.test(
      exprOrBody
    )
  ) {
    tags.add('url');
  }

  // Redirect containment
  if (
    /\.startsWith\s*\(\s*['"]\/['"]\s*\)/.test(exprOrBody) &&
    /!\s*[\w$.]+\.startsWith\s*\(\s*['"]\/\/['"]\s*\)/.test(exprOrBody)
  ) {
    tags.add('redirect');
  }

  // Command allowlist / execFile
  if (
    /\bexecFile(?:Sync)?\s*\(/.test(exprOrBody) ||
    (/\bspawn(?:Sync)?\s*\(/.test(exprOrBody) && !/\bshell\s*:\s*true\b/.test(exprOrBody))
  ) {
    tags.add('cmd');
  }

  // Strict schema validation (not passthrough/any)
  if (
    /\bz\.object\s*\(/.test(exprOrBody) &&
    !/\.passthrough\s*\(\s*\)/.test(exprOrBody) &&
    /\.(?:parse|safeParse)\s*\(/.test(exprOrBody)
  ) {
    tags.add('schema-strict');
  }

  // Tenant ownership predicate
  if (/\b(?:tenantId|tenant_id|userId|user_id|ownerId|owner_id)\s*:\s*(?:ctx\.|session\.|user\.)/.test(exprOrBody)) {
    tags.add('tenant-scope');
  }

  // Human-in-the-loop confirmation gate
  if (/\b(?:requireApproval|humanApproved|confirmAction|hitlApproved)\b/i.test(exprOrBody)) {
    tags.add('human-approval');
  }

  return [...tags];
}

function resolveRelativeTarget(fromFile: string, specifier: string): string | undefined {
  if (!specifier.startsWith('.')) return undefined;
  const normFrom = fromFile.replace(/\\/g, '/');
  const dir = normFrom.includes('/') ? normFrom.slice(0, normFrom.lastIndexOf('/')) : '';
  const rawParts = [...(dir ? dir.split('/') : []), ...specifier.replace(/\\/g, '/').split('/')];
  const stack: string[] = [];
  for (const p of rawParts) {
    if (!p || p === '.') continue;
    if (p === '..') stack.pop();
    else stack.push(p);
  }
  return stack.join('/').replace(/\.(?:js|jsx|mjs|cjs)$/, '.ts');
}

interface LazyFileTaintContext {
  summary: FileTaintSummary;
  analyzeAll(): FileTaintSummary['functions'];
  analyzeSourceEntries(): FileTaintSummary['functions'];
  analyzeNamed(targetFnName: string): FileTaintSummary['functions'];
  resolveReExports(targetFnName: string): Array<{ targetFile: string; targetFnName: string }>;
}

function hasModifierKind(node: any, kind: number): boolean {
  return Boolean(node?.modifiers?.some((m: any) => m.kind === kind));
}

function resolveTopLevelEsmImportsFast(
  parsed: { ts: any; sourceFile: any }
): Map<string, { moduleSpecifier: string; importedName: string }> {
  const { ts, sourceFile } = parsed;
  const result = new Map<string, { moduleSpecifier: string; importedName: string }>();
  for (const stmt of sourceFile.statements ?? []) {
    if (!ts.isImportDeclaration(stmt) || !stmt.moduleSpecifier || !ts.isStringLiteral(stmt.moduleSpecifier)) {
      continue;
    }
    const moduleSpecifier = stmt.moduleSpecifier.text;
    const clause = stmt.importClause;
    if (!clause || clause.isTypeOnly) continue;
    if (clause.name) {
      result.set(clause.name.text, { moduleSpecifier, importedName: 'default' });
    }
    const bindings = clause.namedBindings;
    if (bindings) {
      if (ts.isNamespaceImport(bindings)) {
        result.set(bindings.name.text, { moduleSpecifier, importedName: '*' });
      } else if (ts.isNamedImports(bindings)) {
        for (const element of bindings.elements) {
          if (element.isTypeOnly) continue;
          const importedName = element.propertyName ? element.propertyName.text : element.name.text;
          result.set(element.name.text, { moduleSpecifier, importedName });
        }
      }
    }
  }
  return result;
}

function createLazyFileTaintContext(
  filePath: string,
  code: string,
  appContext?: Partial<ArcContextGraphV2>,
  preindexedSymbolEdgeMap?: ReadonlyMap<string, string>,
  topLevelOnly = false
): LazyFileTaintContext | null {
  const normPath = filePath.replace(/\\/g, '/');
  const parsed = parseSourceFileLight(normPath, code);
  if (!parsed) return null;
  const { ts, sourceFile } = parsed;
  const imports = code.includes('require(')
    ? resolveImportedSymbolsFromParsed(parsed)
    : resolveTopLevelEsmImportsFast(parsed);
  const isUseServerFile = code.includes('use server') && USE_SERVER_RE.test(code);

  let symbolEdgeMap: ReadonlyMap<string, string>;
  if (preindexedSymbolEdgeMap) {
    symbolEdgeMap = preindexedSymbolEdgeMap;
  } else {
    const built = new Map<string, string>();
    for (const edge of appContext?.symbolEdges ?? []) {
      if (edge.fromFile === normPath && edge.targetFile) {
        built.set(edge.localName, edge.targetFile);
      }
    }
    symbolEdgeMap = built;
  }

  const functions: FileTaintSummary['functions'] = [];
  const summary: FileTaintSummary = { filePath: normPath, functions };

  // Pre-collect declared local function names top-down without reading node.parent (works with setParentNodes: false)
  const localFnNames = new Set<string>();
  const collectedFns: Array<{
    fnName: string;
    fnNode: any;
    lineNode: any;
    isTrpcResolver: boolean;
    isGraphqlResolver: boolean;
    isExported: boolean;
    isDefaultExport: boolean;
  }> = [];
  const collectedByName = new Map<string, number[]>();
  const seenFnNodes = new Set<any>();
  const addNameIndex = (name: string, idx: number): void => {
    let arr = collectedByName.get(name);
    if (!arr) {
      arr = [];
      collectedByName.set(name, arr);
    }
    if (!arr.includes(idx)) arr.push(idx);
  };
  const recordCollectedFn = (
    fnName: string,
    fnNode: any,
    lineNode: any,
    isTrpcResolver = false,
    isGraphqlResolver = false,
    isExported = false,
    isDefaultExport = false
  ): void => {
    if (seenFnNodes.has(fnNode)) return;
    seenFnNodes.add(fnNode);
    localFnNames.add(fnName);
    const idx = collectedFns.length;
    collectedFns.push({
      fnName,
      fnNode,
      lineNode,
      isTrpcResolver,
      isGraphqlResolver,
      isExported,
      isDefaultExport
    });
    addNameIndex(fnName, idx);
    if (isDefaultExport && fnName !== 'default') {
      addNameIndex('default', idx);
    }
  };
  const collectObjectLiteralMethods = (
    objExpr: any,
    isExportedObj: boolean
  ): void => {
    for (const prop of objExpr.properties ?? []) {
      if (ts.isMethodDeclaration(prop) && prop.body) {
        const propName =
          ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name) ? prop.name.text : undefined;
        if (propName) {
          recordCollectedFn(propName, prop, prop, false, false, isExportedObj, false);
        }
      } else if (
        ts.isPropertyAssignment(prop) &&
        prop.initializer &&
        (ts.isArrowFunction(prop.initializer) || ts.isFunctionExpression(prop.initializer))
      ) {
        const propName =
          ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name) ? prop.name.text : undefined;
        if (propName) {
          recordCollectedFn(propName, prop.initializer, prop, false, false, isExportedObj, false);
        }
      }
    }
  };
  const deferredDefaultIdents: string[] = [];

  // Collect top-level re-exports (`export { foo } from './impl'` and `export * from './impl'`) for barrel traversal
  const namedReExports = new Map<string, { specifier: string; originalName: string }>();
  const wildcardReExports: string[] = [];
  for (const stmt of sourceFile.statements ?? []) {
    if (ts.isExportDeclaration(stmt) && stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)) {
      if (stmt.isTypeOnly) continue;
      const spec = stmt.moduleSpecifier.text;
      if (!stmt.exportClause) {
        wildcardReExports.push(spec);
      } else if (ts.isNamedExports(stmt.exportClause)) {
        for (const el of stmt.exportClause.elements ?? []) {
          if (el.isTypeOnly) continue;
          const exportedName = el.name.text;
          const originalName = el.propertyName ? el.propertyName.text : exportedName;
          namedReExports.set(exportedName, { specifier: spec, originalName });
        }
      }
    }
  }

  if (topLevelOnly) {
    // Exported cross-file callees in JS/TS live at module top level (functions, arrow/object exports, classes, default exports).
    for (const stmt of sourceFile.statements ?? []) {
      if (ts.isFunctionDeclaration(stmt) && stmt.body) {
        const isDef = hasModifierKind(stmt, ts.SyntaxKind.DefaultKeyword);
        recordCollectedFn(
          stmt.name?.text ?? 'default',
          stmt,
          stmt,
          false,
          false,
          hasModifierKind(stmt, ts.SyntaxKind.ExportKeyword),
          isDef
        );
      } else if (ts.isVariableStatement(stmt)) {
        const isExp = hasModifierKind(stmt, ts.SyntaxKind.ExportKeyword);
        for (const decl of stmt.declarationList?.declarations ?? []) {
          if (!ts.isIdentifier(decl.name) || !decl.initializer) continue;
          if (ts.isArrowFunction(decl.initializer) || ts.isFunctionExpression(decl.initializer)) {
            recordCollectedFn(decl.name.text, decl.initializer, decl, false, false, isExp, false);
          } else if (ts.isObjectLiteralExpression(decl.initializer)) {
            collectObjectLiteralMethods(decl.initializer, isExp);
          }
        }
      } else if (ts.isClassDeclaration(stmt)) {
        for (const member of stmt.members ?? []) {
          if (ts.isMethodDeclaration(member) && member.name && ts.isIdentifier(member.name) && member.body) {
            recordCollectedFn(member.name.text, member, member);
          }
        }
      } else if (ts.isExportAssignment(stmt) && !stmt.isExportEquals && stmt.expression) {
        if (ts.isArrowFunction(stmt.expression) || ts.isFunctionExpression(stmt.expression)) {
          recordCollectedFn('default', stmt.expression, stmt, false, false, true, true);
        } else if (ts.isObjectLiteralExpression(stmt.expression)) {
          collectObjectLiteralMethods(stmt.expression, true);
        } else if (ts.isIdentifier(stmt.expression)) {
          deferredDefaultIdents.push(stmt.expression.text);
        }
      }
    }
  } else {
    walkAst(ts, sourceFile, (node) => {
      if (
        ts.isImportDeclaration(node) ||
        ts.isInterfaceDeclaration(node) ||
        ts.isTypeAliasDeclaration(node)
      ) {
        return false;
      }
      if (ts.isFunctionDeclaration(node) && node.body) {
        const isDef = hasModifierKind(node, ts.SyntaxKind.DefaultKeyword);
        recordCollectedFn(
          node.name?.text ?? 'default',
          node,
          node,
          false,
          false,
          hasModifierKind(node, ts.SyntaxKind.ExportKeyword),
          isDef
        );
      } else if (ts.isVariableStatement(node)) {
        const isExp = hasModifierKind(node, ts.SyntaxKind.ExportKeyword);
        if (isExp) {
          for (const decl of node.declarationList?.declarations ?? []) {
            if (
              ts.isIdentifier(decl.name) &&
              decl.initializer &&
              (ts.isArrowFunction(decl.initializer) || ts.isFunctionExpression(decl.initializer))
            ) {
              recordCollectedFn(decl.name.text, decl.initializer, decl, false, false, true, false);
            }
          }
        }
      } else if (
        ts.isVariableDeclaration(node) &&
        ts.isIdentifier(node.name) &&
        node.initializer &&
        (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))
      ) {
        recordCollectedFn(node.name.text, node.initializer, node);
      } else if (ts.isExportAssignment(node) && !node.isExportEquals && node.expression) {
        if (ts.isArrowFunction(node.expression) || ts.isFunctionExpression(node.expression)) {
          recordCollectedFn('default', node.expression, node, false, false, true, true);
        } else if (ts.isIdentifier(node.expression)) {
          deferredDefaultIdents.push(node.expression.text);
        }
      } else if (ts.isMethodDeclaration(node) && node.name && ts.isIdentifier(node.name) && node.body) {
        recordCollectedFn(node.name.text, node, node);
      } else if (ts.isPropertyAssignment(node) && node.initializer) {
        const propName =
          ts.isIdentifier(node.name) || ts.isStringLiteral(node.name) ? node.name.text : undefined;
        if (propName && /^(?:Query|Mutation)$/i.test(propName) && ts.isObjectLiteralExpression(node.initializer)) {
          for (const prop of node.initializer.properties ?? []) {
            if (
              ts.isPropertyAssignment(prop) &&
              prop.initializer &&
              (ts.isArrowFunction(prop.initializer) || ts.isFunctionExpression(prop.initializer))
            ) {
              const resolverName =
                ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name) ? prop.name.text : 'resolver';
              recordCollectedFn(resolverName, prop.initializer, prop, false, true);
            } else if (ts.isMethodDeclaration(prop) && prop.name && ts.isIdentifier(prop.name) && prop.body) {
              recordCollectedFn(prop.name.text, prop, prop, false, true);
            }
          }
        } else if (
          propName &&
          ts.isCallExpression(node.initializer) &&
          ts.isPropertyAccessExpression(node.initializer.expression) &&
          (node.initializer.expression.name.text === 'query' || node.initializer.expression.name.text === 'mutation')
        ) {
          for (const arg of node.initializer.arguments ?? []) {
            if (ts.isArrowFunction(arg) || ts.isFunctionExpression(arg)) {
              recordCollectedFn(propName, arg, arg, true, false);
            }
          }
        }
      } else if (
        ts.isCallExpression(node) &&
        ts.isPropertyAccessExpression(node.expression) &&
        (node.expression.name.text === 'query' || node.expression.name.text === 'mutation')
      ) {
        for (const arg of node.arguments ?? []) {
          if (ts.isArrowFunction(arg) || ts.isFunctionExpression(arg)) {
            recordCollectedFn('trpcResolver', arg, arg, true, false);
          }
        }
      }
    });
  }

  for (const ident of deferredDefaultIdents) {
    for (const idx of collectedByName.get(ident) ?? []) {
      collectedFns[idx]!.isDefaultExport = true;
      collectedFns[idx]!.isExported = true;
      addNameIndex('default', idx);
    }
  }

  const analyzedIndices = new Set<number>();

  const analyzeFunctionAt = (
    itemIdx: number,
    requireSourceCandidate: boolean
  ): FileTaintSummary['functions'][number] | null => {
    if (analyzedIndices.has(itemIdx)) return null;
    const item = collectedFns[itemIdx]!;
    const { fnName, fnNode, lineNode, isTrpcResolver } = item;
    if (!fnNode.body) return null;
    const bodyText = sourceFile.text.slice(fnNode.body.pos, fnNode.body.end);
    const params: any[] = fnNode.parameters ?? [];
    const bodyMayHaveSource = FAST_SOURCE_PREFILTER_RE.test(bodyText);
    const isGraphqlResolver = item.isGraphqlResolver && params.length >= 2;
    const isExportedUseServer =
      isUseServerFile &&
      (item.isExported || Boolean(fnNode.modifiers?.some((m: any) => m.kind === ts.SyntaxKind.ExportKeyword)));

    if (requireSourceCandidate && !bodyMayHaveSource && !isExportedUseServer && !isTrpcResolver && !isGraphqlResolver) {
      return null;
    }
    if (params.length === 0 && !bodyMayHaveSource) {
      analyzedIndices.add(itemIdx);
      return null;
    }
    analyzedIndices.add(itemIdx);
    const line = sourceFile.getLineAndCharacterOfPosition(lineNode.getStart(sourceFile)).line + 1;
    const bodyMayHaveSink = FAST_SINK_PREFILTER_RE.test(bodyText);

    let cachedBodyBarriers: SanitizerTag[] | undefined;
    const getBodyBarriers = (): SanitizerTag[] => {
      if (cachedBodyBarriers === undefined) {
        cachedBodyBarriers = detectVerifiedBarriersInText(bodyText);
      }
      return cachedBodyBarriers;
    };

    const paramIndexByName = new Map<string, number>();
    for (let idx = 0; idx < params.length; idx++) {
      const p = params[idx];
      if (ts.isIdentifier(p.name)) {
        paramIndexByName.set(p.name.text, idx);
      } else if (ts.isObjectBindingPattern(p.name)) {
        for (const el of p.name.elements) {
          if (ts.isIdentifier(el.name)) {
            paramIndexByName.set(el.name.text, idx);
          }
        }
      }
    }

    const sourcesRead: FileTaintSummary['functions'][number]['sourcesRead'] = [];
    type VarOriginInfo = {
      origin: 'source' | 'param';
      sourceKind?: TaintSourceKind;
      paramIdx?: number;
      barriers: SanitizerTag[];
    };
    const varOrigins = new Map<string, VarOriginInfo>();
    const setVarOrigin = (varName: string, entry: VarOriginInfo): void => {
      varOrigins.set(varName, entry);
    };
    const findVarOriginInExpr = (exprText: string): VarOriginInfo | undefined => {
      if (varOrigins.size === 0) return undefined;
      IDENT_TOKEN_RE.lastIndex = 0;
      let match: RegExpExecArray | null;
      let firstParam: VarOriginInfo | undefined;
      while ((match = IDENT_TOKEN_RE.exec(exprText)) !== null) {
        const hit = varOrigins.get(match[0]);
        if (!hit) continue;
        if (hit.origin === 'source') return hit;
        if (!firstParam) firstParam = hit;
      }
      return firstParam;
    };

    // In "use server" files, exported async function parameters are untrusted client action args
    const isExportedFn = isExportedUseServer;
    if (isExportedFn) {
      for (const [pName, pIdx] of paramIndexByName.entries()) {
        if (!/^(?:req|request|ctx|context)$/i.test(pName)) {
          sourcesRead.push({ sourceKind: 'server-action-arg', varName: pName, line });
          setVarOrigin(pName, {
            origin: 'source',
            sourceKind: 'server-action-arg',
            barriers: []
          });
        } else {
          setVarOrigin(pName, { origin: 'param', paramIdx: pIdx, barriers: [] });
        }
      }
    } else {
      for (const [pName, pIdx] of paramIndexByName.entries()) {
        if (isTrpcResolver && pName === 'input') {
          sourcesRead.push({ sourceKind: 'trpc-input', varName: pName, line });
          setVarOrigin(pName, { origin: 'source', sourceKind: 'trpc-input', barriers: [] });
        } else if (isGraphqlResolver && pName === 'args') {
          sourcesRead.push({ sourceKind: 'graphql-arg', varName: pName, line });
          setVarOrigin(pName, { origin: 'source', sourceKind: 'graphql-arg', barriers: [] });
        } else {
          setVarOrigin(pName, { origin: 'param', paramIdx: pIdx, barriers: [] });
        }
      }
    }

    // Single-pass AST walk inside function body (do not descend into nested functions)
    const decls: Array<{ name: string; initText: string; node: any }> = [];
    const returnExprNodes: any[] = [];
    const callNodes: any[] = [];
    walkAst(ts, fnNode.body, (node) => {
      if (node !== fnNode.body && (ts.isFunctionDeclaration(node) || ts.isArrowFunction(node) || ts.isFunctionExpression(node))) {
        return false;
      }
      if (
        ts.isVariableDeclaration(node) &&
        node.initializer &&
        !isTrivialLiteralNode(ts, node.initializer) &&
        !isBooleanComparisonNode(ts, node.initializer) &&
        !ts.isArrowFunction(node.initializer) &&
        !ts.isFunctionExpression(node.initializer)
      ) {
        const initText = fastNodeText(ts, sourceFile, node.initializer);
        if (ts.isIdentifier(node.name)) {
          decls.push({ name: node.name.text, initText, node });
        } else if (ts.isObjectBindingPattern(node.name)) {
          for (const el of node.name.elements) {
            if (ts.isIdentifier(el.name)) {
              decls.push({ name: el.name.text, initText, node });
            }
          }
        }
      } else if (ts.isReturnStatement(node) && node.expression && !isTrivialLiteralNode(ts, node.expression)) {
        returnExprNodes.push(node.expression);
      } else if (ts.isCallExpression(node)) {
        const args = node.arguments;
        if (args && args.length > 0) {
          callNodes.push(node);
        }
      }
    });

    // Pass 1: direct sources (only scan decls when body mentions a source pattern)
    if (bodyMayHaveSource) {
      for (const d of decls) {
        const sk = classifySourceExpr(d.initText);
        if (sk) {
          const barriers = detectVerifiedBarriersInText(d.initText);
          const declLine = sourceFile.getLineAndCharacterOfPosition(d.node.getStart(sourceFile)).line + 1;
          sourcesRead.push({ sourceKind: sk, varName: d.name, line: declLine });
          setVarOrigin(d.name, { origin: 'source', sourceKind: sk, barriers });
        }
      }
    }

    // Pass 2-3: propagate through local assignments (O(tokens) Map lookup per decl)
    if (varOrigins.size > 0 && decls.length > 0) {
      for (let pass = 0; pass < 2; pass++) {
        let addedAny = false;
        for (const d of decls) {
          if (varOrigins.has(d.name)) continue;
          const info = findVarOriginInExpr(d.initText);
          if (info) {
            const exprBarriers = detectVerifiedBarriersInText(d.initText);
            setVarOrigin(d.name, {
              origin: info.origin,
              ...(info.sourceKind !== undefined ? { sourceKind: info.sourceKind } : {}),
              ...(info.paramIdx !== undefined ? { paramIdx: info.paramIdx } : {}),
              barriers:
                exprBarriers.length === 0
                  ? info.barriers
                  : [...new Set([...info.barriers, ...exprBarriers])]
            });
            addedAny = true;
          }
        }
        if (!addedAny) break;
      }
    }

    const resolveExprOrigin = (
      exprText: string
    ): VarOriginInfo | null => {
      const exactVar = varOrigins.get(exprText);
      if (exactVar) {
        return exactVar;
      }
      if (bodyMayHaveSource) {
        const directSource = classifySourceExpr(exprText);
        if (directSource) {
          const inlineBarriers = detectVerifiedBarriersInText(exprText);
          return { origin: 'source', sourceKind: directSource, barriers: inlineBarriers };
        }
      }
      const info = findVarOriginInExpr(exprText);
      if (!info) return null;
      const inlineBarriers = detectVerifiedBarriersInText(exprText);
      return {
        origin: info.origin,
        ...(info.sourceKind !== undefined ? { sourceKind: info.sourceKind } : {}),
        ...(info.paramIdx !== undefined ? { paramIdx: info.paramIdx } : {}),
        barriers:
          inlineBarriers.length === 0
            ? info.barriers
            : [...new Set([...info.barriers, ...inlineBarriers])]
      };
    };

    const paramsTaintedToReturn = new Set<number>();
    const directSinks: FileTaintSummary['functions'][number]['directSinks'] = [];
    const paramsToSink: FileTaintSummary['functions'][number]['paramsToSink'] = [];
    const callsToLocalOrImported: FileTaintSummary['functions'][number]['callsToLocalOrImported'] = [];

    if (varOrigins.size > 0) {
      for (const retExpr of returnExprNodes) {
        const retText = fastNodeText(ts, sourceFile, retExpr);
        const orig = resolveExprOrigin(retText);
        if (orig?.origin === 'param' && orig.paramIdx !== undefined) {
          paramsTaintedToReturn.add(orig.paramIdx);
        }
      }
    }

    const seenCallKeys = new Set<string>();
    if (varOrigins.size > 0 || bodyMayHaveSource) {
      for (const node of callNodes) {
        const expr = node.expression;
        const leafName = ts.isIdentifier(expr)
          ? expr.text
          : ts.isPropertyAccessExpression(expr)
            ? expr.name.text
            : '';
        const maybeSink = Boolean(bodyMayHaveSink && leafName && SINK_LEAF_NAMES.has(leafName));
        const baseIdent = ts.isIdentifier(expr) ? expr.text : undefined;
        const propBaseIdent =
          !baseIdent && ts.isPropertyAccessExpression(expr) && ts.isIdentifier(expr.expression)
            ? expr.expression.text
            : undefined;
        const propMethodName = propBaseIdent ? (expr as any).name.text : undefined;
        const lookupIdent = baseIdent ?? propBaseIdent;
        const sym = lookupIdent ? imports.get(lookupIdent) : undefined;
        const resolvedSymbolEdge = lookupIdent ? symbolEdgeMap.get(lookupIdent) : undefined;
        const isTrackableLocalOrImported = Boolean(
          baseIdent
            ? Boolean(resolvedSymbolEdge) || Boolean(sym) || localFnNames.has(baseIdent)
            : propBaseIdent && (Boolean(resolvedSymbolEdge) || Boolean(sym))
        );

        if (!maybeSink && !isTrackableLocalOrImported) {
          continue;
        }

        const args = node.arguments ?? [];
        if (args.length === 0) continue;

        let matchedSink: SinkRule | undefined;
        let calleeText = '';
        if (maybeSink) {
          if (ts.isIdentifier(expr)) {
            calleeText = expr.text;
          } else if (ts.isPropertyAccessExpression(expr)) {
            const propName = expr.name.text;
            calleeText = ts.isIdentifier(expr.expression)
              ? `${expr.expression.text}.${propName}`
              : expr.getText(sourceFile).replace(/\s+/g, '');
          } else {
            calleeText = expr.getText(sourceFile).replace(/\s+/g, '');
          }
          for (const rule of SINK_RULES) {
            if (rule.calleeRe.test(calleeText)) {
              if (rule.sinkKind === 'cmd' && /\b(?:exec|execSync)$/.test(calleeText) === false) {
                if (!/\bshell\s*:\s*true\b/.test(node.getText(sourceFile))) continue;
              }
              matchedSink = rule;
              break;
            }
          }
        }

        if (matchedSink) {
          const callLine = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
          const allBarriers = [
            ...getBodyBarriers(),
            ...detectVerifiedBarriersInText(node.getText(sourceFile))
          ];
          for (let argIdx = 0; argIdx < args.length; argIdx++) {
            if (matchedSink.urlArgIdx !== undefined && argIdx !== matchedSink.urlArgIdx) continue;
            if (isTrivialLiteralNode(ts, args[argIdx]!)) continue;
            const argText = fastNodeText(ts, sourceFile, args[argIdx]!);
            const orig = resolveExprOrigin(argText);
            if (!orig) continue;
            const mergedBarriers = [...new Set([...allBarriers, ...orig.barriers])];
            if (orig.origin === 'source' && orig.sourceKind) {
              directSinks.push({
                sinkKind: matchedSink.sinkKind,
                argIdx,
                callee: calleeText,
                line: callLine,
                sourceExpr: argText.slice(0, 80),
                barriers: mergedBarriers
              });
            } else if (orig.origin === 'param' && orig.paramIdx !== undefined) {
              paramsToSink.push({
                paramIdx: orig.paramIdx,
                sinkKind: matchedSink.sinkKind,
                argIdx,
                callee: calleeText,
                line: callLine,
                barriers: mergedBarriers
              });
            }
          }
        } else if (isTrackableLocalOrImported && lookupIdent) {
          // Record call to local or repo-imported helper function / object method (skip external package imports)
          const isExternalPackageImport =
            Boolean(sym) &&
            !resolvedSymbolEdge &&
            !sym!.moduleSpecifier.startsWith('.') &&
            !/^(?:@\/|~\/|#\/)/.test(sym!.moduleSpecifier);
          if (!isExternalPackageImport) {
            const calleeFile =
              resolvedSymbolEdge ??
              (sym
                ? resolveRelativeTarget(normPath, sym.moduleSpecifier) ??
                  sym.moduleSpecifier.replace(/^(?:@\/|~\/|#\/)/, '')
                : normPath);
            const calleeFn = propMethodName
              ? propMethodName
              : sym?.importedName === 'default'
                ? 'default'
                : sym && sym.importedName !== '*'
                  ? sym.importedName
                  : lookupIdent;

            const argParamOrigins: FileTaintSummary['functions'][number]['callsToLocalOrImported'][number]['argParamOrigins'] = [];
            for (let argIdx = 0; argIdx < args.length; argIdx++) {
              if (isTrivialLiteralNode(ts, args[argIdx]!)) continue;
              const argText = fastNodeText(ts, sourceFile, args[argIdx]!);
              const orig = resolveExprOrigin(argText);
              if (orig) {
                argParamOrigins.push({
                  argIdx,
                  origin: orig.origin,
                  ...(orig.sourceKind ? { sourceKind: orig.sourceKind } : {}),
                  ...(orig.paramIdx !== undefined ? { paramIdx: orig.paramIdx } : {}),
                  barriers: orig.barriers
                });
              }
            }
            if (argParamOrigins.length > 0) {
              const callSig = `${calleeFile ?? ''}::${calleeFn}::${argParamOrigins
                .map((a) => `${a.argIdx}:${a.origin}:${a.sourceKind ?? ''}:${a.paramIdx ?? ''}:${a.barriers.join(',')}`)
                .join('|')}`;
              if (!seenCallKeys.has(callSig)) {
                seenCallKeys.add(callSig);
                callsToLocalOrImported.push({
                  ...(calleeFile ? { calleeFile } : {}),
                  calleeFn,
                  argParamOrigins
                });
              }
            }
          }
        }
      }
    }

    const verifiedSanitizerTags =
      !requireSourceCandidate ||
      directSinks.length > 0 ||
      paramsToSink.length > 0 ||
      callsToLocalOrImported.length > 0
        ? getBodyBarriers()
        : [];

    const fnSummary: FileTaintSummary['functions'][number] = {
      fnName,
      ...(item.isDefaultExport ? { isDefaultExport: true } : {}),
      line,
      paramsTaintedToReturn: [...paramsTaintedToReturn].sort((a, b) => a - b),
      sourcesRead,
      directSinks,
      callsToLocalOrImported,
      paramsToSink,
      verifiedSanitizerTags
    };
    functions.push(fnSummary);
    return fnSummary;
  };

  return {
    summary,
    analyzeAll(): FileTaintSummary['functions'] {
      const added: FileTaintSummary['functions'] = [];
      for (let i = 0; i < collectedFns.length; i++) {
        const res = analyzeFunctionAt(i, false);
        if (res) added.push(res);
      }
      return added;
    },
    analyzeSourceEntries(): FileTaintSummary['functions'] {
      const added: FileTaintSummary['functions'] = [];
      for (let i = 0; i < collectedFns.length; i++) {
        const res = analyzeFunctionAt(i, true);
        if (res) added.push(res);
      }
      return added;
    },
    analyzeNamed(targetFnName: string): FileTaintSummary['functions'] {
      const indices = collectedByName.get(targetFnName);
      if (!indices || indices.length === 0) return [];
      const added: FileTaintSummary['functions'] = [];
      for (const idx of indices) {
        const res = analyzeFunctionAt(idx, false);
        if (res) added.push(res);
      }
      return added;
    },
    resolveReExports(targetFnName: string): Array<{ targetFile: string; targetFnName: string }> {
      const out: Array<{ targetFile: string; targetFnName: string }> = [];
      const named = namedReExports.get(targetFnName);
      if (named) {
        const targetFile =
          resolveRelativeTarget(normPath, named.specifier) ??
          named.specifier.replace(/^(?:@\/|~\/|#\/)/, '');
        if (targetFile) out.push({ targetFile, targetFnName: named.originalName });
      }
      for (const spec of wildcardReExports) {
        const targetFile =
          resolveRelativeTarget(normPath, spec) ?? spec.replace(/^(?:@\/|~\/|#\/)/, '');
        if (targetFile) out.push({ targetFile, targetFnName });
      }
      return out;
    }
  };
}

export function extractFileTaintSummary(
  filePath: string,
  code: string,
  appContext?: Partial<ArcContextGraphV2>,
  preindexedSymbolEdgeMap?: ReadonlyMap<string, string>
): FileTaintSummary {
  const normPath = filePath.replace(/\\/g, '/');
  const ctx = createLazyFileTaintContext(normPath, code, appContext, preindexedSymbolEdgeMap);
  if (!ctx) return { filePath: normPath, functions: [] };
  ctx.analyzeAll();
  return ctx.summary;
}

const MAX_LAZY_TAINT_HOPS = 3;

function resolveCalleeFileInIndex(
  rawCalleeFile: string,
  fileByNormPath: ReadonlyMap<string, RepoFileEntry>
): string | null {
  const norm = rawCalleeFile.replace(/\\/g, '/').replace(/^\.\//, '');
  if (fileByNormPath.has(norm)) return norm;
  const stripped = norm.replace(/\.(?:ts|tsx|js|jsx|mjs|cjs)$/i, '');
  const exts = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '/index.ts', '/index.tsx', '/index.js'];
  for (const ext of exts) {
    const cand = `${stripped}${ext}`;
    if (fileByNormPath.has(cand)) return cand;
  }
  const srcPrefixed = `src/${stripped}`;
  for (const ext of exts) {
    const cand = `${srcPrefixed}${ext}`;
    if (fileByNormPath.has(cand)) return cand;
  }
  return null;
}

export function extractTaintSummaries(
  files: readonly RepoFileEntry[],
  appContext?: Partial<ArcContextGraphV2>
): Record<string, FileTaintSummary> {
  const symbolEdgesByFile = new Map<string, Map<string, string>>();
  for (const edge of appContext?.symbolEdges ?? []) {
    if (!edge.targetFile) continue;
    let fileMap = symbolEdgesByFile.get(edge.fromFile);
    if (!fileMap) {
      fileMap = new Map();
      symbolEdgesByFile.set(edge.fromFile, fileMap);
    }
    fileMap.set(edge.localName, edge.targetFile);
  }
  const emptyEdgeMap: ReadonlyMap<string, string> = new Map();

  // Direct standalone calls without appContext (small synthetic suites / unit tests) summarize all passed code files.
  if (!appContext) {
    const summaries: Record<string, FileTaintSummary> = {};
    for (const file of files) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(normPath) || !CODE_EXT_RE.test(normPath)) continue;
      const text = file.readText();
      if (!text) continue;
      const summary = extractFileTaintSummary(
        normPath,
        text,
        undefined,
        symbolEdgesByFile.get(normPath) ?? emptyEdgeMap
      );
      if (summary.functions.length > 0) {
        summaries[normPath] = summary;
      }
    }
    return summaries;
  }

  // Lazy call-edge-driven 3-hop expansion when appContext is available:
  // Only AST-parse hop-0 entry files (routes, 'use server', agentic untrusted inputs, or files matching source prefilter)
  // and lazily expand up to 3 hops along actual tainted outgoing call edges.
  const fileByNormPath = new Map<string, RepoFileEntry>();
  for (const file of files) {
    const normPath = file.relPath.replace(/\\/g, '/');
    if (SKIP_PATH_RE.test(normPath) || !CODE_EXT_RE.test(normPath)) continue;
    fileByNormPath.set(normPath, file);
  }

  const fileCanReachCalleeOrSink = (normPath: string, text: string, depth: number): boolean => {
    if (depth < MAX_LAZY_TAINT_HOPS) {
      if (symbolEdgesByFile.has(normPath)) return true;
      const imp = appContext.importEdges?.[normPath];
      if (imp && imp.length > 0) return true;
    }
    return FAST_SINK_PREFILTER_RE.test(text);
  };

  const hasPrecomputedUseServer = Boolean(appContext.rscBoundaries);
  const seedSet = new Set<string>();
  for (const sf of appContext.rscBoundaries?.useServerFiles ?? []) {
    const norm = sf.replace(/\\/g, '/');
    if (fileByNormPath.has(norm)) seedSet.add(norm);
  }
  for (const [normPath, file] of fileByNormPath.entries()) {
    if (seedSet.has(normPath)) continue;
    const text = file.readText();
    if (!text) continue;
    const isUseServer = !hasPrecomputedUseServer && text.includes('use server') && USE_SERVER_RE.test(text);
    if (
      (isUseServer || FAST_TAINT_ENTRY_PREFILTER_RE.test(text)) &&
      fileCanReachCalleeOrSink(normPath, text, 0)
    ) {
      seedSet.add(normPath);
    }
  }

  const summaries: Record<string, FileTaintSummary> = {};
  const lazyContexts = new Map<string, LazyFileTaintContext | null>();
  const processedFnDepth = new Map<string, number>();
  const queue: Array<{ normPath: string; depth: number; targetFnName?: string; taintedParamIdx?: number }> = [];
  for (const normPath of seedSet) {
    queue.push({ normPath, depth: 0 });
  }

  const getLazyContext = (normPath: string, depth: number): LazyFileTaintContext | null => {
    if (lazyContexts.has(normPath)) return lazyContexts.get(normPath) ?? null;
    const file = fileByNormPath.get(normPath);
    if (!file) {
      lazyContexts.set(normPath, null);
      return null;
    }
    const text = file.readText();
    if (!text) {
      lazyContexts.set(normPath, null);
      return null;
    }
    const hasReExport = text.includes('export ') && /\bexport\s+(?:\*|\{[^}]+\})\s+from\s+['"]/.test(text);
    if (!hasReExport && !fileCanReachCalleeOrSink(normPath, text, depth)) {
      lazyContexts.set(normPath, null);
      return null;
    }
    const ctx = createLazyFileTaintContext(
      normPath,
      text,
      appContext,
      symbolEdgesByFile.get(normPath) ?? emptyEdgeMap,
      depth > 0
    );
    lazyContexts.set(normPath, ctx);
    return ctx;
  };

  let head = 0;
  while (head < queue.length) {
    const { normPath, depth, targetFnName, taintedParamIdx } = queue[head++]!;
    const ctx = getLazyContext(normPath, depth);
    if (!ctx) continue;

    if (depth === 0) {
      ctx.analyzeSourceEntries();
    } else if (targetFnName !== undefined) {
      ctx.analyzeNamed(targetFnName);
      const hasMatch = ctx.summary.functions.some(
        (f) => f.fnName === targetFnName || (targetFnName === 'default' && f.isDefaultExport)
      );
      if (!hasMatch && depth < MAX_LAZY_TAINT_HOPS) {
        for (const reExp of ctx.resolveReExports(targetFnName)) {
          const reResolved = resolveCalleeFileInIndex(reExp.targetFile, fileByNormPath);
          if (!reResolved || reResolved === normPath) continue;
          const fnKey = `${reResolved}::${reExp.targetFnName}::${taintedParamIdx ?? -1}`;
          const prevDepth = processedFnDepth.get(fnKey);
          if (prevDepth === undefined || depth < prevDepth) {
            processedFnDepth.set(fnKey, depth);
            queue.push({
              normPath: reResolved,
              depth,
              targetFnName: reExp.targetFnName,
              taintedParamIdx
            });
          }
        }
      }
    } else {
      ctx.analyzeAll();
    }

    const summary = ctx.summary;
    if (summary.functions.length > 0) {
      summaries[normPath] = summary;
    }

    if (depth >= MAX_LAZY_TAINT_HOPS) continue;

    for (const fn of summary.functions) {
      if (fn.callsToLocalOrImported.length === 0) continue;
      if (
        depth > 0 &&
        targetFnName !== undefined &&
        fn.fnName !== targetFnName &&
        !(targetFnName === 'default' && fn.isDefaultExport)
      ) {
        continue;
      }
      for (const call of fn.callsToLocalOrImported) {
        if (!call.calleeFile) continue;
        const resolved = resolveCalleeFileInIndex(call.calleeFile, fileByNormPath);
        if (!resolved) continue;
        if (resolved === normPath && call.calleeFn === fn.fnName) continue;
        const nextDepth = depth + 1;
        for (const argOrigin of call.argParamOrigins) {
          const isTaintedFlow =
            depth === 0
              ? argOrigin.origin === 'source'
              : argOrigin.origin === 'source' ||
                (argOrigin.origin === 'param' &&
                  (taintedParamIdx === undefined || argOrigin.paramIdx === taintedParamIdx));
          if (!isTaintedFlow) continue;
          const fnKey = `${resolved}::${call.calleeFn}::${argOrigin.argIdx}`;
          const prevDepth = processedFnDepth.get(fnKey);
          if (prevDepth === undefined || nextDepth < prevDepth) {
            processedFnDepth.set(fnKey, nextDepth);
            queue.push({
              normPath: resolved,
              depth: nextDepth,
              targetFnName: call.calleeFn,
              taintedParamIdx: argOrigin.argIdx
            });
          }
        }
      }
    }
  }

  return summaries;
}

/**
 * Incrementally updates `existingSummaries` for `changedRelPaths` and lazily expands up to 3 hops
 * along any newly introduced outgoing tainted call edges (e.g. a route now calling a previously
 * unparsed helper module).
 */
export function expandTaintSummariesForChangedFiles(
  files: readonly RepoFileEntry[],
  appContext: Partial<ArcContextGraphV2>,
  existingSummaries: Record<string, FileTaintSummary>,
  changedRelPaths: readonly string[]
): Record<string, FileTaintSummary> {
  if (changedRelPaths.length === 0) return existingSummaries;

  const fileByNormPath = new Map<string, RepoFileEntry>();
  for (const file of files) {
    const normPath = file.relPath.replace(/\\/g, '/');
    if (SKIP_PATH_RE.test(normPath) || !CODE_EXT_RE.test(normPath)) continue;
    fileByNormPath.set(normPath, file);
  }

  const symbolEdgesByFile = new Map<string, Map<string, string>>();
  for (const edge of appContext.symbolEdges ?? []) {
    if (!edge.targetFile) continue;
    let fileMap = symbolEdgesByFile.get(edge.fromFile);
    if (!fileMap) {
      fileMap = new Map();
      symbolEdgesByFile.set(edge.fromFile, fileMap);
    }
    fileMap.set(edge.localName, edge.targetFile);
  }
  const emptyEdgeMap: ReadonlyMap<string, string> = new Map();

  const lazyContexts = new Map<string, LazyFileTaintContext | null>();
  const getLazyContext = (normPath: string, topLevelOnly: boolean): LazyFileTaintContext | null => {
    if (lazyContexts.has(normPath)) return lazyContexts.get(normPath) ?? null;
    const file = fileByNormPath.get(normPath);
    if (!file) {
      lazyContexts.set(normPath, null);
      return null;
    }
    const text = file.readText();
    if (!text) {
      lazyContexts.set(normPath, null);
      return null;
    }
    const ctx = createLazyFileTaintContext(
      normPath,
      text,
      appContext,
      symbolEdgesByFile.get(normPath) ?? emptyEdgeMap,
      topLevelOnly
    );
    lazyContexts.set(normPath, ctx);
    return ctx;
  };

  const queue: Array<{ normPath: string; depth: number; targetFnName?: string; taintedParamIdx?: number }> = [];
  const processedFnDepth = new Map<string, number>();

  for (const rawRel of changedRelPaths) {
    const normRel = rawRel.replace(/\\/g, '/');
    if (!fileByNormPath.has(normRel)) continue;
    const ctx = getLazyContext(normRel, false);
    if (!ctx) continue;
    ctx.analyzeAll();
    if (ctx.summary.functions.length > 0) {
      existingSummaries[normRel] = ctx.summary;
    } else {
      delete existingSummaries[normRel];
    }
    for (const fn of ctx.summary.functions) {
      for (const call of fn.callsToLocalOrImported) {
        if (!call.calleeFile) continue;
        const resolved = resolveCalleeFileInIndex(call.calleeFile, fileByNormPath);
        if (!resolved || (resolved === normRel && call.calleeFn === fn.fnName)) continue;
        for (const argOrigin of call.argParamOrigins) {
          const fnKey = `${resolved}::${call.calleeFn}::${argOrigin.argIdx}`;
          if (!processedFnDepth.has(fnKey)) {
            processedFnDepth.set(fnKey, 1);
            queue.push({
              normPath: resolved,
              depth: 1,
              targetFnName: call.calleeFn,
              taintedParamIdx: argOrigin.argIdx
            });
          }
        }
      }
    }
  }

  let head = 0;
  while (head < queue.length) {
    const { normPath, depth, targetFnName, taintedParamIdx } = queue[head++]!;
    const prev = existingSummaries[normPath];
    const alreadyHasFn =
      prev &&
      targetFnName !== undefined &&
      prev.functions.some(
        (f) => f.fnName === targetFnName || (targetFnName === 'default' && f.isDefaultExport)
      );
    let fnsToExpand: FileTaintSummary['functions'] = [];

    if (!alreadyHasFn) {
      const ctx = getLazyContext(normPath, true);
      if (!ctx) continue;
      if (targetFnName !== undefined) {
        fnsToExpand = ctx.analyzeNamed(targetFnName);
        if (fnsToExpand.length === 0 && depth < MAX_LAZY_TAINT_HOPS) {
          for (const reExp of ctx.resolveReExports(targetFnName)) {
            const reResolved = resolveCalleeFileInIndex(reExp.targetFile, fileByNormPath);
            if (!reResolved || reResolved === normPath) continue;
            const fnKey = `${reResolved}::${reExp.targetFnName}::${taintedParamIdx ?? -1}`;
            const prevD = processedFnDepth.get(fnKey);
            if (prevD === undefined || depth < prevD) {
              processedFnDepth.set(fnKey, depth);
              queue.push({
                normPath: reResolved,
                depth,
                targetFnName: reExp.targetFnName,
                taintedParamIdx
              });
            }
          }
        }
      } else {
        fnsToExpand = ctx.analyzeAll();
      }
      if (ctx.summary.functions.length > 0) {
        if (prev) {
          const mergedByKey = new Map<string, FileTaintSummary['functions'][number]>();
          for (const f of prev.functions) mergedByKey.set(`${f.fnName}:${f.line}`, f);
          for (const f of ctx.summary.functions) mergedByKey.set(`${f.fnName}:${f.line}`, f);
          existingSummaries[normPath] = { filePath: normPath, functions: [...mergedByKey.values()] };
        } else {
          existingSummaries[normPath] = ctx.summary;
        }
      }
    } else if (prev) {
      fnsToExpand = prev.functions.filter(
        (f) => f.fnName === targetFnName || (targetFnName === 'default' && f.isDefaultExport)
      );
    }

    if (depth >= MAX_LAZY_TAINT_HOPS) continue;
    for (const fn of fnsToExpand) {
      for (const call of fn.callsToLocalOrImported) {
        if (!call.calleeFile) continue;
        const resolved = resolveCalleeFileInIndex(call.calleeFile, fileByNormPath);
        if (!resolved || (resolved === normPath && call.calleeFn === fn.fnName)) continue;
        const nextDepth = depth + 1;
        for (const argOrigin of call.argParamOrigins) {
          const isTaintedFlow =
            argOrigin.origin === 'source' ||
            (argOrigin.origin === 'param' &&
              (taintedParamIdx === undefined || argOrigin.paramIdx === taintedParamIdx));
          if (!isTaintedFlow) continue;
          const fnKey = `${resolved}::${call.calleeFn}::${argOrigin.argIdx}`;
          const prevD = processedFnDepth.get(fnKey);
          if (prevD === undefined || nextDepth < prevD) {
            processedFnDepth.set(fnKey, nextDepth);
            queue.push({
              normPath: resolved,
              depth: nextDepth,
              targetFnName: call.calleeFn,
              taintedParamIdx: argOrigin.argIdx
            });
          }
        }
      }
    }
  }

  return existingSummaries;
}
