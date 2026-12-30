import { parseSourceFile, resolveImportedSymbolsFromParsed, walkAst } from './astHelper.js';
import type {
  ArcContextGraphV2,
  FileTaintSummary,
  RepoFileEntry,
  SanitizerTag,
  TaintSinkKind,
  TaintSourceKind
} from '../types.js';

const CODE_EXT_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;
const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|\.git|dist|out|coverage|__tests__|__mocks__|fixtures)\/|\.(?:test|spec|auditor)\.[^/]+$/i;

const USE_SERVER_RE = /(?:^|[;{\r\n])\s*(['"])use server\1\s*(?:;|$|[\r\n])/m;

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
    re: /\b(?:req|request)\.headers\b|\bc\.req\.header\s*\(/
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

function classifySourceExpr(exprText: string): TaintSourceKind | null {
  for (const { kind, re } of SOURCE_PATTERNS) {
    if (re.test(exprText)) return kind;
  }
  return null;
}

/**
 * Verifies sanitizer barriers strictly from AST body / expression semantics — NEVER from function name alone!
 */
export function detectVerifiedBarriersInText(exprOrBody: string): SanitizerTag[] {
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

export function extractFileTaintSummary(
  filePath: string,
  code: string,
  appContext?: Partial<ArcContextGraphV2>,
  preindexedSymbolEdgeMap?: ReadonlyMap<string, string>
): FileTaintSummary {
  const normPath = filePath.replace(/\\/g, '/');
  const parsed = parseSourceFile(normPath, code);
  if (!parsed) return { filePath: normPath, functions: [] };
  const { ts, sourceFile } = parsed;
  const imports = resolveImportedSymbolsFromParsed(parsed);
  const isUseServerFile = USE_SERVER_RE.test(code);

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

  const analyzeFunction = (fnName: string, fnNode: any, line: number): void => {
    if (!fnNode.body) return;
    const bodyText = fnNode.body.getText(sourceFile);
    const verifiedSanitizerTags = detectVerifiedBarriersInText(bodyText);

    const paramIndexByName = new Map<string, number>();
    const params: any[] = fnNode.parameters ?? [];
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
    const varOrigins = new Map<
      string,
      { origin: 'source' | 'param'; sourceKind?: TaintSourceKind; paramIdx?: number; barriers: SanitizerTag[]; refRe: RegExp }
    >();
    const setVarOrigin = (
      varName: string,
      entry: { origin: 'source' | 'param'; sourceKind?: TaintSourceKind; paramIdx?: number; barriers: SanitizerTag[] }
    ): void => {
      const existing = varOrigins.get(varName);
      const refRe = existing?.refRe ?? new RegExp(`\\b${varName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`);
      varOrigins.set(varName, { ...entry, refRe });
    };

    const parentCallText =
      fnNode.parent && ts.isCallExpression(fnNode.parent)
        ? fnNode.parent.expression.getText(sourceFile)
        : '';
    const isTrpcResolver = /\.(?:query|mutation)$/.test(parentCallText);
    const isGraphqlResolver =
      params.length >= 2 &&
      Boolean(fnNode.parent && ts.isPropertyAssignment(fnNode.parent)) &&
      /^(?:Query|Mutation)$/i.test(
        fnNode.parent.parent?.parent?.name?.getText?.(sourceFile) ?? ''
      );

    // In "use server" files, exported async function parameters are untrusted client action args
    const isExportedFn =
      isUseServerFile &&
      Boolean(fnNode.modifiers?.some((m: any) => m.kind === ts.SyntaxKind.ExportKeyword));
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
          setVarOrigin(pName, { origin: 'source', sourceKind: 'trpc-input', barriers: [] });
        } else if (isGraphqlResolver && pName === 'args') {
          setVarOrigin(pName, { origin: 'source', sourceKind: 'graphql-arg', barriers: [] });
        } else {
          setVarOrigin(pName, { origin: 'param', paramIdx: pIdx, barriers: [] });
        }
      }
    }

    // Collect local variable declarations inside function body (do not descend into nested functions)
    const decls: Array<{ name: string; initText: string; line: number }> = [];
    walkAst(ts, fnNode.body, (node) => {
      if (node !== fnNode.body && (ts.isFunctionDeclaration(node) || ts.isArrowFunction(node) || ts.isFunctionExpression(node))) {
        return false;
      }
      if (ts.isVariableDeclaration(node) && node.initializer) {
        const initText = node.initializer.getText(sourceFile);
        const declLine = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
        if (ts.isIdentifier(node.name)) {
          decls.push({ name: node.name.text, initText, line: declLine });
        } else if (ts.isObjectBindingPattern(node.name)) {
          for (const el of node.name.elements) {
            if (ts.isIdentifier(el.name)) {
              decls.push({ name: el.name.text, initText, line: declLine });
            }
          }
        }
      }
    });

    // Pass 1: direct sources
    for (const d of decls) {
      const sk = classifySourceExpr(d.initText);
      const barriers = detectVerifiedBarriersInText(d.initText);
      if (sk) {
        sourcesRead.push({ sourceKind: sk, varName: d.name, line: d.line });
        setVarOrigin(d.name, { origin: 'source', sourceKind: sk, barriers });
      }
    }

    // Pass 2-3: propagate through local assignments
    for (let pass = 0; pass < 2; pass++) {
      for (const d of decls) {
        if (varOrigins.has(d.name)) continue;
        const exprBarriers = detectVerifiedBarriersInText(d.initText);
        for (const [, info] of varOrigins.entries()) {
          if (info.refRe.test(d.initText)) {
            setVarOrigin(d.name, {
              origin: info.origin,
              ...(info.sourceKind !== undefined ? { sourceKind: info.sourceKind } : {}),
              ...(info.paramIdx !== undefined ? { paramIdx: info.paramIdx } : {}),
              barriers: [...new Set([...info.barriers, ...exprBarriers])]
            });
            break;
          }
        }
      }
    }

    const resolveExprOrigin = (
      exprText: string
    ): { origin: 'source' | 'param'; sourceKind?: TaintSourceKind; paramIdx?: number; barriers: SanitizerTag[] } | null => {
      const inlineBarriers = detectVerifiedBarriersInText(exprText);
      const directSource = classifySourceExpr(exprText);
      if (directSource) {
        return { origin: 'source', sourceKind: directSource, barriers: inlineBarriers };
      }
      for (const [, info] of varOrigins.entries()) {
        if (info.refRe.test(exprText)) {
          return {
            origin: info.origin,
            ...(info.sourceKind !== undefined ? { sourceKind: info.sourceKind } : {}),
            ...(info.paramIdx !== undefined ? { paramIdx: info.paramIdx } : {}),
            barriers: [...new Set([...info.barriers, ...inlineBarriers])]
          };
        }
      }
      return null;
    };

    const paramsTaintedToReturn = new Set<number>();
    const directSinks: FileTaintSummary['functions'][number]['directSinks'] = [];
    const paramsToSink: FileTaintSummary['functions'][number]['paramsToSink'] = [];
    const callsToLocalOrImported: FileTaintSummary['functions'][number]['callsToLocalOrImported'] = [];

    walkAst(ts, fnNode.body, (node) => {
      if (node !== fnNode.body && (ts.isFunctionDeclaration(node) || ts.isArrowFunction(node) || ts.isFunctionExpression(node))) {
        return false;
      }

      if (ts.isReturnStatement(node) && node.expression) {
        const retText = node.expression.getText(sourceFile);
        const orig = resolveExprOrigin(retText);
        if (orig?.origin === 'param' && orig.paramIdx !== undefined) {
          paramsTaintedToReturn.add(orig.paramIdx);
        }
      }

      if (ts.isCallExpression(node)) {
        const calleeText = node.expression.getText(sourceFile).replace(/\s+/g, '');
        const callLine = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
        const args = node.arguments ?? [];

        // Check sinks
        let matchedSink: SinkRule | undefined;
        for (const rule of SINK_RULES) {
          if (rule.calleeRe.test(calleeText)) {
            if (rule.sinkKind === 'cmd' && /\b(?:exec|execSync)$/.test(calleeText) === false) {
              if (!/\bshell\s*:\s*true\b/.test(node.getText(sourceFile))) continue;
            }
            matchedSink = rule;
            break;
          }
        }

        if (matchedSink) {
          const allBarriers = [
            ...verifiedSanitizerTags,
            ...detectVerifiedBarriersInText(node.getText(sourceFile))
          ];
          for (let argIdx = 0; argIdx < args.length; argIdx++) {
            if (matchedSink.urlArgIdx !== undefined && argIdx !== matchedSink.urlArgIdx) continue;
            const argText = args[argIdx]!.getText(sourceFile);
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
        } else {
          // Record call to local or repo-imported helper function (skip external package imports)
          const baseIdent = ts.isIdentifier(node.expression) ? node.expression.text : undefined;
          if (baseIdent) {
            const sym = imports.get(baseIdent);
            const resolvedSymbolEdge = symbolEdgeMap.get(baseIdent);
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
              const calleeFn = sym && sym.importedName !== '*' && sym.importedName !== 'default'
                ? sym.importedName
                : baseIdent;

              const argParamOrigins: FileTaintSummary['functions'][number]['callsToLocalOrImported'][number]['argParamOrigins'] = [];
              for (let argIdx = 0; argIdx < args.length; argIdx++) {
                const argText = args[argIdx]!.getText(sourceFile);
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
    });

    functions.push({
      fnName,
      line,
      paramsTaintedToReturn: [...paramsTaintedToReturn].sort((a, b) => a - b),
      sourcesRead,
      directSinks,
      callsToLocalOrImported,
      paramsToSink,
      verifiedSanitizerTags
    });
  };

  walkAst(ts, sourceFile, (node) => {
    if (ts.isFunctionDeclaration(node) && node.body) {
      const fnName = node.name?.text ?? 'default';
      const line = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
      analyzeFunction(fnName, node, line);
    } else if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.initializer &&
      (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))
    ) {
      const line = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
      analyzeFunction(node.name.text, node.initializer, line);
    } else if (ts.isMethodDeclaration(node) && node.name && ts.isIdentifier(node.name) && node.body) {
      const line = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
      analyzeFunction(node.name.text, node, line);
    }
  });

  return { filePath: normPath, functions };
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

  const summaries: Record<string, FileTaintSummary> = {};
  for (const file of files) {
    const normPath = file.relPath.replace(/\\/g, '/');
    if (SKIP_PATH_RE.test(normPath) || !CODE_EXT_RE.test(normPath)) continue;
    const text = file.readText();
    if (!text) continue;
    const summary = extractFileTaintSummary(
      normPath,
      text,
      appContext,
      symbolEdgesByFile.get(normPath) ?? emptyEdgeMap
    );
    if (summary.functions.length > 0) {
      summaries[normPath] = summary;
    }
  }
  return summaries;
}
