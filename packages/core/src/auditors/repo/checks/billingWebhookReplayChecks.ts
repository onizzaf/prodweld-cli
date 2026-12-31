import { parseSourceFile, walkAst } from '../../../analysis/astHelper.js';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../../types.js';
import {
  extractDelimitedWindow,
  extractEnclosingScope,
  findLineNumber,
  splitTopLevelArgs,
  getStrippedCode
} from '../lexingHelpers.js';
import { isProdWeldInternalCheckModule } from '../mergedAuditorHelper.js';
import { getProductionFiles } from '../../../runner/posixPathUtils.js';

const AUDITOR_ID = 'billing-webhook-replay';
const CODE_EXT_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;
const SKIP_PATH_RE = /(?:^|\/)(?:node_modules|dist|out|coverage)\/|\.(?:test|spec)\.[^/]+$|\.auditor\.ts$/i;

const RELEVANT_BILLING_RE =
  /\bstripe\.|\.billingPortal\.sessions\.create\b|\bconstructEvent(?:Async)?\b|\bcheckout\.session\.completed\b|\bcustomer\.subscription\.|\binvoice\.paid\b|\bstripe-signature\b/i;
const WEBHOOK_PATH_RE = /(?:webhook|stripe|billing|payment)/i;
const CALLBACK_OR_BRIDGE_PATH_RE = /(?:webhook|callback|bridge|run-complete)/i;
const CF_ACCESS_JWT_RE = /\bcf-access-jwt-assertion\b/i;
const CALLBACK_AUTH_VERIFY_RE =
  /\b(?:createHmac|hmacSha256\w*|timingSafeEqual|constantTimeEqual|constructEvent(?:Async)?|stripe-signature)\b|x-[a-z0-9-]+-signature|\bauthorization\b[^\n]{0,80}\bbearer\b/i;
const DOC_FILE_RE = /(?:\.md|wrangler\.(?:toml|jsonc|json)|readme(?:\.[a-z]+)?)$/i;
const DOC_ZT_BYPASS_RE =
  /\bbypass\b[^\n]{0,160}(?:callback|webhook|bridge|access|zero[\s-]?trust)|(?:access|zero[\s-]?trust|cloudflare\s+access)[^\n]{0,160}\bbypass\b/i;
const CREATE_HMAC_RE = /\bcreateHmac\s*\(/g;

// 1. Replay / timestamp tolerance checks
const CONSTRUCT_EVENT_RE = /\bconstructEvent(?:Async)?\s*\(/g;
const PARSED_JSON_PAYLOAD_ASSIGN_RE =
  /\b(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*(?::[^=\n;]{1,80})?=\s*([^\n;]{1,240})/g;
const DIRECT_PARSED_PAYLOAD_RE =
  /(?:await\s+)?(?:req|request)\.json\s*\(|\bJSON\.parse\s*\(|\bJSON\.stringify\s*\(\s*(?:(?:await\s+)?(?:req|request)\.json\s*\(|(?:req|request)\.body\b)|\b(?:req|request)\.body\b/;

function collectParsedPayloadVars(code: string): Set<string> {
  const assignments: Array<{ name: string; rhs: string }> = [];
  PARSED_JSON_PAYLOAD_ASSIGN_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = PARSED_JSON_PAYLOAD_ASSIGN_RE.exec(code)) !== null) {
    if (m[1] && m[2]) assignments.push({ name: m[1], rhs: m[2].trim() });
  }
  const parsed = new Set<string>();
  for (const { name, rhs } of assignments) {
    if (DIRECT_PARSED_PAYLOAD_RE.test(rhs) && !/\brawBody\b/.test(rhs)) {
      parsed.add(name);
    }
  }
  for (let pass = 0; pass < 2; pass++) {
    let changed = false;
    for (const { name, rhs } of assignments) {
      if (parsed.has(name)) continue;
      if (/\b(?:JSON\.stringify|Buffer\.from)\s*\(/.test(rhs)) {
        for (const pv of parsed) {
          if (new RegExp(`\\b${pv.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`).test(rhs)) {
            parsed.add(name);
            changed = true;
            break;
          }
        }
      }
    }
    if (!changed) break;
  }
  return parsed;
}

function isParsedPayloadExpr(payloadArg: string, parsedVars: ReadonlySet<string>): boolean {
  const cleaned = payloadArg
    .trim()
    .replace(/\s+as\s+[a-zA-Z0-9_<>{}\[\]|&\s.?]+$/g, '')
    .replace(/!+$/, '')
    .trim();
  if (!cleaned) return false;
  if (DIRECT_PARSED_PAYLOAD_RE.test(cleaned) && !/\brawBody\b/.test(cleaned)) return true;
  if (parsedVars.has(cleaned)) return true;
  if (/\b(?:JSON\.stringify|Buffer\.from)\s*\(/.test(cleaned)) {
    for (const pv of parsedVars) {
      if (new RegExp(`\\b${pv.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`).test(cleaned)) {
        return true;
      }
    }
  }
  return false;
}
const INBOUND_SIG_CTX_RE =
  /\b(?:signature|stripe-signature|x-hub-signature|svix-signature|webhook-signature|webhookSecret|verifyWebhook)\b/i;
const REPLAY_TIMESTAMP_GUARD_RE =
  /\b(?:timestamp|webhookTimestamp|svix-timestamp|x-webhook-timestamp|tolerance|maxAge|replayWindow|Date\.now|Math\.abs)\b|[`'"]t=/i;

// 2. Async payment status check on checkout fulfillment
const CHECKOUT_FULFILL_EVENT_RE =
  /(['"`])checkout\.session\.completed\1|\bstripe\.checkout\.sessions\.retrieve\s*\(/g;
const DB_METHOD_WRITE_RE =
  /(?<!\bstripe\.(?:checkout\.sessions|billingPortal\.sessions|subscriptions|customers|prices|products|paymentIntents|refunds|charges|invoices|coupons|promotionCodes))\.(?:create|update|insert|increment|upsert)\s*\(/i;
const SQL_WRITE_RE = /\bINSERT\s+INTO\b|\bUPDATE\s+[a-zA-Z0-9_."]+\s+SET\b/i;
const FULFILL_CALL_RE =
  /\b(?:grantAccess|activateSubscription|activatePlan|upgradeUser|creditAccount|fulfillOrder|fulfillCheckout\w*|handleCheckout\w*|processCheckout\w*|applyCompletedCheckout\w*|provisionLicense|createSubscription\w*|manageSubscription\w*|syncSubscription\w*|saveSubscription\w*|updateSubscription\w*|upsert\w*Record)\s*\(/i;
const PAYMENT_STATUS_CHECK_RE = /\bpayment_status\b/i;

// 3. Subscription lifecycle gap (grants without cancellation / failure handling)
const SUB_GRANT_EVENT_RE =
  /(['"`])(?:checkout\.session\.completed|customer\.subscription\.created|invoice\.paid|invoice\.payment_succeeded|charge\.succeeded)\1/g;
const SUB_STATE_MUTATION_RE =
  /\b(?:subscription|stripeSubscriptionId|stripe_subscription_id|updateSubscription\w*|manageSubscription\w*|plan|tier|isPro|isSubscribed|entitlement|credits|seats)\b/i;
const SUB_REVOCATION_EVENT_RE =
  /(['"`])(?:customer\.subscription\.deleted|customer\.subscription\.updated|customer\.subscription\.paused|invoice\.payment_failed|charge\.refunded|charge\.dispute\.created)\1/;

// 4. Billing portal / subscription cancel / refund IDOR
const BILLING_ACCOUNT_MUTATION_RE =
  /(?:\.billingPortal\.sessions\.create|\b(?:[\w$]*stripe[\w$]*|s|client)\.(?:subscriptions\.(?:cancel|update|del)|refunds\.create))\s*\(/gi;
const CALLER_BILLING_ID_RE =
  /\b(?:req\.body|req\.params|req\.query|body|params|query|input)(?:\.(?:customer|customerId|stripeCustomerId|stripe_customer_id|subscription|subscriptionId|stripeSubscriptionId|stripe_subscription_id|payment_intent|paymentIntentId|charge|chargeId|id)\b|\[\s*['"`](?:customer|customerId|stripeCustomerId|stripe_customer_id|subscription|subscriptionId|stripeSubscriptionId|stripe_subscription_id|payment_intent|paymentIntentId|charge|chargeId|id)['"`]\s*\])/;
const DESTRUCTURED_CALLER_RE =
  /\b(?:const|let|var)\s*\{([^}]+)\}\s*=\s*(?:await\s+(?:req|request)\.json\s*\(\s*\)|(?:req|request)\.(?:body|params|query)\b|body\b|params\b|query\b|input\b)/g;
const BILLING_OWNER_GUARD_RE =
  /\b(?:verifyOwnership|assertOwnership|checkOwnership)\b|\b(?:user|account|org|organization|tenant|member|profile|record|dbUser|currentUser|session\.user)\.(?:stripeCustomerId|stripe_customer_id|stripeSubscriptionId|stripe_subscription_id|customerId)\b|\bwhere\s*:\s*\{[^}]*\b(?:userId|user_id|ownerId|owner_id)\b|\beq\s*\([^)]*user/i;
const SIMPLE_IDENT_RE = /^[a-zA-Z_$][a-zA-Z0-9_$]*$/;
const HTTP_ROUTE_CTX_RE =
  /\b(?:NextRequest|NextApiRequest|NextResponse|Request|Response|Context|Hono|express|Router|req\.(?:body|params|query|headers)|request\.(?:json|headers|url)|c\.req\b|export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE))\b/;

function stripCodeExt(p: string): string {
  return p.replace(/\.(?:ts|tsx|js|jsx|mjs|cjs)$/i, '').replace(/\/index$/i, '');
}

function resolveImportToRepoKey(fromNormPath: string, specifier: string, codeByKey: ReadonlyMap<string, string>): string | null {
  const cleanSpec = specifier.replace(/\.(?:ts|tsx|js|jsx|mjs|cjs)$/i, '').replace(/\/index$/i, '');
  if (cleanSpec.startsWith('./') || cleanSpec.startsWith('../')) {
    const baseParts = fromNormPath.split('/');
    baseParts.pop();
    for (const seg of cleanSpec.split('/')) {
      if (!seg || seg === '.') continue;
      if (seg === '..') baseParts.pop();
      else baseParts.push(seg);
    }
    const candidate = baseParts.join('/');
    if (codeByKey.has(candidate)) return candidate;
    return null;
  }
  const aliasStripped = cleanSpec.replace(/^(?:@\/|~\/|#\/)/, '');
  if (!aliasStripped || aliasStripped === cleanSpec) return null;
  if (codeByKey.has(aliasStripped)) return aliasStripped;
  if (codeByKey.has(`src/${aliasStripped}`)) return `src/${aliasStripped}`;
  const suffix = `/${aliasStripped}`;
  for (const key of codeByKey.keys()) {
    if (key.endsWith(suffix)) return key;
  }
  return null;
}

interface ModuleBindings {
  ts: any;
  sourceFile: any;
  localFunctions: Map<string, any>;
  localAliases: Map<string, string>;
  namedImports: Map<string, { specifier: string; exportName: string }>;
  namespaceImports: Map<string, string>;
  localExports: Map<string, string>;
  directReExports: Map<string, { specifier: string; exportName: string }>;
  wildcardReExports: string[];
  cjsDefaultReExport?: string;
}

const MAX_FULFILLMENT_IMPORT_DEPTH = 3;

function unwrapExpr(ts: any, node: any): any {
  let cur = node;
  while (
    cur &&
    (ts.isParenthesizedExpression(cur) ||
      ts.isAsExpression(cur) ||
      ts.isSatisfiesExpression?.(cur) ||
      ts.isNonNullExpression(cur) ||
      ts.isTypeAssertionExpression(cur))
  ) {
    cur = cur.expression;
  }
  return cur;
}

function getRequireSpecifier(ts: any, rawNode: any): string | null {
  const node = unwrapExpr(ts, rawNode);
  if (
    node &&
    ts.isCallExpression(node) &&
    ts.isIdentifier(node.expression) &&
    node.expression.text === 'require' &&
    node.arguments.length === 1
  ) {
    const arg = unwrapExpr(ts, node.arguments[0]);
    if (arg && (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg))) {
      return arg.text;
    }
  }
  return null;
}

function analyzeModuleBindings(fileName: string, code: string): ModuleBindings | null {
  const parsed = parseSourceFile(fileName, code);
  if (!parsed) return null;
  const { ts, sourceFile } = parsed;

  const localFunctions = new Map<string, any>();
  const localAliases = new Map<string, string>();
  const namedImports = new Map<string, { specifier: string; exportName: string }>();
  const namespaceImports = new Map<string, string>();
  const localExports = new Map<string, string>();
  const directReExports = new Map<string, { specifier: string; exportName: string }>();
  const wildcardReExports: string[] = [];
  let cjsDefaultReExport: string | undefined;

  const hasModifier = (node: any, kind: number): boolean =>
    Boolean(node.modifiers?.some((m: any) => m.kind === kind));

  for (const stmt of sourceFile.statements) {
    // ES import declarations
    if (ts.isImportDeclaration(stmt) && ts.isStringLiteral(stmt.moduleSpecifier)) {
      const specifier = stmt.moduleSpecifier.text;
      const clause = stmt.importClause;
      if (!clause || clause.isTypeOnly) continue;
      if (clause.name) {
        namedImports.set(clause.name.text, { specifier, exportName: 'default' });
      }
      if (clause.namedBindings) {
        if (ts.isNamespaceImport(clause.namedBindings)) {
          namespaceImports.set(clause.namedBindings.name.text, specifier);
        } else if (ts.isNamedImports(clause.namedBindings)) {
          for (const el of clause.namedBindings.elements) {
            if (el.isTypeOnly) continue;
            const exportName = el.propertyName ? el.propertyName.text : el.name.text;
            namedImports.set(el.name.text, { specifier, exportName });
          }
        }
      }
      continue;
    }

    // ES export declarations (`export { a as b } from '../x'`, `export * from '../x'`, `export { a as b }`)
    if (ts.isExportDeclaration(stmt)) {
      if (stmt.isTypeOnly) continue;
      const specifier =
        stmt.moduleSpecifier && ts.isStringLiteral(stmt.moduleSpecifier)
          ? stmt.moduleSpecifier.text
          : null;
      if (!stmt.exportClause) {
        if (specifier) wildcardReExports.push(specifier);
      } else if (ts.isNamedExports(stmt.exportClause)) {
        for (const el of stmt.exportClause.elements) {
          if (el.isTypeOnly) continue;
          const origName = el.propertyName ? el.propertyName.text : el.name.text;
          const exportedName = el.name.text;
          if (specifier) {
            directReExports.set(exportedName, { specifier, exportName: origName });
          } else {
            localExports.set(exportedName, origName);
          }
        }
      }
      continue;
    }

    // ES `export default ...`
    if (ts.isExportAssignment(stmt) && !stmt.isExportEquals) {
      const expr = unwrapExpr(ts, stmt.expression);
      if (expr && (ts.isArrowFunction(expr) || ts.isFunctionExpression(expr))) {
        localFunctions.set('default', expr);
        localExports.set('default', 'default');
      } else if (expr && ts.isIdentifier(expr)) {
        localExports.set('default', expr.text);
      }
      continue;
    }

    // Function declarations
    if (ts.isFunctionDeclaration(stmt)) {
      const isExport = hasModifier(stmt, ts.SyntaxKind.ExportKeyword);
      const isDefault = hasModifier(stmt, ts.SyntaxKind.DefaultKeyword);
      if (stmt.name) {
        localFunctions.set(stmt.name.text, stmt);
        if (isExport) localExports.set(stmt.name.text, stmt.name.text);
        if (isDefault) localExports.set('default', stmt.name.text);
      } else if (isDefault) {
        localFunctions.set('default', stmt);
        localExports.set('default', 'default');
      }
      continue;
    }

    // Variable statements (functions, aliases, CJS require bindings)
    if (ts.isVariableStatement(stmt)) {
      const isExport = hasModifier(stmt, ts.SyntaxKind.ExportKeyword);
      for (const decl of stmt.declarationList.declarations) {
        const init = decl.initializer ? unwrapExpr(ts, decl.initializer) : null;
        if (!init) continue;

        const reqSpec = getRequireSpecifier(ts, init);
        if (reqSpec) {
          if (ts.isIdentifier(decl.name)) {
            namedImports.set(decl.name.text, { specifier: reqSpec, exportName: 'default' });
            namespaceImports.set(decl.name.text, reqSpec);
          } else if (ts.isObjectBindingPattern(decl.name)) {
            for (const el of decl.name.elements) {
              if (!ts.isBindingElement(el) || !ts.isIdentifier(el.name)) continue;
              const exportName =
                el.propertyName && ts.isIdentifier(el.propertyName)
                  ? el.propertyName.text
                  : el.name.text;
              namedImports.set(el.name.text, { specifier: reqSpec, exportName });
            }
          }
          continue;
        }

        // `const fn = require('./mod').fulfillOrder`
        if (
          ts.isIdentifier(decl.name) &&
          ts.isPropertyAccessExpression(init) &&
          getRequireSpecifier(ts, init.expression)
        ) {
          namedImports.set(decl.name.text, {
            specifier: getRequireSpecifier(ts, init.expression)!,
            exportName: init.name.text
          });
          continue;
        }

        if (ts.isIdentifier(decl.name)) {
          const name = decl.name.text;
          if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) {
            localFunctions.set(name, init);
            if (isExport) localExports.set(name, name);
          } else if (ts.isIdentifier(init)) {
            localAliases.set(name, init.text);
            if (isExport) localExports.set(name, init.text);
          }
        }
      }
      continue;
    }

    // CJS exports: `module.exports = ...` and `exports.foo = ...` / `module.exports.foo = ...`
    if (
      ts.isExpressionStatement(stmt) &&
      ts.isBinaryExpression(stmt.expression) &&
      stmt.expression.operatorToken.kind === ts.SyntaxKind.EqualsToken
    ) {
      const lhs = stmt.expression.left;
      const rhs = unwrapExpr(ts, stmt.expression.right);
      if (
        ts.isPropertyAccessExpression(lhs) &&
        ts.isIdentifier(lhs.expression) &&
        lhs.expression.text === 'module' &&
        lhs.name.text === 'exports'
      ) {
        const reqSpec = getRequireSpecifier(ts, rhs);
        if (reqSpec) {
          cjsDefaultReExport = reqSpec;
          wildcardReExports.push(reqSpec);
        } else if (rhs && ts.isObjectLiteralExpression(rhs)) {
          for (const prop of rhs.properties) {
            if (ts.isShorthandPropertyAssignment(prop)) {
              localExports.set(prop.name.text, prop.name.text);
            } else if (ts.isPropertyAssignment(prop) && (ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name))) {
              const expName = prop.name.text;
              const val = unwrapExpr(ts, prop.initializer);
              if (val && (ts.isArrowFunction(val) || ts.isFunctionExpression(val))) {
                localFunctions.set(expName, val);
                localExports.set(expName, expName);
              } else if (val && ts.isIdentifier(val)) {
                localExports.set(expName, val.text);
              } else if (val && ts.isPropertyAccessExpression(val)) {
                const reqPropSpec = getRequireSpecifier(ts, val.expression);
                const nsPropSpec = ts.isIdentifier(val.expression)
                  ? namespaceImports.get(val.expression.text)
                  : undefined;
                const resolvedSpec = reqPropSpec ?? nsPropSpec;
                if (resolvedSpec) {
                  directReExports.set(expName, { specifier: resolvedSpec, exportName: val.name.text });
                }
              }
            } else if (ts.isMethodDeclaration(prop) && (ts.isIdentifier(prop.name) || ts.isStringLiteral(prop.name))) {
              const expName = prop.name.text;
              localFunctions.set(expName, prop);
              localExports.set(expName, expName);
            } else if (ts.isSpreadAssignment(prop)) {
              const spreadSpec =
                getRequireSpecifier(ts, prop.expression) ??
                (ts.isIdentifier(prop.expression) ? namespaceImports.get(prop.expression.text) : undefined);
              if (spreadSpec) wildcardReExports.push(spreadSpec);
            }
          }
        } else if (rhs && (ts.isArrowFunction(rhs) || ts.isFunctionExpression(rhs))) {
          localFunctions.set('default', rhs);
          localExports.set('default', 'default');
        } else if (rhs && ts.isIdentifier(rhs)) {
          localExports.set('default', rhs.text);
          const nsSpec = namespaceImports.get(rhs.text);
          if (nsSpec) {
            cjsDefaultReExport = nsSpec;
            wildcardReExports.push(nsSpec);
          }
        }
      } else if (
        ts.isPropertyAccessExpression(lhs) &&
        ((ts.isIdentifier(lhs.expression) && lhs.expression.text === 'exports') ||
          (ts.isPropertyAccessExpression(lhs.expression) &&
            ts.isIdentifier(lhs.expression.expression) &&
            lhs.expression.expression.text === 'module' &&
            lhs.expression.name.text === 'exports'))
      ) {
        const expName = lhs.name.text;
        if (rhs && (ts.isArrowFunction(rhs) || ts.isFunctionExpression(rhs))) {
          localFunctions.set(expName, rhs);
          localExports.set(expName, expName);
        } else if (rhs && ts.isIdentifier(rhs)) {
          localExports.set(expName, rhs.text);
        } else if (rhs && ts.isPropertyAccessExpression(rhs)) {
          const reqPropSpec = getRequireSpecifier(ts, rhs.expression);
          const nsPropSpec = ts.isIdentifier(rhs.expression)
            ? namespaceImports.get(rhs.expression.text)
            : undefined;
          const resolvedSpec = reqPropSpec ?? nsPropSpec;
          if (resolvedSpec) {
            directReExports.set(expName, { specifier: resolvedSpec, exportName: rhs.name.text });
          }
        }
      }
    }
  }

  return {
    ts,
    sourceFile,
    localFunctions,
    localAliases,
    namedImports,
    namespaceImports,
    localExports,
    directReExports,
    wildcardReExports,
    cjsDefaultReExport
  };
}

function isTypeOnlyAstNode(ts: any, node: any): boolean {
  return Boolean(
    node &&
      (ts.isTypeNode?.(node) ||
        ts.isInterfaceDeclaration?.(node) ||
        ts.isTypeAliasDeclaration?.(node) ||
        ts.isTypeParameterDeclaration?.(node))
  );
}

function isIdentifierValueRead(ts: any, node: any): boolean {
  const parent = node?.parent;
  if (!parent) return true;
  if (ts.isPropertyAssignment(parent) && parent.name === node) return false;
  if (ts.isShorthandPropertyAssignment(parent) && parent.name === node) return false;
  if (ts.isPropertySignature?.(parent) && parent.name === node) return false;
  if (ts.isVariableDeclaration(parent) && parent.name === node) return false;
  if (ts.isParameter(parent) && parent.name === node) return false;
  if (ts.isBindingElement(parent) && (parent.propertyName === node || parent.name === node)) return false;
  if (ts.isPropertyAccessExpression(parent) && parent.name === node) return false;
  return true;
}

function collectDestructuredPaymentStatusAliases(ts: any, rootNode: any, aliases: Set<string>): void {
  walkAst(ts, rootNode, (node) => {
    if (!node || isTypeOnlyAstNode(ts, node)) return false;
    if (ts.isBindingElement(node)) {
      const propName =
        node.propertyName && (ts.isIdentifier(node.propertyName) || ts.isStringLiteral(node.propertyName))
          ? node.propertyName.text
          : ts.isIdentifier(node.name)
            ? node.name.text
            : '';
      if (propName === 'payment_status' && ts.isIdentifier(node.name)) {
        aliases.add(node.name.text);
      }
    }
  });
}

function isSubscriptionsRetrieveCall(ts: any, expr: any): boolean {
  const unwrapped = unwrapExpr(ts, expr);
  if (!unwrapped) return false;
  if (ts.isAwaitExpression(unwrapped)) {
    return isSubscriptionsRetrieveCall(ts, unwrapped.expression);
  }
  if (!ts.isCallExpression(unwrapped)) return false;
  const callee = unwrapExpr(ts, unwrapped.expression);
  if (!callee || !ts.isPropertyAccessExpression(callee) || callee.name.text !== 'retrieve') {
    return false;
  }
  const obj = unwrapExpr(ts, callee.expression);
  return Boolean(obj && ts.isPropertyAccessExpression(obj) && obj.name.text === 'subscriptions');
}

const LOGGING_CALLEE_OBJ_RE = /^(?:console|logger|log|pino|winston|bunyan|sentry|datadog)$/i;
const LOGGING_CALLEE_FN_RE = /^(?:log|info|warn|error|debug|trace|fatal|captureMessage|captureException)$/i;

function isInsideLoggingCall(ts: any, node: any, stopRoot: any): boolean {
  let cur = node?.parent;
  while (cur && cur !== stopRoot) {
    if (ts.isCallExpression(cur)) {
      const callee = unwrapExpr(ts, cur.expression);
      if (callee && ts.isPropertyAccessExpression(callee)) {
        const obj = unwrapExpr(ts, callee.expression);
        if (obj && ts.isIdentifier(obj) && LOGGING_CALLEE_OBJ_RE.test(obj.text)) {
          return true;
        }
        if (LOGGING_CALLEE_FN_RE.test(callee.name.text) && obj && ts.isPropertyAccessExpression(obj)) {
          const rootObj = unwrapExpr(ts, obj.expression);
          if (rootObj && ts.isIdentifier(rootObj) && LOGGING_CALLEE_OBJ_RE.test(rootObj.text)) {
            return true;
          }
        }
      } else if (callee && ts.isIdentifier(callee) && LOGGING_CALLEE_FN_RE.test(callee.text)) {
        return true;
      }
    }
    if (ts.isBlock(cur) || ts.isFunctionLike?.(cur)) break;
    cur = cur.parent;
  }
  return false;
}

function classifyStatusReadUsage(
  ts: any,
  node: any,
  stopRoot: any
): 'none' | 'persisted' | 'gated' {
  if (isInsideLoggingCall(ts, node, stopRoot)) return 'none';
  let cur = node?.parent;
  let sawPersisted = false;
  while (cur && cur !== stopRoot) {
    if (
      ts.isBinaryExpression(cur) &&
      (cur.operatorToken.kind === ts.SyntaxKind.EqualsEqualsToken ||
        cur.operatorToken.kind === ts.SyntaxKind.EqualsEqualsEqualsToken ||
        cur.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsToken ||
        cur.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsEqualsToken)
    ) {
      return 'gated';
    }
    if (ts.isIfStatement(cur) && cur.expression === node) return 'gated';
    if (ts.isConditionalExpression(cur) && cur.condition === node) return 'gated';
    if (ts.isSwitchStatement(cur)) return 'gated';
    if (ts.isCallExpression(cur)) {
      const callee = unwrapExpr(ts, cur.expression);
      if (
        callee &&
        ts.isPropertyAccessExpression(callee) &&
        (callee.name.text === 'includes' || callee.name.text === 'has' || callee.name.text === 'test')
      ) {
        return 'gated';
      }
      sawPersisted = true;
    }
    if (
      ts.isPropertyAssignment(cur) ||
      ts.isShorthandPropertyAssignment(cur) ||
      ts.isReturnStatement(cur) ||
      (ts.isBinaryExpression(cur) && cur.operatorToken.kind === ts.SyntaxKind.EqualsToken)
    ) {
      sawPersisted = true;
    }
    if (ts.isIfStatement(cur) && cur.expression && cur.expression.pos <= node.pos && node.end <= cur.expression.end) {
      return 'gated';
    }
    if (ts.isConditionalExpression(cur) && cur.condition && cur.condition.pos <= node.pos && node.end <= cur.condition.end) {
      return 'gated';
    }
    if (ts.isBlock(cur)) break;
    cur = cur.parent;
  }
  return sawPersisted ? 'persisted' : 'none';
}

/**
 * Recognizes Stripe's canonical subscription-sync pattern where a checkout webhook handler
 * fetches the authoritative live subscription via `stripe.subscriptions.retrieve(...)` and
 * persists or gates on the live `subscription.status` (e.g. `status: subscription.status` or
 * `['active', 'trialing'].includes(subscription.status)`) without hardcoding a paid/active grant.
 * Mere debug logging (`console.log(sub.status)`) does NOT qualify.
 */
function analyzeRetrievedSubscriptionStatusUsage(
  ts: any,
  bodyRoot: any
): { verified: boolean; gated: boolean; retrievedSubVars: Set<string>; retrievedStatusVars: Set<string> } {
  const retrievedSubVars = new Set<string>();
  const retrievedStatusVars = new Set<string>();

  walkAst(ts, bodyRoot, (node) => {
    if (!node || isTypeOnlyAstNode(ts, node)) return false;
    if (ts.isVariableDeclaration(node) && node.initializer && isSubscriptionsRetrieveCall(ts, node.initializer)) {
      if (ts.isIdentifier(node.name)) {
        retrievedSubVars.add(node.name.text);
      } else if (ts.isObjectBindingPattern(node.name)) {
        for (const el of node.name.elements) {
          const propName =
            el.propertyName && (ts.isIdentifier(el.propertyName) || ts.isStringLiteral(el.propertyName))
              ? el.propertyName.text
              : ts.isIdentifier(el.name)
                ? el.name.text
                : '';
          if (propName === 'status' && ts.isIdentifier(el.name)) {
            retrievedStatusVars.add(el.name.text);
          }
        }
      }
    }
  });

  if (retrievedSubVars.size === 0 && retrievedStatusVars.size === 0) {
    return { verified: false, gated: false, retrievedSubVars, retrievedStatusVars };
  }

  // Track aliases copied from `sub.status` (e.g. `const subStatus = sub.status`)
  walkAst(ts, bodyRoot, (node) => {
    if (!node || isTypeOnlyAstNode(ts, node)) return false;
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      const init = unwrapExpr(ts, node.initializer);
      if (init && ts.isPropertyAccessExpression(init) && init.name.text === 'status') {
        const target = unwrapExpr(ts, init.expression);
        if (target && ts.isIdentifier(target) && retrievedSubVars.has(target.text)) {
          retrievedStatusVars.add(node.name.text);
        }
      }
    }
  });

  let persistedRetrievedStatus = false;
  let gatedOnRetrievedStatus = false;
  let hasHardcodedEntitlementGrant = false;

  const recordUsage = (node: any): void => {
    const kind = classifyStatusReadUsage(ts, node, bodyRoot);
    if (kind === 'gated') {
      gatedOnRetrievedStatus = true;
      persistedRetrievedStatus = true;
    } else if (kind === 'persisted') {
      persistedRetrievedStatus = true;
    }
  };

  walkAst(ts, bodyRoot, (node) => {
    if (!node || isTypeOnlyAstNode(ts, node)) return false;
    if (ts.isPropertyAccessExpression(node) && node.name.text === 'status') {
      const target = unwrapExpr(ts, node.expression);
      if (target && ts.isIdentifier(target) && retrievedSubVars.has(target.text)) {
        recordUsage(node);
      }
    } else if (
      ts.isElementAccessExpression(node) &&
      node.argumentExpression &&
      (ts.isStringLiteral(node.argumentExpression) || ts.isNoSubstitutionTemplateLiteral(node.argumentExpression)) &&
      node.argumentExpression.text === 'status'
    ) {
      const target = unwrapExpr(ts, node.expression);
      if (target && ts.isIdentifier(target) && retrievedSubVars.has(target.text)) {
        recordUsage(node);
      }
    } else if (ts.isIdentifier(node) && retrievedStatusVars.has(node.text) && isIdentifierValueRead(ts, node)) {
      recordUsage(node);
    }

    if (ts.isPropertyAssignment(node)) {
      const propName =
        ts.isIdentifier(node.name) || ts.isStringLiteral(node.name) ? node.name.text.toLowerCase() : '';
      const val = unwrapExpr(ts, node.initializer);
      if (
        (propName === 'status' ||
          propName === 'subscription_status' ||
          propName === 'subscriptionstatus' ||
          propName === 'plan' ||
          propName === 'tier' ||
          propName === 'entitlement') &&
        val &&
        (ts.isStringLiteral(val) || ts.isNoSubstitutionTemplateLiteral(val)) &&
        /^(?:active|paid|trialing|pro|premium|enterprise|plus)$/i.test(val.text.trim())
      ) {
        hasHardcodedEntitlementGrant = true;
      } else if (
        /^(?:ispro|is_pro|issubscribed|is_subscribed|hasaccess|has_access|paid|ispaid|is_paid|active|isactive|is_active|entitled|isentitled)$/.test(
          propName
        ) &&
        val &&
        val.kind === ts.SyntaxKind.TrueKeyword
      ) {
        hasHardcodedEntitlementGrant = true;
      }
    }
  });

  return {
    verified: (persistedRetrievedStatus || gatedOnRetrievedStatus) && !hasHardcodedEntitlementGrant,
    gated: gatedOnRetrievedStatus && !hasHardcodedEntitlementGrant,
    retrievedSubVars,
    retrievedStatusVars
  };
}

function astNodePersistsRetrievedSubscriptionStatus(ts: any, bodyRoot: any): boolean {
  return analyzeRetrievedSubscriptionStatusUsage(ts, bodyRoot).verified;
}

function astNodeChecksPaymentStatus(ts: any, fnOrBodyNode: any): boolean {
  const bodyRoot = fnOrBodyNode?.body ?? fnOrBodyNode;
  const aliases = new Set<string>(['payment_status']);
  if (Array.isArray(fnOrBodyNode?.parameters)) {
    for (const param of fnOrBodyNode.parameters) {
      collectDestructuredPaymentStatusAliases(ts, param?.name, aliases);
    }
  }
  collectDestructuredPaymentStatusAliases(ts, bodyRoot, aliases);

  let found = false;
  walkAst(ts, bodyRoot, (node) => {
    if (found) return 'stop';
    if (!node || isTypeOnlyAstNode(ts, node)) return false;
    if (ts.isPropertyAccessExpression(node) && node.name.text === 'payment_status') {
      found = true;
      return 'stop';
    }
    if (
      ts.isElementAccessExpression(node) &&
      node.argumentExpression &&
      (ts.isStringLiteral(node.argumentExpression) || ts.isNoSubstitutionTemplateLiteral(node.argumentExpression)) &&
      node.argumentExpression.text === 'payment_status'
    ) {
      found = true;
      return 'stop';
    }
    if (ts.isIdentifier(node) && aliases.has(node.text) && isIdentifierValueRead(ts, node)) {
      found = true;
      return 'stop';
    }
  });
  if (found) return true;
  return astNodePersistsRetrievedSubscriptionStatus(ts, bodyRoot);
}

function resolveLocalFunctionNode(bindings: ModuleBindings, startName: string): { resolvedName: string; fnNode: any } | null {
  let cur = startName;
  const seen = new Set<string>();
  while (!seen.has(cur)) {
    seen.add(cur);
    if (bindings.localFunctions.has(cur)) {
      return { resolvedName: cur, fnNode: bindings.localFunctions.get(cur) };
    }
    const next = bindings.localAliases.get(cur);
    if (!next) break;
    cur = next;
  }
  return null;
}

function functionBodyChecksPaymentStatus(
  bindings: ModuleBindings,
  fileNormPath: string,
  fnNode: any,
  depth: number,
  visitedExports: Set<string>,
  visitedLocalFns: Set<string>,
  codeByKey: ReadonlyMap<string, string>,
  normPathByKey: ReadonlyMap<string, string>,
  bindingsCache: Map<string, ModuleBindings | null>
): boolean {
  const { ts } = bindings;
  const bodyRoot = fnNode.body ?? fnNode;
  if (astNodeChecksPaymentStatus(ts, fnNode)) return true;

  // Walk direct calls inside this function body to transitive local helpers or imported helpers
  let verified = false;
  walkAst(ts, bodyRoot, (node) => {
    if (verified) return 'stop';
    if (!node) return false;
    if (ts.isCallExpression(node)) {
      const callee = unwrapExpr(ts, node.expression);
      if (callee && ts.isIdentifier(callee)) {
        const name = callee.text;
        const localTarget = resolveLocalFunctionNode(bindings, name);
        if (localTarget && !visitedLocalFns.has(localTarget.resolvedName)) {
          visitedLocalFns.add(localTarget.resolvedName);
          if (
            functionBodyChecksPaymentStatus(
              bindings,
              fileNormPath,
              localTarget.fnNode,
              depth,
              visitedExports,
              visitedLocalFns,
              codeByKey,
              normPathByKey,
              bindingsCache
            )
          ) {
            verified = true;
            return 'stop';
          }
        }
        const imp = bindings.namedImports.get(name);
        if (imp && depth < MAX_FULFILLMENT_IMPORT_DEPTH) {
          const targetKey = resolveImportToRepoKey(fileNormPath, imp.specifier, codeByKey);
          if (
            targetKey &&
            resolveExportChecksPaymentStatus(
              targetKey,
              imp.exportName,
              depth + 1,
              visitedExports,
              codeByKey,
              normPathByKey,
              bindingsCache
            )
          ) {
            verified = true;
            return 'stop';
          }
        }
      } else if (
        callee &&
        ts.isPropertyAccessExpression(callee) &&
        ts.isIdentifier(callee.expression) &&
        depth < MAX_FULFILLMENT_IMPORT_DEPTH
      ) {
        const nsSpec = bindings.namespaceImports.get(callee.expression.text);
        if (nsSpec) {
          const targetKey = resolveImportToRepoKey(fileNormPath, nsSpec, codeByKey);
          if (
            targetKey &&
            resolveExportChecksPaymentStatus(
              targetKey,
              callee.name.text,
              depth + 1,
              visitedExports,
              codeByKey,
              normPathByKey,
              bindingsCache
            )
          ) {
            verified = true;
            return 'stop';
          }
        }
      }
    }
  });
  return verified;
}

function getCachedBindings(
  fileKey: string,
  codeByKey: ReadonlyMap<string, string>,
  normPathByKey: ReadonlyMap<string, string>,
  bindingsCache: Map<string, ModuleBindings | null>
): ModuleBindings | null {
  if (bindingsCache.has(fileKey)) return bindingsCache.get(fileKey) ?? null;
  const targetCode = codeByKey.get(fileKey);
  if (!targetCode) {
    bindingsCache.set(fileKey, null);
    return null;
  }
  const analyzed = analyzeModuleBindings(normPathByKey.get(fileKey) ?? `${fileKey}.ts`, targetCode);
  bindingsCache.set(fileKey, analyzed);
  return analyzed;
}

function resolveExportChecksPaymentStatus(
  fileKey: string,
  exportName: string,
  depth: number,
  visitedExports: Set<string>,
  codeByKey: ReadonlyMap<string, string>,
  normPathByKey: ReadonlyMap<string, string>,
  bindingsCache: Map<string, ModuleBindings | null>
): boolean {
  if (depth > MAX_FULFILLMENT_IMPORT_DEPTH) return false;
  const visitKey = `${fileKey}::${exportName}`;
  if (visitedExports.has(visitKey)) return false;
  const nextVisited = new Set<string>(visitedExports);
  nextVisited.add(visitKey);

  const bindings = getCachedBindings(fileKey, codeByKey, normPathByKey, bindingsCache);
  if (!bindings) return false;
  const fileNormPath = normPathByKey.get(fileKey) ?? `${fileKey}.ts`;

  // 1. Direct ES barrel re-export (`export { orig as exportName } from '../spec'`)
  const directRe = bindings.directReExports.get(exportName);
  if (directRe) {
    const nextKey = resolveImportToRepoKey(fileNormPath, directRe.specifier, codeByKey);
    if (nextKey) {
      return resolveExportChecksPaymentStatus(
        nextKey,
        directRe.exportName,
        depth + 1,
        nextVisited,
        codeByKey,
        normPathByKey,
        bindingsCache
      );
    }
    return false;
  }

  // 2. Local export (function, alias, or imported binding re-exported via `export { fn }` / `module.exports = { fn }`)
  const localRef = bindings.localExports.get(exportName);
  if (localRef) {
    const localFn = resolveLocalFunctionNode(bindings, localRef);
    if (localFn) {
      return functionBodyChecksPaymentStatus(
        bindings,
        fileNormPath,
        localFn.fnNode,
        depth,
        nextVisited,
        new Set<string>([localFn.resolvedName]),
        codeByKey,
        normPathByKey,
        bindingsCache
      );
    }
    const imp = bindings.namedImports.get(localRef);
    if (imp) {
      const nextKey = resolveImportToRepoKey(fileNormPath, imp.specifier, codeByKey);
      if (nextKey) {
        return resolveExportChecksPaymentStatus(
          nextKey,
          imp.exportName,
          depth + 1,
          nextVisited,
          codeByKey,
          normPathByKey,
          bindingsCache
        );
      }
      return false;
    }
  }

  // 3. CJS `module.exports = require('./other')` default forward
  if (exportName === 'default' && bindings.cjsDefaultReExport) {
    const nextKey = resolveImportToRepoKey(fileNormPath, bindings.cjsDefaultReExport, codeByKey);
    if (nextKey) {
      return resolveExportChecksPaymentStatus(
        nextKey,
        'default',
        depth + 1,
        nextVisited,
        codeByKey,
        normPathByKey,
        bindingsCache
      );
    }
  }

  // 4. Wildcard ES/CJS barrel re-exports (`export * from '../sub'`)
  for (const spec of bindings.wildcardReExports) {
    const nextKey = resolveImportToRepoKey(fileNormPath, spec, codeByKey);
    if (!nextKey) continue;
    if (
      resolveExportChecksPaymentStatus(
        nextKey,
        exportName,
        depth + 1,
        nextVisited,
        codeByKey,
        normPathByKey,
        bindingsCache
      )
    ) {
      return true;
    }
  }

  return false;
}

function collectCheckoutFulfillmentScopes(ts: any, sourceFile: any): any[] {
  const scopes: any[] = [];
  const seen = new Set<any>();
  const addScope = (node: any) => {
    if (node && !seen.has(node)) {
      seen.add(node);
      scopes.push(node);
    }
  };

  const isNegatedCondition = (expr: any, targetNode: any): boolean => {
    let cur = targetNode.parent;
    while (cur && cur !== expr.parent) {
      if (
        ts.isBinaryExpression(cur) &&
        (cur.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsEqualsToken ||
          cur.operatorToken.kind === ts.SyntaxKind.ExclamationEqualsToken)
      ) {
        return true;
      }
      if (ts.isPrefixUnaryExpression(cur) && cur.operator === ts.SyntaxKind.ExclamationToken) {
        return true;
      }
      cur = cur.parent;
    }
    return false;
  };

  const isInsideNode = (ancestor: any, descendant: any): boolean => {
    let cur = descendant;
    while (cur) {
      if (cur === ancestor) return true;
      cur = cur.parent;
    }
    return false;
  };

  walkAst(ts, sourceFile, (node) => {
    if (!node) return false;
    if (
      (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) &&
      node.text === 'checkout.session.completed'
    ) {
      let cur = node.parent;
      let matched = false;
      while (cur && cur !== sourceFile) {
        if (ts.isCaseClause(cur)) {
          if (cur.statements && cur.statements.length > 0) {
            addScope(cur);
          } else if (cur.parent && ts.isCaseBlock(cur.parent)) {
            const clauses = cur.parent.clauses;
            const idx = clauses.indexOf(cur);
            for (let k = idx + 1; k < clauses.length; k++) {
              if (clauses[k].statements && clauses[k].statements.length > 0) {
                addScope(clauses[k]);
                break;
              }
            }
          }
          matched = true;
          break;
        }
        if (ts.isIfStatement(cur) && isInsideNode(cur.expression, node)) {
          if (isNegatedCondition(cur.expression, node)) {
            addScope(cur.parent ?? sourceFile);
          } else {
            addScope(cur.thenStatement);
          }
          matched = true;
          break;
        }
        if (ts.isPropertyAssignment(cur) && cur.name === node) {
          addScope(cur.initializer);
          matched = true;
          break;
        }
        cur = cur.parent;
      }
      if (!matched) {
        // Skip allowlist/config arrays or Sets (e.g. `new Set(['checkout.session.completed'])`)
        // so unrelated switch cases in the same file are not dragged into checkoutScopes.
        let p = node.parent;
        let inCollectionLiteral = false;
        while (p && p !== sourceFile) {
          if (ts.isArrayLiteralExpression(p)) {
            inCollectionLiteral = true;
            break;
          }
          if (ts.isBlock(p) || ts.isSwitchStatement(p) || ts.isIfStatement(p)) break;
          p = p.parent;
        }
        if (!inCollectionLiteral) {
          addScope(sourceFile);
        }
      }
    } else if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      node.expression.name.text === 'retrieve' &&
      /\bcheckout\.sessions\.retrieve$/i.test(node.expression.getText(sourceFile))
    ) {
      let cur = node.parent;
      while (
        cur &&
        !ts.isFunctionDeclaration(cur) &&
        !ts.isArrowFunction(cur) &&
        !ts.isFunctionExpression(cur) &&
        !ts.isMethodDeclaration(cur) &&
        cur !== sourceFile
      ) {
        cur = cur.parent;
      }
      addScope(cur ?? sourceFile);
    }
  });
  return scopes.length > 0 ? scopes : [sourceFile];
}

function analyzeCheckoutFulfillmentDelegation(
  normPath: string,
  code: string,
  codeByKey: ReadonlyMap<string, string>,
  normPathByKey: ReadonlyMap<string, string>
): { allDelegatedCallsVerified: boolean; hasCheckoutScopeDirectDbWrite: boolean } {
  const callerBindings = analyzeModuleBindings(normPath, code);
  if (!callerBindings) {
    return { allDelegatedCallsVerified: false, hasCheckoutScopeDirectDbWrite: hasRealDbWrite(code) };
  }
  const { ts, sourceFile } = callerBindings;
  const bindingsCache = new Map<string, ModuleBindings | null>();
  const checkoutScopes = collectCheckoutFulfillmentScopes(ts, sourceFile);
  if (
    checkoutScopes.length > 0 &&
    checkoutScopes.every((scopeNode) => {
      const subUsage = analyzeRetrievedSubscriptionStatusUsage(ts, scopeNode);
      if (subUsage.gated) return true;
      if (subUsage.verified) {
        // Only short-circuit when there are no separate unverified fulfillment helper calls in the same scope
        const scopeText = scopeNode.getText(sourceFile);
        return !FULFILL_CALL_RE.test(scopeText);
      }
      return astNodeChecksPaymentStatus(ts, scopeNode);
    })
  ) {
    return { allDelegatedCallsVerified: true, hasCheckoutScopeDirectDbWrite: false };
  }
  const hasCheckoutScopeDirectDbWrite = checkoutScopes.some((scopeNode) =>
    hasRealDbWrite(scopeNode.getText(sourceFile))
  );

  let checkedCalls = 0;
  let allVerified = true;

  for (const scopeNode of checkoutScopes) {
    walkAst(ts, scopeNode, (node) => {
      if (!allVerified) return 'stop';
      if (!node) return false;
      if (ts.isCallExpression(node)) {
        const callee = unwrapExpr(ts, node.expression);
        if (callee && ts.isIdentifier(callee) && FULFILL_CALL_RE.test(`${callee.text}(`)) {
          const name = callee.text;
          const imp = callerBindings.namedImports.get(name);
          if (imp) {
            checkedCalls++;
            const targetKey = resolveImportToRepoKey(normPath, imp.specifier, codeByKey);
            if (
              !targetKey ||
              !resolveExportChecksPaymentStatus(
                targetKey,
                imp.exportName,
                1,
                new Set<string>(),
                codeByKey,
                normPathByKey,
                bindingsCache
              )
            ) {
              allVerified = false;
              return 'stop';
            }
          } else {
            const localFn = resolveLocalFunctionNode(callerBindings, name);
            if (localFn) {
              checkedCalls++;
              if (
                !functionBodyChecksPaymentStatus(
                  callerBindings,
                  normPath,
                  localFn.fnNode,
                  0,
                  new Set<string>(),
                  new Set<string>([localFn.resolvedName]),
                  codeByKey,
                  normPathByKey,
                  bindingsCache
                )
              ) {
                allVerified = false;
                return 'stop';
              }
            } else {
              // Unresolved fulfillment call (not imported, not locally defined) — fail closed
              allVerified = false;
              return 'stop';
            }
          }
        } else if (
          callee &&
          ts.isPropertyAccessExpression(callee) &&
          ts.isIdentifier(callee.expression) &&
          FULFILL_CALL_RE.test(`${callee.name.text}(`)
        ) {
          const nsSpec = callerBindings.namespaceImports.get(callee.expression.text);
          if (nsSpec) {
            checkedCalls++;
            const targetKey = resolveImportToRepoKey(normPath, nsSpec, codeByKey);
            if (
              !targetKey ||
              !resolveExportChecksPaymentStatus(
                targetKey,
                callee.name.text,
                1,
                new Set<string>(),
                codeByKey,
                normPathByKey,
                bindingsCache
              )
            ) {
              allVerified = false;
              return 'stop';
            }
          } else if (!/^stripe$/i.test(callee.expression.text)) {
            // Unresolved method-style fulfillment call on a non-namespace object — fail closed
            allVerified = false;
            return 'stop';
          }
        }
      }
    });
    if (!allVerified) break;
  }
  return {
    allDelegatedCallsVerified: checkedCalls > 0 && allVerified,
    hasCheckoutScopeDirectDbWrite
  };
}

function maskStringLiteralsForCodeScan(code: string): string {
  return code.replace(
    /'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|`(?:\\.|[^`\\])*`/g,
    (m) => m.replace(/[^\r\n]/g, ' ')
  );
}

function hasRealDbWrite(code: string): boolean {
  if (SQL_WRITE_RE.test(code)) return true;
  // Ignore prose inside string literals (e.g. docs/UI copy mentioning `profiles.update(body)`)
  // and ignore Stripe SDK API calls (e.g. stripe.checkout.sessions.create, stripe.customers.update)
  const withoutStringsAndStripeApiCalls = maskStringLiteralsForCodeScan(code).replace(
    /\bstripe\.[a-zA-Z0-9_.]+\.(?:create|update|del|cancel|retrieve|list)\s*\(/gi,
    ' '
  );
  return DB_METHOD_WRITE_RE.test(withoutStringsAndStripeApiCalls);
}
const BILLING_AUTH_CHECK_RE =
  /\b(?:getUser|getSession|getServerSession|currentUser|requireAuth|requireSession|verifySession|verifyJwt|verifyToken|auth\.protect|auth\.api\.getSession|authenticateRequest|constructEvent(?:Async)?)\s*\(|\b(?:req|request)\.headers\.get\s*\(\s*['"]authorization['"]|\breq\.user\b|\bctx\.session\b|\bctx\.user\b/i;
const CALLER_USER_ID_RE =
  /\b(?:const|let|var)\s+(?:userId|user_id)\s*=\s*(?:searchParams\.get\s*\(|(?:req|request)\.(?:query|params|body)\b)|\b(?:const|let|var)\s*\{[^}]*\b(?:userId|user_id)\b[^}]*\}\s*=\s*(?:await\s+(?:req|request)\.json\s*\(|(?:req|request)\.(?:body|params|query)\b)/;

function parseSecondsExpr(expr: string, code: string, depth = 0): number | null {
  if (depth > 3) return null;
  let cleaned = expr.trim();
  while (cleaned.startsWith('(') && cleaned.endsWith(')')) {
    cleaned = cleaned.slice(1, -1).trim();
  }
  if (/^(?:Infinity|Number\.POSITIVE_INFINITY|Number\.MAX_SAFE_INTEGER)$/.test(cleaned)) {
    return Number.POSITIVE_INFINITY;
  }
  const numericCleaned = cleaned.replace(/(?<=\d)_(?=\d)/g, '');
  if (/^-?\d+(?:\.\d+)?(?:e[+-]?\d+)?$/i.test(numericCleaned)) {
    const val = Number(numericCleaned);
    return Number.isFinite(val) ? val : null;
  }
  if (/^-?\d+(?:\s*\*\s*-?\d+)+$/.test(numericCleaned)) {
    return numericCleaned
      .split('*')
      .map((n) => Number(n.trim()))
      .reduce((acc, n) => acc * n, 1);
  }
  if (SIMPLE_IDENT_RE.test(cleaned)) {
    const declRe = new RegExp(`\\b(?:const|let|var)\\s+${cleaned}\\b(?:\\s*:\\s*[^=;\\n]+)?\\s*=\\s*([^;\\n]+)`);
    const m = declRe.exec(code);
    if (m?.[1]) {
      return parseSecondsExpr(m[1], code, depth + 1);
    }
  }
  return null;
}

function findDestructuredCallerBillingVar(scope: string, callWin: string): string | null {
  DESTRUCTURED_CALLER_RE.lastIndex = 0;
  let dm: RegExpExecArray | null;
  while ((dm = DESTRUCTURED_CALLER_RE.exec(scope)) !== null) {
    const fields = (dm[1] ?? '').split(',');
    for (const rawField of fields) {
      const cleaned = rawField.split('=')[0]?.trim() ?? '';
      if (!cleaned) continue;
      const parts = cleaned.split(':').map((p) => p.trim());
      const propName = parts[0] ?? '';
      const localVar = parts[1] ?? propName;
      if (
        !/^(?:customer|customerId|stripeCustomerId|stripe_customer_id|subscription|subscriptionId|stripeSubscriptionId|stripe_subscription_id|payment_intent|paymentIntentId|charge|chargeId|id)$/i.test(
          propName
        ) ||
        !SIMPLE_IDENT_RE.test(localVar)
      ) {
        continue;
      }
      const usedInCallRe = new RegExp(
        `(?:\\b(?:customer|subscription|payment_intent|charge)\\s*:\\s*${localVar}\\b|\\(\\s*${localVar}\\b|\\b${localVar}\\s*(?:,|\\}))`
      );
      if (usedInCallRe.test(callWin)) {
        return localVar;
      }
    }
  }
  return null;
}

export const billingWebhookReplayChecks: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcLedger — Stripe Webhook Replay, Async Fulfillment & Billing Lifecycle Auditor',
  description:
    'Detects webhook handlers missing replay timestamp guards, Stripe checkout fulfillment without payment_status checks, subscription grant webhooks missing cancellation/failure sync, billing portal/cancel IDOR, and undocumented Cloudflare Access Zero-Trust bypass rules for machine callbacks.',
  bugClasses: [
    'webhook-replay-timestamp-unguarded',
    'stripe-checkout-unverified-payment-status',
    'stripe-subscription-lifecycle-gap',
    'stripe-billing-portal-or-cancel-idor',
    'webhook-zero-trust-bypass-undocumented'
  ],
  run(ctx) {
    const findings: AuditFinding[] = [];
    const relevantFiles: Array<{ normPath: string; text: string; code: string }> = [];
    const codeByKey = new Map<string, string>();
    const normPathByKey = new Map<string, string>();
    let cfAccessFile: string | null = null;
    const machineCallbackFiles: Array<{ normPath: string; line: number }> = [];
    let hasDocumentedZeroTrustBypass = false;

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(normPath)) continue;

      if (DOC_FILE_RE.test(normPath)) {
        if (!hasDocumentedZeroTrustBypass) {
          const docText = file.readText();
          if (docText && DOC_ZT_BYPASS_RE.test(docText)) {
            hasDocumentedZeroTrustBypass = true;
          }
        }
        continue;
      }

      if (!CODE_EXT_RE.test(normPath)) continue;

      const text = file.readText();
      if (!text) continue;
      if (isProdWeldInternalCheckModule(normPath, text)) continue;
      const code = getStrippedCode(file);
      const fileKey = stripCodeExt(normPath);
      codeByKey.set(fileKey, code);
      normPathByKey.set(fileKey, normPath);

      if (!cfAccessFile && CF_ACCESS_JWT_RE.test(code)) {
        cfAccessFile = normPath;
      }
      if (CALLBACK_OR_BRIDGE_PATH_RE.test(normPath)) {
        const authMatch = CALLBACK_AUTH_VERIFY_RE.exec(code);
        if (authMatch) {
          machineCallbackFiles.push({ normPath, line: findLineNumber(text, authMatch.index) });
        }
      }

      CREATE_HMAC_RE.lastIndex = 0;
      const isRelevant =
        RELEVANT_BILLING_RE.test(code) ||
        (WEBHOOK_PATH_RE.test(normPath) && CREATE_HMAC_RE.test(code));
      if (!isRelevant) continue;
      relevantFiles.push({ normPath, text, code });
    }

    const hasZeroTrustCallbackContext = Boolean(cfAccessFile && machineCallbackFiles.length > 0);
    const checksEvaluated = relevantFiles.length + (hasZeroTrustCallbackContext ? 1 : 0);
    if (checksEvaluated === 0) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'No Stripe billing, inbound webhook verification, or Zero-Trust machine callback files detected in repository',
        findings: []
      };
    }

    if (hasZeroTrustCallbackContext && !hasDocumentedZeroTrustBypass) {
      const firstCb = machineCallbackFiles[0]!;
      findings.push({
        id: `webhook-zero-trust-bypass-undocumented-${firstCb.normPath}`,
        auditorId: AUDITOR_ID,
        bugClass: 'webhook-zero-trust-bypass-undocumented',
        severity: 'P2',
        title: `Cloudflare Access Zero-Trust coexists with machine callback route without documented Bypass policy (${firstCb.normPath})`,
        detail:
          `Repository enforces Cf-Access-Jwt-Assertion (in ${cfAccessFile}) while exposing HMAC/bearer machine routes (${machineCallbackFiles.map((c) => c.normPath).slice(0, 3).join(', ')}), but no runbook/README documents Cloudflare Access Bypass rules for those machine paths. Without Bypass policies, Cloudflare Access intercepts POST callbacks with a 302 OTP login redirect.`,
        evidence: `Zero-Trust auth (${cfAccessFile}) + machine callback (${firstCb.normPath}:${firstCb.line}) with no documented Access Bypass rule`,
        filePath: firstCb.normPath,
        line: firstCb.line,
        recommendation:
          'Document explicit Cloudflare Access Bypass policies for /api/.../callbacks/*, /api/.../webhooks/*, and /api/.../bridge/* in your deployment runbook and verify live POST probes return 401/403 JSON instead of 302.'
      });
    }

    const repoHasSubRevocation = relevantFiles.some((f) => SUB_REVOCATION_EVENT_RE.test(f.code));

    for (const { normPath, text, code } of relevantFiles) {
      // 1. Webhook replay timestamp guard
      let replayHit: { index: number; evidence: string; detail: string } | null = null;

      const parsedPayloadVars = collectParsedPayloadVars(code);

      CONSTRUCT_EVENT_RE.lastIndex = 0;
      let cm: RegExpExecArray | null;
      while ((cm = CONSTRUCT_EVENT_RE.exec(code)) !== null) {
        const openIdx = cm.index + cm[0].length - 1;
        const win = extractDelimitedWindow(code, openIdx, '(', ')', 400);
        const args = splitTopLevelArgs(win);
        const payloadArg = (args[0] ?? '').trim();
        const isParsedPayload = Boolean(payloadArg) && isParsedPayloadExpr(payloadArg, parsedPayloadVars);
        if (isParsedPayload) {
          replayHit = {
            index: cm.index,
            evidence: `${cm[0].slice(0, -1)}(${payloadArg}, ...)`.slice(0, 120),
            detail:
              'Passing a parsed JSON body (await req.json(), req.body, or JSON.stringify(req.body)) into Stripe constructEvent() / constructEventAsync() invalidates cryptographic HMAC & timestamp verification.'
          };
          break;
        }
        const toleranceArg = args[3];
        if (toleranceArg) {
          const secs = parseSecondsExpr(toleranceArg, code);
          if (secs !== null && (secs <= 0 || secs > 600)) {
            replayHit = {
              index: cm.index,
              evidence: `${cm[0].slice(0, -1)}(..., tolerance=${toleranceArg})`.slice(0, 120),
              detail:
                'Stripe constructEvent() / constructEventAsync() disables or weakens timestamp replay tolerance (> 600s, <= 0, or Infinity), allowing captured webhooks to be replayed long after delivery.'
            };
            break;
          }
        }
      }

      if (!replayHit && !/\bconstructEvent(?:Async)?\b/.test(code)) {
        CREATE_HMAC_RE.lastIndex = 0;
        const hmacMatch = CREATE_HMAC_RE.exec(code);
        if (
          hmacMatch &&
          (WEBHOOK_PATH_RE.test(normPath) || INBOUND_SIG_CTX_RE.test(code)) &&
          INBOUND_SIG_CTX_RE.test(code) &&
          !REPLAY_TIMESTAMP_GUARD_RE.test(code)
        ) {
          replayHit = {
            index: hmacMatch.index,
            evidence: `${hmacMatch[0]}...) without timestamp freshness check`,
            detail:
              'Custom HMAC webhook verification checks the signature without validating a signed timestamp freshness window, leaving the endpoint vulnerable to indefinite replay attacks.'
          };
        }
      }

      if (replayHit) {
        findings.push({
          id: `webhook-replay-timestamp-unguarded-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'webhook-replay-timestamp-unguarded',
          severity: 'P1',
          title: `Webhook replay timestamp protection weakened or missing in ${normPath}`,
          detail: replayHit.detail,
          evidence: replayHit.evidence,
          filePath: normPath,
          line: findLineNumber(text, replayHit.index),
          recommendation:
            'Use Stripe constructEvent() with its default 300s tolerance (<= 600s), or sign and reject timestamps older than 5 minutes in custom HMAC webhook handlers.'
        });
      }

      const isFrontendUiComponent =
        /\.(?:tsx|jsx)$/i.test(normPath) &&
        !WEBHOOK_PATH_RE.test(normPath) &&
        !HTTP_ROUTE_CTX_RE.test(code);

      // 2. Stripe checkout fulfillment without payment_status check
      CHECKOUT_FULFILL_EVENT_RE.lastIndex = 0;
      const checkoutMatch = !isFrontendUiComponent ? CHECKOUT_FULFILL_EVENT_RE.exec(code) : null;
      if (checkoutMatch) {
        const isPureRetrieveHelper =
          checkoutMatch[0].includes('retrieve') &&
          !hasRealDbWrite(extractEnclosingScope(code, checkoutMatch.index, 220, 260)) &&
          !FULFILL_CALL_RE.test(extractEnclosingScope(code, checkoutMatch.index, 220, 260));
        const directDbWrite = hasRealDbWrite(code);
        const delegation =
          directDbWrite || FULFILL_CALL_RE.test(code)
            ? analyzeCheckoutFulfillmentDelegation(normPath, code, codeByKey, normPathByKey)
            : { allDelegatedCallsVerified: false, hasCheckoutScopeDirectDbWrite: directDbWrite };
        const delegatesToVerifiedFulfillHelper =
          !delegation.hasCheckoutScopeDirectDbWrite && delegation.allDelegatedCallsVerified;
        if (
          !isPureRetrieveHelper &&
          !delegatesToVerifiedFulfillHelper &&
          (directDbWrite || FULFILL_CALL_RE.test(code)) &&
          !PAYMENT_STATUS_CHECK_RE.test(code)
        ) {
          findings.push({
            id: `stripe-checkout-unverified-payment-status-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: 'stripe-checkout-unverified-payment-status',
            severity: 'P0',
            title: `Stripe checkout fulfillment skips payment_status verification in ${normPath}`,
            detail:
              'Fulfilling orders or entitlements on checkout.session.completed / checkout.sessions.retrieve without verifying session.payment_status === "paid" grants free access on delayed/unpaid async payment methods (ACH, SEPA, Boleto).',
            evidence: `${checkoutMatch[0]} without payment_status check`,
            filePath: normPath,
            line: findLineNumber(text, checkoutMatch.index),
            recommendation:
              'Assert session.payment_status === "paid" before fulfilling checkout.session.completed, and also handle checkout.session.async_payment_succeeded for delayed payment methods.'
          });
        }
      }

      // 3. Stripe subscription grant webhook missing cancellation/failure revocation sync (repo-wide check)
      SUB_GRANT_EVENT_RE.lastIndex = 0;
      const subGrantMatch = !isFrontendUiComponent ? SUB_GRANT_EVENT_RE.exec(code) : null;
      if (
        subGrantMatch &&
        SUB_STATE_MUTATION_RE.test(code) &&
        (hasRealDbWrite(code) || FULFILL_CALL_RE.test(code)) &&
        !repoHasSubRevocation
      ) {
        findings.push({
          id: `stripe-subscription-lifecycle-gap-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'stripe-subscription-lifecycle-gap',
          severity: 'P1',
          title: `Stripe subscription webhook grants access without revocation lifecycle handlers in ${normPath}`,
          detail:
            'Webhook activates subscription/plan entitlements without handling customer.subscription.deleted, customer.subscription.updated, or invoice.payment_failed anywhere in billing handlers, leaving canceled or delinquent users with permanent paid access.',
          evidence: `${subGrantMatch[0]} grants subscription/plan state with no revocation handler`,
          filePath: normPath,
          line: findLineNumber(text, subGrantMatch.index),
          recommendation:
            'Handle customer.subscription.deleted, customer.subscription.updated, and invoice.payment_failed to downgrade or suspend entitlements when billing lapses.'
        });
      }

      // 4. Billing portal / subscription cancel / refund IDOR (scoped per handler)
      BILLING_ACCOUNT_MUTATION_RE.lastIndex = 0;
      let bm: RegExpExecArray | null;
      while ((bm = BILLING_ACCOUNT_MUTATION_RE.exec(code)) !== null) {
        const openIdx = bm.index + bm[0].length - 1;
        const win = extractDelimitedWindow(code, openIdx, '(', ')', 600);
        const scope = extractEnclosingScope(code, bm.index, 600, 300);
        const rawCallerIdHit = CALLER_BILLING_ID_RE.exec(win)?.[0] ?? findDestructuredCallerBillingVar(scope, win);
        // Do not confuse a typed service method parameter `createPortalSession(params: { customerId: string })`
        // with HTTP `req.params` when the file is a pure service wrapper with no HTTP request context.
        const isServiceParamObject =
          Boolean(rawCallerIdHit && /^params\./.test(rawCallerIdHit)) &&
          !HTTP_ROUTE_CTX_RE.test(code) &&
          /\(\s*params\s*:/.test(scope);
        const callerIdHit = isServiceParamObject ? null : rawCallerIdHit;
        const hasAuth = BILLING_AUTH_CHECK_RE.test(code);
        const hasUnauthCallerUserId = !hasAuth && CALLER_USER_ID_RE.test(scope);
        const hasEffectiveOwnerGuard = BILLING_OWNER_GUARD_RE.test(scope) && !hasUnauthCallerUserId;
        if ((callerIdHit || hasUnauthCallerUserId) && !hasEffectiveOwnerGuard) {
          const evTarget = callerIdHit ?? 'unauthenticated caller userId';
          findings.push({
            id: `stripe-billing-portal-or-cancel-idor-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: 'stripe-billing-portal-or-cancel-idor',
            severity: 'P0',
            title: `Caller-controlled Stripe customer/subscription ID (billing IDOR) in ${normPath}`,
            detail:
              'Passing a client-supplied customer, subscription, or payment intent ID directly into Stripe billing portal, cancellation, or refund APIs lets attackers manage or cancel other customers’ subscriptions.',
            evidence: `${bm[0]}${evTarget}...)`.slice(0, 120),
            filePath: normPath,
            line: findLineNumber(text, bm.index),
            recommendation:
              'Always look up user.stripeCustomerId / subscription ownership from the authenticated server session and database record instead of trusting caller-supplied Stripe IDs.'
          });
          break;
        }
      }
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    return {
      status: hasFail ? 'FAIL' : 'PASS',
      checksEvaluated,
      findings
    };
  }
};
