import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import { billingWebhookReplayChecks } from './checks/billingWebhookReplayChecks.js';
import { mergeRepoAuditorOutputs } from './mergedAuditorHelper.js';
import { extractDelimitedWindow, getStrippedCode, splitTopLevelArgs } from './lexingHelpers.js';
import { getProductionFiles } from '../../runner/posixPathUtils.js';

const TLS_DISABLE_RE = new RegExp(`(?:NODE_TLS_REJECT_UNAUTHORIZED\\s*[:=]\\s*['"]?0|rejectUnauthorized\\s*:\\s*false)`);
const JWT_SIGN_CALL_RE = /\bjwt\.sign\s*\(/g;
const JWT_SECRET_FALLBACK_RE = /(?:\|\||\?\?)\s*['"`][^'"`]+['"`]/;
const JWT_WEAK_LITERAL_SECRET_RE =
  /^['"`](?:secret|dev-secret|changeme|test|supersecret|my-secret|jwt-secret|fallback[^'"`]*)['"`]$/i;

const STRIPE_CREATE_RE = /\bstripe\.(?:checkout\.sessions|paymentIntents)\.create\s*\(/g;
const CLIENT_AMOUNT_RE =
  /\b(?:unit_amount|amount)\s*:\s*[^,\n}]*\b(?:req\.body|body\.|params\.|query\.|input\.)/g;
const CLIENT_PRICE_RE =
  /\bprice\s*:\s*[^,\n}]*\b(?:req\.body|body\.|query\.)/g;
const SERVER_PRICE_ALLOWLIST_RE =
  /\b(?:PRICE_MAP|PLAN_PRICES|ALLOWED_PRICES|STRIPE_PRICE_ID)\b/;

const BILLING_EVENT_RE = /\b(?:checkout\.session\.completed|invoice\.paid|customer\.subscription\.|charge\.succeeded)/i;
const DB_WRITE_RE =
  /\.(?:create|update|insert|increment|upsert)\s*\(|\bINSERT\s+INTO\b|\bUPDATE\s+[a-zA-Z0-9_."]+\s+SET\b|\b(?:upsert\w*Record|manageSubscription\w*|syncSubscription\w*|saveSubscription\w*|updateSubscription\w*|grantAccess|activateSubscription|activatePlan|upgradeUser|creditAccount|fulfillOrder|provisionLicense)\s*\(/i;
const IDEMPOTENCY_RE =
  /\b(?:event\.id|evt\.id|stripeEventId|stripe_event_id|processedEvents|processed_events|idempotency|webhookEvents|webhook_events)\b/i;

const CONSTRUCT_EVENT_RE = /\bconstructEvent(?:Async)?\s*\(/g;
const HAS_CONSTRUCT_EVENT_CALL_RE = /\bconstructEvent(?:Async)?\s*\(/;
const HAS_CRYPTO_WEBHOOK_VERIFY_RE =
  /\b(?:constructEvent(?:Async)?\s*\(|timingSafeEqual\s*\(|crypto\.subtle\.verify\s*\()/;
const HAS_HMAC_SIGNATURE_CONTEXT_RE =
  /\b(?:createHmac|stripe-signature|webhookSecret|webhook_secret|hmac)\b/i;
const ANY_VERIFY_HELPER_NAME_RE =
  /\b(?:verify|validate|construct|process)[A-Za-z0-9_]*(?:Webhook|Stripe|Signature|Event|Hmac)[A-Za-z0-9_]*/i;
const DELEGATED_VERIFY_NAMES = ['constructWebhookEvent', 'verifyWebhookSignature', 'verifyStripeWebhook'] as const;
const DELEGATED_VERIFY_CALL_RE =
  /\b(constructWebhookEvent|verifyWebhookSignature|verifyStripeWebhook)\s*\(/gi;
const PARSED_JSON_VAR_ASSIGN_RE =
  /\b(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*(?::[^=\n;]{1,80})?=\s*([^\n;]{1,240})/g;
const DIRECT_PARSED_EXPR_RE =
  /(?:await\s+)?(?:req|request)\.json\s*\(|\bJSON\.parse\s*\(|\bJSON\.stringify\s*\(\s*(?:(?:await\s+)?(?:req|request)\.json\s*\(|(?:req|request)\.body\b)|\b(?:req|request)\.body\b/;

function collectParsedJsonVars(code: string): Set<string> {
  const assignments: Array<{ name: string; rhs: string }> = [];
  PARSED_JSON_VAR_ASSIGN_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = PARSED_JSON_VAR_ASSIGN_RE.exec(code)) !== null) {
    if (m[1] && m[2]) {
      assignments.push({ name: m[1], rhs: m[2].trim() });
    }
  }

  const parsedVars = new Set<string>();
  for (const { name, rhs } of assignments) {
    if (DIRECT_PARSED_EXPR_RE.test(rhs) && !/\brawBody\b/.test(rhs)) {
      parsedVars.add(name);
    }
  }
  // Propagate 2 hops for re-serialization: e.g. `const raw = JSON.stringify(body)` or `const buf = Buffer.from(JSON.stringify(body))`
  for (let pass = 0; pass < 2; pass++) {
    let changed = false;
    for (const { name, rhs } of assignments) {
      if (parsedVars.has(name)) continue;
      if (/\b(?:JSON\.stringify|Buffer\.from)\s*\(/.test(rhs)) {
        for (const pv of parsedVars) {
          if (new RegExp(`\\b${pv.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`).test(rhs)) {
            parsedVars.add(name);
            changed = true;
            break;
          }
        }
      }
    }
    if (!changed) break;
  }
  return parsedVars;
}

function isParsedJsonPayloadArg(firstArg: string, parsedVars: ReadonlySet<string>): boolean {
  const cleaned = firstArg
    .trim()
    .replace(/\s+as\s+[a-zA-Z0-9_<>{}\[\]|&\s.?]+$/g, '')
    .replace(/!+$/, '')
    .trim();
  if (!cleaned) return false;
  if (DIRECT_PARSED_EXPR_RE.test(cleaned) && !/\brawBody\b/.test(cleaned)) {
    return true;
  }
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

function normalizePosixPath(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\.\//, '');
}

function resolveImportTargetPath(
  fromRelPath: string,
  specifier: string,
  availablePaths: ReadonlyMap<string, unknown>
): string | null {
  const normFrom = normalizePosixPath(fromRelPath);
  const spec = specifier.trim();
  let baseCandidates: string[] = [];

  if (spec.startsWith('.')) {
    const dirParts = normFrom.split('/').slice(0, -1);
    const specParts = spec.split('/');
    const combined = [...dirParts];
    for (const seg of specParts) {
      if (!seg || seg === '.') continue;
      if (seg === '..') {
        if (combined.length > 0) combined.pop();
      } else {
        combined.push(seg);
      }
    }
    baseCandidates.push(combined.join('/'));
  } else if (/^(?:@\/|~\/|#\/)/.test(spec)) {
    const stripped = spec.replace(/^(?:@\/|~\/|#\/)/, '');
    baseCandidates.push(stripped, `src/${stripped}`);
  } else {
    return null; // External package specifier
  }

  for (const rawCand of baseCandidates) {
    if (availablePaths.has(rawCand)) return rawCand;
    const noExt = rawCand.replace(/\.(?:ts|tsx|js|jsx|mjs|cjs)$/i, '');
    for (const ext of ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '/index.ts', '/index.tsx', '/index.js']) {
      const withExt = `${noExt}${ext}`;
      if (availablePaths.has(withExt)) return withExt;
    }
  }
  return null;
}

function collectDelegatedImportEdges(
  code: string,
  fromRelPath: string,
  availablePaths: ReadonlyMap<string, unknown>
): { named: Map<string, { targetPath: string | null; importedLower: string }>; containers: Map<string, string | null> } {
  const named = new Map<string, { targetPath: string | null; importedLower: string }>();
  const containers = new Map<string, string | null>();

  const importRe =
    /\bimport\s+(?:type\s+)?(?:(\*\s+as\s+[a-zA-Z_$][a-zA-Z0-9_$]*)|(\{[^}]*\})|([a-zA-Z_$][a-zA-Z0-9_$]*)(?:\s*,\s*(\{[^}]*\}))?)\s+from\s+['"]([^'"]+)['"]/g;
  let m: RegExpExecArray | null;
  while ((m = importRe.exec(code)) !== null) {
    const spec = m[5]!;
    const targetPath = resolveImportTargetPath(fromRelPath, spec, availablePaths);
    if (m[1]) {
      const nsName = m[1].replace(/^\*\s+as\s+/, '').trim();
      containers.set(nsName, targetPath);
    }
    if (m[3]) {
      containers.set(m[3].trim(), targetPath);
    }
    const braceClause = m[2] || m[4];
    if (braceClause) {
      for (const part of braceClause.slice(1, -1).split(',')) {
        const cleaned = part.replace(/^\s*type\s+/, '').trim();
        if (!cleaned) continue;
        const asParts = cleaned.split(/\s+as\s+/);
        const importedName = asParts[0]!.trim();
        const localName = (asParts[1] ?? importedName).trim();
        named.set(localName.toLowerCase(), { targetPath, importedLower: importedName.toLowerCase() });
      }
    }
  }

  const reqNamedRe = /\b(?:const|let|var)\s+\{([^}]*)\}\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
  while ((m = reqNamedRe.exec(code)) !== null) {
    const targetPath = resolveImportTargetPath(fromRelPath, m[2]!, availablePaths);
    for (const part of m[1]!.split(',')) {
      const cleaned = part.trim();
      if (!cleaned) continue;
      const colonParts = cleaned.split(':');
      const importedName = colonParts[0]!.trim();
      const localName = (colonParts[1] ?? importedName).trim();
      named.set(localName.toLowerCase(), { targetPath, importedLower: importedName.toLowerCase() });
    }
  }

  const reqDefaultRe = /\b(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
  while ((m = reqDefaultRe.exec(code)) !== null) {
    containers.set(m[1]!, resolveImportTargetPath(fromRelPath, m[2]!, availablePaths));
  }

  return { named, containers };
}

function extractFunctionBodies(code: string): Array<{ name: string; nameLower: string; body: string }> {
  const out: Array<{ name: string; nameLower: string; body: string }> = [];
  const fnRe =
    /(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(|(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?(?:function\b|\(|[A-Za-z_$][A-Za-z0-9_$]*\s*=>)/g;
  let m: RegExpExecArray | null;
  while ((m = fnRe.exec(code)) !== null) {
    const name = m[1] ?? m[2];
    if (!name) continue;
    const startIdx = m.index;
    const openParen = code.indexOf('(', startIdx);
    const isSingleParamArrow = Boolean(m[2]) && m[0].trimEnd().endsWith('=>');
    const braceSearchStart =
      !isSingleParamArrow && openParen >= 0 && openParen - startIdx < 160
        ? openParen + extractDelimitedWindow(code, openParen, '(', ')', 600).length
        : startIdx + m[0].length;
    const afterParams = code.slice(braceSearchStart, braceSearchStart + 180);
    const braceOffset = afterParams.indexOf('{');
    let body = '';
    if (!isSingleParamArrow && braceOffset >= 0 && !afterParams.slice(0, braceOffset).includes('\n\n')) {
      const beforeBrace = afterParams.slice(0, braceOffset);
      if (/\(\s*$/.test(beforeBrace)) {
        body = extractDelimitedWindow(code, braceSearchStart + beforeBrace.lastIndexOf('('), '(', ')', 8000);
      } else {
        body = extractDelimitedWindow(code, braceSearchStart + braceOffset, '{', '}', 8000);
      }
    } else {
      const arrowIdx = code.indexOf('=>', startIdx);
      if (arrowIdx >= 0 && arrowIdx - startIdx < 400) {
        const semiIdx = code.indexOf(';', arrowIdx);
        body = code.slice(arrowIdx, semiIdx >= 0 ? semiIdx : Math.min(code.length, arrowIdx + 400));
      }
    }
    if (body) {
      out.push({ name, nameLower: name.toLowerCase(), body });
    }
  }
  return out;
}

function inspectDelegatedVerifyDefs(code: string): { defined: Set<string>; verified: Set<string> } {
  const defined = new Set<string>();
  const verified = new Set<string>();

  for (const name of DELEGATED_VERIFY_NAMES) {
    const defRe = new RegExp(
      `(?:\\bfunction\\s+${name}\\s*\\(|\\b(?:const|let|var)\\s+${name}\\s*=\\s*(?:async\\s*)?(?:function\\b|\\(|[a-zA-Z_$][a-zA-Z0-9_$]*\\s*=>)|(?:^|[\\r\\n{,;]\\s*)(?:export\\s+)?(?:public\\s+|private\\s+|protected\\s+)?(?:static\\s+)?(?:async\\s+)?${name}\\s*\\()`,
      'gm'
    );
    let m: RegExpExecArray | null;
    while ((m = defRe.exec(code)) !== null) {
      const startIdx = m.index;
      const openParen = code.indexOf('(', startIdx);
      const isSingleParamArrow =
        /\b(?:const|let|var)\b/.test(m[0]) && m[0].trimEnd().endsWith('=>');
      const braceSearchStart =
        !isSingleParamArrow && openParen >= 0 && openParen - startIdx < 160
          ? openParen + extractDelimitedWindow(code, openParen, '(', ')', 400).length
          : startIdx + m[0].length;
      const afterParams = code.slice(braceSearchStart, braceSearchStart + 140);
      // Skip plain call sites like `verifyStripeWebhook(req);` that are not followed by `{` or `=>`
      const declTail = /^\s*(?::[^={;\n]{1,80})?(?:=>\s*)?(\{|=>)/.exec(afterParams);
      const isExplicitDecl = /\bfunction\b|\b(?:const|let|var)\b/.test(m[0]);
      if (!declTail && !isExplicitDecl) continue;

      const nameKey = name.toLowerCase();
      defined.add(nameKey);

      const braceOffset = afterParams.indexOf('{');
      let bodySnippet = '';
      if (
        !isSingleParamArrow &&
        braceOffset >= 0 &&
        (!afterParams.slice(0, braceOffset).includes(';') || isExplicitDecl) &&
        !afterParams.slice(0, braceOffset).includes('\n\n')
      ) {
        // Distinguish concise arrow returning object literal `=> ({ ... })` vs block body `=> { ... }`
        const beforeBrace = afterParams.slice(0, braceOffset);
        if (/\(\s*$/.test(beforeBrace)) {
          bodySnippet = extractDelimitedWindow(code, braceSearchStart + beforeBrace.lastIndexOf('('), '(', ')', 4000);
        } else {
          bodySnippet = extractDelimitedWindow(code, braceSearchStart + braceOffset, '{', '}', 4000);
        }
      } else {
        // Concise arrow expression body without braces
        const arrowIdx = code.indexOf('=>', startIdx);
        if (arrowIdx >= 0 && arrowIdx - startIdx < 400) {
          const semiIdx = code.indexOf(';', arrowIdx);
          const nlIdx = code.indexOf('\n', arrowIdx);
          const endIdx = semiIdx >= 0 ? semiIdx : nlIdx >= 0 ? nlIdx : Math.min(code.length, arrowIdx + 300);
          bodySnippet = code.slice(arrowIdx, endIdx);
        }
      }

      if (HAS_CONSTRUCT_EVENT_CALL_RE.test(bodySnippet)) {
        verified.add(nameKey);
      }
    }
  }

  return { defined, verified };
}

function findLineNumber(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

function isCommentLine(content: string, index: number): boolean {
  const lineStart = content.lastIndexOf('\n', index - 1) + 1;
  const prefix = content.slice(lineStart, index).trimStart();
  return prefix.startsWith('//') || prefix.startsWith('*') || prefix.startsWith('/*');
}

function extractCallWindow(source: string, openParenIdx: number, maxLen = 1200): string {
  const limit = Math.min(source.length, openParenIdx + maxLen);
  let depth = 0;
  let quote: string | null = null;
  let i = openParenIdx;

  while (i < limit) {
    const ch = source[i]!;
    if (quote) {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === quote) quote = null;
      i++;
      continue;
    }
    if (ch === '\'' || ch === '"' || ch === '`') {
      quote = ch;
      i++;
      continue;
    }
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) return source.slice(openParenIdx, i + 1);
    }
    i++;
  }

  return source.slice(openParenIdx, limit);
}

export const auditor: ProdWeldRepoAuditor = {
  id: 'stripe-auth',
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcMint — Stripe Checkout, Billing & Webhook Safety Auditor',
  description:
    'Flags unverified Stripe webhook handlers, parsed JSON bodies passed to constructEvent, missing webhook idempotency, client-controlled prices/amounts, disabled TLS validation, and hardcoded JWT secrets.',
  bugClasses: [
    'unverified-stripe-webhook',
    'insecure-auth-config',
    'tls-verification-disabled',
    'client-controlled-price-amount',
    'webhook-missing-idempotency',
    'webhook-parsed-json-before-verify',
    ...billingWebhookReplayChecks.bugClasses
  ],
  async run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    const fileDefsByPath = new Map<string, { defined: Set<string>; verified: Set<string> }>();
    const repoVerifiedDelegates = new Set<string>();
    const repoUnverifiedDelegates = new Set<string>();
    const parsedFiles: Array<{ file: (typeof ctx.files)[number]; normPath: string; text: string; code: string }> = [];

    for (const file of getProductionFiles(ctx)) {
      checksEvaluated++;
      const lower = file.relPath.toLowerCase();
      if (!/\.(?:ts|tsx|js|jsx|mjs|cjs)$/.test(lower)) continue;
      if (lower.endsWith('.test.ts') || lower.endsWith('.spec.ts') || lower.endsWith('.auditor.ts')) continue;
      const text = file.readText();
      if (!text) continue;
      const code = getStrippedCode(file);
      const normPath = normalizePosixPath(file.relPath);
      parsedFiles.push({ file, normPath, text, code });
      const defs = inspectDelegatedVerifyDefs(code);
      fileDefsByPath.set(normPath, defs);
      for (const v of defs.verified) repoVerifiedDelegates.add(v);
      for (const d of defs.defined) {
        if (!defs.verified.has(d)) repoUnverifiedDelegates.add(d);
      }
    }

    // Multi-hop (up to 3 hops) delegated webhook signature verification propagation.
    // Tracks any repo function (including @/ alias imports) that directly calls constructEvent /
    // timingSafeEqual + HMAC, or delegates to another imported repo function that does.
    const verifiedFnsByPath = new Map<string, Set<string>>();
    const bodiesByPath = new Map<string, Array<{ name: string; nameLower: string; body: string }>>();
    const importEdgesByPath = new Map<
      string,
      ReturnType<typeof collectDelegatedImportEdges>
    >();
    for (const { normPath, code } of parsedFiles) {
      const fns = extractFunctionBodies(code);
      bodiesByPath.set(normPath, fns);
      importEdgesByPath.set(normPath, collectDelegatedImportEdges(code, normPath, fileDefsByPath));
      const directVerified = new Set<string>();
      for (const fn of fns) {
        if (
          HAS_CONSTRUCT_EVENT_CALL_RE.test(fn.body) ||
          (HAS_CRYPTO_WEBHOOK_VERIFY_RE.test(fn.body) &&
            (HAS_HMAC_SIGNATURE_CONTEXT_RE.test(fn.body) || ANY_VERIFY_HELPER_NAME_RE.test(fn.name)))
        ) {
          directVerified.add(fn.nameLower);
        }
      }
      if (directVerified.size > 0) {
        verifiedFnsByPath.set(normPath, directVerified);
      }
    }

    for (let hop = 0; hop < 3; hop++) {
      let changed = false;
      for (const { normPath } of parsedFiles) {
        const fns = bodiesByPath.get(normPath);
        const edges = importEdgesByPath.get(normPath);
        if (!fns || !edges) continue;
        let verifiedHere = verifiedFnsByPath.get(normPath);
        for (const fn of fns) {
          if (verifiedHere?.has(fn.nameLower)) continue;
          let delegates = false;
          // Same-file verified helper call
          if (verifiedHere) {
            for (const vName of verifiedHere) {
              if (new RegExp(`\\b${vName}\\s*\\(`, 'i').test(fn.body)) {
                delegates = true;
                break;
              }
            }
          }
          // Imported named helper call (supports @/ and relative paths)
          if (!delegates) {
            for (const [localLower, edge] of edges.named.entries()) {
              if (!edge.targetPath) continue;
              const targetVerified = verifiedFnsByPath.get(edge.targetPath);
              if (!targetVerified?.has(edge.importedLower)) continue;
              if (new RegExp(`\\b${localLower}\\s*\\(`, 'i').test(fn.body)) {
                delegates = true;
                break;
              }
            }
          }
          if (delegates) {
            if (!verifiedHere) {
              verifiedHere = new Set<string>();
              verifiedFnsByPath.set(normPath, verifiedHere);
            }
            verifiedHere.add(fn.nameLower);
            changed = true;
          }
        }
      }
      if (!changed) break;
    }

    for (const { file, normPath, text, code } of parsedFiles) {
      const lower = file.relPath.toLowerCase();

      // Stripe webhook verification check
      const looksLikeStripeWebhook =
        (lower.includes('webhook') || (lower.includes('payments/hooks') && code.includes('stripe-signature'))) &&
        (code.includes('stripe-signature') || /stripe/i.test(lower) || /checkout\.session\.completed/i.test(code));

      let delegatesSignatureVerify = false;
      const localDefs = fileDefsByPath.get(normPath);
      const importEdges = importEdgesByPath.get(normPath) ?? collectDelegatedImportEdges(code, normPath, fileDefsByPath);
      DELEGATED_VERIFY_CALL_RE.lastIndex = 0;
      let dm: RegExpExecArray | null;
      while ((dm = DELEGATED_VERIFY_CALL_RE.exec(code)) !== null) {
        const helperKey = dm[1]!.toLowerCase();
        // Check if this is a member call `<container>.<helperName>(`
        const prefixSlice = code.slice(Math.max(0, dm.index - 80), dm.index);
        const memberMatch = /([a-zA-Z_$][a-zA-Z0-9_$]*)\s*(?:\?\.)?\.\s*$/.exec(prefixSlice);
        if (memberMatch) {
          const containerName = memberMatch[1]!;
          if (importEdges.containers.has(containerName)) {
            const targetPath = importEdges.containers.get(containerName);
            if (targetPath && fileDefsByPath.get(targetPath)?.verified.has(helperKey)) {
              delegatesSignatureVerify = true;
              break;
            }
            continue;
          }
          if (localDefs?.defined.has(helperKey)) {
            if (localDefs.verified.has(helperKey)) {
              delegatesSignatureVerify = true;
              break;
            }
            continue;
          }
          if (repoVerifiedDelegates.has(helperKey) && !repoUnverifiedDelegates.has(helperKey)) {
            delegatesSignatureVerify = true;
            break;
          }
          continue;
        }

        // Direct call `<helperName>(`: local definition -> explicit import edge -> unambiguous repo fallback
        if (localDefs?.defined.has(helperKey)) {
          if (localDefs.verified.has(helperKey)) {
            delegatesSignatureVerify = true;
            break;
          }
        } else if (importEdges.named.has(helperKey)) {
          const edge = importEdges.named.get(helperKey)!;
          if (edge.targetPath && fileDefsByPath.get(edge.targetPath)?.verified.has(edge.importedLower)) {
            delegatesSignatureVerify = true;
            break;
          }
        } else if (repoVerifiedDelegates.has(helperKey) && !repoUnverifiedDelegates.has(helperKey)) {
          delegatesSignatureVerify = true;
          break;
        }
      }

      // Also check aliased named imports (e.g. `import { verifyStripeWebhook as checkSig } from './stripe'`)
      // and multi-hop transitive imported verification helpers (e.g. verifyAndProcessWebhookRaw -> verifyStripeWebhookSignature)
      if (!delegatesSignatureVerify) {
        for (const [localLower, edge] of importEdges.named.entries()) {
          if (!edge.targetPath) continue;
          const matchesExplicitDelegate =
            DELEGATED_VERIFY_NAMES.some((n) => n.toLowerCase() === edge.importedLower) &&
            Boolean(fileDefsByPath.get(edge.targetPath)?.verified.has(edge.importedLower));
          const matchesTransitiveDelegate =
            Boolean(verifiedFnsByPath.get(edge.targetPath)?.has(edge.importedLower)) &&
            ANY_VERIFY_HELPER_NAME_RE.test(edge.importedLower);
          if (!matchesExplicitDelegate && !matchesTransitiveDelegate) continue;
          const aliasCallRe = new RegExp(`\\b${localLower.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*\\(`, 'i');
          if (aliasCallRe.test(code)) {
            delegatesSignatureVerify = true;
            break;
          }
        }
      }

      if (looksLikeStripeWebhook && !HAS_CONSTRUCT_EVENT_CALL_RE.test(code) && !delegatesSignatureVerify) {
        const anchor = /checkout\.session\.completed|stripe-signature|export\s+(?:async\s+)?function\s+POST/i.exec(code);
        findings.push({
          id: `stripe-webhook-unverified-${file.relPath}`,
          auditorId: 'stripe-auth',
          bugClass: 'unverified-stripe-webhook',
          severity: 'P0',
          title: `Unverified Stripe webhook handler: ${file.relPath}`,
          detail: 'Webhook endpoint processes Stripe events without calling stripe.webhooks.constructEvent() to verify cryptographic signatures.',
          evidence: `No constructEvent() call in ${file.relPath}`,
          filePath: file.relPath,
          line: anchor ? findLineNumber(text, anchor.index) : 1,
          recommendation: 'Read the raw request body and validate the Stripe-Signature header using stripe.webhooks.constructEvent().'
        });
      }

      // Webhook parsed JSON passed to constructEvent() / constructEventAsync()
      if (HAS_CONSTRUCT_EVENT_CALL_RE.test(code)) {
        const parsedVars = collectParsedJsonVars(code);

        CONSTRUCT_EVENT_RE.lastIndex = 0;
        let cm: RegExpExecArray | null;
        while ((cm = CONSTRUCT_EVENT_RE.exec(code)) !== null) {
          if (isCommentLine(text, cm.index)) continue;
          const openIdx = cm.index + cm[0].length - 1;
          const win = extractCallWindow(code, openIdx, 400);
          const args = splitTopLevelArgs(win);
          const firstArg = (args[0] ?? '').trim();

          if (isParsedJsonPayloadArg(firstArg, parsedVars)) {
            const callName = cm[0].slice(0, -1).trim();
            findings.push({
              id: `webhook-parsed-json-before-verify-${file.relPath}`,
              auditorId: 'stripe-auth',
              bugClass: 'webhook-parsed-json-before-verify',
              severity: 'P0',
              title: `Parsed JSON body passed to Stripe ${callName}() in ${file.relPath}`,
              detail:
                'Stripe webhook signature verification requires the exact raw byte payload; passing parsed req.body, await req.json(), or JSON.stringify(req.body) breaks verification or creates spoofing risk.',
              evidence: `${callName}(${firstArg}, ...)`.slice(0, 120),
              filePath: file.relPath,
              line: findLineNumber(text, cm.index),
              recommendation:
                'Read the raw body with await req.text() (Edge/App Router) or express.raw({ type: "application/json" }) before calling stripe.webhooks.constructEvent().'
            });
            break;
          }
        }
      }

      // Webhook missing event-ID idempotency when mutating DB
      const billingEventMatch = BILLING_EVENT_RE.exec(code);
      const dbWriteMatch = DB_WRITE_RE.exec(code);
      if (looksLikeStripeWebhook && billingEventMatch && dbWriteMatch && !IDEMPOTENCY_RE.test(code)) {
        findings.push({
          id: `webhook-missing-idempotency-${file.relPath}`,
          auditorId: 'stripe-auth',
          bugClass: 'webhook-missing-idempotency',
          severity: 'P1',
          title: `Stripe webhook writes to DB without event-ID idempotency in ${file.relPath}`,
          detail:
            'Stripe retries webhook deliveries on timeouts or 5xx responses. Without recording processed event.id values, duplicate deliveries can double-credit accounts or duplicate orders.',
          evidence: `Billing event handler performs DB write without event.id deduplication in ${file.relPath}`,
          filePath: file.relPath,
          line: findLineNumber(text, dbWriteMatch.index),
          recommendation:
            'Persist event.id with a UNIQUE constraint (processed_events table) inside the same transaction before fulfilling the event.'
        });
      }

      // Client-controlled Stripe price / amount (scoped per call expression — never suppressed by unused file-level PRICE_MAP)
      STRIPE_CREATE_RE.lastIndex = 0;
      let sm: RegExpExecArray | null;
      let flaggedClientAmount = false;
      while ((sm = STRIPE_CREATE_RE.exec(code)) !== null && !flaggedClientAmount) {
        if (isCommentLine(text, sm.index)) continue;
        const openIdx = sm.index + sm[0].length - 1;
        const win = extractCallWindow(code, openIdx, 1200);
        for (const propRe of [CLIENT_AMOUNT_RE, CLIENT_PRICE_RE]) {
          propRe.lastIndex = 0;
          let am: RegExpExecArray | null;
          while ((am = propRe.exec(win)) !== null) {
            if (SERVER_PRICE_ALLOWLIST_RE.test(am[0])) continue;
            findings.push({
              id: `client-controlled-price-amount-${file.relPath}`,
              auditorId: 'stripe-auth',
              bugClass: 'client-controlled-price-amount',
              severity: 'P0',
              title: `Client-controlled Stripe price or amount in ${file.relPath}`,
              detail:
                'Passing caller-supplied amount, unit_amount, or price ID directly into Stripe checkout/payment creation lets attackers pay $0.01 or select unintended SKUs.',
              evidence: am[0].trim().slice(0, 120),
              filePath: file.relPath,
              line: findLineNumber(text, sm.index),
              recommendation:
                'Map plan keys to server-side Stripe Price IDs (e.g. PRICE_MAP / PLAN_PRICES) or compute amounts strictly on the server from database records.'
            });
            flaggedClientAmount = true;
            break;
          }
          if (flaggedClientAmount) break;
        }
      }

      // Disabled TLS verification
      const tlsMatch = TLS_DISABLE_RE.exec(code);
      if (tlsMatch) {
        findings.push({
          id: `tls-disabled-${file.relPath}`,
          auditorId: 'stripe-auth',
          bugClass: 'tls-verification-disabled',
          severity: 'P0',
          title: `TLS certificate verification disabled in ${file.relPath}`,
          detail: 'Disabling TLS verification exposes production traffic to man-in-the-middle interception.',
          evidence: tlsMatch[0],
          filePath: file.relPath,
          line: findLineNumber(text, tlsMatch.index),
          recommendation: 'Remove rejectUnauthorized: false and NODE_TLS_REJECT_UNAUTHORIZED=0.'
        });
      }

      // Weak JWT fallback secret (handles both single-line and multiline jwt.sign() calls)
      JWT_SIGN_CALL_RE.lastIndex = 0;
      let jm: RegExpExecArray | null;
      while ((jm = JWT_SIGN_CALL_RE.exec(code)) !== null) {
        if (isCommentLine(text, jm.index)) continue;
        const openIdx = jm.index + jm[0].length - 1;
        const win = extractCallWindow(code, openIdx, 600);
        const args = splitTopLevelArgs(win);
        const secretArg = (args[1] ?? '').trim();
        if (secretArg && (JWT_SECRET_FALLBACK_RE.test(secretArg) || JWT_WEAK_LITERAL_SECRET_RE.test(secretArg))) {
          findings.push({
            id: `jwt-fallback-${file.relPath}`,
            auditorId: 'stripe-auth',
            bugClass: 'insecure-auth-config',
            severity: 'P0',
            title: `Hardcoded or fallback JWT signing secret in ${file.relPath}`,
            detail: 'Fallback JWT secrets allow attackers to forge valid authentication tokens whenever the env variable is missing.',
            evidence: `jwt.sign(..., ${secretArg})`.replace(/\s+/g, ' ').slice(0, 90),
            filePath: file.relPath,
            line: findLineNumber(text, jm.index),
            recommendation: 'Fail fast at startup if JWT_SECRET is missing instead of falling back to a literal string.'
          });
          break;
        }
      }
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    const hostOut = {
      status: (hasFail ? 'FAIL' : 'PASS') as 'FAIL' | 'PASS',
      checksEvaluated: Math.max(checksEvaluated, 1),
      findings
    };
    const replayOut = await billingWebhookReplayChecks.run(ctx);
    return mergeRepoAuditorOutputs('stripe-auth', [
      {
        output: hostOut,
        bugClasses: [
          'unverified-stripe-webhook',
          'insecure-auth-config',
          'tls-verification-disabled',
          'client-controlled-price-amount',
          'webhook-missing-idempotency',
          'webhook-parsed-json-before-verify'
        ]
      },
      { output: replayOut, bugClasses: billingWebhookReplayChecks.bugClasses }
    ]);
  }
};
