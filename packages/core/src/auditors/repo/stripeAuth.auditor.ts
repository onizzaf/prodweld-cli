import type { ArcContextGraphV2, AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import { billingWebhookReplayChecks } from './checks/billingWebhookReplayChecks.js';
import { mergeRepoAuditorOutputs } from './mergedAuditorHelper.js';
import { extractDelimitedWindow, getStrippedCode, splitTopLevelArgs } from './lexingHelpers.js';
import { getProductionFiles } from '../../runner/posixPathUtils.js';

const TLS_DISABLE_RE = new RegExp(`(?:NODE_TLS_REJECT_UNAUTHORIZED\\s*[:=]\\s*['"]?0|rejectUnauthorized\\s*:\\s*false)`);
// GHSA CWE-696: sync TLS hostname verification bypass via no-op checkServerIdentity
const TLS_CHECKSERVERIDENTITY_BYPASS_RE =
  /\bcheckServerIdentity\s*(?::\s*(?:\([^)]*\)\s*=>\s*(?:undefined|null|void\s+0|\{\s*(?:return(?:\s+(?:undefined|null|void\s+0))?\s*;?)?\s*\})|function(?:\s+[A-Za-z_$][\w$]*)?\s*\([^)]*\)\s*\{\s*(?:return(?:\s+(?:undefined|null|void\s+0))?\s*;?)?\s*\})|\([^)]*\)\s*\{\s*(?:return(?:\s+(?:undefined|null|void\s+0))?\s*;?)?\s*\})/;
// Signal 61: deprecated TLS versions / weak cipher suites
const TLS_DEPRECATED_VERSION_RE =
  /\b(?:minVersion|maxVersion)\s*:\s*['"](?:SSLv[23]|TLSv1(?:\.1)?)['"]|\bsecureProtocol\s*:\s*['"](?:SSLv[23]_method|TLSv1(?:_1)?_(?:client_|server_)?method)['"]/i;
const TLS_CIPHERS_PROP_RE = /\bciphers\s*:\s*['"`]([^'"`\n]+)['"`]/g;
const TLS_WEAK_CIPHER_TOKEN_RE = /(?:^|[-_])(?:RC4|3DES|DES|EXP|EXPORT|aNULL|eNULL|NULL|MD5)(?:$|[-_])/;
// GHSA CWE-436 (node-forge PEM parser disagreement) & CWE-1287 (ASN.1 / PKCS#12 type confusion)
const NODE_FORGE_IMPORT_RE = /['"]node-forge['"]/;
const NODE_FORGE_PEM_PARSE_RE =
  /\bforge\.(?:pem\.decode|pki\.(?:certificateFromPem|privateKeyFromPem|publicKeyFromPem))\s*\(/;
const NODE_FORGE_PEM_PARSE_ESM_RE =
  /\b(?:pem\.decode|pki\.(?:certificateFromPem|privateKeyFromPem|publicKeyFromPem))\s*\(/;
const NODE_FORGE_PEM_GUARD_RE =
  /\bnew\s+X509Certificate\b|\b(?:strictPem|verifySinglePem|assertSinglePemBlock)\b|\b(?:blocks|msgs|messages|certs|entries|pems|pemBlocks)\s*\.length\s*(?:===|!==|>|>=)\s*1\b|\bBEGIN CERTIFICATE\b[\s\S]{0,160}\.length\s*(?:===|!==|>|>=)\s*1\b/;
const NODE_FORGE_ASN1_PARSE_RE =
  /\bforge\.(?:asn1\.fromDer|pkcs12\.pkcs12FromAsn1)\s*\(/;
const NODE_FORGE_ASN1_PARSE_ESM_RE =
  /\b(?:asn1\.fromDer|pkcs12\.pkcs12FromAsn1)\s*\(/;
const NODE_FORGE_ASN1_GUARD_RE = /\b(?:forge\.asn1\.validate|asn1\.validate|new\s+X509Certificate|X509Certificate|assertAsn1Schema)\b/;
// Signal 61: modern crypto minimums (RSA >= 3072, P-384+ recommended, flag DSA & sub-256 EC curves)
const DSA_KEYGEN_OR_SIGN_RE =
  /\bgenerateKeyPair(?:Sync)?\s*\(\s*['"]dsa['"]|\bcreateSign\s*\(\s*['"]DSA(?:-SHA1)?['"]/i;
const RSA_KEYGEN_MODULUS_RE =
  /\b(?:generateKeyPair(?:Sync)?\s*\(\s*['"]rsa(?:-pss)?['"][\s\S]{0,500}?\bmodulusLength\s*:\s*(\d+)|subtle\.generateKey\s*\(\s*\{[^}]{0,300}\bname\s*:\s*['"]RSA(?:-[A-Z0-9-]+)?['"][^}]{0,300}\bmodulusLength\s*:\s*(\d+)|forge\.pki\.rsa\.generateKeyPair\s*\(\s*(?:\{[^}]{0,160}\bbits\s*:\s*)?(\d+))/g;
const WEAK_EC_CURVE_RE =
  /\bnamedCurve\s*:\s*['"](secp192r1|prime192v1|secp224r1|P-192|P-224|sect163k1|sect163r2|c2pnb163v1)['"]/i;
const P256_KEYGEN_CURVE_RE =
  /\b(?:generateKeyPair(?:Sync)?\s*\(\s*['"]ec['"][\s\S]{0,260}?|subtle\.generateKey\s*\(\s*\{[^}]{0,240}\bname\s*:\s*['"]EC(?:DSA|DH)['"][^}]{0,200}?)\bnamedCurve\s*:\s*['"](prime256v1|P-256|secp256r1)['"]/i;
const P256_STANDARD_MANDATED_CTX_RE = /\b(?:vapid[A-Za-z0-9_]*|webpush[A-Za-z0-9_]*|web-push|webauthn[A-Za-z0-9_]*|fido2?|es256|jwt[A-Za-z0-9_]*)\b/i;

function findWeakEnabledTlsCipher(code: string): { token: string; index: number } | null {
  TLS_CIPHERS_PROP_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = TLS_CIPHERS_PROP_RE.exec(code)) !== null) {
    const rawList = m[1] ?? '';
    for (const part of rawList.split(/[:\s,]+/)) {
      const trimmed = part.trim();
      if (!trimmed || trimmed.startsWith('!') || trimmed.startsWith('-')) continue;
      if (TLS_WEAK_CIPHER_TOKEN_RE.test(trimmed)) {
        return { token: trimmed, index: m.index };
      }
    }
  }
  return null;
}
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

function buildWorkspacePackageEntries(
  files: ReadonlyArray<{ relPath: string; readText: () => string | null }>,
  availablePaths: ReadonlyMap<string, unknown>
): Map<string, string> {
  const map = new Map<string, string>();
  for (const file of files) {
    const norm = normalizePosixPath(file.relPath);
    if (!/(?:^|\/)package\.json$/i.test(norm)) continue;
    const raw = file.readText();
    if (!raw) continue;
    try {
      const pkg = JSON.parse(raw) as {
        name?: unknown;
        main?: unknown;
        module?: unknown;
        exports?: unknown;
      };
      if (typeof pkg.name !== 'string' || !pkg.name.trim()) continue;
      const pkgDir = norm.includes('/') ? norm.slice(0, norm.lastIndexOf('/')) : '';
      const rawEntries: string[] = [];
      const ex = pkg.exports;
      if (typeof ex === 'string') rawEntries.push(ex);
      else if (ex && typeof ex === 'object') {
        const dot = (ex as Record<string, unknown>)['.'];
        if (typeof dot === 'string') rawEntries.push(dot);
        else if (dot && typeof dot === 'object') {
          for (const k of ['import', 'default', 'types', 'require']) {
            const v = (dot as Record<string, unknown>)[k];
            if (typeof v === 'string') rawEntries.push(v);
          }
        }
      }
      if (typeof pkg.module === 'string') rawEntries.push(pkg.module);
      if (typeof pkg.main === 'string') rawEntries.push(pkg.main);
      rawEntries.push('src/index.ts', 'src/index.js', 'index.ts', 'index.js');
      for (const entry of rawEntries) {
        const cleanEntry = entry.replace(/^\.\//, '');
        const cand = pkgDir ? `${pkgDir}/${cleanEntry}` : cleanEntry;
        if (availablePaths.has(cand)) {
          map.set(pkg.name.trim(), cand);
          break;
        }
        const noExt = cand.replace(/\.(?:ts|tsx|js|jsx|mjs|cjs)$/i, '');
        let matched: string | null = null;
        for (const ext of ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs']) {
          if (availablePaths.has(`${noExt}${ext}`)) {
            matched = `${noExt}${ext}`;
            break;
          }
        }
        if (matched) {
          map.set(pkg.name.trim(), matched);
          break;
        }
      }
    } catch {
      // Ignore malformed package.json
    }
  }
  return map;
}

function resolveImportTargetPath(
  fromRelPath: string,
  specifier: string,
  availablePaths: ReadonlyMap<string, unknown>,
  workspacePackageEntries?: ReadonlyMap<string, string>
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
    const wsExact = workspacePackageEntries?.get(spec);
    if (wsExact) return wsExact;
    // Fallback for workspace packages without package.json in synthetic fixtures (only matches if packages/<pkg>/... exists in repo)
    const scopedMatch = /^@[^/]+\/([^/]+)(?:\/(.+))?$/.exec(spec);
    if (scopedMatch?.[1]) {
      const pkgSlug = scopedMatch[1];
      const subPath = scopedMatch[2];
      if (subPath) {
        baseCandidates.push(`packages/${pkgSlug}/src/${subPath}`, `packages/${pkgSlug}/${subPath}`);
      } else {
        baseCandidates.push(`packages/${pkgSlug}/src/index`, `packages/${pkgSlug}/index`);
      }
    } else {
      return null; // External package specifier
    }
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
  availablePaths: ReadonlyMap<string, unknown>,
  workspacePackageEntries?: ReadonlyMap<string, string>
): { named: Map<string, { targetPath: string | null; importedLower: string }>; containers: Map<string, string | null> } {
  const named = new Map<string, { targetPath: string | null; importedLower: string }>();
  const containers = new Map<string, string | null>();

  const importRe =
    /\bimport\s+(?:type\s+)?(?:(\*\s+as\s+[a-zA-Z_$][a-zA-Z0-9_$]*)|(\{[^}]*\})|([a-zA-Z_$][a-zA-Z0-9_$]*)(?:\s*,\s*(\{[^}]*\}))?)\s+from\s+['"]([^'"]+)['"]/g;
  let m: RegExpExecArray | null;
  while ((m = importRe.exec(code)) !== null) {
    const spec = m[5]!;
    const targetPath = resolveImportTargetPath(fromRelPath, spec, availablePaths, workspacePackageEntries);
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
    const targetPath = resolveImportTargetPath(fromRelPath, m[2]!, availablePaths, workspacePackageEntries);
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
    containers.set(m[1]!, resolveImportTargetPath(fromRelPath, m[2]!, availablePaths, workspacePackageEntries));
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

const OBJECT_METHOD_HEAD_RE =
  /(?:^|[\n{,;])[ \t]*(?:(?:public|private|protected|static|readonly)[ \t]+)*(?:async[ \t]+)?([A-Za-z_$][\w$]*)[ \t]*(?::[ \t]*(?:async[ \t]*)?(?:function\b[^(\n]*)?)?\(/g;
const NON_METHOD_KEYWORDS = new Set([
  'if', 'for', 'while', 'switch', 'catch', 'function', 'return', 'await', 'typeof', 'new', 'super', 'with', 'do', 'else', 'yield', 'throw', 'case', 'void', 'delete', 'in', 'of'
]);

/**
 * Object-literal / class methods (`async handleWebhook(body, sig) { ... }`, `verify: async (b, s) => { ... }`)
 * that `extractFunctionBodies` does not see. Used so `Service.handleWebhook(body, sig)` member calls can be
 * resolved to a body that actually calls constructEvent().
 */
function extractObjectMethodBodies(code: string): Array<{ name: string; nameLower: string; body: string }> {
  const out: Array<{ name: string; nameLower: string; body: string }> = [];
  OBJECT_METHOD_HEAD_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = OBJECT_METHOD_HEAD_RE.exec(code)) !== null) {
    const name = m[1]!;
    if (NON_METHOD_KEYWORDS.has(name)) continue;
    const openParen = m.index + m[0].length - 1;
    const params = extractDelimitedWindow(code, openParen, '(', ')', 600);
    if (!params.endsWith(')')) continue;
    const tailStart = openParen + params.length;
    const afterParams = code.slice(tailStart, tailStart + 180);
    const blockTail = /^\s*(?::[^={;\n]{1,80})?\s*(?:=>\s*)?\{/.exec(afterParams);
    let body = '';
    if (blockTail) {
      const braceIdx = tailStart + blockTail[0].length - 1;
      body = extractDelimitedWindow(code, braceIdx, '{', '}', 8000);
    } else {
      const arrowTail = /^\s*(?::[^={;\n]{1,80})?\s*=>\s*/.exec(afterParams);
      if (arrowTail) {
        const exprStart = tailStart + arrowTail[0].length;
        const endSlice = code.slice(exprStart, Math.min(code.length, exprStart + 400));
        const endIdx = endSlice.search(/[,;\n}]/);
        body = endIdx >= 0 ? endSlice.slice(0, endIdx).trim() : endSlice.trim();
      }
    }
    if (body) out.push({ name, nameLower: name.toLowerCase(), body });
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
    // Merge ArcContext v2 resolved symbolEdges (tsconfig aliases, workspace packages, multi-hop barrels)
    // and reject any security-theater webhook-verifier stubs detected by ArcContext.
    const arcV2 = ctx.appContext as Partial<ArcContextGraphV2> | undefined;
    const theaterStubKeys = new Set<string>();
    for (const stub of arcV2?.securityTheaterStubs ?? []) {
      if (stub.claimedRole === 'webhook-verifier') {
        theaterStubKeys.add(`${normalizePosixPath(stub.filePath)}::${stub.fnName.toLowerCase()}`);
      }
    }

    const workspacePackageEntries = buildWorkspacePackageEntries(ctx.files, fileDefsByPath);
    // Track per-file factory bindings (`export const stripeOneOffProvider = createStripeOneOffProvider(...)`)
    // so member calls on factory-created providers trace through the real workspace import graph.
    const factoryBindingTargetByPath = new Map<string, Map<string, string>>();
    const ambiguousFnsByPath = new Map<string, Set<string>>();

    for (const { normPath, code } of parsedFiles) {
      const fns = extractFunctionBodies(code);
      const seenExact = new Set(fns.map((f) => `${f.nameLower}::${f.body}`));
      for (const om of extractObjectMethodBodies(code)) {
        const key = `${om.nameLower}::${om.body}`;
        if (!seenExact.has(key)) {
          fns.push(om);
          seenExact.add(key);
        }
      }
      bodiesByPath.set(normPath, fns);
      const edges = collectDelegatedImportEdges(code, normPath, fileDefsByPath, workspacePackageEntries);
      if (arcV2?.symbolEdges) {
        for (const se of arcV2.symbolEdges) {
          if (normalizePosixPath(se.fromFile) !== normPath || !se.targetFile) continue;
          const targetNorm = normalizePosixPath(se.targetFile);
          if (!fileDefsByPath.has(targetNorm)) continue;
          if (se.importedName === '*' || se.importedName === 'default') {
            if (!edges.containers.get(se.localName)) {
              edges.containers.set(se.localName, targetNorm);
            }
          } else {
            const localLower = se.localName.toLowerCase();
            if (!edges.named.get(localLower)?.targetPath) {
              edges.named.set(localLower, {
                targetPath: targetNorm,
                importedLower: se.importedName.toLowerCase()
              });
            }
          }
        }
      }
      importEdgesByPath.set(normPath, edges);

      const factoryBindings = new Map<string, string>();
      const factoryAssignRe =
        /\b(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=\n;]{1,80})?=\s*(?:await\s+)?([A-Za-z_$][\w$]*)\s*\(/g;
      let fm: RegExpExecArray | null;
      while ((fm = factoryAssignRe.exec(code)) !== null) {
        const varLower = fm[1]!.toLowerCase();
        const callee = fm[2]!;
        const calleeTarget =
          edges.named.get(callee.toLowerCase())?.targetPath ?? edges.containers.get(callee) ?? null;
        if (calleeTarget) {
          factoryBindings.set(varLower, calleeTarget);
        }
      }
      if (factoryBindings.size > 0) {
        factoryBindingTargetByPath.set(normPath, factoryBindings);
      }

      const directVerified = new Set<string>();
      const directUnverified = new Set<string>();
      for (const fn of fns) {
        if (theaterStubKeys.has(`${normPath}::${fn.nameLower}`)) {
          directUnverified.add(fn.nameLower);
          continue;
        }
        if (
          HAS_CONSTRUCT_EVENT_CALL_RE.test(fn.body) ||
          (HAS_CRYPTO_WEBHOOK_VERIFY_RE.test(fn.body) &&
            (HAS_HMAC_SIGNATURE_CONTEXT_RE.test(fn.body) || ANY_VERIFY_HELPER_NAME_RE.test(fn.name)))
        ) {
          directVerified.add(fn.nameLower);
        } else {
          directUnverified.add(fn.nameLower);
        }
      }
      const ambiguousHere = new Set<string>();
      for (const nameLower of directVerified) {
        if (directUnverified.has(nameLower)) {
          directVerified.delete(nameLower);
          ambiguousHere.add(nameLower);
        }
      }
      if (ambiguousHere.size > 0) {
        ambiguousFnsByPath.set(normPath, ambiguousHere);
      }
      if (directVerified.size > 0) {
        verifiedFnsByPath.set(normPath, directVerified);
      }
    }

    // Prune security-theater webhook-verifier stubs from fileDefsByPath verified sets
    // and rebuild repo-wide delegate lookup sets so pruned stubs never survive via fallback.
    if (theaterStubKeys.size > 0) {
      for (const [fp, defs] of fileDefsByPath.entries()) {
        for (const v of [...defs.verified]) {
          if (theaterStubKeys.has(`${fp}::${v}`)) {
            defs.verified.delete(v);
          }
        }
      }
      repoVerifiedDelegates.clear();
      repoUnverifiedDelegates.clear();
      for (const defs of fileDefsByPath.values()) {
        for (const v of defs.verified) repoVerifiedDelegates.add(v);
        for (const d of defs.defined) {
          if (!defs.verified.has(d)) repoUnverifiedDelegates.add(d);
        }
      }
    }

    // Resolves member calls (`BillingService.handleWebhook(body, sig)`, `stripeOneOffProvider.verifyWebhook(body, sig)`)
    // strictly through local definitions, imported modules, and workspace-package factory bindings (never an unanchored
    // repo-wide fallback that could let an external/unverified receiver inherit an unrelated verified method).
    const isVerifiedInFile = (targetPath: string, methodLower: string): boolean => {
      if (ambiguousFnsByPath.get(targetPath)?.has(methodLower)) return false;
      return Boolean(verifiedFnsByPath.get(targetPath)?.has(methodLower));
    };
    const callsVerifiedMember = (
      body: string,
      normPath: string,
      edges: ReturnType<typeof collectDelegatedImportEdges>
    ): boolean => {
      const localFns = bodiesByPath.get(normPath);
      const memberRe = /\b([A-Za-z_$][\w$]*)\s*(?:\?\.|\.)\s*([A-Za-z_$][\w$]*)\s*\(/g;
      let mm: RegExpExecArray | null;
      while ((mm = memberRe.exec(body)) !== null) {
        const objName = mm[1]!;
        const objLower = objName.toLowerCase();
        const methodLower = mm[2]!.toLowerCase();
        const hasImportedBinding = edges.containers.has(objName) || edges.named.has(objLower);
        if (hasImportedBinding) {
          const namedEdge = edges.named.get(objLower);
          const containerTarget = edges.containers.get(objName) ?? namedEdge?.targetPath ?? null;
          if (!containerTarget) continue; // External npm import — never assume verified
          if (isVerifiedInFile(containerTarget, methodLower)) return true;
          const exportedVar = namedEdge?.importedLower ?? objLower;
          const factoryTarget = factoryBindingTargetByPath.get(containerTarget)?.get(exportedVar) ?? null;
          if (factoryTarget && isVerifiedInFile(factoryTarget, methodLower)) return true;
          continue;
        }
        const localFactoryTarget = factoryBindingTargetByPath.get(normPath)?.get(objLower) ?? null;
        if (localFactoryTarget && isVerifiedInFile(localFactoryTarget, methodLower)) return true;
        if (localFns?.some((f) => f.nameLower === methodLower) && isVerifiedInFile(normPath, methodLower)) {
          return true;
        }
      }
      return false;
    };

    for (let hop = 0; hop < 3; hop++) {
      let changed = false;
      for (const { normPath } of parsedFiles) {
        const fns = bodiesByPath.get(normPath);
        const edges = importEdgesByPath.get(normPath);
        if (!fns || !edges) continue;
        let verifiedHere = verifiedFnsByPath.get(normPath);
        const ambiguousHere = ambiguousFnsByPath.get(normPath);
        for (const fn of fns) {
          if (verifiedHere?.has(fn.nameLower) || ambiguousHere?.has(fn.nameLower)) continue;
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
              if (!isVerifiedInFile(edge.targetPath, edge.importedLower)) continue;
              if (new RegExp(`\\b${localLower}\\s*\\(`, 'i').test(fn.body)) {
                delegates = true;
                break;
              }
            }
          }
          if (!delegates && callsVerifiedMember(fn.body, normPath, edges)) {
            delegates = true;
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
          const matchesTransitiveDelegate = Boolean(
            verifiedFnsByPath.get(edge.targetPath)?.has(edge.importedLower)
          );
          if (!matchesExplicitDelegate && !matchesTransitiveDelegate) continue;
          const aliasCallRe = new RegExp(`\\b${localLower.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*\\(`, 'i');
          if (aliasCallRe.test(code)) {
            delegatesSignatureVerify = true;
            break;
          }
        }
      }

      // Member calls into an imported service object (`BillingService.handleWebhook(body, sig)`) or a
      // workspace-package factory verifier (`stripeOneOffProvider.verifyWebhook(body, sig)`).
      if (!delegatesSignatureVerify && looksLikeStripeWebhook) {
        delegatesSignatureVerify = callsVerifiedMember(code, normPath, importEdges);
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

      // Disabled TLS verification (rejectUnauthorized, NODE_TLS_REJECT_UNAUTHORIZED, CWE-696 checkServerIdentity bypass, deprecated TLSv1/1.1)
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

      const csiBypassMatch = TLS_CHECKSERVERIDENTITY_BYPASS_RE.exec(code);
      if (csiBypassMatch) {
        findings.push({
          id: `tls-checkserveridentity-bypass-${file.relPath}`,
          auditorId: 'stripe-auth',
          bugClass: 'tls-verification-disabled',
          severity: 'P0',
          title: `TLS hostname verification bypassed via no-op checkServerIdentity in ${file.relPath}`,
          detail:
            'Overriding checkServerIdentity to return undefined/null silently disables TLS certificate hostname verification (CWE-696), enabling active MitM attacks with any valid CA-signed certificate.',
          evidence: csiBypassMatch[0].replace(/\s+/g, ' ').slice(0, 120),
          filePath: file.relPath,
          line: findLineNumber(text, csiBypassMatch.index),
          recommendation:
            'Remove the no-op checkServerIdentity override or delegate strictly to tls.checkServerIdentity(host, cert).'
        });
      }

      const deprecatedTlsMatch = TLS_DEPRECATED_VERSION_RE.exec(code);
      if (deprecatedTlsMatch) {
        findings.push({
          id: `tls-deprecated-version-${file.relPath}`,
          auditorId: 'stripe-auth',
          bugClass: 'tls-verification-disabled',
          severity: 'P0',
          title: `Deprecated TLS/SSL protocol version configured in ${file.relPath}`,
          detail:
            'Configuring SSLv3, TLSv1, or TLSv1.1 allows protocol downgrade attacks and violates modern TLS 1.3 security minimums.',
          evidence: deprecatedTlsMatch[0],
          filePath: file.relPath,
          line: findLineNumber(text, deprecatedTlsMatch.index),
          recommendation: "Set minVersion: 'TLSv1.3' (or at minimum 'TLSv1.2' with AEAD-only ciphers) and remove legacy secureProtocol methods."
        });
      } else if (/\bminVersion\s*:\s*['"]TLSv1\.2['"]/.test(code)) {
        const weakCipher = findWeakEnabledTlsCipher(code);
        if (weakCipher) {
          findings.push({
            id: `tls-weak-cipher-${file.relPath}`,
            auditorId: 'stripe-auth',
            bugClass: 'tls-verification-disabled',
            severity: 'P1',
            title: `TLS 1.2 configuration permits weak/legacy cipher (${weakCipher.token}) in ${file.relPath}`,
            detail:
              'Pairing TLSv1.2 with legacy ciphers (RC4, 3DES, DES, EXPORT, NULL, MD5) weakens transport confidentiality below modern TLS 1.3 baselines.',
            evidence: weakCipher.token,
            filePath: file.relPath,
            line: findLineNumber(text, weakCipher.index),
            recommendation: "Upgrade to minVersion: 'TLSv1.3' or restrict ciphers strictly to ECDHE + AES-GCM / ChaCha20-Poly1305."
          });
        }
      }

      const importsNodeForge = NODE_FORGE_IMPORT_RE.test(code);
      // GHSA CWE-436: node-forge PEM parser disagreement
      const forgePemMatch =
        NODE_FORGE_PEM_PARSE_RE.exec(code) ??
        (importsNodeForge ? NODE_FORGE_PEM_PARSE_ESM_RE.exec(code) : null);
      if (forgePemMatch && !NODE_FORGE_PEM_GUARD_RE.test(code)) {
        findings.push({
          id: `tls-forge-pem-disagreement-${file.relPath}`,
          auditorId: 'stripe-auth',
          bugClass: 'tls-verification-disabled',
          severity: 'P1',
          title: `Unvalidated node-forge PEM parsing vulnerable to parser disagreement (CWE-436) in ${file.relPath}`,
          detail:
            'node-forge PEM decoders can accept trailing/multiple PEM blocks or malformed encapsulation boundaries differently from OpenSSL/Node crypto, enabling signature and certificate trust-chain confusion (CWE-436).',
          evidence: forgePemMatch[0],
          filePath: file.relPath,
          line: findLineNumber(text, forgePemMatch.index),
          recommendation:
            'Prefer native node:crypto X509Certificate / createPublicKey for PEM parsing, or enforce strict single-block PEM boundary validation before calling node-forge.'
        });
      }

      // GHSA CWE-1287: node-forge ASN.1 / PKCS#12 type confusion
      const forgeAsn1Match =
        NODE_FORGE_ASN1_PARSE_RE.exec(code) ??
        (importsNodeForge ? NODE_FORGE_ASN1_PARSE_ESM_RE.exec(code) : null);
      if (forgeAsn1Match && !NODE_FORGE_ASN1_GUARD_RE.test(code)) {
        findings.push({
          id: `tls-forge-asn1-type-confusion-${file.relPath}`,
          auditorId: 'stripe-auth',
          bugClass: 'tls-verification-disabled',
          severity: 'P1',
          title: `Unvalidated node-forge ASN.1/PKCS#12 decoding vulnerable to type confusion (CWE-1287) in ${file.relPath}`,
          detail:
            'Decoding untrusted DER/ASN.1 or PKCS#12 structures with node-forge without strict schema validation (forge.asn1.validate) risks X.509/PKCS#12 type-confusion bypasses (CWE-1287).',
          evidence: forgeAsn1Match[0],
          filePath: file.relPath,
          line: findLineNumber(text, forgeAsn1Match.index),
          recommendation:
            'Validate decoded ASN.1 structures against an explicit strict schema via forge.asn1.validate() or migrate to native node:crypto X509Certificate.'
        });
      }

      // Signal 61: Modern crypto minimums (flag DSA, RSA < 3072, weak EC curves)
      const dsaMatch = DSA_KEYGEN_OR_SIGN_RE.exec(code);
      if (dsaMatch) {
        findings.push({
          id: `crypto-deprecated-dsa-${file.relPath}`,
          auditorId: 'stripe-auth',
          bugClass: 'insecure-auth-config',
          severity: 'P1',
          title: `Deprecated DSA cryptographic algorithm used in ${file.relPath}`,
          detail:
            'DSA is deprecated under modern cryptographic standards (FIPS 186-5 / NIST SP 800-131A) and vulnerable to catastrophic nonce-reuse key recovery.',
          evidence: dsaMatch[0],
          filePath: file.relPath,
          line: findLineNumber(text, dsaMatch.index),
          recommendation: 'Replace DSA with Ed25519, ECDSA (P-384+), or RSA-3072+.'
        });
      }

      RSA_KEYGEN_MODULUS_RE.lastIndex = 0;
      let rsaMatch: RegExpExecArray | null;
      while ((rsaMatch = RSA_KEYGEN_MODULUS_RE.exec(code)) !== null) {
        const bits = Number.parseInt(rsaMatch[1] ?? rsaMatch[2] ?? rsaMatch[3] ?? '0', 10);
        if (bits > 0 && bits < 3072) {
          findings.push({
            id: `crypto-weak-rsa-modulus-${file.relPath}`,
            auditorId: 'stripe-auth',
            bugClass: 'insecure-auth-config',
            severity: bits < 2048 ? 'P0' : 'P1',
            title: `RSA key size (${bits}-bit) below modern 3072-bit minimum in ${file.relPath}`,
            detail:
              bits < 2048
                ? `Generating ${bits}-bit RSA keys is cryptographically broken and factorable.`
                : `Generating ${bits}-bit RSA keys falls below the modern 3072-bit security floor for long-lived keys.`,
            evidence: rsaMatch[0].replace(/\s+/g, ' ').slice(0, 120),
            filePath: file.relPath,
            line: findLineNumber(text, rsaMatch.index),
            recommendation: 'Use modulusLength: 3072 (or 4096) for RSA keys, or migrate to Ed25519 / ECDSA P-384.'
          });
          break;
        }
      }

      const weakEcMatch = WEAK_EC_CURVE_RE.exec(code);
      if (weakEcMatch) {
        findings.push({
          id: `crypto-weak-ec-curve-${file.relPath}`,
          auditorId: 'stripe-auth',
          bugClass: 'insecure-auth-config',
          severity: 'P0',
          title: `Weak elliptic curve (${weakEcMatch[1]}) configured in ${file.relPath}`,
          detail:
            `Elliptic curve ${weakEcMatch[1]} provides insufficient security strength under modern cryptographic baselines.`,
          evidence: weakEcMatch[0],
          filePath: file.relPath,
          line: findLineNumber(text, weakEcMatch.index),
          recommendation: 'Upgrade to secp384r1 (P-384), secp521r1 (P-521), or Ed25519.'
        });
      } else {
        const p256Match = P256_KEYGEN_CURVE_RE.exec(code);
        if (p256Match && !P256_STANDARD_MANDATED_CTX_RE.test(code)) {
          findings.push({
            id: `crypto-ec-below-p384-${file.relPath}`,
            auditorId: 'stripe-auth',
            bugClass: 'insecure-auth-config',
            severity: 'P2',
            title: `Long-lived EC key uses ${p256Match[1]} below P-384+ recommendation in ${file.relPath}`,
            detail:
              'For newly generated long-lived EC keys outside protocols that mandate P-256 (VAPID/WebAuthn/ES256), P-384 (secp384r1) or Ed25519 provides stronger future-proof margin.',
            evidence: p256Match[0].replace(/\s+/g, ' ').slice(0, 120),
            filePath: file.relPath,
            line: findLineNumber(text, p256Match.index),
            recommendation: "Upgrade namedCurve to 'secp384r1' (P-384) or use Ed25519 unless the target protocol mandates P-256."
          });
        }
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
