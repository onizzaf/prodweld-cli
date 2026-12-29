import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';

const TLS_DISABLE_RE = new RegExp(`(?:NODE_TLS_REJECT_UNAUTHORIZED\\s*[:=]\\s*['"]?0|rejectUnauthorized\\s*:\\s*false)`);
const JWT_FALLBACK_RE = new RegExp(`jwt\\.sign\\([^\\n]{0,120}(?:\\|\\|\\s*['"][^'"]+['"]|,\\s*['"](?:secret|dev-secret|changeme|test)['"])`, 'i');

const STRIPE_CREATE_RE = /\bstripe\.(?:checkout\.sessions|paymentIntents)\.create\s*\(/g;
const CLIENT_AMOUNT_RE =
  /\b(?:unit_amount|amount)\s*:\s*[^,\n}]*\b(?:req\.body|body\.|params\.|query\.|input\.)/;
const CLIENT_PRICE_RE =
  /\bprice\s*:\s*[^,\n}]*\b(?:req\.body|body\.|query\.)/;
const SERVER_PRICE_ALLOWLIST_RE =
  /\b(?:PRICE_MAP|PLAN_PRICES|ALLOWED_PRICES|STRIPE_PRICE_ID)\b/;

const BILLING_EVENT_RE = /\b(?:checkout\.session\.completed|invoice\.paid|customer\.subscription\.)/i;
const DB_WRITE_RE =
  /\.(?:create|update|insert|increment|upsert)\s*\(|\bINSERT\s+INTO\b|\bUPDATE\s+[a-zA-Z0-9_."]+\s+SET\b/i;
const IDEMPOTENCY_RE =
  /\b(?:event\.id|evt\.id|stripeEventId|stripe_event_id|processedEvents|processed_events|idempotency|webhookEvents|webhook_events)\b/i;

const CONSTRUCT_EVENT_RE = /\bconstructEvent\s*\(/g;
const PARSED_JSON_VAR_RE =
  /\b(?:const|let|var)\s+([a-zA-Z_$][a-zA-Z0-9_$]*)\s*=\s*await\s+(?:req|request)\.json\s*\(/g;
const RAW_BODY_HINT_RE = /\b(?:req\.text\s*\(|request\.text\s*\(|express\.raw|Buffer\.|rawBody)/;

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
    'webhook-parsed-json-before-verify'
  ],
  run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    for (const file of ctx.files) {
      checksEvaluated++;
      const lower = file.relPath.toLowerCase();
      if (!/\.(?:ts|tsx|js|jsx|mjs|cjs)$/.test(lower)) continue;
      if (lower.endsWith('.test.ts') || lower.endsWith('.spec.ts') || lower.endsWith('.auditor.ts')) continue;

      const text = file.readText();
      if (!text) continue;

      // Stripe webhook verification check
      const looksLikeStripeWebhook =
        lower.includes('webhook') &&
        (text.includes('stripe-signature') || /stripe/i.test(lower) || /checkout\.session\.completed/i.test(text));
      if (looksLikeStripeWebhook && !text.includes('constructEvent')) {
        findings.push({
          id: `stripe-webhook-unverified-${file.relPath}`,
          auditorId: 'stripe-auth',
          bugClass: 'unverified-stripe-webhook',
          severity: 'P0',
          title: `Unverified Stripe webhook handler: ${file.relPath}`,
          detail: 'Webhook endpoint processes Stripe events without calling stripe.webhooks.constructEvent() to verify cryptographic signatures.',
          evidence: `No constructEvent() call in ${file.relPath}`,
          filePath: file.relPath,
          recommendation: 'Read the raw request body and validate the Stripe-Signature header using stripe.webhooks.constructEvent().'
        });
      }

      // Webhook parsed JSON passed to constructEvent()
      if (text.includes('constructEvent')) {
        const parsedVars = new Set<string>();
        PARSED_JSON_VAR_RE.lastIndex = 0;
        let pm: RegExpExecArray | null;
        while ((pm = PARSED_JSON_VAR_RE.exec(text)) !== null) {
          if (pm[1]) parsedVars.add(pm[1]);
        }

        CONSTRUCT_EVENT_RE.lastIndex = 0;
        let cm: RegExpExecArray | null;
        while ((cm = CONSTRUCT_EVENT_RE.exec(text)) !== null) {
          if (isCommentLine(text, cm.index)) continue;
          const openIdx = cm.index + cm[0].length - 1;
          const win = extractCallWindow(text, openIdx, 400);
          const inner = win.slice(1, win.endsWith(')') ? -1 : undefined).trim();
          const firstArg = inner.split(',')[0]?.trim() ?? '';

          const directReqBody =
            /\bJSON\.stringify\s*\(\s*(?:req|request)\.body\b|\b(?:req|request)\.body\b/.test(firstArg) &&
            !/\brawBody\b/.test(firstArg);
          const parsedVarPassed = parsedVars.has(firstArg) && !RAW_BODY_HINT_RE.test(text);

          if (directReqBody || parsedVarPassed) {
            findings.push({
              id: `webhook-parsed-json-before-verify-${file.relPath}`,
              auditorId: 'stripe-auth',
              bugClass: 'webhook-parsed-json-before-verify',
              severity: 'P0',
              title: `Parsed JSON body passed to Stripe constructEvent() in ${file.relPath}`,
              detail:
                'Stripe webhook signature verification requires the exact raw byte payload; passing parsed req.body or JSON.stringify(req.body) breaks verification or creates spoofing risk.',
              evidence: `constructEvent(${firstArg}, ...)`.slice(0, 120),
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
      if (looksLikeStripeWebhook && BILLING_EVENT_RE.test(text) && DB_WRITE_RE.test(text) && !IDEMPOTENCY_RE.test(text)) {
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
          recommendation:
            'Persist event.id with a UNIQUE constraint (processed_events table) inside the same transaction before fulfilling the event.'
        });
      }

      // Client-controlled Stripe price / amount
      if (!SERVER_PRICE_ALLOWLIST_RE.test(text)) {
        STRIPE_CREATE_RE.lastIndex = 0;
        let sm: RegExpExecArray | null;
        while ((sm = STRIPE_CREATE_RE.exec(text)) !== null) {
          if (isCommentLine(text, sm.index)) continue;
          const openIdx = sm.index + sm[0].length - 1;
          const win = extractCallWindow(text, openIdx, 1200);
          const amountHit = CLIENT_AMOUNT_RE.exec(win) ?? CLIENT_PRICE_RE.exec(win);
          if (amountHit) {
            findings.push({
              id: `client-controlled-price-amount-${file.relPath}`,
              auditorId: 'stripe-auth',
              bugClass: 'client-controlled-price-amount',
              severity: 'P0',
              title: `Client-controlled Stripe price or amount in ${file.relPath}`,
              detail:
                'Passing caller-supplied amount, unit_amount, or price ID directly into Stripe checkout/payment creation lets attackers pay $0.01 or select unintended SKUs.',
              evidence: amountHit[0].trim().slice(0, 120),
              filePath: file.relPath,
              line: findLineNumber(text, sm.index),
              recommendation:
                'Map plan keys to server-side Stripe Price IDs (e.g. PRICE_MAP / PLAN_PRICES) or compute amounts strictly on the server from database records.'
            });
            break;
          }
        }
      }

      // Disabled TLS verification
      const tlsMatch = TLS_DISABLE_RE.exec(text);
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
          recommendation: 'Remove rejectUnauthorized: false and NODE_TLS_REJECT_UNAUTHORIZED=0.'
        });
      }

      // Weak JWT fallback secret
      const jwtMatch = JWT_FALLBACK_RE.exec(text);
      if (jwtMatch) {
        findings.push({
          id: `jwt-fallback-${file.relPath}`,
          auditorId: 'stripe-auth',
          bugClass: 'insecure-auth-config',
          severity: 'P0',
          title: `Hardcoded or fallback JWT signing secret in ${file.relPath}`,
          detail: 'Fallback JWT secrets allow attackers to forge valid authentication tokens whenever the env variable is missing.',
          evidence: jwtMatch[0].slice(0, 90),
          filePath: file.relPath,
          recommendation: 'Fail fast at startup if JWT_SECRET is missing instead of falling back to a literal string.'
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
