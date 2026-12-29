import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import {
  extractDelimitedWindow,
  extractEnclosingScope,
  findLineNumber,
  splitTopLevelArgs,
  stripJsCommentsPreserveLines
} from './lexingHelpers.js';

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
const INBOUND_SIG_CTX_RE =
  /\b(?:signature|stripe-signature|x-hub-signature|svix-signature|webhook-signature|webhookSecret|verifyWebhook)\b/i;
const REPLAY_TIMESTAMP_GUARD_RE =
  /\b(?:timestamp|webhookTimestamp|svix-timestamp|x-webhook-timestamp|tolerance|maxAge|replayWindow|Date\.now|Math\.abs)\b|[`'"]t=/i;

// 2. Async payment status check on checkout fulfillment
const CHECKOUT_FULFILL_EVENT_RE =
  /\bcheckout\.session\.completed\b|\bstripe\.checkout\.sessions\.retrieve\s*\(/g;
const DB_WRITE_RE =
  /\.(?:create|update|insert|increment|upsert)\s*\(|\bINSERT\s+INTO\b|\bUPDATE\s+[a-zA-Z0-9_."]+\s+SET\b/i;
const FULFILL_CALL_RE =
  /\b(?:grantAccess|activateSubscription|activatePlan|upgradeUser|creditAccount|fulfillOrder|provisionLicense)\s*\(/i;
const PAYMENT_STATUS_CHECK_RE = /\bpayment_status\b/i;

// 3. Subscription lifecycle gap (grants without cancellation / failure handling)
const SUB_GRANT_EVENT_RE =
  /\b(?:checkout\.session\.completed|customer\.subscription\.created|invoice\.paid|invoice\.payment_succeeded)\b/g;
const SUB_STATE_MUTATION_RE =
  /\b(?:subscription|stripeSubscriptionId|stripe_subscription_id|plan|tier|isPro|isSubscribed|entitlement|credits|seats)\b/i;
const SUB_REVOCATION_EVENT_RE =
  /\b(?:customer\.subscription\.deleted|customer\.subscription\.updated|customer\.subscription\.paused|invoice\.payment_failed|charge\.refunded|charge\.dispute\.created)\b/;

// 4. Billing portal / subscription cancel / refund IDOR
const BILLING_ACCOUNT_MUTATION_RE =
  /(?:\.billingPortal\.sessions\.create|\b(?:[\w$]*stripe[\w$]*|s|client)\.(?:subscriptions\.(?:cancel|update|del)|refunds\.create))\s*\(/gi;
const CALLER_BILLING_ID_RE =
  /\b(?:req\.body|req\.params|req\.query|body|params|query|input)\.(?:customer|customerId|stripeCustomerId|stripe_customer_id|subscription|subscriptionId|stripeSubscriptionId|stripe_subscription_id|payment_intent|paymentIntentId|charge|chargeId|id)\b/;
const DESTRUCTURED_CALLER_RE =
  /\b(?:const|let|var)\s*\{([^}]+)\}\s*=\s*(?:await\s+(?:req|request)\.json\s*\(\s*\)|(?:req|request)\.(?:body|params|query)\b|body\b|params\b|query\b|input\b)/g;
const BILLING_OWNER_GUARD_RE =
  /\b(?:verifyOwnership|assertOwnership|checkOwnership)\b|\b(?:user|account|org|organization|tenant|member|profile|record|dbUser|currentUser|session\.user)\.(?:stripeCustomerId|stripe_customer_id|stripeSubscriptionId|stripe_subscription_id|customerId)\b|\bwhere\s*:\s*\{[^}]*\b(?:userId|user_id|ownerId|owner_id)\b|\beq\s*\([^)]*user/i;
const SIMPLE_IDENT_RE = /^[a-zA-Z_$][a-zA-Z0-9_$]*$/;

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

export const auditor: ProdWeldRepoAuditor = {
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
    let cfAccessFile: string | null = null;
    const machineCallbackFiles: Array<{ normPath: string; line: number }> = [];
    let hasDocumentedZeroTrustBypass = false;

    for (const file of ctx.files) {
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
      const code = stripJsCommentsPreserveLines(text);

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

      CONSTRUCT_EVENT_RE.lastIndex = 0;
      let cm: RegExpExecArray | null;
      while ((cm = CONSTRUCT_EVENT_RE.exec(code)) !== null) {
        const openIdx = cm.index + cm[0].length - 1;
        const win = extractDelimitedWindow(code, openIdx, '(', ')', 400);
        const args = splitTopLevelArgs(win);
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

      // 2. Stripe checkout fulfillment without payment_status check
      CHECKOUT_FULFILL_EVENT_RE.lastIndex = 0;
      const checkoutMatch = CHECKOUT_FULFILL_EVENT_RE.exec(code);
      if (
        checkoutMatch &&
        (DB_WRITE_RE.test(code) || FULFILL_CALL_RE.test(code)) &&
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

      // 3. Stripe subscription grant webhook missing cancellation/failure revocation sync (repo-wide check)
      SUB_GRANT_EVENT_RE.lastIndex = 0;
      const subGrantMatch = SUB_GRANT_EVENT_RE.exec(code);
      if (
        subGrantMatch &&
        SUB_STATE_MUTATION_RE.test(code) &&
        (DB_WRITE_RE.test(code) || FULFILL_CALL_RE.test(code)) &&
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
        const callerIdHit = CALLER_BILLING_ID_RE.exec(win)?.[0] ?? findDestructuredCallerBillingVar(scope, win);
        if (callerIdHit && !BILLING_OWNER_GUARD_RE.test(scope)) {
          findings.push({
            id: `stripe-billing-portal-or-cancel-idor-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: 'stripe-billing-portal-or-cancel-idor',
            severity: 'P0',
            title: `Caller-controlled Stripe customer/subscription ID (billing IDOR) in ${normPath}`,
            detail:
              'Passing a client-supplied customer, subscription, or payment intent ID directly into Stripe billing portal, cancellation, or refund APIs lets attackers manage or cancel other customers’ subscriptions.',
            evidence: `${bm[0]}${callerIdHit}...)`.slice(0, 120),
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
