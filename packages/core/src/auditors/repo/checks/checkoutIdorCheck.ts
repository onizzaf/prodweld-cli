import type { AuditFinding, ProdWeldRepoAuditor } from '../../../types.js';
import { getProductionFiles } from '../../../runner/posixPathUtils.js';
import { findLineNumber, getStrippedCode } from '../lexingHelpers.js';

const SOURCE_FILE_RE = /\.(?:[cm]?[jt]sx?)$/i;
const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|dist|build|out|\.next|coverage|fixtures|__tests__|tests?|docs|launch-kit|scripts)\/|\.(?:test|spec|d|stor(?:y|ies))\.[cm]?[jt]sx?$|\.auditor\.[cm]?[jt]sx?$/i;

const BILLING_ROUTE_PATH_RE =
  /(?:^|\/)(?:api|routes|server|functions|actions)\/.*(?:checkout|billing|subscribe|subscription|stripe|payment|plan)/i;
const WEBHOOK_PATH_RE = /(?:^|\/|[-_])webhooks?(?:\/|\.|$)/i;

const CALLER_BILLING_ID_RE =
  /(?:(?:req|request)\.(?:body|params|query)\.(?:planId|priceId|customerId|subscriptionId|accountId|orgId|organizationId|teamId|workspaceId)|\bconst\s*\{[^}]{0,180}\b(?:planId|priceId|customerId|subscriptionId|accountId|orgId|organizationId|teamId|workspaceId)\b[^}]{0,180}\}\s*=\s*(?:await\s+(?:req|request)\.json\s*\(\s*\)|(?:req|request)\.(?:body|params|query)))/;

const BILLING_ACTION_RE =
  /\b(?:checkout\.sessions\.create|subscriptions\.(?:create|update|cancel)|billingPortal\.sessions\.create|customers\.(?:retrieve|update))\s*\(/;

const BILLING_OWNERSHIP_OR_AUTH_RE =
  /\b(?:getServerSession|getSession|getUser|requireAuth|requireSession|requireUser|verifySession|verifyJwt|authenticateRequest|withAuth|auth\s*\(\s*\)|session\.user|ctx\.session|ctx\.user|owner_id|ownerId|user_id|userId|verifyOwnership|assertOwner|checkMembership|isMember|membership|ALLOWED_PLANS|PLAN_CATALOG|PRICE_ALLOWLIST)\b/;

export const checkoutIdorChecks: ProdWeldRepoAuditor = {
  id: 'tier1-checkout-idor',
  scope: 'repo',
  tier: 'fast',
  displayName: 'Checkout & Billing Ownership Guard',
  description: 'Detects checkout and billing routes using caller-supplied plan/customer/subscription IDs without auth or ownership checks.',
  bugClasses: ['checkout-plan-idor'],
  async run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (!SOURCE_FILE_RE.test(normPath) || SKIP_PATH_RE.test(normPath)) continue;
      if (!BILLING_ROUTE_PATH_RE.test(normPath) || WEBHOOK_PATH_RE.test(normPath)) continue;

      checksEvaluated++;
      const text = file.readText();
      if (!text) continue;
      const clean = getStrippedCode(file);
      const idMatch = CALLER_BILLING_ID_RE.exec(clean);
      if (!idMatch) continue;
      const actionMatch = BILLING_ACTION_RE.exec(clean);
      if (!actionMatch) continue;
      if (BILLING_OWNERSHIP_OR_AUTH_RE.test(clean)) continue;

      const line = findLineNumber(text, actionMatch.index);
      findings.push({
        id: `checkout-plan-idor-${normPath}-${line}`,
        auditorId: 'api-abuse-cors',
        bugClass: 'checkout-plan-idor',
        severity: 'P0',
        title: `Checkout/billing route trusts caller-supplied ID without ownership check in ${normPath}`,
        detail:
          'Billing or checkout route passes a caller-supplied plan, customer, subscription, or organization ID into a billing API call without verifying the authenticated user owns that tenant/customer or validating against a server-side plan catalog.',
        evidence: `${idMatch[0].replace(/\s+/g, ' ').slice(0, 70)} -> ${actionMatch[0].slice(0, 50)}`,
        filePath: normPath,
        line,
        recommendation:
          'Authenticate the caller session, verify tenant/customer ownership against session.userId in the database, and map planId through a server-side allowlist before invoking Stripe.'
      });
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    return {
      status: hasFail ? 'FAIL' : 'PASS',
      checksEvaluated: Math.max(checksEvaluated, 1),
      findings
    };
  }
};
