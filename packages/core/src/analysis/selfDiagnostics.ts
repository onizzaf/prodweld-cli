/**
 * Shared, strictly zero-node:* advisory self-diagnostics engine.
 * Safe for Node CLI, browser bundles, and Cloudflare Workers (explicit P7 allowlist).
 *
 * Flags potential false-positive noise or surface contradictions without ever
 * hiding findings, downgrading severities, or altering audit scores/grades.
 */

import type {
  AuditFinding,
  CompoundExploitChain,
  SelfDiagnosticWarning
} from '../types.js';
import type { SurfaceProfile } from './surfaceSignals.js';

export const DEFAULT_SINGLE_RULE_FLOOD_THRESHOLD = 25;

const PAYMENT_BUG_CLASS_RE =
  /^stripe-|^billing-|unverified-stripe-webhook|webhook-signature|webhook-missing-idempotency|webhook-parsed-json-before-verify|webhook-replay-timestamp-unguarded|webhook-zero-trust-bypass-undocumented|payment-status|client-trusted-price|client-controlled-price-amount|checkout-price|csp-blocks-payment-checkout|live-checkout-or-pricing-funnel-broken/i;

// Legacy auditor IDs retained strictly for backward-compatible saved reports;
// live `stripe-auth` and `payment-readiness` findings are matched by PAYMENT_BUG_CLASS_RE
// so non-payment rules (`tls-verification-disabled`, `insecure-auth-config`, legal/embed rules)
// are never misclassified as payment surface contradictions.
const LEGACY_PAYMENT_AUDITOR_IDS = new Set([
  'billing-payments',
  'billing-webhook-replay'
]);

const SESSION_BUG_CLASS_RE =
  /^jwt-|^session-|^oauth-|^cookie-session|csrf-session|client-token-localstorage|insecure-auth-config|mcp-oauth-token-passthrough/i;

export function isPaymentSurfaceFinding(
  finding: Pick<AuditFinding, 'auditorId' | 'bugClass'>
): boolean {
  return (
    PAYMENT_BUG_CLASS_RE.test(finding.bugClass) ||
    LEGACY_PAYMENT_AUDITOR_IDS.has(finding.auditorId)
  );
}

export function isSessionSurfaceFinding(
  finding: Pick<AuditFinding, 'bugClass'>
): boolean {
  return SESSION_BUG_CLASS_RE.test(finding.bugClass);
}

export interface EvaluateSelfDiagnosticsInput {
  findings: readonly AuditFinding[];
  compoundChains?: readonly CompoundExploitChain[];
  surfaceProfile?: SurfaceProfile;
  floodThreshold?: number;
}

export function evaluateSelfDiagnostics(
  input: EvaluateSelfDiagnosticsInput
): SelfDiagnosticWarning[] {
  const { findings, compoundChains = [], surfaceProfile } = input;
  const floodThreshold =
    typeof input.floodThreshold === 'number' && input.floodThreshold > 0
      ? Math.floor(input.floodThreshold)
      : DEFAULT_SINGLE_RULE_FLOOD_THRESHOLD;

  const warnings: SelfDiagnosticWarning[] = [];
  const seenRuleSurface = new Set<string>();

  const pushSurfaceContradiction = (warning: SelfDiagnosticWarning): void => {
    const key = `${warning.ruleId}::${warning.surfaceSignal ?? ''}`;
    if (seenRuleSurface.has(key)) return;
    seenRuleSurface.add(key);
    warnings.push(warning);
  };

  // 1. Payment surface contradiction (surfaceProfile.payments === 'none')
  if (surfaceProfile?.payments === 'none') {
    for (const chain of compoundChains) {
      const isBillingChain =
        chain.chainType === 'billing-fraud-fusion' ||
        chain.id === 'billing-fraud-fusion' ||
        /billing\s+fraud/i.test(chain.title);
      if (isBillingChain) {
        pushSurfaceContradiction({
          code: 'surface-contradiction',
          severity: 'advisory',
          ruleId: 'billing-fraud-fusion',
          surfaceSignal: 'payments=none',
          message: `Billing fraud chain "${chain.title}" fired, but no payment or checkout surface was detected in this target.`,
          guidance:
            'Review the matched findings to verify whether payment logic lives outside scanned files or if this chain is out of context.'
        });
      }
    }

    for (const f of findings) {
      if (f.severity !== 'P0') continue;
      if (isPaymentSurfaceFinding(f)) {
        pushSurfaceContradiction({
          code: 'surface-contradiction',
          severity: 'advisory',
          ruleId: f.bugClass,
          surfaceSignal: 'payments=none',
          message: `Critical payment finding "${f.bugClass}" fired, but no payment or checkout surface was detected in this target.`,
          guidance:
            'Double-check the cited file/line before acting; payment libraries or hosted checkout links were not detected.'
        });
      }
    }
  }

  // 2. Auth-session surface contradiction (surfaceProfile.authSession === false)
  // Intentionally excludes unauthenticated-admin-route, missing-auth-middleware, and idor-*
  // because an API route lacking auth IS valid when no auth library is installed.
  if (surfaceProfile?.authSession === false) {
    for (const chain of compoundChains) {
      const isSessionChain =
        chain.chainType === 'session-takeover-fusion' ||
        chain.id === 'session-takeover-fusion';
      if (isSessionChain) {
        pushSurfaceContradiction({
          code: 'surface-contradiction',
          severity: 'advisory',
          ruleId: 'session-takeover-fusion',
          surfaceSignal: 'authSession=false',
          message: `Session takeover chain "${chain.title}" fired, but no auth or session surface was detected in this target.`,
          guidance:
            'Confirm whether custom auth/session handling exists outside standard patterns or if this chain is out of context.'
        });
      }
    }

    for (const f of findings) {
      if (f.severity !== 'P0') continue;
      if (isSessionSurfaceFinding(f)) {
        pushSurfaceContradiction({
          code: 'surface-contradiction',
          severity: 'advisory',
          ruleId: f.bugClass,
          surfaceSignal: 'authSession=false',
          message: `Critical session/token finding "${f.bugClass}" fired, but no auth or session surface was detected in this target.`,
          guidance:
            'Verify whether this target actually issues or validates JWT/OAuth/session tokens before acting.'
        });
      }
    }
  }

  // 3. Single-rule flood (>= floodThreshold hits for one bugClass)
  const countsByBugClass = new Map<string, number>();
  for (const f of findings) {
    countsByBugClass.set(f.bugClass, (countsByBugClass.get(f.bugClass) ?? 0) + 1);
  }
  for (const [bugClass, count] of countsByBugClass.entries()) {
    if (count >= floodThreshold) {
      warnings.push({
        code: 'single-rule-flood',
        severity: 'advisory',
        ruleId: bugClass,
        findingCount: count,
        message: `Rule "${bugClass}" produced ${count} findings in this scan (threshold: ${floodThreshold}).`,
        guidance:
          'Check a sample of hits first — if the pattern is noisy or intentional for this repo, add a scoped exception with suppress.'
      });
    }
  }

  warnings.sort((a, b) => {
    if (a.code !== b.code) {
      return a.code === 'surface-contradiction' ? -1 : 1;
    }
    const countDiff = (b.findingCount ?? 0) - (a.findingCount ?? 0);
    if (countDiff !== 0) return countDiff;
    return a.ruleId.localeCompare(b.ruleId);
  });

  return warnings;
}
