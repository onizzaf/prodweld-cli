/**
 * Shared, strictly zero-node:* Surface Profile derivation engine.
 * Safe for Node CLI, browser bundles, and Cloudflare Workers (explicit P7 allowlist).
 *
 * Determines whether payments, auth/sessions, cookies/trackers, or PII exist so
 * Compliance Scoping (PCI DSS v4.0.1 SAQ A Rev 1 / FAQ 1588, Privacy/Cookie, GDPR)
 * emits NOT_APPLICABLE instead of fake failures.
 */

import type { AppContextGraph, TargetCapabilities } from '../types.js';
import type { RuntimeStackSignal } from './edgeFingerprint.js';

export type PaymentSurfaceMode =
  | 'none'
  | 'hosted-redirect'
  | 'embedded-elements'
  | 'direct-card-form';

export interface SurfaceProfile {
  source: 'repo' | 'url' | 'hybrid' | 'edge';
  payments: PaymentSurfaceMode;
  paymentEvidence: string[];
  authSession: boolean;
  authEvidence: string[];
  cookiesTracking: boolean;
  cookiesTrackingEvidence: string[];
  piiData: boolean;
  piiEvidence: string[];
}

export interface DomSurfaceSignals {
  hasDirectCardInputs?: boolean;
  hasEmbeddedPaymentWidgets?: boolean;
  hasHostedPaymentLinks?: boolean;
  hasPasswordInput?: boolean;
  hasPiiFormInputs?: boolean;
  hasConsentBanner?: boolean;
  runtimeStackSignals?: RuntimeStackSignal[];
}

export interface RepoFileLike {
  relPath: string;
  readText: () => string;
}

export interface DeriveSurfaceProfileInput {
  source: SurfaceProfile['source'];
  /** Full unfiltered ArcContext graph (NEVER filtered by --base-ref/--changed-files). */
  appContext?: AppContextGraph;
  /** Full unfiltered repo file list (lightweight scan of manifests, schemas, checkout/auth cues). */
  repoFiles?: readonly RepoFileLike[];
  domSignals?: DomSurfaceSignals;
  html?: string;
  headers?: Record<string, string>;
  setCookieHeaders?: readonly string[];
  networkUrls?: readonly string[];
  capabilities?: TargetCapabilities;
  /** True when RunAuditOptions.tenantAToken or tenantBToken was supplied. */
  hasTenantTokens?: boolean;
}

const TRACKER_RE =
  /(?:google-analytics\.com\/g\/collect|googletagmanager\.com\/gtag|connect\.facebook\.net|doubleclick\.net|analytics\.tiktok\.com|bat\.bing\.com|px\.ads\.linkedin\.com|plausible\.io\/js|cdn\.segment\.com|mixpanel\.com|posthog\.com)/i;

const HOSTED_PAYMENT_LINK_RE =
  /https?:\/\/(?:buy\.stripe\.com\/|checkout\.stripe\.com\/|[a-z0-9-]+\.lemonsqueezy\.com\/checkout|gumroad\.com\/l\/|(?:buy|checkout)\.paddle\.com\/)/i;

const EMBEDDED_PAYMENT_HTML_RE =
  /<stripe-buy-button\b|js\.stripe\.com\/v3|js\.stripe\.com\/v3\/buy-button|cdn\.paddle\.com\/paddle|js\.braintreegateway\.com|<form\b[^>]*action\s*=\s*["']https?:\/\/checkout\.stripe\.com/i;

const DIRECT_CARD_INPUT_HTML_RE =
  /<input\b[^>]*(?:autocomplete\s*=\s*["']cc-(?:number|csc|exp)["']|name\s*=\s*["'][^"']*(?:card[_-]?number|cc[_-]?num|cvv|cvc)[^"']*["'])/i;

const AUTH_PACKAGES = [
  'next-auth',
  '@auth/core',
  'lucia',
  '@clerk/nextjs',
  '@clerk/clerk-react',
  '@clerk/backend',
  '@supabase/ssr',
  '@supabase/auth-helpers-nextjs',
  'passport',
  'better-auth',
  'firebase-admin'
];

const EMBEDDED_PAYMENT_PACKAGES = [
  '@stripe/stripe-js',
  '@stripe/react-stripe-js',
  '@paddle/paddle-js',
  'braintree-web',
  'braintree-web-drop-in'
];

const HOSTED_PAYMENT_PACKAGES = [
  'stripe',
  '@lemonsqueezy/lemonsqueezy.js',
  '@paddle/paddle-node-sdk'
];

const TRACKING_COOKIE_PACKAGES = [
  'cookie-parser',
  'js-cookie',
  'posthog-js',
  'mixpanel-browser',
  '@segment/analytics-next',
  'react-ga4',
  '@vercel/analytics'
];

const PAYMENT_RANK: Record<PaymentSurfaceMode, number> = {
  none: 0,
  'hosted-redirect': 1,
  'embedded-elements': 2,
  'direct-card-form': 3
};

function getHeaderCI(headers: Record<string, string> | undefined, name: string): string | undefined {
  if (!headers) return undefined;
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) return v;
  }
  return undefined;
}

export function deriveSurfaceProfile(input: DeriveSurfaceProfileInput): SurfaceProfile {
  let payments: PaymentSurfaceMode = 'none';
  const paymentEvidence: string[] = [];
  let authSession = false;
  const authEvidence: string[] = [];
  let cookiesTracking = false;
  const cookiesTrackingEvidence: string[] = [];
  let piiData = false;
  const piiEvidence: string[] = [];
  let hasLivePiiSignal = false;

  const upgradePayment = (mode: PaymentSurfaceMode, evidence: string): void => {
    if (PAYMENT_RANK[mode] > PAYMENT_RANK[payments]) {
      payments = mode;
    }
    if (!paymentEvidence.includes(evidence)) paymentEvidence.push(evidence);
  };

  const markAuth = (evidence: string): void => {
    authSession = true;
    if (!authEvidence.includes(evidence)) authEvidence.push(evidence);
  };

  const markCookies = (evidence: string): void => {
    cookiesTracking = true;
    if (!cookiesTrackingEvidence.includes(evidence)) cookiesTrackingEvidence.push(evidence);
  };

  const markPii = (evidence: string, isLive = false): void => {
    piiData = true;
    if (isLive) hasLivePiiSignal = true;
    if (!piiEvidence.includes(evidence)) piiEvidence.push(evidence);
  };

  // 1. Declarative capabilities & tenant tokens
  if (input.capabilities?.hasPayments === true) {
    upgradePayment('hosted-redirect', 'capabilities.hasPayments=true');
  }
  if (input.capabilities?.hasAuth === true) {
    markAuth('capabilities.hasAuth=true');
  }
  if (input.hasTenantTokens) {
    markAuth('tenant-token-auth-probing');
  }

  // 2. Full unfiltered ArcContext graph
  if (input.appContext) {
    if (input.appContext.paymentRoutes.length > 0) {
      upgradePayment('hosted-redirect', `ArcContext paymentRoutes (${input.appContext.paymentRoutes.length})`);
    }
    if (input.appContext.authGuards.length > 0) {
      markAuth(`ArcContext authGuards (${input.appContext.authGuards.map((g) => g.name).slice(0, 3).join(', ')})`);
    }
    const userDbLayers = input.appContext.dbLayers.filter((l) =>
      /prisma|drizzle|supabase|firebase|mongoose|sequelize|typeorm|postgres|mysql|sqlite|d1/i.test(l)
    );
    if (userDbLayers.length > 0 && input.appContext.routes.some((r) => /user|account|profile|auth|customer|member/i.test(r.path))) {
      markPii(`ArcContext DB + user/account route (${userDbLayers[0]})`);
    }
  }

  // 3. Lightweight repo file signals (package.json, Prisma/Drizzle schemas, Hono/Svelte/Astro cues)
  if (input.repoFiles && input.repoFiles.length > 0) {
    for (const file of input.repoFiles) {
      const rel = file.relPath.replace(/\\/g, '/');
      const lower = rel.toLowerCase();
      if (/(?:^|\/)(?:__tests__|fixtures|test|tests)\//.test(lower) || /\.(?:test|spec)\.[a-z]+$/i.test(lower)) {
        continue;
      }

      if (lower === 'package.json' || lower.endsWith('/package.json')) {
        try {
          const pkg = JSON.parse(file.readText()) as {
            dependencies?: Record<string, string>;
            devDependencies?: Record<string, string>;
          };
          const allDeps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
          for (const dep of EMBEDDED_PAYMENT_PACKAGES) {
            if (dep in allDeps) upgradePayment('embedded-elements', `package:${dep}`);
          }
          for (const dep of HOSTED_PAYMENT_PACKAGES) {
            if (dep in allDeps) upgradePayment('hosted-redirect', `package:${dep}`);
          }
          for (const dep of AUTH_PACKAGES) {
            if (dep in allDeps) markAuth(`package:${dep}`);
          }
          for (const dep of TRACKING_COOKIE_PACKAGES) {
            if (dep in allDeps) markCookies(`package:${dep}`);
          }
        } catch {
          // ignore malformed package.json
        }
        continue;
      }

      // Prisma schema user/account/email models
      if (lower.endsWith('schema.prisma')) {
        const text = file.readText();
        if (/\bmodel\s+(?:User|Account|Customer|Profile|Member|Lead)\b/i.test(text) || /\bemail\s+String\b/i.test(text)) {
          markPii('Prisma schema user/email model');
        }
        continue;
      }

      // Drizzle schema user/account/email tables
      if (/(?:schema|db)\.[cm]?[jt]s$/i.test(lower) || /drizzle/i.test(lower)) {
        const text = file.readText();
        if (
          /\b(?:pgTable|sqliteTable|mysqlTable)\s*\(\s*['"](?:users?|accounts?|customers?|profiles?|members?)['"]/i.test(
            text
          )
        ) {
          markPii('Drizzle schema user/account table');
        }
      }

      // Source files: Svelte/Astro/React checkout embeds, Hono auth/cookie middleware, raw card handling
      if (/\.(?:ts|tsx|js|jsx|svelte|astro|vue|html)$/i.test(lower)) {
        const text = file.readText();
        if (!text) continue;

        if (DIRECT_CARD_INPUT_HTML_RE.test(text) || /\b(?:cardNumber|card_number|panNumber)\b[\s\S]{0,80}\b(?:cvv|cvc)\b/i.test(text)) {
          upgradePayment('direct-card-form', `direct card form/PAN handling in ${rel}`);
        } else if (EMBEDDED_PAYMENT_HTML_RE.test(text) || /\bloadStripe\s*\(|<Elements\b|Paddle\.Initialize/i.test(text)) {
          upgradePayment('embedded-elements', `embedded checkout in ${rel}`);
        } else if (HOSTED_PAYMENT_LINK_RE.test(text)) {
          upgradePayment('hosted-redirect', `hosted payment link in ${rel}`);
        }

        if (
          /from\s+['"]hono\/(?:jwt|bearer-auth|basic-auth)['"]/.test(text) ||
          /\b(?:bearerAuth|basicAuth)\s*\(/.test(text)
        ) {
          markAuth(`Hono auth middleware in ${rel}`);
        }

        if (
          /from\s+['"]hono\/cookie['"]/.test(text) ||
          /\b(?:getCookie|setCookie|res\.cookie|document\.cookie)\b/.test(text)
        ) {
          markCookies(`cookie API usage in ${rel}`);
        }
      }
    }
  }

  // 4. Live Playwright DOM signals
  if (input.domSignals) {
    if (input.domSignals.hasDirectCardInputs) {
      upgradePayment('direct-card-form', 'live DOM direct credit-card input');
    }
    if (input.domSignals.hasEmbeddedPaymentWidgets) {
      upgradePayment('embedded-elements', 'live DOM embedded checkout widget/script');
    }
    if (input.domSignals.hasHostedPaymentLinks) {
      upgradePayment('hosted-redirect', 'live DOM hosted payment link');
    }
    if (input.domSignals.hasPasswordInput) {
      markAuth('live DOM password input');
    }
    if (input.domSignals.hasConsentBanner) {
      markCookies('live DOM cookie consent banner');
    }
    if (input.domSignals.hasPiiFormInputs) {
      markPii('live DOM PII form inputs (email/phone/name)', true);
    }
  }

  // 5. Passive HTML (Edge teaser or static HTML)
  if (input.html) {
    const html = input.html;
    if (DIRECT_CARD_INPUT_HTML_RE.test(html)) {
      upgradePayment('direct-card-form', 'HTML direct credit-card input');
    }
    if (EMBEDDED_PAYMENT_HTML_RE.test(html)) {
      upgradePayment('embedded-elements', 'HTML embedded payment script/element');
    }
    if (HOSTED_PAYMENT_LINK_RE.test(html)) {
      upgradePayment('hosted-redirect', 'HTML hosted checkout redirect link');
    }
    if (/<input\b[^>]*type\s*=\s*["']password["']/i.test(html)) {
      markAuth('HTML password input');
    }
    if (TRACKER_RE.test(html)) {
      markCookies('HTML third-party analytics/ad tracker script');
    }
    if (/cookie\s+(?:consent|preferences|settings)|we use cookies/i.test(html)) {
      markCookies('HTML cookie consent banner cue');
    }
    if (
      /<form\b[\s\S]{0,1500}<input\b[^>]*(?:type\s*=\s*["'](?:email|tel)["']|autocomplete\s*=\s*["'](?:email|tel|name|given-name|family-name)["'])/i.test(
        html
      )
    ) {
      markPii('HTML form collecting email/phone/name', true);
    }
  }

  // 6. HTTP Set-Cookie headers & live network trackers
  const allCookies: string[] = [];
  if (input.setCookieHeaders && input.setCookieHeaders.length > 0) {
    allCookies.push(...input.setCookieHeaders);
  } else {
    const rawSetCookie = getHeaderCI(input.headers, 'set-cookie');
    if (rawSetCookie && rawSetCookie.trim()) {
      allCookies.push(...rawSetCookie.split(/\r?\n/));
    }
  }
  const nonEmptyCookies = allCookies.map((c) => c.trim()).filter(Boolean);
  if (nonEmptyCookies.length > 0) {
    markCookies(`HTTP Set-Cookie (${nonEmptyCookies.length} header(s))`);
    if (nonEmptyCookies.some((c) => /^(?:session|token|auth|sid|jwt|refresh|connect\.sid|__host-|__secure-)/i.test(c))) {
      markAuth('HTTP auth/session Set-Cookie');
    }
  }

  if (input.networkUrls) {
    for (const u of input.networkUrls) {
      if (TRACKER_RE.test(u)) {
        markCookies('live network analytics/ad tracker');
        break;
      }
    }
  }

  // 7. Auth implies PII unless strictly zero-data without live PII
  if (authSession) {
    markPii('authenticated user session surface');
  }
  if (input.capabilities?.isZeroData === true && !hasLivePiiSignal && !authSession) {
    piiData = false;
    piiEvidence.length = 0;
  }

  return {
    source: input.source,
    payments,
    paymentEvidence,
    authSession,
    authEvidence,
    cookiesTracking,
    cookiesTrackingEvidence,
    piiData,
    piiEvidence
  };
}
