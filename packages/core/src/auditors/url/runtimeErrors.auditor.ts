import type { AuditFinding, ProdWeldUrlAuditor } from '../../types.js';
import { isCloudflareTurnstileDecoyConsoleError } from '../../analysis/consoleNoiseFilter.js';

export const auditor: ProdWeldUrlAuditor = {
  id: 'runtime-errors',
  scope: 'url',
  tier: 'release',
  displayName: 'WeldPulse — Runtime Console, Exception & Broken Asset Auditor',
  description: 'Detects browser console errors, uncaught JS exceptions, HTTP 4xx/5xx responses, and broken images.',
  bugClasses: ['console-error', 'uncaught-exception', 'failed-network-request', 'broken-image'],
  async run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    // Console errors
    checksEvaluated++;
    const failedUrls = ctx.telemetry.networkRecords.filter((r) => r.status >= 400).map((r) => r.url);
    const onlyFavicon404 =
      failedUrls.length > 0 && failedUrls.every((u) => /\/favicon\.ico(?:$|\?)/i.test(u));

    for (const [idx, msg] of ctx.telemetry.consoleErrors.entries()) {
      // Avoid double-reporting a pure favicon.ico 404 as a P0 console error
      // (it is still reported honestly below as a P2 failed-network-request).
      if (/favicon\.ico/i.test(msg)) continue;
      const locUrl = ctx.telemetry.consoleErrorLocations?.[idx];
      if (isCloudflareTurnstileDecoyConsoleError(msg, locUrl)) continue;
      if (onlyFavicon404 && /Failed to load resource.*404/i.test(msg)) continue;
      findings.push({
        id: `runtime-console-${idx}`,
        auditorId: 'runtime-errors',
        bugClass: 'console-error',
        severity: 'P0',
        title: 'Runtime console error detected',
        detail: 'Unhandled browser console errors indicate broken runtime logic, failed loads, or CSP violations.',
        evidence: msg.slice(0, 220),
        url: ctx.url,
        recommendation: 'Trace and resolve the console error so the page loads with zero runtime errors.'
      });
    }

    // Uncaught page exceptions
    checksEvaluated++;
    for (const [idx, err] of ctx.telemetry.pageErrors.entries()) {
      findings.push({
        id: `runtime-pageerror-${idx}`,
        auditorId: 'runtime-errors',
        bugClass: 'uncaught-exception',
        severity: 'P0',
        title: 'Uncaught JavaScript exception',
        detail: 'An unhandled exception crashed part of the client application during page load.',
        evidence: err.slice(0, 220),
        url: ctx.url,
        recommendation: 'Fix the throwing code path and guard against null/undefined runtime inputs.'
      });
    }

    // Failed network requests
    checksEvaluated++;
    for (const [idx, rec] of ctx.telemetry.networkRecords.entries()) {
      if (rec.status >= 400) {
        const isFavicon = /\/favicon\.ico(?:$|\?)/i.test(rec.url);
        findings.push({
          id: `runtime-net-${idx}`,
          auditorId: 'runtime-errors',
          bugClass: 'failed-network-request',
          severity: isFavicon ? 'P2' : rec.status >= 500 ? 'P0' : 'P1',
          title: `Failed network request (HTTP ${rec.status})`,
          detail: `Resource (${rec.resourceType}) failed to load cleanly during initial render.`,
          evidence: `HTTP ${rec.status} ${rec.url}`,
          url: rec.url,
          recommendation: isFavicon
            ? 'Provide a favicon.ico or inline SVG icon link.'
            : 'Verify the route, API endpoint, or static asset path returns HTTP 200.'
        });
      }
    }

    // Broken images
    checksEvaluated++;
    const brokenImages = await ctx.page.evaluate(() => {
      return [...document.querySelectorAll('img')]
        .filter((img) => img.complete && img.naturalWidth === 0)
        .map((img) => img.getAttribute('src') ?? '(no src)');
    });
    for (const [idx, src] of brokenImages.entries()) {
      findings.push({
        id: `runtime-broken-img-${idx}`,
        auditorId: 'runtime-errors',
        bugClass: 'broken-image',
        severity: 'P1',
        title: 'Broken image rendered with zero natural width',
        detail: 'An <img> element failed to decode or returned a missing asset.',
        evidence: `src="${src}"`,
        url: ctx.url,
        recommendation: 'Fix the image asset path or remove the broken element.'
      });
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    return {
      status: hasFail ? 'FAIL' : 'PASS',
      checksEvaluated,
      findings
    };
  }
};
