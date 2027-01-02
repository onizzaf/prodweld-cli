import type { AuditFinding, ProdWeldUrlAuditor } from '../../types.js';
import { isCloudflareTurnstileDecoyConsoleError } from '../../analysis/consoleNoiseFilter.js';

export const auditor: ProdWeldUrlAuditor = {
  id: 'runtime-errors',
  scope: 'url',
  tier: 'release',
  displayName: 'WeldPulse — Runtime Console, Exception & Broken Asset Auditor',
  description:
    'Detects browser console errors, uncaught JS exceptions, HTTP 4xx/5xx responses, broken images, and rendered JS placeholder glitches ([object Object], undefined, NaN).',
  bugClasses: [
    'console-error',
    'uncaught-exception',
    'failed-network-request',
    'broken-image',
    'live-rendered-placeholder-text'
  ],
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

    // Broken images & rendered placeholder glitches ([object Object], standalone undefined / NaN)
    checksEvaluated += 2;
    const domHealth = await ctx.page.evaluate(() => {
      const brokenImages = [...document.querySelectorAll('img')]
        .filter((img) => img.complete && img.naturalWidth === 0)
        .map((img) => img.getAttribute('src') ?? '(no src)');

      const placeholderGlitches: string[] = [];
      const seenGlitches = new Set<string>();
      const OBJ_GLITCH_RE = /\[object\s+(?:Object|Promise|Undefined|Null|Array)\]/;
      const EXACT_LEAF_GLITCH_RE =
        /^(?:undefined|NaN|\$NaN|\$undefined|NaN%|undefined%|NaN\/100|undefinedpx)$/;
      const INTERP_GLITCH_RE =
        /(?:\$(?:NaN|undefined)\b|\b(?:NaN|undefined)%|\bundefinedpx\b|:\s*(?:undefined|NaN)\s*$)/;
      const SKIP_SELECTOR =
        'script, style, noscript, template, code, pre, textarea, input, select, svg, [aria-hidden="true"], [data-prodweld-ignore]';

      if (document.body) {
        const candidates: Element[] = [document.body, ...document.body.querySelectorAll('*')];
        for (let i = 0; i < candidates.length && placeholderGlitches.length < 5; i++) {
          const el = candidates[i];
          if (!el || el.closest(SKIP_SELECTOR)) continue;
          const st = window.getComputedStyle(el);
          if (st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') continue;
          const rect = el.getBoundingClientRect();
          if (el !== document.body && rect.width < 1 && rect.height < 1) continue;

          // Inspect direct text nodes only so we attribute glitches to the innermost element.
          let directText = '';
          for (let j = 0; j < el.childNodes.length; j++) {
            const child = el.childNodes[j];
            if (child && child.nodeType === 3) {
              directText += child.nodeValue ?? '';
            }
          }
          const trimmed = directText.replace(/\s+/g, ' ').trim();
          if (!trimmed) continue;

          const matchedObj = OBJ_GLITCH_RE.exec(trimmed);
          const matchedExact = EXACT_LEAF_GLITCH_RE.test(trimmed);
          const matchedInterp = !matchedExact && INTERP_GLITCH_RE.test(trimmed);
          if (matchedObj || matchedExact || matchedInterp) {
            const tag = el.tagName.toLowerCase();
            const sample = `<${tag}>${trimmed.slice(0, 80)}</${tag}>`;
            if (!seenGlitches.has(sample)) {
              seenGlitches.add(sample);
              placeholderGlitches.push(sample);
            }
          }
        }
      }

      return { brokenImages, placeholderGlitches };
    });

    const brokenImages: string[] = Array.isArray(domHealth)
      ? domHealth
      : Array.isArray((domHealth as { brokenImages?: unknown } | null)?.brokenImages)
        ? ((domHealth as { brokenImages: string[] }).brokenImages)
        : [];
    const placeholderGlitches: string[] =
      !Array.isArray(domHealth) &&
      Array.isArray((domHealth as { placeholderGlitches?: unknown } | null)?.placeholderGlitches)
        ? ((domHealth as { placeholderGlitches: string[] }).placeholderGlitches)
        : [];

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

    for (const [idx, glitch] of placeholderGlitches.entries()) {
      findings.push({
        id: `runtime-placeholder-glitch-${idx}`,
        auditorId: 'runtime-errors',
        bugClass: 'live-rendered-placeholder-text',
        severity: 'P1',
        title: 'Raw JavaScript placeholder text rendered in live UI',
        detail:
          'Visible page content contains an unformatted JavaScript serialization or missing-value glitch ([object Object], undefined, or NaN), indicating broken template interpolation or numeric formatting.',
        evidence: glitch,
        url: ctx.url,
        recommendation:
          'Guard nullable fields with explicit fallbacks, format objects before rendering, and validate numeric values with Number.isFinite() before display.'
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
