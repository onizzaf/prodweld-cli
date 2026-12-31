import type {
  AuditFinding,
  ProdWeldUrlAuditor,
  SmokeFlowStep
} from '../../types.js';
import { isCloudflareTurnstileDecoyConsoleError } from '../../analysis/consoleNoiseFilter.js';

interface RuntimeConsoleMessageLike {
  type(): string;
  text(): string;
  location?(): { url?: string };
}

interface RuntimeResponseLike {
  url(): string;
  status(): number;
}

interface RuntimeLocatorLike {
  first(): {
    textContent(options?: { timeout?: number }): Promise<string | null>;
  };
}

interface RuntimeRequestLike {
  get(url: string, options?: { timeout?: number }): Promise<{ status(): number }>;
}

interface RuntimePageEventsLike {
  on?(event: string, handler: (...args: unknown[]) => void): void;
  off?(event: string, handler: (...args: unknown[]) => void): void;
  removeListener?(event: string, handler: (...args: unknown[]) => void): void;
  locator?(selector: string): RuntimeLocatorLike;
  request?: RuntimeRequestLike;
}

interface HttpFailureRecord {
  status: number;
  url: string;
}

function isHttpUrl(urlStr: string): boolean {
  return /^https?:\/\//i.test(urlStr);
}

function resolveOrigin(urlStr: string): string | null {
  try {
    const parsed = new URL(urlStr);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    return parsed.origin;
  } catch {
    return null;
  }
}

function formatStepTarget(step: SmokeFlowStep): string {
  switch (step.action) {
    case 'goto':
      return step.url;
    case 'click':
    case 'fill':
    case 'expectText':
      return step.selector;
    case 'expectStatusOk':
      return step.url ?? '(current)';
  }
}

async function readSelectorText(
  page: Parameters<ProdWeldUrlAuditor['run']>[0]['page'],
  pageEvents: RuntimePageEventsLike,
  selector: string
): Promise<{ found: boolean; text: string | null }> {
  if (typeof pageEvents.locator === 'function') {
    try {
      const content = await pageEvents.locator(selector).first().textContent({ timeout: 400 });
      return { found: content !== null, text: content };
    } catch {
      return { found: false, text: null };
    }
  }

  if (typeof page.textContent === 'function') {
    try {
      const content = await page.textContent(selector, { timeout: 400 });
      return { found: content !== null, text: content };
    } catch {
      return { found: false, text: null };
    }
  }

  try {
    const content = await page.evaluate((sel) => {
      const el = document.querySelector(sel);
      return el ? (el.textContent ?? '') : null;
    }, selector);
    return { found: content !== null, text: content };
  } catch {
    return { found: false, text: null };
  }
}

export const auditor: ProdWeldUrlAuditor = {
  id: 'auth-flows',
  scope: 'url',
  tier: 'release',
  displayName: 'WeldFlow — Authenticated Journeys & Smoke Flows Auditor',
  description:
    'Executes declarative post-login smoke flows (goto, click, fill, expectText, expectStatusOk) to catch broken authenticated routes, runtime crashes, and assertion failures.',
  bugClasses: ['auth-flow-failure'],
  async run(ctx) {
    if (ctx.passiveOnly === true) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'Passive-only mode skips authenticated smoke flow clicks and form fills.',
        skippedBugClasses: ['auth-flow-failure'],
        findings: []
      };
    }
    if (!ctx.smokeFlows || ctx.smokeFlows.length === 0) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'No declarative smokeFlows configured in prodweld.config.ts',
        findings: []
      };
    }

    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    const startingUrl = ctx.page.url();
    const baseOrigin = resolveOrigin(ctx.url) ?? resolveOrigin(startingUrl);
    const pageEvents = ctx.page as unknown as RuntimePageEventsLike;

    let capturingStep = false;
    let stepPageErrors: string[] = [];
    let stepConsoleErrors: string[] = [];
    let stepHttpFailures = new Map<string, HttpFailureRecord>();

    const onPageError = (err: unknown) => {
      if (!capturingStep) return;
      const msg = err instanceof Error ? err.message : String(err);
      if (msg) {
        stepPageErrors.push(msg);
      }
    };

    const onConsole = (msg: unknown) => {
      if (!capturingStep || !msg || typeof msg !== 'object') return;
      const cmsg = msg as Partial<RuntimeConsoleMessageLike>;
      if (typeof cmsg.type !== 'function' || typeof cmsg.text !== 'function') return;
      if (cmsg.type() !== 'error') return;
      const text = cmsg.text();
      if (!text || /favicon\.ico/i.test(text)) return;
      const locUrl = typeof cmsg.location === 'function' ? cmsg.location()?.url : undefined;
      if (isCloudflareTurnstileDecoyConsoleError(text, locUrl)) return;
      stepConsoleErrors.push(text);
    };

    const onResponse = (res: unknown) => {
      if (!capturingStep || !res || typeof res !== 'object') return;
      const r = res as Partial<RuntimeResponseLike>;
      if (typeof r.status !== 'function' || typeof r.url !== 'function') return;
      const status = r.status();
      const resUrl = r.url();
      if (status < 400) return;
      if (/\/favicon\.ico(?:$|\?)/i.test(resUrl)) return;
      const resOrigin = resolveOrigin(resUrl);
      if (!baseOrigin || !resOrigin || resOrigin !== baseOrigin) return;
      const key = `${status}::${resUrl}`;
      if (!stepHttpFailures.has(key)) {
        stepHttpFailures.set(key, { status, url: resUrl });
      }
    };

    const hasListeners = typeof pageEvents.on === 'function';
    if (hasListeners) {
      pageEvents.on!('pageerror', onPageError);
      pageEvents.on!('console', onConsole);
      pageEvents.on!('response', onResponse);
    }

    try {
      for (const [flowIdx, flow] of ctx.smokeFlows.entries()) {
        if (ctx.smokeFlows.length > 1 && flowIdx > 0 && isHttpUrl(startingUrl)) {
          await ctx.page.goto(startingUrl, { waitUntil: 'load', timeout: 15000 });
        }

        if (flow.steps.length === 0) {
          checksEvaluated++;
          findings.push({
            id: `auth-flow-${flowIdx}-empty-steps`,
            auditorId: 'auth-flows',
            bugClass: 'auth-flow-failure',
            severity: 'P1',
            title: `Smoke flow "${flow.name}" has 0 steps`,
            detail: 'An empty smoke flow provides no runtime coverage and cannot validate an authenticated user journey.',
            evidence: `flow="${flow.name}" steps=0`,
            url: ctx.page.url() || ctx.url,
            recommendation: 'Add concrete goto, interaction, and assertion steps to this smoke flow.'
          });
          continue;
        }

        let lastStatus = ctx.telemetry.mainStatus;
        let lastStatusUrl = ctx.telemetry.finalUrl || ctx.url;
        let prevStepHttpFailureKeys = new Set<string>();

        for (const [stepIdx, step] of flow.steps.entries()) {
          checksEvaluated++;
          stepPageErrors = [];
          stepConsoleErrors = [];
          stepHttpFailures = new Map<string, HttpFailureRecord>();
          let stepError: string | undefined;

          capturingStep = true;
          try {
            if (step.action === 'goto') {
              const dest = new URL(step.url, ctx.url).href;
              const response = await ctx.page.goto(dest, { waitUntil: 'load', timeout: 15000 });
              let navStatus: number | undefined;
              if (
                response &&
                typeof response === 'object' &&
                typeof (response as { status?: unknown }).status === 'function'
              ) {
                navStatus = (response as { status: () => number }).status();
              }
              if (typeof navStatus === 'number') {
                const navUrl =
                  response &&
                  typeof response === 'object' &&
                  typeof (response as { url?: unknown }).url === 'function'
                    ? (response as { url: () => string }).url()
                    : dest;
                lastStatus = navStatus;
                lastStatusUrl = navUrl;
                if (navStatus >= 400) {
                  const key = `${navStatus}::${navUrl}`;
                  if (!stepHttpFailures.has(key)) {
                    stepHttpFailures.set(key, { status: navStatus, url: navUrl });
                  }
                }
              } else {
                lastStatusUrl = dest;
              }
            } else if (step.action === 'click') {
              if (typeof ctx.page.click !== 'function') {
                throw new Error(
                  `Playwright page.click() is unavailable on this page instance for selector "${step.selector}".`
                );
              }
              await ctx.page.click(step.selector, { timeout: 10000 });
              await ctx.page.waitForTimeout(150);
            } else if (step.action === 'fill') {
              if (typeof ctx.page.fill !== 'function') {
                throw new Error(
                  `Playwright page.fill() is unavailable on this page instance for selector "${step.selector}".`
                );
              }
              await ctx.page.fill(step.selector, step.value, { timeout: 10000 });
            } else if (step.action === 'expectText') {
              const deadline = Date.now() + 3000;
              const maxAttempts = 25;
              let matched = false;
              let lastFound = false;
              let lastText: string | null = null;

              for (let attempt = 0; attempt < maxAttempts; attempt++) {
                const res = await readSelectorText(ctx.page, pageEvents, step.selector);
                lastFound = res.found;
                lastText = res.text;
                if (res.text !== null && res.text.includes(step.text)) {
                  matched = true;
                  break;
                }
                if (Date.now() >= deadline || attempt === maxAttempts - 1) {
                  break;
                }
                await ctx.page.waitForTimeout(120);
              }

              if (!matched) {
                if (!lastFound || lastText === null) {
                  throw new Error(
                    `Expected text "${step.text}" in "${step.selector}", but selector was not found.`
                  );
                }
                throw new Error(
                  `Expected "${step.selector}" to contain "${step.text}", but found "${lastText.trim().slice(0, 160)}".`
                );
              }
            } else if (step.action === 'expectStatusOk') {
              if (step.url) {
                const target = new URL(step.url, ctx.url).href;
                let status = 0;
                if (pageEvents.request && typeof pageEvents.request.get === 'function') {
                  const resp = await pageEvents.request.get(target, { timeout: 10000 });
                  status = resp.status();
                } else {
                  status = await ctx.page.evaluate(async (u) => {
                    const r = await fetch(u, { credentials: 'include' });
                    return r.status;
                  }, target);
                }
                if (status === 0) {
                  throw new Error(`Expected HTTP < 400 from "${target}", but received status 0.`);
                }
                if (status >= 400) {
                  const key = `${status}::${target}`;
                  if (!stepHttpFailures.has(key)) {
                    stepHttpFailures.set(key, { status, url: target });
                  }
                }
              } else if (!(lastStatus > 0 && lastStatus < 400)) {
                const key = `${lastStatus}::${lastStatusUrl}`;
                if (!prevStepHttpFailureKeys.has(key)) {
                  if (lastStatus === 0) {
                    throw new Error(
                      `Expected HTTP < 400 status, but observed status 0 (${lastStatusUrl}).`
                    );
                  }
                  if (!stepHttpFailures.has(key)) {
                    stepHttpFailures.set(key, { status: lastStatus, url: lastStatusUrl });
                  }
                }
              }
            }
          } catch (err) {
            stepError = err instanceof Error ? err.message : String(err);
          } finally {
            capturingStep = false;
          }

          const stepTarget = formatStepTarget(step);
          const stepContext = `flow="${flow.name}" step=${stepIdx + 1}/${flow.steps.length} action=${step.action} target=${stepTarget}`;
          const activeUrl = ctx.page.url() || lastStatusUrl || ctx.url;

          for (const [errIdx, msg] of stepPageErrors.entries()) {
            findings.push({
              id: `auth-flow-${flowIdx}-${stepIdx}-pageerror-${errIdx}`,
              auditorId: 'auth-flows',
              bugClass: 'auth-flow-failure',
              severity: 'P0',
              title: `Uncaught JS exception in smoke flow "${flow.name}" (step ${stepIdx + 1}: ${step.action})`,
              detail: `An unhandled page exception occurred during authenticated smoke flow "${flow.name}".`,
              evidence: `${stepContext} | pageerror: ${msg.slice(0, 220)}`,
              url: activeUrl,
              recommendation: 'Fix the uncaught client exception on this authenticated route before release.'
            });
          }

          const httpRecords = Array.from(stepHttpFailures.values());
          const hasServer5xx = httpRecords.some((h) => h.status >= 500);

          for (const [httpIdx, rec] of httpRecords.entries()) {
            findings.push({
              id: `auth-flow-${flowIdx}-${stepIdx}-http-${rec.status}-${httpIdx}`,
              auditorId: 'auth-flows',
              bugClass: 'auth-flow-failure',
              severity: rec.status >= 500 ? 'P0' : 'P1',
              title: `HTTP ${rec.status} failure in smoke flow "${flow.name}" (step ${stepIdx + 1}: ${step.action})`,
              detail: `A same-origin request failed with HTTP ${rec.status} while executing authenticated flow "${flow.name}".`,
              evidence: `${stepContext} | HTTP ${rec.status} ${rec.url}`,
              url: rec.url,
              recommendation:
                rec.status >= 500
                  ? 'Fix the server 5xx error on this authenticated endpoint and add regression coverage.'
                  : 'Verify session cookies, authorization guards, and route paths for this authenticated step.'
            });
          }

          for (const [conIdx, msg] of stepConsoleErrors.entries()) {
            findings.push({
              id: `auth-flow-${flowIdx}-${stepIdx}-console-${conIdx}`,
              auditorId: 'auth-flows',
              bugClass: 'auth-flow-failure',
              severity: 'P1',
              title: `Console error in smoke flow "${flow.name}" (step ${stepIdx + 1}: ${step.action})`,
              detail: `A browser console error was logged during authenticated smoke flow "${flow.name}".`,
              evidence: `${stepContext} | console.error: ${msg.slice(0, 220)}`,
              url: activeUrl,
              recommendation: 'Investigate and eliminate console errors during authenticated user flows.'
            });
          }

          if (stepError) {
            findings.push({
              id: `auth-flow-${flowIdx}-${stepIdx}-error`,
              auditorId: 'auth-flows',
              bugClass: 'auth-flow-failure',
              severity: hasServer5xx ? 'P0' : 'P1',
              title: `Step ${stepIdx + 1} (${step.action}) failed in smoke flow "${flow.name}"`,
              detail: `Authenticated smoke flow "${flow.name}" failed at step ${stepIdx + 1} (${step.action}).`,
              evidence: `${stepContext} | error: ${stepError.slice(0, 260)}`,
              url: activeUrl,
              recommendation: 'Repair the broken selector, API response, or UI state transition in this authenticated flow.'
            });
          }

          prevStepHttpFailureKeys = new Set(stepHttpFailures.keys());
        }
      }
    } finally {
      capturingStep = false;
      if (hasListeners) {
        if (typeof pageEvents.off === 'function') {
          pageEvents.off('pageerror', onPageError);
          pageEvents.off('console', onConsole);
          pageEvents.off('response', onResponse);
        } else if (typeof pageEvents.removeListener === 'function') {
          pageEvents.removeListener('pageerror', onPageError);
          pageEvents.removeListener('console', onConsole);
          pageEvents.removeListener('response', onResponse);
        }
      }
      if (isHttpUrl(startingUrl)) {
        try {
          await ctx.page.goto(startingUrl, { waitUntil: 'load', timeout: 15000 });
        } catch {
          // Ignore restore navigation failures if the server closed or page disposed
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
