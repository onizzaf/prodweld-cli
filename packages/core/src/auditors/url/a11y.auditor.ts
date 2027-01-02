import fs from 'node:fs';
import { createRequire } from 'node:module';
import type { AuditFinding, ProdWeldUrlAuditor } from '../../types.js';

interface AxeNodeSample {
  target?: string[];
  failureSummary?: string;
}

interface AxeViolationEntry {
  id: string;
  impact?: string | null;
  help: string;
  description?: string;
  helpUrl?: string;
  nodes?: AxeNodeSample[];
}

interface A11ySnapshot {
  hasLang: boolean;
  hasMain: boolean;
  hasSkipLinkTarget?: boolean;
  missingSkipLink?: boolean;
  missingAltImgs: string[];
  unlabeledControls: string[];
  headingSkips: string[];
  axeViolations?: AxeViolationEntry[];
  axeChecksCount?: number;
  liveRegionOrPrintIssues?: string[];
  forcedColorsOrMotionIssues?: string[];
  unexplainedDisabledButtons?: string[];
}

interface AxeRunResult {
  violations?: AxeViolationEntry[];
  checksCount?: number;
}

const BASELINE_DEDUPE_AXE_RULES = new Set([
  'html-has-lang',
  'landmark-one-main',
  'image-alt',
  'button-name',
  'label',
  'heading-order'
]);

let cachedAxeSource: string | null = null;

function loadAxeSource(): string {
  if (cachedAxeSource !== null) return cachedAxeSource;
  const req = createRequire(import.meta.url);
  try {
    const axeMinPath = req.resolve('axe-core/axe.min.js');
    cachedAxeSource = fs.readFileSync(axeMinPath, 'utf8');
    return cachedAxeSource;
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(
      `Optional browser accessibility engine is not installed (${detail}). Install browser dependencies for --url audits with: npm i -D playwright axe-core && npx playwright install chromium`
    );
  }
}

function formatAxeEvidence(violation: AxeViolationEntry): string {
  const firstNode = violation.nodes?.[0];
  const targets = (firstNode?.target ?? []).join(' ').trim();
  const summary = (firstNode?.failureSummary ?? '').replace(/\s+/g, ' ').trim();
  const parts: string[] = [`rule=${violation.id}`];
  if (violation.impact) parts.push(`impact=${violation.impact}`);
  if (targets) parts.push(`target=${targets.slice(0, 120)}`);
  if (summary) parts.push(summary.slice(0, 220));
  return parts.join(' | ');
}

export const auditor: ProdWeldUrlAuditor = {
  id: 'a11y',
  scope: 'url',
  tier: 'release',
  displayName: 'WeldA11y — WCAG 2.2 AA Accessibility & Contrast Auditor',
  description: 'Checks document lang, <main> landmark, image alt attributes, accessible labels, heading hierarchy, and automated axe-core WCAG 2.2 AA rules (including color contrast).',
  bugClasses: [
    'missing-document-lang',
    'missing-landmark',
    'missing-alt-text',
    'unlabeled-control',
    'heading-hierarchy-skip',
    'missing-skip-link',
    'a11y-color-contrast',
    'a11y-axe-violation',
    'persistent-aria-live-region-and-print-chrome',
    'forced-colors-and-reduced-motion-audit',
    'live-unexplained-disabled-button'
  ],
  async run(ctx) {
    const snap = await ctx.page.evaluate((): A11ySnapshot => {
      const hasLang = Boolean(document.documentElement.getAttribute('lang')?.trim());
      const hasMain = Boolean(document.querySelector('main, [role="main"]'));

      // Check skip-to-content link when page has <main> plus a header/nav with >= 3 links
      const navOrHeader = document.querySelectorAll('header a[href], nav a[href]');
      const needsSkipLink = hasMain && navOrHeader.length >= 3;
      let missingSkipLink = false;
      if (needsSkipLink) {
        const hasValidSkip = [...document.querySelectorAll('a[href^="#"]')].some((a) => {
          const href = (a.getAttribute('href') ?? '').trim();
          if (href.length <= 1) return false;
          const label = `${a.textContent ?? ''} ${a.getAttribute('aria-label') ?? ''}`;
          if (!/\bskip\b/i.test(label)) return false;
          const targetId = href.slice(1);
          return Boolean(document.getElementById(targetId));
        });
        missingSkipLink = !hasValidSkip;
      }

      const missingAltImgs = [...document.querySelectorAll('img')]
        .filter((img) => img.getAttribute('alt') === null)
        .map((img) => img.getAttribute('src') ?? '(no src)');

      const unlabeledControls: string[] = [];
      for (const btn of document.querySelectorAll('button, [role="button"]')) {
        const text = (btn.textContent ?? '').trim();
        const aria =
          (btn.getAttribute('aria-label') ?? '').trim() ||
          (btn.getAttribute('aria-labelledby') ?? '').trim();
        const title = (btn.getAttribute('title') ?? '').trim();
        const hasNestedAlt = [...btn.querySelectorAll('img[alt], input[type="image"][alt]')].some(
          (el) => (el.getAttribute('alt') ?? '').trim().length > 0
        );
        const hasNestedSvgTitle = [...btn.querySelectorAll('svg title')].some(
          (el) => (el.textContent ?? '').trim().length > 0
        );
        const hasNestedAriaLabel = [...btn.querySelectorAll('[aria-label]')].some(
          (el) => (el.getAttribute('aria-label') ?? '').trim().length > 0
        );
        if (!text && !aria && !title && !hasNestedAlt && !hasNestedSvgTitle && !hasNestedAriaLabel) {
          unlabeledControls.push(`button:${btn.outerHTML.slice(0, 60)}`);
        }
      }
      for (const input of document.querySelectorAll('input:not([type="hidden"]):not([type="submit"]):not([type="button"]), select, textarea')) {
        const id = input.getAttribute('id');
        const hasForLabel = id ? Boolean(document.querySelector(`label[for="${CSS.escape(id)}"]`)) : false;
        const wrappedInLabel = Boolean(input.closest('label'));
        const aria =
          (input.getAttribute('aria-label') ?? '').trim() ||
          (input.getAttribute('aria-labelledby') ?? '').trim();
        const title = (input.getAttribute('title') ?? '').trim();
        if (!hasForLabel && !wrappedInLabel && !aria && !title) {
          unlabeledControls.push(`${input.tagName.toLowerCase()}[name="${input.getAttribute('name') ?? ''}"]`);
        }
      }

      const headingLevels = [...document.querySelectorAll('h1, h2, h3, h4, h5, h6')].map((h) =>
        Number(h.tagName.slice(1))
      );
      const headingSkips: string[] = [];
      for (let i = 1; i < headingLevels.length; i++) {
        const prev = headingLevels[i - 1] ?? 1;
        const curr = headingLevels[i] ?? 1;
        if (curr > prev + 1) {
          headingSkips.push(`h${prev} -> h${curr}`);
        }
      }

      // Wave F0: Persistent aria-live region & @media print interactive chrome checks
      const liveRegionOrPrintIssues: string[] = [];
      const liveRegions = [
        ...document.querySelectorAll('[role="status"], [aria-live="polite"], [aria-live="assertive"]')
      ];
      for (const lr of liveRegions) {
        const st = window.getComputedStyle(lr);
        if (st.display === 'none' || st.visibility === 'hidden') {
          liveRegionOrPrintIssues.push(
            `Live region <${lr.tagName.toLowerCase()}> is hidden with display:none/visibility:hidden (assistive tech misses announcements when toggled on demand)`
          );
          break;
        }
      }
      const hasTimerOrLiveApp = Boolean(
        document.querySelector('[role="timer"], [data-timer], [data-live-status]')
      );
      if (hasTimerOrLiveApp && liveRegions.length === 0) {
        liveRegionOrPrintIssues.push(
          'Interactive timer/status surface lacks a persistently mounted role="status" / aria-live="polite" region'
        );
      }

      // Inspect stylesheets for @media print chrome hiding, @media (forced-colors: active), and @media (prefers-reduced-motion: reduce)
      let hasPrintMedia = false;
      let printHidesChrome = false;
      let hasForcedColorsMedia = false;
      let hasReducedMotionMedia = false;
      let reducedMotionResetsScroll = false;
      let reducedMotionResetsTransition = false;
      let hasSmoothScrollCss = false;
      let hasTransitionsOrAnimationsCss = false;
      let hasOutlineNoneFocusRule = false;

      for (const sheet of [...document.styleSheets]) {
        let ruleList: CSSRuleList | undefined;
        try {
          ruleList = sheet.cssRules;
        } catch {
          continue;
        }
        if (!ruleList) continue;
        for (const rule of [...ruleList]) {
          const cssText = rule.cssText || '';
          if (rule.type === 4) {
            const mediaRule = rule as CSSMediaRule;
            const cond = (mediaRule.conditionText || mediaRule.media?.mediaText || '').toLowerCase();
            if (cond.includes('print')) {
              hasPrintMedia = true;
              const inner = cssText.toLowerCase();
              if (/display\s*:\s*none/.test(inner) && /(?:no-print|nav|header|toolbar|tablist|controls|button|skip-link|footer|sidebar)/.test(inner)) {
                printHidesChrome = true;
              }
            }
            if (/forced-colors\s*:\s*active/.test(cond)) {
              hasForcedColorsMedia = true;
            }
            if (/prefers-reduced-motion\s*:\s*reduce/.test(cond)) {
              hasReducedMotionMedia = true;
              if (/scroll-behavior\s*:\s*auto/i.test(cssText)) {
                reducedMotionResetsScroll = true;
              }
              if (/transition(?:-duration)?\s*:\s*(?:none|0(?:\.\d+)?m?s|\d+(?:\.\d+)?e-\d+m?s)/i.test(cssText)) {
                reducedMotionResetsTransition = true;
              }
            }
          } else {
            if (/scroll-behavior\s*:\s*smooth/i.test(cssText)) {
              hasSmoothScrollCss = true;
            }
            if (/(?:^|[\s;{])(?:transition(?:-duration)?|animation(?:-duration)?)\s*:/i.test(cssText) && !/transition(?:-duration)?\s*:\s*(?:none|0m?s)/i.test(cssText)) {
              hasTransitionsOrAnimationsCss = true;
            }
            if (/:focus(?:-visible)?\b/i.test(cssText) && /outline\s*:\s*(?:none|0(?:px)?)\b/i.test(cssText) && !/outline\s*:\s*[1-9]/i.test(cssText)) {
              hasOutlineNoneFocusRule = true;
            }
          }
        }
      }

      const hasInteractiveChrome = Boolean(
        document.querySelector('nav, [role="toolbar"], [role="tablist"], .no-print')
      );
      if (hasPrintMedia && hasInteractiveChrome && !printHidesChrome) {
        liveRegionOrPrintIssues.push(
          '@media print stylesheet does not hide interactive navigation/toolbar chrome (display: none)'
        );
      }

      const forcedColorsOrMotionIssues: string[] = [];
      const hasActiveTabsOrPressed = Boolean(
        document.querySelector('[role="tab"][aria-selected="true"], button[aria-pressed="true"]')
      );
      if ((hasOutlineNoneFocusRule || hasActiveTabsOrPressed) && !hasForcedColorsMedia) {
        forcedColorsOrMotionIssues.push(
          'Stylesheet omits @media (forced-colors: active) overrides for focus outlines or active tab/toggle borders'
        );
      }
      if (hasSmoothScrollCss && (!hasReducedMotionMedia || !reducedMotionResetsScroll)) {
        forcedColorsOrMotionIssues.push(
          'CSS scroll-behavior: smooth is not reset to scroll-behavior: auto under @media (prefers-reduced-motion: reduce)'
        );
      }
      if (hasReducedMotionMedia && hasTransitionsOrAnimationsCss && !reducedMotionResetsTransition) {
        forcedColorsOrMotionIssues.push(
          '@media (prefers-reduced-motion: reduce) leaves CSS transitions active (missing transition-duration: 0.01ms or transition: none)'
        );
      }

      const unexplainedDisabledButtons: string[] = [];
      const EXPLAINED_DISABLED_LABEL_RE =
        /\b(?:loading|saving|submitting|processing|pending|coming\s+soon|sold\s+out|out\s+of\s+stock|unavailable|current|selected|completed|done|sent|saved|copied|previous|prev|next|first|last|page\s+\d+)\b|[‹›«»←→]/i;
      const disabledBtnSelector =
        'button:disabled, button[aria-disabled="true"], input[type="submit"]:disabled, input[type="button"]:disabled, [role="button"][aria-disabled="true"]';
      for (const btn of document.querySelectorAll(disabledBtnSelector)) {
        if (unexplainedDisabledButtons.length >= 5) break;
        if (btn.hasAttribute('data-prodweld-ignore') || btn.closest('[aria-hidden="true"]')) continue;
        const st = window.getComputedStyle(btn);
        if (st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') continue;
        const rect = btn.getBoundingClientRect();
        if (rect.width < 4 || rect.height < 4) continue;

        const hasTitle = Boolean((btn.getAttribute('title') ?? '').trim());
        const hasBusy = btn.getAttribute('aria-busy') === 'true';
        const hasTooltipAttr = Boolean(
          (btn.getAttribute('data-tooltip') ?? '').trim() ||
            (btn.getAttribute('data-disabled-reason') ?? '').trim()
        );
        const describedByIds = [
          ...(btn.getAttribute('aria-describedby') ?? '').split(/\s+/),
          ...(btn.getAttribute('aria-errormessage') ?? '').split(/\s+/)
        ].filter(Boolean);
        const hasDescribedByText = describedByIds.some((id) => {
          const el = document.getElementById(id);
          return Boolean(el && (el.textContent ?? '').trim().length > 0);
        });
        if (hasTitle || hasBusy || hasTooltipAttr || hasDescribedByText) continue;

        const label = (
          btn.getAttribute('aria-label') ||
          btn.textContent ||
          (btn.tagName.toLowerCase() === 'input' ? btn.getAttribute('value') : '') ||
          ''
        )
          .replace(/\s+/g, ' ')
          .trim()
          .slice(0, 80);
        if (EXPLAINED_DISABLED_LABEL_RE.test(label)) continue;

        const enclosingForm = btn.closest('form');
        const tagLower = btn.tagName.toLowerCase();
        const btnType = (btn.getAttribute('type') ?? '').toLowerCase();
        const isFormSubmit =
          Boolean(enclosingForm) &&
          ((tagLower === 'button' && (btnType === '' || btnType === 'submit')) ||
            (tagLower === 'input' && btnType === 'submit'));
        if (isFormSubmit && enclosingForm) {
          const checkedRadioNames = new Set<string>();
          for (const radio of enclosingForm.querySelectorAll('input[type="radio"]:checked')) {
            const name = (radio as HTMLInputElement).name;
            if (name) checkedRadioNames.add(name);
          }
          const hasUnfilledRequired = [
            ...enclosingForm.querySelectorAll('input[required], select[required], textarea[required]')
          ].some((field) => {
            const inp = field as HTMLInputElement;
            if (inp.type === 'radio') {
              return inp.name ? !checkedRadioNames.has(inp.name) : !inp.checked;
            }
            if (inp.type === 'checkbox') return !inp.checked;
            return !String(inp.value ?? '').trim();
          });
          if (hasUnfilledRequired) continue;
        }

        const disabledAttr =
          btn.getAttribute('aria-disabled') === 'true' && !btn.matches(':disabled')
            ? '[aria-disabled="true"]'
            : '[disabled]';
        unexplainedDisabledButtons.push(
          `${tagLower}${disabledAttr}: "${label || '(unlabeled)'}"`
        );
      }

      return {
        hasLang,
        hasMain,
        missingSkipLink,
        missingAltImgs,
        unlabeledControls,
        headingSkips,
        liveRegionOrPrintIssues,
        forcedColorsOrMotionIssues,
        unexplainedDisabledButtons
      };
    });

    let axeViolations: AxeViolationEntry[] = [];
    let axeChecksCount = 0;

    if (Array.isArray(snap.axeViolations)) {
      axeViolations = snap.axeViolations;
      axeChecksCount = typeof snap.axeChecksCount === 'number' ? Math.max(0, snap.axeChecksCount) : axeViolations.length;
    } else {
      const axeSource = loadAxeSource();
      await ctx.page.evaluate(axeSource);
      const axeResult = await ctx.page.evaluate(async (): Promise<AxeRunResult> => {
        const w = window as unknown as {
          axe?: {
            run: (
              context: Document,
              options: { runOnly: { type: 'tag'; values: string[] } }
            ) => Promise<{
              passes?: Array<{ id: string }>;
              violations?: Array<{
                id: string;
                impact?: string | null;
                help: string;
                description?: string;
                helpUrl?: string;
                nodes?: Array<{ target?: string[]; failureSummary?: string }>;
              }>;
            }>;
          };
        };
        if (!w.axe?.run) return {};
        const res = await w.axe.run(document, {
          runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21aa', 'wcag22aa'] }
        });
        const violations = res.violations ?? [];
        const passes = res.passes ?? [];
        return {
          violations: violations.map((v) => ({
            id: v.id,
            impact: v.impact ?? null,
            help: v.help,
            description: v.description,
            helpUrl: v.helpUrl,
            nodes: (v.nodes ?? []).slice(0, 5).map((n) => ({
              target: Array.isArray(n.target) ? n.target.map(String) : [],
              failureSummary: n.failureSummary
            }))
          })),
          checksCount: passes.length + violations.length
        };
      });

      if (Array.isArray(axeResult?.violations)) {
        axeViolations = axeResult.violations;
      }
      if (typeof axeResult?.checksCount === 'number') {
        axeChecksCount = Math.max(0, axeResult.checksCount);
      }
    }

    const findings: AuditFinding[] = [];
    const checksEvaluated = Math.max(6, 6 + axeChecksCount);

    if (!snap.hasLang) {
      findings.push({
        id: 'a11y-missing-lang',
        auditorId: 'a11y',
        bugClass: 'missing-document-lang',
        severity: 'P1',
        title: 'Missing <html lang> attribute',
        detail: 'Screen readers rely on the lang attribute to select accurate pronunciation rules.',
        evidence: '<html> has no non-empty lang attribute',
        url: ctx.url,
        recommendation: 'Add lang="en" (or the page language code) to the root <html> element.'
      });
    }

    if (!snap.hasMain) {
      findings.push({
        id: 'a11y-missing-main',
        auditorId: 'a11y',
        bugClass: 'missing-landmark',
        severity: 'P2',
        title: 'Missing <main> landmark',
        detail: 'A <main> landmark helps keyboard and assistive-technology users jump directly to primary content.',
        evidence: 'No <main> or role="main" element found',
        url: ctx.url,
        recommendation: 'Wrap primary page content in a <main> element.'
      });
    }

    for (const [idx, src] of snap.missingAltImgs.entries()) {
      findings.push({
        id: `a11y-missing-alt-${idx}`,
        auditorId: 'a11y',
        bugClass: 'missing-alt-text',
        severity: 'P1',
        title: 'Image missing alt attribute',
        detail: 'Images without an alt attribute are announced by raw filename or skipped ambiguously by screen readers.',
        evidence: `img[src="${src}"]`,
        url: ctx.url,
        recommendation: 'Add descriptive alt text (or alt="" if purely decorative).'
      });
    }

    for (const [idx, ctrl] of snap.unlabeledControls.entries()) {
      findings.push({
        id: `a11y-unlabeled-ctrl-${idx}`,
        auditorId: 'a11y',
        bugClass: 'unlabeled-control',
        severity: 'P1',
        title: 'Unlabeled interactive button or form control',
        detail: 'Users on screen readers or voice control cannot tell what an unlabeled control does.',
        evidence: ctrl,
        url: ctx.url,
        recommendation: 'Provide visible text, a linked <label for="...">, or an aria-label.'
      });
    }

    for (const [idx, skip] of snap.headingSkips.entries()) {
      findings.push({
        id: `a11y-heading-skip-${idx}`,
        auditorId: 'a11y',
        bugClass: 'heading-hierarchy-skip',
        severity: 'P2',
        title: `Heading hierarchy skip (${skip})`,
        detail: 'Skipping heading levels disrupts document outline navigation for assistive tech users.',
        evidence: skip,
        url: ctx.url,
        recommendation: 'Step heading levels sequentially (h1 -> h2 -> h3) and style sizes with CSS.'
      });
    }

    if (snap.missingSkipLink) {
      findings.push({
        id: 'a11y-missing-skip-link',
        auditorId: 'a11y',
        bugClass: 'missing-skip-link',
        severity: 'P2',
        title: 'Missing keyboard "Skip to main content" link',
        detail:
          'Pages with repeated header/navigation links (>= 3) should provide a skip link pointing to a real #main target id for keyboard and screen-reader users (WCAG 2.4.1).',
        evidence: 'No a[href^="#"] matching "skip" with a valid target element id found',
        url: ctx.url,
        recommendation:
          'Add an accessible skip link (<a class="skip-link" href="#main-content">Skip to main content</a>) that becomes visible on :focus-visible and targets id="main-content" on <main>.'
      });
    }

    const livePrintIssues = Array.isArray(snap.liveRegionOrPrintIssues)
      ? snap.liveRegionOrPrintIssues
      : [];
    if (livePrintIssues.length > 0) {
      findings.push({
        id: 'a11y-persistent-aria-live-and-print-chrome',
        auditorId: 'a11y',
        bugClass: 'persistent-aria-live-region-and-print-chrome',
        severity: 'P1',
        title: 'ARIA live-region persistence or @media print chrome hiding gap',
        detail: livePrintIssues.join('; '),
        evidence: livePrintIssues.join(' | ').slice(0, 220),
        url: ctx.url,
        recommendation:
          'Keep role="status" / aria-live="polite" containers persistently mounted and visible to assistive tech, and hide interactive nav/toolbar chrome inside @media print { .no-print, nav, [role="toolbar"] { display: none !important; } }.'
      });
    }

    const forcedMotionIssues = Array.isArray(snap.forcedColorsOrMotionIssues)
      ? snap.forcedColorsOrMotionIssues
      : [];
    if (forcedMotionIssues.length > 0) {
      findings.push({
        id: 'a11y-forced-colors-and-reduced-motion',
        auditorId: 'a11y',
        bugClass: 'forced-colors-and-reduced-motion-audit',
        severity: 'P1',
        title: 'Windows High Contrast (forced-colors) or prefers-reduced-motion gap',
        detail: forcedMotionIssues.join('; '),
        evidence: forcedMotionIssues.join(' | ').slice(0, 220),
        url: ctx.url,
        recommendation:
          'Add @media (forced-colors: active) focus/active border overrides using Highlight/CanvasText, and reset html { scroll-behavior: auto; } and transition-duration inside @media (prefers-reduced-motion: reduce).'
      });
    }

    const unexplainedDisabledButtons = Array.isArray(snap.unexplainedDisabledButtons)
      ? snap.unexplainedDisabledButtons
      : [];
    if (unexplainedDisabledButtons.length > 0) {
      findings.push({
        id: 'a11y-unexplained-disabled-buttons',
        auditorId: 'a11y',
        bugClass: 'live-unexplained-disabled-button',
        severity: 'P2',
        title: `Visible disabled button${unexplainedDisabledButtons.length === 1 ? '' : 's'} without explanation (${unexplainedDisabledButtons.length})`,
        detail:
          'Visible disabled buttons without a title, aria-describedby explanation, aria-busy state, or unfilled required form fields leave users guessing why an action is locked or broken.',
        evidence: unexplainedDisabledButtons.join(' | ').slice(0, 220),
        url: ctx.url,
        recommendation:
          'Provide a clear explanation via aria-describedby or title (or keep the button interactive and surface inline validation feedback when clicked).'
      });
    }

    for (const violation of axeViolations) {
      if (BASELINE_DEDUPE_AXE_RULES.has(violation.id)) continue;
      const isContrast = violation.id === 'color-contrast';
      const isSeriousOrCritical = violation.impact === 'critical' || violation.impact === 'serious';
      const severity = isSeriousOrCritical ? 'P1' : 'P2';
      const nodeCount = violation.nodes?.length ?? 0;

      findings.push({
        id: `a11y-axe-${violation.id}`,
        auditorId: 'a11y',
        bugClass: isContrast ? 'a11y-color-contrast' : 'a11y-axe-violation',
        severity,
        title: isContrast
          ? `Insufficient WCAG AA color contrast (${nodeCount || 1} element${nodeCount === 1 ? '' : 's'})`
          : `WCAG rule violation (${violation.id}): ${violation.help}`,
        detail: violation.description || violation.help,
        evidence: formatAxeEvidence(violation),
        url: ctx.url,
        recommendation: isContrast
          ? 'Adjust foreground or background colors to meet WCAG 2.1 AA contrast ratios (>= 4.5:1 normal text, >= 3:1 large text).'
          : violation.helpUrl
            ? `${violation.help}. Reference: ${violation.helpUrl}`
            : violation.help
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
