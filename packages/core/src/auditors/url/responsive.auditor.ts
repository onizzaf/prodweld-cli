import fs from 'node:fs';
import path from 'node:path';
import { verifyPrintMediaQuality } from '../../report/pdfQualityVerifier.js';
import type { AuditFinding, ProdWeldUrlAuditor, SemanticDomSnapshot } from '../../types.js';
import { SEMANTIC_DOM_SNAPSHOT_SCRIPT } from '../../report/semanticDomDiff.js';

const VIEWPORTS = [
  { name: 'desktop', width: 1440, height: 900, checkTapTargets: false },
  { name: 'split-screen', width: 1024, height: 768, checkTapTargets: false },
  { name: 'tablet', width: 768, height: 1024, checkTapTargets: false },
  { name: 'mobile', width: 390, height: 844, checkTapTargets: true }
] as const;

interface GeometryCollision {
  kind: 'clipped-container' | 'sibling-text-overlap' | 'svg-text-overflow' | 'svg-text-collision';
  detail: string;
  evidence: string;
}

interface StatefulControlSnapshot {
  id: string;
  ariaLabel: string;
  visibleText: string;
  hiddenStateText: string;
  hasIcon: boolean;
}

interface MobileWorkspaceStarvation {
  stackedChromePx: number;
  workspaceTopPx: number;
  workspaceTag: string;
}

interface MobileDesktopHintHit {
  text: string;
  matchedPhrase: string;
  tag: string;
}

interface ViewportProbePayload {
  scrollWidth: number;
  innerWidth: number;
  tinyTargets: Array<{ label: string; w: number; h: number }>;
  svgTinyTargets?: Array<{ label: string; w: number; h: number }>;
  collisions: GeometryCollision[];
  stickyChromeHeight?: number;
  innerHeight?: number;
  initialScrollY?: number;
  hasUrlHash?: boolean;
  statefulControls?: StatefulControlSnapshot[];
  workspaceFoldStarvation?: MobileWorkspaceStarvation | null;
  desktopInteractionHints?: MobileDesktopHintHit[];
}

interface SecondaryTabTouchIssue {
  tabLabel: string;
  controlLabel: string;
  w: number;
  h: number;
  isSvg: boolean;
}

function buildViewportProbeScript(checkTapTargets: boolean, vpName: string, minTapPx = 23.5): string {
  return `((checkTapTargets, vpName, minTapPx) => {
  const scrollWidth = document.documentElement.scrollWidth;
  const innerWidth = window.innerWidth;
  const tinyTargets = [];
  const svgTinyTargets = [];
  const collisions = [];

  const isVisible = (el, st, r) => {
    if (!st || !r) return false;
    if (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity || '1') === 0) return false;
    if (r.width <= 1.5 && r.height <= 1.5 && st.overflow === 'hidden') return false;
    if (r.width <= 1 || r.height <= 1) return false;
    if (r.right <= 0 || r.bottom <= 0) return false;
    if (st.clip === 'rect(0px, 0px, 0px, 0px)' || st.clipPath === 'inset(50%)') return false;
    return true;
  };

  if (checkTapTargets) {
    const selectors = 'button, a[href], input:not([type="hidden"]), select, textarea, [role="button"]';
    const els = [...document.querySelectorAll(selectors)];
    for (const el of els) {
      const style = window.getComputedStyle(el);
      const rect = el.getBoundingClientRect();
      if (!isVisible(el, style, rect)) continue;

      const isSvgRoleBtn = Boolean(el.closest('svg')) && el.getAttribute('role') === 'button';
      if (isSvgRoleBtn) {
        if (rect.height < 43.5 || rect.width < 43.5) {
          const label =
            (el.textContent || '').replace(/\\s+/g, ' ').trim().slice(0, 40) ||
            el.getAttribute('aria-label') ||
            el.tagName.toLowerCase();
          if (svgTinyTargets.length < 10) {
            svgTinyTargets.push({ label, w: Math.round(rect.width), h: Math.round(rect.height) });
          }
        }
        if (tinyTargets.length >= 10 && svgTinyTargets.length >= 10) break;
        continue;
      }

      // WCAG 2.2 AA SC 2.5.8 Inline exception: exempt inline text links constrained by line-height
      // (including plain unstyled text-only <a> links inside flex/block wrappers with no button styling or icon children)
      const linkText = (el.textContent || '').replace(/\\s+/g, ' ').trim();
      const hasTransparentBgOf = (s) =>
        !s.backgroundColor ||
        s.backgroundColor === 'transparent' ||
        s.backgroundColor === 'rgba(0, 0, 0, 0)';
      const hasNoBorderOf = (s) =>
        parseFloat(s.borderTopWidth || '0') === 0 &&
        parseFloat(s.borderBottomWidth || '0') === 0 &&
        parseFloat(s.borderLeftWidth || '0') === 0 &&
        parseFloat(s.borderRightWidth || '0') === 0;
      const hasOnlyPlainTextChildren = () => {
        if (el.children.length === 0) return true;
        if (el.querySelector('img, svg, canvas, video, picture, iframe')) return false;
        for (const child of el.querySelectorAll('*')) {
          const cst = window.getComputedStyle(child);
          if (!hasTransparentBgOf(cst) || !hasNoBorderOf(cst)) return false;
        }
        return true;
      };
      const isPlainTextOnlyAnchor =
        el.tagName === 'A' &&
        linkText.length >= 2 &&
        hasTransparentBgOf(style) &&
        hasNoBorderOf(style) &&
        rect.width >= 44 &&
        hasOnlyPlainTextChildren();
      const isInlineTextLink =
        el.tagName === 'A' &&
        linkText.length >= 2 &&
        (style.display === 'inline' || isPlainTextOnlyAnchor);
      if (isInlineTextLink) continue;

      // WCAG 2.2 AA SC 2.5.8 minimum target size: 24x24 CSS px on mobile touch viewports
      if (rect.height < minTapPx || rect.width < minTapPx) {
        const label =
          linkText.slice(0, 40) ||
          el.getAttribute('aria-label') ||
          el.getAttribute('title') ||
          el.tagName.toLowerCase();
        if (tinyTargets.length < 10) {
          tinyTargets.push({ label, w: Math.round(rect.width), h: Math.round(rect.height) });
        }
        if (tinyTargets.length >= 10 && svgTinyTargets.length >= 10) break;
      }
    }
  }

  const SR_ONLY_CLASS_RE = /(?:^|\\s)(?:sr-only|visually-hidden|govuk-visually-hidden|screen-reader-text|screen-reader-only|u-visually-hidden|a11y-hidden)(?:\\s|$)/i;
  const isVisuallyHiddenEl = (node, nodeStyle) => {
    if (!node || !nodeStyle) return false;
    const cls = typeof node.className === 'string' ? node.className : '';
    if (cls && SR_ONLY_CLASS_RE.test(cls)) return true;
    if (nodeStyle.clip === 'rect(0px, 0px, 0px, 0px)' || nodeStyle.clipPath === 'inset(50%)') return true;
    const w = parseFloat(nodeStyle.width || '99');
    const h = parseFloat(nodeStyle.height || '99');
    if (w <= 1.5 && h <= 1.5 && (nodeStyle.overflow === 'hidden' || nodeStyle.overflowX === 'hidden')) return true;
    if (Math.abs(parseFloat(nodeStyle.textIndent || '0')) >= 100) return true;
    return false;
  };

  // 1. Clipped non-scrolling containers (overflow-x: hidden|clip with scrollWidth > clientWidth + 2)
  const clipCandidates = document.querySelectorAll('div, section, article, aside, p, h1, h2, h3, h4, h5, h6, span, li, td, th, button, a, label');
  for (const el of clipCandidates) {
    if (collisions.length >= 8) break;
    const st = window.getComputedStyle(el);
    if (st.overflowX !== 'hidden' && st.overflowX !== 'clip') continue;
    if (st.textOverflow === 'ellipsis') continue;
    if (el.clientWidth <= 4 || el.scrollWidth <= el.clientWidth + 2) continue;
    if (isVisuallyHiddenEl(el, st)) continue;
    const r = el.getBoundingClientRect();
    if (!isVisible(el, st, r)) continue;
    const txt = (el.textContent || '').replace(/\\s+/g, ' ').trim();
    if (!txt) continue;
    // Skip root wrappers whose overflow is already reported by documentElement scrollWidth
    if (el === document.body || el === document.documentElement) continue;
    // Exempt containers whose overflow comes solely from sr-only / visually-hidden descendants (e.g., icon buttons with hidden screen-reader text)
    let hasHiddenDescendant = false;
    let visibleContentOverflows = false;
    const hiddenAncestors = new Set();
    for (const desc of el.querySelectorAll('*')) {
      let insideHidden = false;
      let anc = desc.parentElement;
      while (anc && anc !== el) {
        if (hiddenAncestors.has(anc)) {
          insideHidden = true;
          break;
        }
        anc = anc.parentElement;
      }
      if (insideHidden) continue;
      const dst = window.getComputedStyle(desc);
      if (isVisuallyHiddenEl(desc, dst)) {
        hasHiddenDescendant = true;
        hiddenAncestors.add(desc);
      } else {
        const dr = desc.getBoundingClientRect();
        if (dr.width > 1 && dr.height > 1 && (dr.right > r.right + 2 || dr.left < r.left - 2)) {
          visibleContentOverflows = true;
        }
      }
    }
    if (hasHiddenDescendant && !visibleContentOverflows) {
      let directTextOverflows = false;
      for (const cn of el.childNodes) {
        if (cn.nodeType === 3 && (cn.textContent || '').trim().length > 0) {
          try {
            const range = document.createRange();
            range.selectNodeContents(cn);
            const tr = range.getBoundingClientRect();
            if (tr.right > r.right + 2 || tr.left < r.left - 2) {
              directTextOverflows = true;
              break;
            }
          } catch {}
        }
      }
      if (!directTextOverflows) continue;
    }
    // Skip if a child itself is also clipped (report deepest clipped node)
    let childClipped = false;
    for (const child of el.children) {
      const cst = window.getComputedStyle(child);
      if ((cst.overflowX === 'hidden' || cst.overflowX === 'clip') && child.scrollWidth > child.clientWidth + 2) {
        childClipped = true;
        break;
      }
    }
    if (childClipped) continue;
    collisions.push({
      kind: 'clipped-container',
      detail: 'Clipped non-scrolling container "' + txt.slice(0, 36) + '" overflows horizontally (scrollWidth ' + Math.round(el.scrollWidth) + 'px > clientWidth ' + Math.round(el.clientWidth) + 'px)',
      evidence: '<' + el.tagName.toLowerCase() + '> scrollWidth=' + Math.round(el.scrollWidth) + ' > clientWidth=' + Math.round(el.clientWidth)
    });
  }

  // 2. Sibling text-over-text overlap (> 15% of smaller element area)
  const parents = new Set();
  const textEls = document.querySelectorAll('p, h1, h2, h3, h4, h5, h6, span, a, button, label, li, div');
  for (const el of textEls) {
    if (el.parentElement) parents.add(el.parentElement);
  }
  for (const parent of parents) {
    if (collisions.length >= 12) break;
    const children = [...parent.children];
    if (children.length < 2 || children.length > 40) continue;
    const visibleBoxes = [];
    for (const ch of children) {
      if (ch.tagName === 'SVG' || ch.tagName === 'SCRIPT' || ch.tagName === 'STYLE') continue;
      const st = window.getComputedStyle(ch);
      if (st.position === 'fixed' || st.position === 'sticky') continue;
      const r = ch.getBoundingClientRect();
      if (!isVisible(ch, st, r)) continue;
      // Focus on leaf or direct text-bearing elements to avoid nested layout container noise
      const hasDirectText = [...ch.childNodes].some((n) => n.nodeType === 3 && (n.textContent || '').trim().length > 0);
      const isSimpleLeaf = ch.children.length === 0 && (ch.textContent || '').trim().length > 0;
      if (!hasDirectText && !isSimpleLeaf) continue;
      const label = (ch.textContent || '').replace(/\\s+/g, ' ').trim().slice(0, 28);
      if (!label) continue;
      const hasTransform = Boolean(st.transform && st.transform !== 'none');
      const hasNegMargin =
        parseFloat(st.marginTop || '0') < -1 ||
        parseFloat(st.marginRight || '0') < -1 ||
        parseFloat(st.marginBottom || '0') < -1 ||
        parseFloat(st.marginLeft || '0') < -1;
      const rawRects = [...ch.getClientRects()].filter((fr) => fr.width > 1 && fr.height > 1);
      const rects = rawRects.length > 0 ? rawRects : [r];
      visibleBoxes.push({
        el: ch,
        r,
        rects,
        display: st.display,
        position: st.position,
        hasTransform,
        hasNegMargin,
        label
      });
    }
    for (let i = 0; i < visibleBoxes.length && collisions.length < 12; i++) {
      for (let j = i + 1; j < visibleBoxes.length && collisions.length < 12; j++) {
        const a = visibleBoxes[i];
        const b = visibleBoxes[j];
        const aNormalInline = a.display === 'inline' && a.position === 'static' && !a.hasTransform && !a.hasNegMargin;
        const bNormalInline = b.display === 'inline' && b.position === 'static' && !b.hasTransform && !b.hasNegMargin;
        if (aNormalInline && bNormalInline) continue;
        let maxRatio = 0;
        for (const ra of a.rects) {
          for (const rb of b.rects) {
            const iw = Math.min(ra.right, rb.right) - Math.max(ra.left, rb.left);
            const ih = Math.min(ra.bottom, rb.bottom) - Math.max(ra.top, rb.top);
            if (iw <= 0 || ih <= 0) continue;
            const minArea = Math.min(ra.width * ra.height, rb.width * rb.height);
            if (minArea <= 0) continue;
            const ratio = (iw * ih) / minArea;
            if (ratio > maxRatio) maxRatio = ratio;
          }
        }
        if (maxRatio > 0.15) {
          collisions.push({
            kind: 'sibling-text-overlap',
            detail: 'Sibling text elements "' + a.label + '" and "' + b.label + '" overlap by ' + Math.round(maxRatio * 100) + '%',
            evidence: 'overlapRatio=' + (maxRatio * 100).toFixed(1) + '% (>15%)'
          });
        }
      }
    }
  }

  // 3. SVG <text> overflow outside <svg> bounds or colliding with sibling <text> / strokes
  const svgs = document.querySelectorAll('svg');
  for (const svg of svgs) {
    if (collisions.length >= 16) break;
    const svgSt = window.getComputedStyle(svg);
    const sr = svg.getBoundingClientRect();
    if (!isVisible(svg, svgSt, sr) || sr.width < 12 || sr.height < 12) continue;
    const texts = [...svg.querySelectorAll('text')];
    if (texts.length === 0) continue;

    const textRects = [];
    for (const t of texts) {
      const tst = window.getComputedStyle(t);
      const tr = t.getBoundingClientRect();
      if (!isVisible(t, tst, tr)) continue;
      const txt = (t.textContent || '').replace(/\\s+/g, ' ').trim().slice(0, 32);
      if (!txt) continue;
      textRects.push({ t, r: tr, area: tr.width * tr.height, txt });

      if (tr.left < sr.left - 2 || tr.right > sr.right + 2 || tr.top < sr.top - 2 || tr.bottom > sr.bottom + 2) {
        collisions.push({
          kind: 'svg-text-overflow',
          detail: 'SVG <text> "' + txt + '" overflows its parent <svg> bounds',
          evidence: 'text=(' + Math.round(tr.left) + ',' + Math.round(tr.top) + ',' + Math.round(tr.right) + ',' + Math.round(tr.bottom) + ') outside svg=(' + Math.round(sr.left) + ',' + Math.round(sr.top) + ',' + Math.round(sr.right) + ',' + Math.round(sr.bottom) + ')'
        });
      }
    }

    // SVG text-over-text overlap
    for (let i = 0; i < textRects.length && collisions.length < 16; i++) {
      for (let j = i + 1; j < textRects.length && collisions.length < 16; j++) {
        const a = textRects[i];
        const b = textRects[j];
        const iw = Math.min(a.r.right, b.r.right) - Math.max(a.r.left, b.r.left);
        const ih = Math.min(a.r.bottom, b.r.bottom) - Math.max(a.r.top, b.r.top);
        if (iw > 0 && ih > 0) {
          const ratio = (iw * ih) / Math.min(a.area, b.area);
          if (ratio > 0.15) {
            collisions.push({
              kind: 'svg-text-collision',
              detail: 'SVG <text> labels "' + a.txt + '" and "' + b.txt + '" overlap by ' + Math.round(ratio * 100) + '%',
              evidence: 'svgTextOverlap=' + (ratio * 100).toFixed(1) + '%'
            });
          }
        }
      }
    }

    // SVG text vs stroke-only line/path collision
    const strokes = [...svg.querySelectorAll('line, polyline, path')];
    for (const sEl of strokes) {
      if (collisions.length >= 16) break;
      const sst = window.getComputedStyle(sEl);
      if (sst.display === 'none' || sst.visibility === 'hidden') continue;
      if (!sst.stroke || sst.stroke === 'none') continue;
      if (sst.fill && sst.fill !== 'none' && sst.fill !== 'rgba(0, 0, 0, 0)' && sst.fill !== 'transparent') continue;
      const br = sEl.getBoundingClientRect();
      if (br.width === 0 && br.height === 0) continue;
      const isLineLike = sEl.tagName.toLowerCase() === 'line' || br.height <= 6 || br.width <= 6;
      for (const trObj of textRects) {
        const innerLeft = trObj.r.left + 2;
        const innerRight = trObj.r.right - 2;
        const innerTop = trObj.r.top + 2;
        const innerBottom = trObj.r.bottom - 2;
        if (innerRight <= innerLeft || innerBottom <= innerTop) continue;
        // Skip strokes that surround the text box like an outline frame
        const wrapsText = br.left <= trObj.r.left && br.right >= trObj.r.right && br.top <= trObj.r.top && br.bottom >= trObj.r.bottom;
        if (wrapsText && !isLineLike) continue;
        const overlapsCore = br.right > innerLeft && br.left < innerRight && br.bottom > innerTop && br.top < innerBottom;
        if (overlapsCore) {
          collisions.push({
            kind: 'svg-text-collision',
            detail: 'SVG stroke <' + sEl.tagName.toLowerCase() + '> collides with <text> "' + trObj.txt + '"',
            evidence: 'stroke intersects interior of SVG <text> "' + trObj.txt + '"'
          });
          break;
        }
      }
    }
  }

  // 4. Sticky/fixed top + bottom chrome height & initial-load scroll position
  const innerHeight = window.innerHeight;
  const stickyEls = [...document.querySelectorAll('header, nav, footer, div, section, aside, [role="banner"], [role="navigation"]')];
  const countedSticky = [];
  let stickyChromeHeight = 0;
  for (const el of stickyEls) {
    if (el.matches('dialog, [role="dialog"], [aria-modal="true"]') || el.closest('dialog, [role="dialog"], [aria-modal="true"]')) continue;
    const st = window.getComputedStyle(el);
    if (st.position !== 'fixed' && st.position !== 'sticky') continue;
    const r = el.getBoundingClientRect();
    if (!isVisible(el, st, r)) continue;
    if (r.height <= 0 || r.width < innerWidth * 0.6) continue;
    const isTopBar = r.top <= 40 && r.bottom > 0;
    const isBottomBar = r.bottom >= innerHeight - 40 && r.top < innerHeight;
    if (!isTopBar && !isBottomBar) continue;
    if (countedSticky.some((ancestor) => ancestor.contains(el))) continue;
    countedSticky.push(el);
    const visibleTop = Math.max(0, r.top);
    const visibleBottom = Math.min(innerHeight, r.bottom);
    const clampedHeight = Math.max(0, visibleBottom - visibleTop);
    stickyChromeHeight = Math.min(innerHeight, stickyChromeHeight + Math.round(clampedHeight));
  }

  const initialScrollY = Math.round(window.scrollY || document.documentElement.scrollTop || 0);
  const hasUrlHash = Boolean(window.location && window.location.hash && window.location.hash.length > 1);

  // 5. Stateful control visible-label snapshot on desktop & mobile (detects speed/mode/toggle
  // state text hidden via display:none at 390px leaving an ambiguous unlabeled icon).
  const statefulControls = [];
  if (vpName === 'desktop' || vpName === 'mobile') {
    const STATE_VALUE_RE = /(?:(?:^|[^A-Za-z0-9_])\\d+(?:\\.\\d+)?\\s*[x×%](?![A-Za-z0-9_])|\\b(?:0\\.5|1\\.5|1x|2x|slow-?mo|turbo)\\b|^(?:on|off|enabled|disabled|public|private|compact|full|auto|manual|en|es)$)/i;
    const collectButtonTexts = (btn) => {
      const visibleParts = [];
      const hiddenParts = [];
      const walker = document.createTreeWalker(btn, NodeFilter.SHOW_TEXT);
      let node = walker.nextNode();
      while (node) {
        const raw = (node.textContent || '').replace(/\\s+/g, ' ').trim();
        if (raw) {
          const parent = node.parentElement;
          if (parent) {
            // Skip decorative/non-visible SVG metadata (<title>, <desc>) and aria-hidden icon glyphs
            let ignoreDecorative = false;
            let hidden = false;
            let cur = parent;
            while (cur && cur !== btn) {
              const tag = cur.tagName ? cur.tagName.toLowerCase() : '';
              if (
                tag === 'svg' ||
                tag === 'style' ||
                tag === 'script' ||
                tag === 'noscript' ||
                cur.getAttribute('aria-hidden') === 'true'
              ) {
                ignoreDecorative = true;
                break;
              }
              const cst = window.getComputedStyle(cur);
              const cr = cur.getBoundingClientRect();
              if (
                cst.display === 'none' ||
                cst.visibility === 'hidden' ||
                parseFloat(cst.opacity || '1') === 0 ||
                (cr.width < 1 && cr.height < 1) ||
                (cr.width <= 1.5 && cr.height <= 1.5 && cst.overflow === 'hidden')
              ) {
                hidden = true;
                break;
              }
              cur = cur.parentElement;
            }
            if (!ignoreDecorative) {
              if (hidden) hiddenParts.push(raw);
              else visibleParts.push(raw);
            }
          }
        }
        node = walker.nextNode();
      }
      return {
        visibleText: visibleParts.join(' ').trim(),
        hiddenText: hiddenParts.join(' ').trim()
      };
    };

    const btns = [...document.querySelectorAll('button, [role="button"]')];
    let stIdx = 0;
    for (const btn of btns) {
      if (statefulControls.length >= 24) break;
      const st = window.getComputedStyle(btn);
      const r = btn.getBoundingClientRect();
      if (!isVisible(btn, st, r)) continue;
      const hasIcon = Boolean(btn.querySelector('svg, img, [aria-hidden="true"]'));
      if (!hasIcon) continue;

      const texts = collectButtonTexts(btn);
      const hasStatefulAttr =
        btn.hasAttribute('aria-pressed') ||
        btn.hasAttribute('aria-checked') ||
        btn.hasAttribute('data-state') ||
        Boolean(btn.querySelector('[data-state-label]'));
      const fullText = (texts.visibleText || texts.hiddenText).trim();
      const isStatefulText =
        STATE_VALUE_RE.test(fullText) ||
        (hasStatefulAttr && Boolean(btn.querySelector('[data-state-label]')));

      if (vpName === 'desktop') {
        if (!texts.visibleText || !isStatefulText) continue;
        const marker = 'pw-sc-' + stIdx++;
        btn.setAttribute('data-pw-stateful-ctrl', marker);
        statefulControls.push({
          id: marker,
          ariaLabel: (btn.getAttribute('aria-label') || btn.getAttribute('title') || texts.visibleText).trim().slice(0, 80),
          visibleText: texts.visibleText.slice(0, 40),
          hiddenStateText: '',
          hasIcon: true
        });
      } else {
        const existingId = btn.getAttribute('data-pw-stateful-ctrl');
        const directHiddenStateful =
          !texts.visibleText &&
          texts.hiddenText &&
          (STATE_VALUE_RE.test(texts.hiddenText) ||
            (hasStatefulAttr && Boolean(btn.querySelector('[data-state-label]'))));
        if (!existingId && !directHiddenStateful) continue;
        statefulControls.push({
          id: existingId || ('pw-sc-mob-' + stIdx++),
          ariaLabel: (btn.getAttribute('aria-label') || btn.getAttribute('title') || texts.hiddenText || texts.visibleText).trim().slice(0, 80),
          visibleText: texts.visibleText.slice(0, 40),
          hiddenStateText: texts.hiddenText.slice(0, 40),
          hasIcon: true
        });
        if (existingId) {
          btn.removeAttribute('data-pw-stateful-ctrl');
        }
      }
    }
  }

  // 6. Mobile workspace fold starvation & desktop-only interaction hints (390x844 only)
  let workspaceFoldStarvation = null;
  const desktopInteractionHints = [];
  if (vpName === 'mobile') {
    const mainEl = document.querySelector('main');
    if (mainEl) {
      const FOOTER_OR_CONTACT_RE = /\\b(?:contact|newsletter|subscribe|footer|feedback|intake|waitlist|lead|support|inquiry|faq|pricing)\\b/i;
      const isExcludedSection = (el) => {
        if (el.closest('footer, [role="contentinfo"], dialog, [role="dialog"], [aria-modal="true"]')) return true;
        const sec = el.closest('section, article');
        if (!sec) return false;
        const attrs = ((sec.id || '') + ' ' + (sec.className || '') + ' ' + (sec.getAttribute('aria-label') || '')).slice(0, 160);
        if (FOOTER_OR_CONTACT_RE.test(attrs)) return true;
        const heading = sec.querySelector('h1, h2, h3');
        if (heading && FOOTER_OR_CONTACT_RE.test((heading.textContent || '').slice(0, 120))) return true;
        return false;
      };

      let workspaceEl = null;
      const CHROME_ANCESTOR_SEL =
        'header, nav, [role="banner"], [role="navigation"], [role="toolbar"], [role="tablist"], .toolbar, .controls, [data-toolbar]';
      const wsCandidates = [
        ...mainEl.querySelectorAll(
          'canvas, form, textarea, [contenteditable="true"], [role="application"], input:not([type="hidden"]):not([type="checkbox"]):not([type="radio"]):not([type="range"]):not([type="color"])'
        )
      ];
      for (const cand of wsCandidates) {
        if (isExcludedSection(cand)) continue;
        if (cand.closest(CHROME_ANCESTOR_SEL)) continue;
        const st = window.getComputedStyle(cand);
        const r = cand.getBoundingClientRect();
        if (!isVisible(cand, st, r)) continue;
        if (cand.tagName === 'CANVAS' && (r.width < 120 || r.height < 80)) continue;
        if (
          (cand.getAttribute('contenteditable') === 'true' || cand.getAttribute('role') === 'application') &&
          (r.width < 120 || r.height < 60)
        ) {
          continue;
        }
        workspaceEl = cand;
        break;
      }

      if (workspaceEl) {
        const wsRect = workspaceEl.getBoundingClientRect();
        const wsTop = Math.round(wsRect.top + (window.scrollY || 0));
        if (wsTop >= 844) {
          const chromeBands = [];
          const chromeCandidates = [
            ...document.querySelectorAll('header, nav, [role="banner"], [role="navigation"], [role="toolbar"], [role="tablist"], .toolbar, .controls, [data-toolbar]'),
            ...mainEl.querySelectorAll('div, section, fieldset')
          ];
          const seenChrome = new Set();
          for (const el of chromeCandidates) {
            if (seenChrome.has(el) || el === workspaceEl || el.contains(workspaceEl) || workspaceEl.contains(el)) continue;
            if (el.closest('footer, dialog, [role="dialog"], [aria-modal="true"]')) continue;
            const st = window.getComputedStyle(el);
            const r = el.getBoundingClientRect();
            if (!isVisible(el, st, r)) continue;
            const absTop = r.top + (window.scrollY || 0);
            const absBottom = r.bottom + (window.scrollY || 0);
            if (absBottom > wsTop + 8 || r.height < 16) continue;
            const isExplicitChrome = el.matches('header, nav, [role="banner"], [role="navigation"], [role="toolbar"], [role="tablist"], .toolbar, .controls, [data-toolbar]');
            if (!isExplicitChrome) {
              const interactiveCount = el.querySelectorAll('button, select, [role="tab"], input[type="radio"], input[type="checkbox"]').length;
              if (interactiveCount < 2) continue;
              // Skip marketing/editorial hero sections containing long prose paragraphs
              const proseLen = [...el.querySelectorAll('p')].reduce((acc, p) => acc + (p.textContent || '').trim().length, 0);
              if (proseLen >= 180) continue;
              if (el.querySelector('h1')) continue;
            }
            seenChrome.add(el);
            chromeBands.push([Math.max(0, absTop), Math.min(wsTop, absBottom)]);
          }

          // Merge overlapping vertical chrome intervals so nested header/nav/control wrappers are never double-counted
          chromeBands.sort((a, b) => a[0] - b[0]);
          let stackedChromePx = 0;
          let curStart = -1;
          let curEnd = -1;
          for (const band of chromeBands) {
            if (curStart < 0) {
              curStart = band[0];
              curEnd = band[1];
            } else if (band[0] <= curEnd) {
              curEnd = Math.max(curEnd, band[1]);
            } else {
              stackedChromePx += curEnd - curStart;
              curStart = band[0];
              curEnd = band[1];
            }
          }
          if (curStart >= 0) stackedChromePx += curEnd - curStart;
          stackedChromePx = Math.round(stackedChromePx);

          if (stackedChromePx >= 480) {
            workspaceFoldStarvation = {
              stackedChromePx,
              workspaceTopPx: wsTop,
              workspaceTag: workspaceEl.tagName.toLowerCase()
            };
          }
        }
      }
    }

    const DESKTOP_HINT_RE = /\\b(?:drag\\s+(?:and\\s+drop\\s+)?to\\b|right[- ]click\\b|hover\\s+over\\b|press\\s+(?:ctrl|cmd|⌘)\\s*\\+)/i;
    const TOUCH_EQUIV_RE = /\\b(?:tap|touch|long[- ]press)\\b/i;
    const QUOTED_EXCERPT_RE = /(^|[\\s([:])"[^"\\n]{1,120}"|“[^”\\n]{1,120}”|\\x60[^\\x60\\n]{1,120}\\x60/g;
    const extractTextExcludingCode = (node) => {
      const clone = node.cloneNode(true);
      for (const rm of clone.querySelectorAll('code, pre, samp, script, style')) {
        rm.remove();
      }
      return (clone.textContent || '').replace(/\\s+/g, ' ').trim();
    };
    const hintCandidates = document.querySelectorAll('p, span, div, small, label, figcaption, button, li, [role="note"], [role="status"]');
    const seenHintTexts = new Set();
    for (const el of hintCandidates) {
      if (desktopInteractionHints.length >= 4) break;
      if (el.closest('code, pre, kbd, samp, blockquote, q, script, style')) continue;
      const enclosingArticle = el.closest('article');
      if (
        enclosingArticle &&
        (enclosingArticle.textContent || '').trim().length >= 900 &&
        enclosingArticle.querySelectorAll('p').length >= 3
      ) {
        continue;
      }
      const st = window.getComputedStyle(el);
      const r = el.getBoundingClientRect();
      if (!isVisible(el, st, r)) continue;
      const hasDirectText = [...el.childNodes].some((n) => n.nodeType === 3 && (n.textContent || '').trim().length > 0);
      if (!hasDirectText && el.children.length > 0) continue;
      const text = extractTextExcludingCode(el);
      if (!text || text.length > 260) continue;
      const unquotedText = text.replace(QUOTED_EXCERPT_RE, '$1 ');
      const m = DESKTOP_HINT_RE.exec(unquotedText);
      if (!m) continue;
      const block = el.closest('p, label, li, figcaption, [role="note"], [role="status"]') || el;
      const blockText = extractTextExcludingCode(block);
      if (blockText.length > 280) continue;
      if (TOUCH_EQUIV_RE.test(blockText)) continue;
      const normKey = blockText.toLowerCase();
      if (seenHintTexts.has(normKey)) continue;
      seenHintTexts.add(normKey);
      desktopInteractionHints.push({
        text: blockText.slice(0, 140),
        matchedPhrase: m[0],
        tag: el.tagName.toLowerCase()
      });
    }
  }

  return { scrollWidth, innerWidth, innerHeight, tinyTargets, svgTinyTargets, collisions, stickyChromeHeight, initialScrollY, hasUrlHash, statefulControls, workspaceFoldStarvation, desktopInteractionHints };
})(${checkTapTargets ? 'true' : 'false'}, ${JSON.stringify(vpName)}, ${minTapPx})`;
}

const SECONDARY_TAB_TOUCH_PROBE_SCRIPT = `(async () => {
  const issues = [];
  const isVisible = (el, st, r) => {
    if (!st || !r) return false;
    if (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity || '1') === 0) return false;
    if (r.width <= 1.5 && r.height <= 1.5 && st.overflow === 'hidden') return false;
    if (r.width <= 1 || r.height <= 1) return false;
    if (r.right <= 0 || r.bottom <= 0) return false;
    return true;
  };
  const scanActiveControls = (tabLabel) => {
    const els = [...document.querySelectorAll('button, [role="button"], svg [role="button"]')];
    for (const el of els) {
      if (issues.length >= 10) break;
      if (el.getAttribute('role') === 'tab') continue;
      const st = window.getComputedStyle(el);
      const r = el.getBoundingClientRect();
      if (!isVisible(el, st, r)) continue;
      if (r.width < 43.5 || r.height < 43.5) {
        const label =
          (el.textContent || '').replace(/\\s+/g, ' ').trim().slice(0, 40) ||
          el.getAttribute('aria-label') ||
          el.tagName.toLowerCase();
        issues.push({
          tabLabel,
          controlLabel: label,
          w: Math.round(r.width),
          h: Math.round(r.height),
          isSvg: Boolean(el.closest('svg'))
        });
      }
    }
  };

  const initialTab = document.querySelector('[role="tab"][aria-selected="true"]');
  const secondaryTabs = [...document.querySelectorAll('[role="tab"]:not([aria-selected="true"])')].slice(0, 4);
  for (const tab of secondaryTabs) {
    const st = window.getComputedStyle(tab);
    const r = tab.getBoundingClientRect();
    if (!isVisible(tab, st, r)) continue;
    const tabLabel = (tab.textContent || tab.getAttribute('aria-label') || 'secondary-tab').trim().slice(0, 32);
    try {
      tab.click();
      await new Promise((res) => setTimeout(res, 50));
      scanActiveControls(tabLabel);
    } catch {}
  }
  if (initialTab && typeof initialTab.click === 'function') {
    try {
      initialTab.click();
      await new Promise((res) => setTimeout(res, 30));
    } catch {}
  }

  const queryTabUrls = [];
  for (const a of [...document.querySelectorAll('a[href*="tab="]')]) {
    if (queryTabUrls.length >= 3) break;
    const href = a.getAttribute('href');
    if (!href) continue;
    try {
      const resolved = new URL(href, window.location.href);
      if (resolved.origin !== window.location.origin) continue;
      if (resolved.href === window.location.href) continue;
      if (!queryTabUrls.some((u) => u.url === resolved.href)) {
        queryTabUrls.push({
          url: resolved.href,
          label: (a.textContent || resolved.searchParams.get('tab') || 'tab').trim().slice(0, 32)
        });
      }
    } catch {}
  }

  return { issues, queryTabUrls };
})()`;

const MOBILE_KEYBOARD_OCCLUSION_PROBE_SCRIPT = `(() => {
  const isVisible = (el) => {
    const st = window.getComputedStyle(el);
    const r = el.getBoundingClientRect();
    return (
      st.display !== 'none' &&
      st.visibility !== 'hidden' &&
      parseFloat(st.opacity || '1') > 0 &&
      r.width > 4 &&
      r.height > 4
    );
  };

  const CTA_TEXT_RE = /\\b(?:pay|checkout|subscribe|continue|submit|sign\\s*(?:in|up)|complete\\s*order|place\\s*order|buy\\s*now)\\b/i;
  const inputs = Array.from(
    document.querySelectorAll('form input:not([type="hidden"]):not([type="checkbox"]):not([type="radio"]):not([type="submit"]):not([type="button"]), form textarea')
  ).filter(isVisible);
  if (inputs.length === 0) return { checked: false, occluded: false, reason: '', label: '' };

  const firstInput = inputs[0];
  const form = firstInput.closest('form');
  if (!form) return { checked: false, occluded: false, reason: '', label: '' };

  const ctaCandidates = Array.from(form.querySelectorAll('button, input[type="submit"]')).filter((el) => {
    if (el.disabled || !isVisible(el)) return false;
    const type = (el.getAttribute('type') || '').toLowerCase();
    const txt = (el.textContent || el.value || el.getAttribute('aria-label') || '').trim();
    return type === 'submit' || CTA_TEXT_RE.test(txt);
  });
  if (ctaCandidates.length === 0) return { checked: false, occluded: false, reason: '', label: '' };

  const cta = ctaCandidates[0];
  const ctaLabel = (cta.textContent || cta.value || cta.getAttribute('aria-label') || 'Submit').trim().slice(0, 48);

  // Focus input without ever submitting the form
  try {
    firstInput.focus({ preventScroll: true });
  } catch {
    firstInput.focus();
  }

  const vpH = window.innerHeight;
  const ctaRect = cta.getBoundingClientRect();

  // Case 1: CTA is trapped below the 460px keyboard-compressed viewport AND cannot be scrolled into view
  if (ctaRect.top >= vpH - 4) {
    let lockedAncestor = false;
    let cur = cta.parentElement;
    while (cur) {
      const st = window.getComputedStyle(cur);
      if (
        (st.overflowY === 'hidden' || st.overflowY === 'clip' || st.overflow === 'hidden') &&
        cur.scrollHeight > cur.clientHeight + 2
      ) {
        lockedAncestor = true;
        break;
      }
      cur = cur.parentElement;
    }
    const docOverflowY = window.getComputedStyle(document.documentElement).overflowY;
    const bodyOverflowY = window.getComputedStyle(document.body).overflowY;
    const docLocked =
      docOverflowY === 'hidden' ||
      bodyOverflowY === 'hidden' ||
      document.documentElement.scrollHeight <= vpH + 2;

    if (lockedAncestor || docLocked) {
      return {
        checked: true,
        occluded: true,
        label: ctaLabel,
        reason: 'Primary CTA "' + ctaLabel + '" pushed below 390x460 soft-keyboard viewport (top=' + Math.round(ctaRect.top) + 'px >= ' + vpH + 'px) inside non-scrollable overflow:hidden/100vh container'
      };
    }
  }

  // Case 2: CTA is within viewport bounds, check if a fixed/sticky overlay covers its center
  const cx = Math.min(Math.max(ctaRect.left + ctaRect.width / 2, 1), window.innerWidth - 1);
  const cy = Math.min(Math.max(ctaRect.top + ctaRect.height / 2, 1), vpH - 1);
  if (ctaRect.top < vpH && ctaRect.bottom > 0 && typeof document.elementFromPoint === 'function') {
    const topEl = document.elementFromPoint(cx, cy);
    if (topEl && topEl !== cta && !cta.contains(topEl) && !topEl.contains(cta)) {
      let occluder = topEl;
      let isFixedOrSticky = false;
      while (occluder && occluder !== document.body) {
        const ost = window.getComputedStyle(occluder);
        if (ost.position === 'fixed' || ost.position === 'sticky') {
          isFixedOrSticky = true;
          break;
        }
        occluder = occluder.parentElement;
      }
      if (isFixedOrSticky) {
        return {
          checked: true,
          occluded: true,
          label: ctaLabel,
          reason: 'Primary CTA "' + ctaLabel + '" is occluded by fixed/sticky overlay <' + topEl.tagName.toLowerCase() + '> under 390x460 soft-keyboard viewport'
        };
      }
    }
  }

  return { checked: true, occluded: false, reason: '', label: ctaLabel };
})()`;

export const auditor: ProdWeldUrlAuditor = {
  id: 'responsive',
  scope: 'url',
  tier: 'release',
  displayName: 'WeldGauge — Multi-Viewport Responsive, Tap Target & Geometry Auditor',
  description:
    'Sweeps Desktop (1440×900), Split-Screen (1024×768), Tablet (768×1024), and Mobile (390×844 + 390×460 soft-keyboard probe) for horizontal overflow, 44×44px touch targets, hidden mobile stateful control labels, soft-keyboard CTA occlusion, and DOM/SVG geometry collisions, capturing screenshots.',
  bugClasses: [
    'horizontal-overflow',
    'undersized-tap-target',
    'dom-or-svg-geometry-collision',
    'mobile-sticky-header-occlusion',
    'initial-load-scroll-hijack',
    'mobile-stateful-control-label-hidden',
    'mobile-keyboard-occludes-primary-cta',
    'secondary-tab-and-svg-touch-target-floor',
    'mobile-workspace-fold-starvation',
    'mobile-desktop-interaction-hint'
  ],
  async run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;
    let reportedScrollHijack = false;
    const desktopStatefulControls = new Map<string, StatefulControlSnapshot>();

    fs.mkdirSync(ctx.outDir, { recursive: true });
    let desktopScreenshotPath: string | undefined;
    let mobileScreenshotPath: string | undefined;
    let desktopDataUri: string | undefined;
    let mobileDataUri: string | undefined;
    const domSnapshots: SemanticDomSnapshot[] = [];

    for (const vp of VIEWPORTS) {
      await ctx.page.setViewportSize({ width: vp.width, height: vp.height });
      await ctx.page.waitForTimeout(150);
      checksEvaluated++;

      const probe = await ctx.page.evaluate<ViewportProbePayload>(
        buildViewportProbeScript(vp.checkTapTargets, vp.name)
      );

      if (vp.name === 'desktop' && Array.isArray(probe.statefulControls)) {
        for (const sc of probe.statefulControls) {
          desktopStatefulControls.set(sc.id, sc);
        }
      }

      if (vp.name === 'desktop' || vp.name === 'mobile') {
        try {
          const snap = await ctx.page.evaluate<Omit<SemanticDomSnapshot, 'viewport'>>(
            SEMANTIC_DOM_SNAPSHOT_SCRIPT
          );
          if (snap && snap.tagCounts) {
            domSnapshots.push({ viewport: vp.name, ...snap });
          }
        } catch {
          // Non-fatal in minimal mock page environments
        }
      }

      if (probe.scrollWidth > probe.innerWidth + 1) {
        findings.push({
          id: `responsive-overflow-${vp.name}`,
          auditorId: 'responsive',
          bugClass: 'horizontal-overflow',
          severity: vp.name === 'mobile' ? 'P0' : 'P1',
          title: `Horizontal overflow on ${vp.name} (${vp.width}×${vp.height})`,
          detail: `Document scrollWidth (${probe.scrollWidth}px) exceeds viewport width (${probe.innerWidth}px), causing sideways scrolling or clipped content.`,
          evidence: `${probe.scrollWidth}px > ${probe.innerWidth}px`,
          url: ctx.url,
          viewport: `${vp.width}x${vp.height}`,
          recommendation: 'Ensure containers use max-width: 100%, responsive grid columns, and proper overflow handling.'
        });
      }

      if (vp.checkTapTargets) {
        checksEvaluated++;
        const MAX_TAP_TARGETS_PER_VIEWPORT = 5;
        const tinyTargets = Array.isArray(probe.tinyTargets) ? probe.tinyTargets : [];
        const visibleTargets = tinyTargets.slice(0, MAX_TAP_TARGETS_PER_VIEWPORT);
        const remainingCount = Math.max(0, tinyTargets.length - visibleTargets.length);
        for (const [idx, target] of visibleTargets.entries()) {
          const isLastWithMore = remainingCount > 0 && idx === visibleTargets.length - 1;
          const moreSuffix = isLastWithMore ? ` (+ ${remainingCount} more)` : '';
          findings.push({
            id: `responsive-tap-${vp.name}-${idx}`,
            auditorId: 'responsive',
            bugClass: 'undersized-tap-target',
            severity: 'P2',
            title: `Undersized ${vp.name} tap target: "${target.label}" (${target.w}×${target.h}px)${moreSuffix}`,
            detail: `Interactive controls on ${vp.name} (${vp.width}×${vp.height}) should meet the WCAG 2.2 AA 24×24px minimum touch target size for mobile usability.${isLastWithMore ? ` ${remainingCount} additional undersized tap target(s) on this viewport were rolled into this summary to keep the scorecard readable.` : ''}`,
            evidence: `${target.w}px × ${target.h}px on ${vp.width}×${vp.height} viewport${moreSuffix}`,
            url: ctx.url,
            viewport: `${vp.width}x${vp.height}`,
            recommendation: 'Increase min-height and min-width (or padding) to at least 24×24px (44×44px recommended for primary CTAs) on mobile touch viewports.'
          });
        }
      }

      checksEvaluated++;
      const collisions = Array.isArray(probe.collisions) ? probe.collisions : [];
      for (const [idx, col] of collisions.entries()) {
        findings.push({
          id: `responsive-geom-${vp.name}-${col.kind}-${idx}`,
          auditorId: 'responsive',
          bugClass: 'dom-or-svg-geometry-collision',
          severity: 'P1',
          title: `Geometry collision (${col.kind}) on ${vp.name} (${vp.width}×${vp.height})`,
          detail: col.detail,
          evidence: col.evidence,
          url: ctx.url,
          viewport: `${vp.width}x${vp.height}`,
          recommendation:
            'Fix container clipping, sibling text overlap, or SVG viewBox/text placement so every text label renders cleanly without collisions.'
        });
      }

      if (vp.name === 'desktop') {
        const buf = await ctx.page.screenshot({ fullPage: true });
        desktopScreenshotPath = path.join(ctx.outDir, 'desktop.png');
        fs.writeFileSync(desktopScreenshotPath, buf);
        desktopDataUri = `data:image/png;base64,${buf.toString('base64')}`;
      }

      if (vp.name === 'mobile') {
        if (Array.isArray(probe.statefulControls)) {
          checksEvaluated++;
          for (const sc of probe.statefulControls) {
            const desktopMatch = desktopStatefulControls.get(sc.id);
            const hiddenLabel = sc.hiddenStateText || desktopMatch?.visibleText || '';
            if (sc.visibleText.length === 0 && hiddenLabel.length > 0) {
              findings.push({
                id: `responsive-mobile-hidden-state-label-${sc.id}`,
                auditorId: 'responsive',
                bugClass: 'mobile-stateful-control-label-hidden',
                severity: 'P2',
                title: `Stateful control "${sc.ariaLabel}" hides its "${hiddenLabel}" state readout on mobile (390×844)`,
                detail:
                  'A stateful button (such as a speed multiplier or mode toggle) hides its visible state label via CSS on mobile widths, leaving an ambiguous icon with no visible indicator of its active value.',
                evidence: `desktop visible="${desktopMatch?.visibleText ?? hiddenLabel}" -> mobile visible="" (hidden child text="${hiddenLabel}")`,
                url: ctx.url,
                viewport: `${vp.width}x${vp.height}`,
                recommendation:
                  'Keep the active state value (e.g., "0.5×", "1×", "2×", "ON/OFF") visible inside the button on mobile widths using a dedicated non-hidden value span.'
              });
            }
          }
        }

        if (typeof probe.stickyChromeHeight === 'number') {
          checksEvaluated++;
          const vpHeight = typeof probe.innerHeight === 'number' && probe.innerHeight > 0 ? probe.innerHeight : vp.height;
          const thresholdPx = vpHeight * 0.22;
          if (probe.stickyChromeHeight > thresholdPx) {
            findings.push({
              id: 'responsive-mobile-sticky-occlusion',
              auditorId: 'responsive',
              bugClass: 'mobile-sticky-header-occlusion',
              severity: 'P1',
              title: `Mobile sticky/fixed chrome occludes ${Math.round((probe.stickyChromeHeight / vpHeight) * 100)}% of viewport (${probe.stickyChromeHeight}px)`,
              detail: `Combined visible position:sticky/fixed top and bottom bars consume ${probe.stickyChromeHeight}px on the ${vp.width}×${vpHeight} mobile viewport, exceeding the 22% threshold (${Math.round(thresholdPx)}px).`,
              evidence: `stickyChromeHeight=${probe.stickyChromeHeight}px > ${Math.round(thresholdPx)}px (22% of ${vpHeight}px)`,
              url: ctx.url,
              viewport: `${vp.width}x${vp.height}`,
              recommendation:
                'Collapse or hide secondary sticky/fixed bars on mobile viewports so at least 78% of the screen remains readable content.'
            });
          }
        }

        if (probe.workspaceFoldStarvation) {
          checksEvaluated++;
          const ws = probe.workspaceFoldStarvation;
          findings.push({
            id: 'responsive-mobile-workspace-fold-starvation',
            auditorId: 'responsive',
            bugClass: 'mobile-workspace-fold-starvation',
            severity: 'P2',
            title: `Mobile chrome/toolbars (${ws.stackedChromePx}px) push primary <${ws.workspaceTag}> workspace below fold (y=${ws.workspaceTopPx}px)`,
            detail:
              `Stacked header/navigation/toolbar/control height (${ws.stackedChromePx}px >= 480px) pushes <main>'s primary interactive <${ws.workspaceTag}> workspace completely below the 390×844 mobile fold (top=${ws.workspaceTopPx}px).`,
            evidence: `stackedChromePx=${ws.stackedChromePx}px, workspace=<${ws.workspaceTag}> top=${ws.workspaceTopPx}px (>= 844px)`,
            url: ctx.url,
            viewport: `${vp.width}x${vp.height}`,
            recommendation:
              'Collapse secondary toolbars/settings into a compact drawer or accordion on mobile so the primary interactive workspace appears above the 844px fold.'
          });
        }

        if (Array.isArray(probe.desktopInteractionHints) && probe.desktopInteractionHints.length > 0) {
          checksEvaluated++;
          for (const [idx, hint] of probe.desktopInteractionHints.entries()) {
            findings.push({
              id: `responsive-mobile-desktop-hint-${idx}`,
              auditorId: 'responsive',
              bugClass: 'mobile-desktop-interaction-hint',
              severity: 'P2',
              title: `Mobile UI helper copy instructs desktop-only action ("${hint.matchedPhrase}")`,
              detail:
                'Visible UI hint copy on the 390×844 mobile viewport instructs a desktop-only pointer/keyboard interaction without mentioning a touch equivalent (tap, touch, or long-press).',
              evidence: `<${hint.tag}> "${hint.text}"`,
              url: ctx.url,
              viewport: `${vp.width}x${vp.height}`,
              recommendation:
                'Adapt mobile hint copy to include touch interactions (e.g., "Tap or drag to...") or detect coarse pointers via `(pointer: coarse)`.'
            });
          }
        }

        const buf = await ctx.page.screenshot({ fullPage: true });
        mobileScreenshotPath = path.join(ctx.outDir, 'mobile.png');
        fs.writeFileSync(mobileScreenshotPath, buf);
        mobileDataUri = `data:image/png;base64,${buf.toString('base64')}`;

        // Wave F0: Secondary-tab & scaled SVG role="button" 44px touch-target floor on mobile (390x844)
        const svgTiny = Array.isArray(probe.svgTinyTargets) ? probe.svgTinyTargets : [];
        for (const [idx, target] of svgTiny.entries()) {
          findings.push({
            id: `responsive-svg-touch-target-${idx}`,
            auditorId: 'responsive',
            bugClass: 'secondary-tab-and-svg-touch-target-floor',
            severity: 'P1',
            title: `Undersized scaled SVG role="button" touch target "${target.label}" (${target.w}×${target.h}px) on mobile`,
            detail:
              'Interactive SVG role="button" controls scaled down on 390px mobile viewports must maintain at least a 44×44px rendered touch target.',
            evidence: `svg [role="button"] "${target.label}" rendered ${target.w}×${target.h}px (< 44×44px)`,
            url: ctx.url,
            viewport: '390x844',
            recommendation:
              'Increase the SVG interactive hit-area or minimum viewBox/container dimensions so every rendered SVG role="button" is >= 44×44px at 390px.'
          });
        }

        if (!ctx.passiveOnly) {
          try {
            const secProbe = (await ctx.page.evaluate(SECONDARY_TAB_TOUCH_PROBE_SCRIPT)) as {
              issues?: SecondaryTabTouchIssue[];
              queryTabUrls?: Array<{ url: string; label: string }>;
            } | null;
            const secondaryIssues: SecondaryTabTouchIssue[] = Array.isArray(secProbe?.issues)
              ? [...secProbe.issues]
              : [];
            const queryTabUrls = Array.isArray(secProbe?.queryTabUrls) ? secProbe.queryTabUrls : [];

            if (queryTabUrls.length > 0 && secondaryIssues.length < 10) {
              const returnUrl = ctx.page.url() || ctx.url;
              try {
                for (const qTab of queryTabUrls) {
                  if (secondaryIssues.length >= 10) break;
                  await ctx.page.goto(qTab.url, { waitUntil: 'load', timeout: 10000 });
                  await ctx.page.waitForTimeout(80);
                  const qProbe = await ctx.page.evaluate<ViewportProbePayload>(
                    buildViewportProbeScript(true, 'mobile', 43.5)
                  );
                  for (const t of qProbe.tinyTargets ?? []) {
                    secondaryIssues.push({
                      tabLabel: qTab.label,
                      controlLabel: t.label,
                      w: t.w,
                      h: t.h,
                      isSvg: false
                    });
                  }
                  for (const t of qProbe.svgTinyTargets ?? []) {
                    secondaryIssues.push({
                      tabLabel: qTab.label,
                      controlLabel: t.label,
                      w: t.w,
                      h: t.h,
                      isSvg: true
                    });
                  }
                }
              } finally {
                await ctx.page.goto(returnUrl, { waitUntil: 'load', timeout: 10000 });
                await ctx.page.waitForTimeout(60);
              }
            }

            if (secondaryIssues.length > 0) {
              checksEvaluated++;
              for (const [idx, issue] of secondaryIssues.slice(0, 6).entries()) {
                findings.push({
                  id: `responsive-secondary-tab-touch-${idx}`,
                  auditorId: 'responsive',
                  bugClass: 'secondary-tab-and-svg-touch-target-floor',
                  severity: 'P1',
                  title: `Undersized ${issue.isSvg ? 'SVG ' : ''}touch target "${issue.controlLabel}" (${issue.w}×${issue.h}px) in secondary tab "${issue.tabLabel}"`,
                  detail: `Interactive control inside secondary tab "${issue.tabLabel}" shrinks below the 44×44px mobile touch-target floor at 390×844.`,
                  evidence: `tab="${issue.tabLabel}" control="${issue.controlLabel}" ${issue.w}×${issue.h}px (svg=${issue.isSvg})`,
                  url: ctx.url,
                  viewport: '390x844',
                  recommendation:
                    'Enforce >= 44×44px touch targets on buttons and scaled SVG role="button" elements across every secondary tab view.'
                });
              }
            }
          } catch {
            // Non-fatal in minimal mock page environments
          }
        }

        // Soft-keyboard viewport compression check (390x460), strictly restored to 390x844 (+ blur) in try/finally
        // Skipped in passiveOnly mode to avoid synthetic .focus()/.blur() DOM events on read-only targets.
        if (!ctx.passiveOnly) {
          try {
            await ctx.page.setViewportSize({ width: 390, height: 460 });
            await ctx.page.waitForTimeout(80);
            const kbProbe = (await ctx.page.evaluate(MOBILE_KEYBOARD_OCCLUSION_PROBE_SCRIPT)) as {
              checked?: boolean;
              occluded?: boolean;
              reason?: string;
              label?: string;
            } | null;
            if (kbProbe?.checked) {
              checksEvaluated++;
              if (kbProbe.occluded) {
                findings.push({
                  id: 'responsive-mobile-keyboard-occludes-primary-cta',
                  auditorId: 'responsive',
                  bugClass: 'mobile-keyboard-occludes-primary-cta',
                  severity: 'P1',
                  title: `Mobile soft keyboard occludes primary CTA "${kbProbe.label || 'Submit'}" (390×460)`,
                  detail:
                    kbProbe.reason ||
                    'Focusing a form input under a mobile soft-keyboard viewport (390×460) traps or covers the primary submit/pay button.',
                  evidence: kbProbe.reason || '390x460 soft-keyboard CTA occlusion detected',
                  url: ctx.url,
                  viewport: '390x460',
                  recommendation:
                    'Avoid locking form wrappers with height: 100vh and overflow: hidden; use min-height: 100dvh and scrollable containers so users can reach Pay/Submit buttons while typing on mobile.'
                });
              }
            }
          } catch {
            // Non-fatal in minimal mock page environments
          } finally {
            try {
              await ctx.page.evaluate(
                '(() => { if (document.activeElement && typeof document.activeElement.blur === "function") document.activeElement.blur(); })()'
              );
            } catch {
              // ignore blur failures
            }
            await ctx.page.setViewportSize({ width: 390, height: 844 });
          }
        }
      }

      if (!reportedScrollHijack && typeof probe.initialScrollY === 'number') {
        checksEvaluated++;
        const urlHasHash = Boolean(probe.hasUrlHash) || (ctx.url.includes('#') && (ctx.url.split('#')[1]?.length ?? 0) > 0);
        if (!urlHasHash && probe.initialScrollY > 40) {
          reportedScrollHijack = true;
          findings.push({
            id: 'responsive-initial-load-scroll-hijack',
            auditorId: 'responsive',
            bugClass: 'initial-load-scroll-hijack',
            severity: 'P2',
            title: `Unexpected initial scroll offset on fresh load (${probe.initialScrollY}px)`,
            detail: `Without a URL #hash fragment, the page opened scrolled down ${probe.initialScrollY}px (>40px threshold), likely due to autofocus or scrollIntoView() on load.`,
            evidence: `window.scrollY=${probe.initialScrollY}px without URL hash`,
            url: ctx.url,
            viewport: `${vp.width}x${vp.height}`,
            recommendation:
              'Remove autofocus or automatic scrollIntoView() calls during initial page mount so users start at the top of the document.'
          });
        }
      }
    }

    // Restore desktop viewport for downstream auditors
    await ctx.page.setViewportSize({ width: 1440, height: 900 });

    // Opt-in @media print / PDF quality check (--check-print or capabilities.hasPrint)
    const shouldCheckPrint = Boolean(ctx.checkPrint || ctx.capabilities?.hasPrint);
    if (
      shouldCheckPrint &&
      ctx.page.emulateMedia &&
      ctx.page.pdf &&
      (ctx.browserName === undefined || ctx.browserName === 'chromium')
    ) {
      checksEvaluated++;
      const printQuality = await verifyPrintMediaQuality(ctx.page);
      if (!printQuality.ok) {
        findings.push({
          id: 'responsive-print-media-quality',
          auditorId: 'responsive',
          bugClass: 'dom-or-svg-geometry-collision',
          severity: 'P1',
          title: 'Print / PDF rendering quality check failed (@media print)',
          detail:
            'Opt-in @media print verification detected blank output, corrupted ink density, invalid PDF structure, or mojibake text.',
          evidence: `${printQuality.issues.join(' | ')} (pages=${printQuality.pageCount}, ink=${printQuality.inkDensityPercent}%)`,
          url: ctx.url,
          viewport: 'print',
          recommendation:
            'Ensure @media print CSS preserves visible content without blank/black pages and emits clean UTF-8 text.'
        });
      }
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    return {
      status: hasFail ? 'FAIL' : 'PASS',
      checksEvaluated,
      findings,
      artifacts: {
        desktopScreenshotPath,
        mobileScreenshotPath,
        desktopDataUri,
        mobileDataUri,
        ...(domSnapshots.length > 0 ? { domSnapshots } : {})
      }
    };
  }
};
