import type { AuditFinding, ProdWeldUrlAuditor } from '../../types.js';

const AUDITOR_ID = 'rich-media-canvas';
const BUG_CAPTIONS = 'video-missing-captions-track';
const BUG_AUTOPLAY = 'media-autoplay-unmuted';
const BUG_REDUCED_MOTION = 'missing-reduced-motion-guard';
const BUG_CANVAS_A11Y = 'canvas-or-svg-missing-accessible-name';
const BUG_WEB_AUDIO = 'web-audio-autoplay-and-concurrency-safety';

interface RichMediaProbePayload {
  videosMissingCaptions: number;
  unmutedAutoplayCount: number;
  hasMotionWithoutReducedGuard: boolean;
  unlabeledGraphics: string[];
  webAudioIssues?: string[];
}

const RICH_MEDIA_PROBE_SCRIPT = `(async () => {
  const videos = [...document.querySelectorAll('video')];
  const audios = [...document.querySelectorAll('audio')];
  let videosMissingCaptions = 0;
  let unmutedAutoplayCount = 0;

  for (const v of videos) {
    const isDecorative = v.getAttribute('aria-hidden') === 'true' && (v.muted || v.hasAttribute('muted'));
    if (!isDecorative) {
      const hasTrack = Boolean(v.querySelector('track[kind="captions"], track[kind="subtitles"]'));
      if (!hasTrack) videosMissingCaptions++;
    }
    if ((v.autoplay || v.hasAttribute('autoplay')) && !(v.muted || v.hasAttribute('muted'))) {
      unmutedAutoplayCount++;
    }
  }
  for (const a of audios) {
    if ((a.autoplay || a.hasAttribute('autoplay')) && !(a.muted || a.hasAttribute('muted'))) {
      unmutedAutoplayCount++;
    }
  }

  let hasKeyframes = false;
  let hasReducedMotion = false;
  for (const sheet of [...document.styleSheets]) {
    let rules;
    try {
      rules = sheet.cssRules;
    } catch {
      continue;
    }
    if (!rules) continue;
    for (const rule of [...rules]) {
      const txt = rule.cssText || '';
      if (txt.startsWith('@keyframes')) hasKeyframes = true;
      if (rule.type === 4 && /prefers-reduced-motion\\s*:\\s*reduce/i.test(rule.conditionText || rule.media?.mediaText || '')) {
        hasReducedMotion = true;
      }
    }
  }
  const activeAnimations = typeof document.getAnimations === 'function' ? document.getAnimations().length : 0;
  const hasMotionWithoutReducedGuard = (hasKeyframes || activeAnimations > 0) && !hasReducedMotion;

  const unlabeledGraphics = [];
  const graphics = [...document.querySelectorAll('canvas, svg')];
  for (const el of graphics) {
    if (el.getAttribute('aria-hidden') === 'true') continue;
    const role = el.getAttribute('role') || '';
    if (role === 'presentation' || role === 'none') continue;
    if (el.closest('button, a, [role="button"], [role="link"]')) continue;
    if (el.tagName.toLowerCase() === 'svg' && el.closest('svg') !== el) continue;
    const st = window.getComputedStyle(el);
    if (st.display === 'none' || st.visibility === 'hidden') continue;
    const r = el.getBoundingClientRect();
    if (r.width < 32 || r.height < 32) continue;
    const hasLabel = Boolean(
      (el.getAttribute('aria-label') || '').trim() ||
      (el.getAttribute('aria-labelledby') || '').trim() ||
      (el.tagName.toLowerCase() === 'svg' && el.querySelector('title')?.textContent?.trim())
    );
    if (!hasLabel) {
      unlabeledGraphics.push(el.tagName.toLowerCase() + ' (' + Math.round(r.width) + 'x' + Math.round(r.height) + ')');
    }
  }

  // Wave F0: Inspect Web Audio oscillator helpers for autoplay-suspended burst queueing, interrupted/closed deadlock, oscillator cap, and disconnect cleanup
  const webAudioIssues = [];
  const audioSources = [];
  for (const s of [...document.querySelectorAll('script:not([src])')]) {
    const txt = s.textContent || '';
    if (/createOscillator/i.test(txt) && /AudioContext/i.test(txt)) {
      audioSources.push({ label: 'inline-script', code: txt.slice(0, 160000) });
    }
  }
  const extScripts = [...document.querySelectorAll('script[src]')].slice(0, 6);
  for (const s of extScripts) {
    try {
      const resolved = new URL(s.getAttribute('src') || '', window.location.href);
      if (resolved.origin !== window.location.origin) continue;
      const resp = await fetch(resolved.href);
      if (!resp.ok) continue;
      const txt = (await resp.text()).slice(0, 600000);
      if (/createOscillator/.test(txt) && /AudioContext/.test(txt)) {
        audioSources.push({ label: resolved.pathname, code: txt });
      }
    } catch {}
  }

  for (const src of audioSources) {
    const c = src.code;
    const guardsSuspended = /state\\s*===?\\s*['"]suspended['"]|state\\s*!==?\\s*['"]running['"]/i.test(c);
    const guardsInterruptedOrClosed =
      /state\\s*===?\\s*['"](?:interrupted|closed)['"]/i.test(c) ||
      (/interrupted/i.test(c) && /closed/i.test(c));
    const hasOscCleanup =
      (/onended/.test(c) || /addEventListener\\s*\\(\\s*['"]ended['"]/.test(c)) &&
      /disconnect\\s*\\(/.test(c);
    const hasConcurrencyCap =
      /(?:max[_a-z0-9]*(?:osc|voice|tone|sound|active)|(?:active|live|running|playing)(?:Oscillators?|Voices?|Nodes?|Count)|oscillators?\\.(?:size|length)\\s*(?:>=|>)|voices?\\.(?:size|length)\\s*(?:>=|>)|(?:lastPlay|lastTone|cooldown|throttle))/i.test(c);
    const missingParts = [];
    if (!guardsSuspended) missingParts.push('suspended-state autoplay gate');
    if (!guardsInterruptedOrClosed) missingParts.push('interrupted/closed AudioContext recovery');
    if (!hasOscCleanup) missingParts.push('onended/ended oscillator disconnect cleanup');
    if (!hasConcurrencyCap) missingParts.push('active oscillator concurrency cap/throttle');
    if (missingParts.length > 0) {
      webAudioIssues.push(src.label + ': missing ' + missingParts.join(', '));
    }
  }

  return {
    videosMissingCaptions,
    unmutedAutoplayCount,
    hasMotionWithoutReducedGuard,
    unlabeledGraphics: unlabeledGraphics.slice(0, 6),
    webAudioIssues: webAudioIssues.slice(0, 4)
  };
})()`;

export const auditor: ProdWeldUrlAuditor = {
  id: AUDITOR_ID,
  scope: 'url',
  tier: 'release',
  displayName: 'WeldCanvas — Rich Media, Motion & Graphics Accessibility Auditor',
  description:
    'Checks live pages for videos lacking caption tracks, unmuted autoplay media, active CSS motion lacking prefers-reduced-motion guards, large non-decorative canvas/SVG elements missing accessible names, and Web Audio autoplay/interrupted/concurrency safety.',
  bugClasses: [BUG_CAPTIONS, BUG_AUTOPLAY, BUG_REDUCED_MOTION, BUG_CANVAS_A11Y, BUG_WEB_AUDIO],
  async run(ctx) {
    const findings: AuditFinding[] = [];
    const payload = await ctx.page.evaluate<RichMediaProbePayload>(RICH_MEDIA_PROBE_SCRIPT);

    if (payload.videosMissingCaptions > 0) {
      findings.push({
        id: `${BUG_CAPTIONS}`,
        auditorId: AUDITOR_ID,
        bugClass: BUG_CAPTIONS,
        severity: 'P2',
        title: `${payload.videosMissingCaptions} <video> element(s) missing captions/subtitles track`,
        detail: 'Informational videos should provide a <track kind="captions"> or subtitles track for WCAG 1.2.2 compliance.',
        evidence: `${payload.videosMissingCaptions} non-decorative <video> without captions track`,
        url: ctx.url,
        recommendation: 'Add <track kind="captions" src="..." srclang="en" label="English" /> or mark purely decorative loops muted + aria-hidden="true".'
      });
    }

    if (payload.unmutedAutoplayCount > 0) {
      findings.push({
        id: `${BUG_AUTOPLAY}`,
        auditorId: AUDITOR_ID,
        bugClass: BUG_AUTOPLAY,
        severity: 'P1',
        title: `${payload.unmutedAutoplayCount} media element(s) autoplay without muted`,
        detail: 'Autoplaying video or audio with sound violates WCAG 1.4.2 and harms assistive-technology and mobile users.',
        evidence: `${payload.unmutedAutoplayCount} unmuted autoplay media element(s)`,
        url: ctx.url,
        recommendation: 'Remove autoplay or add the muted attribute and provide accessible pause/mute controls.'
      });
    }

    if (payload.hasMotionWithoutReducedGuard) {
      findings.push({
        id: `${BUG_REDUCED_MOTION}`,
        auditorId: AUDITOR_ID,
        bugClass: BUG_REDUCED_MOTION,
        severity: 'P2',
        title: 'CSS keyframes/animations present without prefers-reduced-motion guard',
        detail: 'Pages with active CSS animations should respect @media (prefers-reduced-motion: reduce) (WCAG 2.3.3).',
        evidence: '@keyframes or active Web Animations detected with zero prefers-reduced-motion rule',
        url: ctx.url,
        recommendation: 'Add @media (prefers-reduced-motion: reduce) rules to disable or tone down non-essential motion.'
      });
    }

    if (payload.unlabeledGraphics.length > 0) {
      findings.push({
        id: `${BUG_CANVAS_A11Y}`,
        auditorId: AUDITOR_ID,
        bugClass: BUG_CANVAS_A11Y,
        severity: 'P2',
        title: `${payload.unlabeledGraphics.length} large <canvas>/<svg> graphic(s) missing accessible name`,
        detail: 'Non-decorative graphics >= 32×32px should expose aria-label, aria-labelledby, or <title> (WCAG 1.1.1).',
        evidence: payload.unlabeledGraphics.join(', '),
        url: ctx.url,
        recommendation: 'Add aria-label / <title> for meaningful visuals, or aria-hidden="true" for decorative graphics.'
      });
    }

    const webAudioIssues = Array.isArray(payload.webAudioIssues) ? payload.webAudioIssues : [];
    if (webAudioIssues.length > 0) {
      findings.push({
        id: `${BUG_WEB_AUDIO}`,
        auditorId: AUDITOR_ID,
        bugClass: BUG_WEB_AUDIO,
        severity: 'P1',
        title: 'Web Audio helper lacks autoplay suspension gate, interrupted/closed recovery, or oscillator cleanup',
        detail:
          'Scheduling oscillators on a suspended or iOS Safari interrupted AudioContext queues burst tones on resume, deadlocks after closed state, and leaks unbounded oscillator nodes.',
        evidence: webAudioIssues.join(' | ').slice(0, 220),
        url: ctx.url,
        recommendation:
          'Recreate AudioContext when state === "closed", resume and skip queueing when state === "suspended" || state === "interrupted", cap active oscillators, and disconnect nodes inside osc.onended.'
      });
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    return {
      status: hasFail ? 'FAIL' : 'PASS',
      checksEvaluated: 5,
      findings
    };
  }
};
