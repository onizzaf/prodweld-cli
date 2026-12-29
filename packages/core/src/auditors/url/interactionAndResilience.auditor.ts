import type {
  AuditFinding,
  PerfBudgetConfig,
  PlaywrightCdpSessionLike,
  ProdWeldUrlAuditor,
  UrlAuditContext
} from '../../types.js';

const STRICT_OAUTH_URI_INPUT_RE =
  /\b(?:oauth|redirect[_ -]?uri|callback[_ -]?url|webhook[_ -]?url|acs[_ -]?url|sso|saml|oidc|issuer|jwks|return[_ -]?url|endpoint[_ -]?url)\b/i;

interface UrlInputCandidate {
  id: string;
  name: string;
  placeholder: string;
  label: string;
  hasStrictAttr: boolean;
}

const COLLECT_URL_INPUTS_SCRIPT = `(() => {
  const out = [];
  for (const inp of document.querySelectorAll('input[type="url"]')) {
    if (inp.disabled || inp.readOnly) continue;
    if (inp.hasAttribute('data-prodweld-ignore')) continue;
    const st = window.getComputedStyle(inp);
    if (st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') continue;
    const rect = inp.getBoundingClientRect();
    if (rect.width < 4 || rect.height < 4) continue;
    let labelText = inp.getAttribute('aria-label') || '';
    if (!labelText && inp.id) {
      const lbl = document.querySelector('label[for="' + CSS.escape(inp.id) + '"]');
      if (lbl) labelText = lbl.textContent || '';
    }
    if (!labelText) {
      const parentLabel = inp.closest('label');
      if (parentLabel) labelText = parentLabel.textContent || '';
    }
    out.push({
      id: inp.id || '',
      name: inp.getAttribute('name') || '',
      placeholder: inp.getAttribute('placeholder') || '',
      label: labelText.replace(/\\s+/g, ' ').trim().slice(0, 120),
      hasStrictAttr: inp.getAttribute('data-strict-url') === 'true'
    });
  }
  return out;
})()`;

const DESTRUCTIVE_OR_SIDEEFFECT_LABEL_RE =
  /\b(?:delete|remove|destroy|drop|purge|reset|revoke|cancel|logout|log\s*out|sign\s*out|submit|send|save|create|update|run|execute|trigger|pay|buy|purchase|charge|checkout|subscribe|unsubscribe|publish|deploy|transfer|withdraw|archive|confirm|approve|reject|ban|block)\b/i;

const P0_SECRET_PATTERNS: ReadonlyArray<{ label: string; re: RegExp }> = [
  { label: 'Stripe live secret key', re: /\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b/g },
  { label: 'Stripe webhook signing secret', re: /\bwhsec_[0-9A-Za-z]{16,}\b/g },
  { label: 'Google/Gemini API key', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { label: 'GitHub personal access token', re: /\b(?:ghp_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{20,})\b/g },
  { label: 'Slack API token', re: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g },
  { label: 'AWS Access Key ID', re: /\bAKIA[0-9A-Z]{16}\b/g },
  { label: 'PEM private key material', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g }
];

const JWT_RE = /\beyJ[0-9A-Za-z_-]{10,}\.eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}\b/g;

const SENSITIVE_FIELD_KEY_RE =
  /(?:^|[_-])(?:password|passwd|passwordhash|secret|apikey|privatekey|accesstoken|refreshtoken|sessiontoken|admintoken|stripesecret|servicerolekey|dburl|databaseurl|ssn|creditcard)(?:$|[_-])/i;

const PUBLIC_KEY_ALLOWLIST_RE =
  /(?:sitekey|publishable|publickey|anonkey|turnstile|recaptcha|csrf|label|title|placeholder|description)/i;

function redactToken(raw: string): string {
  if (raw.length <= 10) return '***REDACTED***';
  return `${raw.slice(0, 6)}...***REDACTED***`;
}

function isPlaceholderValue(val: string): boolean {
  const trimmed = val.trim();
  if (!trimmed || trimmed.length < 4) return true;
  if (/^(?:xxx+|changeme|placeholder|example|your[_-]|<[^>]+>|\*+|null|undefined|false|true)$/i.test(trimmed)) {
    return true;
  }
  return false;
}

function decodeJwtPayload(jwt: string): Record<string, unknown> | null {
  try {
    const parts = jwt.split('.');
    if (parts.length !== 3 || !parts[1]) return null;
    const b64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4));
    const decoded = Buffer.from(b64 + pad, 'base64').toString('utf8');
    const parsed = JSON.parse(decoded) as unknown;
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

interface DomLeakSnapshot {
  hiddenInputs: Array<{ name: string; value: string }>;
  dataAndAriaAttrs: Array<{ attr: string; value: string }>;
  hydrationScripts: Array<{ id: string; text: string }>;
  rawText: string;
}

interface ProbedControlInfo {
  index: number;
  label: string;
  tag: string;
  role: string;
  hasAriaExpanded: boolean;
  selectorId: string;
}

interface PlaybackControlInfo {
  index: number;
  label: string;
  tag: string;
  selectorId: string;
  isRestartLike: boolean;
}

interface PlaybackLivenessSnapshot {
  canvasHashes: string[];
  hasTaintedCanvas: boolean;
  mediaCount: number;
  mediaPlaying: boolean;
  mediaTimeSum: number;
  progressValues: string[];
  liveText: string;
  nonSelfContent: string;
  dialogCount: number;
  href: string;
}

interface DisclosureControlInfo {
  index: number;
  label: string;
  selectorId: string;
}

interface KeyboardCheckResult {
  hasFocusableControls: boolean;
  tabReachedInteractive: boolean;
  hasVisibleFocusIndicator: boolean;
  activeTag: string;
  activeLabel: string;
  hasLiveRegion: boolean;
}

const COLLECT_DOM_LEAKS_SCRIPT = `(() => {
  const hiddenInputs = [];
  for (const inp of document.querySelectorAll('input[type="hidden"]')) {
    const val = (inp.value || inp.getAttribute('value') || '').trim();
    if (val) {
      hiddenInputs.push({
        name: inp.getAttribute('name') || inp.id || 'hidden-input',
        value: val.slice(0, 500)
      });
    }
  }

  const dataAndAriaAttrs = [];
  const allEls = document.querySelectorAll('*');
  for (let i = 0; i < allEls.length && dataAndAriaAttrs.length < 400; i++) {
    const el = allEls[i];
    if (!el || !el.attributes) continue;
    for (let j = 0; j < el.attributes.length; j++) {
      const attr = el.attributes[j];
      if (!attr) continue;
      const name = attr.name.toLowerCase();
      if ((name.startsWith('data-') || name.startsWith('aria-')) && attr.value && attr.value.trim().length > 0) {
        dataAndAriaAttrs.push({ attr: attr.name, value: attr.value.slice(0, 500) });
      }
    }
  }

  const hydrationScripts = [];
  for (const sc of document.querySelectorAll('script')) {
    const id = sc.id || '';
    const type = (sc.getAttribute('type') || '').toLowerCase();
    if (type === 'application/ld+json') continue;
    if (
      id === '__NEXT_DATA__' ||
      id === '__NUXT_DATA__' ||
      type === 'application/json' ||
      (sc.textContent && /__NEXT_DATA__|__INITIAL_STATE__|__NUXT__|__PRELOADED_STATE__/.test(sc.textContent))
    ) {
      hydrationScripts.push({
        id: id || type || 'inline-hydration',
        text: (sc.textContent || '').slice(0, 50000)
      });
    }
  }

  const bodyClone = document.body ? document.body.cloneNode(true) : null;
  if (bodyClone) {
    for (const ld of bodyClone.querySelectorAll('script[type="application/ld+json"]')) {
      ld.remove();
    }
  }
  const rawText = bodyClone ? (bodyClone.innerHTML || '').slice(0, 80000) : '';

  return { hiddenInputs, dataAndAriaAttrs, hydrationScripts, rawText };
})()`;

const DISCOVER_PLAYBACK_CONTROLS_SCRIPT = `(() => {
  const hasVisibleCanvas = [...document.querySelectorAll('canvas')].some((c) => {
    const st = window.getComputedStyle(c);
    if (st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') return false;
    const r = c.getBoundingClientRect();
    return r.width >= 24 && r.height >= 24;
  });
  const hasMedia = [...document.querySelectorAll('video, audio')].some((m) => {
    const st = window.getComputedStyle(m);
    if (st.display === 'none' || st.visibility === 'hidden') return false;
    return true;
  });
  if (!hasVisibleCanvas && !hasMedia) return [];

  const PLAYBACK_RE = /\\b(?:play|play\\s+again|resume|replay|restart|start|auto-?play)\\b/i;
  const RESTART_RE = /\\b(?:play\\s+again|replay|restart)\\b/i;
  const results = [];
  let idx = 0;
  for (const el of document.querySelectorAll('button, [role="button"]')) {
    if (results.length >= 4) break;
    if (el.hasAttribute('data-prodweld-ignore')) continue;
    if (el.closest('nav, footer, [role="navigation"], [role="banner"], [role="contentinfo"]')) continue;
    const nearestHeader = el.closest('header');
    if (nearestHeader && !nearestHeader.closest('main, section, article')) continue;
    if (el.tagName.toLowerCase() === 'button' && el.disabled) continue;
    if (el.getAttribute('aria-disabled') === 'true') continue;
    const st = window.getComputedStyle(el);
    if (st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') continue;
    const r = el.getBoundingClientRect();
    if (r.width < 4 || r.height < 4) continue;
    const label = (
      el.getAttribute('aria-label') ||
      el.textContent ||
      el.getAttribute('title') ||
      ''
    ).replace(/\\s+/g, ' ').trim().slice(0, 80);
    if (!PLAYBACK_RE.test(label)) continue;
    const marker = 'pw-play-' + idx;
    el.setAttribute('data-pw-play-id', marker);
    results.push({
      index: idx,
      label,
      tag: el.tagName.toLowerCase(),
      selectorId: marker,
      isRestartLike: RESTART_RE.test(label)
    });
    idx++;
  }
  return results;
})()`;

const CAPTURE_PLAYBACK_LIVENESS_SCRIPT = `((excludeSel) => {
  const hashStr = (s) => {
    let h = 2166136261;
    const step = s.length > 8192 ? Math.floor(s.length / 4096) : 1;
    for (let i = 0; i < s.length; i += step) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return (h >>> 0).toString(16) + ':' + s.length;
  };
  const canvasHashes = [];
  let hasTaintedCanvas = false;
  for (const c of document.querySelectorAll('canvas')) {
    const st = window.getComputedStyle(c);
    const r = c.getBoundingClientRect();
    if (st.display === 'none' || st.visibility === 'hidden' || r.width < 24 || r.height < 24) continue;
    try {
      canvasHashes.push(hashStr(c.toDataURL()));
    } catch {
      hasTaintedCanvas = true;
      canvasHashes.push('tainted:' + c.width + 'x' + c.height);
    }
  }
  const mediaEls = [...document.querySelectorAll('video, audio')];
  let mediaPlaying = false;
  let mediaTimeSum = 0;
  for (const m of mediaEls) {
    if (!m.paused && !m.ended) mediaPlaying = true;
    if (typeof m.currentTime === 'number' && Number.isFinite(m.currentTime)) {
      mediaTimeSum += m.currentTime;
    }
  }
  const progressValues = [...document.querySelectorAll('progress')].map((p) => String(p.value) + '/' + String(p.max));
  const liveParts = [];
  for (const lr of document.querySelectorAll('[role="status"], [aria-live]')) {
    if (excludeSel && lr.matches && lr.matches(excludeSel)) continue;
    liveParts.push((lr.textContent || '').replace(/\\s+/g, ' ').trim());
  }
  const root = document.querySelector('main') || document.body;
  let nonSelfContent = '';
  if (root) {
    const clone = root.cloneNode(true);
    if (excludeSel) {
      for (const selfEl of clone.querySelectorAll(excludeSel)) {
        selfEl.remove();
      }
    }
    for (const ch of clone.querySelectorAll('script, style, noscript, nav, footer')) {
      ch.remove();
    }
    nonSelfContent = (clone.textContent || '').replace(/\\s+/g, ' ').trim().slice(0, 4000);
  }
  const dialogCount = document.querySelectorAll(
    'dialog[open], [role="dialog"]:not([hidden]), [aria-modal="true"]:not([hidden])'
  ).length;
  return {
    canvasHashes,
    hasTaintedCanvas,
    mediaCount: mediaEls.length,
    mediaPlaying,
    mediaTimeSum: Math.round(mediaTimeSum * 1000) / 1000,
    progressValues,
    liveText: liveParts.join('|').slice(0, 1000),
    nonSelfContent,
    dialogCount,
    href: window.location.href
  };
})`;

const DISCOVER_DISCLOSURE_TRIGGERS_SCRIPT = `(() => {
  const results = [];
  let idx = 0;
  for (const el of document.querySelectorAll('button[aria-expanded]')) {
    if (results.length >= 4) break;
    if (el.hasAttribute('data-prodweld-ignore')) continue;
    if (el.disabled || el.getAttribute('aria-disabled') === 'true') continue;
    if (el.closest('dialog, [role="dialog"], [aria-modal="true"]')) continue;
    const st = window.getComputedStyle(el);
    if (st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') continue;
    const r = el.getBoundingClientRect();
    if (r.width < 4 || r.height < 4) continue;
    const label = (
      el.getAttribute('aria-label') ||
      el.textContent ||
      el.getAttribute('title') ||
      el.id ||
      'disclosure'
    ).replace(/\\s+/g, ' ').trim().slice(0, 60);
    const marker = 'pw-disc-' + idx;
    el.setAttribute('data-pw-disc-id', marker);
    results.push({ index: idx, label, selectorId: marker });
    idx++;
  }
  return results;
})()`;

const DISCOVER_SAFE_CONTROLS_SCRIPT = `(() => {
  const results = [];
  const candidates = document.querySelectorAll('button, [role="tab"], [aria-expanded]');
  let idx = 0;
  for (const el of candidates) {
    if (results.length >= 8) break;
    if (el.hasAttribute('data-prodweld-ignore')) continue;
    if (el.hasAttribute('data-pw-play-id')) continue;
    if (el.closest('nav, header, footer, [role="navigation"], [role="banner"], [role="contentinfo"]')) continue;
    const tag = el.tagName.toLowerCase();
    if (tag === 'a') {
      const href = (el.getAttribute('href') || '').trim();
      if (/^https?:\\/\\//i.test(href) || /^mailto:/i.test(href)) continue;
    }
    if (tag === 'button') {
      const btnType = (el.getAttribute('type') || '').toLowerCase();
      if (btnType === 'submit' || btnType === 'reset') continue;
      if (!btnType && el.closest('form')) continue;
      if (el.disabled) continue;
    }
    if (el.getAttribute('aria-disabled') === 'true') continue;
    // Skip already-active tabs or current-item controls where clicking again is intentionally idempotent
    if (
      el.getAttribute('aria-selected') === 'true' ||
      el.getAttribute('aria-current') === 'page' ||
      el.getAttribute('aria-current') === 'true'
    ) {
      continue;
    }
    const st = window.getComputedStyle(el);
    if (st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') continue;
    const rect = el.getBoundingClientRect();
    if (rect.width < 4 || rect.height < 4) continue;

    const label = (
      el.getAttribute('aria-label') ||
      el.textContent ||
      el.getAttribute('title') ||
      el.id ||
      tag
    ).replace(/\\s+/g, ' ').trim().slice(0, 60);

    const marker = 'pw-ctrl-' + idx;
    el.setAttribute('data-pw-probe-id', marker);
    results.push({
      index: idx,
      label,
      tag,
      role: (el.getAttribute('role') || '').toLowerCase(),
      hasAriaExpanded: el.hasAttribute('aria-expanded'),
      selectorId: marker
    });
    idx++;
  }
  return results;
})()`;

const NORMALIZED_DOM_SNAPSHOT_SCRIPT = `(() => {
  const root = document.querySelector('main') || document.body;
  if (!root) return '';
  const chromeSelector = 'nav, aside, header, footer, [role="navigation"], [role="banner"], [role="contentinfo"], script, style, noscript';
  const clone = root.cloneNode(true);
  for (const chrome of clone.querySelectorAll(chromeSelector)) {
    chrome.remove();
  }
  const all = [clone, ...clone.querySelectorAll('*')];
  for (const node of all) {
    if (node.removeAttribute) {
      node.removeAttribute('class');
      node.removeAttribute('style');
      node.removeAttribute('data-pw-probe-id');
    }
  }
  const formState = [];
  for (const field of root.querySelectorAll('input:not([type="hidden"]), select, textarea')) {
    if (field.closest(chromeSelector)) continue;
    const val = field.type === 'checkbox' || field.type === 'radio' ? String(field.checked) : String(field.value || '');
    formState.push((field.name || field.id || field.tagName) + '=' + val);
  }
  const dialogs = document.querySelectorAll('dialog[open], [role="dialog"]:not([hidden]), [aria-modal="true"]:not([hidden])').length;
  const html = (clone.innerHTML || '').replace(/\\s+/g, ' ').trim();
  // Collect visible text strictly from non-chrome elements, lowercased so CSS text-transform
  // cosmetic toggles cannot bypass dead-or-cosmetic-control detection while real panel reveals still register.
  const textParts = [];
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  let curNode = walker.nextNode();
  while (curNode) {
    const raw = (curNode.textContent || '').trim();
    if (raw) {
      const parentEl = curNode.parentElement;
      if (parentEl && !parentEl.closest(chromeSelector)) {
        const st = window.getComputedStyle(parentEl);
        const r = parentEl.getBoundingClientRect();
        if (st.display !== 'none' && st.visibility !== 'hidden' && st.opacity !== '0' && r.width > 0 && r.height > 0) {
          textParts.push(raw.toLowerCase());
        }
      }
    }
    curNode = walker.nextNode();
  }
  const visibleText = textParts.join(' ').replace(/\\s+/g, ' ').trim();
  return JSON.stringify({
    href: window.location.href,
    scrollY: Math.round(window.scrollY || 0),
    dialogs,
    formState,
    html,
    visibleText
  });
})()`;

const CHECK_LIVE_REGION_AND_FOCUSABLES_SCRIPT = `(() => {
  const focusables = document.querySelectorAll('a[href], button:not(:disabled), input:not([type="hidden"]):not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])');
  let visibleFocusables = 0;
  for (const el of focusables) {
    const st = window.getComputedStyle(el);
    const r = el.getBoundingClientRect();
    if (st.display !== 'none' && st.visibility !== 'hidden' && r.width > 0 && r.height > 0) {
      visibleFocusables++;
    }
  }
  const hasLiveRegion = Boolean(
    document.querySelector('[role="status"], [role="alert"], [aria-live="polite"], [aria-live="assertive"]')
  );
  return { hasFocusableControls: visibleFocusables > 0, hasLiveRegion };
})()`;

const INSPECT_ACTIVE_FOCUS_SCRIPT = `(() => {
  const el = document.activeElement;
  if (!el || el === document.body || el === document.documentElement) {
    return { reached: false, visibleIndicator: false, tag: 'body', label: '' };
  }
  const st = window.getComputedStyle(el);
  const outlineWidth = parseFloat(st.outlineWidth || '0');
  const hasOutline = st.outlineStyle !== 'none' && outlineWidth > 0;
  const hasBoxShadow = Boolean(st.boxShadow && st.boxShadow !== 'none');
  let matchesFocusVisible = false;
  try {
    matchesFocusVisible = el.matches(':focus-visible');
  } catch {
    matchesFocusVisible = false;
  }
  const hasVisibleBorder =
    (st.borderTopStyle !== 'none' && parseFloat(st.borderTopWidth || '0') >= 2) ||
    (st.borderBottomStyle !== 'none' && parseFloat(st.borderBottomWidth || '0') >= 2);
  const visibleIndicator = hasOutline || hasBoxShadow || (matchesFocusVisible && hasVisibleBorder);
  const label = (el.getAttribute('aria-label') || el.textContent || el.id || el.tagName).replace(/\\s+/g, ' ').trim().slice(0, 40);
  return {
    reached: true,
    visibleIndicator,
    tag: el.tagName.toLowerCase(),
    label
  };
})()`;

function scanJsonObjectForSensitiveKeys(
  obj: unknown,
  pathPrefix: string,
  hits: Array<{ keyPath: string; value: string; isP0: boolean }>,
  depth = 0
): void {
  if (depth > 8 || obj === null || obj === undefined || hits.length >= 10) return;
  if (typeof obj === 'string') {
    for (const pat of P0_SECRET_PATTERNS) {
      pat.re.lastIndex = 0;
      const m = pat.re.exec(obj);
      if (m) {
        hits.push({ keyPath: pathPrefix || 'hydration', value: m[0], isP0: true });
        return;
      }
    }
    JWT_RE.lastIndex = 0;
    const jm = JWT_RE.exec(obj);
    if (jm) {
      hits.push({ keyPath: pathPrefix || 'hydration', value: jm[0], isP0: true });
    }
    return;
  }
  if (Array.isArray(obj)) {
    for (let i = 0; i < Math.min(obj.length, 30); i++) {
      scanJsonObjectForSensitiveKeys(obj[i], `${pathPrefix}[${i}]`, hits, depth + 1);
    }
    return;
  }
  if (typeof obj === 'object') {
    for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
      const nextPath = pathPrefix ? `${pathPrefix}.${k}` : k;
      if (
        typeof v === 'string' &&
        !isPlaceholderValue(v) &&
        SENSITIVE_FIELD_KEY_RE.test(k) &&
        !PUBLIC_KEY_ALLOWLIST_RE.test(k) &&
        !/^pk_(?:live|test)_/i.test(v)
      ) {
        hits.push({ keyPath: nextPath, value: v, isP0: false });
      }
      scanJsonObjectForSensitiveKeys(v, nextPath, hits, depth + 1);
    }
  }
}

export function detectGuestDomLeaks(
  snapshot: DomLeakSnapshot,
  url: string
): AuditFinding[] {
  const findings: AuditFinding[] = [];
  const seen = new Set<string>();

  const pushUnique = (finding: AuditFinding) => {
    const key = `${finding.severity}::${finding.title}`;
    if (seen.has(key)) return;
    seen.add(key);
    findings.push(finding);
  };

  // 1. Scan raw rendered DOM & hydration text for P0 secret prefixes + JWTs
  const scanBlobs: Array<{ source: string; content: string }> = [
    ...snapshot.hydrationScripts.map((s) => ({ source: `hydration#${s.id}`, content: s.text })),
    ...snapshot.hiddenInputs.map((i) => ({ source: `input[name="${i.name}"]`, content: i.value })),
    ...snapshot.dataAndAriaAttrs.map((a) => ({ source: `attribute ${a.attr}`, content: a.value })),
    { source: 'rendered DOM', content: snapshot.rawText }
  ];

  for (const blob of scanBlobs) {
    for (const pat of P0_SECRET_PATTERNS) {
      pat.re.lastIndex = 0;
      const m = pat.re.exec(blob.content);
      if (m) {
        pushUnique({
          id: `interact-guest-secret-${findings.length}`,
          auditorId: 'interaction-resilience',
          bugClass: 'guest-dom-secret-or-pii-leak',
          severity: 'P0',
          title: `Guest DOM exposes ${pat.label} in ${blob.source}`,
          detail: 'Unauthenticated guest HTML, attributes, or hydration JSON leaks a live credential or private key.',
          evidence: `${blob.source}: ${redactToken(m[0])}`,
          url,
          recommendation: 'Remove secret values from server-rendered props, hidden inputs, and client DOM; keep credentials strictly server-side.'
        });
      }
    }

    JWT_RE.lastIndex = 0;
    const jm = JWT_RE.exec(blob.content);
    if (jm) {
      const payload = decodeJwtPayload(jm[0]);
      const role = typeof payload?.role === 'string' ? payload.role : '';
      const isServiceRole = role.toLowerCase() === 'service_role';
      pushUnique({
        id: `interact-guest-jwt-${findings.length}`,
        auditorId: 'interaction-resilience',
        bugClass: 'guest-dom-secret-or-pii-leak',
        severity: 'P0',
        title: isServiceRole
          ? `Guest DOM leaks Supabase service_role JWT in ${blob.source}`
          : `Guest DOM exposes signed JWT token in ${blob.source}`,
        detail: 'Signed bearer JWTs rendered into guest HTML, data-* attributes, or hydration state can be scraped by any visitor or XSS payload.',
        evidence: `${blob.source}: ${redactToken(jm[0])}${role ? ` (role=${role})` : ''}`,
        url,
        recommendation: 'Store session tokens in HttpOnly Secure SameSite cookies and never serialize JWTs or service_role keys into HTML or SSR hydration payloads.'
      });
    }
  }

  // 2. Scan hidden inputs & data-* attributes for private/admin credential keys (P1)
  for (const inp of snapshot.hiddenInputs) {
    if (
      SENSITIVE_FIELD_KEY_RE.test(inp.name) &&
      !PUBLIC_KEY_ALLOWLIST_RE.test(inp.name) &&
      !isPlaceholderValue(inp.value)
    ) {
      pushUnique({
        id: `interact-guest-hidden-field-${findings.length}`,
        auditorId: 'interaction-resilience',
        bugClass: 'guest-dom-secret-or-pii-leak',
        severity: 'P1',
        title: `Guest hidden input exposes sensitive field "${inp.name}"`,
        detail: 'Sensitive credential or private account fields must not be embedded in unauthenticated hidden form inputs.',
        evidence: `input[type="hidden"][name="${inp.name}"] = ${redactToken(inp.value)}`,
        url,
        recommendation: 'Keep sensitive secrets and private user/admin credentials strictly on the server.'
      });
    }
  }

  for (const a of snapshot.dataAndAriaAttrs) {
    const keyPart = a.attr.replace(/^(?:data|aria)-/i, '');
    if (
      SENSITIVE_FIELD_KEY_RE.test(keyPart) &&
      !PUBLIC_KEY_ALLOWLIST_RE.test(keyPart) &&
      !isPlaceholderValue(a.value) &&
      !/^pk_(?:live|test)_/i.test(a.value)
    ) {
      pushUnique({
        id: `interact-guest-attr-${findings.length}`,
        auditorId: 'interaction-resilience',
        bugClass: 'guest-dom-secret-or-pii-leak',
        severity: 'P1',
        title: `Guest DOM attribute "${a.attr}" exposes sensitive credential or secret`,
        detail: 'Embedding secrets, API keys, or private tokens inside data-*/aria-* attributes exposes them to every guest visitor.',
        evidence: `${a.attr} = ${redactToken(a.value)}`,
        url,
        recommendation: 'Remove private credentials and tokens from DOM attributes and keep secrets server-side.'
      });
    }
  }

  // 3. Parse hydration JSON (#__NEXT_DATA__ etc.) for private/admin credential keys
  for (const script of snapshot.hydrationScripts) {
    const trimmed = script.text.trim();
    if (!trimmed) continue;
    let parsed: unknown = null;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      const jsonMatch = /\{[\s\S]*\}/.exec(trimmed);
      if (jsonMatch) {
        try {
          parsed = JSON.parse(jsonMatch[0]);
        } catch {
          parsed = null;
        }
      }
    }
    if (parsed) {
      const jsonHits: Array<{ keyPath: string; value: string; isP0: boolean }> = [];
      scanJsonObjectForSensitiveKeys(parsed, script.id, jsonHits);
      for (const hit of jsonHits) {
        pushUnique({
          id: `interact-guest-hydration-${findings.length}`,
          auditorId: 'interaction-resilience',
          bugClass: 'guest-dom-secret-or-pii-leak',
          severity: hit.isP0 ? 'P0' : 'P1',
          title: `SSR hydration payload exposes sensitive field "${hit.keyPath}"`,
          detail: 'Server-side hydration JSON (#__NEXT_DATA__ / initial state) serialized a private credential or secret into guest HTML.',
          evidence: `${hit.keyPath} = ${redactToken(hit.value)}`,
          url,
          recommendation: 'Whitelist public-safe DTO fields before returning props from getServerSideProps / RSC loaders.'
        });
      }
    }
  }

  return findings;
}

function resolvePerfBudgetConfig(ctx: UrlAuditContext): PerfBudgetConfig | null {
  if (ctx.perfBudget === false) return null;
  const cap = ctx.capabilities?.perfBudget;
  if (cap && typeof cap === 'object') {
    return {
      maxLoadMs: cap.maxLoadMs ?? 6000,
      maxHeapGrowthMb: cap.maxHeapGrowthMb ?? 25,
      maxDomNodeGrowth: cap.maxDomNodeGrowth ?? 500,
      cpuThrottleRate: cap.cpuThrottleRate ?? 4
    };
  }
  if (ctx.perfBudget === true || cap === true) {
    return {
      maxLoadMs: 6000,
      maxHeapGrowthMb: 25,
      maxDomNodeGrowth: 500,
      cpuThrottleRate: 4
    };
  }
  return null;
}

async function sampleHeapAndDom(
  ctx: UrlAuditContext,
  cdp?: PlaywrightCdpSessionLike
): Promise<{ heapBytes: number; domNodes: number }> {
  let heapBytes = 0;
  let cdpDomNodes = 0;
  if (cdp) {
    await cdp.send('HeapProfiler.collectGarbage').catch(() => {});
    try {
      const metricsRes = (await cdp.send('Performance.getMetrics')) as {
        metrics?: Array<{ name: string; value: number }>;
      };
      const heapMetric = metricsRes?.metrics?.find((m) => m.name === 'JSHeapUsedSize');
      if (heapMetric && Number.isFinite(heapMetric.value)) {
        heapBytes = heapMetric.value;
      }
      const nodesMetric = metricsRes?.metrics?.find((m) => m.name === 'Nodes');
      if (nodesMetric && Number.isFinite(nodesMetric.value)) {
        cdpDomNodes = nodesMetric.value;
      }
    } catch {
      // fallback below
    }
  }
  const domStats = await ctx.page.evaluate<{ heapBytes: number; domNodes: number }>(
    `(() => {
      const mem = performance && performance.memory ? performance.memory.usedJSHeapSize : 0;
      return {
        heapBytes: typeof mem === 'number' && Number.isFinite(mem) ? mem : 0,
        domNodes: document.querySelectorAll('*').length
      };
    })()`
  );
  return {
    heapBytes: heapBytes > 0 ? heapBytes : domStats.heapBytes,
    domNodes: Math.max(cdpDomNodes, domStats.domNodes)
  };
}

export const auditor: ProdWeldUrlAuditor = {
  id: 'interaction-resilience',
  scope: 'url',
  tier: 'release',
  displayName: 'WeldInteract — Live Interaction, Guest DOM Leak, Keyboard & Resilience Auditor',
  description:
    'Probes safe interactive controls for cosmetic/dead no-ops (stripping class & nav chrome), scans guest DOM/hydration for leaked secrets or PII, checks keyboard focus/live regions, verifies mobile URL input bare-domain tolerance, checks double-click/history stability, and runs opt-in CPU/heap budgets.',
  bugClasses: [
    'dead-or-cosmetic-control',
    'noop-playback-or-canvas-control',
    'popover-escape-focus-strand',
    'guest-dom-secret-or-pii-leak',
    'keyboard-or-live-region-gap',
    'history-or-doubleclick-instability',
    'spa-memory-or-cpu-budget-regression',
    'mobile-url-input-blocks-bare-domain'
  ],
  async run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;
    const skippedBugClasses: string[] = [];

    // 1. Guest DOM secret or PII leak scan
    checksEvaluated++;
    const domLeakSnapshot = await ctx.page.evaluate<DomLeakSnapshot>(COLLECT_DOM_LEAKS_SCRIPT);
    findings.push(...detectGuestDomLeaks(domLeakSnapshot, ctx.url));

    // 1b. Mobile bare-domain URL input friction check
    checksEvaluated++;
    const urlInputs = await ctx.page.evaluate<UrlInputCandidate[]>(COLLECT_URL_INPUTS_SCRIPT);
    for (let i = 0; i < urlInputs.length; i++) {
      const inp = urlInputs[i]!;
      if (inp.hasStrictAttr) continue;
      const descriptor = `${inp.id} ${inp.name} ${inp.placeholder} ${inp.label}`;
      if (STRICT_OAUTH_URI_INPUT_RE.test(descriptor)) continue;
      const displayLabel = inp.label || inp.placeholder || inp.name || inp.id || `url-input-${i}`;
      findings.push({
        id: `interact-mobile-url-input-${i}-${inp.id || inp.name || 'field'}`,
        auditorId: 'interaction-resilience',
        bugClass: 'mobile-url-input-blocks-bare-domain',
        severity: 'P2',
        title: `General website input "${displayLabel}" uses <input type="url"> which blocks bare domains on mobile`,
        detail:
          'Native <input type="url"> rejects bare domains like "acme.com" unless users manually type "https://", creating high form-abandonment friction on mobile keyboards.',
        evidence: `<input type="url" id="${inp.id}" name="${inp.name}" placeholder="${inp.placeholder}">`,
        url: ctx.url,
        recommendation:
          'Use <input type="text" inputMode="url" autoCapitalize="none" autoCorrect="off" spellCheck={false} /> and auto-prepend "https://" on submit when no scheme is provided.'
      });
    }

    // Attach temporary runtime instability listeners during interactive probing
    const probePageErrors: string[] = [];
    const probeHttp5xx: string[] = [];
    const onPageError = (err: unknown) => {
      const msg = err instanceof Error ? err.message : String(err);
      probePageErrors.push(msg);
    };
    const onResponse = (res: { status?: () => number; url?: () => string }) => {
      try {
        const status = res?.status?.() ?? 0;
        if (status >= 500) {
          probeHttp5xx.push(`HTTP ${status} ${res?.url?.() ?? ''}`);
        }
      } catch {
        // ignore
      }
    };
    ctx.page.on?.('pageerror', onPageError);
    ctx.page.on?.('response', onResponse);

    let dynamicNonDisclosureMutationOccurred = false;
    let firstSafeControlSelector: string | null = null;
    const originalUrl = ctx.page.url();

    try {
      // 2a. Playback / Canvas control liveness probe (catches Play/Resume/Replay/Restart buttons
      // that only toggle aria-pressed/CSS/icon while <canvas>/<video>/<audio> & counters stay frozen)
      checksEvaluated++;
      const playbackControls = await ctx.page.evaluate<PlaybackControlInfo[]>(DISCOVER_PLAYBACK_CONTROLS_SCRIPT);
      let playbackNetworkCount = 0;
      const onPlaybackResponse = () => {
        playbackNetworkCount++;
      };
      ctx.page.on?.('response', onPlaybackResponse);
      try {
        for (const pCtrl of playbackControls) {
          const pSel = `[data-pw-play-id="${pCtrl.selectorId}"]`;
          const sampleLiveness = async (): Promise<PlaybackLivenessSnapshot> =>
            ctx.page.evaluate<PlaybackLivenessSnapshot>(`(${CAPTURE_PLAYBACK_LIVENESS_SCRIPT})(${JSON.stringify(pSel)})`);

          const pre0 = await sampleLiveness();
          await ctx.page.waitForTimeout(110);
          const pre1 = await sampleLiveness();
          const alreadyAnimating =
            JSON.stringify(pre0.canvasHashes) !== JSON.stringify(pre1.canvasHashes) ||
            pre1.mediaPlaying ||
            pre1.mediaTimeSum > pre0.mediaTimeSum ||
            pre0.liveText !== pre1.liveText;

          // If the stage is already animating on its own and this isn't an explicit Replay/Restart/Play Again
          // button, skip to avoid false positives on an already-running player.
          if (alreadyAnimating && !pCtrl.isRestartLike) {
            continue;
          }

          const beforeNet = playbackNetworkCount;
          let clicked = false;
          if (ctx.page.click) {
            try {
              await ctx.page.click(pSel, { timeout: 2500 });
              clicked = true;
            } catch {
              // fallback below
            }
          }
          if (!clicked) {
            clicked = Boolean(
              await ctx.page.evaluate<boolean, string>(
                (sel) => {
                  const el = document.querySelector<HTMLElement>(sel);
                  if (!el) return false;
                  el.click();
                  return true;
                },
                pSel
              )
            );
          }
          if (!clicked) continue;

          await ctx.page.waitForTimeout(80);
          const post1 = await sampleLiveness();
          await ctx.page.waitForTimeout(320);
          const post2 = await sampleLiveness();

          const canvasChanged =
            JSON.stringify(pre1.canvasHashes) !== JSON.stringify(post1.canvasHashes) ||
            JSON.stringify(post1.canvasHashes) !== JSON.stringify(post2.canvasHashes) ||
            JSON.stringify(pre1.canvasHashes) !== JSON.stringify(post2.canvasHashes);
          const allCanvasesTaintedOnly =
            post2.hasTaintedCanvas &&
            post2.canvasHashes.length > 0 &&
            post2.canvasHashes.every((h) => h.startsWith('tainted:')) &&
            post2.mediaCount === 0;
          const mediaChanged =
            post1.mediaPlaying ||
            post2.mediaPlaying ||
            post2.mediaTimeSum > pre1.mediaTimeSum ||
            post2.mediaTimeSum !== post1.mediaTimeSum;
          const progressChanged =
            JSON.stringify(pre1.progressValues) !== JSON.stringify(post1.progressValues) ||
            JSON.stringify(pre1.progressValues) !== JSON.stringify(post2.progressValues);
          const liveChanged = pre1.liveText !== post1.liveText || pre1.liveText !== post2.liveText;
          const contentChanged =
            pre1.nonSelfContent !== post1.nonSelfContent ||
            pre1.nonSelfContent !== post2.nonSelfContent;
          const dialogChanged =
            pre1.dialogCount !== post1.dialogCount || pre1.dialogCount !== post2.dialogCount;
          const urlChanged = post2.href !== pre1.href;
          const networkChanged = playbackNetworkCount > beforeNet;

          if (urlChanged && /^https?:\/\//i.test(originalUrl)) {
            await ctx.page.goto(originalUrl, { waitUntil: 'load', timeout: 15000 }).catch(() => {});
            await ctx.page.waitForTimeout(100);
          }

          if (
            !allCanvasesTaintedOnly &&
            !canvasChanged &&
            !mediaChanged &&
            !progressChanged &&
            !liveChanged &&
            !contentChanged &&
            !dialogChanged &&
            !urlChanged &&
            !networkChanged
          ) {
            findings.push({
              id: `interact-noop-playback-${pCtrl.index}`,
              auditorId: 'interaction-resilience',
              bugClass: 'noop-playback-or-canvas-control',
              severity: 'P1',
              title: `Playback/canvas control "${pCtrl.label}" does not animate or advance stage`,
              detail:
                'Clicking this Play/Resume/Replay/Start control beside a visible <canvas> or media element produced zero canvas pixel movement, zero media playback progress, and zero counter/content updates over 400ms (even if the button toggled its own aria-pressed/icon/class).',
              evidence: `<${pCtrl.tag}> "${pCtrl.label}": canvas hashes (${post2.canvasHashes.join(',') || 'none'}), mediaTime=${post2.mediaTimeSum}s, and live counters stayed completely frozen after click`,
              url: ctx.url,
              recommendation:
                'Wire Play/Play Again/Resume/Replay/Start controls to actually start or restart the canvas animation loop or media playback (and convert finished states into Play Again rather than toggling pause on a stopped stage).'
            });
          }
        }
      } finally {
        ctx.page.off?.('response', onPlaybackResponse);
      }

      // 2b. Dead or cosmetic-only interactive control probe (class-stripped, chrome-stripped DOM diff)
      checksEvaluated++;
      const discoveredControls = await ctx.page.evaluate<ProbedControlInfo[]>(DISCOVER_SAFE_CONTROLS_SCRIPT);
      const safeControls = discoveredControls.filter((c) => !DESTRUCTIVE_OR_SIDEEFFECT_LABEL_RE.test(c.label));

      let networkEventCount = 0;
      const onAnyResponse = () => {
        networkEventCount++;
      };
      ctx.page.on?.('response', onAnyResponse);

      try {
        for (const ctrl of safeControls) {
          const selector = `[data-pw-probe-id="${ctrl.selectorId}"]`;

          // Re-verify control is still attached and visible (an earlier click may have mutated client-side state
          // and unmounted sibling controls even when window.location.href did not change).
          let isAttached = await ctx.page.evaluate<boolean, string>(
            (sel) => {
              const el = document.querySelector<HTMLElement>(sel);
              if (!el) return false;
              const st = window.getComputedStyle(el);
              if (st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') return false;
              const r = el.getBoundingClientRect();
              return r.width >= 4 && r.height >= 4;
            },
            selector
          );

          if (!isAttached && /^https?:\/\//i.test(originalUrl)) {
            await ctx.page.goto(originalUrl, { waitUntil: 'load', timeout: 15000 }).catch(() => {});
            await ctx.page.waitForTimeout(100);
            await ctx.page.evaluate<ProbedControlInfo[]>(DISCOVER_SAFE_CONTROLS_SCRIPT).catch(() => {});
            isAttached = await ctx.page.evaluate<boolean, string>(
              (sel) => {
                const el = document.querySelector<HTMLElement>(sel);
                if (!el) return false;
                const st = window.getComputedStyle(el);
                if (st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') return false;
                const r = el.getBoundingClientRect();
                return r.width >= 4 && r.height >= 4;
              },
              selector
            );
          }

          if (!isAttached) {
            continue;
          }

          if (!firstSafeControlSelector) firstSafeControlSelector = selector;

          const beforeSnap = await ctx.page.evaluate<string>(NORMALIZED_DOM_SNAPSHOT_SCRIPT);
          const beforeNet = networkEventCount;
          let clicked = false;

          if (ctx.page.click) {
            try {
              await ctx.page.click(selector, { timeout: 2500 });
              clicked = true;
            } catch {
              // fallback to synthetic DOM click if element moved or obscured
            }
          }
          if (!clicked) {
            clicked = Boolean(
              await ctx.page.evaluate<boolean, string>(
                (sel) => {
                  const el = document.querySelector<HTMLElement>(sel);
                  if (!el) return false;
                  el.click();
                  return true;
                },
                selector
              )
            );
          }

          if (!clicked) {
            continue;
          }

          await ctx.page.waitForTimeout(100);
          let afterSnap = await ctx.page.evaluate<string>(NORMALIZED_DOM_SNAPSHOT_SCRIPT);
          let afterNet = networkEventCount;

          // Allow React.lazy / startTransition async renders one extra short settle window before flagging
          if (beforeSnap === afterSnap && afterNet === beforeNet) {
            await ctx.page.waitForTimeout(150);
            afterSnap = await ctx.page.evaluate<string>(NORMALIZED_DOM_SNAPSHOT_SCRIPT);
            afterNet = networkEventCount;
          }

          if (beforeSnap === afterSnap && afterNet === beforeNet) {
            findings.push({
              id: `interact-dead-control-${ctrl.index}`,
              auditorId: 'interaction-resilience',
              bugClass: 'dead-or-cosmetic-control',
              severity: 'P1',
              title: `Dead or cosmetic-only control: "${ctrl.label}"`,
              detail:
                'Clicking this visible non-destructive control produced zero meaningful state or content change after stripping CSS class/style attributes and navigation chrome.',
              evidence: `<${ctrl.tag}> "${ctrl.label}" produced identical normalized DOM before and after click`,
              url: ctx.url,
              recommendation:
                'Wire the control to real application state, content updates, or navigation, or remove non-functional placeholder controls before release.'
            });
          } else if (beforeSnap !== afterSnap && ctrl.role !== 'tab' && !ctrl.hasAriaExpanded) {
            dynamicNonDisclosureMutationOccurred = true;
          }

          // Restore original URL if a safe control navigated away
          if (ctx.page.url() !== originalUrl) {
            await ctx.page.goto(originalUrl, { waitUntil: 'load', timeout: 15000 }).catch(() => {});
            await ctx.page.waitForTimeout(100);
            await ctx.page.evaluate<ProbedControlInfo[]>(DISCOVER_SAFE_CONTROLS_SCRIPT).catch(() => {});
          }
        }
      } finally {
        ctx.page.off?.('response', onAnyResponse);
      }

      // 3. Keyboard Tab reachability, :focus-visible indicator & live-region check
      checksEvaluated++;
      const kbdBase = await ctx.page.evaluate<{ hasFocusableControls: boolean; hasLiveRegion: boolean }>(
        CHECK_LIVE_REGION_AND_FOCUSABLES_SCRIPT
      );
      const kbdResult: KeyboardCheckResult = {
        hasFocusableControls: kbdBase.hasFocusableControls,
        tabReachedInteractive: true,
        hasVisibleFocusIndicator: true,
        activeTag: '',
        activeLabel: '',
        hasLiveRegion: kbdBase.hasLiveRegion
      };

      if (kbdBase.hasFocusableControls && ctx.page.keyboard) {
        await ctx.page.evaluate(`(() => { if (document.activeElement && document.activeElement.blur) document.activeElement.blur(); })()`);
        let reached = false;
        let visibleIndicator = false;
        let lastTag = 'body';
        let lastLabel = '';

        for (let step = 0; step < 3; step++) {
          await ctx.page.keyboard.press('Tab');
          await ctx.page.waitForTimeout(30);
          const focusState = await ctx.page.evaluate<{
            reached: boolean;
            visibleIndicator: boolean;
            tag: string;
            label: string;
          }>(INSPECT_ACTIVE_FOCUS_SCRIPT);
          if (focusState.reached) {
            reached = true;
            lastTag = focusState.tag;
            lastLabel = focusState.label;
            if (focusState.visibleIndicator) {
              visibleIndicator = true;
              break;
            }
          }
        }

        kbdResult.tabReachedInteractive = reached;
        kbdResult.hasVisibleFocusIndicator = visibleIndicator;
        kbdResult.activeTag = lastTag;
        kbdResult.activeLabel = lastLabel;

        if (!reached) {
          findings.push({
            id: 'interact-keyboard-unreachable',
            auditorId: 'interaction-resilience',
            bugClass: 'keyboard-or-live-region-gap',
            severity: 'P2',
            title: 'Keyboard Tab navigation did not reach any interactive control',
            detail: 'Pressing Tab did not move focus to any visible interactive control on the page.',
            evidence: `activeElement remained <${lastTag}> after 3 Tab presses`,
            url: ctx.url,
            recommendation: 'Ensure interactive controls use native focusable elements (<button>, <a href>, <input>) without negative tabindex traps.'
          });
        } else if (!visibleIndicator) {
          findings.push({
            id: 'interact-focus-visible-missing',
            auditorId: 'interaction-resilience',
            bugClass: 'keyboard-or-live-region-gap',
            severity: 'P2',
            title: `Keyboard focus indicator hidden on <${lastTag}> "${lastLabel}"`,
            detail: 'Focused interactive elements suppress outline without providing an alternative :focus-visible box-shadow or border indicator.',
            evidence: `<${lastTag}> "${lastLabel}" had outline: none and no visible focus ring on Tab`,
            url: ctx.url,
            recommendation: 'Define a high-contrast :focus-visible outline or box-shadow across all interactive elements.'
          });
        }
      }

      if (dynamicNonDisclosureMutationOccurred && !kbdResult.hasLiveRegion) {
        findings.push({
          id: 'interact-missing-live-region',
          auditorId: 'interaction-resilience',
          bugClass: 'keyboard-or-live-region-gap',
          severity: 'P2',
          title: 'Interactive status update lacks aria-live / role="status" announcement region',
          detail: 'Interactive controls dynamically updated page content without exposing a [role="status"], [role="alert"], or [aria-live] region for assistive technologies.',
          evidence: 'Dynamic DOM update observed on control click with 0 live regions in document',
          url: ctx.url,
          recommendation: 'Expose dynamic action feedback inside a container with role="status" aria-live="polite".'
        });
      }

      // 3b. Non-modal disclosure / popover Escape focus restoration check
      checksEvaluated++;
      if (ctx.page.keyboard) {
        const disclosures = await ctx.page.evaluate<DisclosureControlInfo[]>(DISCOVER_DISCLOSURE_TRIGGERS_SCRIPT);
        for (const disc of disclosures) {
          if (DESTRUCTIVE_OR_SIDEEFFECT_LABEL_RE.test(disc.label)) continue;
          const dSel = `[data-pw-disc-id="${disc.selectorId}"]`;
          const opened = await ctx.page.evaluate<boolean, string>((sel) => {
            const btn = document.querySelector<HTMLElement>(sel);
            if (!btn) return false;
            if (btn.getAttribute('aria-expanded') === 'true') {
              // Already expanded by an earlier probe: close and reopen cleanly to focus inside popover
              btn.click();
            }
            btn.focus();
            btn.click();
            return true;
          }, dSel);
          if (!opened) continue;
          await ctx.page.waitForTimeout(60);
          const isExpandedAfterOpen = await ctx.page.evaluate<boolean, string>((sel) => {
            const btn = document.querySelector<HTMLElement>(sel);
            return btn?.getAttribute('aria-expanded') === 'true';
          }, dSel);
          if (!isExpandedAfterOpen) continue;

          // If opening the popover kept focus on the trigger (no auto-focus inside), Tab once
          // so keyboard focus enters the popover before pressing Escape. If Escape hides the
          // focused child without returning focus to the trigger, document.activeElement drops to <body>.
          const focusStillOnTrigger = await ctx.page.evaluate<boolean, string>((sel) => {
            const btn = document.querySelector<HTMLElement>(sel);
            return Boolean(btn && document.activeElement === btn);
          }, dSel);
          if (focusStillOnTrigger) {
            await ctx.page.keyboard.press('Tab');
            await ctx.page.waitForTimeout(30);
          }

          await ctx.page.keyboard.press('Escape');
          await ctx.page.waitForTimeout(60);
          const afterEscape = await ctx.page.evaluate<{
            closed: boolean;
            strandedOnBody: boolean;
            activeTag: string;
          }, string>((sel) => {
            const btn = document.querySelector<HTMLElement>(sel);
            const closed = Boolean(btn && btn.getAttribute('aria-expanded') === 'false');
            const active = document.activeElement;
            const strandedOnBody =
              !active || active === document.body || active === document.documentElement;
            return {
              closed,
              strandedOnBody,
              activeTag: active ? active.tagName.toLowerCase() : 'none'
            };
          }, dSel);

          if (afterEscape.closed && afterEscape.strandedOnBody) {
            findings.push({
              id: `interact-popover-escape-strand-${disc.index}`,
              auditorId: 'interaction-resilience',
              bugClass: 'popover-escape-focus-strand',
              severity: 'P2',
              title: `Disclosure/popover "${disc.label}" closes on Escape without returning focus to its trigger`,
              detail:
                'Closing an expandable popover or disclosure tray with Escape dropped keyboard focus onto <body> instead of returning focus to the trigger button.',
              evidence: `button[aria-expanded] "${disc.label}" closed on Escape -> activeElement=<${afterEscape.activeTag}>`,
              url: ctx.url,
              recommendation:
                'Call triggerRef.current?.focus() inside the Escape keydown handler when closing non-modal popovers, menus, and disclosure trays.'
            });
          } else if (!afterEscape.closed) {
            // Close the disclosure cleanly so downstream probes start from neutral state
            await ctx.page.evaluate<void, string>((sel) => {
              document.querySelector<HTMLElement>(sel)?.click();
            }, dSel);
            await ctx.page.waitForTimeout(40);
          }
        }
      }

      // 4. Double-click idempotence + Back/Forward history stability
      checksEvaluated++;
      const preHistoryTextLen = await ctx.page.evaluate<number>(
        `(() => (document.body && document.body.innerText ? document.body.innerText.trim().length : 0))()`
      );

      if (firstSafeControlSelector && ctx.page.click) {
        try {
          await ctx.page.click(firstSafeControlSelector, { timeout: 2000 });
          await ctx.page.waitForTimeout(25);
          await ctx.page.click(firstSafeControlSelector, { timeout: 2000 });
          await ctx.page.waitForTimeout(80);
        } catch {
          // Element may have been detached by the first click (e.g. closing modal) — not an exception error
        }
      }

      // Benign history transition + Back/Forward stability probe
      const beforeHistoryHref = ctx.page.url();
      await ctx.page.evaluate(
        `(() => {
          try {
            window.history.pushState({ prodweldProbe: 1 }, '', '#prodweld-history-probe');
          } catch {}
        })()`
      );
      if (ctx.page.goBack) {
        await ctx.page.goBack({ waitUntil: 'domcontentloaded', timeout: 5000 }).catch(() => {});
        await ctx.page.waitForTimeout(60);
      }
      if (ctx.page.goForward) {
        await ctx.page.goForward({ waitUntil: 'domcontentloaded', timeout: 5000 }).catch(() => {});
        await ctx.page.waitForTimeout(60);
      }
      if (ctx.page.goBack) {
        await ctx.page.goBack({ waitUntil: 'domcontentloaded', timeout: 5000 }).catch(() => {});
        await ctx.page.waitForTimeout(60);
      }
      if (ctx.page.url() !== beforeHistoryHref) {
        await ctx.page.evaluate<void, string>((orig) => {
          try {
            window.history.replaceState(null, '', orig);
          } catch {}
        }, beforeHistoryHref);
      }

      const postHistoryTextLen = await ctx.page.evaluate<number>(
        `(() => (document.body && document.body.innerText ? document.body.innerText.trim().length : 0))()`
      );

      if (probePageErrors.length > 0 || probeHttp5xx.length > 0 || (preHistoryTextLen > 20 && postHistoryTextLen === 0)) {
        const evidenceParts: string[] = [];
        if (probePageErrors.length > 0) evidenceParts.push(`pageerrors: ${probePageErrors.slice(0, 3).join('; ')}`);
        if (probeHttp5xx.length > 0) evidenceParts.push(`5xx: ${probeHttp5xx.slice(0, 3).join('; ')}`);
        if (preHistoryTextLen > 20 && postHistoryTextLen === 0) {
          evidenceParts.push('DOM rendered empty after Back/Forward navigation');
        }
        findings.push({
          id: 'interact-history-doubleclick-instability',
          auditorId: 'interaction-resilience',
          bugClass: 'history-or-doubleclick-instability',
          severity: 'P1',
          title: 'Runtime instability during rapid double-click or browser history Back/Forward navigation',
          detail: 'Interactive probing or browser history transitions triggered uncaught runtime exceptions, HTTP 5xx responses, or a blank document.',
          evidence: evidenceParts.join(' | '),
          url: ctx.url,
          recommendation: 'Make click handlers idempotent (debounce/guard in-flight actions) and ensure router/popstate handlers survive Back/Forward navigation without throwing.'
        });
      }

      // 5. Opt-in SPA CPU-throttled load & multi-route memory/DOM budget check
      const budget = resolvePerfBudgetConfig(ctx);
      if (budget) {
        checksEvaluated++;
        let cdp: PlaywrightCdpSessionLike | undefined;
        try {
          cdp = await ctx.page.context?.()?.newCDPSession?.(ctx.page);
          if (cdp) {
            await cdp.send('Performance.enable').catch(() => {});
            await cdp.send('Emulation.setCPUThrottlingRate', { rate: budget.cpuThrottleRate ?? 4 }).catch(() => {});
          }
          const t0 = Date.now();
          await ctx.page.goto(ctx.url, { waitUntil: 'load', timeout: 30000 });
          const throttledLoadMs = Date.now() - t0;
          if (cdp) {
            await cdp.send('Emulation.setCPUThrottlingRate', { rate: 1 }).catch(() => {});
          }

          if (throttledLoadMs > (budget.maxLoadMs ?? 6000)) {
            findings.push({
              id: 'interact-perf-cpu-load-budget',
              auditorId: 'interaction-resilience',
              bugClass: 'spa-memory-or-cpu-budget-regression',
              severity: 'P2',
              title: `4x CPU-throttled load exceeded budget (${throttledLoadMs}ms > ${budget.maxLoadMs ?? 6000}ms)`,
              detail: 'Under 4x CPU throttling (simulating mid-tier mobile devices), initial page load exceeded the configured performance budget.',
              evidence: `throttledLoadMs=${throttledLoadMs}ms, throttle=${budget.cpuThrottleRate ?? 4}x`,
              url: ctx.url,
              recommendation: 'Reduce main-thread JS parse/execution work, code-split heavy bundles, and defer non-critical hydration.'
            });
          }

          const baseline = await sampleHeapAndDom(ctx, cdp);

          // Probe client-side SPA route links first (without full document reload) so detached DOM
          // nodes and leaked event-listener closures are actually retained and measurable.
          const spaLinkSelectors = await ctx.page.evaluate<string[]>(
            `(() => {
              const out = [];
              const orig = new URL(window.location.href);
              let idx = 0;
              for (const a of document.querySelectorAll('a[href]')) {
                if (out.length >= 4) break;
                const rawHref = (a.getAttribute('href') || '').trim();
                if (!rawHref || rawHref.startsWith('#') || rawHref.startsWith('mailto:') || rawHref.startsWith('tel:')) continue;
                if (a.hasAttribute('download') || a.getAttribute('target') === '_blank') continue;
                let parsed;
                try { parsed = new URL(rawHref, orig.href); } catch { continue; }
                if (parsed.origin !== orig.origin) continue;
                if (parsed.pathname === orig.pathname && parsed.search === orig.search) continue;
                if (/\\.(?:pdf|zip|png|jpg|jpeg|svg|xml|txt|json)$/i.test(parsed.pathname)) continue;
                const st = window.getComputedStyle(a);
                const r = a.getBoundingClientRect();
                if (st.display === 'none' || st.visibility === 'hidden' || r.width < 2 || r.height < 2) continue;
                const marker = 'pw-spa-link-' + idx++;
                a.setAttribute('data-pw-spa-link', marker);
                out.push('[data-pw-spa-link="' + marker + '"]');
              }
              return out;
            })()`
          );

          let clientSideTransitions = 0;
          await ctx.page.evaluate(`(() => { window.__pwSpaToken = 1; })()`);
          for (const linkSel of spaLinkSelectors) {
            if (!ctx.page.click) break;
            try {
              await ctx.page.click(linkSel, { timeout: 2000 });
              await ctx.page.waitForTimeout(100);
              const stillSameDoc = await ctx.page.evaluate<boolean>(`(() => window.__pwSpaToken === 1)()`);
              if (stillSameDoc) {
                clientSideTransitions++;
                if (ctx.page.goBack && ctx.page.url() !== ctx.url) {
                  await ctx.page.goBack({ waitUntil: 'domcontentloaded', timeout: 5000 }).catch(() => {});
                  await ctx.page.waitForTimeout(80);
                }
              } else {
                // Link caused a full document load; return to baseline URL and stop SPA link clicks
                await ctx.page.goto(ctx.url, { waitUntil: 'load', timeout: 20000 }).catch(() => {});
                await ctx.page.waitForTimeout(80);
                break;
              }
            } catch {
              // ignore unclickable link
            }
          }

          if (clientSideTransitions === 0) {
            const extraRoutes = (ctx.allRoutes ?? []).filter((r) => r !== ctx.url).slice(0, 4);
            for (const r of extraRoutes) {
              await ctx.page.goto(r, { waitUntil: 'load', timeout: 20000 }).catch(() => {});
              await ctx.page.waitForTimeout(100);
            }
            if (extraRoutes.length > 0) {
              await ctx.page.goto(ctx.url, { waitUntil: 'load', timeout: 20000 }).catch(() => {});
              await ctx.page.waitForTimeout(100);
            }
          }
          const afterSample = await sampleHeapAndDom(ctx, cdp);
          const heapDeltaMb = (afterSample.heapBytes - baseline.heapBytes) / (1024 * 1024);
          const domDelta = afterSample.domNodes - baseline.domNodes;

          if (heapDeltaMb > (budget.maxHeapGrowthMb ?? 25) || domDelta > (budget.maxDomNodeGrowth ?? 500)) {
            findings.push({
              id: 'interact-perf-heap-dom-leak',
              auditorId: 'interaction-resilience',
              bugClass: 'spa-memory-or-cpu-budget-regression',
              severity: 'P2',
              title: `SPA route traversal memory/DOM growth exceeded budget (+${heapDeltaMb.toFixed(1)} MB heap, +${domDelta} DOM nodes)`,
              detail: 'Navigating across routes and returning retained excessive JS heap or detached/leaked DOM nodes.',
              evidence: `heapDelta=${heapDeltaMb.toFixed(2)}MB (cap ${budget.maxHeapGrowthMb ?? 25}MB), domDelta=${domDelta} (cap ${budget.maxDomNodeGrowth ?? 500})`,
              url: ctx.url,
              recommendation: 'Clean up event listeners, timers, subscriptions, and portal nodes on component unmount.'
            });
          }
        } finally {
          if (cdp) {
            await cdp.send('Emulation.setCPUThrottlingRate', { rate: 1 }).catch(() => {});
            await cdp.detach?.().catch(() => {});
          }
        }
      } else {
        skippedBugClasses.push('spa-memory-or-cpu-budget-regression');
      }
    } finally {
      ctx.page.off?.('pageerror', onPageError);
      ctx.page.off?.('response', onResponse);
      // Restore pristine initial page state so downstream auditors (e.g. WeldFlow) are never affected by interactive probes
      if (firstSafeControlSelector && originalUrl) {
        await ctx.page.goto(originalUrl, { waitUntil: 'load', timeout: 15000 }).catch(() => {});
        await ctx.page.waitForTimeout(80).catch(() => {});
      }
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    return {
      status: hasFail ? 'FAIL' : 'PASS',
      checksEvaluated,
      ...(skippedBugClasses.length > 0 ? { skippedBugClasses } : {}),
      findings
    };
  }
};
