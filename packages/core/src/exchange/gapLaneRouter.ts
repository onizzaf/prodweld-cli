/**
 * Pure, zero-Node-dependency lane-fit router for `audit-exchange/v1` rule gap
 * proposals. Classifies each gap deterministically into:
 * - `in-lane-upgrade`: fold a new `bugClass` into an existing `Arc*` / `Weld*` auditor
 * - `in-lane-new-auditor`: generalizable web/AI-app defect outside existing auditor domains
 * - `out-of-lane-niche`: app-specific, subjective, or non-web-lane check (`wont-fix` candidate)
 *
 * P7 Browser / Cloudflare Worker safe: zero `node:*`, `playwright`, `typescript`,
 * or Node-only `astHelper.ts` imports.
 */
import { AUDITOR_PROPRIETARY_REGISTRY } from '../report/sanitization.js';
import type { ExchangeRuleCatalogEntry, RuleGapProposal } from './schema.js';

export type GapLaneVerdict =
  | 'in-lane-upgrade'
  | 'in-lane-new-auditor'
  | 'out-of-lane-niche';

export interface GapLaneClassification {
  gapId: string;
  laneVerdict: GapLaneVerdict;
  recommendedTargetAuditorId?: string;
  recommendedTargetProprietaryName?: string;
  suggestedBugClass: string;
  rationale: string;
}

interface NicheRule {
  id: string;
  test: (corpus: string, gap: RuleGapProposal) => boolean;
  rationale: string;
}

interface UpgradeRouteRule {
  auditorId: string;
  proprietaryName: string;
  test: (corpus: string, gap: RuleGapProposal) => boolean;
  rationale: string;
}

function normalizeSlug(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[_\s]+/g, '-')
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/-{2,}/g, '-')
    .replace(/^-+|-+$/g, '');
}

export interface DomainAnchorRule {
  anchors: readonly RegExp[];
  signals?: readonly RegExp[];
  exclude?: readonly RegExp[];
}

/**
 * Pure domain-anchored keyword matcher: prevents single generic tokens
 * (such as "stdout", "json", "agent", or "prompt") from matching a
 * specialized protocol/domain route without an explicit domain anchor.
 */
export function matchesDomainAnchored(corpus: string, rule: DomainAnchorRule): boolean {
  const hasAnchor = rule.anchors.some((re) => re.test(corpus));
  if (!hasAnchor) return false;
  if (rule.exclude && rule.exclude.some((re) => re.test(corpus))) {
    return false;
  }
  if (rule.signals && rule.signals.length > 0) {
    return rule.signals.some((re) => re.test(corpus));
  }
  return true;
}

const MCP_LLM_DOMAIN_ANCHOR_RULE: DomainAnchorRule = {
  anchors: [
    /\b(?:mcp|model\s+context\s+protocol|llm|large\s+language\s+model|prompt\s+(?:injection|hijack|poisoning)|rag\s+tenant|tool\s+poisoning|ai\s+agent|agentic)\b/
  ]
};

function buildSearchCorpus(gap: RuleGapProposal): string {
  return [
    gap.gapId,
    gap.ruleFamily,
    gap.suggestedRuleId,
    gap.title,
    gap.genericPattern,
    gap.whyMissed
  ]
    .filter((v): v is string => typeof v === 'string' && v.length > 0)
    .join(' ')
    .toLowerCase();
}

const OUT_OF_LANE_NICHE_RULES: readonly NicheRule[] = [
  {
    id: 'cdn-cache-control-s-maxage',
    test: (c) =>
      (/\bcache-control\b/.test(c) && /\bs-maxage\b/.test(c) && /\bmax-age\b/.test(c)) ||
      (/\bcache-control-header\b/.test(c) && !/\b(?:auth|session|private|cookie|token|bearer|pii)\b/.test(c)),
    rationale:
      'Normal CDN Cache-Control policy (e.g., browser max-age < shared CDN s-maxage) is standard edge caching behavior, not a runtime error or security defect.'
  },
  {
    id: 'svg-text-over-stroke',
    test: (c) =>
      /\bsvg-text-over-stroke\b/.test(c) ||
      /\bsvg-visual-legibility\b/.test(c) ||
      (/grid\s*<line>/.test(c) && /backing\s*<rect>/.test(c)),
    rationale:
      'Data-viz / educational SVG chart styling check; high false-positive risk on general modern web apps and decorative inline SVGs.'
  },
  {
    id: 'svg-colorblind-palette',
    test: (c) =>
      /\bsvg-colorblind\b/.test(c) ||
      /\baccessibility-colorblind-svg\b/.test(c) ||
      /\b(?:deuteranopia|protanopia|tritanopia)\b/.test(c) ||
      (/flat fill/.test(c) && /delta-e/.test(c)),
    rationale:
      'Multi-series chart palette policy; too niche/noisy for ProdWeld general web + AI-app lane without chart-library semantics.'
  },
  {
    id: 'forced-colors-legend-swatches',
    test: (c) =>
      /\baccessibility-forced-colors-swatches\b/.test(c) ||
      /\bforced-colors-legend-pattern\b/.test(c) ||
      (/\bforced-colors\b/.test(c) && /\blegend\b/.test(c) && /\bswatch/.test(c)),
    rationale:
      'Specialized CSS pattern-swatch chart legend edge case; outside general web app baseline checks.'
  },
  {
    id: 'canvas-drawing-strokes',
    test: (c) =>
      /\bcanvas-pointer-resilience\b/.test(c) ||
      /\bcanvas-stroke-bounds\b/.test(c) ||
      /\bunbounded-strokes\b/.test(c) ||
      (/drawing\s+canvas/.test(c) && /\bpointercancel\b/.test(c)) ||
      /\bpalm-rejection\b/.test(c),
    rationale:
      'Drawing-app / whiteboard freehand stroke memory policy; inapplicable to non-drawing web apps.'
  },
  {
    id: 'sibling-accent-hue-drift',
    test: (c) =>
      /\bdesign-system-accent-consistency\b/.test(c) ||
      /\bsibling-primary-accent-hue-drift\b/.test(c) ||
      /\baccent-hue-drift\b/.test(c),
    rationale:
      'Subjective design-system brand color preference; high FP rate on intentional multi-category color coding.'
  },
  {
    id: 'virtual-keypad-widget',
    test: (c) =>
      /\bvirtual-keypad\b/.test(c) ||
      /\btouch-input-focus-safety\b/.test(c),
    rationale:
      'Custom on-screen math keypad widget interaction; too specialized for general web/AI apps.'
  },
  {
    id: 'svg-qr-roundtrip',
    test: (c) =>
      /\bsvg-qr-code-integrity\b/.test(c) ||
      /\bsvg-qr-end-to-end-decode\b/.test(c) ||
      /\bsvg-qr-roundtrip\b/.test(c),
    rationale:
      'Specialized inline SVG QR renderer verification; ProdWeld already tests its own QR matrix deterministically.'
  },
  {
    id: 'dual-axis-adversarial-methodology',
    test: (c) =>
      /\bgap-seed-dual-axis-adversarial-audit\b/.test(c) ||
      /\bdual-axis-adversarial-audit\b/.test(c) ||
      /\bdual-axis-audit-methodology\b/.test(c),
    rationale:
      'Non-code audit process / multi-agent methodology note; not an executable repository or URL static/runtime rule.'
  },
  {
    id: 'tts-residual-symbol-sweep',
    test: (c) =>
      /\bgap-seed-tts-residual-symbol-sweep\b/.test(c) ||
      /\btts-residual-symbol\b/.test(c) ||
      /\btts-symbol-normalization\b/.test(c),
    rationale:
      'Domain-specific speech-synthesis / math-notation formatter sweep; too niche for general web/AI-app audits.'
  },
  {
    id: 'mcq-equity-widget',
    test: (c) =>
      /\bmcq-equity\b/.test(c) ||
      /\bmcq-slot-equity\b/.test(c),
    rationale:
      'Educational multiple-choice quiz distribution heuristic; inapplicable to general modern web/AI apps.'
  },
  {
    id: 'caret-keypad-widget',
    test: (c) =>
      /\bcaret-keypad\b/.test(c) ||
      /\bkeypad-caret\b/.test(c),
    rationale:
      'Specialized on-screen math keypad caret/selection widget check; outside general ProdWeld web-app lane.'
  },
  {
    id: 'non-web-native-runtime',
    test: (c) =>
      /\b(?:ios\s+swiftui|android\s+apk|kernel\s+driver|embedded\s+firmware|unreal\s+engine|unity\s+shader|fpga\s+verilog|bluetooth\s+ble\s+gatt)\b/.test(
        c
      ),
    rationale:
      'Outside ProdWeld modern web / TypeScript / API / cloud product lane (native mobile, embedded, or game-engine domain).'
  }
];

const UPGRADE_ROUTE_RULES: readonly UpgradeRouteRule[] = [
  // ArcPlumb (false-green) — Vacuous source substring tests, fake-pass / circular mocks, skipped tests, masked CI
  {
    auditorId: 'false-green',
    proprietaryName: 'ArcPlumb',
    test: (c) =>
      /\bvacuous[- ]?(?:source[- ]?)?substring\b/.test(c) ||
      /\bvacuous[- ]?audit\b/.test(c) ||
      /\bnode-scoped-a11y-audit\b/.test(c) ||
      /\bcross-tab-error-bleed-and-vacuous-audit-regex\b/.test(c) ||
      /\bfalse-green\b/.test(c) ||
      /\bfake[- ]?verified[- ]?(?:test|proof)[- ]?stub\b/.test(c) ||
      /\bcircular\s+mock\b/.test(c),
    rationale:
      'Fold into ArcPlumb (false-green): fake-pass, vacuous whole-file substring, or circular-mock test integrity rule.'
  },
  // ArcPipeline (github-actions-security) — GitHub Actions CI/CD workflows, checkout persist-credentials, job timeout-minutes
  {
    auditorId: 'github-actions-security',
    proprietaryName: 'ArcPipeline',
    test: (c) =>
      /\bci-checkout-timeout\b/.test(c) ||
      /\bsupply-chain-ci-hardening\b/.test(c) ||
      /\bpersist-credentials\b/.test(c) ||
      /\btimeout-minutes\b/.test(c) ||
      /\b(?:github\s+actions|workflow\s+permissions|unpinned\s+action|ci\s+script\s+injection)\b/.test(
        c
      ),
    rationale:
      'Fold into ArcPipeline (github-actions-security): GitHub Actions CI/CD workflow hardening rule.'
  },
  // ArcThrottle (api-abuse-cors) — Dual-Map rate-limit eviction, IPv6 /64 rate-limit bypass, CORS, IDOR
  {
    auditorId: 'api-abuse-cors',
    proprietaryName: 'ArcThrottle',
    test: (c) =>
      /\bdual-map\b.*\brate[- ]?limit/.test(c) ||
      /\brate[- ]?limit.*\beviction\b/.test(c) ||
      /\blru\s+eviction\b.*\b429\b/.test(c) ||
      /\b(?:cors\s+wildcard|missing\s+rate\s+limit|idor)\b/.test(c),
    rationale:
      'Fold into ArcThrottle (api-abuse-cors): rate-limiter eviction resilience, abuse protection, or CORS/IDOR guardrail.'
  },
  // ArcFrame (vibe-code-structural) — React/TS lifecycle, Suspense route policy, browser feature detect, static JSX a11y/motion/clipboard
  {
    auditorId: 'vibe-code-structural',
    proprietaryName: 'ArcFrame',
    test: (c) =>
      /\breact-effect-lifecycle-race\b/.test(c) ||
      /\bchild-useeffect-unmount-clobbers\b/.test(c) ||
      /\bspa-route-policy-enforcement\b/.test(c) ||
      /\bsuspense-route-policy\b/.test(c) ||
      /\blazy-route-policy-deferral\b/.test(c) ||
      /\brestricted-browser-api-resilience\b/.test(c) ||
      /\bunguarded-browser-feature-detect\b/.test(c) ||
      /\bconditional-aria-live-mount\b/.test(c) ||
      /\blockless-state-file-race\b/.test(c) ||
      /\badvisory\s+lock\b.*\b(?:json|state|rename)\b/.test(c) ||
      /\bjs-smooth-scroll-reduced-motion\b/.test(c) ||
      /\bunchecked-clipboard-copy\b/.test(c) ||
      /\bprint-portal-afterprint\b/.test(c) ||
      /\blazy-locale-static-import\b/.test(c) ||
      /\btouch-mousedown-pointerdown-pairing\b/.test(c) ||
      (/\b(?:useeffect|uselayouteffect|suspense|react\.lazy|hydration|orm\s+n\+1|idempotency)\b/.test(
        c
      ) &&
        !/\bweb\s+audio\b/.test(c)),
    rationale:
      'Fold into ArcFrame (vibe-code-structural): structural React/TypeScript lifecycle, route policy, or browser API resilience rule.'
  },
  // ArcBuffer (edge-cache-and-resilience) — API error Cache-Control, download error feedback, fetch().json() hygiene, PDF %%EOF trailer
  {
    auditorId: 'edge-cache-and-resilience',
    proprietaryName: 'ArcBuffer',
    test: (c) =>
      /\bapi-error-cache-control\b/.test(c) ||
      /\bapi-error-missing-no-store\b/.test(c) ||
      /\bresilient-error-feedback\b/.test(c) ||
      /\bcollapsed-download-error-feedback\b/.test(c) ||
      /\bdownload-429\b/.test(c) ||
      /\bfetch-json-unchecked\b/.test(c) ||
      /\bfetch-json-shape\b/.test(c) ||
      /\bapi-json-response-validation\b/.test(c) ||
      /\bcache-key-metadata-completeness\b/.test(c) ||
      /\bpdf-eof-trailer\b/.test(c) ||
      /\bpromise-all-batch-wipeout\b/.test(c) ||
      /\bpromise\.all\b.*\b(?:wipeout|allsettled|single\s+item|one\s+bad)\b/.test(c) ||
      /%%eof\b/.test(c) ||
      /\bbinary-trailer\b/.test(c) ||
      /\bcache-control\b.*\bno-store\b/.test(c) ||
      /\b(?:outbound\s+fetch|abort\s*signal|csv\s+formula|edge\s+cache)\b/.test(c),
    rationale:
      'Fold into ArcBuffer (edge-cache-and-resilience): HTTP caching, fetch response resilience, binary trailer validation, or download error-handling hygiene.'
  },
  // ArcFrame (vibe-code-structural) — Hash router URL flags, case sensitivity, root location.search bypass
  {
    auditorId: 'vibe-code-structural',
    proprietaryName: 'ArcFrame',
    test: (c) =>
      /\burl-policy-enforcement\b/.test(c) ||
      /\burl-restriction-flag\b/.test(c) ||
      /\bhash-router\b/.test(c) ||
      (/\blocation\.search\b/.test(c) && /\bhash\b/.test(c)),
    rationale:
      'Fold into ArcFrame (vibe-code-structural): SPA hash-router query parameter normalization and pre-hash search handling.'
  },
  // WeldA11y (a11y) — Persistent aria-live + print chrome, forced-colors + prefers-reduced-motion, WCAG live rules
  {
    auditorId: 'a11y',
    proprietaryName: 'WeldA11y',
    test: (c) =>
      /\baccessibility-live-regions-print\b/.test(c) ||
      /\bpersistent-aria-live\b/.test(c) ||
      /\baccessibility-forced-colors-motion\b/.test(c) ||
      /\bforced-colors-and-reduced-motion\b/.test(c) ||
      /\b(?:aria-live|role="status"|forced-colors|wcag|color-contrast|skip-link|landmark|alt-text)\b/.test(
        c
      ),
    rationale:
      'Fold into WeldA11y (a11y): live WCAG 2.2 AA accessibility, ARIA live-region, print-chrome, forced-colors, or reduced-motion enforcement.'
  },
  // WeldGauge (responsive) — Secondary-tab & scaled SVG touch target floors, mobile viewport geometry
  {
    auditorId: 'responsive',
    proprietaryName: 'WeldGauge',
    test: (c) =>
      /\bmobile-touch-target-coverage\b/.test(c) ||
      /\bsecondary-tab-and-svg-touch-target\b/.test(c) ||
      /\bsecondary-tab-touch-target\b/.test(c) ||
      /\b(?:touch-target|tap-target|horizontal\s+overflow|sticky\s+header|soft\s+keyboard|viewport\s+reflow)\b/.test(
        c
      ),
    rationale:
      'Fold into WeldGauge (responsive): multi-viewport touch-target floor, secondary tab sweep, or responsive geometry check.'
  },
  // WeldCanvas (rich-media-canvas) — Web Audio autoplay/burst/interrupted deadlock, media captions/motion/canvas
  {
    auditorId: 'rich-media-canvas',
    proprietaryName: 'WeldCanvas',
    test: (c) =>
      /\bweb-audio-resilience\b/.test(c) ||
      /\bweb-audio-autoplay\b/.test(c) ||
      /\baudiocontext\b/.test(c) ||
      /\b(?:web\s+audio|video\s+caption|unmuted\s+autoplay|rich-media)\b/.test(c),
    rationale:
      'Fold into WeldCanvas (rich-media-canvas): Web Audio context lifecycle, autoplay safety, or rich-media accessibility rule.'
  },
  // ArcChassis (infra-config) — Reserved /healthz paths, Dockerfile, Next.js/Vite config, IaC bindings
  {
    auditorId: 'infra-config',
    proprietaryName: 'ArcChassis',
    test: (c) =>
      /\breserved-healthz\b/.test(c) ||
      /\b(?:dockerfile|next\.config|vite\.config|cloud\s+run|app\s+engine|wrangler)\b/.test(c),
    rationale:
      'Fold into ArcChassis (infra-config): runtime platform, container, or framework configuration guardrail.'
  },
  // ArcConduit (api-framework-security) — Express/API HTML 404 fallback, shell exec, GraphQL/tRPC/cron
  {
    auditorId: 'api-framework-security',
    proprietaryName: 'ArcConduit',
    test: (c) =>
      /\bapi-html-404\b/.test(c) ||
      /\b(?:express|fastify|hono)\b.*\b(?:404|error\s+handler|middleware)\b/.test(c) ||
      /\b(?:command\s+injection|shell\s+exec|trpc|cron\s+endpoint)\b/.test(c),
    rationale:
      'Fold into ArcConduit (api-framework-security): server framework routing, API error response, or execution safety check.'
  },
  // WeldConsent (privacy-consent) — Subprocessor disclosure parity, pre-consent trackers, cookie traps
  {
    auditorId: 'privacy-consent',
    proprietaryName: 'WeldConsent',
    test: (c) =>
      /\bsubprocessor-disclosure\b/.test(c) ||
      /\blive-subprocessor-disclosure\b/.test(c) ||
      /\bsubprocessor\b/.test(c),
    rationale:
      'Fold into WeldConsent (privacy-consent): privacy disclosure, subprocessor truth, or consent enforcement check.'
  },
  // WeldEdge (security-perf) — Live HTTP headers, CSP, HSTS, SRI, cookies, Core Web Vitals
  {
    auditorId: 'security-perf',
    proprietaryName: 'WeldEdge',
    test: (c) =>
      /\b(?:csp|content-security-policy|hsts|sri|subresource\s+integrity|core\s+web\s+vitals|set-cookie|security\s+headers)\b/.test(
        c
      ),
    rationale:
      'Fold into WeldEdge (security-perf): live HTTP edge header, CSP, cookie, or performance check.'
  },
  // ArcCrucible (injection-and-upload) — SQLi, SSRF, open redirect, mass assignment, path prefix, upload, URL userinfo
  {
    auditorId: 'injection-and-upload',
    proprietaryName: 'ArcCrucible',
    test: (c) =>
      /\b(?:sql\s+injection|sqli|ssrf|open\s+redirect|mass\s+assignment|file\s+upload|path\s+traversal|path-prefix|symlink-webroot-escape|url-userinfo-credential-or-bypass|url\s+userinfo)\b/.test(
        c
      ),
    rationale:
      'Fold into ArcCrucible (injection-and-upload): untrusted input sink, traversal, URL userinfo bypass, or upload validation check.'
  },
  // ArcCrucible (injection-and-upload) — Numeric parsing, Zip-Slip, prototype pollution, XXE, ReDoS, Unicode Tags / \p{Nd}
  {
    auditorId: 'injection-and-upload',
    proprietaryName: 'ArcCrucible',
    test: (c) =>
      /\bunicode-tag\b/.test(c) ||
      /unicode\s+tag/.test(c) ||
      /\\p\{nd\}|\bp-nd-digits\b|non-ascii\s+decimal\s+digits/.test(c) ||
      /\b(?:parseint|comma\s+strip|zip-slip|prototype\s+pollution|xxe|redos|catastrophic\s+backtracking|backtracking\s+.*regex)\b/.test(
        c
      ),
    rationale:
      'Fold into ArcCrucible (injection-and-upload): input parser, Unicode obfuscation/digit folding, archive extraction, object-merge, or regex safety check.'
  },
  // ArcGovernor (llm-agent-security) — Domain-anchored LLM / MCP / RAG / prompt injection / tool calling
  {
    auditorId: 'llm-agent-security',
    proprietaryName: 'ArcGovernor',
    test: (c) => matchesDomainAnchored(c, MCP_LLM_DOMAIN_ANCHOR_RULE),
    rationale:
      'Fold into ArcGovernor (llm-agent-security): domain-anchored AI agent, MCP, or LLM safety guardrail.'
  },
  // WeldMedia (media-export-pipeline) — PDF generation, Unicode glyph preservation, pagination overflow
  {
    auditorId: 'media-export-pipeline',
    proprietaryName: 'WeldMedia',
    test: (c) =>
      /\bpdf-unicode-silent-drop\b/.test(c) ||
      /\bpdf-unbroken-token-page-cap\b/.test(c) ||
      /\bpdf-encoding-symbol-preservation\b/.test(c) ||
      /\bpdf-pagination-overflow\b/.test(c),
    rationale:
      'Fold into WeldMedia (media-export-pipeline): PDF/document export pipeline integrity rule.'
  },
  // WeldInteract (interaction-resilience) — Dead controls, keyboard focus return, history/double-click, WebKit opener focus, dead SVG visuals
  {
    auditorId: 'interaction-resilience',
    proprietaryName: 'WeldInteract',
    test: (c) =>
      /\bwebkit-modal-opener-focus\b/.test(c) ||
      /\bdead-visual-manipulative\b/.test(c) ||
      /\bdirect-tap-visual\b/.test(c) ||
      /\b(?:dead\s+control|cosmetic\s+control|escape\s+focus|popover\s+focus|double-click|keyboard\s+focus)\b/.test(
        c
      ),
    rationale:
      'Fold into WeldInteract (interaction-resilience): live interactive control, direct-tap, or focus-management check.'
  },
  // ArcVault (secrets) — Hardcoded credentials, env leaks, log secret leakage
  {
    auditorId: 'secrets',
    proprietaryName: 'ArcVault',
    test: (c) =>
      /\b(?:secret\s+leak|hardcoded\s+secret|api\s+key\s+leak|log\s+secret|\.env\s+commit)\b/.test(c),
    rationale:
      'Fold into ArcVault (secrets): secret detection and credential-hygiene check.'
  },
  // ArcCipher (auth-crypto) — OAuth, PKCE, session cookies, JWT expiration, crypto/TLS minimums
  {
    auditorId: 'auth-crypto',
    proprietaryName: 'ArcCipher',
    test: (c) =>
      /\b(?:oauth|pkce|session\s+fixation|session\s+cookie|jwt\s+expir|insufficient-(?:ec|rsa|dsa)-key-size|weak-ssl-version|weak\s+ssl|rsa\s+key|dsa\s+key|ec\s+key|crypto\s+rule\s+minimums)\b/.test(c),
    rationale:
      'Fold into ArcCipher (auth-crypto): OAuth, session, token lifecycle, or crypto/TLS strength guardrail.'
  },
  // ArcDesktop (desktop-companion-security) — localhost bridges & extension messaging
  {
    auditorId: 'desktop-companion-security',
    proprietaryName: 'ArcDesktop',
    test: (c) =>
      /\b(?:localhost\s+http\s+bridge|desktop-ipc|localhost-bridge-origin|electron\s+ipc|extension\s+messaging)\b/.test(c),
    rationale:
      'Fold into ArcDesktop (desktop-companion-security): desktop localhost bridge, IPC, or extension messaging origin check.'
  },
  // ArcCrucible (injection-and-upload) — Unicode confusables, invisible tag chars, symlink/TOCTOU, path/archive traversal
  {
    auditorId: 'injection-and-upload',
    proprietaryName: 'ArcCrucible',
    test: (c) =>
      /\b(?:unicode-confusable|unicode\s+confusable|zwsp|non-ascii\s+digit|tag\s+character|symlink|toctou|zip-slip|archive\s+extraction|path\s+traversal|tar\s+slip)\b/.test(c),
    rationale:
      'Fold into ArcCrucible (injection-and-upload): input normalization, symlink/TOCTOU, or path/archive traversal check.'
  },
  // ArcChassis (infra-config) — IaC, Terraform, Kubernetes, Dockerfile, explicit container runtime configs
  {
    auditorId: 'infra-config',
    proprietaryName: 'ArcChassis',
    test: (c) =>
      /\b(?:iac|terraform|k8s|kubernetes|dockerfile|wildcard\s+iam|(?:docker|k8s|kubernetes|oci)\s+container)\b/.test(c),
    rationale:
      'Fold into ArcChassis (infra-config): cloud infrastructure, container, or IaC perimeter hardening check.'
  }
];

export const PROPRIETARY_NAME_TO_AUDITOR_ID: Readonly<Record<string, string>> = Object.freeze(
  Object.fromEntries(
    Object.entries(AUDITOR_PROPRIETARY_REGISTRY).map(([auditorId, meta]) => [meta.name, auditorId])
  )
);

export function getUpgradeRouteTargetAuditorIds(): string[] {
  return [...new Set(UPGRADE_ROUTE_RULES.map((r) => r.auditorId))];
}

function extractAuditorFromCatalogDescription(description: string): string | undefined {
  const match = /^((?:Arc|Weld)[A-Z][A-Za-z0-9]*)\s+[—-]/.exec(description.trim());
  return match?.[1];
}

export function classifyGapLane(
  gap: RuleGapProposal,
  catalog?: readonly ExchangeRuleCatalogEntry[]
): GapLaneClassification {
  const suggestedBugClass =
    normalizeSlug(gap.suggestedRuleId) ||
    normalizeSlug(gap.ruleFamily) ||
    normalizeSlug(gap.gapId) ||
    'custom-gap-rule';

  if (gap.generalizable === false) {
    return {
      gapId: gap.gapId,
      laneVerdict: 'out-of-lane-niche',
      suggestedBugClass,
      rationale:
        'Proposal is marked generalizable=false (app-specific defect outside general ProdWeld lane).'
    };
  }

  const corpus = buildSearchCorpus(gap);

  // 1. Check explicit out-of-lane / niche exclusions first to avoid noisy generic keyword matches.
  for (const niche of OUT_OF_LANE_NICHE_RULES) {
    if (niche.test(corpus, gap)) {
      return {
        gapId: gap.gapId,
        laneVerdict: 'out-of-lane-niche',
        suggestedBugClass,
        rationale: niche.rationale
      };
    }
  }

  // 2. Check upgrade-first deterministic routes into existing Arc*/Weld* auditors.
  for (const route of UPGRADE_ROUTE_RULES) {
    if (route.test(corpus, gap)) {
      return {
        gapId: gap.gapId,
        laneVerdict: 'in-lane-upgrade',
        recommendedTargetAuditorId: route.auditorId,
        recommendedTargetProprietaryName: route.proprietaryName,
        suggestedBugClass,
        rationale: route.rationale
      };
    }
  }

  // 3. Check live ruleCatalog for matching ruleFamily / ruleId to avoid auditor sprawl.
  if (catalog && catalog.length > 0) {
    const normFamily = normalizeSlug(gap.ruleFamily);
    const normSuggested = normalizeSlug(gap.suggestedRuleId);
    const matched = catalog.find(
      (entry) =>
        normalizeSlug(entry.ruleId) === normSuggested ||
        normalizeSlug(entry.ruleFamily) === normFamily ||
        entry.aliases.some(
          (a) => normalizeSlug(a) === normSuggested || normalizeSlug(a) === normFamily
        )
    );
    if (matched) {
      const propName = extractAuditorFromCatalogDescription(matched.description);
      const mappedAuditorId = propName ? PROPRIETARY_NAME_TO_AUDITOR_ID[propName] : undefined;
      return {
        gapId: gap.gapId,
        laneVerdict: 'in-lane-upgrade',
        ...(mappedAuditorId ? { recommendedTargetAuditorId: mappedAuditorId } : {}),
        ...(propName ? { recommendedTargetProprietaryName: propName } : {}),
        suggestedBugClass: matched.ruleId,
        rationale: `Matches existing ArcCore catalog ruleFamily "${matched.ruleFamily}" (${matched.ruleId}); upgrade or alias existing auditor instead of scaffolding a duplicate.`
      };
    }
  }

  // 4. Generalizable web/API/cloud/JS/TS gap with no matching existing auditor -> new auditor candidate.
  return {
    gapId: gap.gapId,
    laneVerdict: 'in-lane-new-auditor',
    suggestedBugClass,
    rationale:
      'Generalizable defect outside existing Arc*/Weld* auditor domains; candidate for a new dedicated auditor only after confirming no existing auditor can absorb it cleanly.'
  };
}
