import {
  getAuditorProprietaryMeta,
  getSubsystemProprietaryMeta
} from './sanitization.js';
import {
  ALL_WELD_FAULT_KEYS,
  WELD_FAULT_ARCHETYPES,
  isWeldFaultKey,
  type WeldFaultKey
} from './weldFaults.js';

export type SvgPrimitiveTag = 'path' | 'circle' | 'rect' | 'line' | 'polygon' | 'polyline';

export interface SvgPrimitive {
  tag: SvgPrimitiveTag;
  attrs: Record<string, string | number>;
}

export interface SpriteSpec {
  id: string;
  label: string;
  viewBox: '0 0 24 24';
  primitives: readonly SvgPrimitive[];
  generated: boolean;
}

export type GradeCrestKey = 'A' | 'B' | 'C' | 'D' | 'F';
export type DeliverableStampKey = 'scorecard' | 'verdict' | 'fix-plan' | 'red-team' | 'sow' | 'badge';
export type ComplianceShieldKey =
  | 'owasp'
  | 'asvs'
  | 'wcag'
  | 'soc2'
  | 'pci'
  | 'privacy'
  | 'gdpr'
  | 'launch';

const FORGE_BG = '#151a23';
const FORGE_CHROME = '#f3f5f8';
const FORGE_SPARK = '#ff6b2b';

function plate(scope: 'repo' | 'url'): SvgPrimitive {
  if (scope === 'url') {
    return {
      tag: 'circle',
      attrs: {
        class: 'pw-spr-plate',
        cx: 12,
        cy: 12,
        r: 10,
        fill: FORGE_BG,
        stroke: FORGE_CHROME,
        'stroke-opacity': 0.28,
        'stroke-width': 1
      }
    };
  }
  return {
    tag: 'polygon',
    attrs: {
      class: 'pw-spr-plate',
      points: '7,2 17,2 22,7 22,17 17,22 7,22 2,17 2,7',
      fill: FORGE_BG,
      stroke: FORGE_CHROME,
      'stroke-opacity': 0.28,
      'stroke-width': 1
    }
  };
}

function strokePath(d: string, width = 1.5): SvgPrimitive {
  return {
    tag: 'path',
    attrs: {
      class: 'pw-spr-stroke',
      d,
      fill: 'none',
      stroke: FORGE_CHROME,
      'stroke-width': width,
      'stroke-linecap': 'round',
      'stroke-linejoin': 'round'
    }
  };
}

function sparkPath(d: string, width = 1.6): SvgPrimitive {
  return {
    tag: 'path',
    attrs: {
      class: 'pw-spr-spark',
      d,
      fill: 'none',
      stroke: FORGE_SPARK,
      'stroke-width': width,
      'stroke-linecap': 'round',
      'stroke-linejoin': 'round'
    }
  };
}

function strokeCircle(cx: number, cy: number, r: number, width = 1.5): SvgPrimitive {
  return {
    tag: 'circle',
    attrs: {
      class: 'pw-spr-stroke',
      cx,
      cy,
      r,
      fill: 'none',
      stroke: FORGE_CHROME,
      'stroke-width': width
    }
  };
}

function strokeRect(x: number, y: number, width: number, height: number, rx = 1, strokeWidth = 1.5): SvgPrimitive {
  return {
    tag: 'rect',
    attrs: {
      class: 'pw-spr-stroke',
      x,
      y,
      width,
      height,
      rx,
      fill: 'none',
      stroke: FORGE_CHROME,
      'stroke-width': strokeWidth
    }
  };
}

function strokeLine(x1: number, y1: number, x2: number, y2: number, width = 1.5): SvgPrimitive {
  return {
    tag: 'line',
    attrs: {
      class: 'pw-spr-stroke',
      x1,
      y1,
      x2,
      y2,
      stroke: FORGE_CHROME,
      'stroke-width': width,
      'stroke-linecap': 'round'
    }
  };
}

function strokePoly(tag: 'polygon' | 'polyline', points: string, width = 1.5): SvgPrimitive {
  return {
    tag,
    attrs: {
      class: 'pw-spr-stroke',
      points,
      fill: 'none',
      stroke: FORGE_CHROME,
      'stroke-width': width,
      'stroke-linecap': 'round',
      'stroke-linejoin': 'round'
    }
  };
}

function sparkDot(cx: number, cy: number, r = 1.5): SvgPrimitive {
  return {
    tag: 'circle',
    attrs: {
      class: 'pw-spr-spark pw-spr-fill',
      cx,
      cy,
      r,
      fill: FORGE_SPARK
    }
  };
}

function sparkPoly(points: string, tag: 'polygon' | 'polyline' = 'polygon'): SvgPrimitive {
  return {
    tag,
    attrs: {
      class: tag === 'polygon' ? 'pw-spr-spark pw-spr-fill' : 'pw-spr-spark',
      points,
      fill: tag === 'polygon' ? FORGE_SPARK : 'none',
      ...(tag === 'polyline'
        ? {
            stroke: FORGE_SPARK,
            'stroke-width': 1.6,
            'stroke-linecap': 'round',
            'stroke-linejoin': 'round'
          }
        : {})
    }
  };
}

function sparkLine(x1: number, y1: number, x2: number, y2: number, width = 1.6): SvgPrimitive {
  return {
    tag: 'line',
    attrs: {
      class: 'pw-spr-spark',
      x1,
      y1,
      x2,
      y2,
      stroke: FORGE_SPARK,
      'stroke-width': width,
      'stroke-linecap': 'round'
    }
  };
}

function sparkRect(x: number, y: number, width: number, height: number, rx = 0.6): SvgPrimitive {
  return {
    tag: 'rect',
    attrs: {
      class: 'pw-spr-spark pw-spr-fill',
      x,
      y,
      width,
      height,
      rx,
      fill: FORGE_SPARK
    }
  };
}

function chromeDot(cx: number, cy: number, r = 1.1): SvgPrimitive {
  return {
    tag: 'circle',
    attrs: {
      class: 'pw-spr-fill',
      cx,
      cy,
      r,
      fill: FORGE_CHROME
    }
  };
}

const BESPOKE_AUDITOR_GLYPHS: Record<string, { scope: 'repo' | 'url'; glyphs: readonly SvgPrimitive[] }> = {
  // === 27 REPO (Arc*) AUDITORS ===
  secrets: {
    scope: 'repo',
    glyphs: [
      strokeRect(7, 10, 10, 7, 1.5),
      strokePath('M9.5 10V8a2.5 2.5 0 0 1 5 0v2'),
      sparkDot(12, 13.5, 1.3),
      sparkLine(12, 14.5, 12, 15.8, 1.4)
    ]
  },
  'supabase-firebase-rules': {
    scope: 'repo',
    glyphs: [
      strokeLine(6.5, 7, 6.5, 17),
      strokeLine(12, 6, 12, 18),
      strokeLine(17.5, 7, 17.5, 17),
      strokeLine(5.5, 10, 18.5, 10, 1.2),
      sparkLine(5.5, 14.5, 18.5, 14.5, 1.5)
    ]
  },
  'stripe-auth': {
    scope: 'repo',
    glyphs: [
      strokeRect(6, 7.5, 12, 9, 1.5),
      strokeLine(6, 10.5, 18, 10.5, 1.2),
      sparkLine(8.5, 14, 13, 14, 1.6),
      sparkDot(15.5, 14, 1)
    ]
  },
  'billing-webhook-replay': {
    scope: 'repo',
    glyphs: [
      strokePath('M7.5 10a5 5 0 0 1 8.6-2.5L17.5 9'),
      strokePath('M16.5 14a5 5 0 0 1-8.6 2.5L6.5 15'),
      strokePoly('polyline', '17.5,6.5 17.5,9 15,9'),
      strokePoly('polyline', '6.5,17.5 6.5,15 9,15'),
      sparkDot(12, 12, 1.5)
    ]
  },
  'auth-crypto': {
    scope: 'repo',
    glyphs: [
      strokePoly('polygon', '12,5.5 17.5,12 12,18.5 6.5,12'),
      strokeLine(9.5, 12, 14.5, 12, 1.2),
      sparkPoly('12,8.5 14.8,12 12,15.5 9.2,12', 'polygon')
    ]
  },
  'oauth-session-security': {
    scope: 'repo',
    glyphs: [
      strokeCircle(9.5, 12, 3),
      strokePath('M12.5 12h6v2.8'),
      strokeLine(16, 12, 16, 14.2),
      sparkDot(9.5, 12, 1.2)
    ]
  },
  'api-abuse-cors': {
    scope: 'repo',
    glyphs: [
      strokePath('M6.8 15.2a5.5 5.5 0 1 1 10.4 0'),
      strokeLine(7.5, 15.2, 16.5, 15.2, 1.2),
      sparkLine(12, 15.2, 15.6, 10.2, 1.7),
      chromeDot(12, 15.2, 1.3)
    ]
  },
  'api-framework-security': {
    scope: 'repo',
    glyphs: [
      strokePoly('polyline', '6.5,9.5 10,9.5 11.5,12 10,14.5 6.5,14.5'),
      strokePoly('polyline', '17.5,9.5 14,9.5 12.5,12 14,14.5 17.5,14.5'),
      sparkLine(10.2, 12, 13.8, 12, 1.8)
    ]
  },
  'graphql-trpc-security': {
    scope: 'repo',
    glyphs: [
      strokePoly('polygon', '12,5.8 17.4,8.9 17.4,15.1 12,18.2 6.6,15.1 6.6,8.9'),
      strokePoly('polygon', '12,7.8 16,14.6 8,14.6', 1.2),
      sparkDot(12, 5.8, 1.2),
      sparkDot(17.4, 15.1, 1.2),
      sparkDot(6.6, 15.1, 1.2)
    ]
  },
  'injection-and-upload': {
    scope: 'repo',
    glyphs: [
      strokePath('M6.5 9h11l-1.5 6.5a4 4 0 0 1-8 0L6.5 9z'),
      strokeLine(8, 18.2, 16, 18.2),
      sparkPath('M12 6v4.5M10 8l2 2 2-2', 1.4)
    ]
  },
  'llm-agent-security': {
    scope: 'repo',
    glyphs: [
      strokeLine(12, 6, 12, 18),
      strokeLine(7.5, 10, 16.5, 10),
      strokeCircle(7.5, 13.5, 2),
      strokeCircle(16.5, 13.5, 2),
      sparkDot(12, 6, 1.6)
    ]
  },
  'python-backend': {
    scope: 'repo',
    glyphs: [
      strokePath('M12 6c2 2.4 4.5 3.6 4.5 6.8a4.5 4.5 0 0 1-9 0c0-2.1 1.1-3.5 2.4-4.7'),
      sparkPath('M12 10.2c1.2 1.4 2.1 2.2 2.1 3.7a2.1 2.1 0 0 1-4.2 0c0-1.1.7-2.2 2.1-3.7z', 1.4)
    ]
  },
  hygiene: {
    scope: 'repo',
    glyphs: [
      strokePoly('polyline', '7,7 17,7 15,17 9,17 7,7'),
      strokeLine(6.2, 11.5, 17.8, 11.5, 1.2),
      sparkPath('M11 14l1-1.5 1.5 1.5-1 1.5z', 1.2),
      sparkDot(14.5, 8.8, 0.9)
    ]
  },
  'false-green': {
    scope: 'repo',
    glyphs: [
      strokeLine(12, 5.5, 12, 14),
      strokePoly('polygon', '12,18.5 9.5,14 14.5,14'),
      strokeLine(7.5, 7, 16.5, 7, 1.2),
      sparkDot(12, 10.5, 1.3)
    ]
  },
  dependencies: {
    scope: 'repo',
    glyphs: [
      strokePoly('polygon', '12,5.8 17.2,8.8 17.2,14.8 12,17.8 6.8,14.8 6.8,8.8'),
      strokeLine(12, 11.8, 12, 17.8, 1.2),
      strokeLine(6.8, 8.8, 12, 11.8, 1.2),
      strokeLine(17.2, 8.8, 12, 11.8, 1.2),
      sparkDot(12, 11.8, 1.5)
    ]
  },
  'supply-chain-hygiene': {
    scope: 'repo',
    glyphs: [
      strokePath('M10 14l-1.6 1.6a2.3 2.3 0 0 1-3.2-3.2L7.4 10.2a2.3 2.3 0 0 1 3.2 0'),
      strokePath('M14 10l1.6-1.6a2.3 2.3 0 0 1 3.2 3.2l-2.2 2.2a2.3 2.3 0 0 1-3.2 0'),
      sparkLine(9.5, 14.5, 14.5, 9.5, 1.6)
    ]
  },
  semgrep: {
    scope: 'repo',
    glyphs: [
      strokePath('M9.5 6.8C7.8 6.8 7.5 8 7.5 9.5s-.3 2.5-1.5 2.5c1.2 0 1.5 1 1.5 2.5s.3 2.7 2 2.7'),
      strokePath('M14.5 6.8c1.7 0 2 1.2 2 2.7s.3 2.5 1.5 2.5c-1.2 0-1.5 1-1.5 2.5s-.3 2.7-2 2.7'),
      sparkLine(10.8, 15, 13.2, 9, 1.7)
    ]
  },
  'infra-config': {
    scope: 'repo',
    glyphs: [
      strokeRect(6.5, 6.5, 11, 4.5, 1),
      strokeRect(6.5, 13, 11, 4.5, 1),
      chromeDot(9, 8.75, 0.9),
      chromeDot(9, 15.25, 0.9),
      sparkLine(12, 8.75, 15.5, 8.75, 1.5),
      sparkDot(15.5, 15.25, 0.9)
    ]
  },
  'db-migration-safety': {
    scope: 'repo',
    glyphs: [
      strokePath('M7 8.5c0-1.4 2.2-2.5 5-2.5s5 1.1 5 2.5-2.2 2.5-5 2.5-5-1.1-5-2.5z'),
      strokePath('M7 8.5v7c0 1.4 2.2 2.5 5 2.5s5-1.1 5-2.5v-7'),
      sparkLine(7.2, 12.2, 16.8, 12.2, 1.5)
    ]
  },
  'artifact-sync': {
    scope: 'repo',
    glyphs: [
      strokeRect(6.5, 6.5, 5.5, 11, 1),
      strokeRect(12, 6.5, 5.5, 11, 1),
      strokeLine(8.2, 10, 10.2, 10, 1.2),
      strokeLine(13.8, 10, 15.8, 10, 1.2),
      sparkLine(8.2, 13.8, 15.8, 13.8, 1.5)
    ]
  },
  'deprecated-permissions-policy': {
    scope: 'repo',
    glyphs: [
      strokePoly('polygon', '12,5.5 17.5,7.8 16.5,14.2 12,18.2 7.5,14.2 6.5,7.8'),
      strokeLine(9.2, 10.2, 14.8, 10.2, 1.2),
      strokeLine(9.2, 13.2, 12.8, 13.2, 1.2),
      sparkDot(14.5, 13.2, 1.2)
    ]
  },
  'crlf-hash-drift': {
    scope: 'repo',
    glyphs: [
      strokeLine(6.5, 8.5, 14.5, 8.5),
      strokeLine(6.5, 12, 12.5, 12),
      strokeLine(6.5, 15.5, 14.5, 15.5),
      sparkPath('M17.2 7.5v7.5l-2-2', 1.5)
    ]
  },
  'test-env-isolation': {
    scope: 'repo',
    glyphs: [
      strokeRect(6.5, 6.5, 11, 11, 1.5),
      strokeRect(9.5, 9.5, 5, 5, 0.8, 1.2),
      sparkDot(12, 12, 1.1),
      sparkLine(12, 6.5, 12, 8.6, 1.2)
    ]
  },
  'hash-router-query': {
    scope: 'repo',
    glyphs: [
      strokeCircle(12, 12, 5.8),
      strokePoly('polygon', '12,7.8 13.8,12 12,16.2 10.2,12', 1.2),
      sparkPoly('12,7.8 13.8,12 10.2,12', 'polygon')
    ]
  },
  'disabled-button-a11y': {
    scope: 'repo',
    glyphs: [
      strokeRect(6, 9, 12, 6, 2.5),
      strokeLine(9, 12, 13.5, 12, 1.3),
      sparkLine(7.5, 16.5, 16.5, 7.5, 1.5)
    ]
  },
  'auditor-mutation-guard': {
    scope: 'repo',
    glyphs: [
      strokeLine(12, 5.8, 12, 18.2, 1.2),
      strokePoly('polygon', '6.5,8.5 10.5,12 6.5,15.5'),
      strokePoly('polygon', '17.5,8.5 13.5,12 17.5,15.5'),
      sparkDot(12, 12, 1.4)
    ]
  },
  'deprecated-web-features': {
    scope: 'repo',
    glyphs: [
      strokeCircle(12, 12, 5.6),
      strokePath('M12 8.5v3.5l2.5 1.8'),
      sparkLine(7.8, 16.2, 16.2, 7.8, 1.5)
    ]
  },
  'pwa-service-worker': {
    scope: 'repo',
    glyphs: [
      strokeRect(8, 5.8, 8, 12.4, 1.4),
      strokeLine(10.8, 16, 13.2, 16, 1.2),
      sparkPath('M9.6 10.6a3.4 3.4 0 0 1 4.8 0', 1.4),
      sparkDot(12, 12.6, 1.2)
    ]
  },
  'desktop-companion-security': {
    scope: 'repo',
    glyphs: [
      strokeRect(5.8, 6.5, 12.4, 8.2, 1.2),
      strokeLine(9.2, 17.5, 14.8, 17.5, 1.4),
      strokeLine(12, 14.7, 12, 17.5, 1.3),
      sparkPoly('12,8.4 14.2,10.6 12,12.8 9.8,10.6', 'polygon')
    ]
  },
  'postmessage-origin': {
    scope: 'repo',
    glyphs: [
      strokeRect(5.8, 7, 6.8, 6.4, 1),
      strokeRect(11.4, 10.6, 6.8, 6.4, 1),
      sparkLine(8.6, 10.2, 15.2, 13.8, 1.5),
      sparkDot(15.2, 13.8, 1.2)
    ]
  },
  'websocket-security': {
    scope: 'repo',
    glyphs: [
      strokePath('M6 9.5h3.2v5H6'),
      strokePath('M18 9.5h-3.2v5H18'),
      strokeLine(9.2, 12, 10.6, 12, 1.3),
      strokeLine(13.4, 12, 14.8, 12, 1.3),
      sparkPoly('12.4,8.2 10.8,12 12.2,12 11.4,15.8 13.4,11.6 12,11.6', 'polyline')
    ]
  },
  'edge-cache-and-resilience': {
    scope: 'repo',
    glyphs: [
      strokeRect(6.2, 6.4, 11.6, 2.8, 0.9, 1.3),
      strokeRect(6.2, 10.6, 11.6, 2.8, 0.9, 1.3),
      strokeRect(6.2, 14.8, 8.2, 2.8, 0.9, 1.3),
      sparkDot(16.6, 16.2, 1.6)
    ]
  },
  'iac-cloud-exposure': {
    scope: 'repo',
    glyphs: [
      strokePoly('polyline', '6.5,7 9,7 9,9 11,9 11,7 13,7 13,9 15,9 15,7 17.5,7 17.5,17.5 6.5,17.5 6.5,7'),
      sparkRect(10.8, 12.2, 2.4, 5.3, 0.6)
    ]
  },

  // === 11 URL (Weld*) AUDITORS ===
  'runtime-errors': {
    scope: 'url',
    glyphs: [
      strokePoly('polyline', '5.5,12.5 8.5,12.5 10.2,8 12.6,16 14.5,10.5 16,12.5 18.5,12.5'),
      sparkDot(12.6, 16, 1.2),
      sparkDot(10.2, 8, 1.2)
    ]
  },
  responsive: {
    scope: 'url',
    glyphs: [
      strokeRect(6, 7.2, 12, 8.2, 1.2),
      strokeLine(9, 17.2, 15, 17.2, 1.3),
      sparkRect(13.2, 10.2, 4.4, 7, 0.8)
    ]
  },
  a11y: {
    scope: 'url',
    glyphs: [
      strokeCircle(12, 7.5, 1.6, 1.4),
      strokeLine(7, 10.8, 17, 10.8),
      strokeLine(12, 10.8, 12, 14.2),
      strokePath('M9.4 17.6L12 14.2l2.6 3.4'),
      sparkCircleOrDot(12, 7.5)
    ]
  },
  'security-perf': {
    scope: 'url',
    glyphs: [
      strokePath('M6.5 9.5L12 6l5.5 3.5V14c0 2.5-5.5 4.5-5.5 4.5S6.5 16.5 6.5 14V9.5z'),
      sparkPoly('12.6,8.8 10.3,12.4 12.4,12.4 11.4,15.6 14.2,11.6 12,11.6', 'polyline')
    ]
  },
  'launch-exposure': {
    scope: 'url',
    glyphs: [
      strokePoly('polygon', '7.2,9 12,6.2 16.8,9 16.8,15 12,17.8 7.2,15'),
      strokeCircle(12, 12, 2.5),
      sparkLine(12, 12, 15.2, 9.8, 1.5),
      sparkDot(12, 12, 1)
    ]
  },
  'auth-flows': {
    scope: 'url',
    glyphs: [
      strokeCircle(7.8, 12, 1.8),
      strokeCircle(16.2, 8.2, 1.8),
      strokeCircle(16.2, 15.8, 1.8),
      strokePath('M9.6 11.3l4.9-2.4M9.6 12.7l4.9 2.4'),
      sparkDot(16.2, 8.2, 1)
    ]
  },
  'domain-email-auth': {
    scope: 'url',
    glyphs: [
      strokeCircle(12, 12, 5.5),
      strokePath('M6.6 12h10.8M12 6.5a8.5 8.5 0 0 1 0 11M12 6.5a8.5 8.5 0 0 0 0 11', 1.2),
      sparkDot(16.2, 8, 1.4)
    ]
  },
  'live-bundle-api-probe': {
    scope: 'url',
    glyphs: [
      strokePath('M5.8 12s2.7-4.5 6.2-4.5 6.2 4.5 6.2 4.5-2.7 4.5-6.2 4.5-6.2-4.5-6.2-4.5z'),
      strokeCircle(12, 12, 2.4),
      sparkDot(12, 12, 1.1)
    ]
  },
  'payment-readiness': {
    scope: 'url',
    glyphs: [
      strokePath('M7.5 6.5h9v11l-2.2-1.4-2.3 1.4-2.3-1.4L7.5 17.5v-11z'),
      strokeLine(9.5, 10, 14.5, 10, 1.2),
      sparkLine(9.5, 13, 13.2, 13, 1.6)
    ]
  },
  'interaction-resilience': {
    scope: 'url',
    glyphs: [
      strokePoly('polygon', '9.5,7.2 9.5,16.5 12.2,13.8 15.8,13.8'),
      sparkPath('M14.5 7.4a3.2 3.2 0 0 1 2.2 2.2', 1.4),
      sparkPath('M15.6 5.8a5 5 0 0 1 3.2 3.2', 1.2)
    ]
  },
  'invariant-fuzzer': {
    scope: 'url',
    glyphs: [
      strokePath('M6.5 8.5h4.2l3.8 7h3'),
      strokePath('M6.5 15.5h3.2l1.2-2'),
      sparkPoly('13.5,8.5 17.5,8.5 15.8,6.8', 'polyline'),
      sparkPoly('15.8,17.2 17.5,15.5', 'polyline')
    ]
  },
  'media-export-pipeline': {
    scope: 'repo',
    glyphs: [
      strokeRect(6.2, 7.2, 11.6, 9.6, 1.4),
      sparkPoly('10.2,9.8 14.8,12 10.2,14.2', 'polygon'),
      strokeLine(6.2, 10, 17.8, 10, 1.0)
    ]
  },
  'file-parsing-prototype': {
    scope: 'repo',
    glyphs: [
      strokePath('M8 7.5L5.8 12 8 16.5M16 7.5L18.2 12 16 16.5', 1.4),
      strokeLine(10.5, 16, 13.5, 8, 1.3),
      sparkDot(12, 12, 1.3)
    ]
  },
  'browser-extension-security': {
    scope: 'repo',
    glyphs: [
      strokePath('M8 8h3.2a1.4 1.4 0 1 1 2.8 0H16v3.2a1.4 1.4 0 1 1 0 2.8V17H8V8z'),
      sparkCircleOrDot(12, 12.6)
    ]
  },
  'rich-media-canvas': {
    scope: 'url',
    glyphs: [
      strokeRect(6.5, 6.8, 11, 10.4, 1.4),
      strokePoly('polyline', '7.6,15 10.4,11.6 12.8,13.8 14.6,12 16.5,15'),
      sparkDot(14.8, 9.2, 1.3)
    ]
  },
  'privacy-consent': {
    scope: 'url',
    glyphs: [
      strokePoly('polygon', '12,6.2 17.4,8.6 16.6,14.6 12,18 7.4,14.6 6.6,8.6'),
      sparkLine(9.5, 12.2, 11.4, 14.1, 1.5),
      sparkLine(11.4, 14.1, 14.8, 10.2, 1.5)
    ]
  },
  'js-sandbox-template': {
    scope: 'repo',
    glyphs: [
      strokeRect(6.6, 6.8, 10.8, 10.4, 1.2, 1.4),
      strokeLine(9.8, 6.8, 9.8, 17.2, 1.2),
      strokeLine(14.2, 6.8, 14.2, 17.2, 1.2),
      sparkDot(12, 12, 1.5)
    ]
  },
  'host-header-rebinding': {
    scope: 'repo',
    glyphs: [
      strokeCircle(12, 12, 5.4, 1.3),
      strokeLine(6.6, 12, 17.4, 12, 1.1),
      strokePath('M12 6.6c2.2 1.8 2.2 9 0 10.8', 1.2),
      sparkPoly('14.2,7.2 17.8,7.2 16,10.2')
    ]
  },
  'github-actions-security': {
    scope: 'repo',
    glyphs: [
      strokeCircle(7.2, 8.2, 2, 1.3),
      strokeCircle(16.8, 8.2, 2, 1.3),
      strokeCircle(12, 16.4, 2.2, 1.3),
      strokeLine(9.2, 8.2, 14.8, 8.2, 1.2),
      strokeLine(8.2, 10, 10.8, 14.4, 1.2),
      sparkLine(15.8, 10, 13.2, 14.4, 1.6),
      sparkDot(12, 16.4, 1.1)
    ]
  },
  'vibe-code-structural': {
    scope: 'repo',
    glyphs: [
      strokeRect(6, 6.2, 12, 11.6, 1.3),
      strokeLine(6, 10.5, 18, 10.5, 1.1),
      strokeLine(12, 10.5, 12, 17.8, 1.1),
      sparkLine(8.2, 8.3, 15.8, 8.3, 1.5),
      sparkDot(9, 14.2, 1.2),
      chromeDot(15, 14.2, 1.1)
    ]
  }
};

function sparkCircleOrDot(cx: number, cy: number): SvgPrimitive {
  return sparkDot(cx, cy, 0.9);
}

export const ALL_BESPOKE_AUDITOR_SPRITE_IDS: readonly string[] = Object.freeze(
  Object.keys(BESPOKE_AUDITOR_GLYPHS)
);

function fnv1aHash(input: string): number {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return hash >>> 0;
}

function buildProceduralAuditorSprite(
  auditorId: string,
  scope: 'repo' | 'url'
): SpriteSpec {
  const h = fnv1aHash(auditorId);
  const motif = h % 8;
  const symmetry = (h >>> 3) % 4;
  const strokeLayout = (h >>> 5) % 4;
  const sparkCorner = (h >>> 7) % 4;

  const sparkPositions: ReadonlyArray<readonly [number, number]> = [
    [16.2, 7.8],
    [16.2, 16.2],
    [7.8, 16.2],
    [7.8, 7.8]
  ];
  const [sx, sy] = sparkPositions[sparkCorner]!;

  const glyphs: SvgPrimitive[] = [];

  // Core motif (8 distinct geometric families)
  switch (motif) {
    case 0: // Diamond lattice
      glyphs.push(strokePoly('polygon', '12,6.2 17.8,12 12,17.8 6.2,12'));
      glyphs.push(strokePoly('polygon', '12,9.2 14.8,12 12,14.8 9.2,12', 1.1));
      break;
    case 1: // Dual chevron
      glyphs.push(strokePoly('polyline', '7.2,10.5 12,6.8 16.8,10.5'));
      glyphs.push(strokePoly('polyline', '7.2,14.8 12,18.2 16.8,14.8'));
      break;
    case 2: // Concentric arcs
      glyphs.push(strokeCircle(12, 12, 5.6, 1.3));
      glyphs.push(strokePath('M9 12a3 3 0 0 1 6 0'));
      break;
    case 3: // Anvil bar
      glyphs.push(strokeLine(6.8, 9, 17.2, 9));
      glyphs.push(strokePoly('polygon', '9.5,9 14.5,9 16,15.5 8,15.5'));
      break;
    case 4: // Tri-spoke node
      glyphs.push(strokeLine(12, 6.5, 12, 12));
      glyphs.push(strokeLine(7.2, 15.8, 12, 12));
      glyphs.push(strokeLine(16.8, 15.8, 12, 12));
      glyphs.push(chromeDot(12, 12, 1.4));
      break;
    case 5: // Crosshair grid
      glyphs.push(strokeRect(7.5, 7.5, 9, 9, 1.2, 1.3));
      glyphs.push(strokeLine(12, 5.8, 12, 18.2, 1.1));
      glyphs.push(strokeLine(5.8, 12, 18.2, 12, 1.1));
      break;
    case 6: // Split shield
      glyphs.push(strokePoly('polygon', '12,6 17,8.5 16,14.8 12,17.8 8,14.8 7,8.5'));
      glyphs.push(strokeLine(12, 6, 12, 17.8, 1.1));
      break;
    default: // Hexagonal core
      glyphs.push(strokePoly('polygon', '12,6 17.2,9 17.2,15 12,18 6.8,15 6.8,9'));
      glyphs.push(strokeCircle(12, 12, 2.2, 1.2));
      break;
  }

  // Symmetry accent layer
  if (symmetry === 0) {
    glyphs.push(strokeLine(12, 4.4, 12, 6, 1.2));
    glyphs.push(strokeLine(12, 18, 12, 19.6, 1.2));
  } else if (symmetry === 1) {
    glyphs.push(strokeLine(4.4, 12, 6, 12, 1.2));
    glyphs.push(strokeLine(18, 12, 19.6, 12, 1.2));
  } else if (symmetry === 2) {
    glyphs.push(strokeLine(6.2, 6.2, 7.4, 7.4, 1.1));
    glyphs.push(strokeLine(16.6, 16.6, 17.8, 17.8, 1.1));
  } else {
    glyphs.push(strokeLine(16.6, 7.4, 17.8, 6.2, 1.1));
    glyphs.push(strokeLine(6.2, 17.8, 7.4, 16.6, 1.1));
  }

  // Secondary stroke layout variation
  const inset = strokeLayout % 2 === 0 ? 1.0 : 1.4;
  if (strokeLayout === 0) {
    glyphs.push(chromeDot(12, 12, inset));
  } else if (strokeLayout === 1) {
    glyphs.push(strokeCircle(12, 12, 7.4, 0.8));
  } else if (strokeLayout === 2) {
    glyphs.push(strokeLine(9.5, 12, 14.5, 12, 1.1));
  } else {
    glyphs.push(strokeRect(10.6, 10.6, 2.8, 2.8, 0.4, 1.1));
  }

  glyphs.push(sparkDot(sx, sy, 1.5));

  const meta = getAuditorProprietaryMeta(auditorId);
  return {
    id: auditorId,
    label: meta ? `${meta.name} Emblem` : `${auditorId} Emblem`,
    viewBox: '0 0 24 24',
    primitives: [plate(scope), ...glyphs],
    generated: true
  };
}

export function getAuditorSprite(auditorId: string, scope?: 'repo' | 'url'): SpriteSpec {
  const bespoke = Object.hasOwn(BESPOKE_AUDITOR_GLYPHS, auditorId)
    ? BESPOKE_AUDITOR_GLYPHS[auditorId]
    : undefined;
  if (bespoke) {
    const meta = getAuditorProprietaryMeta(auditorId);
    const resolvedScope = scope ?? bespoke.scope;
    return {
      id: auditorId,
      label: meta ? `${meta.name} Emblem` : `${auditorId} Emblem`,
      viewBox: '0 0 24 24',
      primitives: [plate(resolvedScope), ...bespoke.glyphs],
      generated: false
    };
  }
  return buildProceduralAuditorSprite(auditorId, scope ?? 'repo');
}

const BESPOKE_SUBSYSTEM_GLYPHS: Record<string, readonly SvgPrimitive[]> = {
  'weld-relay': [
    strokeCircle(7.2, 12, 2.2),
    strokeCircle(16.8, 12, 2.2),
    strokeLine(9.4, 12, 14.6, 12, 1.5),
    sparkPoly('12.2,9.8 14.6,12 12.2,14.2', 'polyline')
  ],
  'weld-quarry': [
    strokePoly('polygon', '7,17 9.5,9.5 14.5,9.5 17,17'),
    strokeLine(6, 17, 18, 17, 1.4),
    sparkPoly('12,6 14,9.5 10,9.5', 'polygon')
  ],
  'arc-beacon': [
    strokeLine(12, 10, 12, 18),
    strokeLine(9, 18, 15, 18, 1.4),
    sparkDot(12, 8.2, 1.8),
    strokePath('M7.8 8.2a4.2 4.2 0 0 1 8.4 0', 1.2)
  ],
  'weld-splint': [
    strokeRect(6.5, 9.5, 11, 5, 1.2),
    strokeLine(10, 9.5, 10, 14.5, 1.2),
    strokeLine(14, 9.5, 14, 14.5, 1.2),
    sparkLine(12, 6.8, 12, 17.2, 1.5)
  ],
  'weld-anvil': [
    strokePath('M5.8 9.5h12.4l-2 3.2h-2.5v2.8l2 2H8.3l2-2v-2.8H7.8L5.8 9.5z'),
    sparkLine(9.5, 6.8, 12, 9, 1.5),
    sparkLine(14.5, 6.8, 12, 9, 1.5)
  ],
  'weld-arbiter': [
    strokeLine(12, 6.5, 12, 17.5, 1.4),
    strokeLine(7.2, 9.2, 16.8, 9.2, 1.3),
    strokePoly('polygon', '7.2,9.2 5.4,13.4 9,13.4'),
    strokePoly('polygon', '16.8,9.2 15,13.4 18.6,13.4'),
    sparkDot(12, 6.5, 1.4)
  ],
  'weld-corpus': [
    strokeRect(6.8, 7.2, 10.4, 3.2, 0.8),
    strokeRect(6.8, 11, 10.4, 3.2, 0.8),
    strokeRect(6.8, 14.8, 10.4, 2.8, 0.8),
    sparkDot(9, 8.8, 0.9),
    sparkDot(9, 12.6, 0.9)
  ],
  'weld-sentinel': [
    strokePoly('polygon', '12,5.5 17.8,8.5 16.5,14.8 12,18.4 7.5,14.8 6.2,8.5'),
    strokeCircle(12, 11.8, 2.5, 1.3),
    sparkDot(12, 11.8, 1.1)
  ],
  'arc-radar': [
    strokeCircle(12, 12, 5.8, 1.3),
    strokeCircle(12, 12, 2.9, 1.1),
    sparkLine(12, 12, 16.5, 8.2, 1.6),
    sparkDot(15.2, 15.2, 1)
  ],
  'weld-chain': [
    strokeRect(5.6, 9.6, 6.2, 4.8, 2.4, 1.5),
    strokeRect(12.2, 9.6, 6.2, 4.8, 2.4, 1.5),
    sparkLine(9.8, 12, 14.2, 12, 1.8),
    sparkDot(12, 12, 1.4),
    chromeDot(12, 6.9, 0.9),
    chromeDot(12, 17.1, 0.9)
  ],
  'arc-context': [
    strokeCircle(12, 7.2, 2.1, 1.4),
    strokeCircle(7.4, 16.2, 2.1, 1.4),
    strokeCircle(16.6, 16.2, 2.1, 1.4),
    strokeLine(10.8, 9, 8.5, 14.2, 1.3),
    strokeLine(13.2, 9, 15.5, 14.2, 1.3),
    strokeLine(9.5, 16.2, 14.5, 16.2, 1.3),
    sparkDot(12, 12.6, 1.5)
  ]
};

const FORGE_GOLD = '#f59e0b';
const FORGE_GOLD_LIGHT = '#fde68a';

function fusionPlate(): SvgPrimitive {
  return {
    tag: 'polygon',
    attrs: {
      class: 'pw-spr-plate',
      points: '12,1.5 22.5,12 12,22.5 1.5,12',
      fill: FORGE_BG,
      stroke: FORGE_GOLD,
      'stroke-opacity': 0.95,
      'stroke-width': 1.4
    }
  };
}

function goldPath(d: string, width = 1.5): SvgPrimitive {
  return {
    tag: 'path',
    attrs: {
      class: 'pw-spr-spark',
      d,
      fill: 'none',
      stroke: FORGE_GOLD_LIGHT,
      'stroke-width': width,
      'stroke-linecap': 'round',
      'stroke-linejoin': 'round'
    }
  };
}

function goldCircle(cx: number, cy: number, r: number, width = 1.4): SvgPrimitive {
  return {
    tag: 'circle',
    attrs: {
      class: 'pw-spr-spark',
      cx,
      cy,
      r,
      fill: 'none',
      stroke: FORGE_GOLD_LIGHT,
      'stroke-width': width
    }
  };
}

function goldDot(cx: number, cy: number, r = 1.3): SvgPrimitive {
  return {
    tag: 'circle',
    attrs: {
      class: 'pw-spr-spark pw-spr-fill',
      cx,
      cy,
      r,
      fill: FORGE_GOLD
    }
  };
}

const BESPOKE_FUSION_GLYPHS: Record<string, { name: string; glyphs: readonly SvgPrimitive[] }> = {
  'session-takeover-fusion': {
    name: 'ForgeMasterkey',
    glyphs: [
      goldCircle(9.2, 12, 2.8, 1.5),
      strokeLine(12, 12, 17.6, 12, 1.5),
      strokeLine(15.2, 12, 15.2, 14.6, 1.4),
      strokeLine(17.1, 12, 17.1, 14.2, 1.4),
      goldDot(9.2, 12, 1.1)
    ]
  },
  'database-exfiltration-fusion': {
    name: 'ForgeSiphon',
    glyphs: [
      strokePath('M7.5 9.2c0-1.2 2-2.2 4.5-2.2s4.5 1 4.5 2.2-2 2.2-4.5 2.2-4.5-1-4.5-2.2z', 1.4),
      strokePath('M7.5 9.2v5.4c0 1.2 2 2.2 4.5 2.2s4.5-1 4.5-2.2V9.2', 1.4),
      goldPath('M12 10.6v7.1M9.8 15.6L12 17.8l2.2-2.2', 1.5)
    ]
  },
  'billing-fraud-fusion': {
    name: 'ForgeAssay',
    glyphs: [
      strokeRect(7, 8.8, 10, 6.8, 1.2, 1.4),
      strokeLine(7, 11.2, 17, 11.2, 1.3),
      goldPath('M12 7.2v10.2', 1.3),
      goldDot(14.3, 13.6, 1.2)
    ]
  },
  'edge-perimeter-breach-fusion': {
    name: 'ForgeBreach',
    glyphs: [
      strokePoly('polygon', '12,6.4 17.4,9 16.4,15.2 12,18 7.6,15.2 6.6,9', 1.4),
      goldPath('M12 6.6l-1.8 4.4h3.2l-1.8 5.2', 1.6),
      goldDot(12, 11, 0.9)
    ]
  },
  'ai-agent-takeover-fusion': {
    name: 'ForgeOverlord',
    glyphs: [
      goldCircle(12, 12, 3.8, 1.5),
      strokeLine(12, 6, 12, 8.2, 1.3),
      strokeLine(12, 15.8, 12, 18, 1.3),
      strokeLine(6, 12, 8.2, 12, 1.3),
      strokeLine(15.8, 12, 18, 12, 1.3),
      goldDot(12, 12, 1.7)
    ]
  },
  'supply-chain-ci-poisoning-fusion': {
    name: 'ForgeFoundry',
    glyphs: [
      strokePath('M6.8 10.6h10.4l-1.6 3.2h-2.2v2.4l1.6 1.6H9l1.6-1.6v-2.4H8.4l-1.6-3.2z', 1.4),
      goldCircle(9.8, 8.2, 1.2, 1.2),
      goldCircle(14.2, 8.2, 1.2, 1.2)
    ]
  },
  'desktop-local-exfiltration-fusion': {
    name: 'ForgeSpindle',
    glyphs: [
      strokeRect(7.4, 7.8, 9.2, 6.4, 1.1, 1.4),
      strokeLine(9.5, 16.4, 14.5, 16.4, 1.4),
      goldPath('M12 9.4v5.2M10.1 12.6L12 14.6l1.9-2', 1.4)
    ]
  },
  'ux-trust-degradation-fusion': {
    name: 'ForgeTemper',
    glyphs: [
      strokePath('M6.6 12s2.4-3.6 5.4-3.6 5.4 3.6 5.4 3.6-2.4 3.6-5.4 3.6S6.6 12 6.6 12z', 1.4),
      goldCircle(12, 12, 1.9, 1.4),
      sparkLine(8.2, 15.8, 15.8, 8.2, 1.3)
    ]
  },
  'discovery-launch-blindspot-fusion': {
    name: 'ForgeHorizon',
    glyphs: [
      strokeLine(6.4, 14.2, 17.6, 14.2, 1.5),
      goldPath('M8 14.2a4 4 0 0 1 8 0', 1.5),
      strokeLine(12, 7.2, 12, 9.1, 1.3),
      strokeLine(8.4, 9.2, 9.6, 10.4, 1.2),
      strokeLine(15.6, 9.2, 14.4, 10.4, 1.2),
      goldDot(12, 16.5, 1.1)
    ]
  },
  'reachable-cve-fusion': {
    name: 'ForgeSupply',
    glyphs: [
      strokePath('M12 6.8l5 2.8v5.2l-5 2.8-5-2.8V9.6l5-2.8z', 1.4),
      goldPath('M7 9.6l5 2.8 5-2.8M12 12.4v5.2', 1.3),
      goldDot(12, 12.4, 1.1)
    ]
  }
};

/**
 * Generates a unique 24x24 golden-accented hybrid Forge Emblem for a WeldChain Mega-Auditor.
 * Zero inline styles and zero external URLs.
 */
export function getFusionMegaSprite(chainType: string, megaAuditorName?: string): SpriteSpec {
  const bespoke = Object.hasOwn(BESPOKE_FUSION_GLYPHS, chainType)
    ? BESPOKE_FUSION_GLYPHS[chainType]
    : undefined;
  if (bespoke) {
    const labelName = megaAuditorName?.trim() || bespoke.name;
    return {
      id: `fusion-${chainType}`,
      label: `${labelName} Mega-Emblem`,
      viewBox: '0 0 24 24',
      primitives: [fusionPlate(), ...bespoke.glyphs],
      generated: false
    };
  }

  const seedStr = `${chainType}::${megaAuditorName ?? ''}`;
  const h = fnv1aHash(seedStr);
  const spokeCount = 3 + (h % 3);
  const radius = 3.6 + ((h >>> 4) % 18) / 10;
  const rotOffset = ((h >>> 9) % 360) * (Math.PI / 180);
  const verts: string[] = [];
  for (let i = 0; i < spokeCount; i += 1) {
    const angle = rotOffset + (i * Math.PI * 2) / spokeCount;
    const vx = (12 + Math.cos(angle) * radius).toFixed(1);
    const vy = (12 + Math.sin(angle) * radius).toFixed(1);
    verts.push(`${vx},${vy}`);
  }
  const innerR = 1.6 + ((h >>> 14) % 10) / 10;
  const labelName = megaAuditorName?.trim() || chainType || 'ForgeNexus';
  return {
    id: `fusion-${chainType.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'custom'}`,
    label: `${labelName} Mega-Emblem`,
    viewBox: '0 0 24 24',
    primitives: [
      fusionPlate(),
      strokePoly('polygon', verts.join(' '), 1.4),
      goldCircle(12, 12, Number(innerR.toFixed(1)), 1.4),
      goldDot(12, 12, 1.0)
    ],
    generated: true
  };
}

export function getSubsystemSprite(subsystemId: string): SpriteSpec {
  const glyphs = Object.hasOwn(BESPOKE_SUBSYSTEM_GLYPHS, subsystemId)
    ? BESPOKE_SUBSYSTEM_GLYPHS[subsystemId]
    : undefined;
  const meta = getSubsystemProprietaryMeta(subsystemId);
  if (glyphs) {
    return {
      id: subsystemId,
      label: meta ? `${meta.name} Emblem` : `${subsystemId} Emblem`,
      viewBox: '0 0 24 24',
      primitives: [plate('repo'), ...glyphs],
      generated: false
    };
  }
  const procedural = buildProceduralAuditorSprite(`subsystem:${subsystemId}`, 'repo');
  return {
    ...procedural,
    id: subsystemId,
    label: meta ? `${meta.name} Emblem` : `${subsystemId} Emblem`
  };
}

const GRADE_CREST_META: Record<GradeCrestKey, { label: string; glyphs: readonly SvgPrimitive[] }> = {
  A: {
    label: 'A · Tempered',
    glyphs: [
      strokePoly('polygon', '12,2.4 20.5,6.8 18.8,16.5 12,21.6 5.2,16.5 3.5,6.8', 1.4),
      strokePoly('polyline', '8.2,16.2 12,7.2 15.8,16.2', 1.7),
      sparkLine(9.5, 13.4, 14.5, 13.4, 1.6)
    ]
  },
  B: {
    label: 'B · Honed',
    glyphs: [
      strokePoly('polygon', '12,2.6 20.2,6.8 18.6,16.2 12,21.2 5.4,16.2 3.8,6.8', 1.4),
      strokePath('M9 7.8h3.8a2.2 2.2 0 0 1 0 4.2H9zm0 4.2h4.2a2.2 2.2 0 0 1 0 4.4H9z', 1.6),
      sparkDot(16.2, 7.6, 1.1)
    ]
  },
  C: {
    label: 'C · Unfinished Seam',
    glyphs: [
      strokePoly('polygon', '12,2.8 20,7 18.4,16 12,21 5.6,16 4,7', 1.4),
      strokePath('M15 9.2a4.4 4.4 0 1 0 0 5.6', 1.7),
      sparkLine(14.5, 12, 17, 12, 1.5)
    ]
  },
  D: {
    label: 'D · Fractured',
    glyphs: [
      strokePoly('polygon', '12,2.8 20,7 18.4,16 12,21 5.6,16 4,7', 1.4),
      strokePath('M9 7.6h3a4.4 4.4 0 0 1 0 8.8H9z', 1.6),
      sparkPath('M14.5 6.8l-1.5 3.4 2 1.2-1.8 4.4', 1.4)
    ]
  },
  F: {
    label: 'F · Critical Fault',
    glyphs: [
      strokePoly('polygon', '12,2.8 20,7 18.4,16 12,21 5.6,16 4,7', 1.4),
      strokePath('M9.2 16.5V7.5h6.2M9.2 12h4.8', 1.7),
      sparkLine(16.5, 15.2, 18.2, 17, 1.6),
      sparkDot(15.6, 16.8, 1.2)
    ]
  }
};

export function getGradeCrestSprite(grade: GradeCrestKey): SpriteSpec {
  const entry = GRADE_CREST_META[grade];
  return {
    id: `grade-${grade.toLowerCase()}`,
    label: entry.label,
    viewBox: '0 0 24 24',
    primitives: [
      {
        tag: 'polygon',
        attrs: {
          class: 'pw-spr-plate',
          points: '12,1.6 21.4,6.4 19.6,17 12,22.4 4.4,17 2.6,6.4',
          fill: FORGE_BG
        }
      },
      ...entry.glyphs
    ],
    generated: false
  };
}

const DELIVERABLE_STAMP_META: Record<DeliverableStampKey, { label: string; glyphs: readonly SvgPrimitive[] }> = {
  scorecard: {
    label: 'Scorecard Stamp',
    glyphs: [
      strokeRect(6, 5.5, 12, 13, 1.4),
      strokeLine(8.8, 9.5, 15.2, 9.5, 1.3),
      strokeLine(8.8, 12.5, 13.2, 12.5, 1.3),
      sparkRect(8.8, 14.8, 6.4, 1.8, 0.6)
    ]
  },
  verdict: {
    label: 'Verdict Stamp',
    glyphs: [
      strokeCircle(12, 12, 6.2, 1.4),
      sparkPoly('8.8,12.2 11,14.5 15.6,9.5', 'polyline')
    ]
  },
  'fix-plan': {
    label: 'Fix Plan Stamp',
    glyphs: [
      strokeRect(6, 5.5, 12, 13, 1.4),
      strokeLine(9.5, 9.5, 15, 9.5, 1.2),
      strokeLine(9.5, 12.5, 15, 12.5, 1.2),
      strokeLine(9.5, 15.5, 13, 15.5, 1.2),
      sparkDot(7.8, 9.5, 0.9),
      sparkDot(7.8, 12.5, 0.9)
    ]
  },
  'red-team': {
    label: 'Red Team Stamp',
    glyphs: [
      strokeCircle(12, 12, 5.8, 1.3),
      strokeLine(12, 4.8, 12, 8.2, 1.3),
      strokeLine(12, 15.8, 12, 19.2, 1.3),
      strokeLine(4.8, 12, 8.2, 12, 1.3),
      strokeLine(15.8, 12, 19.2, 12, 1.3),
      sparkDot(12, 12, 1.8)
    ]
  },
  sow: {
    label: 'Statement of Work Stamp',
    glyphs: [
      strokePath('M7 5.5h7.5l3 3v10H7v-13z'),
      strokePoly('polyline', '14.5,5.5 14.5,8.5 17.5,8.5', 1.2),
      strokeLine(9.5, 12, 14.8, 12, 1.2),
      sparkPath('M9.5 15.6c1.2-.8 2.4.8 3.6 0 1-.6 1.8.2 2.2 0', 1.4)
    ]
  },
  badge: {
    label: 'Verified Badge Stamp',
    glyphs: [
      strokePoly('polygon', '12,4.8 18.2,8.4 18.2,15.6 12,19.2 5.8,15.6 5.8,8.4', 1.4),
      sparkPoly('12,8.4 15.1,10.2 15.1,13.8 12,15.6 8.9,13.8 8.9,10.2', 'polygon')
    ]
  }
};

export function getDeliverableStampSprite(kind: DeliverableStampKey): SpriteSpec {
  const entry = DELIVERABLE_STAMP_META[kind];
  return {
    id: `deliverable-${kind}`,
    label: entry.label,
    viewBox: '0 0 24 24',
    primitives: [
      {
        tag: 'rect',
        attrs: {
          class: 'pw-spr-plate',
          x: 2,
          y: 2,
          width: 20,
          height: 20,
          rx: 4,
          fill: FORGE_BG,
          stroke: FORGE_CHROME,
          'stroke-opacity': 0.28,
          'stroke-width': 1
        }
      },
      ...entry.glyphs
    ],
    generated: false
  };
}

const COMPLIANCE_SHIELD_META: Record<ComplianceShieldKey, { label: string; glyphs: readonly SvgPrimitive[] }> = {
  owasp: {
    label: 'OWASP Top 10 Shield',
    glyphs: [
      strokeCircle(12, 11.8, 3.8, 1.5),
      sparkDot(12, 11.8, 1.4),
      strokeLine(12, 5.5, 12, 7.6, 1.2)
    ]
  },
  asvs: {
    label: 'OWASP ASVS Shield',
    glyphs: [
      strokeLine(8.8, 9.2, 15.2, 9.2, 1.3),
      strokeLine(8.8, 12, 15.2, 12, 1.3),
      strokeLine(8.8, 14.8, 12.6, 14.8, 1.3),
      sparkDot(14.8, 14.8, 1.2)
    ]
  },
  wcag: {
    label: 'WCAG 2.2 AA Shield',
    glyphs: [
      strokePath('M6.8 11.8s2.4-3.2 5.2-3.2 5.2 3.2 5.2 3.2-2.4 3.2-5.2 3.2-5.2-3.2-5.2-3.2z', 1.4),
      sparkDot(12, 11.8, 1.3)
    ]
  },
  soc2: {
    label: 'SOC 2 Shield',
    glyphs: [
      strokeRect(8.5, 10.6, 7, 5, 1.1, 1.4),
      strokePath('M10 10.6V9.2a2 2 0 0 1 4 0v1.4', 1.3),
      sparkDot(12, 13.1, 1)
    ]
  },
  pci: {
    label: 'PCI DSS Shield',
    glyphs: [
      strokeRect(7.4, 8.8, 9.2, 6.4, 1.1, 1.4),
      strokeLine(7.4, 11.1, 16.6, 11.1, 1.2),
      sparkLine(9.2, 13.4, 12.6, 13.4, 1.5)
    ]
  },
  privacy: {
    label: 'Privacy & Cookie Shield',
    glyphs: [
      strokeCircle(12, 11.8, 4.1, 1.4),
      sparkDot(10.6, 10.6, 0.9),
      sparkDot(13.6, 11.3, 0.8),
      sparkDot(11.8, 13.4, 0.9)
    ]
  },
  gdpr: {
    label: 'GDPR Art. 32 Shield',
    glyphs: [
      strokeCircle(12, 11.6, 4.2, 1.3),
      sparkDot(12, 8.2, 0.7),
      sparkDot(15.2, 11.6, 0.7),
      sparkDot(12, 15.0, 0.7),
      sparkDot(8.8, 11.6, 0.7)
    ]
  },
  launch: {
    label: 'Launch & AI Readiness Shield',
    glyphs: [
      strokePath('M12 7.2c2.2 1.8 3.2 4.2 3.2 6.8l-3.2-1.6-3.2 1.6c0-2.6 1-5 3.2-6.8z', 1.4),
      sparkDot(12, 10.6, 1.0)
    ]
  }
};

function resolveComplianceKey(framework: string): ComplianceShieldKey | null {
  const norm = framework.trim().toLowerCase();
  if (norm === 'owasp' || norm.includes('top 10') || norm.includes('top10')) return 'owasp';
  if (norm === 'asvs' || norm.includes('asvs')) return 'asvs';
  if (norm === 'wcag' || norm.includes('wcag') || norm.includes('a11y') || norm.includes('accessib')) return 'wcag';
  if (norm === 'soc2' || norm.includes('soc 2') || norm.includes('soc-2')) return 'soc2';
  if (norm === 'pci' || norm.includes('pci')) return 'pci';
  if (norm === 'privacy' || norm.includes('privacy') || norm.includes('cookie')) return 'privacy';
  if (norm === 'gdpr' || norm.includes('gdpr')) return 'gdpr';
  if (norm === 'launch' || norm.includes('launch') || norm.includes('ai readiness')) return 'launch';
  return null;
}

export function getComplianceShieldSprite(framework: ComplianceShieldKey | string): SpriteSpec {
  const shieldPlate: SvgPrimitive = {
    tag: 'polygon',
    attrs: {
      class: 'pw-spr-plate',
      points: '12,2 20.5,5.5 19.2,14.5 12,21.5 4.8,14.5 3.5,5.5',
      fill: FORGE_BG,
      stroke: FORGE_CHROME,
      'stroke-opacity': 0.32,
      'stroke-width': 1
    }
  };

  const resolved = resolveComplianceKey(framework);
  if (resolved) {
    const entry = COMPLIANCE_SHIELD_META[resolved];
    return {
      id: `compliance-${resolved}`,
      label: entry.label,
      viewBox: '0 0 24 24',
      primitives: [shieldPlate, ...entry.glyphs],
      generated: false
    };
  }

  const label = framework.trim() || 'Compliance Shield';
  const h = fnv1aHash(label.toLowerCase());
  const isCross = (h & 1) === 0;
  return {
    id: `compliance-${label.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'custom'}`,
    label: `${label} Shield`,
    viewBox: '0 0 24 24',
    primitives: [
      shieldPlate,
      isCross
        ? strokePath('M12 8v7.6M8.2 11.8h7.6', 1.6)
        : strokePoly('polygon', '12,7.8 15.8,11.8 12,15.8 8.2,11.8', 1.4),
      sparkDot(12, 11.8, 1.3)
    ],
    generated: true
  };
}

function escapeXmlAttr(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

const ALLOWED_SVG_TAGS = new Set<SvgPrimitiveTag>([
  'path',
  'circle',
  'rect',
  'line',
  'polygon',
  'polyline'
]);
const SAFE_SVG_ATTR_NAME_RE = /^[a-z][a-z0-9-]*$/i;

function renderPrimitive(prim: SvgPrimitive): string {
  if (!ALLOWED_SVG_TAGS.has(prim.tag)) {
    return '';
  }
  const attrs = Object.entries(prim.attrs)
    .filter(([k]) => {
      const lower = k.toLowerCase();
      if (!SAFE_SVG_ATTR_NAME_RE.test(k)) return false;
      if (lower === 'style' || lower === 'href' || lower.startsWith('on')) return false;
      return true;
    })
    .map(([k, v]) => `${k}="${escapeXmlAttr(String(v))}"`)
    .join(' ');
  return attrs ? `<${prim.tag} ${attrs} />` : `<${prim.tag} />`;
}

export function renderSpriteSvgString(
  spec: SpriteSpec,
  opts?: { size?: number; className?: string; ariaLabel?: string }
): string {
  const size = Number.isFinite(opts?.size) && (opts?.size ?? 0) > 0 ? Math.round(opts!.size!) : 24;
  const className = opts?.className?.trim();
  const label = opts?.ariaLabel !== undefined ? opts.ariaLabel.trim() : spec.label.trim();

  const svgAttrs: string[] = [];
  if (className) {
    svgAttrs.push(`class="${escapeXmlAttr(className)}"`);
  }
  svgAttrs.push(`width="${size}"`);
  svgAttrs.push(`height="${size}"`);
  svgAttrs.push(`viewBox="${escapeXmlAttr(spec.viewBox)}"`);
  svgAttrs.push('fill="none"');
  if (label) {
    svgAttrs.push('role="img"');
    svgAttrs.push(`aria-label="${escapeXmlAttr(label)}"`);
  } else {
    svgAttrs.push('aria-hidden="true"');
  }

  const body = spec.primitives.map(renderPrimitive).join('');
  return `<svg ${svgAttrs.join(' ')}>${body}</svg>`;
}

function faultPlate(accentHex: string): SvgPrimitive {
  return {
    tag: 'polygon',
    attrs: {
      class: 'pw-spr-plate pw-fault-plate',
      points: '12,2 21.2,7.2 21.2,16.8 12,22 2.8,16.8 2.8,7.2',
      fill: FORGE_BG,
      stroke: accentHex,
      'stroke-opacity': 0.85,
      'stroke-width': 1.35
    }
  };
}

function accentPath(d: string, accentHex: string, width = 1.6): SvgPrimitive {
  return {
    tag: 'path',
    attrs: {
      class: 'pw-spr-spark',
      d,
      fill: 'none',
      stroke: accentHex,
      'stroke-width': width,
      'stroke-linecap': 'round',
      'stroke-linejoin': 'round'
    }
  };
}

function accentCircle(cx: number, cy: number, r: number, accentHex: string, filled = true): SvgPrimitive {
  return {
    tag: 'circle',
    attrs: filled
      ? { class: 'pw-spr-spark pw-spr-fill', cx, cy, r, fill: accentHex }
      : { class: 'pw-spr-spark', cx, cy, r, fill: 'none', stroke: accentHex, 'stroke-width': 1.4 }
  };
}

const WELD_FAULT_GLYPHS: Readonly<Record<WeldFaultKey, readonly SvgPrimitive[]>> = {
  // Porosity — trapped gas pores leaking from a weld bead
  porosity: [
    strokeCircle(9.2, 10.2, 2.2, 1.3),
    strokeCircle(15.2, 11.2, 1.8, 1.3),
    accentCircle(11.6, 15.6, 2.1, WELD_FAULT_ARCHETYPES.porosity.accentHex, false),
    accentCircle(9.2, 10.2, 0.8, WELD_FAULT_ARCHETYPES.porosity.accentHex, true)
  ],
  // Cold Lap — unfused overlapping seam plates with exposed gap
  'cold-lap': [
    strokePath('M6.5 9.5h8.2l-1.5 2.4H6.5', 1.5),
    strokePath('M17.5 14.8H9.3l1.5-2.4h6.7', 1.5),
    accentPath('M10.2 12.1h3.6', WELD_FAULT_ARCHETYPES['cold-lap'].accentHex, 1.8)
  ],
  // Arc Blow — deflected plasma bolt & volatile core
  'arc-blow': [
    accentPath('M13.5 6.2L8.4 12.2h3.9l-1.8 5.6 5.1-6h-3.9l1.8-5.6z', WELD_FAULT_ARCHETYPES['arc-blow'].accentHex, 1.55),
    strokeLine(6.6, 8.2, 8.2, 9.4, 1.2),
    strokeLine(15.8, 14.6, 17.4, 15.8, 1.2)
  ],
  // Burn-Through — perforated molten crater through steel plate
  'burn-through': [
    strokeCircle(12, 12, 5.0, 1.4),
    accentCircle(12, 12, 2.3, WELD_FAULT_ARCHETYPES['burn-through'].accentHex, true),
    strokeLine(12, 5.6, 12, 7.2, 1.2),
    strokeLine(12, 16.8, 12, 18.4, 1.2),
    strokeLine(5.6, 12, 7.2, 12, 1.2),
    strokeLine(16.8, 12, 18.4, 12, 1.2)
  ],
  // Undercut — notched perimeter wall exposing edge groove
  undercut: [
    strokePath('M6.5 8.4h11v7.2h-11', 1.4),
    accentPath('M6.5 8.4L10.4 12 6.5 15.6', WELD_FAULT_ARCHETYPES.undercut.accentHex, 1.7),
    strokeLine(13.2, 10.6, 15.8, 10.6, 1.2),
    strokeLine(13.2, 13.4, 15.8, 13.4, 1.2)
  ],
  // Slag Inclusion — foreign crystal shard trapped inside weld channel
  'slag-inclusion': [
    strokeRect(6.8, 7.6, 10.4, 8.8, 1.4, 1.3),
    {
      tag: 'polygon',
      attrs: {
        class: 'pw-spr-spark pw-spr-fill',
        points: '12,8.8 15.2,12 12,15.2 8.8,12',
        fill: WELD_FAULT_ARCHETYPES['slag-inclusion'].accentHex
      }
    },
    strokeLine(6.8, 12, 8.4, 12, 1.2),
    strokeLine(15.6, 12, 17.2, 12, 1.2)
  ],
  // Stress Crack — jagged structural fracture splitting plate
  'stress-crack': [
    strokeRect(6.8, 6.8, 10.4, 10.4, 1.4, 1.2),
    accentPath('M8.2 7.2L11.6 10.8 9.8 13.2 14.4 16.8', WELD_FAULT_ARCHETYPES['stress-crack'].accentHex, 1.7),
    strokeLine(13.2, 9.2, 15.8, 9.2, 1.1)
  ],
  // Misalignment — offset mismatched horizontal plates with skew bars
  misalignment: [
    strokeRect(6.4, 8.2, 5.2, 5.4, 0.8, 1.35),
    strokeRect(12.4, 10.4, 5.2, 5.4, 0.8, 1.35),
    accentPath('M11.6 9.8h1.2M11.2 14.2h1.2', WELD_FAULT_ARCHETYPES.misalignment.accentHex, 1.7)
  ],
  // Scale Drift — peeling oxidation strata flaking off surface
  'scale-drift': [
    strokePath('M6.8 15.4h10.4', 1.4),
    strokePath('M7.8 12.2c2.2-1 6.2-1 8.4 0', 1.35),
    accentPath('M8.8 8.8c2-1.4 4.8-1.4 6.8 0.4', WELD_FAULT_ARCHETYPES['scale-drift'].accentHex, 1.65),
    accentCircle(16.2, 8.4, 1.1, WELD_FAULT_ARCHETYPES['scale-drift'].accentHex, true)
  ]
};

export const ALL_WELD_FAULT_SPRITE_KEYS: readonly WeldFaultKey[] = ALL_WELD_FAULT_KEYS;

export function getWeldFaultSprite(faultKey: WeldFaultKey | string): SpriteSpec {
  const resolvedKey: WeldFaultKey = isWeldFaultKey(faultKey) ? faultKey : 'undercut';
  const meta = WELD_FAULT_ARCHETYPES[resolvedKey];
  const glyphs = WELD_FAULT_GLYPHS[resolvedKey];
  return {
    id: `fault-${resolvedKey}`,
    label: `${meta.name} (${meta.code})`,
    viewBox: '0 0 24 24',
    primitives: [faultPlate(meta.accentHex), ...glyphs],
    generated: !isWeldFaultKey(faultKey)
  };
}
