import {
  INVARIANTS_SCHEMA_VERSION,
  type InvariantEnforcement,
  type InvariantRule,
  type ProdWeldInvariantsFile
} from '../types.js';

export { INVARIANTS_SCHEMA_VERSION };

export const MAX_INVARIANT_RULES = 64;
export const MAX_INVARIANT_EVALS = 16_000;

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

function rotr(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

/**
 * Pure, P7-safe synchronous SHA-256 (FIPS 180-4) over UTF-8 text.
 * Zero dependency on node:crypto, Buffer, or process.*.
 */
export function sha256HexSync(input: string): string {
  const bytes = new TextEncoder().encode(input);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;

  const view = new DataView(padded.buffer);
  const hi = Math.floor(bitLen / 0x100000000);
  const lo = bitLen >>> 0;
  view.setUint32(paddedLen - 8, hi, false);
  view.setUint32(paddedLen - 4, lo, false);

  const h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  ]);
  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i++) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15]!, 7) ^ rotr(w[i - 15]!, 18) ^ (w[i - 15]! >>> 3);
      const s1 = rotr(w[i - 2]!, 17) ^ rotr(w[i - 2]!, 19) ^ (w[i - 2]! >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }

    let a = h[0]!;
    let b = h[1]!;
    let c = h[2]!;
    let d = h[3]!;
    let e = h[4]!;
    let f = h[5]!;
    let g = h[6]!;
    let hh = h[7]!;

    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (hh + S1 + ch + SHA256_K[i]! + w[i]!) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      hh = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h[0] = (h[0]! + a) >>> 0;
    h[1] = (h[1]! + b) >>> 0;
    h[2] = (h[2]! + c) >>> 0;
    h[3] = (h[3]! + d) >>> 0;
    h[4] = (h[4]! + e) >>> 0;
    h[5] = (h[5]! + f) >>> 0;
    h[6] = (h[6]! + g) >>> 0;
    h[7] = (h[7]! + hh) >>> 0;
  }

  let hex = '';
  for (let i = 0; i < h.length; i++) {
    hex += h[i]!.toString(16).padStart(8, '0');
  }
  return hex;
}

function sortJsonValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortJsonValue);
  }
  if (value !== null && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
      const v = record[key];
      if (v !== undefined) {
        sorted[key] = sortJsonValue(v);
      }
    }
    return sorted;
  }
  return value;
}

export function normalizeLineEndingsToLf(text: string): string {
  return text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
}

export function canonicalizeInvariantsJson(value: unknown): string {
  return `${normalizeLineEndingsToLf(JSON.stringify(sortJsonValue(value), null, 2))}\n`;
}

export function computeInvariantsDigestSync(input: string | ProdWeldInvariantsFile): string {
  if (typeof input === 'string') {
    return sha256HexSync(normalizeLineEndingsToLf(input));
  }
  const normalizedBody: ProdWeldInvariantsFile = {
    ...input,
    contractDigest: ''
  };
  return sha256HexSync(canonicalizeInvariantsJson(normalizedBody));
}

export async function computeInvariantsDigest(input: string | ProdWeldInvariantsFile): Promise<string> {
  return computeInvariantsDigestSync(input);
}

function isNonEmptyString(val: unknown): val is string {
  return typeof val === 'string' && val.trim().length > 0;
}

function isStringArray(val: unknown): val is string[] {
  return Array.isArray(val) && val.every((item) => typeof item === 'string' && item.trim().length > 0);
}

const VALID_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);
const VALID_ORMS = new Set(['prisma', 'drizzle', 'supabase']);
const VALID_PROVIDERS = new Set(['stripe', 'github', 'custom-hmac']);

function validateInvariantRule(raw: unknown, idx: number): string[] {
  const errors: string[] = [];
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return [`invariants[${idx}].rule must be an object.`];
  }
  const r = raw as Record<string, unknown>;
  if (!isNonEmptyString(r.id)) errors.push(`invariants[${idx}].rule.id must be a non-empty string.`);
  if (!isNonEmptyString(r.description)) {
    errors.push(`invariants[${idx}].rule.description must be a non-empty string.`);
  }

  switch (r.kind) {
    case 'route-requires-guard':
      if (!isNonEmptyString(r.routePrefix)) {
        errors.push(`invariants[${idx}].rule.routePrefix must be a non-empty string.`);
      }
      if (!isStringArray(r.requiredGuardsAnyOf) || r.requiredGuardsAnyOf.length === 0) {
        errors.push(`invariants[${idx}].rule.requiredGuardsAnyOf must be a non-empty string array.`);
      }
      if (r.methods !== undefined) {
        if (!Array.isArray(r.methods) || !r.methods.every((m) => typeof m === 'string' && VALID_METHODS.has(m))) {
          errors.push(`invariants[${idx}].rule.methods contains invalid HTTP method.`);
        }
      }
      if (r.allowPublicPaths !== undefined && !isStringArray(r.allowPublicPaths)) {
        errors.push(`invariants[${idx}].rule.allowPublicPaths must be a string array.`);
      }
      break;

    case 'sql-tables-require-rls':
      if (!isStringArray(r.schemaAllowlist) || r.schemaAllowlist.length === 0) {
        errors.push(`invariants[${idx}].rule.schemaAllowlist must be a non-empty string array.`);
      }
      if (r.dialect !== 'postgres-supabase') {
        errors.push(`invariants[${idx}].rule.dialect must be "postgres-supabase".`);
      }
      if (r.excludeTables !== undefined && !isStringArray(r.excludeTables)) {
        errors.push(`invariants[${idx}].rule.excludeTables must be a string array.`);
      }
      break;

    case 'forbidden-import-edge':
      if (!isNonEmptyString(r.fromGlob)) {
        errors.push(`invariants[${idx}].rule.fromGlob must be a non-empty string.`);
      }
      if (!isStringArray(r.toPatterns) || r.toPatterns.length === 0) {
        errors.push(`invariants[${idx}].rule.toPatterns must be a non-empty string array.`);
      }
      if (r.ignoreTypeOnly !== true) {
        errors.push(`invariants[${idx}].rule.ignoreTypeOnly must be true.`);
      }
      break;

    case 'max-compound-chains':
      if (typeof r.maxBlockingChains !== 'number' || !Number.isInteger(r.maxBlockingChains) || r.maxBlockingChains < 0) {
        errors.push(`invariants[${idx}].rule.maxBlockingChains must be a non-negative integer.`);
      }
      if (r.excludeCorroborated !== true) {
        errors.push(`invariants[${idx}].rule.excludeCorroborated must be true.`);
      }
      if (r.maxByMegaAuditor !== undefined) {
        if (!r.maxByMegaAuditor || typeof r.maxByMegaAuditor !== 'object' || Array.isArray(r.maxByMegaAuditor)) {
          errors.push(`invariants[${idx}].rule.maxByMegaAuditor must be an object.`);
        } else {
          for (const [k, v] of Object.entries(r.maxByMegaAuditor as Record<string, unknown>)) {
            if (!isNonEmptyString(k) || typeof v !== 'number' || !Number.isInteger(v) || v < 0) {
              errors.push(`invariants[${idx}].rule.maxByMegaAuditor["${k}"] must be a non-negative integer.`);
            }
          }
        }
      }
      break;

    case 'no-unscoped-orm-mutation':
      if (!Array.isArray(r.orms) || r.orms.length === 0 || !r.orms.every((o) => typeof o === 'string' && VALID_ORMS.has(o))) {
        errors.push(`invariants[${idx}].rule.orms must contain prisma, drizzle, or supabase.`);
      }
      if (typeof r.requireTenantOrOwnerPredicate !== 'boolean') {
        errors.push(`invariants[${idx}].rule.requireTenantOrOwnerPredicate must be boolean.`);
      }
      if (r.requireExplicitSelectOnTables !== undefined && !isStringArray(r.requireExplicitSelectOnTables)) {
        errors.push(`invariants[${idx}].rule.requireExplicitSelectOnTables must be a string array.`);
      }
      break;

    case 'webhook-requires-raw-body-and-idempotency':
      if (!isNonEmptyString(r.routePattern)) {
        errors.push(`invariants[${idx}].rule.routePattern must be a non-empty string.`);
      }
      if (
        !Array.isArray(r.providers) ||
        r.providers.length === 0 ||
        !r.providers.every((p) => typeof p === 'string' && VALID_PROVIDERS.has(p))
      ) {
        errors.push(`invariants[${idx}].rule.providers must contain stripe, github, or custom-hmac.`);
      }
      break;

    case 'no-new-suppression-for-severity':
      if (
        !Array.isArray(r.blockedSeverities) ||
        r.blockedSeverities.length === 0 ||
        !r.blockedSeverities.every((s) => s === 'P0')
      ) {
        errors.push(`invariants[${idx}].rule.blockedSeverities must be ["P0"].`);
      }
      if (
        r.maxActiveSuppressions !== undefined &&
        (typeof r.maxActiveSuppressions !== 'number' ||
          !Number.isInteger(r.maxActiveSuppressions) ||
          r.maxActiveSuppressions < 0)
      ) {
        errors.push(`invariants[${idx}].rule.maxActiveSuppressions must be a non-negative integer.`);
      }
      break;

    default:
      errors.push(`invariants[${idx}].rule.kind is unsupported: ${String(r.kind)}`);
  }

  return errors;
}

export function validateInvariantsFile(
  raw: unknown
): { ok: true; value: ProdWeldInvariantsFile } | { ok: false; errors: string[] } {
  const errors: string[] = [];
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, errors: ['Invariants file must be a JSON object.'] };
  }
  const obj = raw as Record<string, unknown>;
  if (obj.schemaVersion !== INVARIANTS_SCHEMA_VERSION) {
    errors.push(`schemaVersion must be "${INVARIANTS_SCHEMA_VERSION}".`);
  }
  if (typeof obj.contractDigest !== 'string') {
    errors.push('contractDigest must be a string.');
  }
  if (!isNonEmptyString(obj.updatedAt) || Number.isNaN(Date.parse(obj.updatedAt))) {
    errors.push('updatedAt must be a valid ISO timestamp string.');
  }
  if (!Array.isArray(obj.invariants)) {
    errors.push('invariants must be an array.');
  } else {
    if (obj.invariants.length > MAX_INVARIANT_RULES) {
      errors.push(`invariants count (${obj.invariants.length}) exceeds MAX_INVARIANT_RULES (${MAX_INVARIANT_RULES}).`);
    }
    const seenIds = new Set<string>();
    obj.invariants.forEach((entry, idx) => {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        errors.push(`invariants[${idx}] must be an object.`);
        return;
      }
      const e = entry as Record<string, unknown>;
      errors.push(...validateInvariantRule(e.rule, idx));
      const ruleId =
        e.rule && typeof e.rule === 'object' && !Array.isArray(e.rule)
          ? (e.rule as Record<string, unknown>).id
          : undefined;
      if (isNonEmptyString(ruleId)) {
        if (seenIds.has(ruleId)) {
          errors.push(`Duplicate invariant rule id: "${ruleId}".`);
        }
        seenIds.add(ruleId);
      }
      if (e.severity !== 'P0' && e.severity !== 'P1' && e.severity !== 'P2') {
        errors.push(`invariants[${idx}].severity must be P0, P1, or P2.`);
      }
      if (e.enforcement !== 'proposed' && e.enforcement !== 'warn' && e.enforcement !== 'enforce') {
        errors.push(`invariants[${idx}].enforcement must be proposed, warn, or enforce.`);
      }
      if (e.source !== 'arc-context-inferred' && e.source !== 'manual') {
        errors.push(`invariants[${idx}].source must be arc-context-inferred or manual.`);
      }
    });
  }

  if (!Array.isArray(obj.exceptions)) {
    errors.push('exceptions must be an array.');
  } else {
    obj.exceptions.forEach((exc, idx) => {
      if (!exc || typeof exc !== 'object' || Array.isArray(exc)) {
        errors.push(`exceptions[${idx}] must be an object.`);
        return;
      }
      const ex = exc as Record<string, unknown>;
      if (!isNonEmptyString(ex.invariantId)) {
        errors.push(`exceptions[${idx}].invariantId must be a non-empty string.`);
      }
      if (!isNonEmptyString(ex.target)) {
        errors.push(`exceptions[${idx}].target must be a non-empty string.`);
      } else if (ex.target.includes('*')) {
        errors.push(`exceptions[${idx}].target must be an exact target (wildcards "*" are forbidden).`);
      }
      if (!isNonEmptyString(ex.reason)) {
        errors.push(`exceptions[${idx}].reason must be a non-empty string.`);
      }
      if (!isNonEmptyString(ex.owner)) {
        errors.push(`exceptions[${idx}].owner must be a non-empty string.`);
      }
      if (!isNonEmptyString(ex.expiresAt) || Number.isNaN(Date.parse(ex.expiresAt))) {
        errors.push(`exceptions[${idx}].expiresAt must be a valid ISO date string.`);
      }
    });
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return { ok: true, value: raw as ProdWeldInvariantsFile };
}

export function createDefaultRouteGuardRule(params: {
  id?: string;
  routePrefix: string;
  requiredGuardsAnyOf: readonly string[];
  methods?: readonly ('GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE')[];
  allowPublicPaths?: readonly string[];
}): InvariantRule {
  return {
    kind: 'route-requires-guard',
    id: params.id ?? 'inv-route-requires-guard',
    description: `All non-public routes under ${params.routePrefix} must verify one of [${params.requiredGuardsAnyOf.join(', ')}].`,
    routePrefix: params.routePrefix,
    ...(params.methods ? { methods: [...params.methods] } : {}),
    requiredGuardsAnyOf: [...params.requiredGuardsAnyOf],
    allowPublicPaths: params.allowPublicPaths
      ? [...params.allowPublicPaths]
      : ['/api/health', '/api/healthz', '/api/auth', '/api/webhooks']
  };
}

export function createDefaultRlsRule(params?: {
  id?: string;
  schemaAllowlist?: readonly string[];
  excludeTables?: readonly string[];
}): InvariantRule {
  return {
    kind: 'sql-tables-require-rls',
    id: params?.id ?? 'inv-sql-tables-require-rls',
    description: 'All exposed Postgres/Supabase tables must enable Row Level Security with non-permissive policies.',
    schemaAllowlist: params?.schemaAllowlist ? [...params.schemaAllowlist] : ['public'],
    ...(params?.excludeTables ? { excludeTables: [...params.excludeTables] } : {}),
    dialect: 'postgres-supabase'
  };
}

export function createDefaultForbiddenImportRule(params?: {
  id?: string;
  fromGlob?: string;
  toPatterns?: readonly string[];
}): InvariantRule {
  return {
    kind: 'forbidden-import-edge',
    id: params?.id ?? 'inv-forbidden-client-server-import',
    description: 'Client UI modules must not import server-only DB, admin, or secret modules (type-only imports excluded).',
    fromGlob: params?.fromGlob ?? 'src/components/**',
    toPatterns: params?.toPatterns
      ? [...params.toPatterns]
      : ['**/server/**', '**/db/**', '**/*admin*', '**/*service-role*', 'node:*'],
    ignoreTypeOnly: true
  };
}

export function createDefaultMaxChainsRule(params?: {
  id?: string;
  maxBlockingChains?: number;
  maxByMegaAuditor?: Readonly<Record<string, number>>;
}): InvariantRule {
  return {
    kind: 'max-compound-chains',
    id: params?.id ?? 'inv-max-compound-chains',
    description: 'Block builds when active blocking compound exploit chains exceed the allowed threshold.',
    maxBlockingChains: params?.maxBlockingChains ?? 0,
    ...(params?.maxByMegaAuditor ? { maxByMegaAuditor: { ...params.maxByMegaAuditor } } : {}),
    excludeCorroborated: true
  };
}

export function createDefaultInvariantsFile(params: {
  invariants: ProdWeldInvariantsFile['invariants'];
  exceptions?: ProdWeldInvariantsFile['exceptions'];
  updatedAt?: string;
}): ProdWeldInvariantsFile {
  const base: ProdWeldInvariantsFile = {
    schemaVersion: INVARIANTS_SCHEMA_VERSION,
    contractDigest: '',
    updatedAt: params.updatedAt ?? new Date().toISOString(),
    invariants: params.invariants,
    exceptions: params.exceptions ?? []
  };
  return {
    ...base,
    contractDigest: computeInvariantsDigestSync(base)
  };
}

export function buildDefaultInvariantsStarterPack(enforcement: InvariantEnforcement = 'proposed'): ProdWeldInvariantsFile {
  return createDefaultInvariantsFile({
    invariants: [
      {
        rule: createDefaultRouteGuardRule({
          routePrefix: '/api/',
          requiredGuardsAnyOf: ['requireAuth', 'requireUser', 'getServerSession']
        }),
        severity: 'P0',
        enforcement,
        source: 'manual'
      },
      {
        rule: createDefaultRlsRule(),
        severity: 'P0',
        enforcement,
        source: 'manual'
      },
      {
        rule: createDefaultForbiddenImportRule(),
        severity: 'P1',
        enforcement,
        source: 'manual'
      },
      {
        rule: createDefaultMaxChainsRule({ maxBlockingChains: 0 }),
        severity: 'P0',
        enforcement,
        source: 'manual'
      },
      {
        rule: {
          kind: 'no-new-suppression-for-severity',
          id: 'inv-no-new-p0-suppression',
          description: 'Disallow active suppressions on P0 findings.',
          blockedSeverities: ['P0'],
          maxActiveSuppressions: 0
        },
        severity: 'P0',
        enforcement,
        source: 'manual'
      }
    ]
  });
}
