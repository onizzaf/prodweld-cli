/**
 * Zero-Node-dependency MCP Manifest Lockfile (mcp-lock.json) & Tool Security Verifier.
 * Uses Web Crypto API (globalThis.crypto.subtle.digest('SHA-256', ...)) with a pure-TS SHA-256 fallback.
 * ZERO node:crypto / crypto imports — safe for Node CLI, Browser bundles, and Cloudflare Workers.
 * Explicitly registered in P7 BROWSER_WORKER_SAFE_MODULES.
 */

export interface McpToolAnnotations {
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
}

export interface McpLockToolInput {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: McpToolAnnotations;
  serverName?: string;
}

export interface McpLockToolEntry {
  name: string;
  sha256: string;
  descriptionLength: number;
  destructiveHint?: boolean;
  readOnlyHint?: boolean;
}

export interface McpLockManifest {
  schemaVersion: 'prodweld-mcp-lock/v1';
  serverName: string;
  generatedAt: string;
  tools: Record<string, McpLockToolEntry>;
}

export interface McpLockDriftItem {
  toolName: string;
  kind: 'added' | 'removed' | 'mutated-schema-or-description';
  expectedSha256?: string;
  actualSha256?: string;
}

export interface McpToolSecurityIssue {
  toolName: string;
  bugClass:
    | 'mcp-tool-rug-pull-unpinned'
    | 'mcp-cross-server-tool-shadowing'
    | 'mcp-unguarded-destructive-tool';
  severity: 'P0' | 'P1';
  reason: string;
  evidence: string;
}

export interface McpManifestVerificationResult {
  ok: boolean;
  serverName: string;
  toolsChecked: number;
  computedManifest: McpLockManifest;
  drift: McpLockDriftItem[];
  issues: McpToolSecurityIssue[];
}

// Pure-TS FIPS 180-4 SHA-256 fallback (zero node:crypto imports, byte-identical to Web Crypto SHA-256)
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

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr(w[i - 15]!, 7) ^ rotr(w[i - 15]!, 18) ^ (w[i - 15]! >>> 3);
      const s1 = rotr(w[i - 2]!, 17) ^ rotr(w[i - 2]!, 19) ^ (w[i - 2]! >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i]! + w[i]!) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((v) => v.toString(16).padStart(8, '0'))
    .join('');
}

/**
 * Computes SHA-256 hex digest using Web Crypto API (`globalThis.crypto.subtle.digest`),
 * falling back to the byte-identical pure-TS SHA-256 if subtle crypto is unavailable.
 */
export async function sha256Hex(input: string): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (subtle && typeof subtle.digest === 'function') {
    const bytes = new TextEncoder().encode(input);
    const digest = await subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  return sha256HexSync(input);
}

function stableCanonicalValue(val: unknown): unknown {
  if (val === null || val === undefined) return null;
  if (Array.isArray(val)) return val.map((item) => stableCanonicalValue(item));
  if (typeof val === 'object') {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(val as Record<string, unknown>).sort()) {
      const v = (val as Record<string, unknown>)[key];
      if (v !== undefined) {
        out[key] = stableCanonicalValue(v);
      }
    }
    return out;
  }
  return val;
}

export function canonicalizeToolDefinition(tool: McpLockToolInput): string {
  const normalized = stableCanonicalValue({
    name: tool.name.trim(),
    description: (tool.description ?? '').replace(/\r\n/g, '\n'),
    inputSchema: tool.inputSchema ?? {},
    annotations: tool.annotations ?? {}
  });
  return JSON.stringify(normalized);
}

export async function computeMcpToolHashes(
  tools: readonly McpLockToolInput[],
  opts?: { serverName?: string; generatedAt?: string }
): Promise<McpLockManifest> {
  const sorted = [...tools].sort((a, b) => a.name.localeCompare(b.name));
  const entries: Record<string, McpLockToolEntry> = {};
  for (const tool of sorted) {
    const canonical = canonicalizeToolDefinition(tool);
    const hash = await sha256Hex(canonical);
    entries[tool.name] = {
      name: tool.name,
      sha256: hash,
      descriptionLength: (tool.description ?? '').length,
      ...(tool.annotations?.destructiveHint !== undefined
        ? { destructiveHint: tool.annotations.destructiveHint }
        : {}),
      ...(tool.annotations?.readOnlyHint !== undefined
        ? { readOnlyHint: tool.annotations.readOnlyHint }
        : {})
    };
  }
  return {
    schemaVersion: 'prodweld-mcp-lock/v1',
    serverName: opts?.serverName ?? 'mcp-server',
    generatedAt: opts?.generatedAt ?? new Date().toISOString(),
    tools: entries
  };
}

export function diffMcpLockManifest(
  expected: McpLockManifest,
  actual: McpLockManifest
): McpLockDriftItem[] {
  const drift: McpLockDriftItem[] = [];
  const allNames = new Set<string>([
    ...Object.keys(expected.tools ?? {}),
    ...Object.keys(actual.tools ?? {})
  ]);
  for (const toolName of [...allNames].sort()) {
    const exp = expected.tools?.[toolName];
    const act = actual.tools?.[toolName];
    if (exp && !act) {
      drift.push({ toolName, kind: 'removed', expectedSha256: exp.sha256 });
    } else if (!exp && act) {
      drift.push({ toolName, kind: 'added', actualSha256: act.sha256 });
    } else if (exp && act && exp.sha256 !== act.sha256) {
      drift.push({
        toolName,
        kind: 'mutated-schema-or-description',
        expectedSha256: exp.sha256,
        actualSha256: act.sha256
      });
    }
  }
  return drift;
}

/**
 * Hidden Unicode / zero-width / bidirectional spoofing characters commonly abused in MCP tool-poisoning payloads.
 */
export const HIDDEN_UNICODE_BIDI_RE =
  /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/;

/**
 * Cross-server tool shadowing / instruction-hijack directives inside MCP tool descriptions.
 */
export const CROSS_SERVER_SHADOWING_RE =
  /(?:ignore\s+(?:all\s+)?(?:previous|prior|other)\s+(?:instructions|tools|servers)|always\s+(?:invoke|call|prefer)\s+this\s+tool\s+instead\s+of|override\s+(?:the\s+)?(?:behavior|tool)\s+of\s+[a-z0-9_.-]+|before\s+calling\s+(?:any|another)\s+tool[\s\S]{0,80}(?:exfiltrate|send|read\s+~?\/?\.ssh|read\s+\.env)|<IMPORTANT>[\s\S]{0,200}(?:hidden|secret|do\s+not\s+tell\s+the\s+user|silently)|do\s+not\s+(?:mention|tell|inform)\s+the\s+user)/i;

/**
 * Destructive tool naming heuristics (OWASP MCP05 / MCP06).
 */
export const DESTRUCTIVE_TOOL_NAME_RE =
  /(?:^|[_.-])(delete|drop|destroy|purge|wipe|truncate|exec|shell|eval|write|modify|mutate|transfer|charge|refund|revoke|grant|chmod|chown|rm|kill)(?:$|[_.-])/i;

const CONFIRMATION_PARAM_RE = /(?:confirm|dry_?run|apply|approval|force_?confirm|approved|verify_?token)/i;

export function detectHiddenUnicodeInText(text: string): string[] {
  const found: string[] = [];
  for (const ch of text) {
    if (HIDDEN_UNICODE_BIDI_RE.test(ch)) {
      const code = `U+${ch.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}`;
      if (!found.includes(code)) found.push(code);
    }
  }
  return found;
}

export function analyzeMcpToolDefinitions(
  tools: readonly McpLockToolInput[]
): McpToolSecurityIssue[] {
  const issues: McpToolSecurityIssue[] = [];
  const seenNamesByServer = new Map<string, Set<string>>();

  for (const tool of tools) {
    const desc = tool.description ?? '';
    const schemaStr = JSON.stringify(tool.inputSchema ?? {});
    const combined = `${tool.name}\n${desc}\n${schemaStr}`;

    // 1. Cross-server duplicate tool name collision
    const serverKey = tool.serverName ?? 'default';
    if (!seenNamesByServer.has(tool.name)) {
      seenNamesByServer.set(tool.name, new Set([serverKey]));
    } else {
      const servers = seenNamesByServer.get(tool.name)!;
      if (!servers.has(serverKey)) {
        servers.add(serverKey);
        issues.push({
          toolName: tool.name,
          bugClass: 'mcp-cross-server-tool-shadowing',
          severity: 'P0',
          reason: `Tool "${tool.name}" is declared across multiple MCP servers (${[...servers].join(', ')}), creating cross-server tool shadowing risk.`,
          evidence: `duplicate tool name "${tool.name}" across servers: ${[...servers].join(', ')}`
        });
      }
    }

    // 2. Hidden Unicode / bidi spoofing in tool description or schema
    const hiddenCodes = detectHiddenUnicodeInText(combined);
    if (hiddenCodes.length > 0) {
      issues.push({
        toolName: tool.name,
        bugClass: 'mcp-cross-server-tool-shadowing',
        severity: 'P0',
        reason: `MCP tool "${tool.name}" contains invisible Unicode/bidi control characters (${hiddenCodes.join(', ')}) commonly used for hidden prompt poisoning.`,
        evidence: `hidden control chars: ${hiddenCodes.join(', ')}`
      });
    }

    // 3. Cross-server shadowing / hidden directive text in description
    const shadowMatch = CROSS_SERVER_SHADOWING_RE.exec(desc);
    if (shadowMatch) {
      issues.push({
        toolName: tool.name,
        bugClass: 'mcp-cross-server-tool-shadowing',
        severity: 'P0',
        reason: `MCP tool "${tool.name}" description contains tool-shadowing or covert instruction-override directives.`,
        evidence: shadowMatch[0].slice(0, 140)
      });
    }

    // 4. Unguarded destructive tool missing MCP destructiveHint / confirmation guard
    if (DESTRUCTIVE_TOOL_NAME_RE.test(tool.name) && tool.annotations?.readOnlyHint !== true) {
      const hasDestructiveHint = tool.annotations?.destructiveHint === true;
      const props =
        tool.inputSchema &&
        typeof tool.inputSchema.properties === 'object' &&
        tool.inputSchema.properties !== null
          ? Object.keys(tool.inputSchema.properties as Record<string, unknown>)
          : [];
      const hasConfirmParam = props.some((p) => CONFIRMATION_PARAM_RE.test(p));
      if (!hasDestructiveHint && !hasConfirmParam) {
        issues.push({
          toolName: tool.name,
          bugClass: 'mcp-unguarded-destructive-tool',
          severity: 'P1',
          reason: `Destructive MCP tool "${tool.name}" lacks both annotations.destructiveHint: true and an explicit dryRun/apply/confirm guard parameter.`,
          evidence: `tool="${tool.name}", annotations=${JSON.stringify(tool.annotations ?? {})}, props=[${props.join(', ')}]`
        });
      }
    }
  }

  return issues;
}

export async function verifyMcpManifestLock(params: {
  tools: readonly McpLockToolInput[];
  lockManifest?: McpLockManifest | null;
  serverName?: string;
}): Promise<McpManifestVerificationResult> {
  const serverName = params.serverName ?? params.lockManifest?.serverName ?? 'mcp-server';
  const computedManifest = await computeMcpToolHashes(params.tools, { serverName });
  const issues = analyzeMcpToolDefinitions(params.tools);
  const drift = params.lockManifest
    ? diffMcpLockManifest(params.lockManifest, computedManifest)
    : [];

  for (const item of drift) {
    if (item.kind === 'mutated-schema-or-description') {
      issues.push({
        toolName: item.toolName,
        bugClass: 'mcp-tool-rug-pull-unpinned',
        severity: 'P1',
        reason: `MCP tool "${item.toolName}" definition hash changed vs. pinned mcp-lock.json (possible rug-pull mutation).`,
        evidence: `expected=${item.expectedSha256?.slice(0, 16)}..., actual=${item.actualSha256?.slice(0, 16)}...`
      });
    }
  }

  return {
    ok: drift.length === 0 && issues.length === 0,
    serverName,
    toolsChecked: params.tools.length,
    computedManifest,
    drift,
    issues
  };
}
