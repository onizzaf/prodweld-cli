import crypto from 'node:crypto';
import type { SessionScope } from './contract.js';
import { constantTimeTokenMatch } from './security.js';

export const PAIR_TOKEN_TTL_SECONDS = 120;
export const MAX_PENDING_PAIR_TOKENS = 8;

interface PendingPairEntry {
  token: string;
  scope: SessionScope;
  expiresAtMs: number;
}

export interface CreatedPairingToken {
  pairToken: string;
  expiresAt: string;
  ttlSeconds: number;
  scope: SessionScope;
}

export interface RedeemedPairingToken {
  scope: SessionScope;
}

/**
 * Validates and normalizes an external HTTPS companion origin (e.g. a Tailscale Serve URL).
 * Strictly enforces `https://` scheme with no path, query, fragment, or embedded credentials,
 * stripping trailing slashes and default `:443` port.
 */
export function validateCompanionOrigin(raw: string): string {
  if (typeof raw !== 'string') {
    throw new Error('Companion origin must be a non-empty https:// URL.');
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error('Companion origin must be a non-empty https:// URL.');
  }
  if (/[\u0000-\u001f\u007f\s]/.test(trimmed)) {
    throw new Error('Companion origin must not contain whitespace or control characters.');
  }
  if (trimmed.includes('?') || trimmed.includes('#')) {
    throw new Error('Companion origin must not include query strings or fragments.');
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid companion origin URL: "${trimmed}".`);
  }

  if (parsed.protocol !== 'https:') {
    throw new Error(
      `Companion origin must use https:// only (received "${parsed.protocol}").`
    );
  }
  if (!parsed.hostname) {
    throw new Error('Companion origin must include a hostname.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Companion origin must not include embedded credentials.');
  }
  if (parsed.pathname !== '/' && parsed.pathname !== '') {
    throw new Error(
      `Companion origin must not include a path segment (received "${parsed.pathname}").`
    );
  }
  if (parsed.search || parsed.hash) {
    throw new Error('Companion origin must not include query strings or fragments.');
  }

  const normalized = parsed.origin.replace(/:443$/, '');
  // ISO 18004 V10-M QR capacity is 213 UTF-8 bytes; "/?pair=" + 43-char base64url token = 50 bytes.
  if (Buffer.byteLength(normalized, 'utf8') > 163) {
    throw new Error(
      `Companion origin exceeds QR pairing capacity (max 163 bytes, received ${Buffer.byteLength(normalized, 'utf8')}).`
    );
  }
  return normalized;
}

export class CompanionPairingStore {
  private readonly pending = new Map<string, PendingPairEntry>();
  private readonly maxPending: number;
  private readonly ttlSeconds: number;

  constructor(
    options: { maxPending?: number; ttlSeconds?: number } = {}
  ) {
    this.maxPending = Math.max(1, options.maxPending ?? MAX_PENDING_PAIR_TOKENS);
    this.ttlSeconds = Math.max(1, options.ttlSeconds ?? PAIR_TOKEN_TTL_SECONDS);
  }

  private pruneExpired(nowMs: number): void {
    for (const [key, entry] of this.pending.entries()) {
      if (entry.expiresAtMs <= nowMs) {
        this.pending.delete(key);
      }
    }
  }

  create(scope: SessionScope = 'readonly', nowMs: number = Date.now()): CreatedPairingToken {
    if (scope !== 'readonly' && scope !== 'operator') {
      throw new Error(`Invalid pairing session scope "${String(scope)}".`);
    }
    this.pruneExpired(nowMs);
    while (this.pending.size >= this.maxPending) {
      const oldestKey = this.pending.keys().next().value;
      if (oldestKey === undefined) break;
      this.pending.delete(oldestKey);
    }

    const pairToken = crypto.randomBytes(32).toString('base64url');
    const expiresAtMs = nowMs + this.ttlSeconds * 1000;
    this.pending.set(pairToken, {
      token: pairToken,
      scope,
      expiresAtMs
    });

    return {
      pairToken,
      expiresAt: new Date(expiresAtMs).toISOString(),
      ttlSeconds: this.ttlSeconds,
      scope
    };
  }

  redeem(providedToken: string, nowMs: number = Date.now()): RedeemedPairingToken | null {
    if (typeof providedToken !== 'string' || !providedToken) {
      return null;
    }
    this.pruneExpired(nowMs);

    let matchedKey: string | null = null;
    let matchedScope: SessionScope | null = null;

    for (const [key, entry] of this.pending.entries()) {
      if (constantTimeTokenMatch(providedToken, entry.token)) {
        matchedKey = key;
        matchedScope = entry.scope;
      }
    }

    if (matchedKey === null || matchedScope === null) {
      return null;
    }

    // Single-use burn immediately on match
    this.pending.delete(matchedKey);
    return { scope: matchedScope };
  }

  size(nowMs: number = Date.now()): number {
    this.pruneExpired(nowMs);
    return this.pending.size;
  }
}
