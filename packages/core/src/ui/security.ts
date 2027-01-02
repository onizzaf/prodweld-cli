import crypto from 'node:crypto';
import type http from 'node:http';
import {
  DashboardHttpError,
  type ActiveSessionSummary,
  type SessionScope
} from './contract.js';

export const SESSION_COOKIE_NAME = 'pw_ui_sid';
export const MAX_ACTIVE_SESSIONS = 8;
export const DEFAULT_MAX_JSON_BYTES = 32_768;

const LOOPBACK_REMOTE_ADDRS = new Set<string>(['127.0.0.1', '::ffff:127.0.0.1', '::1']);

export const STRICT_CSP =
  "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; font-src 'self'; connect-src 'self'; frame-src 'self' http://127.0.0.1:4179 http://localhost:4179; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'";

export interface DashboardSession {
  sessionId: string;
  publicId: string;
  csrfToken: string;
  createdAt: string;
  scope: SessionScope;
  label: string;
}

export interface CreateSessionOptions {
  scope?: SessionScope;
  label?: string;
}

export function generateLaunchToken(): string {
  return crypto.randomBytes(32).toString('base64url');
}

export function constantTimeTokenMatch(provided: string, expected: string): boolean {
  if (typeof provided !== 'string' || typeof expected !== 'string') {
    return false;
  }
  if (!provided || !expected) {
    return false;
  }
  const providedDigest = crypto.createHash('sha256').update(provided, 'utf8').digest();
  const expectedDigest = crypto.createHash('sha256').update(expected, 'utf8').digest();
  return crypto.timingSafeEqual(providedDigest, expectedDigest);
}

function normalizeCompanionHost(companionOrigin: string | undefined): string | undefined {
  if (!companionOrigin || typeof companionOrigin !== 'string') return undefined;
  const trimmed = companionOrigin.trim();
  if (!trimmed) return undefined;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' || !parsed.hostname) return undefined;
    return parsed.host.toLowerCase().replace(/:443$/, '');
  } catch {
    return undefined;
  }
}

function normalizeCompanionOriginExact(companionOrigin: string | undefined): string | undefined {
  if (!companionOrigin || typeof companionOrigin !== 'string') return undefined;
  const trimmed = companionOrigin.trim();
  if (!trimmed) return undefined;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:' || !parsed.hostname) return undefined;
    return parsed.origin.toLowerCase().replace(/:443$/, '');
  } catch {
    return undefined;
  }
}

export function assertLocalHostHeader(
  req: http.IncomingMessage,
  boundPort: number,
  companionOrigin?: string
): void {
  const expected = `127.0.0.1:${boundPort}`;
  const rawHost = req.headers.host;
  if (typeof rawHost !== 'string') {
    throw new DashboardHttpError(403, `Forbidden Host header. Expected ${expected}.`);
  }
  if (rawHost === expected) {
    return;
  }
  const allowedCompanionHost = normalizeCompanionHost(companionOrigin);
  if (allowedCompanionHost) {
    const normalizedIncoming = rawHost.trim().toLowerCase().replace(/:443$/, '');
    if (normalizedIncoming === allowedCompanionHost) {
      return;
    }
  }
  throw new DashboardHttpError(403, `Forbidden Host header. Expected ${expected}.`);
}

export function assertOriginAndFetchMetadata(
  req: http.IncomingMessage,
  boundPort: number,
  isMutating: boolean,
  isApiRoute = true,
  companionOrigin?: string,
  isLaunchTokenExchange = false
): void {
  const rawFetchSite = req.headers['sec-fetch-site'];
  const fetchSite = typeof rawFetchSite === 'string' ? rawFetchSite.trim().toLowerCase() : undefined;

  if (fetchSite !== undefined) {
    if (isApiRoute) {
      if (fetchSite !== 'same-origin') {
        throw new DashboardHttpError(403, 'Cross-site API requests are forbidden.');
      }
    } else if (fetchSite !== 'same-origin' && fetchSite !== 'none') {
      const rawFetchMode = req.headers['sec-fetch-mode'];
      const fetchMode = typeof rawFetchMode === 'string' ? rawFetchMode.trim().toLowerCase() : undefined;
      const rawFetchDest = req.headers['sec-fetch-dest'];
      const fetchDest = typeof rawFetchDest === 'string' ? rawFetchDest.trim().toLowerCase() : undefined;
      const isTopLevelDocumentNav =
        !isMutating &&
        !isLaunchTokenExchange &&
        fetchMode === 'navigate' &&
        fetchDest === 'document';
      if (!isTopLevelDocumentNav) {
        throw new DashboardHttpError(403, 'Cross-site navigation requests are forbidden.');
      }
    }
  }

  const expectedOrigin = `http://127.0.0.1:${boundPort}`;
  const rawOrigin = req.headers.origin;
  if (isMutating || rawOrigin !== undefined) {
    if (typeof rawOrigin !== 'string') {
      throw new DashboardHttpError(403, `Invalid Origin header. Expected ${expectedOrigin}.`);
    }
    if (rawOrigin === expectedOrigin) {
      return;
    }
    const allowedCompanionOrigin = normalizeCompanionOriginExact(companionOrigin);
    if (allowedCompanionOrigin && rawOrigin === allowedCompanionOrigin) {
      return;
    }
    throw new DashboardHttpError(403, `Invalid Origin header. Expected ${expectedOrigin}.`);
  }
}

export function isForwardedHttpsFromLoopback(req: http.IncomingMessage): boolean {
  const remoteAddress = req.socket?.remoteAddress?.trim().toLowerCase() ?? '';
  if (!LOOPBACK_REMOTE_ADDRS.has(remoteAddress)) {
    return false;
  }
  const rawProto = req.headers['x-forwarded-proto'];
  const headerStr = Array.isArray(rawProto) ? rawProto[0] : rawProto;
  if (typeof headerStr !== 'string') {
    return false;
  }
  const firstToken = headerStr.split(',')[0]?.trim().toLowerCase() ?? '';
  return firstToken === 'https';
}

export function assertOperatorScope(session: DashboardSession): void {
  if (session.scope !== 'operator') {
    throw new DashboardHttpError(
      403,
      'Read-only companion session cannot perform mutating actions.'
    );
  }
}

export function formatHttpOnlySessionCookie(sessionId: string, isSecure: boolean): string {
  const secureFlag = isSecure ? '; Secure' : '';
  return `${SESSION_COOKIE_NAME}=${sessionId}; Path=/; HttpOnly; SameSite=Strict${secureFlag}`;
}

export function formatClearSessionCookie(): string {
  return `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0`;
}

export function parseCookies(headerValue: string | string[] | undefined): Record<string, string> {
  const result: Record<string, string> = {};
  if (!headerValue) return result;
  const combined = Array.isArray(headerValue) ? headerValue.join('; ') : headerValue;
  for (const part of combined.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = part.slice(0, eqIdx).trim();
    const rawVal = part.slice(eqIdx + 1).trim();
    if (!key) continue;
    try {
      result[key] = decodeURIComponent(rawVal);
    } catch {
      result[key] = rawVal;
    }
  }
  return result;
}

export class SessionStore {
  private readonly sessions = new Map<string, DashboardSession>();
  private readonly maxSessions: number;

  constructor(maxSessions: number = MAX_ACTIVE_SESSIONS) {
    this.maxSessions = Math.max(1, maxSessions);
  }

  private evictOldestOfScope(scope: SessionScope): boolean {
    for (const [id, session] of this.sessions.entries()) {
      if (session.scope === scope) {
        this.sessions.delete(id);
        return true;
      }
    }
    return false;
  }

  private countByScope(scope: SessionScope): number {
    let count = 0;
    for (const session of this.sessions.values()) {
      if (session.scope === scope) count += 1;
    }
    return count;
  }

  create(opts: CreateSessionOptions = {}): DashboardSession {
    const scope: SessionScope = opts.scope ?? 'operator';
    // Enforce per-scope caps so companion pairing redemptions can never evict desktop operator sessions.
    while (this.countByScope(scope) >= this.maxSessions) {
      if (!this.evictOldestOfScope(scope)) break;
    }
    const label =
      typeof opts.label === 'string' && opts.label.trim().length > 0
        ? opts.label.trim()
        : scope === 'operator'
          ? 'Desktop Operator'
          : 'Paired Companion';
    const session: DashboardSession = {
      sessionId: crypto.randomBytes(24).toString('base64url'),
      publicId: crypto.randomUUID(),
      csrfToken: crypto.randomBytes(24).toString('base64url'),
      createdAt: new Date().toISOString(),
      scope,
      label
    };
    this.sessions.set(session.sessionId, session);
    return session;
  }

  list(currentSessionId?: string): ActiveSessionSummary[] {
    return Array.from(this.sessions.values()).map((session) => ({
      publicId: session.publicId,
      scope: session.scope,
      label: session.label,
      createdAt: session.createdAt,
      current: currentSessionId !== undefined && session.sessionId === currentSessionId
    }));
  }

  revokeByPublicId(publicId: string): boolean {
    if (!publicId || typeof publicId !== 'string') return false;
    for (const [id, session] of this.sessions.entries()) {
      if (session.publicId === publicId) {
        return this.sessions.delete(id);
      }
    }
    return false;
  }

  revoke(sessionId: string): boolean {
    if (!sessionId || typeof sessionId !== 'string') return false;
    return this.sessions.delete(sessionId);
  }

  revokeAll(exceptSessionId?: string): number {
    let revoked = 0;
    for (const id of Array.from(this.sessions.keys())) {
      if (exceptSessionId !== undefined && id === exceptSessionId) continue;
      if (this.sessions.delete(id)) {
        revoked += 1;
      }
    }
    return revoked;
  }

  get(sessionId: string | undefined): DashboardSession | undefined {
    if (!sessionId || typeof sessionId !== 'string') return undefined;
    return this.sessions.get(sessionId);
  }

  getFromRequest(req: http.IncomingMessage): DashboardSession | undefined {
    const cookies = parseCookies(req.headers.cookie);
    return this.get(cookies[SESSION_COOKIE_NAME]);
  }

  assertCsrf(req: http.IncomingMessage, session: DashboardSession): void {
    const headerVal = req.headers['x-prodweld-csrf'];
    const provided = typeof headerVal === 'string' ? headerVal : '';
    if (!constantTimeTokenMatch(provided, session.csrfToken)) {
      throw new DashboardHttpError(403, 'Invalid or missing CSRF token.');
    }
  }

  delete(sessionId: string | undefined): boolean {
    if (!sessionId) return false;
    return this.sessions.delete(sessionId);
  }

  size(): number {
    return this.sessions.size;
  }
}

export class SlidingWindowRateLimiter {
  private readonly maxAttempts: number;
  private readonly windowMs: number;
  private readonly hits = new Map<string, number[]>();

  constructor(maxAttempts: number, windowMs: number) {
    this.maxAttempts = Math.max(1, maxAttempts);
    this.windowMs = Math.max(1000, windowMs);
  }

  check(key: string, nowMs: number = Date.now()): void {
    const cutoff = nowMs - this.windowMs;
    const recent = (this.hits.get(key) ?? []).filter((ts) => ts > cutoff);
    if (recent.length >= this.maxAttempts) {
      const oldest = recent[0] ?? nowMs;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + this.windowMs - nowMs) / 1000));
      this.hits.set(key, recent);
      throw new DashboardHttpError(
        429,
        `Too many requests. Retry in ${retryAfterSec}s.`,
        retryAfterSec
      );
    }
    recent.push(nowMs);
    this.hits.set(key, recent);
  }

  reset(key: string): void {
    this.hits.delete(key);
  }
}

export function rateLimit(
  limiter: SlidingWindowRateLimiter,
  key: string,
  nowMs: number = Date.now()
): void {
  limiter.check(key, nowMs);
}

export async function readJsonBodyWithinLimit<T = Record<string, unknown>>(
  req: http.IncomingMessage,
  maxBytes: number = DEFAULT_MAX_JSON_BYTES
): Promise<T> {
  const chunks: Buffer[] = [];
  let totalBytes = 0;

  await new Promise<void>((resolve, reject) => {
    let settled = false;
    const fail = (err: Error): void => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    req.on('data', (chunk: Buffer | string) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
      totalBytes += buf.byteLength;
      if (totalBytes > maxBytes) {
        req.resume();
        fail(new DashboardHttpError(413, `Request payload exceeds limit of ${maxBytes} bytes.`));
        return;
      }
      chunks.push(buf);
    });

    req.on('end', () => {
      if (settled) return;
      settled = true;
      resolve();
    });

    req.on('error', (err) => {
      fail(new DashboardHttpError(400, `Failed to read request body: ${err.message}`));
    });
  });

  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) {
    return {} as T;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new DashboardHttpError(400, 'Request body must be valid JSON.');
  }

  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new DashboardHttpError(400, 'Request body must be a JSON object.');
  }

  return parsed as T;
}

export function buildSecurityHeaders(extra?: Record<string, string>): Record<string, string> {
  return {
    'Content-Security-Policy': STRICT_CSP,
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Cross-Origin-Resource-Policy': 'same-origin',
    'Cache-Control': 'no-store',
    ...(extra ?? {})
  };
}
