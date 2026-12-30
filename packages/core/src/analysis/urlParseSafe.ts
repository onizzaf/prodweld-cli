/**
 * Pure, zero-Node-dependency URL and HTTP(S) origin parsers.
 * Safe for Node CLI, browser bundles, and Cloudflare Workers (explicit P7 allowlist).
 */

export function parseUrlSafe(raw: string, base?: string): URL | null {
  try {
    return base !== undefined ? new URL(raw, base) : new URL(raw);
  } catch {
    return null;
  }
}

export function parseOriginSafe(raw: string, base?: string): string | null {
  const parsed = parseUrlSafe(raw, base);
  if (!parsed) return null;
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
  return parsed.origin.toLowerCase();
}

export function getOrRunOriginProbe<T>(
  cache: Map<string, Promise<unknown>> | undefined,
  key: string,
  loader: () => Promise<T>
): Promise<T> {
  if (!cache) return loader();
  const existing = cache.get(key);
  if (existing) return existing as Promise<T>;
  const pending = Promise.resolve().then(loader);
  cache.set(key, pending);
  return pending;
}
