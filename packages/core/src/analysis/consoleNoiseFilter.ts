/**
 * Browser & Cloudflare Worker-safe (P7) runtime console noise filters.
 * Strictly narrow matchers for verified third-party anti-bot headless decoys so
 * genuine first-party console.error messages are never suppressed.
 */

export const CLOUDFLARE_TURNSTILE_DECOY_CONSOLE_RE =
  /^%c%[doOsfi]\s+font-size:\s*0;\s*color:\s*transparent;?(?:\s+(?:-?\d+(?:\.\d+)?|NaN|-?Infinity|\{\}|\[object\s+[a-zA-Z0-9_]+\]|JSHandle@\w+|null|undefined))?$/i;

function isTurnstileOriginUrl(sourceUrl: string): boolean {
  try {
    const parsed = new URL(sourceUrl);
    if (parsed.protocol !== 'https:') return false;
    const host = parsed.hostname.toLowerCase();
    return host === 'challenges.cloudflare.com' || host.endsWith('.challenges.cloudflare.com');
  } catch {
    return false;
  }
}

export function isCloudflareTurnstileDecoyConsoleError(message: string, sourceUrl?: string): boolean {
  if (!message) return false;
  if (!CLOUDFLARE_TURNSTILE_DECOY_CONSOLE_RE.test(message.trim())) return false;
  if (typeof sourceUrl === 'string' && sourceUrl.trim().length > 0) {
    return isTurnstileOriginUrl(sourceUrl.trim());
  }
  return true;
}
