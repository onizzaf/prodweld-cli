export const CISA_KEV_FEED_URL =
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

const DEFAULT_TIMEOUT_MS = 8_000;
const DEFAULT_WINDOW_DAYS = 90;
const CWE_ID_RE = /^CWE-\d+$/i;
const SECURITY_RELEASE_RE =
  /\b(?:security|cve-\d{4}-\d+|ghsa-[a-z0-9-]+|vulnerabilit(?:y|ies)|xss|csrf|ssrf|injection|rce|auth(?:entication|orization)?\s+bypass|prototype\s+pollution|dos)\b/i;

export interface CweTrendCluster {
  cweId: string;
  count: number;
  sampleIds: string[];
  lastSeenAt: string;
}

export interface FrameworkSecurityRelease {
  framework: string;
  repo: string;
  tagName: string;
  publishedAt: string;
  url: string;
  summary: string;
}

export interface ArcBeaconSummary {
  available: boolean;
  windowDays?: number;
  fetchedAt?: string;
  topCwes: CweTrendCluster[];
  recentReleases: FrameworkSecurityRelease[];
  unavailableReason?: string;
}

export interface CweInputItem {
  id: string;
  cweId?: string;
  cweIds?: readonly string[];
  publishedAt: string;
}

export interface TrackedFrameworkRepo {
  framework: string;
  repo: string;
}

export const DEFAULT_TRACKED_FRAMEWORK_REPOS: readonly TrackedFrameworkRepo[] = [
  { framework: 'nextjs', repo: 'vercel/next.js' },
  { framework: 'hono', repo: 'honojs/hono' },
  { framework: 'vite', repo: 'vitejs/vite' },
  { framework: 'electron', repo: 'electron/electron' }
];

export interface FetchArcBeaconOptions {
  online?: boolean;
  fetchFn?: typeof fetch;
  now?: () => string;
  timeoutMs?: number;
  windowDays?: number;
  repos?: readonly TrackedFrameworkRepo[];
  kevFeedUrl?: string;
}

function toTimestampMs(value: string): number | null {
  const ms = Date.parse(value);
  return Number.isNaN(ms) ? null : ms;
}

function truncateSummary(text: string, maxLen = 180): string {
  const cleaned = text.replace(/\s+/g, ' ').trim();
  if (cleaned.length <= maxLen) return cleaned;
  return `${cleaned.slice(0, maxLen - 3).trim()}...`;
}

export function clusterCweTrends(
  items: readonly CweInputItem[],
  windowDays = DEFAULT_WINDOW_DAYS,
  now: () => string = () => new Date().toISOString()
): CweTrendCluster[] {
  const nowMs = toTimestampMs(now()) ?? Date.now();
  const safeWindowDays = Number.isFinite(windowDays) && windowDays > 0 ? windowDays : DEFAULT_WINDOW_DAYS;
  const cutoffMs = nowMs - safeWindowDays * 86_400_000;

  const buckets = new Map<
    string,
    { count: number; sampleIds: Set<string>; lastSeenMs: number; lastSeenAt: string }
  >();

  for (const item of items) {
    const publishedMs = toTimestampMs(item.publishedAt);
    if (publishedMs === null || publishedMs < cutoffMs || publishedMs > nowMs + 86_400_000) {
      continue;
    }

    const rawCwes: string[] = [];
    if (item.cweId) rawCwes.push(item.cweId);
    if (Array.isArray(item.cweIds)) rawCwes.push(...item.cweIds);

    const uniqueCwes = new Set<string>();
    for (const raw of rawCwes) {
      const normalized = raw.trim().toUpperCase();
      if (CWE_ID_RE.test(normalized)) {
        uniqueCwes.add(normalized);
      }
    }

    for (const cweId of uniqueCwes) {
      let bucket = buckets.get(cweId);
      if (!bucket) {
        bucket = {
          count: 0,
          sampleIds: new Set<string>(),
          lastSeenMs: publishedMs,
          lastSeenAt: item.publishedAt
        };
        buckets.set(cweId, bucket);
      }
      bucket.count += 1;
      if (bucket.sampleIds.size < 5 && item.id.trim().length > 0) {
        bucket.sampleIds.add(item.id.trim());
      }
      if (publishedMs > bucket.lastSeenMs) {
        bucket.lastSeenMs = publishedMs;
        bucket.lastSeenAt = item.publishedAt;
      }
    }
  }

  return [...buckets.entries()]
    .map(([cweId, data]) => ({
      cweId,
      count: data.count,
      sampleIds: [...data.sampleIds],
      lastSeenAt: data.lastSeenAt
    }))
    .sort((a, b) => {
      if (b.count !== a.count) return b.count - a.count;
      const timeDiff = (toTimestampMs(b.lastSeenAt) ?? 0) - (toTimestampMs(a.lastSeenAt) ?? 0);
      if (timeDiff !== 0) return timeDiff;
      return a.cweId.localeCompare(b.cweId);
    });
}

function parseKevItemsForClustering(json: unknown): CweInputItem[] {
  if (!json || typeof json !== 'object' || Array.isArray(json)) return [];
  const vulns = (json as Record<string, unknown>).vulnerabilities;
  if (!Array.isArray(vulns)) return [];

  const items: CweInputItem[] = [];
  for (const entry of vulns) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
    const rec = entry as Record<string, unknown>;
    const id = typeof rec.cveID === 'string' ? rec.cveID.trim() : '';
    const publishedAt = typeof rec.dateAdded === 'string' ? rec.dateAdded.trim() : '';
    const cwes = Array.isArray(rec.cwes)
      ? rec.cwes.filter((c): c is string => typeof c === 'string')
      : [];
    if (id && publishedAt && cwes.length > 0) {
      items.push({ id, cweIds: cwes, publishedAt });
    }
  }
  return items;
}

function parseFrameworkReleases(
  framework: string,
  repo: string,
  json: unknown,
  cutoffMs: number
): FrameworkSecurityRelease[] {
  if (!Array.isArray(json)) return [];
  const releases: FrameworkSecurityRelease[] = [];

  for (const entry of json) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
    const rec = entry as Record<string, unknown>;
    if (rec.draft === true) continue;
    const tagName = typeof rec.tag_name === 'string' ? rec.tag_name.trim() : '';
    const publishedAt = typeof rec.published_at === 'string' ? rec.published_at.trim() : '';
    const url = typeof rec.html_url === 'string' ? rec.html_url.trim() : '';
    const name = typeof rec.name === 'string' ? rec.name : '';
    const body = typeof rec.body === 'string' ? rec.body : '';

    if (!tagName || !publishedAt) continue;
    const pubMs = toTimestampMs(publishedAt);
    if (pubMs === null || pubMs < cutoffMs) continue;

    const combined = `${name}\n${body}`;
    if (!SECURITY_RELEASE_RE.test(combined)) continue;

    releases.push({
      framework,
      repo,
      tagName,
      publishedAt,
      url,
      summary: truncateSummary(name || body || `${framework} security release ${tagName}`)
    });
  }

  return releases;
}

export async function fetchArcBeaconSummary(
  opts: FetchArcBeaconOptions = {}
): Promise<ArcBeaconSummary> {
  const windowDays = opts.windowDays ?? DEFAULT_WINDOW_DAYS;
  if (opts.online !== true) {
    return {
      available: false,
      windowDays,
      topCwes: [],
      recentReleases: []
    };
  }

  const fetchFn = opts.fetchFn ?? fetch;
  const now = opts.now ?? (() => new Date().toISOString());
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const repos = opts.repos ?? DEFAULT_TRACKED_FRAMEWORK_REPOS;
  const kevFeedUrl = opts.kevFeedUrl ?? CISA_KEV_FEED_URL;
  const fetchedAt = now();
  const nowMs = toTimestampMs(fetchedAt) ?? Date.now();
  const cutoffMs = nowMs - windowDays * 86_400_000;

  let anySourceSucceeded = false;
  const errors: string[] = [];
  let topCwes: CweTrendCluster[] = [];
  const recentReleases: FrameworkSecurityRelease[] = [];

  // 1. Fetch 90-day CWE trend clustering from KEV feed
  try {
    const res = await fetchFn(kevFeedUrl, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(timeoutMs)
    });
    if (res.ok) {
      const json: unknown = await res.json();
      const items = parseKevItemsForClustering(json);
      topCwes = clusterCweTrends(items, windowDays, () => fetchedAt).slice(0, 10);
      anySourceSucceeded = true;
    } else {
      errors.push(`KEV feed returned HTTP ${res.status}`);
    }
  } catch (err) {
    errors.push(`KEV feed failed: ${err instanceof Error ? err.message : String(err)}`);
  }

  // 2. Watch public framework security releases
  for (const target of repos) {
    try {
      const url = `https://api.github.com/repos/${target.repo}/releases?per_page=5`;
      const res = await fetchFn(url, {
        method: 'GET',
        headers: {
          Accept: 'application/vnd.github+json',
          'User-Agent': 'prodweld-arc-beacon'
        },
        signal: AbortSignal.timeout(timeoutMs)
      });
      if (res.ok) {
        const json: unknown = await res.json();
        recentReleases.push(...parseFrameworkReleases(target.framework, target.repo, json, cutoffMs));
        anySourceSucceeded = true;
      } else {
        errors.push(`${target.repo} releases returned HTTP ${res.status}`);
      }
    } catch (err) {
      errors.push(`${target.repo} releases failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  recentReleases.sort((a, b) => {
    const diff = (toTimestampMs(b.publishedAt) ?? 0) - (toTimestampMs(a.publishedAt) ?? 0);
    if (diff !== 0) return diff;
    return a.framework.localeCompare(b.framework);
  });

  if (!anySourceSucceeded) {
    return {
      available: false,
      windowDays,
      fetchedAt,
      topCwes: [],
      recentReleases: [],
      unavailableReason: errors.join('; ') || 'All ArcBeacon feeds unavailable'
    };
  }

  return {
    available: true,
    windowDays,
    fetchedAt,
    topCwes,
    recentReleases
  };
}
