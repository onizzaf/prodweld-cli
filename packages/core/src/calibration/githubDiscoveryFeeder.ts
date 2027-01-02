import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const ALLOWED_DISCOVERY_SPDX = new Set([
  'MIT',
  'Apache-2.0',
  'BSD-2-Clause',
  'BSD-3-Clause',
  'ISC'
]);

const ALLOWED_DISCOVERY_SPDX_UPPER = new Map(
  [...ALLOWED_DISCOVERY_SPDX].map((lic) => [lic.toUpperCase(), lic])
);

export const MIN_DISCOVERY_STARS = 50;
export const MAX_DISCOVERY_AGE_DAYS = 365;
export const MAX_GITHUB_DISCOVERY_PER_RUN = 12;

export interface GitHubStackBucketSpec {
  id: string;
  category: string;
  query: string;
}

/**
 * Balanced stack buckets spanning ProdWeld's full supported lane:
 * JS/TS web apps, Python web APIs, Svelte, Astro, Vue, Edge/Workers, IaC, and Schema/GraphQL.
 */
export const SUPPORTED_LANE_DISCOVERY_BUCKETS: readonly GitHubStackBucketSpec[] = [
  {
    id: 'nextjs-ts',
    category: 'nextjs-stripe-saas',
    query: 'language:TypeScript topic:nextjs stars:>=50 archived:false fork:false'
  },
  {
    id: 'python-api',
    category: 'python-fastapi-backend',
    query: 'language:Python topic:fastapi stars:>=50 archived:false fork:false'
  },
  {
    id: 'sveltekit',
    category: 'sveltekit-app',
    query: 'language:Svelte topic:sveltekit stars:>=50 archived:false fork:false'
  },
  {
    id: 'astro',
    category: 'astro-web-app',
    query: 'language:Astro topic:astro stars:>=50 archived:false fork:false'
  },
  {
    id: 'vue-nuxt',
    category: 'vue-nuxt-app',
    query: 'language:Vue topic:nuxt stars:>=50 archived:false fork:false'
  },
  {
    id: 'workers-hono',
    category: 'workers-hono-drizzle',
    query: 'topic:cloudflare-workers stars:>=50 archived:false fork:false'
  },
  {
    id: 'terraform-iac',
    category: 'terraform-iac',
    query: 'language:HCL topic:terraform stars:>=50 archived:false fork:false'
  },
  {
    id: 'prisma-graphql',
    category: 'graphql-trpc-api',
    query: 'topic:prisma topic:graphql stars:>=50 archived:false fork:false'
  }
];

export interface GitHubSearchRepoItem {
  full_name?: string;
  stargazers_count?: number;
  pushed_at?: string;
  archived?: boolean;
  disabled?: boolean;
  fork?: boolean;
  language?: string | null;
  license?: { spdx_id?: string | null } | null;
  html_url?: string;
}

export interface DiscoveryRosterCandidate {
  repoSlug: string;
  category: string;
  spdxLicense: string;
  source: string;
  stars?: number;
  pushedAt?: string;
  language?: string | null;
}

export type GitHubSearchFetcher = (
  query: string,
  perPage: number
) => Promise<{ ok: boolean; status: number; items: GitHubSearchRepoItem[]; error?: string }>;

export interface GitHubDiscoveryOptions {
  prodweldDir?: string;
  evoLabDir?: string;
  maxRepos?: number;
  minStars?: number;
  maxAgeDays?: number;
  now?: Date;
  blindSlugs?: ReadonlySet<string>;
  quarantinedSlugs?: ReadonlySet<string>;
  excludeSlugs?: ReadonlySet<string>;
  buckets?: readonly GitHubStackBucketSpec[];
  fetcher?: GitHubSearchFetcher;
}

export interface GitHubDiscoveryResult {
  candidates: DiscoveryRosterCandidate[];
  warnings: string[];
  rejected: {
    invalidSlug: number;
    archivedOrFork: number;
    lowStars: number;
    stalePush: number;
    license: number;
    blind: number;
    quarantined: number;
    duplicate: number;
  };
  stackCounts: Record<string, number>;
}

const VALID_REPO_SLUG_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;

export function loadHeldOutBlindSlugs(prodweldDir: string): Set<string> {
  const blindSlugs = new Set<string>();
  const manifestPath = path.join(path.resolve(prodweldDir), 'calibration', 'manifests', 'weldbench-v2-manifest.json');
  if (!fs.existsSync(manifestPath)) return blindSlugs;
  try {
    const parsed = JSON.parse(fs.readFileSync(manifestPath, 'utf8')) as {
      entries?: Array<{ repoSlug?: string; repo?: string; split?: string; manifestSplit?: string }>;
      repos?: Array<{ repoSlug?: string; repo?: string; split?: string; manifestSplit?: string }>;
      targets?: Array<{ repoSlug?: string; repo?: string; split?: string; manifestSplit?: string }>;
    };
    const list = Array.isArray(parsed.entries)
      ? parsed.entries
      : Array.isArray(parsed.repos)
        ? parsed.repos
        : Array.isArray(parsed.targets)
          ? parsed.targets
          : [];
    for (const entry of list) {
      const slug = entry?.repoSlug ?? entry?.repo;
      const split = entry?.split ?? entry?.manifestSplit ?? '';
      if (slug && /blind/i.test(String(split))) {
        blindSlugs.add(slug.trim().toLowerCase());
      }
    }
  } catch {
    // ignore unreadable manifest
  }
  return blindSlugs;
}

export function loadQuarantinedSlugsFromEvoLab(evoLabDir?: string): Set<string> {
  const quarantined = new Set<string>();
  const resolvedBase =
    evoLabDir && evoLabDir.trim()
      ? path.resolve(evoLabDir)
      : process.env.PRODWELD_EVO_LAB_DIR?.trim()
        ? path.resolve(process.env.PRODWELD_EVO_LAB_DIR.trim())
        : '';

  if (!resolvedBase || !fs.existsSync(resolvedBase)) return quarantined;

  const qFiles: string[] = [path.join(resolvedBase, 'dna', 'QUARANTINED_REPOS.json')];
  const hubsRoot = path.join(resolvedBase, 'hubs');
  if (fs.existsSync(hubsRoot)) {
    try {
      for (const ent of fs.readdirSync(hubsRoot, { withFileTypes: true })) {
        if (ent.isDirectory()) {
          qFiles.push(path.join(hubsRoot, ent.name, 'dna', 'QUARANTINED_REPOS.json'));
        }
      }
    } catch {
      // ignore unreadable hubs dir
    }
  }

  for (const qFile of qFiles) {
    if (!fs.existsSync(qFile)) continue;
    try {
      const parsed = JSON.parse(fs.readFileSync(qFile, 'utf8')) as {
        quarantined?: Array<{ repoSlug?: string }>;
      };
      for (const item of parsed.quarantined ?? []) {
        if (item?.repoSlug) {
          quarantined.add(item.repoSlug.trim().toLowerCase());
        }
      }
    } catch {
      // ignore malformed quarantine file
    }
  }
  return quarantined;
}

function buildPushedCutoffIso(now: Date, maxAgeDays: number): string {
  const cutoff = new Date(now.getTime() - maxAgeDays * 24 * 60 * 60 * 1000);
  return cutoff.toISOString().slice(0, 10);
}

export async function defaultGitHubSearchFetcher(
  query: string,
  perPage: number
): Promise<{ ok: boolean; status: number; items: GitHubSearchRepoItem[]; error?: string }> {
  const url = `https://api.github.com/search/repositories?q=${encodeURIComponent(query)}&sort=updated&order=desc&per_page=${Math.min(30, Math.max(1, perPage))}`;
  const headers: Record<string, string> = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'ProdWeld-Discovery-Feeder/1.0',
    'X-GitHub-Api-Version': '2022-11-28'
  };
  const token = (process.env.GITHUB_TOKEN ?? process.env.GH_TOKEN ?? '').trim();
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  try {
    const res = await fetch(url, {
      method: 'GET',
      headers,
      signal: AbortSignal.timeout(12_000)
    });
    if (!res.ok) {
      return { ok: false, status: res.status, items: [], error: `GitHub Search API HTTP ${res.status}` };
    }
    const data = (await res.json()) as { items?: GitHubSearchRepoItem[] };
    return { ok: true, status: res.status, items: Array.isArray(data.items) ? data.items : [] };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      items: [],
      error: err instanceof Error ? err.message : String(err)
    };
  }
}

/**
 * Discovers fresh, permissive-SPDX, active, >=50-star repositories balanced across
 * ProdWeld's supported-lane stacks, capped at max 12 repos/run and strictly excluding
 * all held-out-blind and quarantined repositories.
 */
export async function discoverBalancedGitHubCandidates(
  options: GitHubDiscoveryOptions = {}
): Promise<GitHubDiscoveryResult> {
  const now = options.now ?? new Date();
  const nowMs = now.getTime();
  const rawMaxRepos =
    typeof options.maxRepos === 'number' && Number.isFinite(options.maxRepos)
      ? Math.floor(options.maxRepos)
      : MAX_GITHUB_DISCOVERY_PER_RUN;
  const rawMinStars =
    typeof options.minStars === 'number' && Number.isFinite(options.minStars)
      ? Math.floor(options.minStars)
      : MIN_DISCOVERY_STARS;
  const rawMaxAgeDays =
    typeof options.maxAgeDays === 'number' && Number.isFinite(options.maxAgeDays)
      ? Math.floor(options.maxAgeDays)
      : MAX_DISCOVERY_AGE_DAYS;
  const maxRepos = Math.min(MAX_GITHUB_DISCOVERY_PER_RUN, Math.max(1, rawMaxRepos));
  const minStars = Math.max(MIN_DISCOVERY_STARS, rawMinStars);
  const maxAgeDays = Math.min(MAX_DISCOVERY_AGE_DAYS, Math.max(1, rawMaxAgeDays));
  const maxAgeMs = maxAgeDays * 24 * 60 * 60 * 1000;
  const pushedSince = buildPushedCutoffIso(now, maxAgeDays);

  const prodweldDir = options.prodweldDir ? path.resolve(options.prodweldDir) : process.cwd();
  const blindSet = new Set<string>([
    ...loadHeldOutBlindSlugs(prodweldDir),
    ...Array.from(options.blindSlugs ?? []).map((s) => s.trim().toLowerCase())
  ]);
  const quarantinedSet = new Set<string>([
    ...(options.quarantinedSlugs
      ? Array.from(options.quarantinedSlugs).map((s) => s.trim().toLowerCase())
      : loadQuarantinedSlugsFromEvoLab(options.evoLabDir))
  ]);
  const excludedSet = new Set<string>(
    Array.from(options.excludeSlugs ?? []).map((s) => s.trim().toLowerCase())
  );

  const buckets = options.buckets && options.buckets.length > 0 ? options.buckets : SUPPORTED_LANE_DISCOVERY_BUCKETS;
  const fetcher = options.fetcher ?? defaultGitHubSearchFetcher;
  const warnings: string[] = [];
  const rejected = {
    invalidSlug: 0,
    archivedOrFork: 0,
    lowStars: 0,
    stalePush: 0,
    license: 0,
    blind: 0,
    quarantined: 0,
    duplicate: 0
  };

  const bucketQueues = new Map<string, DiscoveryRosterCandidate[]>();
  const seenAcrossBuckets = new Set<string>();

  for (const bucket of buckets) {
    const fullQuery = `${bucket.query} pushed:>${pushedSince}`;
    const res = await fetcher(fullQuery, 8);
    if (!res.ok) {
      warnings.push(`GitHub discovery bucket "${bucket.id}" skipped (${res.error ?? `HTTP ${res.status}`}).`);
      continue;
    }

    const validForBucket: DiscoveryRosterCandidate[] = [];
    for (const item of res.items) {
      const repoSlug = String(item?.full_name ?? '').trim();
      if (!VALID_REPO_SLUG_RE.test(repoSlug)) {
        rejected.invalidSlug += 1;
        continue;
      }
      const lowerSlug = repoSlug.toLowerCase();

      if (item.archived || item.disabled || item.fork) {
        rejected.archivedOrFork += 1;
        continue;
      }

      const stars = Number(item.stargazers_count ?? 0);
      if (!Number.isFinite(stars) || stars < minStars) {
        rejected.lowStars += 1;
        continue;
      }

      const pushedMs = item.pushed_at ? Date.parse(item.pushed_at) : NaN;
      if (!Number.isFinite(pushedMs) || nowMs - pushedMs >= maxAgeMs || pushedMs > nowMs + 24 * 60 * 60 * 1000) {
        rejected.stalePush += 1;
        continue;
      }

      const rawSpdx = String(item.license?.spdx_id ?? '').trim().toUpperCase();
      const canonicalSpdx = ALLOWED_DISCOVERY_SPDX_UPPER.get(rawSpdx);
      if (!canonicalSpdx) {
        rejected.license += 1;
        continue;
      }

      if (blindSet.has(lowerSlug)) {
        rejected.blind += 1;
        continue;
      }
      if (quarantinedSet.has(lowerSlug)) {
        rejected.quarantined += 1;
        continue;
      }
      if (excludedSet.has(lowerSlug) || seenAcrossBuckets.has(lowerSlug)) {
        rejected.duplicate += 1;
        continue;
      }

      seenAcrossBuckets.add(lowerSlug);
      validForBucket.push({
        repoSlug,
        category: bucket.category,
        spdxLicense: canonicalSpdx,
        source: `github-discovery:${bucket.id}`,
        stars,
        pushedAt: item.pushed_at,
        language: item.language ?? null
      });
    }

    if (validForBucket.length > 0) {
      bucketQueues.set(bucket.id, validForBucket);
    }
  }

  // Round-robin across stack buckets for balanced multi-stack coverage up to maxRepos (hard cap 12)
  const candidates: DiscoveryRosterCandidate[] = [];
  const stackCounts: Record<string, number> = {};
  const activeBucketIds = [...bucketQueues.keys()];
  let cursor = 0;

  while (candidates.length < maxRepos && activeBucketIds.length > 0) {
    const idx = cursor % activeBucketIds.length;
    const bId = activeBucketIds[idx];
    if (!bId) break;
    const queue = bucketQueues.get(bId);
    if (!queue || queue.length === 0) {
      activeBucketIds.splice(idx, 1);
      continue;
    }
    const next = queue.shift()!;
    candidates.push(next);
    stackCounts[next.category] = (stackCounts[next.category] ?? 0) + 1;
    cursor += 1;
  }

  return { candidates, warnings, rejected, stackCounts };
}

/**
 * Merges newly discovered candidates into an existing `discovery-roster-candidates.json`
 * strictly additively (preserving existing valid non-blind/non-quarantined entries,
 * deduplicating by repoSlug case-insensitively).
 */
export function mergeDiscoveryRosterCandidates(
  existingTargets: readonly DiscoveryRosterCandidate[],
  incomingTargets: readonly DiscoveryRosterCandidate[],
  {
    blindSlugs = new Set<string>(),
    quarantinedSlugs = new Set<string>(),
    allowedSpdx = ALLOWED_DISCOVERY_SPDX
  }: {
    blindSlugs?: ReadonlySet<string>;
    quarantinedSlugs?: ReadonlySet<string>;
    allowedSpdx?: ReadonlySet<string>;
  } = {}
): DiscoveryRosterCandidate[] {
  const allowedUpper = new Set([...allowedSpdx].map((l) => l.toUpperCase()));
  const seen = new Set<string>();
  const merged: DiscoveryRosterCandidate[] = [];

  for (const list of [existingTargets, incomingTargets]) {
    for (const item of list) {
      const repoSlug = String(item?.repoSlug ?? '').trim();
      if (!VALID_REPO_SLUG_RE.test(repoSlug)) continue;
      const lower = repoSlug.toLowerCase();
      if (seen.has(lower) || blindSlugs.has(lower) || quarantinedSlugs.has(lower)) continue;
      const licUpper = String(item?.spdxLicense ?? '').trim().toUpperCase();
      if (!allowedUpper.has(licUpper)) continue;
      seen.add(lower);
      merged.push(item);
    }
  }
  return merged;
}
