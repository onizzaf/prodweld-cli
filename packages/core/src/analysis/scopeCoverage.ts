/**
 * Shared, strictly zero-node:* 4-Tier Product Scope Coverage classifier.
 * Safe for Node CLI, browser bundles, and Cloudflare Workers (explicit P7 allowlist).
 *
 * Enforces ProdWeld's Product Scope Charter honestly:
 * - Zero numeric score penalty for out-of-lane stacks.
 * - Never awards an unqualified full-stack Verified Clean badge on predominantly out-of-lane repos.
 * - Computed strictly on full unfiltered repository files[] (never --base-ref PR slices).
 */

export type ScopeCoverageTier =
  | 'FULL_IN_LANE'
  | 'HYBRID_IN_LANE_WITH_NOTE'
  | 'EDGE_URL_ONLY'
  | 'PARTIAL_STACK_OUT_OF_LANE';

export interface ScopeLanguageBreakdown {
  language: string;
  fileCount: number;
}

export interface ScopeCoverageReport {
  tier: ScopeCoverageTier;
  badgeScopeLabel:
    | 'Full-Stack Verified'
    | 'Full-Stack Verified (In-Lane)'
    | 'Source-Only Verified'
    | 'Source-Only Verified (In-Lane)'
    | 'Edge Verified'
    | 'Partial Stack · Universal Only';
  badgeEligibleByScope: boolean;
  inLaneAppFileCount: number;
  universalSchemaIacFileCount: number;
  outOfLaneAppFileCount: number;
  outOfLaneRatio: number;
  outOfLaneLanguages: ScopeLanguageBreakdown[];
  bannerTitle?: string;
  disclosureNote: string;
}

export interface ClassifyScopeCoverageInput {
  hasRepoPath: boolean;
  hasUrl?: boolean;
  hasStaticDir?: boolean;
  isCloudEdge?: boolean;
  /**
   * Whether live URL / static-build auditors actually executed (not merely whether a target was configured).
   * Defaults to `hasUrl || hasStaticDir || isCloudEdge` when omitted. A repository scan without an audited
   * live surface is never labeled "Full-Stack".
   */
  liveSurfaceAudited?: boolean;
  /** Full unfiltered repo file relative paths (never --base-ref PR slices). */
  repoFilePaths?: readonly string[];
}

const IGNORED_PATH_RE =
  /(?:^|\/)(?:node_modules|\.git|dist|out|build|coverage|\.next|\.svelte-kit|\.astro|\.nuxt|\.output|\.vercel|\.wrangler|\.turbo|\.cache|fixtures?|__tests__|__mocks__|tests?|e2e|stories|\.storybook|vendor|third_party|__generated__)\/|\.(?:test|spec|stor(?:y|ies)|generated|min|bundle)\.[a-z0-9]+$|\.d\.ts$/i;

export const IN_LANE_APP_EXT_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs|py|svelte|astro|vue|html?)$/i;
export const IN_LANE_EDGE_CONFIG_RE =
  /(?:^|\/)(?:_headers|_redirects|robots\.txt|llms\.txt|wrangler\.(?:toml|jsonc?)|vercel\.json|netlify\.toml)$/i;
export const UNIVERSAL_SCHEMA_IAC_EXT_RE = /\.(?:sql|tf|tfvars|graphql|gql|prisma)$/i;

export const OUT_OF_LANE_EXT_MAP: Readonly<Record<string, string>> = {
  '.go': 'Go',
  '.rs': 'Rust',
  '.java': 'Java',
  '.kt': 'Kotlin',
  '.kts': 'Kotlin',
  '.cs': 'C# / .NET',
  '.fs': 'F# / .NET',
  '.rb': 'Ruby',
  '.php': 'PHP',
  '.c': 'C / C++',
  '.cc': 'C / C++',
  '.cpp': 'C / C++',
  '.cxx': 'C / C++',
  '.h': 'C / C++',
  '.hpp': 'C / C++',
  '.swift': 'Swift',
  '.m': 'Objective-C',
  '.mm': 'Objective-C',
  '.scala': 'Scala',
  '.ex': 'Elixir',
  '.exs': 'Elixir',
  '.erl': 'Erlang',
  '.dart': 'Dart',
  '.zig': 'Zig'
};

function getLowerExtension(relPath: string): string {
  const base = relPath.split('/').pop() ?? relPath;
  const dotIdx = base.lastIndexOf('.');
  if (dotIdx <= 0) return '';
  return base.slice(dotIdx).toLowerCase();
}

export function classifyScopeCoverage(input: ClassifyScopeCoverageInput): ScopeCoverageReport {
  if (!input.hasRepoPath && (input.hasUrl || input.hasStaticDir || input.isCloudEdge)) {
    return {
      tier: 'EDGE_URL_ONLY',
      badgeScopeLabel: 'Edge Verified',
      badgeEligibleByScope: true,
      inLaneAppFileCount: 0,
      universalSchemaIacFileCount: 0,
      outOfLaneAppFileCount: 0,
      outOfLaneRatio: 0,
      outOfLaneLanguages: [],
      disclosureNote:
        'Live Edge / URL surface verified passively or via browser checks; repository source code was not included in this run.'
    };
  }

  let inLaneAppCount = 0;
  let inLaneEdgeConfigCount = 0;
  let universalSchemaIacCount = 0;
  let outOfLaneCount = 0;
  const langCounts = new Map<string, number>();

  for (const rawPath of input.repoFilePaths ?? []) {
    const norm = rawPath.replace(/\\/g, '/').replace(/^\.\//, '');
    if (!norm || IGNORED_PATH_RE.test(norm)) continue;

    if (IN_LANE_APP_EXT_RE.test(norm)) {
      inLaneAppCount += 1;
      continue;
    }
    if (IN_LANE_EDGE_CONFIG_RE.test(norm)) {
      inLaneEdgeConfigCount += 1;
      continue;
    }
    if (UNIVERSAL_SCHEMA_IAC_EXT_RE.test(norm)) {
      // Excluded from In-Lane denominator so a single schema.sql / main.tf cannot mask a Go/Rust repo
      universalSchemaIacCount += 1;
      continue;
    }
    const ext = getLowerExtension(norm);
    const outLang = OUT_OF_LANE_EXT_MAP[ext];
    if (outLang) {
      outOfLaneCount += 1;
      langCounts.set(outLang, (langCounts.get(outLang) ?? 0) + 1);
    }
  }

  // Web/edge config-only repos (_headers, robots.txt, llms.txt, wrangler/vercel/netlify configs)
  // count as in-lane ONLY when no out-of-lane app source files are present (so Go/Rust repos stay PARTIAL_STACK_OUT_OF_LANE
  // and truly empty / README-only directories still fail closed as UNVERIFIED EMPTY SURFACE).
  const effectiveInLaneCount =
    outOfLaneCount === 0 && inLaneAppCount === 0 && inLaneEdgeConfigCount > 0
      ? inLaneEdgeConfigCount
      : inLaneAppCount;

  const totalAppFiles = effectiveInLaneCount + outOfLaneCount;
  const outOfLaneRatio = totalAppFiles > 0 ? Math.round((outOfLaneCount / totalAppFiles) * 1000) / 1000 : 0;
  const outOfLaneLanguages: ScopeLanguageBreakdown[] = [...langCounts.entries()]
    .map(([language, fileCount]) => ({ language, fileCount }))
    .sort((a, b) => b.fileCount - a.fileCount || a.language.localeCompare(b.language));

  const langSummary = outOfLaneLanguages
    .slice(0, 3)
    .map((l) => `${l.language} (${l.fileCount})`)
    .join(', ');

  if (
    input.hasRepoPath &&
    ((outOfLaneCount >= 3 && outOfLaneRatio > 0.6) || (effectiveInLaneCount === 0 && outOfLaneCount >= 1))
  ) {
    return {
      tier: 'PARTIAL_STACK_OUT_OF_LANE',
      badgeScopeLabel: 'Partial Stack · Universal Only',
      badgeEligibleByScope: false,
      inLaneAppFileCount: effectiveInLaneCount,
      universalSchemaIacFileCount: universalSchemaIacCount,
      outOfLaneAppFileCount: outOfLaneCount,
      outOfLaneRatio,
      outOfLaneLanguages,
      bannerTitle: 'PARTIAL STACK COVERAGE (Universal Checks Only: Secrets, Supply Chain, IaC, CI, Live URL)',
      disclosureNote: `Primary application source is outside ProdWeld's owned web/AI lane (${langSummary || `${outOfLaneCount} out-of-lane files`}). Universal checks ran with zero score penalty, but an unqualified full-stack Verified Clean badge is withheld.`
    };
  }

  const liveSurfaceAudited =
    input.liveSurfaceAudited ?? Boolean(input.hasUrl || input.hasStaticDir || input.isCloudEdge);
  const sourceOnlyNote =
    ' Live URL / static-build checks did not run (no audited --url or --dir surface), so runtime headers, browser, accessibility, and live API behavior are not covered.';

  if (
    input.hasRepoPath &&
    outOfLaneCount >= 5 &&
    outOfLaneRatio >= 0.2 &&
    outOfLaneRatio <= 0.6
  ) {
    return {
      tier: 'HYBRID_IN_LANE_WITH_NOTE',
      badgeScopeLabel: liveSurfaceAudited ? 'Full-Stack Verified (In-Lane)' : 'Source-Only Verified (In-Lane)',
      badgeEligibleByScope: true,
      inLaneAppFileCount: effectiveInLaneCount,
      universalSchemaIacFileCount: universalSchemaIacCount,
      outOfLaneAppFileCount: outOfLaneCount,
      outOfLaneRatio,
      outOfLaneLanguages,
      bannerTitle: 'HYBRID STACK COVERAGE (In-Lane Web/AI Audited in Full + Universal Checks on Companion Code)',
      disclosureNote: `In-lane web/AI stack audited in full (${effectiveInLaneCount} source files); ${outOfLaneCount} out-of-lane ${langSummary} files covered by Universal Checks only (Secrets, Supply Chain, IaC, CI).${liveSurfaceAudited ? '' : sourceOnlyNote}`
    };
  }

  if (
    input.hasRepoPath &&
    effectiveInLaneCount === 0 &&
    universalSchemaIacCount === 0 &&
    outOfLaneCount === 0
  ) {
    if (input.hasUrl || input.hasStaticDir || input.isCloudEdge) {
      return {
        tier: 'EDGE_URL_ONLY',
        badgeScopeLabel: 'Edge Verified',
        badgeEligibleByScope: true,
        inLaneAppFileCount: 0,
        universalSchemaIacFileCount: 0,
        outOfLaneAppFileCount: 0,
        outOfLaneRatio: 0,
        outOfLaneLanguages: [],
        disclosureNote:
          'Live Edge / URL or static surface was verified, but the configured repository contained 0 supported source, schema, or IaC files.'
      };
    }
    return {
      tier: 'PARTIAL_STACK_OUT_OF_LANE',
      badgeScopeLabel: 'Partial Stack · Universal Only',
      badgeEligibleByScope: false,
      inLaneAppFileCount: 0,
      universalSchemaIacFileCount: 0,
      outOfLaneAppFileCount: 0,
      outOfLaneRatio: 0,
      outOfLaneLanguages: [],
      bannerTitle: 'UNVERIFIED EMPTY SURFACE (0 Supported Source Files Found)',
      disclosureNote:
        'Zero supported application, schema, or IaC files were found in the target repository. Verified Clean badge is withheld.'
    };
  }

  return {
    tier: 'FULL_IN_LANE',
    badgeScopeLabel: liveSurfaceAudited ? 'Full-Stack Verified' : 'Source-Only Verified',
    badgeEligibleByScope: true,
    inLaneAppFileCount: effectiveInLaneCount,
    universalSchemaIacFileCount: universalSchemaIacCount,
    outOfLaneAppFileCount: outOfLaneCount,
    outOfLaneRatio,
    outOfLaneLanguages,
    disclosureNote: `Repository falls within ProdWeld’s owned modern web, edge, and AI application lane.${liveSurfaceAudited ? '' : sourceOnlyNote}`
  };
}
