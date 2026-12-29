/**
 * Pure, P7-safe Public WeldBench Scorecard Schema & Formatters (`publicBenchmarkSchema.ts`).
 * Safe to import from Node CLI, Vite browser bundles, and Cloudflare Workers.
 * Zero Node built-in, process.*, Buffer.*, or filesystem imports.
 */
import { WILSON_Z_95, type WilsonConfidenceInterval } from './benchmarkMetrics.js';

export const PUBLIC_BENCHMARK_SCHEMA_VERSION = 'weldbench-public/v1' as const;
export const PUBLIC_BENCHMARK_MAX_RAW_BYTES = 48 * 1024;
export const PUBLIC_BENCHMARK_MAX_GZIP_BYTES = 10 * 1024;
export const PUBLIC_BENCHMARK_MIN_SAMPLE_GATE = 5;

export const ALLOWLISTED_PUBLIC_SPDX = [
  'MIT',
  'Apache-2.0',
  'BSD-2-Clause',
  'BSD-3-Clause',
  'ISC',
  'CC0-1.0'
] as const;

export const PUBLIC_BENCHMARK_FORBIDDEN_PATTERNS: readonly RegExp[] = [
  /\bantigravity\b/i,
  /\bgemini\b/i,
  /\bclaude\b/i,
  /\bchatgpt\b/i,
  /\banthropic\b/i,
  /\bopenai\b/i,
  /\bcopilot\b/i,
  /\bcursor\b/i,
  /\btactical-hud\b/i,
  /\btactical hud\b/i,
  /\bweldvisor\b/i,
  /\bhud-ctl\b/i,
  /\bvisor-ctl\b/i,
  /\bsemgrep\b/i,
  /\baxe-core\b/i,
  /\bplaywright\b/i,
  /\bchromium\b/i,
  /\bvitest\b/i,
  /\bnpm audit\b/i,
  /\bmana\b/i,
  /\bdungeon\b/i,
  /\bloot\b/i,
  /\bspell\b/i,
  /\brune\b/i,
  /C:\\Users\\/i,
  /\/Users\/[A-Za-z0-9._-]+\//,
  /\/home\/[A-Za-z0-9._-]+\//
];

export interface PublicSplitSummary {
  tp: number;
  fn: number;
  fp: number;
  tn: number;
  totalPositive: number;
  totalNegative: number;
  tpr: number | null;
  fpr: number | null;
  precision: number | null;
  f1: number | null;
  mcc: number | null;
  youdenJ: number | null;
  tprCi95: WilsonConfidenceInterval | null;
  fprCi95: WilsonConfidenceInterval | null;
  precisionCi95: WilsonConfidenceInterval | null;
}

export interface PublicPerAuditorSummary {
  auditorClass: string;
  tp: number;
  fn: number;
  fp: number;
  tn: number;
  totalPositive: number;
  totalNegative: number;
  tpr: number | null;
  fpr: number | null;
  mcc: number | null;
  youdenJ: number | null;
  tprCi95: WilsonConfidenceInterval | null;
  fprCi95: WilsonConfidenceInterval | null;
}

export interface PublicFormulaEntry {
  id: string;
  label: string;
  formula: string;
  note: string;
}

export interface WeldBenchPublicScorecard {
  schemaVersion: typeof PUBLIC_BENCHMARK_SCHEMA_VERSION;
  generatedAt: string;
  manifestVersion: string;
  corpusManifestVersion: string;
  manifestSha256: string;
  externalBenchSha256: string;
  skippedRepos: number;
  allowlistedSpdx: string[];
  headline: {
    auditorCount: number;
    repoAuditorCount: number;
    urlAuditorCount: number;
    bugClassCount: number;
    codemodCount: number;
    mcpToolCount: number;
    totalPairs: number;
    devTunePairs: number;
    heldOutBlindPairs: number;
    corpusV2Total: number;
    corpusV2DevTune: number;
    corpusV2BlindHoldout: number;
  };
  overall: {
    tp: number;
    fn: number;
    fp: number;
    tn: number;
    tpr: number | null;
    fpr: number | null;
    precision: number | null;
    f1: number | null;
    mcc: number | null;
    youdenJ: number | null;
    tprCi95: WilsonConfidenceInterval | null;
    fprCi95: WilsonConfidenceInterval | null;
    precisionCi95: WilsonConfidenceInterval | null;
    latencyP95Ms: number;
  };
  splits: {
    devTune: PublicSplitSummary;
    heldOutBlind: PublicSplitSummary;
  };
  perAuditor: PublicPerAuditorSummary[];
  methodology: {
    wilsonZ95: number;
    blindHoldoutDecoupled: boolean;
    spdxStrictAllowlist: boolean;
    minSampleGate: number;
    formulas: PublicFormulaEntry[];
  };
  reproduceLocally: {
    cliCommand: 'npx prodweld bench:verify';
    secondaryCommand: 'npm run bench:external';
    artifacts: string[];
  };
}

/**
 * Formats a statistical metric with honest minimum-sample gating:
 * returns "N/A (P<5 or N<5)" whenever either class has fewer than 5 samples or value is null.
 */
export function formatMetricOrNa(
  value: number | null,
  totalPositive: number,
  totalNegative: number,
  opts: { percent?: boolean; digits?: number; minSamples?: number } = {}
): string {
  const minSamples = opts.minSamples ?? PUBLIC_BENCHMARK_MIN_SAMPLE_GATE;
  if (
    value === null ||
    !Number.isFinite(value) ||
    totalPositive < minSamples ||
    totalNegative < minSamples
  ) {
    return `N/A (P<${minSamples} or N<${minSamples})`;
  }
  const digits = opts.digits ?? (opts.percent ? 1 : 2);
  if (opts.percent) {
    return `${(value * 100).toFixed(digits)}%`;
  }
  return value.toFixed(digits);
}

/**
 * Formats a 95% Wilson confidence interval cleanly for executive & methodology views.
 */
export function formatWilsonCi95(
  ci: WilsonConfidenceInterval | null,
  percent = true
): string {
  if (!ci || ci.trials <= 0) return 'N/A';
  if (percent) {
    return `${(ci.low * 100).toFixed(1)}%–${(ci.high * 100).toFixed(1)}%`;
  }
  return `${ci.low.toFixed(3)}–${ci.high.toFixed(3)}`;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function isNonNegInt(v: unknown): v is number {
  return typeof v === 'number' && Number.isInteger(v) && v >= 0;
}

function isSha256Hex(v: unknown): boolean {
  return typeof v === 'string' && /^[a-f0-9]{64}$/.test(v);
}

/**
 * Strict runtime validator for `weldBenchPublic.json` (`weldbench-public/v1`).
 */
export function validateWeldBenchPublicScorecard(data: unknown): {
  ok: boolean;
  errors: string[];
} {
  const errors: string[] = [];
  if (!isPlainObject(data)) {
    return { ok: false, errors: ['Public benchmark payload must be a JSON object.'] };
  }

  if (data.schemaVersion !== PUBLIC_BENCHMARK_SCHEMA_VERSION) {
    errors.push(
      `schemaVersion must equal "${PUBLIC_BENCHMARK_SCHEMA_VERSION}" (got ${JSON.stringify(data.schemaVersion)}).`
    );
  }
  if (typeof data.generatedAt !== 'string' || Number.isNaN(Date.parse(data.generatedAt))) {
    errors.push('generatedAt must be a valid ISO-8601 timestamp string.');
  }
  if (typeof data.manifestVersion !== 'string' || !data.manifestVersion.trim()) {
    errors.push('manifestVersion must be a non-empty string.');
  }
  if (typeof data.corpusManifestVersion !== 'string' || !data.corpusManifestVersion.trim()) {
    errors.push('corpusManifestVersion must be a non-empty string.');
  }
  if (!isSha256Hex(data.manifestSha256)) {
    errors.push('manifestSha256 must be a 64-char lowercase SHA-256 hex digest.');
  }
  if (!isSha256Hex(data.externalBenchSha256)) {
    errors.push('externalBenchSha256 must be a 64-char lowercase SHA-256 hex digest.');
  }
  if (data.skippedRepos !== 0) {
    errors.push(`skippedRepos must equal 0 for publication (got ${JSON.stringify(data.skippedRepos)}).`);
  }

  const allowedSet = new Set<string>(ALLOWLISTED_PUBLIC_SPDX);
  if (!Array.isArray(data.allowlistedSpdx) || data.allowlistedSpdx.length === 0) {
    errors.push('allowlistedSpdx must be a non-empty array.');
  } else {
    for (const spdx of data.allowlistedSpdx) {
      if (typeof spdx !== 'string' || !allowedSet.has(spdx)) {
        errors.push(`Non-allowlisted SPDX license detected: ${JSON.stringify(spdx)}.`);
      }
    }
  }

  if (!isPlainObject(data.headline)) {
    errors.push('headline must be an object.');
  } else {
    for (const key of [
      'auditorCount',
      'repoAuditorCount',
      'urlAuditorCount',
      'bugClassCount',
      'codemodCount',
      'mcpToolCount',
      'totalPairs',
      'devTunePairs',
      'heldOutBlindPairs',
      'corpusV2Total',
      'corpusV2DevTune',
      'corpusV2BlindHoldout'
    ]) {
      if (!isNonNegInt(data.headline[key])) {
        errors.push(`headline.${key} must be a non-negative integer.`);
      }
    }
    if (
      isNonNegInt(data.headline.repoAuditorCount) &&
      isNonNegInt(data.headline.urlAuditorCount) &&
      isNonNegInt(data.headline.auditorCount) &&
      data.headline.repoAuditorCount + data.headline.urlAuditorCount !== data.headline.auditorCount
    ) {
      errors.push('headline.repoAuditorCount + urlAuditorCount must equal auditorCount.');
    }
  }

  if (!isPlainObject(data.overall)) {
    errors.push('overall must be an object.');
  } else {
    for (const key of ['tp', 'fn', 'fp', 'tn']) {
      if (!isNonNegInt(data.overall[key])) {
        errors.push(`overall.${key} must be a non-negative integer.`);
      }
    }
  }

  if (!isPlainObject(data.splits) || !isPlainObject(data.splits.devTune) || !isPlainObject(data.splits.heldOutBlind)) {
    errors.push('splits.devTune and splits.heldOutBlind must be objects.');
  }

  if (!Array.isArray(data.perAuditor) || data.perAuditor.length === 0) {
    errors.push('perAuditor must be a non-empty array.');
  } else {
    for (const row of data.perAuditor) {
      if (!isPlainObject(row) || typeof row.auditorClass !== 'string' || !row.auditorClass.trim()) {
        errors.push('Each perAuditor entry must include a non-empty auditorClass.');
        break;
      }
      if (!isNonNegInt(row.totalPositive) || !isNonNegInt(row.totalNegative)) {
        errors.push(`perAuditor[${row.auditorClass}] must include non-negative totalPositive/totalNegative.`);
      }
    }
  }

  if (!isPlainObject(data.methodology)) {
    errors.push('methodology must be an object.');
  } else {
    if (typeof data.methodology.wilsonZ95 !== 'number' || Math.abs(data.methodology.wilsonZ95 - WILSON_Z_95) > 0.001) {
      errors.push('methodology.wilsonZ95 must match standard two-sided 95% z-score (~1.96).');
    }
    if (data.methodology.blindHoldoutDecoupled !== true) {
      errors.push('methodology.blindHoldoutDecoupled must be true.');
    }
    if (data.methodology.spdxStrictAllowlist !== true) {
      errors.push('methodology.spdxStrictAllowlist must be true.');
    }
  }

  if (!isPlainObject(data.reproduceLocally)) {
    errors.push('reproduceLocally must be an object.');
  } else if (data.reproduceLocally.cliCommand !== 'npx prodweld bench:verify') {
    errors.push('reproduceLocally.cliCommand must be "npx prodweld bench:verify".');
  }

  return { ok: errors.length === 0, errors };
}
