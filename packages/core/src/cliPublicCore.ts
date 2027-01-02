import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';
import { buildRuleCatalog } from './exchange/catalog.js';
import {
  evaluateTaxonomyCoverage,
  renderTaxonomyMarkdown
} from './exchange/taxonomyCoverage.js';
import { mapAuditReportToExchangeReport } from './exchange/mapper.js';
import { discoverAuditors } from './registry/auditorLoader.js';
import {
  assertValidExchangeReport,
  AUDIT_EXCHANGE_SCHEMA_VERSION
} from './exchange/schema.js';
import { diffReports } from './report/diff.js';
import { renderDiffHtml, renderScorecardHtml } from './report/htmlRenderer.js';
import { renderHtmlToPdf } from './report/pdfRenderer.js';
import { verifyPdfFile } from './report/pdfQualityVerifier.js';
import { renderSarif } from './report/sarifRenderer.js';
import {
  buildWeldedShutProofModel,
  writeWeldedShutProofArtifacts
} from './report/weldedShutProofRenderer.js';
import { renderCycloneDxSbom } from './report/sbomRenderer.js';
import {
  buildPrReviewSuggestionsPayload,
  renderPrCommentMarkdown,
  type PrRealDiffEdit
} from './report/prCommentRenderer.js';
import { planAutoFixBundle } from './autofix/verifiedFixRunner.js';
import { renderCursorClaudeFixPlan } from './report/fixPlanRenderer.js';
import { groupFindingsForHumanView } from './report/findingGrouping.js';
import { renderRedTeamHuntPrompt } from './report/redTeamPromptRenderer.js';
import { checkBadgeEligibility, renderVerifiedBadge } from './report/badgeRenderer.js';
import {
  applyWeldShieldPublicTransform,
  assertNoPrivateTerms,
  getPlainAuditorLabel
} from './report/sanitization.js';
import { sendWebhookAlert } from './report/webhookNotifier.js';
import { clampMaxPages } from './runner/routeCrawler.js';
import { rollbackJournalById } from './autofix/rollbackJournal.js';
import { evaluateInvariants } from './invariants/invariantsEvaluator.js';
import { inferInvariantsFromArcContext, writeInvariantsFile } from './invariants/invariantsInfer.js';
import { validateInvariantsFile } from './invariants/invariantsSchema.js';
import { loadOrRefreshWarmContext } from './mcp/warmContextCache.js';
import { simulateKeystoneFix } from './runner/counterfactualSimulator.js';
import { DEFAULT_IGNORE_DIRS, collectRepoFiles, loadProdWeldConfig, runAudit } from './runner/runAudit.js';
import {
  evaluateReportAgainstBaseline,
  formatBaselineSummaryLine,
  isIncompleteOrUnverifiedReport,
  loadLegacyBaseline,
  resolveDefaultBaselinePath,
  saveLegacyBaseline,
  updateBaselineFromReport,
  type LegacyBaselineFile
} from './runner/legacyBaseline.js';
import { addSuppressionToFile } from './runner/suppressions.js';
import { runAutoFixLoop } from './loops/autoFixLoop.js';
import { runCanaryCheck } from './loops/canaryCheck.js';
import { verifyPatchWithBreaker } from './loops/patchBreakerVerifier.js';
import {
  formatHookOutputPayload,
  runPreShipGuard,
  type GuardMode,
  type GuardPhase
} from './mcp/guardRunner.js';
import {
  DEFAULT_GUARD_COMMAND_PREFIX,
  getHookTemplate,
  mergeIdeHooksJson,
  parseStdinHookPayload,
  type IdeHookTarget
} from './mcp/hookTemplates.js';
import { startStdioMcpServer } from './mcp/stdioServer.js';
import {
  PUBLIC_BENCHMARK_FORBIDDEN_PATTERNS,
  PUBLIC_BENCHMARK_MAX_GZIP_BYTES,
  PUBLIC_BENCHMARK_MAX_RAW_BYTES,
  PUBLIC_BENCHMARK_MIN_SAMPLE_GATE,
  validateWeldBenchPublicScorecard,
  type WeldBenchPublicScorecard
} from './calibration/publicBenchmarkSchema.js';
import type {
  AuditReport,
  AuditTier,
  BaselineEvaluationSummary,
  BrowserEngineName,
  ProdWeldConfig
} from './types.js';
import { installClientKit } from '../../client-kit/installClientKit.js';
import { resolveCliVersion } from './version.js';

const EPHEMERAL_RUNNER_PATH_RE =
  /(?:^|\/)(?:_npx|dlx|bunx-[^/]*|xfs-[^/]*)(?:\/|$)|\/pnpm\/dlx\/|\/yarn\/berry\/cache\//i;

export function formatNodeScriptCommand(
  scriptPath: string,
  platform: NodeJS.Platform = process.platform
): string {
  const posix = scriptPath.replace(/\\/g, '/');
  if (/[^A-Za-z0-9_./:-]/.test(posix)) {
    // Windows cmd.exe does not unescape \$ or \` inside double quotes; only escape quotes on win32.
    const escaped =
      platform === 'win32'
        ? posix.replace(/"/g, '\\"')
        : posix.replace(/(["\\$`])/g, '\\$1');
    return `node "${escaped}"`;
  }
  return `node ${posix}`;
}

/**
 * Resolves a cross-platform, low-latency CLI launcher prefix for `init-hooks --write`.
 * Prefers a repo-local `node_modules/prodweld/dist/prodweld.mjs` or `./dist/prodweld.mjs`
 * (zero user paths, offline, <50ms across Windows cmd.exe/PowerShell/Git Bash and POSIX),
 * then a concrete non-ephemeral installed `prodweld(.mjs)` script, and finally falls back
 * to `npx --no-install prodweld` (no POSIX-only `command -v`, no `npx -y` network fetches).
 */
export function resolveGuardCommandPrefix(
  repoPath: string,
  argvScript: string | undefined = process.argv[1],
  platform: NodeJS.Platform = process.platform
): string {
  const absRepo = path.resolve(repoPath);
  const localPkgEntry = path.join(absRepo, 'node_modules', 'prodweld', 'dist', 'prodweld.mjs');
  if (fs.existsSync(localPkgEntry)) {
    return 'node ./node_modules/prodweld/dist/prodweld.mjs';
  }
  const localDistEntry = path.join(absRepo, 'dist', 'prodweld.mjs');
  if (fs.existsSync(localDistEntry)) {
    return 'node ./dist/prodweld.mjs';
  }
  if (argvScript) {
    try {
      const resolvedScript = fs.realpathSync(path.resolve(argvScript));
      const posixResolved = resolvedScript.replace(/\\/g, '/');
      const isProdWeldBundle = /^prodweld(?:-ops)?\.(?:mjs|cjs|js)$/i.test(path.basename(resolvedScript));
      const isEphemeralRunner = EPHEMERAL_RUNNER_PATH_RE.test(posixResolved);
      if (isProdWeldBundle && !isEphemeralRunner && fs.existsSync(resolvedScript)) {
        const rel = path.relative(absRepo, resolvedScript);
        if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
          const relPosix = rel.replace(/\\/g, '/');
          return formatNodeScriptCommand(relPosix.startsWith('.') ? relPosix : `./${relPosix}`, platform);
        }
        return formatNodeScriptCommand(resolvedScript, platform);
      }
    } catch {
      // Fall through to cross-platform offline fallback
    }
  }
  return DEFAULT_GUARD_COMMAND_PREFIX;
}

export function hasFlag(args: string[], flag: string): boolean {
  return args.includes(flag);
}

export function hasHelpFlag(args: readonly string[]): boolean {
  for (const arg of args) {
    if (arg === '--') break;
    if (arg === '--help' || arg === '-h') return true;
  }
  return false;
}

export function hasHelpAllFlag(args: readonly string[]): boolean {
  for (const arg of args) {
    if (arg === '--') break;
    if (arg === '--help-all') return true;
  }
  return false;
}

const PUBLIC_CLI_COMMANDS = new Set<string>([
  'audit',
  'check:fast',
  'check:push',
  'check:release',
  'autofix',
  'mcp',
  'bench:verify',
  'guard',
  'init-hooks',
  'suppress',
  'invariants:infer',
  'invariants:check',
  'patch:rollback',
  'verify:patch',
  'keystone:simulate',
  'canary',
  'diff',
  'list-rules',
  '--list-rules',
  'taxonomy:report',
  'init-client-kit',
  'version',
  '--version',
  '-v',
  '-V',
  'help',
  'help-all',
  '--help-all'
]);

export function getFlag(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1) return undefined;
  return args[idx + 1];
}

export function getAllFlags(args: string[], flag: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === flag && args[i + 1]) {
      out.push(args[i + 1]!);
    }
  }
  return out;
}

export function parseCsvFlag(raw: string | undefined): string[] | undefined {
  if (!raw) return undefined;
  const list = raw.split(',').map((s) => s.trim()).filter(Boolean);
  return list.length > 0 ? list : undefined;
}

export function parseBrowsersFlag(args: string[]): BrowserEngineName[] | undefined {
  if (!hasFlag(args, '--browsers')) return undefined;
  const raw = getFlag(args, '--browsers');
  if (!raw || !raw.trim() || raw.trim().startsWith('--')) {
    throw new Error('--browsers requires a comma-separated list of engines: chromium, firefox, webkit.');
  }
  const valid = new Set<BrowserEngineName>(['chromium', 'firefox', 'webkit']);
  const out: BrowserEngineName[] = [];
  for (const part of raw.split(',')) {
    const clean = part.trim().toLowerCase() as BrowserEngineName;
    if (!clean) continue;
    if (!valid.has(clean)) {
      throw new Error(`Unsupported browser "${part}" in --browsers. Allowed: chromium, firefox, webkit.`);
    }
    if (!out.includes(clean)) out.push(clean);
  }
  if (out.length === 0) {
    throw new Error('--browsers requires at least one engine (chromium, firefox, or webkit).');
  }
  return out;
}

export function parseRoutesFlag(raw: string | undefined): string[] | undefined {
  return parseCsvFlag(raw);
}

export function parseConcurrencyFlag(raw: string | undefined): number | undefined {
  if (!raw) return undefined;
  const n = Number(raw);
  return Number.isFinite(n) && n >= 1 ? Math.floor(n) : undefined;
}

export function parseMaxPagesFlag(args: string[]): number | undefined {
  if (!hasFlag(args, '--max-pages')) return undefined;
  const raw = getFlag(args, '--max-pages');
  if (!raw || !raw.trim() || raw.trim().startsWith('--')) {
    throw new Error('--max-pages requires a numeric value between 1 and 15 (e.g. --max-pages 5).');
  }
  const n = Number(raw);
  if (!Number.isFinite(n)) {
    throw new Error(`--max-pages must be a valid finite number (received "${raw}").`);
  }
  return clampMaxPages(n);
}

export function hasPublicModeFlag(args: string[]): boolean {
  return hasFlag(args, '--public') || hasFlag(args, '--weldshield');
}

export function getRequiredFlagValue(args: string[], flag: string): string {
  const idx = args.indexOf(flag);
  const raw = idx === -1 ? undefined : args[idx + 1];
  if (!raw || !raw.trim() || raw.trim().startsWith('--')) {
    throw new Error(`${flag} requires a non-empty value.`);
  }
  return raw.trim();
}

export function parseExchangeDirFlag(args: string[]): string | undefined {
  if (!hasFlag(args, '--exchange-dir')) return undefined;
  return path.resolve(getRequiredFlagValue(args, '--exchange-dir'));
}

export function parseAuditFormatFlag(args: string[]): 'audit-exchange-v1' | undefined {
  if (!hasFlag(args, '--format')) return undefined;
  const raw = getRequiredFlagValue(args, '--format');
  if (raw !== 'audit-exchange-v1') {
    throw new Error(`Unsupported --format "${raw}". Allowed: audit-exchange-v1.`);
  }
  return raw;
}

export function parseAuditTierFlag(args: string[]): AuditTier | undefined {
  if (!hasFlag(args, '--tier')) return undefined;
  const raw = getRequiredFlagValue(args, '--tier');
  if (raw !== 'fast' && raw !== 'push' && raw !== 'release') {
    throw new Error(`Invalid --tier "${raw}". Allowed: fast, push, release.`);
  }
  return raw;
}

const AUDIT_VALUE_FLAGS = new Set([
  '--repo',
  '--tier',
  '--url',
  '--dir',
  '--label',
  '--brand',
  '--routes',
  '--max-pages',
  '--concurrency',
  '--browsers',
  '--exclude',
  '--storage-state',
  '--fuzz-seed',
  '--changed-files',
  '--base-ref',
  '--git-history-limit',
  '--tenant-a-token',
  '--tenant-b-token',
  '--preview-url',
  '--preview-bypass-header-name',
  '--preview-bypass-header-value',
  '--format',
  '--out',
  '--exchange-dir',
  '--badge-url',
  '--webhook'
]);

const AUDIT_BOOLEAN_FLAGS = new Set([
  '--crawl',
  '--pdf',
  '--online',
  '--semgrep',
  '--public',
  '--weldshield',
  '--red-team',
  '--perf-budget',
  '--check-print',
  '--fuzz',
  '--passive-only',
  '--verify-secrets',
  '--export-graph',
  '--strict-cve',
  '--bola',
  '--trust-target-scripts',
  '--untrusted',
  '--trust-config',
  '--sarif',
  '--pr-comment',
  '--fix-plan',
  '--badge',
  '--json',
  '--verbose'
]);

/** `--sbom`, `--baseline`, and `--update-baseline` take an optional file path value. */
const AUDIT_OPTIONAL_VALUE_FLAGS = new Set(['--sbom', '--baseline', '--update-baseline']);
const BASELINE_OPTIONAL_FLAGS = new Set(['--baseline', '--update-baseline']);

function isBaselineFilePathArg(arg: string): boolean {
  if (!arg || !arg.trim() || arg.startsWith('-')) return false;
  if (arg === '.' || arg === '..') return false;
  if (/\.json$/i.test(arg)) return true;
  try {
    if (fs.existsSync(arg) && fs.statSync(arg).isDirectory()) {
      return false;
    }
  } catch {
    // Treat unreadable candidate as a path so baseline loader fails closed.
    return true;
  }
  return true;
}

export interface ParsedBaselineFlags {
  mode: 'none' | 'check' | 'update';
  explicitPath?: string;
}

export function parseBaselineFlags(rawArgs: readonly string[]): ParsedBaselineFlags {
  let hasCheck = false;
  let hasUpdate = false;
  let checkPath: string | undefined;
  let updatePath: string | undefined;

  for (let i = 0; i < rawArgs.length; i += 1) {
    const arg = rawArgs[i]!;
    if (arg === '--') break;
    if (arg.startsWith('--baseline=')) {
      const value = arg.slice('--baseline='.length).trim();
      if (!value) {
        throw new Error(`--baseline requires a non-empty file path when "=" is used (received "${arg}").`);
      }
      hasCheck = true;
      checkPath = value;
      continue;
    }
    if (arg === '--baseline') {
      hasCheck = true;
      const next = rawArgs[i + 1];
      if (next !== undefined && !next.trim()) {
        throw new Error('--baseline requires a non-empty file path.');
      }
      if (next && isBaselineFilePathArg(next)) {
        checkPath = next.trim();
        i += 1;
      }
      continue;
    }
    if (arg.startsWith('--update-baseline=')) {
      const value = arg.slice('--update-baseline='.length).trim();
      if (!value) {
        throw new Error(`--update-baseline requires a non-empty file path when "=" is used (received "${arg}").`);
      }
      hasUpdate = true;
      updatePath = value;
      continue;
    }
    if (arg === '--update-baseline') {
      hasUpdate = true;
      const next = rawArgs[i + 1];
      if (next !== undefined && !next.trim()) {
        throw new Error('--update-baseline requires a non-empty file path.');
      }
      if (next && isBaselineFilePathArg(next)) {
        updatePath = next.trim();
        i += 1;
      }
      continue;
    }
    if (AUDIT_VALUE_FLAGS.has(arg)) {
      i += 1;
    }
  }

  if (hasCheck && hasUpdate) {
    if (checkPath && updatePath && path.resolve(checkPath) !== path.resolve(updatePath)) {
      throw new Error(
        `Conflicting paths for --baseline ("${checkPath}") and --update-baseline ("${updatePath}").`
      );
    }
    const chosen = updatePath ?? checkPath;
    return { mode: 'update', ...(chosen ? { explicitPath: chosen } : {}) };
  }
  if (hasUpdate) {
    return { mode: 'update', ...(updatePath ? { explicitPath: updatePath } : {}) };
  }
  if (hasCheck) {
    return { mode: 'check', ...(checkPath ? { explicitPath: checkPath } : {}) };
  }
  return { mode: 'none' };
}

const FLAGS_WITH_DEDICATED_VALUE_ERRORS = new Set(['--storage-state', '--max-pages', '--browsers']);

/** Flags that only affect live URL / static-build auditors or release-only outputs; no-ops on check:fast / check:push. */
const RELEASE_ONLY_AUDIT_FLAGS = new Set([
  '--url',
  '--dir',
  '--routes',
  '--crawl',
  '--max-pages',
  '--browsers',
  '--perf-budget',
  '--check-print',
  '--storage-state',
  '--fuzz',
  '--fuzz-seed',
  '--passive-only',
  '--bola',
  '--tenant-a-token',
  '--tenant-b-token',
  '--preview-url',
  '--preview-bypass-header-name',
  '--preview-bypass-header-value',
  '--badge',
  '--badge-url'
]);

/** Flags check:fast forces off (network and external scanners never run in the fast tier). */
const PUSH_OR_RELEASE_ONLY_AUDIT_FLAGS = new Set(['--online', '--semgrep']);

function editDistance(a: string, b: string): number {
  const dp: number[] = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i += 1) {
    let prev = dp[0]!;
    dp[0] = i;
    for (let j = 1; j <= b.length; j += 1) {
      const tmp = dp[j]!;
      dp[j] = Math.min(dp[j]! + 1, dp[j - 1]! + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1));
      prev = tmp;
    }
  }
  return dp[b.length]!;
}

function suggestAuditFlag(unknown: string): string | undefined {
  let best: { flag: string; dist: number } | undefined;
  for (const flag of [...AUDIT_VALUE_FLAGS, ...AUDIT_BOOLEAN_FLAGS, ...AUDIT_OPTIONAL_VALUE_FLAGS]) {
    const dist = editDistance(unknown, flag);
    if (!best || dist < best.dist) best = { flag, dist };
  }
  return best && best.dist <= Math.max(2, Math.floor(unknown.length / 4)) ? best.flag : undefined;
}

/**
 * Strict audit flag validation: unknown/typo flags, missing values, `--bool=value`, and flags that would be
 * silently ignored by the selected command all fail with a non-zero exit instead of changing what gets scanned.
 */
export function validateAuditCliFlags(
  mode: 'audit' | 'check:fast' | 'check:push' | 'check:release',
  rawArgs: readonly string[],
  explicitTier?: AuditTier
): void {
  const effectiveTier: AuditTier | undefined =
    mode === 'check:fast' ? 'fast' : mode === 'check:push' ? 'push' : mode === 'check:release' ? 'release' : explicitTier;
  let seenJson = false;
  let seenFormat = false;
  for (let i = 0; i < rawArgs.length; i += 1) {
    const rawArg = rawArgs[i]!;
    if (rawArg === '--') break;
    if (!rawArg.startsWith('-') || rawArg === '-') continue;

    let arg = rawArg;
    if (rawArg.startsWith('--') && rawArg.includes('=')) {
      const eqIdx = rawArg.indexOf('=');
      const name = rawArg.slice(0, eqIdx);
      const val = rawArg.slice(eqIdx + 1);
      if (AUDIT_BOOLEAN_FLAGS.has(name)) {
        throw new Error(`${name} is a switch and does not take a value (received "${rawArg}").`);
      }
      if (BASELINE_OPTIONAL_FLAGS.has(name)) {
        if (!val.trim()) {
          throw new Error(`${name} requires a non-empty file path when "=" is used (received "${rawArg}").`);
        }
        continue;
      }
      if (AUDIT_VALUE_FLAGS.has(name)) {
        if (name === '--format') seenFormat = true;
        const missingValue = !val.trim();
        if (missingValue && !FLAGS_WITH_DEDICATED_VALUE_ERRORS.has(name)) {
          throw new Error(`${name} requires a value.`);
        }
        arg = name;
      } else if (AUDIT_OPTIONAL_VALUE_FLAGS.has(name)) {
        arg = name;
      } else {
        const hint = suggestAuditFlag(name);
        throw new Error(
          `Unknown option "${name}" for ${mode}.${hint ? ` Did you mean ${hint}?` : ''} Run "prodweld ${mode} --help" for supported flags.`
        );
      }
    } else if (AUDIT_VALUE_FLAGS.has(rawArg)) {
      const next = rawArgs[i + 1];
      const missingValue = next === undefined || !next.trim() || next.startsWith('--');
      if (missingValue) {
        // These flags have dedicated parsers with more specific error messages; let them report.
        if (FLAGS_WITH_DEDICATED_VALUE_ERRORS.has(rawArg)) continue;
        throw new Error(`${rawArg} requires a value.`);
      }
      i += 1;
    } else if (BASELINE_OPTIONAL_FLAGS.has(rawArg)) {
      const next = rawArgs[i + 1];
      if (next !== undefined && !next.trim()) {
        throw new Error(`${rawArg} requires a non-empty file path.`);
      }
      if (next && isBaselineFilePathArg(next)) i += 1;
    } else if (AUDIT_OPTIONAL_VALUE_FLAGS.has(rawArg)) {
      const next = rawArgs[i + 1];
      if (next && !next.startsWith('--') && /\.(?:json|cdx|xml)$/i.test(next)) i += 1;
    } else if (!AUDIT_BOOLEAN_FLAGS.has(rawArg)) {
      const hint = rawArg.startsWith('--') ? suggestAuditFlag(rawArg) : undefined;
      throw new Error(
        `Unknown option "${rawArg}" for ${mode}.${hint ? ` Did you mean ${hint}?` : ''} Run "prodweld ${mode} --help" for supported flags.`
      );
    }

    if (arg === '--json') seenJson = true;
    if (arg === '--format') seenFormat = true;

    if ((effectiveTier === 'fast' || effectiveTier === 'push') && RELEASE_ONLY_AUDIT_FLAGS.has(arg)) {
      throw new Error(
        `${arg} only applies to live URL / static-build audits and would be ignored by ${mode}${mode === 'audit' ? ` --tier ${effectiveTier}` : ''}. Use check:release (or audit --tier release) instead.`
      );
    }
    if (effectiveTier === 'fast' && PUSH_OR_RELEASE_ONLY_AUDIT_FLAGS.has(arg)) {
      throw new Error(`${arg} is disabled in the fast tier (offline, local-only). Use check:push or check:release instead.`);
    }
  }

  if (seenJson && seenFormat) {
    throw new Error('--json and --format are mutually exclusive; choose one machine-readable output.');
  }
}

export function expandEqualsFlags(args: readonly string[]): string[] {
  const expanded: string[] = [];
  for (const arg of args) {
    if (arg === '--') {
      expanded.push(arg);
      continue;
    }
    if (arg.startsWith('--') && arg.includes('=')) {
      const eqIdx = arg.indexOf('=');
      expanded.push(arg.slice(0, eqIdx), arg.slice(eqIdx + 1));
      continue;
    }
    expanded.push(arg);
  }
  return expanded;
}

function extractAuditPositionalRepo(args: readonly string[]): string | undefined {
  const positionals: string[] = [];
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]!;
    if (arg === '--') {
      for (let j = i + 1; j < args.length; j += 1) {
        positionals.push(args[j]!);
      }
      break;
    }
    if (arg.startsWith('--')) {
      if (arg.includes('=')) {
        continue;
      }
      if (arg === '--sbom') {
        const next = args[i + 1];
        if (next && !next.startsWith('--') && /\.(?:json|cdx|xml)$/i.test(next)) {
          i += 1;
        }
        continue;
      }
      if (BASELINE_OPTIONAL_FLAGS.has(arg)) {
        const next = args[i + 1];
        if (next && isBaselineFilePathArg(next)) {
          i += 1;
        }
        continue;
      }
      if (AUDIT_VALUE_FLAGS.has(arg)) {
        i += 1;
      }
      continue;
    }
    positionals.push(arg);
  }
  if (positionals.length > 1) {
    throw new Error(
      `Unexpected extra positional argument "${positionals[1]}" for audit command.`
    );
  }
  return positionals[0];
}

export function parseOutPathFlag(args: string[]): string | undefined {
  if (!hasFlag(args, '--out')) return undefined;
  return getRequiredFlagValue(args, '--out');
}

export function parseStorageStateFlag(args: string[]): string | undefined {
  if (!hasFlag(args, '--storage-state')) return undefined;
  const raw = getFlag(args, '--storage-state');
  if (!raw || !raw.trim() || raw.trim().startsWith('--')) {
    throw new Error('--storage-state requires a valid file path argument (e.g. --storage-state ./auth-state.json).');
  }
  return path.resolve(raw);
}

export function formatManifestBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export async function loadCliRepoConfig(
  repoPath: string | undefined,
  args: string[],
  tier?: AuditTier
): Promise<ProdWeldConfig> {
  if (!repoPath) return {};
  const untrusted = hasFlag(args, '--untrusted');
  const trustConfig = !untrusted && hasFlag(args, '--trust-config');
  const trustDeclarativeJson = !untrusted && !trustConfig;
  return loadProdWeldConfig(repoPath, {
    trustConfig,
    trustDeclarativeJson,
    ...(tier ? { tier } : {})
  });
}

export function maybeEmitVerifiedBadge(
  report: AuditReport,
  outDir: string,
  scorecardUrl: string | undefined,
  label: string | undefined,
  log: (msg: string) => void = console.log
): void {
  const eligibility = checkBadgeEligibility(report);
  if (!eligibility.eligible) {
    log(`[ProdWeld Badge] Omitted — ${eligibility.reason ?? 'Ineligible for Verified Clean badge.'}`);
    return;
  }
  const bundle = renderVerifiedBadge(report, {
    scorecardUrl,
    label: label ?? report.target.label
  });
  fs.mkdirSync(outDir, { recursive: true });
  const svgPath = path.join(outDir, 'verified-badge.svg');
  const mdPath = path.join(outDir, 'badge-embed.md');
  fs.writeFileSync(svgPath, bundle.svg, 'utf8');
  fs.writeFileSync(mdPath, bundle.embedMarkdown, 'utf8');
  log(`Generated Verified Badge: ${svgPath}`);
  log(`Generated Badge Embed Guide: ${mdPath}`);
}

export function printSummary(
  report: AuditReport,
  outDir?: string,
  opts?: { minScore?: number; verbose?: boolean }
): void {
  const { summary } = report;
  console.log(`\n=== ProdWeld Scorecard: ${report.target.label} ===`);
  console.log(`Score: ${summary.score}/100  Grade: ${summary.grade}  Status: ${summary.status}`);
  if (summary.categorySubscores) {
    const sub = summary.categorySubscores;
    const fmt = (s: { label: string; score: number | null; unverified?: boolean; notRun?: boolean }) =>
      s.unverified
        ? `${s.label} ${s.score ?? 0}/100 (unverified)`
        : s.notRun || s.score === null
          ? `${s.label} N/A (not run)`
          : `${s.label} ${s.score}/100`;
    console.log(
      `Subscores: ${fmt(sub.security)} | ${fmt(sub.packagesReliability)} | ${fmt(sub.accessibilityMobile)} | ${fmt(sub.launchPerf)}`
    );
    const notRun = [sub.security, sub.packagesReliability, sub.accessibilityMobile, sub.launchPerf].filter(
      (s) => !s.unverified && s.notRun
    );
    for (const s of notRun) {
      console.log(`  N/A ${s.label}: ${s.notRunReason ?? 'no auditor for this category executed in this run'}`);
    }
  }
  const mergedNote =
    (summary.corroboratedDuplicatesMerged ?? 0) > 0
      ? ` (${summary.corroboratedDuplicatesMerged} corroborated duplicate${summary.corroboratedDuplicatesMerged === 1 ? '' : 's'} merged across ${report.findings.length} raw findings)`
      : '';
  console.log(
    `P0: ${summary.p0Count} | P1: ${summary.p1Count} | P2: ${summary.p2Count}${mergedNote} | Checks: ${summary.totalChecksEvaluated}`
  );
  const executedAuditors = summary.auditorsPassed + summary.auditorsFailed;
  console.log(`Auditors: ${executedAuditors} of ${summary.auditorsRun} executed (${summary.auditorsPassed} pass, ${summary.auditorsFailed} fail, ${summary.auditorsSkipped} skipped as not applicable or not configured, ${summary.auditorsErrored} error)`);
  if (report.baseline) {
    console.log(formatBaselineSummaryLine(report.baseline));
    if (report.baseline.p0RailProtectedCount > 0) {
      console.log(
        `  Hard P0 Rail: ${report.baseline.p0RailProtectedCount} critical P0 finding${report.baseline.p0RailProtectedCount === 1 ? '' : 's'} cannot be baselined or silenced.`
      );
    }
  }
  if (report.wafBlocked?.blocked) {
    console.log(
      `Note: Target URL was blocked by a bot-protection/WAF challenge (${report.wafBlocked.vendor ?? 'WAF'}: ${report.wafBlocked.indicator}) — audit score is unverified (anti-false-green guard).`
    );
  } else if (
    summary.score === 0 &&
    summary.p0Count === 0 &&
    summary.p1Count === 0 &&
    summary.p2Count === 0 &&
    summary.status === 'FAIL'
  ) {
    if (report.target.url && !report.target.repoPath) {
      console.log(
        `Note: Target URL surface could not be verified (anti-false-green guard prevents a fake 100/100 pass).`
      );
    } else {
      console.log(
        `Note: No scannable application source files were found in this directory (anti-false-green guard prevents a fake 100/100 pass).`
      );
    }
  }

  const keystones = report.keystoneFixes ?? [];
  const findings = report.findings ?? [];
  if (keystones.length > 0) {
    console.log(`\nTop Priority Keystones (fix first):`);
    for (const k of keystones.slice(0, 3)) {
      const breaks =
        k.chainsBrokenCount > 0
          ? ` — breaks ${k.chainsBrokenCount} chain${k.chainsBrokenCount === 1 ? '' : 's'}`
          : '';
      console.log(`  • [${k.highestSeverity}] ${k.target}${breaks}: ${k.summary}`);
    }
  }
  if (findings.length > 0) {
    const groups = groupFindingsForHumanView(findings, {
      maxPerClass: 3,
      verbose: opts?.verbose
    });
    const heading = opts?.verbose
      ? `\nAll Findings (verbose — ${findings.length} ungrouped):`
      : `\nTop Failing Findings:`;
    console.log(heading);
    let shownCount = 0;
    for (const g of groups) {
      for (const f of g.shownFindings) {
        const loc = f.filePath
          ? `${f.filePath}${f.line ? `:${f.line}` : ''}`
          : f.url
            ? f.url
            : 'repo';
        console.log(`  • [${f.severity}] [${getPlainAuditorLabel(f.auditorId)}] ${f.bugClass} (${loc}): ${f.title}`);
        shownCount += 1;
      }
      if (g.hiddenCount > 0) {
        console.log(`    ↳ ${g.summarySuffix} — pass --verbose to expand`);
      }
    }
    if (!opts?.verbose && shownCount < findings.length && !groups.some((g) => g.hiddenCount > 0)) {
      console.log(
        outDir
          ? `  … +${findings.length - shownCount} more finding${findings.length - shownCount === 1 ? '' : 's'} in scorecard.html`
          : `  … +${findings.length - shownCount} more finding${findings.length - shownCount === 1 ? '' : 's'} (pass --out <dir> or --verbose for full report)`
      );
    }
  }

  const diagnosticWarnings = report.diagnosticWarnings ?? [];
  if (diagnosticWarnings.length > 0) {
    console.log(`\nSelf-Check Advisories (non-blocking — score unchanged):`);
    for (const w of diagnosticWarnings.slice(0, 5)) {
      console.log(`  • [${w.code}] ${w.message}`);
      console.log(`    Tip: ${w.guidance}`);
    }
    if (diagnosticWarnings.length > 5) {
      console.log(`  … +${diagnosticWarnings.length - 5} more advisory note${diagnosticWarnings.length - 5 === 1 ? '' : 's'}`);
    }
  }

  const coverageWarnings = report.coverageWarnings ?? [];
  if (coverageWarnings.length > 0) {
    console.log(`\nCoverage Advisories:`);
    for (const w of coverageWarnings.slice(0, 5)) {
      console.log(`  • [${w.code}] ${w.message}`);
    }
    if (coverageWarnings.length > 5) {
      console.log(`  … +${coverageWarnings.length - 5} more coverage note${coverageWarnings.length - 5 === 1 ? '' : 's'}`);
    }
  }

  if (outDir) {
    console.log(`\nArtifacts: ${outDir}`);
    if (report.baseline) {
      const scoreBelowMin = opts?.minScore !== undefined && summary.score < opts.minScore;
      if (report.baseline.passed && !scoreBelowMin) {
        console.log(`Next: baseline gate PASS (real repo score preserved) — open ${path.join(outDir, 'scorecard.html')}\n`);
      } else if (scoreBelowMin) {
        console.log(`Next: threshold gate FAIL (score ${summary.score}/100 < minScore ${opts!.minScore}) — open ${path.join(outDir, 'scorecard.html')}\n`);
      } else {
        console.log(`Next: baseline gate FAIL — open ${path.join(outDir, 'scorecard.html')}  |  preview safe fixes: prodweld autofix .\n`);
      }
    } else if (summary.status === 'FAIL') {
      console.log(`Next: open ${path.join(outDir, 'scorecard.html')}  |  preview safe fixes: prodweld autofix .\n`);
    } else {
      console.log(`Next: all release gates clean — open ${path.join(outDir, 'scorecard.html')}\n`);
    }
  } else {
    console.log(`\nTip: pass --out <dir> to write scorecard.html and scorecard.json`);
    if (report.baseline) {
      const scoreBelowMin = opts?.minScore !== undefined && summary.score < opts.minScore;
      if (report.baseline.passed && !scoreBelowMin) {
        console.log(`Next: baseline gate PASS (real repo score preserved).\n`);
      } else if (scoreBelowMin) {
        console.log(`Next: threshold gate FAIL (score ${summary.score}/100 < minScore ${opts!.minScore}).\n`);
      } else {
        console.log(`Next: baseline gate FAIL — preview safe fixes: prodweld autofix .\n`);
      }
    } else if (summary.status === 'FAIL') {
      console.log(`Next: preview safe fixes: prodweld autofix .\n`);
    } else {
      console.log(`Next: all gates clean.\n`);
    }
  }
}

export function printPublicUsage(): void {
  console.log(`ProdWeld CLI — Anti-False-Green Pre-Deploy Audit Engine

Core Developer Commands:
  check:fast [repoPath]       Fast static repo audit (<10s: secrets, RLS, injection, auth, CI)
  check:push [repoPath]       Pre-push audit (+ supply-chain, optional --online CVEs / --semgrep)
  check:release [options]     Full repo + live URL/static browser audit (--repo, --url, --dir)
  autofix <repoPath>          Preview or apply deterministic verified fixes (--apply)
  mcp [--profile full|agent]  Start local stdio MCP server (18-tool full or 3-tool --profile agent)
  bench:verify [--json]       Verify local WeldBench regression scorecard integrity

Options:
  --version, -v               Print installed ProdWeld CLI version
  --help, -h                  Show core developer commands
  --help-all                  Show all public developer, CI, guardrail, and verification commands
`);
}

export function printPublicFullUsage(): void {
  console.log(`ProdWeld CLI — Full Developer, CI & Verification Command Reference

Core Developer Commands:
  --version, -v
  check:fast [repoPath] [--baseline [path]] [--update-baseline [path]] [--changed-files a,b] [--base-ref ref] [--git-history-limit N] [--verify-secrets] [--export-graph] [--strict-cve] [--trust-target-scripts] [--untrusted] [--exclude dir] [--out dir] [--public | --weldshield] [--sarif] [--pr-comment] [--verbose] [--json] [--format audit-exchange-v1] [--exchange-dir dir]
  check:push [repoPath] [--baseline [path]] [--update-baseline [path]] [--changed-files a,b] [--base-ref ref] [--git-history-limit N] [--verify-secrets] [--export-graph] [--strict-cve] [--trust-target-scripts] [--untrusted] [--exclude dir] [--out dir] [--online] [--semgrep] [--public | --weldshield] [--sarif] [--pr-comment] [--verbose] [--json] [--format audit-exchange-v1] [--exchange-dir dir]
  check:release [--repo path] [--url url | --dir staticDir] [--baseline [path]] [--update-baseline [path]] [--routes /,/pricing] [--crawl] [--max-pages N] [--concurrency N] [--browsers chromium,firefox,webkit] [--perf-budget] [--check-print] [--changed-files a,b] [--base-ref ref] [--git-history-limit N] [--verify-secrets] [--export-graph] [--strict-cve] [--bola] [--passive-only] [--trust-target-scripts] [--untrusted] [--exclude dir] [--out dir] [--storage-state path] [--online] [--semgrep] [--public | --weldshield] [--pdf] [--sarif] [--pr-comment] [--fix-plan] [--red-team] [--badge] [--badge-url url] [--webhook url] [--verbose] [--json] [--format audit-exchange-v1] [--exchange-dir dir]
  autofix <repoPath> [--dir staticDir] [--apply]
  mcp [--profile full|agent] [--allowed-root <path>]
  bench:verify [--file <path>] [--json]

Advanced Audit, Guardrails & Verification:
  audit [--repo path] [--tier fast|push|release] [--url url | --dir staticDir] [--baseline [path]] [--update-baseline [path]] [--routes /,/pricing] [--crawl] [--max-pages N] [--concurrency N] [--browsers chromium,firefox,webkit] [--perf-budget] [--check-print] [--exclude dir] [--storage-state path] [--online] [--semgrep] [--export-graph] [--strict-cve] [--bola] [--passive-only] [--trust-target-scripts] [--untrusted] [--public | --weldshield] [--verbose] [--json] [--format audit-exchange-v1] [--exchange-dir dir] [--out path]
  guard [--file <path> | --staged | --stdin-hook <claude|cursor>] [--phase pre-tool|post-edit|pre-commit] [--auto-heal] [--json] [--repo <path>]
  init-hooks --ide <claude|cursor|windsurf|antigravity|git> [--mcp-tool] [--write] [--repo <path>]
  suppress --bug-class <id> --reason "<why>" --owner "<team>" --expires <YYYY-MM-DD> [--file <relPath>] [--repo <path>]
  invariants:infer [--repo <path>] [--out <file>] [--write] [--json]
  invariants:check [--repo <path>] [--invariants <file>] [--strict-cve] [--json]
  patch:rollback --journal <journalId> [--repo <path>] [--force] [--json]
  verify:patch (--patch <file> | --pr <base>..<head>) [--repo <path>] [--repro <cmd> --trust-target-scripts] [--bug-class <id[,id2]>] [--record-exchange] [--fp-bug-class <id>] [--fp-reason "<why>"] [--exchange-dir <path>] [--json]
  keystone:simulate --target <fileOrNodeId[,target2]> [--repo <path>] [--recipe <id[,id2]>] [--strict-cve] [--json]
  canary --url <url> [--www-redirect] [--expect-corp /og-image.png,/verified-badge.svg] [--allowed-origins https://a.com] [--json]
  diff <before.json> <after.json> [--out dir] [--pdf] [--proof-card] [--public]
  --list-rules [--format json] [--exchange-dir dir]
  taxonomy:report [--format json]
  init-client-kit <targetRepoPath>
`);
}

async function runAuditCliCommand(params: {
  mode: 'audit' | 'check:fast' | 'check:push' | 'check:release';
  rest: string[];
}): Promise<void> {
  const { mode } = params;
  const rest = expandEqualsFlags(params.rest);
  const format = parseAuditFormatFlag(rest);
  const rawOut = parseOutPathFlag(rest);
  const exchangeDir = parseExchangeDirFlag(rest);
  const explicitTier = mode === 'audit' ? parseAuditTierFlag(rest) : undefined;
  const wantJson = hasFlag(rest, '--json');
  const wantVerbose = hasFlag(rest, '--verbose');
  const provisionalHasUrlOrDir = hasFlag(rest, '--url') || hasFlag(rest, '--dir');
  const tier: AuditTier =
    mode === 'check:fast'
      ? 'fast'
      : mode === 'check:push'
        ? 'push'
        : mode === 'check:release'
          ? 'release'
          : (explicitTier ?? (provisionalHasUrlOrDir ? 'release' : 'push'));

  validateAuditCliFlags(mode, params.rest, tier);

  const baselineFlags = parseBaselineFlags(params.rest);
  const firstPositional = extractAuditPositionalRepo(params.rest);
  const url = mode === 'audit' && hasFlag(rest, '--url') ? getRequiredFlagValue(rest, '--url') : getFlag(rest, '--url');
  const staticDir = mode === 'audit' && hasFlag(rest, '--dir') ? getRequiredFlagValue(rest, '--dir') : getFlag(rest, '--dir');
  const hasUrlOrDir = Boolean(url || staticDir);

  const explicitRepo =
    mode === 'audit' && hasFlag(rest, '--repo')
      ? getRequiredFlagValue(rest, '--repo')
      : getFlag(rest, '--repo');

  const repoPath =
    mode === 'audit' || mode === 'check:release'
      ? (explicitRepo ?? firstPositional ?? (hasUrlOrDir ? undefined : '.'))
      : (explicitRepo ?? firstPositional ?? '.');

  const baselineFilePath =
    baselineFlags.mode !== 'none'
      ? baselineFlags.explicitPath
        ? path.resolve(baselineFlags.explicitPath)
        : resolveDefaultBaselinePath(repoPath)
      : undefined;
  let loadedBaseline: LegacyBaselineFile | undefined;
  if (baselineFlags.mode === 'check' && baselineFilePath) {
    loadedBaseline = loadLegacyBaseline(baselineFilePath);
  } else if (baselineFlags.mode === 'update' && baselineFilePath && fs.existsSync(baselineFilePath)) {
    loadedBaseline = loadLegacyBaseline(baselineFilePath);
  }

  const label = getFlag(rest, '--label');
  const routes = parseRoutesFlag(getFlag(rest, '--routes'));
  const crawl = hasFlag(rest, '--crawl');
  const cliMaxPages = parseMaxPagesFlag(rest);
  const concurrency = parseConcurrencyFlag(getFlag(rest, '--concurrency'));
  const wantPdf = hasFlag(rest, '--pdf');
  const online = hasFlag(rest, '--online');
  const semgrep = hasFlag(rest, '--semgrep');
  const publicMode = hasPublicModeFlag(rest);
  const wantRedTeam = hasFlag(rest, '--red-team');
  const cliStorageStatePath = parseStorageStateFlag(rest);
  const cliBrowsers = parseBrowsersFlag(rest);
  const cliPerfBudget = hasFlag(rest, '--perf-budget');
  const cliCheckPrint = hasFlag(rest, '--check-print');
  const cliFuzz = hasFlag(rest, '--fuzz');
  const cliFuzzSeed = hasFlag(rest, '--fuzz-seed') ? getRequiredFlagValue(rest, '--fuzz-seed') : undefined;
  const cliPassiveOnly = hasFlag(rest, '--passive-only');
  const changedFiles = parseCsvFlag(getFlag(rest, '--changed-files'));
  const baseRef = hasFlag(rest, '--base-ref') ? getRequiredFlagValue(rest, '--base-ref') : undefined;
  const rawGitLimit = getFlag(rest, '--git-history-limit');
  const gitHistoryLimit =
    rawGitLimit !== undefined && Number.isFinite(Number(rawGitLimit)) && Number(rawGitLimit) >= 0
      ? Math.floor(Number(rawGitLimit))
      : undefined;
  const verifySecrets = hasFlag(rest, '--verify-secrets');
  const exportGraph = hasFlag(rest, '--export-graph');
  const strictCve = hasFlag(rest, '--strict-cve');
  const bola = hasFlag(rest, '--bola');
  const trustTargetScripts = hasFlag(rest, '--trust-target-scripts');
  const tenantAToken = getFlag(rest, '--tenant-a-token');
  const tenantBToken = getFlag(rest, '--tenant-b-token');
  const previewUrl = getFlag(rest, '--preview-url');
  const previewBypassHeaderName = getFlag(rest, '--preview-bypass-header-name');
  const previewBypassHeaderValue =
    getFlag(rest, '--preview-bypass-header-value') ??
    process.env.PRODWELD_PREVIEW_BYPASS_HEADER_VALUE;

  const cfg = await loadCliRepoConfig(repoPath, rest, tier);
  const effectiveCrawl = tier === 'release' && (crawl || Boolean(cfg.crawl));
  const cfgMaxPages = cfg.maxPages !== undefined ? clampMaxPages(cfg.maxPages) : undefined;
  const maxPages = cliMaxPages ?? cfgMaxPages;
  const effectiveBrowsers = cliBrowsers ?? cfg.browsers;
  const effectivePerfBudget =
    tier === 'release' &&
    (cliPerfBudget || Boolean(cfg.perfBudget) || Boolean(cfg.capabilities?.perfBudget));
  const effectiveCheckPrint =
    tier === 'release' &&
    (cliCheckPrint || Boolean(cfg.checkPrint) || Boolean(cfg.capabilities?.hasPrint));
  const extraExcludes = getAllFlags(rest, '--exclude');
  const ignoreDirs = cfg.ignoreDirs
    ? [...cfg.ignoreDirs, ...extraExcludes]
    : extraExcludes.length > 0
      ? [...DEFAULT_IGNORE_DIRS, ...extraExcludes]
      : undefined;

  const cfgStorageStatePath =
    repoPath && cfg.storageStatePath !== undefined
      ? cfg.storageStatePath.trim().length > 0
        ? path.resolve(path.resolve(repoPath), cfg.storageStatePath)
        : cfg.storageStatePath
      : undefined;
  const storageStatePath = tier === 'release' ? (cliStorageStatePath ?? cfgStorageStatePath) : undefined;

  if (format === 'audit-exchange-v1') {
    const scratchOutDir = fs.mkdtempSync(path.join(os.tmpdir(), 'prodweld-exchange-audit-'));
    let report: AuditReport;
    try {
      report = await runAudit({
        label,
        brand: getFlag(rest, '--brand') ?? cfg.brand ?? 'ProdWeld',
        tier,
        ...(repoPath ? { repoPath } : {}),
        url,
        staticDir,
        routes,
        ...(effectiveCrawl ? { crawl: true } : {}),
        ...(maxPages !== undefined ? { maxPages } : {}),
        concurrency,
        ...(effectiveBrowsers ? { browsers: effectiveBrowsers } : {}),
        ...(effectivePerfBudget ? { perfBudget: true } : {}),
        ...(effectiveCheckPrint ? { checkPrint: true } : {}),
        ...(cliPassiveOnly ? { passiveOnly: true } : {}),
        ...(cliFuzz && !cliPassiveOnly && tier === 'release' ? { fuzz: true } : {}),
        ...(cliFuzzSeed && !cliPassiveOnly ? { fuzzSeed: cliFuzzSeed } : {}),
        ...(changedFiles ? { changedFiles } : {}),
        ...(baseRef ? { baseRef } : {}),
        ...(gitHistoryLimit !== undefined ? { gitHistoryLimit } : {}),
        ...(verifySecrets ? { verifySecrets: true } : {}),
        ...(exportGraph ? { exportGraph: true } : {}),
        ...(strictCve ? { strictCve: true } : {}),
        ...(bola ? { bola: true } : {}),
        trustTargetScripts,
        ...(tenantAToken ? { tenantAToken } : {}),
        ...(tenantBToken ? { tenantBToken } : {}),
        ...(previewUrl ? { previewUrl } : {}),
        ...(previewBypassHeaderName ? { previewBypassHeaderName } : {}),
        ...(previewBypassHeaderValue ? { previewBypassHeaderValue } : {}),
        ...(cfg.capabilities ? { capabilities: cfg.capabilities } : {}),
        online: tier === 'fast' ? false : (online || Boolean(cfg.online)),
        semgrep: tier === 'fast' ? false : (semgrep || Boolean(cfg.semgrep)),
        ...(storageStatePath !== undefined ? { storageStatePath } : {}),
        ...(tier === 'release' && cfg.smokeFlows !== undefined ? { smokeFlows: cfg.smokeFlows } : {}),
        outDir: scratchOutDir,
        ...(ignoreDirs ? { ignoreDirs } : {}),
        ...(cfg.ignoreFiles ? { ignoreFiles: cfg.ignoreFiles } : {})
      });
    } finally {
      fs.rmSync(scratchOutDir, { recursive: true, force: true });
    }

    let exchangeBaselineEval: BaselineEvaluationSummary | undefined;
    let exchangeBaselineWriteSkipped = false;
    if (baselineFlags.mode === 'update' && baselineFilePath) {
      const updated = updateBaselineFromReport(report, {
        filePath: baselineFilePath,
        existing: loadedBaseline,
        ...(repoPath ? { repoRoot: repoPath } : {}),
        ...(strictCve ? { strictCve: true } : {})
      });
      if (isIncompleteOrUnverifiedReport(report)) {
        exchangeBaselineWriteSkipped = true;
      } else {
        saveLegacyBaseline(baselineFilePath, updated.baseline);
      }
      exchangeBaselineEval = updated.summary;
    } else if (baselineFlags.mode === 'check' && baselineFilePath && loadedBaseline) {
      exchangeBaselineEval = evaluateReportAgainstBaseline(report, {
        baseline: loadedBaseline,
        filePath: baselineFilePath,
        ...(repoPath ? { repoRoot: repoPath } : {}),
        ...(strictCve ? { strictCve: true } : {})
      });
    }

    const outputReport = publicMode ? applyWeldShieldPublicTransform(report) : report;
    const ruleCatalog = await buildRuleCatalog({ ...(exchangeDir ? { exchangeDir } : {}) });
    const exchangeReport = assertValidExchangeReport(
      mapAuditReportToExchangeReport(outputReport, { ruleCatalog })
    );

    const minScore = cfg.thresholds?.minScore ?? 0;
    const maxP0 = cfg.thresholds?.maxP0 ?? 0;
    const maxP1 = cfg.thresholds?.maxP1 ?? 0;
    const exchangeScoreBelowMin = Boolean(exchangeBaselineEval && report.summary.score < minScore);

    if (!rawOut) {
      if (exchangeBaselineEval) {
        if (exchangeBaselineWriteSkipped) {
          console.error('Baseline update skipped: scan was incomplete or unverified (existing baseline preserved).');
        }
        console.error(formatBaselineSummaryLine(exchangeBaselineEval));
        if (exchangeScoreBelowMin) {
          console.error(`Threshold gate FAIL: score ${report.summary.score}/100 < configured minScore ${minScore}.`);
        }
      }
      console.log(JSON.stringify(exchangeReport, null, 2));
    } else {
      const hasTrailingSep = rawOut.endsWith('/') || rawOut.endsWith('\\');
      const resolvedOut = path.resolve(rawOut);
      const isExistingDir = fs.existsSync(resolvedOut) && fs.statSync(resolvedOut).isDirectory();
      const targetFile =
        hasTrailingSep || isExistingDir
          ? path.join(resolvedOut, 'audit-exchange.json')
          : resolvedOut;
      fs.mkdirSync(path.dirname(targetFile), { recursive: true });
      fs.writeFileSync(targetFile, `${JSON.stringify(exchangeReport, null, 2)}\n`, 'utf8');
      console.log(`Wrote audit-exchange/v1 report: ${targetFile}`);
      if (exchangeBaselineEval) {
        if (exchangeBaselineWriteSkipped) {
          console.log('Baseline update skipped: scan was incomplete or unverified (existing baseline preserved).');
        }
        console.log(formatBaselineSummaryLine(exchangeBaselineEval));
        if (exchangeScoreBelowMin) {
          console.log(`Threshold gate FAIL: score ${report.summary.score}/100 < configured minScore ${minScore}.`);
        }
      }
    }

    if (exchangeBaselineEval) {
      const unfixedP0 = exchangeBaselineEval.newP0Count + exchangeBaselineEval.p0RailProtectedCount;
      if (
        !exchangeBaselineEval.passed ||
        exchangeScoreBelowMin ||
        unfixedP0 > maxP0 ||
        exchangeBaselineEval.newP1Count > maxP1
      ) {
        process.exitCode = 1;
      }
    } else if (
      report.summary.status === 'FAIL' ||
      report.summary.score < minScore ||
      report.summary.p0Count > maxP0 ||
      report.summary.p1Count > maxP1
    ) {
      process.exitCode = 1;
    }
    return;
  }

  const sbomFlagVal = hasFlag(rest, '--sbom') ? getFlag(rest, '--sbom') : undefined;
  const hasExplicitSbomFile = Boolean(
    sbomFlagVal && !sbomFlagVal.startsWith('--') && /\.(?:json|cdx|xml)$/i.test(sbomFlagVal)
  );
  const needsDiskArtifacts = Boolean(
    rawOut ||
      (tier === 'release' && !wantJson) ||
      wantPdf ||
      rest.includes('--sarif') ||
      rest.includes('--pr-comment') ||
      rest.includes('--fix-plan') ||
      wantRedTeam ||
      exportGraph ||
      (hasFlag(rest, '--sbom') && repoPath && !hasExplicitSbomFile)
  );
  // Never write into the caller's working directory implicitly: without --out, artifacts go to a fresh
  // temp directory whose path is announced (stderr) and printed in the summary.
  const outDir = needsDiskArtifacts
    ? rawOut
      ? path.resolve(rawOut)
      : fs.mkdtempSync(path.join(os.tmpdir(), `prodweld-audit-${tier}-`))
    : undefined;
  if (outDir && !rawOut) {
    console.error(`[ProdWeld] No --out given; writing artifacts to ${outDir} (pass --out <dir> to choose a location).`);
  }
  // With --json, stdout carries only the report JSON; human-readable notices move to stderr.
  const info = (msg: string): void => {
    if (wantJson) console.error(msg);
    else console.log(msg);
  };
  const wantPrComment = rest.includes('--pr-comment');
  const prewarmedContext =
    wantPrComment && repoPath
      ? loadOrRefreshWarmContext(path.resolve(repoPath), {
          ignoreDirs: ignoreDirs ?? DEFAULT_IGNORE_DIRS,
          ignoreFiles: cfg.ignoreFiles ?? []
        })
      : undefined;
  const report = await runAudit({
    label,
    brand: getFlag(rest, '--brand') ?? cfg.brand ?? 'ProdWeld',
    tier,
    ...(repoPath ? { repoPath } : {}),
    url,
    staticDir,
    routes,
    ...(effectiveCrawl ? { crawl: true } : {}),
    ...(maxPages !== undefined ? { maxPages } : {}),
    concurrency,
    ...(effectiveBrowsers ? { browsers: effectiveBrowsers } : {}),
    ...(effectivePerfBudget ? { perfBudget: true } : {}),
    ...(effectiveCheckPrint ? { checkPrint: true } : {}),
    ...(cliPassiveOnly ? { passiveOnly: true } : {}),
    ...(cliFuzz && !cliPassiveOnly && tier === 'release' ? { fuzz: true } : {}),
    ...(cliFuzzSeed && !cliPassiveOnly ? { fuzzSeed: cliFuzzSeed } : {}),
    ...(changedFiles ? { changedFiles } : {}),
    ...(baseRef ? { baseRef } : {}),
    ...(gitHistoryLimit !== undefined ? { gitHistoryLimit } : {}),
    ...(verifySecrets ? { verifySecrets: true } : {}),
    ...(exportGraph ? { exportGraph: true } : {}),
    ...(strictCve ? { strictCve: true } : {}),
    ...(bola ? { bola: true } : {}),
    trustTargetScripts,
    ...(tenantAToken ? { tenantAToken } : {}),
    ...(tenantBToken ? { tenantBToken } : {}),
    ...(previewUrl ? { previewUrl } : {}),
    ...(previewBypassHeaderName ? { previewBypassHeaderName } : {}),
    ...(previewBypassHeaderValue ? { previewBypassHeaderValue } : {}),
    ...(cfg.capabilities ? { capabilities: cfg.capabilities } : {}),
    online: tier === 'fast' ? false : (online || Boolean(cfg.online)),
    semgrep: tier === 'fast' ? false : (semgrep || Boolean(cfg.semgrep)),
    ...(storageStatePath !== undefined ? { storageStatePath } : {}),
    ...(tier === 'release' && cfg.smokeFlows !== undefined ? { smokeFlows: cfg.smokeFlows } : {}),
    ...(outDir ? { outDir } : {}),
    ...(ignoreDirs ? { ignoreDirs } : {}),
    ...(cfg.ignoreFiles ? { ignoreFiles: cfg.ignoreFiles } : {}),
    ...(prewarmedContext ? { warmContext: prewarmedContext } : {})
  });

  let baselineEval: BaselineEvaluationSummary | undefined;
  let baselineWriteSkipped = false;
  if (baselineFlags.mode === 'update' && baselineFilePath) {
    const updated = updateBaselineFromReport(report, {
      filePath: baselineFilePath,
      existing: loadedBaseline,
      ...(repoPath ? { repoRoot: repoPath } : {}),
      ...(strictCve ? { strictCve: true } : {})
    });
    if (isIncompleteOrUnverifiedReport(report)) {
      baselineWriteSkipped = true;
    } else {
      saveLegacyBaseline(baselineFilePath, updated.baseline);
    }
    baselineEval = updated.summary;
    report.baseline = baselineEval;
  } else if (baselineFlags.mode === 'check' && baselineFilePath && loadedBaseline) {
    baselineEval = evaluateReportAgainstBaseline(report, {
      baseline: loadedBaseline,
      filePath: baselineFilePath,
      ...(repoPath ? { repoRoot: repoPath } : {}),
      ...(strictCve ? { strictCve: true } : {})
    });
    report.baseline = baselineEval;
  }

  const outputReport = publicMode ? applyWeldShieldPublicTransform(report) : report;

  if (outDir) {
    fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(path.join(outDir, 'scorecard.json'), JSON.stringify(outputReport, null, 2), 'utf8');
    const html = renderScorecardHtml(outputReport, publicMode ? { publicMode: true } : undefined);
    fs.writeFileSync(path.join(outDir, 'scorecard.html'), html, 'utf8');
    if (wantPdf) {
      const pdfPath = path.join(outDir, 'scorecard.pdf');
      await renderHtmlToPdf(html, pdfPath);
      if (effectiveCheckPrint) {
        const pdfCheck = verifyPdfFile(pdfPath);
        if (!pdfCheck.ok) {
          throw new Error(`PDF quality check failed for ${pdfPath}: ${pdfCheck.issues.join('; ')}`);
        }
      }
    }
    if (rest.includes('--sarif')) {
      fs.writeFileSync(path.join(outDir, 'scorecard.sarif'), renderSarif(outputReport), 'utf8');
    }
    if (wantPrComment) {
      const realDiffEdits: PrRealDiffEdit[] = [];
      if (repoPath && outputReport.findings.length > 0) {
        try {
          const absRepo = path.resolve(repoPath);
          const warm =
            prewarmedContext ??
            loadOrRefreshWarmContext(absRepo, {
              ignoreDirs: ignoreDirs ?? DEFAULT_IGNORE_DIRS,
              ignoreFiles: cfg.ignoreFiles ?? []
            });
          const bundle = await planAutoFixBundle({
            repoRoot: absRepo,
            files: warm.files,
            findings: outputReport.findings,
            appContext: warm.appContext,
            staticDir: staticDir ? path.resolve(staticDir) : undefined
          });
          realDiffEdits.push(...bundle.mergedFileEdits);
        } catch {
          // Fall back gracefully to generic snippets if repo planning is unavailable
        }
      }
      const prRenderOpts = realDiffEdits.length > 0 ? { realDiffEdits } : undefined;
      fs.writeFileSync(
        path.join(outDir, 'pr-comment.md'),
        renderPrCommentMarkdown(outputReport, undefined, prRenderOpts),
        'utf8'
      );
      fs.writeFileSync(
        path.join(outDir, 'pr-review-suggestions.json'),
        `${JSON.stringify(buildPrReviewSuggestionsPayload(outputReport, 10, prRenderOpts), null, 2)}\n`,
        'utf8'
      );
    }
    if (rest.includes('--fix-plan')) {
      fs.writeFileSync(path.join(outDir, 'CURSOR_CLAUDE_FIX_PLAN.md'), renderCursorClaudeFixPlan(outputReport), 'utf8');
    }
    if (wantRedTeam) {
      fs.writeFileSync(path.join(outDir, 'RED_TEAM_HUNT.md'), renderRedTeamHuntPrompt(outputReport), 'utf8');
    }
    if (tier === 'release' && hasFlag(rest, '--badge')) {
      maybeEmitVerifiedBadge(outputReport, outDir, getFlag(rest, '--badge-url'), label, info);
    }
  }
  if (hasFlag(rest, '--sbom') && repoPath) {
    const sbomPath = hasExplicitSbomFile
      ? path.resolve(sbomFlagVal!)
      : path.join(outDir!, 'sbom.cdx.json');
    const repoFiles = collectRepoFiles(path.resolve(repoPath), ignoreDirs ?? DEFAULT_IGNORE_DIRS, cfg.ignoreFiles ?? []);
    const bom = renderCycloneDxSbom(repoFiles, { appName: label ?? report.target.label });
    fs.mkdirSync(path.dirname(sbomPath), { recursive: true });
    fs.writeFileSync(sbomPath, `${JSON.stringify(bom, null, 2)}\n`, 'utf8');
    info(`Generated CycloneDX 1.5 SBOM (${bom.components.length} components): ${sbomPath}`);
  }
  const webhookUrl = getFlag(rest, '--webhook');
  if (webhookUrl) {
    const hookRes = await sendWebhookAlert(webhookUrl, outputReport);
    info(`Webhook alert (${hookRes.kind}): HTTP ${hookRes.status}`);
  }

  const minScore = cfg.thresholds?.minScore ?? 0;
  const maxP0 = cfg.thresholds?.maxP0 ?? 0;
  const maxP1 = cfg.thresholds?.maxP1 ?? 0;
  const baselineScoreBelowMin = Boolean(baselineEval && report.summary.score < minScore);

  if (wantJson) {
    process.stdout.write(`${JSON.stringify(outputReport, null, 2)}\n`);
  } else {
    printSummary(outputReport, outDir, { minScore, verbose: wantVerbose });
    if (baselineWriteSkipped) {
      console.error('Baseline update skipped: scan was incomplete or unverified (existing baseline preserved).');
    }
    if (baselineEval && !outputReport.baseline) {
      console.error(formatBaselineSummaryLine(baselineEval));
      if (baselineEval.p0RailProtectedCount > 0) {
        console.error(
          `  Hard P0 Rail: ${baselineEval.p0RailProtectedCount} critical P0 finding${baselineEval.p0RailProtectedCount === 1 ? '' : 's'} cannot be baselined or silenced.`
        );
      }
      if (baselineScoreBelowMin) {
        console.error(`Threshold gate FAIL: score ${report.summary.score}/100 < configured minScore ${minScore}.`);
      }
    }
  }

  if (baselineEval) {
    const unfixedP0 = baselineEval.newP0Count + baselineEval.p0RailProtectedCount;
    if (
      !baselineEval.passed ||
      baselineScoreBelowMin ||
      unfixedP0 > maxP0 ||
      baselineEval.newP1Count > maxP1
    ) {
      process.exitCode = 1;
    }
  } else if (
    report.summary.status === 'FAIL' ||
    report.summary.score < minScore ||
    report.summary.p0Count > maxP0 ||
    report.summary.p1Count > maxP1
  ) {
    process.exitCode = 1;
  }
}

/**
 * Executes a public MIT CLI command if recognized.
 * Returns true if the command was handled, false if unrecognized (allowing ops CLI to handle internal commands).
 */
export async function dispatchPublicCommand(
  rawArgs: string[],
  options: { onHelpAll?: () => void } = {}
): Promise<boolean> {
  const [command, ...rest] = rawArgs;
  if (!command || command === '--help' || command === '-h' || (command === 'help' && rest.length === 0)) {
    printPublicUsage();
    return true;
  }

  if (command === '--help-all' || command === 'help-all' || hasHelpAllFlag(rest)) {
    if (options.onHelpAll) {
      options.onHelpAll();
    } else {
      printPublicFullUsage();
    }
    return true;
  }

  if (hasHelpFlag(rest) || (command === 'help' && rest.length > 0)) {
    const targetCmd = command === 'help' ? rest[0]! : command;
    if (PUBLIC_CLI_COMMANDS.has(targetCmd)) {
      printPublicFullUsage();
      return true;
    }
    if (options.onHelpAll) {
      return false;
    }
    printPublicUsage();
    return true;
  }

  if (command === '--version' || command === '-v' || command === '-V' || command === 'version') {
    console.log(resolveCliVersion());
    return true;
  }

  if (rawArgs.includes('--list-rules') || command === 'list-rules' || rawArgs.some((a) => a.startsWith('--list-rules='))) {
    const expandedListArgs = expandEqualsFlags(rawArgs);
    let listFormat = 'json';
    let exchangeDir: string | undefined;

    for (let i = 0; i < expandedListArgs.length; i += 1) {
      const arg = expandedListArgs[i]!;
      if (i === 0 && arg === 'list-rules') {
        continue;
      }
      if (arg === '--list-rules') {
        continue;
      }
      if (arg === '--format') {
        const next = expandedListArgs[i + 1];
        if (!next || !next.trim() || next.trim().startsWith('--')) {
          throw new Error('--format requires a non-empty value (allowed: json).');
        }
        if (next.trim() !== 'json') {
          throw new Error(`Unsupported --format "${next.trim()}" for --list-rules. Allowed: json.`);
        }
        listFormat = next.trim();
        i += 1;
        continue;
      }
      if (arg === '--exchange-dir') {
        const next = expandedListArgs[i + 1];
        if (!next || !next.trim() || next.trim().startsWith('--')) {
          throw new Error('--exchange-dir requires a non-empty directory path.');
        }
        exchangeDir = path.resolve(next.trim());
        i += 1;
        continue;
      }
      throw new Error(
        `Conflicting or unsupported argument "${arg}" with --list-rules. Usage: prodweld --list-rules [--format json] [--exchange-dir <dir>]`
      );
    }

    if (listFormat !== 'json') {
      throw new Error(`Unsupported --format "${listFormat}" for --list-rules. Allowed: json.`);
    }
    const ruleCatalog = await buildRuleCatalog({ ...(exchangeDir ? { exchangeDir } : {}) });
    console.log(
      JSON.stringify(
        {
          schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
          ruleCatalog
        },
        null,
        2
      )
    );
    return true;
  }

  if (command === 'audit' || command === 'check:fast' || command === 'check:push' || command === 'check:release') {
    await runAuditCliCommand({ mode: command, rest });
    return true;
  }

  if (command === 'taxonomy:report') {
    const taxArgs = expandEqualsFlags(rest);
    let outputFormat: 'markdown' | 'json' = 'markdown';
    for (let i = 0; i < taxArgs.length; i += 1) {
      const arg = taxArgs[i]!;
      if (arg === '--format') {
        const next = taxArgs[i + 1];
        if (!next || !next.trim() || next.trim().startsWith('--')) {
          throw new Error('--format requires a non-empty value (allowed: json, markdown).');
        }
        const normalized = next.trim().toLowerCase();
        if (normalized === 'json') {
          outputFormat = 'json';
        } else if (normalized === 'markdown' || normalized === 'md') {
          outputFormat = 'markdown';
        } else {
          throw new Error(`Unsupported --format "${next.trim()}" for taxonomy:report. Allowed: json, markdown.`);
        }
        i += 1;
        continue;
      }
      throw new Error(
        `Unsupported argument "${arg}" for taxonomy:report. Usage: prodweld taxonomy:report [--format json]`
      );
    }

    const discovered = await discoverAuditors();
    const auditorIds = discovered.map((a) => a.id);
    const bugClasses = [...new Set(discovered.flatMap((a) => a.bugClasses))];
    const report = evaluateTaxonomyCoverage({ auditorIds, bugClasses });
    if (outputFormat === 'json') {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(renderTaxonomyMarkdown(report));
    }
    return true;
  }

  if (command === 'canary') {
    const targetUrl = getFlag(rest, '--url') ?? (rest[0] && !rest[0].startsWith('--') ? rest[0] : undefined);
    if (!targetUrl) {
      throw new Error('Usage: prodweld canary --url <url> [--www-redirect] [--expect-corp /og-image.png,/verified-badge.svg] [--allowed-origins https://a.com] [--json]');
    }
    const wwwRedirect = hasFlag(rest, '--www-redirect');
    const expectCorp = parseCsvFlag(getFlag(rest, '--expect-corp'));
    const allowedOrigins = parseCsvFlag(getFlag(rest, '--allowed-origins'));
    const jsonMode = hasFlag(rest, '--json');

    const result = await runCanaryCheck({
      url: targetUrl,
      wwwRedirect,
      ...(expectCorp ? { expectCorp } : {}),
      ...(allowedOrigins ? { allowedOrigins } : {})
    });

    if (jsonMode) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(`\n=== ProdWeld Live Canary: ${result.baseUrl} ===`);
      for (const check of result.checks) {
        console.log(`  [${check.ok ? 'PASS' : 'FAIL'}] ${check.name} — ${check.detail}`);
      }
      console.log(result.ok ? '\nALL CANARY CHECKS PASSED.\n' : '\nCANARY CHECK FAILED.\n');
    }
    if (!result.ok) process.exitCode = 1;
    return true;
  }

  if (command === 'autofix') {
    const repoPath = rest[0] && !rest[0].startsWith('--') ? rest[0] : (getFlag(rest, '--repo') ?? '.');
    const cfg = await loadCliRepoConfig(repoPath, rest);
    const apply = rest.includes('--apply');
    const res = await runAutoFixLoop({
      repoPath,
      staticDir: getFlag(rest, '--dir'),
      apply,
      ignoreDirs: cfg.ignoreDirs,
      ignoreFiles: cfg.ignoreFiles
    });
    console.log(`\n=== ProdWeld Auto-Fix (${res.mode}) ===`);
    console.log(`Planned: ${res.plannedFixes.length} | Applied: ${res.appliedFixes.length} | Manual Required: ${res.manualRequired.length}`);
    for (const f of apply ? res.appliedFixes : res.plannedFixes) {
      console.log(`  [${f.kind}] ${f.filePath}: ${f.description}`);
    }
    if (res.resolvedByAutoFix !== undefined) {
      console.log(`Re-verify: ${res.findingsBefore} -> ${res.findingsAfter} findings (${res.resolvedByAutoFix} resolved automatically)\n`);
    } else {
      console.log('Dry-run only. Re-run with --apply to write safe mechanical fixes.\n');
    }
    return true;
  }

  if (command === 'diff') {
    const [beforePath, afterPath] = rest;
    if (!beforePath || !afterPath) {
      throw new Error('Usage: prodweld diff <before.json> <after.json> [--out dir] [--pdf] [--proof-card] [--public]');
    }
    const outDir = path.resolve(getFlag(rest, '--out') ?? path.join('out', 'diff'));
    const before = JSON.parse(fs.readFileSync(path.resolve(beforePath), 'utf8')) as AuditReport;
    const after = JSON.parse(fs.readFileSync(path.resolve(afterPath), 'utf8')) as AuditReport;
    const isPublic = rest.includes('--public');
    const diff = diffReports(
      isPublic ? applyWeldShieldPublicTransform(before) : before,
      isPublic ? applyWeldShieldPublicTransform(after) : after
    );

    fs.mkdirSync(outDir, { recursive: true });
    fs.writeFileSync(path.join(outDir, 'diff-report.json'), JSON.stringify(diff, null, 2), 'utf8');
    const html = renderDiffHtml(diff);
    fs.writeFileSync(path.join(outDir, 'diff-report.html'), html, 'utf8');
    if (rest.includes('--pdf')) {
      await renderHtmlToPdf(html, path.join(outDir, 'diff-report.pdf'));
    }
    if (rest.includes('--proof-card')) {
      const proofModel = buildWeldedShutProofModel({
        mode: 'before-after',
        diff
      });
      const proofOut = await writeWeldedShutProofArtifacts(proofModel, outDir);
      console.log(`Proof Card HTML: ${proofOut.htmlPath}`);
      console.log(`Proof Card Markdown: ${proofOut.markdownPath}`);
      if (proofOut.pngWritten && proofOut.pngPath) {
        console.log(`Proof Card PNG (1200x630): ${proofOut.pngPath}`);
      } else if (proofOut.warning) {
        console.log(`Proof Card Note: ${proofOut.warning}`);
      }
    }

    console.log(`\n=== ProdWeld Diff: ${diff.beforeLabel} -> ${diff.afterLabel} ===`);
    console.log(`Score: ${diff.scoreBefore} -> ${diff.scoreAfter} (${diff.scoreDelta >= 0 ? '+' : ''}${diff.scoreDelta})  Verdict: ${diff.verdict}`);
    console.log(`Resolved: ${diff.resolvedFindings.length} | Remaining: ${diff.remainingFindings.length} | Regressions: ${diff.newRegressions.length}`);
    console.log(`Artifacts: ${outDir}\n`);
    return true;
  }

  if (command === 'suppress') {
    const supArgs = expandEqualsFlags(rest);
    const repoDir = path.resolve(getFlag(supArgs, '--repo') ?? '.');
    const bugClass = getRequiredFlagValue(supArgs, '--bug-class');
    const reason = getRequiredFlagValue(supArgs, '--reason');
    const owner = getFlag(supArgs, '--owner') ?? 'engineering';
    const expiresAt = getRequiredFlagValue(supArgs, '--expires');
    const filePath = getFlag(supArgs, '--file');
    const res = addSuppressionToFile(repoDir, {
      bugClass,
      ...(filePath ? { filePath } : {}),
      reason,
      owner,
      expiresAt
    });
    console.log(
      `Added governed suppression for "${bugClass}" (expires ${expiresAt}) to ${res.filePath} (total: ${res.totalEntries}).`
    );
    return true;
  }

  if (command === 'invariants:infer') {
    const invArgs = expandEqualsFlags(rest);
    const repoPath = path.resolve(getFlag(invArgs, '--repo') ?? '.');
    const outArg = getFlag(invArgs, '--out');
    const write = hasFlag(invArgs, '--write') || Boolean(outArg);
    const jsonMode = hasFlag(invArgs, '--json');
    const cfg = await loadCliRepoConfig(repoPath, invArgs, 'fast');
    const warm = loadOrRefreshWarmContext(repoPath, {
      ignoreDirs: cfg.ignoreDirs,
      ignoreFiles: cfg.ignoreFiles
    });
    const appContext = warm.appContext;
    const report = await runAudit({
      tier: 'fast',
      repoPath,
      brand: cfg.brand ?? 'ProdWeld',
      ignoreDirs: cfg.ignoreDirs,
      ignoreFiles: cfg.ignoreFiles
    });
    const inferred = inferInvariantsFromArcContext({
      appContext,
      compoundChains: report.compoundChains
    });
    let writtenTo: string | undefined;
    if (write) {
      const targetOut = outArg
        ? path.resolve(outArg)
        : path.join(repoPath, 'prodweld.invariants.json');
      writtenTo = writeInvariantsFile(targetOut, inferred).filePath;
    }
    if (jsonMode) {
      console.log(
        JSON.stringify(
          {
            schemaVersion: inferred.schemaVersion,
            contractDigest: inferred.contractDigest,
            invariantsCount: inferred.invariants.length,
            invariantsFile: inferred,
            ...(writtenTo ? { writtenTo } : {})
          },
          null,
          2
        )
      );
    } else {
      console.log(`\n=== ProdWeld Invariants Infer (${inferred.schemaVersion}) ===`);
      console.log(`Inferred: ${inferred.invariants.length} invariant(s) | Digest: ${inferred.contractDigest}`);
      for (const item of inferred.invariants) {
        console.log(`  - [${item.enforcement}] ${item.rule.id} (${item.rule.kind}): ${item.rule.description}`);
      }
      console.log(
        writtenTo
          ? `Written: ${writtenTo}\n`
          : 'Dry-run preview. Re-run with --write to persist prodweld.invariants.json.\n'
      );
    }
    return true;
  }

  if (command === 'invariants:check') {
    const invArgs = expandEqualsFlags(rest);
    const repoPath = path.resolve(getFlag(invArgs, '--repo') ?? '.');
    const invariantsPath = path.resolve(
      getFlag(invArgs, '--invariants') ?? path.join(repoPath, 'prodweld.invariants.json')
    );
    const strictCve = hasFlag(invArgs, '--strict-cve');
    const jsonMode = hasFlag(invArgs, '--json');

    if (!fs.existsSync(invariantsPath) || !fs.statSync(invariantsPath).isFile()) {
      throw new Error(`Invariants file not found: ${invariantsPath}`);
    }
    let parsedRaw: unknown;
    try {
      parsedRaw = JSON.parse(fs.readFileSync(invariantsPath, 'utf8'));
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new Error(`Invalid invariants JSON at "${invariantsPath}": ${detail}`);
    }
    const validated = validateInvariantsFile(parsedRaw);
    if (!validated.ok) {
      throw new Error(`Invalid invariants schema (${invariantsPath}): ${validated.errors.join('; ')}`);
    }

    const cfg = await loadCliRepoConfig(repoPath, invArgs, 'fast');
    const warm = loadOrRefreshWarmContext(repoPath, {
      ignoreDirs: cfg.ignoreDirs,
      ignoreFiles: cfg.ignoreFiles
    });
    const appContext = warm.appContext;
    const report = await runAudit({
      tier: 'fast',
      repoPath,
      brand: cfg.brand ?? 'ProdWeld',
      ignoreDirs: cfg.ignoreDirs,
      ignoreFiles: cfg.ignoreFiles,
      strictCve,
      warmContext: warm
    });
    const evaluation = evaluateInvariants({
      invariantsFile: validated.value,
      appContext,
      compoundChains: report.compoundChains,
      findings: report.findings,
      options: {
        strictCve,
        ...(report.suppressedFindings ? { suppressedFindings: report.suppressedFindings } : {})
      }
    });

    if (jsonMode) {
      console.log(
        JSON.stringify(
          {
            contractDigest: validated.value.contractDigest,
            invariantsPath,
            ...evaluation
          },
          null,
          2
        )
      );
    } else {
      console.log(`\n=== ProdWeld Invariants Check: ${evaluation.passed ? 'PASS' : 'FAIL'} ===`);
      console.log(
        `Rules: ${evaluation.rulesEvaluated} | Blocking: ${evaluation.blockingViolations.length} | Warnings: ${evaluation.warningViolations.length} | Proposed: ${evaluation.proposedViolations.length}`
      );
      for (const v of evaluation.violations) {
        console.log(`  [${v.enforcement.toUpperCase()}][${v.severity}] ${v.invariantId} (${v.target}): ${v.message}`);
      }
      console.log('');
    }
    if (!evaluation.passed) {
      process.exitCode = 1;
    }
    return true;
  }

  if (command === 'patch:rollback') {
    const rbArgs = expandEqualsFlags(rest);
    const repoPath = path.resolve(getFlag(rbArgs, '--repo') ?? '.');
    const jsonMode = hasFlag(rbArgs, '--json');
    const force = hasFlag(rbArgs, '--force');
    const journalArg = getFlag(rbArgs, '--journal') ?? (rbArgs[0] && !rbArgs[0].startsWith('--') ? rbArgs[0] : undefined);
    const journalId = journalArg?.trim();
    if (!journalId) {
      throw new Error('Usage: prodweld patch:rollback --journal <journalId> [--repo <path>] [--force] [--json]');
    }
    if (!/^[A-Za-z0-9._-]+$/.test(journalId) || journalId === '.' || journalId === '..') {
      throw new Error(`Invalid rollback journalId "${journalId}".`);
    }

    const res = rollbackJournalById({
      repoRoot: repoPath,
      journalId,
      force
    });

    if (jsonMode) {
      console.log(JSON.stringify(res, null, 2));
    } else if (res.ok) {
      console.log(`\n=== ProdWeld Patch Rollback: ${res.outcome} ===`);
      console.log(res.reason);
      if (res.restoredFiles.length > 0) {
        console.log(`Restored: ${res.restoredFiles.join(', ')}`);
      }
      if (res.removedFiles.length > 0) {
        console.log(`Removed: ${res.removedFiles.join(', ')}`);
      }
      console.log('');
    } else {
      console.error(`[ProdWeld Rollback ${res.outcome}] ${res.reason}`);
      for (const c of res.conflictedFiles) {
        console.error(`  - ${c.relPath}: ${c.hint}`);
      }
    }

    if (!res.ok) {
      process.exitCode = 1;
    }
    return true;
  }

  if (command === 'verify:patch') {
    const vpArgs = expandEqualsFlags(rest);
    const repoPath = path.resolve(getFlag(vpArgs, '--repo') ?? '.');
    const patchFile = getFlag(vpArgs, '--patch');
    const prRange = getFlag(vpArgs, '--pr');
    const reproCmd = getFlag(vpArgs, '--repro');
    const trustTargetScripts = hasFlag(vpArgs, '--trust-target-scripts');
    const bugClasses = parseCsvFlag(getFlag(vpArgs, '--bug-class') ?? getFlag(vpArgs, '--bug-classes'));
    const recordExchange = hasFlag(vpArgs, '--record-exchange');
    const exchangeDir = parseExchangeDirFlag(vpArgs);
    const fpBugClass = getFlag(vpArgs, '--fp-bug-class');
    const fpReason = getFlag(vpArgs, '--fp-reason');
    const fpAuditor = getFlag(vpArgs, '--fp-auditor') ?? 'vibe-code-structural';
    const fpFile = getFlag(vpArgs, '--fp-file');
    const fpSnippet = getFlag(vpArgs, '--fp-snippet');
    const fpSeverityRaw = (getFlag(vpArgs, '--fp-severity') ?? 'P2').toUpperCase();
    const fpSeverity: 'P0' | 'P1' | 'P2' =
      fpSeverityRaw === 'P0' || fpSeverityRaw === 'P1' ? fpSeverityRaw : 'P2';
    const jsonMode = hasFlag(vpArgs, '--json');
    const tierRaw = getFlag(vpArgs, '--tier');
    const tier = tierRaw === 'push' ? 'push' : 'fast';

    if ((!patchFile && !prRange) || (patchFile && prRange)) {
      throw new Error(
        'Usage: prodweld verify:patch (--patch <file> | --pr <base>..<head>) [--repo <path>] [--repro <cmd> --trust-target-scripts] [--bug-class <id[,id2]>] [--record-exchange] [--fp-bug-class <id>] [--fp-reason "<why>"] [--fp-file <relPath>] [--fp-auditor <id>] [--fp-severity <P0|P1|P2>] [--exchange-dir <path>] [--json]'
      );
    }

    const res = await verifyPatchWithBreaker({
      repoPath,
      ...(patchFile ? { patchFile: path.resolve(patchFile) } : {}),
      ...(prRange ? { prRange } : {}),
      ...(reproCmd ? { reproCmd } : {}),
      trustTargetScripts,
      ...(bugClasses ? { bugClasses } : {}),
      tier,
      recordExchange,
      ...(fpBugClass && fpReason
        ? {
            confirmedFalsePositive: {
              auditorId: fpAuditor,
              ruleId: fpBugClass,
              severity: fpSeverity,
              reason: fpReason,
              snippet: fpSnippet ?? `// confirmed FP via verify:patch for ${fpBugClass}`,
              ...(fpFile ? { target: fpFile } : {})
            }
          }
        : {}),
      ...(exchangeDir ? { exchangeDir } : {})
    });

    if (jsonMode) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`\n=== ProdWeld Patch Breaker Verifier: ${res.verdict} ===`);
      console.log(res.reason);
      console.log(`  Gate 1 (diff-policy):     ${res.gates.diffPolicy.status} — ${res.gates.diffPolicy.detail}`);
      console.log(`  Gate 2 (break-it-proof):  ${res.gates.breakItProof.status} — ${res.gates.breakItProof.detail}`);
      console.log(`  Gate 3 (sibling-sweep):   ${res.gates.siblingSweep.status} — ${res.gates.siblingSweep.detail}`);
      console.log(`  Gate 4 (zero-regression): ${res.gates.zeroRegression.status} — ${res.gates.zeroRegression.detail}`);
      if (res.survivingSiblings.length > 0) {
        console.log('  Surviving untouched sibling files:');
        for (const sib of res.survivingSiblings) {
          console.log(`    - [${sib.severity}] ${sib.bugClass} in ${sib.filePath}${sib.line !== undefined ? `:${sib.line}` : ''}`);
        }
      }
      if (res.newBlockingRegressions.length > 0) {
        console.log('  New blocking P0/P1 regressions:');
        for (const reg of res.newBlockingRegressions) {
          console.log(`    - [${reg.severity}] ${reg.bugClass} in ${reg.filePath ?? 'repo'}${reg.line !== undefined ? `:${reg.line}` : ''}: ${reg.title}`);
        }
      }
      console.log('');
    }

    if (!res.ok) {
      process.exitCode = 1;
    }
    return true;
  }

  if (command === 'keystone:simulate') {
    const simArgs = expandEqualsFlags(rest);
    const repoPath = path.resolve(getFlag(simArgs, '--repo') ?? '.');
    const jsonMode = hasFlag(simArgs, '--json');
    const strictCve = hasFlag(simArgs, '--strict-cve');
    const rawTargets = parseCsvFlag(
      getFlag(simArgs, '--target') ??
        getFlag(simArgs, '--targets') ??
        (simArgs[0] && !simArgs[0].startsWith('--') ? simArgs[0] : undefined)
    );
    if (!rawTargets || rawTargets.length === 0) {
      throw new Error(
        'Usage: prodweld keystone:simulate --target <fileOrNodeId[,target2]> [--repo <path>] [--recipe <id[,id2]>] [--strict-cve] [--json]'
      );
    }
    const recipeIds = parseCsvFlag(getFlag(simArgs, '--recipe') ?? getFlag(simArgs, '--recipes'));

    const cfg = await loadCliRepoConfig(repoPath, simArgs, 'fast');
    const warm = loadOrRefreshWarmContext(repoPath, {
      ignoreDirs: cfg.ignoreDirs,
      ignoreFiles: cfg.ignoreFiles
    });
    const appContext = warm.appContext;
    const report = await runAudit({
      tier: 'fast',
      repoPath,
      brand: cfg.brand ?? 'ProdWeld',
      ignoreDirs: cfg.ignoreDirs,
      ignoreFiles: cfg.ignoreFiles,
      strictCve,
      warmContext: warm
    });

    const simDiff = simulateKeystoneFix({
      findings: report.findings,
      chains: report.compoundChains ?? [],
      targetNodeIds: rawTargets,
      ...(recipeIds ? { recipeIds } : {}),
      appContext,
      results: report.results,
      scoreBefore: report.summary.score,
      strictCve,
      ...(report.target.url ? { liveUrl: report.target.url } : {}),
      ...(report.runtimeMitigation ? { runtimeMitigation: report.runtimeMitigation } : {})
    });

    if (jsonMode) {
      console.log(
        JSON.stringify(
          {
            ...simDiff,
            availableKeystones: (report.keystoneFixes ?? []).slice(0, 5)
          },
          null,
          2
        )
      );
    } else {
      console.log(`\n=== ProdWeld Keystone Counterfactual (${simDiff.simulationKind}) ===`);
      console.log(`Targets: ${simDiff.appliedTargets.join(', ')}`);
      console.log(
        `Chains: ${simDiff.chainsBefore} -> ${simDiff.chainsAfter} | Score: ${simDiff.scoreBefore} -> ${simDiff.scoreAfter} | Chain-Zero: ${simDiff.projectedChainZeroStatus}`
      );
      console.log(`Note: ${simDiff.confidenceNote}\n`);
    }
    return true;
  }

  if (command === 'guard') {
    const guardArgs = expandEqualsFlags(rest);
    const repoPath = path.resolve(getFlag(guardArgs, '--repo') ?? '.');
    const fileFlags = getAllFlags(guardArgs, '--file');
    const staged = hasFlag(guardArgs, '--staged');
    const rawStdinHook = getFlag(guardArgs, '--stdin-hook');
    const stdinHook: 'claude' | 'cursor' | undefined =
      rawStdinHook === 'claude' || rawStdinHook === 'cursor'
        ? rawStdinHook
        : rawStdinHook
          ? (() => {
              throw new Error(`Invalid --stdin-hook "${rawStdinHook}". Allowed: claude, cursor.`);
            })()
          : undefined;
    const rawPhase = getFlag(guardArgs, '--phase');
    if (
      rawPhase !== undefined &&
      rawPhase !== 'pre-tool' &&
      rawPhase !== 'post-edit' &&
      rawPhase !== 'pre-commit'
    ) {
      throw new Error(
        `Invalid --phase "${rawPhase}". Allowed: pre-tool, post-edit, pre-commit.`
      );
    }
    const autoHeal = hasFlag(guardArgs, '--auto-heal');
    const jsonOutput = hasFlag(guardArgs, '--json');
    const rawBudget = getFlag(guardArgs, '--budget-ms');
    const maxLatencyMs =
      rawBudget !== undefined && Number.isFinite(Number(rawBudget)) && Number(rawBudget) > 0
        ? Math.floor(Number(rawBudget))
        : 2000;

    let stdinPaths: string[] = [];
    let stdinPhaseHint: 'pre-tool' | 'post-edit' | undefined;
    let stdinCommandText: string | undefined;
    if (stdinHook) {
      let rawInput = '';
      if (!process.stdin.isTTY) {
        const chunks: Buffer[] = [];
        for await (const chunk of process.stdin) {
          chunks.push(typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk);
        }
        rawInput = Buffer.concat(chunks).toString('utf8');
      }
      const parsed = parseStdinHookPayload(stdinHook, rawInput);
      stdinPaths = parsed.filePaths;
      stdinPhaseHint = parsed.phaseHint;
      stdinCommandText = parsed.commandText;
    }

    const phase: GuardPhase =
      rawPhase === 'pre-tool' || rawPhase === 'post-edit' || rawPhase === 'pre-commit'
        ? rawPhase
        : staged
          ? 'pre-commit'
          : (stdinPhaseHint ?? 'post-edit');
    const mode: GuardMode = autoHeal
      ? 'auto-heal'
      : phase === 'post-edit'
        ? 'suggest'
        : 'block';

    const cfg = await loadCliRepoConfig(repoPath, guardArgs, 'fast');
    const result = await runPreShipGuard({
      repoPath,
      filePaths: [...fileFlags, ...stdinPaths],
      staged,
      phase,
      mode,
      maxLatencyMs,
      commandText: stdinCommandText,
      ignoreDirs: cfg.ignoreDirs,
      ignoreFiles: cfg.ignoreFiles
    });

    if (stdinHook) {
      const hookPayload = formatHookOutputPayload(result, stdinHook);
      if (result.exitCode === 2) {
        console.error(result.diagnosticFeedback);
      }
      console.log(JSON.stringify(hookPayload, null, 2));
    } else if (jsonOutput) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log(result.diagnosticFeedback);
      for (const f of result.findings.slice(0, 10)) {
        console.log(
          `  - [${f.severity}] ${f.bugClass}: ${f.title}${f.filePath ? ` (${f.filePath}${f.line ? `:${f.line}` : ''})` : ''}`
        );
      }
    }

    if (result.exitCode !== 0) {
      process.exitCode = result.exitCode;
    }
    return true;
  }

  if (command === 'mcp') {
    const mcpArgs = expandEqualsFlags(rest);
    const profileRaw = getFlag(mcpArgs, '--profile');
    const profile = profileRaw === 'agent' ? 'agent' : 'full';
    const allowedRootFlag = getFlag(mcpArgs, '--allowed-root');
    startStdioMcpServer(process.stdin, process.stdout, {
      profile,
      ...(allowedRootFlag ? { allowedRoot: path.resolve(allowedRootFlag) } : {})
    });
    return true;
  }

  if (command === 'bench:verify') {
    const verifyArgs = expandEqualsFlags(rest);
    const asJson = hasFlag(verifyArgs, '--json');
    const explicitFile = getFlag(verifyArgs, '--file');
    const bundledWeldBench = path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      'weldBenchPublic.json'
    );
    const defaultCandidates = [
      path.join(process.cwd(), 'apps', 'web', 'src', 'data', 'weldBenchPublic.json'),
      path.join(process.cwd(), 'calibration', 'weldBenchPublic.json'),
      bundledWeldBench
    ];
    const resolvedDefault =
      defaultCandidates.find((candidate) => fs.existsSync(candidate)) ?? defaultCandidates[0]!;
    const targetFile = path.resolve(explicitFile ?? resolvedDefault);
    const errors: string[] = [];

    if (!fs.existsSync(targetFile)) {
      errors.push(`Public WeldBench file not found: ${targetFile}`);
    } else {
      const rawText = fs.readFileSync(targetFile, 'utf8');
      const rawBytes = Buffer.byteLength(rawText, 'utf8');
      const gzipBytes = zlib.gzipSync(Buffer.from(rawText, 'utf8')).byteLength;
      if (rawBytes > PUBLIC_BENCHMARK_MAX_RAW_BYTES) {
        errors.push(`Raw size ${rawBytes} B exceeds ${PUBLIC_BENCHMARK_MAX_RAW_BYTES} B limit.`);
      }
      if (gzipBytes > PUBLIC_BENCHMARK_MAX_GZIP_BYTES) {
        errors.push(`Gzip size ${gzipBytes} B exceeds ${PUBLIC_BENCHMARK_MAX_GZIP_BYTES} B limit.`);
      }

      let parsed: unknown;
      try {
        parsed = JSON.parse(rawText);
      } catch (err) {
        errors.push(`Invalid JSON: ${err instanceof Error ? err.message : String(err)}`);
      }

      if (parsed !== undefined) {
        const schemaCheck = validateWeldBenchPublicScorecard(parsed);
        errors.push(...schemaCheck.errors);

        try {
          assertNoPrivateTerms(rawText, PUBLIC_BENCHMARK_FORBIDDEN_PATTERNS, path.basename(targetFile));
        } catch (err) {
          errors.push(err instanceof Error ? err.message : String(err));
        }

        if (schemaCheck.ok) {
          const card = parsed as WeldBenchPublicScorecard;
          const bundledManifest = path.resolve(
            path.dirname(fileURLToPath(import.meta.url)),
            'weldbench-v2-manifest.json'
          );
          const manifestCandidates = [
            path.join(process.cwd(), 'calibration', 'manifests', 'weldbench-v2-manifest.json'),
            bundledManifest
          ];
          const manifestPath = manifestCandidates.find((candidate) => fs.existsSync(candidate));
          let manifestSha256Verified = false;
          if (!manifestPath) {
            errors.push(
              `Manifest file weldbench-v2-manifest.json not found locally or in CLI bundle; cannot verify manifestSha256.`
            );
          } else {
            const manifestLf = fs.readFileSync(manifestPath, 'utf8').replace(/\r\n/g, '\n');
            const actualSha = crypto.createHash('sha256').update(manifestLf, 'utf8').digest('hex');
            if (actualSha !== card.manifestSha256) {
              errors.push(
                `manifestSha256 mismatch: file has ${card.manifestSha256}, manifest (${path.basename(manifestPath)}) is ${actualSha}.`
              );
            } else {
              manifestSha256Verified = true;
            }
          }
          const minSampleGate = card.methodology?.minSampleGate ?? PUBLIC_BENCHMARK_MIN_SAMPLE_GATE;
          const auditorsMeetingMinSampleGate = card.perAuditor.filter(
            (a) => a.totalPositive >= minSampleGate && a.totalNegative >= minSampleGate
          ).length;
          const auditorsBelowMinSampleGate = card.perAuditor.length - auditorsMeetingMinSampleGate;
          const summary = {
            ok: errors.length === 0,
            file: targetFile,
            schemaVersion: card.schemaVersion,
            verificationMode: 'schema-and-digest-only' as const,
            scope: 'synthetic-unit-regression-fixtures' as const,
            fixturesExecuted: 0,
            manifestSha256Verified,
            rawBytes,
            gzipBytes,
            skippedRepos: card.skippedRepos,
            manifestSha256: card.manifestSha256,
            auditorClasses: card.perAuditor.length,
            minSampleGate,
            auditorsMeetingMinSampleGate,
            auditorsBelowMinSampleGate,
            replayNote:
              'Schema and LF-normalized manifest SHA-256 digest check only (0 fixtures executed). Run `npm run bench:external` in the source repo to replay synthetic fixtures.',
            errors
          };
          if (asJson) {
            console.log(JSON.stringify(summary, null, 2));
          } else if (summary.ok) {
            console.log(
              `WeldBench verification PASS: ${card.schemaVersion} (${rawBytes} B raw / ${gzipBytes} B gzip, ${card.perAuditor.length} auditor classes, manifest ${card.manifestSha256.slice(0, 12)}…, manifestSha256Verified=${manifestSha256Verified})`
            );
            console.log(
              `  Mode: schema-and-digest-only | Scope: synthetic-unit-regression-fixtures | Fixtures executed: 0 (run \`npm run bench:external\` in the source repo to replay synthetic fixtures)`
            );
            console.log(
              `  Min-sample gate (P>=${minSampleGate} & N>=${minSampleGate}): ${auditorsMeetingMinSampleGate} auditor classes meet gate, ${auditorsBelowMinSampleGate} below gate.`
            );
          } else {
            console.error(`WeldBench verification FAIL (${errors.length} issue(s)):`);
            for (const e of errors) console.error(`  - ${e}`);
          }
          if (!summary.ok) process.exitCode = 1;
          return true;
        }
      }
    }

    if (asJson) {
      console.log(
        JSON.stringify(
          {
            ok: false,
            file: targetFile,
            verificationMode: 'schema-and-digest-only' as const,
            scope: 'synthetic-unit-regression-fixtures' as const,
            fixturesExecuted: 0,
            manifestSha256Verified: false,
            errors
          },
          null,
          2
        )
      );
    } else {
      console.error(`WeldBench verification FAIL (${errors.length} issue(s)):`);
      for (const e of errors) console.error(`  - ${e}`);
    }
    process.exitCode = 1;
    return true;
  }

  if (command === 'init-hooks') {
    const hookArgs = expandEqualsFlags(rest);
    const ideRaw = getRequiredFlagValue(hookArgs, '--ide').toLowerCase();
    const validIdes = new Set<IdeHookTarget>(['claude', 'cursor', 'windsurf', 'antigravity', 'git']);
    if (!validIdes.has(ideRaw as IdeHookTarget)) {
      throw new Error(
        `Invalid --ide "${ideRaw}". Allowed: claude, cursor, windsurf, antigravity, git.`
      );
    }
    const ide = ideRaw as IdeHookTarget;
    const write = hasFlag(hookArgs, '--write');
    const useMcpToolPostEdit = hasFlag(hookArgs, '--mcp-tool');
    const repoPath = path.resolve(getFlag(hookArgs, '--repo') ?? '.');
    const guardCommandPrefix = write ? resolveGuardCommandPrefix(repoPath) : undefined;
    const bundle = getHookTemplate(ide, {
      useMcpToolPostEdit,
      ...(guardCommandPrefix ? { guardCommandPrefix } : {})
    });

    if (!write) {
      console.log(`# ${bundle.title} -> ${bundle.targetPath}`);
      console.log(`# ${bundle.description}`);
      if (bundle.fallbackNote) {
        console.log(`# Note: ${bundle.fallbackNote}`);
      }
      console.log(bundle.content);
      return true;
    }

    const outFile = path.join(repoPath, bundle.targetPath);
    fs.mkdirSync(path.dirname(outFile), { recursive: true });
    let finalContent = bundle.content;

    if (bundle.format === 'json' && fs.existsSync(outFile)) {
      try {
        const existingRaw = fs.readFileSync(outFile, 'utf8').replace(/^\uFEFF/, '');
        const existing = JSON.parse(existingRaw) as unknown;
        const incoming = JSON.parse(bundle.content) as Record<string, unknown>;
        if (existing && typeof existing === 'object' && !Array.isArray(existing)) {
          const merged = mergeIdeHooksJson(existing as Record<string, unknown>, incoming);
          finalContent = `${JSON.stringify(merged, null, 2)}\n`;
        }
      } catch {
        // Fallback to clean template write if existing file is unparseable
      }
    }

    fs.writeFileSync(outFile, finalContent, 'utf8');
    if (bundle.format === 'shell') {
      try {
        fs.chmodSync(outFile, 0o755);
      } catch {
        // Windows chmod is a no-op
      }
    }
    console.log(`Wrote ${bundle.title} to ${outFile}`);
    return true;
  }

  if (command === 'init-client-kit') {
    const targetDir = rest[0];
    if (!targetDir) {
      throw new Error('Usage: prodweld init-client-kit <targetRepoPath>');
    }
    const written = installClientKit(path.resolve(targetDir));
    console.log(`Installed ProdWeld client kit (${written.length} files):`);
    for (const f of written) {
      console.log(`  - ${f}`);
    }
    return true;
  }

  return false;
}
