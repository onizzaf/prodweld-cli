import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';
import {
  ALLOWLISTED_PUBLIC_SPDX,
  PUBLIC_BENCHMARK_FORBIDDEN_PATTERNS,
  PUBLIC_BENCHMARK_MAX_GZIP_BYTES,
  PUBLIC_BENCHMARK_MAX_RAW_BYTES,
  PUBLIC_BENCHMARK_MIN_SAMPLE_GATE,
  PUBLIC_BENCHMARK_SCHEMA_VERSION,
  validateWeldBenchPublicScorecard,
  type PublicPerAuditorSummary,
  type PublicSplitSummary,
  type WeldBenchPublicScorecard
} from '../packages/core/src/calibration/publicBenchmarkSchema.js';
import {
  computeBinaryBenchmarkMetrics,
  WILSON_Z_95,
  type BinaryBenchmarkMetrics
} from '../packages/core/src/calibration/benchmarkMetrics.js';
import { DETERMINISTIC_CODEMOD_CATALOG } from '../packages/core/src/autofix/autofixCatalog.js';
import { assertNoPrivateTerms } from '../packages/core/src/report/sanitization.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

function sha256Lf(text: string): string {
  const normalized = text.replace(/\r\n/g, '\n');
  return crypto.createHash('sha256').update(normalized, 'utf8').digest('hex');
}

function toSplitSummary(m: BinaryBenchmarkMetrics): PublicSplitSummary {
  const gated = computeBinaryBenchmarkMetrics(
    { tp: m.tp, fn: m.fn, fp: m.fp, tn: m.tn },
    { minSampleGate: PUBLIC_BENCHMARK_MIN_SAMPLE_GATE }
  );
  return {
    tp: gated.tp,
    fn: gated.fn,
    fp: gated.fp,
    tn: gated.tn,
    totalPositive: gated.totalPositive,
    totalNegative: gated.totalNegative,
    tpr: gated.tpr,
    fpr: gated.fpr,
    precision: gated.precision,
    f1: gated.f1,
    mcc: gated.mcc,
    youdenJ: gated.youdenJ,
    tprCi95: gated.tprCi95,
    fprCi95: gated.fprCi95,
    precisionCi95: gated.precisionCi95
  };
}

function toPerAuditorSummary(auditorClass: string, m: BinaryBenchmarkMetrics): PublicPerAuditorSummary {
  const gated = computeBinaryBenchmarkMetrics(
    { tp: m.tp, fn: m.fn, fp: m.fp, tn: m.tn },
    { minSampleGate: PUBLIC_BENCHMARK_MIN_SAMPLE_GATE }
  );
  const publicAuditorClass = auditorClass === 'semgrep' ? 'weld-sast' : auditorClass;
  return {
    auditorClass: publicAuditorClass,
    tp: gated.tp,
    fn: gated.fn,
    fp: gated.fp,
    tn: gated.tn,
    totalPositive: gated.totalPositive,
    totalNegative: gated.totalNegative,
    tpr: gated.tpr,
    fpr: gated.fpr,
    mcc: gated.mcc,
    youdenJ: gated.youdenJ,
    tprCi95: gated.tprCi95,
    fprCi95: gated.fprCi95
  };
}

export interface ExportPublicWeldBenchResult {
  outFile: string;
  rawBytes: number;
  gzipBytes: number;
  scorecard: WeldBenchPublicScorecard;
}

export function buildPublicWeldBenchScorecard(repoRoot: string = REPO_ROOT): {
  scorecard: WeldBenchPublicScorecard;
  jsonText: string;
  rawBytes: number;
  gzipBytes: number;
} {
  const externalBenchPath = path.join(repoRoot, 'calibration', 'externalBenchmark.json');
  const corpusManifestPath = path.join(repoRoot, 'calibration', 'manifests', 'weldbench-v2-manifest.json');
  const liveCapsPath = path.join(repoRoot, 'apps', 'web', 'src', 'data', 'liveCapabilities.json');
  const autofixCatalogPath = path.join(repoRoot, 'packages', 'core', 'src', 'autofix', 'autofixCatalog.ts');
  const mcpServerPath = path.join(repoRoot, 'packages', 'core', 'src', 'mcp', 'stdioServer.ts');

  const externalRaw = fs.readFileSync(externalBenchPath, 'utf8');
  const manifestRaw = fs.readFileSync(corpusManifestPath, 'utf8');
  const liveCapsRaw = fs.readFileSync(liveCapsPath, 'utf8');

  const external = JSON.parse(externalRaw) as {
    manifestVersion: string;
    generatedAt: string;
    metrics: {
      totalCases: number;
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
      tprCi95: BinaryBenchmarkMetrics['tprCi95'];
      fprCi95: BinaryBenchmarkMetrics['fprCi95'];
      precisionCi95: BinaryBenchmarkMetrics['precisionCi95'];
      latencyP95Ms: number;
      splitMetrics: {
        devTune: BinaryBenchmarkMetrics;
        heldOutBlind: BinaryBenchmarkMetrics;
      };
      perAuditorMetrics: Record<string, BinaryBenchmarkMetrics>;
    };
  };

  const manifest = JSON.parse(manifestRaw) as {
    schemaVersion: string;
    allowlistedSpdx?: string[];
    skippedRepos?: number;
    entries: Array<{ spdxLicense: string; split: string }>;
  };

  const liveCaps = JSON.parse(liveCapsRaw) as {
    auditorCount: number;
    repoAuditorCount: number;
    urlAuditorCount: number;
    bugClassCount: number;
    codemodCount?: number;
    mcpToolCount?: number;
    corpusV2Configured?: number;
    corpusV2DevTuneCount?: number;
    corpusV2BlindHoldoutCount?: number;
  };

  // Strict SPDX allowlist verification across every corpus entry
  const allowedSet = new Set<string>(ALLOWLISTED_PUBLIC_SPDX);
  for (const entry of manifest.entries) {
    if (!allowedSet.has(entry.spdxLicense)) {
      throw new Error(`Disallowed SPDX license in weldbench-v2-manifest.json: "${entry.spdxLicense}".`);
    }
  }
  const usedSpdx = [...new Set(manifest.entries.map((e) => e.spdxLicense))].sort();
  const skippedRepos = manifest.skippedRepos ?? 0;
  if (skippedRepos !== 0) {
    throw new Error(`Cannot publish WeldBench scorecard with skippedRepos=${skippedRepos}.`);
  }

  // Dynamically derive codemod & MCP tool counts from live capabilities / canonical catalog
  const codemodCount =
    typeof liveCaps.codemodCount === 'number' && Number.isFinite(liveCaps.codemodCount)
      ? liveCaps.codemodCount
      : DETERMINISTIC_CODEMOD_CATALOG.length;
  let mcpToolCount =
    typeof liveCaps.mcpToolCount === 'number' && Number.isFinite(liveCaps.mcpToolCount)
      ? liveCaps.mcpToolCount
      : 18;
  if (typeof liveCaps.mcpToolCount !== 'number' && fs.existsSync(mcpServerPath)) {
    const src = fs.readFileSync(mcpServerPath, 'utf8');
    const toolBlock = /export const MCP_TOOLS[^=]*=\s*\[([\s\S]*?)\n\];/.exec(src);
    if (toolBlock?.[1]) {
      const nameMatches = toolBlock[1].match(/^\s{4}name:\s*'prodweld_[a-z0-9_]+'/gm);
      if (nameMatches && nameMatches.length > 0) {
        mcpToolCount = nameMatches.length;
      }
    }
  }

  const devTunePairs = external.metrics.splitMetrics.devTune.totalPositive;
  const heldOutBlindPairs = external.metrics.splitMetrics.heldOutBlind.totalPositive;
  const corpusV2DevTune =
    liveCaps.corpusV2DevTuneCount ?? manifest.entries.filter((e) => e.split === 'dev-tune').length;
  const corpusV2BlindHoldout =
    liveCaps.corpusV2BlindHoldoutCount ??
    manifest.entries.filter((e) => e.split === 'held-out-blind').length;

  const perAuditor = Object.entries(external.metrics.perAuditorMetrics)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([auditorClass, m]) => toPerAuditorSummary(auditorClass, m));

  const scorecard: WeldBenchPublicScorecard = {
    schemaVersion: PUBLIC_BENCHMARK_SCHEMA_VERSION,
    generatedAt: external.generatedAt,
    manifestVersion: external.manifestVersion,
    corpusManifestVersion: manifest.schemaVersion,
    manifestSha256: sha256Lf(manifestRaw),
    externalBenchSha256: sha256Lf(externalRaw),
    skippedRepos,
    allowlistedSpdx: usedSpdx,
    headline: {
      auditorCount: liveCaps.auditorCount,
      repoAuditorCount: liveCaps.repoAuditorCount,
      urlAuditorCount: liveCaps.urlAuditorCount,
      bugClassCount: liveCaps.bugClassCount,
      codemodCount,
      mcpToolCount,
      totalPairs: external.metrics.totalCases,
      devTunePairs,
      heldOutBlindPairs,
      corpusV2Total: liveCaps.corpusV2Configured ?? manifest.entries.length,
      corpusV2DevTune,
      corpusV2BlindHoldout
    },
    overall: {
      tp: external.metrics.tp,
      fn: external.metrics.fn,
      fp: external.metrics.fp,
      tn: external.metrics.tn,
      tpr: external.metrics.tpr,
      fpr: external.metrics.fpr,
      precision: external.metrics.precision,
      f1: external.metrics.f1,
      mcc: external.metrics.mcc,
      youdenJ: external.metrics.youdenJ,
      tprCi95: external.metrics.tprCi95,
      fprCi95: external.metrics.fprCi95,
      precisionCi95: external.metrics.precisionCi95,
      latencyP95Ms: external.metrics.latencyP95Ms
    },
    splits: {
      devTune: toSplitSummary(external.metrics.splitMetrics.devTune),
      heldOutBlind: toSplitSummary(external.metrics.splitMetrics.heldOutBlind)
    },
    perAuditor,
    methodology: {
      wilsonZ95: WILSON_Z_95,
      blindHoldoutDecoupled: true,
      spdxStrictAllowlist: true,
      minSampleGate: PUBLIC_BENCHMARK_MIN_SAMPLE_GATE,
      formulas: [
        {
          id: 'wilson-95',
          label: '95% Wilson Score CI',
          formula: '(p + z²/2n ± z·√(p(1-p)/n + z²/4n²)) / (1 + z²/n)',
          note: 'Two-sided z = 1.959964; accurate even at 0% or 100% observed rates.'
        },
        {
          id: 'tpr-fpr',
          label: 'TPR & FPR',
          formula: 'TPR = TP / (TP + FN), FPR = FP / (FP + TN)',
          note: 'Vulnerable cases and clean controls are evaluated strictly separately.'
        },
        {
          id: 'youden-j',
          label: 'Youden J',
          formula: 'J = TPR - FPR',
          note: 'Ranges from -1 to +1; prevents gaming by over-flagging clean code.'
        },
        {
          id: 'mcc',
          label: 'Matthews Correlation (MCC)',
          formula: '(TP·TN - FP·FN) / √((TP+FP)(TP+FN)(TN+FP)(TN+FN))',
          note: 'Returns N/A when either class has fewer than 5 samples.'
        }
      ]
    },
    reproduceLocally: {
      cliCommand: 'npx prodweld bench:verify',
      secondaryCommand: 'npm run bench:external',
      artifacts: [
        'calibration/externalBenchmark.json',
        'calibration/manifests/weldbench-v2-manifest.json',
        'apps/web/src/data/weldBenchPublic.json'
      ]
    }
  };

  const validation = validateWeldBenchPublicScorecard(scorecard);
  if (!validation.ok) {
    throw new Error(`Invalid public WeldBench scorecard: ${validation.errors.join(' ')}`);
  }

  const jsonText = `${JSON.stringify(scorecard, null, 2)}\n`;
  assertNoPrivateTerms(jsonText, PUBLIC_BENCHMARK_FORBIDDEN_PATTERNS, 'weldBenchPublic.json');

  const rawBytes = Buffer.byteLength(jsonText, 'utf8');
  const gzipBytes = zlib.gzipSync(Buffer.from(jsonText, 'utf8')).byteLength;
  if (rawBytes > PUBLIC_BENCHMARK_MAX_RAW_BYTES) {
    throw new Error(
      `weldBenchPublic.json exceeds raw budget (${rawBytes} > ${PUBLIC_BENCHMARK_MAX_RAW_BYTES} bytes).`
    );
  }
  if (gzipBytes > PUBLIC_BENCHMARK_MAX_GZIP_BYTES) {
    throw new Error(
      `weldBenchPublic.json exceeds gzip budget (${gzipBytes} > ${PUBLIC_BENCHMARK_MAX_GZIP_BYTES} bytes).`
    );
  }

  return { scorecard, jsonText, rawBytes, gzipBytes };
}

export function exportPublicWeldBench(
  repoRoot: string = REPO_ROOT,
  outFile?: string
): ExportPublicWeldBenchResult {
  const targetFile = path.resolve(
    outFile ?? path.join(repoRoot, 'apps', 'web', 'src', 'data', 'weldBenchPublic.json')
  );
  const { scorecard, jsonText, rawBytes, gzipBytes } = buildPublicWeldBenchScorecard(repoRoot);
  fs.mkdirSync(path.dirname(targetFile), { recursive: true });
  fs.writeFileSync(targetFile, jsonText, 'utf8');
  return { outFile: targetFile, rawBytes, gzipBytes, scorecard };
}

function isMainModule(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return (
      fs.realpathSync(path.resolve(entry)).toLowerCase() ===
      fs.realpathSync(fileURLToPath(import.meta.url)).toLowerCase()
    );
  } catch {
    return false;
  }
}

if (isMainModule()) {
  const result = exportPublicWeldBench();
  console.log(
    `Exported ${result.outFile} (${result.rawBytes} B raw / ${result.gzipBytes} B gzip, ${result.scorecard.perAuditor.length} auditor classes, manifest SHA-256 ${result.scorecard.manifestSha256.slice(0, 12)}…)`
  );
}
