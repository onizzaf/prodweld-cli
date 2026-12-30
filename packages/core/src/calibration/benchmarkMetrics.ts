/**
 * Pure, P7-safe Statistical & Calibration Metrics Engine (`benchmarkMetrics.ts`).
 * Computes 95% Wilson score confidence intervals, null-guarded MCC and Youden J,
 * Brier score, Brier Skill Score (BSS), bootstrap 95% CI, and adaptive-bin ECE.
 *
 * Zero Node built-in, process.*, Buffer.*, or filesystem imports.
 */

export const WILSON_Z_95 = 1.959963984540054;

export interface WilsonConfidenceInterval {
  point: number;
  low: number;
  high: number;
  successes: number;
  trials: number;
}

export interface BinaryBenchmarkMetrics {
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

export interface ProbabilisticPrediction {
  predictedProbability: number;
  actualPositive: boolean;
}

export interface AdaptiveEceBin {
  binIndex: number;
  count: number;
  meanPredicted: number;
  empiricalRate: number;
  absGap: number;
}

export interface CalibrationProbabilityMetrics {
  n: number;
  binCount: number;
  brierScore: number | null;
  brierSkillScore: number | null;
  brierCi95: { low: number; high: number } | null;
  adaptiveEce: number | null;
  bins: AdaptiveEceBin[];
}

export interface AttackChainMetrics {
  n_chains: number;
  tpChains: number;
  fnChains: number;
  fpChains: number;
  chainPrecision: number | null;
  chainRecall: number | null;
  chainF1: number | null;
  stageExactnessPct: number | null;
  liveProofEscalationAccuracy: number | null;
  brierScore: number | null;
  brierSkillScore: number | null;
  brierCi95: { low: number; high: number } | null;
  adaptiveEce: number | null;
  bins: AdaptiveEceBin[];
}

function round6(n: number): number {
  return Number(n.toFixed(6));
}

function clamp01(n: number): number {
  if (!Number.isFinite(n)) return 0;
  return Math.max(0, Math.min(1, n));
}

/**
 * 95% Wilson score confidence interval (clamped [0, 1], returns null when trials === 0).
 */
export function computeWilsonCi95(
  successes: number,
  trials: number,
  z: number = WILSON_Z_95
): WilsonConfidenceInterval | null {
  if (!Number.isFinite(trials) || trials <= 0) return null;
  const n = Math.floor(trials);
  if (n <= 0) return null;
  const k = Math.max(0, Math.min(n, Math.floor(successes)));
  const p = k / n;
  const z2 = z * z;
  const denom = 1 + z2 / n;
  const center = (p + z2 / (2 * n)) / denom;
  const margin = (z * Math.sqrt((p * (1 - p)) / n + z2 / (4 * n * n))) / denom;
  return {
    point: round6(p),
    low: round6(clamp01(center - margin)),
    high: round6(clamp01(center + margin)),
    successes: k,
    trials: n
  };
}

/**
 * Computes confusion-matrix metrics with strict zero-marginal / zero-denominator guards:
 * - `mcc` returns `null` when any marginal sum in the denominator is 0.
 * - `youdenJ` returns `null` when `P === 0 || N === 0`.
 * - Wilson 95% CIs return `null` when `n === 0`.
 */
export function computeBinaryBenchmarkMetrics(
  counts: {
    tp: number;
    fn: number;
    fp: number;
    tn: number;
  },
  opts?: { minSampleGate?: number }
): BinaryBenchmarkMetrics {
  const tp = Math.max(0, Math.floor(counts.tp));
  const fn = Math.max(0, Math.floor(counts.fn));
  const fp = Math.max(0, Math.floor(counts.fp));
  const tn = Math.max(0, Math.floor(counts.tn));

  const totalPositive = tp + fn;
  const totalNegative = tn + fp;
  const predictedPositive = tp + fp;
  const minSamples = opts?.minSampleGate ?? 0;
  const belowMinGate =
    minSamples > 0 && (totalPositive < minSamples || totalNegative < minSamples);

  const tpr = !belowMinGate && totalPositive > 0 ? round6(tp / totalPositive) : null;
  const fpr = !belowMinGate && totalNegative > 0 ? round6(fp / totalNegative) : null;
  const precision = !belowMinGate && predictedPositive > 0 ? round6(tp / predictedPositive) : null;

  let f1: number | null = null;
  if (!belowMinGate && precision !== null && tpr !== null && precision + tpr > 0) {
    f1 = round6((2 * precision * tpr) / (precision + tpr));
  }

  const denomSq = (tp + fp) * (tp + fn) * (tn + fp) * (tn + fn);
  const mcc =
    !belowMinGate && denomSq > 0 ? round6((tp * tn - fp * fn) / Math.sqrt(denomSq)) : null;

  const youdenJ =
    !belowMinGate && tpr !== null && fpr !== null ? round6(tpr - fpr) : null;

  return {
    tp,
    fn,
    fp,
    tn,
    totalPositive,
    totalNegative,
    tpr,
    fpr,
    precision,
    f1,
    mcc,
    youdenJ,
    tprCi95: computeWilsonCi95(tp, totalPositive),
    fprCi95: computeWilsonCi95(fp, totalNegative),
    precisionCi95: computeWilsonCi95(tp, predictedPositive)
  };
}

function createMulberry32(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * Computes Brier score, Brier Skill Score (BSS vs base-rate climatology),
 * deterministic bootstrap 95% CI for Brier score, and adaptive quantile ECE
 * (`5` bins if `n < 100`, `8` bins if `100 <= n < 200`, `10` bins if `n >= 200`).
 */
export function computeCalibrationProbabilityMetrics(
  predictions: readonly ProbabilisticPrediction[],
  opts?: { bootstrapSamples?: number; seed?: number }
): CalibrationProbabilityMetrics {
  const n = predictions.length;
  if (n === 0) {
    return {
      n: 0,
      binCount: 0,
      brierScore: null,
      brierSkillScore: null,
      brierCi95: null,
      adaptiveEce: null,
      bins: []
    };
  }

  const sanitized = predictions.map((p) => ({
    p: clamp01(p.predictedProbability),
    y: p.actualPositive ? 1 : 0
  }));

  const sqErrors = sanitized.map((item) => {
    const diff = item.p - item.y;
    return diff * diff;
  });

  const brier = sqErrors.reduce((acc, v) => acc + v, 0) / n;
  const baseRate = sanitized.reduce((acc, item) => acc + item.y, 0) / n;
  const brierClimatology = baseRate * (1 - baseRate);
  const brierSkillScore =
    brierClimatology > 0 ? round6(1 - brier / brierClimatology) : null;

  // Deterministic bootstrap 95% CI for Brier score
  const resamples = Math.max(100, Math.min(2000, opts?.bootstrapSamples ?? 500));
  const rng = createMulberry32(opts?.seed ?? 0x5057424d);
  const bootMeans: number[] = [];
  for (let r = 0; r < resamples; r++) {
    let sum = 0;
    for (let i = 0; i < n; i++) {
      const idx = Math.floor(rng() * n);
      sum += sqErrors[idx]!;
    }
    bootMeans.push(sum / n);
  }
  bootMeans.sort((a, b) => a - b);
  const lowIdx = Math.max(0, Math.floor(0.025 * (resamples - 1)));
  const highIdx = Math.min(resamples - 1, Math.ceil(0.975 * (resamples - 1)));

  // Adaptive quantile binning: 5 bins if n < 100, 10 bins if n >= 200 (8 for 100..199)
  const targetBins = n < 100 ? 5 : n >= 200 ? 10 : 8;
  const binCount = Math.min(n, targetBins);
  const sortedByProb = [...sanitized].sort((a, b) => a.p - b.p);

  const bins: AdaptiveEceBin[] = [];
  let ece = 0;
  for (let b = 0; b < binCount; b++) {
    const start = Math.floor((b * n) / binCount);
    const end = Math.floor(((b + 1) * n) / binCount);
    const slice = sortedByProb.slice(start, end);
    if (slice.length === 0) continue;
    const meanPredicted = slice.reduce((acc, s) => acc + s.p, 0) / slice.length;
    const empiricalRate = slice.reduce((acc, s) => acc + s.y, 0) / slice.length;
    const absGap = Math.abs(meanPredicted - empiricalRate);
    ece += (slice.length / n) * absGap;
    bins.push({
      binIndex: b,
      count: slice.length,
      meanPredicted: round6(meanPredicted),
      empiricalRate: round6(empiricalRate),
      absGap: round6(absGap)
    });
  }

  return {
    n,
    binCount: bins.length,
    brierScore: round6(brier),
    brierSkillScore,
    brierCi95: {
      low: round6(bootMeans[lowIdx]!),
      high: round6(bootMeans[highIdx]!)
    },
    adaptiveEce: round6(ece),
    bins
  };
}

/**
 * Sparsity-safe attack-chain evaluation metrics combining binary chain precision/recall/F1,
 * stage-order exactness, live-proof escalation accuracy, Brier/BSS, and adaptive quantile ECE.
 */
export function computeAttackChainMetrics(input: {
  tpChains: number;
  fnChains: number;
  fpChains: number;
  exactStageMatches: number;
  totalMatchedChains: number;
  liveEscalationCorrect: number;
  totalLiveEscalations: number;
  predictions: readonly ProbabilisticPrediction[];
  bootstrapSamples?: number;
  seed?: number;
}): AttackChainMetrics {
  const tp = Math.max(0, Math.floor(input.tpChains));
  const fn = Math.max(0, Math.floor(input.fnChains));
  const fp = Math.max(0, Math.floor(input.fpChains));
  const predPos = tp + fp;
  const actualPos = tp + fn;

  const chainPrecision = predPos > 0 ? round6(tp / predPos) : null;
  const chainRecall = actualPos > 0 ? round6(tp / actualPos) : null;
  const chainF1 =
    chainPrecision !== null && chainRecall !== null && chainPrecision + chainRecall > 0
      ? round6((2 * chainPrecision * chainRecall) / (chainPrecision + chainRecall))
      : null;

  const stageExactnessPct =
    input.totalMatchedChains > 0
      ? round6((Math.max(0, input.exactStageMatches) / input.totalMatchedChains) * 100)
      : null;
  const liveProofEscalationAccuracy =
    input.totalLiveEscalations > 0
      ? round6(Math.max(0, input.liveEscalationCorrect) / input.totalLiveEscalations)
      : null;

  const prob = computeCalibrationProbabilityMetrics(input.predictions, {
    bootstrapSamples: input.bootstrapSamples,
    seed: input.seed
  });

  return {
    n_chains: prob.n,
    tpChains: tp,
    fnChains: fn,
    fpChains: fp,
    chainPrecision,
    chainRecall,
    chainF1,
    stageExactnessPct,
    liveProofEscalationAccuracy,
    brierScore: prob.brierScore,
    brierSkillScore: prob.brierSkillScore,
    brierCi95: prob.brierCi95,
    adaptiveEce: prob.adaptiveEce,
    bins: prob.bins
  };
}
