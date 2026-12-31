/**
 * Pure-TypeScript, zero-dependency ISO/IEC 18004 QR Code matrix generator.
 * Supports Byte mode, Error Correction Level M, Versions 1–10 (up to 213 UTF-8 bytes),
 * Reed-Solomon GF(256) with primitive polynomial 0x11d, and mask penalty optimization (0–7).
 */

interface QrVersionSpec {
  readonly version: number;
  readonly byteCapacity: number;
  readonly ecCodewordsPerBlock: number;
  readonly group1Blocks: number;
  readonly group1DataCodewords: number;
  readonly group2Blocks: number;
  readonly group2DataCodewords: number;
  readonly alignmentCenters: readonly number[];
}

// ISO/IEC 18004 Table 7 / Table 9 / Annex E for Error Correction Level M (format indicator 0b00)
const VERSION_SPECS_M: readonly QrVersionSpec[] = [
  { version: 1, byteCapacity: 14, ecCodewordsPerBlock: 10, group1Blocks: 1, group1DataCodewords: 16, group2Blocks: 0, group2DataCodewords: 0, alignmentCenters: [] },
  { version: 2, byteCapacity: 26, ecCodewordsPerBlock: 16, group1Blocks: 1, group1DataCodewords: 28, group2Blocks: 0, group2DataCodewords: 0, alignmentCenters: [6, 18] },
  { version: 3, byteCapacity: 42, ecCodewordsPerBlock: 26, group1Blocks: 1, group1DataCodewords: 44, group2Blocks: 0, group2DataCodewords: 0, alignmentCenters: [6, 22] },
  { version: 4, byteCapacity: 62, ecCodewordsPerBlock: 18, group1Blocks: 2, group1DataCodewords: 32, group2Blocks: 0, group2DataCodewords: 0, alignmentCenters: [6, 26] },
  { version: 5, byteCapacity: 84, ecCodewordsPerBlock: 24, group1Blocks: 2, group1DataCodewords: 43, group2Blocks: 0, group2DataCodewords: 0, alignmentCenters: [6, 30] },
  { version: 6, byteCapacity: 106, ecCodewordsPerBlock: 16, group1Blocks: 4, group1DataCodewords: 27, group2Blocks: 0, group2DataCodewords: 0, alignmentCenters: [6, 34] },
  { version: 7, byteCapacity: 122, ecCodewordsPerBlock: 18, group1Blocks: 4, group1DataCodewords: 31, group2Blocks: 0, group2DataCodewords: 0, alignmentCenters: [6, 22, 38] },
  { version: 8, byteCapacity: 152, ecCodewordsPerBlock: 22, group1Blocks: 2, group1DataCodewords: 38, group2Blocks: 2, group2DataCodewords: 39, alignmentCenters: [6, 24, 42] },
  { version: 9, byteCapacity: 180, ecCodewordsPerBlock: 22, group1Blocks: 3, group1DataCodewords: 36, group2Blocks: 2, group2DataCodewords: 37, alignmentCenters: [6, 26, 46] },
  { version: 10, byteCapacity: 213, ecCodewordsPerBlock: 26, group1Blocks: 4, group1DataCodewords: 43, group2Blocks: 1, group2DataCodewords: 44, alignmentCenters: [6, 28, 50] }
];

// ECC Level M indicator bits in format info (L=01, M=00, Q=11, H=10)
const ECC_LEVEL_M_BITS = 0b00;
const FORMAT_GENERATOR_POLY = 0x537;
const FORMAT_MASK = 0x5412;
const VERSION_GENERATOR_POLY = 0x1f25;
const GF_PRIMITIVE_POLY = 0x11d;

// Precomputed GF(256) antilog/log tables for primitive polynomial 0x11d
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);

(() => {
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) {
      x ^= GF_PRIMITIVE_POLY;
    }
  }
  for (let i = 255; i < 512; i += 1) {
    GF_EXP[i] = GF_EXP[i - 255]!;
  }
})();

function gfMul(a: number, b: number): number {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a]! + GF_LOG[b]!]!;
}

function buildRsGenerator(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i += 1) {
    const next = new Uint8Array(poly.length + 1);
    const root = GF_EXP[i]!;
    for (let j = 0; j < poly.length; j += 1) {
      next[j] = next[j]! ^ poly[j]!;
      next[j + 1] = next[j + 1]! ^ gfMul(poly[j]!, root);
    }
    poly = next;
  }
  return poly;
}

function computeRsErrorCorrection(data: Uint8Array, ecCount: number): Uint8Array {
  const gen = buildRsGenerator(ecCount);
  const work = new Uint8Array(data.length + ecCount);
  work.set(data, 0);

  for (let i = 0; i < data.length; i += 1) {
    const factor = work[i]!;
    if (factor === 0) continue;
    for (let j = 1; j < gen.length; j += 1) {
      work[i + j] = work[i + j]! ^ gfMul(gen[j]!, factor);
    }
  }

  return work.slice(data.length);
}

function selectVersionSpec(byteLength: number): QrVersionSpec {
  for (const spec of VERSION_SPECS_M) {
    if (byteLength <= spec.byteCapacity) {
      return spec;
    }
  }
  throw new Error(
    `QR payload length (${byteLength} bytes) exceeds Version 10-M capacity (213 bytes).`
  );
}

function encodeDataCodewords(bytes: Uint8Array, spec: QrVersionSpec): Uint8Array {
  const totalDataCodewords =
    spec.group1Blocks * spec.group1DataCodewords +
    spec.group2Blocks * spec.group2DataCodewords;
  const totalBits = totalDataCodewords * 8;
  const bits: number[] = [];

  const pushBits = (value: number, count: number): void => {
    for (let i = count - 1; i >= 0; i -= 1) {
      bits.push((value >>> i) & 1);
    }
  };

  // Byte mode indicator: 0100
  pushBits(0b0100, 4);

  // Character count indicator: 8 bits for V1-V9, 16 bits for V10+
  const countBits = spec.version <= 9 ? 8 : 16;
  pushBits(bytes.length, countBits);

  for (const b of bytes) {
    pushBits(b, 8);
  }

  // Terminator: up to 4 zero bits
  const terminatorLen = Math.min(4, totalBits - bits.length);
  pushBits(0, terminatorLen);

  // Pad to next byte boundary
  while (bits.length % 8 !== 0) {
    bits.push(0);
  }

  const codewords = new Uint8Array(totalDataCodewords);
  let cwIndex = 0;
  for (let i = 0; i < bits.length; i += 8) {
    let value = 0;
    for (let j = 0; j < 8; j += 1) {
      value = (value << 1) | bits[i + j]!;
    }
    codewords[cwIndex] = value;
    cwIndex += 1;
  }

  // Alternate pad bytes 0xEC, 0x11
  let padToggle = true;
  while (cwIndex < totalDataCodewords) {
    codewords[cwIndex] = padToggle ? 0xec : 0x11;
    padToggle = !padToggle;
    cwIndex += 1;
  }

  return codewords;
}

function buildFinalCodewords(dataCodewords: Uint8Array, spec: QrVersionSpec): Uint8Array {
  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  let offset = 0;

  for (let b = 0; b < spec.group1Blocks; b += 1) {
    const block = dataCodewords.slice(offset, offset + spec.group1DataCodewords);
    offset += spec.group1DataCodewords;
    dataBlocks.push(block);
    ecBlocks.push(computeRsErrorCorrection(block, spec.ecCodewordsPerBlock));
  }

  for (let b = 0; b < spec.group2Blocks; b += 1) {
    const block = dataCodewords.slice(offset, offset + spec.group2DataCodewords);
    offset += spec.group2DataCodewords;
    dataBlocks.push(block);
    ecBlocks.push(computeRsErrorCorrection(block, spec.ecCodewordsPerBlock));
  }

  const maxDataLen = Math.max(spec.group1DataCodewords, spec.group2DataCodewords);
  const totalEcLen = (spec.group1Blocks + spec.group2Blocks) * spec.ecCodewordsPerBlock;
  const interleaved = new Uint8Array(dataCodewords.length + totalEcLen);
  let pos = 0;

  // Interleave data codewords
  for (let i = 0; i < maxDataLen; i += 1) {
    for (const block of dataBlocks) {
      if (i < block.length) {
        interleaved[pos] = block[i]!;
        pos += 1;
      }
    }
  }

  // Interleave error correction codewords
  for (let i = 0; i < spec.ecCodewordsPerBlock; i += 1) {
    for (const ec of ecBlocks) {
      interleaved[pos] = ec[i]!;
      pos += 1;
    }
  }

  return interleaved;
}

function computeFormatBits(maskId: number): number {
  const data = (ECC_LEVEL_M_BITS << 3) | (maskId & 0x7);
  let rem = data << 10;
  for (let i = 14; i >= 10; i -= 1) {
    if ((rem >>> i) & 1) {
      rem ^= FORMAT_GENERATOR_POLY << (i - 10);
    }
  }
  return ((data << 10) | rem) ^ FORMAT_MASK;
}

function computeVersionBits(version: number): number {
  let rem = version;
  for (let i = 0; i < 12; i += 1) {
    rem = (rem << 1) ^ ((rem >>> 11) * VERSION_GENERATOR_POLY);
  }
  return (version << 12) | rem;
}

function maskCondition(maskId: number, row: number, col: number): boolean {
  switch (maskId) {
    case 0:
      return (row + col) % 2 === 0;
    case 1:
      return row % 2 === 0;
    case 2:
      return col % 3 === 0;
    case 3:
      return (row + col) % 3 === 0;
    case 4:
      return (Math.floor(row / 2) + Math.floor(col / 3)) % 2 === 0;
    case 5:
      return ((row * col) % 2) + ((row * col) % 3) === 0;
    case 6:
      return (((row * col) % 2) + ((row * col) % 3)) % 2 === 0;
    case 7:
      return (((row + col) % 2) + ((row * col) % 3)) % 2 === 0;
    default:
      return false;
  }
}

function createGrid<T>(size: number, fill: T): T[][] {
  return Array.from({ length: size }, () => Array.from({ length: size }, () => fill));
}

function placeFinderPattern(
  modules: boolean[][],
  isFunction: boolean[][],
  topRow: number,
  leftCol: number,
  size: number
): void {
  for (let dr = -1; dr <= 7; dr += 1) {
    for (let dc = -1; dc <= 7; dc += 1) {
      const r = topRow + dr;
      const c = leftCol + dc;
      if (r < 0 || r >= size || c < 0 || c >= size) continue;
      const inOuterRing = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
      const isBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
      const isCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
      modules[r]![c] = inOuterRing && (isBorder || isCenter);
      isFunction[r]![c] = true;
    }
  }
}

function placeAlignmentPattern(
  modules: boolean[][],
  isFunction: boolean[][],
  centerRow: number,
  centerCol: number
): void {
  for (let dr = -2; dr <= 2; dr += 1) {
    for (let dc = -2; dc <= 2; dc += 1) {
      const isDark =
        Math.abs(dr) === 2 || Math.abs(dc) === 2 || (dr === 0 && dc === 0);
      modules[centerRow + dr]![centerCol + dc] = isDark;
      isFunction[centerRow + dr]![centerCol + dc] = true;
    }
  }
}

function drawFormatInfo(
  modules: boolean[][],
  isFunction: boolean[][],
  size: number,
  maskId: number
): void {
  const bits = computeFormatBits(maskId);
  const bitAt = (i: number): boolean => ((bits >>> i) & 1) === 1;

  const setFunc = (r: number, c: number, dark: boolean): void => {
    modules[r]![c] = dark;
    isFunction[r]![c] = true;
  };

  // First copy around top-left finder: LSB (i=0) at (0,8), MSB (i=14) at (8,0)
  for (let i = 0; i <= 5; i += 1) {
    setFunc(i, 8, bitAt(i));
  }
  setFunc(7, 8, bitAt(6));
  setFunc(8, 8, bitAt(7));
  setFunc(8, 7, bitAt(8));
  for (let i = 9; i < 15; i += 1) {
    setFunc(8, 14 - i, bitAt(i));
  }

  // Second copy along top-right and bottom-left finders
  for (let i = 0; i < 8; i += 1) {
    setFunc(8, size - 1 - i, bitAt(i));
  }
  for (let i = 8; i < 15; i += 1) {
    setFunc(size - 15 + i, 8, bitAt(i));
  }
}

function drawVersionInfo(
  modules: boolean[][],
  isFunction: boolean[][],
  size: number,
  version: number
): void {
  if (version < 7) return;
  const bits = computeVersionBits(version);
  for (let i = 0; i < 18; i += 1) {
    const dark = ((bits >>> i) & 1) === 1;
    const a = size - 11 + (i % 3);
    const b = Math.floor(i / 3);
    modules[a]![b] = dark;
    isFunction[a]![b] = true;
    modules[b]![a] = dark;
    isFunction[b]![a] = true;
  }
}

function placeDataModules(
  modules: boolean[][],
  isFunction: boolean[][],
  size: number,
  codewords: Uint8Array
): void {
  let bitIndex = 0;
  const totalBits = codewords.length * 8;
  let goingUp = true;

  for (let rightCol = size - 1; rightCol >= 1; rightCol -= 2) {
    if (rightCol === 6) {
      rightCol = 5;
    }

    for (let step = 0; step < size; step += 1) {
      const row = goingUp ? size - 1 - step : step;
      for (let offset = 0; offset < 2; offset += 1) {
        const col = rightCol - offset;
        if (isFunction[row]![col]) continue;
        let dark = false;
        if (bitIndex < totalBits) {
          const byte = codewords[bitIndex >>> 3]!;
          dark = ((byte >>> (7 - (bitIndex & 7))) & 1) === 1;
          bitIndex += 1;
        }
        modules[row]![col] = dark;
      }
    }

    goingUp = !goingUp;
  }
}

function computeFinderLikePenalty(line: readonly boolean[]): number {
  let penalty = 0;
  const len = line.length;
  // Pattern 1: 1,0,1,1,1,0,1,0,0,0,0 (11 modules)
  // Pattern 2: 0,0,0,0,1,0,1,1,1,0,1 (11 modules)
  for (let i = 0; i <= len - 11; i += 1) {
    const p1 =
      line[i] &&
      !line[i + 1] &&
      line[i + 2] &&
      line[i + 3] &&
      line[i + 4] &&
      !line[i + 5] &&
      line[i + 6] &&
      !line[i + 7] &&
      !line[i + 8] &&
      !line[i + 9] &&
      !line[i + 10];
    const p2 =
      !line[i] &&
      !line[i + 1] &&
      !line[i + 2] &&
      !line[i + 3] &&
      line[i + 4] &&
      !line[i + 5] &&
      line[i + 6] &&
      line[i + 7] &&
      line[i + 8] &&
      !line[i + 9] &&
      line[i + 10];
    if (p1 || p2) {
      penalty += 40;
    }
  }
  return penalty;
}

function scoreMaskPenalty(modules: readonly (readonly boolean[])[]): number {
  const size = modules.length;
  let penalty = 0;

  // Rule 1: 5+ consecutive same-color modules in rows and columns
  // Rule 3: finder-like 1:1:3:1:1 pattern with 4 light modules
  const colBuffer = new Array<boolean>(size);
  for (let r = 0; r < size; r += 1) {
    const row = modules[r]!;
    let runColor = row[0]!;
    let runLen = 1;
    for (let c = 1; c < size; c += 1) {
      if (row[c] === runColor) {
        runLen += 1;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = row[c]!;
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
    penalty += computeFinderLikePenalty(row);
  }

  for (let c = 0; c < size; c += 1) {
    for (let r = 0; r < size; r += 1) {
      colBuffer[r] = modules[r]![c]!;
    }
    let runColor = colBuffer[0]!;
    let runLen = 1;
    for (let r = 1; r < size; r += 1) {
      if (colBuffer[r] === runColor) {
        runLen += 1;
      } else {
        if (runLen >= 5) penalty += 3 + (runLen - 5);
        runColor = colBuffer[r]!;
        runLen = 1;
      }
    }
    if (runLen >= 5) penalty += 3 + (runLen - 5);
    penalty += computeFinderLikePenalty(colBuffer);
  }

  // Rule 2: 2x2 blocks of same color
  for (let r = 0; r < size - 1; r += 1) {
    for (let c = 0; c < size - 1; c += 1) {
      const color = modules[r]![c]!;
      if (
        modules[r]![c + 1] === color &&
        modules[r + 1]![c] === color &&
        modules[r + 1]![c + 1] === color
      ) {
        penalty += 3;
      }
    }
  }

  // Rule 4: proportion of dark modules
  let darkCount = 0;
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      if (modules[r]![c]) darkCount += 1;
    }
  }
  const percent = (darkCount * 100) / (size * size);
  const k = Math.floor(Math.abs(percent - 50) / 5);
  penalty += k * 10;

  return penalty;
}

/**
 * Encodes a UTF-8 string into an ISO/IEC 18004 QR Code matrix (Byte mode, ECC Level M, V1–V10).
 * Returns a square N×N boolean matrix where `true` represents a dark module and `N = 17 + 4 * version`.
 */
export function encodeQrMatrix(text: string): boolean[][] {
  if (typeof text !== 'string') {
    throw new Error('encodeQrMatrix requires a string input.');
  }

  const bytes = new TextEncoder().encode(text);
  const spec = selectVersionSpec(bytes.length);
  const size = 17 + 4 * spec.version;

  const dataCodewords = encodeDataCodewords(bytes, spec);
  const finalCodewords = buildFinalCodewords(dataCodewords, spec);

  const baseModules = createGrid(size, false);
  const isFunction = createGrid(size, false);

  // Finder patterns + 1-module white separators in 3 corners
  placeFinderPattern(baseModules, isFunction, 0, 0, size);
  placeFinderPattern(baseModules, isFunction, 0, size - 7, size);
  placeFinderPattern(baseModules, isFunction, size - 7, 0, size);

  // Timing patterns along row 6 and col 6
  for (let i = 8; i <= size - 9; i += 1) {
    const dark = i % 2 === 0;
    baseModules[6]![i] = dark;
    isFunction[6]![i] = true;
    baseModules[i]![6] = dark;
    isFunction[i]![6] = true;
  }

  // Alignment patterns (skipping the 3 finder corners)
  const centers = spec.alignmentCenters;
  for (const r of centers) {
    for (const c of centers) {
      const overlapsTopLeft = r <= 8 && c <= 8;
      const overlapsTopRight = r <= 8 && c >= size - 9;
      const overlapsBottomLeft = r >= size - 9 && c <= 8;
      if (overlapsTopLeft || overlapsTopRight || overlapsBottomLeft) continue;
      placeAlignmentPattern(baseModules, isFunction, r, c);
    }
  }

  // Reserve format info area & mandatory dark module
  drawFormatInfo(baseModules, isFunction, size, 0);
  baseModules[size - 8]![8] = true;
  isFunction[size - 8]![8] = true;

  // Version info for V7+
  drawVersionInfo(baseModules, isFunction, size, spec.version);

  // Place interleaved data + EC codewords
  placeDataModules(baseModules, isFunction, size, finalCodewords);

  // Evaluate mask patterns 0–7 and select lowest penalty
  let bestMask = 0;
  let bestPenalty = Number.POSITIVE_INFINITY;
  let bestMatrix: boolean[][] = baseModules;

  for (let maskId = 0; maskId < 8; maskId += 1) {
    const candidate = baseModules.map((row) => row.slice());
    for (let r = 0; r < size; r += 1) {
      for (let c = 0; c < size; c += 1) {
        if (!isFunction[r]![c] && maskCondition(maskId, r, c)) {
          candidate[r]![c] = !candidate[r]![c];
        }
      }
    }
    drawFormatInfo(candidate, isFunction, size, maskId);
    const penalty = scoreMaskPenalty(candidate);
    if (penalty < bestPenalty) {
      bestPenalty = penalty;
      bestMask = maskId;
      bestMatrix = candidate;
    }
  }

  void bestMask;
  return bestMatrix;
}
