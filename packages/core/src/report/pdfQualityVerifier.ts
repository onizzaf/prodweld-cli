import fs from 'node:fs';
import zlib from 'node:zlib';
import type { PlaywrightPageLike } from '../types.js';

export interface PdfQualityOptions {
  minPages?: number;
  maxPages?: number;
  minInkPercent?: number;
  maxInkPercent?: number;
  /** Optional PNG rasterization of page 1 (e.g. from Playwright @media print screenshot) */
  rasterPngBuffer?: Buffer;
}

export interface PdfQualityResult {
  ok: boolean;
  pageCount: number;
  inkDensityPercent: number;
  mojibakeMatches: string[];
  issues: string[];
}

const MOJIBAKE_PATTERNS: ReadonlyArray<{ label: string; re: RegExp }> = [
  { label: 'Unicode replacement char (U+FFFD)', re: /\uFFFD/ },
  { label: 'UTF-8 replacement bytes (ï¿½)', re: /ï¿½/ },
  { label: 'Double-encoded UTF-8 punctuation (Ã¢â‚¬)', re: /Ã¢â‚¬/ },
  { label: 'Mangled em-dash/en-dash/arrow (â€”/â€“/â†’)', re: /â€[”™œ˜]|â€”|â€“|â†’/ },
  { label: 'Mangled Latin-1 middle dot/multiply (Â·/Ã—)', re: /Â·|Ã—/ }
];

function paethPredictor(a: number, b: number, c: number): number {
  const p = a + b - c;
  const pa = Math.abs(p - a);
  const pb = Math.abs(p - b);
  const pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
}

/**
 * Pure-TypeScript PNG decoder & ink-density meter (zero external dependencies).
 * Computes foreground ink percentage (pixels whose RGB differs from dominant canvas background).
 */
export function measurePngInkDensity(pngBuf: Buffer): {
  width: number;
  height: number;
  inkDensityPercent: number;
  nonWhitePercent: number;
} {
  if (
    pngBuf.length < 33 ||
    pngBuf[0] !== 0x89 ||
    pngBuf[1] !== 0x50 ||
    pngBuf[2] !== 0x4e ||
    pngBuf[3] !== 0x47
  ) {
    throw new Error('Invalid PNG buffer (missing PNG signature).');
  }

  let offset = 8;
  let width = 0;
  let height = 0;
  let bitDepth = 8;
  let colorType = 2;
  const idatChunks: Buffer[] = [];

  while (offset + 12 <= pngBuf.length) {
    const len = pngBuf.readUInt32BE(offset);
    const type = pngBuf.subarray(offset + 4, offset + 8).toString('ascii');
    const dataStart = offset + 8;
    const dataEnd = dataStart + len;
    if (dataEnd + 4 > pngBuf.length) break;

    if (type === 'IHDR' && len >= 13) {
      width = pngBuf.readUInt32BE(dataStart);
      height = pngBuf.readUInt32BE(dataStart + 4);
      bitDepth = pngBuf[dataStart + 8]!;
      colorType = pngBuf[dataStart + 9]!;
    } else if (type === 'IDAT') {
      idatChunks.push(pngBuf.subarray(dataStart, dataEnd));
    } else if (type === 'IEND') {
      break;
    }
    offset = dataEnd + 4;
  }

  if (width <= 0 || height <= 0 || idatChunks.length === 0 || bitDepth !== 8) {
    throw new Error(`Unsupported PNG format (w=${width}, h=${height}, bitDepth=${bitDepth}, colorType=${colorType}).`);
  }

  const channels =
    colorType === 0 ? 1 : colorType === 2 ? 3 : colorType === 4 ? 2 : colorType === 6 ? 4 : 0;
  if (channels === 0) {
    throw new Error(`Unsupported PNG colorType=${colorType}.`);
  }

  const raw = zlib.inflateSync(Buffer.concat(idatChunks));
  const stride = width * channels;
  const recon = new Uint8Array(height * stride);

  for (let y = 0; y < height; y++) {
    const rowStart = y * (stride + 1);
    const filter = raw[rowStart] ?? 0;
    const dstStart = y * stride;
    for (let x = 0; x < stride; x++) {
      const val = raw[rowStart + 1 + x] ?? 0;
      const a = x >= channels ? recon[dstStart + x - channels]! : 0;
      const b = y > 0 ? recon[dstStart - stride + x]! : 0;
      const c = x >= channels && y > 0 ? recon[dstStart - stride + x - channels]! : 0;
      let out = val;
      if (filter === 1) out = (val + a) & 0xff;
      else if (filter === 2) out = (val + b) & 0xff;
      else if (filter === 3) out = (val + ((a + b) >> 1)) & 0xff;
      else if (filter === 4) out = (val + paethPredictor(a, b, c)) & 0xff;
      recon[dstStart + x] = out;
    }
  }

  // Sample pixels (stride step for speed on tall full-page screenshots)
  const stepY = Math.max(1, Math.floor(height / 400));
  const stepX = Math.max(1, Math.floor(width / 400));
  const bucketCounts = new Map<number, { count: number; r: number; g: number; b: number }>();
  let totalSampled = 0;
  let nonWhite = 0;

  for (let y = 0; y < height; y += stepY) {
    const row = y * stride;
    for (let x = 0; x < width; x += stepX) {
      const idx = row + x * channels;
      const r = recon[idx] ?? 255;
      const g = channels >= 3 ? (recon[idx + 1] ?? r) : r;
      const b = channels >= 3 ? (recon[idx + 2] ?? r) : r;
      totalSampled++;
      if (r < 245 || g < 245 || b < 245) nonWhite++;
      const key = ((r >> 4) << 8) | ((g >> 4) << 4) | (b >> 4);
      const entry = bucketCounts.get(key);
      if (entry) {
        entry.count++;
      } else {
        bucketCounts.set(key, { count: 1, r, g, b });
      }
    }
  }

  let dominant = { count: 0, r: 255, g: 255, b: 255 };
  for (const entry of bucketCounts.values()) {
    if (entry.count > dominant.count) dominant = entry;
  }

  let foreground = 0;
  for (let y = 0; y < height; y += stepY) {
    const row = y * stride;
    for (let x = 0; x < width; x += stepX) {
      const idx = row + x * channels;
      const r = recon[idx] ?? 255;
      const g = channels >= 3 ? (recon[idx + 1] ?? r) : r;
      const b = channels >= 3 ? (recon[idx + 2] ?? r) : r;
      const distSq = (r - dominant.r) ** 2 + (g - dominant.g) ** 2 + (b - dominant.b) ** 2;
      if (distSq > 24 * 24) {
        foreground++;
      }
    }
  }

  const inkDensityPercent = totalSampled > 0 ? Math.round((foreground / totalSampled) * 10000) / 100 : 0;
  const nonWhitePercent = totalSampled > 0 ? Math.round((nonWhite / totalSampled) * 10000) / 100 : 0;
  return { width, height, inkDensityPercent, nonWhitePercent };
}

interface ExtractedPdfStream {
  raw: Buffer;
  latin1: string;
}

const UTF8_REPLACEMENT_BYTES = Buffer.from([0xef, 0xbf, 0xbd]);

function extractPdfStreams(pdfBuf: Buffer): ExtractedPdfStream[] {
  const streams: ExtractedPdfStream[] = [];
  const rawStr = pdfBuf.toString('latin1');
  let searchPos = 0;

  while (searchPos < rawStr.length) {
    const streamIdx = rawStr.indexOf('stream', searchPos);
    if (streamIdx === -1) break;
    const prevCh = streamIdx > 0 ? rawStr[streamIdx - 1] : '\n';
    if (prevCh && !/[\r\n\s>>]/.test(prevCh)) {
      searchPos = streamIdx + 6;
      continue;
    }
    let dataStart = streamIdx + 6;
    if (rawStr[dataStart] === '\r' && rawStr[dataStart + 1] === '\n') dataStart += 2;
    else if (rawStr[dataStart] === '\n' || rawStr[dataStart] === '\r') dataStart += 1;
    else {
      searchPos = streamIdx + 6;
      continue;
    }

    const endIdx = rawStr.indexOf('endstream', dataStart);
    if (endIdx === -1) break;

    let dataEnd = endIdx;
    while (dataEnd > dataStart && (rawStr[dataEnd - 1] === '\n' || rawStr[dataEnd - 1] === '\r')) {
      dataEnd--;
    }

    const dictWindow = rawStr.slice(Math.max(0, streamIdx - 320), streamIdx);
    const isFlate = /\/Filter\s*(?:\[[^\]]*)?\/FlateDecode\b/.test(dictWindow);
    const rawSlice = pdfBuf.subarray(dataStart, dataEnd);

    if (isFlate) {
      try {
        const inflated = zlib.inflateSync(rawSlice);
        streams.push({ raw: inflated, latin1: inflated.toString('latin1') });
      } catch {
        try {
          const inflated = zlib.inflateRawSync(rawSlice);
          streams.push({ raw: inflated, latin1: inflated.toString('latin1') });
        } catch {
          // ignore non-deflate/corrupt binary stream
        }
      }
    } else {
      streams.push({ raw: Buffer.from(rawSlice), latin1: rawSlice.toString('latin1') });
    }

    searchPos = endIdx + 9;
  }

  return streams;
}

function countPdfPages(rawLatin1: string): number {
  const leafPages = rawLatin1.match(/\/Type\s*\/Page\b(?!s)/g);
  const leafCount = leafPages ? leafPages.length : 0;
  if (leafCount > 0) return leafCount;
  const countMatches = [...rawLatin1.matchAll(/\/Type\s*\/Pages[\s\S]{0,240}?\/Count\s+(\d+)/g)];
  let maxCount = 0;
  for (const m of countMatches) {
    const n = Number.parseInt(m[1] ?? '0', 10);
    if (Number.isFinite(n) && n > maxCount) maxCount = n;
  }
  return maxCount;
}

/**
 * Estimates visual ink density (%) directly from decoded PDF page content streams
 * when a PNG screenshot is not supplied (cross-platform zero-dependency fallback).
 * Catches blank white pages (~0% ink) and solid black / corrupted full-page fills (>65% ink or 0% contrast).
 */
function estimatePdfStreamInkDensity(rawLatin1: string, decodedStreams: readonly ExtractedPdfStream[]): number {
  const mediaMatch = /\/MediaBox\s*\[\s*([\d.-]+)\s+([\d.-]+)\s+([\d.-]+)\s+([\d.-]+)\s*\]/.exec(rawLatin1);
  const pageW = mediaMatch ? Math.max(100, Number(mediaMatch[3]) - Number(mediaMatch[1])) : 612;
  const pageH = mediaMatch ? Math.max(100, Number(mediaMatch[4]) - Number(mediaMatch[2])) : 792;
  const pageArea = pageW * pageH;

  let textGlyphArea = 0;
  let vectorInkArea = 0;
  let solidFullBlackFills = 0;
  let xObjectDrawCount = 0;
  let hasAnyForegroundTextOrStroke = false;

  for (const entry of decodedStreams) {
    const stream = entry.latin1;
    if (!/\b(?:BT|Tj|TJ|re|Do|f|S)\b/.test(stream)) continue;

    let fillIsNearBlack = false;
    let currentFontSize = 11;
    let ctmScale = 1;

    for (const rawLine of stream.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line) continue;

      if (line === 'Q') {
        ctmScale = 1;
      }
      const cmMatch = /^([\d.-]+)\s+[\d.-]+\s+[\d.-]+\s+([\d.-]+)\s+[\d.-]+\s+[\d.-]+\s+cm\b/.exec(line);
      if (cmMatch) {
        const sx = Math.abs(Number(cmMatch[1]));
        const sy = Math.abs(Number(cmMatch[2]));
        if (Number.isFinite(sx) && Number.isFinite(sy) && sx > 0.01 && sx <= 4 && sy > 0.01 && sy <= 4) {
          ctmScale = Math.sqrt(sx * sy);
        }
      }

      const gMatch = /^([\d.]+)\s+g\b/.exec(line);
      if (gMatch) {
        fillIsNearBlack = Number(gMatch[1]) < 0.08;
      }
      const rgMatch = /^([\d.]+)\s+([\d.]+)\s+([\d.]+)\s+rg\b/.exec(line);
      if (rgMatch) {
        fillIsNearBlack = Number(rgMatch[1]) < 0.08 && Number(rgMatch[2]) < 0.08 && Number(rgMatch[3]) < 0.08;
      }
      const tfMatch = /\/[A-Za-z0-9_+-]+\s+([\d.]+)\s+Tf\b/.exec(line);
      if (tfMatch) {
        const fsVal = Number(tfMatch[1]);
        if (Number.isFinite(fsVal) && fsVal > 0 && fsVal < 200) currentFontSize = fsVal;
      }

      // Check rectangles filled onto page
      for (const rm of line.matchAll(/([\d.-]+)\s+([\d.-]+)\s+([\d.-]+)\s+([\d.-]+)\s+re\b/g)) {
        const rw = Math.abs(Number(rm[3])) * ctmScale;
        const rh = Math.abs(Number(rm[4])) * ctmScale;
        const area = rw * rh;
        if (area >= pageArea * 0.85) {
          if (fillIsNearBlack) {
            solidFullBlackFills++;
          }
        } else if (area > 4) {
          vectorInkArea += Math.min(area, pageArea * 0.08);
          hasAnyForegroundTextOrStroke = true;
        }
      }

      // Count text runs inside Tj / TJ (actual glyph ink is ~28% of em-box area)
      if (/\b(?:Tj|TJ)\b/.test(line)) {
        let chars = 0;
        for (const lit of line.matchAll(/\(([^)]*)\)/g)) {
          chars += (lit[1] ?? '').length;
        }
        for (const hex of line.matchAll(/<([0-9A-Fa-f]{2,})>/g)) {
          chars += Math.floor((hex[1] ?? '').length / 4) || 1;
        }
        if (chars > 0) {
          hasAnyForegroundTextOrStroke = true;
          const effFs = currentFontSize * ctmScale;
          textGlyphArea += chars * effFs * (effFs * 0.28);
        }
      }

      if (/\/[A-Za-z0-9_+-]+\s+Do\b/.test(line)) {
        xObjectDrawCount++;
      }
    }
  }

  if (solidFullBlackFills > 0 && !hasAnyForegroundTextOrStroke) {
    return 100; // Solid black / corrupted render
  }
  if (!hasAnyForegroundTextOrStroke && xObjectDrawCount === 0) {
    return 0; // Blank white page
  }

  const pageCount = Math.max(1, countPdfPages(rawLatin1));
  const totalCanvasArea = pageArea * pageCount;
  // Form XObjects in Chromium PDFs wrap nested vector/text streams already counted above;
  // add a bounded visual fallback only when XObjects represent raster-only pages.
  const xObjFallbackPct = !hasAnyForegroundTextOrStroke
    ? Math.min(25, (xObjectDrawCount / pageCount) * 8)
    : 0;
  // Cap overlapping UI card background fills so layered dark/light cards don't double-count as solid black
  const cappedVectorArea = Math.min(vectorInkArea * 0.22, totalCanvasArea * 0.28);
  const cappedTextArea = Math.min(textGlyphArea, totalCanvasArea * 0.32);
  const rawPct = ((cappedTextArea + cappedVectorArea) / totalCanvasArea) * 100 + xObjFallbackPct;
  return Math.round(Math.min(100, Math.max(0, rawPct)) * 100) / 100;
}

function scanPdfForMojibake(rawLatin1: string, decodedStreams: readonly ExtractedPdfStream[]): string[] {
  const hits: string[] = [];
  const seen = new Set<string>();

  const checkChunk = (label: string, text: string) => {
    for (const pat of MOJIBAKE_PATTERNS) {
      if (pat.re.test(text)) {
        const key = `${pat.label}::${label}`;
        if (!seen.has(key)) {
          seen.add(key);
          hits.push(`${pat.label} in ${label}`);
        }
      }
    }
  };

  // Check UTF-8 / UTF-16BE replacement characters in PDF metadata strings
  for (const m of rawLatin1.matchAll(/\/(?:Title|Subject|Author|Keywords)\s*\(([^)]{1,300})\)/g)) {
    const rawMeta = Buffer.from(m[1] ?? '', 'latin1');
    if (rawMeta.includes(UTF8_REPLACEMENT_BYTES)) {
      checkChunk('PDF metadata', '\uFFFD');
    }
    checkChunk('PDF metadata', rawMeta.toString('utf8'));
  }

  for (const [idx, entry] of decodedStreams.entries()) {
    const stream = entry.latin1;
    // Only scan text-bearing PDF streams or ToUnicode CMaps
    const isTextStream = /\b(?:BT|Tj|TJ|beginbfchar|beginbfrange)\b/.test(stream);
    if (!isTextStream) continue;

    // 1. Check literal UTF-8 replacement byte sequence 0xEF 0xBF 0xBD (avoids synthetic U+FFFD from single-byte CID glyph IDs)
    if (entry.raw.includes(UTF8_REPLACEMENT_BYTES)) {
      checkChunk(`content stream #${idx + 1}`, '\uFFFD');
    }

    // 2. Check ToUnicode CMap explicit U+FFFD mapping
    if (/\b(?:beginbfchar|beginbfrange)\b/.test(stream) && /<FFFD>/i.test(stream)) {
      checkChunk(`ToUnicode CMap #${idx + 1}`, '\uFFFD');
    }

    // 3. Check decoded UTF-8 text literals for classic Windows-1252-as-UTF-8 mojibake sequences
    const textPieces: string[] = [];
    for (const lit of stream.matchAll(/\(([^()]{1,400})\)/g)) {
      if (lit[1]) {
        const litBuf = Buffer.from(lit[1], 'latin1');
        // Only interpret as UTF-8 when bytes don't contain raw binary control chars
        const utf8Text = litBuf.toString('utf8').replace(/\uFFFD/g, '');
        if (utf8Text.length > 0) textPieces.push(utf8Text);
      }
    }
    const combined = textPieces.join(' ');
    if (combined.length > 0) {
      checkChunk(`content stream #${idx + 1}`, combined);
    }
  }

  return hits;
}

export function verifyPdfBuffer(
  pdfBuf: Buffer,
  opts: PdfQualityOptions = {}
): PdfQualityResult {
  const minPages = opts.minPages ?? 1;
  const maxPages = opts.maxPages ?? 50;
  const minInkPercent = opts.minInkPercent ?? 0.5;
  const maxInkPercent = opts.maxInkPercent ?? 65;
  const issues: string[] = [];

  if (pdfBuf.byteLength < 64 || pdfBuf.subarray(0, 5).toString('ascii') !== '%PDF-') {
    return {
      ok: false,
      pageCount: 0,
      inkDensityPercent: 0,
      mojibakeMatches: [],
      issues: ['Invalid PDF: missing %PDF- magic header or truncated buffer.']
    };
  }

  const rawLatin1 = pdfBuf.toString('latin1');
  if (!rawLatin1.slice(-1024).includes('%%EOF')) {
    issues.push('Invalid PDF: missing %%EOF trailer.');
  }

  const pageCount = countPdfPages(rawLatin1);
  if (pageCount < minPages || pageCount > maxPages) {
    issues.push(`PDF page count ${pageCount} out of sane bounds (${minPages}..${maxPages}).`);
  }

  const decodedStreams = extractPdfStreams(pdfBuf);
  const mojibakeMatches = scanPdfForMojibake(rawLatin1, decodedStreams);
  for (const m of mojibakeMatches) {
    issues.push(`PDF Unicode/mojibake defect: ${m}`);
  }

  let inkDensityPercent: number;
  if (opts.rasterPngBuffer) {
    const pngMetrics = measurePngInkDensity(opts.rasterPngBuffer);
    inkDensityPercent = pngMetrics.inkDensityPercent;
  } else {
    inkDensityPercent = estimatePdfStreamInkDensity(rawLatin1, decodedStreams);
  }

  if (inkDensityPercent < minInkPercent) {
    issues.push(
      `PDF visual ink density ${inkDensityPercent}% is below minimum floor ${minInkPercent}% (likely blank or solid-color corrupted render).`
    );
  } else if (inkDensityPercent > maxInkPercent) {
    issues.push(
      `PDF visual ink density ${inkDensityPercent}% exceeds maximum ceiling ${maxInkPercent}% (likely solid-black or corrupted render).`
    );
  }

  return {
    ok: issues.length === 0,
    pageCount,
    inkDensityPercent,
    mojibakeMatches,
    issues
  };
}

export function verifyPdfFile(
  pdfPath: string,
  opts: PdfQualityOptions = {}
): PdfQualityResult {
  if (!fs.existsSync(pdfPath)) {
    return {
      ok: false,
      pageCount: 0,
      inkDensityPercent: 0,
      mojibakeMatches: [],
      issues: [`PDF file not found: ${pdfPath}`]
    };
  }
  const buf = fs.readFileSync(pdfPath);
  return verifyPdfBuffer(buf, opts);
}

/**
 * Verifies a live page's `@media print` rendering and generated PDF quality using Playwright.
 */
export async function verifyPrintMediaQuality(
  page: PlaywrightPageLike,
  opts: Omit<PdfQualityOptions, 'rasterPngBuffer'> = {}
): Promise<PdfQualityResult> {
  if (!page.emulateMedia || !page.pdf) {
    return {
      ok: false,
      pageCount: 0,
      inkDensityPercent: 0,
      mojibakeMatches: [],
      issues: ['Browser page does not support emulateMedia/pdf for @media print verification.']
    };
  }

  await page.emulateMedia({ media: 'print' });
  try {
    await page.waitForTimeout(100);
    const rasterPngBuffer = await page.screenshot({ fullPage: false });
    const pdfBuffer = await page.pdf({
      format: 'Letter',
      printBackground: true,
      margin: { top: '0.4in', right: '0.4in', bottom: '0.4in', left: '0.4in' }
    });
    return verifyPdfBuffer(pdfBuffer, { ...opts, rasterPngBuffer });
  } finally {
    await page.emulateMedia({ media: 'screen' }).catch(() => {});
  }
}
