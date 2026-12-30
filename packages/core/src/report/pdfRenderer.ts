import fs from 'node:fs';
import path from 'node:path';
import { launchBrowserSafe } from '../runner/runAudit.js';
import { verifyPdfBuffer } from './pdfQualityVerifier.js';

export interface RenderHtmlToPdfOptions {
  /** Verify PDF header, page count, ink density, and mojibake after rendering (default true). */
  verifyQuality?: boolean;
}

const ASCII_CHROMIUM_LEN = 8;
const PROD_WELD_ASCII = Buffer.from('ProdWeld', 'ascii');
const PROD_WELD_UTF16BE = Buffer.from([
  0x00, 0x50, 0x00, 0x72, 0x00, 0x6f, 0x00, 0x64,
  0x00, 0x57, 0x00, 0x65, 0x00, 0x6c, 0x00, 0x64
]);
const CHROMIUM_LOWER_CODES = [99, 104, 114, 111, 109, 105, 117, 109]; // "chromium"

/**
 * Replaces 8-byte ASCII ("Chromium") and 16-byte UTF-16BE engine identifiers in PDF metadata
 * with equal-length "ProdWeld" bytes so PDF xref byte offsets remain intact and WeldShield
 * never leaks browser-engine strings in client-facing PDFs.
 */
export function scrubPdfEngineMetadata(buf: Buffer): Buffer {
  const out = Buffer.from(buf);
  for (let i = 0; i <= out.length - ASCII_CHROMIUM_LEN; i++) {
    let matched = true;
    for (let j = 0; j < ASCII_CHROMIUM_LEN; j++) {
      const b = out[i + j]!;
      const lower = b >= 65 && b <= 90 ? b + 32 : b;
      if (lower !== CHROMIUM_LOWER_CODES[j]) {
        matched = false;
        break;
      }
    }
    if (matched) {
      PROD_WELD_ASCII.copy(out, i);
      i += ASCII_CHROMIUM_LEN - 1;
    }
  }
  const utf16Len = ASCII_CHROMIUM_LEN * 2;
  for (let i = 0; i <= out.length - utf16Len; i++) {
    let matched = true;
    for (let j = 0; j < ASCII_CHROMIUM_LEN; j++) {
      if (out[i + j * 2] !== 0) {
        matched = false;
        break;
      }
      const b = out[i + j * 2 + 1]!;
      const lower = b >= 65 && b <= 90 ? b + 32 : b;
      if (lower !== CHROMIUM_LOWER_CODES[j]) {
        matched = false;
        break;
      }
    }
    if (matched) {
      PROD_WELD_UTF16BE.copy(out, i);
      i += utf16Len - 1;
    }
  }
  return out;
}

export async function renderHtmlToPdf(
  html: string,
  outPdfPath: string,
  opts: RenderHtmlToPdfOptions = {}
): Promise<string> {
  const absOut = path.resolve(outPdfPath);
  fs.mkdirSync(path.dirname(absOut), { recursive: true });

  const browser = await launchBrowserSafe();
  try {
    const page = await browser.newPage();
    await page.setContent(html, { waitUntil: 'load' });
    const rawPdfBuf = await page.pdf({
      format: 'Letter',
      printBackground: true,
      margin: { top: '0.4in', right: '0.4in', bottom: '0.4in', left: '0.4in' }
    });
    const pdfBuf = scrubPdfEngineMetadata(rawPdfBuf);
    fs.writeFileSync(absOut, pdfBuf);
    if (opts.verifyQuality !== false) {
      const check = verifyPdfBuffer(pdfBuf);
      if (!check.ok) {
        throw new Error(`Rendered PDF failed quality gate (${path.basename(absOut)}): ${check.issues.join('; ')}`);
      }
    }
    return absOut;
  } finally {
    await browser.close();
  }
}
