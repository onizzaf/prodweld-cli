import fs from 'node:fs';
import path from 'node:path';
import { launchBrowserSafe } from '../runner/runAudit.js';
import { verifyPdfBuffer } from './pdfQualityVerifier.js';

export interface RenderHtmlToPdfOptions {
  /** Verify PDF header, page count, ink density, and mojibake after rendering (default true). */
  verifyQuality?: boolean;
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
    const pdfBuf = await page.pdf({
      path: absOut,
      format: 'Letter',
      printBackground: true,
      margin: { top: '0.4in', right: '0.4in', bottom: '0.4in', left: '0.4in' }
    });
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
