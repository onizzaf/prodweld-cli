import fs from 'node:fs';
import path from 'node:path';
import { launchBrowserSafe } from '../runner/runAudit.js';
import {
  buildWeldedShutProofModel,
  renderWeldedShutMarkdown,
  renderWeldedShutProofHtml,
  type WeldedShutProofModel
} from './weldedShutProof.js';

export {
  buildWeldedShutProofModel,
  renderWeldedShutMarkdown,
  renderWeldedShutProofHtml,
  type WeldedShutProofModel
};

export interface RenderProofPngResult {
  pngWritten: boolean;
  outPngPath?: string;
  warning?: string;
}

/**
 * Renders the 1200x630 OG Welded-Shut Proof PNG via launchBrowserSafe() with
 * graceful degradation when Playwright/Chromium is unavailable (e.g. browserless CLI).
 */
export async function renderWeldedShutProofPng(
  model: WeldedShutProofModel,
  outPngPath: string
): Promise<RenderProofPngResult> {
  let browser: Awaited<ReturnType<typeof launchBrowserSafe>> | undefined;
  try {
    const absOut = path.resolve(outPngPath);
    fs.mkdirSync(path.dirname(absOut), { recursive: true });
    browser = await launchBrowserSafe('chromium');
    const context = await browser.newContext({
      viewport: { width: 1200, height: 630 },
      deviceScaleFactor: 1
    });
    const page = await context.newPage();
    await page.setContent(renderWeldedShutProofHtml(model), { waitUntil: 'load' });
    await page.screenshot({
      path: absOut,
      clip: { x: 0, y: 0, width: 1200, height: 630 }
    });
    await context.close().catch(() => {});
    return { pngWritten: true, outPngPath: absOut };
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    return {
      pngWritten: false,
      warning: `Skipped 1200x630 PNG rendering (HTML + Markdown still written cleanly): ${reason}`
    };
  } finally {
    if (browser) {
      await browser.close().catch(() => {});
    }
  }
}

export async function writeWeldedShutProofArtifacts(
  model: WeldedShutProofModel,
  outDir: string,
  opts: { skipPng?: boolean } = {}
): Promise<{
  htmlPath: string;
  markdownPath: string;
  pngPath?: string;
  pngWritten: boolean;
  warning?: string;
}> {
  const absDir = path.resolve(outDir);
  fs.mkdirSync(absDir, { recursive: true });

  const htmlPath = path.join(absDir, 'welded-shut-proof.html');
  const markdownPath = path.join(absDir, 'welded-shut-proof.md');
  fs.writeFileSync(htmlPath, renderWeldedShutProofHtml(model), 'utf8');
  fs.writeFileSync(markdownPath, renderWeldedShutMarkdown(model), 'utf8');

  if (opts.skipPng) {
    return { htmlPath, markdownPath, pngWritten: false };
  }

  const pngPath = path.join(absDir, 'welded-shut-proof.png');
  const pngRes = await renderWeldedShutProofPng(model, pngPath);
  return {
    htmlPath,
    markdownPath,
    ...(pngRes.pngWritten ? { pngPath } : {}),
    pngWritten: pngRes.pngWritten,
    ...(pngRes.warning ? { warning: pngRes.warning } : {})
  };
}
