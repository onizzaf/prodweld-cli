import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import { findLineNumber, getStrippedCode } from './lexingHelpers.js';
import { getProductionFiles } from '../../runner/posixPathUtils.js';

const AUDITOR_ID = 'media-export-pipeline';
const BUG_UNSAFE_CMD = 'unsafe-media-command-interpolation';
const BUG_UNBOUNDED_SPAWN = 'unbounded-media-process-spawn';
const BUG_UNCLOSED_HANDLE = 'unclosed-media-browser-or-stream';
const BUG_UNVERIFIED_PDF = 'unverified-pdf-export-pipeline';

const CODE_EXT_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs|mts)$/i;
const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|\.git|dist|out|coverage|fixtures|\.next|playwright-report|test-results|__tests__|packages\/core\/src\/auditors)\/|\.(?:test|spec)\.[a-z]+$|\.auditor\.[a-z]+$|\.d\.ts$/i;

const MEDIA_BIN_RE = /\b(?:ffmpeg|ffprobe|gs|ghostscript|soffice|libreoffice|magick|convert)\b/i;
const EXEC_CALL_RE = /\b(?:exec|execSync|childProcess\.exec|childProcess\.execSync|cp\.exec|cp\.execSync)\s*\(/g;
const SPAWN_CALL_RE =
  /\b(?:spawn|spawnSync|execFile|execFileSync|childProcess\.spawn|childProcess\.execFile|cp\.spawn|cp\.execFile)\s*\(/g;
const ALIASED_CP_IMPORT_RE =
  /\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s+as\s+([A-Za-z_$][\w$]*)/g;

const BROWSER_LAUNCH_RE =
  /\b(?:chromium\.launch|firefox\.launch|webkit\.launch|puppeteer\.launch|launchBrowserSafe)\s*\(/g;
const MEDIA_WRITE_STREAM_RE =
  /\bcreateWriteStream\s*\([^)]*(?:\.pdf|\.mp4|\.webm|\.wav|\.mp3|\.png|\.jpg|pdfPath|outPdf|mediaOut|outputPath)/gi;

const PDF_GEN_SIGNAL_RE =
  /(?:from\s+|require\s*\(\s*)['"](?:pdf-lib|jspdf|pdfkit)['"]|\bPDFDocument\.create\s*\(|\bnew\s+jsPDF\s*\(|\bnew\s+PDFDocument\s*\(|\bpage\.pdf\s*\(/;
const PDF_VERIFY_SIGNAL_RE =
  /%PDF-|\bverifyPdfBuffer\b|\bverifyPdfFile\b|\bpdfQualityVerifier\b|\bPDFDocument\.load\b|\bbyteLength\s*>/;

function extractCallWindow(source: string, openParenIdx: number, maxLen = 650): string {
  const limit = Math.min(source.length, openParenIdx + maxLen);
  let depth = 0;
  let quote: string | null = null;
  for (let i = openParenIdx; i < limit; i++) {
    const ch = source[i]!;
    if (quote) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) return source.slice(openParenIdx, i + 1);
    }
  }
  return source.slice(openParenIdx, limit);
}

function collectAliasedCalls(code: string): Set<string> {
  const aliases = new Set<string>();
  if (!/child_process/.test(code)) return aliases;
  ALIASED_CP_IMPORT_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = ALIASED_CP_IMPORT_RE.exec(code)) !== null) {
    if (m[1]) aliases.add(m[1]);
  }
  return aliases;
}

function hasFinallyCleanup(code: string, startIndex: number): boolean {
  const tail = code.slice(startIndex);
  const re = /\bfinally\s*\{/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(tail)) !== null) {
    const finallyBlock = tail.slice(m.index, m.index + 600);
    if (/\.(?:close|end|destroy|kill)\s*\(/.test(finallyBlock)) {
      return true;
    }
  }
  return false;
}

function isReturnedBrowserLaunch(code: string, matchIndex: number): boolean {
  const prefix = code.slice(Math.max(0, matchIndex - 32), matchIndex);
  return /\breturn\s+(?:await\s+)?$/.test(prefix) || /\bfunction\s+$/.test(prefix);
}

function isManagedByNodePipeline(code: string, matchIndex: number): boolean {
  const prefix = code.slice(Math.max(0, matchIndex - 200), matchIndex);
  // Node.js `pipeline(src, fs.createWriteStream(out))` automatically destroys/closes all streams on completion or error.
  // `.pipe(writer)` does NOT auto-destroy on source error, so only `pipeline(` (not `.pipe(`) qualifies.
  return /\bpipeline\s*\([^;{}]*$/.test(prefix);
}

export const auditor: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'WeldMedia — Media & Document-Export Pipeline Auditor',
  description:
    'Detects unsafe command interpolation in media/document CLI calls, unbounded media subprocess spawns, unclosed headless browser or export streams, and unverified PDF export pipelines.',
  bugClasses: [
    BUG_UNSAFE_CMD,
    BUG_UNBOUNDED_SPAWN,
    BUG_UNCLOSED_HANDLE,
    BUG_UNVERIFIED_PDF
  ],
  run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;
    let sawPdfGenerator = false;
    let pdfGenFile: string | undefined;
    let pdfGenLine: number | undefined;
    let sawPdfVerifier = false;

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(normPath)) continue;
      if (!CODE_EXT_RE.test(normPath)) continue;

      const raw = file.readText();
      if (!raw.trim()) continue;
      checksEvaluated++;
      const code = getStrippedCode(file);

      const pdfGenMatch = PDF_GEN_SIGNAL_RE.exec(code);
      if (pdfGenMatch) {
        sawPdfGenerator = true;
        if (!pdfGenFile) {
          pdfGenFile = normPath;
          pdfGenLine = findLineNumber(raw, pdfGenMatch.index);
        }
      }
      if (PDF_VERIFY_SIGNAL_RE.test(code)) {
        sawPdfVerifier = true;
      }

      const aliases = collectAliasedCalls(code);
      const execMatches: Array<{ index: number; len: number }> = [];
      EXEC_CALL_RE.lastIndex = 0;
      let m: RegExpExecArray | null;
      while ((m = EXEC_CALL_RE.exec(code)) !== null) {
        // Avoid matching RegExp.prototype.exec
        const before = code.slice(Math.max(0, m.index - 24), m.index);
        if (/\b(?:re|regex|pattern|Re|RE)\.$/.test(before)) continue;
        execMatches.push({ index: m.index, len: m[0].length });
      }
      for (const alias of aliases) {
        const aliasRe = new RegExp(`\\b${alias.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*\\(`, 'g');
        while ((m = aliasRe.exec(code)) !== null) {
          execMatches.push({ index: m.index, len: m[0].length });
        }
      }

      // 1. Unsafe media command interpolation or shell: true
      let reportedCmd = false;
      for (const hit of execMatches) {
        if (reportedCmd) break;
        const win = extractCallWindow(code, hit.index + hit.len - 1, 700);
        if (!MEDIA_BIN_RE.test(win)) continue;
        const isInterpolated = /`[^`]*\$\{/.test(win) || /['"`]\s*\+|\+\s*['"`]/.test(win);
        const isShellTrue = /\bshell\s*:\s*true\b/.test(win);
        if (isInterpolated || isShellTrue) {
          reportedCmd = true;
          const line = findLineNumber(raw, hit.index);
          findings.push({
            id: `${BUG_UNSAFE_CMD}-${normPath}-${line}`,
            auditorId: AUDITOR_ID,
            bugClass: BUG_UNSAFE_CMD,
            severity: 'P0',
            title: `Unsafe media/document command interpolation in ${normPath}`,
            detail:
              'Invoking ffmpeg/ffprobe/gs/soffice/magick via exec/execSync with string interpolation or shell: true allows OS command injection via filenames or metadata.',
            evidence: win.replace(/\s+/g, ' ').slice(0, 140),
            filePath: normPath,
            line,
            recommendation:
              'Use execFile or spawn with shell: false and pass every media binary flag and path as a separate array argument.'
          });
        }
      }

      // 2. Unbounded media process spawn (missing timeout or AbortSignal)
      const spawnCandidates: Array<{ index: number; len: number }> = [];
      SPAWN_CALL_RE.lastIndex = 0;
      while ((m = SPAWN_CALL_RE.exec(code)) !== null) {
        spawnCandidates.push({ index: m.index, len: m[0].length });
      }
      for (const hit of spawnCandidates) {
        const win = extractCallWindow(code, hit.index + hit.len - 1, 700);
        if (!MEDIA_BIN_RE.test(win)) continue;
        if (/\bshell\s*:\s*true\b/.test(win) && !reportedCmd) {
          reportedCmd = true;
          const line = findLineNumber(raw, hit.index);
          findings.push({
            id: `${BUG_UNSAFE_CMD}-${normPath}-${line}`,
            auditorId: AUDITOR_ID,
            bugClass: BUG_UNSAFE_CMD,
            severity: 'P0',
            title: `Media subprocess executed with shell: true in ${normPath}`,
            detail: 'Setting shell: true on media/document subprocess spawns enables OS command injection.',
            evidence: win.replace(/\s+/g, ' ').slice(0, 140),
            filePath: normPath,
            line,
            recommendation: 'Set shell: false and pass discrete argument arrays.'
          });
        }
        const hasTimeout = /\btimeout\s*:|\bsignal\s*:|\bAbortController\b|\bAbortSignal\b/.test(win);
        if (!hasTimeout) {
          const line = findLineNumber(raw, hit.index);
          findings.push({
            id: `${BUG_UNBOUNDED_SPAWN}-${normPath}-${line}`,
            auditorId: AUDITOR_ID,
            bugClass: BUG_UNBOUNDED_SPAWN,
            severity: 'P1',
            title: `Unbounded media/document subprocess spawn in ${normPath}`,
            detail:
              'Spawning ffmpeg/ffprobe/gs/soffice/magick without a timeout or AbortSignal can hang workers indefinitely on corrupt or crafted media inputs.',
            evidence: win.replace(/\s+/g, ' ').slice(0, 140),
            filePath: normPath,
            line,
            recommendation:
              'Pass an explicit timeout (ms) or AbortSignal to spawn/execFile and enforce cleanup on timeout.'
          });
          break;
        }
      }

      // 3. Unclosed headless browser or PDF/media write stream (no try/finally cleanup)
      const isExportContext = /(?:pdf|export|render|media|cover|screenshot|video|guide|report|print)/i.test(
        `${normPath} ${code.slice(0, 600)}`
      );
      if (isExportContext) {
        BROWSER_LAUNCH_RE.lastIndex = 0;
        let bHit: RegExpExecArray | null = null;
        while ((bHit = BROWSER_LAUNCH_RE.exec(code)) !== null) {
          if (!isReturnedBrowserLaunch(code, bHit.index)) break;
        }
        if (bHit && !hasFinallyCleanup(code, bHit.index)) {
          const line = findLineNumber(raw, bHit.index);
          findings.push({
            id: `${BUG_UNCLOSED_HANDLE}-${normPath}-${line}`,
            auditorId: AUDITOR_ID,
            bugClass: BUG_UNCLOSED_HANDLE,
            severity: 'P1',
            title: `Headless browser launched without finally cleanup in ${normPath}`,
            detail:
              'Launching a headless browser in a document/media export script without closing it inside a finally block leaks zombie browser processes on render errors.',
            evidence: bHit[0],
            filePath: normPath,
            line,
            recommendation: 'Wrap browser usage in try { ... } finally { await browser.close(); }.'
          });
        } else {
          MEDIA_WRITE_STREAM_RE.lastIndex = 0;
          let sHit: RegExpExecArray | null;
          while ((sHit = MEDIA_WRITE_STREAM_RE.exec(code)) !== null) {
            if (isManagedByNodePipeline(code, sHit.index)) continue;
            if (!hasFinallyCleanup(code, sHit.index)) {
              const line = findLineNumber(raw, sHit.index);
              findings.push({
                id: `${BUG_UNCLOSED_HANDLE}-${normPath}-${line}`,
                auditorId: AUDITOR_ID,
                bugClass: BUG_UNCLOSED_HANDLE,
                severity: 'P1',
                title: `Media/PDF write stream lacks finally cleanup in ${normPath}`,
                detail:
                  'Opening a PDF or media write stream without closing/destroying it inside a finally block can leave truncated output files or leaked descriptors.',
                evidence: sHit[0].slice(0, 120),
                filePath: normPath,
                line,
                recommendation: 'Ensure write streams are ended/destroyed in a finally block on success or error.'
              });
              break;
            }
          }
        }
      }
    }

    // 4. Unverified PDF export pipeline
    if (sawPdfGenerator && !sawPdfVerifier && pdfGenFile) {
      findings.push({
        id: `${BUG_UNVERIFIED_PDF}-${pdfGenFile}`,
        auditorId: AUDITOR_ID,
        bugClass: BUG_UNVERIFIED_PDF,
        severity: 'P2',
        title: `PDF export pipeline lacks post-export validation assertions (${pdfGenFile})`,
        detail:
          'Repository generates PDFs without verifying output integrity (%PDF- header, non-empty byteLength, page count, or ink density), risking silent blank/corrupt exports.',
        evidence: `PDF generation detected in ${pdfGenFile} with no verification check found across scanned files`,
        filePath: pdfGenFile,
        line: pdfGenLine ?? 1,
        recommendation:
          'Validate generated PDFs for the %PDF- header, expected byteLength > 0, valid page count, and non-blank content before publishing or delivering.'
      });
    }

    if (checksEvaluated === 0) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'No source files matched media/document-export scanning criteria.',
        findings: []
      };
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    return {
      status: hasFail ? 'FAIL' : 'PASS',
      checksEvaluated,
      findings
    };
  }
};
