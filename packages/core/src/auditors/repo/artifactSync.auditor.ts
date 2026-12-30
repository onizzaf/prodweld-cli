import fs from 'node:fs';
import path from 'node:path';
import type { AuditFinding, ProdWeldRepoAuditor, RepoFileEntry } from '../../types.js';
import { getProductionFiles } from '../../runner/posixPathUtils.js';

const NON_INDEXABLE_PUBLIC_HTML = new Set([
  'index.html',
  '404.html',
  '500.html',
  'offline.html',
  'checkout-success.html',
  'success.html',
  'cancel.html'
]);

const META_TAG_RE = /<meta\b[^>]*>/gi;
const LINK_TAG_RE = /<link\b[^>]*>/gi;
const META_ROBOTS_NAME_RE = /\bname\s*=\s*["']robots["']/i;
const META_CONTENT_NOINDEX_RE = /\bcontent\s*=\s*["'][^"']*\bnoindex\b[^"']*["']/i;
const LINK_CANONICAL_REL_RE = /\brel\s*=\s*["']canonical["']/i;
const LINK_BAD_HREF_RE = /\bhref\s*=\s*["'](http:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0)[^"']*|http:\/\/[^"']+)["']/i;
const NEXT_LAYOUT_OR_PAGE_RE =
  /(?:^|\/)(?:src\/)?app\/(?:.*\/)?(?:layout|page)\.(?:tsx|ts|jsx|js)$/i;
const NEXT_UNCONDITIONAL_NOINDEX_RE =
  /(?:\brobots\s*:\s*\{\s*[^}]{0,120}\bindex\s*:\s*false\b|\brobots\s*:\s*['"][^'"]*\bnoindex\b[^'"]*['"])/i;
const NEXT_BAD_CANONICAL_RE =
  /\bcanonical\s*:\s*['"`](http:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0)[^'"`]*|http:\/\/[^'"`]+)['"`]/i;
// Strict programmatic environment-guard expressions (never matches English prose like "Preview" or "Staging")
const CODE_ENV_GUARD_RE =
  /\b(?:process\.env\.[A-Z0-9_]+|import\.meta\.env\.[A-Z0-9_]+|Deno\.env\.get|VERCEL_ENV|CF_PAGES_BRANCH|NODE_ENV|NEXT_PUBLIC_[A-Z0-9_]+|PUBLIC_ENV|APP_ENV|isProd|isProduction|isPreview|isStaging)\b/;
const HTML_TEMPLATE_ENV_GUARD_RE =
  /(?:%(?:VITE|PUBLIC|NEXT_PUBLIC)_[A-Z0-9_]+%|process\.env\.|import\.meta\.env\.|\{\{\s*#?if\b)/;
const SKIP_NOINDEX_PATH_RE =
  /(?:^|\/)(?:__tests__|fixtures?|test-results|playwright-report)\/|\.(?:test|spec)\.[^/]+$/i;
const NON_INDEXABLE_ERROR_HTML_RE =
  /(?:^|\/)(?:404|500|offline|checkout-success|success|cancel|admin|preview|staging|draft)\.html$/i;

function findUnconditionalHtmlNoindex(uncommentedHtml: string): string | null {
  META_TAG_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = META_TAG_RE.exec(uncommentedHtml)) !== null) {
    const tag = m[0];
    if (META_ROBOTS_NAME_RE.test(tag) && META_CONTENT_NOINDEX_RE.test(tag)) {
      const nearby = uncommentedHtml.slice(
        Math.max(0, m.index - 80),
        Math.min(uncommentedHtml.length, m.index + tag.length + 80)
      );
      if (!HTML_TEMPLATE_ENV_GUARD_RE.test(nearby)) {
        return tag;
      }
    }
  }
  return null;
}

function findBadHtmlCanonical(uncommentedHtml: string): string | null {
  LINK_TAG_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = LINK_TAG_RE.exec(uncommentedHtml)) !== null) {
    const tag = m[0];
    if (LINK_CANONICAL_REL_RE.test(tag) && LINK_BAD_HREF_RE.test(tag)) {
      return tag;
    }
  }
  return null;
}

function scanAccidentalNoindexAndCanonical(
  files: readonly RepoFileEntry[]
): { findings: AuditFinding[]; inspectedCount: number } {
  const findings: AuditFinding[] = [];
  let inspectedCount = 0;

  for (const file of files) {
    const norm = file.relPath.replace(/\\/g, '/');
    if (SKIP_NOINDEX_PATH_RE.test(norm)) continue;

    // 1. HTML entrypoints & static public HTML pages
    if (/\.html?$/i.test(norm)) {
      if (NON_INDEXABLE_ERROR_HTML_RE.test(norm)) continue;
      const html = file.readText();
      if (!html) continue;
      inspectedCount++;

      // Ignore commented-out meta tags
      const uncommented = html.replace(/<!--[\s\S]*?-->/g, '');
      const noindexTag = findUnconditionalHtmlNoindex(uncommented);
      if (noindexTag) {
        findings.push({
          id: `manifest-accidental-noindex-${norm.replace(/[^a-z0-9]+/gi, '-')}`,
          auditorId: 'artifact-sync',
          bugClass: 'pr-accidental-noindex-or-bad-canonical',
          severity: 'P0',
          title: `Unconditional noindex meta tag in production HTML (${norm})`,
          detail:
            'Shipping an unconditional <meta name="robots" content="noindex"> tag on an indexable HTML entrypoint de-indexes the site from search engines and AI search crawlers.',
          evidence: noindexTag.slice(0, 140),
          filePath: norm,
          recommendation:
            'Remove the unconditional noindex meta tag from production HTML, or emit X-Robots-Tag: noindex strictly on staging/preview branches.'
        });
      }

      const badCanonTag = findBadHtmlCanonical(uncommented);
      if (badCanonTag) {
        findings.push({
          id: `manifest-bad-canonical-${norm.replace(/[^a-z0-9]+/gi, '-')}`,
          auditorId: 'artifact-sync',
          bugClass: 'pr-accidental-noindex-or-bad-canonical',
          severity: 'P0',
          title: `Invalid localhost or plaintext HTTP canonical URL in ${norm}`,
          detail:
            'A <link rel="canonical"> tag pointing to localhost or insecure http:// splits SEO authority and breaks canonical indexing.',
          evidence: badCanonTag.slice(0, 140),
          filePath: norm,
          recommendation:
            'Set <link rel="canonical"> to the canonical production https:// URL.'
        });
      }
      continue;
    }

    // 2. Next.js App Router layout/page metadata exports
    if (NEXT_LAYOUT_OR_PAGE_RE.test(norm)) {
      const code = file.readText();
      if (!code || !/\bmetadata\b/.test(code)) continue;
      inspectedCount++;

      const noindexMatch = NEXT_UNCONDITIONAL_NOINDEX_RE.exec(code);
      if (noindexMatch) {
        const winStart = Math.max(0, noindexMatch.index - 220);
        const winEnd = Math.min(code.length, noindexMatch.index + 220);
        const nearby = code.slice(winStart, winEnd);
        if (!CODE_ENV_GUARD_RE.test(nearby)) {
          findings.push({
            id: `manifest-next-noindex-${norm.replace(/[^a-z0-9]+/gi, '-')}`,
            auditorId: 'artifact-sync',
            bugClass: 'pr-accidental-noindex-or-bad-canonical',
            severity: 'P0',
            title: `Unconditional robots noindex in Next.js metadata (${norm})`,
            detail:
              'Setting metadata.robots to index: false or "noindex" without an environment check blocks search indexing across production routes.',
            evidence: noindexMatch[0].slice(0, 140),
            filePath: norm,
            recommendation:
              'Gate robots.index on production env (e.g. process.env.VERCEL_ENV === "production") or remove index: false.'
          });
        }
      }

      const badCanon = NEXT_BAD_CANONICAL_RE.exec(code);
      if (badCanon?.[1]) {
        const winStart = Math.max(0, badCanon.index - 180);
        const nearby = code.slice(winStart, Math.min(code.length, badCanon.index + 180));
        if (!CODE_ENV_GUARD_RE.test(nearby)) {
          findings.push({
            id: `manifest-next-bad-canonical-${norm.replace(/[^a-z0-9]+/gi, '-')}`,
            auditorId: 'artifact-sync',
            bugClass: 'pr-accidental-noindex-or-bad-canonical',
            severity: 'P0',
            title: `Invalid localhost or plaintext HTTP canonical in Next.js metadata (${norm})`,
            detail:
              'Hardcoding a localhost or plaintext http:// canonical URL in Next.js metadata misdirects search crawlers.',
            evidence: badCanon[0].slice(0, 140),
            filePath: norm,
            recommendation:
              'Use your production https:// origin or metadataBase derived from production site config.'
          });
        }
      }
      continue;
    }

    // 3. Root _headers X-Robots-Tag: noindex on /*
    if (/(?:^|\/)_headers$/i.test(norm)) {
      const text = file.readText();
      if (!text) continue;
      inspectedCount++;
      const lines = text.split(/\r?\n/);
      let currentPath = '';
      for (let i = 0; i < lines.length; i++) {
        const raw = lines[i]!;
        const trimmed = raw.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        if (!/^\s/.test(raw)) {
          currentPath = trimmed;
          continue;
        }
        if (currentPath === '/*' && /^X-Robots-Tag\s*:\s*.*\bnoindex\b/i.test(trimmed)) {
          findings.push({
            id: `manifest-headers-noindex-${norm.replace(/[^a-z0-9]+/gi, '-')}`,
            auditorId: 'artifact-sync',
            bugClass: 'pr-accidental-noindex-or-bad-canonical',
            severity: 'P0',
            title: `Global X-Robots-Tag: noindex applied to /* in ${norm}`,
            detail:
              'Applying X-Robots-Tag: noindex to the root wildcard /* rule in _headers de-indexes every production page.',
            evidence: `${currentPath} -> ${trimmed}`,
            filePath: norm,
            line: i + 1,
            recommendation:
              'Remove X-Robots-Tag: noindex from /* and apply it only to non-public subpaths (e.g. /admin/* or /preview/*).'
          });
          break;
        }
      }
    }
  }

  return { findings, inspectedCount };
}

function posixDirname(relPath: string): string {
  const idx = relPath.lastIndexOf('/');
  return idx === -1 ? '' : relPath.slice(0, idx);
}

function posixJoin(dir: string, sub: string): string {
  const cleanSub = sub.replace(/^\/+/, '');
  return dir ? `${dir}/${cleanSub}` : cleanSub;
}

function fileExistsInRepo(
  repoRoot: string,
  fileMap: ReadonlyMap<string, RepoFileEntry>,
  relPath: string
): boolean {
  const clean = relPath.replace(/^\/+/, '');
  if (fileMap.has(clean)) return true;
  if (!repoRoot) return false;
  try {
    const abs = path.resolve(repoRoot, clean);
    const rootAbs = path.resolve(repoRoot);
    if (abs !== rootAbs && !abs.startsWith(rootAbs + path.sep)) return false;
    return fs.existsSync(abs) && fs.statSync(abs).isFile();
  } catch {
    return false;
  }
}

function routeExistsInPublicOrApp(
  repoRoot: string,
  fileMap: ReadonlyMap<string, RepoFileEntry>,
  publicRoot: string,
  urlPath: string
): boolean {
  const cleanPath = urlPath.replace(/^\/+/, '').replace(/\/+$/, '');
  if (!cleanPath) return true; // root '/'

  const candidates = [
    posixJoin(publicRoot, cleanPath),
    posixJoin(publicRoot, `${cleanPath}.html`),
    posixJoin(publicRoot, `${cleanPath}/index.html`)
  ];

  // Also check sibling dist/ and functions/ directories if publicRoot ends with /public or is public
  if (publicRoot === 'public' || publicRoot.endsWith('/public')) {
    const parentRoot = publicRoot === 'public' ? '' : publicRoot.slice(0, -'/public'.length);
    const distRoot = parentRoot ? `${parentRoot}/dist` : 'dist';
    const functionsRoot = parentRoot ? `${parentRoot}/functions` : 'functions';
    candidates.push(
      posixJoin(distRoot, cleanPath),
      posixJoin(distRoot, `${cleanPath}.html`),
      posixJoin(distRoot, `${cleanPath}/index.html`),
      posixJoin(functionsRoot, `${cleanPath}.ts`),
      posixJoin(functionsRoot, `${cleanPath}.js`),
      posixJoin(functionsRoot, `${cleanPath}/index.ts`),
      posixJoin(functionsRoot, `${cleanPath}/index.js`)
    );
  }

  for (const c of candidates) {
    if (fileExistsInRepo(repoRoot, fileMap, c)) return true;
  }

  // If extensionless route, check Next.js / React file-based routes
  if (!path.posix.extname(cleanPath)) {
    const routeExts = ['tsx', 'ts', 'jsx', 'js', 'mdx', 'md'];
    for (const ext of routeExts) {
      if (
        fileExistsInRepo(repoRoot, fileMap, `app/${cleanPath}/page.${ext}`) ||
        fileExistsInRepo(repoRoot, fileMap, `src/app/${cleanPath}/page.${ext}`) ||
        fileExistsInRepo(repoRoot, fileMap, `pages/${cleanPath}.${ext}`) ||
        fileExistsInRepo(repoRoot, fileMap, `src/pages/${cleanPath}.${ext}`)
      ) {
        return true;
      }
    }
  }

  return false;
}

function extractSitemapLocs(xml: string): string[] {
  const locs: string[] = [];
  for (const m of xml.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)) {
    if (m[1]) locs.push(m[1].trim());
  }
  return locs;
}

export function createArtifactSyncAuditor(deps?: {
  now?: () => number;
}): ProdWeldRepoAuditor {
  const now = deps?.now ?? (() => Date.now());

  return {
    id: 'artifact-sync',
    scope: 'repo',
    tier: 'fast',
    displayName: 'WeldManifest — Static Discovery & Artifact Parity Auditor',
    description:
      'Verifies cross-artifact parity across robots.txt, sitemap.xml, static public/*.html pages, and .well-known/security.txt.',
    bugClasses: [
      'robots-sitemap-mismatch',
      'sitemap-public-page-drift',
      'security-txt-expired-or-broken',
      'pr-accidental-noindex-or-bad-canonical'
    ],
    run(ctx) {
      const findings: AuditFinding[] = [];
      let checksEvaluated = 0;

      const fileMap = new Map<string, RepoFileEntry>();
      for (const f of getProductionFiles(ctx)) {
        fileMap.set(f.relPath, f);
      }

      // Run accidental noindex / bad canonical check independently of static publicRoots
      // so Next.js App Router / Vite SPAs without static robots.txt are always audited.
      const noindexScan = scanAccidentalNoindexAndCanonical(getProductionFiles(ctx));
      findings.push(...noindexScan.findings);

      // Discover public roots containing robots.txt, sitemap.xml, or .well-known/security.txt
      const publicRoots = new Set<string>();
      for (const f of getProductionFiles(ctx)) {
        if (f.relPath === 'robots.txt' || f.relPath.endsWith('/robots.txt')) {
          publicRoots.add(posixDirname(f.relPath));
        } else if (f.relPath === 'sitemap.xml' || f.relPath.endsWith('/sitemap.xml')) {
          publicRoots.add(posixDirname(f.relPath));
        } else if (f.relPath === '.well-known/security.txt' || f.relPath.endsWith('/.well-known/security.txt')) {
          const wellKnownDir = posixDirname(f.relPath);
          publicRoots.add(posixDirname(wellKnownDir));
        }
      }

      if (publicRoots.size === 0) {
        if (noindexScan.inspectedCount === 0) {
          return {
            status: 'SKIP_WITH_REASON',
            checksEvaluated: 0,
            skipReason: 'No static discovery files (robots.txt, sitemap.xml, .well-known/security.txt) detected in repository.',
            findings: []
          };
        }
        const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
        return {
          status: hasFail ? 'FAIL' : 'PASS',
          checksEvaluated: noindexScan.inspectedCount,
          findings
        };
      }

      for (const root of [...publicRoots].sort()) {
        const robotsRel = posixJoin(root, 'robots.txt');
        const sitemapRel = posixJoin(root, 'sitemap.xml');
        const securityTxtRel = posixJoin(root, '.well-known/security.txt');

        const robotsFile = fileMap.get(robotsRel);
        const sitemapFile = fileMap.get(sitemapRel);
        const securityTxtFile = fileMap.get(securityTxtRel);
        const llmsRel = posixJoin(root, 'llms.txt');
        const llmsFile = fileMap.get(llmsRel);

        let canonicalOrigin: string | null = null;

        // 1. robots.txt <-> sitemap.xml parity
        if (robotsFile) {
          checksEvaluated++;
          const robotsText = robotsFile.readText();
          const sitemapMatches = [...robotsText.matchAll(/^[ \t]*Sitemap:\s*(\S+)/gim)];
          const sitemapDirectives = sitemapMatches
            .map((m) => ({
              url: (m[1] ?? '').trim(),
              line: robotsText.slice(0, m.index ?? 0).split('\n').length
            }))
            .filter((x) => Boolean(x.url));

          if (sitemapFile && sitemapDirectives.length === 0) {
            findings.push({
              id: `manifest-robots-missing-sitemap-${root || 'root'}`,
              auditorId: 'artifact-sync',
              bugClass: 'robots-sitemap-mismatch',
              severity: 'P1',
              title: 'robots.txt is missing a Sitemap: directive despite shipping sitemap.xml',
              detail: `${sitemapRel} exists alongside ${robotsRel}, but ${robotsRel} does not declare a Sitemap: URL.`,
              evidence: `${robotsRel} lacks Sitemap: directive while ${sitemapRel} is present`,
              filePath: robotsRel,
              line: 1,
              recommendation: 'Add "Sitemap: https://<your-domain>/sitemap.xml" to robots.txt.'
            });
          }

          const hasDynamicSitemapRoute = (targetPath: string): boolean => {
            if (!/sitemap(?:\.xml)?$/i.test(targetPath)) return false;
            const stem = targetPath.replace(/\.xml$/i, '');
            const dynamicRe = new RegExp(
              `(?:^|/)(?:${targetPath.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/\\+server\\.[a-z]+|(?:src/)?app/${stem}\\.[a-z]+|(?:src/)?pages/${targetPath.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\.[a-z]+|api/${stem}/route\\.[a-z]+)$`,
              'i'
            );
            for (const rel of fileMap.keys()) {
              if (dynamicRe.test(rel.replace(/\\/g, '/'))) return true;
            }
            return false;
          };

          for (const { url: dirUrl, line: dirLine } of sitemapDirectives) {
            try {
              const parsed = new URL(dirUrl);
              if (!canonicalOrigin) canonicalOrigin = parsed.origin.toLowerCase();
              const targetPath = parsed.pathname.replace(/^\/+/, '');
              if (
                targetPath &&
                !fileExistsInRepo(ctx.repoRoot, fileMap, posixJoin(root, targetPath)) &&
                !hasDynamicSitemapRoute(targetPath)
              ) {
                findings.push({
                  id: `manifest-robots-broken-sitemap-${targetPath.replace(/[^a-z0-9]+/gi, '-')}`,
                  auditorId: 'artifact-sync',
                  bugClass: 'robots-sitemap-mismatch',
                  severity: 'P1',
                  title: `robots.txt Sitemap directive references missing file "/${targetPath}"`,
                  detail: `${robotsRel} declares "Sitemap: ${dirUrl}", but "${posixJoin(root, targetPath)}" does not exist.`,
                  evidence: `Sitemap: ${dirUrl} -> missing ${posixJoin(root, targetPath)}`,
                  filePath: robotsRel,
                  line: dirLine,
                  recommendation: 'Generate the referenced sitemap file or update the Sitemap: path in robots.txt.'
                });
              }
            } catch {
              findings.push({
                id: `manifest-robots-invalid-sitemap-url`,
                auditorId: 'artifact-sync',
                bugClass: 'robots-sitemap-mismatch',
                line: dirLine,
                severity: 'P1',
                title: `Invalid Sitemap: URL in robots.txt ("${dirUrl}")`,
                detail: 'robots.txt Sitemap directives must use an absolute https:// URL.',
                evidence: `Sitemap: ${dirUrl}`,
                filePath: robotsRel,
                recommendation: 'Replace with a valid absolute https:// sitemap URL.'
              });
            }
          }
        }

        // 2. sitemap.xml <-> static public/*.html parity
        if (sitemapFile) {
          checksEvaluated++;
          const xml = sitemapFile.readText();
          const locs = extractSitemapLocs(xml);
          const sitemapPaths = new Set<string>();

          for (const loc of locs) {
            try {
              const parsed = new URL(loc);
              if (!canonicalOrigin) canonicalOrigin = parsed.origin.toLowerCase();
              const pathname = parsed.pathname.replace(/\/+$/, '') || '/';
              sitemapPaths.add(pathname.toLowerCase());

              if (pathname !== '/' && !routeExistsInPublicOrApp(ctx.repoRoot, fileMap, root, pathname)) {
                findings.push({
                  id: `manifest-sitemap-dead-loc-${pathname.replace(/[^a-z0-9]+/gi, '-')}`,
                  auditorId: 'artifact-sync',
                  bugClass: 'sitemap-public-page-drift',
                  severity: 'P1',
                  title: `sitemap.xml lists dead URL "${pathname}" absent from public/dist`,
                  detail: `${sitemapRel} includes <loc>${loc}</loc>, but no corresponding static HTML/file or route exists in "${root || '.'}".`,
                  evidence: `<loc>${loc}</loc> has no matching artifact under ${root || '.'}`,
                  filePath: sitemapRel,
                  recommendation: 'Remove stale URLs from sitemap.xml or ensure the target page is generated in public/ or dist/.'
                });
              }
            } catch {
              findings.push({
                id: `manifest-sitemap-invalid-loc`,
                auditorId: 'artifact-sync',
                bugClass: 'sitemap-public-page-drift',
                severity: 'P1',
                title: `Invalid <loc> URL in sitemap.xml: "${loc}"`,
                detail: 'Every <loc> entry in sitemap.xml must be a valid absolute URL.',
                evidence: `<loc>${loc}</loc>`,
                filePath: sitemapRel,
                recommendation: 'Fix the malformed <loc> URL in sitemap.xml.'
              });
            }
          }

          // Check static public/*.html pages directly under this public root
          const directPublicHtml = getProductionFiles(ctx).filter((f) => {
            if (posixDirname(f.relPath) !== root) return false;
            if (!f.relPath.toLowerCase().endsWith('.html')) return false;
            const base = path.posix.basename(f.relPath).toLowerCase();
            if (NON_INDEXABLE_PUBLIC_HTML.has(base)) return false;
            if (base.startsWith('google') && base.endsWith('.html')) return false;
            return true;
          });

          for (const htmlFile of directPublicHtml) {
            const htmlContent = htmlFile.readText();
            if (findUnconditionalHtmlNoindex(htmlContent.replace(/<!--[\s\S]*?-->/g, ''))) continue;
            const base = path.posix.basename(htmlFile.relPath);
            const cleanSlug = `/${base.replace(/\.html$/i, '')}`.toLowerCase();
            const withExt = `/${base}`.toLowerCase();
            if (!sitemapPaths.has(cleanSlug) && !sitemapPaths.has(withExt)) {
              findings.push({
                id: `manifest-sitemap-missing-page-${base.replace(/[^a-z0-9]+/gi, '-')}`,
                auditorId: 'artifact-sync',
                bugClass: 'sitemap-public-page-drift',
                severity: 'P1',
                title: `Static public page "${cleanSlug}" is missing from sitemap.xml`,
                detail: `${htmlFile.relPath} is an indexable public HTML page not listed in ${sitemapRel}.`,
                evidence: `${htmlFile.relPath} missing from ${sitemapRel} (expected ${cleanSlug} or ${withExt})`,
                filePath: sitemapRel,
                recommendation: `Add <url><loc>...${cleanSlug}</loc></url> to ${sitemapRel} or mark the page noindex if it should stay unlisted.`
              });
            }
          }
        }

        // 3. .well-known/security.txt Expires & Policy target validation
        if (securityTxtFile) {
          checksEvaluated++;
          const secText = securityTxtFile.readText();
          const canonicalMatch = /^\s*Canonical:\s*(\S+)/im.exec(secText);
          if (canonicalMatch?.[1]) {
            try {
              canonicalOrigin = new URL(canonicalMatch[1]).origin.toLowerCase();
            } catch {
              // ignore
            }
          }

          const expiresMatch = /^\s*Expires:\s*(.+)$/im.exec(secText);
          if (!expiresMatch?.[1]) {
            findings.push({
              id: `manifest-security-txt-missing-expires-${root || 'root'}`,
              auditorId: 'artifact-sync',
              bugClass: 'security-txt-expired-or-broken',
              severity: 'P1',
              title: 'security.txt is missing required RFC 9116 Expires: directive',
              detail: `${securityTxtRel} does not declare an Expires: timestamp.`,
              evidence: `No Expires: line in ${securityTxtRel}`,
              filePath: securityTxtRel,
              recommendation: 'Add a future ISO-8601 Expires: date (within 1 year recommended) per RFC 9116.'
            });
          } else {
            const rawExpires = expiresMatch[1].trim();
            const parsedMs = Date.parse(rawExpires);
            if (!Number.isFinite(parsedMs) || parsedMs <= now()) {
              findings.push({
                id: `manifest-security-txt-expired-${root || 'root'}`,
                auditorId: 'artifact-sync',
                bugClass: 'security-txt-expired-or-broken',
                severity: 'P1',
                title: Number.isFinite(parsedMs)
                  ? `security.txt Expires date has passed (${rawExpires})`
                  : `security.txt has unparseable Expires date ("${rawExpires}")`,
                detail: 'An expired RFC 9116 security.txt signals stale security disclosure channels to researchers and scanners.',
                evidence: `Expires: ${rawExpires}`,
                filePath: securityTxtRel,
                recommendation: 'Update Expires: in .well-known/security.txt to a valid future ISO-8601 UTC timestamp.'
              });
            }
          }

          const policyMatch = /^\s*Policy:\s*(\S+)/im.exec(secText);
          if (policyMatch?.[1]) {
            const policyUrl = policyMatch[1].trim();
            try {
              const parsedPolicy = new URL(policyUrl);
              const sameOrigin = !canonicalOrigin || parsedPolicy.origin.toLowerCase() === canonicalOrigin;
              if (sameOrigin && parsedPolicy.pathname !== '/') {
                const policyPath = parsedPolicy.pathname.replace(/\/+$/, '');
                if (!routeExistsInPublicOrApp(ctx.repoRoot, fileMap, root, policyPath)) {
                  findings.push({
                    id: `manifest-security-txt-broken-policy-${root || 'root'}`,
                    auditorId: 'artifact-sync',
                    bugClass: 'security-txt-expired-or-broken',
                    severity: 'P1',
                    title: `security.txt Policy: URL points to missing route "${policyPath}"`,
                    detail: `${securityTxtRel} references Policy: ${policyUrl}, but "${policyPath}" does not exist in "${root || '.'}".`,
                    evidence: `Policy: ${policyUrl} -> missing ${policyPath}`,
                    filePath: securityTxtRel,
                    recommendation: 'Ensure the security.txt Policy: target route exists in public/ or update the URL.'
                  });
                }
              }
            } catch {
              findings.push({
                id: `manifest-security-txt-invalid-policy-${root || 'root'}`,
                auditorId: 'artifact-sync',
                bugClass: 'security-txt-expired-or-broken',
                severity: 'P1',
                title: `Invalid Policy: URL in security.txt ("${policyUrl}")`,
                detail: 'security.txt Policy: directive must be a valid https:// URL.',
                evidence: `Policy: ${policyUrl}`,
                filePath: securityTxtRel,
                recommendation: 'Fix the Policy: URL in .well-known/security.txt.'
              });
            }
          }
        }
        // 4. llms.txt same-origin dead route parity
        if (llmsFile && canonicalOrigin) {
          checksEvaluated++;
          const llmsText = llmsFile.readText();
          const urlMatches = [...llmsText.matchAll(/https?:\/\/[^\s)>\]"'`,]+/gi)].map((m) => m[0]!);
          const seenLlmsPaths = new Set<string>();
          for (const rawUrl of urlMatches) {
            try {
              const cleaned = rawUrl.replace(/[.,;]+$/, '');
              const parsed = new URL(cleaned);
              if (parsed.origin.toLowerCase() !== canonicalOrigin) continue;
              const pathname = parsed.pathname.replace(/\/+$/, '') || '/';
              if (pathname === '/' || seenLlmsPaths.has(pathname.toLowerCase())) continue;
              seenLlmsPaths.add(pathname.toLowerCase());
              if (!routeExistsInPublicOrApp(ctx.repoRoot, fileMap, root, pathname)) {
                findings.push({
                  id: `manifest-llms-dead-url-${pathname.replace(/[^a-z0-9]+/gi, '-')}`,
                  auditorId: 'artifact-sync',
                  bugClass: 'sitemap-public-page-drift',
                  severity: 'P1',
                  title: `llms.txt links to dead same-origin route "${pathname}"`,
                  detail: `${llmsRel} references ${cleaned}, but no matching file or route exists in "${root || '.'}".`,
                  evidence: `${cleaned} missing under ${root || '.'}`,
                  filePath: llmsRel,
                  recommendation: 'Update or remove stale URLs in llms.txt so AI agents only follow live routes.'
                });
              }
            } catch {
              // ignore malformed URL fragments in prose
            }
          }
        }
      }

      const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
      return {
        status: hasFail ? 'FAIL' : 'PASS',
        checksEvaluated,
        findings
      };
    }
  };
}

export const auditor: ProdWeldRepoAuditor = createArtifactSyncAuditor();
