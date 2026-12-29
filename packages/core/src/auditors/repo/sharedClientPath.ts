import type { RepoAuditContext } from '../../types.js';

const USE_CLIENT_RE = /^\s*['"]use client['"]/m;
const USE_SERVER_RE = /(?:^|[;{\r\n])\s*(['"])use server\1\s*(?:;|$|[\r\n])/m;
const SERVER_DIR_RE =
  /(?:^|\/)(?:api|routes|server|servers|functions|workers|backend|cli|scripts|mcp|middleware|trpc)\/|(?:^|\/)route\.[cm]?[jt]s$/i;
const EXPLICIT_CLIENT_DIR_RE =
  /^(?:components|client|views|hooks|stores|public|apps\/[^/]+\/src\/(?:components|pages|views|hooks|stores))\//i;
const CLIENT_SRC_ROOT_RE = /^(?:src|app|apps\/[^/]+\/src|components|pages|client|lib\/client)\//i;
const BROWSER_UI_EXT_RE = /\.(?:tsx|jsx|svelte|astro|vue)$/i;
const NODE_OR_SERVER_IMPORT_RE =
  /(?:from\s+|require\s*\(\s*)['"](?:node:[a-z0-9/_-]+|fs|path|http|https|crypto|child_process|hono(?:\/[^'"]+)?|express|fastify|@fastify\/[^'"]+|@modelcontextprotocol\/[^'"]+|next\/server|next\/headers)['"]/i;
const FRONTEND_PKG_RE =
  /"(?:react|react-dom|next|vite|vue|svelte|@sveltejs\/kit|astro|@angular\/core|solid-js|preact)"\s*:/;
const BACKEND_PKG_RE =
  /"(?:hono|express|fastify|@modelcontextprotocol\/sdk|wrangler|commander|yargs|koa|nestjs|@nestjs\/core)"\s*:|"bin"\s*:/;

const packageKindCache = new WeakMap<readonly unknown[], 'backend-only' | 'frontend-or-fullstack' | 'unknown'>();

function detectRepoPackageKind(ctx: RepoAuditContext): 'backend-only' | 'frontend-or-fullstack' | 'unknown' {
  const cached = packageKindCache.get(ctx.files);
  if (cached) return cached;

  const pkgFiles = ctx.files.filter((f) => {
    const p = f.relPath.replace(/\\/g, '/').toLowerCase();
    return p === 'package.json' || p.endsWith('/package.json');
  });
  if (pkgFiles.length === 0) {
    packageKindCache.set(ctx.files, 'unknown');
    return 'unknown';
  }

  let hasFrontend = false;
  let hasBackend = false;
  for (const pkg of pkgFiles) {
    const txt = pkg.readText();
    if (!txt) continue;
    if (FRONTEND_PKG_RE.test(txt)) hasFrontend = true;
    if (BACKEND_PKG_RE.test(txt)) hasBackend = true;
  }

  const kind = hasFrontend ? 'frontend-or-fullstack' : hasBackend ? 'backend-only' : 'unknown';
  packageKindCache.set(ctx.files, kind);
  return kind;
}

/**
 * Distinguishes real browser/client modules from server-only `src/` files
 * (Node, Hono, Cloudflare Workers, MCP servers, Next.js App Router RSC/Actions).
 */
export function isBrowserClientFile(
  relPath: string,
  text: string,
  ctx: RepoAuditContext
): boolean {
  const norm = relPath.replace(/\\/g, '/');

  if (USE_SERVER_RE.test(text)) return false;
  if (SERVER_DIR_RE.test(norm)) return false;
  if (/^pages\/api\//i.test(norm)) return false;
  if (NODE_OR_SERVER_IMPORT_RE.test(text)) return false;

  if (USE_CLIENT_RE.test(text)) return true;

  const isAppRouterDir = /^app\//i.test(norm);
  if (isAppRouterDir) {
    // Next.js App Router defaults to Server Components unless `'use client'` is declared
    return false;
  }

  if (BROWSER_UI_EXT_RE.test(norm)) return true;
  if (EXPLICIT_CLIENT_DIR_RE.test(norm)) return true;
  if (/\bfrom\s+['"]react(?:-dom)?['"]|\bwindow\.|\bdocument\./.test(text)) return true;

  if (!CLIENT_SRC_ROOT_RE.test(norm)) return false;

  // Ambiguous `src/*.ts` or `src/*.js`: exempt pure backend/SDK/CLI packages
  if (detectRepoPackageKind(ctx) === 'backend-only') {
    return false;
  }

  return true;
}
