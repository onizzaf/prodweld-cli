import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import type { AddressInfo } from 'node:net';

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.pdf': 'application/pdf',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8'
};

interface HeaderRule {
  pattern: string;
  detach: string[];
  headers: Record<string, string>;
}

/**
 * Parses Cloudflare Pages / Netlify style `_headers` files into simple path rules,
 * including `! Header-Name` detach directives.
 */
export function parseHeadersFile(content: string): HeaderRule[] {
  const rules: HeaderRule[] = [];
  let current: HeaderRule | null = null;
  for (const rawLine of content.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (!rawLine.startsWith(' ') && !rawLine.startsWith('\t')) {
      current = { pattern: trimmed, detach: [], headers: {} };
      rules.push(current);
    } else if (current) {
      if (trimmed.startsWith('!')) {
        const detachName = trimmed.slice(1).trim();
        if (detachName) {
          current.detach.push(detachName);
        }
        continue;
      }
      const colonIdx = trimmed.indexOf(':');
      if (colonIdx > 0) {
        const key = trimmed.slice(0, colonIdx).trim();
        const val = trimmed.slice(colonIdx + 1).trim();
        current.headers[key] = val;
      }
    }
  }
  return rules;
}

function matchPattern(pattern: string, urlPath: string): boolean {
  if (pattern === '/*') return true;
  if (pattern.endsWith('/*')) {
    return urlPath.startsWith(pattern.slice(0, -1));
  }
  return pattern === urlPath;
}

export interface EphemeralServerHandle {
  url: string;
  port: number;
  close: () => Promise<void>;
}

/**
 * Starts an ephemeral in-process HTTP static server bound strictly to 127.0.0.1:0.
 * Applies `_headers` if present in `rootDir`. Always call `close()` in a finally block.
 */
export async function startStaticPreviewServer(rootDir: string): Promise<EphemeralServerHandle> {
  const resolvedRoot = path.resolve(rootDir);
  if (!fs.existsSync(resolvedRoot) || !fs.statSync(resolvedRoot).isDirectory()) {
    throw new Error(`Static preview directory does not exist: ${resolvedRoot}`);
  }
  const realRoot = fs.realpathSync(resolvedRoot);

  const headersPath = path.join(resolvedRoot, '_headers');
  const headerRules = fs.existsSync(headersPath)
    ? parseHeadersFile(fs.readFileSync(headersPath, 'utf8'))
    : [];

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
    let pathname: string;
    try {
      pathname = decodeURIComponent(reqUrl.pathname);
    } catch (err) {
      if (err instanceof URIError) {
        res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Bad Request');
        return;
      }
      throw err;
    }
    if (pathname === '/') pathname = '/index.html';

    // Prevent directory traversal outside rootDir (including sibling-prefix bypasses)
    const candidate = path.resolve(resolvedRoot, `.${pathname}`);
    if (candidate !== resolvedRoot && !candidate.startsWith(resolvedRoot + path.sep)) {
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Forbidden');
      return;
    }

    let filePath = candidate;
    let statusCode = 200;
    if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      const nestedIndex = path.join(candidate, 'index.html');
      const isDotfileProbe = pathname.split('/').some((seg) => seg.startsWith('.') && seg.length > 1);
      const htmlCandidate = candidate + '.html';
      const custom404 = path.join(resolvedRoot, '404.html');
      if (fs.existsSync(nestedIndex)) {
        filePath = nestedIndex;
      } else if (
        !isDotfileProbe &&
        !path.extname(pathname) &&
        fs.existsSync(htmlCandidate) &&
        fs.statSync(htmlCandidate).isFile()
      ) {
        filePath = htmlCandidate;
      } else if (
        !isDotfileProbe &&
        fs.existsSync(custom404) &&
        fs.statSync(custom404).isFile() &&
        !path.extname(pathname)
      ) {
        filePath = custom404;
        statusCode = 404;
      } else if (!isDotfileProbe && !path.extname(pathname)) {
        filePath = path.join(resolvedRoot, 'index.html');
      } else {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Not Found');
        return;
      }
    }

    if (!fs.existsSync(filePath)) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
      return;
    }

    // Prevent symlink or Windows junction escapes outside realRoot
    let realFilePath: string;
    try {
      realFilePath = fs.realpathSync(filePath);
    } catch {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
      return;
    }
    const realRootPrefix = realRoot.endsWith(path.sep) ? realRoot : realRoot + path.sep;
    if (realFilePath !== realRoot && !realFilePath.startsWith(realRootPrefix)) {
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Forbidden');
      return;
    }
    if (!fs.statSync(realFilePath).isFile()) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
      return;
    }
    filePath = realFilePath;

    const ext = path.extname(filePath).toLowerCase();
    const outHeaders: Record<string, string> = {
      'Content-Type': MIME_TYPES[ext] ?? 'application/octet-stream'
    };

    for (const rule of headerRules) {
      if (matchPattern(rule.pattern, reqUrl.pathname)) {
        for (const detachName of rule.detach) {
          const targetLower = detachName.toLowerCase();
          for (const existingKey of Object.keys(outHeaders)) {
            if (existingKey.toLowerCase() === targetLower) {
              delete outHeaders[existingKey];
            }
          }
        }
        for (const [key, val] of Object.entries(rule.headers)) {
          const keyLower = key.toLowerCase();
          // Plain-HTTP 127.0.0.1 preview server cannot serve TLS; strip upgrade-insecure-requests
          // so WebKit does not upgrade loopback http://127.0.0.1 subresources to https:// (SSL error).
          const effectiveVal =
            keyLower === 'content-security-policy'
              ? val
                  .split(';')
                  .map((d) => d.trim())
                  .filter((d) => d.length > 0 && d.toLowerCase() !== 'upgrade-insecure-requests')
                  .join('; ')
              : val;
          const existingKey = Object.keys(outHeaders).find((k) => k.toLowerCase() === keyLower);
          if (existingKey) {
            outHeaders[existingKey] = `${outHeaders[existingKey]}, ${effectiveVal}`;
          } else {
            outHeaders[key] = effectiveVal;
          }
        }
      }
    }

    const data = fs.readFileSync(filePath);
    outHeaders['Content-Length'] = String(data.byteLength);
    res.writeHead(statusCode, outHeaders);
    res.end(data);
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve());
  });

  const addr = server.address() as AddressInfo;
  const port = addr.port;
  return {
    url: `http://127.0.0.1:${port}/`,
    port,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      })
  };
}
