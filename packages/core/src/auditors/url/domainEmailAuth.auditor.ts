import dnsPromises from 'node:dns/promises';
import net from 'node:net';
import tls from 'node:tls';
import { getOrRunOriginProbe, parseUrlSafe } from '../../analysis/urlParseSafe.js';
import type { AuditFinding, ProdWeldUrlAuditor } from '../../types.js';

const PROBE_TIMEOUT_MS = 4_000;
const MS_PER_DAY = 86_400_000;
const TLS_WARNING_DAYS = 14;
const SECOND_LEVEL_PUBLIC_LABELS = new Set(['co', 'com', 'org', 'net', 'edu', 'gov', 'ac', 'mil']);
const TRANSIENT_DNS_CODES = new Set([
  'ETIMEOUT',
  'TIMEOUT',
  'ETIMEDOUT',
  'EAI_AGAIN',
  'ECONNREFUSED',
  'ECONNRESET',
  'ESERVFAIL',
  'ECANCELLED'
]);
const DEFINITIVE_ABSENCE_DNS_CODES = new Set(['ENODATA', 'ENOTFOUND', 'NODATA', 'NOTFOUND', 'NXDOMAIN']);

export type TxtResolver = (hostname: string) => Promise<string[][]>;

export interface TlsCertInfo {
  validTo: string;
}

export type TlsCertProbe = (hostname: string, port: number) => Promise<TlsCertInfo | null>;

function createTimeoutError(message: string): NodeJS.ErrnoException {
  const err = new Error(message) as NodeJS.ErrnoException;
  err.code = 'ETIMEOUT';
  return err;
}

export async function defaultResolveTxt(hostname: string): Promise<string[][]> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      dnsPromises.resolveTxt(hostname),
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          reject(createTimeoutError(`DNS TXT lookup timed out after ${PROBE_TIMEOUT_MS}ms for ${hostname}`));
        }, PROBE_TIMEOUT_MS);
        timer.unref?.();
      })
    ]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

export async function defaultProbeTlsCert(hostname: string, port: number): Promise<TlsCertInfo | null> {
  return new Promise<TlsCertInfo | null>((resolve) => {
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let socket: tls.TLSSocket | undefined;

    const finish = (result: TlsCertInfo | null) => {
      if (settled) return;
      settled = true;
      try {
        if (timer !== undefined) {
          clearTimeout(timer);
        }
        if (socket && !socket.destroyed) {
          socket.destroy();
        }
      } finally {
        resolve(result);
      }
    };

    timer = setTimeout(() => {
      finish(null);
    }, PROBE_TIMEOUT_MS);
    timer.unref?.();

    try {
      const connectOpts: tls.ConnectionOptions = {
        host: hostname,
        port,
        rejectUnauthorized: false,
        ...(net.isIP(hostname) === 0 ? { servername: hostname } : {})
      };
      socket = tls.connect(connectOpts);
      socket.setTimeout(PROBE_TIMEOUT_MS);

      socket.once('secureConnect', () => {
        try {
          const cert = socket?.getPeerCertificate();
          const validTo = cert && typeof cert.valid_to === 'string' ? cert.valid_to.trim() : '';
          finish(validTo ? { validTo } : null);
        } catch {
          finish(null);
        }
      });

      socket.once('timeout', () => {
        finish(null);
      });

      socket.once('error', () => {
        finish(null);
      });
    } catch {
      finish(null);
    }
  });
}

function parseUrlSafely(raw: string): URL | null {
  return parseUrlSafe(raw);
}

function normalizeUrlHref(raw: string): string {
  const parsed = parseUrlSafely(raw);
  return parsed ? parsed.href : raw;
}

function isLocalHostname(rawHostname: string, cleanHostname: string): boolean {
  return (
    rawHostname === 'localhost' ||
    cleanHostname === 'localhost' ||
    cleanHostname === '127.0.0.1' ||
    cleanHostname === '::1' ||
    rawHostname === '[::1]' ||
    cleanHostname.endsWith('.local') ||
    cleanHostname.endsWith('.localhost') ||
    /^127\./.test(cleanHostname)
  );
}

function isPublicSecondLevelSuffix(labels: readonly string[]): boolean {
  return (
    labels.length === 2 &&
    (labels[1]?.length ?? 0) === 2 &&
    SECOND_LEVEL_PUBLIC_LABELS.has((labels[0] ?? '').toLowerCase())
  );
}

function buildCandidateDomains(hostname: string): string[] {
  const parts = hostname.split('.').filter(Boolean);
  if (parts.length <= 1) return hostname ? [hostname] : [];

  const candidates: string[] = [];
  for (let i = 0; i <= parts.length - 2; i++) {
    const slice = parts.slice(i);
    if (i > 0 && isPublicSecondLevelSuffix(slice)) {
      continue;
    }
    candidates.push(slice.join('.'));
  }
  return candidates.length > 0 ? candidates : [hostname];
}

function classifyDnsError(err: unknown): 'transient' | 'absent' {
  if (err && typeof err === 'object') {
    const maybeCode = (err as { code?: unknown }).code;
    if (typeof maybeCode === 'string') {
      const upper = maybeCode.toUpperCase();
      if (TRANSIENT_DNS_CODES.has(upper)) return 'transient';
      if (DEFINITIVE_ABSENCE_DNS_CODES.has(upper)) return 'absent';
    }
    const maybeMessage = (err as { message?: unknown }).message;
    if (typeof maybeMessage === 'string' && /timeout|timed\s*out/i.test(maybeMessage)) {
      return 'transient';
    }
  }
  return 'transient';
}

async function lookupTxtPattern(
  candidates: readonly string[],
  resolveTxt: TxtResolver,
  transformHost: (domain: string) => string,
  pattern: RegExp
): Promise<{ status: 'found' | 'missing' | 'inconclusive'; record?: string; domain?: string }> {
  let sawDefinitiveResult = false;
  let sawTransientError = false;

  for (const domain of candidates) {
    const targetHost = transformHost(domain);
    try {
      const records = await resolveTxt(targetHost);
      sawDefinitiveResult = true;
      for (const chunks of records) {
        const joined = chunks.join('');
        if (pattern.test(joined)) {
          return { status: 'found', record: joined, domain };
        }
      }
    } catch (err) {
      if (classifyDnsError(err) === 'absent') {
        sawDefinitiveResult = true;
      } else {
        sawTransientError = true;
      }
    }
  }

  if (sawTransientError) return { status: 'inconclusive' };
  return sawDefinitiveResult ? { status: 'missing' } : { status: 'inconclusive' };
}

const INBOUND_ONLY_SPF_INCLUDES = new Set([
  '_spf.mx.cloudflare.net'
]);

export interface OutboundEmailAlignmentResult {
  aligned: boolean;
  strictDmarc: boolean;
  inboundOnlySpf: boolean;
  reason?: string;
}

export function analyzeOutboundEmailAuthAlignment(
  spfRecord: string | undefined,
  dmarcRecord: string | undefined
): OutboundEmailAlignmentResult {
  if (!spfRecord || !dmarcRecord) {
    return { aligned: true, strictDmarc: false, inboundOnlySpf: false };
  }
  const hasStrictAspf = /\baspf\s*=\s*s\b/i.test(dmarcRecord);
  const hasStrictAdkim = /\badkim\s*=\s*s\b/i.test(dmarcRecord);
  const strictDmarc = hasStrictAspf || hasStrictAdkim;
  if (!strictDmarc) {
    return { aligned: true, strictDmarc: false, inboundOnlySpf: false };
  }

  const includes = [...spfRecord.matchAll(/\binclude:([^\s]+)/gi)]
    .map((m) => (m[1] ?? '').toLowerCase())
    .filter(Boolean);
  const hasExplicitIp = /\b(?:ip4|ip6):[^\s]+/i.test(spfRecord);
  const hasInboundOnlyInclude = includes.some((inc) => INBOUND_ONLY_SPF_INCLUDES.has(inc));
  const hasOutboundInclude = includes.some((inc) => !INBOUND_ONLY_SPF_INCLUDES.has(inc));

  if (hasInboundOnlyInclude && !hasOutboundInclude && !hasExplicitIp) {
    return {
      aligned: false,
      strictDmarc: true,
      inboundOnlySpf: true,
      reason: `Strict DMARC (${hasStrictAspf ? 'aspf=s' : ''}${hasStrictAspf && hasStrictAdkim ? ', ' : ''}${hasStrictAdkim ? 'adkim=s' : ''}) paired with inbound-only SPF (${includes.join(', ')}) and no outbound mail sender include:`
    };
  }

  return { aligned: true, strictDmarc: true, inboundOnlySpf: false };
}

export function createDomainEmailAuthAuditor(deps?: {
  resolveTxt?: TxtResolver;
  probeTlsCert?: TlsCertProbe;
  now?: () => number;
}): ProdWeldUrlAuditor {
  const resolveTxt = deps?.resolveTxt ?? defaultResolveTxt;
  const probeTlsCert = deps?.probeTlsCert ?? defaultProbeTlsCert;
  const now = deps?.now ?? (() => Date.now());

  return {
    id: 'domain-email-auth',
    scope: 'url',
    tier: 'release',
    displayName: 'WeldDomain — Domain Email Auth, Mixed Content & TLS Expiry Auditor',
    description:
      'Audits HTTPS pages for mixed-content http:// subresources, missing SPF/DMARC DNS TXT email authentication, strict DMARC vs inbound-only SPF/DKIM alignment, and expiring or expired TLS certificates.',
    bugClasses: [
      'mixed-content-asset',
      'missing-email-auth',
      'expiring-tls-cert',
      'unaligned-outbound-email-auth'
    ],
    async run(ctx) {
      const findings: AuditFinding[] = [];
      let checksEvaluated = 0;

      const effectiveUrl = ctx.telemetry.finalUrl || ctx.url;
      const parsed = parseUrlSafely(effectiveUrl) ?? parseUrlSafely(ctx.url);

      const isHttps = parsed?.protocol === 'https:';
      const rawHostname = parsed ? parsed.hostname.toLowerCase() : '';
      const hostname = rawHostname.replace(/^\[|\]$/g, '');
      const parsedPort = parsed?.port ? Number.parseInt(parsed.port, 10) : 443;
      const port = Number.isFinite(parsedPort) && parsedPort > 0 ? parsedPort : 443;
      const isLocalHost = !hostname || isLocalHostname(rawHostname, hostname);
      const isIp = hostname ? net.isIP(hostname) !== 0 : false;

      // 1. Mixed-content http:// subresources on HTTPS pages (always runs offline & online)
      checksEvaluated++;
      if (isHttps) {
        const initialUrl = ctx.telemetry.initialUrl || '';
        const initialWasHttpRedirect = /^http:\/\//i.test(initialUrl);
        const normalizedInitialUrl = initialWasHttpRedirect ? normalizeUrlHref(initialUrl) : '';
        const seenMixedUrls = new Set<string>();

        for (const rec of ctx.telemetry.networkRecords) {
          if (!/^http:\/\//i.test(rec.url)) continue;
          if (
            initialWasHttpRedirect &&
            rec.resourceType === 'document' &&
            (rec.url === initialUrl || normalizeUrlHref(rec.url) === normalizedInitialUrl)
          ) {
            continue;
          }
          if (seenMixedUrls.has(rec.url)) continue;
          seenMixedUrls.add(rec.url);

          const idx = seenMixedUrls.size - 1;
          findings.push({
            id: `domain-mixed-content-${idx}`,
            auditorId: 'domain-email-auth',
            bugClass: 'mixed-content-asset',
            severity: 'P1',
            title: `Mixed content: insecure http:// ${rec.resourceType || 'subresource'} loaded on HTTPS page`,
            detail:
              'Loading subresources over unencrypted http:// on an https:// page exposes users to man-in-the-middle tampering and browser mixed-content blocking.',
            evidence: `${rec.resourceType || 'subresource'} | ${rec.url} (page=${effectiveUrl})`,
            url: rec.url,
            recommendation:
              'Update the asset URL to https:// (or a relative/same-origin HTTPS path) and enforce Content-Security-Policy: upgrade-insecure-requests.'
          });
        }

        // Also detect browser-blocked active mixed-content elements present in DOM (never emit completed response events)
        if (typeof ctx.page?.evaluate === 'function') {
          try {
            const domActiveMixed = await ctx.page.evaluate<Array<{ tag: string; url: string }>>(`(() => {
              const out = [];
              const pushAttr = (selector, attr, tag) => {
                for (const el of document.querySelectorAll(selector)) {
                  const raw = (el.getAttribute(attr) || '').trim();
                  if (!/^http:\\/\\//i.test(raw)) continue;
                  out.push({ tag, url: raw });
                }
              };
              pushAttr('script[src]', 'src', 'script');
              pushAttr('link[rel~="stylesheet"][href]', 'href', 'stylesheet');
              pushAttr('iframe[src]', 'src', 'iframe');
              pushAttr('object[data]', 'data', 'object');
              pushAttr('embed[src]', 'src', 'embed');
              return out;
            })()`);
            if (Array.isArray(domActiveMixed)) {
              for (const item of domActiveMixed) {
                if (!item?.url || !/^http:\/\//i.test(item.url)) continue;
                if (seenMixedUrls.has(item.url)) continue;
                seenMixedUrls.add(item.url);
                const idx = seenMixedUrls.size - 1;
                findings.push({
                  id: `domain-mixed-active-dom-${idx}`,
                  auditorId: 'domain-email-auth',
                  bugClass: 'mixed-content-asset',
                  severity: 'P1',
                  title: `Mixed active content: insecure http:// ${item.tag} referenced on HTTPS page`,
                  detail:
                    'Active subresources (scripts, stylesheets, iframes, objects, embeds) referenced over plaintext http:// from an https:// page are blocked by modern browsers and expose users to man-in-the-middle code injection.',
                  evidence: `<${item.tag}> | ${item.url} (page=${effectiveUrl})`,
                  url: item.url,
                  recommendation:
                    'Change the resource URL to https:// (or a same-origin HTTPS path) and enforce Content-Security-Policy: upgrade-insecure-requests.'
                });
              }
            }
          } catch {
            // Non-fatal in minimal mock page environments
          }
        }

        // Also catch Chromium console warnings for blocked active mixed-content requests
        const mixedConsoleRe =
          /Mixed Content:.*(?:requested an insecure\s+(script|stylesheet|frame|iframe|object|embed|XMLHttpRequest|fetch|endpoint|resource)\s+'(http:\/\/[^']+)'|attempted to connect to the insecure\s+(WebSocket endpoint)\s+'(ws:\/\/[^']+)')/i;
        for (const msg of ctx.telemetry.consoleErrors ?? []) {
          const m = mixedConsoleRe.exec(msg);
          const kind = (m?.[1] ?? m?.[3])?.toLowerCase();
          const blockedUrl = m?.[2] ?? m?.[4];
          if (!kind || !blockedUrl) continue;
          if (seenMixedUrls.has(blockedUrl)) continue;
          seenMixedUrls.add(blockedUrl);
          const idx = seenMixedUrls.size - 1;
          const schemeLabel = /^ws:\/\//i.test(blockedUrl) ? 'ws://' : 'http://';
          findings.push({
            id: `domain-mixed-active-console-${idx}`,
            auditorId: 'domain-email-auth',
            bugClass: 'mixed-content-asset',
            severity: 'P1',
            title: `Mixed active content blocked: insecure ${schemeLabel} ${kind} on HTTPS page`,
            detail:
              `Browser blocked an insecure active ${schemeLabel} resource requested from an https:// page. Fix the URL so functionality works securely across all browsers.`,
            evidence: msg.slice(0, 220),
            url: blockedUrl,
            recommendation:
              'Update the requested resource URL to https:// (or wss:// for WebSockets) and enforce Content-Security-Policy: upgrade-insecure-requests.'
          });
        }
      }

      // 2. DNS SPF & DMARC email authentication + outbound alignment & optional DKIM selectors (online public non-IP HTTPS hostnames only)
      const originKey = parsed?.origin.toLowerCase() ?? hostname;
      if (ctx.online === true && isHttps && !isLocalHost && !isIp) {
        checksEvaluated++;
        const candidates = buildCandidateDomains(hostname);
        const [spfRes, dmarcRes] = await getOrRunOriginProbe(
          ctx.originProbeCache,
          `${originKey}::domain-dns-spf-dmarc::${candidates.join(',')}`,
          () =>
            Promise.all([
              lookupTxtPattern(candidates, resolveTxt, (d) => d, /\bv=spf1\b/i),
              lookupTxtPattern(candidates, resolveTxt, (d) => `_dmarc.${d}`, /\bv=dmarc1\b/i)
            ])
        );

        const missingRecords: string[] = [];
        if (spfRes.status === 'missing') missingRecords.push('SPF (v=spf1)');
        if (dmarcRes.status === 'missing') missingRecords.push('DMARC (v=DMARC1)');

        const apex = candidates[candidates.length - 1] ?? hostname;

        if (missingRecords.length > 0) {
          findings.push({
            id: 'domain-missing-email-auth',
            auditorId: 'domain-email-auth',
            bugClass: 'missing-email-auth',
            severity: 'P2',
            findingScope: 'origin',
            title: `Missing email authentication DNS record(s): ${missingRecords.join(' & ')}`,
            detail:
              'Without SPF and DMARC TXT records, attackers can spoof outbound emails from your domain and legitimate transactional messages risk spam filtering.',
            evidence: `Checked [${candidates.join(', ')}]: missing ${missingRecords.join(', ')}`,
            url: effectiveUrl,
            recommendation: `Publish an SPF TXT record ("v=spf1 ... ~all") on ${apex} and a DMARC TXT record ("v=DMARC1; p=quarantine; rua=mailto:...") at _dmarc.${apex}.`
          });
        }

        const alignment = analyzeOutboundEmailAuthAlignment(spfRes.record, dmarcRes.record);
        if (!alignment.aligned) {
          findings.push({
            id: 'domain-unaligned-outbound-spf-dmarc',
            auditorId: 'domain-email-auth',
            bugClass: 'unaligned-outbound-email-auth',
            severity: 'P1',
            findingScope: 'origin',
            title: 'Strict DMARC paired with inbound-only SPF breaks outbound email deliverability',
            detail:
              'Strict DMARC alignment (aspf=s / adkim=s) with an inbound-only SPF record (e.g. _spf.mx.cloudflare.net without an outbound mail sender include:) causes outbound replies and transactional emails to fail DMARC.',
            evidence: `${alignment.reason ?? 'Strict DMARC + inbound-only SPF'} | SPF="${spfRes.record ?? ''}" | DMARC="${dmarcRes.record ?? ''}"`,
            url: effectiveUrl,
            recommendation: `Add your outbound SMTP/transactional provider's SPF include: mechanism to ${apex} and publish aligned DKIM selector records under ${apex}.`
          });
        }

        const dkimSelectors = (ctx.capabilities?.dkimSelectors ?? [])
          .map((s) => s.trim())
          .filter(Boolean);
        for (const selector of dkimSelectors) {
          const dkimRes = await getOrRunOriginProbe(
            ctx.originProbeCache,
            `${originKey}::domain-dns-dkim::${apex}::${selector.toLowerCase()}`,
            () =>
              lookupTxtPattern(
                [apex],
                resolveTxt,
                (d) => `${selector}._domainkey.${d}`,
                /(?:\bv=DKIM1\b|\bp=[A-Za-z0-9+/=]{16,})/i
              )
          );
          if (dkimRes.status === 'missing') {
            findings.push({
              id: `domain-missing-dkim-${selector.toLowerCase().replace(/[^a-z0-9_-]+/g, '-')}`,
              auditorId: 'domain-email-auth',
              bugClass: 'unaligned-outbound-email-auth',
              severity: 'P1',
              findingScope: 'origin',
              title: `Missing or invalid DKIM selector TXT record: ${selector}._domainkey.${apex}`,
              detail:
                'Configured DKIM selector did not resolve to a valid DKIM public key TXT record, risking outbound email rejection under strict DMARC.',
              evidence: `No valid v=DKIM1/p= TXT record found at ${selector}._domainkey.${apex}`,
              url: effectiveUrl,
              recommendation: `Publish the provider's DKIM public key TXT record at ${selector}._domainkey.${apex} and verify alignment.`
            });
          }
        }
      }

      // 3. TLS certificate expiry check (online non-localhost HTTPS targets only)
      if (ctx.online === true && isHttps && !isLocalHost) {
        checksEvaluated++;
        const certInfo = await getOrRunOriginProbe(
          ctx.originProbeCache,
          `${originKey}::domain-tls-cert::${hostname}:${port}`,
          async () => {
            try {
              return await probeTlsCert(hostname, port);
            } catch {
              return null;
            }
          }
        );

        if (certInfo && typeof certInfo.validTo === 'string') {
          const expiresAtMs = Date.parse(certInfo.validTo);
          if (Number.isFinite(expiresAtMs)) {
            const daysRemaining = (expiresAtMs - now()) / MS_PER_DAY;
            if (daysRemaining <= 0) {
              findings.push({
                id: 'domain-tls-expired',
                auditorId: 'domain-email-auth',
                bugClass: 'expiring-tls-cert',
                severity: 'P0',
                findingScope: 'origin',
                title: 'TLS certificate has expired',
                detail:
                  'An expired TLS certificate causes browsers to block access with full-page security warnings and breaks API/webhook integrations.',
                evidence: `host=${hostname}:${port} | valid_to=${certInfo.validTo} | daysRemaining=${daysRemaining.toFixed(1)}`,
                url: effectiveUrl,
                recommendation:
                  'Renew and deploy a valid TLS certificate immediately and verify automated certificate renewal.'
              });
            } else if (daysRemaining < TLS_WARNING_DAYS) {
              const wholeDays = Math.max(0, Math.floor(daysRemaining));
              findings.push({
                id: 'domain-tls-expiring-soon',
                auditorId: 'domain-email-auth',
                bugClass: 'expiring-tls-cert',
                severity: 'P1',
                findingScope: 'origin',
                title: `TLS certificate expires in ${wholeDays} day${wholeDays === 1 ? '' : 's'}`,
                detail:
                  'TLS certificates with fewer than 14 days remaining risk an imminent production outage if automated renewal is failing.',
                evidence: `host=${hostname}:${port} | valid_to=${certInfo.validTo} | daysRemaining=${daysRemaining.toFixed(1)}`,
                url: effectiveUrl,
                recommendation:
                  'Renew the TLS certificate before expiry and inspect ACME or CDN managed-certificate renewal logs.'
              });
            }
          }
        }
      }

      const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
      const skippedBugClasses =
        ctx.online !== true
          ? ['missing-email-auth', 'expiring-tls-cert', 'unaligned-outbound-email-auth']
          : undefined;
      return {
        status: hasFail ? 'FAIL' : 'PASS',
        checksEvaluated,
        ...(skippedBugClasses ? { skippedBugClasses } : {}),
        findings
      };
    }
  };
}

export const auditor: ProdWeldUrlAuditor = createDomainEmailAuthAuditor();
