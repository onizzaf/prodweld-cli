import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import { findLineNumber, getStrippedCode } from './lexingHelpers.js';
import { getProductionFiles } from '../../runner/posixPathUtils.js';

const AUDITOR_ID = 'browser-extension-security';
const BUG_HOST_PERMS = 'mv3-overbroad-host-permissions';
const BUG_EXT_CONN = 'mv3-wildcard-externally-connectable';
const BUG_CONTENT_DOM = 'mv3-content-script-unsafe-dom';
const BUG_WEAK_CSP = 'mv3-weak-extension-csp';

const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|\.git|dist|out|coverage|fixtures|\.next|playwright-report|test-results)\//i;
const OVERBROAD_HOST_RE = /^(?:<all_urls>|\*:\/\/\*\/\*|https?:\/\/\*\/\*)$/;
const UNSAFE_DOM_RE = /\.(?:innerHTML|outerHTML)\s*=|\.insertAdjacentHTML\s*\(|\bdocument\.write\s*\(/;
const MSG_SOURCE_RE = /\b(?:postMessage|onMessage|addEventListener\s*\(\s*['"]message['"]|location\.(?:search|hash|href))\b/;
const SANITIZER_RE = /\b(?:DOMPurify|sanitizeHtml|escapeHtml|textContent)\b/;

export const auditor: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcChrome — Browser Extension (MV3) Security Auditor',
  description:
    'Audits Chrome/WebExtension manifests and content scripts for overbroad host permissions, wildcard externally_connectable rules, weak extension CSP, and unsafe DOM injection sinks.',
  bugClasses: [BUG_HOST_PERMS, BUG_EXT_CONN, BUG_CONTENT_DOM, BUG_WEAK_CSP],
  run(ctx) {
    const manifestFiles = getProductionFiles(ctx).filter((f) => {
      const rel = f.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(rel)) return false;
      if (!/(?:^|\/)manifest\.json$/i.test(rel)) return false;
      try {
        const parsed = JSON.parse(f.readText()) as { manifest_version?: unknown };
        return parsed?.manifest_version === 2 || parsed?.manifest_version === 3;
      } catch {
        return false;
      }
    });

    if (manifestFiles.length === 0) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'No Chrome/WebExtension manifest.json (MV2/MV3) detected in repository.',
        findings: []
      };
    }

    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;
    const contentScripts = new Set<string>();

    for (const mf of manifestFiles) {
      const normPath = mf.relPath.replace(/\\/g, '/');
      checksEvaluated++;
      const rawText = mf.readText();
      let manifest: Record<string, any>;
      try {
        manifest = JSON.parse(rawText) as Record<string, any>;
      } catch {
        continue;
      }

      // 1. Overbroad host permissions
      const hostList = [
        ...(Array.isArray(manifest.host_permissions) ? manifest.host_permissions : []),
        ...(Array.isArray(manifest.permissions) ? manifest.permissions : [])
      ].filter((v): v is string => typeof v === 'string');
      const badHost = hostList.find((h) => OVERBROAD_HOST_RE.test(h.trim()));
      if (badHost) {
        const hostCandidates = [
          rawText.indexOf(JSON.stringify(badHost)),
          rawText.indexOf(badHost),
          rawText.indexOf('"host_permissions"'),
          rawText.indexOf('"permissions"')
        ];
        const hostIdx = hostCandidates.find((idx) => idx >= 0) ?? 0;
        const hostLine = findLineNumber(rawText, hostIdx);
        findings.push({
          id: `${BUG_HOST_PERMS}-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_HOST_PERMS,
          severity: 'P1',
          title: `Overbroad extension host permission "${badHost}" in ${normPath}`,
          detail:
            'Requesting <all_urls> or wildcard host access exposes every visited site to extension script compromise (CWE-250).',
          evidence: badHost,
          filePath: normPath,
          line: hostLine,
          recommendation: 'Scope host_permissions strictly to the exact domains required (or use optional_host_permissions / activeTab).'
        });
      }

      // 2. Wildcard externally_connectable
      const extConn = manifest.externally_connectable;
      if (extConn && typeof extConn === 'object') {
        const matches = Array.isArray(extConn.matches) ? extConn.matches : [];
        const ids = Array.isArray(extConn.ids) ? extConn.ids : [];
        const badMatch = matches.find((m: unknown) => typeof m === 'string' && OVERBROAD_HOST_RE.test(m.trim()));
        if (badMatch || ids.includes('*')) {
          const extIdx = Math.max(0, rawText.indexOf('"externally_connectable"'));
          const extTarget = badMatch ? JSON.stringify(badMatch) : '"*"';
          const extMatchIdx = rawText.indexOf(extTarget, extIdx);
          const extLine = findLineNumber(rawText, extMatchIdx >= 0 ? extMatchIdx : extIdx);
          findings.push({
            id: `${BUG_EXT_CONN}-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: BUG_EXT_CONN,
            severity: 'P0',
            title: `Wildcard externally_connectable policy in ${normPath}`,
            detail:
              'Allowing any website or any extension ID to message your extension enables unauthorized privilege invocation (CWE-942).',
            evidence: badMatch ? `matches: ${String(badMatch)}` : 'ids: ["*"]',
            filePath: normPath,
            line: extLine,
            recommendation: 'Restrict externally_connectable.matches to exact HTTPS origins you control and enumerate specific extension IDs.'
          });
        }
      }

      // 3. Weak extension CSP
      const csp = manifest.content_security_policy;
      const cspStrings: string[] = [];
      if (typeof csp === 'string') {
        cspStrings.push(csp);
      } else if (csp && typeof csp === 'object') {
        for (const v of Object.values(csp)) {
          if (typeof v === 'string') cspStrings.push(v);
        }
      }
      const weakCspRe =
        /(?<![a-z0-9_-])unsafe-eval(?![a-z0-9_-])|(?<![a-z0-9_-])unsafe-inline(?![a-z0-9_-])|http:\/\//i;
      for (const policy of cspStrings) {
        const cspMatch = weakCspRe.exec(policy);
        if (cspMatch) {
          const cspIdx = Math.max(0, rawText.indexOf('"content_security_policy"'));
          const tokenIdx = rawText.indexOf(cspMatch[0], cspIdx);
          const policySnippetIdx = rawText.indexOf(policy.slice(0, 40), cspIdx);
          const cspLine = findLineNumber(
            rawText,
            tokenIdx >= 0 ? tokenIdx : policySnippetIdx >= 0 ? policySnippetIdx : cspIdx
          );
          findings.push({
            id: `${BUG_WEAK_CSP}-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: BUG_WEAK_CSP,
            severity: 'P1',
            title: `Weak extension Content Security Policy in ${normPath}`,
            detail:
              'Allowing unsafe-eval, unsafe-inline, or insecure http:// origins in extension CSP undermines WebExtension script isolation (CWE-693).',
            evidence: policy.slice(0, 140),
            filePath: normPath,
            line: cspLine,
            recommendation: "Use \"script-src 'self'; object-src 'self'\" without unsafe-eval, unsafe-inline, or remote http:// script sources."
          });
          break;
        }
      }

      // Collect referenced content scripts
      const csArr = Array.isArray(manifest.content_scripts) ? manifest.content_scripts : [];
      for (const entry of csArr) {
        const jsList = Array.isArray(entry?.js) ? entry.js : [];
        for (const jsRel of jsList) {
          if (typeof jsRel === 'string') {
            contentScripts.add(jsRel.replace(/^\.\//, '').replace(/\\/g, '/'));
          }
        }
      }
    }

    // 4. Content script unsafe DOM injection
    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(normPath)) continue;
      if (!/\.(?:ts|tsx|js|jsx|mjs|cjs)$/i.test(normPath)) continue;
      const isContentScript =
        contentScripts.has(normPath) ||
        [...contentScripts].some((cs) => normPath.endsWith(`/${cs}`)) ||
        /(?:^|\/)content[-_]?script/i.test(normPath);
      if (!isContentScript) continue;
      checksEvaluated++;
      const raw = file.readText();
      const code = getStrippedCode(file);
      const sinkHit = UNSAFE_DOM_RE.exec(code);
      if (sinkHit && MSG_SOURCE_RE.test(code) && !SANITIZER_RE.test(code)) {
        const line = findLineNumber(raw, sinkHit.index);
        findings.push({
          id: `${BUG_CONTENT_DOM}-${normPath}-${line}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_CONTENT_DOM,
          severity: 'P1',
          title: `Unsafe DOM injection sink in extension content script ${normPath}`,
          detail:
            'Assigning innerHTML/outerHTML/insertAdjacentHTML from message or location data inside a content script enables DOM XSS on host pages (CWE-79).',
          evidence: sinkHit[0],
          filePath: normPath,
          line,
          recommendation: 'Use textContent or createElement() instead of raw HTML sinks, or sanitize with DOMPurify.'
        });
      }
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    return {
      status: hasFail ? 'FAIL' : 'PASS',
      checksEvaluated: Math.max(checksEvaluated, 1),
      findings
    };
  }
};
