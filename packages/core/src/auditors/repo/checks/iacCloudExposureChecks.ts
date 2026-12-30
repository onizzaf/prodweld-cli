import type { AuditFinding, ProdWeldRepoAuditor } from '../../../types.js';
import { findLineNumber } from '../lexingHelpers.js';
import { getProductionFiles } from '../../../runner/posixPathUtils.js';

const AUDITOR_ID = 'iac-cloud-exposure';
const BUG_PUBLIC_EXPOSURE = 'iac-public-ingress-or-bucket';
const BUG_K8S_PRIVILEGED = 'k8s-privileged-container';
const BUG_WILDCARD_IAM = 'iac-hardcoded-wildcard-iam';

const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|\.git|dist|out|coverage|fixtures|\.next|playwright-report|test-results|__tests__|\.github\/workflows)\//i;
const TERRAFORM_RE = /\.(?:tf|tfvars)$/i;
const YAML_RE = /\.ya?ml$/i;
const K8S_WORKLOAD_KIND_RE = /^\s*kind:\s*['"]?(?:Deployment|Pod|StatefulSet|DaemonSet|Job|CronJob|ReplicaSet)['"]?\s*$/m;
const CFN_OR_SLS_RE =
  /AWSTemplateFormatVersion:|^(?:template|serverless)\.ya?ml$|(?:^|\/)(?:template|serverless)\.ya?ml$/i;

const SENSITIVE_PORTS = new Set([22, 3389, 5432, 3306, 6379, 27017, 9200, 1433, 5672]);

function isSensitivePortRange(fromPort: number | null, toPort: number | null, protocol?: string): boolean {
  if (protocol && protocol.toLowerCase() === '-1') return true;
  if (fromPort === null || toPort === null) return false;
  if (fromPort === 0 && (toPort === 0 || toPort === 65535)) return true;
  for (const p of SENSITIVE_PORTS) {
    if (p >= fromPort && p <= toPort) return true;
  }
  return false;
}

function stripHclCommentsPreserveLines(raw: string): string {
  const out: string[] = [];
  let i = 0;
  let quote: '"' | '\'' | null = null;

  while (i < raw.length) {
    const ch = raw[i]!;
    const next = raw[i + 1];

    if (quote) {
      out.push(ch);
      if (ch === '\\' && i + 1 < raw.length) {
        out.push(next!);
        i += 2;
        continue;
      }
      if (ch === quote) {
        quote = null;
      }
      i++;
      continue;
    }

    if (ch === '"' || ch === '\'') {
      quote = ch;
      out.push(ch);
      i++;
      continue;
    }

    if (ch === '#') {
      while (i < raw.length && raw[i] !== '\n') {
        out.push(' ');
        i++;
      }
      continue;
    }

    if (ch === '/' && next === '/') {
      out.push(' ', ' ');
      i += 2;
      while (i < raw.length && raw[i] !== '\n') {
        out.push(' ');
        i++;
      }
      continue;
    }

    if (ch === '/' && next === '*') {
      out.push(' ', ' ');
      i += 2;
      while (i < raw.length) {
        if (raw[i] === '*' && raw[i + 1] === '/') {
          out.push(' ', ' ');
          i += 2;
          break;
        }
        out.push(raw[i] === '\n' ? '\n' : ' ');
        i++;
      }
      continue;
    }

    out.push(ch);
    i++;
  }

  return out.join('');
}

function stripYamlCommentsPreserveLines(raw: string): string {
  return raw
    .split('\n')
    .map((line) => {
      let quote: '"' | '\'' | null = null;
      for (let i = 0; i < line.length; i++) {
        const ch = line[i]!;
        if (quote) {
          if (quote === '"' && ch === '\\' && i + 1 < line.length) {
            i++;
            continue;
          }
          if (quote === '\'' && ch === '\'' && line[i + 1] === '\'') {
            i++;
            continue;
          }
          if (ch === quote) {
            quote = null;
          }
          continue;
        }
        if (ch === '"' || ch === '\'') {
          quote = ch;
          continue;
        }
        if (ch === '#') {
          const prev = i > 0 ? line[i - 1] : '';
          if (i === 0 || prev === ' ' || prev === '\t') {
            return line.slice(0, i) + ' '.repeat(line.length - i);
          }
        }
      }
      return line;
    })
    .join('\n');
}

function checkTerraform(content: string, raw: string, normPath: string, findings: AuditFinding[]): number {
  let checks = 1;

  // 1. Public ingress CIDR blocks on sensitive ports
  const ingressRe = /\bingress\s*\{([^{}]*(?:\{[^{}]*\}[^{}]*)*)\}/g;
  let m: RegExpExecArray | null;
  while ((m = ingressRe.exec(content)) !== null) {
    const block = m[1] ?? '';
    if (!/(?:0\.0\.0\.0\/0|::\/0)/.test(block)) continue;
    const fromMatch = /\bfrom_port\s*=\s*(\d+)/.exec(block);
    const toMatch = /\bto_port\s*=\s*(\d+)/.exec(block);
    const protoMatch = /\bprotocol\s*=\s*['"]([^'"]+)['"]/.exec(block);
    const fromPort = fromMatch ? Number(fromMatch[1]) : null;
    const toPort = toMatch ? Number(toMatch[1]) : null;
    if (isSensitivePortRange(fromPort, toPort, protoMatch?.[1])) {
      const line = findLineNumber(raw, m.index);
      findings.push({
        id: `tf-public-ingress-${normPath}-${line}`,
        auditorId: AUDITOR_ID,
        bugClass: BUG_PUBLIC_EXPOSURE,
        severity: 'P0',
        title: `Terraform security group exposes sensitive port publicly in ${normPath}`,
        detail:
          'An ingress rule permits 0.0.0.0/0 or ::/0 access to a sensitive administrative/database port or all ports.',
        evidence: `Public CIDR ingress (from=${fromPort ?? '?'}, to=${toPort ?? '?'}, proto=${protoMatch?.[1] ?? '?'}) at line ${line}`,
        filePath: normPath,
        line,
        recommendation:
          'Restrict ingress cidr_blocks to corporate VPN/bastion IPs or internal VPC ranges instead of 0.0.0.0/0.'
      });
    }
  }

  // 2. Public S3 bucket ACL or disabled public access block
  const publicAclRe = /\bacl\s*=\s*['"](public-read|public-read-write)['"]/g;
  while ((m = publicAclRe.exec(content)) !== null) {
    const line = findLineNumber(raw, m.index);
    findings.push({
      id: `tf-public-bucket-acl-${normPath}-${line}`,
      auditorId: AUDITOR_ID,
      bugClass: BUG_PUBLIC_EXPOSURE,
      severity: 'P0',
      title: `Terraform bucket uses public ACL "${m[1]}" in ${normPath}`,
      detail: 'Configuring a public-read or public-read-write bucket ACL exposes stored objects to the internet.',
      evidence: `acl = "${m[1]}" at line ${line}`,
      filePath: normPath,
      line,
      recommendation: 'Set acl = "private" and enable aws_s3_bucket_public_access_block.'
    });
  }

  const publicBlockOffRe = /\b(block_public_acls|restrict_public_buckets)\s*=\s*false\b/g;
  while ((m = publicBlockOffRe.exec(content)) !== null) {
    const line = findLineNumber(raw, m.index);
    findings.push({
      id: `tf-bucket-public-block-off-${normPath}-${line}`,
      auditorId: AUDITOR_ID,
      bugClass: BUG_PUBLIC_EXPOSURE,
      severity: 'P0',
      title: `Terraform disables S3 public access block (${m[1]}) in ${normPath}`,
      detail: 'Disabling S3 public access blocks increases the risk of accidental public data exposure.',
      evidence: `${m[0]} at line ${line}`,
      filePath: normPath,
      line,
      recommendation: `Set ${m[1]} = true.`
    });
  }

  // GCS allUsers / allAuthenticatedUsers
  const gcsPublicRe = /\b(?:member|members)\s*=[^\n]*\b(allUsers|allAuthenticatedUsers)\b/g;
  while ((m = gcsPublicRe.exec(content)) !== null) {
    const line = findLineNumber(raw, m.index);
    findings.push({
      id: `tf-gcs-public-iam-${normPath}-${line}`,
      auditorId: AUDITOR_ID,
      bugClass: BUG_PUBLIC_EXPOSURE,
      severity: 'P0',
      title: `Terraform IAM grants access to ${m[1]} in ${normPath}`,
      detail: 'Binding roles to allUsers or allAuthenticatedUsers exposes cloud storage buckets or services publicly.',
      evidence: `${m[0].trim()} at line ${line}`,
      filePath: normPath,
      line,
      recommendation: 'Replace allUsers/allAuthenticatedUsers with explicit service accounts or IAM groups.'
    });
  }

  // 3. Hardcoded wildcard IAM (Action: "*" AND Resource: "*" with Effect: Allow)
  const stmtBlocks = content.matchAll(/(?:\bstatement\s*\{|\{)([^{}]{0,600}(?:actions?|Action)[^{}]{0,600})\}/g);
  for (const sm of stmtBlocks) {
    const block = sm[1] ?? '';
    if (/\b(?:effect|Effect)\s*[=:]\s*['"]?Deny['"]?/i.test(block)) continue;
    const hasWildcardAction =
      /\b(?:actions?|Action)\s*[=:]\s*(?:\[\s*)?['"]\*(?::\*)?['"]/i.test(block);
    const hasWildcardResource =
      /\b(?:resources?|Resource)\s*[=:]\s*(?:\[\s*)?['"]\*['"]/i.test(block);
    if (hasWildcardAction && hasWildcardResource) {
      const line = findLineNumber(raw, sm.index ?? 0);
      findings.push({
        id: `tf-wildcard-iam-${normPath}-${line}`,
        auditorId: AUDITOR_ID,
        bugClass: BUG_WILDCARD_IAM,
        severity: 'P1',
        title: `Overly permissive wildcard IAM policy in ${normPath}`,
        detail: 'IAM Allow statement grants wildcard Action "*" on wildcard Resource "*", violating least-privilege.',
        evidence: `Allow Action="*" Resource="*" statement at line ${line}`,
        filePath: normPath,
        line,
        recommendation: 'Scope IAM actions and resource ARNs to the minimum required operations and resources.'
      });
    }
  }

  return checks;
}

const DANGEROUS_CAP_RE = /^(?:SYS_ADMIN|NET_ADMIN|ALL)$/i;

function leadingIndent(line: string): number {
  let width = 0;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === ' ') width += 1;
    else if (ch === '\t') width += 2;
    else break;
  }
  return width;
}

function parseFlowCapabilities(arrayInner: string): string[] {
  return arrayInner
    .split(',')
    .map((item) => item.trim().replace(/^['"]|['"]$/g, ''))
    .filter((item) => DANGEROUS_CAP_RE.test(item));
}

function checkKubernetes(content: string, raw: string, normPath: string, findings: AuditFinding[]): number {
  let checks = 1;

  const patterns: Array<{ re: RegExp; label: string }> = [
    { re: /^\s*privileged\s*:\s*true\b/gm, label: 'privileged: true' },
    { re: /^\s*allowPrivilegeEscalation\s*:\s*true\b/gm, label: 'allowPrivilegeEscalation: true' },
    { re: /^\s*hostNetwork\s*:\s*true\b/gm, label: 'hostNetwork: true' },
    { re: /^\s*hostPID\s*:\s*true\b/gm, label: 'hostPID: true' },
    { re: /^\s*hostIPC\s*:\s*true\b/gm, label: 'hostIPC: true' },
    { re: /^\s*runAsUser\s*:\s*0\b/gm, label: 'runAsUser: 0' },
    { re: /^\s*runAsNonRoot\s*:\s*false\b/gm, label: 'runAsNonRoot: false' }
  ];

  for (const p of patterns) {
    let m: RegExpExecArray | null;
    while ((m = p.re.exec(content)) !== null) {
      const line = findLineNumber(raw, m.index);
      findings.push({
        id: `k8s-privileged-${normPath}-${line}`,
        auditorId: AUDITOR_ID,
        bugClass: BUG_K8S_PRIVILEGED,
        severity: 'P0',
        title: `Insecure Kubernetes securityContext (${p.label}) in ${normPath}`,
        detail:
          `Workload manifest sets ${m[0].trim()}, allowing container escape or host-level privilege escalation.`,
        evidence: `${m[0].trim()} at line ${line}`,
        filePath: normPath,
        line,
        recommendation:
          'Set privileged: false, allowPrivilegeEscalation: false, runAsNonRoot: true, drop ALL capabilities, and avoid hostNetwork/hostPID/hostIPC.'
      });
    }
  }

  // Flag dangerous capabilities (SYS_ADMIN, NET_ADMIN, ALL) ONLY under `add:`, NEVER under `drop:`
  const reportedCaps = new Set<string>();
  const pushCapFinding = (line: number, cap: string): void => {
    const key = `${line}:${cap.toUpperCase()}`;
    if (reportedCaps.has(key)) return;
    reportedCaps.add(key);
    findings.push({
      id: `k8s-privileged-cap-${normPath}-${line}-${cap.toUpperCase()}`,
      auditorId: AUDITOR_ID,
      bugClass: BUG_K8S_PRIVILEGED,
      severity: 'P0',
      title: `Insecure Kubernetes securityContext (dangerous Linux capability ${cap}) in ${normPath}`,
      detail: `Workload manifest adds dangerous Linux capability "${cap}" under securityContext.capabilities.add.`,
      evidence: `capabilities.add includes ${cap} at line ${line}`,
      filePath: normPath,
      line,
      recommendation:
        'Remove dangerous capabilities (SYS_ADMIN, NET_ADMIN, ALL) from capabilities.add and keep capabilities.drop: [ALL].'
    });
  };

  // Pass 1: Flow-style capabilities mappings (single-line or multi-line `capabilities: { drop: [ALL], add: ['SYS_ADMIN'] }`)
  const capFlowRe = /\bcapabilities\s*:\s*\{([^{}]*)\}/g;
  let cm: RegExpExecArray | null;
  while ((cm = capFlowRe.exec(content)) !== null) {
    const block = cm[1] ?? '';
    const blockStart = cm.index + cm[0].indexOf(block);
    const addFlowRe = /\badd\s*:\s*\[([^\]]*)\]/g;
    let am: RegExpExecArray | null;
    while ((am = addFlowRe.exec(block)) !== null) {
      const line = findLineNumber(raw, blockStart + am.index);
      for (const cap of parseFlowCapabilities(am[1] ?? '')) {
        pushCapFinding(line, cap);
      }
    }
  }

  // Pass 2: Block-style YAML indentation tracking for `capabilities:` -> `add:` vs `drop:`
  const lines = content.split('\n');
  let capIndent: number | null = null;
  let addIndent: number | null = null;
  let dropIndent: number | null = null;

  for (let idx = 0; idx < lines.length; idx++) {
    const lineText = lines[idx] ?? '';
    const trimmed = lineText.trim();
    if (!trimmed) continue;

    const indent = leadingIndent(lineText);
    const lineNo = idx + 1;

    if (capIndent !== null && indent <= capIndent) {
      capIndent = null;
      addIndent = null;
      dropIndent = null;
    } else {
      if (addIndent !== null && (indent < addIndent || (indent === addIndent && !trimmed.startsWith('-')))) {
        addIndent = null;
      }
      if (dropIndent !== null && (indent < dropIndent || (indent === dropIndent && !trimmed.startsWith('-')))) {
        dropIndent = null;
      }
    }

    const capMatch = /^(?:-\s+)?capabilities\s*:\s*(.*)$/.exec(trimmed);
    if (capMatch) {
      const rest = capMatch[1] ?? '';
      capIndent = indent;
      addIndent = null;
      dropIndent = null;
      if (rest.startsWith('{')) {
        const inlineAdd = /\badd\s*:\s*\[([^\]]*)\]/.exec(rest);
        if (inlineAdd) {
          for (const cap of parseFlowCapabilities(inlineAdd[1] ?? '')) {
            pushCapFinding(lineNo, cap);
          }
        }
      }
      continue;
    }

    if (capIndent !== null) {
      const addMatch = /^add\s*:\s*(.*)$/.exec(trimmed);
      if (addMatch) {
        addIndent = indent;
        dropIndent = null;
        const rest = addMatch[1] ?? '';
        const arrMatch = /^\[([^\]]*)\]/.exec(rest.trim());
        if (arrMatch) {
          for (const cap of parseFlowCapabilities(arrMatch[1] ?? '')) {
            pushCapFinding(lineNo, cap);
          }
        }
        continue;
      }

      if (/^drop\s*:/.test(trimmed)) {
        dropIndent = indent;
        addIndent = null;
        continue;
      }

      if (addIndent !== null && dropIndent === null) {
        const itemMatch = /^-\s*['"]?(SYS_ADMIN|NET_ADMIN|ALL)['"]?\s*$/i.exec(trimmed);
        if (itemMatch && itemMatch[1]) {
          pushCapFinding(lineNo, itemMatch[1]);
        }
      }
    }
  }

  return checks;
}

interface CfnRuleCandidate {
  text: string;
  index: number;
}

function extractCfnIngressRules(content: string): CfnRuleCandidate[] {
  const rules: CfnRuleCandidate[] = [];

  // 1. Flow-style rule objects `{ IpProtocol: '-1', CidrIp: 0.0.0.0/0 }` or `{ FromPort: 22, ... }`
  const flowRe = /\{([^{}]*\b(?:IpProtocol|FromPort|ToPort|CidrIp|CidrIpv6)\b[^{}]*)\}/g;
  let fm: RegExpExecArray | null;
  while ((fm = flowRe.exec(content)) !== null) {
    rules.push({ text: fm[1] ?? '', index: fm.index });
  }

  // 2. Block-style `SecurityGroupIngress:` list items
  const lines = content.split('\n');
  const lineOffsets: number[] = [];
  let offset = 0;
  for (const line of lines) {
    lineOffsets.push(offset);
    offset += line.length + 1;
  }

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    const trimmed = line.trim();
    if (!/^SecurityGroupIngress\s*:\s*$/.test(trimmed)) continue;
    const baseIndent = leadingIndent(line);

    let itemStartLine = -1;
    let itemIndent = -1;
    const flushItem = (endLineExclusive: number): void => {
      if (itemStartLine < 0) return;
      rules.push({
        text: lines.slice(itemStartLine, endLineExclusive).join('\n'),
        index: lineOffsets[itemStartLine] ?? 0
      });
      itemStartLine = -1;
    };

    let j = i + 1;
    for (; j < lines.length; j++) {
      const sub = lines[j] ?? '';
      const subTrim = sub.trim();
      if (!subTrim) continue;
      const subIndent = leadingIndent(sub);
      if (subIndent < baseIndent || (subIndent === baseIndent && !subTrim.startsWith('-'))) {
        break;
      }
      if (subTrim.startsWith('-') && (itemIndent < 0 || subIndent <= itemIndent)) {
        flushItem(j);
        itemStartLine = j;
        itemIndent = subIndent;
      }
    }
    flushItem(j);
    i = j - 1;
  }

  return rules;
}

function checkCloudFormationOrServerless(
  content: string,
  raw: string,
  normPath: string,
  findings: AuditFinding[]
): number {
  let checks = 1;

  // Public S3 AccessControl
  const aclMatch = /^\s*AccessControl\s*:\s*['"]?(PublicRead|PublicReadWrite)['"]?\s*$/gm;
  let m: RegExpExecArray | null;
  while ((m = aclMatch.exec(content)) !== null) {
    const line = findLineNumber(raw, m.index);
    findings.push({
      id: `cfn-public-bucket-${normPath}-${line}`,
      auditorId: AUDITOR_ID,
      bugClass: BUG_PUBLIC_EXPOSURE,
      severity: 'P0',
      title: `CloudFormation/Serverless bucket sets public AccessControl "${m[1]}" in ${normPath}`,
      detail: 'PublicRead or PublicReadWrite exposes bucket contents to the internet.',
      evidence: `${m[0].trim()} at line ${line}`,
      filePath: normPath,
      line,
      recommendation: 'Set AccessControl: Private and configure PublicAccessBlockConfiguration.'
    });
  }

  const reportedIngressLines = new Set<number>();
  const pushIngressFinding = (
    line: number,
    fromPort: number | null,
    toPort: number | null,
    protocol: string | undefined,
    cidr: string
  ): void => {
    if (reportedIngressLines.has(line)) return;
    reportedIngressLines.add(line);
    const label =
      protocol === '-1' ? 'all protocols/ports (IpProtocol: -1)' : `port ${fromPort ?? '?'}-${toPort ?? '?'}`;
    findings.push({
      id: `cfn-public-ingress-${normPath}-${line}`,
      auditorId: AUDITOR_ID,
      bugClass: BUG_PUBLIC_EXPOSURE,
      severity: 'P0',
      title: `CloudFormation security group exposes ${label} to ${cidr} in ${normPath}`,
      detail: 'Exposing all protocols or administrative/database ports publicly invites brute-force and exploit traffic.',
      evidence: `FromPort=${fromPort ?? '?'} ToPort=${toPort ?? '?'} IpProtocol=${protocol ?? '?'} Cidr=${cidr} at line ${line}`,
      filePath: normPath,
      line,
      recommendation: 'Restrict CidrIp/CidrIpv6 to trusted internal or bastion IP ranges and avoid IpProtocol: -1 on public rules.'
    });
  };

  // Public CIDR ingress (both flow-style and block-style, including IpProtocol: '-1' without FromPort/ToPort)
  const parsedRules = extractCfnIngressRules(content);
  const coveredRanges: Array<[number, number]> = parsedRules.map((r) => [r.index, r.index + r.text.length]);
  const isCovered = (idx: number): boolean =>
    coveredRanges.some(([start, end]) => idx >= start && idx <= end);

  for (const rule of parsedRules) {
    const cidrMatch = /\bCidrIp\s*:\s*['"]?(0\.0\.0\.0\/0)['"]?|\bCidrIpv6\s*:\s*['"]?(::\/0)['"]?/i.exec(
      rule.text
    );
    if (!cidrMatch) continue;
    const cidr = cidrMatch[1] ?? cidrMatch[2] ?? '0.0.0.0/0';
    const protoMatch = /\bIpProtocol\s*:\s*['"]?(-1)['"]?(?=\s|,|\}|$)/i.exec(rule.text);
    const fromMatch = /\bFromPort\s*:\s*['"]?(\d+)['"]?/i.exec(rule.text);
    const toMatch = /\bToPort\s*:\s*['"]?(\d+)['"]?/i.exec(rule.text);
    const fromPort = fromMatch ? Number(fromMatch[1]) : null;
    const toPort = toMatch ? Number(toMatch[1]) : null;
    if (isSensitivePortRange(fromPort, toPort, protoMatch?.[1])) {
      pushIngressFinding(findLineNumber(raw, rule.index), fromPort, toPort, protoMatch?.[1], cidr);
    }
  }

  // Fallback for standalone AWS::EC2::SecurityGroupIngress Properties blocks without list wrapper
  // (skip ranges already parsed as individual rule objects so we never cross rule boundaries)
  const cidrRe = /FromPort\s*:\s*['"]?(\d+)['"]?[^}]{0,160}?ToPort\s*:\s*['"]?(\d+)['"]?[^}]{0,160}?(?:CidrIp\s*:\s*['"]?(0\.0\.0\.0\/0)['"]?|CidrIpv6\s*:\s*['"]?(::\/0)['"]?)/gi;
  while ((m = cidrRe.exec(content)) !== null) {
    if (isCovered(m.index)) continue;
    const fromPort = Number(m[1]);
    const toPort = Number(m[2]);
    const cidr = m[3] ?? m[4] ?? '0.0.0.0/0';
    if (isSensitivePortRange(fromPort, toPort)) {
      pushIngressFinding(findLineNumber(raw, m.index), fromPort, toPort, undefined, cidr);
    }
  }

  const standaloneAllProtoRe =
    /\bIpProtocol\s*:\s*['"]?(-1)['"]?[^}]{0,160}?(?:CidrIp\s*:\s*['"]?(0\.0\.0\.0\/0)['"]?|CidrIpv6\s*:\s*['"]?(::\/0)['"]?)/gi;
  while ((m = standaloneAllProtoRe.exec(content)) !== null) {
    if (isCovered(m.index)) continue;
    const cidr = m[2] ?? m[3] ?? '0.0.0.0/0';
    pushIngressFinding(findLineNumber(raw, m.index), null, null, '-1', cidr);
  }

  // Wildcard IAM Allow statements (CloudFormation YAML & Serverless)
  const allowBlocks = content.split(/(?=\bEffect\s*:\s*['"]?(?:Allow|Deny)['"]?)/);
  let cursor = 0;
  for (const block of allowBlocks) {
    const blockStart = cursor;
    cursor += block.length;
    if (!/^\s*Effect\s*:\s*['"]?Allow['"]?/i.test(block)) continue;
    const window = block.slice(0, 600);
    const hasWildcardAction = /\bAction\s*:\s*(?:['"]\*(?::\*)?['"]|\n\s*-\s*['"]\*(?::\*)?['"])/i.test(
      window
    );
    const hasWildcardResource = /\bResource\s*:\s*(?:['"]\*['"]|\n\s*-\s*['"]\*['"])/i.test(window);
    if (hasWildcardAction && hasWildcardResource) {
      const line = findLineNumber(raw, blockStart);
      findings.push({
        id: `cfn-wildcard-iam-${normPath}-${line}`,
        auditorId: AUDITOR_ID,
        bugClass: BUG_WILDCARD_IAM,
        severity: 'P1',
        title: `Wildcard IAM Allow policy in ${normPath}`,
        detail: 'IAM Allow statement grants "*" actions across "*" resources, violating least-privilege.',
        evidence: `Effect: Allow with wildcard Action and Resource near line ${line}`,
        filePath: normPath,
        line,
        recommendation: 'Replace wildcard "*" actions and resources with explicit least-privilege values.'
      });
    }
  }

  return checks;
}

export const iacCloudExposureChecks: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcBastion — Terraform, Kubernetes & Cloud IaC Exposure Auditor',
  description:
    'Scans Terraform (.tf/.tfvars), Kubernetes workload manifests, and CloudFormation/Serverless templates for public ingress/buckets, privileged containers, and wildcard IAM policies.',
  bugClasses: [BUG_PUBLIC_EXPOSURE, BUG_K8S_PRIVILEGED, BUG_WILDCARD_IAM],
  run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(normPath)) continue;

      if (TERRAFORM_RE.test(normPath)) {
        const raw = file.readText();
        if (!raw.trim()) continue;
        checksEvaluated += checkTerraform(stripHclCommentsPreserveLines(raw), raw, normPath, findings);
        continue;
      }

      if (YAML_RE.test(normPath)) {
        const raw = file.readText();
        if (!raw.trim()) continue;
        const stripped = stripYamlCommentsPreserveLines(raw);

        if (K8S_WORKLOAD_KIND_RE.test(stripped)) {
          checksEvaluated += checkKubernetes(stripped, raw, normPath, findings);
          continue;
        }

        if (CFN_OR_SLS_RE.test(normPath) || CFN_OR_SLS_RE.test(stripped)) {
          checksEvaluated += checkCloudFormationOrServerless(stripped, raw, normPath, findings);
        }
      }
    }

    if (checksEvaluated === 0) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'No Terraform, Kubernetes, CloudFormation, or Serverless IaC manifests detected in repository.',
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
