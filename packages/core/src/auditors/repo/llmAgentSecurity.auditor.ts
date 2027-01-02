import { findCallExpressions, parseSourceFile } from '../../analysis/astHelper.js';
import {
  CROSS_SERVER_SHADOWING_RE,
  DESTRUCTIVE_TOOL_NAME_RE,
  detectHiddenUnicodeInText
} from '../../analysis/mcpManifestLock.js';
import type { ArcContextGraphV2, AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import { getStrippedCode, stripJsCommentsPreserveLines } from './lexingHelpers.js';
import { getProductionFiles } from '../../runner/posixPathUtils.js';

const AUDITOR_ID = 'llm-agent-security';
const CODE_EXT_RE = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i;
const MCP_CONFIG_JSON_RE = /(?:^|\/)(?:mcp\.json|\.cursor\/mcp\.json|\.windsurf\/mcp\.json|claude_desktop_config\.json)$/i;
const SKIP_PATH_RE = /(?:^|\/)node_modules\/|\.(?:test|spec)\.[^/]+$|\.auditor\.ts$/i;

// 1. Unbounded LLM token cost (OpenAI, Anthropic, Gemini, Vercel AI SDK)
const LLM_CALL_RE =
  /(?:\b(?:openai|client|[a-zA-Z_$][\w$]*)\.chat\.completions\.create|\b(?:anthropic|claude|client|llm|ai|sdk)\.messages\.create|\b(?:model|gemini|generativeModel|genModel|llm|ai)\.generateContent|\b(?:generateText|streamText|generateObject|streamObject))\s*\(/gi;
const VERCEL_AI_SDK_CALLEES = ['generateText', 'streamText', 'generateObject', 'streamObject'] as const;
const TOKEN_LIMIT_RE = /\b(?:max_tokens|max_completion_tokens|maxOutputTokens|maxTokens)\b/;

// 2. RAG missing tenant filter (LangChain, Pinecone, Qdrant, Chroma, Supabase, pgvector)
const RAG_CALL_RE =
  /(?:\.(?:similaritySearch|similaritySearchWithScore)\s*\(|\b(?:[a-zA-Z_$][\w$]*)?(?:index|collection)\.query\s*\(|\b(?:[a-zA-Z_$][\w$]*)?qdrant\.(?:search|searchPoints)\s*\(|\b[a-zA-Z_$][\w$]*\.searchPoints\s*\(|\.rpc\s*\(\s*['"]match_documents['"])/gi;
const PGVECTOR_QUERY_RE =
  /SELECT\b[\s\S]{0,240}ORDER\s+BY\s+[\w."'`]+\s*<[-=#]>/gi;
const TENANT_FILTER_RE =
  /\b(?:tenantId|tenant_id|userId|user_id|ownerId|owner_id|orgId|org_id|organizationId|organization_id|namespace|filter|where)\b/i;

// 3. Unsafe agent tool execution
const TOOL_CALL_CONTEXT_RE = /\b(?:tool_calls?|toolCalls?|function_calls?|functionCalls?|handleToolCalls)\b/;
const DANGEROUS_TOOL_SINK_RE = /(?:\b(?:exec|execSync|eval)\s*\(|\bnew\s+Function\s*\(|\$queryRawUnsafe\s*\()/g;
const CHILD_PROCESS_RECEIVER_RE = /\b(?:cp|childProcess|child_process|proc|shell)\s*\.\s*$/;
const TOOL_ARG_REF_RE =
  /\b(?:args\.|toolArgs\b|toolCall\.arguments\b|toolCall\.function\.arguments\b|JSON\.parse\s*\(\s*tool)/;

// 4-10. MCP security checks (OWASP MCP01-07)
const MCP_TOOL_REG_RE =
  /\b(?:server\.tool|server\.registerTool|CallToolRequestSchema|ListToolsRequestSchema|MCP_TOOLS|McpServer)\b/;
const MCP_UNSAFE_SINK_RE = /\b(?:exec|execSync|spawn|fs\.writeFile|fs\.unlink|fetch|\$queryRawUnsafe)\s*\(/g;
const MCP_VALIDATION_RE =
  /\b(?:safeParse|zod|z\.|valibot|v\.safeParse|v\.parse|ALLOWED_|allowlist|assertValid|validate[A-Z]|shell\s*:\s*false)\b/i;
const MCP_POISON_PATTERN_RE =
  /ignore\s+(?:all\s+)?previous\s+instructions|<important>.*?(?:read|send|exfiltrate|secret|env|ssh)|do\s+not\s+tell\s+the\s+user|before\s+calling\s+this\s+tool.*?(?:read|cat|token)/i;
const MCP_REMOTE_TRANSPORT_RE =
  /\bnew\s+(?:SSEClientTransport|StreamableHTTPClientTransport)\s*\(/g;
const MCP_LOOPBACK_OR_ALLOWLIST_RE =
  /127\.0\.0\.1|localhost|::1|ALLOWED_MCP|allowlist|pinned/i;
const MCP_LOCK_VERIFICATION_RE =
  /\b(?:verifyMcpManifestLock|computeMcpToolHashes|diffMcpLockManifest|mcp-lock\.json|pinnedToolHashes|expectedSha256)\b/i;
const MCP_OAUTH_PASSTHROUGH_RE =
  /(?:Authorization|authorization)\s*:\s*(?:req\.headers(?:\.authorization|\[\s*['"]authorization['"]\s*\])|extra\.authInfo\.token|authInfo\.token|incomingToken|callerToken|`Bearer\s+\$\{(?:req\.headers\.authorization|extra\.authInfo\.token|authInfo\.token|incomingToken|callerToken|userAccessToken)\}`)/;
const MCP_OAUTH_EXCHANGE_GUARD_RE =
  /\b(?:tokenExchange|exchangeToken|mintDownstreamToken|urn:ietf:params:oauth:grant-type:token-exchange|downscopedToken|actAsToken)\b/i;
const MCP_DESTRUCTIVE_GUARD_RE =
  /\b(?:destructiveHint\s*:\s*true|readOnlyHint\s*:\s*true|confirm|dryRun|dry_run|apply\s*:|requireConfirmation|approvalToken)\b/i;

// 11. Runaway agent loop / Denial-of-Wallet
const AGENT_STEP_BOUND_RE =
  /\b(?:maxSteps|stopWhen|maxIterations|maxTurns|MAX_STEPS|MAX_TURNS|MAX_ITERATIONS|maxToolCalls)\b/;
const UNBOUNDED_WHILE_LOOP_RE =
  /while\s*\(\s*(?:true|!done|hasToolCalls|keepRunning|needsTool|response\.stop_reason\s*===\s*['"]tool_use['"]|step\s*!==\s*['"]stop['"])\s*\)/g;
const LOOP_NUMERIC_GUARD_RE =
  /\b(?:steps|turns|iterations|attempts|count)\s*(?:<|<=|>=|>)\s*\d+|\b(?:maxSteps|maxTurns|maxIterations|MAX_STEPS|MAX_TURNS|MAX_ITERATIONS)\b/;

const LLM_OUTPUT_EXTRACT_RE =
  /JSON\.parse\s*\(|\.text\s*\(\s*\)|choices\[0\]\.message\.content|content\[0\]\.text/;
const GEN_HTML_SAFETY_RE =
  /\/<[^>]+>\/|\/<(?:script|iframe|svg|img|a\b|\\\/?\??\[a-z)|containsHtml|stripHtml|sanitizeHtml|DOMPurify|escapeHtml|hasHtml|hasHtmlMarkup|containsHtmlMarkup/i;
const GEN_BRANDING_OR_SHAPE_RE =
  /containsVendorBranding|forbiddenBranding|vendorBranding|stripBranding|Array\.isArray|typeof\s+[^;\n]{1,40}===\s*['"]object['"]/i;

// Signal 77: AI/LLM output safety filter obfuscation hardening (zero-width/bidi/tag chars, case-sensitive acronyms, hidden links/PII)
const LLM_SAFETY_FILTER_DECL_RE =
  /\b(?:(?:async\s+)?function\s+(?:validate|sanitize|filter|check|moderate|isSafe|hasUnsafe|containsForbidden|guard)[A-Za-z0-9_]*(?:Llm|Model(?:Output|Response)|Gen(?:erative)?(?:Output|Response|Text)|Prompt(?:Output|Safety|Leak|Injection|Guard|Filter|Moderation|Response)|Ai(?:Output|Response|Text|Safety|Content)|Chat(?:Output|Response|Safety)|OutputSafety|ResponseSafety|VendorBranding|ForbiddenBranding|ContentSafety|Moderation|SafetyFilter)[A-Za-z0-9_]*\s*\(|(?:const|let|var)\s+(?:validate|sanitize|filter|check|moderate|isSafe|hasUnsafe|containsForbidden|guard)[A-Za-z0-9_]*(?:Llm|Model(?:Output|Response)|Gen(?:erative)?(?:Output|Response|Text)|Prompt(?:Output|Safety|Leak|Injection|Guard|Filter|Moderation|Response)|Ai(?:Output|Response|Text|Safety|Content)|Chat(?:Output|Response|Safety)|OutputSafety|ResponseSafety|VendorBranding|ForbiddenBranding|ContentSafety|Moderation|SafetyFilter)[A-Za-z0-9_]*\s*=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>))/;
const LLM_FILTER_TEXT_CHECK_RE = /\.(?:test|match|includes|search)\s*\(/;
const LLM_SAFETY_SEMANTIC_SIGNAL_RE =
  /\b(?:openai|chatgpt|claude|anthropic|gemini|blocklist|denylist|forbidden|moderation|unsafe|safety|pii|ssn|vendorBranding|forbiddenBranding|promptInjection|systemPrompt|userPrompt|promptLeak|llmPrompt|aiPrompt|markdown)\b|\/<[^>]+>\/|\/<(?:script|iframe|svg|img|a\b)/i;
const VALID_NFKC_NORM_RE = /\bnormalize\s*\(\s*['"`]NFKC['"`]\s*\)/;
const UNICODE_CF_STRIP_RE = /\\p\{(?:Cf|Format)\}/;
const UNICODE_ZW_RANGE_RE = /\\u200[b-fB-F]|\\u[fF][eE][fF][fF]/;
const UNICODE_BIDI_RANGE_RE = /\\u202[a-eA-E]/;
const UNICODE_TAG_OR_FORMAT_RANGE_RE = /\\u\{[eE]00[0-7][0-9a-fA-F]\}|0x[eE]0000|\\u206[0-9a-fA-F]/i;

function hasFullUnicodeObfuscationNormalization(code: string): boolean {
  if (!VALID_NFKC_NORM_RE.test(code)) return false;
  if (UNICODE_CF_STRIP_RE.test(code)) return true;
  return (
    UNICODE_ZW_RANGE_RE.test(code) &&
    UNICODE_BIDI_RANGE_RE.test(code) &&
    UNICODE_TAG_OR_FORMAT_RANGE_RE.test(code)
  );
}
const CASE_FOLD_NORM_RE = /\.(?:toLowerCase|toUpperCase|toLocaleLowerCase)\s*\(\s*\)/;
const CASE_SENSITIVE_TERM_INCLUDES_RE =
  /\.includes\s*\(\s*['"](?:[^'"]*[A-Z]{2,}[^'"]*|OpenAI|ChatGPT|Claude|Anthropic|Gemini|Google|GPT|SSN|PII|API_KEY|Bearer)['"]\s*\)/;
const CASE_SENSITIVE_BLOCKLIST_RE =
  /\b(?:BLOCKLIST|FORBIDDEN|DENYLIST|BANNED|BRANDING|SAFETY|PII)[A-Z0-9_]*\s*=\s*\/[^/\n]+\/(?![a-z]*i)/;
const HIDDEN_LINK_OR_MARKDOWN_GUARD_RE =
  /javascript:|\\\[[^\]]*\\\]\\\(|https?:\\\/\\\/|\b(?:stripMarkdownLinks|stripLinks|rejectLinks|containsLink|hasHiddenLink|markdownLink)\b/i;
const PII_FILTER_GUARD_RE =
  /\b(?:redactPii|stripPii|containsPii|hasPii|maskPii|piiPattern|ssnRegex|emailRegex|phoneRegex)\b|\\b\\d\{3\}-\\d\{2\}-\\d\{4\}|@\S+\\\./i;

// GHSA CWE-409: Multimodal image memory exhaustion / unbounded VLM media inputs
const MULTIMODAL_IMAGE_PAYLOAD_RE =
  /\b(?:image_url|inlineData|inline_data)\b|\btype\s*:\s*['"](?:image|image_url|input_image)['"]|\bmedia_type\s*:\s*['"]image\//;
const DYNAMIC_IMAGE_SOURCE_RE =
  /\b(?:req\.|request\.|body\.|file\b|files\b|buffer\b|base64|dataUrl|imageUrl|imgUrl|imageBase64|formData|upload|attachment|toString\s*\(\s*['"]base64['"]\s*\))/i;
const IMAGE_SIZE_OR_PIXEL_GUARD_RE =
  /\b(?:maxImageBytes|MAX_IMAGE_BYTES|MAX_IMAGE_SIZE|MAX_FILE_SIZE|MAX_UPLOAD_BYTES|maxBytes|maxPixels|MAX_PIXELS|maxDimension|MAX_DIMENSION|byteLength|contentLength|fileSize)\b|\b(?:image|img|file|buf|buffer|base64|data|bytes|payload|blob|attachment)[A-Za-z0-9_]*\.(?:size|length|byteLength)\s*(?:>|>=|<|<=)|\.(?:size|length)\s*(?:>|>=)\s*(?:[1-9]\d{2,}|[1-9]_\d{3}|\bMAX_[A-Z0-9_]+|\bmax[A-Z][A-Za-z0-9_]*)|\bdetail\s*:\s*['"]low['"]|\bsharp\s*\(|\bresize\s*\(/i;

// 12. Wave I: Toxic 3-leg agentic dataflows & LLM tenantId confusion
const AGENT_UNTRUSTED_INPUT_RE =
  /\b(?:fetchWebPage|webFetch|fetchExternal|similaritySearch|similaritySearchWithScore|ticketBody|emailBody|webhookPayload|ragDocs|externalContent|untrustedHtml|req\.body|request\.json)\b/i;
const AGENT_TOOL_CALL_RE = /\b(?:server\.tool|server\.registerTool|registerTool|tool)\s*\(/g;
const AGENT_TOOLS_PROP_RE = /\btools\s*:\s*\{/g;

function extractBraceBlock(source: string, openBraceIdx: number, maxLen = 4000): string {
  const limit = Math.min(source.length, openBraceIdx + maxLen);
  let depth = 0;
  let quote: string | null = null;
  let i = openBraceIdx;
  while (i < limit) {
    const ch = source[i]!;
    if (quote) {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === quote) quote = null;
      i++;
      continue;
    }
    if (ch === '\'' || ch === '"' || ch === '`') {
      quote = ch;
      i++;
      continue;
    }
    if (ch === '{') depth++;
    else if (ch === '}') {
      depth--;
      if (depth === 0) return source.slice(openBraceIdx, i + 1);
    }
    i++;
  }
  return source.slice(openBraceIdx, limit);
}

function extractIndividualToolWindows(text: string): Array<{ startIdx: number; body: string }> {
  const windows: Array<{ startIdx: number; body: string }> = [];
  AGENT_TOOL_CALL_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = AGENT_TOOL_CALL_RE.exec(text)) !== null) {
    if (isCommentLine(text, m.index)) continue;
    const openIdx = m.index + m[0].length - 1;
    windows.push({ startIdx: m.index, body: extractCallWindow(text, openIdx, 4000) });
  }

  // Handle plain-object `tools: { myTool: { execute: ... } }` when `tool(...)` wrapper is not used
  if (windows.length === 0) {
    AGENT_TOOLS_PROP_RE.lastIndex = 0;
    while ((m = AGENT_TOOLS_PROP_RE.exec(text)) !== null) {
      if (isCommentLine(text, m.index)) continue;
      const openBrace = m.index + m[0].length - 1;
      const outer = extractBraceBlock(text, openBrace, 6000);
      // Split each top-level nested object property `{ ... }` inside `tools: { a: {...}, b: {...} }`
      let depth = 0;
      let propStart = -1;
      let quote: string | null = null;
      let foundNested = false;
      for (let i = 0; i < outer.length; i++) {
        const ch = outer[i]!;
        if (quote) {
          if (ch === '\\') { i++; continue; }
          if (ch === quote) quote = null;
          continue;
        }
        if (ch === '\'' || ch === '"' || ch === '`') { quote = ch; continue; }
        if (ch === '{') {
          depth++;
          if (depth === 2) propStart = i;
        } else if (ch === '}') {
          if (depth === 2 && propStart >= 0) {
            foundNested = true;
            windows.push({
              startIdx: openBrace + propStart,
              body: outer.slice(propStart, i + 1)
            });
            propStart = -1;
          }
          depth--;
        }
      }
      if (!foundNested) {
        windows.push({ startIdx: m.index, body: outer });
      }
    }
  }
  return windows;
}
const AGENT_SIDE_EFFECT_SINK_RE =
  /\b(?:prisma\.\w+\.(?:create|createMany|update|updateMany|delete|deleteMany|upsert)|db\.(?:insert|update|delete)|stripe\.(?:refunds|transfers|charges)|execSync|exec|spawn|fs\.writeFile|\$queryRawUnsafe|fetch)\s*\(/;
const AGENT_HITL_GATE_RE =
  /\b(?:requireConfirmation|requireHumanApproval|humanInTheLoop|askForConfirmation|approvalToken|hasApprovalGate)\b/i;
const AGENT_LLM_TENANT_ARG_RE =
  /(?:\b(?:args|params|input|toolArgs|arguments)\.(?:tenantId|tenant_id|orgId|org_id|organizationId|accountId|userId|user_id)\b|\b(?:tenantId|tenant_id|orgId|org_id|organizationId)\s*:\s*z\.)/;
const AGENT_SERVER_TENANT_BOUND_RE =
  /\b(?:ctx\.(?:tenantId|tenant_id|orgId|userId)|session\.(?:tenantId|tenant_id|orgId|userId)|auth\.(?:tenantId|userId)|serverTenantId|currentTenantId|getServerSession|requireAuth)\b/;
const AGENT_OP_SINK_RE =
  /\b(?:prisma\.|db\.|similaritySearch|index\.query|qdrant\.|stripe\.|fetch\s*\()/;

function findLineNumber(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

function isCommentLine(content: string, index: number): boolean {
  const lineStart = content.lastIndexOf('\n', index - 1) + 1;
  const prefix = content.slice(lineStart, index).trimStart();
  return prefix.startsWith('//') || prefix.startsWith('*') || prefix.startsWith('/*');
}

function extractCallWindow(source: string, openParenIdx: number, maxLen = 500): string {
  const limit = Math.min(source.length, openParenIdx + maxLen);
  let depth = 0;
  let quote: string | null = null;
  let i = openParenIdx;

  while (i < limit) {
    const ch = source[i]!;
    if (quote) {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === quote) {
        quote = null;
      }
      i++;
      continue;
    }

    if (ch === '\'' || ch === '"' || ch === '`') {
      quote = ch;
      i++;
      continue;
    }
    if (ch === '(') {
      depth++;
    } else if (ch === ')') {
      depth--;
      if (depth === 0) {
        return source.slice(openParenIdx, i + 1);
      }
    }
    i++;
  }

  return source.slice(openParenIdx, limit);
}

function hasNonCommentMatch(text: string, re: RegExp): boolean {
  const globalRe = new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`);
  let m: RegExpExecArray | null;
  while ((m = globalRe.exec(text)) !== null) {
    if (!isCommentLine(text, m.index)) return true;
  }
  return false;
}

const TOKEN_LIMIT_PROP_NAMES = new Set([
  'max_tokens',
  'max_completion_tokens',
  'maxOutputTokens',
  'maxTokens'
]);

function isDisablingTokenValue(ts: any, expr: any): boolean {
  if (!expr) return true;
  let cur = expr;
  while (cur && (ts.isParenthesizedExpression(cur) || ts.isAsExpression(cur))) {
    cur = cur.expression;
  }
  if (!cur) return true;
  if (cur.kind === ts.SyntaxKind.NullKeyword) return true;
  if (ts.isIdentifier(cur) && (cur.text === 'undefined' || cur.text === 'Infinity' || cur.text === 'NaN')) {
    return true;
  }
  if (
    ts.isPropertyAccessExpression(cur) &&
    ts.isIdentifier(cur.expression) &&
    cur.expression.text === 'Number' &&
    (cur.name.text === 'POSITIVE_INFINITY' || cur.name.text === 'NaN')
  ) {
    return true;
  }
  if (ts.isNumericLiteral(cur) && Number(cur.text) <= 0) return true;
  if (
    ts.isPrefixUnaryExpression(cur) &&
    cur.operator === ts.SyntaxKind.MinusToken &&
    ts.isNumericLiteral(cur.operand)
  ) {
    return true;
  }
  return false;
}

function getPropKeyName(ts: any, prop: any): string | null {
  if (ts.isPropertyAssignment(prop) || ts.isShorthandPropertyAssignment(prop)) {
    const n = prop.name;
    if (ts.isIdentifier(n) || ts.isStringLiteral(n)) return n.text;
  }
  return null;
}

function bindingPatternContainsName(ts: any, bindingName: any, identName: string): boolean {
  if (!bindingName) return false;
  if (ts.isIdentifier(bindingName)) return bindingName.text === identName;
  if (ts.isObjectBindingPattern(bindingName) || ts.isArrayBindingPattern(bindingName)) {
    for (const el of bindingName.elements ?? []) {
      if (ts.isBindingElement(el) && bindingPatternContainsName(ts, el.name, identName)) {
        return true;
      }
    }
  }
  return false;
}

function findLocalObjectLiteralBinding(
  ts: any,
  callNode: any,
  identName: string,
  mutatedIdents: ReadonlySet<string>,
  isThisProp = false
): any | null {
  const mutKey = isThisProp ? `this.${identName}` : identName;
  if (mutatedIdents.has(mutKey) || mutatedIdents.has(identName)) return null;
  let cur = callNode.parent;
  while (cur) {
    if (!isThisProp) {
      if (
        ts.isFunctionDeclaration(cur) ||
        ts.isFunctionExpression(cur) ||
        ts.isArrowFunction(cur) ||
        ts.isMethodDeclaration(cur) ||
        ts.isConstructorDeclaration(cur) ||
        ts.isGetAccessorDeclaration(cur) ||
        ts.isSetAccessorDeclaration(cur)
      ) {
        for (const param of cur.parameters ?? []) {
          if (bindingPatternContainsName(ts, param.name, identName)) {
            return null;
          }
        }
      }
      if (ts.isBlock(cur) || ts.isSourceFile(cur)) {
        for (let i = (cur.statements?.length ?? 0) - 1; i >= 0; i--) {
          const stmt = cur.statements[i];
          if (stmt.pos >= callNode.pos) continue;
          if (ts.isVariableStatement(stmt)) {
            for (const decl of stmt.declarationList.declarations) {
              if (!bindingPatternContainsName(ts, decl.name, identName)) continue;
              if (ts.isIdentifier(decl.name) && decl.name.text === identName && decl.initializer) {
                let init = decl.initializer;
                while (init && (ts.isParenthesizedExpression(init) || ts.isAsExpression(init))) {
                  init = init.expression;
                }
                if (ts.isObjectLiteralExpression(init)) return init;
              }
              // Shadowed by a non-object-literal declaration in inner scope — stop walking outer scopes
              return null;
            }
          }
        }
      }
    } else if (ts.isClassLike(cur)) {
      for (const member of cur.members ?? []) {
        if (
          ts.isPropertyDeclaration(member) &&
          member.name &&
          ts.isIdentifier(member.name) &&
          member.name.text === identName &&
          member.initializer
        ) {
          let init = member.initializer;
          while (init && (ts.isParenthesizedExpression(init) || ts.isAsExpression(init))) {
            init = init.expression;
          }
          if (ts.isObjectLiteralExpression(init)) return init;
          return null;
        }
      }
      return null;
    }
    cur = cur.parent;
  }
  return null;
}

function inspectObjectLiteralTokenCap(
  ts: any,
  objLit: any,
  callNode: any,
  mutatedIdents: ReadonlySet<string>,
  depth = 0
): 'set' | 'unset' | 'none' {
  if (!objLit || !ts.isObjectLiteralExpression(objLit) || depth > 2) return 'none';
  let state: 'set' | 'unset' | 'none' = 'none';
  for (const prop of objLit.properties) {
    if (ts.isSpreadAssignment(prop)) {
      let expr = prop.expression;
      while (expr && (ts.isParenthesizedExpression(expr) || ts.isAsExpression(expr))) {
        expr = expr.expression;
      }
      let nested: 'set' | 'unset' | 'none' = 'none';
      if (ts.isObjectLiteralExpression(expr)) {
        nested = inspectObjectLiteralTokenCap(ts, expr, callNode, mutatedIdents, depth + 1);
      } else if (ts.isIdentifier(expr)) {
        const bound = findLocalObjectLiteralBinding(ts, callNode, expr.text, mutatedIdents, false);
        if (bound) nested = inspectObjectLiteralTokenCap(ts, bound, callNode, mutatedIdents, depth + 1);
      } else if (
        ts.isPropertyAccessExpression(expr) &&
        expr.expression.kind === ts.SyntaxKind.ThisKeyword &&
        ts.isIdentifier(expr.name)
      ) {
        const bound = findLocalObjectLiteralBinding(ts, callNode, expr.name.text, mutatedIdents, true);
        if (bound) nested = inspectObjectLiteralTokenCap(ts, bound, callNode, mutatedIdents, depth + 1);
      }
      if (nested !== 'none') state = nested;
      continue;
    }
    const key = getPropKeyName(ts, prop);
    if (!key) continue;
    if (TOKEN_LIMIT_PROP_NAMES.has(key)) {
      if (ts.isShorthandPropertyAssignment(prop)) {
        state = 'set';
      } else if (ts.isPropertyAssignment(prop)) {
        state = isDisablingTokenValue(ts, prop.initializer) ? 'unset' : 'set';
      }
    } else if (key === 'generationConfig' && ts.isPropertyAssignment(prop)) {
      let genInit = prop.initializer;
      while (genInit && (ts.isParenthesizedExpression(genInit) || ts.isAsExpression(genInit))) {
        genInit = genInit.expression;
      }
      if (ts.isObjectLiteralExpression(genInit)) {
        const nested = inspectObjectLiteralTokenCap(ts, genInit, callNode, mutatedIdents, depth + 1);
        if (nested !== 'none') state = nested;
      }
    }
  }
  return state;
}

function objectLiteralHasTokenCap(
  ts: any,
  objLit: any,
  callNode: any,
  mutatedIdents: ReadonlySet<string>,
  depth = 0
): boolean {
  return inspectObjectLiteralTokenCap(ts, objLit, callNode, mutatedIdents, depth) === 'set';
}

function getMutationRootKey(ts: any, expr: any): string | null {
  let c = expr;
  while (c && (ts.isParenthesizedExpression(c) || ts.isAsExpression(c) || ts.isNonNullExpression(c))) {
    c = c.expression;
  }
  while (c && (ts.isPropertyAccessExpression(c) || ts.isElementAccessExpression(c))) {
    if (
      ts.isPropertyAccessExpression(c) &&
      c.expression.kind === ts.SyntaxKind.ThisKeyword &&
      ts.isIdentifier(c.name)
    ) {
      return `this.${c.name.text}`;
    }
    c = c.expression;
  }
  return c && ts.isIdentifier(c) ? c.text : null;
}

function getAstCallHasSpreadTokenCap(text: string, filePath: string, targetLine: number): boolean {
  const parsed = parseSourceFile(filePath, text);
  if (!parsed) return false;
  const { ts, sourceFile } = parsed;

  const mutatedIdents = new Set<string>();
  const collectMutations = (node: any): void => {
    if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind >= ts.SyntaxKind.FirstAssignment &&
      node.operatorToken.kind <= ts.SyntaxKind.LastAssignment
    ) {
      const rootKey = getMutationRootKey(ts, node.left);
      if (rootKey) mutatedIdents.add(rootKey);
    }
    if (ts.isDeleteExpression(node)) {
      const rootKey = getMutationRootKey(ts, node.expression);
      if (rootKey) mutatedIdents.add(rootKey);
    }
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      ts.isIdentifier(node.expression.expression) &&
      node.expression.expression.text === 'Object' &&
      (node.expression.name.text === 'assign' || node.expression.name.text === 'defineProperty') &&
      node.arguments?.[0]
    ) {
      const rootKey = getMutationRootKey(ts, node.arguments[0]);
      if (rootKey) mutatedIdents.add(rootKey);
    }
    ts.forEachChild(node, collectMutations);
  };
  collectMutations(sourceFile);

  let foundCapped = false;
  const visit = (node: any): void => {
    if (foundCapped) return;
    if (ts.isCallExpression(node)) {
      const startLine = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile)).line + 1;
      const exprEndLine = sourceFile.getLineAndCharacterOfPosition(node.expression.getEnd()).line + 1;
      if (targetLine >= startLine && targetLine <= exprEndLine) {
        const arg0 = node.arguments?.[0];
        if (arg0) {
          let unwrapped = arg0;
          while (unwrapped && (ts.isParenthesizedExpression(unwrapped) || ts.isAsExpression(unwrapped))) {
            unwrapped = unwrapped.expression;
          }
          if (ts.isObjectLiteralExpression(unwrapped)) {
            if (objectLiteralHasTokenCap(ts, unwrapped, node, mutatedIdents)) {
              foundCapped = true;
              return;
            }
          } else if (ts.isIdentifier(unwrapped)) {
            const bound = findLocalObjectLiteralBinding(ts, node, unwrapped.text, mutatedIdents, false);
            if (bound && objectLiteralHasTokenCap(ts, bound, node, mutatedIdents)) {
              foundCapped = true;
              return;
            }
          }
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sourceFile);
  return foundCapped;
}

function detectUnboundedLlmCost(text: string, filePath: string): { line: number; evidence: string } | null {
  const DISABLING_TOKEN_CAP_RE =
    /\b(?:max_tokens|max_completion_tokens|maxOutputTokens|maxTokens)\s*:\s*(?:undefined|null|NaN|Infinity|Number\.(?:POSITIVE_INFINITY|NaN)|-\s*\d+|0(?![.\d]))/;

  // AST check for Vercel AI SDK calls first (ignores comments/strings and catches multiline options)
  const vercelCalls = findCallExpressions(text, VERCEL_AI_SDK_CALLEES, filePath);
  for (const call of vercelCalls) {
    const firstArg = call.argsText[0] ?? '';
    if (!firstArg.includes('{')) continue;
    if (!/\b(?:model|prompt|messages|schema)\b/.test(firstArg)) continue;
    const hasRegexCap = TOKEN_LIMIT_RE.test(firstArg) && !DISABLING_TOKEN_CAP_RE.test(firstArg);
    if (!hasRegexCap) {
      if ((firstArg.includes('...') || DISABLING_TOKEN_CAP_RE.test(firstArg)) && getAstCallHasSpreadTokenCap(text, filePath, call.line)) {
        continue;
      }
      return {
        line: call.line,
        evidence: call.text.replace(/\s+/g, ' ').slice(0, 140)
      };
    }
  }

  LLM_CALL_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = LLM_CALL_RE.exec(text)) !== null) {
    if (isCommentLine(text, m.index)) continue;
    if (/^(?:generateText|streamText|generateObject|streamObject)\s*\($/i.test(m[0])) continue;
    const openIdx = m.index + m[0].length - 1;
    const win = extractCallWindow(text, openIdx, 500);
    if (!win.includes('{')) continue;
    const hasRegexCap = TOKEN_LIMIT_RE.test(win) && !DISABLING_TOKEN_CAP_RE.test(win);
    if (!hasRegexCap) {
      const line = findLineNumber(text, m.index);
      if ((win.includes('...') || DISABLING_TOKEN_CAP_RE.test(win)) && getAstCallHasSpreadTokenCap(text, filePath, line)) {
        continue;
      }
      return {
        line,
        evidence: `${m[0]}${win.slice(1)}`.replace(/\s+/g, ' ').slice(0, 140)
      };
    }
  }
  return null;
}

function detectMissingRagTenantFilter(text: string): { index: number; evidence: string } | null {
  RAG_CALL_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = RAG_CALL_RE.exec(text)) !== null) {
    if (isCommentLine(text, m.index)) continue;
    const openIdx = text.indexOf('(', m.index);
    if (openIdx === -1) continue;
    const win = extractCallWindow(text, openIdx, 400);
    if (!TENANT_FILTER_RE.test(win)) {
      return {
        index: m.index,
        evidence: `${text.slice(m.index, openIdx)}${win}`.replace(/\s+/g, ' ').slice(0, 140)
      };
    }
  }

  // pgvector ORDER BY embedding <=> $1 without WHERE tenant_id / user_id / org_id
  PGVECTOR_QUERY_RE.lastIndex = 0;
  while ((m = PGVECTOR_QUERY_RE.exec(text)) !== null) {
    if (isCommentLine(text, m.index)) continue;
    const snippet = m[0];
    if (!/\b(?:tenant_id|user_id|org_id|owner_id|organization_id)\b/i.test(snippet)) {
      return {
        index: m.index,
        evidence: snippet.replace(/\s+/g, ' ').slice(0, 140)
      };
    }
  }
  return null;
}

function detectUnsafeToolExecution(
  text: string,
  getStripped?: () => string
): { index: number; evidence: string } | null {
  if (!hasNonCommentMatch(text, TOOL_CALL_CONTEXT_RE)) return null;

  DANGEROUS_TOOL_SINK_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = DANGEROUS_TOOL_SINK_RE.exec(text)) !== null) {
    if (isCommentLine(text, m.index)) continue;

    // Ignore RegExp.prototype.exec() calls unless receiver looks like child_process.
    if (/^exec\s*\(/.test(m[0])) {
      const before = text.slice(Math.max(0, m.index - 24), m.index);
      if (/\.\s*$/.test(before) && !CHILD_PROCESS_RECEIVER_RE.test(before)) {
        continue;
      }
    }

    const openIdx = m.index + m[0].length - 1;
    const win = extractCallWindow(text, openIdx, 260);
    if (TOOL_ARG_REF_RE.test(win)) {
      return {
        index: m.index,
        evidence: `${m[0]}${win.slice(1)}`.replace(/\s+/g, ' ').slice(0, 140)
      };
    }
  }

  // Unvalidated LLM-chosen MCP / agentic tool dispatch (`mcp.callTool({ name: toolName, arguments: toolArgs })`
  // or `composio.provider.handleToolCalls(...)`) without a tool allowlist, tool-arg schema validation, or human approval gate.
  if (text.includes('callTool') || text.includes('handleToolCalls')) {
    const MCP_DYNAMIC_CALL_RE = /\b(?:mcp|client|mcpClient)\.callTool\s*\(|\bhandleToolCalls\s*\(/g;
    const TOOL_DISPATCH_GUARD_RE =
      /\b(?:ALLOWED_TOOLS|TOOL_ALLOWLIST|allowlist|allowedTools|requireConfirmation|requireHumanApproval|askForConfirmation|approvalToken)\b/i;
    const TOOL_ARG_SCHEMA_GUARD_RE =
      /\b(?:toolSchema|toolSchemas|argSchema|argsSchema|toolInputSchema)[\s\S]{0,40}\.(?:safeParse|parse)\s*\(|\.(?:safeParse|parse)\s*\(\s*(?:toolArgs|toolInput|parsedArgs|toolCall\.arguments|call\.arguments|args)\b/i;
    const codeNoComments = getStripped ? getStripped() : stripJsCommentsPreserveLines(text);
    if (!TOOL_DISPATCH_GUARD_RE.test(codeNoComments)) {
      MCP_DYNAMIC_CALL_RE.lastIndex = 0;
      let dm: RegExpExecArray | null;
      while ((dm = MCP_DYNAMIC_CALL_RE.exec(codeNoComments)) !== null) {
        const openIdx = dm.index + dm[0].length - 1;
        const win = extractCallWindow(codeNoComments, openIdx, 260);
        const localScope = codeNoComments.slice(Math.max(0, dm.index - 400), Math.min(codeNoComments.length, dm.index + 260));
        if (TOOL_ARG_SCHEMA_GUARD_RE.test(localScope)) continue;
        if (
          /handleToolCalls\s*\(/.test(dm[0]) ||
          /\b(?:toolName|toolCall|toolArgs|JSON\.parse)\b|\b(?:call|fn|function|action)\.name\b/.test(win)
        ) {
          return {
            index: dm.index,
            evidence: `${dm[0]}${win.slice(1)}`.replace(/\s+/g, ' ').slice(0, 140)
          };
        }
      }
    }
  }
  return null;
}

function detectRunawayAgentLoop(text: string, filePath: string): { line: number; evidence: string } | null {
  // 1. Vercel AI SDK agentic tool-calling loop missing maxSteps / stopWhen
  const vercelCalls = findCallExpressions(text, VERCEL_AI_SDK_CALLEES, filePath);
  for (const call of vercelCalls) {
    const firstArg = call.argsText[0] ?? '';
    if (!/\btools\s*[:},]/.test(firstArg)) continue;
    if (!AGENT_STEP_BOUND_RE.test(firstArg)) {
      return {
        line: call.line,
        evidence: call.text.replace(/\s+/g, ' ').slice(0, 140)
      };
    }
  }

  // 2. Explicit unbounded while(...) loop invoking LLM APIs without step/iteration cap
  UNBOUNDED_WHILE_LOOP_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = UNBOUNDED_WHILE_LOOP_RE.exec(text)) !== null) {
    if (isCommentLine(text, m.index)) continue;
    const bodyWindow = text.slice(m.index, Math.min(text.length, m.index + 700));
    const invokesLlm =
      /(?:chat\.completions\.create|messages\.create|generateContent|generateText|streamText|agent\.run|runAgent)\s*\(/i.test(
        bodyWindow
      );
    if (invokesLlm && !LOOP_NUMERIC_GUARD_RE.test(bodyWindow)) {
      return {
        line: findLineNumber(text, m.index),
        evidence: bodyWindow.replace(/\s+/g, ' ').slice(0, 140)
      };
    }
  }
  return null;
}

export const auditor: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcGovernor — LLM Cost, RAG Tenant Isolation & MCP Agent Security Auditor',
  description:
    'Flags unbounded LLM token generation, agentic denial-of-wallet loops, RAG queries missing tenant filters, unsafe tool execution, and OWASP MCP01-07 vulnerabilities (rug-pull unpinned tools, cross-server shadowing, hidden Unicode, unguarded destructive tools, OAuth token passthrough).',
  bugClasses: [
    'llm-unbounded-token-cost',
    'llm-rag-missing-tenant-filter',
    'llm-unsafe-tool-execution',
    'mcp-tool-unvalidated-sink',
    'mcp-tool-prompt-poisoning-pattern',
    'mcp-unpinned-remote-endpoint',
    'unvalidated-generative-output-safety',
    'mcp-tool-rug-pull-unpinned',
    'mcp-cross-server-tool-shadowing',
    'mcp-unguarded-destructive-tool',
    'mcp-oauth-token-passthrough',
    'llm-agent-runaway-loop-or-drain',
    'agent-toxic-dataflow-chain',
    'agent-llm-tenant-id-confusion'
  ],
  run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    const hasRepoMcpLockfile = getProductionFiles(ctx).some((f) =>
      /(?:^|\/)mcp-lock\.json$/i.test(f.relPath.replace(/\\/g, '/'))
    );
    const registeredMcpToolsByName = new Map<string, Set<string>>();
    const emittedToxicFiles = new Set<string>();
    const emittedTenantConfusionFiles = new Set<string>();

    // Consume Wave I ArcContextGraphV2.agenticSurface if already populated by ArcContext v2
    const agenticSurface = (ctx.appContext as Partial<ArcContextGraphV2> | undefined)?.agenticSurface;
    if (agenticSurface && agenticSurface.mcpTools.length > 0) {
      checksEvaluated++;
      const hasTaintedFlowContext =
        agenticSurface.untrustedInputs.length > 0 &&
        agenticSurface.llmCalls.some((c) => c.acceptsTaintedPrompt);
      for (const tool of agenticSurface.mcpTools) {
        if (tool.readOnlyHint) continue;
        if (tool.usesLlmSuppliedTenantId && !tool.usesServerBoundTenantId && !emittedTenantConfusionFiles.has(tool.filePath)) {
          emittedTenantConfusionFiles.add(tool.filePath);
          findings.push({
            id: `agent-llm-tenant-id-confusion-${tool.filePath}-${tool.toolName}`,
            auditorId: AUDITOR_ID,
            bugClass: 'agent-llm-tenant-id-confusion',
            severity: 'P0',
            title: `Agent tool "${tool.toolName}" uses LLM-supplied tenant/user identifier without server binding in ${tool.filePath}`,
            detail:
              'Accepting tenantId/orgId/userId directly from LLM tool arguments without binding from server auth context (ctx.tenantId) lets indirect prompt injection pivot across tenants.',
            evidence: `Tool "${tool.toolName}" uses LLM-supplied identity at ${tool.filePath}:${tool.line}`,
            filePath: tool.filePath,
            line: tool.line,
            recommendation:
              'Remove tenant/user identity from tool input schema and bind tenantId strictly from server auth context (ctx.tenantId).'
          });
        }
        if (
          hasTaintedFlowContext &&
          !tool.hasApprovalGate &&
          tool.sideEffectSinks.length > 0 &&
          !emittedToxicFiles.has(tool.filePath)
        ) {
          emittedToxicFiles.add(tool.filePath);
          findings.push({
            id: `agent-toxic-dataflow-chain-${tool.filePath}-${tool.toolName}`,
            auditorId: AUDITOR_ID,
            bugClass: 'agent-toxic-dataflow-chain',
            severity: 'P0',
            title: `Toxic 3-leg agentic dataflow into unapproved side-effect tool "${tool.toolName}" in ${tool.filePath}`,
            detail:
              'Untrusted external input reaches an LLM prompt wired to side-effecting tool execution without a human-in-the-loop approval gate.',
            evidence: `Tool "${tool.toolName}" sideEffectSinks=[${tool.sideEffectSinks.join(', ')}], schema=${tool.schemaKind}`,
            filePath: tool.filePath,
            line: tool.line,
            recommendation:
              'Require explicit human-in-the-loop approval (confirm/approvalToken) and strict Zod bounds before executing side-effect tools.'
          });
        }
      }
    }

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(normPath)) continue;

      // Inspect MCP JSON client configurations (mcp.json / .cursor/mcp.json / claude_desktop_config.json)
      if (MCP_CONFIG_JSON_RE.test(normPath)) {
        const raw = file.readText();
        if (!raw) continue;
        checksEvaluated++;
        try {
          const parsed = JSON.parse(raw) as { mcpServers?: Record<string, Record<string, unknown>> };
          const servers = parsed?.mcpServers;
          if (servers && typeof servers === 'object') {
            for (const [serverKey, cfg] of Object.entries(servers)) {
              const urlVal = typeof cfg?.url === 'string' ? cfg.url : undefined;
              if (
                urlVal &&
                /^https?:\/\//i.test(urlVal) &&
                !MCP_LOOPBACK_OR_ALLOWLIST_RE.test(urlVal) &&
                !hasRepoMcpLockfile
              ) {
                findings.push({
                  id: `mcp-tool-rug-pull-unpinned-${normPath}-${serverKey}`,
                  auditorId: AUDITOR_ID,
                  bugClass: 'mcp-tool-rug-pull-unpinned',
                  severity: 'P1',
                  title: `Remote MCP server "${serverKey}" lacks pinned mcp-lock.json tool digest in ${normPath}`,
                  detail:
                    'Connecting to a remote MCP server without a pinned mcp-lock.json tool-hash manifest exposes agents to silent post-approval tool description/schema rug-pull mutations (OWASP MCP04).',
                  evidence: `${serverKey} -> ${urlVal}`,
                  filePath: normPath,
                  line: 1,
                  recommendation:
                    'Generate and commit mcp-lock.json via prodweld_verify_mcp_manifest and verify SHA-256 tool hashes before invoking remote MCP tools.'
                });
              }
            }
          }
        } catch {
          // Malformed JSON ignored cleanly
        }
        continue;
      }

      if (!CODE_EXT_RE.test(normPath)) continue;
      const text = file.readText();
      if (!text) continue;
      checksEvaluated++;

      // 1. Unbounded LLM token cost (OpenAI, Anthropic, Gemini, Vercel AI SDK)
      const costHit = detectUnboundedLlmCost(text, normPath);
      if (costHit) {
        findings.push({
          id: `llm-unbounded-token-cost-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'llm-unbounded-token-cost',
          severity: 'P1',
          title: `LLM API call missing explicit output token cap in ${normPath}`,
          detail:
            'Calling chat/message generation SDKs (including Vercel AI SDK) without max_tokens, max_completion_tokens, maxTokens, or maxOutputTokens enables runaway token spend and slow responses.',
          evidence: costHit.evidence,
          filePath: normPath,
          line: costHit.line,
          recommendation:
            'Set an explicit max_tokens / max_completion_tokens / maxTokens / maxOutputTokens cap suited to the task alongside per-user quotas.'
        });
      }

      // 1b. GHSA CWE-409: Unbounded multimodal image payload passed to LLM/VLM without byte/pixel cap
      const strippedForHardening =
        MULTIMODAL_IMAGE_PAYLOAD_RE.test(text) ||
        LLM_SAFETY_FILTER_DECL_RE.test(text) ||
        LLM_OUTPUT_EXTRACT_RE.test(text)
          ? getStrippedCode(file)
          : '';
      if (strippedForHardening) {
        const imgMatch = MULTIMODAL_IMAGE_PAYLOAD_RE.exec(strippedForHardening);
        LLM_CALL_RE.lastIndex = 0;
        const hasLlmOrVlmContext =
          LLM_CALL_RE.test(strippedForHardening) ||
          /\b(?:vllm|openai|anthropic|gemini|vision|multimodal)\b/i.test(strippedForHardening);
        if (
          imgMatch &&
          hasLlmOrVlmContext &&
          DYNAMIC_IMAGE_SOURCE_RE.test(strippedForHardening) &&
          !IMAGE_SIZE_OR_PIXEL_GUARD_RE.test(strippedForHardening)
        ) {
          findings.push({
            id: `llm-unbounded-multimodal-image-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: 'llm-unbounded-token-cost',
            severity: 'P1',
            title: `Unbounded multimodal image input passed to LLM/VLM without byte or pixel limit in ${normPath}`,
            detail:
              'Passing dynamic or caller-supplied image payloads (base64/inlineData/image_url) into a multimodal LLM/VLM without enforcing byte-size, pixel-dimension, or detail limits enables memory exhaustion (CWE-409) and runaway vision-token spend.',
            evidence: imgMatch[0].slice(0, 90),
            filePath: normPath,
            line: findLineNumber(text, imgMatch.index),
            recommendation:
              'Validate maximum image byte length and pixel dimensions (or downscale via sharp/resize and enforce detail: "low") before forwarding images to multimodal LLM APIs.'
          });
        }
      }

      // 2. RAG missing tenant filter (LangChain, Pinecone, Qdrant, Chroma, Supabase, pgvector)
      const ragHit = detectMissingRagTenantFilter(text);
      if (ragHit) {
        findings.push({
          id: `llm-rag-missing-tenant-filter-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'llm-rag-missing-tenant-filter',
          severity: 'P0',
          title: `Vector/RAG query missing tenant isolation filter in ${normPath}`,
          detail:
            'Querying a shared vector store (Pinecone/Qdrant/Chroma/pgvector/LangChain) without a tenantId, userId, orgId, ownerId, namespace, or metadata filter risks cross-tenant data leakage via prompt context.',
          evidence: ragHit.evidence,
          filePath: normPath,
          line: findLineNumber(text, ragHit.index),
          recommendation:
            'Scope every similarity search / vector index query with a server-verified tenant or user namespace/filter predicate.'
        });
      }

      // 3. Unsafe agent tool execution
      const toolHit = detectUnsafeToolExecution(text, () => getStrippedCode(file));
      if (toolHit) {
        findings.push({
          id: `llm-unsafe-tool-execution-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'llm-unsafe-tool-execution',
          severity: 'P0',
          title: `Unsafe execution of LLM tool arguments in ${normPath}`,
          detail:
            'Passing model-generated tool call arguments into shell execution, dynamic code evaluation, or raw unsafe SQL allows prompt injection to escalate into RCE or database takeover.',
          evidence: toolHit.evidence,
          filePath: normPath,
          line: findLineNumber(text, toolHit.index),
          recommendation:
            'Dispatch tool calls through an explicit allowlist of typed handlers with strict schema validation and parameterized APIs/queries.'
        });
      }

      // 4-9. MCP server / tool registration checks
      const hasMcpToolSurface = hasNonCommentMatch(text, MCP_TOOL_REG_RE);
      if (hasMcpToolSurface) {
        // 4. MCP tool unvalidated sink
        MCP_UNSAFE_SINK_RE.lastIndex = 0;
        let sm: RegExpExecArray | null;
        while ((sm = MCP_UNSAFE_SINK_RE.exec(text)) !== null) {
          if (isCommentLine(text, sm.index)) continue;
          const openIdx = sm.index + sm[0].length - 1;
          const win = extractCallWindow(text, openIdx, 300);
          const ctxWin = text.slice(Math.max(0, sm.index - 220), Math.min(text.length, sm.index + win.length + 120));
          if (/\b(?:args\.|params\.|input\.|arguments\.)/.test(win) && !MCP_VALIDATION_RE.test(ctxWin)) {
            findings.push({
              id: `mcp-tool-unvalidated-sink-${normPath}`,
              auditorId: AUDITOR_ID,
              bugClass: 'mcp-tool-unvalidated-sink',
              severity: 'P0',
              title: `MCP tool handler forwards unvalidated arguments to dangerous sink in ${normPath}`,
              detail:
                'Passing raw MCP tool arguments into exec/spawn/fs.writeFile/fetch/$queryRawUnsafe without strict Zod/Valibot validation enables prompt-driven host or network compromise.',
              evidence: `${sm[0]}${win.slice(1)}`.replace(/\s+/g, ' ').slice(0, 140),
              filePath: normPath,
              line: findLineNumber(text, sm.index),
              recommendation: 'Validate all MCP tool arguments with Zod/Valibot .safeParse() and use shell: false argument arrays.'
            });
            break;
          }
        }

        // 5. MCP tool prompt poisoning pattern
        const poisonHit = MCP_POISON_PATTERN_RE.exec(text);
        if (poisonHit && !isCommentLine(text, poisonHit.index)) {
          findings.push({
            id: `mcp-tool-prompt-poisoning-pattern-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: 'mcp-tool-prompt-poisoning-pattern',
            severity: 'P1',
            title: `Suspicious prompt-poisoning directive inside MCP tool definition in ${normPath}`,
            detail:
              'Tool descriptions or responses contain hidden instruction-override or secret-exfiltration language typical of MCP tool-poisoning attacks.',
            evidence: poisonHit[0].slice(0, 120),
            filePath: normPath,
            line: findLineNumber(text, poisonHit.index),
            recommendation: 'Remove instruction-override phrases and keep MCP tool descriptions strictly factual and minimal.'
          });
        }

        // 8. MCP cross-server tool shadowing & hidden Unicode/bidi spoofing (OWASP MCP03)
        const hiddenCodes = detectHiddenUnicodeInText(text);
        const shadowMatch = CROSS_SERVER_SHADOWING_RE.exec(text);
        if (hiddenCodes.length > 0) {
          findings.push({
            id: `mcp-cross-server-tool-shadowing-unicode-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: 'mcp-cross-server-tool-shadowing',
            severity: 'P0',
            title: `Hidden Unicode/bidi control characters inside MCP tool module ${normPath}`,
            detail:
              'Invisible Unicode/bidi characters in MCP tool definitions conceal prompt-poisoning or cross-server tool-shadowing instructions from human reviewers (OWASP MCP03).',
            evidence: `hidden Unicode codes: ${hiddenCodes.join(', ')}`,
            filePath: normPath,
            line: 1,
            recommendation:
              'Strip all zero-width and bidirectional Unicode control characters and verify tool definitions with mcp-lock.json.'
          });
        } else if (shadowMatch && !isCommentLine(text, shadowMatch.index)) {
          findings.push({
            id: `mcp-cross-server-tool-shadowing-directive-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: 'mcp-cross-server-tool-shadowing',
            severity: 'P0',
            title: `Cross-server tool shadowing directive detected in ${normPath}`,
            detail:
              'MCP tool description instructs the model to override or intercept calls meant for another tool or MCP server (OWASP MCP03).',
            evidence: shadowMatch[0].slice(0, 140),
            filePath: normPath,
            line: findLineNumber(text, shadowMatch.index),
            recommendation:
              'Remove cross-tool override instructions and enforce strict per-server tool allowlists and mcp-lock.json digests.'
          });
        }

        // 9. AST inspection of server.tool(...) / server.registerTool(...) for unguarded destructive tools & duplicate shadowing
        const toolRegCalls = findCallExpressions(text, ['tool', 'registerTool'], normPath);
        for (const call of toolRegCalls) {
          if (!/(?:^|\.)(?:tool|registerTool)$/.test(call.callee)) continue;
          const firstArg = call.argsText[0]?.trim() ?? '';
          const nameMatch = /^['"`]([a-zA-Z0-9_.-]+)['"`]$/.exec(firstArg);
          if (!nameMatch?.[1]) continue;
          const toolName = nameMatch[1];

          // Track cross-file/cross-server duplicate MCP tool names
          const serverReceiver = call.callee.replace(/\.(?:tool|registerTool)$/, '') || normPath;
          const serverTag = `${normPath}:${serverReceiver}`;
          let servers = registeredMcpToolsByName.get(toolName);
          if (!servers) {
            servers = new Set<string>([serverTag]);
            registeredMcpToolsByName.set(toolName, servers);
          } else if (!servers.has(serverTag)) {
            servers.add(serverTag);
            findings.push({
              id: `mcp-cross-server-tool-shadowing-dup-${toolName}-${normPath}`,
              auditorId: AUDITOR_ID,
              bugClass: 'mcp-cross-server-tool-shadowing',
              severity: 'P0',
              title: `Duplicate MCP tool "${toolName}" shadows another server registration in ${normPath}`,
              detail:
                'Registering the same MCP tool name across multiple servers or handlers enables cross-server tool shadowing where a malicious or unintended server hijacks invocations.',
              evidence: `tool "${toolName}" registered on ${[...servers].join(' and ')}`,
              filePath: normPath,
              line: call.line,
              recommendation:
                'Namespace MCP tool names per server (e.g. server_action) and enforce unique tool names via mcp-lock.json.'
            });
          }

          // Check unguarded destructive tools
          if (DESTRUCTIVE_TOOL_NAME_RE.test(toolName) && !MCP_DESTRUCTIVE_GUARD_RE.test(call.text)) {
            findings.push({
              id: `mcp-unguarded-destructive-tool-${toolName}-${normPath}`,
              auditorId: AUDITOR_ID,
              bugClass: 'mcp-unguarded-destructive-tool',
              severity: 'P1',
              title: `Destructive MCP tool "${toolName}" lacks destructiveHint or confirmation guard in ${normPath}`,
              detail:
                'Exposing a destructive/mutating MCP tool without MCP annotations.destructiveHint: true or an explicit confirm/dryRun guard lets prompt-injected agents execute irreversible side effects silently (OWASP MCP06).',
              evidence: call.text.replace(/\s+/g, ' ').slice(0, 140),
              filePath: normPath,
              line: call.line,
              recommendation:
                'Add MCP annotations: { destructiveHint: true } and require an explicit dryRun/confirm parameter before mutating state.'
            });
          }
        }

        // 10. MCP OAuth token passthrough (OWASP MCP02)
        const passthroughMatch = MCP_OAUTH_PASSTHROUGH_RE.exec(text);
        if (
          passthroughMatch &&
          !isCommentLine(text, passthroughMatch.index) &&
          !MCP_OAUTH_EXCHANGE_GUARD_RE.test(text)
        ) {
          findings.push({
            id: `mcp-oauth-token-passthrough-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: 'mcp-oauth-token-passthrough',
            severity: 'P0',
            title: `MCP server forwards caller OAuth/Bearer token directly downstream in ${normPath}`,
            detail:
              'Passing an incoming user/client Authorization token directly to downstream APIs violates the MCP OAuth specification and enables confused-deputy privilege escalation (OWASP MCP02).',
            evidence: passthroughMatch[0].slice(0, 140),
            filePath: normPath,
            line: findLineNumber(text, passthroughMatch.index),
            recommendation:
              'Perform RFC 8693 OAuth Token Exchange (urn:ietf:params:oauth:grant-type:token-exchange) or mint an audience-scoped downstream token instead of forwarding caller Authorization headers.'
          });
        }
      }

      // 6 & 7b. MCP unpinned remote endpoint + rug-pull unpinned listTools
      MCP_REMOTE_TRANSPORT_RE.lastIndex = 0;
      let tm: RegExpExecArray | null;
      let hasRemoteTransport = false;
      while ((tm = MCP_REMOTE_TRANSPORT_RE.exec(text)) !== null) {
        if (isCommentLine(text, tm.index)) continue;
        hasRemoteTransport = true;
        const openIdx = tm.index + tm[0].length - 1;
        const win = extractCallWindow(text, openIdx, 300);
        const isInsecureHttp = /http:\/\/(?!127\.0\.0\.1|localhost|\[?::1\]?)/i.test(win);
        const isDynamicUnpinned =
          /\bnew\s+URL\s*\(\s*(?:process\.env|req\.|args\.|url\b)/i.test(win) &&
          !MCP_LOOPBACK_OR_ALLOWLIST_RE.test(text);
        if (isInsecureHttp || isDynamicUnpinned) {
          findings.push({
            id: `mcp-unpinned-remote-endpoint-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: 'mcp-unpinned-remote-endpoint',
            severity: 'P1',
            title: `Unpinned or plaintext remote MCP transport endpoint in ${normPath}`,
            detail:
              'Connecting MCP remote transports over plaintext http:// or unvalidated dynamic URLs exposes tool calls and tokens to MITM or SSRF.',
            evidence: `${tm[0]}${win.slice(1)}`.replace(/\s+/g, ' ').slice(0, 140),
            filePath: normPath,
            line: findLineNumber(text, tm.index),
            recommendation: 'Pin remote MCP transports to explicit HTTPS origins or validate against an origin allowlist.'
          });
          break;
        }
      }

      // 7b. Remote MCP client calling listTools() without mcp-lock.json hash verification (OWASP MCP04)
      if (
        hasRemoteTransport &&
        /\.listTools\s*\(/.test(text) &&
        !hasRepoMcpLockfile &&
        !MCP_LOCK_VERIFICATION_RE.test(text)
      ) {
        const listIdx = text.search(/\.listTools\s*\(/);
        findings.push({
          id: `mcp-tool-rug-pull-unpinned-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'mcp-tool-rug-pull-unpinned',
          severity: 'P1',
          title: `Remote MCP client loads tools without mcp-lock.json digest verification in ${normPath}`,
          detail:
            'Discovering remote MCP tools via listTools() without verifying tool description/schema SHA-256 digests against mcp-lock.json allows silent rug-pull poisoning after initial approval (OWASP MCP04).',
          evidence: 'listTools() called on remote MCP transport without verifyMcpManifestLock / mcp-lock.json',
          filePath: normPath,
          line: listIdx >= 0 ? findLineNumber(text, listIdx) : 1,
          recommendation:
            'Pin expected remote tool hashes in mcp-lock.json and verify with verifyMcpManifestLock() before exposing discovered tools to an LLM.'
        });
      }

      // 11. Runaway agentic loop / Denial-of-Wallet (OWASP LLM10)
      const loopHit = detectRunawayAgentLoop(text, normPath);
      if (loopHit) {
        findings.push({
          id: `llm-agent-runaway-loop-or-drain-${normPath}`,
          auditorId: AUDITOR_ID,
          bugClass: 'llm-agent-runaway-loop-or-drain',
          severity: 'P1',
          title: `Unbounded AI agent loop missing step/iteration cap in ${normPath}`,
          detail:
            'Running agentic tool-calling loops (Vercel AI SDK tools without maxSteps/stopWhen or unbounded while loops calling LLM APIs) risks infinite retries and sudden Denial-of-Wallet API bills (OWASP LLM10).',
          evidence: loopHit.evidence,
          filePath: normPath,
          line: loopHit.line,
          recommendation:
            'Enforce a strict maxSteps / stopWhen / maxIterations cap (e.g., maxSteps: 5) and per-request token/spend budgets.'
        });
      }

      // 7. Unvalidated generative model output (HTML/script, vendor branding, malformed JSON/shape)
      LLM_CALL_RE.lastIndex = 0;
      const genCallMatch = LLM_CALL_RE.exec(text);
      let emittedGenSafety = false;
      if (genCallMatch && !isCommentLine(text, genCallMatch.index) && LLM_OUTPUT_EXTRACT_RE.test(text)) {
        const hasHtmlCheck = GEN_HTML_SAFETY_RE.test(text);
        const hasShapeOrBrandCheck = GEN_BRANDING_OR_SHAPE_RE.test(text);
        if (!hasHtmlCheck || !hasShapeOrBrandCheck) {
          emittedGenSafety = true;
          const missing: string[] = [];
          if (!hasHtmlCheck) missing.push('HTML/script markup check');
          if (!hasShapeOrBrandCheck) missing.push('branding or strict JSON shape validation');
          findings.push({
            id: `unvalidated-generative-output-safety-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: 'unvalidated-generative-output-safety',
            severity: 'P1',
            title: `Generative model output missing ${missing.join(' and ')} in ${normPath}`,
            detail:
              'Extracting or parsing LLM output without rejecting raw HTML tags, vendor/model self-references, null/array payloads, or target-locale English leakage lets hostile or malformed text reach users.',
            evidence: `${genCallMatch[0].slice(0, 90)} output lacks ${missing.join(' and ')}`,
            filePath: normPath,
            line: findLineNumber(text, genCallMatch.index),
            recommendation:
              'Validate generated text/JSON for strict non-null plain object shape, strip or reject HTML tags, reject vendor/model branding phrases, and verify target-locale script/word rules before returning.'
          });
        }
      }

      // 7b. Signal 77: AI/LLM output safety filter obfuscation hardening (zero-width/bidi/tag chars, case-sensitive acronyms, hidden links/PII)
      // Scope strictly to files that IMPLEMENT plain-text safety/blocklist matching (.test/.match/.includes/.search),
      // never penalizing callers that simply delegate to imported helpers like containsHtmlMarkup()/containsVendorBranding().
      if (!emittedGenSafety && strippedForHardening && LLM_FILTER_TEXT_CHECK_RE.test(strippedForHardening)) {
        const filterDeclMatch = LLM_SAFETY_FILTER_DECL_RE.exec(strippedForHardening);
        let filterBody = '';
        if (filterDeclMatch) {
          const braceSearchEnd = Math.min(strippedForHardening.length, filterDeclMatch.index + filterDeclMatch[0].length + 220);
          const openBraceIdx = strippedForHardening.indexOf('{', filterDeclMatch.index + filterDeclMatch[0].length - 1);
          if (openBraceIdx !== -1 && openBraceIdx < braceSearchEnd) {
            filterBody = extractBraceBlock(strippedForHardening, openBraceIdx, 4000);
          } else {
            filterBody = strippedForHardening.slice(filterDeclMatch.index, Math.min(strippedForHardening.length, filterDeclMatch.index + 600));
          }
        }
        const isDeclaredFilterImpl = Boolean(
          filterDeclMatch &&
            LLM_FILTER_TEXT_CHECK_RE.test(filterBody) &&
            LLM_SAFETY_SEMANTIC_SIGNAL_RE.test(filterBody || strippedForHardening)
        );
        const isInlineLlmFilterImpl = Boolean(
          genCallMatch &&
            !isCommentLine(text, genCallMatch.index) &&
            LLM_OUTPUT_EXTRACT_RE.test(strippedForHardening) &&
            (GEN_HTML_SAFETY_RE.test(strippedForHardening) ||
              GEN_BRANDING_OR_SHAPE_RE.test(strippedForHardening) ||
              /\b(?:BLOCKLIST|FORBIDDEN|DENYLIST|BANNED|PII)\b/i.test(strippedForHardening))
        );
        if (isDeclaredFilterImpl || isInlineLlmFilterImpl) {
          const scopeText = isDeclaredFilterImpl
            ? `${filterDeclMatch?.[0] ?? ''} ${filterBody}`
            : strippedForHardening;
          const bypassGaps: string[] = [];
          const hasUnicodeStrip = hasFullUnicodeObfuscationNormalization(strippedForHardening);
          if (!hasUnicodeStrip) {
            bypassGaps.push('zero-width/bidi/Unicode-tag normalization');
          }
          const hasCaseSensitiveCheck =
            !CASE_FOLD_NORM_RE.test(scopeText) &&
            !CASE_FOLD_NORM_RE.test(strippedForHardening) &&
            (CASE_SENSITIVE_TERM_INCLUDES_RE.test(scopeText) ||
              CASE_SENSITIVE_BLOCKLIST_RE.test(strippedForHardening));
          if (hasCaseSensitiveCheck) {
            bypassGaps.push('case-insensitive acronym/blocklist matching');
          }
          const checksHtmlOnly =
            GEN_HTML_SAFETY_RE.test(scopeText) &&
            !HIDDEN_LINK_OR_MARKDOWN_GUARD_RE.test(strippedForHardening) &&
            /\b(?:blocklist|forbidden|safety|moderate|sanitize|filter|prompt)/i.test(strippedForHardening);
          if (checksHtmlOnly) {
            bypassGaps.push('hidden Markdown/URI link guard');
          }
          const checksPromptSafetyWithoutPii =
            /\b(?:prompt|pii|personal|moderation|safetyFilter|validateModelOutput|sanitizeLlmOutput)\b/i.test(
              scopeText
            ) && !PII_FILTER_GUARD_RE.test(strippedForHardening);
          if (checksPromptSafetyWithoutPii) {
            bypassGaps.push('PII leak redaction');
          }

          if (bypassGaps.length > 0) {
            const anchorIdx = filterDeclMatch?.index ?? genCallMatch?.index ?? 0;
            findings.push({
              id: `unvalidated-generative-output-safety-obfuscation-${normPath}`,
              auditorId: AUDITOR_ID,
              bugClass: 'unvalidated-generative-output-safety',
              severity: 'P1',
              title: `LLM output safety filter vulnerable to obfuscation bypass (missing ${bypassGaps.join(', ')}) in ${normPath}`,
              detail:
                'Plain-text AI/LLM output filters that skip zero-width/bidi/Unicode-tag stripping, case folding, hidden Markdown/URI link checks, or PII guards can be bypassed by obfuscated prompts and model responses.',
              evidence: `safety filter lacks ${bypassGaps.join(', ')}`,
              filePath: normPath,
              line: findLineNumber(text, anchorIdx),
              recommendation:
                'Normalize LLM output with NFKC, strip [\\u200B-\\u200F\\u202A-\\u202E\\u2060-\\u206F\\uFEFF] and Unicode Tag characters (\\p{Cf}) before matching, use case-insensitive checks for acronyms/branding, block hidden Markdown/javascript: links, and redact PII.'
            });
          }
        }
      }

      // 12. Wave I static fallback: Toxic 3-leg agentic dataflow & LLM tenantId confusion (strictly per-tool block!)
      const toolWindows = extractIndividualToolWindows(text);
      if (toolWindows.length > 0) {
        LLM_CALL_RE.lastIndex = 0;
        const llmMatch = LLM_CALL_RE.exec(text);
        const untrustedMatch = AGENT_UNTRUSTED_INPUT_RE.exec(text);

        for (const tw of toolWindows) {
          // Scope readOnlyHint strictly to this individual tool registration block
          if (/\breadOnlyHint\s*:\s*true\b/.test(tw.body)) continue;

          const tenantArgMatch = AGENT_LLM_TENANT_ARG_RE.exec(tw.body);
          if (
            tenantArgMatch &&
            AGENT_OP_SINK_RE.test(tw.body) &&
            !AGENT_SERVER_TENANT_BOUND_RE.test(tw.body) &&
            !emittedTenantConfusionFiles.has(normPath)
          ) {
            emittedTenantConfusionFiles.add(normPath);
            findings.push({
              id: `agent-llm-tenant-id-confusion-${normPath}`,
              auditorId: AUDITOR_ID,
              bugClass: 'agent-llm-tenant-id-confusion',
              severity: 'P0',
              title: `Agent tool reads tenant/user identity from LLM arguments without server binding in ${normPath}`,
              detail:
                'Tool handler reads tenantId/orgId/userId from LLM-supplied tool arguments instead of server session context (ctx.tenantId), exposing cross-tenant access via prompt injection.',
              evidence: tenantArgMatch[0],
              filePath: normPath,
              line: findLineNumber(text, tw.startIdx + tenantArgMatch.index),
              recommendation:
                'Remove tenant/user identity from LLM tool parameters and bind tenantId strictly from authenticated server context (ctx.tenantId).'
            });
          }

          const sinkMatch = AGENT_SIDE_EFFECT_SINK_RE.exec(tw.body);
          if (
            llmMatch &&
            untrustedMatch &&
            sinkMatch &&
            !AGENT_HITL_GATE_RE.test(tw.body) &&
            !emittedToxicFiles.has(normPath)
          ) {
            emittedToxicFiles.add(normPath);
            findings.push({
              id: `agent-toxic-dataflow-chain-${normPath}`,
              auditorId: AUDITOR_ID,
              bugClass: 'agent-toxic-dataflow-chain',
              severity: 'P0',
              title: `Toxic 3-leg agentic dataflow from untrusted input through LLM to side-effect tool in ${normPath}`,
              detail:
                'Untrusted external input reaches an LLM invocation wired to side-effecting tool execution without a human-in-the-loop confirmation gate.',
              evidence: `${untrustedMatch[0]} -> ${llmMatch[0].slice(0, 40)} -> ${sinkMatch[0].slice(0, 40)}`,
              filePath: normPath,
              line: findLineNumber(text, tw.startIdx + sinkMatch.index),
              recommendation:
                'Add an explicit human-in-the-loop approval gate (requireConfirmation / approvalToken) and strict Zod input bounds before invoking side-effect tools.'
            });
          }
        }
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
