/**
 * Zero-Node-dependency IDE & Git pre-ship hook templates for WeldMCP (<2s Sidecar Guard).
 * Safe for Node CLI, Vite browser bundles (Dashboard / Cloud PWA / prodweld.com), and Cloudflare Workers.
 * Explicitly registered in P7 BROWSER_WORKER_SAFE_MODULES.
 */

export type IdeHookTarget = 'claude' | 'cursor' | 'windsurf' | 'antigravity' | 'git';

export interface HookTemplateBundle {
  ide: IdeHookTarget;
  title: string;
  targetPath: string;
  format: 'json' | 'shell';
  content: string;
  installCommand: string;
  description: string;
  fallbackNote?: string;
}

export interface ParsedStdinHookPayload {
  filePaths: string[];
  toolName?: string;
  phaseHint?: 'pre-tool' | 'post-edit';
  commandText?: string;
}

export interface HookTemplateRenderOptions {
  /**
   * Opt in to Claude Code `type: "mcp_tool"` PostToolUse hook instead of standard `type: "command"`.
   * Defaults to `false` so templates work across all Claude Code versions.
   */
  useMcpToolPostEdit?: boolean;
  /**
   * Cross-platform CLI command prefix invoked before `guard ...`.
   * Static previews default to `npx --no-install prodweld` (no POSIX-only `command -v`,
   * no `npx -y` network fetches). `init-hooks --write` resolves a concrete local Node launcher
   * path when available for minimal per-hook latency.
   */
  guardCommandPrefix?: string;
}

export const DEFAULT_GUARD_COMMAND_PREFIX = 'npx --no-install prodweld';

const PRODWELD_GUARD_COMMAND_RE =
  /(?:^|[\s"'/\\])prodweld(?:-ops)?(?:@[A-Za-z0-9._-]+|\.(?:mjs|cjs|js|cmd|exe))?["']?\s+guard\b/i;

function normalizeGuardCommandPrefix(prefix?: string): string {
  const trimmed = typeof prefix === 'string' ? prefix.trim() : '';
  return trimmed.length > 0 ? trimmed : DEFAULT_GUARD_COMMAND_PREFIX;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

export function isProdWeldHookEntry(entry: unknown): boolean {
  if (!isPlainRecord(entry)) return false;
  if (typeof entry.command === 'string' && PRODWELD_GUARD_COMMAND_RE.test(entry.command)) {
    return true;
  }
  if (
    entry.type === 'mcp_tool' &&
    (entry.tool === 'prodweld_guard_edit' || entry.server === 'prodweld')
  ) {
    return true;
  }
  return false;
}

function stripStaleProdWeldHookItems(items: readonly unknown[]): unknown[] {
  const preserved: unknown[] = [];
  for (const item of items) {
    if (isProdWeldHookEntry(item)) {
      continue;
    }
    if (isPlainRecord(item) && Array.isArray(item.hooks)) {
      const remainingNested = item.hooks.filter((nested) => !isProdWeldHookEntry(nested));
      if (remainingNested.length === item.hooks.length) {
        preserved.push(item);
      } else if (remainingNested.length > 0) {
        preserved.push({ ...item, hooks: remainingNested });
      }
      // If all nested hooks in this matcher were stale ProdWeld entries, drop the stale matcher.
      continue;
    }
    preserved.push(item);
  }
  return preserved;
}

/**
 * Pure JSON hook merger for `init-hooks --write`.
 * Replaces stale ProdWeld entries (`prodweld guard` / `prodweld_guard_edit`) per event
 * while preserving all non-ProdWeld user hooks and top-level settings untouched.
 */
export function mergeIdeHooksJson(
  existing: Record<string, unknown>,
  incoming: Record<string, unknown>
): Record<string, unknown> {
  const merged: Record<string, unknown> = { ...existing, ...incoming };
  if (isPlainRecord(existing.hooks) && isPlainRecord(incoming.hooks)) {
    const mergedHooks: Record<string, unknown> = { ...existing.hooks };
    for (const [eventKey, incomingVal] of Object.entries(incoming.hooks)) {
      const existingVal = existing.hooks[eventKey];
      if (Array.isArray(existingVal) && Array.isArray(incomingVal)) {
        const cleanedExisting = stripStaleProdWeldHookItems(existingVal);
        const seen = new Set(cleanedExisting.map((item) => JSON.stringify(item)));
        const combined = [...cleanedExisting];
        for (const item of incomingVal) {
          const key = JSON.stringify(item);
          if (!seen.has(key)) {
            combined.push(item);
            seen.add(key);
          }
        }
        mergedHooks[eventKey] = combined;
      } else {
        mergedHooks[eventKey] = incomingVal;
      }
    }
    merged.hooks = mergedHooks;
  }
  if (isPlainRecord(existing.mcpServers) && isPlainRecord(incoming.mcpServers)) {
    merged.mcpServers = {
      ...existing.mcpServers,
      ...incoming.mcpServers
    };
  }
  return merged;
}

export function renderClaudeCodeHooksTemplate(
  opts?: HookTemplateRenderOptions
): HookTemplateBundle {
  const useMcpToolPostEdit = opts?.useMcpToolPostEdit ?? false;
  const guardPrefix = normalizeGuardCommandPrefix(opts?.guardCommandPrefix);
  const preToolCommand = `${guardPrefix} guard --stdin-hook claude --phase pre-tool --json`;
  const postEditCommand = `${guardPrefix} guard --stdin-hook claude --phase post-edit --json`;

  const postEditHook = useMcpToolPostEdit
    ? {
        type: 'mcp_tool',
        server: 'prodweld',
        tool: 'prodweld_guard_edit',
        description:
          'Run WeldMCP warm in-memory Pre-Ship Guard (<300ms) after Edit/Write and return non-blocking fix guidance.'
      }
    : {
        type: 'command',
        command: postEditCommand
      };

  const config = {
    hooks: {
      PreToolUse: [
        {
          matcher: 'Read|Edit|Write|Bash',
          hooks: [
            {
              type: 'command',
              command: preToolCommand
            }
          ]
        }
      ],
      PostToolUse: [
        {
          matcher: 'Edit|Write',
          hooks: [postEditHook]
        }
      ]
    }
  };

  return {
    ide: 'claude',
    title: 'Claude Code (.claude/settings.json)',
    targetPath: '.claude/settings.json',
    format: 'json',
    content: `${JSON.stringify(config, null, 2)}\n`,
    installCommand: 'npx prodweld init-hooks --ide claude --write',
    description:
      'Blocks .env/secret leaks before Read/Edit/Write/Bash via exit 2 (PreToolUse) and runs warm-cached PostToolUse checks after Edit/Write.',
    fallbackNote: useMcpToolPostEdit
      ? `If your Claude Code version does not support type: "mcp_tool" hooks, re-run without --mcp-tool to emit { "type": "command", "command": "${postEditCommand}" }. Run "npx prodweld init-hooks --ide claude --write" to resolve a local Node launcher path automatically, or install locally ("npm i -D prodweld") / globally ("npm i -g prodweld") for offline "npx --no-install prodweld" execution.`
      : 'Run "npx prodweld init-hooks --ide claude --write" to resolve a low-latency local Node launcher path automatically on Windows/macOS/Linux, or install locally ("npm i -D prodweld") / globally ("npm i -g prodweld") so "npx --no-install prodweld" runs offline without registry fetches. Pass --mcp-tool if your Claude Code version supports type: "mcp_tool" PostToolUse hooks.'
  };
}

export function renderCursorHooksTemplate(
  opts?: Pick<HookTemplateRenderOptions, 'guardCommandPrefix'>
): HookTemplateBundle {
  const guardPrefix = normalizeGuardCommandPrefix(opts?.guardCommandPrefix);
  const config = {
    version: 1,
    hooks: {
      beforeReadFile: [
        {
          command: `${guardPrefix} guard --stdin-hook cursor --phase pre-tool --json`
        }
      ],
      afterFileEdit: [
        {
          command: `${guardPrefix} guard --stdin-hook cursor --phase post-edit --json`
        }
      ]
    }
  };

  return {
    ide: 'cursor',
    title: 'Cursor (.cursor/hooks.json)',
    targetPath: '.cursor/hooks.json',
    format: 'json',
    content: `${JSON.stringify(config, null, 2)}\n`,
    installCommand: 'npx prodweld init-hooks --ide cursor --write',
    description:
      'Blocks agent reads of .env/private keys via exit 2 (beforeReadFile) and returns fast cached diagnostics after every file edit (afterFileEdit).',
    fallbackNote:
      'Run "npx prodweld init-hooks --ide cursor --write" to resolve a low-latency local Node launcher path automatically on Windows/macOS/Linux, or install locally ("npm i -D prodweld") / globally ("npm i -g prodweld") so "npx --no-install prodweld" runs offline without registry fetches.'
  };
}

export function renderWindsurfHooksTemplate(): HookTemplateBundle {
  const config = {
    mcpServers: {
      prodweld: {
        command: 'npx',
        args: ['-y', 'prodweld', 'mcp'],
        env: {
          PRODWELD_GUARD_BUDGET_MS: '2000'
        }
      }
    }
  };

  return {
    ide: 'windsurf',
    title: 'Windsurf (.windsurf/mcp.json)',
    targetPath: '.windsurf/mcp.json',
    format: 'json',
    content: `${JSON.stringify(config, null, 2)}\n`,
    installCommand: 'npx prodweld init-hooks --ide windsurf --write',
    description:
      'Registers the local zero-dependency WeldMCP server (prodweld_guard_edit + prodweld_verify_mcp_manifest) in Windsurf. Pair with --ide git for pre-commit blocking.'
  };
}

export function renderAntigravityHooksTemplate(): HookTemplateBundle {
  const config = {
    mcpServers: {
      prodweld: {
        command: 'npx',
        args: ['-y', 'prodweld', 'mcp'],
        tools: ['prodweld_guard_edit', 'prodweld_verify_mcp_manifest', 'prodweld_apply_and_verify_fix']
      }
    }
  };

  return {
    ide: 'antigravity',
    title: 'Antigravity (.antigravity/mcp.json)',
    targetPath: '.antigravity/mcp.json',
    format: 'json',
    content: `${JSON.stringify(config, null, 2)}\n`,
    installCommand: 'npx prodweld init-hooks --ide antigravity --write',
    description:
      'Connects WeldMCP sidecar tools (prodweld_guard_edit, prodweld_verify_mcp_manifest, prodweld_apply_and_verify_fix) to Antigravity workspaces.'
  };
}

export function renderGitPreCommitHookTemplate(): HookTemplateBundle {
  const script = [
    '#!/usr/bin/env sh',
    '# ProdWeld WeldMCP Pre-Ship Guard — blocks staged P0 / secret leaks via exit 2 (<2s warm cache)',
    'set -e',
    'if command -v prodweld >/dev/null 2>&1; then',
    '  prodweld guard --staged --phase pre-commit',
    'else',
    '  npx --no-install prodweld guard --staged --phase pre-commit',
    'fi',
    ''
  ].join('\n');

  return {
    ide: 'git',
    title: 'Git Pre-Commit (.git/hooks/pre-commit)',
    targetPath: '.git/hooks/pre-commit',
    format: 'shell',
    content: script,
    installCommand: 'npx prodweld init-hooks --ide git --write',
    description:
      'Runs warm-cached ProdWeld Pre-Ship Guard on staged files before every git commit, exiting with code 2 if P0 defects or leaked secrets are detected.'
  };
}

export function getHookTemplate(
  ide: IdeHookTarget,
  opts?: HookTemplateRenderOptions
): HookTemplateBundle {
  switch (ide) {
    case 'claude':
      return renderClaudeCodeHooksTemplate(opts);
    case 'cursor':
      return renderCursorHooksTemplate(opts);
    case 'windsurf':
      return renderWindsurfHooksTemplate();
    case 'antigravity':
      return renderAntigravityHooksTemplate();
    case 'git':
      return renderGitPreCommitHookTemplate();
  }
}

export function listAllHookTemplates(): HookTemplateBundle[] {
  return [
    renderClaudeCodeHooksTemplate(),
    renderCursorHooksTemplate(),
    renderWindsurfHooksTemplate(),
    renderAntigravityHooksTemplate(),
    renderGitPreCommitHookTemplate()
  ];
}

function pushUniquePath(out: string[], value: unknown): void {
  if (typeof value !== 'string') return;
  const trimmed = value.trim();
  if (!trimmed) return;
  if (!out.includes(trimmed)) out.push(trimmed);
}

/**
 * Pure parser for Claude Code (`PreToolUse`/`PostToolUse`) and Cursor (`beforeReadFile`/`afterFileEdit`)
 * hook JSON payloads piped over stdin.
 */
export function parseStdinHookPayload(
  ide: 'claude' | 'cursor',
  rawStdin: string
): ParsedStdinHookPayload {
  const trimmed = rawStdin.trim();
  if (!trimmed) {
    return { filePaths: [] };
  }
  let parsed: Record<string, unknown>;
  try {
    const obj = JSON.parse(trimmed) as unknown;
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
      return { filePaths: [] };
    }
    parsed = obj as Record<string, unknown>;
  } catch {
    return { filePaths: [] };
  }

  const filePaths: string[] = [];
  let toolName: string | undefined;
  let phaseHint: 'pre-tool' | 'post-edit' | undefined;
  let commandText: string | undefined;

  if (typeof parsed.tool_name === 'string') {
    toolName = parsed.tool_name;
  } else if (typeof parsed.toolName === 'string') {
    toolName = parsed.toolName;
  }

  const eventName =
    typeof parsed.hook_event_name === 'string'
      ? parsed.hook_event_name
      : typeof parsed.hookEventName === 'string'
        ? parsed.hookEventName
        : typeof parsed.event === 'string'
          ? parsed.event
          : undefined;

  if (eventName) {
    const lower = eventName.toLowerCase();
    if (lower.includes('pretool') || lower.includes('beforeread') || lower.includes('before')) {
      phaseHint = 'pre-tool';
    } else if (lower.includes('posttool') || lower.includes('afterfile') || lower.includes('after')) {
      phaseHint = 'post-edit';
    }
  }

  if (ide === 'claude') {
    const toolInput =
      parsed.tool_input && typeof parsed.tool_input === 'object' && !Array.isArray(parsed.tool_input)
        ? (parsed.tool_input as Record<string, unknown>)
        : undefined;
    if (toolInput) {
      pushUniquePath(filePaths, toolInput.file_path);
      pushUniquePath(filePaths, toolInput.filePath);
      pushUniquePath(filePaths, toolInput.path);
      pushUniquePath(filePaths, toolInput.target_file);
      if (typeof toolInput.command === 'string' && toolInput.command.trim()) {
        commandText = toolInput.command.trim();
      }
      if (Array.isArray(toolInput.paths)) {
        for (const p of toolInput.paths) pushUniquePath(filePaths, p);
      }
    }
  }

  // Common top-level fields (used by Cursor and fallback payloads)
  pushUniquePath(filePaths, parsed.file_path);
  pushUniquePath(filePaths, parsed.filePath);
  pushUniquePath(filePaths, parsed.path);
  pushUniquePath(filePaths, parsed.target_file);
  if (Array.isArray(parsed.files)) {
    for (const f of parsed.files) {
      if (typeof f === 'string') {
        pushUniquePath(filePaths, f);
      } else if (f && typeof f === 'object' && !Array.isArray(f)) {
        const rec = f as Record<string, unknown>;
        pushUniquePath(filePaths, rec.file_path ?? rec.filePath ?? rec.path);
      }
    }
  }
  if (Array.isArray(parsed.edits)) {
    for (const edit of parsed.edits) {
      if (edit && typeof edit === 'object' && !Array.isArray(edit)) {
        const rec = edit as Record<string, unknown>;
        pushUniquePath(filePaths, rec.file_path ?? rec.filePath ?? rec.path);
      }
    }
  }
  if (!commandText && typeof parsed.command === 'string' && parsed.command.trim()) {
    commandText = parsed.command.trim();
  }

  return {
    filePaths,
    ...(toolName ? { toolName } : {}),
    ...(phaseHint ? { phaseHint } : {}),
    ...(commandText ? { commandText } : {})
  };
}
