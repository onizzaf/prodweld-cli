# ProdWeld CLI (`prodweld`)

Open-source pre-deploy security scanner for web and AI-built applications. Checks repositories and live URLs for the concrete bugs that ship in production:

- **Exposed secrets & API keys** committed to git, logged, or leaked into client bundles (`NEXT_PUBLIC_`, `VITE_`)
- **Missing Supabase & Firebase Row-Level Security (RLS)** rules, wide-open storage buckets, and cross-tenant data leaks
- **Unverified Stripe webhooks**, client-trusted pricing, and replay-window gaps
- **Broken auth & IDOR mutations** lacking verified session or owner checks
- **Active dependency CVEs** enriched with OSV and CISA KEV exploited-advisory data (plus malicious-package alerts)
- **False-green tests & masked CI** (skipped suites, trivial `expect(true).toBe(true)` assertions, and `|| true` workflows)

## Quick Start (Zero Browser Binaries Required)

```bash
npx prodweld check:fast .
npx prodweld check:push . --base-ref origin/main --pr-comment --sarif
```

## Local MCP Server & AI-Agent Pre-Ship Hooks

Run the MIT-licensed <!-- pw-cap:mcp-tool-count -->18<!-- /pw-cap:mcp-tool-count -->-tool local stdio MCP server (or slim <!-- pw-cap:mcp-agent-tool-count -->3<!-- /pw-cap:mcp-agent-tool-count -->-tool `--profile agent`) or install editor/Git hooks in one command:

```bash
npx prodweld mcp
npx prodweld mcp --profile agent
npx prodweld init-hooks --ide <claude|cursor|windsurf|antigravity|git> --write
```

## Offline Benchmark Verification

Verify the published regression benchmark scorecard schema, SPDX allowlist, byte budget, and manifest digest offline:

```bash
npx prodweld bench:verify
```

The public regression suite (`<!-- pw-cap:ext-bench-total -->132<!-- /pw-cap:ext-bench-total -->` synthetic vulnerable/clean fixture pairs: `<!-- pw-cap:ext-bench-dev -->91<!-- /pw-cap:ext-bench-dev -->` dev-tune / `<!-- pw-cap:ext-bench-blind -->41<!-- /pw-cap:ext-bench-blind -->` held-out blind) is a deterministic unit regression check — not a wild-repo benchmark or guarantee of zero false positives on arbitrary repositories. Use `npx prodweld suppress` to record reviewed exceptions with expiration dates, or open an issue to report wild false positives.

## Live URL & Static Build Verification

When auditing a live URL or static build directory (`check:release --url ...` or `--dir ...`), ProdWeld lazily loads browser automation and falls back to system Chrome/Edge if bundled Chromium is absent:

```bash
npx prodweld check:release --repo . --url https://your-app.example.com --out out/audit
```

## License, Free Founder Audits & Documentation

- **MIT Open-Source CLI:** <!-- pw-cap:cli-open-core-line -->All 38 CLI auditors (`25` repo + `13` URL, `276` bug classes), `36` deterministic codemods + `6` multi-file patch recipes, and the 18-tool local stdio MCP server (plus slim 3-tool `--profile agent`)<!-- /pw-cap:cli-open-core-line --> are free & MIT-licensed (`npx prodweld`). Source: [https://github.com/onizzaf/prodweld-cli](https://github.com/onizzaf/prodweld-cli).
- **Optional Done-For-You Sprint:** Fixed-price `$499` Hardening Sprint (by request, signed 1-page SOW first) at [https://prodweld.com](https://prodweld.com).
- **5 Free Founder Audits:** Launching an AI-built public repo? Open a [Free Founder Audit issue](https://github.com/onizzaf/prodweld-cli/issues/new?template=free-founder-audit.yml) for a read-only scrubbed scorecard + top 3 fixes. See `USER_GUIDE.md` bundled in `dist/` for full CLI documentation.
