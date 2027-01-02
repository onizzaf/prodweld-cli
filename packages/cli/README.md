# ProdWeld CLI (`prodweld`)

Open-source pre-deploy security scanner for web and AI-built applications. Checks repositories and live URLs for the concrete bugs that ship in production:

- **Exposed secrets & API keys** committed to git, logged, or leaked into client bundles (`NEXT_PUBLIC_`, `VITE_`)
- **Missing Supabase & Firebase Row-Level Security (RLS)** rules, wide-open storage buckets, and cross-tenant data leaks
- **Unverified Stripe webhooks**, client-trusted pricing, and replay-window gaps
- **Broken auth & IDOR mutations** lacking verified session or owner checks
- **Active dependency CVEs** enriched with OSV and CISA KEV exploited-advisory data (plus malicious-package alerts)
- **False-green tests & masked CI** (skipped suites, trivial `expect(true).toBe(true)` assertions, and `|| true` workflows)

## Quick Start (Zero Browser Binaries Required)

`typescript` is included as a runtime dependency powering JS/TS/JSX AST analysis, with zero browser download required for static repository checks.

```bash
npx prodweld check:fast .
npx prodweld check:push . --base-ref origin/main --pr-comment --sarif --out out/audit
```

## Local MCP Server & AI-Agent Pre-Ship Hooks

Run the MIT-licensed <!-- pw-cap:mcp-tool-count -->18<!-- /pw-cap:mcp-tool-count -->-tool local stdio MCP server (or slim <!-- pw-cap:mcp-agent-tool-count -->3<!-- /pw-cap:mcp-agent-tool-count -->-tool `--profile agent`) or install editor/Git hooks in one command:

```bash
npx prodweld mcp
npx prodweld mcp --profile agent
npx prodweld init-hooks --ide <claude|cursor|windsurf|git> --write
```

## Offline Benchmark Scorecard Check

Verify the published scorecard schema, SPDX allowlist, byte budget, and bundled manifest SHA-256 digest offline (**0 fixtures executed**; run `npm run bench:external` in the source repo to replay fixtures):

```bash
npx prodweld bench:verify
```

The public suite covers `<!-- pw-cap:ext-bench-total -->331<!-- /pw-cap:ext-bench-total -->` synthetic unit regression fixture pairs (`<!-- pw-cap:ext-bench-dev -->230<!-- /pw-cap:ext-bench-dev -->` dev / `<!-- pw-cap:ext-bench-blind -->101<!-- /pw-cap:ext-bench-blind -->` blind — not wild repositories). In the per-auditor matrix, <!-- pw-cap:weldbench-gate-summary -->all `38/38` auditors meet `minSampleGate >= 5`<!-- /pw-cap:weldbench-gate-summary -->. Separately, the `<!-- pw-cap:corpus-v2-total -->120<!-- /pw-cap:corpus-v2-total -->`-repo list is strictly an SPDX-allowlisted OSS catalog queued for labeling (not a scored blind benchmark). Synthetic fixture scores are not a guarantee of zero false positives on arbitrary repositories. Use `npx prodweld suppress` to record reviewed exceptions with expiration dates, or open an issue to report wild false positives.

## Live URL & Static Build Verification

When auditing a live URL or static build directory (`check:release --url ...` or `--dir ...`), ProdWeld lazily loads browser automation and falls back to system Chrome/Edge if bundled Chromium is absent:

```bash
npx prodweld check:release --repo . --url https://your-app.example.com --out out/audit
npx prodweld check:release --url https://your-app.example.com --passive-only --out out/audit
```

Use `--passive-only` for non-intrusive, read-only URL checks (skips active probes, fuzzing, BOLA checks, and synthetic DOM clicks).

## How ProdWeld Rules Compound (Differential Blind-Spot Hunting)

ProdWeld runs locally at **$0 AI runtime cost** with zero source-code upload. Instead of bolting an LLM onto every scan, we grow the rule engine through offline **differential blind-spot hunting**:

1. Run ProdWeld's deterministic baseline first and subtract everything it already catches.
2. Hunt only the bugs ProdWeld missed on real repositories and founder audits.
3. Verify each miss with a real fix and compile the pattern into a permanent `$0`-runtime deterministic MIT rule and regression test.

If `npx prodweld check:fast .` misses a real bug or flags a false alarm on your app, report it in an issue—verified misses and false positives feed straight back into the deterministic engine.

## License, Free Founder Audits & Documentation

- **MIT Open-Source CLI:** <!-- pw-cap:cli-open-core-line -->All 38 CLI auditors (`25` repo + `13` URL, `314` bug classes), `36` deterministic codemods + `6` multi-file patch recipes, and the 18-tool local stdio MCP server (plus slim 3-tool `--profile agent`)<!-- /pw-cap:cli-open-core-line --> are free & MIT-licensed (`npx prodweld`). Full CLI docs and source: [https://github.com/onizzaf/prodweld-cli](https://github.com/onizzaf/prodweld-cli).
- **Optional Done-For-You Sprint:** Fixed-price `$499` Hardening Sprint (by request, signed 1-page SOW first) at [https://prodweld.com](https://prodweld.com).
- **5 Free Founder Audits:** Launching an AI-built public repo? Open a [Free Founder Audit issue](https://github.com/onizzaf/prodweld-cli/issues/new?template=free-founder-audit.yml) for a read-only scrubbed scorecard + top 3 fixes.
