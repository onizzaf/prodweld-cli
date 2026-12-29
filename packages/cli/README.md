# ProdWeld CLI (`prodweld`)

Anti-false-green pre-deploy security, reliability, and Forge Fusion compound exploit-chain verification for modern web and AI-built applications.

## Quick Start (Zero Browser Binaries Required)

```bash
npx prodweld check:fast .
npx prodweld check:push . --base-ref origin/main --pr-comment --sarif
```

## Local MCP Server & AI-Agent Pre-Ship Hooks

Run the MIT-licensed 17-tool stdio `WeldMCP` server or install editor/Git hooks in one command:

```bash
npx prodweld mcp
npx prodweld init-hooks --ide <claude|cursor|windsurf|antigravity|git> --write
```

## Offline Benchmark Verification

Verify the published `WeldBench` public scorecard schema, SPDX allowlist, byte budget, and manifest digest offline:

```bash
npx prodweld bench:verify
```

## Live URL & Static Build Verification

When auditing a live URL or static build directory (`check:release --url ...` or `--dir ...`), ProdWeld lazily loads browser automation and falls back to system Chrome/Edge if bundled Chromium is absent:

```bash
npx prodweld check:release --repo . --url https://your-app.example.com --out out/audit
```

## Open-Core Boundary, Free Founder Audits & Documentation

- **MIT Open-Core:** All 53 CLI auditors (`40` repo + `13` URL, `268` bug classes), `34` deterministic codemods + `6` multi-file patch recipes, and the 17-tool local stdio `WeldMCP` server are free & MIT-licensed (`npx prodweld`). Source: [https://github.com/onizzaf/prodweld-cli](https://github.com/onizzaf/prodweld-cli).
- **Proprietary Hosted & Services:** Hosted Cloud Console, GitHub App PR loops, continuous Drift Watch, and done-for-you hardening sprints remain proprietary at [https://prodweld.com](https://prodweld.com).
- **5 Free Founder Audits:** Launching an AI-built public repo? Open a [Free Founder Audit issue](https://github.com/onizzaf/prodweld-cli/issues/new?template=free-founder-audit.yml) for a read-only scrubbed scorecard + top 3 fixes. See `USER_GUIDE.md` bundled in `dist/` for full CLI documentation.
