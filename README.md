# ProdWeld CLI & Local MCP Server (`prodweld`)

**Open-core, anti-false-green pre-deploy security, reliability, and compound exploit-chain auditing for modern web and AI-built applications.**

- **Engine:** `38` deterministic auditors (`25` repo + `13` URL) covering `276` bug classes
- **Auto-Fix & MCP:** `36` deterministic codemods, `6` multi-file chain-breaker recipes, and an **18-tool local stdio MCP server** (plus slim `3`-tool `--profile agent`)
- **License:** **MIT** for the full local CLI, core auditors, and local MCP server

---

## 30-Second Quickstart (Zero Browser Binaries Required)

`typescript` is a runtime dependency powering JS/TS/JSX AST analysis, with zero browser download required for static repository checks.

```bash
# Fast static pre-commit / local security sweep (stdout-only unless --out is passed)
npx prodweld check:fast .

# Pre-push sweep writing SARIF 2.1.0 & PR comment artifacts to out/audit
npx prodweld check:push . --base-ref origin/main --pr-comment --sarif --out out/audit

# Full release sweep including live URL / static build checks (lazily loads browser automation only when needed)
npx prodweld check:release --repo . --url https://your-app.example.com --out out/audit
```

---

## 18-Tool Local MCP Server Configuration

Connect ProdWeld directly to Claude Code, Cursor, Windsurf, or any stdio MCP client so AI agents run pre-ship security checks before committing:

```json
{
  "mcpServers": {
    "prodweld": {
      "command": "npx",
      "args": ["-y", "prodweld", "mcp"]
    }
  }
}
```

Or generate editor / Git pre-commit hooks automatically:

```bash
npx prodweld init-hooks --ide <claude|cursor|windsurf|git> --write
```

---

## Offline `WeldBench v2` Scorecard Check

Published synthetic unit regression metrics on [prodweld.com](https://prodweld.com) include two-sided **95% Wilson confidence intervals**, SPDX-allowlisted manifests, and offline schema/digest verification:

- **Synthetic unit regression suite (`WeldBench`):** `132` synthetic unit regression fixture pairs (`91` dev / `41` blind — **not** wild repositories) — **100.0% TPR** (95% CI `97.2%–100.0%`), **0.0% FPR** (95% CI `0.0%–2.8%`), **Youden J 1.00**. In the per-auditor matrix, `9/38` auditors currently meet `minSampleGate >= 5` while `29/38` report `N/A`. This is a deterministic unit regression suite, **not** an external wild-repo accuracy guarantee.
- **OSS catalog queued for labeling (`WeldCorpus v2` manifest):** `120` SPDX-allowlisted OSS repos queued for labeling — tracked strictly as an unlabeled catalog, **not** a scored blind benchmark.

Verify scorecard schema, SPDX allowlist, byte budget, and bundled manifest SHA-256 digest offline (**0 fixtures executed**; full fixture replay runs via `npm run bench:external` in the upstream monorepo):

```bash
npx prodweld bench:verify
```

---

## Open-Core Boundary (MIT vs. Hosted)

| Capability | License / Tier |
| :--- | :--- |
| Full `prodweld` CLI (`38` auditors, `276` bug classes, SARIF 2.1.0, CycloneDX SBOM, compound exploit chains) | **Free & MIT** (`npx prodweld`) |
| 18-tool local stdio MCP server (plus `3`-tool `--profile agent`) + pre-ship hooks + `WeldBench v2` offline scorecard schema/digest check | **Free & MIT** (`npx prodweld mcp`) |
| Hosted Cloud Console, GitHub App automated PR loops, continuous Drift Watch & done-for-you hardening sprints | **Proprietary / Paid** ([prodweld.com](https://prodweld.com)) |

---

## 5 Free Founder Audits (Wave J.0)

Launching a public AI-built web app (Next.js, Supabase, Firebase, Stripe, Hono, FastAPI)? Claim one of **5 free static read-only founder audits** — you receive a `WeldShield`-scrubbed scorecard and your top 3 highest-leverage fixes:

- **Public GitHub Issue Form:** [Request a Free Founder Audit](https://github.com/onizzaf/prodweld-cli/issues/new?template=free-founder-audit.yml)
- **Private / URL-Only Snapshot:** [https://prodweld.com/#request](https://prodweld.com/#request)

---

## License

MIT License — see [LICENSE](./LICENSE).
