# ProdWeld CLI & Local MCP Server (`prodweld`)

**Open-core, anti-false-green pre-deploy security, reliability, and compound exploit-chain auditing for modern web and AI-built applications.**

- **Engine:** `53` deterministic auditors (`40` repo + `13` URL) covering `268` bug classes
- **Auto-Fix & MCP:** `34` deterministic codemods, `6` multi-file `WeldPatch v2` chain-breaker recipes, and a **17-tool local stdio MCP server**
- **License:** **MIT** for the full local CLI, core auditors, and local MCP server

---

## 30-Second Quickstart (Zero Browser Binaries Required)

```bash
# Fast static pre-commit / local security sweep (secrets, RLS, auth, webhooks, XSS, CI, supply chain)
npx prodweld check:fast .

# Pre-push sweep (adds lockfile hygiene, dependency checks, SARIF 2.1.0 & PR comment output)
npx prodweld check:push . --base-ref origin/main --pr-comment --sarif

# Full release sweep including live URL / static build checks (lazily loads browser automation only when needed)
npx prodweld check:release --repo . --url https://your-app.example.com --out out/audit
```

---

## 17-Tool Local MCP Server Configuration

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

## Offline `WeldBench v2` Verification

Every published benchmark metric on [prodweld.com](https://prodweld.com) ships with two-sided **95% Wilson confidence intervals**, SPDX-allowlisted manifests, and offline SHA-256 verification:

- **`WeldBench External v2`:** `100` matched pairs (`70` dev-tune / `30` held-out blind) — **100.0% TPR** (95% CI `96.3%–100.0%`), **0.0% FPR** (95% CI `0.0%–3.7%`), **Youden J 1.00**, `0` skipped repos
- **`WeldCorpus v2`:** `120` SPDX-allowlisted OSS repos (`80` dev-tune / `40` blind holdout)

Verify the published benchmark scorecard and manifest digest offline:

```bash
npx prodweld bench:verify
```

---

## Open-Core Boundary (MIT vs. Hosted)

| Capability | License / Tier |
| :--- | :--- |
| Full `prodweld` CLI (`53` auditors, `268` bug classes, SARIF 2.1.0, CycloneDX SBOM, Forge Fusion v4 chains) | **Free & MIT** (`npx prodweld`) |
| 17-tool local stdio `WeldMCP` server + pre-ship hooks + `WeldBench v2` offline verifier | **Free & MIT** (`npx prodweld mcp`) |
| Hosted Cloud Console, GitHub App automated PR loops, continuous Drift Watch & done-for-you hardening sprints | **Proprietary / Paid** ([prodweld.com](https://prodweld.com)) |

---

## 5 Free Founder Audits (Wave J.0)

Launching a public AI-built web app (Next.js, Supabase, Firebase, Stripe, Hono, FastAPI)? Claim one of **5 free static read-only founder audits** — you receive a `WeldShield`-scrubbed scorecard and your top 3 highest-leverage fixes:

- **Public GitHub Issue Form:** [Request a Free Founder Audit](https://github.com/onizzaf/prodweld-cli/issues/new?template=free-founder-audit.yml)
- **Private / URL-Only Snapshot:** [https://prodweld.com/#request](https://prodweld.com/#request)

---

## License

MIT License — see [LICENSE](./LICENSE).
