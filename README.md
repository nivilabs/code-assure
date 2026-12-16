# code-assure

**Proof-gated security and architecture assurance for AI-built apps.** Open source (Apache-2.0).

Software written by LLMs and coding agents fails in recognisable ways: secrets in the bundle, open database rules, auth checked only in the UI, logic copy-pasted fifteen times. code-assure scans a repository for those failure classes and gives you:

* a **grade and score** you can explain to a board ([how scores work](docs/SCORING.md)),
* findings **grouped by root cause**, so one fix closes many,
* for every finding: evidence (secrets redacted), impact, fix, a **prompt for your coding agent**, and a regression test,
* governance gaps, a 30/60/90-day roadmap, and a compliance mapping (OWASP, SOC 2, ISO 27001, PCI DSS, OWASP LLM),
* hosting posture: Cloudflare/Terraform IAM, deploy tokens, security headers,
* an **Agentic AI** score for products that contain AI agents (tool privileges, human approval, prompt-injection exposure, sandboxing, MCP server trust, budgets, audit trail),
* CI/CD pipeline strength, and a **dependency audit** (look-alike names, install scripts, licences; with `--online`, known vulnerabilities from OSV.dev and a source scan of the riskiest packages).

## The rule we never break

An analyzer or an AI agent may only *propose* a vulnerability. A finding is **Critical or High only when the deterministic verifier holds proof.** Everything else is capped and labelled LIKELY or HYPOTHESIS. One false critical costs more trust than ten missed lows.

## Quick start

```bash
pip install "git+https://github.com/nivilabs/code-assure#subdirectory=scanner"   # stdlib only, no dependencies
code-assure scan path/to/repo -o report.json --md report.md --sarif report.sarif
code-assure scan path/to/repo --online -o report.json                           # + OSV.dev and registry checks
code-assure portfolio reports/*.json --md portfolio.md                          # several apps
```

`--online` sends **package names and versions** to OSV.dev and the public registries, never your code. Without it nothing leaves your machine.

Open `report.json` in the web viewer (https://assure.nivilabs.ai or your own copy): it's read in your browser and never uploaded. **A report is a vulnerability map: don't commit it or post it publicly.**

## Use it from your coding agent

This repo is a Claude Code plugin with three skills: **self-assessment**, **fix findings as reviewable PRs** (one finding, one branch, one test, re-scan, draft PR; never merged by the agent), and **compliance mapping**.

```
/plugin marketplace add nivilabs/code-assure
/plugin install code-assure@nivilabs
```

The `skills/` folders are plain `SKILL.md` files that other agents that read Agent Skills can use too.

### MCP server

Any MCP client (Claude Code, Claude Desktop, Cursor, VS Code…) can call the engine as tools. Install the scanner (see Quick start), then:

```
claude mcp add code-assure -- code-assure-mcp
```

Other clients: run `code-assure-mcp` over stdio, e.g. `{"mcpServers": {"code-assure": {"command": "code-assure-mcp"}}}`.

| Tool | What it does | Writes |
|---|---|---|
| `assess_repo` | grade, focus scores, root causes, top findings; returns a `report_id` | nothing |
| `list_findings` / `explain_finding` | filter findings; one finding with evidence, fix, agent prompt and regression test | nothing |
| `explain_score` | the grade's drivers, formula, caps and path to B | nothing |
| `assess_posture` | a hosting token policy from an owner-made export (Cloudflare) | nothing |
| `portfolio` | compare several apps | nothing |
| `render_report` | save Markdown, JSON or SARIF | only `.code-assure/` in the assessed repo, which git ignores |

These tools never touch GitHub. `online` lookups (OSV.dev, registries) happen only when the agent passes `online: true`, which the skills tell it to ask you about first. Evidence quoted from the scanned repo is marked as untrusted data. Ticket and fix tools arrive separately, with dry runs, caps and no merge tool.

## GitHub Action

```yaml
permissions: { contents: read, security-events: write }
steps:
  - uses: actions/checkout@<sha>        # pin to a commit SHA
  - uses: nivilabs/code-assure/action@v0.2.0
    with: { fail-on: high }
  - uses: github/codeql-action/upload-sarif@<sha>
    with: { sarif_file: code-assure.sarif }
```

## Repository

| Path | What |
|---|---|
| `scanner/` | Python engine and CLI, stdlib only ([architecture](docs/ARCHITECTURE.md), [taxonomy](docs/TAXONOMY.md)) |
| `app/` | Flutter report viewer for web, Android and iOS; [self-host it](SELF_HOSTING.md) or embed it with `CodeAssureConfig` |
| `skills/`, `.claude-plugin/` | Agent skills and plugin manifest |
| `scanner/code_assure/mcp_server.py` | MCP server (`code-assure-mcp`), read-only tools |
| `action/` | GitHub Action |
| `hosting/` | Static-host configs with security headers |
| `reports/` | code-assure's own self-audit, published every release |

## Our own grade

We run code-assure on itself and publish the result in [`reports/self-audit.md`](reports/self-audit.md). A proven Critical or High in our code is fixed before release.

## Licence and names

Code: [Apache-2.0](LICENSE). The names and logos "Code-Assure", "Nivi Assure" and "Nivi Labs" are trademarks: self-hosted copies use their own name ([TRADEMARKS.md](TRADEMARKS.md)). The official hosted instance, with features beyond this repo, is https://assure.nivilabs.ai.

[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Roadmap](ROADMAP.md) · [Code of conduct](CODE_OF_CONDUCT.md)
