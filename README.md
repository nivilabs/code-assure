# code-assure

**Proof-gated security and architecture assurance for AI-built apps.** Open source (Apache-2.0).

> **Early preview (pre-1.0).** code-assure is under active development and hasn't yet been validated on a wide range of real applications. Rules, scores and the report schema may still change between minor versions, and a clean report is not a guarantee that an app is secure. Pin a release tag, treat results as input to your own review, and please [report false positives and misses](https://github.com/nivilabs/code-assure/issues).

Software written by LLMs and coding agents fails in recognisable ways: secrets in the bundle, open database rules, auth checked only in the UI, logic copy-pasted fifteen times. code-assure scans a repository for those failure classes and gives you:

* a **grade and score** you can explain to a board ([how scores work](docs/SCORING.md)),
* findings **grouped by root cause**, so one fix closes many,
* for every finding: evidence (secrets redacted), impact, fix, a **prompt for your coding agent**, and a regression test,
* governance gaps, a 30/60/90-day roadmap, and a compliance mapping (OWASP, SOC 2, ISO 27001, PCI DSS, OWASP LLM),
* hosting posture: Cloudflare/Terraform IAM, deploy tokens, security headers,
* a **Cloud** score from your own GCP, AWS or Azure CLI exports (admin identities, role trust, public storage, open ports, long-lived keys, audit logs; [how to export](docs/CLOUD_POSTURE.md)),
* an **Agentic AI** score for products that contain AI agents (tool privileges, human approval, prompt-injection exposure, sandboxing, MCP server trust, budgets, audit trail),
* a **Payments** score for products that take money (webhook signatures and replays, server-side amounts, idempotency, money types, card data and an estimated PCI DSS scope),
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

The plugin also starts the MCP server (below; install the scanner first so `code-assure-mcp` is on your PATH) and adds two **subagents**, each limited to its own tools:

| Subagent | Can | Can't | Stops for you |
|---|---|---|---|
| `code-assure-ticketer` | read the repo, assess, plan and create issues | edit files, run commands, touch code or PRs | returns the dry-run plan; creates issues only for a `plan_id` you approved |
| `code-assure-fixer` | assess, edit code, run your tests, commit, prepare / verify / open a draft PR | create issues; push, merge, use `gh`, rewrite history | returns the verify result; opens the draft PR only after you approve |

Ask in plain words, e.g. *"use the code-assure fixer on CA-S4-d21ef98a"*. The Fixer needs Bash for tests and commits, so the plugin's hook (`code-assure-guard`, installed with the scanner) blocks `git push`, `merge`, `rebase`, `remote`, `config`, `reset --hard`, `--no-verify`, `--amend` and `gh` **for the code-assure subagents only**; your own commands and other agents are untouched.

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
| `assess_posture` | an owner-made export: a Cloudflare token policy, or GCP / AWS / Azure CLI JSON | nothing |
| `portfolio` | compare several apps | nothing |
| `render_report` | save Markdown, JSON or SARIF | only `.code-assure/` in the assessed repo, which git ignores |
| `plan_tickets` | dry run: the exact GitHub issues (titles and bodies) it would create, update, reopen or close | nothing |
| `create_tickets` | files the issues of a plan you approved, and writes each issue number onto its findings | GitHub issues in a **private** repo |
| `prepare_fix` | one finding: re-scans a clean checkout, confirms it, creates the local branch `assure/fix-<id>` | a local branch |
| `verify_fix` | the gate on the committed fix: finding gone, nothing new or worse, a test for code changes, guardrail files untouched | nothing |
| `open_pr` | after the gate passed and you agreed: pushes that exact commit to `assure/fix-<id>` and opens a **draft** PR | one branch and a draft PR in a **private** repo |

`online` lookups (OSV.dev, registries) happen only when the agent passes `online: true`, which the skills tell it to ask you about first. Evidence quoted from the scanned repo is marked as untrusted data. **No tool merges, approves, force-pushes or touches the default branch.** code-assure never runs the repository's code: the agent runs your tests in its own shell (with your approval) and CI runs them on the draft PR.

### Tickets: findings as GitHub issues

```
code-assure tickets report.json --repo owner/name          # dry run: prints the issues, writes nothing
code-assure tickets report.json --repo owner/name --apply  # files them, then records issue numbers in report.json
```

* **Dry run first.** Without `--apply` (or before `create_tickets`) nothing is written; a plan is single-use and expires after an hour.
* **Private repositories only.** An issue in a public repo would publish a vulnerability map; use private security advisories there.
* **Narrow token.** Set `GITHUB_TOKEN` to a fine-grained token for that one repository with *Issues: read and write* (and *Pull requests: read and write* for the Fixer; its branch push uses your own git credentials). Tokens with admin or delete scopes are refused. The token is never logged or returned.
* **One issue per root cause** (or `--group-by finding`), medium and up by default, each listing its findings' `CA-…` IDs. Re-runs update the same issue, close it when its findings are gone and reopen it if they return. At most 20 new issues per run.
* **Audit trail.** Each finding gets a `ticket` (`repo`, `number`, `url`): the Markdown report says "Tracked in owner/name#12", the viewer shows an **Issue #12** pill, and a re-scan with `--previous` keeps the links.
* **Kill switch.** `.assure/agent.yml` in the repo: `tickets: false` turns it off; `max_issues: 5` lowers the cap (it can't raise it).
* Scanned text in issues is fenced and @mentions are defused, so a file can't ping people or forge the tool's markers.

## GitHub Action

```yaml
on: pull_request                       # never pull_request_target
permissions: { contents: read, security-events: write, pull-requests: write }
steps:
  - uses: actions/checkout@<sha>        # pin to a commit SHA
  - uses: nivilabs/code-assure/action@v0.3.1
    with: { fail-on: high }             # comment: auto (default) | full | summary | off
  - uses: github/codeql-action/upload-sarif@<sha>
    if: always()
    with: { sarif_file: code-assure.sarif }
```

On a pull request the Action also scans the PR's **base commit** (read-only, in a separate worktree) and posts **one comment**, updated on every push:

> **Security posture: B → C** (78/100) · 2 new · 1 fixed · 0 worse

* **Private repos:** the comment lists the new and worsened findings (severity, `CA-…` ID, title, file:line).
* **Public repos:** the summary line only, because anyone can read a PR comment. Details stay in *Security → Code scanning*, which GitHub shows only to people with write access. `comment: full` overrides this; think before you use it.
* **Fork PRs** get a read-only token, so the comment is skipped with a warning. The check itself doesn't fail on that, and the job summary carries the full report.
* Without `pull-requests: write` the comment step only warns. `comment: off` turns it off. The output `base-grade` gives the base commit's grade.

## Repository

| Path | What |
|---|---|
| `scanner/` | Python engine and CLI, stdlib only ([architecture](docs/ARCHITECTURE.md), [taxonomy](docs/TAXONOMY.md)) |
| `app/` | Flutter report viewer for web, Android and iOS; [self-host it](SELF_HOSTING.md) or embed it with `CodeAssureConfig` |
| `skills/`, `.claude-plugin/` | Agent skills and plugin manifest |
| `scanner/code_assure/mcp_server.py` | MCP server (`code-assure-mcp`): assessment tools, plus the gated ticket tools |
| `scanner/code_assure/tickets.py` | Ticketer: report → GitHub issues, dry run first, private repos only |
| `agents/` | Claude Code subagents: `code-assure-ticketer`, `code-assure-fixer` |
| `hooks/hooks.json`, `scanner/code_assure/guard.py` | PreToolUse guard for the subagents' Bash calls |
| `scanner/code_assure/fixes.py` | Fixer: one finding → `assure/fix-<id>` → verify gate → draft PR; never merges |
| `action/` | GitHub Action |
| `hosting/` | Static-host configs with security headers |
| `reports/` | code-assure's own self-audit, published every release |

## Our own grade

We run code-assure on itself and publish the result in [`reports/self-audit.md`](reports/self-audit.md). A proven Critical or High in our code is fixed before release.

## Licence and names

Code: [Apache-2.0](LICENSE). The names and logos "Code-Assure", "Nivi Assure" and "Nivi Labs" are trademarks: self-hosted copies use their own name ([TRADEMARKS.md](TRADEMARKS.md)). The official hosted instance, with features beyond this repo, is https://assure.nivilabs.ai.

[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Roadmap](ROADMAP.md) · [Code of conduct](CODE_OF_CONDUCT.md)
