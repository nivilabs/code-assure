# Changelog

## v0.3.1 (2026-12-16)

### Added
- **Payments focus score in the ShopLite sample report** (fictional): a refund call without an idempotency key, order totals in a float column, and the PCI DSS SAQ A estimate. The score's explanation is shared by the engine and the demo generator (`payments.explanation()`).

### Changed
- **README:** an early-preview (pre-1.0) notice. Rules, scores and the schema may still change between minor versions; pin a tag.

## v0.3.0 (2026-12-16)

### Changed
- **Markdown reports** now list the applicable focus scores (Pipeline, Supply chain, Agentic AI, Payments, Cloud).
- **Shallow clones no longer lose points for AI provenance.** In a depth-1 checkout (the Action's default) commit trailers can't be seen, so G2b is left unassessed and listed under "not covered" instead of being reported missing.
- **Viewer on Flutter 3.50** (Dart 3.14). It now needs Flutter 3.47 or later: Material comes from `package:material_ui` (Flutter deprecated `package:flutter/material.dart` in 3.47), `google_fonts` is 9.x and `file_picker` 13.x (static `FilePicker.pickFile()` / `pickFiles()`, data read with `readAsBytes()`). The iOS deployment target is now 14.0. Apps that embed the viewer move their own Material imports the same way.
- **Finding IDs are now `CA-<class>-<hash>`** (were `NA-…`, from the project's earlier name). The hash is unchanged, so a finding keeps its identity: re-test (`code-assure diff`) treats `NA-S1-1234abcd` and `CA-S1-1234abcd` as the same finding. In GitHub code scanning, SARIF alerts from older scans close once and reopen under the new id.

### Added
- **Cloud posture from exports** (**Cloud** focus score): pass GCP, AWS or Azure CLI JSON with `--posture` (repeatable; the Action's `posture` input now takes one path per line). Each file is recognised from its shape; nothing calls a cloud API. Rules: service identities with project/subscription/account admin, AWS roles anyone or any GitHub repository can assume, public buckets and resource policies, admin and database ports open to the internet, long-lived keys and client secrets, storage that permits public access or weak TLS, and missing audit logs (new **A7** root cause). Supported commands are listed in [docs/CLOUD_POSTURE.md](docs/CLOUD_POSTURE.md). MCP `assess_posture` accepts `gcp`, `aws` and `azure`.
- **Payments pack** (class S7, **Payments** focus score): applies when the code imports a payment SDK (Stripe, PayPal, Razorpay, Paddle, Braintree, Adyen, Square, Lemon Squeezy, Mollie). New rules: webhook signatures for non-Stripe providers, webhook replay, amounts from the client, missing idempotency keys, paid status granted on the success redirect, raw card data in your code, payment secrets in browser-exposed env vars, money in floats, and an estimated PCI DSS SAQ type (info, for your QSA). `.prisma` files are now read.
- **PR comment from the GitHub Action:** on `pull_request` the Action scans the base commit too, and posts or updates one comment with grade before → after and new / fixed / worse findings (`code-assure pr-comment`). Private repos get the finding table; public repos get the summary only (details stay in code scanning); fork PRs warn instead of failing. New inputs `comment` and `github-token`, new output `base-grade`.
- **Subagents** in the Claude Code plugin, one per role (ADR-004 D3): `code-assure-ticketer` (read, assess, plan/create issues; no edits or commands) and `code-assure-fixer` (edit, test, commit, prepare/verify/open draft PR; no issues). Each stops and returns before its writing step until you approve. The plugin now starts the MCP server itself (`.mcp.json`).
- **`code-assure-guard`** hook: blocks push, merge, rebase, remote and config changes, `reset --hard`, `--no-verify`, `--amend` and `gh` in Bash calls made by code-assure subagents, and nothing else (it keys on the hook's `agent_type`).
- **Fixer** (MCP `prepare_fix` / `verify_fix` / `open_pr`): one finding at a time on a local `assure/fix-<id>` branch. The deterministic gate requires the finding to be gone on re-scan, no new or worse findings, a test file for code changes, a clean committed tree, and no edits to `.assure/agent.yml`, CODEOWNERS or `.gitleaksignore`. `open_pr` pushes exactly the verified commit to that branch (one refspec, no force) and opens a **draft** PR in a private repo, labelled `assure:sensitive` for workflows, infrastructure, auth, payments or migrations, and comments on the finding's issue. No tool merges or approves; code-assure never runs repository code (tests run in the agent's shell and in CI).
- **Ticketer** (`code-assure tickets`, MCP `plan_tickets` / `create_tickets`): files GitHub issues from a report, one per root cause (or per finding), each listing its `CA-…` IDs. Dry run first; private repos only; tokens with admin or delete scopes refused; at most 20 new issues per run; re-runs update, close and reopen the same issues instead of duplicating; `.assure/agent.yml` can switch it off. Scanned text is fenced and @mentions defused.
- **Issue links:** `findings[].ticket` (`repo`, `number`, `url`). The Markdown report shows "Tracked in", the viewer an **Issue #N** pill and a "Tracked in" card, and `scan --previous` carries links over to the re-scan.
- **Categories:** each finding has a `category` (Trust, Access, Secrets, Supply chain, Pipeline, AI agents, Business logic, Resilience, Governance) for filtering.
- **Code context:** `location.context` holds up to 5 lines either side of a finding. Lines are scrubbed of anything credential-shaped, and secret findings carry none.
- **Viewer:**
  - A top bar on every screen: product, report and security posture, a **Samples** menu, a light/dark switch, and About.
  - Category filter chips on the Findings tab.
  - Previous/next on the finding detail, with arrow keys too, following the list you came from.
  - Code context with the flagged line highlighted.
  - Selectable text everywhere.
  - Light theme.
  - A "What this site is" panel that states plainly what the scanner does and doesn't do (it reads files only; it is not a penetration test).
  - Clearer home actions: **Open a report** and **Compare apps**.
- **MCP server** (`code-assure-mcp`, stdio, stdlib only): read-only tools `assess_repo`, `list_findings`, `explain_finding`, `explain_score`, `assess_posture`, `portfolio`, and `render_report`, which writes only into the assessed repo's self-ignoring `.code-assure/` folder. Results mark quoted evidence as untrusted data; unknown arguments are rejected; tool calls are logged to stderr.

## v0.2.0 (2026-12-15)

### Added
- **CI/CD pipeline pack** (`scanner/code_assure/pipeline.py`): script injection from event text into `run:` (High when the trigger runs with secrets), `permissions: write-all`, `workflow_run` jobs consuming artifacts, self-hosted runners reachable from PRs, long-lived cloud keys instead of OIDC, secrets echoed to logs, `curl | sh` in workflows and Dockerfiles, releases without provenance, no Dependabot/Renovate, committed signing keys and keystore passwords.
- **Focus scores** (`subscores[]` in the report, "Focus scores" card in the app): **Pipeline** and **Supply chain**.
- **Dependency audit** (`deps.py`), tiers 1–2: inventory from npm/PyPI/Poetry/uv/pub/Go lockfiles and manifests, GitHub Actions and Docker base images; offline checks for look-alike names (typosquat/slopsquat, npm scopes), install scripts and copyleft/source-available licences. With `--online`: known vulnerabilities from OSV.dev (LIKELY: installed, reachability unproven; the fix names the lowest version that fixes every advisory), names missing from the public registry (dependency confusion), and an in-memory source scan of the riskiest packages (install-script red flags, obfuscated eval, embedded secrets). Downloads only from the official registries. Summary in `coverage.dependencies`; the action gains an `online` input.

- **Agentic-AI Assure Score** (`agentic.py`): controls AG1–AG11 for repositories that contain agents (LLM SDK + tools, or MCP configs): shell/SQL tools, consequential tools without approval, the untrusted-input + private-data + outbound "lethal trifecta", unsandboxed code execution and eval of model output, unpinned or plain-HTTP MCP servers and literal secrets in MCP config, unfiltered vector search in multi-tenant apps, unbounded delegation and agent loops, missing tool-call audit trail, model output rendered as HTML or put into SQL, credentials in prompts. Mapped to the OWASP Top 10 for LLM Applications 2025; new root cause **AG**; shown as the **Agentic AI** focus score.

### Fixed
- Dockerfile variants (`Dockerfile.prod`, `app.dockerfile`) and `key.properties` are read as text.

## v0.1.0 (2026-12-15)

First public release: L1 scanner, hosting posture, portfolio, SARIF, web viewer, skills and plugin, GitHub Action, self-hosting configs.
