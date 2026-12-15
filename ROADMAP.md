# Roadmap

| Status | Item |
|---|---|
| ✅ v0.1 | L1 scanner (secrets, data rules, auth, AI-specific classes, governance gaps), hosting posture, portfolio, SARIF, web viewer, skills, GitHub Action |
| Next | MCP server with Assessor, Reporter, Ticketer (GitHub Issues, dry-run first) and Fixer (draft PRs only, deterministic verify gate, no merge tool) |
| ✅ v0.2 | CI/CD pipeline pack + Pipeline focus score: script injection, privileged triggers, write-all tokens, workflow_run artifacts, self-hosted runners on PRs, long-lived cloud keys, secrets in logs, `curl \| sh`, release provenance, dependency updates, signing material |
| Next | Pipeline checks that need the GitHub API: branch protection, environment reviewers, runner registration, cache scopes |
| ✅ v0.2 | Dependency audit tiers 1–2: inventory, look-alike names, install scripts, licences; `--online` OSV.dev vulnerabilities, registry checks, source scan of the riskiest |
| Later | Dependency audit tier 3 (`deps: deep`): source-scan every dependency, cached by package@version; Maven, Cargo, RubyGems; yarn/pnpm lockfiles |
| Next | Agentic-AI Assure Score: controls AG1–AG11 for products that run tool-using agents |
| Later | Cloud posture from exports: AWS, Azure, GCP IAM and policies |
| Later | Domain packs: payments & money handling, then healthcare, children & education, privacy |
| Later | L2 architecture reasoning (AI proposes, verifier decides) |

Suggestions welcome as issues.
