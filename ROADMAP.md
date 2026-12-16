# Roadmap

| Status | Item |
|---|---|
| ✅ v0.1 | L1 scanner (secrets, data rules, auth, AI-specific classes, governance gaps), hosting posture, portfolio, SARIF, web viewer, skills, GitHub Action |
| ✅ v0.2 | CI/CD pipeline pack + Pipeline focus score: script injection, privileged triggers, write-all tokens, workflow_run artifacts, self-hosted runners on PRs, long-lived cloud keys, secrets in logs, `curl \| sh`, release provenance, dependency updates, signing material |
| Next | Pipeline checks that need the GitHub API: branch protection, environment reviewers, runner registration, cache scopes |
| ✅ v0.2 | Dependency audit tiers 1–2: inventory, look-alike names, install scripts, licences; `--online` OSV.dev vulnerabilities, registry checks, source scan of the riskiest |
| Later | Dependency audit tier 3 (`deps: deep`): source-scan every dependency, cached by package@version; Maven, Cargo, RubyGems; yarn/pnpm lockfiles |
| ✅ v0.2 | Agentic-AI Assure Score (L1): controls AG1–AG11, OWASP LLM Top 10 mapping |
| ✅ v0.3 | MCP server, read-only tools: assess, list/explain findings, explain score, posture, portfolio, save report |
| ✅ v0.3 | Ticketer: GitHub Issues from a report (CLI and MCP), dry-run first, private repos only, capped, deduplicated, issue numbers linked back into the report |
| ✅ v0.3 | Fixer: draft PRs only, deterministic verify gate, no merge tool |
| ✅ v0.3 | GitHub Action PR comment: grade delta vs the base commit, new findings (summary only on public repos) |
| Later | Agentic L3 probes: canary documents and messages through the real agent flow (paid service) |
| ✅ v0.3 | Cloud posture from exports (Cloud focus score): GCP, AWS, Azure IAM, role trust, storage, network, keys, audit logs |
| Later | Cloud posture with read-only API access (no manual export), effective permissions across policies |
| ✅ v0.3 | Payments & money pack (S7, Payments focus score, PCI scope estimate) |
| Later | Domain packs: healthcare, children & education, privacy |
| Later | L2 architecture reasoning (AI proposes, verifier decides) |

Suggestions welcome as issues.
