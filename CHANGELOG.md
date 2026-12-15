# Changelog

## Unreleased (v0.2.0)

### Added
- **CI/CD pipeline pack** (`scanner/code_assure/pipeline.py`): script injection from event text into `run:` (High when the trigger runs with secrets), `permissions: write-all`, `workflow_run` jobs consuming artifacts, self-hosted runners reachable from PRs, long-lived cloud keys instead of OIDC, secrets echoed to logs, `curl | sh` in workflows and Dockerfiles, releases without provenance, no Dependabot/Renovate, committed signing keys and keystore passwords.
- **Focus scores** (`subscores[]` in the report, "Focus scores" card in the app): **Pipeline** and **Supply chain**.
- **Dependency audit** (`deps.py`), tiers 1–2: inventory from npm/PyPI/Poetry/uv/pub/Go lockfiles and manifests, GitHub Actions and Docker base images; offline checks for look-alike names (typosquat/slopsquat, npm scopes), install scripts and copyleft/source-available licences. With `--online`: known vulnerabilities from OSV.dev (LIKELY: installed, reachability unproven; the fix names the lowest version that fixes every advisory), names missing from the public registry (dependency confusion), and an in-memory source scan of the riskiest packages (install-script red flags, obfuscated eval, embedded secrets). Downloads only from the official registries. Summary in `coverage.dependencies`; the action gains an `online` input.

### Fixed
- Dockerfile variants (`Dockerfile.prod`, `app.dockerfile`) and `key.properties` are read as text.

## v0.1.0 (2026-12-15)

First public release: L1 scanner, hosting posture, portfolio, SARIF, web viewer, skills and plugin, GitHub Action, self-hosting configs.
