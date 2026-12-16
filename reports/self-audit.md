# code-assure: assurance report — grade A (100/100)

Assessed 2026-12-16T19:39:27+00:00 · commit `4666e47` · engine code-assure 0.3.0 (layers: L1) · stack: Flutter, Python, Firebase, Cloudflare Workers

## Executive brief

**Verdict:** Ready, with the hygiene items below on the roadmap.

Findings: 0 critical · 0 high · 0 medium · 0 low (only PROVEN findings may be Critical/High).

**What drives the grade**


**Path to grade B:** about 0.0 engineer-days (0 fixes).

## Focus scores

Each explains part of the grade; its findings already count once in the main score.

| Area | Grade | Score | Findings | What it covers |
|---|---|---|---|---|
| Pipeline | A | 100/100 | 0 | How hard it is to get malicious code to production through CI/CD: injection, triggers, token scope, pinning, cloud keys, deploy gates, release provenance. |
| Supply chain | A | 100/100 | 0 | The code you depend on: known vulnerabilities, look-alike names, install scripts, pinning, licences, updates (offline: vulnerability lookup not run). |
| Agentic AI | A | 100/100 | 0 | How safely the product's AI agents are built (AG1-AG11): least-privilege tools, human approval, untrusted input, sandboxed code, MCP trust, memory isolation, delegation, budgets, audit trail, output handling, secrets. |

## Root causes (CTO view)

## 30 / 60 / 90-day roadmap

**30 days**

**60 days**

**90 days**

## Governance gaps

| ID | Control | Status | Evidence |
|---|---|---|---|
| G1 | Threat model / data-flow inventory | present | Mentioned in docs/SCORING.md |
| G2 | SBOM (software bill of materials) | present | Found: .github/workflows/release.yml |
| G2b | AI provenance (which changes were agent-written) | present | 26 of the last 47 commits carry an AI Co-Authored-By trailer. |
| G3 | Secrets held in a secret manager | present | Secret-manager / CI-secret usage in scanner/code_assure/gaps.py |
| G4 | Human review gate for sensitive paths (CODEOWNERS) | present | .github/CODEOWNERS |
| G5 | Incident response / security contact | present | SECURITY.md |
| A7 | Security observability (audit log of sensitive actions) | present | Audit logging referenced in app/lib/widgets/score_help.dart |
| A8 | Security behaviour covered by tests | present | 17 test file(s), 1 touching auth/permissions/tenancy. |

## What's working well

- Agent prevention rules exist (CLAUDE.md) and include security/mandatory rules.
- Stripe webhook signatures are verified somewhere in the codebase.
- Server-side Firebase ID-token verification is in place.
- Dependabot is configured.

## Findings

## Coverage and limits

- Not covered: Deployed behaviour: BaaS rules / RLS as actually deployed (L3 cross-tenant canary probes)
- Not covered: Client-side-only enforcement, S2 (L3 client-bypass calls)
- Not covered: Webhook replay/tamper and auth-flow tests (L3)
- Not covered: Business-logic hypotheses and architecture reconstruction (L2)
- Not covered: Secrets in served JS bundles and mobile binaries
- Not covered: Full git history secret scan (only .env-style files in history are checked)
- Not covered: GitHub branch protection, environment reviewers, runner registration and cache scopes (need read-only API access)
- Not covered: Live cloud IAM, network and logging, unless exported and passed with --posture (GCP, AWS, Azure: docs/CLOUD_POSTURE.md)
- Not covered: Hosting-provider token policies, unless exported and passed with --posture (Cloudflare today)
- Not covered: Known vulnerabilities and registry checks for dependencies (run with --online)
