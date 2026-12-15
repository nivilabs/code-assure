# code-assure: assurance report — grade A (100/100)

Assessed 2026-12-15T19:40:38+00:00 · commit `11dfacc` · engine code-assure 0.1.0 (layers: L1) · stack: Flutter, Python, Firebase, Cloudflare Workers

## Executive brief

**Verdict:** Ready, with the hygiene items below on the roadmap.

Findings: 0 critical · 0 high · 0 medium · 0 low (only PROVEN findings may be Critical/High).

**What drives the grade**


**Path to grade B:** about 0.0 engineer-days (0 fixes).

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
| G2b | AI provenance (which changes were agent-written) | present | 1 of the last 1 commits carry an AI Co-Authored-By trailer. |
| G3 | Secrets held in a secret manager | present | Secret-manager / CI-secret usage in scanner/code_assure/gaps.py |
| G4 | Human review gate for sensitive paths (CODEOWNERS) | present | .github/CODEOWNERS |
| G5 | Incident response / security contact | present | SECURITY.md |
| A7 | Security observability (audit log of sensitive actions) | present | Audit logging referenced in app/lib/widgets/score_help.dart |
| A8 | Security behaviour covered by tests | present | 4 test file(s), 1 touching auth/permissions/tenancy. |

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
- Not covered: GitHub branch/environment protection and live cloud IAM (needs read-only API access)
- Not covered: Hosting-provider token policies, unless exported and passed with --posture (Cloudflare today)
