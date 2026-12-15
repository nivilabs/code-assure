# code-assure: assurance report — grade A (100/100)

Assessed 2026-12-15T23:06:16+00:00 · commit `2c97e5c` · engine code-assure 0.2.0 (layers: L1) · stack: Flutter, Python, Firebase, Cloudflare Workers

## Executive brief

**Verdict:** Ready, with the hygiene items below on the roadmap.

Findings: 0 critical · 0 high · 0 medium · 1 low (only PROVEN findings may be Critical/High).

**What drives the grade**


**Path to grade B:** about 0.0 engineer-days (0 fixes).

## Root causes (CTO view)

### A3 — Logic duplicated instead of centralised
Validation and error handling are re-implemented per file, so a fix lands in some places and not others.  
1 finding(s), 0 proven, worst low, ~0.5 days. Findings: NA-S6-d07960b8

## 30 / 60 / 90-day roadmap

**30 days**

**60 days**

**90 days**
- NA-S6-d07960b8 — Raw HTML rendering in agentic.py (~0.5d)

## Governance gaps

| ID | Control | Status | Evidence |
|---|---|---|---|
| G1 | Threat model / data-flow inventory | present | Mentioned in docs/SCORING.md |
| G2 | SBOM (software bill of materials) | present | Found: .github/workflows/release.yml |
| G2b | AI provenance (which changes were agent-written) | present | 7 of the last 17 commits carry an AI Co-Authored-By trailer. |
| G3 | Secrets held in a secret manager | present | Secret-manager / CI-secret usage in scanner/code_assure/gaps.py |
| G4 | Human review gate for sensitive paths (CODEOWNERS) | present | .github/CODEOWNERS |
| G5 | Incident response / security contact | present | SECURITY.md |
| A7 | Security observability (audit log of sensitive actions) | present | Audit logging referenced in app/lib/widgets/score_help.dart |
| A8 | Security behaviour covered by tests | present | 7 test file(s), 1 touching auth/permissions/tenancy. |

## What's working well

- Agent prevention rules exist (CLAUDE.md) and include security/mandatory rules.
- Stripe webhook signatures are verified somewhere in the codebase.
- Server-side Firebase ID-token verification is in place.
- Dependabot is configured.

## Findings

### NA-S6-d07960b8 · LOW · HYPOTHESIS
**Raw HTML rendering in agentic.py** — `scanner/code_assure/agentic.py:57` · CWE-79 · A03:2021 · root cause A3

- Evidence: Line(s) 57. Reachability from user input not yet proven (L3).
- Impact: If any part of the value comes from a request, an attacker controls the query/command/markup.
- Fix: Render text, or sanitise with a vetted sanitizer (DOMPurify) at the sink.
- Regression test: Unit test with a hostile payload (e.g. `' OR 1=1 --`, `; id`, `<img onerror>`) asserting no effect.

Agent fix prompt:

```text
Review scanner/code_assure/agentic.py lines 57: Render text, or sanitise with a vetted sanitizer (DOMPurify) at the sink. Then add a test that passes a hostile value and asserts it is treated as data.
```

## Coverage and limits

- Not covered: Deployed behaviour: BaaS rules / RLS as actually deployed (L3 cross-tenant canary probes)
- Not covered: Client-side-only enforcement, S2 (L3 client-bypass calls)
- Not covered: Webhook replay/tamper and auth-flow tests (L3)
- Not covered: Business-logic hypotheses and architecture reconstruction (L2)
- Not covered: Secrets in served JS bundles and mobile binaries
- Not covered: Full git history secret scan (only .env-style files in history are checked)
- Not covered: GitHub branch protection, environment reviewers, runner registration and cache scopes (need read-only API access)
- Not covered: Live cloud IAM (needs an export or read-only API access)
- Not covered: Hosting-provider token policies, unless exported and passed with --posture (Cloudflare today)
- Not covered: Known vulnerabilities and registry checks for dependencies (run with --online)
