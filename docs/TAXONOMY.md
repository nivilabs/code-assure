# Taxonomy: what code-assure looks for, and why AI-built code produces it

Every finding has a **class**. Classes say *what* is wrong and *why LLMs and coding agents tend to produce it*. That's what makes the rules specific to AI-built software rather than generic. Findings are grouped by **root cause** (mostly the A- and G-classes) because fixing one cause usually closes many findings.

## Proof levels (the rule we never break)

| Proof | Meaning | May be Critical/High? |
|---|---|---|
| **proven** | Deterministic evidence (a fact about the code or configuration) or a reproduced exploit | Yes |
| **likely** | Strong static evidence, not confirmed against the running system | No: capped at Medium, with `proposed_severity` kept |
| **hypothesis** | A labelled guess worth checking | No: capped at Medium |

Analyzers and AI agents may only *propose* a severity. `scanner/code_assure/verifier.py` is the only component that finalises it.

## Security flaw classes (S1–S10)

| # | Class | Typical concrete forms | Why LLM-coded apps produce it | How we detect and prove it |
|---|---|---|---|---|
| S1 | **Broken authorization / data access** (OWASP A01) | Supabase RLS off or `USING (true)`; Firestore rules with `allow read, write: if request.auth != null`; IDOR; inverted auth checks; `is_admin` stored in a document the user can write | The model makes the *happy path* work. A permissive rule "fixes" the permission-denied error the user pasted in, and nothing pushes back on it. | Pull the rules/policies (read-only access); run two-account, cross-tenant probes with the public anon key; prove by reading tenant B's synthetic canary record as tenant A |
| S2 | **Client-side-only enforcement** | Paywall, quota, role or feature flag checked only in the UI; price or plan sent from the client | "Hide the button" gets the UI working; the model rarely adds the matching server-side check unless asked | Call the API directly while skipping the UI; prove with a premium resource fetched by a free test account |
| S3 | **Secrets in client bundles / repos** | Service-role key in the JavaScript bundle; `VITE_`/`NEXT_PUBLIC_` prefixes on secrets; `.env` committed; keys in mobile apps | Prefix conventions that expose variables to the browser are easy to misapply, and the model copies whichever variable name works | Scan the served bundle and APK/IPA for secrets, classify each key's privilege, prove with a harmless call (e.g. checking the key's role), and never use it beyond that |
| S4 | **Environment and configuration drift** | Test payment keys in production; env-var name mismatches that silently fall back to a default; debug mode on; permissive CORS (`*` with credentials) | Code tolerates missing configuration by design ("graceful fallback"), so mistakes fail *open* and silently | Config diff between environments; fingerprint live endpoints (test-mode payment indicators, debug headers) |
| S5 | **Supply chain** | Hallucinated packages (slopsquatting); unpinned transitive dependencies; abandoned or vulnerable versions copied from old training data | Models suggest packages from memory, often stale, sometimes non-existent | Lockfile analysis, registry existence and age checks, typosquat distance, known-vulnerability scan, pin-coverage score |
| S6 | **Classic injection and input handling** | SQL/NoSQL injection, XSS via raw-HTML rendering, SSRF in "fetch this URL" or AI features, path traversal in uploads, unrestricted file types | Generated code favours brevity; validation is the first thing dropped | SAST with LLM-pattern rule packs, then dynamic confirmation in a sandbox |
| S7 | **Payments and business logic** | Webhook signature not verified; webhook replay; refund/entitlement races; coupon stacking; amounts trusted from the client | Payment flows get *built* but not *threat-modelled*; the model has never "seen" an attacker in the conversation | Targeted dynamic tests against the customer's test-mode payment setup (replay, tamper, race); prove with an entitlement granted without payment |
| S8 | **Auth and session** | Missing email verification; JWTs not verified server-side; long-lived tokens; magic links reusable or never expiring; no rate limit on OTP | Auth templates are glued together across providers; edge cases are skipped | Auth-flow test suite: token replay, expiry, verification bypass, brute-force rate checks |
| S9 | **Features that themselves use LLMs** (OWASP Top 10 for LLM Applications) | Prompt injection through user content; over-privileged tool calling; system-prompt or secret leakage; no output handling; no spend caps (denial-of-wallet) | AI-built apps very often *contain* AI features, built the same fast way | Prompt-injection corpus, tool-permission review, spend-cap test (bounded and authorised), leakage probes |
| S10 | **Abuse and availability** | No rate limiting; unbounded queries; enumeration; open sign-up spam | Not part of any feature request, so never built | Rate-limit and enumeration probes within agreed budgets |

## Architecture flaw classes (A1–A9): root causes

| # | Architecture flaw | What it looks like | Business consequence |
|---|---|---|---|
| A1 | **"The frontend is the backend"** | A BaaS client talks to the database directly; the only boundary is rules that nobody reviews | Every future feature can leak data; there's no place to put a policy |
| A2 | **No tenancy model** | Tenant isolation by convention (a `where org_id ==` filter in the client) rather than enforced by the platform; a single boolean `is_admin` | Cross-customer exposure, which kills enterprise sales and triggers breach notification |
| A3 | **Logic duplicated instead of centralised** | The same check or error handling copy-pasted across N files, each drifting slightly | Fixes land in 14 of 15 places; inconsistent behaviour is an attack surface |
| A4 | **Fail-open error handling** | `except: pass`, permissive defaults, fallbacks on missing configuration | Security controls silently disappear when configuration drifts |
| A5 | **Missing data invariants** | Fields that are "supposed to be" populated aren't; children without parents; no schema validation | Authorization or billing logic that relies on those fields silently grants access |
| A6 | **Unbounded cost architecture** | Uncapped calls to LLMs or paid APIs per user action | Denial-of-wallet; a single abusive user can produce a five-figure bill |
| A7 | **No security observability** | No audit log, no alerting on authorization failures, no record of admin actions | Breaches go undetected; can't answer "what was accessed?" for regulators |
| A8 | **Self-confirming tests** | Tests generated by the same model, in the same session, sharing its blind spots; heavy mocking | High coverage numbers with none of the security behaviour actually tested |
| A9 | **Agentic delivery with production authority** | Coding agents or CI holding production credentials; auto-deploy without a gate; autonomous fix loops; MCP servers with broad scopes | An agent can do in seconds what an insider attacker would do (the Replit-class incident) |

## Gaps (G1–G7): process, governance and evidence

| # | Gap | Why it matters to a CIO |
|---|---|---|
| G1 | No threat model or data-flow inventory | Can't answer "where does personal or payment data go?" |
| G2 | No SBOM (software bill of materials) or AI provenance record (which code was agent-written, by which model/tool, reviewed by whom) | Emerging procurement and regulatory asks; due-diligence blockers |
| G3 | No secrets management or rotation | A single leak stays valid forever |
| G4 | No human review gate for agent-authored changes to auth, payments or data rules | The riskiest diffs merge unreviewed |
| G5 | No incident response or breach-notification readiness | Legal exposure under GDPR, India's DPDP Act, CCPA and others |
| G6 | No compliance evidence (SOC 2, ISO 27001, PCI DSS if card data is touched) | Lost enterprise deals; failed vendor-security questionnaires |
| G7 | "Shadow AI apps": business units shipping internal tools from vibe-coding platforms with no inventory | The CIO doesn't know these apps exist, let alone their risk |

## Agentic AI (AG1–AG11)

Checked when a repository contains agents: an LLM SDK or agent framework with tool definitions, or MCP server configuration. They produce the **Agentic AI** focus score and count in the main grade like any other finding. L1 proves configuration facts (a tool *is* registered with shell access); whether an injected instruction actually steers the agent is a runtime question, so those findings are LIKELY or HYPOTHESIS.

| ID | Control | Example finding | OWASP LLM 2025 |
|---|---|---|---|
| AG1 | Least-privilege tools | a tool that runs shell commands or arbitrary SQL | LLM06 |
| AG2 | Human approval for consequential actions | the agent can send email, refund, delete or deploy with no confirmation | LLM06 |
| AG3 | Untrusted input → tool-using agent | one agent reads untrusted content, holds private data *and* can send data out | LLM01 |
| AG4 | Sandboxed code execution | model-written code runs in-process or with `allow_dangerous_code=True` | LLM05 |
| AG5 | MCP server trust | MCP servers started from unpinned packages, or over plain HTTP | LLM03 |
| AG6 | Memory and RAG isolation | vector search without a tenant filter in a multi-tenant app | LLM08 |
| AG7 | Inter-agent trust | unbounded delegation between agents | LLM06 |
| AG8 | Budgets | a hand-written agent loop with no step limit | LLM10 |
| AG9 | Agent audit trail | tool calls not logged or traced | LLM06 |
| AG10 | Output handling | model output rendered as HTML or interpolated into SQL | LLM05 |
| AG11 | Agent secrets | credentials in prompts, or literal secrets in MCP config | LLM02 |

## Payments & money (S7 pack)

Checked when the code imports a payment provider SDK (Stripe, PayPal, Razorpay, Paddle, Braintree, Adyen, Square, Lemon Squeezy, Mollie). A provider's name in a string or comment doesn't count. They produce the **Payments** focus score and count in the main grade. The PCI scope item is an estimate for your acquirer or QSA, not a PCI DSS assessment. Ledger invariants, reconciliation and separation of duties need runtime data and are listed as not covered.

| Rule | What it finds | Proof | Severity |
|---|---|---|---|
| `S7.webhook_unverified` | payment events handled without verifying the provider's signature (Stripe, PayPal, Razorpay, Paddle, Lemon Squeezy) | likely | critical (capped until proven) |
| `S7.webhook_replay` | payment events handled with no record of the event id (retries and replays grant twice) | hypothesis | medium |
| `S7.client_amount` | the charge amount is read from the client request | likely | high (capped until proven) |
| `S7.no_idempotency` | create/refund/transfer calls without idempotency keys | likely | medium |
| `S7.paid_on_redirect` | the success page grants the paid plan without checking payment status | hypothesis | high (capped) |
| `S7.card_data` | your own code takes card numbers and CVV instead of the provider's hosted fields (SAQ D) | likely | high (capped) |
| `S7.secret_in_public_env` | a payment secret in a variable the framework bundles into the browser (`NEXT_PUBLIC_`, `VITE_`…) | likely | high (capped) |
| `S7.float_money` | money columns stored as float/double (SQL, Prisma, Django, SQLAlchemy) | proven | low |
| `S7.pci_scope` | estimated SAQ type: A (hosted checkout or fields) or D (card data in your code) | likely | info (no points) |

## Cloud posture (from owner exports)

Checked when you pass GCP, AWS or Azure CLI exports with `--posture` ([CLOUD_POSTURE.md](CLOUD_POSTURE.md) lists the commands). Each file is recognised from its shape; code-assure never calls a cloud API or sees key material. They produce the **Cloud** focus score and count in the main grade. What an export says is a configuration fact, so most rules are proven at Medium or below. Only trust policies that let outsiders in are proven High, because the export itself shows the way in.

| Rule | What it finds | Providers | Proof | Severity |
|---|---|---|---|---|
| `A9.cloud_trust_anyone` | an IAM role any AWS account can assume (Principal `*`, no condition) | AWS | proven | high |
| `A9.cloud_oidc_any_repo` | a role trusting GitHub's OIDC provider without pinning the `sub` claim to your repository | AWS | proven | high |
| `S1.cloud_public_access` | storage or a project granted to everyone (`allUsers`, Principal `*`) | GCP, AWS | likely | high (capped: whether the data is private isn't proven) |
| `A9.cloud_admin_identity` | a service identity (or IAM user/role/group) with admin over the whole project, subscription or account | GCP, AWS, Azure | proven | medium |
| `S4.cloud_open_port` | SSH, RDP, database or all ports open to `0.0.0.0/0` / `Internet` | GCP, AWS, Azure | proven | medium |
| `S4.cloud_storage_public_allowed` | account-level public-access protection off (S3 Block Public Access, Azure `allowBlobPublicAccess`) | AWS, Azure | likely | medium |
| `S4.cloud_storage_weak_transport` | storage that accepts plain HTTP or TLS below 1.2 | Azure | proven | low |
| `G3.cloud_long_lived_key` | non-expiring service-account keys, access keys older than 90 days, client secrets valid over a year | GCP, AWS, Azure | proven | low |
| `A7.cloud_audit_logging` | no CloudTrail trail or none multi-region; GCP Data Access logs off | GCP, AWS | proven / likely | low |

## Categories

Every finding also carries a plain-language **category**, so readers can filter by what kind of problem it is. Categories never change severity, proof or the grade. They follow the class, with a few rule-level exceptions where the real story differs: CI script injection is **Trust** (untrusted input), not Pipeline.

| Category | Covers | Classes |
|---|---|---|
| Trust | untrusted input reaching code, queries, shells or models | S6, S9; CI script injection, `workflow_run` artifacts, self-hosted runners on PRs |
| Access | who can read or change what | S1, S2, S8, A1, A2; CORS |
| Secrets | keys, tokens, passwords | S3, G3; secrets echoed in CI logs |
| Supply chain | the code you depend on | S5, G2 |
| Pipeline | CI/CD and deploy authority | A9 |
| AI agents | agent tools, approval, sandboxing, MCP | AG1–AG11 |
| Business logic | payments, refunds, entitlements | S7 |
| Resilience | fail-open errors, configuration, limits, cost | S4, S10, A3–A6 |
| Governance | process and evidence | A7, A8, G1, G4–G7 |

## Planned classes
* **Domain packs:** payments & money handling first, then healthcare, children & education, privacy.

See [ROADMAP.md](../ROADMAP.md).
