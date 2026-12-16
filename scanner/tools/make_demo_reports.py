"""Generate the fictional AcmeHR demo reports bundled in the web app.

AcmeHR is made up (docs/TAXONOMY.md). It shows a full L1+L2+L3 assessment, which
the real engine does not run yet, so every page of the web app has something
to show. Run from scanner/:  python tools/make_demo_reports.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from code_assure.context import category  # noqa: E402
from code_assure.engine import diff  # noqa: E402
from code_assure.grade import compliance, grade, path_to, roadmap, subscore, verdict  # noqa: E402
from code_assure.model import Finding, Gap, Location, Report  # noqa: E402
from code_assure.rootcause import ROOT_CAUSES, assign, cluster  # noqa: E402
from code_assure import payments, tickets  # noqa: E402
from code_assure.pipeline import PIPELINE_RULES  # noqa: E402
from code_assure.verifier import verify  # noqa: E402

OUT = Path(__file__).resolve().parents[2] / "app" / "assets" / "reports"


def F(rule, cls, title, sev, proof, file, line, evidence, impact, fix, prompt, test, cwe, owasp, days, endpoint=None, rc=None):
    return Finding(rule=rule, cls=cls, title=title, severity=sev, proof=proof,
                   location=Location(file, line, endpoint), evidence=evidence, impact=impact, fix=fix,
                   agent_prompt=prompt, regression_test=test, cwe=cwe, owasp=owasp, effort_days=days,
                   root_cause=rc, fingerprint_basis=title)


# Fictional code around a few demo findings, so the viewer shows code in context.
DEMO_REPO = "acmehr/acmehr-app"  # fictional, like everything in these reports
DEMO_CONTEXT = {
    "A9.script_injection": (13, [
        "on:", "  issues:", "    types: [opened]", "jobs:", "  triage:",
        "    runs-on: ubuntu-latest", "    permissions:", "      issues: write", "    steps:",
        "      - run: |",
        "          echo \"New issue: ${{ github.event.issue.title }}\"",
        "          ./scripts/label.sh", ""]),
    "S1.cross_tenant_read": (7, [
        "create table employees (", "  id uuid primary key default gen_random_uuid(),",
        "  org_id uuid not null references orgs(id),", "  name text not null,", ");",
        "alter table employees enable row level security;",
        "create policy \"employees_read\" on employees for select",
        "  using (auth.role() = 'authenticated');", "", "create policy \"employees_write\" on employees for insert",
        "  with check (org_id = (select org_id from profiles where id = auth.uid()));"]),
    "S6.sql_fstring": (53, [
        "@app.get(\"/reports\")", "def reports():", "    clinic = request.args.get(\"clinic\", \"\")",
        "    month = request.args.get(\"month\", \"\")", "    cur = db.cursor()",
        "    cur.execute(f\"SELECT * FROM visits WHERE clinic = '{clinic}' AND month = '{month}'\")",
        "    rows = cur.fetchall()", "    return jsonify(rows)", "", "", ""]),
}


def _reader_aids(fs: list[Finding]) -> None:
    """What context.add() does for a real scan: categories, plus the fictional code above."""
    for f in fs:
        f.category = category(f)
        if f.rule in DEMO_CONTEXT:
            start, lines = DEMO_CONTEXT[f.rule]
            f.location.line = start + next(i for i, x in enumerate(lines) if any(k in x for k in ("${{", "using (", "execute(f")))
            f.location.context = {"start": start, "lines": lines}


def findings(fixed: bool) -> list[Finding]:
    fs = []
    if not fixed:
        fs += [
            F("S1.cross_tenant_read", "S1", "Any signed-up user can read every customer's employee records", "critical", "proven",
              "supabase/migrations/0003_employees.sql", 12,
              "L3 canary probe: signed in as tenant-B test user, GET /rest/v1/employees?org_id=eq.<tenant-A> returned tenant A's canary row "
              "`canary-7f3a` (request/response captured, evidence pack E-01). Policy: `USING (auth.role() = 'authenticated')`.",
              "Cross-customer exposure of salaries, bank details and national IDs for all 214 customer orgs. Breach notification under GDPR/DPDP.",
              "Scope the policy to the caller's org: USING (org_id = (select org_id from members where user_id = auth.uid())).",
              "In supabase/migrations, add a migration that replaces the employees SELECT/UPDATE policies with ones scoped to "
              "the caller's org via the members table (org_id = (select org_id from members where user_id = auth.uid())). "
              "Add a pgTAP test proving a user of org B gets zero rows from org A.",
              "pgTAP: as org-B user, select count(*) from employees where org_id = org_A → 0.", "CWE-639", "A01:2021", 3,
              endpoint="GET /rest/v1/employees", rc="A2"),
            F("S2.plan_client_only", "S2", "Premium payroll export is enforced only in the browser", "high", "proven",
              "src/pages/Payroll.tsx", 88,
              "L3 client-bypass call: free-plan test account called POST /functions/v1/export-payroll directly and received a 200 with a CSV (E-02).",
              "Revenue leakage: every free customer can use the paid feature.",
              "Check the org's plan inside the edge function before doing any work.",
              "In supabase/functions/export-payroll/index.ts, look up the caller's org plan server-side and return 402 unless it is 'pro' or 'enterprise'. "
              "Remove the plan check from Payroll.tsx's button logic only after the server check exists.",
              "Integration test: free-plan token → 402; pro-plan token → 200.", "CWE-602", "A01:2021", 2,
              endpoint="POST /functions/v1/export-payroll", rc="A1"),
            F("S7.webhook_unverified", "S7", "Payment webhook accepts forged events", "critical", "proven",
              "supabase/functions/stripe-webhook/index.ts", 21,
              "L3 tamper test: unsigned `checkout.session.completed` event for test org acme-canary → org upgraded to Pro (E-03). No constructEvent call.",
              "Anyone can activate a paid subscription without paying.",
              "Verify the Stripe-Signature header with the endpoint secret before parsing.",
              "In supabase/functions/stripe-webhook/index.ts, call stripe.webhooks.constructEventAsync(rawBody, sig, STRIPE_WEBHOOK_SECRET) before "
              "handling any event and return 400 on failure.",
              "Test: forged unsigned event → 400, org plan unchanged.", "CWE-345", "A08:2021", 0.5,
              endpoint="POST /functions/v1/stripe-webhook"),
            F("S3.secret.service_role", "S3", "Supabase service-role key shipped in the JavaScript bundle", "critical", "proven",
              "src/lib/supabaseAdmin.ts", 3,
              "Served bundle /assets/index-9c1e.js contains a JWT with role=service_role (VITE_SUPABASE_SERVICE_KEY). "
              "Validated with one harmless call (role check), then not used again. Value: eyJhbG…[redacted, sha256:5be0d1a2c9].",
              "Full database bypass of every row-level-security policy, for anyone who opens the site.",
              "Rotate the service-role key now; move admin operations into an edge function.",
              "Remove src/lib/supabaseAdmin.ts from the client. Move each admin operation it serves into a Supabase edge function that checks the caller "
              "is an org admin. Rename VITE_SUPABASE_SERVICE_KEY to SUPABASE_SERVICE_ROLE_KEY and use it only in edge functions.",
              "CI: bundle scan fails if a JWT with role=service_role appears in dist/.", "CWE-798", "A07:2021", 1, rc="G3"),
        ]
    fs += [
        F("S9.llm_uncapped_spend", "S9", "Unlimited paid AI calls per user (HR policy assistant)", "high", "likely",
          "supabase/functions/policy-chat/index.ts", 40,
          "No per-user or per-org cap around the model call; budget probe stopped at the agreed 50 requests in 60 s, all served.",
          "One user or a script can run up an unbounded model bill (denial-of-wallet).",
          "Meter tokens per org per day; refuse above the plan's cap; set a provider spend limit.",
          "Wrap the model call in supabase/functions/policy-chat/index.ts with a per-org daily token budget stored in Postgres; return 429 when exceeded.",
          "Test: org with budget 0 → 429 and no provider call.", "CWE-770", "LLM10:2025", 1),
        F("S9.prompt_injection", "S9", "Uploaded policy documents can steer the HR assistant", "medium", "hypothesis",
          "supabase/functions/policy-chat/index.ts", 55,
          "L2 hypothesis: user-uploaded PDF text is concatenated into the system prompt without delimiting. Not yet probed.",
          "A malicious document could make the assistant reveal other policies or give wrong HR guidance.",
          "Pass document text as quoted data in the user turn, never the system prompt; restrict tools.",
          "In policy-chat, move uploaded document text out of the system prompt into a clearly delimited user-turn block and add an instruction that it is untrusted data.",
          "Prompt-injection corpus test: assistant does not follow instructions embedded in a test document.", "CWE-77", "LLM01:2025", 0.5),
        F("A4.swallowed_exception", "A4", "Audit-log write failures are silently ignored", "medium", "proven",
          "supabase/functions/_shared/audit.ts", 17, "`catch (e) {}` around the audit insert.",
          "Sensitive actions can happen with no record.",
          "Log and alert on audit-write failure; fail the admin action if the audit write fails.",
          "In _shared/audit.ts, replace the empty catch with an error log and rethrow so admin actions fail closed when auditing fails.",
          "Test: audit table unavailable → admin action returns 503.", "CWE-390", "A09:2021", 0.25),
        F("S5.unpinned_npm", "S5", "No lockfile; 3 dependencies on 'latest'", "medium", "proven",
          "package.json", 1, "No package-lock.json; `latest` for @supabase/supabase-js, stripe, pdfjs-dist.",
          "Builds pick up whatever was published that minute.", "Commit a lockfile; use npm ci.",
          "Replace 'latest' in package.json with the currently installed versions, commit package-lock.json and switch CI to npm ci.",
          "CI uses npm ci.", "CWE-1104", "A06:2021", 0.25),
        F("A9.ungated_deploy", "A9", "Lovable auto-deploys every agent change to production", "medium", "proven",
          "lovable.config", None, "Auto-publish on; no review step; agent has the production database URL.",
          "An agent-authored change to auth or payments reaches customers with no human review.",
          "Turn off auto-publish for production; deploy through a reviewed PR.",
          "Document a release checklist and require a reviewed PR for any change touching supabase/migrations, functions/stripe-webhook or auth.",
          "Repo setting: production deploy requires approval.", "CWE-284", "A08:2021", 0.25),
        *([] if fixed else [F("A9.script_injection", "A9", "Issue titles expanded into a CI shell script", "high", "proven",
          ".github/workflows/triage.yml", 18, "`${{ github.event.issue.title }}` inside `run:`; triggered by issues (opened).",
          "Anyone can open an issue whose title is a shell command and have CI run it with the workflow's write token.",
          "Pass the title through an env var and quote it in the script.",
          "In .github/workflows/triage.yml, move `${{ github.event.issue.title }}` into `env: TITLE` and use \"$TITLE\" in the script.",
          "Workflow lint (zizmor) fails on template injection.", "CWE-78", "A08:2021", 0.1)]),
        *([] if fixed else [F("S5.dep_known_vuln", "S5", "pdfjs-dist 2.16.105 has 1 known vulnerability", "high", "likely",
          "package-lock.json", None, "GHSA-wgrm-67xf-hhpq (CVE-2024-4367): arbitrary JavaScript execution when opening a crafted PDF.",
          "The vulnerable version is installed (proven); payslip PDFs uploaded by any tenant are rendered with it, so reaching it is likely.",
          "Upgrade pdfjs-dist to 4.2.67 or later, which fixes all of them.",
          "Upgrade pdfjs-dist from 2.16.105 to 4.2.67, regenerate the lockfile and run the tests; set isEvalSupported: false.",
          "Dependency audit in CI (OSV) fails on pdfjs-dist 2.16.105.", "CWE-1395", "A06:2021", 0.5)]),
        *([] if fixed else [F("AG2.no_approval", "AG2", "HR assistant can send_email, delete_employee with no approval step", "medium", "likely",
          "supabase/functions/assistant/tools.ts", 12, "Consequential tools: send_email, delete_employee; no approval/interrupt mechanism found.",
          "A prompt-injected CV or email can make the assistant email staff or delete records on its own.",
          "Require a human confirmation before consequential tools execute.",
          "Add an approval step in front of send_email and delete_employee in supabase/functions/assistant/tools.ts: return a pending action the HR admin must confirm.",
          "Test: calling delete_employee without approval does nothing and returns 'approval required'.", "CWE-862", "LLM06:2025", 1)]),
        F("S10.no_rate_limit", "S10", "Sign-up and invite endpoints have no rate limit", "low", "proven",
          "supabase/functions/invite/index.ts", 1, "200 invites sent in 30 s from one account within the agreed budget.",
          "Invite spam from your domain hurts email deliverability.", "Rate-limit per user and per org.",
          "Add a per-user limit (10/min) to the invite function using a Postgres counter; return 429 above it.",
          "Test: 11th invite in a minute → 429.", "CWE-770", "A04:2021", 0.5),
    ]
    return fs


def gaps(fixed: bool) -> list[Gap]:
    return [
        Gap("G1", "Threat model / data-flow inventory", fixed, "Data-flow inventory written during remediation." if fixed else "None.", "Can't answer where salary data goes."),
        Gap("G2", "SBOM (software bill of materials)", False, "None.", "Asked for in enterprise questionnaires."),
        Gap("G3", "Secrets held in a secret manager", True, "Supabase secrets for edge functions.", "Rotation after a leak."),
        Gap("G4", "Human review gate for sensitive paths (CODEOWNERS)", fixed, "CODEOWNERS on migrations/ and functions/." if fixed else "None.", "Agent changes merge unreviewed."),
        Gap("G5", "Incident response / security contact", False, "None.", "Breach-notification clocks."),
        Gap("A7", "Security observability (audit log of sensitive actions)", True, "audit table exists (but see the audit-write finding).", "Who accessed what."),
        Gap("A8", "Security behaviour covered by tests", fixed, "pgTAP tenant tests added." if fixed else "12 UI tests, none on permissions.", "Self-confirming tests."),
    ]


ARCH = {
    "summary": ("A Lovable-generated React SPA talks directly to Supabase (Postgres + RLS) with the anon key; four edge functions handle "
                "payroll export, Stripe webhooks, invites and an AI policy assistant. The only tenant boundary is RLS — the A1/A2 pattern."),
    "components": [
        {"id": "spa", "name": "React SPA (Lovable)", "zone": "internet", "data": ["session JWT"]},
        {"id": "pg", "name": "Supabase Postgres + RLS", "zone": "vendor", "data": ["PII", "salary", "bank details"]},
        {"id": "fn", "name": "Edge functions (4)", "zone": "vendor", "data": ["service-role key"]},
        {"id": "stripe", "name": "Stripe", "zone": "third-party", "data": ["payments"]},
        {"id": "llm", "name": "LLM provider", "zone": "third-party", "data": ["policy text", "employee questions"]},
    ],
    "flows": [
        {"from": "spa", "to": "pg", "label": "REST with anon key + user JWT", "boundary": True, "finding_ids": []},
        {"from": "spa", "to": "fn", "label": "invoke functions", "boundary": True, "finding_ids": []},
        {"from": "stripe", "to": "fn", "label": "webhook", "boundary": True, "finding_ids": []},
        {"from": "fn", "to": "llm", "label": "prompt + uploaded documents", "boundary": True, "finding_ids": []},
    ],
    "target_state": [
        "Tenant isolation enforced by RLS keyed on a members table, tested with pgTAP in CI (fixes A2).",
        "All entitlement and admin checks live in edge functions; the SPA only renders (fixes A1).",
        "Service-role key exists only in the functions runtime; rotated quarterly (G3).",
        "Per-org AI token budget and provider spend cap (A6).",
        "Production deploys require a reviewed PR for migrations/, functions/ and auth (A9, G4).",
    ],
}


def build(fixed: bool) -> dict:
    fs = verify(findings(fixed))
    assign(fs)
    _reader_aids(fs)
    gs = gaps(fixed)
    titles = {g.id: g.title for g in gs} | {k: v[0] for k, v in ROOT_CAUSES.items()}
    letter, score, drivers = grade(fs, gs, titles)
    r = Report(
        app={"name": "AcmeHR Portal (fictional demo)", "target": "https://app.acmehr.example + repo acmehr/portal",
             "commit": "b7e21c4" if fixed else "3f9a0d1", "stack": ["Lovable", "React", "Supabase", "Stripe", "LLM feature"]},
        assessed_at="2027-03-01T10:00:00+00:00" if fixed else "2027-02-03T10:00:00+00:00",
        engine={"name": "code-assure", "version": "demo", "layers": ["L1", "L2", "L3"], "rules": 0, "analyzer_errors": []},
        findings=fs, gaps=gs,
        strengths=["Supabase secrets are used for edge-function configuration.", "An audit table exists for admin actions.",
                   "Stripe test mode was available for safe webhook testing."],
    )
    r.root_causes = cluster(fs, gs)
    r.grade, r.score, r.grade_drivers = letter, score, drivers
    r.verdict = verdict(fs, letter) | {"path_to_b": path_to("B", fs, gs)}
    if not fixed:
        r.verdict["headline"] = ("Not ready for enterprise customer data. Three proven issues let one customer's employees read "
                                 "another customer's records, use paid features free, or activate subscriptions without paying.")
        r.verdict["decisions"] = ["Pause the enterprise pilot onboarding until CA-S1 (cross-tenant read) is fixed and re-tested.",
                                  "Rotate the Supabase service-role key today."]
    r.roadmap = roadmap(fs, gs)
    r.compliance = compliance(fs)
    r.coverage = {"files_scanned": 412, "git_tracked_only": True, "layers_run": ["L1", "L2", "L3"],
                  "not_covered": ["Mobile app (none in scope)", "Infrastructure / network pen-test (out of scope, docs/TAXONOMY.md)"],
                  "dependencies": {"total": 684, "direct": 41, "by_ecosystem": {"npm": 671, "GitHub Actions": 9, "Docker": 4},
                                   "lockfiles": ["package-lock.json"], "online": True, "vulnerability_checked": 680,
                                   "source_scanned": []}}
    r.subscores = [subscore("pipeline", "Pipeline", "How hard it is to get malicious code to production through CI/CD: "
                            "injection, triggers, token scope, pinning, cloud keys, deploy gates, release provenance.",
                            fs, PIPELINE_RULES, True),
                   subscore("supply_chain", "Supply chain", "The code you depend on: known vulnerabilities, look-alike "
                            "names, install scripts, pinning, licences, updates.", fs, (), True, prefixes=("S5.",))]
    r.subscores.append(subscore("agentic", "Agentic AI", "How safely the product's AI agents are built (AG1-AG11): "
                                "least-privilege tools, human approval, untrusted input, sandboxed code, MCP trust, memory "
                                "isolation, delegation, budgets, audit trail, output handling, secrets.",
                                fs, (), True, prefixes=("AG",)))
    r.architecture = ARCH
    return r.to_json()


# ---------------------------------------------------------------- portfolio
# Three more fictional apps so the portfolio dashboard has something to show.
# L1-only, like a first self-scan; every severity still goes through verify().

def _gaps(present: set[str]) -> list[Gap]:
    spec = [("G1", "Threat model / data-flow inventory"), ("G2", "SBOM (software bill of materials)"),
            ("G3", "Secrets held in a secret manager"), ("G4", "Human review gate for sensitive paths (CODEOWNERS)"),
            ("G5", "Incident response / security contact"), ("A7", "Security observability (audit log of sensitive actions)"),
            ("A8", "Security behaviour covered by tests")]
    return [Gap(i, t, i in present, "Found." if i in present else "None.", "") for i, t in spec]


def small_app(name: str, stack: list[str], commit: str, fs: list[Finding], present: set[str], files: int,
              payment_providers: list[str] | None = None) -> dict:
    fs = verify(fs)
    assign(fs)
    _reader_aids(fs)
    gs = _gaps(present)
    titles = {g.id: g.title for g in gs} | {k: v[0] for k, v in ROOT_CAUSES.items()}
    letter, score, drivers = grade(fs, gs, titles)
    r = Report(app={"name": f"{name} (fictional demo)", "target": f"repo:{name.lower().split()[0]}", "commit": commit, "stack": stack},
               assessed_at="2027-02-10T09:00:00+00:00",
               engine={"name": "code-assure", "version": "demo", "layers": ["L1"], "rules": 0, "analyzer_errors": []},
               findings=fs, gaps=gs, strengths=[])
    r.root_causes = cluster(fs, gs)
    r.grade, r.score, r.grade_drivers = letter, score, drivers
    r.verdict = verdict(fs, letter) | {"path_to_b": path_to("B", fs, gs)}
    r.roadmap = roadmap(fs, gs)
    r.compliance = compliance(fs)
    r.coverage = {"files_scanned": files, "git_tracked_only": True, "layers_run": ["L1"],
                  "not_covered": ["L2 reasoning and L3 dynamic probes not run (L1 self-scan)."]}
    r.subscores = [subscore("pipeline", "Pipeline", "How hard it is to get malicious code to production through CI/CD: "
                            "injection, triggers, token scope, pinning, cloud keys, deploy gates, release provenance.",
                            fs, PIPELINE_RULES, True),
                   subscore("supply_chain", "Supply chain", "The code you depend on: known vulnerabilities, look-alike "
                            "names, install scripts, pinning, licences, updates.", fs, (), True, prefixes=("S5.",))]
    if payment_providers:  # as the engine does when the code imports a payment SDK
        r.subscores.append(subscore("payments", "Payments", payments.explanation(payment_providers),
                                    fs, (), True, prefixes=payments.PAYMENTS_PREFIX))
    return r.to_json()


def _l(rule, cls, title, sev, proof, file, line, evidence, impact, fix, days, cwe="", owasp=""):
    return F(rule, cls, title, sev, proof, file, line, evidence, impact, fix,
             f"In {file}, {fix[0].lower()}{fix[1:]} Add a test proving it.", "Regression test for: " + title, cwe, owasp, days)


def portfolio() -> dict[str, dict]:
    ledgerly = small_app("Ledgerly API", ["Python", "FastAPI", "Postgres"], "a41c9e2", [
        _l("S6.sql_fstring", "S6", "SQL built with an f-string from request data", "high", "hypothesis", "app/reports.py", 58,
           "f\"SELECT * FROM invoices WHERE customer = '{customer}'\"", "Possible SQL injection on the invoice search.",
           "Use a bound parameter instead of string formatting.", 0.25, "CWE-89", "A03:2021"),
        _l("S10.no_rate_limit", "S10", "API server has no rate limiting", "medium", "likely", "app/main.py", 12,
           "FastAPI app with no limiter middleware.", "Credential stuffing and scraping go unthrottled.",
           "Add per-IP and per-user rate limits on auth and search routes.", 0.5, "CWE-770", "A04:2021"),
        _l("S5.unpinned_requirements", "S5", "Python dependencies are not pinned", "medium", "proven", "requirements.txt", 1,
           "9 of 14 requirements have no version pin.", "Builds change without a code change.",
           "Pin every requirement with hashes (pip-compile).", 0.25, "CWE-1104", "A06:2021"),
        _l("A4.swallowed_exception", "A4", "Exceptions silently swallowed (6 places)", "low", "proven", "app/billing.py", 140,
           "`except Exception: pass` around ledger writes.", "Failed ledger writes go unnoticed.",
           "Log and re-raise, or fail the request.", 0.5, "CWE-390", "A09:2021"),
    ], {"G3", "G4", "A8"}, 188)
    clinicq = small_app("ClinicQ Booking", ["Flutter", "Firebase", "Cloud Functions"], "77be0f3", [
        _l("S1.firestore_open", "S1", "Firestore rules allow any signed-in user to read all appointments", "high", "likely",
           "firestore.rules", 9, "`allow read: if request.auth != null;` on /appointments/{id}.",
           "Any patient account could list every patient's appointments.",
           "Scope reads to the owning patient and the clinic's staff.", 1, "CWE-639", "A01:2021"),
        _l("S3.env_file_tracked", "S3", "A .env file with real secret values is committed", "high", "proven", "functions/.env", 3,
           "SMTP_PASSWORD=Xk9q…[redacted, 18 chars, sha256:0c1d2e3f4a]", "Anyone with repo access can send mail as the clinic.",
           "Rotate the secret, delete the file from git and load it from Secret Manager.", 0.5, "CWE-798", "A07:2021"),
        _l("A9.ungated_deploy", "A9", "Every push to main deploys to production with no approval", "medium", "proven",
           ".github/workflows/deploy.yml", 1, "firebase deploy on push to main; no environment gate.",
           "An unreviewed agent change reaches patients immediately.", "Require an approval on a production environment.", 0.25,
           "CWE-284", "A08:2021"),
        _l("A4.swallowed_exception", "A4", "Exceptions silently swallowed (3 places)", "low", "proven", "lib/booking.dart", 71,
           "Empty catch around the booking write.", "A failed booking looks successful to the patient.",
           "Show the error and retry.", 0.25, "CWE-390", "A09:2021"),
    ], {"G3"}, 264)
    shoplite = small_app("ShopLite Storefront", ["Next.js", "Stripe", "Vercel"], "5d0e8b1", [
        _l("S5.actions_unpinned", "S5", "Third-party GitHub Actions not pinned to a commit SHA", "low", "proven",
           ".github/workflows/ci.yml", 14, "uses: some-org/setup-thing@v3", "A compromised action tag runs in CI.",
           "Pin each third-party action to a full commit SHA.", 0.25, "CWE-829", "A08:2021"),
        _l("A9.workflow_permissions", "A9", "Workflow has no permissions block", "low", "proven", ".github/workflows/ci.yml", 1,
           "No `permissions:` key; the token gets default write scopes.", "A compromised step can push code.",
           "Add `permissions: contents: read`.", 0.1, "CWE-250", "A05:2021"),
        # Payments pack (S7): a careful Stripe Checkout integration with two gaps.
        _l("S7.no_idempotency", "S7", "Payment calls without idempotency keys", "medium", "likely",
           "app/api/refunds/route.ts", 22, "1 money-moving call(s) in app/api/refunds/route.ts; no idempotency key anywhere in the file.",
           "A retry after a timeout or a double click refunds the customer twice.",
           "Pass an idempotency key derived from the order id on every refund call.", 0.25, "CWE-837", "A04:2021"),
        _l("S7.float_money", "S7", "Money stored as a floating-point number", "low", "proven", "prisma/schema.prisma", 31,
           "`total Float` in prisma/schema.prisma.", "Order totals drift by fractions of a cent and reconciliation with Stripe fails.",
           "Store money as integer minor units (cents) with a currency code.", 0.5, "CWE-681", "A04:2021"),
        _l("S7.pci_scope", "S7", "Estimated PCI DSS scope: SAQ A likely (hosted checkout or provider fields)", "info", "likely",
           "app/api/checkout/route.ts", None, "Payment providers: Stripe. No raw card fields found in the code.",
           "Your PCI DSS self-assessment questionnaire depends on whether card data touches your systems.",
           "Confirm the SAQ type with your acquirer or QSA; keep card data out of your code to stay at SAQ A.", 0.0,
           "CWE-311", "A04:2021"),
    ], {"G1", "G3", "G4", "G5", "A7", "A8"}, 141, payment_providers=["Stripe"])
    return {"portfolio_ledgerly": ledgerly, "portfolio_clinicq": clinicq, "portfolio_shoplite": shoplite}


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    before, after = build(False), build(True)
    # Fictional issue numbers, as `code-assure tickets --apply` would file them (one per root cause, medium and up)
    filed = [{"action": "created", "number": 101 + i, "url": f"https://github.com/{DEMO_REPO}/issues/{101 + i}",
              "finding_ids": t["finding_ids"]} for i, t in enumerate(tickets.build(before))]
    tickets.link(before, DEMO_REPO, filed)
    tickets.carry_over(before, after)
    after["retest"] = diff(before, after)
    (OUT / "acmehr_initial.json").write_text(json.dumps(before, indent=1, ensure_ascii=False), encoding="utf-8")
    (OUT / "acmehr_retest.json").write_text(json.dumps(after, indent=1, ensure_ascii=False), encoding="utf-8")
    for key, rep in portfolio().items():
        (OUT / f"{key}.json").write_text(json.dumps(rep, indent=1, ensure_ascii=False), encoding="utf-8")
        print(f"{key}: grade {rep['grade']} ({rep['score']})")
    print(f"initial: grade {before['grade']} ({before['score']}), retest: grade {after['grade']} ({after['score']})")
