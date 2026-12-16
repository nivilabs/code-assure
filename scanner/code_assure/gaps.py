"""Process/governance gap checks (docs/TAXONOMY.md), plus A7/A8 signals.

These are presence checks on the repository. A "present" result is a weak
positive (the artifact exists), not an audit of its quality.
"""

from __future__ import annotations

import re
import subprocess

from .model import Gap
from .repo import Repo
from .rules import is_test


def _grep_any(repo: Repo, pattern: str, suffixes: tuple[str, ...] = ()) -> str | None:
    rx = re.compile(pattern, re.I)
    for rel, text in repo.texts(*suffixes):
        if rx.search(text):
            return rel
    return None


def _ai_coauthored(repo: Repo) -> tuple[int, int]:
    if not repo.is_git:
        return 0, 0
    try:
        out = subprocess.run(["git", "-C", str(repo.root), "log", "-200", "--format=%B%x00"],
                             capture_output=True, text=True, encoding="utf-8", errors="replace",
                             timeout=60).stdout
    except (OSError, subprocess.SubprocessError):
        return 0, 0
    msgs = [m for m in out.split("\0") if m.strip()]
    ai = sum(1 for m in msgs if re.search(r"Co-Authored-By:.*(Claude|Copilot|Cursor|Codex|Devin|Gemini|GPT)", m, re.I))
    return ai, len(msgs)


def check_gaps(repo: Repo) -> tuple[list[Gap], list[str]]:
    gaps: list[Gap] = []
    strengths: list[str] = []

    tm = _grep_any(repo, r"threat[ -]model", (".md",))
    gaps.append(Gap("G1", "Threat model / data-flow inventory", bool(tm),
                    f"Mentioned in {tm}" if tm else "No document mentions a threat model.",
                    "Without it nobody can answer 'where does personal or payment data go?'"))

    sbom = next((f for f in repo.files if re.search(r"sbom|\.spdx|cyclonedx|\.cdx\.json", f, re.I)), None) \
        or _grep_any(repo, r"anchore/sbom-action|syft |cyclonedx", (".yml", ".yaml"))
    gaps.append(Gap("G2", "SBOM (software bill of materials)", bool(sbom),
                    f"Found: {sbom}" if sbom else "No SBOM file or SBOM-generating CI step.",
                    "Procurement and due-diligence questionnaires increasingly ask for one."))

    ai, total = _ai_coauthored(repo)
    # A shallow clone (e.g. a CI checkout of one merge commit) can't show that trailers are missing:
    # leave G2b unassessed rather than report a gap we can't see (engine notes it as not covered).
    if not (ai == 0 and repo.is_shallow()):
        gaps.append(Gap("G2b", "AI provenance (which changes were agent-written)", ai > 0,
                        f"{ai} of the last {total} commits carry an AI Co-Authored-By trailer." if total else "Not a git repository.",
                        "Auditors and acquirers ask which code an agent wrote and who reviewed it."))

    sm = _grep_any(repo, r"secretmanager|google_secret_manager|aws_secretsmanager|secretsmanager|vault\.|doppler|infisical|secrets\.[A-Z_]+")
    gaps.append(Gap("G3", "Secrets held in a secret manager", bool(sm),
                    f"Secret-manager / CI-secret usage in {sm}" if sm else "No secret-manager usage found.",
                    "Without central secrets, rotation after a leak is manual and usually skipped."))

    co = repo.exists("CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS")
    gaps.append(Gap("G4", "Human review gate for sensitive paths (CODEOWNERS)", bool(co),
                    f"{co}" if co else "No CODEOWNERS file; branch protection not checked by L1.",
                    "Agent-authored changes to auth, payments and data rules can merge unreviewed."))

    ir = repo.exists("SECURITY.md", ".github/SECURITY.md") or _grep_any(repo, r"incident response|breach notification", (".md",))
    gaps.append(Gap("G5", "Incident response / security contact", bool(ir),
                    f"{ir}" if ir else "No SECURITY.md or incident-response document.",
                    "GDPR / DPDP / CCPA breach-notification clocks start at discovery."))

    audit = _grep_any(repo, r"audit[_\- ]?log|security_event|log_admin_action", (".py", ".ts", ".tsx", ".js", ".dart"))
    gaps.append(Gap("A7", "Security observability (audit log of sensitive actions)", bool(audit),
                    f"Audit logging referenced in {audit}" if audit else "No audit-log code found.",
                    "After an incident you cannot answer 'who accessed what'."))

    tests = [f for f in repo.files if is_test(f) and f.endswith((".py", ".ts", ".tsx", ".js", ".dart"))]
    sec_tests = [f for f in tests if re.search(r"auth|permission|security|rules|tenant|role", f, re.I)]
    gaps.append(Gap("A8", "Security behaviour covered by tests", bool(sec_tests),
                    f"{len(tests)} test file(s), {len(sec_tests)} touching auth/permissions/tenancy."
                    if tests else "No automated tests.",
                    "Generated tests that mock everything give coverage without testing any security behaviour."))

    rules_file = next((f for f in ("CLAUDE.md", "AGENTS.md", ".cursorrules", ".github/copilot-instructions.md")
                       if repo.exists(f)), None)
    if rules_file:
        txt = repo.text(repo.exists(rules_file)) or ""
        if re.search(r"MANDATORY|NEVER|security|secret", txt):
            strengths.append(f"Agent prevention rules exist ({rules_file}) and include security/mandatory rules.")
    if _grep_any(repo, r"construct_?event|constructEvent", (".py", ".ts", ".js")):
        strengths.append("Stripe webhook signatures are verified somewhere in the codebase.")
    if _grep_any(repo, r"verify_id_token|verifyIdToken", (".py", ".ts", ".js")):
        strengths.append("Server-side Firebase ID-token verification is in place.")
    if repo.exists(".github/dependabot.yml", ".github/dependabot.yaml"):
        strengths.append("Dependabot is configured.")
    if repo.exists(".gitignore") and ".env" in (repo.text(repo.exists(".gitignore")) or ""):
        strengths.append(".env files are git-ignored.")
    return gaps, strengths
