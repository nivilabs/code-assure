"""Assessment orchestrator: L1 analyzers → verifier → root causes → grade → report.

L2 (LLM reasoning) and L3 (dynamic probes) plug in between the analyzers and
the verifier in later phases (docs/ARCHITECTURE.md). The verifier stays last.
"""

from __future__ import annotations

import datetime as dt
import traceback
from pathlib import Path

from . import __version__
from . import hosting  # noqa: F401  (registers the hosting_config rule)
from . import agentic, cloud, context, deps, payments, pipeline  # noqa: F401  (packs register their rules)
from .gaps import check_gaps
from .grade import compliance, grade, path_to, roadmap, subscore, verdict
from .model import Report, canonical_id
from .repo import Repo
from .rootcause import ROOT_CAUSES, assign, cluster
from .rules import RULES
from .verifier import verify

NOT_COVERED_BY_L1 = [
    "Deployed behaviour: BaaS rules / RLS as actually deployed (L3 cross-tenant canary probes)",
    "Client-side-only enforcement, S2 (L3 client-bypass calls)",
    "Webhook replay/tamper and auth-flow tests (L3)",
    "Business-logic hypotheses and architecture reconstruction (L2)",
    "Secrets in served JS bundles and mobile binaries",
    "Full git history secret scan (only .env-style files in history are checked)",
    "GitHub branch protection, environment reviewers, runner registration and cache scopes (need read-only API access)",
    "Live cloud IAM, network and logging, unless exported and passed with --posture (GCP, AWS, Azure: "
    "docs/CLOUD_POSTURE.md)",
    "Hosting-provider token policies, unless exported and passed with --posture (Cloudflare today)",
]


def assess(path: str, name: str | None = None, posture: list[str] | None = None,
           online: bool = False, fetch: deps.Fetch | None = None) -> Report:
    """``posture``: files the owner exported from their hosting providers (hosting.posture_findings).
    ``online``: also query OSV.dev and the public registries (package names and versions only, never code)."""
    repo = Repo.open(path)
    raw, errors = [], []
    inv = deps.inventory(repo)
    raw.extend(deps.offline_findings(inv))
    checked, scanned = 0, []
    if online:
        fetch = fetch or deps.http_fetch
        try:
            vulns, checked = deps.osv_findings(inv, fetch)
            raw.extend(vulns)
            raw.extend(deps.registry_findings(inv, fetch))
            t2, scanned = deps.tier2_findings(inv, fetch, {f.fingerprint_basis for f in vulns})
            raw.extend(t2)
        except Exception:
            errors.append(f"dependency audit (online): {traceback.format_exc(limit=1).strip().splitlines()[-1]}")
    cloud_kinds: set[str] = set()
    for src in posture or []:
        try:
            with open(src, encoding="utf-8") as fh:
                text = fh.read()
            raw.extend(hosting.posture_findings(Path(src).name, text))
            data = cloud.parse(text)
            if data is not None and cloud.detect(data):
                cloud_kinds.add(cloud.detect(data))
        except Exception:
            errors.append(f"posture {Path(src).name}: {traceback.format_exc(limit=1).strip().splitlines()[-1]}")
    for r in RULES:
        try:
            raw.extend(r(repo))
        except Exception:  # one broken analyzer must not hide the others — but it is reported
            errors.append(f"{r.__name__}: {traceback.format_exc(limit=1).strip().splitlines()[-1]}")
    findings = verify(raw)
    assign(findings)
    context.add(repo, findings)
    gaps, strengths = check_gaps(repo)
    titles = {g.id: g.title for g in gaps} | {k: v[0] for k, v in ROOT_CAUSES.items()}
    letter, score, drivers = grade(findings, gaps, titles)
    rep = Report(
        app={"name": name or repo.root.name, "target": f"repo:{repo.root.name}",
             "commit": repo.head(), "stack": _stack(repo)},
        assessed_at=dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        engine={"name": "code-assure", "version": __version__, "layers": ["L1"],
                "rules": len(RULES), "analyzer_errors": errors},
        findings=findings, gaps=gaps, strengths=strengths,
    )
    rep.root_causes = cluster(findings, gaps)
    rep.grade, rep.score, rep.grade_drivers = letter, score, drivers
    rep.verdict = verdict(findings, letter)
    rep.verdict["path_to_b"] = path_to("B", findings, gaps)
    rep.roadmap = roadmap(findings, gaps)
    rep.compliance = compliance(findings)
    has_ci = any(".github/workflows/" in f for f in repo.files)
    rep.subscores = [subscore(
        "pipeline", "Pipeline",
        "How hard it is to get malicious code to production through CI/CD: injection, triggers, token scope, "
        "pinning, cloud keys, deploy gates, release provenance.",
        findings, pipeline.PIPELINE_RULES, has_ci),
        subscore("supply_chain", "Supply chain",
                 "The code you depend on: known vulnerabilities, look-alike names, install scripts, pinning, "
                 "licences, updates" + ("" if online else " (offline: vulnerability lookup not run)") + ".",
                 findings, (), bool(inv.deps), prefixes=("S5.",))]
    det = agentic.detect(repo)
    if det["applicable"]:
        rep.subscores.append(subscore(
            "agentic", "Agentic AI",
            "How safely the product's AI agents are built (AG1-AG11): least-privilege tools, human approval, "
            "untrusted input, sandboxed code, MCP trust, memory isolation, delegation, budgets, audit trail, "
            "output handling, secrets.", findings, (), True, prefixes=agentic.AGENTIC_PREFIX))
    pay = payments.detect(repo)
    if pay["applicable"]:
        rep.subscores.append(subscore(
            "payments", "Payments",
            "How safely the product takes money (" + ", ".join(pay["providers"]) + "): webhook signatures and replays, "
            "server-side amounts, idempotency, money types, card data and PCI scope, secrets kept off the client.",
            findings, (), True, prefixes=payments.PAYMENTS_PREFIX))
    if cloud_kinds:
        providers = sorted({k.split("_")[0] for k in cloud_kinds}, key=["gcp", "aws", "azure"].index)
        rep.subscores.append(subscore(
            "cloud", "Cloud",
            "How the cloud account is set up (" + ", ".join(p.upper() if p != "azure" else "Azure" for p in providers)
            + ", from your exports): admin identities, role trust, public storage, open ports, long-lived keys, "
            "audit logs.", findings, cloud.CLOUD_RULES, True))
    rep.coverage = {"files_scanned": len(repo.files), "git_tracked_only": repo.is_git,
                    "layers_run": ["L1"], "not_covered": NOT_COVERED_BY_L1,
                    "posture_sources": [Path(p).name for p in posture or []],
                    "dependencies": deps.summary(inv, online, checked, scanned)}
    if pay["applicable"]:
        rep.coverage["not_covered"] = rep.coverage["not_covered"] + [
            "Payments: ledger invariants, reconciliation and separation of duties need runtime data; the PCI scope "
            "item is an estimate for your QSA, not a PCI DSS assessment"]
    if cloud_kinds:
        rep.coverage["not_covered"] = rep.coverage["not_covered"] + [
            "Cloud: only the exports you passed were read (" + ", ".join(sorted(cloud_kinds)) + "); resources, "
            "accounts and projects you didn't export, and effective permissions across policies, are not assessed"]
    if not any(g.id == "G2b" for g in gaps):
        rep.coverage["not_covered"] = rep.coverage["not_covered"] + [
            "AI provenance (G2b): this is a shallow clone, so commit trailers can't be checked "
            "(in CI, check out with fetch-depth: 0)"]
    if not online:
        rep.coverage["not_covered"] = rep.coverage["not_covered"] + [
            "Known vulnerabilities and registry checks for dependencies (run with --online)"]
    return rep


def _stack(repo: Repo) -> list[str]:
    files = set(repo.files)
    joined = "\n".join(repo.files)
    s = []
    if any(f.endswith("pubspec.yaml") for f in files):
        s.append("Flutter")
    if any(f.endswith("package.json") for f in files):
        s.append("Next.js" if "next.config" in joined else "Node.js")
    if any(f.endswith(".py") for f in files):
        s.append("Python")
    if any("fastapi" in (repo.text(f) or "").lower() for f in files if f.endswith("requirements.txt")):
        s.append("FastAPI")
    if "firebase" in joined.lower() or any(f.endswith(".rules") for f in files):
        s.append("Firebase")
    if "supabase" in joined.lower():
        s.append("Supabase")
    if any(f.endswith(".tf") for f in files):
        s.append("Terraform")
    if "wrangler.toml" in joined:
        s.append("Cloudflare Workers")
    return s


def diff(old: dict, new: dict) -> dict:
    """Re-test diff (docs/TAXONOMY.md): fixed / still open / new / regressed."""
    # canonical ids: a finding scanned as NA-… before v0.3 is the same finding as CA-… now
    o = {canonical_id(f["id"]): f for f in old.get("findings", [])}
    n = {canonical_id(f["id"]): f for f in new.get("findings", [])}
    sev = ["critical", "high", "medium", "low", "info"]
    regressed = [i for i in n if i in o and sev.index(n[i]["severity"]) < sev.index(o[i]["severity"])]
    return {
        "previous_assessed_at": old.get("assessed_at"),
        "previous_grade": old.get("grade"), "grade": new.get("grade"),
        "fixed": sorted(set(o) - set(n)),
        "still_open": sorted(i for i in set(o) & set(n) if i not in regressed),
        "new": sorted(set(n) - set(o)),
        "regressed": sorted(regressed),
    }
