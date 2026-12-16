"""Root-cause clustering (docs/TAXONOMY.md: causes over counts).

L1 maps each finding to its root cause deterministically. Phase 2 adds the
L2 reasoning layer, which may *propose* a different cluster; it never changes
severity or proof.
"""

from __future__ import annotations

from collections import defaultdict

from .model import SEV_RANK, Finding, Gap

# The executive-language description of each root cause (docs/TAXONOMY.md).
ROOT_CAUSES = {
    "A1": ("The frontend is the backend",
           "Data access and business rules are enforced in the client or in BaaS rules nobody reviews, so every new feature can leak data."),
    "A2": ("No real tenancy model",
           "Customer isolation is a convention rather than something the platform enforces; one mistake exposes one customer to another."),
    "A3": ("Logic duplicated instead of centralised",
           "Validation and error handling are re-implemented per file, so a fix lands in some places and not others."),
    "A4": ("Fail-open error handling and configuration",
           "When something goes wrong or a setting is missing, the code carries on instead of stopping, so controls silently switch off."),
    "A5": ("Missing data invariants",
           "Fields the security logic relies on are not guaranteed to exist, so checks pass by accident."),
    "A6": ("Unbounded cost and abuse",
           "Expensive operations (AI calls, sign-ups, uploads) have no per-user limits: one user can run up the bill or the abuse."),
    "A9": ("Delivery pipeline and agents hold production authority",
           "Changes, including agent-authored ones, reach production without a human gate, and CI/agents hold broad credentials."),
    "AG": ("Agents act with more authority than their inputs justify",
           "AI agents hold tools, data and credentials beyond what each task needs, without approval, limits or a trail, "
           "so one manipulated input can make them act."),
    "A7": ("No security observability",
           "Audit logs are off or short-lived, so nobody can tell who read or changed what after an incident."),
    "G2": ("No supply-chain control",
           "Dependency versions float and there is no bill of materials, so builds can silently change underneath you."),
    "G3": ("Secrets are not managed",
           "Credentials live in code or files instead of a secret manager, and nothing forces rotation after exposure."),
}

DEFAULT_BY_CLASS = {
    "S1": "A1", "S2": "A1", "S3": "G3", "S4": "A4", "S5": "G2", "S6": "A3",
    "S7": "A1", "S8": "A1", "S9": "A6", "S10": "A6", "A4": "A4", "A9": "A9",
    **{f"AG{i}": "AG" for i in range(1, 12)},
}


def assign(findings: list[Finding]) -> None:
    for f in findings:
        if not f.root_cause:
            f.root_cause = DEFAULT_BY_CLASS.get(f.cls, f.cls)


def cluster(findings: list[Finding], gaps: list[Gap]) -> list[dict]:
    groups: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        groups[f.root_cause or "?"].append(f)
    missing = {g.id for g in gaps if not g.present}
    out = []
    for rc, fs in groups.items():
        title, why = ROOT_CAUSES.get(rc, (rc, ""))
        worst = min(fs, key=lambda f: SEV_RANK[f.severity]).severity
        related_gaps = [g for g in missing if g.startswith(rc[:2]) or (rc == "A9" and g == "G4")]
        out.append({
            "id": rc, "title": title, "explanation": why,
            "worst_severity": worst,
            "finding_ids": [f.id for f in sorted(fs, key=lambda f: SEV_RANK[f.severity])],
            "finding_count": len(fs),
            "proven_count": sum(1 for f in fs if f.proof == "proven"),
            "related_gaps": sorted(related_gaps),
            "effort_days": round(sum(f.effort_days for f in fs), 1),
        })
    out.sort(key=lambda r: (SEV_RANK[r["worst_severity"]], -r["finding_count"]))
    return out
