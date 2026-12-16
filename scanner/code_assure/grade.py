"""Grade, verdict, roadmap and compliance mapping (docs/TAXONOMY.md, §5.2).

The grade must be explainable and reproducible: it is a pure function of the
verified findings and gaps, and the drivers list says exactly where the
points went.
"""

from __future__ import annotations

from collections import defaultdict

from .model import PROVEN, SEV_RANK, Finding, Gap

PENALTY = {"critical": 30, "high": 15, "medium": 4, "low": 1, "info": 0}
LOW_CAP = 8  # many small findings must not outweigh one real problem
GAP_PENALTY = 2
# Calibrated confidence (docs/TAXONOMY.md): a hypothesis costs a quarter of a proven issue.
CONFIDENCE = {"proven": 1.0, "likely": 0.6, "hypothesis": 0.25}
BANDS = [(90, "A"), (80, "B"), (68, "C"), (50, "D"), (0, "F")]


def _penalties(findings: list[Finding], gaps: list[Gap]) -> dict[str, float]:
    by_rc: dict[str, float] = defaultdict(float)
    low_total = 0.0
    for f in findings:
        p = PENALTY[f.severity] * CONFIDENCE[f.proof]
        if f.severity == "low":
            p = min(p, max(0.0, LOW_CAP - low_total))
            low_total += p
        by_rc[f.root_cause or f.cls] += p
    for g in gaps:
        if not g.present:
            by_rc[g.id] += GAP_PENALTY
    return by_rc


def grade(findings: list[Finding], gaps: list[Gap], rc_titles: dict[str, str]) -> tuple[str, int, list[str]]:
    by_rc = _penalties(findings, gaps)
    score = max(0, round(100 - sum(by_rc.values())))
    letter = next(l for floor, l in BANDS if score >= floor)
    # hard ceilings: proven severe findings cap the grade regardless of score
    if any(f.severity == "critical" and f.proof == PROVEN for f in findings):
        letter = max(letter, "D")
    elif any(f.severity == "high" and f.proof == PROVEN for f in findings):
        letter = max(letter, "C")
    drivers = [f"{rc_titles.get(rc, rc)} ({rc}): −{round(p)} points"
               for rc, p in sorted(by_rc.items(), key=lambda kv: -kv[1]) if p >= 1][:5]
    return letter, score, drivers


def subscore(sid: str, title: str, explanation: str, findings: list[Finding], rules: tuple[str, ...],
             applicable: bool, prefixes: tuple[str, ...] = ()) -> dict:
    """A focused score over one area (e.g. Pipeline), same formula as the main
    grade but over that area's findings only, without governance gaps. It
    explains a part of the grade; it doesn't add to it (those findings already
    count in the main score)."""
    mine = [f for f in findings if f.rule in rules or (prefixes and f.rule.startswith(prefixes))]
    letter, score, _ = grade(mine, [], {})
    return {"id": sid, "title": title, "explanation": explanation, "applicable": applicable,
            "score": score if applicable else None, "grade": letter if applicable else None,
            "finding_ids": [f.id for f in sorted(mine, key=lambda f: SEV_RANK[f.severity])]}


def verdict(findings: list[Finding], letter: str) -> dict:
    proven_severe = [f for f in findings if f.proof == PROVEN and f.severity in ("critical", "high")]
    likely_severe = [f for f in findings if f.proposed_severity in ("critical", "high")]
    if proven_severe:
        head = f"Not ready: {len(proven_severe)} proven Critical/High issue(s) must be fixed before customer data or launch."
        ship = False
    elif likely_severe:
        head = (f"Conditionally ready: no proven Critical/High, but {len(likely_severe)} issue(s) would be "
                f"Critical/High if an L3 probe confirms them. Confirm or fix before enterprise sign-off.")
        ship = letter in ("A", "B", "C")
    else:
        head = "Ready, with the hygiene items below on the roadmap."
        ship = True
    return {"ship": ship, "headline": head,
            "proven_severe": len(proven_severe), "unconfirmed_severe": len(likely_severe)}


def path_to(target: str, findings: list[Finding], gaps: list[Gap]) -> dict:
    """Greedy: fix the highest-penalty-per-day findings until the score reaches the target band."""
    floor = dict((l, f) for f, l in BANDS)[target]
    score = 100 - sum(_penalties(findings, gaps).values())
    todo = sorted(findings, key=lambda f: -PENALTY[f.severity] / max(f.effort_days, 0.1))
    picked, days = [], 0.0
    for f in todo:
        if score >= floor and not (f.proof == PROVEN and f.severity in ("critical", "high")):
            continue
        score += PENALTY[f.severity] * CONFIDENCE[f.proof]
        picked.append(f.id)
        days += f.effort_days
    return {"target": target, "finding_ids": picked, "effort_days": round(days, 1)}


def roadmap(findings: list[Finding], gaps: list[Gap]) -> dict[str, list[str]]:
    def line(f: Finding) -> str:
        return f"{f.id} — {f.title} (~{f.effort_days:g}d)"
    d30 = [line(f) for f in findings if f.severity in ("critical", "high") or (f.severity == "medium" and f.proof == PROVEN)]
    d60 = [line(f) for f in findings if f.severity == "medium" and f.proof != PROVEN]
    d90 = [line(f) for f in findings if f.severity in ("low", "info")]
    d90 += [f"{g.id} — establish: {g.title}" for g in gaps if not g.present]
    return {"30": d30, "60": d60, "90": d90}


# OWASP Top 10 (2021), OWASP LLM Top 10 (2025), SOC 2 TSC, ISO 27001:2022 Annex A
CONTROLS = {
    "S1": [("OWASP Top 10", "A01:2021 Broken Access Control"), ("SOC 2", "CC6.1 Logical access"), ("ISO 27001", "A.8.3 Information access restriction")],
    "S2": [("OWASP Top 10", "A01:2021 Broken Access Control"), ("SOC 2", "CC6.1 Logical access")],
    "S3": [("OWASP Top 10", "A07:2021 Identification & Authentication Failures"), ("SOC 2", "CC6.1 Logical access"), ("ISO 27001", "A.5.17 Authentication information")],
    "S4": [("OWASP Top 10", "A05:2021 Security Misconfiguration"), ("SOC 2", "CC7.1 Configuration monitoring"), ("ISO 27001", "A.8.9 Configuration management")],
    "S5": [("OWASP Top 10", "A06:2021 Vulnerable & Outdated Components"), ("SOC 2", "CC8.1 Change management"), ("ISO 27001", "A.8.28 Secure coding")],
    "S6": [("OWASP Top 10", "A03:2021 Injection"), ("ISO 27001", "A.8.28 Secure coding")],
    "S7": [("OWASP Top 10", "A08:2021 Software & Data Integrity Failures"), ("PCI DSS", "6.2 Bespoke software security")],
    "S8": [("OWASP Top 10", "A07:2021 Identification & Authentication Failures"), ("ISO 27001", "A.8.5 Secure authentication")],
    "S9": [("OWASP LLM Top 10", "LLM10:2025 Unbounded Consumption"), ("SOC 2", "A1.1 Capacity")],
    "S10": [("OWASP Top 10", "A04:2021 Insecure Design"), ("SOC 2", "A1.1 Capacity")],
    "A7": [("OWASP Top 10", "A09:2021 Security Logging & Monitoring Failures"), ("SOC 2", "CC7.2 System monitoring"), ("ISO 27001", "A.8.15 Logging")],
    "A4": [("OWASP Top 10", "A09:2021 Security Logging & Monitoring Failures"), ("ISO 27001", "A.8.16 Monitoring activities")],
    "A9": [("OWASP Top 10", "A08:2021 Software & Data Integrity Failures"), ("SOC 2", "CC8.1 Change management"), ("ISO 27001", "A.8.32 Change management")],
    # Agentic controls (docs/TAXONOMY.md AG1-AG11) map to the OWASP Top 10 for LLM Applications 2025.
    **{c: [("OWASP LLM Top 10", "LLM06:2025 Excessive Agency")] for c in ("AG1", "AG2", "AG7", "AG9")},
    "AG3": [("OWASP LLM Top 10", "LLM01:2025 Prompt Injection"), ("OWASP LLM Top 10", "LLM06:2025 Excessive Agency")],
    "AG4": [("OWASP LLM Top 10", "LLM05:2025 Improper Output Handling"), ("OWASP Top 10", "A03:2021 Injection")],
    "AG5": [("OWASP LLM Top 10", "LLM03:2025 Supply Chain")],
    "AG6": [("OWASP LLM Top 10", "LLM08:2025 Vector and Embedding Weaknesses"), ("SOC 2", "CC6.1 Logical access")],
    "AG8": [("OWASP LLM Top 10", "LLM10:2025 Unbounded Consumption")],
    "AG10": [("OWASP LLM Top 10", "LLM05:2025 Improper Output Handling")],
    "AG11": [("OWASP LLM Top 10", "LLM02:2025 Sensitive Information Disclosure")],
}


def compliance(findings: list[Finding]) -> list[dict]:
    rows: dict[tuple[str, str], list[str]] = defaultdict(list)
    for f in findings:
        for fw, ctl in CONTROLS.get(f.cls, []):
            if f.severity != "info":
                rows[(fw, ctl)].append(f.id)
    out = []
    for (fw, ctl), ids in sorted(rows.items()):
        out.append({"framework": fw, "control": ctl, "status": "gap", "finding_ids": ids})
    # controls with no findings in scope are reported as "no issues found by L1", not "pass"
    covered = {k for k in rows}
    for cls, ctrls in CONTROLS.items():
        for fw, ctl in ctrls:
            if (fw, ctl) not in covered:
                covered.add((fw, ctl))
                out.append({"framework": fw, "control": ctl, "status": "no_l1_findings", "finding_ids": []})
    return out
