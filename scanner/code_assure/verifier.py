"""The verifier: the only component allowed to emit Critical or High.

docs/TAXONOMY.md: an analyzer (or, later, an LLM agent) may
only *propose* a severity. A Critical/High survives here only when the proof
status is PROVEN. Anything else is capped at Medium and keeps the proposed
severity in ``proposed_severity`` so the report can say "would be Critical if
proven".
"""

from __future__ import annotations

from .model import PROVEN, SEV_RANK, SEVERITIES, Finding

CAP_UNPROVEN = "medium"


def verify(findings: list[Finding]) -> list[Finding]:
    seen: dict[str, Finding] = {}
    for f in findings:
        if f.severity not in SEVERITIES:
            raise ValueError(f"unknown severity {f.severity!r} from rule {f.rule}")
        if f.proof != PROVEN and SEV_RANK[f.severity] < SEV_RANK[CAP_UNPROVEN]:
            f.proposed_severity = f.severity
            f.severity = CAP_UNPROVEN
        f.finalize_id()
        # identical fingerprint from two rules/locations: keep the worse one
        prev = seen.get(f.id)
        if prev is None or SEV_RANK[f.severity] < SEV_RANK[prev.severity]:
            seen[f.id] = f
    return sorted(seen.values(), key=lambda f: (SEV_RANK[f.severity], f.cls, f.location.file))
