"""Report data model, shared with the web app (app/lib/models/report.dart).

Schema id: ``nivi-assure/report@1``. Changing a field name here means changing
the Dart model too; docs/ARCHITECTURE.md documents the schema.
"""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from typing import Any

SCHEMA = "nivi-assure/report@1"

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}  # lower = worse

# Proof status (docs/TAXONOMY.md). Only PROVEN may be critical/high
# (docs/TAXONOMY.md); verifier.py enforces it.
PROVEN, LIKELY, HYPOTHESIS = "proven", "likely", "hypothesis"

# Finding ids: CA-<class>-<8 hex of sha256(rule|file|basis)>, stable across scans for audit trails.
# Reports before v0.3 used the prefix NA-; the hash is identical, so canonical_id() maps them.
ID_PREFIX = "CA-"
LEGACY_PREFIXES = ("NA-",)


def canonical_id(finding_id: str) -> str:
    """The current form of a finding id from any report version (NA-S5-1a2b3c4d -> CA-S5-1a2b3c4d)."""
    for p in LEGACY_PREFIXES:
        if finding_id.startswith(p):
            return ID_PREFIX + finding_id[len(p):]
    return finding_id


@dataclass
class Location:
    file: str
    line: int | None = None
    endpoint: str | None = None
    context: dict[str, Any] | None = None  # {"start": n, "lines": [...]}, scrubbed; set by context.py


@dataclass
class Finding:
    rule: str  # e.g. "S3.secret.stripe_live"
    cls: str  # taxonomy class, e.g. "S3"
    title: str
    severity: str  # requested severity; the verifier may cap it
    proof: str
    location: Location
    evidence: str  # always redacted
    impact: str
    fix: str
    agent_prompt: str
    regression_test: str
    cwe: str | None = None
    owasp: str | None = None
    effort_days: float = 0.5
    root_cause: str | None = None  # an A*/G* id, set by rootcause.py
    proposed_severity: str | None = None  # set by verifier when it caps
    category: str = ""  # reader bucket (Trust, Access...), set by context.py
    ticket: dict | None = None  # {repo, number, url}: the issue tracking it, set by the ticketer
    fingerprint_basis: str = ""  # stable text used to derive the id
    id: str = ""

    def finalize_id(self) -> None:
        basis = f"{self.rule}|{self.location.file}|{self.fingerprint_basis}"
        self.id = f"{ID_PREFIX}{self.cls}-{hashlib.sha256(basis.encode()).hexdigest()[:8]}"

    def to_json(self) -> dict[str, Any]:
        d = asdict(self)
        d["class"] = d.pop("cls")
        d.pop("fingerprint_basis")
        return d


@dataclass
class Gap:
    id: str  # G1..G7, A7, A8
    title: str
    present: bool  # True = the control exists (good)
    evidence: str
    why_it_matters: str


@dataclass
class Report:
    app: dict[str, Any]
    assessed_at: str
    engine: dict[str, Any]
    findings: list[Finding] = field(default_factory=list)
    gaps: list[Gap] = field(default_factory=list)
    root_causes: list[dict[str, Any]] = field(default_factory=list)
    grade: str = "?"
    score: int = 0
    grade_drivers: list[str] = field(default_factory=list)
    verdict: dict[str, Any] = field(default_factory=dict)
    roadmap: dict[str, list[str]] = field(default_factory=dict)
    compliance: list[dict[str, Any]] = field(default_factory=list)
    coverage: dict[str, Any] = field(default_factory=dict)
    strengths: list[str] = field(default_factory=list)
    subscores: list[dict[str, Any]] = field(default_factory=list)
    architecture: dict[str, Any] | None = None
    retest: dict[str, Any] | None = None

    def counts(self) -> dict[str, int]:
        c = {s: 0 for s in SEVERITIES}
        for f in self.findings:
            c[f.severity] += 1
        return c

    def to_json(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA,
            "app": self.app,
            "assessed_at": self.assessed_at,
            "engine": self.engine,
            "grade": self.grade,
            "score": self.score,
            "grade_drivers": self.grade_drivers,
            "verdict": self.verdict,
            "counts": self.counts(),
            "root_causes": self.root_causes,
            "findings": [f.to_json() for f in self.findings],
            "gaps": [asdict(g) for g in self.gaps],
            "roadmap": self.roadmap,
            "compliance": self.compliance,
            "coverage": self.coverage,
            "strengths": self.strengths,
            "subscores": self.subscores,
            "architecture": self.architecture,
            "retest": self.retest,
        }
