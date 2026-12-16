"""Reader aids added to each finding after verification: a category bucket and code context.

Neither changes severity, proof or the grade.

* ``category``: a plain-language bucket (Trust, Access, Secrets…) for filtering. Mapped from
  the taxonomy class, with a few rule-level overrides where a finding's real story differs
  from its class (script injection is about untrusted input, not the pipeline as such).
* ``location.context``: up to 5 lines either side of the finding, so a reader sees it in place.
  Never for secret findings. Every line is scrubbed: known key shapes, credential-named
  assignments and long high-entropy strings are replaced by a redacted fingerprint.
"""

from __future__ import annotations

import math
import re

from .model import Finding
from .repo import Repo, redact
from .rules import SECRET_PATTERNS

# id -> label, in display order (docs/TAXONOMY.md "Categories")
CATEGORIES = {
    "trust": "Trust",
    "access": "Access",
    "secrets": "Secrets",
    "supply_chain": "Supply chain",
    "pipeline": "Pipeline",
    "ai_agents": "AI agents",
    "business_logic": "Business logic",
    "resilience": "Resilience",
    "governance": "Governance",
}
_BY_CLASS = {
    "S1": "access", "S2": "access", "S8": "access", "A1": "access", "A2": "access",
    "S3": "secrets", "G3": "secrets",
    "S5": "supply_chain", "G2": "supply_chain",
    "S6": "trust", "S9": "trust",
    "S7": "business_logic",
    "S4": "resilience", "S10": "resilience", "A3": "resilience", "A4": "resilience", "A5": "resilience",
    "A6": "resilience",
    "A9": "pipeline",
    "A7": "governance", "A8": "governance", "G1": "governance", "G4": "governance", "G5": "governance",
    "G6": "governance", "G7": "governance",
}
_BY_RULE_PREFIX = [  # first match wins
    ("A9.script_injection", "trust"), ("A9.workflow_run_artifacts", "trust"), ("A9.self_hosted_pr", "trust"),
    ("A9.secret_echo", "secrets"), ("S4.cors", "access"), ("S9.llm_uncapped_spend", "resilience"),
    ("S7.secret_in_public_env", "secrets"), ("A9.cloud_", "access"),
]

CONTEXT_LINES = 5
_MAX_LINE = 240
_NO_CONTEXT_CLASSES = {"S3", "G3", "AG11"}
_CRED_ASSIGN = re.compile(
    r"""((?:api[_-]?key|secret|token|passw(?:or)?d|pwd|private[_-]?key|credential)\w*["']?\s*[:=]\s*["']?)"""
    r"""([^"'\s,;)}{]{6,})""", re.I)
_LONG_TOKEN = re.compile(r"[A-Za-z0-9+/=_\-]{32,}")


def category(f: Finding) -> str:
    for prefix, cat in _BY_RULE_PREFIX:
        if f.rule.startswith(prefix):
            return cat
    if f.cls.startswith("AG"):
        return "ai_agents"
    return _BY_CLASS.get(f.cls, "resilience")


def _entropy(s: str) -> float:
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in (s.count(ch) for ch in set(s)))


def _is_reference(value: str) -> bool:
    """`password = os.environ[...]` names where a secret comes from; it isn't one."""
    return "redacted" in value or value.startswith(("$", "os.", "process.", "env", "settings.", "config."))


def scrub(line: str) -> str:
    """One source line, safe to show: anything that could be a credential is fingerprinted."""
    for _, _, _, pat in SECRET_PATTERNS:
        line = pat.sub(lambda m: redact(m.group(0)), line)
    line = _CRED_ASSIGN.sub(lambda m: m.group(1) + (m.group(2) if _is_reference(m.group(2)) else redact(m.group(2))), line)
    line = _LONG_TOKEN.sub(lambda m: redact(m.group(0)) if _entropy(m.group(0)) > 4.0 and not re.fullmatch(r"[a-z_]+|[A-Z_]+", m.group(0))
                           else m.group(0), line)
    return line if len(line) <= _MAX_LINE else line[:_MAX_LINE] + "…"


def add(repo: Repo, findings: list[Finding]) -> None:
    """Set category and code context on verified findings, in place."""
    for f in findings:
        f.category = category(f)
        loc = f.location
        if not loc.line or f.cls in _NO_CONTEXT_CLASSES or "secret" in f.rule.lower() or "signing_key" in f.rule:
            continue
        text = repo.text(loc.file)
        if not text:
            continue
        lines = text.splitlines()
        if not 1 <= loc.line <= len(lines):
            continue
        start = max(1, loc.line - CONTEXT_LINES)
        end = min(len(lines), loc.line + CONTEXT_LINES)
        loc.context = {"start": start, "lines": [scrub(x) for x in lines[start - 1:end]]}
