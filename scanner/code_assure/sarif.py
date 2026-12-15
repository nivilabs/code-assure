"""SARIF 2.1.0 output, for GitHub code scanning and IDE problem views.

Severity maps to SARIF level (critical/high → error, medium → warning,
low/info → note) and to GitHub's `security-severity` score so code scanning
sorts findings the same way the report does. Capped findings keep their
capped level; the proposed severity is in the message and properties.
"""

from __future__ import annotations

from . import __version__

LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"critical": "9.5", "high": "7.5", "medium": "5.0", "low": "2.0", "info": "0.0"}
INFO_URI = "https://github.com/nivilabs/code-assure"


def to_sarif(report: dict) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for f in report.get("findings", []):
        rid = f["rule"]
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "name": rid.replace(".", "_"),
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f.get("impact") or f["title"]},
                "help": {"text": f.get("fix", ""), "markdown": f"**Fix:** {f.get('fix', '')}\n\n"
                                                              f"**Agent prompt:**\n\n```\n{f.get('agent_prompt', '')}\n```"},
                "properties": {"tags": ["security", f["class"]] + ([f["cwe"]] if f.get("cwe") else []),
                               "security-severity": SECURITY_SEVERITY[f["severity"]]},
            }
        loc = f.get("location") or {}
        msg = f"{f['title']} [{f['severity'].upper()}, {f['proof']}]"
        if f.get("proposed_severity"):
            msg += f" (proposed {f['proposed_severity']}; capped until proven)"
        msg += f". {f.get('evidence', '')}"
        phys = {"artifactLocation": {"uri": loc.get("file") or "."}}
        if loc.get("line"):
            phys["region"] = {"startLine": int(loc["line"])}
        results.append({
            "ruleId": rid,
            "level": LEVEL[f["severity"]],
            "message": {"text": msg.strip()},
            "locations": [{"physicalLocation": phys}],
            "partialFingerprints": {"codeAssureFindingId": f["id"]},
            "properties": {"finding_id": f["id"], "proof": f["proof"], "root_cause": f.get("root_cause"),
                           "proposed_severity": f.get("proposed_severity")},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "code-assure", "version": __version__, "informationUri": INFO_URI,
                                "rules": list(rules.values())}},
            "results": results,
            "properties": {"grade": report.get("grade"), "score": report.get("score")},
        }],
    }
