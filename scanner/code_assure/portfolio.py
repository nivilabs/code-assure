"""Portfolio summary across several reports (one per app).

Mirrors app/lib/models/portfolio.dart so the terminal and the web
dashboard tell the same story.
"""

from __future__ import annotations

from .model import SCHEMA, SEVERITIES


def summarize(reports: list[dict]) -> dict:
    latest: dict[str, dict] = {}
    for r in reports:
        if r.get("schema") != SCHEMA:
            raise ValueError(f"not a code-assure report (expected {SCHEMA})")
        name = r["app"]["name"]
        if name not in latest or r.get("assessed_at", "") > latest[name].get("assessed_at", ""):
            latest[name] = r
    apps = sorted(latest.values(), key=lambda r: (r["score"], r["app"]["name"]))

    counts = {s: sum(r["counts"].get(s, 0) for r in apps) for s in SEVERITIES}
    verify_next = [
        {"app": r["app"]["name"], "id": f["id"], "title": f["title"], "severity": f["severity"],
         "proposed_severity": f["proposed_severity"], "proof": f["proof"], "location": f.get("location", {})}
        for r in apps for f in r["findings"] if f.get("proposed_severity") in ("critical", "high")
    ]
    rcs: dict[str, dict] = {}
    for r in apps:
        for rc in r.get("root_causes", []):
            p = rcs.setdefault(rc["id"], {"id": rc["id"], "title": rc["title"], "apps": [], "findings": 0,
                                          "proven": 0, "effort_days": 0.0, "worst_severity": "info"})
            p["apps"].append(r["app"]["name"])
            p["findings"] += len(rc.get("finding_ids", []))
            p["proven"] += rc.get("proven_count", 0)
            p["effort_days"] += rc.get("effort_days", 0)
            if SEVERITIES.index(rc["worst_severity"]) < SEVERITIES.index(p["worst_severity"]):
                p["worst_severity"] = rc["worst_severity"]
    gap_ids: dict[str, str] = {}
    for r in apps:
        for g in r.get("gaps", []):
            gap_ids.setdefault(g["id"], g["title"])
    gaps = [{"id": gid, "title": t,
             "missing_in": [r["app"]["name"] for r in apps
                            if any(g["id"] == gid and not g["present"] for g in r.get("gaps", []))]}
            for gid, t in gap_ids.items()]
    return {
        "apps": [{"name": r["app"]["name"], "grade": r["grade"], "score": r["score"], "counts": r["counts"],
                  "assessed_at": r.get("assessed_at", ""),
                  "top_root_cause": r["root_causes"][0]["title"] if r.get("root_causes") else None} for r in apps],
        "average_score": round(sum(r["score"] for r in apps) / len(apps), 1) if apps else 0,
        "counts": counts,
        "proven_severe": counts["critical"] + counts["high"],
        "verify_next": sorted(verify_next, key=lambda v: SEVERITIES.index(v["proposed_severity"])),
        "root_causes": sorted(rcs.values(), key=lambda p: (-len(p["apps"]), -p["findings"])),
        "gaps": gaps,
    }


def render_md(s: dict) -> str:
    n = len(s["apps"])
    c = s["counts"]
    out = [f"# code-assure portfolio — {n} apps", "",
           f"Average score **{s['average_score']}** · proven Critical/High **{s['proven_severe']}** · "
           f"verify next **{len(s['verify_next'])}** · medium {c['medium']} · low {c['low']}", "",
           "## Apps by score (worst first)", "",
           "| Grade | App | Score | C | H | M | L | Top root cause |", "|---|---|---:|---:|---:|---:|---:|---|"]
    for a in s["apps"]:
        k = a["counts"]
        out.append(f"| {a['grade']} | {a['name']} | {a['score']} | {k.get('critical', 0)} | {k.get('high', 0)} | "
                   f"{k.get('medium', 0)} | {k.get('low', 0)} | {a['top_root_cause'] or '—'} |")
    out += ["", "## Systemic root causes", "", "| Root cause | Apps | Findings (proven) | Worst |", "|---|---:|---:|---|"]
    for p in s["root_causes"]:
        out.append(f"| {p['id']} · {p['title']} | {len(p['apps'])}/{n} | {p['findings']} ({p['proven']}) | {p['worst_severity']} |")
    if s["verify_next"]:
        out += ["", "## Verify next (proposed Critical/High, not yet proven)", ""]
        for v in s["verify_next"]:
            loc = v["location"].get("file", "")
            line = v["location"].get("line")
            out.append(f"- **{v['app']}** — {v['title']} (proposed {v['proposed_severity']}, {v['proof']}) "
                       f"`{loc}{':' + str(line) if line else ''}`")
    out += ["", "## Governance controls missing", "", "| Control | Missing in |", "|---|---|"]
    for g in s["gaps"]:
        out.append(f"| {g['id']} · {g['title']} | {len(g['missing_in'])}/{n}"
                   f"{': ' + ', '.join(g['missing_in']) if g['missing_in'] and len(g['missing_in']) < n else ''} |")
    return "\n".join(out) + "\n"
