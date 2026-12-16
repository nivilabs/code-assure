"""Markdown rendering of a report: executive brief, CTO summary, findings.

The interactive web report (app/) is the primary format; this is for
PR comments, email and quick review in an editor.
"""

from __future__ import annotations

PROOF = {"proven": "PROVEN", "likely": "LIKELY", "hypothesis": "HYPOTHESIS"}


def render(r: dict) -> str:
    app, v, c = r["app"], r["verdict"], r["counts"]
    L = [f"# {app['name']}: assurance report — grade {r['grade']} ({r['score']}/100)", ""]
    L += [f"Assessed {r['assessed_at']} · commit `{app.get('commit') or 'n/a'}` · "
          f"engine {r['engine']['name']} {r['engine']['version']} (layers: {', '.join(r['engine']['layers'])}) · "
          f"stack: {', '.join(app.get('stack') or []) or 'unknown'}", ""]
    L += ["## Executive brief", "", f"**Verdict:** {v['headline']}", ""]
    L += [f"Findings: {c['critical']} critical · {c['high']} high · {c['medium']} medium · {c['low']} low "
          f"(only PROVEN findings may be Critical/High).", ""]
    L += ["**What drives the grade**", ""] + [f"- {d}" for d in r["grade_drivers"]] + [""]
    p = v.get("path_to_b") or {}
    if p:
        L += [f"**Path to grade B:** about {p['effort_days']} engineer-days ({len(p['finding_ids'])} fixes).", ""]
    focus = [sc for sc in r.get("subscores") or [] if sc.get("applicable")]
    if focus:
        L += ["## Focus scores", "", "Each explains part of the grade; its findings already count once in the main score.", "",
              "| Area | Grade | Score | Findings | What it covers |", "|---|---|---|---|---|"]
        L += [f"| {sc['title']} | {sc['grade']} | {sc['score']}/100 | {len(sc.get('finding_ids') or [])} | "
              f"{sc['explanation'].replace('|', chr(92) + '|')} |" for sc in focus] + [""]
    L += ["## Root causes (CTO view)", ""]
    for rc in r["root_causes"]:
        L += [f"### {rc['id']} — {rc['title']}",
              f"{rc['explanation']}  ",
              f"{rc['finding_count']} finding(s), {rc['proven_count']} proven, worst {rc['worst_severity']}, "
              f"~{rc['effort_days']} days. Findings: {', '.join(rc['finding_ids'][:8])}"
              + (" …" if len(rc["finding_ids"]) > 8 else ""), ""]
    L += ["## 30 / 60 / 90-day roadmap", ""]
    for k in ("30", "60", "90"):
        L += [f"**{k} days**"] + [f"- {x}" for x in r["roadmap"].get(k, [])[:20]] + [""]
    L += ["## Governance gaps", "", "| ID | Control | Status | Evidence |", "|---|---|---|---|"]
    for g in r["gaps"]:
        L.append(f"| {g['id']} | {g['title']} | {'present' if g['present'] else '**missing**'} | {g['evidence']} |")
    L.append("")
    if r.get("strengths"):
        L += ["## What's working well", ""] + [f"- {s}" for s in r["strengths"]] + [""]
    L += ["## Findings", ""]
    for f in r["findings"]:
        loc = f["location"]
        where = f"{loc['file']}" + (f":{loc['line']}" if loc.get("line") else "")
        cap = f" (proposed {f['proposed_severity']}; capped until proven)" if f.get("proposed_severity") else ""
        L += [f"### {f['id']} · {f['severity'].upper()}{cap} · {PROOF[f['proof']]}",
              f"**{f['title']}** — `{where}` · {f.get('cwe') or ''} · {f.get('owasp') or ''} · root cause {f['root_cause']}", "",
              *([f"- Tracked in: {t['repo']}#{t['number']} ({t['url']})"] if (t := f.get("ticket")) else []),
              f"- Evidence: {f['evidence']}", f"- Impact: {f['impact']}", f"- Fix: {f['fix']}",
              f"- Regression test: {f['regression_test']}", "", "Agent fix prompt:", "", "```text",
              f["agent_prompt"], "```", ""]
    L += ["## Coverage and limits", ""] + [f"- Not covered: {x}" for x in r["coverage"]["not_covered"]]
    return "\n".join(L) + "\n"
