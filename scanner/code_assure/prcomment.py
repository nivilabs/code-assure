"""Pull-request comment for the GitHub Action (ADR-004 §4.5): grade delta and new findings, one comment per PR.

render()  builds the Markdown from a report with a `retest` diff against the PR's base commit.
post()    creates the comment, or updates the one it posted before (found by a hidden marker).

Public repositories get the summary only: a PR comment there is readable by anyone, so finding details
stay in code scanning, which GitHub restricts to people with write access. Scanned text is fenced and
@mentions are defused, like the ticketer's issues. Standard library only.
"""

from __future__ import annotations

import json
from pathlib import Path

from .model import SEV_RANK, canonical_id
from .tickets import GitHub, TicketError, _safe

MARKER = "<!-- code-assure:pr-comment -->"
MAX_ROWS = 20
SEV_ICON = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "⬜", "info": "⬜"}


def _row(f: dict) -> str:
    loc = f["location"]
    where = _safe(loc.get("file") or "") + (f":{loc['line']}" if loc.get("line") else "")
    sev = f["severity"] + (f" (→{f['proposed_severity']} if proven)" if f.get("proposed_severity") else "")
    title = _safe(f["title"]).replace("|", "\\|")
    return f"| {SEV_ICON.get(f['severity'], '')} {sev} | `{f['id']}` | {title} | `{where.replace('|', '')}` |"


def render(report: dict, details: bool, run_url: str | None = None) -> str:
    rt = report.get("retest") or {}
    by_id = {canonical_id(f["id"]): f for f in report["findings"]}
    new = sorted((by_id[i] for i in rt.get("new", []) if i in by_id), key=lambda f: (SEV_RANK[f["severity"]], f["id"]))
    worse = [by_id[i] for i in rt.get("regressed", []) if i in by_id]
    c = report["counts"]
    if rt:
        head = (f"**Security posture: {rt.get('previous_grade')} → {report['grade']}** ({report['score']}/100) · "
                f"{len(new)} new · {len(rt.get('fixed', []))} fixed · {len(worse)} worse")
    else:
        head = f"**Security posture: {report['grade']}** ({report['score']}/100) · base commit not scanned, so no delta"
    lines = [MARKER, "### code-assure", "", head, "",
             f"Totals: {c['critical']} critical · {c['high']} high · {c['medium']} medium · {c['low']} low. "
             f"{_safe(report['verdict'].get('headline', ''))}", ""]
    blocking = [f for f in new + worse if f["severity"] in ("critical", "high")]
    if blocking:
        lines += [f"⚠️ This PR adds or worsens **{len(blocking)} proven Critical/High** finding(s).", ""]
    if details:
        if new or worse:
            lines += ["| Severity | ID | Finding | Where |", "|---|---|---|---|"]
            lines += [_row(f) for f in (worse + new)[:MAX_ROWS]]
            if len(new) + len(worse) > MAX_ROWS:
                lines.append(f"\n…and {len(new) + len(worse) - MAX_ROWS} more in the full report.")
            lines.append("")
        elif rt:
            lines += ["No new findings. ✅", ""]
    else:
        lines += ["Details are in the **Security → Code scanning** tab (visible to people with write access): "
                  "this is a public repository, so the comment shows the summary only.", ""]
    if run_url:
        lines.append(f"Full report: the job summary of [this run]({run_url}).")
    lines.append("<sub>Severity is set by the verifier: Critical/High only with deterministic proof. "
                 "This comment is updated on every push.</sub>")
    return "\n".join(lines)


def post(gh: GitHub, pr: int, body: str) -> dict:
    """Create or update this tool's single comment on the PR. Never touches other comments."""
    ours: list[dict] = []
    for page in range(1, 11):
        _, _, items = gh.call("GET", f"/repos/{gh.repo}/issues/{pr}/comments?per_page=100&page={page}")
        items = items if isinstance(items, list) else []
        ours += [c for c in items if MARKER in (c.get("body") or "")]
        if len(items) < 100:
            break
    # Prefer the bot's own comment; anyone can paste the marker, but only the author can edit a comment.
    ours.sort(key=lambda c: (c.get("user") or {}).get("type") == "Bot")
    if ours:
        try:
            _, _, c = gh.call("PATCH", f"/repos/{gh.repo}/issues/comments/{ours[-1]['id']}", {"body": body})
            return {"action": "updated", "url": (c or {}).get("html_url")}
        except TicketError:
            pass  # not ours to edit: post a fresh one
    _, _, c = gh.call("POST", f"/repos/{gh.repo}/issues/{pr}/comments", {"body": body})
    return {"action": "created", "url": (c or {}).get("html_url")}


def from_event(report: dict, event_path: str, mode: str, token: str, server_run_url: str | None = None,
               http=None) -> dict:
    """Action entry: read the pull_request event, choose summary/full, post. Returns what happened."""
    event = json.loads(Path(event_path).read_text(encoding="utf-8"))
    pr = (event.get("pull_request") or {}).get("number")
    repo = (event.get("repository") or {}).get("full_name")
    if mode == "off" or not pr or not repo:
        return {"action": "skipped", "reason": "not a pull_request event" if mode != "off" else "comment: off"}
    private = bool((event.get("repository") or {}).get("private"))
    details = mode == "full" or (mode == "auto" and private)
    body = render(report, details, server_run_url)
    try:
        return post(GitHub(repo, token, http=http), int(pr), body) | {"details": details}
    except TicketError as e:  # e.g. fork PRs get a read-only token: warn, don't fail the check
        return {"action": "failed", "reason": str(e), "details": details}
