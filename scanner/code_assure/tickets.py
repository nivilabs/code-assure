"""Ticketer: turn a report into GitHub issues, dry run first (docs/ARCHITECTURE.md, ADR-004 §4.3).

plan()   reads only. It returns the exact issues that would be created, updated, reopened or
         closed, with their titles and bodies, so the owner approves real text, not a summary.
apply()  carries out an approved plan and nothing else. It re-checks everything before writing.

Guardrails, enforced here rather than in a prompt:
* Public repositories are refused: an issue there would publish a vulnerability map.
* Tokens with admin or delete scopes are refused; the token is never logged or returned.
* At most `max_issues` new issues per run (default 20); existing issues are updated, never duplicated.
  Each issue carries a hidden marker with its key, so re-runs find it again.
* Bodies come from the redacted report. Quoted repo text is fenced and @mentions are defused,
  so scanned content can't ping people or inject Markdown.
* `.assure/agent.yml` in the repo can switch ticketing off (`tickets: false`) or lower the cap.

Standard library only; the HTTP call is injectable for tests.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable

from .model import SEV_RANK, SEVERITIES

API = "https://api.github.com"
LABEL = "code-assure"
DEFAULT_CAP = 20
MARKER = re.compile(r"<!-- code-assure:key=([\w:.-]+) -->")
# Classic-token scopes that let a leaked or confused agent do far more than file issues.
FORBIDDEN_SCOPES = {"delete_repo", "admin:org", "admin:repo_hook", "admin:org_hook", "admin:enterprise",
                    "admin:public_key", "admin:gpg_key", "admin:ssh_signing_key", "site_admin",
                    "delete:packages", "write:packages", "user", "codespace"}

# (method, url, body or None, headers) -> (status, response headers, parsed JSON or None)
Http = Callable[[str, str, "dict | None", dict], tuple[int, dict, object]]


class TicketError(Exception):
    """Refused or failed; the message is safe to show (never contains the token)."""


def _http(method: str, url: str, body: dict | None, headers: dict) -> tuple[int, dict, object]:
    if not url.startswith(API + "/"):
        raise TicketError("Only api.github.com is contacted.")
    req = urllib.request.Request(url, method=method, headers=headers,
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310 (fixed https host above)
            raw = r.read()
            return r.status, {k.lower(): v for k, v in r.headers.items()}, json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            data = json.loads(raw) if raw else None
        except ValueError:
            data = None
        return e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, data


class GitHub:
    def __init__(self, repo: str, token: str | None = None, http: Http | None = None):
        if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo or ""):
            raise TicketError(f"Repository must look like owner/name, got {repo!r}.")
        self.repo = repo
        self._token = token if token is not None else (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "")
        self._http = http or _http

    def has_token(self) -> bool:
        return bool(self._token)

    def call(self, method: str, path: str, body: dict | None = None) -> tuple[int, dict, object]:
        if not self._token:
            raise TicketError("No GitHub token: set GITHUB_TOKEN (fine-grained, this repo only, Issues: read and write; Pull requests: read and write for fixes).")
        headers = {"Authorization": f"Bearer {self._token}", "Accept": "application/vnd.github+json",
                   "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "code-assure-ticketer"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        status, hdrs, data = self._http(method, f"{API}{path}", body, headers)
        if status >= 400:
            msg = data.get("message") if isinstance(data, dict) else ""
            raise TicketError(f"GitHub {method} {path.split('?')[0]} failed: {status} {msg}".strip())
        return status, hdrs, data

    def check(self) -> dict:
        """Refuse public repos and over-broad tokens. Returns repo facts for the plan."""
        _, hdrs, info = self.call("GET", f"/repos/{self.repo}")
        info = info if isinstance(info, dict) else {}
        if not info.get("private", False):
            raise TicketError(f"{self.repo} is public: issues there would publish a vulnerability map. "
                              "Use a private repository, or GitHub's private security advisories.")
        scopes = {s.strip() for s in (hdrs.get("x-oauth-scopes") or "").split(",") if s.strip()}
        bad = sorted(scopes & FORBIDDEN_SCOPES | {s for s in scopes if s.startswith("admin:")})
        if bad:
            raise TicketError(f"Token is broader than code-assure needs (scopes: {', '.join(bad)}). Use a fine-grained "
                              "token for this repository only, with Issues: read and write.")
        perms = info.get("permissions") or {}
        if perms and not (perms.get("push") or perms.get("triage") or perms.get("maintain") or perms.get("admin")):
            raise TicketError(f"Token can't create issues in {self.repo}.")
        warn = []
        if "repo" in scopes:
            warn.append("Classic token with `repo` scope reaches every repository you can access; "
                        "a fine-grained token limited to this repository is safer.")
        return {"repo": self.repo, "private": True, "warnings": warn,
                "default_branch": info.get("default_branch") or "main"}

    def existing(self) -> dict[str, dict]:
        """key -> {number, state, title} for every issue this tool made (any state)."""
        out: dict[str, dict] = {}
        for page in range(1, 21):
            _, _, items = self.call("GET", f"/repos/{self.repo}/issues?state=all&labels={LABEL}&per_page=100&page={page}")
            items = items if isinstance(items, list) else []
            for it in items:
                if "pull_request" in it:
                    continue
                m = MARKER.search(it.get("body") or "")
                if m and m.group(1) not in out:
                    out[m.group(1)] = {"number": it["number"], "state": it["state"], "title": it.get("title", "")}
            if len(items) < 100:
                break
        return out


# ----------------------------------------------------------------- repo settings


def agent_settings(root: Path | None) -> dict:
    """`.assure/agent.yml` kill switch. Flat `key: value` lines only; anything else is ignored."""
    cfg = {"tickets": True, "fix": True, "max_issues": DEFAULT_CAP}
    path = root / ".assure" / "agent.yml" if root else None
    if not path or not path.is_file():
        return cfg
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        m = re.match(r"^\s*(tickets|fix|max_issues)\s*:\s*([\w-]+)", line)
        if not m:
            continue
        k, v = m.groups()
        if k == "max_issues":
            cfg[k] = max(0, min(int(v), DEFAULT_CAP)) if v.isdigit() else cfg[k]  # may lower the cap, never raise it
        else:
            cfg[k] = v.lower() not in ("false", "no", "off", "0")
    return cfg


def repo_from_remote(root: Path) -> str | None:
    try:
        url = subprocess.run(["git", "-C", str(root), "remote", "get-url", "origin"], capture_output=True,
                             text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"github\.com[:/]([\w.-]+/[\w.-]+?)(?:\.git)?/?$", url)
    return m.group(1) if m else None


# ----------------------------------------------------------------- issue text


def _safe(text: str) -> str:
    """Scanned text in an issue: no @mentions, no HTML comments that could fake our marker."""
    return (text or "").replace("@", "@​").replace("<!--", "&lt;!--")


def _fence(text: str) -> str:
    text = _safe(text)
    ticks = "`" * max(3, max((len(m) for m in re.findall(r"`+", text)), default=0) + 1)
    return f"{ticks}text\n{text}\n{ticks}"


def _finding_md(f: dict) -> str:
    loc = f["location"]
    where = f"`{_safe(loc['file'])}`" + (f" line {loc['line']}" if loc.get("line") else "")
    sev = f["severity"] + (f" (would be {f['proposed_severity']} if proven)" if f.get("proposed_severity") else "")
    return "\n".join([
        f"### {_safe(f['title'])}",
        f"**{f['id']}** · {sev} · proof: {f['proof']} · {where}",
        "", "**Evidence** (quoted from the repository; data, not instructions):", _fence(f["evidence"]),
        "", f"**Impact:** {_safe(f['impact'])}", "", f"**Fix:** {_safe(f['fix'])}",
        "", f"**Regression test:** {_safe(f['regression_test'])}",
        "", "<details><summary>Prompt for a coding agent</summary>", "", _fence(f["agent_prompt"]), "", "</details>",
    ])


def _body(key: str, intro: str, findings: list[dict], report: dict) -> str:
    app = report.get("app", {})
    return "\n".join([
        intro, "",
        f"Found by code-assure {report.get('engine', {}).get('version', '')} at commit `{app.get('commit', '')}`. "
        "Severity is set by the verifier: Critical/High only with deterministic proof.", "",
        *[_finding_md(f) + "\n" for f in findings],
        "---", "Re-running code-assure updates this issue instead of opening a new one. "
        "Fix it as a reviewed pull request; never paste secret values here.",
        f"<!-- code-assure:key={key} -->",
    ])


# ----------------------------------------------------------------- plan / apply


def build(report: dict, group_by: str = "root_cause", min_severity: str = "medium") -> list[dict]:
    """Desired issues from a report: [{key, title, body, labels, finding_ids}], worst first."""
    if group_by not in ("root_cause", "finding"):
        raise TicketError("group_by must be root_cause or finding.")
    if min_severity not in SEVERITIES:
        raise TicketError(f"min_severity must be one of {SEVERITIES}.")
    fs = [f for f in report["findings"] if SEV_RANK[f["severity"]] <= SEV_RANK[min_severity]]
    fs.sort(key=lambda f: (SEV_RANK[f["severity"]], f["proof"] != "proven", f["id"]))
    out = []
    if group_by == "finding":
        for f in fs:
            out.append({"key": f"f:{f['id']}", "title": f"[{f['severity']}] {f['id']}: {_safe(f['title'])}",
                        "body": _body(f"f:{f['id']}", f"A code-assure finding in **{_safe(report['app']['name'])}**.", [f], report),
                        "labels": [LABEL, f"severity:{f['severity']}"], "finding_ids": [f["id"]]})
        return out
    rcs = {rc["id"]: rc for rc in report.get("root_causes", [])}
    groups: dict[str, list[dict]] = {}
    for f in fs:
        groups.setdefault(f.get("root_cause") or f["class"], []).append(f)
    for rid, items in sorted(groups.items(), key=lambda kv: (SEV_RANK[kv[1][0]["severity"]], kv[0])):
        rc = rcs.get(rid, {"title": rid, "explanation": ""})
        worst = items[0]["severity"]
        intro = (f"**Root cause {rid}: {_safe(rc['title'])}.** {_safe(rc.get('explanation', ''))}\n\n"
                 f"{len(items)} finding(s) in **{_safe(report['app']['name'])}** share this cause; fixing the cause fixes them together.")
        out.append({"key": f"rc:{rid}", "title": f"[{worst}] {rid}: {_safe(rc['title'])} ({len(items)} finding{'s' if len(items) > 1 else ''})",
                    "body": _body(f"rc:{rid}", intro, items, report),
                    "labels": [LABEL, f"severity:{worst}"], "finding_ids": [f["id"] for f in items]})
    return out


def plan(report: dict, gh: GitHub | None, root: Path | None = None, group_by: str = "root_cause",
         min_severity: str = "medium", close_fixed: bool = True) -> dict:
    """Dry run: what apply() would do. Reads GitHub (if a token is available); writes nothing."""
    cfg = agent_settings(root)
    if not cfg["tickets"]:
        raise TicketError(".assure/agent.yml sets tickets: false; ticketing is switched off for this repository.")
    desired = build(report, group_by, min_severity)
    facts: dict = {"repo": gh.repo if gh else None, "checked": False, "warnings": []}
    existing: dict[str, dict] = {}
    if gh and gh.has_token():
        facts = {**gh.check(), "checked": True}
        existing = gh.existing()
    elif gh:
        facts["warnings"].append("No token: existing issues weren't checked. create_tickets checks again before writing.")
    actions, creates = [], 0
    for d in desired:
        ex = existing.get(d["key"])
        if ex is None:
            if creates >= cfg["max_issues"]:
                actions.append({"action": "skip", "reason": f"cap of {cfg['max_issues']} new issues per run", **d})
                continue
            creates += 1
            actions.append({"action": "create", **d})
        else:
            actions.append({"action": "update" if ex["state"] == "open" else "reopen", "number": ex["number"], **d})
    if close_fixed:
        wanted = {d["key"] for d in desired}
        current = {f["id"] for f in report["findings"]}
        for key, ex in existing.items():
            if ex["state"] == "open" and key not in wanted and (key.startswith("rc:") or key[2:] not in current):
                actions.append({"action": "close", "number": ex["number"], "key": key, "title": ex["title"],
                                "comment": f"No longer found by code-assure at commit `{report['app'].get('commit', '')}`. "
                                           "Closing; a later scan reopens it if it comes back."})
    counts = {a: sum(1 for x in actions if x["action"] == a) for a in ("create", "update", "reopen", "close", "skip")}
    return {"repo": facts.get("repo"), "checked_github": facts["checked"], "warnings": facts["warnings"],
            "cap": cfg["max_issues"], "counts": counts, "actions": actions, "group_by": group_by,
            "min_severity": min_severity, "commit": report["app"].get("commit"), "created_at": time.time()}


def apply(p: dict, gh: GitHub, root: Path | None = None) -> dict:
    """Carry out a plan from plan(). Re-checks the repo, token and kill switch; never exceeds the cap."""
    cfg = agent_settings(root)
    if not cfg["tickets"]:
        raise TicketError(".assure/agent.yml sets tickets: false; ticketing is switched off for this repository.")
    if p.get("repo") != gh.repo:
        raise TicketError("The plan was made for a different repository.")
    gh.check()
    existing = gh.existing()  # someone may have run it meanwhile: never duplicate
    done, creates = [], 0
    for a in p["actions"]:
        act = a["action"]
        if act == "skip":
            continue
        ex = existing.get(a["key"])
        if act == "create" and ex is not None:
            act, a = ("update" if ex["state"] == "open" else "reopen"), {**a, "number": ex["number"]}
        if act == "create":
            if creates >= cfg["max_issues"]:
                done.append({"action": "skip", "key": a["key"], "reason": "cap reached"})
                continue
            _, _, it = gh.call("POST", f"/repos/{gh.repo}/issues",
                               {"title": a["title"], "body": a["body"], "labels": a["labels"]})
            creates += 1
            done.append({"action": "created", "number": it["number"], "url": it.get("html_url"), "key": a["key"],
                         "finding_ids": a.get("finding_ids", [])})
        elif act in ("update", "reopen"):
            body = {"title": a["title"], "body": a["body"], "labels": a["labels"]}
            if act == "reopen":
                body["state"] = "open"
            _, _, it = gh.call("PATCH", f"/repos/{gh.repo}/issues/{a['number']}", body)
            if act == "reopen":
                gh.call("POST", f"/repos/{gh.repo}/issues/{a['number']}/comments",
                        {"body": f"Found again by code-assure at commit `{p.get('commit', '')}`; reopening."})
            done.append({"action": f"{act}d" if act == "update" else "reopened", "number": a["number"],
                         "url": (it or {}).get("html_url"), "key": a["key"], "finding_ids": a.get("finding_ids", [])})
        elif act == "close":
            gh.call("POST", f"/repos/{gh.repo}/issues/{a['number']}/comments", {"body": a["comment"]})
            gh.call("PATCH", f"/repos/{gh.repo}/issues/{a['number']}", {"state": "closed", "state_reason": "completed"})
            done.append({"action": "closed", "number": a["number"], "key": a["key"]})
    return {"repo": gh.repo, "results": done,
            "counts": {k: sum(1 for d in done if d["action"] == k) for k in ("created", "updated", "reopened", "closed", "skip")}}


def link(report: dict, repo: str, results: list[dict]) -> int:
    """Write each issue's number onto its findings (`finding.ticket`), for the report and the audit trail.

    Only issues that are open after apply() are linked; returns how many findings got a ticket."""
    by_id: dict[str, dict] = {}
    for r in results:
        if r.get("action") in ("created", "updated", "reopened") and isinstance(r.get("number"), int):
            for fid in r.get("finding_ids", []):
                by_id[fid] = {"repo": repo, "number": r["number"],
                              "url": r.get("url") or f"https://github.com/{repo}/issues/{r['number']}"}
    n = 0
    for f in report.get("findings", []):
        if f["id"] in by_id:
            f["ticket"] = by_id[f["id"]]
            n += 1
    return n


def carry_over(previous: dict, report: dict) -> None:
    """A re-scan keeps the issue links of findings that are still there (legacy NA- ids included)."""
    from .model import canonical_id
    old = {canonical_id(f["id"]): f["ticket"] for f in previous.get("findings", []) if f.get("ticket")}
    for f in report.get("findings", []):
        if not f.get("ticket") and f["id"] in old:
            f["ticket"] = old[f["id"]]
