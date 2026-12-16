"""Command line: ``code-assure scan PATH`` / ``diff OLD NEW`` / ``portfolio R1.json R2.json ...`` / ``tickets R.json``."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .engine import assess, diff
from .markdown import render
from .portfolio import render_md, summarize
from .sarif import to_sarif
from . import prcomment, tickets

FAIL_LEVELS = ["critical", "high", "medium", "low"]


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    ap = argparse.ArgumentParser(prog="code-assure", description="Assurance scan for LLM-coded repositories.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="run the L1 assessment on a local repository")
    s.add_argument("path")
    s.add_argument("--name", help="display name of the app")
    s.add_argument("-o", "--out", help="write the JSON report here (open it in the web app)")
    s.add_argument("--md", help="also write a Markdown report here")
    s.add_argument("--sarif", help="also write SARIF 2.1.0 here (GitHub code scanning)")
    s.add_argument("--previous", help="earlier JSON report of the same app: adds a re-test diff")
    s.add_argument("--posture", action="append", metavar="FILE",
                   help="hosting or cloud export to assess too: Cloudflare token JSON or Token Summary text, or GCP/AWS/Azure "
                        "CLI JSON (docs/CLOUD_POSTURE.md); repeatable")
    s.add_argument("--online", action="store_true",
                   help="also check dependencies against OSV.dev and the public registries "
                        "(sends package names and versions, never code)")
    s.add_argument("--fail-on", choices=FAIL_LEVELS, help="exit 1 if a finding at or above this severity exists (CI gate)")
    d = sub.add_parser("diff", help="re-test diff between two JSON reports")
    d.add_argument("old")
    d.add_argument("new")
    pf = sub.add_parser("portfolio", help="summarise several JSON reports (one per app)")
    pf.add_argument("reports", nargs="+")
    pf.add_argument("--md", help="write the Markdown summary here instead of printing it")
    pf.add_argument("--json", dest="json_out", help="also write the summary as JSON here")
    t = sub.add_parser("tickets", help="plan GitHub issues for a JSON report (dry run unless --apply)")
    t.add_argument("report")
    t.add_argument("--repo", help="owner/name (must be private); default: the github.com remote of --path")
    t.add_argument("--path", default=".", help="the assessed repository (for its remote and .assure/agent.yml)")
    t.add_argument("--group-by", choices=["root_cause", "finding"], default="root_cause")
    t.add_argument("--min-severity", choices=["critical", "high", "medium", "low", "info"], default="medium")
    t.add_argument("--no-close", action="store_true", help="don't close issues whose findings are gone")
    t.add_argument("--apply", action="store_true",
                   help="create/update the issues shown in the plan and write their numbers into the report")
    pc = sub.add_parser("pr-comment", help="post the grade delta and new findings on a pull request (GitHub Action)")
    pc.add_argument("report", help="JSON report with a re-test diff against the PR's base (scan --previous)")
    pc.add_argument("--event", default=os.environ.get("GITHUB_EVENT_PATH"), help="pull_request event JSON")
    pc.add_argument("--mode", choices=["auto", "full", "summary", "off"], default="auto",
                    help="auto: details in private repos, summary in public ones (default)")
    pc.add_argument("--print", dest="print_only", action="store_true", help="print the comment, don't post it")
    a = ap.parse_args(argv)

    if a.cmd == "pr-comment":
        return _pr_comment(a)
    if a.cmd == "tickets":
        return _tickets(a)

    if a.cmd == "portfolio":
        paths = [q for pat in a.reports for q in (sorted(map(str, Path().glob(pat))) if any(ch in pat for ch in "*?[") else [pat])]
        try:
            summary = summarize([_load(q) for q in paths])
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        md = render_md(summary)
        if a.json_out:
            Path(a.json_out).write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
        if a.md:
            Path(a.md).write_text(md, encoding="utf-8")
        else:
            print(md)
        return 0

    if a.cmd == "diff":
        print(json.dumps(diff(_load(a.old), _load(a.new)), indent=2))
        return 0

    report = assess(a.path, a.name, a.posture, online=a.online).to_json()
    if a.previous:
        prev = _load(a.previous)
        report["retest"] = diff(prev, report)
        tickets.carry_over(prev, report)  # still-open findings keep their issue numbers
    blob = json.dumps(report, indent=2, ensure_ascii=False)
    if a.out:
        Path(a.out).write_text(blob, encoding="utf-8")
    if a.md:
        Path(a.md).write_text(render(report), encoding="utf-8")
    if a.sarif:
        Path(a.sarif).write_text(json.dumps(to_sarif(report), indent=2, ensure_ascii=False), encoding="utf-8")
    c = report["counts"]
    print(f"{report['app']['name']}: grade {report['grade']} ({report['score']}/100) — "
          f"{c['critical']} critical, {c['high']} high, {c['medium']} medium, {c['low']} low; "
          f"{len(report['root_causes'])} root causes. {report['verdict']['headline']}", file=sys.stderr)
    for e in report["engine"]["analyzer_errors"]:
        print(f"  analyzer error: {e}", file=sys.stderr)
    if not a.out and not a.md and not a.sarif:
        print(blob)
    if a.fail_on:
        limit = FAIL_LEVELS.index(a.fail_on)
        if any(c[s] for s in FAIL_LEVELS[: limit + 1]):
            return 1
    return 0


def _load(p: str) -> dict:
    return json.loads(Path(p).read_text(encoding="utf-8"))



def _tickets(a: argparse.Namespace) -> int:
    report = _load(a.report)
    root = Path(a.path).resolve()
    repo = a.repo or tickets.repo_from_remote(root)
    if not repo:
        print("error: no GitHub repository; pass --repo owner/name", file=sys.stderr)
        return 2
    try:
        gh = tickets.GitHub(repo)
        plan = tickets.plan(report, gh, root, a.group_by, a.min_severity, not a.no_close)
        for w in plan["warnings"]:
            print(f"warning: {w}", file=sys.stderr)
        for act in plan["actions"]:
            num = f" #{act['number']}" if act.get("number") else ""
            print(f"{act['action']:>7}{num}  {act['title']}")
        c = plan["counts"]
        print(f"\n{repo}: {c['create']} to create, {c['update']} to update, {c['reopen']} to reopen, "
              f"{c['close']} to close, {c['skip']} over the cap of {plan['cap']}.", file=sys.stderr)
        if not a.apply:
            print("Dry run: nothing written. Re-run with --apply to file these issues.", file=sys.stderr)
            return 0
        out = tickets.apply(plan, gh, root)
    except tickets.TicketError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    for r in out["results"]:
        print(f"{r['action']:>8} #{r.get('number', '')}  {r.get('url') or ''}")
    n = tickets.link(report, repo, out["results"])
    Path(a.report).write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Linked {n} findings to their issues in {a.report}.", file=sys.stderr)
    return 0


def _pr_comment(a: argparse.Namespace) -> int:
    report = _load(a.report)
    if a.print_only:
        print(prcomment.render(report, details=a.mode != "summary"))
        return 0
    if not a.event:
        print("error: --event (or GITHUB_EVENT_PATH) is required", file=sys.stderr)
        return 2
    env = os.environ
    run_url = (f"{env['GITHUB_SERVER_URL']}/{env['GITHUB_REPOSITORY']}/actions/runs/{env['GITHUB_RUN_ID']}"
               if all(k in env for k in ("GITHUB_SERVER_URL", "GITHUB_REPOSITORY", "GITHUB_RUN_ID")) else None)
    out = prcomment.from_event(report, a.event, a.mode, env.get("GITHUB_TOKEN", ""), run_url)
    if out["action"] == "failed":
        # Fork PRs get a read-only token. The check still passes; the job summary has the same content.
        print(f"::warning::code-assure couldn't comment on the PR: {out['reason']}")
    else:
        print(f"code-assure PR comment: {out['action']}" + (f" ({out['url']})" if out.get("url") else ""), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
