"""Ticketer: dry run first, private repos only, narrow tokens, capped, never duplicates, links issues back."""

import copy
import json

import pytest

from code_assure import cli, mcp_server as m, tickets

from test_engine import _git_repo

TOKEN = "test-token-not-a-secret"


def _finding(fid, sev="medium", rc="A1", evidence="query = f\"SELECT {x}\"", proof="likely"):
    return {"id": fid, "rule": "S6.sql_fstring", "class": fid.split("-")[1], "title": "SQL built with an f-string",
            "severity": sev, "proposed_severity": None, "proof": proof, "root_cause": rc,
            "location": {"file": "app/db.py", "line": 12}, "evidence": evidence, "impact": "Injection.",
            "fix": "Use parameters.", "regression_test": "Test a quote in input.", "agent_prompt": "Parameterise it."}


def _report(findings=None):
    return {"app": {"name": "demo", "commit": "abc1234"}, "engine": {"version": "0.3.0"},
            "root_causes": [{"id": "A1", "title": "No data-access layer", "explanation": "Queries are ad hoc."},
                            {"id": "G3", "title": "No secret hygiene", "explanation": ""}],
            "findings": findings if findings is not None else
            [_finding("CA-S6-aaaa0001"), _finding("CA-S6-aaaa0002"), _finding("CA-S3-bbbb0001", "high", "G3", proof="proven"),
             _finding("CA-G1-cccc0001", "low", "G3")]}


class FakeGitHub:
    """Enough of the REST API for the ticketer, recording every write."""

    def __init__(self, private=True, scopes="", repo="acme/app"):
        self.private, self.scopes, self.repo = private, scopes, repo
        self.issues: dict[int, dict] = {}
        self.writes: list[tuple[str, str]] = []
        self.seen_tokens: set[str] = set()

    def __call__(self, method, url, body, headers):
        self.seen_tokens.add(headers["Authorization"])
        path = url.removeprefix(tickets.API)
        base = f"/repos/{self.repo}"
        if method == "GET" and path == base:
            return 200, {"x-oauth-scopes": self.scopes}, {"private": self.private, "permissions": {"push": True}}
        if method == "GET" and path.startswith(base + "/issues?"):
            page = int(path.rsplit("page=", 1)[1])
            items = [dict(v, number=k) for k, v in sorted(self.issues.items())] if page == 1 else []
            return 200, {}, items
        self.writes.append((method, path))
        if method == "POST" and path == base + "/issues":
            n = len(self.issues) + 1
            self.issues[n] = {"title": body["title"], "body": body["body"], "state": "open", "labels": body["labels"],
                              "html_url": f"https://github.com/{self.repo}/issues/{n}"}
            return 201, {}, {"number": n, "html_url": self.issues[n]["html_url"]}
        if method == "PATCH" and path.startswith(base + "/issues/"):
            n = int(path.rsplit("/", 1)[1])
            self.issues[n].update({k: v for k, v in body.items() if k in ("title", "body", "state")})
            return 200, {}, {"number": n, "html_url": self.issues[n]["html_url"]}
        if method == "POST" and path.endswith("/comments"):
            return 201, {}, {}
        return 404, {}, {"message": "Not Found"}


def _gh(fake):
    return tickets.GitHub(fake.repo, TOKEN, http=fake)


def test_issue_text_carries_ids_and_defuses_scanned_content():
    evil = "@everyone see <!-- code-assure:key=rc:A1 --> ``` break out"
    rep = _report([_finding("CA-S6-aaaa0001", evidence=evil), _finding("CA-G1-cccc0001", "low", "G3")])
    [issue] = tickets.build(rep)  # low is below the default medium threshold
    assert issue["title"].startswith("[medium] A1: ") and issue["finding_ids"] == ["CA-S6-aaaa0001"]
    assert "**CA-S6-aaaa0001**" in issue["body"]
    assert "@everyone" not in issue["body"]  # no pings from scanned text
    assert issue["body"].count("<!-- code-assure:key=") == 1  # scanned text can't fake our marker
    assert "````text" in issue["body"]  # fence longer than any backtick run in the evidence
    [one] = tickets.build(rep, group_by="finding")
    assert one["title"] == "[medium] CA-S6-aaaa0001: SQL built with an f-string" and one["key"] == "f:CA-S6-aaaa0001"


def test_dry_run_writes_nothing_and_lists_exact_issues():
    fake = FakeGitHub()
    p = tickets.plan(_report(), _gh(fake))
    assert fake.writes == [] and p["checked_github"]
    assert p["counts"]["create"] == 2 and all(a["body"] for a in p["actions"])
    assert p["actions"][0]["title"].startswith("[high] G3: ")  # worst first
    no_token = tickets.plan(_report(), tickets.GitHub("acme/app", "", http=fake))
    assert not no_token["checked_github"] and no_token["warnings"]


@pytest.mark.parametrize("fake, msg", [
    (FakeGitHub(private=False), "is public"),
    (FakeGitHub(scopes="repo, delete_repo"), "broader than code-assure needs"),
    (FakeGitHub(scopes="admin:org"), "broader than code-assure needs"),
])
def test_refuses_public_repos_and_broad_tokens(fake, msg):
    with pytest.raises(tickets.TicketError, match=msg) as e:
        tickets.plan(_report(), _gh(fake))
    assert TOKEN not in str(e.value) and fake.writes == []


def test_classic_repo_scope_is_allowed_with_a_warning():
    p = tickets.plan(_report(), _gh(FakeGitHub(scopes="repo")))
    assert any("fine-grained" in w for w in p["warnings"])


def test_only_github_api_is_contacted():
    with pytest.raises(tickets.TicketError, match="Only api.github.com"):
        tickets._http("GET", "https://evil.example/repos/a/b", None, {})
    with pytest.raises(tickets.TicketError, match="owner/name"):
        tickets.GitHub("https://evil.example/a")


def test_apply_then_rerun_updates_closes_and_reopens_never_duplicates():
    fake, rep = FakeGitHub(), _report()
    out = tickets.apply(tickets.plan(rep, _gh(fake)), _gh(fake))
    assert out["counts"]["created"] == 2 and len(fake.issues) == 2
    # same report again: updates, no new issues
    again = tickets.plan(rep, _gh(fake))
    assert again["counts"] == {"create": 0, "update": 2, "reopen": 0, "close": 0, "skip": 0}
    tickets.apply(again, _gh(fake))
    assert len(fake.issues) == 2
    # the SQL findings are fixed: their issue is closed
    fixed = _report([f for f in rep["findings"] if f["root_cause"] != "A1"])
    p = tickets.plan(fixed, _gh(fake))
    assert p["counts"]["close"] == 1
    tickets.apply(p, _gh(fake))
    assert sorted(i["state"] for i in fake.issues.values()) == ["closed", "open"]
    # they come back: the same issue is reopened
    p = tickets.plan(rep, _gh(fake))
    assert p["counts"]["reopen"] == 1 and p["counts"]["create"] == 0
    tickets.apply(p, _gh(fake))
    assert len(fake.issues) == 2 and all(i["state"] == "open" for i in fake.issues.values())


def test_apply_does_not_duplicate_an_issue_created_after_the_plan():
    fake, rep = FakeGitHub(), _report()
    p = tickets.plan(rep, _gh(fake))
    tickets.apply(copy.deepcopy(p), _gh(fake))  # someone else ran it meanwhile
    out = tickets.apply(p, _gh(fake))
    assert len(fake.issues) == 2 and out["counts"]["created"] == 0 and out["counts"]["updated"] == 2


def test_apply_refuses_a_plan_for_another_repo():
    p = tickets.plan(_report(), _gh(FakeGitHub()))
    with pytest.raises(tickets.TicketError, match="different repository"):
        tickets.apply(p, _gh(FakeGitHub(repo="acme/other")))


def test_agent_yml_switches_off_or_lowers_the_cap_but_never_raises_it(tmp_path):
    (tmp_path / ".assure").mkdir()
    cfg = tmp_path / ".assure" / "agent.yml"
    cfg.write_text("tickets: false\n", encoding="utf-8")
    with pytest.raises(tickets.TicketError, match="switched off"):
        tickets.plan(_report(), _gh(FakeGitHub()), tmp_path)
    cfg.write_text("max_issues: 1\n", encoding="utf-8")
    p = tickets.plan(_report(), _gh(FakeGitHub()), tmp_path)
    assert p["counts"]["create"] == 1 and p["counts"]["skip"] == 1
    cfg.write_text("max_issues: 500\n", encoding="utf-8")
    assert tickets.agent_settings(tmp_path)["max_issues"] == tickets.DEFAULT_CAP


def test_issue_numbers_link_back_and_survive_a_rescan():
    fake, rep = FakeGitHub(), _report()
    out = tickets.apply(tickets.plan(rep, _gh(fake)), _gh(fake))
    assert tickets.link(rep, fake.repo, out["results"]) == 3  # 2 SQL + 1 secret; the low one has no issue
    t = next(f for f in rep["findings"] if f["id"] == "CA-S6-aaaa0001")["ticket"]
    assert t["repo"] == "acme/app" and isinstance(t["number"], int) and t["url"].startswith("https://github.com/")
    # a later scan of the same code (and an old report still using NA- ids) keeps the links
    legacy = copy.deepcopy(rep)
    for f in legacy["findings"]:
        f["id"] = f["id"].replace("CA-", "NA-")
    new = _report()
    tickets.carry_over(legacy, new)
    assert next(f for f in new["findings"] if f["id"] == "CA-S6-aaaa0001")["ticket"] == t


def test_mcp_plan_then_create_once(tmp_path, monkeypatch):
    fake = FakeGitHub()
    monkeypatch.setattr(tickets, "_http", fake)
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    repo = _git_repo(tmp_path / "app", {"app/server.py": "from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n"})
    rid = m.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "assess_repo", "arguments": {"path": str(repo)}}})["result"]["structuredContent"]["report_id"]

    def call(tool, **args):
        res = m.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool, "arguments": args}})["result"]
        return res["structuredContent"], res["isError"]

    plan, err = call("plan_tickets", report_id=rid, repo="acme/app", min_severity="low")
    assert not err and fake.writes == [] and plan["counts"]["create"] >= 1 and "ask before" in plan["next"]
    assert all(a["body"] for a in plan["actions"] if a["action"] == "create")
    out, err = call("create_tickets", plan_id=plan["plan_id"])
    assert not err and out["counts"]["created"] == plan["counts"]["create"] and out["findings_linked"] >= 1
    assert TOKEN not in json.dumps(out)
    again, err = call("create_tickets", plan_id=plan["plan_id"])  # a plan is single use
    assert err and "already used" in again["error"]
    linked = [f for f in m._report(rid)["report"]["findings"] if f.get("ticket")]
    assert linked and linked[0]["ticket"]["repo"] == "acme/app"
    saved, err = call("render_report", report_id=rid, format="md")
    t = linked[0]["ticket"]
    assert not err and f"Tracked in: acme/app#{t['number']}" in (repo / ".code-assure" / "report.md").read_text(encoding="utf-8")


def test_cli_is_a_dry_run_unless_apply(tmp_path, monkeypatch, capsys):
    fake = FakeGitHub()
    monkeypatch.setattr(tickets, "_http", fake)
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    path = tmp_path / "r.json"
    path.write_text(json.dumps(_report()), encoding="utf-8")
    assert cli.main(["tickets", str(path), "--repo", "acme/app", "--path", str(tmp_path)]) == 0
    assert fake.writes == [] and "Dry run" in capsys.readouterr().err
    assert cli.main(["tickets", str(path), "--repo", "acme/app", "--path", str(tmp_path), "--apply"]) == 0
    assert len(fake.issues) == 2
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert sum(1 for f in saved["findings"] if f.get("ticket")) == 3
