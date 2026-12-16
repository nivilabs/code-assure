"""PR comment: grade delta and new findings; summary only on public repos; one comment, updated in place."""

import json
import subprocess

from code_assure import cli, prcomment
from code_assure.engine import assess, diff
from code_assure.tickets import API

from test_engine import _git_repo

TOKEN = "test-token-not-a-secret"
SAFE = "from flask import Flask\napp = Flask(__name__)\n"
RISKY = "from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n"


def _pr_report(tmp_path):
    """Base commit is clean-ish; the PR turns debug mode on."""
    root = _git_repo(tmp_path / "app", {"app/server.py": SAFE})
    base = assess(str(root)).to_json()
    (root / "app" / "server.py").write_text(RISKY, encoding="utf-8")
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
    head = assess(str(root)).to_json()
    head["retest"] = diff(base, head)
    return head


def test_private_repo_comment_shows_delta_and_new_findings(tmp_path):
    r = _pr_report(tmp_path)
    body = prcomment.render(r, details=True, run_url="https://github.com/acme/app/actions/runs/1")
    new = r["retest"]["new"]
    assert new and all(i in body for i in new)
    assert f"→ {r['grade']}**" in body and f"{len(new)} new" in body
    assert body.startswith(prcomment.MARKER) and "| Severity | ID |" in body
    assert "[this run](https://github.com/acme/app/actions/runs/1)" in body


def test_public_repo_comment_is_summary_only(tmp_path):
    r = _pr_report(tmp_path)
    body = prcomment.render(r, details=False)
    assert "new" in body and "Code scanning" in body
    assert not any(f["id"] in body or f["title"] in body for f in r["findings"])  # no vulnerability map in public


def test_scanned_text_cannot_ping_or_break_the_table(tmp_path):
    r = _pr_report(tmp_path)
    f = next(f for f in r["findings"] if f["id"] in r["retest"]["new"])
    f["title"] = "@everyone | <!-- code-assure:pr-comment --> injected"
    body = prcomment.render(r, details=True)
    assert "@everyone" not in body and body.count(prcomment.MARKER) == 1
    row = next(line for line in body.splitlines() if f["id"] in line)
    assert row.count(" | ") == 3  # pipes in the title are escaped, so the row keeps its 4 columns


def test_no_base_scan_means_no_delta_claimed(tmp_path):
    r = _pr_report(tmp_path)
    r.pop("retest")
    assert "no delta" in prcomment.render(r, details=True)


class FakeComments:
    def __init__(self, existing=(), fail_post=False, fail_patch=False):
        self.comments = list(existing)
        self.fail_post, self.fail_patch = fail_post, fail_patch
        self.writes = []

    def __call__(self, method, url, body, headers):
        path = url.removeprefix(API)
        if method == "GET":
            return 200, {}, self.comments if "page=1" in path else []
        self.writes.append((method, path))
        if method == "POST":
            if self.fail_post:
                return 403, {}, {"message": "Resource not accessible by integration"}
            self.comments.append({"id": 99, "body": body["body"], "user": {"type": "Bot"}})
            return 201, {}, {"html_url": "https://github.com/acme/app/pull/5#issuecomment-99"}
        if method == "PATCH":
            if self.fail_patch:
                return 403, {}, {"message": "Forbidden"}
            return 200, {}, {"html_url": "https://github.com/acme/app/pull/5#issuecomment-1"}
        return 404, {}, None


def _event(tmp_path, private=True):
    p = tmp_path / "event.json"
    p.write_text(json.dumps({"pull_request": {"number": 5}, "repository": {"full_name": "acme/app", "private": private}}),
                 encoding="utf-8")
    return str(p)


def test_one_comment_created_then_updated(tmp_path):
    r, fake = _pr_report(tmp_path), FakeComments()
    out = prcomment.from_event(r, _event(tmp_path), "auto", TOKEN, http=fake)
    assert out["action"] == "created" and out["details"] is True
    out = prcomment.from_event(r, _event(tmp_path), "auto", TOKEN, http=fake)
    assert out["action"] == "updated" and fake.writes == [("POST", "/repos/acme/app/issues/5/comments"),
                                                          ("PATCH", "/repos/acme/app/issues/comments/99")]


def test_someone_elses_marker_comment_is_not_ours_to_edit(tmp_path):
    fake = FakeComments([{"id": 1, "body": prcomment.MARKER + " pasted", "user": {"type": "User"}}], fail_patch=True)
    out = prcomment.from_event(_pr_report(tmp_path), _event(tmp_path), "auto", TOKEN, http=fake)
    assert out["action"] == "created"


def test_public_auto_is_summary_and_fork_prs_warn_instead_of_failing(tmp_path):
    r = _pr_report(tmp_path)
    out = prcomment.from_event(r, _event(tmp_path, private=False), "auto", TOKEN, http=FakeComments())
    assert out["details"] is False
    out = prcomment.from_event(r, _event(tmp_path), "auto", TOKEN, http=FakeComments(fail_post=True))
    assert out["action"] == "failed" and "403" in out["reason"] and TOKEN not in out["reason"]
    off = prcomment.from_event(r, _event(tmp_path), "off", TOKEN, http=FakeComments())
    assert off["action"] == "skipped"
    push = tmp_path / "push.json"
    push.write_text(json.dumps({"repository": {"full_name": "acme/app"}}), encoding="utf-8")
    assert prcomment.from_event(r, str(push), "auto", TOKEN)["action"] == "skipped"


def test_cli_fork_pr_exits_zero_with_a_warning(tmp_path, monkeypatch, capsys):
    path = tmp_path / "r.json"
    path.write_text(json.dumps(_pr_report(tmp_path)), encoding="utf-8")
    monkeypatch.setattr("code_assure.tickets._http", FakeComments(fail_post=True))
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)
    assert cli.main(["pr-comment", str(path), "--event", _event(tmp_path)]) == 0
    assert "::warning::" in capsys.readouterr().out
    assert cli.main(["pr-comment", str(path), "--print"]) == 0
