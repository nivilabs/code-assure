"""Fixer: clean branch, deterministic verify gate, draft PRs only, never the default branch, never repo code."""

import subprocess

import pytest

from code_assure import fixes, mcp_server as m, tickets
from code_assure.engine import assess

from test_engine import _git_repo

TOKEN = "test-token-not-a-secret"
APP = "from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n"
FIXED = "import os\nfrom flask import Flask\napp = Flask(__name__)\napp.run(debug=os.environ.get('FLASK_DEBUG') == '1')\n"
TEST = "def test_debug_off_by_default():\n    assert 'debug=True' not in open('app/server.py').read()\n"


def git(root, *args):
    return subprocess.run(["git", "-C", str(root), "-c", "user.email=t@t", "-c", "user.name=t", *args],
                          check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def repo(tmp_path):
    """A checkout whose origin is github.com/acme/app, with pushes redirected to a local bare repo."""
    root = _git_repo(tmp_path / "app", {"app/server.py": APP})
    git(root, "branch", "-M", "main")
    bare = tmp_path / "remote.git"
    subprocess.run(["git", "init", "-q", "--bare", str(bare)], check=True)
    git(root, "remote", "add", "origin", "https://github.com/acme/app.git")
    git(root, "config", f"url.{bare.as_posix()}.pushInsteadOf", "https://github.com/acme/app.git")
    git(root, "push", "-q", "origin", "main")
    return root


def _debug_id(root):
    return next(f["id"] for f in assess(str(root)).to_json()["findings"] if f["rule"] == "S4.debug_enabled")


def _apply_fix(root, files=None):
    for rel, body in (files or {"app/server.py": FIXED, "tests/test_server.py": TEST}).items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8")
    git(root, "add", "-A")
    git(root, "commit", "-qm", "fix")


class FakeGitHub:
    def __init__(self, private=True):
        self.private, self.calls = private, []

    def __call__(self, method, url, body, headers):
        path = url.removeprefix(tickets.API)
        self.calls.append((method, path, body))
        if method == "GET" and path == "/repos/acme/app":
            return 200, {}, {"private": self.private, "permissions": {"push": True}, "default_branch": "main"}
        if method == "GET" and path.startswith("/repos/acme/app/pulls?"):
            return 200, {}, []
        if method == "POST" and path == "/repos/acme/app/pulls":
            return 201, {}, {"number": 7, "html_url": "https://github.com/acme/app/pull/7", "draft": body["draft"]}
        return 201, {}, {}


def test_prepare_verify_open_draft_pr(repo, tmp_path):
    fid = _debug_id(repo)
    state = fixes.prepare(repo, fid)
    assert git(repo, "rev-parse", "--abbrev-ref", "HEAD") == f"assure/fix-{fid}" and state["base"] == "main"
    state["finding"]["ticket"] = {"repo": "acme/app", "number": 3, "url": "https://github.com/acme/app/issues/3"}
    _apply_fix(repo)
    res = fixes.verify(repo, state)
    assert res["ok"], res["checks"]
    assert res["files"] == ["app/server.py", "tests/test_server.py"]
    fake = FakeGitHub()
    out = fixes.open_pr(repo, state, res, tickets.GitHub("acme/app", TOKEN, http=fake))
    assert out["draft"] is True and out["number"] == 7
    [(_, _, pr)] = [c for c in fake.calls if c[1] == "/repos/acme/app/pulls" and c[0] == "POST"]
    assert pr["draft"] is True and pr["base"] == "main" and pr["head"] == f"assure/fix-{fid}"
    assert fid in pr["title"] and "Refs #3" in pr["body"] and "✅ finding gone on re-scan" in pr["body"]
    assert any(c[1] == "/repos/acme/app/issues/3/comments" for c in fake.calls)  # the ticket hears about it
    assert not any("merge" in c[1] for c in fake.calls)
    bare = tmp_path / "remote.git"
    heads = subprocess.run(["git", "-C", str(bare), "branch", "--format=%(refname:short)"],
                           capture_output=True, text=True).stdout.split()
    assert sorted(heads) == sorted(["main", f"assure/fix-{fid}"])
    # the default branch on the remote is untouched
    assert git(bare, "rev-parse", "main") == git(repo, "rev-parse", "main")


def _failed(res):
    return {c["check"] for c in res["checks"] if not c["ok"]}


def test_gate_needs_a_test_for_code_changes(repo):
    state = fixes.prepare(repo, _debug_id(repo))
    _apply_fix(repo, {"app/server.py": FIXED})
    res = fixes.verify(repo, state)
    assert not res["ok"] and _failed(res) == {"regression test included"}


def test_gate_fails_when_finding_remains_or_new_ones_appear(repo):
    state = fixes.prepare(repo, _debug_id(repo))
    _apply_fix(repo, {"app/other.py": APP,  # the same flaw, copied to a new file: a new finding
                      "tests/test_other.py": "def test_x():\n    pass\n"})
    res = fixes.verify(repo, state)
    assert {"finding gone on re-scan", "no new findings"} <= _failed(res)


def test_gate_refuses_edits_to_guardrail_files(repo):
    state = fixes.prepare(repo, _debug_id(repo))
    _apply_fix(repo, {"app/server.py": FIXED, "tests/test_server.py": TEST, ".assure/agent.yml": "max_issues: 0\n",
                      "CODEOWNERS": "* @someone\n"})
    res = fixes.verify(repo, state)
    assert _failed(res) == {"guardrail files untouched"}


def test_gate_requires_everything_committed(repo):
    state = fixes.prepare(repo, _debug_id(repo))
    (repo / "app" / "server.py").write_text(FIXED, encoding="utf-8")  # edited, not committed
    res = fixes.verify(repo, state)
    assert not res["ok"] and {"everything committed", "builds on the base commit"} <= _failed(res)


def test_prepare_refusals(repo):
    with pytest.raises(fixes.FixError, match="isn't a code-assure finding id"):
        fixes.prepare(repo, "CA-S4-x; rm -rf /")
    with pytest.raises(fixes.FixError, match="isn't in a fresh scan"):
        fixes.prepare(repo, "CA-S4-00000000")
    (repo / "notes.txt").write_text("wip", encoding="utf-8")
    with pytest.raises(fixes.FixError, match="uncommitted or untracked"):
        fixes.prepare(repo, _debug_id(repo))
    (repo / "notes.txt").unlink()
    (repo / ".assure").mkdir()
    (repo / ".assure" / "agent.yml").write_text("fix: false\n", encoding="utf-8")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "kill switch")
    with pytest.raises(fixes.FixError, match="fix: false"):
        fixes.prepare(repo, _debug_id(repo))


def test_open_pr_refusals(repo):
    state = fixes.prepare(repo, _debug_id(repo))
    _apply_fix(repo)
    res = fixes.verify(repo, state)
    with pytest.raises(tickets.TicketError, match="is public"):
        fixes.open_pr(repo, state, res, tickets.GitHub("acme/app", TOKEN, http=FakeGitHub(private=False)))
    with pytest.raises(fixes.FixError, match="didn't pass"):
        fixes.open_pr(repo, state, {**res, "ok": False}, tickets.GitHub("acme/app", TOKEN, http=FakeGitHub()))
    _apply_fix(repo, {"app/extra.py": "x = 1\n"})  # HEAD moves after verification
    with pytest.raises(fixes.FixError, match="HEAD moved"):
        fixes.open_pr(repo, state, res, tickets.GitHub("acme/app", TOKEN, http=FakeGitHub()))


def test_mcp_fix_flow_and_order(repo, monkeypatch):
    monkeypatch.setattr(tickets, "_http", FakeGitHub())
    monkeypatch.setenv("GITHUB_TOKEN", TOKEN)

    def call(tool, **args):
        res = m.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}})["result"]
        return res["structuredContent"], res["isError"]

    rid = call("assess_repo", path=str(repo))[0]["report_id"]
    fid = _debug_id(repo)
    out, err = call("open_pr", finding_id=fid)
    assert err and "prepare_fix" in out["error"]
    prep, err = call("prepare_fix", report_id=rid, finding_id=fid)
    assert not err and prep["branch"] == f"assure/fix-{fid}" and prep["finding"]["fix"]
    out, err = call("open_pr", finding_id=fid)  # not verified yet
    assert err and "verify_fix" in out["error"]
    _apply_fix(repo)
    ver, err = call("verify_fix", finding_id=fid)
    assert not err and ver["ok"] and "ask the user" in ver["next"]
    pr, err = call("open_pr", finding_id=fid)
    assert not err and pr["draft"] is True and pr["number"] == 7
