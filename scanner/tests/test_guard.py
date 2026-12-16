"""Fixer guard hook: blocks push/merge/gh/history rewrites for code-assure subagents only."""

import json
import subprocess
import sys

import pytest

from code_assure.guard import check

BLOCKED = [
    "git push origin main",
    "git push --force",
    "git -C repo push",
    "cd app && git push",
    'bash -c "git push origin HEAD"',
    "gh pr merge 7 --squash",
    "gh pr ready 7",
    "gh api repos/acme/app/pulls/7/merge -X PUT",
    "/usr/bin/gh pr merge 7",
    "git merge main",
    "git rebase -i main",
    "git remote set-url origin https://example.invalid/x.git",
    "git config core.hooksPath /dev/null",
    "git -c core.hooksPath=/dev/null commit -m x",
    "git commit --no-verify -m fix",
    "git reset --hard HEAD~3",
    "git branch -D main",
    "git commit --amend -m x",
    "git checkout -B main",
    "FOO=1 git push",
    "echo $(git push origin main)",
    "x=`gh pr merge 7`",
    "sh -c 'git merge main'",
    "git --git-dir=.git --work-tree . push",
]
ALLOWED = [
    "git add app/server.py tests/test_server.py",
    'git commit -m "fix(S4): debug off [CA-S4-d21ef98a]"',
    "git status --porcelain",
    "git diff --stat",
    "git log --oneline -5",
    "git switch assure/fix-CA-S4-d21ef98a",
    "python -m pytest -q",
    "npm test",
    "grep -rn 'gh ' docs/",          # 'gh' as text, not the command
    "echo 'push the fix to review'",  # 'push' as text
    "git show HEAD:app/server.py",
    'git commit -m "push back on retries; merge duplicate handlers"',
    "git -C app status",
]


@pytest.mark.parametrize("cmd", BLOCKED)
def test_blocks(cmd):
    assert check(cmd), cmd


@pytest.mark.parametrize("cmd", ALLOWED)
def test_allows(cmd):
    assert check(cmd) is None, (cmd, check(cmd))


def _run(event):
    return subprocess.run([sys.executable, "-m", "code_assure.guard"], input=json.dumps(event),
                          capture_output=True, text=True)


def test_hook_contract_only_code_assure_agents_are_guarded():
    push = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "git push origin main"}}
    r = _run({**push, "agent_type": "code-assure:code-assure-fixer"})
    assert r.returncode == 2 and "code-assure guard" in r.stderr  # exit 2 blocks; stderr tells the agent why
    assert _run(push).returncode == 0  # the user's own session: untouched
    assert _run({**push, "agent_type": "general-purpose"}).returncode == 0  # other agents: untouched
    ok = {**push, "agent_type": "code-assure:code-assure-fixer", "tool_input": {"command": "git status"}}
    assert _run(ok).returncode == 0 and _run(ok).stdout == ""
    assert subprocess.run([sys.executable, "-m", "code_assure.guard"], input="not json",
                          capture_output=True, text=True).returncode == 0
