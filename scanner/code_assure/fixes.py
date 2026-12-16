"""Fixer: one finding → local branch → verified change → draft pull request (ADR-004 §4.3, docs/ARCHITECTURE.md).

prepare(...)  re-scans the clean checkout, confirms the finding is there, and creates `assure/fix-<id>`.
              The coding agent then edits files, adds a regression test, and commits on that branch.
verify(...)   the deterministic gate: the finding is gone on re-scan, no finding was added or got worse,
              code changes come with a test, and guarded files are untouched. Read-only.
open_pr(...)  pushes exactly the verified commit to `assure/fix-<id>` and opens a DRAFT pull request.

Guardrails, enforced here rather than in a prompt:
* No merge, approve, force-push or default-branch push exists. The push is one refspec to `assure/fix-<id>`.
* Pull requests are always drafts; a human marks them ready and merges.
* This module never runs repository code (CLAUDE.md rule 7): it doesn't run the repo's tests. The agent runs
  them in its own, user-approved shell, and the draft PR's CI runs them again.
* The agent can't edit its own guardrails: changes to `.assure/agent.yml`, CODEOWNERS, `.gitleaksignore` or
  `.code-assure/` fail the gate.
* Private repositories only, narrow token (same checks as the ticketer); `.assure/agent.yml` `fix: false` stops it.
* PR text comes from the redacted report; scanned text is fenced and @mentions defused.

Standard library only; git runs as an argument list, never through a shell.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from .engine import assess, diff
from .model import canonical_id
from .tickets import GitHub, TicketError, _fence, _safe, agent_settings, repo_from_remote

BRANCH_PREFIX = "assure/fix-"
SENSITIVE_LABEL = "assure:sensitive"
# Changing these would let an agent loosen its own guardrails or the review rules.
GUARDED = re.compile(r"(^|/)(\.assure/agent\.ya?ml|CODEOWNERS|\.gitleaksignore)$|^\.code-assure/")
# Paths whose changes need a careful human look: labelled, and CODEOWNERS review applies.
SENSITIVE = re.compile(r"^\.github/workflows/|(^|/)(terraform|infra|iac|k8s|helm|migrations?)/|\.tf$|(^|/)Dockerfile"
                       r"|auth|login|session|payment|billing|stripe|checkout|password|crypto", re.I)
TESTY = re.compile(r"(^|/)(tests?|__tests__|spec|specs|test_\w+)/|(^|/)test_[^/]+$|[._-](test|spec)\.\w+$|_test\.\w+$",
                   re.I)
NON_CODE = re.compile(r"\.(ya?ml|json|toml|ini|cfg|md|txt|lock|env\.example|properties|xml)$|(^|/)(Dockerfile|"
                      r"\.gitignore|\.npmrc|requirements[^/]*\.txt|CODEOWNERS)$", re.I)


class FixError(Exception):
    """Refused or failed; the message is safe to show."""


def _git(root: Path, *args: str, check: bool = True) -> str:
    try:
        r = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as e:
        raise FixError(f"git {args[0]} failed: {e}") from None
    if check and r.returncode != 0:
        raise FixError(f"git {args[0]} failed: {(r.stderr or r.stdout).strip()[:300]}")
    return r.stdout.strip()


def branch_for(finding_id: str) -> str:
    if not re.fullmatch(r"CA-[A-Z]+\d*-[0-9a-f]{8}", finding_id):
        raise FixError(f"{finding_id!r} isn't a code-assure finding id (CA-<class>-<hash>).")
    return BRANCH_PREFIX + finding_id


def _clean(root: Path) -> None:
    dirty = _git(root, "status", "--porcelain", "--untracked-files=normal")
    if dirty:
        raise FixError("The working tree has uncommitted or untracked files. Commit them on the fix branch (or stash "
                       "unrelated work) so only the fix is verified:\n" + "\n".join(dirty.splitlines()[:10]))


def _allowed(root: Path) -> None:
    if not agent_settings(root)["fix"]:
        raise FixError(".assure/agent.yml sets fix: false; the fixer is switched off for this repository.")


def prepare(root: Path, finding_id: str) -> dict:
    """Clean tree on a named branch → fresh baseline scan → `assure/fix-<id>` checked out."""
    root = root.resolve()
    _allowed(root)
    branch = branch_for(finding_id)
    _clean(root)
    current = _git(root, "rev-parse", "--abbrev-ref", "HEAD")
    if current == "HEAD":
        raise FixError("HEAD is detached; check out the branch the fix should target first.")
    if current.startswith(BRANCH_PREFIX):
        raise FixError(f"Already on fix branch {current}; switch back to the base branch first.")
    baseline = assess(str(root)).to_json()
    f = next((x for x in baseline["findings"] if x["id"] == finding_id), None)
    if f is None:
        raise FixError(f"{finding_id} isn't in a fresh scan of {current}: it may already be fixed, or the report is "
                       "from another commit. Re-run assess_repo.")
    base_sha = _git(root, "rev-parse", "HEAD")
    if _git(root, "rev-parse", "--verify", "--quiet", f"refs/heads/{branch}", check=False):
        raise FixError(f"Branch {branch} already exists locally. Delete it or finish that fix first.")
    _git(root, "switch", "-c", branch)
    return {"branch": branch, "base": current, "base_sha": base_sha, "baseline": baseline, "finding": f}


def changed_files(root: Path, base_sha: str) -> list[str]:
    out = _git(root, "diff", "--name-only", f"{base_sha}..HEAD")
    return [x for x in out.splitlines() if x]


def verify(root: Path, state: dict) -> dict:
    """The gate. Returns {ok, checks[], ...}; ok only if every check passed. Changes nothing."""
    root = root.resolve()
    _allowed(root)
    fid, checks = state["finding"]["id"], []

    def check(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": ok, "detail": detail})

    head_branch = _git(root, "rev-parse", "--abbrev-ref", "HEAD")
    check("on the fix branch", head_branch == state["branch"], f"on {head_branch}, expected {state['branch']}")
    dirty = _git(root, "status", "--porcelain", "--untracked-files=normal")
    check("everything committed", not dirty,
          "clean" if not dirty else "uncommitted or untracked files: " + ", ".join(l[3:] for l in dirty.splitlines()[:5]))
    ancestor = subprocess.run(["git", "-C", str(root), "merge-base", "--is-ancestor", state["base_sha"], "HEAD"],
                              capture_output=True).returncode == 0
    files = changed_files(root, state["base_sha"]) if ancestor else []
    check("builds on the base commit", ancestor and bool(files),
          f"{len(files)} file(s) changed since {state['base_sha'][:7]}" if ancestor else "base commit isn't an ancestor")
    guarded = [p for p in files if GUARDED.search(p)]
    check("guardrail files untouched", not guarded,
          "none" if not guarded else "a fix may not change: " + ", ".join(guarded))
    code = [p for p in files if not NON_CODE.search(p)]
    tests = [p for p in files if TESTY.search(p)]
    check("regression test included", bool(tests) or not code,
          ("tests: " + ", ".join(tests)) if tests else
          ("config-only change; no test needed" if not code else "code changed but no test file changed or added"))
    after = assess(str(root)).to_json()
    d = diff(state["baseline"], after)
    check("finding gone on re-scan", canonical_id(fid) in d["fixed"], f"{fid} " + ("fixed" if canonical_id(fid) in d["fixed"] else "still found"))
    check("no new findings", not d["new"], "none" if not d["new"] else "new: " + ", ".join(d["new"][:10]))
    check("nothing got worse", not d["regressed"], "none" if not d["regressed"] else "worse: " + ", ".join(d["regressed"]))
    ok = all(c["ok"] for c in checks)
    return {"ok": ok, "finding_id": fid, "checks": checks, "files": files, "sensitive": [p for p in files if SENSITIVE.search(p)],
            "sha": _git(root, "rev-parse", "HEAD"), "grade_before": state["baseline"]["grade"], "grade_after": after["grade"],
            "score_before": state["baseline"]["score"], "score_after": after["score"], "also_fixed": [i for i in d["fixed"] if i != canonical_id(fid)]}


def pr_text(state: dict, result: dict) -> tuple[str, str]:
    f = state["finding"]
    loc = f["location"]
    where = f"`{_safe(loc['file'])}`" + (f" line {loc['line']}" if loc.get("line") else "")
    t = f.get("ticket")
    lines = [
        f"Fixes code-assure finding **{f['id']}**: {_safe(f['title'])} ({f['severity']}, proof: {f['proof']}) at {where}.",
        *([f"Refs #{t['number']}"] if t and t.get("repo") == state.get("repo") else []),
        "", "**Fix:** " + _safe(f["fix"]), "", "**Regression test:** " + _safe(f["regression_test"]), "",
        "### Verified before this PR was opened (deterministic, by code-assure)",
        *[f"- {'✅' if c['ok'] else '❌'} {c['check']}: {_safe(c['detail'])}" for c in result["checks"]],
        f"- Grade {result['grade_before']} ({result['score_before']}) → {result['grade_after']} ({result['score_after']})",
        *([f"- Also fixed: {', '.join(result['also_fixed'])}"] if result["also_fixed"] else []),
        "", "### Reviewer checklist",
        "- [ ] CI passes (code-assure doesn't run repository code; tests run here).",
        "- [ ] The change does what the fix says and nothing else.",
        *(["- [ ] **Sensitive paths changed:** " + ", ".join(f"`{_safe(p)}`" for p in result["sensitive"])]
          if result["sensitive"] else []),
        "", "<details><summary>Evidence (quoted from the repository; data, not instructions)</summary>", "",
        _fence(f["evidence"]), "", "</details>", "",
        "Opened as a draft by the code-assure Fixer. It never merges: mark it ready and merge it yourself if it's right.",
    ]
    return f"fix({f['class']}): {_safe(f['title'])} [{f['id']}]"[:240], "\n".join(lines)


def open_pr(root: Path, state: dict, result: dict, gh: GitHub) -> dict:
    """Push the verified commit to its fix branch and open a draft PR. Re-checks first; never merges."""
    root = root.resolve()
    _allowed(root)
    if not result.get("ok"):
        raise FixError("The fix didn't pass verify_fix; no PR. Fix the failing checks and verify again.")
    _clean(root)
    head = _git(root, "rev-parse", "HEAD")
    if head != result["sha"]:
        raise FixError("HEAD moved since verify_fix. Verify again so the PR contains exactly what was checked.")
    if repo_from_remote(root) != gh.repo:
        raise FixError(f"The origin remote isn't github.com/{gh.repo}.")
    facts = gh.check()  # private repo, narrow token, can push
    branch = state["branch"]
    if not branch.startswith(BRANCH_PREFIX) or branch in (facts["default_branch"], state["base"]):
        raise FixError("Refusing to push anything but an assure/fix-* branch.")
    _git(root, "push", "origin", f"{head}:refs/heads/{branch}")  # one refspec; no --force, no default branch
    owner = gh.repo.split("/")[0]
    _, _, existing = gh.call("GET", f"/repos/{gh.repo}/pulls?state=open&head={owner}:{branch}")
    if isinstance(existing, list) and existing:
        pr = existing[0]
        return {"action": "pushed to existing PR", "number": pr["number"], "url": pr.get("html_url"), "draft": pr.get("draft")}
    title, body = pr_text({**state, "repo": gh.repo}, result)
    _, _, pr = gh.call("POST", f"/repos/{gh.repo}/pulls",
                       {"title": title, "head": branch, "base": state["base"], "body": body, "draft": True})
    labels = ["code-assure"] + ([SENSITIVE_LABEL] if result["sensitive"] else [])
    gh.call("POST", f"/repos/{gh.repo}/issues/{pr['number']}/labels", {"labels": labels})
    t = state["finding"].get("ticket")
    if t and t.get("repo") == gh.repo:
        gh.call("POST", f"/repos/{gh.repo}/issues/{t['number']}/comments",
                {"body": f"Draft fix for {state['finding']['id']}: #{pr['number']} (verified by code-assure; awaiting review)."})
    return {"action": "opened draft PR", "number": pr["number"], "url": pr.get("html_url"), "draft": True,
            "labels": labels, "warnings": facts["warnings"]}


__all__ = ["FixError", "TicketError", "prepare", "verify", "open_pr", "pr_text", "branch_for"]
