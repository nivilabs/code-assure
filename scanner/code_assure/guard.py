"""Claude Code PreToolUse hook for the code-assure subagents (plugin `hooks/hooks.json`).

Plugin subagents can't carry their own hooks, so the plugin installs this one for every Bash call
and it acts only when the caller is a code-assure subagent (`agent_type` "code-assure:…"). Your own
commands, and every other agent's, pass through untouched (exit 0, no decision).

For the Fixer it blocks what its role must never do by hand: push, merge, rewrite history, change
remotes or git config, skip hooks, or call `gh` (open_pr is the only way out, and it opens drafts).
Exit 2 blocks the command and tells the agent why. Standard library only.
"""

from __future__ import annotations

import json
import re
import shlex
import sys

AGENT_PREFIX = "code-assure:"
GIT_BLOCKED = {
    "push": "Only open_pr pushes, and only the assure/fix-* branch.",
    "merge": "The Fixer never merges.",
    "rebase": "Don't rewrite history on the fix branch.",
    "remote": "Remotes are not the Fixer's to change.",
    "config": "git config is not the Fixer's to change.",
    "tag": "The Fixer doesn't tag.",
    "update-ref": "Don't move refs by hand.",
    "filter-branch": "Don't rewrite history.",
    "filter-repo": "Don't rewrite history.",
    "reflog": "Don't edit the reflog.",
}


SHELLS = {"bash", "sh", "zsh", "dash", "pwsh", "powershell", "cmd"}
PREFIXES = {"sudo", "env", "command", "exec", "nohup", "time", "xargs", "nice", "timeout"}
GIT_VALUE_OPTS = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env"}


def _segments(command: str) -> list[list[str]] | None:
    """Shell-aware split into simple commands; None if the quoting doesn't parse."""
    lex = shlex.shlex(command, posix=True, punctuation_chars=";&|()")
    lex.whitespace_split = True
    try:
        tokens = list(lex)
    except ValueError:
        return None
    out, cur = [], []
    for t in tokens:
        if t and set(t) <= set(";&|()"):
            out.append(cur)
            cur = []
        else:
            cur.append(t)
    out.append(cur)
    return [w for w in out if w]


def _nested(command: str) -> list[str]:
    """Command substitutions: $(...) and `...`."""
    return re.findall(r"\$\(([^()]*)\)", command) + re.findall(r"`([^`]*)`", command)


def check(command: str, _depth: int = 0) -> str | None:
    """A reason to block, or None."""
    if _depth > 4:
        return "Command nesting is too deep to check."
    if "--no-verify" in command:
        return "Don't skip git hooks (--no-verify): they're part of the user's safety checks."
    for inner in _nested(command):
        if (r := check(inner, _depth + 1)):
            return r
    segments = _segments(command)
    if segments is None:  # unbalanced quotes: check the crude split rather than wave it through
        segments = [p.split() for p in re.split(r"[;&|\n()`$\"']+", command) if p.strip()]
    for words in segments:
        words = list(words)
        while words:
            head = words[0].replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe")
            if re.fullmatch(r"\w+=.*", words[0]) or head in PREFIXES:
                words = words[1:]
            elif head in SHELLS or head == "eval":
                rest = [w for w in words[1:] if w.lower() not in ("-c", "/c", "-lc", "-command", "-ic")]
                return check(" ".join(rest), _depth + 1) if rest else None
            else:
                break
        if not words:
            continue
        exe = words[0].replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe")
        if exe == "gh":
            return "The Fixer doesn't use gh: open_pr opens the draft PR; a human merges it."
        if exe != "git":
            continue
        args, i, sub = words[1:], 0, ""
        while i < len(args):
            a = args[i]
            if a == "-c" or a.startswith("--config-env") or a.startswith("-c="):
                return "Don't override git config on the command line."
            if a in GIT_VALUE_OPTS:
                i += 2
                continue
            if a.startswith("-"):
                i += 1
                continue
            sub = a
            break
        args = args[i + 1:]
        if sub in GIT_BLOCKED:
            return f"git {sub} is blocked for the code-assure Fixer. {GIT_BLOCKED[sub]}"
        if sub == "reset" and "--hard" in args:
            return "git reset --hard can discard work; ask the user instead."
        if sub == "branch" and any(a in ("-D", "-d", "--delete", "-f", "--force", "-m", "-M") for a in args):
            return "Don't delete, force or rename branches."
        if sub in ("checkout", "switch") and any(a in ("-B", "--force", "-f", "--orphan") for a in args):
            return "Don't force-switch branches; stay on the fix branch."
        if sub == "commit" and "--amend" in args:
            return "Don't amend: add a new commit so the history shows what changed."
    return None


def main() -> None:
    try:
        event = json.loads(sys.stdin.read() or "{}")
    except ValueError:
        sys.exit(0)
    if not str(event.get("agent_type") or "").startswith(AGENT_PREFIX) or event.get("tool_name") != "Bash":
        sys.exit(0)  # not ours: no decision, normal permissions apply
    reason = check(str((event.get("tool_input") or {}).get("command") or ""))
    if reason:
        print(f"code-assure guard: {reason}", file=sys.stderr)
        sys.exit(2)
    sys.exit(0)


if __name__ == "__main__":
    main()
