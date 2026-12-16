"""Plugin subagents: each role gets only its own tools (ADR-004 D3), and every tool it names exists."""

import json
import re
from pathlib import Path

from code_assure import mcp_server as m

ROOT = Path(__file__).resolve().parents[2]
PREFIXES = ("mcp__plugin_code-assure_code-assure__", "mcp__code-assure__")


def _agent(name):
    text = (ROOT / "agents" / f"{name}.md").read_text(encoding="utf-8").replace("\r\n", "\n")
    front = re.match(r"^---\n(.*?)\n---\n", text, re.S).group(1)
    fields = dict(line.split(": ", 1) for line in front.splitlines())
    tools = [t.strip() for t in fields["tools"].split(",")]
    builtin = {t for t in tools if not t.startswith("mcp__")}
    mcp = set()
    for t in tools:
        if t.startswith("mcp__"):
            prefix = next(p for p in PREFIXES if t.startswith(p))
            mcp.add(t[len(prefix):])
    return fields, builtin, mcp, text


def test_every_named_tool_exists_under_both_install_names():
    known = {t["name"] for t in m.TOOLS}
    for name in ("code-assure-ticketer", "code-assure-fixer"):
        fields, _, mcp, _ = _agent(name)
        assert fields["name"] == name
        assert mcp <= known, mcp - known
        tools = fields["tools"]
        assert all(p + t in tools for t in mcp for p in PREFIXES)  # plugin install and `claude mcp add`


def test_ticketer_can_file_issues_but_not_change_code():
    _, builtin, mcp, text = _agent("code-assure-ticketer")
    assert builtin == {"Read", "Grep", "Glob"}  # no Edit, Write or Bash
    assert {"plan_tickets", "create_tickets"} <= mcp
    assert not mcp & {"prepare_fix", "verify_fix", "open_pr", "render_report"}
    assert "approved `plan_id`" in text


def test_fixer_can_open_draft_prs_but_not_file_issues():
    _, builtin, mcp, text = _agent("code-assure-fixer")
    assert {"prepare_fix", "verify_fix", "open_pr"} <= mcp
    assert not mcp & {"plan_tickets", "create_tickets"}
    assert builtin == {"Read", "Edit", "Write", "Grep", "Glob", "Bash"}
    assert "Never merge" in text or "Merge, approve" in text


def test_no_role_has_a_merge_tool_and_the_plugin_ships_the_server():
    assert not any(w in t["name"] for t in m.TOOLS for w in ("merge", "approve"))
    cfg = json.loads((ROOT / ".mcp.json").read_text(encoding="utf-8"))
    assert cfg["mcpServers"]["code-assure"]["command"] == "code-assure-mcp"
