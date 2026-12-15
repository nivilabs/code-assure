"""Agentic-AI controls AG1-AG11: each rule's true positive and the false positive it must not produce."""

import json

from code_assure.agentic import detect
from code_assure.engine import assess
from code_assure.repo import Repo

from test_engine import _git_repo

RISKY_AGENT = '''
import subprocess
from openai import OpenAI
from langchain.tools import tool

client = OpenAI()


@tool
def run_shell(cmd: str) -> str:
    """Run a command."""
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout


@tool
def fetch_url(url: str) -> str:
    return http_get(url)


@tool
def query_customers(sql: str) -> list:
    return db.all(sql)


@tool
def run_sql(statement: str) -> list:
    return db.execute(statement)


@tool
def send_email(to: str, body: str) -> None:
    mailer.send(to, body)


def agent(task, api_key):
    system_prompt = f"You are helpful. Use key {api_key} for the billing API."
    messages = [{"role": "system", "content": system_prompt}, {"role": "user", "content": task}]
    while True:
        r = client.chat.completions.create(model="m", messages=messages, tools=TOOLS)
        if not r.choices[0].message.tool_calls:
            return r.choices[0].message.content
        messages.append(dispatch(r))


def run_generated(response):
    exec(response.choices[0].message.content)
'''

SAFE_AGENT = '''
import logging
from openai import OpenAI
from langchain.tools import tool
from langgraph.graph import StateGraph

log = logging.getLogger(__name__)
MAX_STEPS = 8


@tool
def get_order_status(order_id: str) -> str:
    """Read-only lookup."""
    return orders.status(order_id)


@tool
def refund_order(order_id: str) -> str:
    return payments.refund(order_id)


def build():
    g = StateGraph(State)
    return g.compile(interrupt_before=["refund_order"])


def agent(task):
    messages = [{"role": "user", "content": task}]
    for step in range(MAX_STEPS):
        r = client.chat.completions.create(model="m", messages=messages, tools=TOOLS)
        log.info("tool call %s", r)
        if not r.choices[0].message.tool_calls:
            return r.choices[0].message.content


pattern = re.compile("x")
match = pattern.exec(text)  # regex exec is not code execution
'''


def _rules(tmp_path, files, name="r"):
    rep = assess(str(_git_repo(tmp_path / name, files)))
    by: dict[str, list] = {}
    for f in rep.findings:
        by.setdefault(f.rule, []).append(f)
    return rep, by


def test_detection_needs_sdk_and_tools_or_mcp(tmp_path):
    assert detect(Repo.open(_git_repo(tmp_path / "a", {"agent.py": RISKY_AGENT})))["applicable"]
    # an LLM call without tools is not an agent; a tools list without an LLM SDK isn't either
    plain = "from openai import OpenAI\nOpenAI().chat.completions.create(model='m', messages=[])\n"
    assert not detect(Repo.open(_git_repo(tmp_path / "b", {"chat.py": plain, "ui.js": "const tools = [1]\n"})))["applicable"]
    assert detect(Repo.open(_git_repo(tmp_path / "c", {".mcp.json": json.dumps({"mcpServers": {"x": {"command": "node"}}})})))["applicable"]


def test_risky_agent(tmp_path):
    rep, by = _rules(tmp_path, {"app/agent.py": RISKY_AGENT})
    assert by["AG1.shell_tool"][0].severity == "high" and by["AG1.shell_tool"][0].proof == "proven"
    assert [f.title for f in by["AG1.broad_tool"]] == ["Agent tool `run_sql` looks like generic raw SQL access"]
    assert "send_email" in by["AG2.no_approval"][0].title
    assert by["AG3.lethal_trifecta"][0].proof == "hypothesis"
    assert by["AG4.eval_output"][0].proposed_severity == "high"  # likely: capped to medium
    assert by["AG8.unbounded_loop"][0].location.line > 0
    assert by["AG11.secret_in_prompt"]
    assert by["AG9.no_audit_trail"]
    sub = next(s for s in rep.to_json()["subscores"] if s["id"] == "agentic")
    assert sub["grade"] in ("C", "D", "F")  # a proven High (shell tool) caps it
    assert rep.grade in ("C", "D", "F")    # and the main grade too
    assert any(c["control"] == "LLM06:2025 Excessive Agency" and c["status"] == "gap" for c in rep.compliance)
    assert any(r["id"] == "AG" for r in rep.root_causes)


def test_well_built_agent_has_no_findings(tmp_path):
    rep, by = _rules(tmp_path, {"app/agent.py": SAFE_AGENT})
    assert not [r for r in by if r.startswith("AG")], sorted(by)
    sub = next(s for s in rep.to_json()["subscores"] if s["id"] == "agentic")
    assert sub["grade"] == "A" and sub["score"] == 100


def test_no_agentic_score_without_agents(tmp_path):
    rep, by = _rules(tmp_path, {"app/main.py": "print('hi')\n"})
    assert not any(s["id"] == "agentic" for s in rep.to_json()["subscores"])


def test_unsandboxed_exec_vs_docker(tmp_path):
    bad = "from autogen import AssistantAgent\nfrom autogen.coding import LocalCommandLineCodeExecutor\ntools=[]\n" \
          "ex = LocalCommandLineCodeExecutor(work_dir='w')\n"
    good = "from autogen import AssistantAgent\nfrom autogen.coding import DockerCommandLineCodeExecutor\ntools=[]\n" \
           "ex = DockerCommandLineCodeExecutor(image='python:3.12-slim')\n"
    _, by = _rules(tmp_path, {"a.py": bad}, "a")
    assert by["AG4.unsandboxed_exec"][0].proof == "proven"
    _, by = _rules(tmp_path, {"a.py": good}, "b")
    assert "AG4.unsandboxed_exec" not in by


def test_output_handling(tmp_path):
    ui = "import OpenAI from 'openai'\nconst tools = [];\n" \
         "export const A = ({response}) => <div dangerouslySetInnerHTML={{__html: response.text}} />;\n"
    sql = "from openai import OpenAI\ntools=[]\ndef f(answer):\n    cur.execute(f\"SELECT * FROM t WHERE name = '{answer}'\")\n"
    _, by = _rules(tmp_path, {"ui.jsx": ui, "db.py": sql}, "a")
    assert by["AG10.html_output"] and by["AG10.sql_output"]
    ok_ui = ui.replace("dangerouslySetInnerHTML={{__html: response.text}}", "children={response.text}")
    ok_sql = sql.replace("cur.execute(f\"SELECT * FROM t WHERE name = '{answer}'\")",
                         "cur.execute(\"SELECT * FROM t WHERE name = %s\", (answer,))")
    _, by = _rules(tmp_path, {"ui.jsx": ok_ui, "db.py": ok_sql}, "b")
    assert "AG10.html_output" not in by and "AG10.sql_output" not in by


def test_mcp_config(tmp_path):
    token = "ghp_" + "x" * 4 + "Rk2" + "9" * 29
    cfg = {"mcpServers": {
        "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"],
                   "env": {"GITHUB_TOKEN": token}},
        "remote": {"url": "http://tools.example.com/mcp"},
        "pinned": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21", "/data"]},
        "py": {"command": "uvx", "args": ["mcp-server-fetch==2025.4.7"]},
        "local": {"url": "http://localhost:3000/mcp"},
        "envref": {"command": "node", "args": ["s.js"], "env": {"API_KEY": "${API_KEY}"}},
    }}
    rep, by = _rules(tmp_path, {".mcp.json": json.dumps(cfg)})
    assert [f.title for f in by["AG5.unpinned_mcp"]] == ["MCP server `github` runs an unpinned package"]
    assert [f.title for f in by["AG5.cleartext_mcp"]] == ["Remote MCP server `remote` uses plain HTTP"]
    assert [f.title for f in by["AG11.mcp_literal_secret"]] == ["MCP server `github` has a literal `GITHUB_TOKEN` in config"]
    assert token not in json.dumps(rep.to_json())


def test_rag_without_tenant_filter(tmp_path):
    bad = "from langchain_community.vectorstores import Chroma\nfrom openai import OpenAI\ntools=[]\n" \
          "def ask(q, org_id):\n    docs = store.similarity_search(q, k=4)\n"
    good = bad.replace("store.similarity_search(q, k=4)", "store.similarity_search(q, k=4, filter={'org_id': org_id})")
    _, by = _rules(tmp_path, {"rag.py": bad}, "a")
    assert by["AG6.unfiltered_retrieval"][0].proof == "hypothesis"
    _, by = _rules(tmp_path, {"rag.py": good}, "b")
    assert "AG6.unfiltered_retrieval" not in by


def test_delegation(tmp_path):
    bad = "from crewai import Agent\ntools=[]\na = Agent(role='r', allow_delegation=True)\n"
    _, by = _rules(tmp_path, {"crew.py": bad}, "a")
    assert by["AG7.unbounded_delegation"]
    _, by = _rules(tmp_path, {"crew.py": bad.replace("allow_delegation=True", "allow_delegation=True, max_iter=5")}, "b")
    assert "AG7.unbounded_delegation" not in by
