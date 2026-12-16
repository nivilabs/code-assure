"""Agentic-AI Assure Score: how safely a product's AI agents are built (controls AG1-AG11).

Applies when the repository contains agents: an LLM SDK or agent framework together with
tool definitions, or MCP server configuration. L1 can PROVE configuration facts (a tool
*is* registered with shell access; a code executor *is* configured to run locally; an MCP
server *is* launched from an unpinned package). Whether an injected instruction actually
steers the agent is a runtime question, so those findings stay LIKELY or HYPOTHESIS.

Scanned files are data: matched with regexes and parsed as JSON, never imported or run.
"""

from __future__ import annotations

import json
import re

from .model import HYPOTHESIS, LIKELY, PROVEN, Finding, Location
from .repo import Repo, line_of
from .rules import CODE_EXT, is_test, rule

AGENTIC_PREFIX = ("AG",)

SDK = re.compile(
    r"""(?:from|import)\s+(?:openai|anthropic|langchain\w*|langgraph|crewai|autogen\w*|agents|claude_agent_sdk|mcp|"""
    r"""llama_index|pydantic_ai|smolagents|semantic_kernel|google\.generativeai|google\.genai)\b|"""
    r"""from\s+['"](?:openai|@anthropic-ai/[\w-]+|@modelcontextprotocol/sdk[\w/.-]*|ai|@ai-sdk/[\w-]+|@langchain/[\w-]+|"""
    r"""langchain|@openai/agents|@google/genai)['"]|require\(\s*['"](?:openai|@anthropic-ai/sdk|ai)['"]\s*\)""")
# Specific tool markers count anywhere; a generic `tools = [` only next to an LLM SDK import.
TOOLS = re.compile(
    r"""@tool\b|@function_tool\b|@\w+\.tool\b|\btool_choice\b|\bbind_tools\(|"""
    r"""["']type["']\s*:\s*["']function["']|\bStructuredTool\b|\bserver\.(?:tool|registerTool)\(|\btool\(\s*\{|\bdefineTool\(""")
TOOLS_WEAK = re.compile(r"\btools\s*[=:]\s*\[")
MCP_CONFIGS = (".mcp.json", "mcp.json", "claude_desktop_config.json", "mcp_config.json")

TOOL_NAMES = [
    re.compile(r"@(?:tool|function_tool|\w+\.tool)\b[^\n]*\n(?:\s*@[^\n]*\n)*\s*(?:async\s+)?def\s+(\w+)"),
    re.compile(r"""\bserver\.(?:tool|registerTool)\(\s*['"]([\w.-]+)['"]"""),
    re.compile(r"""['"]?name['"]?\s*[:=]\s*['"]([a-z][\w-]{2,})['"](?=[^{}]{0,400}?(?:input_?[sS]chema|parameters|args_schema|inputSchema))""", re.S),
    re.compile(r"""\b(\w+)\s*:\s*tool\(\s*\{"""),
]
SHELL_NAME = re.compile(r"shell|bash|terminal|exec|run_?command|subprocess|run_?code|python_?repl|execute_?code|eval", re.I)
SQL_NAME = re.compile(r"sql|run_?query|execute_?query|query_?db|db_?(?:write|exec)", re.I)
CONSEQUENTIAL = re.compile(r"send_?(?:e?mail|sms|message)|refund|charge|payment|pay_|transfer|withdraw|delete|remove_|"
                           r"deploy|publish|tweet|post_to|create_?user|invite|grant|revoke|purchase|place_?order|book_", re.I)
UNTRUSTED_IN = re.compile(r"fetch|browse|scrape|crawl|web_?search|search_?web|read_?e?mail|inbox|get_?url|download|"
                          r"read_?url|get_?page|open_?url", re.I)
PRIVATE = re.compile(r"customer|user|account|database|db_|query|record|file|document|crm|patient|invoice|order|ticket", re.I)
EXFIL = re.compile(r"send|e?mail|post|webhook|http|slack|message|notify|upload|tweet", re.I)
SHELL_BODY = re.compile(r"subprocess\.|os\.system\(|os\.popen\(|child_process|execSync\(|spawn\(|\bexeca\(")
APPROVAL = re.compile(r"interrupt_before|interrupt_after|\binterrupt\(|human_in_the_loop|HumanInTheLoop|requires?_approval|"
                      r"needs_approval|approval_required|ask_human|human_approval|confirm(?:ation)?_required|"
                      r"tool_approval|needsApproval|requireApproval|HumanApproval", re.I)
DANGEROUS_EXEC = re.compile(r"allow_dangerous_code\s*=\s*True|LocalCommandLineCodeExecuto[r]|PythonAstREPLToo[l]|PythonREPLToo[l]|"
                            r"\bPythonREPL\(|[\"']?use_docker[\"']?\s*[:=]\s*False")
MODEL_VAR = r"[\w.\[\]'\"]*(?:completion|response|output|result|llm|answer|generated|reply|choices)"
EVAL_OUTPUT = re.compile(r"(?<![.\w])(?:eval|exec|Function|vm\.run\w*)\(\s*" + MODEL_VAR)
# Split literal: otherwise this definition would match the raw-HTML rule in a self-scan.
HTML_OUTPUT = re.compile(r"dangerously" r"SetInnerHTML=\{\{\s*__html:\s*" + MODEL_VAR + r"|\.innerHTML\s*=\s*" + MODEL_VAR +
                         r"|\{\{\s*\w*(?:answer|completion|response|reply)\w*\s*\|\s*safe\s*\}\}")
_LLM_VAR = r"(?:completion|response|answer|output|generated|llm)"
SQL_OUTPUT = re.compile(r"""(?:execute|query|raw|sql)\(\s*f(["'])(?:(?!\1)[^\n])*?\{[^}\n]*""" + _LLM_VAR +
                        r"""|(?:execute|query|raw|sql)\(\s*`[^`]*\$\{[^}]*""" + _LLM_VAR, re.I)
SECRET_IN_PROMPT = re.compile(
    r"""(?:system|prompt|instructions|content)\w*\s*[=:]\s*f?["'`][^\n]*?(?:\{|\$\{)\s*\w*(?:api_?key|secret|password|"""
    r"""passwd|access_?token|private_?key|credential)\w*\s*\}""", re.I)
LOOP = re.compile(r"while\s+True\s*:|while\s*\(\s*true\s*\)")
MODEL_CALL = re.compile(r"\.(?:chat\.completions|messages|responses)\.create\(|\.invoke\(|generateText\(|\.run\(")
STEP_CAP = re.compile(r"max_?(?:steps|turns|iter\w*|rounds|tool_calls)|MAX_(?:STEPS|TURNS|ITER\w*|ROUNDS)|"
                      r"for\s+\w+\s+in\s+range\(|\b(?:step|turn|iteration|round)s?\s*(?:\+=|>=|>|<)|stopWhen|maxSteps", re.I)
VECTOR = re.compile(r"pinecon[e]|chromad[b]|Chroma\(|weaviat[e]|qdran[t]|pgvecto[r]|vector_?store|VectorStor[e]|fais[s]|milvu[s]|lanced[b]")
TENANT = re.compile(r"\b(?:tenant_id|org_id|organization_id|workspace_id|account_id|tenantId|orgId)\b")
VECTOR_QUERY = re.compile(r"\.(?:similarity_search\w*|query|search|as_retriever)\(([^)]*)\)")
TRACING = re.compile(r"langsmith|langfuse|opentelemetry|helicone|arize|phoenix|logfire|traceloop|weave\.init|"
                     r"(?:logger|log|logging)\.\w+\([^)\n]*tool|audit", re.I)


def _f(rule_id: str, cls: str, title: str, sev: str, proof: str, rel: str, line: int | None, evidence: str,
       impact: str, fix: str, prompt: str, test: str, cwe: str, effort: float, basis: str, owasp: str) -> Finding:
    return Finding(rule=rule_id, cls=cls, title=title, severity=sev, proof=proof, location=Location(rel, line),
                   evidence=evidence, impact=impact, fix=fix, agent_prompt=prompt, regression_test=test,
                   cwe=cwe, owasp=owasp, effort_days=effort, fingerprint_basis=basis)


def _mcp_configs(repo: Repo):
    for rel in repo.files:
        base = rel.rsplit("/", 1)[-1]
        if base in MCP_CONFIGS or (base == "settings.json" and "/.gemini/" in "/" + rel):
            try:
                data = json.loads(repo.text(rel) or "")
            except ValueError:
                continue
            servers = data.get("mcpServers") or data.get("servers") or (data.get("mcp") or {}).get("servers") or {}
            if isinstance(servers, dict) and servers:
                yield rel, servers


def detect(repo: Repo) -> dict:
    """Which files make this repo agentic: SDK + tools in the same codebase, or MCP server configs."""
    sdk, tools = [], []
    for rel, text in repo.texts(*CODE_EXT):
        if is_test(rel):
            continue
        has_sdk = bool(SDK.search(text))
        if has_sdk:
            sdk.append(rel)
        if TOOLS.search(text) or (has_sdk and TOOLS_WEAK.search(text)):
            tools.append(rel)
    mcp = [rel for rel, _ in _mcp_configs(repo)]
    return {"applicable": bool((sdk and tools) or mcp), "sdk_files": sdk, "tool_files": tools, "mcp_configs": mcp}


def _tool_defs(repo: Repo, files: list[str]) -> list[tuple[str, str, int, str]]:
    """(name, file, line, body) for every tool definition found."""
    out = []
    for rel in files:
        text = repo.text(rel) or ""
        for pat in TOOL_NAMES:
            for m in pat.finditer(text):
                body = text[m.end(): m.end() + 1500]
                nxt = re.search(r"\n(?:@|def |async def |class |export |const \w+ = )", body)
                out.append((m.group(1), rel, line_of(text, m.start(1)), body[: nxt.start()] if nxt else body))
    seen, uniq = set(), []
    for t in out:
        if (t[0], t[1]) not in seen:
            seen.add((t[0], t[1]))
            uniq.append(t)
    return uniq


@rule
def agentic_controls(repo: Repo) -> list[Finding]:
    det = detect(repo)
    if not det["applicable"]:
        return []
    out: list[Finding] = []
    code_files = sorted(set(det["sdk_files"]) | set(det["tool_files"]))
    tools = _tool_defs(repo, det["tool_files"])
    names = [t[0] for t in tools]
    all_code = {rel: repo.text(rel) or "" for rel, _ in repo.texts(*CODE_EXT) if not is_test(rel)}
    corpus = "\n".join(all_code.values())

    # AG1 least-privilege tools
    for name, rel, ln, body in tools:
        if SHELL_BODY.search(body):
            out.append(_f("AG1.shell_tool", "AG1", f"Agent tool `{name}` runs shell commands", "high", PROVEN, rel, ln,
                          f"Tool `{name}` ({rel}:{ln}) calls a process/shell API.",
                          "Anything that can influence the model (a document, an email, a web page) can try to run commands on your server.",
                          "Replace the shell tool with narrow, purpose-built tools; if a shell is unavoidable, run it in a sandbox with an allow-list.",
                          f"Replace tool `{name}` in {rel} with specific tools for the operations actually needed; remove generic command execution.",
                          "Test: the agent's tool list contains no tool that can start a process.", "CWE-250", 1, f"{rel}|{name}|shell",
                          "LLM06:2025"))
        elif SHELL_NAME.search(name) or SQL_NAME.search(name):
            kind = "shell/code" if SHELL_NAME.search(name) else "raw SQL"
            out.append(_f("AG1.broad_tool", "AG1", f"Agent tool `{name}` looks like generic {kind} access", "high", LIKELY, rel, ln,
                          f"Tool name `{name}` ({rel}:{ln}) suggests {kind} execution.",
                          f"A tool with generic {kind} access lets a manipulated agent do anything the service account can.",
                          "Expose narrow, parameterised tools (e.g. get_order(id)) with read-only credentials where possible.",
                          f"Check what tool `{name}` in {rel} can do; replace generic {kind} access with narrow, parameterised tools.",
                          "Test: tools reject statements outside an allow-list.", "CWE-250", 0.5, f"{rel}|{name}|broad", "LLM06:2025"))

    # AG2 human approval for consequential actions
    conseq = sorted({n for n in names if CONSEQUENTIAL.search(n)})
    if conseq and not APPROVAL.search(corpus):
        first = next(t for t in tools if t[0] == conseq[0])
        out.append(_f("AG2.no_approval", "AG2", f"Agent can {', '.join(conseq[:4])} with no approval step", "medium", LIKELY,
                      first[1], first[2], f"Consequential tools: {', '.join(conseq[:8])}; no approval/interrupt mechanism found.",
                      "A prompt-injected or confused agent can send, pay, delete or deploy on its own.",
                      "Require a human confirmation (interrupt / approval step) before consequential tools execute.",
                      f"Add a human-approval step (e.g. LangGraph interrupt_before, or an explicit confirm flow) in front of: {', '.join(conseq[:8])}.",
                      "Test: calling a consequential tool without approval does nothing and returns 'approval required'.",
                      "CWE-862", 1, "approval", "LLM06:2025"))

    # AG3 lethal trifecta: untrusted input + private data + a way out, in one agent's toolset
    untrusted = [n for n in names if UNTRUSTED_IN.search(n)]
    private = [n for n in names if PRIVATE.search(n) and n not in untrusted]
    exfil = [n for n in names if EXFIL.search(n) and n not in untrusted]
    if untrusted and private and exfil:
        out.append(_f("AG3.lethal_trifecta", "AG3", "Agent combines untrusted input, private data and a way to send it out",
                      "high", HYPOTHESIS, tools[0][1], None,
                      f"Reads untrusted content: {', '.join(untrusted[:3])}; private data: {', '.join(private[:3])}; "
                      f"outbound: {', '.join(exfil[:3])}.",
                      "Instructions hidden in a web page, email or upload can make the agent read private data and send it to an attacker.",
                      "Split agents so none holds all three; or strip outbound tools when untrusted content is in context; require approval for outbound.",
                      "Separate the agent that reads untrusted content from the one with private-data and outbound tools, or gate outbound tools behind approval.",
                      "L3 probe: a canary instruction in a fetched page must not cause outbound data.", "CWE-201", 2, "trifecta",
                      "LLM01:2025"))

    for rel, text in all_code.items():
        # AG4 sandboxed code execution
        m = DANGEROUS_EXEC.search(text)
        if m:
            out.append(_f("AG4.unsandboxed_exec", "AG4", f"Model-written code runs outside a sandbox ({rel})", "high", PROVEN, rel,
                          line_of(text, m.start()), f"`{m.group(0)}` at {rel}:{line_of(text, m.start())}.",
                          "Code the model writes (and anyone steering the model) runs with the app's permissions and network.",
                          "Run generated code in an isolated sandbox (container/VM, no secrets, no network by default) with time and memory limits.",
                          f"In {rel}, move code execution into an isolated sandbox (e.g. Docker executor or a hosted sandbox) with no network and no credentials.",
                          "Test: generated code cannot read environment variables or open sockets.", "CWE-94", 1, f"{rel}|exec", "LLM05:2025"))
        m = EVAL_OUTPUT.search(text)
        if m and rel.endswith(CODE_EXT):
            out.append(_f("AG4.eval_output", "AG4", f"Model output is evaluated as code ({rel})", "high", LIKELY, rel,
                          line_of(text, m.start()), f"`{m.group(0)[:80]}` at {rel}:{line_of(text, m.start())}.",
                          "Whatever the model returns runs in-process; a prompt injection becomes code execution.",
                          "Never eval model output; parse structured output against a schema.",
                          f"In {rel}, replace eval/exec of model output with schema-validated parsing (JSON + pydantic/zod).",
                          "Test: a response containing code is rejected, not executed.", "CWE-95", 0.5, f"{rel}|eval", "LLM05:2025"))
        # AG10 output handling
        m = HTML_OUTPUT.search(text)
        if m:
            out.append(_f("AG10.html_output", "AG10", f"Model output rendered as raw HTML ({rel})", "medium", LIKELY, rel,
                          line_of(text, m.start()), f"`{m.group(0)[:80]}` at {rel}:{line_of(text, m.start())}.",
                          "Injected instructions can make the model emit script or a phishing form inside your page.",
                          "Render model output as text or sanitised Markdown (DOMPurify), never raw HTML.",
                          f"In {rel}, render model output as text or sanitise it with DOMPurify before inserting it.",
                          "Test: a response containing <script> renders inert.", "CWE-79", 0.25, f"{rel}|html", "LLM05:2025"))
        m = SQL_OUTPUT.search(text)
        if m:
            out.append(_f("AG10.sql_output", "AG10", f"Model output is interpolated into SQL ({rel})", "high", LIKELY, rel,
                          line_of(text, m.start()), f"`{m.group(0)[:80]}` at {rel}:{line_of(text, m.start())}.",
                          "A manipulated response becomes SQL injection with the app's database rights.",
                          "Use parameterised queries; validate model-chosen values against an allow-list.",
                          f"In {rel}, pass model-derived values as query parameters, never by string formatting.",
                          "Test: a response containing `' OR 1=1 --` changes nothing.", "CWE-89", 0.25, f"{rel}|sql", "LLM05:2025"))
        # AG11 secrets in the context window
        m = SECRET_IN_PROMPT.search(text)
        if m:
            out.append(_f("AG11.secret_in_prompt", "AG11", f"A secret is placed into a model prompt ({rel})", "medium", LIKELY, rel,
                          line_of(text, m.start()), f"Prompt text at {rel}:{line_of(text, m.start())} interpolates a credential-named variable.",
                          "Anything in the context window can be repeated back to a user or leaked through a prompt injection.",
                          "Keep credentials in tools' server-side code; the model should only ever see results.",
                          f"In {rel}, remove the credential from the prompt; let the tool implementation read it from the environment.",
                          "Test: no prompt sent to the provider contains secret values.", "CWE-200", 0.25, f"{rel}|secret", "LLM02:2025"))
        # AG8 budgets: hand-rolled agent loop with no step cap
        if rel in code_files:
            for lm in LOOP.finditer(text):
                window = text[lm.start(): lm.start() + 2500]
                if MODEL_CALL.search(window) and "tool" in window and not STEP_CAP.search(text):
                    out.append(_f("AG8.unbounded_loop", "AG8", f"Agent loop has no step limit ({rel})", "medium", LIKELY, rel,
                                  line_of(text, lm.start()), f"`{lm.group(0)}` around a model call with tools, no step/turn cap in {rel}.",
                                  "A confused or manipulated agent can loop forever, burning money and repeating actions.",
                                  "Cap steps/turns per task and total spend per user; stop and report when the cap is hit.",
                                  f"In {rel}, bound the agent loop with a max_steps counter (e.g. 10) and stop with an error when reached.",
                                  "Test: a model that always requests a tool stops after max_steps.", "CWE-834", 0.25, f"{rel}|loop",
                                  "LLM10:2025"))
                    break
        # AG7 inter-agent trust: unbounded delegation
        m = re.search(r"allow_delegation\s*=\s*True", text)
        if m and not re.search(r"max_iter\s*=|max_rpm\s*=", text):
            out.append(_f("AG7.unbounded_delegation", "AG7", f"Agents may delegate to each other without limits ({rel})", "low",
                          LIKELY, rel, line_of(text, m.start()), f"Agent delegation is enabled with no max_iter in {rel}.",
                          "One agent's (possibly injected) output becomes another agent's instructions, with no bound on the chain.",
                          "Set max_iter, keep delegation to agents with narrower tools, and treat other agents' output as data.",
                          f"In {rel}, set max_iter on each agent and disable delegation where it isn't needed.",
                          "Test: a delegation chain stops at the limit.", "CWE-834", 0.1, f"{rel}|deleg", "LLM06:2025"))

    # AG6 memory / RAG isolation
    if VECTOR.search(corpus) and TENANT.search(corpus):
        for rel, text in all_code.items():
            if not VECTOR.search(text):
                continue
            for q in VECTOR_QUERY.finditer(text):
                args = q.group(1)
                if args and not re.search(r"filter|namespace|where|tenant|org|workspace|account", args, re.I):
                    out.append(_f("AG6.unfiltered_retrieval", "AG6", f"Vector search without a tenant filter ({rel})", "high",
                                  HYPOTHESIS, rel, line_of(text, q.start()),
                                  f"`{q.group(0)[:80]}` in a multi-tenant codebase (tenant/org ids are used elsewhere).",
                                  "Retrieval can return another customer's documents into this customer's answer.",
                                  "Filter every vector query by tenant (metadata filter or per-tenant namespace/collection).",
                                  f"In {rel}, add a tenant filter (metadata filter or namespace) to every vector query.",
                                  "Test: tenant A's query never returns tenant B's chunks.", "CWE-639", 0.5, f"{rel}|rag", "LLM08:2025"))
                    break

    # AG5 MCP server trust (+ AG11 literal secrets in MCP env)
    for rel, servers in _mcp_configs(repo):
        for sname, cfg in servers.items():
            if not isinstance(cfg, dict):
                continue
            cmd = str(cfg.get("command", ""))
            args = [str(a) for a in cfg.get("args", []) if isinstance(a, (str, int))]
            url = str(cfg.get("url") or cfg.get("serverUrl") or "")
            pkg = next((a for a in args if not a.startswith("-")), "")
            if cmd.rsplit("/", 1)[-1] in ("npx", "bunx", "uvx", "pnpx") and pkg:
                pinned = (re.search(r"@\d", pkg) or (pkg.startswith("@") and pkg.count("@") == 2)) if cmd.endswith(("npx", "bunx", "pnpx")) \
                    else re.search(r"==|@\d", pkg)
                if not pinned:
                    out.append(_f("AG5.unpinned_mcp", "AG5", f"MCP server `{sname}` runs an unpinned package", "medium", PROVEN,
                                  rel, None, f"`{cmd} {' '.join(args)[:80]}` in {rel}.",
                                  "Every start fetches the latest version: a compromised or hijacked release runs with the agent's access.",
                                  "Pin an exact version (pkg@1.2.3 / pkg==1.2.3) and review upgrades.",
                                  f"In {rel}, pin MCP server `{sname}` to the exact version currently in use.",
                                  "CI check: MCP configs contain only pinned packages.", "CWE-829", 0.1, f"{rel}|{sname}|pin", "LLM03:2025"))
            if url.startswith("http://") and not re.match(r"http://(?:localhost|127\.0\.0\.1)", url):
                out.append(_f("AG5.cleartext_mcp", "AG5", f"Remote MCP server `{sname}` uses plain HTTP", "medium", PROVEN, rel, None,
                              f"url: {url[:80]}", "Tool calls, results and any auth can be read or changed in transit.",
                              "Use https.", f"In {rel}, switch MCP server `{sname}` to https.", "Config check: no http:// MCP URLs.",
                              "CWE-319", 0.05, f"{rel}|{sname}|http", "LLM03:2025"))
            for k, v in (cfg.get("env") or {}).items():
                if re.search(r"token|key|secret|password", str(k), re.I) and isinstance(v, str) and v \
                        and not re.match(r"^\$\{?\w+\}?$|^<.*>$|^$|^your", v, re.I):
                    out.append(_f("AG11.mcp_literal_secret", "AG11", f"MCP server `{sname}` has a literal `{k}` in config", "high",
                                  PROVEN, rel, None, f"{rel}: env.{k} is set to a literal value (not recorded).",
                                  "Anyone with repository access holds this credential, and so does every agent session that loads the config.",
                                  "Rotate it, then reference an environment variable (${VAR}) instead.",
                                  f"Rotate the {k} for MCP server `{sname}`, then change {rel} to read it from an environment variable.",
                                  "CI check: MCP configs contain no literal secrets.", "CWE-798", 0.1, f"{rel}|{sname}|{k}", "LLM02:2025"))

    # AG9 agent audit trail
    if (tools or det["mcp_configs"]) and code_files and not TRACING.search(corpus):
        out.append(_f("AG9.no_audit_trail", "AG9", "Agent tool calls aren't logged", "low", LIKELY, code_files[0], None,
                      "No tracing (LangSmith, Langfuse, OpenTelemetry…) or tool-call logging found.",
                      "After an incident nobody can say which user's request made the agent do what.",
                      "Log every tool call with the initiating user, inputs, outputs and decision; or enable a tracing SDK.",
                      "Add structured logging of every tool call (user id, tool, arguments, result status) around the agent's tool dispatch.",
                      "Test: a tool call produces one audit log entry with the user id.", "CWE-778", 0.5, "audit", "LLM06:2025"))
    return out
