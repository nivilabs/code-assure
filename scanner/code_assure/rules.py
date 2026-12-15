"""L1 deterministic analyzers: the docs/TAXONOMY.md taxonomy as executable rules.

Every rule only *proposes* a severity. ``verifier.py`` decides what is
reported: a Critical/High survives only with proof status PROVEN.

PROVEN here means the evidence is a deterministic fact about the repository,
e.g. "a live Stripe key is in a git-tracked file" or "requirements.txt pins
nothing". Anything that depends on how the app behaves when deployed (are the
rules in the repo the rules in production? is that SQL reachable with user
input?) is LIKELY or HYPOTHESIS until an L3 probe proves it (Phase 1b/2).
"""

from __future__ import annotations

import difflib
import json
import re
from collections import defaultdict
from typing import Callable

from .model import HYPOTHESIS, LIKELY, PROVEN, Finding, Location
from .repo import Repo, line_of, redact

Rule = Callable[[Repo], list[Finding]]
RULES: list[Rule] = []


def rule(fn: Rule) -> Rule:
    RULES.append(fn)
    return fn


CODE_EXT = (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".dart")
TEST_HINTS = ("/test", "test_", "_test.", ".test.", ".spec.", "/tests/", "__tests__", "/fixtures/", "/mocks/")


def is_test(rel: str) -> bool:
    low = "/" + rel.lower()
    return any(h in low for h in TEST_HINTS)


PLACEHOLDER = re.compile(
    r"(x{4,}|your[_-]|example|placeholder|changeme|dummy|<[^>]+>|\.\.\.|\$\{|\{\{|redacted|fake|sample)",
    re.I,
)


# ---------------------------------------------------------------- S3 secrets

SECRET_PATTERNS: list[tuple[str, str, str, re.Pattern[str]]] = [
    # (rule suffix, human name, requested severity, pattern)
    ("stripe_live", "Stripe live secret key", "critical", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{20,}")),
    ("stripe_test", "Stripe test secret key", "medium", re.compile(r"\bsk_test_[0-9A-Za-z]{20,}")),
    ("stripe_whsec", "Stripe webhook signing secret", "high", re.compile(r"\bwhsec_[0-9A-Za-z]{20,}")),
    ("aws", "AWS access key id", "critical", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("anthropic", "Anthropic API key", "critical", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("openai", "OpenAI API key", "critical", re.compile(r"\bsk-(proj-)?[A-Za-z0-9_\-]{32,}")),
    ("github", "GitHub token", "critical", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})")),
    ("slack", "Slack token", "high", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("private_key", "Private key block", "critical",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----(?:\\n|\s)+[A-Za-z0-9+/=]{64,}")),
    ("gcp_sa", "Google service-account private key", "critical", re.compile(r"\"private_key\"\s*:\s*\"-----BEGIN")),
    ("db_url", "Database URL with password", "critical",
     re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/'\"@]+:([^@\s'\"]{6,})@[^\s'\"]+")),
    ("sendgrid", "SendGrid API key", "high", re.compile(r"\bSG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}")),
    ("twilio", "Twilio auth token/key", "high", re.compile(r"\bSK[0-9a-f]{32}\b")),
]


@rule
def secrets_in_tree(repo: Repo) -> list[Finding]:
    out: list[Finding] = []
    for rel, text in repo.texts():
        for suffix, name, sev, pat in SECRET_PATTERNS:
            for m in pat.finditer(text):
                value = m.group(0)
                if PLACEHOLDER.search(value) or len(set(value[-12:])) <= 2:
                    continue
                in_test = is_test(rel)
                tracked = repo.is_git
                proof = PROVEN if tracked else LIKELY
                eff_sev = sev
                cls = "S3"
                if suffix == "stripe_test":
                    cls = "S4"
                if in_test and sev in ("critical", "high"):
                    eff_sev = "high"  # still a real key, but likely a test fixture
                ln = line_of(text, m.start())
                where = "git-tracked file" if tracked else "file in the uploaded tree"
                out.append(Finding(
                    rule=f"S3.secret.{suffix}", cls=cls,
                    title=f"{name} committed in source",
                    severity=eff_sev, proof=proof,
                    location=Location(rel, ln),
                    evidence=f"{name} found in a {where}: {redact(value)}",
                    impact=(f"Anyone with read access to the repository (every collaborator, CI system, fork, "
                            f"backup or leaked clone) holds this {name.lower()}. It stays valid until rotated."),
                    fix=("Rotate the credential first (assume it is compromised), then move it to a secret "
                         "manager / CI secret and read it from the environment. Remove it from git history "
                         "(git filter-repo) only after rotating."),
                    agent_prompt=(f"In {rel} line {ln} a {name} is hard-coded. Replace the literal with a read "
                                  f"from an environment variable that is populated from our secret manager; fail "
                                  f"closed (raise at startup) if the variable is missing — do NOT add a default "
                                  f"value. Do not print the value anywhere. Add the variable name to .env.example "
                                  f"with an empty value."),
                    regression_test=("CI step: run `code-assure scan . --fail-on high` (or gitleaks) on every PR; "
                                     "the build fails while any live credential pattern is tracked."),
                    cwe="CWE-798", owasp="A07:2021", effort_days=0.5,
                    fingerprint_basis=f"{suffix}:{redact(value)}",
                ))
    return out


@rule
def env_files_committed(repo: Repo) -> list[Finding]:
    out = []
    tracked = [f for f in repo.files if f.rsplit("/", 1)[-1].startswith(".env")
               and not f.endswith((".example", ".sample", ".template"))]
    for rel in tracked:
        secretish = _secret_assignments(repo.text(rel) or "")
        if not secretish:
            out.append(Finding(
                rule="S3.env_file_tracked_config", cls="S3", title=".env-style file tracked in git (configuration only)",
                severity="low", proof=PROVEN, location=Location(rel, 1),
                evidence=f"`{rel}` is in the git index; no secret-shaped values found in it (names, paths, ids, flags only).",
                impact="No credential exposed today, but the next person to fill in a value will commit it.",
                fix="Rename to `.env.example`, keep values empty, and git-ignore the real file.",
                agent_prompt=f"Rename {rel} to a `.env.example` file with empty values, and make sure .gitignore ignores `.env*` except `.env.example`.",
                regression_test="CI: fail if a tracked .env-style file (other than *.example) has a non-empty value for a *PASS*/*SECRET*/*TOKEN*/*KEY* variable.",
                cwe="CWE-538", owasp="A05:2021", effort_days=0.1, fingerprint_basis=rel,
            ))
            continue
        out.append(Finding(
            rule="S3.env_file_tracked", cls="S3", title=".env file with secret values tracked in git",
            severity="high", proof=PROVEN, location=Location(rel, 1),
            evidence=f"`{rel}` is in the git index and sets {len(secretish)} secret-named variable(s): {', '.join(secretish[:8])} (values not shown).",
            impact="Environment files usually hold every credential the service has.",
            fix="git rm --cached the file, add `.env*` (with `!.env.example`) to .gitignore, rotate whatever it held.",
            agent_prompt=f"Untrack {rel} (git rm --cached), add .env* and !.env.example to .gitignore, and create {rel}.example listing the variable names with empty values.",
            regression_test="CI: fail if `git ls-files | grep -E '(^|/)\\.env($|\\.)' | grep -v example` is non-empty.",
            cwe="CWE-538", owasp="A05:2021", effort_days=0.25, fingerprint_basis=rel,
        ))
    historic = [h for h in repo.history_env_files() if h not in tracked]
    if historic:
        out.append(Finding(
            rule="S3.env_file_in_history", cls="S3", title=".env file(s) present in git history",
            severity="high", proof=LIKELY, location=Location(historic[0]),
            evidence=f"{len(historic)} .env-style file(s) were committed at some point: " + ", ".join(historic[:5]),
            impact="Deleted files stay readable in every clone's history; the credentials they held may still be valid.",
            fix="Check whether each credential that was in those files has been rotated since. Rotate any that were not.",
            agent_prompt="List the variable names (never values) that appear in the historic .env files named in this finding and produce a rotation checklist.",
            regression_test="Same CI secret scan as above, run with history (`gitleaks detect --log-opts=--all`) weekly.",
            cwe="CWE-538", owasp="A05:2021", effort_days=0.5, fingerprint_basis=",".join(historic),
        ))
    return out


SECRET_NAME = re.compile(r"PASS|SECRET|TOKEN|API_?KEY|PRIVATE|CREDENTIAL|DSN|DATABASE_URL", re.I)


def _secret_assignments(text: str) -> list[str]:
    names = []
    for raw in text.splitlines():
        line = raw.strip().lstrip('"').removeprefix("export ").strip()
        if line.startswith("#") or "=" not in line:
            continue
        k, v = (x.strip().strip('"\',') for x in line.split("=", 1))
        if not SECRET_NAME.search(k) or len(v) < 8 or PLACEHOLDER.search(v):
            continue
        if re.search(r"[/\\]|\.json$|\.pem$|^projects/", v) and "://" not in v:
            continue  # a path to a credential file is not the credential
        names.append(k)
    return names


CLIENT_PREFIX = re.compile(
    r"\b((?:NEXT_PUBLIC|VITE|EXPO_PUBLIC|REACT_APP|PUBLIC)_[A-Z0-9_]*(?:SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|STRIPE_SK|ADMIN_KEY)[A-Z0-9_]*)"
)


@rule
def secrets_exposed_to_client(repo: Repo) -> list[Finding]:
    out, seen = [], set()
    for rel, text in repo.texts():
        for m in CLIENT_PREFIX.finditer(text):
            var = m.group(1)
            if var in seen:
                continue
            seen.add(var)
            ln = line_of(text, m.start())
            out.append(Finding(
                rule="S3.client_prefix", cls="S3",
                title=f"Secret-looking variable `{var}` uses a browser-exposed prefix",
                severity="high", proof=LIKELY, location=Location(rel, ln),
                evidence=f"`{var}`: build tools inline variables with this prefix into the client bundle.",
                impact="The value ships to every visitor's browser.",
                fix="Rename without the public prefix and read it only on the server.",
                agent_prompt=f"`{var}` (in {rel}:{ln}) is exposed to the browser by its prefix. Move every use to server-side code, rename it without the public prefix, and make the client call a server endpoint instead.",
                regression_test="L3 bundle scan: fetch the deployed JS bundle and assert the value does not appear.",
                cwe="CWE-200", owasp="A01:2021", effort_days=1, fingerprint_basis=var,
            ))
    return out


# ------------------------------------------------------- S4 config / A4 fail-open

PY_EXCEPT_PASS = re.compile(r"^[ \t]*except(?:[ \t]+(?:Exception|BaseException)(?:[ \t]+as[ \t]+\w+)?)?[ \t]*:[ \t]*(?:#.*)?\n[ \t]*pass\b", re.M)
JS_EMPTY_CATCH = re.compile(r"catch\s*(?:\(\s*\w*\s*\))?\s*\{\s*\}")
DART_EMPTY_CATCH = re.compile(r"catch\s*\(\s*\w+(?:\s*,\s*\w+)?\s*\)\s*\{\s*\}")


@rule
def fail_open_handlers(repo: Repo) -> list[Finding]:
    out = []
    for rel, text in repo.texts(*CODE_EXT):
        if is_test(rel):
            continue
        pat = PY_EXCEPT_PASS if rel.endswith(".py") else DART_EMPTY_CATCH if rel.endswith(".dart") else JS_EMPTY_CATCH
        hits = [line_of(text, m.start()) for m in pat.finditer(text)]
        if not hits:
            continue
        out.append(Finding(
            rule="A4.swallowed_exception", cls="A4",
            title=f"{len(hits)} swallowed exception(s) in {rel.rsplit('/', 1)[-1]}",
            severity="low", proof=PROVEN, location=Location(rel, hits[0]),
            evidence=f"Exception caught and discarded at line(s) {', '.join(map(str, hits[:12]))}{' …' if len(hits) > 12 else ''}.",
            impact=("When the guarded code is an auth, billing or config step, the failure is silently skipped and "
                    "the request continues: the control fails open and nobody is alerted."),
            fix="Catch the specific exception, log it with context, and either re-raise or return an explicit denial.",
            agent_prompt=(f"In {rel}, lines {', '.join(map(str, hits[:12]))} swallow exceptions. For each: narrow the "
                          f"exception type, log it (logger.exception / console.error) with enough context to debug, "
                          f"and decide explicitly whether to re-raise or deny. Never continue as if the step succeeded "
                          f"when it guards auth, payments, config or data writes."),
            regression_test="Unit test per guarded step: force the dependency to raise and assert the request is denied (not allowed).",
            cwe="CWE-390", owasp="A09:2021", effort_days=0.25 + 0.1 * min(len(hits), 10),
            fingerprint_basis=rel,
        ))
    return out


SECRET_DEFAULT = re.compile(
    r"""(?:os\.getenv|os\.environ\.get|getenv)\(\s*["']([A-Z0-9_]*(?:SECRET|PASSWORD|PASS|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*)["']\s*,\s*["']([^"']+)["']"""
)


@rule
def secret_env_defaults(repo: Repo) -> list[Finding]:
    out = []
    for rel, text in repo.texts(".py"):
        if is_test(rel):
            continue
        for m in SECRET_DEFAULT.finditer(text):
            ln = line_of(text, m.start())
            var = m.group(1)
            out.append(Finding(
                rule="S4.secret_default", cls="S4",
                title=f"`{var}` silently falls back to a hard-coded default",
                severity="high", proof=LIKELY, location=Location(rel, ln),
                evidence=f"`{var}` has a non-empty literal default ({redact(m.group(2))}).",
                impact="If the variable is missing or misnamed in an environment, the service runs with a known value instead of failing.",
                fix="Remove the default; raise at startup when the variable is missing.",
                agent_prompt=f"In {rel}:{ln}, `{var}` has a hard-coded fallback. Remove it and fail fast at startup if `{var}` is unset (raise a clear error naming the variable).",
                regression_test=f"Test: start the app with `{var}` unset and assert startup fails.",
                cwe="CWE-1188", owasp="A05:2021", effort_days=0.25, fingerprint_basis=var,
            ))
    return out


ENV_READ = re.compile(
    r"""(?:os\.getenv|os\.environ\.get|os\.environ\[|getenv|process\.env\.|process\.env\[|Platform\.environment\[|String\.fromEnvironment\()\s*\(?["']?([A-Z][A-Z0-9_]{2,})"""
)
UPPER_TOKEN = re.compile(r"\b([A-Z][A-Z0-9_]{3,})\b")
CONFIG_FILES = (".env.example", ".tf", ".yml", ".yaml", "dockerfile", ".toml", ".sh", ".ps1", ".tfvars")


def _env_twin(a: str, b: str) -> bool:
    """SMTP_PASS vs SMTP_PASSWORD: same shape, only the last segment differs by truncation or a typo."""
    sa, sb = a.split("_"), b.split("_")
    if a == b or len(sa) < 2 or len(sa) != len(sb) or sa[:-1] != sb[:-1]:
        return False
    x, y = sa[-1], sb[-1]
    return x.startswith(y) or y.startswith(x) or difflib.SequenceMatcher(None, x, y).ratio() >= 0.75


@rule
def env_name_mismatch(repo: Repo) -> list[Finding]:
    """The SMTP_PASS vs SMTP_PASSWORD class (docs/TAXONOMY.md, S4+A4): a renamed env var silently falls back."""
    reads: dict[str, tuple[str, int]] = {}
    for rel, text in repo.texts(*CODE_EXT):
        if is_test(rel):
            continue
        for m in ENV_READ.finditer(text):
            reads.setdefault(m.group(1), (rel, line_of(text, m.start())))
    defined: set[str] = set()
    for rel, text in repo.texts():
        if rel.lower().endswith(CONFIG_FILES) or rel.rsplit("/", 1)[-1].lower().startswith(".env"):
            defined.update(UPPER_TOKEN.findall(text))
    if not defined:
        return []
    out = []
    for var, (rel, ln) in sorted(reads.items()):
        if var in defined:
            continue
        close = [d for d in defined if _env_twin(var, d)]
        if not close:
            continue
        near = sorted(close, key=lambda d: -difflib.SequenceMatcher(None, var, d).ratio())[0]
        out.append(Finding(
            rule="S4.env_name_mismatch", cls="S4",
            title=f"Code reads `{var}` but deployment config defines `{near}`",
            severity="medium", proof=HYPOTHESIS, location=Location(rel, ln),
            evidence=f"`{var}` is read in code and never set in any tracked config file; the similar name `{near}` is.",
            impact="A misnamed variable reads as missing; if the code tolerates that, the feature silently runs unconfigured.",
            fix="Pick one name, use it everywhere, and validate required settings at startup.",
            agent_prompt=f"Code at {rel}:{ln} reads `{var}`; our config files define `{near}`. Confirm which is correct, rename consistently, and add a startup check that lists missing required settings.",
            regression_test="A settings test that loads the deployment's variable list and asserts every name the code reads is present.",
            cwe="CWE-1188", owasp="A05:2021", effort_days=0.25, fingerprint_basis=f"{var}~{near}",
        ))
    return out


@rule
def cors_and_debug(repo: Repo) -> list[Finding]:
    out = []
    for rel, text in repo.texts(*CODE_EXT):
        if is_test(rel):
            continue
        star = re.search(r"allow_origins\s*=\s*\[\s*[\"']\*[\"']\s*\]", text) or \
            re.search(r"origin\s*:\s*(?:[\"']\*[\"']|true)", text)
        creds = re.search(r"allow_credentials\s*=\s*True|credentials\s*:\s*true", text)
        if star and creds:
            out.append(Finding(
                rule="S4.cors_wildcard_credentials", cls="S4",
                title="CORS allows any origin together with credentials",
                severity="high", proof=LIKELY, location=Location(rel, line_of(text, star.start())),
                evidence="Wildcard/reflected origin and credentials enabled in the same CORS configuration.",
                impact="Any website a signed-in user visits may be able to call this API as that user.",
                fix="List the exact allowed origins from configuration; disable credentials if auth uses a bearer header.",
                agent_prompt=f"Tighten CORS in {rel}: replace the wildcard with an explicit origin list read from a CORS_ORIGINS setting, and set credentials off unless cookies are actually used.",
                regression_test="Test: a preflight from https://evil.example is refused; one from the app origin is allowed.",
                cwe="CWE-942", owasp="A05:2021", effort_days=0.25, fingerprint_basis="cors",
            ))
        elif star:
            out.append(Finding(
                rule="S4.cors_wildcard", cls="S4", title="CORS allows any origin",
                severity="low", proof=PROVEN, location=Location(rel, line_of(text, star.start())),
                evidence="Wildcard origin in CORS configuration.",
                impact="Low on its own with bearer-token auth; widens exposure if cookies are ever added.",
                fix="Restrict to the app's own origins.",
                agent_prompt=f"In {rel}, replace the wildcard CORS origin with an explicit list read from configuration.",
                regression_test="Preflight from an unknown origin is refused.",
                cwe="CWE-942", owasp="A05:2021", effort_days=0.1, fingerprint_basis="cors*",
            ))
        dbg = re.search(r"\.run\([^)]*debug\s*=\s*True|^DEBUG\s*=\s*True", text, re.M)
        if dbg:
            out.append(Finding(
                rule="S4.debug_enabled", cls="S4", title="Debug mode enabled in code",
                severity="medium", proof=LIKELY, location=Location(rel, line_of(text, dbg.start())),
                evidence="Debug flag hard-coded to True.",
                impact="Debug servers can expose stack traces, settings and sometimes an interactive console.",
                fix="Drive debug from an environment setting that defaults to off.",
                agent_prompt=f"In {rel}, make debug mode come from an env var defaulting to False.",
                regression_test="Production config test asserts debug is False.",
                cwe="CWE-489", owasp="A05:2021", effort_days=0.1, fingerprint_basis="debug",
            ))
    return out


# --------------------------------------------------------------- S5 supply chain

REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-\[\],]*)\s*(.*)$")


def _req_packages(text: str) -> tuple[list[str], list[str]]:
    pinned, unpinned = [], []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "--")):
            continue
        if "git+" in line or "://" in line:
            (pinned if "@" in line.split("://", 1)[-1] else unpinned).append(line)
            continue
        m = REQ_LINE.match(line)
        if not m:
            continue
        (pinned if "==" in m.group(2) or "===" in m.group(2) else unpinned).append(m.group(1))
    return pinned, unpinned


@rule
def dependency_pinning(repo: Repo) -> list[Finding]:
    out = []
    for rel in repo.files:
        name = rel.rsplit("/", 1)[-1].lower()
        if name.startswith("requirements") and name.endswith(".txt"):
            text = repo.text(rel) or ""
            pinned, unpinned = _req_packages(text)
            if unpinned:
                out.append(Finding(
                    rule="S5.unpinned_python", cls="S5",
                    title=f"{len(unpinned)} of {len(pinned) + len(unpinned)} Python dependencies unpinned in {rel}",
                    severity="medium", proof=PROVEN, location=Location(rel, 1),
                    evidence="Unpinned: " + ", ".join(unpinned[:15]) + (" …" if len(unpinned) > 15 else ""),
                    impact=("Each build can resolve different versions, including transitive ones: a deploy can "
                            "silently pick up a breaking or malicious release (a real production-outage class)."),
                    fix="Generate a fully pinned lock (pip-compile / uv lock) with hashes and install from it in CI and Docker.",
                    agent_prompt=f"Pin every dependency in {rel}: create requirements.in from the current names, generate a locked requirements.txt with exact versions and --generate-hashes (pip-tools or uv), and make the Dockerfile/CI install with --require-hashes.",
                    regression_test="CI step fails if any requirements line lacks `==`.",
                    cwe="CWE-1104", owasp="A06:2021", effort_days=0.5, fingerprint_basis=rel,
                ))
        if name == "package.json" and "/node_modules/" not in "/" + rel:
            folder = rel.rsplit("/", 1)[0] + "/" if "/" in rel else ""
            has_lock = any(repo.exists(folder + lf) for lf in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock"))
            text = repo.text(rel) or "{}"
            loose = []
            try:
                pj = json.loads(text)
                for sec in ("dependencies", "devDependencies"):
                    for k, v in (pj.get(sec) or {}).items():
                        if isinstance(v, str) and v.strip() in ("*", "latest", "") :
                            loose.append(k)
            except ValueError:
                pass
            if not has_lock or loose:
                out.append(Finding(
                    rule="S5.npm_unlocked", cls="S5",
                    title=f"npm dependencies not locked in {rel}",
                    severity="medium", proof=PROVEN, location=Location(rel, 1),
                    evidence=("No lockfile next to package.json. " if not has_lock else "")
                    + (f"Floating versions: {', '.join(loose)}." if loose else ""),
                    impact="Builds are not reproducible; a compromised or broken release is picked up automatically.",
                    fix="Commit the lockfile and install with `npm ci`; replace '*'/'latest' with exact versions.",
                    agent_prompt=f"For {rel}: commit a lockfile, replace any '*' or 'latest' versions with the currently installed exact versions, and switch CI/Docker to `npm ci`.",
                    regression_test="CI uses `npm ci`, which fails when package.json and the lockfile disagree.",
                    cwe="CWE-1104", owasp="A06:2021", effort_days=0.25, fingerprint_basis=rel,
                ))
    # GitHub Actions pinned by tag rather than commit SHA
    tag_refs = []
    for rel, text in repo.texts(".yml", ".yaml"):
        if ".github/workflows/" not in rel:
            continue
        for m in re.finditer(r"uses:\s*([\w.\-]+/[\w.\-/]+)@([\w.\-]+)", text):
            if not re.fullmatch(r"[0-9a-f]{40}", m.group(2)) and not m.group(1).startswith(("actions/", "github/")):
                tag_refs.append(f"{m.group(1)}@{m.group(2)}")
    if tag_refs:
        uniq = sorted(set(tag_refs))
        out.append(Finding(
            rule="S5.actions_unpinned", cls="S5",
            title=f"{len(uniq)} third-party GitHub Actions pinned by tag, not commit SHA",
            severity="low", proof=PROVEN, location=Location(".github/workflows"),
            evidence=", ".join(uniq[:10]),
            impact="A moved or compromised tag runs new code inside CI, which holds deploy credentials (tj-actions class, 2025).",
            fix="Pin third-party actions to a full commit SHA (with the tag as a comment); let Dependabot bump them.",
            agent_prompt="In .github/workflows, replace every third-party `uses: owner/action@tag` with the full commit SHA of that tag, keeping `# tag` as a comment. Add a Dependabot config for github-actions.",
            regression_test="CI lint (e.g. zizmor / pinact) fails on unpinned third-party actions.",
            cwe="CWE-829", owasp="A08:2021", effort_days=0.25, fingerprint_basis="actions",
        ))
    return out


# -------------------------------------------------- S1 data-access rules (BaaS)

@rule
def baas_rules(repo: Repo) -> list[Finding]:
    out = []
    for rel, text in repo.texts(".rules"):
        for m in re.finditer(r"allow\s+([a-z, ]+?)\s*(?::\s*if\s+true\s*;|;)", text):
            out.append(_open_rule(rel, line_of(text, m.start()), m.group(0).strip(), "critical",
                                  "Rule allows the operation unconditionally"))
        for m in re.finditer(r"allow\s+([a-z, ]+?)\s*:\s*if\s+request\.auth\s*!=\s*null\s*;", text):
            out.append(_open_rule(rel, line_of(text, m.start()), m.group(0).strip(), "high",
                                  "Any signed-in user passes (no owner/tenant check)"))
    created, rls = {}, set()
    for rel, text in repo.texts(".sql"):
        for m in re.finditer(r"create\s+table\s+(?:if\s+not\s+exists\s+)?(?:public\.)?\"?(\w+)", text, re.I):
            created.setdefault(m.group(1).lower(), (rel, line_of(text, m.start())))
        for m in re.finditer(r"alter\s+table\s+(?:public\.)?\"?(\w+)\"?\s+enable\s+row\s+level\s+security", text, re.I):
            rls.add(m.group(1).lower())
        for m in re.finditer(r"create\s+policy[^;]*?using\s*\(\s*true\s*\)", text, re.I | re.S):
            out.append(_open_rule(rel, line_of(text, m.start()), "USING (true)", "critical",
                                  "Row-level-security policy is always true"))
    is_supabase = any("supabase" in f.lower() for f in repo.files)
    if is_supabase:
        for t, (rel, ln) in created.items():
            if t not in rls:
                out.append(Finding(
                    rule="S1.rls_missing", cls="S1", title=f"Table `{t}` has no row-level security enabled",
                    severity="high", proof=HYPOTHESIS, location=Location(rel, ln),
                    evidence=f"`create table {t}` found; no `enable row level security` for it in tracked migrations.",
                    impact="With Supabase's public anon key, every row may be readable and writable by anyone (CVE-2025-48757 class).",
                    fix="Enable RLS and add owner/tenant-scoped policies.",
                    agent_prompt=f"Add a migration that enables row level security on `{t}` and creates select/insert/update/delete policies scoped to auth.uid() (and the tenant column, if any).",
                    regression_test="L3 canary probe: tenant A's session cannot read tenant B's canary row.",
                    cwe="CWE-284", owasp="A01:2021", effort_days=1, fingerprint_basis=t,
                ))
    return out


def _open_rule(rel: str, ln: int, snippet: str, sev: str, what: str) -> Finding:
    return Finding(
        rule="S1.open_data_rule", cls="S1", title=f"{what} ({rel.rsplit('/', 1)[-1]}:{ln})",
        severity=sev, proof=LIKELY, location=Location(rel, ln),
        evidence=f"`{snippet}` — proof requires an L3 cross-tenant canary probe against the deployed rules.",
        impact="If these are the deployed rules, one user (or anyone) can read or change other users' data.",
        fix="Scope every rule to the owner or tenant: compare resource data to request.auth.uid / org membership.",
        agent_prompt=f"In {rel} line {ln} the rule `{snippet}` is too broad. Rewrite it so access requires the document's owner/org to match the caller (request.auth.uid or a membership lookup). Add emulator tests proving a second user is denied.",
        regression_test="Firestore emulator / Supabase test: user B is denied on user A's document.",
        cwe="CWE-284", owasp="A01:2021", effort_days=1, fingerprint_basis=snippet,
    )


# ------------------------------------------------------------- S6 injection

INJECTION = [
    ("S6.sql_fstring", r"\.execute\(\s*f[\"']|\.execute\(\s*[\"'][^\"']*[\"']\s*%|\.execute\(\s*[\"'][^\"']*[\"']\s*\+",
     "SQL built with string formatting", "high", HYPOTHESIS, "CWE-89", "A03:2021",
     "Use parameterised queries (placeholders + params tuple) for every value."),
    ("S6.shell_true", r"subprocess\.\w+\([^)]*shell\s*=\s*True",
     "Shell command with shell=True", "medium", LIKELY, "CWE-78", "A03:2021",
     "Pass an argument list without shell=True."),
    ("S6.yaml_load", r"yaml\.load\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)",
     "yaml.load without SafeLoader", "medium", LIKELY, "CWE-502", "A08:2021",
     "Use yaml.safe_load."),
    ("S6.eval", r"(?<![\w.])eval\(",
     "Dynamic code evaluation (eval)", "medium", HYPOTHESIS, "CWE-95", "A03:2021",
     "Remove eval; parse data explicitly."),
    # Split literal: otherwise this definition would match itself in a self-scan.
    ("S6.raw_html", r"dangerously" r"SetInnerHTML|\.innerHTML\s*=",
     "Raw HTML rendering", "low", HYPOTHESIS, "CWE-79", "A03:2021",
     "Render text, or sanitise with a vetted sanitizer (DOMPurify) at the sink."),
]


@rule
def injection_sinks(repo: Repo) -> list[Finding]:
    out = []
    for rel, text in repo.texts(*CODE_EXT):
        if is_test(rel):
            continue
        for rid, pat, title, sev, proof, cwe, owasp, fix in INJECTION:
            if rid == "S6.eval" and not rel.endswith((".py", ".js", ".ts", ".mjs")):
                continue
            ms = list(re.finditer(pat, text))
            if not ms:
                continue
            hits = [line_of(text, m.start()) for m in ms]
            if rid == "S6.sql_fstring" and all(re.search(r"%s|%\(\w+\)s|\?|:\w+", text[m.start():m.start() + 300]) for m in ms):
                sev, proof = "low", HYPOTHESIS
                title = "SQL text assembled dynamically (values appear parameterised)"
            out.append(Finding(
                rule=rid, cls="S6", title=f"{title} in {rel.rsplit('/', 1)[-1]}",
                severity=sev, proof=proof, location=Location(rel, hits[0]),
                evidence=f"Line(s) {', '.join(map(str, hits[:10]))}. Reachability from user input not yet proven (L3).",
                impact="If any part of the value comes from a request, an attacker controls the query/command/markup.",
                fix=fix,
                agent_prompt=f"Review {rel} lines {', '.join(map(str, hits[:10]))}: {fix} Then add a test that passes a hostile value and asserts it is treated as data.",
                regression_test="Unit test with a hostile payload (e.g. `' OR 1=1 --`, `; id`, `<img onerror>`) asserting no effect.",
                cwe=cwe, owasp=owasp, effort_days=0.5, fingerprint_basis=rel,
            ))
    return out


# ------------------------------------------------ S7 payments / S8 auth

@rule
def payments_and_auth(repo: Repo) -> list[Finding]:
    out = []
    for rel, text in repo.texts(*CODE_EXT):
        if is_test(rel):
            continue
        low = text.lower()
        handles_events = re.search(r"checkout\.session\.completed|invoice\.paid|customer\.subscription\.", text)
        if "stripe" in low and "webhook" in low and handles_events:
            if not re.search(r"construct_?event|constructEvent|verify_header|stripe-signature", text, re.I):
                out.append(Finding(
                    rule="S7.webhook_unverified", cls="S7",
                    title=f"Stripe webhook handled without signature verification ({rel.rsplit('/', 1)[-1]})",
                    severity="critical", proof=LIKELY, location=Location(rel, line_of(text, handles_events.start())),
                    evidence="Handles Stripe event types but never calls Webhook.construct_event / constructEvent.",
                    impact="Anyone can POST a forged 'payment succeeded' event and get paid features for free.",
                    fix="Verify the Stripe-Signature header with the endpoint secret before parsing the event.",
                    agent_prompt=f"In {rel}, verify every incoming Stripe webhook with stripe.Webhook.construct_event(raw_body, sig_header, STRIPE_WEBHOOK_SECRET) before using it; return 400 on failure. Read the raw body, not parsed JSON.",
                    regression_test="Test: POST a webhook with a bad signature → 400 and no entitlement change.",
                    cwe="CWE-345", owasp="A08:2021", effort_days=0.5, fingerprint_basis=rel,
                ))
        jwt_bad = re.search(r"jwt\.decode\([^)]*(verify\s*=\s*False|verify_signature[\"']?\s*:\s*False)", text)
        if jwt_bad:
            out.append(Finding(
                rule="S8.jwt_unverified", cls="S8", title="JWT decoded without signature verification",
                severity="critical", proof=LIKELY, location=Location(rel, line_of(text, jwt_bad.start())),
                evidence="jwt.decode called with verification disabled.",
                impact="Anyone can mint a token claiming to be any user or an admin.",
                fix="Always verify the signature, audience, issuer and expiry.",
                agent_prompt=f"In {rel}, stop decoding tokens without verification; verify with the provider's keys and check aud/iss/exp.",
                regression_test="Test: a token signed with a different key is rejected with 401.",
                cwe="CWE-347", owasp="A07:2021", effort_days=0.5, fingerprint_basis=rel,
            ))
        dev_bypass = re.search(r"[\"']dev-token[\"']|DEV_BYPASS|skip_auth\s*=\s*True", text)
        if dev_bypass and "PRODUCTION_MODE" not in text and "production" not in low:
            out.append(Finding(
                rule="S8.dev_bypass", cls="S8", title="Development auth bypass without an obvious production guard",
                severity="high", proof=HYPOTHESIS, location=Location(rel, line_of(text, dev_bypass.start())),
                evidence="A dev-token / skip-auth path exists and this file does not reference a production switch.",
                impact="If the guard lives elsewhere and is misconfigured, the bypass works in production.",
                fix="Make the bypass impossible in production builds and fail closed when the mode setting is missing.",
                agent_prompt=f"Trace the dev auth bypass in {rel}: make it require an explicit non-production setting, fail closed when that setting is missing, and add a test that it is refused with PRODUCTION_MODE=1.",
                regression_test="Test: with production settings, the dev token returns 401.",
                cwe="CWE-288", owasp="A07:2021", effort_days=0.25, fingerprint_basis=rel,
            ))
    return out


# ------------------------------------------- S9 LLM features / S10 abuse (A6)

LLM_CALL = re.compile(r"messages\.create|messages\.stream|chat\.completions\.create|generate_content|responses\.create|anthropic\.Anthropic\(")
RATE_LIMIT = re.compile(r"slowapi|ratelimit|rate_limit|RateLimiter|express-rate-limit|@upstash/ratelimit|limiter\.|throttl", re.I)
SPEND_CAP = re.compile(r"budget|spend_cap|max_cost|daily_limit|quota|usage_limit|cost_cap|monthly_cap", re.I)
SERVER = re.compile(r"=\s*FastAPI\(|=\s*Flask\(|=\s*express\(\)|export\s+async\s+function\s+(GET|POST)\b")


@rule
def abuse_and_spend(repo: Repo) -> list[Finding]:
    llm_sites, server_sites = [], []
    rate, cap = False, False
    for rel, text in repo.texts(*CODE_EXT):
        if is_test(rel):
            continue
        if LLM_CALL.search(text) and not rel.endswith(".dart"):
            llm_sites.append(rel)
        if SERVER.search(text):
            server_sites.append(rel)
        rate = rate or bool(RATE_LIMIT.search(text))
        cap = cap or bool(SPEND_CAP.search(text))
    for rel, text in repo.texts(".tf", ".json", ".toml", ".yml", ".yaml"):
        rate = rate or bool(RATE_LIMIT.search(text))
    out = []
    if server_sites and not rate:
        out.append(Finding(
            rule="S10.no_rate_limit", cls="S10", title="No application rate limiting found",
            severity="medium", proof=LIKELY, location=Location(server_sites[0]),
            evidence=f"{len(server_sites)} server module(s); no rate-limit library or limiter in tracked code/config "
                     "(an edge/WAF rule outside the repo would not be visible to L1).",
            impact="Sign-up spam, credential stuffing, enumeration and scraping are unbounded.",
            fix="Add per-user and per-IP limits at the edge (Cloudflare rule) and on expensive endpoints in the app.",
            agent_prompt=f"Add rate limiting to the API defined in {server_sites[0]}: a per-IP default and tighter per-user limits on auth, upload and AI endpoints (e.g. slowapi for FastAPI). Return 429 with Retry-After.",
            regression_test="Test: the N+1th request inside the window returns 429.",
            cwe="CWE-770", owasp="A04:2021", effort_days=1, fingerprint_basis="rate",
        ))
    if llm_sites and server_sites and not cap:
        out.append(Finding(
            rule="S9.llm_uncapped_spend", cls="S9",
            title=f"LLM calls in {len(llm_sites)} module(s) with no visible per-user spend cap",
            severity="high", proof=LIKELY, location=Location(llm_sites[0]),
            evidence="Model calls found (" + ", ".join(llm_sites[:5]) + "); no budget/quota/cap logic found.",
            impact="One abusive user or a loop can generate an unbounded model bill (denial-of-wallet).",
            fix="Meter cost per user/org per day and refuse above a cap; alert on spikes; set a provider-side spend limit.",
            agent_prompt=f"Add a per-user daily LLM spend cap around the model calls in {', '.join(llm_sites[:3])}: record tokens/cost per call, refuse with 429 once the user's daily cap is reached, and log an alert event.",
            regression_test="Test: with the user's cap at 0, the AI endpoint returns 429 and makes no provider call.",
            cwe="CWE-770", owasp="LLM10:2025", effort_days=1, fingerprint_basis="llmcap",
        ))
    return out


# ---------------------------------------------- A9 agentic delivery / CI

@rule
def delivery_pipeline(repo: Repo) -> list[Finding]:
    out = []
    no_perms, ungated = [], []
    for rel, text in repo.texts(".yml", ".yaml"):
        if ".github/workflows/" not in rel:
            continue
        if "pull_request_target" in text and re.search(r"ref:\s*\$\{\{\s*github\.event\.pull_request\.head", text):
            out.append(Finding(
                rule="A9.prt_checkout", cls="A9", title=f"pull_request_target checks out untrusted PR code ({rel.rsplit('/', 1)[-1]})",
                severity="critical", proof=PROVEN, location=Location(rel),
                evidence="Workflow runs on pull_request_target and checks out the PR head.",
                impact="Any fork PR can run code with the repository's secrets and write token.",
                fix="Use pull_request for untrusted code, or never check out the head in pull_request_target jobs.",
                agent_prompt=f"Rewrite {rel} so untrusted PR code never runs under pull_request_target with secrets.",
                regression_test="Workflow lint (zizmor) in CI.",
                cwe="CWE-829", owasp="A08:2021", effort_days=0.25, fingerprint_basis=rel,
            ))
        if not re.search(r"^permissions:", text, re.M):
            no_perms.append(rel)
        code = "\n".join(l.split("#", 1)[0] for l in text.splitlines())
        trig = code.split("jobs:", 1)[0]
        deploys = re.search(r"wrangler-action|wrangler\s+deploy|terraform\s+apply|gcloud\s+run\s+deploy|"
                            r"firebase\s+deploy|vercel\s+deploy|pages\s+deploy|upload_to_testflight|fastlane\s", code)
        on_branch_push = re.search(r"\bpush:\s*\n\s+branches:", trig)
        if deploys and on_branch_push and "environment:" not in code:
            ungated.append(rel)
    if no_perms:
        out.append(Finding(
            rule="A9.workflow_permissions", cls="A9",
            title=f"{len(no_perms)} workflow(s) without an explicit token permissions block",
            severity="low", proof=PROVEN, location=Location(no_perms[0]),
            evidence=", ".join(no_perms[:8]),
            impact="The job token gets the repository default, which may be read-write on everything.",
            fix="Add `permissions: contents: read` at the top of each workflow and widen per job only as needed.",
            agent_prompt="Add a least-privilege top-level `permissions:` block to every workflow listed in this finding.",
            regression_test="Workflow lint in CI.",
            cwe="CWE-250", owasp="A08:2021", effort_days=0.1, fingerprint_basis=",".join(no_perms),
        ))
    if ungated:
        out.append(Finding(
            rule="A9.ungated_deploy", cls="A9",
            title=f"{len(ungated)} production deploy workflow(s) run on push with no approval environment",
            severity="medium", proof=PROVEN, location=Location(ungated[0]),
            evidence=", ".join(ungated),
            impact="Any change merged to main — including an agent-authored one — reaches production with no human gate.",
            fix="Deploy through a GitHub Environment with required reviewers (or a protected branch with required review).",
            agent_prompt="Add `environment: production` to the deploy jobs listed in this finding; the founder will configure required reviewers on that environment.",
            regression_test="Repository settings check: the production environment requires a reviewer.",
            cwe="CWE-284", owasp="A08:2021", effort_days=0.1, fingerprint_basis=",".join(ungated),
        ))
    for rel in repo.files:
        if not rel.startswith(".claude/") or not rel.endswith(".json"):
            continue
        text = repo.text(rel) or ""
        broad = re.search(r"\"Bash\(\*\)\"|\"Bash\"\s*[,\]]|bypassPermissions|dangerously", text)
        if broad or rel.endswith("settings.local.json"):
            out.append(Finding(
                rule="A9.agent_permissions", cls="A9",
                title=("Coding-agent settings grant broad shell access" if broad
                       else "Personal coding-agent permission file is committed"),
                severity="medium" if broad else "low", proof=PROVEN, location=Location(rel),
                evidence=(f"`{broad.group(0)}` in {rel}" if broad else f"{rel} is tracked; it accumulates one-off approvals."),
                impact="Agents working in this repo inherit wide authority; a prompt injection in fetched content can run arbitrary commands.",
                fix="Keep shared agent settings to a reviewed allowlist; keep settings.local.json untracked.",
                agent_prompt=f"Reduce {rel} to a minimal allowlist of read-only commands, remove wildcard Bash permissions, and add .claude/settings.local.json to .gitignore.",
                regression_test="CI check: no `Bash(*)` or bypass modes in tracked agent settings.",
                cwe="CWE-250", owasp="A08:2021", effort_days=0.1, fingerprint_basis=rel,
            ))
    return out
