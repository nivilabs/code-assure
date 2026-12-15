"""Dependency audit: the open-source code a repository depends on.

Tier 1 (all dependencies), offline by default:
  * inventory from lockfiles and manifests (npm, PyPI, pub, Go, GitHub Actions, Docker base images),
  * install-time scripts, copyleft/source-available licences, near-names of popular packages.
Tier 1 with ``--online`` (sends package names and versions, never code):
  * known vulnerabilities from OSV.dev for every exactly-pinned version,
  * registry checks for suspicious names: missing from the public registry (dependency
    confusion / hallucinated name) or very new.
Tier 2 with ``--online``: the riskiest few dependencies are downloaded at their pinned
version from the official registry only, read in memory (never extracted, imported or
run), and scanned for install-time red flags, obfuscated eval and live secrets.

Proof: a known vulnerability is PROVEN present in the pinned version, but whether this
app reaches the vulnerable code is unproven, so those findings are LIKELY and stay capped
at Medium until a reachability check or L3 probe proves more.
"""

from __future__ import annotations

import io
import json
import re
import tarfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from typing import Callable

from . import __version__, popular
from .model import HYPOTHESIS, LIKELY, PROVEN, Finding, Location
from .repo import Repo
from .rules import SECRET_PATTERNS, PLACEHOLDER, is_test, redact

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - 3.10: TOML lockfiles are skipped
    tomllib = None

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
ALLOWED_DOWNLOAD_HOSTS = {"registry.npmjs.org", "files.pythonhosted.org"}
MAX_DOWNLOAD = 20_000_000
MAX_MEMBER = 1_000_000
TIER2_LIMIT = 8
RISKY_LICENCE = re.compile(r"\b(AGPL|SSPL|BUSL|Commons-Clause|Elastic-2\.0)", re.I)
PRIVILEGED_HINT = re.compile(r"auth|jwt|crypt|passport|oauth|session|stripe|payment|paypal|razorpay|"
                             r"exec|shell|spawn|child|ssh|sql|orm|upload|fetch|http|request|axios", re.I)

# A fetcher returns (status, body bytes). Tests inject a fake; no test touches the network.
Fetch = Callable[[str, bytes | None], tuple[int, bytes]]


def http_fetch(url: str, data: bytes | None = None, limit: int = MAX_DOWNLOAD) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=data, headers={
        "User-Agent": f"code-assure/{__version__} (+https://github.com/nivilabs/code-assure)",
        "Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - fixed https hosts only
            body = resp.read(limit + 1)
            return (resp.status, body) if len(body) <= limit else (413, b"")
    except urllib.error.HTTPError as e:
        return e.code, b""


@dataclass
class Dep:
    ecosystem: str  # OSV ecosystem name: npm, PyPI, Pub, Go, GitHub Actions, Docker
    name: str
    version: str | None  # exact version when locked, else None
    source: str  # file it came from
    direct: bool = True
    install_script: bool = False
    licence: str | None = None
    resolved: str | None = None  # download URL from the lockfile, if any

    @property
    def key(self) -> str:
        return f"{self.ecosystem}:{self.name}@{self.version or '?'}"


@dataclass
class Inventory:
    deps: list[Dep] = field(default_factory=list)
    lockfiles: list[str] = field(default_factory=list)

    def add(self, d: Dep) -> None:
        self.deps.append(d)

    def unique(self) -> list[Dep]:
        seen: dict[str, Dep] = {}
        for d in self.deps:
            k = f"{d.ecosystem}:{d.name}@{d.version}"
            if k not in seen or (d.direct and not seen[k].direct):
                seen[k] = d
        return list(seen.values())


def _pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def inventory(repo: Repo) -> Inventory:
    inv = Inventory()
    for rel in repo.files:
        if "node_modules/" in rel or is_test(rel):
            continue
        base = rel.rsplit("/", 1)[-1]
        low = base.lower()
        text = repo.text(rel)
        if text is None:
            continue
        try:
            if base == "package-lock.json":
                inv.lockfiles.append(rel)
                _npm_lock(inv, rel, text)
            elif base == "package.json" and not repo.exists(rel[: -len(base)] + "package-lock.json"):
                _npm_manifest(inv, rel, text)
            elif low.startswith("requirements") and low.endswith(".txt"):
                _requirements(inv, rel, text)
            elif base in ("poetry.lock", "uv.lock") and tomllib:
                inv.lockfiles.append(rel)
                for p in tomllib.loads(text).get("package", []):
                    inv.add(Dep("PyPI", _pep503(p["name"]), p.get("version"), rel, direct=False))
            elif base == "pubspec.lock":
                inv.lockfiles.append(rel)
                _pubspec_lock(inv, rel, text)
            elif base == "go.mod":
                for m in re.finditer(r"^\s*(?:require\s+)?([\w.\-]+\.[\w.\-/]+)\s+(v[\w.\-+]+)(\s*//\s*indirect)?",
                                     text, re.M):
                    inv.add(Dep("Go", m.group(1), m.group(2), rel, direct=not m.group(3)))
            elif ".github/workflows/" in rel and low.endswith((".yml", ".yaml")):
                for m in re.finditer(r"uses:\s*([\w.\-]+/[\w.\-]+)(?:/[\w.\-/]*)?@([\w.\-]+)", text):
                    inv.add(Dep("GitHub Actions", m.group(1), m.group(2), rel))
            elif low.startswith("dockerfile") or low.endswith(".dockerfile"):
                for m in re.finditer(r"^\s*FROM\s+(?:--platform=\S+\s+)?([^\s:@]+)(?::([^\s@]+))?(?:@\S+)?", text, re.M | re.I):
                    if m.group(1).lower() != "scratch" and "$" not in m.group(1):
                        inv.add(Dep("Docker", m.group(1), m.group(2), rel))
        except (ValueError, KeyError, TypeError, AttributeError):
            continue  # a malformed file must not stop the audit; it's simply not inventoried
    return inv


def _npm_lock(inv: Inventory, rel: str, text: str) -> None:
    lock = json.loads(text)
    root = (lock.get("packages") or {}).get("", {})
    direct = set(root.get("dependencies", {})) | set(root.get("devDependencies", {})) | set(root.get("optionalDependencies", {}))
    for path, meta in (lock.get("packages") or {}).items():
        if not path or not isinstance(meta, dict) or meta.get("link"):
            continue
        name = meta.get("name") or path.rsplit("node_modules/", 1)[-1]
        lic = meta.get("license")
        inv.add(Dep("npm", name, meta.get("version"), rel, direct=name in direct and path == f"node_modules/{name}",
                    install_script=bool(meta.get("hasInstallScript")),
                    licence=lic if isinstance(lic, str) else None, resolved=meta.get("resolved")))


def _npm_manifest(inv: Inventory, rel: str, text: str) -> None:
    pj = json.loads(text)
    for sec in ("dependencies", "devDependencies"):
        for name, spec in (pj.get(sec) or {}).items():
            exact = spec if isinstance(spec, str) and re.fullmatch(r"\d+\.\d+\.\d+[\w.\-+]*", spec) else None
            inv.add(Dep("npm", name, exact, rel))


def _requirements(inv: Inventory, rel: str, text: str) -> None:
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-") or "://" in line:
            continue
        m = re.match(r"([A-Za-z0-9][A-Za-z0-9._\-]*)(?:\[[^\]]*\])?\s*(===?|>=|<=|~=|!=|>|<)?\s*([\w.\-+*]+)?", line)
        if m:
            exact = m.group(3) if m.group(2) in ("==", "===") and "*" not in (m.group(3) or "*") else None
            inv.add(Dep("PyPI", _pep503(m.group(1)), exact, rel))


def _pubspec_lock(inv: Inventory, rel: str, text: str) -> None:
    for block in re.split(r"\n  (?=[a-z0-9_]+:\n)", text.split("packages:", 1)[-1]):
        name = re.match(r"\s*([a-z0-9_]+):", block)
        ver = re.search(r'\n\s+version:\s*"?([^"\n]+)"?', block)
        src = re.search(r"\n\s+source:\s*(\w+)", block)
        kind = re.search(r'\n\s+dependency:\s*"?([\w ]+)"?', block)
        if name and ver and src and src.group(1) == "hosted":
            inv.add(Dep("Pub", name.group(1), ver.group(1).strip(), rel,
                        direct=bool(kind and kind.group(1).startswith("direct"))))


# ------------------------------------------------------------------ checks


def _dist1(a: str, b: str) -> bool:
    """Damerau-Levenshtein distance exactly 1 (insert, delete, substitute or swap)."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 1 or (len(diff) == 2 and diff[1] == diff[0] + 1
                                  and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]])
    s, t = (a, b) if len(a) < len(b) else (b, a)
    i = 0
    while i < len(s) and s[i] == t[i]:
        i += 1
    return s[i:] == t[i + 1:]


def near_popular(d: Dep) -> str | None:
    names = popular.NAMES.get(d.ecosystem)
    if not names or d.name in names:
        return None
    if d.name.startswith("@"):  # scoped: the scope is the owned part, so compare scopes
        scope = d.name[1:].split("/", 1)[0]
        if scope in popular.NPM_SCOPES or len(scope) < 4:
            return None
        return next((f"@{p}" for p in sorted(popular.NPM_SCOPES) if _dist1(scope, p)), None)
    if len(d.name) < 5:
        return None
    for p in sorted(names):
        if _dist1(d.name, p) or d.name.replace("-", "") == p.replace("-", ""):
            return p
    return None


def _f(rule_id: str, title: str, sev: str, proof: str, rel: str, evidence: str, impact: str, fix: str,
       prompt: str, test: str, cwe: str, effort: float, basis: str) -> Finding:
    return Finding(rule=rule_id, cls="S5", title=title, severity=sev, proof=proof, location=Location(rel),
                   evidence=evidence, impact=impact, fix=fix, agent_prompt=prompt, regression_test=test,
                   cwe=cwe, owasp="A06:2021", effort_days=effort, fingerprint_basis=basis)


def offline_findings(inv: Inventory) -> list[Finding]:
    out: list[Finding] = []
    deps = inv.unique()
    scripts = sorted({d.name for d in deps if d.install_script})
    if scripts:
        out.append(_f(
            "S5.dep_install_scripts", f"{len(scripts)} dependencies run code at install time", "info", PROVEN,
            inv.lockfiles[0] if inv.lockfiles else "package-lock.json", ", ".join(scripts[:15]) + (" …" if len(scripts) > 15 else ""),
            "Install scripts run with the developer's and CI's permissions before any test does; they are the usual "
            "payload path of malicious packages.",
            "Install with `npm ci --ignore-scripts` where possible and allow-list the few that need scripts.",
            "Check whether each listed package needs its install script; switch CI to `npm ci --ignore-scripts` "
            "and run the required ones explicitly.", "CI installs with --ignore-scripts.", "CWE-829", 0.25, "scripts"))
    for d in deps:
        near = near_popular(d)
        if near:
            out.append(_f(
                "S5.dep_name_lookalike", f"Dependency `{d.name}` is one character away from popular `{near}`",
                "high", HYPOTHESIS, d.source, f"{d.key} in {d.source}; popular package: {near}.",
                "Typosquats and AI-hallucinated names (\"slopsquatting\") are registered by attackers to catch exactly "
                "this mistake; the package then runs code on every install.",
                f"Confirm `{d.name}` is the package you meant; if not, replace it with `{near}` and rotate anything "
                "the install could have read.",
                f"Check whether `{d.name}` in {d.source} should be `{near}`. If it is a typo, replace it, regenerate the "
                "lockfile and tell the user to rotate credentials present on machines that installed it.",
                "Allow-list of reviewed dependency names in CI.", "CWE-1357", 0.1, d.name))
        if d.licence and RISKY_LICENCE.search(d.licence) and d.direct:
            out.append(_f(
                "S5.dep_licence", f"`{d.name}` is under {d.licence}", "low", PROVEN, d.source,
                f"{d.key} declares licence {d.licence}.",
                "Network-copyleft or source-available terms can oblige you to publish your source or restrict hosting it.",
                "Check the terms with counsel, or replace the package.",
                f"Find an alternative to {d.name} under a permissive licence, or record a licence decision.",
                "Licence allow-list check in CI.", "CWE-1104", 0.1, d.name))
    return out


# ------------------------------------------------------------------ online


def osv_findings(inv: Inventory, fetch: Fetch) -> tuple[list[Finding], int]:
    deps = [d for d in inv.unique() if d.version and d.ecosystem not in ("Docker",)]
    out, by_dep = [], {}
    for i in range(0, len(deps), 500):
        chunk = deps[i:i + 500]
        q = {"queries": [{"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version} for d in chunk]}
        status, body = fetch(OSV_BATCH, json.dumps(q).encode())
        if status != 200:
            raise RuntimeError(f"OSV querybatch returned HTTP {status}")
        for d, res in zip(chunk, json.loads(body).get("results", [])):
            ids = [v["id"] for v in res.get("vulns", []) or []]
            if ids:
                by_dep[d.key] = (d, ids)
    details: dict[str, dict] = {}
    for d, ids in by_dep.values():
        for vid in ids[:20]:
            if vid not in details:
                st, b = fetch(OSV_VULN + urllib.parse.quote(vid), None)
                details[vid] = json.loads(b) if st == 200 else {}
    for d, ids in by_dep.values():
        sev = max((_osv_severity(details.get(v, {})) for v in ids), key=lambda s: _RANK[s])
        summaries = [f"{v}: {details.get(v, {}).get('summary', '')[:90]}".rstrip(": ") for v in ids[:5]]
        target = _fixed_target(d, ids, details)
        out.append(_f(
            "S5.dep_known_vuln", f"{d.name} {d.version} has {len(ids)} known vulnerabilit{'y' if len(ids) == 1 else 'ies'}",
            sev, LIKELY, d.source, "; ".join(summaries) + (f" (+{len(ids) - 5} more)" if len(ids) > 5 else ""),
            "The vulnerable version is installed (proven); whether this app reaches the vulnerable code is not yet proven.",
            f"Upgrade {d.name} to {target} or later, which fixes all of them." if target
            else f"Upgrade {d.name} to a version without these advisories (check each one).",
            f"Upgrade {d.name} from {d.version} to " + (target or "a fixed version") +
            ", regenerate the lockfile and run the tests.",
            f"Dependency audit in CI (OSV) fails on {d.name} {d.version}.", "CWE-1395", 0.25, d.key))
    return out, len(deps)


def _vkey(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else -1 for x in re.split(r"[.\-+]", v.lstrip("v")))


def _fixed_target(d: Dep, ids: list[str], details: dict[str, dict]) -> str | None:
    """Smallest version that fixes every advisory: per advisory, the first fixed version above
    the installed one; then the highest of those."""
    cur = _vkey(d.version or "0")
    per = []
    for v in ids:
        fixes = [ev["fixed"] for a in details.get(v, {}).get("affected", [])
                 if a.get("package", {}).get("name", "").lower() == d.name.lower()
                 for r in a.get("ranges", []) for ev in r.get("events", []) if "fixed" in ev]
        above = sorted((f for f in fixes if _vkey(f) > cur), key=_vkey)
        if not above:
            return None  # an advisory without a known fix: no single safe target
        per.append(above[0])
    return max(per, key=_vkey) if per else None


_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _osv_severity(v: dict) -> str:
    label = str((v.get("database_specific") or {}).get("severity", "")).lower()
    if label in ("critical", "high", "medium", "low"):
        return label
    if label == "moderate":
        return "medium"
    for s in v.get("severity", []) or []:
        score = s.get("score", "")
        m = re.match(r"^(\d+(?:\.\d+)?)$", score)
        if m:
            n = float(m.group(1))
            return "critical" if n >= 9 else "high" if n >= 7 else "medium" if n >= 4 else "low"
    return "medium"


def registry_findings(inv: Inventory, fetch: Fetch) -> list[Finding]:
    """Suspicious names only (look-alikes and every direct npm/PyPI dep without a lockfile entry)."""
    out = []
    for d in [d for d in inv.unique() if d.direct and d.ecosystem in ("npm", "PyPI")][:150]:
        url = (f"https://registry.npmjs.org/{urllib.parse.quote(d.name, safe='@')}" if d.ecosystem == "npm"
               else f"https://pypi.org/pypi/{urllib.parse.quote(d.name)}/json")
        status, body = fetch(url, None) if near_popular(d) or not d.version else (200, b"")
        if status == 404:
            out.append(_f(
                "S5.dep_not_on_registry", f"`{d.name}` does not exist on the public {d.ecosystem} registry",
                "high", LIKELY, d.source, f"{url} returned 404.",
                "If this name comes from a private registry, anyone can publish it publicly and some installs will "
                "pick theirs (dependency confusion); if an AI suggested it, an attacker can register it (slopsquatting).",
                "Scope private packages (@org/...) and pin the registry per scope; remove names that don't exist.",
                f"Check where `{d.name}` should come from. If private, move it under your org scope with a scoped "
                "registry in .npmrc / pip index config; if it doesn't exist, remove it.",
                "Install in CI with only the intended registries configured.", "CWE-427", 0.25, d.name))
    return out


def tier2_findings(inv: Inventory, fetch: Fetch, vulnerable: set[str]) -> tuple[list[Finding], list[str]]:
    def risk(d: Dep) -> int:
        return (4 * d.install_script + 3 * bool(near_popular(d)) + 2 * (d.key in vulnerable)
                + bool(PRIVILEGED_HINT.search(d.name)) + d.direct)
    cands = sorted((d for d in inv.unique() if d.version and d.ecosystem in ("npm", "PyPI")),
                   key=lambda d: (-risk(d), d.name))
    out, scanned = [], []
    for d in [d for d in cands if risk(d) >= 3][:TIER2_LIMIT]:
        files = _download(d, fetch)
        if files is None:
            continue
        scanned.append(f"{d.name}@{d.version}")
        out.extend(_scan_package(d, files))
    return out, scanned


def _download(d: Dep, fetch: Fetch) -> dict[str, str] | None:
    if d.ecosystem == "npm":
        url = d.resolved or (f"https://registry.npmjs.org/{d.name}/-/{d.name.split('/')[-1]}-{d.version}.tgz")
    else:
        st, body = fetch(f"https://pypi.org/pypi/{urllib.parse.quote(d.name)}/{urllib.parse.quote(d.version or '')}/json", None)
        if st != 200:
            return None
        urls = json.loads(body).get("urls", [])
        pick = next((u for u in urls if u.get("packagetype") == "sdist"), urls[0] if urls else None)
        url = pick and pick.get("url")
    # A lockfile is untrusted input: only fetch from the official registries (no internal hosts, no file: URLs).
    if not url or urllib.parse.urlparse(url).scheme != "https" \
            or urllib.parse.urlparse(url).hostname not in ALLOWED_DOWNLOAD_HOSTS:
        return None
    st, blob = fetch(url, None)
    if st != 200 or not blob:
        return None
    return _read_archive(blob) or None


def _read_archive(blob: bytes) -> dict[str, str]:
    """Text members of a .tgz/.tar.gz/.zip/.whl, read in memory only. Nothing is written to disk."""
    files: dict[str, str] = {}
    try:
        if blob[:2] == b"PK":
            with zipfile.ZipFile(io.BytesIO(blob)) as z:
                for info in z.infolist()[:5000]:
                    if not info.is_dir() and info.file_size <= MAX_MEMBER and _texty(info.filename):
                        files[info.filename] = z.read(info).decode("utf-8", "replace")
        else:
            with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as t:
                for m in t.getmembers()[:5000]:
                    if m.isfile() and m.size <= MAX_MEMBER and _texty(m.name):
                        fh = t.extractfile(m)
                        if fh:
                            files[m.name] = fh.read().decode("utf-8", "replace")
    except (tarfile.TarError, zipfile.BadZipFile, OSError, EOFError):
        return {}
    return files


def _texty(name: str) -> bool:
    return name.lower().endswith((".js", ".cjs", ".mjs", ".ts", ".json", ".py", ".sh", ".cfg", ".toml", ".ps1"))


INSTALL_RED_FLAGS = re.compile(
    r"curl\s|wget\s|https?://|node\s+-e|base64|eval\(|child_process|\.exec\(|powershell|"
    r"\bnc\s|/dev/tcp|process\.env", re.I)
OBFUSCATED_EVAL = re.compile(
    r"(?:eval|Function|exec)\s*\(\s*(?:atob\(|Buffer\.from\([^)]*['\"]base64['\"]|base64\.b64decode\(|"
    r"bytes\.fromhex\(|codecs\.decode\()", re.I)


def _scan_package(d: Dep, files: dict[str, str]) -> list[Finding]:
    out, label = [], f"{d.name}@{d.version}"
    for path, text in files.items():
        inner = path.split("/", 1)[-1]
        if inner == "package.json":
            try:
                scripts = json.loads(text).get("scripts") or {}
            except ValueError:
                scripts = {}
            for hook in ("preinstall", "install", "postinstall", "prepare"):
                cmd = str(scripts.get(hook, ""))
                if INSTALL_RED_FLAGS.search(cmd):
                    out.append(_f(
                        "S5.dep_install_red_flag", f"{label}: `{hook}` script fetches or evaluates code", "high", LIKELY,
                        d.source, f"In dependency {label}, package.json {hook}: {cmd[:160]}",
                        "This runs on every developer machine and CI job that installs the package.",
                        f"Review {d.name}'s {hook} script; pin to a known-good version or replace the package; install with --ignore-scripts.",
                        f"Install with --ignore-scripts and review whether {d.name} needs its {hook} script; if it "
                        "is unexpected, remove the dependency and rotate credentials on machines that installed it.",
                        "CI installs with --ignore-scripts.", "CWE-506", 0.25, f"{label}|{hook}"))
        # Build helpers (os.system("python setup.py sdist")) are normal; downloading or decoding at install time is not.
        if inner == "setup.py" and re.search(r"urlopen\(|urllib\.request|requests\.(?:get|post)\(|http\.client|"
                                             r"socket\.socket\(|b64decode\(", text):
            out.append(_f(
                "S5.dep_install_red_flag", f"{label}: setup.py downloads or decodes code at install time", "high", HYPOTHESIS,
                d.source, f"In dependency {label}, setup.py uses network or decoding APIs.",
                "Code in setup.py runs during `pip install`, with the installer's permissions.",
                f"Review {d.name}'s setup.py; prefer wheels; pin with hashes.",
                f"Review setup.py of {label}; if the network/shell calls are unexpected, remove the dependency.",
                "pip install --only-binary :all: where possible.", "CWE-506", 0.25, f"{label}|setup"))
        m = OBFUSCATED_EVAL.search(text)
        if m:
            out.append(_f(
                "S5.dep_obfuscated_eval", f"{label}: evaluates decoded data", "high", HYPOTHESIS, d.source,
                f"In dependency {label}, {inner}: `{text[m.start():m.start() + 60]}`",
                "Decoding a blob and evaluating it hides what runs; it is the signature of most malicious packages.",
                f"Review {inner} in {d.name} {d.version}; if unexplained, remove the package and report it privately to the registry.",
                f"Investigate {inner} in {label}. If the decoded code is not legitimate, remove the dependency, "
                "rotate exposed credentials, and draft a private report to the registry's security team (not a public issue).",
                "Dependency review before upgrades.", "CWE-506", 0.5, f"{label}|{inner}"))
        for suffix, name, _sev, pat in SECRET_PATTERNS:
            for sm in pat.finditer(text):
                v = sm.group(0)
                if PLACEHOLDER.search(v) or len(set(v[-12:])) <= 2 or "test" in inner.lower():
                    continue
                out.append(_f(
                    "S5.dep_embedded_secret", f"{label}: ships a {name}", "medium", LIKELY, d.source,
                    f"In dependency {label}, {inner}: {redact(v)}",
                    "A published package carrying a live credential is either leaking its maintainer's account or exfiltrating to it.",
                    f"Report it privately to the maintainers of {d.name} (their SECURITY.md), not in a public issue.",
                    f"Draft a private security report to {d.name}'s maintainers about the {name} in {inner}; do not open a public issue.",
                    "None in this repo; the maintainers must rotate.", "CWE-798", 0.1, f"{label}|{inner}|{suffix}"))
                break
    return out


def summary(inv: Inventory, online: bool, checked: int, scanned: list[str]) -> dict:
    deps = inv.unique()
    by: dict[str, int] = {}
    for d in deps:
        by[d.ecosystem] = by.get(d.ecosystem, 0) + 1
    return {"total": len(deps), "direct": sum(1 for d in deps if d.direct), "by_ecosystem": by,
            "lockfiles": inv.lockfiles, "online": online,
            "vulnerability_checked": checked if online else 0,
            "source_scanned": scanned}
