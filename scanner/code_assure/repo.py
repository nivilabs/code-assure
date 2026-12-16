"""Read-only view of the target repository (docs/TAXONOMY.md).

Only git-tracked files are scanned when the target is a git work tree: a local,
ignored ``.env`` on the developer's disk is not a leak, but a tracked one is.
Target content is untrusted data (docs/TAXONOMY.md): it is read as text and matched
with regexes, never executed or passed to a tool.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

SKIP_DIRS = {
    ".git", "node_modules", "build", "dist", "out", ".next", ".dart_tool",
    "__pycache__", ".venv", "venv", "Pods", ".gradle", "vendor", "coverage",
}
TEXT_EXT = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".dart", ".json",
    ".yml", ".yaml", ".toml", ".env", ".rules", ".sql", ".tf", ".sh", ".ps1",
    ".md", ".txt", ".html", ".cfg", ".ini", ".xml", ".plist", ".gradle",
    ".kts", ".swift", ".kt", ".java", ".rb", ".go", ".rs", ".php", ".jsonc", ".prisma",
}
MAX_BYTES = 1_000_000


def _git(root: Path, *args: str) -> str | None:
    try:
        out = subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=60, check=True,
        )
        return out.stdout
    except (OSError, subprocess.SubprocessError):
        return None


@dataclass
class Repo:
    root: Path
    is_git: bool = False
    files: list[str] = field(default_factory=list)  # posix paths relative to root
    _cache: dict[str, str | None] = field(default_factory=dict)

    @classmethod
    def open(cls, root: str | os.PathLike[str]) -> "Repo":
        r = cls(Path(root).resolve())
        listed = _git(r.root, "ls-files", "-z")
        if listed is not None and _git(r.root, "rev-parse", "--is-inside-work-tree"):
            r.is_git = True
            r.files = sorted(p for p in listed.split("\0") if p and not _skipped(p))
        else:
            for dirpath, dirnames, filenames in os.walk(r.root):
                dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
                for fn in filenames:
                    rel = Path(dirpath, fn).relative_to(r.root).as_posix()
                    r.files.append(rel)
            r.files.sort()
        return r

    def text(self, rel: str) -> str | None:
        if rel in self._cache:
            return self._cache[rel]
        p = self.root / rel
        val: str | None = None
        try:
            if p.is_file() and p.stat().st_size <= MAX_BYTES and _texty(rel):
                raw = p.read_bytes()
                if b"\0" not in raw[:4096]:
                    val = raw.decode("utf-8", errors="replace").replace("\r\n", "\n")
        except OSError:
            val = None
        self._cache[rel] = val
        return val

    def texts(self, *suffixes: str):
        for rel in self.files:
            if suffixes and not rel.lower().endswith(suffixes):
                continue
            t = self.text(rel)
            if t is not None:
                yield rel, t

    def exists(self, *names: str) -> str | None:
        lowered = {f.lower(): f for f in self.files}
        for n in names:
            if n.lower() in lowered:
                return lowered[n.lower()]
        return None

    def history_env_files(self) -> list[str]:
        """.env-style files that were ever committed (even if deleted since)."""
        if not self.is_git:
            return []
        out = _git(self.root, "log", "--all", "--diff-filter=A", "--name-only",
                   "--pretty=format:")
        if not out:
            return []
        seen = set()
        for line in out.splitlines():
            name = line.strip().rsplit("/", 1)[-1]
            if name.startswith(".env") and not name.endswith((".example", ".sample", ".template")):
                seen.add(line.strip())
        return sorted(seen)

    def is_shallow(self) -> bool:
        """A shallow clone (CI checkouts default to depth 1) shows only part of the history."""
        out = _git(self.root, "rev-parse", "--is-shallow-repository") if self.is_git else None
        return bool(out) and out.strip() == "true"

    def head(self) -> str | None:
        out = _git(self.root, "rev-parse", "--short", "HEAD") if self.is_git else None
        return out.strip() if out else None


def _skipped(rel: str) -> bool:
    return any(part in SKIP_DIRS for part in rel.split("/")[:-1])


def _texty(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1].lower()
    if name.startswith((".env", "dockerfile")) or name.endswith(".dockerfile") or name in {
            "codeowners", "procfile", "_headers", "_redirects", "key.properties",
            "pubspec.lock", "poetry.lock", "uv.lock", "go.mod", "go.sum", "cargo.lock", "gemfile.lock"}:
        return True
    return Path(name).suffix in TEXT_EXT


def line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def redact(secret: str) -> str:
    """Never store a discovered secret (docs/TAXONOMY.md): prefix + fingerprint only."""
    fp = hashlib.sha256(secret.encode()).hexdigest()[:10]
    return f"{secret[:6]}…[redacted, {len(secret)} chars, sha256:{fp}]"
