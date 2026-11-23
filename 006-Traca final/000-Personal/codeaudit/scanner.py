from __future__ import annotations

import fnmatch
import hashlib
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .security import is_sensitive_filename

LANGUAGES = {
    ".py": "python", ".pyi": "python", ".php": "php", ".phtml": "php",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".vue": "vue",
    ".sql": "sql", ".html": "html", ".htm": "html", ".css": "css", ".scss": "css",
    ".java": "java", ".kt": "kotlin", ".go": "go", ".rb": "ruby", ".cs": "csharp",
    ".sh": "shell", ".bash": "shell", ".json": "json", ".yml": "yaml", ".yaml": "yaml",
    ".xml": "xml", ".md": "markdown", ".blade": "php", ".tf": "terraform",
    ".toml": "toml", ".ini": "ini", ".cfg": "ini", ".properties": "properties",
    ".gradle": "gradle", ".c": "c", ".h": "c", ".cpp": "cpp", ".hpp": "cpp",
    ".rs": "rust", ".swift": "swift", ".dart": "dart", ".scala": "scala",
}
SPECIAL_FILENAMES = {
    "dockerfile": "dockerfile", "makefile": "makefile", "gemfile": "ruby",
    "rakefile": "ruby", "procfile": "config",
}
DEFAULT_EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", ".venv", "venv", "env",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache", "dist", "build",
    "target", "coverage", "htmlcov", ".next", ".nuxt", "storage", "cache",
    "codeaudit-reports", ".codeaudit",
}


@dataclass(slots=True)
class ScannedFile:
    absolute_path: Path
    relative_path: str
    language: str
    content: str
    sha256: str
    size_bytes: int


@dataclass(slots=True)
class ScanResult:
    root: Path
    files: list[ScannedFile]
    skipped: list[dict[str, str]]
    commit_hash: str | None


def _gitignore_patterns(root: Path) -> list[str]:
    patterns: list[str] = []
    for filename in (".gitignore", ".codeauditignore"):
        candidate = root / filename
        if not candidate.is_file():
            continue
        try:
            for raw in candidate.read_text(encoding="utf-8", errors="replace").splitlines():
                pattern = raw.strip()
                if not pattern or pattern.startswith("#") or pattern.startswith("!"):
                    continue
                patterns.append(pattern.lstrip("/"))
        except OSError:
            pass
    return patterns


def _ignored(rel: str, patterns: list[str]) -> bool:
    posix = rel.replace(os.sep, "/")
    parts = posix.split("/")
    for pattern in patterns:
        normalized = pattern.rstrip("/")
        if fnmatch.fnmatch(posix, normalized) or fnmatch.fnmatch(Path(posix).name, normalized):
            return True
        if any(fnmatch.fnmatch(part, normalized) for part in parts[:-1]):
            return True
    return False


def _git_commit(root: Path) -> str | None:
    try:
        result = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True,
            timeout=3, check=False,
        )
        value = result.stdout.strip()
        return value if result.returncode == 0 and len(value) == 40 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def scan_project(root: Path, max_file_bytes: int = 512_000, max_files: int = 20_000) -> ScanResult:
    if max_file_bytes < 1 or max_files < 1:
        raise ValueError("max_file_bytes y max_files deben ser positivos")
    root = root.expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ValueError(f"La ruta no es una carpeta: {root}")
    patterns = _gitignore_patterns(root)
    files: list[ScannedFile] = []
    skipped: list[dict[str, str]] = []

    limit_reached = False
    for current, dirs, filenames in os.walk(root, topdown=True, followlinks=False):
        if limit_reached:
            break
        current_path = Path(current)
        kept_dirs = []
        for directory in dirs:
            candidate = current_path / directory
            rel_dir = candidate.relative_to(root).as_posix()
            if directory in DEFAULT_EXCLUDED_DIRS or candidate.is_symlink() or _ignored(rel_dir, patterns):
                continue
            kept_dirs.append(directory)
        dirs[:] = kept_dirs

        for filename in filenames:
            path = current_path / filename
            if path.is_symlink() or is_sensitive_filename(filename):
                skipped.append({"path": path.relative_to(root).as_posix(), "reason": "sensitive_or_symlink"})
                continue
            language = LANGUAGES.get(path.suffix.lower()) or SPECIAL_FILENAMES.get(path.name.lower())
            if not language:
                continue
            relative = path.relative_to(root).as_posix()
            if _ignored(relative, patterns):
                continue
            try:
                stat = path.stat()
                if stat.st_size > max_file_bytes:
                    skipped.append({"path": relative, "reason": f"too_large:{stat.st_size}"})
                    continue
                raw = path.read_bytes()
                if b"\x00" in raw:
                    skipped.append({"path": relative, "reason": "binary_file"})
                    continue
                try:
                    content = raw.decode("utf-8-sig")
                except UnicodeDecodeError:
                    content = raw.decode("utf-8", errors="replace")
                if not content.strip():
                    continue
                files.append(ScannedFile(
                    absolute_path=path,
                    relative_path=relative,
                    language=language,
                    content=content,
                    sha256=hashlib.sha256(raw).hexdigest(),
                    size_bytes=stat.st_size,
                ))
            except OSError as exc:
                skipped.append({"path": relative, "reason": f"read_error:{type(exc).__name__}"})
            if len(files) >= max_files:
                skipped.append({"path": "*", "reason": f"max_files_reached:{max_files}"})
                dirs[:] = []
                limit_reached = True
                break

    files.sort(key=lambda item: item.relative_path.lower())
    return ScanResult(root=root, files=files, skipped=skipped, commit_hash=_git_commit(root))
