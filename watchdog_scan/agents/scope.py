"""Select local files once so all scanners honor the same scope."""

import os
import subprocess
from pathlib import Path

from pathspec import GitIgnoreSpec

IGNORE_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".cache",
    "vendor",
    ".terraform",
    "coverage",
    ".nyc_output",
    ".egg-info",
    ".eggs",
    "site-packages",
}


class ScopeError(ValueError):
    pass


def read_ignore(file: Path) -> GitIgnoreSpec:
    if file.is_symlink() or not file.is_file():
        return GitIgnoreSpec.from_lines([])
    try:
        return GitIgnoreSpec.from_lines(file.read_text(encoding="utf-8-sig").splitlines())
    except (OSError, ValueError) as exc:
        raise ScopeError(f"Cannot read rules in {file.name}") from exc


def changed_paths(root: Path, ref: str) -> set[str]:
    """Compare the working tree with a local commit. Never fetch or run external diffs."""

    def git(*args: str) -> bytes:
        return subprocess.run(
            ["git", "-c", "core.fsmonitor=false", *args],
            cwd=root,
            check=True,
            capture_output=True,
        ).stdout

    try:
        commit = git("rev-parse", "--verify", "--end-of-options", ref + "^{commit}").decode("ascii").strip()
        tracked = git(
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--relative",
            "--name-only",
            "-z",
            "--diff-filter=ACMT",
            commit,
            "--",
            ".",
        )
        new = git("ls-files", "-z", "--others", "--exclude-standard", "--", ".")
    except (OSError, subprocess.CalledProcessError) as exc:
        raise ScopeError("--diff requires Git, a working tree and a valid local commit") from exc
    return {os.fsdecode(name) for name in (tracked + new).split(b"\0") if name}


def select_files(root: Path, exclude: list[str] | None = None, diff: str | None = None) -> list[Path]:
    excluded = {name.replace("\\", "/").removeprefix("./").rstrip("/") for name in exclude or []}
    changed = changed_paths(root, diff) if diff is not None else None
    ignore = read_ignore(root / ".watchdogignore")
    result = []
    for directory, dirs, names in os.walk(root):
        base = Path(directory)
        dirs[:] = sorted(
            name
            for name in dirs
            if name not in IGNORE_DIRS
            and name not in excluded
            and not name.endswith(".egg-info")
            and (base / name).relative_to(root).as_posix() not in excluded
            and not (base / name).is_symlink()
        )
        for name in sorted(names):
            file = base / name
            relative = file.relative_to(root).as_posix()
            if changed is not None and relative not in changed:
                continue
            if not file.is_symlink() and file.is_file() and not ignore.match_file(relative):
                result.append(file)
    return result
