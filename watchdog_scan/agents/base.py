from abc import ABC, abstractmethod
from pathlib import Path

from watchdog_scan.agents.scope import select_files
from watchdog_scan.models import Finding

BUILD_DIRS = {".next", "dist", "build", "out", "_site", "public"}

TEXT_SUFFIXES = {
    ".py",
    ".js",
    ".ts",
    ".jsx",
    ".tsx",
    ".vue",
    ".svelte",
    ".mjs",
    ".cjs",
    ".rb",
    ".go",
    ".java",
    ".rs",
    ".php",
    ".cs",
    ".kt",
    ".swift",
    ".scala",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".properties",
    ".env",
    ".sh",
    ".bash",
    ".zsh",
    ".fish",
    ".bat",
    ".ps1",
    ".cmd",
    ".tf",
    ".hcl",
    ".tfvars",
    ".html",
    ".htm",
    ".css",
    ".scss",
    ".less",
    ".sass",
    ".md",
    ".txt",
    ".rst",
    ".xml",
    ".csv",
    ".sql",
    ".lock",
    ".sum",
    ".gradle",
    ".sbt",
    ".graphql",
    ".gql",
    ".prisma",
}

SCANNABLE_NAMES = {
    "Dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    "Makefile",
    "Gemfile",
    "Rakefile",
    "Procfile",
    "Vagrantfile",
    ".gitignore",
    ".dockerignore",
    ".helmignore",
    ".env",
    ".env.local",
    ".env.development",
    ".env.production",
    ".env.staging",
    ".env.example",
    ".env.sample",
    ".env.test",
    ".babelrc",
    ".eslintrc",
    ".prettierrc",
}


class BaseAgent(ABC):
    name: str = "base"

    def __init__(
        self,
        path: str,
        framework: str | None = None,
        target: str | None = None,
        exclude: list[str] | None = None,
        files: list[Path] | None = None,
    ):
        self.path = Path(path)
        self.framework = framework
        self.target = target
        self.files = files if files is not None else select_files(self.path, exclude)

    @abstractmethod
    def scan(self) -> list[Finding]: ...

    def walk_files(
        self,
        extra_ignore: set[str] | None = None,
        include_build: bool = False,
        extensions: set[str] | None = None,
    ) -> list[Path]:
        ignore = extra_ignore or set()
        if not include_build:
            ignore = ignore | BUILD_DIRS
        exts = extensions if extensions is not None else TEXT_SUFFIXES

        results = []
        for item in self.files:
            if ignore.intersection(item.relative_to(self.path).parts[:-1]):
                continue
            if item.name in SCANNABLE_NAMES or item.name.startswith(".env.") or item.suffix.lower() in exts:
                results.append(item)
        return results

    def read_lines(self, file_path: Path) -> list[tuple[int, str]]:
        try:
            text = file_path.read_text(encoding="utf-8-sig", errors="replace")
            return [(i + 1, line) for i, line in enumerate(text.splitlines())]
        except OSError:
            return []

    def rel_path(self, file_path: Path) -> str:
        try:
            return file_path.relative_to(self.path).as_posix()
        except ValueError:
            return file_path.as_posix()
