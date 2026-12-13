from watchdog_scan.agents.base import BUILD_DIRS, BaseAgent
from watchdog_scan.agents.secret_scanner import secret_matches
from watchdog_scan.models import Finding, Severity

BUILD_EXTENSIONS = {".js", ".mjs", ".cjs", ".css", ".html", ".json", ".map"}
MAX_FILE_SIZE = 5 * 1024 * 1024


class ArtifactInspector(BaseAgent):
    name = "artifacts"

    def scan(self) -> list[Finding]:
        findings = []
        for fpath in self.walk_files(include_build=True, extensions=BUILD_EXTENSIONS):
            if not BUILD_DIRS.intersection(fpath.relative_to(self.path).parts[:-1]):
                continue
            path = self.rel_path(fpath)
            if fpath.name == ".env" or fpath.name.startswith(".env."):
                findings.append(
                    Finding(
                        Severity.CRITICAL,
                        self.name,
                        path,
                        0,
                        "Env file found in build output",
                        context="Build directories may be served to users",
                    )
                )
                continue

            suffix = fpath.suffix.lower()
            if suffix not in BUILD_EXTENSIONS:
                continue
            if suffix == ".map":
                findings.append(
                    Finding(
                        Severity.INFO,
                        self.name,
                        path,
                        0,
                        "Source map file in build output may expose source code",
                    )
                )
            try:
                if fpath.stat().st_size > MAX_FILE_SIZE:
                    continue
            except OSError:
                continue

            kind = "source map" if suffix == ".map" else "build artifact"
            for line_no, line in self.read_lines(fpath):
                for _, label, column in secret_matches(line):
                    findings.append(
                        Finding(
                            Severity.CRITICAL,
                            self.name,
                            path,
                            line_no,
                            f"{label} found in {kind}",
                            context="[redacted]",
                            column=column,
                        )
                    )
        return findings
