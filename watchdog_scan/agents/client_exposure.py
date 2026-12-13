import re
from pathlib import Path

from watchdog_scan.agents.base import BaseAgent
from watchdog_scan.agents.env_tracer import env_entries
from watchdog_scan.models import Finding, Severity

SENSITIVE_ENV_PATTERN = re.compile(
    r"(?i)(?:SECRET|PASSWORD|PASSWD|PWD|PRIVATE|TOKEN|AUTH|CREDENTIAL|DB_|DATABASE_|"
    r"REDIS_URL|API_KEY|JWT|ENCRYPTION|SIGNING)"
)
PUBLIC_PREFIXES = ("NEXT_PUBLIC_", "VITE_", "REACT_APP_")
JS_EXTENSIONS = {".js", ".ts", ".jsx", ".tsx", ".vue", ".svelte", ".mjs", ".cjs"}
ENV_REFERENCE = re.compile(r"\b(?:process\.env|import\.meta\.env)\.([A-Z_][A-Z0-9_]*)")
DIRECTIVE = re.compile(r"""^\s*['"]use (client|server)['"]\s*(?:;|//|$)""")
NEXTJS_CLIENT_DIRS = {"pages", "components"}


class ClientExposureAnalyzer(BaseAgent):
    name = "client-exposure"

    def scan(self) -> list[Finding]:
        findings = []
        for file in self.walk_files(extensions=JS_EXTENSIONS):
            if file.name == ".env" or file.name.startswith(".env."):
                for line, key, _ in env_entries(self.read_lines(file)):
                    if key.startswith(PUBLIC_PREFIXES) and SENSITIVE_ENV_PATTERN.search(key):
                        findings.append(
                            Finding(
                                Severity.CRITICAL,
                                self.name,
                                self.rel_path(file),
                                line,
                                f"Sensitive variable '{key}' uses a public prefix",
                                context=f"{key}=***",
                            )
                        )
            elif file.suffix.lower() in JS_EXTENSIONS:
                lines = self.read_lines(file)
                if not self._is_client_file(file, lines):
                    continue
                for line_no, line in lines:
                    if line.lstrip().startswith(("//", "/*", "*")):
                        continue
                    for match in ENV_REFERENCE.finditer(line):
                        key = match.group(1)
                        if not SENSITIVE_ENV_PATTERN.search(key):
                            continue
                        public = key.startswith(PUBLIC_PREFIXES)
                        if (
                            not public
                            and self.framework
                            not in {"nextjs", "nuxt", "vite", "create-react-app", "sveltekit"}
                            and file.suffix in {".js", ".ts", ".mjs", ".cjs"}
                        ):
                            continue
                        findings.append(
                            Finding(
                                Severity.CRITICAL if public else Severity.WARNING,
                                self.name,
                                self.rel_path(file),
                                line_no,
                                (
                                    f"Sensitive variable '{key}' uses a public prefix in client code"
                                    if public
                                    else f"Server env var '{key}' referenced in client-side file"
                                ),
                                column=match.start() + 1,
                            )
                        )
        return findings

    def _is_client_file(self, file: Path, lines: list[tuple[int, str]]) -> bool:
        parts = file.relative_to(self.path).parts
        if parts[0] == "src":
            parts = parts[1:]
        if (
            ".config." in file.name
            or ".server." in file.name
            or file.stem in {"middleware", "proxy", "route", "_document"}
            or parts[0] in {"server", "api", "scripts"}
            or parts[:2] in {("pages", "api"), ("app", "api")}
        ):
            return False
        first = next(
            (text for _, text in lines if text.strip() and not text.lstrip().startswith(("//", "/*", "*"))),
            "",
        )
        directive = DIRECTIVE.match(first)
        if directive:
            return directive.group(1) == "client"
        if self.framework == "nextjs" or parts[0] in {"app", "pages"}:
            if parts[0] == "app" or any("getServerSideProps" in text for _, text in lines):
                return False
            return (
                parts[0] in NEXTJS_CLIENT_DIRS
                or file.suffix in {".jsx", ".tsx"}
                or file.stem in {"frontend", "client"}
            )
        return True
