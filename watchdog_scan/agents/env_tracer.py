import re
from pathlib import Path

from watchdog_scan.agents.base import BaseAgent
from watchdog_scan.agents.scope import read_ignore
from watchdog_scan.agents.secret_scanner import is_placeholder
from watchdog_scan.models import Finding, Severity

SENSITIVE_KEY_PATTERN = re.compile(
    r"(?i)(?:SECRET|PASSWORD|PASSWD|PWD|PRIVATE|KEY|TOKEN|AUTH|CREDENTIAL|"
    r"DATABASE_URL|DB_URL|DB_PASS|REDIS_URL|MONGO|STRIPE|TWILIO|SENDGRID|"
    r"SMTP_PASS|ENCRYPTION|SIGNING|JWT|SESSION_SECRET|API_KEY|API_SECRET)"
)
ENV_ASSIGNMENT = re.compile(r"(?:export\s+)?([A-Za-z_][A-Za-z_0-9]*)\s*=\s*(.*)")
EXAMPLES = {".env.example", ".env.sample"}


def env_entries(lines):
    for line_no, line in lines:
        match = ENV_ASSIGNMENT.fullmatch(line.strip())
        if match:
            key, raw = match.groups()
            value = re.split(r"\s+#", raw, maxsplit=1)[0].strip().strip("\"'")
            if value and not is_placeholder(value):
                yield line_no, key, value


class EnvTracer(BaseAgent):
    name = "env-flow"

    def scan(self) -> list[Finding]:
        findings = []
        rules = {}
        for file in self.walk_files():
            if file.name != ".env" and not file.name.startswith(".env."):
                continue
            path = self.rel_path(file)
            example = file.name in EXAMPLES
            contains_sensitive_value = False
            for line, key, value in env_entries(self.read_lines(file)):
                if not SENSITIVE_KEY_PATTERN.search(key):
                    continue
                contains_sensitive_value = True
                if len(value) < (16 if example else 8):
                    continue
                message = (
                    f"Example env file may contain real secret for '{key}'"
                    if example
                    else f"Sensitive env var '{key}' has hardcoded value"
                )
                findings.append(
                    Finding(
                        Severity.WARNING,
                        self.name,
                        path,
                        line,
                        message,
                        context=f"{key}=***",
                    )
                )

            if contains_sensitive_value and not example and not self._ignored(file, rules):
                findings.append(
                    Finding(
                        Severity.CRITICAL,
                        self.name,
                        path,
                        0,
                        "Env file contains secrets and is not in .gitignore",
                    )
                )
        return findings

    def _ignored(self, file: Path, rules: dict) -> bool:
        # Apply the closest matching .gitignore last. An ignored parent
        # directory cannot be re-included by a file inside it.
        directories = [self.path]
        for part in file.relative_to(self.path).parts[:-1]:
            directories.append(directories[-1] / part)
        ignored = False
        for directory in directories:
            if directory not in rules:
                rules[directory] = read_ignore(directory / ".gitignore")
            relative = file.relative_to(directory)
            parents = relative.parents[:-1]
            if any(rules[directory].match_file(p.as_posix() + "/") for p in parents):
                return True
            match = rules[directory].check_file(relative.as_posix())
            if match.include is not None:
                ignored = match.include
        return ignored
