import ast
import re
import textwrap

from watchdog_scan.agents.base import BaseAgent
from watchdog_scan.models import Finding, Severity

DEBUG_PATTERNS = [
    (re.compile(r'(?i)\bDEBUG\s*[:=]\s*(?:True|true|1|"true"|yes)\b'), "DEBUG mode enabled"),
    (re.compile(r'(?i)\bVERBOSE\s*[:=]\s*(?:True|true|1|"true")\b'), "VERBOSE mode enabled"),
    (re.compile(r"""(?i)NODE_ENV\s*[:=]\s*['"]?development['"]?"""), "NODE_ENV set to development"),
    (re.compile(r"""(?i)FLASK_ENV\s*[:=]\s*['"]?development['"]?"""), "FLASK_ENV set to development"),
    (re.compile(r"""(?i)RAILS_ENV\s*[:=]\s*['"]?development['"]?"""), "RAILS_ENV set to development"),
    (re.compile(r"""(?i)APP_DEBUG\s*[:=]\s*['"]?true['"]?"""), "APP_DEBUG enabled (Laravel)"),
    (re.compile(r"(?i)DJANGO_DEBUG\s*[:=]\s*(?:True|1)"), "DJANGO_DEBUG enabled"),
]

CORS_PATTERNS = [
    (
        re.compile(r"""(?i)Access-Control-Allow-Origin['",:\s]+.*['"]\*['"]"""),
        "CORS allows all origins (wildcard *)",
    ),
    (re.compile(r"""(?i)Access-Control-Allow-Origin['",:\s]+\*"""), "CORS allows all origins (wildcard *)"),
    (re.compile(r"""(?i)allow_origins\s*[:=]\s*\[?\s*['"]\*['"]\s*\]?"""), "CORS allows all origins"),
    (re.compile(r"""(?i)cors\(\s*\)"""), "CORS enabled with no restrictions"),
    (re.compile(r"""(?i)origin:\s*true\b"""), "CORS reflects origin header (potential misconfiguration)"),
]

SECURITY_HEADER_PATTERNS = [
    (re.compile(r"""(?i)X-Frame-Options:\s*['"]?ALLOWALL['"]?"""), "X-Frame-Options set to ALLOWALL"),
    (re.compile(r"""(?i)X-Content-Type-Options:\s*['"]?none['"]?"""), "X-Content-Type-Options disabled"),
]

ERROR_EXPOSURE_PATTERNS = [
    (
        re.compile(r"(?i)(?:show|display|expose)[-_]?(?:error|stack|trace)\s*[:=]\s*(?:True|true|1)"),
        "Stack traces exposed in production config",
    ),
    (
        re.compile(r"""(?i)['"]errorhandler['"].*(?:detail|verbose|full)"""),
        "Verbose error handler configured",
    ),
]

SKIP_SUFFIXES = {".md", ".txt", ".rst", ".lock"}
PROMPT_BLOCK = re.compile(r"^\s*(?:system|user|system_prompt|prompt):\s*[>|][-+]?\s*$")


def _django_wildcards(lines):
    try:
        tree = ast.parse(textwrap.dedent("\n".join(line for _, line in lines)))
    except (SyntaxError, ValueError, RecursionError):
        return
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if not any(isinstance(t, ast.Name) and t.id == "CORS_ALLOWED_ORIGINS" for t in targets):
            continue
        if isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
            for value in node.value.elts:
                if isinstance(value, ast.Constant) and value.value == "*":
                    yield value.lineno


class ConfigChecker(BaseAgent):
    name = "config"

    def scan(self) -> list[Finding]:
        findings = []
        rules = (
            (Severity.WARNING, DEBUG_PATTERNS + CORS_PATTERNS + SECURITY_HEADER_PATTERNS),
            (Severity.INFO, ERROR_EXPOSURE_PATTERNS),
        )
        for file in self.walk_files():
            suffix = file.suffix.lower()
            if suffix in SKIP_SUFFIXES:
                continue
            path = self.rel_path(file)
            lines = self.read_lines(file)
            if suffix == ".py" and any("CORS_ALLOWED_ORIGINS" in line for _, line in lines):
                for line_no in _django_wildcards(lines):
                    findings.append(
                        Finding(
                            Severity.WARNING,
                            self.name,
                            path,
                            line_no,
                            "CORS_ALLOWED_ORIGINS contains a wildcard",
                        )
                    )

            prompt_indent = None
            for line_no, line in lines:
                if not line.strip() or line.lstrip().startswith(("#", "//")):
                    continue
                if suffix in {".yaml", ".yml"}:
                    indent = len(line) - len(line.lstrip())
                    if prompt_indent is not None and indent > prompt_indent:
                        continue
                    prompt_indent = indent if PROMPT_BLOCK.match(line) else None
                for severity, patterns in rules:
                    for pattern, description in patterns:
                        if pattern.search(line):
                            findings.append(Finding(severity, self.name, path, line_no, description))
        return findings
