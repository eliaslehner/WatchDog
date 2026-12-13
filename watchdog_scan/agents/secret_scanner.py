import re

from watchdog_scan.agents.base import BaseAgent
from watchdog_scan.models import Finding, Severity

HIGH_CONFIDENCE = [
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("GitHub Token", re.compile(r"gh[pousr]_[A-Za-z0-9_]{36,}")),
    ("GitLab Token", re.compile(r"glpat-[A-Za-z0-9\-_]{20,}")),
    ("Slack Token", re.compile(r"xox[bpors]-[A-Za-z0-9\-]+")),
    ("Stripe Secret Key", re.compile(r"sk_(test|live)_[A-Za-z0-9]{20,}")),
    ("Stripe Restricted Key", re.compile(r"rk_(test|live)_[A-Za-z0-9]{20,}")),
    ("Private Key", re.compile(r"-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+)?PRIVATE\s+KEY-----")),
    ("Google API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("SendGrid Key", re.compile(r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}")),
    ("npm Token", re.compile(r"npm_[A-Za-z0-9]{36}")),
    ("Twilio Key", re.compile(r"SK[0-9a-fA-F]{32}")),
]

MEDIUM_CONFIDENCE = [
    ("Hardcoded password", re.compile(r'(?i)(?:password|passwd|pwd)\s*[:=]\s*["\']([^"\']{8,})["\']')),
    ("Hardcoded secret", re.compile(r'(?i)(?:secret|secret_key|api_secret)\s*[:=]\s*["\']([^"\']{8,})["\']')),
    (
        "Hardcoded API key",
        re.compile(r'(?i)(?:api_key|apikey|api[-_]?token)\s*[:=]\s*["\']([^"\']{8,})["\']'),
    ),
    (
        "Hardcoded auth token",
        re.compile(r'(?i)(?:auth_token|access_token|bearer_token)\s*[:=]\s*["\']([^"\']{8,})["\']'),
    ),
    (
        "Database connection string",
        re.compile(
            r"(?i)(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqp)://"
            r'[^\s"\'<>:/@]*:([^\s"\'<>/]+)@'
        ),
    ),
    ("JWT token", re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    (
        "AWS Secret Key assignment",
        re.compile(r'(?i)(?:aws_secret_access_key|aws_secret_key)\s*[:=]\s*["\']?([A-Za-z0-9/+=]{40})["\']?'),
    ),
]

PLACEHOLDER = re.compile(
    r"(?i)(?:(?:example|placeholder|your|changeme|fixme|todo|x{3,}|test|fake|"
    r"dummy|mock|sample|replace|insert|put[-_]your|redacted)(?:[-_ ][\w -]*)?|"
    r"<[^>]+>|\$\{[^}]+\}|\$\w+|(?:process\.env|os\.environ|ENV)(?:\.|\[).*)"
)

# Exclude only the published AWS examples, not random keys containing "example".
DOCUMENTATION_KEYS = {
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
}


def is_placeholder(value: str) -> bool:
    return value in DOCUMENTATION_KEYS or bool(PLACEHOLDER.fullmatch(value))


def secret_matches(line: str):
    """Return labels and offsets only. Never copy a source line into a finding."""
    for label, pattern in HIGH_CONFIDENCE:
        for match in pattern.finditer(line):
            if not is_placeholder(match.group()):
                yield Severity.CRITICAL, label, match.start() + 1
    for label, pattern in MEDIUM_CONFIDENCE:
        for match in pattern.finditer(line):
            value = match.group(1) if match.lastindex else match.group()
            if not is_placeholder(value) and not any(p.fullmatch(value) for _, p in HIGH_CONFIDENCE):
                yield Severity.WARNING, label, match.start() + 1


def redact(text: str) -> str:
    """Defense in depth for recognizable tokens in metadata or model responses."""
    for _, pattern in HIGH_CONFIDENCE + MEDIUM_CONFIDENCE:
        text = pattern.sub("[redacted]", text)
    return text


SKIP_FILES = {
    "package-lock.json",
    "yarn.lock",
    "poetry.lock",
    "Cargo.lock",
    "go.sum",
    "Gemfile.lock",
    "pnpm-lock.yaml",
    "composer.lock",
}


class SecretScanner(BaseAgent):
    name = "secrets"

    def scan(self) -> list[Finding]:
        findings = []
        for fpath in self.walk_files():
            if fpath.name in SKIP_FILES:
                continue
            for line_no, line in self.read_lines(fpath):
                for severity, label, column in secret_matches(line):
                    findings.append(
                        Finding(
                            severity,
                            self.name,
                            self.rel_path(fpath),
                            line_no,
                            f"{label} detected",
                            context="[redacted]",
                            column=column,
                        )
                    )
        return findings
