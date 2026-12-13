import hashlib
import json
from pathlib import PurePosixPath

from watchdog_scan.models import Finding, Severity


def get_exit_code(findings: list[Finding]) -> int:
    if any(f.severity == Severity.CRITICAL for f in findings):
        return 1
    return 0


def format_gitlab_report(findings: list[Finding], prefix: str = "") -> str:
    """GitLab Code Quality compatible JSON report."""
    items = []
    for f in findings:
        path = (PurePosixPath(prefix) / f.file_path).as_posix()
        fingerprint = hashlib.sha256(json.dumps((path, *f.identity[1:])).encode()).hexdigest()
        items.append(
            {
                "description": f.description,
                "check_name": f"watchdog/{f.scanner}",
                "fingerprint": fingerprint,
                "severity": _map_severity(f.severity),
                "location": {
                    "path": path,
                    "lines": {"begin": f.line or 1},
                },
            }
        )
    return json.dumps(items, indent=2)


def _map_severity(severity: Severity) -> str:
    return {
        Severity.CRITICAL: "blocker",
        Severity.WARNING: "major",
        Severity.INFO: "minor",
    }.get(severity, "info")
