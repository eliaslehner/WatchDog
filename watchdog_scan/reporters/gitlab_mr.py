import html
import re

from watchdog_scan.agents.secret_scanner import redact
from watchdog_scan.models import Finding, Severity

SEVERITY_EMOJI = {
    "critical": "\u274c",  # red X
    "warning": "\u26a0\ufe0f",  # warning sign
    "info": "\u2139\ufe0f",  # info
}


def format_mr_comment(findings: list[Finding]) -> str:
    if not findings:
        return "## WatchDog Security Scan\n\nNo issues found. Clean scan."

    critical = [f for f in findings if f.severity == Severity.CRITICAL]
    warnings = [f for f in findings if f.severity == Severity.WARNING]
    info = [f for f in findings if f.severity == Severity.INFO]

    parts = ["## WatchDog Security Scan\n"]

    if critical:
        parts.append(f"**{len(critical)} critical** | {len(warnings)} warning | {len(info)} info\n")
        parts.append("> **Scan failed** (exit code 1). Review critical findings before merging.\n")
    else:
        parts.append(f"{len(warnings)} warning | {len(info)} info\n")

    if critical:
        parts.append("### Critical\n")
        for f in critical:
            parts.append(_format_finding(f))

    if warnings:
        parts.append("### Warnings\n")
        for f in warnings:
            parts.append(_format_finding(f))

    if info:
        parts.append(f"<details>\n<summary>Info ({len(info)} items)</summary>\n")
        for f in info:
            parts.append(_format_finding(f))
        parts.append("</details>\n")

    return "\n".join(parts)


def _literal(text: str) -> str:
    clean = html.escape(redact(" ".join(text.split())), quote=False).replace("@", "&#64;")
    return re.sub(r"([\\`*_{}\[\]()|!~])", r"\\\1", clean)


def _format_finding(f: Finding) -> str:
    emoji = SEVERITY_EMOJI.get(f.severity.value, "")
    location = " ".join(redact(f.file_path).split()).replace("`", "'")
    if f.line:
        location += f":{f.line}"
        if f.column:
            location += f":{f.column}"

    lines = [f"- {emoji} **{_literal(f.description)}** ({_literal(f.scanner)})  "]
    lines.append(f"  `{location}`")

    if f.reasoning:
        lines.append(f"  > {_literal(f.reasoning)}")
    if f.false_positive:
        lines.append("  > Possible false positive. Verify manually.")

    lines.append("")
    return "\n".join(lines)
