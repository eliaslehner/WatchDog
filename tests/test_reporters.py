import json

from watchdog_scan.models import Finding, Severity
from watchdog_scan.reporters.gitlab_mr import format_mr_comment
from watchdog_scan.reporters.pipeline import format_gitlab_report, get_exit_code


def _findings():
    return [
        Finding(Severity.CRITICAL, "secrets", "config.py", 5, "AWS key detected", "AKIA...", "Exploitable"),
        Finding(Severity.WARNING, "config", "settings.py", 10, "DEBUG enabled", "DEBUG=True"),
        Finding(Severity.INFO, "dependencies", "requirements.txt", 1, "Loosely pinned dep"),
    ]


# --- MR comment ---


def test_mr_comment_has_header():
    comment = format_mr_comment(_findings())
    assert "## WatchDog Security Scan" in comment


def test_mr_comment_shows_critical_count():
    comment = format_mr_comment(_findings())
    assert "1 critical" in comment


def test_mr_comment_reports_scan_failure_on_critical():
    comment = format_mr_comment(_findings())
    assert "Scan failed" in comment


def test_mr_comment_no_block_without_critical():
    findings = [Finding(Severity.WARNING, "config", "f.py", 1, "DEBUG on")]
    comment = format_mr_comment(findings)
    assert "Scan failed" not in comment


def test_markdown_omits_raw_context_and_escapes_generated_text():
    finding = Finding(Severity.CRITICAL, "secrets", "a.py", 1, "Password", "password=private_value")
    finding.false_positive = True
    finding.reasoning = "check @all\n/close <img> " + "ghp_" + "a" * 36
    comment = format_mr_comment([finding])
    assert "private_value" not in comment
    assert "ghp_" not in comment
    assert "Possible false positive" in comment
    assert "@all" not in comment and "\n/close" not in comment and "<img>" not in comment


def test_mr_comment_includes_reasoning():
    comment = format_mr_comment(_findings())
    assert "Exploitable" in comment


def test_mr_comment_clean_scan():
    comment = format_mr_comment([])
    assert "No issues found" in comment


def test_mr_comment_info_in_details():
    comment = format_mr_comment(_findings())
    assert "<details>" in comment
    assert "Loosely pinned" in comment


# --- Pipeline ---


def test_exit_code_critical():
    assert get_exit_code(_findings()) == 1


def test_exit_code_no_critical():
    findings = [Finding(Severity.WARNING, "config", "f.py", 1, "DEBUG on")]
    assert get_exit_code(findings) == 0


def test_exit_code_empty():
    assert get_exit_code([]) == 0


# --- Code Quality report ---


def test_codequality_valid_json():
    report = format_gitlab_report(_findings())
    items = json.loads(report)
    assert len(items) == 3


def test_codequality_severity_mapping():
    report = format_gitlab_report(_findings())
    items = json.loads(report)
    assert items[0]["severity"] == "blocker"
    assert items[1]["severity"] == "major"
    assert items[2]["severity"] == "minor"


def test_codequality_has_fingerprint():
    report = format_gitlab_report(_findings())
    items = json.loads(report)
    assert all("fingerprint" in item for item in items)


def test_codequality_has_location():
    report = format_gitlab_report(_findings())
    items = json.loads(report)
    assert items[0]["location"]["path"] == "config.py"
    assert items[0]["location"]["lines"]["begin"] == 5


def test_distinct_issues_on_the_same_line_have_stable_fingerprints():
    findings = [
        Finding(Severity.CRITICAL, "artifacts", r"dist\bundle.js", 1, "key", column=1),
        Finding(Severity.CRITICAL, "artifacts", "dist/bundle.js", 1, "key", column=42),
        Finding(Severity.INFO, "artifacts", "dist/bundle.js", 1, "map"),
    ]
    report = json.loads(format_gitlab_report(findings))
    assert len({item["fingerprint"] for item in report}) == 3
    assert report[0]["location"]["path"] == "dist/bundle.js"
    findings[0].severity = Severity.WARNING
    assert json.loads(format_gitlab_report(findings))[0]["fingerprint"] == report[0]["fingerprint"]


def test_console_wraps_paths_and_handles_literal_brackets(capsys, monkeypatch):
    from watchdog_scan.reporters.console import print_findings

    monkeypatch.setenv("COLUMNS", "80")
    path = "src/" + "part/" * 16 + "[route]/settings.py"
    print_findings([Finding(Severity.WARNING, "config", path, 12, "DEBUG enabled")])
    output = capsys.readouterr().out
    assert "…" not in output
    rows = (line.replace("│", "|") for line in output.splitlines())
    assert path in "".join(row.split("|")[3].strip() for row in rows if row.startswith("|"))


def test_console_keeps_long_identifiers_without_ellipsis(capsys, monkeypatch):
    from watchdog_scan.reporters.console import print_findings

    monkeypatch.setenv("COLUMNS", "80")
    identifier = "NEXT_PUBLIC_" + "X" * 60 + "_DATABASE_URL"
    print_findings(
        [
            Finding(Severity.CRITICAL, "client-exposure", "frontend.jsx", 7, identifier),
        ]
    )
    output = capsys.readouterr().out
    assert "…" not in output
    rows = (line.replace("│", "|") for line in output.splitlines())
    assert identifier in "".join(row.split("|")[5].strip() for row in rows if row.startswith("|"))
