import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from click.testing import CliRunner

from watchdog_scan.cli import cli

FIXTURE = str(Path(__file__).parent / "fixtures" / "vulnerable_project")


def test_scan_console_output():
    runner = CliRunner()
    result = runner.invoke(cli, ["scan", FIXTURE, "--no-reasoning"])
    assert result.exit_code == 1  # critical findings
    assert "WatchDog Scan Results" in result.output
    assert "critical" in result.output.lower()


def test_scan_json_output():
    runner = CliRunner()
    result = runner.invoke(cli, ["scan", FIXTURE, "--no-reasoning", "--output", "json"])
    assert result.exit_code == 1
    data = json.loads(result.stdout)
    assert len(data) > 0
    assert all("severity" in item for item in data)


def test_scan_gitlab_output():
    runner = CliRunner()
    result = runner.invoke(cli, ["scan", FIXTURE, "--no-reasoning", "--output", "gitlab"])
    assert result.exit_code == 1
    assert "## WatchDog Security Scan" in result.output
    assert "Scan failed" in result.output


def test_scan_codequality_output():
    runner = CliRunner()
    result = runner.invoke(cli, ["scan", FIXTURE, "--no-reasoning", "--output", "codequality"])
    assert result.exit_code == 1
    data = json.loads(result.stdout)
    assert len({item["fingerprint"] for item in data}) == len(data)
    assert all("\\" not in item["location"]["path"] for item in data)
    assert len(data) > 0
    assert all("fingerprint" in item for item in data)


def test_scan_specific_scanners():
    runner = CliRunner()
    result = runner.invoke(cli, ["scan", FIXTURE, "--no-reasoning", "--scanners", "config"])
    assert result.exit_code == 0  # no critical from config alone
    assert "DEBUG" in result.output


def test_scan_invalid_scanner():
    runner = CliRunner()
    result = runner.invoke(cli, ["scan", FIXTURE, "--no-reasoning", "--scanners", "nonexistent"])
    assert result.exit_code == 2
    assert "unknown scanner" in result.output


def test_scan_verbose_output():
    runner = CliRunner()
    result = runner.invoke(cli, ["scan", FIXTURE, "--no-reasoning", "--verbose"])
    assert result.exit_code == 1
    assert "Scanner:" in result.output
    assert "Location:" in result.output


def test_scan_clean_project():
    runner = CliRunner()
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "clean.py").write_text("print('hello')\n")
        result = runner.invoke(cli, ["scan", tmp, "--no-reasoning"])
        assert result.exit_code == 0
        assert "Clean scan" in result.output


def test_list_scanners():
    runner = CliRunner()
    result = runner.invoke(cli, ["list-scanners"])
    assert result.exit_code == 0
    assert "secrets" in result.output
    assert "iac" in result.output
    assert "artifacts" in result.output


def test_machine_formats_have_no_framework_banner(tmp_path):
    for framework in ("go", "django", "nextjs"):
        for output in ("json", "codequality", "gitlab"):
            result = CliRunner().invoke(
                cli,
                [
                    "scan",
                    str(tmp_path),
                    "--no-reasoning",
                    "--framework",
                    framework,
                    "--output",
                    output,
                ],
            )
            assert result.exit_code == 0
            if output == "gitlab":
                assert result.stdout.startswith("## WatchDog")
            else:
                assert json.loads(result.stdout) == []


def test_offline_by_default_and_no_raw_source_in_reports(tmp_path, monkeypatch):
    from unittest.mock import patch

    monkeypatch.setenv("ANTHROPIC_API_KEY", "never-used")
    (tmp_path / "Dockerfile").write_text("ENV DB_PASSWORD=private_value_123 # private_comment")
    (tmp_path / "settings.py").write_text('DEBUG=True  # private_comment\npassword="private_value_123"')
    with patch("watchdog_scan.reasoning.claude_client.ClaudeClient") as client:
        for output in ("json", "codequality", "gitlab", "console"):
            result = CliRunner().invoke(cli, ["scan", str(tmp_path), "--output", output, "-v"])
            assert result.exit_code == 1
            assert "private_value_123" not in result.stdout
            assert "private_comment" not in result.stdout
        client.assert_not_called()


def test_codequality_artifact_on_failure_in_subproject(tmp_path, monkeypatch):
    project = tmp_path / "demo app"
    project.mkdir()
    (project / "package.json").write_text('{"dependencies":{"colors":"1.4.1"}}')
    report = tmp_path / "watchdog-report.json"
    monkeypatch.setenv("CI_PROJECT_DIR", str(tmp_path))
    result = CliRunner().invoke(
        cli,
        [
            "scan",
            str(project),
            "--output",
            "json",
            "--codequality-file",
            str(report),
        ],
    )
    assert result.exit_code == 1
    assert json.loads(result.stdout)[0]["file"] == "package.json"
    data = json.loads(report.read_text(encoding="utf-8"))
    assert data[0]["location"]["path"] == "demo app/package.json"
    assert data[0]["severity"] == "blocker"


def test_redirected_markdown_is_utf8_on_legacy_windows_code_pages(tmp_path):
    (tmp_path / "設定.py").write_text("DEBUG=True\n")
    result = subprocess.run(
        [
            sys.executable,
            str(Path(__file__).parents[1] / "watchdog.py"),
            "scan",
            str(tmp_path),
            "--no-reasoning",
            "--output",
            "gitlab",
        ],
        env={**os.environ, "PYTHONIOENCODING": "cp1252"},
        capture_output=True,
        check=True,
    )
    assert "設定.py" in result.stdout.decode("utf-8")


def test_gitlab_demo_and_readme_example_agree():
    project = Path(__file__).parents[1] / "gitlab" / "test-app"
    assert (project / ".env").is_file()
    result = CliRunner().invoke(
        cli,
        ["scan", str(project), "--output", "json", "--scanners", "client-exposure"],
    )
    assert result.exit_code == 1
    assert [(item["file"], item["line"], item["severity"]) for item in json.loads(result.stdout)] == [
        ("frontend.jsx", 6, "critical"),
        ("frontend.jsx", 7, "critical"),
    ]
