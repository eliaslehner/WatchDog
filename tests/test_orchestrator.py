from pathlib import Path

from watchdog_scan.models import Finding, Severity
from watchdog_scan.orchestrator import SCANNER_MAP, detect_framework, run_scan

FIXTURE = str(Path(__file__).parent / "fixtures" / "vulnerable_project")


def test_detect_nextjs_framework():
    assert detect_framework(FIXTURE) == "nextjs"


def test_run_scan_finds_issues():
    findings = run_scan(FIXTURE, reasoning=False)
    assert len(findings) > 0


def test_run_scan_specific_scanners():
    findings = run_scan(FIXTURE, scanners=["secrets"], reasoning=False)
    assert all(f.scanner == "secrets" for f in findings)
    assert len(findings) > 0


def test_run_scan_deduplicates():
    findings = run_scan(FIXTURE, reasoning=False)
    keys = [f.identity for f in findings]
    assert len(keys) == len(set(keys))
    assert any("colors" in f.description for f in findings)
    assert any("express" in f.description for f in findings)
    assert any("Unpinned" in f.description and "flask" in f.description for f in findings)
    assert any("Stripe" in f.description and f.file_path.endswith(".map") for f in findings)


def test_duplicate_keeps_highest_severity(monkeypatch):
    def scan(self):
        return [
            Finding(severity, "config", "config.py", 1, "same")
            for severity in (Severity.INFO, Severity.CRITICAL, Severity.WARNING)
        ]

    monkeypatch.setattr(SCANNER_MAP["config"], "scan", scan)
    findings = run_scan(FIXTURE, scanners=["config"], reasoning=False)
    assert [f.severity for f in findings] == [Severity.CRITICAL]


def test_run_scan_multiple_scanners():
    findings = run_scan(FIXTURE, scanners=["secrets", "config"], reasoning=False)
    scanners = {f.scanner for f in findings}
    assert "secrets" in scanners
    assert "config" in scanners
