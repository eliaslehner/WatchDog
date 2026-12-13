from pathlib import Path

from watchdog_scan.agents.artifact_inspector import ArtifactInspector
from watchdog_scan.models import Severity

FIXTURE = str(Path(__file__).parent / "fixtures" / "vulnerable_project")


def test_detects_secrets_in_build_output():
    scanner = ArtifactInspector(FIXTURE)
    findings = scanner.scan()
    build = [f for f in findings if "build artifact" in f.description.lower()]
    assert len(build) >= 1
    assert any(f.severity == Severity.CRITICAL for f in build)


def test_detects_source_maps():
    scanner = ArtifactInspector(FIXTURE)
    findings = scanner.scan()
    maps = [f for f in findings if "source map" in f.description.lower() or "Source map" in f.description]
    assert len(maps) >= 1


def test_detects_secrets_in_source_maps():
    scanner = ArtifactInspector(FIXTURE)
    findings = scanner.scan()
    map_secrets = [f for f in findings if ".map" in f.file_path and f.severity == Severity.CRITICAL]
    assert len(map_secrets) >= 1


def test_source_map_is_scanned_once_and_honors_excludes(tmp_path):
    from watchdog_scan.orchestrator import run_scan

    dist = tmp_path / "web" / "dist"
    dist.mkdir(parents=True)
    (dist / "app.js.map").write_text(" ".join(["gho_" + "a" * 36, "gho_" + "b" * 36]))
    (dist / ".env.custom").write_text("PORT=8000")
    findings = run_scan(str(tmp_path), scanners=["artifacts"], reasoning=False)
    assert len(findings) == 4  # one env file, one map notice, two individual tokens
    tokens = [f for f in findings if "GitHub" in f.description]
    assert [f.column for f in tokens] == [1, 42]
    assert not ArtifactInspector(str(tmp_path), exclude=["web"]).scan()
    assert not ArtifactInspector(str(tmp_path), exclude=["dist"]).scan()
