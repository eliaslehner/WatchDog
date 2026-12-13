import json
import tempfile
from pathlib import Path

from watchdog_scan.agents.dep_checker import DepChecker
from watchdog_scan.models import Severity

FIXTURE = str(Path(__file__).parent / "fixtures" / "vulnerable_project")


def test_detects_known_malicious_npm():
    scanner = DepChecker(FIXTURE)
    findings = scanner.scan()
    malicious = [f for f in findings if "malicious" in f.description.lower() or "Known" in f.description]
    npm_malicious = [f for f in malicious if f.file_path == "package.json"]
    assert len(npm_malicious) == 1
    assert "colors" in npm_malicious[0].description
    assert npm_malicious[0].line == 11


def test_detects_wildcard_version():
    scanner = DepChecker(FIXTURE)
    findings = scanner.scan()
    wildcard = [f for f in findings if "Unpinned" in f.description and "package.json" in f.file_path]
    assert len(wildcard) >= 1  # express: *


def test_detects_unpinned_python():
    scanner = DepChecker(FIXTURE)
    findings = scanner.scan()
    unpinned = [f for f in findings if "requirements.txt" in f.file_path and "npinned" in f.description]
    assert len(unpinned) >= 1  # flask, pillow


def test_detects_loosely_pinned():
    scanner = DepChecker(FIXTURE)
    findings = scanner.scan()
    loose = [f for f in findings if "Loosely pinned" in f.description]
    assert len(loose) >= 1


def test_clean_deps_minimal_findings():
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "package.json").write_text('{"dependencies": {"react": "18.2.0"}}')
        Path(tmp, "requirements.txt").write_text("flask==3.0.0\nrequests==2.31.0\n")
        scanner = DepChecker(tmp)
        findings = scanner.scan()
        assert not findings


def test_safe_pins_and_backports_have_no_advisory(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "Flask==2.2.5\nflask==3.0.0\nrequests[security]==2.32.3  # current pin\n"
        "PyYAML==5.4\nDjango==4.1.10\ncryptography==41.0.6\n"
    )
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "dependencies": {
                    "colors": "1.4.0",
                    "ua-parser-js": "1.0.1",
                    "event-stream": "4.0.0",
                    "node-ipc": "10.1.3",
                    "coa": "2.0.2",
                    "rc": "1.2.8",
                }
            }
        )
    )
    assert DepChecker(str(tmp_path)).scan() == []


def test_python_ranges_consider_exclusions_backports_and_markers(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        'Flask==2.3.1; python_version >= "3.10"\nrequests>=2.31.0\nrequests>=2.30,<3\n'
        "pyyaml==5.3\nflask>=2.2.5,!=2.3.0,!=2.3.1,<2.3\nFlask\n"
        "private @ https://user:private_value@repo.invalid/package\n"
    )
    found = DepChecker(str(tmp_path)).scan()
    assert [f.line for f in found if "CVE-" in f.description] == [1, 3, 4, 6]
    assert [f.severity for f in found if f.line == 6] == [Severity.INFO, Severity.WARNING]
    assert "private_value" not in repr(found)


def test_npm_ranges_only_warn_when_an_affected_release_is_possible(tmp_path):
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "dependencies": {
                    "colors": "^1.4.0",
                    "event-stream": "3.3.6",
                    "ua-parser-js": "~0.7.30",
                    "node-ipc": "10.1.2",
                    "rc": "git+https://repo.invalid",
                    "coa": None,
                }
            }
        )
    )
    found = DepChecker(str(tmp_path)).scan()
    assert [f.severity for f in found] == [Severity.WARNING, Severity.CRITICAL, Severity.CRITICAL]
    assert len({f.column for f in found}) == 3
    assert all(f.line == 1 for f in found)


def test_malformed_manifests_do_not_stop_scans(tmp_path):
    from watchdog_scan.orchestrator import run_scan

    for package in ('{"dependencies":null}', "[]", "not-json", '{"devDependencies":[1]}'):
        (tmp_path / "package.json").write_text(package)
        assert not run_scan(str(tmp_path))


def test_findings_point_to_each_dependency_section_not_unrelated_keys(tmp_path):
    from watchdog_scan.orchestrator import run_scan

    (tmp_path / "package.json").write_text(
        '{\n  "dependencies": {"colors":"1.4.1"},\n'
        '  "devDependencies": {"colors": "1.4.2"},\n'
        '  "scripts": {"colors":"elsewhere"}\n}'
    )
    findings = run_scan(str(tmp_path), scanners=["dependencies"])
    assert [f.line for f in findings] == [2, 3]
