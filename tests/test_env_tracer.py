import tempfile
from pathlib import Path

from watchdog_scan.agents.env_tracer import EnvTracer
from watchdog_scan.models import Severity

FIXTURE = str(Path(__file__).parent / "fixtures" / "vulnerable_project")


def test_detects_env_not_gitignored():
    scanner = EnvTracer(FIXTURE)
    findings = scanner.scan()
    not_ignored = [f for f in findings if "not in .gitignore" in f.description]
    assert len(not_ignored) >= 1


def test_detects_hardcoded_secrets_in_env():
    scanner = EnvTracer(FIXTURE)
    findings = scanner.scan()
    hardcoded = [f for f in findings if "hardcoded value" in f.description]
    assert len(hardcoded) >= 1


def test_detects_real_secrets_in_example():
    scanner = EnvTracer(FIXTURE)
    findings = scanner.scan()
    example = [f for f in findings if "Example env" in f.description]
    assert len(example) >= 1


def test_clean_env_no_findings():
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, ".gitignore").write_text(".env\n.env.*\n")
        Path(tmp, ".env").write_text("PORT=3000\nNODE_ENV=production\n")
        Path(tmp, ".env.example").write_text("SECRET_KEY=changeme\nAPI_KEY=your-api-key\n")
        scanner = EnvTracer(tmp)
        findings = scanner.scan()
        not_ignored = [f for f in findings if "not in .gitignore" in f.description]
        assert len(not_ignored) == 0


def test_env_names_gitignore_globs_and_negations(tmp_path):
    for name in (".env", ".env.production", ".env.qa"):
        (tmp_path / name).write_text("export DB_PASSWORD=private_value\n")
    ignore = tmp_path / ".gitignore"

    def unignored():
        return {f.file_path for f in EnvTracer(str(tmp_path)).scan() if f.severity == Severity.CRITICAL}

    ignore.write_text(".env\n")
    assert unignored() == {".env.production", ".env.qa"}
    ignore.write_text(".env.*\n")
    assert unignored() == {".env"}
    ignore.write_text(".env*\n!.env.qa\n")
    assert unignored() == {".env.qa"}


def test_nested_gitignore_can_reinclude_env_file(tmp_path):
    (tmp_path / ".gitignore").write_text("**/.env.*\n")
    service = tmp_path / "service"
    service.mkdir()
    (service / ".env.stage").write_text("API_TOKEN=private_value")
    (service / ".gitignore").write_text("!.env.stage\n")
    assert any(f.severity == Severity.CRITICAL for f in EnvTracer(str(tmp_path)).scan())
