import json
import subprocess

from click.testing import CliRunner

from watchdog_scan.cli import cli
from watchdog_scan.orchestrator import run_scan


def test_ignore_patterns_and_directory_excludes_apply_to_all_scanners(tmp_path):
    (tmp_path / ".watchdogignore").write_text("*.py\n!keep.py\n/dist/\npackage.json\n.env.*\n")
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "app.js.map").write_text("{}")
    (tmp_path / "package.json").write_text('{"dependencies":{"abc":"*"}}')
    (tmp_path / ".env.qa").write_text("API_KEY=private_value")
    (tmp_path / "hidden.py").write_text("DEBUG=True")
    (tmp_path / "keep.py").write_text("DEBUG=True")
    folder = tmp_path / "src" / "old"
    folder.mkdir(parents=True)
    (folder / "keep.py").write_text("DEBUG=True")
    found = run_scan(str(tmp_path), exclude=["src/old"])
    assert [f.file_path for f in found] == ["keep.py"]


def test_diff_only_scans_changed_files_relative_to_scan_root(tmp_path):
    def git(*args):
        subprocess.run(
            [
                "git",
                "-c",
                "user.name=WatchDog Test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=/dev/null",
                *args,
            ],
            cwd=tmp_path,
            check=True,
        )

    git("init")
    root = tmp_path / "some folder"
    root.mkdir()
    (root / ".gitignore").write_text("local.py\n")
    (root / "requirements.txt").write_text("flask")
    for filename in ("untouched.py", "changed.py", "removed.py", "staged.py"):
        (root / filename).write_text("DEBUG=True")
    git("add", ".")
    git("commit", "-m", "test: create diff fixture")
    (root / "removed.py").unlink()
    (root / "staged.py").write_text("VERBOSE=True")
    git("add", ".")
    (root / "changed.py").write_text("VERBOSE=True")
    (root / "new file.py").write_text("DEBUG=True")
    (root / "local.py").write_text("DEBUG=True")
    (tmp_path / "outside.py").write_text("DEBUG=True")
    result = CliRunner().invoke(cli, ["scan", str(root), "--diff", "HEAD", "--output", "json"])
    assert result.exit_code == 0, result.output
    assert {f["file"] for f in json.loads(result.stdout)} == {"changed.py", "new file.py", "staged.py"}


def test_invalid_diff_ref_is_a_usage_error(tmp_path):
    result = CliRunner().invoke(cli, ["scan", str(tmp_path), "--diff", "--help", "--output", "json"])
    assert result.exit_code == 2
    assert "--diff requires" in result.output
    assert result.stdout == ""
