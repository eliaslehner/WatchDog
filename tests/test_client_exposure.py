import tempfile
from pathlib import Path

from watchdog_scan.agents.client_exposure import ClientExposureAnalyzer
from watchdog_scan.models import Severity

FIXTURE = str(Path(__file__).parent / "fixtures" / "vulnerable_project")


def test_detects_public_prefix_with_sensitive_var():
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, ".env").write_text("NEXT_PUBLIC_SECRET_KEY=real_secret_value_abc123\n")
        scanner = ClientExposureAnalyzer(tmp, framework="nextjs")
        findings = scanner.scan()
        public = [f for f in findings if "public prefix" in f.description.lower()]
        assert len(public) >= 1
        assert any(f.severity == Severity.CRITICAL for f in public)


def test_detects_server_var_in_client_code():
    scanner = ClientExposureAnalyzer(FIXTURE, framework="nextjs")
    findings = scanner.scan()
    client = [
        f
        for f in findings
        if "client-side" in f.description.lower() or "client code" in f.description.lower()
    ]
    assert len(client) >= 1


def test_no_false_positive_on_api_routes():
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, ".env").write_text("DATABASE_URL=postgres://localhost/db\n")
        api_dir = Path(tmp, "pages", "api")
        api_dir.mkdir(parents=True)
        Path(api_dir, "handler.ts").write_text("const db = process.env.DATABASE_URL;\n")
        scanner = ClientExposureAnalyzer(tmp, framework="nextjs")
        findings = scanner.scan()
        client = [f for f in findings if "client-side" in f.description.lower()]
        assert len(client) == 0


def test_public_references_without_dotenv_or_detected_framework(tmp_path):
    (tmp_path / "frontend.jsx").write_text(
        "const key = process.env.NEXT_PUBLIC_SECRET_KEY;\n"
        "const token = import.meta.env.VITE_API_TOKEN;\n"
        "const port = process.env.REACT_APP_PORT;\n"
    )
    found = ClientExposureAnalyzer(str(tmp_path)).scan()
    assert [f.line for f in found] == [1, 2]
    assert all(f.severity == Severity.CRITICAL for f in found)


def test_nextjs_server_defaults_and_explicit_client_boundaries(tmp_path):
    app = tmp_path / "src" / "app"
    app.mkdir(parents=True)
    code = "const secret = process.env.DATABASE_URL;\n"
    (tmp_path / ".env").write_text("DATABASE_URL=private_value\n")
    (tmp_path / "next.config.js").write_text(code)
    (tmp_path / "server.js").write_text(code)
    (app / "page.tsx").write_text(code)
    (app / "layout.tsx").write_text(code)
    (app / "actions.ts").write_text('"use server";\n' + code)
    (app / "widget.tsx").write_text('// a client component\n"use client";\n' + code)
    found = ClientExposureAnalyzer(str(tmp_path), framework="nextjs").scan()
    assert [f.file_path for f in found] == ["src/app/widget.tsx"]
