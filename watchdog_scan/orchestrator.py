import json
from pathlib import Path

from watchdog_scan.agents.artifact_inspector import ArtifactInspector
from watchdog_scan.agents.client_exposure import ClientExposureAnalyzer
from watchdog_scan.agents.config_checker import ConfigChecker
from watchdog_scan.agents.dep_checker import DepChecker
from watchdog_scan.agents.env_tracer import EnvTracer
from watchdog_scan.agents.iac_scanner import IacScanner
from watchdog_scan.agents.scope import select_files
from watchdog_scan.agents.secret_scanner import SecretScanner
from watchdog_scan.models import Finding

SCANNER_MAP = {
    "secrets": SecretScanner,
    "client-exposure": ClientExposureAnalyzer,
    "env-flow": EnvTracer,
    "config": ConfigChecker,
    "iac": IacScanner,
    "dependencies": DepChecker,
    "artifacts": ArtifactInspector,
}


def detect_framework(path: str) -> str | None:
    p = Path(path)

    pkg_json = p / "package.json"
    if pkg_json.is_file() and not pkg_json.is_symlink():
        try:
            pkg = json.loads(pkg_json.read_text(encoding="utf-8-sig"))
            if not isinstance(pkg, dict):
                return "node"
            deps = set()
            for section in ("dependencies", "devDependencies"):
                if isinstance(pkg.get(section), dict):
                    deps.update(pkg[section])
            if "next" in deps:
                return "nextjs"
            if "nuxt" in deps:
                return "nuxt"
            if "vite" in deps:
                return "vite"
            if "@sveltejs/kit" in deps:
                return "sveltekit"
            if "react-scripts" in deps:
                return "create-react-app"
            return "node"
        except (ValueError, OSError, RecursionError):
            return "node"

    if (p / "manage.py").exists():
        return "django"

    if (p / "Gemfile").exists() and (p / "config").is_dir():
        return "rails"

    if (p / "go.mod").exists():
        return "go"

    return None


def run_scan(
    path: str,
    framework: str | None = None,
    target: str | None = None,
    scanners: list[str] | None = None,
    reasoning: bool = False,
    exclude: list[str] | None = None,
    diff: str | None = None,
) -> list[Finding]:
    framework = framework or detect_framework(path)

    if scanners:
        active = {k: v for k, v in SCANNER_MAP.items() if k in scanners}
    else:
        active = SCANNER_MAP

    findings: list[Finding] = []
    files = select_files(Path(path), exclude, diff)
    for scanner_cls in active.values():
        agent = scanner_cls(path, framework=framework, target=target, files=files)
        findings.extend(agent.scan())

    unique = {}
    for f in findings:
        previous = unique.get(f.identity)
        if previous is None or f.severity.rank > previous.severity.rank:
            unique[f.identity] = f
    deduped = list(unique.values())

    if reasoning:
        from watchdog_scan.reasoning.claude_client import ClaudeClient

        client = ClaudeClient()
        deduped = client.enrich_findings(deduped, framework=framework, target=target)

    return deduped
