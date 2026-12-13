"""Small offline advisory set. Compare declarations, never resolve or install target packages."""

import json
import re

import yaml
from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from semantic_version import NpmSpec, Version
from yaml.nodes import MappingNode, ScalarNode

from watchdog_scan.agents.base import BaseAgent
from watchdog_scan.models import Finding, Severity

# Each Python entry is an advisory ID and a union of PEP 440 specifier sets.
PYTHON_ADVISORIES = {
    "pyyaml": ("CVE-2020-14343", ("<5.4",)),
    "jinja2": ("CVE-2020-28493", ("<2.11.3",)),
    "urllib3": ("CVE-2021-33503", ("<1.26.5",)),
    "requests": ("CVE-2023-32681", (">=2.3.0,<2.31.0",)),
    "django": ("CVE-2023-36053", ("<3.2.20", ">=4.1,<4.1.10", ">=4.2,<4.2.3")),
    "flask": ("CVE-2023-30861", ("<2.2.5", ">=2.3.0,<2.3.2")),
    "cryptography": ("CVE-2023-49083", (">=3.1,<41.0.6",)),
    "pillow": ("CVE-2023-44271", ("<10.0.0",)),
}

# Empty tuples denote a package with no unaffected releases.
NPM_ADVISORIES = {
    "event-stream": ("GHSA-mh6f-8j2x-4483", ("3.3.6",)),
    "flatmap-stream": ("GHSA-mh6f-8j2x-4483", ()),
    "ua-parser-js": ("CVE-2021-4229", ("0.7.29", "0.8.0", "1.0.0")),
    "coa": ("GHSA-73qr-pfmq-6rp8", ("2.0.3", "2.0.4", "2.1.1", "2.1.3", "3.0.1", "3.1.3")),
    "rc": ("GHSA-g2q5-5433-rhrf", ("1.2.9", "1.3.9", "2.3.9")),
    "colors": ("GHSA-5rqg-jm4f-cqx7", ("1.4.1", "1.4.2", "1.4.44-liberty-2")),
    "faker": ("Broken release", ("6.6.6",)),
    "node-ipc": ("CVE-2022-23812", ("10.1.1", "10.1.2")),
}
WILDCARD = re.compile(r"(?:\*|latest|x|(?:\d+\.){1,2}[x*])", re.IGNORECASE)
EXACT_NPM = re.compile(r"[=v]?\s*\d+\.\d+\.\d+(?:[-+][\w.+-]+)?")
NPM_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies")


def _npm_locations(content: str) -> dict[tuple[str, str], tuple[int, int]]:
    # json.loads validates the manifest. The YAML node API also gives us
    # line/column information for each key, scoped to its dependency section.
    locations = {}
    try:
        root = yaml.compose(content, Loader=yaml.BaseLoader)
    except (yaml.YAMLError, RecursionError):
        return locations
    if isinstance(root, MappingNode):
        for section, deps in root.value:
            if not isinstance(section, ScalarNode) or section.value not in NPM_SECTIONS:
                continue
            if isinstance(deps, MappingNode):
                for key, _ in deps.value:
                    if isinstance(key, ScalarNode):
                        mark = key.start_mark
                        locations[section.value, key.value] = mark.line + 1, mark.column + 1
    return locations


class DepChecker(BaseAgent):
    name = "dependencies"

    def scan(self) -> list[Finding]:
        findings = []
        for file in self.walk_files(extensions={".json", ".txt"}):
            if file.name == "package.json":
                findings.extend(self._npm(file))
            elif file.name == "requirements.txt":
                findings.extend(self._python(file))
        return findings

    def _npm(self, file):
        path = self.rel_path(file)
        try:
            content = file.read_text(encoding="utf-8-sig")
            manifest = json.loads(content)
        except (OSError, ValueError, RecursionError):
            return
        if not isinstance(manifest, dict):
            return
        locations = _npm_locations(content)
        for section in NPM_SECTIONS:
            dependencies = manifest.get(section)
            if not isinstance(dependencies, dict):
                continue
            for name, spec in dependencies.items():
                if not isinstance(spec, str) or not re.fullmatch(r"[@\w./-]+", name):
                    continue
                spec = spec.strip()
                line, column = locations.get((section, name), (0, 0))
                if WILDCARD.fullmatch(spec):
                    yield Finding(
                        Severity.WARNING,
                        self.name,
                        path,
                        line,
                        f"Unpinned dependency '{name}'",
                        column=column,
                    )
                if name not in NPM_ADVISORIES:
                    continue
                advisory, releases = NPM_ADVISORIES[name]
                if releases:
                    try:
                        allowed = NpmSpec(spec)
                    except ValueError:
                        continue  # dist-tags, Git, workspace and file references
                    if not any(allowed.match(Version(v)) for v in releases):
                        continue
                exact = not releases or EXACT_NPM.fullmatch(spec)
                yield Finding(
                    Severity.CRITICAL if exact else Severity.WARNING,
                    self.name,
                    path,
                    line,
                    (
                        f"Known affected release of '{name}' ({advisory})"
                        if exact
                        else f"Range for '{name}' allows an affected release ({advisory})"
                    ),
                    column=column,
                )

    def _python(self, file):
        path = self.rel_path(file)
        for line, raw in self.read_lines(file):
            declaration = re.split(r"\s+(?:#|--hash=)", raw.strip(), maxsplit=1)[0].rstrip("\\").strip()
            if not declaration or declaration.startswith(("#", "-")):
                continue
            try:
                requirement = Requirement(declaration)
            except InvalidRequirement:
                continue
            if requirement.url:
                continue
            name = canonicalize_name(requirement.name)
            spec = requirement.specifier
            exact = any(s.operator in {"==", "==="} and "*" not in s.version for s in spec)
            if name in PYTHON_ADVISORIES:
                advisory, ranges = PYTHON_ADVISORIES[name]
                try:
                    affected = any(not spec.is_disjoint(SpecifierSet(r)) for r in ranges)
                except ValueError:
                    affected = False  # arbitrary equality (===) cannot be ordered
                if affected:
                    yield Finding(
                        Severity.WARNING if exact else Severity.INFO,
                        self.name,
                        path,
                        line,
                        (
                            f"Known affected version of '{name}' ({advisory})"
                            if exact
                            else f"Requirement for '{name}' allows affected versions ({advisory})"
                        ),
                    )
            if not spec:
                yield Finding(Severity.WARNING, self.name, path, line, f"Unpinned dependency: '{name}'")
            elif not exact:
                yield Finding(Severity.INFO, self.name, path, line, f"Loosely pinned dependency: '{name}'")
