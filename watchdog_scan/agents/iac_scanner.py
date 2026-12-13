import json
import re
import shlex
from pathlib import PurePosixPath

import yaml
from yaml.nodes import MappingNode, ScalarNode, SequenceNode

from watchdog_scan.agents.base import BaseAgent
from watchdog_scan.agents.secret_scanner import is_placeholder
from watchdog_scan.models import Finding, Severity

SENSITIVE = re.compile(r"password|passwd|secret|token|key|credential|database_url|redis_url", re.IGNORECASE)
DOCKER_ASSIGNMENT = re.compile(r"""(\w+)\s*=\s*("[^"]*"|'[^']*'|\S+)""")
TF_VARIABLE = re.compile(r'^\s*variable\s+"([^"]+)"\s*\{')
TF_ASSIGNMENT = re.compile(r'^\s*([\w-]+)\s*=\s*"([^"]+)"')
TF_SECURITY_PATTERNS = [
    (re.compile(r'cidr_blocks\s*=\s*\[[^]]*"0\.0\.0\.0/0"'), "Security group open to 0.0.0.0/0"),
    (re.compile(r"publicly_accessible\s*=\s*true"), "Resource is publicly accessible"),
    (re.compile(r"encrypt(?:ion|ed)\s*=\s*false"), "Encryption explicitly disabled"),
]
K8S_FLAGS = {
    "privileged": ("true", "Privileged container in k8s manifest"),
    "runAsUser": ("0", "Container runs as root"),
    "hostNetwork": ("true", "Pod uses host network"),
    "hostPID": ("true", "Pod shares host PID namespace"),
    "allowPrivilegeEscalation": ("true", "Privilege escalation allowed"),
}
COMPOSE_FLAGS = {
    "privileged": ("true", "Privileged container in docker-compose"),
    "network_mode": ("host", "Host network mode in docker-compose"),
}


def _literal(value: str) -> bool:
    value = value.strip().strip("\"'")
    return bool(value) and not is_placeholder(value) and not value.startswith(("$", "{{"))


def _copies_env(arguments: str) -> bool:
    arguments = re.sub(r"^(?:--\S+\s+)+", "", arguments)
    try:
        parts = json.loads(arguments) if arguments.startswith("[") else shlex.split(arguments)
    except ValueError:
        return False
    if not isinstance(parts, list):
        return False
    for part in parts[:-1]:  # The destination may be named .env without copying a secret.
        if isinstance(part, str):
            name = PurePosixPath(part).name
            if name in {".env", ".env*"} or (
                name.startswith(".env.") and name not in {".env.example", ".env.sample"}
            ):
                return True
    return False


def _mappings(root):
    # Compose nodes instead of constructing objects. Preserve source positions
    # and visit each node once, even with recursive aliases.
    pending = [(None, root)]
    seen = set()
    while pending:
        parent, node = pending.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, MappingNode):
            fields = {k.value: v for k, v in node.value if isinstance(k, ScalarNode)}
            yield parent, fields
            pending.extend(reversed(list(fields.items())))
        elif isinstance(node, SequenceNode):
            pending.extend((parent, child) for child in reversed(node.value))


class IacScanner(BaseAgent):
    name = "iac"

    def scan(self) -> list[Finding]:
        findings = []
        for file in self.walk_files(extensions={".tf", ".hcl", ".tfvars", ".yaml", ".yml"}):
            if file.name == "Dockerfile":
                findings.extend(self._scan_docker(file))
            elif file.suffix.lower() in {".tf", ".hcl", ".tfvars"}:
                findings.extend(self._scan_terraform(file))
            elif file.suffix.lower() in {".yaml", ".yml"}:
                findings.extend(self._scan_yaml(file))
        return findings

    def _scan_docker(self, file):
        path = self.rel_path(file)
        for line_no, line in self.read_lines(file):
            instruction = line.strip().split(maxsplit=1)
            if len(instruction) < 2:
                continue
            command, args = instruction[0].upper(), instruction[1]
            if command in {"ENV", "ARG"}:
                pairs = DOCKER_ASSIGNMENT.findall(args)
                if command == "ENV" and not pairs and len(args.split(maxsplit=1)) == 2:
                    pairs = [args.split(maxsplit=1)]
                for key, value in pairs:
                    if SENSITIVE.search(key) and _literal(value):
                        yield Finding(
                            Severity.CRITICAL,
                            self.name,
                            path,
                            line_no,
                            f"Hardcoded secret in Dockerfile {command} '{key}'",
                        )
            elif command == "USER" and re.match(r"(?:root|0)(?:\s|:|$)", args, re.IGNORECASE):
                yield Finding(Severity.WARNING, self.name, path, line_no, "Dockerfile selects USER root")
            elif command in {"COPY", "ADD"} and _copies_env(args):
                yield Finding(
                    Severity.CRITICAL, self.name, path, line_no, f"Dockerfile {command} includes .env"
                )

    def _scan_terraform(self, file):
        path = self.rel_path(file)
        sensitive_variable = False
        for line_no, line in self.read_lines(file):
            if line.lstrip().startswith(("#", "//")):
                continue
            variable = TF_VARIABLE.match(line)
            if variable:
                sensitive_variable = bool(SENSITIVE.search(variable.group(1)))
                line = line[variable.end() :]
            assignment = TF_ASSIGNMENT.match(line)
            if assignment:
                key, value = assignment.groups()
                if (SENSITIVE.search(key) or (key == "default" and sensitive_variable)) and _literal(value):
                    yield Finding(
                        Severity.CRITICAL, self.name, path, line_no, "Hardcoded secret in Terraform config"
                    )
            if "}" in line:
                sensitive_variable = False
            for pattern, description in TF_SECURITY_PATTERNS:
                if pattern.search(line):
                    yield Finding(Severity.WARNING, self.name, path, line_no, description)

    def _scan_yaml(self, file):
        path = self.rel_path(file)
        try:
            content = file.read_text(encoding="utf-8-sig", errors="replace")
            for root in yaml.compose_all(content, Loader=yaml.SafeLoader):
                if not isinstance(root, MappingNode):
                    continue
                names = {k.value for k, _ in root.value if isinstance(k, ScalarNode)}
                compose = "services" in names
                if not compose and not {"apiVersion", "kind"}.intersection(names):
                    continue
                flags = COMPOSE_FLAGS if compose else K8S_FLAGS
                for parent, fields in _mappings(root):
                    for key, node in fields.items():
                        if isinstance(node, ScalarNode) and key in flags:
                            expected, description = flags[key]
                            if node.value.lower() == expected:
                                yield Finding(
                                    Severity.WARNING, self.name, path, node.start_mark.line + 1, description
                                )
                    if compose and "environment" in fields:
                        yield from self._compose_env(path, fields["environment"])
                    elif not compose:
                        if parent == "env" and isinstance(fields.get("name"), ScalarNode):
                            candidates = [(fields["name"].value, fields.get("value"))]
                        elif parent in {"data", "stringData"}:
                            candidates = fields.items()
                        else:
                            continue
                        for key, node in candidates:
                            if (
                                isinstance(node, ScalarNode)
                                and SENSITIVE.search(key)
                                and _literal(node.value)
                            ):
                                yield Finding(
                                    Severity.WARNING,
                                    self.name,
                                    path,
                                    node.start_mark.line + 1,
                                    "Hardcoded secret in k8s manifest",
                                    column=node.start_mark.column + 1,
                                )
        except (OSError, yaml.YAMLError, RecursionError):
            return

    def _compose_env(self, path, env):
        if isinstance(env, MappingNode):
            pairs = [
                (key.value, value.value, value)
                for key, value in env.value
                if isinstance(key, ScalarNode) and isinstance(value, ScalarNode)
            ]
        elif isinstance(env, SequenceNode):
            pairs = [
                (*item.value.split("=", 1), item)
                for item in env.value
                if isinstance(item, ScalarNode) and "=" in item.value
            ]
        else:
            return
        for key, value, node in pairs:
            if SENSITIVE.search(key) and _literal(value):
                yield Finding(
                    Severity.CRITICAL,
                    self.name,
                    path,
                    node.start_mark.line + 1,
                    "Hardcoded secret in docker-compose",
                    column=node.start_mark.column + 1,
                )
