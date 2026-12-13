from pathlib import Path

from watchdog_scan.agents.iac_scanner import IacScanner
from watchdog_scan.models import Severity

FIXTURE = str(Path(__file__).parent / "fixtures" / "vulnerable_project")


def test_detects_dockerfile_secrets():
    scanner = IacScanner(FIXTURE)
    findings = scanner.scan()
    docker = [f for f in findings if "Dockerfile" in f.description]
    assert len(docker) >= 1


def test_detects_compose_secrets():
    scanner = IacScanner(FIXTURE)
    findings = scanner.scan()
    compose = [
        f for f in findings if "docker-compose" in f.description.lower() or "docker-compose" in f.file_path
    ]
    assert len(compose) >= 1


def test_detects_privileged_container():
    scanner = IacScanner(FIXTURE)
    findings = scanner.scan()
    priv = [f for f in findings if "rivileged" in f.description]
    assert len(priv) >= 1


def test_detects_terraform_secrets():
    scanner = IacScanner(FIXTURE)
    findings = scanner.scan()
    tf = [f for f in findings if "Terraform" in f.description or "main.tf" in f.file_path]
    assert len(tf) >= 1


def test_detects_open_security_group():
    scanner = IacScanner(FIXTURE)
    findings = scanner.scan()
    sg = [f for f in findings if "0.0.0.0/0" in f.description]
    assert len(sg) >= 1


def test_detects_k8s_security_issues():
    scanner = IacScanner(FIXTURE)
    findings = scanner.scan()
    k8s = [f for f in findings if "deployment.yaml" in f.file_path]
    assert len(k8s) >= 3  # privileged, runAsUser 0, hostNetwork, etc.


def test_k8s_secret_points_to_value_line():
    findings = IacScanner(FIXTURE).scan()
    secrets = [f for f in findings if "secret" in f.description and f.file_path == "infra/deployment.yaml"]
    assert [f.line for f in secrets] == [14]
    assert "k8s_hardcoded" not in repr(secrets)


def test_k8s_value_from_and_placeholders_are_not_literal_credentials(tmp_path):
    (tmp_path / "pod.yml").write_text("""
kind: Pod
spec:
  containers:
    - env:
        - name: DB_PASSWORD
          valueFrom:
            secretKeyRef: {name: db, key: password}
        - name: DB_TOKEN
          value: "${DB_TOKEN}"
        - {name: HOST, value: localhost}
---
kind: Pod
env: [{name: DB_TOKEN, value: secret_value}]
""")
    assert [f.line for f in IacScanner(str(tmp_path)).scan()] == [14]


def test_docker_root_and_env_copy(tmp_path):
    (tmp_path / "Dockerfile").write_text(
        'USER root\nUSER 0:0\nCOPY --chown=app:app .env /app/\nCOPY ["cfg/.env.prod", "/app/"]\n'
        "COPY .env.example /app/.env\nUSER 1000\nENV DB_PASSWORD=$DB_PASSWORD\n"
    )
    findings = IacScanner(str(tmp_path)).scan()
    assert [f.line for f in findings] == [1, 2, 3, 4]
    assert [f.severity for f in findings] == [Severity.WARNING] * 2 + [Severity.CRITICAL] * 2


def test_terraform_sensitive_default_only(tmp_path):
    (tmp_path / "variables.tf").write_text(
        'variable "db_password" {\n  default = "fixture_value"\n}\n'
        'variable "region" { default = "some-region" }\n'
        'variable "api_token" { default = "changeme" }\n'
    )
    assert [f.line for f in IacScanner(str(tmp_path)).scan()] == [2]


def test_compose_env_map_and_list_references_and_yaml_alias(tmp_path):
    (tmp_path / "compose.yaml").write_text("""
services:
  app:
    environment: {API_KEY: private_value, DB_PASSWORD: "$DB_PASSWORD"}
  db:
    environment:
      - DB_TOKEN=secret_value
      - DB_PASSWORD
cycle: &cycle [*cycle]
""")
    assert [f.line for f in IacScanner(str(tmp_path)).scan()] == [4, 7]
