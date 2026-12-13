# <img src="assets/img/watchdog.svg" alt="WatchDog logo" width="40" height="40" /> WatchDog

[![CI](https://github.com/eliaslehner/WatchDog/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/eliaslehner/WatchDog/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776ab)](pyproject.toml)
[![MIT license](https://img.shields.io/badge/License-MIT-22755c)](LICENSE)

WatchDog checks a local project for exposed credentials, risky configuration and secrets in build output. Seven scanners run offline. You can ask Claude to explain individual findings.

The [sample frontend](gitlab/test-app/frontend.jsx#L6-L7) reads `NEXT_PUBLIC_SECRET_KEY` and `NEXT_PUBLIC_DATABASE_URL`. WatchDog flags both references even without a local `.env`. Both previews show the same findings with **simulated Claude responses**.

![Verbose CLI output showing two critical public variable references in frontend.jsx on lines 6 and 7](assets/img/cli-results.png)

<details>
<summary>View the same two findings as GitLab Markdown</summary>

![Rendered CLI Markdown showing both critical findings and their suggested fixes](assets/img/merge-request.png)

</details>

## Try it locally

Use Python 3.10 or newer. From a terminal, clone the repository and create an environment.

```sh
git clone https://github.com/eliaslehner/WatchDog.git
cd WatchDog
python -m venv .venv
```

Activate it with `source .venv/bin/activate` on Linux or macOS, or `.\.venv\Scripts\Activate.ps1` in Windows PowerShell. Then install and run the offline example.

```sh
python -m pip install .
watchdog-scan scan gitlab/test-app --scanners client-exposure --verbose
```

**Expect exit code 1** for this example. The two critical findings are intentional. The offline output omits Claude's explanations.

You can also install the CLI with `pipx install .` from the checkout. The distribution is named `watchdog-repo-scan`. To run directly from source, install the runtime dependencies with `python -m pip install -r requirements.txt` and use `python watchdog.py` in place of `watchdog-scan`.

## Scan your project

```sh
watchdog-scan list-scanners
watchdog-scan scan ./my-app --no-reasoning
watchdog-scan scan ./my-app --framework nextjs --scanners secrets,client-exposure
watchdog-scan scan ./my-app --exclude vendor --exclude generated
watchdog-scan scan ./my-app --diff origin/main
```

`--diff REF` compares the working tree with a local Git commit. It scans the entire contents of changed files, including staged changes and new non-ignored files. Deleted files are skipped. For a merge request, pass the merge base SHA if you want changes since the branches diverged.

Use `--exclude` for a directory name or project-relative directory. To share exclusions, add a `.watchdogignore` at the scan root. It accepts Git-style patterns in order.

```gitignore
generated/
tests/snapshots/*.json
!tests/snapshots/public.json
```

A full scan also checks Git-ignored files such as `.env` and build output. WatchDog uses `.gitignore` to assess whether environment files are protected. Review changes to `.watchdogignore` alongside the code.

## Reports and CI

| Option | Result |
| --- | --- |
| `--output console` | Rich table, or detailed panels with `--verbose` |
| `--output json` | JSON array with severity, scanner, location, description and review fields |
| `--output gitlab` | Markdown on stdout for a merge request. The CLI never posts a comment. |
| `--output codequality` | [GitLab Code Quality](https://docs.gitlab.com/ci/testing/code_quality/) JSON on stdout |
| `--codequality-file report.json` | Save the same Code Quality report alongside any output format |

Exit code `0` means no critical findings, `1` signals critical findings on a completed scan and `2` indicates a usage error. Warnings and informational findings do not block a scan. Treat execution errors as failures too.

[GitHub Actions](.github/workflows/ci.yml) installs the package, runs pytest and scans this checkout on Linux and Windows. [GitLab CI](.gitlab-ci.yml) runs tests and a blocking scan on merge requests and the default branch. The scan exports `watchdog-report.json` even when critical findings fail the job. Both workflows run offline during scans and exclude this repository's demo projects.

GitLab accepts `SCAN_PATH`, `WATCHDOG_OUTPUT` and an optional `DEPLOY_TARGET`. The [GitLab Duo examples](gitlab/README.md) are independent. Duo reviews changes through its own prompts and tools and can post a merge request note when configured.

## Optional Claude review

Pass `--reasoning` to enable paid API calls. Set `ANTHROPIC_API_KEY` in your environment or in a trusted, local `.env` in the working directory. See [.env.example](.env.example). Shell variables take precedence.

```sh
watchdog-scan scan ./my-app --reasoning --verbose --target vercel
```

- WatchDog sends Anthropic batches of up to 15 findings. Each contains the scanner, severity, a general file role, a rule description with quoted identifiers removed and an index. The request also includes the framework and deployment target. Keep those labels free of sensitive data.
- The CLI omits source lines, file paths and credential values from the review prompt. Local reports still contain paths and variable names. Review them before sharing.
- `WATCHDOG_MODEL` defaults to `claude-sonnet-5-5`. Check [model availability](https://platform.claude.com/docs/en/about-claude/model-deprecations) and [API pricing](https://platform.claude.com/docs/en/about-claude/pricing) before enabling it. `WATCHDOG_LOG_LEVEL` controls review diagnostics on stderr.
- A review can raise severity or flag a possible false positive for a human. It cannot lower severity or remove findings. If the key is missing or the API fails, local findings remain. Omit `--reasoning` or pass `--no-reasoning` to stay offline.

## How it works

```mermaid
flowchart TD
    A["Select files and detect the framework"] --> B["Run selected scanners"]
    B --> C["Deduplicate by location, scanner and description"]
    C --> D["Local reports"]
    C --> E["Optional Claude review"]
    E --> D
    D --> F["Console · JSON · Markdown · Code Quality"]
```

| Scanner | Checks |
| --- | --- |
| `secrets` | Credential patterns, private key headers, passwords and database URLs |
| `client-exposure` | Sensitive names with public prefixes and server variables in likely client files |
| `env-flow` | Hardcoded environment values, example files and nested Git ignore rules |
| `config` | Debug settings, wildcard CORS and permissive headers |
| `iac` | Dockerfile instructions, Compose and Kubernetes YAML, selected Terraform settings |
| `dependencies` | Python requirements and npm declarations against a [small offline advisory list](watchdog_scan/agents/dep_checker.py) |
| `artifacts` | Credentials, source maps and environment files in build and public directories |

These checks use patterns, file conventions and selected parsers. They do not trace imports, prove a value reached a browser, inspect Git history or resolve a transitive dependency graph. Version ranges describe possible installations. The advisory list is not a live vulnerability feed. Artifact content checks skip files over 5 MiB.

## Development

```sh
python -m pip install -e ".[test]"
python -m pytest -q
python watchdog.py scan . --exclude tests --exclude gitlab
```

The sample projects contain synthetic credentials and deliberately unsafe settings. Never deploy them or install their dependencies.

```text
WatchDog/
├── watchdog.py            CLI launcher for a source checkout
├── watchdog_scan/         CLI, orchestrator and finding model
│   ├── agents/            File selection and seven scanners
│   ├── reasoning/         Optional Claude client
│   └── reporters/         Console, Markdown and Code Quality
├── tests/                 Regression tests and fixtures
├── gitlab/                Duo examples and demo application
├── assets/img/            Logo and report previews
├── .github/workflows/     GitHub Actions
├── .gitlab-ci.yml         GitLab pipeline
├── pyproject.toml         Packaging, entry point and test extra
├── requirements.txt       Runtime dependencies
└── LICENSE                MIT
```

Originally built for the [GitLab AI Hackathon 2026](https://gitlab.com/gitlab-ai-hackathon/participants/35604497) in the Security & Compliance category. WatchDog is [MIT licensed](LICENSE). The GitLab examples retain their [original notice](gitlab/LICENSE).
