import json
import sys

import click

from watchdog_scan.agents.scope import ScopeError
from watchdog_scan.orchestrator import SCANNER_MAP, detect_framework, run_scan
from watchdog_scan.reporters.console import print_findings


@click.group()
def cli():
    """WatchDog — security scanner for leaked credentials and misconfigs."""


@cli.command()
@click.argument("path", type=click.Path(exists=True, file_okay=False, readable=True))
@click.option(
    "--framework", default=None, help="Framework (auto-detected if omitted). e.g. nextjs, vite, django, rails"
)
@click.option("--target", default=None, help="Deployment target. e.g. vercel, aws, gcp")
@click.option(
    "--output",
    "output_format",
    type=click.Choice(["console", "json", "gitlab", "codequality"]),
    default="console",
)
@click.option(
    "--scanners", default=None, help="Comma-separated scanner names. e.g. secrets,client-exposure,artifacts"
)
@click.option(
    "--reasoning/--no-reasoning", default=False, help="Opt in to paid Claude review (default: offline)."
)
@click.option(
    "--verbose", "-v", is_flag=True, default=False, help="Show detailed findings with context and reasoning"
)
@click.option(
    "--exclude", multiple=True, help="Directory name or project-relative directory to skip (repeatable)"
)
@click.option(
    "--diff", metavar="REF", help="Scan files changed since a local Git commit, plus new non-ignored files"
)
def scan(path, framework, target, output_format, scanners, reasoning, verbose, exclude, diff):
    """Scan a project directory for security issues."""
    scanner_list = None
    if scanners:
        scanner_list = [s.strip() for s in scanners.split(",")]
        invalid = [s for s in scanner_list if s not in SCANNER_MAP]
        if invalid:
            valid = ", ".join(SCANNER_MAP.keys())
            click.echo(f"Error: unknown scanner(s): {', '.join(invalid)}", err=True)
            click.echo(f"Valid scanners: {valid}", err=True)
            sys.exit(2)

    detected = framework or detect_framework(path)
    if detected and output_format == "console":
        click.echo(f"Framework: {detected}")

    try:
        findings = run_scan(
            path=path,
            framework=detected,
            target=target,
            scanners=scanner_list,
            reasoning=reasoning,
            exclude=list(exclude),
            diff=diff,
        )
    except ScopeError as error:
        raise click.UsageError(str(error)) from error

    if output_format == "console":
        print_findings(findings, verbose=verbose)
    elif output_format == "json":
        data = [
            {
                "severity": f.severity.value,
                "scanner": f.scanner,
                "file": f.file_path,
                "line": f.line,
                "column": f.column,
                "description": f.description,
                "context": f.context,
                "reasoning": f.reasoning,
                "false_positive": f.false_positive,
            }
            for f in findings
        ]
        click.echo(json.dumps(data, indent=2))
    elif output_format == "gitlab":
        from watchdog_scan.reporters.gitlab_mr import format_mr_comment

        click.echo(format_mr_comment(findings))
    elif output_format == "codequality":
        from watchdog_scan.reporters.pipeline import format_gitlab_report

        click.echo(format_gitlab_report(findings))

    from watchdog_scan.reporters.pipeline import get_exit_code

    sys.exit(get_exit_code(findings))


@cli.command(name="list-scanners")
def list_scanners():
    """List available scanner names."""
    for name in SCANNER_MAP:
        click.echo(name)


if __name__ == "__main__":
    cli()
