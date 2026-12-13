from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from watchdog_scan.models import Finding

SEVERITY_STYLES = {
    "critical": "red bold",
    "warning": "yellow",
    "info": "blue",
}


def print_findings(findings: list[Finding], verbose: bool = False):
    console = Console()

    if not findings:
        console.print("\n[green]No findings. Clean scan.[/green]\n")
        return

    sorted_findings = sorted(
        findings,
        key=lambda x: -x.severity.rank,
    )

    if verbose:
        _print_verbose(console, sorted_findings)
    else:
        _print_table(console, sorted_findings)

    critical_count = sum(1 for f in findings if f.severity.value == "critical")
    warning_count = sum(1 for f in findings if f.severity.value == "warning")
    info_count = sum(1 for f in findings if f.severity.value == "info")

    summary = (
        f"  {len(findings)} finding(s): {critical_count} critical, {warning_count} warning, {info_count} info"
    )
    if critical_count:
        console.print(f"\n[red bold]{summary}[/red bold]")
        console.print("[red]  Scan failed (exit code 1).[/red]\n")
    else:
        console.print(f"\n{summary}\n")


def _print_table(console: Console, findings: list[Finding]):
    table = Table(title="WatchDog Scan Results")
    table.add_column("Severity", overflow="fold")
    table.add_column("Scanner", overflow="fold")
    table.add_column("File", overflow="fold", no_wrap=False)
    table.add_column("Line", justify="right")
    table.add_column("Description", max_width=60, overflow="fold")

    for f in findings:
        style = SEVERITY_STYLES.get(f.severity.value, "")
        table.add_row(
            f"[{style}]{f.severity.value.upper()}[/{style}]",
            f.scanner,
            Text(f.file_path, overflow="fold"),
            str(f.line or "-"),
            Text(f.description + (" (possible false positive)" if f.false_positive else ""), overflow="fold"),
        )

    console.print()
    console.print(table)


def _print_verbose(console: Console, findings: list[Finding]):
    console.print()
    for f in findings:
        style = SEVERITY_STYLES.get(f.severity.value, "")
        header = Text(f.severity.value.upper(), style=style)
        location = f"{f.file_path}:{f.line}" if f.line else f.file_path
        if f.column:
            location += f":{f.column}"

        details = Text(f.description, overflow="fold")
        details.append("\nScanner: ", "dim").append(f.scanner)
        details.append("\nLocation: ", "dim").append(location)
        if f.context:
            details.append("\nContext: ", "dim").append(f.context[:120])
        if f.reasoning:
            details.append("\nReasoning: ", "dim").append(f.reasoning)
        if f.false_positive:
            details.append("\nPossible false positive. Verify manually.", "italic")

        console.print(Panel(details, title=header, title_align="left", border_style=style or "dim"))
