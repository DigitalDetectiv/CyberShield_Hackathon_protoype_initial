"""
scripts/test_single_apk.py
═══════════════════════════
Run the full analysis pipeline on a single APK from the command line.
Useful for testing individual modules or running without the web UI.

Usage:
  # Full pipeline
  python scripts/test_single_apk.py suspicious.apk

  # Skip dynamic analysis (faster, no MobSF needed)
  python scripts/test_single_apk.py suspicious.apk --no-dynamic

  # Only run static analysis
  python scripts/test_single_apk.py suspicious.apk --static-only
"""
import sys
import json
import argparse
from pathlib import Path

# Make sure we can import from project root
sys.path.insert(0, str(Path(__file__).parent.parent))

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from loguru import logger

console = Console()


def print_short_findings(result: dict):
    """Print the short findings card to terminal."""
    score    = result.get("risk_score", 0)
    severity = result.get("severity", "UNKNOWN")

    COLORS = {"CRITICAL": "red", "HIGH": "orange1",
               "MEDIUM": "yellow", "LOW": "green"}
    color = COLORS.get(severity, "white")

    console.print()
    console.print(Panel(
        Text(f"{score}/100  {severity}", style=f"bold {color}", justify="center"),
        title="[bold white]RISK SCORE[/bold white]",
        border_style=color,
    ))

    console.print(f"\n[bold]Package:[/bold]    {result.get('package', '—')}")
    console.print(f"[bold]Threat:[/bold]     {result.get('threat_category', '—')}")
    console.print(f"[bold]Objective:[/bold]  {result.get('primary_objective', '—')}\n")

    if result.get("risk_factors"):
        console.print("[bold yellow]Risk Factors:[/bold yellow]")
        for f in result["risk_factors"]:
            console.print(f"  • {f}")

    if result.get("recommendations"):
        console.print("\n[bold cyan]Top Recommendations:[/bold cyan]")
        for i, r in enumerate(result["recommendations"][:3], 1):
            console.print(f"  {i}. {r}")

    console.print(f"\n[dim]Report: {result.get('report_path', '—')}[/dim]")


def run_static_only(apk_path: str):
    """Run only static analysis and print results."""
    from analysis.static.static_analyzer import run_static_analysis
    console.print("[blue]Running static analysis only...[/blue]")
    result = run_static_analysis(apk_path)

    table = Table(title="Static Analysis", show_header=True,
                  header_style="bold blue")
    table.add_column("Field",  style="cyan", width=25)
    table.add_column("Value",  style="white")

    table.add_row("Package",         result.get("package_name", "—"))
    table.add_row("Static Score",    f"{result.get('static_score', 0)}/100")
    table.add_row("Obfuscation",     str(result.get("obfuscation_suspected", False)))
    table.add_row("Dangerous Perms", str(result.get("dangerous_permission_count", 0)))
    table.add_row("API Hits",        str(len(result.get("sensitive_api_hits", []))))
    table.add_row("IOC URLs",        str(len(result.get("iocs", {}).get("url", []))))
    console.print(table)

    console.print("\n[bold]Dangerous Permissions:[/bold]")
    for p in result.get("permissions", []):
        if p["is_dangerous"]:
            console.print(f"  [{p['risk_weight']}/10] {p['short_name']}")


def main():
    parser = argparse.ArgumentParser(description="CyberShield APK Analyzer CLI")
    parser.add_argument("apk",          help="Path to the APK file")
    parser.add_argument("--no-dynamic", action="store_true",
                        help="Skip dynamic analysis (MobSF)")
    parser.add_argument("--static-only",action="store_true",
                        help="Run only static analysis")
    args = parser.parse_args()

    apk_path = Path(args.apk)
    if not apk_path.exists():
        console.print(f"[red]Error: File not found: {apk_path}[/red]")
        sys.exit(1)

    if not str(apk_path).endswith(".apk"):
        console.print("[red]Error: File must be an .apk[/red]")
        sys.exit(1)

    console.print(f"\n[bold blue]CyberShield[/bold blue] — Analyzing: [white]{apk_path.name}[/white]")
    console.print("[dim]Forensic copy will be created automatically.[/dim]\n")

    if args.static_only:
        run_static_only(str(apk_path))
        return

    # Full pipeline
    from core.ingestor  import ingest_apk
    from core.pipeline  import run_full_pipeline

    with console.status("[blue]Creating forensic copy...[/blue]"):
        case = ingest_apk(apk_path, apk_path.name)

    console.print(f"[green]✓[/green] Forensic case created: [cyan]{case.case_id}[/cyan]")
    console.print(f"[green]✓[/green] SHA-256: {case.sha256}")
    console.print()

    skip = args.no_dynamic
    if skip:
        console.print("[yellow]⚠ Dynamic analysis skipped (--no-dynamic)[/yellow]\n")

    with console.status("[blue]Running analysis pipeline (this takes 1-3 minutes)...[/blue]"):
        result = run_full_pipeline(case, skip_dynamic=skip)

    print_short_findings(result)

    # Save summary JSON next to APK
    out_json = apk_path.parent / f"{apk_path.stem}_cybershield_summary.json"
    out_json.write_text(json.dumps(result, indent=2, default=str))
    console.print(f"\n[dim]Summary JSON: {out_json}[/dim]")


if __name__ == "__main__":
    main()
