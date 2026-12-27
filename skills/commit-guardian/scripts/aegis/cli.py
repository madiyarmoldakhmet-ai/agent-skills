"""
Commit Guardian CLI (`commit-guardian` / `aegis`).

Commands:
  - `commit-guardian scan [path]`  — 14-engine local AppSec audit (table / json / sarif + compliance)
  - `commit-guardian heal [path]`  — Proof-Carrying Self-Heal (AST patch -> syntax -> SAST re-scan -> rollback)
  - `commit-guardian mcp`          — Zero-dependency stdio MCP Server for Claude Code, Cursor & Codex
  - `commit-guardian init [path]`  — 1-command `.aegis.yml`, git pre-commit hook & GitHub Action setup
  - `commit-guardian serve`        — Start local web console + API server
  - `commit-guardian version`      — Print CLI version & privacy mode
"""

from __future__ import annotations

import asyncio
import json
import os
import stat
import time
from pathlib import Path
from typing import List, Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

from aegis.core.config import settings
from aegis.core.subscriptions import (
    PlanTier,
    generate_ed25519_keypair,
    get_subscription_store,
    issue_license_key,
    verify_license_key,
)
from aegis.scanners.aegis_runner import AegisEngine
from aegis.scanners.auto_fixer import AIAutoFixer
from aegis.scanners.compliance_profiles import SUPPORTED_PROFILES, evaluate_compliance
from aegis.scanners.models import Severity, VulnerabilityFinding
from aegis.scanners.pdf_generator import PDFReportGenerator
from aegis.scanners.sast_scanner import SASTScanner
from aegis.scanners.security_score import calculate_score, get_grade, render_score_card

CLI_VERSION = "2.1.0"

app = typer.Typer(
    name="commit-guardian",
    help="Commit Guardian — Local-first AI AppSec scanner, Proof-Carrying Self-Heal & MCP Server (0 bytes to cloud).",
    no_args_is_help=True,
)
console = Console()

_SEV_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


@app.callback()
def main_callback() -> None:
    """Commit Guardian — Local-first AI AppSec Scanner & Self-Healing Engine."""


def print_banner() -> None:
    banner = (
        "   ______                _ __    ______                     ___           \n"
        "  / ____/___  ____ ___  (_) /_  / ____/_  ______ __________/ (_)___ _____ \n"
        " / /   / __ \\/ __ `__ \\/ / __/ / / __/ / / / __ `/ ___/ __  / / __ `/ __ \\\n"
        "/ /___/ /_/ / / / / / / / /_  / /_/ / /_/ / /_/ / /  / /_/ / / /_/ / / / /\n"
        "\\____/\\____/_/ /_/ /_/_/\\__/  \\____/\\__,_/\\__,_/_/   \\__,_/_/\\__,_/_/ /_/ "
    )
    console.print(
        Panel(
            Text(banner, style="bold cyan", justify="center"),
            title=f"Commit Guardian v{CLI_VERSION} · Local-First AppSec",
            subtitle="14 Engines · Git Time Machine · Proof-Carrying Self-Heal · MCP",
        )
    )


def export_sarif(findings: List[VulnerabilityFinding], target_path: str, output_path: str = "results.sarif") -> None:
    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Commit Guardian",
                        "version": CLI_VERSION,
                        "informationUri": "https://github.com/madiyarmoldakhmet-ai/cybersecyritybot",
                    }
                },
                "results": [],
            }
        ],
    }

    for finding in findings:
        level = "warning"
        if finding.severity in (Severity.CRITICAL, Severity.HIGH):
            level = "error"
        elif finding.severity == Severity.INFO:
            level = "note"

        sarif["runs"][0]["results"].append(
            {
                "ruleId": finding.cwe[0] if finding.cwe else finding.id,
                "level": level,
                "message": {"text": finding.title},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(finding.file_path)},
                            "region": {"startLine": finding.line_start or 1},
                        }
                    }
                ],
            }
        )

    out_p = Path(output_path)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
    console.print(f"✅ [bold green]SARIF report saved to:[/] {out_p}")


def _should_fail(findings: List[VulnerabilityFinding], fail_on: Optional[str]) -> bool:
    if not fail_on:
        return False
    norm = fail_on.strip().upper()
    if norm not in Severity.__members__:
        return False
    min_rank = _SEV_RANK[Severity[norm]]
    return any(_SEV_RANK.get(f.severity, 0) >= min_rank for f in findings)


@app.command()
def scan(
    target: Path = typer.Argument(Path("."), help="Path to the repository or directory to scan"),
    export_pdf: bool = typer.Option(False, "--export-pdf", help="Generate a Compliance PDF report"),
    autofix: bool = typer.Option(False, "--autofix", help="Generate AI-based fixes for discovered vulnerabilities"),
    deep: bool = typer.Option(False, "--deep", help="Run Deep Aegis scan instead of fast multi-engine scan"),
    format_out: str = typer.Option("table", "--format", "-f", help="Output format: table, json, or sarif"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Output path for sarif/json report"),
    compliance: Optional[str] = typer.Option(
        None,
        "--compliance",
        "-c",
        help=f"Map findings to a compliance profile ({', '.join(SUPPORTED_PROFILES)})",
    ),
    fail_on: Optional[str] = typer.Option(
        None,
        "--fail-on",
        help="Exit with code 1 if any finding meets or exceeds severity (critical, high, medium, low)",
    ),
    ai: bool = typer.Option(False, "--ai/--no-ai", help="Enable optional LLM false-positive filter (off by default for instant scans)"),
) -> None:
    """Scan a repository with Commit Guardian's 14 deterministic AppSec engines."""
    fmt = format_out.strip().lower()
    quiet_stdout = fmt == "json"

    if not target.exists():
        console.print(f"[bold red]Error:[/] Target path '{target}' does not exist.")
        raise typer.Exit(code=1)

    if compliance and compliance.strip().lower().replace("_", "-") not in SUPPORTED_PROFILES:
        console.print(f"[bold red]Error:[/] Invalid compliance profile '{compliance}'. Choose: {', '.join(SUPPORTED_PROFILES)}")
        raise typer.Exit(code=2)

    if not quiet_stdout:
        print_banner()

    async def _execute_scan():
        if deep:
            return await AegisEngine().scan(target)
        return await SASTScanner(enable_ai_logic_llm=ai, enable_ai_filter=ai).scan(target)

    if quiet_stdout:
        scan_result = asyncio.run(_execute_scan())
    else:
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("[progress.percentage]{task.percentage:>3.0f}%"),
            console=console,
        ) as progress:
            task = progress.add_task("🔍 Running 14 deterministic AppSec scanners...", total=None)
            scan_result = asyncio.run(_execute_scan())
            progress.update(task, total=100, completed=100)

    comp_report = evaluate_compliance(scan_result.findings, compliance) if compliance else None
    exit_fail = _should_fail(scan_result.findings, fail_on)

    if fmt == "sarif":
        sarif_path = str(output) if output else "results.sarif"
        export_sarif(scan_result.findings, str(target), sarif_path)
        raise typer.Exit(1 if exit_fail else 0)

    if fmt == "json":
        score = calculate_score(scan_result.findings)
        grade, _, rec = get_grade(score)
        payload = {
            "target": str(target.resolve()),
            "duration_seconds": scan_result.duration_seconds,
            "security_score": score,
            "grade": grade,
            "recommendation": rec,
            "total_findings": scan_result.total_findings,
            "findings": [f.model_dump(mode="json") for f in scan_result.findings],
        }
        if comp_report:
            payload["compliance"] = comp_report.to_dict()
        raw_json = json.dumps(payload, indent=2, ensure_ascii=False)
        if output:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(raw_json, encoding="utf-8")
        else:
            print(raw_json)
        raise typer.Exit(1 if exit_fail else 0)

    # Rich table output
    console.print(f"\n✅ [bold green]Scan completed in {scan_result.duration_seconds:.2f}s[/]")

    if scan_result.total_findings > 0:
        findings_table = Table(title="Security Findings", show_lines=True)
        findings_table.add_column("Severity", justify="left", width=10)
        findings_table.add_column("Title", justify="left", style="bold")
        findings_table.add_column("File:Line", justify="left")
        findings_table.add_column("CWE", justify="left", style="italic")

        for finding in scan_result.findings:
            sev_color = (
                "red bold"
                if finding.severity == Severity.CRITICAL
                else "red"
                if finding.severity == Severity.HIGH
                else "yellow"
                if finding.severity == Severity.MEDIUM
                else "blue"
            )
            location = f"{finding.file_path}:{finding.line_start or 1}"
            cwe_str = ", ".join(finding.cwe) if finding.cwe else "N/A"
            findings_table.add_row(f"[{sev_color}]{finding.severity.value}[/]", finding.title, location, cwe_str)

        console.print(findings_table)
        console.print(render_score_card(scan_result.findings))
    else:
        console.print(render_score_card([]))

    if comp_report:
        border = "green" if comp_report.passed else "yellow"
        lines = [f"[bold]{comp_report.standard_name}[/]", comp_report.headline]
        for ctrl in comp_report.controls:
            lines.append(f"  • [{ctrl.severity}] {ctrl.control_id}: {ctrl.control_title} ({ctrl.finding_count})")
        console.print(Panel("\n".join(lines), title=f"Compliance · {comp_report.profile.upper()}", border_style=border))

    if autofix and scan_result.total_findings > 0:
        console.print("\n🛠️ [bold cyan]Starting AI Auto-Remediation...[/]")
        fixer = AIAutoFixer()
        if not fixer.enabled:
            console.print("[yellow]Auto-fixer is not configured (missing API keys or Ollama).[/]")
        else:
            for idx, finding in enumerate(scan_result.findings, 1):
                if not finding.code_snippet:
                    continue
                console.print(f"\n[cyan]Generating fix for #{idx}: {finding.title}[/]")
                fixed_code = asyncio.run(fixer.generate_fix(finding))
                if fixed_code:
                    syntax = Syntax(fixed_code, "python", theme="monokai", line_numbers=True)
                    console.print(Panel(syntax, title="[green]Secured Code[/]"))
                else:
                    console.print("[red]Failed to generate fix.[/]")
                if settings.llm_provider == "openrouter":
                    time.sleep(3)

    if export_pdf:
        console.print("\n📄 [cyan]Generating Compliance PDF Report...[/]")
        pdf_path = f"CommitGuardian_Report_{target.resolve().name}.pdf"
        if PDFReportGenerator(pdf_path).generate(scan_result, target.resolve().name):
            console.print(f"✅ [bold green]Report saved to:[/] {os.path.abspath(pdf_path)}")
        else:
            console.print("[bold red]Failed to generate PDF report.[/]")

    if exit_fail:
        console.print(f"\n[bold red]✖ Policy gate failed:[/] findings detected at or above severity [bold]{fail_on}[/].")
        raise typer.Exit(code=1)


@app.command()
def heal(
    path: str = typer.Argument(".", help="Repository / directory to heal"),
    apply: bool = typer.Option(False, "--apply", help="Write verified fixes back to the directory"),
    run_tests: bool = typer.Option(True, "--tests/--no-tests", help="Run the project's pytest suite on the healed copy"),
    show_diff: bool = typer.Option(True, "--diff/--no-diff", help="Print unified diffs"),
    llm: bool = typer.Option(False, "--llm/--no-llm", help="Enable optional LLM fallback for complex findings"),
) -> None:
    """Proof-Carrying Self-Heal: patch -> syntax check -> SAST re-scan -> rollback if unsafe."""
    from aegis.core.self_heal import SelfHealer
    from aegis.scanners.risk_model import format_kzt

    target = Path(path).resolve()
    if not target.exists():
        console.print(f"[red]Path not found:[/] {target}")
        raise typer.Exit(code=1)

    print_banner()
    with console.status("🩹 Healing in an isolated sandbox and verifying via SAST re-scan..."):
        report = asyncio.run(
            SelfHealer(run_tests=run_tests, enable_llm_fallback=llm).heal(
                target, apply_to=target if apply else None
            )
        )

    table = Table(title="Proof-Carrying Self-Heal — Before / After", show_lines=False)
    table.add_column("")
    table.add_column("Before", justify="right")
    table.add_column("After", justify="right", style="green")
    table.add_row("Security Score", f"{report.before_score} ({report.before_grade})", f"{report.after_score} ({report.after_grade})")
    table.add_row("Findings", str(report.before_findings), str(report.after_findings))
    table.add_row("KZ Risk Est.", format_kzt(report.before_risk_kzt), format_kzt(report.after_risk_kzt))
    console.print(table)

    for fix in report.fixes:
        mark = "[green]✔ verified[/]" if fix.verified else "[yellow]• no effect[/]"
        console.print(f"\n{mark} [bold]{fix.file_path}[/] — {', '.join(fix.fixers)}")
        for title in fix.fixed_findings:
            console.print(f"   [green]−[/] {title}")
        if show_diff:
            console.print(Syntax(fix.diff, "diff", theme="monokai"))
    for rel in report.reverted_files:
        console.print(f"[yellow]↩ reverted {rel}: the patch did not lower risk[/]")
    if report.tests_passed is not None:
        console.print("🧪 Tests: " + ("[green]passed[/]" if report.tests_passed else "[red]FAILED — fixes were not applied[/]"))
    if report.manual_actions:
        console.print("\n[bold]Needs human review:[/]")
        for m in report.manual_actions:
            console.print(f"  [{m.severity}] {m.title} ({m.location}) → {m.action}")
    if apply and report.tests_passed is not False:
        console.print(f"\n✅ Applied {sum(f.verified for f in report.fixes)} verified file fix(es) to {target}")
    elif not apply:
        console.print("\nDry run. Re-run with [bold]--apply[/] to write verified fixes.")


@app.command()
def mcp() -> None:
    """Start the zero-dependency Commit Guardian MCP server over stdio (Claude Code / Cursor / Codex)."""
    from aegis.mcp_server import run_mcp_stdio

    run_mcp_stdio()


@app.command()
def init(
    path: Path = typer.Argument(Path("."), help="Repository root to initialize"),
    compliance: str = typer.Option("gdpr", "--compliance", "-c", help=f"Default compliance pack ({', '.join(SUPPORTED_PROFILES)})"),
    hook: bool = typer.Option(False, "--hook", help="Install a fast git pre-commit security gate"),
    github_action: bool = typer.Option(False, "--github-action", help="Create .github/workflows/commit-guardian.yml"),
) -> None:
    """Initialize Commit Guardian in a repo (.aegis.yml, optional git pre-commit hook & GitHub Action)."""
    root = path.resolve()
    if not root.exists():
        console.print(f"[bold red]Error:[/] Path not found: {root}")
        raise typer.Exit(code=1)

    norm_comp = compliance.strip().lower().replace("_", "-")
    if norm_comp not in SUPPORTED_PROFILES:
        console.print(f"[bold red]Error:[/] Unsupported compliance profile '{compliance}'. Choose: {', '.join(SUPPORTED_PROFILES)}")
        raise typer.Exit(code=2)

    cfg_path = root / ".aegis.yml"
    if not cfg_path.exists():
        cfg_path.write_text(
            f"# Commit Guardian repository policy ({norm_comp.upper()})\n"
            "severity_threshold: MEDIUM\n"
            "ai_filter: false\n"
            "language: en\n"
            "ignore_paths:\n"
            "  - tests/**\n"
            "  - docs/**\n"
            "  - node_modules/**\n"
            "ignore_rules: []\n",
            encoding="utf-8",
        )
        console.print(f"✅ Created [bold]{cfg_path}[/]")
    else:
        console.print(f"• Kept existing [bold]{cfg_path}[/]")

    if hook:
        git_hooks = root / ".git" / "hooks"
        if git_hooks.is_dir():
            hook_file = git_hooks / "pre-commit"
            if hook_file.exists():
                import datetime as _dt
                ts = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
                backup_file = git_hooks / f"pre-commit.backup.{ts}"
                backup_file.write_bytes(hook_file.read_bytes())
                console.print(f"📦 Backed up existing pre-commit hook to: [bold]{backup_file}[/]")
            hook_body = (
                "#!/usr/bin/env sh\n"
                "# Commit Guardian local pre-commit security gate\n"
                f"commit-guardian scan . --no-ai --compliance {norm_comp} --fail-on high\n"
            )
            hook_file.write_text(hook_body, encoding="utf-8")
            hook_file.chmod(hook_file.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            console.print(f"✅ Installed git pre-commit hook: [bold]{hook_file}[/]")
        else:
            console.print("[yellow]⚠ No .git/hooks directory found — skipped git hook installation.[/]")

    if github_action:
        wf_dir = root / ".github" / "workflows"
        wf_dir.mkdir(parents=True, exist_ok=True)
        wf_file = wf_dir / "commit-guardian.yml"
        wf_file.write_text(
            "name: Commit Guardian AppSec\n\n"
            "on:\n  push:\n    branches: [main]\n  pull_request:\n\n"
            "permissions:\n  contents: read\n  security-events: write\n\n"
            "jobs:\n  security-scan:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "        with:\n          fetch-depth: 50\n"
            "      - uses: actions/setup-python@v5\n"
            "        with:\n          python-version: '3.12'\n"
            "      - run: pip install commit-guardian\n"
            f"      - run: commit-guardian scan . --no-ai --compliance {norm_comp} --format sarif -o results.sarif --fail-on critical\n"
            "      - uses: github/codeql-action/upload-sarif@v3\n"
            "        if: always()\n"
            "        with:\n          sarif_file: results.sarif\n",
            encoding="utf-8",
        )
        console.print(f"✅ Created GitHub Action workflow: [bold]{wf_file}[/]")

    console.print(
        Panel(
            "[bold]Connect to Claude Code (1 command):[/]\n"
            "  claude mcp add commit-guardian -- commit-guardian mcp\n\n"
            "[bold]Connect to Cursor / Windsurf / Codex (.mcp.json):[/]\n"
            '  {"mcpServers": {"commit-guardian": {"command": "commit-guardian", "args": ["mcp"]}}}\n\n'
            "[bold]Run your first scan:[/]\n"
            f"  commit-guardian scan . --compliance {norm_comp}\n"
            "  commit-guardian heal .",
            title="Next Steps · Commit Guardian",
            border_style="cyan",
        )
    )


@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host"),
    port: int = typer.Option(8000, "--port", "-p", help="Bind port"),
) -> None:
    """Launch the Commit Guardian local web console & API server."""
    import uvicorn

    console.print(f"🚀 Starting Commit Guardian web console on [bold cyan]http://{host}:{port}[/]")
    uvicorn.run("aegis_server.main:app", host=host, port=port)


@app.command()
def version() -> None:
    """Show Commit Guardian version and privacy posture."""
    mode = "Air-Gapped (0 bytes cloud egress)" if settings.air_gapped else f"Cloud-enabled ({settings.llm_provider.value})"
    console.print(f"commit-guardian v{CLI_VERSION} · {mode}")


# --- Subscription & Cryptographic License Subcommands ---

license_app = typer.Typer(
    name="license",
    help="Generate Ed25519 keypairs, issue, verify, and revoke signed Commit Guardian license keys.",
    no_args_is_help=True,
)
app.add_typer(license_app, name="license")


@license_app.command("keygen")
def license_keygen(
    json_out: bool = typer.Option(False, "--json", help="Print keypair as JSON"),
) -> None:
    """Generate a new Ed25519 signing keypair for Render/Cloud and Air-Gapped Docker."""
    priv_b64, pub_b64 = generate_ed25519_keypair()
    if json_out:
        print(json.dumps({"CG_LICENSE_PRIVATE_KEY": priv_b64, "CG_LICENSE_PUBLIC_KEY": pub_b64}, indent=2))
        return
    console.print(
        Panel(
            f"[bold red]Keep SECRET (issuer machine / admin only):[/]\n"
            f"  CG_LICENSE_PRIVATE_KEY={priv_b64}\n\n"
            f"[bold green]Safe to deploy (Render / Air-Gap Docker verifier):[/]\n"
            f"  CG_LICENSE_PUBLIC_KEY={pub_b64}",
            title="Ed25519 License Keypair Generated",
            border_style="cyan",
        )
    )


@license_app.command("issue")
def license_issue(
    tier: str = typer.Option(..., "--tier", "-t", help="Subscription tier: pro, team, or enterprise"),
    org: str = typer.Option(..., "--org", "--holder", "-o", help="Customer / organization name"),
    days: int = typer.Option(30, "--days", "-d", help="Validity duration in days (default: 30)"),
    seats: Optional[int] = typer.Option(None, "--seats", "-s", help="Optional custom seat count"),
    json_out: bool = typer.Option(False, "--json", help="Print key and claims as JSON"),
) -> None:
    """Issue a cryptographically signed CG-PRO / CG-TEAM / CG-ENT license key."""
    try:
        key, claims = issue_license_key(tier=tier, holder=org, days=days, seats=seats)
    except Exception as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        raise typer.Exit(code=1)

    if json_out:
        print(json.dumps({"license_key": key, "claims": claims}, indent=2, ensure_ascii=False))
        return

    verified = verify_license_key(key)
    console.print(
        Panel(
            f"[bold green]{key}[/]\n\n"
            f"Tier:    [bold cyan]{claims['tier'].upper()}[/]\n"
            f"Holder:  {claims['holder']}\n"
            f"Seats:   {claims['seats']}\n"
            f"Expires: {verified.expires_iso} (UTC)\n"
            f"JTI:     {claims['jti']} ({claims['alg']})",
            title="Commit Guardian Signed License Key",
            border_style="green",
        )
    )


@license_app.command("verify")
def license_verify(
    license_key: str = typer.Argument(..., help="License key string (CG-PRO-... / CG-TEAM-... / CG-ENT-...)"),
    json_out: bool = typer.Option(False, "--json", help="Print verification result as JSON"),
) -> None:
    """Verify a Commit Guardian license key offline."""
    result = verify_license_key(license_key)
    if json_out:
        print(json.dumps(result.to_public_dict(), indent=2, ensure_ascii=False))
        raise typer.Exit(code=0 if result.valid else 1)

    if not result.valid:
        console.print(f"[bold red]✖ INVALID LICENSE:[/] {result.error}")
        raise typer.Exit(code=1)

    console.print(
        Panel(
            f"[bold green]✔ VALID LICENSE[/]\n"
            f"Tier:    [bold cyan]{result.tier.value.upper()}[/]\n"
            f"Holder:  {result.holder}\n"
            f"Seats:   {result.seats}\n"
            f"Expires: {result.expires_iso} (UTC)\n"
            f"JTI:     {result.jti} ({result.algorithm})",
            title="License Verification",
            border_style="green",
        )
    )


@license_app.command("revoke")
def license_revoke(
    target: str = typer.Argument(..., help="License key string or JTI to revoke locally"),
    reason: str = typer.Option("", "--reason", "-r", help="Revocation reason"),
) -> None:
    """Revoke a license key by JTI or full key string in the local SQLite database."""
    try:
        jti = get_subscription_store().revoke_license(target, reason=reason)
    except ValueError as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        raise typer.Exit(code=1)
    console.print(f"✅ Revoked license JTI [bold yellow]{jti}[/]")


@license_app.command("status")
def license_status() -> None:
    """Show the currently active subscription tier and quotas on this host."""
    store = get_subscription_store()
    access = store.resolve_access()
    payload = store.get_status_payload(access)
    spec = payload["plan"]
    usage = payload["usage"]
    scans_str = "Unlimited" if usage["scans_limit"] < 0 else f"{usage['scans_used']}/{usage['scans_limit']}"
    chat_str = "Unlimited" if usage["chat_limit"] < 0 else f"{usage['chat_used']}/{usage['chat_limit']}"
    console.print(
        Panel(
            f"Active Tier: [bold cyan]{spec['name'].upper()}[/] ({spec['price_display']})\n"
            f"Source:      {payload['source']}\n"
            f"Scans today: {scans_str}\n"
            f"Chat today:  {chat_str}\n"
            f"Auto-Fix PR: {'✔' if spec['auto_fix_pr'] else '✖ (Pro+)'}\n"
            f"PDF Export:  {'✔' if spec['pdf_export'] else '✖ (Pro+)'}\n"
            f"Compliance:  {', '.join(p.upper() for p in spec['compliance_packs'])}",
            title="Commit Guardian Subscription Status",
            border_style="cyan",
        )
    )


if __name__ == "__main__":
    app()
