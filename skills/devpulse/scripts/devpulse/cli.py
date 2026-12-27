import argparse
from pathlib import Path
import sys

from devpulse.heatmap import aggregate_daily_counts, compute_streaks, render_heatmap
from devpulse.reporter import export_json, export_markdown, format_health_table
from devpulse.scanner import collect_commits, discover_repos, inspect_repo


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="devpulse",
        description="Inspect local Git repositories, verify GitHub commit attribution, and view activity heatmaps.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan repositories and show health status.")
    scan_p.add_argument("path", nargs="?", default=".", help="Workspace or repo directory.")
    scan_p.add_argument("--expected-email", default=None, help="Verify author email matches this GitHub email.")

    heat_p = sub.add_parser("heatmap", help="Render daily commit heatmap and streak stats.")
    heat_p.add_argument("path", nargs="?", default=".", help="Workspace or repo directory.")
    heat_p.add_argument("--days", type=int, default=14, help="Number of trailing days to display.")
    heat_p.add_argument("--author", default=None, help="Filter commits by author email.")
    heat_p.add_argument("--no-color", action="store_true", help="Disable ANSI color codes.")

    check_p = sub.add_parser("check", help="Exit non-zero if any repo has mismatched email or non-main branch.")
    check_p.add_argument("path", nargs="?", default=".", help="Workspace or repo directory.")
    check_p.add_argument("--expected-email", required=True, help="Expected GitHub author email.")

    exp_p = sub.add_parser("export", help="Export scan and activity report as Markdown or JSON.")
    exp_p.add_argument("path", nargs="?", default=".", help="Workspace or repo directory.")
    exp_p.add_argument("--days", type=int, default=14, help="Number of trailing days.")
    exp_p.add_argument("--format", choices=("md", "json"), default="md", help="Output format.")
    exp_p.add_argument("--expected-email", default=None, help="Verify author email.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    target = Path(args.path)
    repo_paths = discover_repos(target)

    if args.command == "scan":
        health = [inspect_repo(p, expected_email=args.expected_email) for p in repo_paths]
        print(format_health_table(health))
        return 0

    if args.command == "heatmap":
        commits = collect_commits(repo_paths, days=args.days, author_email=args.author)
        daily = aggregate_daily_counts(commits, days=args.days)
        use_color = (not args.no_color) and sys.stdout.isatty()
        print(render_heatmap(daily, use_color=use_color))
        return 0

    if args.command == "check":
        health = [inspect_repo(p, expected_email=args.expected_email) for p in repo_paths]
        print(format_health_table(health))
        issues = [
            r for r in health
            if (r.email_matches is False) or (r.branch not in {"main", "master"})
        ]
        if issues:
            print(f"\nFound {len(issues)} repository attribution/branch issue(s).", file=sys.stderr)
            return 1
        return 0

    if args.command == "export":
        health = [inspect_repo(p, expected_email=args.expected_email) for p in repo_paths]
        commits = collect_commits(repo_paths, days=args.days, author_email=args.expected_email)
        daily = aggregate_daily_counts(commits, days=args.days)
        streaks = compute_streaks(daily)
        if args.format == "json":
            print(export_json(health, daily, streaks))
        else:
            print(export_markdown(health, daily, streaks))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
