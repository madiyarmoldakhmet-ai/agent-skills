from datetime import date
import json

from devpulse.models import RepoHealth


def format_health_table(repos: list[RepoHealth]) -> str:
    """Render a concise terminal summary table of inspected repositories."""
    if not repos:
        return "No Git repositories found."

    headers = ("Repo", "Branch", "Commits", "Dirty", "Remote", "Email", "Attribution")
    rows: list[tuple[str, str, str, str, str, str, str]] = []
    for repo in repos:
        remote_str = "yes" if repo.has_remote else "local-only"
        if repo.unpushed_commits is not None and repo.unpushed_commits > 0:
            remote_str = f"ahead +{repo.unpushed_commits}"
        if repo.email_matches is None:
            attr = "-"
        elif repo.email_matches:
            attr = "OK"
        else:
            attr = "MISMATCH"
        rows.append(
            (
                repo.name,
                repo.branch,
                str(repo.commit_count),
                str(repo.dirty_files),
                remote_str,
                repo.user_email or "(unset)",
                attr,
            )
        )

    widths = [max(len(h), *(len(row[i]) for row in rows)) for i, h in enumerate(headers)]

    def _fmt(cols: tuple[str, ...]) -> str:
        return " | ".join(col.ljust(widths[i]) for i, col in enumerate(cols))

    divider = "-+-".join("-" * w for w in widths)
    return "\n".join([_fmt(headers), divider, *(_fmt(r) for r in rows)])


def export_markdown(
    repos: list[RepoHealth],
    daily_counts: dict[date, int],
    streaks: tuple[int, int],
) -> str:
    """Export repository health and activity metrics as Markdown."""
    current_streak, longest_streak = streaks
    total_commits = sum(daily_counts.values())
    lines = [
        "# DevPulse Report",
        "",
        f"- **Repositories scanned:** {len(repos)}",
        f"- **Commits in window:** {total_commits}",
        f"- **Current streak:** {current_streak} day(s)",
        f"- **Longest streak:** {longest_streak} day(s)",
        "",
        "| Repository | Branch | Commits | Dirty | Email |",
        "| :--- | :--- | ---: | ---: | :--- |",
    ]
    for repo in repos:
        email = repo.user_email or "(unset)"
        lines.append(
            f"| {repo.name} | `{repo.branch}` | {repo.commit_count} | {repo.dirty_files} | `{email}` |"
        )
    return "\n".join(lines)


def export_json(
    repos: list[RepoHealth],
    daily_counts: dict[date, int],
    streaks: tuple[int, int],
) -> str:
    """Export repository health and daily counts as formatted JSON."""
    payload = {
        "repositories": [
            {
                "name": repo.name,
                "path": repo.path,
                "branch": repo.branch,
                "user_name": repo.user_name,
                "user_email": repo.user_email,
                "commit_count": repo.commit_count,
                "dirty_files": repo.dirty_files,
                "unpushed_commits": repo.unpushed_commits,
                "has_remote": repo.has_remote,
                "email_matches": repo.email_matches,
                "last_commit_iso": repo.last_commit_iso,
            }
            for repo in repos
        ],
        "daily_counts": {day.isoformat(): count for day, count in sorted(daily_counts.items())},
        "streaks": {"current_days": streaks[0], "longest_days": streaks[1]},
    }
    return json.dumps(payload, indent=2)
