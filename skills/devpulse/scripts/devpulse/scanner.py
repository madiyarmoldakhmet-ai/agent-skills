from datetime import date, datetime, timedelta
from pathlib import Path
import subprocess

from devpulse.models import CommitRecord, RepoHealth

IGNORED_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache"}


def _run_git(repo_path: Path, args: list[str]) -> tuple[int, str]:
    """Run a git subcommand inside repo_path and return (returncode, stdout)."""
    proc = subprocess.run(
        ["git", "-C", str(repo_path), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode, proc.stdout.strip()


def discover_repos(root: Path, max_depth: int = 3) -> list[Path]:
    """Discover git repository roots under root up to max_depth."""
    root = root.resolve()
    if (root / ".git").exists():
        return [root]

    repos: list[Path] = []
    if not root.is_dir():
        return repos

    def _walk(current: Path, depth: int) -> None:
        if depth > max_depth:
            return
        if (current / ".git").exists():
            repos.append(current)
            return
        for child in sorted(current.iterdir()):
            if child.is_dir() and child.name not in IGNORED_DIRS and not child.name.startswith("."):
                _walk(child, depth + 1)

    _walk(root, 0)
    return repos


def _current_branch(repo_path: Path) -> str:
    rc, branch = _run_git(repo_path, ["symbolic-ref", "--short", "HEAD"])
    if rc == 0 and branch:
        return branch
    rc, fallback = _run_git(repo_path, ["rev-parse", "--abbrev-ref", "HEAD"])
    return fallback if rc == 0 and fallback else "HEAD"


def inspect_repo(repo_path: Path, expected_email: str | None = None) -> RepoHealth:
    """Inspect health, author attribution, and sync status of a git repository."""
    repo_path = repo_path.resolve()
    branch = _current_branch(repo_path)

    _, user_name = _run_git(repo_path, ["config", "user.name"])
    _, user_email = _run_git(repo_path, ["config", "user.email"])

    rc_status, status_out = _run_git(repo_path, ["status", "--porcelain"])
    dirty_files = len([line for line in status_out.splitlines() if line.strip()]) if rc_status == 0 and status_out else 0

    rc_remotes, remotes_out = _run_git(repo_path, ["remote"])
    has_remote = rc_remotes == 0 and bool(remotes_out)

    rc_count, count_out = _run_git(repo_path, ["rev-list", "--count", "HEAD"])
    commit_count = int(count_out) if rc_count == 0 and count_out.isdigit() else 0

    last_commit_iso: str | None = None
    if commit_count > 0:
        rc_date, date_out = _run_git(repo_path, ["log", "-1", "--format=%cI"])
        if rc_date == 0 and date_out:
            last_commit_iso = date_out

    unpushed: int | None = None
    if commit_count > 0:
        rc_ahead, ahead_out = _run_git(repo_path, ["rev-list", "--count", "@{u}..HEAD"])
        if rc_ahead == 0 and ahead_out.isdigit():
            unpushed = int(ahead_out)

    email_matches: bool | None = None
    if expected_email is not None:
        email_matches = user_email.lower() == expected_email.strip().lower()

    return RepoHealth(
        name=repo_path.name,
        path=str(repo_path),
        branch=branch,
        user_name=user_name,
        user_email=user_email,
        commit_count=commit_count,
        dirty_files=dirty_files,
        unpushed_commits=unpushed,
        has_remote=has_remote,
        email_matches=email_matches,
        last_commit_iso=last_commit_iso,
    )


def collect_commits(
    repo_paths: list[Path],
    days: int = 30,
    author_email: str | None = None,
) -> list[CommitRecord]:
    """Collect commit records across repo_paths within the last N days."""
    since_date = (date.today() - timedelta(days=max(days - 1, 0))).isoformat()
    target_email = author_email.strip().lower() if author_email else None
    records: list[CommitRecord] = []

    for repo_path in repo_paths:
        rc, out = _run_git(
            repo_path,
            ["log", f"--since={since_date} 00:00:00", "--format=%H%x1f%ae%x1f%cs%x1f%s"],
        )
        if rc != 0 or not out:
            continue
        for line in out.splitlines():
            parts = line.split("\x1f", 3)
            if len(parts) != 4:
                continue
            sha, email, day_str, subject = parts
            if target_email and email.strip().lower() != target_email:
                continue
            records.append(
                CommitRecord(
                    repo=repo_path.name,
                    sha=sha[:7],
                    author_email=email,
                    commit_date=datetime.strptime(day_str, "%Y-%m-%d").date(),
                    subject=subject,
                )
            )
    return records
