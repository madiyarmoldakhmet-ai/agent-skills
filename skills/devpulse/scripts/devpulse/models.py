from dataclasses import dataclass
from datetime import date


@dataclass(frozen=True)
class CommitRecord:
    """Represents a single parsed commit from git log."""

    repo: str
    sha: str
    author_email: str
    commit_date: date
    subject: str


@dataclass(frozen=True)
class RepoHealth:
    """Health and GitHub-attribution status for a local repository."""

    name: str
    path: str
    branch: str
    user_name: str
    user_email: str
    commit_count: int
    dirty_files: int
    unpushed_commits: int | None
    has_remote: bool
    email_matches: bool | None
    last_commit_iso: str | None
