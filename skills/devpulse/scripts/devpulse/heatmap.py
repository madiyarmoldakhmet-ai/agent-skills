from datetime import date, timedelta

from devpulse.models import CommitRecord

LEVEL_CHARS = ("░", "▒", "▓", "█")
ANSI_GREEN = ("\033[90m", "\033[32m", "\033[92m", "\033[1;92m")
ANSI_RESET = "\033[0m"


def aggregate_daily_counts(
    commits: list[CommitRecord],
    days: int = 14,
    today: date | None = None,
) -> dict[date, int]:
    """Build an ordered day -> commit_count mapping covering the last N days."""
    anchor = today or date.today()
    span = max(days, 1)
    start = anchor - timedelta(days=span - 1)
    counts: dict[date, int] = {start + timedelta(days=offset): 0 for offset in range(span)}

    for record in commits:
        if record.commit_date in counts:
            counts[record.commit_date] += 1
    return counts


def compute_streaks(
    daily_counts: dict[date, int],
    today: date | None = None,
) -> tuple[int, int]:
    """Return (current_streak_days, longest_streak_days) from daily_counts."""
    if not daily_counts:
        return 0, 0

    ordered_days = sorted(daily_counts)
    longest = 0
    running = 0
    for day in ordered_days:
        if daily_counts[day] > 0:
            running += 1
            longest = max(longest, running)
        else:
            running = 0

    anchor = today or ordered_days[-1]
    current = 0
    cursor = anchor
    if daily_counts.get(cursor, 0) == 0 and daily_counts.get(cursor - timedelta(days=1), 0) > 0:
        cursor = cursor - timedelta(days=1)

    while daily_counts.get(cursor, 0) > 0:
        current += 1
        cursor -= timedelta(days=1)

    return current, longest


def _bucket(count: int, max_count: int) -> int:
    if count <= 0:
        return 0
    if max_count <= 3:
        return min(count, 3)
    ratio = count / max_count
    if ratio < 0.34:
        return 1
    if ratio < 0.67:
        return 2
    return 3


def render_heatmap(
    daily_counts: dict[date, int],
    use_color: bool = True,
    today: date | None = None,
) -> str:
    """Render a terminal contribution bar and streak summary."""
    if not daily_counts:
        return "No activity data available."

    ordered = sorted(daily_counts.items())
    max_count = max(count for _, count in ordered)
    total = sum(count for _, count in ordered)
    current_streak, longest_streak = compute_streaks(daily_counts, today=today)

    tiles: list[str] = []
    for _, count in ordered:
        lvl = _bucket(count, max_count)
        ch = LEVEL_CHARS[lvl]
        tiles.append(f"{ANSI_GREEN[lvl]}{ch}{ANSI_RESET}" if use_color else ch)

    peak_day, peak_val = max(ordered, key=lambda item: (item[1], item[0]))
    lines = [
        f"Activity ({ordered[0][0].isoformat()} .. {ordered[-1][0].isoformat()})",
        f"Grid: {' '.join(tiles)}",
        f"Total commits: {total} | Active days: {sum(1 for _, c in ordered if c > 0)}/{len(ordered)}",
        f"Streak: current {current_streak}d | longest {longest_streak}d | Peak: {peak_day.isoformat()} ({peak_val})",
    ]
    return "\n".join(lines)
