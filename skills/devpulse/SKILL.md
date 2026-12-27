---
name: devpulse
description: Zero-dependency Python Git activity and commit attribution auditor. Scans local Git repositories to catch misconfigured user.email addresses, unmerged side branches, and unpushed commits that cause missing GitHub contribution squares, and renders terminal activity heatmaps and Markdown/JSON reports. Use when the user asks to audit local Git repos, fix missing GitHub contributions, check unpushed commits, or generate a developer activity heatmap.
license: MIT
metadata:
  author: madiyarmoldakhmet-ai
  version: "1.0.0"
---

# DevPulse — Git Attribution Auditor & Activity Heatmap

Audit all local Git repositories in one command with zero external Python dependencies. Catch why commits aren't showing up on GitHub, spot unpushed work across dozens of repos, and generate terminal heatmaps or Markdown/JSON reports.

## Capabilities

- **Attribution Audit (`scan` / `check`)**: Detects local `git config user.email` mismatches against the user's verified GitHub email, non-default branches, and unpushed commits.
- **CI / Pre-Flight Gate (`check`)**: Exits with code `1` if any repository has wrong email attribution or unmerged branch issues.
- **Activity Heatmap (`heatmap`)**: Renders a terminal contribution heatmap and streak statistics over the last `N` days.
- **Report Export (`export`)**: Exports a clean Markdown (`--format md`) or JSON (`--format json`) summary of all scanned repositories.

## Workflow

All commands use Python 3's standard library only — **zero external `pip` dependencies required**. Set `PYTHONPATH="<skill_dir>/scripts"` when invoking:

### Step 1: Audit All Repositories in a Workspace
Ask the user for the workspace directory (default: `.`) and their verified GitHub email (or detect it from `git config --global user.email`):
```bash
PYTHONPATH="<skill_dir>/scripts" python3 -m devpulse.cli scan <workspace_dir> --expected-email <verified_email>
```

### Step 2: Render Activity Heatmap & Streak Stats
```bash
PYTHONPATH="<skill_dir>/scripts" python3 -m devpulse.cli heatmap <workspace_dir> --days 14
```

### Step 3: Run Strict Attribution Check
```bash
PYTHONPATH="<skill_dir>/scripts" python3 -m devpulse.cli check <workspace_dir> --expected-email <verified_email>
```
If any repo fails:
- Show the exact `git config user.email "<verified_email>"` command for each misconfigured repo.
- List repos with unpushed commits or unmerged branches so the user can review and push safely.

### Step 4: Export Summary Report (Optional)
```bash
PYTHONPATH="<skill_dir>/scripts" python3 -m devpulse.cli export <workspace_dir> --format md
```
Or `--format json` for programmatic processing.

## Safety Rules

- **Read-only by default:** DevPulse never modifies Git history, rewrites commits, or pushes to remotes automatically.
- **Local only:** Inspects local `.git` metadata without sending repository data over the network.
