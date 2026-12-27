---
name: commit-guardian
description: Local-first AI AppSec scanner, Git Time Machine secret hunter, compliance auditor (GDPR, PCI-DSS, SOC 2), and Proof-Carrying Self-Heal engine with native MCP server support. Runs 14 deterministic security engines across Python, JS/TS/Next.js, and Flutter/Dart in under 1 second with 0 bytes sent to external clouds by default. Use when the user wants a deep security audit of a codebase, to find deleted secrets in git history, check GDPR/PCI-DSS/SOC 2 compliance, export SARIF reports, or safely auto-heal vulnerabilities with syntax and SAST verification.
license: MIT
metadata:
  author: madiyarmoldakhmet-ai
  version: "1.2.0"
---

# Commit Guardian — Local-First AI AppSec Scanner & Self-Heal Engine

Run **14 deterministic static security engines**, a **Git Time Machine** (finds deleted secrets still recoverable in git history), **compliance checks** (GDPR, PCI-DSS, SOC 2), and **Proof-Carrying Self-Heal** (sandbox patch → syntax verification → SAST re-scan → automatic rollback on regression) — all locally with **zero cloud egress by default**.

## Capabilities

1. **14 Deterministic Security Engines (<1s, $0 LLM cost):**
   - **Python AST & Cross-File Taint:** SQLi, command injection, `eval`/`exec`, `pickle`, inter-procedural source→sink tracking.
   - **JS / TypeScript / Next.js:** Unauthenticated `'use server'` Server Actions, `NEXT_PUBLIC_` secret leaks, Prototype Pollution (`CWE-1321`), DOM XSS, SSRF, unverified `jwt.decode`.
   - **Flutter / Dart / Mobile & Firestore:** `badCertificateCallback => true` SSL bypasses, open `firestore.rules`, cleartext HTTP, insecure manifests.
   - **Backdoor & Supply-Chain Detector:** Reverse shells, covert auth bypasses, malicious `package.json` install hooks, invisible Unicode Trojan Source (`CVE-2021-42574`).
   - **Business Logic Auditor:** IDOR (`CWE-639`), missing RBAC (`CWE-862`), Mass Assignment (`CWE-915`), TOCTOU race conditions (`CWE-362`).
   - **Entropy-Checked Secret Scanner + Git Time Machine:** Finds live and deleted secrets across `git log -p`.
   - **SCA Dependency Scanner:** Checks `package.json`, `requirements.txt`, and `pyproject.toml` against known vulnerabilities.
2. **Proof-Carrying Self-Heal:** Generates AST-level patches in an isolated sandbox, verifies syntax and SAST re-scan cleanliness, and rolls back automatically if any regression occurs.
3. **Compliance & SARIF Reporting:** Maps findings to `gdpr`, `pci-dss`, `soc2`, or `kz-coap`, and exports GitHub Code Scanning SARIF 2.1.0 JSON.
4. **Native MCP Server:** Exposes 6 JSON-RPC 2.0 stdio tools (`scan_repository`, `scan_git_history`, `heal_and_verify`, `audit_architecture`, `check_compliance`, `export_sarif_report`).

## Workflow

### Step 1: Run Full Local Security Scan
Invoke the bundled `aegis` CLI directly (requires Python 3.11+):
```bash
PYTHONPATH="<skill_dir>/scripts" python3 -m aegis.cli scan <target_repo_path>
```
Or with compliance mapping and severity threshold:
```bash
PYTHONPATH="<skill_dir>/scripts" python3 -m aegis.cli scan <target_repo_path> --compliance gdpr --fail-on high
```
(If optional dependencies are needed, install from `<skill_dir>/scripts/pyproject.toml` into a virtual environment: `pip install -e "<skill_dir>/scripts"`.)

### Step 2: Present Findings & Security Score
Summarize the results clearly for the user:
- Overall **Security Score (0–100 / A+..F)**
- Critical and High findings grouped by file, line number, CWE, and engine
- Any **Ghost Secrets** discovered in Git history (recommend immediate credential rotation + `git filter-repo` cleanup)

### Step 3: Proof-Carrying Self-Heal (Dry-Run First!)
Always preview verified patches first before writing to the user's repo:
```bash
PYTHONPATH="<skill_dir>/scripts" python3 -m aegis.cli heal <target_repo_path>
```
Only after the user reviews and approves the diffs, apply verified patches:
```bash
PYTHONPATH="<skill_dir>/scripts" python3 -m aegis.cli heal <target_repo_path> --apply
```

### Step 4: Optional CI/CD & MCP Integration
- **Ask the user for explicit confirmation first** before modifying `.git/hooks/pre-commit` (any existing `pre-commit` hook is automatically backed up to `.git/hooks/pre-commit.backup.<timestamp>` before writing):
  ```bash
  PYTHONPATH="<skill_dir>/scripts" python3 -m aegis.cli init <target_repo_path> --compliance gdpr --hook --github-action
  ```
- To expose Commit Guardian as a persistent MCP server for Claude Code / Cursor / Codex:
  ```bash
  PYTHONPATH="<skill_dir>/scripts" python3 -m aegis.cli mcp
  ```

## Network & Privacy Disclosure

- **Offline / Air-Gapped by Default:** Standard scans (`scan`, `heal`, `mcp`) run 100% locally with **zero external network calls** and use the bundled offline CVE advisory database. All compliance packs (`gdpr`, `pci-dss`, `soc2`, `kz-coap`) and PDF/SARIF exports are unlocked locally with no external license keys required.
- **Opt-In Online SCA (`CG_ENABLE_ONLINE_SCA=true`):** Only when the user explicitly sets `CG_ENABLE_ONLINE_SCA=true` does `sca_scanner.py` send dependency package names and versions to `https://api.osv.dev/v1/querybatch` or invoke `npm audit --json --package-lock-only` for live CVE lookups. Never enable this flag without the user's explicit request.

## Safety & Privacy Rules

- **Air-gapped by default:** Do not enable `--ai` (cloud LLM) or `CG_ENABLE_ONLINE_SCA=true` unless the user explicitly asks.
- **Dry-run before apply:** Always run `heal` without `--apply` first and get user approval before modifying files.
- **Confirm before installing Git hooks:** Always get the user's agreement before running `init --hook`; verify the existing hook backup is preserved.
- **Authorized repositories only:** Only scan repositories the user owns or has explicit permission to audit.

## References

- For reproducible benchmark comparisons vs. Bandit/Semgrep (19/19 recall in 0.29s, 0 FP) and Self-Heal results, read `references/benchmarks-and-examples.md`.
