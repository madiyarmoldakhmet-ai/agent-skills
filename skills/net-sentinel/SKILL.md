---
name: net-sentinel
description: Zero-dependency Python security and network diagnostic toolkit. Audits HTTP security headers (HSTS, CSP, X-Frame-Options, Referrer-Policy, Permissions-Policy) with a 0-100 score, probes authorized hosts for open TCP ports, and evaluates password/secret entropy. Use when the user asks to audit a website's security headers, check open ports on their server/localhost, or measure password/token entropy.
license: MIT
metadata:
  author: madiyarmoldakhmet-ai
  version: "1.1.0"
---

# Net Sentinel — Zero-Dependency Security & Network Auditor

Run fast, zero-dependency Python security diagnostics with structured `--json` output directly from your terminal or coding agent.

## Capabilities

1. **HTTP Security Header Auditor (`headers`)** — Evaluates `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy`, returning a 0–100 security score and actionable remediation advice.
2. **Concurrent TCP Port Scanner (`scan`)** — Fast multi-threaded port probing with flexible port range syntax (e.g., `22,80,443,8000-8010`) and service hints. **Only run against localhost or hosts the user explicitly owns/is authorized to test.**
3. **Password & Secret Entropy Analyzer (`entropy`)** — Computes character pool size, combinatorial entropy in bits, and strength rating to verify API tokens, passphrases, or generated passwords.

## Workflow

All commands use Python 3's standard library only — **zero external `pip` dependencies required**. Run from the skill's `scripts/` directory (or set `PYTHONPATH=<skill_dir>/scripts`):

### 1. Audit HTTP Security Headers
```bash
PYTHONPATH="<skill_dir>/scripts" python3 -m net_sentinel.cli headers https://example.com --json
```
- Parse the JSON output, report the 0–100 score, list missing or misconfigured headers, and provide exact Nginx / Next.js / Express header snippets to bring the score to 100.

### 2. Scan Authorized Ports (Localhost / Owned Infrastructure)
```bash
PYTHONPATH="<skill_dir>/scripts" python3 -m net_sentinel.cli scan 127.0.0.1 --ports 22,80,443,3000,5432,8000-8010 --json
```
- Confirm the user owns or has authorization for the target host before scanning non-localhost targets.
- Highlight unexpected open ports (e.g., exposed databases or dev servers) and suggest firewall/bind-address hardening.

### 3. Check Password or Token Entropy
```bash
PYTHONPATH="<skill_dir>/scripts" python3 -m net_sentinel.cli entropy "<candidate-string>" --json
```
- Recommend >= 80 bits for human passphrases and >= 128 bits for API secrets. Never log real production secrets to committed files.

## Safety & Authorization Rules

- **Authorized targets only:** Never run `scan` against third-party systems without explicit authorization.
- **No external telemetry:** All checks run locally using Python's standard library.

## References

- For copy-paste Next.js, Nginx, Express, and Vercel header remediation snippets to achieve a 100/100 score, read `references/remediation-headers.md`.
