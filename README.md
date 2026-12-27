# Madiyar's AI Agent Skills (`SKILL.md` Collection)

A curated collection of production-ready **AI Agent Skills** for **Claude Code, Cursor, Codex CLI, Gemini CLI, and Antigravity** — built on the open [agentskills.io](https://agentskills.io) standard.

[![Agensi Storefront](https://img.shields.io/badge/Agensi.io-5.0%E2%98%85%20Creator-10b981?style=for-the-badge)](https://www.agensi.io/creators/madiyar-moldakhmet)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=for-the-badge)](LICENSE)

## Install in 1 Command

```bash
npx skills add madiyarmoldakhmet-ai/agent-skills
```

Or install any individual skill:
```bash
npx skills add madiyarmoldakhmet-ai/agent-skills --skill commit-guardian
npx skills add madiyarmoldakhmet-ai/agent-skills --skill whatsapp-ai-assistant
npx skills add madiyarmoldakhmet-ai/agent-skills --skill net-sentinel
npx skills add madiyarmoldakhmet-ai/agent-skills --skill devpulse
```

## Included Skills

| Skill | Category | Highlights | Agensi.io |
|---|---|---|---|
| **[commit-guardian](skills/commit-guardian/SKILL.md)** | Security / AppSec | 14 deterministic AppSec engines (<1s, 0 cloud egress), Git Time Machine deleted-secret hunter, GDPR/PCI-DSS/SOC 2 compliance, Proof-Carrying Self-Heal, native MCP server | [View on Agensi](https://www.agensi.io/skills/commit-guardian-local-first-ai-appsec-scanner-self-heal) |
| **[whatsapp-ai-assistant](skills/whatsapp-ai-assistant/SKILL.md)** | Automation / Productivity | Privacy-first multi-language WhatsApp AI assistant with formal/casual/group personas, commitment safety guardrails, daily Action-Item digest CLI, Ollama/OpenAI + ElevenLabs/Perplexity | [View on Agensi (5.0★)](https://www.agensi.io/skills/whatsapp-ai-assistant-multi-tier-replies-daily-digest) |
| **[net-sentinel](skills/net-sentinel/SKILL.md)** | Security / DevOps | Zero-dependency Python HTTP security header auditor (0–100 score + copy-paste fixes), authorized TCP port scanner, password/token entropy analyzer | [View on Agensi](https://www.agensi.io/skills/net-sentinel-zero-dep-security-header-port-auditor) |
| **[devpulse](skills/devpulse/SKILL.md)** | Developer Tools / Git | Zero-dependency Git attribution auditor (catches wrong `user.email`, unmerged branches, unpushed commits) + terminal contribution heatmap & Markdown/JSON export | [View on Agensi](https://www.agensi.io/skills/devpulse-git-attribution-auditor-activity-heatmap) |

## Structure

Each skill includes:
- `SKILL.md` — YAML frontmatter + step-by-step agent instructions & safety guardrails
- `scripts/` — Real, verified, runnable Python/Node.js engines
- `references/` — Benchmarks, remediation configs, and persona guides
- `evals/evals.json` — Automated evaluation prompts & assertions

## License

MIT — built by [Madiyar Moldakhmet](https://github.com/madiyarmoldakhmet-ai).
