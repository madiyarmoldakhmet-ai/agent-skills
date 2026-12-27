---
name: whatsapp-ai-assistant
description: Set up, configure, and run a multi-language WhatsApp AI assistant with contact-tier personas, safety guardrails, action-item detection, and a daily digest reply CLI. Supports local LLMs (Ollama) or OpenAI-compatible APIs, plus optional voice transcription and web search via Agensi tools. Use when the user wants to automate WhatsApp replies, build a personal or business WhatsApp chatbot, triage incoming WhatsApp messages, or generate a daily WhatsApp digest.
license: MIT
metadata:
  author: madiyarmoldakhmet-ai
  version: "1.0.0"
---

# WhatsApp AI Assistant

Build, configure, and operate a privacy-first WhatsApp AI assistant directly from your workspace. The assistant routes incoming chats by contact tier (formal/VIP, casual, or allowed groups), matches the sender's language automatically, protects the user from accidental commitments (meetings, calls, payments), and logs everything into a structured daily digest with an interactive reply CLI.

## Capabilities

- **Contact-Tier Persona Routing:** Different tone and rules for VIP/formal contacts (family, clients, managers), casual contacts, and whitelisted group chats.
- **Multi-Language Auto-Matching:** Replies strictly in the language used by the sender without switching languages.
- **Commitment Safety Guardrails:** Never agrees to meetings, calls, travel, or financial commitments automatically; gives a neutral deferral and flags the chat as an **Action Item**.
- **Flexible LLM Backend:** Runs 100% locally with **Ollama** (default) or connects to any **OpenAI-compatible API** (OpenAI, Groq, OpenRouter, etc.) via environment variables.
- **Daily Digest & Reply CLI:** Reviews all incoming messages from `daily_summary.json`, highlights urgent action items, and lets the user send manual follow-up replies by chat number.
- **Optional Agensi Tool Workflows:** Pair with Agensi-hosted tools like **ElevenLabs Speech-to-Text / Voices** (for voice notes) and **Perplexity Web Search** (for live factual answers) without managing extra API keys.

## Workflow

Follow these steps when the user invokes this skill:

### Step 1: Gather User Configuration
Ask the user (or inspect their project if already configured) for:
1. **Target directory** where the assistant should be installed (default: `./whatsapp-ai-assistant`).
2. **Owner name & persona style** (e.g., personal assistant, customer support, or first-person digital twin with transparent or custom tone).
3. **LLM backend:**
   - `ollama` (local, free, private — default model `qwen2.5:14b` or `llama3.1:8b`)
   - `openai-compatible` (requires `LLM_API_KEY` and optional `LLM_BASE_URL` / `LLM_MODEL` in `.env`)
4. **Contact tiers:**
   - `formalContacts`: names or phone fragments that should always receive polite, formal replies
   - `allowedGroups`: group names the bot is permitted to reply in (all other groups are ignored by default)
   - `ignoredContacts`: contacts the bot should never auto-reply to
5. **Reply mode:**
   - `auto` (sends replies automatically) or `draft-only` (logs incoming messages and suggested replies into `daily_summary.json` without sending anything — recommended for initial testing).

### Step 2: Scaffold the Project
Copy the bundled files from this skill into the target directory:
- `assets/package.json` → `<target>/package.json`
- `assets/config.example.json` → `<target>/config.json` (customized with the user's choices from Step 1)
- `scripts/bot.js` → `<target>/bot.js`
- `scripts/digest.js` → `<target>/digest.js`

Create a `.env.example` (never hardcode secrets in `config.json` or source files):
```env
# Optional: only needed if provider is "openai-compatible"
LLM_API_KEY=
LLM_BASE_URL=https://api.openai.com/v1
LLM_MODEL=gpt-4o-mini

# Optional: override Ollama URL or Chrome executable path
OLLAMA_URL=http://localhost:11434/api/chat
CHROME_PATH=
```

### Step 3: Install Dependencies & Verify Environment
1. Run `npm install` inside `<target>`.
2. If using `ollama`, verify Ollama is reachable (`curl -s http://localhost:11434/api/tags`) and confirm the configured model is pulled.
3. Verify Node.js v18+ is available (required for native `fetch`).

### Step 4: Safe First Run (Draft Mode Recommended)
1. Start the assistant with `node bot.js`.
2. Guide the user to scan the terminal QR code in WhatsApp (**Linked Devices → Link a Device**).
3. Test with 1–2 messages in `draft-only` mode first to verify tone, language matching, and action-item flagging.
4. Once the user approves the reply quality, switch `replyMode` to `"auto"` in `config.json` if desired.

### Step 5: Daily Digest & Manual Follow-Up
When the user wants to review their inbox or respond to flagged action items:
- Run `node digest.js` to display all logged conversations, with Action Items highlighted at the top.
- Use `<chat_number> <reply text>` to send a follow-up directly via WhatsApp, or type `exit` to quit.
- Alternatively, read `<target>/daily_summary.json` directly in the agent to summarize the day's messages and draft replies for the user's approval.

### Step 6: Optional Agensi Tool Enhancements
If the user has Agensi tools enabled in their agent, consult `references/agensi-tools-setup.md` to:
- Transcribe saved WhatsApp voice notes using **ElevenLabs Speech-to-Text** before drafting a response.
- Look up live facts, prices, or schedules using **Perplexity Web Search** when summarizing or replying to complex questions.

## Safety & Privacy Rules

- **Never commit** `.env`, `.wwebjs_auth/`, or `daily_summary.json` to version control. Always generate a `.gitignore` excluding these paths.
- **No silent commitments:** Keep `safetyRules.blockCommitments: true` enabled so the assistant never confirms meetings, calls, or payments without human approval.
- **No hidden network calls:** `bot.js` only communicates with WhatsApp Web (via `whatsapp-web.js`) and the single LLM endpoint explicitly configured by the user.
- **Respect platform policies:** Inform the user that `whatsapp-web.js` uses a linked WhatsApp Web session and should be used responsibly for personal/small-scale workflows without spam or unsolicited bulk messaging.

## References

- For detailed persona templates and safety rule customization, read `references/personas-and-safety.md`.
- For pairing this assistant with Agensi-hosted tools (ElevenLabs, Perplexity), read `references/agensi-tools-setup.md`.
