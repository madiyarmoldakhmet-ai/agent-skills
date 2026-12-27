# Optional Agensi Tool Integrations

When running this skill inside an Agensi-connected AI agent (Claude Code, Cursor, Codex, Gemini CLI), you can combine the local WhatsApp digest workflow with Agensi-hosted tools without setting up separate API keys:

## 1. Voice Note Transcription & Voice Replies (ElevenLabs)
- **Speech-to-Text:** If a contact sends a voice note saved locally, call the Agensi **ElevenLabs Speech-to-Text** tool to transcribe the audio, then draft a context-aware reply in the sender's language.
- **Text-to-Speech:** For contacts who prefer voice replies, generate an audio clip with **ElevenLabs Voices** from the approved draft before sending.

## 2. Live Factual Lookups (Perplexity Web Search)
- When reviewing `daily_summary.json` in your agent, if a contact asked a time-sensitive question (flight status, store hours, local events, tech docs), call **Perplexity Web Search** through Agensi first so your drafted reply is accurate and up to date.

## 3. Daily Triage Prompt Example
Once `daily_summary.json` has entries, ask your agent:
> "Read `daily_summary.json`, group today's WhatsApp messages by priority, look up any factual questions with Perplexity, and show me drafted replies for every Action Item so I can approve them."
