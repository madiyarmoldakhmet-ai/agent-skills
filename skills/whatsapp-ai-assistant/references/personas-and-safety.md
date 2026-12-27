# Personas & Safety Customization Guide

## 1. Contact-Tier Routing

`bot.js` assigns every incoming message to one of three tiers:

1. **`group`** — Matches any group name containing a string in `routing.allowedGroups`. All other WhatsApp groups are silently ignored to prevent spam.
2. **`formal`** — Matches any contact name, pushname, or phone fragment in `routing.formalContacts`. Ideal for family, managers, teachers, or paying clients.
3. **`casual`** — Default tier for direct messages not in `formalContacts` or `ignoredContacts`.

Contacts listed in `routing.ignoredContacts` are never processed or logged.

## 2. Example Persona Presets

### Freelancer / Small Business Support
```json
{
  "formal": "You are a polite, professional client coordinator. Answer questions about availability and pricing ranges briefly, and never lock in a delivery date without owner confirmation.",
  "casual": "Be friendly, helpful, and direct. Keep answers under 2 sentences.",
  "group": "Only answer direct questions about the project. Keep replies factual and brief."
}
```

### Personal Digital Twin (Study / Work Focus Mode)
```json
{
  "formal": "Reply politely and respectfully to family, teachers, and elders. No slang. Always defer scheduling requests.",
  "casual": "Reply naturally and briefly like a close friend. Give clear, accurate answers to coding, math, or tech questions.",
  "group": "Reply as a regular group member: short, helpful, and on-topic."
}
```

## 3. Recommended Safety Checklist

- Start with `"replyMode": "draft-only"` for 24 hours and review `daily_summary.json` with `node digest.js`.
- Keep `"blockCommitments": true` so the bot never promises attendance, money, or deadlines.
- Add sensitive contacts (banks, legal, HR, medical) to `routing.ignoredContacts`.
