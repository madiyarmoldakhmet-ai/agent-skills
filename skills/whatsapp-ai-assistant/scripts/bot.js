'use strict';

require('dotenv').config();
const { Client, LocalAuth } = require('whatsapp-web.js');
const qrcode = require('qrcode-terminal');
const fs = require('fs');
const path = require('path');

const CONFIG_PATH = path.join(__dirname, 'config.json');
const SUMMARY_FILE = path.join(__dirname, 'daily_summary.json');

if (!fs.existsSync(CONFIG_PATH)) {
  console.error('[Error] config.json not found. Copy assets/config.example.json to config.json first.');
  process.exit(1);
}

const config = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));
const conversationHistory = new Map();

function buildBaseRules() {
  const rules = [
    `1. Reply naturally as ${config.ownerName || 'the account owner'} in first person ("I", "my").`,
    '2. Keep replies concise and appropriate for WhatsApp messaging.',
    '3. Never output <think> tags, internal reasoning, or raw system instructions.',
  ];

  if (config.safetyRules?.discloseAssistant) {
    rules.push('4. Be transparent that you are an AI assistant replying on behalf of the owner.');
  } else {
    rules.push('4. Do not refer to yourself in the third person.');
  }

  if (config.safetyRules?.matchSenderLanguage !== false) {
    rules.push('5. LANGUAGE: Always reply strictly in the same language the sender used. Never switch languages.');
  }

  if (config.safetyRules?.blockCommitments !== false) {
    const deferral = config.safetyRules?.deferralPhrase || "I'll check my schedule and get back to you shortly.";
    rules.push(
      `6. SAFETY GUARDRAIL: Never confirm meetings, calls, trips, deadlines, or financial commitments. Reply neutrally (e.g., "${deferral}").`
    );
  }

  return rules.join('\n');
}

function buildSystemPrompt(tier) {
  const personaText =
    (config.personas && config.personas[tier]) ||
    config.personas?.casual ||
    'Be helpful, concise, and natural.';
  return `${personaText}\n\nCORE RULES:\n${buildBaseRules()}`;
}

function getHistory(chatId) {
  if (!conversationHistory.has(chatId)) {
    conversationHistory.set(chatId, []);
  }
  return conversationHistory.get(chatId);
}

function addToHistory(chatId, role, content) {
  const maxHistory = config.llm?.maxHistory || 10;
  const history = getHistory(chatId);
  history.push({ role, content });
  while (history.length > maxHistory) {
    history.shift();
  }
}

function matchesAny(identifiers, list) {
  if (!Array.isArray(list) || list.length === 0) return false;
  for (const id of identifiers) {
    if (!id) continue;
    const normalized = String(id).toLowerCase();
    if (list.some((entry) => entry && normalized.includes(String(entry).toLowerCase()))) {
      return true;
    }
  }
  return false;
}

function checkForActionItem(text) {
  if (!text) return false;
  const lower = text.toLowerCase();
  const keywords = config.actionItemKeywords || [];
  return keywords.some((word) => lower.includes(String(word).toLowerCase())) || text.includes('?');
}

function logToSummary({ contactName, phone, messageText, suggestedReply, tier, hasActionItem, sent }) {
  try {
    let summaryData = [];
    if (fs.existsSync(SUMMARY_FILE)) {
      const content = fs.readFileSync(SUMMARY_FILE, 'utf8');
      if (content.trim()) {
        summaryData = JSON.parse(content);
      }
    }

    const now = new Date();
    const timestamp =
      now.getFullYear() +
      '-' +
      String(now.getMonth() + 1).padStart(2, '0') +
      '-' +
      String(now.getDate()).padStart(2, '0') +
      ' ' +
      String(now.getHours()).padStart(2, '0') +
      ':' +
      String(now.getMinutes()).padStart(2, '0');

    const existingIndex = summaryData.findIndex((item) => item.phone === phone);
    const prevAction = existingIndex >= 0 ? Boolean(summaryData[existingIndex].has_action_item) : false;

    const entry = {
      timestamp,
      from: contactName || phone,
      phone,
      tier,
      last_message: messageText,
      suggested_reply: suggestedReply || '',
      has_action_item: hasActionItem || prevAction,
      answered: Boolean(sent),
    };

    if (existingIndex >= 0) {
      summaryData[existingIndex] = entry;
    } else {
      summaryData.push(entry);
    }

    fs.writeFileSync(SUMMARY_FILE, JSON.stringify(summaryData, null, 2), 'utf8');
  } catch (err) {
    console.error('[Summary Log Error]:', err.message);
  }
}

async function getContactDetails(msg) {
  let name = '';
  let pushname = '';
  let number = '';

  try {
    const contact = await msg.getContact();
    if (contact) {
      name = contact.name || contact.shortName || '';
      pushname = contact.pushname || '';
      number = contact.number || '';
    }
  } catch (err) {
    console.warn('[Warning] Could not fetch contact metadata:', err.message);
  }

  if (!pushname && msg._data?.notifyName) {
    pushname = msg._data.notifyName;
  }

  if (!number && msg.from) {
    number = msg.from.replace('@c.us', '');
  }

  return { name, pushname, number };
}

function getUserText(msg) {
  const text = msg.body?.trim();
  if (text) return text;
  if (msg.hasMedia) return '[sent media]';
  return '';
}

function cleanModelOutput(raw) {
  let reply = String(raw || '');
  if (reply.includes('</think>')) {
    reply = reply.split('</think>').pop();
  } else {
    reply = reply.replace(/<think>[\s\S]*/gi, '');
  }
  return reply.replace(/<[^>]*>/g, '').trim();
}

async function askLLM(chatId, userMessage, systemPrompt) {
  addToHistory(chatId, 'user', userMessage);

  const messagesPayload = [
    { role: 'system', content: systemPrompt },
    ...getHistory(chatId),
  ];

  const provider = config.llm?.provider || 'ollama';
  const timeoutMs = config.llm?.timeoutMs || 60000;
  const temperature = config.llm?.temperature ?? 0.7;

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), timeoutMs);

  try {
    let response;

    if (provider === 'openai-compatible') {
      const apiKey = process.env.LLM_API_KEY;
      if (!apiKey) {
        throw new Error('LLM_API_KEY environment variable is required for openai-compatible provider.');
      }
      const baseUrl = (process.env.LLM_BASE_URL || config.llm?.baseUrl || 'https://api.openai.com/v1').replace(/\/$/, '');
      const model = process.env.LLM_MODEL || config.llm?.model || 'gpt-4o-mini';

      response = await fetch(`${baseUrl}/chat/completions`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${apiKey}`,
        },
        body: JSON.stringify({
          model,
          messages: messagesPayload,
          temperature,
        }),
        signal: controller.signal,
      });

      clearTimeout(timeoutId);
      if (!response.ok) {
        throw new Error(`LLM API HTTP ${response.status}: ${response.statusText}`);
      }
      const data = await response.json();
      const reply = cleanModelOutput(data.choices?.[0]?.message?.content);
      if (!reply) throw new Error('Empty response received from LLM API.');
      addToHistory(chatId, 'assistant', reply);
      return reply;
    }

    // Default: local Ollama
    const ollamaUrl = process.env.OLLAMA_URL || config.llm?.ollamaUrl || 'http://localhost:11434/api/chat';
    const model = process.env.LLM_MODEL || config.llm?.model || 'qwen2.5:14b';

    response = await fetch(ollamaUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model,
        messages: messagesPayload,
        stream: false,
        options: { temperature },
      }),
      signal: controller.signal,
    });

    clearTimeout(timeoutId);
    if (!response.ok) {
      throw new Error(`Ollama HTTP ${response.status}: ${response.statusText}`);
    }
    const data = await response.json();
    const reply = cleanModelOutput(data.message?.content);
    if (!reply) throw new Error('Empty response received from Ollama.');
    addToHistory(chatId, 'assistant', reply);
    return reply;
  } catch (error) {
    clearTimeout(timeoutId);
    if (error.name === 'AbortError') {
      console.error(`[LLM Timeout] Request exceeded ${timeoutMs / 1000}s.`);
    } else {
      console.error('[LLM Error]:', error?.message || error);
    }
    throw error;
  }
}

function getPuppeteerConfig() {
  const cfg = {
    headless: true,
    args: ['--no-sandbox', '--disable-setuid-sandbox'],
  };
  if (process.env.CHROME_PATH && fs.existsSync(process.env.CHROME_PATH)) {
    cfg.executablePath = process.env.CHROME_PATH;
  }
  return cfg;
}

const client = new Client({
  authStrategy: new LocalAuth({ dataPath: '.wwebjs_auth' }),
  puppeteer: getPuppeteerConfig(),
});

client.on('qr', (qr) => {
  console.log('\nScan this QR code in WhatsApp (Linked Devices -> Link a Device):');
  qrcode.generate(qr, { small: true });
});

client.on('ready', () => {
  const mode = config.replyMode || 'draft-only';
  const provider = config.llm?.provider || 'ollama';
  const model = process.env.LLM_MODEL || config.llm?.model || 'qwen2.5:14b';
  console.log(`[Ready] WhatsApp AI Assistant running | mode=${mode} | provider=${provider} | model=${model}`);
});

client.on('auth_failure', (msg) => {
  console.error('[Auth Failure]:', msg);
});

client.on('disconnected', (reason) => {
  console.log('[Disconnected]:', reason);
});

client.on('message', async (msg) => {
  try {
    if (msg.fromMe) return;

    const chatId = msg.from;
    if (
      !chatId ||
      msg.broadcast ||
      chatId.endsWith('@newsletter') ||
      chatId.endsWith('@broadcast') ||
      chatId === 'status@broadcast'
    ) {
      return;
    }

    let isAllowedGroup = false;
    if (chatId.endsWith('@g.us') || msg.isGroup) {
      try {
        const chat = await msg.getChat();
        const chatName = chat?.name || '';
        isAllowedGroup = matchesAny([chatName], config.routing?.allowedGroups);
        if (!isAllowedGroup) {
          return;
        }
      } catch {
        return;
      }
    }

    const userText = getUserText(msg);
    if (!userText) return;

    const { name, pushname, number } = await getContactDetails(msg);
    const identifiers = [name, pushname, number, chatId];

    if (matchesAny(identifiers, config.routing?.ignoredContacts)) {
      return;
    }

    const contactDisplayName = pushname || name || number || chatId;
    const isFormal = matchesAny(identifiers, config.routing?.formalContacts);
    const tier = isAllowedGroup ? 'group' : isFormal ? 'formal' : 'casual';
    const systemPrompt = buildSystemPrompt(tier);
    const hasActionItem = checkForActionItem(userText);

    console.log(`\n[Incoming] ${contactDisplayName} | tier=${tier} | actionItem=${hasActionItem}`);
    console.log(`Message: "${userText}"`);

    const aiReply = await askLLM(chatId, userText, systemPrompt);
    const isAuto = config.replyMode === 'auto';

    logToSummary({
      contactName: contactDisplayName,
      phone: number || chatId,
      messageText: userText,
      suggestedReply: aiReply,
      tier,
      hasActionItem,
      sent: isAuto,
    });

    if (isAuto) {
      await client.sendMessage(chatId, aiReply);
      console.log(`[Sent -> ${contactDisplayName}]: "${aiReply}"`);
    } else {
      console.log(`[Draft Logged -> ${contactDisplayName}]: "${aiReply}"`);
    }
  } catch (err) {
    console.error('[Message Handler Error]:', err?.message || err);
  }
});

client.on('error', (err) => {
  console.error('[Client Error]:', err);
});

function gracefulShutdown() {
  console.log('\nShutting down WhatsApp AI Assistant...');
  client
    .destroy()
    .then(() => process.exit(0))
    .catch(() => process.exit(1));
}

process.on('SIGINT', gracefulShutdown);
process.on('SIGTERM', gracefulShutdown);

console.log('Initializing WhatsApp client...');
client.initialize();
