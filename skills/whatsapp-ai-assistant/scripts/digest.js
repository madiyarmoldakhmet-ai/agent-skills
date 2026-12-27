'use strict';

require('dotenv').config();
const { Client, LocalAuth } = require('whatsapp-web.js');
const fs = require('fs');
const path = require('path');
const readline = require('readline');

const SUMMARY_FILE = path.join(__dirname, 'daily_summary.json');

if (!fs.existsSync(SUMMARY_FILE)) {
  console.log('[Info] daily_summary.json not found yet. Run bot.js first to collect messages.');
  process.exit(0);
}

let summaryData = [];
try {
  const content = fs.readFileSync(SUMMARY_FILE, 'utf8');
  summaryData = content.trim() ? JSON.parse(content) : [];
} catch (err) {
  console.error('[Error] Failed to parse daily_summary.json:', err.message);
  process.exit(1);
}

if (!summaryData.length) {
  console.log('No incoming messages recorded today.');
  process.exit(0);
}

// Sort action items first for triage
summaryData.sort((a, b) => Number(Boolean(b.has_action_item)) - Number(Boolean(a.has_action_item)));

function displaySummary() {
  console.log('\n======================================================');
  console.log('          DAILY WHATSAPP MESSAGE DIGEST               ');
  console.log('======================================================\n');

  summaryData.forEach((item, index) => {
    const num = index + 1;
    const status = item.answered ? ' [REPLIED]' : ' [PENDING]';
    const badge = item.has_action_item ? '[ACTION ITEM] ' : '';

    console.log(`${num}. ${badge}${item.from} (${item.phone}) [${item.tier || 'casual'}]${status}`);
    console.log(`   Time:    ${item.timestamp}`);
    console.log(`   Message: "${item.last_message}"`);
    if (item.suggested_reply) {
      console.log(`   Draft:   "${item.suggested_reply}"`);
    }
    console.log('------------------------------------------------------');
  });

  console.log('\nReply commands:');
  console.log('  <number> <message>   Send a custom reply (e.g., 1 Sure, let us meet at 5pm)');
  console.log('  <number> !send       Send the drafted AI reply as-is');
  console.log('  exit                 Quit the digest CLI\n');
}

displaySummary();

const puppeteerCfg = {
  headless: true,
  args: ['--no-sandbox', '--disable-setuid-sandbox'],
};
if (process.env.CHROME_PATH && fs.existsSync(process.env.CHROME_PATH)) {
  puppeteerCfg.executablePath = process.env.CHROME_PATH;
}

const client = new Client({
  authStrategy: new LocalAuth({ dataPath: '.wwebjs_auth' }),
  puppeteer: puppeteerCfg,
});

const rl = readline.createInterface({
  input: process.stdin,
  output: process.stdout,
});

client.on('ready', () => {
  console.log('[Connected] Ready to send WhatsApp replies.\n');
  promptUser();
});

client.on('auth_failure', (msg) => {
  console.error('[Auth Failure]:', msg);
});

function promptUser() {
  rl.question('Command (<number> <text> | <number> !send | exit) > ', async (input) => {
    const trimmed = input.trim();
    if (trimmed.toLowerCase() === 'exit' || trimmed.toLowerCase() === 'quit') {
      console.log('Closing digest CLI...');
      rl.close();
      await client.destroy();
      process.exit(0);
    }

    const firstSpaceIndex = trimmed.indexOf(' ');
    if (firstSpaceIndex === -1) {
      console.log('[Invalid format] Use: <number> <reply text> or <number> !send');
      promptUser();
      return;
    }

    const chatIndex = parseInt(trimmed.substring(0, firstSpaceIndex), 10) - 1;
    let replyText = trimmed.substring(firstSpaceIndex + 1).trim();

    if (Number.isNaN(chatIndex) || chatIndex < 0 || chatIndex >= summaryData.length) {
      console.log(`[Error] Chat #${chatIndex + 1} not found.`);
      promptUser();
      return;
    }

    const targetItem = summaryData[chatIndex];
    if (replyText === '!send') {
      replyText = targetItem.suggested_reply;
      if (!replyText) {
        console.log('[Error] No drafted reply saved for this chat.');
        promptUser();
        return;
      }
    }

    if (!replyText) {
      console.log('[Error] Reply text cannot be empty.');
      promptUser();
      return;
    }

    let recipientId = targetItem.phone;
    if (!recipientId.includes('@c.us') && !recipientId.includes('@g.us')) {
      recipientId = `${recipientId.replace(/\D/g, '')}@c.us`;
    }

    try {
      console.log(`Sending reply to ${targetItem.from} (${recipientId})...`);
      await client.sendMessage(recipientId, replyText);
      summaryData[chatIndex].answered = true;
      fs.writeFileSync(SUMMARY_FILE, JSON.stringify(summaryData, null, 2), 'utf8');
      console.log(`[Success] Sent to ${targetItem.from}.`);
    } catch (err) {
      console.error('[Send Error]:', err.message);
    }

    promptUser();
  });
}

console.log('Connecting to WhatsApp session...');
client.initialize();
