'use strict';

const crypto = require('crypto');
const analyticsService = require('./analyticsService');
const {
  maskPii,
  pseudonymizeUserId,
  pseudonymizeSessionId,
} = require('./piiMasker');

const COMPLAINT_PATTERNS = [
  /жалоб[аыуе]/i,
  /претензи[яию]/i,
  /недовольн/i,
  /возмущ/i,
  /обман/i,
  /ужасн/i,
  /отвратительн/i,
  /кошмар/i,
  /скандал/i,
  /груб(?:о|ый|ая|ость)/i,
  /плох(?:о|ой|ая|ое)\s+(?:сервис|обслуживан|номер|уборк)/i,
  /грязн/i,
  /верн(?:ите|уть)\s+деньги/i,
];

const HUMAN_REQUEST_PATTERNS = [
  /связаться.{0,30}менеджер/i,
  /поговорить.{0,30}менеджер/i,
  /нужен.{0,20}менеджер/i,
  /нужен.{0,20}оператор/i,
  /жив(?:ой|ого|ым|ому)\s+(?:оператор|менеджер|человек)/i,
  /соедини(?:те)?\s+(?:меня\s+)?с\s+(?:жив\w+\s+)?(?:менеджер|оператор|администратор)/i,
  /переключ(?:ите)?\s+на\s+(?:жив\w+\s+)?(?:менеджер|оператор|человек)/i,
  /индивидуальн\w*\s+скидк/i,
  /специальн\w*\s+услов/i,
  /согласовать.{0,30}договор/i,
  /заключить\s+договор/i,
];

const ALERT_TITLES = {
  complaint: '⚠️ Негативное обращение / жалоба',
  human_request: '🙋 Запрос живого оператора',
  confirmed_lead: '✅ Новая подтверждённая заявка',
};

function detectChatAlertType(userText, assistantResult = null) {
  const text = typeof userText === 'string' ? userText : '';
  if (COMPLAINT_PATTERNS.some((re) => re.test(text))) {
    return 'complaint';
  }
  if (
    HUMAN_REQUEST_PATTERNS.some((re) => re.test(text)) ||
    (assistantResult && assistantResult.actionType === 'request_contacts')
  ) {
    return 'human_request';
  }
  return null;
}

function buildDedupKey(alertType, channel, pseudoSubject, textSnippet, timestampIso) {
  // 5-минутное окно дедупликации для одного и того же типа, субъекта и сути обращения
  const ms = Date.parse(timestampIso || new Date().toISOString()) || Date.now();
  const bucket5Min = Math.floor(ms / (5 * 60 * 1000));
  const textHash = crypto
    .createHash('sha256')
    .update(String(textSnippet || '').trim().toLowerCase())
    .digest('hex')
    .slice(0, 10);
  return `${alertType}:${channel}:${pseudoSubject}:${bucket5Min}:${textHash}`;
}

function formatAlertMessage({ alertType, channel, timestamp, pseudoUserId, pseudoSessionId, summary }) {
  const title = ALERT_TITLES[alertType] || '🔔 Оповещение WGB';
  const timeUtc = (timestamp || new Date().toISOString()).replace('T', ' ').slice(0, 19) + ' UTC';
  const subject = pseudoSessionId || pseudoUserId || 'usr_anonymous';
  const cleanSummary = maskPii(String(summary || '')).trim().slice(0, 220) || 'Без текста';

  return [
    title,
    `Канал: ${channel}`,
    `Время: ${timeUtc}`,
    `Субъект (псевдо-ID): ${subject}`,
    `Кратко: ${cleanSummary}`,
  ].join('\n');
}

async function defaultTelegramSender(chatId, token, text) {
  const url = `https://api.telegram.org/bot${token}/sendMessage`;
  const resp = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ chat_id: chatId, text }),
    signal: AbortSignal.timeout(10000),
  });
  if (!resp.ok) {
    throw new Error(`Telegram API HTTP ${resp.status}`);
  }
  const data = await resp.json();
  if (data.ok !== true || !data.result?.message_id) throw new Error('Telegram API did not confirm message delivery');
  return data;
}

/**
 * Создаёт и при необходимости отправляет обезличенный алерт в менеджерский Telegram-чат.
 * Исключает дублирование через таблицу alerts_log.
 * Реальная отправка выполняется только при TELEGRAM_ALERTS_ENABLED=true (или при переданном mock-sender).
 */
async function triggerAlert({
  alertType,
  channel = 'website',
  userId = null,
  sessionId = null,
  summary = '',
  extraNames = [],
  timestamp = null,
  dedupSuffix = null,
  sender = null,
}) {
  let pendingKey = null;
  try {
    if (!alertType) {
      return { ok: false, deduplicated: false, sent: false, reason: 'missing_type' };
    }

    const db = analyticsService.getDb();
    const ts = timestamp || new Date().toISOString();
    const pseudoUserId = pseudonymizeUserId(userId || sessionId || 'anonymous');
    const pseudoSessionId = sessionId ? pseudonymizeSessionId(sessionId) : null;
    const maskedSummary = maskPii(String(summary || ''), { extraNames }).slice(0, 220);

    const dedupKey = dedupSuffix
      ? `${alertType}:${channel}:${pseudoSessionId || pseudoUserId}:${dedupSuffix}`
      : buildDedupKey(alertType, channel, pseudoSessionId || pseudoUserId, maskedSummary, ts);

    const formatted = formatAlertMessage({
      alertType,
      channel,
      timestamp: ts,
      pseudoUserId,
      pseudoSessionId,
      summary: maskedSummary,
    });

    const alertsEnabled = process.env.TELEGRAM_ALERTS_ENABLED === 'true' && process.env.TELEGRAM_ALERTS_DRY_RUN !== 'true';
    const token = (process.env.TELEGRAM_BOT_TOKEN || '').trim();
    const chatId = (process.env.MANAGER_CHAT_ID || '').trim();
    const willSend = typeof sender === 'function' || (alertsEnabled && token && chatId);
    if (!willSend) return { ok: true, deduplicated: false, sent: false, reason: 'dry_run_or_disabled', message: formatted };

    const insertRes = db.prepare(`
      INSERT OR IGNORE INTO alerts_log (dedup_key, alert_type, channel, pseudo_session_id, summary, sent, created_at)
      VALUES (?, ?, ?, ?, ?, 0, ?)
    `).run(dedupKey, alertType, channel, pseudoSessionId || pseudoUserId, maskedSummary, ts);

    if (!insertRes || insertRes.changes === 0) {
      return { ok: true, deduplicated: true, sent: false, message: formatted };
    }

    pendingKey = dedupKey;
    let sent = false;
    let reason = 'dry_run_or_disabled';

    if (typeof sender === 'function') {
      await sender(chatId || 'mock_chat', formatted);
      sent = true;
      reason = 'mock_sent';
    } else if (alertsEnabled && token && chatId) {
      await defaultTelegramSender(chatId, token, formatted);
      sent = true;
      reason = 'telegram_sent';
    }

    if (sent) {
      db.prepare('UPDATE alerts_log SET sent = 1 WHERE dedup_key = ?').run(dedupKey);
    } else {
      db.prepare('DELETE FROM alerts_log WHERE dedup_key = ? AND sent = 0').run(dedupKey);
    }

    pendingKey = null;
    return { ok: true, deduplicated: false, sent, reason, message: formatted };
  } catch (err) {
    if (pendingKey) {
      try { analyticsService.getDb().prepare('DELETE FROM alerts_log WHERE dedup_key = ? AND sent = 0').run(pendingKey); } catch (_) {}
    }
    // Не сохраняем сырые сообщения и потенциальные секреты из ошибки API.
    console.error('[Alerts] Ошибка обработки оповещения:', err.name || 'SendError');
    return { ok: false, deduplicated: false, sent: false, reason: 'send_error', error: 'send_error' };
  }
}

module.exports = {
  detectChatAlertType,
  formatAlertMessage,
  triggerAlert,
  COMPLAINT_PATTERNS,
  HUMAN_REQUEST_PATTERNS,
};
