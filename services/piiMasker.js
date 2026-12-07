'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// Never use a published/guessable HMAC key. Both Python and Node read the same
// local generated key; ANALYTICS_PSEUDONYM_SECRET in .env can override it.
const LOCAL_KEY_PATH = path.resolve(__dirname, '..', 'analytics_pseudonym.key');
function getPseudonymSecret() {
  const configured = (process.env.ANALYTICS_PSEUDONYM_SECRET || '').trim();
  if (configured) {
    if (configured.length < 32) throw new Error('ANALYTICS_PSEUDONYM_SECRET must contain at least 32 characters');
    return configured;
  }
  if (!fs.existsSync(LOCAL_KEY_PATH)) {
    try {
      fs.writeFileSync(LOCAL_KEY_PATH, crypto.randomBytes(32).toString('hex'), { flag: 'wx', mode: 0o600 });
    } catch (err) { if (err.code !== 'EEXIST') throw err; }
  }
  const key = fs.readFileSync(LOCAL_KEY_PATH, 'utf8').trim();
  if (key.length < 32) throw new Error('Invalid analytics_pseudonym.key');
  return key;
}

function stableHmacHex(prefix, rawValue) {
  if (rawValue === null || rawValue === undefined) {
    return `${prefix}_anonymous`;
  }
  const normalized = String(rawValue).trim();
  if (!normalized) {
    return `${prefix}_anonymous`;
  }
  const digest = crypto
    .createHmac('sha256', getPseudonymSecret())
    .update(`${prefix}:${normalized}`, 'utf8')
    .digest('hex')
    .slice(0, 12);
  return `${prefix}_${digest}`;
}

/**
 * Стабильная необратимая псевдонимизация идентификатора пользователя для аналитики.
 */
function pseudonymizeUserId(userId) {
  return stableHmacHex('usr', userId);
}

/**
 * Стабильная необратимая псевдонимизация идентификатора сессии для аналитики.
 */
function pseudonymizeSessionId(sessionId) {
  if (sessionId === null || sessionId === undefined) return null;
  const normalized = String(sessionId).trim();
  if (!normalized) return null;
  return stableHmacHex('ses', normalized);
}

const NAME_STOPLIST = new Set([
  'не', 'нет', 'да', 'что', 'как', 'если', 'за', 'но', 'или', 'для', 'от',
  'указано', 'указан', 'указана', 'отсутствует', 'гость', 'гостя', 'клиент',
  'клиента', 'менеджер', 'менеджера', 'администратор', 'оператор', 'отель',
  'отеля', 'компания', 'пожалуйста', 'здравствуйте', 'привет', 'добрый',
  'спасибо', 'телефон', 'номер', 'вопрос', 'согласие', 'сообщение',
  'wgb', 'burabay', 'eco', 'hotel', 'telegram', 'email', 'whatsapp'
]);

function formatMaskedPhone(rawMatch) {
  const digits = rawMatch.replace(/\D/g, '');
  if (digits.length < 10 || digits.length > 15) {
    return rawMatch;
  }
  const lastTwo = digits.slice(-2);
  return `+7 *** ***-**-${lastTwo}`;
}

function isLikelyNameToken(word) {
  if (!word || word.length < 2 || word.length > 32) return false;
  return !NAME_STOPLIST.has(word.toLowerCase());
}

/**
 * Маскирует PII и секреты ДО записи в аналитику.
 * @param {string} rawText
 * @param {{ extraNames?: string[] }} [options]
 * @returns {string}
 */
function maskPii(rawText, options = {}) {
  if (typeof rawText !== 'string') return '';
  let text = rawText;

  // 1. API-ключи и Bearer-токены (до телефонных регулярок, чтобы не исказить токены)
  text = text.replace(/sk-[a-zA-Z0-9_-]{15,}/g, '[REDACTED_API_KEY]');
  text = text.replace(/Bearer\s+[a-zA-Z0-9_\-.]+/gi, 'Bearer [REDACTED_TOKEN]');

  // 2. Email -> [EMAIL] (до маскирования @username, чтобы не ломать домен email)
  text = text.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '[EMAIL]');

  // 3. Служебные Telegram ID и ссылки внутри текста сообщений/уведомлений
  text = text.replace(/(Клиент\s+ID|Telegram\s+ID|ID\s+клиента|ID\s+пользователя)\s*:\s*\d+/gi, '$1: [ID]');
  text = text.replace(/\/(take|close)\s+\d+/gi, '/$1 [ID]');
  text = text.replace(/https?:\/\/t\.me\/[A-Za-z0-9_]{3,}/gi, 'https://t.me/[USERNAME]');
  text = text.replace(/(^|[\s(])@(?!hotel_eco_bot\b)[A-Za-z0-9_]{5,}/g, '$1@[USERNAME]');

  // 4. Телефоны -> +7 *** ***-**-12 (только последние 2 цифры)
  text = text.replace(
    /(?:(?:\+|00)[1-9]\d{0,2}|(?<![0-9A-Za-z_])[78])(?:[\s().-]*\d){9,13}(?![0-9A-Za-z_])/g,
    (match) => formatMaskedPhone(match)
  );
  // Контекстные телефоны, например "по номеру 7011234567" или "тел: 9991234567"
  text = text.replace(
    /((?:тел(?:ефон)?|по\s+номеру|номер(?:у)?(?:\s+телефона)?)\s*[:\-]?\s*)([+\d][\d\s().-]{8,16}\d)/gi,
    (full, prefix, num) => {
      const digits = num.replace(/\D/g, '');
      if (digits.length >= 10 && digits.length <= 15) {
        return `${prefix}${formatMaskedPhone(num)}`;
      }
      return full;
    }
  );

  // 5. Имена в надёжном контексте -> [ИМЯ]
  text = text.replace(
    /((?:меня[ \t]+зовут|мо[её][ \t]+имя(?:[ \t]*[—:-])?|имя(?:[ \t]+клиента|[ \t]+гостя)?[ \t]*:|гость[ \t]*:|клиент[ \t]*:|контактное[ \t]+лицо[ \t]*:|заявка[ \t]+от|обращение[ \t]+от|спасибо,)[ \t]+)([А-ЯЁA-Z][а-яёa-zА-ЯЁA-Z-]{1,30}(?:[ \t]+[А-ЯЁA-Z][а-яёa-zА-ЯЁA-Z-]{1,30})?)/gi,
    (full, prefix, candidate) => {
      const words = candidate.trim().split(/[ \t]+/);
      if (words.every(isLikelyNameToken)) {
        return `${prefix}[ИМЯ]`;
      }
      return full;
    }
  );

  // Явно переданные имена (например, из формы заявки)
  if (Array.isArray(options.extraNames)) {
    for (const rawName of options.extraNames) {
      if (typeof rawName !== 'string') continue;
      const trimmed = rawName.trim();
      if (trimmed.length >= 2 && isLikelyNameToken(trimmed)) {
        const escaped = trimmed.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        text = text.replace(new RegExp(`(?<![\\p{L}])${escaped}(?![\\p{L}])`, 'giu'), '[ИМЯ]');
      }
    }
  }

  return text;
}

/**
 * Проверка текста на наличие немаскированных PII (для аудита).
 */
function detectPiiFindings(rawText) {
  if (typeof rawText !== 'string' || !rawText) return [];
  const findings = [];
  if (/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/.test(rawText)) {
    findings.push('email');
  }
  if (/(?:(?:\+|00)[1-9]\d{0,2}|(?<![0-9A-Za-z_])[78])(?:[\s().-]*\d){9,13}(?![0-9A-Za-z_])/.test(rawText)) {
    findings.push('phone');
  }
  if (/sk-[a-zA-Z0-9_-]{15,}/.test(rawText)) {
    findings.push('api_key');
  }
  return findings;
}

module.exports = {
  maskPii,
  pseudonymizeUserId,
  pseudonymizeSessionId,
  detectPiiFindings,
};
