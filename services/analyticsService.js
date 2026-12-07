'use strict';

const path = require('path');
const { DatabaseSync } = require('node:sqlite');
const {
  maskPii,
  pseudonymizeUserId,
  pseudonymizeSessionId,
} = require('./piiMasker');

/**
 * Получение актуального пути к БД
 */
function getDbPath() {
  return path.resolve(__dirname, '..', process.env.ANALYTICS_DB_PATH || 'analytics.db');
}

let dbInstance = null;
let currentDbPath = null;

/**
 * Инициализация соединения и настройка SQLite (WAL, busy_timeout)
 */
function getDb() {
  const targetPath = getDbPath();
  if (!dbInstance || currentDbPath !== targetPath) {
    if (dbInstance) {
      try { dbInstance.close(); } catch (e) {}
    }
    dbInstance = new DatabaseSync(targetPath);
    currentDbPath = targetPath;
    dbInstance.exec('PRAGMA busy_timeout = 5000;');
    dbInstance.exec('PRAGMA journal_mode = WAL;');
    ensureSchema(dbInstance);
  }
  return dbInstance;
}

/**
 * Проверка и безопасная миграция схемы таблицы messages и служебных таблиц аналитики
 */
function ensureSchema(db) {
  const tableCheck = db.prepare(
    "SELECT name FROM sqlite_master WHERE type='table' AND name='messages'"
  ).get();

  if (!tableCheck) {
    db.exec(`
      CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id TEXT NOT NULL,
        session_id TEXT,
        channel TEXT NOT NULL,
        direction TEXT NOT NULL,
        text TEXT NOT NULL,
        ts TEXT NOT NULL,
        mode TEXT,
        annotation TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_messages_channel ON messages(channel);
      CREATE INDEX IF NOT EXISTS idx_messages_session ON messages(session_id);
    `);
  } else {
    const columns = db.prepare('PRAGMA table_info(messages)').all();
    const colMap = {};
    for (const col of columns) {
      colMap[col.name] = col;
    }

    const userIdCol = colMap['user_id'];
    const needsMigration = (userIdCol && userIdCol.type.toUpperCase() === 'INTEGER') ||
                           !colMap['session_id'] ||
                           !colMap['mode'];

    if (needsMigration) {
      db.exec('PRAGMA foreign_keys = OFF;');
      db.exec('BEGIN TRANSACTION;');

      db.exec(`
        CREATE TABLE IF NOT EXISTS messages_new (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id TEXT NOT NULL,
          session_id TEXT,
          channel TEXT NOT NULL,
          direction TEXT NOT NULL,
          text TEXT NOT NULL,
          ts TEXT NOT NULL,
          mode TEXT,
          annotation TEXT
        );
      `);

      const hasSessionId = Boolean(colMap['session_id']);
      const hasMode = Boolean(colMap['mode']);
      const hasAnnotation = Boolean(colMap['annotation']);

      const selectSessionId = hasSessionId ? 'session_id' : 'NULL';
      const selectMode = hasMode ? 'mode' : 'NULL';
      const selectAnnotation = hasAnnotation ? 'annotation' : 'NULL';

      db.exec(`
        INSERT INTO messages_new (id, user_id, session_id, channel, direction, text, ts, mode, annotation)
        SELECT id, CAST(user_id AS TEXT), ${selectSessionId}, channel, direction, text, ts, ${selectMode}, ${selectAnnotation}
        FROM messages;
      `);

      db.exec('DROP TABLE messages;');
      db.exec('ALTER TABLE messages_new RENAME TO messages;');
      db.exec('CREATE INDEX IF NOT EXISTS idx_messages_channel ON messages(channel);');
      db.exec('CREATE INDEX IF NOT EXISTS idx_messages_session ON messages(session_id);');

      db.exec('COMMIT;');
      db.exec('PRAGMA foreign_keys = ON;');
    }
  }

  // Таблица согласий на обработку ПД (хранит только псевдонимы)
  db.exec(`
    CREATE TABLE IF NOT EXISTS user_consents (
      subject_id TEXT PRIMARY KEY,
      channel TEXT NOT NULL,
      consented INTEGER NOT NULL,
      updated_at TEXT NOT NULL
    );
  `);

  // Таблица логов и дедупликации Telegram-оповещений
  db.exec(`
    CREATE TABLE IF NOT EXISTS alerts_log (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      dedup_key TEXT UNIQUE NOT NULL,
      alert_type TEXT NOT NULL,
      channel TEXT NOT NULL,
      pseudo_session_id TEXT,
      summary TEXT NOT NULL,
      sent INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );
  `);
}

/**
 * Очистка и PII-маскирование текста до записи в SQLite.
 */
function sanitizeText(rawText, options = {}) {
  if (typeof rawText !== 'string') {
    return '';
  }
  let text = rawText.trim();
  if (text.length > 4000) {
    text = text.slice(0, 4000);
  }
  return maskPii(text, options);
}

/**
 * Сохраняет выбор пользователя по согласию на обработку ПД в аналитике.
 */
function setAnalyticsConsent({ userId = null, sessionId = null, channel = 'website', consented = false }) {
  try {
    const db = getDb();
    const subjectId = userId && userId !== 'guest'
      ? pseudonymizeUserId(userId)
      : (pseudonymizeSessionId(sessionId) || pseudonymizeUserId(userId || 'guest'));
    const ts = new Date().toISOString();
    db.prepare(`
      INSERT INTO user_consents (subject_id, channel, consented, updated_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(subject_id) DO UPDATE SET
        consented = excluded.consented,
        updated_at = excluded.updated_at
    `).run(subjectId, String(channel), consented ? 1 : 0, ts);
    return true;
  } catch (err) {
    console.error('[Analytics] Ошибка сохранения согласия:', err.message);
    return false;
  }
}

/**
 * Проверяет наличие явного согласия пользователя/сессии на запись аналитики.
 */
function hasAnalyticsConsent({ userId = null, sessionId = null }) {
  try {
    const db = getDb();
    const candidates = [];
    if (userId && userId !== 'guest') {
      candidates.push(pseudonymizeUserId(userId));
    }
    if (sessionId) {
      const sesPseudo = pseudonymizeSessionId(sessionId);
      if (sesPseudo) candidates.push(sesPseudo);
    }
    if (candidates.length === 0) return false;

    for (const subjectId of candidates) {
      const row = db.prepare('SELECT consented FROM user_consents WHERE subject_id = ?').get(subjectId);
      if (row) {
        return row.consented === 1;
      }
    }
    return false;
  } catch (err) {
    return false;
  }
}

/**
 * Логирование сообщения в аналитическую базу SQLite.
 * До согласия на обработку ПД содержимое обращений не сохраняется.
 * Перед записью выполняет стабильную псевдонимизацию ID и маскирование PII.
 */
function logAnalyticsMessage({
  userId,
  sessionId = null,
  channel = 'website',
  direction = 'inbound',
  text = '',
  mode = null,
  annotation = null,
  timestamp = null,
  consentConfirmed = false,
  extraNames = [],
}) {
  try {
    const consented = consentConfirmed === true || hasAnalyticsConsent({ userId, sessionId });
    if (!consented) {
      return false;
    }

    const db = getDb();
    const cleanText = sanitizeText(text, { extraNames });
    const ts = timestamp || new Date().toISOString();
    const rawUser = userId || sessionId || 'anonymous';
    const pseudoUserId = pseudonymizeUserId(rawUser);
    const pseudoSessionId = sessionId ? pseudonymizeSessionId(sessionId) : null;
    const ch = String(channel);
    const dir = String(direction);
    const m = mode ? String(mode) : null;
    const ann = annotation ? String(annotation) : null;

    const stmt = db.prepare(`
      INSERT INTO messages (user_id, session_id, channel, direction, text, ts, mode, annotation)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);

    stmt.run(pseudoUserId, pseudoSessionId, ch, dir, cleanText, ts, m, ann);
    return true;
  } catch (err) {
    console.error('[Analytics] Ошибка записи в SQLite:', err.message);
    return false;
  }
}

module.exports = {
  getDb,
  getDbPath,
  ensureSchema,
  logAnalyticsMessage,
  sanitizeText,
  setAnalyticsConsent,
  hasAnalyticsConsent,
};
