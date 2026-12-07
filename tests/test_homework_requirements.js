'use strict';

/**
 * tests/test_homework_requirements.js
 * Автоматические тесты требований ДЗ (Node.js часть + интеграция Express API):
 * 1. PII-маскирование (+7 *** ***-**-12, [EMAIL], [ИМЯ], API-ключи) и стабильная псевдонимизация ID
 * 2. Явное согласие на ПД на сайте (до согласия сообщения не записываются в analytics.db)
 * 3. Telegram-оповещения (жалоба, запрос живого оператора, подтверждённая заявка) + дедупликация (мок-отправка)
 * 4. Совместимость API /api/chat и /api/lead + оффлайн-оценка RAG
 */

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wgb-hw-'));
const tempAnalyticsDb = path.join(tempDir, 'hw_analytics.db');
const tempJsonDb = path.join(tempDir, 'database.json');

process.env.ANALYTICS_DB_PATH = tempAnalyticsDb;
process.env.WGB_DB_PATH = tempJsonDb;
process.env.OPENAI_API_KEY = '';
process.env.TELEGRAM_ALERTS_ENABLED = 'false';
process.env.TELEGRAM_ALERTS_DRY_RUN = 'true';
process.env.PORT = '0';

const piiMasker = require('../services/piiMasker');
const analyticsService = require('../services/analyticsService');
const alertService = require('../services/alertService');
const { server } = require('../server');

let baseUrl = '';

before(async () => {
  if (!server.listening) {
    await new Promise((resolve) => server.once('listening', resolve));
  }
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  try {
    const db = analyticsService.getDb();
    db.close();
  } catch (_) {}
  await new Promise((resolve) => server.close(resolve));
  fs.rmSync(tempDir, { recursive: true, force: true });
});

test('1. PII-маскирование телефонов (+7 *** ***-**-12), email ([EMAIL]), имён ([ИМЯ]) и секретов', () => {
  const input = 'Меня зовут Игорь, мой телефон +7 (700) 123-45-67, запасной 87019876512, почта igor@example.com, ключ sk-abcdef1234567890abcdef';
  const masked = piiMasker.maskPii(input);

  assert.match(masked, /Меня зовут \[ИМЯ\]/);
  assert.match(masked, /\+7 \*\*\* \*\*\*-\*\*-67/);
  assert.match(masked, /\+7 \*\*\* \*\*\*-\*\*-12/);
  assert.match(masked, /\[EMAIL\]/);
  assert.match(masked, /\[REDACTED_API_KEY\]/);
  assert.doesNotMatch(masked, /Игорь|123-45-67|9876512|igor@example\.com|sk-abcdef/);
});

test('2. Стабильная кросс-языковая псевдонимизация ID между Node.js и Python', () => {
  const nodeUid = piiMasker.pseudonymizeUserId('900000001');
  const nodeSid = piiMasker.pseudonymizeSessionId('sess_abc_001');

  assert.match(nodeUid, /^usr_[a-f0-9]{12}$/);
  assert.match(nodeSid, /^ses_[a-f0-9]{12}$/);
  assert.notEqual(nodeUid, '900000001');

  const pyOut = execFileSync(
    path.join(__dirname, '..', '.venv', 'Scripts', 'python.exe'),
    [
      '-c',
      "import pii_masker as p; print(p.pseudonymize_user_id('900000001'), p.pseudonymize_session_id('sess_abc_001'))",
    ],
    { cwd: path.join(__dirname, '..'), encoding: 'utf-8' }
  ).trim();

  const [pyUid, pySid] = pyOut.split(' ');
  assert.equal(pyUid, nodeUid);
  assert.equal(pySid, nodeSid);
});

test('3. До согласия на ПД /api/chat отвечает, но не сохраняет сообщения в analytics.db', async () => {
  const db = analyticsService.getDb();
  const beforeCount = db.prepare('SELECT COUNT(*) AS cnt FROM messages').get().cnt;

  const resp = await fetch(baseUrl + '/api/chat', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      sessionId: 'web_no_consent_01',
      visitorId: 'vis_no_consent_01',
      message: 'Есть ли парковка? Меня зовут Иван, тел +77001112233',
      analyticsConsent: false,
    }),
  });

  assert.equal(resp.status, 200);
  const body = await resp.json();
  assert.match(body.reply, /парковк/i);

  const afterCount = db.prepare('SELECT COUNT(*) AS cnt FROM messages').get().cnt;
  assert.equal(afterCount, beforeCount);
});

test('4. После согласия на ПД /api/chat сохраняет замаскированные сообщения и псевдо-ID в analytics.db', async () => {
  const consentResp = await fetch(baseUrl + '/api/chat/consent', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      sessionId: 'web_with_consent_01',
      visitorId: 'vis_with_consent_01',
      consented: true,
    }),
  });
  assert.equal(consentResp.status, 200);

  const resp = await fetch(baseUrl + '/api/chat', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      sessionId: 'web_with_consent_01',
      visitorId: 'vis_with_consent_01',
      message: 'Меня зовут Мария, почта maria@test.kz, тел +77005554499. Во сколько заезд?',
      analyticsConsent: true,
    }),
  });
  assert.equal(resp.status, 200);

  const db = analyticsService.getDb();
  const pseudoSid = piiMasker.pseudonymizeSessionId('web_with_consent_01');
  const pseudoUid = piiMasker.pseudonymizeUserId('vis_with_consent_01');
  const rows = db.prepare('SELECT * FROM messages WHERE session_id = ?').all(pseudoSid);

  assert.equal(rows.length, 2);
  assert.equal(rows[0].user_id, pseudoUid);
  assert.match(rows[0].text, /\[ИМЯ\]/);
  assert.match(rows[0].text, /\[EMAIL\]/);
  assert.match(rows[0].text, /\+7 \*\*\* \*\*\*-\*\*-99/);
  assert.doesNotMatch(rows[0].text, /Мария|maria@test\.kz|77005554499/);
});

test('5. Telegram-оповещения: триггеры, обезличивание и дедупликация (мок)', async () => {
  const sentMessages = [];
  const mockSender = async (chatId, text) => {
    sentMessages.push({ chatId, text });
  };

  // Жалоба с PII
  const complaintType = alertService.detectChatAlertType('Ужасный сервис, хочу оставить жалобу! Тел +77009998877');
  assert.equal(complaintType, 'complaint');

  const r1 = await alertService.triggerAlert({
    alertType: complaintType,
    channel: 'website',
    userId: 'vis_alert_1',
    sessionId: 'sess_alert_1',
    summary: 'Жалоба от клиента Иван, +77009998877, ivan@test.kz',
    sender: mockSender,
  });
  assert.equal(r1.sent, true);
  assert.equal(r1.deduplicated, false);
  assert.equal(sentMessages.length, 1);
  assert.match(sentMessages[0].text, /жалоба/i);
  assert.match(sentMessages[0].text, /Канал: website/);
  assert.match(sentMessages[0].text, /\+7 \*\*\* \*\*\*-\*\*-77/);
  assert.match(sentMessages[0].text, /\[EMAIL\]/);
  assert.doesNotMatch(sentMessages[0].text, /77009998877|ivan@test\.kz|vis_alert_1|sess_alert_1/);

  // Повторный идентичный алерт в 5-минутном окне должен быть отфильтрован
  const r2 = await alertService.triggerAlert({
    alertType: complaintType,
    channel: 'website',
    userId: 'vis_alert_1',
    sessionId: 'sess_alert_1',
    summary: 'Жалоба от клиента Иван, +77009998877, ivan@test.kz',
    sender: mockSender,
  });
  assert.equal(r2.deduplicated, true);
  assert.equal(r2.sent, false);
  assert.equal(sentMessages.length, 1);

  // Запрос живого оператора
  assert.equal(alertService.detectChatAlertType('Соедините с живым оператором'), 'human_request');

  // Подтверждённая заявка
  const r3 = await alertService.triggerAlert({
    alertType: 'confirmed_lead',
    channel: 'website',
    userId: 'vis_alert_2',
    sessionId: 'sess_alert_2',
    summary: 'Подтверждена заявка на 10 гостей',
    sender: mockSender,
  });
  assert.equal(r3.sent, true);
  assert.equal(sentMessages.length, 2);

  // Обработка ошибки Telegram API: чат не падает, sent=false
  const failingSender = async () => {
    throw new Error('Mock Telegram network timeout');
  };
  const rErr = await alertService.triggerAlert({
    alertType: 'human_request',
    channel: 'website',
    userId: 'vis_alert_err',
    sessionId: 'sess_alert_err',
    summary: 'Нужен живой оператор срочно',
    sender: failingSender,
  });
  assert.equal(rErr.ok, false);
  assert.equal(rErr.sent, false);
  assert.match(rErr.error, /send_error/i);
});

test('6. Совместимость /api/lead с обязательным согласием и без поломки контракта', async () => {
  const noConsent = await fetch(baseUrl + '/api/lead', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: 'Тест', phone: '+77001112233' }),
  });
  assert.equal(noConsent.status, 400);

  const okLead = await fetch(baseUrl + '/api/lead', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      consentConfirmed: true,
      name: 'Аскар',
      phone: '+77001112233',
      sessionId: 'web_with_consent_01',
    }),
  });
  assert.equal(okLead.status, 200);
  const body = await okLead.json();
  assert.equal(body.success, true);
});
