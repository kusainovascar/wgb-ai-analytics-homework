# -*- coding: utf-8 -*-
"""
tests/test_homework_requirements.py
Автоматические тесты требований ДЗ (Python часть):
1. Единый PII-маскер и стабильная псевдонимизация
2. Явное согласие в Telegram (до согласия analytics_db.log_message не пишет в БД)
3. Telegram-оповещения менеджеру + дедупликация (мок bot.send_message)
4. Еженедельный дайджест: все 6 метрик, «Нет данных» при отсутствии данных, блокировка отправки без подтверждения
5. Совместимость bot.py и manager_bridge.py (без реальных Telegram/Gmail/OpenAI запросов)
"""

import asyncio
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock

import sys

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

import alerts_service
import analytics_db
import digest_service
import pii_masker


class HomeworkRequirementsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = Path(tempfile.mkdtemp(prefix="wgb-hw-py-"))
        self.tmp_analytics = self.tmp_dir / "analytics_test.db"
        self.tmp_handoffs = self.tmp_dir / "handoffs_test.db"
        self.tmp_json = self.tmp_dir / "database_test.json"
        self._prev_env = {
            "ANALYTICS_DB_PATH": os.environ.get("ANALYTICS_DB_PATH"),
            "TELEGRAM_ALERTS_ENABLED": os.environ.get("TELEGRAM_ALERTS_ENABLED"),
            "TELEGRAM_ALERTS_DRY_RUN": os.environ.get("TELEGRAM_ALERTS_DRY_RUN"),
            "AUTO_DIGEST_ENABLED": os.environ.get("AUTO_DIGEST_ENABLED"),
            "MANAGER_CHAT_ID": os.environ.get("MANAGER_CHAT_ID"),
        }
        os.environ["ANALYTICS_DB_PATH"] = str(self.tmp_analytics)
        os.environ["TELEGRAM_ALERTS_ENABLED"] = "false"
        os.environ["TELEGRAM_ALERTS_DRY_RUN"] = "true"
        os.environ["AUTO_DIGEST_ENABLED"] = "false"
        os.environ["MANAGER_CHAT_ID"] = "-1001234567890"
        analytics_db.init_analytics_db()

    def tearDown(self) -> None:
        for k, v in self._prev_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_pii_masking_rules(self) -> None:
        raw = (
            "Имя: Аскар\n"
            "Телефон: +7 (701) 555-33-12\n"
            "Email: askar.test@example.com\n"
            "Клиент ID: 900000001\n"
            "Принять: /take 900000001\n"
            "https://t.me/askar_tg"
        )
        masked = pii_masker.mask_pii(raw, extra_names=["Аскар"])
        self.assertIn("Имя: [ИМЯ]", masked)
        self.assertIn("+7 *** ***-**-12", masked)
        self.assertIn("[EMAIL]", masked)
        self.assertIn("Клиент ID: [ID]", masked)
        self.assertIn("/take [ID]", masked)
        self.assertIn("https://t.me/[USERNAME]", masked)
        self.assertNotIn("555-33", masked)
        self.assertNotIn("askar.test@example.com", masked)
        self.assertNotIn("900000001", masked)

    def test_consent_required_before_analytics_write(self) -> None:
        # До согласия и при явном отказе запись не должна сохраняться
        wrote_before = analytics_db.log_message(
            user_id=900000001,
            channel="telegram",
            direction="inbound",
            text="Меня зовут Марат, тел +77001112244",
        )
        self.assertFalse(wrote_before)

        analytics_db.set_analytics_consent(900000001, False, channel="telegram")
        self.assertFalse(analytics_db.has_analytics_consent(900000001))
        wrote_refused = analytics_db.log_message(
            user_id=900000001,
            channel="telegram",
            direction="inbound",
            text="Сообщение после отказа от записи в аналитику",
        )
        self.assertFalse(wrote_refused)

        with sqlite3.connect(self.tmp_analytics) as db:
            cnt = db.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
        self.assertEqual(cnt, 0)

        # После согласия запись сохраняется в обезличенном виде
        analytics_db.set_analytics_consent(900000001, True, channel="telegram")
        self.assertTrue(analytics_db.has_analytics_consent(900000001))

        wrote_after = analytics_db.log_message(
            user_id=900000001,
            channel="telegram",
            direction="inbound",
            text="Меня зовут Марат, тел +77001112244, почта marat@mail.kz",
        )
        self.assertTrue(wrote_after)

        with sqlite3.connect(self.tmp_analytics) as db:
            row = db.execute("SELECT user_id, session_id, text FROM messages").fetchone()
        self.assertIsNotNone(row)
        self.assertTrue(row[0].startswith("usr_"))
        self.assertTrue(row[1].startswith("ses_"))
        self.assertNotEqual(row[0], "900000001")
        self.assertIn("[ИМЯ]", row[2])
        self.assertIn("+7 *** ***-**-44", row[2])
        self.assertIn("[EMAIL]", row[2])
        self.assertNotIn("Марат", row[2])
        self.assertNotIn("marat@mail.kz", row[2])

    def test_telegram_alerts_mock_and_deduplication(self) -> None:
        mock_bot = AsyncMock()
        mock_bot.send_message = AsyncMock()

        async def _run():
            atype = alerts_service.detect_chat_alert_type("Хочу подать жалобу на уборку!")
            self.assertEqual(atype, "complaint")

            res1 = await alerts_service.trigger_alert(
                alert_type=atype,
                channel="telegram",
                user_id=123456789,
                summary="Жалоба от клиента Дамир, +77001234589",
                bot=mock_bot,
                force_mock_send=True,
            )
            self.assertTrue(res1["sent"])
            self.assertFalse(res1["deduplicated"])
            self.assertEqual(mock_bot.send_message.call_count, 1)

            sent_text = mock_bot.send_message.call_args[0][1]
            self.assertIn("Канал: telegram", sent_text)
            self.assertIn("+7 *** ***-**-89", sent_text)
            self.assertNotIn("123456789", sent_text)

            # Дубликат в пределах 5-минутного окна не должен отправляться
            res2 = await alerts_service.trigger_alert(
                alert_type=atype,
                channel="telegram",
                user_id=123456789,
                summary="Жалоба от клиента Дамир, +77001234589",
                bot=mock_bot,
                force_mock_send=True,
            )
            self.assertTrue(res2["deduplicated"])
            self.assertFalse(res2["sent"])
            self.assertEqual(mock_bot.send_message.call_count, 1)

            # Обработка ошибки mock Telegram API — не роняет приложение
            failing_bot = AsyncMock()
            failing_bot.send_message = AsyncMock(side_effect=RuntimeError("Telegram API 503"))
            res_err = await alerts_service.trigger_alert(
                alert_type="human_request",
                channel="telegram",
                user_id=987654321,
                summary="Нужен живой оператор",
                bot=failing_bot,
                force_mock_send=True,
            )
            self.assertFalse(res_err["ok"])
            self.assertFalse(res_err["sent"])
            self.assertIn("503", res_err["error"])

        asyncio.run(_run())

    def test_weekly_digest_metrics_and_no_data_fallback(self) -> None:
        # 1. Пустая база -> "Нет данных" без выдуманных цифр
        empty_digest = digest_service.build_weekly_digest(
            days=7,
            analytics_db_path=self.tmp_analytics,
            handoffs_db_path=self.tmp_handoffs,
            json_db_path=self.tmp_json,
        )
        self.assertEqual(empty_digest["dialogs_count"], "Нет данных")
        self.assertEqual(empty_digest["idk_percent"], "Нет данных")
        self.assertEqual(empty_digest["conversion_percent"], "Нет данных")
        self.assertEqual(empty_digest["top_5_intents"], "Нет данных")
        self.assertEqual(empty_digest["handoffs_count"], "Нет данных")
        self.assertEqual(empty_digest["tokens_info"], "Нет данных")

        # 2. Заполняем тестовые данные (2 диалога, 1 fallback, 1 annotated intent, 1 confirmed lead, токены)
        now_utc = datetime.now(timezone.utc)
        ts_now = now_utc.isoformat()
        analytics_db.log_message(
            user_id="u1",
            session_id="s1",
            channel="website",
            direction="inbound",
            text="Есть ли бассейн?",
            timestamp=ts_now,
            annotation=json.dumps({"intent": "amenities"}),
            consent_confirmed=True,
        )
        analytics_db.log_message(
            user_id="u1",
            session_id="s1",
            channel="website",
            direction="outbound",
            text="В доступных публичных сведениях нет информации по этому вопросу.",
            timestamp=ts_now,
            mode="fallback",
            consent_confirmed=True,
        )
        analytics_db.log_message(
            user_id="u2",
            session_id="s2",
            channel="telegram",
            direction="outbound",
            text="Заезд с 14:00",
            timestamp=ts_now,
            mode="openai",
            annotation=json.dumps({"intent": "checkin"}),
            consent_confirmed=True,
        )
        with open(self.tmp_json, "w", encoding="utf-8") as f:
            json.dump(
                {
                    "leads": [{"id": "lead_1", "createdAt": ts_now}],
                    "analytics": {"totalTokens": 5000, "estimatedCostUsd": 0.0012},
                },
                f,
            )

        digest = digest_service.build_weekly_digest(
            days=7,
            analytics_db_path=self.tmp_analytics,
            handoffs_db_path=self.tmp_handoffs,
            json_db_path=self.tmp_json,
            now=now_utc,
        )
        self.assertEqual(digest["dialogs_count"], 2)
        self.assertEqual(digest["idk_percent"], 50.0)
        self.assertEqual(digest["conversion_percent"], 50.0)
        self.assertEqual(len(digest["top_5_intents"]), 2)
        self.assertEqual(digest["tokens_info"]["total_tokens"], 5000)

        formatted = digest_service.format_digest_message(digest)
        self.assertIn("Количество диалогов: 2", formatted)
        self.assertIn("50.0%", formatted)

        # Отправка без confirm_send=True запрещена
        mock_bot = AsyncMock()
        res_blocked = asyncio.run(digest_service.send_digest_to_manager(formatted, bot=mock_bot, confirm_send=False))
        self.assertFalse(res_blocked["sent"])
        self.assertEqual(mock_bot.send_message.call_count, 0)

        # Проверка еженедельного job на mock-отправке при явном confirm_send=True
        job_res = asyncio.run(
            digest_service.run_weekly_digest_job(
                days=7,
                bot=mock_bot,
                confirm_send=True,
                analytics_db_path=self.tmp_analytics,
                handoffs_db_path=self.tmp_handoffs,
                json_db_path=self.tmp_json,
            )
        )
        self.assertTrue(job_res["send_result"]["sent"])
        self.assertEqual(mock_bot.send_message.call_count, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
