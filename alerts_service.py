# -*- coding: utf-8 -*-
"""
alerts_service.py — Модуль обезличенных Telegram-оповещений для менеджеров.
Использует общую таблицу дедупликации alerts_log в analytics.db и инфраструктуру MANAGER_CHAT_ID.
"""

import hashlib
import logging
import os
import re
import sqlite3
from datetime import datetime, timezone
from typing import Iterable

from analytics_db import get_db_path, init_analytics_db
from pii_masker import mask_pii, pseudonymize_session_id, pseudonymize_user_id

COMPLAINT_PATTERNS = [
    r"жалоб[аыуе]",
    r"претензи[яию]",
    r"недовольн",
    r"возмущ",
    r"обман",
    r"ужасн",
    r"отвратительн",
    r"кошмар",
    r"скандал",
    r"груб(?:о|ый|ая|ость)",
    r"плох(?:о|ой|ая|ое)\s+(?:сервис|обслуживан|номер|уборк)",
    r"грязн",
    r"верн(?:ите|уть)\s+деньги",
]

HUMAN_REQUEST_PATTERNS = [
    r"связаться.{0,30}менеджер",
    r"поговорить.{0,30}менеджер",
    r"нужен.{0,20}менеджер",
    r"нужен.{0,20}оператор",
    r"жив(?:ой|ого|ым|ому)\s+(?:оператор|менеджер|человек)",
    r"соедини(?:те)?\s+(?:меня\s+)?с\s+(?:жив\w+\s+)?(?:менеджер|оператор|администратор)",
    r"переключ(?:ите)?\s+на\s+(?:жив\w+\s+)?(?:менеджер|оператор|человек)",
    r"индивидуальн\w*\s+скидк",
    r"специальн\w*\s+услов",
    r"согласовать.{0,30}договор",
    r"заключить\s+договор",
]

ALERT_TITLES = {
    "complaint": "⚠️ Негативное обращение / жалоба",
    "human_request": "🙋 Запрос живого оператора",
    "confirmed_lead": "✅ Новая подтверждённая заявка",
}


def detect_chat_alert_type(user_text: str, rag_reply: str | None = None) -> str | None:
    text = user_text or ""
    if any(re.search(p, text, flags=re.IGNORECASE) for p in COMPLAINT_PATTERNS):
        return "complaint"
    if any(re.search(p, text, flags=re.IGNORECASE) for p in HUMAN_REQUEST_PATTERNS):
        return "human_request"
    if rag_reply:
        lower_reply = rag_reply.lower()
        for phrase in (
            "необходимо обратиться к менеджеру",
            "требуется участие менеджера",
            "не могу решить этот вопрос",
            "нужно согласовать с менеджером",
            "может решить только менеджер",
        ):
            if phrase in lower_reply:
                return "human_request"
    return None


def _build_dedup_key(
    alert_type: str,
    channel: str,
    pseudo_subject: str,
    summary: str,
    timestamp_iso: str,
) -> str:
    try:
        dt = datetime.fromisoformat(timestamp_iso.replace("Z", "+00:00"))
        epoch_sec = int(dt.timestamp())
    except Exception:
        epoch_sec = int(datetime.now(timezone.utc).timestamp())
    bucket_5min = epoch_sec // 300
    text_hash = hashlib.sha256(summary.strip().lower().encode("utf-8")).hexdigest()[:10]
    return f"{alert_type}:{channel}:{pseudo_subject}:{bucket_5min}:{text_hash}"


def format_alert_message(
    alert_type: str,
    channel: str,
    timestamp: str,
    pseudo_user_id: str,
    pseudo_session_id: str | None,
    summary: str,
    extra_names: Iterable[str] | None = None,
) -> str:
    title = ALERT_TITLES.get(alert_type, "🔔 Оповещение WGB")
    time_utc = timestamp.replace("T", " ")[:19] + " UTC"
    subject = pseudo_session_id or pseudo_user_id or "usr_anonymous"
    clean_summary = mask_pii(summary or "", extra_names=extra_names).strip()[:220] or "Без текста"
    return "\n".join(
        [
            title,
            f"Канал: {channel}",
            f"Время: {time_utc}",
            f"Субъект (псевдо-ID): {subject}",
            f"Кратко: {clean_summary}",
        ]
    )


async def trigger_alert(
    alert_type: str,
    channel: str = "telegram",
    user_id: int | str | None = None,
    session_id: str | None = None,
    summary: str = "",
    extra_names: Iterable[str] | None = None,
    timestamp: str | None = None,
    dedup_suffix: str | None = None,
    bot=None,
    force_mock_send: bool = False,
) -> dict:
    """Формирует, дедуплицирует и при разрешении отправляет обезличенный алерт менеджеру."""
    pending_key = None
    try:
        if not alert_type:
            return {"ok": False, "deduplicated": False, "sent": False, "reason": "missing_type"}

        init_analytics_db()
        ts = timestamp or datetime.now(timezone.utc).isoformat()
        pseudo_user = pseudonymize_user_id(user_id or session_id or "anonymous")
        effective_session = session_id or (f"tg_{user_id}" if user_id is not None and channel == "telegram" else None)
        pseudo_session = pseudonymize_session_id(effective_session) if effective_session else None
        masked_summary = mask_pii(summary or "", extra_names=extra_names).strip()[:220]

        subject = pseudo_session or pseudo_user
        if dedup_suffix:
            dedup_key = f"{alert_type}:{channel}:{subject}:{dedup_suffix}"
        else:
            dedup_key = _build_dedup_key(alert_type, channel, subject, masked_summary, ts)

        formatted = format_alert_message(
            alert_type=alert_type,
            channel=channel,
            timestamp=ts,
            pseudo_user_id=pseudo_user,
            pseudo_session_id=pseudo_session,
            summary=masked_summary,
            extra_names=extra_names,
        )

        alerts_enabled = (
            os.getenv("TELEGRAM_ALERTS_ENABLED", "").strip().lower() == "true"
            and os.getenv("TELEGRAM_ALERTS_DRY_RUN", "").strip().lower() != "true"
        )
        manager_chat_id = os.getenv("MANAGER_CHAT_ID", "").strip()
        will_send = (bot is not None and force_mock_send) or (bot is not None and alerts_enabled and manager_chat_id)
        if not will_send:
            return {"ok": True, "deduplicated": False, "sent": False, "reason": "dry_run_or_disabled", "message": formatted}

        with sqlite3.connect(get_db_path()) as db:
            db.execute("PRAGMA busy_timeout = 5000;")
            cursor = db.execute(
                """
                INSERT OR IGNORE INTO alerts_log
                    (dedup_key, alert_type, channel, pseudo_session_id, summary, sent, created_at)
                VALUES (?, ?, ?, ?, ?, 0, ?)
                """,
                (dedup_key, alert_type, channel, subject, masked_summary, ts),
            )
            inserted = cursor.rowcount > 0

        if not inserted:
            return {"ok": True, "deduplicated": True, "sent": False, "message": formatted}

        pending_key = dedup_key
        sent = False
        reason = "dry_run_or_disabled"

        if bot is not None and force_mock_send:
            target_chat = int(manager_chat_id) if manager_chat_id.lstrip("-").isdigit() else -1000000000000
            await bot.send_message(target_chat, formatted)
            sent = True
            reason = "mock_sent"
        elif bot is not None and alerts_enabled and manager_chat_id:
            await bot.send_message(int(manager_chat_id), formatted)
            sent = True
            reason = "telegram_sent"

        if sent:
            with sqlite3.connect(get_db_path()) as db:
                db.execute("PRAGMA busy_timeout = 5000;")
                db.execute("UPDATE alerts_log SET sent = 1 WHERE dedup_key = ?", (dedup_key,))
        else:
            with sqlite3.connect(get_db_path()) as db:
                db.execute("DELETE FROM alerts_log WHERE dedup_key = ? AND sent = 0", (dedup_key,))

        pending_key = None
        return {"ok": True, "deduplicated": False, "sent": sent, "reason": reason, "message": formatted}
    except Exception as exc:
        if pending_key:
            try:
                with sqlite3.connect(get_db_path()) as db:
                    db.execute("DELETE FROM alerts_log WHERE dedup_key = ? AND sent = 0", (pending_key,))
            except Exception:
                pass
        logging.error("[Alerts] Ошибка обработки оповещения: %s", type(exc).__name__)
        return {"ok": False, "deduplicated": False, "sent": False, "reason": "send_error", "error": ("HTTP 503" if "503" in str(exc) else "send_error")}
