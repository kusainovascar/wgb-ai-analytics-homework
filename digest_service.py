# -*- coding: utf-8 -*-
"""
digest_service.py — Формирование и подготовка отправки еженедельного аналитического дайджеста WGB.
Читает данные из SQLite (read-only) и database.json (read-only), без вызова платных API OpenAI.
"""

import json
import os
import sqlite3
import urllib.request
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

IDK_MARKERS = (
    "нет информации",
    "не знаю",
    "не могу подтвердить",
    "недостаточно сведений",
    "нет подтверждённой информации",
    "нет данных",
)


def _resolve_path(custom_path: str | Path | None, default_name: str) -> Path:
    if custom_path is not None:
        return Path(custom_path)
    return BASE_DIR / default_name


def _parse_iso(ts_str: str | None) -> datetime | None:
    if not ts_str or not isinstance(ts_str, str):
        return None
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _is_idk_response(text: str | None, mode: str | None) -> bool:
    if (mode or "").lower() in ("fallback", "fallback_no_api_key", "fallback_error"):
        return True
    lower = (text or "").lower()
    return any(marker in lower for marker in IDK_MARKERS)


def build_weekly_digest(
    days: int = 7,
    analytics_db_path: str | Path | None = None,
    handoffs_db_path: str | Path | None = None,
    json_db_path: str | Path | None = None,
    now: datetime | None = None,
) -> dict:
    """Формирует словарь с метриками еженедельного дайджеста без выдумывания отсутствующих данных."""
    current_utc = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    period_start = current_utc - timedelta(days=days)

    a_path = _resolve_path(analytics_db_path or os.getenv("ANALYTICS_DB_PATH") or None, "analytics.db")
    if not a_path.is_absolute():
        a_path = BASE_DIR / a_path
    h_path = _resolve_path(handoffs_db_path, "handoffs.db")
    j_path = _resolve_path(json_db_path or os.getenv("WGB_DB_PATH") or None, "data/database.json")
    if not j_path.is_absolute():
        j_path = BASE_DIR / j_path

    messages_rows = []
    alerts_rows = []
    if a_path.exists():
        try:
            a_uri = f"file:{a_path.as_posix()}?mode=ro"
            with sqlite3.connect(a_uri, uri=True) as db:
                cur = db.cursor()
                if cur.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='messages'").fetchone():
                    cur.execute("SELECT user_id, session_id, channel, direction, text, ts, mode, annotation FROM messages")
                    messages_rows = cur.fetchall()
                if cur.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='alerts_log'").fetchone():
                    cur.execute("SELECT alert_type, channel, pseudo_session_id, created_at FROM alerts_log")
                    alerts_rows = cur.fetchall()
        except Exception:
            messages_rows = []
            alerts_rows = []

    period_msgs = []
    for uid, sid, ch, drc, txt, ts, mode, ann in messages_rows:
        dt = _parse_iso(ts)
        if dt is None or (period_start <= dt <= current_utc):
            period_msgs.append((uid, sid, ch, drc, txt, dt, mode, ann))

    period_alerts = []
    for atype, ch, psid, created_at in alerts_rows:
        dt = _parse_iso(created_at)
        if dt is None or (period_start <= dt <= current_utc):
            period_alerts.append((atype, ch, psid, dt))

    # Активные handoffs из handoffs.db
    active_handoffs_count = 0
    if h_path.exists():
        try:
            h_uri = f"file:{h_path.as_posix()}?mode=ro"
            with sqlite3.connect(h_uri, uri=True) as hdb:
                cur = hdb.cursor()
                if cur.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='handoffs'").fetchone():
                    active_handoffs_count = cur.execute("SELECT COUNT(*) FROM handoffs").fetchone()[0]
        except Exception:
            pass

    # Данные из data/database.json (токены, стоимость, лиды)
    store_data = {}
    if j_path.exists():
        try:
            with open(j_path, "r", encoding="utf-8") as f:
                store_data = json.load(f)
        except Exception:
            store_data = {}

    # 1. Количество диалогов
    if period_msgs:
        dialog_keys = {str(sid or uid) for uid, sid, *_ in period_msgs}
        dialogs_count: int | str = len(dialog_keys)
    else:
        dialogs_count = "Нет данных"

    # 2. Процент ответов «не знаю»
    outbound_msgs = [m for m in period_msgs if m[3] == "outbound" and m[2] in ("website", "telegram")]
    if outbound_msgs:
        idk_count = sum(1 for m in outbound_msgs if _is_idk_response(m[4], m[6]))
        idk_percent: float | str = round(idk_count / len(outbound_msgs) * 100, 1)
    else:
        idk_count = 0
        idk_percent = "Нет данных"

    # 3. Заявки и конверсия
    leads_in_alerts = sum(1 for a in period_alerts if a[0] == "confirmed_lead")
    json_leads = [
        l for l in (store_data.get("leads") or [])
        if (dt := _parse_iso(l.get("createdAt"))) is None or (period_start <= dt <= current_utc)
    ]
    # Если есть данные о диалогах и источниках заявок — считаем конверсию
    if isinstance(dialogs_count, int) and dialogs_count > 0:
        leads_count = max(leads_in_alerts, len(json_leads)) if (leads_in_alerts or json_leads) else 0
        conversion_percent: float | str = round(min(100.0, leads_count / dialogs_count * 100), 1)
    else:
        leads_count = "Нет данных"
        conversion_percent = "Нет данных"

    # 4. Топ-5 намерений (из annotation JSON в analytics.db)
    intent_counter: Counter[str] = Counter()
    for *_, ann in period_msgs:
        if not ann or str(ann).strip() in ("", "null", "None"):
            continue
        try:
            parsed = json.loads(ann) if isinstance(ann, str) else ann
            if isinstance(parsed, dict):
                intent = parsed.get("intent") or parsed.get("category")
                if intent and str(intent).strip():
                    intent_counter[str(intent).strip()] += 1
        except Exception:
            continue

    top_5_intents: list[tuple[str, int]] | str = (
        intent_counter.most_common(5) if intent_counter else "Нет данных"
    )

    # 5. Количество передач менеджеру
    if period_msgs or period_alerts or active_handoffs_count > 0:
        handoff_sessions = {
            str(m[1] or m[0])
            for m in period_msgs
            if m[2] in ("telegram_manager", "manager")
            or any(p in (m[4] or "").lower() for p in ("связаться с менеджером", "/take", "передано менеджеру"))
        }
        handoff_alerts = {str(a[2]) for a in period_alerts if a[0] == "human_request" and a[2]}
        handoffs_total = max(len(handoff_sessions | handoff_alerts), active_handoffs_count)
        handoffs_count: int | str = handoffs_total
    else:
        handoffs_count = "Нет данных"

    # 6. Расход токенов и стоимость OpenAI
    store_analytics = store_data.get("analytics") or {}
    total_tokens = store_analytics.get("totalTokens")
    estimated_cost = store_analytics.get("estimatedCostUsd")
    if isinstance(total_tokens, (int, float)) and total_tokens > 0:
        tokens_info: dict | str = {
            "total_tokens": int(total_tokens),
            "prompt_tokens": int(store_analytics.get("totalPromptTokens") or 0),
            "completion_tokens": int(store_analytics.get("totalCompletionTokens") or 0),
            "estimated_cost_usd": float(estimated_cost or 0.0),
            "scope_note": "накопительно по database.json (понедельный учёт токенов в SQLite не ведётся)",
        }
    else:
        tokens_info = "Нет данных"

    return {
        "period_days": days,
        "period_start_utc": period_start.strftime("%Y-%m-%d %H:%M UTC"),
        "period_end_utc": current_utc.strftime("%Y-%m-%d %H:%M UTC"),
        "total_messages_in_period": len(period_msgs),
        "dialogs_count": dialogs_count,
        "idk_percent": idk_percent,
        "idk_count": idk_count,
        "outbound_count": len(outbound_msgs),
        "leads_count": leads_count,
        "conversion_percent": conversion_percent,
        "top_5_intents": top_5_intents,
        "handoffs_count": handoffs_count,
        "tokens_info": tokens_info,
    }


def format_digest_message(digest: dict) -> str:
    """Форматирует еженедельный дайджест в готовое сообщение для Telegram-чата менеджеров."""
    intents = digest.get("top_5_intents")
    if isinstance(intents, list) and intents:
        intents_lines = "\n".join(
            f"  {idx}. {name} — {cnt}" for idx, (name, cnt) in enumerate(intents, start=1)
        )
    else:
        intents_lines = "  Нет данных (разметка намерений ещё не запускалась)"

    idk_val = digest.get("idk_percent")
    idk_str = (
        f"{idk_val}% ({digest.get('idk_count', 0)} из {digest.get('outbound_count', 0)} ответов)"
        if isinstance(idk_val, (int, float))
        else "Нет данных"
    )

    conv_val = digest.get("conversion_percent")
    conv_str = (
        f"{conv_val}% (заявок: {digest.get('leads_count')})"
        if isinstance(conv_val, (int, float))
        else "Нет данных"
    )

    tokens_info = digest.get("tokens_info")
    if isinstance(tokens_info, dict):
        tokens_str = (
            f"{tokens_info['total_tokens']:,} токенов "
            f"(~${tokens_info['estimated_cost_usd']:.5f} USD; {tokens_info['scope_note']})"
        )
    else:
        tokens_str = "Нет данных"

    return "\n".join(
        [
            "📊 ЕЖЕНЕДЕЛЬНЫЙ ДАЙДЖЕСТ АНАЛИТИКИ WGB",
            f"Период: {digest.get('period_start_utc')} — {digest.get('period_end_utc')}",
            "",
            f"• Количество диалогов: {digest.get('dialogs_count', 'Нет данных')}",
            f"• Процент ответов «не знаю»: {idk_str}",
            f"• Конверсия в заявки: {conv_str}",
            f"• Передач менеджеру (Human Handoff): {digest.get('handoffs_count', 'Нет данных')}",
            f"• Расход токенов и стоимость OpenAI: {tokens_str}",
            "• Топ-5 намерений:",
            intents_lines,
        ]
    )


async def send_digest_to_manager(
    digest_text: str,
    bot=None,
    chat_id: int | str | None = None,
    confirm_send: bool = False,
) -> dict:
    """Отправляет еженедельный дайджест менеджеру только при явном подтверждении (confirm_send=True)."""
    if not confirm_send:
        return {
            "sent": False,
            "reason": "confirmation_required",
            "preview": digest_text,
        }

    target_chat = str(chat_id or os.getenv("MANAGER_CHAT_ID", "")).strip()
    if not target_chat:
        return {"sent": False, "reason": "missing_manager_chat_id", "preview": digest_text}

    if bot is not None:
        await bot.send_message(int(target_chat), digest_text)
        return {"sent": True, "reason": "bot_sent", "chat_id": target_chat}

    auto_enabled = os.getenv("AUTO_DIGEST_ENABLED", "").strip().lower() == "true"
    recipient_confirmed = os.getenv("AUTO_DIGEST_RECIPIENT_CONFIRMED", "").strip().lower() == "true"
    schedule_confirmed = os.getenv("AUTO_DIGEST_SCHEDULE_CONFIRMED", "").strip().lower() == "true"
    token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    if not (auto_enabled and recipient_confirmed and schedule_confirmed and token):
        return {"sent": False, "reason": "auto_digest_disabled_or_unconfirmed", "preview": digest_text}

    url = f"https://api.telegram.org/bot{token}/sendMessage"
    payload = json.dumps({"chat_id": int(target_chat), "text": digest_text}).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        if resp.status != 200:
            return {"sent": False, "reason": f"http_{resp.status}"}
    return {"sent": True, "reason": "telegram_api_sent", "chat_id": target_chat}


async def run_weekly_digest_job(
    days: int = 7,
    bot=None,
    chat_id: int | str | None = None,
    confirm_send: bool = False,
    analytics_db_path: str | Path | None = None,
    handoffs_db_path: str | Path | None = None,
    json_db_path: str | Path | None = None,
) -> dict:
    """Точка запуска еженедельного задания (для cron / Планировщика задач Windows).
    Без явного confirm_send=True и флагов окружения работает в режиме dry-run.
    """
    digest = build_weekly_digest(
        days=days,
        analytics_db_path=analytics_db_path,
        handoffs_db_path=handoffs_db_path,
        json_db_path=json_db_path,
    )
    text = format_digest_message(digest)
    send_result = await send_digest_to_manager(
        text,
        bot=bot,
        chat_id=chat_id,
        confirm_send=confirm_send,
    )
    return {"digest": digest, "text": text, "send_result": send_result}


if __name__ == "__main__":
    import argparse
    import asyncio

    parser = argparse.ArgumentParser(description="Еженедельный дайджест WGB")
    parser.add_argument("--days", type=int, default=7)
    parser.add_argument("--send", action="store_true", help="Отправить (только при включённом AUTO_DIGEST_ENABLED=true)")
    args = parser.parse_args()

    res = asyncio.run(run_weekly_digest_job(days=args.days, confirm_send=args.send))
    print(res["text"])
    print("\nСтатус отправки:", json.dumps(res["send_result"], ensure_ascii=False))
