# -*- coding: utf-8 -*-
"""
analytics/app.py - Локальная панель аналитики диалогов WGB (Сайт и Telegram) на Streamlit.
Источник данных: SQLite-база analytics.db (открывается в режиме read-only).
"""

import asyncio
import os
import re
import sqlite3
import sys
from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st

# Путь к базам данных и корневым модулям
BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from digest_service import (
    build_weekly_digest,
    format_digest_message,
    send_digest_to_manager,
)
from pii_masker import mask_pii

# Настройка страницы
st.set_page_config(
    page_title="WGB Analytics | Аналитика диалогов",
    page_icon="🏨",
    layout="wide",
    initial_sidebar_state="expanded",
)

ANALYTICS_DB_PATH = BASE_DIR / os.getenv("ANALYTICS_DB_PATH", "analytics.db")
HANDOFFS_DB_PATH = BASE_DIR / "handoffs.db"


def mask_sensitive_data(text: str) -> str:
    """Единое маскирование персональных данных: телефоны (+7 *** ***-**-12), [EMAIL], [ИМЯ], API-ключи."""
    return mask_pii(text)


def mask_user_id(val) -> str:
    """Маскирование идентификатора пользователя."""
    if not val:
        return "Не указан"
    s = str(val).strip()
    if s.isdigit() and len(s) >= 6:
        # Telegram ID -> маскируем середину
        return f"{s[:2]}***{s[-2:]}"
    if s.startswith("tg_") and len(s) > 5:
        return f"tg_{s[3:5]}***{s[-2:]}"
    if len(s) > 8:
        return f"{s[:4]}...{s[-3:]}"
    return s


@st.cache_data(ttl=10)
def load_data():
    """Загрузка данных из analytics.db в режиме read-only (URI mode=ro)."""
    if not ANALYTICS_DB_PATH.exists():
        return pd.DataFrame(), {}

    handoff_map = {}
    if HANDOFFS_DB_PATH.exists():
        try:
            h_uri = f"file:{HANDOFFS_DB_PATH.as_posix()}?mode=ro"
            with sqlite3.connect(h_uri, uri=True) as hdb:
                h_rows = hdb.execute("SELECT user_id, status, manager_name FROM handoffs").fetchall()
                for uid, status, mname in h_rows:
                    handoff_map[str(uid)] = {"status": status, "manager_name": mname}
        except Exception:
            pass

    db_uri = f"file:{ANALYTICS_DB_PATH.as_posix()}?mode=ro"
    try:
        with sqlite3.connect(db_uri, uri=True) as db:
            cursor = db.cursor()
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='messages'")
            if not cursor.fetchone():
                return pd.DataFrame(), handoff_map

            df = pd.read_sql_query("SELECT * FROM messages", db)
    except Exception as e:
        st.error(f"Ошибка чтения analytics.db: {e}")
        return pd.DataFrame(), handoff_map

    if df.empty:
        return df, handoff_map

    # Гарантируем наличие всех полей
    expected_cols = ["id", "user_id", "session_id", "channel", "direction", "text", "ts", "mode", "annotation"]
    for col in expected_cols:
        if col not in df.columns:
            df[col] = None

    # Преобразуем дату и время
    df["ts_dt"] = pd.to_datetime(df["ts"], errors="coerce")
    df["date"] = df["ts_dt"].dt.date
    df["hour"] = df["ts_dt"].dt.hour
    df["week"] = df["ts_dt"].dt.to_period("W").astype(str)

    # Приводим типы
    df["user_id"] = df["user_id"].astype(str)
    df["session_id"] = df["session_id"].fillna(df["user_id"]).astype(str)
    df["channel"] = df["channel"].fillna("unknown")
    df["direction"] = df["direction"].fillna("inbound")
    df["mode"] = df["mode"].fillna("openai")
    df["annotation_status"] = df["annotation"].apply(
        lambda x: "Размечено" if pd.notna(x) and str(x).strip() not in ("", "null", "None") else "Не размечено"
    )

    # Определение признака Human Handoff для каждого сообщения
    def detect_handoff(row):
        uid = str(row["user_id"])
        if uid in handoff_map:
            return True
        ch = str(row.get("channel", ""))
        if "manager" in ch.lower():
            return True
        txt = str(row.get("text", "")).lower()
        if "связаться с менеджером" in txt or "/take" in txt or "передано менеджеру" in txt:
            return True
        return False

    df["is_handoff"] = df.apply(detect_handoff, axis=1)

    return df, handoff_map


# -------------------------------------------------------------
# Боковая панель: фильтры и настройки
# -------------------------------------------------------------
st.sidebar.title("🏨 Фильтры аналитики")

df_raw, handoffs = load_data()

if df_raw.empty:
    st.title("🏨 Аналитическая панель BURABAY ECO HOTEL (WGB)")
    st.info("База данных `analytics.db` пуста или таблица `messages` пока не содержит записей.")
    st.stop()

# Фильтр по дате
min_date = df_raw["date"].dropna().min()
max_date = df_raw["date"].dropna().max()
if pd.isna(min_date) or pd.isna(max_date):
    min_date = datetime.utcnow().date()
    max_date = datetime.utcnow().date()

date_range = st.sidebar.date_input(
    "Период",
    value=(min_date, max_date),
    min_value=min_date,
    max_value=max_date,
)

# Фильтр по каналу
all_channels = sorted(list(df_raw["channel"].dropna().unique()))
sel_channels = st.sidebar.multiselect("Канал коммуникации", all_channels, default=all_channels)

# Фильтр по направлению
all_dirs = sorted(list(df_raw["direction"].dropna().unique()))
sel_dirs = st.sidebar.multiselect("Направление", all_dirs, default=all_dirs)

# Фильтр по режиму ИИ
all_modes = sorted(list(df_raw["mode"].dropna().unique()))
sel_modes = st.sidebar.multiselect("Режим ответа (mode)", all_modes, default=all_modes)

# Фильтр по статусу разметки
all_annot = ["Все", "Размечено", "Не размечено"]
sel_annot = st.sidebar.selectbox("Статус разметки", all_annot, index=0)

# Маскирование персональных данных
hide_pii = st.sidebar.checkbox("Скрывать персональные данные (PII)", value=True)

# Кнопка обновления
if st.sidebar.button("🔄 Обновить данные"):
    st.cache_data.clear()
    st.rerun()

# Применение фильтров к датафрейму
df = df_raw.copy()

if isinstance(date_range, tuple) and len(date_range) == 2:
    start_d, end_d = date_range
    df = df[(df["date"] >= start_d) & (df["date"] <= end_d)]
elif isinstance(date_range, tuple) and len(date_range) == 1:
    df = df[df["date"] == date_range[0]]

if sel_channels:
    df = df[df["channel"].isin(sel_channels)]
else:
    df = df.iloc[0:0]

if sel_dirs:
    df = df[df["direction"].isin(sel_dirs)]
else:
    df = df.iloc[0:0]

if sel_modes:
    df = df[df["mode"].isin(sel_modes)]
else:
    df = df.iloc[0:0]

if sel_annot != "Все":
    df = df[df["annotation_status"] == sel_annot]


# -------------------------------------------------------------
# Расчет основных KPI
# -------------------------------------------------------------
st.title("🏨 Аналитическая панель BURABAY ECO HOTEL (WGB)")
st.caption("Единая аналитика обращений сайта и Telegram-бота `@hotel_eco_bot`")

if df.empty:
    st.warning("По выбранным фильтрам записи не найдены.")
else:
    # Диалог = уникальный session_id (или user_id, если session_id пуст)
    total_dialogs = df["session_id"].nunique()
    total_users = df["user_id"].nunique()
    total_messages = len(df)
    inbound_msgs = len(df[df["direction"] == "inbound"])
    outbound_msgs = len(df[df["direction"] == "outbound"])
    website_msgs = len(df[df["channel"] == "website"])
    telegram_msgs = len(df[df["channel"] == "telegram"])

    # Диалоги с передачей менеджеру
    handoff_sessions = df[df["is_handoff"]]["session_id"].nunique()
    handoff_rate = (handoff_sessions / total_dialogs * 100) if total_dialogs > 0 else 0

    kpi_col1, kpi_col2, kpi_col3, kpi_col4 = st.columns(4)
    with kpi_col1:
        st.metric("💬 Всего диалогов", total_dialogs)
        st.metric("📥 Входящие сообщения", inbound_msgs)
    with kpi_col2:
        st.metric("👥 Уникальные пользователи", total_users)
        st.metric("📤 Исходящие ответы", outbound_msgs)
    with kpi_col3:
        st.metric("✉️ Всего сообщений", total_messages)
        st.metric("🌐 Обращения: Сайт", website_msgs)
    with kpi_col4:
        st.metric("👨‍💼 Human Handoff (диалоги)", handoff_sessions)
        st.metric("✈️ Обращения: Telegram", telegram_msgs)

    st.write(f"**Доля обращений к менеджеру (Handoff Rate):** `{handoff_rate:.1f}%`")
    st.divider()

# -------------------------------------------------------------
# Вкладки: Графики, Диалоги, Таблица и Дайджест
# -------------------------------------------------------------
tab_charts, tab_dialogs, tab_raw, tab_digest = st.tabs([
    "📊 Аналитические графики",
    "💬 Просмотр диалогов",
    "📋 Таблица данных",
    "📨 Еженедельный дайджест",
])

with tab_charts:
    if df.empty:
        st.info("Нет данных для отображения графиков.")
    else:
        gcol1, gcol2 = st.columns(2)

        with gcol1:
            st.subheader("📅 Динамика сообщений по дням")
            daily = df.groupby(["date", "channel"]).size().unstack(fill_value=0)
            st.bar_chart(daily)

            st.subheader("🌐 Сравнение каналов (Сайт vs Telegram)")
            ch_dist = df["channel"].value_counts()
            st.bar_chart(ch_dist)

            st.subheader("⏰ Активность по часам (UTC)")
            hourly = df["hour"].value_counts().sort_index()
            st.line_chart(hourly)

        with gcol2:
            st.subheader("📆 Динамика сообщений по неделям")
            weekly = df.groupby(["week", "channel"]).size().unstack(fill_value=0)
            st.bar_chart(weekly)

            st.subheader("🔄 Входящие и исходящие сообщения")
            dir_dist = df["direction"].value_counts()
            st.bar_chart(dir_dist)

            st.subheader("🤖 Распределение режимов ИИ (mode)")
            mode_dist = df["mode"].value_counts()
            st.bar_chart(mode_dist)


with tab_dialogs:
    st.subheader("История переписки по диалогам")

    if df.empty:
        st.info("Нет диалогов для просмотра.")
    else:
        # Выбор канала
        dialog_channels = ["Все"] + sorted(list(df["channel"].unique()))
        selected_diag_channel = st.selectbox("Фильтр по каналу в диалогах", dialog_channels, index=0)

        d_filtered = df if selected_diag_channel == "Все" else df[df["channel"] == selected_diag_channel]

        # Список сессий
        session_list = sorted(list(d_filtered["session_id"].unique()))

        if not session_list:
            st.info("Нет активных сессий.")
        else:
            col_sel, col_info = st.columns([2, 1])
            with col_sel:
                active_session = st.selectbox("Выберите сессию / диалог", session_list)
            with col_info:
                search_query = st.text_input("🔍 Поиск по тексту сообщения", "")

            # Выборка сообщений сессии в хронологическом порядке
            session_msgs = d_filtered[d_filtered["session_id"] == active_session].sort_values(by="ts_dt")

            if search_query.strip():
                session_msgs = session_msgs[session_msgs["text"].str.contains(search_query.strip(), case=False, na=False)]

            st.caption(f"Найдено сообщений: {len(session_msgs)}")

            for _, msg in session_msgs.iterrows():
                direction = msg["direction"]
                raw_text = msg["text"]
                display_text = mask_sensitive_data(raw_text) if hide_pii else raw_text
                time_str = str(msg["ts"])[:19]
                channel = msg["channel"]
                mode_str = f" [режим: {msg['mode']}]" if pd.notna(msg.get("mode")) and msg["mode"] else ""

                if direction == "inbound":
                    with st.chat_message("user"):
                        st.markdown(f"**Клиент** `({channel} | {time_str})`")
                        st.write(display_text)
                elif "manager" in str(channel).lower():
                    with st.chat_message("human"):
                        st.markdown(f"**Менеджер WGB** `({time_str})`")
                        st.write(display_text)
                else:
                    with st.chat_message("assistant"):
                        st.markdown(f"**ИИ-ассистент** `({channel}{mode_str} | {time_str})`")
                        st.write(display_text)


with tab_raw:
    st.subheader("Таблица сообщений")
    if df.empty:
        st.info("Таблица пуста.")
    else:
        view_df = df[["id", "user_id", "session_id", "channel", "direction", "text", "ts", "mode", "annotation_status"]].copy()
        if hide_pii:
            view_df["text"] = view_df["text"].apply(mask_sensitive_data)
            view_df["user_id"] = view_df["user_id"].apply(mask_user_id)

        st.dataframe(view_df, width="stretch")

with tab_digest:
    st.subheader("📨 Еженедельный отчёт (дайджест) для менеджера")
    digest_days = st.number_input("Период отчёта (дней)", min_value=1, max_value=90, value=7, step=1)
    digest_data = build_weekly_digest(days=int(digest_days))
    digest_text = format_digest_message(digest_data)

    dcol1, dcol2, dcol3 = st.columns(3)
    with dcol1:
        st.metric("💬 Диалоги за период", str(digest_data["dialogs_count"]))
        idk_disp = f"{digest_data['idk_percent']}%" if isinstance(digest_data["idk_percent"], (int, float)) else "Нет данных"
        st.metric("❓ Ответы «не знаю» / fallback", idk_disp)
    with dcol2:
        conv_disp = f"{digest_data['conversion_percent']}%" if isinstance(digest_data["conversion_percent"], (int, float)) else "Нет данных"
        st.metric("🎯 Конверсия в заявки", conv_disp)
        st.metric("👨‍💼 Передачи менеджеру", str(digest_data["handoffs_count"]))
    with dcol3:
        t_info = digest_data["tokens_info"]
        tok_disp = f"{t_info['total_tokens']:,}" if isinstance(t_info, dict) else "Нет данных"
        cost_disp = f"${t_info['estimated_cost_usd']:.5f}" if isinstance(t_info, dict) else "Нет данных"
        st.metric("🔢 Токены OpenAI (store)", tok_disp)
        st.metric("💵 Оценка стоимости (USD)", cost_disp)

    st.markdown("**Предварительный текст сообщения для Telegram:**")
    st.code(digest_text, language="text")

    confirm_real_send = st.checkbox(
        "Подтверждаю отправку дайджеста в реальный Telegram-чат менеджеров (требует AUTO_DIGEST_ENABLED=true)",
        value=False,
    )
    if st.button("Отправить дайджест менеджеру"):
        res = asyncio.run(send_digest_to_manager(digest_text, confirm_send=confirm_real_send))
        if res.get("sent"):
            st.success("Дайджест отправлен в Telegram-чат менеджеров.")
        else:
            st.info(f"Реальная отправка не выполнена ({res.get('reason')}). Предварительный текст сформирован выше.")

st.markdown("---")
st.caption("BURABAY ECO HOTEL | Аналитический модуль v2.0 | Доступ только для локального пользователя (127.0.0.1)")
