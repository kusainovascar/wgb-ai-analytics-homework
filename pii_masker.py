# -*- coding: utf-8 -*-
"""
pii_masker.py — Единый модуль PII-маскирования и стабильной псевдонимизации
ДО записи любых сообщений в аналитическую SQLite-базу analytics.db.
Логика полностью синхронизирована с services/piiMasker.js.
"""

import hashlib
import hmac
import os
import secrets
from pathlib import Path
import re
from typing import Iterable

LOCAL_KEY_PATH = Path(__file__).resolve().with_name("analytics_pseudonym.key")

NAME_STOPLIST = {
    "не", "нет", "да", "что", "как", "если", "за", "но", "или", "для", "от",
    "указано", "указан", "указана", "отсутствует", "гость", "гостя", "клиент",
    "клиента", "менеджер", "менеджера", "администратор", "оператор", "отель",
    "отеля", "компания", "пожалуйста", "здравствуйте", "привет", "добрый",
    "спасибо", "телефон", "номер", "вопрос", "согласие", "сообщение",
    "wgb", "burabay", "eco", "hotel", "telegram", "email", "whatsapp",
}


def _get_pseudonym_secret() -> str:
    configured = os.getenv("ANALYTICS_PSEUDONYM_SECRET", "").strip()
    if configured:
        if len(configured) < 32:
            raise ValueError("ANALYTICS_PSEUDONYM_SECRET must contain at least 32 characters")
        return configured
    # Same shared key file as Node.js. Never hardcode a public default.
    if not LOCAL_KEY_PATH.exists():
        try:
            fd = os.open(str(LOCAL_KEY_PATH), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "w", encoding="utf-8") as out:
                out.write(secrets.token_hex(32))
    secret = LOCAL_KEY_PATH.read_text(encoding="utf-8").strip()
    if len(secret) < 32:
        raise ValueError("Invalid analytics_pseudonym.key")
    return secret


def _stable_hmac_hex(prefix: str, raw_value) -> str:
    if raw_value is None:
        return f"{prefix}_anonymous"
    normalized = str(raw_value).strip()
    if not normalized:
        return f"{prefix}_anonymous"
    secret = _get_pseudonym_secret().encode("utf-8")
    payload = f"{prefix}:{normalized}".encode("utf-8")
    digest = hmac.new(secret, payload, hashlib.sha256).hexdigest()[:12]
    return f"{prefix}_{digest}"


def pseudonymize_user_id(user_id) -> str:
    """Стабильная необратимая псевдонимизация идентификатора пользователя."""
    return _stable_hmac_hex("usr", user_id)


def pseudonymize_session_id(session_id) -> str | None:
    """Стабильная необратимая псевдонимизация идентификатора сессии."""
    if session_id is None:
        return None
    normalized = str(session_id).strip()
    if not normalized:
        return None
    return _stable_hmac_hex("ses", normalized)


def _format_masked_phone(raw_match: str) -> str:
    digits = re.sub(r"\D", "", raw_match)
    if not (10 <= len(digits) <= 15):
        return raw_match
    return f"+7 *** ***-**-{digits[-2:]}"


def _is_likely_name_token(word: str) -> bool:
    if not word or not (2 <= len(word) <= 32):
        return False
    return word.lower() not in NAME_STOPLIST


def mask_pii(raw_text: str, extra_names: Iterable[str] | None = None) -> str:
    """Маскирование телефонов (+7 *** ***-**-12), email ([EMAIL]), имён ([ИМЯ]), ID и секретов."""
    if not isinstance(raw_text, str):
        return ""
    text = raw_text

    # 1. API-ключи и Bearer-токены
    text = re.sub(r"sk-[a-zA-Z0-9_-]{15,}", "[REDACTED_API_KEY]", text)
    text = re.sub(r"Bearer\s+[a-zA-Z0-9_\-.]+", "Bearer [REDACTED_TOKEN]", text, flags=re.IGNORECASE)

    # 2. Email -> [EMAIL] (до маскирования @username, чтобы не ломать домен email)
    text = re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "[EMAIL]", text)

    # 3. Служебные Telegram ID и ссылки внутри текста
    text = re.sub(
        r"(Клиент\s+ID|Telegram\s+ID|ID\s+клиента|ID\s+пользователя)\s*:\s*\d+",
        r"\1: [ID]",
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(r"/(take|close)\s+\d+", r"/\1 [ID]", text, flags=re.IGNORECASE)
    text = re.sub(r"https?://t\.me/[A-Za-z0-9_]{3,}", "https://t.me/[USERNAME]", text, flags=re.IGNORECASE)
    text = re.sub(r"(^|[\s(])@(?!hotel_eco_bot\b)[A-Za-z0-9_]{5,}", r"\1@[USERNAME]", text)

    # 4. Телефоны -> +7 *** ***-**-12 (только последние 2 цифры)
    text = re.sub(
        r"(?:(?:\+|00)[1-9]\d{0,2}|(?<![0-9A-Za-z_])[78])(?:[\s().-]*\d){9,13}(?![0-9A-Za-z_])",
        lambda m: _format_masked_phone(m.group(0)),
        text,
    )
    text = re.sub(
        r"((?:тел(?:ефон)?|по\s+номеру|номер(?:у)?(?:\s+телефона)?)\s*[:\-]?\s*)([+\d][\d\s().-]{8,16}\d)",
        lambda m: (
            f"{m.group(1)}{_format_masked_phone(m.group(2))}"
            if 10 <= len(re.sub(r"\D", "", m.group(2))) <= 15
            else m.group(0)
        ),
        text,
        flags=re.IGNORECASE,
    )

    # 5. Имена в надёжном контексте -> [ИМЯ]
    def _replace_name(match: re.Match) -> str:
        prefix = match.group(1)
        candidate = match.group(2)
        words = re.split(r"[ \t]+", candidate.strip())
        if all(_is_likely_name_token(w) for w in words):
            return f"{prefix}[ИМЯ]"
        return match.group(0)

    text = re.sub(
        r"((?:меня[ \t]+зовут|мо[её][ \t]+имя(?:[ \t]*[—:-])?|имя(?:[ \t]+клиента|[ \t]+гостя)?[ \t]*:|гость[ \t]*:|клиент[ \t]*:|контактное[ \t]+лицо[ \t]*:|заявка[ \t]+от|обращение[ \t]+от|спасибо,)[ \t]+)([А-ЯЁA-Z][а-яёa-zА-ЯЁA-Z-]{1,30}(?:[ \t]+[А-ЯЁA-Z][а-яёa-zА-ЯЁA-Z-]{1,30})?)",
        _replace_name,
        text,
        flags=re.IGNORECASE,
    )

    if extra_names:
        for raw_name in extra_names:
            if not isinstance(raw_name, str):
                continue
            trimmed = raw_name.strip()
            if len(trimmed) >= 2 and _is_likely_name_token(trimmed):
                escaped = re.escape(trimmed)
                text = re.sub(rf"(?<!\w){escaped}(?!\w)", "[ИМЯ]", text, flags=re.IGNORECASE)

    return text


def detect_pii_findings(raw_text: str) -> list[str]:
    """Проверка текста на наличие немаскированных PII (для аудита)."""
    if not isinstance(raw_text, str) or not raw_text:
        return []
    findings: list[str] = []
    if re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", raw_text):
        findings.append("email")
    if re.search(
        r"(?:(?:\+|00)[1-9]\d{0,2}|(?<![0-9A-Za-z_])[78])(?:[\s().-]*\d){9,13}(?![0-9A-Za-z_])",
        raw_text,
    ):
        findings.append("phone")
    if re.search(r"sk-[a-zA-Z0-9_-]{15,}", raw_text):
        findings.append("api_key")
    return findings
