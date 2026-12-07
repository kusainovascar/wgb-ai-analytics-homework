# -*- coding: utf-8 -*-
"""
scripts/migrate_historical_pii.py
Скрипт безопасной миграции и обезличивания исторических записей в analytics.db и data/database.json.
По умолчанию работает в режиме --dry-run (на копиях или read-only), оригиналы НЕ изменяет.

Режимы:
  python scripts/migrate_historical_pii.py --test-copy <backup_dir> <migrated_copy_dir>
      Создаёт мигрированные копии в <migrated_copy_dir> и проверяет сохранность связей и отсутствие PII.
  python scripts/migrate_historical_pii.py --apply   (ТОЛЬКО после явного подтверждения владельца!)
"""

import argparse
import os
import secrets
from datetime import datetime, timezone
import json
import shutil
import sqlite3
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

from pii_masker import (
    detect_pii_findings,
    mask_pii,
    pseudonymize_session_id,
    pseudonymize_user_id,
)


def migrate_analytics_db(db_path: Path) -> dict:
    """Псевдонимизирует исторические user_id/session_id и маскирует PII в тексте, сохраняя связи."""
    with sqlite3.connect(db_path) as db:
        db.execute("PRAGMA busy_timeout = 5000;")
        rows = db.execute(
            "SELECT id, user_id, session_id, channel, direction, text FROM messages ORDER BY id"
        ).fetchall()

        before_count = len(rows)
        before_groups = len({(r[2] or r[1], r[3]) for r in rows})

        updated_rows = 0
        for row_id, uid, sid, ch, _dir, txt in rows:
            new_uid = uid if str(uid).startswith("usr_") else pseudonymize_user_id(uid)
            raw_sid = sid or (f"tg_{uid}" if str(ch).startswith("telegram") else None)
            if raw_sid is None:
                new_sid = None
            elif str(raw_sid).startswith("ses_"):
                new_sid = raw_sid
            else:
                new_sid = pseudonymize_session_id(raw_sid)

            new_txt = mask_pii(txt)
            if new_uid != uid or new_sid != sid or new_txt != txt:
                db.execute(
                    "UPDATE messages SET user_id = ?, session_id = ?, text = ? WHERE id = ?",
                    (new_uid, new_sid, new_txt, row_id),
                )
                updated_rows += 1

        db.commit()

        after_rows = db.execute(
            "SELECT id, user_id, session_id, channel, text FROM messages ORDER BY id"
        ).fetchall()
        after_count = len(after_rows)
        after_groups = len({(r[2] or r[1], r[3]) for r in after_rows})

        remaining_raw_ids = [
            r[0] for r in after_rows
            if not str(r[1]).startswith("usr_") or (r[2] is not None and not str(r[2]).startswith("ses_"))
        ]
        remaining_text_pii = [
            (r[0], detect_pii_findings(r[4]))
            for r in after_rows
            if detect_pii_findings(r[4])
        ]

    return {
        "before_count": before_count,
        "after_count": after_count,
        "before_dialog_groups": before_groups,
        "after_dialog_groups": after_groups,
        "updated_rows": updated_rows,
        "remaining_raw_ids": remaining_raw_ids,
        "remaining_text_pii": remaining_text_pii,
        "links_preserved": (before_count == after_count and before_groups == after_groups),
    }


def migrate_database_json(json_path: Path) -> dict:
    """Обезличивает исторические диалоги в копии data/database.json, сохраняя структуру и связи."""
    with open(json_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    lead_names = [l.get("name") for l in (data.get("leads") or []) if l.get("name")]
    masked_messages = 0
    pseudonymized_dialogs = 0

    dialogs = data.get("dialogs") or {}
    before_dialogs = len(dialogs)
    for sid, dialog in dialogs.items():
        vid = dialog.get("visitorId")
        if vid and not str(vid).startswith("usr_"):
            dialog["visitorId"] = pseudonymize_user_id(vid)
            pseudonymized_dialogs += 1
        for msg in dialog.get("messages") or []:
            content = msg.get("content")
            if isinstance(content, str):
                cleaned = mask_pii(content, extra_names=lead_names)
                if cleaned != content:
                    msg["content"] = cleaned
                    masked_messages += 1

    # Псевдонимизируем uniqueVisitors в analytics, сохраняя количество
    analytics = data.get("analytics") or {}
    if isinstance(analytics.get("uniqueVisitors"), list):
        analytics["uniqueVisitors"] = [
            v if str(v).startswith("usr_") else pseudonymize_user_id(v)
            for v in analytics["uniqueVisitors"]
        ]

    # Исторические лиды также содержат PII, часто в структурных полях.
    # Маскируем на явном разрешении владельца; контакты сохраняются только в резервной копии.
    masked_leads = 0
    for lead in data.get("leads") or []:
        changed = False
        if lead.get("name"):
            lead["name"] = "[ИМЯ]"
            changed = True
        for field in ("phone", "email"):
            if lead.get(field):
                lead[field] = mask_pii(str(lead[field]), extra_names=lead_names)
                changed = True
        for field in ("company", "wishes", "summary"):
            if isinstance(lead.get(field), str):
                cleaned = mask_pii(lead[field], extra_names=lead_names)
                if cleaned != lead[field]:
                    changed = True
                    lead[field] = cleaned
        if changed:
            masked_leads += 1

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

    remaining_dialog_pii = []
    for sid, dialog in dialogs.items():
        for msg in dialog.get("messages") or []:
            fnd = detect_pii_findings(msg.get("content", ""))
            if fnd:
                remaining_dialog_pii.append((sid, fnd))

    return {
        "before_dialogs": before_dialogs,
        "after_dialogs": len(dialogs),
        "pseudonymized_dialogs": pseudonymized_dialogs,
        "masked_messages": masked_messages,
        "remaining_dialog_pii": remaining_dialog_pii,
        "leads_count_preserved": len(data.get("leads") or []),
        "masked_leads": masked_leads,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Миграция исторических PII на копии БД")
    parser.add_argument("--test-copy", nargs=2, metavar=("BACKUP_DIR", "OUT_DIR"))
    parser.add_argument("--apply", action="store_true", help="Применить к рабочим БД (требует подтверждения)")
    args = parser.parse_args()

    if args.test_copy:
        backup_dir = Path(args.test_copy[0])
        out_dir = Path(args.test_copy[1])
        out_dir.mkdir(parents=True, exist_ok=True)

        a_copy = out_dir / "analytics.db"
        j_copy = out_dir / "database.json"
        shutil.copy2(backup_dir / "analytics.db", a_copy)
        shutil.copy2(backup_dir / "database.json", j_copy)

        a_res = migrate_analytics_db(a_copy)
        j_res = migrate_database_json(j_copy)
        print(json.dumps({"analytics_db_copy": a_res, "database_json_copy": j_res}, ensure_ascii=False, indent=2))
        return

    if args.apply:
        # Пользователь разрешил обработку исторических PII. Для целостности
        # требуется остановить сервер и Telegram до запуска этого скрипта.
        source_db = BASE_DIR / "analytics.db"
        source_json = BASE_DIR / "data" / "database.json"
        if not source_db.is_file() or not source_json.is_file():
            raise SystemExit("Остановка: analytics.db или data/database.json не найден.")
        backup_dir = BASE_DIR / "backups" / (
            datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_") + secrets.token_hex(4)
        )
        backup_dir.mkdir(parents=True, exist_ok=False)
        try:
            os.chmod(backup_dir, 0o700)
        except OSError:
            pass
        backup_db = backup_dir / "analytics.db"
        backup_json = backup_dir / "database.json"
        with sqlite3.connect(source_db) as src, sqlite3.connect(backup_db) as dst:
            src.backup(dst)  # включая подтверждённые WAL-страницы
        shutil.copy2(source_json, backup_json)
        try:
            os.chmod(backup_db, 0o600)
            os.chmod(backup_json, 0o600)
        except OSError:
            pass

        # Предварительная проверка на копиях (не затрагиваем рабочую базу).
        verify_dir = backup_dir / "verified_copy"
        verify_dir.mkdir()
        verify_db = verify_dir / "analytics.db"
        verify_json = verify_dir / "database.json"
        shutil.copy2(backup_db, verify_db)
        shutil.copy2(backup_json, verify_json)
        dry_a = migrate_analytics_db(verify_db)
        dry_j = migrate_database_json(verify_json)
        if not dry_a["links_preserved"] or dry_a["remaining_raw_ids"] or dry_a["remaining_text_pii"] or dry_j["remaining_dialog_pii"]:
            raise SystemExit("Проверка копии не пройдена. Оригиналы не изменены. Резервная копия: " + str(backup_dir))

        # Сначала мигрируем SQLite, затем JSON. При сбое восстанавливаем
        # исходные файлы из подтверждённой резервной копии.
        try:
            actual_a = migrate_analytics_db(source_db)
            actual_j = migrate_database_json(source_json)
            if actual_a["remaining_raw_ids"] or actual_a["remaining_text_pii"] or actual_j["remaining_dialog_pii"]:
                raise RuntimeError("Проверка после миграции не пройдена")
        except Exception:
            with sqlite3.connect(backup_db) as src, sqlite3.connect(source_db) as dst:
                src.backup(dst)
            shutil.copy2(backup_json, source_json)
            raise
        print(json.dumps({
            "applied": True, "backup_dir": str(backup_dir),
            "analytics": actual_a, "json": actual_j,
            "warning": "Резервная копия содержит исходные PII. Храните её защищённо."
        }, ensure_ascii=False, indent=2))
        return

    # По умолчанию — безопасная read-only проверка
    with sqlite3.connect(f"file:{(BASE_DIR / 'analytics.db').as_posix()}?mode=ro", uri=True) as db:
        rows = db.execute("SELECT id, user_id, session_id FROM messages").fetchall()
        raw = [r[0] for r in rows if not str(r[1]).startswith("usr_") or (r[2] and not str(r[2]).startswith("ses_"))]
    print(json.dumps({"dry_run_analytics_raw_id_rows": raw}, ensure_ascii=False))


if __name__ == "__main__":
    main()
