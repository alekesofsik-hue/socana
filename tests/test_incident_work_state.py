from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from datetime import UTC, datetime, timedelta

from soc_core.bot import strip_work_state, work_state_footer
from soc_core.database import Database
from soc_core.models import KasperskyEvent


class WorkStateFooterTests(unittest.TestCase):
    def test_footer_labels_and_escaping(self) -> None:
        when = datetime(2026, 1, 2, 3, 4, tzinfo=UTC)
        prog = work_state_footer("IN_PROGRESS", "Иван <admin>", when)
        done = work_state_footer("RESOLVED", "Иван <admin>", when)
        self.assertIn("🛠 В работу", prog)
        self.assertIn("✅ Закрыто", done)
        self.assertIn("Иван &lt;admin&gt;", prog)
        self.assertIn("02.01 03:04 UTC", prog)

    def test_strip_roundtrip(self) -> None:
        base = "<b>Алерт</b>\nстрока"
        footer = work_state_footer("RESOLVED", "op", datetime(2026, 1, 1, tzinfo=UTC))
        self.assertEqual(strip_work_state(base + footer), base)
        self.assertEqual(strip_work_state(base), base)
        # Повторная отметка не накапливает футеры.
        marked = base + footer
        again = strip_work_state(marked) + work_state_footer(
            "IN_PROGRESS", "op2", datetime(2026, 1, 2, tzinfo=UTC)
        )
        self.assertEqual(again.count("📌"), 1)


class IncidentStateTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        fd, self.path = tempfile.mkstemp(suffix=".sqlite3")
        os.close(fd)
        self.db = Database(self.path)
        await self.db.init()
        self.now = datetime(2026, 1, 1, tzinfo=UTC)

    async def asyncTearDown(self) -> None:
        await self.db.engine.dispose()
        os.unlink(self.path)

    async def test_set_get_upsert_clear(self) -> None:
        fp = "b" * 64
        self.assertIsNone(await self.db.get_incident_state("acme", fp))

        await self.db.set_incident_state(
            "acme", fp, state="IN_PROGRESS", user_id=1, user_name="Alice", now_utc=self.now
        )
        state, name, when = await self.db.get_incident_state("acme", fp)
        self.assertEqual((state, name), ("IN_PROGRESS", "Alice"))
        self.assertEqual(when, self.now)

        # Upsert: другой пользователь закрывает тот же инцидент.
        later = self.now + timedelta(minutes=5)
        await self.db.set_incident_state(
            "acme", fp, state="RESOLVED", user_id=2, user_name="Bob", now_utc=later
        )
        state, name, when = await self.db.get_incident_state("acme", fp)
        self.assertEqual((state, name, when), ("RESOLVED", "Bob", later))

        await self.db.clear_incident_state("acme", fp)
        self.assertIsNone(await self.db.get_incident_state("acme", fp))

    async def test_org_isolation(self) -> None:
        fp = "c" * 64
        await self.db.set_incident_state(
            "acme", fp, state="RESOLVED", user_id=1, user_name="Alice", now_utc=self.now
        )
        self.assertIsNone(await self.db.get_incident_state("other", fp))
        await self.db.clear_incident_state("other", fp)
        self.assertIsNotNone(await self.db.get_incident_state("acme", fp))


class IncidentMessagesTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        fd, self.path = tempfile.mkstemp(suffix=".sqlite3")
        os.close(fd)
        self.db = Database(self.path)
        await self.db.init()
        self.now = datetime(2026, 1, 1, tzinfo=UTC)
        self.event = KasperskyEvent(
            device="HOST-1",
            event_type="GNRL_EV_VIRUS_FOUND",
            detection_name="Trojan.Win32.Test",
            object_path="C:\\mal.exe",
            sha256="d" * 64,
            result="Обнаружено",
        )
        self.email_id, _ = await self.db.upsert_email("acme", "uid-1", "raw text")
        await self.db.insert_event("acme", self.email_id, self.event)

    async def asyncTearDown(self) -> None:
        await self.db.engine.dispose()
        os.unlink(self.path)

    async def _add_msg(
        self, *, chat_id: int, tg_msg_id: int, email_id: int | None = None,
        fp: str | None = None, seconds: int = 0, text: str = "alert",
    ) -> int:
        return await self.db.add_telegram_message(
            org="acme",
            email_id=email_id if email_id is not None else self.email_id,
            device="HOST-1",
            chat_id=chat_id,
            telegram_message_id=tg_msg_id,
            sent_at_utc=self.now + timedelta(seconds=seconds),
            risk_level="HIGH",
            ai_enabled=False,
            model_used=None,
            llm_fallback=None,
            text_sent=text,
            incident_fingerprint=fp,
        )

    async def test_fingerprint_for_email_matches_event(self) -> None:
        fp = await self.db.get_incident_fingerprint_for_email("acme", self.email_id)
        self.assertEqual(fp, self.event.incident_fingerprint())
        self.assertIsNone(await self.db.get_incident_fingerprint_for_email("other", self.email_id))
        self.assertIsNone(await self.db.get_incident_fingerprint_for_email("acme", 99999))

    async def test_latest_message_per_chat_for_incident(self) -> None:
        fp = self.event.incident_fingerprint()
        await self._add_msg(chat_id=-100, tg_msg_id=1, fp=fp, seconds=0, text="old group")
        await self._add_msg(chat_id=-100, tg_msg_id=2, fp=fp, seconds=60, text="new group")
        await self._add_msg(chat_id=42, tg_msg_id=3, fp=fp, seconds=30, text="owner")
        await self._add_msg(chat_id=-100, tg_msg_id=4, fp="e" * 64, seconds=90, text="other incident")

        rows = await self.db.list_latest_telegram_messages_for_incident("acme", fp)
        by_chat = {chat_id: (tg_id, text) for _pk, chat_id, tg_id, text in rows}
        self.assertEqual(by_chat, {-100: (2, "new group"), 42: (3, "owner")})
        self.assertEqual(await self.db.list_latest_telegram_messages_for_incident("other", fp), [])

    async def test_partial_text_update_keeps_other_fields(self) -> None:
        fp = self.event.incident_fingerprint()
        pk = await self._add_msg(chat_id=-100, tg_msg_id=1, fp=fp)

        # Отметка статуса правит только текст.
        await self.db.update_telegram_message_text("acme", pk, text_sent="alert + footer")
        text, email_id = await self.db.get_telegram_message_text("acme", pk)
        self.assertEqual((text, email_id), ("alert + footer", self.email_id))
        rows = await self.db.list_latest_telegram_messages_for_incident("acme", fp)
        self.assertEqual(rows[0][3], "alert + footer")

        # Повтор инцидента обновляет и метаданные.
        email2, _ = await self.db.upsert_email("acme", "uid-2", "raw 2")
        later = self.now + timedelta(minutes=10)
        await self.db.update_telegram_message_text(
            "acme", pk, text_sent="repeat", email_id=email2, risk_level="CRITICAL", sent_at_utc=later
        )
        text, email_id = await self.db.get_telegram_message_text("acme", pk)
        self.assertEqual((text, email_id), ("repeat", email2))
        history = await self.db.list_telegram_history_for_device(
            org="acme", device="HOST-1", since_utc=self.now, limit=10
        )
        # История возвращает naive-datetime (как её читает бот).
        self.assertEqual(history, [(pk, later.replace(tzinfo=None), "CRITICAL", email2)])

    async def test_messages_for_email_lists_all_copies(self) -> None:
        pk1 = await self._add_msg(chat_id=-100, tg_msg_id=1)
        pk2 = await self._add_msg(chat_id=42, tg_msg_id=2)
        rows = await self.db.list_telegram_messages_for_email("acme", self.email_id)
        self.assertEqual([(r[0], r[1], r[2]) for r in rows], [(pk1, -100, 1), (pk2, 42, 2)])


class IncidentFingerprintMigrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_init_adds_missing_column_and_index(self) -> None:
        fd, path = tempfile.mkstemp(suffix=".sqlite3")
        os.close(fd)
        db = Database(path)
        await db.init()
        await db.engine.dispose()

        # Имитируем «старую» БД: убираем колонку и её индексы.
        with sqlite3.connect(path) as conn:
            indexes = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='telegram_messages'"
            ).fetchall()
            for (name,) in indexes:
                cols = conn.execute(f"PRAGMA index_info({name})").fetchall()
                if any(c[2] == "incident_fingerprint" for c in cols):
                    conn.execute(f"DROP INDEX {name}")
            conn.execute("ALTER TABLE telegram_messages DROP COLUMN incident_fingerprint")
            conn.commit()

        db2 = Database(path)
        try:
            await db2.init()
            email_id, _ = await db2.upsert_email("acme", "uid-m", "raw")
            pk = await db2.add_telegram_message(
                org="acme", email_id=email_id, device="HOST-1", chat_id=-100,
                telegram_message_id=1, sent_at_utc=datetime(2026, 1, 1, tzinfo=UTC),
                risk_level="HIGH", ai_enabled=False, model_used=None, llm_fallback=None,
                text_sent="alert", incident_fingerprint="f" * 64,
            )
            self.assertGreater(pk, 0)
            rows = await db2.list_latest_telegram_messages_for_incident("acme", "f" * 64)
            self.assertEqual(len(rows), 1)
        finally:
            await db2.engine.dispose()
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()