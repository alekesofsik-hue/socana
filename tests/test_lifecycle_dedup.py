from __future__ import annotations

import os
import tempfile
import unittest
from datetime import UTC, datetime, timedelta

from soc_core.database import Database


class LifecycleDedupTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        fd, self.path = tempfile.mkstemp(suffix=".sqlite3")
        os.close(fd)
        self.db = Database(self.path)
        await self.db.init()

    async def asyncTearDown(self) -> None:
        await self.db.engine.dispose()
        os.unlink(self.path)

    async def _send(
        self, *, status: str, seconds: int, org: str = "acme", delivered: bool = True
    ) -> tuple[bool, int]:
        now = datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=seconds)
        send, count, _reason = await self.db.should_send_alert(
            org,
            fingerprint="a" * 64,
            now_utc=now,
            window_seconds=600,
            repeat_threshold=3,
            email_id=seconds + 1,
            status=status,
        )
        # Имитируем доставку в Telegram: только она включает анти-спам окно.
        if send and delivered:
            await self.db.confirm_alert_sent(org, "a" * 64, now, status)
        return send, count

    async def test_repeats_suppressed_but_lifecycle_transitions_sent(self) -> None:
        self.assertEqual(await self._send(status="UNKNOWN", seconds=0), (True, 1))
        self.assertEqual(await self._send(status="UNKNOWN", seconds=10), (False, 2))

        # Resolution is useful and must be delivered immediately.
        self.assertEqual(await self._send(status="REMOVED", seconds=20), (True, 3))
        self.assertEqual(await self._send(status="REMOVED", seconds=30), (False, 4))

        # A weaker UNKNOWN observation must not regress the terminal state.
        self.assertEqual(await self._send(status="UNKNOWN", seconds=40), (False, 5))

        # Explicit active state after remediation is a meaningful recurrence.
        self.assertEqual(await self._send(status="ACTIVE", seconds=50), (True, 6))

    async def test_same_incident_in_another_org_is_not_suppressed(self) -> None:
        self.assertEqual(await self._send(status="UNKNOWN", seconds=0, org="acme"), (True, 1))
        self.assertEqual(await self._send(status="UNKNOWN", seconds=10, org="acme"), (False, 2))
        # Другая организация видит тот же fingerprint впервые.
        self.assertEqual(await self._send(status="UNKNOWN", seconds=10, org="other"), (True, 1))

    async def test_failed_delivery_does_not_swallow_alert(self) -> None:
        # Telegram упал: доставке не было подтверждения.
        self.assertEqual(await self._send(status="UNKNOWN", seconds=0, delivered=False), (True, 1))
        # Следующее наблюдение в том же окне обязано снова попытаться отправить алерт.
        self.assertEqual(await self._send(status="UNKNOWN", seconds=10, delivered=False), (True, 2))
        # После успешной доставки повторы снова подавляются.
        self.assertEqual(await self._send(status="UNKNOWN", seconds=20), (True, 3))
        self.assertEqual(await self._send(status="UNKNOWN", seconds=30), (False, 4))

    async def test_dedup_reasons_new_repeat_window(self) -> None:
        base = datetime(2026, 1, 1, tzinfo=UTC)

        async def reason_at(seconds: int) -> tuple[bool, str]:
            send, _count, reason = await self.db.should_send_alert(
                "acme",
                fingerprint="a" * 64,
                now_utc=base + timedelta(seconds=seconds),
                window_seconds=600,
                repeat_threshold=3,
                email_id=seconds + 1,
                status="UNKNOWN",
            )
            if send:
                await self.db.confirm_alert_sent(
                    "acme", "a" * 64, base + timedelta(seconds=seconds), "UNKNOWN"
                )
            return send, reason

        # Непрерывный бёрст (наблюдения каждые 300с при окне 600с):
        # после порога повторов алерт обновляется редактированием, не новым сообщением.
        self.assertEqual(await reason_at(0), (True, "new"))
        self.assertEqual(await reason_at(300), (False, "suppressed"))
        self.assertEqual(await reason_at(600), (False, "suppressed"))
        self.assertEqual(await reason_at(900), (True, "repeat"))
        # Пауза больше окна — это уже новый алерт сообщением.
        self.assertEqual(await reason_at(1600), (True, "window"))


class TenantIsolationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        fd, self.path = tempfile.mkstemp(suffix=".sqlite3")
        os.close(fd)
        self.db = Database(self.path)
        await self.db.init()

    async def asyncTearDown(self) -> None:
        await self.db.engine.dispose()
        os.unlink(self.path)

    async def test_same_hostname_exists_independently_per_org(self) -> None:
        await self.db.ensure_asset("acme", "PC-01")
        await self.db.ensure_asset("other", "PC-01")

        acme_assets = await self.db.list_assets("acme")
        other_assets = await self.db.list_assets("other")
        self.assertEqual([hostname for hostname, _ in acme_assets], ["PC-01"])
        self.assertEqual([hostname for hostname, _ in other_assets], ["PC-01"])

        acme_asset = await self.db.get_asset_by_hostname("acme", "PC-01")
        other_asset = await self.db.get_asset_by_hostname("other", "PC-01")
        self.assertIsNotNone(acme_asset)
        self.assertIsNotNone(other_asset)
        self.assertNotEqual(acme_asset[0], other_asset[0])

    async def test_same_imap_uid_is_ingested_per_org(self) -> None:
        acme_id, acme_created = await self.db.upsert_email("acme", uid="42", raw_text="acme mail")
        other_id, other_created = await self.db.upsert_email("other", uid="42", raw_text="other mail")
        again_id, again_created = await self.db.upsert_email("acme", uid="42", raw_text="acme mail")

        self.assertTrue(acme_created)
        self.assertTrue(other_created)
        self.assertFalse(again_created)
        self.assertNotEqual(acme_id, other_id)
        self.assertEqual(acme_id, again_id)
        self.assertEqual(await self.db.get_email_raw_text("other", other_id), "other mail")

    async def test_sqlite_pragmas_applied(self) -> None:
        async with self.db.engine.connect() as conn:
            fk = (await conn.exec_driver_sql("PRAGMA foreign_keys")).scalar()
            journal = (await conn.exec_driver_sql("PRAGMA journal_mode")).scalar()
        self.assertEqual(fk, 1)
        self.assertEqual(str(journal).lower(), "wal")

    async def test_recipient_upsert_updates_in_place(self) -> None:
        await self.db.ensure_asset("acme", "PC-01")
        asset_id, _, _ = await self.db.get_asset_by_hostname("acme", "PC-01")
        for min_risk, enabled in (("HIGH", True), ("INFO", False)):
            await self.db.upsert_asset_recipient(
                org="acme", asset_id=asset_id, chat_id=555, user_id=555,
                min_risk=min_risk, enabled=enabled,
            )
        recs = await self.db.list_asset_recipients(org="acme", asset_id=asset_id)
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0][3:], ("INFO", False))
        # Чужая организация не должна видеть и не должна чистить этих владельцев.
        self.assertEqual(await self.db.list_asset_recipients(org="other", asset_id=asset_id), [])
        self.assertEqual(await self.db.clear_asset_recipients(org="other", asset_id=asset_id), 0)
        self.assertEqual(await self.db.clear_asset_recipients(org="acme", asset_id=asset_id), 1)


if __name__ == "__main__":
    unittest.main()
