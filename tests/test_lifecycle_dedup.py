from __future__ import annotations

import os
import sqlite3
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

    async def _send(self, *, status: str, seconds: int) -> tuple[bool, int]:
        return await self.db.should_send_alert(
            fingerprint="a" * 64,
            now_utc=datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=seconds),
            window_seconds=600,
            repeat_threshold=3,
            email_id=seconds + 1,
            status=status,
        )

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


class LifecycleMigrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_old_dedup_table_gets_last_status_column(self) -> None:
        fd, path = tempfile.mkstemp(suffix=".sqlite3")
        os.close(fd)
        try:
            con = sqlite3.connect(path)
            con.execute(
                """
                CREATE TABLE dedup (
                    fingerprint VARCHAR(64) PRIMARY KEY,
                    first_seen_utc DATETIME NOT NULL,
                    last_seen_utc DATETIME NOT NULL,
                    count INTEGER NOT NULL,
                    last_alert_at_utc DATETIME,
                    last_email_id INTEGER
                )
                """
            )
            con.commit()
            con.close()

            db = Database(path)
            await db.init()
            await db.engine.dispose()

            con = sqlite3.connect(path)
            columns = {row[1] for row in con.execute("PRAGMA table_info(dedup)")}
            con.close()
            self.assertIn("last_status", columns)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
