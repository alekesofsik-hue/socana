from __future__ import annotations

import os
import tempfile
import unittest

from soc_core.config import OrgSettings, find_org, load_orgs


class OrgsConfigTests(unittest.TestCase):
    def _write(self, text: str) -> str:
        fd, path = tempfile.mkstemp(suffix=".yaml")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        self.addCleanup(os.unlink, path)
        return path

    def test_loads_only_enabled_orgs_and_normalizes_id(self) -> None:
        path = self._write(
            """
organizations:
  - id: ACME
    name: Аксиома
    imap_username: kes@acme.ru
    imap_password: 'p@ss:word'
    telegram_bot_token: '111:AAA'
    telegram_chat_id: 100
    telegram_admin_chat_ids: [100, 200]
  - id: other
    enabled: false
    imap_username: kes@other.ru
    imap_password: secret
    telegram_bot_token: '222:BBB'
"""
        )
        orgs = load_orgs(path)
        self.assertEqual([o.id for o in orgs], ["acme"])
        org = orgs[0]
        self.assertEqual(org.label, "Аксиома")
        self.assertEqual(org.imap_password, "p@ss:word")
        # chat_id не дублируется со списком admin_chat_ids
        self.assertEqual(org.admin_chats, [100, 200])
        self.assertEqual([o.id for o in load_orgs(path, only_enabled=False)], ["acme", "other"])

    def test_duplicate_ids_rejected(self) -> None:
        path = self._write(
            """
organizations:
  - id: acme
    imap_username: a
    imap_password: b
    telegram_bot_token: '111:AAA'
  - id: acme
    imap_username: c
    imap_password: d
    telegram_bot_token: '222:BBB'
"""
        )
        with self.assertRaises(ValueError):
            load_orgs(path)

    def test_find_org_reports_available_ids(self) -> None:
        org = OrgSettings(
            id="acme", imap_username="a", imap_password="b", telegram_bot_token="111:AAA"
        )
        self.assertIs(find_org([org], "ACME"), org)
        with self.assertRaises(ValueError) as ctx:
            find_org([org], "nope")
        self.assertIn("acme", str(ctx.exception))

    def test_unknown_key_rejected(self) -> None:
        path = self._write(
            """
organizations:
  - id: acme
    imap_username: a
    imap_password: b
    telegram_bot_token: '111:AAA'
    telegram_admin_user_idz: [123]
"""
        )
        with self.assertRaises(ValueError):
            load_orgs(path)

    def test_id_list_accepts_plain_string(self) -> None:
        org = OrgSettings(
            id="acme",
            imap_username="a",
            imap_password="b",
            telegram_bot_token="111:AAA",
            telegram_admin_user_ids="123,456 789",
        )
        self.assertEqual(org.telegram_admin_user_ids, [123, 456, 789])


if __name__ == "__main__":
    unittest.main()
