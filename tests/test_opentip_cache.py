from __future__ import annotations

import os
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock, patch

from soc_core.app import _get_reputation_evidence
from soc_core.database import Database
from soc_core.tools import ExternalApiRateLimitError, WebTools


class ReputationCacheTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        fd, self.path = tempfile.mkstemp(suffix=".sqlite3")
        os.close(fd)
        self.db = Database(self.path)
        await self.db.init()

    async def asyncTearDown(self) -> None:
        await self.db.engine.dispose()
        os.unlink(self.path)

    async def test_cache_hit_and_expiry(self) -> None:
        now = datetime(2026, 1, 1, tzinfo=UTC)
        result = {"lookup_status": "ok", "zone": "Red"}
        await self.db.upsert_reputation_cache(
            provider="opentip",
            indicator="a" * 64,
            result=result,
            fetched_at_utc=now,
            expires_at_utc=now + timedelta(hours=24),
        )

        self.assertEqual(
            await self.db.get_reputation_cache(
                provider="opentip",
                indicator="a" * 64,
                now_utc=now + timedelta(hours=1),
            ),
            result,
        )
        self.assertIsNone(
            await self.db.get_reputation_cache(
                provider="opentip",
                indicator="a" * 64,
                now_utc=now + timedelta(hours=25),
            )
        )

    async def test_enrichment_calls_api_once_then_uses_cache(self) -> None:
        class FakeWeb:
            calls = 0

            def opentip_hash_lookup(self, sha256: str) -> dict:
                self.calls += 1
                return {
                    "lookup_status": "ok",
                    "zone": "Red",
                    "detection_names": ["Trojan.Win32.Agent"],
                    "first_seen": "2024-05-01",
                }

        settings = SimpleNamespace(
            opentip_api_key="test-key",
            opentip_cache_ttl_hours=24,
            opentip_negative_cache_ttl_minutes=60,
        )
        web = FakeWeb()
        sha = "b" * 64

        first = await _get_reputation_evidence(settings, self.db, web, sha)
        second = await _get_reputation_evidence(settings, self.db, web, sha)

        self.assertEqual(first, second)
        self.assertEqual(web.calls, 1)


class OpenTipHttpTests(unittest.TestCase):
    @patch("soc_core.tools.requests.get")
    def test_404_is_explicit_negative_result(self, get: Mock) -> None:
        response = Mock(status_code=404)
        get.return_value = response

        result = WebTools(opentip_api_key="key").opentip_hash_lookup("c" * 64)

        self.assertEqual(result, {"lookup_status": "not_found"})

    @patch("soc_core.tools.requests.get")
    def test_403_raises_rate_limit_error(self, get: Mock) -> None:
        # OpenTIP отдаёт 403 при исчерпании дневной квоты (не 429).
        response = Mock(status_code=403)
        get.return_value = response

        with self.assertRaises(ExternalApiRateLimitError):
            WebTools(opentip_api_key="key").opentip_hash_lookup("d" * 64)

    @patch("soc_core.tools.requests.get")
    def test_success_is_parsed_for_cache(self, get: Mock) -> None:
        response = Mock(status_code=200)
        response.raise_for_status.return_value = None
        response.json.return_value = {
            "Zone": "Red",
            "FileGeneralInfo": {
                "FileStatus": "Malware",
                "FirstSeen": "2024-05-01T10:00:00Z",
            },
            "DetectionsInfo": [
                {"DetectionName": "Trojan.Win32.Agent"},
                {"DetectionName": "Trojan.Win32.Agent"},
                {"DetectionName": "UDS:Trojan.Multi.Generic"},
            ],
        }
        get.return_value = response

        result = WebTools(opentip_api_key="key").opentip_hash_lookup("e" * 64)

        self.assertEqual(result["lookup_status"], "ok")
        self.assertEqual(result["zone"], "Red")
        self.assertEqual(
            result["detection_names"],
            ["Trojan.Win32.Agent", "UDS:Trojan.Multi.Generic"],
        )
        self.assertEqual(result["first_seen"], "2024-05-01")

    @patch("soc_core.tools.requests.get")
    def test_first_seen_placeholder_means_no_data(self, get: Mock) -> None:
        response = Mock(status_code=200)
        response.raise_for_status.return_value = None
        response.json.return_value = {
            "Zone": "Grey",
            "FileGeneralInfo": {"FirstSeen": "1970-01-01T00:00:00Z"},
        }
        get.return_value = response

        result = WebTools(opentip_api_key="key").opentip_hash_lookup("f" * 64)

        self.assertEqual(result["zone"], "Grey")
        self.assertIsNone(result["first_seen"])


if __name__ == "__main__":
    unittest.main()
