from __future__ import annotations

import os
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock, patch

from soc_core.app import _get_virustotal_evidence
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
        result = {"lookup_status": "ok", "malicious": 10, "total": 70}
        await self.db.upsert_reputation_cache(
            provider="virustotal",
            indicator="a" * 64,
            result=result,
            fetched_at_utc=now,
            expires_at_utc=now + timedelta(hours=24),
        )

        self.assertEqual(
            await self.db.get_reputation_cache(
                provider="virustotal",
                indicator="a" * 64,
                now_utc=now + timedelta(hours=1),
            ),
            result,
        )
        self.assertIsNone(
            await self.db.get_reputation_cache(
                provider="virustotal",
                indicator="a" * 64,
                now_utc=now + timedelta(hours=25),
            )
        )

    async def test_enrichment_calls_api_once_then_uses_cache(self) -> None:
        class FakeWeb:
            calls = 0

            def virustotal_hash_lookup(self, sha256: str) -> dict:
                self.calls += 1
                return {
                    "lookup_status": "ok",
                    "malicious": 20,
                    "suspicious": 0,
                    "undetected": 50,
                    "total": 70,
                }

        settings = SimpleNamespace(
            virustotal_api_key="test-key",
            virustotal_cache_ttl_hours=24,
            virustotal_negative_cache_ttl_minutes=60,
        )
        web = FakeWeb()
        sha = "b" * 64

        first = await _get_virustotal_evidence(settings, self.db, web, sha)
        second = await _get_virustotal_evidence(settings, self.db, web, sha)

        self.assertEqual(first, second)
        self.assertEqual(web.calls, 1)


class VirusTotalHttpTests(unittest.TestCase):
    @patch("soc_core.tools.requests.get")
    def test_404_is_explicit_negative_result(self, get: Mock) -> None:
        response = Mock(status_code=404)
        get.return_value = response

        result = WebTools(virustotal_api_key="key").virustotal_hash_lookup("c" * 64)

        self.assertEqual(result, {"lookup_status": "not_found"})

    @patch("soc_core.tools.requests.get")
    def test_429_raises_rate_limit_error(self, get: Mock) -> None:
        response = Mock(status_code=429)
        get.return_value = response

        with self.assertRaises(ExternalApiRateLimitError):
            WebTools(virustotal_api_key="key").virustotal_hash_lookup("d" * 64)

    @patch("soc_core.tools.requests.get")
    def test_success_is_parsed_for_cache(self, get: Mock) -> None:
        response = Mock(status_code=200)
        response.raise_for_status.return_value = None
        response.json.return_value = {
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 48,
                        "suspicious": 2,
                        "undetected": 20,
                        "harmless": 0,
                    },
                    "first_submission_date": 1_700_000_000,
                    "popular_threat_classification": {
                        "suggested_threat_label": "trojan.generic"
                    },
                    "meaningful_name": "sample.exe",
                }
            }
        }
        get.return_value = response

        result = WebTools(virustotal_api_key="key").virustotal_hash_lookup("e" * 64)

        self.assertEqual(result["lookup_status"], "ok")
        self.assertEqual(result["malicious"], 48)
        self.assertEqual(result["total"], 70)
        self.assertEqual(result["classification"], "trojan.generic")


if __name__ == "__main__":
    unittest.main()
