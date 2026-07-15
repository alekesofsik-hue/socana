from __future__ import annotations

import datetime
import requests


class ExternalApiError(RuntimeError):
    pass


class ExternalApiRateLimitError(ExternalApiError):
    pass


class WebTools:
    def __init__(
        self,
        serper_api_key: str | None = None,
        tavily_api_key: str | None = None,
        virustotal_api_key: str | None = None,
    ):
        self.serper_api_key = serper_api_key
        self.tavily_api_key = tavily_api_key
        self.virustotal_api_key = virustotal_api_key

    def serper_search(self, query: str, num: int = 5) -> list[dict]:
        if not self.serper_api_key:
            return []
        r = requests.post(
            "https://google.serper.dev/search",
            headers={"X-API-KEY": self.serper_api_key, "Content-Type": "application/json"},
            json={"q": query, "num": num},
            timeout=20,
        )
        r.raise_for_status()
        data = r.json()
        return data.get("organic", []) or []

    def tavily_search(self, query: str, max_results: int = 5) -> list[dict]:
        if not self.tavily_api_key:
            return []
        r = requests.post(
            "https://api.tavily.com/search",
            json={"api_key": self.tavily_api_key, "query": query, "max_results": max_results},
            timeout=20,
        )
        r.raise_for_status()
        data = r.json()
        return data.get("results", []) or []

    def virustotal_hash_lookup(self, sha256: str) -> dict | None:
        """
        Looks up a SHA256 hash in VirusTotal v3 API.
        Returns None when disabled/invalid, an explicit not_found result for 404,
        and raises typed errors for rate limits or transport/API failures.

        Returned dict keys:
          - malicious (int): engines that flagged as malicious
          - suspicious (int): engines that flagged as suspicious
          - undetected (int): engines that found nothing
          - total (int): total engines that scanned
          - first_submission (str | None): ISO date of first submission
          - classification (str | None): popular threat label (e.g. "trojan.generic")
          - meaningful_name (str | None): common name of the file
        """
        if not self.virustotal_api_key:
            return None
        sha = sha256.strip().lower()
        if not sha or len(sha) != 64:
            return None
        try:
            r = requests.get(
                f"https://www.virustotal.com/api/v3/files/{sha}",
                headers={"x-apikey": self.virustotal_api_key},
                timeout=15,
            )
            if r.status_code == 404:
                return {"lookup_status": "not_found"}
            if r.status_code == 429:
                raise ExternalApiRateLimitError("VirusTotal rate limit exceeded (HTTP 429)")
            r.raise_for_status()
            data = r.json()
        except ExternalApiRateLimitError:
            raise
        except requests.RequestException as exc:
            raise ExternalApiError(f"VirusTotal request failed: {exc}") from exc
        except (TypeError, ValueError) as exc:
            raise ExternalApiError(f"VirusTotal returned invalid JSON: {exc}") from exc

        attrs = (data.get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}

        malicious = int(stats.get("malicious") or 0)
        suspicious = int(stats.get("suspicious") or 0)
        undetected = int(stats.get("undetected") or 0)
        total = malicious + suspicious + undetected + int(stats.get("harmless") or 0)

        first_submission: str | None = None
        fs_epoch = attrs.get("first_submission_date")
        if fs_epoch:
            try:
                first_submission = datetime.datetime.fromtimestamp(
                    int(fs_epoch), tz=datetime.timezone.utc
                ).strftime("%Y-%m-%d")
            except Exception:
                pass

        classification: str | None = None
        ptc = attrs.get("popular_threat_classification") or {}
        suggested = ptc.get("suggested_threat_label")
        if suggested:
            classification = str(suggested)

        meaningful_name: str | None = attrs.get("meaningful_name") or None

        return {
            "lookup_status": "ok",
            "malicious": malicious,
            "suspicious": suspicious,
            "undetected": undetected,
            "total": total,
            "first_submission": first_submission,
            "classification": classification,
            "meaningful_name": meaningful_name,
        }

    @staticmethod
    def format_virustotal_result(vt: dict | None) -> str | None:
        """
        Formats VT lookup result into a single line for extra_context.
        Returns None if vt is None or has no detections (to avoid noisy context).
        """
        if not vt:
            return None
        if vt.get("lookup_status") not in (None, "ok"):
            return None
        malicious = vt.get("malicious") or 0
        suspicious = vt.get("suspicious") or 0
        total = vt.get("total") or 0
        if total == 0:
            return None

        parts = [f"VirusTotal: {malicious}/{total} engines detect as malicious"]
        if suspicious:
            parts.append(f"{suspicious} suspicious")
        if vt.get("first_submission"):
            parts.append(f"first seen: {vt['first_submission']}")
        if vt.get("classification"):
            parts.append(f"classification: {vt['classification']}")
        if vt.get("meaningful_name"):
            parts.append(f"name: {vt['meaningful_name']}")
        return " | ".join(parts)

