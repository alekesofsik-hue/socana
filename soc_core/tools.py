from __future__ import annotations

import requests


class ExternalApiError(RuntimeError):
    pass


class ExternalApiRateLimitError(ExternalApiError):
    pass


class WebTools:
    def __init__(self, opentip_api_key: str | None = None):
        self.opentip_api_key = opentip_api_key

    def opentip_hash_lookup(self, sha256: str) -> dict | None:
        """
        Looks up a SHA256 hash in Kaspersky OpenTIP API.
        Returns None when disabled/invalid, an explicit not_found result for 404,
        and raises typed errors for quota limits or transport/API failures.

        Returned dict keys:
          - zone (str): Red (malware), Yellow (PUA/adware), Green (clean), Grey (no data)
          - detection_names (list[str]): up to 3 unique Kaspersky detection names
          - first_seen (str | None): ISO date when the hash was first seen
        """
        if not self.opentip_api_key:
            return None
        sha = sha256.strip().lower()
        if not sha or len(sha) != 64:
            return None
        try:
            r = requests.get(
                "https://opentip.kaspersky.com/api/v1/search/hash",
                params={"request": sha},
                headers={"x-api-key": self.opentip_api_key},
                timeout=15,
            )
            if r.status_code == 404:
                return {"lookup_status": "not_found"}
            if r.status_code == 403:
                # OpenTIP сообщает об исчерпании дневной квоты кодом 403, а не 429.
                raise ExternalApiRateLimitError("OpenTIP daily quota exhausted (HTTP 403)")
            r.raise_for_status()
            data = r.json()
        except ExternalApiRateLimitError:
            raise
        except requests.RequestException as exc:
            raise ExternalApiError(f"OpenTIP request failed: {exc}") from exc
        except (TypeError, ValueError) as exc:
            raise ExternalApiError(f"OpenTIP returned invalid JSON: {exc}") from exc

        zone = str(data.get("Zone") or "").strip()
        info = data.get("FileGeneralInfo") or {}

        detection_names: list[str] = []
        for det in data.get("DetectionsInfo") or []:
            name = str((det or {}).get("DetectionName") or "").strip()
            if name and name not in detection_names:
                detection_names.append(name)

        first_seen: str | None = None
        fs = str(info.get("FirstSeen") or "").strip()
        # OpenTIP использует 1970-01-01T00:00:00Z как заглушку "нет данных".
        if fs and not fs.startswith("1970-01-01"):
            first_seen = fs[:10]

        return {
            "lookup_status": "ok",
            "zone": zone,
            "detection_names": detection_names[:3],
            "first_seen": first_seen,
        }
