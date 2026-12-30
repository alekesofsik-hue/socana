from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime
from enum import Enum
from typing import Any

from dateutil import parser as dtparser
from pydantic import BaseModel, Field, field_validator


class AssetType(str, Enum):
    # Auto-created on first seen event; must be classified later via Telegram bot.
    UNCLASSIFIED = "UNCLASSIFIED"
    SERVER = "SERVER"
    WORKSTATION = "WORKSTATION"


class RiskLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class ContainmentStatus(str, Enum):
    """What Kaspersky actually did with the detected object."""

    BLOCKED = "BLOCKED"
    REMOVED = "REMOVED"
    ACTIVE = "ACTIVE"
    UNKNOWN = "UNKNOWN"


class ThreatConfidence(str, Enum):
    """Confidence that the object is malicious, not its execution state."""

    CONFIRMED = "CONFIRMED"
    LIKELY = "LIKELY"
    SUSPICIOUS = "SUSPICIOUS"
    UNKNOWN = "UNKNOWN"


class ResponsePriority(str, Enum):
    """Operational response target. P1 is the most urgent."""

    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"


class IncidentCategory(str, Enum):
    """Operational family of a Kaspersky event."""

    MALWARE = "MALWARE"
    PUA_ADWARE = "PUA_ADWARE"
    WEB_BLOCK = "WEB_BLOCK"
    PROTECTION_DISABLED = "PROTECTION_DISABLED"
    PRODUCT_MISCONFIGURATION = "PRODUCT_MISCONFIGURATION"
    DEVICE_HEALTH = "DEVICE_HEALTH"
    UNKNOWN = "UNKNOWN"


class KasperskyEvent(BaseModel):
    vendor_severity: str | None = None
    device: str | None = None
    event_type: str | None = None
    detection_name: str | None = None
    object_path: str | None = None
    process_name: str | None = None
    sha256: str | None = None
    user: str | None = None
    result: str | None = None
    event_time: datetime | None = Field(default=None, description="UTC datetime")

    @field_validator("sha256")
    @classmethod
    def _normalize_sha256(cls, v: str | None) -> str | None:
        if not v:
            return v
        vv = v.strip().lower()
        if len(vv) == 64 and all(c in "0123456789abcdef" for c in vv):
            return vv
        return v.strip()

    @field_validator("event_time", mode="before")
    @classmethod
    def _parse_event_time_to_utc(cls, v: Any) -> datetime | None:
        if v is None or v == "":
            return None
        if isinstance(v, datetime):
            dt = v
        else:
            s = str(v).strip()
            # Example: "Tuesday, January 27, 2026 7:14:20 AM (GMT+00:00)"
            s = re.sub(r"\(\s*GMT([+-]\d{2}:\d{2})\s*\)", r"\1", s, flags=re.IGNORECASE)
            dt = dtparser.parse(s)
        if dt.tzinfo is None:
            # Если в письме нет TZ, считаем что это уже UTC (лучше чем "локаль" сервера)
            return dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)

    def fingerprint(self) -> str:
        """
        Fingerprint для дедупликации: device + event_type + detection_name + object + result
        """
        parts = [
            (self.device or "").strip().lower(),
            (self.event_type or "").strip().lower(),
            (self.detection_name or "").strip().lower(),
            (self.object_path or "").strip().lower(),
            (self.result or "").strip().lower(),
        ]
        data = "|".join(parts).encode("utf-8", errors="ignore")
        return hashlib.sha256(data).hexdigest()

    def incident_fingerprint(self) -> str:
        """
        Stable key for one object lifecycle.

        Unlike fingerprint(), this key intentionally ignores result and event_type,
        so "Обнаружено" -> "Удалено/Запрещено" can be correlated. For control
        events without an object/hash, event_type remains part of the key.
        """
        device = (self.device or "").strip().lower()
        detection = (self.detection_name or "").strip().lower()
        object_path = (self.object_path or "").strip().lower()
        sha256 = (self.sha256 or "").strip().lower()
        process = (self.process_name or "").strip().lower()
        event_type = (self.event_type or "").strip().lower()

        has_object_identity = bool(detection or object_path or sha256)
        if has_object_identity:
            parts = ["incident-v1", device, detection, object_path, sha256]
        else:
            parts = ["incident-v1", device, event_type, process]
        data = "|".join(parts).encode("utf-8", errors="ignore")
        return hashlib.sha256(data).hexdigest()


class ParsedEmail(BaseModel):
    uid: str
    message_id: str | None = None
    subject: str | None = None
    from_email: str | None = None
    date: datetime | None = None
    raw_text: str
    event: KasperskyEvent


class EnrichedEvent(BaseModel):
    event: KasperskyEvent
    asset_type: AssetType | None = None
    risk_level: RiskLevel
    risk_reason: str | None = None


class IncidentAssessment(BaseModel):
    """Deterministic decision used to render the primary alert."""

    category: IncidentCategory
    status: ContainmentStatus
    confidence: ThreatConfidence
    priority: ResponsePriority
    risk_level: RiskLevel
    headline: str
    facts: list[str] = Field(default_factory=list)
    actions: list[str] = Field(default_factory=list)
    reputation_summary: str | None = None


class DispatchMessage(BaseModel):
    text: str
    email_id: int
    risk_level: RiskLevel
    priority: ResponsePriority = ResponsePriority.P4
    is_html: bool = False
    ai_used: bool = False

