from __future__ import annotations

import re
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _parse_id_list(value: object) -> list[int]:
    """
    Принимает int, список int/str или строку "123,456 789".
    Пустые значения -> пустой список.
    """
    if value is None:
        return []
    if isinstance(value, int):
        return [value]
    if isinstance(value, (list, tuple, set)):
        out: list[int] = []
        for item in value:
            out.extend(_parse_id_list(item))
        return out
    text = str(value).strip()
    if not text:
        return []
    text = text.replace(";", ",").replace(" ", ",")
    out = []
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        out.append(int(part))
    return out


class Settings(BaseSettings):
    """
    Глобальные настройки сервиса (одни на все организации).
    Параметры конкретных организаций живут в orgs.yaml -> OrgSettings.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        # Иначе pydantic-settings пытается JSON-декодировать list[int] и падает
        # на пустых значениях из systemd EnvironmentFile.
        enable_decoding=False,
    )

    # Файл со списком организаций (абсолютный путь или относительно WorkingDirectory).
    orgs_path: str = Field(default="orgs.yaml", alias="ORGS_PATH")

    sqlite_path: str = Field(default="socana_multi.sqlite3", alias="SQLITE_PATH")

    anti_spam_window_seconds: int = Field(default=600, alias="ANTI_SPAM_WINDOW_SECONDS")
    anti_spam_repeat_threshold: int = Field(default=3, alias="ANTI_SPAM_REPEAT_THRESHOLD")

    virustotal_api_key: str | None = Field(default=None, alias="VIRUSTOTAL_API_KEY")
    virustotal_cache_ttl_hours: int = Field(default=24, alias="VIRUSTOTAL_CACHE_TTL_HOURS")
    virustotal_negative_cache_ttl_minutes: int = Field(
        default=60, alias="VIRUSTOTAL_NEGATIVE_CACHE_TTL_MINUTES"
    )

    log_level: str = Field(default="INFO", alias="LOG_LEVEL")

    @field_validator("virustotal_api_key", mode="before")
    @classmethod
    def _empty_str_to_none(cls, v: object) -> object:
        if isinstance(v, str) and not v.strip():
            return None
        return v

    @field_validator("anti_spam_window_seconds", "anti_spam_repeat_threshold")
    @classmethod
    def _positive(cls, v: int) -> int:
        return max(int(v), 1)

    @field_validator("virustotal_cache_ttl_hours", "virustotal_negative_cache_ttl_minutes")
    @classmethod
    def _positive_cache_ttl(cls, v: int) -> int:
        return max(int(v), 1)


class OrgSettings(BaseModel):
    """
    Одна организация-тенант: свой IMAP-ящик и свой Telegram-бот.
    Все организации обслуживаются одним процессом и одной БД.
    """

    # Опечатка в ключе orgs.yaml должна падать, а не молча подменять настройку дефолтом.
    model_config = ConfigDict(extra="forbid")

    id: str
    name: str = ""
    enabled: bool = True

    imap_host: str = "imap.timeweb.ru"
    imap_port: int = 993
    imap_username: str
    imap_password: str
    imap_from_filter: str = "cloud_noreply@kaspersky.com"
    imap_mailbox: str = "INBOX"
    imap_mark_seen: bool = True
    imap_poll_interval_seconds: int = 60

    telegram_bot_token: str
    telegram_chat_id: int | None = None
    telegram_admin_chat_ids: list[int] = Field(default_factory=list)
    telegram_allowed_user_ids: list[int] = Field(default_factory=list)
    telegram_admin_user_ids: list[int] = Field(default_factory=list)

    @field_validator("id")
    @classmethod
    def _slug(cls, v: str) -> str:
        slug = (v or "").strip().lower()
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", slug):
            raise ValueError(
                f"некорректный id организации {v!r}: разрешены a-z, 0-9, '_', '-', до 32 символов"
            )
        return slug

    @field_validator("name", mode="before")
    @classmethod
    def _name_str(cls, v: object) -> str:
        return str(v).strip() if v is not None else ""

    @field_validator("telegram_chat_id", mode="before")
    @classmethod
    def _empty_chat_id_to_none(cls, v: object) -> object:
        if v is None:
            return None
        if isinstance(v, str) and not v.strip():
            return None
        return int(v)

    @field_validator(
        "telegram_admin_chat_ids", "telegram_allowed_user_ids", "telegram_admin_user_ids", mode="before"
    )
    @classmethod
    def _ids(cls, v: object) -> list[int]:
        return _parse_id_list(v)

    @field_validator("imap_poll_interval_seconds")
    @classmethod
    def _poll_interval_min_5(cls, v: int) -> int:
        return max(int(v), 5)

    @property
    def label(self) -> str:
        return self.name or self.id.upper()

    @property
    def admin_chats(self) -> list[int]:
        """Чаты, куда всегда уходят алерты организации (без дублей)."""
        out: list[int] = []
        if self.telegram_chat_id is not None:
            out.append(self.telegram_chat_id)
        for cid in self.telegram_admin_chat_ids:
            if cid not in out:
                out.append(cid)
        return out


def load_settings() -> Settings:
    return Settings()


def load_orgs(orgs_path: str | Path, *, only_enabled: bool = True) -> list[OrgSettings]:
    """
    Читает orgs.yaml. Формат:

        organizations:
          - id: acme
            name: Acme
            imap_username: ...
            imap_password: ...
            telegram_bot_token: ...
            telegram_chat_id: 123
            telegram_admin_user_ids: [123]
    """
    path = Path(orgs_path)
    if not path.is_file():
        raise FileNotFoundError(
            f"Файл организаций не найден: {path}. Создай orgs.yaml (см. orgs.example.yaml)."
        )
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if isinstance(data, dict):
        raw_orgs = data.get("organizations")
    else:
        raw_orgs = data
    if not isinstance(raw_orgs, list) or not raw_orgs:
        raise ValueError(f"{path}: ожидался непустой список 'organizations'")

    orgs: list[OrgSettings] = []
    seen: set[str] = set()
    for i, item in enumerate(raw_orgs, start=1):
        if not isinstance(item, dict):
            raise ValueError(f"{path}: организация #{i} должна быть словарём")
        org = OrgSettings.model_validate(item)
        if org.id in seen:
            raise ValueError(f"{path}: дублируется id организации {org.id!r}")
        seen.add(org.id)
        if only_enabled and not org.enabled:
            continue
        orgs.append(org)

    if not orgs:
        raise ValueError(f"{path}: нет ни одной включённой организации (enabled: true)")
    return orgs


def find_org(orgs: list[OrgSettings], org_id: str) -> OrgSettings:
    key = (org_id or "").strip().lower()
    for org in orgs:
        if org.id == key:
            return org
    available = ", ".join(o.id for o in orgs)
    raise ValueError(f"организация {org_id!r} не найдена. Доступные: {available}")
