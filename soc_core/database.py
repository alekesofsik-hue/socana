from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    delete,
    event,
    func,
    select,
)
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from soc_core.models import AssetType, KasperskyEvent


class Base(DeclarativeBase):
    pass


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    # SQLite часто отдаёт naive datetime даже при timezone=True
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _merge_status(previous: str, current: str) -> str:
    # Слабое наблюдение UNKNOWN не должно откатывать известный статус.
    if current == "UNKNOWN" and previous in {"BLOCKED", "REMOVED", "ACTIVE"}:
        return previous
    return current


class AssetORM(Base):
    __tablename__ = "assets"
    __table_args__ = (UniqueConstraint("org", "hostname", name="uix_org_hostname"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    org: Mapped[str] = mapped_column(String(32), index=True)
    hostname: Mapped[str] = mapped_column(String(255), index=True)
    type: Mapped[str] = mapped_column(String(32), default=AssetType.UNCLASSIFIED.value)  # UNCLASSIFIED/SERVER/WORKSTATION


class AssetRecipientORM(Base):
    __tablename__ = "asset_recipients"
    __table_args__ = (UniqueConstraint("asset_id", "chat_id", name="uix_asset_chat"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    asset_id: Mapped[int] = mapped_column(
        ForeignKey("assets.id", ondelete="CASCADE"), index=True
    )

    chat_id: Mapped[int] = mapped_column(Integer, index=True)
    user_id: Mapped[int] = mapped_column(Integer, index=True)

    enabled: Mapped[int] = mapped_column(Integer, default=1)
    min_risk: Mapped[str] = mapped_column(String(32), default="MEDIUM")
    created_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class EmailORM(Base):
    __tablename__ = "emails"
    __table_args__ = (UniqueConstraint("org", "uid", name="uix_org_uid"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    org: Mapped[str] = mapped_column(String(32), index=True)
    uid: Mapped[str] = mapped_column(String(64), index=True)
    message_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    subject: Mapped[str | None] = mapped_column(String(512), nullable=True)
    from_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    date_utc: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    raw_text: Mapped[str] = mapped_column(Text)
    telegram_sent: Mapped[int] = mapped_column(Integer, default=0)
    telegram_sent_at_utc: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    events: Mapped[list["EventORM"]] = relationship(back_populates="email")

    tg_messages: Mapped[list["TelegramMessageORM"]] = relationship(back_populates="email")


class EventORM(Base):
    __tablename__ = "events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    org: Mapped[str] = mapped_column(String(32), index=True)
    email_id: Mapped[int] = mapped_column(ForeignKey("emails.id"), index=True)

    vendor_severity: Mapped[str | None] = mapped_column(String(64), nullable=True)
    device: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    event_type: Mapped[str | None] = mapped_column(String(255), nullable=True)
    detection_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    object_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    process_name: Mapped[str | None] = mapped_column(Text, nullable=True)
    sha256: Mapped[str | None] = mapped_column(String(80), nullable=True, index=True)
    user: Mapped[str | None] = mapped_column(String(255), nullable=True)
    result: Mapped[str | None] = mapped_column(String(255), nullable=True)
    event_time_utc: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    fingerprint: Mapped[str] = mapped_column(String(64), index=True)
    created_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True))

    email: Mapped["EmailORM"] = relationship(back_populates="events")


class DedupORM(Base):
    __tablename__ = "dedup"

    org: Mapped[str] = mapped_column(String(32), primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64), primary_key=True)
    first_seen_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    count: Mapped[int] = mapped_column(Integer)
    last_alert_at_utc: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_email_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_status: Mapped[str | None] = mapped_column(String(32), nullable=True)


class IncidentStateORM(Base):
    """Рабочее состояние инцидента: «В работу» / «Закрыто» (ключ — incident_fingerprint)."""

    __tablename__ = "incident_states"

    org: Mapped[str] = mapped_column(String(32), primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64), primary_key=True)
    state: Mapped[str] = mapped_column(String(16))  # IN_PROGRESS / RESOLVED
    updated_by_user_id: Mapped[int] = mapped_column(Integer)
    updated_by_name: Mapped[str] = mapped_column(String(255))
    updated_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ReputationCacheORM(Base):
    """
    Глобальный кеш репутации: один и тот же хеш одинаков для всех организаций,
    поэтому org здесь нет — это экономит квоту OpenTIP.
    """

    __tablename__ = "reputation_cache"

    provider: Mapped[str] = mapped_column(String(32), primary_key=True)
    indicator: Mapped[str] = mapped_column(String(255), primary_key=True)
    result_json: Mapped[str] = mapped_column(Text)
    fetched_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class TelegramMessageORM(Base):
    __tablename__ = "telegram_messages"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    org: Mapped[str] = mapped_column(String(32), index=True)
    email_id: Mapped[int] = mapped_column(ForeignKey("emails.id"), index=True)
    device: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)

    chat_id: Mapped[int] = mapped_column(Integer, index=True)
    telegram_message_id: Mapped[int] = mapped_column(Integer)

    sent_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    risk_level: Mapped[str] = mapped_column(String(32))
    incident_fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)

    ai_enabled: Mapped[int] = mapped_column(Integer, default=0)
    model_used: Mapped[str | None] = mapped_column(String(128), nullable=True)
    llm_fallback: Mapped[str | None] = mapped_column(String(128), nullable=True)

    text_sent: Mapped[str] = mapped_column(Text)

    email: Mapped["EmailORM"] = relationship(back_populates="tg_messages")


class Database:
    """
    Одна БД на все организации. Каждый org-зависимый метод принимает org первым
    аргументом и фильтрует по нему — данные тенантов не пересекаются.
    """

    def __init__(self, sqlite_path: str):
        self.sqlite_path = sqlite_path
        # timeout = busy_timeout: несколько IMAP-лупов пишут в один файл параллельно.
        self.engine: AsyncEngine = create_async_engine(
            f"sqlite+aiosqlite:///{sqlite_path}", connect_args={"timeout": 30}
        )
        self.Session: async_sessionmaker[AsyncSession] = async_sessionmaker(
            bind=self.engine, expire_on_commit=False
        )

        # PRAGMA synchronous/foreign_keys действуют только на своё соединение,
        # поэтому ставим их при каждом коннекте пула, а не один раз в init().
        @event.listens_for(self.engine.sync_engine, "connect")
        def _sqlite_pragmas(dbapi_conn, _record) -> None:
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA synchronous=NORMAL")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA busy_timeout=30000")
            cur.close()

    async def init(self) -> None:
        async with self.engine.begin() as conn:
            # WAL обязателен: параллельная запись от нескольких организаций.
            # journal_mode персистентный — хранится в самом файле БД.
            await conn.exec_driver_sql("PRAGMA journal_mode=WAL")
            await conn.run_sync(Base.metadata.create_all)
            # create_all не добавляет индексы к уже существующим таблицам.
            await conn.exec_driver_sql(
                "CREATE INDEX IF NOT EXISTS ix_tg_org_device_sent "
                "ON telegram_messages (org, device, sent_at_utc)"
            )
            # create_all не добавляет колонки к уже существующим таблицам:
            # incident_fingerprint нужен для редактирования повторов инцидента.
            cols = await conn.exec_driver_sql("PRAGMA table_info(telegram_messages)")
            if "incident_fingerprint" not in {row[1] for row in cols.fetchall()}:
                await conn.exec_driver_sql(
                    "ALTER TABLE telegram_messages ADD COLUMN incident_fingerprint VARCHAR(64)"
                )
            await conn.exec_driver_sql(
                "CREATE INDEX IF NOT EXISTS ix_tg_org_incident "
                "ON telegram_messages (org, incident_fingerprint)"
            )

    # ===== Assets =====
    async def ensure_asset(self, org: str, hostname: str | None) -> AssetType | None:
        """
        Ensure hostname exists in DB.
        If missing -> create with UNCLASSIFIED.
        Returns current asset type (or None if hostname is empty).
        """
        if not hostname:
            return None
        hn = hostname.strip()
        if not hn:
            return None
        async with self.Session() as s:
            # Атомарно: два IMAP-лупа могут увидеть один и тот же хост одновременно.
            await s.execute(
                sqlite_insert(AssetORM)
                .values(org=org, hostname=hn, type=AssetType.UNCLASSIFIED.value)
                .on_conflict_do_nothing(index_elements=["org", "hostname"])
            )
            await s.commit()
            current = await s.scalar(
                select(AssetORM.type).where(AssetORM.org == org).where(AssetORM.hostname == hn)
            )
        try:
            return AssetType(current)
        except ValueError:
            return AssetType.UNCLASSIFIED

    async def get_asset_by_hostname(
        self, org: str, hostname: str | None
    ) -> tuple[int, str, AssetType] | None:
        if not hostname:
            return None
        hn = hostname.strip()
        if not hn:
            return None
        async with self.Session() as s:
            obj = await s.scalar(
                select(AssetORM).where(AssetORM.org == org).where(AssetORM.hostname == hn)
            )
            if not obj:
                return None
            try:
                t = AssetType(obj.type)
            except Exception:
                t = AssetType.UNCLASSIFIED
            return obj.id, obj.hostname, t

    # ===== Asset recipients (optional per-host notifications) =====
    async def upsert_asset_recipient(
        self,
        *,
        org: str,
        asset_id: int,
        chat_id: int,
        user_id: int,
        min_risk: str = "MEDIUM",
        enabled: bool = True,
    ) -> None:
        now = datetime.now(tz=UTC)
        mr = (min_risk or "MEDIUM").strip().upper()
        if mr not in ("INFO", "MEDIUM", "HIGH", "CRITICAL"):
            mr = "MEDIUM"
        async with self.Session() as s:
            asset = await s.scalar(
                select(AssetORM.id).where(AssetORM.org == org).where(AssetORM.id == asset_id)
            )
            if not asset:
                return
            stmt = sqlite_insert(AssetRecipientORM).values(
                asset_id=asset_id,
                chat_id=int(chat_id),
                user_id=int(user_id),
                enabled=1 if enabled else 0,
                min_risk=mr,
                created_at_utc=now,
            )
            await s.execute(
                stmt.on_conflict_do_update(
                    index_elements=["asset_id", "chat_id"],
                    set_={
                        "user_id": stmt.excluded.user_id,
                        "min_risk": stmt.excluded.min_risk,
                        "enabled": stmt.excluded.enabled,
                    },
                )
            )
            await s.commit()

    async def list_asset_recipients(
        self, *, org: str, asset_id: int
    ) -> list[tuple[int, int, int, str, bool]]:
        """
        Returns [(id, chat_id, user_id, min_risk, enabled)].
        """
        async with self.Session() as s:
            rows = (
                await s.execute(
                    select(AssetRecipientORM)
                    .join(AssetORM, AssetORM.id == AssetRecipientORM.asset_id)
                    .where(AssetORM.org == org)
                    .where(AssetRecipientORM.asset_id == asset_id)
                )
            ).scalars().all()
        out: list[tuple[int, int, int, str, bool]] = []
        for r in rows:
            out.append((r.id, int(r.chat_id), int(r.user_id), (r.min_risk or "MEDIUM"), bool(r.enabled)))
        return out

    async def clear_asset_recipients(self, *, org: str, asset_id: int) -> int:
        async with self.Session() as s:
            owned = select(AssetORM.id).where(AssetORM.org == org).where(AssetORM.id == asset_id)
            res = await s.execute(
                delete(AssetRecipientORM).where(
                    AssetRecipientORM.asset_id == asset_id,
                    AssetRecipientORM.asset_id.in_(owned),
                )
            )
            await s.commit()
            return int(res.rowcount or 0)

    async def list_recipients_for_device(
        self, *, org: str, device: str | None
    ) -> list[tuple[int, int, str, bool]]:
        """
        Returns [(chat_id, user_id, min_risk, enabled)] for a hostname/device.
        """
        if not device:
            return []
        d = device.strip()
        if not d:
            return []
        async with self.Session() as s:
            asset = await s.scalar(
                select(AssetORM).where(AssetORM.org == org).where(AssetORM.hostname == d)
            )
            if not asset:
                return []
            rows = (
                await s.execute(select(AssetRecipientORM).where(AssetRecipientORM.asset_id == asset.id))
            ).scalars().all()
        out: list[tuple[int, int, str, bool]] = []
        for r in rows:
            out.append((int(r.chat_id), int(r.user_id), (r.min_risk or "MEDIUM"), bool(r.enabled)))
        return out

    async def delete_asset_by_id(self, org: str, asset_id: int) -> bool:
        async with self.Session() as s:
            obj = await s.scalar(
                select(AssetORM).where(AssetORM.org == org).where(AssetORM.id == asset_id)
            )
            if not obj:
                return False
            # Привязки получателей удаляем явно: в уже созданной БД у FK может
            # не быть ON DELETE CASCADE.
            await s.execute(
                delete(AssetRecipientORM).where(AssetRecipientORM.asset_id == asset_id)
            )
            await s.delete(obj)
            await s.commit()
            return True

    async def list_assets(self, org: str) -> list[tuple[str, AssetType]]:
        async with self.Session() as s:
            rows = (
                await s.execute(
                    select(AssetORM).where(AssetORM.org == org).order_by(AssetORM.hostname.asc())
                )
            ).scalars().all()
        out: list[tuple[str, AssetType]] = []
        for r in rows:
            try:
                out.append((r.hostname, AssetType(r.type)))
            except Exception:
                continue
        return out

    async def list_assets_detailed(self, org: str) -> list[tuple[int, str, AssetType]]:
        async with self.Session() as s:
            rows = (await s.execute(select(AssetORM).where(AssetORM.org == org))).scalars().all()
        out: list[tuple[int, str, AssetType]] = []
        for r in rows:
            try:
                t = AssetType(r.type)
            except Exception:
                t = AssetType.UNCLASSIFIED
            out.append((r.id, r.hostname, t))
        # sort: UNCLASSIFIED first, then hostname
        prio = {AssetType.UNCLASSIFIED: 0, AssetType.SERVER: 1, AssetType.WORKSTATION: 2}
        out.sort(key=lambda x: (prio.get(x[2], 9), (x[1] or "").lower()))
        return out

    async def get_asset_by_id(self, org: str, asset_id: int) -> tuple[int, str, AssetType] | None:
        async with self.Session() as s:
            obj = await s.scalar(
                select(AssetORM).where(AssetORM.org == org).where(AssetORM.id == asset_id)
            )
            if not obj:
                return None
            try:
                t = AssetType(obj.type)
            except Exception:
                t = AssetType.UNCLASSIFIED
            return obj.id, obj.hostname, t

    async def set_asset_type_by_id(self, org: str, asset_id: int, asset_type: AssetType) -> bool:
        async with self.Session() as s:
            obj = await s.scalar(
                select(AssetORM).where(AssetORM.org == org).where(AssetORM.id == asset_id)
            )
            if not obj:
                return False
            obj.type = asset_type.value
            await s.commit()
            return True

    async def get_asset_type(self, org: str, hostname: str | None) -> AssetType | None:
        if not hostname:
            return None
        hostname = hostname.strip()
        if not hostname:
            return None
        async with self.Session() as s:
            obj = await s.scalar(
                select(AssetORM).where(AssetORM.org == org).where(AssetORM.hostname == hostname)
            )
            if not obj:
                return None
            try:
                return AssetType(obj.type)
            except Exception:
                return None

    # ===== Ingest =====
    async def upsert_email(
        self,
        org: str,
        uid: str,
        raw_text: str,
        message_id: str | None = None,
        subject: str | None = None,
        from_email: str | None = None,
        date_utc: datetime | None = None,
    ) -> tuple[int, bool]:
        async with self.Session() as s:
            # raw_text не перезаписываем, чтобы callback "Подробности" был стабилен.
            stmt = (
                sqlite_insert(EmailORM)
                .values(
                    org=org,
                    uid=uid,
                    raw_text=raw_text,
                    message_id=message_id,
                    subject=subject,
                    from_email=from_email,
                    date_utc=date_utc,
                    telegram_sent=0,
                )
                .on_conflict_do_nothing(index_elements=["org", "uid"])
                .returning(EmailORM.id)
            )
            new_id = await s.scalar(stmt)
            await s.commit()
            if new_id is not None:
                return int(new_id), True
            existing_id = await s.scalar(
                select(EmailORM.id).where(EmailORM.org == org).where(EmailORM.uid == uid)
            )
            return int(existing_id), False

    async def mark_email_telegram_sent(self, org: str, email_id: int, when_utc: datetime) -> None:
        async with self.Session() as s:
            obj = await s.scalar(
                select(EmailORM).where(EmailORM.org == org).where(EmailORM.id == email_id)
            )
            if not obj:
                return
            obj.telegram_sent = 1
            obj.telegram_sent_at_utc = when_utc
            await s.commit()

    async def add_telegram_message(
        self,
        *,
        org: str,
        email_id: int,
        device: str | None,
        chat_id: int,
        telegram_message_id: int,
        sent_at_utc: datetime,
        risk_level: str,
        ai_enabled: bool,
        model_used: str | None,
        llm_fallback: str | None,
        text_sent: str,
        incident_fingerprint: str | None = None,
    ) -> int:
        async with self.Session() as s:
            obj = TelegramMessageORM(
                org=org,
                email_id=email_id,
                device=(device.strip() if device else None),
                chat_id=chat_id,
                telegram_message_id=telegram_message_id,
                sent_at_utc=sent_at_utc,
                risk_level=risk_level,
                incident_fingerprint=incident_fingerprint,
                ai_enabled=1 if ai_enabled else 0,
                model_used=model_used,
                llm_fallback=llm_fallback,
                text_sent=text_sent,
            )
            s.add(obj)
            await s.commit()
            await s.refresh(obj)
            return obj.id

    async def list_telegram_history_for_device(
        self,
        *,
        org: str,
        device: str,
        since_utc: datetime,
        limit: int,
        offset: int = 0,
    ) -> list[tuple[int, datetime, str, int]]:
        """
        Returns list of sent alerts for a device:
        (tg_msg_pk, sent_at_utc, risk_level, email_id)
        """
        d = device.strip()
        if not d:
            return []
        async with self.Session() as s:
            q = (
                select(
                    TelegramMessageORM.id,
                    TelegramMessageORM.sent_at_utc,
                    TelegramMessageORM.risk_level,
                    TelegramMessageORM.email_id,
                )
                .where(TelegramMessageORM.org == org)
                .where(TelegramMessageORM.device == d)
                .where(TelegramMessageORM.sent_at_utc >= since_utc)
                .order_by(TelegramMessageORM.sent_at_utc.desc())
                .offset(offset)
                .limit(limit)
            )
            rows = (await s.execute(q)).all()
        return [(r[0], r[1], r[2], r[3]) for r in rows]

    async def count_telegram_history_for_device(
        self, *, org: str, device: str, since_utc: datetime
    ) -> int:
        d = device.strip()
        if not d:
            return 0
        async with self.Session() as s:
            q = (
                select(func.count())
                .select_from(TelegramMessageORM)
                .where(TelegramMessageORM.org == org)
                .where(TelegramMessageORM.device == d)
                .where(TelegramMessageORM.sent_at_utc >= since_utc)
            )
            return int((await s.scalar(q)) or 0)

    async def get_telegram_message_text(self, org: str, tg_msg_id: int) -> tuple[str, int] | None:
        """
        Returns (text_sent, email_id) for a stored Telegram message.
        """
        async with self.Session() as s:
            obj = await s.scalar(
                select(TelegramMessageORM)
                .where(TelegramMessageORM.org == org)
                .where(TelegramMessageORM.id == tg_msg_id)
            )
            if not obj:
                return None
            return obj.text_sent, obj.email_id

    async def is_email_telegram_sent(self, org: str, email_id: int) -> bool:
        async with self.Session() as s:
            obj = await s.scalar(
                select(EmailORM).where(EmailORM.org == org).where(EmailORM.id == email_id)
            )
            return bool(obj and obj.telegram_sent)

    async def get_latest_telegram_message_for_email(
        self, org: str, email_id: int
    ) -> tuple[str, str] | None:
        """
        Returns (text_sent, risk_level) for the latest stored Telegram message for this email_id.
        Useful for "replay" to newly bound recipients without re-running AI.
        """
        async with self.Session() as s:
            q = (
                select(TelegramMessageORM)
                .where(TelegramMessageORM.org == org)
                .where(TelegramMessageORM.email_id == email_id)
                .order_by(TelegramMessageORM.id.desc())
                .limit(1)
            )
            obj = (await s.execute(q)).scalars().first()
            if not obj:
                return None
            return obj.text_sent, obj.risk_level

    async def list_telegram_messages_for_email(
        self, org: str, email_id: int
    ) -> list[tuple[int, int, int, str]]:
        """
        Returns [(tg_msg_pk, chat_id, telegram_message_id, text_sent)] for an email.
        Используется, чтобы отметить «В работу»/«Закрыто» во всех копиях алерта.
        """
        async with self.Session() as s:
            rows = (
                await s.execute(
                    select(TelegramMessageORM)
                    .where(TelegramMessageORM.org == org)
                    .where(TelegramMessageORM.email_id == email_id)
                    .order_by(TelegramMessageORM.id.asc())
                )
            ).scalars().all()
        return [(r.id, int(r.chat_id), int(r.telegram_message_id), r.text_sent) for r in rows]

    async def list_latest_telegram_messages_for_incident(
        self, org: str, fingerprint: str
    ) -> list[tuple[int, int, int, str]]:
        """
        Последнее сообщение по инциденту в каждом чате:
        [(tg_msg_pk, chat_id, telegram_message_id, text_sent)].
        Нужно для редактирования повторов вместо новых сообщений.
        """
        async with self.Session() as s:
            rows = (
                await s.execute(
                    select(TelegramMessageORM)
                    .where(TelegramMessageORM.org == org)
                    .where(TelegramMessageORM.incident_fingerprint == fingerprint)
                    .order_by(TelegramMessageORM.id.desc())
                )
            ).scalars().all()
        out: list[tuple[int, int, int, str]] = []
        seen_chats: set[int] = set()
        for r in rows:
            chat_id = int(r.chat_id)
            if chat_id in seen_chats:
                continue
            seen_chats.add(chat_id)
            out.append((r.id, chat_id, int(r.telegram_message_id), r.text_sent))
        return out

    async def update_telegram_message_text(
        self,
        org: str,
        tg_msg_id: int,
        *,
        text_sent: str,
        email_id: int | None = None,
        risk_level: str | None = None,
        sent_at_utc: datetime | None = None,
    ) -> None:
        """
        Обновляет запись после редактирования уже отправленного алерта.
        Не переданные поля (email_id/risk_level/sent_at_utc) не меняются —
        это нужно для отметок «В работу»/«Закрыто», которые правят только текст.
        """
        async with self.Session() as s:
            obj = await s.scalar(
                select(TelegramMessageORM)
                .where(TelegramMessageORM.org == org)
                .where(TelegramMessageORM.id == tg_msg_id)
            )
            if not obj:
                return
            obj.text_sent = text_sent
            if email_id is not None:
                obj.email_id = email_id
            if risk_level is not None:
                obj.risk_level = risk_level
            if sent_at_utc is not None:
                obj.sent_at_utc = sent_at_utc
            await s.commit()

    async def get_incident_fingerprint_for_email(self, org: str, email_id: int) -> str | None:
        """Восстанавливает incident_fingerprint из сохранённого события письма."""
        async with self.Session() as s:
            row = await s.scalar(
                select(EventORM)
                .where(EventORM.org == org)
                .where(EventORM.email_id == email_id)
                .order_by(EventORM.id.asc())
                .limit(1)
            )
        if not row:
            return None
        event = KasperskyEvent(
            vendor_severity=row.vendor_severity,
            device=row.device,
            event_type=row.event_type,
            detection_name=row.detection_name,
            object_path=row.object_path,
            process_name=row.process_name,
            sha256=row.sha256,
            user=row.user,
            result=row.result,
            event_time=row.event_time_utc,
        )
        return event.incident_fingerprint()

    # ===== Incident work state («В работу» / «Закрыто») =====
    async def get_incident_state(
        self, org: str, fingerprint: str
    ) -> tuple[str, str, datetime] | None:
        """Returns (state, updated_by_name, updated_at_utc) or None."""
        async with self.Session() as s:
            obj = await s.get(IncidentStateORM, (org, fingerprint))
            if not obj:
                return None
            return obj.state, obj.updated_by_name, _as_utc(obj.updated_at_utc) or datetime.now(tz=UTC)

    async def set_incident_state(
        self,
        org: str,
        fingerprint: str,
        *,
        state: str,
        user_id: int,
        user_name: str,
        now_utc: datetime,
    ) -> None:
        async with self.Session() as s:
            stmt = sqlite_insert(IncidentStateORM).values(
                org=org,
                fingerprint=fingerprint,
                state=state,
                updated_by_user_id=int(user_id),
                updated_by_name=user_name,
                updated_at_utc=now_utc,
            )
            await s.execute(
                stmt.on_conflict_do_update(
                    index_elements=["org", "fingerprint"],
                    set_={
                        "state": stmt.excluded.state,
                        "updated_by_user_id": stmt.excluded.updated_by_user_id,
                        "updated_by_name": stmt.excluded.updated_by_name,
                        "updated_at_utc": stmt.excluded.updated_at_utc,
                    },
                )
            )
            await s.commit()

    async def clear_incident_state(self, org: str, fingerprint: str) -> None:
        """Новый алерт по инциденту снимает старую отметку «Закрыто»."""
        async with self.Session() as s:
            await s.execute(
                delete(IncidentStateORM)
                .where(IncidentStateORM.org == org)
                .where(IncidentStateORM.fingerprint == fingerprint)
            )
            await s.commit()

    async def has_telegram_message(self, *, org: str, email_id: int, chat_id: int) -> bool:
        async with self.Session() as s:
            q = (
                select(TelegramMessageORM.id)
                .where(TelegramMessageORM.org == org)
                .where(TelegramMessageORM.email_id == email_id)
                .where(TelegramMessageORM.chat_id == int(chat_id))
                .limit(1)
            )
            return (await s.execute(q)).first() is not None

    async def insert_event(self, org: str, email_id: int, ev: KasperskyEvent) -> int:
        now = datetime.now(tz=UTC)
        fp = ev.fingerprint()
        async with self.Session() as s:
            obj = EventORM(
                org=org,
                email_id=email_id,
                vendor_severity=ev.vendor_severity,
                device=ev.device,
                event_type=ev.event_type,
                detection_name=ev.detection_name,
                object_path=ev.object_path,
                process_name=ev.process_name,
                sha256=ev.sha256,
                user=ev.user,
                result=ev.result,
                event_time_utc=ev.event_time,
                fingerprint=fp,
                created_at_utc=now,
            )
            s.add(obj)
            await s.commit()
            await s.refresh(obj)
            return obj.id

    async def list_recent_events_for_preview(
        self, *, org: str, limit: int = 50
    ) -> list[tuple[int, KasperskyEvent]]:
        """
        Read-only event history for local alert previews.

        Returns [(email_id, event)] newest first. It deliberately does not expose
        raw email text and does not mutate delivery/dedup state.
        """
        safe_limit = max(1, min(int(limit), 500))
        async with self.Session() as s:
            rows = (
                await s.execute(
                    select(EventORM)
                    .where(EventORM.org == org)
                    .order_by(EventORM.id.desc())
                    .limit(safe_limit)
                )
            ).scalars().all()

        out: list[tuple[int, KasperskyEvent]] = []
        for row in rows:
            out.append(
                (
                    row.email_id,
                    KasperskyEvent(
                        vendor_severity=row.vendor_severity,
                        device=row.device,
                        event_type=row.event_type,
                        detection_name=row.detection_name,
                        object_path=row.object_path,
                        process_name=row.process_name,
                        sha256=row.sha256,
                        user=row.user,
                        result=row.result,
                        event_time=row.event_time_utc,
                    ),
                )
            )
        return out

    async def get_email_raw_text(self, org: str, email_id: int) -> str | None:
        async with self.Session() as s:
            obj = await s.scalar(
                select(EmailORM).where(EmailORM.org == org).where(EmailORM.id == email_id)
            )
            return obj.raw_text if obj else None

    # ===== External reputation cache (общий для всех организаций) =====
    async def get_reputation_cache(
        self,
        *,
        provider: str,
        indicator: str,
        now_utc: datetime,
    ) -> dict | None:
        provider_key = provider.strip().lower()
        indicator_key = indicator.strip().lower()
        if not provider_key or not indicator_key:
            return None
        async with self.Session() as s:
            obj = await s.scalar(
                select(ReputationCacheORM)
                .where(ReputationCacheORM.provider == provider_key)
                .where(ReputationCacheORM.indicator == indicator_key)
            )
            if not obj:
                return None
            expires = obj.expires_at_utc
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=UTC)
            if expires <= now_utc:
                return None
            try:
                value = json.loads(obj.result_json)
            except Exception:
                return None
            return value if isinstance(value, dict) else None

    async def upsert_reputation_cache(
        self,
        *,
        provider: str,
        indicator: str,
        result: dict,
        fetched_at_utc: datetime,
        expires_at_utc: datetime,
    ) -> None:
        provider_key = provider.strip().lower()
        indicator_key = indicator.strip().lower()
        if not provider_key or not indicator_key:
            return
        payload = json.dumps(result, ensure_ascii=False, separators=(",", ":"))
        async with self.Session() as s:
            stmt = sqlite_insert(ReputationCacheORM).values(
                provider=provider_key,
                indicator=indicator_key,
                result_json=payload,
                fetched_at_utc=fetched_at_utc,
                expires_at_utc=expires_at_utc,
            )
            await s.execute(
                stmt.on_conflict_do_update(
                    index_elements=["provider", "indicator"],
                    set_={
                        "result_json": stmt.excluded.result_json,
                        "fetched_at_utc": stmt.excluded.fetched_at_utc,
                        "expires_at_utc": stmt.excluded.expires_at_utc,
                    },
                )
            )
            # Просроченные записи никому не отдаются — подчищаем попутно,
            # чтобы кеш не рос бесконечно.
            await s.execute(
                delete(ReputationCacheORM).where(ReputationCacheORM.expires_at_utc <= fetched_at_utc)
            )
            await s.commit()

    # ===== Dedup =====
    async def should_send_alert(
        self,
        org: str,
        fingerprint: str,
        now_utc: datetime,
        window_seconds: int,
        repeat_threshold: int,
        email_id: int,
        status: str,
    ) -> tuple[bool, int, str]:
        """
        Returns (send_alert, current_count, reason).

        reason: new | lifecycle | window | repeat | suppressed.
        "repeat" — бёрст повторов в окне: доставляется редактированием
        уже отправленного алерта, а не новым сообщением.

        Spec:
        - Если повтор в окне window_seconds: инкрементировать счетчик, не слать новый алерт
          до превышения repeat_threshold.
        - Значимый lifecycle transition (UNKNOWN/ACTIVE -> BLOCKED/REMOVED,
          UNKNOWN/BLOCKED/REMOVED -> ACTIVE) отправляется сразу.
        - Состояние живёт в рамках одной организации (org + fingerprint).

        Здесь коммитится только счётчик наблюдений. Отметка о доставке
        (last_seen/last_alert_at/last_status при send=True) ставится в
        confirm_alert_sent() — иначе сбой Telegram "съел" бы алерт на всё окно.
        """
        current_status = (status or "UNKNOWN").strip().upper()
        terminal_statuses = {"BLOCKED", "REMOVED"}
        async with self.Session() as s:
            row = await s.get(DedupORM, (org, fingerprint))
            if row is None:
                s.add(
                    DedupORM(
                        org=org,
                        fingerprint=fingerprint,
                        first_seen_utc=now_utc,
                        last_seen_utc=now_utc,
                        count=1,
                        last_alert_at_utc=None,
                        last_email_id=email_id,
                        last_status=None,
                    )
                )
                await s.commit()
                return True, 1, "new"

            last_seen = _as_utc(row.last_seen_utc) or now_utc
            last_alert = _as_utc(row.last_alert_at_utc)
            previous_status = (row.last_status or "").strip().upper()

            row.count += 1
            row.last_email_id = email_id

            lifecycle_transition = False
            if previous_status and previous_status != current_status:
                if current_status in terminal_statuses and previous_status not in terminal_statuses:
                    lifecycle_transition = True
                elif current_status == "ACTIVE" and previous_status != "ACTIVE":
                    lifecycle_transition = True

            within = (now_utc - last_seen) <= timedelta(seconds=window_seconds)
            if last_alert is None:
                # по этому инциденту ещё ничего не доставлено
                send = True
                reason = "new"
            elif lifecycle_transition:
                send = True
                reason = "lifecycle"
            elif not within:
                # окно истекло — считаем это новым алертом
                send = True
                reason = "window"
            else:
                # превышен порог в окне — обновляем счётчик повторов в уже
                # отправленном алерте, но не чаще окна
                send = row.count >= repeat_threshold and (
                    (now_utc - last_alert) > timedelta(seconds=window_seconds)
                )
                reason = "repeat" if send else "suppressed"

            if not send:
                row.last_seen_utc = now_utc
                row.last_status = _merge_status(previous_status, current_status)

            await s.commit()
            return send, row.count, reason

    async def confirm_alert_sent(
        self, org: str, fingerprint: str, now_utc: datetime, status: str
    ) -> None:
        """Фиксирует факт доставки алерта: с этого момента работает анти-спам окно."""
        current_status = (status or "UNKNOWN").strip().upper()
        async with self.Session() as s:
            row = await s.get(DedupORM, (org, fingerprint))
            if row is None:
                return
            previous_status = (row.last_status or "").strip().upper()
            row.last_seen_utc = now_utc
            row.last_alert_at_utc = now_utc
            row.last_status = _merge_status(previous_status, current_status)
            await s.commit()
