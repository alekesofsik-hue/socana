from __future__ import annotations

from dataclasses import dataclass
import html
from datetime import UTC, datetime, timedelta

from aiogram import Bot, Dispatcher, F, Router
from aiogram.filters import Command, CommandStart
from aiogram.types import (
    BufferedInputFile,
    CallbackQuery,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    KeyboardButton,
    KeyboardButtonRequestUsers,
    Message as TgMessage,
    ReplyKeyboardMarkup,
    ReplyKeyboardRemove,
)

from soc_core.config import OrgSettings
from soc_core.database import Database
from soc_core.models import AssetType, DispatchMessage, RiskLevel


DETAILS_CB_PREFIX = "details:"
WORK_CB_PREFIX = "work:"
ASSET_CB_PREFIX = "asset:"
ASSET_PAGE_SIZE = 10
ASSET_HISTORY_PAGE_SIZE = 10

# Сентинел футера статуса обработки: по нему находим и заменяем старую отметку.
_WORK_STATE_SENTINEL = "\n\n📌 <b>Статус:</b> "


def strip_work_state(text: str) -> str:
    idx = text.find(_WORK_STATE_SENTINEL)
    return text[:idx] if idx != -1 else text


def work_state_footer(state: str, user_name: str, when_utc: datetime) -> str:
    label = "🛠 В работу" if state == "IN_PROGRESS" else "✅ Закрыто"
    stamp = when_utc.astimezone(UTC).strftime("%d.%m %H:%M UTC")
    return f"{_WORK_STATE_SENTINEL}{label} — {html.escape(user_name)} · {stamp}"


def alert_kb(email_id: int, *, include_details: bool) -> InlineKeyboardMarkup:
    rows = [
        [
            InlineKeyboardButton(text="🛠 В работу", callback_data=f"{WORK_CB_PREFIX}prog:{email_id}"),
            InlineKeyboardButton(text="✅ Закрыть", callback_data=f"{WORK_CB_PREFIX}done:{email_id}"),
        ]
    ]
    if include_details:
        rows.append(
            [InlineKeyboardButton(text="📄 Подробности (.eml)", callback_data=f"{DETAILS_CB_PREFIX}{email_id}")]
        )
    return InlineKeyboardMarkup(inline_keyboard=rows)


def _icon(level: RiskLevel) -> str:
    if level in (RiskLevel.CRITICAL, RiskLevel.HIGH):
        return "🔴"
    if level == RiskLevel.MEDIUM:
        return "🟡"
    return "🟢"


def _clamp(n: int, lo: int, hi: int) -> int:
    return max(lo, min(hi, n))


def _assets_list_text(*, org_label: str, total: int, page: int, pages: int) -> str:
    return (
        f"Assets manager — {org_label}\n"
        f"Total: {total} | Page: {page + 1}/{pages}\n\n"
        "Tap a host to classify it as SERVER / WORKSTATION or delete it.\n"
        "UNCLASSIFIED hosts are shown first."
    )


def _assets_list_kb(items: list[tuple[int, str, AssetType]], *, page: int, pages: int) -> InlineKeyboardMarkup:
    kb: list[list[InlineKeyboardButton]] = []
    for asset_id, hostname, t in items:
        kb.append(
            [
                InlineKeyboardButton(
                    text=f"{hostname} ({t.value})",
                    callback_data=f"{ASSET_CB_PREFIX}open:{asset_id}:{page}",
                )
            ]
        )
    nav: list[InlineKeyboardButton] = []
    if page > 0:
        nav.append(
            InlineKeyboardButton(text="⬅ Prev", callback_data=f"{ASSET_CB_PREFIX}list:{page - 1}")
        )
    nav.append(InlineKeyboardButton(text="🔄 Refresh", callback_data=f"{ASSET_CB_PREFIX}list:{page}"))
    if page < pages - 1:
        nav.append(
            InlineKeyboardButton(text="Next ➡", callback_data=f"{ASSET_CB_PREFIX}list:{page + 1}")
        )
    if nav:
        kb.append(nav)
    return InlineKeyboardMarkup(inline_keyboard=kb)


def _asset_manage_text(
    hostname: str,
    t: AssetType,
    *,
    recipients: list[tuple[int, int, str, bool]] | None = None,
) -> str:
    extra = ""
    if t == AssetType.UNCLASSIFIED:
        extra = "\n\nThis host is UNCLASSIFIED. Please set SERVER or WORKSTATION."
    rec = ""
    if recipients:
        lines = []
        for _chat_id, user_id, min_risk, enabled in recipients:
            state = "ON" if enabled else "OFF"
            lines.append(f"- user_id={user_id} | min_risk={min_risk} | {state}")
        rec = "\n\nRecipients (optional):\n" + "\n".join(lines)
    return f"Asset: {hostname}\nType: {t.value}{extra}{rec}"


def _asset_manage_kb(asset_id: int, *, page: int) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="✅ Mark SERVER",
                    callback_data=f"{ASSET_CB_PREFIX}set:{asset_id}:{AssetType.SERVER.value}:{page}",
                ),
                InlineKeyboardButton(
                    text="✅ Mark WORKSTATION",
                    callback_data=f"{ASSET_CB_PREFIX}set:{asset_id}:{AssetType.WORKSTATION.value}:{page}",
                ),
            ],
            [
                InlineKeyboardButton(
                    text="📜 History (8d)",
                    callback_data=f"{ASSET_CB_PREFIX}hist:{asset_id}:{page}:0",
                ),
            ],
            [
                InlineKeyboardButton(
                    text="➕ Bind owner",
                    callback_data=f"{ASSET_CB_PREFIX}bind:{asset_id}:{page}:MEDIUM",
                )
            ],
            [
                InlineKeyboardButton(
                    text="🧹 Clear owners",
                    callback_data=f"{ASSET_CB_PREFIX}oclr:{asset_id}:{page}",
                )
            ],
            [
                InlineKeyboardButton(
                    text="🗑 Delete",
                    callback_data=f"{ASSET_CB_PREFIX}delc:{asset_id}:{page}",
                ),
                InlineKeyboardButton(text="⬅ Back", callback_data=f"{ASSET_CB_PREFIX}list:{page}"),
            ],
        ]
    )

## claim flow removed (manual admin binding via /bind)


def _bind_owner_text(hostname: str, *, min_risk: str) -> str:
    return (
        f"Bind owner for host: {hostname}\n"
        f"Min risk: {min_risk}\n\n"
        "Нажмите «👤 Выбрать владельца» под полем ввода и выберите пользователя.\n"
        "Владелец должен предварительно нажать /start у этого бота.\n"
        "Запасной вариант: /bind HOST USER_ID [MIN_RISK]."
    )


def _bind_owner_kb(asset_id: int, *, page: int, min_risk: str) -> InlineKeyboardMarkup:
    mr = (min_risk or "MEDIUM").upper()
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text=("✅ INFO" if mr == "INFO" else "INFO"),
                    callback_data=f"{ASSET_CB_PREFIX}bind:{asset_id}:{page}:INFO",
                ),
                InlineKeyboardButton(
                    text=("✅ MEDIUM" if mr == "MEDIUM" else "MEDIUM"),
                    callback_data=f"{ASSET_CB_PREFIX}bind:{asset_id}:{page}:MEDIUM",
                ),
            ],
            [
                InlineKeyboardButton(
                    text=("✅ HIGH" if mr == "HIGH" else "HIGH"),
                    callback_data=f"{ASSET_CB_PREFIX}bind:{asset_id}:{page}:HIGH",
                ),
                InlineKeyboardButton(
                    text=("✅ CRITICAL" if mr == "CRITICAL" else "CRITICAL"),
                    callback_data=f"{ASSET_CB_PREFIX}bind:{asset_id}:{page}:CRITICAL",
                ),
            ],
            [
                InlineKeyboardButton(
                    text="⬅ Back to asset",
                    callback_data=f"{ASSET_CB_PREFIX}open:{asset_id}:{page}",
                )
            ],
        ]
    )

def _asset_delete_confirm_kb(asset_id: int, *, page: int) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="YES, delete",
                    callback_data=f"{ASSET_CB_PREFIX}del:{asset_id}:{page}",
                ),
                InlineKeyboardButton(text="Cancel", callback_data=f"{ASSET_CB_PREFIX}open:{asset_id}:{page}"),
            ]
        ]
    )

def _history_list_text(hostname: str, *, total: int, page: int, pages: int) -> str:
    return (
        f"History (last 8 days) for: {hostname}\n"
        f"Total sent alerts: {total} | Page: {page + 1}/{pages}\n\n"
        "Tap an item to view the exact Telegram text that was sent then."
    )


def _history_list_kb(
    rows: list[tuple[int, datetime, str, int]],
    *,
    asset_id: int,
    asset_page: int,
    page: int,
    pages: int,
) -> InlineKeyboardMarkup:
    kb: list[list[InlineKeyboardButton]] = []
    for tg_msg_id, sent_at, risk, email_id in rows:
        stamp = sent_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M")
        kb.append(
            [
                InlineKeyboardButton(
                    text=f"{stamp} | {risk} | email_id={email_id}",
                    callback_data=f"{ASSET_CB_PREFIX}histopen:{asset_id}:{asset_page}:{page}:{tg_msg_id}",
                )
            ]
        )

    nav: list[InlineKeyboardButton] = []
    if page > 0:
        nav.append(
            InlineKeyboardButton(
                text="⬅ Prev",
                callback_data=f"{ASSET_CB_PREFIX}hist:{asset_id}:{asset_page}:{page - 1}",
            )
        )
    nav.append(
        InlineKeyboardButton(
            text="🔄 Refresh",
            callback_data=f"{ASSET_CB_PREFIX}hist:{asset_id}:{asset_page}:{page}",
        )
    )
    if page < pages - 1:
        nav.append(
            InlineKeyboardButton(
                text="Next ➡",
                callback_data=f"{ASSET_CB_PREFIX}hist:{asset_id}:{asset_page}:{page + 1}",
            )
        )
    if nav:
        kb.append(nav)
    kb.append([InlineKeyboardButton(text="⬅ Back to asset", callback_data=f"{ASSET_CB_PREFIX}open:{asset_id}:{asset_page}")])
    return InlineKeyboardMarkup(inline_keyboard=kb)


def _history_view_kb(*, asset_id: int, asset_page: int, hist_page: int) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        inline_keyboard=[
            [
                InlineKeyboardButton(
                    text="⬅ Back to history",
                    callback_data=f"{ASSET_CB_PREFIX}hist:{asset_id}:{asset_page}:{hist_page}",
                )
            ]
        ]
    )


@dataclass
class BotRuntime:
    bot: Bot
    dp: Dispatcher
    router: Router
    org: OrgSettings


def build_bot(db: Database, org: OrgSettings) -> BotRuntime:
    # org.id — строковый slug организации для изоляции данных в БД
    org_id = org.id
    bot = Bot(token=org.telegram_bot_token)
    router = Router()
    dp = Dispatcher()
    dp.include_router(router)

    # "Simple & safe" mode:
    # - users can always /start to see their user_id (onboarding)
    # - only admins (telegram_admin_user_ids) can manage /assets and view raw emails
    # Пустой список админов не должен превращать allowed_user_ids в админов.
    admin_set = set(org.telegram_admin_user_ids or [])
    admin_chat_set = set(org.admin_chats)
    # admin_user_id -> (asset_id, asset_page, min_risk, origin_chat_id, origin_message_id)
    bind_sessions: dict[int, tuple[int, int, str, int, int]] = {}

    def _is_admin(user_id: int | None) -> bool:
        if user_id is None:
            return False
        return user_id in admin_set

    async def _deny_message(m: TgMessage) -> None:
        await m.answer("Access denied.")

    async def _deny_callback(cb: CallbackQuery) -> None:
        try:
            await cb.answer("Access denied.", show_alert=True)
        except Exception:
            pass

    @router.message(CommandStart())
    async def start(m: TgMessage) -> None:
        uid = m.from_user.id if m.from_user else None
        await m.answer(
            "SOCANA bot is running.\n\n"
            f"Организация: {org.label} ({org.id})\n\n"
            f"Your Telegram ID:\nuser_id={uid}\nchat_id={m.chat.id}\n\n"
            "Commands:\n"
            "- /assets (admin: manage hosts)\n"
            "- /whoami (show your Telegram ids)\n"
        )

    @router.message(Command("whoami"))
    async def whoami(m: TgMessage) -> None:
        uid = m.from_user.id if m.from_user else None
        await m.answer(f"user_id={uid}\nchat_id={m.chat.id}\nОрганизация: {org.label} ({org.id})")

    @router.message(Command("bind"))
    async def bind_owner(m: TgMessage) -> None:
        if not _is_admin(m.from_user.id if m.from_user else None):
            await _deny_message(m)
            return
        # /bind HOST USER_ID [MIN_RISK]
        text = (m.text or "").strip()
        parts = text.split()
        if len(parts) < 3:
            await m.answer("Usage: /bind <HOSTNAME> <USER_ID> [INFO|MEDIUM|HIGH|CRITICAL]\nExample: /bind HOST-PC 123456789 HIGH")
            return
        hostname = parts[1].strip()
        try:
            user_id = int(parts[2].strip())
        except Exception:
            await m.answer("USER_ID must be an integer. Ask the user to /start and copy user_id.")
            return
        min_risk = (parts[3].strip().upper() if len(parts) >= 4 else "MEDIUM")
        try:
            await db.ensure_asset(org_id, hostname)
        except Exception:
            pass
        asset = await db.get_asset_by_hostname(org_id, hostname)
        if not asset:
            await m.answer("Host not found.")
            return
        asset_id, hn, _t = asset
        # In private chat with the bot, chat_id == user_id (after /start). We store both.
        await db.upsert_asset_recipient(org=org_id, asset_id=asset_id, chat_id=user_id, user_id=user_id, min_risk=min_risk, enabled=True)
        await m.answer(f"OK: bound host `{hn}` -> owner user_id={user_id} (min_risk={min_risk}).")

    @router.message(F.users_shared)
    async def _bind_owner_shared(m: TgMessage) -> None:
        """
        Владелец выбирается нативной кнопкой request_users (UsersShared),
        без ручного ввода user_id цифрами.
        """
        uid = m.from_user.id if m.from_user else None
        if uid is None or not _is_admin(uid):
            return
        session = bind_sessions.pop(uid, None)
        if not session:
            await m.answer(
                "Сначала откройте /assets → «Bind owner» у нужного хоста.",
                reply_markup=ReplyKeyboardRemove(),
            )
            return
        asset_id, asset_page, min_risk, origin_chat_id, origin_message_id = session
        asset = await db.get_asset_by_id(org_id, asset_id)
        if not asset:
            await m.answer("Host not found (asset deleted?).", reply_markup=ReplyKeyboardRemove())
            return
        _, hostname, t = asset
        shared = m.users_shared
        if shared is None or not shared.users:
            await m.answer("Пользователь не выбран.", reply_markup=ReplyKeyboardRemove())
            return
        for u in shared.users:
            await db.upsert_asset_recipient(
                org=org_id,
                asset_id=asset_id,
                chat_id=u.user_id,
                user_id=u.user_id,
                min_risk=min_risk,
                enabled=True,
            )
        # Update the assets card message (best-effort)
        try:
            recs0 = await db.list_asset_recipients(org=org_id, asset_id=asset_id)
            recs = [(r[1], r[2], r[3], r[4]) for r in recs0]
            await bot.edit_message_text(
                chat_id=origin_chat_id,
                message_id=origin_message_id,
                text=_asset_manage_text(hostname, t, recipients=recs),
                reply_markup=_asset_manage_kb(asset_id, page=asset_page),
            )
        except Exception:
            pass
        owners = ", ".join(str(u.user_id) for u in shared.users)
        await m.answer(
            f"OK: bound host `{hostname}` -> owner(s) {owners} (min_risk={min_risk}).",
            reply_markup=ReplyKeyboardRemove(),
        )

    @router.message(Command("unbind"))
    async def unbind_owner(m: TgMessage) -> None:
        if not _is_admin(m.from_user.id if m.from_user else None):
            await _deny_message(m)
            return
        # /unbind HOST (clears all owners for host)
        text = (m.text or "").strip()
        parts = text.split(maxsplit=1)
        if len(parts) < 2 or not parts[1].strip():
            await m.answer("Usage: /unbind <HOSTNAME>\nExample: /unbind HOST-PC")
            return
        hostname = parts[1].strip()
        asset = await db.get_asset_by_hostname(org_id, hostname)
        if not asset:
            await m.answer("Host not found.")
            return
        asset_id, hn, _t = asset
        n = await db.clear_asset_recipients(org=org_id, asset_id=asset_id)
        await m.answer(f"OK: cleared {n} owner(s) for host `{hn}`.")

    async def _send_assets_list(m: TgMessage, *, page: int = 0) -> None:
        if not _is_admin(m.from_user.id if m.from_user else None):
            await _deny_message(m)
            return
        all_items = await db.list_assets_detailed(org_id)
        total = len(all_items)
        if total == 0:
            await m.answer("No assets yet. They will be auto-added on first seen events.")
            return
        pages = max(1, (total + ASSET_PAGE_SIZE - 1) // ASSET_PAGE_SIZE)
        page = _clamp(page, 0, pages - 1)
        start = page * ASSET_PAGE_SIZE
        chunk = all_items[start : start + ASSET_PAGE_SIZE]
        await m.answer(
            _assets_list_text(org_label=org.label, total=total, page=page, pages=pages),
            reply_markup=_assets_list_kb(chunk, page=page, pages=pages),
        )

    @router.message(Command("assets"))
    async def assets(m: TgMessage) -> None:
        await _send_assets_list(m, page=0)

    @router.message(Command("list_assets"))
    async def list_assets(m: TgMessage) -> None:
        # Backward compatible alias.
        await _send_assets_list(m, page=0)

    @router.message()
    async def fallback(m: TgMessage) -> None:
        # Helps avoid 'Update is not handled' in logs for arbitrary messages.
        # If admin is in "bind owner" flow, don't spam fallback messages.
        uid = m.from_user.id if m.from_user else None
        if uid is not None and uid in bind_sessions:
            return
        await m.answer(
            "Unknown command. Use:\n"
            "- /assets\n"
            "- /whoami\n"
        )

    async def _edit_assets_list(cb: CallbackQuery, *, page: int) -> None:
        all_items = await db.list_assets_detailed(org_id)
        total = len(all_items)
        pages = max(1, (total + ASSET_PAGE_SIZE - 1) // ASSET_PAGE_SIZE)
        page = _clamp(page, 0, pages - 1)
        start = page * ASSET_PAGE_SIZE
        chunk = all_items[start : start + ASSET_PAGE_SIZE]
        if cb.message:
            await cb.message.edit_text(
                _assets_list_text(org_label=org.label, total=total, page=page, pages=pages),
                reply_markup=_assets_list_kb(chunk, page=page, pages=pages),
            )

    @router.callback_query(F.data.startswith(f"{ASSET_CB_PREFIX}list:"))
    async def assets_list_cb(cb: CallbackQuery) -> None:
        if not _is_admin(cb.from_user.id if cb.from_user else None):
            await _deny_callback(cb)
            return
        # leaving bind mode
        if cb.from_user:
            bind_sessions.pop(cb.from_user.id, None)
        try:
            await cb.answer()
        except Exception:
            pass
        parts = (cb.data or "").split(":")
        # asset:list:<page>
        try:
            page = int(parts[2]) if len(parts) >= 3 else 0
        except Exception:
            page = 0
        await _edit_assets_list(cb, page=page)

    @router.callback_query(F.data.startswith(f"{ASSET_CB_PREFIX}open:"))
    async def asset_open_cb(cb: CallbackQuery) -> None:
        if not _is_admin(cb.from_user.id if cb.from_user else None):
            await _deny_callback(cb)
            return
        # leaving bind mode
        if cb.from_user:
            bind_sessions.pop(cb.from_user.id, None)
        try:
            await cb.answer()
        except Exception:
            pass
        parts = (cb.data or "").split(":")
        # asset:open:<id>:<page>
        asset_id = int(parts[2]) if len(parts) >= 3 else 0
        page = int(parts[3]) if len(parts) >= 4 else 0
        item = await db.get_asset_by_id(org_id, asset_id)
        if not item:
            if cb.message:
                await cb.message.edit_text("Not found", reply_markup=_assets_list_kb([], page=page, pages=1))
            return
        _, hostname, t = item
        recs0 = await db.list_asset_recipients(org=org_id, asset_id=asset_id)
        recs = [(r[1], r[2], r[3], r[4]) for r in recs0]
        if cb.message:
            await cb.message.edit_text(
                _asset_manage_text(hostname, t, recipients=recs),
                reply_markup=_asset_manage_kb(asset_id, page=page),
            )

    @router.callback_query(F.data.startswith(f"{ASSET_CB_PREFIX}bind:"))
    async def asset_bind_owner_cb(cb: CallbackQuery) -> None:
        if not _is_admin(cb.from_user.id if cb.from_user else None):
            await _deny_callback(cb)
            return
        try:
            await cb.answer()
        except Exception:
            pass
        if not cb.from_user or not cb.message:
            return
        parts = (cb.data or "").split(":")
        # asset:bind:<asset_id>:<asset_page>:<min_risk>
        asset_id = int(parts[2]) if len(parts) >= 3 else 0
        asset_page = int(parts[3]) if len(parts) >= 4 else 0
        min_risk = (parts[4] if len(parts) >= 5 else "MEDIUM").strip().upper()
        if min_risk not in ("INFO", "MEDIUM", "HIGH", "CRITICAL"):
            min_risk = "MEDIUM"
        asset = await db.get_asset_by_id(org_id, asset_id)
        if not asset:
            await cb.message.edit_text("Not found")
            return
        _, hostname, _t = asset
        already_binding = cb.from_user.id in bind_sessions
        bind_sessions[cb.from_user.id] = (asset_id, asset_page, min_risk, cb.message.chat.id, cb.message.message_id)
        await cb.message.edit_text(
            _bind_owner_text(hostname, min_risk=min_risk),
            reply_markup=_bind_owner_kb(asset_id, page=asset_page, min_risk=min_risk),
        )
        if not already_binding:
            # Reply-клавиатура с нативным выбором пользователя (request_users).
            # При смене min_risk повторно не шлём, чтобы не спамить.
            await cb.message.answer(
                "Выберите владельца кнопкой ниже (или /bind HOST USER_ID).",
                reply_markup=ReplyKeyboardMarkup(
                    keyboard=[
                        [
                            KeyboardButton(
                                text="👤 Выбрать владельца",
                                request_users=KeyboardButtonRequestUsers(
                                    request_id=asset_id,
                                    user_is_bot=False,
                                    max_quantity=1,
                                ),
                            )
                        ]
                    ],
                    resize_keyboard=True,
                    one_time_keyboard=True,
                ),
            )

    @router.callback_query(F.data.startswith(f"{ASSET_CB_PREFIX}set:"))
    async def asset_set_cb(cb: CallbackQuery) -> None:
        if not _is_admin(cb.from_user.id if cb.from_user else None):
            await _deny_callback(cb)
            return
        try:
            await cb.answer()
        except Exception:
            pass
        parts = (cb.data or "").split(":")
        # asset:set:<id>:<type>:<page>
        asset_id = int(parts[2]) if len(parts) >= 3 else 0
        t_raw = parts[3] if len(parts) >= 4 else ""
        page = int(parts[4]) if len(parts) >= 5 else 0
        try:
            t = AssetType(t_raw)
        except Exception:
            t = AssetType.UNCLASSIFIED
        if t == AssetType.UNCLASSIFIED:
            # We don't allow setting back to UNCLASSIFIED via UI.
            if cb.message:
                await cb.message.answer("Type must be SERVER or WORKSTATION.")
            return
        await db.set_asset_type_by_id(org_id, asset_id, t)
        item = await db.get_asset_by_id(org_id, asset_id)
        if not item:
            await _edit_assets_list(cb, page=page)
            return
        _, hostname, t2 = item
        recs0 = await db.list_asset_recipients(org=org_id, asset_id=asset_id)
        recs = [(r[1], r[2], r[3], r[4]) for r in recs0]
        if cb.message:
            await cb.message.edit_text(
                _asset_manage_text(hostname, t2, recipients=recs),
                reply_markup=_asset_manage_kb(asset_id, page=page),
            )

    @router.callback_query(F.data.startswith(f"{ASSET_CB_PREFIX}oclr:"))
    async def asset_owners_clear_cb(cb: CallbackQuery) -> None:
        if not _is_admin(cb.from_user.id if cb.from_user else None):
            await _deny_callback(cb)
            return
        try:
            await cb.answer()
        except Exception:
            pass
        parts = (cb.data or "").split(":")
        asset_id = int(parts[2]) if len(parts) >= 3 else 0
        page = int(parts[3]) if len(parts) >= 4 else 0
        await db.clear_asset_recipients(org=org_id, asset_id=asset_id)
        item = await db.get_asset_by_id(org_id, asset_id)
        if not item:
            await _edit_assets_list(cb, page=page)
            return
        _, hostname, t = item
        if cb.message:
            await cb.message.edit_text(
                _asset_manage_text(hostname, t, recipients=[]),
                reply_markup=_asset_manage_kb(asset_id, page=page),
            )

    @router.callback_query(F.data.startswith(f"{ASSET_CB_PREFIX}delc:"))
    async def asset_delete_confirm_cb(cb: CallbackQuery) -> None:
        if not _is_admin(cb.from_user.id if cb.from_user else None):
            await _deny_callback(cb)
            return
        try:
            await cb.answer()
        except Exception:
            pass
        parts = (cb.data or "").split(":")
        asset_id = int(parts[2]) if len(parts) >= 3 else 0
        page = int(parts[3]) if len(parts) >= 4 else 0
        item = await db.get_asset_by_id(org_id, asset_id)
        if not item:
            await _edit_assets_list(cb, page=page)
            return
        _, hostname, t = item
        if cb.message:
            await cb.message.edit_text(
                f"Delete asset?\n\n{hostname} ({t.value})",
                reply_markup=_asset_delete_confirm_kb(asset_id, page=page),
            )

    @router.callback_query(F.data.startswith(f"{ASSET_CB_PREFIX}del:"))
    async def asset_delete_cb(cb: CallbackQuery) -> None:
        if not _is_admin(cb.from_user.id if cb.from_user else None):
            await _deny_callback(cb)
            return
        try:
            await cb.answer()
        except Exception:
            pass
        parts = (cb.data or "").split(":")
        asset_id = int(parts[2]) if len(parts) >= 3 else 0
        page = int(parts[3]) if len(parts) >= 4 else 0
        await db.delete_asset_by_id(org_id, asset_id)
        await _edit_assets_list(cb, page=page)

    @router.callback_query(F.data.startswith(f"{ASSET_CB_PREFIX}hist:"))
    async def asset_history_cb(cb: CallbackQuery) -> None:
        if not _is_admin(cb.from_user.id if cb.from_user else None):
            await _deny_callback(cb)
            return
        try:
            await cb.answer()
        except Exception:
            pass
        parts = (cb.data or "").split(":")
        # asset:hist:<asset_id>:<asset_page>:<hist_page>
        asset_id = int(parts[2]) if len(parts) >= 3 else 0
        asset_page = int(parts[3]) if len(parts) >= 4 else 0
        hist_page = int(parts[4]) if len(parts) >= 5 else 0

        asset = await db.get_asset_by_id(org_id, asset_id)
        if not asset:
            if cb.message:
                await cb.message.edit_text("Not found")
            return
        _, hostname, _t = asset

        since = datetime.now(tz=UTC) - timedelta(days=8)
        total = await db.count_telegram_history_for_device(org=org_id, device=hostname, since_utc=since)
        pages = max(1, (total + ASSET_HISTORY_PAGE_SIZE - 1) // ASSET_HISTORY_PAGE_SIZE)
        hist_page = _clamp(hist_page, 0, pages - 1)
        rows = await db.list_telegram_history_for_device(
            org=org_id,
            device=hostname,
            since_utc=since,
            limit=ASSET_HISTORY_PAGE_SIZE,
            offset=hist_page * ASSET_HISTORY_PAGE_SIZE,
        )
        if cb.message:
            await cb.message.edit_text(
                _history_list_text(hostname, total=total, page=hist_page, pages=pages),
                reply_markup=_history_list_kb(
                    rows, asset_id=asset_id, asset_page=asset_page, page=hist_page, pages=pages
                ),
            )

    @router.callback_query(F.data.startswith(f"{ASSET_CB_PREFIX}histopen:"))
    async def asset_history_open_cb(cb: CallbackQuery) -> None:
        if not _is_admin(cb.from_user.id if cb.from_user else None):
            await _deny_callback(cb)
            return
        try:
            await cb.answer()
        except Exception:
            pass
        parts = (cb.data or "").split(":")
        # asset:histopen:<asset_id>:<asset_page>:<hist_page>:<tg_msg_id>
        asset_id = int(parts[2]) if len(parts) >= 3 else 0
        asset_page = int(parts[3]) if len(parts) >= 4 else 0
        hist_page = int(parts[4]) if len(parts) >= 5 else 0
        tg_msg_id = int(parts[5]) if len(parts) >= 6 else 0

        res = await db.get_telegram_message_text(org_id, tg_msg_id)
        if not res:
            if cb.message:
                await cb.message.edit_text("Not found", reply_markup=_history_view_kb(asset_id=asset_id, asset_page=asset_page, hist_page=hist_page))
            return
        text_sent, email_id = res
        # We stored exact Telegram text that was sent (includes icon + <pre>...</pre>).
        if cb.message:
            await cb.message.edit_text(
                text_sent,
                parse_mode="HTML",
                reply_markup=InlineKeyboardMarkup(
                    inline_keyboard=[
                        [InlineKeyboardButton(text="🧾 Raw email", callback_data=f"{DETAILS_CB_PREFIX}{email_id}")],
                        [InlineKeyboardButton(text="⬅ Back to history", callback_data=f"{ASSET_CB_PREFIX}hist:{asset_id}:{asset_page}:{hist_page}")],
                    ]
                ),
            )

    @router.callback_query(F.data.startswith(WORK_CB_PREFIX))
    async def work_state_cb(cb: CallbackQuery) -> None:
        """Отметка «В работу»/«Закрыто»: состояние инцидента + футер во всех копиях алерта."""
        uid = cb.from_user.id if cb.from_user else None
        if uid is None:
            await _deny_callback(cb)
            return
        parts = (cb.data or "").split(":")
        # work:<prog|done>:<email_id>
        if len(parts) < 3:
            return
        state = "IN_PROGRESS" if parts[1] == "prog" else "RESOLVED"
        try:
            email_id = int(parts[2])
        except Exception:
            return
        # Права: админ — всегда; владелец — в личке, где он получил этот алерт.
        allowed = _is_admin(uid)
        if not allowed and cb.message and cb.message.chat.type == "private":
            allowed = await db.has_telegram_message(org=org_id, email_id=email_id, chat_id=uid)
        if not allowed:
            await _deny_callback(cb)
            return
        try:
            await cb.answer()
        except Exception:
            pass
        fp = await db.get_incident_fingerprint_for_email(org_id, email_id)
        if not fp:
            if cb.message:
                await cb.message.answer("Не удалось определить инцидент для этого алерта.")
            return
        user_name = cb.from_user.full_name if cb.from_user else str(uid)
        now = datetime.now(tz=UTC)
        await db.set_incident_state(
            org_id, fp, state=state, user_id=uid, user_name=user_name, now_utc=now
        )
        footer = work_state_footer(state, user_name, now)
        for tg_pk, chat_id, tg_msg_id, text in await db.list_telegram_messages_for_email(org_id, email_id):
            new_text = strip_work_state(text) + footer
            try:
                await bot.edit_message_text(
                    chat_id=chat_id,
                    message_id=tg_msg_id,
                    text=new_text,
                    parse_mode="HTML",
                    reply_markup=alert_kb(email_id, include_details=chat_id in admin_chat_set),
                )
                await db.update_telegram_message_text(org_id, tg_pk, text_sent=new_text)
            except Exception:
                # Копия могла быть удалена/недоступна — остальные копии всё равно отмечаем.
                pass

    @router.callback_query(F.data.startswith(DETAILS_CB_PREFIX))
    async def details(cb: CallbackQuery) -> None:
        # Raw email is admins-only (safe by default).
        if not _is_admin(cb.from_user.id if cb.from_user else None):
            await _deny_callback(cb)
            return
        # ACK callback ASAP, otherwise Telegram may return:
        # "query is too old and response timeout expired or query ID is invalid"
        try:
            await cb.answer()
        except Exception:
            # best-effort; don't fail the whole handler
            pass

        data = cb.data or ""
        try:
            email_id = int(data.split(":", 1)[1])
        except Exception:
            if cb.message:
                await cb.message.answer("Bad callback")
            return
        raw = await db.get_email_raw_text(org_id, email_id)
        if not raw:
            if cb.message:
                await cb.message.answer("Not found")
            return
        if not cb.message:
            return
        # Исходное письмо одним файлом .eml: не режем на простыни <pre>-сообщений,
        # письмо можно открыть в почтовом клиенте или переслать коллеге.
        doc = BufferedInputFile(raw.encode("utf-8", errors="replace"), filename=f"socana-email-{email_id}.eml")
        await cb.message.answer_document(document=doc, caption=f"Исходное письмо (email_id={email_id})")

    # claim callbacks removed (manual admin binding flow)

    return BotRuntime(bot=bot, dp=dp, router=router, org=org)


def _render_dispatch_text(msg: DispatchMessage) -> str:
    if msg.is_html:
        # Product alerts are rendered and escaped field-by-field in tasks.py.
        return msg.text
    # Backward-compatible safe rendering for legacy/plain fallback messages.
    body = html.escape(msg.text)
    return f"{_icon(msg.risk_level)}\n<pre>{body}</pre>"


async def send_dispatch(
    bot: Bot,
    chat_id: int,
    msg: DispatchMessage,
    *,
    include_details_button: bool = True,
) -> tuple[str, int]:
    text = _render_dispatch_text(msg)
    kb = alert_kb(msg.email_id, include_details=include_details_button)
    m = await bot.send_message(chat_id=chat_id, text=text, parse_mode="HTML", reply_markup=kb)
    return text, m.message_id


async def edit_dispatch(
    bot: Bot,
    chat_id: int,
    message_id: int,
    msg: DispatchMessage,
    *,
    include_details_button: bool = True,
    state_footer: str | None = None,
) -> str:
    """
    Бёрст повторов инцидента: обновляем уже отправленный алерт вместо нового
    сообщения. state_footer сохраняет отметку «В работу»/«Закрыто», если была.
    """
    text = _render_dispatch_text(msg)
    if state_footer:
        text = strip_work_state(text) + state_footer
    kb = alert_kb(msg.email_id, include_details=include_details_button)
    await bot.edit_message_text(
        chat_id=chat_id, message_id=message_id, text=text, parse_mode="HTML", reply_markup=kb
    )
    return text

