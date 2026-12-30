from __future__ import annotations

import asyncio
import logging
import signal
from contextlib import suppress
from datetime import UTC, datetime, timedelta
from time import monotonic

from tenacity import retry, stop_after_attempt, wait_exponential
from aiogram import Bot

from soc_core.bot import BotRuntime, alert_kb, build_bot, edit_dispatch, send_dispatch, work_state_footer
from soc_core.config import OrgSettings, Settings
from soc_core.database import Database
from soc_core.imap_client import ImapClient
from soc_core.parser import KasperskyEmailParser
from soc_core.tools import ExternalApiError, ExternalApiRateLimitError, WebTools
from soc_core.tasks import (
    build_dispatch_message,
    find_superseded_lifecycle_indexes,
    normalize_containment_status,
)


logger = logging.getLogger("socana")

_RISK_RANK = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_opentip_backoff_until: datetime | None = None


async def _get_reputation_evidence(
    settings: Settings,
    db: Database,
    web: WebTools,
    sha256: str | None,
) -> dict | None:
    """
    Репутация хеша — общий ресурс: кеш не разделён по организациям,
    поэтому один и тот же хеш проверяется в OpenTIP один раз на весь сервис.
    """
    global _opentip_backoff_until

    if not sha256 or not settings.opentip_api_key:
        return None

    sha = sha256.strip().lower()
    now = datetime.now(tz=UTC)
    cached = await db.get_reputation_cache(
        provider="opentip",
        indicator=sha,
        now_utc=now,
    )
    if cached is not None:
        logger.info(
            "Enrichment: provider=opentip source=cache indicator=%s status=%s",
            sha[:12] + "...",
            cached.get("lookup_status", "ok"),
        )
        return cached

    if _opentip_backoff_until and now < _opentip_backoff_until:
        logger.info(
            "Enrichment: provider=opentip source=api indicator=%s status=backoff until=%s",
            sha[:12] + "...",
            _opentip_backoff_until.isoformat(),
        )
        return None

    started = monotonic()
    try:
        result = await asyncio.to_thread(web.opentip_hash_lookup, sha)
    except ExternalApiRateLimitError:
        # Квота OpenTIP дневная (2000 lookup/день), короткий ретрай бессмысленен.
        _opentip_backoff_until = now + timedelta(hours=1)
        logger.warning(
            "Enrichment: provider=opentip source=api indicator=%s status=quota_exhausted elapsed_ms=%d backoff_until=%s",
            sha[:12] + "...",
            int((monotonic() - started) * 1000),
            _opentip_backoff_until.isoformat(),
        )
        return None
    except ExternalApiError as exc:
        logger.warning(
            "Enrichment: provider=opentip source=api indicator=%s status=error elapsed_ms=%d error=%s",
            sha[:12] + "...",
            int((monotonic() - started) * 1000),
            type(exc).__name__,
        )
        return None
    except Exception:
        logger.exception(
            "Enrichment: provider=opentip source=api indicator=%s status=unexpected_error",
            sha[:12] + "...",
        )
        return None

    if result is None:
        return None

    lookup_status = result.get("lookup_status", "ok")
    if lookup_status == "not_found":
        ttl = timedelta(minutes=settings.opentip_negative_cache_ttl_minutes)
    else:
        ttl = timedelta(hours=settings.opentip_cache_ttl_hours)
    await db.upsert_reputation_cache(
        provider="opentip",
        indicator=sha,
        result=result,
        fetched_at_utc=now,
        expires_at_utc=now + ttl,
    )
    logger.info(
        "Enrichment: provider=opentip source=api indicator=%s status=%s elapsed_ms=%d cached_until=%s",
        sha[:12] + "...",
        lookup_status,
        int((monotonic() - started) * 1000),
        (now + ttl).isoformat(),
    )
    return result


@retry(stop=stop_after_attempt(5), wait=wait_exponential(min=1, max=30), reraise=True)
async def _poll_once(
    settings: Settings,
    org: OrgSettings,
    db: Database,
    *,
    bot: Bot | None = None,
    mode: str = "unseen",
    limit: int = 25,
) -> int:
    org_id = org.id
    admin_chats = org.admin_chats
    imap = ImapClient(
        host=org.imap_host,
        port=org.imap_port,
        username=org.imap_username,
        password=org.imap_password,
        mailbox=org.imap_mailbox,
    )
    parser = KasperskyEmailParser()
    logger.info(
        "IMAP poll: org=%s host=%s mailbox=%s from=%s",
        org_id,
        org.imap_host,
        org.imap_mailbox,
        org.imap_from_filter,
    )
    if mode == "latest":
        msgs = await imap.fetch_latest_from(org.imap_from_filter, limit=limit)
    else:
        msgs = await imap.fetch_unseen_from(org.imap_from_filter, limit=limit)
    logger.info("IMAP poll: org=%s found %s messages (mode=%s)", org_id, len(msgs), mode)
    if not msgs:
        return 0

    parsed_batch = [parser.parse(uid=m.uid, raw_email=m.raw) for m in msgs]
    superseded_indexes = find_superseded_lifecycle_indexes(
        [parsed.event for parsed in parsed_batch]
    )
    if superseded_indexes:
        logger.info(
            "Lifecycle: org=%s suppressing %s intermediate alert(s) in current IMAP batch",
            org_id,
            len(superseded_indexes),
        )
    web = WebTools(settings.opentip_api_key)

    uids_to_mark_seen: list[str] = []
    processed = 0
    for batch_index, parsed in enumerate(parsed_batch):
        logger.debug(
            "Parsed email org=%s uid=%s device=%s event_type=%s detection=%s sha256=%s",
            org_id,
            parsed.uid,
            parsed.event.device,
            parsed.event.event_type,
            parsed.event.detection_name,
            parsed.event.sha256,
        )
        email_id, created = await db.upsert_email(
            org_id,
            uid=parsed.uid,
            raw_text=parsed.raw_text,
            message_id=parsed.message_id,
            subject=parsed.subject,
            from_email=parsed.from_email,
            date_utc=parsed.date,
        )
        if not created and await db.is_email_telegram_sent(org_id, email_id):
            # Already ingested and delivered to admins.
            # We still may want to deliver it to *newly bound* host owners (replay),
            # without re-running parsing.
            if org.imap_mark_seen:
                uids_to_mark_seen.append(parsed.uid)
            # Replay to owners if:
            # - we have a stored telegram message for this email_id (already sent to admin earlier)
            # - the owner hasn't received it yet (no telegram_messages row for that chat_id)
            if not admin_chats:
                continue
            try:
                stored = await db.get_latest_telegram_message_for_email(org_id, email_id)
            except Exception:
                stored = None
            if not stored:
                continue
            stored_text, stored_risk = stored
            msg_rank = _RISK_RANK.get((stored_risk or "").upper(), 0)
            try:
                recipients = await db.list_recipients_for_device(org=org_id, device=parsed.event.device)
            except Exception:
                recipients = []
            send_bot = bot
            close_after = False
            if send_bot is None:
                send_bot = Bot(token=org.telegram_bot_token)
                close_after = True
            for r_chat_id, _r_user_id, min_risk, enabled in recipients:
                if not enabled:
                    continue
                if int(r_chat_id) in set(admin_chats):
                    continue
                mr = (min_risk or "MEDIUM").strip().upper()
                if msg_rank < _RISK_RANK.get(mr, 2):
                    continue
                try:
                    if await db.has_telegram_message(org=org_id, email_id=email_id, chat_id=int(r_chat_id)):
                        continue
                    # Send stored text as-is (HTML). No "Details" button for owners (safe).
                    sent = await send_bot.send_message(
                        chat_id=int(r_chat_id),
                        text=stored_text,
                        parse_mode="HTML",
                        reply_markup=alert_kb(email_id, include_details=False),
                    )
                    await db.add_telegram_message(
                        org=org_id,
                        email_id=email_id,
                        device=parsed.event.device,
                        chat_id=int(r_chat_id),
                        telegram_message_id=sent.message_id,
                        sent_at_utc=datetime.now(tz=UTC),
                        risk_level=stored_risk,
                        ai_enabled=False,
                        model_used=None,
                        llm_fallback=None,
                        text_sent=stored_text,
                        incident_fingerprint=parsed.event.incident_fingerprint(),
                    )
                except Exception:
                    logger.exception(
                        "Replay to owner failed: org=%s email_id=%s chat_id=%s", org_id, email_id, r_chat_id
                    )
            if close_after:
                try:
                    await send_bot.session.close()
                except Exception:
                    pass
            continue

        if created:
            # Auto-add host to assets DB on first seen event.
            # New hosts start as UNCLASSIFIED and should be classified later via Telegram bot (/assets).
            try:
                await db.ensure_asset(org_id, parsed.event.device)
            except Exception:
                # Best-effort: do not break ingest if assets write fails.
                pass

            await db.insert_event(org_id, email_id, parsed.event)
        else:
            # Письмо уже в БД, но алерт так и не был доставлен (сбой Telegram):
            # письмо не помечено Seen, поэтому пробуем отправить заново.
            logger.info(
                "Retry undelivered alert: org=%s uid=%s email_id=%s", org_id, parsed.uid, email_id
            )

        if batch_index in superseded_indexes:
            logger.info(
                "Lifecycle: org=%s uid=%s suppressed because a later terminal state exists in batch",
                org_id,
                parsed.uid,
            )
            if org.imap_mark_seen:
                uids_to_mark_seen.append(parsed.uid)
            continue

        now = datetime.now(tz=UTC)
        fp = parsed.event.incident_fingerprint()
        lifecycle_status = normalize_containment_status(parsed.event.result)
        send, repeats, reason = await db.should_send_alert(
            org_id,
            fingerprint=fp,
            now_utc=now,
            window_seconds=settings.anti_spam_window_seconds,
            repeat_threshold=settings.anti_spam_repeat_threshold,
            email_id=email_id,
            status=lifecycle_status.value,
        )
        logger.info(
            "Dedup: org=%s uid=%s send=%s repeats=%s reason=%s status=%s incident=%s",
            org_id,
            parsed.uid,
            send,
            repeats,
            reason,
            lifecycle_status.value,
            fp[:12] + "...",
        )
        if not send:
            if org.imap_mark_seen:
                uids_to_mark_seen.append(parsed.uid)
            continue

        # Внешняя репутация — проверяемое доказательство для детерминированного
        # decision engine (никакой LLM в трактовке алерта не участвует).
        reputation_result = await _get_reputation_evidence(
            settings,
            db,
            web,
            parsed.event.sha256,
        )

        dispatch = await build_dispatch_message(
            db=db,
            org=org,
            email_id=email_id,
            event=parsed.event,
            repeats=repeats,
            reputation_result=reputation_result,
        )

        if admin_chats:
            send_bot = bot
            close_after = False
            if send_bot is None:
                send_bot = Bot(token=org.telegram_bot_token)
                close_after = True
            try:
                # Бёрст повторов в окне: обновляем уже отправленные алерты
                # (счётчик повторов внутри текста), а не плодим новые сообщения.
                if reason == "repeat":
                    prev_rows = await db.list_latest_telegram_messages_for_incident(org_id, fp)
                    if prev_rows:
                        state = await db.get_incident_state(org_id, fp)
                        footer = work_state_footer(*state) if state else None
                        admin_chat_set = set(admin_chats)
                        edited_any = False
                        for tg_pk, chat_id, tg_msg_id, _old_text in prev_rows:
                            try:
                                new_text = await edit_dispatch(
                                    send_bot,
                                    chat_id,
                                    tg_msg_id,
                                    dispatch,
                                    include_details_button=chat_id in admin_chat_set,
                                    state_footer=footer,
                                )
                                await db.update_telegram_message_text(
                                    org_id,
                                    tg_pk,
                                    text_sent=new_text,
                                    email_id=email_id,
                                    risk_level=dispatch.risk_level.value,
                                    sent_at_utc=now,
                                )
                                edited_any = True
                            except Exception:
                                logger.exception(
                                    "Repeat edit failed: org=%s chat_id=%s tg_msg_id=%s",
                                    org_id,
                                    chat_id,
                                    tg_msg_id,
                                )
                        if edited_any:
                            await db.mark_email_telegram_sent(org_id, email_id, now)
                            await db.confirm_alert_sent(org_id, fp, now, lifecycle_status.value)
                            if close_after:
                                await send_bot.session.close()
                            logger.info(
                                "Telegram: org=%s repeat edited in %s chat(s) for email_id=%s",
                                org_id,
                                len(prev_rows),
                                email_id,
                            )
                            if org.imap_mark_seen:
                                uids_to_mark_seen.append(parsed.uid)
                            processed += 1
                            continue
                        # Все редактирования упали — шлём новым сообщением ниже.

                # Новый алерт по инциденту снимает старую отметку «В работу»/«Закрыто».
                await db.clear_incident_state(org_id, fp)

                # 1) Always send to admins (fan-out)
                admin_sent_any = False
                for ac in admin_chats:
                    try:
                        sent_text, tg_message_id = await send_dispatch(
                            send_bot, ac, dispatch, include_details_button=True
                        )
                        admin_sent_any = True
                        await db.add_telegram_message(
                            org=org_id,
                            email_id=email_id,
                            device=parsed.event.device,
                            chat_id=ac,
                            telegram_message_id=tg_message_id,
                            sent_at_utc=now,
                            risk_level=dispatch.risk_level.value,
                            ai_enabled=dispatch.ai_used,
                            model_used=None,
                            llm_fallback=None,
                            text_sent=sent_text,
                            incident_fingerprint=fp,
                        )
                    except Exception:
                        logger.exception(
                            "Telegram send failed to admin chat_id=%s for org=%s email_id=%s",
                            ac,
                            org_id,
                            email_id,
                        )

                if not admin_sent_any:
                    raise RuntimeError("Telegram send failed to all admin chats")

                await db.mark_email_telegram_sent(org_id, email_id, now)
                # Состояние дедупа продвигаем только после фактической доставки,
                # иначе сбой Telegram "съел" бы алерт до конца анти-спам окна.
                await db.confirm_alert_sent(org_id, fp, now, lifecycle_status.value)

                # 2) Optional per-host recipients
                try:
                    recipients = await db.list_recipients_for_device(org=org_id, device=parsed.event.device)
                except Exception:
                    recipients = []
                msg_level = str(getattr(dispatch.risk_level, "value", dispatch.risk_level)).upper()
                msg_rank = _RISK_RANK.get(msg_level, 0)
                for r_chat_id, _r_user_id, min_risk, enabled in recipients:
                    if not enabled:
                        continue
                    if int(r_chat_id) in set(admin_chats):
                        continue
                    mr = (min_risk or "MEDIUM").strip().upper()
                    if msg_rank < _RISK_RANK.get(mr, 2):
                        continue
                    try:
                        # Owners receive alerts without raw-email access by default (safe).
                        sent_text, tg_message_id = await send_dispatch(
                            send_bot, int(r_chat_id), dispatch, include_details_button=False
                        )
                        await db.add_telegram_message(
                            org=org_id,
                            email_id=email_id,
                            device=parsed.event.device,
                            chat_id=int(r_chat_id),
                            telegram_message_id=tg_message_id,
                            sent_at_utc=now,
                            risk_level=dispatch.risk_level.value,
                            ai_enabled=dispatch.ai_used,
                            model_used=None,
                            llm_fallback=None,
                            text_sent=sent_text,
                            incident_fingerprint=fp,
                        )
                    except Exception:
                        logger.exception(
                            "Telegram send failed to recipient chat_id=%s for org=%s email_id=%s",
                            r_chat_id,
                            org_id,
                            email_id,
                        )
            except Exception:
                logger.exception(
                    "Telegram send failed for org=%s email_id=%s (will NOT mark Seen)", org_id, email_id
                )
                # Do not ack IMAP on send failure: allow retry later.
                if close_after:
                    await send_bot.session.close()
                continue
            if close_after:
                await send_bot.session.close()
            logger.info("Telegram: org=%s sent message for email_id=%s", org_id, email_id)
        else:
            logger.warning("org=%s: telegram_chat_id is not set; skipping send", org_id)

        if org.imap_mark_seen:
            uids_to_mark_seen.append(parsed.uid)
        processed += 1

    if org.imap_mark_seen and uids_to_mark_seen:
        n = await imap.mark_seen_many(uids_to_mark_seen)
        logger.info("IMAP ack: org=%s marked_seen=%s", org_id, n)

    return processed


async def _imap_loop(settings: Settings, org: OrgSettings, db: Database, bot: Bot) -> None:
    try:
        while True:
            try:
                n = await _poll_once(settings, org, db, bot=bot)
                if n:
                    logger.info("org=%s processed %s alerts", org.id, n)
            except Exception:
                logger.exception("IMAP poll failed for org=%s (will continue)", org.id)
            await asyncio.sleep(org.imap_poll_interval_seconds)
    except asyncio.CancelledError:
        logger.info("IMAP loop cancelled: org=%s", org.id)
        raise


async def _polling_worker(runtime: BotRuntime) -> None:
    """
    Один Telegram-бот организации. Ошибка одного тенанта (например, отозванный токен)
    не должна останавливать остальные организации — перезапускаем polling с паузой.
    """
    while True:
        try:
            await runtime.dp.start_polling(runtime.bot, handle_signals=False)
            return
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Telegram polling failed for org=%s (retry in 30s)", runtime.org.id)
            await asyncio.sleep(30)


async def run(settings: Settings, orgs: list[OrgSettings]) -> None:
    logging.basicConfig(level=getattr(logging, settings.log_level.upper(), logging.INFO))

    db = Database(settings.sqlite_path)
    await db.init()

    # Битый/отозванный токен одной организации не должен ронять весь сервис:
    # пропускаем такую организацию, остальные продолжают работать.
    runtimes: list[BotRuntime] = []
    for org in orgs:
        try:
            runtimes.append(build_bot(db=db, org=org))
        except Exception:
            logger.exception("Org disabled: failed to init Telegram bot for org=%s", org.id)
    if not runtimes:
        await db.engine.dispose()
        raise RuntimeError("Ни одна организация не смогла инициализировать Telegram-бота")
    logger.info(
        "SOCANA started: orgs=%s db=%s",
        ", ".join(rt.org.id for rt in runtimes),
        settings.sqlite_path,
    )

    # Все боты живут в одном процессе, сигналы обрабатываем сами:
    # aiogram с handle_signals=True перерегистрировал бы обработчик на последнего бота.
    stop_requested = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        with suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop_requested.set)

    async def shutdown_watcher() -> None:
        await stop_requested.wait()
        logger.info("Shutdown signal received: stopping %s bot(s)", len(runtimes))
        await asyncio.gather(
            *(rt.dp.stop_polling() for rt in runtimes),
            return_exceptions=True,
        )

    workers: list[asyncio.Task] = []
    for rt in runtimes:
        workers.append(asyncio.create_task(_polling_worker(rt), name=f"telegram_polling:{rt.org.id}"))
        workers.append(
            asyncio.create_task(_imap_loop(settings, rt.org, db, rt.bot), name=f"imap_loop:{rt.org.id}")
        )
    watcher = asyncio.create_task(shutdown_watcher(), name="shutdown_watcher")
    all_tasks = [*workers, watcher]

    # Важно: при SIGTERM нужно остановить и IMAP-лупы, иначе процесс не завершится
    # и systemd оставит сервис в состоянии "deactivating (stop-sigterm)".
    try:
        done, pending = await asyncio.wait(all_tasks, return_when=asyncio.FIRST_COMPLETED)
        for t in pending:
            t.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        for t in done:
            if t is watcher:
                continue
            exc = t.exception()
            if exc:
                raise exc
    finally:
        for t in all_tasks:
            if not t.done():
                t.cancel()
        await asyncio.gather(*all_tasks, return_exceptions=True)
        for rt in runtimes:
            with suppress(Exception):
                await rt.bot.session.close()
        await db.engine.dispose()


async def run_once(
    settings: Settings,
    orgs: list[OrgSettings],
    *,
    mode: str = "unseen",
    limit: int = 25,
) -> int:
    """Возвращает число организаций, обработанных с ошибкой (для кода возврата CLI)."""
    logging.basicConfig(level=getattr(logging, settings.log_level.upper(), logging.INFO))
    db = Database(settings.sqlite_path)
    await db.init()
    failed = 0
    try:
        for org in orgs:
            bot = None
            try:
                if org.admin_chats:
                    bot = Bot(token=org.telegram_bot_token)
                n = await _poll_once(settings, org, db, bot=bot, mode=mode, limit=limit)
                logger.info("run-once completed: org=%s alerts_processed=%s", org.id, n)
            except Exception:
                failed += 1
                logger.exception("run-once failed: org=%s", org.id)
            finally:
                if bot is not None:
                    with suppress(Exception):
                        await bot.session.close()
    finally:
        await db.engine.dispose()
    return failed
