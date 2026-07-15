from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime, timedelta
from time import monotonic

from tenacity import retry, stop_after_attempt, wait_exponential
from aiogram import Bot

from soc_core.bot import build_bot, send_dispatch
from soc_core.config import Settings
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
_virustotal_backoff_until: datetime | None = None


def _dedup_ints(xs: list[int]) -> list[int]:
    out: list[int] = []
    seen: set[int] = set()
    for x in xs:
        try:
            ix = int(x)
        except Exception:
            continue
        if ix in seen:
            continue
        seen.add(ix)
        out.append(ix)
    return out


async def _get_virustotal_evidence(
    settings: Settings,
    db: Database,
    web: WebTools,
    sha256: str | None,
) -> dict | None:
    global _virustotal_backoff_until

    if not sha256 or not settings.virustotal_api_key:
        return None

    sha = sha256.strip().lower()
    now = datetime.now(tz=UTC)
    cached = await db.get_reputation_cache(
        provider="virustotal",
        indicator=sha,
        now_utc=now,
    )
    if cached is not None:
        logger.info(
            "Enrichment: provider=virustotal source=cache indicator=%s status=%s",
            sha[:12] + "...",
            cached.get("lookup_status", "ok"),
        )
        return cached

    if _virustotal_backoff_until and now < _virustotal_backoff_until:
        logger.info(
            "Enrichment: provider=virustotal source=api indicator=%s status=backoff until=%s",
            sha[:12] + "...",
            _virustotal_backoff_until.isoformat(),
        )
        return None

    started = monotonic()
    try:
        result = await asyncio.to_thread(web.virustotal_hash_lookup, sha)
    except ExternalApiRateLimitError:
        _virustotal_backoff_until = now + timedelta(minutes=1)
        logger.warning(
            "Enrichment: provider=virustotal source=api indicator=%s status=rate_limited elapsed_ms=%d backoff_until=%s",
            sha[:12] + "...",
            int((monotonic() - started) * 1000),
            _virustotal_backoff_until.isoformat(),
        )
        return None
    except ExternalApiError as exc:
        logger.warning(
            "Enrichment: provider=virustotal source=api indicator=%s status=error elapsed_ms=%d error=%s",
            sha[:12] + "...",
            int((monotonic() - started) * 1000),
            type(exc).__name__,
        )
        return None
    except Exception:
        logger.exception(
            "Enrichment: provider=virustotal source=api indicator=%s status=unexpected_error",
            sha[:12] + "...",
        )
        return None

    if result is None:
        return None

    lookup_status = result.get("lookup_status", "ok")
    if lookup_status == "not_found":
        ttl = timedelta(minutes=settings.virustotal_negative_cache_ttl_minutes)
    else:
        ttl = timedelta(hours=settings.virustotal_cache_ttl_hours)
    await db.upsert_reputation_cache(
        provider="virustotal",
        indicator=sha,
        result=result,
        fetched_at_utc=now,
        expires_at_utc=now + ttl,
    )
    logger.info(
        "Enrichment: provider=virustotal source=api indicator=%s status=%s elapsed_ms=%d cached_until=%s",
        sha[:12] + "...",
        lookup_status,
        int((monotonic() - started) * 1000),
        (now + ttl).isoformat(),
    )
    return result


@retry(stop=stop_after_attempt(5), wait=wait_exponential(min=1, max=30), reraise=True)
async def _poll_once(
    settings: Settings,
    db: Database,
    *,
    bot: Bot | None = None,
    mode: str = "unseen",
    limit: int = 25,
) -> int:
    imap = ImapClient(
        host=settings.imap_host,
        port=settings.imap_port,
        username=settings.imap_username,
        password=settings.imap_password,
        mailbox=settings.imap_mailbox,
    )
    parser = KasperskyEmailParser()
    logger.info(
        "IMAP poll: host=%s mailbox=%s from=%s",
        settings.imap_host,
        settings.imap_mailbox,
        settings.imap_from_filter,
    )
    if mode == "latest":
        msgs = await imap.fetch_latest_from(settings.imap_from_filter, limit=limit)
    else:
        msgs = await imap.fetch_unseen_from(settings.imap_from_filter, limit=limit)
    logger.info("IMAP poll: found %s messages (mode=%s)", len(msgs), mode)
    if not msgs:
        return 0

    parsed_batch = [parser.parse(uid=m.uid, raw_email=m.raw) for m in msgs]
    superseded_indexes = find_superseded_lifecycle_indexes(
        [parsed.event for parsed in parsed_batch]
    )
    if superseded_indexes:
        logger.info(
            "Lifecycle: suppressing %s intermediate alert(s) in current IMAP batch",
            len(superseded_indexes),
        )
    web = WebTools(
        settings.serper_api_key,
        settings.tavily_api_key,
        settings.virustotal_api_key,
    )

    uids_to_mark_seen: list[str] = []
    processed = 0
    for batch_index, parsed in enumerate(parsed_batch):
        logger.debug(
            "Parsed email uid=%s device=%s event_type=%s detection=%s sha256=%s",
            parsed.uid,
            parsed.event.device,
            parsed.event.event_type,
            parsed.event.detection_name,
            parsed.event.sha256,
        )
        email_id, created = await db.upsert_email(
            uid=parsed.uid,
            raw_text=parsed.raw_text,
            message_id=parsed.message_id,
            subject=parsed.subject,
            from_email=parsed.from_email,
            date_utc=parsed.date,
        )
        if not created:
            # Already ingested this UID before.
            # We still may want to deliver it to *newly bound* host owners (replay),
            # without re-running parsing/AI.
            if settings.imap_mark_seen:
                uids_to_mark_seen.append(parsed.uid)
            # Replay to owners if:
            # - we have a stored telegram message for this email_id (already sent to admin earlier)
            # - the owner hasn't received it yet (no telegram_messages row for that chat_id)
            admin_chats = []
            if settings.telegram_chat_id:
                admin_chats.append(settings.telegram_chat_id)
            admin_chats.extend(settings.telegram_admin_chat_ids or [])
            admin_chats = _dedup_ints(admin_chats)
            if not admin_chats:
                continue
            try:
                stored = await db.get_latest_telegram_message_for_email(email_id)
            except Exception:
                stored = None
            if not stored:
                continue
            stored_text, stored_risk = stored
            msg_rank = _RISK_RANK.get((stored_risk or "").upper(), 0)
            try:
                recipients = await db.list_recipients_for_device(device=parsed.event.device)
            except Exception:
                recipients = []
            send_bot = bot
            close_after = False
            if send_bot is None:
                send_bot = Bot(token=settings.telegram_bot_token)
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
                    if await db.has_telegram_message(email_id=email_id, chat_id=int(r_chat_id)):
                        continue
                    # Send stored text as-is (HTML). No "Details" button for owners (safe).
                    sent = await send_bot.send_message(
                        chat_id=int(r_chat_id),
                        text=stored_text,
                        parse_mode="HTML",
                    )
                    await db.add_telegram_message(
                        email_id=email_id,
                        device=parsed.event.device,
                        chat_id=int(r_chat_id),
                        telegram_message_id=sent.message_id,
                        sent_at_utc=datetime.now(tz=UTC),
                        risk_level=stored_risk,
                        ai_enabled=settings.enable_llm,
                        model_used=settings.openai_model if settings.enable_llm else None,
                        llm_fallback=None,
                        text_sent=stored_text,
                    )
                except Exception:
                    logger.exception("Replay to owner failed: email_id=%s chat_id=%s", email_id, r_chat_id)
            if close_after:
                try:
                    await send_bot.session.close()
                except Exception:
                    pass
            continue

        # Auto-add host to assets DB on first seen event.
        # New hosts start as UNCLASSIFIED and should be classified later via Telegram bot (/assets).
        try:
            await db.ensure_asset(parsed.event.device)
        except Exception:
            # Best-effort: do not break ingest if assets write fails.
            pass

        await db.insert_event(email_id=email_id, ev=parsed.event)

        if batch_index in superseded_indexes:
            logger.info(
                "Lifecycle: uid=%s suppressed because a later terminal state exists in batch",
                parsed.uid,
            )
            if settings.imap_mark_seen:
                uids_to_mark_seen.append(parsed.uid)
            continue

        now = datetime.now(tz=UTC)
        fp = parsed.event.incident_fingerprint()
        lifecycle_status = normalize_containment_status(parsed.event.result)
        send, repeats = await db.should_send_alert(
            fingerprint=fp,
            now_utc=now,
            window_seconds=settings.anti_spam_window_seconds,
            repeat_threshold=settings.anti_spam_repeat_threshold,
            email_id=email_id,
            status=lifecycle_status.value,
        )
        logger.info(
            "Dedup: uid=%s send=%s repeats=%s status=%s incident=%s",
            parsed.uid,
            send,
            repeats,
            lifecycle_status.value,
            fp[:12] + "...",
        )
        if not send:
            if settings.imap_mark_seen:
                uids_to_mark_seen.append(parsed.uid)
            continue

        # External reputation is collected independently from CrewAI and becomes
        # verified evidence for the deterministic decision engine.
        virustotal_result = await _get_virustotal_evidence(
            settings,
            db,
            web,
            parsed.event.sha256,
        )

        dispatch = await build_dispatch_message(
            db=db,
            email_id=email_id,
            event=parsed.event,
            repeats=repeats,
            enable_llm=False,
            llm_runner=None,
            virustotal_result=virustotal_result,
        )

        admin_chats = []
        if settings.telegram_chat_id:
            admin_chats.append(settings.telegram_chat_id)
        admin_chats.extend(settings.telegram_admin_chat_ids or [])
        admin_chats = _dedup_ints(admin_chats)

        if admin_chats:
            send_bot = bot
            close_after = False
            if send_bot is None:
                send_bot = Bot(token=settings.telegram_bot_token)
                close_after = True
            try:
                # 1) Always send to admins (fan-out)
                admin_sent_any = False
                for ac in admin_chats:
                    try:
                        sent_text, tg_message_id = await send_dispatch(
                            send_bot, ac, dispatch, include_details_button=True
                        )
                        admin_sent_any = True
                        await db.add_telegram_message(
                            email_id=email_id,
                            device=parsed.event.device,
                            chat_id=ac,
                            telegram_message_id=tg_message_id,
                            sent_at_utc=now,
                            risk_level=dispatch.risk_level.value,
                            ai_enabled=dispatch.ai_used,
                            model_used=settings.openai_model if dispatch.ai_used else None,
                            llm_fallback=None,
                            text_sent=sent_text,
                        )
                    except Exception:
                        logger.exception("Telegram send failed to admin chat_id=%s for email_id=%s", ac, email_id)

                if not admin_sent_any:
                    raise RuntimeError("Telegram send failed to all admin chats")

                if admin_sent_any:
                    await db.mark_email_telegram_sent(email_id=email_id, when_utc=now)

                # 2) Optional per-host recipients
                try:
                    recipients = await db.list_recipients_for_device(device=parsed.event.device)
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
                            email_id=email_id,
                            device=parsed.event.device,
                            chat_id=int(r_chat_id),
                            telegram_message_id=tg_message_id,
                            sent_at_utc=now,
                            risk_level=dispatch.risk_level.value,
                            ai_enabled=dispatch.ai_used,
                            model_used=settings.openai_model if dispatch.ai_used else None,
                            llm_fallback=None,
                            text_sent=sent_text,
                        )
                    except Exception:
                        logger.exception(
                            "Telegram send failed to recipient chat_id=%s for email_id=%s", r_chat_id, email_id
                        )
            except Exception:
                logger.exception("Telegram send failed for email_id=%s (will NOT mark Seen)", email_id)
                # Do not ack IMAP on send failure: allow retry later.
                if close_after:
                    await send_bot.session.close()
                continue
            if close_after:
                await send_bot.session.close()
            logger.info("Telegram: sent message for email_id=%s", email_id)
        else:
            logger.warning("TELEGRAM_CHAT_ID is not set; skipping send")

        if settings.imap_mark_seen:
            uids_to_mark_seen.append(parsed.uid)
        processed += 1

    if settings.imap_mark_seen and uids_to_mark_seen:
        n = await imap.mark_seen_many(uids_to_mark_seen)
        logger.info("IMAP ack: marked_seen=%s", n)

    return processed


async def run(settings: Settings) -> None:
    logging.basicConfig(level=getattr(logging, settings.log_level.upper(), logging.INFO))

    db = Database(settings.sqlite_path)
    await db.init()

    # Telegram bot runtime (commands/callbacks)
    admin_chats = []
    if settings.telegram_chat_id:
        admin_chats.append(settings.telegram_chat_id)
    admin_chats.extend(settings.telegram_admin_chat_ids or [])
    admin_chats = _dedup_ints(admin_chats)
    runtime = build_bot(
        db=db,
        token=settings.telegram_bot_token,
        allowed_user_ids=settings.telegram_allowed_user_ids,
        admin_user_ids=settings.telegram_admin_user_ids,
        admin_chat_ids=admin_chats,
    )

    async def imap_loop() -> None:
        try:
            while True:
                try:
                    n = await _poll_once(settings, db, bot=runtime.bot)
                    if n:
                        logger.info("Processed %s alerts", n)
                except Exception:
                    logger.exception("IMAP poll failed (will continue)")
                await asyncio.sleep(settings.imap_poll_interval_seconds)
        except asyncio.CancelledError:
            logger.info("IMAP loop cancelled")
            raise

    # Run both: aiogram polling + IMAP loop.
    # Important: when systemd sends SIGTERM, aiogram stops polling and returns.
    # We MUST cancel IMAP loop as well, otherwise the process never exits and systemd
    # keeps the service in "deactivating (stop-sigterm)" state.
    polling_task = asyncio.create_task(runtime.dp.start_polling(runtime.bot), name="telegram_polling")
    imap_task = asyncio.create_task(imap_loop(), name="imap_loop")
    try:
        done, pending = await asyncio.wait({polling_task, imap_task}, return_when=asyncio.FIRST_COMPLETED)
        # If polling stops (SIGTERM), cancel IMAP loop and exit.
        for t in pending:
            t.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        # If the completed task raised, re-raise it (keeps logs meaningful).
        for t in done:
            exc = t.exception()
            if exc:
                raise exc
    finally:
        # Best-effort cleanup.
        for t in (polling_task, imap_task):
            if not t.done():
                t.cancel()
        await asyncio.gather(polling_task, imap_task, return_exceptions=True)
        try:
            await runtime.bot.session.close()
        except Exception:
            pass


async def run_once(settings: Settings, *, mode: str = "unseen", limit: int = 25) -> None:
    logging.basicConfig(level=getattr(logging, settings.log_level.upper(), logging.INFO))
    db = Database(settings.sqlite_path)
    await db.init()
    try:
        bot = Bot(token=settings.telegram_bot_token) if settings.telegram_chat_id else None
        try:
            n = await _poll_once(settings, db, bot=bot, mode=mode, limit=limit)
        finally:
            if bot is not None:
                await bot.session.close()
        logger.info("run-once completed: alerts_processed=%s", n)
    except Exception:
        logger.exception("run-once failed")

