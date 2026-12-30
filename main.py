from __future__ import annotations

import argparse
import asyncio
import sys


def _resolve_orgs(settings, org_id: str | None):
    """Список организаций из orgs.yaml, при --org — только одна."""
    from soc_core.config import find_org, load_orgs

    orgs = load_orgs(settings.orgs_path)
    if org_id:
        return [find_org(orgs, org_id)]
    return orgs


async def cmd_get_updates(org_id: str | None) -> int:
    """Print Telegram chat_id from bot updates (по одной или по всем организациям).

    Важно: пока сервис запущен, он сам забирает updates — Telegram отдаст ошибку
    конфликта. Останавливай сервис перед использованием этой команды.
    """
    from aiogram import Bot

    from soc_core.config import load_settings

    orgs = _resolve_orgs(load_settings(), org_id)
    exit_code = 0
    for org in orgs:
        print(f"=== {org.label} ({org.id}) ===")
        bot = Bot(token=org.telegram_bot_token)
        try:
            updates = await bot.get_updates(limit=50)
            if not updates:
                print("No updates yet.")
                print("1) Open the bot in Telegram and send any message (e.g. 'hi').")
                print("2) Run: python main.py get-updates --org " + org.id)
                continue

            printed = 0
            for u in updates:
                if u.message and u.message.chat:
                    print(
                        f"chat_id={u.message.chat.id} "
                        f"from_user={u.message.from_user.id if u.message.from_user else None}"
                    )
                    printed += 1
            if printed == 0:
                print("Updates exist, but no message.chat found. Try a plain text message to the bot.")
        except Exception as e:
            print(f"ERROR: getUpdates failed for org={org.id}: {e}", file=sys.stderr)
            print(
                "Common reasons: сервис уже запущен (конфликт getUpdates), "
                "не было сообщений боту, выставлен webhook, неверный токен.",
                file=sys.stderr,
            )
            exit_code = 1
        finally:
            await bot.session.close()
    return exit_code


async def cmd_imap_debug(org_id: str | None, sample: int) -> int:
    """Debug IMAP state одной организации: mailbox list, ALL/UNSEEN counts, sample headers."""
    from soc_core.config import load_settings
    from soc_core.imap_client import ImapClient

    settings = load_settings()
    org = _resolve_orgs(settings, org_id)[0]
    imap = ImapClient(
        host=org.imap_host,
        port=org.imap_port,
        username=org.imap_username,
        password=org.imap_password,
        mailbox=org.imap_mailbox,
    )
    info = await imap.debug_mailbox(from_email=org.imap_from_filter, sample=sample)

    print("=== IMAP DEBUG ===")
    print(f"org={org.id} ({org.label})")
    print(f"host={info.get('host')} port={info.get('port')} mailbox={info.get('mailbox')}")
    print(f"select_ok={info.get('selected_ok')} selected_count={info.get('selected_count')}")
    counts = info.get("counts") or {}
    print(
        f"counts: ALL={counts.get('all')} UNSEEN={counts.get('unseen')} "
        f"FROM_ALL={counts.get('from_all')} UNSEEN_FROM={counts.get('unseen_from')}"
    )

    print("\n--- Mailboxes (raw LIST output) ---")
    for line in info.get("mailboxes") or []:
        print(line)

    print("\n--- Latest sample headers ---")
    for item in info.get("samples") or []:
        print(f"\n[UID {item.get('uid')}] {item.get('flags_line')}")
        print(item.get("header") or "")

    return 0


async def cmd_preview_alerts(org_id: str | None, limit: int, category: str | None) -> int:
    """
    Render historical events with the current decision engine.

    This command is read-only: it does not fetch mail, call external APIs,
    update dedup state, or send anything to Telegram.
    """
    import html
    import re
    from collections import defaultdict

    from soc_core.config import load_settings
    from soc_core.database import Database
    from soc_core.tasks import (
        build_incident_assessment,
        enrich_with_rules,
        format_product_alert_html,
    )

    settings = load_settings()
    orgs = _resolve_orgs(settings, org_id)
    db = Database(settings.sqlite_path)
    await db.init()
    wanted_category = category.strip().upper() if category else None

    print("=== SOCANA ALERT PREVIEW (READ-ONLY) ===")
    print(f"database={settings.sqlite_path}")
    print("No Telegram messages were sent. No external APIs were called.")

    try:
        for org in orgs:
            rows = await db.list_recent_events_for_preview(org=org.id, limit=limit)
            grouped: dict[str, list[tuple[int, str]]] = defaultdict(list)

            for email_id, event in rows:
                asset_type = await db.get_asset_type(org.id, event.device)
                enriched = enrich_with_rules(event, asset_type)
                assessment = build_incident_assessment(enriched, repeats=1)
                category_name = assessment.category.value
                if wanted_category and category_name != wanted_category:
                    continue

                rendered = format_product_alert_html(assessment, event, org_label=org.label)
                plain = html.unescape(re.sub(r"<[^>]+>", "", rendered))
                grouped[category_name].append((email_id, plain))

            total = sum(len(items) for items in grouped.values())
            print(f"\n\n### {org.label} ({org.id}): loaded={len(rows)} shown={total}")

            if not grouped:
                print("No matching events.")
                continue

            for category_name in sorted(grouped):
                items = grouped[category_name]
                print(f"\n{'=' * 72}")
                print(f"{category_name} ({len(items)})")
                print("=" * 72)
                for email_id, text in items:
                    print(f"\n--- email_id={email_id} ---")
                    print(text)
        return 0
    finally:
        await db.engine.dispose()


def cmd_reset_db(yes: bool) -> int:
    """
    Deletes SQLite DB file (SQLITE_PATH) to reset emails/events/dedup/assets
    для ВСЕХ организаций сразу.
    """
    from pathlib import Path

    from soc_core.config import load_settings

    s = load_settings()
    db_path = Path(s.sqlite_path)

    if not yes:
        print("This will DELETE the SQLite database file and reset SOCANA state for ALL orgs:")
        print(f"  {db_path}")
        print("Re-run with: python main.py reset-db --yes")
        return 2

    # WAL/SHM нужно удалять вместе с основной базой, иначе останется мусор от прошлого режима.
    targets = [db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")]
    deleted = [p for p in targets if p.exists()]
    for p in deleted:
        p.unlink()
        print(f"OK: deleted {p}")
    if not deleted:
        print(f"OK: database file not found (already clean): {db_path}")
    return 0


def cmd_list_orgs() -> int:
    """Показывает организации из orgs.yaml (без секретов)."""
    from soc_core.config import load_orgs, load_settings

    settings = load_settings()
    orgs = load_orgs(settings.orgs_path, only_enabled=False)
    print(f"orgs_file={settings.orgs_path}")
    for org in orgs:
        state = "enabled" if org.enabled else "disabled"
        print(
            f"{org.id:12} {state:8} {org.label:20} "
            f"imap={org.imap_username} poll={org.imap_poll_interval_seconds}s "
            f"admin_chats={org.admin_chats}"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="socana")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run", help="Run SOCANA (IMAP polling + Telegram bots for all orgs)")
    p_run.add_argument("--org", help="Only one organization (default: all enabled orgs from orgs.yaml)")

    ro = sub.add_parser(
        "run-once",
        help="Process Kaspersky emails once (UNSEEN by default, can use --mode latest for tests)",
    )
    ro.add_argument("--org", help="Only one organization (default: all enabled orgs)")
    ro.add_argument(
        "--mode",
        choices=["unseen", "latest"],
        default="unseen",
        help="unseen=only UNSEEN mails; latest=last N mails regardless of Seen",
    )
    ro.add_argument("--limit", type=int, default=25, help="How many emails to fetch (default: 25)")

    p_updates = sub.add_parser("get-updates", help="Print Telegram chat_id from recent bot updates")
    p_updates.add_argument("--org", help="Only one organization (default: all enabled orgs)")

    p_imap = sub.add_parser("imap-debug", help="Debug IMAP: counts and sample headers")
    p_imap.add_argument("--org", required=True, help="Organization id from orgs.yaml")
    p_imap.add_argument("--sample", type=int, default=10, help="How many latest messages to sample (default: 10)")

    p_preview = sub.add_parser(
        "preview-alerts",
        help="Render historical alerts locally without Telegram or external API calls",
    )
    p_preview.add_argument("--org", help="Only one organization (default: all enabled orgs)")
    p_preview.add_argument("--limit", type=int, default=50, help="How many recent events to preview (1-500)")
    p_preview.add_argument(
        "--category",
        choices=[
            "MALWARE",
            "PUA_ADWARE",
            "WEB_BLOCK",
            "PROTECTION_DISABLED",
            "PRODUCT_MISCONFIGURATION",
            "DEVICE_HEALTH",
            "UNKNOWN",
        ],
        help="Show only one incident category",
    )

    sub.add_parser("orgs", help="List configured organizations")

    p_reset = sub.add_parser("reset-db", help="Delete SQLite DB (SQLITE_PATH) to reset SOCANA state for all orgs")
    p_reset.add_argument("--yes", action="store_true", help="Confirm deletion (required)")

    return p


def main() -> None:
    args = build_parser().parse_args()

    try:
        if args.cmd == "orgs":
            raise SystemExit(cmd_list_orgs())

        if args.cmd == "get-updates":
            raise SystemExit(asyncio.run(cmd_get_updates(org_id=getattr(args, "org", None))))

        if args.cmd == "imap-debug":
            raise SystemExit(asyncio.run(cmd_imap_debug(org_id=args.org, sample=args.sample)))

        if args.cmd == "preview-alerts":
            raise SystemExit(
                asyncio.run(
                    cmd_preview_alerts(
                        org_id=getattr(args, "org", None),
                        limit=getattr(args, "limit", 50),
                        category=getattr(args, "category", None),
                    )
                )
            )

        if args.cmd == "reset-db":
            raise SystemExit(cmd_reset_db(yes=getattr(args, "yes", False)))

        from soc_core.app import run, run_once
        from soc_core.config import load_settings

        settings = load_settings()
        orgs = _resolve_orgs(settings, getattr(args, "org", None))

        if args.cmd == "run":
            asyncio.run(run(settings, orgs))
        elif args.cmd == "run-once":
            failed = asyncio.run(
                run_once(
                    settings,
                    orgs,
                    mode=getattr(args, "mode", "unseen"),
                    limit=getattr(args, "limit", 25),
                )
            )
            raise SystemExit(1 if failed else 0)
        else:
            raise SystemExit(2)
    except (FileNotFoundError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        raise SystemExit(2)


if __name__ == "__main__":
    main()
