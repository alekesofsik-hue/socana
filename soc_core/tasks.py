from __future__ import annotations

import html
import logging
from datetime import UTC

from soc_core.database import Database
from soc_core.models import (
    AssetType,
    ContainmentStatus,
    DispatchMessage,
    EnrichedEvent,
    IncidentCategory,
    IncidentAssessment,
    KasperskyEvent,
    ResponsePriority,
    RiskLevel,
    ThreatConfidence,
)

logger = logging.getLogger("socana")


def _severity_rank(vendor_severity: str | None) -> int:
    if not vendor_severity:
        return 0
    s = vendor_severity.strip().lower()
    if s in {"critical", "high"}:
        return 3
    if s in {"medium", "moderate"}:
        return 2
    if s in {"low"}:
        return 1
    return 0


def enrich_with_rules(event: KasperskyEvent, asset_type: AssetType | None) -> EnrichedEvent:
    et = (event.event_type or "").lower()
    dn = (event.detection_name or "").lower()

    # 1) Ransomware/Malware/Exploit => CRITICAL
    if any(x in et for x in ("ransomware", "malware", "exploit")) or any(
        x in dn for x in ("ransomware", "exploit")
    ):
        return EnrichedEvent(
            event=event,
            asset_type=asset_type,
            risk_level=RiskLevel.CRITICAL,
            risk_reason="Threat category escalated to CRITICAL (rules)",
        )

    # 2) SERVER + vendor Medium+ => HIGH + note
    if asset_type == AssetType.SERVER and _severity_rank(event.vendor_severity) >= 2:
        return EnrichedEvent(
            event=event,
            asset_type=asset_type,
            risk_level=RiskLevel.HIGH,
            risk_reason="Critical Asset Involved",
        )

    # 2b) UNCLASSIFIED — soft escalation:
    # - High/Critical: keep HIGH, but add note to classify.
    # - Medium: bump to HIGH (without "Critical Asset Involved" wording).
    # - Low/Info: keep scale, but add note to classify.
    if asset_type == AssetType.UNCLASSIFIED:
        sev = _severity_rank(event.vendor_severity)
        if sev >= 3:
            return EnrichedEvent(
                event=event,
                asset_type=asset_type,
                risk_level=RiskLevel.HIGH,
                risk_reason="Asset is UNCLASSIFIED (needs classification)",
            )
        if sev == 2:
            return EnrichedEvent(
                event=event,
                asset_type=asset_type,
                risk_level=RiskLevel.HIGH,
                risk_reason="Soft escalation: UNCLASSIFIED + Medium severity",
            )

    # 3) Standard scale
    sev = _severity_rank(event.vendor_severity)
    if sev >= 3:
        rl = RiskLevel.HIGH
    elif sev == 2:
        rl = RiskLevel.MEDIUM
    elif sev == 1:
        rl = RiskLevel.LOW
    else:
        rl = RiskLevel.INFO

    reason: str | None = None
    if asset_type == AssetType.UNCLASSIFIED:
        reason = "Asset is UNCLASSIFIED (needs classification)"
    return EnrichedEvent(event=event, asset_type=asset_type, risk_level=rl, risk_reason=reason)


def format_rules_summary(enriched: EnrichedEvent, repeats: int) -> str:
    ev = enriched.event
    icon = {
        RiskLevel.CRITICAL: "🔴",
        RiskLevel.HIGH: "🔴",
        RiskLevel.MEDIUM: "🟡",
        RiskLevel.LOW: "🟢",
        RiskLevel.INFO: "🟢",
    }[enriched.risk_level]

    lines: list[str] = []
    lines.append(f"{icon} | {enriched.risk_level.value} | {(ev.event_type or 'Event').strip()} | {(ev.device or 'unknown').strip()}")
    if enriched.asset_type:
        lines.append(f"Asset: {enriched.asset_type.value}")
    if enriched.risk_reason:
        lines.append(f"Reason: {enriched.risk_reason}")
    if ev.detection_name:
        lines.append(f"Detection: {ev.detection_name}")
    if ev.object_path:
        lines.append(f"Object: `{ev.object_path}`")
    if ev.sha256:
        lines.append(f"SHA256: `{ev.sha256}`")
    if ev.user:
        lines.append(f"User: {ev.user}")
    if ev.event_time:
        lines.append(f"Time(UTC): {ev.event_time.astimezone(UTC).isoformat()}")
    if repeats > 1:
        lines.append(f"Repeats (dedup counter): {repeats}")
    return "\n".join(lines)


def normalize_containment_status(result: str | None) -> ContainmentStatus:
    """
    Normalize Kaspersky's free-form result without guessing.

    "Detected" only confirms detection; it does not prove that malware is active.
    Explicit failure/not-blocked markers are checked before positive markers so
    phrases like "не заблокирован" cannot be misclassified as BLOCKED.
    """
    if not result or not result.strip():
        return ContainmentStatus.UNKNOWN

    value = result.strip().lower().replace("ё", "е")
    active_markers = (
        "не заблокирован",
        "не было заблок",
        "не удален",
        "не удалось",
        "ошибка обработки",
        "лечение невозможно",
        "not blocked",
        "not removed",
        "failed to",
        "active",
        "running",
    )
    if any(marker in value for marker in active_markers):
        return ContainmentStatus.ACTIVE

    removed_markers = (
        "удален",
        "вылечен",
        "дезинфиц",
        "обезврежен",
        "deleted",
        "removed",
        "disinfected",
        "cured",
    )
    if any(marker in value for marker in removed_markers):
        return ContainmentStatus.REMOVED

    blocked_markers = (
        "заблокирован",
        "запрещен",
        "предотвращен",
        "помещен в карантин",
        "карантин",
        "blocked",
        "prevented",
        "quarantin",
    )
    if any(marker in value for marker in blocked_markers):
        return ContainmentStatus.BLOCKED

    return ContainmentStatus.UNKNOWN


def find_superseded_lifecycle_indexes(events: list[KasperskyEvent]) -> set[int]:
    """
    Find intermediate events that can be hidden within one IMAP batch.

    If a later event for the same object says BLOCKED/REMOVED, an earlier
    UNKNOWN/ACTIVE notification would only create noise. Both events are still
    persisted; only the intermediate Telegram delivery is suppressed.
    """
    terminal = {ContainmentStatus.BLOCKED, ContainmentStatus.REMOVED}
    grouped: dict[str, list[tuple[int, ContainmentStatus]]] = {}
    for index, event in enumerate(events):
        grouped.setdefault(event.incident_fingerprint(), []).append(
            (index, normalize_containment_status(event.result))
        )

    superseded: set[int] = set()
    for group in grouped.values():
        terminal_indexes = [index for index, status in group if status in terminal]
        if not terminal_indexes:
            continue
        last_terminal = max(terminal_indexes)
        for index, status in group:
            if index < last_terminal and status not in terminal:
                superseded.add(index)
    return superseded


def classify_incident_category(event: KasperskyEvent) -> IncidentCategory:
    """Classify known Russian Kaspersky Cloud notification families."""
    event_type = (event.event_type or "").strip().lower().replace("ё", "е")
    detection = (event.detection_name or "").strip().lower().replace("ё", "е")
    combined = f"{event_type} {detection}"

    if "компонент" in event_type and any(x in event_type for x in ("выключен", "отключен")):
        return IncidentCategory.PROTECTION_DISABLED
    if "не установлен в качестве службы специальных возможностей" in event_type:
        return IncidentCategory.PRODUCT_MISCONFIGURATION
    if (
        ("device status" in event_type and "critical" in event_type)
        or "критический статус устройства" in event_type
    ):
        return IncidentCategory.DEVICE_HEALTH
    if any(
        marker in event_type
        for marker in (
            "загрузка объекта запрещена",
            "остановлен переход на сайт",
            "переход на сайт запрещен",
            "download blocked",
            "website access blocked",
        )
    ):
        return IncidentCategory.WEB_BLOCK
    if any(
        marker in combined
        for marker in (
            "рекламное приложение",
            "легальное приложение",
            "not-a-virus",
            "adware",
            "riskware",
            "hacktool",
        )
    ):
        return IncidentCategory.PUA_ADWARE
    if any(
        marker in combined
        for marker in (
            "вредонос",
            "троян",
            "объект удален",
            "malware",
            "trojan",
            "ransomware",
            "exploit",
        )
    ):
        return IncidentCategory.MALWARE
    return IncidentCategory.UNKNOWN


def _threat_confidence(event: KasperskyEvent, virustotal_result: dict | None) -> ThreatConfidence:
    if virustotal_result:
        malicious = int(virustotal_result.get("malicious") or 0)
        suspicious = int(virustotal_result.get("suspicious") or 0)
        total = int(virustotal_result.get("total") or 0)
        ratio = malicious / total if total else 0.0
        if malicious >= 10 or ratio >= 0.20:
            return ThreatConfidence.CONFIRMED
        if malicious >= 3 or suspicious >= 3 or ratio >= 0.05:
            return ThreatConfidence.LIKELY
    if event.detection_name:
        return ThreatConfidence.SUSPICIOUS
    return ThreatConfidence.UNKNOWN


def _response_priority(
    *,
    category: IncidentCategory,
    status: ContainmentStatus,
    risk_level: RiskLevel,
    confidence: ThreatConfidence,
    repeats: int,
) -> ResponsePriority:
    severe = risk_level in (RiskLevel.CRITICAL, RiskLevel.HIGH)
    if category in (IncidentCategory.PROTECTION_DISABLED, IncidentCategory.DEVICE_HEALTH):
        return ResponsePriority.P2
    if category == IncidentCategory.PRODUCT_MISCONFIGURATION:
        return ResponsePriority.P3
    if status == ContainmentStatus.ACTIVE:
        return ResponsePriority.P1 if severe else ResponsePriority.P2
    if status == ContainmentStatus.UNKNOWN:
        return ResponsePriority.P2 if severe else ResponsePriority.P3
    if risk_level == RiskLevel.CRITICAL or repeats >= 3:
        return ResponsePriority.P2
    if severe or confidence == ThreatConfidence.CONFIRMED:
        return ResponsePriority.P3
    return ResponsePriority.P4


def _vt_summary(virustotal_result: dict | None) -> str | None:
    if not virustotal_result:
        return None
    malicious = int(virustotal_result.get("malicious") or 0)
    suspicious = int(virustotal_result.get("suspicious") or 0)
    total = int(virustotal_result.get("total") or 0)
    if total <= 0:
        return None
    summary = f"{malicious}/{total} движков считают объект вредоносным"
    if suspicious:
        summary += f", ещё {suspicious} — подозрительным"
    classification = virustotal_result.get("classification")
    if classification:
        summary += f" ({classification})"
    return summary


def build_incident_assessment(
    enriched: EnrichedEvent,
    *,
    repeats: int,
    virustotal_result: dict | None = None,
) -> IncidentAssessment:
    """Build the primary incident decision from verified fields only."""
    event = enriched.event
    category = classify_incident_category(event)
    status = normalize_containment_status(event.result)
    confidence = _threat_confidence(event, virustotal_result)
    priority = _response_priority(
        category=category,
        status=status,
        risk_level=enriched.risk_level,
        confidence=confidence,
        repeats=repeats,
    )
    vt_summary = _vt_summary(virustotal_result)

    event_name = (event.event_type or "Событие безопасности").strip()
    detection = (event.detection_name or "").strip()
    headline = f"{event_name}: {detection}" if detection else event_name

    facts: list[str] = []
    if event.result:
        facts.append(f"Kaspersky: {event.result.strip()}")
    elif category == IncidentCategory.PROTECTION_DISABLED:
        facts.append("Требуется проверить, какие компоненты защиты сейчас отключены")
    elif category == IncidentCategory.PRODUCT_MISCONFIGURATION:
        facts.append("Конфигурация Kaspersky не соответствует требованиям устройства")
    elif category == IncidentCategory.DEVICE_HEALTH:
        facts.append("Kaspersky сообщил о критическом состоянии устройства")
    else:
        facts.append("Kaspersky не указал однозначный результат обработки события")
    if vt_summary:
        facts.append(f"VirusTotal: {vt_summary}")
    if enriched.asset_type:
        facts.append(f"Тип узла: {enriched.asset_type.value}")
    if repeats > 1:
        facts.append(f"Повторов этого события: {repeats}")

    if category == IncidentCategory.PROTECTION_DISABLED:
        actions = [
            "Включить отключённые компоненты защиты на устройстве.",
            "Выяснить причину отключения: пользователь, политика или техническая ошибка.",
            "Проверить актуальность баз и запустить полное сканирование.",
        ]
    elif category == IncidentCategory.PRODUCT_MISCONFIGURATION:
        actions = [
            "Выдать Kaspersky требуемое системное разрешение, указанное в событии.",
            "Проверить, что защита устройства снова работает без предупреждений.",
            "Проверить применение политики и связь устройства с Kaspersky Cloud.",
        ]
    elif category == IncidentCategory.DEVICE_HEALTH:
        actions = [
            "Открыть карточку устройства в Kaspersky и проверить причины Critical status.",
            "Проверить связь агента, лицензирование, обновления и состояние компонентов защиты.",
            "Устранить найденную причину и убедиться, что статус устройства нормализовался.",
        ]
    elif category == IncidentCategory.WEB_BLOCK:
        actions = [
            "Проверить адрес, источник запроса и связанный процесс.",
            "Проверить, повторяются ли обращения к этому адресу на других устройствах.",
            "Если переход не инициировал пользователь, запустить полное сканирование.",
        ]
    elif category == IncidentCategory.PUA_ADWARE:
        if status in (ContainmentStatus.BLOCKED, ContainmentStatus.REMOVED):
            actions = [
                "Подтвердить блокировку или удаление приложения в Kaspersky.",
                "Проверить, было ли приложение установлено пользователем намеренно.",
                "Удалить источник установки и проверить систему на другое нежелательное ПО.",
            ]
        else:
            actions = [
                "Проверить, разрешено ли это приложение политикой организации.",
                "Если приложение не согласовано — удалить или поместить его в карантин.",
                "Проверить источник установки и запустить полное сканирование.",
            ]
    elif category == IncidentCategory.MALWARE and status == ContainmentStatus.ACTIVE:
        actions = [
            "Изолировать узел от сети.",
            "Остановить связанный процесс и запустить полное сканирование.",
            "Сохранить артефакты и проверить источник появления объекта.",
        ]
    elif category == IncidentCategory.MALWARE and status == ContainmentStatus.UNKNOWN:
        actions = [
            "Проверить в Kaspersky действие над объектом: заблокирован, удалён или пропущен.",
            "Запустить полное сканирование узла.",
            "Проверить источник появления файла и факт его запуска.",
        ]
    elif category == IncidentCategory.MALWARE:
        actions = [
            "Подтвердить в Kaspersky карантин или удаление объекта.",
            "Запустить полное сканирование узла.",
            "Проверить источник появления файла, чтобы исключить повторное заражение.",
        ]
    else:
        actions = [
            "Открыть подробности события Kaspersky и проверить затронутый компонент.",
            "Проверить текущее состояние устройства.",
            "При повторении события передать его на дополнительное расследование.",
        ]

    return IncidentAssessment(
        category=category,
        status=status,
        confidence=confidence,
        priority=priority,
        risk_level=enriched.risk_level,
        headline=headline,
        facts=facts,
        actions=actions,
        virustotal_summary=vt_summary,
    )


def format_product_alert_html(
    assessment: IncidentAssessment,
    event: KasperskyEvent,
) -> str:
    """Render a compact Telegram HTML message. No LLM prose is accepted here."""
    priority_icon = {
        ResponsePriority.P1: "🔴",
        ResponsePriority.P2: "🟠",
        ResponsePriority.P3: "🟡",
        ResponsePriority.P4: "🟢",
    }[assessment.priority]
    status_label = {
        ContainmentStatus.BLOCKED: "ЗАБЛОКИРОВАНО",
        ContainmentStatus.REMOVED: "УДАЛЕНО",
        ContainmentStatus.ACTIVE: "АКТИВНО",
        ContainmentStatus.UNKNOWN: "ПРОВЕРИТЬ",
    }[assessment.status]
    if assessment.status == ContainmentStatus.UNKNOWN:
        status_label = {
            IncidentCategory.PROTECTION_DISABLED: "ВОССТАНОВИТЬ ЗАЩИТУ",
            IncidentCategory.PRODUCT_MISCONFIGURATION: "НАСТРОИТЬ",
            IncidentCategory.DEVICE_HEALTH: "ПРОВЕРИТЬ УСТРОЙСТВО",
        }.get(assessment.category, status_label)
    confidence_label = {
        ThreatConfidence.CONFIRMED: "угроза подтверждена",
        ThreatConfidence.LIKELY: "угроза вероятна",
        ThreatConfidence.SUSPICIOUS: "объект подозрительный",
        ThreatConfidence.UNKNOWN: "данных недостаточно",
    }[assessment.confidence]
    assessment_label = {
        IncidentCategory.MALWARE: confidence_label,
        IncidentCategory.PUA_ADWARE: "потенциально нежелательное ПО",
        IncidentCategory.WEB_BLOCK: (
            "опасный веб-запрос остановлен"
            if assessment.status == ContainmentStatus.BLOCKED
            else "веб-событие требует проверки"
        ),
        IncidentCategory.PROTECTION_DISABLED: "защитный контроль отключён",
        IncidentCategory.PRODUCT_MISCONFIGURATION: "ошибка конфигурации защиты",
        IncidentCategory.DEVICE_HEALTH: "критическое состояние устройства",
        IncidentCategory.UNKNOWN: "тип события не классифицирован",
    }[assessment.category]

    device = html.escape((event.device or "unknown").strip())
    lines = [
        f"{priority_icon} <b>{assessment.priority.value} · {status_label} · {device}</b>",
        "",
        f"<b>Что произошло</b>",
        html.escape(assessment.headline),
        "",
        f"<b>Оценка</b>",
        f"{html.escape(assessment_label)} · потенциальный риск {assessment.risk_level.value}",
    ]
    for fact in assessment.facts[:4]:
        lines.append(f"• {html.escape(fact)}")

    lines.extend(["", "<b>Что сделать</b>"])
    for idx, action in enumerate(assessment.actions[:3], start=1):
        lines.append(f"{idx}. {html.escape(action)}")

    artifacts: list[str] = []
    if event.object_path:
        artifacts.append(f"Объект: <code>{html.escape(event.object_path.strip())}</code>")
    if event.sha256:
        artifacts.append(f"SHA256: <code>{html.escape(event.sha256.strip())}</code>")
    if artifacts:
        lines.extend(["", "<b>Артефакты</b>", *artifacts])

    return "\n".join(lines)


async def build_dispatch_message(
    db: Database,
    email_id: int,
    event: KasperskyEvent,
    repeats: int,
    enable_llm: bool,
    llm_runner,
    virustotal_result: dict | None = None,
) -> DispatchMessage:
    asset_type = await db.get_asset_type(event.device)
    enriched = enrich_with_rules(event, asset_type)
    assessment = build_incident_assessment(
        enriched,
        repeats=repeats,
        virustotal_result=virustotal_result,
    )
    logger.info(
        "Decision: email_id=%s device=%s category=%s status=%s confidence=%s priority=%s risk=%s",
        email_id,
        event.device or "unknown",
        assessment.category.value,
        assessment.status.value,
        assessment.confidence.value,
        assessment.priority.value,
        assessment.risk_level.value,
    )
    text = format_product_alert_html(assessment, event)

    # The primary alert is deliberately deterministic. CrewAI remains available
    # for a future investigation/details flow, but cannot set status or actions.
    _ = enable_llm, llm_runner
    return DispatchMessage(
        text=text,
        email_id=email_id,
        risk_level=enriched.risk_level,
        priority=assessment.priority,
        is_html=True,
        ai_used=False,
    )

