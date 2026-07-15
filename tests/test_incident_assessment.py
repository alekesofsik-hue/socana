from __future__ import annotations

import unittest

from soc_core.models import (
    AssetType,
    ContainmentStatus,
    EnrichedEvent,
    IncidentCategory,
    KasperskyEvent,
    ResponsePriority,
    RiskLevel,
    ThreatConfidence,
)
from soc_core.tasks import (
    build_incident_assessment,
    classify_incident_category,
    find_superseded_lifecycle_indexes,
    format_product_alert_html,
    normalize_containment_status,
)


class ContainmentStatusTests(unittest.TestCase):
    def test_explicit_blocked_and_removed_results(self) -> None:
        self.assertEqual(
            normalize_containment_status("Объект заблокирован"),
            ContainmentStatus.BLOCKED,
        )
        self.assertEqual(
            normalize_containment_status("Запрещено"),
            ContainmentStatus.BLOCKED,
        )
        self.assertEqual(
            normalize_containment_status("Угроза удалена и вылечена"),
            ContainmentStatus.REMOVED,
        )

    def test_detected_is_not_treated_as_active(self) -> None:
        self.assertEqual(
            normalize_containment_status("Обнаружен вредоносный объект"),
            ContainmentStatus.UNKNOWN,
        )

    def test_negative_block_result_is_active(self) -> None:
        self.assertEqual(
            normalize_containment_status("Объект не заблокирован"),
            ContainmentStatus.ACTIVE,
        )


class IncidentCategoryTests(unittest.TestCase):
    def test_historical_event_families(self) -> None:
        cases = {
            "Обнаружен вредоносный объект": IncidentCategory.MALWARE,
            "Троянское приложение": IncidentCategory.MALWARE,
            "Объект удален": IncidentCategory.MALWARE,
            "Рекламное приложение": IncidentCategory.PUA_ADWARE,
            (
                "Обнаружено легальное приложение, которое может быть использовано "
                "злоумышленниками для нанесения вреда компьютеру или данным пользователя."
            ): IncidentCategory.PUA_ADWARE,
            "Загрузка объекта запрещена": IncidentCategory.WEB_BLOCK,
            "Остановлен переход на сайт": IncidentCategory.WEB_BLOCK,
            "Компоненты защиты выключены": IncidentCategory.PROTECTION_DISABLED,
            (
                "Kaspersky Endpoint Security не установлен в качестве службы "
                "Специальных возможностей"
            ): IncidentCategory.PRODUCT_MISCONFIGURATION,
            "Device status is Critical.": IncidentCategory.DEVICE_HEALTH,
        }
        for event_type, expected in cases.items():
            with self.subTest(event_type=event_type):
                event = KasperskyEvent(event_type=event_type)
                self.assertEqual(classify_incident_category(event), expected)


class LifecycleBatchTests(unittest.TestCase):
    def test_detected_and_removed_share_incident_key(self) -> None:
        detected = KasperskyEvent(
            device="HOST-01",
            event_type="Обнаружен вредоносный объект",
            detection_name="UDS:Trojan.Win32.Agent",
            object_path=r"C:\sample.exe",
            sha256="b" * 64,
            result="Обнаружено",
        )
        removed = detected.model_copy(
            update={"event_type": "Объект удален", "result": "Удалено"}
        )

        self.assertNotEqual(detected.fingerprint(), removed.fingerprint())
        self.assertEqual(detected.incident_fingerprint(), removed.incident_fingerprint())

    def test_later_terminal_state_suppresses_intermediate_alert(self) -> None:
        detected = KasperskyEvent(
            device="HOST-01",
            event_type="Обнаружен вредоносный объект",
            detection_name="UDS:Trojan.Win32.Agent",
            object_path=r"C:\sample.exe",
            result="Обнаружено",
        )
        removed = detected.model_copy(
            update={"event_type": "Объект удален", "result": "Удалено"}
        )

        self.assertEqual(find_superseded_lifecycle_indexes([detected, removed]), {0})
        self.assertEqual(find_superseded_lifecycle_indexes([removed, detected]), set())


class IncidentAssessmentTests(unittest.TestCase):
    def _enriched(self, result: str | None, risk: RiskLevel = RiskLevel.HIGH) -> EnrichedEvent:
        return EnrichedEvent(
            event=KasperskyEvent(
                vendor_severity="Warning",
                device="AVEVA-7950X",
                event_type="Обнаружен вредоносный объект",
                detection_name="UDS:DangerousObject.Multi.Generic",
                object_path=r"D:\Dropbox\.dropbox.cache\old_files\sample",
                sha256="a" * 64,
                result=result,
            ),
            asset_type=AssetType.SERVER,
            risk_level=risk,
            risk_reason="Critical Asset Involved",
        )

    def test_unknown_status_with_strong_vt_is_p2_not_active(self) -> None:
        enriched = self._enriched("Обнаружен вредоносный объект")
        assessment = build_incident_assessment(
            enriched,
            repeats=1,
            virustotal_result={
                "malicious": 48,
                "suspicious": 2,
                "undetected": 20,
                "total": 70,
                "classification": "trojan.generic",
            },
        )

        self.assertEqual(assessment.status, ContainmentStatus.UNKNOWN)
        self.assertEqual(assessment.category, IncidentCategory.MALWARE)
        self.assertEqual(assessment.confidence, ThreatConfidence.CONFIRMED)
        self.assertEqual(assessment.priority, ResponsePriority.P2)
        self.assertIn("Проверить в Kaspersky действие", assessment.actions[0])

    def test_blocked_high_risk_is_p3(self) -> None:
        assessment = build_incident_assessment(
            self._enriched("Объект заблокирован"),
            repeats=1,
            virustotal_result={"malicious": 48, "total": 70},
        )

        self.assertEqual(assessment.status, ContainmentStatus.BLOCKED)
        self.assertEqual(assessment.priority, ResponsePriority.P3)
        self.assertNotIn("Изолировать", " ".join(assessment.actions))

    def test_active_high_risk_is_p1(self) -> None:
        assessment = build_incident_assessment(
            self._enriched("Не удалось удалить: объект не заблокирован"),
            repeats=1,
        )

        self.assertEqual(assessment.status, ContainmentStatus.ACTIVE)
        self.assertEqual(assessment.priority, ResponsePriority.P1)
        self.assertIn("Изолировать", assessment.actions[0])

    def test_html_alert_is_compact_and_contains_no_ai_noise(self) -> None:
        enriched = self._enriched("Объект заблокирован")
        assessment = build_incident_assessment(enriched, repeats=1)
        message = format_product_alert_html(assessment, enriched.event)

        self.assertIn("<b>P3 · ЗАБЛОКИРОВАНО · AVEVA-7950X</b>", message)
        self.assertIn("<code>", message)
        self.assertNotIn("AI: CrewAI", message)
        self.assertNotIn("Sources:", message)
        self.assertNotIn("MITRE", message)
        self.assertLessEqual(len(message.splitlines()), 22)

    def test_protection_disabled_has_specific_p2_actions(self) -> None:
        event = KasperskyEvent(
            device="SERVER-01",
            event_type="Компоненты защиты выключены",
            process_name="avp.exe",
        )
        enriched = EnrichedEvent(
            event=event,
            asset_type=AssetType.SERVER,
            risk_level=RiskLevel.INFO,
        )

        assessment = build_incident_assessment(enriched, repeats=1)
        message = format_product_alert_html(assessment, event)

        self.assertEqual(assessment.category, IncidentCategory.PROTECTION_DISABLED)
        self.assertEqual(assessment.priority, ResponsePriority.P2)
        self.assertIn("Включить отключённые компоненты", assessment.actions[0])
        self.assertIn("ВОССТАНОВИТЬ ЗАЩИТУ", message)
        self.assertNotIn("действие над объектом", message)

    def test_blocked_web_event_does_not_recommend_isolation(self) -> None:
        event = KasperskyEvent(
            device="WORKSTATION-01",
            event_type="Остановлен переход на сайт",
            detection_name="example.invalid",
            result="Запрещено",
        )
        enriched = EnrichedEvent(
            event=event,
            asset_type=AssetType.WORKSTATION,
            risk_level=RiskLevel.HIGH,
        )

        assessment = build_incident_assessment(enriched, repeats=1)

        self.assertEqual(assessment.category, IncidentCategory.WEB_BLOCK)
        self.assertEqual(assessment.status, ContainmentStatus.BLOCKED)
        self.assertEqual(assessment.priority, ResponsePriority.P3)
        self.assertNotIn("Изолировать", " ".join(assessment.actions))

    def test_removed_adware_gets_p4_cleanup_actions(self) -> None:
        event = KasperskyEvent(
            device="WORKSTATION-02",
            event_type="Рекламное приложение",
            detection_name="not-a-virus:HEUR:AdWare.Script.Generic",
            result="Удалено",
        )
        enriched = EnrichedEvent(
            event=event,
            asset_type=AssetType.WORKSTATION,
            risk_level=RiskLevel.INFO,
        )

        assessment = build_incident_assessment(enriched, repeats=1)

        self.assertEqual(assessment.category, IncidentCategory.PUA_ADWARE)
        self.assertEqual(assessment.priority, ResponsePriority.P4)
        self.assertIn("установлено пользователем намеренно", assessment.actions[1])


if __name__ == "__main__":
    unittest.main()
