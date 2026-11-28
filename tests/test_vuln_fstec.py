"""Критичность V по Методике ФСТЭК от 30.06.2025: models/fstec_criticality.py.

К5 — V по каждой CVE отдельно, у компонента — максимум; У1 — без записи
в БДУ E = 0,1; У5 — границы L; У6 — уровень по точному V; У7 — H по CWE.
"""

import unittest

import tests.helpers  # noqa: F401 — пути проекта

import models.fstec_criticality as fc
from models.fstec_criticality import FSTECAssessment, assess_component


class TestPerCve(unittest.TestCase):
    def test_k5_v_per_cve_not_glued_from_different_cves(self):
        """Пример из постановки: сервер из Интернета, XSS 9,8 и UAF 4,3 с эксплойтом."""
        cves = [{"cve_id": "CVE-A", "cvss_v3": 9.8, "cwe_id": "CWE-79"},
                {"cve_id": "CVE-B", "cvss_v3": 4.3, "cwe_id": "CWE-416"}]
        bdu = {
            "CVE-A": {"bdu_id": "BDU:A", "exploit_status": "Данные уточняются",
                      "description": "Уязвимость позволяет провести межсайтовую сценарную атаку"},
            "CVE-B": {"bdu_id": "BDU:B", "exploit_status": "Существует в открытом доступе",
                      "description": "Эксплуатация уязвимости может позволить нарушителю "
                                     "выполнить произвольный код"},
        }
        a = assess_component("Server", cves, True, bdu_records=bdu)
        per = {p["cve_id"]: round(p["V"], 2) for p in a.per_cve}
        self.assertEqual(per, {"CVE-A": 1.53, "CVE-B": 2.68})
        self.assertAlmostEqual(a.V, 2.6832, places=4)
        self.assertEqual(a.level, "Средний")
        self.assertEqual(a.cve_id, "CVE-B")          # CVE, давшая максимум
        self.assertEqual(a.max_cve_id, "CVE-B")
        self.assertEqual((a.cvss_score, a.E, a.H), (4.3, 0.3, 0.5))
        self.assertEqual(a.bdu_id, "BDU:B")
        self.assertEqual(a.V_display, "2,68")

    def test_u1_no_bdu_record_means_e_01(self):
        a = assess_component("ARM", [{"cve_id": "CVE-N", "cvss_v3": 9.8, "cwe_id": ""}], False)
        self.assertEqual((a.E, a.e_category), (0.1, "no_exploit"))

    def test_u1_existing_exploit_from_bdu(self):
        rec = {"CVE-N": {"exploit_status": "Существует", "description": ""}}
        a = assess_component("ARM", [{"cve_id": "CVE-N", "cvss_v3": 5.0}], False,
                             bdu_records=rec)
        self.assertEqual(a.E, 0.3)


class TestTables(unittest.TestCase):
    def test_u5_l_boundaries(self):
        expected = {None: 0.5, 0: 0.5, 9.99: 0.5, 10: 0.6, 49.9: 0.6, 50: 0.8, 70: 0.8,
                    70.01: 1.0, 100: 1.0}
        for share, value in expected.items():
            a = assess_component("ARM", [{"cve_id": "X", "cvss_v3": 5.0}], False,
                                 vulnerable_percent=share)
            self.assertEqual(a.L, value, share)

    def test_u6_level_by_exact_v(self):
        # 4,995 округлялось до 5,00 и давало «Высокий»
        self.assertEqual(fc.get_criticality_level(4.995), "Средний")
        a = FSTECAssessment(cvss_score=4.995, K=1.0, L=1.0, P=1.0, E=0.3, H=0.7)
        # I_infr = 0,5 + 0,2 + 0,3 = 1,0; V = 4,995 × (0,3 + 0,7) = 4,995
        a.calculate()
        self.assertAlmostEqual(a.V, 4.995)
        self.assertEqual(a.level, "Средний")
        self.assertEqual(a.deadline, "до 4 недель")
        self.assertEqual(a.V_display, "5,00")       # округляется только показ

    def test_u7_cwe_consequences_by_mitre(self):
        def h(cwe):
            return assess_component("ARM", [{"cve_id": "X", "cvss_v3": 5.0, "cwe_id": cwe}],
                                    False).h_category
        self.assertEqual(h("CWE-125"), "obtain_info")   # чтение памяти
        self.assertEqual(h("CWE-476"), "dos")
        self.assertEqual(h("CWE-362"), "dos")
        self.assertEqual(h("CWE-190"), "dos")
        self.assertEqual(h("CWE-787"), "code_execution")
        self.assertEqual(h("CWE-416"), "code_execution")

    def test_u7_undetermined_h_is_a_methodology_value(self):
        a = assess_component("ARM", [{"cve_id": "X", "cvss_v3": 5.0, "cwe_id": ""}], False)
        self.assertEqual(a.h_category, "undetermined")
        self.assertIn(a.H, set(fc.CONSEQUENCES_H.values()))

    def test_u7_cvss2_fallback_is_marked(self):
        a = assess_component("ARM", [{"cve_id": "X", "cvss_v3": None, "cvss_v2": 9.3}], False)
        self.assertEqual(a.cvss_score, 9.3)
        self.assertEqual(a.cvss_version, "2.0")
        self.assertTrue(a.cvss_fallback)
        b = assess_component("ARM", [{"cve_id": "X", "cvss_v3": 7.5}], False)
        self.assertFalse(b.cvss_fallback)
        # CVSS 3.x из записи БДУ предпочтительнее CVSS 2 из NVD
        c = assess_component("ARM", [{"cve_id": "X", "cvss_v3": None, "cvss_v2": 9.3}], False,
                             bdu_records={"X": {"cvss_v3_score": 7.8, "description": ""}})
        self.assertEqual((c.cvss_score, c.cvss_version), (7.8, "3.x (БДУ)"))

    def test_methodology_examples_unchanged(self):
        """Примеры Методики: BDU:2025-01611 (Средний) и BDU:2025-03219 (Критический)."""
        a = FSTECAssessment(cvss_score=8.8, K=0.9, L=0.6, P=1.1, E=0.1, H=0.5).calculate()
        self.assertAlmostEqual(a.V, 4.752)
        self.assertEqual(a.level, "Средний")
        b = FSTECAssessment(cvss_score=9.8, K=1.1, L=1.0, P=1.1, E=0.6, H=0.5).calculate()
        self.assertEqual(b.level, "Критический")

    def test_serialization_keeps_new_fields(self):
        a = assess_component("ARM", [{"cve_id": "X", "cvss_v2": 9.3}], False)
        b = FSTECAssessment.from_dict(a.to_dict())
        self.assertEqual((b.cvss_version, b.cvss_fallback, len(b.per_cve)), ("2.0", True, 1))


if __name__ == "__main__":
    unittest.main()
