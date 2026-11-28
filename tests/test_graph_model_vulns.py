"""Поиск уязвимостей в разложении узла через vuln_lookup (находка К9).

Настоящей базы CVE здесь нет — строится маленькая SQLite той же схемы
(таблицы cve_entries, cpe_entries, cve_cpe_map из database/cve_db.py).

Запуск: python -m unittest tests.test_graph_model_vulns -v
"""
import os
import shutil
import sqlite3
import tempfile
import unittest

try:
    from helpers import add_preset_node, new_board
except ImportError:      # запуск как tests.test_graph_model_vulns
    from tests.helpers import add_preset_node, new_board

from config import presets as P
from models.osi_decomposition import (NodeDecomposition, TopologyDecomposition,
                                      level_code_for)

SCHEMA = """
CREATE TABLE cve_entries (cve_id TEXT PRIMARY KEY, cvss_v2 REAL, cvss_v3 REAL,
                          cvss_v4 REAL, cwe_id TEXT, description TEXT,
                          published TEXT);
CREATE TABLE cpe_entries (id INTEGER PRIMARY KEY, part TEXT, vendor TEXT,
                          product TEXT, version TEXT);
CREATE TABLE cve_cpe_map (cve_id TEXT, cpe_id INTEGER);
CREATE INDEX idx_cpe_vendor_product ON cpe_entries(vendor, product);
INSERT INTO cpe_entries VALUES
    (1, 'h', 'sharp', 'mx-2640n_firmware', '-'),
    (2, 'a', 'tcpdump', 'tcpdump', '4.9'),
    (3, 'a', 'google', 'chrome', '*');
INSERT INTO cve_entries VALUES
    ('CVE-2099-1001', NULL, 9.8, NULL, 'CWE-200',
     'Sharp MFP information disclosure', '2099-01-01'),
    ('CVE-2099-1002', NULL, 9.8, NULL, 'CWE-787',
     'tcpdump out-of-bounds write', '2099-01-01'),
    ('CVE-2099-2001', NULL, 8.8, NULL, 'CWE-79',
     'Cross-site scripting in Google Chrome allows a remote attacker to inject arbitrary web script via a crafted HTTP request to a web page',
     '2099-02-01');
INSERT INTO cve_cpe_map VALUES ('CVE-2099-1001', 1), ('CVE-2099-1002', 2),
                               ('CVE-2099-2001', 3);
"""


class FakeBDU:
    """База БДУ: на каждую CVE — запись с наличием эксплойта."""

    available = True

    def get_many_by_cve(self, cve_ids):
        return {cve: {"bdu_id": f"BDU:{cve[4:]}", "cve_id": cve,
                      "exploit": "Существует в открытом доступе"}
                for cve in cve_ids if cve}

    def __getattr__(self, name):      # прочие запросы — пустой ответ
        return lambda *args, **kwargs: []


class FindVulnerabilitiesTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        from database.cve_db import CVEDatabase
        cls.tmp = tempfile.mkdtemp()
        path = os.path.join(cls.tmp, "mini_cve.db")
        connection = sqlite3.connect(path)
        connection.executescript(SCHEMA)
        connection.commit()
        connection.close()
        # Отдельный экземпляр в обход синглтона, чтобы не трогать общую базу
        cls.cve_db = object.__new__(CVEDatabase)
        cls.cve_db._connection = None
        CVEDatabase.__init__(cls.cve_db, path)

    @classmethod
    def tearDownClass(cls):
        try:
            cls.cve_db._connection.close()
        except Exception:      # noqa: BLE001
            pass
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        self.board, self.zone = new_board()
        self.node = add_preset_node(self.board, self.zone, P.PRESET_ARM_OFFICE)

    def test_construction_does_not_search(self):
        dec = NodeDecomposition(self.node)
        self.assertFalse(dec.vulnerabilities_searched)
        for comp in dec.get_all_components():
            self.assertEqual(comp.cve_list, [])
            self.assertEqual(comp.bdu_records, {})

    def test_search_goes_through_vuln_lookup(self):
        from database.vuln_lookup import lookup_component_vulns
        bdu = FakeBDU()
        dec = NodeDecomposition(self.node)
        self.assertTrue(dec.find_vulnerabilities(cve_db=self.cve_db, bdu_db=bdu))
        self.assertTrue(dec.vulnerabilities_searched)

        for comp in dec.get_all_components():
            if comp.component_type == "interface":
                continue
            kind = "os" if comp.category == "os" else comp.component_type
            expected = lookup_component_vulns(
                comp.name, kind, level_code_for(comp), self.node,
                cve_db=self.cve_db, bdu_db=bdu)
            self.assertEqual([c.get("cve_id") for c in comp.cve_list],
                             [c.get("cve_id") for c in expected.cves], comp.name)
            self.assertEqual(set(comp.bdu_records), set(expected.bdu_records),
                             comp.name)
            self.assertEqual(comp.has_vulnerability, bool(comp.cve_list))

        by_name = {c.name.split("||")[0]: c for c in dec.get_all_components()}
        # Протоколы больше не ищутся по LIKE '%arp%' и '%tcp%'
        self.assertEqual(by_name["ARP"].cve_list, [])
        self.assertEqual(by_name["TCP"].cve_list, [])
        # Браузер находит свою CVE, а запись БДУ сохраняется в компоненте
        chrome = by_name["Приложение: Google Chrome"]
        self.assertEqual([c["cve_id"] for c in chrome.cve_list], ["CVE-2099-2001"])
        self.assertIn("CVE-2099-2001", chrome.bdu_records)

    def test_topology_search_is_explicit(self):
        topology = TopologyDecomposition(self.board)
        decomposition = topology.get_node_decomposition(self.node.id)
        self.assertFalse(decomposition.vulnerabilities_searched)
        topology.find_vulnerabilities(cve_db=self.cve_db, bdu_db=FakeBDU())
        self.assertTrue(decomposition.vulnerabilities_searched)


if __name__ == "__main__":
    unittest.main()
