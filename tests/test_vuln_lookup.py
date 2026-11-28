"""Единый поиск уязвимостей: database/vuln_lookup.py и utils/cpe_utils.py.

К1 — протокол ищется в реализации ОС узла (Windows, ядро Linux, Cisco IOS);
У2 — CPE берётся из приписки, имя разбирается по целым словам, без
product поиск не ведётся; P — через матрицу связности; У4 — кеш паспорта.
"""

import os
import shutil
import tempfile
import unittest

import tests.helpers as helpers
from tests.test_vuln_fixtures import (CHROME, CISCO_IOS, UBUNTU_2204, WIN10_21H2,
                                      build_cve_db, make_node)

from database.cve_db import CVEDatabase
from database.vuln_lookup import (clear_cache, compact_passport_cache,
                                  is_internet_facing, lookup_component_vulns,
                                  node_os_family, node_software_info)
from utils.cpe_utils import (cpe_display_name, extract_cpe_components,
                             resolve_protocol_cpe)

FLASH_READER = {"CVE-2010-1297", "CVE-2010-3636", "CVE-2009-3953", "CVE-2011-0611"}
LINUX_KERNEL_OLD = {"CVE-2009-0778"}
WIN10_OLD_RELEASES_ONLY = {"CVE-2016-3237", "CVE-2016-3308", "CVE-2021-34527"}


def _ids(result):
    return {c["cve_id"] for c in result.cves}


class _LookupCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="vuln_lookup_")
        cls.dbs = [CVEDatabase(build_cve_db(os.path.join(cls.tmp, f"{s}.db"), s))
                   for s in ("old", "new")]

    @classmethod
    def tearDownClass(cls):
        for db in cls.dbs:
            db._connection.close()
            CVEDatabase._instances.pop(db._db_path, None)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        clear_cache()

    def lookup(self, db, name, ctype, level, node):
        return lookup_component_vulns(name, ctype, level, node, cve_db=db)


class TestRequiredScenarios(_LookupCase):
    """Сценарии из постановки: АРМ на Windows 10 21H2 и маршрутизатор Cisco."""

    def test_k1_win10_mac_address_has_no_flash_reader(self):
        node = make_node([WIN10_21H2, CHROME])
        for db in self.dbs:
            result = self.lookup(db, "MAC-адрес", "protocol", "z", node)
            self.assertFalse(_ids(result) & FLASH_READER, _ids(result))
            self.assertEqual(result.cpe["product"], "windows_10")

    def test_k1_win10_ipv4_icmp_have_no_linux_kernel(self):
        node = make_node([WIN10_21H2])
        for db in self.dbs:
            for name in ("IPv4", "ICMP"):
                result = self.lookup(db, name, "protocol", "l", node)
                self.assertFalse(_ids(result) & LINUX_KERNEL_OLD, (name, _ids(result)))
            # Своя уязвимость ICMP в Windows находится
            self.assertIn("CVE-2023-23415",
                          _ids(self.lookup(db, "ICMP", "protocol", "l", node)))

    def test_k1_cisco_router_tcp_is_not_windows(self):
        router = make_node([CISCO_IOS], node_type="Router", name="Маршрутизатор")
        for db in self.dbs:
            result = self.lookup(db, "TCP", "protocol", "t", router)
            self.assertEqual(result.cpe, {"vendor": "cisco", "product": "ios",
                                          "version": "15.9"})
            self.assertEqual(_ids(result), {"CVE-2000-9001"})
            # SNMP на Cisco — сам IOS, а не net-snmp
            snmp = self.lookup(db, "SNMP", "protocol", "q", router)
            self.assertEqual(snmp.cpe["vendor"], "cisco")

    def test_k3_win10_21h2_has_no_1507_1511_1607_only_cves(self):
        node = make_node([WIN10_21H2])
        for db in self.dbs:
            os_row = self.lookup(db, WIN10_21H2, "software", "q", node)
            self.assertTrue(os_row.cves)
            self.assertFalse(_ids(os_row) & WIN10_OLD_RELEASES_ONLY, _ids(os_row))
            for name, level in (("TCP", "t"), ("RDP-клиент", "q"), ("SSL/TLS", "r")):
                result = self.lookup(db, name, "protocol", level, node)
                self.assertFalse(_ids(result) & WIN10_OLD_RELEASES_ONLY)


class TestProtocolByOs(_LookupCase):
    """К1: реализация протокола — по ОС узла."""

    def test_k1_tls_schannel_on_windows_openssl_on_linux(self):
        win = make_node([WIN10_21H2])
        lin = make_node([UBUNTU_2204], node_type="Server")
        for db in self.dbs:
            w = self.lookup(db, "SSL/TLS", "protocol", "r", win)
            self.assertEqual(w.cpe["vendor"], "microsoft")
            self.assertEqual(_ids(w), {"CVE-2023-24931"})   # Windows Secure Channel
            linux = self.lookup(db, "SSL/TLS", "protocol", "r", lin)
            self.assertEqual(linux.cpe["product"], "openssl")
            self.assertIn("CVE-2014-0160", _ids(linux))     # Heartbleed

    def test_k1_linux_stack_is_kernel_with_distro_series(self):
        lin = make_node([UBUNTU_2204], node_type="Server")
        for db in self.dbs:
            result = self.lookup(db, "ICMP", "protocol", "l", lin)
            self.assertEqual(result.cpe, {"vendor": "linux", "product": "linux_kernel",
                                          "version": "5.15"})
            self.assertEqual(_ids(result), {"CVE-2000-9101"})  # ядро 2.6.24 — нет

    def test_k1_http_server_only_with_web_server(self):
        arm = make_node([WIN10_21H2, CHROME])
        cpe, _ = resolve_protocol_cpe("HTTPппо-клиент", "windows",
                                      node_software_info(arm).os_cpe,
                                      node_software_info(arm).installed)
        self.assertEqual(cpe["product"], "chrome")     # клиент — браузер, не Apache
        info = node_software_info(make_node([UBUNTU_2204], node_type="Server"))
        cpe, note = resolve_protocol_cpe("HTTPппо-сервер", info.os_family, info.os_cpe,
                                         info.installed)
        self.assertIsNone(cpe)
        self.assertIn("веб-сервер", note)
        with_apache = make_node([UBUNTU_2204, "Приложение: Apache HTTP Server||apache|http_server|"],
                                node_type="Server")
        info = node_software_info(with_apache)
        cpe, _ = resolve_protocol_cpe("HTTPппо-сервер", info.os_family, info.os_cpe,
                                      info.installed)
        self.assertEqual(cpe["product"], "http_server")

    def test_k1_rdp_server_is_windows_not_rdp_client_product(self):
        info = node_software_info(make_node(["ОС: Microsoft Windows Server 2019"],
                                            node_type="Server"))
        cpe, _ = resolve_protocol_cpe("RDP-сервер", info.os_family, info.os_cpe)
        self.assertEqual(cpe["product"], "windows_server_2019")

    def test_k1_unknown_os_no_search(self):
        node = make_node(["Приложение: Google Chrome||google|chrome|"])
        for db in self.dbs:
            result = self.lookup(db, "TCP", "protocol", "t", node)
            self.assertEqual(result.cves, [])
            self.assertIsNone(result.cpe)
            self.assertIn("ОС узла не указана", result.note)


class TestComponentNames(unittest.TestCase):
    """У2: имя компонента — CPE-приписка, затем разбор по целым словам."""

    def test_u2_suffix_wins(self):
        self.assertEqual(extract_cpe_components("Intel Core I7-12700K||intel|core_i7-12700k|"),
                         {"vendor": "intel", "product": "core_i7-12700k", "version": ""})

    def test_u2_whole_words(self):
        cases = {
            "Процессор: Intel Core i7-12700K": ("intel", "core_i7-12700k"),
            "Материнская плата: Asus B150-A": ("asus", "b150-a"),
            "Монитор: Dell E2420H": ("dell", "e2420h"),
            "Монитор: LG 27UK850": ("lg", "27uk850"),
            "Приложение: JetBrains IntelliJ IDEA": ("jetbrains", "intellij_idea"),
            "Приложение: Kaspersky Endpoint Security для Windows": ("kaspersky",
                                                                   "endpoint_security"),
            "Принтер: HP LaserJet Pro M404": ("hp", "laserjet_pro_m404"),
        }
        for name, (vendor, product) in cases.items():
            cpe = extract_cpe_components(name)
            self.assertEqual((cpe["vendor"], cpe["product"]), (vendor, product), name)

    def test_u2_no_product_no_search(self):
        node = make_node([WIN10_21H2])
        result = lookup_component_vulns("Блок питания", "hardware", "а", node, cve_db=None)
        self.assertIsNone(result.cpe)
        self.assertEqual(result.cves, [])
        self.assertEqual(extract_cpe_components("PCI Express контроллеры")["product"], "")

    def test_u2_cpe_map_in_node_properties(self):
        node = make_node([WIN10_21H2])
        node.properties["cpe_display_map"] = {"Dell E2420H": "dell|e2420h_monitor|"}
        from database.vuln_lookup import resolve_component_cpe
        cpe, source, _ = resolve_component_cpe("Монитор: Dell E2420H", "peripheral", node)
        self.assertEqual((cpe["product"], source), ("e2420h_monitor", "cpe_map"))

    def test_i2_display_name(self):
        self.assertEqual(cpe_display_name("ОС: Microsoft Windows 10 21h2||microsoft|windows_10|21h2"),
                         "ОС: Microsoft Windows 10 21h2")
        self.assertEqual(cpe_display_name("Intel Atom C3558||intel|atom_c3558|", True),
                         "Intel Atom C3558")


class TestNodeOs(unittest.TestCase):
    def test_os_family_from_os_item_only(self):
        self.assertEqual(node_os_family(make_node([WIN10_21H2])), "windows")
        self.assertEqual(node_os_family(make_node([UBUNTU_2204])), "linux")
        self.assertEqual(node_os_family(make_node([CISCO_IOS], node_type="Router")), "cisco_ios")
        # «… для Windows» в прикладном ПО не делает узел Windows-узлом
        self.assertEqual(node_os_family(make_node(
            [UBUNTU_2204, "Приложение: Kaspersky Endpoint Security для Windows"])), "linux")
        self.assertIsNone(node_os_family(make_node([CHROME])))


class TestInternetFacing(unittest.TestCase):
    def test_p_from_connectivity_matrix(self):
        board = helpers.build_test_board()
        by_name = {n.name: n for n in board.nodes}
        self.assertTrue(is_internet_facing(by_name["Интернет"], board))
        self.assertTrue(is_internet_facing(by_name["Маршрутизатор"], board))
        # Узел без пути из Интернета — недоступен
        from models.node import Node
        lonely = Node(id="lonely", type="ARM", name="Одинокий", zone=board.zones[0],
                      position=(0, 0))
        board.add_node(lonely)
        self.assertFalse(is_internet_facing(lonely, board))

    def test_p_fallback_without_board(self):
        self.assertTrue(is_internet_facing(make_node([CISCO_IOS], node_type="Router")))
        self.assertFalse(is_internet_facing(make_node([WIN10_21H2])))
        public = make_node([WIN10_21H2], ports=[{"name": "ETH1", "port_type": "ethernet",
                                                 "ip_address": "8.8.4.4"}])
        self.assertTrue(is_internet_facing(public))


class TestPassportCacheCompaction(unittest.TestCase):
    """У4: жирный кеш паспорта (сырые выборки по 500–1000 CVE) не хранится."""

    def test_u4_old_cache_dropped_new_cache_trimmed(self):
        board = helpers.load_board(os.path.join(helpers.ROOT, "schemes", "схема тест.json"))
        node = next(n for n in board.nodes if n.name == "АРМ-Офис")
        self.assertTrue(compact_passport_cache(node))
        self.assertNotIn("security_passport_cache", node.properties)

        node.properties["security_passport_cache"] = {
            "version": 3, "components": {"TCP": [
                {"cve_id": f"CVE-2023-{i}", "cvss_v3": 7.5, "description": "x" * 500,
                 "cwe_id": "CWE-400", "published": "2023-01-01"} for i in range(30)]}}
        self.assertTrue(compact_passport_cache(node))
        rows = node.properties["security_passport_cache"]["components"]["TCP"]
        self.assertEqual(len(rows), 10)
        self.assertNotIn("description", rows[0])


if __name__ == "__main__":
    unittest.main()


class TestDomesticBdu(_LookupCase):
    """Отечественное изделие без CVE в NVD находится в БДУ по наименованию."""

    def test_domestic_component_from_bdu(self):
        from database.bdu_db import BDUDatabase
        from tests.test_vuln_fixtures import build_bdu_db
        path = build_bdu_db(os.path.join(self.tmp, "bdu.db"), [
            {"bdu_id": "BDU:2024-00100", "cve_id": "", "description":
             "Уязвимость позволяет нарушителю повысить свои привилегии",
             "product": "ЭЛЬБРУС-8С (запись в едином реестре российских программ №777)",
             "severity": "Высокий уровень опасности (базовая оценка CVSS 3.0 составляет 7,8)",
             "fix_status": "Существует"}])
        bdu = BDUDatabase(path)
        try:
            node = make_node(["ОС: Astra Linux SE 1.7"], ["Процессор: Эльбрус-8С"])
            result = lookup_component_vulns("Процессор: Эльбрус-8С", "hardware", "а", node,
                                            cve_db=self.dbs[0], bdu_db=bdu)
            self.assertEqual(result.source, "bdu")
            self.assertEqual([c["bdu_id"] for c in result.cves], ["BDU:2024-00100"])
            from models.fstec_criticality import assess_component
            a = assess_component("ARM", result.cves, False, bdu_records=result.bdu_records)
            self.assertEqual((a.cvss_score, a.E, a.h_category), (7.8, 0.3, "privilege_escalation"))
            self.assertEqual(a.bdu_id, "BDU:2024-00100")
        finally:
            bdu.close()
            BDUDatabase._instances.pop(bdu._db_path, None)
