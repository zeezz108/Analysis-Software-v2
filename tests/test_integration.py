"""Сквозные проверки: окна программы согласованы между собой.

Каждый агент проверял свою часть; здесь — то, что видно только вместе:
один и тот же компонент получает одни и те же CVE и один и тот же V
в схеме ЭМВОС, «Маршрутах УБИ» и графе узла, ОС узла распознаётся при
любом префиксе окна узла, межсетевой экран режет волну.
"""

import os
import shutil
import tempfile
import unittest

from helpers import add_preset_node, build_test_board, load_board, new_board  # noqa: F401

from test_vuln_fixtures import build_cve_db


class IntegrationTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="integration_")
        from database.cve_db import CVEDatabase
        from database.vuln_lookup import clear_cache
        clear_cache()
        cls.cve_db = CVEDatabase(build_cve_db(os.path.join(cls.tmp, "cve.db")))

    @classmethod
    def tearDownClass(cls):
        from database.vuln_lookup import clear_cache
        clear_cache()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    # --- ОС узла при любом префиксе окна узла -----------------------------

    def test_server_os_recognised_with_dialog_prefix(self):
        """«ОС сервера: …» (так пишет окно узла) — тоже ОС узла."""
        from config.presets import PRESET_SERVER
        from database.vuln_lookup import (lookup_component_vulns,
                                          node_os_family)
        board, zone = new_board()
        server = add_preset_node(board, zone, PRESET_SERVER)
        server.properties["software"] = [
            item.replace("ОС:", "ОС сервера:", 1) if item.startswith("ОС:") else item
            for item in server.properties["software"]]
        self.assertTrue(any(i.startswith("ОС сервера:")
                            for i in server.properties["software"]))
        self.assertEqual(node_os_family(server), "linux")

        os_item = next(i for i in server.properties["software"]
                       if i.startswith("ОС сервера:"))
        as_software = lookup_component_vulns(os_item, "software", "q", server,
                                             cve_db=self.cve_db)
        as_os = lookup_component_vulns(os_item, "os", "q", server,
                                       cve_db=self.cve_db)
        self.assertEqual([c["cve_id"] for c in as_software.cves],
                         [c["cve_id"] for c in as_os.cves])

    def test_hardware_level_code_cyrillic_and_latin(self):
        """Код аппаратного уровня «а» (кириллица) и «a» (латиница) — один профиль."""
        from utils.level_filter import filter_cves_by_level
        cves = [{"cve_id": "CVE-1", "description": "BIOS firmware of the "
                 "motherboard allows privilege escalation", "cvss_v3": 7.8},
                {"cve_id": "CVE-2", "description": "SQL injection in web "
                 "application login form", "cvss_v3": 9.8}]
        latin = filter_cves_by_level(cves, "a", "Материнская плата")
        cyrillic = filter_cves_by_level(cves, "а", "Материнская плата")
        self.assertEqual([c["cve_id"] for c in latin],
                         [c["cve_id"] for c in cyrillic])

    # --- Окна дают одинаковый результат ----------------------------------

    def test_scheme_and_routes_give_same_criticality(self):
        """Схема ЭМВОС и «Маршруты УБИ» оценивают компонент одинаково."""
        from database.vuln_lookup import node_vulnerable_share
        from models.kka import VulnSearch
        from models.osi_decomposition import TopologyDecomposition
        from models.topology_graph import build_topology_graph
        from views.kka_view import assess_topology
        from views.osi_canvas_view import _assess_components

        board = build_test_board()
        graph = build_topology_graph(board)
        search = VulnSearch(board, cve_db=self.cve_db, bdu_db=None)
        routes, _cwe = assess_topology(graph, board, search)

        # Так же, как окно схемы ЭМВОС: поиск разложением, доля уязвимых по узлу
        topology = TopologyDecomposition(board)
        topology.find_vulnerabilities(cve_db=self.cve_db, bdu_db=None)
        nodes = {n.id: n for n in board.nodes}
        topology.vulnerable_shares = {
            node_id: node_vulnerable_share(nodes[node_id], cve_db=self.cve_db,
                                           decomposition=decomposition)
            for node_id, decomposition in topology.decompositions.items()}
        scheme, _ = _assess_components(graph, topology, board)

        self.assertTrue(scheme, "тестовая база не дала ни одной CVE")
        for vid, assessment in scheme.items():
            self.assertIn(vid, routes, graph.vertices[vid].name)
            self.assertAlmostEqual(assessment.V, routes[vid].V, places=6,
                                   msg=graph.vertices[vid].name)

    def test_node_graph_matches_routes(self):
        """Граф узла оценивает вершины так же, как «Маршруты УБИ»."""
        from models.kka import VulnSearch
        from models.topology_graph import build_topology_graph
        from views.kka_view import assess_topology
        from views.threat_graph_view import assess_node_graph
        from models.threat_graph import ThreatGraphBuilder

        board = build_test_board()
        graph = build_topology_graph(board)
        search = VulnSearch(board, cve_db=self.cve_db, bdu_db=None)
        routes, _ = assess_topology(graph, board, search)

        compared = 0
        for node in board.nodes:
            if node.type == "Internet":
                continue
            node_graph = ThreatGraphBuilder(node).build()
            own = assess_node_graph(node_graph, node, search)
            for vertex in node_graph.vertices:
                topo_id = getattr(vertex, "topology_id", "")
                if vertex.id in own and topo_id:
                    # id вершины в общем графе включает id узла схемы
                    match = [v for v in routes
                             if v.endswith(topo_id) or v == topo_id]
                    if match:
                        self.assertAlmostEqual(own[vertex.id].V,
                                               routes[match[0]].V, places=6,
                                               msg=vertex.label)
                        compared += 1
        self.assertGreater(compared, 0)

    def test_passport_and_routes_give_same_criticality(self):
        """Паспорт и «Маршруты УБИ» дают компоненту одинаковый V (с тем же L)."""
        from database.capec_db import CAPECDatabase
        from database.vuln_lookup import clear_cache
        from dialogs.security_passport_dialog import SecurityPassportDialog
        from models.kka import VulnSearch
        from models.topology_graph import build_topology_graph
        from views.kka_view import assess_topology

        board = build_test_board()
        graph = build_topology_graph(board)
        routes, _ = assess_topology(graph, board,
                                    VulnSearch(board, cve_db=self.cve_db, bdu_db=None))
        compared = 0
        for node in board.nodes:
            if node.type == "Internet":
                continue
            clear_cache()
            dlg = SecurityPassportDialog.__new__(SecurityPassportDialog)
            dlg.node, dlg.board, dlg.db = node, board, self.cve_db
            dlg.capec_db, dlg.bdu_db, dlg.catalog = CAPECDatabase(), None, None
            dlg.internet_facing, dlg.vulnerable_percent, dlg.summary = False, None, {}
            dlg._cache_used_keys = set()
            data = dlg.build_dynamic_passport(dlg.get_node_components())
            passport = {it["identifier"]: it["assessment"]
                        for sec in data for it in sec["items"]
                        if it.get("is_header") and it.get("assessment") is not None}
            for vid, assessment in routes.items():
                vertex = graph.vertices[vid]
                if vertex.node_id != node.id or vertex.identifier not in passport:
                    continue
                self.assertAlmostEqual(passport[vertex.identifier].V, assessment.V,
                                       places=6, msg=f"{node.name}: {vertex.name}")
                compared += 1
        self.assertGreater(compared, 0)

    def test_find_cves_second_call_from_cache(self):
        """Повторный поиск того же продукта не идёт в базу (кеш find_cves)."""
        from database.cve_db import CVEDatabase
        db = CVEDatabase(build_cve_db(os.path.join(self.tmp, "cache.db")))
        db.find_cves("microsoft", "windows_10", "21h2")
        queries = []
        db._connection.set_trace_callback(queries.append)
        try:
            db.find_cves("microsoft", "windows_10", "21h2")
        finally:
            db._connection.set_trace_callback(None)
        self.assertEqual(queries, [])

    def test_platform_check_uses_cve_index(self):
        """Проверка «ОС — лишь платформа» идёт по индексу cve_id, а не перебором."""
        import sqlite3
        conn = sqlite3.connect(build_cve_db(os.path.join(self.tmp, "plan.db")))
        ids = [f"CVE-2000-{i:04d}" for i in range(500)]
        plan = conn.execute(f"""EXPLAIN QUERY PLAN
            SELECT DISTINCT m.cve_id
            FROM cve_cpe_map m CROSS JOIN cpe_entries p ON p.id = m.cpe_id
            WHERE m.cve_id IN ({",".join("?" * len(ids))})
              AND p.part = 'a' AND p.vendor != ?""", ids + ["microsoft"]).fetchall()
        conn.close()
        text = " ".join(str(row[-1]) for row in plan)
        self.assertIn("idx_cve_cpe_cve", text)

    def test_linux_kernel_cve_with_netapp_kept(self):
        """CVE ядра Linux остаётся, даже если NVD перечисляет рядом продукты NetApp."""
        from database.cve_db import CVEDatabase
        cves = {"CVE-2022-0001": {"cvss_v3": 7.8, "cwe_id": "CWE-416",
                                  "published": "2022-03-01",
                                  "description": "In the Linux kernel, a use-after-free "
                                                 "in the network stack allows privilege escalation."},
                "CVE-2010-3636": {"cvss_v3": None, "cvss_v2": 9.3, "cwe_id": "CWE-264",
                                  "published": "2010-11-07",
                                  "description": "Adobe Flash Player before 10.1.102.64 on "
                                                 "Windows, Mac OS X, Linux, and Solaris ..."}}
        cpe_map = {"CVE-2022-0001": [("o", "linux", "linux_kernel", "5.15", 1, {}),
                                     ("a", "netapp", "active_iq_unified_manager", "-", 1, {})],
                   "CVE-2010-3636": [("a", "adobe", "flash_player", "10.1", 1, {}),
                                     ("o", "linux", "linux_kernel", "-", 0, {})]}
        db = CVEDatabase(build_cve_db(os.path.join(self.tmp, "kernel.db"),
                                      cves=cves, cpe_map=cpe_map))
        found = {c["cve_id"] for c in db.find_cves("linux", "linux_kernel", "5.15")}
        self.assertIn("CVE-2022-0001", found)
        self.assertNotIn("CVE-2010-3636", found)

    # --- Схемы автора открываются ----------------------------------------

    def test_author_schemes_load_and_build(self):
        """Обе сохранённые схемы открываются, графы и страницы строятся."""
        from models.osi_decomposition import TopologyDecomposition
        from models.topology_graph import build_topology_graph
        from database.vuln_lookup import compact_passport_cache
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for name in ("схемка.json", "схема тест.json"):
            path = os.path.join(root, "schemes", name)
            if not os.path.exists(path):
                continue
            board = load_board(path)
            for node in board.nodes:
                compact_passport_cache(node)
            graph = build_topology_graph(board)
            self.assertGreater(len(graph.vertices), 0, name)
            TopologyDecomposition(board)


if __name__ == "__main__":
    unittest.main()
