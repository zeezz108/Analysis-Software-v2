"""Сложная тестовая схема (config/complex_scheme.py): три ЛВС, ЦОД, ДМЗ, удалённые сотрудники.

Схема — пример для проверки всех окон анализа, поэтому её сетевое поведение
зафиксировано: кто кого видит, что режут экраны, где работает VPN.
"""

import ipaddress
import os
import shutil
import tempfile
import types
import unittest

from helpers import build_complex_board, load_board

from models.connectivity_matrix import ConnectivityMatrix, ConnectivityStatus as S


class ComplexSchemeStructureTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.board, cls.n = build_complex_board()

    def test_counts(self):
        tim = [z for z in self.board.zones if z.zone_type == "tim"]
        self.assertEqual(len(self.board.nodes), 36)
        self.assertEqual(len(tim), 7)
        kinds = {}
        for z in tim:
            kinds.setdefault(z.zone_subtype, []).append(z.zone_number)
        self.assertEqual(sorted(kinds["ТИМ1 - ЛВС"]), [1, 2, 3])
        self.assertEqual(sorted(kinds["ТИМ2 - ЦОД"]), [1, 2])
        self.assertEqual(sorted(kinds["ТИМ3 - Удаленный пользователь"]), [1, 2])
        wifi = [l for l in self.board.links if l.is_wifi]
        self.assertEqual(len(wifi), 4)
        self.assertEqual(len(self.board.links), 35)
        types_ = {n.type for n in self.board.nodes}
        self.assertEqual(types_, {"Internet", "Router", "Switch", "Server", "ARM",
                                  "Laptop", "VirtualizationServer"})
        self.assertEqual(len(self.n["virt"].virtual_machines), 3)

    def test_nodes_inside_their_zones(self):
        for node in self.board.nodes:
            self.assertTrue(node.zone.contains_node(node), node.name)
            if node.type == "Internet":
                self.assertEqual(node.zone.zone_type, "free")
                # и не поверх зон ТИМ
                for z in self.board.get_tim_zones():
                    self.assertFalse(z.contains_point(*node.center()), z.get_display_text())
        # зоны ТИМ не пересекаются
        tim = self.board.get_tim_zones()
        for i, a in enumerate(tim):
            for b in tim[i + 1:]:
                overlap = (a.x < b.x + b.width and b.x < a.x + a.width
                           and a.y < b.y + b.height and b.y < a.y + a.height)
                self.assertFalse(overlap, f"{a.get_display_text()} и {b.get_display_text()}")

    def test_addresses_unique(self):
        macs, ips = set(), {}
        for node in self.board.nodes:
            for p in node.ports:
                mac = p.get("mac_address")
                if mac:
                    self.assertNotIn(mac.lower(), macs, f"{node.name} {p['name']}")
                    macs.add(mac.lower())
                ip = p.get("ip_address")
                if ip:
                    # Одинаковый адрес допустим только на портах одного узла
                    # (встроенный коммутатор маршрутизатора, мост точки доступа)
                    owner = ips.setdefault(ip, node.id)
                    self.assertEqual(owner, node.id, f"{ip} занят дважды ({node.name})")
                    ipaddress.ip_address(ip)

    def test_every_link_uses_real_ports(self):
        for link in self.board.links:
            self.assertTrue(link.is_valid())
            if link.is_wifi:
                ap = self.board.find_node(link.wifi_ap_node_id)
                self.assertTrue(any(p.get("wifi_role") == "ap" and
                                    any(c.get("node_id") == link.wifi_client_node_id
                                        for c in p.get("connected_clients", []))
                                    for p in ap.ports))
            else:
                for node, pid in ((link.a, link.ports_connected["a"]),
                                  (link.b, link.ports_connected["b"])):
                    port = next(p for p in node.ports if p["port_id"] == pid)
                    self.assertIsNotNone(port["connected_to"], f"{node.name} {pid}")

    def test_components_recognised(self):
        from database.vuln_lookup import node_os_family
        from utils.cpe_utils import split_cpe_suffix
        for node in self.board.nodes:
            if node.type == "Internet":
                continue
            self.assertIsNotNone(node_os_family(node), f"ОС узла «{node.name}» не распознана")
            for item in node.properties["hardware"] + node.properties["software"]:
                self.assertIn(":", item.split("||")[0], item)
                if "||" in item:
                    cpe = split_cpe_suffix(item)
                    self.assertTrue(cpe, item)

    def test_canvas_button_rebuilds_board(self):
        """Кнопка «Сложная тестовая схема» очищает схему и строит новую."""
        import tkinter.messagebox as mb
        from models.zone import Board
        from views.canvas_view import CanvasView
        from helpers import build_test_board
        fake = types.SimpleNamespace(board=build_test_board(), redraw=lambda: None,
                                     selected_node_id="x", selected_zone_id="y",
                                     _zoom_to_fit_board=lambda: None)
        old = mb.askyesno
        mb.askyesno = lambda *a, **k: True
        try:
            CanvasView.build_complex_test_topology(fake)
        finally:
            mb.askyesno = old
        self.assertEqual(len(fake.board.nodes), 36)
        self.assertEqual(len([z for z in fake.board.zones if z.zone_type == "free"]), 1)
        self.assertIsNone(fake.selected_node_id)
        self.assertIsInstance(fake.board, Board)


class ComplexSchemeNetworkTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.board, cls.n = build_complex_board()
        cls.m = ConnectivityMatrix(cls.board)

    def entry(self, a, b):
        return self.m.matrix[(self.n[a].id, self.n[b].id)]

    def status(self, a, b):
        return self.entry(a, b).status

    def path(self, a, b):
        names = {n.id: n.name for n in self.board.nodes}
        return [names[x] for x in self.entry(a, b).path_nodes]

    def test_lan_to_datacenter_and_internet(self):
        self.assertEqual(self.status("director", "dc"), S.ROUTED)
        self.assertEqual(self.path("director", "dc"),
                         ["АРМ директора", "Коммутатор ЛВС1", "Ядро сети",
                          "Коммутатор ЦОД", "Контроллер домена"])
        self.assertEqual(self.status("director", "inet"), S.ROUTED)
        self.assertIn("Пограничный маршрутизатор", self.path("cashier", "inet"))
        # Wi-Fi клиент идёт через точку доступа
        self.assertEqual(self.path("boss_laptop", "files")[:3],
                         ["Ноутбук руководителя", "Точка доступа ЛВС1", "Коммутатор ЛВС1"])

    def test_internet_reaches_only_published_services(self):
        web = self.entry("inet", "web")
        self.assertEqual(web.status, S.ROUTED)
        self.assertIn("пропускает только: TCP, порт 80,443", web.reason)
        mail = self.entry("inet", "mail")
        self.assertIn("порт 25,465,587,993", mail.reason)
        self.assertEqual(self.status("inet", "director"), S.BLOCKED)
        # частные адреса из Интернета не маршрутизируются
        for target in ("director", "chief_acc", "dev1"):
            self.assertEqual(self.status("mobile", target), S.NONE, target)
        self.assertEqual(self.status("family_laptop", "dc"), S.NONE)
        self.assertIn("частный адрес", self.entry("family_laptop", "dc").reason)

    def test_vpn_gives_remote_staff_datacenter_only(self):
        for client in ("mobile", "home_pc"):
            self.assertEqual(self.status(client, "edge"), S.VPN, client)
            self.assertEqual(self.status(client, "dc"), S.VPN, client)
            self.assertEqual(self.status(client, "srv_1c"), S.VPN, client)
            self.assertEqual(self.status(client, "director"), S.NONE, client)
        # ответ сервера ЦОД клиенту — тоже через туннель
        self.assertEqual(self.status("dc", "mobile"), S.VPN)
        # сервер СУБД закрыт своим экраном и для VPN
        self.assertEqual(self.status("mobile", "db"), S.BLOCKED)
        # личный ноутбук в той же домашней сети VPN не имеет
        self.assertEqual(self.status("family_laptop", "srv_1c"), S.NONE)

    def test_dmz_isolated_except_web_to_database(self):
        db = self.entry("web", "db")
        self.assertEqual(db.status, S.ROUTED)
        self.assertIn("TCP, порт 5432", db.reason)
        self.assertEqual(self.status("web", "dc"), S.BLOCKED)
        self.assertEqual(self.status("mail", "db"), S.BLOCKED)
        self.assertEqual(self.status("web", "director"), S.BLOCKED)

    def test_core_firewall_between_departments(self):
        # разработка → бухгалтерия закрыто, обратно открыто (матрица направленная)
        self.assertEqual(self.status("dev1", "chief_acc"), S.BLOCKED)
        self.assertEqual(self.status("dev_laptop", "acc1"), S.BLOCKED)
        self.assertEqual(self.status("chief_acc", "dev1"), S.ROUTED)
        # бухгалтерия → ЦОД только нужные службы
        onec = self.entry("acc1", "srv_1c")
        self.assertEqual(onec.status, S.ROUTED)
        self.assertIn("пропускает только", onec.reason)
        # RDP из разработки в ЦОД ограничен
        self.assertIn("RDP в ЦОД", self.entry("dev2", "virt").reason)

    def test_database_server_firewall(self):
        self.assertEqual(self.status("acc1", "db"), S.BLOCKED)
        self.assertEqual(self.status("dev1", "db"), S.BLOCKED)
        admin = self.entry("admin", "db")
        self.assertEqual(admin.status, S.ROUTED)
        self.assertIn("TCP, порт 22", admin.reason)
        self.assertIn("TCP, порт 5432", self.entry("dc", "db").reason)
        # исходящие от самого сервера экраном не режутся
        self.assertEqual(self.status("db", "files"), S.ROUTED)

    def test_no_routing_loops(self):
        for entry in self.m.matrix.values():
            self.assertNotIn("петля", entry.reason)

    def test_save_and_load_keep_behaviour(self):
        from config.complex_scheme import save_complex_scheme, SCHEME_FILE_NAME
        tmp = tempfile.mkdtemp(prefix="complex_")
        try:
            path = save_complex_scheme(os.path.join(tmp, SCHEME_FILE_NAME))
            loaded = load_board(path)
            m2 = ConnectivityMatrix(loaded)
            by_name = {n.name: n.id for n in loaded.nodes}
            names = {n.id: n.name for n in self.board.nodes}
            for (a, b), entry in self.m.matrix.items():
                other = m2.matrix[(by_name[names[a]], by_name[names[b]])]
                self.assertEqual(entry.status, other.status, f"{names[a]} → {names[b]}")
            virt = next(n for n in loaded.nodes if n.type == "VirtualizationServer")
            self.assertEqual(len(virt.virtual_machines), 3)
            edge = next(n for n in loaded.nodes if n.name == "Пограничный маршрутизатор")
            self.assertTrue(edge.vpn_server_enabled)
            self.assertEqual(len(edge.properties["firewall"]["rules"]), 10)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class ComplexSchemeAnalysisTest(unittest.TestCase):
    """Окна анализа отрабатывают на большой схеме (на тестовой базе CVE)."""

    @classmethod
    def setUpClass(cls):
        from test_vuln_fixtures import build_cve_db
        from database.cve_db import CVEDatabase
        from database.vuln_lookup import clear_cache
        clear_cache()
        cls.tmp = tempfile.mkdtemp(prefix="complex_analysis_")
        cls.cve_db = CVEDatabase(build_cve_db(os.path.join(cls.tmp, "cve.db")))
        cls.board, cls.n = build_complex_board()

    @classmethod
    def tearDownClass(cls):
        from database.vuln_lookup import clear_cache
        clear_cache()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_routes_and_scheme_agree(self):
        from database.vuln_lookup import node_vulnerable_share
        from models.kka import VulnSearch
        from models.osi_decomposition import TopologyDecomposition
        from models.topology_graph import build_topology_graph
        from views.kka_view import assess_topology
        from views.osi_canvas_view import _assess_components

        graph = build_topology_graph(self.board)
        routes, _ = assess_topology(graph, self.board,
                                    VulnSearch(self.board, cve_db=self.cve_db, bdu_db=None))
        topology = TopologyDecomposition(self.board)
        topology.find_vulnerabilities(cve_db=self.cve_db, bdu_db=None)
        nodes = {n.id: n for n in self.board.nodes}
        topology.vulnerable_shares = {
            nid: node_vulnerable_share(nodes[nid], cve_db=self.cve_db, decomposition=d)
            for nid, d in topology.decompositions.items()}
        scheme, _ = _assess_components(graph, topology, self.board)
        self.assertTrue(routes)
        for vid, assessment in scheme.items():
            self.assertIn(vid, routes)
            self.assertAlmostEqual(assessment.V, routes[vid].V, places=6)
        # все узлы, кроме Интернета, попали в граф
        in_graph = {v.node_id for v in graph.vertices.values()}
        for node in self.board.nodes:
            if node.type != "Internet":
                self.assertIn(node.id, in_graph, node.name)

    def test_internet_facing_nodes(self):
        from database.vuln_lookup import internet_facing_map
        facing = internet_facing_map(self.board)
        names = {self.board.find_node(nid).name for nid, ok in facing.items() if ok}
        self.assertTrue({"Пограничный маршрутизатор", "Веб-сервер (сайт)",
                         "Почтовый сервер"} <= names, names)
        for inside in ("Контроллер домена", "АРМ директора", "Сервер СУБД"):
            self.assertNotIn(inside, names)


if __name__ == "__main__":
    unittest.main()
