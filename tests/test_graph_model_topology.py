"""Граф топологии и волна: находки Г3, Г4, Г5, Г7, Г14, С13.

Запуск: python -m unittest tests.test_graph_model_topology -v
"""
import unittest

try:
    from helpers import add_preset_node, build_test_board, new_board
except ImportError:      # запуск как tests.test_graph_model_topology
    from tests.helpers import add_preset_node, build_test_board, new_board

from config import presets as P
from models.node import Node
from models.osi_decomposition import NodeDecomposition
from models.topology_graph import (build_topology_graph, firewall_blocked_nodes,
                                   impassable_vertices, origin_node_for_entry)
from models.wave import propagate


def port(pid, kind, name, role=None):
    item = {"port_id": pid, "port_type": kind, "port_number": 1, "name": name,
            "ip_address": "10.0.0.1", "mac_address": "aa", "subnet_mask": "24",
            "connected_to": None, "connected_port": None}
    if kind == "wifi":
        item.update(wifi_role=role, connected_clients=[], connected_to_ap=None)
    return item


def make_node(zone, node_id, node_type, name, ports, software=None,
              hardware=None):
    node = Node(id=node_id, type=node_type, name=name, zone=zone,
                position=(10, 10))
    node.properties["software"] = list(software or ["ОС: Microsoft Windows 10"])
    node.properties["hardware"] = list(hardware or [])
    node.ports = ports
    return node


def cross_edges(graph):
    """Межузловые рёбра: пары (узел · имя вершины)."""
    result = set()
    for source, targets in graph.adjacency.items():
        for target in targets:
            a, b = graph.vertices[source], graph.vertices[target]
            if a.node_id != b.node_id:
                result.add((a.node_name, a.name, b.node_name, b.name))
    return result


def vertex(graph, node_name, name):
    return next(vid for vid, v in graph.vertices.items()
                if v.node_name == node_name and v.name.split("||")[0] == name)


class WifiLinkTest(unittest.TestCase):
    """Г3: Wi-Fi-связь соединяет Wi-Fi-порты, а не ETH1."""

    def test_wifi_link_uses_wifi_ports(self):
        board, zone = new_board()
        router = make_node(zone, "R", "Router", "Роутер",
                           [port("r_eth", "ethernet", "ETH1"),
                            port("r_wifi", "wifi", "WiFi1", "ap")],
                           software=["ОС: Cisco IOS 15"])
        laptop = make_node(zone, "A", "ARM", "Ноутбук",
                           [port("a_eth", "ethernet", "ETH1"),
                            port("a_wifi", "wifi", "WiFi1", "client")])
        board.add_node(router)
        board.add_node(laptop)
        link = board.add_link("R", "A", {
            "type": "wifi", "ap_node_id": "R", "ap_port_id": "r_wifi",
            "client_node_id": "A", "client_port_id": "a_wifi"})
        self.assertTrue(link.is_wifi)
        graph = build_topology_graph(board)
        self.assertEqual(cross_edges(graph), {
            ("Роутер", "Порт WiFi1 (Wi-Fi)", "Ноутбук", "Порт WiFi1 (Wi-Fi)"),
            ("Ноутбук", "Порт WiFi1 (Wi-Fi)", "Роутер", "Порт WiFi1 (Wi-Fi)"),
        })
        # Источник атаки через Wi-Fi-порт ноутбука — роутер
        entry = vertex(graph, "Ноутбук", "Порт WiFi1 (Wi-Fi)")
        self.assertEqual(origin_node_for_entry(graph, board, entry), "R")


class UsbPortTest(unittest.TestCase):
    """Г4: USB-вход ведёт к USB-контроллеру, а не к сетевым стандартам."""

    def test_usb_entry_goes_to_usb_controller(self):
        board, zone = new_board()
        node = add_preset_node(board, zone, P.PRESET_ARM_DEVELOPER)
        node.add_port("usb")
        graph = build_topology_graph(board)
        usb = [vid for vid in graph.entry_points
               if "(USB)" in graph.vertices[vid].name]
        self.assertEqual(len(usb), 1)
        neighbours = [graph.vertices[t] for t in graph.adjacency[usb[0]]]
        names = {v.name for v in neighbours}
        self.assertIn("USB контроллеры", names)
        for item in neighbours:
            self.assertNotIn("IEEE", item.name)
            self.assertNotEqual(item.level_code, "f")
        # Контроллер — а11 на эталоне (ω6/ω7 → а11.m)
        controller = next(v for v in neighbours if v.name == "USB контроллеры")
        self.assertTrue(controller.identifier.startswith("а11"))

    def test_usb_in_node_threat_graph(self):
        from models.threat_graph import GraphLevel, ThreatGraphBuilder
        board, zone = new_board()
        node = add_preset_node(board, zone, P.PRESET_ARM_DEVELOPER)
        node.add_port("usb")
        graph = ThreatGraphBuilder(node).build()
        by_id = {v.id: v for v in graph.vertices}
        usb = next(v for v in graph.vertices
                   if v.level == GraphLevel.ENTRY_POINT and "USB" in v.label)
        targets = [by_id[e.target_id] for e in graph.edges
                   if e.source_id == usb.id]
        self.assertTrue(targets)
        self.assertIn("USB контроллеры", {t.label for t in targets})
        for target in targets:
            self.assertNotEqual(target.level, GraphLevel.PHYSICAL)


class PonTest(unittest.TestCase):
    """Г5: стек над PON связен, стандарты не перепутаны."""

    def test_pon_only_node_reaches_whole_stack(self):
        board, zone = new_board()
        ont = make_node(zone, "ONT", "Router", "Абонентский терминал PON",
                        [port("p1", "pon", "PON1")],
                        software=["ОС: Linux OpenWrt"])
        board.add_node(ont)
        graph = build_topology_graph(board)
        wave = propagate(graph.adjacency, graph.entry_points)
        unreached = [graph.vertices[v].name for v in graph.vertices
                     if v not in wave.distance]
        self.assertEqual(unreached, [])
        # Выше канального уровня: PPP несёт пакеты в IPv4
        ppp = vertex(graph, "Абонентский терминал PON", "PPP")
        ipv4 = vertex(graph, "Абонентский терминал PON", "IPv4")
        self.assertIn(ipv4, graph.adjacency[ppp])
        self.assertIn(ppp, graph.adjacency[ipv4])

    def test_ethernet_and_pon_standards_not_mixed(self):
        board, zone = new_board()
        router = make_node(zone, "R", "Router", "Роутер",
                           [port("e1", "ethernet", "ETH1"),
                            port("p1", "pon", "PON1")],
                           software=["ОС: Cisco IOS 15"])
        board.add_node(router)
        graph = build_topology_graph(board)

        def standards(entry_name):
            entry = vertex(graph, "Роутер", entry_name)
            return {graph.vertices[t].name for t in graph.adjacency[entry]
                    if graph.vertices[t].name.startswith("IEEE")}

        self.assertEqual(standards("Порт ETH1 (RJ-45)"), {"IEEE 802.3"})
        self.assertEqual(standards("Порт PON1 (PON)"), {"IEEE 802.3ah"})


class SingleSourceLinksTest(unittest.TestCase):
    """Г7: стрелки схемы ЭМВОС и рёбра графа — одна модель."""

    def setUp(self):
        self.board = build_test_board()
        self.graph = build_topology_graph(self.board)

    def test_every_graph_edge_has_scheme_arrow_and_back(self):
        for node in self.board.nodes:
            if node.type == "Internet":
                continue
            dec = NodeDecomposition(node)
            arrows = set()
            expected = set()
            for source, target, _label, both in dec.links(detailed=True):
                arrows.add(frozenset((source, target)))
                expected.add((source, target))
                if both:
                    expected.add((target, source))
            edges = set()
            for vid in self.graph.by_node[node.id]:
                for target in self.graph.adjacency[vid]:
                    a, b = self.graph.vertices[vid], self.graph.vertices[target]
                    if a.node_id == b.node_id:
                        edges.add((a.identifier, b.identifier))
            self.assertEqual(edges, expected, node.name)
            # Простые стрелки схемы — те же пары, что рёбра графа
            plain = {frozenset((s, t)) for s, t, _l in dec.links()}
            self.assertEqual(plain, arrows)

    def test_driver_linked_only_to_own_device(self):
        node = next(n for n in self.board.nodes if n.name == "АРМ-Офис")
        expected = {
            "Драйвер сетевой карты": {"Сетевая карта"},
            "Драйвер видеоконтроллера": {"Видеоконтроллер: Nvidia Geforce Rtx 3060"},
            "Драйвер мыши": {"Мышь: A4Tech Bloody V8"},
            "Драйвер клавиатуры": {"Клавиатура: A4Tech Bloody B120"},
            "Драйвер накопителя": {"HDD/SSD: Crucial Ct1000Mx500Ssd1"},
        }
        for driver, devices in expected.items():
            vid = vertex(self.graph, node.name, driver)
            neighbours = {self.graph.vertices[t].name.split("||")[0]
                          for t in self.graph.adjacency[vid]
                          if self.graph.vertices[t].level_code in ("a", "h")}
            self.assertEqual(neighbours, devices, driver)

    def test_graph_counts_match_decomposition(self):
        """Число вершин и рёбер общего графа сходится с разложением."""
        vertices = edges = 0
        for node in self.board.nodes:
            if node.type == "Internet":
                continue
            dec = NodeDecomposition(node)
            vertices += len(dec.get_all_components())
            edges += sum(2 if both else 1
                         for *_rest, both in dec.links(detailed=True))
        # Кабели между разложенными узлами — по два направленных ребра
        cables = sum(1 for link in self.board.links
                     if link.a.type != "Internet" and link.b.type != "Internet")
        self.assertEqual(len(self.graph.vertices), vertices)
        self.assertEqual(self.graph.edge_count, edges + 2 * cables)

    def test_exact_counts_for_fixed_node(self):
        """Узел с фиксированным составом: точные числа вершин и рёбер."""
        board, zone = new_board()
        node = make_node(zone, "N", "ARM", "АРМ", [
            port("e1", "ethernet", "ETH1")],
            software=["ОС: Microsoft Windows 10", "Мышь: A4Tech"],
            hardware=["Процессор: Intel Core i5", "HDD/SSD: Samsung 870"])
        board.add_node(node)
        graph = build_topology_graph(board)
        self.assertEqual(len(graph.vertices), 40)
        self.assertEqual(graph.edge_count, 103)


class DuplicatePortNamesTest(unittest.TestCase):
    """Г14: два порта с одним именем — связь цепляется к своему порту."""

    def test_links_attach_by_port_id(self):
        board, zone = new_board()
        switch = make_node(zone, "S", "Switch", "Коммутатор",
                           [port("s2", "ethernet", "ETH2"),
                            port("s2b", "ethernet", "ETH2")], software=[])
        arm1 = make_node(zone, "A1", "ARM", "АРМ-1", [port("a1", "ethernet", "ETH1")])
        arm2 = make_node(zone, "A2", "ARM", "АРМ-2", [port("a2", "ethernet", "ETH1")])
        for node in (switch, arm1, arm2):
            board.add_node(node)
        board.add_link("S", "A1", {"type": "p2p", "port_a": "s2", "port_b": "a1"})
        board.add_link("S", "A2", {"type": "p2p", "port_a": "s2b", "port_b": "a2"})
        graph = build_topology_graph(board)
        ends = {}
        for source, targets in graph.adjacency.items():
            a = graph.vertices[source]
            if a.node_id != "S":
                continue
            for target in targets:
                b = graph.vertices[target]
                if b.node_id != "S":
                    ends[b.node_id] = a.port_id
        self.assertEqual(ends, {"A1": "s2", "A2": "s2b"})


class FirewallCutTest(unittest.TestCase):
    """С13: межсетевой экран режет маршруты УБИ от точки входа WAN."""

    def setUp(self):
        self.board = build_test_board()
        self.graph = build_topology_graph(self.board)
        self.nodes = {n.name: n for n in self.board.nodes}
        self.router = self.nodes["Маршрутизатор"]
        self.wan = next(vid for vid in self.graph.entry_points
                        if self.graph.vertices[vid].name == "Порт ETH1-WAN (RJ-45)")

    def test_origin_of_wan_is_internet(self):
        origin = origin_node_for_entry(self.graph, self.board, self.wan)
        self.assertEqual(origin, self.nodes["Интернет"].id)
        # Вершина точки входа хранит идентификатор порта
        self.assertEqual(self.graph.vertices[self.wan].port_id, "eth_wan_preset")
        # Порт без кабеля — источник сам узел (физический доступ)
        arm = self.nodes["АРМ-Разработчик"]
        wifi = vertex(self.graph, arm.name, "Порт WiFi1 (Wi-Fi)")
        self.assertEqual(origin_node_for_entry(self.graph, self.board, wifi), arm.id)

    def test_wave_stops_at_firewall(self):
        origin = origin_node_for_entry(self.graph, self.board, self.wan)
        blocked = firewall_blocked_nodes(self.board, origin)
        self.assertEqual({n.name for n in self.board.nodes if n.id in blocked},
                         {"АРМ-Офис", "АРМ-Разработчик", "Сервер"})
        cut = impassable_vertices(self.graph, self.board, origin)
        wave = propagate(self.graph.adjacency, [self.wan],
                         passable=lambda v: v not in cut)
        router_vertices = self.graph.by_node[self.router.id]
        self.assertEqual([v for v in router_vertices if v not in wave.distance], [])
        others = [v for v in wave.distance
                  if self.graph.vertices[v].node_id != self.router.id]
        self.assertEqual(others, [])

    def test_without_firewall_wave_reaches_everything(self):
        wave = propagate(self.graph.adjacency, [self.wan])
        self.assertEqual(len(wave.distance), len(self.graph.vertices))
        self.router.firewall_enabled = False
        origin = origin_node_for_entry(self.graph, self.board, self.wan)
        cut = impassable_vertices(self.graph, self.board, origin)
        self.assertEqual(cut, set())
        wave = propagate(self.graph.adjacency, [self.wan],
                         passable=lambda v: v not in cut)
        self.assertEqual(len(wave.distance), len(self.graph.vertices))


if __name__ == "__main__":
    unittest.main()
