"""Граф угроз одного узла — подграф общего графа топологии (находка Г6).

Запуск: python -m unittest tests.test_graph_model_node_graph -v
"""
import unittest

try:
    from helpers import add_preset_node, build_test_board, new_board
except ImportError:      # запуск как tests.test_graph_model_node_graph
    from tests.helpers import add_preset_node, build_test_board, new_board

from config import presets as P
from models.osi_decomposition import NodeDecomposition
from models.threat_graph import GraphLevel, ThreatGraphBuilder
from models.topology_graph import build_topology_graph


class NodeGraphIsSubgraphTest(unittest.TestCase):
    """Те же вершины, рёбра и роли, что у узла в общем графе."""

    def setUp(self):
        self.board = build_test_board()
        self.topology = build_topology_graph(self.board)

    def test_same_vertices_edges_and_roles(self):
        for node in self.board.nodes:
            if node.type == "Internet":
                continue
            graph = ThreatGraphBuilder(node).build()
            components = NodeDecomposition(node).get_all_components()
            self.assertEqual(len(graph.vertices), len(components), node.name)

            ids = {v.id: v.topology_id for v in graph.vertices}
            self.assertEqual(set(ids.values()), set(self.topology.by_node[node.id]))
            self.assertEqual(len(ids), len(graph.vertices), "повтор id вершины")

            edges = {(ids[e.source_id], ids[e.target_id]) for e in graph.edges}
            expected = {(s, t) for s in self.topology.by_node[node.id]
                        for t in self.topology.adjacency[s]
                        if self.topology.vertices[t].node_id == node.id}
            self.assertEqual(edges, expected, node.name)

            roles = graph.roles()
            for vertex in graph.vertices:
                self.assertEqual(roles[vertex.id],
                                 self.topology.vertices[vertex.topology_id].role,
                                 f"{node.name}: {vertex.label}")

    def test_reference_levels_present(self):
        node = next(n for n in self.board.nodes if n.name == "АРМ-Офис")
        graph = ThreatGraphBuilder(node).build()
        levels = set(graph.get_used_levels())
        for level in (GraphLevel.ACCESS_CONTROL, GraphLevel.FILE_SYSTEM,
                      GraphLevel.PROCESS_MGMT, GraphLevel.SESSION,
                      GraphLevel.PRESENTATION, GraphLevel.DRIVERS,
                      GraphLevel.HARDWARE, GraphLevel.USER):
            self.assertIn(level, levels, level.name)
        labels = {v.label for v in graph.vertices}
        self.assertIn("SSL/TLS", labels)
        ids = {v.id for v in graph.vertices}
        for ident in ("w1", "p1", "v1", "h1", "а1.m"):
            self.assertIn(ident, ids)

    def test_drivers_connected_both_ways_with_access(self):
        node = next(n for n in self.board.nodes if n.name == "АРМ-Офис")
        graph = ThreatGraphBuilder(node).build()
        roles = graph.roles()
        pairs = {(e.source_id, e.target_id) for e in graph.edges}
        drivers = graph.get_vertices_by_level(GraphLevel.DRIVERS)
        self.assertTrue(drivers)
        for driver in drivers:
            self.assertEqual(roles[driver.id], "ЦО, ТрО", driver.label)
            self.assertIn((driver.id, "w1"), pairs, driver.label)
            self.assertIn(("w1", driver.id), pairs, driver.label)

    def test_peripherals_are_targets_only(self):
        node = next(n for n in self.board.nodes if n.name == "АРМ-Офис")
        graph = ThreatGraphBuilder(node).build()
        roles = graph.roles()
        for vertex in graph.get_vertices_by_level(GraphLevel.USER):
            self.assertEqual(roles[vertex.id], "ЦО", vertex.label)

    def test_application_role_independent_of_order(self):
        board, zone = new_board()
        first = add_preset_node(board, zone, P.PRESET_ARM_OFFICE, name="А")
        second = add_preset_node(board, zone, P.PRESET_ARM_OFFICE, name="Б")
        software = second.properties["software"]
        apps = [s for s in software if s.startswith("Приложение:")]
        others = [s for s in software if not s.startswith("Приложение:")]
        second.properties["software"] = list(reversed(apps)) + others

        def app_roles(node):
            graph = ThreatGraphBuilder(node).build()
            roles = graph.roles()
            result = {}
            for vertex in graph.vertices:
                for word in ("Office", "Chrome"):
                    if word in vertex.label:
                        result[word] = roles[vertex.id]
            return result

        self.assertEqual(len(app_roles(first)), 2)
        self.assertEqual(app_roles(first), app_roles(second))

    def test_exact_counts_for_fixed_node(self):
        """Узел с фиксированным составом: те же числа, что в общем графе."""
        from models.node import Node
        board, zone = new_board()
        node = Node(id="N", type="ARM", name="АРМ", zone=zone, position=(10, 10))
        node.properties["software"] = ["ОС: Microsoft Windows 10", "Мышь: A4Tech"]
        node.properties["hardware"] = ["Процессор: Intel Core i5",
                                       "HDD/SSD: Samsung 870"]
        node.ports = [{"port_id": "e1", "port_type": "ethernet",
                       "port_number": 1, "name": "ETH1",
                       "ip_address": "10.0.0.1", "mac_address": "aa",
                       "subnet_mask": "24"}]
        board.add_node(node)
        graph = ThreatGraphBuilder(node).build()
        topology = build_topology_graph(board)
        self.assertEqual(len(graph.vertices), 40)
        self.assertEqual(len(graph.edges), 103)
        self.assertEqual(len(topology.vertices), 40)
        self.assertEqual(topology.edge_count, 103)

    def test_page_builds(self):
        from utils.node_graph_html import build_node_graph_html
        node = next(n for n in self.board.nodes if n.name == "Сервер")
        page = build_node_graph_html(ThreatGraphBuilder(node).build(), {})
        self.assertIn("<svg", page)


if __name__ == "__main__":
    unittest.main()
