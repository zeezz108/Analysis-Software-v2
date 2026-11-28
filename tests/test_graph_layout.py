"""Разводка рёбер общего графа угроз (utils/graph_layout.py).

Линии на большой схеме сливались: все рёбра вершины выходили из её центра
на одной высоте, длинные горизонтали шли сквозь соседние кружки, связи
между узлами — через чужие блоки. Здесь проверяется, что после новой
разводки:

* никакие два разных ребра не лежат друг на друге (ни по горизонтали,
  ни по вертикали);
* ни одна линия не проходит сквозь кружок вершины, которой не касается;
* параллельные линии разных рёбер не ближе 1,5 пикселя друг к другу
  (почти все — от 3 пикселей и дальше);
* связи между узлами не заходят внутрь чужих блоков.
"""

import re
import unittest
from collections import defaultdict

from helpers import build_complex_board, build_test_board


def _segments(d):
    """Прямые участки пути (L); скругления углов (Q) пропускаются."""
    out, cur = [], None
    for cmd, args in re.findall(r"([MLQ])([^MLQ]*)", d):
        nums = [float(x) for x in re.findall(r"-?\d+\.?\d*", args)]
        if cmd == "M":
            cur = (nums[0], nums[1])
        elif cmd == "L":
            nxt = (nums[0], nums[1])
            out.append((cur, nxt))
            cur = nxt
        else:
            cur = (nums[2], nums[3])
    return out


class GraphLayoutTest(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        from models.topology_graph import build_topology_graph
        from utils.graph_layout import build_scene
        cls.scenes = {}
        for name, board in (("simple", build_test_board()),
                            ("complex", build_complex_board()[0])):
            graph = build_topology_graph(board)
            cls.scenes[name] = (graph, build_scene(graph, board))

    def _straight(self, scene):
        horizontal, vertical = defaultdict(list), defaultdict(list)
        for a, b, d, _cross in scene.paths:
            for (x1, y1), (x2, y2) in _segments(d):
                if abs(y1 - y2) < 0.05 and abs(x1 - x2) > 0.05:
                    horizontal[round(y1, 1)].append((min(x1, x2), max(x1, x2), {a, b}))
                elif abs(x1 - x2) < 0.05 and abs(y1 - y2) > 0.05:
                    vertical[round(x1, 1)].append((min(y1, y2), max(y1, y2), {a, b}))
        return horizontal, vertical

    def test_every_pair_has_one_path(self):
        for name, (graph, scene) in self.scenes.items():
            with self.subTest(scheme=name):
                pairs = {tuple(sorted((s, t))) for s, ts in graph.adjacency.items()
                         for t in ts if s != t}
                drawn = {tuple(sorted((a, b))) for a, b, _d, _c in scene.paths}
                self.assertEqual(drawn, pairs)
                self.assertEqual(len(scene.paths), len(pairs))
                self.assertEqual(set(scene.pos), set(graph.vertices))

    def test_no_two_edges_overlap(self):
        for name, (_graph, scene) in self.scenes.items():
            for direction, groups in zip(("горизонталь", "вертикаль"),
                                         self._straight(scene)):
                with self.subTest(scheme=name, direction=direction):
                    bad = []
                    for coord, items in groups.items():
                        items.sort(key=lambda t: t[0])
                        for i, (lo, hi, ends) in enumerate(items):
                            for lo2, hi2, ends2 in items[i + 1:]:
                                if lo2 >= hi - 0.5:
                                    break
                                if ends != ends2:
                                    bad.append((coord, lo, hi, lo2, hi2))
                    self.assertEqual(bad, [])

    def test_parallel_lines_keep_distance(self):
        """Параллельные участки разных рёбер не ближе 1,5 px."""
        for name, (_graph, scene) in self.scenes.items():
            for groups in self._straight(scene):
                lines = sorted((c, lo, hi, ends) for c, items in groups.items()
                               for lo, hi, ends in items if hi - lo > 3)
                with self.subTest(scheme=name):
                    close = 0
                    for i, (c, lo, hi, ends) in enumerate(lines):
                        for c2, lo2, hi2, ends2 in lines[i + 1:]:
                            if c2 - c >= 1.5:
                                break
                            if ends != ends2 and min(hi, hi2) - max(lo, lo2) > 4:
                                close += 1
                    self.assertEqual(close, 0)

    def test_lines_do_not_cross_foreign_circles(self):
        from utils.graph_layout import V_RAD
        for name, (_graph, scene) in self.scenes.items():
            with self.subTest(scheme=name):
                # Сетка для быстрого поиска вершин рядом с отрезком
                cell = 300
                grid = defaultdict(list)
                for vid, (x, y) in scene.pos.items():
                    grid[(int(x // cell), int(y // cell))].append((vid, x, y))
                bad = []
                for a, b, d, _cross in scene.paths:
                    for (x1, y1), (x2, y2) in _segments(d):
                        cells = {(int(min(x1, x2) // cell) + i, int(min(y1, y2) // cell) + j)
                                 for i in range(-1, int(abs(x2 - x1) // cell) + 2)
                                 for j in range(-1, int(abs(y2 - y1) // cell) + 2)}
                        for key in cells:
                            for vid, cx, cy in grid.get(key, []):
                                if vid in (a, b):
                                    continue
                                dx, dy = x2 - x1, y2 - y1
                                length = dx * dx + dy * dy
                                t = 0 if not length else max(0.0, min(1.0, (
                                    (cx - x1) * dx + (cy - y1) * dy) / length))
                                px, py = x1 + t * dx, y1 + t * dy
                                if (px - cx) ** 2 + (py - cy) ** 2 < (V_RAD - 1) ** 2:
                                    bad.append((vid, a, b))
                self.assertEqual(bad, [])

    def test_cross_links_stay_out_of_foreign_blocks(self):
        """Связь между узлами идёт по улицам, а не через чужие блоки."""
        for name, (graph, scene) in self.scenes.items():
            with self.subTest(scheme=name):
                rects = {b["id"]: (b["x"], b["y"], b["x"] + b["w"], b["y"] + b["h"])
                         for b in scene.blocks}
                bad = []
                for a, b, d, cross in scene.paths:
                    if not cross:
                        continue
                    own = {graph.vertices[a].node_id, graph.vertices[b].node_id}
                    for (x1, y1), (x2, y2) in _segments(d):
                        for nid, (rx0, ry0, rx1, ry1) in rects.items():
                            if nid in own:
                                continue
                            if (min(x1, x2) < rx1 - 1 and max(x1, x2) > rx0 + 1 and
                                    min(y1, y2) < ry1 - 1 and max(y1, y2) > ry0 + 1):
                                bad.append((nid, a, b))
                self.assertEqual(bad, [])

    def test_vertices_inside_their_blocks(self):
        for name, (graph, scene) in self.scenes.items():
            with self.subTest(scheme=name):
                rects = {b["id"]: b for b in scene.blocks}
                for vid, (x, y) in scene.pos.items():
                    block = rects[graph.vertices[vid].node_id]
                    self.assertTrue(block["x"] < x < block["x"] + block["w"])
                    self.assertTrue(block["y"] < y < block["y"] + block["h"])


if __name__ == "__main__":
    unittest.main()
