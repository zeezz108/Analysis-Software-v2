"""Регрессионные тесты окон схем и вектора ККА (область gview).

Находки отчёта о тестировании: К8, К9, Г8, Г12, Г13, Г15, И6, И7, С13 и
названия этапов ККА. Проверки, которым нужен браузер (щелчки по странице,
сверка Python/JavaScript), — в test_graph_view_browser.py.

Запуск: python -m unittest tests.test_graph_view -v
"""
import json
import os
import re
import types
import unittest
from unittest import mock

from helpers import ROOT, build_test_board, load_board

SCHEME_JSON = os.path.join(ROOT, "schemes", "схема тест.json")


# ===================================================================
# Заглушки уязвимостей: (узел, компонент) -> CWE
# ===================================================================

def stub_cves(cwe, n, score=7.5):
    return [{"cve_id": f"CVE-2099-{n:04d}", "cvss_v3": score, "cvss_v2": None,
             "cvss_v4": None, "cwe_id": cwe, "description": "stub",
             "published": ""}]


STUB = {
    ("Маршрутизатор", "IPv4"): ("CWE-200", 7.5),
    ("АРМ-Офис", "Приложение: Google Chrome"): ("CWE-787", 8.8),
    ("АРМ-Разработчик", "Приложение: Docker Desktop"): ("CWE-94", 8.8),
    ("Сервер", "Приложение: PostgreSQL"): ("CWE-284", 9.8),
}


def stub_assessments(graph, stub=None):
    """Оценки V по заглушкам — без базы CVE."""
    from models.fstec_criticality import assess_component
    from models.kka import cwe_numbers
    stub = STUB if stub is None else stub
    assessments, cwe_map = {}, {}
    for n, (vid, vertex) in enumerate(sorted(graph.vertices.items()), start=1):
        key = (vertex.node_name, vertex.name.split("||")[0])
        if key in stub:
            cwe, score = stub[key]
            cves = stub_cves(cwe, n, score)
            assessments[vid] = assess_component(vertex.node_type, cves, False)
            cwe_map[vid] = cwe_numbers(cves)
    return assessments, cwe_map


def stub_topology(board, stub=None):
    """Разложение с подставленными уязвимостями — как после поиска."""
    from models.osi_decomposition import TopologyDecomposition
    stub = STUB if stub is None else stub
    topology = TopologyDecomposition(board)
    n = 0
    for node_id, decomposition in topology.decompositions.items():
        node = next(x for x in board.nodes if x.id == node_id)
        for component in decomposition.get_all_components():
            key = (node.name, component.name.split("||")[0])
            if key in stub:
                n += 1
                cwe, score = stub[key]
                component.cve_list = stub_cves(cwe, n, score)
                component.has_vulnerability = True
    return topology


def node_named(board, name):
    return next(n for n in board.nodes if n.name == name)


def dead_end_name(graph, node_name,
                  prefer=("ARP", "ICMP", "IP-адрес", "MAC-адрес", "ARP-таблица",
                          "NTFS")):
    """Имя тупикового компонента узла — без исходящих рёбер.

    Какие именно компоненты тупиковые, решает модель графа; тест берёт
    первый подходящий из списка, а не полагается на конкретное имя.
    """
    for name in prefer:
        for vid, vertex in graph.vertices.items():
            if (vertex.node_name == node_name and vertex.name == name
                    and not vertex.is_entry_point and not graph.adjacency.get(vid)):
                return name
    raise AssertionError(f"у узла {node_name} нет тупиковых компонентов")


def wan_entry(graph):
    return next(v for v in graph.entry_points
                if "WAN" in graph.vertices[v].name)


def kka_inputs(graph, assessments, cwe_map):
    return dict(
        cwe_of=lambda v: cwe_map.get(v, set()),
        criticality_of=lambda v: getattr(assessments.get(v), "V", 0.0) or 0.0,
        node_of=lambda v: graph.vertices[v].node_id)


# ===================================================================
# К8: тупиковая цель не обрывает вектор ККА
# ===================================================================

class DeadEndTargetTest(unittest.TestCase):
    """Синтетический граф: ЦО первого этапа — тупик без исходящих рёбер."""

    def setUp(self):
        # ω(N0) → c1(N1) → arp(N1, тупик, CWE-200);  c1 ↔ c2(N2) ↔ c3(N3) ↔ c4(N4)
        self.adj = {"w": ["c1"], "c1": ["w", "arp", "c2"], "arp": [],
                    "c2": ["c1", "c3"], "c3": ["c2", "c4"], "c4": ["c3"]}
        self.node = {"w": "N0", "c1": "N1", "arp": "N1", "c2": "N2",
                     "c3": "N3", "c4": "N4"}
        self.cwe = {"arp": {200}, "c2": {787}, "c3": {94}, "c4": {284}}
        self.ass = {v: types.SimpleNamespace(V=0.5, cve_id="CVE-" + v)
                    for v in self.cwe}

    def build(self, **extra):
        from models.kka import build_kka_vector
        return build_kka_vector(
            self.adj, "w", self.ass, cwe_of=lambda v: self.cwe.get(v, set()),
            criticality_of=lambda v: 0.5, node_of=lambda v: self.node[v],
            **extra)

    def test_vector_continues_after_dead_end(self):
        vector = self.build()
        self.assertEqual([s.target_id for s in vector], ["arp", "c2", "c3", "c4"])
        self.assertTrue(all(s.reachable for s in vector))
        # Следующий этап стартует с несущей вершины узла цели, а не с тупика
        self.assertEqual(vector[0].foothold_id, "c1")
        self.assertEqual(vector[1].source_id, "c1")
        self.assertEqual(vector[1].route, ["c1", "c2"])

    def test_no_targets_note_only_when_really_none(self):
        from models.kka import NOTE_NO_TARGETS
        del self.cwe["c3"]
        vector = self.build()
        self.assertFalse(vector[2].reachable)
        self.assertEqual(vector[2].note, NOTE_NO_TARGETS)
        # Остальные этапы реализуются — пояснение не «прилипает» к ним
        self.assertTrue(vector[3].reachable)
        self.assertEqual(vector[3].target_id, "c4")

    def test_unreachable_target_gets_truthful_note(self):
        from models.kka import NOTE_NO_PATH, NOTE_NO_TARGETS
        self.adj["c2"] = ["c1"]          # от c2 к c3 пути больше нет
        self.adj["c3"] = ["c4"]
        vector = self.build()
        self.assertFalse(vector[2].reachable)
        self.assertNotEqual(vector[2].note, NOTE_NO_TARGETS)
        self.assertEqual(vector[2].note, NOTE_NO_PATH)

    def test_dead_end_on_real_topology(self):
        """Тестовая схема: цель α1 — тупиковый компонент маршрутизатора
        (ARP/ICMP/IP-адрес), этапы α2–α4 всё равно реализуются."""
        from models.kka import build_kka_vector
        from models.topology_graph import build_topology_graph
        board = build_test_board()
        node_named(board, "Маршрутизатор").firewall_enabled = False
        graph = build_topology_graph(board)
        name = dead_end_name(graph, "Маршрутизатор")
        stub = dict(STUB)
        del stub[("Маршрутизатор", "IPv4")]
        stub[("Маршрутизатор", name)] = ("CWE-200", 9.8)
        assessments, cwe_map = stub_assessments(graph, stub)
        arp = next(v for v, x in graph.vertices.items()
                   if x.node_name == "Маршрутизатор" and x.name == name)
        self.assertFalse(graph.adjacency.get(arp), "цель должна быть тупиком")

        vector = build_kka_vector(graph.adjacency, wan_entry(graph), assessments,
                                  **kka_inputs(graph, assessments, cwe_map))
        self.assertEqual(vector[0].target_id, arp)
        self.assertTrue(all(s.reachable for s in vector),
                        [s.note for s in vector])
        self.assertNotEqual(vector[1].source_id, arp)
        self.assertEqual(graph.vertices[vector[1].source_id].node_name,
                         "Маршрутизатор")


# ===================================================================
# С13: межсетевой экран режет маршруты УБИ
# ===================================================================

class FirewallCutsRoutesTest(unittest.TestCase):

    def test_kka_vector_respects_passable(self):
        from models.kka import NOTE_NO_TARGETS, build_kka_vector
        adj = {"w": ["r"], "r": ["w", "a"], "a": ["r"]}
        node = {"w": "R", "r": "R", "a": "A"}
        ass = {"a": types.SimpleNamespace(V=1.0, cve_id="CVE-a")}
        common = dict(cwe_of=lambda v: {200} if v == "a" else set(),
                      criticality_of=lambda v: 1.0, node_of=lambda v: node[v])

        free = build_kka_vector(adj, "w", ass, **common)
        self.assertEqual(free[0].target_id, "a")

        blocked = build_kka_vector(
            adj, "w", ass, **common, entry_origin="INET",
            passable_from=lambda origin: ((lambda v: node[v] != "A")
                                          if origin == "INET" else None),
            describe_block=lambda origin, nodes: f"экран: {origin}->{nodes}")
        self.assertFalse(blocked[0].reachable)
        self.assertEqual(blocked[0].blocked_nodes, ["A"])
        self.assertEqual(blocked[0].note, "экран: INET->['A']")
        self.assertNotEqual(blocked[0].note, NOTE_NO_TARGETS)

    def test_wave_from_wan_stops_at_firewall(self):
        """Тестовая схема: Интернет → АРМ запрещено экраном маршрутизатора."""
        from views.osi_canvas_view import compute_scheme_overlay
        board = build_test_board()
        reached = {node for node, _ident in compute_scheme_overlay(board)["markers"]}
        router = node_named(board, "Маршрутизатор").id
        arm = node_named(board, "АРМ-Офис").id
        self.assertIn(router, reached)
        self.assertNotIn(arm, reached)

        node_named(board, "Маршрутизатор").firewall_enabled = False
        reached = {node for node, _ident in compute_scheme_overlay(board)["markers"]}
        self.assertIn(arm, reached)

    def test_stage_note_names_firewall(self):
        from models.kka import (build_kka_vector, entry_origins,
                                firewall_describer, firewall_passable)
        from models.topology_graph import build_topology_graph
        board = build_test_board()
        graph = build_topology_graph(board)
        # Цель первого этапа есть только на АРМ, а он закрыт от Интернета
        stub = {("АРМ-Офис", "ARP"): ("CWE-200", 7.5)}
        assessments, cwe_map = stub_assessments(graph, stub)
        entry = wan_entry(graph)
        internet = node_named(board, "Интернет").id
        self.assertEqual(entry_origins(graph, board)[entry], internet)

        vector = build_kka_vector(
            graph.adjacency, entry, assessments,
            **kka_inputs(graph, assessments, cwe_map),
            stages=None, passable_from=firewall_passable(graph, board),
            entry_origin=internet, describe_block=firewall_describer(board))
        self.assertFalse(vector[0].reachable)
        self.assertIn("межсетевым экраном", vector[0].note)
        self.assertIn("АРМ-Офис", vector[0].note)

        node_named(board, "Маршрутизатор").firewall_enabled = False
        vector = build_kka_vector(
            graph.adjacency, entry, assessments,
            **kka_inputs(graph, assessments, cwe_map),
            passable_from=firewall_passable(graph, board),
            entry_origin=internet, describe_block=firewall_describer(board))
        self.assertTrue(vector[0].reachable)


# ===================================================================
# Названия этапов — из config/kka_stages.py
# ===================================================================

class StageNamesTest(unittest.TestCase):

    def test_profiles_use_poster_names(self):
        from config.kka_stages import stage_attack, stage_name, stage_result
        from models.kka import STAGE_PROFILES
        for profile in STAGE_PROFILES:
            self.assertEqual(profile.name, stage_name(profile.number))
            self.assertEqual(profile.attack_type, stage_attack(profile.number))
            self.assertEqual(profile.expected_result,
                             stage_result(profile.number))
        # CWE-профили, цепочки CAPEC и цвета не менялись
        self.assertEqual(STAGE_PROFILES[0].capec_chain, "CAPEC-118 → 169 → 292 → 285")
        self.assertEqual(STAGE_PROFILES[3].color, "#DC2626")
        self.assertIn(787, STAGE_PROFILES[1].cwe_profile)

    def test_pages_use_poster_names(self):
        from config.kka_stages import stage_name
        from models.topology_graph import build_topology_graph
        from utils.kka_html import build_kka_html
        board = build_test_board()
        graph = build_topology_graph(board)
        page = build_kka_html(graph, board, {}, {})
        for n in range(1, 5):
            self.assertIn(json.dumps(stage_name(n), ensure_ascii=False), page)
        self.assertNotIn("Внедрение и легализация", page)


# ===================================================================
# К9 / Г15 / И7: единый поиск уязвимостей, единый P, кеш
# ===================================================================

class _Recorder:
    """Подмена lookup_component_vulns: запоминает вызовы, отдаёт CVE."""

    def __init__(self):
        self.calls = []

    def __call__(self, name, component_type, level_code, node=None, *,
                 cve_db=None, bdu_db=None, limit=10):
        from database.vuln_lookup import VulnLookupResult
        self.calls.append((name, component_type, level_code,
                           getattr(node, "id", None)))
        if "IPv4" in name or "Chrome" in name or "Intel" in name:
            return VulnLookupResult(cves=stub_cves("CWE-787", len(self.calls)),
                                    bdu_records={})
        return VulnLookupResult()


class UnifiedLookupTest(unittest.TestCase):

    def search(self, board):
        from models.kka import VulnSearch
        return VulnSearch(board, cve_db=object(),
                          bdu_db=types.SimpleNamespace(available=False))

    def test_kka_view_uses_contract_and_cache(self):
        from models.topology_graph import build_topology_graph
        from views.kka_view import assess_topology
        board = build_test_board()
        graph = build_topology_graph(board)
        router = node_named(board, "Маршрутизатор")
        recorder = _Recorder()
        facing_calls = []

        def facing(node, board_arg=None, matrix=None):
            facing_calls.append((node.id, board_arg))
            return node.id == router.id

        search = self.search(board)
        with mock.patch("database.vuln_lookup.lookup_component_vulns", recorder), \
                mock.patch("database.vuln_lookup.is_internet_facing", facing):
            assessments, cwe_map = assess_topology(graph, board, search)

        self.assertTrue(recorder.calls, "поиск должен идти через vuln_lookup")
        # Каждый компонент ищется один раз; точки входа не ищутся
        self.assertEqual(len(recorder.calls), len(set(recorder.calls)))
        self.assertEqual(search.lookups, len(recorder.calls))
        searched = {(c[0], c[3]) for c in recorder.calls}
        for vid in graph.entry_points:
            vertex = graph.vertices[vid]
            self.assertNotIn((vertex.name, vertex.node_id), searched)
        # P — только is_internet_facing(node, board), по разу на узел
        self.assertTrue(all(b is board for _n, b in facing_calls))
        self.assertEqual(len(facing_calls), len({n for n, _b in facing_calls}))
        for vid, assessment in assessments.items():
            self.assertEqual(assessment.is_internet_facing,
                             graph.vertices[vid].node_id == router.id)
        self.assertTrue(any(787 in c for c in cwe_map.values()))

    def test_cache_hits_repeated_component(self):
        board = build_test_board()
        node = node_named(board, "АРМ-Офис")
        search = self.search(board)
        recorder = _Recorder()
        with mock.patch("database.vuln_lookup.lookup_component_vulns", recorder):
            for _ in range(3):
                search.lookup("TCP", "protocol", "t", node)
            search.lookup("Порт ETH1 (RJ-45)", "interface", "f", node)
        self.assertEqual(len(recorder.calls), 1)

    def test_threat_graph_view_uses_contract(self):
        from models.threat_graph import ThreatGraphBuilder
        from views.threat_graph_view import assess_node_graph
        board = build_test_board()
        node = node_named(board, "АРМ-Офис")
        graph = ThreatGraphBuilder(node).build()
        recorder = _Recorder()
        facing_calls = []

        def facing(node_arg, board_arg=None, matrix=None):
            facing_calls.append((node_arg.id, board_arg))
            return True

        search = self.search(board)
        with mock.patch("database.vuln_lookup.lookup_component_vulns", recorder), \
                mock.patch("database.vuln_lookup.is_internet_facing", facing):
            assessments = assess_node_graph(graph, node, search)

        self.assertTrue(recorder.calls)
        self.assertTrue(all(c[3] == node.id for c in recorder.calls))
        self.assertEqual(facing_calls, [(node.id, board)])
        self.assertTrue(assessments)
        self.assertTrue(all(a.is_internet_facing for a in assessments.values()))
        # Точка входа (порт) не ищется
        types_searched = {c[1] for c in recorder.calls}
        self.assertNotIn("interface", types_searched)

    def test_osi_overlay_uses_is_internet_facing_and_bdu(self):
        from views import osi_canvas_view
        board = build_test_board()
        topology = stub_topology(board)
        router = node_named(board, "Маршрутизатор")
        # Записи БДУ кладёт в компонент разложение (единый поиск)
        for component in topology.get_node_decomposition(router.id).get_all_components():
            if component.cve_list:
                component.bdu_records = {component.cve_list[0]["cve_id"]: {
                    "bdu_id": "BDU:2099-00001", "exploit_status": "Существует"}}
        seen = []

        def fake_assess(node_type, cves, internet_facing, vulnerable_percent=None,
                        bdu_records=None):
            seen.append((internet_facing, dict(bdu_records or {})))
            return types.SimpleNamespace(V=1.0, cve_id=cves[0]["cve_id"])

        with mock.patch("database.vuln_lookup.is_internet_facing",
                        lambda node, b=None, m=None: False), \
                mock.patch("models.fstec_criticality.assess_component", fake_assess):
            ctx = osi_canvas_view._OverlayContext(board, topology)
        self.assertTrue(seen)
        self.assertTrue(all(facing is False for facing, _r in seen))
        self.assertTrue(any(records for _f, records in seen))
        self.assertEqual(len(ctx.assessments), len(seen))

    def test_no_private_lookups_left(self):
        """В окнах не осталось своего разбора CPE и своего правила P."""
        for name in ("kka_view.py", "threat_graph_view.py", "osi_canvas_view.py"):
            with open(os.path.join(ROOT, "views", name), encoding="utf-8") as fh:
                text = fh.read()
            self.assertNotIn("get_cves_for_component", text, name)
            self.assertNotIn("extract_cpe_components", text, name)
            self.assertNotIn('("Router", "Internet")', text, name)


# ===================================================================
# Г8: точка входа по умолчанию и выбор на странице ЭМВОС
# ===================================================================

class DefaultEntryTest(unittest.TestCase):

    def check(self, board):
        from models.topology_graph import build_topology_graph
        from views.osi_canvas_view import (compute_scheme_overlay,
                                           compute_scheme_overlays)
        graph = build_topology_graph(board)
        wan = wan_entry(graph)
        self.assertEqual(compute_scheme_overlay(board)["entry"], wan)
        overlays = compute_scheme_overlays(board)
        self.assertEqual(overlays["default"], wan)
        self.assertEqual([e["id"] for e in overlays["entries"]],
                         list(graph.entry_points))
        self.assertEqual(set(overlays["overlays"]), set(graph.entry_points))

    def test_scheme_json_defaults_to_wan(self):
        board = load_board(SCHEME_JSON)
        # Первый узел схемы — внутренний АРМ: раньше маршруты шли от него
        self.assertEqual(board.nodes[0].type, "ARM")
        self.check(board)

    def test_test_board_defaults_to_wan(self):
        self.check(build_test_board())

    def test_page_offers_entry_choice(self):
        from utils.osi_html import build_osi_html
        from views.osi_canvas_view import compute_scheme_overlays
        board = load_board(SCHEME_JSON)
        topology = stub_topology(board)
        overlays = compute_scheme_overlays(board, topology)
        page = build_osi_html(topology, board, overlays)
        self.assertIn('<select id="entry">', page)
        data = json.loads(re.search(r"const OV = (\{.*?\});\n", page).group(1)
                          .replace("<\\/", "</"))
        self.assertEqual(len(data["entries"]), len(overlays["entries"]))
        self.assertEqual(data["default"], overlays["default"])
        self.assertIn("ETH1-WAN", dict(data["entries"])[data["default"]])

    def test_kka_page_defaults_to_wan(self):
        from models.topology_graph import build_topology_graph
        from utils.kka_html import build_kka_html
        board = load_board(SCHEME_JSON)
        graph = build_topology_graph(board)
        page = build_kka_html(graph, board, {}, {})
        self.assertIn(json.dumps({"def": wan_entry(graph)}, ensure_ascii=False,
                                 separators=(",", ":"))[1:-1], page)


# ===================================================================
# Г12: шаги — число переходов (рёбер), везде одинаково
# ===================================================================

class StepsTest(unittest.TestCase):

    def test_osi_steps_are_edges(self):
        from models.topology_graph import build_topology_graph
        from models.wave import propagate
        from views.osi_canvas_view import compute_scheme_overlay
        board = build_test_board()
        node_named(board, "Маршрутизатор").firewall_enabled = False
        graph = build_topology_graph(board)
        overlay = compute_scheme_overlay(board)
        field = propagate(graph.adjacency, [overlay["entry"]])
        entry = graph.vertices[overlay["entry"]]
        # На точке входа — ω, не χ: первый шаг — следующий компонент
        self.assertNotIn((entry.node_id, entry.identifier), overlay["markers"])
        self.assertTrue(overlay["routes"])
        for route in overlay["routes"]:
            steps = int(route["text"].split()[0])
            marks = [int(m.split(".")[1]) for ms in overlay["markers"].values()
                     for m in ms if m.split(".")[0] == route["name"]]
            self.assertEqual(max(marks), steps)
            self.assertEqual(sorted(marks), list(range(1, steps + 1)))
        # Число шагов последнего маршрута = номер фронта его цели
        deepest = max(field.distance.values())
        self.assertEqual(int(overlay["routes"][-1]["text"].split()[0]), deepest)

    def test_steps_word(self):
        from models.kka import steps_word
        self.assertEqual(steps_word(1), "1 шаг")
        self.assertEqual(steps_word(3), "3 шага")
        self.assertEqual(steps_word(12), "12 шагов")
        self.assertEqual(steps_word(21), "21 шаг")

    def test_pages_count_edges(self):
        """Страницы считают шаги как length − 1."""
        from models.topology_graph import build_topology_graph
        from utils.graph_html import build_graph_html
        from utils.kka_html import build_kka_html
        board = build_test_board()
        graph = build_topology_graph(board)
        kka = build_kka_html(graph, board, {}, {})
        self.assertIn("stepsWord(stage.route.length-1)", kka)
        self.assertNotIn("stage.route.length+' шагов", kka)
        page = build_graph_html(graph, board)
        self.assertIn("stepsWord(r.path.length-1)", page)
        self.assertNotIn("r.path.length+' шагов", page)


# ===================================================================
# Г13: имя с </script> не ломает страницы
# ===================================================================

EVIL = 'АРМ "x" </script><script>window.__pwned=1</script><!--'


def evil_board():
    board = build_test_board()
    arm = node_named(board, "АРМ-Офис")
    arm.name = EVIL
    arm.properties["software"].append(
        "Приложение: Evil </script><script>window.__pwned2=1</script>")
    return board


def build_all_pages(board):
    """Все четыре страницы для схемы — без базы, с заглушками оценок."""
    from models.threat_graph import ThreatGraphBuilder
    from models.topology_graph import build_topology_graph
    from utils.graph_html import build_graph_html
    from utils.kka_html import build_kka_html
    from utils.node_graph_html import build_node_graph_html
    from utils.osi_html import build_osi_html
    from views.osi_canvas_view import compute_scheme_overlays

    graph = build_topology_graph(board)
    assessments, cwe_map = stub_assessments(graph)
    topology = stub_topology(board)
    node = next(n for n in board.nodes if n.type == "ARM")
    return {
        "kka": build_kka_html(graph, board, assessments, cwe_map),
        "graph": build_graph_html(graph, board),
        "node": build_node_graph_html(ThreatGraphBuilder(node).build(), {}),
        "osi": build_osi_html(topology, board,
                              compute_scheme_overlays(board, topology)),
    }


class ScriptEscapeTest(unittest.TestCase):

    def test_script_json_escapes(self):
        from utils.kka_html import script_json
        text = script_json({"a": "</script><!-- x"})
        self.assertNotIn("</", text)
        self.assertNotIn("<!--", text)
        self.assertEqual(json.loads(text.replace("<\\/", "</")
                                    .replace("<\\!--", "<!--")),
                         {"a": "</script><!-- x"})

    def test_pages_keep_single_script_block(self):
        for name, page in build_all_pages(evil_board()).items():
            with self.subTest(page=name):
                # Блок скрипта один и закрывается только в конце страницы:
                # «</script>» из имени узла его не закрывает
                self.assertEqual(page.count("</script>"), 1, name)
                start = page.index("<script>\nconst ")
                self.assertNotIn("<script", page[:start], name)
                script = page[start:page.index("</script>")]
                self.assertNotIn("<!--", script, name)
                self.assertTrue(page.rstrip().endswith("</body></html>"), name)


# ===================================================================
# И6: подписи не шире колонки; уровни с любым кодом не теряются
# ===================================================================

class LabelsAndLevelsTest(unittest.TestCase):

    def test_wrap_label(self):
        from utils.graph_html import LABEL_CHARS, wrap_label
        for text in ("Модели разграничения доступа",
                     "Подсистема управления файлами",
                     "Подсистема управления процессами",
                     "Очень-длинное-имя-без-пробелов-которое-не-влезет-никак"):
            lines = wrap_label(text)
            self.assertLessEqual(len(lines), 2)
            self.assertTrue(all(len(line) <= LABEL_CHARS for line in lines), lines)
        self.assertEqual(wrap_label("TCP"), ["TCP"])

    def test_graph_page_has_full_names_and_wrapped_labels(self):
        from models.topology_graph import build_topology_graph
        from utils.graph_html import build_graph_html
        board = build_test_board()
        page = build_graph_html(build_topology_graph(board), board)
        self.assertIn('data-name="Подсистема управления процессами"', page)
        self.assertNotIn(">Подсистема управления процесс…<", page)
        self.assertIn("function fitLabels()", page)

    def test_unknown_level_codes_are_drawn(self):
        """Вершина с незнакомым кодом уровня (и с кириллической «а») не
        пропадает со страниц."""
        from models.topology_graph import build_topology_graph
        from utils.graph_html import build_graph_html
        from utils.kka_html import build_kka_html
        board = build_test_board()
        graph = build_topology_graph(board)
        some = list(graph.vertices.values())
        some[10].level_code = "ж"
        some[11].level_code = "а"
        page = build_graph_html(graph, board)
        self.assertEqual(page.count('<g class="v" '), len(graph.vertices))
        page = build_kka_html(graph, board, {}, {})
        self.assertIn('"lt":"Аппаратный"', page)

    def test_osi_page_shows_every_component(self):
        """Схема ЭМВОС: ячеек столько же, сколько компонентов (ОС — в
        заголовке «Ядро ОС»), включая компоненты незнакомого уровня."""
        from models.osi_decomposition import OSIComponent, OSILevel
        from utils.osi_html import build_osi_html
        board = build_test_board()
        topology = stub_topology(board)
        router = node_named(board, "Маршрутизатор")
        decomposition = topology.get_node_decomposition(router.id)
        new_level = type("NewLevel", (), {"name": "NEW_LEVEL"})()
        extra = OSIComponent(name="Новый компонент", level=OSILevel.KERNEL,
                             component_type="software", identifier="x1")
        levels, by_level = (decomposition.get_nonempty_levels,
                            decomposition.get_components_by_level)
        decomposition.get_nonempty_levels = lambda: levels() + [new_level]
        decomposition.get_components_by_level = (
            lambda level: [extra] if level is new_level else by_level(level))

        page = build_osi_html(topology, board, None)
        expected = 0
        for node in board.nodes:
            dec = topology.get_node_decomposition(node.id)
            if node.type == "Internet" or dec is None:
                continue
            expected += sum(1 for c in dec.get_all_components()
                            if not (c.level is OSILevel.KERNEL
                                    and c.name.startswith("ОС:")))
        cells = re.findall(r'<div class="cell(?: [^"]*)?" data-id=', page)
        self.assertEqual(len(cells), expected + 1)
        self.assertIn(">Новый компонент<", page)

    def test_node_graph_unknown_level(self):
        from models.threat_graph import GraphLevel, GraphVertex, ThreatGraph
        from utils.node_graph_html import build_node_graph_html
        graph = ThreatGraph(node_name="Узел", node_type="ARM")
        # Уровень, которого нет в раскладке страницы (модель могла добавить
        # новый), встаёт отдельной строкой, а не на место точек входа
        graph.vertices = [
            GraphVertex(id="x1", label="Модели разграничения доступа", level=99),
            GraphVertex(id="t1", label="TCP", level=GraphLevel.TRANSPORT)]
        page = build_node_graph_html(graph, {})
        self.assertEqual(page.count('<g class="v" '), 2)
        place = dict(re.findall(r'data-id="(\w+)"[^>]*transform="translate\((\d+,\d+)\)"',
                                page))
        unknown_y = int(place["x1"].split(",")[1])
        tcp_y = int(place["t1"].split(",")[1])
        self.assertGreater(unknown_y, tcp_y)


if __name__ == "__main__":
    unittest.main()
