"""Проверки страниц схем в настоящем браузере (Chromium через Playwright).

Что проверяется (находки отчёта о тестировании):
    Г9   щелчок по этапу ККА рисует и перечисляет маршрут этапа
    Г12  шаги на страницах — число переходов
    Г13  имя узла с </script> не ломает страницы и не выполняется
    И6   подписи общего графа не налезают друг на друга
    С13  волна от WAN не доходит до АРМ, закрытого экраном, и доходит без него
    К8   сверка вектора ККА Python ↔ JavaScript на четырёх сценариях,
         в том числе с тупиковой целью первого этапа
    Все четыре страницы для тестовой схемы и «схема тест.json» открываются
    без ошибок консоли, число вершин и рёбер на странице совпадает с моделью.

Браузер запускается отдельным интерпретатором, в котором установлен
playwright (переменная GVIEW_BROWSER_PYTHON или python3 из PATH). Если его
нет, тесты пропускаются — на рабочей машине автора они не обязательны.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from helpers import build_test_board, load_board
from test_graph_view import (SCHEME_JSON, STUB, build_all_pages, dead_end_name,
                             evil_board, node_named, stub_assessments,
                             stub_topology)

_RUNNER = r'''
import json, sys
from playwright.sync_api import sync_playwright
jobs = json.load(open(sys.argv[1], encoding="utf-8"))
out = []
with sync_playwright() as pw:
    browser = pw.chromium.launch()
    for job in jobs:
        page = browser.new_page(viewport={"width": 1600, "height": 1000})
        errors = []
        page.on("console", lambda m, e=errors: e.append(m.type + ": " + m.text)
                if m.type in ("error", "warning") else None)
        page.on("pageerror", lambda x, e=errors: e.append("pageerror: " + str(x)))
        page.goto("file://" + job["path"])
        page.wait_for_timeout(300)
        value = page.evaluate(job["expr"])
        out.append({"errors": errors, "value": value})
        page.close()
    browser.close()
json.dump(out, open(sys.argv[2], "w", encoding="utf-8"), ensure_ascii=False)
'''


def _browser_python():
    """Интерпретатор с playwright или None."""
    candidates = [os.environ.get("GVIEW_BROWSER_PYTHON"), sys.executable,
                  shutil.which("python3"), shutil.which("python3.13"),
                  shutil.which("python")]
    for exe in candidates:
        if not exe:
            continue
        try:
            done = subprocess.run([exe, "-c", "import playwright.sync_api"],
                                  capture_output=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            continue
        if done.returncode == 0:
            return exe
    return None


PYTHON = _browser_python()
ENV = dict(os.environ)
if "PLAYWRIGHT_BROWSERS_PATH" not in ENV and os.path.isdir("/opt/pw-browsers"):
    ENV["PLAYWRIGHT_BROWSERS_PATH"] = "/opt/pw-browsers"


@unittest.skipIf(PYTHON is None, "нет Python с playwright — браузерные проверки пропущены")
class BrowserTestCase(unittest.TestCase):
    """Пишет страницы во временную папку и выполняет в них выражения."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="gview_")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def write(self, name, html):
        path = os.path.join(self.tmp, name + ".html")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(html)
        return path

    def run_js(self, jobs):
        """jobs: [(путь, выражение)] → [{"errors": [...], "value": ...}]."""
        job_file = os.path.join(self.tmp, "jobs.json")
        out_file = os.path.join(self.tmp, "out.json")
        runner = os.path.join(self.tmp, "runner.py")
        with open(runner, "w", encoding="utf-8") as fh:
            fh.write(_RUNNER)
        with open(job_file, "w", encoding="utf-8") as fh:
            json.dump([{"path": p, "expr": e} for p, e in jobs], fh,
                      ensure_ascii=False)
        done = subprocess.run([PYTHON, runner, job_file, out_file], env=ENV,
                              capture_output=True, text=True, timeout=300)
        self.assertEqual(done.returncode, 0, done.stderr[-2000:])
        with open(out_file, encoding="utf-8") as fh:
            return json.load(fh)


# ===================================================================
# Выражения, выполняемые на страницах
# ===================================================================

# Щелчок по каждому этапу ККА: какой маршрут нарисован и перечислен
JS_STAGE_CLICKS = r'''(() => {
  document.getElementById('tab-s').click();
  const cards = [...document.querySelectorAll('#pane-s .stage')];
  return vector.map((st, k) => {
    cards[k].click();
    const items = [...document.querySelectorAll('#route li')];
    return {reachable: st.reachable, stage_route: st.route || [],
            shown: route.slice(),
            listed: items.length,
            drawn: document.querySelectorAll('#link path').length,
            card: cards[k].innerText,
            source: st.source};
  });
})()'''

# Вектор ККА в браузере для каждой точки входа
JS_ALL_VECTORS = r'''(() => {
  const out = {};
  for (const e of D.ent) {
    out[e[0]] = buildKKA(e[0]).map(st => ({
      reachable: st.reachable, target: st.target || '', route: st.route || [],
      source: st.source, foothold: st.foothold || '', note: st.note || '',
      blocked: st.blockedNodes || []}));
  }
  return out;
})()'''

# Узлы, до которых дошла волна от точки входа по умолчанию
JS_KKA_REACHED = r'''(() => ({
  entry: D.v[entryId].n,
  nodes: [...new Set(Object.keys(entryField.dist).map(v => D.v[v].nd))],
  fw: document.getElementById('fwbar').hidden ? '' :
      document.getElementById('fwbar').innerText}))()'''

JS_GRAPH_WAN = r'''(() => {
  const wan = G.ent.find(e => e[1].includes('WAN'))[0];
  entrySel.value = wan; entrySel.onchange();
  const nodes = [...new Set(Object.keys(field.dist).map(v => vertOf[v].dataset.nid))];
  const routes = [...document.querySelectorAll('#routelist li.pick')].map(l => l.innerText);
  const lens = autoRoutes().map(r => r.path.length - 1);
  return {nodes: nodes, routes: routes, lens: lens,
          fw: document.getElementById('fwbar').hidden ? '' :
              document.getElementById('fwbar').innerText};
})()'''

JS_GRAPH_UNREACHABLE = r'''(() => {
  const wan = G.ent.find(e => e[1].includes('WAN'))[0];
  entrySel.value = wan; entrySel.onchange();
  const target = verts.find(v => !(v.dataset.id in field.dist));
  if (!target) return null;
  target.dispatchEvent(new MouseEvent('click', {bubbles: true}));
  return {routes: document.getElementById('routelist').innerText,
          info: document.getElementById('info').innerText};
})()'''

JS_OVERLAPS = r'''(() => {
  const ts = [...document.querySelectorAll('#nodes .name, #nodes .ident, .lvl')];
  const b = ts.map(t => { const r = t.getBoundingClientRect();
    return {x: r.left, y: r.top, w: r.width, h: r.height, t: t.textContent}; });
  const over = [];
  for (let i = 0; i < b.length; i++) for (let j = i + 1; j < b.length; j++) {
    const p = b[i], q = b[j];
    if (p.w && q.w && p.x < q.x + q.w - 1 && q.x < p.x + p.w - 1 &&
        p.y < q.y + q.h - 1 && q.y < p.y + p.h - 1) over.push(p.t + ' / ' + q.t);
  }
  return over;
})()'''

JS_COUNTS = r'''(() => {
  const q = s => document.querySelectorAll(s).length;
  return {graph_v: q('#nodes .v'), graph_e: q('#intra path') + q('#cross path'),
          node_edges: q('.edge'), dots: q('.dot'), cells: q('.cell'),
          pwned: [window.__pwned || 0, window.__pwned2 || 0],
          title: document.title};
})()'''

JS_OSI = r'''(() => {
  const sel = document.getElementById('entry');
  const res = {entry: sel.options[sel.selectedIndex].text,
               options: sel.options.length,
               chi: document.querySelectorAll('.cell i:not(.om)').length,
               omega: document.querySelectorAll('.cell.omega').length,
               alpha: document.querySelectorAll('.cell .alpha:not([hidden])').length,
               fw: document.getElementById('fw').hidden ? '' :
                   document.getElementById('fw').innerText};
  const other = OV.entries.find(e => !e[1].includes('WAN'));
  sel.value = other[0]; sel.onchange();
  res.other_chi = document.querySelectorAll('.cell i:not(.om)').length;
  res.other_omega = [...document.querySelectorAll('.cell.omega')].map(c => c.innerText);
  return res;
})()'''


def _model_counts(board):
    """Число вершин и пар рёбер в моделях — для сверки со страницами."""
    from models.threat_graph import ThreatGraphBuilder
    from models.topology_graph import build_topology_graph
    graph = build_topology_graph(board)
    pairs = {tuple(sorted((s, t))) for s, ts in graph.adjacency.items() for t in ts}
    node = next(n for n in board.nodes if n.type == "ARM")
    node_graph = ThreatGraphBuilder(node).build()
    return {"vertices": len(graph.vertices), "pairs": len(pairs),
            "node_edges": len(node_graph.edges)}


class PagesOpenTest(BrowserTestCase):
    """Все четыре страницы открываются без ошибок, числа = модели."""

    def check_board(self, label, board, cells_expected=None):
        pages = build_all_pages(board)
        paths = {name: self.write(f"{label}_{name}", html)
                 for name, html in pages.items()}
        results = self.run_js([(paths[n], JS_COUNTS) for n in
                               ("kka", "graph", "node", "osi")])
        model = _model_counts(board)
        for name, result in zip(("kka", "graph", "node", "osi"), results):
            with self.subTest(board=label, page=name):
                self.assertEqual(result["errors"], [])
                self.assertEqual(result["value"]["pwned"], [0, 0])
        graph = results[1]["value"]
        self.assertEqual(graph["graph_v"], model["vertices"])
        self.assertEqual(graph["graph_e"], model["pairs"])
        self.assertEqual(results[2]["value"]["node_edges"], model["node_edges"])
        self.assertGreater(results[0]["value"]["dots"], 0)
        self.assertGreater(results[3]["value"]["cells"], 0)

    def test_test_board(self):
        self.check_board("test", build_test_board())

    def test_scheme_json(self):
        self.check_board("json", load_board(SCHEME_JSON))

    def test_script_in_names_is_inert(self):
        """Г13: имя с </script> — страницы работают, вставка не выполняется."""
        self.check_board("evil", evil_board())


class KKAPageTest(BrowserTestCase):

    def page(self, name, board, stub=None):
        from models.topology_graph import build_topology_graph
        from utils.kka_html import build_kka_html
        graph = build_topology_graph(board)
        assessments, cwe_map = stub_assessments(graph, stub)
        return graph, assessments, cwe_map, self.write(
            name, build_kka_html(graph, board, assessments, cwe_map))

    def test_stage_click_draws_stage_route(self):
        """Г9 и Г12: щелчок по этапу — маршрут этапа, шаги = рёбра."""
        board = build_test_board()
        node_named(board, "Маршрутизатор").firewall_enabled = False
        _g, _a, _c, path = self.page("kka_click", board)
        result = self.run_js([(path, JS_STAGE_CLICKS)])[0]
        self.assertEqual(result["errors"], [])
        stages = result["value"]
        self.assertTrue(all(s["reachable"] for s in stages))
        for k, stage in enumerate(stages):
            with self.subTest(stage=k + 1):
                self.assertEqual(stage["shown"], stage["stage_route"])
                self.assertEqual(stage["shown"][0], stage["source"])
                # пункты маршрута + строка с числом шагов
                self.assertEqual(stage["listed"], len(stage["stage_route"]) + 1)
                self.assertEqual(stage["drawn"], 1)
                steps = len(stage["stage_route"]) - 1
                self.assertIn(f"{steps} шаг", stage["card"])
        # Этапы после первого начинаются не с точки входа
        self.assertNotEqual(stages[1]["source"], stages[0]["source"])

    def test_firewall_cuts_wave(self):
        """С13: от WAN волна не доходит до АРМ, закрытого экраном."""
        board = build_test_board()
        arm = node_named(board, "АРМ-Офис").id
        router = node_named(board, "Маршрутизатор").id
        _g, _a, _c, with_fw = self.page("kka_fw", board)
        node_named(board, "Маршрутизатор").firewall_enabled = False
        _g, _a, _c, without = self.page("kka_nofw", board)
        first, second = self.run_js([(with_fw, JS_KKA_REACHED),
                                     (without, JS_KKA_REACHED)])
        self.assertIn("WAN", first["value"]["entry"])
        self.assertIn(router, first["value"]["nodes"])
        self.assertNotIn(arm, first["value"]["nodes"])
        self.assertIn("межсетевым экраном", first["value"]["fw"])
        self.assertIn(arm, second["value"]["nodes"])
        self.assertEqual(second["value"]["fw"], "")

    def test_python_js_parity(self):
        """К8, С13: вектор ККА в браузере = вектор build_kka_vector."""
        from models.kka import (build_kka_vector, entry_origins,
                                firewall_describer, firewall_passable)

        from models.topology_graph import build_topology_graph

        fw_on = build_test_board()
        fw_off = build_test_board()
        node_named(fw_off, "Маршрутизатор").firewall_enabled = False
        dead = build_test_board()
        node_named(dead, "Маршрутизатор").firewall_enabled = False
        json_board = load_board(SCHEME_JSON)

        # Цели α1 и α2 — тупиковые компоненты (какие именно — решает модель)
        dead_graph = build_topology_graph(dead)
        dead_end = dict(STUB)
        del dead_end[("Маршрутизатор", "IPv4")]
        dead_end[("Маршрутизатор", dead_end_name(dead_graph, "Маршрутизатор"))] = (
            "CWE-200", 9.8)
        dead_end[("АРМ-Офис", dead_end_name(
            dead_graph, "АРМ-Офис", ("NTFS", "ICMP", "IP-адрес")))] = ("CWE-787", 9.8)
        json_graph = build_topology_graph(json_board)
        json_stub = {("Маршрутизатор", dead_end_name(json_graph, "Маршрутизатор")):
                     ("CWE-200", 9.8),
                     ("АРМ-Офис", "Приложение: Google Chrome"): ("CWE-787", 8.8),
                     ("АРМ1", "IPv4"): ("CWE-94", 7.5),
                     ("АРМ-Офис", "NTFS"): ("CWE-284", 7.5)}
        # Сложная схема: цели первого этапа только за экраном — пояснение
        # этапа собирает семь узлов в две группы по правилам и сокращает
        from helpers import build_complex_board
        complex_board = build_complex_board()[0]
        complex_stub = {(name, "ARP"): ("CWE-200", 7.5) for name in (
            "АРМ директора", "АРМ секретаря", "АРМ сисадмина", "АРМ бухгалтера 1",
            "АРМ кассира (Windows 7)", "Контроллер домена", "Файловый сервер")}
        scenarios = [("fw_on", fw_on, None), ("fw_off", fw_off, None),
                     ("dead_end", dead, dead_end),
                     ("json", json_board, json_stub),
                     ("complex", complex_board, complex_stub)]

        prepared = []
        for name, board, stub in scenarios:
            graph, assessments, cwe_map, path = self.page(f"parity_{name}",
                                                          board, stub)
            prepared.append((name, board, graph, assessments, cwe_map, path))
        results = self.run_js([(p[-1], JS_ALL_VECTORS) for p in prepared])

        dead_end_seen = False
        for (name, board, graph, assessments, cwe_map, _p), result in zip(
                prepared, results):
            self.assertEqual(result["errors"], [], name)
            origins = entry_origins(graph, board)
            passable = firewall_passable(graph, board)
            describe = firewall_describer(board)
            for entry in graph.entry_points:
                vector = build_kka_vector(
                    graph.adjacency, entry, assessments,
                    cwe_of=lambda v: cwe_map.get(v, set()),
                    criticality_of=lambda v: getattr(assessments.get(v), "V", 0.0) or 0.0,
                    node_of=lambda v: graph.vertices[v].node_id,
                    passable_from=passable, entry_origin=origins[entry],
                    describe_block=describe)
                python = [{"reachable": s.reachable, "target": s.target_id,
                           "route": s.route, "source": s.source_id,
                           "foothold": s.foothold_id, "note": s.note,
                           "blocked": s.blocked_nodes} for s in vector]
                with self.subTest(scenario=name, entry=entry):
                    self.assertEqual(result["value"][entry], python)
                for stage in vector:
                    if stage.reachable and stage.foothold_id != stage.target_id:
                        dead_end_seen = True
        self.assertTrue(dead_end_seen, "сценарий с тупиковой целью не сработал")
        # в сложной схеме пояснение действительно сгруппировано и сокращено
        notes = [st["note"] for vec in results[-1]["value"].values() for st in vec]
        self.assertTrue(any("и ещё" in note and note.count("правило «") == 2
                            for note in notes), notes[:4])


class GraphPageTest(BrowserTestCase):

    def page(self, name, board):
        from models.topology_graph import build_topology_graph
        from utils.graph_html import build_graph_html
        return self.write(name, build_graph_html(build_topology_graph(board), board))

    def test_firewall_and_steps(self):
        """С13 и Г12 на общем графе."""
        board = build_test_board()
        arm = node_named(board, "АРМ-Офис").id
        with_fw = self.page("graph_fw", board)
        node_named(board, "Маршрутизатор").firewall_enabled = False
        without = self.page("graph_nofw", board)
        first, unreachable, second = self.run_js([
            (with_fw, JS_GRAPH_WAN), (with_fw, JS_GRAPH_UNREACHABLE),
            (without, JS_GRAPH_WAN)])
        for result in (first, unreachable, second):
            self.assertEqual(result["errors"], [])
        self.assertNotIn(arm, first["value"]["nodes"])
        self.assertIn("межсетевым экраном", first["value"]["fw"])
        self.assertIn("межсетевым экраном", unreachable["value"]["routes"])
        self.assertIn(arm, second["value"]["nodes"])
        for text, steps in zip(second["value"]["routes"], second["value"]["lens"]):
            self.assertIn(f"— {steps} шаг", text)

    def test_labels_do_not_overlap(self):
        """И6: подписи вершин не налезают друг на друга."""
        board = build_test_board()
        path = self.page("graph_labels", board)
        result = self.run_js([(path, JS_OVERLAPS)])[0]
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["value"], [])


class OSIPageTest(BrowserTestCase):

    def test_entry_choice(self):
        """Г8: по умолчанию WAN, точку входа можно сменить на странице."""
        from utils.osi_html import build_osi_html
        from views.osi_canvas_view import compute_scheme_overlays
        board = load_board(SCHEME_JSON)
        topology = stub_topology(board)
        path = self.write("osi_entry", build_osi_html(
            topology, board, compute_scheme_overlays(board, topology)))
        result = self.run_js([(path, JS_OSI)])[0]
        self.assertEqual(result["errors"], [])
        value = result["value"]
        self.assertIn("ETH1-WAN", value["entry"])
        self.assertGreater(value["options"], 1)
        self.assertEqual(value["omega"], 1)
        self.assertGreater(value["chi"], 0)
        self.assertNotEqual(value["other_chi"], 0)
        self.assertEqual(len(value["other_omega"]), 1)


if __name__ == "__main__":
    unittest.main()
