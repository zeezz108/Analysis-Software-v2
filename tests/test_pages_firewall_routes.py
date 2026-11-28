"""Страницы схем на большой схеме: сводка межсетевого экрана и подсветка маршрута.

На сложной тестовой схеме из Интернета закрыты два десятка узлов. Раньше
над «Маршрутами УБИ» и в схеме ЭМВОС выводилось по строке на каждый —
стена одинакового текста. Теперь — одна строка-сводка и раскрывающийся
список, сгруппированный по правилам экрана.

В схеме ЭМВОС щелчок по компоненту подсвечивает маршрут χ по шагам
(стрелки, номера шагов ω, 1, 2, …). У компонента вне маршрутов χ —
путь угрозы от точки входа до него, так же по шагам; если угроза до него
не доходит — объяснение почему и его соседи значками ↔ → ←.

Панель справа: сведения о компоненте, список маршрутов УБИ и вектор ККА
свёрнуты и раскрываются по кнопке; путь угрозы до компонента и шаги
выбранного маршрута — всегда на виду.
"""

import unittest

from helpers import build_complex_board, build_test_board
from test_graph_view import node_named, stub_assessments, stub_topology
from test_graph_view_browser import BrowserTestCase


class FirewallTextTest(unittest.TestCase):

    def test_label_names_wall_and_rule(self):
        from models.connectivity_matrix import ConnectivityMatrix
        from models.kka import firewall_label
        board, n = build_complex_board()
        m = ConnectivityMatrix(board)
        self.assertEqual(firewall_label(board, n["inet"].id, n["director"].id, m),
                         "экран «Пограничный маршрутизатор», правило «Из Интернета в ЛВС»")
        self.assertEqual(firewall_label(board, n["dev1"].id, n["chief_acc"].id, m),
                         "экран «Ядро сети», правило «Разработка → Бухгалтерия»")

    def test_names_text_and_plural(self):
        from models.kka import names_text, ru_plural
        self.assertEqual(names_text(["А", "Б"]), "«А», «Б»")
        self.assertEqual(names_text(["А", "Б", "В", "Г"]), "«А», «Б», «В», «Г»")
        self.assertEqual(names_text(list("АБВГДЕ")), "«А», «Б», «В» и ещё 3 узла")
        self.assertEqual(names_text(list("АБВГД")), "«А», «Б», «В» и ещё 2 узла")
        self.assertEqual(ru_plural(21, "узел", "узла", "узлов"), "21 узел")
        self.assertEqual(ru_plural(11, "узел", "узла", "узлов"), "11 узлов")

    def test_stage_note_groups_by_rule(self):
        from models.kka import firewall_describer
        board, n = build_complex_board()
        describe = firewall_describer(board)
        keys = ("director", "secretary", "admin", "ap1", "boss_laptop", "dc", "files")
        note = describe(n["inet"].id, [n[k].id for k in keys])
        self.assertTrue(note.startswith("Этап не реализуется: цели закрыты "
                                        "межсетевым экраном — "))
        # 5 узлов ЛВС — одной группой и сокращённо, 2 узла ЦОД — второй
        self.assertEqual(note.count("правило «Из Интернета в ЛВС»"), 1)
        self.assertEqual(note.count("правило «Из Интернета в ЦОД»"), 1)
        self.assertIn("и ещё 2 узла", note)
        self.assertNotIn("Заблокировано", note)

    def test_page_data_has_short_labels(self):
        from models.kka import firewall_page_data
        from models.topology_graph import build_topology_graph
        board, n = build_complex_board()
        data = firewall_page_data(build_topology_graph(board), board)
        closed = data["fw"][n["inet"].id]
        self.assertEqual(len(set(closed.values())), 2)       # два правила
        self.assertGreaterEqual(len(closed), 20)

    def test_osi_overlay_routes_have_steps(self):
        from views.osi_canvas_view import compute_scheme_overlay
        board = build_test_board()
        node_named(board, "Маршрутизатор").firewall_enabled = False
        overlay = compute_scheme_overlay(board)
        self.assertTrue(overlay["routes"])
        for route in overlay["routes"]:
            steps = int(route["text"].split()[0])
            self.assertEqual(len(route["path"]), steps + 1)
            node_id, ident, label, vid = route["path"][0]
            self.assertIn(" · ", label)
            self.assertEqual(vid, overlay["entry"])
        self.assertIsInstance(overlay["firewall"], dict)


JS_KKA_FW = r'''(() => {
  const bar = document.getElementById('fwbar');
  const box = bar.querySelector('details');
  const closed = Object.keys(D.fw[originOf(entryId)] || {}).length;
  const res = {hidden: bar.hidden, open: box ? box.open : null,
               summary: box ? box.querySelector('summary').innerText : '',
               closed: closed, height: bar.getBoundingClientRect().height};
  box.open = true;
  res.groups = bar.querySelectorAll('.fwgroup').length;
  res.chips = bar.querySelectorAll('.fwnode').length;
  res.pane = document.getElementById('pane-t').innerText.includes('Межсетевой экран закрывает ещё');
  return res;
})()'''

JS_OSI_ROUTE = r'''(() => {
  const res = {};
  const fw = document.getElementById('fw');
  res.fwOpen = fw.querySelector('details') ? fw.querySelector('details').open : null;
  res.fwText = fw.innerText;
  /* маршрут из списка */
  const k = current.r.length - 1;
  document.querySelectorAll('.ritem .rhead')[k].click();
  const r = current.r[k];
  const present = r.p.filter(s => s[0] && cellOf(s[0])).length;
  res.present = present;
  res.lines = document.querySelectorAll('#routes path.rline').length;
  res.marks = document.querySelectorAll('#routes .stepmark').length;
  res.onroute = document.querySelectorAll('.cell.onroute').length;
  res.steps = document.querySelectorAll('.ritem.on .step').length;
  res.pathLen = r.p.length;
  res.routeOn = document.body.classList.contains('route-on');
  res.firstMark = document.querySelector('#routes .stepmark text').textContent;
  /* путь, посчитанный страницей, совпадает с маршрутом χ из Python */
  res.sameAsPython = current.r.every(x => {
    const target = x.p[x.p.length-1][0];
    if(!target) return true;
    const mine = pathTo(target);
    return mine && mine.map(s => s[0]).join('|') === x.p.map(s => s[0]).join('|');
  });
  /* компонент вне маршрутов χ, но достижимый — путь угрозы до него */
  const onAny = new Set();
  current.r.forEach(x => x.p.forEach(s => s[0] && onAny.add(s[0])));
  const reach = [...document.querySelectorAll('.cell')].find(c =>
    !onAny.has(c.dataset.id) && pathTo(c.dataset.id) && pathTo(c.dataset.id).length > 2);
  reach.click();
  const pr = pathRoute;
  res.pathMode = !!pr && pr.key === reach.dataset.id && activeRoute === -1;
  res.pathLast = pr.p[pr.p.length-1][0] === reach.dataset.id;
  res.pathLines = document.querySelectorAll('#routes path.rline').length;
  res.pathPresent = pr.p.filter(s => s[0] && cellOf(s[0])).length;
  res.pathCard = card.innerText;
  res.pathList = document.getElementById('routes-box').innerText;
  /* сведения о компоненте, список маршрутов и вектор ККА — свёрнуты;
     путь угрозы до компонента — всегда на виду */
  const info = card.querySelector('details.fold[data-fold="info"]');
  res.infoClosed = !!info && !info.open;
  res.infoHasRows = !!info && info.textContent.includes('Идентификатор') &&
                    info.textContent.includes('CVE');
  res.infoHidden = !card.innerText.includes('Идентификатор');
  res.cardName = card.querySelector('.cname').textContent === (D[reach.dataset.id]||{}).n;
  /* легенда простыми словами: что означают линия и рамки */
  const lg = card.querySelector('details.fold[data-fold="legend"]');
  res.legendPath = !!lg && lg.open && lg.innerText.includes('Зелёная линия с номерами');
  const fr = document.querySelector('#routes-box details.fold[data-fold="routes"]');
  const fk = document.querySelector('#routes-box details.fold[data-fold="kka"]');
  res.routesFolded = !!fr && !fr.open && (current.s.length ? !!fk && !fk.open : !fk);
  res.pathOpen = !!document.querySelector('.ritem.path') &&
                 !document.querySelector('.ritem.path').closest('details');
  /* раскрытый раздел остаётся раскрытым при выборе другого компонента */
  info.open = true; info.dispatchEvent(new Event('toggle'));
  /* компонент, до которого волна не доходит, — его соседи значками */
  const lonely = [...document.querySelectorAll('.cell')].find(c =>
    !pathTo(c.dataset.id) && wave.blocked.has(idxOf[c.dataset.id]) &&
    (OUTS[c.dataset.id]||[]).length);
  lonely.click();
  res.aloneMode = aloneOf === lonely.dataset.id && !pathRoute;
  const g = neighbourGroups(lonely.dataset.id);
  res.marks2 = document.querySelectorAll('#routes .nbmark').length;
  res.expectMarks = g.both.length + g.out.length + g.in.length;
  res.aloneCard = card.innerText;
  res.infoKeptOpen = card.querySelector('details.fold[data-fold="info"]').open;
  const lg2 = card.querySelector('details.fold[data-fold="legend"]');
  res.legendAlone = [g.both.length ? 'кружок ↔' : '', g.out.length ? 'кружок →' : '',
                     g.in.length ? 'кружок ←' : ''].filter(Boolean)
                    .every(t => lg2.innerText.includes(t));
  res.legendRows = lg2.querySelectorAll('.sw').length ===
                   1 + (g.both.length?1:0) + (g.out.length?1:0) + (g.in.length?1:0);
  /* щелчок по соседу в карточке выбирает его */
  const chip = card.querySelector('.nchip');
  chip.click();
  res.chipSelected = selectedCell === chip.dataset.k;
  /* компонент на нескольких маршрутах — переключатели в карточке */
  const counts = {};
  current.r.forEach(x => x.p.forEach(s => s[0] && (counts[s[0]] = (counts[s[0]]||0) + 1)));
  const shared = Object.keys(counts).find(key => counts[key] > 1);
  cellOf(shared).click();
  res.chips = card.querySelectorAll('.rchip').length;
  res.expectChips = counts[shared];
  card.querySelectorAll('.rchip')[1].click();
  res.switched = activeRoute;
  /* выбранный маршрут — по шагам в открытом блоке, список свёрнут */
  const shown = document.querySelector('.ritem.shown');
  res.shownOpen = !!shown && !shown.closest('details') &&
                  Number(shown.dataset.r) === activeRoute &&
                  shown.querySelectorAll('.step').length === current.r[activeRoute].p.length;
  /* Esc — сброс */
  document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape'}));
  res.guide = !!card.querySelector('details.fold[data-fold="guide"]') &&
              !document.querySelector('.cell.sel');
  res.cleared = !document.body.classList.contains('route-on') &&
                !document.body.classList.contains('links-on') &&
                document.querySelectorAll('#routes path').length === 0;
  return res;
})()'''


class ComplexPagesBrowserTest(BrowserTestCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.board, cls.nodes = build_complex_board()

    def test_kka_firewall_summary_is_collapsed(self):
        from models.topology_graph import build_topology_graph
        from utils.kka_html import build_kka_html
        graph = build_topology_graph(self.board)
        assessments, cwe_map = stub_assessments(graph)
        path = self.write("kka_complex", build_kka_html(graph, self.board,
                                                         assessments, cwe_map))
        result = self.run_js([(path, JS_KKA_FW)])[0]
        self.assertEqual(result["errors"], [])
        value = result["value"]
        self.assertFalse(value["hidden"])
        self.assertFalse(value["open"])            # свёрнут по умолчанию
        self.assertLess(value["height"], 60)       # одна строка, не стена
        self.assertIn("межсетевым экраном", value["summary"])
        self.assertIn(str(value["closed"]), value["summary"])
        self.assertEqual(value["groups"], 2)
        self.assertEqual(value["chips"], value["closed"])
        self.assertTrue(value["pane"])

    def test_osi_route_and_links_highlight(self):
        from utils.osi_html import build_osi_html
        from views.osi_canvas_view import compute_scheme_overlays
        topology = stub_topology(self.board)
        path = self.write("osi_complex", build_osi_html(
            topology, self.board, compute_scheme_overlays(self.board, topology)))
        result = self.run_js([(path, JS_OSI_ROUTE)])[0]
        self.assertEqual(result["errors"], [])
        v = result["value"]
        self.assertFalse(v["fwOpen"])
        self.assertIn("межсетевым экраном", v["fwText"])
        # маршрут: линия на каждый переход, номер на каждом шаге
        self.assertTrue(v["routeOn"])
        self.assertEqual(v["lines"], v["present"] - 1)
        self.assertEqual(v["marks"], v["present"])
        self.assertEqual(v["onroute"], v["present"])
        self.assertEqual(v["steps"], v["pathLen"])
        self.assertEqual(v["firstMark"], "ω")
        # путь до компонента вне маршрутов χ — как маршрут, по шагам
        self.assertTrue(v["sameAsPython"])
        self.assertTrue(v["pathMode"])
        self.assertTrue(v["pathLast"])
        self.assertEqual(v["pathLines"], v["pathPresent"] - 1)
        self.assertIn("путь угрозы до него", v["pathCard"])
        self.assertIn("путь угрозы до компонента", v["pathList"].lower())
        # сведения, маршруты и вектор ККА — по кнопке, путь — открыт
        self.assertTrue(v["infoClosed"])
        self.assertTrue(v["infoHasRows"])
        self.assertTrue(v["infoHidden"])
        self.assertTrue(v["cardName"])
        self.assertTrue(v["routesFolded"])
        self.assertTrue(v["pathOpen"])
        self.assertTrue(v["infoKeptOpen"])
        self.assertTrue(v["legendPath"])
        self.assertTrue(v["legendAlone"])
        self.assertTrue(v["legendRows"])
        # недостижимый компонент — почему и его соседи
        self.assertTrue(v["aloneMode"])
        self.assertEqual(v["marks2"], v["expectMarks"])
        self.assertIn("не доходит", v["aloneCard"])
        self.assertIn("межсетевым экраном", v["aloneCard"])
        self.assertTrue(v["chipSelected"])
        # несколько маршрутов через компонент — переключатели
        self.assertEqual(v["chips"], v["expectChips"])
        self.assertGreaterEqual(v["switched"], 0)
        self.assertTrue(v["shownOpen"])
        self.assertTrue(v["cleared"])
        self.assertTrue(v["guide"])


if __name__ == "__main__":
    unittest.main()
