"""Общий граф угроз в браузере: список узлов, перелёт к узлу, пояснения.

На большой схеме неудобно искать узел и непонятно, что означают пометки
при выборе компонента. Теперь справа:

* вкладка «Найти на схеме» — узлы по зонам, у каждого раскрывается список
  компонентов; щелчок — перелёт к узлу с увеличением, поиск по имени;
* вкладка «Что показано» — простыми словами и с образцами пометок: путь
  угрозы до компонента по шагам, его связи (↔ → ←), маршруты χ.
"""

import unittest

from helpers import build_complex_board
from test_graph_view_browser import BrowserTestCase

JS_NAV = r'''new Promise(done => {
  const res = {};
  res.listed = document.querySelectorAll('#navlist .nnode').length;
  res.blocks = document.querySelectorAll('.blk').length;
  res.zones = [...document.querySelectorAll('#navlist .zone')].map(z => z.textContent);
  res.findTab = !document.getElementById('pane-find').hidden;
  /* щелчок по узлу — перелёт: узел в центре экрана, масштаб читаемый */
  const node = [...document.querySelectorAll('#navlist .nnode')]
    .find(n => n.innerText.includes('главного бухгалтера'));
  node.querySelector('.nrow').click();
  setTimeout(() => {
    const r = document.getElementById('stage').getBoundingClientRect();
    const b = document.querySelector('.blk[data-nid="' + node.dataset.nid + '"] rect')
      .getBoundingClientRect();
    res.flownScale = s;
    res.blockVisible = b.left >= r.left - 2 && b.right <= r.right + 2 && b.top < r.bottom &&
                       b.top >= r.top - 2;
    /* ▸ — компоненты узла */
    node.querySelector('.nexp').click();
    const open = [...document.querySelectorAll('#navlist .nnode')]
      .find(n => n.dataset.nid === node.dataset.nid);
    res.comps = open.querySelectorAll('.ncomp').length;
    res.expected = verts.filter(v => v.dataset.nid === node.dataset.nid).length;
    /* поиск */
    const box = document.getElementById('search');
    box.value = 'бухгалтер'; box.dispatchEvent(new Event('input'));
    res.found = [...document.querySelectorAll('#navlist .nname b')].map(b => b.textContent);
    box.value = 'SSH-клиент'; box.dispatchEvent(new Event('input'));
    res.compHits = document.querySelectorAll('#navlist .ncomp').length;
    res.compExpected = verts.filter(v => v.dataset.name.includes('SSH-клиент')).length;
    /* компонент из списка — выбран, перелёт к нему, вкладка «Что показано» */
    document.querySelector('#navlist .ncomp').click();
    setTimeout(() => {
      res.selected = selected;
      res.infoTab = !document.getElementById('pane-info').hidden;
      const p = posOf[selected];
      const sx = tx + p.x * s, sy = ty + p.y * s;
      res.vertexCentred = Math.abs(sx - r.width / 2) < 40 && Math.abs(sy - r.height / 2) < 40;
      box.value = 'нет такого'; box.dispatchEvent(new Event('input'));
      res.nothing = document.getElementById('navlist').innerText;
      done(res);
    }, 700);
  }, 700);
})'''

JS_MODES = r'''(() => {
  const res = {};
  res.guide = info.innerText.includes('Как читать граф');
  /* без точки входа — связи компонента */
  const tcp = verts.find(v => v.dataset.name === 'TCP' && v.dataset.node.includes('главного бухгалтера'));
  tcp.dispatchEvent(new MouseEvent('click', {bubbles: true}));
  const g = neighbourGroups(tcp.dataset.id);
  res.nbCard = info.innerText;
  res.rings = routeLayer.querySelectorAll('.ring').length;
  res.expectRings = g.both.length + g.out.length + g.in.length + 1;
  res.chips = info.querySelectorAll('.nchip').length;
  res.legendKinds = ['кружок ↔', 'кружок →', 'кружок ←'].filter((t, i) =>
    [g.both, g.out, g.in][i].length).every(t => info.innerText.includes(t));
  res.dimmed = document.querySelectorAll('.v.dim').length > verts.length / 2;
  /* соседа из карточки можно выбрать */
  const chip = info.querySelector('.nchip'); chip.click();
  res.chipSelected = selected === chip.dataset.v;
  /* точка входа — маршруты χ, затем путь угрозы по шагам */
  resetSelection();
  entrySel.value = G.ent.find(e => e[1].includes('WAN'))[0]; entrySel.onchange();
  res.routesCard = info.innerText;
  const target = verts.find(v => v.dataset.id in field.dist && field.dist[v.dataset.id] > 6);
  target.dispatchEvent(new MouseEvent('click', {bubbles: true}));
  const path = restoreRoute(field, target.dataset.id);
  res.pathLen = path.length;
  res.badges = markLayer.querySelectorAll('.mark').length;
  res.pathCopies = routeLayer.querySelectorAll('path').length;
  res.steps = info.querySelectorAll('.step').length;
  res.pathCard = info.innerText;
  res.whole = !!info.querySelector('.whole');
  res.routeItem = routeList.innerText;
  /* недостижимый — почему */
  const blocked = verts.find(v => !(v.dataset.id in field.dist));
  blocked.dispatchEvent(new MouseEvent('click', {bubbles: true}));
  res.blockedCard = info.innerText;
  /* сброс */
  document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape'}));
  res.reset = !selected && !document.body.classList.contains('focus') &&
              info.innerText.includes('маршруты χ1');
  return res;
})()'''


class GraphNavigationTest(BrowserTestCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        from models.topology_graph import build_topology_graph
        from utils.graph_html import build_graph_html
        board = build_complex_board()[0]
        cls.board = board
        cls.html = build_graph_html(build_topology_graph(board), board)

    def test_node_list_flies_and_searches(self):
        path = self.write("graph_nav", self.html)
        result = self.run_js([(path, JS_NAV)])[0]
        self.assertEqual(result["errors"], [])
        v = result["value"]
        self.assertTrue(v["findTab"])
        self.assertEqual(v["listed"], v["blocks"])
        self.assertIn("Бухгалтерия", v["zones"])
        self.assertTrue(v["blockVisible"])
        self.assertGreaterEqual(v["flownScale"], 0.4)
        self.assertEqual(v["comps"], v["expected"])
        self.assertEqual(len(v["found"]), 3)
        self.assertTrue(all("бухгалтер" in name.lower() for name in v["found"]))
        self.assertEqual(v["compHits"], v["compExpected"])
        self.assertTrue(v["selected"])
        self.assertTrue(v["infoTab"])
        self.assertTrue(v["vertexCentred"])
        self.assertIn("Ничего не найдено", v["nothing"])

    def test_selection_is_explained(self):
        path = self.write("graph_modes", self.html)
        result = self.run_js([(path, JS_MODES)])[0]
        self.assertEqual(result["errors"], [])
        v = result["value"]
        self.assertTrue(v["guide"])
        # связи компонента: кольцо у каждого соседа и у самого компонента
        self.assertIn("связи компонента", v["nbCard"])
        self.assertEqual(v["rings"], v["expectRings"])
        self.assertEqual(v["chips"], v["expectRings"] - 1)
        self.assertTrue(v["legendKinds"])
        self.assertTrue(v["dimmed"])
        self.assertTrue(v["chipSelected"])
        # маршруты χ без выбранного компонента
        self.assertIn("маршруты χ1", v["routesCard"])
        # путь угрозы: номер на каждом шаге, линия на каждый переход
        self.assertEqual(v["badges"], v["pathLen"])
        self.assertGreaterEqual(v["pathCopies"], v["pathLen"] - 1)
        self.assertEqual(v["steps"], v["pathLen"])
        self.assertIn("путь угрозы", v["pathCard"])
        self.assertTrue(v["whole"])
        self.assertIn(f"— {v['pathLen'] - 1} шаг", v["routeItem"])
        # недостижимый: сказано, что не доходит и почему
        self.assertIn("не доходит", v["blockedCard"])
        self.assertIn("межсетевым экраном", v["blockedCard"])
        self.assertTrue(v["reset"])


if __name__ == "__main__":
    unittest.main()
