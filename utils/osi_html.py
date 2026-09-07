"""
Экспорт схемы разложения по ЭМВОС в самостоятельную HTML-страницу.

Эталон
------
«Общая схема.jpg»: каждый узел — рамка с заголовком, внутри «Ядро ОС»,
а в нём вложенные подсистемы:

    Аппаратная подсистема ввода/вывода     Логическая подсистема обмена
      Физический уровень ЭМВОС               информацией
        Внешний интерфейс                      Канальный · Сетевой ·
        Сетевые протоколы                      Транспортный уровни

    Подсистема драйверов · управления доступом · файлами · процессами

    Логическая подсистема формирования видов информации
      Прикладной · Уровень представления · Сеансовый

Слева от узла — уровни модели ФСТЭК РФ: аппаратный и пользовательский.

Чем отличается от графа угроз
-----------------------------
`utils/node_graph_html.py` рисует граф: вершины и рёбра, по которым идёт
угроза. Здесь — структурная схема: что из чего состоит. Компоненты те же,
но показаны вложенными блоками, а не кружками, как на эталоне.

Маркеры χ
---------
Маршрут распространения УБИ подписывается прямо на компоненте, через
который проходит: «IEEE 802.3 (χ1.1)(χ2.1)». Номер после точки — номер
шага, то есть номер волнового фронта.
"""

from __future__ import annotations

import html
import json
from collections import defaultdict
from typing import Dict, List, Mapping, Optional, Sequence

from models.osi_decomposition import LEVEL_NAMES, OSILevel

__all__ = ["build_osi_html"]


# Подписи подсистем на эталоне: у каждого уровня своя строка о назначении
LEVEL_SUBTITLES = {
    OSILevel.DATA_LINK: "Передача фрейма",
    OSILevel.NETWORK: "Передача пакетов",
    OSILevel.TRANSPORT: "Образование единой транспортной системы",
    OSILevel.APPLICATION: "Передача прикладных данных",
    OSILevel.PRESENTATION: "Кодирование, декодирование",
    OSILevel.SESSION: "Управление сессиями",
}

# Подсистемы ядра ОС: как компоненты уровня KERNEL раскладываются по
# четырём блокам эталона
KERNEL_BLOCKS = [
    ("Подсистема драйверов устройств", ("драйвер",)),
    ("Подсистема управления доступом", ("доступ", "разграничен")),
    ("Подсистема управления файлами", ("файл", "ntfs", "fat32", "xfs", "ext4",
                                       "btrfs")),
    ("Подсистема управления процессами", ("процесс", "озу", "прикладным по")),
]

# Операционная система на эталоне подписана заголовком блока «Ядро ОС»,
# а не стоит среди подсистем
OS_PREFIX = "ОС:"


def _esc(text: object) -> str:
    return html.escape(str(text or ""), quote=True)


def _clean(name: str) -> str:
    """Убирает служебный CPE-суффикс и приставку вида «Процессор: »."""
    text = str(name or "").split("||", 1)[0].strip()
    return text


def _split_kernel(components: Sequence) -> List[tuple]:
    """Раскладывает компоненты ядра ОС по четырём подсистемам эталона."""
    blocks: List[tuple] = []
    used = set()
    for title, keywords in KERNEL_BLOCKS:
        picked = []
        for component in components:
            if id(component) in used:
                continue
            name = _clean(component.name).lower()
            if any(word in name for word in keywords):
                picked.append(component)
                used.add(id(component))
        blocks.append((title, picked))

    rest = [c for c in components if id(c) not in used]
    if rest:
        blocks.append(("Прочие подсистемы", rest))
    return blocks


def _split_physical(components: Sequence) -> List[tuple]:
    """Делит физический уровень на внешние интерфейсы и сетевые протоколы."""
    interfaces = [c for c in components if c.component_type == "interface"]
    protocols = [c for c in components if c.component_type != "interface"]
    blocks = []
    if interfaces:
        blocks.append(("Внешний интерфейс", interfaces))
    if protocols:
        blocks.append(("Сетевые протоколы", protocols))
    return blocks


def build_osi_html(topology, board,
                   overlay: Optional[Mapping] = None,
                   title: str = "Схема ЭМВОС") -> str:
    """Собирает страницу со схемой разложения топологии по ЭМВОС.

    Args:
        topology: TopologyDecomposition — разложение всех узлов
        board: схема сети (нужен порядок узлов)
        overlay: то, что накладывается поверх компонентов — маркеры χ,
            описания маршрутов, переходы между узлами и вектор ККА;
            см. `views.osi_canvas_view.compute_scheme_overlay`
        title: заголовок страницы

    Returns:
        Готовый HTML одной строкой
    """
    overlay = overlay or {}
    chi_markers = overlay.get("markers") or {}
    chi_routes = overlay.get("routes") or []
    crossings = overlay.get("crossings") or []
    stages = overlay.get("stages") or []

    # Цели этапов ККА: на эталоне это цветные кружки α рядом с компонентом
    alpha_by_component = {}
    for stage in stages:
        if stage.get("node") and stage.get("ident"):
            alpha_by_component[(stage["node"], stage["ident"])] = stage

    nodes_html: List[str] = []
    details: Dict[str, dict] = {}
    all_links: List[list] = []
    keys_by_node: Dict[str, Dict[str, str]] = {}
    counter = 0

    for node in board.nodes:
        # «Интернет» — абстрактный узел провайдера, у него нет ни ядра ОС,
        # ни аппаратной части: раскладывать его по уровням ЭМВОС незачем
        if node.type == "Internet":
            continue
        decomposition = topology.get_node_decomposition(node.id)
        if decomposition is None:
            continue
        levels = decomposition.get_nonempty_levels()
        if not levels:
            continue

        # Ключ ячейки по идентификатору компонента: связи заданы
        # идентификаторами, а рисуются между элементами страницы
        keys_by_identifier: Dict[str, str] = {}

        def cells(components) -> str:
            """Плитки компонентов с маркерами χ, как на эталоне."""
            nonlocal counter
            out = []
            for component in components:
                counter += 1
                key = f"c{counter}"
                marks = chi_markers.get((node.id, component.identifier), [])
                details[key] = {
                    "n": _clean(component.name),
                    "i": component.identifier,
                    "l": LEVEL_NAMES.get(component.level, ""),
                    "t": component.component_type,
                    "d": component.description or "",
                    "o": component.origin or "",
                    "nn": node.name,
                    "chi": list(marks),
                    "cve": [c.get("cve_id", "") for c in
                            (component.cve_list or [])][:6],
                }
                if component.identifier:
                    keys_by_identifier.setdefault(component.identifier, key)
                mark_html = ("".join(f'<i>({_esc(m)})</i>' for m in marks)
                             if marks else "")

                # Цель этапа ККА — цветной кружок α, как на эталоне
                stage = alpha_by_component.get((node.id, component.identifier))
                alpha_html = alpha_detail = ""
                if stage:
                    details[key]["alpha"] = (
                        f"α{stage['n']} · {stage['name']}"
                        + (f" · {stage['cwe']}" if stage.get("cwe") else "")
                        + (f" · {stage['cve']}" if stage.get("cve") else ""))
                    details[key]["capec"] = stage.get("capec", "")
                    alpha_html = (
                        f'<b class="alpha" style="background:{stage["colour"]}"'
                        f' title="{_esc(stage["name"])}">α{stage["n"]}</b>')
                    # На эталоне под целью этапа подписаны класс слабости
                    # и уязвимость: «ICMP (CWE-200)»
                    detail = " · ".join(
                        x for x in (stage.get("cwe"), stage.get("cve")) if x)
                    if detail:
                        alpha_detail = (f'<u class="alpha-detail"'
                                        f' style="color:{stage["colour"]}">'
                                        f'{_esc(detail)}</u>')

                classes = "cell" + (" chi" if marks else "")
                classes += " vuln" if component.has_vulnerability else ""
                classes += " target" if stage else ""
                out.append(
                    f'<div class="{classes}" data-id="{key}">'
                    f'{alpha_html}{_esc(_clean(component.name))}{mark_html}'
                    f'{alpha_detail}</div>')
            return "".join(out)

        def level_box(level: OSILevel, inner: str = "") -> str:
            components = decomposition.get_components_by_level(level)
            if not components and not inner:
                return ""
            subtitle = LEVEL_SUBTITLES.get(level, "")
            body = inner or cells(components)
            return (f'<div class="level">'
                    f'<div class="level-title">{_esc(LEVEL_NAMES.get(level, ""))}</div>'
                    + (f'<div class="level-sub">{_esc(subtitle)}</div>'
                       if subtitle else "")
                    + f'<div class="cells">{body}</div></div>')

        # --- Аппаратная подсистема ввода/вывода ---
        physical = decomposition.get_components_by_level(OSILevel.PHYSICAL)
        physical_inner = "".join(
            f'<div class="sub"><div class="sub-title">{_esc(sub_title)}</div>'
            f'<div class="cells">{cells(items)}</div></div>'
            for sub_title, items in _split_physical(physical))
        hardware_io = (
            f'<section class="sys io"><h4>Аппаратная подсистема '
            f'ввода/вывода</h4>'
            f'<div class="level"><div class="level-title">'
            f'{_esc(LEVEL_NAMES[OSILevel.PHYSICAL])}</div>'
            f'<div class="row">{physical_inner}</div></div></section>'
            if physical else "")

        # --- Логическая подсистема обмена информацией ---
        exchange_levels = "".join(
            level_box(level) for level in
            (OSILevel.DATA_LINK, OSILevel.NETWORK, OSILevel.TRANSPORT))
        exchange = (f'<section class="sys exchange">'
                    f'<h4>Логическая подсистема обмена информацией</h4>'
                    f'<div class="row">{exchange_levels}</div></section>'
                    if exchange_levels else "")

        # --- Подсистемы ядра ОС ---
        kernel = list(decomposition.get_components_by_level(OSILevel.KERNEL))
        os_items = [c for c in kernel if _clean(c.name).startswith(OS_PREFIX)]
        kernel = [c for c in kernel if c not in os_items]
        os_title = (" · " + ", ".join(
            _clean(c.name)[len(OS_PREFIX):].strip() for c in os_items)
            if os_items else "")
        kernel_html = "".join(
            f'<section class="sys kernel"><h4>{_esc(block_title)}</h4>'
            f'<div class="cells">{cells(items)}</div></section>'
            for block_title, items in _split_kernel(kernel) if items)

        # --- Логическая подсистема формирования видов информации ---
        forming_levels = "".join(
            level_box(level) for level in
            (OSILevel.APPLICATION, OSILevel.PRESENTATION, OSILevel.SESSION))
        forming = (f'<section class="sys forming">'
                   f'<h4>Логическая подсистема формирования видов '
                   f'информации</h4>'
                   f'<div class="row">{forming_levels}</div></section>'
                   if forming_levels else "")

        # --- Уровни модели ФСТЭК: слева от ядра ---
        side = []
        hardware = decomposition.get_components_by_level(OSILevel.HARDWARE)
        if hardware:
            side.append(
                f'<section class="sys fstec"><h4>Аппаратный уровень '
                f'модели ФСТЭК РФ</h4>'
                f'<div class="cells">{cells(hardware)}</div></section>')
        user = decomposition.get_components_by_level(OSILevel.USER)
        if user:
            side.append(
                f'<section class="sys fstec"><h4>Пользовательский уровень '
                f'модели ФСТЭК РФ</h4>'
                f'<div class="cells">{cells(user)}</div></section>')

        for source, target, label in decomposition.links():
            a = keys_by_identifier.get(source)
            b = keys_by_identifier.get(target)
            if a and b:
                all_links.append([a, b, label])

        # Ключи ячеек нужны и снаружи — переходы маршрутов идут между узлами
        keys_by_node[node.id] = dict(keys_by_identifier)

        nodes_html.append(
            f'<article class="node">'
            f'<h2>{_esc(node.name)} <span class="kind">{_esc(node.type)}</span></h2>'
            f'<div class="node-body">'
            f'<aside class="side">{"".join(side)}</aside>'
            f'<div class="core"><h3>Ядро ОС{_esc(os_title)}</h3>'
            f'<div class="row top">{hardware_io}{exchange}</div>'
            f'<div class="row kernels">{kernel_html}</div>'
            f'{forming}'
            f'</div></div></article>')

    # Переходы маршрута из узла в узел — длинные цветные линии на эталоне
    cross_links = []
    for crossing in crossings:
        node_from, ident_from = crossing["from"]
        node_to, ident_to = crossing["to"]
        a = keys_by_node.get(node_from, {}).get(ident_from)
        b = keys_by_node.get(node_to, {}).get(ident_to)
        if a and b:
            cross_links.append([a, b, crossing["label"], crossing["colour"]])

    routes_html = "".join(
        f'<li><span class="dot" style="background:{route["colour"]}"></span>'
        f'<b>{_esc(route["name"])}</b> — {_esc(route["text"])}</li>'
        for route in chi_routes)

    # Легенда этапов ККА с цепочками CAPEC — как слева на эталоне
    stages_html = "".join(
        f'<li><b class="alpha" style="background:{stage["colour"]}">'
        f'α{stage["n"]}</b> {_esc(stage["name"])}'
        f'<div class="sub">{_esc(stage["capec"])}</div>'
        + (f'<div class="sub">цель: {_esc(stage["target"])}</div>'
           if stage.get("target")
           else f'<div class="sub">{_esc(stage.get("note", ""))}</div>')
        + (f'<div class="sub">{_esc(stage["cwe"])}'
           + (f' · {_esc(stage["cve"])}' if stage.get("cve") else "")
           + '</div>' if stage.get("cwe") else "")
        + '</li>'
        for stage in stages)
    stats = (f"узлов {len(nodes_html)} · компонентов {counter} · "
             f"связей {len(all_links)}"
             + (f" · переходов между узлами {len(cross_links)}"
                if cross_links else ""))

    # Легенда этапов ККА — на эталоне она стоит в левом верхнем углу листа
    legend_html = ""
    if stages:
        rows = "".join(
            f'<li><b class="alpha" style="background:{stage["colour"]}">'
            f'α{stage["n"]}</b>'
            f'<span class="capec">{_esc(stage["capec"])}</span>'
            f'<span class="what">{_esc(stage["name"])}'
            + (f' → {_esc(stage["target"])}' if stage.get("target")
               else " → этап не реализуется")
            + '</span></li>'
            for stage in stages)
        legend_html = (
            '<aside class="legend-capec">'
            '<h4>Этапы компьютерной атаки</h4>'
            f'<ol>{rows}</ol>'
            '<p class="note">CAPEC — приём атаки от общего к частному, '
            'CWE — класс слабости, CVE — конкретная уязвимость</p>'
            '</aside>')

    return _PAGE.format(
        title=_esc(title), stats=_esc(stats), legend=legend_html,
        nodes="".join(nodes_html),
        routes=((f'<h3>Маршруты УБИ</h3><ol class="routes">{routes_html}</ol>'
                 if routes_html else "")
                + (f'<h3>Вектор ККА</h3><ol class="stages">{stages_html}</ol>'
                   if stages_html else "")),
        data=json.dumps(details, ensure_ascii=False, separators=(",", ":")),
        links=json.dumps(all_links, ensure_ascii=False, separators=(",", ":")),
        cross=json.dumps(cross_links, ensure_ascii=False,
                         separators=(",", ":")))


_PAGE = """<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<style>
/* Схема всегда светлая: это технический чертёж, его печатают и вставляют
   в пояснительную записку. Цвета подсистем взяты с эталона «Общая схема». */
:root {{
  --paper:#FFFFFF; --ink:#111827; --muted:#4B5563; --rule:#9AA4B2;
  --io:#C5D9EC; --exchange:#DDE7C7; --forming:#F7F3D0; --kernel:#EFEFEF;
  --fstec:#F2F2F2; --core:#EFEDFA; --chi:#B91C1C;
  color-scheme:light;
}}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--paper); color:var(--ink);
  font:13px/1.45 "Segoe UI",system-ui,sans-serif; }}
header {{ position:sticky; top:0; z-index:5; display:flex; gap:16px;
  align-items:center; flex-wrap:wrap; padding:10px 18px; background:#F7F9FB;
  border-bottom:1px solid var(--rule); }}
h1 {{ font-size:16px; margin:0; }}
.stats {{ color:var(--muted); }}
button {{ font:inherit; padding:4px 12px; cursor:pointer;
  border:1px solid var(--rule); border-radius:6px; background:#fff; }}
button:hover {{ border-color:#0B5D6B; }}
main {{ display:flex; align-items:flex-start; }}
#sheet {{ flex:1; padding:18px; overflow:auto; position:relative; }}
/* Связи рисуются поверх схемы: где стоят блоки, известно только браузеру
   после раскладки, поэтому линии строятся уже на странице */
#wires {{ position:absolute; inset:0; width:100%; height:100%;
  pointer-events:none; z-index:2; overflow:visible; }}
#wires path {{ fill:none; stroke:#111827; stroke-width:1.6; opacity:.85; }}
#wires path.hot {{ stroke:#DC2626; stroke-width:3.2; opacity:1; }}
body.hide-wires #wires {{ display:none; }}
.cell {{ position:relative; z-index:3; }}
aside#info {{ position:sticky; top:49px; width:320px; padding:16px;
  border-left:1px solid var(--rule); background:#F7F9FB;
  height:calc(100vh - 49px); overflow:auto; }}
aside#info h3 {{ font-size:12px; text-transform:uppercase; letter-spacing:.06em;
  color:var(--muted); margin:0 0 10px; }}
dl {{ margin:0 0 16px; }} dt {{ font-size:11px; color:var(--muted); margin-top:8px; }}
dd {{ margin:2px 0 0; word-break:break-word; }}
.routes {{ padding-left:18px; margin:0; font-size:12.5px; }}
.routes li {{ padding:3px 0; }}

/* Узел — рамка с заголовком, как на эталоне */
.node {{ border:2px dashed #111827; border-radius:6px; padding:12px;
  margin-bottom:22px; }}
.node > h2 {{ margin:0 0 10px; font-size:17px; text-align:center; }}
.node .kind {{ font-size:12px; color:var(--muted); font-weight:400; }}
.node-body {{ display:flex; gap:26px; align-items:flex-start; }}
.side {{ width:230px; flex:none; display:flex; flex-direction:column; gap:20px; }}
.core {{ flex:1; border:1.5px solid #6B7280; border-radius:6px; padding:18px;
  background:var(--core); }}
.core > h3 {{ margin:0 0 10px; font-size:15px; text-align:center; }}

.row {{ display:flex; gap:26px; align-items:flex-start; flex-wrap:wrap; }}
.row > * {{ flex:1 1 0; min-width:150px; }}
.row.kernels {{ margin:26px 0; }}
/* Аппаратная подсистема ввода/вывода узкая, подсистема обмена — вдвое
   шире: на эталоне они делят строку примерно в таком отношении */
.row.top > .io {{ flex:1 1 0; }}
.row.top > .exchange {{ flex:2 1 0; }}
/* Уровни внутри подсистемы всегда стоят в ряд, а не переносятся */
.sys.exchange > .row, .sys.forming > .row {{ flex-wrap:nowrap; }}
.sys.exchange > .row > *, .sys.forming > .row > * {{ min-width:0; }}

section.sys {{ border:1.5px solid #6B7280; border-radius:5px; padding:14px;
  background:#fff; }}
section.sys > h4 {{ margin:0 0 8px; font-size:12.5px; text-align:center; }}
.sys.io {{ background:var(--io); }}
.sys.exchange {{ background:var(--exchange); }}
.sys.forming {{ background:var(--forming); }}
.sys.kernel {{ background:var(--kernel); }}
.sys.fstec {{ background:var(--fstec); }}

.level {{ border:1.2px solid #6B7280; border-radius:4px; padding:12px;
  background:#FCFCFD; }}
.level-title {{ font-weight:600; text-align:center; font-size:12px;
  margin-bottom:2px; }}
.level-sub {{ text-align:center; font-size:11px; color:var(--muted);
  margin-bottom:6px; }}
.sub {{ flex:1 1 0; min-width:150px; }}
.sub-title {{ font-weight:600; text-align:center; font-size:11.5px;
  margin-bottom:5px; }}

.cells {{ display:flex; flex-direction:column; gap:14px; }}
.cell {{ border:1.2px solid #6B7280; border-radius:3px; background:#fff;
  padding:6px 10px; font-size:12px; cursor:pointer; text-align:center; }}
.cell:hover {{ border-color:#0B5D6B; background:#F0F7F9; }}
.cell.sel {{ outline:2px solid #0B5D6B; }}
.cell.vuln {{ border-color:#DC2626; }}
.cell.target {{ border-width:2px; }}
.cell i {{ color:var(--chi); font-style:italic; font-weight:600;
  margin-left:3px; }}
/* Маркер этапа ККА — цветной кружок α, как на эталоне */
.alpha {{ display:inline-block; min-width:22px; padding:1px 5px;
  margin-right:6px; border-radius:11px; color:#fff; font-size:11px;
  font-weight:700; text-align:center; }}
/* Класс слабости и уязвимость рядом с целью этапа — как на эталоне */
.alpha-detail {{ display:block; font-size:10.5px; text-decoration:none;
  font-weight:600; margin-top:2px; }}

/* Легенда этапов атаки в углу листа: на эталоне она вынесена слева
   от схемы и связывает цвет маркера с цепочкой CAPEC */
.legend-capec {{ border:1.5px solid #111827; border-radius:6px;
  background:#FFFDF7; padding:12px 16px; margin-bottom:22px;
  max-width:820px; }}
.legend-capec h4 {{ margin:0 0 8px; font-size:13px; }}
.legend-capec ol {{ list-style:none; padding:0; margin:0; }}
.legend-capec li {{ padding:4px 0; display:flex; align-items:baseline;
  gap:8px; flex-wrap:wrap; }}
.legend-capec .capec {{ font-weight:600; font-size:12.5px; }}
.legend-capec .what {{ color:var(--muted); font-size:12px; }}
.legend-capec .note {{ margin:8px 0 0; font-size:11.5px;
  color:var(--muted); }}
.dot {{ display:inline-block; width:9px; height:9px; border-radius:50%;
  margin-right:7px; vertical-align:middle; }}
.stages {{ list-style:none; padding:0; margin:0; font-size:12.5px; }}
.stages li {{ padding:7px 0; border-bottom:1px solid var(--rule); }}
.stages .sub {{ color:var(--muted); font-size:11.5px; margin-top:2px; }}
.routes b {{ font-weight:600; }}
/* Переход маршрута из узла в узел: на эталоне это длинная цветная линия */
#wires path.cross {{ stroke-width:3; stroke-dasharray:9 6; opacity:1; }}
body.hide-chi .cell i {{ display:none; }}
</style></head><body>
<header>
  <h1>{title}</h1><span class="stats">{stats}</span>
  <button id="chi">Скрыть маркеры χ</button>
  <button id="wires-toggle">Скрыть связи</button>
  <span class="stats">щелчок по компоненту — сведения справа</span>
</header>
<main>
  <div id="sheet"><svg id="wires"></svg>{legend}{nodes}</div>
  <aside id="info">
    <h3>Компонент</h3>
    <dl id="card"><dd class="stats">Щёлкните компонент схемы</dd></dl>
    {routes}
  </aside>
</main>
<script>
const D = {data};
const card = document.getElementById('card');
function esc(t){{ const d=document.createElement('div'); d.textContent=t;
  return d.innerHTML; }}

document.querySelectorAll('.cell').forEach(cell=>{{
  cell.addEventListener('click', ()=>{{
    document.querySelectorAll('.cell.sel').forEach(c=>c.classList.remove('sel'));
    cell.classList.add('sel');
    const item = D[cell.dataset.id] || {{}};
    const rows = [['Узел', item.nn], ['Наименование', item.n],
      ['Идентификатор', item.i], ['Уровень', item.l], ['Тип', item.t],
      ['Почему на схеме', item.o]];
    if(item.d) rows.push(['Описание', item.d]);
    if(item.chi && item.chi.length)
      rows.push(['Маршруты УБИ', item.chi.join(' ')]);
    if(item.alpha) rows.push(['Этап атаки', item.alpha]);
    if(item.capec) rows.push(['Цепочка CAPEC', item.capec]);
    if(item.cve && item.cve.length)
      rows.push(['CVE', item.cve.join(', ')]);
    card.innerHTML = rows.filter(r=>r[1])
      .map(r=>'<dt>'+esc(r[0])+'</dt><dd>'+esc(String(r[1]))+'</dd>').join('');
    highlightWires(cell.dataset.id);
  }});
}});

/* ---------- связи между компонентами ---------- */
/* Линии строятся после раскладки: где именно оказался блок, знает только
   браузер. Путь ортогональный — выходим вбок, идём по вертикали и входим
   сбоку в цель, чтобы линия не пересекала текст. */
const LINKS = {links};
const CROSS = {cross};
const wires = document.getElementById('wires');
const sheet = document.getElementById('sheet');
const NS2 = 'http://www.w3.org/2000/svg';
const wireOf = new Map();

function drawWires(){{
  wires.replaceChildren();
  wireOf.clear();
  const base = sheet.getBoundingClientRect();
  const lanes = {{}};
  LINKS.forEach(([from, to, label])=>{{
    const a = document.querySelector('[data-id="'+from+'"]');
    const b = document.querySelector('[data-id="'+to+'"]');
    if(!a || !b) return;
    const ra = a.getBoundingClientRect(), rb = b.getBoundingClientRect();
    const ax = ra.right - base.left + sheet.scrollLeft;
    const ay = ra.top + ra.height/2 - base.top + sheet.scrollTop;
    const bx = rb.left - base.left + sheet.scrollLeft;
    const by = rb.top + rb.height/2 - base.top + sheet.scrollTop;

    /* Канал между блоками: соседние линии разводим, чтобы не сливались */
    const key = Math.round(Math.min(ax, bx) / 40);
    lanes[key] = (lanes[key] || 0) + 1;
    const shift = ((lanes[key] % 5) - 2) * 4;

    let d;
    if(Math.abs(ay - by) < 3){{
      d = 'M'+ax+','+ay+' L'+bx+','+by;
    }} else {{
      const mid = (bx > ax) ? (ax + bx)/2 + shift : Math.max(ax, bx) + 26 + shift;
      d = 'M'+ax+','+ay+' L'+mid+','+ay+' L'+mid+','+by+' L'+bx+','+by;
    }}
    const path = document.createElementNS(NS2, 'path');
    path.setAttribute('d', d);
    path.setAttribute('marker-end', 'url(#tip)');
    const title = document.createElementNS(NS2, 'title');
    title.textContent = label;
    path.appendChild(title);
    wires.appendChild(path);
    for(const side of [from, to]){{
      if(!wireOf.has(side)) wireOf.set(side, []);
      wireOf.get(side).push(path);
    }}
  }});
  /* Переходы между узлами: рисуем поверх обычных связей и своим цветом,
     чтобы было видно, где угроза уходит из одного узла в другой */
  CROSS.forEach(([from, to, label, colour])=>{{
    const a = document.querySelector('[data-id="'+from+'"]');
    const b = document.querySelector('[data-id="'+to+'"]');
    if(!a || !b) return;
    const ra = a.getBoundingClientRect(), rb = b.getBoundingClientRect();
    const ax = ra.left - base.left + sheet.scrollLeft;
    const ay = ra.top + ra.height/2 - base.top + sheet.scrollTop;
    const bx = rb.left - base.left + sheet.scrollLeft;
    const by = rb.top + rb.height/2 - base.top + sheet.scrollTop;
    const out = Math.min(ax, bx) - 34;
    const d = 'M'+ax+','+ay+' L'+out+','+ay+' L'+out+','+by+' L'+bx+','+by;
    const path = document.createElementNS(NS2, 'path');
    path.setAttribute('d', d);
    path.setAttribute('stroke', colour);
    path.setAttribute('class', 'cross');
    const title = document.createElementNS(NS2, 'title');
    title.textContent = label + ': переход в другой узел';
    path.appendChild(title);
    wires.appendChild(path);
  }});

  const defs = document.createElementNS(NS2, 'defs');
  defs.innerHTML = '<marker id="tip" viewBox="0 0 10 10" refX="9" refY="5"' +
    ' markerWidth="6" markerHeight="6" orient="auto-start-reverse">' +
    '<path d="M0,1 L9,5 L0,9 z" fill="#111827"/></marker>';
  wires.prepend(defs);
}}

function highlightWires(id){{
  wires.querySelectorAll('path').forEach(p=>p.classList.remove('hot'));
  (wireOf.get(id) || []).forEach(p=>p.classList.add('hot'));
}}

drawWires();
window.addEventListener('resize', drawWires);
sheet.addEventListener('scroll', ()=>{{ /* линии в потоке страницы, не сдвигаются */ }});

const wiresButton = document.getElementById('wires-toggle');
wiresButton.onclick = ()=>{{
  const hidden = document.body.classList.toggle('hide-wires');
  wiresButton.textContent = hidden ? 'Показать связи' : 'Скрыть связи';
}};

const button = document.getElementById('chi');
button.onclick = ()=>{{
  const hidden = document.body.classList.toggle('hide-chi');
  button.textContent = hidden ? 'Показать маркеры χ' : 'Скрыть маркеры χ';
}};
</script>
</body></html>
"""
