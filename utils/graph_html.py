"""
Экспорт графа угроз в самостоятельную HTML-страницу.

Зачем
-----
Холст Tkinter плохо подходит для схемы из четырёхсот вершин: ширину текста
приходится угадывать, подписи наезжают друг на друга, а мелкий масштаб
читается тяжело. SVG в браузере решает это сразу — текст меряет сам браузер,
масштаб плавный, а страницу можно распечатать в PDF или показать по ссылке.

Страница самодостаточная: ни внешних библиотек, ни интернета. Внутри —
панорама мышью, масштаб колесом, подсветка соседей по клику, боковая панель
со сведениями о компоненте и переключатели слоёв.
"""

from __future__ import annotations

import html
import json
from collections import defaultdict
from typing import Dict, List, Tuple

__all__ = ["build_graph_html", "LEVEL_ORDER_ROWS"]


# Строки блока — как на эталонном графе узла
LEVEL_ORDER_ROWS: List[List[str]] = [
    ["ω", "f", "z", "l", "t", "d", "r", "q"],
    ["i", "w", "p", "v"],
    ["a"],
    ["h"],
]

LEVEL_TITLES = {
    "ω": "Точки входа", "f": "Физический", "z": "Канальный", "l": "Сетевой",
    "t": "Транспортный", "d": "Сеансовый", "r": "Представления",
    "q": "Прикладной", "i": "Драйверы", "w": "Разграничение доступа",
    "p": "Управление файлами", "v": "Управление процессами",
    "a": "Аппаратный", "h": "Пользовательский",
}

# Подписи колонок. Полные названия уровней не помещаются в колонку —
# «Разграничение доступа» шире её, и соседние заголовки слипаются.
# Короткие — те же, что в паспорте безопасности: доступ, файлы, процессы.
LEVEL_SHORT = {
    "w": "Доступ", "p": "Файлы", "v": "Процессы",
}

LEVEL_COLORS = {
    "ω": "#B45309", "f": "#0E7490", "z": "#0891B2", "l": "#0D9488",
    "t": "#4D7C0F", "d": "#A16207", "r": "#C2410C", "q": "#B91C1C",
    "i": "#6D28D9", "w": "#7C3AED", "p": "#8B5CF6", "v": "#7E22CE",
    "a": "#475569", "h": "#0F766E",
}

# Цвета маршрутов УБИ. Синего здесь нет намеренно: синим нарисованы
# связи между узлами, и маршрут такого же оттенка сливался с ними —
# казалось, что к маршруту примешан посторонний кусок.
ROUTE_COLORS = ["#D97706", "#BE123C", "#7C3AED", "#059669",
                "#DB2777", "#B45309"]

# Геометрия SVG. Все размеры удвоены относительно первой версии: на схеме
# из двух сотен вершин подписи при вписывании в окно оказывались нечитаемо
# мелкими. Вместе с размерами удвоены и шрифты в стилях ниже.
COL_W = 256
V_STEP = 124
V_RAD = 30
MAX_PER_COL = 6
ROW_GAP = 156
BLOCK_PAD = 60
BLOCK_GAP_X = 140
BLOCK_GAP_Y = 184
MARGIN = 80
TARGET_RATIO = 1.5


# ===================================================================
# Раскладка
# ===================================================================

def _group_levels(graph, node_id: str) -> Dict[str, List[str]]:
    """Компоненты узла по уровням; точки входа — отдельной колонкой ω."""
    grouped: Dict[str, List[str]] = defaultdict(list)
    for vid in graph.by_node.get(node_id, []):
        vertex = graph.vertices[vid]
        grouped["ω" if vertex.is_entry_point else vertex.level_code].append(vid)
    for ids in grouped.values():
        ids.sort(key=lambda v: graph.vertices[v].identifier)
    return grouped


def _layout_block(grouped: Dict[str, List[str]]
                  ) -> Tuple[Dict[str, Tuple[int, int]], int, int,
                             List[Tuple[str, int, int]]]:
    """Раскладывает один узел. Возвращает позиции, размер и подписи колонок."""
    positions: Dict[str, Tuple[int, int]] = {}
    headers: List[Tuple[str, int, int]] = []      # уровень, x, y
    rows = []

    for levels in LEVEL_ORDER_ROWS:
        present = [lvl for lvl in levels if grouped.get(lvl)]
        if not present:
            continue
        plan, width, height = [], 0, 0
        for lvl in present:
            column = grouped[lvl]
            sub_cols = max(1, -(-len(column) // MAX_PER_COL))
            per_col = -(-len(column) // sub_cols)
            plan.append((lvl, sub_cols, per_col))
            width += sub_cols * COL_W
            height = max(height, per_col * V_STEP)
        rows.append((plan, width, height))

    if not rows:
        return {}, 0, 0, []

    block_w = max(width for _plan, width, _h in rows)
    y = 0
    for plan, width, height in rows:
        x = (block_w - width) // 2
        for lvl, sub_cols, per_col in plan:
            column = grouped[lvl]
            headers.append((lvl, x + (sub_cols * COL_W) // 2, y - 44))
            for index, vid in enumerate(column):
                sub, within = divmod(index, per_col)
                count = min(per_col, len(column) - sub * per_col)
                offset = ((per_col - count) * V_STEP) // 2
                positions[vid] = (x + sub * COL_W + COL_W // 2,
                                  y + offset + within * V_STEP + V_RAD + 12)
            x += sub_cols * COL_W
        y += height + ROW_GAP

    return positions, block_w, y - ROW_GAP + V_RAD, headers


def _layout(graph, board):
    """Раскладывает все узлы сеткой, подбирая пропорции под экран."""
    prepared = []
    for node in board.nodes:
        if not graph.by_node.get(node.id):
            continue
        positions, width, height, headers = _layout_block(
            _group_levels(graph, node.id))
        if positions:
            prepared.append((node.id, node.name, positions, width, height, headers))

    if not prepared:
        return {}, [], (0, 0)

    cell_w = max(item[3] for item in prepared) + BLOCK_PAD * 2 + BLOCK_GAP_X
    cell_h = max(item[4] for item in prepared) + BLOCK_PAD * 2 + BLOCK_GAP_Y

    count = len(prepared)
    best_cols = min(range(1, count + 1),
                    key=lambda cols: abs(
                        (cols * cell_w) / (-(-count // cols) * cell_h) - TARGET_RATIO))

    pos: Dict[str, Tuple[int, int]] = {}
    blocks = []
    for index, (node_id, name, positions, width, height, headers) in enumerate(prepared):
        col, row = index % best_cols, index // best_cols
        ox = MARGIN + col * cell_w + BLOCK_PAD
        oy = MARGIN + row * cell_h + BLOCK_PAD + 52
        for vid, (x, y) in positions.items():
            pos[vid] = (ox + x, oy + y)
        blocks.append({
            "id": node_id, "name": name,
            "x": ox - BLOCK_PAD, "y": oy - BLOCK_PAD - 44,
            "w": width + BLOCK_PAD * 2, "h": height + BLOCK_PAD * 2 + 44,
            "headers": [(lvl, ox + hx, oy + hy) for lvl, hx, hy in headers],
        })

    rows_count = -(-count // best_cols)
    size = (MARGIN * 2 + best_cols * cell_w, MARGIN * 2 + rows_count * cell_h)
    return pos, blocks, size


# ===================================================================
# Сборка страницы
# ===================================================================

def _esc(text: str) -> str:
    return html.escape(str(text), quote=True)


def _ident_size(identifier: str) -> int:
    """Размер шрифта идентификатора внутри кружка.

    У точек входа идентификатор длинный — «f1.1.1/а14.1», — и обычным
    кеглем он вылезает за окружность. Подбираем размер так, чтобы строка
    уместилась в диаметр; ширина знака у Segoe UI около 0,55 кегля.
    """
    length = max(1, len(identifier))
    return max(8, min(19, int((V_RAD * 2 - 10) / (length * 0.55))))


def _ident_y(identifier: str) -> int:
    """Базовая линия идентификатора — по центру кружка при любом кегле."""
    return _ident_size(identifier) // 2 + 1


def _clean(name: str) -> str:
    """Убирает служебный CPE-суффикс «||vendor|product|version».

    Он нужен только для поиска уязвимостей, на схеме мешает.
    """
    return str(name).split("||")[0].strip().rstrip("- ").strip()


def _orthogonal_path(start: Tuple[int, int], end: Tuple[int, int],
                     channel_use: Dict[Tuple[int, int], int],
                     channel_total: Dict[Tuple[int, int], int],
                     wide: bool = False) -> str:
    """Строит ортогональный маршрут ребра: горизонталь — вертикаль — горизонталь.

    Прямые диагонали между двумя сотнями вершин превращаются в кашу.
    Ортогональная разводка, как на печатной плате, читается гораздо лучше:
    линия выходит из вершины вбок, идёт по вертикальному каналу между
    колонками и входит в цель тоже сбоку.

    Чтобы линии одного канала не легли друг на друга, каждой достаётся
    своё смещение внутри канала. Углы скругляются.

    Args:
        start: координаты вершины-источника
        end: координаты вершины-цели
        channel_use: счётчик занятости каналов, общий на всю схему
        channel_total: сколько рёбер всего придётся на каждый канал —
            по нему дорожки раздаются так, чтобы линии не сливались
        wide: шире разносить — для заметных линий между узлами и маршрутов

    Returns:
        Значение атрибута d для <path>
    """
    x1, y1 = start
    x2, y2 = end
    gap = V_RAD + 5          # выходим за край кружка, а не из центра

    # Одна колонка — простая вертикаль
    if abs(x1 - x2) < 4:
        step = gap if y2 > y1 else -gap
        return f"M{x1},{y1 + step} L{x2},{y2 - step}"

    # Одна строка — простая горизонталь
    if abs(y1 - y2) < 4:
        step = gap if x2 > x1 else -gap
        return f"M{x1 + step},{y1} L{x2 - step},{y2}"

    # Разные колонки: вертикальный канал между ними.
    #
    # Каждому ребру достаётся собственная дорожка внутри канала. Раньше
    # дорожек было семь и они шли по кругу, поэтому в плотных местах
    # десятки линий ложились одна на другую и читались как одна широкая
    # шина — разобрать, что с чем соединено, было нельзя. Теперь дорожки
    # раздаются по числу рёбер в канале: сколько линий, столько и мест.
    key = (round(min(x1, x2)), round(max(x1, x2)))
    slot = channel_use[key]
    channel_use[key] += 1
    total = max(1, channel_total.get(key, 1))
    spread = 30 if wide else 16

    # Ширина канала ограничена расстоянием между колонками: если линий
    # больше, чем помещается, они уплотняются, но всё равно не сливаются
    room = max(40.0, abs(x2 - x1) - 2 * gap - 24)
    step = min(float(spread), room / total)
    offset = (slot - (total - 1) / 2) * step

    sx = x1 + gap if x2 > x1 else x1 - gap
    ex = x2 - gap if x2 > x1 else x2 + gap
    mid = (sx + ex) / 2 + offset
    # Канал должен остаться между концами, иначе линия пойдёт назад
    low, high = min(sx, ex), max(sx, ex)
    mid = max(low + 12, min(high - 12, mid))

    dx_in = 1 if mid > sx else -1
    dx_out = 1 if ex > mid else -1
    dy = 1 if y2 > y1 else -1
    corner = min(18.0, abs(mid - sx) / 2, abs(ex - mid) / 2,
                 abs(y2 - y1) / 2)

    return (f"M{sx:.0f},{y1:.0f} "
            f"L{mid - dx_in * corner:.0f},{y1:.0f} "
            f"Q{mid:.0f},{y1:.0f} {mid:.0f},{y1 + dy * corner:.0f} "
            f"L{mid:.0f},{y2 - dy * corner:.0f} "
            f"Q{mid:.0f},{y2:.0f} {mid + dx_out * corner:.0f},{y2:.0f} "
            f"L{ex:.0f},{y2:.0f}")


def build_graph_html(graph, board,
                     title: str = "Общий граф угроз",
                     standalone: bool = True) -> str:
    """Собирает самостоятельную HTML-страницу с графом угроз.

    Маршруты УБИ страница считает сама: внутрь вкладывается список
    смежности, а волновой алгоритм повторён на JavaScript. Поэтому точку
    входа и цель можно выбирать прямо в браузере, не возвращаясь
    в приложение и не перестраивая файл.

    Args:
        graph: TopologyGraph — граф компонентов всей топологии
        board: схема сети (нужен порядок узлов и их имена)
        title: заголовок страницы
        standalone: целая страница (True) или фрагмент для встраивания

    Returns:
        Готовый HTML одной строкой
    """
    pos, blocks, (width, height) = _layout(graph, board)

    parts: List[str] = []

    # --- Рамки узлов ---
    for block in blocks:
        parts.append(
            f'<rect class="block" x="{block["x"]}" y="{block["y"]}" '
            f'width="{block["w"]}" height="{block["h"]}" rx="24"/>'
            f'<text class="block-title" x="{block["x"] + 26}" '
            f'y="{block["y"] + 40}">{_esc(block["name"])}</text>')
        for lvl, hx, hy in block["headers"]:
            parts.append(
                f'<text class="lvl" x="{hx}" y="{hy}" '
                f'fill="{LEVEL_COLORS.get(lvl, "#64748B")}">'
                f'{_esc(LEVEL_SHORT.get(lvl, LEVEL_TITLES.get(lvl, lvl)))}</text>')

    # --- Рёбра ---
    drawn = set()
    edges_intra, edges_cross = [], []
    channel_use: Dict[Tuple[int, int], int] = defaultdict(int)

    # Сначала считаем, сколько рёбер придётся на каждый вертикальный канал:
    # без этого нельзя раздать каждой линии свою дорожку, а без дорожек
    # линии в плотных местах сливаются в одну широкую полосу
    channel_total: Dict[Tuple[int, int], int] = defaultdict(int)
    counted = set()
    for source, targets in graph.adjacency.items():
        if source not in pos:
            continue
        for target in targets:
            if target not in pos:
                continue
            key = (source, target) if source < target else (target, source)
            if key in counted:
                continue
            counted.add(key)
            x1, _y1 = pos[source]
            x2, _y2 = pos[target]
            if abs(x1 - x2) >= 4:
                channel_total[(round(min(x1, x2)), round(max(x1, x2)))] += 1

    # Каждое ребро получает имена концов. Маршрут в браузере не рисуется
    # заново — страница находит уже готовые пути по этим именам и копирует
    # их в верхний слой. Иначе пришлось бы повторять на JavaScript всю
    # ортогональную разводку с распределением по каналам.
    for source, targets in graph.adjacency.items():
        if source not in pos:
            continue
        node_a = graph.vertices[source].node_id
        for target in targets:
            if target not in pos:
                continue
            key = (source, target) if source < target else (target, source)
            if key in drawn:
                continue
            drawn.add(key)

            crosses = graph.vertices[target].node_id != node_a
            path = _orthogonal_path(pos[source], pos[target], channel_use,
                                    channel_total, wide=crosses)
            svg_edge = (f'<path d="{path}" class="{{cls}}" '
                        f'data-a="{_esc(key[0])}" data-b="{_esc(key[1])}"/>')
            (edges_cross if crosses else edges_intra).append(
                svg_edge.format(cls="cross" if crosses else "intra"))

    parts.append(f'<g id="intra">{"".join(edges_intra)}</g>')
    parts.append(f'<g id="cross">{"".join(edges_cross)}</g>')
    # Слой подсветки маршрута заполняет браузер
    parts.append('<g id="routes"></g>')

    # --- Вершины ---
    nodes_svg = []
    for vid, (x, y) in pos.items():
        vertex = graph.vertices[vid]
        level = "ω" if vertex.is_entry_point else vertex.level_code
        colour = LEVEL_COLORS.get(level, "#64748B")
        transit_only = vertex.is_transit and not vertex.is_target
        clean = _clean(vertex.name)
        label = clean if len(clean) <= 26 else clean[:25] + "…"

        nodes_svg.append(
            f'<g class="v" data-id="{_esc(vid)}" '
            f'data-nid="{_esc(vertex.node_id)}" '
            f'data-node="{_esc(vertex.node_name)}" '
            f'data-name="{_esc(clean)}" '
            f'data-ident="{_esc(vertex.identifier)}" '
            f'data-level="{_esc(LEVEL_TITLES.get(level, level))}" '
            f'data-role="{_esc(vertex.role)}" '
            f'data-type="{_esc(vertex.component_type)}" '
            f'transform="translate({x},{y})">'
            f'<circle r="{V_RAD}" fill="#FFFFFF" stroke="{colour}" '
            f'stroke-width="4.6"{" stroke-dasharray=\"5 3\"" if transit_only else ""}/>'
            f'<text class="ident" y="{_ident_y(vertex.identifier)}" '
            f'font-size="{_ident_size(vertex.identifier)}">'
            f'{_esc(vertex.identifier)}</text>'
            f'<text class="name" y="{V_RAD + 30}">{_esc(label)}</text>'
            + f'<text class="chi" y="{V_RAD + 54}"></text>'
            + f'<title>{_esc(vertex.node_name)} · {_esc(clean)}\n'
              f'{_esc(vertex.identifier)} · {_esc(vertex.role)}</title>'
            f'</g>')
    parts.append(f'<g id="nodes">{"".join(nodes_svg)}</g>')

    stats = (f'узлов {len(blocks)} · вершин {len(graph.vertices)} · '
             f'рёбер {graph.edge_count}')

    # Граф для страницы: волновой алгоритм считается в браузере, поэтому
    # список смежности нужен целиком. Ключи короткие — на двух сотнях
    # вершин длинные имена полей заметно раздувают файл.
    data = {
        "adj": {vid: [t for t in targets if t in pos]
                for vid, targets in graph.adjacency.items() if vid in pos},
        "ent": [[vid, f"{graph.vertices[vid].node_name} · "
                      f"{_clean(graph.vertices[vid].name)}"]
                for vid in graph.entry_points if vid in pos],
        "col": ROUTE_COLORS,
    }

    template = _PAGE if standalone else _FRAGMENT
    return template.format(
        title=_esc(title), stats=_esc(stats),
        width=width, height=height,
        svg="".join(parts),
        graph_data=json.dumps(data, ensure_ascii=False, separators=(",", ":")),
    )


# ===================================================================
# Шаблон страницы
# ===================================================================

_STYLE = """<title>{title}</title>
<style>
/* Схема всегда светлая, независимо от темы системы: это технический
   чертёж, его печатают и вставляют в документ, а тёмная подложка делает
   цвета уровней нечитаемыми и съедает тонер при печати. */
:root {{
  --paper:#FFFFFF; --surface:#FFFFFF; --ink:#111827; --muted:#4B5563;
  --rule:#D6DCE3; --faint:#E6EAEF; --accent:#0B5D6B; --panel:#F7F9FB;
  color-scheme:light;
}}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--paper); color:var(--ink);
  font:14px/1.5 "Segoe UI",system-ui,sans-serif; overflow:hidden; }}
header {{ display:flex; align-items:center; gap:18px; flex-wrap:wrap;
  padding:10px 18px; background:var(--panel);
  border-bottom:1px solid var(--rule); }}
h1 {{ font-size:16px; margin:0; font-weight:600; }}
.stats {{ color:var(--muted); font-size:13px; }}
label {{ display:inline-flex; align-items:center; gap:6px;
  font-size:13px; color:var(--muted); cursor:pointer; }}
button {{ font:inherit; font-size:13px; padding:4px 12px; cursor:pointer;
  border:1px solid var(--rule); border-radius:6px;
  background:var(--surface); color:var(--ink); }}
button:hover {{ border-color:var(--accent); }}
#bar {{ display:flex; align-items:center; gap:10px; flex-wrap:wrap;
  padding:8px 18px; background:var(--surface);
  border-bottom:1px solid var(--rule); }}
#bar label {{ color:var(--ink); }}
select {{ font:inherit; font-size:13px; padding:4px 8px; max-width:420px;
  border:1px solid var(--rule); border-radius:6px;
  background:var(--surface); color:var(--ink); }}
select:hover {{ border-color:var(--accent); }}
.muted {{ color:var(--muted); }}
main {{ display:flex; height:calc(100vh - 92px); }}
#stage {{ flex:1; overflow:hidden; cursor:grab; background:var(--paper); }}
#stage.drag {{ cursor:grabbing; }}
aside {{ width:320px; border-left:1px solid var(--rule);
  background:var(--panel); padding:16px; overflow:auto; }}
aside h3 {{ font-size:13px; margin:0 0 10px; text-transform:uppercase;
  letter-spacing:.06em; color:var(--muted); }}
aside dl {{ margin:0 0 18px; }}
aside dt {{ font-size:11px; color:var(--muted); margin-top:9px; }}
aside dd {{ margin:2px 0 0; font-size:13px; word-break:break-word; }}
.routes {{ list-style:none; padding:0; margin:0; font-size:12.5px; }}
.routes li {{ padding:5px 0; border-bottom:1px solid var(--rule); }}
.routes li.pick {{ cursor:pointer; padding-left:6px; border-radius:5px; }}
.routes li.pick:hover {{ background:#EFF4F6; }}
.routes li.pick.on {{ background:#E4EEF1; font-weight:600;
  box-shadow:inset 3px 0 0 var(--accent); }}
.routes li.hint {{ border:0; font-size:11.5px; padding-top:8px; }}
.dot {{ display:inline-block; width:9px; height:9px; border-radius:50%;
  margin-right:7px; vertical-align:middle; }}
svg {{ display:block; }}
#routes path {{ fill:none; stroke-linejoin:round; stroke-linecap:round; }}
.block {{ fill:#FCFDFE; stroke:#C3CBD4; stroke-width:2.8;
  stroke-dasharray:14 10; }}
.block-title {{ font-size:28px; font-weight:600; fill:var(--ink); }}
.lvl {{ font-size:22px; font-weight:700; text-anchor:middle;
  letter-spacing:.02em; }}
/* Линии чёрные: серые на светлом фоне почти не читались, а разобрать
   схему нужно именно по связям. Связи между узлами — синие и толще:
   это единственные рёбра, выводящие угрозу за пределы узла. */
.intra {{ fill:none; stroke:#111827; stroke-width:1.5; opacity:.85;
  stroke-linejoin:round; stroke-linecap:round; }}
.cross {{ fill:none; stroke:#1D4ED8; stroke-width:5.2;
  stroke-linejoin:round; stroke-linecap:round; }}
/* Связи выбранной вершины — красным, как на схеме ЭМВОС */
.intra.hot, .cross.hot {{ stroke:#DC2626 !important; stroke-width:4;
  opacity:1; }}
.ident {{ font-size:19px; font-weight:600; text-anchor:middle; fill:var(--ink); }}
.name {{ font-size:21px; text-anchor:middle; fill:var(--muted); }}
.chi {{ font-size:20px; font-weight:700; text-anchor:middle; fill:#B45309; }}
.v {{ cursor:pointer; }}
.v:hover circle {{ stroke-width:8; }}
.v.sel circle {{ stroke:#DC2626 !important; stroke-width:9; }}
.v.dim {{ opacity:.16; }}
path.dim {{ opacity:.05; }}
body.hide-intra #intra {{ display:none; }}
</style>"""

_BODY = """<header>
  <h1>{title}</h1><span class="stats">{stats}</span>
  <label><input type="checkbox" id="ti" checked> связи внутри узлов</label>
  <label><input type="checkbox" id="tc" checked> связи между узлами</label>
  <button id="fit">Вписать</button><button id="reset">Сбросить</button>
</header>
<div id="bar">
  <label for="entry">Маршрут из точки входа ω:</label>
  <select id="entry"><option value="">— не показывать —</option></select>
  <span id="hint" class="stats">выберите точку входа, затем щёлкните вершину — построится маршрут до неё</span>
</div>
<main>
  <div id="stage">
    <svg id="svg" width="100%" height="100%" viewBox="0 0 {width} {height}">
      <g id="world">{svg}</g>
    </svg>
  </div>
  <aside>
    <h3>Компонент</h3>
    <dl id="info"><dd class="muted">Щёлкните вершину графа</dd></dl>
    <h3>Маршруты УБИ</h3>
    <ul class="routes" id="routelist"><li class="muted">Точка входа не выбрана</li></ul>
  </aside>
</main>
<script>
const G = {graph_data};
const svg=document.getElementById('svg'), world=document.getElementById('world'),
      stage=document.getElementById('stage'), info=document.getElementById('info'),
      routeLayer=document.getElementById('routes'),
      routeList=document.getElementById('routelist'),
      entrySel=document.getElementById('entry');
const W={width}, H={height};

/* ---------- панорама и масштаб ---------- */
let s=1, tx=0, ty=0;
function apply(){{ world.setAttribute('transform',
  'translate('+tx+','+ty+') scale('+s+')'); }}
function view(scale, centred){{ const r=stage.getBoundingClientRect();
  s=scale; tx=centred?(r.width-W*s)/2:60; ty=centred?(r.height-H*s)/2:60;
  svg.setAttribute('viewBox','0 0 '+r.width+' '+r.height); apply(); }}
function fitScale(){{ const r=stage.getBoundingClientRect();
  return Math.min(r.width/W, r.height/H)*0.98; }}
function fit(){{ view(fitScale(), true); }}
/* Стартовый вид не сжимает схему целиком: на двух сотнях вершин это даёт
   такой масштаб, что подписи не прочитать. Открываем не мельче 60 % и
   даём осмотреть панорамой, а кнопка «Вписать» показывает всё сразу. */
function start(){{ view(Math.max(fitScale(), 0.6), fitScale() >= 0.6); }}
window.addEventListener('resize', ()=>{{ const r=stage.getBoundingClientRect();
  svg.setAttribute('viewBox','0 0 '+r.width+' '+r.height); apply(); }});
document.getElementById('fit').onclick=fit;

stage.addEventListener('wheel', e=>{{ e.preventDefault();
  const r=stage.getBoundingClientRect(), mx=e.clientX-r.left, my=e.clientY-r.top;
  const k=e.deltaY<0?1.12:1/1.12, ns=Math.max(0.05,Math.min(8,s*k));
  tx=mx-(mx-tx)*(ns/s); ty=my-(my-ty)*(ns/s); s=ns; apply(); }}, {{passive:false}});

let drag=null, moved=false;
stage.addEventListener('mousedown', e=>{{ drag={{x:e.clientX-tx,y:e.clientY-ty}};
  moved=false; stage.classList.add('drag'); }});
window.addEventListener('mousemove', e=>{{ if(!drag) return; moved=true;
  tx=e.clientX-drag.x; ty=e.clientY-drag.y; apply(); }});
window.addEventListener('mouseup', ()=>{{ drag=null; stage.classList.remove('drag'); }});

document.getElementById('ti').onchange=e=>
  document.body.classList.toggle('hide-intra', !e.target.checked);
document.getElementById('tc').onchange=e=>
  document.getElementById('cross').style.display=e.target.checked?'':'none';

/* ---------- индексы ---------- */
const verts=[...document.querySelectorAll('.v')];
const vertOf={{}}, chiOf={{}};
verts.forEach(v=>{{ vertOf[v.dataset.id]=v;
  chiOf[v.dataset.id]=v.querySelector('.chi'); }});

/* Пути рёбер, по паре концов. Маршрут не рисуется заново: страница
   находит готовый путь и копирует его в верхний слой — так подсветка
   ложится ровно на линию и не требует повторять разводку каналов. */
const edgeOf={{}};
[...document.querySelectorAll('#intra path,#cross path')].forEach(p=>{{
  edgeOf[p.dataset.a+'\u0000'+p.dataset.b]=p;
}});
function edgeBetween(a,b){{
  return edgeOf[a+'\u0000'+b] || edgeOf[b+'\u0000'+a];
}}

/* ---------- волновой алгоритм (алгоритм Ли) ---------- */
/* Тот же обход, что в models/wave.py: фронт волны шаг за шагом, у каждой
   вершины запоминаются все предшественники на кратчайшем пути. */
function propagate(entry){{
  const dist={{}}, preds={{}};
  dist[entry]=0; preds[entry]=[];
  let frontier=[entry];
  while(frontier.length){{
    const next=[];
    for(const v of frontier){{
      const d=dist[v]+1;
      for(const t of (G.adj[v]||[])){{
        if(!(t in dist)){{ dist[t]=d; preds[t]=[v]; next.push(t); }}
        else if(dist[t]===d){{ preds[t].push(v); }}
      }}
    }}
    frontier=next;
  }}
  return {{dist:dist, preds:preds}};
}}
function restoreRoute(field, target){{
  if(!(target in field.dist)) return [];
  const path=[target]; let cur=target;
  while(field.preds[cur] && field.preds[cur].length){{
    cur=field.preds[cur][0]; path.push(cur);
  }}
  return path.reverse();
}}

/* ---------- отрисовка маршрутов ---------- */
let field=null, entryId='', selected='';

function clearRoutes(){{
  routeLayer.replaceChildren();
  document.body.classList.remove('solo');
  verts.forEach(v=>{{ v.classList.remove('on-route', 'dim');
    chiOf[v.dataset.id].textContent=''; }});
  allEdges.forEach(e=>e.classList.remove('dim'));
}}

/* Номер маршрута, выбранного в списке. Когда задан, на схеме остаётся
   только он: на восьми узлах маршрутов бывает под десяток, и вместе они
   закрывают половину схемы — разобрать отдельный путь становится нельзя. */
let soloRoute=null;

function drawRoutes(routes){{
  clearRoutes();
  const marks={{}};
  const shown = (soloRoute===null) ? routes
                                   : routes.filter((_r,i)=>i===soloRoute);

  /* Когда выбран один маршрут, остальную схему приглушаем: иначе путь
     теряется среди пяти сотен рёбер, а ради того его и выбирали */
  const solo = soloRoute!==null;
  document.body.classList.toggle('solo', solo);
  const onPath = new Set();
  if(solo) shown.forEach(r=>r.path.forEach(vid=>onPath.add(vid)));
  shown.forEach((r)=>{{
    const i = routes.indexOf(r);
    const colour=G.col[i % G.col.length];
    r.path.forEach((vid,step)=>{{
      (marks[vid]=marks[vid]||[]).push('('+r.name+'.'+(step+1)+')');
      vertOf[vid].classList.add('on-route');
      if(step){{
        const edge=edgeBetween(r.path[step-1], vid);
        if(edge){{ const copy=edge.cloneNode();
          copy.removeAttribute('class');
          copy.setAttribute('stroke', colour);
          copy.setAttribute('stroke-width', '8');
          routeLayer.appendChild(copy); }}
      }}
    }});
  }});
  for(const vid in marks) chiOf[vid].textContent=marks[vid].join('');

  if(solo){{
    verts.forEach(v=>{{
      if(!onPath.has(v.dataset.id)) v.classList.add('dim');
    }});
    allEdges.forEach(e=>{{
      // ребро остаётся ярким, только если оба его конца на маршруте
      if(!(onPath.has(e.dataset.a) && onPath.has(e.dataset.b)))
        e.classList.add('dim');
    }});
  }}

  routeList.innerHTML = routes.length ? routes.map((r,i)=>{{
    const last=vertOf[r.path[r.path.length-1]].dataset;
    const on = (soloRoute===i) ? ' class="pick on"' : ' class="pick"';
    return '<li'+on+' data-route="'+i+'">'
      + '<span class="dot" style="background:'+G.col[i % G.col.length]+
      '"></span><b>'+r.name+'</b> — '+r.path.length+' шагов, до '+
      esc(last.node)+' · '+esc(last.name)+'</li>';
  }}).join('')
    + (routes.length>1 ? '<li class="muted hint">'
        + (soloRoute===null ? 'щёлкните маршрут, чтобы оставить только его'
                            : 'щёлкните ещё раз, чтобы показать все')
        + '</li>' : '')
    : '<li class="muted">Маршрут не найден</li>';

  routeList.querySelectorAll('.pick').forEach(item=>{{
    item.onclick = ()=>{{
      const number = Number(item.dataset.route);
      soloRoute = (soloRoute===number) ? null : number;
      drawRoutes(routes);
    }};
  }});
}}

function esc(t){{ const d=document.createElement('div');
  d.textContent=t; return d.innerHTML; }}

/* Без выбранной цели показываем по одному маршруту на узел — до самой
   дальней его вершины, в порядке удаления от точки входа. Это те же
   χ1…χN, что на эталонной схеме. */
function autoRoutes(){{
  const deepest={{}};
  for(const vid in field.dist){{
    const nid=vertOf[vid].dataset.nid;
    if(vid===entryId) continue;
    if(!(nid in deepest) || field.dist[vid]>field.dist[deepest[nid]])
      deepest[nid]=vid;
  }}
  const targets=Object.values(deepest).sort((a,b)=>field.dist[a]-field.dist[b]);
  return targets.map((t,i)=>({{name:'χ'+(i+1), path:restoreRoute(field,t)}}))
                .filter(r=>r.path.length>1);
}}

function refresh(){{
  soloRoute=null;      // новая точка входа или цель — маршруты другие
  if(!field){{ clearRoutes();
    routeList.innerHTML='<li class="muted">Точка входа не выбрана</li>';
    return; }}
  if(selected && selected in field.dist && selected!==entryId){{
    drawRoutes([{{name:'χ1', path:restoreRoute(field, selected)}}]);
  }} else {{
    drawRoutes(autoRoutes());
  }}
}}

/* ---------- выбор точки входа ---------- */
G.ent.forEach(e=>{{ const o=document.createElement('option');
  o.value=e[0]; o.textContent=e[1]; entrySel.appendChild(o); }});
entrySel.onchange=()=>{{ entryId=entrySel.value;
  field=entryId?propagate(entryId):null; refresh(); }};

/* ---------- выбор вершины ---------- */
function clearSel(){{ verts.forEach(v=>v.classList.remove('sel'));
  allEdges.forEach(e=>e.classList.remove('hot')); }}

/* Связи выбранной вершины — красным: на схеме в тысячу рёбер иначе
   не видно, с чем именно соединён компонент */
const allEdges=[...document.querySelectorAll('#intra path,#cross path')];
function highlightEdges(id){{
  allEdges.forEach(e=>{{
    e.classList.toggle('hot', e.dataset.a===id || e.dataset.b===id);
  }});
}}
verts.forEach(v=>v.addEventListener('click', ev=>{{ ev.stopPropagation();
  if(moved) return;
  clearSel(); v.classList.add('sel');
  selected=v.dataset.id;
  highlightEdges(selected);
  const d=v.dataset, rows=[['Узел',d.node],['Идентификатор',d.ident],
    ['Наименование',d.name],['Уровень',d.level],['Роль',d.role||'—'],
    ['Тип',d.type]];
  if(field) rows.push(['Шагов от ω',
    (d.id in field.dist)?field.dist[d.id]:'не достижимо']);
  info.innerHTML=rows.map(r=>'<dt>'+esc(r[0])+'</dt><dd>'+esc(String(r[1]))+'</dd>').join('');
  refresh();
}}));

document.getElementById('reset').onclick=()=>{{ clearSel(); selected='';
  info.innerHTML='<dd class="muted">Щёлкните вершину графа</dd>'; refresh(); }};

start();
</script>
"""

# Фрагмент — для встраивания (артефакт, отчёт). Целая страница — для файла,
# который открывается в браузере и печатается в PDF.
_FRAGMENT = _STYLE + _BODY

_DOC_HEAD = (
    '<!doctype html>\n'
    '<html lang="ru"><head><meta charset="utf-8">\n'
    '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
)

_PAGE = _DOC_HEAD + _STYLE + "</head><body>" + _BODY + "</body></html>\n"
