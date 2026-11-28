"""
Экспорт графа угроз одного узла в самостоятельную HTML-страницу.

Чем отличается от общего графа
------------------------------
`utils/graph_html.py` рисует всю топологию: узлы блоками, между ними
физические связи. Здесь — один узел крупным планом, по эталону
Grafy_1_ARM.jpg: вершины-компоненты по уровням, рёбра с типами угроз
и метки ЦО/ТрО по легенде плаката.

Раскладка повторяет эталон
--------------------------
    ряд 0   ω → f → z → l → t → d → r → q     стек ЭМВОС, без разрывов
    ряд 1   i · w · p · v          подсистемы ядра ОС, под сетевым блоком
            a                      сетевые приложения, под прикладным
    ряд 2   h₁ h₂ …                аппаратный уровень, горизонтально
    ряд 3   u₁ u₂ …                пользовательский уровень, горизонтально

Обозначения с плаката
---------------------
Сплошной кружок — целевой объект (ЦО), пунктирный — транзитный (ТрО).
Роль определяется структурой графа, а не тем, нашлись ли уязвимости:
ТрО — у вершины есть исходящие рёбра, ЦО — вершина не точка входа.
См. `ThreatGraph.roles()`.

Что считает браузер, а что Python
---------------------------------
Страница отвечает за показ: подсветку соседей, панель компонента, масштаб.
Критичность V по методике ФСТЭК считается в Python — она требует поиска
по базам CVE и БДУ, — и вкладывается в страницу готовыми числами.
"""

from __future__ import annotations

import html
from collections import defaultdict
from typing import Dict, List, Mapping, Tuple

from models.threat_graph import GraphLevel, LEVEL_LABELS, ThreatGraph
from utils.graph_html import wrap_label
from utils.kka_html import script_json

__all__ = ["build_node_graph_html"]


def _level(name: str):
    """Уровень GraphLevel по имени или None, если в модели его нет.

    Модель графа узла может добавлять и переименовывать уровни; страница
    не должна падать на импорте из-за отсутствующего члена перечисления.
    """
    return getattr(GraphLevel, name, None)


def _by_name(table: Dict[str, object]) -> Dict[object, object]:
    """Словарь «имя уровня → значение» в «уровень → значение»."""
    return {_level(name): value for name, value in table.items()
            if _level(name) is not None}


# Место уровня в сетке: (ряд, колонка). Повторяет эталонный граф узла —
# стек ЭМВОС верхней строкой, подсистемы ядра под сетевым блоком.
# Уровень, которого здесь нет, встаёт отдельной строкой внизу (UNKNOWN_ROW)
LAYOUT_MAP: Dict[GraphLevel, Tuple[int, int]] = _by_name({
    "ENTRY_POINT":    (0, 0),
    "PHYSICAL":       (0, 1),
    "DATA_LINK":      (0, 2),
    "NETWORK":        (0, 3),
    "TRANSPORT":      (0, 4),
    "SESSION":        (0, 5),
    "PRESENTATION":   (0, 6),
    "APPLICATION":    (0, 7),
    "DRIVERS":        (1, 2),
    "ACCESS_CONTROL": (1, 3),
    "FILE_SYSTEM":    (1, 4),
    "PROCESS_MGMT":   (1, 5),
    "NET_APPS":       (1, 7),
    "HARDWARE":       (2, 0),
    "USER":           (3, 0),
})
UNKNOWN_ROW = 4

LEVEL_COLORS = _by_name({
    "ENTRY_POINT":    "#B45309",
    "PHYSICAL":       "#0E7490",
    "DATA_LINK":      "#0891B2",
    "NETWORK":        "#0D9488",
    "TRANSPORT":      "#4D7C0F",
    "SESSION":        "#A16207",
    "PRESENTATION":   "#C2410C",
    "APPLICATION":    "#B91C1C",
    "DRIVERS":        "#6D28D9",
    "ACCESS_CONTROL": "#7C3AED",
    "FILE_SYSTEM":    "#8B5CF6",
    "PROCESS_MGMT":   "#7E22CE",
    "NET_APPS":       "#9F1239",
    "HARDWARE":       "#475569",
    "USER":           "#0F766E",
})

# Полосы-заголовки над колонками, как на эталоне: розовая «Точки входа»,
# голубой «Аппаратный», зелёный «Системный уровень», жёлтый «Прикладной».
# Подсистемы ядра, аппаратный и пользовательский уровни идут своими
# полосами ниже.
LEVEL_GROUPS = [
    (title, colour, [lvl for lvl in map(_level, names) if lvl is not None])
    for title, colour, names in (
        ("Точки входа", "#E9C6C6", ["ENTRY_POINT"]),
        ("Аппаратный", "#C3DCEC", ["PHYSICAL"]),
        ("Системный уровень", "#D9E7C6", ["DATA_LINK", "NETWORK",
                                          "TRANSPORT"]),
        ("Прикладной уровень", "#F7F2C4", ["SESSION", "PRESENTATION",
                                           "APPLICATION", "NET_APPS"]),
    )
]

# Уровни, которые идут одной длинной горизонтальной строкой
WIDE_LEVELS = {lvl for lvl in (_level("HARDWARE"), _level("USER"))
               if lvl is not None}


def _level_caption(level) -> str:
    """Подпись уровня; у незнакомого — его имя из перечисления."""
    caption = LEVEL_LABELS.get(level, "")
    if not caption:
        caption = str(getattr(level, "name", level) or "").replace("_", " ")
    return caption.replace("\n", " ")


def _place(level) -> Tuple[int, int]:
    """Ряд и колонка уровня; незнакомый — в отдельный нижний ряд."""
    return LAYOUT_MAP.get(level, (UNKNOWN_ROW, 0))

ROW_BANDS = {
    1: ("", "#D6D2E8"),                       # подсистемы ядра ОС
    2: ("Аппаратный уровень", "#C3DCEC"),
    3: ("Пользовательский уровень", "#DCD0E8"),
    UNKNOWN_ROW: ("Прочие уровни", "#E5E7EB"),
}

# Вершины эталона — светло-персиковые с тонкой тёмной обводкой,
# роль ЦО/ТрО подписана рядом, а не показана типом линии
VERTEX_FILL = "#FCEBDA"
VERTEX_STROKE = "#1F2937"

CRIT_COLORS = {
    "Критический": "#DC2626",
    "Высокий": "#EA580C",
    "Средний": "#CA8A04",
    "Низкий": "#16A34A",
}

# Геометрия. Размеры те же, что в общем графе, — страницы стоят рядом
# и должны выглядеть одинаково.
COL_W = 300
# Шаг по вертикали рассчитан на подпись в две строки под кружком и роль
# ЦО/ТрО над кружком следующей вершины
V_STEP = 156
V_RAD = 30
MAX_PER_COL = 7
ROW_GAP = 150
MARGIN = 90
WIDE_COLS = 6          # вершин в ряд у горизонтальных уровней
BAND_H = 54            # высота цветной полосы группы уровней
NAME_FONT = 21         # кегль подписи под кружком (.name в стилях)
LABEL_CHARS = int((COL_W - 16) / (NAME_FONT * 0.5))


def _esc(text: object) -> str:
    return html.escape(str(text or ""), quote=True)


def _clean(name: str) -> str:
    """Убирает служебный CPE-суффикс из имени компонента."""
    return str(name or "").split("||", 1)[0].strip()


def _ident_size(identifier: str) -> int:
    """Кегль идентификатора внутри кружка — по длине строки."""
    length = max(1, len(identifier))
    return max(8, min(19, int((V_RAD * 2 - 10) / (length * 0.55))))


def _layout(graph: ThreatGraph):
    """Расставляет вершины по сетке уровней и готовит полосы-заголовки.

    Returns:
        позиции вершин, подписи колонок, полосы групп, ширина, высота
    """
    by_level: Dict[GraphLevel, List] = defaultdict(list)
    for vertex in graph.vertices:
        by_level[vertex.level].append(vertex)

    # Колонки нумеруются по присутствующим уровням, а не по месту в LAYOUT_MAP:
    # у большинства узлов нет сеансового и представления, и при жёсткой
    # нумерации прикладной уровень отрывался от транспортного пустотой
    # в три колонки. Стек ЭМВОС на эталоне идёт без разрывов.
    row0 = sorted((_place(level)[1], level)
                  for level in by_level
                  if _place(level)[0] == 0)
    column_of: Dict[GraphLevel, int] = {
        level: index for index, (_col, level) in enumerate(row0)}

    # Подсистемы ядра встают под ближайший слева уровень ЭМВОС — так же,
    # как на эталоне драйверы стоят под канальным и сетевым
    taken = set()
    for original, level in sorted((_place(level)[1], level)
                                  for level in by_level
                                  if _place(level)[0] == 1):
        left = [lvl for col, lvl in row0 if col <= original]
        anchor = column_of[left[-1]] if left else 0
        while anchor in taken:
            anchor += 1
        taken.add(anchor)
        column_of[level] = anchor

    rows: Dict[int, List[Tuple[int, GraphLevel]]] = defaultdict(list)
    for level in by_level:
        row = _place(level)[0]
        rows[row].append((column_of.get(level, 0), level))
    for items in rows.values():
        items.sort()

    positions: Dict[str, Tuple[int, int]] = {}
    headers: List[Tuple[str, int, int, str]] = []
    bands: List[dict] = []
    spans: Dict[GraphLevel, Tuple[int, int]] = {}     # уровень -> x от и до
    # «Точки входа» — и группа, и единственная колонка в ней; подпись
    # колонки в таком случае лишняя
    group_titles = {title for title, _colour, _levels in LEVEL_GROUPS}
    width = 0
    y = MARGIN + BAND_H + 50

    for row in sorted(rows):
        items = rows[row]
        # Аппаратный и пользовательский уровни идут одной длинной строкой:
        # там бывает по два десятка позиций, и в столбик они не читаются
        horizontal = row == UNKNOWN_ROW or all(level in WIDE_LEVELS
                                               for _col, level in items)
        row_height = 0
        band_top = y - BAND_H - 50

        if horizontal:
            line_offset = 0
            for _col, level in items:
                vertices = by_level[level]
                columns = min(len(vertices), WIDE_COLS)
                spans[level] = (MARGIN, MARGIN + columns * COL_W)
                for index, vertex in enumerate(vertices):
                    column, line = index % WIDE_COLS, index // WIDE_COLS
                    positions[vertex.id] = (
                        MARGIN + column * COL_W + COL_W // 2,
                        y + (line_offset + line) * V_STEP + V_RAD + 12)
                lines = -(-len(vertices) // WIDE_COLS)
                # Несколько уровней в одном горизонтальном ряду (такое бывает
                # только в ряду незнакомых уровней) идут друг под другом
                line_offset += lines
                row_height = max(row_height, line_offset * V_STEP)
                width = max(width, MARGIN + columns * COL_W)
        else:
            for col, level in items:
                vertices = by_level[level]
                sub_cols = max(1, -(-len(vertices) // MAX_PER_COL))
                per_col = -(-len(vertices) // sub_cols)
                x = MARGIN + col * COL_W
                spans[level] = (x, x + sub_cols * COL_W)
                caption = _level_caption(level)
                # У подсистем ядра подпись стоит внутри сиреневой полосы,
                # как на эталоне; у стека ЭМВОС — под цветной шапкой группы
                inside = row >= 1
                if caption and caption not in group_titles:
                    headers.append((caption, x + (sub_cols * COL_W) // 2,
                                    band_top + BAND_H // 2 + 9 if inside
                                    else y - 26,
                                    "#111827" if inside
                                    else LEVEL_COLORS.get(level, "#64748B")))
                for index, vertex in enumerate(vertices):
                    sub, within = divmod(index, per_col)
                    count = min(per_col, len(vertices) - sub * per_col)
                    offset = ((per_col - count) * V_STEP) // 2
                    positions[vertex.id] = (x + sub * COL_W + COL_W // 2,
                                            y + offset + within * V_STEP + V_RAD + 12)
                row_height = max(row_height, per_col * V_STEP)
                width = max(width, x + sub_cols * COL_W)

        # Полосы над рядом. У стека ЭМВОС они собираются по группам
        # уровней модели УБИ, у остальных рядов — одна на весь ряд
        if row == 0:
            for title, colour, levels in LEVEL_GROUPS:
                covered = [spans[lvl] for lvl in levels if lvl in spans]
                if not covered:
                    continue
                left = min(a for a, _b in covered)
                right = max(b for _a, b in covered)
                bands.append({"title": title, "colour": colour, "x": left,
                              "y": band_top, "w": right - left})
        else:
            title, colour = ROW_BANDS.get(row, ("", "#E5E7EB"))
            present = [spans[lvl] for _c, lvl in items if lvl in spans]
            if present:
                left = min(a for a, _b in present)
                right = max(b for _a, b in present)
                bands.append({"title": title, "colour": colour, "x": left,
                              "y": band_top, "w": right - left,
                              "full": bool(title)})

        y += row_height + ROW_GAP

    total_width = width + MARGIN
    # Полосы аппаратного, пользовательского уровней и подсистем ядра
    # тянутся во всю ширину схемы — как на эталоне, где они отбивают
    # целый ярус, а не отдельные колонки
    for band in bands:
        if band.get("full"):
            band["x"] = MARGIN
            band["w"] = total_width - MARGIN * 2

    return positions, headers, bands, total_width, y - ROW_GAP + MARGIN


def _orthogonal_path(start: Tuple[int, int], end: Tuple[int, int],
                     channel_use: Dict[Tuple[int, int], int]) -> str:
    """Ортогональная линия между вершинами — как в общем графе.

    Прямые под произвольным углом на схеме из сотни рёбер сливаются
    в паутину, поэтому линия идёт по горизонтали и вертикали, а соседние
    рёбра разводятся по разным каналам.
    """
    x1, y1 = start
    x2, y2 = end
    gap = V_RAD + 5

    if abs(x1 - x2) < 4:
        step = gap if y2 > y1 else -gap
        return f"M{x1},{y1 + step} L{x2},{y2 - step}"

    if abs(y1 - y2) < 4:
        step = gap if x2 > x1 else -gap
        return f"M{x1 + step},{y1} L{x2 - step},{y2}"

    key = (round(min(x1, x2)), round(max(x1, x2)))
    slot = channel_use[key]
    channel_use[key] += 1
    offset = ((slot % 7) - 3) * 26

    sx = x1 + gap if x2 > x1 else x1 - gap
    ex = x2 - gap if x2 > x1 else x2 + gap
    mid = (sx + ex) / 2 + offset
    low, high = min(sx, ex), max(sx, ex)
    mid = max(low + 12, min(high - 12, mid))

    dx_in = 1 if mid > sx else -1
    dx_out = 1 if ex > mid else -1
    dy = 1 if y2 > y1 else -1
    corner = min(18.0, abs(mid - sx) / 2, abs(ex - mid) / 2, abs(y2 - y1) / 2)

    return (f"M{sx:.0f},{y1:.0f} "
            f"L{mid - dx_in * corner:.0f},{y1:.0f} "
            f"Q{mid:.0f},{y1:.0f} {mid:.0f},{y1 + dy * corner:.0f} "
            f"L{mid:.0f},{y2 - dy * corner:.0f} "
            f"Q{mid:.0f},{y2:.0f} {mid + dx_out * corner:.0f},{y2:.0f} "
            f"L{ex:.0f},{y2:.0f}")


def build_node_graph_html(graph: ThreatGraph,
                          assessments: Mapping[str, object] | None = None,
                          title: str = "") -> str:
    """Собирает страницу с графом угроз одного узла.

    Args:
        graph: ThreatGraph — граф компонентов узла
        assessments: оценки критичности по id вершины (FSTECAssessment)
        title: заголовок; по умолчанию имя узла

    Returns:
        Готовый HTML одной строкой
    """
    assessments = assessments or {}
    positions, headers, bands, width, height = _layout(graph)
    roles = graph.roles()

    parts: List[str] = []

    # Полосы групп уровней — как цветные шапки колонок на эталоне
    for band in bands:
        parts.append(
            f'<rect class="band" x="{band["x"]}" y="{band["y"]}" '
            f'width="{band["w"]}" height="{BAND_H}" fill="{band["colour"]}"/>')
        if band["title"]:
            parts.append(
                f'<text class="band-title" x="{band["x"] + band["w"] // 2}" '
                f'y="{band["y"] + BAND_H // 2 + 9}">{_esc(band["title"])}</text>')

    for text, x, y, colour in headers:
        parts.append(f'<text class="lvl" x="{x}" y="{y}" fill="{colour}">'
                     f'{_esc(text)}</text>')

    # Рёбра рисуются до вершин, иначе линии лягут поверх кружков
    channel_use: Dict[Tuple[int, int], int] = defaultdict(int)
    edges_svg = []
    for edge in graph.edges:
        if edge.source_id not in positions or edge.target_id not in positions:
            continue
        path = _orthogonal_path(positions[edge.source_id],
                                positions[edge.target_id], channel_use)
        marks = ",".join(edge.threat_types or [])
        edges_svg.append(
            f'<path class="edge" d="{path}" marker-end="url(#arrow)" '
            f'data-a="{_esc(edge.source_id)}" '
            f'data-b="{_esc(edge.target_id)}"'
            + (f'><title>{_esc(marks)}</title></path>' if marks else '/>'))
    parts.append(f'<g id="edges">{"".join(edges_svg)}</g>')

    vertices_data: Dict[str, dict] = {}
    nodes_svg = []
    for vertex in graph.vertices:
        if vertex.id not in positions:
            continue
        x, y = positions[vertex.id]
        role = roles.get(vertex.id, "")
        # На эталоне все кружки одинаковые, светло-персиковые, а роль ЦО/ТрО
        # подписана рядом. Цветом показываем критичность, если она посчитана:
        # это единственное, чего на бумажном эталоне быть не могло.
        fill = VERTEX_FILL
        stroke = VERTEX_STROKE
        assessment = assessments.get(vertex.id)
        if assessment is not None:
            stroke = CRIT_COLORS.get(getattr(assessment, "level", ""), stroke)
        label = _clean(vertex.label)
        lines = wrap_label(label, LABEL_CHARS)
        short = "".join(
            f'<tspan x="0" dy="{0 if i == 0 else 24}">{_esc(line)}</tspan>'
            for i, line in enumerate(lines))

        item = {
            "l": label,
            "lv": _level_caption(vertex.level),
            "r": role or "—",
            "c": _clean(vertex.component_name),
            "d": vertex.description or "",
        }
        if assessment is not None:
            item["V"] = round(float(getattr(assessment, "V", 0.0) or 0.0), 2)
            item["cl"] = getattr(assessment, "level", "")
            item["cve"] = getattr(assessment, "cve_id", "")
            item["bdu"] = getattr(assessment, "bdu_id", "")
            item["dl"] = getattr(assessment, "deadline", "")
        vertices_data[vertex.id] = item

        nodes_svg.append(
            f'<g class="v" data-id="{_esc(vertex.id)}" '
            f'data-name="{_esc(label)}" '
            f'transform="translate({x},{y})">'
            f'<text class="role" y="{-V_RAD - 12}">{_esc(role)}</text>'
            f'<circle r="{V_RAD}" fill="{fill}" stroke="{stroke}" '
            f'stroke-width="{3 if assessment is None else 5}"/>'
            f'<text class="ident" y="{_ident_size(vertex.id) // 2 + 1}" '
            f'font-size="{_ident_size(vertex.id)}">{_esc(vertex.id)}</text>'
            f'<text class="name" y="{V_RAD + 30}">{short}</text>'
            f'<title>{_esc(vertex.id)} · {_esc(label)}\n{_esc(role)}</title>'
            f'</g>')
    parts.append(f'<g id="nodes">{"".join(nodes_svg)}</g>')

    assessed = sum(1 for item in vertices_data.values() if "V" in item)
    stats = (f"вершин {len(graph.vertices)} · рёбер {len(graph.edges)}"
             + (f" · с оценкой критичности {assessed}" if assessed else ""))

    data = {
        "v": vertices_data,
        "adj": _neighbours(graph),
    }

    return _PAGE.format(
        title=_esc(title or f"Граф угроз — {graph.node_name}"),
        node=_esc(graph.node_name), kind=_esc(graph.node_type),
        stats=_esc(stats), width=width, height=height,
        svg="".join(parts),
        data=script_json(data), label_width=COL_W - 12)


def _neighbours(graph: ThreatGraph) -> Dict[str, List[str]]:
    """Соседи каждой вершины — для подсветки по щелчку."""
    result: Dict[str, List[str]] = defaultdict(list)
    for edge in graph.edges:
        result[edge.source_id].append(edge.target_id)
        result[edge.target_id].append(edge.source_id)
    return result


_PAGE = """<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<style>
/* Схема всегда светлая: это технический чертёж, его печатают и вставляют
   в документ, а тёмная подложка делает цвета уровней нечитаемыми. */
:root {{
  --paper:#FFFFFF; --surface:#FFFFFF; --ink:#111827; --muted:#4B5563;
  --rule:#D6DCE3; --faint:#E6EAEF; --accent:#0B5D6B; --panel:#F7F9FB;
  color-scheme:light;
}}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--paper); color:var(--ink);
  font:14px/1.5 "Segoe UI",system-ui,sans-serif; overflow:hidden; }}
header {{ display:flex; align-items:center; gap:16px; flex-wrap:wrap;
  padding:10px 18px; background:var(--panel);
  border-bottom:1px solid var(--rule); }}
h1 {{ font-size:16px; margin:0; font-weight:600; }}
.stats {{ color:var(--muted); font-size:13px; }}
button {{ font:inherit; font-size:13px; padding:4px 12px; cursor:pointer;
  border:1px solid var(--rule); border-radius:6px;
  background:var(--surface); color:var(--ink); }}
button:hover {{ border-color:var(--accent); }}
main {{ display:flex; height:calc(100vh - 49px); }}
#stage {{ flex:1; overflow:hidden; cursor:grab; background:var(--paper); }}
#stage.drag {{ cursor:grabbing; }}
aside {{ width:330px; border-left:1px solid var(--rule);
  background:var(--panel); padding:16px; overflow:auto; }}
aside h3 {{ font-size:12px; margin:0 0 10px; text-transform:uppercase;
  letter-spacing:.06em; color:var(--muted); }}
dl {{ margin:0 0 18px; }}
dt {{ font-size:11px; color:var(--muted); margin-top:9px; }}
dd {{ margin:2px 0 0; font-size:13px; word-break:break-word; }}
.muted {{ color:var(--muted); }}
.legend {{ font-size:12.5px; color:var(--muted); }}
.legend div {{ padding:3px 0; }}
.legend svg {{ vertical-align:middle; margin-right:7px; }}
svg {{ display:block; }}
.band {{ stroke:#111827; stroke-width:1.4; }}
.band-title {{ font-size:26px; font-weight:700; text-anchor:middle;
  fill:#111827; }}
.lvl {{ font-size:22px; font-weight:700; text-anchor:middle; }}
.role {{ font-size:17px; text-anchor:middle; fill:#374151; font-weight:600; }}
.edge {{ fill:none; stroke:#9AA4B2; stroke-width:2;
  stroke-linejoin:round; stroke-linecap:round; }}
.edge.hi {{ stroke:#DC2626; stroke-width:5; }}
.ident {{ font-weight:600; text-anchor:middle; fill:var(--ink); }}
/* Белая обводка под подписью: стрелки проходят под текстом */
.name {{ font-size:21px; text-anchor:middle; fill:var(--muted);
  paint-order:stroke; stroke:#FFFFFF; stroke-width:6px; stroke-linejoin:round; }}
.v {{ cursor:pointer; }}
.v:hover circle {{ stroke-width:8; }}
.v.sel circle {{ stroke:#DC2626 !important; stroke-width:9; }}
.v.dim {{ opacity:.18; }}
.edge.dim {{ opacity:.08; }}
</style></head><body>
<header>
  <h1>{node}</h1><span class="stats">{kind} · {stats}</span>
  <button id="fit">Вписать</button><button id="reset">Сбросить выделение</button>
  <span class="stats">колесо — масштаб, перетаскивание — панорама</span>
</header>
<main>
  <div id="stage">
    <svg id="svg" width="100%" height="100%" viewBox="0 0 {width} {height}">
      <defs>
        <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5"
                markerWidth="7" markerHeight="7" orient="auto-start-reverse">
          <path d="M0,1 L9,5 L0,9 z" fill="#4B5563"/>
        </marker>
      </defs>
      <g id="world">{svg}</g>
    </svg>
  </div>
  <aside>
    <h3>Компонент</h3>
    <dl id="info"><dd class="muted">Щёлкните вершину графа</dd></dl>
    <h3>Обозначения</h3>
    <div class="legend">
      <div><b>ЦО</b> — целевой объект: по компоненту можно ударить</div>
      <div><b>ТрО</b> — транзитный: угроза проходит через него дальше</div>
      <div><b>ЦО, ТрО</b> — и то и другое</div>
      <div class="muted" style="padding-top:8px">Роль подписана над кружком,
      как на эталонном графе. Обводка окрашивается, если для компонента
      посчитана критичность — по таблице 2 Методики.</div>
    </div>
  </aside>
</main>
<script>
const D = {data};
const svg=document.getElementById('svg'), world=document.getElementById('world'),
      stage=document.getElementById('stage'), info=document.getElementById('info');
const W={width}, H={height};

let s=1, tx=0, ty=0;
function apply(){{ world.setAttribute('transform',
  'translate('+tx+','+ty+') scale('+s+')'); }}
function view(scale, centred){{ const r=stage.getBoundingClientRect();
  s=scale; tx=centred?(r.width-W*s)/2:60; ty=centred?(r.height-H*s)/2:60;
  svg.setAttribute('viewBox','0 0 '+r.width+' '+r.height); apply(); }}
function fitScale(){{ const r=stage.getBoundingClientRect();
  return Math.min(r.width/W, r.height/H)*0.98; }}
function fit(){{ view(fitScale(), true); }}
/* Граф узла умещается на экране целиком: вершин здесь десятки, а не
   сотни, и подписи крупные — при вписывании они остаются читаемыми.
   Крупнее 1:1 не увеличиваем, иначе маленький граф расползается. */
function start(){{ view(Math.min(1, fitScale()), true); }}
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

const verts=[...document.querySelectorAll('.v')];
const edges=[...document.querySelectorAll('.edge')];
function esc(t){{ const d=document.createElement('div'); d.textContent=t;
  return d.innerHTML; }}
function clearSel(){{ verts.forEach(v=>v.classList.remove('sel','dim'));
  edges.forEach(e=>e.classList.remove('hi','dim')); }}

/* Щелчок по вершине приглушает всё, кроме неё и её соседей: на схеме
   в сотню рёбер иначе не видно, с чем компонент связан. */
verts.forEach(v=>v.addEventListener('click', ev=>{{ ev.stopPropagation();
  if(moved) return;
  const id=v.dataset.id, near=new Set(D.adj[id]||[]);
  near.add(id);
  clearSel();
  v.classList.add('sel');
  verts.forEach(o=>{{ if(!near.has(o.dataset.id)) o.classList.add('dim'); }});
  edges.forEach(e=>{{
    const touches = e.dataset.a===id || e.dataset.b===id;
    e.classList.add(touches ? 'hi' : 'dim');
  }});
  const item=D.v[id];
  const rows=[['Идентификатор', id], ['Наименование', item.l],
    ['Уровень', item.lv], ['Роль', item.r]];
  if(item.c) rows.push(['Компонент узла', item.c]);
  if(item.d) rows.push(['Описание', item.d]);
  if('V' in item){{
    rows.push(['Критичность V', item.V+' — '+item.cl]);
    if(item.cve) rows.push(['CVE', item.cve]);
    if(item.bdu) rows.push(['БДУ ФСТЭК', item.bdu]);
    if(item.dl) rows.push(['Срок устранения', item.dl]);
  }}
  info.innerHTML=rows.map(r=>'<dt>'+esc(r[0])+'</dt><dd>'+esc(String(r[1]))+'</dd>').join('');
}}));

document.getElementById('reset').onclick=()=>{{ clearSel();
  info.innerHTML='<dd class="muted">Щёлкните вершину графа</dd>'; }};

/* Подписи под кружками не шире колонки: браузер меряет настоящий шрифт,
   переносит по словам на две строки, не помещающееся — с «…». Полное
   имя — во всплывающей подсказке и в панели справа. */
function fitLabels(){{
  const limit={label_width}, maxLines=2, NSV='http://www.w3.org/2000/svg';
  verts.forEach(v=>{{
    const text=v.querySelector('.name'), full=v.dataset.name||'';
    let spans=[...text.querySelectorAll('tspan')];
    if(!spans.length) return;
    const probe=spans[0];
    const width=t=>{{ probe.textContent=t; return probe.getComputedTextLength(); }};
    const words=full.split(/\\s+/).filter(Boolean);
    const lines=[]; let cur='';
    for(let i=0; i<words.length; i++){{
      const cand=cur ? cur+' '+words[i] : words[i];
      if(width(cand)<=limit){{ cur=cand; continue; }}
      if(cur) lines.push(cur);
      cur=words[i];
      if(lines.length===maxLines-1){{ cur=words.slice(i).join(' '); break; }}
    }}
    lines.push(cur);
    const out=lines.slice(0, maxLines).map(line=>{{
      if(width(line)<=limit) return line;
      let t=line;
      while(t.length>1 && width(t+'…')>limit) t=t.slice(0,-1).trimEnd();
      return t+'…';
    }});
    while(spans.length<out.length){{
      const t=document.createElementNS(NSV, 'tspan');
      t.setAttribute('x', '0'); t.setAttribute('dy', '24');
      text.appendChild(t); spans.push(t);
    }}
    spans.forEach((t, i)=>{{
      if(i<out.length) t.textContent=out[i]; else t.remove(); }});
  }});
}}
fitLabels();
if(document.fonts && document.fonts.ready)
  document.fonts.ready.then(fitLabels);
start();
</script>
</body></html>
"""
