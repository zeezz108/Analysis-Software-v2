"""
Экспорт графа угроз в самостоятельную HTML-страницу.

Зачем
-----
Холст Tkinter плохо подходит для схемы из двух тысяч вершин: ширину текста
приходится угадывать, подписи наезжают друг на друга, а мелкий масштаб
читается тяжело. SVG в браузере решает это сразу — текст меряет сам браузер,
масштаб плавный, а страницу можно распечатать в PDF.

Страница самодостаточная: ни внешних библиотек, ни интернета. Внутри —
панорама мышью и масштаб колесом; справа список узлов и компонентов с
поиском (щелчок — перелёт к узлу с увеличением) и панель «Что показано»:
простыми словами и с образцами пометок объясняется, что нарисовано на
схеме — маршруты угрозы, путь до выбранного компонента или его связи.

Раскладка и разводка рёбер — в utils/graph_layout.py: у каждого ребра своя
точка выхода из кружка и своя дорожка, длинные рёбра идут коридорами между
рядами, связи между узлами — по «улицам» между блоками.
"""

from __future__ import annotations

import html
from typing import Dict, List

from models.kka import entry_origins, firewall_page_data
from utils.graph_layout import (COL_W, LEVEL_ORDER_ROWS, V_RAD, build_scene)
from utils.kka_html import FW_PANEL_CSS, FW_PANEL_JS
from utils.kka_html import script_json

__all__ = ["build_graph_html", "LEVEL_ORDER_ROWS", "wrap_label"]


LEVEL_TITLES = {
    "ω": "Точки входа", "f": "Физический", "z": "Канальный", "l": "Сетевой",
    "t": "Транспортный", "d": "Сеансовый", "r": "Представления",
    "q": "Прикладной", "i": "Драйверы", "w": "Разграничение доступа",
    "p": "Управление файлами", "v": "Управление процессами",
    "a": "Аппаратный", "а": "Аппаратный", "h": "Пользовательский",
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
    "a": "#475569", "а": "#475569", "h": "#0F766E",
}

# Цвета маршрутов УБИ. Синего здесь нет намеренно: синим нарисованы
# связи между узлами, и маршрут такого же оттенка сливался с ними —
# казалось, что к маршруту примешан посторонний кусок.
ROUTE_COLORS = ["#D97706", "#BE123C", "#7C3AED", "#059669",
                "#DB2777", "#B45309"]


# Подпись под кружком: кегль 21 (см. .name в стилях), средняя ширина знака
# у Segoe UI в кириллице около 0,5 кегля. В ширину колонки помещается столько знаков,
# остальное переносится на вторую строку или усекается с «…». Полное имя —
# во всплывающей подсказке. Страница дополнительно меряет подписи сама
# (fitLabels) и укорачивает те, что всё же шире колонки.
NAME_FONT = 21
LABEL_CHARS = int((COL_W - 16) / (NAME_FONT * 0.5))


def wrap_label(text: str, width: int = LABEL_CHARS, lines: int = 2) -> List[str]:
    """Разбивает подпись на строки не длиннее width знаков.

    «Подсистема управления процессами» → ["Подсистема управления",
    "процессами"]. Если не помещается и в lines строк, последняя
    усекается с «…».
    """
    words = str(text).split()
    if not words:
        return [""]
    result: List[str] = []
    current = ""
    for index, word in enumerate(words):
        candidate = f"{current} {word}".strip()
        if len(candidate) <= width:
            current = candidate
            continue
        if current:
            result.append(current)
        current = word
        if len(result) == lines - 1:
            # Последняя строка: всё оставшееся, при нужде с многоточием
            current = " ".join(words[index:])
            break
    result.append(current)
    result = [line if len(line) <= width else line[:width - 1].rstrip() + "…"
              for line in result[:lines]]
    return result


# ===================================================================
# Сборка страницы
# ===================================================================

def _esc(text: str) -> str:
    return html.escape(str(text), quote=True)


def _entry_title(graph, vid: str, origin: str, names: Dict[str, str]) -> str:
    """Подпись точки входа: откуда через неё приходит атака."""
    vertex = graph.vertices[vid]
    title = f"{vertex.node_name} · {_clean(vertex.name)}"
    if origin and origin != vertex.node_id and origin in names:
        title += f" ← {names[origin]}"
    return title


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


def _node_type_ru(node) -> str:
    try:
        from config.node_config import get_node_type_russian
        return get_node_type_russian(node.type)
    except Exception:      # noqa: BLE001 — подпись необязательна
        return str(getattr(node, "type", ""))


def _zone_name(node) -> str:
    zone = getattr(node, "zone", None)
    if zone is None or getattr(zone, "zone_type", "") == "free":
        return "Вне зон"
    return str(getattr(zone, "name", "") or "Вне зон")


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
    scene = build_scene(graph, board)
    pos, blocks = scene.pos, scene.blocks
    width, height = scene.size

    parts: List[str] = []

    # --- Рамки узлов: щелчок по имени — увеличить узел ---
    for block in blocks:
        parts.append(
            f'<g class="blk" data-nid="{_esc(block["id"])}">'
            f'<rect class="block" x="{block["x"]:.0f}" y="{block["y"]:.0f}" '
            f'width="{block["w"]:.0f}" height="{block["h"]:.0f}" rx="24"/>'
            f'<text class="block-title" x="{block["x"] + 26:.0f}" '
            f'y="{block["y"] + 44:.0f}">{_esc(block["name"])}</text></g>')
        for lvl, hx, hy in block["headers"]:
            parts.append(
                f'<text class="lvl" x="{hx:.0f}" y="{hy:.0f}" '
                f'fill="{LEVEL_COLORS.get(lvl, "#64748B")}">'
                f'{_esc(LEVEL_SHORT.get(lvl, LEVEL_TITLES.get(lvl, lvl)))}</text>')

    # --- Рёбра ---
    # Каждое ребро получает имена концов. Маршрут в браузере не рисуется
    # заново — страница находит уже готовые пути по этим именам и копирует
    # их в верхний слой.
    edges_intra, edges_cross = [], []
    for a, b, d, crosses in scene.paths:
        edge = (f'<path d="{d}" class="{"cross" if crosses else "intra"}" '
                f'data-a="{_esc(a)}" data-b="{_esc(b)}"/>')
        (edges_cross if crosses else edges_intra).append(edge)
    parts.append(f'<g id="intra">{"".join(edges_intra)}</g>')
    parts.append(f'<g id="cross">{"".join(edges_cross)}</g>')
    # Слой подсветки: маршруты, связи выбранного компонента, кольца соседей
    parts.append('<g id="routes"></g>')

    # --- Вершины ---
    nodes_svg = []
    for vid, (x, y) in pos.items():
        vertex = graph.vertices[vid]
        level = "ω" if vertex.is_entry_point else vertex.level_code
        colour = LEVEL_COLORS.get(level, "#64748B")
        transit_only = vertex.is_transit and not vertex.is_target
        clean = _clean(vertex.name)
        lines = wrap_label(clean)
        label = "".join(
            f'<tspan x="0" dy="{0 if i == 0 else 24}">{_esc(line)}</tspan>'
            for i, line in enumerate(lines))

        nodes_svg.append(
            f'<g class="v" data-id="{_esc(vid)}" '
            f'data-nid="{_esc(vertex.node_id)}" '
            f'data-node="{_esc(vertex.node_name)}" '
            f'data-name="{_esc(clean)}" '
            f'data-ident="{_esc(vertex.identifier)}" '
            f'data-level="{_esc(LEVEL_TITLES.get(level, level or "—"))}" '
            f'data-lc="{_esc(level)}" '
            f'data-role="{_esc(vertex.role)}" '
            f'data-type="{_esc(vertex.component_type)}" '
            f'transform="translate({x:.1f},{y:.1f})">'
            f'<circle r="{V_RAD}" fill="#FFFFFF" stroke="{colour}" '
            f'stroke-width="4.6"{" stroke-dasharray=\"5 3\"" if transit_only else ""}/>'
            f'<text class="ident" y="{_ident_y(vertex.identifier)}" '
            f'font-size="{_ident_size(vertex.identifier)}">'
            f'{_esc(vertex.identifier)}</text>'
            f'<text class="name" y="{V_RAD + 30}">{label}</text>'
            + f'<text class="chi" y="{V_RAD + 30 + 24 * len(lines)}"></text>'
            + f'<title>{_esc(vertex.node_name)} · {_esc(clean)}\n'
              f'{_esc(vertex.identifier)} · {_esc(vertex.role)}</title>'
            f'</g>')
    parts.append(f'<g id="nodes">{"".join(nodes_svg)}</g>')
    # Значки поверх кружков: номера шагов маршрута, стрелки соседей
    parts.append('<g id="marks"></g>')

    edge_count = len(scene.paths)
    stats = (f'узлов {len(blocks)} · вершин {len(pos)} · '
             f'рёбер {graph.edge_count}')

    # Граф для страницы: волновой алгоритм считается в браузере, поэтому
    # список смежности нужен целиком. Ключи короткие — на двух тысячах
    # вершин длинные имена полей заметно раздувают файл.
    origins = entry_origins(graph, board)
    firewall = firewall_page_data(graph, board)
    names = {node.id: node.name for node in board.nodes}
    drawn = {block["id"] for block in blocks}
    data = {
        "adj": {vid: [t for t in targets if t in pos]
                for vid, targets in graph.adjacency.items() if vid in pos},
        "ent": [[vid, _entry_title(graph, vid, origins.get(vid, ""), names)]
                for vid in graph.entry_points if vid in pos],
        "col": ROUTE_COLORS,
        # Межсетевой экран: откуда приходит атака через точку входа и какие
        # вершины волна из этого узла-источника не проходит
        "org": {vid: origin for vid, origin in origins.items() if vid in pos},
        "blk": firewall["blk"],
        "fw": firewall["fw"],
        # Имена и порядок узлов — для сводки «Межсетевой экран»
        "nm": names,
        "nord": [node.id for node in board.nodes],
        # Список узлов справа: id, имя, тип, зона — в порядке схемы
        "nodes": [[node.id, node.name, _node_type_ru(node), _zone_name(node)]
                  for node in board.nodes if node.id in drawn],
        # Цвета уровней — для образцов в легенде и точек в списке
        "lc": LEVEL_COLORS,
    }

    template = _PAGE if standalone else _FRAGMENT
    return template.format(
        title=_esc(title), stats=_esc(stats),
        width=width, height=height,
        svg="".join(parts),
        graph_data=script_json(data),
        label_width=COL_W - 12,
        edge_count=edge_count,
        fw_css=FW_PANEL_CSS, fw_js=FW_PANEL_JS, script=_SCRIPT,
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
  font:14px/1.5 "Segoe UI",system-ui,sans-serif; overflow:hidden;
  height:100vh; display:flex; flex-direction:column; }}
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
#bar label {{ color:var(--ink); font-size:14px; }}
select {{ font:inherit; font-size:14px; padding:4px 8px; max-width:460px;
  border:1px solid var(--rule); border-radius:6px;
  background:var(--surface); color:var(--ink); }}
select:hover {{ border-color:var(--accent); }}
.muted {{ color:var(--muted); }}
main {{ display:flex; flex:1; min-height:0; }}
#fwbar {{ padding:7px 18px; background:#FFFBEB;
  border-bottom:1px solid #FCD34D; }}
{fw_css}
#stage {{ flex:1; overflow:hidden; cursor:grab; background:var(--paper);
  position:relative; }}
#stage.drag {{ cursor:grabbing; }}
#zoombox {{ position:absolute; right:14px; bottom:14px; display:flex;
  flex-direction:column; gap:6px; }}
#zoombox button {{ width:38px; height:38px; padding:0; font-size:20px;
  line-height:1; box-shadow:0 1px 3px rgba(0,0,0,.12); }}

/* ---------- панель справа ---------- */
aside#side {{ width:clamp(340px, 26vw, 420px); flex:none;
  border-left:1px solid var(--rule); background:var(--panel);
  display:flex; flex-direction:column; min-height:0; font-size:15px; }}
.tabs {{ display:flex; border-bottom:1px solid var(--rule); background:#fff; }}
.tab {{ flex:1; border:0; border-radius:0; padding:11px 8px; font-size:15px;
  font-weight:600; color:var(--muted); background:#fff;
  border-bottom:3px solid transparent; }}
.tab:hover {{ color:var(--ink); }}
.tab.on {{ color:var(--accent); border-bottom-color:var(--accent); }}
.pane {{ flex:1; overflow:auto; padding:14px 16px 24px; }}
.pane[hidden] {{ display:none; }}
aside h3 {{ font-size:13px; margin:18px 0 8px; text-transform:uppercase;
  letter-spacing:.06em; color:var(--muted); }}

/* Список узлов и компонентов */
#search {{ width:100%; font:inherit; font-size:15px; padding:8px 12px;
  border:1px solid #CBD5E1; border-radius:8px; background:#fff; }}
#search:focus {{ outline:2px solid #99C5CC; border-color:var(--accent); }}
.navhint {{ font-size:13px; color:var(--muted); margin:8px 2px 4px; }}
.zone {{ font-size:12.5px; text-transform:uppercase; letter-spacing:.05em;
  color:var(--muted); margin:16px 2px 6px; font-weight:600; }}
.nnode {{ border-radius:8px; }}
.nrow {{ display:flex; align-items:center; gap:6px; padding:5px 6px;
  border-radius:8px; cursor:pointer; }}
.nrow:hover {{ background:#EAF1F3; }}
.nnode.on > .nrow {{ background:#DDECEF; }}
.nexp {{ flex:none; width:28px; height:28px; padding:0;
  border:1px solid #CBD5E1; border-radius:6px; background:#fff;
  color:var(--ink); font-size:13px; }}
.nexp:hover {{ background:#D7E3E7; }}
.whole {{ margin:2px 0 4px; font-size:14px; padding:6px 12px;
  color:var(--accent); border-color:#99C5CC; }}
.nname {{ flex:1; min-width:0; }}
.nname b {{ font-weight:600; }}
.ntype {{ display:block; font-size:12.5px; color:var(--muted); }}
.ncomps {{ margin:2px 0 8px 32px; border-left:2px solid #E2E7EC;
  padding-left:8px; }}
.nlvl {{ font-size:12.5px; font-weight:700; margin:8px 0 2px; }}
.ncomp {{ display:flex; gap:8px; align-items:baseline; padding:3px 6px;
  border-radius:6px; cursor:pointer; font-size:14px; }}
.ncomp:hover {{ background:#EAF1F3; }}
.ncomp.on {{ background:#DDECEF; font-weight:600; }}
.ncomp .nid {{ color:var(--muted); font-size:12.5px; min-width:44px; }}
mark {{ background:#FDE68A; color:inherit; border-radius:2px; }}

/* Карточка: что показано на схеме */
.cname {{ font-size:19px; font-weight:700; line-height:1.3; }}
.cmeta {{ color:var(--muted); font-size:14px; margin:3px 0 12px; }}
.explain {{ margin:0 0 12px; padding:10px 12px; border-radius:8px;
  background:#ECFDF5; border:1px solid #A7F3D0; color:#065F46;
  font-size:14.5px; line-height:1.5; }}
.explain.warn {{ background:#FFFBEB; border-color:#FCD34D; color:#7C2D12; }}
.explain.info {{ background:#EFF6FF; border-color:#BFDBFE; color:#1E3A8A; }}
.fold {{ margin:12px 0; border:1px solid #CBD5E1; border-radius:8px;
  background:#fff; }}
.fold > summary {{ list-style:none; cursor:pointer; display:flex;
  align-items:center; gap:7px; padding:10px 11px; font-weight:600;
  user-select:none; border-radius:8px; }}
.fold > summary::-webkit-details-marker {{ display:none; }}
.fold > summary:hover {{ background:#EEF3F6; }}
.fold[open] > summary {{ border-bottom:1px solid var(--rule);
  border-radius:8px 8px 0 0; }}
.ftoggle {{ margin-left:auto; color:var(--accent); font-size:14px; white-space:nowrap; }}
.fold:not([open]) .ftoggle::after {{ content:"Показать ▾"; }}
.fold[open] .ftoggle::after {{ content:"Скрыть ▴"; }}
.fbody {{ padding:4px 12px 10px; }}
.fbody dl {{ margin:0; }}
dt {{ font-size:13px; color:var(--muted); margin-top:10px; }}
dd {{ margin:3px 0 0; word-break:break-word; }}
dl.near {{ margin:0 0 4px; }}
dd.chips {{ display:flex; flex-wrap:wrap; gap:6px; margin-top:5px; }}
.nchip {{ padding:3px 11px; border-radius:13px; font-size:14px;
  background:#fff; cursor:pointer; }}
.nchip.out {{ border:1.5px solid #93C5FD; color:#1D4ED8; }}
.nchip.in {{ border:1.5px solid #D8B4FE; color:#7E22CE; }}
.nchip.both {{ border:1.5px solid #CBD5E1; color:#334155; }}
.nchip:hover {{ background:#F1F5F9; }}
.nhint {{ font-size:13px; margin-top:6px; color:var(--muted); }}
.legend {{ list-style:none; padding:0; margin:0; font-size:14.5px; line-height:1.45; }}
.legend li {{ display:flex; gap:12px; align-items:flex-start; padding:9px 0; }}
.legend li + li {{ border-top:1px solid var(--rule); }}
.sw {{ flex:none; width:70px; display:flex; justify-content:center; padding-top:2px; }}
.sw svg {{ display:block; overflow:visible; }}
.sw-chi {{ color:#B45309; font-weight:700; white-space:nowrap; }}
.steps {{ list-style:none; margin:6px 0 8px 2px; padding:0 0 0 10px;
  border-left:2px solid #E2E7EC; }}
.snode {{ font-size:13px; font-weight:700; color:#334155; padding:8px 5px 2px; }}
.snode:first-child {{ padding-top:2px; }}
.step {{ display:flex; gap:9px; align-items:baseline; padding:3px 5px;
  cursor:pointer; font-size:14.5px; border-radius:5px; }}
.step:hover {{ background:#EEF3F6; }}
.stepno {{ flex:none; min-width:24px; height:24px; line-height:24px;
  border-radius:12px; color:#fff; font-size:12.5px; font-weight:700;
  text-align:center; }}
.routes {{ list-style:none; padding:0; margin:0; font-size:14.5px; }}
.routes li {{ padding:6px 4px; border-bottom:1px solid var(--rule); }}
.routes li.pick {{ cursor:pointer; padding-left:8px; border-radius:6px; }}
.routes li.pick:hover {{ background:#EFF4F6; }}
.routes li.pick.on {{ background:#E4EEF1; font-weight:600;
  box-shadow:inset 3px 0 0 var(--accent); }}
.routes li.hint {{ border:0; font-size:13px; padding-top:8px; }}
.dot {{ display:inline-block; width:10px; height:10px; border-radius:50%;
  margin-right:8px; vertical-align:middle; }}

/* ---------- схема ---------- */
svg {{ display:block; }}
#routes path {{ fill:none; stroke-linejoin:round; stroke-linecap:round; }}
.block {{ fill:#FCFDFE; stroke:#C3CBD4; stroke-width:2.8;
  stroke-dasharray:14 10; }}
.blk.flash .block {{ stroke:var(--accent); stroke-width:8; stroke-dasharray:none;
  transition:stroke-width .3s; }}
.block-title {{ font-size:28px; font-weight:600; fill:var(--ink); cursor:pointer; }}
.block-title:hover {{ fill:var(--accent); text-decoration:underline; }}
/* Подписи колонок — с белой обводкой: дорожки рёбер проходят под ними */
.lvl {{ font-size:22px; font-weight:700; text-anchor:middle;
  letter-spacing:.02em; paint-order:stroke; stroke:#FCFDFE;
  stroke-width:7px; stroke-linejoin:round; }}
/* Линии чёрные: серые на светлом фоне почти не читались, а разобрать
   схему нужно именно по связям. Связи между узлами — синие и толще:
   это единственные рёбра, выводящие угрозу за пределы узла. */
.intra {{ fill:none; stroke:#111827; stroke-width:1.4; opacity:.8;
  stroke-linejoin:round; stroke-linecap:round; }}
.cross {{ fill:none; stroke:#1D4ED8; stroke-width:5.2;
  stroke-linejoin:round; stroke-linecap:round; }}
.ident {{ font-size:19px; font-weight:600; text-anchor:middle; fill:var(--ink); }}
/* Белая обводка под подписью: линии связей проходят под текстом и не
   мешают его читать */
.name {{ font-size:21px; text-anchor:middle; fill:var(--muted);
  paint-order:stroke; stroke:#FCFDFE; stroke-width:6px; stroke-linejoin:round; }}
.chi {{ font-size:20px; font-weight:700; text-anchor:middle; fill:#B45309;
  paint-order:stroke; stroke:#FCFDFE; stroke-width:6px; stroke-linejoin:round; }}
.v {{ cursor:pointer; }}
.v:hover circle {{ stroke-width:8; }}
.v.sel circle {{ stroke-width:9; }}
.ring {{ fill:none; stroke-width:4; stroke-dasharray:9 6; }}
.ring.sel {{ stroke:#0B5D6B; stroke-dasharray:none; stroke-width:6; }}
.ring.out {{ stroke:#2563EB; }}
.ring.in {{ stroke:#9333EA; }}
.ring.both {{ stroke:#475569; }}
.ring.flash {{ stroke:#F59E0B; stroke-dasharray:none; stroke-width:8;
  animation:ringfade 1.6s ease forwards; }}
@keyframes ringfade {{ 0% {{ opacity:1; }} 70% {{ opacity:1; }} 100% {{ opacity:0; }} }}
.mark circle {{ stroke:#FFFFFF; stroke-width:3; }}
.mark text {{ font:700 17px "Segoe UI",system-ui,sans-serif; fill:#FFFFFF;
  text-anchor:middle; }}
body.focus .v.dim {{ opacity:.14; }}
body.focus #intra path, body.focus #cross path {{ opacity:.06; }}
body.hide-intra #intra {{ display:none; }}
</style>"""

_BODY = """<header>
  <h1>{title}</h1><span class="stats">{stats}</span>
  <label><input type="checkbox" id="ti" checked> связи внутри узлов</label>
  <label><input type="checkbox" id="tc" checked> связи между узлами</label>
  <button id="fit">Вписать всё</button><button id="reset">Сбросить выделение</button>
</header>
<div id="bar">
  <label for="entry">Точка входа ω:</label>
  <select id="entry"><option value="">— не выбрана —</option></select>
  <span id="hint" class="stats">выберите точку входа — появятся маршруты угрозы; щелчок по кружку — путь угрозы до него; Esc — сброс</span>
</div>
<div id="fwbar" hidden></div>
<main>
  <div id="stage">
    <svg id="svg" width="100%" height="100%" viewBox="0 0 {width} {height}">
      <g id="world">{svg}</g>
    </svg>
    <div id="zoombox"><button id="zin" title="Крупнее">+</button><button id="zout" title="Мельче">−</button></div>
  </div>
  <aside id="side">
    <nav class="tabs"><button class="tab on" id="tab-find" data-pane="pane-find">Найти на схеме</button><button class="tab" id="tab-info" data-pane="pane-info">Что показано</button></nav>
    <section class="pane" id="pane-find">
      <input id="search" type="search" placeholder="Найти узел или компонент…" autocomplete="off">
      <div class="navhint">Щелчок по узлу — схема перелетит к нему и увеличит. ▸ — его компоненты.</div>
      <div id="navlist"></div>
    </section>
    <section class="pane" id="pane-info" hidden>
      <div id="info"></div>
      <h3>Маршруты УБИ</h3>
      <ul class="routes" id="routelist"><li class="muted">Точка входа не выбрана</li></ul>
    </section>
  </aside>
</main>
<script>
const G = {graph_data};
const W={width}, H={height}, LABEL_W={label_width};
{fw_js}
{script}
</script>
"""

# Сценарий страницы. Вставляется через .format(), поэтому фигурные скобки
# здесь одинарные.
_SCRIPT = r"""
const svg=document.getElementById('svg'), world=document.getElementById('world'),
      stage=document.getElementById('stage'), info=document.getElementById('info'),
      routeLayer=document.getElementById('routes'), markLayer=document.getElementById('marks'),
      routeList=document.getElementById('routelist'),
      entrySel=document.getElementById('entry');
const NS='http://www.w3.org/2000/svg';
const PATH_COLOUR='#0F766E';
const KIND = {out:{c:'#2563EB', s:'→'}, in:{c:'#9333EA', s:'←'}, both:{c:'#475569', s:'↔'}};

/* ---------- панорама и масштаб ---------- */
let s=1, tx=0, ty=0, anim=null;
function apply(){ world.setAttribute('transform',
  'translate('+tx+','+ty+') scale('+s+')');
  /* Подсветка не тоньше 3,5 пикселя на экране при любом масштабе: иначе
     на виде «вся схема» маршрут превращается в волосок */
  world.style.setProperty('--zs', s); }
function box(){ return stage.getBoundingClientRect(); }
function resizeView(){ const r=box();
  svg.setAttribute('viewBox','0 0 '+r.width+' '+r.height); apply(); }
function view(scale, centred){ const r=box();
  s=scale; tx=centred?(r.width-W*s)/2:60; ty=centred?(r.height-H*s)/2:60;
  resizeView(); }
function fitScale(){ const r=box(); return Math.min(r.width/W, r.height/H)*0.98; }
function fit(){ animateTo(fitScale(), (box().width-W*fitScale())/2,
  (box().height-H*fitScale())/2); }
/* Стартовый вид не сжимает схему целиком: на двух тысячах вершин это даёт
   такой масштаб, что подписи не прочитать. Открываем не мельче 40 %, а
   кнопка «Вписать всё» показывает схему целиком. */
function start(){ view(Math.max(fitScale(), 0.4), fitScale() >= 0.4); }
window.addEventListener('resize', resizeView);
document.getElementById('fit').onclick=fit;

/* Плавный перелёт: масштаб меняется по логарифму, а точка листа в центре
   экрана — по прямой, поэтому схема не «прыгает» */
function animateTo(ns, ntx, nty){
  if(anim) cancelAnimationFrame(anim);
  const r=box(), cw=r.width/2, ch=r.height/2;
  const s0=s, c0x=(cw-tx)/s, c0y=(ch-ty)/s, c1x=(cw-ntx)/ns, c1y=(ch-nty)/ns;
  const t0=performance.now(), dur=480;
  const step=now=>{
    const k=Math.min(1, (now-t0)/dur), e=k<.5 ? 2*k*k : 1-Math.pow(-2*k+2, 2)/2;
    s=Math.exp(Math.log(s0)+(Math.log(ns)-Math.log(s0))*e);
    const cx=c0x+(c1x-c0x)*e, cy=c0y+(c1y-c0y)*e;
    tx=cw-cx*s; ty=ch-cy*s; apply();
    if(k<1) anim=requestAnimationFrame(step); else anim=null;
  };
  anim=requestAnimationFrame(step);
}
function focusRect(x, y, w, h, maxScale){
  const r=box(), pad=50;
  let sc=Math.min((r.width-2*pad)/w, (r.height-2*pad)/h, maxScale||1);
  sc=Math.max(sc, 0.02);
  animateTo(sc, r.width/2-(x+w/2)*sc, r.height/2-(y+h/2)*sc);
}
function zoomBy(k){ const r=box(), mx=r.width/2, my=r.height/2;
  const ns=Math.max(0.02, Math.min(8, s*k));
  animateTo(ns, mx-(mx-tx)*(ns/s), my-(my-ty)*(ns/s)); }
document.getElementById('zin').onclick=()=>zoomBy(1.4);
document.getElementById('zout').onclick=()=>zoomBy(1/1.4);

stage.addEventListener('wheel', e=>{ e.preventDefault();
  if(anim){ cancelAnimationFrame(anim); anim=null; }
  const r=box(), mx=e.clientX-r.left, my=e.clientY-r.top;
  const k=e.deltaY<0?1.12:1/1.12, ns=Math.max(0.02,Math.min(8,s*k));
  tx=mx-(mx-tx)*(ns/s); ty=my-(my-ty)*(ns/s); s=ns; apply(); }, {passive:false});

let drag=null, moved=false;
stage.addEventListener('mousedown', e=>{ if(e.target.closest('#zoombox')) return;
  drag={x:e.clientX-tx, y:e.clientY-ty, sx:e.clientX, sy:e.clientY};
  moved=false; stage.classList.add('drag');
  if(anim){ cancelAnimationFrame(anim); anim=null; } });
window.addEventListener('mousemove', e=>{ if(!drag) return;
  if(Math.abs(e.clientX-drag.sx)+Math.abs(e.clientY-drag.sy)>4) moved=true;
  tx=e.clientX-drag.x; ty=e.clientY-drag.y; apply(); });
window.addEventListener('mouseup', ()=>{ drag=null; stage.classList.remove('drag'); });

document.getElementById('ti').onchange=e=>
  document.body.classList.toggle('hide-intra', !e.target.checked);
document.getElementById('tc').onchange=e=>
  document.getElementById('cross').style.display=e.target.checked?'':'none';

/* ---------- вкладки панели ---------- */
const tabs=[...document.querySelectorAll('.tab')];
function showTab(id){
  tabs.forEach(t=>{ const on=t.id===id; t.classList.toggle('on', on);
    document.getElementById(t.dataset.pane).hidden=!on; });
}
tabs.forEach(t=>t.onclick=()=>showTab(t.id));

/* ---------- индексы ---------- */
const verts=[...document.querySelectorAll('.v')];
const vertOf={}, chiOf={}, posOf={};
verts.forEach(v=>{ vertOf[v.dataset.id]=v; chiOf[v.dataset.id]=v.querySelector('.chi');
  const m=/translate\(([-\d.]+),([-\d.]+)\)/.exec(v.getAttribute('transform'));
  posOf[v.dataset.id]={x:Number(m[1]), y:Number(m[2])}; });
const blockOf={};
document.querySelectorAll('.blk').forEach(b=>{ blockOf[b.dataset.nid]=b; });

/* Пути рёбер, по паре концов. Маршрут не рисуется заново: страница
   находит готовый путь и копирует его в верхний слой — так подсветка
   ложится ровно на линию. */
const allEdges=[...document.querySelectorAll('#intra path,#cross path')];
const edgeOf={};
allEdges.forEach(p=>{ edgeOf[p.dataset.a+'\u0000'+p.dataset.b]=p; });
function edgeBetween(a,b){ return edgeOf[a+'\u0000'+b] || edgeOf[b+'\u0000'+a]; }

/* Куда угроза может перейти из вершины (OUTS) и откуда прийти (INS) */
const OUTS={}, INS={};
for(const a in G.adj) for(const b of G.adj[a]){ if(a===b) continue;
  (OUTS[a]=OUTS[a]||new Set()).add(b); (INS[b]=INS[b]||new Set()).add(a); }
function neighbourGroups(vid){
  const o=OUTS[vid]||new Set(), i=INS[vid]||new Set();
  return {both:[...o].filter(k=>i.has(k)), out:[...o].filter(k=>!i.has(k)),
          in:[...i].filter(k=>!o.has(k))};
}

/* ---------- межсетевой экран ---------- */
/* Узел-источник атаки для точки входа (WAN-порт — «Интернет») и вершины
   узлов, трафик к которым из него запрещён экраном: волна их не проходит
   (models/topology_graph.impassable_vertices). */
function originOf(entry){ return G.org[entry] || vertOf[entry].dataset.nid; }
function blockedOf(origin){ return new Set(G.blk[origin]||[]); }
function fwText(origin, node){ const m=G.fw[origin]||{};
  return 'узел «'+(G.nm[node]||node)+'» закрыт межсетевым экраном — экран не '+
    'пропускает к нему трафик от точки входа'+(m[node] ? ' ('+m[node]+')' : ''); }

/* ---------- волновой алгоритм (алгоритм Ли) ---------- */
/* Тот же обход, что в models/wave.py: фронт волны шаг за шагом, у каждой
   вершины запоминаются все предшественники на кратчайшем пути. Вершины
   из blocked волна не проходит — их закрывает межсетевой экран. */
function propagate(entry, blocked){
  const dist={}, preds={};
  if(blocked && blocked.has(entry)) return {dist:dist, preds:preds};
  dist[entry]=0; preds[entry]=[];
  let frontier=[entry];
  while(frontier.length){
    const next=[];
    for(const v of frontier){
      const d=dist[v]+1;
      for(const t of (G.adj[v]||[])){
        if(blocked && blocked.has(t)) continue;
        if(!(t in dist)){ dist[t]=d; preds[t]=[v]; next.push(t); }
        else if(dist[t]===d && preds[t].indexOf(v)<0){ preds[t].push(v); }
      }
    }
    frontier=next;
  }
  return {dist:dist, preds:preds};
}
function plural(n, one, few, many){ const t=n%100, d=n%10;
  return n+' '+((t>=11&&t<=14)?many:(d===1?one:((d>=2&&d<=4)?few:many))); }
/* Шаги — число переходов (рёбер): маршрут из N вершин делает N−1 шаг */
function stepsWord(n){ return plural(n, 'шаг', 'шага', 'шагов'); }
function restoreRoute(field, target){
  if(!(target in field.dist)) return [];
  const path=[target]; let cur=target;
  while(field.preds[cur] && field.preds[cur].length){
    cur=field.preds[cur][0]; path.push(cur);
  }
  return path.reverse();
}
function esc(t){ const d=document.createElement('div');
  d.textContent=(t===undefined||t===null)?'':String(t); return d.innerHTML; }

/* ---------- состояние ---------- */
let field=null, entryId='', selected='', soloRoute=null;

/* Почему до выбранной вершины маршрута нет: межсетевой экран или связи нет */
function unreachableText(vid){
  const nid=vertOf[vid].dataset.nid, origin=originOf(entryId);
  if((G.blk[origin]||[]).indexOf(vid)>=0) return fwText(origin, nid);
  return 'от точки входа до этого компонента нет ни одной цепочки связей';
}
function noRouteText(){
  if(selected && field && !(selected in field.dist))
    return 'Маршрут не найден: '+unreachableText(selected);
  return 'Маршрут не найден';
}

/* Без выбранной цели показываем по одному маршруту на узел — до самой
   дальней его вершины, в порядке удаления от точки входа. Это те же
   χ1…χN, что на эталонной схеме. */
function autoRoutes(){
  const deepest={};
  for(const vid in field.dist){
    const nid=vertOf[vid].dataset.nid;
    if(vid===entryId) continue;
    if(!(nid in deepest) || field.dist[vid]>field.dist[deepest[nid]])
      deepest[nid]=vid;
  }
  const targets=Object.values(deepest).sort((a,b)=>field.dist[a]-field.dist[b]);
  return targets.map((t,i)=>({name:'χ'+(i+1), path:restoreRoute(field,t)}))
                .filter(r=>r.path.length>1);
}

/* ---------- рисование ---------- */
function clearLayers(){
  routeLayer.replaceChildren(); markLayer.replaceChildren();
  document.body.classList.remove('focus');
  verts.forEach(v=>{ v.classList.remove('dim', 'sel');
    chiOf[v.dataset.id].textContent=''; });
}
function el(tag, attrs, parent){ const e=document.createElementNS(NS, tag);
  for(const k in attrs) e.setAttribute(k, attrs[k]);
  if(parent) parent.appendChild(e); return e; }
function copyEdge(a, b, colour, width){
  const e=edgeBetween(a, b); if(!e) return;
  const c=e.cloneNode(); c.removeAttribute('class');
  c.setAttribute('stroke', colour); c.setAttribute('stroke-width', width);
  c.style.strokeWidth='max('+width+'px, calc(3.5px / var(--zs, 1)))';
  c.setAttribute('fill', 'none');
  routeLayer.appendChild(c);
}
/* Значок у кружка: номер шага маршрута или стрелка соседа */
function badge(vid, text, colour){
  const p=posOf[vid], g=el('g', {class:'mark'}, markLayer);
  el('circle', {cx:p.x+27, cy:p.y-27, r:16, fill:colour}, g);
  const t=el('text', {x:p.x+27, y:p.y-21}, g); t.textContent=text;
}
function ring(vid, cls){ const p=posOf[vid];
  el('circle', {class:'ring '+cls, cx:p.x, cy:p.y, r:41}, routeLayer); }
function focusOn(keep){
  document.body.classList.add('focus');
  verts.forEach(v=>{ if(!keep.has(v.dataset.id)) v.classList.add('dim'); });
}
/* Вспышка — где компонент, к которому перелетели */
function flashVertex(vid){ const p=posOf[vid];
  const c=el('circle', {class:'ring flash', cx:p.x, cy:p.y, r:46}, markLayer);
  setTimeout(()=>c.remove(), 1700); }
function flashBlock(nid){ const b=blockOf[nid]; if(!b) return;
  b.classList.add('flash'); setTimeout(()=>b.classList.remove('flash'), 1500); }
function flyToVertex(vid){ const p=posOf[vid];
  const sc=Math.max(s, 0.9);
  const r=box(); animateTo(Math.min(sc, 1.6), r.width/2-p.x*Math.min(sc,1.6),
    r.height/2-p.y*Math.min(sc,1.6));
  setTimeout(()=>flashVertex(vid), 300); }
/* К узлу: целиком, если так он читается; высокий узел — по ширине, от
   верха (точки входа и стек протоколов), остальное — прокруткой */
function flyToNode(nid){ const b=blockOf[nid]; if(!b) return;
  const rect=b.querySelector('rect'), r=box(), pad=40;
  const x=Number(rect.getAttribute('x')), y=Number(rect.getAttribute('y')),
        w=Number(rect.getAttribute('width')), h=Number(rect.getAttribute('height'));
  const whole=Math.min((r.width-2*pad)/w, (r.height-2*pad)/h);
  if(whole>=0.55) focusRect(x, y, w, h, 1.1);
  else { const sc=Math.max(whole, Math.min(0.75, (r.width-2*pad)/w));
    animateTo(sc, r.width/2-(x+w/2)*sc, pad-y*sc); }
  setTimeout(()=>flashBlock(nid), 350); }
/* Показать путь целиком: рамка по всем его вершинам */
function flyToPath(path){
  if(!path.length) return;
  const xs=path.map(v=>posOf[v].x), ys=path.map(v=>posOf[v].y);
  let x0=Math.min(...xs)-120, x1=Math.max(...xs)+120,
      y0=Math.min(...ys)-120, y1=Math.max(...ys)+160;
  /* Связи между узлами идут по улицам между блоками — рамка берёт и их */
  routeLayer.querySelectorAll('path').forEach(p=>{ const b=p.getBBox();
    x0=Math.min(x0, b.x-40); y0=Math.min(y0, b.y-40);
    x1=Math.max(x1, b.x+b.width+40); y1=Math.max(y1, b.y+b.height+40); });
  focusRect(x0, y0, x1-x0, y1-y0, 1.2);
}
let shownPath=[];

/* ---------- образцы пометок для легенды ---------- */
function svgSw(inner, w, h){ return '<svg width="'+(w||66)+'" height="'+(h||26)+
  '" viewBox="0 0 '+(w||66)+' '+(h||26)+'">'+inner+'</svg>'; }
function swCircle(colour, dashed){ return svgSw('<circle cx="33" cy="13" r="10" fill="#fff" '+
  'stroke="'+colour+'" stroke-width="3"'+(dashed?' stroke-dasharray="3 2"':'')+'/>'); }
function swLine(colour, width){ return svgSw('<path d="M4 13 H62" stroke="'+colour+
  '" stroke-width="'+width+'" stroke-linecap="round"/>'); }
function swRoute(colour, label){ return svgSw('<path d="M8 15 H58" stroke="'+colour+
  '" stroke-width="5" stroke-linecap="round"/><circle cx="50" cy="10" r="9" fill="'+colour+
  '" stroke="#fff" stroke-width="2"/><text x="50" y="14" text-anchor="middle" '+
  'font-size="11" font-weight="700" fill="#fff">'+label+'</text>'); }
function swRing(kind){ const k=KIND[kind]; return svgSw('<circle cx="30" cy="14" r="8" fill="#fff" '+
  'stroke="#64748B" stroke-width="2.5"/><circle cx="30" cy="14" r="12" fill="none" stroke="'+k.c+
  '" stroke-width="2.5" stroke-dasharray="4 3"/><circle cx="44" cy="6" r="7" fill="'+k.c+
  '" stroke="#fff" stroke-width="1.5"/><text x="44" y="9.5" text-anchor="middle" '+
  'font-size="10" font-weight="700" fill="#fff">'+k.s+'</text>'); }
function swSel(){ return svgSw('<circle cx="33" cy="13" r="8" fill="#fff" stroke="#64748B" '+
  'stroke-width="2.5"/><circle cx="33" cy="13" r="12" fill="none" stroke="#0B5D6B" stroke-width="3.5"/>'); }
function row(sw, text){ return '<li><span class="sw">'+sw+'</span><span>'+text+'</span></li>'; }

/* ---------- раскрывающиеся разделы ---------- */
const FOLD={legend:true, guide:true, info:false};
function fold(name, title, body){
  return '<details class="fold" data-fold="'+name+'"'+(FOLD[name]?' open':'')+'>'+
    '<summary><span>'+title+'</span><span class="ftoggle"></span></summary>'+
    '<div class="fbody">'+body+'</div></details>';
}
function bindFolds(root){ root.querySelectorAll('details.fold').forEach(d=>
  d.addEventListener('toggle', ()=>{ FOLD[d.dataset.fold]=d.open; })); }

/* ---------- карточка ---------- */
function head(vid){ const d=vertOf[vid].dataset;
  return '<div class="cname">'+esc(d.name)+'</div><div class="cmeta">'+
    esc(d.node)+' · '+esc(d.level)+'</div>'; }
function details(vid){ const d=vertOf[vid].dataset;
  const role = d.role==='ЦО' ? 'ЦО — целевой объект: атака может быть направлена на него' :
               d.role==='ТрО' ? 'ТрО — транзитный объект: через него угроза идёт дальше' :
               (d.role || '—');
  const rows=[['Узел', d.node], ['Идентификатор', d.ident], ['Наименование', d.name],
    ['Уровень', d.level], ['Роль', role], ['Тип', d.type]];
  if(field) rows.push(['Шагов от точки входа ω',
    (vid in field.dist) ? field.dist[vid] : 'не достижим']);
  return fold('info', 'Сведения о компоненте', '<dl>'+rows.map(r=>
    '<dt>'+esc(r[0])+'</dt><dd>'+esc(String(r[1]))+'</dd>').join('')+'</dl>');
}
function chips(list, cls){ return list.map(k=>'<button class="nchip '+cls+'" data-v="'+
  esc(k)+'">'+esc(vertOf[k].dataset.name)+' <span class="muted">· '+
  esc(vertOf[k].dataset.node)+'</span></button>').join(''); }
function stepsList(path, colour){
  let prev=null, out='';
  path.forEach((vid, k)=>{ const d=vertOf[vid].dataset;
    if(d.node!==prev) out+='<li class="snode">'+esc(d.node)+'</li>';
    prev=d.node;
    out+='<li class="step" data-v="'+esc(vid)+'"><span class="stepno" style="background:'+
      colour+'">'+(k?k:'ω')+'</span>'+esc(d.name)+'</li>'; });
  return '<ol class="steps">'+out+'</ol>';
}
function bindCard(){
  bindFolds(info);
  info.querySelectorAll('.nchip').forEach(b=>b.onclick=()=>{
    select(b.dataset.v); flyToVertex(b.dataset.v); });
  info.querySelectorAll('.step').forEach(li=>li.onclick=()=>flyToVertex(li.dataset.v));
  info.querySelectorAll('[data-route]').forEach(b=>b.onclick=()=>{
    soloRoute=Number(b.dataset.route); render(); });
  const whole=info.querySelector('.whole');
  if(whole) whole.onclick=()=>flyToPath(shownPath);
}
const WHOLE_BTN='<button class="whole">Показать путь целиком</button>';

/* ---------- режимы ---------- */
function render(){
  clearLayers();
  if(selected){
    if(field && (selected in field.dist)) showPath();
    else showNeighbours();
  } else if(field){
    showRoutes();
  } else {
    showGuide();
  }
  highlightNav();
}

/* Ничего не выбрано — как читать граф */
function showGuide(){
  info.innerHTML='<p class="muted">Выберите точку входа ω вверху — появятся маршруты угрозы. '+
    'Щёлкните кружок — увидите путь угрозы до него или его связи.</p>'+
    fold('guide', 'Как читать граф', '<ul class="legend">'+
    row(swCircle('#0D9488'), '<b>Кружок</b> — компонент узла: порт, протокол, драйвер, '+
      'программа. Внутри — его номер, под ним — название. Цвет — уровень (подписи '+
      'колонок того же цвета).')+
    row(swCircle('#0D9488', true), '<b>Пунктирный кружок</b> — транзитный объект (ТрО): '+
      'через него угроза только проходит дальше. Сплошной — может быть целью атаки (ЦО).')+
    row(svgSw('<rect x="6" y="3" width="54" height="20" rx="5" fill="#FCFDFE" stroke="#94A3B8" '+
      'stroke-width="2" stroke-dasharray="5 4"/>'), '<b>Пунктирная рамка</b> — узел сети: '+
      'АРМ, сервер, коммутатор… Найти узел — во вкладке «Найти на схеме».')+
    row(swLine('#111827', 1.6), '<b>Тонкие чёрные линии</b> — связи внутри узла: по ним '+
      'угроза может перейти от компонента к компоненту.')+
    row(swLine('#1D4ED8', 5), '<b>Толстые синие линии</b> — связи между узлами (кабель '+
      'или Wi-Fi между портами устройств): по ним угроза уходит в другой узел.')+
    '</ul>');
  routeList.innerHTML='<li class="muted">Точка входа не выбрана</li>';
  bindCard();
}

/* Выбрана точка входа, компонент — нет: маршруты χ1…χN */
function showRoutes(){
  const routes=autoRoutes();
  const solo = soloRoute!==null && routes[soloRoute] ? soloRoute : null;
  const shown = solo===null ? routes : [routes[solo]];
  const marks={}, keep=new Set();
  shown.forEach(r=>{
    const i=routes.indexOf(r), colour=G.col[i % G.col.length];
    r.path.forEach((vid, step)=>{
      keep.add(vid);
      /* Маркер χN.k — k-й шаг маршрута, он же номер волнового фронта:
         точка входа — ω, первый компонент после неё — χN.1, как на эталоне */
      (marks[vid]=marks[vid]||[]).push(step ? '('+r.name+'.'+step+')' : '(ω)');
      if(step) copyEdge(r.path[step-1], vid, colour, solo===null ? 7 : 8);
      if(solo!==null) badge(vid, step ? String(step) : 'ω', colour);
    });
  });
  if(solo===null) for(const vid in marks) chiOf[vid].textContent=[...new Set(marks[vid])].join('');
  else focusOn(keep);

  const reached=new Set(Object.keys(field.dist).map(v=>vertOf[v].dataset.nid)).size;
  let html='<div class="explain info">'+(solo===null
    ? 'От точки входа ω угроза может дойти до <b>'+plural(reached, 'узла', 'узлов', 'узлов')+
      '</b>. Для каждого узла нарисован путь угрозы до самого дальнего его компонента — '+
      'это маршруты χ1, χ2… (список внизу). Щёлкните маршрут — на схеме останется только он, '+
      'с номерами шагов.'
    : 'На схеме — только маршрут <b>'+esc(shown[0].name)+'</b>: '+
      stepsWord(shown[0].path.length-1)+' от точки входа ω. Номера в цветных кружках — '+
      'порядок шагов. Щёлкните маршрут в списке ещё раз — вернутся все.')+'</div>';
  html+=fold('legend', 'Что означают пометки на схеме', '<ul class="legend">'+
    (solo===null
      ? row(swLine(G.col[0], 6), '<b>Толстая цветная линия</b> — маршрут угрозы. Цвет — '+
          'номер маршрута в списке внизу.')+
        row('<span class="sw-chi">(χ2.5)</span>', '<b>Пометка (χ2.5)</b> под кружком — '+
          'компонент на маршруте χ2, это его 5-й шаг. <b>(ω)</b> — точка входа.')
      : row(swRoute(G.col[solo % G.col.length], '3'), '<b>Цветная линия с номерами</b> — '+
          'маршрут угрозы. Угроза входит в точке ω и идёт по номерам: ω → 1 → 2 → 3…'))+
    '</ul>');
  shownPath = solo!==null ? shown[0].path : [];
  if(solo!==null) html+=WHOLE_BTN+'<h3>Шаги маршрута</h3>'+
    stepsList(shown[0].path, G.col[solo % G.col.length]);
  info.innerHTML=html;
  bindCard();
  listRoutes(routes, solo);
}

function listRoutes(routes, solo){
  routeList.innerHTML = routes.length ? routes.map((r,i)=>{
    const last=vertOf[r.path[r.path.length-1]].dataset;
    const on = (solo===i) ? ' class="pick on"' : ' class="pick"';
    return '<li'+on+' data-route="'+i+'">'
      + '<span class="dot" style="background:'+G.col[i % G.col.length]+
      '"></span><b>'+r.name+'</b> — '+stepsWord(r.path.length-1)+', до '+
      esc(last.node)+' · '+esc(last.name)+'</li>';
  }).join('')
    + (routes.length>1 && !selected ? '<li class="muted hint">'
        + (solo===null ? 'щёлкните маршрут, чтобы оставить только его'
                       : 'щёлкните ещё раз, чтобы показать все')
        + '</li>' : '')
    : '<li class="muted">'+esc(noRouteText())+'</li>';
  routeList.querySelectorAll('.pick').forEach(item=>{
    item.onclick = ()=>{
      if(selected){ selected=''; }
      const number=Number(item.dataset.route);
      soloRoute = (soloRoute===number) ? null : number;
      render();
    };
  });
}

/* Компонент выбран, угроза до него доходит: путь от ω по шагам */
function showPath(){
  const path=restoreRoute(field, selected);
  const keep=new Set(path);
  path.forEach((vid, k)=>{
    if(k) copyEdge(path[k-1], vid, PATH_COLOUR, 8);
    badge(vid, k ? String(k) : 'ω', PATH_COLOUR);
  });
  /* Куда угроза может пойти дальше — без шагов пройденного пути */
  const onPath=new Set(path);
  const next=[...(OUTS[selected]||[])].filter(k=>!onPath.has(k));
  next.forEach(k=>{ keep.add(k); copyEdge(selected, k, KIND.out.c, 4); ring(k, 'out'); });
  ring(selected, 'sel');
  vertOf[selected].classList.add('sel');
  focusOn(keep);
  const steps=path.length-1;
  let html=head(selected);
  html+='<div class="explain">'+(steps
    ? 'На схеме показан <b>путь угрозы</b> от точки входа ω до этого компонента: '+
      stepsWord(steps)+'. Номера в зелёных кружках — порядок шагов: ω → 1 → 2 → …'
    : 'Это сама <b>точка входа ω</b>: отсюда угроза попадает в сеть.')+
    (next.length ? ' Синим отмечено, куда угроза может пойти дальше.' : '')+'</div>';
  html+=fold('legend', 'Что означают пометки на схеме', '<ul class="legend">'+
    (steps ? row(swRoute(PATH_COLOUR, String(steps)), '<b>Зелёная линия с номерами</b> — путь '+
      'угрозы до выбранного компонента. Угроза попадает в сеть в точке ω (например, '+
      'через порт, подключённый к Интернету) и идёт по номерам. Последний номер — сам '+
      'выбранный компонент.') : '')+
    (next.length ? row(swRing('out'), '<b>Синяя пунктирная обводка и кружок →</b> — '+
      'куда угроза сможет пойти <b>дальше</b>, если захватит выбранный компонент. Сейчас '+
      'эти компоненты ещё не на пути — это следующий возможный шаг.') : '')+
    '</ul>');
  shownPath=path;
  if(steps) html+=WHOLE_BTN+'<h3>Путь угрозы по шагам</h3>'+stepsList(path, PATH_COLOUR)+
    '<div class="nhint">щелчок по шагу — показать его на схеме</div>';
  if(next.length) html+='<dl class="near"><dt>→ Куда угроза может пойти дальше · '+
    next.length+'</dt><dd class="chips">'+chips(next, 'out')+'</dd></dl>';
  html+=details(selected);
  info.innerHTML=html;
  bindCard();
  listRoutes([{name:'χ1', path:path}].filter(r=>r.path.length>1), null);
}

/* Компонент выбран, точки входа нет или угроза не доходит: его связи */
function showNeighbours(){
  const g=neighbourGroups(selected), keep=new Set([selected]);
  ['both', 'out', 'in'].forEach(kind=>g[kind].forEach(k=>{
    keep.add(k); copyEdge(selected, k, KIND[kind].c, 4); ring(k, kind);
    badge(k, KIND[kind].s, KIND[kind].c); }));
  ring(selected, 'sel');
  vertOf[selected].classList.add('sel');
  focusOn(keep);
  const could = field ? 'могла бы' : 'может';
  let html=head(selected);
  html+= field
    ? '<div class="explain warn">Угроза от выбранной точки входа сюда <b>не доходит</b>. '+
      'Причина: '+esc(unreachableText(selected))+'. Поэтому пути нет — вместо него '+
      'отмечено, с какими компонентами этот связан.</div>'
    : '<div class="explain info">Точка входа ω не выбрана, поэтому на схеме — <b>связи '+
      'компонента</b>: с кем он связан и в какую сторону по этим связям может пойти '+
      'угроза. Чтобы увидеть путь угрозы до него, выберите точку входа вверху.</div>';
  html+=fold('legend', 'Что означают пометки на схеме', '<ul class="legend">'+
    row(swSel(), '<b>Сплошная обводка</b> — выбранный компонент.')+
    (g.both.length ? row(swRing('both'), '<b>Тёмная обводка и кружок ↔</b> — связь в обе '+
      'стороны: угроза '+could+' перейти и туда, и оттуда.') : '')+
    (g.out.length ? row(swRing('out'), '<b>Синяя обводка и кружок →</b> — выбранный компонент '+
      'передаёт сюда данные: окажись угроза в нём, она '+could+' перейти сюда.') : '')+
    (g.in.length ? row(swRing('in'), '<b>Фиолетовая обводка и кружок ←</b> — отсюда данные '+
      'приходят в выбранный компонент: окажись угроза здесь, она '+could+' перейти в него.') : '')+
    row(swLine('#2563EB', 4), '<b>Цветные линии</b> — сами связи, тем же цветом.')+
    '</ul>');
  let near='';
  if(g.both.length) near+='<dt>↔ Связь в обе стороны · '+g.both.length+'</dt><dd class="chips">'+
    chips(g.both, 'both')+'</dd>';
  if(g.out.length) near+='<dt>→ Угроза '+could+' перейти к ним · '+g.out.length+
    '</dt><dd class="chips">'+chips(g.out, 'out')+'</dd>';
  if(g.in.length) near+='<dt>← Угроза '+could+' прийти от них · '+g.in.length+
    '</dt><dd class="chips">'+chips(g.in, 'in')+'</dd>';
  if(near) html+='<dl class="near">'+near+'</dl><div class="nhint">щелчок по названию — '+
    'перейти к компоненту</div>';
  else html+='<p class="muted">Связей с другими компонентами нет.</p>';
  html+=details(selected);
  info.innerHTML=html;
  bindCard();
  if(field) listRoutes([], null);
  else routeList.innerHTML='<li class="muted">Точка входа не выбрана</li>';
}

/* ---------- выбор ---------- */
function select(vid){ selected=vid; soloRoute=null; render(); showTab('tab-info'); }
verts.forEach(v=>v.addEventListener('click', ev=>{ ev.stopPropagation();
  if(moved) return;
  select(v.dataset.id);
}));
document.querySelectorAll('.blk .block-title').forEach(t=>t.addEventListener('click', ev=>{
  ev.stopPropagation(); if(moved) return; flyToNode(t.parentNode.dataset.nid); }));
function resetSelection(){ selected=''; soloRoute=null; render(); }
document.getElementById('reset').onclick=resetSelection;
document.addEventListener('keydown', e=>{
  if(e.key==='Escape' && document.activeElement!==searchBox) resetSelection(); });

/* ---------- выбор точки входа ---------- */
G.ent.forEach(e=>{ const o=document.createElement('option');
  o.value=e[0]; o.textContent=e[1]; entrySel.appendChild(o); });
const fwBar=document.getElementById('fwbar');
entrySel.onchange=()=>{ entryId=entrySel.value;
  field=entryId?propagate(entryId, blockedOf(originOf(entryId))):null;
  const origin=entryId?originOf(entryId):'';
  const page=origin?fwPanel(G.fw[origin], G.nord, G.nm, G.nm[origin]||origin):'';
  fwBar.hidden=!page; fwBar.innerHTML=page;
  soloRoute=null; render(); if(entryId) showTab('tab-info'); };
/* Совместимость: прежнее имя перерисовки */
function refresh(){ soloRoute=null; render(); }

/* ---------- список узлов и компонентов ---------- */
const searchBox=document.getElementById('search'), navList=document.getElementById('navlist');
const compsOf={};
verts.forEach(v=>{ (compsOf[v.dataset.nid]=compsOf[v.dataset.nid]||[]).push(v); });
const expanded=new Set();
function hl(text, q){ const t=esc(text); if(!q) return t;
  const i=text.toLowerCase().indexOf(q); if(i<0) return t;
  return esc(text.slice(0,i))+'<mark>'+esc(text.slice(i,i+q.length))+'</mark>'+
    esc(text.slice(i+q.length)); }
function buildNav(){
  const q=searchBox.value.trim().toLowerCase();
  let html='', lastZone=null, shown=0;
  G.nodes.forEach(([nid, name, type, zone])=>{
    const comps=compsOf[nid]||[];
    const nameHit=!q || name.toLowerCase().includes(q) || type.toLowerCase().includes(q);
    const hits=q ? comps.filter(v=>(v.dataset.name+' '+v.dataset.ident).toLowerCase().includes(q)) : [];
    if(q && !nameHit && !hits.length) return;
    shown++;
    if(zone!==lastZone){ html+='<div class="zone">'+esc(zone)+'</div>'; lastZone=zone; }
    const open = expanded.has(nid) || (q && hits.length && !nameHit);
    html+='<div class="nnode" data-nid="'+esc(nid)+'"><div class="nrow">'+
      '<button class="nexp" title="Компоненты узла">'+(open?'▾':'▸')+'</button>'+
      '<span class="nname"><b>'+hl(name, q)+'</b><span class="ntype">'+esc(type)+' · '+
      plural(comps.length, 'компонент', 'компонента', 'компонентов')+
      (q && hits.length ? ' · найдено '+hits.length : '')+'</span></span></div>';
    if(open){
      const list = (q && hits.length && !nameHit) ? hits : comps;
      let lvl=null; html+='<div class="ncomps">';
      list.forEach(v=>{ const d=v.dataset;
        if(d.level!==lvl){ lvl=d.level; html+='<div class="nlvl" style="color:'+
          (G.lc[d.lc]||'#475569')+'">'+esc(lvl)+'</div>'; }
        html+='<div class="ncomp" data-v="'+esc(d.id)+'"><span class="nid">'+esc(d.ident)+
          '</span><span>'+hl(d.name, q)+'</span></div>'; });
      html+='</div>';
    }
    html+='</div>';
  });
  if(!shown) html='<p class="muted">Ничего не найдено</p>';
  navList.innerHTML=html;
  navList.querySelectorAll('.nnode').forEach(n=>{
    const nid=n.dataset.nid;
    n.querySelector('.nexp').onclick=ev=>{ ev.stopPropagation();
      if(expanded.has(nid)) expanded.delete(nid); else expanded.add(nid); buildNav(); };
    n.querySelector('.nrow').onclick=()=>{ flyToNode(nid); markNode(nid); };
  });
  navList.querySelectorAll('.ncomp').forEach(c=>c.onclick=()=>{
    select(c.dataset.v); flyToVertex(c.dataset.v); });
  highlightNav();
}
let navNode='';
function markNode(nid){ navNode=nid; highlightNav(); }
function highlightNav(){
  const nid = selected ? vertOf[selected].dataset.nid : navNode;
  navList.querySelectorAll('.nnode').forEach(n=>n.classList.toggle('on', n.dataset.nid===nid));
  navList.querySelectorAll('.ncomp').forEach(c=>c.classList.toggle('on', c.dataset.v===selected));
}
searchBox.addEventListener('input', buildNav);
searchBox.addEventListener('keydown', e=>{ if(e.key==='Enter'){
  const first=navList.querySelector('.ncomp, .nrow'); if(first) first.click(); } });

/* Подписи под кружками не шире колонки. Python переносит их по словам
   на две строки по оценке ширины знака, а здесь браузер меряет настоящий
   шрифт и раскладывает заново: слова — по строкам, не помещающееся —
   с «…». Полное имя остаётся во всплывающей подсказке. */
function fitLabels(){
  const limit=LABEL_W, maxLines=2;
  verts.forEach(v=>{
    const text=v.querySelector('.name'), chi=v.querySelector('.chi');
    const full=v.dataset.name||'';
    let spans=[...text.querySelectorAll('tspan')];
    if(!spans.length) return;
    const probe=spans[0];
    const width=t=>{ probe.textContent=t; return probe.getComputedTextLength(); };
    const words=full.split(/\s+/).filter(Boolean);
    const lines=[]; let cur='';
    for(let i=0; i<words.length; i++){
      const cand=cur ? cur+' '+words[i] : words[i];
      if(width(cand)<=limit){ cur=cand; continue; }
      if(cur) lines.push(cur);
      cur=words[i];
      if(lines.length===maxLines-1){ cur=words.slice(i).join(' '); break; }
    }
    lines.push(cur);
    const out=lines.slice(0, maxLines).map(line=>{
      if(width(line)<=limit) return line;
      let t=line;
      while(t.length>1 && width(t+'…')>limit) t=t.slice(0,-1).trimEnd();
      return t+'…';
    });
    while(spans.length<out.length){
      const t=document.createElementNS(NS, 'tspan');
      t.setAttribute('x', '0'); t.setAttribute('dy', '24');
      text.appendChild(t); spans.push(t);
    }
    spans.forEach((t, i)=>{
      if(i<out.length) t.textContent=out[i]; else t.remove(); });
    const y0=Number(text.getAttribute('y'));
    if(chi) chi.setAttribute('y', y0+24*out.length);
  });
}
fitLabels();
if(document.fonts && document.fonts.ready)
  document.fonts.ready.then(fitLabels);
buildNav();
render();
showTab('tab-find');
start();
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
