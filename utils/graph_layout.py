"""Раскладка общего графа угроз и разводка его рёбер.

Почему отдельный модуль
-----------------------
На схеме из трёх десятков узлов почти две тысячи вершин и три с половиной
тысячи рёбер. Прежняя разводка «горизонталь — вертикаль — горизонталь»
выводила все рёбра вершины из её центра на одной высоте, поэтому линии
одной вершины сливались в одну, а длинные горизонтали шли прямо сквозь
соседние кружки. Связи между узлами тянулись через чужие блоки.

Как разводится теперь — как дорожки на печатной плате:

* у каждого ребра своя точка выхода из кружка (своя высота), вершины по
  разные стороны канала выводят рёбра на чередующихся высотах, поэтому
  горизонтальные отводы не ложатся друг на друга;
* вертикальный участок идёт в канале между колонками, у каждого участка
  своя дорожка (дорожки делят только участки, не перекрывающиеся по высоте);
* ребро через несколько колонок или в другой ряд уходит в коридор между
  рядами блока и идёт по своей дорожке там, а не сквозь вершины;
* ребро внутри колонки — скобкой через соседний канал, а не вертикалью
  сквозь кружки;
* связь между узлами выходит из порта влево, в «улицу» между блоками, и
  идёт по улицам, у каждой связи своя дорожка; ширина улиц и коридоров
  подбирается под число дорожек.

Модуль чистая геометрия: на входе граф и схема, на выходе координаты
вершин, рамки узлов и строки путей SVG.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from math import sqrt
from typing import Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Геометрия
# ---------------------------------------------------------------------------

LEVEL_ORDER_ROWS: List[List[str]] = [
    ["ω", "f", "z", "l", "t", "d", "r", "q"],
    ["i", "w", "p", "v"],
    ["a", "а"],
    ["h"],
]

COL_W = 256           # ширина колонки уровня
V_STEP = 150          # шаг вершин по вертикали (кружок, подпись, маркер χ)
V_RAD = 30            # радиус кружка
MAX_PER_COL = 6       # вершин в колонке до переноса во вторую
SLOT_TOP = 12         # от верха ряда до верха первого кружка

BLOCK_PAD = 60        # поле внутри рамки узла
TITLE_BAND = 72       # полоса имени узла
HEADER_BAND = 50      # полоса подписей колонок над рядом
BOTTOM_PAD = 24

CH_MARGIN = 14        # дорожки канала не ближе к кружку
LANE_STEP = 10        # шаг дорожек в канале (сжимается, если их много)
LANE_MIN = 6          # не теснее: тесный канал раздвигается
CORR_STEP = 9         # шаг дорожек в коридоре
CORR_PAD = 14         # поле коридора сверху и снизу
CORR_MIN = 28

STREET_STEP = 15      # шаг дорожек на улице между блоками (линии толстые)
STREET_PAD = 30
STREET_MIN_X = 140
STREET_MIN_Y = 150

PIN_STEP = 7          # шаг точек выхода рёбер из кружка
PIN_FAN = 40          # у вершин с множеством рёбер точки выходят веером
                      # за кружок, но не дальше ±PIN_FAN (ниже — подпись)
CORNER = 7            # скругление углов

MARGIN = 80
TARGET_RATIO = 1.5

TOP, BOT = -1e9, 1e9  # «коридор сверху / снизу» в координатах ряда

__all__ = ["Scene", "build_scene", "LEVEL_ORDER_ROWS", "COL_W", "V_RAD",
           "V_STEP", "MAX_PER_COL"]


# ---------------------------------------------------------------------------
# Структуры
# ---------------------------------------------------------------------------

@dataclass
class _Column:
    level: str
    x: float                     # центр, в координатах блока
    vids: List[str]


@dataclass
class _Row:
    index: int
    columns: List[_Column]
    x0: float                    # левая граница первой колонки (блок)
    height: float                # высота области вершин
    headers: List[Tuple[str, float]]   # уровень, центр подписи (блок)
    top: float = 0.0             # верх области вершин (блок), после коридоров
    extra: List[float] = field(default_factory=list)   # расширение каналов
    levels: List[Tuple[str, int, int]] = field(default_factory=list)

    def left(self, i: int) -> float:
        """Левый край колонки i с учётом расширенных каналов."""
        extra = self.extra or [0.0] * (len(self.columns) + 1)
        return self.x0 + i * COL_W + sum(extra[:i + 1])

    def boundary(self, b: int) -> float:
        """Середина промежутка между колонками b−1 и b."""
        extra = self.extra or [0.0] * (len(self.columns) + 1)
        return self.left(b) - extra[b] / 2 if b < len(self.columns) else \
            self.left(b - 1) + COL_W + extra[b] / 2

    def width(self) -> float:
        return len(self.columns) * COL_W + sum(self.extra or [0.0])


@dataclass
class _Block:
    node_id: str
    name: str
    rows: List[_Row]
    width: float
    corridors: List[float] = field(default_factory=list)   # высоты коридоров
    corridor_top: List[float] = field(default_factory=list)
    header_y: List[float] = field(default_factory=list)
    height: float = 0.0
    x: float = 0.0               # положение на листе
    y: float = 0.0
    grid: Tuple[int, int] = (0, 0)


@dataclass
class _Seg:
    """Участок ребра: вертикаль в канале (V) или горизонталь в коридоре (H)."""
    kind: str                    # "V" | "H"
    key: tuple                   # канал или коридор
    lo: float                    # протяжённость — для раздачи дорожек
    hi: float
    lane: int = -1
    coord: float = 0.0           # x дорожки (V) или y (H)
    att: List[int] = field(default_factory=list)  # −1: вершина слева, +1: справа


@dataclass
class Scene:
    """Готовая раскладка: что рисовать и где."""
    pos: Dict[str, Tuple[float, float]]
    blocks: List[dict]
    size: Tuple[int, int]
    paths: List[Tuple[str, str, str, bool]]   # a, b, d, связь между узлами


# ---------------------------------------------------------------------------
# Раскладка блока
# ---------------------------------------------------------------------------

def _group_levels(graph, node_id: str) -> Dict[str, List[str]]:
    grouped: Dict[str, List[str]] = defaultdict(list)
    for vid in graph.by_node.get(node_id, []):
        vertex = graph.vertices[vid]
        grouped["ω" if vertex.is_entry_point else vertex.level_code].append(vid)
    for ids in grouped.values():
        ids.sort(key=lambda v: graph.vertices[v].identifier)
    return grouped


def _build_block(node_id: str, name: str, grouped: Dict[str, List[str]]
                 ) -> Tuple[Optional[_Block], Dict[str, Tuple[int, int, float]]]:
    """Колонки и ряды узла. Возвращает блок и место каждой вершины:
    (ряд, номер колонки, y внутри области вершин ряда)."""
    known = {lvl for levels in LEVEL_ORDER_ROWS for lvl in levels}
    extra = sorted(lvl for lvl in grouped if lvl not in known)
    plans = []
    for levels in LEVEL_ORDER_ROWS + ([extra] if extra else []):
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
        plans.append((plan, width, height))
    if not plans:
        return None, {}

    inner = max(width for _p, width, _h in plans)
    rows: List[_Row] = []
    where: Dict[str, Tuple[int, int, float]] = {}
    for index, (plan, width, height) in enumerate(plans):
        x0 = BLOCK_PAD + (inner - width) / 2
        columns: List[_Column] = []
        headers = []
        levels = []
        col_index = 0
        for lvl, sub_cols, per_col in plan:
            ids = grouped[lvl]
            headers.append((lvl, x0 + col_index * COL_W + sub_cols * COL_W / 2))
            first_col = col_index
            for sub in range(sub_cols):
                chunk = ids[sub * per_col:(sub + 1) * per_col]
                if not chunk:
                    continue
                offset = ((per_col - len(chunk)) * V_STEP) / 2
                x = x0 + col_index * COL_W + COL_W / 2
                for within, vid in enumerate(chunk):
                    where[vid] = (index, col_index,
                                  offset + within * V_STEP + V_RAD + SLOT_TOP)
                columns.append(_Column(lvl, x, list(chunk)))
                col_index += 1
            levels.append((lvl, first_col, col_index))
        rows.append(_Row(index, columns, x0, height, headers, levels=levels))
    return _Block(node_id, name, rows, inner + 2 * BLOCK_PAD), where


# ---------------------------------------------------------------------------
# Раздача дорожек
# ---------------------------------------------------------------------------

def _assign_lanes(segs: List[_Seg]) -> int:
    """Раздаёт дорожки: участки, перекрывающиеся по протяжённости, — на разные.

    Жадная раскраска интервалов по началу даёт наименьшее число дорожек.
    Касание считается перекрытием: два ребра одной вершины в одном канале
    не должны сходиться в одну линию даже в точке.
    """
    order = sorted(segs, key=lambda s: (s.lo, s.hi))
    lane_end: List[float] = []
    for seg in order:
        for lane, end in enumerate(lane_end):
            if end < seg.lo - 1e-6:
                seg.lane = lane
                lane_end[lane] = seg.hi
                break
        else:
            seg.lane = len(lane_end)
            lane_end.append(seg.hi)
    return len(lane_end)


def _order_lanes(segs: List[_Seg], count: int) -> None:
    """Переставляет дорожки канала: от вершин левой колонки — левее, от
    правой — правее, сквозные — посередине.

    Тогда горизонтальные отводы вершин с двух сторон канала тянутся каждый
    в свою половину и не ложатся друг на друга, даже на одной высоте.
    """
    if count < 2:
        return
    score = [[] for _ in range(count)]
    for seg in segs:
        score[seg.lane].extend(seg.att or [0])
    mean = [sum(s) / len(s) if s else 0.0 for s in score]
    order = sorted(range(count), key=lambda lane: (mean[lane], lane))
    new_index = {old: new for new, old in enumerate(order)}
    for seg in segs:
        seg.lane = new_index[seg.lane]


def _spread(count: int, lo: float, hi: float, step: float) -> List[float]:
    """Координаты count дорожек в промежутке [lo, hi], по центру."""
    if count <= 0:
        return []
    room = hi - lo
    step = min(step, room / (count + 1)) if count > 1 else step
    middle = (lo + hi) / 2
    return [middle + (i - (count - 1) / 2) * step for i in range(count)]


# ---------------------------------------------------------------------------
# Сборка пути
# ---------------------------------------------------------------------------

def _path(points: List[Tuple[float, float]]) -> str:
    """Ломаная со скруглёнными углами (атрибут d)."""
    pts = [points[0]]
    for p in points[1:]:
        if abs(p[0] - pts[-1][0]) < 0.05 and abs(p[1] - pts[-1][1]) < 0.05:
            continue
        pts.append(p)
    # Точки на одной прямой с соседями — лишние
    clean = [pts[0]]
    for i in range(1, len(pts) - 1):
        a, b, c = clean[-1], pts[i], pts[i + 1]
        if (abs(a[0] - b[0]) < 0.05 and abs(b[0] - c[0]) < 0.05) or \
           (abs(a[1] - b[1]) < 0.05 and abs(b[1] - c[1]) < 0.05):
            continue
        clean.append(b)
    if len(pts) > 1:
        clean.append(pts[-1])
    pts = clean
    out = [f"M{pts[0][0]:.1f},{pts[0][1]:.1f}"]
    for i in range(1, len(pts) - 1):
        (ax, ay), (bx, by), (cx, cy) = pts[i - 1], pts[i], pts[i + 1]
        din = sqrt((bx - ax) ** 2 + (by - ay) ** 2)
        dout = sqrt((cx - bx) ** 2 + (cy - by) ** 2)
        r = min(CORNER, din / 2, dout / 2)
        if r < 0.5:
            out.append(f"L{bx:.1f},{by:.1f}")
            continue
        sx = bx - (bx - ax) / din * r
        sy = by - (by - ay) / din * r
        ex = bx + (cx - bx) / dout * r
        ey = by + (cy - by) / dout * r
        out.append(f"L{sx:.1f},{sy:.1f} Q{bx:.1f},{by:.1f} {ex:.1f},{ey:.1f}")
    out.append(f"L{pts[-1][0]:.1f},{pts[-1][1]:.1f}")
    return " ".join(out)


# ---------------------------------------------------------------------------
# Главная функция
# ---------------------------------------------------------------------------

class _Router:
    def __init__(self, graph, board):
        self.graph = graph
        self.board = board
        self.blocks: List[_Block] = []
        self.block_of: Dict[str, _Block] = {}
        self.where: Dict[str, Tuple[int, int, float]] = {}
        # Маршруты рёбер внутри узла и выходы связей между узлами
        self.routes: List[dict] = []
        self.channel_segs: Dict[tuple, List[_Seg]] = defaultdict(list)
        self.corridor_segs: Dict[tuple, List[_Seg]] = defaultdict(list)
        self.attach: Dict[Tuple[str, str], List[dict]] = defaultdict(list)

    # ---------- блоки ----------
    def build_blocks(self) -> None:
        for node in self.board.nodes:
            if not self.graph.by_node.get(node.id):
                continue
            block, where = _build_block(node.id, node.name,
                                        _group_levels(self.graph, node.id))
            if block is None:
                continue
            self.blocks.append(block)
            for vid, place in where.items():
                self.where[vid] = place
                self.block_of[vid] = block

    def _x(self, vid: str) -> float:
        row, col, _y = self.where[vid]
        return self.block_of[vid].rows[row].columns[col].x

    # ---------- план ребра внутри узла ----------
    def _v(self, block: _Block, row: int, b: int, y1: float, y2: float) -> _Seg:
        seg = _Seg("V", (block.node_id, row, b), min(y1, y2), max(y1, y2))
        self.channel_segs[seg.key].append(seg)
        return seg

    def _h(self, block: _Block, corridor: int) -> _Seg:
        seg = _Seg("H", (block.node_id, corridor), 0.0, 0.0)
        self.corridor_segs[seg.key].append(seg)
        return seg

    def _attach(self, vid: str, side: str, route: dict, first: bool,
                exit_info: Optional[dict] = None) -> dict:
        item = {"route": route, "first": first, "off": 0.0, "side": side,
                "vid": vid, "exit": exit_info}
        self.attach[(vid, side)].append(item)
        return item

    def plan_intra(self, u: str, v: str) -> None:
        block = self.block_of[u]
        ru, cu, yu = self.where[u]
        rv, cv, yv = self.where[v]
        if ru > rv or (ru == rv and cu > cv):
            u, v, ru, cu, yu, rv, cv, yv = v, u, rv, cv, yv, ru, cu, yu
        route = {"a": u, "b": v, "segs": [], "cross": False, "block": block}
        segs = route["segs"]

        if ru == rv and cu == cv:
            # Внутри колонки — скобкой через соседний канал: справа, если
            # канал справа свободнее, иначе слева
            right = len(self.channel_segs[(block.node_id, ru, cu + 1)])
            left = len(self.channel_segs[(block.node_id, ru, cu)])
            b, side = (cu + 1, "R") if right <= left else (cu, "L")
            segs.append(self._v(block, ru, b, yu, yv))
            route["start"] = self._attach(u, side, route, True)
            route["end"] = self._attach(v, side, route, False)
        elif ru == rv and cv == cu + 1:
            segs.append(self._v(block, ru, cv, yu, yv))
            route["start"] = self._attach(u, "R", route, True)
            route["end"] = self._attach(v, "L", route, False)
        elif ru == rv:
            # Через колонку и дальше — по коридору над рядом или под ним,
            # какой ближе: горизонталь не идёт сквозь вершины
            row = block.rows[ru]
            up = yu + yv
            down = 2 * row.height - yu - yv
            corridor = ru if up <= down else ru + 1
            edge = TOP if corridor == ru else BOT
            segs.append(self._v(block, ru, cu + 1, yu, edge))
            segs.append(self._h(block, corridor))
            segs.append(self._v(block, ru, cv, edge, yv))
            route["start"] = self._attach(u, "R", route, True)
            route["end"] = self._attach(v, "L", route, False)
        else:
            # В другой ряд: вниз по каналу до коридора, по коридору — к
            # каналу следующего ряда, ближайшему к цели, и так до ряда цели
            xu, xv = self._x(u), self._x(v)
            side_u = "R" if xv >= xu else "L"
            b = cu + 1 if side_u == "R" else cu
            segs.append(self._v(block, ru, b, yu, BOT))
            x_cur = block.rows[ru].boundary(b)
            for k in range(ru + 1, rv):
                row = block.rows[k]
                bk = min(range(len(row.columns) + 1),
                         key=lambda i: abs(row.boundary(i) - xv))
                segs.append(self._h(block, k))
                segs.append(self._v(block, k, bk, TOP, BOT))
                x_cur = row.boundary(bk)
            side_v = "R" if x_cur > xv else "L"
            bv = cv + 1 if side_v == "R" else cv
            segs.append(self._h(block, rv))
            segs.append(self._v(block, rv, bv, TOP, yv))
            route["start"] = self._attach(u, side_u, route, True)
            route["end"] = self._attach(v, side_v, route, False)
        segs[0].att.append(-1 if route["start"]["side"] == "R" else 1)
        segs[-1].att.append(-1 if route["end"]["side"] == "R" else 1)
        self.routes.append(route)

    def plan_exit(self, vid: str, route: dict, first: bool) -> dict:
        """Выход связи между узлами из блока — к его левому краю.

        Порт в первой колонке выходит прямо влево. Иначе — вверх по каналу
        слева от вершины в коридор над рядом и по нему к краю блока.
        """
        block = self.block_of[vid]
        row, col, y = self.where[vid]
        exit_info = {"block": block, "segs": [], "attach": None}
        exit_info["attach"] = self._attach(vid, "L", route, first, exit_info)
        if col == 0:
            return exit_info
        seg = self._v(block, row, col, y, TOP)
        seg.att.append(1)
        exit_info["segs"].append(seg)
        exit_info["segs"].append(self._h(block, row))
        return exit_info

    # ---------- дорожки в каналах ----------
    def channel_extent(self, block: _Block, row: int, b: int) -> Tuple[float, float]:
        r = block.rows[row]
        xb = r.boundary(b)
        half = self._half(r, b)
        lo, hi = xb - half, xb + half
        if b == 0:
            lo = CH_MARGIN
        if b == len(r.columns):
            hi = block.width - CH_MARGIN
        return lo, hi

    @staticmethod
    def _half(row: _Row, b: int) -> float:
        extra = row.extra[b] if row.extra else 0.0
        return COL_W / 2 - V_RAD - CH_MARGIN + extra / 2

    def widen_channels(self) -> None:
        """Раздвигает тесные каналы и заново ставит колонки и рамки блоков.

        Дорожек в канале между транспортным и сеансовым уровнями сервера
        бывает за сорок: в обычный промежуток они встали бы через 3–4
        пикселя и слились бы. Такой промежуток расширяется так, чтобы шаг
        был не меньше LANE_MIN.
        """
        counts: Dict[tuple, int] = {}
        for key, segs in self.channel_segs.items():
            counts[key] = _assign_lanes(segs)
            _order_lanes(segs, counts[key])
        base = 2 * (COL_W / 2 - V_RAD - CH_MARGIN)
        for block in self.blocks:
            for row in block.rows:
                n = len(row.columns)
                row.extra = [max(0.0, (counts.get((block.node_id, row.index, b), 0) + 1)
                                 * LANE_MIN - base) for b in range(n + 1)]
            inner = max(row.width() for row in block.rows)
            block.width = inner + 2 * BLOCK_PAD
            for row in block.rows:
                row.x0 = BLOCK_PAD + (inner - row.width()) / 2
                for i, column in enumerate(row.columns):
                    column.x = row.left(i) + COL_W / 2
                row.headers = [(lvl, (row.left(first) + row.left(last - 1) + COL_W) / 2)
                               for lvl, first, last in row.levels]

    def place_channels(self) -> None:
        """Дорожки в каналах — ряд за рядом в каждом блоке.

        Вертикаль, спускающаяся из ряда в коридор под ним, и вертикаль,
        поднимающаяся в тот же коридор из следующего ряда, на одной x
        легли бы друг на друга. Поэтому дорожки ряда сдвигаются так, чтобы
        не совпасть с уже занятыми x в коридоре над рядом.
        """
        self.widen_channels()
        by_row: Dict[Tuple[str, int], List[tuple]] = defaultdict(list)
        for key in self.channel_segs:
            by_row[(key[0], key[1])].append(key)
        for block in self.blocks:
            taken: List[float] = []        # x вертикалей, вошедших в коридор сверху
            for row in range(len(block.rows)):
                below: List[float] = []
                for key in sorted(by_row.get((block.node_id, row), [])):
                    segs = self.channel_segs[key]
                    count = 1 + max(seg.lane for seg in segs)
                    lo, hi = self.channel_extent(block, row, key[2])
                    up = {s.lane for s in segs if s.lo <= TOP + 1}
                    xs = self._channel_xs(block, row, key[2], count, lo, hi,
                                          [x for x in taken], up)
                    for seg in segs:
                        seg.coord = xs[seg.lane]
                        if seg.hi >= BOT - 1:
                            below.append(seg.coord)
                taken = below

    def _channel_xs(self, block, row, b, count, lo, hi,
                    taken: List[float], up: set) -> List[float]:
        r = block.rows[row]
        xb = r.boundary(b)
        half = self._half(r, b)
        step = min(LANE_STEP, (2 * half) / (count + 1)) if count > 1 else LANE_STEP
        base = [xb + (i - (count - 1) / 2) * step for i in range(count)]
        # Крайние каналы: если дорожки не помещаются со стороны края блока,
        # сдвигаем их внутрь доступного промежутка
        if base and base[0] < lo:
            d = lo - base[0]
            base = [x + d for x in base]
        if base and base[-1] > hi:
            d = base[-1] - hi
            base = [x - d for x in base]
        if not taken or not up:
            return base
        # Сдвиг, при котором поднимающиеся в коридор дорожки не совпадают
        # с уже спустившимися в него сверху
        best, best_gap = 0.0, -1.0
        for frac in (0, 0.5, -0.5, 0.25, -0.25, 0.75, -0.75):
            shift = frac * step
            xs = [x + shift for x in base]
            gap = min((abs(xs[i] - t) for i in up for t in taken), default=99.0)
            if gap >= 2.5:
                return xs
            if gap > best_gap:
                best, best_gap = shift, gap
        return [x + best for x in base]

    # ---------- коридоры ----------
    def place_corridors(self) -> None:
        # Протяжённость горизонтали — между дорожками её соседних вертикалей
        for route in self.routes:
            self._spans(route["segs"], route.get("edge_x"))
        for key, segs in self.corridor_segs.items():
            _assign_lanes(segs)

        for block in self.blocks:
            n = len(block.rows)
            heights = []
            for c in range(n + 1):
                segs = self.corridor_segs.get((block.node_id, c), [])
                lanes = 1 + max((s.lane for s in segs), default=-1)
                heights.append(max(CORR_MIN, 2 * CORR_PAD + max(0, lanes - 1) * CORR_STEP))
            block.corridors = heights
            y = TITLE_BAND
            block.header_y, block.corridor_top = [], []
            for k, row in enumerate(block.rows):
                block.header_y.append(y + 34)
                y += HEADER_BAND
                block.corridor_top.append(y)
                y += heights[k]
                row.top = y
                y += row.height
            block.corridor_top.append(y)
            y += heights[n]
            block.height = y + BOTTOM_PAD
            for c in range(n + 1):
                for seg in self.corridor_segs.get((block.node_id, c), []):
                    seg.coord = block.corridor_top[c] + CORR_PAD + seg.lane * CORR_STEP

    @staticmethod
    def _spans(segs: List[_Seg], edge_x: Optional[float]) -> None:
        for i, seg in enumerate(segs):
            if seg.kind != "H":
                continue
            left = segs[i - 1].coord if i > 0 else edge_x
            right = segs[i + 1].coord if i + 1 < len(segs) else edge_x
            if left is None:
                left = right
            if right is None:
                right = left
            seg.lo, seg.hi = min(left, right), max(left, right)

    # ---------- точки выхода из кружка ----------
    def place_pins(self) -> None:
        """Высоты выхода рёбер из кружков.

        Ребро, уходящее вверх, выходит выше, вниз — ниже; из уходящих вверх
        выше выходит то, чья дорожка ближе, — так рёбра одной вершины не
        пересекают друг друга. У вершины с множеством рёбер (TCP, UDP — по
        двадцать) точки выходят веером за кружок, чтобы линии не слиплись.
        Правая и левая стороны сдвинуты на четверть шага в разные стороны:
        отводы соседних вершин в общий канал не совпадают по высоте.
        """
        for (vid, side), items in self.attach.items():
            _row, _col, y = self.where[vid]
            cx = self._x(vid)
            ups, downs = [], []
            for item in items:
                lane_x, toward = self._first_leg(item["route"], item)
                dist = abs(lane_x - cx)
                (ups if toward < y else downs).append((dist, item))
            ups.sort(key=lambda t: t[0])
            downs.sort(key=lambda t: -t[0])
            ordered = [it for _d, it in ups] + [it for _d, it in downs]
            n = len(ordered)
            step = PIN_STEP if n < 2 else min(PIN_STEP, 2 * PIN_FAN / (n - 1))
            nudge = step / 4 if side == "R" else -step / 4
            if n == 1:
                nudge = 0.0
            for i, item in enumerate(ordered):
                item["off"] = (i - (n - 1) / 2) * step + nudge

    def resolve_pin_conflicts(self) -> None:
        """Разводит отводы соседних вершин, совпавшие по высоте.

        Отвод левой вершины тянется вправо до своей дорожки, отвод правой —
        влево до своей. Если они на одной высоте и заходят друг за друга,
        линии легли бы одна на другую. Тогда точки выхода правой вершины с
        этой стороны сдвигаются целиком на несколько пикселей.
        """
        legs: Dict[tuple, List[tuple]] = defaultdict(list)
        for (vid, side), items in self.attach.items():
            for item in items:
                seg = self._leg_seg(item)
                if seg is not None:
                    legs[seg.key].append((vid, side, item, seg.coord))
        shift: Dict[Tuple[str, str], float] = defaultdict(float)

        def y_of(vid, side, item):
            return self.where[vid][2] + item["off"] + shift[(vid, side)]
        for _round in range(8):
            moved = False
            for key, group in legs.items():
                lefts = [g for g in group if g[1] == "R"]
                rights = [g for g in group if g[1] == "L"]
                for lv, ls, li, lx in lefts:
                    for rv, rs, ri, rx in rights:
                        if lv == rv or lx < rx - 1:
                            continue          # отводы не заходят друг за друга
                        dy = y_of(rv, rs, ri) - y_of(lv, ls, li)
                        if abs(dy) >= 3:
                            continue
                        delta = (3.2 - dy) if dy >= 0 else (-3.2 - dy)
                        current = shift[(rv, rs)] + delta
                        if abs(current) > 12:
                            delta = -delta
                        shift[(rv, rs)] += delta
                        moved = True
            if not moved:
                break
        for (vid, side), value in shift.items():
            for item in self.attach[(vid, side)]:
                item["off"] += value

    def _leg_seg(self, item: dict) -> Optional[_Seg]:
        """Вертикаль, к которой ведёт горизонтальный отвод этой точки выхода."""
        if item["exit"] is not None:
            segs = item["exit"]["segs"]
            return segs[0] if segs else None
        segs = item["route"]["segs"]
        return segs[0] if item["first"] else segs[-1]

    def _first_leg(self, route: dict, item: dict) -> Tuple[float, float]:
        """Дорожка первого вертикального участка от этой точки и куда он идёт."""
        y_self = self.where[item["vid"]][2]
        if item["exit"] is not None:
            segs = item["exit"]["segs"]
            if segs:
                return segs[0].coord, TOP
            return 0.0, y_self
        segs = route["segs"]
        first = segs[0] if item["first"] else segs[-1]
        if first.lo <= TOP + 1:
            toward = TOP
        elif first.hi >= BOT - 1:
            toward = BOT
        else:
            toward = first.hi if abs(first.lo - y_self) < 1e-6 else first.lo
        return first.coord, toward

    # ---------- координаты ----------
    def vertex_xy(self, vid: str) -> Tuple[float, float]:
        block = self.block_of[vid]
        row, _col, y = self.where[vid]
        return block.x + self._x(vid), block.y + block.rows[row].top + y

    def pin_points(self, vid: str, side: str, off: float) -> List[Tuple[float, float]]:
        """Точки от кружка до начала горизонтального отвода.

        В пределах кружка отвод начинается прямо на окружности. Если точка
        выхода выше или ниже кружка (веер), от окружности к ней идёт
        короткий косой отрезок.
        """
        cx, cy = self.vertex_xy(vid)
        sign = 1 if side == "R" else -1
        edge = V_RAD - 4
        if abs(off) <= edge:
            dx = sqrt(max(0.0, V_RAD ** 2 - off ** 2))
            return [(cx + sign * dx, cy + off)]
        oy = edge if off > 0 else -edge
        dx = sqrt(max(0.0, V_RAD ** 2 - oy ** 2))
        return [(cx + sign * dx, cy + oy), (cx + sign * (V_RAD + 8), cy + off)]

    def intra_points(self, route: dict) -> List[Tuple[float, float]]:
        block = route["block"]
        bx, by = block.x, block.y
        a, b = route["a"], route["b"]
        sa = route["start"]["side"]
        sb = route["end"]["side"]
        head = self.pin_points(a, sa, route["start"]["off"])
        tail = self.pin_points(b, sb, route["end"]["off"])
        pts = list(head)
        x_cur, y_cur = head[-1]
        for seg in route["segs"]:
            if seg.kind == "V":
                x_cur = bx + seg.coord
                pts.append((x_cur, y_cur))
            else:
                y_cur = by + seg.coord
                pts.append((x_cur, y_cur))
        pts.append((x_cur, tail[-1][1]))
        pts.extend(reversed(tail))
        return pts

    def exit_points(self, vid: str, ex: dict, side_off: float
                    ) -> List[Tuple[float, float]]:
        """От точки выхода порта до левого края блока."""
        block = ex["block"]
        pts = self.pin_points(vid, "L", side_off)
        x_cur, y_cur = pts[-1]
        for seg in ex["segs"]:
            if seg.kind == "V":
                x_cur = block.x + seg.coord
                pts.append((x_cur, y_cur))
            else:
                y_cur = block.y + seg.coord
                pts.append((x_cur, y_cur))
        pts.append((block.x, y_cur))
        return pts


def build_scene(graph, board) -> Scene:
    """Раскладывает граф и разводит рёбра."""
    router = _Router(graph, board)
    router.build_blocks()
    if not router.blocks:
        return Scene({}, [], (0, 0), [])

    # ---------- рёбра ----------
    pairs = []
    seen = set()
    for source, targets in graph.adjacency.items():
        if source not in router.where:
            continue
        for target in targets:
            if target not in router.where or target == source:
                continue
            key = (source, target) if source < target else (target, source)
            if key in seen:
                continue
            seen.add(key)
            pairs.append(key)

    cross_routes = []
    for a, b in pairs:
        if router.block_of[a] is router.block_of[b]:
            router.plan_intra(a, b)
        else:
            route = {"a": a, "b": b, "cross": True, "segs": []}
            route["exit_a"] = router.plan_exit(a, route, True)
            route["exit_b"] = router.plan_exit(b, route, False)
            cross_routes.append(route)
    router.place_channels()
    # Выходы к краю блока: горизонталь коридора тянется до края (x = 0)
    for route in cross_routes:
        for ex in (route["exit_a"], route["exit_b"]):
            if ex["segs"]:
                router._spans(ex["segs"], 0.0)
    router.place_corridors()
    router.place_pins()
    router.resolve_pin_conflicts()

    # ---------- блоки на листе ----------
    blocks = router.blocks
    count = len(blocks)
    cell_w = max(b.width for b in blocks) + STREET_MIN_X
    cell_h = max(b.height for b in blocks) + STREET_MIN_Y
    cols = min(range(1, count + 1),
               key=lambda c: abs((c * cell_w) / (-(-count // c) * cell_h) - TARGET_RATIO))
    rows = -(-count // cols)
    for index, block in enumerate(blocks):
        block.grid = (index // cols, index % cols)
    col_w = [0.0] * cols
    row_h = [0.0] * rows
    for block in blocks:
        r, c = block.grid
        col_w[c] = max(col_w[c], block.width)
        row_h[r] = max(row_h[r], block.height)

    # ---------- улицы: связи между узлами ----------
    # Протяжённость по вертикали — числом «ряд сетки · 10⁷ + место»: улица
    # над рядом r — r·10⁷, точка внутри ряда — r·10⁷ + 10⁶ + y. Так дорожки
    # раздаются до того, как известна ширина улиц
    v_street: Dict[int, List[_Seg]] = defaultdict(list)
    h_street: Dict[int, List[_Seg]] = defaultdict(list)
    plans = []
    for route in cross_routes:
        a, b = route["a"], route["b"]
        ba, bb = router.block_of[a], router.block_of[b]
        ya = _exit_y_local(router, a, route["exit_a"])
        yb = _exit_y_local(router, b, route["exit_b"])
        (ra, ca), (rb, cb) = ba.grid, bb.grid
        ka, kb = ra * 1e7 + 1e6 + ya, rb * 1e7 + 1e6 + yb
        plan = {"route": route, "segs": []}
        if ca == cb:
            seg = _Seg("V", ("vs", ca), *sorted((ka, kb)))
            v_street[ca].append(seg)
            plan["segs"] = [seg]
        else:
            h = ra + 1 if rb > ra else ra
            kh = h * 1e7
            s1 = _Seg("V", ("vs", ca), *sorted((ka, kh)))
            s2 = _Seg("H", ("hs", h), min(ca, cb), max(ca, cb))
            s3 = _Seg("V", ("vs", cb), *sorted((kb, kh)))
            v_street[ca].append(s1)
            h_street[h].append(s2)
            v_street[cb].append(s3)
            plan["segs"] = [s1, s2, s3]
        plans.append(plan)
    v_lanes = {s: _assign_lanes(segs) for s, segs in v_street.items()}
    h_lanes = {s: _assign_lanes(segs) for s, segs in h_street.items()}

    def street_size(lanes, minimum):
        return max(minimum, 2 * STREET_PAD + max(0, lanes - 1) * STREET_STEP)
    vs_w = [street_size(v_lanes.get(s, 0), STREET_MIN_X) for s in range(cols + 1)]
    hs_h = [street_size(h_lanes.get(s, 0), STREET_MIN_Y) for s in range(rows + 1)]
    vs_w[0] = max(vs_w[0], MARGIN)
    hs_h[0] = max(hs_h[0], MARGIN)

    col_x, x = [], 0.0
    street_x = []
    for c in range(cols):
        street_x.append(x)
        x += vs_w[c]
        col_x.append(x)
        x += col_w[c]
    street_x.append(x)
    width = x + vs_w[cols]
    row_y, y = [], 0.0
    street_y = []
    for r in range(rows):
        street_y.append(y)
        y += hs_h[r]
        row_y.append(y)
        y += row_h[r]
    street_y.append(y)
    height = y + hs_h[rows]
    for block in blocks:
        r, c = block.grid
        block.x, block.y = col_x[c], row_y[r]

    def v_lane_x(seg):
        s = seg.key[1]
        lanes = v_lanes[s]
        xs = _spread(lanes, street_x[s] + STREET_PAD - STREET_STEP / 2,
                     street_x[s] + vs_w[s] - STREET_PAD + STREET_STEP / 2, STREET_STEP)
        return xs[seg.lane]

    def h_lane_y(seg):
        s = seg.key[1]
        lanes = h_lanes[s]
        ys = _spread(lanes, street_y[s] + STREET_PAD - STREET_STEP / 2,
                     street_y[s] + hs_h[s] - STREET_PAD + STREET_STEP / 2, STREET_STEP)
        return ys[seg.lane]

    # ---------- пути ----------
    paths: List[Tuple[str, str, str, bool]] = []
    for route in router.routes:
        paths.append((route["a"], route["b"], _path(router.intra_points(route)), False))
    for plan in plans:
        route = plan["route"]
        a, b = route["a"], route["b"]
        pa = router.exit_points(a, route["exit_a"], route["exit_a"]["attach"]["off"])
        pb = router.exit_points(b, route["exit_b"], route["exit_b"]["attach"]["off"])
        pts = list(pa)
        segs = plan["segs"]
        y_cur = pa[-1][1]
        x_cur = pa[-1][0]
        for seg in segs:
            if seg.kind == "V":
                x_cur = v_lane_x(seg)
                pts.append((x_cur, y_cur))
            else:
                y_cur = h_lane_y(seg)
                pts.append((x_cur, y_cur))
        pts.append((x_cur, pb[-1][1]))
        pts.extend(reversed(pb))
        paths.append((a, b, _path(pts), True))

    pos = {vid: router.vertex_xy(vid) for vid in router.where}
    out_blocks = []
    for block in blocks:
        headers = []
        for k, row in enumerate(block.rows):
            for lvl, hx in row.headers:
                headers.append((lvl, block.x + hx, block.y + block.header_y[k]))
        out_blocks.append({"id": block.node_id, "name": block.name,
                           "x": block.x, "y": block.y,
                           "w": block.width, "h": block.height,
                           "headers": headers})
    return Scene(pos, out_blocks, (int(width), int(height)), paths)


def _exit_y_local(router: _Router, vid: str, ex: dict) -> float:
    """y выхода связи у края блока (в координатах блока)."""
    block = ex["block"]
    if ex["segs"]:
        return ex["segs"][-1].coord
    row, _col, y = router.where[vid]
    return block.rows[row].top + y + ex["attach"]["off"]
