"""
Единый граф декомпозиции всей топологии — основа для волнового алгоритма.

Зачем нужен модуль
------------------
Волновому алгоритму нужен граф **всей** сети сразу, где вершины
компонентов разных узлов связаны через физические линии связи. Именно по
такому графу на эталонной схеме проложен маршрут χ3: он спускается по стеку
маршрутизатора, пересекает кабель и поднимается по стеку сервера.

Граф угроз одного узла (models/threat_graph.py) — это подграф этого графа:
те же вершины, те же рёбра и те же роли ЦО/ТрО. Раньше граф узла строился
своими правилами и расходился с общим графом.

Откуда берутся рёбра
--------------------
Внутри узла — из NodeDecomposition.links(): это единый источник связей,
по нему же рисуются стрелки схемы ЭМВОС. Правила взяты с эталонного графа
узла Grafy_1_ARM.jpg и плаката «Модели определения объектов деструктивного
воздействия», где каждое ребро подписано словом «Используется:»:

    магистраль между уровнями (несущие компоненты) → «для прохождения»,
                                                     ребро в обе стороны
    ответвление к конкретному объекту              → «для подмены, для
                                                     блокировки, для получения
                                                     доступа», ребро внутрь

Между узлами — по физическим линиям связи: порт одного узла ↔ порт другого.
Порт ищется по идентификатору порта, а не по имени.

ЦО и ТрО
--------
Легенда плаката «Комплексные компьютерные атаки»: сплошной кружок — целевой
объект, пунктирный — транзитный. На графе одного АРМ (Grafy_1_ARM.jpg) точки
входа `ω1…ω7` помечены только ТрО, тупиковые компоненты — только ЦО,
всё остальное — «ЦО, ТрО». Отсюда правило:

    ТрО — если у вершины есть исходящие рёбра (угроза может пройти дальше)
    ЦО  — если вершина не является точкой входа (по ней можно ударить)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, TYPE_CHECKING

from models.osi_decomposition import (NodeDecomposition, OSILevel,
                                      level_code_for, link_port_ids)

if TYPE_CHECKING:
    from models.node import Node
    from models.zone import Board

__all__ = [
    "TopologyVertex",
    "TopologyGraph",
    "build_topology_graph",
    "build_node_graph",
    "STACK_ORDER",
    "origin_node_for_entry",
    "firewall_blocked_nodes",
    "impassable_vertices",
    "firewall_blocked_map",
]


# Порядок уровней стека ЭМВОС снизу вверх. Волна поднимается по нему
# от точки входа и спускается обратно при переходе на соседний узел.
STACK_ORDER: List[str] = ["f", "z", "l", "t", "d", "r", "q"]


# ===================================================================
# Вершина графа
# ===================================================================

@dataclass
class TopologyVertex:
    """Компонент конкретного узла как вершина графа всей топологии.

    Attributes:
        id: Уникальный в пределах топологии идентификатор «<узел>::<компонент>»
        node_id: Идентификатор узла
        node_name: Имя узла для отображения
        node_type: Тип узла (ARM, Server, Router…)
        identifier: Идентификатор компонента в паспорте (t1, z4, а12.m)
        name: Наименование компонента
        level_code: Буквенный код уровня модели УБИ
        component_type: protocol, interface, subsystem, hardware, software…
        is_entry_point: True для физических портов — точек входа УБИ (ω)
        is_target: ЦО — по компоненту можно нанести удар
        is_transit: ТрО — угроза может пройти через компонент дальше
        port_id: Для точки входа — идентификатор порта узла (port_id)
        category: Роль компонента в модели связей (port, os, driver …),
            см. OSIComponent.category
        description: Краткое описание компонента
        origin: Почему компонент оказался на схеме
    """

    id: str
    node_id: str
    node_name: str
    node_type: str
    identifier: str
    name: str
    level_code: str
    component_type: str
    is_entry_point: bool = False
    is_target: bool = False
    is_transit: bool = False
    port_id: str = ""
    category: str = ""
    description: str = ""
    origin: str = ""

    @property
    def role(self) -> str:
        """Подпись роли, как на эталонном графе: «ЦО», «ТрО» или «ЦО, ТрО»."""
        if self.is_target and self.is_transit:
            return "ЦО, ТрО"
        if self.is_target:
            return "ЦО"
        if self.is_transit:
            return "ТрО"
        return ""

    @property
    def title(self) -> str:
        """Читаемое имя вида «АРМ 1.1 · TCP»."""
        return f"{self.node_name} · {self.name}"


# ===================================================================
# Граф
# ===================================================================

@dataclass
class TopologyGraph:
    """Граф компонентов всей топологии со связями между узлами."""

    vertices: Dict[str, TopologyVertex] = field(default_factory=dict)
    adjacency: Dict[str, List[str]] = field(default_factory=dict)
    entry_points: List[str] = field(default_factory=list)
    # Компоненты каждого узла — для быстрой выборки
    by_node: Dict[str, List[str]] = field(default_factory=dict)
    # Подпись ребра внутри узла: что передаётся («передача кадров»)
    edge_labels: Dict[tuple, str] = field(default_factory=dict)

    # ----- Построение -----

    def add_vertex(self, vertex: TopologyVertex) -> str:
        """Добавляет вершину и возвращает её идентификатор.

        Раньше вершина с повторным идентификатором молча отбрасывалась,
        и из графа пропадали компоненты (два накопителя с одинаковым
        «а8.m» давали одну вершину). Разложение теперь даёт уникальные
        идентификаторы, а на случай ошибки повтор получает суффикс «#2»,
        «#3» — компонент не теряется.
        """
        if vertex.id in self.vertices:
            base, number = vertex.id, 2
            while f"{base}#{number}" in self.vertices:
                number += 1
            vertex.id = f"{base}#{number}"
            print(f"[Граф] повторный идентификатор {base!r} "
                  f"({vertex.node_name} · {vertex.name}) — переименован")
        self.vertices[vertex.id] = vertex
        self.adjacency.setdefault(vertex.id, [])
        self.by_node.setdefault(vertex.node_id, []).append(vertex.id)
        if vertex.is_entry_point:
            self.entry_points.append(vertex.id)
        return vertex.id

    def connect(self, source: str, target: str, both: bool = True) -> None:
        """Соединяет вершины. По умолчанию в обе стороны.

        Угроза поднимается по стеку при приёме данных и спускается при
        передаче, поэтому переходы между уровнями двусторонние.
        """
        if source == target:
            return
        if source not in self.vertices or target not in self.vertices:
            return
        neighbours = self.adjacency.setdefault(source, [])
        if target not in neighbours:
            neighbours.append(target)
        if both:
            self.connect(target, source, both=False)

    # ----- Запросы -----

    @property
    def edge_count(self) -> int:
        """Число направленных рёбер."""
        return sum(len(v) for v in self.adjacency.values())

    def vertices_of_level(self, node_id: str, level_code: str) -> List[str]:
        """Вершины заданного уровня внутри одного узла."""
        return [vid for vid in self.by_node.get(node_id, [])
                if self.vertices[vid].level_code == level_code
                and not self.vertices[vid].is_entry_point]

    def targets(self) -> List[str]:
        """Все вершины, которые могут быть целевым объектом."""
        return [vid for vid, v in self.vertices.items() if v.is_target]

    def entry_for_port(self, node_id: str, port_id: str) -> Optional[str]:
        """Вершина точки входа, соответствующая порту узла (по port_id)."""
        if not port_id:
            return None
        for vid in self.by_node.get(node_id, []):
            vertex = self.vertices[vid]
            if vertex.is_entry_point and vertex.port_id == port_id:
                return vid
        return None

    def describe(self) -> str:
        """Краткая сводка — для журнала и отладки."""
        return (f"узлов {len(self.by_node)}, вершин {len(self.vertices)}, "
                f"рёбер {self.edge_count}, точек входа {len(self.entry_points)}")


# ===================================================================
# Сборка
# ===================================================================

def vertex_id(node_id: str, identifier: str) -> str:
    """Идентификатор вершины в графе топологии: «<узел>::<компонент>»."""
    return f"{node_id}::{identifier}"


def _make_vertex(node: "Node", comp) -> TopologyVertex:
    """Создаёт вершину из компонента разложения узла."""
    is_entry = (comp.component_type == "interface"
                and comp.level is OSILevel.PHYSICAL)
    return TopologyVertex(
        id=vertex_id(node.id, comp.identifier or comp.name),
        node_id=node.id,
        node_name=node.name,
        node_type=node.type,
        identifier=comp.identifier or "",
        name=comp.name,
        level_code=level_code_for(comp),
        component_type=comp.component_type,
        is_entry_point=is_entry,
        port_id=getattr(comp, "port_id", "") if is_entry else "",
        category=getattr(comp, "category", ""),
        description=comp.description or "",
        origin=getattr(comp, "origin", "") or "",
    )


def _build_node(graph: TopologyGraph, node: "Node",
                decomposition: Optional[NodeDecomposition] = None
                ) -> NodeDecomposition:
    """Раскладывает узел на компоненты и связывает их внутри узла.

    Вершины — все компоненты разложения, без потерь: число вершин узла
    равно числу компонентов. Рёбра — связи NodeDecomposition.links(),
    те же, что стрелки на схеме ЭМВОС.
    """
    decomposition = decomposition or NodeDecomposition(node)
    components = decomposition.get_all_components()
    by_identifier: Dict[str, str] = {}
    for comp in components:
        added = graph.add_vertex(_make_vertex(node, comp))
        by_identifier.setdefault(comp.identifier, added)

    for source, target, label, both in decomposition.links(detailed=True):
        a, b = by_identifier.get(source), by_identifier.get(target)
        if not a or not b:
            continue
        graph.connect(a, b, both=both)
        graph.edge_labels[(a, b)] = label
        if both:
            graph.edge_labels.setdefault((b, a), label)
    return decomposition


def _port_vertex(graph: TopologyGraph, node: "Node",
                 port_id: str) -> Optional[str]:
    """Находит вершину точки входа, соответствующую порту узла.

    Порт ищется по идентификатору: у узла может быть два порта с одним
    именем (после удаления ETH1 окно добавляет второй «ETH2»), и поиск по
    имени цеплял обе связи к первому из них. Если идентификатор не задан
    (старые схемы), подходит единственная сетевая точка входа узла.
    """
    found = graph.entry_for_port(node.id, port_id)
    if found or port_id:
        return found
    entries = [vid for vid in graph.by_node.get(node.id, [])
               if graph.vertices[vid].is_entry_point]
    return entries[0] if len(entries) == 1 else None


def _connect_nodes(graph: TopologyGraph, board: "Board",
                   skipped: Set[str]) -> None:
    """Связывает узлы через физические линии связи.

    Это единственные рёбра, выводящие волну за пределы узла — на эталонной
    схеме им соответствует шаг χ3.5, переход с порта маршрутизатора
    на порт сервера. У Wi-Fi-связи порты берутся из wifi_ap_port_id
    и wifi_client_port_id (см. link_port_ids).

    Отдельно обрабатывается транзит через неразложенные узлы. «Интернет» —
    абстрактный провайдер без собственной архитектуры, он не раскладывается
    на компоненты, но именно через него на плакате соединены зоны ТИМ-1,
    ТИМ-2 и ТИМ-3. Если просто пропустить такой узел, граф распадётся
    на несвязные куски и волна застрянет в первой зоне. Поэтому всё, что
    подключено к цепочке пропущенных узлов, соединяется напрямую.
    """
    # --- Прямые связи между разложенными узлами ---
    for link in board.links:
        if link.a is None or link.b is None:
            continue
        if link.a.id in skipped or link.b.id in skipped:
            continue

        port_a, port_b = link_port_ids(link)
        end_a = _port_vertex(graph, link.a, port_a)
        end_b = _port_vertex(graph, link.b, port_b)
        if end_a and end_b:
            graph.connect(end_a, end_b)

    if not skipped:
        return

    # --- Транзит через пропущенные узлы ---
    # Пропущенные узлы могут соединяться друг с другом, поэтому сначала
    # находим их связные группы, а потом сшиваем всё, что к группе подключено.
    transit_links: Dict[str, Set[str]] = {n: set() for n in skipped}
    attached: Dict[str, List[str]] = {n: [] for n in skipped}

    for link in board.links:
        if link.a is None or link.b is None:
            continue
        a_skipped, b_skipped = link.a.id in skipped, link.b.id in skipped
        if a_skipped and b_skipped:
            transit_links[link.a.id].add(link.b.id)
            transit_links[link.b.id].add(link.a.id)
        elif a_skipped or b_skipped:
            port_a, port_b = link_port_ids(link)
            transit, real, port = ((link.a, link.b, port_b) if a_skipped
                                   else (link.b, link.a, port_a))
            vertex = _port_vertex(graph, real, port)
            if vertex:
                attached[transit.id].append(vertex)

    # Обход групп: все концы одной группы видят друг друга
    unvisited = set(skipped)
    while unvisited:
        stack = [unvisited.pop()]
        group_ends: List[str] = []
        while stack:
            current = stack.pop()
            group_ends.extend(attached.get(current, []))
            for neighbour in transit_links.get(current, ()):
                if neighbour in unvisited:
                    unvisited.discard(neighbour)
                    stack.append(neighbour)

        unique_ends = list(dict.fromkeys(group_ends))
        for i, source in enumerate(unique_ends):
            for target in unique_ends[i + 1:]:
                graph.connect(source, target)


def _mark_roles(graph: TopologyGraph) -> None:
    """Расставляет метки ЦО и ТрО по правилу эталонного графа."""
    for vertex_key, vertex in graph.vertices.items():
        vertex.is_transit = bool(graph.adjacency.get(vertex_key))
        vertex.is_target = not vertex.is_entry_point


def build_topology_graph(board: "Board",
                         skip_types: Sequence[str] = ("Internet",)
                         ) -> TopologyGraph:
    """Строит граф компонентов всей топологии.

    Args:
        board: Схема сети с узлами и связями
        skip_types: Типы узлов, которые не раскладываются на компоненты.
            «Интернет» — абстрактный узел-провайдер без собственной
            архитектуры, он служит источником угрозы, а не её объектом

    Returns:
        Граф, готовый для запуска волнового алгоритма
    """
    graph = TopologyGraph()

    skipped = {node.id for node in board.nodes if node.type in skip_types}
    for node in board.nodes:
        if node.id in skipped:
            continue
        _build_node(graph, node)

    _connect_nodes(graph, board, skipped)
    _mark_roles(graph)
    return graph


def build_node_graph(node: "Node") -> TopologyGraph:
    """Граф компонентов одного узла — та же часть общего графа топологии.

    Рёбра между узлами касаются только портов, поэтому вершины, рёбра
    внутри узла и роли ЦО/ТрО здесь совпадают с общим графом. На этом
    строится граф угроз узла (models/threat_graph.py).
    """
    graph = TopologyGraph()
    _build_node(graph, node)
    _mark_roles(graph)
    return graph


# ===================================================================
# Межсетевой экран и маршруты УБИ
# ===================================================================
#
# Контракт (используют views/*, models/kka.py и страницы схем):
#
#   origin_node_for_entry(graph, board, entry_vertex_id) -> str
#   firewall_blocked_nodes(board, origin_node_id, matrix=None) -> Set[str]
#   impassable_vertices(graph, board, origin_node_id, matrix=None) -> Set[str]
#   firewall_blocked_map(graph, board) -> Dict[str, List[str]]
#
# Правило: если матрица связности говорит, что трафик из узла-источника
# к узлу X запрещён межсетевым экраном (статус BLOCKED), волна УБИ от этого
# источника не проходит через компоненты узла X. Узел, на котором стоит
# экран, атаковать по-прежнему можно.


def origin_node_for_entry(graph: TopologyGraph, board: "Board",
                          entry_vertex_id: str) -> str:
    """Откуда приходит атака через точку входа.

    Порт с линией связи — атака приходит с узла на другом конце линии
    (WAN маршрутизатора → «Интернет»). Порт без связи (USB, свободный
    разъём) — источник сам узел: физический доступ.

    Порт сравнивается по идентификатору (port_id), который хранит вершина.
    Раньше сравнивалось имя вершины «Порт ETH1-WAN (RJ-45)» с именем порта
    «ETH1-WAN», они не совпадали, и источником всегда оказывался сам узел.
    """
    vertex = graph.vertices.get(entry_vertex_id)
    if vertex is None:
        return ""
    port_id = vertex.port_id
    if not port_id:
        return vertex.node_id
    for link in board.links:
        if link.a is None or link.b is None:
            continue
        port_a, port_b = link_port_ids(link)
        if link.a.id == vertex.node_id and port_a == port_id:
            return link.b.id
        if link.b.id == vertex.node_id and port_b == port_id:
            return link.a.id
    return vertex.node_id


def firewall_blocked_nodes(board: "Board", origin_node_id: str,
                           matrix=None) -> Set[str]:
    """Узлы, трафик к которым из origin запрещён межсетевым экраном."""
    from models.connectivity_matrix import ConnectivityMatrix, ConnectivityStatus
    if not origin_node_id:
        return set()
    if matrix is None:
        matrix = ConnectivityMatrix(board)
    blocked: Set[str] = set()
    for node in board.nodes:
        if node.id == origin_node_id:
            continue
        _ok, status, _reason = matrix.can_communicate(origin_node_id, node.id)
        if status == ConnectivityStatus.BLOCKED:
            blocked.add(node.id)
    return blocked


def impassable_vertices(graph: TopologyGraph, board: "Board",
                        origin_node_id: str, matrix=None) -> Set[str]:
    """Вершины, через которые волна от origin не проходит.

    Передаётся в wave.propagate как условие проходимости:
    ``propagate(adj, [entry], passable=lambda v: v not in blocked)``.
    """
    result: Set[str] = set()
    for node_id in firewall_blocked_nodes(board, origin_node_id, matrix):
        result.update(graph.by_node.get(node_id, []))
    return result


def firewall_blocked_map(graph: TopologyGraph, board: "Board") -> Dict[str, List[str]]:
    """Для страниц: узел-источник → непроходимые для него вершины."""
    from models.connectivity_matrix import ConnectivityMatrix
    matrix = ConnectivityMatrix(board)
    return {node.id: sorted(impassable_vertices(graph, board, node.id, matrix))
            for node in board.nodes}
