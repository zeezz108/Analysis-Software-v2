"""
Модуль построения графа угроз безопасности для узла сети.

Строит ориентированный граф, где:
- Вершины — компоненты узла, распределённые по уровням ЭМВОС + доп. уровни
- Рёбра — пути распространения угроз

Граф узла — подграф общего графа топологии
-------------------------------------------
Раньше граф узла строился своими правилами: у него не было подсистем
доступа, файлов и процессов, сеансового уровня и уровня представления,
драйверы были тупиками, а роли ЦО/ТрО у большинства компонентов
расходились с общим графом. Теперь граф узла берётся из
models/topology_graph.py (build_node_graph): те же вершины, те же рёбра
и те же роли, что у этого узла в общем графе топологии, а связи — те же,
что стрелки на схеме ЭМВОС (NodeDecomposition.links()).
"""

from dataclasses import dataclass, field
from typing import List, Dict, Optional
from enum import IntEnum

from models.node import Node


# ============================================================================
# Типы угроз на рёбрах
# ============================================================================

class ThreatType:
    """Метки рёбер: роль объекта, в который ведёт ребро."""
    CO = "ЦО"       # Целевой объект — по нему можно ударить
    TRO = "ТрО"     # Транзитный объект — угроза проходит дальше
    PO = "ПО"       # Порядок Обработки (прежняя метка, не используется)
    CO_TRO = "ЦО,ТрО"  # Комбинация


# ============================================================================
# Уровни графа (порядок слева направо)
# ============================================================================

class GraphLevel(IntEnum):
    """Уровни графа угроз (горизонтальный порядок)."""
    ENTRY_POINT = 0       # Точки входа (ω) — физ. порты
    PHYSICAL = 1          # Физический уровень (f)
    DATA_LINK = 2         # Канальный уровень (z)
    NETWORK = 3           # Сетевой уровень (l)
    DRIVERS = 4           # Драйверы (i) — подсистема ОС
    ACCESS_CONTROL = 5    # Модели разграничения доступа (w)
    FILE_SYSTEM = 6       # Подсистема управления файлами (p)
    PROCESS_MGMT = 7      # Подсистема управления процессами (v)
    TRANSPORT = 8         # Транспортный уровень (t)
    SESSION = 9           # Сеансовый уровень (d)
    PRESENTATION = 10     # Уровень представления (r)
    APPLICATION = 11      # Прикладной уровень (q)
    NET_APPS = 12         # Сетевые приложения (прежний уровень, не заполняется)
    HARDWARE = 13         # Аппаратный уровень (а)
    USER = 14             # Пользовательский уровень (h)


LEVEL_LABELS = {
    GraphLevel.ENTRY_POINT: "Точки входа",
    GraphLevel.PHYSICAL: "Физический\nуровень",
    GraphLevel.DATA_LINK: "Канальный\nуровень",
    GraphLevel.NETWORK: "Сетевой\nуровень",
    GraphLevel.DRIVERS: "Драйверы",
    GraphLevel.ACCESS_CONTROL: "Разграничение\nдоступа",
    GraphLevel.FILE_SYSTEM: "Управление\nфайлами",
    GraphLevel.PROCESS_MGMT: "Управление\nпроцессами",
    GraphLevel.TRANSPORT: "Транспортный\nуровень",
    GraphLevel.SESSION: "Сеансовый\nуровень",
    GraphLevel.PRESENTATION: "Уровень\nпредставления",
    GraphLevel.APPLICATION: "Прикладной\nуровень",
    GraphLevel.NET_APPS: "Сетевые\nприложения",
    GraphLevel.HARDWARE: "Аппаратный\nуровень",
    GraphLevel.USER: "Пользовательский\nуровень",
}

# Коды уровней модели УБИ для фильтрации CVE (utils/level_filter.py).
# Совпадают с паспортом и с level_code_for(): аппаратный уровень — «a»
# (профиль фильтрации назван латинской буквой), пользовательский — «h».
# Точный код каждой вершины хранится в GraphVertex.level_code.
GRAPH_LEVEL_CODES = {
    GraphLevel.ENTRY_POINT:    "f",   # Точки входа — физические порты
    GraphLevel.PHYSICAL:       "f",
    GraphLevel.DATA_LINK:      "z",
    GraphLevel.NETWORK:        "l",
    GraphLevel.DRIVERS:        "i",
    GraphLevel.ACCESS_CONTROL: "w",
    GraphLevel.FILE_SYSTEM:    "p",
    GraphLevel.PROCESS_MGMT:   "v",
    GraphLevel.TRANSPORT:      "t",
    GraphLevel.SESSION:        "d",
    GraphLevel.PRESENTATION:   "r",
    GraphLevel.APPLICATION:    "q",
    GraphLevel.NET_APPS:       "q",   # Сетевые приложения — прикладной уровень
    GraphLevel.HARDWARE:       "a",   # Аппаратный уровень модели УБИ
    GraphLevel.USER:           "h",   # Пользовательский уровень модели УБИ
}


# Префиксы идентификаторов вершин — как в паспорте и на эталонном графе:
# аппаратный уровень «а» (а1.m, а12.m), пользовательский «h» (h1, h2).
# Раньше здесь стояли «h» у аппаратного и «u» у пользовательского уровня.
LEVEL_PREFIXES = {
    GraphLevel.ENTRY_POINT: "ω",
    GraphLevel.PHYSICAL: "f",
    GraphLevel.DATA_LINK: "z",
    GraphLevel.NETWORK: "l",
    GraphLevel.DRIVERS: "i",
    GraphLevel.ACCESS_CONTROL: "w",
    GraphLevel.FILE_SYSTEM: "p",
    GraphLevel.PROCESS_MGMT: "v",
    GraphLevel.TRANSPORT: "t",
    GraphLevel.SESSION: "d",
    GraphLevel.PRESENTATION: "r",
    GraphLevel.APPLICATION: "q",
    GraphLevel.NET_APPS: "q",
    GraphLevel.HARDWARE: "а",
    GraphLevel.USER: "h",
}

# Уровень графа по коду уровня модели УБИ (level_code_for)
LEVEL_BY_CODE = {
    "f": GraphLevel.PHYSICAL,
    "z": GraphLevel.DATA_LINK,
    "l": GraphLevel.NETWORK,
    "t": GraphLevel.TRANSPORT,
    "d": GraphLevel.SESSION,
    "r": GraphLevel.PRESENTATION,
    "q": GraphLevel.APPLICATION,
    "i": GraphLevel.DRIVERS,
    "w": GraphLevel.ACCESS_CONTROL,
    "p": GraphLevel.FILE_SYSTEM,
    "v": GraphLevel.PROCESS_MGMT,
    "a": GraphLevel.HARDWARE,
    "а": GraphLevel.HARDWARE,
    "h": GraphLevel.USER,
}


# ============================================================================
# Вершина и ребро графа
# ============================================================================

@dataclass
class GraphVertex:
    """Вершина графа угроз."""
    id: str                     # Уникальный ID: «ω1» у точек входа, иначе
                                # идентификатор компонента («f2.1», «а12.m»)
    label: str                  # Подпись (например "Порт ETH1 (RJ-45)", "TCP")
    level: GraphLevel           # Уровень
    description: str = ""       # Подробное описание
    component_name: str = ""    # Имя компонента из Node (для связки с CVE)
    # --- Связь с разложением и общим графом ---
    identifier: str = ""        # Идентификатор компонента в паспорте
                                # (у точки входа — «f1.1.1/а14.1»)
    level_code: str = ""        # Код уровня модели УБИ (level_code_for)
    component_type: str = ""    # protocol, interface, hardware, software …
    category: str = ""          # Роль в модели связей (port, os, driver …)
    origin: str = ""            # Почему компонент на схеме
    topology_id: str = ""       # Вершина общего графа: «<узел>::<идентификатор>»
    full_name: str = ""         # Имя компонента целиком, как в разложении
                                # («ОС сервера: Ubuntu||canonical|…») — для
                                # lookup_component_vulns


@dataclass
class GraphEdge:
    """Ребро графа угроз (направленное)."""
    source_id: str              # ID вершины-источника
    target_id: str              # ID вершины-цели
    threat_types: List[str] = field(default_factory=list)  # роль цели: ["ЦО", "ТрО"]
    label: str = ""             # Что передаётся: «передача кадров»


@dataclass
class ThreatGraph:
    """Полный граф угроз для одного узла."""
    node_name: str
    node_type: str
    vertices: List[GraphVertex] = field(default_factory=list)
    edges: List[GraphEdge] = field(default_factory=list)
    node_id: str = ""

    def get_vertices_by_level(self, level: GraphLevel) -> List[GraphVertex]:
        """Возвращает все вершины данного уровня."""
        return [v for v in self.vertices if v.level == level]

    def get_used_levels(self) -> List[GraphLevel]:
        """Возвращает список уровней, где есть хотя бы одна вершина."""
        levels = sorted(set(v.level for v in self.vertices))
        return levels

    def vertex_by_topology_id(self, topology_id: str) -> Optional[GraphVertex]:
        """Вершина по идентификатору вершины общего графа топологии."""
        return next((v for v in self.vertices if v.topology_id == topology_id),
                    None)

    def roles(self) -> Dict[str, str]:
        """Определяет роль каждой вершины: ЦО, ТрО или «ЦО, ТрО».

        Легенда плаката «Комплексные компьютерные атаки»: сплошной кружок —
        целевой объект, пунктирный — транзитный. На эталонном графе узла
        (Grafy_1_ARM.jpg) точки входа ω1…ω7 помечены только «ТрО», тупиковые
        компоненты — только «ЦО», всё остальное — «ЦО, ТрО».

        Отсюда правило:
            ТрО — у вершины есть исходящие рёбра: угроза проходит дальше
            ЦО  — вершина не является точкой входа: по ней можно ударить

        Это структурное свойство графа, то же правило, что в общем графе
        топологии, — роли в обоих графах совпадают.

        Returns:
            Словарь «идентификатор вершины → подпись роли»
        """
        outgoing = {edge.source_id for edge in self.edges}
        result: Dict[str, str] = {}
        for vertex in self.vertices:
            is_entry = vertex.level == GraphLevel.ENTRY_POINT
            is_transit = vertex.id in outgoing
            is_target = not is_entry
            if is_target and is_transit:
                result[vertex.id] = "ЦО, ТрО"
            elif is_target:
                result[vertex.id] = "ЦО"
            elif is_transit:
                result[vertex.id] = "ТрО"
            else:
                result[vertex.id] = ""
        return result


# ============================================================================
# Построитель графа
# ============================================================================

def _clean(name: str) -> str:
    """Имя без служебной CPE-приписки «||vendor|product|version»."""
    return str(name or "").split("||", 1)[0].strip().rstrip("- ").strip()


def _component_name(vertex) -> str:
    """Имя компонента для поиска CVE: модель без русского префикса.

    «ОС сервера: Ubuntu 22.04||canonical|…» → «Ubuntu 22.04||canonical|…» —
    так, как его раньше передавало окно графа в extract_cpe_components.
    Протоколам и подсистемам имя не нужно: их ищут по подписи.
    """
    if vertex.component_type not in ("hardware", "software", "peripheral"):
        return ""
    name = vertex.name
    head = name.split("||", 1)[0]
    if ":" in head:
        return name.split(":", 1)[1].strip()
    return name


class ThreatGraphBuilder:
    """Строит граф угроз узла как его часть общего графа топологии."""

    def __init__(self, node: Node):
        self.node = node
        self.vertices: List[GraphVertex] = []
        self.edges: List[GraphEdge] = []

    def build(self) -> ThreatGraph:
        """Основной метод — строит полный граф.

        Вершины, рёбра и роли берутся из build_node_graph() — той же
        сборки, что у узла в общем графе топологии. Точки входа получают
        идентификаторы ω1, ω2 … как на эталоне, остальные вершины —
        идентификаторы компонентов из паспорта.
        """
        from models.topology_graph import build_node_graph

        topology = build_node_graph(self.node)
        ids: Dict[str, str] = {}
        entries = 0
        for key in topology.by_node.get(self.node.id, []):
            vertex = topology.vertices[key]
            if vertex.is_entry_point:
                entries += 1
                graph_id = f"ω{entries}"
                level = GraphLevel.ENTRY_POINT
            else:
                graph_id = vertex.identifier or vertex.name
                level = LEVEL_BY_CODE.get(vertex.level_code,
                                          GraphLevel.APPLICATION)
            ids[key] = graph_id
            self.vertices.append(GraphVertex(
                id=graph_id,
                label=_clean(vertex.name),
                level=level,
                description=vertex.description,
                component_name=_component_name(vertex),
                identifier=vertex.identifier,
                level_code=vertex.level_code,
                component_type=vertex.component_type,
                category=vertex.category,
                origin=vertex.origin,
                topology_id=key,
                full_name=vertex.name,
            ))

        # Вершины — по уровням слева направо; сама ОС (q0) открывает
        # колонку прикладного уровня, остальной порядок — как в разложении
        self.vertices.sort(key=lambda v: (v.level, v.category != "os"))

        for source, targets in topology.adjacency.items():
            if source not in ids:
                continue
            for target in targets:
                if target not in ids:
                    continue
                role = topology.vertices[target].role
                self.edges.append(GraphEdge(
                    source_id=ids[source],
                    target_id=ids[target],
                    threat_types=[part.strip() for part in role.split(",")
                                  if part.strip()],
                    label=topology.edge_labels.get((source, target), ""),
                ))

        return ThreatGraph(
            node_name=self.node.name,
            node_type=self.node.type,
            vertices=self.vertices,
            edges=self.edges,
            node_id=self.node.id,
        )

    # ------------------------------------------------------------------
    # Вспомогательные
    # ------------------------------------------------------------------

    def _get_os_name(self) -> str:
        """Имя ОС узла — с любым префиксом окна свойств («ОС сервера:» …)."""
        from models.osi_decomposition import is_os_item
        for item in self.node.properties.get("software", []):
            if isinstance(item, str) and is_os_item(item):
                name = item.split(":", 1)[1].strip()
                return name.split("||")[0].strip().rstrip("- ")
        return ""
