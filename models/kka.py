"""
Комплексная компьютерная атака (ККА) — сборка вектора атаки по этапам.

Что строится
------------
На плакате «Комплексные компьютерные атаки» вектор выписан вручную:

    1 этап  внедрение и легализация. Атака типа «Брутфорс».
            Вектор: Точка входа УБИ (Маршрутизатор 3.1) → ЦО №1
    4 этап  НСД к защищаемой информации. Атака вредоносным кодом.
            Вектор: АРМ 1.1 → ТрО №4.1 → ТрО №4.2 → ТрО №4.3 → ТрО №4.4 → ЦО №4

Модуль считает то же самое автоматически: волновым алгоритмом по графу
компонентов всей топологии.

Правило выбора целей
--------------------
Атака идёт узел за узлом, всё дальше от точки входа, а целевой объект
предыдущего этапа становится плацдармом для следующего:

    позиция = точка входа УБИ
    для каждого этапа N = 1…4:
        пустить волну из позиции
        кандидаты = компоненты с уязвимостями класса αN на узлах,
                    которые ещё не были целью и лежат не ближе предыдущего
        ЦО[N] = этапы 1–3: ближайший узел, внутри него самый критичный
                этап 4:    самый удалённый узел — там защищаемые данные
        маршрут[N] = обратный ход волны от ЦО[N] к позиции
        позиция = плацдарм в узле ЦО[N]: сама ЦО[N], если из неё есть
                  выход, иначе ближайшая несущая вершина того же узла

Подробное обоснование двух разных критериев — в docstring build_kka_vector().

Плацдарм, а не сама цель
------------------------
Многие цели — тупики: ARP, ICMP, MAC- и IP-адрес, ARP-таблица, файловые
системы, периферия. Рёбер наружу у них нет (это атрибуты и структуры данных,
а не протоколы переноса), и волна, пущенная из такой вершины, никуда не
идёт. Раньше следующий этап стартовал прямо с цели, и вектор обрывался:
«α1 = Маршрутизатор · ARP, α2–α4 не реализуется». Захвачен при этом узел,
а не одна запись в ARP-таблице, поэтому следующий этап стартует с несущей
вершины того же узла — той, через которую волна пришла к цели.

Межсетевой экран
----------------
Если матрица связности запрещает трафик из узла-источника к узлу X
(статус BLOCKED), волна от этого источника через компоненты X не идёт.
Источник первого этапа — узел, откуда атака приходит в точку входа
(для WAN-порта — «Интернет»), у следующих этапов — узел цели предыдущего.
Проходимость задаёт параметр passable_from build_kka_vector().

Профили CWE взяты из колонки «Категории уязвимостей» схемы Shablon_atak.jpg
напротив каждого этапа.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import (Callable, Dict, Iterable, List, Mapping, Optional,
                    Sequence, Set, Tuple)

from config.kka_stages import stage_attack, stage_name, stage_result
from models.wave import count_routes, propagate, rank_routes, restore_route

__all__ = [
    "StageProfile",
    "STAGE_PROFILES",
    "KKAStage",
    "build_kka_vector",
    "steps_word",
    "default_entry_point",
    "entry_origins",
    "firewall_reason",
    "firewall_label",
    "firewall_note",
    "names_text",
    "ru_plural",
    "firewall_passable",
    "firewall_describer",
    "firewall_page_data",
    "NOTE_NO_TARGETS",
    "NOTE_NO_PATH",
    "NOTE_BLOCKED",
    "VulnSearch",
    "SEARCHABLE_TYPES",
    "cwe_numbers",
]


# ===================================================================
# Профили этапов
# ===================================================================

@dataclass(frozen=True)
class StageProfile:
    """Описание одного этапа комплексной компьютерной атаки.

    Attributes:
        number: Номер этапа, 1–4
        name: Название этапа с плаката
        attack_type: Тип простой компьютерной атаки (ПКА)
        capec_chain: Цепочка CAPEC от категории к частному — со схемы
        cwe_profile: Классы слабостей, по которым выбирается цель этапа
        expected_result: Формулировка результата с плаката
        color: Цвет этапа на схеме (оранжевый, синий, красный, малиновый)
    """

    number: int
    name: str
    attack_type: str
    capec_chain: str
    cwe_profile: Set[int]
    expected_result: str
    color: str


# Порядок соответствует α1…α4 на эталонной схеме. Названия, вид ПКА
# и результат этапа — с плаката «Шаблон атак», единый источник для всех
# окон: config/kka_stages.py
STAGE_PROFILES: List[StageProfile] = [
    StageProfile(
        number=1,
        name=stage_name(1),
        attack_type=stage_attack(1),
        capec_chain="CAPEC-118 → 169 → 292 → 285",
        # Раскрытие информации: разведка, обнаружение хоста, сбор сведений
        cwe_profile={200, 209, 359, 532, 538, 306, 307, 522},
        expected_result=stage_result(1),
        color="#D97706",   # оранжевый — α1 на схеме
    ),
    StageProfile(
        number=2,
        name=stage_name(2),
        attack_type=stage_attack(2),
        capec_chain="CAPEC-255 → 123 → 100",
        # Манипулирование памятью: переполнение буфера и родственное
        cwe_profile={119, 120, 121, 122, 125, 787, 805, 190, 415, 416, 131},
        expected_result=stage_result(2),
        color="#2563EB",   # синий — α2
    ),
    StageProfile(
        number=3,
        name=stage_name(3),
        attack_type=stage_attack(3),
        capec_chain="CAPEC-152 → 242",
        # Внедрение непредусмотренных элементов и кода
        cwe_profile={77, 78, 88, 94, 502, 611, 917, 74, 20},
        expected_result=stage_result(3),
        color="#7C3AED",   # фиолетовый — α3
    ),
    StageProfile(
        number=4,
        name=stage_name(4),
        attack_type=stage_attack(4),
        capec_chain="CAPEC-225 → 122",
        # Нарушение контроля доступа, злоупотребление привилегиями
        cwe_profile={269, 250, 264, 276, 284, 285, 732, 862, 863, 1317},
        expected_result=stage_result(4),
        color="#DC2626",   # красный — α4
    ),
]




# ===================================================================
# Результат: этап вектора ККА
# ===================================================================

@dataclass
class KKAStage:
    """Один рассчитанный этап вектора атаки.

    Attributes:
        profile: Профиль этапа
        source_id: Откуда начинается этап (точка входа или плацдарм,
            захваченный на прошлом этапе)
        target_id: Целевой объект этапа — ЦО №N
        route: Маршрут по вершинам, от источника к цели
        route_count: Сколько всего кратчайших маршрутов ведёт к цели
        criticality: Критичность V целевого объекта по методике ФСТЭК
        cve_id: Уязвимость, по которой цель отобрана
        reachable: Дошла ли волна до подходящей цели
        note: Пояснение, если этап нереализуем
        foothold_id: Плацдарм для следующего этапа — сама цель, если из неё
            есть выход, иначе несущая вершина того же узла
        origin_node: Узел-источник трафика этапа: по нему межсетевой экран
            решает, куда волна этапа пройти не может
        blocked_nodes: Узлы с подходящими целями, до которых волну не
            пустил межсетевой экран (если этап из-за этого не реализуется)
    """

    profile: StageProfile
    source_id: str = ""
    target_id: str = ""
    route: List[str] = field(default_factory=list)
    route_count: int = 0
    criticality: float = 0.0
    cve_id: str = ""
    reachable: bool = False
    note: str = ""
    foothold_id: str = ""
    origin_node: str = ""
    blocked_nodes: List[str] = field(default_factory=list)

    @property
    def steps(self) -> int:
        """Число шагов маршрута — переходов (рёбер), без самой точки старта.

        Единое определение для всех окон и страниц: маршрут из N вершин
        делает N − 1 шагов.
        """
        return max(len(self.route) - 1, 0)


def steps_word(count: int) -> str:
    """«1 шаг», «3 шага», «10 шагов» — подпись к числу переходов."""
    count = int(count)
    tail = count % 100
    if 11 <= tail <= 14:
        word = "шагов"
    elif count % 10 == 1:
        word = "шаг"
    elif count % 10 in (2, 3, 4):
        word = "шага"
    else:
        word = "шагов"
    return f"{count} {word}"


# ===================================================================
# Сборка вектора
# ===================================================================

_CWE_RE = re.compile(r"\b(\d{1,4})\b")

# Пояснения к нереализуемому этапу. Те же строки повторены в JavaScript
# страницы «Маршруты УБИ» (utils/kka_html.py) — менять вместе
NOTE_NO_TARGETS = ("Нет компонентов с уязвимостями этого класса на узлах, "
                   "ещё не захваченных атакой — этап не реализуется")
NOTE_NO_PATH = ("Компоненты с уязвимостями этого класса есть, но волна "
                "от плацдарма до них не доходит: нет связи — этап "
                "не реализуется")
NOTE_BLOCKED = ("Компоненты с уязвимостями этого класса есть, но трафик "
                "к ним запрещён межсетевым экраном — этап не реализуется")


def _cwe_numbers(raw: object) -> Set[int]:
    """Достаёт номера CWE из строки вида «CWE-119, CWE-787»."""
    if not raw:
        return set()
    return {int(n) for n in _CWE_RE.findall(str(raw))}


def cwe_numbers(cves: Iterable[Mapping]) -> Set[int]:
    """Номера CWE из выборки уязвимостей — по ним подбираются цели этапов."""
    found: Set[int] = set()
    for cve in cves or []:
        found |= _cwe_numbers(cve.get("cwe_id") or cve.get("cwe") or "")
    return found


def _foothold(adjacency: Mapping[str, Sequence[str]], route: Sequence[str],
              target: str, node_of: Callable[[str], str]) -> str:
    """Плацдарм следующего этапа в узле, захваченном на этом этапе.

    Если из цели есть выход — это она сама. Иначе цель — тупик (ARP,
    IP-адрес, файловая система…), и следующий этап начинается с ближайшей
    по маршруту вершины того же узла, у которой выход есть: через неё
    волна к цели и пришла. Захвачен узел, а не одна запись в ARP-таблице.
    """
    if adjacency.get(target):
        return target
    node = node_of(target)
    for vid in reversed(list(route)[:-1]):
        if node_of(vid) == node and adjacency.get(vid):
            return vid
    # В узле цели выхода нет вовсе — атака продолжается оттуда, откуда
    # пришла в узел (предпоследняя вершина маршрута)
    return route[-2] if len(route) >= 2 else target


def build_kka_vector(adjacency: Dict[str, Sequence[str]],
                     entry_point: str,
                     assessments: Dict[str, object],
                     cwe_of: Callable[[str], Set[int]],
                     criticality_of: Callable[[str], float],
                     node_of: Callable[[str], str],
                     stages: Optional[Sequence[StageProfile]] = None,
                     passable_from: Optional[
                         Callable[[str], Optional[Callable[[str], bool]]]] = None,
                     entry_origin: Optional[str] = None,
                     describe_block: Optional[
                         Callable[[str, List[str]], str]] = None,
                     ) -> List[KKAStage]:
    """Строит вектор ККА: четыре этапа с маршрутами по компонентам.

    Правило продвижения взято с плаката. Там атака идёт узел за узлом,
    всё дальше от точки входа:

        этап 1  ЦО №1 — Маршрутизатор 3.1  (сам узел входа)
        этап 2  ЦО №2 — АРМ 3.1            (соседний узел той же зоны)
        этап 3  ЦО №3 — АРМ 1.1            (узел следующей зоны, ЛВС)
        этап 4  ЦО №4 — Сервер БД          (самое ценное, в ЦОД)

    Отсюда два разных критерия отбора:

    - **Этапы 1–3** берут ближайший подходящий узел, до которого волна
      доходит дальше, чем до цели предыдущего этапа. Внутри узла —
      самый критичный компонент. Так атака расширяется постепенно,
      а не прыгает сразу к самому ценному активу.
    - **Этап 4** — «НСД к защищаемой информации» — берёт самый критичный
      компонент из оставшихся: это цель всей атаки.

    На каждом этапе целевой объект должен быть на новом узле: повторно
    бить по уже захваченному узлу смысла нет. Следующий этап начинается
    с плацдарма в захваченном узле — см. _foothold().

    Из всех кратчайших маршрутов до цели берётся самый опасный — с
    наибольшей суммарной критичностью вершин (rank_routes), как на
    странице «Маршруты УБИ».

    Args:
        adjacency: Граф смежности всей топологии
        entry_point: Точка входа УБИ, откуда начинается атака
        assessments: Оценки компонентов (нужны, чтобы отобрать уязвимые)
        cwe_of: Классы слабостей компонента
        criticality_of: Критичность V компонента по методике ФСТЭК
        node_of: Узел, которому принадлежит компонент
        stages: Профили этапов; по умолчанию STAGE_PROFILES
        passable_from: Межсетевой экран. Получает узел-источник трафика
            и возвращает условие проходимости вершины для волны от него
            (или None — проходимы все). Без параметра экран не учитывается
        entry_origin: Узел-источник первого этапа — откуда атака приходит
            в точку входа (для WAN-порта — «Интернет»). По умолчанию —
            узел самой точки входа
        describe_block: Текст пояснения, если цели этапа закрыты экраном:
            получает узел-источник и узлы с недоступными целями

    Returns:
        Список этапов. Этап без подходящей цели помечается reachable=False —
        это тоже результат анализа: атака по такому сценарию не проходит.
    """
    profiles = list(stages) if stages else list(STAGE_PROFILES)
    result: List[KKAStage] = []

    # Глубина каждого узла от исходной точки входа — по ней меряется,
    # насколько этап продвинул атаку вглубь сети. Это мера расположения
    # узла в топологии, поэтому экран здесь не учитывается
    base_wave = propagate(adjacency, [entry_point])
    node_depth: Dict[str, int] = {}
    for vid, depth in base_wave.distance.items():
        node = node_of(vid)
        if node not in node_depth or depth < node_depth[node]:
            node_depth[node] = depth

    position = entry_point
    origin = entry_origin if entry_origin else node_of(entry_point)
    used_nodes: Set[str] = set()
    reached_depth = -1
    last = profiles[-1] if profiles else None

    for profile in profiles:
        stage = KKAStage(profile=profile, source_id=position,
                         origin_node=origin)

        passable = passable_from(origin) if passable_from else None
        wave = propagate(adjacency, [position], passable=passable)
        counts = count_routes(wave)

        def _matches(vid: str) -> bool:
            return (vid != position
                    and vid in assessments
                    and bool(cwe_of(vid) & profile.cwe_profile)
                    and node_of(vid) not in used_nodes)

        def _suitable(min_depth: int) -> List[str]:
            return [
                vid for vid in wave.distance
                if _matches(vid)
                and node_depth.get(node_of(vid), 0) >= min_depth
            ]

        # Сначала требуем продвижения вглубь; если некуда — допускаем
        # ту же глубину, лишь бы узел был новым
        candidates = _suitable(reached_depth + 1) or _suitable(0)

        if not candidates:
            _explain_missing(stage, adjacency, position, assessments,
                             _matches, passable, node_of, origin,
                             describe_block)
            result.append(stage)
            continue

        if profile is last:
            # Завершающий этап — НСД к защищаемой информации. Целью должен
            # стать самый защищённый актив, а он в сети лежит глубже всего:
            # берём наиболее удалённый достижимый узел, внутри него — самый
            # критичный компонент.
            #
            # Одной критичностью V здесь руководствоваться нельзя: по таблице 1
            # Методики сетевые устройства и шлюзы весят 0,9, а серверы — 0,7,
            # поэтому уязвимость коммутатора обгоняет уязвимость сервера БД.
            # Это верно для методики, но не отражает, где лежат данные.
            # (Если у узла проставить тип «критичные бизнес-процессы», K станет
            # 1,1 и критичность сама выведет его вперёд — такого признака
            # у узлов пока нет.)
            target = max(candidates,
                         key=lambda v: (node_depth.get(node_of(v), 0),
                                        criticality_of(v)))
        else:
            # Промежуточные — ближайший новый узел, внутри него самый критичный
            target = min(candidates,
                         key=lambda v: (node_depth.get(node_of(v), 0),
                                        -criticality_of(v)))

        _best, chosen = rank_routes(wave, criticality_of)
        stage.target_id = target
        stage.route = restore_route(wave, target, chosen)
        stage.route_count = counts.get(target, 0)
        stage.criticality = criticality_of(target)
        stage.reachable = True

        assessment = assessments.get(target)
        stage.cve_id = getattr(assessment, "cve_id", "") if assessment else ""

        used_nodes.add(node_of(target))
        reached_depth = max(reached_depth, node_depth.get(node_of(target), 0))

        # Узел цели захвачен и становится плацдармом следующего этапа.
        # Стартуем не с самой цели, если она тупик, а с несущей вершины
        # того же узла — иначе волна следующего этапа никуда не пойдёт
        stage.foothold_id = _foothold(adjacency, stage.route, target, node_of)
        position = stage.foothold_id
        origin = node_of(target)
        result.append(stage)

    return result


def _explain_missing(stage: KKAStage, adjacency, position: str,
                     assessments: Mapping[str, object],
                     matches: Callable[[str], bool],
                     passable: Optional[Callable[[str], bool]],
                     node_of: Callable[[str], str], origin: str,
                     describe_block) -> None:
    """Объясняет, почему у этапа нет цели — честно, по фактической причине.

    «Нет компонентов с уязвимостями этого класса» пишется, только если их
    действительно нет. Если они есть, но волна до них не дошла, причина
    другая: межсетевой экран или отсутствие связи.
    """
    anywhere = [vid for vid in assessments if matches(vid)]
    if not anywhere:
        stage.note = NOTE_NO_TARGETS
        return

    if passable is not None:
        free = propagate(adjacency, [position])
        blocked = sorted({node_of(vid) for vid in anywhere
                          if vid in free.distance})
        if blocked:
            stage.blocked_nodes = blocked
            text = describe_block(origin, blocked) if describe_block else ""
            stage.note = text or NOTE_BLOCKED
            return

    stage.note = NOTE_NO_PATH


# ===================================================================
# Точка входа по умолчанию и межсетевой экран — для окон и страниц
# ===================================================================

def _port_in_name(port_name: str, vertex_name: str) -> bool:
    """Имя порта стоит в имени вершины отдельным словом.

    «ETH1» не должно совпасть с «Порт ETH1-WAN (RJ-45)».
    """
    if not port_name:
        return False
    pattern = r"(?<![\w-])" + re.escape(port_name) + r"(?![\w-])"
    return re.search(pattern, vertex_name) is not None


def _cable_peer(board, vertex) -> str:
    """Узел на другом конце кабеля, подключённого к порту-вершине, или ''."""
    for link in getattr(board, "links", []):
        for near, far, key in ((link.a, link.b, "a"), (link.b, link.a, "b")):
            if near is None or far is None or near.id != vertex.node_id:
                continue
            port_id = (link.ports_connected or {}).get(key, "")
            port_name = next((p.get("name", "") for p in near.ports
                              if p.get("port_id") == port_id), "")
            if _port_in_name(port_name, vertex.name):
                return far.id
    return ""


def entry_origins(graph, board) -> Dict[str, str]:
    """Точка входа → узел, откуда через неё приходит атака.

    Берётся из контракта models.topology_graph.origin_node_for_entry:
    порт с кабелем — узел на другом конце, свободный порт — сам узел.
    Если контракт вернул сам узел порта, кабель проверяется ещё раз по
    связям схемы (имя порта — отдельным словом в имени вершины): так
    WAN-порт маршрутизатора получает источник «Интернет», даже если имя
    вершины «Порт ETH1-WAN (RJ-45)» не совпало с именем порта «ETH1-WAN».
    """
    from models.topology_graph import origin_node_for_entry

    origins: Dict[str, str] = {}
    for vid in graph.entry_points:
        vertex = graph.vertices[vid]
        try:
            origin = origin_node_for_entry(graph, board, vid) or vertex.node_id
        except Exception:      # noqa: BLE001 — страница строится и без экрана
            origin = vertex.node_id
        if origin == vertex.node_id:
            origin = _cable_peer(board, vertex) or origin
        origins[vid] = origin
    return origins


def default_entry_point(graph, board,
                        origins: Optional[Mapping[str, str]] = None) -> str:
    """Точка входа, с которой страница открывается по умолчанию.

    Атака по умолчанию приходит из Интернета: порт, подключённый к узлу
    «Интернет»; если такого нет — WAN-порт маршрутизатора; иначе первый.
    Раньше бралась первая точка первого узла в списке — в «схема тест.json»
    это внутренний АРМ, и вся схема строилась от него.
    """
    entries = list(graph.entry_points)
    if not entries:
        return ""
    internet = {node.id for node in getattr(board, "nodes", [])
                if node.type == "Internet"}

    origins = origins if origins is not None else entry_origins(graph, board)
    for vid in entries:
        if origins.get(vid) in internet:
            return vid

    for vid in entries:
        vertex = graph.vertices[vid]
        if vertex.node_type == "Router" and "wan" in vertex.name.lower():
            return vid
    return entries[0]


def _firewall_cause(board, origin_node: str, blocked_nodes: Sequence[str],
                    matrix=None) -> Tuple[str, str, str]:
    """Чей экран и каким правилом закрыт трафик из origin к blocked_nodes.

    Returns:
        (узлы с экраном — «А», «Б» или "", имя правила или "",
         прочая причина из матрицы связности или "")
    """
    nodes = {node.id: node for node in getattr(board, "nodes", [])}

    # Чей экран: у узла-цели, у источника или у транзитного узла
    walls = [n for n in blocked_nodes
             if n in nodes and getattr(nodes[n], "firewall_enabled", False)]
    if not walls and origin_node in nodes and getattr(
            nodes[origin_node], "firewall_enabled", False):
        walls = [origin_node]
    if not walls:
        walls = [nid for nid, node in nodes.items()
                 if getattr(node, "firewall_enabled", False)
                 and nid != origin_node]
    wall_text = ", ".join(f"«{nodes[n].name}»" for n in walls)

    reason = ""
    if blocked_nodes:
        try:
            if matrix is None:
                from models.connectivity_matrix import ConnectivityMatrix
                matrix = ConnectivityMatrix(board)
            reason = str(matrix.can_communicate(origin_node,
                                                blocked_nodes[0])[2] or "")
        except Exception:      # noqa: BLE001 — причина лишь уточняет текст
            reason = ""

    # Матрица связности может сама назвать узел с экраном: «… (экран узла
    # «Маршрутизатор»)» — тогда он точнее догадки выше, а в тексте не
    # повторяется дважды
    named = re.search(r"экран\w*\s+узла\s+«([^»]+)»", reason)
    if named:
        wall_text = f"«{named.group(1)}»"
        reason = re.sub(r"\s*\(?\s*экран\w*\s+узла\s+«[^»]+»\s*\)?", "",
                        reason).strip()
    rule = re.match(r"Заблокировано правилом:\s*(.+)$", reason)
    if rule:
        return wall_text, rule.group(1).strip(), ""
    return wall_text, "", reason


def firewall_reason(board, origin_node: str, blocked_nodes: Sequence[str],
                    matrix=None) -> str:
    """Понятное пояснение: цель закрыта межсетевым экраном.

    «Заблокировано межсетевым экраном узла «Маршрутизатор»: трафик из
    «Интернет» к «АРМ-Офис» запрещён правилом «…»».
    """
    nodes = {node.id: node for node in getattr(board, "nodes", [])}
    names = [nodes[n].name if n in nodes else n for n in blocked_nodes]
    source = nodes[origin_node].name if origin_node in nodes else origin_node
    wall_text, rule, reason = _firewall_cause(board, origin_node, blocked_nodes,
                                              matrix)
    if rule:
        tail = f" правилом «{rule}»"
    else:
        tail = f" ({reason})" if reason else ""

    head = ("Заблокировано межсетевым экраном"
            + (f" узла {wall_text}" if wall_text else ""))
    body = (f"трафик из «{source}» к "
            + ", ".join(f"«{name}»" for name in names) + " запрещён")
    return head + ": " + body + tail


def firewall_label(board, origin_node: str, node_id: str, matrix=None) -> str:
    """Короткая подпись причины для списков: «экран «X», правило «Y»».

    По ней узлы, закрытые одним и тем же правилом, собираются в одну
    строку — так на странице 25 закрытых узлов занимают две строки, а не 25.
    """
    wall_text, rule, reason = _firewall_cause(board, origin_node, [node_id], matrix)
    parts = []
    if wall_text:
        parts.append(f"экран {wall_text}")
    if rule:
        parts.append(f"правило «{rule}»")
    elif reason:
        text = reason[0].lower() + reason[1:] if reason else reason
        parts.append(text)
    return ", ".join(parts) or "межсетевой экран"


def ru_plural(n: int, one: str, few: str, many: str) -> str:
    """«1 узел», «3 узла», «25 узлов»."""
    n10, n100 = n % 10, n % 100
    if n10 == 1 and n100 != 11:
        word = one
    elif 2 <= n10 <= 4 and not 12 <= n100 <= 14:
        word = few
    else:
        word = many
    return f"{n} {word}"


def names_text(names: Sequence[str], limit: int = 4) -> str:
    """«А», «Б», «В» и ещё 15 узлов — длинный список не растягивает пояснение.

    Тот же текст собирает страница «Маршруты УБИ» (namesText) — пояснения
    этапов ККА в Python и в браузере совпадают дословно.
    """
    quoted = [f"«{name}»" for name in names]
    if len(quoted) <= limit:
        return ", ".join(quoted)
    shown = limit - 1
    rest = len(quoted) - shown
    return (", ".join(quoted[:shown]) + " и ещё "
            + ru_plural(rest, "узел", "узла", "узлов"))


def firewall_note(labels: Sequence[Tuple[str, str]]) -> str:
    """Пояснение к этапу ККА, цели которого закрыты экраном.

    Args:
        labels: (имя закрытого узла, подпись причины firewall_label) —
            в порядке закрытых узлов этапа

    Узлы с одной причиной собираются вместе: «Этап не реализуется: цели
    закрыты межсетевым экраном — «А», «Б» (экран «X», правило «Y»)».
    """
    groups: List[Tuple[str, List[str]]] = []
    index: Dict[str, int] = {}
    for name, label in labels:
        if label not in index:
            index[label] = len(groups)
            groups.append((label, []))
        groups[index[label]][1].append(name)
    body = "; ".join(f"{names_text(names)} ({label})" for label, names in groups)
    return "Этап не реализуется: цели закрыты межсетевым экраном — " + body


def _matrix_for(board, matrix=None):
    """Матрица связности схемы — одна на весь расчёт."""
    if matrix is not None:
        return matrix
    try:
        from models.connectivity_matrix import ConnectivityMatrix
        return ConnectivityMatrix(board)
    except Exception:      # noqa: BLE001 — без матрицы экран не учитывается
        return None


def firewall_passable(graph, board, matrix=None
                      ) -> Callable[[str], Optional[Callable[[str], bool]]]:
    """Межсетевой экран для волны: узел-источник → условие проходимости.

    Непроходимые вершины берутся из контракта
    models.topology_graph.impassable_vertices. Для источника, которому
    экран ничего не запрещает, возвращается None — волна идёт везде.
    Результат подходит как passable_from для build_kka_vector().
    """
    from models.topology_graph import impassable_vertices

    matrix = _matrix_for(board, matrix)
    cache: Dict[str, Optional[Callable[[str], bool]]] = {}

    def passable_from(origin: str) -> Optional[Callable[[str], bool]]:
        if origin not in cache:
            try:
                blocked = set(impassable_vertices(graph, board, origin, matrix))
            except Exception:      # noqa: BLE001 — экран лишь уточняет маршрут
                blocked = set()
            cache[origin] = ((lambda vid, closed=blocked: vid not in closed)
                             if blocked else None)
        return cache[origin]

    return passable_from


def firewall_describer(board, matrix=None) -> Callable[[str, List[str]], str]:
    """Пояснение к этапу, цели которого закрыты экраном (для describe_block).

    Тот же текст собирает страница «Маршруты УБИ» (stageFwNote) из подписей
    firewall_label(), которые в неё вложены: узлы с одной причиной
    перечисляются вместе, длинный список сокращается до «и ещё N узлов».
    """
    from models.topology_graph import firewall_blocked_nodes

    matrix = _matrix_for(board, matrix)
    labels: Dict[Tuple[str, str], str] = {}
    closed: Dict[str, Set[str]] = {}
    names = {node.id: node.name for node in getattr(board, "nodes", [])}

    def label(origin: str, node_id: str) -> str:
        # Подпись есть только у узлов, закрытых экраном напрямую (как в
        # firewall_page_data); узел за закрытым транзитом — просто «экран»
        if origin not in closed:
            try:
                closed[origin] = set(firewall_blocked_nodes(board, origin, matrix))
            except Exception:      # noqa: BLE001
                closed[origin] = set()
        if node_id not in closed[origin]:
            return "межсетевой экран"
        if (origin, node_id) not in labels:
            labels[(origin, node_id)] = firewall_label(board, origin, node_id, matrix)
        return labels[(origin, node_id)]

    def describe(origin: str, blocked: List[str]) -> str:
        return firewall_note([(names.get(node_id, node_id), label(origin, node_id))
                              for node_id in blocked])

    return describe


def firewall_page_data(graph, board, matrix=None) -> Dict[str, dict]:
    """Межсетевой экран для страниц, которые считают волну в браузере.

    Returns:
        {"blk": {узел-источник: [непроходимые вершины]},
         "fw":  {узел-источник: {закрытый узел: подпись причины}}}
        Вершины — из контракта models.topology_graph.firewall_blocked_map;
        подпись — firewall_label(): «экран «X», правило «Y»», по ней
        страница собирает закрытые узлы в группы
    """
    from models.topology_graph import firewall_blocked_map

    matrix = _matrix_for(board, matrix)
    try:
        blocked_map = firewall_blocked_map(graph, board)
    except Exception:      # noqa: BLE001 — страница строится и без экрана
        blocked_map = {}
    blk: Dict[str, List[str]] = {}
    fw: Dict[str, Dict[str, str]] = {}
    for origin, vertices in (blocked_map or {}).items():
        vertices = [v for v in vertices if v in graph.vertices]
        if not vertices:
            continue
        blk[origin] = vertices
        nodes = sorted({graph.vertices[v].node_id for v in vertices})
        fw[origin] = {node_id: firewall_label(board, origin, node_id, matrix)
                      for node_id in nodes}
    return {"blk": blk, "fw": fw}


# ===================================================================
# Поиск уязвимостей для окон схем — один путь и кеш на запуск окна
# ===================================================================

# Типы компонентов, для которых поиск вообще ведётся (контракт
# database.vuln_lookup). Точки входа и прочие типы не ищутся: CPE у них нет
SEARCHABLE_TYPES = frozenset({"protocol", "hardware", "software",
                              "peripheral", "os", "subsystem"})


class VulnSearch:
    """Поиск уязвимостей компонентов для одного запуска окна.

    Все окна схем ищут CVE только через database.vuln_lookup.
    lookup_component_vulns, а показатель P определяют только через
    is_internet_facing(node, board). Базы открываются один раз, результат
    поиска кешируется по (имя, тип, код уровня, id узла) — один и тот же
    компонент не ищется повторно, а доступность узла из Интернета не
    пересчитывается для каждой его вершины.
    """

    def __init__(self, board=None, cve_db=None, bdu_db=None, limit: int = 10):
        self.board = board
        self.limit = limit
        if cve_db is None:
            from database.cve_db import CVEDatabase
            cve_db = CVEDatabase()     # нет базы — исключение уходит в окно
        if bdu_db is None:
            try:
                from database.bdu_db import BDUDatabase
                bdu_db = BDUDatabase()
            except Exception:      # noqa: BLE001 — без БДУ: E = 0,1
                bdu_db = None
        self.cve_db = cve_db
        self.bdu_db = bdu_db
        self._cache: Dict[Tuple[str, str, str, str], object] = {}
        self._facing: Dict[str, bool] = {}
        self._share: Dict[str, Optional[float]] = {}
        self._matrix = None       # матрица связности — одна на запуск окна
        self.lookups = 0          # сколько раз поиск реально шёл в базу

    def lookup(self, name: str, component_type: str, level_code: str,
               node=None):
        """Уязвимости компонента (VulnLookupResult), с кешем."""
        from database.vuln_lookup import (VulnLookupResult,
                                          lookup_component_vulns)
        if component_type not in SEARCHABLE_TYPES:
            return VulnLookupResult(note="для компонентов этого типа поиск "
                                         "не ведётся")
        key = (str(name), str(component_type), str(level_code),
               str(getattr(node, "id", "") or ""))
        if key not in self._cache:
            self.lookups += 1
            self._cache[key] = lookup_component_vulns(
                name, component_type, level_code, node,
                cve_db=self.cve_db, bdu_db=self.bdu_db, limit=self.limit)
        return self._cache[key]

    def internet_facing(self, node) -> bool:
        """Показатель P: доступен ли узел из Интернета (с кешем по узлу)."""
        from database.vuln_lookup import is_internet_facing
        node_id = str(getattr(node, "id", "") or "")
        if node_id not in self._facing:
            if self._matrix is None and self.board is not None and any(
                    n.type == "Internet" for n in getattr(self.board, "nodes", [])):
                from models.connectivity_matrix import ConnectivityMatrix
                self._matrix = ConnectivityMatrix(self.board)
            self._facing[node_id] = bool(
                is_internet_facing(node, self.board, self._matrix))
        return self._facing[node_id]

    def vulnerable_percent(self, node) -> Optional[float]:
        """Доля уязвимых компонентов узла (показатель L) — как в паспорте.

        Те же компоненты разложения и тот же поиск, что у паспорта
        (database.vuln_lookup.node_vulnerable_share), но через кеш этого
        окна: компоненты, найденные для графа, повторно не ищутся.
        """
        from database.vuln_lookup import SHARE_TYPES, vulnerable_share
        node_id = str(getattr(node, "id", "") or "")
        if node is None:
            return None
        if node_id not in self._share:
            try:
                from models.osi_decomposition import NodeDecomposition, level_code_for
                results = []
                for comp in NodeDecomposition(node).get_all_components():
                    if comp.component_type not in SHARE_TYPES:
                        continue
                    ctype = ("os" if getattr(comp, "category", "") == "os"
                             else comp.component_type)
                    results.append(self.lookup(comp.name, ctype,
                                               level_code_for(comp), node))
                self._share[node_id] = vulnerable_share(results)
            except Exception:      # noqa: BLE001 — без доли L по умолчанию
                self._share[node_id] = None
        return self._share[node_id]
