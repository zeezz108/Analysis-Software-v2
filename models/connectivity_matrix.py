"""
Модуль матрицы связности сети

Хранит информацию о том, какие узлы могут взаимодействовать на сетевом уровне.
Матрица НАПРАВЛЕННАЯ: запись (A, B) отвечает на вопрос «дойдёт ли пакет,
отправленный узлом A узлу B». Обратный путь не требуется — по нему отвечает
запись (B, A).

Модель достижимости
-------------------
1. Канальный уровень. Порты узлов соединены кабелями и Wi-Fi. Коммутатор
   передаёт кадры между всеми своими портами. Порты маршрутизатора (и сервера
   виртуализации) с одинаковыми IP и маской — коммутируемая группа: так
   устроены LAN-порты домашнего маршрутизатора со встроенным коммутатором.
   Связанные таким образом порты образуют сегмент (широковещательный домен).
2. Сетевой уровень. Пакет идёт от узла к узлу по таблицам маршрутизации:
   connected-маршруты из IP портов, статические маршруты и маршрут по
   умолчанию из routing_table. Выбор — Longest Prefix Match, при равной длине
   префикса — меньшая метрика. Маршрут действует, только если шлюз лежит
   в подключённой подсети узла; если шлюза в сегменте нет — пакет теряется.
   На каждом шаге соседи должны быть в одной подсети (каждый адрес входит
   в сеть другого). Пересылают чужой трафик только маршрутизаторы и «Интернет».
   Хост с пустой таблицей берёт шлюзом маршрутизатор своей подсети — как
   при выдаче адреса по DHCP; маршрутизатор с пустой таблицей отправляет
   неизвестный трафик узлу «Интернет», если подключён к нему кабелем.
3. «Интернет» — облако провайдера. Своим прямым соседям он доставляет пакет
   по любому адресу, а транзитом передаёт только на публичные адреса:
   частные адреса из Интернета не маршрутизируются. Исключение — трафик VPN.
4. Межсетевой экран проверяется на каждом узле пути. Правило с интерфейсом
   срабатывает, только если путь проходит через этот порт. Правило на
   протокол или порт ограничивает связь частично; полностью её запрещает
   правило «любой протокол, любые порты» или политика по умолчанию «Запрещать».
5. VPN. Туннель поднимается, если у клиента есть путь до сервера и совпадают
   протокол, порт и туннельная подсеть. Через туннель клиент получает доступ
   к внутренней сети сервера (remote_network).

Узел без IP-адреса в обмене на сетевом уровне не участвует (кроме «Интернета»).
"""

import ipaddress
from collections import deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple
from enum import Enum

from models.node import Node
from utils.network_utils import parse_ipv4, mask_prefix

IPv4Address = ipaddress.IPv4Address
IPv4Network = ipaddress.IPv4Network


class ConnectivityStatus(Enum):
    """Статус связности между узлами."""
    DIRECT = "direct"  # Прямое соединение (один кабель, одна подсеть)
    ROUTED = "routed"  # Через промежуточные узлы (коммутаторы, маршрутизаторы)
    VPN = "vpn"  # Через VPN
    BLOCKED = "blocked"  # Заблокировано файерволом
    NONE = "none"  # Нет соединения


@dataclass
class ConnectionPath:
    """Путь соединения между двумя узлами."""
    source_id: str
    target_id: str
    status: ConnectivityStatus
    path_nodes: List[str] = field(default_factory=list)  # Список ID узлов по пути
    interface: str = ""  # Через какой интерфейс
    reason: str = ""  # Причина (если blocked)


# ----------------------------------------------------------------------
# Внутренние структуры
# ----------------------------------------------------------------------

@dataclass
class _Iface:
    """Интерфейс третьего уровня: порт с IP-адресом."""
    node_id: str
    port_id: str
    name: str
    ip: IPv4Address
    net: IPv4Network


@dataclass
class _Route:
    """Запись таблицы маршрутизации узла (в разобранном виде)."""
    net: IPv4Network
    port_id: Optional[str]            # выходной порт (по нему ищется сегмент)
    iface: Optional[_Iface]           # выходной интерфейс с IP (адрес источника)
    gateway: Optional[IPv4Address] = None  # None — адресат в подключённой сети
    gw_node: Optional[str] = None     # шлюз-узел без IP (провайдер «Интернет»)
    metric: int = 0
    kind: str = "connected"           # connected | static | default | implicit | provider
    text: str = ""                    # описание маршрута для отчёта


@dataclass
class _Hop:
    """Узел на пути пакета и порты, через которые пакет вошёл и вышел."""
    node_id: str
    in_port: Optional[str] = None
    out_port: Optional[str] = None


@dataclass
class _Trace:
    """Результат прокладки пути до одного адреса."""
    ok: bool
    hops: List[_Hop] = field(default_factory=list)
    src_ip: Optional[IPv4Address] = None
    dst_ip: Optional[IPv4Address] = None
    src_net: Optional[IPv4Network] = None
    reason: str = ""
    notes: List[str] = field(default_factory=list)


@dataclass
class _Verdict:
    """Решение межсетевых экранов по пути."""
    status: str = "allow"             # allow | partial | block
    reason: str = ""                  # для block — каким правилом
    notes: List[str] = field(default_factory=list)  # для partial — ограничения


# Порядок предпочтения маршрутов при равной длине префикса и метрике
_KIND_ORDER = {"connected": 0, "provider": 0, "static": 1, "default": 2, "implicit": 3}

# Псевдо-порт VPN-туннеля: правила экрана, привязанные к физическому порту,
# к туннельному трафику не применяются
VPN_TUNNEL_PORT = "__vpn_tunnel__"

_HUB = "#hub"


def _is_public(addr: Optional[IPv4Address]) -> bool:
    """Публичный (глобально маршрутизируемый) адрес."""
    return addr is not None and addr.is_global


def _norm_protocol(text) -> str:
    return " ".join(str(text or "").lower().split())


def _vpn_transport(protocol: str) -> Tuple[str, Optional[int]]:
    """Транспорт и порт по умолчанию для VPN-протокола."""
    p = _norm_protocol(protocol)
    if "wireguard" in p:
        return "udp", 51820
    if "openvpn" in p:
        return ("tcp" if "tcp" in p else "udp"), 1194
    if "pptp" in p:
        return "tcp", 1723
    if "sstp" in p:
        return "tcp", 443
    if "softether" in p:
        return "tcp", 443
    if "l2tp" in p:
        return "udp", 1701
    if "gre" in p:
        return "gre", None
    if "ipsec" in p or "ikev2" in p:
        return "udp", 500
    return "udp", None


def _addr_matches(ip: Optional[IPv4Address], spec) -> bool:
    """Совпадает ли адрес пакета с адресом из правила экрана.

    spec — "any", "x.x.x.x" или "x.x.x.x/маска". Запись с ошибкой
    (например, «10.0.0.0/abc») ни с чем не совпадает.
    """
    text = str(spec or "").strip()
    if text.lower() in ("", "any", "*"):
        return True
    if "/" in text:
        from utils.network_utils import parse_ipv4_network
        net = parse_ipv4_network(text)
        if net is None:
            return False
        if ip is None:
            return net.prefixlen == 0
        return ip in net
    addr = parse_ipv4(text)
    return addr is not None and ip == addr


def _is_block(action) -> bool:
    return str(action or "").strip().lower() in ("block", "deny", "drop", "reject")


class ConnectivityMatrix:
    """
    Матрица связности сети.

    Хранит для каждой упорядоченной пары узлов (источник, назначение)
    информацию о возможности взаимодействия.
    """

    # Типы узлов, которые пересылают чужой трафик на сетевом уровне.
    TRANSIT_NODE_TYPES = {"Router", "Internet"}
    # Типы узлов, у которых порты с одинаковым IP — коммутируемая группа
    BRIDGE_GROUP_TYPES = {"Router", "VirtualizationServer"}
    MAX_HOPS = 32

    def __init__(self, board):
        self.board = board
        self.matrix: Dict[Tuple[str, str], ConnectionPath] = {}
        self._traces: Dict[Tuple[str, str], Tuple[_Trace, _Verdict]] = {}
        self._build_matrix()

    # ==================================================================
    # Построение
    # ==================================================================

    def _build_matrix(self):
        """Строит матрицу связности на основе всех данных."""
        self._nodes: Dict[str, Node] = {n.id: n for n in self.board.nodes}
        node_ids = list(self._nodes)

        for src in node_ids:
            for dst in node_ids:
                if src != dst:
                    self.matrix[(src, dst)] = ConnectionPath(
                        source_id=src, target_id=dst,
                        status=ConnectivityStatus.NONE)

        self._collect_interfaces()
        self._build_segments()
        self._routes_cache: Dict[str, List[_Route]] = {}
        self._l2_cache: Dict[Tuple, Optional[List[Tuple[str, str]]]] = {}
        self._fw_cache: Dict[str, Optional[Tuple[list, str]]] = {}

        # 1–2. Прокладка пути и экраны для каждой пары
        for src in node_ids:
            for dst in node_ids:
                if src != dst:
                    self._compute_pair(src, dst)

        # 3. VPN-туннели (ставятся с наивысшим приоритетом)
        self._check_vpn_connections()

    # ----- Интерфейсы -----

    def _collect_interfaces(self) -> None:
        """Собирает интерфейсы третьего уровня (порты с корректным IP)."""
        self._ifaces: Dict[str, List[_Iface]] = {}
        self._iface_by_port: Dict[Tuple[str, str], _Iface] = {}
        self._ips: Dict[str, Set[IPv4Address]] = {}
        for node in self.board.nodes:
            lst: List[_Iface] = []
            for port in node.ports:
                if port.get("port_type") == "usb":
                    continue
                ip = parse_ipv4(port.get("ip_address", ""))
                if ip is None:
                    continue
                mask_text = str(port.get("subnet_mask", "") or "").strip()
                # Маска не указана — считаем /24, как и прежде; маска с ошибкой — порт без L3
                prefix = mask_prefix(mask_text) if mask_text else 24
                if prefix is None:
                    continue
                iface = _Iface(node.id, port.get("port_id", ""), port.get("name", ""),
                               ip, IPv4Network(f"{ip}/{prefix}", strict=False))
                lst.append(iface)
                self._iface_by_port[(node.id, iface.port_id)] = iface
            self._ifaces[node.id] = lst
            self._ips[node.id] = {i.ip for i in lst}

    def _has_l3(self, node: Node) -> bool:
        return bool(self._ifaces.get(node.id)) or node.type == "Internet"

    # ----- Сегменты канального уровня -----

    def _link_endpoints(self, link) -> List[Tuple[Tuple[str, str], Tuple[str, str]]]:
        """Пары портов (узел, порт), которые соединяет связь."""
        a, b = link.a, link.b
        if a is None or b is None or a.id not in self._nodes or b.id not in self._nodes:
            return []
        if getattr(link, "is_wifi", False):
            ap_id, ap_port = link.wifi_ap_node_id, link.wifi_ap_port_id
            cl_id, cl_port = link.wifi_client_node_id, link.wifi_client_port_id
            if ap_id in self._nodes and cl_id in self._nodes and ap_port and cl_port:
                return [((ap_id, ap_port), (cl_id, cl_port))]
            return [((a.id, self._guess_port(a, b)), (b.id, self._guess_port(b, a)))]
        pc = link.ports_connected or {}
        pa = pc.get("a") if self._port_exists(a, pc.get("a")) else self._guess_port(a, b)
        pb = pc.get("b") if self._port_exists(b, pc.get("b")) else self._guess_port(b, a)
        return [((a.id, pa), (b.id, pb))]

    @staticmethod
    def _port_exists(node: Node, port_id) -> bool:
        return bool(port_id) and any(p.get("port_id") == port_id for p in node.ports)

    @staticmethod
    def _guess_port(node: Node, other: Node) -> str:
        """Порт связи, если в старом файле он не записан."""
        for p in node.ports:
            if p.get("connected_to") == other.id:
                return p.get("port_id", "")
        for p in node.ports:
            if p.get("port_type") != "usb" and p.get("ip_address"):
                return p.get("port_id", "")
        return node.ports[0].get("port_id", "") if node.ports else "*"

    def _build_segments(self) -> None:
        """Строит граф портов и делит его на сегменты (широковещательные домены)."""
        adj: Dict[Tuple[str, str], Set[Tuple[str, str]]] = {}

        def add_edge(u, v):
            adj.setdefault(u, set()).add(v)
            adj.setdefault(v, set()).add(u)

        for node in self.board.nodes:
            for p in node.ports:
                adj.setdefault((node.id, p.get("port_id", "")), set())

        for link in self.board.links:
            for u, v in self._link_endpoints(link):
                add_edge(u, v)

        for node in self.board.nodes:
            ports = [p for p in node.ports if p.get("port_type") != "usb"]
            if node.type == "Switch":
                hub = (node.id, _HUB)
                for p in ports:
                    add_edge(hub, (node.id, p.get("port_id", "")))
            elif node.type in self.BRIDGE_GROUP_TYPES:
                groups: Dict[Tuple, List[str]] = {}
                for iface in self._ifaces.get(node.id, []):
                    groups.setdefault((iface.ip, iface.net), []).append(iface.port_id)
                for key, pids in groups.items():
                    if len(pids) < 2:
                        continue
                    hub = (node.id, f"{_HUB}:{key[0]}/{key[1].prefixlen}")
                    for pid in pids:
                        add_edge(hub, (node.id, pid))

        self._adj = adj
        self._seg: Dict[Tuple[str, str], int] = {}
        self._seg_members: Dict[int, List[Tuple[str, str]]] = {}
        seg_id = 0
        for start in adj:
            if start in self._seg:
                continue
            seg_id += 1
            members = []
            queue = deque([start])
            self._seg[start] = seg_id
            while queue:
                cur = queue.popleft()
                members.append(cur)
                for nb in adj.get(cur, ()):
                    if nb not in self._seg:
                        self._seg[nb] = seg_id
                        queue.append(nb)
            self._seg_members[seg_id] = members

    @staticmethod
    def _is_hub(ep: Tuple[str, str]) -> bool:
        return str(ep[1]).startswith(_HUB)

    def _l2_path(self, start: Tuple[str, str], target: Tuple[str, str]) -> Optional[List[Tuple[str, str]]]:
        """Кратчайший путь по портам внутри сегмента (BFS)."""
        key = (start, target)
        if key in self._l2_cache:
            return self._l2_cache[key]
        prev: Dict[Tuple[str, str], Optional[Tuple[str, str]]] = {start: None}
        queue = deque([start])
        found = False
        while queue:
            cur = queue.popleft()
            if cur == target:
                found = True
                break
            for nb in self._adj.get(cur, ()):
                if nb not in prev:
                    prev[nb] = cur
                    queue.append(nb)
        path = None
        if found:
            path = []
            cur = target
            while cur is not None:
                path.append(cur)
                cur = prev[cur]
            path.reverse()
        self._l2_cache[key] = path
        return path

    def _segment_of(self, node_id: str, port_id: Optional[str]) -> List[Tuple[str, str]]:
        seg = self._seg.get((node_id, port_id))
        return self._seg_members.get(seg, []) if seg is not None else []

    # ----- Таблицы маршрутизации -----

    def _routes_of(self, node: Node) -> List[_Route]:
        """Разобранная таблица маршрутизации узла (connected + static + default)."""
        if node.id in self._routes_cache:
            return self._routes_cache[node.id]
        ifaces = self._ifaces.get(node.id, [])
        routes: List[_Route] = []
        seen = set()
        for iface in ifaces:
            key = (iface.ip, iface.net)
            if key in seen:
                continue  # коммутируемая группа — один connected-маршрут
            seen.add(key)
            routes.append(_Route(net=iface.net, port_id=iface.port_id, iface=iface,
                                 kind="connected", text=f"подключённая сеть {iface.net}"))

        has_gateway_route = False
        for rd in getattr(node, "routing_table", None) or []:
            route = self._parse_static_route(node, rd)
            if route is None:
                continue
            routes.append(route)
            if route.gateway is not None:
                has_gateway_route = True

        if not has_gateway_route:
            routes.extend(self._implicit_routes(node))

        self._routes_cache[node.id] = routes
        return routes

    def _parse_static_route(self, node: Node, rd) -> Optional[_Route]:
        """Разбирает запись routing_table. Недействующий маршрут — None.

        Маршрут не действует, если адрес или маска записаны с ошибкой, если
        шлюз совпадает с собственным адресом узла или лежит вне подключённых
        подсетей узла (такой next-hop недостижим).
        """
        if not isinstance(rd, dict):
            return None
        dest = parse_ipv4(rd.get("destination", ""))
        prefix = mask_prefix(rd.get("netmask", ""))
        if dest is None or prefix is None:
            return None
        net = IPv4Network(f"{dest}/{prefix}", strict=False)
        try:
            metric = int(rd.get("metric") or 0)
        except (TypeError, ValueError):
            metric = 0
        ifaces = self._ifaces.get(node.id, [])
        iface_name = str(rd.get("interface", "") or "").strip()
        named = [i for i in ifaces if iface_name and iface_name in (i.name, i.port_id)]
        gw_text = str(rd.get("gateway", "") or "").strip()
        kind = "default" if prefix == 0 else "static"

        if gw_text in ("", "0.0.0.0"):
            # Маршрут «через интерфейс» без шлюза: адресат ищется в сегменте порта
            iface = named[0] if named else next((i for i in ifaces if i.net.overlaps(net)), None)
            if iface is None:
                return None
            return _Route(net=net, port_id=iface.port_id, iface=iface, metric=metric,
                          kind=kind, text=f"маршрут {net} через интерфейс {iface.name}")

        gw = parse_ipv4(gw_text)
        if gw is None or gw in self._ips.get(node.id, set()):
            return None
        candidates = [i for i in named if gw in i.net] or [i for i in ifaces if gw in i.net]
        if not candidates:
            return None
        iface = candidates[0]
        return _Route(net=net, port_id=iface.port_id, iface=iface, gateway=gw, metric=metric,
                      kind=kind, text=f"маршрут {net} через шлюз {gw}")

    def _internet_in_segment(self, members, exclude: str) -> Optional[str]:
        for ep in members:
            n = self._nodes.get(ep[0])
            if n is not None and n.id != exclude and n.type == "Internet":
                return n.id
        return None

    def _implicit_routes(self, node: Node) -> List[_Route]:
        """Маршрут по умолчанию для узла с пустой таблицей.

        Маршрутизатор отправляет неизвестный трафик провайдеру — узлу
        «Интернет», с которым соединён кабелем. Хост (и «Интернет» как
        источник) — маршрутизатору своей подсети, как при DHCP.
        """
        default_net = IPv4Network("0.0.0.0/0")
        result: List[_Route] = []
        if node.type == "Switch":
            return result
        if node.type == "Router":
            for p in node.ports:
                pid = p.get("port_id", "")
                inet = self._internet_in_segment(self._segment_of(node.id, pid), node.id)
                if inet:
                    result.append(_Route(net=default_net, port_id=pid,
                                         iface=self._iface_by_port.get((node.id, pid)),
                                         gw_node=inet, kind="implicit",
                                         text=f"по умолчанию к провайдеру «{self._nodes[inet].name}»"))
            return result

        routers: List[_Route] = []
        providers: List[_Route] = []
        for iface in self._ifaces.get(node.id, []):
            members = self._segment_of(node.id, iface.port_id)
            for ep in members:
                other = self._nodes.get(ep[0])
                if other is None or other.id == node.id or other.type != "Router":
                    continue
                gw_iface = self._iface_by_port.get(ep)
                if gw_iface and gw_iface.ip != iface.ip and self._same_subnet(iface, gw_iface):
                    routers.append(_Route(net=default_net, port_id=iface.port_id, iface=iface,
                                          gateway=gw_iface.ip, kind="implicit",
                                          text=f"шлюз по умолчанию {gw_iface.ip} ({other.name})"))
            if node.type != "Internet":
                inet = self._internet_in_segment(members, node.id)
                if inet:
                    providers.append(_Route(net=default_net, port_id=iface.port_id, iface=iface,
                                            gw_node=inet, kind="implicit",
                                            text=f"по умолчанию к провайдеру «{self._nodes[inet].name}»"))
        seen = set()
        for r in routers + providers:
            key = (r.gateway, r.gw_node)
            if key not in seen:
                seen.add(key)
                result.append(r)
        return result

    @staticmethod
    def _same_subnet(a: _Iface, b: _Iface) -> bool:
        """Соседи в одной подсети: адрес каждого входит в сеть другого."""
        return a.ip in b.net and b.ip in a.net

    def _internet_routes(self, inet: Node, addr: Optional[IPv4Address],
                         allow_direct: bool, allow_routers: bool) -> List[_Route]:
        """Куда «Интернет» передаёт пакет на адрес addr.

        Прямым соседям — по их адресу; дальше — маршрутизатору соседнего
        сегмента, у которого есть маршрут (не по умолчанию) в сеть адресата.
        """
        if addr is None:
            return []
        direct: List[_Route] = []
        via: List[_Route] = []
        host_net = IPv4Network(f"{addr}/32")
        for p in inet.ports:
            pid = p.get("port_id", "")
            members = self._segment_of(inet.id, pid)
            own_iface = self._iface_by_port.get((inet.id, pid))
            for ep in members:
                if ep[0] == inet.id:
                    continue
                iface = self._iface_by_port.get(ep)
                if allow_direct and iface is not None and iface.ip == addr:
                    direct.append(_Route(net=host_net, port_id=pid, iface=own_iface,
                                         kind="provider", text="сеть провайдера"))
                    continue
                other = self._nodes.get(ep[0])
                if not allow_routers or other is None or other.type != "Router":
                    continue
                if any(r.kind in ("connected", "static") and r.net.prefixlen > 0 and addr in r.net
                       for r in self._routes_of(other)):
                    via.append(_Route(net=IPv4Network("0.0.0.0/0"), port_id=pid, iface=own_iface,
                                      gateway=iface.ip if iface else None,
                                      gw_node=None if iface else other.id,
                                      kind="provider", text=f"через «{other.name}»"))
        return direct or via

    def _candidates(self, node: Node, addr: Optional[IPv4Address], transit: bool,
                    vpn_mode: bool) -> Tuple[List[_Route], str]:
        """Маршруты узла для адреса addr (лучшие по LPM, затем по метрике).

        addr=None — «какой-то публичный адрес вне схемы» (узел «Интернет»
        без собственного IP): подходит только маршрут по умолчанию.
        """
        target = str(addr) if addr is not None else "внешней сети"
        if node.type == "Internet":
            public = _is_public(addr)
            if transit and not (public or vpn_mode):
                return [], (f"Интернет не передаёт трафик на частный адрес {addr}"
                            if addr is not None else "нет адреса назначения")
            prov = self._internet_routes(node, addr, allow_direct=(public or vpn_mode or not transit),
                                         allow_routers=(public or vpn_mode))
            if prov:
                return prov, ""
            if transit:
                return [], f"в Интернете нет пути к адресу {target}"

        routes = self._routes_of(node)
        if addr is None:
            matching = [r for r in routes if r.net.prefixlen == 0]
        else:
            matching = [r for r in routes if addr in r.net]
        if not matching:
            return [], f"у узла «{node.name}» нет маршрута к {target}"
        best = max(r.net.prefixlen for r in matching)
        group = [r for r in matching if r.net.prefixlen == best]
        group.sort(key=lambda r: (r.metric, _KIND_ORDER.get(r.kind, 9)))
        return group, ""

    # ----- Прокладка пути -----

    def _resolve(self, node_id: str, route: _Route,
                 addr: Optional[IPv4Address]) -> Optional[Tuple[List[Tuple[str, str]], Tuple[str, str]]]:
        """Находит в сегменте следующий узел по маршруту: шлюз или адресата."""
        if route.port_id is None:
            return None
        start = (node_id, route.port_id)
        members = self._segment_of(node_id, route.port_id)
        if route.gw_node is None:
            target_ip = route.gateway if route.gateway is not None else addr
            if target_ip is None:
                return None
        node_is_inet = self._nodes[node_id].type == "Internet"
        for ep in members:
            if ep[0] == node_id or self._is_hub(ep):
                continue
            other = self._nodes.get(ep[0])
            if other is None:
                continue
            iface = self._iface_by_port.get(ep)
            if route.gw_node is not None:
                if ep[0] != route.gw_node:
                    continue
            elif iface is None or iface.ip != target_ip:
                continue
            # Соседи на шаге пути — в одной подсети (у «Интернета» проверки нет)
            if not (node_is_inet or other.type == "Internet"):
                if route.iface is None or iface is None or not self._same_subnet(route.iface, iface):
                    continue
            path = self._l2_path(start, ep)
            if path:
                return path, ep
        return None

    def _group_hops(self, ep_path: List[Tuple[str, str]]) -> List[_Hop]:
        """Последовательность портов → узлы с портами входа и выхода."""
        hops: List[_Hop] = []
        for ep in ep_path:
            real = None if self._is_hub(ep) else ep[1]
            if not hops or hops[-1].node_id != ep[0]:
                hops.append(_Hop(ep[0], in_port=real, out_port=real))
            elif real is not None:
                hops[-1].out_port = real
                if hops[-1].in_port is None:
                    hops[-1].in_port = real
        return hops

    def _trace(self, src_id: str, dst_id: str, addr: Optional[IPv4Address],
               vpn_mode: bool = False) -> _Trace:
        """Прокладывает путь пакета от src до адреса addr узла dst."""
        src = self._nodes[src_id]
        dst = self._nodes[dst_id]
        hops: List[_Hop] = [_Hop(src_id)]
        visited = {src_id}
        cur = src_id
        trace = _Trace(ok=False, dst_ip=addr)
        for _ in range(self.MAX_HOPS):
            node = self._nodes[cur]
            transit = cur != src_id
            if transit and node.type not in self.TRANSIT_NODE_TYPES:
                trace.reason = f"узел «{node.name}» не пересылает чужой трафик (не маршрутизатор)"
                return trace
            cands, why = self._candidates(node, addr, transit, vpn_mode)
            if not cands:
                trace.reason = why
                return trace
            res = None
            chosen = None
            for route in cands:
                res = self._resolve(cur, route, addr)
                if res:
                    chosen = route
                    break
            if res is None:
                r0 = cands[0]
                if r0.gateway is not None:
                    trace.reason = f"шлюз {r0.gateway} не найден в сети узла «{node.name}»"
                elif r0.gw_node is not None:
                    trace.reason = f"провайдер «{self._nodes[r0.gw_node].name}» недоступен"
                else:
                    trace.reason = (f"адрес {addr} не найден в подсети {r0.net} узла «{node.name}»"
                                    if addr is not None else "нет пути во внешнюю сеть")
                return trace
            ep_path, target = res
            if cur == src_id:
                trace.src_ip = chosen.iface.ip if chosen.iface else None
                trace.src_net = chosen.iface.net if chosen.iface else None
                if chosen.kind in ("static", "default"):
                    trace.notes.append(chosen.text)
            groups = self._group_hops(ep_path)
            hops[-1].out_port = groups[0].out_port
            for g in groups[1:]:
                hops.append(g)
            hops[-1].out_port = None
            nxt = target[0]
            if nxt == dst_id and (addr is None or addr in self._ips.get(dst_id, set())):
                trace.ok = True
                trace.hops = hops
                return trace
            # Петля — повторный приход на узел третьего уровня (коммутатор
            # может встретиться дважды: «маршрутизатор на палочке»)
            if nxt in visited:
                nxt_node = self._nodes[nxt]
                if (nxt_node.type == "Internet" and not vpn_mode and addr is not None
                        and not _is_public(addr)):
                    # Пакет на частный адрес вернулся провайдеру: дальше
                    # Интернет его не передаёт — это и есть причина, а не «петля»
                    trace.reason = f"Интернет не передаёт трафик на частный адрес {addr}"
                else:
                    trace.reason = f"петля маршрутизации на узле «{nxt_node.name}»"
                return trace
            visited.add(nxt)
            cur = nxt
        trace.reason = "слишком длинный маршрут"
        return trace

    # ----- Межсетевые экраны -----

    def _firewall_of(self, node: Node) -> Optional[Tuple[list, str]]:
        """(правила, политика по умолчанию) узла или None, если экран выключен."""
        if node.id in self._fw_cache:
            return self._fw_cache[node.id]
        result = None
        if node.firewall_enabled:
            from models.firewall import FirewallRule, get_default_policy
            data = node.properties.get("firewall", {}) if isinstance(node.properties, dict) else {}
            rules = []
            for r in (data.get("rules", []) if isinstance(data, dict) else []):
                try:
                    rules.append(FirewallRule.from_dict(r))
                except Exception:
                    continue
            result = (rules, get_default_policy(data))
        self._fw_cache[node.id] = result
        return result

    @staticmethod
    def _rule_title(rule) -> str:
        return rule.name or rule.get_display_name()

    def _eval_node_firewall(self, node: Node, ports: Set[str], src_ip, dst_ip,
                            flow=None) -> _Verdict:
        """Решение экрана одного узла. Правила — по порядку, первое совпадение.

        flow=None — оценка связи узлов в целом: правило на протокол/порт даёт
        частичное ограничение и разбор идёт дальше. flow=(протокол, порт) —
        конкретный поток (например, VPN), решение однозначное.
        """
        fw = self._firewall_of(node)
        if fw is None:
            return _Verdict()
        rules, policy = fw
        partial_blocks = []
        partial_allows = []
        for rule in rules:
            if not rule.enabled:
                continue
            iface = str(rule.interface or "all").strip()
            if iface not in ("all", "") and iface not in ports:
                continue
            if not _addr_matches(src_ip, rule.source_address):
                continue
            if not _addr_matches(dst_ip, rule.destination_address):
                continue
            if flow is not None:
                if not rule.matches_flow(flow[0], flow[1]):
                    continue
                if _is_block(rule.action):
                    return _Verdict("block", f"Заблокировано правилом: {self._rule_title(rule)} "
                                             f"(экран узла «{node.name}»)")
                return _Verdict()
            if rule.is_whole_traffic():
                if _is_block(rule.action):
                    if partial_allows:
                        allowed = "; ".join(r.describe_traffic() for r in partial_allows)
                        return _Verdict("partial", notes=[
                            f"экран «{node.name}» пропускает только: {allowed}"])
                    return _Verdict("block", f"Заблокировано правилом: {self._rule_title(rule)} "
                                             f"(экран узла «{node.name}»)")
                return self._partial_from(node, partial_blocks)
            (partial_blocks if _is_block(rule.action) else partial_allows).append(rule)

        if policy == "block":
            if flow is None and partial_allows:
                allowed = "; ".join(r.describe_traffic() for r in partial_allows)
                return _Verdict("partial", notes=[f"экран «{node.name}» пропускает только: {allowed}"])
            return _Verdict("block", f"Заблокировано политикой по умолчанию «Запрещать» "
                                     f"(экран узла «{node.name}»)")
        return self._partial_from(node, partial_blocks)

    def _partial_from(self, node: Node, partial_blocks) -> _Verdict:
        if not partial_blocks:
            return _Verdict()
        notes = [f"ограничено правилом «{self._rule_title(r)}» ({r.describe_traffic()}) "
                 f"на узле «{node.name}»" for r in partial_blocks]
        return _Verdict("partial", notes=notes)

    def _eval_path(self, hops: List[_Hop], src_ip, dst_ip, flow=None) -> _Verdict:
        """Решение всех экранов на пути пакета."""
        notes: List[str] = []
        for hop in hops:
            node = self._nodes.get(hop.node_id)
            if node is None or not node.firewall_enabled:
                continue
            ports = {p for p in (hop.in_port, hop.out_port) if p}
            verdict = self._eval_node_firewall(node, ports, src_ip, dst_ip, flow)
            if verdict.status == "block":
                return verdict
            notes.extend(verdict.notes)
        return _Verdict("partial" if notes else "allow", notes=notes)

    # ----- Пара узлов -----

    def _dst_addresses(self, dst: Node) -> List[Optional[IPv4Address]]:
        addrs: List[Optional[IPv4Address]] = []
        for iface in self._ifaces.get(dst.id, []):
            if iface.ip not in addrs:
                addrs.append(iface.ip)
        if dst.type == "Internet":
            addrs.append(None)
        return addrs

    _RANK = {"allow": 0, "partial": 1, "block": 2}

    def _best_trace(self, src_id: str, dst_id: str, addrs, vpn_mode=False, flow=None):
        """Лучший путь среди адресов назначения: разрешённый и короткий.

        Возвращает (путь, решение экранов, причина отказа, закрытые адреса).
        «Закрытые адреса» — адреса узла, до которых путь есть, но экран его
        не пропускает (при том что до другого адреса того же узла — пропускает).
        """
        best = None
        first_fail = ""
        blocked: List[Tuple[IPv4Address, str]] = []
        for addr in addrs:
            tr = self._trace(src_id, dst_id, addr, vpn_mode=vpn_mode)
            if not tr.ok:
                first_fail = first_fail or tr.reason
                continue
            verdict = self._eval_path(tr.hops, tr.src_ip, addr, flow)
            if verdict.status == "block" and addr is not None:
                blocked.append((addr, verdict.reason))
            score = (self._RANK[verdict.status], len(tr.hops))
            if best is None or score < best[0]:
                best = (score, tr, verdict)
        if best is None:
            return None, None, first_fail, []
        return best[1], best[2], "", blocked

    def _compute_pair(self, src_id: str, dst_id: str) -> None:
        src = self._nodes[src_id]
        dst = self._nodes[dst_id]
        entry = self.matrix[(src_id, dst_id)]
        if not self._has_l3(src):
            entry.reason = f"у узла «{src.name}» нет IP-адреса"
            return
        if not self._has_l3(dst):
            entry.reason = f"у узла «{dst.name}» нет IP-адреса"
            return
        trace, verdict, fail, blocked = self._best_trace(src_id, dst_id, self._dst_addresses(dst))
        if trace is None:
            entry.reason = fail or "нет пути"
            return
        self._traces[(src_id, dst_id)] = (trace, verdict)
        entry.path_nodes = [h.node_id for h in trace.hops]
        entry.interface = trace.hops[0].out_port or ""
        if verdict.status == "block":
            entry.status = ConnectivityStatus.BLOCKED
            entry.reason = verdict.reason
            return
        entry.status = ConnectivityStatus.DIRECT if len(trace.hops) == 2 else ConnectivityStatus.ROUTED
        entry.reason = self._describe(trace, verdict)
        for addr, why in blocked:
            # Узел доступен по другому адресу, а этот закрыт правилом
            text = why.replace("Заблокировано", "закрыт", 1)
            entry.reason += f"; адрес {addr} {text}"

    def _describe(self, trace: _Trace, verdict: _Verdict, prefix: str = "") -> str:
        names = [self._nodes[h.node_id].name for h in trace.hops[1:-1]]
        if prefix:
            text = prefix + (" → " + " → ".join(names) if names else "")
        elif names:
            text = "через " + " → ".join(names)
        else:
            last = trace.hops[-1] if trace.hops else None
            dst_iface = self._iface_by_port.get((last.node_id, last.in_port)) if last else None
            if trace.src_net is not None and dst_iface is not None and dst_iface.ip in trace.src_net:
                text = f"в одной подсети {trace.src_net}"
            else:
                text = "прямое подключение"
        if trace.notes:
            text += " (" + "; ".join(trace.notes) + ")"
        if verdict.notes:
            text += "; " + "; ".join(verdict.notes)
        return text

    # ==================================================================
    # VPN
    # ==================================================================

    @staticmethod
    def _parse_iface_text(text, default_prefix: Optional[int] = None) -> Optional[ipaddress.IPv4Interface]:
        raw = str(text or "").strip()
        if not raw:
            return None
        if "/" in raw:
            ip_part, mask_part = raw.split("/", 1)
            prefix = mask_prefix(mask_part)
        else:
            ip_part, prefix = raw, default_prefix
        ip = parse_ipv4(ip_part)
        if ip is None or prefix is None:
            return None
        return ipaddress.IPv4Interface(f"{ip}/{prefix}")

    def _vpn_tunnel(self, client: Node, server: Node):
        """Проверяет, поднимается ли туннель. Возвращает (ok, причина, IP клиента, IP сервера)."""
        cproto = _norm_protocol(getattr(client, "vpn_client_protocol", ""))
        sproto = _norm_protocol(getattr(server, "vpn_server_protocol", ""))
        if cproto and sproto and cproto != sproto:
            return False, (f"протоколы не совпадают: клиент {client.vpn_client_protocol}, "
                           f"сервер {server.vpn_server_protocol}"), None, None

        def as_int(v):
            try:
                return int(v) if v not in (None, "") else None
            except (TypeError, ValueError):
                return None

        cport = as_int(getattr(client, "vpn_client_port", None))
        sport = as_int(getattr(server, "vpn_server_port", None))
        if cport and sport and cport != sport:
            return False, f"порт клиента {cport} не совпадает с портом сервера {sport}", None, None

        server_tunnels = [t for t in (self._parse_iface_text(x) for x in (server.vpn_server_tunnel_ips or []))
                          if t is not None]
        if not server_tunnels:
            return False, "у VPN-сервера не задан туннельный адрес", None, None
        client_tip = self._parse_iface_text(client.vpn_client_tunnel_ip,
                                            default_prefix=server_tunnels[0].network.prefixlen)
        if client_tip is None:
            return False, "у VPN-клиента не задан туннельный адрес", None, None
        if client_tip.ip in {t.ip for t in server_tunnels}:
            return False, f"туннельный адрес клиента {client_tip.ip} совпадает с адресом сервера", None, None
        server_tip = next((t for t in server_tunnels if client_tip.ip in t.network), None)
        if server_tip is None:
            nets = ", ".join(str(t.network) for t in server_tunnels)
            return False, (f"туннельный адрес клиента {client_tip.ip} не из туннельной сети "
                           f"сервера ({nets})"), None, None
        wanted = parse_ipv4(getattr(client, "vpn_client_server_ip", "") or "")
        real_ip = parse_ipv4(getattr(server, "vpn_server_real_ip", "") or "")
        if wanted is not None and wanted not in {t.ip for t in server_tunnels} and wanted != real_ip:
            return False, f"клиент подключается к {wanted}, а у сервера адрес {server_tip.ip}", None, None

        # Физический путь до сервера (underlay)
        transport, default_port = _vpn_transport(client.vpn_client_protocol or server.vpn_server_protocol)
        flow = (transport, sport or cport or default_port)
        addrs: List[Optional[IPv4Address]] = []
        if real_ip is not None:
            addrs.append(real_ip)
        for iface in self._ifaces.get(server.id, []):
            if iface.ip not in addrs:
                addrs.append(iface.ip)
        if not self._has_l3(client):
            return False, f"у узла «{client.name}» нет IP-адреса", None, None
        trace, verdict, fail, _closed = self._best_trace(client.id, server.id, addrs,
                                                         vpn_mode=True, flow=flow)
        if trace is None:
            return False, f"нет сетевого пути до VPN-сервера ({fail})", None, None
        if verdict.status == "block":
            return False, f"трафик VPN не проходит: {verdict.reason}", None, None
        return True, "", client_tip, server_tip

    def _set_vpn(self, src_id: str, dst_id: str, path: List[str], reason: str) -> None:
        self.matrix[(src_id, dst_id)] = ConnectionPath(
            source_id=src_id, target_id=dst_id, status=ConnectivityStatus.VPN,
            path_nodes=list(path), interface=VPN_TUNNEL_PORT, reason=reason)

    def _remote_network(self, client: Node, server: Node) -> Optional[IPv4Network]:
        from utils.network_utils import parse_ipv4_network
        for net_text, mask_text in ((server.vpn_server_remote_network, server.vpn_server_remote_mask),
                                    (client.vpn_client_remote_network, client.vpn_client_remote_mask)):
            if net_text and str(mask_text or "").strip():
                net = parse_ipv4_network(net_text, mask_text)
                if net is not None:
                    return net
        return None

    def _check_vpn_connections(self):
        """VPN-туннели и доступ клиента во внутреннюю сеть сервера."""
        for client in self.board.nodes:
            if not (client.vpn_client_enabled and client.vpn_client_peer_id):
                continue
            server = self._nodes.get(client.vpn_client_peer_id)
            if server is None or server.id == client.id or not server.vpn_server_enabled:
                continue
            ok, why, ctip, stip = self._vpn_tunnel(client, server)
            if not ok:
                entry = self.matrix.get((client.id, server.id))
                if entry is not None:
                    entry.reason = (entry.reason + "; " if entry.reason else "") + \
                        f"VPN-туннель не установлен: {why}"
                continue

            protocol = client.vpn_client_protocol or server.vpn_server_protocol
            label = f" [{protocol}]" if protocol else ""
            self._set_vpn(client.id, server.id, [client.id, server.id],
                          f"VPN-туннель{label}: {ctip.ip} → {stip.ip}")
            self._set_vpn(server.id, client.id, [server.id, client.id],
                          f"VPN-туннель{label}: {stip.ip} → {ctip.ip}")

            net = self._remote_network(client, server)
            if net is None:
                continue
            for target in self.board.nodes:
                if target.id in (client.id, server.id):
                    continue
                addrs = [i.ip for i in self._ifaces.get(target.id, []) if i.ip in net]
                if not addrs:
                    continue
                self._vpn_to_remote(client, server, target, addrs, ctip, label)

    def _vpn_to_remote(self, client: Node, server: Node, target: Node, addrs, ctip, label) -> None:
        """Доступ VPN-клиента к узлу внутренней сети сервера и обратно."""
        best = None
        for addr in addrs:
            tr = self._trace(server.id, target.id, addr)
            if not tr.ok:
                continue
            hops = [_Hop(client.id, None, VPN_TUNNEL_PORT),
                    _Hop(server.id, VPN_TUNNEL_PORT, tr.hops[0].out_port)] + tr.hops[1:]
            verdict = self._eval_path(hops, ctip.ip, addr)
            score = (self._RANK[verdict.status], len(hops))
            if best is None or score < best[0]:
                best = (score, tr, hops, verdict)
        if best is None:
            return
        _, tr, hops, verdict = best
        key = (client.id, target.id)
        path = [h.node_id for h in hops]
        if verdict.status == "block":
            if self.matrix[key].status in (ConnectivityStatus.NONE, ConnectivityStatus.BLOCKED):
                entry = self.matrix[key]
                entry.status = ConnectivityStatus.BLOCKED
                entry.path_nodes = path
                entry.reason = verdict.reason
            return
        fake = _Trace(ok=True, hops=hops)
        self._set_vpn(client.id, target.id, path,
                      self._describe(fake, verdict, prefix=f"через VPN-туннель{label}"))

        # Обратно: узел сети сервера отвечает клиенту через сервер и туннель
        back = self._traces.get((target.id, server.id))
        if back is None:
            return
        btrace, bverdict = back
        if bverdict.status == "block":
            return
        bhops = [_Hop(h.node_id, h.in_port, h.out_port) for h in btrace.hops]
        bhops[-1].out_port = VPN_TUNNEL_PORT
        bhops.append(_Hop(client.id, VPN_TUNNEL_PORT, None))
        v2 = self._eval_path(bhops, btrace.src_ip, ctip.ip)
        if v2.status == "block":
            return
        names = [self._nodes[h.node_id].name for h in bhops[1:-1]]
        reason = "через " + " → ".join(names) + f" и VPN-туннель{label}"
        if v2.notes:
            reason += "; " + "; ".join(v2.notes)
        self._set_vpn(target.id, client.id, [h.node_id for h in bhops], reason)

    # ==================================================================
    # Совместимость и запросы
    # ==================================================================

    def _node_by_id(self, nid: str) -> Optional[Node]:
        return self._nodes.get(nid)

    def _get_node_ip(self, node) -> Optional[str]:
        """Возвращает первый IP адрес узла (для совместимости со старым кодом)."""
        for port in node.ports:
            ip = port.get("ip_address", "")
            if ip:
                mask = port.get("subnet_mask", "")
                return f"{ip}/{mask}" if mask else ip
        return None

    def can_communicate(self, node1_id: str, node2_id: str) -> Tuple[bool, ConnectivityStatus, str]:
        """Может ли node1 отправить трафик node2 (направленно: node1 → node2)."""
        conn = self.matrix.get((node1_id, node2_id))
        if conn is None:
            return False, ConnectivityStatus.NONE, ""
        return (conn.status not in (ConnectivityStatus.NONE, ConnectivityStatus.BLOCKED),
                conn.status, conn.reason)

    def get_reachable_nodes(self, node_id: str) -> List[str]:
        """Возвращает список узлов, достижимых из данного."""
        reachable = []
        for (src, dst), conn in self.matrix.items():
            if src == node_id and conn.status not in [ConnectivityStatus.NONE, ConnectivityStatus.BLOCKED]:
                reachable.append(dst)
        return reachable

    def get_connectivity_report(self) -> str:
        """Возвращает текстовый отчёт о связности."""
        report = []
        report.append("=" * 60)
        report.append("ОТЧЁТ О СЕТЕВОЙ СВЯЗНОСТИ")
        report.append("=" * 60)

        nodes_dict = {n.id: n.name for n in self.board.nodes}

        for (src, dst), conn in self.matrix.items():
            if conn.status != ConnectivityStatus.NONE:
                src_name = nodes_dict.get(src, src)
                dst_name = nodes_dict.get(dst, dst)

                status_text = {
                    ConnectivityStatus.DIRECT: "✅ ПРЯМОЕ",
                    ConnectivityStatus.ROUTED: "🔄 МАРШРУТ",
                    ConnectivityStatus.VPN: "🔒 VPN",
                    ConnectivityStatus.BLOCKED: "⛔ ЗАБЛОКИРОВАНО"
                }.get(conn.status, "❓ НЕТ")

                report.append(f"{src_name} -> {dst_name}: {status_text}")
                if conn.reason:
                    report.append(f"   Причина: {conn.reason}")

        report.append("=" * 60)
        return "\n".join(report)

    def to_dict(self) -> Dict:
        """Сериализует матрицу в словарь."""
        result = {}
        for (src, dst), conn in self.matrix.items():
            result[f"{src}|{dst}"] = {
                "status": conn.status.value,
                "path_nodes": conn.path_nodes,
                "reason": conn.reason
            }
        return result
