"""
Модуль разложения узла по 7 уровням ЭМВОС (OSI) + уровни модели ФСТЭК РФ.

Содержит:
- OSILevel: перечисление всех уровней
- OSIComponent: один компонент на схеме (протокол, оборудование, подсистема)
- NodeDecomposition: автоматическое разложение узла на компоненты по уровням
- VulnerabilityPath: маршрут распространения уязвимости (χ) между узлами

Используется для построения схемы разложения топологии на компоненты
с визуализацией маршрутов уязвимостей.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Dict, Optional, Tuple, TYPE_CHECKING

if TYPE_CHECKING:
    from models.node import Node
    from models.zone import Board


# ===================================================================
# Уровни модели
# ===================================================================

class OSILevel(Enum):
    """Уровни ЭМВОС (OSI) + дополнительные уровни модели ФСТЭК РФ."""
    # 7 уровней ЭМВОС
    PHYSICAL = 1        # Физический: IEEE 802.x, разъёмы, кабели
    DATA_LINK = 2       # Канальный: PPP, MAC, ARP, передача фреймов
    NETWORK = 3         # Сетевой: IP, IPv4, IPv6, IPSec, ICMP
    TRANSPORT = 4       # Транспортный: TCP, UDP, SCTP
    SESSION = 5         # Сеансовый: L2TP, RPC, gRPC, MS-CHAPv2
    PRESENTATION = 6    # Представления: SSL/TLS, ASCII, EBCDIC
    APPLICATION = 7     # Прикладной: HTTP, SSH, FTP, SMTP, RDP

    # Уровни модели ФСТЭК РФ (вне ЭМВОС)
    HARDWARE = 10       # Аппаратный: процессор, мат.плата, БП, ОЗУ
    KERNEL = 11         # Ядро ОС: драйверы, доступ, ФС, процессы
    USER = 12           # Пользовательский: периферия, UI


# Русские названия уровней
LEVEL_NAMES = {
    OSILevel.PHYSICAL:     "Физический уровень ЭМВОС",
    OSILevel.DATA_LINK:    "Канальный уровень ЭМВОС",
    OSILevel.NETWORK:      "Сетевой уровень ЭМВОС",
    OSILevel.TRANSPORT:    "Транспортный уровень ЭМВОС",
    OSILevel.SESSION:      "Сеансовый уровень ЭМВОС",
    OSILevel.PRESENTATION: "Уровень представления ЭМВОС",
    OSILevel.APPLICATION:  "Прикладной уровень ЭМВОС",
    OSILevel.HARDWARE:     "Аппаратный уровень",
    OSILevel.KERNEL:       "Ядро ОС",
    OSILevel.USER:         "Пользовательский уровень",
}

# Буквенные коды уровней модели УБИ — те же, что в идентификаторах паспорта
# (f1.1.1, z4, l2, t1.1, d5, r7, q2, а12.m, i1.1, w1, p1.2, v1, h3).
# Используются для подбора профиля фильтрации CVE (utils/level_filter.py).
LEVEL_CODES = {
    OSILevel.PHYSICAL:     "f",
    OSILevel.DATA_LINK:    "z",
    OSILevel.NETWORK:      "l",
    OSILevel.TRANSPORT:    "t",
    OSILevel.SESSION:      "d",
    OSILevel.PRESENTATION: "r",
    OSILevel.APPLICATION:  "q",
    OSILevel.HARDWARE:     "a",
    OSILevel.USER:         "h",
    # KERNEL разделяется на четыре подсистемы — см. level_code_for()
}

# Подсистемы ядра ОС различаются по названию: у них разные профили уязвимостей.
# Дефект в драйвере и дефект в модели разграничения доступа лежат на разных
# уровнях модели УБИ, хотя оба находятся в ядре.
_KERNEL_SUBSYSTEM_CODES = (
    ("драйвер",       "i"),   # Подсистема драйверов устройств
    ("доступ",        "w"),   # Подсистема управления доступом
    ("разграничен",   "w"),
    ("файл",          "p"),   # Подсистема управления файлами
    ("процесс",       "v"),   # Подсистема управления процессами
    ("озу",           "v"),
)

# Названия файловых систем попадают на уровень KERNEL как software
_FILESYSTEM_NAMES = {"ntfs", "fat32", "fat", "ext4", "ext3", "xfs", "btrfs", "zfs", "f2fs"}


def level_code_for(component: "OSIComponent") -> str:
    """Возвращает буквенный код уровня модели УБИ для компонента.

    Нужен, чтобы подобрать профиль фильтрации CVE: уязвимость относится
    к тому уровню, на котором лежит её обработчик. Для большинства уровней
    код определяется однозначно, а ядро ОС делится на четыре подсистемы,
    которые различаются по названию компонента.

    Args:
        component: Компонент разложения узла

    Returns:
        Код уровня: f, z, l, t, d, r, q, a, i, w, p, v или h
    """
    code = LEVEL_CODES.get(component.level)
    if code:
        return code

    if component.level is not OSILevel.KERNEL:
        return "q"  # Разумный запасной вариант для незнакомого уровня

    name = component.name.lower()

    # Сама операционная система показана в ядре — так на эталонной схеме, —
    # но уязвимости у неё прикладные: у Windows это выполнение кода в её
    # службах и приложениях, а не в драйверах. Профиль подбираем прикладной,
    # иначе фильтр отсеял бы почти всю выборку по CPE.
    if name.startswith("ос:"):
        return "q"

    if name in _FILESYSTEM_NAMES:
        return "p"
    for marker, subsystem_code in _KERNEL_SUBSYSTEM_CODES:
        if marker in name:
            return subsystem_code
    return "i"  # Прочее в ядре относим к подсистеме драйверов


LEVEL_DESCRIPTIONS = {
    OSILevel.PHYSICAL:     "Передача битов через физическую среду",
    OSILevel.DATA_LINK:    "Передача фреймов, MAC-адресация",
    OSILevel.NETWORK:      "Передача пакетов, маршрутизация",
    OSILevel.TRANSPORT:    "Образование единой транспортной системы",
    OSILevel.SESSION:      "Управление сессиями",
    OSILevel.PRESENTATION: "Кодирование, декодирование, шифрование",
    OSILevel.APPLICATION:  "Передача прикладных данных",
    OSILevel.HARDWARE:     "Аппаратная архитектура узла",
    OSILevel.KERNEL:       "Подсистемы ядра операционной системы",
    OSILevel.USER:         "Устройства ввода/вывода, пользовательский интерфейс",
}


# ===================================================================
# Компонент на схеме
# ===================================================================

@dataclass
class OSIComponent:
    """Один компонент на схеме разложения.

    Это может быть протокол, аппаратный элемент, подсистема ОС
    или пользовательское устройство.
    """
    name: str                           # Человекочитаемое название
    level: OSILevel                     # На каком уровне расположен
    component_type: str                 # 'protocol', 'hardware', 'software',
                                        # 'interface', 'subsystem', 'peripheral'
    identifier: str = ""                # Идентификатор для схемы (f1.1, z1, l1, a1, h1)
    description: str = ""               # Краткое описание функции
    cve_vendor: str = ""                # Vendor для поиска CVE
    cve_product: str = ""               # Product для поиска CVE
    cve_list: List[Dict] = field(default_factory=list)  # Найденные CVE
    has_vulnerability: bool = False     # Есть ли уязвимости

    # Почему компонент оказался на схеме: «у узла есть порт ETH1 (Ethernet)»,
    # «указан видеоконтроллер», «включён VPN». Схему строит программа, и без
    # такой пометки нельзя проверить, откуда взялся протокол и не выдуман ли
    # он — а выдуманный протокол портит и схему, и подбор уязвимостей
    origin: str = ""


# ===================================================================
# Разложение одного узла
# ===================================================================

class NodeDecomposition:
    """Автоматическое разложение узла на компоненты по уровням ЭМВОС.

    Анализирует:
    - node.ports → физический уровень (интерфейсы, IEEE стандарты)
    - node.properties['hardware'] → аппаратный уровень
    - node.properties['software'] → ОС → какие протоколы/подсистемы доступны
    - node.type → какие серверные/клиентские протоколы прикладного уровня
    - VPN/firewall настройки → дополнительные протоколы
    """

    def __init__(self, node: 'Node'):
        self.node = node
        self.components: Dict[OSILevel, List[OSIComponent]] = {
            level: [] for level in OSILevel
        }
        self._decompose()

    def _decompose(self):
        """Выполняет полное разложение узла.

        Поиск CVE НЕ выполняется автоматически — он тяжёлый (~50 SQL-запросов
        на узел). Вызывайте find_vulnerabilities() отдельно, когда нужно.
        """
        self._decompose_physical()
        self._decompose_data_link()
        self._decompose_network()
        self._decompose_transport()
        self._decompose_session()
        self._decompose_presentation()
        self._decompose_application()
        self._decompose_hardware()
        self._decompose_kernel()
        self._decompose_user()
        self._renumber_identifiers()

    def _renumber_identifiers(self):
        """Иерархическая нумерация компонентов по образцу паспорта ФСТЭК.

        Физический уровень:
          f1.ТИП.ЭКЗЕМПЛЯР — интерфейсы, сгруппированные по типу порта
            ethernet → f1.1.1, f1.1.2...  (кросс-ссылка /а14.N на разъём)
            pon      → f1.2.1, f1.2.2...  (кросс-ссылка /а15.N)
            wifi     → f1.3.1, f1.3.2...  (кросс-ссылка /а16.N)
            usb      → f1.4.1, f1.4.2...  (кросс-ссылка /а19.N)
          f2.N — IEEE-протоколы (IEEE 802.3, 802.11...)

        Аппаратный уровень:
          аN.m  — основные компоненты (а1–а13), один экземпляр
          аN.K  — разъёмы/модули (а14–а19), по числу портов

        Остальные уровни — последовательно: z1, l1, t1, d1, r1, q1, i1, u1.
        """
        from collections import defaultdict

        # ── Физический уровень ──────────────────────────────────────
        # Порядок групп портов: ethernet=1, pon=2, wifi=3, usb=4
        PORT_TYPE_GROUP = {"ethernet": 1, "pon": 2, "wifi": 3, "usb": 4}
        # Базовый аппаратный идентификатор разъёма для каждого типа порта
        PT_HW_BASE = {"ethernet": "а14", "pon": "а15", "wifi": "а16", "usb": "а19"}

        def _detect_pt(name: str) -> str:
            nl = name.lower()
            if "rj-45" in nl or "ethernet" in nl:
                return "ethernet"
            if "wi-fi" in nl or "wifi" in nl:
                return "wifi"
            if "pon" in nl or "оптич" in nl:
                return "pon"
            if "usb" in nl:
                return "usb"
            return "other"

        interfaces = [c for c in self.components.get(OSILevel.PHYSICAL, [])
                      if c.component_type == "interface"]
        protocols  = [c for c in self.components.get(OSILevel.PHYSICAL, [])
                      if c.component_type == "protocol"]

        inst_counters: dict = defaultdict(int)
        for comp in interfaces:
            pt = _detect_pt(comp.name)
            inst_counters[pt] += 1
            inst = inst_counters[pt]
            group = PORT_TYPE_GROUP.get(pt, 9)
            hw_base = PT_HW_BASE.get(pt, "")
            if hw_base:
                comp.identifier = f"f1.{group}.{inst}/{hw_base}.{inst}"
            else:
                comp.identifier = f"f1.{group}.{inst}"

        for idx, comp in enumerate(protocols, start=1):
            comp.identifier = f"f2.{idx}"

        # ── Аппаратный уровень ──────────────────────────────────────
        # Базовые идентификаторы используют латинскую 'a'; разъёмы (≥14)
        # получают суффикс .K (по числу экземпляров), основные — .m
        conn_counters: dict = defaultdict(int)
        for comp in self.components.get(OSILevel.HARDWARE, []):
            raw = comp.identifier  # "a1", "a14", ...
            try:
                num = int(raw.lstrip("aа"))
                # Переводим латинскую 'a' в кириллическую 'а'
                cyr = "а" + str(num)
                if num >= 14:   # разъём/модуль — счётчик экземпляров
                    conn_counters[raw] += 1
                    comp.identifier = f"{cyr}.{conn_counters[raw]}"
                else:           # основной компонент — один экземпляр
                    comp.identifier = f"{cyr}.m"
            except (ValueError, IndexError):
                pass  # нестандартный идент — оставляем как есть

        # ── Остальные уровни — последовательно ──────────────────────
        for level, prefix in [
            (OSILevel.DATA_LINK,    "z"),
            (OSILevel.NETWORK,      "l"),
            (OSILevel.TRANSPORT,    "t"),
            (OSILevel.SESSION,      "d"),
            (OSILevel.PRESENTATION, "r"),
            (OSILevel.APPLICATION,  "q"),
            (OSILevel.KERNEL,       "i"),
            (OSILevel.USER,         "u"),
        ]:
            for idx, comp in enumerate(self.components.get(level, []), start=1):
                comp.identifier = f"{prefix}{idx}"

    # ----- Физический уровень -----

    def _decompose_physical(self):
        """Физический уровень: порты узла и стандарты их среды передачи.

        Стандарт появляется только под свой порт: IEEE 802.3 — под витую
        пару, 802.11 — под Wi-Fi, 802.3ah — под оптику PON. Bluetooth
        (802.15) и WiMAX (802.16) больше не дорисовываются: раньше они
        добавлялись любому узлу с сетевым портом, и на схеме компьютера
        с одним кабелем оказывались беспроводные стандарты, которых у него
        физически нет.
        """
        level = OSILevel.PHYSICAL

        port_types_seen = set()
        names_seen = {}
        for port in self.node.ports:
            kind = port.get("port_type", "")
            name = port.get("name", "")
            titles = {
                "ethernet": ("Порт {} (RJ-45)", "Интерфейс Ethernet"),
                "wifi": ("Порт {} (Wi-Fi)", "Беспроводной интерфейс"),
                "pon": ("Порт {} (PON)", "Оптический интерфейс"),
                "usb": ("Порт {} (USB)", "USB интерфейс"),
                "bluetooth": ("Порт {} (Bluetooth)", "Беспроводной интерфейс"),
                "wimax": ("Порт {} (WiMAX)", "Беспроводной интерфейс"),
            }
            if kind not in titles:
                continue
            title, desc = titles[kind]
            self.components[level].append(OSIComponent(
                name=title.format(name), level=level,
                component_type="interface", identifier=f"f1.{name}",
                description=desc,
                origin=f"порт «{name}» типа {kind} в свойствах узла"))
            port_types_seen.add(kind)
            names_seen.setdefault(kind, name)

        # Стандарт среды передачи — по одному на тип порта
        standards = [
            ("ethernet", "IEEE 802.3", "f2.1", "Стандарт Ethernet"),
            ("wifi", "IEEE 802.11", "f2.2", "Стандарт Wi-Fi"),
            ("bluetooth", "IEEE 802.15", "f2.3", "Стандарт Bluetooth"),
            ("wimax", "IEEE 802.16", "f2.4", "Стандарт WiMAX"),
            ("pon", "IEEE 802.3ah", "f2.5", "Стандарт PON (Ethernet in the First Mile)"),
        ]
        for kind, name, ident, desc in standards:
            if kind not in port_types_seen:
                continue
            self.components[level].append(OSIComponent(
                name=name, level=level,
                component_type="protocol", identifier=ident,
                description=desc,
                origin=f"у узла есть порт «{names_seen[kind]}» ({kind})"))

    # ----- Канальный уровень -----

    def _decompose_data_link(self):
        """Канальный уровень: кадры и адресация в пределах сегмента сети.

        PPP ставится только там, где он действительно работает — на
        оптическом подключении PON и модемных линиях. На обычном порту
        витой пары его нет, а раньше он добавлялся всем подряд.
        """
        level = OSILevel.DATA_LINK
        kinds = {p.get("port_type", "") for p in self.node.ports}
        lan = kinds & {"ethernet", "wifi"}
        if not (lan or "pon" in kinds):
            return

        if lan:
            source = "Ethernet" if "ethernet" in kinds else "Wi-Fi"
            for name, ident, desc in [
                ("IEEE 802", "z1", "Стандарт канального уровня"),
                ("MAC-адрес", "z3", "Физическая адресация"),
                ("ARP", "z4", "Address Resolution Protocol"),
            ]:
                self.components[level].append(OSIComponent(
                    name=name, level=level,
                    component_type="protocol", identifier=ident,
                    description=desc,
                    origin=f"сеть {source} у узла"))

        if "pon" in kinds:
            self.components[level].append(OSIComponent(
                name="PPP", level=level,
                component_type="protocol", identifier="z2",
                description="Point-to-Point Protocol",
                origin="оптическое подключение PON"))

    # ----- Сетевой уровень -----

    def _decompose_network(self):
        """Сетевой уровень: адресация и маршрутизация между сетями.

        IPSec появляется только при включённом VPN — сам по себе он не
        работает. IPv6 — только если у порта задан адрес IPv6.
        """
        level = OSILevel.NETWORK
        kinds = {p.get("port_type", "") for p in self.node.ports}
        if not (kinds & {"ethernet", "wifi", "pon"}):
            return

        addresses = [p.get("ip_address", "") for p in self.node.ports]
        has_ipv4 = any(a and ":" not in a for a in addresses)
        has_ipv6 = any(a and ":" in a for a in addresses)

        base = [("IP-адрес", "l1", "Логическая адресация", "сетевой порт узла")]
        if has_ipv4 or not has_ipv6:
            base.append(("IPv4", "l2", "Internet Protocol v4",
                         "IPv4-адрес на порту узла" if has_ipv4
                         else "сеть узла работает по IPv4"))
        if has_ipv6:
            base.append(("IPv6", "l3", "Internet Protocol v6",
                         "IPv6-адрес на порту узла"))
        base.append(("ICMP", "l5", "Internet Control Message Protocol",
                     "неотъемлемая часть стека IP"))
        if kinds & {"ethernet", "wifi"}:
            base.append(("ARP-таблица", "l6", "Таблица соответствия IP и MAC",
                         "сеть Ethernet или Wi-Fi у узла"))

        # IPSec — часть VPN, отдельно на узле не включается
        if self.node.vpn_client_enabled or self.node.vpn_server_enabled:
            base.append(("IPSec", "l4", "IP Security",
                         "на узле включён VPN"))

        for name, ident, desc, origin in base:
            self.components[level].append(OSIComponent(
                name=name, level=level,
                component_type="protocol", identifier=ident,
                description=desc, origin=origin))

    # ----- Транспортный уровень -----

    def _decompose_transport(self):
        """Транспортный уровень: доставка данных между приложениями.

        SCTP оставлен только маршрутизаторам и серверам: это протокол
        телекоммуникационных приложений, в обычной операционной системе
        рабочей станции его нет.
        """
        level = OSILevel.TRANSPORT
        kinds = {p.get("port_type", "") for p in self.node.ports}
        if not (kinds & {"ethernet", "wifi", "pon"}):
            return

        protocols = [
            ("TCP", "t1.1", "Transmission Control Protocol",
             "базовый транспорт сетевого узла"),
            ("UDP", "t2.1", "User Datagram Protocol",
             "базовый транспорт сетевого узла"),
        ]
        if self.node.type in ("Router", "Server", "VirtualizationServer"):
            protocols.append(
                ("SCTP", "t3", "Stream Control Transmission Protocol",
                 f"узел типа {self.node.type}: телекоммуникационный транспорт"))

        for name, ident, desc, origin in protocols:
            self.components[level].append(OSIComponent(
                name=name, level=level,
                component_type="protocol", identifier=ident,
                description=desc, origin=origin))

    # ----- Сеансовый уровень -----

    def _decompose_session(self):
        """Сеансовый уровень: установление и поддержание сессий.

        MS-CHAPv2 — протокол аутентификации VPN и PPP, поэтому без VPN
        на узле его нет.
        """
        level = OSILevel.SESSION
        kinds = {p.get("port_type", "") for p in self.node.ports}
        if not (kinds & {"ethernet", "wifi", "pon"}):
            return

        vpn = self.node.vpn_client_enabled or self.node.vpn_server_enabled
        protocols = [("HTTPУС", "d5", "Управление сессиями HTTP",
                      "веб-протоколы узла")]

        if vpn:
            protocols.insert(0, ("L2TP", "d1", "Layer 2 Tunneling Protocol",
                                 "на узле включён VPN"))
            protocols.append(("MS-CHAPv2", "d3",
                              "Аутентификация по схеме вызов-ответ",
                              "аутентификация VPN-подключения"))

        if self.node.type in ("Server", "Router", "VirtualizationServer"):
            protocols.append(("RPC", "d4", "Remote Procedure Call",
                              f"узел типа {self.node.type}: удалённый вызов процедур"))
            protocols.append(("gRPC", "d2", "Фреймворк gRPC",
                              f"узел типа {self.node.type}: службы управления"))

        for name, ident, desc, origin in protocols:
            self.components[level].append(OSIComponent(
                name=name, level=level,
                component_type="protocol", identifier=ident,
                description=desc, origin=origin))

    # ----- Уровень представления -----

    def _decompose_presentation(self):
        """Уровень представления: кодирование и шифрование данных.

        ICA — протокол Citrix, он появляется только если Citrix
        действительно установлен. Форматы EBCDIC, XDR, LPP и NCP — только
        у серверов, как на эталонной схеме.
        """
        level = OSILevel.PRESENTATION
        kinds = {p.get("port_type", "") for p in self.node.ports}
        if not (kinds & {"ethernet", "wifi", "pon"}):
            return

        software = " ".join(str(s).lower()
                            for s in self.node.properties.get("software", []))

        protocols = [
            ("SSL/TLS", "r7", "Шифрование транспорта",
             "защита сетевых соединений узла"),
            ("ASCII", "r2", "Кодировка текста", "базовое представление данных"),
            ("HTTPКД", "r8", "Кодирование данных HTTP", "веб-протоколы узла"),
        ]
        if "citrix" in software or "ica" in software:
            protocols.append(("ICA", "r3", "Independent Computing Architecture",
                              "на узле установлен Citrix"))

        if self.node.type in ("Server", "VirtualizationServer"):
            for name, ident, desc in [
                ("EBCDIC", "r1", "Кодировка IBM"),
                ("XDR", "r6", "External Data Representation"),
                ("LPP", "r4", "Lightweight Presentation Protocol"),
                ("NCP", "r5", "NetWare Core Protocol"),
            ]:
                protocols.append((name, ident, desc,
                                  f"узел типа {self.node.type}: серверные форматы"))

        for name, ident, desc, origin in protocols:
            self.components[level].append(OSIComponent(
                name=name, level=level,
                component_type="protocol", identifier=ident,
                description=desc, origin=origin))

    # ----- Прикладной уровень -----

    def _decompose_application(self):
        """Прикладной уровень: службы и программы, доступные по сети.

        Раньше сюда попадал типовой набор из девяти клиентов независимо от
        того, что установлено. Теперь набор собирается по узлу: то, что
        входит в саму операционную систему, плюс протоколы установленных
        программ, плюс службы по роли узла.
        """
        level = OSILevel.APPLICATION
        software = [str(s) for s in self.node.properties.get("software", [])]
        installed = " ".join(software).lower()
        os_name = self._detect_os()

        added = set()

        def add(name, ident, desc, origin):
            if name in added:
                return
            added.add(name)
            self.components[level].append(OSIComponent(
                name=name, level=level,
                component_type="protocol", identifier=ident,
                description=desc, origin=origin))

        # --- Что даёт сама операционная система ---
        # Эти клиенты входят в поставку и работают без установки программ
        if "windows" in os_name:
            add("RDP-клиент", "q3", "Remote Desktop Protocol",
                "входит в состав Windows")
            add("SMB-клиент", "q10", "Доступ к сетевым папкам",
                "входит в состав Windows")
            add("FTP-клиент", "q1", "File Transfer Protocol",
                "входит в состав Windows")
            add("SSH-клиент", "q2", "Secure Shell",
                "входит в состав Windows 10 и новее")
        elif os_name and ("linux" in os_name or "astra" in os_name
                          or "alt" in os_name or "ред" in os_name):
            add("SSH-клиент", "q2", "Secure Shell",
                "входит в состав Linux")
            add("FTP-клиент", "q1", "File Transfer Protocol",
                "входит в состав Linux")

        # --- Что добавляют установленные программы ---
        programs = [
            (("outlook", "thunderbird", "почт", "mail"),
             [("SMTP-клиент", "q4", "Отправка почты"),
              ("IMAP-клиент", "q5", "Чтение почты"),
              ("POP3-клиент", "q6", "Загрузка почты")]),
            (("chrome", "firefox", "яндекс", "браузер", "browser", "edge",
              "opera"),
             [("HTTPппо-клиент", "q9", "Веб-протокол прикладного ПО")]),
            (("sip", "softphone", "телефон", "zoom", "teams"),
             [("SIP-клиент", "q7", "Session Initiation Protocol")]),
            (("zabbix", "snmp", "мониторинг", "nagios"),
             [("SNMP-клиент", "q8", "Простой протокол управления сетью")]),
        ]
        for markers, protocols in programs:
            hit = next((m for m in markers if m in installed), None)
            if not hit:
                continue
            for name, ident, desc in protocols:
                add(name, ident, desc, f"установлено ПО со словом «{hit}»")

        # --- Службы по роли узла ---
        if self.node.type in ("Server", "VirtualizationServer"):
            for name, ident, desc in [
                ("SSH-сервер", "q2s", "Удалённое управление"),
                ("HTTPппо-сервер", "q9s", "Веб-сервер"),
            ]:
                add(name, ident, desc,
                    f"узел типа {self.node.type}: базовые сетевые службы")
        if self.node.type == "Router":
            for name, ident, desc in [
                ("SNMP", "q8", "Мониторинг сетевого оборудования"),
                ("SSH", "q2", "Удалённое управление"),
                ("HTTPппо", "q9", "Веб-интерфейс управления"),
            ]:
                add(name, ident, desc,
                    "узел типа Router: интерфейсы управления")

        # --- Прикладное ПО из свойств узла ---
        # Операционная система сюда не идёт: на эталонной схеме она и есть
        # ядро ОС, а не прикладной уровень ЭМВОС — см. _decompose_kernel
        for item in software:
            if item.strip().startswith("Приложение:"):
                self.components[level].append(OSIComponent(
                    name=item, level=level,
                    component_type="software", identifier="",
                    description="Установленное ПО",
                    origin="указано в свойствах узла"))

    # ----- Аппаратный уровень -----

    def _decompose_hardware(self):
        """Аппаратный уровень: процессор, мат.плата, ОЗУ, БП, СХД."""
        level = OSILevel.HARDWARE

        # Из properties['hardware']
        hw_items = self.node.properties.get("hardware", [])
        for item in hw_items:
            if not item or not isinstance(item, str):
                continue
            # Определяем тип и идентификатор
            ident = "a"
            if "Процессор" in item:
                ident = "a1"
            elif "Видеоконтроллер" in item or "Видеокарта" in item:
                ident = "a4"
            elif "Материнская плата" in item:
                ident = "a2"
            elif "HDD" in item or "SSD" in item:
                ident = "a8"
            elif "Память" in item or "RAM" in item:
                ident = "a7"

            self.components[level].append(OSIComponent(
                name=item, level=level,
                component_type="hardware", identifier=ident,
                description="Компонент аппаратной архитектуры",
                origin="указан в свойствах узла"
            ))

        # --- Что есть у любого узла с материнской платой ---
        # Без этих узлов компьютера не существует физически, поэтому они
        # показываются всегда — но остальное железо только по свойствам узла
        if self.node.type == "Internet":
            return

        port_kinds = {p.get("port_type", "") for p in self.node.ports}
        listed = " ".join(str(h).lower() for h in hw_items)
        peripherals = " ".join(
            str(s).lower() for s in self.node.properties.get("software", []))

        base = [
            ("Блок питания", "a13", "Электропитание компонентов",
             "есть у любого узла"),
            ("BIOS/UEFI", "a6", "Базовая система ввода/вывода",
             "есть у любой материнской платы"),
            ("RTC", "a10", "Часы реального времени",
             "есть у любой материнской платы"),
        ]

        # Контроллеры — только под то, что у узла действительно есть
        if port_kinds & {"ethernet", "wifi", "pon"}:
            base.append(("Сетевая карта", "a12", "Сетевой контроллер",
                         "у узла есть сетевой порт"))
        if "видеоконтроллер" in listed or "видеокарта" in listed:
            base.append(("PCI Express контроллеры", "a3", "Шина расширения",
                         "видеоконтроллер подключается по PCI Express"))
        if "аудио" in listed or "звуков" in listed:
            base.append(("Аудиоконтроллер", "a5", "Звуковая подсистема",
                         "указан аудиоконтроллер"))
        if ("накопител" in listed or "hdd" in listed or "ssd" in listed
                or "диск" in listed):
            base.append(("SATA контроллеры", "a9", "Интерфейс накопителей",
                         "указан накопитель"))
        if ("usb" in port_kinds or "клавиатура" in peripherals
                or "мышь" in peripherals or "принтер" in peripherals):
            base.append(("USB контроллеры", "a11", "Контроллеры USB",
                         "порт USB или периферия у узла"))

        for name, ident, desc, origin in base:
            self.components[level].append(OSIComponent(
                name=name, level=level,
                component_type="hardware", identifier=ident,
                description=desc, origin=origin))

        # --- Разъёмы: по одному на каждый порт ---
        sockets = {
            "ethernet": ("Разъём RJ-45", "a14", "Ethernet разъём"),
            "wifi": ("Модуль Wi-Fi", "a16", "Беспроводной модуль IEEE 802.11"),
            "usb": ("Разъём USB", "a19", "Разъём USB"),
            "pon": ("Оптический разъём SC/PC", "a15", "PON оптический разъём"),
        }
        for port in self.node.ports:
            kind = port.get("port_type", "")
            if kind not in sockets:
                continue
            name, ident, desc = sockets[kind]
            self.components[level].append(OSIComponent(
                name=name, level=level,
                component_type="hardware", identifier=ident,
                description=desc,
                origin=f"порт «{port.get('name', '')}» узла"))

    # ----- Ядро ОС -----

    def _decompose_kernel(self):
        """Ядро ОС: сама система и её подсистемы.

        Драйвер появляется только под то устройство, которое у узла
        действительно есть: нет видеоконтроллера — нет и его драйвера.
        Раньше семь драйверов добавлялись любому узлу.
        """
        level = OSILevel.KERNEL

        if self.node.type == "Internet":
            return  # У узла «Интернет» нет ОС

        hardware = " ".join(str(h).lower()
                            for h in self.node.properties.get("hardware", []))
        software = " ".join(str(s).lower()
                            for s in self.node.properties.get("software", []))
        port_kinds = {p.get("port_type", "") for p in self.node.ports}

        # Сама операционная система — это и есть ядро: на эталоне она стоит
        # заголовком блока «Ядро ОС», а не среди прикладных протоколов
        for item in self.node.properties.get("software", []):
            if isinstance(item, str) and item.startswith("ОС:"):
                self.components[level].append(OSIComponent(
                    name=item, level=level,
                    component_type="software", identifier="i0",
                    description="Операционная система узла",
                    origin="указана в свойствах узла"))

        # --- Драйверы: по одному на устройство, которое есть у узла ---
        drivers = []
        if port_kinds & {"ethernet", "wifi", "pon"}:
            drivers.append(("Драйвер сетевой карты", "i1.1",
                            "Драйвер сетевого адаптера",
                            "у узла есть сетевой порт"))
        if "видеоконтроллер" in hardware or "видеокарта" in hardware:
            drivers.append(("Драйвер видеоконтроллера", "i2", "Драйвер GPU",
                            "указан видеоконтроллер"))
        if "аудио" in hardware or "звуков" in hardware:
            drivers.append(("Драйвер аудиоконтроллера", "i3", "Аудиодрайвер",
                            "указан аудиоконтроллер"))
        if "usb" in port_kinds:
            drivers.append(("Драйвер USB", "i4", "Драйвер шины USB",
                            "у узла есть порт USB"))
        if "клавиатура" in software:
            drivers.append(("Драйвер клавиатуры", "i5", "Драйвер устройства ввода",
                            "указана клавиатура"))
        if "мышь" in software:
            drivers.append(("Драйвер мыши", "i6", "Драйвер устройства ввода",
                            "указана мышь"))
        if "накопител" in hardware or "hdd" in hardware or "ssd" in hardware:
            drivers.append(("Драйвер накопителя", "i7", "Драйвер дисковой подсистемы",
                            "указан накопитель"))

        for name, ident, desc, origin in drivers:
            self.components[level].append(OSIComponent(
                name=name, level=level,
                component_type="subsystem", identifier=ident,
                description=desc, origin=origin))

        # --- Подсистемы, которые есть у любой операционной системы ---
        for name, ident, desc in [
            ("Модели разграничения доступа", "w1", "Разграничение прав доступа"),
            ("Подсистема управления файлами", "p1", "Файловые системы"),
            ("Подсистема управления процессами", "v1",
             "Планировщик и управление памятью"),
        ]:
            self.components[level].append(OSIComponent(
                name=name, level=level,
                component_type="subsystem", identifier=ident,
                description=desc,
                origin="есть в любой операционной системе"))

        # --- Файловые системы: те, что поддерживает установленная ОС ---
        os_name = self._detect_os()
        if "windows" in os_name:
            file_systems, why = ["NTFS", "FAT32"], "поддерживаются Windows"
        elif ("linux" in os_name or "astra" in os_name or "alt" in os_name
              or "ред" in os_name or "ubuntu" in os_name):
            file_systems, why = ["EXT4", "XFS", "Btrfs"], "поддерживаются Linux"
        elif os_name:
            file_systems, why = ["NTFS", "EXT4"], "распространённые файловые системы"
        else:
            file_systems, why = [], ""

        for name in file_systems:
            self.components[level].append(OSIComponent(
                name=name, level=level,
                component_type="software", identifier="p1.fs",
                description="Файловая система", origin=why))

    # ----- Пользовательский уровень -----

    def _decompose_user(self):
        """Пользовательский уровень: периферия, UI."""
        level = OSILevel.USER

        if self.node.type == "Internet":
            return

        # Из properties['software'] — периферия с конкретными h-индексами
        _PERIPH_MAP = {
            "Клавиатура:": ("h1", "Клавиатура"),
            "Мышь:":       ("h2", "Манипуляторная мышь"),
            "Принтер:":    ("h3", "МФУ / Принтер"),
            "Монитор:":    ("h7", "Монитор"),
        }
        for sw in self.node.properties.get("software", []):
            if sw and isinstance(sw, str):
                for prefix, (ident, desc) in _PERIPH_MAP.items():
                    if sw.startswith(prefix):
                        self.components[level].append(OSIComponent(
                            name=sw, level=level,
                            component_type="peripheral",
                            identifier=ident,
                            description=desc,
                            origin="указано в свойствах узла"
                        ))
                        break

        # Пользовательский интерфейс есть везде, где есть операционная
        # система: через него человек и работает с узлом
        self.components[level].append(OSIComponent(
            name="Пользовательский интерфейс", level=level,
            component_type="software", identifier="h5",
            description="Графический пульт управления",
            origin="есть у любого узла с операционной системой"
        ))

    # ----- Связи между компонентами -----

    def links(self) -> List[Tuple[str, str, str]]:
        """Связи между компонентами узла — стрелки на схеме ЭМВОС.

        На эталонной схеме показано не просто, какие компоненты есть, но и
        как они соединены: порт RJ-45 передаёт кадры в IEEE 802.3, тот — в
        канальный уровень, дальше в сетевой и вверх по стеку. Так видно
        путь данных через узел, а значит и путь угрозы.

        Связи выводятся из состава узла, а не задаются списком: если у узла
        нет Wi-Fi, не будет и стрелки к IEEE 802.11.

        Returns:
            Список троек: идентификатор источника, идентификатор цели,
            подпись — что именно передаётся
        """
        result: List[Tuple[str, str, str]] = []

        def ids(level: OSILevel, *keywords: str) -> List[str]:
            """Идентификаторы компонентов уровня, чьё имя содержит слово."""
            found = []
            for component in self.components[level]:
                name = component.name.lower()
                if not keywords or any(word in name for word in keywords):
                    if component.identifier:
                        found.append(component.identifier)
            return found

        def first(level: OSILevel, *keywords: str) -> Optional[str]:
            found = ids(level, *keywords)
            return found[0] if found else None

        def link(source: Optional[str], target: Optional[str], label: str):
            if source and target and source != target:
                result.append((source, target, label))

        # --- Порт → стандарт своей среды передачи ---
        # Витая пара идёт в IEEE 802.3, радиоканал — в 802.11, оптика — в
        # 802.3ah. Смешивать нельзя: это разные физические среды
        media = {
            "ethernet": first(OSILevel.PHYSICAL, "802.3") ,
            "wifi": first(OSILevel.PHYSICAL, "802.11"),
            "pon": first(OSILevel.PHYSICAL, "802.3ah"),
            "bluetooth": first(OSILevel.PHYSICAL, "802.15"),
            "wimax": first(OSILevel.PHYSICAL, "802.16"),
        }
        # Идентификаторы портов присваиваются после разложения и выглядят
        # как «f1.1.1/а14.1», поэтому берём их у самих компонентов, а не
        # собираем из имени порта
        port_ids = {}
        for component in self.components[OSILevel.PHYSICAL]:
            if component.component_type != "interface":
                continue
            for port in self.node.ports:
                name = port.get("name", "")
                if name and f" {name} " in f" {component.name} ":
                    port_ids[name] = component.identifier
                    break

        for port in self.node.ports:
            kind = port.get("port_type", "")
            port_id = port_ids.get(port.get("name", ""))
            link(port_id, media.get(kind), "передача битов")

        # --- Физический → канальный: кадры ---
        frame = first(OSILevel.DATA_LINK, "ieee 802")
        for standard in ids(OSILevel.PHYSICAL, "802."):
            link(standard, frame, "передача кадров")
        ppp = first(OSILevel.DATA_LINK, "ppp")
        link(first(OSILevel.PHYSICAL, "802.3ah"), ppp, "передача кадров")

        # --- Канальный: адресация ---
        mac = first(OSILevel.DATA_LINK, "mac")
        arp = first(OSILevel.DATA_LINK, "arp")
        link(frame, mac, "адресация в сегменте")
        link(mac, arp, "разрешение адресов")

        # --- Канальный → сетевой: пакеты ---
        ipv4 = first(OSILevel.NETWORK, "ipv4")
        ip_addr = first(OSILevel.NETWORK, "ip-адрес")
        link(frame, ipv4, "передача пакетов")
        link(ppp, ipv4, "передача пакетов")
        link(ipv4, ip_addr, "адресация узла")
        link(arp, first(OSILevel.NETWORK, "arp-таблица"), "соответствие IP и MAC")
        for name in ("icmp", "ipv6", "ipsec"):
            link(ipv4, first(OSILevel.NETWORK, name), "обработка пакетов")

        # --- Сетевой → транспортный: сегменты ---
        for name in ("tcp", "udp", "sctp"):
            link(ipv4, first(OSILevel.TRANSPORT, name), "передача сегментов")

        # --- Транспортный → сеансовый → представления → прикладной ---
        tcp = first(OSILevel.TRANSPORT, "tcp")
        udp = first(OSILevel.TRANSPORT, "udp")
        for session_id in ids(OSILevel.SESSION):
            link(tcp, session_id, "установление сессии")
        for presentation_id in ids(OSILevel.PRESENTATION):
            link(first(OSILevel.SESSION), presentation_id, "кодирование данных")
        crypto = first(OSILevel.PRESENTATION, "ssl")
        for application_id in ids(OSILevel.APPLICATION):
            link(crypto or first(OSILevel.PRESENTATION), application_id,
                 "прикладные данные")

        # --- Сетевой уровень ↔ драйвер сетевой карты ---
        net_driver = first(OSILevel.KERNEL, "сетевой карты")
        link(ipv4, net_driver, "обработка пакетов драйвером")

        # --- Драйверы → разграничение доступа → файлы и процессы ---
        access = first(OSILevel.KERNEL, "разграничения доступа")
        for driver_id in ids(OSILevel.KERNEL, "драйвер"):
            link(driver_id, access, "запрос прав доступа")
        link(access, first(OSILevel.KERNEL, "файлами"), "доступ к файлам")
        link(access, first(OSILevel.KERNEL, "процессами"), "доступ к процессам")
        for fs_id in ids(OSILevel.KERNEL, "ntfs", "fat32", "ext4", "xfs",
                         "btrfs"):
            link(first(OSILevel.KERNEL, "файлами"), fs_id, "хранение данных")

        # --- Железо → драйверы и порты ---
        link(first(OSILevel.HARDWARE, "сетевая карта"),
             net_driver, "обмен с устройством")
        link(first(OSILevel.HARDWARE, "видеоконтроллер", "видеокарта"),
             first(OSILevel.KERNEL, "видеоконтроллера"), "обмен с устройством")
        link(first(OSILevel.HARDWARE, "накопител", "hdd", "ssd"),
             first(OSILevel.KERNEL, "накопителя"), "обмен с устройством")
        link(first(OSILevel.HARDWARE, "аудио"),
             first(OSILevel.KERNEL, "аудиоконтроллера"), "обмен с устройством")

        # Разъём держит порт: физическое подключение
        sockets = ids(OSILevel.HARDWARE, "разъём", "модуль wi-fi")
        ordered = [port_ids.get(p.get("name", "")) for p in self.node.ports]
        for socket_id, port_id in zip(sockets, ordered):
            link(socket_id, port_id, "физическое подключение")

        # --- Периферия → пользовательский интерфейс → прикладной уровень ---
        interface = first(OSILevel.USER, "интерфейс")
        for device_id in ids(OSILevel.USER):
            if device_id != interface:
                link(device_id, interface, "ввод и вывод")
        applications = ids(OSILevel.APPLICATION)
        if applications:
            link(interface, applications[0], "работа пользователя")

        # Уникальные связи, порядок сохраняем
        seen = set()
        unique = []
        for item in result:
            if item[:2] in seen:
                continue
            seen.add(item[:2])
            unique.append(item)
        return unique

    # ----- Поиск уязвимостей (вызывается отдельно, не из конструктора) -----

    def find_vulnerabilities(self):
        """Ищет CVE для всех компонентов.

        Сначала проверяет кеш паспорта безопасности узла
        (node.properties["security_passport_cache"]).
        Если кеша нет — делает SQL-запросы через cve_db.
        """
        # --- Кеш паспорта: component_name → [cve_list] ---
        passport_cache = (
            self.node.properties
            .get("security_passport_cache", {})
            .get("components", {})
        )

        # Префиксы для перебора вариантов имени в кеше
        _RU_PREFIXES = (
            "Процессор: ", "Видеоконтроллер: ", "Материнская плата: ",
            "HDD/SSD: ", "Память: ", "ОС: ", "Приложение: ",
            "Мышь: ", "Клавиатура: ", "Принтер: ", "Монитор: ",
        )

        def _lookup_cache(name):
            """Ищет CVE в кеше паспорта по имени компонента."""
            # Полное имя
            if name in passport_cache:
                return passport_cache[name]
            # Имя без русского префикса (кеш хранит часть после «:»)
            for pfx in _RU_PREFIXES:
                if name.startswith(pfx):
                    short = name[len(pfx):]
                    if short in passport_cache:
                        return passport_cache[short]
                    break
            return None

        # --- Если кеш есть, используем его ---
        if passport_cache:
            for level, comps in self.components.items():
                for comp in comps:
                    cached = _lookup_cache(comp.name)
                    if cached:
                        comp.cve_list = cached
                        comp.has_vulnerability = bool(cached)
            return

        # --- Кеша нет: делаем SQL-запросы ---
        try:
            from database.cve_db import CVEDatabase
            db = CVEDatabase()
        except Exception:
            return

        from utils.cpe_utils import extract_cpe_components

        for level, comps in self.components.items():
            for comp in comps:
                if comp.component_type in ("hardware", "software", "peripheral"):
                    cpe = extract_cpe_components(comp.name)
                    vendor = cpe.get("vendor", "")
                    product = cpe.get("product", "")
                    version = cpe.get("version", "")
                    cves = None
                    if vendor:
                        cves = db.get_cves_for_component(vendor, product, version)
                        if not cves and version:
                            cves = db.get_cves_for_component(vendor, product)
                        if not cves and product:
                            cves = db.get_cves_for_component(vendor)
                    if cves:
                        comp.cve_list = cves
                        comp.has_vulnerability = True
                        comp.cve_vendor = vendor
                        comp.cve_product = product
                elif comp.component_type == "protocol":
                    proto_name = comp.name.lower().replace("-", "_").replace("/", "_")
                    if proto_name and len(proto_name) > 2:
                        cves = db.get_cves_by_cpe_mask(proto_name)
                        if cves:
                            comp.cve_list = cves
                            comp.has_vulnerability = True

    # ----- Вспомогательные -----

    def _detect_os(self) -> str:
        """Определяет ОС узла из properties['software']."""
        for sw in self.node.properties.get("software", []):
            if isinstance(sw, str) and sw.startswith("ОС:"):
                return sw.lower()
        return ""

    def get_components_by_level(self, level: OSILevel) -> List[OSIComponent]:
        """Возвращает компоненты для указанного уровня."""
        return self.components.get(level, [])

    def get_all_components(self) -> List[OSIComponent]:
        """Возвращает все компоненты всех уровней."""
        result = []
        for level in OSILevel:
            result.extend(self.components.get(level, []))
        return result

    def get_nonempty_levels(self) -> List[OSILevel]:
        """Возвращает только непустые уровни."""
        return [level for level in OSILevel if self.components.get(level)]

    def to_dict(self) -> Dict:
        """Сериализация в словарь."""
        return {
            "node_id": self.node.id,
            "node_name": self.node.name,
            "node_type": self.node.type,
            "levels": {
                level.name: [
                    {
                        "name": c.name,
                        "type": c.component_type,
                        "identifier": c.identifier,
                        "description": c.description,
                        "has_vulnerability": c.has_vulnerability,
                        "cve_count": len(c.cve_list),
                    }
                    for c in comps
                ]
                for level, comps in self.components.items()
                if comps
            },
        }


# ===================================================================
# Маршрут распространения уязвимости
# ===================================================================

@dataclass
class VulnerabilityPath:
    """Маршрут распространения уязвимости (χ) между узлами.

    Описывает путь, по которому злоумышленник может проникнуть
    от точки входа одного узла через компоненты к точке выхода
    другого узла.
    """
    path_id: str                            # χ1.1, χ2.3 и т.д.
    source_node_id: str                     # ID узла-источника
    target_node_id: str                     # ID узла-назначения
    entry_port: str                         # Имя порта входа (ω1)
    exit_port: str                          # Имя порта выхода (ω2)
    components: List[OSIComponent] = field(default_factory=list)
    description: str = ""


# ===================================================================
# Разложение всей топологии
# ===================================================================

class TopologyDecomposition:
    """Разложение всей топологии (всех узлов) на компоненты."""

    def __init__(self, board: 'Board'):
        self.board = board
        self.decompositions: Dict[str, NodeDecomposition] = {}
        self.vulnerability_paths: List[VulnerabilityPath] = []

        self._decompose_all()

    def _decompose_all(self):
        """Раскладывает каждый узел и строит маршруты уязвимостей."""
        for node in self.board.nodes:
            self.decompositions[node.id] = NodeDecomposition(node)

        self._build_vulnerability_paths()

    def _build_vulnerability_paths(self):
        """Строит маршруты χ на основе физических связей между узлами."""
        path_counter = 1

        for link in self.board.links:
            if link.a is None or link.b is None:
                continue

            # Определяем порты
            port_a_id = link.ports_connected.get("a", "")
            port_b_id = link.ports_connected.get("b", "")

            port_a_name = ""
            for p in link.a.ports:
                if p.get("port_id") == port_a_id:
                    port_a_name = p.get("name", port_a_id)
                    break

            port_b_name = ""
            for p in link.b.ports:
                if p.get("port_id") == port_b_id:
                    port_b_name = p.get("name", port_b_id)
                    break

            # Маршрут A → B
            self.vulnerability_paths.append(VulnerabilityPath(
                path_id=f"χ{path_counter}.1",
                source_node_id=link.a.id,
                target_node_id=link.b.id,
                entry_port=port_a_name,
                exit_port=port_b_name,
                description=f"{link.a.name} → {link.b.name}"
            ))

            # Маршрут B → A
            self.vulnerability_paths.append(VulnerabilityPath(
                path_id=f"χ{path_counter}.2",
                source_node_id=link.b.id,
                target_node_id=link.a.id,
                entry_port=port_b_name,
                exit_port=port_a_name,
                description=f"{link.b.name} → {link.a.name}"
            ))

            path_counter += 1

    def get_node_decomposition(self, node_id: str) -> Optional[NodeDecomposition]:
        return self.decompositions.get(node_id)

    def get_ordered_nodes(self) -> List['Node']:
        """Возвращает узлы в порядке: от ближайшего к Интернету до самого дальнего.

        Если узла Интернет нет — просто маршрутизаторы первыми,
        потом серверы, потом АРМ/ноутбуки.
        """
        # Приоритет типов (чем меньше — тем ближе к «внешнему миру»)
        type_priority = {
            "Internet": 0,
            "Router": 1,
            "Switch": 2,
            "Server": 3,
            "VirtualizationServer": 4,
            "ARM": 5,
            "Laptop": 6,
        }

        nodes = [n for n in self.board.nodes if n.type != "Internet"]
        nodes.sort(key=lambda n: type_priority.get(n.type, 99))
        return nodes
