"""
Модуль разложения узла по 7 уровням ЭМВОС (OSI) + уровни модели ФСТЭК РФ.

Содержит:
- OSILevel: перечисление всех уровней
- OSIComponent: один компонент на схеме (протокол, оборудование, подсистема)
- NodeDecomposition: автоматическое разложение узла на компоненты по уровням
  и связи между ними — единый источник и для стрелок схемы ЭМВОС, и для
  рёбер графа топологии (models/topology_graph.py)
- VulnerabilityPath: маршрут распространения уязвимости (χ) между узлами

Используется для построения схемы разложения топологии на компоненты
с визуализацией маршрутов уязвимостей.
"""

import re
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Dict, Optional, Set, Tuple, TYPE_CHECKING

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
# Аппаратный уровень здесь записан латинской «a»: так назван профиль
# фильтрации, а в идентификаторах компонентов стоит кириллическая «а».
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

# Код уровня по роли компонента в ядре — точнее, чем по названию
_KERNEL_CATEGORY_CODES = {
    "os": "q",           # уязвимости самой ОС — в её службах, см. ниже
    "driver": "i",
    "access": "w",
    "files": "p",
    "fs": "p",
    "processes": "v",
}

# Названия файловых систем попадают на уровень KERNEL как software
_FILESYSTEM_NAMES = {"ntfs", "fat32", "fat", "ext4", "ext3", "xfs", "btrfs",
                     "zfs", "f2fs", "vmfs"}


# ===================================================================
# Префиксы пунктов состава узла
# ===================================================================
#
# Окно свойств узла сохраняет состав строками «Префикс: значение», где
# префикс берётся из вкладки config/node_config.py: «ОС сервера: Ubuntu»,
# «Cisco IOS: 15.9», «СУБД: PostgreSQL 15». Пресеты пишут то же самое
# с короткими префиксами «ОС:», «Процессор:». Раньше разложение узнавало
# только «ОС:» и «Приложение:», и ОС сервера, маршрутизатора, коммутатора,
# СУБД, веб-сервер и СЗИ молча выпадали из схемы.
#
# Какой пункт является операционной системой, видно по фильтру вкладки:
# у вкладок ОС в cpe_filter стоит part = "o" (operating system по CPE).

# Периферию окно пишет префиксами, которых нет в конфигурации вкладок
_PERIPHERAL_PREFIXES = {"Мышь": "mouse", "Клавиатура": "keyboard",
                        "Принтер": "printer", "Монитор": "monitor"}

_REGISTRY: Optional[Dict[str, Set[str]]] = None


def _prefix_registry() -> Dict[str, Set[str]]:
    """Префиксы пунктов состава по видам — из config/node_config.py.

    Returns:
        Словарь: hardware, os, software, hypervisor, guest, peripheral —
        множества префиксов без двоеточия
    """
    global _REGISTRY
    if _REGISTRY is not None:
        return _REGISTRY

    registry: Dict[str, Set[str]] = {
        "hardware": set(), "os": set(), "software": set(),
        "hypervisor": set(), "guest": set(),
        "peripheral": set(_PERIPHERAL_PREFIXES),
    }
    try:
        from config import node_config
    except Exception:          # noqa: BLE001 — без конфигурации хватит пресетов
        node_config = None

    def by_part(tab: dict) -> str:
        part = (tab.get("cpe_filter") or {}).get("part", "")
        if part == "h":
            return "hardware"
        if part == "o":
            return "os"
        return "software"

    if node_config is not None:
        # Общие вкладки модуля (_CHIPSET_TAB, _BROWSER_TAB …) — по фильтру CPE
        for value in vars(node_config).values():
            if isinstance(value, dict) and value.get("prefix"):
                registry[by_part(value)].add(value["prefix"])

        groups = {
            "hardware_tabs": "hardware",
            "software_tabs": None,          # ОС или прикладное — по фильтру
            "host_os_tabs": None,
            "hypervisor_tabs": "hypervisor",
            "containerizer_tabs": "software",
            "guest_os_tabs": "guest",
            "peripheral_tabs": "peripheral",
        }
        for config in getattr(node_config, "NODE_CONFIG", {}).values():
            for group, kind in groups.items():
                for tab in config.get(group, []) or []:
                    prefix = tab.get("prefix")
                    if not prefix:
                        continue
                    target = kind or by_part(tab)
                    registry[target].add(prefix)

    # Префиксы пресетов (config/presets.py) — на случай, если их нет в окне
    registry["os"].add("ОС")
    registry["software"].update({"Приложение", "Браузер", "СУБД", "СЗИ",
                                 "Веб-сервер"})
    registry["hardware"].update({"Процессор", "Видеоконтроллер",
                                 "Материнская плата", "HDD/SSD", "Память",
                                 "ОЗУ", "Сетевой адаптер", "Сетевая карта",
                                 "Платформа", "Серверная платформа", "Чипсет"})
    # Гостевая ОС — система виртуальной машины, а не ядро самого узла
    registry["os"].difference_update(registry["guest"])
    registry["software"].difference_update(registry["os"] | registry["guest"])
    _REGISTRY = registry
    return registry


def item_prefix(item: str) -> str:
    """Префикс пункта состава: «ОС сервера» у «ОС сервера: Ubuntu 22.04»."""
    text = str(item or "")
    head = text.split("||", 1)[0]
    if ":" not in head:
        return ""
    return head.split(":", 1)[0].strip()


def classify_item(item: str) -> str:
    """Вид пункта программного состава узла.

    Returns:
        'os' | 'hypervisor' | 'guest' | 'peripheral' | 'software'
        (неизвестный префикс считается прикладным ПО — так пункт хотя бы
        не теряется со схемы)
    """
    prefix = item_prefix(item)
    registry = _prefix_registry()
    for kind in ("peripheral", "os", "hypervisor", "guest"):
        if prefix in registry[kind]:
            return kind
    return "software"


def is_os_item(item: str) -> bool:
    """Является ли пункт операционной системой узла."""
    return classify_item(item) == "os"


# Семейства ОС: от семейства зависят файловые системы и встроенные клиенты
_OS_FAMILY_PATTERNS = (
    ("windows", r"windows|hyper-v"),
    ("cisco", r"cisco|\bios\b|ios[- ]x[er]|nx-os"),
    ("junos", r"junos"),
    ("vrp", r"\bvrp\b|huawei"),
    ("esxi", r"esxi|vmware|vsphere"),
    ("linux", r"linux|линукс|ubuntu|debian|astra|астра|\balt\b|альт|ред ос|"
              r"red ?hat|rhel|centos|suse|fedora|openwrt|routeros|keenetic|"
              r"proxmox|\bkvm\b|qemu|rosa|роса|calculate"),
)


def os_family(text: str) -> str:
    """Семейство операционной системы по её названию ('' — не определено)."""
    low = str(text or "").lower()
    for family, pattern in _OS_FAMILY_PATTERNS:
        if re.search(pattern, low):
            return family
    return ""


# Файловые системы, которые поддерживает ОС. Для сетевых ОС (Cisco IOS,
# JunOS, Huawei VRP) своих распространённых ФС нет — не добавляем ничего,
# а не «NTFS и EXT4 по умолчанию», как было раньше.
_FILESYSTEMS_BY_FAMILY = {
    "windows": (["NTFS", "FAT32"], "поддерживаются Windows"),
    "linux": (["EXT4", "XFS", "Btrfs"], "поддерживаются Linux"),
    "esxi": (["VMFS"], "файловая система VMware ESXi"),
}


def level_code_for(component: "OSIComponent") -> str:
    """Возвращает буквенный код уровня модели УБИ для компонента.

    Нужен, чтобы подобрать профиль фильтрации CVE: уязвимость относится
    к тому уровню, на котором лежит её обработчик. Для большинства уровней
    код определяется однозначно, а ядро ОС делится на четыре подсистемы,
    которые различаются по роли компонента (category) или по названию.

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

    # Сама операционная система показана в ядре — так на эталонной схеме, —
    # но уязвимости у неё прикладные: у Windows это выполнение кода в её
    # службах и приложениях, а не в драйверах. Профиль подбираем прикладной,
    # иначе фильтр отсеял бы почти всю выборку по CPE.
    category = getattr(component, "category", "") or ""
    if category in _KERNEL_CATEGORY_CODES:
        return _KERNEL_CATEGORY_CODES[category]

    name = component.name.lower()
    if name.startswith("ос:") or is_os_item(component.name):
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
    identifier: str = ""                # Идентификатор для схемы (f1.1, z1, l1, а1.m, h1)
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

    # Записи БДУ ФСТЭК по найденным CVE: «CVE-… → запись БДУ». Нужны окну
    # схемы, чтобы считать критичность V с показателем E из БДУ
    bdu_records: Dict[str, Dict] = field(default_factory=dict)

    # --- Роль компонента в модели связей узла ---
    # category — что это за компонент: port, socket, standard, frame, ppp,
    #   mac, arp, ip, tunnel, ipaddr, icmp, arptable, transport, session,
    #   presentation, app, software, os, driver, access, files, processes,
    #   fs, hardware, peripheral, ui
    category: str = ""
    # kind — уточнение: вид железа (cpu, board, nic, storage …), устройство
    #   драйвера, вид периферии (keyboard, mouse, printer, monitor)
    kind: str = ""
    medium: str = ""        # среда порта/разъёма/стандарта: ethernet, wifi, pon, usb …
    port_id: str = ""       # порт узла, к которому относится интерфейс или разъём
    carrier: bool = False   # передаёт ли данные на следующий уровень стека
    family: str = ""        # семейство протоколов (http) — связи по смыслу


# ===================================================================
# Справочники разложения
# ===================================================================

# Порты узла: подпись, описание, номер группы в f1.G.N, разъём и стандарт среды
_PORT_KINDS = {
    "ethernet": ("Порт {} (RJ-45)", "Интерфейс Ethernet", 1,
                 ("Разъём RJ-45", "socket_ethernet", "Ethernet разъём"),
                 ("IEEE 802.3", "Стандарт Ethernet")),
    "pon": ("Порт {} (PON)", "Оптический интерфейс", 2,
            ("Оптический разъём SC/PC", "socket_pon", "PON оптический разъём"),
            ("IEEE 802.3ah", "Стандарт PON (Ethernet in the First Mile)")),
    "wifi": ("Порт {} (Wi-Fi)", "Беспроводной интерфейс", 3,
             ("Модуль Wi-Fi", "socket_wifi", "Беспроводной модуль IEEE 802.11"),
             ("IEEE 802.11", "Стандарт Wi-Fi")),
    "usb": ("Порт {} (USB)", "USB интерфейс", 4,
            ("Разъём USB", "socket_usb", "Разъём USB"),
            None),
    "bluetooth": ("Порт {} (Bluetooth)", "Беспроводной интерфейс", 5,
                  ("Модуль Bluetooth", "socket_bluetooth",
                   "Беспроводной модуль IEEE 802.15"),
                  ("IEEE 802.15", "Стандарт Bluetooth")),
    "wimax": ("Порт {} (WiMAX)", "Беспроводной интерфейс", 6,
              ("Модуль WiMAX", "socket_wimax", "Беспроводной модуль IEEE 802.16"),
              ("IEEE 802.16", "Стандарт WiMAX")),
}

# Порядок стандартов среды на физическом уровне (f2.1, f2.2 …)
_STANDARD_ORDER = ("ethernet", "wifi", "bluetooth", "wimax", "pon")

# Сетевые среды: порты, у которых есть сетевой стек и сетевой контроллер
_NETWORK_MEDIA = {"ethernet", "wifi", "pon", "bluetooth", "wimax"}
_LAN_MEDIA = {"ethernet", "wifi", "bluetooth", "wimax"}

# Номер аппаратного компонента в паспорте (аN): по эталону «Общая схема»
# и графу узла Grafy_1_ARM. Разъёмы (14–19) нумеруются по портам,
# остальные — «.m» для единственного экземпляра и «.1, .2 …» для нескольких.
HARDWARE_NUMBERS = {
    "cpu": 1,               # Процессор
    "board": 2,             # Материнская плата / аппаратная платформа / чипсет
    "pcie": 3,              # PCI Express контроллеры
    "gpu": 4,               # Видеоконтроллер
    "audio": 5,             # Аудиоконтроллер
    "bios": 6,              # BIOS/UEFI
    "ram": 7,               # Оперативная память
    "storage": 8,           # Система хранения данных (HDD/SSD)
    "sata": 9,              # SATA контроллеры
    "rtc": 10,              # Часы реального времени
    "usb_ctrl": 11,         # USB контроллеры
    "nic": 12,              # Сетевая карта (сетевой контроллер)
    "psu": 13,              # Блок питания
    "socket_ethernet": 14,  # Разъём RJ-45
    "socket_pon": 15,       # Оптический разъём
    "socket_wifi": 16,      # Модуль Wi-Fi
    "socket_bluetooth": 17,  # Модуль Bluetooth
    "socket_wimax": 18,     # Модуль WiMAX
    "socket_usb": 19,       # Разъём USB
    "other": 20,            # Прочее оборудование из свойств узла
}
_FIRST_SOCKET_NUMBER = 14

# Как распознать вид железа по префиксу пункта «Префикс: модель»
_HARDWARE_PREFIX_KINDS = {
    "процессор": "cpu",
    "материнская плата": "board",
    "платформа": "board",
    "серверная платформа": "board",
    "аппаратная платформа": "board",
    "чипсет": "board",
    "видеоконтроллер": "gpu",
    "видеокарта": "gpu",
    "аудиоконтроллер": "audio",
    "звуковая карта": "audio",
    "озу": "ram",
    "память": "ram",
    "оперативная память": "ram",
    "ram": "ram",
    "hdd/ssd": "storage",
    "hdd": "storage",
    "ssd": "storage",
    "накопитель": "storage",
    "сетевой адаптер": "nic",
    "сетевая карта": "nic",
}

# Запасной вариант — по слову в строке, если префикс незнакомый
_HARDWARE_WORD_KINDS = (
    ("процессор", "cpu"),
    ("материнск", "board"),
    ("видеоконтроллер", "gpu"),
    ("видеокарт", "gpu"),
    ("аудио", "audio"),
    ("звуков", "audio"),
    ("hdd", "storage"),
    ("ssd", "storage"),
    ("накопител", "storage"),
    ("оперативн", "ram"),
    ("сетевой адаптер", "nic"),
    ("сетевая карта", "nic"),
    ("network adapter", "nic"),
    ("ethernet controller", "nic"),
)

# VPN: какие протоколы появляются на узле при включённом VPN — по протоколу.
# Раньше любому VPN, даже WireGuard, добавлялись IPSec, L2TP и MS-CHAPv2.
# Порядок важен: «L2TP/IPSec» и «IKEv2/IPSec» проверяются раньше «IPSec».
_VPN_PROTOCOLS = (
    ("l2tp", [("L2TP", OSILevel.SESSION, "Layer 2 Tunneling Protocol"),
              ("IPSec", OSILevel.NETWORK, "IP Security"),
              ("MS-CHAPv2", OSILevel.SESSION,
               "Аутентификация по схеме вызов-ответ")]),
    ("ikev2", [("IPSec", OSILevel.NETWORK, "IP Security"),
               ("IKEv2", OSILevel.SESSION, "Обмен ключами Internet Key Exchange v2")]),
    ("pptp", [("PPTP", OSILevel.SESSION, "Point-to-Point Tunneling Protocol"),
              ("GRE", OSILevel.NETWORK, "Generic Routing Encapsulation"),
              ("MS-CHAPv2", OSILevel.SESSION,
               "Аутентификация по схеме вызов-ответ")]),
    ("sstp", [("SSTP", OSILevel.SESSION,
               "Secure Socket Tunneling Protocol (туннель поверх TLS)"),
              ("MS-CHAPv2", OSILevel.SESSION,
               "Аутентификация по схеме вызов-ответ")]),
    ("ipsec", [("IPSec", OSILevel.NETWORK, "IP Security")]),
    ("wireguard", [("WireGuard", OSILevel.NETWORK,
                    "Туннель WireGuard поверх UDP")]),
    ("openvpn", [("OpenVPN", OSILevel.SESSION, "Туннель OpenVPN поверх TLS")]),
    ("softether", [("SoftEther VPN", OSILevel.SESSION,
                    "Туннель SoftEther поверх HTTPS")]),
    ("gre", [("GRE", OSILevel.NETWORK, "Generic Routing Encapsulation")]),
)

# Несущие компоненты: передают данные на следующий уровень стека.
# Различие взято с эталонного графа Grafy_1_ARM.jpg: IEEE 802 (z1), IPv4 (l2),
# HTTPус (d5), ASCII и EBCDIC (r1, r2), HTTPкд (r8) помечены «ЦО, ТрО»,
# а MAC-адрес, IP-адрес, ICMP, ARP-таблица, L2TP, SSL/TLS — только «ЦО»:
# по ним можно ударить, но пройти сквозь них дальше по стеку нельзя
_CARRIER_PROTOCOLS = {
    "ieee 802", "ppp",
    "ipv4", "ipv6", "ipsec", "wireguard", "gre",
    "tcp", "udp", "sctp",
    "httpус",
    "ascii", "ebcdic", "httpкд",
}


def _clean_name(name: str) -> str:
    """Имя без служебной CPE-приписки «||vendor|product|version»."""
    return str(name or "").split("||", 1)[0].strip()


def _port_key(port: dict, index: int) -> str:
    """Ключ порта: его port_id, а у порта без id (старые схемы) — номер."""
    return str(port.get("port_id", "") or "") or f"#{index}"


def link_port_ids(link) -> Tuple[str, str]:
    """Порты, которые соединяет связь: (порт на link.a, порт на link.b).

    У проводной связи порты лежат в ports_connected, а у Wi-Fi-связи
    ports_connected пуст: порты хранятся в wifi_ap_port_id и
    wifi_client_port_id (см. models/link.py). Раньше Wi-Fi-связь из-за
    этого цеплялась к первому порту узла — к ETH1 вместо WiFi1.
    """
    if getattr(link, "is_wifi", False):
        ap_port = getattr(link, "wifi_ap_port_id", "") or ""
        client_port = getattr(link, "wifi_client_port_id", "") or ""
        a = getattr(link, "a", None)
        if a is not None and a.id == getattr(link, "wifi_ap_node_id", None):
            return ap_port, client_port
        return client_port, ap_port
    connected = getattr(link, "ports_connected", None) or {}
    return connected.get("a", "") or "", connected.get("b", "") or ""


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

    Кроме состава строит связи между компонентами (links()) — это единый
    источник и для стрелок схемы ЭМВОС, и для рёбер графа топологии.
    """

    def __init__(self, node: 'Node'):
        self.node = node
        self.components: Dict[OSILevel, List[OSIComponent]] = {
            level: [] for level in OSILevel
        }
        # Связи: (источник, цель, подпись, в обе стороны)
        self._links: List[Tuple[OSIComponent, OSIComponent, str, bool]] = []
        # Поиск уязвимостей выполнялся (find_vulnerabilities)
        self.vulnerabilities_searched = False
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
        self._build_links()

    # ----- Состав узла: вспомогательное -----

    def _software_items(self) -> List[str]:
        return [str(s) for s in self.node.properties.get("software", []) or []
                if s and isinstance(s, str)]

    def _hardware_items(self) -> List[str]:
        return [str(h) for h in self.node.properties.get("hardware", []) or []
                if h and isinstance(h, str)]

    def _os_items(self) -> List[str]:
        """Пункты состава, которые являются ОС узла (с любым префиксом)."""
        return [item for item in self._software_items() if is_os_item(item)]

    def _hypervisor_items(self) -> List[str]:
        return [item for item in self._software_items()
                if classify_item(item) == "hypervisor"]

    def _has_kernel(self) -> bool:
        """Есть ли у узла ядро ОС.

        Ядро есть, если указана ОС (с любым префиксом окна: «ОС:»,
        «ОС сервера:», «Cisco IOS:» …) или гипервизор первого типа —
        у VMware ESXi, Proxmox, Citrix Hypervisor своё ядро.
        """
        if self.node.type == "Internet":
            return False
        return bool(self._os_items() or self._hypervisor_items())

    def _port_kinds(self) -> Set[str]:
        return {p.get("port_type", "") for p in self.node.ports}

    def _vpn_enabled(self) -> bool:
        return bool(getattr(self.node, "vpn_client_enabled", False)
                    or getattr(self.node, "vpn_server_enabled", False))

    def _vpn_components(self) -> List[Tuple[str, OSILevel, str, str]]:
        """Протоколы VPN узла — по протоколу клиента и сервера.

        Returns:
            Список (имя, уровень, описание, почему на схеме)
        """
        node = self.node
        protocols = []
        if getattr(node, "vpn_client_enabled", False):
            protocols.append(str(getattr(node, "vpn_client_protocol", "") or ""))
        if getattr(node, "vpn_server_enabled", False):
            protocols.append(str(getattr(node, "vpn_server_protocol", "") or ""))

        result = []
        seen = set()
        for protocol in protocols:
            low = protocol.lower()
            matched = next((items for marker, items in _VPN_PROTOCOLS
                            if marker in low), None)
            if matched is None:
                # Протокол не из списка — показываем сам туннель
                title = protocol or "VPN"
                matched = [(f"VPN-туннель ({title})", OSILevel.SESSION,
                            f"VPN-туннель: {title}")]
            for name, level, desc in matched:
                if name in seen:
                    continue
                seen.add(name)
                result.append((name, level, desc,
                               f"на узле включён VPN ({protocol or 'протокол не указан'})"))
        return result

    def _add(self, level: OSILevel, name: str, component_type: str, *,
             description: str = "", origin: str = "", category: str = "",
             kind: str = "", medium: str = "", port_id: str = "",
             carrier: Optional[bool] = None, family: str = "") -> OSIComponent:
        """Добавляет компонент на уровень и возвращает его."""
        if carrier is None:
            carrier = _clean_name(name).lower() in _CARRIER_PROTOCOLS
        component = OSIComponent(
            name=name, level=level, component_type=component_type,
            description=description, origin=origin, category=category,
            kind=kind, medium=medium, port_id=port_id, carrier=carrier,
            family=family)
        self.components[level].append(component)
        return component

    # ----- Нумерация -----

    def _renumber_identifiers(self):
        """Иерархическая нумерация компонентов по образцу паспорта ФСТЭК.

        Физический уровень:
          f1.ГРУППА.ЭКЗЕМПЛЯР/аРАЗЪЁМ.ЭКЗЕМПЛЯР — интерфейсы по типу порта
            ethernet → f1.1.1/а14.1     pon → f1.2.1/а15.1
            wifi     → f1.3.1/а16.1     usb → f1.4.1/а19.1
            bluetooth → f1.5.1/а17.1    wimax → f1.6.1/а18.1
          f2.N — стандарты среды (IEEE 802.3, 802.11 …)

        Аппаратный уровень:
          аN.m  — основной компонент в единственном экземпляре
          аN.1, аN.2 … — несколько экземпляров одного вида (два накопителя,
                 два процессора); раньше оба получали «а8.m», и граф
                 топологии терял один из них
          аN.K  — разъёмы и модули (а14–а19), по одному на порт

        Ядро ОС — по подсистемам, как на эталоне:
          i1, i2 … — драйверы       w1 — модели разграничения доступа
          p1 — управление файлами, p1.1, p1.2 … — файловые системы
          v1 — управление процессами
          q0 — сама ОС: её уязвимости прикладные, см. level_code_for()

        Пользовательский уровень: h1, h2 … (раньше «u1», что расходилось
        с паспортом). Остальные уровни — последовательно: z1, l1, t1, d1,
        r1, q1.
        """
        # ── Физический уровень ──────────────────────────────────────
        per_medium: Dict[str, int] = defaultdict(int)
        standards = 0
        for comp in self.components[OSILevel.PHYSICAL]:
            if comp.category == "port":
                per_medium[comp.medium] += 1
                number = per_medium[comp.medium]
                spec = _PORT_KINDS.get(comp.medium)
                group = spec[2] if spec else 9
                socket = spec[3] if spec else None
                if socket:
                    base = HARDWARE_NUMBERS[socket[1]]
                    comp.identifier = f"f1.{group}.{number}/а{base}.{number}"
                else:
                    comp.identifier = f"f1.{group}.{number}"
            else:
                standards += 1
                comp.identifier = f"f2.{standards}"

        # ── Аппаратный уровень ──────────────────────────────────────
        hardware = self.components[OSILevel.HARDWARE]
        totals: Dict[str, int] = defaultdict(int)
        for comp in hardware:
            totals[comp.kind] += 1
        counters: Dict[str, int] = defaultdict(int)
        for comp in hardware:
            number = HARDWARE_NUMBERS.get(comp.kind, HARDWARE_NUMBERS["other"])
            counters[comp.kind] += 1
            if number >= _FIRST_SOCKET_NUMBER and comp.kind.startswith("socket"):
                comp.identifier = f"а{number}.{counters[comp.kind]}"
            elif totals[comp.kind] == 1:
                comp.identifier = f"а{number}.m"
            else:
                comp.identifier = f"а{number}.{counters[comp.kind]}"

        # ── Ядро ОС ─────────────────────────────────────────────────
        kernel = self.components[OSILevel.KERNEL]
        os_list = [c for c in kernel if c.category == "os"]
        for index, comp in enumerate(os_list, start=1):
            comp.identifier = "q0" if len(os_list) == 1 else f"q0.{index}"
        sequence = {"driver": ("i", 0), "access": ("w", 0),
                    "files": ("p", 0), "processes": ("v", 0)}
        counts: Dict[str, int] = defaultdict(int)
        for comp in kernel:
            if comp.category in sequence:
                prefix = sequence[comp.category][0]
                counts[prefix] += 1
                comp.identifier = f"{prefix}{counts[prefix]}"
        files_id = next((c.identifier for c in kernel if c.category == "files"),
                        "p1")
        fs_count = 0
        for comp in kernel:
            if comp.category == "fs":
                fs_count += 1
                comp.identifier = f"{files_id}.{fs_count}"
        # Компоненты ядра без известной роли — по коду уровня
        for comp in kernel:
            if not comp.identifier:
                code = level_code_for(comp)
                counts[code] += 1
                comp.identifier = f"{code}{counts[code]}"

        # ── Остальные уровни — последовательно ──────────────────────
        for level, prefix in [
            (OSILevel.DATA_LINK,    "z"),
            (OSILevel.NETWORK,      "l"),
            (OSILevel.TRANSPORT,    "t"),
            (OSILevel.SESSION,      "d"),
            (OSILevel.PRESENTATION, "r"),
            (OSILevel.APPLICATION,  "q"),
            (OSILevel.USER,         "h"),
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

        first_port = {}
        for index, port in enumerate(self.node.ports):
            kind = port.get("port_type", "")
            name = port.get("name", "")
            if kind not in _PORT_KINDS:
                continue
            title, desc = _PORT_KINDS[kind][0], _PORT_KINDS[kind][1]
            self._add(level, title.format(name), "interface",
                      description=desc, category="port", medium=kind,
                      port_id=_port_key(port, index), carrier=True,
                      origin=f"порт «{name}» типа {kind} в свойствах узла")
            first_port.setdefault(kind, name)

        # Стандарт среды передачи — по одному на тип порта
        for kind in _STANDARD_ORDER:
            standard = _PORT_KINDS[kind][4]
            if kind not in first_port or standard is None:
                continue
            name, desc = standard
            self._add(level, name, "protocol", description=desc,
                      category="standard", medium=kind, carrier=True,
                      origin=f"у узла есть порт «{first_port[kind]}» ({kind})")

    # ----- Канальный уровень -----

    def _decompose_data_link(self):
        """Канальный уровень: кадры и адресация в пределах сегмента сети.

        PPP ставится только там, где он действительно работает — на
        оптическом подключении PON и модемных линиях. На обычном порту
        витой пары его нет, а раньше он добавлялся всем подряд.
        """
        level = OSILevel.DATA_LINK
        kinds = self._port_kinds()
        lan = kinds & _LAN_MEDIA
        if not (lan or "pon" in kinds):
            return

        if lan:
            source = "Ethernet" if "ethernet" in kinds else (
                "Wi-Fi" if "wifi" in kinds else sorted(lan)[0])
            self._add(level, "IEEE 802", "protocol",
                      description="Стандарт канального уровня", category="frame",
                      origin=f"сеть {source} у узла")
        if "pon" in kinds:
            self._add(level, "PPP", "protocol",
                      description="Point-to-Point Protocol", category="ppp",
                      origin="оптическое подключение PON")
        if lan:
            self._add(level, "MAC-адрес", "protocol",
                      description="Физическая адресация", category="mac",
                      origin=f"сеть {source} у узла")
            self._add(level, "ARP", "protocol",
                      description="Address Resolution Protocol", category="arp",
                      carrier=False, origin=f"сеть {source} у узла")

    # ----- Сетевой уровень -----

    def _decompose_network(self):
        """Сетевой уровень: адресация и маршрутизация между сетями.

        Туннельные протоколы (IPSec, WireGuard, GRE) появляются только при
        включённом VPN и только те, что работают в выбранном протоколе VPN.
        IPv6 — только если у порта задан адрес IPv6.
        """
        level = OSILevel.NETWORK
        kinds = self._port_kinds()
        if not (kinds & _NETWORK_MEDIA):
            return

        addresses = [p.get("ip_address", "") for p in self.node.ports]
        has_ipv4 = any(a and ":" not in a for a in addresses)
        has_ipv6 = any(a and ":" in a for a in addresses)

        self._add(level, "IP-адрес", "protocol",
                  description="Логическая адресация", category="ipaddr",
                  origin="сетевой порт узла")
        if has_ipv4 or not has_ipv6:
            self._add(level, "IPv4", "protocol",
                      description="Internet Protocol v4", category="ip",
                      origin="IPv4-адрес на порту узла" if has_ipv4
                      else "сеть узла работает по IPv4")
        if has_ipv6:
            self._add(level, "IPv6", "protocol",
                      description="Internet Protocol v6", category="ip",
                      origin="IPv6-адрес на порту узла")
        for name, vpn_level, desc, origin in self._vpn_components():
            if vpn_level is level:
                self._add(level, name, "protocol", description=desc,
                          category="tunnel", carrier=True, origin=origin)
        self._add(level, "ICMP", "protocol",
                  description="Internet Control Message Protocol",
                  category="icmp", origin="неотъемлемая часть стека IP")
        if kinds & _LAN_MEDIA:
            self._add(level, "ARP-таблица", "protocol",
                      description="Таблица соответствия IP и MAC",
                      category="arptable",
                      origin="сеть Ethernet или Wi-Fi у узла")

    # ----- Транспортный уровень -----

    def _decompose_transport(self):
        """Транспортный уровень: доставка данных между приложениями.

        SCTP оставлен только маршрутизаторам и серверам: это протокол
        телекоммуникационных приложений, в обычной операционной системе
        рабочей станции его нет.
        """
        level = OSILevel.TRANSPORT
        if not (self._port_kinds() & _NETWORK_MEDIA):
            return

        protocols = [
            ("TCP", "Transmission Control Protocol",
             "базовый транспорт сетевого узла"),
            ("UDP", "User Datagram Protocol",
             "базовый транспорт сетевого узла"),
        ]
        if self.node.type in ("Router", "Server", "VirtualizationServer"):
            protocols.append(
                ("SCTP", "Stream Control Transmission Protocol",
                 f"узел типа {self.node.type}: телекоммуникационный транспорт"))

        for name, desc, origin in protocols:
            self._add(level, name, "protocol", description=desc,
                      category="transport", origin=origin)

    # ----- Сеансовый уровень -----

    def _decompose_session(self):
        """Сеансовый уровень: установление и поддержание сессий.

        Протоколы VPN — по выбранному протоколу: у WireGuard нет ни L2TP,
        ни MS-CHAPv2, а раньше они появлялись при любом VPN.
        """
        level = OSILevel.SESSION
        if not (self._port_kinds() & _NETWORK_MEDIA):
            return

        # Порядок — как на эталоне: L2TP, gRPC, MS-CHAPv2, RPC, HTTPус
        vpn = [(name, desc, origin)
               for name, vpn_level, desc, origin in self._vpn_components()
               if vpn_level is level]
        authentication = [item for item in vpn if item[0] == "MS-CHAPv2"]
        protocols = [item for item in vpn if item[0] != "MS-CHAPv2"]
        server_like = self.node.type in ("Server", "Router", "VirtualizationServer")
        if server_like:
            protocols.append(("gRPC", "Фреймворк gRPC",
                              f"узел типа {self.node.type}: службы управления"))
        protocols += authentication
        if server_like:
            protocols.append(("RPC", "Remote Procedure Call",
                              f"узел типа {self.node.type}: удалённый вызов процедур"))
        protocols.append(("HTTPУС", "Управление сессиями HTTP",
                          "веб-протоколы узла"))

        for name, desc, origin in protocols:
            self._add(level, name, "protocol", description=desc,
                      category="session", origin=origin,
                      family="http" if "http" in name.lower() else "")

    # ----- Уровень представления -----

    def _decompose_presentation(self):
        """Уровень представления: кодирование и шифрование данных.

        ICA — протокол Citrix, он появляется только если Citrix
        действительно установлен. Слово ищется целиком: раньше «ica»
        находилось внутри «Canonical», и ICA получал любой узел с Ubuntu.
        Форматы EBCDIC, XDR, LPP и NCP — только у серверов, как на эталонной
        схеме.
        """
        level = OSILevel.PRESENTATION
        if not (self._port_kinds() & _NETWORK_MEDIA):
            return

        # Гипервизор Citrix (XenServer) протоколом ICA не пользуется —
        # ICA есть у Citrix Workspace / Virtual Apps
        software = " ".join(_clean_name(s).lower() for s in self._software_items()
                            if classify_item(s) != "hypervisor")

        protocols = []
        if self.node.type in ("Server", "VirtualizationServer"):
            protocols.append(("EBCDIC", "Кодировка IBM",
                              f"узел типа {self.node.type}: серверные форматы"))
        protocols.append(("ASCII", "Кодировка текста",
                          "базовое представление данных"))
        if re.search(r"\bcitrix\b|\bica\b", software):
            protocols.append(("ICA", "Independent Computing Architecture",
                              "на узле установлен Citrix"))
        if self.node.type in ("Server", "VirtualizationServer"):
            for name, desc in [
                ("LPP", "Lightweight Presentation Protocol"),
                ("NCP", "NetWare Core Protocol"),
                ("XDR", "External Data Representation"),
            ]:
                protocols.append((name, desc,
                                  f"узел типа {self.node.type}: серверные форматы"))
        protocols.append(("SSL/TLS", "Шифрование транспорта",
                          "защита сетевых соединений узла"))
        protocols.append(("HTTPКД", "Кодирование данных HTTP",
                          "веб-протоколы узла"))

        for name, desc, origin in protocols:
            self._add(level, name, "protocol", description=desc,
                      category="presentation", origin=origin,
                      family="http" if "http" in name.lower() else "")

    # ----- Прикладной уровень -----

    def _decompose_application(self):
        """Прикладной уровень: службы и программы, доступные по сети.

        Раньше сюда попадал типовой набор из девяти клиентов независимо от
        того, что установлено. Теперь набор собирается по узлу: то, что
        входит в саму операционную систему, плюс протоколы установленных
        программ, плюс службы по роли узла, плюс всё прикладное ПО из
        свойств узла — с любым префиксом окна свойств (СУБД, веб-сервер,
        СЗИ, гипервизор …), а не только «Приложение:».
        """
        level = OSILevel.APPLICATION
        software = self._software_items()
        installed = " ".join(_clean_name(s) for s in software).lower()
        family = os_family(" ".join(self._os_items()))

        added = set()

        def http_family(name: str) -> str:
            low = name.lower()
            return "http" if re.search(
                r"http|браузер|chrome|firefox|nginx|apache|\biis\b|веб-сервер|"
                r"edge|opera|yandex|яндекс", low) else ""

        def add(name, desc, origin):
            if name in added:
                return
            added.add(name)
            self._add(level, name, "protocol", description=desc,
                      category="app", origin=origin, carrier=True,
                      family=http_family(name))

        # --- Что даёт сама операционная система ---
        # Эти клиенты входят в поставку и работают без установки программ
        if family == "windows":
            add("FTP-клиент", "File Transfer Protocol", "входит в состав Windows")
            add("SSH-клиент", "Secure Shell", "входит в состав Windows 10 и новее")
            add("RDP-клиент", "Remote Desktop Protocol", "входит в состав Windows")
            add("SMB-клиент", "Доступ к сетевым папкам", "входит в состав Windows")
        elif family == "linux":
            add("FTP-клиент", "File Transfer Protocol", "входит в состав Linux")
            add("SSH-клиент", "Secure Shell", "входит в состав Linux")

        # --- Что добавляют установленные программы ---
        programs = [
            (("outlook", "thunderbird", "почт", "mail"),
             [("SMTP-клиент", "Отправка почты"),
              ("IMAP-клиент", "Чтение почты"),
              ("POP3-клиент", "Загрузка почты")]),
            (("sip", "softphone", "телефон", "zoom", "teams"),
             [("SIP-клиент", "Session Initiation Protocol")]),
            (("zabbix", "snmp", "мониторинг", "nagios"),
             [("SNMP-клиент", "Простой протокол управления сетью")]),
            (("chrome", "firefox", "яндекс", "браузер", "browser", "edge",
              "opera"),
             [("HTTPппо-клиент", "Веб-протокол прикладного ПО")]),
        ]
        for markers, protocols in programs:
            hit = next((m for m in markers if m in installed), None)
            if not hit:
                continue
            for name, desc in protocols:
                add(name, desc, f"установлено ПО со словом «{hit}»")

        # --- Службы по роли узла ---
        if self.node.type in ("Server", "VirtualizationServer"):
            for name, desc in [
                ("SSH-сервер", "Удалённое управление"),
                ("HTTPппо-сервер", "Веб-сервер"),
            ]:
                add(name, desc,
                    f"узел типа {self.node.type}: базовые сетевые службы")
        if self.node.type == "Router":
            for name, desc in [
                ("SSH", "Удалённое управление"),
                ("SNMP", "Мониторинг сетевого оборудования"),
                ("HTTPппо", "Веб-интерфейс управления"),
            ]:
                add(name, desc, "узел типа Router: интерфейсы управления")

        # --- Прикладное ПО из свойств узла ---
        # Операционная система сюда не идёт: на эталонной схеме она и есть
        # ядро ОС, а не прикладной уровень ЭМВОС — см. _decompose_kernel.
        # Периферия — на пользовательском уровне
        for item in software:
            kind = classify_item(item)
            if kind in ("os", "peripheral"):
                continue
            prefix = item_prefix(item)
            if kind == "hypervisor":
                desc, origin = "Гипервизор", f"указан в свойствах узла ({prefix})"
            elif kind == "guest":
                desc, origin = ("Гостевая ОС виртуальной машины",
                                "указана в свойствах узла")
            else:
                desc = "Установленное ПО"
                origin = (f"указано в свойствах узла ({prefix})" if prefix
                          else "указано в свойствах узла")
            self._add(level, item, "software", description=desc,
                      category="software", origin=origin, carrier=True,
                      kind="hypervisor" if kind == "hypervisor" else "",
                      family=http_family(item))

    # ----- Аппаратный уровень -----

    @staticmethod
    def _hardware_kind(item: str) -> str:
        """Вид железа по пункту «Префикс: модель»."""
        prefix = item_prefix(item).lower()
        if prefix in _HARDWARE_PREFIX_KINDS:
            return _HARDWARE_PREFIX_KINDS[prefix]
        low = _clean_name(item).lower()
        for word, kind in _HARDWARE_WORD_KINDS:
            if word in low:
                return kind
        return "other"

    def _peripheral_kinds(self) -> Set[str]:
        kinds = set()
        for item in self._software_items():
            if classify_item(item) == "peripheral":
                kinds.add(_PERIPHERAL_PREFIXES.get(item_prefix(item), "other"))
        return kinds

    def _decompose_hardware(self):
        """Аппаратный уровень: процессор, мат.плата, ОЗУ, БП, СХД, разъёмы.

        Вид железа распознаётся по префиксу пункта: «Сетевой адаптер:»
        и «Сетевая карта:» — сетевой контроллер а12, «Платформа:»
        и «Серверная платформа:» — системная плата а2, «ОЗУ:» — память а7.
        Раньше всё это получало безномерное «a» и сливалось в одну вершину.
        """
        level = OSILevel.HARDWARE

        listed_kinds = set()
        for item in self._hardware_items():
            kind = self._hardware_kind(item)
            listed_kinds.add(kind)
            self._add(level, item, "hardware",
                      description="Компонент аппаратной архитектуры",
                      category="hardware", kind=kind,
                      origin="указан в свойствах узла")

        # --- Что есть у любого узла с материнской платой ---
        # Без этих компонентов компьютера не существует физически, поэтому
        # они показываются всегда — но остальное железо только по свойствам
        if self.node.type == "Internet":
            return

        port_kinds = self._port_kinds()
        peripherals = self._peripheral_kinds()

        base = []
        if "board" not in listed_kinds:
            base.append(("Материнская плата", "board", "Системная плата узла",
                         "на ней установлены BIOS, часы и контроллеры узла"))
        base += [
            ("Блок питания", "psu", "Электропитание компонентов",
             "есть у любого узла"),
            ("BIOS/UEFI", "bios", "Базовая система ввода/вывода",
             "есть у любой материнской платы"),
            ("RTC", "rtc", "Часы реального времени",
             "есть у любой материнской платы"),
        ]
        # Контроллеры — только под то, что у узла действительно есть
        if port_kinds & _NETWORK_MEDIA and "nic" not in listed_kinds:
            base.append(("Сетевая карта", "nic", "Сетевой контроллер",
                         "у узла есть сетевой порт"))
        if "gpu" in listed_kinds:
            base.append(("PCI Express контроллеры", "pcie", "Шина расширения",
                         "видеоконтроллер подключается по PCI Express"))
        if "storage" in listed_kinds:
            base.append(("SATA контроллеры", "sata", "Интерфейс накопителей",
                         "указан накопитель"))
        if "usb" in port_kinds or peripherals & {"keyboard", "mouse", "printer"}:
            base.append(("USB контроллеры", "usb_ctrl", "Контроллеры USB",
                         "порт USB или периферия у узла"))

        for name, kind, desc, origin in base:
            self._add(level, name, "hardware", description=desc,
                      category="hardware", kind=kind, origin=origin)

        # --- Разъёмы: по одному на каждый порт ---
        for index, port in enumerate(self.node.ports):
            kind = port.get("port_type", "")
            spec = _PORT_KINDS.get(kind)
            if not spec:
                continue
            name, socket_kind, desc = spec[3]
            self._add(level, name, "hardware", description=desc,
                      category="socket", kind=socket_kind, medium=kind,
                      port_id=_port_key(port, index),
                      origin=f"порт «{port.get('name', '')}» узла")

    # ----- Ядро ОС -----

    def _decompose_kernel(self):
        """Ядро ОС: сама система и её подсистемы.

        Драйвер появляется только под то устройство, которое у узла
        действительно есть: нет видеоконтроллера — нет и его драйвера.
        Подсистемы управления доступом, файлами и процессами и файловые
        системы — только если у узла есть ОС: раньше они дорисовывались
        и узлам, у которых ОС не указана.
        """
        level = OSILevel.KERNEL

        if self.node.type == "Internet":
            return  # У узла «Интернет» нет ОС

        hw_kinds = {c.kind for c in self.components[OSILevel.HARDWARE]}
        port_kinds = self._port_kinds()
        peripherals = self._peripheral_kinds()

        # Сама операционная система — это и есть ядро: на эталоне она стоит
        # заголовком блока «Ядро ОС», а не среди прикладных протоколов.
        # Префикс любой: «ОС:», «ОС сервера:», «Cisco IOS:», «ОС хоста:» …
        for item in self._os_items():
            self._add(level, item, "software",
                      description="Операционная система узла",
                      category="os", origin="указана в свойствах узла")

        # --- Драйверы: по одному на устройство, которое есть у узла ---
        drivers = []
        if port_kinds & _NETWORK_MEDIA:
            drivers.append(("Драйвер сетевой карты", "nic",
                            "Драйвер сетевого адаптера",
                            "у узла есть сетевой порт"))
        if "gpu" in hw_kinds:
            drivers.append(("Драйвер видеоконтроллера", "gpu", "Драйвер GPU",
                            "указан видеоконтроллер"))
        if "audio" in hw_kinds:
            drivers.append(("Драйвер аудиоконтроллера", "audio", "Аудиодрайвер",
                            "указан аудиоконтроллер"))
        if "usb" in port_kinds:
            drivers.append(("Драйвер USB", "usb_ctrl", "Драйвер шины USB",
                            "у узла есть порт USB"))
        if "keyboard" in peripherals:
            drivers.append(("Драйвер клавиатуры", "keyboard",
                            "Драйвер устройства ввода", "указана клавиатура"))
        if "mouse" in peripherals:
            drivers.append(("Драйвер мыши", "mouse", "Драйвер устройства ввода",
                            "указана мышь"))
        if "storage" in hw_kinds:
            drivers.append(("Драйвер накопителя", "storage",
                            "Драйвер дисковой подсистемы", "указан накопитель"))

        for name, device, desc, origin in drivers:
            self._add(level, name, "subsystem", description=desc,
                      category="driver", kind=device, origin=origin,
                      carrier=True)

        if not self._has_kernel():
            return

        # --- Подсистемы, которые есть у любой операционной системы ---
        # Файловые системы — те, что поддерживает установленная ОС, — идут
        # сразу за подсистемой управления файлами, как на эталоне
        family = os_family(" ".join(self._os_items() + self._hypervisor_items()))
        file_systems, why = _FILESYSTEMS_BY_FAMILY.get(family, ([], ""))
        origin = "есть в любой операционной системе"
        self._add(level, "Модели разграничения доступа", "subsystem",
                  description="Разграничение прав доступа", category="access",
                  origin=origin)
        self._add(level, "Подсистема управления файлами", "subsystem",
                  description="Файловые системы", category="files",
                  origin=origin)
        for name in file_systems:
            self._add(level, name, "software", description="Файловая система",
                      category="fs", origin=why)
        self._add(level, "Подсистема управления процессами", "subsystem",
                  description="Планировщик и управление памятью",
                  category="processes", origin=origin)

    # ----- Пользовательский уровень -----

    def _decompose_user(self):
        """Пользовательский уровень: периферия, UI."""
        level = OSILevel.USER

        if self.node.type == "Internet":
            return

        descriptions = {"keyboard": "Клавиатура", "mouse": "Манипуляторная мышь",
                        "printer": "МФУ / Принтер", "monitor": "Монитор"}
        for item in self._software_items():
            if classify_item(item) != "peripheral":
                continue
            kind = _PERIPHERAL_PREFIXES.get(item_prefix(item), "other")
            if "носител" in item.lower():
                kind = "removable"
            self._add(level, item, "peripheral",
                      description=descriptions.get(kind, "Периферийное устройство"),
                      category="peripheral", kind=kind,
                      origin="указано в свойствах узла")

        # Пользовательский интерфейс есть там, где есть операционная
        # система: через него человек и работает с узлом. Без ОС его нет
        if self._has_kernel():
            self._add(level, "Пользовательский интерфейс", "software",
                      description="Графический пульт управления",
                      category="ui",
                      origin="есть у любого узла с операционной системой")

    # ----- Связи между компонентами -----

    def _build_links(self):
        """Связи внутри узла — единый источник для схемы и графа.

        Раньше стрелки схемы ЭМВОС и рёбра графа топологии строились двумя
        разными наборами правил: у большинства рёбер графа не было стрелки,
        а каждый драйвер был связан со всем железом и периферией — путь
        угрозы до мыши оказывался короче реального. Теперь связи задаются
        здесь, один раз, и граф топологии берёт их отсюда.

        Правила взяты с эталонного графа узла Grafy_1_ARM.jpg:

        * порт ↔ стандарт своей среды; порт ↔ сетевая карта или USB-контроллер;
          порт → свой разъём;
        * стек ЭМВОС: стандарт ↔ IEEE 802 (оптика — ↔ PPP) ↔ IPv4/IPv6/туннели
          ↔ TCP/UDP/SCTP; транспорт → сеансовый, представления и прикладной
          уровни; несущие компоненты (HTTPус, ASCII, HTTPкд) — дальше вверх;
        * IEEE 802 → MAC-адрес, ARP; ARP → ARP-таблица; IP → IP-адрес, ICMP;
        * канальный уровень ↔ драйвер сетевой карты; транспорт → модели
          разграничения доступа; драйверы ↔ модели разграничения доступа;
          доступ → файлы, процессы; файлы → файловые системы; доступ ↔ ОС;
          ОС → приложения и пользовательский интерфейс; приложения → процессы;
        * драйвер ↔ только своё устройство;
        * железо — через системную плату: процессор, контроллеры, BIOS ↔ плата;
          плата → часы, блок питания; процессор → ОЗУ; контроллер накопителей
          ↔ накопители; USB-контроллер → клавиатура, мышь, принтер;
          видеоконтроллер → монитор.

        Связь «в обе стороны» — магистраль, по которой угроза проходит
        дальше; «в одну сторону» — к компоненту, который служит только
        целью (ЦО): пройти сквозь него нельзя.
        """
        all_components = self.get_all_components()

        def cat(*categories) -> List[OSIComponent]:
            return [c for c in all_components if c.category in categories]

        def hw(*kinds) -> List[OSIComponent]:
            return [c for c in self.components[OSILevel.HARDWARE]
                    if c.category == "hardware" and c.kind in kinds]

        index: Dict[Tuple[int, int], int] = {}

        def link(source: OSIComponent, target: OSIComponent, label: str,
                 both: bool = False):
            if source is None or target is None or source is target:
                return
            key = (id(source), id(target))
            back = (id(target), id(source))
            if key in index:
                if both:
                    s, t, lbl, _ = self._links[index[key]]
                    self._links[index[key]] = (s, t, lbl, True)
                return
            if back in index:
                # Обратная связь уже есть — значит, связь двусторонняя
                s, t, lbl, old_both = self._links[index[back]]
                self._links[index[back]] = (s, t, lbl, True)
                return
            index[key] = len(self._links)
            self._links.append((source, target, label, both))

        # Аппаратная системная плата — узел шины; если плат несколько
        # (материнская и чипсет), первая главная
        boards = hw("board")
        cpus = hw("cpu")
        hub = boards[0] if boards else (cpus[0] if cpus else None)
        nics = hw("nic")
        usb_ctrls = hw("usb_ctrl")
        gpus = hw("gpu")
        storages = hw("storage")

        # --- Порты: стандарт среды, контроллер, разъём ---
        standards = cat("standard")
        for port in cat("port"):
            if port.medium == "usb":
                # USB-вход ведёт к USB-контроллеру (на эталоне ω6/ω7 → а11.m),
                # а не к сетевым стандартам: по USB нет Ethernet
                for controller in usb_ctrls:
                    link(port, controller, "обмен с USB-контроллером", True)
            else:
                for standard in standards:
                    if standard.medium == port.medium:
                        link(port, standard, "передача битов", True)
                for nic in nics:
                    link(port, nic, "приём и передача сигнала", True)
            for socket in cat("socket"):
                if socket.port_id and socket.port_id == port.port_id:
                    link(port, socket, "физическое подключение")

        # --- Физический → канальный ---
        frames = cat("frame")
        ppp = cat("ppp")
        for standard in standards:
            carriers = ppp if standard.medium == "pon" else frames
            for target in carriers:
                link(standard, target, "передача кадров", True)
        for frame in frames:
            for target in cat("mac"):
                link(frame, target, "адресация в сегменте")
            for target in cat("arp"):
                link(frame, target, "разрешение адресов")
        for arp in cat("arp"):
            for table in cat("arptable"):
                link(arp, table, "соответствие IP и MAC")

        # --- Канальный → сетевой ---
        link_carriers = frames + ppp
        net_carriers = cat("ip", "tunnel")
        for lower in link_carriers:
            for upper in net_carriers:
                link(lower, upper, "передача пакетов", True)
            for leaf in cat("ipaddr", "icmp"):
                link(lower, leaf, "обработка пакетов")

        # --- Сетевой → транспортный ---
        transports = cat("transport")
        for lower in net_carriers:
            for upper in transports:
                link(lower, upper, "передача сегментов", True)

        # --- Транспорт → сеансовый, представления, прикладной ---
        # На эталоне транспорт связан со всеми компонентами верхних уровней
        sessions = self.components[OSILevel.SESSION]
        presentations = self.components[OSILevel.PRESENTATION]
        applications = self.components[OSILevel.APPLICATION]
        for transport in transports:
            for target in sessions:
                link(transport, target, "установление сессии", target.carrier)
            for target in presentations:
                link(transport, target, "кодирование данных", target.carrier)
            for target in applications:
                link(transport, target, "прикладные данные", target.carrier)

        def same_family(source, targets):
            # HTTPус → HTTPкд → веб-приложения; кодировки (ASCII, EBCDIC) —
            # ко всем приложениям. Если веб-приложений нет, HTTPкд дальше
            # не ведёт: FTP-клиент HTTP-данные не принимает
            if not source.family:
                return targets
            return [t for t in targets if t.family == source.family]

        for session in sessions:
            if session.carrier:
                for target in same_family(session, presentations):
                    link(session, target, "кодирование данных", target.carrier)
        for presentation in presentations:
            if presentation.carrier:
                for target in same_family(presentation, applications):
                    link(presentation, target, "прикладные данные", target.carrier)

        # --- Ядро ОС ---
        drivers = cat("driver")
        access = cat("access")
        files = cat("files")
        processes = cat("processes")
        # Ядро — сама ОС; если указан только гипервизор (VMware ESXi),
        # его роль играет гипервизор: у него своё ядро
        systems = cat("os") or [c for c in applications if c.kind == "hypervisor"]
        for lower in link_carriers:
            for driver in drivers:
                if driver.kind == "nic":
                    link(lower, driver, "обработка кадров драйвером", True)
        for transport in transports:
            for target in access:
                link(transport, target, "проверка прав доступа")
        for driver in drivers:
            for target in access:
                link(driver, target, "запрос прав доступа", True)
        for controller in access:
            for target in files:
                link(controller, target, "доступ к файлам")
            for target in processes:
                link(controller, target, "доступ к процессам")
            for system in systems:
                link(controller, system, "системные вызовы", True)
        for subsystem in files:
            for target in cat("fs"):
                link(subsystem, target, "хранение данных")
        for system in systems:
            for application in applications:
                if application is not system:
                    link(system, application, "запуск приложения")
            for target in cat("ui"):
                link(system, target, "пользовательский интерфейс")
        for application in applications:
            for target in processes:
                link(application, target, "выполнение в процессе")

        # --- Драйвер ↔ своё устройство ---
        devices = {
            "nic": nics, "gpu": gpus, "audio": hw("audio"),
            "usb_ctrl": usb_ctrls, "storage": storages,
        }
        peripherals = cat("peripheral")
        for driver in drivers:
            for device in devices.get(driver.kind, []):
                link(driver, device, "обмен с устройством", True)
            for device in peripherals:
                if device.kind == driver.kind:
                    link(driver, device, "управление устройством",
                         device.kind == "removable")

        # --- Аппаратная архитектура ---
        if hub is not None:
            for item in boards + cpus:
                link(item, hub, "системная шина", True)
            pcie = hw("pcie")
            for item in pcie:
                link(hub, item, "шина расширения", True)
            for gpu in gpus:
                link(pcie[0] if pcie else hub, gpu,
                     "передача данных для формирования изображения", True)
            for item in hw("audio"):
                link(hub, item, "передача данных в аудиоформате", True)
            for item in hw("bios"):
                link(hub, item, "загрузка системы", True)
            sata = hw("sata")
            for item in sata:
                link(hub, item, "обмен с контроллером накопителей", True)
            for item in storages:
                link(sata[0] if sata else hub, item,
                     "обмен данными с накопителем", True)
            for item in usb_ctrls + nics:
                link(hub, item, "передача данных от внешних устройств", True)
            for item in hw("rtc"):
                link(hub, item, "передача данных о системном времени")
            for item in hw("psu"):
                link(hub, item, "питание компонентов")
            for item in hw("other"):
                link(hub, item, "подключение к системной плате")
            for item in hw("ram"):
                link(cpus[0] if cpus else hub, item,
                     "передача данных для временного хранения")

        # --- Периферия ---
        for device in peripherals:
            both = device.kind == "removable"
            if device.kind == "monitor":
                for source in (gpus or ([hub] if hub else [])):
                    link(source, device, "вывод изображения", both)
            else:
                for source in (usb_ctrls or ([hub] if hub else [])):
                    link(source, device, "подключение периферии", both)

    def links(self, detailed: bool = False) -> List[Tuple]:
        """Связи между компонентами узла — стрелки на схеме ЭМВОС.

        На эталонной схеме показано не просто, какие компоненты есть, но и
        как они соединены: порт RJ-45 передаёт кадры в IEEE 802.3, тот — в
        канальный уровень, дальше в сетевой и вверх по стеку. Так видно
        путь данных через узел, а значит и путь угрозы.

        Это те же связи, по которым строятся рёбра графа топологии
        (models/topology_graph.py), — стрелка схемы и ребро графа теперь
        одно и то же.

        Args:
            detailed: True — вернуть четвёрки с признаком «в обе стороны»

        Returns:
            Список троек: идентификатор источника, идентификатор цели,
            подпись — что именно передаётся. При detailed=True — четвёрки
            (источник, цель, подпись, в обе стороны). Двусторонняя связь
            записана один раз — в направлении «внутрь узла / вверх по стеку»
        """
        result = []
        for source, target, label, both in self._links:
            if not source.identifier or not target.identifier:
                continue
            if detailed:
                result.append((source.identifier, target.identifier, label, both))
            else:
                result.append((source.identifier, target.identifier, label))
        return result

    # ----- Поиск уязвимостей (вызывается отдельно, не из конструктора) -----

    def find_vulnerabilities(self, cve_db=None, bdu_db=None,
                             limit: int = 10) -> bool:
        """Ищет CVE и записи БДУ ФСТЭК для всех компонентов узла.

        Поиск идёт через единый контракт database.vuln_lookup —
        lookup_component_vulns() — тот же, что у паспорта, графа узла
        и «Маршрутов УБИ», поэтому компонент получает одни и те же CVE во
        всех окнах. Выборка уже отфильтрована по уровню модели УБИ
        (level_code_for), а записи БДУ сохраняются в component.bdu_records —
        из них берётся показатель E при расчёте критичности V.

        Поиск тяжёлый и в конструкторе не выполняется: схему и граф можно
        строить без баз, а искать уязвимости — только когда это нужно.

        Args:
            cve_db: база CVE (по умолчанию CVEDatabase())
            bdu_db: база БДУ ФСТЭК (по умолчанию BDUDatabase())
            limit: сколько CVE оставлять на компонент

        Returns:
            True, если поиск выполнен; False — база CVE недоступна
        """
        from database.vuln_lookup import lookup_component_vulns

        if cve_db is None:
            try:
                from database.cve_db import CVEDatabase
                cve_db = CVEDatabase()
            except Exception:      # noqa: BLE001 — без базы поиск невозможен
                return False
        if bdu_db is None:
            try:
                from database.bdu_db import BDUDatabase
                bdu_db = BDUDatabase()
            except Exception:      # noqa: BLE001 — без БДУ E = 0,1 по методике
                bdu_db = None

        for component in self.get_all_components():
            if component.component_type == "interface":
                continue  # Порт — точка входа, а не программа или устройство
            component_type = ("os" if component.category == "os"
                              else component.component_type)
            try:
                found = lookup_component_vulns(
                    component.name, component_type, level_code_for(component),
                    self.node, cve_db=cve_db, bdu_db=bdu_db, limit=limit)
            except Exception:      # noqa: BLE001 — один компонент не роняет схему
                continue
            component.cve_list = list(found.cves or [])
            component.bdu_records = dict(found.bdu_records or {})
            component.has_vulnerability = bool(component.cve_list)
            if found.cpe:
                component.cve_vendor = found.cpe.get("vendor", "") or ""
                component.cve_product = found.cpe.get("product", "") or ""

        self.vulnerabilities_searched = True
        return True

    # ----- Вспомогательные -----

    def _detect_os(self) -> str:
        """ОС узла из properties['software'] — строкой в нижнем регистре.

        Узнаёт любой префикс, который пишет окно свойств или пресет:
        «ОС:», «ОС сервера:», «ОС хоста:», «Cisco IOS:», «JunOS:» …
        """
        items = self._os_items()
        return items[0].lower() if items else ""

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

    def find_vulnerabilities(self, cve_db=None, bdu_db=None) -> None:
        """Ищет уязвимости во всех узлах — явно, по требованию окна."""
        for decomposition in self.decompositions.values():
            decomposition.find_vulnerabilities(cve_db=cve_db, bdu_db=bdu_db)

    def _build_vulnerability_paths(self):
        """Строит маршруты χ на основе физических связей между узлами."""
        path_counter = 1

        def port_name(node, port_id):
            for p in node.ports:
                if p.get("port_id") == port_id:
                    return p.get("name", port_id)
            return ""

        for link in self.board.links:
            if link.a is None or link.b is None:
                continue

            # Порты — с учётом Wi-Fi-связей, у которых ports_connected пуст
            port_a_id, port_b_id = link_port_ids(link)
            port_a_name = port_name(link.a, port_a_id)
            port_b_name = port_name(link.b, port_b_id)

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
