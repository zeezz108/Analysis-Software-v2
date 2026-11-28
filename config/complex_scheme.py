"""
Сложная тестовая схема: три ЛВС, ЦОД, ДМЗ и удалённые сотрудники.

Простая тестовая схема (CanvasView.build_test_topology) — пять узлов в одной
ЛВС. Здесь собрана схема, на которой видна работа всех окон анализа:
маршрутизация между подсетями, межсетевые экраны с частичными
ограничениями, VPN, Wi-Fi, ДМЗ с публичными адресами, сервер
виртуализации с виртуальными машинами, отечественное ПО (поиск в БДУ ФСТЭК)
и устаревшие системы с большим числом уязвимостей.

Структура (36 узлов, 8 зон)
---------------------------
Свободная зона:  Интернет (провайдер)
ТИМ3 - Удаленный пользователь1:  ноутбук на мобильном интернете, VPN
ТИМ3 - Удаленный пользователь2:  домашний маршрутизатор, ПК (VPN), личный ноутбук по Wi-Fi
ТИМ2 - ЦОД1 «Серверная»:  пограничный маршрутизатор (экран, VPN-сервер),
    ядро сети (маршрутизация между ЛВС, экран), коммутатор ЦОД, контроллер
    домена, сервер 1С, сервер СУБД, файловый сервер, сервер виртуализации
ТИМ2 - ЦОД2 «ДМЗ»:  коммутатор, веб-сервер и почтовый сервер с публичными адресами
ТИМ1 - ЛВС1 «Администрация»:  коммутатор, 3 АРМ, точка доступа, ноутбук по Wi-Fi
ТИМ1 - ЛВС2 «Бухгалтерия»:  коммутатор, 5 АРМ (в т.ч. Windows 7 и Astra Linux)
ТИМ1 - ЛВС3 «Отдел разработки»:  коммутатор, 3 АРМ, сервер сборки,
    точка доступа, 2 ноутбука по Wi-Fi

Адресация
---------
Интернет — Пограничный маршрутизатор:  85.143.10.0/30 (.1 провайдер, .2 WAN)
ДМЗ (публичная подсеть):              85.143.11.0/28 (.1 шлюз, .10 веб, .11 почта)
Пограничный — Ядро сети:             10.255.0.0/30
ЦОД:                                 10.10.10.0/24 (.1 ядро, .2 коммутатор)
ЛВС1 / ЛВС2 / ЛВС3:                  192.168.10.0/24, 192.168.20.0/24, 192.168.30.0/24
VPN WireGuard (туннель):             10.8.0.0/24, сервер 10.8.0.1, порт 51820,
                                     доступ клиентов во внутреннюю сеть ЦОД
Удалённые сотрудники:                95.165.20.15 (мобильный), 178.140.5.20 (дом),
                                     домашняя сеть 192.168.1.0/24

Что проверяется на схеме
------------------------
- из Интернета в ДМЗ пропускаются только HTTP/HTTPS к сайту и почтовые порты;
- в ЛВС и ЦОД из Интернета пути нет (частные адреса не маршрутизируются);
- удалённые сотрудники попадают в ЦОД только через VPN-туннель;
- ДМЗ в ЦОД закрыта, кроме веб-сервер → СУБД (TCP 5432);
- отдел разработки не видит бухгалтерию (обратно — видит: матрица направленная);
- бухгалтерия ходит в ЦОД только к 1С, файлам и службам домена;
- сервер СУБД принимает подключения только к PostgreSQL и SSH администраторов.

Компоненты подобраны так, чтобы в базе нашлись уязвимости (CPE NVD), а
отечественные изделия (1С, Astra Linux, Secret Net Studio, ViPNet) — в БДУ
ФСТЭК по наименованию.
"""

from __future__ import annotations

from typing import Dict, List, Optional, Tuple

SCHEME_FILE_NAME = "Сложная тестовая схема (3 ЛВС).json"


# ===================================================================
# Помощники
# ===================================================================

def _c(prefix: str, display: str, vendor: str = "", product: str = "",
       version: str = "") -> str:
    """Пункт состава узла в формате окна узла: «Префикс: Имя||vendor|product|version»."""
    if vendor and product:
        return f"{prefix}: {display}||{vendor}|{product}|{version}"
    return f"{prefix}: {display}"


def _vm_item(display: str, vendor: str, product: str, version: str = "") -> str:
    """Пункт состава виртуальной машины (без префикса)."""
    return f"{display}||{vendor}|{product}|{version}"


class _Macs:
    """Уникальные MAC-адреса схемы (локально администрируемые)."""

    def __init__(self):
        self._n = 0

    def next(self) -> str:
        self._n += 1
        return "02:AC:%02X:%02X:%02X:%02X" % (0x10, (self._n >> 16) & 0xFF,
                                               (self._n >> 8) & 0xFF, self._n & 0xFF)


def _port(macs: _Macs, ptype: str, n: int, ip: str = "", mask: str = "",
          name: Optional[str] = None, wifi_role: Optional[str] = None) -> Dict:
    short = {"ethernet": "eth", "wifi": "wifi", "usb": "usb", "pon": "pon"}[ptype]
    label = {"ethernet": f"ETH{n}", "wifi": f"WiFi{n}", "usb": f"USB{n}",
             "pon": f"PON{n}"}[ptype]
    port = {
        "port_id": f"{short}_{n}",
        "port_type": ptype,
        "port_number": n,
        "name": name or label,
        "ip_address": ip,
        "mac_address": macs.next() if ptype != "usb" else "",
        "subnet_mask": mask,
        "vlan_id": None,
        "vlan_mode": "untagged",
        "connected_to": None,
        "connected_port": None,
    }
    if ptype == "wifi":
        port.update({"wifi_role": wifi_role, "connected_clients": [],
                     "connected_to_ap": None})
    return port


def _route(dest: str, mask: str, gateway: str, interface: str, metric: int = 1) -> Dict:
    from utils.generators import uid
    return {"route_id": uid(), "destination": dest, "netmask": mask,
            "gateway": gateway, "interface": interface, "metric": metric}


def _firewall(node, rules: List[Dict], policy: str = "allow") -> None:
    """Включает экран узла с правилами (как окно «Межсетевой экран»)."""
    from models.firewall import FirewallRule
    node.firewall_enabled = True
    node.properties["firewall"] = {
        "node_id": node.id,
        "rules": [FirewallRule(**r).to_dict() for r in rules],
        "profiles": {},
        "firewall_enabled": True,
        "notification_enabled": True,
        "default_policy": policy,
    }


# ===================================================================
# Состав узлов (проверен по базе: у большинства компонентов есть CVE)
# ===================================================================

# Рабочие станции
_WIN10 = _c("ОС", "Microsoft Windows 10 21h2", "microsoft", "windows_10_21h2")
_WIN11 = _c("ОС", "Microsoft Windows 11 22h2", "microsoft", "windows_11_22h2")
_WIN7 = _c("ОС", "Microsoft Windows 7", "microsoft", "windows_7")
_UBUNTU_DESKTOP = _c("ОС", "Canonical Ubuntu Linux 22.04", "canonical", "ubuntu_linux", "22.04")
_MACOS = _c("ОС", "Apple Macos 13.0", "apple", "macos", "13.0")
_ASTRA = "ОС: Astra Linux Special Edition"          # отечественная — ищется в БДУ

_OFFICE = _c("Приложение", "Microsoft Office 2019", "microsoft", "office", "2019")
_M365 = _c("Приложение", "Microsoft 365 Apps", "microsoft", "365_apps")
_CHROME = _c("Приложение", "Google Chrome", "google", "chrome")
_FIREFOX = _c("Приложение", "Mozilla Firefox", "mozilla", "firefox")
_FIREFOX_ESR = _c("Приложение", "Mozilla Firefox Esr", "mozilla", "firefox_esr")
_IE11 = _c("Приложение", "Microsoft Internet Explorer 11", "microsoft", "internet_explorer", "11")
_ACROBAT = _c("Приложение", "Adobe Acrobat Reader Dc", "adobe", "acrobat_reader_dc")
_CRYPTOPRO = _c("Приложение", "Cryptopro Csp", "cryptopro", "csp")
_ZOOM = _c("Приложение", "Zoom Zoom", "zoom", "zoom")
_TEAMS = _c("Приложение", "Microsoft Teams", "microsoft", "teams")
_WIREGUARD = _c("Приложение", "Wireguard Wireguard", "wireguard", "wireguard")
_PUTTY = _c("Приложение", "Putty Putty 0.76", "putty", "putty", "0.76")
_WINSCP = _c("Приложение", "Winscp Winscp", "winscp", "winscp")
_WIRESHARK = _c("Приложение", "Wireshark Wireshark 3.6.0", "wireshark", "wireshark", "3.6.0")
_KES = _c("Приложение", "Kaspersky Endpoint Security", "kaspersky", "endpoint_security")
_VSCODE = _c("Приложение", "Microsoft Visual Studio Code", "microsoft", "visual_studio_code")
_VS2022 = _c("Приложение", "Microsoft Visual Studio 2022", "microsoft", "visual_studio_2022")
_PYTHON = _c("Приложение", "Python Python 3.10.0", "python", "python", "3.10.0")
_GIT = _c("Приложение", "Git-Scm Git 2.35.1", "git-scm", "git", "2.35.1")
_DOCKER_DESKTOP = _c("Приложение", "Docker Docker Desktop", "docker", "docker_desktop")
_1C = "Приложение: 1С:Предприятие"                  # отечественное — ищется в БДУ
_VIPNET = "Приложение: ViPNet Client"               # отечественное — ищется в БДУ

_I7_DESKTOP = _c("Процессор", "Intel Core I7-12700K", "intel", "core_i7-12700k")
_I5_DESKTOP = _c("Процессор", "Intel Core I5-10400", "intel", "core_i5-10400")
_I3_DESKTOP = _c("Процессор", "Intel Core I3-10100", "intel", "core_i3-10100")
_PENTIUM = _c("Процессор", "Intel Pentium Gold G6400", "intel", "pentium_gold_g6400")
_RYZEN9 = _c("Процессор", "Amd Ryzen 9 5950X", "amd", "ryzen_9_5950x")
_I7_LAPTOP = _c("Процессор", "Intel Core I7-1165G7", "intel", "core_i7-1165g7")
_I5_LAPTOP = _c("Процессор", "Intel Core I5-1135G7", "intel", "core_i5-1135g7")
_I5_8250U = _c("Процессор", "Intel Core I5-8250U", "intel", "core_i5-8250u")
_RYZEN7_LAPTOP = _c("Процессор", "Amd Ryzen 7 5800H", "amd", "ryzen_7_5800h")
_RTX3060 = _c("Видеоконтроллер", "Nvidia Geforce Rtx 3060", "nvidia", "geforce_rtx_3060")
_SSD = _c("HDD/SSD", "Samsung 850 Evo", "samsung", "850_evo")
_NIC_REALTEK = _c("Сетевой адаптер", "Realtek Rtl8111Ep-Cg", "realtek", "rtl8111ep-cg")
_WIFI_AX201 = _c("Сетевой адаптер", "Intel Wi-Fi 6 Ax201", "intel", "wi-fi_6_ax201")

_MOUSE = "Мышь: Logitech M185"
_KEYBOARD = "Клавиатура: Logitech K120"
_MONITOR = "Монитор: Dell P2422H"
_PRINTER = _c("Принтер", "Hp Laserjet Pro M404-M405", "hp", "laserjet_pro_m404-m405")
_DESK = [_MOUSE, _KEYBOARD, _MONITOR]

# Серверы
_XEON_SILVER = _c("Процессор", "Intel Xeon Silver 4210", "intel", "xeon_silver_4210")
_XEON_E = _c("Процессор", "Intel Xeon E-2388G", "intel", "xeon_e-2388g")
_XEON_GOLD = _c("Процессор", "Intel Xeon Gold 6230", "intel", "xeon_gold_6230")
_R740 = _c("Серверная платформа", "Dell Poweredge R740", "dell", "poweredge_r740")
_SERVER_SSD = _c("HDD/SSD", "Samsung 840 Evo", "samsung", "840_evo")
_X710 = _c("Сетевой адаптер", "Intel Ethernet Controller X710", "intel", "ethernet_controller_x710")

_WS2019 = _c("ОС сервера", "Microsoft Windows Server 2019", "microsoft", "windows_server_2019")
_WS2016 = _c("ОС сервера", "Microsoft Windows Server 2016", "microsoft", "windows_server_2016")
_DEBIAN11 = _c("ОС сервера", "Debian Debian Linux 11.0", "debian", "debian_linux", "11.0")
_UBUNTU20 = _c("ОС сервера", "Canonical Ubuntu Linux 20.04", "canonical", "ubuntu_linux", "20.04")
_UBUNTU22 = _c("ОС сервера", "Canonical Ubuntu Linux 22.04", "canonical", "ubuntu_linux", "22.04")
_OPENSSH = _c("Приложение", "Openbsd Openssh 8.4", "openbsd", "openssh", "8.4")

# Сетевое оборудование
_ISR4331 = _c("Платформа", "Cisco 4331 Integrated Services Router", "cisco",
              "4331_integrated_services_router")
_IOS_XE_EDGE = _c("Cisco IOS", "Cisco Ios Xe 16.9.3", "cisco", "ios_xe", "16.9.3")
_MX204 = _c("Платформа", "Juniper Mx204", "juniper", "mx204")
_JUNOS = _c("JunOS", "Juniper Junos 20.4", "juniper", "junos", "20.4")
_HAP = _c("Платформа", "Mikrotik Router Hap Lite", "mikrotik", "router_hap_lite")
_ROUTEROS = _c("ОС маршрутизатора", "Mikrotik Routeros 6.48", "mikrotik", "routeros", "6.48")
_ARCHER = _c("Платформа", "Tp-Link Archer C60", "tp-link", "archer_c60")
_ARCHER_FW = _c("ОС маршрутизатора", "Tp-Link Archer C60 Firmware", "tp-link", "archer_c60_firmware")
_CAT9300 = _c("Платформа", "Cisco Catalyst 9300-24T-E", "cisco", "catalyst_9300-24t-e")
_IOS_XE_SW = _c("Cisco IOS", "Cisco Ios Xe 17.3.4", "cisco", "ios_xe", "17.3.4")
_CAT2960 = _c("Платформа", "Cisco Catalyst 2960X-24Ts-L", "cisco", "catalyst_2960x-24ts-l")
_IOS_SW = _c("Cisco IOS", "Cisco Ios 15.2(7)E", "cisco", "ios", "15.2(7)e")
_SG108E = _c("Платформа", "Tp-Link Tl-Sg108E", "tp-link", "tl-sg108e")
_SG108E_FW = _c("ОС коммутатора", "Tp-Link Tl-Sg108E Firmware", "tp-link", "tl-sg108e_firmware")


# ===================================================================
# Сборка
# ===================================================================

def build_complex_scheme(board) -> Dict[str, object]:
    """Строит сложную тестовую схему на пустой схеме board.

    Свободная зона должна уже быть (Board создаёт её сам). Возвращает
    словарь «короткий ключ → узел» — для тестов и подписи результата.
    """
    from models.node import Node
    from models.zone import Zone
    from utils.generators import uid

    macs = _Macs()
    nodes: Dict[str, Node] = {}

    free_zone = next(z for z in board.zones if z.zone_type == "free")

    def zone(subtype: str, number: int, name: str, description: str,
             x: int, y: int, w: int, h: int) -> Zone:
        z = Zone(id=uid(), name=name, x=x, y=y, width=w, height=h,
                 zone_type="tim", zone_subtype=subtype, zone_number=number,
                 description=description)
        board.add_zone(z)
        return z

    z_mobile = zone("ТИМ3 - Удаленный пользователь", 1, "Удалённый сотрудник (мобильный интернет)",
                    "Подключение к ЦОД по VPN", 100, 40, 620, 300)
    z_home = zone("ТИМ3 - Удаленный пользователь", 2, "Удалённый сотрудник (дом)",
                  "Домашняя сеть, VPN до ЦОД", 2800, 40, 1100, 300)
    z_dc = zone("ТИМ2 - ЦОД", 1, "Серверная (ЦОД)",
                "Периметр, ядро сети, серверы", 1150, 420, 2750, 900)
    z_dmz = zone("ТИМ2 - ЦОД", 2, "ДМЗ (публичные сервисы)",
                 "Сайт и почта, адреса 85.143.11.0/28", 100, 420, 950, 900)
    z_lan1 = zone("ТИМ1 - ЛВС", 1, "Администрация", "192.168.10.0/24",
                  100, 1420, 1200, 1050)
    z_lan2 = zone("ТИМ1 - ЛВС", 2, "Бухгалтерия", "192.168.20.0/24",
                  1400, 1420, 1250, 1050)
    z_lan3 = zone("ТИМ1 - ЛВС", 3, "Отдел разработки", "192.168.30.0/24",
                  2750, 1420, 1150, 1050)

    def node(key: str, ntype: str, name: str, z, pos: Tuple[int, int],
             ports: List[Dict], hardware: List[str] = (), software: List[str] = (),
             routes: List[Dict] = ()) -> Node:
        n = Node(id=uid(), type=ntype, name=name, zone=z, position=pos)
        n.ports = ports
        n.properties["hardware"] = list(hardware)
        n.properties["software"] = list(software)
        n.routing_table = list(routes)
        board.add_node(n)
        nodes[key] = n
        return n

    def eth(n, ip="", mask="", name=None):
        return _port(macs, "ethernet", n, ip, mask, name)

    def wifi(n, role, ip="", mask=""):
        return _port(macs, "wifi", n, ip, mask, wifi_role=role)

    def usb(count):
        return [_port(macs, "usb", i) for i in range(1, count + 1)]

    def host_ports(ip, mask="24", usb_count=4):
        return [eth(1, ip, mask)] + usb(usb_count)

    def wifi_host_ports(ip, mask="24", usb_count=3):
        return [eth(1), wifi(1, "client", ip, mask)] + usb(usb_count)

    def gw(ip, iface="ETH1"):
        """Шлюз по умолчанию хоста."""
        return [_route("0.0.0.0", "0", ip, iface, 10)]

    # ------------------------------------------------------------------
    # Интернет
    # ------------------------------------------------------------------
    node("inet", "Internet", "Интернет", free_zone, (1960, 110),
         [eth(1, "85.143.10.1", "30"), eth(2), eth(3), _port(macs, "pon", 1)])

    # ------------------------------------------------------------------
    # ЦОД: периметр и ядро
    # ------------------------------------------------------------------
    edge = node("edge", "Router", "Пограничный маршрутизатор", z_dc, (1700, 520),
                [eth(1, "85.143.10.2", "30", "ETH1-WAN"),
                 eth(2, "85.143.11.1", "28", "ETH2-DMZ"),
                 eth(3, "10.255.0.1", "30", "ETH3-CORE"),
                 eth(4)] + usb(1),
                hardware=[_ISR4331], software=[_IOS_XE_EDGE],
                # Внутренние сети — каждая отдельным маршрутом: суммарный
                # 192.168.0.0/16 захватил бы и чужие домашние сети 192.168.1.0/24,
                # и пакет к ним ходил бы по кругу ядро ↔ периметр
                routes=[_route("0.0.0.0", "0", "85.143.10.1", "ETH1-WAN", 1),
                        _route("192.168.10.0", "24", "10.255.0.2", "ETH3-CORE", 1),
                        _route("192.168.20.0", "24", "10.255.0.2", "ETH3-CORE", 1),
                        _route("192.168.30.0", "24", "10.255.0.2", "ETH3-CORE", 1),
                        _route("10.10.10.0", "24", "10.255.0.2", "ETH3-CORE", 1)])
    edge.vpn_server_enabled = True
    edge.vpn_server_tunnel_ips = ["10.8.0.1/24"]
    edge.vpn_server_port = 51820
    edge.vpn_server_protocol = "WireGuard"
    edge.vpn_server_remote_network = "10.10.10.0"
    edge.vpn_server_remote_mask = "24"
    _firewall(edge, [
        dict(name="VPN WireGuard из Интернета", action="allow", protocol="udp",
             destination_address="85.143.10.2", destination_ports="51820", interface="eth_1",
             description="Подключение удалённых сотрудников"),
        dict(name="Управление маршрутизатором из Интернета", action="block", protocol="tcp",
             destination_address="85.143.10.2", destination_ports="22,23,80,443",
             interface="eth_1", description="SSH, Telnet и веб-интерфейс только изнутри"),
        dict(name="Сайт: HTTP/HTTPS", action="allow", protocol="tcp",
             destination_address="85.143.11.10", destination_ports="80,443", interface="eth_1"),
        dict(name="Почта: SMTP, IMAPS", action="allow", protocol="tcp",
             destination_address="85.143.11.11", destination_ports="25,465,587,993",
             interface="eth_1"),
        dict(name="Прочее из Интернета в ДМЗ", action="block",
             destination_address="85.143.11.0/28", interface="eth_1"),
        dict(name="Из Интернета в ЛВС", action="block",
             destination_address="192.168.0.0/16", interface="eth_1"),
        dict(name="Из Интернета в ЦОД", action="block",
             destination_address="10.0.0.0/8", interface="eth_1"),
        dict(name="Веб-сервер → СУБД", action="allow", protocol="tcp",
             source_address="85.143.11.10", destination_address="10.10.10.30",
             destination_ports="5432", description="Сайт работает с базой PostgreSQL"),
        dict(name="ДМЗ → ЦОД", action="block", source_address="85.143.11.0/28",
             destination_address="10.0.0.0/8"),
        dict(name="ДМЗ → ЛВС", action="block", source_address="85.143.11.0/28",
             destination_address="192.168.0.0/16"),
    ])

    core = node("core", "Router", "Ядро сети", z_dc, (1700, 900),
                [eth(1, "10.255.0.2", "30", "ETH1-UPLINK"),
                 eth(2, "192.168.10.1", "24", "ETH2-ЛВС1"),
                 eth(3, "192.168.20.1", "24", "ETH3-ЛВС2"),
                 eth(4, "192.168.30.1", "24", "ETH4-ЛВС3"),
                 eth(5, "10.10.10.1", "24", "ETH5-ЦОД"),
                 eth(6)] + usb(1),
                hardware=[_MX204], software=[_JUNOS],
                routes=[_route("0.0.0.0", "0", "10.255.0.1", "ETH1-UPLINK", 1)])
    _firewall(core, [
        dict(name="Разработка → Бухгалтерия", action="block",
             source_address="192.168.30.0/24", destination_address="192.168.20.0/24",
             description="Отдел разработки не имеет доступа к бухгалтерии"),
        dict(name="Бухгалтерия → ЦОД: 1С, файлы, домен", action="allow", protocol="tcp",
             source_address="192.168.20.0/24", destination_address="10.10.10.0/24",
             destination_ports="1540-1541,1560-1591,445,88,389,53"),
        dict(name="Бухгалтерия → ЦОД: прочее", action="block",
             source_address="192.168.20.0/24", destination_address="10.10.10.0/24"),
        dict(name="RDP в ЦОД из отдела разработки", action="block", protocol="tcp",
             source_address="192.168.30.0/24", destination_address="10.10.10.0/24",
             destination_ports="3389"),
    ])

    # Управляемый коммутатор: адрес управления и шлюз по умолчанию
    node("sw_dc", "Switch", "Коммутатор ЦОД", z_dc, (2700, 620),
         [eth(1, "10.10.10.2", "24")] + [eth(i) for i in range(2, 9)] + usb(1),
         hardware=[_CAT9300], software=[_IOS_XE_SW],
         routes=[_route("0.0.0.0", "0", "10.10.10.1", "ETH1", 1)])

    # ------------------------------------------------------------------
    # ЦОД: серверы
    # ------------------------------------------------------------------
    node("dc", "Server", "Контроллер домена", z_dc, (1950, 1150),
         host_ports("10.10.10.10"),
         hardware=[_XEON_SILVER, _R740, _SSD, _X710],
         software=[_WS2019, _c("СЗИ", "Kaspersky Endpoint Security", "kaspersky",
                               "endpoint_security")])
    node("srv_1c", "Server", "Сервер 1С:Предприятие", z_dc, (2350, 1150),
         host_ports("10.10.10.20"),
         hardware=[_XEON_SILVER, _R740, _SERVER_SSD],
         software=[_WS2016, _1C,
                   _c("СУБД", "Microsoft Sql Server 2017", "microsoft", "sql_server", "2017"),
                   "СЗИ: Secret Net Studio"])
    dbsrv = node("db", "Server", "Сервер СУБД", z_dc, (2750, 1150),
                 host_ports("10.10.10.30"),
                 hardware=[_XEON_E, _SERVER_SSD],
                 software=[_DEBIAN11,
                           _c("СУБД", "Postgresql Postgresql 13.0", "postgresql", "postgresql", "13.0"),
                           _OPENSSH])
    _firewall(dbsrv, [
        dict(name="PostgreSQL из ЦОД", action="allow", protocol="tcp",
             source_address="10.10.10.0/24", destination_address="10.10.10.30",
             destination_ports="5432"),
        dict(name="PostgreSQL для сайта", action="allow", protocol="tcp",
             source_address="85.143.11.10", destination_address="10.10.10.30",
             destination_ports="5432"),
        dict(name="SSH для администрации", action="allow", protocol="tcp",
             source_address="192.168.10.0/24", destination_address="10.10.10.30",
             destination_ports="22"),
        dict(name="Прочие входящие", action="block", destination_address="10.10.10.30",
             description="iptables: всё остальное к серверу СУБД закрыто"),
    ])
    node("files", "Server", "Файловый сервер", z_dc, (3150, 1150),
         host_ports("10.10.10.40"),
         hardware=[_XEON_E, _SERVER_SSD],
         software=[_UBUNTU20, _c("Приложение", "Samba Samba 4.13.0", "samba", "samba", "4.13.0"),
                   _OPENSSH])
    virt = node("virt", "VirtualizationServer", "Сервер виртуализации", z_dc, (3550, 1150),
                [eth(1, "10.10.10.50", "24"), eth(2), eth(3), eth(4)],
                hardware=[_XEON_GOLD,
                          _c("ОЗУ", "Samsung M393A4K40Db3", "samsung", "m393a4k40db3"),
                          _SSD,
                          _c("Сетевая карта", "Intel Ethernet Controller X710", "intel",
                             "ethernet_controller_x710")],
                software=[_c("VMware", "Vmware Esxi 7.0", "vmware", "esxi", "7.0"),
                          _c("Гостевая ОС", "Canonical Ubuntu Linux 22.04", "canonical",
                             "ubuntu_linux", "22.04"),
                          _c("Гостевая ОС", "Debian Debian Linux 11.0", "debian",
                             "debian_linux", "11.0"),
                          _c("Гостевая ОС", "Microsoft Windows Server 2022", "microsoft",
                             "windows_server_2022")])
    virt.physical_port_count = 4
    virt.properties["virtualization_type"] = "hypervisor"

    def vm(name, os_item, software, ip):
        return {"vm_id": uid(), "name": name, "os": os_item, "host_os": "",
                "software": software,
                "ports": [{"port_id": "vnic_1", "name": "vNIC1", "mac_address": macs.next(),
                           "ip_address": ip, "subnet_mask": "24"}]}

    virt.virtual_machines = [
        vm("Мониторинг (Zabbix)",
           _vm_item("Canonical Ubuntu Linux 22.04", "canonical", "ubuntu_linux", "22.04"),
           [_vm_item("Zabbix Zabbix 6.0.0", "zabbix", "zabbix", "6.0.0"),
            _vm_item("Postgresql Postgresql 13.0", "postgresql", "postgresql", "13.0")],
           "10.10.10.51"),
        vm("GitLab",
           _vm_item("Debian Debian Linux 11.0", "debian", "debian_linux", "11.0"),
           [_vm_item("Gitlab Gitlab 15.0.0", "gitlab", "gitlab", "15.0.0")],
           "10.10.10.52"),
        vm("Резервное копирование",
           _vm_item("Microsoft Windows Server 2022", "microsoft", "windows_server_2022"),
           [_vm_item("Veeam One 11", "veeam", "one", "11")],
           "10.10.10.53"),
    ]

    # ------------------------------------------------------------------
    # ДМЗ
    # ------------------------------------------------------------------
    node("sw_dmz", "Switch", "Коммутатор ДМЗ", z_dmz, (545, 560),
         [eth(i) for i in range(1, 9)] + usb(1),
         hardware=[_CAT2960], software=[_IOS_SW])
    node("web", "Server", "Веб-сервер (сайт)", z_dmz, (300, 1000),
         host_ports("85.143.11.10", "28"),
         hardware=[_XEON_E, _SERVER_SSD],
         software=[_DEBIAN11,
                   _c("Веб-сервер", "F5 Nginx 1.18.0", "f5", "nginx", "1.18.0"),
                   _c("Приложение", "Php Php 7.4.3", "php", "php", "7.4.3"),
                   _c("Приложение", "Wordpress Wordpress 5.8", "wordpress", "wordpress", "5.8"),
                   _OPENSSH])
    node("mail", "Server", "Почтовый сервер", z_dmz, (760, 1000),
         host_ports("85.143.11.11", "28"),
         hardware=[_XEON_SILVER, _SERVER_SSD],
         software=[_UBUNTU22,
                   _c("Приложение", "Postfix Postfix 3.5.6", "postfix", "postfix", "3.5.6"),
                   _c("Приложение", "Dovecot Dovecot 2.3.13", "dovecot", "dovecot", "2.3.13"),
                   _OPENSSH])

    # ------------------------------------------------------------------
    # ЛВС1 — Администрация
    # ------------------------------------------------------------------
    node("sw1", "Switch", "Коммутатор ЛВС1", z_lan1, (670, 1560),
         [eth(i) for i in range(1, 9)] + usb(1),
         hardware=[_CAT2960], software=[_IOS_SW])
    node("director", "ARM", "АРМ директора", z_lan1, (180, 1900),
         host_ports("192.168.10.10"),
         hardware=[_I7_DESKTOP, _RTX3060, _SSD, _NIC_REALTEK],
         software=[_WIN11, _OFFICE, _CHROME, _CRYPTOPRO, _ZOOM] + _DESK,
         routes=gw("192.168.10.1"))
    node("secretary", "ARM", "АРМ секретаря", z_lan1, (470, 1900),
         host_ports("192.168.10.11"),
         hardware=[_I5_DESKTOP, _SSD],
         software=[_WIN10, _OFFICE, _FIREFOX, _ACROBAT, _PRINTER] + _DESK,
         routes=gw("192.168.10.1"))
    node("admin", "ARM", "АРМ сисадмина", z_lan1, (760, 1900),
         host_ports("192.168.10.12"),
         hardware=[_I5_DESKTOP, _SSD, _NIC_REALTEK],
         software=[_WIN10, _PUTTY, _WINSCP, _WIRESHARK, _KES, _CHROME] + _DESK,
         routes=gw("192.168.10.1"))
    node("ap1", "Router", "Точка доступа ЛВС1", z_lan1, (1060, 1900),
         [eth(1, "192.168.10.2", "24"), wifi(1, "ap", "192.168.10.2", "24")],
         hardware=[_HAP], software=[_ROUTEROS],
         routes=[_route("0.0.0.0", "0", "192.168.10.1", "ETH1", 1)])
    node("boss_laptop", "Laptop", "Ноутбук руководителя", z_lan1, (1060, 2250),
         wifi_host_ports("192.168.10.50"),
         hardware=[_I7_LAPTOP, _WIFI_AX201, _SSD],
         software=[_WIN11, _M365, _TEAMS, _CHROME],
         routes=gw("192.168.10.1", "WiFi1"))

    # ------------------------------------------------------------------
    # ЛВС2 — Бухгалтерия
    # ------------------------------------------------------------------
    node("sw2", "Switch", "Коммутатор ЛВС2", z_lan2, (1995, 1560),
         [eth(i) for i in range(1, 9)] + usb(1),
         hardware=[_SG108E], software=[_SG108E_FW])
    chief = node("chief_acc", "ARM", "АРМ главного бухгалтера", z_lan2, (1600, 2250),
                 host_ports("192.168.20.10"),
                 hardware=[_I5_DESKTOP, _SSD],
                 software=[_WIN10, _1C, _OFFICE, _CHROME, _CRYPTOPRO, _PRINTER] + _DESK)
    _firewall(chief, [
        dict(name="Входящий RDP", action="block", protocol="tcp",
             destination_address="192.168.20.10", destination_ports="3389"),
        dict(name="Входящий SMB", action="block", protocol="tcp",
             destination_address="192.168.20.10", destination_ports="445"),
    ])
    node("acc1", "ARM", "АРМ бухгалтера 1", z_lan2, (1520, 1900),
         host_ports("192.168.20.11"),
         hardware=[_I3_DESKTOP, _SSD],
         software=[_WIN10, _1C, _OFFICE, _FIREFOX] + _DESK)
    node("acc2", "ARM", "АРМ бухгалтера 2", z_lan2, (1880, 1900),
         host_ports("192.168.20.12"),
         hardware=[_I3_DESKTOP, _SSD],
         software=[_WIN10, _1C, _OFFICE, _CHROME, _ACROBAT] + _DESK)
    node("hr", "ARM", "АРМ кадровика", z_lan2, (2240, 1900),
         host_ports("192.168.20.13"),
         hardware=[_I5_DESKTOP, _SSD],
         software=[_ASTRA, _VIPNET, _FIREFOX_ESR] + _DESK)
    node("cashier", "ARM", "АРМ кассира (Windows 7)", z_lan2, (2160, 2250),
         host_ports("192.168.20.14"),
         hardware=[_PENTIUM, _NIC_REALTEK],
         software=[_WIN7, _IE11, _1C, _ACROBAT] + _DESK)

    # ------------------------------------------------------------------
    # ЛВС3 — Отдел разработки
    # ------------------------------------------------------------------
    node("sw3", "Switch", "Коммутатор ЛВС3", z_lan3, (3320, 1560),
         [eth(i) for i in range(1, 9)] + usb(1),
         hardware=[_CAT2960], software=[_IOS_SW])
    node("dev1", "ARM", "АРМ разработчика 1", z_lan3, (2800, 1880),
         host_ports("192.168.30.10"),
         hardware=[_RYZEN9, _RTX3060, _SSD],
         software=[_UBUNTU_DESKTOP, _VSCODE, _DOCKER_DESKTOP, _GIT, _PYTHON, _FIREFOX] + _DESK,
         routes=gw("192.168.30.1"))
    node("dev2", "ARM", "АРМ разработчика 2", z_lan3, (3100, 1880),
         host_ports("192.168.30.11"),
         hardware=[_I7_DESKTOP, _RTX3060, _SSD],
         software=[_WIN11, _VS2022, _PYTHON, _GIT, _CHROME] + _DESK,
         routes=gw("192.168.30.1"))
    node("tester", "ARM", "АРМ тестировщика", z_lan3, (3400, 1880),
         host_ports("192.168.30.12"),
         hardware=[_I5_DESKTOP, _SSD],
         software=[_WIN10, _CHROME, _FIREFOX, _PYTHON, _WIRESHARK] + _DESK,
         routes=gw("192.168.30.1"))
    node("ci", "Server", "Сервер сборки (CI)", z_lan3, (3720, 1880),
         host_ports("192.168.30.20"),
         hardware=[_XEON_E, _SERVER_SSD],
         software=[_UBUNTU22,
                   _c("Приложение", "Jenkins Jenkins 2.346", "jenkins", "jenkins", "2.346"),
                   _c("Приложение", "Docker Engine", "docker", "engine"),
                   _GIT, _OPENSSH],
         routes=gw("192.168.30.1"))
    node("ap3", "Router", "Точка доступа ЛВС3", z_lan3, (2800, 2230),
         [eth(1, "192.168.30.2", "24"), wifi(1, "ap", "192.168.30.2", "24")],
         hardware=[_HAP], software=[_ROUTEROS],
         routes=[_route("0.0.0.0", "0", "192.168.30.1", "ETH1", 1)])
    node("dev_laptop", "Laptop", "Ноутбук разработчика", z_lan3, (3150, 2230),
         wifi_host_ports("192.168.30.50"),
         hardware=[_I5_8250U, _SSD],
         software=[_MACOS, _VSCODE, _DOCKER_DESKTOP, _ZOOM],
         routes=gw("192.168.30.1", "WiFi1"))
    node("qa_laptop", "Laptop", "Ноутбук тестировщика", z_lan3, (3500, 2230),
         wifi_host_ports("192.168.30.51"),
         hardware=[_RYZEN7_LAPTOP, _SSD],
         software=[_WIN10, _CHROME, _TEAMS],
         routes=gw("192.168.30.1", "WiFi1"))

    # ------------------------------------------------------------------
    # ТИМ3 — удалённые сотрудники
    # ------------------------------------------------------------------
    mobile = node("mobile", "Laptop", "Ноутбук удалённого сотрудника", z_mobile, (380, 170),
                  [eth(1, "95.165.20.15", "24"), wifi(1, "client")] + usb(3),
                  hardware=[_I5_LAPTOP, _WIFI_AX201, _SSD],
                  software=[_WIN10, _M365, _WIREGUARD, _ZOOM, _CHROME])
    node("home_router", "Router", "Домашний маршрутизатор", z_home, (2900, 170),
         [eth(1, "178.140.5.20", "24", "ETH1-WAN"),
          eth(2, "192.168.1.1", "24"), eth(3, "192.168.1.1", "24"),
          eth(4, "192.168.1.1", "24"),
          wifi(1, "ap", "192.168.1.1", "24")],
         hardware=[_ARCHER], software=[_ARCHER_FW])
    home_pc = node("home_pc", "ARM", "ПК сотрудника (дом)", z_home, (3300, 170),
                   host_ports("192.168.1.10"),
                   hardware=[_I3_DESKTOP, _SSD],
                   software=[_WIN10, _OFFICE, _CHROME, _WIREGUARD] + _DESK)
    node("family_laptop", "Laptop", "Личный ноутбук", z_home, (3700, 170),
         wifi_host_ports("192.168.1.20"),
         hardware=[_I5_8250U],
         software=[_WIN10, _CHROME, _ACROBAT])

    for client, tunnel in ((mobile, "10.8.0.2/24"), (home_pc, "10.8.0.3/24")):
        client.vpn_client_enabled = True
        client.vpn_client_protocol = "WireGuard"
        client.vpn_client_server_ip = "10.8.0.1"
        client.vpn_client_port = 51820
        client.vpn_client_tunnel_ip = tunnel
        client.vpn_client_peer_id = edge.id
        client.vpn_client_peer_ip = "10.8.0.1"
    edge.vpn_server_clients = [mobile.id, home_pc.id]

    # ------------------------------------------------------------------
    # Связи
    # ------------------------------------------------------------------
    cables = [
        ("inet", "eth_1", "edge", "eth_1"),
        ("inet", "eth_2", "mobile", "eth_1"),
        ("inet", "eth_3", "home_router", "eth_1"),
        ("edge", "eth_2", "sw_dmz", "eth_1"),
        ("edge", "eth_3", "core", "eth_1"),
        ("sw_dmz", "eth_2", "web", "eth_1"),
        ("sw_dmz", "eth_3", "mail", "eth_1"),
        ("core", "eth_5", "sw_dc", "eth_1"),
        ("sw_dc", "eth_2", "dc", "eth_1"),
        ("sw_dc", "eth_3", "srv_1c", "eth_1"),
        ("sw_dc", "eth_4", "db", "eth_1"),
        ("sw_dc", "eth_5", "files", "eth_1"),
        ("sw_dc", "eth_6", "virt", "eth_1"),
        ("core", "eth_2", "sw1", "eth_1"),
        ("sw1", "eth_2", "director", "eth_1"),
        ("sw1", "eth_3", "secretary", "eth_1"),
        ("sw1", "eth_4", "admin", "eth_1"),
        ("sw1", "eth_5", "ap1", "eth_1"),
        ("core", "eth_3", "sw2", "eth_1"),
        ("sw2", "eth_2", "chief_acc", "eth_1"),
        ("sw2", "eth_3", "acc1", "eth_1"),
        ("sw2", "eth_4", "acc2", "eth_1"),
        ("sw2", "eth_5", "hr", "eth_1"),
        ("sw2", "eth_6", "cashier", "eth_1"),
        ("core", "eth_4", "sw3", "eth_1"),
        ("sw3", "eth_2", "dev1", "eth_1"),
        ("sw3", "eth_3", "dev2", "eth_1"),
        ("sw3", "eth_4", "tester", "eth_1"),
        ("sw3", "eth_5", "ci", "eth_1"),
        ("sw3", "eth_6", "ap3", "eth_1"),
        ("home_router", "eth_2", "home_pc", "eth_1"),
    ]
    for a, pa, b, pb in cables:
        link = board.add_link(nodes[a].id, nodes[b].id,
                              {"type": "p2p", "port_a": pa, "port_b": pb,
                               "link_type": "ethernet"})
        if link is None:
            raise RuntimeError(f"не удалось соединить {a}:{pa} — {b}:{pb}")

    wifi_links = [
        ("ap1", "boss_laptop"),
        ("ap3", "dev_laptop"),
        ("ap3", "qa_laptop"),
        ("home_router", "family_laptop"),
    ]
    for ap, client in wifi_links:
        link = board.add_link(nodes[ap].id, nodes[client].id, {
            "type": "wifi", "ap_node_id": nodes[ap].id, "ap_port_id": "wifi_1",
            "client_node_id": nodes[client].id, "client_port_id": "wifi_1"})
        if link is None:
            raise RuntimeError(f"не удалось подключить {client} к {ap} по Wi-Fi")

    return nodes


def save_complex_scheme(path: str) -> str:
    """Строит схему на новой доске и сохраняет её в JSON (как «Сохранить схему»)."""
    import json
    import os
    from models.zone import Board

    board = Board()
    build_complex_scheme(board)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(board.to_dict(), fh, ensure_ascii=False, indent=2)
    return path
