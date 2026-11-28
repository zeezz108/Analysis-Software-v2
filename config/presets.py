"""
Пресеты конфигураций узлов для быстрого тестирования.

Каждый пресет — это словарь, содержащий полную конфигурацию узла:
- name: имя узла
- type: тип (ARM, Router, Server, etc.)
- hardware: список аппаратных компонентов
- software: список ПО (ОС, приложения, периферия)
- ports: список портов с реальными IP/MAC/масками
- vpn_client/vpn_server: настройки VPN (если есть)
- firewall: настройки файервола (если есть)

Все данные — адекватные, реальные, взаимосовместимые по IP-адресации.

Топология по умолчанию (CanvasView.build_test_topology):
  Интернет ↔ Маршрутизатор ↔ [АРМ-Офис, АРМ-Разработчик, Сервер]
  Маршрутизатор: WAN 10.0.0.2/24; три LAN-порта 192.168.1.1/24 — коммутируемая
    группа (встроенный коммутатор, один интерфейс и один connected-маршрут);
    VPN-сервер 10.8.0.1/24
  АРМ-Офис: 192.168.1.10/24
  АРМ-Разработчик: 192.168.1.11/24
  Сервер: 192.168.1.100/24
  Пресет VPN-клиента (PRESET_VPN_CLIENT) в тестовой схеме не применяется.
"""

from typing import List, Dict, Any


# ===================================================================
# Отдельные пресеты узлов
# ===================================================================

PRESET_ARM_OFFICE = {
    "name": "АРМ-Офис",
    "type": "ARM",
    "hardware": [
        "Процессор: Intel Core I7-12700K||intel|core_i7-12700k|",
        "Видеоконтроллер: Nvidia Geforce Rtx 3060||nvidia|geforce_rtx_3060|",
        "Материнская плата: Asus B150-A||asus|b150-a|",
        "HDD/SSD: Crucial Ct1000Mx500Ssd1||crucial|ct1000mx500ssd1|",
    ],
    "software": [
        "ОС: Microsoft Windows 10 21h2||microsoft|windows_10|21h2",
        "Приложение: Microsoft Office 365||microsoft|office|365",
        "Приложение: Google Chrome||google|chrome|",
        "Мышь: A4Tech Bloody V8",
        "Клавиатура: A4Tech Bloody B120",
        "Монитор: Dell E2420H",
    ],
    "ports": [
        {
            "port_id": "eth_1_preset",
            "port_type": "ethernet",
            "port_number": 1,
            "name": "ETH1",
            "ip_address": "192.168.1.10",
            "mac_address": "00:1A:2B:3C:4D:10",
            "subnet_mask": "24",
            "connected_to": None,
            "connected_port": None,
        },
    ],
}

PRESET_ARM_DEVELOPER = {
    "name": "АРМ-Разработчик",
    "type": "ARM",
    "hardware": [
        "Процессор: Amd Ryzen 9 5950X||amd|ryzen_9_5950x|",
        "Видеоконтроллер: Nvidia Geforce Rtx 4070||nvidia|geforce_rtx_4070|",
        "Материнская плата: Supermicro X11SSE-F||supermicro|x11sse-f|",
        "HDD/SSD: Samsung 850 Evo||samsung|850_evo|",
    ],
    "software": [
        "ОС: Canonical Ubuntu 22.04||canonical|ubuntu_linux|22.04",
        "Приложение: JetBrains IntelliJ IDEA||jetbrains|intellij_idea|",
        "Приложение: Docker Desktop||docker|docker_desktop|",
        "Приложение: Mozilla Firefox||mozilla|firefox|",
        "Мышь: Logitech G502 Hero",
        "Клавиатура: Corsair K95 RGB",
        "Монитор: LG 27UK850",
    ],
    "ports": [
        {
            "port_id": "eth_1_preset",
            "port_type": "ethernet",
            "port_number": 1,
            "name": "ETH1",
            "ip_address": "192.168.1.11",
            "mac_address": "00:1A:2B:3C:4D:11",
            "subnet_mask": "24",
            "connected_to": None,
            "connected_port": None,
        },
        {
            "port_id": "wifi_1_preset",
            "port_type": "wifi",
            "port_number": 1,
            "name": "WiFi1",
            "ip_address": "",
            "mac_address": "00:1A:2B:3C:4D:12",
            "subnet_mask": "",
            "wifi_role": "client",
            "connected_clients": [],
            "connected_to_ap": None,
            "connected_to": None,
            "connected_port": None,
        },
    ],
}

PRESET_ROUTER = {
    "name": "Маршрутизатор",
    "type": "Router",
    "hardware": [
        "Процессор: Intel Atom C3558||intel|atom_c3558|",
    ],
    "software": [
        "ОС: Cisco IOS 15.9||cisco|ios|15.9",
    ],
    "ports": [
        # WAN — к Интернету
        {
            "port_id": "eth_wan_preset",
            "port_type": "ethernet",
            "port_number": 1,
            "name": "ETH1-WAN",
            "ip_address": "10.0.0.2",
            "mac_address": "00:AA:BB:CC:DD:01",
            "subnet_mask": "24",
            "connected_to": None,
            "connected_port": None,
        },
        # LAN1 — к АРМ1
        {
            "port_id": "eth_lan1_preset",
            "port_type": "ethernet",
            "port_number": 2,
            "name": "ETH2-LAN",
            "ip_address": "192.168.1.1",
            "mac_address": "00:AA:BB:CC:DD:02",
            "subnet_mask": "24",
            "connected_to": None,
            "connected_port": None,
        },
        # LAN2 — к АРМ2
        {
            "port_id": "eth_lan2_preset",
            "port_type": "ethernet",
            "port_number": 3,
            "name": "ETH3-LAN",
            "ip_address": "192.168.1.1",
            "mac_address": "00:AA:BB:CC:DD:03",
            "subnet_mask": "24",
            "connected_to": None,
            "connected_port": None,
        },
        # LAN3 — к Серверу
        {
            "port_id": "eth_lan3_preset",
            "port_type": "ethernet",
            "port_number": 4,
            "name": "ETH4-LAN",
            "ip_address": "192.168.1.1",
            "mac_address": "00:AA:BB:CC:DD:04",
            "subnet_mask": "24",
            "connected_to": None,
            "connected_port": None,
        },
    ],
    # VPN-сервер на маршрутизаторе
    "vpn_server": {
        "enabled": True,
        "tunnel_ip": "10.8.0.1/24",
        "port": 51820,
        "protocol": "WireGuard",
        "remote_network": "192.168.1.0",
        "remote_mask": "24",
    },
    # Фаервол (модель Source → Destination)
    "firewall": {
        "enabled": True,
        "rules": [
            {
                "name": "Блокировать входящие извне",
                "action": "block",
                "protocol": "any",
                "source_address": "any",
                "destination_address": "192.168.1.0/24",
                "interface": "eth_wan_preset",
                "source_ports": "",
                "destination_ports": "",
                "enabled": True,
                "description": "Блокировка входящего трафика из внешней сети в LAN через WAN-порт",
            },
            {
                "name": "Разрешить LAN → WAN",
                "action": "allow",
                "protocol": "any",
                "source_address": "192.168.1.0/24",
                "destination_address": "any",
                "interface": "all",
                "source_ports": "",
                "destination_ports": "",
                "enabled": True,
                "description": "Разрешить исходящий трафик из LAN",
            },
        ],
    },
}

PRESET_SERVER = {
    "name": "Сервер",
    "type": "Server",
    "hardware": [
        "Процессор: Intel Xeon E-2388G||intel|xeon_e-2388g|",
        "HDD/SSD: Samsung 840 Evo||samsung|840_evo|",
    ],
    "software": [
        "ОС: Canonical Ubuntu 22.04||canonical|ubuntu_linux|22.04",
        "Приложение: Apache HTTP Server||apache|http_server|",
        "Приложение: PostgreSQL||postgresql|postgresql|",
        "Приложение: OpenSSH||openbsd|openssh|",
    ],
    "ports": [
        {
            "port_id": "eth_1_preset",
            "port_type": "ethernet",
            "port_number": 1,
            "name": "ETH1",
            "ip_address": "192.168.1.100",
            "mac_address": "00:1A:2B:3C:4D:A0",
            "subnet_mask": "24",
            "connected_to": None,
            "connected_port": None,
        },
    ],
}

PRESET_INTERNET = {
    "name": "Интернет",
    "type": "Internet",
    "hardware": [],
    "software": [],
    "ports": [
        {
            "port_id": "eth_1_preset",
            "port_type": "ethernet",
            "port_number": 1,
            "name": "ETH1",
            "ip_address": "10.0.0.1",
            "mac_address": "FF:FF:FF:00:00:01",
            "subnet_mask": "24",
            "connected_to": None,
            "connected_port": None,
        },
    ],
}

# VPN-клиент для АРМ1 (подключается к маршрутизатору)
PRESET_VPN_CLIENT = {
    "enabled": True,
    "server_ip": "10.8.0.1",
    "port": 51820,
    "tunnel_ip": "10.8.0.2/24",
    "protocol": "WireGuard",
}


# ===================================================================
# Каталог пресетов для UI
# ===================================================================

PRESETS_CATALOG = {
    "ARM": [
        {"id": "arm_office", "name": "АРМ — Офисный", "preset": PRESET_ARM_OFFICE},
        {"id": "arm_dev", "name": "АРМ — Разработчик", "preset": PRESET_ARM_DEVELOPER},
    ],
    "Router": [
        {"id": "router_main", "name": "Маршрутизатор Cisco", "preset": PRESET_ROUTER},
    ],
    "Server": [
        {"id": "server_web", "name": "Веб-сервер Ubuntu", "preset": PRESET_SERVER},
    ],
    "Internet": [
        {"id": "internet", "name": "Интернет (провайдер)", "preset": PRESET_INTERNET},
    ],
}


def get_presets_for_type(node_type_ru: str) -> list:
    """Возвращает список пресетов для данного типа узла (русское имя).

    Коммутатору пресеты маршрутизатора не предлагаются: у маршрутизатора
    VPN-сервер, правила экрана и IP на портах, которых у коммутатора нет.
    """
    type_mapping = {
        "АРМ": "ARM",
        "Ноутбук": "ARM",  # те же пресеты
        "Маршрутизатор": "Router",
        "Коммутатор": "Switch",
        "Сервер": "Server",
        "Сервер виртуализации": "Server",
        "Интернет": "Internet",
    }
    en_type = type_mapping.get(node_type_ru, "")
    return PRESETS_CATALOG.get(en_type, [])


def apply_preset(node, preset: dict, board=None):
    """Применяет пресет к существующему объекту Node.

    Заполняет hardware, software, ports, VPN и firewall.
    Если передана схема (board), адреса портов и туннельный адрес VPN,
    уже занятые другими узлами схемы, заменяются свободными из той же
    подсети, а совпадающие MAC — новыми: два узла из одного пресета
    не получают одинаковые IP и MAC.
    """
    node.properties["hardware"] = list(preset.get("hardware", []))
    node.properties["software"] = list(preset.get("software", []))

    if "ports" in preset:
        node.ports = [p.copy() for p in preset["ports"]]
        if board is not None:
            assign_free_addresses(node.ports, board, exclude_node_id=node.id)

    apply_preset_extras(node, preset, board)


def apply_preset_extras(node, preset: dict, board=None):
    """VPN и межсетевой экран из пресета (без портов и состава узла)."""
    # VPN-сервер
    vpn_srv = preset.get("vpn_server")
    if vpn_srv:
        node.vpn_server_enabled = vpn_srv.get("enabled", False)
        ips = vpn_srv.get("tunnel_ip", "")
        if ips and board is not None:
            ips = free_tunnel_address(ips, board, exclude_node_id=node.id)
        node.vpn_server_tunnel_ips = [ips] if ips else []
        node.vpn_server_port = vpn_srv.get("port")
        node.vpn_server_protocol = vpn_srv.get("protocol", "WireGuard")
        node.vpn_server_remote_network = vpn_srv.get("remote_network", "")
        node.vpn_server_remote_mask = vpn_srv.get("remote_mask", "")

    # VPN-клиент
    vpn_cli = preset.get("vpn_client")
    if vpn_cli:
        node.vpn_client_enabled = vpn_cli.get("enabled", False)
        node.vpn_client_server_ip = vpn_cli.get("server_ip", "")
        node.vpn_client_port = vpn_cli.get("port")
        tunnel = vpn_cli.get("tunnel_ip", "")
        if tunnel and board is not None:
            tunnel = free_tunnel_address(tunnel, board, exclude_node_id=node.id)
        node.vpn_client_tunnel_ip = tunnel
        node.vpn_client_protocol = vpn_cli.get("protocol", "WireGuard")

    # Фаервол (поддержка нового формата Source → Destination)
    fw = preset.get("firewall")
    if fw:
        node.firewall_enabled = fw.get("enabled", False)
        from models.firewall import FirewallRule
        rules = []
        for r in fw.get("rules", []):
            # from_dict поддерживает оба формата (старый и новый)
            rule = FirewallRule.from_dict(r)
            rules.append(rule.to_dict())
        node.properties["firewall"] = {
            "node_id": node.id,
            "rules": rules,
            "profiles": {},
            "firewall_enabled": node.firewall_enabled,
            "notification_enabled": True,
            "default_policy": fw.get("default_policy", "allow"),
        }


# ===================================================================
# Свободные адреса для новых узлов (пресеты, дублирование)
# ===================================================================

def used_addresses(board, exclude_node_id=None):
    """Занятые на схеме IP портов и MAC (MAC — в нижнем регистре)."""
    ips, macs = set(), set()
    for n in getattr(board, "nodes", []):
        if exclude_node_id is not None and n.id == exclude_node_id:
            continue
        for p in n.ports:
            ip = str(p.get("ip_address", "") or "").strip()
            if ip:
                ips.add(ip)
            mac = str(p.get("mac_address", "") or "").strip().lower()
            if mac:
                macs.add(mac)
    return ips, macs


def used_tunnel_addresses(board, exclude_node_id=None):
    """Туннельные адреса VPN, занятые на схеме."""
    used = set()
    for n in getattr(board, "nodes", []):
        if exclude_node_id is not None and n.id == exclude_node_id:
            continue
        for t in list(getattr(n, "vpn_server_tunnel_ips", []) or []) + [getattr(n, "vpn_client_tunnel_ip", "")]:
            if t:
                used.add(str(t).split("/")[0].strip())
    return used


def free_tunnel_address(ip_with_mask: str, board, exclude_node_id=None, force: bool = False) -> str:
    """Туннельный адрес VPN, свободный на схеме (в той же туннельной сети)."""
    from utils.network_utils import find_free_ip
    if "/" not in str(ip_with_mask):
        return ip_with_mask
    ip, mask = str(ip_with_mask).split("/", 1)
    used = used_tunnel_addresses(board, exclude_node_id)
    if force:
        used.add(ip.strip())
    free = find_free_ip(ip.strip(), mask.strip(), used, keep_if_free=not force)
    return f"{free}/{mask.strip()}" if free else ip_with_mask


def assign_free_addresses(ports, board, exclude_node_id=None, force_new_mac: bool = False):
    """Заменяет занятые на схеме IP и MAC портов свободными.

    IP ищется в той же подсети; порты с одинаковым IP (коммутируемая группа)
    получают одинаковый новый адрес. MAC — случайный локально
    администрируемый unicast.

    Returns:
        Список портов, для которых свободного адреса в подсети не нашлось
        (их IP очищен).
    """
    from utils.network_utils import find_free_ip
    from utils.generators import generate_local_unicast_mac
    used_ips, used_macs = used_addresses(board, exclude_node_id)
    ip_map = {}
    no_room = []
    for port in ports:
        ip = str(port.get("ip_address", "") or "").strip()
        mask = str(port.get("subnet_mask", "") or "").strip()
        if ip:
            if ip not in ip_map:
                if ip in used_ips:
                    new_ip = find_free_ip(ip, mask or "24", used_ips | set(ip_map.values()))
                    ip_map[ip] = new_ip or ""
                    if not new_ip:
                        no_room.append(port.get("name", port.get("port_id", "")))
                else:
                    ip_map[ip] = ip
            port["ip_address"] = ip_map[ip]
            if ip_map[ip]:
                used_ips.add(ip_map[ip])
        mac = str(port.get("mac_address", "") or "").strip()
        if mac and (force_new_mac or mac.lower() in used_macs):
            port["mac_address"] = generate_local_unicast_mac(used_macs, upper=mac.isupper())
        if port.get("mac_address"):
            used_macs.add(str(port["mac_address"]).lower())
    return no_room
