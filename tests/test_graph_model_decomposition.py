"""Состав узла (NodeDecomposition): находки Г1, Г2, Г10, Г11.

Запуск: python -m unittest tests.test_graph_model_decomposition -v
"""
import re
import unittest
from collections import Counter

try:
    from helpers import add_preset_node, new_board
except ImportError:      # запуск как tests.test_graph_model_decomposition
    from tests.helpers import add_preset_node, new_board

from config import presets as P
from models.node import Node
from models.osi_decomposition import NodeDecomposition, OSILevel, level_code_for


def eth(number, ip="10.0.0.10"):
    return {"port_id": f"e{number}", "port_type": "ethernet",
            "port_number": number, "name": f"ETH{number}", "ip_address": ip,
            "mac_address": "aa", "subnet_mask": "24", "connected_to": None,
            "connected_port": None}


def ui_node(zone, node_type, name, hardware, software, ports=None):
    """Узел так, как его сохраняет окно свойств — префиксами из NODE_CONFIG."""
    node = Node(id=f"id-{name}", type=node_type, name=name, zone=zone,
                position=(10, 10))
    node.properties["hardware"] = list(hardware)
    node.properties["software"] = list(software)
    node.ports = ports if ports is not None else [eth(1)]
    return node


def names(decomposition):
    return {c.name for c in decomposition.get_all_components()}


class CompositionPrefixesTest(unittest.TestCase):
    """Г1: ОС и ПО с любым префиксом окна свойств не выпадают из состава."""

    def setUp(self):
        self.board, self.zone = new_board()

    def test_server_os_and_software_with_window_prefixes(self):
        node = ui_node(self.zone, "Server", "Сервер БД", [
            "Процессор: Intel Xeon Gold 6338"], [
            "ОС сервера: Astra Linux SE 1.7", "СУБД: PostgreSQL 15",
            "Веб-сервер: nginx 1.24", "СЗИ: Kaspersky Endpoint Security",
            "Приложение: 1С:Предприятие 8.3"])
        dec = NodeDecomposition(node)
        for item in node.properties["software"]:
            self.assertIn(item, names(dec), f"потерян пункт «{item}»")
        self.assertIn("astra", dec._detect_os())
        os_components = [c for c in dec.get_components_by_level(OSILevel.KERNEL)
                         if c.name.startswith("ОС сервера:")]
        self.assertEqual(len(os_components), 1)
        self.assertEqual(level_code_for(os_components[0]), "q")
        # Файловые системы — по семейству ОС (Astra Linux — Linux)
        self.assertIn("EXT4", names(dec))
        self.assertNotIn("NTFS", names(dec))

    def test_router_switch_and_host_os_prefixes(self):
        cases = [
            ("Router", ["Платформа: Cisco ISR 4331"], ["Cisco IOS: 15.9(3)M"]),
            ("Router", [], ["ОС маршрутизатора: MikroTik RouterOS 7"]),
            ("Switch", [], ["ОС коммутатора: Juniper JunOS 21"]),
            ("VirtualizationServer", ["Процессор: AMD EPYC 7543"],
             ["VMware: ESXi 8.0", "ОС хоста: VMware ESXi",
              "Гостевая ОС: Microsoft Windows 10", "Контейнеризатор: Docker"]),
        ]
        for node_type, hardware, software in cases:
            node = ui_node(self.zone, node_type, f"{node_type}-{software[0]}",
                           hardware, software)
            dec = NodeDecomposition(node)
            for item in hardware + software:
                self.assertIn(item, names(dec), f"{node_type}: потерян «{item}»")
            self.assertTrue(dec._detect_os(), f"{node_type}: ОС не найдена")
            # ОС стоит в ядре, у узла есть подсистемы ОС
            kernel = {c.name for c in dec.get_components_by_level(OSILevel.KERNEL)}
            self.assertIn("Модели разграничения доступа", kernel)

    def test_every_prefix_from_node_config_is_on_scheme(self):
        """Каждая вкладка окна свойств — пункт попадает на схему."""
        from config.node_config import NODE_CONFIG
        groups = ("hardware_tabs", "software_tabs", "hypervisor_tabs",
                  "host_os_tabs", "containerizer_tabs", "guest_os_tabs")
        for node_type, config in NODE_CONFIG.items():
            if node_type == "Internet":
                continue
            hardware, software = [], []
            for group in groups:
                for tab in config.get(group, []) or []:
                    prefix = tab.get("prefix")
                    if not prefix:
                        continue
                    item = f"{prefix}: Test Product {len(hardware) + len(software)}"
                    (hardware if group == "hardware_tabs" else software).append(item)
            software += ["Мышь: Logitech M90", "Клавиатура: Logitech K120",
                         "Принтер: HP LaserJet", "Монитор: Dell P2422H"]
            node = ui_node(self.zone, node_type, f"узел {node_type}",
                           hardware, software)
            dec = NodeDecomposition(node)
            missing = [i for i in hardware + software if i not in names(dec)]
            self.assertEqual(missing, [], f"{node_type}: потеряны {missing}")


class UniqueIdentifiersTest(unittest.TestCase):
    """Г2: уникальные идентификаторы, распознанные виды железа."""

    def setUp(self):
        self.board, self.zone = new_board()

    def test_two_drives_get_instances(self):
        node = ui_node(self.zone, "Server", "Сервер", [
            "Процессор: Intel Xeon", "HDD/SSD: Samsung 870 Evo",
            "HDD/SSD: Seagate Exos X18"], ["ОС сервера: Ubuntu 22.04"])
        dec = NodeDecomposition(node)
        drives = sorted(c.identifier for c in dec.get_all_components()
                        if c.name.startswith("HDD/SSD:"))
        self.assertEqual(drives, ["а8.1", "а8.2"])

    def test_window_hardware_prefixes_recognized(self):
        node = ui_node(self.zone, "Server", "Сервер", [
            "Сетевой адаптер: Intel Ethernet X710",
            "Серверная платформа: Supermicro SYS-1029"], [])
        host = ui_node(self.zone, "VirtualizationServer", "Хост", [
            "ОЗУ: 256 ГБ DDR4", "Сетевая карта: Mellanox CX-5"], [])
        router = ui_node(self.zone, "Router", "Маршрутизатор",
                         ["Платформа: Cisco ISR 4331"], [])
        expected = {
            "Сетевой адаптер: Intel Ethernet X710": "а12.m",
            "Серверная платформа: Supermicro SYS-1029": "а2.m",
            "ОЗУ: 256 ГБ DDR4": "а7.m",
            "Сетевая карта: Mellanox CX-5": "а12.m",
            "Платформа: Cisco ISR 4331": "а2.m",
        }
        for node in (node, host, router):
            dec = NodeDecomposition(node)
            ids = {c.name: c.identifier for c in dec.get_all_components()}
            for item in node.properties["hardware"]:
                self.assertEqual(ids[item], expected[item], item)
            # Обобщённая «Сетевая карта» не дублирует указанный адаптер
            nics = [c for c in dec.get_components_by_level(OSILevel.HARDWARE)
                    if c.identifier.startswith("а12")]
            self.assertLessEqual(len(nics), 1)

    def test_identifiers_unique_everywhere(self):
        board, zone = self.board, self.zone
        nodes = [add_preset_node(board, zone, preset) for preset in (
            P.PRESET_ARM_OFFICE, P.PRESET_ARM_DEVELOPER, P.PRESET_ROUTER,
            P.PRESET_SERVER)]
        nodes.append(ui_node(zone, "Server", "Сервер БД", [
            "Процессор: Intel Xeon Gold 6338", "HDD/SSD: Samsung 870 Evo",
            "HDD/SSD: Seagate Exos X18", "Сетевой адаптер: Intel X710",
            "Серверная платформа: Supermicro", "Неизвестная плата: X",
            "Неизвестная плата: Y"],
            ["ОС сервера: Astra Linux", "Мышь: Logitech M90"],
            [eth(1), eth(2), {"port_id": "u1", "port_type": "usb",
                              "port_number": 1, "name": "USB1"}]))
        for node in nodes:
            comps = NodeDecomposition(node).get_all_components()
            counts = Counter(c.identifier for c in comps)
            dup = {k: v for k, v in counts.items() if v > 1}
            self.assertEqual(dup, {}, f"{node.name}: повторы {dup}")
            self.assertNotIn("", counts, f"{node.name}: пустой идентификатор")
            self.assertNotIn("a", counts, f"{node.name}: безномерное «a»")

    def test_topology_graph_keeps_every_component(self):
        from models.topology_graph import build_topology_graph
        board, zone = self.board, self.zone
        node = ui_node(zone, "Server", "Сервер БД", [
            "Процессор: Intel Xeon Gold 6338", "HDD/SSD: Samsung 870 Evo",
            "HDD/SSD: Seagate Exos X18", "Сетевой адаптер: Intel X710",
            "Серверная платформа: Supermicro SYS-1029"],
            ["ОС сервера: Astra Linux SE 1.7", "СУБД: PostgreSQL 15"],
            [eth(1), eth(2)])
        board.add_node(node)
        graph = build_topology_graph(board)
        components = NodeDecomposition(node).get_all_components()
        self.assertEqual(len(graph.by_node[node.id]), len(components))


class ExtraComponentsTest(unittest.TestCase):
    """Г10: лишние компоненты больше не дорисовываются."""

    def setUp(self):
        self.board, self.zone = new_board()

    def test_no_ica_for_ubuntu(self):
        node = add_preset_node(self.board, self.zone, P.PRESET_ARM_DEVELOPER)
        self.assertIn("Canonical", node.properties["software"][0])
        self.assertNotIn("ICA", names(NodeDecomposition(node)))
        node.properties["software"].append("Приложение: Citrix Workspace")
        self.assertIn("ICA", names(NodeDecomposition(node)))

    def test_no_windows_or_linux_fs_for_cisco_ios(self):
        node = add_preset_node(self.board, self.zone, P.PRESET_ROUTER)
        found = names(NodeDecomposition(node))
        for fs in ("NTFS", "FAT32", "EXT4", "XFS", "Btrfs"):
            self.assertNotIn(fs, found)

    def test_vpn_components_follow_protocol(self):
        node = add_preset_node(self.board, self.zone, P.PRESET_ROUTER)
        node.vpn_server_enabled = True
        node.vpn_server_protocol = "WireGuard"
        found = names(NodeDecomposition(node))
        self.assertIn("WireGuard", found)
        for name in ("IPSec", "L2TP", "MS-CHAPv2"):
            self.assertNotIn(name, found)

        node.vpn_server_protocol = "L2TP/IPSec (устарел)"
        found = names(NodeDecomposition(node))
        for name in ("IPSec", "L2TP", "MS-CHAPv2"):
            self.assertIn(name, found)
        self.assertNotIn("WireGuard", found)

        node.vpn_server_protocol = "IPSec"
        found = names(NodeDecomposition(node))
        self.assertIn("IPSec", found)
        self.assertNotIn("L2TP", found)
        self.assertNotIn("MS-CHAPv2", found)

    def test_no_os_subsystems_without_os(self):
        node = ui_node(self.zone, "Switch", "Коммутатор",
                       ["Платформа: Cisco Catalyst 2960"], [],
                       [eth(1), eth(2)])
        found = names(NodeDecomposition(node))
        for name in ("Модели разграничения доступа",
                     "Подсистема управления файлами",
                     "Подсистема управления процессами",
                     "Пользовательский интерфейс"):
            self.assertNotIn(name, found)


class NumberingTest(unittest.TestCase):
    """Г11: нумерация по эталону — w1, p1, v1, h1; а — железо, h — периферия."""

    def setUp(self):
        self.board, self.zone = new_board()

    def test_kernel_and_user_prefixes(self):
        node = add_preset_node(self.board, self.zone, P.PRESET_ARM_OFFICE)
        dec = NodeDecomposition(node)
        ids = {c.name: c.identifier for c in dec.get_all_components()}
        self.assertEqual(ids["Модели разграничения доступа"], "w1")
        self.assertEqual(ids["Подсистема управления файлами"], "p1")
        self.assertEqual(ids["Подсистема управления процессами"], "v1")
        self.assertTrue(re.fullmatch(r"p1\.\d+", ids["NTFS"]), ids["NTFS"])
        self.assertTrue(ids["Драйвер сетевой карты"].startswith("i"))
        for comp in dec.get_components_by_level(OSILevel.USER):
            self.assertTrue(re.fullmatch(r"h\d+", comp.identifier),
                            comp.identifier)
        # Идентификатор подсистемы ядра начинается с кода её уровня
        for comp in dec.get_components_by_level(OSILevel.KERNEL):
            self.assertTrue(comp.identifier.startswith(level_code_for(comp)),
                            f"{comp.name}: {comp.identifier}")

    def test_threat_graph_level_prefixes(self):
        from models.threat_graph import (GRAPH_LEVEL_CODES, LEVEL_PREFIXES,
                                         GraphLevel)
        self.assertEqual(LEVEL_PREFIXES[GraphLevel.HARDWARE], "а")
        self.assertEqual(LEVEL_PREFIXES[GraphLevel.USER], "h")
        self.assertEqual(GRAPH_LEVEL_CODES[GraphLevel.HARDWARE], "a")
        self.assertEqual(GRAPH_LEVEL_CODES[GraphLevel.USER], "h")


if __name__ == "__main__":
    unittest.main()
