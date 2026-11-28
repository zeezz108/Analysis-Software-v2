"""Регрессионные тесты окон сетевого уровня (нужен дисплей: xvfb-run).

Окна строятся без показа пользователю; messagebox заглушены в helpers,
дополнительно здесь записываются вызовы, чтобы проверять предупреждения.
"""
import unittest
import tkinter as tk
import tkinter.messagebox as mb
from tkinter import ttk

import customtkinter as ctk

from helpers import build_test_board, new_board  # noqa: F401
from test_net import make_node, make_port, cable, by_name  # noqa: F401

from models.node import Node, VirtualMachine
from models.firewall import FirewallManager, FirewallRule

MESSAGES = []


def _record(kind, ret=None):
    def f(*args, **kwargs):
        MESSAGES.append((kind, args[:2]))
        return ret
    return f


_ROOT = None


def setUpModule():
    global _ROOT
    mb.showerror = _record("error")
    mb.showwarning = _record("warning")
    mb.showinfo = _record("info")
    mb.askyesno = _record("ask", True)
    _ROOT = ctk.CTk()
    _ROOT.withdraw()


def tearDownModule():
    try:
        _ROOT.destroy()
    except Exception:
        pass


def _close(dialog):
    try:
        dialog.dialog.destroy()
    except Exception:
        pass


class TestFirewallDialogs(unittest.TestCase):

    def _node(self):
        board, z = new_board()
        return board, make_node(board, z, "V", "ARM", [("192.168.1.30", "24")])

    def test_c7_rule_dialog_rejects_bad_values(self):
        from dialogs.firewall_dialog import FirewallRuleDialog
        board, node = self._node()
        bad_sets = [
            dict(src="10.0.0.0/abc"), dict(dst="300.1.1.1"), dict(src="10.0.0.0/255.0.255.0"),
            dict(proto="tcp", dports="99999"), dict(proto="tcp", dports="80,abc"),
            dict(proto="icmp", dports="80"),
        ]
        for values in bad_sets:
            d = FirewallRuleDialog(_ROOT, node)
            d.source_var.set(values.get("src", "any"))
            d.destination_var.set(values.get("dst", "any"))
            d.protocol_rule_var.set(values.get("proto", "any"))
            d.destination_port_var.set(values.get("dports", ""))
            MESSAGES.clear()
            d.save_rule()
            self.assertIsNone(d.result, values)
            self.assertTrue(any(k == "error" for k, _ in MESSAGES), values)
            _close(d)

        d = FirewallRuleDialog(_ROOT, node)
        d.source_var.set("192.168.1.0/24")
        d.destination_var.set("10.0.0.5")
        d.protocol_rule_var.set("tcp")
        d.destination_port_var.set("22, 80-90")
        d.save_rule()
        self.assertIsNotNone(d.result)
        self.assertEqual(d.result.source_address, "192.168.1.0/24")

    def test_c6_default_policy_in_dialog_and_saved(self):
        from dialogs.firewall_dialog import FirewallDialog
        board, node = self._node()
        manager = FirewallManager(node.id)
        d = FirewallDialog(_ROOT, node, manager)
        self.assertEqual(d.policy_var.get(), "allow")
        d.policy_var.set("block")
        d.on_policy_changed()
        self.assertEqual(manager.default_policy, "block")
        _close(d)
        data = manager.to_dict()
        self.assertEqual(data["default_policy"], "block")
        self.assertEqual(FirewallManager.from_dict(data).default_policy, "block")
        # старые схемы без ключа — «разрешать»
        self.assertEqual(FirewallManager.from_dict({"rules": []}).default_policy, "allow")

    def test_i4_firewall_tree_has_own_style_with_rowheight(self):
        from dialogs.firewall_dialog import FirewallDialog
        from utils.theme import sp
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview", background="#123456")
        board, node = self._node()
        d = FirewallDialog(_ROOT, node, FirewallManager(node.id))
        self.assertEqual(str(d.rules_tree.cget("style")), "FirewallRules.Treeview")
        self.assertEqual(int(style.lookup("FirewallRules.Treeview", "rowheight")), sp(26))
        self.assertEqual(style.lookup("Treeview", "background"), "#123456")
        _close(d)


class TestVMDialogs(unittest.TestCase):

    def _creation(self, vm=None):
        from dialogs.vm_dialog import VMCreationDialog
        d = VMCreationDialog.__new__(VMCreationDialog)
        d.vm = vm
        d.port_vars = {}
        d.ports_list_frame = ctk.CTkFrame(_ROOT)
        return d

    def test_c12_removing_interface_keeps_entered_values(self):
        d = self._creation()
        d.display_ports()
        d.add_vm_port()
        d.port_vars["vm_eth_1"]["mac"].set("00:11:22:33:44:55")
        d.port_vars["vm_eth_1"]["ip"].set("10.0.0.5")
        d.port_vars["vm_eth_1"]["mask"].set("24")
        d.remove_vm_port("vm_eth_2")
        self.assertEqual(sorted(d.port_vars), ["vm_eth_1"])
        self.assertEqual(d.port_vars["vm_eth_1"]["ip"].get(), "10.0.0.5")
        self.assertEqual(d.port_vars["vm_eth_1"]["mac"].get(), "00:11:22:33:44:55")

    def test_c12_removed_interface_does_not_come_back_when_editing(self):
        vm = VirtualMachine(vm_id="v", name="vm", ports=[
            {"port_id": "vm_eth_1", "name": "eth1", "mac_address": "00:11:22:33:44:55",
             "ip_address": "", "subnet_mask": ""},
            {"port_id": "vm_eth_2", "name": "eth2", "mac_address": "00:11:22:33:44:56",
             "ip_address": "", "subnet_mask": ""}])
        d = self._creation(vm)
        d.display_ports()
        d.remove_vm_port("vm_eth_2")
        self.assertEqual(sorted(d.port_vars), ["vm_eth_1"])
        d.remove_vm_port("vm_eth_1")
        self.assertEqual(sorted(d.port_vars), [])

    def test_i4_vm_tree_has_own_style_with_rowheight(self):
        from dialogs.vm_dialog import VMManagementDialog
        from utils.theme import sp
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview", background="#654321")
        board, z = new_board()
        vs = make_node(board, z, "VS", "VirtualizationServer", [("192.168.1.5", "24")])
        d = VMManagementDialog(_ROOT, vs)
        self.assertEqual(str(d.tree.cget("style")), "VMList.Treeview")
        self.assertEqual(int(style.lookup("VMList.Treeview", "rowheight")), sp(26))
        self.assertEqual(style.lookup("Treeview", "background"), "#654321")
        _close(d)


class TestLinkDialog(unittest.TestCase):

    def test_k10_wifi_link_with_underscored_port_ids(self):
        from dialogs.link_dialog import LinkPortSelectionDialog
        board, z = new_board()
        ap = make_node(board, z, "AP", "Router", [("192.168.1.1", "24")])
        cl = make_node(board, z, "CL", "Laptop", [])
        # id портов в формате NodeCreationDialog: f"wifi_{i}_{uuid8}"
        ap.ports.append(make_port("wifi", 1, "192.168.1.1", "24", pid="wifi_1_a1b2c3d4", wifi_role="ap"))
        cl.ports.append(make_port("wifi", 1, "192.168.1.50", "24", pid="wifi_1_e5f6a7b8", wifi_role="client"))
        d = LinkPortSelectionDialog(_ROOT, ap, cl)
        d.connection_type.set("wifi")
        d.on_connection_type_changed()
        MESSAGES.clear()
        d.create_link()
        self.assertEqual(d.result, {"type": "wifi", "ap_node_id": "AP", "ap_port_id": "wifi_1_a1b2c3d4",
                                    "client_node_id": "CL", "client_port_id": "wifi_1_e5f6a7b8"})
        self.assertIsNotNone(board.add_link("AP", "CL", d.result))
        _close(d)

    def test_i12_link_dialog_offers_busy_access_point(self):
        from dialogs.link_dialog import LinkPortSelectionDialog
        board, z = new_board()
        ap = make_node(board, z, "AP", "Router", [("192.168.1.1", "24")])
        ap.ports.append(make_port("wifi", 1, "192.168.1.1", "24", pid="wifi_1_ap", wifi_role="ap"))
        c1 = make_node(board, z, "C1", "Laptop", [])
        c1.ports.append(make_port("wifi", 1, "192.168.1.51", "24", pid="wifi_1_c1", wifi_role="client"))
        c2 = make_node(board, z, "C2", "Laptop", [])
        c2.ports.append(make_port("wifi", 1, "192.168.1.52", "24", pid="wifi_1_c2", wifi_role="client"))
        board.add_link("AP", "C1", {"type": "wifi", "ap_node_id": "AP", "ap_port_id": "wifi_1_ap",
                                    "client_node_id": "C1", "client_port_id": "wifi_1_c1"})
        d = LinkPortSelectionDialog(_ROOT, ap, c2)
        self.assertTrue(d.can_create_wifi_connection())
        d.connection_type.set("wifi")
        d.on_connection_type_changed()
        d.create_link()
        self.assertIsNotNone(d.result)
        self.assertIsNotNone(board.add_link("AP", "C2", d.result))
        _close(d)


class TestRoutingDialogs(unittest.TestCase):

    def _host(self):
        board, z = new_board()
        return make_node(board, z, "H", "ARM", [("192.168.1.10", "24")])

    def _try(self, dest, mask, gw, rtype="static"):
        from dialogs.routing_dialog import RouteEditDialog
        d = RouteEditDialog(_ROOT, self.host)
        d.route_type_var.set(rtype)
        d._apply_route_type_state()
        d.dest_var.set(dest)
        d.mask_var.set(mask)
        d.gw_var.set(gw)
        MESSAGES.clear()
        d.save_route()
        result = d.result
        _close(d)
        return result

    def setUp(self):
        self.host = self._host()

    def test_c11_rejects_non_contiguous_mask_and_leading_zeros(self):
        self.assertIsNone(self._try("10.20.0.0", "255.0.255.0", "192.168.1.1"))
        self.assertTrue(any(k == "error" for k, _ in MESSAGES))
        self.assertIsNone(self._try("192.168.01.0", "24", "192.168.1.1"))
        self.assertIsNone(self._try("10.20.0.0", "16", "192.168.001.1"))
        ok = self._try("10.20.0.0", "255.255.0.0", "192.168.1.1")
        self.assertIsNotNone(ok)
        self.assertEqual((ok.destination, ok.netmask), ("10.20.0.0", "16"))

    def test_c11_gateway_checks(self):
        # шлюз — собственный адрес узла
        self.assertIsNone(self._try("10.20.0.0", "16", "192.168.1.10"))
        self.assertTrue(any(k == "error" for k, _ in MESSAGES))
        # шлюз вне подключённых сетей — предупреждение с вопросом
        self._try("10.20.0.0", "16", "172.31.0.1")
        self.assertTrue(any(k == "ask" for k, _ in MESSAGES))
        mb.askyesno = _record("ask", False)
        try:
            self.assertIsNone(self._try("10.20.0.0", "16", "172.31.0.1"))
        finally:
            mb.askyesno = _record("ask", True)
        # нормальный шлюз — без вопросов
        self.assertIsNotNone(self._try("10.20.0.0", "16", "192.168.1.1"))
        self.assertFalse(any(k in ("ask", "error", "warning") for k, _ in MESSAGES))

    def test_i5_router_lan_group_has_one_connected_route(self):
        from dialogs.routing_dialog import RoutingTableDialog
        board = build_test_board()
        router = by_name(board)["Маршрутизатор"]
        d = RoutingTableDialog(_ROOT, router)
        connected = d._get_connected_routes()
        self.assertEqual(sorted((r["destination"], r["cidr"]) for r in connected),
                         [("10.0.0.0", 24), ("192.168.1.0", 24)])
        lan = next(r for r in connected if r["destination"] == "192.168.1.0")
        self.assertEqual(lan["interface"], "ETH2-LAN, ETH3-LAN, ETH4-LAN")
        rows = [d.tree.item(i, "values") for i in d.tree.get_children()]
        self.assertEqual(sum(1 for r in rows if r[0] == "C"), 2)
        _close(d)


class TestVPNDialog(unittest.TestCase):

    def _dialog(self):
        from dialogs.vpn_dialog import VPNConfigDialog
        board = build_test_board()
        node = by_name(board)["АРМ-Офис"]
        return board, node, VPNConfigDialog(_ROOT, node, board)

    def _fill_client(self, d, server_ip="10.8.0.1"):
        d.client_enabled_var.set(True)
        d.on_client_toggle()
        d.client_server_ip.insert(0, server_ip)
        d.client_port.insert(0, "51820")
        d.client_virtual_ip.insert(0, "10.8.0.2")
        d.client_virtual_mask.insert(0, "24")

    def test_i16_server_error_does_not_change_client(self):
        board, node, d = self._dialog()
        before = (node.vpn_client_enabled, node.vpn_client_tunnel_ip, node.vpn_client_server_ip,
                  node.vpn_client_peer_id)
        self._fill_client(d)
        d.server_enabled_var.set(True)
        d.on_server_toggle()
        d.server_virtual_ip.insert(0, "999.1.1.1")
        d.server_virtual_mask.insert(0, "24")
        d.server_port.insert(0, "1194")
        MESSAGES.clear()
        d.save_vpn()
        self.assertIsNone(d.result)
        self.assertEqual((node.vpn_client_enabled, node.vpn_client_tunnel_ip, node.vpn_client_server_ip,
                          node.vpn_client_peer_id), before)
        errors = [args for kind, args in MESSAGES if kind == "error"]
        self.assertEqual(len(errors), 1)
        self.assertIn("VPN-сервер", errors[0][0])
        _close(d)

    def test_i16_client_and_server_errors_differ(self):
        board, node, d = self._dialog()
        self._fill_client(d, server_ip="10.8.0.999")
        MESSAGES.clear()
        d.save_vpn()
        errors = [args for kind, args in MESSAGES if kind == "error"]
        self.assertEqual(len(errors), 1)
        self.assertIn("VPN-клиент", errors[0][0])
        self.assertIn("подключается клиент", errors[0][1])
        _close(d)

    def test_i16_check_connection_does_not_touch_node_before_save(self):
        board, node, d = self._dialog()
        router = by_name(board)["Маршрутизатор"]
        self._fill_client(d)
        d.check_connection()
        self.assertIn(router.name, d.connection_status_var.get())
        self.assertIsNone(node.vpn_client_peer_id)
        _close(d)          # «Отмена»
        self.assertIsNone(node.vpn_client_peer_id)
        self.assertFalse(node.vpn_client_enabled)
        # сохранение применяет привязку
        board, node, d = self._dialog()
        self._fill_client(d)
        d.save_vpn()
        self.assertEqual(node.vpn_client_peer_id, by_name(board)["Маршрутизатор"].id)
        self.assertEqual(node.vpn_client_tunnel_ip, "10.8.0.2/24")


class TestContextMenu(unittest.TestCase):

    def test_i9_no_empty_item_before_reboot(self):
        import types
        from views.context_menus import NodeContextMenuHandler
        board, z = new_board()
        fake = types.SimpleNamespace(root=_ROOT, board=board)
        for ntype in ("Router", "Switch", "ARM", "VirtualizationServer", "Internet"):
            node = make_node(board, board.get_free_zone() if ntype == "Internet" else z,
                             f"N_{ntype}", ntype, [("10.0.0.1", "24")])
            node.virtual_machines = [{"vm_id": "1", "name": "vm"}] if ntype == "VirtualizationServer" else []
            menu = NodeContextMenuHandler.build_menu(fake, node)
            kinds = [menu.type(i) for i in range(menu.index("end") + 1)]
            for a, b in zip(kinds, kinds[1:]):
                self.assertFalse(a == b == "separator", f"{ntype}: два разделителя подряд")
            self.assertNotEqual(kinds[-1], "separator", ntype)
            self.assertNotEqual(kinds[0], "separator", ntype)
            if ntype in ("Router", "Switch"):
                labels = [menu.entrycget(i, "label") for i in range(len(kinds)) if kinds[i] != "separator"]
                self.assertIn("🔄 Перезагрузить", labels)
            menu.destroy()


class _StubSource:
    """Источник компонентов без базы: все списки пустые."""
    def __getattr__(self, name):
        return lambda *a, **k: []


class TestNodeDialog(unittest.TestCase):

    def setUp(self):
        import dialogs.node_dialog as nd
        self.nd = nd
        self._orig_source = nd.ComponentSource
        nd.ComponentSource = _StubSource

    def tearDown(self):
        self.nd.ComponentSource = self._orig_source

    def _open(self, board, node_type_ru, node=None):
        d = self.nd.NodeCreationDialog(_ROOT, board, node_type_ru, existing_node=node)
        d.loading_active = False
        d.destroy_loading_and_create_widgets()
        return d

    def test_k7_edit_keeps_firewall_rules_and_other_properties(self):
        board = build_test_board()
        router = by_name(board)["Маршрутизатор"]
        router.properties["virtualization_type"] = "hypervisor"
        router.properties["security_passport_cache"] = {"x": 1}
        rules = [dict(r) for r in router.properties["firewall"]["rules"]]
        hardware = list(router.properties["hardware"])
        software = list(router.properties["software"])
        d = self._open(board, "Маршрутизатор", router)
        d._show_tab("network")
        d.create_node()
        self.assertIs(d.result, router)
        self.assertEqual(router.properties["firewall"]["rules"], rules)
        self.assertEqual(router.properties.get("virtualization_type"), "hypervisor")
        self.assertEqual(router.properties["hardware"], hardware)
        self.assertEqual(router.properties["software"], software)
        # ничего не менялось — кеш паспорта остаётся
        self.assertEqual(router.properties.get("security_passport_cache"), {"x": 1})

    def test_k7_edit_by_helper_without_full_window(self):
        # как в отчёте: окно правки открыли и сразу сохранили
        board = build_test_board()
        router = by_name(board)["Маршрутизатор"]
        d = self.nd.NodeCreationDialog.__new__(self.nd.NodeCreationDialog)
        d.parent = _ROOT
        d.board = board
        d.preselected_type = "Маршрутизатор"
        d.existing_node = router
        d.is_edit_mode = True
        d.zone_var = tk.StringVar(value=router.zone.id)
        d.node_name_var = tk.StringVar(value=router.name)
        d.port_vars = {}
        d.wifi_role_vars = {}
        d.current_ports = [p.copy() for p in router.ports]
        d.current_node_type_key = "Router"
        d.dialog = ctk.CTkToplevel(_ROOT)
        d.create_node()
        self.assertEqual(len(router.properties["firewall"]["rules"]), 2)
        self.assertTrue(router.properties["hardware"])

    def test_i1_edit_window_recognises_preset_components(self):
        board = build_test_board()
        router = by_name(board)["Маршрутизатор"]
        d = self._open(board, "Маршрутизатор", router)
        labels = {k: v.cget("text") for k, v in d._config_labels.items()}
        self.assertEqual(labels["router_platform"], "Intel Atom C3558")
        self.assertEqual(labels["cisco_ios"], "Cisco IOS 15.9")
        self.assertEqual(d.router_platform_var.get(), "Intel Atom C3558||intel|atom_c3558|")
        _close(d)
        arm = by_name(board)["АРМ-Офис"]
        d = self._open(board, "АРМ", arm)
        labels = {k: v.cget("text") for k, v in d._config_labels.items()}
        self.assertEqual(labels["processor"], "Intel Core I7-12700K")
        self.assertEqual(labels["os"], "Microsoft Windows 10 21h2")
        self.assertIn("Google Chrome", labels["app_software"])
        _close(d)

    def test_i1_changed_value_saved_with_tab_prefix(self):
        board = build_test_board()
        router = by_name(board)["Маршрутизатор"]
        d = self._open(board, "Маршрутизатор", router)
        d.router_platform_var.set("Cisco Isr 4331||cisco|isr_4331|")
        d.create_node()
        self.assertEqual(router.properties["hardware"], ["Платформа: Cisco Isr 4331||cisco|isr_4331|"])
        self.assertEqual(router.properties["software"], ["ОС: Cisco IOS 15.9||cisco|ios|15.9"])

    def test_i15_preset_in_window_applies_vpn_firewall_and_free_addresses(self):
        board = build_test_board()
        old_router = by_name(board)["Маршрутизатор"]
        d = self._open(board, "Маршрутизатор")
        d._on_preset_selected("Маршрутизатор Cisco")
        d.create_node()
        node = d.result
        self.assertIsNotNone(node)
        self.assertTrue(node.firewall_enabled)
        self.assertEqual(len(node.properties["firewall"]["rules"]), 2)
        ports = {p["port_id"] for p in node.ports}
        self.assertTrue(all(r["interface"] in ports or r["interface"] == "all"
                            for r in node.properties["firewall"]["rules"]))
        self.assertTrue(node.vpn_server_enabled)
        self.assertNotEqual(node.vpn_server_tunnel_ips, old_router.vpn_server_tunnel_ips)
        old_ips = {p["ip_address"] for p in old_router.ports}
        old_macs = {p["mac_address"].lower() for p in old_router.ports}
        self.assertFalse({p["ip_address"] for p in node.ports} & old_ips)
        self.assertFalse({p["mac_address"].lower() for p in node.ports} & old_macs)
        self.assertEqual(node.properties["hardware"], ["Процессор: Intel Atom C3558||intel|atom_c3558|"])

    def test_i15_switch_window_has_no_presets(self):
        board = build_test_board()
        d = self._open(board, "Коммутатор")
        self.assertFalse(getattr(d, "_presets_data", {}))
        _close(d)


if __name__ == "__main__":
    unittest.main()
