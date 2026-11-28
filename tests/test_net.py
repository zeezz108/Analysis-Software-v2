"""Регрессионные тесты сетевого уровня: матрица связности, экран, VPN,
модели узла/зоны/связи, валидаторы.

Запуск из корня проекта:
    xvfb-run -a python3.12 -m unittest discover -s tests -v
"""
import os
import unittest
import uuid

from helpers import ROOT, build_test_board, load_board, new_board  # noqa: F401

from models.node import Node
from models.firewall import FirewallRule
from models.connectivity_matrix import ConnectivityMatrix, ConnectivityStatus as S


# ----------------------------------------------------------------------
# Помощники для сборки небольших схем
# ----------------------------------------------------------------------

def make_port(ptype="ethernet", n=1, ip="", mask="", pid=None, wifi_role=None, mac=None):
    pid = pid or f"{ptype}_{n}_{uuid.uuid4().hex[:8]}"
    p = {"port_id": pid, "port_type": ptype, "port_number": n,
         "name": {"ethernet": f"ETH{n}", "pon": f"PON{n}", "wifi": f"WiFi{n}"}.get(ptype, f"USB{n}"),
         "ip_address": ip, "mac_address": mac or "02:00:00:00:%02x:%02x" % (n, hash(pid) & 0xFF),
         "subnet_mask": mask, "vlan_id": None, "vlan_mode": "untagged",
         "connected_to": None, "connected_port": None}
    if ptype == "wifi":
        p.update({"wifi_role": wifi_role, "connected_clients": [], "connected_to_ap": None})
    return p


def make_node(board, zone, name, ntype, ips=(), free_zone=False):
    """ips: список (ip, маска); ("", "") — порт без IP."""
    z = board.get_free_zone() if free_zone else zone
    node = Node(id=name, type=ntype, name=name, zone=z, position=(100, 100))
    for i, (ip, mask) in enumerate(ips):
        node.ports.append(make_port("ethernet", i + 1, ip, mask))
    board.add_node(node)
    return node


def free_eth(node):
    for p in node.ports:
        if p["port_type"] == "ethernet" and p.get("connected_to") is None:
            return p["port_id"]
    node.add_port("ethernet")
    return node.ports[-1]["port_id"]


def cable(board, a, b, pa=None, pb=None):
    link = board.add_link(a.id, b.id, {"type": "p2p", "port_a": pa or free_eth(a),
                                       "port_b": pb or free_eth(b)})
    assert link is not None, f"кабель {a.name}—{b.name} не создан"
    return link


def set_fw(node, rules, enabled=True, policy=None):
    node.firewall_enabled = enabled
    data = {"node_id": node.id, "rules": [FirewallRule(**r).to_dict() for r in rules],
            "profiles": {}, "firewall_enabled": enabled, "notification_enabled": True}
    if policy:
        data["default_policy"] = policy
    node.properties["firewall"] = data


def st(m, a, b):
    return m.matrix[(a.id, b.id)].status


def by_name(board):
    return {n.name: n for n in board.nodes}


# ======================================================================
# К6. Матрица связности учитывает IP-адресацию и маршрутизацию
# ======================================================================

class TestMatrixTestBoard(unittest.TestCase):
    """Тестовая схема должна давать прежний результат."""

    def test_k6_test_board_result_unchanged(self):
        board = build_test_board()
        m = ConnectivityMatrix(board)
        counts = {}
        for c in m.matrix.values():
            counts[c.status] = counts.get(c.status, 0) + 1
        self.assertEqual(len(m.matrix), 20)
        self.assertEqual(counts.get(S.DIRECT), 8)
        self.assertEqual(counts.get(S.ROUTED), 9)
        self.assertEqual(counts.get(S.BLOCKED), 3)
        N = by_name(board)
        for lan in ("АРМ-Офис", "АРМ-Разработчик", "Сервер"):
            self.assertEqual(st(m, N["Интернет"], N[lan]), S.BLOCKED)
            self.assertEqual(st(m, N[lan], N["Интернет"]), S.ROUTED)
            self.assertTrue(m.can_communicate(N[lan].id, N["Интернет"].id)[0])
            self.assertFalse(m.can_communicate(N["Интернет"].id, N[lan].id)[0])
        self.assertEqual(st(m, N["АРМ-Офис"], N["Сервер"]), S.ROUTED)
        self.assertIn("Маршрутизатор", m.matrix[(N["АРМ-Офис"].id, N["Сервер"].id)].reason)

    def test_k6_real_scheme_ports_from_other_subnets(self):
        path = os.path.join(ROOT, "schemes", "схема тест.json")
        board = load_board(path)
        m = ConnectivityMatrix(board)
        N = by_name(board)
        router = N["Маршрутизатор"]
        for arm in ("АРМ1", "АРМ-Офис"):
            self.assertEqual(st(m, N[arm], router), S.NONE, arm)
            self.assertEqual(st(m, router, N[arm]), S.NONE, arm)
        self.assertEqual(st(m, N["АРМ1"], N["АРМ-Офис"]), S.NONE)
        # WAN маршрутизатора подключён к «Интернету» напрямую
        self.assertEqual(st(m, N["Интернет1"], router), S.DIRECT)


class TestMatrixAddressing(unittest.TestCase):

    def test_k6_cable_between_different_subnets_is_not_link(self):
        board, z = new_board()
        r = make_node(board, z, "R", "Router", [("172.16.0.1", "24")])
        x = make_node(board, z, "X", "ARM", [("10.5.5.5", "24")])
        cable(board, r, x)
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, r, x), S.NONE)
        self.assertEqual(st(m, x, r), S.NONE)

    def test_k6_switch_requires_same_subnet(self):
        board, z = new_board()
        sw = make_node(board, z, "SW", "Switch", [("", "")] * 3)
        a = make_node(board, z, "A", "ARM", [("192.168.1.10", "24")])
        c = make_node(board, z, "C", "ARM", [("192.168.1.20", "24")])
        b = make_node(board, z, "B", "ARM", [("192.168.2.10", "24")])
        for n in (a, c, b):
            cable(board, n, sw)
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, a, c), S.ROUTED)
        self.assertEqual(m.matrix[("A", "C")].path_nodes, ["A", "SW", "C"])
        self.assertEqual(st(m, a, b), S.NONE)
        self.assertEqual(st(m, b, c), S.NONE)

    def test_k6_node_without_ip_has_no_l3(self):
        board, z = new_board()
        sw = make_node(board, z, "SW", "Switch", [("", "")] * 3)
        a = make_node(board, z, "A", "ARM", [("192.168.1.10", "24")])
        q = make_node(board, z, "Q", "ARM", [("", "")])
        cable(board, a, sw)
        cable(board, q, sw)
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, a, q), S.NONE)
        self.assertEqual(st(m, q, a), S.NONE)
        self.assertEqual(st(m, a, sw), S.NONE)

    def test_k6_router_without_interface_in_subnet(self):
        board, z = new_board()
        r = make_node(board, z, "R", "Router",
                      [("192.168.1.1", "24"), ("192.168.2.1", "24"), ("172.16.0.1", "24")])
        a = make_node(board, z, "A", "ARM", [("192.168.1.10", "24")])
        b = make_node(board, z, "B", "ARM", [("192.168.2.10", "24")])
        x = make_node(board, z, "X", "ARM", [("10.5.5.5", "24")])
        cable(board, a, r, pb=r.ports[0]["port_id"])
        cable(board, b, r, pb=r.ports[1]["port_id"])
        cable(board, x, r, pb=r.ports[2]["port_id"])
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, a, b), S.ROUTED)
        self.assertEqual(st(m, a, x), S.NONE)

    def _chain(self, routes):
        board, z = new_board()
        a = make_node(board, z, "A", "ARM", [("192.168.1.10", "24")])
        r1 = make_node(board, z, "R1", "Router", [("192.168.1.1", "24"), ("10.0.0.1", "30")])
        r2 = make_node(board, z, "R2", "Router", [("10.0.0.2", "30"), ("192.168.2.1", "24")])
        b = make_node(board, z, "B", "ARM", [("192.168.2.10", "24")])
        cable(board, a, r1, pb=r1.ports[0]["port_id"])
        cable(board, r1, r2, pa=r1.ports[1]["port_id"], pb=r2.ports[0]["port_id"])
        cable(board, r2, b, pa=r2.ports[1]["port_id"])
        if "r1" in routes:
            r1.routing_table = [{"route_id": "1", "destination": "192.168.2.0", "netmask": "24",
                                 "gateway": "10.0.0.2", "interface": "ETH2", "metric": 1}]
        if "r2" in routes:
            r2.routing_table = [{"route_id": "2", "destination": "192.168.1.0", "netmask": "24",
                                 "gateway": "10.0.0.1", "interface": "ETH1", "metric": 1}]
        return board, a, b

    def test_k6_transit_router_needs_route(self):
        board, a, b = self._chain(())
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, a, b), S.NONE)
        board, a, b = self._chain(("r1", "r2"))
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, a, b), S.ROUTED)
        self.assertEqual(m.matrix[("A", "B")].path_nodes, ["A", "R1", "R2", "B"])

    def test_k6_matrix_is_directed(self):
        # Маршрут есть только у R1: A → B доходит, обратного маршрута нет
        board, a, b = self._chain(("r1",))
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, a, b), S.ROUTED)
        self.assertEqual(st(m, b, a), S.NONE)
        self.assertTrue(m.can_communicate("A", "B")[0])
        self.assertFalse(m.can_communicate("B", "A")[0])

    def test_k6_routing_table_does_not_replace_cable(self):
        board, z = new_board()
        r = make_node(board, z, "R", "Router", [("192.168.1.1", "24"), ("192.168.2.1", "24")])
        a = make_node(board, z, "A", "ARM", [("192.168.1.10", "24")])
        cable(board, a, r, pb=r.ports[0]["port_id"])
        iso = make_node(board, z, "ISO", "ARM", [("192.168.1.50", "24")])
        iso.routing_table = [{"route_id": "d", "destination": "0.0.0.0", "netmask": "0",
                              "gateway": "192.168.1.1", "interface": "ETH1", "metric": 10}]
        iso2 = make_node(board, z, "ISO2", "ARM", [("10.9.9.9", "24")])
        iso2.routing_table = [{"route_id": "s", "destination": "0.0.0.0", "netmask": "0",
                               "gateway": "0.0.0.0", "interface": "ETH1", "metric": 1}]
        m = ConnectivityMatrix(board)
        for t in (r, a, iso2):
            self.assertEqual(st(m, iso, t), S.NONE)
            self.assertEqual(st(m, t, iso), S.NONE)
        # шлюз 0.0.0.0 не делает узел «прямо связанным» со всеми
        for t in (r, a, iso):
            self.assertEqual(st(m, iso2, t), S.NONE)

    def test_k6_gateway_outside_connected_subnet_is_ignored(self):
        board, z = new_board()
        sw = make_node(board, z, "SW", "Switch", [("", "")] * 4)
        a = make_node(board, z, "A", "ARM", [("192.168.1.10", "24")])
        g1 = make_node(board, z, "GW1", "Router", [("192.168.1.1", "24")])
        make_node(board, z, "FAR", "Router", [("172.31.0.1", "24")])
        d = make_node(board, z, "D", "Server", [("10.1.2.3", "24")])
        for n in (a, g1):
            cable(board, n, sw)
        a.routing_table = [{"route_id": "x", "destination": "10.1.2.0", "netmask": "24",
                            "gateway": "172.31.0.1", "interface": "ETH1", "metric": 5}]
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, a, d), S.NONE)
        self.assertNotIn("FAR", m.matrix[("A", "D")].path_nodes)

    def test_k6_gateway_not_found_is_not_route(self):
        board, z = new_board()
        a = make_node(board, z, "A", "ARM", [("192.168.1.10", "24")])
        r = make_node(board, z, "R", "Router", [("192.168.1.1", "24"), ("10.1.2.1", "24")])
        d = make_node(board, z, "D", "Server", [("10.1.2.3", "24")])
        cable(board, r, d, pa=r.ports[1]["port_id"])
        # A не подключён, шлюз в таблице есть, но физически его нет
        a.routing_table = [{"route_id": "x", "destination": "10.1.2.0", "netmask": "24",
                            "gateway": "192.168.1.1", "interface": "ETH1", "metric": 5}]
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, a, d), S.NONE)
        self.assertIn("192.168.1.1", m.matrix[("A", "D")].reason)

    def test_k6_lpm_then_metric(self):
        board, z = new_board()
        sw = make_node(board, z, "SW", "Switch", [("", "")] * 3)
        a = make_node(board, z, "A", "ARM", [("192.168.1.10", "24")])
        g1 = make_node(board, z, "GW1", "Router", [("192.168.1.1", "24"), ("10.1.2.1", "24")])
        g2 = make_node(board, z, "GW2", "Router", [("192.168.1.2", "24"), ("10.1.2.2", "24")])
        d = make_node(board, z, "D", "Server", [("10.1.2.3", "24")])
        for n in (a, g1, g2):
            cable(board, n, sw)
        sw2 = make_node(board, z, "SW2", "Switch", [("", "")] * 3)
        for n in (g1, g2, d):
            cable(board, n, sw2)
        a.routing_table = [
            {"route_id": "x", "destination": "10.1.2.0", "netmask": "24", "gateway": "192.168.1.1",
             "interface": "ETH1", "metric": 20},
            {"route_id": "y", "destination": "10.1.2.0", "netmask": "24", "gateway": "192.168.1.2",
             "interface": "ETH1", "metric": 5},
            {"route_id": "z", "destination": "0.0.0.0", "netmask": "0", "gateway": "192.168.1.1",
             "interface": "ETH1", "metric": 1},
        ]
        m = ConnectivityMatrix(board)
        c = m.matrix[("A", "D")]
        self.assertEqual(c.status, S.ROUTED)
        # путь проходит через коммутаторы и выбранный по метрике шлюз
        self.assertEqual(c.path_nodes, ["A", "SW", "GW2", "SW2", "D"])

    def test_k6_internet_transit_only_public(self):
        board, z = new_board()
        inet = make_node(board, z, "INET", "Internet", [("", "")] * 3, free_zone=True)
        r1 = make_node(board, z, "R1", "Router", [("192.168.1.1", "24"), ("1.1.1.1", "24")])
        r2 = make_node(board, z, "R2", "Router", [("192.168.1.1", "24"), ("2.2.2.2", "24")])
        a = make_node(board, z, "A", "ARM", [("192.168.1.10", "24")])
        b = make_node(board, z, "B", "Laptop", [("192.168.1.20", "24")])
        c = make_node(board, z, "C", "Laptop", [("5.5.5.5", "24")])
        cable(board, a, r1, pb=r1.ports[0]["port_id"])
        cable(board, r1, inet, pa=r1.ports[1]["port_id"])
        cable(board, b, r2, pb=r2.ports[0]["port_id"])
        cable(board, r2, inet, pa=r2.ports[1]["port_id"])
        cable(board, c, inet)
        m = ConnectivityMatrix(board)
        # частный адрес за другим маршрутизатором через Интернет недостижим
        self.assertEqual(st(m, a, b), S.NONE)
        self.assertEqual(st(m, c, a), S.NONE)
        # публичные адреса через Интернет достижимы
        self.assertEqual(st(m, c, r1), S.ROUTED)
        self.assertEqual(m.matrix[("C", "R1")].path_nodes, ["C", "INET", "R1"])
        # из LAN наружу — через маршрутизатор и провайдера
        self.assertEqual(st(m, a, c), S.ROUTED)
        self.assertEqual(st(m, a, inet), S.ROUTED)

    def test_i13_reverse_reason_lists_transit_in_path_order(self):
        board, z = new_board()
        a = make_node(board, z, "A", "ARM", [("192.168.1.10", "24")])
        s1 = make_node(board, z, "SW1", "Switch", [("", "")] * 2)
        s2 = make_node(board, z, "SW2", "Switch", [("", "")] * 2)
        c = make_node(board, z, "C", "ARM", [("192.168.1.20", "24")])
        cable(board, a, s1)
        cable(board, s1, s2)
        cable(board, s2, c)
        m = ConnectivityMatrix(board)
        self.assertEqual(m.matrix[("A", "C")].reason, "через SW1 → SW2")
        self.assertEqual(m.matrix[("C", "A")].reason, "через SW2 → SW1")
        self.assertEqual(m.matrix[("C", "A")].path_nodes, ["C", "SW2", "SW1", "A"])

    def test_i13_report_label_depends_on_transit(self):
        from views.canvas_view import connectivity_status_label
        board, z = new_board()
        a = make_node(board, z, "A", "ARM", [("192.168.1.10", "24")])
        sw = make_node(board, z, "SW", "Switch", [("", "")] * 2)
        c = make_node(board, z, "C", "ARM", [("192.168.1.20", "24")])
        cable(board, a, sw)
        cable(board, sw, c)
        m = ConnectivityMatrix(board)
        nodes = {n.id: n for n in board.nodes}
        self.assertEqual(connectivity_status_label(m.matrix[("A", "C")], nodes)[0], "Через коммутатор")
        tb = build_test_board()
        m = ConnectivityMatrix(tb)
        nodes = {n.id: n for n in tb.nodes}
        N = by_name(tb)
        self.assertEqual(connectivity_status_label(m.matrix[(N["АРМ-Офис"].id, N["Интернет"].id)], nodes)[0],
                         "Через маршрутизатор")


# ======================================================================
# С2–С5. Межсетевой экран в матрице
# ======================================================================

class TestMatrixFirewall(unittest.TestCase):

    def base(self):
        board, z = new_board()
        r = make_node(board, z, "R", "Router", [("192.168.1.1", "24"), ("192.168.2.1", "24")])
        a = make_node(board, z, "A", "ARM", [("192.168.1.10", "24")])
        s = make_node(board, z, "S", "Server", [("192.168.2.20", "24")])
        cable(board, a, r, pb=r.ports[0]["port_id"])
        cable(board, s, r, pb=r.ports[1]["port_id"])
        return board, r, a, s

    def test_c2_protocol_rule_is_partial_restriction(self):
        board, r, a, s = self.base()
        set_fw(r, [dict(name="block SSH", action="block", protocol="tcp", destination_ports="22")])
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, a, s), S.ROUTED)
        self.assertIn("ограничено правилом «block SSH»", m.matrix[("A", "S")].reason)
        set_fw(r, [dict(name="block ICMP", action="block", protocol="icmp")])
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, a, s), S.ROUTED)
        set_fw(r, [dict(name="block all", action="block")])
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, a, s), S.BLOCKED)
        # «разрешить только HTTP, остальное запретить» — связь частичная, не полная блокировка
        set_fw(r, [dict(name="web", action="allow", protocol="tcp", destination_ports="80"),
                   dict(name="deny", action="block")])
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, a, s), S.ROUTED)
        self.assertIn("пропускает только", m.matrix[("A", "S")].reason)

    def test_c3_interface_rule_for_node_behind_switch(self):
        board, z = new_board()
        r = make_node(board, z, "R", "Router", [("192.168.1.1", "24"), ("10.0.0.2", "24")])
        sw = make_node(board, z, "SW", "Switch", [("", "")] * 3)
        a = make_node(board, z, "A", "ARM", [("192.168.1.10", "24")])
        inet = make_node(board, z, "INET", "Internet", [("10.0.0.1", "24")], free_zone=True)
        cable(board, a, sw)
        cable(board, sw, r, pb=r.ports[0]["port_id"])
        cable(board, r, inet, pa=r.ports[1]["port_id"])
        set_fw(r, [dict(name="block LAN", action="block", interface=r.ports[0]["port_id"])])
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, a, inet), S.BLOCKED)
        # правило на LAN-порту не касается трафика Интернет → маршрутизатор (WAN)
        self.assertEqual(st(m, inet, r), S.DIRECT)

    def test_c3_interface_rule_for_node_behind_internet(self):
        board, z = new_board()
        inet = make_node(board, z, "INET", "Internet", [("", "")] * 2, free_zone=True)
        r = make_node(board, z, "R", "Router", [("1.1.1.1", "24"), ("192.168.1.1", "24")])
        c = make_node(board, z, "C", "Laptop", [("5.5.5.5", "24")])
        cable(board, r, inet, pa=r.ports[0]["port_id"])
        cable(board, c, inet)
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, c, r), S.ROUTED)
        # правило на WAN-порту: источник не сосед по кабелю, а узел за Интернетом
        set_fw(r, [dict(name="block WAN", action="block", interface=r.ports[0]["port_id"])])
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, c, r), S.BLOCKED)

    def test_c3_interface_rule_on_wifi_port(self):
        board, z = new_board()
        r = make_node(board, z, "R", "Router", [("10.0.0.2", "24")])
        r.ports.append(make_port("wifi", 1, "192.168.5.1", "24", pid="wap", wifi_role="ap"))
        inet = make_node(board, z, "INET", "Internet", [("10.0.0.1", "24")], free_zone=True)
        cable(board, r, inet, pa=r.ports[0]["port_id"])
        lap = make_node(board, z, "L", "Laptop", [])
        lap.ports.append(make_port("wifi", 1, "192.168.5.50", "24", pid="wcl", wifi_role="client"))
        self.assertIsNotNone(board.add_link("R", "L", {"type": "wifi", "ap_node_id": "R", "ap_port_id": "wap",
                                                       "client_node_id": "L", "client_port_id": "wcl"}))
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, lap, inet), S.ROUTED)
        set_fw(r, [dict(name="block Wi-Fi", action="block", interface="wap")])
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, lap, inet), S.BLOCKED)

    def test_c4_no_block_by_neighbourhood(self):
        board, z = new_board()
        x = make_node(board, z, "X", "ARM", [("192.168.1.10", "24"), ("192.168.1.11", "24")])
        y = make_node(board, z, "Y", "ARM", [("192.168.1.20", "24"), ("192.168.1.21", "24")])
        f = make_node(board, z, "F", "Router", [("192.168.1.1", "24"), ("192.168.1.2", "24")])
        cable(board, x, y)
        cable(board, x, f)
        cable(board, y, f)
        set_fw(f, [dict(name="block all", action="block")])
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, x, y), S.DIRECT)
        self.assertNotIn("F", m.matrix[("X", "Y")].path_nodes)

    def test_c5_source_ip_is_egress_interface(self):
        board, r, a, s = self.base()
        # Экран на S запрещает трафик от второго адреса маршрутизатора — R выходит к S именно с него
        set_fw(s, [dict(name="no router", action="block", source_address="192.168.2.1")])
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, r, s), S.BLOCKED)

    def test_c5_all_destination_addresses_are_checked(self):
        board, r, a, s = self.base()
        set_fw(r, [dict(name="protect mgmt", action="block", destination_address="192.168.2.1")])
        m = ConnectivityMatrix(board)
        # к маршрутизатору можно обратиться по другому адресу, но закрытый адрес виден в описании
        self.assertIn("192.168.2.1", m.matrix[("S", "R")].reason)
        set_fw(r, [dict(name="protect all", action="block", destination_address="192.168.2.1"),
                   dict(name="protect lan", action="block", destination_address="192.168.1.1")])
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, s, r), S.BLOCKED)

    def test_c6_default_policy_block(self):
        board, r, a, s = self.base()
        set_fw(r, [dict(name="allow A->S", action="allow", source_address="192.168.1.10",
                        destination_address="192.168.2.20")], policy="block")
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, a, s), S.ROUTED)
        self.assertEqual(st(m, s, a), S.BLOCKED)
        self.assertIn("политикой по умолчанию", m.matrix[("S", "A")].reason)
        # по умолчанию — «разрешать», как в старых схемах
        set_fw(r, [dict(name="allow A->S", action="allow", source_address="192.168.1.10",
                        destination_address="192.168.2.20")])
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, s, a), S.ROUTED)

    def test_c7_rule_with_typo_matches_nothing(self):
        board, r, a, s = self.base()
        for bad in ("10.0.0.0/abc", "10.0.0.0/255.255.255.O", "192.168.1.0/255.0.255.0"):
            set_fw(r, [dict(name="typo", action="block", source_address=bad)])
            m = ConnectivityMatrix(board)
            self.assertEqual(st(m, a, s), S.ROUTED, bad)
        set_fw(r, [dict(name="mask", action="block", source_address="192.168.1.0/255.255.255.0")])
        self.assertEqual(st(ConnectivityMatrix(board), a, s), S.BLOCKED)


# ======================================================================
# С8. VPN
# ======================================================================

class TestMatrixVPN(unittest.TestCase):

    def setup(self, link_client=True):
        """C(ноутбук, 5.5.5.5) — INET — R(VPN-сервер, WAN 1.1.1.1, LAN 192.168.1.1) — A(192.168.1.10)"""
        board, z = new_board()
        inet = make_node(board, z, "INET", "Internet", [("", "")] * 2, free_zone=True)
        r = make_node(board, z, "R", "Router", [("1.1.1.1", "24"), ("192.168.1.1", "24")])
        a = make_node(board, z, "A", "ARM", [("192.168.1.10", "24")])
        c = make_node(board, z, "C", "Laptop", [("5.5.5.5", "24")])
        cable(board, r, inet, pa=r.ports[0]["port_id"])
        cable(board, a, r, pb=r.ports[1]["port_id"])
        if link_client:
            cable(board, c, inet)
        r.vpn_server_enabled = True
        r.vpn_server_tunnel_ips = ["10.8.0.1/24"]
        r.vpn_server_port = 51820
        r.vpn_server_protocol = "WireGuard"
        r.vpn_server_remote_network = "192.168.1.0"
        r.vpn_server_remote_mask = "24"
        c.vpn_client_enabled = True
        c.vpn_client_peer_id = r.id
        c.vpn_client_server_ip = "10.8.0.1"
        c.vpn_client_port = 51820
        c.vpn_client_tunnel_ip = "10.8.0.2/24"
        c.vpn_client_protocol = "WireGuard"
        return board, inet, r, a, c

    def test_c8_tunnel_requires_matching_settings(self):
        board, inet, r, a, c = self.setup()
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, c, r), S.VPN)
        self.assertEqual(st(m, r, c), S.VPN)
        cases = [
            ("протокол", lambda r, c: setattr(r, "vpn_server_protocol", "OpenVPN (UDP)")),
            ("порт", lambda r, c: setattr(r, "vpn_server_port", 1194)),
            ("подсеть", lambda r, c: setattr(c, "vpn_client_tunnel_ip", "172.20.0.2/24")),
            ("тот же IP", lambda r, c: setattr(c, "vpn_client_tunnel_ip", "10.8.0.1/24")),
            ("адрес сервера", lambda r, c: setattr(r, "vpn_server_tunnel_ips", ["10.9.0.1/24"])),
        ]
        for title, change in cases:
            board, inet, r, a, c = self.setup()
            change(r, c)
            m = ConnectivityMatrix(board)
            self.assertNotEqual(st(m, c, r), S.VPN, title)
            self.assertIn("VPN-туннель не установлен", m.matrix[("C", "R")].reason, title)

    def test_c8_tunnel_requires_physical_path(self):
        board, inet, r, a, c = self.setup(link_client=False)
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, c, r), S.NONE)

    def test_c8_access_to_server_network(self):
        board, inet, r, a, c = self.setup()
        # экран как в пресете: из WAN в LAN нельзя; туннель приходит не через WAN-порт
        r.firewall_enabled = True
        r.properties["firewall"] = {"rules": [FirewallRule(
            name="block WAN->LAN", action="block", destination_address="192.168.1.0/24",
            interface=r.ports[0]["port_id"]).to_dict()]}
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, c, a), S.VPN)
        self.assertEqual(m.matrix[("C", "A")].path_nodes, ["C", "R", "A"])
        self.assertEqual(st(m, a, c), S.VPN)
        # без VPN частный адрес за NAT из Интернета недостижим
        c.vpn_client_enabled = False
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, c, a), S.NONE)

    def test_c8_firewall_blocks_tunnel_port(self):
        board, inet, r, a, c = self.setup()
        set_fw(r, [dict(name="no wg", action="block", protocol="udp", destination_ports="51820")])
        m = ConnectivityMatrix(board)
        # туннель не поднимается, но прочий трафик до сервера идёт (ограничение частичное)
        self.assertEqual(st(m, c, r), S.ROUTED)
        self.assertIn("VPN-туннель не установлен", m.matrix[("C", "R")].reason)


# ======================================================================
# И10, С7. Валидаторы и сетевые расчёты
# ======================================================================

class TestValidators(unittest.TestCase):

    def test_i10_validate_ip_strict(self):
        from utils.validators import validate_ip
        good = ["192.168.1.1", "0.0.0.0", "255.255.255.255", "10.0.0.1"]
        bad = ["256.1.1.1", "1.2.3", "1.2.3.4.5", "", " 192.168.1.1", "192.168.1.1 ",
               "192.168.1.1\n", "192.168.01.1", "010.0.0.1", "١٩٢.١٦٨.١.١"]
        for s in good:
            self.assertTrue(validate_ip(s), s)
        for s in bad:
            self.assertFalse(validate_ip(s), repr(s))

    def test_i10_validate_mask_strict(self):
        from utils.validators import validate_mask
        for s in ("0", "24", "32"):
            self.assertTrue(validate_mask(s), s)
        for s in ("33", "-1", "abc", "", " 24", "24 ", "+24", "-0", "255.255.255.0", "٢٤", "24\n", "024"):
            self.assertFalse(validate_mask(s), repr(s))

    def test_i10_validate_mac_separators(self):
        from utils.validators import validate_mac
        for s in ("00:11:22:33:44:55", "00-11-22-33-44-55", "0011.2233.4455", "aa:BB:cc:DD:ee:FF"):
            self.assertTrue(validate_mac(s), s)
        for s in ("00:11:22:33:44", "00:11-22:33-44:55", "00:11:22:33:44:55\n", "GG:11:22:33:44:55",
                  "00:11:22:33:44:5", "0011.2233.4455\n"):
            self.assertFalse(validate_mac(s), repr(s))

    def test_i10_network_size(self):
        from utils.network_utils import get_network_size
        self.assertEqual(get_network_size("24"), 254)
        self.assertEqual(get_network_size("30"), 2)
        self.assertEqual(get_network_size("31"), 2)
        self.assertEqual(get_network_size("32"), 1)
        self.assertEqual(get_network_size("255.255.255.255"), 1)
        self.assertEqual(get_network_size("abc"), 0)

    def test_c7_network_utils_do_not_turn_garbage_into_zero_prefix(self):
        from utils.network_utils import decimal_mask_to_cidr, is_ip_in_network, calculate_network
        self.assertEqual(decimal_mask_to_cidr("255.255.255.0"), 24)
        self.assertEqual(decimal_mask_to_cidr("0.0.0.0"), 0)
        for bad in ("255.0.255.0", "0.0.0.255", "255.255.255.256", "abc", "255.255.255.O"):
            self.assertIsNone(decimal_mask_to_cidr(bad), bad)
            self.assertFalse(is_ip_in_network("10.1.2.3", "10.0.0.0", bad), bad)
        self.assertFalse(is_ip_in_network("10.1.2.3", "10.0.0.0", "٨"))
        self.assertTrue(is_ip_in_network("10.1.2.3", "10.0.0.0", "8"))
        self.assertTrue(is_ip_in_network("10.0.0.1", "10.0.0.0", "255.255.255.0"))
        self.assertEqual(calculate_network("192.168.1.101", "31"), "192.168.1.100")

    def test_c7_cidr_and_ports_validation(self):
        from utils.validators import validate_cidr_network, validate_ports_list, validate_address_or_network
        self.assertTrue(validate_cidr_network("192.168.1.0/24"))
        self.assertTrue(validate_cidr_network("192.168.1.0/255.255.255.0"))
        for bad in ("10.0.0.0/abc", "192.168.1.0/33", "300.1.1.1/24", "10.0.0.0/255.0.255.0", "10.0.0.0"):
            self.assertFalse(validate_cidr_network(bad), bad)
        self.assertTrue(validate_ports_list("80,443,1000-2000"))
        for bad in ("80,,443", "0", "99999", "abc", "80,abc", "2000-1000"):
            self.assertFalse(validate_ports_list(bad), bad)
        self.assertTrue(validate_address_or_network("any"))
        self.assertTrue(validate_address_or_network("10.1.1.1"))
        self.assertFalse(validate_address_or_network("300.1.1.1"))


# ======================================================================
# С1, С9, И11, И12, И14. Модели схемы
# ======================================================================

class TestBoardModel(unittest.TestCase):

    def test_c1_remove_node_frees_neighbour_ports(self):
        board = build_test_board()
        N = by_name(board)
        router, arm = N["Маршрутизатор"], N["АРМ-Офис"]
        lan_port = next(p for p in router.ports if p.get("connected_to") == arm.id)
        board.remove_node(arm.id)
        ids = {n.id for n in board.nodes}
        dangling = [(n.name, p["name"]) for n in board.nodes for p in n.ports
                    if p.get("connected_to") and p["connected_to"] not in ids]
        self.assertEqual(dangling, [])
        self.assertIsNone(lan_port.get("connected_port"))
        self.assertIn(lan_port["port_id"], [p["port_id"] for p in router.get_free_ports("ethernet")])
        new = make_node(board, router.zone, "NEW", "ARM", [("192.168.1.12", "24")])
        self.assertIsNotNone(board.add_link(router.id, new.id, {
            "type": "p2p", "port_a": lan_port["port_id"], "port_b": new.ports[0]["port_id"]}))

    def test_c1_remove_zone_frees_internet_port(self):
        board = build_test_board()
        N = by_name(board)
        inet = N["Интернет"]
        board.remove_zone(N["Маршрутизатор"].zone.id)
        self.assertEqual([p.get("connected_to") for p in inet.ports], [None] * len(inet.ports))
        self.assertEqual([p.get("connected_port") for p in inet.ports], [None] * len(inet.ports))

    def _wifi_board(self):
        board, z = new_board()
        ap = make_node(board, z, "AP", "Router", [("192.168.1.1", "24")])
        ap.ports.append(make_port("wifi", 1, "192.168.1.1", "24", pid="wifi_1_ap", wifi_role="ap"))
        clients = []
        for i in (1, 2):
            c = make_node(board, z, f"C{i}", "Laptop", [])
            c.ports.append(make_port("wifi", 1, f"192.168.1.5{i}", "24", pid=f"wifi_1_c{i}", wifi_role="client"))
            clients.append(c)
        return board, ap, clients

    def _wifi_link(self, board, ap, client):
        return board.add_link(ap.id, client.id, {
            "type": "wifi", "ap_node_id": ap.id, "ap_port_id": "wifi_1_ap",
            "client_node_id": client.id, "client_port_id": client.ports[-1]["port_id"]})

    def test_i12_access_point_serves_several_clients(self):
        board, ap, (c1, c2) = self._wifi_board()
        self.assertIsNotNone(self._wifi_link(board, ap, c1))
        self.assertIsNotNone(self._wifi_link(board, ap, c2))
        ap_port = ap.ports[-1]
        self.assertEqual(sorted(c["node_id"] for c in ap_port["connected_clients"]), ["C1", "C2"])
        m = ConnectivityMatrix(board)
        self.assertEqual(st(m, c1, c2), S.ROUTED)
        # клиент не подключается ко второй точке повторно
        self.assertIsNone(self._wifi_link(board, ap, c1))

    def test_c1_i12_removing_wifi_client_keeps_other_clients(self):
        board, ap, (c1, c2) = self._wifi_board()
        self._wifi_link(board, ap, c1)
        self._wifi_link(board, ap, c2)
        board.remove_node("C1")
        self.assertEqual([c["node_id"] for c in ap.ports[-1]["connected_clients"]], ["C2"])
        board.remove_link_between_nodes("AP", "C2")
        self.assertEqual(ap.ports[-1]["connected_clients"], [])
        self.assertIsNone(c2.ports[-1]["connected_to_ap"])

    def test_c1_remove_vpn_server_clears_client_reference(self):
        board = build_test_board()
        N = by_name(board)
        arm, router = N["АРМ-Офис"], N["Маршрутизатор"]
        arm.vpn_client_enabled = True
        arm.vpn_client_peer_id = router.id
        arm.vpn_client_peer_ip = "10.8.0.1"
        board.remove_node(router.id)
        self.assertIsNone(arm.vpn_client_peer_id)
        self.assertEqual(arm.vpn_client_peer_ip, "")

    def test_c1_load_repairs_dangling_ports(self):
        import json
        from models.zone import Board
        board = build_test_board()
        N = by_name(board)
        data = json.loads(json.dumps(board.to_dict(), ensure_ascii=False))
        arm_id = N["АРМ-Офис"].id
        # как в старых файлах: узел удалён, а порт маршрутизатора «помнит» его
        data["nodes"] = [n for n in data["nodes"] if n["id"] != arm_id]
        data["links"] = [l for l in data["links"] if arm_id not in (l["a_id"], l["b_id"])]
        stray = next(n for n in data["nodes"] if n["name"] == "Сервер")
        router_id = N["Маршрутизатор"].id
        extra = dict(stray["ports"][0], port_id="eth_extra", name="ETH2",
                     connected_to=router_id, connected_port="eth_lan9")   # занят, но связи нет
        stray["ports"].append(extra)
        stray["ports"][0]["connected_to"] = "нет-такого-узла"   # связь есть, ссылка испорчена
        loaded = Board()
        loaded.load_from_dict(data)
        ids = {n.id for n in loaded.nodes}
        linked = {(l.a.id, l.ports_connected.get("a")) for l in loaded.links} | \
                 {(l.b.id, l.ports_connected.get("b")) for l in loaded.links}
        for n in loaded.nodes:
            for p in n.ports:
                if p.get("connected_to"):
                    self.assertIn(p["connected_to"], ids)
                    self.assertIn((n.id, p["port_id"]), linked)
        # корректные связи не тронуты
        self.assertEqual(len(loaded.links), 3)
        srv = next(n for n in loaded.nodes if n.name == "Сервер")
        self.assertEqual(srv.ports[0]["connected_to"], router_id)
        self.assertIsNone(srv.ports[1]["connected_to"])
        self.assertIsNone(srv.ports[1]["connected_port"])
        router = loaded.find_node(router_id)
        self.assertTrue(any(p["port_id"] == "eth_lan1_preset" for p in router.get_free_ports("ethernet")))

    def test_c9_vpn_fields_survive_save_and_load(self):
        import json
        from models.zone import Board
        board = build_test_board()
        N = by_name(board)
        arm, router = N["АРМ-Офис"], N["Маршрутизатор"]
        arm.vpn_client_enabled = True
        arm.vpn_client_peer_id = router.id
        arm.vpn_client_server_ip = "10.8.0.1"
        arm.vpn_client_port = 51820
        arm.vpn_client_tunnel_ip = "10.8.0.2/24"
        loaded = Board()
        loaded.load_from_dict(json.loads(json.dumps(board.to_dict(), ensure_ascii=False)))
        a2, r2 = loaded.find_node(arm.id), loaded.find_node(router.id)
        self.assertEqual(a2.vpn_client_server_ip, "10.8.0.1")
        self.assertEqual(a2.vpn_client_port, 51820)
        self.assertEqual(r2.vpn_server_port, 51820)
        self.assertEqual(st(ConnectivityMatrix(loaded), a2, r2), S.VPN)

    def test_i11_second_cable_between_same_nodes(self):
        board, z = new_board()
        x = make_node(board, z, "X", "Router", [("10.0.0.1", "30"), ("10.0.0.5", "30")])
        y = make_node(board, z, "Y", "Router", [("10.0.0.2", "30"), ("10.0.0.6", "30")])
        l1 = board.add_link("X", "Y", {"type": "p2p", "port_a": x.ports[0]["port_id"],
                                       "port_b": y.ports[0]["port_id"]})
        l2 = board.add_link("X", "Y", {"type": "p2p", "port_a": x.ports[1]["port_id"],
                                       "port_b": y.ports[1]["port_id"]})
        self.assertIsNotNone(l1)
        self.assertIsNotNone(l2)
        self.assertEqual(len(board.links), 2)
        # занятый порт — отказ (с сообщением, см. models/zone.py)
        self.assertIsNone(board.add_link("X", "Y", {"type": "p2p", "port_a": x.ports[0]["port_id"],
                                                    "port_b": y.ports[1]["port_id"]}))

    def test_i14_zone_numbers_do_not_repeat(self):
        from models.zone import Board, Zone
        b = Board()
        z1 = Zone(id="z1", name="", zone_subtype="ТИМ1 - ЛВС",
                  zone_number=b.get_next_zone_number("ТИМ1 - ЛВС"), x=0, y=0, width=200, height=200)
        b.add_zone(z1)
        z2 = Zone(id="z2", name="", zone_subtype="ТИМ1 - ЛВС",
                  zone_number=b.get_next_zone_number("ТИМ1 - ЛВС"), x=300, y=0, width=200, height=200)
        b.add_zone(z2)
        b.remove_zone("z1")
        z3 = Zone(id="z3", name="", zone_subtype="ТИМ1 - ЛВС",
                  zone_number=b.get_next_zone_number("ТИМ1 - ЛВС"), x=600, y=0, width=200, height=200)
        b.add_zone(z3)
        labels = [z.get_display_text() for z in b.get_tim_zones()]
        self.assertEqual(len(set(labels)), len(labels))
        z4 = Zone(id="z4", name="", zone_subtype="ТИМ1 - ЛВС",
                  zone_number=b.get_next_zone_number("ТИМ1 - ЛВС"), x=900, y=0, width=200, height=200)
        b.add_zone(z4)
        labels = [z.get_display_text() for z in b.get_tim_zones()]
        self.assertEqual(len(set(labels)), len(labels))


# ======================================================================
# С10, И15. Дублирование узла и пресеты
# ======================================================================

class TestDuplicateAndPresets(unittest.TestCase):

    def _dup(self, board, node):
        import types
        from views.canvas_view import CanvasView
        fake = types.SimpleNamespace(board=board, redraw=lambda: None,
                                     selected_node_id=None, selected_zone_id=None)
        before = {n.id for n in board.nodes}
        CanvasView.duplicate_node(fake, node)
        return next(n for n in board.nodes if n.id not in before)

    def test_c10_duplicate_router(self):
        import ipaddress
        board = build_test_board()
        N = by_name(board)
        router = N["Маршрутизатор"]
        router.routing_table = [{"route_id": "r1", "destination": "0.0.0.0", "netmask": "0",
                                 "gateway": "10.0.0.1", "interface": "ETH1-WAN", "metric": 10}]
        dup = self._dup(board, router)
        self.assertFalse({p["port_id"] for p in dup.ports} & {p["port_id"] for p in router.ports})
        self.assertEqual([p.get("connected_port") for p in dup.ports], [None] * len(dup.ports))
        self.assertEqual([p.get("connected_to") for p in dup.ports], [None] * len(dup.ports))
        self.assertEqual(dup.routing_table, router.routing_table)
        rules = dup.properties["firewall"]["rules"]
        iface_rules = [r["interface"] for r in rules if r.get("interface") not in ("all", None)]
        self.assertTrue(iface_rules)
        dup_ports = {p["port_id"] for p in dup.ports}
        self.assertTrue(all(i in dup_ports for i in iface_rules))
        self.assertEqual(dup.properties["firewall"]["node_id"], dup.id)
        self.assertNotEqual(dup.vpn_server_tunnel_ips, router.vpn_server_tunnel_ips)
        self.assertEqual(dup.vpn_server_remote_network, router.vpn_server_remote_network)
        self.assertEqual(dup.vpn_server_remote_mask, router.vpn_server_remote_mask)
        used = {p["ip_address"] for n in board.nodes if n is not dup for p in n.ports if p.get("ip_address")}
        for p in dup.ports:
            self.assertNotIn(p["ip_address"], used)
        # LAN-группа копии — по-прежнему один адрес на три порта
        self.assertEqual(len({p["ip_address"] for p in dup.ports[1:]}), 1)
        for orig, copy_ in zip(router.ports, dup.ports):
            self.assertIn(ipaddress.IPv4Address(copy_["ip_address"]),
                          ipaddress.IPv4Network(f"{orig['ip_address']}/{orig['subnet_mask']}", strict=False))
            first = int(copy_["mac_address"].split(":")[0], 16)
            self.assertEqual(first & 1, 0)       # индивидуальный (не групповой)
            self.assertEqual(first & 2, 2)       # локально администрируемый

    def test_c10_duplicate_keeps_subnet_and_vm(self):
        import ipaddress
        board, z = new_board()
        p30 = make_node(board, z, "P2P", "Router", [("10.0.0.1", "30")])
        for _ in range(3):
            d = self._dup(board, p30)
            ip = d.ports[0]["ip_address"]
            if ip:
                self.assertIn(ipaddress.IPv4Address(ip), ipaddress.IPv4Network("10.0.0.0/30"))
        ips = [p["ip_address"] for n in board.nodes for p in n.ports if p["ip_address"]]
        self.assertEqual(len(ips), len(set(ips)))   # /30 исчерпана — повторов нет
        vs = make_node(board, z, "VS", "VirtualizationServer", [("192.168.5.2", "24")])
        vs.virtual_machines = [{"vm_id": "vm1", "name": "web", "os": "Ubuntu", "software": [], "ports": []}]
        vs.physical_port_count = 1
        d = self._dup(board, vs)
        self.assertEqual(len(d.virtual_machines), 1)
        self.assertEqual(d.physical_port_count, 1)

    def test_c10_duplicate_vpn_client_gets_free_tunnel_ip(self):
        board = build_test_board()
        N = by_name(board)
        arm, router = N["АРМ-Офис"], N["Маршрутизатор"]
        arm.vpn_client_enabled = True
        arm.vpn_client_peer_id = router.id
        arm.vpn_client_server_ip = "10.8.0.1"
        arm.vpn_client_port = 51820
        arm.vpn_client_tunnel_ip = "10.8.0.2/24"
        d = self._dup(board, arm)
        self.assertTrue(d.vpn_client_tunnel_ip.startswith("10.8.0."))
        self.assertNotIn(d.vpn_client_tunnel_ip.split("/")[0], ("10.8.0.1", "10.8.0.2"))

    def test_i15_switch_has_no_router_presets(self):
        from config.presets import get_presets_for_type
        self.assertEqual(get_presets_for_type("Коммутатор"), [])
        self.assertTrue(get_presets_for_type("Маршрутизатор"))

    def test_i15_preset_twice_gives_free_ip_and_mac(self):
        from config.presets import PRESET_ARM_OFFICE, apply_preset
        board, z = new_board()
        nodes = []
        for i in range(3):
            n = Node(id=f"A{i}", type="ARM", name=f"A{i}", zone=z, position=(0, 0))
            apply_preset(n, PRESET_ARM_OFFICE, board=board)
            board.add_node(n)
            nodes.append(n)
        ips = [n.ports[0]["ip_address"] for n in nodes]
        macs = [n.ports[0]["mac_address"].lower() for n in nodes]
        self.assertEqual(len(set(ips)), 3)
        self.assertEqual(len(set(macs)), 3)
        self.assertEqual(ips[0], "192.168.1.10")


if __name__ == "__main__":
    unittest.main()
