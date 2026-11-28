"""Отбор CVE по уровню модели УБИ: utils/level_filter.py (У3).

Новые случаи — исправленные ошибки, прежние правильные — не сломаны.
"""

import unittest

import tests.helpers  # noqa: F401 — пути проекта

from utils.level_filter import component_search_tokens, filter_cves_by_level

WIN_OS = "ОС: Microsoft Windows 10 21h2||microsoft|windows_10|21h2"


def passes(level, name, description, cwe=""):
    cve = {"cve_id": "X", "description": description, "cwe_id": cwe, "cvss_v3": 7.0}
    return bool(filter_cves_by_level([cve], level, name))


class TestFixedCases(unittest.TestCase):
    def test_u3a_mac_address_does_not_catch_mac_os_x(self):
        self.assertNotIn("mac", component_search_tokens("MAC-адрес"))
        self.assertFalse(passes(
            "z", "MAC-адрес",
            "Stack-based buffer overflow in CoolType.dll in Adobe Reader and Acrobat 9.x "
            "before 9.4 on Windows and Mac OS X, allows remote attackers to execute code",
            "CWE-787"))
        self.assertTrue(passes("z", "MAC-адрес",
                               "The device allows MAC address spoofing via crafted ARP replies",
                               "CWE-290"))

    def test_u3b_stop_word_excludes_samba_from_tcp(self):
        self.assertFalse(passes(
            "t", "TCP", "Samba smbd listening on TCP port 445 allows remote code execution",
            "CWE-787"))

    def test_u3c_windows_kernel_cves_reach_os_row(self):
        # level_code_for() даёт строке ОС прикладной «q» — профиль должен смениться
        for description, cwe in (("Windows Kernel Elevation of Privilege Vulnerability", "CWE-416"),
                                 ("Win32k Elevation of Privilege Vulnerability", "CWE-20"),
                                 ("Windows Print Spooler Elevation of Privilege Vulnerability",
                                  "CWE-59")):
            self.assertTrue(passes("q", WIN_OS, description, cwe), description)
        # Прикладные программы того же вендора в строку ОС не идут
        self.assertFalse(passes("q", WIN_OS, "Microsoft Word Security Feature Bypass "
                                             "Vulnerability", "CWE-20"))

    def test_u3d_ssh_synonyms(self):
        self.assertTrue(passes("q", "SSH-клиент",
                               "scp in OpenSSH through 8.3p1 allows command injection in the "
                               "scp.c toremote function", "CWE-78"))
        self.assertTrue(passes("q", "SSH-клиент",
                               "The client in OpenSSH before 7.2 mishandles failed cookie "
                               "generation for untrusted X11 forwarding", "CWE-264"))
        # Уязвимость сервера (sshd) — не в строке клиента, но в строке сервера
        sshd = ("A signal handler race condition was found in OpenSSH's server (sshd)")
        self.assertFalse(passes("q", "SSH-клиент", sshd, "CWE-362"))
        self.assertTrue(passes("q", "SSH-сервер", sshd, "CWE-362"))

    def test_ieee_standard_synonyms(self):
        self.assertTrue(passes("f", "IEEE 802.11", "Windows Wi-Fi Driver Remote Code "
                                                   "Execution Vulnerability", "CWE-122"))
        self.assertFalse(passes("f", "IEEE 802.11", "Windows Bluetooth Driver Elevation of "
                                                    "Privilege Vulnerability"))

    def test_tls_on_windows_is_secure_channel(self):
        self.assertTrue(passes("r", "SSL/TLS", "Windows Secure Channel Denial of Service "
                                               "Vulnerability", "CWE-125"))


class TestPreviouslyCorrect(unittest.TestCase):
    def test_tcpdump_not_in_tcp(self):
        self.assertFalse(passes("t", "TCP", "Buffer overflow in tcpdump print-bgp.c", "CWE-120"))

    def test_windows_tcpip_in_tcp(self):
        self.assertTrue(passes("t", "TCP", "Windows TCP/IP Denial of Service Vulnerability",
                               "CWE-400"))

    def test_ipv6_cve_not_in_ipv4(self):
        self.assertFalse(passes("l", "IPv4", "Windows TCP/IP Remote Code Execution "
                                             "Vulnerability in IPv6 packet processing"))

    def test_heartbleed_in_ssl_tls(self):
        self.assertTrue(passes(
            "r", "SSL/TLS", "The (1) TLS and (2) DTLS implementations in OpenSSL 1.0.1 before "
            "1.0.1g do not properly handle Heartbeat Extension packets", "CWE-125"))

    def test_arp_spoofing_in_arp(self):
        self.assertTrue(passes("z", "ARP", "ARP cache poisoning (ARP spoofing) allows "
                                           "man-in-the-middle", "CWE-290"))

    def test_mod_isapi_not_in_http_session(self):
        self.assertFalse(passes("d", "HTTPУС", "Apache HTTP Server mod_isapi on Windows does "
                                               "not ensure request processing is complete"))

    def test_port_token_not_inside_transport(self):
        self.assertNotIn("port", component_search_tokens("Транспортный модуль"))


if __name__ == "__main__":
    unittest.main()
