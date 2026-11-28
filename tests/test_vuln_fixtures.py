"""Общие данные для тестов поиска уязвимостей (агент vuln).

Здесь нет тестов — только сборщики маленьких SQLite той же схемы, что
cve_database_v2.db и bdu_fstec.db, и узлов для поиска.

Описания, CVSS, CWE и даты в REAL_CVES — настоящие записи NVD из кеша
паспорта в schemes/схема тест.json (сырые выборки из базы автора).
Привязка к CPE (CPE_MAP) восстановлена по конфигурациям NVD: какие
продукты уязвимы, а какие — лишь платформа (vulnerable = 0). Записи
с номерами CVE-2000-9xxx — синтетические (Cisco IOS и современное ядро
Linux), их описания составлены для тестов.
"""

import os
import sqlite3
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

# Реальные записи NVD (из кеша паспорта)
REAL_CVES = {'CVE-2010-1297': {'cvss_v2': 9.3,
                   'cvss_v3': 7.8,
                   'cvss_v4': None,
                   'cwe_id': 'CWE-787',
                   'published': '2010-06-08',
                   'description': 'Adobe Flash Player before 9.0.277.0 and 10.x before 10.1.53.64; '
                                  'Adobe AIR before 2.0.2.12610; and Adobe Reader and Acrobat 9.x '
                                  'before 9.3.3, and 8.x before 8.2.3 on Windows and Mac OS X, '
                                  'allow remote attackers to execute arbitrary code or cause a '
                                  'denial of service (memory corruption) via crafted SWF content, '
                                  'related to authplay.dll and the ActionScript Virtual Machine 2 '
                                  '(AVM2) newfunction instruction, as exploited in the wild in '
                                  'June 2010.'},
 'CVE-2010-3636': {'cvss_v2': 9.3,
                   'cvss_v3': None,
                   'cvss_v4': None,
                   'cwe_id': 'CWE-264',
                   'published': '2010-11-07',
                   'description': 'Adobe Flash Player before 9.0.289.0 and 10.x before 10.1.102.64 '
                                  'on Windows, Mac OS X, Linux, and Solaris, and 10.1.95.1 on '
                                  'Android, does not properly handle unspecified encodings during '
                                  'the parsing of a cross-domain policy file, which allows remote '
                                  'web servers to bypass intended access restrictions via unknown '
                                  'vectors.'},
 'CVE-2009-3953': {'cvss_v2': 10.0,
                   'cvss_v3': 8.8,
                   'cvss_v4': None,
                   'cwe_id': 'CWE-787',
                   'published': '2010-01-13',
                   'description': 'The U3D implementation in Adobe Reader and Acrobat 9.x before '
                                  '9.3, 8.x before 8.2 on Windows and Mac OS X, and 7.x before '
                                  '7.1.4 allows remote attackers to execute arbitrary code via '
                                  'malformed U3D data in a PDF document, related to a '
                                  'CLODProgressiveMeshDeclaration "array boundary issue," a '
                                  'different vulnerability than CVE-2009-2994.'},
 'CVE-2011-0611': {'cvss_v2': 9.3,
                   'cvss_v3': 8.8,
                   'cvss_v4': None,
                   'cwe_id': 'CWE-843',
                   'published': '2011-04-13',
                   'description': 'Adobe Flash Player before 10.2.154.27 on Windows, Mac OS X, '
                                  'Linux, and Solaris and 10.2.156.12 and earlier on Android; '
                                  'Adobe AIR before 2.6.19140; and Authplay.dll (aka '
                                  'AuthPlayLib.bundle) in Adobe Reader 9.x before 9.4.4 and 10.x '
                                  'through 10.0.1 on Windows, Adobe Reader 9.x before 9.4.4 and '
                                  '10.x before 10.0.3 on Mac OS X, and Adobe Acrobat 9.x before '
                                  '9.4.4 and 10.x before 10.0.3 on Windows and Mac OS X allow '
                                  'remote attackers to execute arbitrary code or cause a denial of '
                                  'service (application crash) via crafted Flash content; as '
                                  'demonstrated by a Microsoft Office document with an embedded '
                                  '.swf file that has a size inconsistency in a "group of included '
                                  'constants," object type confusion, ActionScript that adds '
                                  'custom functions to prototypes, and Date objects; and as '
                                  'exploited in the wild in April 2011.'},
 'CVE-2010-0425': {'cvss_v2': 10.0,
                   'cvss_v3': None,
                   'cvss_v4': None,
                   'cwe_id': '',
                   'published': '2010-03-05',
                   'description': 'modules/arch/win32/mod_isapi.c in mod_isapi in the Apache HTTP '
                                  'Server 2.0.37 through 2.0.63, 2.2.0 through 2.2.14, and 2.3.x '
                                  'before 2.3.7, when running on Windows, does not ensure that '
                                  'request processing is complete before calling isapi_unload for '
                                  'an ISAPI .dll module, which allows remote attackers to execute '
                                  'arbitrary code via unspecified vectors related to a crafted '
                                  'request, a reset packet, and "orphaned callback pointers."'},
 'CVE-2009-0778': {'cvss_v2': 7.1,
                   'cvss_v3': None,
                   'cvss_v4': None,
                   'cwe_id': '',
                   'published': '2009-03-12',
                   'description': 'The icmp_send function in net/ipv4/icmp.c in the Linux kernel '
                                  'before 2.6.25, when configured as a router with a REJECT route, '
                                  'does not properly manage the Protocol Independent Destination '
                                  'Cache (aka DST) in some situations involving transmission of an '
                                  'ICMP Host Unreachable message, which allows remote attackers to '
                                  'cause a denial of service (connectivity outage) by sending a '
                                  'large series of packets to many destination IP addresses within '
                                  'this REJECT route, related to an "rt_cache leak."'},
 'CVE-2023-38149': {'cvss_v2': None,
                    'cvss_v3': 7.5,
                    'cvss_v4': None,
                    'cwe_id': 'CWE-400',
                    'published': '2023-09-12',
                    'description': 'Windows TCP/IP Denial of Service Vulnerability'},
 'CVE-2023-36603': {'cvss_v2': None,
                    'cvss_v3': 7.5,
                    'cvss_v4': None,
                    'cwe_id': 'CWE-476',
                    'published': '2023-10-10',
                    'description': 'Windows TCP/IP Denial of Service Vulnerability'},
 'CVE-2023-23415': {'cvss_v2': None,
                    'cvss_v3': 9.8,
                    'cvss_v4': None,
                    'cwe_id': 'CWE-122',
                    'published': '2023-03-14',
                    'description': 'Internet Control Message Protocol (ICMP) Remote Code Execution '
                                   'Vulnerability'},
 'CVE-2016-3237': {'cvss_v2': 6.8,
                   'cvss_v3': 7.5,
                   'cvss_v4': None,
                   'cwe_id': 'CWE-264',
                   'published': '2016-08-09',
                   'description': 'Kerberos in Microsoft Windows Vista SP2; Windows Server 2008 '
                                  'SP2 and R2 SP1; Windows 7 SP1; Windows 8.1; Windows Server 2012 '
                                  'Gold and R2; Windows RT 8.1; and Windows 10 Gold, 1511, and '
                                  '1607 allows man-in-the-middle attackers to bypass '
                                  'authentication via vectors related to a fallback to NTLM '
                                  'authentication during a domain account password change, aka '
                                  '"Kerberos Security Feature Bypass Vulnerability."'},
 'CVE-2016-3308': {'cvss_v2': 7.2,
                   'cvss_v3': 7.8,
                   'cvss_v4': None,
                   'cwe_id': 'CWE-264',
                   'published': '2016-08-09',
                   'description': 'The kernel-mode drivers in Microsoft Windows Vista SP2; Windows '
                                  'Server 2008 SP2 and R2 SP1; Windows 7 SP1; Windows 8.1; Windows '
                                  'Server 2012 Gold and R2; Windows RT 8.1; and Windows 10 Gold, '
                                  '1511, and 1607 allow local users to gain privileges via a '
                                  'crafted application, aka "Win32k Elevation of Privilege '
                                  'Vulnerability," a different vulnerability than CVE-2016-3309, '
                                  'CVE-2016-3310, and CVE-2016-3311.'},
 'CVE-2023-21747': {'cvss_v2': None,
                    'cvss_v3': 7.8,
                    'cvss_v4': None,
                    'cwe_id': 'CWE-416',
                    'published': '2023-01-10',
                    'description': 'Windows Kernel Elevation of Privilege Vulnerability'},
 'CVE-2023-36731': {'cvss_v2': None,
                    'cvss_v3': 7.8,
                    'cvss_v4': None,
                    'cwe_id': 'CWE-20',
                    'published': '2023-10-10',
                    'description': 'Win32k Elevation of Privilege Vulnerability'},
 'CVE-2023-21678': {'cvss_v2': None,
                    'cvss_v3': 7.8,
                    'cvss_v4': None,
                    'cwe_id': 'CWE-59',
                    'published': '2023-01-10',
                    'description': 'Windows Print Spooler Elevation of Privilege Vulnerability'},
 'CVE-2023-29335': {'cvss_v2': None,
                    'cvss_v3': 7.5,
                    'cvss_v4': None,
                    'cwe_id': 'CWE-20',
                    'published': '2023-05-09',
                    'description': 'Microsoft Word Security Feature Bypass Vulnerability'},
 'CVE-2014-0160': {'cvss_v2': 5.0,
                   'cvss_v3': 7.5,
                   'cvss_v4': None,
                   'cwe_id': 'CWE-125',
                   'published': '2014-04-07',
                   'description': 'The (1) TLS and (2) DTLS implementations in OpenSSL 1.0.1 '
                                  'before 1.0.1g do not properly handle Heartbeat Extension '
                                  'packets, which allows remote attackers to obtain sensitive '
                                  'information from process memory via crafted packets that '
                                  'trigger a buffer over-read, as demonstrated by reading private '
                                  'keys, related to d1_both.c and t1_lib.c, aka the Heartbleed '
                                  'bug.'},
 'CVE-2023-24931': {'cvss_v2': None,
                    'cvss_v3': 7.5,
                    'cvss_v4': None,
                    'cwe_id': 'CWE-125',
                    'published': '2023-04-11',
                    'description': 'Windows Secure Channel Denial of Service Vulnerability'},
 'CVE-2025-58718': {'cvss_v2': None,
                    'cvss_v3': 8.8,
                    'cvss_v4': None,
                    'cwe_id': 'CWE-416',
                    'published': '2025-10-14',
                    'description': 'Use after free in Remote Desktop Client allows an unauthorized '
                                   'attacker to execute code over a network.'},
 'CVE-2022-22017': {'cvss_v2': 9.3,
                    'cvss_v3': 8.8,
                    'cvss_v4': None,
                    'cwe_id': '',
                    'published': '2022-05-10',
                    'description': 'Remote Desktop Client Remote Code Execution Vulnerability'},
 'CVE-2025-32728': {'cvss_v2': None,
                    'cvss_v3': 4.3,
                    'cvss_v4': None,
                    'cwe_id': 'CWE-440',
                    'published': '2025-04-10',
                    'description': 'In sshd in OpenSSH before 10.0, the DisableForwarding '
                                   'directive does not adhere to the documentation stating that it '
                                   'disables X11 and agent forwarding.'},
 'CVE-2025-26465': {'cvss_v2': None,
                    'cvss_v3': 6.8,
                    'cvss_v4': None,
                    'cwe_id': 'CWE-390',
                    'published': '2025-02-18',
                    'description': 'A vulnerability was found in OpenSSH when the VerifyHostKeyDNS '
                                   'option is enabled. A machine-in-the-middle attack can be '
                                   'performed by a malicious machine impersonating a legit server. '
                                   'This issue occurs due to how OpenSSH mishandles error codes in '
                                   'specific conditions when verifying the host key. For an attack '
                                   'to be considered successful, the attacker needs to manage to '
                                   "exhaust the client's memory resource first, turning the attack "
                                   'complexity high.'},
 'CVE-2023-7261': {'cvss_v2': None,
                   'cvss_v3': 7.8,
                   'cvss_v4': None,
                   'cwe_id': 'CWE-233',
                   'published': '2024-06-07',
                   'description': 'Inappropriate implementation in Google Updator prior to '
                                  '1.3.36.351 in Google Chrome allowed a local attacker to perform '
                                  'privilege escalation via a malicious file. (Chromium security '
                                  'severity: High)'},
 'CVE-2009-0411': {'cvss_v2': 5.0,
                   'cvss_v3': None,
                   'cvss_v4': None,
                   'cwe_id': 'CWE-264',
                   'published': '2009-02-03',
                   'description': 'Google Chrome before 1.0.154.46 does not properly restrict '
                                  'access from web pages to the (1) Set-Cookie and (2) Set-Cookie2 '
                                  'HTTP response headers, which allows remote attackers to obtain '
                                  'sensitive information from cookies via XMLHttpRequest calls and '
                                  'other web script.'},
 'CVE-2013-0880': {'cvss_v2': 7.5,
                   'cvss_v3': None,
                   'cvss_v4': None,
                   'cwe_id': 'CWE-416',
                   'published': '2013-02-23',
                   'description': 'Use-after-free vulnerability in Google Chrome before '
                                  '25.0.1364.97 on Windows and Linux, and before 25.0.1364.99 on '
                                  'Mac OS X, allows remote attackers to cause a denial of service '
                                  'or possibly have unspecified other impact via vectors related '
                                  'to databases.'},
 'CVE-2021-34527': {'cvss_v2': 9.0,
                    'cvss_v3': 8.8,
                    'cvss_v4': None,
                    'cwe_id': '',
                    'published': '2021-07-02',
                    'description': '<p>A remote code execution vulnerability exists when the '
                                   'Windows Print Spooler service improperly performs privileged '
                                   'file operations. An attacker who successfully exploited this '
                                   'vulnerability could run arbitrary code with SYSTEM privileges. '
                                   'An attacker could then install programs; view, change, or '
                                   'delete data; or create new accounts with full user '
                                   'rights.</p>\n'
                                   '<p>UPDATE July 7, 2021: The security update for Windows Server '
                                   '2012, Windows Server 2016 and Windows 10, Version 1607 have '
                                   'been released. Please see the Security Updates table for the '
                                   'applicable update for your system. We recommend that you '
                                   'install these updates immediately. If you are unable to '
                                   'install these updates, see the FAQ and Workaround sections in '
                                   'this CVE for information on how to help protect your system '
                                   'from this vulnerability.</p>\n'
                                   '<p>In addition to installing the updates, in order to secure '
                                   'your system, you must confirm that the following registry '
                                   'settings are set to 0 (zero) or are not defined '
                                   '(<strong>Note</strong>: These registry keys do not exist by '
                                   'default, and therefore are already at the secure setting.), '
                                   'also that your Group Policy setting are correct (see '
                                   'FAQ):</p>\n'
                                   '<ul>\n'
                                   '<li>HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows '
                                   'NT\\Printers\\PointAndPrint</li>\n'
                                   '<li>NoWarningNoElevationOnInstall = 0 (DWORD) or not defined '
                                   '(default setting)</li>\n'
                                   '<li>UpdatePromptSettings = 0 (DWORD) or not defined (default '
                                   'setting)</li>\n'
                                   '</ul>\n'
                                   '<p><strong>Having NoWarningNoElevationOnInstall set to 1 makes '
                                   'your system vulnerable by design.</strong></p>\n'
                                   '<p>UPDATE July 6, 2021: Microsoft has completed the '
                                   'investigation and has released security updates to address '
                                   'this vulnerability. Please see the Security Updates table for '
                                   'the applicable update for your system. We recommend that you '
                                   'install these updates immediately. If you are unable to '
                                   'install these updates, see the FAQ and Workaround sections in '
                                   'this CVE for information on how to help protect your system '
                                   'from this vulnerability. See also <a '
                                   'href="https://support.microsoft.com/topic/31b91c02-05bc-4ada-a7ea-183b129578a7">KB5005010: '
                                   'Restricting installation of new printer drivers after applying '
                                   'the July 6, 2021 updates</a>.</p>\n'
                                   '<p>Note that the security updates released on and after July '
                                   '6, 2021 contain protections for CVE-2021-1675 and the '
                                   'additional remote code execution exploit in the Windows Print '
                                   'Spooler service known as “PrintNightmare”, documented in '
                                   'CVE-2021-34527.</p>\n'}}


# Синтетические записи (номера CVE-2000-9xxx в NVD не существуют)
SYNTHETIC_CVES = {
    "CVE-2000-9001": {"cvss_v2": None, "cvss_v3": 8.6, "cvss_v4": None, "cwe_id": "CWE-400",
                      "published": "2021-03-24",
                      "description": "A vulnerability in the TCP stack implementation of Cisco IOS "
                                     "Software could allow an unauthenticated, remote attacker to "
                                     "cause a denial of service condition on an affected device."},
    "CVE-2000-9002": {"cvss_v2": None, "cvss_v3": 7.7, "cvss_v4": None, "cwe_id": "CWE-20",
                      "published": "2020-06-03",
                      "description": "A vulnerability in the SNMP subsystem of Cisco IOS Software "
                                     "could allow an authenticated, remote attacker to cause a "
                                     "reload of an affected device."},
    "CVE-2000-9003": {"cvss_v2": None, "cvss_v3": 7.5, "cvss_v4": None, "cwe_id": "CWE-20",
                      "published": "2020-09-24",
                      "description": "A vulnerability in the TCP processing of Cisco IOS XE "
                                     "Software web UI could allow a remote attacker to cause a "
                                     "denial of service."},
    "CVE-2000-9004": {"cvss_v2": 7.8, "cvss_v3": None, "cvss_v4": None, "cwe_id": "CWE-20",
                      "published": "2011-03-31",
                      "description": "Cisco IOS 12.2 allows remote attackers to cause a denial of "
                                     "service via malformed TCP segments."},
    "CVE-2000-9101": {"cvss_v2": None, "cvss_v3": 7.5, "cvss_v4": None, "cwe_id": "CWE-476",
                      "published": "2023-07-10",
                      "description": "In the Linux kernel, the following vulnerability has been "
                                     "resolved: ipv4: icmp: fix NULL pointer dereference in "
                                     "icmp_send for IPv4 packets."},
    "CVE-2000-9201": {"cvss_v2": None, "cvss_v3": 9.8, "cvss_v4": None, "cwe_id": "CWE-787",
                      "published": "2022-01-01",
                      "description": "Samba smbd listening on TCP port 445 allows remote code "
                                     "execution via a crafted request."},
    "CVE-2000-9301": {"cvss_v2": None, "cvss_v3": 8.8, "cvss_v4": None, "cwe_id": "CWE-416",
                      "published": "2023-01-10",
                      "description": "Use after free in V8 in Google Chrome prior to "
                                     "109.0.5414.74 allowed a remote attacker to execute code."},
    "CVE-2000-9302": {"cvss_v2": 6.8, "cvss_v3": None, "cvss_v4": None, "cwe_id": "CWE-399",
                      "published": "2012-05-15",
                      "description": "Google Chrome 19.0.1084.46 allows remote attackers to "
                                     "cause a denial of service."},
}

ALL_CVES = dict(REAL_CVES)
ALL_CVES.update(SYNTHETIC_CVES)

# Платформа: в NVD vulnerable=false — продукт лишь среда выполнения
P = 0
V = 1


def _r(**kw):
    """Границы диапазона версий (имена колонок схемы 2)."""
    return {"version_" + k: v for k, v in kw.items()}


# CVE → список CPE: (part, vendor, product, version, vulnerable, диапазон)
CPE_MAP = {
    # --- Adobe Flash / Reader «on Windows and Mac OS X»: Windows — платформа
    "CVE-2010-1297": [("a", "adobe", "flash_player", "*", V, _r(end_excluding="10.1.53.64")),
                      ("a", "adobe", "acrobat_reader", "9.3", V, {}),
                      ("o", "microsoft", "windows", "-", P, {}),
                      ("o", "microsoft", "windows_10", "*", P, {}),
                      ("o", "apple", "mac_os_x", "-", P, {})],
    "CVE-2010-3636": [("a", "adobe", "flash_player", "*", V, _r(end_excluding="10.1.102.64")),
                      ("o", "microsoft", "windows", "-", P, {}),
                      ("o", "microsoft", "windows_10", "*", P, {}),
                      ("o", "linux", "linux_kernel", "-", P, {}),
                      ("o", "apple", "mac_os_x", "-", P, {})],
    "CVE-2009-3953": [("a", "adobe", "acrobat_reader", "9.0", V, {}),
                      ("o", "microsoft", "windows", "-", P, {}),
                      ("o", "microsoft", "windows_10", "*", P, {})],
    "CVE-2011-0611": [("a", "adobe", "flash_player", "*", V, _r(end_excluding="10.2.154.27")),
                      ("o", "microsoft", "windows", "-", P, {}),
                      ("o", "microsoft", "windows_10", "*", P, {}),
                      ("o", "linux", "linux_kernel", "-", P, {})],
    # --- Apache mod_isapi «on Windows»
    "CVE-2010-0425": [("a", "apache", "http_server", "2.2.14", V, {}),
                      ("o", "microsoft", "windows", "-", P, {}),
                      ("o", "microsoft", "windows_10", "*", P, {})],
    # --- Ядро Linux 2.6.24 (в старой базе оказалось и у microsoft/windows)
    "CVE-2009-0778": [("o", "linux", "linux_kernel", "2.6.24", V, {}),
                      ("o", "microsoft", "windows", "-", P, {})],
    # --- Windows TCP/IP и ICMP (новые CPE: выпуск в имени продукта, сборки)
    "CVE-2023-38149": [("o", "microsoft", "windows_10_21h2", "*", V,
                        _r(end_excluding="10.0.19044.3448")),
                       ("o", "microsoft", "windows_10_22h2", "*", V,
                        _r(end_excluding="10.0.19045.3448")),
                       ("o", "microsoft", "windows", "-", P, {})],
    "CVE-2023-36603": [("o", "microsoft", "windows_10_21h2", "*", V,
                        _r(end_excluding="10.0.19044.3570")),
                       ("o", "microsoft", "windows_server_2022", "*", V,
                        _r(end_excluding="10.0.20348.2031"))],
    "CVE-2023-23415": [("o", "microsoft", "windows_10_1607", "*", V,
                        _r(end_excluding="10.0.14393.5786")),
                       ("o", "microsoft", "windows_10_21h2", "*", V,
                        _r(end_excluding="10.0.19044.2728")),
                       ("o", "microsoft", "windows", "-", P, {})],
    # --- Только Windows 10 1507 («-»), 1511 и 1607 (старые CPE)
    "CVE-2016-3237": [("o", "microsoft", "windows_10", "-", V, {}),
                      ("o", "microsoft", "windows_10", "1511", V, {}),
                      ("o", "microsoft", "windows_10", "1607", V, {}),
                      ("o", "microsoft", "windows_7", "-", V, {})],
    "CVE-2016-3308": [("o", "microsoft", "windows_10", "-", V, {}),
                      ("o", "microsoft", "windows_10", "1511", V, {}),
                      ("o", "microsoft", "windows_10", "1607", V, {})],
    # --- Ядро Windows, Win32k, диспетчер печати — Windows 10 21H2
    "CVE-2023-21747": [("o", "microsoft", "windows_10_21h2", "*", V,
                        _r(end_excluding="10.0.19044.2486")),
                       ("o", "microsoft", "windows_10_1607", "*", V,
                        _r(end_excluding="10.0.14393.5648"))],
    "CVE-2023-36731": [("o", "microsoft", "windows_10_21h2", "*", V,
                        _r(end_excluding="10.0.19044.3570"))],
    "CVE-2023-21678": [("o", "microsoft", "windows_10_21h2", "*", V,
                        _r(end_excluding="10.0.19044.2486"))],
    # --- Microsoft Word: Windows как платформа того же вендора
    "CVE-2023-29335": [("a", "microsoft", "word", "2013", V, {}),
                       ("o", "microsoft", "windows_10_21h2", "*", P, {})],
    # --- OpenSSL Heartbleed
    "CVE-2014-0160": [("a", "openssl", "openssl", "1.0.1", V, {}),
                      ("a", "openssl", "openssl", "1.0.1f", V, {}),
                      ("o", "canonical", "ubuntu_linux", "12.04", V, {})],
    # --- Windows Secure Channel (SChannel) — TLS в Windows
    "CVE-2023-24931": [("o", "microsoft", "windows_10_21h2", "*", V,
                        _r(end_excluding="10.0.19044.2846"))],
    # --- Клиент удалённого рабочего стола: новый и старый вид CPE
    "CVE-2025-58718": [("o", "microsoft", "windows_10_21h2", "*", V,
                        _r(end_excluding="10.0.19044.6456"))],
    "CVE-2022-22017": [("o", "microsoft", "windows_10", "21h2", V, {}),
                       ("o", "microsoft", "windows_10", "1607", V, {})],
    # --- OpenSSH: сервер (sshd) и клиент
    "CVE-2025-32728": [("a", "openbsd", "openssh", "*", V, _r(end_excluding="10.0"))],
    "CVE-2025-26465": [("a", "openbsd", "openssh", "*", V,
                        _r(start_including="6.8", end_excluding="9.9"))],
    # --- Google Chrome
    "CVE-2023-7261": [("a", "google", "chrome", "*", V, _r(end_excluding="120.0.6099.62"))],
    "CVE-2009-0411": [("a", "google", "chrome", "1.0.154.43", V, {})],
    "CVE-2013-0880": [("a", "google", "chrome", "*", V, _r(end_excluding="25.0.1364.97"))],
    # --- PrintNightmare: Windows 10 до 21H2 (старые CPE)
    "CVE-2021-34527": [("o", "microsoft", "windows_10", "21h1", V, {}),
                       ("o", "microsoft", "windows_10", "1607", V, {}),
                       ("o", "microsoft", "windows_10", "-", V, {})],
    # --- Синтетические
    "CVE-2000-9001": [("o", "cisco", "ios", "15.9(3)m2", V, {})],
    "CVE-2000-9002": [("o", "cisco", "ios", "15.9(3)m2", V, {})],
    "CVE-2000-9003": [("o", "cisco", "ios_xe", "16.12.4", V, {})],
    "CVE-2000-9004": [("o", "cisco", "ios", "12.2(55)se", V, {})],
    "CVE-2000-9101": [("o", "linux", "linux_kernel", "*", V,
                       _r(start_including="5.10", end_excluding="5.15.120"))],
    "CVE-2000-9201": [("a", "samba", "samba", "*", V, {}),
                      ("o", "microsoft", "windows", "-", P, {})],
    "CVE-2000-9301": [("a", "google", "chrome", "109.0.5414.74", V, {})],
    "CVE-2000-9302": [("a", "google", "chrome", "19.0.1084.46", V, {})],
}

RANGE_COLUMNS = ("version_start_including", "version_start_excluding",
                 "version_end_including", "version_end_excluding")


def build_cve_db(path, schema="old", cves=None, cpe_map=None, extra_rows=()):
    """Маленькая база NVD: schema='old' — без флага vulnerable и диапазонов
    (как у автора сейчас), 'new' — схема 2 из scripts/import_nvd.py.

    extra_rows — дополнительные CVE: (cve_id, cvss_v3, published, [cpe…]).
    """
    if os.path.exists(path):
        os.remove(path)
    cves = ALL_CVES if cves is None else cves
    cpe_map = CPE_MAP if cpe_map is None else cpe_map
    conn = sqlite3.connect(path)
    map_cols = "cve_id TEXT NOT NULL, cpe_id INTEGER NOT NULL"
    if schema == "new":
        map_cols += (", vulnerable INTEGER NOT NULL DEFAULT 1, "
                     + ", ".join(f"{c} TEXT" for c in RANGE_COLUMNS))
    conn.executescript(f"""
        CREATE TABLE cve_entries (cve_id TEXT PRIMARY KEY, description TEXT,
            cvss_v2 REAL, cvss_v3 REAL, cvss_v4 REAL, cwe_id TEXT, published TEXT);
        CREATE TABLE cpe_entries (id INTEGER PRIMARY KEY AUTOINCREMENT,
            part TEXT NOT NULL, vendor TEXT NOT NULL, product TEXT NOT NULL,
            version TEXT DEFAULT '*', UNIQUE(part, vendor, product, version));
        CREATE TABLE cve_cpe_map ({map_cols});
        CREATE INDEX idx_cpe_vendor_product ON cpe_entries(vendor, product);
        CREATE INDEX idx_cve_cpe_cve ON cve_cpe_map(cve_id);
        CREATE INDEX idx_cve_cpe_cpe ON cve_cpe_map(cpe_id);
    """)
    ids = {}

    def cpe_id(part, vendor, product, version):
        key = (part, vendor, product, version)
        if key not in ids:
            cur = conn.execute("INSERT INTO cpe_entries (part, vendor, product, version) "
                               "VALUES (?, ?, ?, ?)", key)
            ids[key] = cur.lastrowid
        return ids[key]

    def add(cve_id, rec, cpes):
        conn.execute("INSERT INTO cve_entries VALUES (?, ?, ?, ?, ?, ?, ?)",
                     (cve_id, rec.get("description", ""), rec.get("cvss_v2"),
                      rec.get("cvss_v3"), rec.get("cvss_v4"), rec.get("cwe_id", ""),
                      rec.get("published", "")))
        for part, vendor, product, version, vulnerable, ranges in cpes:
            cid = cpe_id(part, vendor, product, version)
            if schema == "new":
                conn.execute(
                    "INSERT INTO cve_cpe_map VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (cve_id, cid, vulnerable) + tuple(ranges.get(c) for c in RANGE_COLUMNS))
            else:
                conn.execute("INSERT INTO cve_cpe_map VALUES (?, ?)", (cve_id, cid))

    for cve_id, rec in cves.items():
        add(cve_id, rec, cpe_map.get(cve_id, []))
    for cve_id, cvss, published, cpes in extra_rows:
        add(cve_id, {"cvss_v3": cvss, "published": published, "cwe_id": "CWE-79",
                     "description": f"Google Chrome issue {cve_id}"}, cpes)
    conn.commit()
    conn.close()
    return path


BDU_COLUMNS = ("bdu_id cve_id description vendor product version software_type vuln_type "
               "publish_date cwe_id cwe_name severity cvss_v3 fix_status exploit fix_info "
               "impact refs").split()


def build_bdu_db(path, rows):
    """Маленькая БДУ ФСТЭК той же схемы, что bdu_fstec.db.

    rows — словари с именами колонок базы. Колонки в базе перепутаны при
    импорте: fix_status — наличие эксплойта, exploit — статус уязвимости.
    """
    if os.path.exists(path):
        os.remove(path)
    conn = sqlite3.connect(path)
    conn.execute(f"CREATE TABLE bdu_entries ({', '.join(BDU_COLUMNS)})")
    for row in rows:
        conn.execute(f"INSERT INTO bdu_entries VALUES ({','.join('?' * len(BDU_COLUMNS))})",
                     [row.get(c, "") for c in BDU_COLUMNS])
    conn.commit()
    conn.close()
    return path


def make_node(software=(), hardware=(), node_type="ARM", name="Узел", ports=None):
    """Узел без схемы: тип, ПО и порты (по умолчанию — один Ethernet с IPv4)."""
    from tests.helpers import new_board
    from models.node import Node
    from utils.generators import uid
    board, zone = new_board()
    node = Node(id=uid(), type=node_type, name=name, zone=zone, position=(100, 100))
    node.properties["software"] = list(software)
    node.properties["hardware"] = list(hardware)
    node.ports = ports if ports is not None else [
        {"name": "ETH1", "port_type": "ethernet", "ip_address": "192.168.1.10",
         "subnet_mask": "255.255.255.0", "mac_address": "00:11:22:33:44:55"}]
    board.add_node(node)
    return node


WIN10_21H2 = "ОС: Microsoft Windows 10 21h2||microsoft|windows_10|21h2"
UBUNTU_2204 = "ОС: Canonical Ubuntu 22.04||canonical|ubuntu_linux|22.04"
CISCO_IOS = "ОС: Cisco IOS 15.9||cisco|ios|15.9"
CHROME = "Приложение: Google Chrome||google|chrome|"
