"""Поиск CVE в базе NVD: database/cve_db.py и scripts/import_nvd.py.

К2 — платформенные CPE (Flash «на Windows») не уязвимости ОС;
К3 — версии сравниваются по частям, «-» — только «без версии»;
К4 — выборка отсортирована до обрезки; К9 — маска без подстроки;
У9 — CVEDatabase(path) работает.
"""

import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
import warnings

import tests.helpers  # noqa: F401 — пути проекта
from tests.test_vuln_fixtures import build_cve_db

from database.cve_db import CVEDatabase

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _ids(rows):
    return [r["cve_id"] for r in rows]


class _DbCase(unittest.TestCase):
    """Две маленькие базы: старой схемы (как у автора) и новой."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="vuln_cve_")
        cls.old = CVEDatabase(build_cve_db(os.path.join(cls.tmp, "old.db"), "old"))
        cls.new = CVEDatabase(build_cve_db(os.path.join(cls.tmp, "new.db"), "new"))

    @classmethod
    def tearDownClass(cls):
        for db in (cls.old, cls.new):
            db._connection.close()
            CVEDatabase._instances.pop(db._db_path, None)
        shutil.rmtree(cls.tmp, ignore_errors=True)


class TestSingletonPath(unittest.TestCase):
    def test_u9_cve_database_accepts_path(self):
        """У9: CVEDatabase(path) не падает TypeError, синглтон — по пути."""
        tmp = tempfile.mkdtemp(prefix="vuln_u9_")
        try:
            path = build_cve_db(os.path.join(tmp, "a.db"), "old")
            first = CVEDatabase(path)
            self.assertIs(first, CVEDatabase(path))
            self.assertIsNotNone(first._connection)
            other = CVEDatabase(build_cve_db(os.path.join(tmp, "b.db"), "new"))
            self.assertIsNot(first, other)
            self.assertTrue(other.has_vulnerable_flag)
            self.assertFalse(first.has_vulnerable_flag)
            for db in (first, other):
                db._connection.close()
                CVEDatabase._instances.pop(db._db_path, None)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestPlatformCpe(_DbCase):
    """К2: «microsoft/windows» не должен содержать чужие продукты."""

    FOREIGN = {"CVE-2010-1297", "CVE-2010-3636", "CVE-2009-3953",
               "CVE-2011-0611", "CVE-2010-0425"}

    def test_k2_old_schema_heuristic_drops_foreign_apps(self):
        found = set(_ids(self.old.find_cves("microsoft", "windows_10", "")))
        self.assertFalse(found & self.FOREIGN, found & self.FOREIGN)
        # Свои уязвимости Windows остаются
        self.assertIn("CVE-2023-23415", found)

    def test_k2_new_schema_uses_vulnerable_flag(self):
        found = set(_ids(self.new.find_cves("microsoft", "windows_10", "")))
        self.assertFalse(found & self.FOREIGN)
        # Word с Windows-платформой того же вендора: в новой схеме тоже отсеян
        self.assertNotIn("CVE-2023-29335", found)
        self.assertIn("CVE-2023-23415", found)

    def test_k2_distro_next_to_kernel_is_not_platform(self):
        """Ubuntu 12.04 рядом с OpenSSL — не повод отсеивать (свой вендор у ядра)."""
        for db in (self.old, self.new):
            self.assertIn("CVE-2014-0160", _ids(db.find_cves("openssl", "openssl", "1.0.1")))
            self.assertIn("CVE-2014-0160", _ids(db.find_cves("canonical", "ubuntu_linux", "12.04")))

    def test_k2_linux_kernel_platform(self):
        for db in (self.old, self.new):
            found = set(_ids(db.find_cves("linux", "linux_kernel", "")))
            self.assertNotIn("CVE-2010-3636", found)   # Flash «на Linux»
            self.assertIn("CVE-2009-0778", found)      # собственная уязвимость ядра

    def test_k2_generic_windows_product_old_query(self):
        """Прежний паспорт брал microsoft/windows: Flash, Reader и ядро Linux были там."""
        found = set(_ids(self.old.get_cves_exact("microsoft", "windows")))
        self.assertFalse(found & self.FOREIGN)
        self.assertNotIn("CVE-2009-0778", found)     # ядро Linux 2.6.24
        self.assertNotIn("CVE-2000-9201", found)     # Samba


class TestVersions(_DbCase):
    """К3: сравнение версий по частям."""

    ONLY_OLD_RELEASES = {"CVE-2016-3237", "CVE-2016-3308", "CVE-2021-34527"}

    def test_k3_windows_10_21h2_excludes_1507_1511_1607(self):
        for db in (self.old, self.new):
            found = set(_ids(db.get_cves_exact("microsoft", "windows_10", "21h2")))
            self.assertFalse(found & self.ONLY_OLD_RELEASES, found & self.ONLY_OLD_RELEASES)
            # Оба вида CPE: windows_10_21h2 (новый) и windows_10 + 21h2 (старый)
            self.assertIn("CVE-2023-38149", found)
            self.assertIn("CVE-2022-22017", found)

    def test_k3_windows_10_rtm_dash(self):
        """«-» у windows_10 — первый выпуск 1507: подходит 1507, а не 21H2."""
        self.assertIn("CVE-2016-3237",
                      _ids(self.old.find_cves("microsoft", "windows_10", "1507")))
        self.assertNotIn("CVE-2016-3237",
                         _ids(self.old.find_cves("microsoft", "windows_10", "21h2")))

    def test_k3_new_style_product_with_release(self):
        """Выбор в CPE-браузере windows_10_21h2 без версии — то же, что 21h2."""
        a = set(_ids(self.new.find_cves("microsoft", "windows_10_21h2", "")))
        b = set(_ids(self.new.find_cves("microsoft", "windows_10", "21h2")))
        self.assertEqual(a, b)
        self.assertNotIn("CVE-2016-3237", a)

    def test_k3_chrome_9_is_not_109_or_19(self):
        found = set(_ids(self.old.get_cves_for_component("google", "chrome", "9")))
        self.assertNotIn("CVE-2000-9301", found)   # 109.0.5414.74
        self.assertNotIn("CVE-2000-9302", found)   # 19.0.1084.46
        found = set(_ids(self.old.get_cves_for_component("google", "chrome", "109")))
        self.assertIn("CVE-2000-9301", found)

    def test_k3_ranges_in_new_schema(self):
        # end_excluding 120.0.6099.62: Chrome 119 уязвим, 121 — нет
        self.assertIn("CVE-2023-7261", _ids(self.new.find_cves("google", "chrome", "119")))
        self.assertNotIn("CVE-2023-7261", _ids(self.new.find_cves("google", "chrome", "121")))
        # Ядро 5.15: диапазон [5.10, 5.15.120) подходит, 2.6.24 — нет
        found = set(_ids(self.new.find_cves("linux", "linux_kernel", "5.15")))
        self.assertIn("CVE-2000-9101", found)
        self.assertNotIn("CVE-2009-0778", found)

    def test_k3_cisco_ios_prefix_is_not_ios_xe(self):
        found = set(_ids(self.old.get_cves_for_component("cisco", "ios", "15.9")))
        self.assertEqual(found, {"CVE-2000-9001", "CVE-2000-9002"})

    def test_u2_no_product_no_search(self):
        """Без product поиск «по всему вендору» не ведётся."""
        self.assertEqual(self.old.get_cves_for_component("cisco"), [])
        self.assertEqual(self.old.get_cves_for_component("cisco", "", "15.9"), [])


class TestSorting(unittest.TestCase):
    """К4: LIMIT без ORDER BY отдавал самые старые записи."""

    def test_k4_exact_sorted_before_limit(self):
        tmp = tempfile.mkdtemp(prefix="vuln_k4_")
        try:
            chrome = [("a", "google", "chrome", "*", 1, {})]
            extra = [(f"CVE-2010-{10000 + i}", None, "2010-01-01", chrome) for i in range(600)]
            extra += [(f"CVE-2024-{10000 + i}", 8.8, "2024-01-01", chrome) for i in range(50)]
            path = build_cve_db(os.path.join(tmp, "k4.db"), "old", cves={}, cpe_map={},
                                extra_rows=extra)
            db = CVEDatabase(path)
            rows = db.get_cves_exact("google", "chrome")
            self.assertEqual(len(rows), 650)
            self.assertTrue(all(r["cve_id"].startswith("CVE-2024") for r in rows[:50]))
            db._connection.close()
            CVEDatabase._instances.pop(db._db_path, None)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestMask(_DbCase):
    def test_k9_mask_is_exact_and_sorted(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            rows = self.old.get_cves_by_cpe_mask("ios")
        # ios_xe по подстроке больше не ловится
        self.assertNotIn("CVE-2000-9003", _ids(rows))
        self.assertEqual(_ids(rows)[0], "CVE-2000-9001")  # CVSS 8.6 — первым


class TestImportNvd(unittest.TestCase):
    """К2а: импорт сохраняет флаг vulnerable и диапазоны версий."""

    def test_k2a_import_keeps_vulnerable_and_ranges(self):
        sys.path.insert(0, os.path.join(ROOT, "scripts"))
        import import_nvd
        tmp = tempfile.mkdtemp(prefix="vuln_imp_")
        try:
            db_path = os.path.join(tmp, "cve.db")
            # Старая база с таблицей cpe_display_map — её нужно перенести
            old = sqlite3.connect(db_path)
            old.execute("CREATE TABLE cve_entries (cve_id TEXT PRIMARY KEY)")
            old.execute("CREATE TABLE cve_cpe_map (cve_id TEXT, cpe_id INTEGER)")
            old.execute("CREATE TABLE cpe_display_map (display_name TEXT, vendor TEXT, "
                        "product TEXT, version TEXT)")
            old.execute("INSERT INTO cpe_display_map VALUES ('Adobe Flash', 'adobe', "
                        "'flash_player', '')")
            old.commit()
            old.close()

            page = {"totalResults": 1, "vulnerabilities": [{"cve": {
                "id": "CVE-2010-1297",
                "descriptions": [{"lang": "en", "value": "Adobe Flash Player on Windows"}],
                "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.8}}]},
                "weaknesses": [{"description": [{"value": "CWE-787"}]}],
                "published": "2010-06-08T18:30:10.000",
                "configurations": [{"operator": "AND", "nodes": [
                    {"operator": "OR", "cpeMatch": [{
                        "vulnerable": True,
                        "criteria": "cpe:2.3:a:adobe:flash_player:*:*:*:*:*:*:*:*",
                        "versionEndExcluding": "10.1.53.64"}]},
                    {"operator": "OR", "cpeMatch": [{
                        "vulnerable": False,
                        "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}]}]}],
            }}]}
            orig_fetch, orig_sleep = import_nvd.fetch_page, import_nvd.time.sleep
            import_nvd.fetch_page = lambda start, key=None: page
            import_nvd.time.sleep = lambda s: None
            try:
                import io
                import contextlib
                with contextlib.redirect_stdout(io.StringIO()):
                    import_nvd.run_import(api_key="test-key", db_path=db_path)
            finally:
                import_nvd.fetch_page, import_nvd.time.sleep = orig_fetch, orig_sleep

            self.assertFalse(os.path.exists(db_path + ".new"))
            conn = sqlite3.connect(db_path)
            rows = conn.execute("""
                SELECT p.vendor, p.product, m.vulnerable, m.version_end_excluding
                FROM cve_cpe_map m JOIN cpe_entries p ON p.id = m.cpe_id
                ORDER BY p.vendor""").fetchall()
            self.assertEqual(rows, [("adobe", "flash_player", 1, "10.1.53.64"),
                                    ("microsoft", "windows", 0, None)])
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM cpe_display_map").fetchone()[0], 1)
            conn.close()
            self.assertIn("Схема 2", import_nvd.describe_schema(db_path))

            # Программа видит новую схему: Windows как платформа — не уязвимость
            db = CVEDatabase(db_path)
            self.assertTrue(db.has_vulnerable_flag)
            self.assertEqual(db.find_cves("microsoft", "windows", ""), [])
            self.assertEqual(_ids(db.find_cves("adobe", "flash_player", "10.1")),
                             ["CVE-2010-1297"])
            self.assertEqual(db.find_cves("adobe", "flash_player", "11"), [])
            db._connection.close()
            CVEDatabase._instances.pop(db._db_path, None)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
