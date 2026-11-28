"""Паспорт безопасности, окно CAPEC и окно «Свойства» (агент vuln).

И2 — служебная CPE-приписка не видна; И3 — нет «None» в CVSS; И8 — «Реестр»
без каталога, уникальные CVE, V/уровень/срок, PDF; У4 — компактный кеш.
"""

import json
import os
import re
import shutil
import tempfile
import unittest

import tests.helpers as helpers
from tests.test_vuln_fixtures import (CHROME, WIN10_21H2, build_cve_db, make_node)

from database.capec_db import CAPECDatabase
from database.cve_db import CVEDatabase
from database.vuln_lookup import clear_cache


def _make_passport(node, db, board=None, catalog=None):
    from dialogs.security_passport_dialog import SecurityPassportDialog
    dlg = SecurityPassportDialog.__new__(SecurityPassportDialog)
    dlg.node, dlg.board, dlg.db = node, board, db
    dlg.capec_db, dlg.bdu_db, dlg.catalog = CAPECDatabase(), None, catalog
    dlg.internet_facing, dlg.vulnerable_percent, dlg.summary = False, None, {}
    dlg._cache_used_keys = set()
    return dlg


class _PassportCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="vuln_passport_")
        cls.db = CVEDatabase(build_cve_db(os.path.join(cls.tmp, "old.db"), "old"))
        cls.board = helpers.load_board(os.path.join(helpers.ROOT, "schemes", "схема тест.json"))
        cls.node = next(n for n in cls.board.nodes if n.name == "АРМ-Офис")

    @classmethod
    def tearDownClass(cls):
        cls.db._connection.close()
        CVEDatabase._instances.pop(cls.db._db_path, None)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def build(self, node=None):
        clear_cache()
        dlg = _make_passport(node or self.node, self.db, self.board)
        data = dlg.build_dynamic_passport(dlg.get_node_components())
        dlg._prune_cache()
        return dlg, data


class TestPassportContent(_PassportCase):
    def test_i2_no_cpe_suffix_in_specification(self):
        dlg, data = self.build()
        for section in data:
            for item in section["items"]:
                for key in ("component_type", "component_name"):
                    self.assertNotIn("||", str(item.get(key, "")), item)

    def test_i3_cvss_never_none(self):
        dlg, data = self.build()
        values = [it.get("cvss_v3") for s in data for it in s["items"] if not it["is_header"]]
        self.assertNotIn(None, values)
        self.assertFalse([v for v in values if "None" in str(v)])
        self.assertIn("--", values)

    def test_i8_registry_without_catalog(self):
        dlg, data = self.build()
        registry = {it["registry"] for s in data for it in s["items"] if it["is_header"]}
        self.assertNotIn("зарубежный", registry)
        self.assertIn("нет данных", registry)

    def test_i8_unique_cve_count_and_v_columns(self):
        dlg, data = self.build()
        rows = [it for s in data for it in s["items"]
                if not it["is_header"] and not it["is_capec_continuation"]]
        listed = [it["cve"] for it in rows if it["cve"] != "--"]
        # Одна CVE в нескольких строках (TCP и строка ОС) считается один раз
        self.assertGreater(len(listed), len(set(listed)))
        # Уязвимость без CVE (отечественное изделие из БДУ) считается по номеру БДУ —
        # такие строки есть, когда рядом лежит настоящая база БДУ
        keys = {it["cve"] if it["cve"] != "--" else it.get("bdu", "--") for it in rows}
        self.assertEqual(dlg.count_vulnerabilities(data), len(keys - {"--", ""}))
        headers = [it for s in data for it in s["items"] if it["is_header"] and it["cves_count"]]
        self.assertTrue(headers)
        for header in headers:
            self.assertRegex(header["V"], r"^\d+,\d\d$")
            self.assertRegex(header["level"], r"^(Критический|Высокий|Средний|Низкий) \(до ")
        for row in rows:
            if row["cve"] != "--":
                self.assertRegex(row["V"], r"^\d+,\d\d$")
        self.assertTrue(dlg.summary_text().startswith("Наибольшая критичность: V = "))

    def test_k1_passport_rows_win10(self):
        """Строки паспорта АРМ на Windows 10 21H2 (паспорт ищет через vuln_lookup)."""
        dlg, data = self.build()
        by_name = {}
        current = None
        for section in data:
            for item in section["items"]:
                if item["is_header"]:
                    current = item["component_type"]
                    by_name.setdefault(current, set())
                elif item["cve"] not in ("--", ""):
                    by_name[current].add(item["cve"])
        flash = {"CVE-2010-1297", "CVE-2010-3636", "CVE-2009-3953", "CVE-2011-0611"}
        self.assertFalse(by_name.get("MAC-адрес", set()) & flash)
        self.assertNotIn("CVE-2009-0778", by_name.get("IPv4", set()) | by_name.get("ICMP", set()))
        self.assertIn("CVE-2023-23415", by_name["ICMP"])
        self.assertFalse(by_name["ОС"] & {"CVE-2016-3237", "CVE-2016-3308", "CVE-2021-34527"})
        self.assertIn("CVE-2023-21747", by_name["ОС"])   # ядро Windows — в строке ОС

    def test_p_from_board(self):
        dlg, _ = self.build()
        from database.vuln_lookup import is_internet_facing
        self.assertEqual(dlg.internet_facing, is_internet_facing(self.node, self.board))


class TestPassportCache(_PassportCase):
    def test_u4_cache_holds_only_selected_rows(self):
        node = make_node([WIN10_21H2, CHROME], name="Кеш")
        # Жирный кеш прежней версии — игнорируется и заменяется
        node.properties["security_passport_cache"] = {
            "version": 2, "components": {"proto::TCP": [{"cve_id": "CVE-1999-0001",
                                                         "description": "x" * 1000}] * 500}}
        dlg, data = self.build(node)
        cache = node.properties["security_passport_cache"]
        self.assertEqual(cache["version"], 3)
        self.assertNotIn("proto::TCP", cache["components"])
        for rows in cache["components"].values():
            self.assertLessEqual(len(rows), 10)
            for row in rows:
                self.assertNotIn("description", row)
        self.assertLess(len(json.dumps(cache, ensure_ascii=False)), 20000)

        # Повторное открытие — из кеша, без обращения к базе
        import dialogs.security_passport_dialog as spd
        calls = []
        original = spd.lookup_component_vulns
        spd.lookup_component_vulns = lambda *a, **k: calls.append(a) or original(*a, **k)
        try:
            dlg2 = _make_passport(node, self.db, None)
            data2 = dlg2.build_dynamic_passport(dlg2.get_node_components())
        finally:
            spd.lookup_component_vulns = original
        self.assertEqual(calls, [])
        self.assertEqual(dlg2.count_vulnerabilities(data2), dlg.count_vulnerabilities(data))


class TestPdf(_PassportCase):
    def test_i8_pdf_cyrillic_escaping_and_header(self):
        try:
            import pypdf
        except ImportError:
            self.skipTest("нет pypdf для чтения PDF")
        from dialogs.security_passport_dialog import (COLUMNS, SecurityPassportDialog,
                                                      find_pdf_fonts)
        self.assertIsNotNone(find_pdf_fonts(), "не найден TTF-шрифт с кириллицей")
        node = make_node([WIN10_21H2, "Приложение: AT&T Connect <beta>"], name="R&D <тест>")
        dlg, data = self.build(node)
        rows = SecurityPassportDialog.passport_rows(data)
        out = os.path.join(self.tmp, "passport.pdf")
        dlg.write_pdf(out, rows)
        reader = pypdf.PdfReader(out)
        text = "\n".join(page.extract_text() for page in reader.pages)
        flat = re.sub(r"\s+", " ", text)
        self.assertIn("Паспорт безопасности", flat)
        self.assertIn("R&D <тест>", flat)
        self.assertIn("AT&T Connect <beta>", flat)
        # Слова не рвутся посередине
        self.assertIn("Идентификатор", text)
        self.assertIn("Уязвимостей:", text)
        self.assertIn("конфиденциальности", text)
        self.assertNotIn("🔍", text)
        self.assertNotIn("■", text)
        fonts = {str(f) for page in reader.pages
                 for f in (page["/Resources"].get("/Font") or {}).values()}
        self.assertTrue(len(COLUMNS) == len(rows[0][1]))
        self.assertTrue(fonts)
        # Заголовок «Идентификатор» помещается в колонку целиком
        first_page = reader.pages[0].extract_text()
        self.assertTrue(re.search(r"Идентификатор", first_page), first_page[:400])


class TestCapecDialog(_PassportCase):
    def test_capec_uses_vuln_lookup(self):
        from dialogs.capec_dialog import collect_capec_data
        import dialogs.capec_dialog as cd
        clear_cache()
        calls = []
        original = cd.lookup_component_vulns
        cd.lookup_component_vulns = lambda *a, **k: calls.append(a[0]) or original(*a, **k)
        try:
            capecs, cwe_count = collect_capec_data(self.node, self.db, CAPECDatabase(),
                                                   None, self.board)
        finally:
            cd.lookup_component_vulns = original
        self.assertIn("TCP", calls)                     # протоколы тоже учитываются
        self.assertTrue(capecs)
        self.assertGreater(cwe_count, 0)
        best = max(capecs, key=lambda e: e["V"])
        self.assertGreater(best["V"], 0)
        self.assertTrue(best["cves"])
        self.assertTrue(best["stage"].startswith("Этап ") or best["stage"] == "--")


class TestPropertiesDisplay(unittest.TestCase):
    def test_i2_properties_hide_cpe_suffix(self):
        from dialogs.properties_dialog import ViewOnlyPropertiesDialog
        node = make_node([WIN10_21H2, CHROME, "Монитор: Dell E2420H||dell|e2420h|"],
                         ["Процессор: Intel Atom C3558||intel|atom_c3558|"])
        dlg = ViewOnlyPropertiesDialog.__new__(ViewOnlyPropertiesDialog)
        dlg.node, dlg.board = node, None
        dlg._get_neighbor_info = lambda port: ("", "", "", "")
        components = dlg._get_all_components()
        texts = [item["text"] for key, items in components.items()
                 if key != "🌐 Сетевые порты" for item in items]
        self.assertTrue(texts)
        self.assertFalse([t for t in texts if "||" in t], texts)
        self.assertIn("Процессор: Intel Atom C3558", texts)


if __name__ == "__main__":
    unittest.main()


class TestWindows(_PassportCase):
    """Окна открываются целиком: поиск в потоке, результат — через очередь."""

    def _pump(self, root, ready, timeout=15.0):
        import time
        deadline = time.time() + timeout
        while time.time() < deadline and not ready():
            root.update()
            time.sleep(0.02)
        return ready()

    def test_passport_and_capec_windows_open(self):
        import customtkinter as ctk
        import dialogs.capec_dialog as cd
        import dialogs.security_passport_dialog as spd
        clear_cache()
        db = self.db
        orig_spd, orig_cd = spd.CVEDatabase, cd.CVEDatabase
        spd.CVEDatabase = cd.CVEDatabase = lambda *a, **k: db
        root = ctk.CTk()
        try:
            dlg = spd.SecurityPassportDialog(root, self.node, board=self.board)
            self.assertTrue(self._pump(root, lambda: hasattr(dlg, "tree")))
            values = [dlg.tree.item(i)["values"] for i in dlg.tree.get_children()]
            self.assertGreater(len(values), 20)
            self.assertEqual(len(values[0]), len(spd.COLUMNS))
            self.assertFalse([v for v in values if any("||" in str(x) for x in v)])
            self.assertIn("Найдено уязвимостей", dlg.status_label.cget("text"))

            capec = cd.CAPECDialog(root, self.node, board=self.board)
            self.assertTrue(self._pump(root, lambda: not capec._loading_frame.winfo_exists()))
        finally:
            spd.CVEDatabase, cd.CVEDatabase = orig_spd, orig_cd
            root.destroy()


class TestPropertiesLoading(unittest.TestCase):
    def test_load_error_reaches_window_via_queue(self):
        """Ошибка фоновой загрузки доходит до окна (раньше — NameError в лямбде)."""
        import time
        from dialogs.properties_dialog import PropertiesDialog

        class FakeDialog:
            def __init__(self):
                self.calls = []

            def winfo_exists(self):
                return True

            def after(self, delay, func):
                self.calls.append(func)

        class BrokenCache:
            def is_loaded(self):
                raise RuntimeError("база недоступна")

        dlg = PropertiesDialog.__new__(PropertiesDialog)
        dlg.dialog, dlg.cache = FakeDialog(), BrokenCache()
        errors = []
        dlg.show_load_error = errors.append
        dlg.finish_loading = lambda: errors.append("done")
        dlg.load_data_async()
        deadline = time.time() + 5
        while not errors and time.time() < deadline:
            while dlg.dialog.calls:
                dlg.dialog.calls.pop(0)()
            time.sleep(0.01)
        self.assertEqual(errors, ["база недоступна"])
