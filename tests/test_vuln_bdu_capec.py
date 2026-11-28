"""БДУ ФСТЭК, CAPEC и каталог: database/bdu_db.py, capec_db.py, catalog_db.py.

У8 — запись БДУ с наибольшим E и поиск кириллицы без учёта регистра;
У9 — конструкторы с путём к базе; этапы ККА — названия с плаката.
"""

import os
import shutil
import tempfile
import unittest

import tests.helpers as helpers
from tests.test_vuln_fixtures import build_bdu_db

from config.kka_stages import stage_label
from database.bdu_db import BDUDatabase
from database.capec_db import CAPECDatabase
from database.catalog_db import ComponentCatalog


class TestBdu(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="vuln_bdu_")
        path = build_bdu_db(os.path.join(cls.tmp, "bdu.db"), [
            # Две записи на одну CVE: первая без сведений, вторая — с эксплойтом
            {"bdu_id": "BDU:2021-00001", "cve_id": "CVE-2021-1111",
             "description": "вызвать отказ в обслуживании", "fix_status": "Данные уточняются",
             "publish_date": "2021-01-01"},
            {"bdu_id": "BDU:2021-00002", "cve_id": "CVE-2021-1111, USN-1-1",
             "description": "выполнить произвольный код",
             "fix_status": "Существует в открытом доступе", "publish_date": "2021-02-01"},
            {"bdu_id": "BDU:2023-00004", "cve_id": "", "description": "y",
             "product": "РЕД ОС (запись в едином реестре российских программ №3751)"},
        ])
        cls.db = BDUDatabase(path)

    @classmethod
    def tearDownClass(cls):
        cls.db.close()
        BDUDatabase._instances.pop(cls.db._db_path, None)
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_u8_record_with_highest_e_wins(self):
        record = self.db.get_many_by_cve(["CVE-2021-1111"])["CVE-2021-1111"]
        self.assertEqual(record["bdu_id"], "BDU:2021-00002")
        self.assertEqual(record["exploit_status"], "Существует в открытом доступе")
        self.assertEqual(self.db.get_by_cve("cve-2021-1111")["bdu_id"], "BDU:2021-00002")

    def test_u8_cyrillic_case_insensitive(self):
        for query in ("РЕД ОС", "Ред ОС", "ред ос"):
            found = [r["bdu_id"] for r in self.db.search_by_product(product=query)]
            self.assertEqual(found, ["BDU:2023-00004"], query)

    def test_u9_path_singleton(self):
        self.assertIs(self.db, BDUDatabase(self.db._db_path))
        self.assertTrue(self.db.available)

    def test_by_bdu_id(self):
        self.assertIn("BDU:2023-00004", self.db.get_many_by_bdu_id(["BDU:2023-00004"]))


class TestCapec(unittest.TestCase):
    def test_u9_capec_database_accepts_path(self):
        path = os.path.join(helpers.ROOT, "database", "capec_database.db")
        self.assertIs(CAPECDatabase(path), CAPECDatabase())
        self.assertTrue(CAPECDatabase(path).available)

    def test_stage_labels_from_poster(self):
        db = CAPECDatabase()
        labels = {stage_label(n) for n in (1, 2, 3, 4)}
        # Номер этапа — по прежней логике (иерархия категорий), подпись — с плаката
        self.assertEqual(db.get_bdu_stage(92), stage_label(2))
        self.assertEqual(db.get_bdu_stage(540), stage_label(2))
        self.assertEqual(db.get_bdu_stage(147), stage_label(4))
        for capec_id in (100, 116, 122, 153, 242, 560):
            stage = db.get_bdu_stage(capec_id)
            self.assertTrue(stage in labels or stage == "--", (capec_id, stage))
        for mapping in (db._ATTACK_STAGE.values(), db._STAGE_NAMES.values()):
            self.assertTrue(set(mapping) <= labels)
        self.assertNotIn("Внедрение и легализация", " ".join(db._STAGE_NAMES.values()))


class TestCatalog(unittest.TestCase):
    def test_registry_unknown_without_catalog(self):
        tmp = tempfile.mkdtemp(prefix="vuln_cat_")
        try:
            catalog = ComponentCatalog(os.path.join(tmp, "нет.db"))   # У9: путь принимается
            self.assertFalse(catalog.available)
            self.assertEqual(catalog.registry_label(title="Intel Core i7"), "нет данных")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
