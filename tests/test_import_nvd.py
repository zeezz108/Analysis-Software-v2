"""Импорт базы CVE: scripts/import_nvd.py и scripts/update_cve_database.py.

Проверяется то, что ломалось при первом переимпорте 16.10.2026:
страница NVD API, оборванная на середине (IncompleteRead), пропускалась
и импорт шёл дальше ещё два часа; а также новый путь — импорт из архива
зеркала NVD (CVE-all.json.xz), его потоковое чтение и замена базы.
"""

import contextlib
import io
import json
import lzma
import os
import shutil
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

from helpers import ROOT

sys.path.insert(0, os.path.join(ROOT, "scripts"))
import import_nvd  # noqa: E402


def _cve(n, vendor="adobe", product="flash_player", vulnerable=True, extra_text=""):
    """Запись CVE в формате NVD API 2.0."""
    return {
        "id": f"CVE-2026-{n:05d}",
        "published": "2026-10-01T10:00:00.000",
        "descriptions": [{"lang": "en", "value": f"Issue {n} {extra_text}"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5}}]},
        "weaknesses": [{"description": [{"value": "CWE-787"}]}],
        "configurations": [{"nodes": [{"cpeMatch": [
            {"vulnerable": vulnerable,
             "criteria": f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*",
             "versionEndExcluding": "2.0"},
            {"vulnerable": False,
             "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}]}]}],
    }


def _mirror_file(path, items, count=None, indent=2):
    """Файл в формате зеркала FKIE: {"cve_count": N, "cve_items": [...]}."""
    data = {"timestamp": "2026-10-16T00:00:15+00:00",
            "cve_count": len(items) if count is None else count,
            "feed_name": "CVE-all", "cve_items": items}
    text = json.dumps(data, indent=indent, ensure_ascii=False)
    if path.endswith(".xz"):
        with lzma.open(path, "wt", encoding="utf-8") as fh:
            fh.write(text)
    else:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
    return path


def _quiet(func, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        result = func(*args, **kwargs)
    return result, out.getvalue()


class FeedReaderTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="feed_")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_reads_every_item_across_chunk_boundaries(self):
        """Записи на стыке кусков чтения не теряются и не дублируются."""
        items = [_cve(i, extra_text="x" * (i * 37 % 900)) for i in range(1, 400)]
        path = _mirror_file(os.path.join(self.tmp, "all.json.xz"), items)
        reader = import_nvd.FeedReader(path)
        reader.CHUNK = 1000          # много стыков на маленьком файле
        ids = [v["cve"]["id"] for v in reader]
        self.assertEqual(ids, [i["id"] for i in items])
        self.assertEqual(reader.expected, 399)
        self.assertEqual(reader.timestamp, "2026-10-16T00:00:15+00:00")

    def test_nvd_feed_format(self):
        """Фид NVD (vulnerabilities: [{"cve": …}]) читается так же."""
        path = os.path.join(self.tmp, "nvdcve-2.0-2026.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"totalResults": 2, "vulnerabilities": [
                {"cve": _cve(1)}, {"cve": _cve(2)}]}, fh)
        reader = import_nvd.FeedReader(path)
        self.assertEqual([v["cve"]["id"] for v in reader],
                         ["CVE-2026-00001", "CVE-2026-00002"])
        self.assertEqual(reader.expected, 2)

    def test_truncated_file_is_an_error(self):
        path = os.path.join(self.tmp, "cut.json")
        _mirror_file(path, [_cve(1), _cve(2)])
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text[: len(text) // 2])
        with self.assertRaises(ValueError):
            list(import_nvd.FeedReader(path))


class ImportFromFileTest(unittest.TestCase):

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="imp_file_")
        self.db = os.path.join(self.tmp, "cve_database_v2.db")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _old_db(self):
        """Старая база: схема 1, cpe_display_map, служебные файлы WAL."""
        old = sqlite3.connect(self.db)
        old.execute("CREATE TABLE cve_entries (cve_id TEXT PRIMARY KEY)")
        old.execute("CREATE TABLE cve_cpe_map (cve_id TEXT, cpe_id INTEGER)")
        old.execute("INSERT INTO cve_entries VALUES ('CVE-1999-0001')")
        old.execute("CREATE TABLE cpe_display_map (display_name TEXT, vendor TEXT, "
                    "product TEXT, version TEXT)")
        old.execute("INSERT INTO cpe_display_map VALUES ('Adobe Flash', 'adobe', "
                    "'flash_player', '')")
        old.commit()
        old.close()
        for suffix in ("-wal", "-shm"):
            with open(self.db + suffix, "wb") as fh:
                fh.write(b"" if suffix == "-wal" else b"\0" * 32768)

    def test_import_replaces_db_keeps_backup_and_display_map(self):
        self._old_db()
        archive = _mirror_file(os.path.join(self.tmp, "CVE-all.json.xz"),
                               [_cve(i) for i in range(1, 4501)])
        ok, out = _quiet(import_nvd.run_import_from_file, archive, self.db)
        self.assertTrue(ok, out)
        self.assertFalse(os.path.exists(self.db + ".new"))
        self.assertFalse(os.path.exists(self.db + "-wal"))
        self.assertFalse(os.path.exists(self.db + "-shm"))
        # Прежняя база цела рядом
        bak = sqlite3.connect(self.db + ".bak")
        self.assertEqual(bak.execute("SELECT cve_id FROM cve_entries").fetchall(),
                         [("CVE-1999-0001",)])
        bak.close()

        conn = sqlite3.connect(self.db)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM cve_entries").fetchone()[0], 4500)
        self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0], "delete")
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM cpe_display_map").fetchone()[0], 1)
        self.assertGreater(conn.execute("SELECT COUNT(*) FROM sqlite_stat1").fetchone()[0], 0)
        platforms = conn.execute(
            "SELECT COUNT(*) FROM cve_cpe_map WHERE vulnerable = 0").fetchone()[0]
        self.assertEqual(platforms, 4500)
        source = dict(conn.execute("SELECT key, value FROM schema_info"))
        self.assertIn("2026-10-16T00:00:15", source["source"])
        conn.close()
        self.assertIn("Схема 2", import_nvd.describe_schema(self.db))

    def test_count_mismatch_keeps_old_db(self):
        """Записей меньше, чем обещает заголовок, — старая база не трогается."""
        self._old_db()
        archive = _mirror_file(os.path.join(self.tmp, "CVE-all.json.xz"),
                               [_cve(1), _cve(2)], count=3)
        ok, out = _quiet(import_nvd.run_import_from_file, archive, self.db)
        self.assertFalse(ok)
        self.assertIn("повреждён", out)
        self.assertFalse(os.path.exists(self.db + ".bak"))
        self.assertIn("Старая схема", import_nvd.describe_schema(self.db))

    def test_mirror_download_resumes_after_break(self):
        """Оборванная загрузка архива продолжается с места обрыва (Range)."""
        payload = os.urandom(3 * 1024 * 1024 + 17)
        archive = os.path.join(self.tmp, "CVE-all.json.xz")
        with open(archive + ".part", "wb") as fh:
            fh.write(payload[:1_000_000])          # обрыв прошлой попытки
        seen = {}

        class _Resp(io.BytesIO):
            status = 206

            def __init__(self, data):
                super().__init__(data)
                self.headers = {"Content-Length": str(len(data))}

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        def fake_urlopen(req, timeout=None):
            seen["range"] = req.get_header("Range")
            return _Resp(payload[1_000_000:])

        with mock.patch.object(import_nvd.urllib.request, "urlopen", fake_urlopen):
            _quiet(import_nvd.download_mirror, archive)
        self.assertEqual(seen["range"], "bytes=1000000-")
        with open(archive, "rb") as fh:
            self.assertEqual(fh.read(), payload)


class NvdApiRetryTest(unittest.TestCase):
    """Обрыв ответа NVD API повторяется, а не пропускается страница."""

    def test_incomplete_read_is_retried(self):
        import http.client
        calls = []

        class _Resp(io.BytesIO):
            headers = {}

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        def fake_urlopen(req, timeout=None):
            calls.append(req.full_url)
            if len(calls) < 3:
                raise http.client.IncompleteRead(b"x" * 10, 1000)
            return _Resp(json.dumps({"totalResults": 0, "vulnerabilities": []}).encode())

        with mock.patch.object(import_nvd.urllib.request, "urlopen", fake_urlopen), \
                mock.patch.object(import_nvd.time, "sleep", lambda s: None):
            data, _out = _quiet(import_nvd.fetch_page, 2000)
        self.assertEqual(len(calls), 3)
        self.assertEqual(data["totalResults"], 0)

    def test_failed_page_stops_import_and_keeps_old_db(self):
        tmp = tempfile.mkdtemp(prefix="imp_api_")
        try:
            db = os.path.join(tmp, "cve.db")
            sqlite3.connect(db).close()
            first = {"totalResults": 4000, "vulnerabilities": [{"cve": _cve(1)}]}
            calls = []

            def fake_fetch(start, key=None):
                calls.append(start)
                if start == 0:
                    return first
                raise RuntimeError("страница с 2000 не скачалась за 6 попыток")

            with mock.patch.object(import_nvd, "fetch_page", fake_fetch), \
                    mock.patch.object(import_nvd.time, "sleep", lambda s: None):
                ok, out = _quiet(import_nvd.run_import, None, 0, db)
            self.assertFalse(ok)
            self.assertEqual(calls, [0, 2000])          # дальше не пошёл
            self.assertIn("Прежняя база не изменена", out)
            self.assertFalse(os.path.exists(db + ".bak"))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
