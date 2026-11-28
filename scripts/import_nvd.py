"""
Скрипт импорта CVE из NVD NIST в нормализованную SQLite БД.

Создаёт файл `database/cve_database_v2.db` с тремя таблицами:
  - cve_entries:  CVE-записи (id, описание, CVSS, CWE, дата публикации)
  - cpe_entries:  уникальные CPE-компоненты (part, vendor, product, version)
  - cve_cpe_map:  связь M:N между CVE и CPE — с флагом vulnerable
                  и границами диапазона версий (схема 2)

Схема 2 (эта версия скрипта)
----------------------------
В конфигурациях NVD у каждого CPE есть флаг vulnerable: false означает,
что продукт — лишь платформа, на которой работает уязвимое ПО («Adobe Flash
на Windows»). Прежний импорт этот флаг терял, и Flash числился уязвимостью
Windows. Теряли и диапазоны versionStartIncluding/Excluding,
versionEndIncluding/Excluding — без них версию сравнить нельзя. Теперь
оба сохраняются в cve_cpe_map, программа определяет схему сама
(database/cve_db.py).

Откуда берутся данные
---------------------
1. **Зеркало NVD на GitHub (по умолчанию).** Fraunhofer FKIE ежедневно
   выкладывает все записи NVD в формате NVD API 2.0 одним архивом
   CVE-all.json.xz (~110 МБ):
   https://github.com/fkie-cad/nvd-json-data-feeds
   Записи те же, что отдаёт NVD API, — меняется только способ доставки.
   Загрузка занимает минуты, а не часы.
2. **NVD API напрямую** (--source nvd). Без ключа NVD отдаёт 5 страниц
   за 30 секунд, страница — ~12 МБ несжатого JSON: полная загрузка
   ~410 тыс. CVE идёт 2–3 часа и рвётся на нестабильной связи.
3. **Готовый файл** (--from-file): CVE-all.json.xz зеркала или фиды
   NVD nvdcve-2.0-*.json.gz.

Импорт идёт во временный файл «…db.new»; старая база заменяется только
после успешного завершения и сохраняется рядом как «…db.bak». Таблица
cpe_display_map из старой базы (отображаемые имена CPE-браузера)
переносится в новую.

Использование:
    python scripts/import_nvd.py                          # зеркало NVD (быстро)
    python scripts/import_nvd.py --source nvd [--api-key KEY]   # NVD API
    python scripts/import_nvd.py --from-file CVE-all.json.xz
    python scripts/import_nvd.py --check                  # какая схема у базы
    python scripts/import_nvd.py --limit 5000             # тест на 5000 записей

Перед запуском закройте программу: Windows не даёт заменить открытый файл.
"""

import argparse
import gzip
import http.client
import json
import lzma
import os
import re
import socket
import sqlite3
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime


# ---------------------------------------------------------------------------
# Константы
# ---------------------------------------------------------------------------

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
RESULTS_PER_PAGE = 2000          # максимум NVD API
DB_PATH = os.path.join(os.path.dirname(__file__), "..", "database", "cve_database_v2.db")
SCHEMA_VERSION = "2"             # 2 — флаг vulnerable и диапазоны версий в cve_cpe_map
RANGE_FIELDS = (
    ("versionStartIncluding", "version_start_including"),
    ("versionStartExcluding", "version_start_excluding"),
    ("versionEndIncluding",   "version_end_including"),
    ("versionEndExcluding",   "version_end_excluding"),
)
RATE_LIMIT_WITH_KEY = 0.7        # секунд между запросами (с ключом)
RATE_LIMIT_WITHOUT_KEY = 6.5     # секунд между запросами (без ключа)
PAGE_ATTEMPTS = 6                # попыток скачать одну страницу NVD API

# Зеркало NVD: все CVE одним архивом в формате NVD API 2.0
MIRROR_URL = ("https://github.com/fkie-cad/nvd-json-data-feeds/releases/"
              "latest/download/CVE-all.json.xz")
MIRROR_ATTEMPTS = 5              # попыток докачать архив (с продолжения)
USER_AGENT = "AnalysisSoftwareV2/2.0 (+scripts/import_nvd.py)"


# ---------------------------------------------------------------------------
# Создание БД
# ---------------------------------------------------------------------------

def create_database(db_path: str) -> sqlite3.Connection:
    """Создаёт новую SQLite БД с нормализованной схемой (схема 2)."""
    # Удаляем недокачанный временный файл прошлой попытки, если есть
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(db_path + suffix):
            os.remove(db_path + suffix)

    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA cache_size=-64000")  # 64MB cache

    conn.executescript("""
        CREATE TABLE IF NOT EXISTS cve_entries (
            cve_id       TEXT PRIMARY KEY,
            description  TEXT,
            cvss_v2      REAL,
            cvss_v3      REAL,
            cvss_v4      REAL,
            cwe_id       TEXT,
            published    TEXT
        );

        CREATE TABLE IF NOT EXISTS cpe_entries (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            part     TEXT NOT NULL,       -- 'a' (application), 'o' (OS), 'h' (hardware)
            vendor   TEXT NOT NULL,
            product  TEXT NOT NULL,
            version  TEXT DEFAULT '*',
            UNIQUE(part, vendor, product, version)
        );

        -- vulnerable = 0: продукт лишь платформа (в NVD vulnerable=false)
        -- version_*: диапазон версий из cpeMatch (у CPE с версией «*»)
        CREATE TABLE IF NOT EXISTS cve_cpe_map (
            cve_id   TEXT NOT NULL,
            cpe_id   INTEGER NOT NULL,
            vulnerable INTEGER NOT NULL DEFAULT 1,
            version_start_including TEXT,
            version_start_excluding TEXT,
            version_end_including   TEXT,
            version_end_excluding   TEXT,
            FOREIGN KEY (cve_id) REFERENCES cve_entries(cve_id),
            FOREIGN KEY (cpe_id) REFERENCES cpe_entries(id)
        );

        CREATE TABLE IF NOT EXISTS schema_info (
            key   TEXT PRIMARY KEY,
            value TEXT
        );

        -- Индексы для быстрого поиска
        CREATE INDEX IF NOT EXISTS idx_cpe_vendor_product ON cpe_entries(vendor, product);
        CREATE INDEX IF NOT EXISTS idx_cpe_part ON cpe_entries(part);
        CREATE INDEX IF NOT EXISTS idx_cve_cpe_cve ON cve_cpe_map(cve_id);
        CREATE INDEX IF NOT EXISTS idx_cve_cpe_cpe ON cve_cpe_map(cpe_id);
    """)
    conn.execute("INSERT OR REPLACE INTO schema_info VALUES ('cve_cpe_map', ?)",
                 (SCHEMA_VERSION,))

    conn.commit()
    print(f"[INFO] БД создана: {db_path}")
    return conn


def describe_schema(db_path: str) -> str:
    """Какая схема у существующей базы — для режима --check."""
    if not os.path.exists(db_path):
        return f"База не найдена: {db_path}"
    conn = sqlite3.connect(db_path)
    try:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(cve_cpe_map)")}
        count = conn.execute("SELECT COUNT(*) FROM cve_entries").fetchone()[0]
    finally:
        conn.close()
    if "vulnerable" in cols:
        return (f"Схема 2 (флаг vulnerable и диапазоны версий), CVE: {count:,}. "
                "Переимпорт не нужен.")
    return (f"Старая схема (без флага vulnerable и диапазонов), CVE: {count:,}. "
            "Рекомендуется переимпорт: python scripts/update_cve_database.py")


def copy_display_map(old_path: str, conn: sqlite3.Connection) -> int:
    """Переносит таблицу cpe_display_map из старой базы, если она там есть.

    Её создаёт не этот скрипт, а по ней паспорт находит CPE по отображаемому
    имени — при замене базы её нельзя потерять.
    """
    if not os.path.exists(old_path):
        return 0
    attached = False
    try:
        conn.execute("ATTACH DATABASE ? AS old", (old_path,))
        attached = True
        has = conn.execute("SELECT 1 FROM old.sqlite_master WHERE type='table' "
                           "AND name='cpe_display_map'").fetchone()
        if not has:
            return 0
        # Имена — только с указанием схемы: без «main.» DROP удалил бы
        # таблицу из подключённой старой базы
        conn.execute("DROP TABLE IF EXISTS main.cpe_display_map")
        conn.execute("CREATE TABLE main.cpe_display_map AS "
                     "SELECT * FROM old.cpe_display_map")
        conn.execute("CREATE INDEX IF NOT EXISTS main.idx_display_name "
                     "ON cpe_display_map(display_name)")
        conn.commit()
        return conn.execute("SELECT COUNT(*) FROM main.cpe_display_map").fetchone()[0]
    except sqlite3.Error as exc:
        print(f"[WARN] cpe_display_map не перенесена: {exc}")
        return 0
    finally:
        if attached:
            try:
                conn.execute("DETACH DATABASE old")
            except sqlite3.Error:
                pass


# ---------------------------------------------------------------------------
# Парсинг CPE 2.3
# ---------------------------------------------------------------------------

def parse_cpe23(cpe_str: str) -> dict:
    """Парсит строку CPE 2.3 в словарь {part, vendor, product, version}.

    Формат: cpe:2.3:part:vendor:product:version:update:edition:language:...
    """
    parts = cpe_str.split(":")
    if len(parts) < 6:
        return None

    return {
        "part":    parts[2],      # 'a', 'o', 'h'
        "vendor":  parts[3],
        "product": parts[4],
        "version": parts[5] if parts[5] != "*" else "*",
    }


# ---------------------------------------------------------------------------
# Парсинг одной CVE-записи из ответа NVD API
# ---------------------------------------------------------------------------

def parse_cve_entry(vuln: dict) -> tuple:
    """Парсит одну CVE из ответа NVD API.

    Returns:
        (cve_row, cpe_list) где
        cve_row = (cve_id, description, cvss_v2, cvss_v3, cvss_v4, cwe_id, published)
        cpe_list = list of dict {part, vendor, product, version, vulnerable,
                                 version_start_including, …, version_end_excluding}
    """
    cve = vuln.get("cve", {})
    cve_id = cve.get("id", "")

    # Описание (английское)
    descriptions = cve.get("descriptions", [])
    description = ""
    for desc in descriptions:
        if desc.get("lang") == "en":
            description = desc.get("value", "")
            break
    if not description and descriptions:
        description = descriptions[0].get("value", "")

    # CVSS
    metrics = cve.get("metrics", {})

    cvss_v2 = None
    for m in metrics.get("cvssMetricV2", []):
        score = m.get("cvssData", {}).get("baseScore")
        if score is not None:
            cvss_v2 = float(score)
            break

    cvss_v3 = None
    for key in ("cvssMetricV31", "cvssMetricV30"):
        for m in metrics.get(key, []):
            score = m.get("cvssData", {}).get("baseScore")
            if score is not None:
                cvss_v3 = float(score)
                break
        if cvss_v3 is not None:
            break

    cvss_v4 = None
    for m in metrics.get("cvssMetricV40", []):
        score = m.get("cvssData", {}).get("baseScore")
        if score is not None:
            cvss_v4 = float(score)
            break

    # CWE
    cwe_id = None
    for weakness in cve.get("weaknesses", []):
        for desc in weakness.get("description", []):
            val = desc.get("value", "")
            if val.startswith("CWE-"):
                cwe_id = val
                break
        if cwe_id:
            break

    # Дата публикации
    published = cve.get("published", "")[:10]  # YYYY-MM-DD

    # CPE из configurations — вместе с флагом vulnerable и диапазоном версий.
    # vulnerable=false означает платформу: «Flash Player (уязвим) на Windows
    # (не уязвима)». Без флага Windows получала уязвимости Flash.
    cpe_list = []
    seen_cpes = set()
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            negate = bool(node.get("negate"))
            for match in node.get("cpeMatch", []):
                criteria = match.get("criteria", "")
                if criteria and criteria.startswith("cpe:2.3:"):
                    parsed = parse_cpe23(criteria)
                    if parsed:
                        parsed["vulnerable"] = 1 if (match.get("vulnerable", True)
                                                     and not negate) else 0
                        for api_key, column in RANGE_FIELDS:
                            parsed[column] = match.get(api_key) or None
                        key = (parsed["part"], parsed["vendor"], parsed["product"],
                               parsed["version"], parsed["vulnerable"]) + tuple(
                            parsed[column] for _, column in RANGE_FIELDS)
                        if key not in seen_cpes:
                            seen_cpes.add(key)
                            cpe_list.append(parsed)

    cve_row = (cve_id, description, cvss_v2, cvss_v3, cvss_v4, cwe_id, published)
    return cve_row, cpe_list


# ---------------------------------------------------------------------------
# Вставка в БД
# ---------------------------------------------------------------------------

# Идентификаторы CPE, уже записанные в базу: без них на каждый CPE шёл
# лишний SELECT, а CPE повторяются из записи в запись тысячами
_CPE_IDS: dict = {}


def insert_batch(conn: sqlite3.Connection, cve_rows: list, cpe_data: dict):
    """Вставляет пачку CVE и CPE в БД.

    cpe_data = {cve_id: [list of cpe dicts]}
    """
    cursor = conn.cursor()

    # Вставка CVE
    cursor.executemany(
        "INSERT OR IGNORE INTO cve_entries (cve_id, description, cvss_v2, cvss_v3, cvss_v4, cwe_id, published) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        cve_rows
    )

    # Вставка CPE и маппинга
    map_rows = []
    for cve_id, cpes in cpe_data.items():
        for cpe in cpes:
            key = (cpe["part"], cpe["vendor"], cpe["product"], cpe["version"])
            cpe_id = _CPE_IDS.get(key)
            if cpe_id is None:
                # INSERT OR IGNORE для уникальности CPE
                cursor.execute(
                    "INSERT OR IGNORE INTO cpe_entries (part, vendor, product, version) VALUES (?, ?, ?, ?)",
                    key
                )
                cursor.execute(
                    "SELECT id FROM cpe_entries WHERE part=? AND vendor=? AND product=? AND version=?",
                    key
                )
                row = cursor.fetchone()
                if not row:
                    continue
                cpe_id = _CPE_IDS[key] = row[0]
            map_rows.append((cve_id, cpe_id, cpe.get("vulnerable", 1))
                            + tuple(cpe.get(column) for _, column in RANGE_FIELDS))

    cursor.executemany(
        "INSERT INTO cve_cpe_map (cve_id, cpe_id, vulnerable, "
        "version_start_including, version_start_excluding, "
        "version_end_including, version_end_excluding) VALUES (?, ?, ?, ?, ?, ?, ?)",
        map_rows
    )

    conn.commit()


# ---------------------------------------------------------------------------
# Общие шаги: пачки, итоги, замена базы
# ---------------------------------------------------------------------------

def _write_batch(conn: sqlite3.Connection, vulns: list) -> tuple:
    """Разбирает пачку записей NVD и пишет в базу. Returns (CVE, CPE-связей)."""
    cve_rows = []
    cpe_data = {}
    cpes = 0
    for vuln in vulns:
        cve_row, cpe_list = parse_cve_entry(vuln)
        if cve_row[0]:
            cve_rows.append(cve_row)
            cpe_data[cve_row[0]] = cpe_list
            cpes += len(cpe_list)
    insert_batch(conn, cve_rows, cpe_data)
    return len(cve_rows), cpes


def database_in_use(path: str) -> bool:
    """Открыта ли база другой программой (только Windows).

    Windows не даёт переименовать файл, открытый SQLite. Проверяем заранее,
    чтобы не скачивать и не собирать базу зря, если программа запущена.
    """
    if os.name != "nt" or not os.path.exists(path):
        return False
    probe = path + ".probe"
    try:
        os.replace(path, probe)
    except OSError:
        return True
    try:
        os.replace(probe, path)
    except OSError as exc:
        print(f"[ERROR] Не удалось вернуть имя базе ({exc}). "
              f"Переименуйте {probe} в {os.path.basename(path)} вручную.")
        raise
    return False


def _finalize(conn: sqlite3.Connection, tmp_path: str, final_path: str,
              start_time: float, source: str) -> bool:
    """Итоги импорта, перенос cpe_display_map, оптимизация и замена базы.

    Старая база не удаляется, а переименовывается в «…db.bak»: если с новой
    что-то не так, достаточно вернуть прежнее имя.
    """
    cursor = conn.cursor()
    db_cves = cursor.execute("SELECT COUNT(*) FROM cve_entries").fetchone()[0]
    db_cpes = cursor.execute("SELECT COUNT(*) FROM cpe_entries").fetchone()[0]
    db_maps = cursor.execute("SELECT COUNT(*) FROM cve_cpe_map").fetchone()[0]
    platform_maps = cursor.execute(
        "SELECT COUNT(*) FROM cve_cpe_map WHERE vulnerable = 0").fetchone()[0]
    top_vendors = cursor.execute("""
        SELECT vendor, COUNT(DISTINCT cve_id) as cnt
        FROM cpe_entries
        JOIN cve_cpe_map ON cpe_entries.id = cve_cpe_map.cpe_id
        WHERE cve_cpe_map.vulnerable = 1
        GROUP BY vendor
        ORDER BY cnt DESC
        LIMIT 10
    """).fetchall()
    part_stats = cursor.execute("""
        SELECT part,
               CASE part WHEN 'a' THEN 'Application'
                         WHEN 'o' THEN 'OS'
                         WHEN 'h' THEN 'Hardware'
                         ELSE part END as type_name,
               COUNT(*) as cnt
        FROM cpe_entries
        GROUP BY part
        ORDER BY cnt DESC
    """).fetchall()

    # Отображаемые имена CPE-браузера — из старой базы
    copied = copy_display_map(final_path, conn)
    if copied:
        print(f"[INFO]  Перенесена таблица cpe_display_map: {copied:,} строк")

    for key, value in (("source", source),
                       ("imported_at", datetime.now().isoformat(timespec="seconds")),
                       ("cve_count", str(db_cves))):
        conn.execute("INSERT OR REPLACE INTO schema_info VALUES (?, ?)", (key, value))
    conn.commit()

    # Статистика для планировщика запросов: без неё SQLite на 3+ млн связей
    # выбирает перебор вместо индекса (поиск по Windows шёл минуту)
    print("[INFO]  Оптимизация базы (ANALYZE)...")
    conn.execute("ANALYZE")
    conn.commit()
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    # Обычный режим журнала: база — один файл, без -wal/-shm рядом
    conn.execute("PRAGMA journal_mode=DELETE")
    conn.close()
    db_size = os.path.getsize(tmp_path) / (1024 * 1024)
    elapsed_total = time.time() - start_time

    backup = final_path + ".bak"
    try:
        if os.path.exists(final_path):
            if os.path.exists(backup):
                os.remove(backup)
            os.replace(final_path, backup)
        # Служебные файлы старой базы: к новой они не относятся
        for suffix in ("-wal", "-shm"):
            if os.path.exists(final_path + suffix):
                os.remove(final_path + suffix)
        os.replace(tmp_path, final_path)
    except OSError as exc:
        print(f"[ERROR] Не удалось заменить базу ({exc}). Закройте программу и "
              f"запустите обновление ещё раз (готовая база лежит в {tmp_path}).")
        return False

    print("=" * 60)
    print("ИМПОРТ ЗАВЕРШЁН")
    print("=" * 60)
    print(f"  Источник:      {source}")
    print(f"  Время:         {int(elapsed_total // 60)} мин {int(elapsed_total % 60)} сек")
    print(f"  Размер БД:     {db_size:.1f} МБ")
    print(f"  CVE записей:   {db_cves:,}")
    print(f"  CPE компонентов: {db_cpes:,}")
    print(f"  Связей CVE-CPE: {db_maps:,} (из них платформ, vulnerable=0: {platform_maps:,})")
    print()
    print("  Типы компонентов:")
    for part, type_name, cnt in part_stats:
        print(f"    {type_name}: {cnt:,}")
    print()
    print("  Топ-10 вендоров по количеству CVE:")
    for vendor, cnt in top_vendors:
        print(f"    {vendor}: {cnt:,} CVE")
    print()
    print(f"  Файл: {final_path}")
    if os.path.exists(backup):
        print(f"  Прежняя база сохранена: {backup} (можно удалить после проверки)")
    print("=" * 60)
    return True


# ---------------------------------------------------------------------------
# Скачивание из NVD API
# ---------------------------------------------------------------------------

# Сбои сети, после которых страницу стоит запросить ещё раз: обрыв ответа
# (IncompleteRead), сброс соединения, тайм-аут, недокачанный JSON
_RETRY_ERRORS = (urllib.error.URLError, http.client.HTTPException,
                 ConnectionError, socket.timeout, TimeoutError,
                 json.JSONDecodeError, UnicodeDecodeError)


def fetch_page(start_index: int, api_key: str = None,
               attempts: int = PAGE_ATTEMPTS) -> dict:
    """Скачивает одну страницу CVE из NVD API 2.0.

    Раньше обрыв ответа (IncompleteRead) не повторялся: страница
    пропускалась, импорт шёл дальше ещё час-два и в конце всё равно
    оставлял старую базу. Теперь страница запрашивается повторно с паузой,
    а если не скачалась за attempts попыток — импорт останавливается сразу.
    """
    params = {
        "startIndex": start_index,
        "resultsPerPage": RESULTS_PER_PAGE,
    }
    url = NVD_API_URL + "?" + urllib.parse.urlencode(params)

    last_error = None
    for attempt in range(1, attempts + 1):
        req = urllib.request.Request(url)
        req.add_header("User-Agent", USER_AGENT)
        req.add_header("Accept-Encoding", "gzip")
        if api_key:
            req.add_header("apiKey", api_key)
        try:
            with urllib.request.urlopen(req, timeout=180) as response:
                raw = response.read()
                if response.headers.get("Content-Encoding", "") == "gzip":
                    raw = gzip.decompress(raw)
            return json.loads(raw.decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code not in (403, 429, 500, 502, 503, 504):
                raise
            last_error = f"HTTP {e.code}: {e.reason}"
            wait = 30 if e.code in (403, 429) else 60
        except _RETRY_ERRORS as e:
            last_error = f"{type(e).__name__}: {e}"
            wait = min(15 * attempt, 120)
        if attempt < attempts:
            print(f"\n[WARN]  Страница с {start_index}: {last_error}. "
                  f"Повтор {attempt + 1}/{attempts} через {wait} с...")
            time.sleep(wait)
    raise RuntimeError(f"страница с {start_index} не скачалась за {attempts} "
                       f"попыток ({last_error})")


def run_import(api_key: str = None, limit: int = 0, db_path: str = None) -> bool:
    """Импорт напрямую из NVD API.

    Пишет во временный файл «…db.new» и заменяет им базу только после
    успешного завершения: прерванный импорт не оставляет программу без базы.

    Returns:
        True — база заменена новой
    """
    final_path = os.path.abspath(db_path or DB_PATH)
    db_path = final_path + ".new"
    _CPE_IDS.clear()
    print("[START] Импорт CVE из NVD NIST API 2.0")
    print(f"[INFO]  API key: {'***' + api_key[-4:] if api_key else 'НЕТ (медленный режим)'}")
    print(f"[INFO]  БД: {final_path} (запись во временный {os.path.basename(db_path)})")
    print(f"[INFO]  Лимит: {'без лимита' if not limit else f'{limit} записей'}")
    print()

    conn = create_database(db_path)
    rate_limit = RATE_LIMIT_WITH_KEY if api_key else RATE_LIMIT_WITHOUT_KEY
    start_time = time.time()

    try:
        # Первый запрос — узнаём общее количество
        print("[FETCH] Запрос #1 (определение общего количества CVE)...")
        data = fetch_page(0, api_key)
        total_results = data.get("totalResults", 0)
        print(f"[INFO]  Всего CVE в NVD: {total_results:,}")
        if limit:
            total_results = min(total_results, limit)
            print(f"[INFO]  Ограничено лимитом: {total_results:,}")

        total_pages = (total_results + RESULTS_PER_PAGE - 1) // RESULTS_PER_PAGE
        print(f"[INFO]  Страниц для скачивания: {total_pages}")
        print(f"[INFO]  Пауза между запросами: {rate_limit} с")
        print()

        total_cves, total_cpes = _write_batch(conn, data.get("vulnerabilities", []))
        print(f"[PAGE 1/{total_pages}] CVE: {total_cves:,} | CPE: {total_cpes:,}")

        for page in range(1, total_pages):
            start_index = page * RESULTS_PER_PAGE
            if limit and start_index >= limit:
                break
            time.sleep(rate_limit)
            data = fetch_page(start_index, api_key)
            cves, cpes = _write_batch(conn, data.get("vulnerabilities", []))
            total_cves += cves
            total_cpes += cpes

            elapsed = time.time() - start_time
            speed = total_cves / max(elapsed, 1)
            remaining = (total_results - total_cves) / max(speed, 1)
            print(f"[PAGE {page + 1}/{total_pages}] "
                  f"CVE: {total_cves:,}/{total_results:,} "
                  f"({total_cves * 100 // max(total_results, 1)}%) | "
                  f"CPE: {total_cpes:,} | "
                  f"~{int(remaining // 60)}м {int(remaining % 60)}с осталось",
                  flush=True)
    except Exception as exc:      # noqa: BLE001 — сообщаем и оставляем старую базу
        conn.close()
        print(f"\n[ERROR] Импорт остановлен: {exc}")
        print("[ERROR] Прежняя база не изменена.")
        return False

    print()
    return _finalize(conn, db_path, final_path, start_time,
                     f"NVD API 2.0 ({NVD_API_URL})")


# ---------------------------------------------------------------------------
# Зеркало NVD и готовые файлы
# ---------------------------------------------------------------------------

def download_mirror(dest_path: str, url: str = MIRROR_URL,
                    attempts: int = MIRROR_ATTEMPTS) -> str:
    """Скачивает архив зеркала NVD, при обрыве — докачивает с места обрыва.

    Целостность проверяется трижды: размер по Content-Length, контрольная
    сумма внутри .xz (её сверяет распаковщик) и число записей из заголовка
    файла (сверяет FeedReader).
    """
    part = dest_path + ".part"
    last_error = None
    for attempt in range(1, attempts + 1):
        have = os.path.getsize(part) if os.path.exists(part) else 0
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
        if have:
            req.add_header("Range", f"bytes={have}-")
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                if have and resp.status != 206:
                    have = 0                     # сервер начал заново
                total = int(resp.headers.get("Content-Length") or 0) + have
                mode = "ab" if have else "wb"
                done = have
                next_report = 0
                started = time.time()
                with open(part, mode) as out:
                    while True:
                        chunk = resp.read(1 << 20)
                        if not chunk:
                            break
                        out.write(chunk)
                        done += len(chunk)
                        if total and done * 100 // total >= next_report:
                            speed = (done - have) / max(time.time() - started, 0.1)
                            print(f"[DOWNLOAD] {done / 1048576:.1f} / "
                                  f"{total / 1048576:.1f} МБ "
                                  f"({done * 100 // total}%) — "
                                  f"{speed / 1048576:.1f} МБ/с", flush=True)
                            next_report += 10
            if total and done != total:
                raise IOError(f"получено {done} из {total} байт")
            os.replace(part, dest_path)
            return dest_path
        except urllib.error.HTTPError as exc:
            if exc.code == 416:                  # уже скачано целиком
                os.replace(part, dest_path)
                return dest_path
            last_error = f"HTTP {exc.code}: {exc.reason}"
        except (_RETRY_ERRORS + (IOError,)) as exc:
            last_error = f"{type(exc).__name__}: {exc}"
        if attempt < attempts:
            wait = 10 * attempt
            print(f"[WARN]  Загрузка прервалась ({last_error}). "
                  f"Продолжу через {wait} с ({attempt + 1}/{attempts})...")
            time.sleep(wait)
    raise RuntimeError(f"архив зеркала не скачался ({last_error})")


class FeedReader:
    """Потоковое чтение файла с записями NVD без загрузки его в память.

    Понимает оба формата:
      - зеркало FKIE: {"cve_count": N, "cve_items": [ {запись CVE}, … ]}
      - фиды и ответы NVD API: {"totalResults": N, "vulnerabilities":
        [ {"cve": {запись CVE}}, … ]}
    Распакованный архив весит ~2,5 ГБ: целиком json.load его не прочесть,
    поэтому записи разбираются по одной через JSONDecoder.raw_decode.
    """

    CHUNK = 4 * 1024 * 1024

    def __init__(self, path: str):
        self.path = path
        self.expected = None       # число записей из заголовка файла
        self.timestamp = ""        # дата выгрузки (у зеркала)
        self.count = 0

    def _open(self):
        low = self.path.lower()
        if low.endswith(".xz"):
            return lzma.open(self.path, "rt", encoding="utf-8")
        if low.endswith(".gz"):
            return gzip.open(self.path, "rt", encoding="utf-8")
        return open(self.path, "r", encoding="utf-8")

    def __iter__(self):
        decoder = json.JSONDecoder()
        with self._open() as handle:
            buf = ""
            eof = False

            # Заголовок — всё до начала массива записей
            match = None
            while match is None:
                chunk = handle.read(self.CHUNK)
                if not chunk:
                    raise ValueError("в файле нет массива cve_items / vulnerabilities")
                buf += chunk
                match = re.search(r'"(cve_items|vulnerabilities)"\s*:\s*\[', buf)
            head = buf[:match.start()]
            wrap = match.group(1) == "cve_items"
            found = (re.search(r'"cve_count"\s*:\s*(\d+)', head)
                     or re.search(r'"totalResults"\s*:\s*(\d+)', head))
            if found:
                self.expected = int(found.group(1))
            stamp = re.search(r'"timestamp"\s*:\s*"([^"]+)"', head)
            if stamp:
                self.timestamp = stamp.group(1)
            buf = buf[match.end():]
            pos = 0

            while True:
                # Пропуск пробелов и запятых между записями
                while True:
                    while pos < len(buf) and buf[pos] in " \t\r\n,":
                        pos += 1
                    if pos < len(buf) or eof:
                        break
                    chunk = handle.read(self.CHUNK)
                    eof = not chunk
                    buf, pos = buf[pos:] + chunk, 0
                if pos >= len(buf):
                    raise ValueError("файл оборван: нет конца массива записей")
                if buf[pos] == "]":
                    return
                if buf[pos] != "{":
                    raise ValueError(f"неожиданный символ {buf[pos]!r} "
                                     f"после записи {self.count}")
                try:
                    item, end = decoder.raw_decode(buf, pos)
                except json.JSONDecodeError:
                    if eof:
                        raise
                    chunk = handle.read(self.CHUNK)   # запись не дочитана
                    eof = not chunk
                    buf, pos = buf[pos:] + chunk, 0
                    continue
                pos = end
                self.count += 1
                yield {"cve": item} if wrap else item
                if pos > self.CHUNK:
                    buf, pos = buf[pos:], 0


def run_import_from_file(path: str, db_path: str = None, limit: int = 0,
                         source: str = "") -> bool:
    """Импорт из файла зеркала NVD (CVE-all.json.xz) или фида NVD.

    Returns:
        True — база заменена новой
    """
    final_path = os.path.abspath(db_path or DB_PATH)
    tmp_path = final_path + ".new"
    _CPE_IDS.clear()
    source = source or os.path.basename(path)
    print(f"[START] Импорт CVE из файла {path}")
    print(f"[INFO]  БД: {final_path} (запись во временный {os.path.basename(tmp_path)})")
    print()

    conn = create_database(tmp_path)
    start_time = time.time()
    reader = FeedReader(path)
    batch = []
    batches = 0
    total_cves = total_cpes = 0
    try:
        for vuln in reader:
            batch.append(vuln)
            if len(batch) >= RESULTS_PER_PAGE:
                cves, cpes = _write_batch(conn, batch)
                total_cves += cves
                total_cpes += cpes
                batch = []
                batches += 1
                if batches % 10 == 0:
                    expected = f"/{reader.expected:,}" if reader.expected else ""
                    print(f"[IMPORT] CVE: {total_cves:,}{expected} | CPE-связей: "
                          f"{total_cpes:,} | {int(time.time() - start_time)} с",
                          flush=True)
            if limit and reader.count >= limit:
                break
        if batch:
            cves, cpes = _write_batch(conn, batch)
            total_cves += cves
            total_cpes += cpes
        if reader.timestamp:
            print(f"[INFO]  Дата выгрузки NVD: {reader.timestamp}")
        if not limit and reader.expected is not None and reader.count != reader.expected:
            raise ValueError(f"в файле {reader.count:,} записей, а по заголовку "
                             f"должно быть {reader.expected:,} — файл повреждён")
    except Exception as exc:      # noqa: BLE001 — сообщаем и оставляем старую базу
        conn.close()
        print(f"\n[ERROR] Импорт остановлен: {type(exc).__name__}: {exc}")
        print("[ERROR] Прежняя база не изменена.")
        return False

    print(f"[INFO]  Прочитано записей: {reader.count:,}")
    if reader.timestamp:
        source = f"{source}, выгрузка {reader.timestamp}"
    return _finalize(conn, tmp_path, final_path, start_time, source)


def run_import_mirror(db_path: str = None, limit: int = 0,
                      keep_download: bool = False, url: str = MIRROR_URL) -> bool:
    """Скачивает архив зеркала NVD и импортирует его (по умолчанию).

    Returns:
        True — база заменена новой
    """
    final_path = os.path.abspath(db_path or DB_PATH)
    archive = os.path.join(os.path.dirname(final_path), "CVE-all.json.xz")
    print("[START] Обновление базы CVE из зеркала NVD (Fraunhofer FKIE)")
    print(f"[INFO]  Адрес: {url}")
    try:
        download_mirror(archive, url)
    except Exception as exc:      # noqa: BLE001
        print(f"[ERROR] {exc}")
        print("[ERROR] Прежняя база не изменена. Можно загрузить напрямую из NVD: "
              "python scripts/update_cve_database.py --api (2–3 часа)")
        return False
    print(f"[INFO]  Архив: {archive} ({os.path.getsize(archive) / 1048576:.1f} МБ)")
    ok = run_import_from_file(archive, final_path, limit,
                              source="NVD (зеркало github.com/fkie-cad/nvd-json-data-feeds)")
    if ok and not keep_download:
        try:
            os.remove(archive)
        except OSError:
            pass
    return ok


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Импорт CVE из NVD NIST в SQLite БД (схема 2)"
    )
    parser.add_argument(
        "--source", choices=("mirror", "nvd"), default=None,
        help="mirror — зеркало NVD на GitHub (по умолчанию), nvd — NVD API напрямую"
    )
    parser.add_argument(
        "--api-key",
        help="API key для NVD API (https://nvd.nist.gov/developers/request-an-api-key)"
    )
    parser.add_argument(
        "--from-file", default=None,
        help="Импорт из готового файла: CVE-all.json.xz зеркала или фид NVD .json(.gz)"
    )
    parser.add_argument(
        "--db", default=None,
        help="Путь к базе (по умолчанию database/cve_database_v2.db)"
    )
    parser.add_argument(
        "--check", action="store_true",
        help="Только показать, какая схема у существующей базы"
    )
    parser.add_argument(
        "--limit", type=int, default=0,
        help="Ограничить количество CVE для тестирования (0 = без лимита)"
    )
    parser.add_argument(
        "--keep-download", action="store_true",
        help="Не удалять скачанный архив зеркала после импорта"
    )
    args = parser.parse_args(argv)

    db = os.path.abspath(args.db or DB_PATH)
    if args.check:
        print(describe_schema(db))
        return 0
    if database_in_use(db):
        print("[ERROR] База открыта другой программой. Закройте АС ЦКБ "
              "(и окно базы в PyCharm, если открыто) и запустите снова.")
        return 1

    if args.from_file:
        ok = run_import_from_file(args.from_file, db, args.limit)
    elif args.source == "nvd" or (args.source is None and args.api_key):
        ok = run_import(api_key=args.api_key, limit=args.limit, db_path=db)
    else:
        ok = run_import_mirror(db, args.limit, args.keep_download)
    if ok:
        print(describe_schema(db))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
