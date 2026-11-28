"""
Обновление базы CVE до схемы 2 — запуск одной кнопкой Run в PyCharm.

Что делает:
    1. Показывает, какая схема у текущей базы database/cve_database_v2.db.
    2. Загружает все CVE заново (scripts/import_nvd.py) — с флагом
       vulnerable и диапазонами версий. По умолчанию — из зеркала NVD на
       GitHub (Fraunhofer FKIE, архив ~110 МБ, обновляется ежедневно):
       это те же записи NVD, загрузка занимает минуты. Пишет во временный
       файл cve_database_v2.db.new и заменяет им базу только после
       успешного завершения; прежняя база остаётся рядом как
       cve_database_v2.db.bak.
    3. Снова показывает схему — должно быть «Схема 2».

Перед запуском закройте программу: Windows не даёт заменить открытый файл.

Запуск напрямую из NVD API — с параметром --api (2–3 часа без ключа).
Ключ NVD API ускоряет этот режим: переменная окружения NVD_API_KEY или
одна строка в файле scripts/nvd_api_key.txt.

Ход обновления дублируется в файл scripts/import_nvd.log.
"""

import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
LOG_PATH = os.path.join(HERE, "import_nvd.log")
KEY_FILE = os.path.join(HERE, "nvd_api_key.txt")

if HERE not in sys.path:
    sys.path.insert(0, HERE)


class _Tee:
    """Пишет вывод и в консоль, и в журнал — построчно, без задержки."""

    def __init__(self, *streams):
        self.streams = streams

    def write(self, text):
        for stream in self.streams:
            try:
                stream.write(text)
                stream.flush()
            except Exception:      # noqa: BLE001 — журнал не должен ронять импорт
                pass
        return len(text)

    def flush(self):
        for stream in self.streams:
            try:
                stream.flush()
            except Exception:      # noqa: BLE001
                pass


def _api_key():
    key = os.environ.get("NVD_API_KEY", "").strip()
    if key:
        return key
    if os.path.exists(KEY_FILE):
        with open(KEY_FILE, encoding="utf-8") as handle:
            return handle.read().strip() or None
    return None


def main() -> int:
    use_api = "--api" in sys.argv[1:]
    log = open(LOG_PATH, "w", encoding="utf-8")
    sys.stdout = _Tee(sys.__stdout__, log)
    sys.stderr = _Tee(sys.__stderr__, log)
    ok = False
    try:
        import import_nvd

        db_path = os.path.abspath(import_nvd.DB_PATH)
        print(f"[{time.strftime('%H:%M:%S')}] Текущая база: {db_path}")
        print(import_nvd.describe_schema(db_path))
        print()

        if import_nvd.database_in_use(db_path):
            print("[FAILED] База открыта другой программой. Закройте АС ЦКБ "
                  "и запустите обновление снова.")
            return 1

        if use_api:
            ok = import_nvd.run_import(api_key=_api_key())
        else:
            ok = import_nvd.run_import_mirror()

        print()
        print(f"[{time.strftime('%H:%M:%S')}] Проверка после импорта:")
        print(import_nvd.describe_schema(db_path))
        print("[DONE]" if ok else "[FAILED] База не обновлена — причина выше.")
    except Exception as exc:      # noqa: BLE001 — показываем причину в журнале
        import traceback
        traceback.print_exc()
        print(f"[FAILED] {exc}")
    finally:
        sys.stdout = sys.__stdout__
        sys.stderr = sys.__stderr__
        log.close()
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
