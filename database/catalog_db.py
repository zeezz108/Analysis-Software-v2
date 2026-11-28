"""
Модуль запросов к каталогу компонентов (component_catalog.db).

Предоставляет иерархический поиск: категория → вендор → продукт → версия.
Объединяет NVD CPE и российские компоненты в едином интерфейсе.
"""

import os
import sqlite3
from typing import List, Dict, Optional, Tuple

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def _rulower(value):
    """Приведение к нижнему регистру с поддержкой кириллицы.

    Встроенный LOWER() в SQLite работает только с латиницей, поэтому
    сравнение русских названий без этой замены всегда даёт промах.
    """
    return value.lower() if isinstance(value, str) else value


class ComponentCatalog:
    """Синглтон для работы с каталогом компонентов."""

    _instance = None
    _instances: Dict[str, "ComponentCatalog"] = {}
    _connection = None

    def __new__(cls, db_path: Optional[str] = None):
        # Один экземпляр на файл базы; раньше ComponentCatalog(path) падал TypeError
        key = os.path.normcase(os.path.abspath(
            db_path or os.path.join(BASE_DIR, "component_catalog.db")))
        instance = cls._instances.get(key)
        if instance is None:
            instance = super().__new__(cls)
            instance._db_path = key
            cls._instances[key] = instance
        if db_path is None:
            cls._instance = instance
        return instance

    def __init__(self, db_path: Optional[str] = None):
        if self._connection is not None:
            return

        db_path = db_path or getattr(self, "_db_path", None) or os.path.join(
            BASE_DIR, "component_catalog.db")

        if not os.path.exists(db_path):
            print(f"[CATALOG] БД не найдена: {db_path}")
            self._connection = None
            return

        print(f"[CATALOG] Подключение к: {db_path}")
        self._connection = sqlite3.connect(db_path, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row

        # Встроенный LOWER() в SQLite умеет только латиницу: LOWER('Эльбрус')
        # возвращает строку без изменений, и поиск по русским названиям
        # не находит ничего. Подменяем на функцию Python.
        self._connection.create_function('rulower', 1, _rulower)

    @property
    def available(self) -> bool:
        return self._connection is not None

    # ─── Категории ───

    def get_categories(self, part: str = None) -> List[str]:
        """Возвращает список категорий."""
        if not self._connection:
            return []

        conditions = ["category != ''"]
        params = []
        if part:
            conditions.append("part = ?")
            params.append(part)

        # NVD
        query = f"""
            SELECT category, COUNT(*) as cnt FROM components
            WHERE {' AND '.join(conditions)}
            GROUP BY category
        """
        cursor = self._connection.cursor()
        cursor.execute(query, params)
        cats = {r[0]: r[1] for r in cursor.fetchall()}

        # Российские
        query_ru = f"""
            SELECT category, COUNT(*) as cnt FROM russian_components
            WHERE {' AND '.join(conditions)}
            GROUP BY category
        """
        cursor.execute(query_ru, params)
        for r in cursor.fetchall():
            cats[r[0]] = cats.get(r[0], 0) + r[1]

        return sorted(cats.keys())

    # ─── Вендоры ───

    def get_vendors(self, category: str = None, part: str = None,
                    search: str = "", limit: int = 200) -> List[str]:
        """Возвращает список вендоров для категории."""
        if not self._connection:
            return []

        cursor = self._connection.cursor()
        vendors = set()

        # NVD
        conds = []
        params = []
        if category:
            conds.append("category = ?")
            params.append(category)
        if part:
            conds.append("part = ?")
            params.append(part)
        where = " AND ".join(conds) if conds else "1=1"

        cursor.execute(f"""
            SELECT DISTINCT vendor FROM components
            WHERE {where} AND deprecated = 0
            ORDER BY vendor LIMIT ?
        """, params + [limit])
        for r in cursor.fetchall():
            vendors.add(r[0])

        # Российские
        cursor.execute(f"""
            SELECT DISTINCT vendor FROM russian_components
            WHERE {where}
            ORDER BY vendor LIMIT ?
        """, params + [limit])
        for r in cursor.fetchall():
            vendors.add(r[0])

        result = sorted(vendors)
        if search:
            sl = search.lower()
            result = [v for v in result if sl in v.lower()]
        return result

    # ─── Продукты ───

    def get_products(self, vendor: str, category: str = None,
                     search: str = "", limit: int = 500) -> List[Dict]:
        """Возвращает продукты вендора. Каждый элемент: {title, product, source}."""
        if not self._connection:
            return []

        cursor = self._connection.cursor()
        results = []
        seen = set()

        # NVD
        conds = ["vendor = ?", "deprecated = 0"]
        params = [vendor]
        if category:
            conds.append("category = ?")
            params.append(category)
        where = " AND ".join(conds)

        cursor.execute(f"""
            SELECT title, product, version, cpe_uri FROM components
            WHERE {where}
            ORDER BY title LIMIT ?
        """, params + [limit])
        for r in cursor.fetchall():
            key = r["product"]
            if key not in seen:
                seen.add(key)
                results.append({
                    "title": r["title"],
                    "product": r["product"],
                    "version": r["version"] or "",
                    "cpe_uri": r["cpe_uri"],
                    "source": "NVD",
                })

        # Российские
        conds_ru = ["vendor = ?"]
        params_ru = [vendor]
        if category:
            conds_ru.append("category = ?")
            params_ru.append(category)
        where_ru = " AND ".join(conds_ru)

        cursor.execute(f"""
            SELECT title, product, version FROM russian_components
            WHERE {where_ru}
            ORDER BY title LIMIT ?
        """, params_ru + [limit])
        for r in cursor.fetchall():
            key = r["product"]
            if key not in seen:
                seen.add(key)
                results.append({
                    "title": r["title"],
                    "product": r["product"],
                    "version": r["version"] or "",
                    "cpe_uri": "",
                    "source": "RU",
                })

        if search:
            sl = search.lower()
            results = [r for r in results if sl in r["title"].lower()]

        return results

    # ─── Поиск по title ───

    def search_by_title(self, query: str, category: str = None,
                        limit: int = 50) -> List[Dict]:
        """Поиск компонентов по названию."""
        if not self._connection or len(query) < 2:
            return []

        cursor = self._connection.cursor()
        results = []
        pattern = f"%{query}%"

        # NVD
        conds = ["title LIKE ?", "deprecated = 0"]
        params = [pattern]
        if category:
            conds.append("category = ?")
            params.append(category)

        cursor.execute(f"""
            SELECT title, vendor, product, version, cpe_uri, category FROM components
            WHERE {' AND '.join(conds)}
            ORDER BY title LIMIT ?
        """, params + [limit])
        for r in cursor.fetchall():
            results.append({
                "title": r["title"], "vendor": r["vendor"],
                "product": r["product"], "version": r["version"] or "",
                "cpe_uri": r["cpe_uri"], "category": r["category"],
                "source": "NVD",
            })

        # Российские
        conds_ru = ["title LIKE ?"]
        params_ru = [pattern]
        if category:
            conds_ru.append("category = ?")
            params_ru.append(category)

        cursor.execute(f"""
            SELECT title, vendor, product, version, category, registry FROM russian_components
            WHERE {' AND '.join(conds_ru)}
            ORDER BY title LIMIT ?
        """, params_ru + [limit])
        for r in cursor.fetchall():
            results.append({
                "title": r["title"], "vendor": r["vendor"],
                "product": r["product"], "version": r["version"] or "",
                "cpe_uri": "", "category": r["category"],
                "source": f"RU ({r['registry']})",
            })

        return results

    # ─── Получить CPE для компонента ───

    def get_cpe_for_component(self, title: str) -> Optional[Dict]:
        """Находит CPE данные по display-title компонента."""
        if not self._connection:
            return None

        cursor = self._connection.cursor()

        # Сначала NVD (trim для совместимости)
        clean = title.strip()
        cursor.execute(
            "SELECT vendor, product, version, cpe_uri FROM components WHERE TRIM(title) = ? LIMIT 1",
            (clean,))
        r = cursor.fetchone()
        if r:
            return {"vendor": r["vendor"], "product": r["product"],
                    "version": r["version"] or "", "cpe_uri": r["cpe_uri"]}

        # Российские
        cursor.execute(
            "SELECT vendor, product, version FROM russian_components WHERE TRIM(title) = ? LIMIT 1",
            (clean,))
        r = cursor.fetchone()
        if r:
            return {"vendor": r["vendor"], "product": r["product"],
                    "version": r["version"] or "", "cpe_uri": ""}

        return None

    # ------------------------------------------------------------------
    # Реестры отечественного ПО и оборудования
    # ------------------------------------------------------------------

    # Человекочитаемые названия реестров
    REGISTRY_NAMES = {
        "mintsifry": "Реестр ПО Минцифры",
        "gisp":      "Реестр ГИСП",
        "manual":    "Добавлено вручную",
    }

    def lookup_registry(self, title: str = "", vendor: str = "",
                        product: str = "") -> Optional[Dict]:
        """Проверяет, входит ли компонент в реестры отечественного ПО.

        Пункт 23 Методики оценки критичности отдельно выделяет уязвимости
        «в зарубежных программных, программно-аппаратных средствах или
        программном обеспечении с открытым исходным кодом» — решение об
        обновлении для них принимается иначе. Чтобы это различать, паспорт
        показывает, зарегистрирован ли компонент в реестре Минцифры или ГИСП.

        Поиск идёт от точного к широкому: по названию, затем по паре
        вендор+продукт, затем по одному продукту.

        Args:
            title: Отображаемое название компонента
            vendor: Вендор из CPE
            product: Продукт из CPE

        Returns:
            Словарь с ключами registry, registry_name, registry_id, title
            или None, если компонент в реестрах не найден (то есть зарубежный)
        """
        if not self._connection:
            return None

        cursor = self._connection.cursor()

        def _fetch(where: str, params: list) -> Optional[Dict]:
            cursor.execute(
                "SELECT title, vendor, product, registry, registry_id, category "
                "FROM russian_components WHERE " + where + " LIMIT 1", params)
            row = cursor.fetchone()
            if not row:
                return None
            registry = row["registry"] or ""
            return {
                "registry": registry,
                "registry_name": self.REGISTRY_NAMES.get(registry, registry),
                "registry_id": row["registry_id"] or "",
                "title": row["title"] or "",
                "category": row["category"] or "",
            }

        clean_title = (title or "").strip()
        if clean_title:
            found = _fetch("rulower(TRIM(title)) = ?", [clean_title.lower()])
            if found:
                return found

        v = (vendor or "").strip().lower()
        p = (product or "").strip().lower()
        if v and p:
            found = _fetch("rulower(vendor) = ? AND rulower(product) = ?", [v, p])
            if found:
                return found
        if p:
            found = _fetch("rulower(product) = ?", [p])
            if found:
                return found

        return None

    def registry_label(self, title: str = "", vendor: str = "",
                       product: str = "") -> str:
        """Короткая подпись для колонки «Реестр» в паспорте.

        Returns:
            «Минцифры №12345», «ГИСП», «зарубежный» или «нет данных»,
            если каталог не подключён: без него проверить вхождение
            в реестры нельзя, и «зарубежный» было бы утверждением без основания
        """
        if not self.available:
            return "нет данных"
        found = self.lookup_registry(title, vendor, product)
        if not found:
            return "зарубежный"
        short = {"mintsifry": "Минцифры", "gisp": "ГИСП"}.get(
            found["registry"], found["registry_name"])
        if found["registry_id"]:
            return f"{short} №{found['registry_id']}"
        return short
