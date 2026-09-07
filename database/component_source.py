"""
Единый источник компонентов для выбора при создании узла.

Зачем
-----
CPE-браузер в диалоге узла берёт вендоров и продукты из таблицы `cpe_entries`
базы NVD. Отечественных изделий там нет вообще: проверка показала ноль
записей CPE у `mcst`, `baikal_electronics`, `astralinux`, `basealt`
и `red_soft`. Поэтому собрать топологию из российских компонентов
было невозможно — их просто не было в списках.

При этом в `component_catalog.db` лежат 36 062 записи реестров: 31 966 из
реестра ПО Минцифры, 4 087 из ГИСП и 9 добавленных вручную процессоров
«Эльбрус» и «Байкал». Этот модуль подмешивает их в те же списки.

Как ищутся уязвимости отечественных компонентов
----------------------------------------------
В NVD их нет, значит и CVE у них не будет. Единственный источник —
БДУ ФСТЭК: там 20 277 записей содержат номер реестра прямо в наименовании
продукта. Паспорт безопасности уже умеет искать по наименованию изделия,
если выборка по CPE пуста (см. security_passport_dialog).

Устройство
----------
Класс притворяется CVEDatabase: всё, чего он не переопределяет, уходит
в неё через __getattr__ — включая три десятка методов вида get_processors,
get_motherboards и прочих, которые диалог вызывает по имени из конфигурации.
Переопределены только четыре метода выбора, и только они подмешивают
российские записи.

Какие категории реестра подмешивать, задаётся в конфигурации вкладки
ключом `ru_categories` внутри `cpe_filter`: у вкладки процессоров это
«Процессоры», у операционных систем — «ОС Linux» и так далее.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Sequence

from database.catalog_db import ComponentCatalog
from database.cve_db import CVEDatabase

__all__ = ["ComponentSource", "RU_MARK", "is_russian_choice", "strip_mark"]

# Пометка в списке выбора. Ставится перед названием, чтобы отечественные
# изделия было видно сразу, и снимается перед записью в свойства узла.
RU_MARK = "★ "


# Правообладателем в реестре Минцифры часто выступает физическое лицо:
# 568 записей вида «Лопаткин А. А.» и 186 вида «Авдеев Александр Евгеньевич».
# Как производители компонентов топологии они бесполезны — обычно это одна
# личная программа, — поэтому в списках выбора их не показываем.
#
# Фамилия должна быть в обычном регистре: «АЛАДДИН Р.Д.» — это компания
# (производитель JaCarta), а не человек, и она в списке нужна.
_VENDOR_INITIALS = re.compile(r"^[А-ЯЁA-Z][а-яёa-z\-]+\s+[А-ЯЁA-Z]\.\s*(?:[А-ЯЁA-Z]\.)?$")
_VENDOR_PATRONYMIC = re.compile(
    r"^\S+\s+\S+\s+\S*(?:ович|евич|ьич|овна|евна|ична|инична)$", re.IGNORECASE)

# У четырёх записей при импорте потерялось само название, осталась
# организационно-правовая форма — выбрать по ней ничего нельзя
_VENDOR_BARE_FORM = re.compile(
    r"^(?:общество\s+с\s+ограниченной\s+ответственностью"
    r"|(?:закрытое|открытое|публичное|непубличное)\s+акционерное\s+общество"
    r"|акционерное\s+общество|индивидуальный\s+предприниматель"
    r"|ооо|оао|зао|пао|нао|ао|ип)$", re.IGNORECASE)


def vendor_key(vendor: str) -> str:
    """Ключ для сравнения имён производителей.

    Один и тот же производитель попадает в реестр в разном написании:
    «Ростелеком» и «РОСТЕЛЕКОМ», «ПФ СКБ КОНТУР» и «ПФ СКБ Контур»,
    «РФЯЦ - ВНИИТФ» через дефис и через тире. В списке выбора они
    двоились. Ключ снимает регистр и вид тире.
    """
    lowered = str(vendor or "").casefold()
    for dash in "‐‑‒–—―":
        lowered = lowered.replace(dash, "-")
    return " ".join(lowered.replace("-", " - ").split())


def _display_rank(vendor: str) -> tuple:
    """Насколько написание пригодно как отображаемое.

    «Ростелеком» читается лучше, чем «РОСТЕЛЕКОМ», поэтому смешанный
    регистр предпочитаем сплошным прописным. Меньше — лучше.
    """
    has_upper = any(ch.isupper() for ch in vendor)
    has_lower = any(ch.islower() for ch in vendor)
    if has_upper and has_lower:
        return (0, len(vendor))
    if has_lower:
        return (1, len(vendor))
    return (2, len(vendor))


def _vendor_is_useful(vendor: str) -> bool:
    """Годится ли имя производителя для списка выбора компонентов."""
    return not (_VENDOR_INITIALS.match(vendor)
                or _VENDOR_PATRONYMIC.match(vendor)
                or _VENDOR_BARE_FORM.match(vendor))


def is_russian_choice(value: str) -> bool:
    """Помечен ли элемент списка как отечественный."""
    return bool(value) and value.startswith(RU_MARK)


def strip_mark(value: str) -> str:
    """Убирает пометку — в свойствах узла хранится чистое имя."""
    return value[len(RU_MARK):] if is_russian_choice(value) else value


class ComponentSource:
    """NVD CPE плюс реестры отечественного ПО и оборудования."""

    def __init__(self) -> None:
        self._nvd = CVEDatabase()
        try:
            self._catalog: Optional[ComponentCatalog] = ComponentCatalog()
            if not self._catalog.available:
                self._catalog = None
        except Exception:      # noqa: BLE001 — без каталога работаем как раньше
            self._catalog = None

        # Выборки по категориям кешируются: список вендоров и список изделий
        # строятся из одних и тех же строк
        self._ru_cache: Dict[tuple, List[Dict]] = {}

    # Всё, что не переопределено, обслуживает база NVD: у диалога есть
    # три десятка методов, вызываемых по имени из конфигурации вкладок
    def __getattr__(self, name):
        return getattr(self._nvd, name)

    @property
    def available(self) -> bool:
        return self._catalog is not None

    # ------------------------------------------------------------------
    # Российские записи
    # ------------------------------------------------------------------

    @staticmethod
    def _clean_vendor(raw: str) -> str:
        """Приводит имя производителя из реестра к пригодному виду.

        В поле вендора реестр пишет всех соразработчиков через точку с запятой
        и перенос строки — таких записей 574, например «КОНСУЛЬТАНТ ПЛЮС»
        вместе с «ООО ДАТА». Берём первую осмысленную часть, схлопываем
        пробелы. Прочерки-заглушки пропускаем: у части записей поле вендора
        состоит только из них.

        Returns:
            Имя производителя или пустая строка, если пригодного имени нет
        """
        for piece in str(raw or "").split(";"):
            candidate = " ".join(piece.split()).strip("\"'«»“”` ")
            if any(ch.isalnum() for ch in candidate):
                return candidate
        return ""

    def _ru_rows(self, categories: Optional[Sequence[str]],
                 vendor: str = "",
                 title_like: Optional[Sequence[str]] = None,
                 title_not_like: Optional[Sequence[str]] = None,
                 vendors_allow: Optional[Sequence[str]] = None) -> List[Dict]:
        """Записи реестров по категориям вкладки, при желании — одного вендора.

        Категории в реестре засорены. В «ОС Linux» из 515 записей на
        операционные системы похожи 87, остальное — прикладные программы.
        В «Накопителях» лежат серверы, контроллеры СХД и системы
        видеонаблюдения: последние попали туда потому, что в наименовании
        есть «HDD». Поэтому вкладка задаёт `ru_title_like` и
        `ru_title_not_like` — куски наименования, по которым отбирать
        и что выбрасывать; это то же самое, что `product_like`
        и `product_not_like` у зарубежных вкладок.

        Отбор идёт на стороне Python, а не в SQL. По производителю —
        потому что в базе лежит сырая строка со всеми соразработчиками,
        и очищенное имя с ней не совпадает: из-за этого вендор попадал
        в список, а изделий у него не находилось. По наименованию —
        потому что `LIKE` в SQLite не приводит регистр кириллицы,
        и «Накопитель» не нашёлся бы по куску «накопител».
        """
        if not self._catalog or not categories:
            return []

        key = tuple(categories)
        rows = self._ru_cache.get(key)

        if rows is None:
            cursor = self._catalog._connection.cursor()
            placeholders = ",".join("?" * len(categories))
            cursor.execute(
                "SELECT title, vendor, product, version, category, "
                "registry, registry_id FROM russian_components "
                f"WHERE category IN ({placeholders}) ORDER BY vendor, title",
                list(categories))

            rows = []
            for row in cursor.fetchall():
                record = dict(row)
                clean_vendor = self._clean_vendor(record.get("vendor"))
                title = " ".join((record.get("title") or "").split())
                if not clean_vendor or not title or not _vendor_is_useful(clean_vendor):
                    continue
                record["vendor"] = clean_vendor
                record["title"] = title
                record["_title_lower"] = title.lower()
                record["_vendor_key"] = vendor_key(clean_vendor)
                rows.append(record)

            # Написания одного производителя приводим к одному виду, иначе
            # «Ростелеком» и «РОСТЕЛЕКОМ» встают в список двумя строками
            display: Dict[str, str] = {}
            for record in rows:
                current = display.get(record["_vendor_key"])
                if current is None or _display_rank(record["vendor"]) < _display_rank(current):
                    display[record["_vendor_key"]] = record["vendor"]
            for record in rows:
                record["vendor"] = display[record["_vendor_key"]]

            self._ru_cache[key] = rows

        if title_like:
            wanted = tuple(piece.lower() for piece in title_like)
            rows = [row for row in rows
                    if any(piece in row["_title_lower"] for piece in wanted)]
        if title_not_like:
            banned = tuple(piece.lower() for piece in title_not_like)
            rows = [row for row in rows
                    if not any(piece in row["_title_lower"] for piece in banned)]
        if vendors_allow:
            allowed = {vendor_key(name) for name in vendors_allow}
            rows = [row for row in rows if row["_vendor_key"] in allowed]
        if vendor:
            wanted = vendor_key(vendor)
            rows = [row for row in rows if row["_vendor_key"] == wanted]
        return rows

    # ------------------------------------------------------------------
    # Переопределённые методы выбора
    # ------------------------------------------------------------------

    def get_vendors(self, part: str = None, vendors_filter: list = None,
                    search: str = "",
                    ru_categories: Optional[Sequence[str]] = None,
                    ru_title_like: Optional[Sequence[str]] = None,
                    ru_title_not_like: Optional[Sequence[str]] = None,
                    ru_vendors: Optional[Sequence[str]] = None) -> List[str]:
        """Вендоры NVD плюс отечественные производители нужных категорий.

        Список строится из тех же строк, что и последующий список изделий,
        поэтому вендор без единой модели сюда попасть не может: строки
        без наименования изделия отсеяны в `_ru_rows`.
        """
        vendors = list(self._nvd.get_vendors(part=part,
                                             vendors_filter=vendors_filter,
                                             search=search))
        known = set(vendors)
        russian = []
        for row in self._ru_rows(ru_categories, title_like=ru_title_like,
                                  title_not_like=ru_title_not_like,
                                  vendors_allow=ru_vendors):
            marked = RU_MARK + row["vendor"]
            if row["vendor"] in known or marked in known:
                continue
            known.add(marked)
            russian.append(marked)

        if search:
            needle = search.lower()
            russian = [v for v in russian if needle in v.lower()]

        # Отечественные идут первыми: их немного, и искать их проще сверху
        return sorted(russian) + vendors

    def get_products(self, vendor: str, part: str = None,
                     product_like: list = None, product_not_like: list = None,
                     search: str = "",
                     ru_categories: Optional[Sequence[str]] = None,
                     ru_title_like: Optional[Sequence[str]] = None,
                     ru_title_not_like: Optional[Sequence[str]] = None,
                     ru_vendors: Optional[Sequence[str]] = None) -> List[str]:
        """Продукты вендора. Для отечественного вендора — записи реестра."""
        if is_russian_choice(vendor):
            rows = self._ru_rows(ru_categories, vendor=strip_mark(vendor),
                                 title_like=ru_title_like,
                                 title_not_like=ru_title_not_like,
                                 vendors_allow=ru_vendors)
            titles = [row["title"] for row in rows if row["title"]]
            if search:
                needle = search.lower()
                titles = [t for t in titles if needle in t.lower()]
            return sorted(dict.fromkeys(titles))

        return self._nvd.get_products(vendor, part=part,
                                      product_like=product_like,
                                      product_not_like=product_not_like,
                                      search=search)

    def get_product_families(self, vendor: str, part: str = None,
                             family_prefixes: List[tuple] = None) -> List[tuple]:
        """У отечественных вендоров семейств нет — сразу список изделий."""
        if is_russian_choice(vendor):
            return []
        return self._nvd.get_product_families(vendor, part=part,
                                              family_prefixes=family_prefixes)

    def get_versions(self, vendor: str, product: str,
                     search: str = "",
                     ru_categories: Optional[Sequence[str]] = None,
                     ru_title_like: Optional[Sequence[str]] = None,
                     ru_title_not_like: Optional[Sequence[str]] = None,
                     ru_vendors: Optional[Sequence[str]] = None) -> List[str]:
        """Версии. У реестровых записей версия часто не указана."""
        if is_russian_choice(vendor):
            rows = self._ru_rows(ru_categories, vendor=strip_mark(vendor),
                                 title_like=ru_title_like,
                                 title_not_like=ru_title_not_like,
                                 vendors_allow=ru_vendors)
            versions = [row["version"] for row in rows
                        if row["title"] == product and row["version"]]
            return sorted(dict.fromkeys(versions))
        return self._nvd.get_versions(vendor, product, search=search)

    # ------------------------------------------------------------------

    def registry_note(self, title: str) -> str:
        """Короткая подпись о реестре для выбранного изделия."""
        if not self._catalog:
            return ""
        try:
            return self._catalog.registry_label(title=strip_mark(title))
        except Exception:      # noqa: BLE001
            return ""
