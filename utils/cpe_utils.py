"""
Модуль для работы с CPE (Common Platform Enumeration)

Содержит функции для:
- служебной CPE-приписки в имени компонента «Имя||vendor|product|version»
  (split_cpe_suffix, cpe_display_name) — приписку ставит CPE-браузер
  в диалоге узла, пользователю она не показывается;
- разбора имени компонента на vendor / product / version по целым словам
  (extract_cpe_components);
- сравнения версий по частям и по диапазонам NVD (version_matches,
  product_variants) — «9» больше не совпадает со «109» и «19»;
- выбора продукта, который реализует сетевой протокол на узле, по его ОС
  (resolve_protocol_cpe): стек TCP/IP у Windows — сама Windows,
  у Linux — ядро, у Cisco IOS — IOS.
"""

import re
from functools import lru_cache
from typing import Dict, List, Optional, Sequence, Tuple


# ===================================================================
# Служебная CPE-приписка «Имя||vendor|product|version»
# ===================================================================

CPE_SUFFIX_SEP = "||"

# Префиксы, которыми диалог узла помечает компоненты: «Процессор: Intel …»
_COMPONENT_PREFIX_RE = re.compile(
    r"^\s*(HDD/SSD|[А-ЯЁа-яё][А-ЯЁа-яё /\-]{0,40}?)\s*:\s*")

# Префиксы аппаратных компонентов: у железа вся модель — это product
# («core_i7-12700k», «b150-a»), а не product + version
_HARDWARE_PREFIXES = {
    "процессор", "видеоконтроллер", "видеокарта", "материнская плата",
    "hdd/ssd", "память", "оперативная память", "мышь", "клавиатура",
    "принтер", "монитор", "сетевая карта", "мфу",
}


def split_cpe_suffix(text: str) -> Tuple[str, Optional[Dict[str, str]]]:
    """Отделяет служебную CPE-приписку от отображаемого имени.

    «Intel Core I7-12700K||intel|core_i7-12700k|» →
    («Intel Core I7-12700K», {"vendor": "intel", "product": "core_i7-12700k",
    "version": ""}).

    Returns:
        (имя без приписки, CPE или None, если приписки нет или она пустая)
    """
    if not text:
        return "", None
    text = str(text)
    if CPE_SUFFIX_SEP not in text:
        return text.strip(), None
    shown, raw = text.split(CPE_SUFFIX_SEP, 1)
    shown = shown.strip().rstrip("- ").strip()
    parts = [p.strip().lower() for p in raw.split("|")]
    vendor = parts[0] if parts else ""
    product = parts[1] if len(parts) > 1 else ""
    version = parts[2] if len(parts) > 2 else ""
    if version in ("*", "-"):
        version = ""
    if not vendor:
        return shown, None
    return shown, {"vendor": vendor, "product": product, "version": version}


def split_component_prefix(text: str) -> Tuple[str, str]:
    """Отделяет русский префикс вида «Процессор: » от имени компонента.

    Returns:
        (префикс без двоеточия или "", остальное имя)
    """
    text = (text or "").strip()
    match = _COMPONENT_PREFIX_RE.match(text)
    if not match:
        return "", text
    return match.group(1).strip(), text[match.end():].strip()


def cpe_display_name(text: str, strip_prefix: bool = False) -> str:
    """Имя компонента для показа пользователю — без служебной CPE-приписки.

    «ОС: Microsoft Windows 10 21h2||microsoft|windows_10|21h2» →
    «ОС: Microsoft Windows 10 21h2» (или «Microsoft Windows 10 21h2»
    при strip_prefix=True).
    """
    shown, _ = split_cpe_suffix(text)
    if strip_prefix:
        shown = split_component_prefix(shown)[1]
    return shown


# ===================================================================
# Разбор имени компонента по целым словам
# ===================================================================

# Версия: «10», «21h2», «1.1.1k», «15.9(3)m2», «22.04», «2020»
_VERSION_TOKEN_RE = re.compile(
    r"^v?\d+(?:[.\-_]\d+)*(?:\(\d+\)[a-z]*\d*)?(?:[a-z]{1,3}\d*)?$")

# Слова, после которых идёт не модель, а платформа: «… для Windows»
_PLATFORM_WORDS = {"для", "for", "on", "под"}

# Вендоры, которые пишутся иначе, чем в NVD, или из двух слов
_VENDOR_ALIASES_2 = {
    ("western", "digital"): "western_digital",
    ("hewlett", "packard"): "hp",
    ("red", "hat"): "redhat",
}
_VENDOR_ALIASES = {
    "wd": "western_digital",
    "hewlett-packard": "hp",
    "asustek": "asus",
    "d-link": "dlink",
    "nginx": "f5",
}

# Известные продукты, которые часто пишут без вендора: «Chrome 120»
_PRODUCT_ALIASES = {
    "chrome": ("google", "chrome"),
    "firefox": ("mozilla", "firefox"),
    "thunderbird": ("mozilla", "thunderbird"),
    "openssl": ("openssl", "openssl"),
    "openssh": ("openbsd", "openssh"),
    "nginx": ("f5", "nginx"),
    "postgresql": ("postgresql", "postgresql"),
    "postgres": ("postgresql", "postgresql"),
    "mysql": ("oracle", "mysql"),
    "python": ("python", "python"),
    "samba": ("samba", "samba"),
}

_MAC_VERSIONS = {
    "sequoia": "15", "sonoma": "14", "ventura": "13", "monterey": "12",
    "big sur": "11", "catalina": "10.15", "mojave": "10.14",
    "high sierra": "10.13",
}


def _looks_like_version(token: str) -> bool:
    """Похоже ли слово на номер версии (а не на модель вроде «i7-12700k»)."""
    return bool(_VERSION_TOKEN_RE.match(token))


def _words(name: str) -> List[str]:
    """Слова имени в нижнем регистре, без скобок и запятых по краям."""
    words = []
    for raw in re.split(r"[\s,;]+", name.lower()):
        word = raw.strip("()[]{}«»\"'")
        if word:
            words.append(word)
    return words


def _first_version(words: Sequence[str]) -> str:
    return next((w for w in words if _looks_like_version(w)), "")


def _special_product(words: List[str], text: str) -> Optional[Dict[str, str]]:
    """Продукты, у которых в NVD своя схема имён (Windows, дистрибутивы, IOS).

    Сопоставление идёт по целым словам и по положению: «Kaspersky … для
    Windows» не превращается в microsoft/windows, а «IntelliJ» — в intel.
    """
    first = words[0]
    second = words[1] if len(words) > 1 else ""

    # --- Microsoft Windows ---
    if first == "windows" or (first == "microsoft" and second == "windows"):
        rest = words[words.index("windows") + 1:]
        result = {"vendor": "microsoft", "product": "windows", "version": ""}
        if rest and rest[0] == "server":
            year = next((w for w in rest if re.fullmatch(r"20\d{2}", w)), "")
            result["product"] = f"windows_server_{year}" if year else "windows_server"
            if "r2" in rest:
                result["version"] = "r2"
        elif rest and rest[0] in ("10", "11", "7", "8", "8.1", "xp", "vista", "rt"):
            result["product"] = f"windows_{rest[0]}"
            # Выпуск: 21h2, 1607, sp1 — это версия внутри продукта
            release = next((w for w in rest[1:]
                            if re.fullmatch(r"\d{2}h\d|\d{4}|sp\d", w)), "")
            result["version"] = release
        return result

    # --- Дистрибутивы Linux ---
    if "ubuntu" in words:
        ver = re.search(r"\b(\d+\.\d+)\b", text)
        return {"vendor": "canonical", "product": "ubuntu_linux",
                "version": ver.group(1) if ver else ""}
    if "debian" in words:
        ver = re.search(r"\b(\d+)\b", text)
        return {"vendor": "debian", "product": "debian_linux",
                "version": ver.group(1) if ver else ""}
    if "rhel" in words or ("red" in words and "hat" in words):
        ver = re.search(r"\b(\d+)\b", text)
        return {"vendor": "redhat", "product": "enterprise_linux",
                "version": ver.group(1) if ver else ""}
    if "centos" in words:
        ver = re.search(r"\b(\d+)\b", text)
        return {"vendor": "centos", "product": "centos",
                "version": ver.group(1) if ver else ""}

    # --- Cisco ---
    if first == "cisco" and second:
        rest = words[1:]
        product = ""
        if rest[0] == "ios":
            product = {"xe": "ios_xe", "xr": "ios_xr"}.get(
                rest[1] if len(rest) > 1 else "", "ios")
        elif rest[0] in ("nx-os", "nxos"):
            product = "nx-os"
        elif rest[0] == "asa":
            product = "adaptive_security_appliance_software"
        if product:
            tail = rest[2:] if product in ("ios_xe", "ios_xr") else rest[1:]
            return {"vendor": "cisco", "product": product,
                    "version": _first_version(tail)}

    # --- Apple ---
    if first == "apple" or first in ("macos", "mac"):
        if "macos" in words or ("mac" in words and "os" in words):
            if "x" in words:
                return {"vendor": "apple", "product": "mac_os_x",
                        "version": _first_version(words)}
            version = _first_version(words)
            for title, ver in _MAC_VERSIONS.items():
                if re.search(rf"\b{title}\b", text):
                    version = ver
                    break
            return {"vendor": "apple", "product": "macos", "version": version}
        if first == "apple" and second == "ios":
            return {"vendor": "apple", "product": "iphone_os",
                    "version": _first_version(words)}

    # --- Apache ---
    if first == "apache" and second:
        rest = words[1:]
        if rest[:2] == ["http", "server"] or rest[0] in ("httpd", "http"):
            product = "http_server"
        else:
            product = rest[0]
        return {"vendor": "apache", "product": product,
                "version": _first_version(rest)}

    # --- Продукты, которые пишут без вендора ---
    if first in _PRODUCT_ALIASES:
        vendor, product = _PRODUCT_ALIASES[first]
        return {"vendor": vendor, "product": product,
                "version": _first_version(words[1:])}
    if first == "node.js" or (first == "node" and second == "js"):
        return {"vendor": "nodejs", "product": "node.js",
                "version": _first_version(words)}
    return None


def extract_cpe_components(component_string: str,
                           component_type: str = "") -> Dict[str, str]:
    """
    Извлекает вендора, продукт и версию из строки компонента.

    Порядок, от точного к приблизительному:

    1. Служебная CPE-приписка «…||vendor|product|version» — её ставит
       CPE-браузер при выборе компонента, она точнее любого разбора.
    2. Известные схемы имён NVD (Windows, дистрибутивы Linux, Cisco IOS,
       Apple, Apache, продукты без вендора: «Chrome», «OpenSSL»).
    3. Общее правило по целым словам: первое слово — вендор, остальные —
       продукт через «_» (как в NVD), у ПО последнее слово-номер — версия.
       У железа вся модель — продукт: «Intel Core i7-12700K» →
       intel / core_i7-12700k, «Asus B150-A» → asus / b150-a.

    Раньше вендор искался подстрокой: «JetBrains IntelliJ» становился
    Intel, «Kaspersky … для Windows» — Microsoft Windows, а у «Dell
    E2420H» продукт оставался пустым и поиск шёл по всему вендору.

    Args:
        component_string: Строка с описанием компонента (можно с префиксом
            «Процессор: » и с CPE-припиской)
        component_type: «hardware» / «peripheral» — разбирать как железо

    Returns:
        Словарь с ключами 'vendor', 'product', 'version'. Пустой product
        означает, что продукт определить не удалось — искать по такому
        CPE нельзя.

    Examples:
        >>> extract_cpe_components("Microsoft Windows 10 21h2")
        {'vendor': 'microsoft', 'product': 'windows_10', 'version': '21h2'}

        >>> extract_cpe_components("Процессор: Intel Core i7-8700K")
        {'vendor': 'intel', 'product': 'core_i7-8700k', 'version': ''}
    """
    result = {'vendor': '', 'product': '', 'version': ''}
    if not component_string:
        return result

    shown, cpe = split_cpe_suffix(component_string)
    if cpe and cpe.get("product"):
        return dict(cpe)

    prefix, name = split_component_prefix(shown)
    is_hardware = (component_type in ("hardware", "peripheral")
                   or prefix.lower() in _HARDWARE_PREFIXES)

    words = _words(name)
    # Всё после «для»/«for» — платформа, а не модель
    for index, word in enumerate(words):
        if word in _PLATFORM_WORDS and index > 0:
            words = words[:index]
            break
    if not words:
        return result

    special = _special_product(words, " ".join(words))
    if special:
        return special

    if len(words) < 2:
        return result  # одно слово — ни вендора, ни продукта не выделить

    # Вендор: псевдоним из двух слов, псевдоним из одного или первое слово
    if tuple(words[:2]) in _VENDOR_ALIASES_2:
        vendor, rest = _VENDOR_ALIASES_2[tuple(words[:2])], words[2:]
    else:
        vendor, rest = _VENDOR_ALIASES.get(words[0], words[0]), words[1:]
    # «Avast Avast Antivirus» — вендор повторён в названии продукта
    if not re.fullmatch(r"[a-z0-9][a-z0-9_.\-]*", vendor):
        return result  # русское название без латиницы — не CPE
    result['vendor'] = vendor

    if is_hardware:
        product_words, version = list(rest), ""
    else:
        product_words, version = [], ""
        for word in rest:
            if _looks_like_version(word) and product_words:
                version = word
                break
            product_words.append(word)
    product = "_".join(product_words)
    # В NVD имена продуктов латиницей: «PCI Express контроллеры» или
    # «SATA контроллеры» — общие названия, а не модель производителя
    if not product or re.search(r"[а-яё]", product):
        return {'vendor': vendor, 'product': '', 'version': ''}
    result['product'] = product
    result['version'] = version
    return result


# ===================================================================
# Сравнение версий
# ===================================================================

_VERSION_PART_RE = re.compile(r"\d+|[a-z]+")


@lru_cache(maxsize=65536)
def version_parts(version: str) -> Tuple:
    """Разбивает версию на части: числа — числами, буквы — строками.

    «21h2» → (21, 'h', 2); «15.9(3)m2» → (15, 9, 3, 'm', 2);
    «1.1.1k» → (1, 1, 1, 'k').
    """
    text = (version or "").strip().lower()
    return tuple(int(p) if p.isdigit() else p
                 for p in _VERSION_PART_RE.findall(text))


def _sort_key(parts: Tuple) -> Tuple:
    """Ключ сравнения: числа сравниваются как числа, буквы — как строки."""
    return tuple((0, p) if isinstance(p, int) else (1, p) for p in parts)


def compare_versions(a: str, b: str) -> int:
    """Сравнивает версии по частям: -1, 0 или 1. «9» < «10» < «109»."""
    ka, kb = _sort_key(version_parts(a)), _sort_key(version_parts(b))
    return (ka > kb) - (ka < kb)


def _is_prefix(short: Tuple, full: Tuple) -> bool:
    return len(short) <= len(full) and full[:len(short)] == short


def _series_end(parts: Tuple) -> Tuple:
    """Первая версия за пределами серии: (5, 15) → (5, 16)."""
    last = parts[-1]
    bumped = last + 1 if isinstance(last, int) else last + "￿"
    return parts[:-1] + (bumped,)


def _series_in_range(parts: Tuple, ranges: Dict[str, str]) -> bool:
    """Пересекается ли серия версий узла с диапазоном NVD.

    Версия узла может быть неполной: «120» у Chrome — это все 120.x.
    Поэтому проверяется, есть ли в серии хоть одна версия из диапазона.
    """
    lo = _sort_key(parts)
    hi = _sort_key(_series_end(parts))
    bound = lambda key: _sort_key(version_parts(ranges[key]))  # noqa: E731
    if ranges.get("version_end_excluding") and not lo < bound("version_end_excluding"):
        return False
    if ranges.get("version_end_including") and not lo <= bound("version_end_including"):
        return False
    if ranges.get("version_start_including") and not bound("version_start_including") < hi:
        return False
    if ranges.get("version_start_excluding") and not bound("version_start_excluding") < hi:
        return False
    return True


def _is_build(version: str) -> bool:
    """Номер сборки Windows вида 10.0.19044.1288 или 6.1.7601."""
    return bool(re.fullmatch(r"(?:10|6)\.\d+\.\d+(?:\.\d+)?", (version or "").strip()))


RANGE_KEYS = ("version_start_including", "version_start_excluding",
              "version_end_including", "version_end_excluding")


def version_matches(node_version: str, cpe_version: str,
                    ranges: Optional[Dict[str, str]] = None,
                    build: Optional[str] = None) -> bool:
    """Подходит ли версия CPE из NVD к версии компонента узла.

    Правила:

    - «*» — любая версия; если у записи есть диапазон (новая схема базы,
      см. scripts/import_nvd.py), версия узла сравнивается с ним по частям;
    - «-» — только «без версии». У windows_10 это первый выпуск 1507,
      а не «любая версия», как считалось раньше;
    - конкретная версия — совпадение по частям: «15.9» подходит к
      «15.9(3)m2», но «9» не подходит к «109» и «19», «1.1.1» — к «1.1.10»;
    - если версия узла неизвестна, исключить запись нельзя — подходит всё.

    Args:
        node_version: Версия компонента узла («21h2», «15.9», «» — неизвестна)
        cpe_version: Поле version записи cpe_entries
        ranges: Границы диапазона (ключи RANGE_KEYS), если есть
        build: Номер сборки Windows для выпуска узла («10.0.19044») — с ним
            сравниваются версии и диапазоны вида 10.0.19044.2604
    """
    node = (node_version or "").strip().lower()
    cpe = (cpe_version or "").strip().lower()
    ranges = {k: v for k, v in (ranges or {}).items() if k in RANGE_KEYS and v}

    if cpe == "-":
        return not node
    if cpe in ("", "*"):
        if not ranges:
            return True
        if build and all(_is_build(v) for v in ranges.values()):
            return _series_in_range(version_parts(build), ranges)
        if not node:
            return True
        return _series_in_range(version_parts(node), ranges)

    # Конкретная версия в CPE
    if build and _is_build(cpe):
        return _is_prefix(version_parts(build), version_parts(cpe))
    if not node:
        return not build  # выпуск известен, а сравнивать не с чем
    return _is_prefix(version_parts(node), version_parts(cpe))


# Номера сборок выпусков Windows. В новых CPE NVD выпуск входит в имя
# продукта (windows_10_21h2), а версия — номер сборки с диапазоном;
# в старых — продукт windows_10, версия «21h2» или «1607», «-» = 1507.
WINDOWS_BUILDS: Dict[str, Dict[str, str]] = {
    "windows_10": {
        "1507": "10.0.10240", "1511": "10.0.10586", "1607": "10.0.14393",
        "1703": "10.0.15063", "1709": "10.0.16299", "1803": "10.0.17134",
        "1809": "10.0.17763", "1903": "10.0.18362", "1909": "10.0.18363",
        "2004": "10.0.19041", "20h2": "10.0.19042", "21h1": "10.0.19043",
        "21h2": "10.0.19044", "22h2": "10.0.19045",
    },
    "windows_11": {
        "21h2": "10.0.22000", "22h2": "10.0.22621", "23h2": "10.0.22631",
        "24h2": "10.0.26100", "25h2": "10.0.26200",
    },
}
WINDOWS_SERVER_BUILDS: Dict[str, str] = {
    "windows_server_2008": "6.0.6003", "windows_server_2008_r2": "6.1.7601",
    "windows_server_2012": "6.2.9200", "windows_server_2012_r2": "6.3.9600",
    "windows_server_2016": "10.0.14393", "windows_server_2019": "10.0.17763",
    "windows_server_2022": "10.0.20348", "windows_server_2025": "10.0.26100",
}


def product_variants(vendor: str, product: str,
                     version: str = "") -> List[Tuple[str, str, Optional[str]]]:
    """Под какими именами продукт может быть записан в NVD.

    Returns:
        Список троек (product, версия узла для сравнения, сборка Windows).
        Для Windows 10 21H2 это windows_10_21h2 (новые CPE) и windows_10
        с версией 21h2 (старые CPE). Для железа — ещё «модель-версия»
        и прошивка «модель_firmware».
    """
    p = (product or "").strip().lower()
    ver = (version or "").strip().lower()
    if not p:
        return []
    variants: List[Tuple[str, str, Optional[str]]] = []

    if (vendor or "").lower() == "microsoft":
        match = re.fullmatch(r"(windows_10|windows_11)(?:_(\w+))?", p)
        if match:
            family = match.group(1)
            release = match.group(2) or ver
            builds = WINDOWS_BUILDS[family]
            if release in builds:
                build = builds[release]
                variants.append((f"{family}_{release}", "", build))
                variants.append((family, release, build))
                if family == "windows_10" and release == "1507":
                    # В старых CPE первый выпуск записан как windows_10 «-»
                    variants.append((family, "", build))
                return variants
            if not release:
                # Выпуск не указан — подходят все выпуски
                variants.append((family, "", None))
                variants.extend((f"{family}_{r}", "", b) for r, b in builds.items())
                return variants
        match = re.fullmatch(r"windows_server_(\d{4})(_r2)?", p)
        if match:
            base = f"windows_server_{match.group(1)}"
            r2 = bool(match.group(2)) or ver == "r2"
            full = base + ("_r2" if r2 else "")
            build = WINDOWS_SERVER_BUILDS.get(full)
            variants.append((full, "", build))
            if r2:
                variants.append((base, "r2", build))
            elif full != p:
                variants.append((p, ver, build))
            return variants

    variants.append((p, ver, None))
    if ver and not p.endswith(ver):
        # Модель целиком в product: core_i7 + 12700k → core_i7-12700k
        variants.append((f"{p}-{ver}", "", None))
        variants.append((f"{p}_{ver}", "", None))
    # Прошивка устройства — тоже уязвимость железа: b150-a → b150-a_firmware
    if not p.endswith("_firmware"):
        variants.append((f"{p}_firmware", "", None))
    return variants


def normalize_component_name(component: str) -> str:
    """
    Нормализует имя компонента для поиска.

    Удаляет лишние пробелы, приводит к нижнему регистру,
    заменяет специальные символы.

    Args:
        component: Исходное имя компонента

    Returns:
        Нормализованная строка
    """
    if not component:
        return ""

    # Приводим к нижнему регистру
    normalized = component.lower()

    # Заменяем пробелы на подчёркивания (для CPE формата)
    normalized = normalized.replace(' ', '_')

    # Удаляем специальные символы
    normalized = re.sub(r'[^\w\-\.]', '', normalized)

    # Убираем множественные подчёркивания
    normalized = re.sub(r'_+', '_', normalized)

    return normalized.strip('_')


def parse_cpe_string(cpe_string: str) -> Optional[Dict[str, str]]:
    """
    Парсит CPE строку формата:
    cpe:2.3:part:vendor:product:version:update:edition:language

    Args:
        cpe_string: CPE строка

    Returns:
        Словарь с полями CPE или None при ошибке

    Examples:
        >>> parse_cpe_string("cpe:2.3:o:microsoft:windows_10:10.0:*:*:*:*:*:*:*")
        {'part': 'o', 'vendor': 'microsoft', 'product': 'windows_10', 'version': '10.0'}
    """
    if not cpe_string:
        return None

    parts = cpe_string.split(':')

    # Минимальная длина CPE строки
    if len(parts) < 6:
        return None

    # Проверяем, что это CPE
    if parts[0] != 'cpe' or (parts[1] != '2.3' and parts[1] != '2.2'):
        return None

    result = {
        'part': parts[2],  # h (hardware), o (os), a (application)
        'vendor': parts[3],
        'product': parts[4],
        'version': parts[5],
        'update': parts[6] if len(parts) > 6 else '',
        'edition': parts[7] if len(parts) > 7 else '',
        'language': parts[8] if len(parts) > 8 else ''
    }

    return result


def format_cpe_for_display(vendor: str, product: str, version: str = "") -> str:
    """
    Форматирует компонент CPE для отображения.

    Args:
        vendor: Вендор
        product: Продукт
        version: Версия (опционально)

    Returns:
        Отформатированная строка вида "Vendor Product Version"

    Examples:
        >>> format_cpe_for_display("microsoft", "windows", "10")
        'Microsoft Windows 10'
    """
    vendor = vendor.capitalize() if vendor else ""
    product = product.replace('_', ' ').title() if product else ""
    version = version.replace('_', ' ').strip('*') if version else ""

    if version:
        return f"{vendor} {product} {version}"
    return f"{vendor} {product}".strip()


def extract_keywords_from_component(component: str) -> List[str]:
    """
    Извлекает ключевые слова из компонента для поиска.

    Args:
        component: Строка компонента

    Returns:
        Список ключевых слов
    """
    if not component:
        return []

    # Приводим к нижнему регистру и разбиваем
    words = component.lower().split()

    # Фильтруем слишком короткие слова
    keywords = [w for w in words if len(w) > 2]

    # Добавляем биграммы для лучшего поиска
    bigrams = []
    for i in range(len(keywords) - 1):
        bigrams.append(f"{keywords[i]} {keywords[i + 1]}")

    return keywords + bigrams


def match_component_with_cpe(component: str, cpe_list: List[str]) -> List[Tuple[str, float]]:
    """
    Сопоставляет компонент со списком CPE и возвращает релевантные совпадения.

    Args:
        component: Строка компонента
        cpe_list: Список CPE строк

    Returns:
        Список кортежей (cpe_строка, коэффициент_совпадения)
    """
    if not component or not cpe_list:
        return []

    component_lower = component.lower()
    cpe_info = extract_cpe_components(component)
    results = []

    for cpe in cpe_list:
        parsed = parse_cpe_string(cpe)
        if not parsed:
            continue

        score = 0.0

        # Совпадение по вендору (основной вес)
        if parsed['vendor'] == cpe_info['vendor']:
            score += 0.5

        # Совпадение по продукту
        if parsed['product'] == normalize_component_name(cpe_info['product']):
            score += 0.3

        # Частичное совпадение по продукту
        elif cpe_info['product'] and parsed['product'] in cpe_info['product']:
            score += 0.15

        # Совпадение по версии
        if cpe_info['version'] and parsed['version'] == cpe_info['version']:
            score += 0.2
        elif cpe_info['version'] and parsed['version'] and parsed['version'] in cpe_info['version']:
            score += 0.1

        if score > 0:
            results.append((cpe, score))

    # Сортируем по убыванию коэффициента
    results.sort(key=lambda x: x[1], reverse=True)

    return results


# Предопределённые маппинги для распространённых компонентов
COMMON_COMPONENT_MAPPING = {
    # Операционные системы
    "windows": {"vendor": "microsoft", "product": "windows"},
    "windows 10": {"vendor": "microsoft", "product": "windows", "version": "10"},
    "windows 11": {"vendor": "microsoft", "product": "windows", "version": "11"},
    "windows server": {"vendor": "microsoft", "product": "windows_server"},
    "ubuntu": {"vendor": "canonical", "product": "ubuntu"},
    "debian": {"vendor": "debian", "product": "debian"},
    "centos": {"vendor": "centos", "product": "centos"},
    "rhel": {"vendor": "redhat", "product": "enterprise_linux"},

    # Процессоры
    "intel core": {"vendor": "intel", "product": "core"},
    "intel xeon": {"vendor": "intel", "product": "xeon"},
    "amd ryzen": {"vendor": "amd", "product": "ryzen"},
    "amd epyc": {"vendor": "amd", "product": "epyc"},

    # Видеокарты
    "nvidia geforce": {"vendor": "nvidia", "product": "geforce"},
    "nvidia rtx": {"vendor": "nvidia", "product": "rtx"},
    "amd radeon": {"vendor": "amd", "product": "radeon"},

    # Сетевое оборудование
    "cisco ios": {"vendor": "cisco", "product": "ios"},
    "juniper junos": {"vendor": "juniper", "product": "junos"},
    "huawei vrp": {"vendor": "huawei", "product": "vrp"},
}




# ── Протокол → продукт, который его реализует на узле ────────────────────
#
# Протокол сам по себе не продукт: CVE есть у его реализации. Раньше любой
# протокол канального, сетевого и транспортного уровней отображался на
# microsoft/windows — даже у маршрутизатора Cisco IOS и у сервера на Linux.
# Теперь реализация выбирается по ОС узла (семейство — node_os_family()
# в database/vuln_lookup.py):
#
#   «stack» — сетевой стек ОС: Windows → сама Windows нужного выпуска,
#             Linux → ядро linux/linux_kernel, Cisco IOS → cisco/ios;
#   «os»    — служба, входящая в ОС (RDP, RPC, клиент FTP в Windows);
#   «installed:<группа>» — программа, установленная на узле (веб-сервер,
#             браузер, почтовый клиент); если её нет — протокол не ищется;
#   «vendor/product» — конкретная реализация (OpenSSL у Linux, OpenSSH).
#
# Ключ «*» — для всех остальных семейств ОС. Отсутствие семейства в таблице
# и пустой кортеж означают: реализация на узле не определена, CVE не ищутся.
_STACK = "stack"
_OS = "os"

_STACK_ALL = {"*": (_STACK,)}

PROTOCOL_IMPLEMENTATIONS: Dict[str, Dict[str, Tuple[str, ...]]] = {
    # ── Физический и канальный уровни: драйвер и стек ОС ──
    "ieee 802.3":   _STACK_ALL,
    "ieee 802.3ah": _STACK_ALL,
    "ieee 802.11":  _STACK_ALL,
    "ieee 802.15":  _STACK_ALL,
    "ieee 802.16":  _STACK_ALL,
    "ieee 802":     _STACK_ALL,
    "ppp":          _STACK_ALL,
    "mac-адрес":    _STACK_ALL,
    "arp":          _STACK_ALL,

    # ── Сетевой уровень ──
    "ip-адрес":     _STACK_ALL,
    "ipv4":         _STACK_ALL,
    "ipv6":         _STACK_ALL,
    "icmp":         _STACK_ALL,
    "arp-таблица":  _STACK_ALL,
    "ipsec":        {"linux": ("installed:ipsec", _STACK), "*": (_STACK,)},

    # ── Транспортный уровень ──
    "tcp":          _STACK_ALL,
    "udp":          _STACK_ALL,
    "sctp":         _STACK_ALL,

    # ── Сеансовый уровень ──
    "l2tp":         _STACK_ALL,
    "rpc":          {"linux": (), "*": (_OS,)},
    "grpc":         {"cisco_ios": (_OS,), "network": (_OS,),
                     "*": ("installed:grpc", "grpc/grpc")},
    "ms-chapv2":    {"linux": ("point-to-point_protocol_project/point-to-point_protocol",),
                     "*": (_OS,)},
    # HTTP-сессии и кодирование данных HTTP реализует веб-сервер, а если
    # его нет — браузер. Apache httpd на АРМ без веб-сервера — ошибка.
    "httpус":       {"cisco_ios": (_OS,), "network": (_OS,),
                     "*": ("installed:web_server", "installed:browser")},

    # ── Уровень представления ──
    # TLS: у Windows — SChannel (часть самой Windows), у Linux — OpenSSL
    "ssl/tls":      {"linux": ("installed:openssl", "openssl/openssl"),
                     "*": (_OS,)},
    "ascii":        {"linux": (), "*": (_OS,)},
    "ica":          {"*": ("installed:citrix",)},
    "httpкд":       {"cisco_ios": (_OS,), "network": (_OS,),
                     "*": ("installed:web_server", "installed:browser")},
    "ebcdic":       {"*": ()},
    "xdr":          {"linux": (_STACK,), "*": ()},
    "lpp":          {"*": ()},
    "ncp":          {"*": ("installed:netware",)},

    # ── Прикладной уровень ──
    "ssh":          {"cisco_ios": (_OS,), "network": (_OS,),
                     "*": ("installed:openssh", "openbsd/openssh")},
    "ssh-клиент":   {"cisco_ios": (_OS,), "network": (_OS,),
                     "*": ("installed:openssh", "openbsd/openssh")},
    "ssh-сервер":   {"cisco_ios": (_OS,), "network": (_OS,),
                     "windows": ("installed:openssh",),
                     "*": ("installed:openssh", "openbsd/openssh")},
    "ftp":          {"cisco_ios": (_OS,), "*": ("installed:ftp_server",)},
    "ftp-клиент":   {"windows": (_OS,), "linux": ("installed:ftp_client",),
                     "*": (_OS,)},
    "ftp-сервер":   {"*": ("installed:ftp_server",)},
    "rdp":          {"windows": (_OS,), "*": ("installed:rdp",)},
    "rdp-клиент":   {"windows": (_OS,), "*": ("installed:rdp",)},
    "rdp-сервер":   {"windows": (_OS,), "*": ("installed:rdp_server",)},
    "smb-клиент":   {"windows": (_OS,), "linux": ("installed:samba", _STACK),
                     "*": ()},
    "smtp":         {"*": ("installed:mail_server",)},
    "smtp-клиент":  {"*": ("installed:mail_client",)},
    "smtp-сервер":  {"*": ("installed:mail_server",)},
    "imap":         {"*": ("installed:mail_server",)},
    "imap-клиент":  {"*": ("installed:mail_client",)},
    "imap-сервер":  {"*": ("installed:mail_server",)},
    "pop3":         {"*": ("installed:mail_server",)},
    "pop3-клиент":  {"*": ("installed:mail_client",)},
    "pop3-сервер":  {"*": ("installed:mail_server",)},
    "snmp":         {"linux": ("installed:snmp", "net-snmp/net-snmp"), "*": (_OS,)},
    "snmp-клиент":  {"linux": ("installed:snmp", "net-snmp/net-snmp"), "*": (_OS,)},
    "snmp-сервер":  {"linux": ("installed:snmp", "net-snmp/net-snmp"), "*": (_OS,)},
    "sip":          {"*": ("installed:sip",)},
    "sip-клиент":   {"*": ("installed:sip",)},
    "http":         {"cisco_ios": (_OS,), "network": (_OS,),
                     "*": ("installed:web_server", "installed:browser")},
    "httpппо":      {"cisco_ios": (_OS,), "network": (_OS,),
                     "*": ("installed:web_server", "installed:browser")},
    "httpппо-клиент": {"*": ("installed:browser",)},
    "httpппо-сервер": {"cisco_ios": (_OS,), "network": (_OS,),
                       "*": ("installed:web_server",)},
}

# Группы установленных программ: продукты NVD и слова в названии
INSTALLED_GROUPS: Dict[str, Tuple[Tuple[str, ...], Tuple[str, ...]]] = {
    "web_server": (("http_server", "nginx", "internet_information_services",
                    "iis", "tomcat", "lighttpd", "caddy", "jetty"),
                   ("apache http server", "httpd", "nginx", "iis", "tomcat",
                    "lighttpd", "caddy", "веб-сервер")),
    "browser": (("chrome", "chromium", "firefox", "edge", "edge_chromium",
                 "opera_browser", "yandex_browser", "internet_explorer", "safari"),
                ("chrome", "firefox", "edge", "opera", "яндекс браузер",
                 "yandex browser", "internet explorer", "safari", "chromium")),
    "mail_client": (("outlook", "thunderbird", "the_bat%21", "mail"),
                    ("outlook", "thunderbird", "the bat")),
    "mail_server": (("exchange_server", "postfix", "exim", "sendmail", "dovecot"),
                    ("exchange", "postfix", "exim", "sendmail", "dovecot")),
    "sip": (("zoom", "teams", "skype", "zoiper", "microsip", "linphone"),
            ("zoom", "teams", "skype", "softphone", "zoiper", "microsip", "linphone")),
    "openssh": (("openssh",), ("openssh",)),
    "openssl": (("openssl",), ("openssl",)),
    "ftp_server": (("vsftpd", "proftpd", "pure-ftpd", "filezilla_server"),
                   ("vsftpd", "proftpd", "pure-ftpd", "filezilla server")),
    "ftp_client": (("filezilla_client", "inetutils", "lftp"),
                   ("filezilla", "lftp", "inetutils")),
    "rdp": (("freerdp", "remmina"), ("freerdp", "remmina")),
    "rdp_server": (("xrdp",), ("xrdp",)),
    "samba": (("samba",), ("samba",)),
    "snmp": (("net-snmp",), ("net-snmp", "snmpd")),
    "ipsec": (("strongswan", "libreswan"), ("strongswan", "libreswan")),
    "grpc": (("grpc",), ("grpc",)),
    "citrix": (("workspace", "receiver", "workspace_app", "virtual_apps_and_desktops"),
               ("citrix",)),
    "netware": (("netware",), ("netware",)),
}


def _find_installed(group: str, installed: Sequence[Dict[str, str]]) -> Optional[Dict[str, str]]:
    """Первая установленная программа из группы INSTALLED_GROUPS."""
    products, words = INSTALLED_GROUPS.get(group, ((), ()))
    for item in installed:
        product = (item.get("product") or "").lower()
        display = (item.get("display") or "").lower()
        if product and (product in products
                        or any(product.startswith(p + "_") for p in products)):
            return item
        if any(re.search(rf"(?<![\w-]){re.escape(w)}(?![\w-])", display) for w in words):
            return item
    return None


def resolve_protocol_cpe(protocol_name: str, os_family: Optional[str],
                         os_cpe: Optional[Dict[str, str]] = None,
                         installed: Sequence[Dict[str, str]] = (),
                         kernel_version: str = "") -> Tuple[Optional[Dict[str, str]], str]:
    """Выбирает продукт, который реализует протокол на конкретном узле.

    Args:
        protocol_name: Имя протокола как в разложении узла («TCP», «SSL/TLS»)
        os_family: Семейство ОС узла: windows, linux, cisco_ios, network,
            macos… или None, если ОС не указана
        os_cpe: CPE самой ОС узла ({vendor, product, version})
        installed: Установленные программы: словари с ключами display,
            vendor, product, version (без ОС)
        kernel_version: Серия ядра Linux, если известна по дистрибутиву

    Returns:
        (CPE или None, пояснение). Пояснение объясняет выбор или причину,
        по которой поиск не ведётся: «ОС узла не указана», «на узле нет
        веб-сервера и браузера».
    """
    key = (protocol_name or "").strip().lower()
    table = PROTOCOL_IMPLEMENTATIONS.get(key)
    if table is None:
        return None, f"для протокола «{protocol_name}» реализация не задана"

    if os_family:
        candidates = table.get(os_family, table.get("*", ()))
    else:
        candidates = table.get("*", ())
    missing: List[str] = []
    for candidate in candidates:
        if candidate in (_STACK, _OS) and not os_family:
            # Без ОС неизвестна и реализация стека — угадывать нельзя
            missing.append("ОС узла не указана")
            continue
        if candidate == _STACK:
            if os_family == "linux":
                return ({"vendor": "linux", "product": "linux_kernel",
                         "version": kernel_version or ""},
                        "сетевой стек ядра Linux")
            if os_cpe and os_cpe.get("product"):
                return dict(os_cpe), "сетевой стек ОС узла"
            missing.append("ОС узла без CPE")
            continue
        if candidate == _OS:
            if os_cpe and os_cpe.get("product"):
                return dict(os_cpe), "служба в составе ОС узла"
            missing.append("ОС узла без CPE")
            continue
        if candidate.startswith("installed:"):
            group = candidate.split(":", 1)[1]
            found = _find_installed(group, installed)
            if found:
                return ({"vendor": found.get("vendor", ""),
                         "product": found.get("product", ""),
                         "version": found.get("version", "")},
                        f"установлено на узле: {found.get('display', '')}")
            missing.append(_INSTALLED_MISSING.get(group, f"нет программы «{group}»"))
            continue
        vendor, product = candidate.split("/", 1)
        version = ""
        return ({"vendor": vendor, "product": product, "version": version},
                f"реализация протокола: {vendor}/{product}")

    if missing:
        reasons = list(dict.fromkeys(missing))
        if "ОС узла не указана" in reasons:
            return None, "ОС узла не указана"
        return None, "на узле " + " и ".join(reasons)
    return None, f"у ОС узла ({os_family}) нет реализации «{protocol_name}» в NVD"


_INSTALLED_MISSING = {
    "web_server": "нет веб-сервера",
    "browser": "нет браузера",
    "mail_client": "нет почтового клиента",
    "mail_server": "нет почтового сервера",
    "sip": "нет SIP-клиента",
    "openssh": "нет OpenSSH",
    "ftp_server": "нет FTP-сервера",
    "ftp_client": "нет FTP-клиента",
    "rdp": "нет RDP-клиента",
    "rdp_server": "нет RDP-сервера",
    "citrix": "нет Citrix",
    "netware": "нет NetWare",
}


# Совместимость: прежний словарь «протокол → продукт». Теперь в нём только
# реализации, не зависящие от ОС узла; остальное — resolve_protocol_cpe().
PROTOCOL_CVE_MAP: Dict[str, Dict[str, str]] = {
    "grpc": {"vendor": "grpc", "product": "grpc"},
}


def get_protocol_cpe(protocol_name: str, node=None) -> Optional[Dict[str, str]]:
    """Возвращает vendor/product для сетевого протокола.

    Устаревший вход: реализация протокола зависит от ОС узла, поэтому без
    узла ответ есть только для протоколов с единственной реализацией.
    Окна ищут уязвимости через database.vuln_lookup.lookup_component_vulns().

    Args:
        protocol_name: Название протокола (например 'SSL/TLS', 'SSH-сервер')
        node: Узел-владелец; если передан, реализация выбирается по его ОС

    Returns:
        {'vendor': ..., 'product': ..., 'version': ...} или None
    """
    if node is not None:
        from database.vuln_lookup import node_software_info
        info = node_software_info(node)
        cpe, _ = resolve_protocol_cpe(protocol_name, info.os_family, info.os_cpe,
                                      info.installed, info.kernel_version)
        return cpe
    fixed = PROTOCOL_CVE_MAP.get((protocol_name or "").lower())
    return dict(fixed) if fixed else None


def get_common_component_mapping(component: str) -> Optional[Dict[str, str]]:
    """
    Возвращает предопределённый маппинг для распространённых компонентов.

    Args:
        component: Строка компонента

    Returns:
        Словарь с полями vendor, product, version или None
    """
    component_lower = component.lower()

    for key, mapping in COMMON_COMPONENT_MAPPING.items():
        if key in component_lower:
            return mapping.copy()

    return None
