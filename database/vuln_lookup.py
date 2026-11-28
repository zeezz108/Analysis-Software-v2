"""
Единый поиск уязвимостей компонента — для ВСЕХ окон программы.

Раньше паспорт, граф угроз узла, «Маршруты УБИ», схема ЭМВОС и окно CAPEC
искали CVE каждый по-своему, и один компонент получал разные CVE и разный V
в разных окнах. Теперь все они вызывают lookup_component_vulns().

Контракт (не менять сигнатуры без правки всех вызывающих):

    lookup_component_vulns(name, component_type, level_code, node=None,
                           *, cve_db=None, bdu_db=None, limit=10)
        -> VulnLookupResult

    is_internet_facing(node, board=None) -> bool
    node_os_family(node) -> Optional[str]

name            — имя компонента как в программе, может содержать служебную
                  CPE-приписку «…||vendor|product|version»
component_type  — 'protocol' | 'hardware' | 'software' | 'peripheral' |
                  'os' | 'subsystem' | любое другое (тогда поиск не ведётся)
level_code      — буквенный код уровня модели УБИ (h q r d t l z i w p v f а)
node            — узел-владелец (нужен, чтобы протокол искать в ОС узла)

Результат: CVE уже отфильтрованы по уровню, отсортированы (самые опасные и
свежие первыми) и обрезаны до limit; bdu_records — записи БДУ по этим CVE.

Как выбирается продукт (CPE)
----------------------------
- протокол и подсистема ядра — по ОС узла (utils/cpe_utils.resolve_protocol_cpe):
  стек TCP/IP Windows — сама Windows нужного выпуска, Linux — ядро,
  Cisco IOS — IOS; TLS у Windows — SChannel (Windows), у Linux — OpenSSL;
  HTTP-сервер — только если на узле есть веб-сервер. Если ОС узла не
  указана, протокол не ищется (note: «ОС узла не указана»);
- железо и ПО — сначала CPE-приписка «||vendor|product|version», потом
  таблица соответствия имён в свойствах узла (cpe_display_map / cpe_map)
  и в базе (cpe_display_map), и только потом разбор имени по целым словам.
  Без product поиск не ведётся: «по всему вендору» выходили все BIOS Dell
  для монитора Dell.

Дополнительно (необязательные параметры добавлены без смены контракта):
is_internet_facing(node, board, matrix=…), internet_facing_map(board),
node_software_info(node), vulnerable_share(results),
compact_passport_cache(node), clear_cache().
"""

from __future__ import annotations

import ipaddress
import threading
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from utils.cpe_utils import (cpe_display_name, extract_cpe_components,
                             resolve_protocol_cpe, split_component_prefix,
                             split_cpe_suffix)


@dataclass
class VulnLookupResult:
    """Что нашлось для одного компонента."""
    cves: List[Dict] = field(default_factory=list)
    bdu_records: Dict[str, Dict] = field(default_factory=dict)
    cpe: Optional[Dict[str, str]] = None   # {"vendor", "product", "version"}
    source: str = ""                        # откуда взят CPE
    note: str = ""                          # почему пусто, если пусто
    raw_count: int = 0                      # CVE по CPE до отбора по уровню

    def copy(self) -> "VulnLookupResult":
        """Копия, которую вызывающий может менять, не портя кеш."""
        return VulnLookupResult(
            cves=[dict(c) for c in self.cves],
            bdu_records=dict(self.bdu_records),
            cpe=dict(self.cpe) if self.cpe else None,
            source=self.source, note=self.note, raw_count=self.raw_count)


# ===================================================================
# ОС и установленное ПО узла
# ===================================================================

@dataclass
class NodeSoftwareInfo:
    """Что известно о программной части узла."""
    os_family: Optional[str] = None          # windows | linux | cisco_ios | …
    os_cpe: Optional[Dict[str, str]] = None  # CPE самой ОС
    os_display: str = ""                     # «Microsoft Windows 10 21h2»
    kernel_version: str = ""                 # серия ядра Linux по дистрибутиву
    installed: List[Dict[str, str]] = field(default_factory=list)

    def signature(self) -> Tuple:
        """Ключ кеша: от этого зависит выбор реализации протоколов."""
        os_key = tuple(sorted((self.os_cpe or {}).items()))
        apps = tuple(sorted((i.get("vendor", ""), i.get("product", ""),
                             i.get("version", "")) for i in self.installed))
        return (self.os_family, os_key, self.kernel_version, apps)


# Сетевые ОС, у которых стек и службы — сама ОС
_NETWORK_OS_VENDORS = {
    "juniper", "huawei", "mikrotik", "fortinet", "paloaltonetworks", "arista",
    "ubiquiti", "vyos", "netgate", "opnsense", "pfsense", "openwrt", "zyxel",
    "tp-link", "dlink", "netgear", "extreme_networks", "aruba", "hpe",
}
_LINUX_PRODUCT_WORDS = (
    "linux", "ubuntu", "debian", "centos", "fedora", "suse", "astra",
    "alt_linux", "red_os", "redos", "rosa", "almalinux", "rocky", "elbrus",
)
_LINUX_TEXT_WORDS = (
    "linux", "ubuntu", "debian", "centos", "red hat", "astra", "альт",
    "ред ос", "рэд ос", "роса", "эльбрус", "fedora", "suse",
)

# Серия ядра по умолчанию в выпусках дистрибутивов — чтобы CVE ядра 2.6
# не попадали в Ubuntu 22.04. Приближение: на узле может стоять HWE-ядро
_DISTRO_KERNELS: Dict[str, Dict[str, str]] = {
    "ubuntu_linux": {"16.04": "4.4", "18.04": "4.15", "20.04": "5.4",
                     "22.04": "5.15", "24.04": "6.8"},
    "debian_linux": {"9": "4.9", "10": "4.19", "11": "5.10", "12": "6.1",
                     "13": "6.12"},
    "enterprise_linux": {"7": "3.10", "8": "4.18", "9": "5.14"},
    "centos": {"7": "3.10", "8": "4.18"},
}

_PERIPHERAL_PREFIXES = ("мышь", "клавиатура", "принтер", "монитор")



def _item_kind(item: str) -> str:
    """Вид пункта состава узла: 'os' | 'hypervisor' | 'guest' | 'peripheral' | 'software'.

    Префиксы берутся из реестра окна узла (models.osi_decomposition.classify_item,
    он читает config/node_config.py): «ОС:», «ОС сервера:», «ОС маршрутизатора:»,
    «Cisco IOS:», «ОС хоста:» — всё это ОС. Раньше здесь узнавался только «ОС:»,
    и у сервера, созданного через окно, ОС не находилась — протоколы и
    подсистемы ядра оставались без поиска.
    """
    prefix, _ = split_component_prefix(cpe_display_name(item))
    low = prefix.lower()
    if low == "гипервизор":
        return "hypervisor"
    try:
        from models.osi_decomposition import classify_item
        kind = classify_item(item)
    except Exception:      # noqa: BLE001 — без реестра хватит базовых префиксов
        kind = ""
    if kind:
        return kind
    if low == "ос":
        return "os"
    if low in _PERIPHERAL_PREFIXES:
        return "peripheral"
    return "software"


def _os_family_for(cpe: Optional[Dict[str, str]], display: str) -> Optional[str]:
    """Семейство ОС по её CPE и отображаемому имени."""
    vendor = (cpe or {}).get("vendor", "")
    product = (cpe or {}).get("product", "")
    text = (display or "").lower()
    if vendor == "microsoft" and product.startswith("windows"):
        return "windows"
    if vendor == "cisco" and product in ("ios", "ios_xe", "ios_xr", "nx-os"):
        return "cisco_ios"
    if vendor == "apple" and product in ("macos", "mac_os_x", "mac_os"):
        return "macos"
    if vendor == "vmware" and "esxi" in product:
        return "esxi"
    if vendor in _NETWORK_OS_VENDORS:
        return "network"
    if vendor == "linux" or any(w in product for w in _LINUX_PRODUCT_WORDS):
        return "linux"
    # Имя без CPE: «ОС: Astra Linux SE 1.7», «ОС: Эльбрус»
    words = text.split()
    if words[:1] == ["windows"] or text.startswith("microsoft windows"):
        return "windows"
    if text.startswith("cisco") and " ios" in f" {text}":
        return "cisco_ios"
    if any(w in text for w in _LINUX_TEXT_WORDS):
        return "linux"
    return None


def node_software_info(node) -> NodeSoftwareInfo:
    """ОС узла, её CPE, серия ядра и установленные программы.

    ОС берётся из пункта ОС в properties['software'] — с любым префиксом
    ОС из окна узла («ОС:», «ОС сервера:», «Cisco IOS:» …); если её нет —
    из «Гипервизор: …» (у сервера виртуализации гипервизор и есть ОС).
    Раньше семейство определялось по всему списку ПО, и «Kaspersky для
    Windows» на Linux-узле делал его Windows.
    """
    info = NodeSoftwareInfo()
    if node is None:
        return info
    software = (getattr(node, "properties", {}) or {}).get("software", []) or []

    os_item = None
    for marker in ("os", "hypervisor"):
        for item in software:
            if isinstance(item, str) and _item_kind(item) == marker:
                os_item = item
                break
        if os_item:
            break

    if os_item:
        info.os_display = cpe_display_name(os_item, strip_prefix=True)
        cpe = extract_cpe_components(os_item)
        info.os_cpe = dict(cpe) if cpe.get("vendor") and cpe.get("product") else None
        info.os_family = _os_family_for(info.os_cpe, info.os_display)
        if info.os_family == "linux" and info.os_cpe:
            if info.os_cpe["product"] == "linux_kernel":
                info.kernel_version = info.os_cpe.get("version", "")
            else:
                info.kernel_version = _DISTRO_KERNELS.get(
                    info.os_cpe["product"], {}).get(info.os_cpe.get("version", ""), "")

    for item in software:
        if not isinstance(item, str) or item is os_item:
            continue
        display = cpe_display_name(item)
        prefix, rest = split_component_prefix(display)
        if _item_kind(item) in ("peripheral", "os", "guest"):
            continue
        cpe = extract_cpe_components(item)
        info.installed.append({"display": rest or display,
                               "vendor": cpe.get("vendor", ""),
                               "product": cpe.get("product", ""),
                               "version": cpe.get("version", "")})
    return info


def node_os_family(node) -> Optional[str]:
    """Семейство ОС узла: 'windows' | 'linux' | 'cisco_ios' | 'macos' |
    'network' | 'esxi' | None (ОС не указана или не распознана)."""
    return node_software_info(node).os_family


# ===================================================================
# Доступность из Интернета — показатель P
# ===================================================================

def _has_public_address(node) -> bool:
    for port in getattr(node, "ports", None) or []:
        raw = str(port.get("ip_address", "") or "").split("/")[0].strip()
        if not raw:
            continue
        try:
            if ipaddress.ip_address(raw).is_global:
                return True
        except ValueError:
            continue
    return False


def is_internet_facing(node, board=None, matrix=None) -> bool:
    """Доступен ли узел из Интернета — показатель P методики ФСТЭК.

    Если есть схема (board) и на ней узел «Интернет» — решает матрица
    связности: трафик из Интернета до узла разрешён (направление
    Интернет → узел; запрет межсетевым экраном даёт «недоступен»).
    Без схемы или без узла «Интернет» — запасное правило: маршрутизатор,
    WAN-порт или публичный адрес на порту.

    Args:
        node: Узел
        board: Схема (необязательно)
        matrix: Уже построенная ConnectivityMatrix(board) — чтобы не
            строить её заново для каждого компонента
    """
    if node is None:
        return False
    if getattr(node, "type", "") == "Internet":
        return True
    if board is not None:
        internet = [n for n in getattr(board, "nodes", []) if n.type == "Internet"]
        if internet:
            if matrix is None:
                from models.connectivity_matrix import ConnectivityMatrix
                matrix = ConnectivityMatrix(board)
            for inet in internet:
                try:
                    if matrix.can_communicate(inet.id, node.id)[0]:
                        return True
                except Exception:      # noqa: BLE001 — сбой матрицы = нет пути
                    continue
            return False
    return (getattr(node, "type", "") == "Router"
            or any("wan" in str(p.get("name", "")).lower()
                   or p.get("port_type") == "wan"
                   for p in (getattr(node, "ports", None) or []))
            or _has_public_address(node))


def internet_facing_map(board) -> Dict[str, bool]:
    """P для всех узлов схемы сразу — матрица связности строится один раз."""
    matrix = None
    if any(n.type == "Internet" for n in getattr(board, "nodes", [])):
        from models.connectivity_matrix import ConnectivityMatrix
        matrix = ConnectivityMatrix(board)
    return {n.id: is_internet_facing(n, board, matrix) for n in board.nodes}


# ===================================================================
# Выбор CPE для компонента
# ===================================================================

# Файловые системы и подсистемы ядра реализует ОС узла, как и сетевой стек
_FILESYSTEMS = {"ntfs", "fat32", "fat", "exfat", "ext4", "ext3", "xfs",
                "btrfs", "zfs", "f2fs", "refs"}


def _map_lookup(mapping, keys) -> Optional[Dict[str, str]]:
    """Ищет CPE в словаре соответствия имён из свойств узла."""
    if not isinstance(mapping, dict):
        return None
    for key in keys:
        value = mapping.get(key)
        if not value:
            continue
        if isinstance(value, dict):
            vendor = str(value.get("vendor", "")).lower()
            product = str(value.get("product", "")).lower()
            version = str(value.get("version", "") or "").lower()
        else:
            text = str(value)
            if text.startswith("cpe:"):
                parts = text.split(":")
                vendor, product = parts[3:5] if len(parts) > 4 else ("", "")
                version = parts[5] if len(parts) > 5 else ""
            else:
                parts = (text.split("|") + ["", "", ""])[:3]
                vendor, product, version = (p.strip().lower() for p in parts)
        if version in ("*", "-"):
            version = ""
        if vendor and product:
            return {"vendor": vendor, "product": product, "version": version}
    return None


def resolve_component_cpe(name: str, component_type: str = "", node=None,
                          cve_db=None) -> Tuple[Optional[Dict[str, str]], str, str]:
    """CPE железа или ПО по имени компонента.

    Порядок: CPE-приписка → cpe_display_map / cpe_map в свойствах узла →
    таблица cpe_display_map базы → разбор имени по целым словам.

    Returns:
        (CPE или None, источник, пояснение)
    """
    shown, suffix = split_cpe_suffix(name)
    if suffix and suffix.get("product"):
        return suffix, "cpe", ""

    _, short = split_component_prefix(shown)
    keys = [name, shown, short]
    props = (getattr(node, "properties", {}) or {}) if node is not None else {}
    for map_key in ("cpe_display_map", "cpe_map"):
        found = _map_lookup(props.get(map_key), keys)
        if found:
            return found, "cpe_map", ""

    if cve_db is not None and hasattr(cve_db, "lookup_display_name"):
        for key in (short, shown):
            found = cve_db.lookup_display_name(key)
            if found and found.get("product"):
                return found, "display_map", ""

    parsed = extract_cpe_components(shown, component_type)
    if parsed.get("vendor") and parsed.get("product"):
        return parsed, "name", ""
    if parsed.get("vendor"):
        return None, "", "не указана модель — поиск по всему производителю не ведётся"
    return None, "", "производитель и модель не указаны"


def _is_os_row(name: str, component_type: str) -> bool:
    """Строка самой ОС узла — ей нужен системный профиль фильтра уровня.

    Окна передают тип по-разному (разложение — 'os', граф и паспорт —
    'software'), поэтому решает префикс пункта, а не только тип.
    """
    if component_type == "os":
        return True
    return component_type in ("software", "") and _item_kind(name) == "os"


def _target(name: str, component_type: str, info: NodeSoftwareInfo,
            node, cve_db) -> Tuple[Optional[Dict[str, str]], str, str]:
    """Какой продукт искать в NVD для компонента: (CPE, источник, пояснение)."""
    shown = cpe_display_name(name)
    if component_type == "protocol":
        cpe, why = resolve_protocol_cpe(shown, info.os_family, info.os_cpe,
                                        info.installed, info.kernel_version)
        return cpe, ("protocol" if cpe else ""), why

    if component_type == "subsystem" or (
            component_type == "software" and shown.strip().lower() in _FILESYSTEMS):
        # Драйверы, разграничение доступа, файлы, процессы, файловые системы —
        # части ядра ОС узла: ищутся в её CPE с профилем своего уровня
        if not info.os_family:
            return None, "", "ОС узла не указана"
        if info.os_family == "linux":
            return ({"vendor": "linux", "product": "linux_kernel",
                     "version": info.kernel_version}, "kernel", "ядро Linux")
        if info.os_cpe:
            return dict(info.os_cpe), "kernel", "ядро ОС узла"
        return None, "", "у ОС узла нет CPE"

    if component_type in ("hardware", "software", "peripheral", "os"):
        return resolve_component_cpe(name, component_type, node, cve_db)

    return None, "", "для компонентов этого типа поиск не ведётся"


# ===================================================================
# Кеш результатов
# ===================================================================

_CACHE: Dict[Tuple, VulnLookupResult] = {}
_CACHE_LIMIT = 4000
_CACHE_LOCK = threading.Lock()


def clear_cache() -> None:
    """Сбрасывает кеш результатов (например, после замены базы)."""
    with _CACHE_LOCK:
        _CACHE.clear()


# ===================================================================
# Основная функция
# ===================================================================

def _domestic_rows(bdu_db, title: str, limit: int) -> Tuple[List[Dict], Dict[str, Dict]]:
    """Записи БДУ по наименованию отечественного изделия (его нет в NVD)."""
    records = bdu_db.search_by_product(product=title, limit=max(40, limit * 4))
    records.sort(key=lambda r: r.get("cvss_v3_score") or 0.0, reverse=True)
    rows, by_key = [], {}
    for rec in records[:limit]:
        cve_id = rec.get("cve_id") or ""
        rows.append({
            "cve_id": cve_id or "--",
            "cvss_v3": rec.get("cvss_v3_score"),
            "cwe_id": rec.get("cwe_id", ""),
            "description": rec.get("description", ""),
            "published": rec.get("publish_date", ""),
            "bdu_id": rec.get("bdu_id", ""),
        })
        by_key[cve_id or rec.get("bdu_id", "")] = rec
    return rows, by_key


def lookup_component_vulns(name: str, component_type: str, level_code: str,
                           node=None, *, cve_db=None, bdu_db=None,
                           limit: int = 10) -> VulnLookupResult:
    """Ищет уязвимости одного компонента. См. описание модуля.

    Отечественные изделия, которых нет в NVD (по CPE не нашлось ни одной
    CVE), ищутся в БДУ ФСТЭК по наименованию — у 20 277 записей БДУ номер
    реестра российских программ указан прямо в наименовании продукта.
    Отбор по уровню к ним не применяется: профили уровней рассчитаны на
    англоязычные описания NVD.
    """
    if not name:
        return VulnLookupResult(note="имя компонента пустое")

    if cve_db is None:
        try:
            from database.cve_db import CVEDatabase
            cve_db = CVEDatabase()
        except Exception:      # noqa: BLE001 — нет базы: ищем только в БДУ
            cve_db = None
    if bdu_db is None:
        try:
            from database.bdu_db import BDUDatabase
            bdu_db = BDUDatabase()
        except Exception:      # noqa: BLE001
            bdu_db = None
    bdu_ok = bdu_db is not None and getattr(bdu_db, "available", False)

    info = node_software_info(node)
    key = (id(cve_db), id(bdu_db), bdu_ok, name, component_type, level_code,
           info.signature(), limit)
    with _CACHE_LOCK:
        cached = _CACHE.get(key)
    if cached is not None:
        return cached.copy()

    result = VulnLookupResult()
    cpe, source, why = _target(name, component_type, info, node, cve_db)
    result.cpe, result.source, result.note = cpe, source, why

    raw: List[Dict] = []
    if cpe and cve_db is not None:
        finder = getattr(cve_db, "find_cves", None)
        if finder is not None:
            raw = finder(cpe["vendor"], cpe["product"], cpe.get("version", ""))
        else:
            raw = cve_db.get_cves_for_component(
                cpe["vendor"], cpe["product"], cpe.get("version") or None)
    elif cpe and cve_db is None:
        result.note = "база CVE не подключена"
    result.raw_count = len(raw)

    shown = cpe_display_name(name)
    if raw:
        level = "os" if _is_os_row(name, component_type) else level_code
        from utils.level_filter import filter_cves_by_level
        result.cves = filter_cves_by_level(raw, level, shown, limit=limit)
        if not result.cves:
            result.note = (f"у {cpe['vendor']}/{cpe['product']} {len(raw)} CVE, "
                           "ни одна не относится к этому уровню")
        elif source == "protocol" and why:
            result.note = why
    elif cpe and cve_db is not None:
        version = f" {cpe['version']}" if cpe.get("version") else ""
        result.note = f"в NVD нет CVE для {cpe['vendor']}/{cpe['product']}{version}"

    # Отечественное изделие: в NVD его нет — ищем в БДУ по наименованию.
    # Только для компонентов, указанных в свойствах узла («Процессор: …»):
    # общие названия вроде «Блок питания» или «RTC» в БДУ искать бессмысленно
    prefix, title = split_component_prefix(shown)
    if (not raw and bdu_ok and prefix
            and component_type in ("hardware", "software", "peripheral", "os")
            and len(title) >= 4):
        rows, records = _domestic_rows(bdu_db, title, limit)
        if rows:
            result.cves, result.bdu_records = rows, records
            result.source, result.note = "bdu", "найдено в БДУ ФСТЭК по наименованию"

    if result.cves and bdu_ok and result.source != "bdu":
        result.bdu_records = bdu_db.get_many_by_cve(
            [c.get("cve_id", "") for c in result.cves])

    with _CACHE_LOCK:
        if len(_CACHE) >= _CACHE_LIMIT:
            _CACHE.clear()
        _CACHE[key] = result
    return result.copy()


def vulnerable_share(results) -> Optional[float]:
    """Доля уязвимых компонентов узла в процентах — для показателя L.

    Считаются только проверенные компоненты — те, для которых определён
    продукт (CPE) или найдено изделие в БДУ; уязвимые — у которых после
    отбора по уровню осталась хотя бы одна уязвимость. Нет проверенных —
    None (L по умолчанию).
    """
    checked = [r for r in results if r.cpe or r.source == "bdu"]
    if not checked:
        return None
    return 100.0 * sum(1 for r in checked if r.cves) / len(checked)



# Типы компонентов, по которым паспорт считает долю уязвимых (показатель L)
SHARE_TYPES = ("protocol", "hardware", "software", "peripheral", "subsystem")


def node_vulnerable_share(node, *, cve_db=None, bdu_db=None, limit: int = 10,
                          decomposition=None) -> Optional[float]:
    """Доля уязвимых компонентов узла (%) — ровно так, как её считает паспорт.

    Показатель L методики зависит от доли уязвимых компонентов. Раньше её
    передавали только паспорт и окно CAPEC, а схемы и графы брали L = 0,5,
    и один компонент получал разный V в разных окнах. Теперь все окна
    берут долю отсюда: те же компоненты разложения, тот же поиск.
    """
    if node is None:
        return None
    try:
        from models.osi_decomposition import NodeDecomposition, level_code_for
        decomp = decomposition or NodeDecomposition(node)
    except Exception:      # noqa: BLE001 — без разложения L по умолчанию
        return None
    results = []
    for comp in decomp.get_all_components():
        if comp.component_type not in SHARE_TYPES:
            continue
        ctype = "os" if getattr(comp, "category", "") == "os" else comp.component_type
        results.append(lookup_component_vulns(
            comp.name, ctype, level_code_for(comp), node,
            cve_db=cve_db, bdu_db=bdu_db, limit=limit))
    return vulnerable_share(results)

# ===================================================================
# Кеш паспорта в свойствах узла
# ===================================================================

# Версия формата кеша паспорта в node.properties["security_passport_cache"].
# 3 — хранятся только отобранные CVE (не больше 10 на строку) и нужные поля;
# раньше хранились сырые выборки по CPE — до 1000 записей с описаниями на
# строку, 16 МБ в файле схемы. Кеши прежних версий собраны старым поиском
# (без ОС узла и сравнения версий), поэтому не ужимаются, а удаляются.
PASSPORT_CACHE_VERSION = 3
PASSPORT_CACHE_LIMIT = 10
PASSPORT_CACHE_FIELDS = ("cve_id", "cvss_v3", "cvss_v2", "cvss_v4", "cwe_id",
                         "published", "bdu_id", "level_score")


def compact_cve(cve: Dict) -> Dict:
    """Только поля, нужные паспорту и расчёту V, — без описаний."""
    return {k: cve.get(k) for k in PASSPORT_CACHE_FIELDS if cve.get(k) not in (None, "")}


def compact_passport_cache(node) -> bool:
    """Приводит кеш паспорта узла к текущему формату.

    Кеш прежней версии удаляется (он собран старым поиском и занимает
    мегабайты), кеш текущей — обрезается до PASSPORT_CACHE_LIMIT записей
    с полями PASSPORT_CACHE_FIELDS. Вызывать при загрузке схемы.

    Returns:
        True, если свойства узла изменились
    """
    props = getattr(node, "properties", None)
    if not isinstance(props, dict) or "security_passport_cache" not in props:
        return False
    cache = props.get("security_passport_cache")
    if not isinstance(cache, dict) or cache.get("version") != PASSPORT_CACHE_VERSION:
        props.pop("security_passport_cache", None)
        return True
    changed = False
    components = cache.get("components")
    if not isinstance(components, dict):
        cache["components"] = {}
        return True
    for key, rows in list(components.items()):
        if not isinstance(rows, list):
            components.pop(key)
            changed = True
            continue
        slim = [compact_cve(r) for r in rows[:PASSPORT_CACHE_LIMIT] if isinstance(r, dict)]
        if slim != rows:
            components[key] = slim
            changed = True
    return changed
