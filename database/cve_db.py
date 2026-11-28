"""
Модуль базы данных CVE — версия для нормализованной БД v2.

Все данные берутся из `cve_database_v2.db` через SQL-запросы с JOIN.
Никаких статических списков — всё из реальных данных NVD NIST.

Таблицы БД:
  cve_entries  — CVE-записи (id, описание, CVSS v2/v3/v4, CWE, дата)
  cpe_entries  — уникальные CPE (part, vendor, product, version)
  cve_cpe_map  — связь M:N между CVE и CPE

Две схемы cve_cpe_map
---------------------
Старая (импорт до этой версии): только (cve_id, cpe_id). В неё попадали
и «платформенные» CPE — те, на которых уязвимый продукт лишь работает
(в NVD у них vulnerable=false): Adobe Flash «на Windows» записывался как
уязвимость microsoft/windows. Диапазоны версий (versionEndExcluding и др.)
не сохранялись.

Новая (scripts/import_nvd.py этой версии): ещё флаг vulnerable и четыре
границы диапазона версий. Схема определяется автоматически: в новой
берутся только vulnerable=1, в старой платформы отсеиваются эвристикой
(см. _drop_platform_only).
"""

import os
import sqlite3
import threading
import warnings
from typing import Dict, List, Optional, Set, Tuple

from utils.cpe_utils import (RANGE_KEYS, format_cpe_for_display,
                             product_variants, version_matches)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


# Вендоры дистрибутивов Linux: эвристика платформ к ним не применяется
_DISTRO_VENDORS = {
    "canonical", "debian", "redhat", "fedoraproject", "suse", "opensuse",
    "centos", "oracle", "almalinux", "rocky", "amazon", "gentoo", "archlinux",
    "alpinelinux", "astralinux", "basealt", "red_soft",
}


def _severity_key(cve: Dict) -> Tuple:
    """Порядок «самые опасные и свежие первыми»: CVSS 3.x, затем дата."""
    score = cve.get("cvss_v3")
    try:
        score = float(score) if score is not None else -1.0
    except (TypeError, ValueError):
        score = -1.0
    return (score, cve.get("published") or "")


class CVEDatabase:
    """Синглтон для работы с нормализованной CVE базой данных.

    Один экземпляр на файл базы: CVEDatabase() — база по умолчанию,
    CVEDatabase(path) — указанная (раньше второй вариант падал TypeError).
    """

    _instance = None                       # экземпляр базы по умолчанию
    _instances: Dict[str, "CVEDatabase"] = {}
    _connection = None

    @staticmethod
    def default_path() -> str:
        """Путь к базе по умолчанию (с запасным вариантом старого имени)."""
        path = os.path.join(BASE_DIR, "cve_database_v2.db")
        if not os.path.exists(path):
            legacy = os.path.join(BASE_DIR, "cve_database.db")
            if os.path.exists(legacy):
                return legacy
        return path

    def __new__(cls, db_path: Optional[str] = None):
        key = os.path.normcase(os.path.abspath(db_path or cls.default_path()))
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

        db_path = db_path or getattr(self, "_db_path", None) or self.default_path()
        if not os.path.exists(db_path):
            raise FileNotFoundError(f"БД CVE не найдена: {db_path}")

        print(f"[CVE] Подключение к: {db_path}")
        self._connection = sqlite3.connect(db_path, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        self._schema_info = None

    # =================================================================
    # СХЕМА БАЗЫ
    # =================================================================

    def _schema(self) -> Dict[str, bool]:
        """Какие возможности есть у подключённой базы (определяется один раз)."""
        info = getattr(self, "_schema_info", None)
        if info is None:
            cursor = self._connection.cursor()
            cols = {r[1] for r in cursor.execute("PRAGMA table_info(cve_cpe_map)")}
            tables = {r[0] for r in cursor.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'")}
            info = {
                "vulnerable": "vulnerable" in cols,
                "ranges": all(k in cols for k in RANGE_KEYS),
                "display_map": "cpe_display_map" in tables,
            }
            self._schema_info = info
        return info

    @property
    def has_vulnerable_flag(self) -> bool:
        """True — база новой схемы: известно, какие CPE уязвимы, а какие платформы."""
        return self._schema()["vulnerable"]

    def schema_note(self) -> str:
        """Пояснение для пользователя: насколько точна выборка из этой базы."""
        if self.has_vulnerable_flag:
            return ""
        return ("База CVE старого формата: платформы отсеиваются по признакам, "
                "диапазоны версий не учитываются. Для точного поиска обновите "
                "базу: запустите scripts/update_cve_database.py (~5 минут)")

    def lookup_display_name(self, display_name: str) -> Optional[Dict[str, str]]:
        """CPE по отображаемому имени из таблицы cpe_display_map, если она есть."""
        if not display_name or not self._schema()["display_map"]:
            return None
        try:
            row = self._connection.execute(
                "SELECT vendor, product, version FROM cpe_display_map "
                "WHERE display_name = ?", (display_name,)).fetchone()
        except sqlite3.Error:
            return None
        if not row or not row[0]:
            return None
        return {"vendor": (row[0] or "").lower(), "product": (row[1] or "").lower(),
                "version": (row[2] or "").lower()}

    # =================================================================
    # УНИВЕРСАЛЬНЫЙ HELPER ДЛЯ ЗАПРОСОВ К CPE
    # =================================================================

    def _query_components(self, part: str = None,
                          vendors: list = None,
                          product_like: list = None,
                          product_not_like: list = None,
                          search: str = "",
                          limit: int = 5000) -> List[str]:
        """SQL-запрос к cpe_entries с гибкой фильтрацией.

        Args:
            part: 'h' (hardware), 'o' (OS), 'a' (application)
            vendors: список вендоров (точное совпадение, lowercase)
            product_like: список подстрок для LIKE по product
            product_not_like: список подстрок для NOT LIKE
            search: пользовательский поиск (финальная фильтрация)
            limit: максимум строк

        Returns:
            List[str] — отформатированные строки "Vendor Product Version"
        """
        conditions = []
        params = []

        if part:
            conditions.append("part = ?")
            params.append(part)

        if vendors:
            placeholders = ",".join("?" * len(vendors))
            conditions.append(f"vendor IN ({placeholders})")
            params.extend(vendors)

        if product_like:
            like_clauses = " OR ".join(["product LIKE ?" for _ in product_like])
            conditions.append(f"({like_clauses})")
            params.extend([f"%{p}%" for p in product_like])

        if product_not_like:
            for ex in product_not_like:
                conditions.append("product NOT LIKE ?")
                params.append(f"%{ex}%")

        where = " AND ".join(conditions) if conditions else "1=1"

        query = f"""
            SELECT DISTINCT vendor, product, version
            FROM cpe_entries
            WHERE {where}
            ORDER BY vendor, product, version
            LIMIT ?
        """
        params.append(limit)

        cursor = self._connection.cursor()
        cursor.execute(query, params)

        result = [format_cpe_for_display(r[0], r[1], r[2]) for r in cursor.fetchall()]
        return self._apply_search(result, search)

    def _apply_search(self, data: List[str], search: str = "") -> List[str]:
        if not search:
            return sorted(set(data))
        search_lower = search.lower()
        return sorted(set(d for d in data if search_lower in d.lower()))

    # =================================================================
    # HARDWARE — ПРОЦЕССОРЫ
    # =================================================================

    def get_processors(self, search: str = "") -> List[str]:
        return self._query_components(
            part="h",
            vendors=["intel", "amd"],
            product_like=["core", "xeon", "ryzen", "athlon", "epyc",
                          "pentium", "celeron", "atom", "threadripper",
                          "opteron", "phenom", "sempron", "turion"],
            search=search
        )

    def get_server_processors(self, search: str = "") -> List[str]:
        return self._query_components(
            part="h",
            vendors=["intel", "amd"],
            product_like=["xeon", "epyc", "opteron"],
            search=search
        )

    # =================================================================
    # HARDWARE — ВИДЕОКАРТЫ
    # =================================================================

    def get_graphics_cards(self, search: str = "") -> List[str]:
        return self._query_components(
            part="h",
            vendors=["nvidia", "amd", "intel"],
            product_like=["geforce", "rtx_", "gtx_", "quadro", "tesla_",
                          "radeon", "instinct", "firepro",
                          "iris_", "uhd_graphics", "hd_graphics", "arc_a"],
            product_not_like=["microarchitectural", "processor", "ethernet",
                              "xeon", "core_", "atom", "celeron", "pentium"],
            search=search
        )

    # =================================================================
    # HARDWARE — ХРАНЕНИЕ ДАННЫХ
    # =================================================================

    def get_storage_devices(self, search: str = "") -> List[str]:
        return self._query_components(
            part="h",
            vendors=["samsung", "western_digital", "seagate", "crucial",
                     "kingston", "intel", "sandisk", "toshiba", "hgst",
                     "micron", "sk_hynix", "corsair", "adata"],
            product_like=["ssd", "hdd", "nvme", "solid_state", "hard_disk",
                          "storage_device", "860_evo", "870_evo", "980_pro",
                          "970_evo", "850_evo", "840_evo", "850_pro",
                          "t5_portable", "t7_portable", "mx500", "bx500",
                          "barracuda", "ironwolf", "wd_blue", "wd_black",
                          "wd_red", "my_passport", "my_book"],
            product_not_like=["processor", "galaxy", "chromebook", "watch",
                              "gear", "nuc", "ethernet", "driver",
                              "commander", "lighting_node", "phone",
                              "tablet", "laptop", "notebook"],
            search=search
        )

    def get_server_storage(self, search: str = "") -> List[str]:
        return self._query_components(
            part="h",
            vendors=["dell", "hp", "hpe", "ibm", "netapp", "emc",
                     "hitachi", "pure_storage", "samsung", "seagate",
                     "western_digital", "intel", "micron"],
            product_like=["storage", "san", "nas", "raid", "array",
                          "disk", "ssd", "nvme", "powervault",
                          "proliant", "storageworks"],
            search=search
        )

    # =================================================================
    # HARDWARE — МАТЕРИНСКИЕ ПЛАТЫ
    # =================================================================

    def get_motherboards(self, search: str = "") -> List[str]:
        return self._query_components(
            part="h",
            vendors=["asus", "asustek", "gigabyte", "msi",
                     "asrock", "supermicro", "intel", "biostar",
                     "evga", "foxconn"],
            product_like=["motherboard", "mainboard", "rog_strix",
                          "rog_maximus", "rog_crosshair",
                          "prime_", "tuf_gaming", "aorus_",
                          "meg_", "mpg_", "mag_",
                          "x570", "b550", "z690", "z790", "b660",
                          "x670", "b650", "h670", "h610"],
            product_not_like=["programmable", "fpga", "acceleration",
                              "processor", "ethernet", "nuc", "driver"],
            search=search
        )

    # =================================================================
    # HARDWARE — МОНИТОРЫ И ПРИНТЕРЫ
    # =================================================================

    def get_monitors(self, search: str = "") -> List[str]:
        return self._query_components(
            part="h",
            vendors=["samsung", "lg", "dell", "hp", "acer", "asus",
                     "benq", "viewsonic", "philips", "aoc", "lenovo"],
            product_like=["monitor", "display", "lcd", "led", "oled"],
            search=search
        )

    def get_printers(self, search: str = "") -> List[str]:
        return self._query_components(
            part="h",
            vendors=["hp", "canon", "epson", "brother", "xerox",
                     "lexmark", "samsung", "ricoh", "kyocera",
                     "sharp", "konica_minolta", "oki"],
            product_like=["printer", "laserjet", "officejet", "deskjet",
                          "pixma", "workforce", "mfc", "ecosys",
                          "imagerunner", "pagewide", "envy"],
            search=search
        )

    # =================================================================
    # HARDWARE — СЕТЕВОЕ ОБОРУДОВАНИЕ
    # =================================================================

    def get_router_hardware(self, search: str = "") -> List[str]:
        return self._query_components(
            part="h",
            vendors=["cisco", "juniper", "huawei", "mikrotik",
                     "ubiquiti", "netgear", "tp-link", "asus",
                     "dlink", "zyxel", "fortinet", "arista"],
            product_like=["router", "gateway", "asr", "isr", "rv",
                          "srx", "mx", "ex", "ar", "ne"],
            product_not_like=["switch", "modem"],
            search=search
        )

    def get_switch_hardware(self, search: str = "") -> List[str]:
        return self._query_components(
            part="h",
            vendors=["cisco", "juniper", "huawei", "hp", "hpe",
                     "arista", "netgear", "dlink", "zyxel",
                     "tp-link", "ubiquiti", "extreme_networks"],
            product_like=["switch", "catalyst", "nexus", "sg",
                          "procurve", "aruba", "comware",
                          "quidway", "s5700", "s5720"],
            search=search
        )

    def get_network_cards(self, search: str = "") -> List[str]:
        return self._query_components(
            part="h",
            vendors=["intel", "broadcom", "realtek", "mellanox",
                     "nvidia", "qualcomm", "marvell", "chelsio"],
            product_like=["ethernet", "network", "nic", "adapter",
                          "wifi", "wireless", "i210", "i225", "i350",
                          "x520", "x540", "x550", "x710", "xxv710",
                          "bcm", "connectx", "infiniband"],
            search=search
        )

    # =================================================================
    # HARDWARE — ОПЕРАТИВНАЯ ПАМЯТЬ
    # =================================================================

    def get_ram_options(self, search: str = "") -> List[str]:
        return self._query_components(
            part="h",
            vendors=["samsung", "sk_hynix", "micron", "kingston",
                     "corsair", "gskill", "crucial", "patriot",
                     "team_group", "adata"],
            product_like=["ddr", "memory", "ram", "dimm", "sodimm",
                          "rdimm", "lrdimm", "ecc"],
            search=search
        )

    # =================================================================
    # ОПЕРАЦИОННЫЕ СИСТЕМЫ — КЛИЕНТСКИЕ
    # =================================================================

    def get_client_operating_systems(self, search: str = "") -> List[str]:
        return self._query_components(
            part="o",
            vendors=["microsoft", "apple", "canonical", "debian",
                     "fedoraproject", "linuxmint", "opensuse",
                     "manjaro", "google"],
            product_like=["windows_10", "windows_11", "windows_7",
                          "windows_8", "windows_xp", "windows_vista",
                          "mac_os", "macos", "os_x",
                          "ubuntu", "debian", "fedora", "linux_mint",
                          "opensuse", "manjaro",
                          "chrome_os", "android"],
            product_not_like=["server"],
            search=search
        )

    # =================================================================
    # ОПЕРАЦИОННЫЕ СИСТЕМЫ — СЕРВЕРНЫЕ
    # =================================================================

    def get_server_operating_systems(self, search: str = "") -> List[str]:
        return self._query_components(
            part="o",
            vendors=["microsoft", "canonical", "redhat", "centos",
                     "debian", "suse", "oracle", "rocky",
                     "almalinux", "amazon", "vmware"],
            product_like=["windows_server", "ubuntu", "enterprise_linux",
                          "centos", "debian", "suse", "oracle_linux",
                          "rocky", "alma", "linux", "photon"],
            search=search
        )

    # =================================================================
    # ОПЕРАЦИОННЫЕ СИСТЕМЫ — СЕТЕВОЕ ОБОРУДОВАНИЕ
    # =================================================================

    def get_cisco_ios(self, search: str = "") -> List[str]:
        return self._query_components(
            part="o",
            vendors=["cisco"],
            product_like=["ios", "ios_xe", "ios_xr"],
            product_not_like=["nx-os", "asa"],
            search=search
        )

    def get_junos(self, search: str = "") -> List[str]:
        return self._query_components(
            part="o",
            vendors=["juniper"],
            product_like=["junos"],
            search=search
        )

    def get_huawei_versions(self, search: str = "") -> List[str]:
        return self._query_components(
            part="o",
            vendors=["huawei"],
            product_like=["vrp", "harmonyos", "emui", "magic_ui"],
            search=search
        )

    def get_other_router_os(self, search: str = "") -> List[str]:
        return self._query_components(
            part="o",
            vendors=["mikrotik", "ubiquiti", "openwrt", "vyos",
                     "netgate", "pfsense", "opnsense"],
            search=search
        )

    def get_cisco_switch_os(self, search: str = "") -> List[str]:
        return self._query_components(
            part="o",
            vendors=["cisco"],
            product_like=["nx-os", "ios", "cat", "asa"],
            search=search
        )

    def get_managed_switch_os(self, search: str = "") -> List[str]:
        return self._query_components(
            part="o",
            vendors=["hp", "hpe", "arista", "aruba",
                     "extreme_networks", "juniper", "huawei"],
            product_like=["procurve", "aruba", "comware", "eos",
                          "nos", "exos", "junos", "vrp"],
            search=search
        )

    def get_unmanaged_switch_os(self, search: str = "") -> List[str]:
        return self._query_components(
            part="o",
            vendors=["netgear", "dlink", "tp-link", "zyxel", "tenda"],
            search=search
        )

    # =================================================================
    # ПРИКЛАДНОЕ ПО
    # =================================================================

    def get_application_software(self, search: str = "") -> List[str]:
        return self._query_components(
            part="a",
            vendors=["microsoft", "google", "mozilla", "apache",
                     "oracle", "adobe", "ibm", "sap", "vmware",
                     "redhat", "postgresql", "mysql", "mariadb",
                     "elastic", "docker", "nginx", "openssl",
                     "python", "nodejs", "php", "wordpress",
                     "libreoffice", "7-zip", "videolan",
                     "wireshark", "putty", "filezilla"],
            search=search
        )

    # =================================================================
    # ВИРТУАЛИЗАЦИЯ И КОНТЕЙНЕРИЗАЦИЯ
    # =================================================================

    def get_vmware_versions(self, search: str = "") -> List[str]:
        return self._query_components(
            vendors=["vmware"],
            product_like=["esxi", "vsphere", "vcenter", "workstation",
                          "fusion", "player", "nsx", "vrealize",
                          "horizon", "cloud_foundation"],
            search=search
        )

    def get_hyperv_versions(self, search: str = "") -> List[str]:
        return self._query_components(
            part="o",
            vendors=["microsoft"],
            product_like=["hyper-v", "windows_server"],
            search=search
        )

    def get_proxmox_versions(self, search: str = "") -> List[str]:
        return self._query_components(
            vendors=["proxmox"],
            search=search
        )

    def get_kvm_versions(self, search: str = "") -> List[str]:
        return self._query_components(
            vendors=["redhat", "linux", "qemu"],
            product_like=["kvm", "qemu", "libvirt", "ovirt",
                          "rhev", "virtualization"],
            search=search
        )

    def get_citrix_versions(self, search: str = "") -> List[str]:
        return self._query_components(
            vendors=["citrix"],
            product_like=["hypervisor", "xenserver", "xen",
                          "virtual_apps", "workspace"],
            search=search
        )

    def get_containerizers(self, search: str = "") -> List[str]:
        return self._query_components(
            vendors=["docker", "linuxcontainers", "podman_project",
                     "kubernetes", "linuxfoundation", "sylabs",
                     "redhat", "canonical"],
            product_like=["docker", "containerd", "podman", "cri-o",
                          "lxc", "lxd", "singularity", "runc",
                          "buildah", "skopeo"],
            search=search
        )

    def get_windows_server_versions(self, search: str = "") -> List[str]:
        return self._query_components(
            part="o",
            vendors=["microsoft"],
            product_like=["windows_server"],
            search=search
        )

    def get_linux_server_versions(self, search: str = "") -> List[str]:
        return self._query_components(
            part="o",
            vendors=["canonical", "redhat", "centos", "debian",
                     "suse", "oracle", "rocky", "almalinux",
                     "amazon", "fedoraproject"],
            product_like=["ubuntu", "enterprise_linux", "centos",
                          "debian", "suse", "oracle_linux", "rocky",
                          "alma", "linux", "fedora"],
            search=search
        )

    # =================================================================
    # ДРАЙВЕРЫ GPU
    # =================================================================

    def get_nvidia_drivers_from_db(self, search: str = "") -> List[str]:
        return self._query_components(
            part="a",
            vendors=["nvidia"],
            product_like=["driver", "gpu_display", "cuda", "geforce",
                          "virtual_gpu"],
            search=search
        )

    def get_amd_drivers_from_db(self, search: str = "") -> List[str]:
        return self._query_components(
            part="a",
            vendors=["amd"],
            product_like=["driver", "adrenalin", "radeon_software",
                          "rocm", "catalyst"],
            search=search
        )

    def get_intel_drivers_from_db(self, search: str = "") -> List[str]:
        return self._query_components(
            part="a",
            vendors=["intel"],
            product_like=["driver", "graphics", "arc", "uhd",
                          "iris", "dch"],
            search=search
        )

    def get_gpu_drivers_by_vendor(self, vendor: str = "all",
                                  search: str = "") -> List[str]:
        if vendor == "nvidia":
            return self.get_nvidia_drivers_from_db(search)
        elif vendor == "amd":
            return self.get_amd_drivers_from_db(search)
        elif vendor == "intel":
            return self.get_intel_drivers_from_db(search)
        else:
            result = []
            result.extend(self.get_nvidia_drivers_from_db(search))
            result.extend(self.get_amd_drivers_from_db(search))
            result.extend(self.get_intel_drivers_from_db(search))
            return sorted(set(result))

    def get_gpu_drivers_by_cpe_keyword(self, gpu_name: str = "",
                                       search: str = "") -> List[str]:
        gpu_lower = gpu_name.lower() if gpu_name else ""
        if "nvidia" in gpu_lower or "geforce" in gpu_lower or "rtx" in gpu_lower:
            return self.get_nvidia_drivers_from_db(search)
        elif "amd" in gpu_lower or "radeon" in gpu_lower:
            return self.get_amd_drivers_from_db(search)
        elif "intel" in gpu_lower or "iris" in gpu_lower or "uhd" in gpu_lower:
            return self.get_intel_drivers_from_db(search)
        return self.get_gpu_drivers_by_vendor("all", search)

    # =================================================================
    # ПЕРИФЕРИЯ (МЫШИ / КЛАВИАТУРЫ — из отдельных БД)
    # =================================================================

    def get_mice(self, search: str = "") -> List[str]:
        try:
            from database.mice_db import MiceDatabase
            db = MiceDatabase()
            return db.get_all_mice(search)
        except Exception:
            return []

    def get_keyboards(self, search: str = "") -> List[str]:
        try:
            from database.keyboards_db import KeyboardsDatabase
            db = KeyboardsDatabase()
            return db.get_all_keyboards(search)
        except Exception:
            return []

    # =================================================================
    # ПОИСК CVE — через JOIN с нормализованными таблицами
    # =================================================================

    # Бюджет кеша выборок по CPE — в строках, а не в числе выборок.
    # Выборки очень разные: у openssh 118 записей, у microsoft/windows 17 611.
    # Одна строка вместе с описанием занимает около 1 КБ, поэтому 60 000 строк
    # это примерно 60 МБ. Ограничение по числу выборок при том же лимите
    # давало бы до 190 МБ, если бы подряд попались крупные продукты.
    _CPE_CACHE_ROWS = 60_000

    _CHUNK = 500  # параметров в одном IN (…) — с запасом до предела SQLite

    # Кеш общий для окон, которые ищут в фоновых потоках одновременно
    _cache_lock = threading.Lock()

    def _cache_get(self, key):
        with self._cache_lock:
            cache = getattr(self, "_cpe_cache", None)
            if cache is None:
                self._cpe_cache = cache = {}
            return cache.get(key)

    def _cache_put(self, key, rows: List[Dict]) -> None:
        # Вытесняем самые старые выборки, пока кеш не уложится в бюджет.
        # Сама выборка кладётся всегда, даже если она одна больше бюджета:
        # иначе повторный запрос по крупному продукту шёл бы в базу каждый раз.
        with self._cache_lock:
            cache = getattr(self, "_cpe_cache", None)
            if cache is None:
                self._cpe_cache = cache = {}
            cache[key] = rows
            cached_rows = sum(len(v) for v in cache.values())
            while cached_rows > self._CPE_CACHE_ROWS and len(cache) > 1:
                oldest = next(iter(cache))
                cached_rows -= len(cache.pop(oldest))

    def find_cves(self, vendor: str, product: str,
                  version: str = "") -> List[Dict]:
        """Уязвимости продукта по точному CPE — единый поиск для всех окон.

        Что изменилось по сравнению с прежними запросами:

        - product сравнивается точно, а не префиксом: «ios» больше не тянет
          ios_xe, «windows» — все выпуски Windows подряд. Варианты записи
          одного продукта в NVD перечислены в cpe_utils.product_variants()
          (windows_10_21h2 и windows_10 + 21h2, модель_firmware);
        - версия сравнивается по частям (cpe_utils.version_matches): «-» —
          только «без версии», «9» не совпадает со «109», диапазоны новой
          схемы сравниваются семантически;
        - платформенные CPE не считаются уязвимостью продукта (новая схема —
          флаг vulnerable, старая — эвристика _drop_platform_only);
        - результат отсортирован: CVSS 3.x по убыванию, затем свежие первыми.
          Лимита нет — отбор по уровню модели выполняется дальше
          (utils/level_filter.py), а прежний LIMIT без ORDER BY отдавал
          самые старые записи.

        Args:
            vendor: Вендор CPE (microsoft, cisco, linux…)
            product: Продукт CPE (windows_10, ios, linux_kernel…). Без него
                поиск не ведётся: выборка «по всему вендору» бессмысленна
            version: Версия компонента узла; пустая — версия неизвестна

        Returns:
            Список словарей cve_id, cvss_v2, cvss_v3, cvss_v4, cwe_id,
            description, published
        """
        v = (vendor or "").strip().lower()
        p = (product or "").strip().lower()
        ver = (version or "").strip().lower()
        if not v or not p or self._connection is None:
            return []

        key = ("find", v, p, ver)
        cached = self._cache_get(key)
        if cached is not None:
            return cached

        variants: Dict[str, List[Tuple[str, Optional[str]]]] = {}
        for prod, node_ver, build in product_variants(v, p, ver):
            variants.setdefault(prod, []).append((node_ver, build))

        schema = self._schema()
        extra = "".join(f", m.{k}" for k in RANGE_KEYS) if schema["ranges"] else ""
        placeholders = ",".join("?" * len(variants))
        # Проход 1 — только CPE: у ядра Linux и Windows на одну CVE приходятся
        # десятки записей версий, тянуть с каждой описание — сотни мегабайт
        sql = f"""
            SELECT m.cve_id, p.part, p.product, p.version{extra}
            FROM cpe_entries p
            JOIN cve_cpe_map m ON m.cpe_id = p.id
            WHERE p.vendor = ? AND p.product IN ({placeholders})
        """
        if schema["vulnerable"]:
            sql += " AND m.vulnerable = 1"

        parts_of: Dict[str, Set[str]] = {}
        # CVE, у которых искомый продукт записан только без версии («-», «*»)
        generic_only: Dict[str, bool] = {}
        # Решение по версии зависит только от CPE и диапазона, а их в выборке
        # в сотни раз меньше, чем строк: считаем один раз на сочетание
        decided: Dict[tuple, bool] = {}
        cursor = self._connection.cursor()
        cursor.row_factory = None   # кортежи: на сотнях тысяч строк в разы быстрее
        for row in cursor.execute(sql, [v] + list(variants)):
            cpe_key = row[2:]
            ok = decided.get(cpe_key)
            if ok is None:
                ranges = dict(zip(RANGE_KEYS, row[4:])) if schema["ranges"] else None
                ok = decided[cpe_key] = any(
                    version_matches(node_ver, row[3], ranges, build)
                    for node_ver, build in variants.get(row[2], ()))
            if ok:
                parts = parts_of.get(row[0])
                if parts is None:
                    parts_of[row[0]] = {row[1]}
                elif row[1] not in parts:
                    parts.add(row[1])
                generic = row[3] in ("-", "*", "") and not any(row[4:])
                generic_only[row[0]] = generic_only.get(row[0], True) and generic
        matched = set(parts_of)
        cursor = self._connection.cursor()

        # Проход 2 — сами записи CVE для подошедших идентификаторов
        found: Dict[str, Dict] = {}
        ids = sorted(matched)
        for start in range(0, len(ids), self._CHUNK):
            chunk = ids[start:start + self._CHUNK]
            cursor.execute(
                "SELECT cve_id, cvss_v2, cvss_v3, cvss_v4, cwe_id, description, "
                f"published FROM cve_entries WHERE cve_id IN ({','.join('?' * len(chunk))})",
                chunk)
            for row in cursor.fetchall():
                found[row["cve_id"]] = {
                    "cve_id": row["cve_id"],
                    "cvss_v2": row["cvss_v2"],
                    "cvss_v3": row["cvss_v3"],
                    "cvss_v4": row["cvss_v4"],
                    "cwe_id": row["cwe_id"] or "",
                    "description": row["description"] or "",
                    "published": row["published"] or "",
                }

        if not schema["vulnerable"]:
            self._drop_platform_only(found, parts_of, v, generic_only)

        results = sorted(found.values(), key=_severity_key, reverse=True)
        self._cache_put(key, results)
        return results

    def _drop_platform_only(self, found: Dict[str, Dict],
                            parts_of: Dict[str, Set[str]], vendor: str,
                            generic_only: Optional[Dict[str, bool]] = None) -> None:
        """Отсеивает CVE, где искомая ОС — лишь платформа (старая схема базы).

        В старой базе не сохранён флаг vulnerable, поэтому «Adobe Flash Player
        на Windows», «Apache mod_isapi на Windows», «Adobe Reader на Linux»
        числились уязвимостями самой ОС. Признак платформы: искомый продукт —
        операционная система (part = 'o'), а среди CPE той же CVE есть
        приложение (part = 'a') ДРУГОГО вендора — значит, уязвимо оно, а ОС
        указана как среда выполнения. Так же для linux/linux_kernel.

        Второй признак — ядро Linux с конкретной версией, когда искомая ОС
        (не Linux) записана только без версии («-»): «ядро Linux 2.6.24»
        рядом с «microsoft/windows -» — уязвимо ядро, а не Windows. Другие
        ОС этим признаком не отсеиваются: у CVE ядра Linux рядом почти
        всегда стоят дистрибутивы с конкретными выпусками (ubuntu 18.04),
        и это настоящие уязвимости, а не платформы.

        Приложения того же вендора (Internet Explorer у Windows) не трогаются:
        их отделяет фильтр по уровню модели.
        """
        if vendor in _DISTRO_VENDORS:
            # У дистрибутива «ОС + пакет другого вендора» — это уязвимость
            # пакета в составе дистрибутива (ubuntu 12.04 + OpenSSL), а не
            # платформа: такие записи NVD помечает vulnerable=true
            return
        candidates = [cve for cve, parts in parts_of.items()
                      if cve in found and parts == {"o"}]
        if not candidates:
            return
        cursor = self._connection.cursor()
        for start in range(0, len(candidates), self._CHUNK):
            chunk = candidates[start:start + self._CHUNK]
            placeholders = ",".join("?" * len(chunk))
            cursor.execute(f"""
                SELECT DISTINCT m.cve_id
                FROM cve_cpe_map m CROSS JOIN cpe_entries p ON p.id = m.cpe_id
                WHERE m.cve_id IN ({placeholders})
                  AND p.part = 'a' AND p.vendor != ?
            """, chunk + [vendor])
            for (cve_id,) in cursor.fetchall():
                if vendor == "linux" and "kernel" in (
                        found.get(cve_id, {}).get("description", "").lower()):
                    # «In the Linux kernel …» — уязвимо само ядро, а рядом
                    # NVD часто перечисляет продукты NetApp и т. п. на этом
                    # ядре; платформой ядро здесь не является
                    continue
                found.pop(cve_id, None)

        if vendor == "linux":
            return
        generic = [cve for cve in candidates
                   if cve in found and (generic_only or {}).get(cve)]
        for start in range(0, len(generic), self._CHUNK):
            chunk = generic[start:start + self._CHUNK]
            placeholders = ",".join("?" * len(chunk))
            cursor.execute(f"""
                SELECT DISTINCT m.cve_id
                FROM cve_cpe_map m CROSS JOIN cpe_entries p ON p.id = m.cpe_id
                WHERE m.cve_id IN ({placeholders})
                  AND p.vendor = 'linux' AND p.product = 'linux_kernel'
                  AND p.version NOT IN ('-', '*', '')
            """, chunk)
            for (cve_id,) in cursor.fetchall():
                found.pop(cve_id, None)

    def get_cves_for_component(self, vendor: str,
                                product: str = None,
                                version: str = None) -> List[Dict]:
        """Ищет CVE для vendor+product+version — то же, что find_cves().

        Раньше здесь product сравнивался префиксом (ios → ios_xe), версия —
        подстрокой (LIKE '%9%' ловил 109 и 19), «-» и «*» считались любой
        версией, а без product шёл поиск по всему вендору (все BIOS Dell
        для монитора Dell). Теперь без product результат пустой.
        """
        if not product:
            return []
        return self.find_cves(vendor, product, version or "")

    def get_cves_exact(self, vendor: str, product: str,
                       version: str = None) -> List[Dict]:
        """Ищет CVE по точному совпадению CPE — то же, что find_cves().

        Раньше выборка обрезалась LIMIT 500 без ORDER BY, и в паспорт шли
        самые старые записи (1999–2016 у Windows). Теперь результат полный
        и отсортирован: CVSS 3.x по убыванию, затем свежие первыми.
        """
        return self.find_cves(vendor, product, version or "")

    def smart_search_cves(self, component_name: str) -> List[Dict]:
        """Умный поиск CVE: разбивает название компонента на слова,
        ищет совпадения vendor+product в CPE-таблице напрямую.

        Устарел и не используется: ищет подстрокой по всему вендору.
        Окна ищут через database.vuln_lookup.lookup_component_vulns().
        """
        from utils.cpe_utils import extract_cpe_components
        cpe = extract_cpe_components(component_name)
        return self.find_cves(cpe.get("vendor", ""), cpe.get("product", ""),
                              cpe.get("version", ""))

    def get_cves_by_cpe_mask(self, keyword: str) -> List[Dict]:
        """Ищет CVE по точному совпадению vendor или product.

        Устарел: раньше схема ЭМВОС искала так протоколы — подстрокой
        LIKE '%arp%' (ловила «sharp», «warp») и LIMIT 100 без сортировки.
        Протоколы теперь ищутся через database.vuln_lookup по ОС узла.
        Оставлен для совместимости: сравнение точное, самые опасные первыми.
        """
        warnings.warn("get_cves_by_cpe_mask устарел: используйте "
                      "database.vuln_lookup.lookup_component_vulns",
                      DeprecationWarning, stacklevel=2)
        kw = (keyword or "").strip().lower()
        if not kw:
            return []
        cursor = self._connection.cursor()
        cursor.execute("""
            SELECT DISTINCT c.cve_id, c.cvss_v2, c.cvss_v3, c.cvss_v4, c.cwe_id,
                            c.description, c.published
            FROM cve_entries c
            JOIN cve_cpe_map m ON c.cve_id = m.cve_id
            JOIN cpe_entries p ON m.cpe_id = p.id
            WHERE p.vendor = ? OR p.product = ?
            ORDER BY c.cvss_v3 IS NULL, c.cvss_v3 DESC, c.published DESC
            LIMIT 100
        """, [kw, kw])

        return [
            {
                "cve_id": r["cve_id"],
                "cvss_v2": r["cvss_v2"],
                "cvss_v3": r["cvss_v3"],
                "cvss_v4": r["cvss_v4"],
                "cwe_id": r["cwe_id"] or "",
                "description": r["description"] or "",
                "published": r["published"] or "",
            }
            for r in cursor.fetchall()
        ]

    # =================================================================
    # ИЕРАРХИЧЕСКИЙ CPE-БРАУЗЕР: vendor → product → version
    # =================================================================

    def get_vendors(self, part: str = None, vendors_filter: list = None,
                    search: str = "") -> List[str]:
        """Возвращает список вендоров.

        Args:
            part: фильтр по типу CPE ('h', 'o', 'a')
            vendors_filter: ограничить только этими вендорами
            search: поиск по подстроке
        """
        conditions = []
        params = []

        if part:
            conditions.append("part = ?")
            params.append(part)

        if vendors_filter:
            placeholders = ",".join("?" * len(vendors_filter))
            conditions.append(f"vendor IN ({placeholders})")
            params.extend(vendors_filter)

        where = " AND ".join(conditions) if conditions else "1=1"

        query = f"""
            SELECT DISTINCT vendor
            FROM cpe_entries
            WHERE {where}
            ORDER BY vendor
        """

        cursor = self._connection.cursor()
        cursor.execute(query, params)
        result = [r[0] for r in cursor.fetchall()]

        if search:
            search_lower = search.lower()
            result = [v for v in result if search_lower in v.lower()]

        return result

    def get_product_families(self, vendor: str, part: str = None,
                             family_prefixes: List[tuple] = None) -> List[tuple]:
        """Возвращает семейства продуктов для вендора.

        Args:
            vendor: вендор
            part: фильтр типа CPE
            family_prefixes: список (display_name, prefix) — если задан,
                             проверяет наличие продуктов с каждым префиксом в БД

        Returns:
            Список кортежей (display_name, prefix, count) для семейств с продуктами.
        """
        if not family_prefixes:
            return []

        cursor = self._connection.cursor()
        result = []

        for display_name, prefix in family_prefixes:
            conditions = ["vendor = ?", "product LIKE ?"]
            params = [vendor, f"{prefix}%"]
            if part:
                conditions.append("part = ?")
                params.append(part)

            query = f"SELECT COUNT(DISTINCT product) FROM cpe_entries WHERE {' AND '.join(conditions)}"
            cursor.execute(query, params)
            count = cursor.fetchone()[0]
            if count > 0:
                result.append((display_name, prefix, count))

        return result

    def get_products_by_prefix(self, vendor: str, prefix: str,
                                part: str = None, search: str = "",
                                product_like: list = None,
                                product_not_like: list = None) -> List[str]:
        """Возвращает продукты вендора, начинающиеся с prefix."""
        conditions = ["vendor = ?", "product LIKE ?"]
        params = [vendor, f"{prefix}%"]

        if part:
            conditions.append("part = ?")
            params.append(part)

        if product_like:
            like_clauses = " OR ".join(["product LIKE ?" for _ in product_like])
            conditions.append(f"({like_clauses})")
            params.extend([f"%{p}%" for p in product_like])

        if product_not_like:
            for ex in product_not_like:
                conditions.append("product NOT LIKE ?")
                params.append(f"%{ex}%")

        query = f"""
            SELECT DISTINCT product FROM cpe_entries
            WHERE {' AND '.join(conditions)}
            ORDER BY product
        """
        cursor = self._connection.cursor()
        cursor.execute(query, params)
        result = [r[0] for r in cursor.fetchall()]

        if search:
            sl = search.lower()
            result = [p for p in result if sl in p.lower()]
        return result

    def get_products(self, vendor: str, part: str = None,
                     search: str = "",
                     product_like: list = None,
                     product_not_like: list = None) -> List[str]:
        """Возвращает список продуктов для выбранного вендора."""
        conditions = ["vendor = ?"]
        params = [vendor]

        if part:
            conditions.append("part = ?")
            params.append(part)

        if product_like:
            like_clauses = " OR ".join(["product LIKE ?" for _ in product_like])
            conditions.append(f"({like_clauses})")
            params.extend([f"%{p}%" for p in product_like])

        if product_not_like:
            for ex in product_not_like:
                conditions.append("product NOT LIKE ?")
                params.append(f"%{ex}%")

        where = " AND ".join(conditions)

        query = f"""
            SELECT DISTINCT product
            FROM cpe_entries
            WHERE {where}
            ORDER BY product
        """

        cursor = self._connection.cursor()
        cursor.execute(query, params)
        result = [r[0] for r in cursor.fetchall()]

        if search:
            search_lower = search.lower()
            result = [p for p in result if search_lower in p.lower()]

        return result

    def get_versions(self, vendor: str, product: str,
                     search: str = "") -> List[str]:
        """Возвращает список версий для выбранного вендора и продукта."""
        query = """
            SELECT DISTINCT version
            FROM cpe_entries
            WHERE vendor = ? AND product = ?
            ORDER BY version
        """

        cursor = self._connection.cursor()
        cursor.execute(query, [vendor, product])
        result = [r[0] for r in cursor.fetchall()
                  if r[0] and r[0] not in ('*', '-')]

        if search:
            search_lower = search.lower()
            result = [v for v in result if search_lower in v.lower()]

        return result
