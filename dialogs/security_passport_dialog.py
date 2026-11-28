"""
Модуль диалога паспорта безопасности

Содержит класс SecurityPassportDialog для отображения уязвимостей узла
на основе базы данных CVE.

Уязвимости ищутся единым поиском database.vuln_lookup.lookup_component_vulns
(тем же, что у графов и «Маршрутов УБИ»), показатель P — через
is_internet_facing. Для каждой уязвимости показан её собственный V по
Методике ФСТЭК, у компонента — наибольший V, уровень и срок устранения.
"""

import glob
import os
import queue
import re
import tkinter as tk
from tkinter import ttk, messagebox
import customtkinter as ctk
import threading
from datetime import datetime
from typing import List, Dict, Any, Optional
from xml.sax.saxutils import escape as xml_escape

from utils.theme import center_window, sp

from models.node import Node
from database.cve_db import CVEDatabase
from database.capec_db import CAPECDatabase
from database.vuln_lookup import (PASSPORT_CACHE_LIMIT, PASSPORT_CACHE_VERSION,
                                  VulnLookupResult, compact_cve,
                                  is_internet_facing, lookup_component_vulns,
                                  vulnerable_share)
from utils.cache import DataCache
from utils.cpe_utils import cpe_display_name


# Компоненты, для которых ведётся поиск уязвимостей. Порты (interface)
# — точки входа, у них своих CVE нет
SEARCHED_TYPES = ("protocol", "hardware", "software", "peripheral", "subsystem")

# Колонки таблицы паспорта и PDF
COLUMNS = ("Идентификатор", "Наименование объекта", "Спецификация",
           "Реестр", "CWE", "CVE", "БДУ ФСТЭК", "CVSS V3.1", "V",
           "Уровень (срок)", "CAPEC", "Этап ККА")

_CWE_NUM_RE = re.compile(r"\d{1,5}")

# Эмодзи и прочие пиктограммы: в шрифтах PDF их нет — выходили квадраты
_PICTOGRAMS_RE = re.compile(
    "[\U0001F000-\U0001FAFF\u2600-\u27BF\u2B00-\u2BFF\uFE0F\u200D\u2190-\u21FF]")


def format_cvss(cve: Dict, record: Optional[Dict] = None) -> str:
    """Оценка для колонки «CVSS V3.1»: прочерк, если её нет (не «None»).

    Если CVSS 3.x в NVD нет, показывается оценка, по которой считался V,
    с пометкой источника: «7,8 (БДУ)» или «9,3 (v2)».
    """
    def _num(value):
        try:
            value = float(value)
        except (TypeError, ValueError):
            return None
        return value if value > 0 else None

    v3 = _num(cve.get("cvss_v3"))
    if v3 is not None:
        return f"{v3:.1f}"
    if record and _num(record.get("cvss_v3_score")) is not None:
        return f"{_num(record.get('cvss_v3_score')):.1f} (БДУ)"
    v4 = _num(cve.get("cvss_v4"))
    if v4 is not None:
        return f"{v4:.1f} (v4)"
    v2 = _num(cve.get("cvss_v2"))
    if v2 is not None:
        return f"{v2:.1f} (v2)"
    return "--"


def level_with_deadline(level: str, deadline: str) -> str:
    """«Средний (до 4 недель)»."""
    if not level:
        return "--"
    return f"{level} ({deadline})" if deadline else level


def pdf_text(value: Any) -> str:
    """Текст ячейки для reportlab Paragraph: без пиктограмм, с экранированием.

    Paragraph разбирает разметку: «R&D <тест>» без экранирования ломало
    экспорт, а эмодзи «🔍» в шрифте нет и выводились квадратом.
    """
    text = "" if value is None else str(value)
    text = _PICTOGRAMS_RE.sub("", text).strip()
    return xml_escape(text)


def find_pdf_fonts() -> Optional[tuple]:
    """Ищет TTF-шрифт с кириллицей для PDF: (обычный, полужирный) или None.

    Раньше путь к DejaVuSans был относительным, а к Arial — только для
    Windows, и на Linux/macOS кириллица выводилась квадратами.
    """
    windir = os.environ.get("WINDIR", r"C:\Windows")
    pairs = [
        (os.path.join(windir, "Fonts", "segoeui.ttf"),
         os.path.join(windir, "Fonts", "segoeuib.ttf")),
        (os.path.join(windir, "Fonts", "arial.ttf"),
         os.path.join(windir, "Fonts", "arialbd.ttf")),
        ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
         "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
        ("/usr/share/fonts/dejavu/DejaVuSans.ttf",
         "/usr/share/fonts/dejavu/DejaVuSans-Bold.ttf"),
        ("/usr/share/fonts/TTF/DejaVuSans.ttf",
         "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf"),
        ("/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
         "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf"),
        ("/Library/Fonts/Arial.ttf", "/Library/Fonts/Arial Bold.ttf"),
        ("/System/Library/Fonts/Supplemental/Arial.ttf",
         "/System/Library/Fonts/Supplemental/Arial Bold.ttf"),
    ]
    try:  # DejaVu, который поставляется с matplotlib, если он установлен
        import matplotlib
        base = os.path.join(matplotlib.get_data_path(), "fonts", "ttf")
        pairs.append((os.path.join(base, "DejaVuSans.ttf"),
                      os.path.join(base, "DejaVuSans-Bold.ttf")))
    except Exception:      # noqa: BLE001 — matplotlib не обязателен
        pass
    for regular, bold in pairs:
        if os.path.isfile(regular):
            return regular, (bold if os.path.isfile(bold) else regular)
    # Последняя попытка — любой DejaVuSans в системных каталогах шрифтов
    for pattern in ("/usr/share/fonts/**/DejaVuSans.ttf",
                    os.path.expanduser("~/.fonts/**/DejaVuSans.ttf")):
        found = glob.glob(pattern, recursive=True)
        if found:
            bold = found[0].replace("DejaVuSans.ttf", "DejaVuSans-Bold.ttf")
            return found[0], (bold if os.path.isfile(bold) else found[0])
    return None


# Ширина колонок PDF в мм (сумма — 277 мм, полезная ширина альбомного A4)
PDF_BASE_WIDTHS_MM = (24, 30, 34, 20, 17, 28, 25, 15, 11, 23, 22, 28)
PDF_TOTAL_MM = 277.0
_MM = 72.0 / 25.4


def pdf_column_widths(rows, font: str, bold: str, size: float, string_width,
                      base_mm=PDF_BASE_WIDTHS_MM, total_mm=PDF_TOTAL_MM) -> List[float]:
    """Ширины колонок (в пунктах), при которых слова не рвутся посередине.

    Колонка не уже самого длинного слова своего заголовка и ячеек
    («Идентификатор», «Уязвимостей:», «конфиденциальности»); недостающее
    место забирается у колонок, где есть запас. Раньше «Идентификатор»
    в заголовке переносился по буквам.
    """
    pad = 7.0
    cap = 45 * _MM
    widths = [w * _MM for w in base_mm]
    need = []
    for i, header in enumerate(COLUMNS):
        longest = max(string_width(word, bold, size) for word in header.split())
        for tags, values in rows:
            text = _PICTOGRAMS_RE.sub("", str(values[i] if i < len(values) else ""))
            face = bold if ("section_header" in tags or "component_header" in tags) else font
            for word in text.split():
                longest = max(longest, string_width(word, face, size))
        need.append(min(cap, longest + pad))
    widths = [max(w, n) for w, n in zip(widths, need)]
    total = total_mm * _MM
    excess = sum(widths) - total
    if excess > 0:
        slack = [max(0.0, w - n) for w, n in zip(widths, need)]
        room = sum(slack)
        if room > 0:
            take = min(excess, room)
            widths = [w - take * s / room for w, s in zip(widths, slack)]
            excess -= take
        if excess > 0:  # совсем не помещается — сжимаем всё пропорционально
            scale = total / sum(widths)
            widths = [w * scale for w in widths]
    elif excess < 0:
        # Свободное место — колонкам с длинным текстом
        for i in (2, 1, 11):
            widths[i] += -excess / 3
    return widths


class SecurityPassportDialog:
    """Диалог паспорта безопасности узла."""

    def __init__(self, parent, node: Node, board=None):
        self.parent = parent
        self.node = node
        self.board = board
        self.loading_active = False
        self.cache = DataCache()
        self.internet_facing = False
        self.vulnerable_percent = None
        self.summary: Dict[str, Any] = {}
        self._queue: "queue.Queue" = queue.Queue()

        try:
            self.db = CVEDatabase()
        except FileNotFoundError as e:
            messagebox.showerror("Ошибка", str(e))
            raise

        try:
            self.capec_db = CAPECDatabase()
        except Exception:
            self.capec_db = None

        # Банк данных угроз ФСТЭК: русское описание уязвимости, наличие
        # эксплойта и идентификатор БДУ рядом с CVE
        try:
            from database.bdu_db import BDUDatabase
            self.bdu_db = BDUDatabase()
        except Exception:
            self.bdu_db = None

        # Каталог компонентов: проверка вхождения в реестры Минцифры и ГИСП
        try:
            from database.catalog_db import ComponentCatalog
            self.catalog = ComponentCatalog()
        except Exception:
            self.catalog = None

        self.dialog = ctk.CTkToplevel(parent)
        self.dialog.title(f"Паспорт безопасности: {node.name}")
        self.dialog.geometry("1600x1020")
        self.dialog.resizable(True, True)
        self.dialog.transient(parent)
        # grab_set убран — можно открывать несколько окон одновременно

        self.show_loading_screen()
        self._safe_after(100, self.load_security_data_async)

    def _safe_after(self, delay: int, func) -> None:
        """after() в обёртке: окно могли закрыть (Python 3.13 safe)."""
        try:
            if self.dialog.winfo_exists():
                self.dialog.after(delay, func)
        except Exception:
            pass

    def center_window(self):
        self.dialog.update_idletasks()
        # Get the geometry size that was set
        geo = self.dialog.geometry()
        # Parse "WxH+X+Y" or "WxH"
        size_part = geo.split('+')[0]
        if 'x' in size_part:
            width = int(size_part.split('x')[0])
            height = int(size_part.split('x')[1])
        else:
            width = self.dialog.winfo_reqwidth()
            height = self.dialog.winfo_reqheight()
        center_window(self.dialog, width, height)

    def show_loading_screen(self):
        """Показывает экран загрузки."""
        temp_frame = ctk.CTkFrame(self.dialog)
        frame_color = temp_frame.cget("fg_color")
        temp_frame.destroy()
        self.dialog.configure(fg_color=frame_color)

        self.loading_frame = ctk.CTkFrame(self.dialog, fg_color=frame_color)
        self.loading_frame.pack(fill=tk.BOTH, expand=True)

        content_frame = ctk.CTkFrame(self.loading_frame, fg_color="transparent")
        content_frame.pack(expand=True)

        ctk.CTkLabel(
            content_frame,
            text="Загрузка паспорта безопасности...",
            font=("Segoe UI", 22, "bold")
        ).pack(pady=(0, 30))

        self.animation_label = ctk.CTkLabel(
            content_frame, text="🔍",
            font=("Segoe UI", 72, "bold"), text_color="#1E88E5"
        )
        self.animation_label.pack(pady=20)

        self.status_label = ctk.CTkLabel(
            content_frame, text="Анализ компонентов узла...",
            font=("Segoe UI", 14), text_color="gray"
        )
        self.status_label.pack(pady=(0, 20))

        self.progress = ctk.CTkProgressBar(content_frame, width=500)
        self.progress.pack(pady=15)
        self.progress.set(0)

        self.loading_active = True
        self.animate_loading(0)

    def animate_loading(self, idx):
        """Анимация загрузки."""
        if self.loading_active:
            chars = ["🔍", "🔎", "🔍", "🔎"]
            colors = ["#1E88E5", "#FF9800", "#4CAF50", "#F44336"]

            try:
                if hasattr(self, 'animation_label') and self.animation_label.winfo_exists():
                    self.animation_label.configure(
                        text=chars[idx % len(chars)],
                        text_color=colors[idx % len(colors)]
                    )
                    self.dialog.after(150, lambda: self.animate_loading(idx + 1))
            except (tk.TclError, AttributeError):
                pass

    def get_node_components(self) -> Dict[str, Any]:
        """Собирает все компоненты узла."""
        components = {
            "hardware": [],
            "software": [],
            "drivers": [],
            "peripherals": [],
            "ports": [],
            "os": "",
            "has_ip": False,
            "has_mac": False,
            "has_wifi": False,
            "has_usb": False,
            "has_pon": False
        }

        # Префиксы для классификации
        peripheral_prefixes = ("Мышь:", "Клавиатура:", "Принтер:", "Монитор:")

        # Аппаратные компоненты
        for item in self.node.properties.get("hardware", []):
            if item and item.strip():
                components["hardware"].append(item)

        # Программные компоненты — классификация по префиксам
        for item in self.node.properties.get("software", []):
            if item and item.strip():
                item_lower = item.lower()
                if item.startswith(peripheral_prefixes):
                    components["peripherals"].append(item)
                elif "драйвер" in item_lower or "driver" in item_lower:
                    components["drivers"].append(item)
                else:
                    components["software"].append(item)

        # ОС узла — с любым префиксом окна узла («ОС:», «ОС сервера:»,
        # «Cisco IOS:» …) и без служебной CPE-приписки «||vendor|product|version»:
        # она попадала в колонку «Спецификация» («TCP для …||…»)
        try:
            from database.vuln_lookup import node_software_info
            components["os"] = node_software_info(self.node).os_display or ""
        except Exception:      # noqa: BLE001 — без ОС подписи короче
            components["os"] = ""

        # Порты
        for port in self.node.ports:
            port_type = port.get("port_type", "")
            port_info = {
                "name": port.get("name", ""),
                "type": port_type,
                "mac": port.get("mac_address", ""),
                "ip": port.get("ip_address", ""),
                "mask": port.get("subnet_mask", "")
            }

            if port_type == "wifi":
                components["has_wifi"] = True
            elif port_type == "usb":
                components["has_usb"] = True
            elif port_type == "pon":
                components["has_pon"] = True

            if port_info["ip"]:
                components["has_ip"] = True
            if port_info["mac"]:
                components["has_mac"] = True

            if port_info["mac"] or port_info["ip"]:
                components["ports"].append(port_info)

        return components

    # ------------------------------------------------------------------
    # Кеш результатов поиска в свойствах узла
    # ------------------------------------------------------------------

    # Версия формата кеша — общая с database/vuln_lookup.py.
    # 3 — только отобранные CVE (не больше 10 на строку) и нужные поля;
    # кеши прежних версий хранили сырые выборки по CPE (до 1000 записей
    # с описаниями на строку) и собраны старым поиском — они пересобираются.
    CACHE_VERSION = PASSPORT_CACHE_VERSION

    def _cve_schema_marker(self) -> str:
        """Схема базы CVE: после переимпорта кеш нужно собрать заново."""
        try:
            return "v2" if self.db.has_vulnerable_flag else "old"
        except Exception:
            return ""

    def _cache_root(self) -> Dict[str, Any]:
        """Возвращает корень кеша, пересоздавая его при смене формата или базы."""
        cache_root = self.node.properties.get("security_passport_cache")
        marker = self._cve_schema_marker()
        if (not isinstance(cache_root, dict)
                or cache_root.get("version") != self.CACHE_VERSION
                or cache_root.get("cve_schema") != marker
                or not isinstance(cache_root.get("components"), dict)):
            cache_root = {"version": self.CACHE_VERSION, "cve_schema": marker,
                          "components": {}, "meta": {}}
            self.node.properties["security_passport_cache"] = cache_root
        if not isinstance(cache_root.get("meta"), dict):
            cache_root["meta"] = {}
        return cache_root

    def _bdu_records_for(self, cves: List[Dict]) -> Dict[str, Dict]:
        """Записи БДУ для CVE из кеша (по CVE и, у отечественных, по номеру БДУ)."""
        if self.bdu_db is None or not getattr(self.bdu_db, "available", False):
            return {}
        records = self.bdu_db.get_many_by_cve(
            [c.get("cve_id", "") for c in cves if c.get("cve_id", "--") != "--"])
        bdu_only = [c.get("bdu_id", "") for c in cves
                    if c.get("bdu_id") and c.get("cve_id", "--") in ("--", "")]
        if bdu_only and hasattr(self.bdu_db, "get_many_by_bdu_id"):
            records.update(self.bdu_db.get_many_by_bdu_id(bdu_only))
        return records

    def lookup_component(self, comp, level_code: str) -> VulnLookupResult:
        """Уязвимости компонента — из кеша узла или единым поиском.

        В кеше хранятся только отобранные CVE (не больше
        PASSPORT_CACHE_LIMIT на строку) и поля из PASSPORT_CACHE_FIELDS.
        """
        cache_root = self._cache_root()
        comp_cache = cache_root["components"]
        meta = cache_root["meta"]
        key = comp.name
        if not hasattr(self, "_cache_used_keys"):
            self._cache_used_keys = set()
        self._cache_used_keys.add(key)

        cached = comp_cache.get(key)
        if isinstance(cached, list) and isinstance(meta.get(key), dict):
            info = meta[key]
            cves = [dict(c) for c in cached]
            return VulnLookupResult(
                cves=cves, bdu_records=self._bdu_records_for(cves),
                cpe=info.get("cpe"), source=info.get("source", ""),
                note=info.get("note", ""), raw_count=info.get("raw_count", 0))

        try:
            # Сама ОС узла ищется как ОС — так же, как в схемах и графах
            ctype = ("os" if getattr(comp, "category", "") == "os"
                     else comp.component_type)
            result = lookup_component_vulns(
                comp.name, ctype, level_code, self.node,
                cve_db=self.db, bdu_db=self.bdu_db, limit=PASSPORT_CACHE_LIMIT)
        except Exception as e:      # noqa: BLE001 — одна строка не валит паспорт
            print(f"Ошибка поиска CVE для {comp.name}: {e}")
            return VulnLookupResult(note=f"ошибка поиска: {e}")

        comp_cache[key] = [compact_cve(c) for c in result.cves[:PASSPORT_CACHE_LIMIT]]
        meta[key] = {"cpe": result.cpe, "source": result.source,
                     "note": result.note, "raw_count": result.raw_count}
        return result

    def _prune_cache(self) -> None:
        """Удаляет из кеша записи, компоненты которых исчезли из конфигурации."""
        cache_root = self.node.properties.get("security_passport_cache")
        if not isinstance(cache_root, dict):
            return
        used = getattr(self, "_cache_used_keys", set())
        for section in ("components", "meta"):
            part = cache_root.get(section)
            if isinstance(part, dict):
                for k in [k for k in part.keys() if k not in used]:
                    part.pop(k, None)

    # ------------------------------------------------------------------
    # Построение паспорта
    # ------------------------------------------------------------------

    def _names(self, comp, os_label: str, port_info_map: Dict[str, str]):
        """Колонки «Наименование объекта» и «Спецификация» для компонента."""
        obj_name = cpe_display_name(comp.name)
        if comp.component_type == "interface":
            # Порт: спецификация = MAC/IP
            port_name = comp.name.split("(")[0].replace("Порт ", "").strip()
            spec = port_info_map.get(port_name, comp.description)
        elif comp.component_type == "protocol":
            spec = f"{comp.name} для {os_label}" if os_label else comp.name
        elif comp.component_type == "subsystem":
            spec = f"{comp.description} для {os_label}" if os_label else comp.description
        elif comp.component_type in ("hardware", "software", "peripheral"):
            # «Процессор: Intel i7||vendor|product|ver» → «Процессор» и «Intel i7»
            shown = cpe_display_name(comp.name)
            if ":" in shown:
                prefix, model = shown.split(":", 1)
                obj_name, spec = prefix.strip(), model.strip()
            else:
                spec = shown
        else:
            spec = comp.description or comp.name
        return obj_name, spec

    def _registry(self, comp, spec: str, bdu_records: Dict[str, Dict]) -> str:
        """Колонка «Реестр»: номер реестра Минцифры, ГИСП, «зарубежный»
        или «нет данных», если проверить не по чему."""
        if comp.component_type not in ("hardware", "software", "peripheral"):
            return "--"  # протоколы и подсистемы ОС в реестрах не значатся
        if ":" not in cpe_display_name(comp.name):
            return "--"  # «Блок питания», «RTC» — общие узлы, не изделие из свойств
        # Самый надёжный источник — номер реестра, который БДУ указывает
        # прямо в наименовании продукта: «РЕД ОС (запись в едином реестре
        # российских программ №3751)». Номер берётся только из того фрагмента
        # перечисления, где упомянут сам компонент.
        if self.bdu_db is not None:
            for rec in bdu_records.values():
                num = self.bdu_db.registry_number_for(rec.get("product", ""), spec)
                if num:
                    return f"Минцифры №{num}"
        if self.catalog is None or not getattr(self.catalog, "available", False):
            return "нет данных"
        try:
            return self.catalog.registry_label(title=spec)
        except Exception:
            return "нет данных"

    def _capecs_for(self, raw_cwe: str) -> List[Dict]:
        """CAPEC по всем CWE строки («CWE-79, CWE-89»)."""
        if not self.capec_db or not raw_cwe or raw_cwe == "--":
            return []
        numbers = {int(n) for n in _CWE_NUM_RE.findall(str(raw_cwe))}
        if not numbers:
            return []
        try:
            return self.capec_db.get_capecs_by_cwe_ids(numbers)[:10]
        except Exception:
            return []

    def build_dynamic_passport(self, components: Dict) -> List[Dict]:
        """Строит паспорт безопасности по модели ЭМВОС.

        Использует NodeDecomposition для генерации всех разделов
        с правильными индексами и порядком по эталону. Уязвимости — единым
        поиском (database/vuln_lookup.py), критичность V — по каждой CVE
        отдельно, у компонента — наибольшая (models/fstec_criticality.py).
        """
        from models.fstec_criticality import (assess_component,
                                              get_criticality_level,
                                              get_remediation_deadline)
        from models.osi_decomposition import (
            NodeDecomposition, OSILevel, level_code_for)

        decomp = NodeDecomposition(self.node)
        os_label = cpe_display_name(components.get("os", "") or "", strip_prefix=True)

        # Порядок разделов по эталону паспорта
        SECTIONS = [
            (OSILevel.PHYSICAL,     "Физический уровень ЭМВОС"),
            (OSILevel.DATA_LINK,    "Канальный уровень ЭМВОС"),
            (OSILevel.NETWORK,      "Сетевой уровень ЭМВОС"),
            (OSILevel.TRANSPORT,    "Транспортный уровень ЭМВОС"),
            (OSILevel.KERNEL,       "Подсистемы ядра ОС"),
            (OSILevel.SESSION,      "Сеансовый уровень ЭМВОС"),
            (OSILevel.PRESENTATION, "Уровень представления ЭМВОС"),
            (OSILevel.APPLICATION,  "Прикладной уровень ЭМВОС"),
            (OSILevel.HARDWARE,     "Аппаратный уровень"),
            (OSILevel.USER,         "Пользовательский уровень"),
        ]

        # MAC/IP для обогащения портов физического уровня
        port_info_map = {}
        for port in self.node.ports:
            name = port.get("name", "")
            parts = []
            if port.get("mac_address"):
                parts.append(f"MAC: {port['mac_address']}")
            if port.get("ip_address"):
                mask = port.get("subnet_mask", "")
                parts.append(f"IP: {port['ip_address']}/{mask}")
            if parts:
                port_info_map[name] = "; ".join(parts)

        # P — через матрицу связности, если схема известна
        try:
            self.internet_facing = is_internet_facing(self.node, self.board)
        except Exception:      # noqa: BLE001 — без схемы работает запасное правило
            self.internet_facing = is_internet_facing(self.node)

        # --- Проход 1: поиск уязвимостей всех компонентов ---
        entries = []
        for level, title in SECTIONS:
            for comp in decomp.get_components_by_level(level):
                obj_name, spec = self._names(comp, os_label, port_info_map)
                if comp.component_type in SEARCHED_TYPES:
                    result = self.lookup_component(comp, level_code_for(comp))
                else:
                    result = VulnLookupResult()
                entries.append((title, comp, obj_name, spec, result))

        # --- Показатель L: доля уязвимых среди проверенных компонентов узла ---
        self.vulnerable_percent = vulnerable_share(e[4] for e in entries)

        # --- Проход 2: оценка и строки паспорта ---
        passport_data: List[Dict] = []
        sections: Dict[str, List[Dict]] = {}
        best = None
        for title, comp, obj_name, spec, result in entries:
            cves = result.cves[:PASSPORT_CACHE_LIMIT]
            records = result.bdu_records or {}
            assessment = None
            if cves:
                assessment = assess_component(
                    self.node.type, cves, self.internet_facing,
                    vulnerable_percent=self.vulnerable_percent,
                    bdu_records=records)
                if best is None or assessment.V > best[0].V:
                    best = (assessment, obj_name, spec)
            per_cve = {(p["cve_id"] if p["cve_id"] not in ("", "--") else p["bdu_id"]): p
                       for p in (assessment.per_cve if assessment else [])}

            items = sections.setdefault(title, [])
            items.append({
                "is_header": True,
                "identifier": comp.identifier,
                "component_type": obj_name,
                "component_name": spec,
                "spec": "",
                "registry": self._registry(comp, spec, records),
                "cves_count": len(cves),
                "V": assessment.V_display if assessment else "--",
                "level": (level_with_deadline(assessment.level, assessment.deadline)
                          if assessment else "--"),
                "note": result.note,
                "assessment": assessment,
            })

            if not cves:
                items.append({
                    "is_header": False, "cwe": "--", "cve": "--", "bdu": "--",
                    "cvss_v3": "--", "V": "--", "level": "--",
                    "capec": "--", "stage": "--", "is_capec_continuation": False,
                })
                continue

            # Внутри компонента — по убыванию собственного V уязвимости
            def _own_v(row):
                key = row.get("cve_id") or "--"
                key = key if key != "--" else row.get("bdu_id", "")
                return per_cve.get(key, {}).get("V", 0.0)

            for cve_data in sorted(cves, key=_own_v, reverse=True):
                cve_id = cve_data.get("cve_id") or "--"
                record = records.get(cve_id) or records.get(cve_data.get("bdu_id", ""))
                bdu_id = cve_data.get("bdu_id") or (record or {}).get("bdu_id") or "--"
                own = per_cve.get(cve_id if cve_id != "--" else bdu_id)
                own_v = (f"{own['V']:.2f}".replace(".", ",") if own else "--")
                own_level = (level_with_deadline(
                    get_criticality_level(own["V"]),
                    get_remediation_deadline(own["V"])) if own else "--")
                raw_cwe = cve_data.get("cwe_id") or "--"
                capecs = self._capecs_for(raw_cwe)
                first = capecs[0] if capecs else None
                items.append({
                    "is_header": False,
                    "cwe": raw_cwe,
                    "cve": cve_id,
                    "bdu": bdu_id,
                    "cvss_v3": format_cvss(cve_data, record),
                    "V": own_v,
                    "level": own_level,
                    "capec": f"CAPEC-{first['capec_id']}" if first else "--",
                    "stage": (self.capec_db.get_bdu_stage(first["capec_id"])
                              if first else "--"),
                    "is_capec_continuation": False,
                })
                # Остальные CAPEC — отдельные строки без повтора CWE/CVE/CVSS
                for cap in capecs[1:]:
                    items.append({
                        "is_header": False, "cwe": "", "cve": "", "bdu": "",
                        "cvss_v3": "", "V": "", "level": "",
                        "capec": f"CAPEC-{cap['capec_id']}",
                        "stage": self.capec_db.get_bdu_stage(cap["capec_id"]),
                        "is_capec_continuation": True,
                    })

        for _, title in SECTIONS:
            if sections.get(title):
                passport_data.append({"title": title, "items": sections[title]})

        # Итог по узлу — самая критичная уязвимость
        self.summary = {}
        if best is not None:
            assessment, obj_name, spec = best
            self.summary = {
                "V": assessment.V_display,
                "level": assessment.level,
                "deadline": assessment.deadline,
                "cve_id": assessment.cve_id,
                "component": f"{obj_name}: {spec}" if spec and spec != obj_name else obj_name,
                "cvss_fallback": assessment.cvss_fallback,
            }
        return passport_data

    @staticmethod
    def count_vulnerabilities(passport_data: List[Dict]) -> int:
        """Число уникальных уязвимостей паспорта.

        Раньше считались строки: одна CVE в двух строках (TCP и UDP)
        давала 2. Уязвимость без CVE (отечественное изделие) считается
        по номеру БДУ.
        """
        found = set()
        for section in passport_data:
            for item in section["items"]:
                if item.get("is_header") or item.get("is_capec_continuation"):
                    continue
                key = item.get("cve", "--")
                if key in ("--", ""):
                    key = item.get("bdu", "--")
                if key not in ("--", ""):
                    found.add(key)
        return len(found)

    def load_security_data_async(self):
        """Асинхронная загрузка данных об уязвимостях.

        Фоновый поток не трогает виджеты: всё, что нужно показать, он кладёт
        в очередь, а окно забирает её через after() (Python 3.13 safe).
        """
        q = self._queue

        def load_thread():
            try:
                q.put(("status", "Сбор компонентов узла...", 0.1))
                components = self.get_node_components()
                q.put(("status", "Поиск уязвимостей в базе CVE...", 0.3))

                # Сбрасываем список «использованных» ключей для этого запуска
                self._cache_used_keys = set()
                passport_data = self.build_dynamic_passport(components)
                # Вычищаем из кеша устаревшие компоненты (которых больше нет)
                self._prune_cache()

                q.put(("status", "Формирование отчета...", 0.9))
                q.put(("done", self.count_vulnerabilities(passport_data), passport_data))
            except Exception as e:      # noqa: BLE001 — показываем пользователю
                q.put(("error", str(e)))

        threading.Thread(target=load_thread, daemon=True).start()
        self._poll_queue()

    def _poll_queue(self):
        """Забирает сообщения фонового потока."""
        try:
            while True:
                message = self._queue.get_nowait()
                kind = message[0]
                if kind == "status":
                    try:
                        self.status_label.configure(text=message[1])
                        self.progress.set(message[2])
                    except Exception:
                        pass
                elif kind == "done":
                    self.finish_loading(message[1], message[2])
                    return
                elif kind == "error":
                    self.show_load_error(message[1])
                    return
        except queue.Empty:
            pass
        self._safe_after(100, self._poll_queue)

    def finish_loading(self, total_vulnerabilities: int, passport_data: List[Dict]):
        """Завершает загрузку и показывает результат."""
        self.loading_active = False

        try:
            if hasattr(self, 'loading_frame') and self.loading_frame.winfo_exists():
                self.loading_frame.destroy()
        except Exception:
            pass

        self.create_widgets()
        self.populate_table(passport_data, total_vulnerabilities)

    def show_load_error(self, error_msg: str):
        self.loading_active = False
        messagebox.showerror("Ошибка загрузки", f"Не удалось загрузить данные:\n{error_msg}")
        try:
            if self.dialog.winfo_exists():
                self.dialog.destroy()
        except Exception:
            pass

    def get_node_type_russian(self, node_type_en: str) -> str:
        mapping = {
            "Internet": "Интернет", "Router": "Маршрутизатор",
            "Switch": "Коммутатор", "Server": "Сервер",
            "VirtualizationServer": "Сервер виртуализации",
            "ARM": "АРМ", "Laptop": "Ноутбук"
        }
        return mapping.get(node_type_en, node_type_en)

    def summary_text(self) -> str:
        """Строка итога: наибольшая критичность по узлу и срок устранения."""
        if not self.summary:
            return "Уязвимостей с оценкой критичности нет"
        text = (f"Наибольшая критичность: V = {self.summary['V']} — "
                f"{self.summary['level']}, срок устранения {self.summary['deadline']} "
                f"({self.summary['cve_id']}, {self.summary['component']})")
        if self.summary.get("cvss_fallback"):
            text += "; оценка не по CVSS 3.x"
        return text

    def create_widgets(self):
        """Создаёт основной интерфейс."""
        main_frame = ctk.CTkFrame(self.dialog)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)

        # --- Кнопки внизу (пакуем первыми — всегда видны) ---
        button_frame = ctk.CTkFrame(main_frame, fg_color="transparent")
        button_frame.pack(side=tk.BOTTOM, fill=tk.X, pady=(10, 0))

        left_buttons = ctk.CTkFrame(button_frame, fg_color="transparent")
        left_buttons.pack(side=tk.LEFT)

        ctk.CTkButton(left_buttons, text="📄 Экспорт в PDF", command=self.export_to_pdf, width=130, height=38,
                      fg_color="#8E44AD", hover_color="#7B3E96").pack(side=tk.LEFT, padx=5)
        ctk.CTkButton(left_buttons, text="🔄 Обновить", command=self.refresh_data, width=110, height=38).pack(
            side=tk.LEFT, padx=5)

        right_buttons = ctk.CTkFrame(button_frame, fg_color="transparent")
        right_buttons.pack(side=tk.RIGHT)

        ctk.CTkButton(right_buttons, text="✕ Закрыть", command=self.dialog.destroy, width=110, height=38,
                      fg_color="#F44336").pack(side=tk.RIGHT, padx=5)

        # --- Заголовок ---
        title_frame = ctk.CTkFrame(main_frame, fg_color="transparent")
        title_frame.pack(fill=tk.X, pady=(0, 15))

        ctk.CTkLabel(title_frame, text="📋", font=("Segoe UI", 36), text_color="#1E88E5").pack(side=tk.LEFT, padx=(0, 10))

        header_frame = ctk.CTkFrame(title_frame, fg_color="transparent")
        header_frame.pack(side=tk.LEFT, fill=tk.X, expand=True)

        ctk.CTkLabel(header_frame, text="Паспорт безопасности", font=("Segoe UI", 22, "bold")).pack(anchor=tk.W)
        ctk.CTkLabel(
            header_frame, text=f"{self.node.name} • {self.get_node_type_russian(self.node.type)}",
            font=("Segoe UI", 13), text_color="gray"
        ).pack(anchor=tk.W)
        share = ("неизвестна" if self.vulnerable_percent is None
                 else f"{self.vulnerable_percent:.0f} %")
        ctk.CTkLabel(
            header_frame,
            text=(f"{self.summary_text()}. Доступ из Интернета: "
                  f"{'да' if self.internet_facing else 'нет'}; "
                  f"доля уязвимых компонентов: {share}"),
            font=("Segoe UI", 12), text_color="gray", wraplength=1300, justify="left"
        ).pack(anchor=tk.W)
        schema_note = ""
        try:
            schema_note = self.db.schema_note()
        except Exception:
            pass
        if schema_note:
            ctk.CTkLabel(header_frame, text=schema_note, font=("Segoe UI", 11),
                         text_color="#B26A00", wraplength=1300,
                         justify="left").pack(anchor=tk.W)

        # --- Таблица CVE (верхняя, занимает ~60% высоты) ---
        table_card = ctk.CTkFrame(main_frame)
        table_card.pack(fill=tk.BOTH, expand=True, pady=(0, 8))

        table_header = ctk.CTkFrame(table_card, fg_color="transparent")
        table_header.pack(fill=tk.X, padx=15, pady=(10, 5))

        ctk.CTkLabel(table_header, text="🔍 Найденные уязвимости (CVE)", font=("Segoe UI", 15, "bold")).pack(side=tk.LEFT)

        self.count_label = ctk.CTkLabel(table_header, text="", font=("Segoe UI", 13), text_color="gray")
        self.count_label.pack(side=tk.LEFT, padx=(10, 0))

        self.status_label = ctk.CTkLabel(table_header, text="", font=("Segoe UI", 12), text_color="gray")
        self.status_label.pack(side=tk.RIGHT)

        table_container = ctk.CTkFrame(table_card)
        table_container.pack(fill=tk.BOTH, expand=True, padx=15, pady=(0, 15))

        self.create_vulnerabilities_table(table_container)

        self.center_window()

    def create_vulnerabilities_table(self, parent):
        """Создаёт таблицу с уязвимостями."""
        style = ttk.Style()
        style.theme_use("clam")

        style.configure("Treeview", background="white", foreground="black",
                        fieldbackground="white", font=('Segoe UI', 11), rowheight=sp(32))
        style.configure("Treeview.Heading", background="#d9d9d9", foreground="black",
                        font=('Segoe UI', 11, 'bold'), height=36)

        self.tree = ttk.Treeview(parent, columns=COLUMNS, show="headings", height=25, selectmode="browse")

        for col in COLUMNS:
            self.tree.heading(col, text=col)

        widths = {
            "Идентификатор": (135, 'center'), "Наименование объекта": (180, 'w'),
            "Спецификация": (220, 'w'), "Реестр": (110, 'center'),
            "CWE": (135, 'center'), "CVE": (135, 'center'),
            "БДУ ФСТЭК": (125, 'center'), "CVSS V3.1": (90, 'center'),
            "V": (55, 'center'), "Уровень (срок)": (200, 'center'),
            "CAPEC": (105, 'w'), "Этап ККА": (250, 'w'),
        }
        for col in COLUMNS:
            width, anchor = widths[col]
            self.tree.column(col, width=width, anchor=anchor)

        vsb = ttk.Scrollbar(parent, orient="vertical", command=self.tree.yview)
        hsb = ttk.Scrollbar(parent, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")

        parent.grid_rowconfigure(0, weight=1)
        parent.grid_columnconfigure(0, weight=1)

        self.tree.tag_configure('section_header', background='#e0e0e0', font=('Segoe UI', 11, 'bold'))
        self.tree.tag_configure('component_header', background='#f5f5f5', font=('Segoe UI', 11, 'bold'))
        self.tree.tag_configure('capec_continuation', background='#fafafa', foreground='#555555', font=('Segoe UI', 11))

    @staticmethod
    def passport_rows(passport_data: List[Dict]) -> List[tuple]:
        """Строки таблицы (теги, значения) — одни и те же для экрана и PDF."""
        rows: List[tuple] = []
        blank = ("",) * len(COLUMNS)
        for section in passport_data:
            rows.append((('section_header',), ("", section["title"]) + blank[2:]))
            for item in section["items"]:
                if item.get("is_header"):
                    rows.append((('component_header',), (
                        item.get('identifier', ''),
                        item.get('component_type', ''),
                        item.get('component_name', ''),
                        item.get('registry', '--'),
                        f"Уязвимостей: {item.get('cves_count', 0)}",
                        "", "", "",
                        item.get('V', '--'),
                        item.get('level', '--'),
                        "", "")))
                else:
                    tags = ('capec_continuation',) if item.get('is_capec_continuation') else ()
                    rows.append((tags, (
                        "", "", "", "",
                        item.get('cwe', ''),
                        item.get('cve', ''),
                        item.get('bdu', '--'),
                        item.get('cvss_v3', '') or '',
                        item.get('V', ''),
                        item.get('level', ''),
                        item.get('capec', '--'),
                        item.get('stage', '--'))))
        return rows

    def populate_table(self, passport_data: List[Dict], total_vulnerabilities: int):
        """Заполняет таблицу данными."""
        for item in self.tree.get_children():
            self.tree.delete(item)

        empty = ("—",) * len(COLUMNS)
        if not passport_data:
            self.tree.insert("", tk.END, values=(
                "—", "Нет данных", "Компоненты не найдены") + empty[3:])
            self.status_label.configure(text="ℹ️ Нет данных для анализа", text_color="gray")
            self.count_label.configure(text="(0)")
            return

        for tags, values in self.passport_rows(passport_data):
            self.tree.insert("", tk.END, values=values, tags=tags)

        if total_vulnerabilities > 0:
            self.status_label.configure(text=f"⚠️ Найдено уязвимостей: {total_vulnerabilities}", text_color="red")
        else:
            self.status_label.configure(text="✅ Уязвимостей не найдено", text_color="green")

        self.count_label.configure(text=f"({total_vulnerabilities})")

    def create_capec_table(self, parent):
        """Создаёт таблицу паттернов атак CAPEC."""
        style = ttk.Style()

        style.configure("Capec.Treeview", background="white", foreground="black",
                        fieldbackground="white", font=('Segoe UI', 11), rowheight=sp(32))
        style.configure("Capec.Treeview.Heading", background="#d9d9d9", foreground="black",
                        font=('Segoe UI', 11, 'bold'), height=36)

        columns = ("CAPEC ID", "Название атаки", "Уровень", "Серьёзность",
                   "Вероятность", "Связанные CWE", "Описание")

        self.capec_tree = ttk.Treeview(parent, columns=columns, show="headings",
                                        height=10, selectmode="browse", style="Capec.Treeview")

        for col in columns:
            self.capec_tree.heading(col, text=col)

        self.capec_tree.column("CAPEC ID", width=90, anchor='center')
        self.capec_tree.column("Название атаки", width=280, anchor='w')
        self.capec_tree.column("Уровень", width=90, anchor='center')
        self.capec_tree.column("Серьёзность", width=100, anchor='center')
        self.capec_tree.column("Вероятность", width=100, anchor='center')
        self.capec_tree.column("Связанные CWE", width=130, anchor='center')
        self.capec_tree.column("Описание", width=400, anchor='w')

        vsb = ttk.Scrollbar(parent, orient="vertical", command=self.capec_tree.yview)
        hsb = ttk.Scrollbar(parent, orient="horizontal", command=self.capec_tree.xview)
        self.capec_tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        self.capec_tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")

        parent.grid_rowconfigure(0, weight=1)
        parent.grid_columnconfigure(0, weight=1)

        # Цвета по severity
        self.capec_tree.tag_configure('severity_vh', background='#FFCDD2')  # Very High — красный
        self.capec_tree.tag_configure('severity_h', background='#FFE0B2')   # High — оранжевый
        self.capec_tree.tag_configure('severity_m', background='#FFF9C4')   # Medium — жёлтый
        self.capec_tree.tag_configure('severity_l', background='#C8E6C9')   # Low — зелёный
        self.capec_tree.tag_configure('severity_vl', background='#E0E0E0')  # Very Low — серый

    def populate_capec_table(self, capec_data: List[Dict]):
        """Заполняет таблицу CAPEC."""
        for item in self.capec_tree.get_children():
            self.capec_tree.delete(item)

        if not capec_data:
            self.capec_tree.insert("", tk.END, values=(
                "—", "Паттерны атак не найдены", "—", "—", "—", "—", "—"))
            self.capec_status_label.configure(text="ℹ️ CAPEC не найдены", text_color="gray")
            self.capec_count_label.configure(text="(0)")
            return

        severity_tags = {
            "Very High": "severity_vh", "High": "severity_h",
            "Medium": "severity_m", "Low": "severity_l", "Very Low": "severity_vl"
        }

        for entry in capec_data:
            cwe_str = ", ".join(f"CWE-{c}" for c in entry["cwe_ids"])
            tag = severity_tags.get(entry["severity"], "")
            # Обрезаем описание для таблицы
            desc = entry["description"]
            if len(desc) > 150:
                desc = desc[:147] + "..."

            self.capec_tree.insert("", tk.END, values=(
                f"CAPEC-{entry['capec_id']}",
                entry["name"],
                entry["abstraction"],
                entry["severity"] or "—",
                entry["likelihood"] or "—",
                cwe_str,
                desc
            ), tags=(tag,) if tag else ())

        total = len(capec_data)
        self.capec_count_label.configure(text=f"({total})")
        self.capec_status_label.configure(
            text=f"⚠️ Найдено паттернов атак: {total}", text_color="#E65100")

    # ------------------------------------------------------------------
    # Экспорт в PDF
    # ------------------------------------------------------------------

    def table_rows(self) -> List[tuple]:
        """Строки таблицы паспорта (теги, значения) — как на экране."""
        rows = []
        for item in self.tree.get_children():
            values = self.tree.item(item)['values']
            tags = self.tree.item(item).get('tags') or ()
            rows.append((tags, [("" if v is None else str(v)) for v in values]))
        # Убираем пустую заглушку "Нет данных"
        return [r for r in rows if not (len(r[1]) > 1 and r[1][1] == "Нет данных")]

    def write_pdf(self, filename: str, rows: List[tuple]) -> None:
        """Записывает паспорт в PDF (reportlab), без диалогов.

        Структура документа:
        - Заголовок с названием узла и датой
        - Сводка: число уязвимостей, наибольшая критичность V, уровень и срок
        - Таблица: повторяет табличное представление на экране,
          включая строки-заголовки секций и компонентов, колонки V и уровня
        - Кириллица — через системный TTF-шрифт (find_pdf_fonts): Segoe UI или
          Arial в Windows, DejaVu/Liberation в Linux, Arial в macOS
        """
        from reportlab.lib.pagesizes import A4, landscape
        from reportlab.lib import colors
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
        )
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont

        # Регистрация шрифта с поддержкой кириллицы
        font_name, font_bold = "Helvetica", "Helvetica-Bold"
        fonts = find_pdf_fonts()
        if fonts:
            try:
                pdfmetrics.registerFont(TTFont("PassportFont", fonts[0]))
                pdfmetrics.registerFont(TTFont("PassportFont-Bold", fonts[1]))
                font_name, font_bold = "PassportFont", "PassportFont-Bold"
            except Exception:
                pass

        # Настраиваем документ (альбомный A4 — под широкую таблицу)
        doc = SimpleDocTemplate(
            filename,
            pagesize=landscape(A4),
            leftMargin=10 * mm,
            rightMargin=10 * mm,
            topMargin=12 * mm,
            bottomMargin=12 * mm,
            title=f"Паспорт безопасности: {self.node.name}",
        )

        styles = getSampleStyleSheet()
        title_style = ParagraphStyle(
            "TitleRu", parent=styles["Heading1"],
            fontName=font_bold, fontSize=18, leading=22,
            textColor=colors.HexColor("#1565C0"),
        )
        subtitle_style = ParagraphStyle(
            "SubRu", parent=styles["Normal"],
            fontName=font_name, fontSize=11, leading=14,
            textColor=colors.HexColor("#555555"),
        )
        body_style = ParagraphStyle(
            "BodyRu", parent=styles["Normal"],
            fontName=font_name, fontSize=8, leading=10,
        )
        body_bold = ParagraphStyle("BodyRuBold", parent=body_style, fontName=font_bold)
        head_size = 8
        head_style = ParagraphStyle(
            "HeadRu", fontName=font_bold, fontSize=head_size, leading=10,
            textColor=colors.white, alignment=1)

        story = []

        # Заголовок
        story.append(Paragraph("Паспорт безопасности", title_style))
        story.append(Paragraph(
            f"Узел: <b>{pdf_text(self.node.name)}</b> "
            f"({pdf_text(self.get_node_type_russian(self.node.type))})",
            subtitle_style
        ))
        story.append(Paragraph(
            f"Дата формирования: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            subtitle_style
        ))

        # Число уникальных уязвимостей (CVE или, без CVE, номер БДУ)
        found = set()
        for tags, v in rows:
            if "section_header" in tags or "component_header" in tags:
                continue
            key = v[5] if v[5] and v[5] != "--" else v[6]
            if key and key != "--":
                found.add(key)
        story.append(Paragraph(
            f"Всего найдено уязвимостей: <b>{len(found)}</b>", subtitle_style))
        story.append(Paragraph(pdf_text(self.summary_text()), subtitle_style))
        share = ("неизвестна" if self.vulnerable_percent is None
                 else f"{self.vulnerable_percent:.0f} %")
        story.append(Paragraph(pdf_text(
            f"Доступ из Интернета (показатель P): {'да' if self.internet_facing else 'нет'}; "
            f"доля уязвимых компонентов узла (показатель L): {share}"), subtitle_style))
        story.append(Spacer(1, 6 * mm))

        col_widths = pdf_column_widths(rows, font_name, font_bold, head_size,
                                       pdfmetrics.stringWidth)
        table_data = [[Paragraph(pdf_text(h), head_style) for h in COLUMNS]]

        # Маркируем строки, чтобы назначить стили
        style_cmds = [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#455A64")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, -1), font_name),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#CCCCCC")),
            ("LEFTPADDING", (0, 0), (-1, -1), 3),
            ("RIGHTPADDING", (0, 0), (-1, -1), 3),
            ("TOPPADDING", (0, 0), (-1, -1), 2),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ]

        for idx, (tags, values) in enumerate(rows, start=1):
            bold = "section_header" in tags or "component_header" in tags
            # Paragraph переносит длинный текст; текст экранирован
            wrapped = [Paragraph(pdf_text(v), body_bold if bold else body_style)
                       for v in values]
            table_data.append(wrapped)

            if "section_header" in tags:
                style_cmds.append(("BACKGROUND", (0, idx), (-1, idx), colors.HexColor("#CFD8DC")))
            elif "component_header" in tags:
                style_cmds.append(("BACKGROUND", (0, idx), (-1, idx), colors.HexColor("#ECEFF1")))

        table = Table(table_data, colWidths=col_widths, repeatRows=1)
        table.setStyle(TableStyle(style_cmds))
        story.append(table)
        doc.build(story)

    def export_to_pdf(self):
        """Экспортирует паспорт безопасности в PDF (через reportlab)."""
        try:
            from tkinter import filedialog
            import reportlab  # noqa: F401 — проверяем наличие
        except ImportError:
            messagebox.showerror(
                "Нет библиотеки reportlab",
                "Для экспорта в PDF требуется reportlab.\n"
                "Установите: pip install reportlab"
            )
            return

        rows = self.table_rows()
        if not rows:
            messagebox.showwarning("Нет данных", "Нет данных для экспорта в PDF.")
            return

        # Диалог выбора файла
        safe_name = re.sub(r'[\\/:*?"<>|]+', "_", self.node.name)
        default_name = f"Паспорт_безопасности_{safe_name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
        filename = filedialog.asksaveasfilename(
            parent=self.dialog,
            title="Сохранить паспорт безопасности в PDF",
            defaultextension=".pdf",
            initialfile=default_name,
            filetypes=[("PDF файлы", "*.pdf")]
        )
        if not filename:
            return

        try:
            self.write_pdf(filename, rows)
            messagebox.showinfo(
                "Экспорт завершён",
                f"Паспорт безопасности сохранён в файл:\n{filename}"
            )
        except Exception as e:
            messagebox.showerror("Ошибка экспорта", f"Не удалось создать PDF:\n{e}")

    def refresh_data(self):
        """Обновляет данные. Полностью сбрасывает кеш CVE для этого узла."""
        # Полная инвалидация кеша — запрос к базе CVE пойдёт заново
        self.node.properties.pop("security_passport_cache", None)
        try:
            from database.vuln_lookup import clear_cache
            clear_cache()
        except Exception:
            pass
        for widget in self.dialog.winfo_children():
            widget.destroy()
        self.show_loading_screen()
        self._safe_after(100, self.load_security_data_async)
