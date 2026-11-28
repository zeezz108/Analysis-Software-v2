"""
Диалог паттернов атак CAPEC для узла.

Собирает CWE из CVE компонентов узла → находит связанные CAPEC.

Уязвимости ищутся тем же единым поиском, что и в паспорте
(database.vuln_lookup.lookup_component_vulns): по всем компонентам
разложения узла, с отбором по уровню модели. Раньше окно брало сырые
выборки по CPE только для железа и ПО — сотни CVE, большинство которых
к узлу не относится, а протоколы не учитывались вовсе. Для каждого CAPEC
показан наибольший V по Методике ФСТЭК среди CVE его слабостей (P — через
is_internet_facing).
"""

import queue
import re
import tkinter as tk
from tkinter import ttk
import customtkinter as ctk
import threading
from typing import Dict, List, Set, Tuple

from models.node import Node
from database.cve_db import CVEDatabase
from database.capec_db import CAPECDatabase
from database.vuln_lookup import (is_internet_facing, lookup_component_vulns,
                                  vulnerable_share)

# Типы компонентов, для которых ведётся поиск уязвимостей (как в паспорте)
SEARCHED_TYPES = ("protocol", "hardware", "software", "peripheral", "subsystem")

_CWE_NUM_RE = re.compile(r"\d{1,5}")


def collect_capec_data(node, cve_db, capec_db, bdu_db=None,
                       board=None) -> Tuple[List[Dict], int]:
    """CAPEC узла: по CWE уязвимостей всех компонентов, с наибольшим V.

    Returns:
        (список CAPEC с ключами capec_id, name, name_ru, abstraction,
        severity, likelihood, cwe_ids, cves, V, stage; число CWE)
    """
    from models.fstec_criticality import assess_component
    from models.osi_decomposition import NodeDecomposition, level_code_for

    decomp = NodeDecomposition(node)
    internet = is_internet_facing(node, board)

    found = []
    for comp in decomp.get_all_components():
        if comp.component_type not in SEARCHED_TYPES:
            continue
        result = lookup_component_vulns(
            comp.name, comp.component_type, level_code_for(comp), node,
            cve_db=cve_db, bdu_db=bdu_db)
        found.append(result)
    share = vulnerable_share(found)

    # CWE → наибольший V и CVE с этой слабостью
    cwe_info: Dict[int, Dict] = {}
    for result in found:
        if not result.cves:
            continue
        assessment = assess_component(node.type, result.cves, internet,
                                      vulnerable_percent=share,
                                      bdu_records=result.bdu_records)
        per_cve = {p["cve_id"]: p["V"] for p in assessment.per_cve}
        for cve in result.cves:
            cve_id = cve.get("cve_id", "") or ""
            for number in _CWE_NUM_RE.findall(str(cve.get("cwe_id", "") or "")):
                info = cwe_info.setdefault(int(number), {"V": 0.0, "cves": set()})
                info["V"] = max(info["V"], per_cve.get(cve_id, 0.0))
                if cve_id and cve_id != "--":
                    info["cves"].add(cve_id)

    capec_data: List[Dict] = []
    if cwe_info and capec_db is not None:
        capec_data = capec_db.get_capecs_by_cwe_ids(set(cwe_info))
        for entry in capec_data:
            cves: Set[str] = set()
            best = 0.0
            for cwe in entry["cwe_ids"]:
                info = cwe_info.get(int(cwe))
                if info:
                    cves |= info["cves"]
                    best = max(best, info["V"])
            entry["cves"] = sorted(cves)
            entry["V"] = best
            entry["stage"] = capec_db.get_bdu_stage(entry["capec_id"])
    return capec_data, len(cwe_info)


class CAPECDialog:
    """Окно паттернов атак CAPEC для узла."""

    def __init__(self, parent, node: Node, board=None):
        self.parent = parent
        self.node = node
        self.board = board
        self._queue: "queue.Queue" = queue.Queue()

        self.db = CVEDatabase()
        self.capec_db = CAPECDatabase()
        try:
            from database.bdu_db import BDUDatabase
            self.bdu_db = BDUDatabase()
        except Exception:
            self.bdu_db = None

        if not self.capec_db.available:
            from tkinter import messagebox
            messagebox.showerror("Ошибка", "База данных CAPEC не найдена!")
            return

        self.dialog = ctk.CTkToplevel(parent)
        self.dialog.title(f"Паттерны атак (CAPEC): {node.name}")
        self.dialog.resizable(True, True)
        self.dialog.minsize(800, 400)
        self.dialog.transient(parent)
        # НЕ grab_set — можно открывать другие окна параллельно
        # На весь экран
        self.dialog.update_idletasks()
        try:
            self.dialog.state('zoomed')
        except Exception:
            sw = self.dialog.winfo_screenwidth()
            sh = self.dialog.winfo_screenheight()
            self.dialog.geometry(f"{sw}x{sh}+0+0")

        self._show_loading()
        self._safe_after(100, self._load_async)

    def _safe_after(self, delay: int, func) -> None:
        """after() в обёртке: окно могли закрыть (Python 3.13 safe)."""
        try:
            if self.dialog.winfo_exists():
                self.dialog.after(delay, func)
        except Exception:
            pass

    def _show_loading(self):
        self._loading_frame = ctk.CTkFrame(self.dialog)
        self._loading_frame.pack(fill=tk.BOTH, expand=True, padx=50, pady=50)
        ctk.CTkLabel(self._loading_frame, text="Анализ уязвимостей и паттернов атак...",
                      font=("Segoe UI", 16, "bold")).pack(pady=20)
        self._progress = ctk.CTkProgressBar(self._loading_frame, width=300)
        self._progress.pack(pady=10)
        self._progress.set(0.2)

    def _load_async(self):
        """Поиск в фоновом потоке; результат — через очередь (Python 3.13 safe)."""
        q = self._queue

        def _thread():
            try:
                q.put(("done",) + collect_capec_data(
                    self.node, self.db, self.capec_db, self.bdu_db, self.board))
            except Exception as e:      # noqa: BLE001 — показываем пользователю
                q.put(("error", str(e)))

        threading.Thread(target=_thread, daemon=True).start()
        self._poll()

    def _poll(self):
        try:
            message = self._queue.get_nowait()
        except queue.Empty:
            self._safe_after(100, self._poll)
            return
        try:
            if not self.dialog.winfo_exists():
                return
            self._loading_frame.destroy()
            if message[0] == "done":
                self._build_ui(message[1], message[2])
            else:
                ctk.CTkLabel(self.dialog, text=f"Ошибка: {message[1]}",
                             text_color="red").pack(pady=20)
        except Exception:
            pass

    def _build_ui(self, capec_data: List[Dict], cwe_count: int):
        from utils.theme import color

        main = ctk.CTkFrame(self.dialog)
        main.pack(fill=tk.BOTH, expand=True, padx=20, pady=20)

        # Кнопки внизу
        btn_frame = ctk.CTkFrame(main, fg_color="transparent")
        btn_frame.pack(side=tk.BOTTOM, fill=tk.X, pady=(10, 0))

        ctk.CTkButton(btn_frame, text="✕ Закрыть", command=self.dialog.destroy,
                       width=110, height=38, fg_color="#F44336").pack(side=tk.RIGHT)

        # Заголовок
        title_frame = ctk.CTkFrame(main, fg_color="transparent")
        title_frame.pack(fill=tk.X, pady=(0, 15))

        ctk.CTkLabel(title_frame, text="⚔️", font=("Segoe UI", 36),
                      text_color="#E65100").pack(side=tk.LEFT, padx=(0, 10))

        header = ctk.CTkFrame(title_frame, fg_color="transparent")
        header.pack(side=tk.LEFT, fill=tk.X, expand=True)

        ctk.CTkLabel(header, text="Паттерны атак (CAPEC)",
                      font=("Segoe UI", 22, "bold")).pack(anchor=tk.W)

        node_type_ru = {"ARM": "АРМ", "Laptop": "Ноутбук", "Router": "Маршрутизатор",
                        "Switch": "Коммутатор", "Server": "Сервер",
                        "VirtualizationServer": "Сервер виртуализации"}.get(self.node.type, self.node.type)

        ctk.CTkLabel(header, text=f"{self.node.name} • {node_type_ru} • "
                                   f"CWE: {cwe_count} • CAPEC: {len(capec_data)}",
                      font=("Segoe UI", 13), text_color="gray").pack(anchor=tk.W)

        # Таблица
        table_card = ctk.CTkFrame(main)
        table_card.pack(fill=tk.BOTH, expand=True)

        table_container = ctk.CTkFrame(table_card)
        table_container.pack(fill=tk.BOTH, expand=True, padx=15, pady=15)

        from utils.theme import sp
        import tkinter.font as tkfont

        style = ttk.Style()
        style.configure("Capec.Treeview", background="white", foreground="black",
                        fieldbackground="white", font=('Segoe UI', 10), rowheight=sp(28))
        style.configure("Capec.Treeview.Heading", background="#d9d9d9", foreground="black",
                        font=('Segoe UI', 10, 'bold'))

        columns = ("CAPEC ID", "Название атаки", "Уровень", "Серьёзность",
                   "Вероятность", "Связанные CWE", "CVE узла", "Наибольший V",
                   "Этап ККА")

        tree = ttk.Treeview(table_container, columns=columns, show="headings",
                             height=20, selectmode="browse", style="Capec.Treeview")

        tree.column("CAPEC ID", width=120, minwidth=30, anchor='center')
        tree.column("Название атаки", width=350, minwidth=80, anchor='w')
        tree.column("Уровень", width=100, minwidth=30, anchor='center')
        tree.column("Серьёзность", width=110, minwidth=30, anchor='center')
        tree.column("Вероятность", width=110, minwidth=30, anchor='center')
        tree.column("Связанные CWE", width=200, minwidth=30, anchor='w')
        tree.column("CVE узла", width=220, minwidth=30, anchor='w')
        tree.column("Наибольший V", width=110, minwidth=30, anchor='center')
        tree.column("Этап ККА", width=320, minwidth=30, anchor='w')

        vsb = ttk.Scrollbar(table_container, orient="vertical", command=tree.yview)
        hsb = ttk.Scrollbar(table_container, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")

        table_container.grid_rowconfigure(0, weight=1)
        table_container.grid_columnconfigure(0, weight=1)

        tree.tag_configure('severity_vh', background='#FFCDD2')
        tree.tag_configure('severity_h', background='#FFE0B2')
        tree.tag_configure('severity_m', background='#FFF9C4')
        tree.tag_configure('severity_l', background='#C8E6C9')
        tree.tag_configure('severity_vl', background='#E0E0E0')

        severity_tags = {
            "Very High": "severity_vh", "High": "severity_h",
            "Medium": "severity_m", "Low": "severity_l", "Very Low": "severity_vl"
        }

        # --- Сортировка по клику на заголовке ---
        _sort_state = {}
        _sort_blocked_until = [0]  # блокировка после авторесайза
        _sev_order = {"Very High": 1, "High": 2, "Medium": 3, "Low": 4, "Very Low": 5, "—": 6, "": 7}

        def _sort_col(col_name):
            import time
            if time.time() < _sort_blocked_until[0]:
                return  # заблокировано после авторесайза
            ascending = not _sort_state.get(col_name, False)
            _sort_state[col_name] = ascending
            col_idx = columns.index(col_name)
            import re as _re

            data = [(tree.item(i, "values"), tree.item(i, "tags")) for i in tree.get_children()]

            def key_fn(row):
                val = str(row[0][col_idx]) if col_idx < len(row[0]) else ""
                if col_name == "CAPEC ID":
                    m = _re.search(r'(\d+)', val)
                    return int(m.group(1)) if m else 0
                elif col_name in ("Серьёзность", "Вероятность"):
                    return _sev_order.get(val, 7)
                elif col_name == "Связанные CWE":
                    return val.count("CWE-")
                elif col_name == "Наибольший V":
                    try:
                        return float(val.replace(",", "."))
                    except ValueError:
                        return -1.0
                return val.lower()

            data.sort(key=key_fn, reverse=not ascending)
            tree.delete(*tree.get_children())
            for vals, tags in data:
                tree.insert("", tk.END, values=vals, tags=tags)
            for c in columns:
                arrow = " ▲" if c == col_name and ascending else " ▼" if c == col_name else ""
                tree.heading(c, text=c + arrow, command=lambda cc=c: _sort_col(cc))

        for col in columns:
            tree.heading(col, text=col, command=lambda c=col: _sort_col(c))

        # --- Авторезайз: двойной клик на границе между колонками ---
        _font = tkfont.Font(family="Segoe UI", size=10)

        def _autofit(event):
            if tree.identify_region(event.x, event.y) != "separator":
                return
            import time
            col_num = int(tree.identify_column(event.x).replace("#", ""))
            col_idx = col_num - 1
            if col_idx < 0 or col_idx >= len(columns):
                return
            col_name = columns[col_idx]
            best = _font.measure(col_name) + 24
            for item in tree.get_children():
                vals = tree.item(item, "values")
                if col_idx < len(vals):
                    w = _font.measure(str(vals[col_idx])) + 24
                    if w > best:
                        best = w
            tree.column(col_name, width=best)
            # Блокируем сортировку на 500мс чтобы второй клик не триггерил её
            _sort_blocked_until[0] = time.time() + 0.5

        tree.bind("<Double-1>", _autofit)

        # --- Заполнение данными ---
        if not capec_data:
            tree.insert("", tk.END, values=(
                "—", "Паттерны атак не найдены") + ("—",) * (len(columns) - 2))
        else:
            # Сначала самые критичные для узла
            capec_data = sorted(capec_data, key=lambda e: -float(e.get("V", 0.0) or 0.0))
            for entry in capec_data:
                cwe_str = ", ".join(f"CWE-{c}" for c in entry["cwe_ids"])
                tag = severity_tags.get(entry["severity"], "")
                name = entry.get("name_ru") or entry["name"]
                cves = entry.get("cves", [])
                cve_str = ", ".join(cves[:3]) + (f" и ещё {len(cves) - 3}" if len(cves) > 3 else "")
                v = entry.get("V", 0.0) or 0.0

                tree.insert("", tk.END, values=(
                    f"CAPEC-{entry['capec_id']}",
                    name,
                    entry["abstraction"],
                    entry["severity"] or "—",
                    entry["likelihood"] or "—",
                    cwe_str,
                    cve_str or "—",
                    f"{v:.2f}".replace(".", ",") if v else "—",
                    entry.get("stage", "--"),
                ), tags=(tag,) if tag else ())
